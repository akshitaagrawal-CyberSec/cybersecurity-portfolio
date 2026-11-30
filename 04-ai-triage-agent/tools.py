import ipaddress
import os
import re
import time
from datetime import timedelta

import requests
from alerts import load_alerts, parse_time, summarize

_cache = {}
_last_vt_call = [0.0]

def get_related_alerts(host, timestamp, minutes=10):
    """Other alerts on the same host within +/- `minutes`."""
    center = parse_time(timestamp)
    window = timedelta(minutes=minutes)
    related = []
    for a in load_alerts(min_level=0, since=None):
        if a.get("agent", {}).get("name") != host:
            continue
        if abs(parse_time(a["timestamp"]) - center) <= window:
            s = summarize(a)
            related.append({
                "timestamp": s["timestamp"],
                "rule_level": s["rule_level"],
                "rule_description": (s["rule_description"] or "")[:120],
                "image": s["image"],
                "command_line": (s["command_line"] or "")[:200],
                "parent_image": s["parent_image"],
            })
    # keep the 10 unique events closest in time to the alert
    seen, nearest = set(), []
    for r in sorted(related, key=lambda r: abs(parse_time(r["timestamp"]) - center)):
        key = (r["rule_description"], r["command_line"])
        if key not in seen:
            seen.add(key)
            nearest.append(r)
        if len(nearest) == 10:
            break
    nearest.sort(key=lambda r: r["timestamp"])
    return {"total_in_window": len(related), "closest_unique": nearest}

def _extract_hash(value):
    """Accept a bare hash or Sysmon's 'SHA1=..,MD5=..,SHA256=..' string."""
    m = re.search(r"SHA256=([A-Fa-f0-9]{64})", value or "")
    if m:
        return m.group(1)
    m = re.search(r"\b([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b", value or "")
    return m.group(1) if m else None

def lookup_hash(sha256):
    """VirusTotal file report (free tier: max 4 requests/minute)."""
    h = _extract_hash(sha256)
    if not h:
        return {"error": "no valid hash found in input"}
    if ("vt", h) in _cache:
        return _cache[("vt", h)]
    wait = 15 - (time.time() - _last_vt_call[0])
    if wait > 0:
        time.sleep(wait)
    _last_vt_call[0] = time.time()
    r = requests.get(f"https://www.virustotal.com/api/v3/files/{h}",
                     headers={"x-apikey": os.environ["VT_API_KEY"]}, timeout=20)
    if r.status_code == 404:
        result = {"hash": h, "result": "not found in VirusTotal"}
    elif r.status_code == 429:
        return {"error": "VirusTotal rate limit, try later"}
    else:
        r.raise_for_status()
        attrs = r.json()["data"]["attributes"]
        result = {"hash": h,
                  "stats": attrs.get("last_analysis_stats"),
                  "name": attrs.get("meaningful_name"),
                  "signed_by": (attrs.get("signature_info") or {}).get("signers")}
    _cache[("vt", h)] = result
    return result

def lookup_ip(ip):
    """AbuseIPDB reputation. Private IPs are skipped."""
    addr = ipaddress.ip_address(ip.strip())
    if addr.is_private or addr.is_loopback:
        return {"ip": ip, "result": "private/internal IP, no reputation lookup"}
    if ("ip", ip) in _cache:
        return _cache[("ip", ip)]
    r = requests.get("https://api.abuseipdb.com/api/v2/check",
                     params={"ipAddress": ip, "maxAgeInDays": 90},
                     headers={"Key": os.environ["ABUSEIPDB_API_KEY"],
                              "Accept": "application/json"}, timeout=20)
    r.raise_for_status()
    d = r.json()["data"]
    result = {"ip": ip, "abuse_score": d.get("abuseConfidenceScore"),
              "country": d.get("countryCode"), "reports": d.get("totalReports"),
              "isp": d.get("isp")}
    _cache[("ip", ip)] = result
    return result

TOOLS = [
    {"name": "get_related_alerts",
     "description": "Get other Wazuh alerts on the same host within +/- N minutes, "
                    "to see what happened before and after this alert.",
     "input_schema": {"type": "object", "properties": {
         "host": {"type": "string"}, "timestamp": {"type": "string"},
         "minutes": {"type": "integer", "default": 10}},
         "required": ["host", "timestamp"]}},
    {"name": "lookup_hash",
     "description": "Look up a file hash in VirusTotal. You can pass the alert's "
                    "'hashes' field as-is.",
     "input_schema": {"type": "object", "properties": {
         "sha256": {"type": "string"}}, "required": ["sha256"]}},
    {"name": "lookup_ip",
     "description": "Check a public IP address's reputation in AbuseIPDB.",
     "input_schema": {"type": "object", "properties": {
         "ip": {"type": "string"}}, "required": ["ip"]}},
]

FUNCTIONS = {"get_related_alerts": get_related_alerts,
             "lookup_hash": lookup_hash, "lookup_ip": lookup_ip}

def run_tool(name, args):
    try:
        return FUNCTIONS[name](**args)
    except Exception as e:  # the agent sees the error and can carry on
        return {"error": f"{type(e).__name__}: {e}"}
