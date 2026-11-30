import json
from collections import Counter
from datetime import datetime
from zoneinfo import ZoneInfo

TEST_START = datetime(2026, 11, 27, 17, 55, tzinfo=ZoneInfo("America/New_York"))

ALERTS_FILE = "alerts_today.json"
HOST = "win11-endpoint"

def load_alerts(path=ALERTS_FILE, min_level=3, host=HOST, since=TEST_START):
    """Read Wazuh's alerts.json (one JSON alert per line), keep one host."""
    alerts = []
    with open(path) as f:
        for line in f:
            try:
                a = json.loads(line)
            except json.JSONDecodeError:
                continue
            if host and a.get("agent", {}).get("name") != host:
                continue
            if since and parse_time(a["timestamp"]) < since:
                continue
            if a.get("rule", {}).get("level", 0) >= min_level:
                alerts.append(a)
    return alerts

def parse_time(ts):
    # Wazuh format: 2026-11-27T23:04:51.123+0000
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z")

def summarize(a):
    """Keep only the fields an analyst needs."""
    rule = a.get("rule", {})
    win = a.get("data", {}).get("win", {})
    ev = win.get("eventdata", {})
    return {
        "alert_id": a.get("id"),
        "timestamp": a.get("timestamp"),
        "host": a.get("agent", {}).get("name"),
        "rule_id": rule.get("id"),
        "rule_level": rule.get("level"),
        "rule_description": rule.get("description"),
        "rule_mitre": rule.get("mitre", {}).get("id", []),
        "event_id": win.get("system", {}).get("eventID"),
        "image": ev.get("image"),
        "command_line": ev.get("commandLine"),
        "parent_image": ev.get("parentImage"),
        "user": ev.get("user") or ev.get("targetUserName"),
        "hashes": ev.get("hashes"),
        "src_ip": ev.get("ipAddress") or a.get("data", {}).get("srcip"),
        "dest_ip": ev.get("destinationIp"),
        "target_object": ev.get("targetObject"),
    }

def unique(alerts):
    """Drop exact repeats (same rule, program and command line)."""
    seen, out = set(), []
    for raw in alerts:
        s = summarize(raw)
        key = (s["rule_id"], s["image"], s["command_line"])
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out

if __name__ == "__main__":
    for lvl in (3, 5, 7, 10):
        print(f"min_level {lvl:>2}: {len(load_alerts(min_level=lvl)):>5} alerts, "
              f"{len(unique(load_alerts(min_level=lvl))):>4} unique")
    print("\nUnique alerts at level 3+, by description:")
    counts = Counter(s["rule_description"] for s in unique(load_alerts()))
    for desc, n in counts.most_common(25):
        print(f"{n:>4}  {desc[:90]}")
