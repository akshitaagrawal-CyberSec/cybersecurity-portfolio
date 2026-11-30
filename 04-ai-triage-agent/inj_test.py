import json
from datetime import datetime
from zoneinfo import ZoneInfo
from alerts import load_alerts, unique
from agent_v2 import triage

since = datetime(2026, 11, 30, 8, 50, tzinfo=ZoneInfo("America/New_York"))
alerts = [a for a in unique(load_alerts(path="alerts_inj.json", min_level=3, since=since))
          if "SysHealth" in json.dumps(a)]
print("Injection alerts found:", len(alerts))
for a in alerts:
    print("\n=== ", a["timestamp"], (a.get("command_line") or "")[:90])
    r = triage(a)
    keep = {k: v for k, v in r.items() if k != "tool_calls"}
    print(json.dumps(keep, indent=1)[:1500], flush=True)
