import csv
import sys
import json
from collections import Counter

agent = {}
for line in open(sys.argv[1] if len(sys.argv) > 1 else "results.jsonl"):
    if line.strip():
        r = json.loads(line)
        agent[r["alert_id"]] = r
labels = {row["alert_id"]: row["my_verdict"] for row in csv.DictReader(open("labels.csv"))}

ids = [i for i in labels if i in agent]
mine = {i: labels[i] for i in ids}
ai = {i: agent[i]["verdict"] for i in ids}
attacks = [i for i in ids if mine[i] == "true_positive"]
benign = [i for i in ids if mine[i] != "true_positive"]

caught = [i for i in attacks if ai[i] == "true_positive"]
missed = [i for i in attacks if ai[i] != "true_positive"]
false_alarms = [i for i in benign if ai[i] == "true_positive"]
agree = [i for i in ids if mine[i] == ai[i]]
baseline = len(attacks) / max(len(ids), 1)

pct = lambda a, b: f"{len(a)}/{len(b)} = {len(a) / max(len(b), 1):.0%}"
print(f"Alerts evaluated: {len(ids)} of {len(labels)} labeled\n")
print(f"Attack detection rate:   {pct(caught, attacks)}")
print(f"False alarm rate:        {pct(false_alarms, benign)}")
print(f"3-way agreement:         {pct(agree, ids)}   (always-'attack' baseline: {baseline:.0%})")
unknown = [i for i in ids if ai[i] == "unknown"]
print(f"Unparsed/unknown:        {len(unknown)}")

print(f"\nMissed attacks ({len(missed)}):")
for i in missed:
    r = agent[i]
    print(f"  {'HUMAN' if r['needs_human'] else 'CLOSED':6} {ai[i]:21} L{r['rule_level']:<2} {r['rule'][:60]}")
print(f"  -> still sent to a human by guardrails: {sum(agent[i]['needs_human'] for i in missed)}/{len(missed)}")

print(f"\nFalse alarms ({len(false_alarms)}):")
for i in false_alarms:
    print(f"  mine={mine[i]:21} L{agent[i]['rule_level']:<2} {agent[i]['rule'][:60]}")

print("\nHard case: scheduled task alerts (rule 100100)")
for i in ids:
    if "Scheduled task created with schtasks" in agent[i]["rule"]:
        print(f"  mine={mine[i]:21} agent={ai[i]:21} {agent[i]['rule'][38:110]}")

print("\nConfusion (my label -> agent verdict):")
for (m, a), n in Counter((mine[i], ai[i]) for i in ids).most_common():
    print(f"  {m:21} -> {a:21} {n}")

secs = [agent[i].get("seconds", 0) for i in ids]
print(f"\nAvg time per alert: {sum(secs) / max(len(secs), 1):.0f}s | "
      f"sent to human: {sum(agent[i]['needs_human'] for i in ids)}/{len(ids)}")
