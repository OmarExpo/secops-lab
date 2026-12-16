"""A very small SIEM: read JSON log lines, apply the YAML rules, write alerts.

    python tools/detect.py data/access.jsonl
"""
import json
import re
import sys
from collections import defaultdict, deque
from pathlib import Path

import yaml


def load_rules(folder="rules"):
    return [yaml.safe_load(p.read_text()) for p in sorted(Path(folder).glob("*.yml"))]


def matches(event, conditions):
    """All fields must match. 'field' is an exact match, 'field|regex' is a pattern."""
    for key, wanted in conditions.items():
        field, _, how = key.partition("|")
        value = event.get(field, "")
        if how == "regex":
            if not re.search(wanted, str(value), re.IGNORECASE):
                return False
        elif value != wanted:
            return False
    return True


def run_rule(rule, events):
    """Count matches per group in a sliding window. With 'then', wait for a follow-up event."""
    need, window = rule.get("count", 1), rule.get("within_seconds", 60)
    hits, quiet_until, alerts = defaultdict(deque), {}, []
    for e in events:
        group, now = e.get(rule["group_by"], ""), e["ts"]
        q = hits[group]
        while q and now - q[0]["ts"] > window:
            q.popleft()
        is_hit = any(matches(e, m) for m in rule["match_any"])
        if is_hit:
            q.append(e)
        fire = len(q) >= need and (matches(e, rule["then"]) if "then" in rule else is_hit)
        if fire and now >= quiet_until.get(group, 0):
            quiet_until[group] = now + window       # one alert per group per window, not hundreds
            alerts.append({
                "ts": now, "rule": rule["id"], "title": rule["title"], "severity": rule["severity"],
                "attack": rule["attack"], rule["group_by"]: group, "user": e.get("user", ""),
                "events": len(q), "example": {k: e.get(k) for k in ("method", "path", "query", "status")},
            })
    return alerts


def read_events(path):
    events, bad = [], 0
    for line in Path(path).read_text().splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            bad += 1
    if bad:
        print(f"warning: {bad} unreadable log line(s)", file=sys.stderr)
    return sorted(events, key=lambda e: e["ts"])


def detect(events, rules):
    return sorted((a for r in rules for a in run_rule(r, events)), key=lambda a: a["ts"])


if __name__ == "__main__":
    log = sys.argv[1] if len(sys.argv) > 1 else "data/access.jsonl"
    events = read_events(log)
    alerts = detect(events, load_rules())
    Path("reports").mkdir(exist_ok=True)
    Path("reports/alerts.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alerts))
    for a in alerts:
        print(f'[{a["severity"].upper():8}] {a["rule"]} {a["title"]} | ip={a.get("ip")} '
              f'user={a["user"]!r} events={a["events"]} ATT&CK={a["attack"]}')
    print(f"{len(events)} events read, {len(alerts)} alert(s)")
