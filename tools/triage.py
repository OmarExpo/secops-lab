"""Turn raw scanner output into a prioritised register with due dates, and gate the pipeline.

    python tools/triage.py            update triage/register.json and reports/register.md
    python tools/triage.py --gate     same, then exit 1 if a P1 or P2 is still open
"""
import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

import yaml

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SLA_DAYS = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}


def short_id(*parts):
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:10]


def read_bandit(path):
    out = []
    for r in json.loads(Path(path).read_text())["results"]:
        # Use the code itself, not the line number, so the ID survives unrelated edits.
        line = next((x.split(" ", 1)[1].strip() for x in r["code"].splitlines()
                     if x.split(" ", 1)[0] == str(r["line_number"]) and " " in x), "")
        out.append({
            "id": short_id("sast", r["test_id"], r["filename"], line),
            "source": "bandit", "rule": r["test_id"], "title": r["issue_text"].split(".")[0],
            "where": f'{r["filename"]}:{r["line_number"]}', "severity": r["issue_severity"].lower(),
        })
    return out


def read_pip_audit(path):
    out = []
    for dep in json.loads(Path(path).read_text())["dependencies"]:
        for v in dep.get("vulns", []):
            names = [v["id"], *v.get("aliases", [])]
            name = next((n for n in names if n.startswith("CVE-")), names[0])
            fix = ", ".join(v.get("fix_versions") or []) or "no fix yet"
            out.append({
                "id": short_id("sca", dep["name"], name), "source": "pip-audit", "rule": name,
                "title": f'{dep["name"]} {dep["version"]} (fixed in: {fix})', "where": "app/requirements.txt",
                # pip-audit gives no severity. Unknown counts as high until a person has looked.
                "severity": "high",
            })
    return out


def priority(severity, asset):
    score = SEVERITY[severity] + bool(asset["internet_facing"]) + bool(asset["sensitive_data"])
    return "P1" if score >= 5 else "P2" if score == 4 else "P3" if score == 3 else "P4"


def update(findings, register, asset, decisions, today):
    """Merge today's findings into the register. First-seen dates never reset."""
    seen = {}
    for f in findings:
        old = register.get(f["id"], {})
        decision = decisions.get(f["rule"], {})
        sev = decision.get("severity", f["severity"])
        prio = priority(sev, asset)
        reopened = old.get("status") == "fixed"
        first = today.isoformat() if not old or reopened else old["first_seen"]
        due = dt.date.fromisoformat(first) + dt.timedelta(days=SLA_DAYS[prio])
        status = "open"
        if decision.get("accept_until"):
            if not decision.get("reason"):
                raise SystemExit(f'{f["rule"]}: a risk cannot be accepted without a reason')
            if dt.date.fromisoformat(str(decision["accept_until"])) >= today:
                status = "accepted"
        seen[f["id"]] = {**f, "severity": sev, "priority": prio, "first_seen": first,
                         "due": due.isoformat(), "status": status,
                         "overdue": status == "open" and today > due,
                         "reason": decision.get("reason", "")}
    for fid, old in register.items():
        if fid not in seen:
            seen[fid] = old if old["status"] == "fixed" else {
                **old, "status": "fixed", "overdue": False, "fixed_on": today.isoformat()}
    return seen


def report(register, today):
    rows = sorted(register.values(), key=lambda r: (r["status"] != "open", r["priority"], r["due"], r["rule"]))
    n = {s: sum(r["status"] == s for r in rows) for s in ("open", "accepted", "fixed")}
    out = [f"# Vulnerability register ({today})", "",
           f'Open: **{n["open"]}** | Overdue: **{sum(r["overdue"] for r in rows)}** | '
           f'Accepted: **{n["accepted"]}** | Fixed: **{n["fixed"]}**', "",
           "| Priority | Status | Due | Rule | Finding | Where |", "|---|---|---|---|---|---|"]
    for r in rows:
        status = "OVERDUE" if r["overdue"] else r["status"]
        out.append(f'| {r["priority"]} | {status} | {r["due"]} | {r["rule"]} | {r["title"]} | `{r["where"]}` |')
    return "\n".join(out) + "\n"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--gate", action="store_true")
    p.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    a = p.parse_args()
    for f in ("reports/bandit.json", "reports/pip-audit.json"):
        if not Path(f).exists():
            raise SystemExit(f"{f} is missing. A scan that did not run is not a clean scan.")
    findings = read_bandit("reports/bandit.json") + read_pip_audit("reports/pip-audit.json")
    reg_file = Path("triage/register.json")
    register = json.loads(reg_file.read_text()) if reg_file.exists() else {}
    asset = yaml.safe_load(Path("triage/asset.yml").read_text())
    decisions = yaml.safe_load(Path("triage/decisions.yml").read_text()) or {}
    register = update(findings, register, asset, decisions, a.today)
    reg_file.write_text(json.dumps(register, indent=2, sort_keys=True) + "\n")
    text = report(register, a.today)
    Path("reports/register.md").write_text(text)
    print(text)
    blocking = [r for r in register.values() if r["status"] == "open" and r["priority"] in ("P1", "P2")]
    if a.gate and blocking:
        print(f"GATE FAILED: {len(blocking)} open P1/P2 finding(s).")
        sys.exit(1)
    if a.gate:
        print("GATE PASSED")


if __name__ == "__main__":
    main()
