# secops-lab

A small security lab: attack an app, detect the attack, prioritise the weaknesses and fix them.

> **Warning:** the app is insecure on purpose. Run it on your own machine only.

## Run it

```bash
make setup
make run       # terminal 1
make attack    # terminal 2
make detect    # show the alerts
make gate      # scan, prioritise, and fail on serious findings
```

## How it works

| Part | What it does |
|---|---|
| `app/` | Flask app with real weaknesses |
| `tools/triage.py` | Turns scan results into a prioritised list with due dates |
| `tools/detect.py` + `rules/` | Finds attacks in the log, mapped to MITRE ATT&CK |
| `tests/` | Tests for the tools and for the app's security |
| `docs/` | Incident runbook and ISO 27001 mapping |

GitHub Actions runs the same checks on every push and blocks open P1 and P2 findings.

## Progress

- [x] Attack the app and detect it
- [ ] Prioritise the findings
- [ ] Fix the weaknesses
- [ ] Write my own detection rule
- [ ] Write an incident report

This is a learning project. 