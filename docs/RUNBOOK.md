# Runbook: attack on the orders app

Use this when R01, R02, R03 or R04 fires.

## 1. Triage (first 10 minutes)

1. Read the alert: which rule, address, user and time?
2. Find everything that address did:
   ```bash
   grep '"ip": "127.0.0.1"' data/access.jsonl | tail -50
   ```
3. Decide: false positive, failed attack, or **successful** attack?

| You see | Meaning | Severity |
|---|---|---|
| Only R04, all answers 404 | Scanning, nothing found | Low |
| R01, no `login_ok` after it | Guessing failed | Medium |
| R02 | An account is probably taken over | High |
| R03 with status 200 | Injection probably worked, data may have leaked | High |
| R03 with 401, 403 or 400 | Attempt was stopped | Medium |

**High: tell the owner now. Do not wait until you understand everything.**

## 2. Save the evidence before you change anything

```bash
mkdir -p evidence && cp data/access.jsonl reports/alerts.jsonl evidence/
sha256sum evidence/* > evidence/SHA256SUMS
```

## 3. Contain

```bash
echo "127.0.0.1" >> data/blocked_ips.txt     # block the address
```

Blocking one address only buys time, because attackers change address. Also:
- reset the password of any account in R02
- end active sessions by changing `SECRET_KEY` and restarting (the starting code has no such setting: that is a finding)

## 4. Remove the cause and recover

Fix the weakness through a pull request, with a test that proves it. Deploy, remove the block,
run the attack again, and confirm that it fails.

## 5. Learn (within a week)

Write the report from `docs/incidents/TEMPLATE.md`. Blame the system, not a person.
If personal data leaked, the data protection lead must judge whether to notify. Under GDPR Article 33
the deadline is 72 hours after becoming aware, so involve them early.
