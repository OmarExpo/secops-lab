# Evidence for ISO/IEC 27001:2022, Annex A

How this lab would support an audit. It is practice, not a certification.

| Control | What an auditor asks | Evidence here |
|---|---|---|
| 8.8 Management of technical vulnerabilities | How do you find, rank and fix them on time? | `triage/register.json`, due dates, weekly scan |
| 8.25 Secure development life cycle | Is security part of the pipeline? | `.github/workflows/security.yml` |
| 8.28 Secure coding | How do you prevent known mistakes? | bandit, pull request reviews |
| 8.29 Security testing in development and acceptance | Show a test that stops a release | `tests/test_security.py`, failed pipeline runs |
| 8.5 Secure authentication | How are passwords and guessing handled? | Password and rate limit tests |
| 8.15 Logging | What do you log, and what do you leave out? | `write_log` in `app/app.py`, test that passwords are not logged |
| 8.16 Monitoring activities | Who notices an attack? | `rules/`, `reports/alerts.jsonl` |
| 5.24 to 5.28 Incident management | Show one incident from start to finish | `docs/RUNBOOK.md`, `docs/incidents/` |

Good evidence is produced by the process itself, has a date, and can be repeated.
A screenshot made the day before the audit is weak evidence.
