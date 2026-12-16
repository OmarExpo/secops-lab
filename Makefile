PY := .venv/bin/python

.PHONY: setup test-tools test-security scan triage gate run attack detect clean

setup:          ## create the virtual environment and install everything
	python3 -m venv .venv
	.venv/bin/pip install -q -r requirements-dev.txt

test-tools:     ## tests for the triage and detection tools (always green)
	$(PY) -m pytest -q tests/test_tools.py

test-security:  ## security tests for the app (red until you fix it)
	$(PY) -m pytest -q tests/test_security.py

scan:           ## SAST (your code) and SCA (your dependencies)
	mkdir -p reports && rm -f reports/bandit.json reports/pip-audit.json
	.venv/bin/bandit -q -r app -f json -o reports/bandit.json --exit-zero
	-.venv/bin/pip-audit -r app/requirements.txt --no-deps --disable-pip -f json -o reports/pip-audit.json

triage: scan    ## build the vulnerability register
	$(PY) tools/triage.py

gate: scan      ## same, and fail if a P1 or P2 is open
	$(PY) tools/triage.py --gate

run:            ## start the app on http://127.0.0.1:5000
	$(PY) app/app.py

attack:         ## simulate an attack (the app must be running)
	$(PY) tools/attack.py

detect:         ## look for attacks in the log
	$(PY) tools/detect.py data/access.jsonl

clean:
	rm -rf data reports
