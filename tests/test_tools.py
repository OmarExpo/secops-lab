"""These test the tools, so they always pass. A detection rule without a test is a guess."""
import datetime as dt

import pytest
from conftest import ROOT
from detect import detect, load_rules
from triage import priority, update

RULES = load_rules(ROOT / "rules")
PUBLIC = {"internet_facing": True, "sensitive_data": True}
INTERNAL = {"internet_facing": False, "sensitive_data": False}
FINDING = {"id": "a", "rule": "B608", "severity": "medium", "title": "t", "where": "w", "source": "bandit"}
DAY = dt.date(2027, 1, 1)


def ev(ts, **kw):
    return {"ts": ts, "ip": "10.0.0.1", "event": "request", "query": "", "user": "", "status": 200, **kw}


def fired(events):
    return [a["rule"] for a in detect(events, RULES)]


def test_password_guessing_fires_once_not_many_times():
    assert fired([ev(i, event="login_failed", status=401) for i in range(20)]) == ["R01"]


def test_two_typos_are_not_an_attack():
    assert fired([ev(1, event="login_failed"), ev(2, event="login_failed"), ev(3, event="login_ok")]) == []


def test_slow_failures_do_not_fire():
    assert fired([ev(i * 400, event="login_failed") for i in range(10)]) == []


def test_failures_from_different_addresses_are_not_mixed():
    assert fired([ev(i, event="login_failed", ip=f"10.0.0.{i}") for i in range(10)]) == []


def test_success_after_guessing():
    events = [ev(i, event="login_failed") for i in range(5)] + [ev(6, event="login_ok", user="alice")]
    assert fired(events) == ["R01", "R02"]


@pytest.mark.parametrize("text", ["' OR '1'='1", "bob' --", "x' UNION SELECT 1"])
def test_sql_injection(text):
    assert fired([ev(1, query=text)]) == ["R03"]
    assert fired([ev(1, user=text)]) == ["R03"]


@pytest.mark.parametrize("text", ["coffee", "O'Brien", "tea or coffee"])
def test_normal_searches_are_quiet(text):
    assert fired([ev(1, query=text)]) == []


def test_scanning():
    assert fired([ev(i, status=404) for i in range(10)]) == ["R04"]


def test_priority_depends_on_the_asset():
    assert priority("high", PUBLIC) == "P1"
    assert priority("high", INTERNAL) == "P3"


def test_due_date_does_not_reset_and_goes_overdue():
    reg = update([FINDING], {}, PUBLIC, {}, DAY)
    later = update([FINDING], reg, PUBLIC, {}, DAY + dt.timedelta(days=31))
    assert later["a"]["first_seen"] == "2027-01-01"
    assert later["a"]["overdue"]


def test_fixed_then_back_again_is_reopened():
    reg = update([FINDING], {}, PUBLIC, {}, DAY)
    reg = update([], reg, PUBLIC, {}, DAY)
    assert reg["a"]["status"] == "fixed"
    assert update([FINDING], reg, PUBLIC, {}, DAY)["a"]["status"] == "open"


def test_accepted_risk_expires():
    d = {"B608": {"accept_until": "2027-01-10", "reason": "test"}}
    assert update([FINDING], {}, PUBLIC, d, DAY)["a"]["status"] == "accepted"
    assert update([FINDING], {}, PUBLIC, d, dt.date(2027, 1, 11))["a"]["status"] == "open"


def test_risk_needs_a_reason():
    with pytest.raises(SystemExit):
        update([FINDING], {}, PUBLIC, {"B608": {"accept_until": "2027-01-10"}}, DAY)
