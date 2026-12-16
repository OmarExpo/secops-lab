"""What a secure app must do. Most of these FAIL at first. Your job is to make them pass."""
import importlib
import sqlite3

import pytest
from conftest import ROOT


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("LOG_PATH", str(tmp_path / "t.jsonl"))
    monkeypatch.setenv("BLOCKLIST_PATH", str(tmp_path / "blocked.txt"))
    monkeypatch.setenv("SECRET_KEY", "only-for-tests")
    import app as module
    module = importlib.reload(module)
    module.init_db()
    return module, tmp_path


def login(client, name="alice", password="sunshine"):
    return client.post("/login", data={"username": name, "password": password})


def test_normal_use_still_works(lab):
    c = lab[0].app.test_client()
    assert login(c).status_code == 200
    assert [o["item"] for o in c.get("/orders?q=cof").get_json()] == ["coffee"]
    assert c.get("/orders/1").status_code == 200


def test_blocked_address_is_refused(lab):
    (lab[1] / "blocked.txt").write_text("127.0.0.1\n")
    assert lab[0].app.test_client().get("/healthz").status_code == 403


def test_password_is_never_logged(lab):
    login(lab[0].app.test_client())
    assert "sunshine" not in (lab[1] / "t.jsonl").read_text()


def test_login_rejects_sql_injection(lab):
    assert login(lab[0].app.test_client(), "bob' --", "x").status_code == 401


def test_search_rejects_sql_injection(lab):
    c = lab[0].app.test_client()
    login(c, "alice")
    r = c.get("/orders", query_string={"q": "' OR '1'='1' --"})
    assert all(o["owner"] == "alice" for o in r.get_json())


def test_user_cannot_open_someone_elses_order(lab):
    c = lab[0].app.test_client()
    login(c)
    assert c.get("/orders/2").status_code == 404


def test_passwords_are_not_stored_as_plain_text(lab):
    con = sqlite3.connect(lab[1] / "t.db")
    stored = [r[0] for r in con.execute("SELECT password FROM users")]
    con.close()
    assert "sunshine" not in stored


def test_login_slows_down_guessing(lab):
    c = lab[0].app.test_client()
    codes = [login(c, password=f"wrong{i}").status_code for i in range(8)]
    assert 429 in codes


def test_container_does_not_run_as_root():
    lines = (ROOT / "app" / "Dockerfile").read_text().splitlines()
    users = [x.split()[1] for x in lines if x.startswith("USER ")]
    assert users and users[-1] not in ("root", "0")
