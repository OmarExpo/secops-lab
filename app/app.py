"""Small orders app. It is DELIBERATELY VULNERABLE: run it on your own machine only."""
import json
import os
import sqlite3
import time
from pathlib import Path

from flask import Flask, abort, g, jsonify, request, session

BASE = Path(__file__).resolve().parent.parent
DB = os.environ.get("DB_PATH", str(BASE / "data" / "orders.db"))
LOG = os.environ.get("LOG_PATH", str(BASE / "data" / "access.jsonl"))
BLOCKLIST = Path(os.environ.get("BLOCKLIST_PATH", str(BASE / "data" / "blocked_ips.txt")))

app = Flask(__name__)
app.secret_key = "change-me-123"


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


def init_db():
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB)
    con.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS orders;
        CREATE TABLE users (name TEXT PRIMARY KEY, password TEXT);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, owner TEXT, item TEXT);
        INSERT INTO users VALUES ('alice', 'sunshine'), ('bob', 'correct-horse-battery');
        INSERT INTO orders VALUES (1, 'alice', 'coffee'), (2, 'bob', 'laptop'), (3, 'alice', 'tea');
        """
    )
    con.commit()
    con.close()


def write_log(status):
    """One JSON object per line, so tools can read it. Never log passwords."""
    entry = {
        "ts": round(time.time(), 3),
        "ip": request.remote_addr,
        "method": request.method,
        "path": request.path,
        "query": " ".join(request.args.values()),
        "status": status,
        "event": g.get("event", "request"),
        "user": g.get("user", session.get("user", "")),
    }
    Path(LOG).parent.mkdir(parents=True, exist_ok=True)
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


@app.before_request
def block_listed_ips():
    if BLOCKLIST.exists() and request.remote_addr in BLOCKLIST.read_text().split():
        g.event = "blocked"
        abort(403)


@app.after_request
def log_request(response):
    write_log(response.status_code)
    return response


@app.teardown_appcontext
def close_db(_):
    con = g.pop("db", None)
    if con:
        con.close()


def current_user():
    if "user" not in session:
        abort(401)
    return session["user"]


@app.get("/healthz")
def healthz():
    return jsonify(ok=True)


@app.post("/login")
def login():
    name = request.form.get("username", "")
    password = request.form.get("password", "")
    g.user = name
    row = db().execute(
        #f"SELECT name FROM users WHERE name = '{name}' AND password = '{password}'"
        "SELECT name FROM users WHERE name = ? AND password = ?", (name, password)
    ).fetchone()
    if row is None:
        g.event = "login_failed"
        return jsonify(error="wrong username or password"), 401
    g.event = "login_ok"
    session["user"] = row["name"]
    return jsonify(user=row["name"])


@app.get("/orders")
def search_orders():
    user = current_user()
    text = request.args.get("q", "")
    rows = db().execute(
        #f"SELECT id, owner, item FROM orders WHERE owner = '{user}' AND item LIKE '%{text}%'"
        "SELECT id, owner, item FROM orders WHERE owner = ? AND item LIKE ?",
        (user, f"%{text}%"),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/orders/<int:order_id>")
def get_order(order_id):
    current_user()
    row = db().execute("SELECT id, owner, item FROM orders WHERE id = ?", (order_id,)).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
