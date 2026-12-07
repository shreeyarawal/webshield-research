import secrets
import sqlite3
import time
from collections import deque
from contextlib import closing
from getpass import getpass
from hmac import compare_digest
from pathlib import Path
from threading import Lock

import click
from flask import Flask, abort, redirect, render_template_string, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from detector import matched_rule

HOME = """
<h1>WebShield</h1>
<form action="/search"><label>Search <input name="q" maxlength="512"></label>
<button>Search</button></form>
<p><a href="/login">Sign in</a> · <a href="/dashboard">Dashboard</a></p>
"""

LOGIN = """
<h1>Sign in</h1>
<form method="post">
<input type="hidden" name="csrf" value="{{ token }}">
<label>Username <input name="username" required></label>
<label>Password <input name="password" type="password" required></label>
<button>Sign in</button>
</form>
"""

DASHBOARD = """
<h1>WebShield dashboard</h1>
<p>Signed in as {{ username }}</p>
<table>
<thead><tr><th>Control</th><th>Decision</th><th>Rule</th><th>Count</th></tr></thead>
<tbody>{% for control, decision, rule, count in rows %}
<tr><td>{{ control }}</td><td>{{ decision }}</td><td>{{ rule or '—' }}</td><td>{{ count }}</td></tr>
{% endfor %}</tbody></table>
<form action="/logout" method="post">
<input type="hidden" name="csrf" value="{{ token }}"><button>Sign out</button>
</form>
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    control TEXT NOT NULL,
    decision TEXT NOT NULL,
    rule TEXT NOT NULL DEFAULT ''
);
"""


def create_app(database=None, *, search_limit=120, window_seconds=60):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=16_384,
    )
    db_path = Path(database) if database else Path(app.instance_path) / "webshield.sqlite"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as db, db:
        db.executescript(SCHEMA)

    search_times = deque()
    rate_lock = Lock()
    dummy_hash = generate_password_hash(secrets.token_hex(32))

    def record(control, decision, rule=""):
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute(
                "INSERT INTO events (control, decision, rule) VALUES (?, ?, ?)",
                (control, decision, rule),
            )

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)
        return session["csrf"]

    def require_csrf():
        expected = session.get("csrf")
        submitted = request.form.get("csrf", "")
        if not expected or not submitted.isascii() or not compare_digest(expected, submitted):
            record("csrf", "blocked")
            abort(400, "Missing or invalid CSRF token.")

    @app.cli.command("add-user")
    @click.argument("username")
    def add_user(username):
        """Create a lab account using a password entered privately."""
        if not username.strip():
            raise click.ClickException("Enter a username.")
        password = getpass("Password: ")
        if len(password) < 12:
            raise click.ClickException("Use at least 12 characters.")
        try:
            with closing(sqlite3.connect(db_path)) as db, db:
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
        except sqlite3.IntegrityError as exc:
            raise click.ClickException("That username already exists.") from exc
        click.echo("Lab account created.")

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def home():
        return HOME

    @app.get("/search")
    def search():
        with rate_lock:
            now = time.monotonic()
            while search_times and search_times[0] <= now - window_seconds:
                search_times.popleft()
            limited = len(search_times) >= search_limit
            if not limited:
                search_times.append(now)
        if limited:
            record("rate-limit", "blocked")
            abort(429)

        query = request.args.get("q", "")
        if len(query) > 512:
            abort(400, "Search is limited to 512 characters.")
        rule = matched_rule(query)
        if rule == "sql-union-select":
            record("detector", "review", rule)
        elif rule:
            record("detector", "blocked", rule)
            abort(403, "The search was rejected by an input rule.")
        return render_template_string("<h1>Search</h1><p>{{ query }}</p>", query=query)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template_string(LOGIN, token=csrf_token())
        require_csrf()
        username = request.form.get("username", "")
        candidate = request.form.get("password", "")
        with closing(sqlite3.connect(db_path)) as db:
            user = db.execute(
                "SELECT password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
        valid = check_password_hash(user[0] if user else dummy_hash, candidate)
        if not user or not valid:
            record("login", "denied")
            abort(401, "Invalid credentials.")
        session.clear()
        session["username"] = username
        record("login", "allowed")
        return redirect("/dashboard")

    @app.get("/dashboard")
    def dashboard():
        if "username" not in session:
            record("access", "denied")
            abort(401)
        with closing(sqlite3.connect(db_path)) as db:
            rows = db.execute(
                "SELECT control, decision, rule, COUNT(*) FROM events "
                "GROUP BY control, decision, rule ORDER BY control, decision, rule"
            ).fetchall()
        return render_template_string(
            DASHBOARD, username=session["username"], rows=rows, token=csrf_token()
        )

    @app.post("/logout")
    def logout():
        require_csrf()
        session.clear()
        return redirect("/")

    return app
