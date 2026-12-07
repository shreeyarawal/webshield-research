import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from werkzeug.security import generate_password_hash

from app import create_app


class AppTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.database = Path(folder.name) / "test.sqlite"
        self.client = create_app(self.database, search_limit=2).test_client()

    def test_home_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_search_escapes_text(self):
        response = self.client.get("/search", query_string={"q": "A < B & notes"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"A &lt; B &amp; notes", response.data)

    def test_rate_limit_records_block(self):
        self.assertEqual(self.client.get("/search").status_code, 200)
        self.assertEqual(self.client.get("/search").status_code, 200)
        self.assertEqual(self.client.get("/search").status_code, 429)
        with closing(sqlite3.connect(self.database)) as db, db:
            self.assertEqual(
                db.execute("SELECT control, decision FROM events").fetchall(),
                [("rate-limit", "blocked")],
            )

    def test_legitimate_search_match_is_logged_for_review(self):
        query = "credit union select savings account"
        response = self.client.get("/search", query_string={"q": query})
        self.assertEqual(response.status_code, 200)
        self.assertIn(query.encode(), response.data)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(
                db.execute("SELECT control, decision, rule FROM events").fetchall(),
                [("detector", "review", "sql-union-select")],
            )

    def test_dashboard_requires_login(self):
        self.assertEqual(self.client.get("/dashboard").status_code, 401)

    def test_login_requires_csrf(self):
        self.assertEqual(self.client.post("/login").status_code, 400)

    def test_login_and_logout(self):
        password = "a test-only long password"
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO users VALUES (?, ?)", ("lab", generate_password_hash(password)))
        form = self.client.get("/login").get_data(as_text=True)
        token = re.search(r'name="csrf" value="([^"]+)"', form)[1]
        result = self.client.post(
            "/login", data={"username": "lab", "password": password, "csrf": token}
        )
        self.assertEqual(result.status_code, 302)
        dashboard = self.client.get("/dashboard")
        self.assertIn(b"Signed in as lab", dashboard.data)
        self.assertIn(b"allowed", dashboard.data)
        token = re.search(r'name="csrf" value="([^"]+)"', dashboard.get_data(as_text=True))[1]
        self.assertEqual(self.client.post("/logout", data={"csrf": token}).status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 401)
