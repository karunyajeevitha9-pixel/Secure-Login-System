"""Run with:  python -m unittest discover -s tests -v"""
import os
import re
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pyotp
from app import create_app

GOOD_PW = "Str0ng!Passw0rd"


class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "test.db")
        self.app = create_app({"TESTING": True, "DATABASE": self.db_path,
                               "SECRET_KEY": "test-key", "BCRYPT_ROUNDS": 4})
        self.c = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    # ---- helpers
    def token(self, path):
        html = self.c.get(path).get_data(as_text=True)
        return re.search(r'name="_csrf" value="([^"]+)"', html).group(1)

    def register(self, username="alice", email="alice@example.com", pw=GOOD_PW):
        return self.c.post("/register", data={
            "_csrf": self.token("/register"), "username": username, "email": email,
            "password": pw, "confirm": pw})

    def login(self, username="alice", pw=GOOD_PW):
        return self.c.post("/login", data={
            "_csrf": self.token("/login"), "username": username, "password": pw})

    def logout(self):
        return self.c.post("/logout", data={"_csrf": self.token("/dashboard")})

    # ---- tests
    def test_password_is_hashed(self):
        self.register()
        row = sqlite3.connect(self.db_path).execute("SELECT password_hash FROM users").fetchone()
        self.assertTrue(row[0].startswith("$2b$"))
        self.assertNotIn(GOOD_PW, row[0])

    def test_registration_validation(self):
        for username, email, pw in [("ab", "a@b.com", GOOD_PW),                 # short username
                                    ("bad name!", "a@b.com", GOOD_PW),          # bad characters
                                    ("bob", "not-an-email", GOOD_PW),           # bad email
                                    ("bob", "bob@b.com", "short1!A"),           # short password
                                    ("bob", "bob@b.com", "alllowercase1!"),     # no uppercase
                                    ("bob", "bob@b.com", "Password123")]:       # no special char
            r = self.register(username, email, pw)
            self.assertEqual(r.status_code, 200, (username, email, pw))   # stays on form
        count = sqlite3.connect(self.db_path).execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertEqual(count, 0)

    def test_duplicate_user_rejected(self):
        self.register()
        self.register()
        count = sqlite3.connect(self.db_path).execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertEqual(count, 1)

    def test_login_logout_and_session(self):
        self.register()
        self.assertEqual(self.c.get("/dashboard").status_code, 302)    # not logged in
        r = self.login()
        self.assertEqual(r.status_code, 302)
        self.assertIn("HttpOnly", r.headers.get("Set-Cookie", ""))
        self.assertIn("SameSite=Lax", r.headers.get("Set-Cookie", ""))
        self.assertEqual(self.c.get("/dashboard").status_code, 200)
        self.logout()
        self.assertEqual(self.c.get("/dashboard").status_code, 302)    # logged out again

    def test_wrong_password_generic_message(self):
        self.register()
        r1 = self.login("alice", "Wrong!Passw0rd1")
        r2 = self.login("nobody", "Wrong!Passw0rd1")
        self.assertEqual(r1.status_code, 401)
        self.assertEqual(r2.status_code, 401)
        self.assertIn("Invalid username or password", r1.get_data(as_text=True))
        self.assertIn("Invalid username or password", r2.get_data(as_text=True))

    def test_sql_injection_does_not_work(self):
        self.register()
        for payload in ["' OR '1'='1", "alice'--", "admin' OR 1=1 --", "alice\" OR \"\"=\""]:
            self.assertEqual(self.login(payload, "x").status_code, 401)
            self.assertEqual(self.login("alice", payload).status_code, 401)
        # a password that LOOKS like SQL is just treated as normal text
        sqlpw = "' OR '1'='1' --Aa1"
        self.register("bob", "bob@example.com", sqlpw)
        self.assertEqual(self.login("bob", sqlpw).status_code, 302)
        self.logout()
        self.assertEqual(self.login("bob", "x").status_code, 401)

    def test_csrf_required(self):
        self.assertEqual(self.c.post("/login", data={"username": "a", "password": "b"}).status_code, 400)
        self.register()
        self.login()
        self.assertEqual(self.c.post("/logout").status_code, 400)

    def test_account_lockout(self):
        self.register()
        for _ in range(5):
            self.login("alice", "Wrong!Passw0rd1")
        self.assertEqual(self.login("alice", GOOD_PW).status_code, 429)   # correct pw, still locked

    def test_security_headers(self):
        h = self.c.get("/login").headers
        for name in ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]:
            self.assertIn(name, h)

    def test_two_factor_flow(self):
        self.register()
        self.login()
        self.c.get("/2fa/setup")
        with self.c.session_transaction() as s:
            secret = s["pending_totp"]
        totp = pyotp.TOTP(secret)
        # wrong code does not enable 2FA
        self.c.post("/2fa/setup", data={"_csrf": self.token("/2fa/setup"), "code": "000000"})
        self.assertEqual(sqlite3.connect(self.db_path).execute(
            "SELECT totp_enabled FROM users").fetchone()[0], 0)
        # right code enables it
        self.c.post("/2fa/setup", data={"_csrf": self.token("/2fa/setup"), "code": totp.now()})
        self.assertEqual(sqlite3.connect(self.db_path).execute(
            "SELECT totp_enabled FROM users").fetchone()[0], 1)
        self.logout()

        # password alone is not enough now
        r = self.login()
        self.assertEqual(r.status_code, 302)
        self.assertIn("/2fa/verify", r.headers["Location"])
        self.assertEqual(self.c.get("/dashboard").status_code, 302)
        # wrong code
        r = self.c.post("/2fa/verify", data={"_csrf": self.token("/2fa/verify"), "code": "123456"})
        self.assertEqual(r.status_code, 401)
        # right code
        code = totp.now()
        r = self.c.post("/2fa/verify", data={"_csrf": self.token("/2fa/verify"), "code": code})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/dashboard").status_code, 200)
        self.logout()

        # the same code cannot be used twice (replay protection)
        self.login()
        r = self.c.post("/2fa/verify", data={"_csrf": self.token("/2fa/verify"), "code": code})
        self.assertEqual(r.status_code, 401)


if __name__ == "__main__":
    unittest.main()
