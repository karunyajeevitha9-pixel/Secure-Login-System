"""Secure Login System (Flask).

Features: bcrypt hashed passwords, input validation, SQL injection protection
(parameterized queries), sessions + logout, CSRF protection, account lockout,
security headers, and optional 2FA (TOTP, works with Google Authenticator).
"""
import base64
import hmac
import io
import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
import pyotp
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)

import security

try:
    import qrcode
except ImportError:          # QR code is optional: we show the secret key instead
    qrcode = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT NOT NULL,
    totp_secret     TEXT,
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    last_totp       TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    event      TEXT NOT NULL,
    ip         TEXT,
    created_at TEXT NOT NULL
);
"""


def _load_secret_key(instance_path):
    """Use SECRET_KEY from the environment, or create one and keep it in a file."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(instance_path, "secret_key")
    if os.path.exists(path):
        with open(path) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key)
    return key


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    app.config.update(
        DATABASE=os.path.join(app.instance_path, "users.db"),
        BCRYPT_ROUNDS=12,
        MAX_FAILED_ATTEMPTS=5,
        LOCK_SECONDS=300,
        SESSION_COOKIE_HTTPONLY=True,          # JavaScript cannot read the cookie
        SESSION_COOKIE_SAMESITE="Lax",         # helps against CSRF
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),   # auto logout when idle
        ISSUER="SecureLoginDemo",
    )
    if test_config:
        app.config.update(test_config)
    app.secret_key = app.config.get("SECRET_KEY") or _load_secret_key(app.instance_path)

    # A fake hash. We compare against it when the user does not exist, so that
    # the response time is the same (stops "username guessing" by timing).
    dummy_hash = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(app.config["BCRYPT_ROUNDS"]))

    # ------------------------------------------------------------------ database
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    with app.app_context():
        get_db().executescript(SCHEMA)
        get_db().commit()

    def now_iso():
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    def log_event(user_id, event):
        db = get_db()
        db.execute("INSERT INTO events (user_id, event, ip, created_at) VALUES (?, ?, ?, ?)",
                   (user_id, event, request.remote_addr, now_iso()))
        db.commit()

    def get_user_by_name(username):
        # "?" placeholder = parameterized query -> SQL injection is not possible
        return get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def get_user_by_id(user_id):
        return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    # ------------------------------------------------------------------ CSRF
    def csrf_token():
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_hex(32)
        return session["_csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            sent = request.form.get("_csrf", "").encode()
            real = session.get("_csrf", "").encode()
            if not real or not hmac.compare_digest(sent, real):
                abort(400, "Invalid or missing CSRF token.")

    # ------------------------------------------------------------------ headers
    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; form-action 'self'; frame-ancestors 'none'")
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------------ helpers
    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Please log in first.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def hash_password(password):
        return bcrypt.hashpw(password.encode("utf-8"),
                             bcrypt.gensalt(app.config["BCRYPT_ROUNDS"])).decode("utf-8")

    def register_failure(user):
        """Count a failed attempt. Lock the account after too many."""
        attempts = user["failed_attempts"] + 1
        locked_until = 0
        if attempts >= app.config["MAX_FAILED_ATTEMPTS"]:
            locked_until = time.time() + app.config["LOCK_SECONDS"]
            attempts = 0
            log_event(user["id"], "account locked (too many failed attempts)")
        db = get_db()
        db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                   (attempts, locked_until, user["id"]))
        db.commit()

    def complete_login(user):
        session.clear()                       # new session = no session fixation
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session.permanent = True
        db = get_db()
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
                   (user["id"],))
        db.commit()
        log_event(user["id"], "login success")

    def qr_data_uri(uri):
        if qrcode is None:
            return None
        buf = io.BytesIO()
        qrcode.make(uri).save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

    # ------------------------------------------------------------------ routes
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if session.get("user_id") else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm", "")

            errors = []
            if not security.valid_username(username):
                errors.append("Username must be 3-30 characters: letters, numbers or underscore.")
            if not security.valid_email(email):
                errors.append("Please enter a valid email address.")
            errors += security.password_errors(password, username)
            if password != confirm:
                errors.append("Passwords do not match.")

            if not errors:
                try:
                    db = get_db()
                    cur = db.execute(
                        "INSERT INTO users (username, email, password_hash, created_at) "
                        "VALUES (?, ?, ?, ?)",
                        (username, email, hash_password(password), now_iso()))
                    db.commit()
                    log_event(cur.lastrowid, "registered")
                    flash("Account created. You can log in now.", "success")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    errors.append("That username or email is already registered.")
            for e in errors:
                flash(e, "error")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()[:30]
            password = request.form.get("password", "")[:200]
            user = get_user_by_name(username) if security.valid_username(username) else None

            if user and user["locked_until"] > time.time():
                minutes = int((user["locked_until"] - time.time()) // 60) + 1
                flash(f"Too many failed attempts. Try again in about {minutes} minute(s).", "error")
                return render_template("login.html"), 429

            stored = user["password_hash"].encode() if user else dummy_hash
            ok = bcrypt.checkpw(password.encode("utf-8"), stored) and user is not None

            if not ok:
                if user:
                    log_event(user["id"], "login failed (wrong password)")
                    register_failure(user)
                flash("Invalid username or password.", "error")   # same message always
                return render_template("login.html"), 401

            if user["totp_enabled"]:
                session.clear()
                session["pre2fa"] = {"uid": user["id"], "ts": time.time(), "tries": 0}
                return redirect(url_for("verify_2fa"))

            complete_login(user)
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.route("/2fa/verify", methods=["GET", "POST"])
    def verify_2fa():
        pre = session.get("pre2fa")
        if not pre or time.time() - pre["ts"] > 300:
            session.pop("pre2fa", None)
            flash("Please log in again.", "error")
            return redirect(url_for("login"))

        if request.method == "POST":
            user = get_user_by_id(pre["uid"])
            code = request.form.get("code", "").strip().replace(" ", "")
            pre["tries"] += 1
            session["pre2fa"] = pre

            if user["locked_until"] > time.time() or pre["tries"] > app.config["MAX_FAILED_ATTEMPTS"]:
                session.clear()
                flash("Too many attempts. Please log in again later.", "error")
                return redirect(url_for("login"))

            good = (security.valid_totp_format(code)
                    and code != user["last_totp"]            # a code can be used only once
                    and pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1))
            if good:
                db = get_db()
                db.execute("UPDATE users SET last_totp = ? WHERE id = ?", (code, user["id"]))
                db.commit()
                complete_login(user)
                return redirect(url_for("dashboard"))

            log_event(user["id"], "2FA failed")
            register_failure(user)
            flash("Invalid or already used code.", "error")
            return render_template("verify_2fa.html"), 401
        return render_template("verify_2fa.html")

    @app.route("/dashboard")
    @login_required
    def dashboard():
        user = get_user_by_id(session["user_id"])
        if user is None:                       # account was deleted
            session.clear()
            return redirect(url_for("login"))
        events = get_db().execute(
            "SELECT event, ip, created_at FROM events WHERE user_id = ? "
            "ORDER BY id DESC LIMIT 5", (user["id"],)).fetchall()
        return render_template("dashboard.html", user=user, events=events)

    @app.route("/2fa/setup", methods=["GET", "POST"])
    @login_required
    def setup_2fa():
        user = get_user_by_id(session["user_id"])
        if user["totp_enabled"]:
            flash("2FA is already enabled.", "success")
            return redirect(url_for("dashboard"))

        secret = session.get("pending_totp")
        if not secret:
            secret = pyotp.random_base32()
            session["pending_totp"] = secret

        if request.method == "POST":
            code = request.form.get("code", "").strip().replace(" ", "")
            if security.valid_totp_format(code) and pyotp.TOTP(secret).verify(code, valid_window=1):
                db = get_db()
                db.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?",
                           (secret, user["id"]))
                db.commit()
                session.pop("pending_totp", None)
                log_event(user["id"], "2FA enabled")
                flash("Two-factor authentication is now ON.", "success")
                return redirect(url_for("dashboard"))
            flash("That code is not correct. Try again.", "error")

        uri = pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name=app.config["ISSUER"])
        return render_template("setup_2fa.html", secret=secret, qr=qr_data_uri(uri))

    @app.route("/2fa/disable", methods=["POST"])
    @login_required
    def disable_2fa():
        user = get_user_by_id(session["user_id"])
        password = request.form.get("password", "")[:200]
        if bcrypt.checkpw(password.encode("utf-8"), user["password_hash"].encode()):
            db = get_db()
            db.execute("UPDATE users SET totp_secret = NULL, totp_enabled = 0, last_totp = NULL "
                       "WHERE id = ?", (user["id"],))
            db.commit()
            log_event(user["id"], "2FA disabled")
            flash("Two-factor authentication is now OFF.", "success")
        else:
            flash("Wrong password. 2FA was not changed.", "error")
        return redirect(url_for("dashboard"))

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        log_event(session["user_id"], "logout")
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(405)
    def client_error(e):
        return render_template("error.html", error=e), e.code

    return app


if __name__ == "__main__":
    # debug is OFF on purpose. For real use run behind HTTPS and set SESSION_COOKIE_SECURE=1
    create_app().run(host="127.0.0.1", port=5000, debug=False)
