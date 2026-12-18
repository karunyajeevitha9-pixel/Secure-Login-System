"""Input validation helpers (kept separate so they are easy to read and test)."""
import re

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
CODE_RE = re.compile(r"^\d{6}$")

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789", "1234567890", "qwertyuiop",
    "iloveyou123", "admin12345", "welcome123", "letmein123", "abc123456", "passw0rd123",
}


def valid_username(username):
    return bool(USERNAME_RE.match(username or ""))


def valid_email(email):
    return bool(email) and len(email) <= 254 and bool(EMAIL_RE.match(email))


def valid_totp_format(code):
    return bool(CODE_RE.match(code or ""))


def password_errors(password, username=""):
    """Return a list of problems. Empty list = password is OK."""
    errors = []
    if len(password) < 10:
        errors.append("Password must be at least 10 characters.")
    # bcrypt only reads the first 72 bytes, so we do not allow longer passwords.
    if len(password.encode("utf-8")) > 72:
        errors.append("Password is too long (maximum 72 bytes).")
    if not re.search(r"[a-z]", password):
        errors.append("Password needs a lowercase letter.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password needs an uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password needs a number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password needs a special character (like ! @ # $).")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("This password is too common.")
    if username and username.lower() in password.lower():
        errors.append("Password must not contain your username.")
    return errors
