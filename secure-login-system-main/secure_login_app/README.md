# Secure Login System (Flask)

A simple web app with user registration, login, sessions, logout and optional Two-Factor Authentication (2FA).
It is built to show common security practices in an easy way.

## Features
| Requirement | How it is done |
|---|---|
| Hashed passwords | **bcrypt** (cost 12). Plain passwords are never saved. |
| Input validation | Username, email and password are checked on the server (`security.py`). |
| SQL injection protection | Every query uses `?` placeholders (parameterized queries). |
| Session management | Signed cookie, `HttpOnly`, `SameSite=Lax`, 15-minute idle timeout, session reset on login, **Logout** button. |
| 2FA (optional) | TOTP codes (Google Authenticator / Microsoft Authenticator). QR code setup. Each code works only once. |

### Extra protections
- **CSRF protection** on every form (hidden token).
- **Account lockout**: 5 wrong passwords = locked for 5 minutes.
- **Same error message** for wrong username or wrong password ("Invalid username or password"), and same response time.
- **Security headers**: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, no-store cache.
- **XSS protection**: Jinja2 auto-escapes all output.
- **Activity log**: the dashboard shows recent login events.
- Secret key is created automatically and stored in `instance/secret_key` (or use the `SECRET_KEY` environment variable).

## How to run
```
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

Steps to try: Register -> Log in -> Dashboard -> **Enable 2FA** (scan QR with your phone) -> Logout -> Log in again (it asks for the 6-digit code).

## Run the tests
```
python -m unittest discover -s tests -v
```
The tests check: hashed passwords, validation, SQL injection payloads, login/logout, CSRF, lockout, security headers and the full 2FA flow.

## Project structure
```
app.py              main Flask app (routes + security logic)
security.py         validation rules
templates/          HTML pages (Jinja2)
static/style.css    styling
tests/test_app.py   automated tests
instance/           database and secret key are created here (do not share)
```

## How the main parts work (simple)
1. **Register**: the server checks the input, hashes the password with bcrypt, and saves only the hash.
2. **Login**: the server finds the user with a parameterized query and compares the password with the hash using `bcrypt.checkpw`.
3. **Session**: after login the old session is cleared and a new one is made. It expires after 15 minutes of no activity.
4. **2FA**: when enabled, a correct password is not enough. The user must also give a valid 6-digit code from the app.
5. **Logout**: clears the session. It uses POST with a CSRF token so other websites cannot log you out.

## Before using in real life
This is a learning project. For a real website you should also:
- Use **HTTPS** and set `SESSION_COOKIE_SECURE=1`.
- Use a production server (gunicorn / waitress), not `python app.py`.
- Add IP-based rate limiting, email verification and password reset.
- Encrypt the 2FA secrets in the database and give users backup codes.
- Use a stronger database (PostgreSQL) and keep logs safe.
