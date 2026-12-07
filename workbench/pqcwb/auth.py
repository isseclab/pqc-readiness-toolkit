"""Passwords, sessions, CSRF and roles."""
import base64
import datetime as dt
import hashlib
import hmac
import secrets

from . import config
from .db import now

ROLES = ("viewer", "operator", "admin")          # increasing privilege
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
MAX_FAILED = 10                                  # lock the account after this many consecutive failures
MIN_PASSWORD = 12


def hash_password(password):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **SCRYPT)
    return "scrypt$%d$%d$%d$%s$%s" % (SCRYPT["n"], SCRYPT["r"], SCRYPT["p"],
                                       base64.b64encode(salt).decode(), base64.b64encode(h).decode())


def verify_password(password, stored):
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except (ValueError, AttributeError):
        return False


def password_problem(password, username=""):
    if len(password or "") < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if username and username.lower() in password.lower():
        return "Password must not contain the username."
    return None


def _h(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(con, user_id, ip="", ua=""):
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    t = now()
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=config.SESSION_HOURS)).isoformat(timespec="seconds")
    con.execute("INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, ip, "
                "user_agent) VALUES (?,?,?,?,?,?,?,?)", (_h(token), user_id, csrf, t, t, exp, ip, ua[:200]))
    con.execute("DELETE FROM sessions WHERE expires_at < ?", (t,))
    return token, csrf


def load_session(con, token):
    """Return (user, session) for a valid session token, sliding the idle timeout, or (None, None)."""
    if not token:
        return None, None
    s = con.execute("SELECT * FROM sessions WHERE id_hash=?", (_h(token),)).fetchone()
    if not s or s["expires_at"] < now():
        return None, None
    u = con.execute("SELECT * FROM users WHERE id=? AND disabled=0", (s["user_id"],)).fetchone()
    if not u:
        return None, None
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=config.SESSION_HOURS)).isoformat(timespec="seconds")
    con.execute("UPDATE sessions SET last_seen_at=?, expires_at=? WHERE id_hash=?", (now(), exp, _h(token)))
    return dict(u), dict(s)


def delete_session(con, token):
    con.execute("DELETE FROM sessions WHERE id_hash=?", (_h(token),))


def has_role(user, needed):
    return user is not None and ROLES.index(user["role"]) >= ROLES.index(needed)


def new_setup_token(con):
    """One-time token for creating the first admin; stored hashed."""
    from .db import set_setting
    token = secrets.token_urlsafe(24)
    set_setting(con, "setup_token_hash", _h(token))
    return token


def check_setup_token(con, token):
    from .db import get_setting
    stored = get_setting(con, "setup_token_hash")
    return bool(stored and token and hmac.compare_digest(stored, _h(token)))
