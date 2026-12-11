"""API tokens for agents (the MCP endpoint). Read-only: a token acts as a viewer.

A token is shown once when created; only its SHA-256 hash is stored. It stops working when revoked, when it
expires, or when the admin who created it is disabled or deleted.
"""
import datetime as dt
import hashlib
import hmac
import secrets

from . import db

PREFIX = "pqcwb_"
SCOPE = "mcp:read"


def _h(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create(con, name, user, days=None):
    token = PREFIX + secrets.token_urlsafe(32)
    expires = None
    if days:
        expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=int(days))).isoformat(timespec="seconds")
    tid = con.execute("INSERT INTO api_tokens (name, token_hash, scope, created_by, created_at, token_prefix, "
                      "expires_at) VALUES (?,?,?,?,?,?,?)",
                      (name, _h(token), SCOPE, user["id"], db.now(), token[:len(PREFIX) + 6], expires)).lastrowid
    return tid, token


def verify(con, token):
    """Return (token_row, acting_user) for a valid token, else (None, None)."""
    if not token or not token.startswith(PREFIX) or len(token) > 200:
        return None, None
    r = con.execute("SELECT t.*, u.username AS owner, u.disabled AS owner_disabled FROM api_tokens t "
                    "LEFT JOIN users u ON u.id = t.created_by WHERE t.token_hash=?", (_h(token),)).fetchone()
    if not r or not hmac.compare_digest(r["token_hash"], _h(token)):
        return None, None
    if r["revoked"] or r["scope"] != SCOPE or r["owner"] is None or r["owner_disabled"]:
        return None, None
    if r["expires_at"] and r["expires_at"] < db.now():
        return None, None
    last = r["last_used_at"] or ""
    if last[:16] != db.now()[:16]:                 # at most one write a minute
        con.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (db.now(), r["id"]))
    user = {"id": r["created_by"], "username": f"token:{r['name']}", "role": "viewer"}
    return dict(r), user


def listing(con):
    out = []
    for r in con.execute("SELECT t.id, t.name, t.token_prefix, t.created_at, t.last_used_at, t.expires_at, "
                         "t.revoked, u.username AS created_by FROM api_tokens t LEFT JOIN users u "
                         "ON u.id = t.created_by WHERE t.scope=? ORDER BY t.id DESC", (SCOPE,)):
        d = dict(r)
        d["state"] = ("revoked" if d["revoked"] else
                      "expired" if d["expires_at"] and d["expires_at"] < db.now() else "active")
        out.append(d)
    return out
