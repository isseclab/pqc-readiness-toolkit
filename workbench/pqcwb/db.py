"""SQLite access and schema migrations."""
import datetime as dt
import glob
import json
import os
import re
import sqlite3

from . import config


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def connect(path=None):
    con = sqlite3.connect(path or config.DB_PATH, timeout=30, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=30000")
    return con


def migrate(con):
    """Apply migrations/NNN_*.sql above the current schema version. Returns the new version."""
    has = con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'").fetchone()
    current = con.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] if has else 0
    for path in sorted(glob.glob(os.path.join(config.MIGRATIONS, "*.sql"))):
        m = re.match(r"(\d+)_", os.path.basename(path))
        if not m or int(m.group(1)) <= (current or 0):
            continue
        with open(path, encoding="utf-8") as fh:
            sql = fh.read()
        con.execute("BEGIN")
        try:
            for stmt in _split(sql):
                con.execute(stmt)
            if int(m.group(1)) > 1:
                con.execute("INSERT INTO schema_version (version) VALUES (?)", (int(m.group(1)),))
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
        current = int(m.group(1))
    return current


def _split(sql):
    """Split a migration file into statements (no semicolons inside our string literals)."""
    stmts, buf = [], []
    for line in sql.splitlines():
        if line.strip().startswith("--"):
            continue
        buf.append(line)
        if line.rstrip().endswith(";"):
            s = "\n".join(buf).strip()
            if s and s != ";":
                stmts.append(s)
            buf = []
    if "".join(buf).strip():
        stmts.append("\n".join(buf))
    return [s for s in stmts if not s.upper().startswith("PRAGMA")]


def get_setting(con, key, default=None):
    r = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def set_setting(con, key, value):
    con.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value))


def audit(con, action, user=None, obj=None, detail=None, ip=None):
    con.execute("INSERT INTO audit_log (at, user_id, username, action, object, detail, ip) VALUES (?,?,?,?,?,?,?)",
                (now(), user["id"] if user else None, user["username"] if user else None, action, obj,
                 json.dumps(detail) if isinstance(detail, (dict, list)) else detail, ip))


def row(r):
    return dict(r) if r is not None else None


def rows(rs):
    return [dict(r) for r in rs]
