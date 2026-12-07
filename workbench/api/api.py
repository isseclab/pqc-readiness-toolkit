#!/usr/bin/env python3
"""PQC Workbench API: a single CGI script run by nginx through fcgiwrap, one process per request.

All responses are JSON except run logs (text) and run reports (sandboxed HTML).
State-changing requests need a valid session, the role for the action, a JSON body and the
session's CSRF token in the X-CSRF-Token header.
"""
import collections
import datetime as dt
import json
import os
import re
import sys
import traceback
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqcwb import VERSION, auth, config, db, scope, targets  # noqa: E402

COOKIE = "pqcwb_session"
CATEGORIES = ["ssh_server", "ssh_client", "tls_server", "tls_client", "ike_gateway"]
STATUSES = ["ready", "partial", "not_ready", "error"]
MAX_BODY = 5 * 1024 * 1024


class HTTPError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


STATUS_TEXT = {200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 401: "Unauthorized",
               403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
               413: "Payload Too Large", 415: "Unsupported Media Type", 500: "Internal Server Error"}


class Request:
    def __init__(self):
        e = os.environ
        self.method = e.get("REQUEST_METHOD", "GET").upper()
        uri = e.get("REQUEST_URI", "/")
        parsed = urllib.parse.urlsplit(uri)
        self.path = re.sub(r"^/api", "", parsed.path).rstrip("/") or "/"
        self.query = {k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        self.ip = e.get("REMOTE_ADDR", "")
        self.ua = e.get("HTTP_USER_AGENT", "")
        self.csrf = e.get("HTTP_X_CSRF_TOKEN", "")
        self.ctype = e.get("CONTENT_TYPE", "")
        cookies = {}
        for part in e.get("HTTP_COOKIE", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k] = v
        self.token = cookies.get(COOKIE, "")
        self._body = None
        self.user = self.session = None
        self.set_cookie = None

    def json(self):
        if self._body is None:
            n = int(os.environ.get("CONTENT_LENGTH") or 0)
            if n > MAX_BODY:
                raise HTTPError(413, "Request too large.")
            if n and not self.ctype.startswith("application/json"):
                raise HTTPError(415, "Send JSON (Content-Type: application/json).")
            raw = sys.stdin.buffer.read(n) if n else b""
            try:
                self._body = json.loads(raw or b"{}")
            except ValueError:
                raise HTTPError(400, "Invalid JSON.")
            if not isinstance(self._body, dict):
                raise HTTPError(400, "Expected a JSON object.")
        return self._body


def send(status, body, ctype="application/json; charset=utf-8", extra=None):
    out = sys.stdout.buffer
    headers = [f"Status: {status} {STATUS_TEXT.get(status, '')}", f"Content-Type: {ctype}",
               "Cache-Control: no-store", "X-Content-Type-Options: nosniff"]
    headers += extra or []
    data = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body, default=str)).encode()
    out.write(("\r\n".join(headers) + "\r\n\r\n").encode() + data)
    out.flush()


# ------------------------------------------------------------------ routing
ROUTES = []


def route(method, pattern, role=None, csrf=True):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), role, csrf, fn))
        return fn
    return deco


def dispatch(con, req):
    allowed = False
    for method, rx, role, needs_csrf, fn in ROUTES:
        m = rx.match(req.path)
        if not m:
            continue
        allowed = True
        if method != req.method:
            continue
        if role:
            req.user, req.session = auth.load_session(con, req.token)
            if not req.user:
                raise HTTPError(401, "Please sign in.")
            if not auth.has_role(req.user, role):
                raise HTTPError(403, f"This needs the {role} role.")
            if req.method != "GET" and needs_csrf and req.csrf != req.session["csrf_token"]:
                raise HTTPError(403, "Missing or invalid CSRF token. Reload the page.")
        return fn(con, req, *[int(g) if g.isdigit() else g for g in m.groups()])
    raise HTTPError(405 if allowed else 404, "Method not allowed." if allowed else "Not found.")


def session_cookie(token, max_age):
    return (f"Set-Cookie: {COOKIE}={token}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict")


def jload(s, default):
    try:
        return json.loads(s) if s else default
    except ValueError:
        return default


# ------------------------------------------------------------ setup & auth
@route("GET", r"/setup/status")
def setup_status(con, req):
    n = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return {"needs_setup": n == 0, "version": VERSION,
            "org_name": db.get_setting(con, "org_name", "")}


@route("POST", r"/setup")
def setup(con, req):
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        raise HTTPError(409, "Setup has already been completed.")
    b = req.json()
    if not auth.check_setup_token(con, b.get("token", "")):
        raise HTTPError(403, "Invalid setup token. Use the link printed in the container log.")
    username = (b.get("username") or "").strip()
    if not re.match(r"^[A-Za-z0-9._@-]{2,64}$", username):
        raise HTTPError(400, "Username: 2-64 letters, digits, '.', '_', '-' or '@'.")
    problem = auth.password_problem(b.get("password", ""), username)
    if problem:
        raise HTTPError(400, problem)
    uid = con.execute("INSERT INTO users (username, display_name, password_hash, role, created_at) "
                      "VALUES (?,?,?,?,?)", (username, b.get("display_name") or username,
                                             auth.hash_password(b["password"]), "admin", db.now())).lastrowid
    db.set_setting(con, "setup_token_hash", "")
    if b.get("org_name"):
        db.set_setting(con, "org_name", str(b["org_name"])[:120])
    user = {"id": uid, "username": username}
    db.audit(con, "setup.admin_created", user, f"user:{uid}", ip=req.ip)
    token, csrf = auth.create_session(con, uid, req.ip, req.ua)
    req.set_cookie = session_cookie(token, config.SESSION_HOURS * 3600)
    return {"ok": True, "csrf": csrf}


@route("POST", r"/login")
def login(con, req):
    b = req.json()
    u = con.execute("SELECT * FROM users WHERE username=?", ((b.get("username") or "").strip(),)).fetchone()
    if not u or u["disabled"] or u["failed_logins"] >= auth.MAX_FAILED or \
            not auth.verify_password(b.get("password", ""), u["password_hash"] or ""):
        if u and not u["disabled"]:
            con.execute("UPDATE users SET failed_logins = failed_logins + 1 WHERE id=?", (u["id"],))
            if u["failed_logins"] + 1 == auth.MAX_FAILED:
                db.audit(con, "user.locked", dict(u), f"user:{u['id']}", "too many failed sign-ins", req.ip)
        db.audit(con, "login.failed", None, None, {"username": (b.get("username") or "")[:64]}, req.ip)
        if u and u["failed_logins"] + 1 >= auth.MAX_FAILED:
            raise HTTPError(401, "Account locked after too many failed sign-ins. An admin can unlock it.")
        raise HTTPError(401, "Wrong username or password.")
    con.execute("UPDATE users SET failed_logins=0, last_login_at=? WHERE id=?", (db.now(), u["id"]))
    token, csrf = auth.create_session(con, u["id"], req.ip, req.ua)
    db.audit(con, "login", dict(u), ip=req.ip)
    req.set_cookie = session_cookie(token, config.SESSION_HOURS * 3600)
    return {"ok": True, "csrf": csrf}


@route("POST", r"/logout", role="viewer")
def logout(con, req):
    auth.delete_session(con, req.token)
    req.set_cookie = session_cookie("", 0)
    return {"ok": True}


@route("GET", r"/me", role="viewer")
def me(con, req):
    u = req.user
    return {"id": u["id"], "username": u["username"], "display_name": u["display_name"], "role": u["role"],
            "csrf": req.session["csrf_token"], "version": VERSION,
            "org_name": db.get_setting(con, "org_name", ""),
            "public_ack": db.get_setting(con, "public_ack", "0") == "1"}


@route("POST", r"/me/password", role="viewer")
def change_password(con, req):
    b = req.json()
    if not auth.verify_password(b.get("current", ""), req.user["password_hash"] or ""):
        raise HTTPError(400, "Current password is wrong.")
    problem = auth.password_problem(b.get("new", ""), req.user["username"])
    if problem:
        raise HTTPError(400, problem)
    con.execute("UPDATE users SET password_hash=? WHERE id=?", (auth.hash_password(b["new"]), req.user["id"]))
    con.execute("DELETE FROM sessions WHERE user_id=? AND id_hash != ?",
                (req.user["id"], req.session["id_hash"]))
    db.audit(con, "user.password_changed", req.user, f"user:{req.user['id']}", ip=req.ip)
    return {"ok": True}


# -------------------------------------------------------------------- users
@route("GET", r"/users", role="admin")
def users_list(con, req):
    return {"users": db.rows(con.execute(
        "SELECT id, username, display_name, role, disabled, failed_logins >= ? AS locked, created_at, "
        "last_login_at FROM users ORDER BY username", (auth.MAX_FAILED,)))}


@route("POST", r"/users", role="admin")
def users_create(con, req):
    b = req.json()
    username = (b.get("username") or "").strip()
    if not re.match(r"^[A-Za-z0-9._@-]{2,64}$", username):
        raise HTTPError(400, "Username: 2-64 letters, digits, '.', '_', '-' or '@'.")
    if b.get("role") not in auth.ROLES:
        raise HTTPError(400, "Role must be admin, operator or viewer.")
    problem = auth.password_problem(b.get("password", ""), username)
    if problem:
        raise HTTPError(400, problem)
    if con.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        raise HTTPError(409, "That username exists.")
    uid = con.execute("INSERT INTO users (username, display_name, password_hash, role, created_at) "
                      "VALUES (?,?,?,?,?)", (username, b.get("display_name") or username,
                                             auth.hash_password(b["password"]), b["role"], db.now())).lastrowid
    db.audit(con, "user.created", req.user, f"user:{uid}", {"username": username, "role": b["role"]}, req.ip)
    return {"id": uid}


@route("PATCH", r"/users/(\d+)", role="admin")
def users_update(con, req, uid):
    b = req.json()
    u = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        raise HTTPError(404, "No such user.")
    changes = {}
    if "role" in b:
        if b["role"] not in auth.ROLES:
            raise HTTPError(400, "Invalid role.")
        changes["role"] = b["role"]
    if "disabled" in b:
        changes["disabled"] = 1 if b["disabled"] else 0
    if b.get("unlock"):
        changes["failed_logins"] = 0
    if b.get("password"):
        problem = auth.password_problem(b["password"], u["username"])
        if problem:
            raise HTTPError(400, problem)
        changes["password_hash"] = auth.hash_password(b["password"])
    if uid == req.user["id"] and (changes.get("role", "admin") != "admin" or changes.get("disabled")):
        raise HTTPError(400, "You can't demote or disable your own account.")
    if changes.get("role", "admin") != "admin" or changes.get("disabled"):
        admins = con.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id != ?",
                             (uid,)).fetchone()[0]
        if u["role"] == "admin" and admins == 0:
            raise HTTPError(400, "There must be at least one active admin.")
    if changes:
        con.execute("UPDATE users SET " + ", ".join(f"{k}=?" for k in changes) + " WHERE id=?",
                    (*changes.values(), uid))
        if changes.get("disabled") or "password_hash" in changes:
            con.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        db.audit(con, "user.updated", req.user, f"user:{uid}",
                 {**{k: v for k, v in changes.items() if k != "password_hash"},
                  **({"password": "reset"} if "password_hash" in changes else {})}, req.ip)
    return {"ok": True}


# ------------------------------------------------------------- target lists
def list_out(con, r, with_targets=False):
    d = dict(r)
    d["tags"] = jload(d["tags"], [])
    d["options"] = jload(d["options"], {})
    d["target_count"] = con.execute("SELECT COUNT(*) FROM targets WHERE list_id=?", (r["id"],)).fetchone()[0]
    last = con.execute("SELECT id, state, finished_at, summary FROM runs WHERE list_id=? ORDER BY id DESC LIMIT 1",
                       (r["id"],)).fetchone()
    d["last_run"] = dict(last) if last else None
    if d["last_run"]:
        d["last_run"]["summary"] = jload(d["last_run"]["summary"], {})
    if with_targets:
        ts = db.rows(con.execute("SELECT value, sni, protocol FROM targets WHERE list_id=? ORDER BY id", (r["id"],)))
        if any(t["sni"] or t["protocol"] for t in ts):
            lines = ["url,sni,protocol"] + [f"{t['value']},{t['sni'] or ''},{t['protocol'] or ''}" for t in ts]
        else:
            lines = [t["value"] for t in ts]
        d["targets_text"] = "\n".join(lines)
    return d


def save_list(con, req, list_id=None):
    b = req.json()
    name = (b.get("name") or "").strip()
    if not 1 <= len(name) <= 80:
        raise HTTPError(400, "Name: 1-80 characters.")
    scanner = b.get("scanner")
    if list_id:
        scanner = con.execute("SELECT scanner FROM target_lists WHERE id=?", (list_id,)).fetchone()["scanner"]
    if scanner not in ("ssh", "tls", "ike"):
        raise HTTPError(400, "Scanner must be ssh, tls or ike.")
    items, _ = targets.parse_text(scanner, b.get("targets_text", ""))
    good, errors = targets.validate(scanner, items)
    if errors:
        raise HTTPError(400, "Some targets aren't valid:\n" + "\n".join(errors[:20]))
    if not good:
        raise HTTPError(400, "Add at least one target.")
    tags = [str(t).strip()[:40] for t in (b.get("tags") or []) if str(t).strip()][:20]
    options = {k: v for k, v in (b.get("options") or {}).items()
               if k in ("workers", "timeout", "retries", "pq_only", "full", "no_weak", "no_ikev1")}
    dup = con.execute("SELECT id FROM target_lists WHERE name=? AND id != ?", (name, list_id or 0)).fetchone()
    if dup:
        raise HTTPError(409, "A list with that name exists.")
    t = db.now()
    con.execute("BEGIN")
    if list_id:
        con.execute("UPDATE target_lists SET name=?, description=?, tags=?, options=?, updated_at=? WHERE id=?",
                    (name, b.get("description", ""), json.dumps(tags), json.dumps(options), t, list_id))
        con.execute("DELETE FROM targets WHERE list_id=?", (list_id,))
    else:
        list_id = con.execute("INSERT INTO target_lists (name, scanner, description, tags, options, created_at, "
                              "updated_at) VALUES (?,?,?,?,?,?,?)",
                              (name, scanner, b.get("description", ""), json.dumps(tags), json.dumps(options),
                               t, t)).lastrowid
    con.executemany("INSERT INTO targets (list_id, value, sni, protocol) VALUES (?,?,?,?)",
                    [(list_id, g["value"], g.get("sni"), g.get("protocol")) for g in good])
    con.execute("COMMIT")
    db.audit(con, "list.saved", req.user, f"list:{list_id}", {"name": name, "targets": len(good)}, req.ip)
    warnings = []
    if db.get_setting(con, "public_ack", "0") != "1":
        hosts = []
        for g in good[:200]:
            try:
                hosts += [c["host"] for c in targets.expand(scanner, g["value"], g.get("sni"), g.get("protocol"))][:5]
            except ValueError:
                pass
        public = scope.classify_text(list(dict.fromkeys(hosts))[:200])
        if public:
            warnings.append(f"{len(public)} target(s) are or resolve to public addresses (e.g. {public[0]}). "
                            "They'll be skipped until an admin acknowledges public assessment in Settings.")
    return {"id": list_id, "targets": len(good), "warnings": warnings}


@route("GET", r"/lists", role="viewer")
def lists(con, req):
    return {"lists": [list_out(con, r) for r in con.execute("SELECT * FROM target_lists ORDER BY name")]}


@route("POST", r"/lists", role="operator")
def lists_create(con, req):
    return save_list(con, req)


@route("GET", r"/lists/(\d+)", role="viewer")
def lists_get(con, req, list_id):
    r = con.execute("SELECT * FROM target_lists WHERE id=?", (list_id,)).fetchone()
    if not r:
        raise HTTPError(404, "No such list.")
    return list_out(con, r, with_targets=True)


@route("PUT", r"/lists/(\d+)", role="operator")
def lists_update(con, req, list_id):
    if not con.execute("SELECT 1 FROM target_lists WHERE id=?", (list_id,)).fetchone():
        raise HTTPError(404, "No such list.")
    return save_list(con, req, list_id)


@route("DELETE", r"/lists/(\d+)", role="operator")
def lists_delete(con, req, list_id):
    r = con.execute("SELECT name FROM target_lists WHERE id=?", (list_id,)).fetchone()
    if not r:
        raise HTTPError(404, "No such list.")
    con.execute("DELETE FROM target_lists WHERE id=?", (list_id,))
    db.audit(con, "list.deleted", req.user, f"list:{list_id}", {"name": r["name"]}, req.ip)
    return {"ok": True}


@route("POST", r"/lists/(\d+)/run", role="operator")
def lists_run(con, req, list_id):
    r = con.execute("SELECT * FROM target_lists WHERE id=?", (list_id,)).fetchone()
    if not r:
        raise HTTPError(404, "No such list.")
    active = con.execute("SELECT id FROM runs WHERE list_id=? AND state IN ('queued','running')",
                         (list_id,)).fetchone()
    if active:
        raise HTTPError(409, f"This list already has run #{active['id']} queued or running.")
    run_id = con.execute("INSERT INTO runs (kind, list_id, list_name, triggered_by, state, queued_at, options) "
                         "VALUES (?,?,?,?,?,?,?)", (r["scanner"], list_id, r["name"],
                                                    f"user:{req.user['username']}", "queued", db.now(),
                                                    "{}")).lastrowid
    db.audit(con, "run.queued", req.user, f"run:{run_id}", {"list": r["name"]}, req.ip)
    return {"id": run_id}


# ---------------------------------------------------------------------- runs
def run_out(r):
    d = dict(r)
    d["summary"] = jload(d.get("summary"), {})
    d.pop("options", None)
    d.pop("pid", None)
    d["has_report"] = bool(d.get("run_dir") and os.path.exists(os.path.join(d["run_dir"], "report.html")))
    d.pop("run_dir", None)
    return d


@route("GET", r"/runs", role="viewer")
def runs(con, req):
    limit = min(int(req.query.get("limit", 50) or 50), 500)
    return {"runs": [run_out(r) for r in con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,))]}


@route("GET", r"/runs/(\d+)", role="viewer")
def runs_get(con, req, run_id):
    r = con.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    if not r:
        raise HTTPError(404, "No such run.")
    d = run_out(r)
    d["assets"] = db.rows(con.execute(
        "SELECT a.id, a.category, a.display_name, o.status, o.summary, o.issues_high, o.issues_low "
        "FROM observations o JOIN assets a ON a.id=o.asset_id WHERE o.run_id=? ORDER BY a.display_name", (run_id,)))
    return d


@route("GET", r"/runs/(\d+)/log", role="viewer")
def runs_log(con, req, run_id):
    r = con.execute("SELECT run_dir, state FROM runs WHERE id=?", (run_id,)).fetchone()
    if not r:
        raise HTTPError(404, "No such run.")
    off = max(int(req.query.get("offset", 0) or 0), 0)
    text = ""
    if r["run_dir"]:
        try:
            with open(os.path.join(r["run_dir"], "log.txt"), "rb") as fh:
                fh.seek(off)
                data = fh.read(256 * 1024)
                text, off = data.decode("utf-8", "replace"), off + len(data)
        except OSError:
            pass
    return {"text": text, "offset": off, "state": r["state"]}


@route("POST", r"/runs/(\d+)/cancel", role="operator")
def runs_cancel(con, req, run_id):
    n = con.execute("UPDATE runs SET state='cancelled' WHERE id=? AND state IN ('queued','running')",
                    (run_id,)).rowcount
    if not n:
        raise HTTPError(409, "That run isn't queued or running.")
    db.audit(con, "run.cancelled", req.user, f"run:{run_id}", ip=req.ip)
    return {"ok": True}


@route("GET", r"/runs/(\d+)/report", role="viewer")
def runs_report(con, req, run_id):
    r = con.execute("SELECT run_dir FROM runs WHERE id=?", (run_id,)).fetchone()
    path = os.path.join(r["run_dir"], "report.html") if r and r["run_dir"] else None
    if not path or not os.path.exists(path):
        raise HTTPError(404, "This run has no report.")
    with open(path, "rb") as fh:
        body = fh.read()
    # The tool reports are self-contained; sandbox them so their scripts can't reach the workbench.
    return ("RAW", body, "text/html; charset=utf-8",
            ["Content-Security-Policy: sandbox allow-scripts; default-src 'none'; "
             "style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"])


# ----------------------------------------------------------------- dashboard
def series(con, days):
    """Daily status counts per category, carrying each asset's latest status forward."""
    obs = con.execute("SELECT o.asset_id, a.category, substr(o.observed_at, 1, 10) AS day, o.status "
                      "FROM observations o JOIN assets a ON a.id = o.asset_id ORDER BY o.observed_at, o.id")
    by_day = collections.OrderedDict()
    for r in obs:
        by_day.setdefault(r["day"], []).append(r)
    cutoff = (dt.date.today() - dt.timedelta(days=days)).isoformat() if days else ""
    state, labels = {}, []
    out = {c: {s: [] for s in STATUSES + ["pct"]} for c in CATEGORIES + ["all"]}
    for day, rs in by_day.items():
        for r in rs:
            state[r["asset_id"]] = (r["category"], r["status"])
        if day < cutoff:
            continue
        labels.append(day)
        counts = {c: collections.Counter() for c in CATEGORIES + ["all"]}
        for cat, st in state.values():
            counts[cat][st] += 1
            counts["all"][st] += 1
        for c in counts:
            for s in STATUSES:
                out[c][s].append(counts[c][s])
            assessed = sum(counts[c][s] for s in ("ready", "partial", "not_ready"))
            out[c]["pct"].append(round(100 * counts[c]["ready"] / assessed, 1) if assessed else None)
    return {"labels": labels, "data": out}


@route("GET", r"/dashboard", role="viewer")
def dashboard(con, req):
    days = int(req.query.get("days", 180) or 180)
    tiles = {c: {s: 0 for s in STATUSES} for c in CATEGORIES}
    for r in con.execute("SELECT category, current_status, COUNT(*) n FROM assets GROUP BY 1, 2"):
        if r["category"] in tiles and r["current_status"] in STATUSES:
            tiles[r["category"]][r["current_status"]] = r["n"]
    changes = []
    last2 = con.execute(
        "SELECT * FROM (SELECT o.asset_id, o.status, o.observed_at, o.summary, ROW_NUMBER() OVER "
        "(PARTITION BY o.asset_id ORDER BY o.observed_at DESC, o.id DESC) rn FROM observations o) WHERE rn <= 2 "
        "ORDER BY asset_id, rn")
    prev = {}
    for r in last2:
        prev.setdefault(r["asset_id"], []).append(dict(r))
    order = {"ready": 3, "partial": 2, "not_ready": 1, "error": 0}
    names = {r["id"]: (r["display_name"], r["category"]) for r in con.execute(
        "SELECT id, display_name, category FROM assets")}
    for aid, pair in prev.items():
        if len(pair) == 2 and pair[0]["status"] != pair[1]["status"]:
            new, old = pair[0], pair[1]
            if "error" in (new["status"], old["status"]):
                kind = "reachability"
            else:
                kind = "improved" if order[new["status"]] > order[old["status"]] else "regressed"
            changes.append({"asset_id": aid, "name": names[aid][0], "category": names[aid][1], "from": old["status"],
                            "to": new["status"], "at": new["observed_at"], "kind": kind, "summary": new["summary"]})
    changes.sort(key=lambda c: c["at"], reverse=True)
    active = [run_out(r) for r in con.execute("SELECT * FROM runs WHERE state IN ('queued','running') ORDER BY id")]
    last_runs = [run_out(r) for r in con.execute("SELECT * FROM runs WHERE state NOT IN ('queued','running') "
                                                  "ORDER BY id DESC LIMIT 5")]
    return {"tiles": tiles, "series": series(con, days), "changes": changes[:25], "active_runs": active,
            "recent_runs": last_runs,
            "totals": {"assets": sum(sum(t.values()) for t in tiles.values()),
                       "lists": con.execute("SELECT COUNT(*) FROM target_lists").fetchone()[0],
                       "runs": con.execute("SELECT COUNT(*) FROM runs").fetchone()[0]}}


# -------------------------------------------------------------------- assets
@route("GET", r"/assets", role="viewer")
def assets(con, req):
    where, args = [], []
    if req.query.get("category") in CATEGORIES:
        where.append("a.category=?")
        args.append(req.query["category"])
    if req.query.get("status") in STATUSES:
        where.append("a.current_status=?")
        args.append(req.query["status"])
    if req.query.get("q"):
        where.append("(a.display_name LIKE ? OR o.software LIKE ? OR o.summary LIKE ?)")
        args += [f"%{req.query['q']}%"] * 3
    sql = ("SELECT a.id, a.category, a.display_name, a.current_status, a.first_seen, a.last_seen, o.summary, "
           "o.software, o.issues_high, o.issues_low, o.pq_algorithms FROM assets a LEFT JOIN observations o "
           "ON o.id = a.current_observation_id" + (" WHERE " + " AND ".join(where) if where else "") +
           " ORDER BY CASE a.current_status WHEN 'not_ready' THEN 0 WHEN 'partial' THEN 1 WHEN 'error' THEN 2 "
           "ELSE 3 END, a.display_name LIMIT 5000")
    out = db.rows(con.execute(sql, args))
    for a in out:
        a["pq_algorithms"] = jload(a["pq_algorithms"], [])
    return {"assets": out}


@route("GET", r"/assets/(\d+)", role="viewer")
def assets_get(con, req, aid):
    a = con.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
    if not a:
        raise HTTPError(404, "No such asset.")
    d = dict(a)
    obs = db.rows(con.execute("SELECT id, run_id, observed_at, status, summary, negotiated, software, issues_high, "
                              "issues_low, pq_algorithms, detail FROM observations WHERE asset_id=? "
                              "ORDER BY observed_at DESC, id DESC LIMIT 500", (aid,)))
    for o in obs:
        o["pq_algorithms"] = jload(o["pq_algorithms"], [])
        o["detail"] = jload(o["detail"], {})
    d["current"] = obs[0] if obs else None
    d["timeline"] = [{k: o[k] for k in ("id", "run_id", "observed_at", "status", "summary", "negotiated",
                                        "issues_high", "issues_low")} for o in obs]
    return d


# ------------------------------------------------------------------ settings
@route("GET", r"/settings", role="admin")
def settings_get(con, req):
    return {"org_name": db.get_setting(con, "org_name", ""),
            "public_ack": db.get_setting(con, "public_ack", "0") == "1",
            "public_ack_by": db.get_setting(con, "public_ack_by", ""),
            "public_ack_at": db.get_setting(con, "public_ack_at", ""),
            "allow_list": jload(db.get_setting(con, "allow_list", "[]"), [])}


@route("PUT", r"/settings", role="admin")
def settings_put(con, req):
    b = req.json()
    if "org_name" in b:
        db.set_setting(con, "org_name", str(b["org_name"])[:120])
    if "public_ack" in b:
        new = "1" if b["public_ack"] else "0"
        if new != db.get_setting(con, "public_ack", "0"):
            db.set_setting(con, "public_ack", new)
            db.set_setting(con, "public_ack_by", req.user["username"] if new == "1" else "")
            db.set_setting(con, "public_ack_at", db.now() if new == "1" else "")
            db.audit(con, "scope.public_ack_" + ("granted" if new == "1" else "revoked"), req.user, ip=req.ip)
    if "allow_list" in b:
        entries = [str(x).strip() for x in (b["allow_list"] or []) if str(x).strip()][:500]
        for e in entries:
            if not re.match(r"^[A-Za-z0-9.:/_-]{1,255}$", e):
                raise HTTPError(400, f"Invalid allow-list entry: {e[:60]}")
        db.set_setting(con, "allow_list", json.dumps(entries))
        db.audit(con, "scope.allow_list_changed", req.user, detail={"entries": len(entries)}, ip=req.ip)
    return settings_get(con, req)


@route("GET", r"/audit", role="admin")
def audit_list(con, req):
    limit = min(int(req.query.get("limit", 200) or 200), 2000)
    return {"entries": db.rows(con.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)))}


# ---------------------------------------------------------------------- main
def main():
    req = Request()
    con = None
    try:
        con = db.connect()
        result = dispatch(con, req)
        extra = [req.set_cookie] if req.set_cookie else []
        if isinstance(result, tuple) and result and result[0] == "RAW":
            _, body, ctype, hdrs = result
            send(200, body, ctype, extra + hdrs)
        else:
            send(200, result, extra=extra)
    except HTTPError as e:
        send(e.status, {"error": e.message}, extra=[req.set_cookie] if req.set_cookie else None)
    except Exception:
        traceback.print_exc(file=sys.stderr)
        send(500, {"error": "Internal error. Details are in the server log."})
    finally:
        if con:
            con.close()


if __name__ == "__main__":
    main()
