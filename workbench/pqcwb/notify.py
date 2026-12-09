"""Email notifications for scheduled runs, sent through an SMTP relay (e.g. Gmail) over TLS.

Two transport modes, both certificate-verified:
  starttls - plain connection upgraded with STARTTLS (usually port 587)
  ssl      - TLS from the first byte, "SMTPS" (usually port 465)
"""
import html
import json
import os
import re
import smtplib
import socket
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from . import VERSION, config, db

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
MAX_RECIPIENTS = 20
MAX_ATTACHMENT = 15 * 1024 * 1024
TIMEOUT = 20
WHEN = ("never", "always", "changes", "failure")
STATUS = {"ready": "PQ ready", "partial": "Partial", "not_ready": "Not ready"}
COLORS = {"ready": "#1f7a4d", "partial": "#b26b00", "not_ready": "#b3261e"}
RANK = {"ready": 3, "partial": 2, "not_ready": 1}


class MailError(Exception):
    pass


def clean_recipients(value):
    if isinstance(value, str):
        value = re.split(r"[\s,;]+", value)
    out = []
    for v in value or []:
        v = str(v).strip()
        if not v:
            continue
        if not EMAIL_RE.match(v) or len(v) > 254:
            raise ValueError(f"'{v[:60]}' isn't a valid email address.")
        if v.lower() not in (x.lower() for x in out):
            out.append(v)
    if len(out) > MAX_RECIPIENTS:
        raise ValueError(f"At most {MAX_RECIPIENTS} recipients.")
    return out


def mail_config(con):
    g = lambda k, d="": db.get_setting(con, k, d) or d  # noqa: E731
    return {"host": g("mail_host"), "port": int(g("mail_port", "587") or 587),
            "security": g("mail_security", "starttls"), "username": g("mail_username"),
            "password": g("mail_password"), "from": g("mail_from"), "from_name": g("mail_from_name", "PQC Workbench"),
            "base_url": g("base_url")}


def configured(cfg):
    return bool(cfg["host"] and cfg["from"])


def base_url(cfg):
    if cfg.get("base_url"):
        return cfg["base_url"].rstrip("/")
    host = socket.gethostname()
    return f"https://{host}" + ("" if config.HTTPS_PORT == 443 else f":{config.HTTPS_PORT}")


def smtp_send(cfg, recipients, msg):
    if not configured(cfg):
        raise MailError("Email isn't set up. An admin can configure it under Settings → Email.")
    ctx = ssl.create_default_context()
    try:
        if cfg["security"] == "ssl":
            s = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=TIMEOUT, context=ctx)
        else:
            s = smtplib.SMTP(cfg["host"], cfg["port"], timeout=TIMEOUT)
        with s:
            s.ehlo()
            if cfg["security"] != "ssl":
                if not s.has_extn("starttls"):
                    raise MailError(f"{cfg['host']}:{cfg['port']} doesn't offer STARTTLS. "
                                    "Try SSL/TLS on port 465.")
                s.starttls(context=ctx)
                s.ehlo()
            if cfg["username"]:
                s.login(cfg["username"], cfg["password"])
            s.send_message(msg, to_addrs=recipients)
    except MailError:
        raise
    except smtplib.SMTPAuthenticationError as e:
        hint = (" For Gmail, use an App Password (Google Account → Security → 2-Step Verification → "
                "App passwords), not your normal password.") if "gmail" in cfg["host"].lower() else ""
        raise MailError(f"The mail server rejected the username or password ({e.smtp_code}).{hint}")
    except smtplib.SMTPRecipientsRefused as e:
        raise MailError("The mail server refused the recipient(s): " + ", ".join(e.recipients))
    except smtplib.SMTPSenderRefused as e:
        raise MailError(f"The mail server refused the From address {e.sender} ({e.smtp_code}). "
                        "Gmail only sends as the signed-in account or a verified alias.")
    except smtplib.SMTPException as e:
        raise MailError(f"SMTP error: {e}")
    except ssl.SSLCertVerificationError as e:
        raise MailError(f"Couldn't verify the mail server's certificate: {e.verify_message}")
    except ssl.SSLError as e:
        raise MailError(f"TLS error talking to {cfg['host']}:{cfg['port']}: {e.reason or e}. "
                        "Check the security setting matches the port (587 = STARTTLS, 465 = SSL/TLS).")
    except socket.gaierror:
        raise MailError(f"Couldn't resolve the mail server name {cfg['host']}.")
    except (socket.timeout, TimeoutError):
        raise MailError(f"Timed out talking to {cfg['host']}:{cfg['port']}. Check the port and security "
                        "setting, and that outbound SMTP isn't blocked.")
    except OSError as e:
        raise MailError(f"Couldn't connect to {cfg['host']}:{cfg['port']}: {e.strerror or e}")


def _new_message(cfg, con, recipients, subject):
    msg = EmailMessage()
    msg["From"] = formataddr((cfg["from_name"] or "PQC Workbench", cfg["from"]))
    msg["To"] = ", ".join(recipients)
    org = db.get_setting(con, "org_name", "")
    msg["Subject"] = f"[PQC Workbench{' · ' + org if org else ''}] {subject}"
    msg["Message-ID"] = make_msgid(domain=cfg["from"].split("@")[-1])
    msg["X-Mailer"] = f"PQC Workbench {VERSION}"
    return msg


def send_test(con, to):
    cfg = mail_config(con)
    recipients = clean_recipients(to)
    if not recipients:
        raise MailError("Give an address to send the test to.")
    msg = _new_message(cfg, con, recipients, "Test email")
    url = base_url(cfg)
    msg.set_content(f"This is a test from PQC Workbench.\n\nIf you're reading it, scheduled scan emails will be "
                    f"delivered through {cfg['host']}:{cfg['port']} ({cfg['security']}).\n\nWorkbench: {url}/\n")
    smtp_send(cfg, recipients, msg)


# ---------------------------------------------------------------- run emails
def run_changes(con, run_id):
    """Assets in this run whose status differs from their previous observation, plus new assets."""
    out = []
    for o in con.execute("SELECT o.id, o.asset_id, o.status, o.summary, a.display_name, a.category "
                         "FROM observations o JOIN assets a ON a.id = o.asset_id WHERE o.run_id=?", (run_id,)):
        prev = con.execute("SELECT status FROM observations WHERE asset_id=? AND id < ? ORDER BY id DESC LIMIT 1",
                           (o["asset_id"], o["id"])).fetchone()
        if prev is None:
            out.append({**dict(o), "kind": "new", "from": None})
        elif prev["status"] != o["status"] and prev["status"] in RANK and o["status"] in RANK:
            kind = "improved" if RANK[o["status"]] > RANK[prev["status"]] else "regressed"
            out.append({**dict(o), "kind": kind, "from": prev["status"]})
    order = {"regressed": 0, "new": 1, "improved": 2}
    out.sort(key=lambda c: (order[c["kind"]], c["display_name"]))
    return out


def should_notify(when, run, changes):
    if when == "always":
        return run["state"] in ("done", "failed")
    if when == "failure":
        return run["state"] == "failed"
    if when == "changes":
        return run["state"] == "failed" or bool(changes)
    return False


def _esc(s):
    return html.escape(str(s if s is not None else ""))


def build_run_email(con, cfg, run, schedule, recipients, changes):
    s = json.loads(run["summary"] or "{}")
    url = f"{base_url(cfg)}/#/runs/{run['id']}"
    name = run["list_name"] or f"run {run['id']}"
    if run["state"] == "failed":
        subject = f"{name}: scan failed"
    else:
        subject = (f"{name}: {s.get('ready', 0)} ready, {s.get('partial', 0)} partial, "
                   f"{s.get('not_ready', 0)} not ready")
        moved = sum(1 for c in changes if c["kind"] != "new")
        if moved:
            subject += f" ({moved} changed)"
    msg = _new_message(cfg, con, recipients, subject)

    assets = [dict(r) for r in con.execute(
        "SELECT a.display_name, o.status, o.summary, o.issues_high, o.issues_low FROM observations o "
        "JOIN assets a ON a.id = o.asset_id WHERE o.run_id=? ORDER BY CASE o.status WHEN 'not_ready' THEN 0 "
        "WHEN 'partial' THEN 1 ELSE 2 END, a.display_name", (run["id"],))]
    attention = [a for a in assets if a["status"] != "ready"]
    when_txt = {"always": "every run", "changes": "changes or failures", "failure": "failures"}.get(
        schedule["notify_when"], "")

    # ---- plain text
    t = [f"PQC Workbench: {run['kind'].upper()} scan of '{name}' (run #{run['id']})",
         f"Schedule: {schedule.get('name') or ''} ({schedule.get('describe', '')})", ""]
    if run["state"] == "failed":
        t += ["The scan FAILED:", f"  {run['error'] or 'unknown error'}", ""]
    else:
        t += [f"PQ ready:    {s.get('ready', 0)}", f"Partial:     {s.get('partial', 0)}",
              f"Not ready:   {s.get('not_ready', 0)}", f"No response: {s.get('error', 0)}"]
        if s.get("skipped"):
            t.append(f"Skipped (scope): {s['skipped']}")
        t.append("")
        if changes:
            t.append("Changes since the previous scan:")
            for c in changes[:100]:
                frm = f"{STATUS.get(c['from'], c['from'])} -> " if c["from"] else "new: "
                t.append(f"  [{c['kind']}] {c['display_name']}: {frm}{STATUS.get(c['status'], c['status'])}")
            t.append("")
        if attention:
            t.append("Needing attention:")
            for a in attention[:100]:
                t.append(f"  {STATUS[a['status']]:<10} {a['display_name']}  {a['summary'] or ''}")
            if len(attention) > 100:
                t.append(f"  ... and {len(attention) - 100} more (see the attached report)")
            t.append("")
    t += [f"Open in the workbench: {url}",
          "", f"You get this email for {when_txt} of this schedule." if when_txt else ""]
    msg.set_content("\n".join(t))

    # ---- HTML
    def tile(label, n, color):
        return (f'<td style="padding:10px 14px;border:1px solid #e4e4e0;border-radius:6px;text-align:center">'
                f'<div style="font-size:12px;color:#5d5d58">{label}</div>'
                f'<div style="font-size:24px;font-weight:600;color:{color}">{n}</div></td>')

    def badge(st):
        return (f'<span style="display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;'
                f'color:#fff;background:{COLORS.get(st, "#9a9a94")}">{_esc(STATUS.get(st, st))}</span>')

    h = ['<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1d1d1b;'
         'max-width:760px">',
         f'<h2 style="margin:0 0 4px">{_esc(name)}</h2>',
         f'<div style="color:#5d5d58;font-size:13px;margin-bottom:14px">{_esc(run["kind"].upper())} scan · '
         f'run #{run["id"]} · {_esc(schedule.get("describe", ""))}</div>']
    if run["state"] == "failed":
        h.append(f'<div style="padding:10px 12px;background:#fdecea;border:1px solid #f2b8b5;border-radius:6px">'
                 f'<b>The scan failed.</b><br><span style="font-family:monospace;font-size:12px">'
                 f'{_esc(run["error"] or "unknown error")}</span></div>')
    else:
        h.append('<table style="border-collapse:separate;border-spacing:6px 0;margin-left:-6px"><tr>' +
                 tile("PQ ready", s.get("ready", 0), COLORS["ready"]) +
                 tile("Partial", s.get("partial", 0), COLORS["partial"]) +
                 tile("Not ready", s.get("not_ready", 0), COLORS["not_ready"]) +
                 tile("No response", s.get("error", 0), "#5d5d58") +
                 (tile("Skipped (scope)", s["skipped"], "#5d5d58") if s.get("skipped") else "") +
                 '</tr></table>')
        cell = 'style="padding:5px 8px;border-bottom:1px solid #eee;font-size:13px;vertical-align:top"'
        mono = ('style="padding:5px 8px;border-bottom:1px solid #eee;vertical-align:top;'
                'font-family:monospace;font-size:12px"')
        if changes:
            h.append('<h3 style="margin:18px 0 6px">Changes since the previous scan</h3><table '
                     'style="border-collapse:collapse;width:100%">')
            for c in changes[:100]:
                arrow = (badge(c["from"]) + " → ") if c["from"] else '<span style="font-size:12px">new</span> '
                h.append(f'<tr><td {cell}>{_esc(c["kind"])}</td><td {cell}><b>{_esc(c["display_name"])}</b></td>'
                         f'<td {cell}>{arrow}{badge(c["status"])}</td></tr>')
            h.append('</table>')
        if attention:
            h.append('<h3 style="margin:18px 0 6px">Needing attention</h3><table '
                     'style="border-collapse:collapse;width:100%">')
            for a in attention[:100]:
                iss = ", ".join(x for x in (f"{a['issues_high']} high" if a["issues_high"] else "",
                                            f"{a['issues_low']} low" if a["issues_low"] else "") if x)
                h.append(f'<tr><td {cell}>{badge(a["status"])}</td><td {cell}><b>{_esc(a["display_name"])}</b></td>'
                         f'<td {mono}>{_esc(a["summary"] or "")}</td>'
                         f'<td {cell}>{_esc(iss)}</td></tr>')
            h.append('</table>')
            if len(attention) > 100:
                h.append(f'<p style="font-size:13px">… and {len(attention) - 100} more in the attached report.</p>')
        elif assets:
            h.append('<p style="margin-top:16px">Every asset in this scan is PQ ready.</p>')
    h.append(f'<p style="margin-top:18px"><a href="{_esc(url)}">Open run #{run["id"]} in the workbench</a></p>')
    if when_txt:
        h.append(f'<p style="color:#8a8a84;font-size:12px">You get this email for {_esc(when_txt)} of the schedule '
                 f'"{_esc(schedule.get("name") or "")}". The full scanner report is attached.</p>')
    h.append('</div>')
    msg.add_alternative("".join(h), subtype="html")

    # ---- attachment
    if run["run_dir"]:
        rp = os.path.join(run["run_dir"], "report.html")
        if os.path.exists(rp) and os.path.getsize(rp) <= MAX_ATTACHMENT:
            with open(rp, "rb") as fh:
                data = fh.read()
            safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")[:60] or "scan"
            msg.add_attachment(data, maintype="text", subtype="html",
                               filename=f"pqc-{safe}-run{run['id']}.html")
    return msg


def notify_run(run_id, con=None):
    """Called by the scheduler after a scheduled run finishes. Never raises."""
    own = con is None
    con = con or db.connect()
    try:
        run = con.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if not run or not run["schedule_id"]:
            return None
        sch = con.execute("SELECT * FROM schedules WHERE id=?", (run["schedule_id"],)).fetchone()
        if not sch or sch["notify_when"] == "never":
            return None
        recipients = json.loads(sch["recipients"] or "[]")
        if not recipients:
            return None
        changes = run_changes(con, run_id) if run["state"] == "done" else []
        if not should_notify(sch["notify_when"], run, changes):
            con.execute("UPDATE runs SET notify_status=? WHERE id=?", ("not sent: nothing changed", run_id))
            return False
        from . import cron
        schd = dict(sch)
        schd["describe"] = cron.describe(sch["mode"], json.loads(sch["preset"] or "{}"), sch["cron"])
        cfg = mail_config(con)
        try:
            msg = build_run_email(con, cfg, run, schd, recipients, changes)
            smtp_send(cfg, recipients, msg)
            status = "sent to " + ", ".join(recipients)
            db.audit(con, "notify.sent", None, f"run:{run_id}", {"to": recipients})
        except MailError as e:
            status = f"failed: {e}"
            db.audit(con, "notify.failed", None, f"run:{run_id}", {"to": recipients, "error": str(e)[:300]})
        con.execute("UPDATE runs SET notified_at=?, notify_status=? WHERE id=?", (db.now(), status[:500], run_id))
        return status
    except Exception as e:                     # never take the scheduler down over an email
        try:
            con.execute("UPDATE runs SET notify_status=? WHERE id=?", (f"failed: {e}"[:500], run_id))
        except Exception:
            pass
        return f"failed: {e}"
    finally:
        if own:
            con.close()
