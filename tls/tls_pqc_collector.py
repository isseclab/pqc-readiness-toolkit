#!/usr/bin/env python3
"""
tls_pqc_collector.py - Record which key-exchange groups TLS/HTTPS *clients* offer,
by having them connect to a small HTTPS endpoint.

Every client's first message (the TLS ClientHello) lists the key-exchange groups
it supports and the ones it sends key shares for. The collector records that,
then completes a normal (classical) TLS handshake and answers HTTP requests with
a page showing the visitor's own result. That makes it easy to test browsers:
open https://<collector-host>:8443/ in each browser you care about. Apps, scripts
and devices that speak TLS show up too, whatever protocol they use on top.

  python3 tls_pqc_collector.py                            # listen on 0.0.0.0:8443, self-signed cert
  python3 tls_pqc_collector.py --cert site.pem --key site.key   # use a trusted cert: no browser warning
  python3 tls_pqc_collector.py --names assets.csv --duration 7200
  python3 tls_pqc_collector.py --report-only

With the self-signed certificate, browsers show a warning first. The ClientHello
is recorded before the warning appears, so the test works even if nobody clicks
through. Clicking through just adds the browser's User-Agent to the report.

The certificate is generated with the openssl command-line tool if it's available.
Without one (and without --cert/--key), the collector runs in capture-only mode:
it records the ClientHello and closes the connection.
"""

import argparse
import collections
import csv
import datetime as dt
import html
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tls_client_check as tcc  # noqa: E402

VERSION = "1.0"


def parse_listen(s):
    if s.isdigit():                       # just a port
        host, port = "", s
    elif s.startswith("["):
        host, _, port = s[1:].partition("]:")
    elif s.count(":") == 1:
        host, port = s.split(":")
    else:
        host, port = s, "8443"
    try:
        port = int(port or 8443)
    except ValueError:
        port = -1
    if not 0 < port < 65536:
        raise SystemExit(f"--listen {s!r}: expected PORT, HOST:PORT or [IPv6]:PORT with a port from 1 to 65535")
    return host or "0.0.0.0", port


def load_names(path):
    names = {}
    if path:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            for row in csv.reader(fh):
                if len(row) >= 2 and row[0].strip() and row[0].strip().lower() not in ("ip", "address"):
                    names[row[0].strip()] = row[1].strip()
    return names


def make_context(cert, key, state_dir):
    if not (cert and key):
        openssl = shutil.which("openssl")
        if not openssl:
            return None, "capture-only (no openssl to create a certificate; pass --cert/--key to serve pages)"
        os.makedirs(state_dir, exist_ok=True)
        cert, key = os.path.join(state_dir, "collector-cert.pem"), os.path.join(state_dir, "collector-key.pem")
        if not (os.path.exists(cert) and os.path.exists(key)):
            host = socket.gethostname()
            r = subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                                "-nodes", "-keyout", key, "-out", cert, "-days", "825",
                                "-subj", f"/CN={host}/O=PQC TLS collector",
                                "-addext", f"subjectAltName=DNS:{host},DNS:localhost,IP:127.0.0.1"],
                               capture_output=True, text=True)
            if r.returncode != 0:
                return None, f"capture-only (certificate generation failed: {r.stderr.strip()[:200]})"
        mode = f"self-signed certificate ({cert})"
    else:
        mode = f"certificate {cert}"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx, mode


def friendly_client(ua):
    """Short client name from a User-Agent."""
    if not ua:
        return ""
    for pat, name in ((r"Edg[A-Z]?/(\d+)", "Edge"), (r"OPR/(\d+)", "Opera"), (r"Brave/(\d+)", "Brave"),
                      (r"Firefox/(\d+)", "Firefox"), (r"Chrome/(\d+)", "Chrome"), (r"curl/([\d.]+)", "curl"),
                      (r"Wget/([\d.]+)", "Wget"), (r"python-requests/([\d.]+)", "python-requests"),
                      (r"Python-urllib/([\d.]+)", "Python urllib"), (r"python-httpx/([\d.]+)", "httpx"),
                      (r"Go-http-client/([\d.]+)", "Go http client"), (r"Java/([\d._]+)", "Java"),
                      (r"okhttp/([\d.]+)", "OkHttp"), (r"PowerShell/([\d.]+)", "PowerShell"),
                      (r"Version/([\d.]+).*Safari/", "Safari")):
        m = re.search(pat, ua)
        if m:
            os_hint = next((o for o in ("Windows", "Mac OS X", "Android", "iPhone", "iPad", "Linux", "CrOS")
                            if o in ua), "")
            os_hint = {"Mac OS X": "macOS", "CrOS": "ChromeOS"}.get(os_hint, os_hint)
            return f"{name} {m.group(1)}" + (f" on {os_hint}" if os_hint else "")
    return ua[:60]


def result_page(rec):
    a = tcc.assess_client(dict(rec, software=rec.get("user_agent", "")))
    colour = {"ready": "#1f7a4d", "partial": "#b26b00", "not_ready": "#b3261e"}.get(a["status"], "#5f6368")
    chips = tcc.group_chips(rec.get("groups", []), rec.get("key_shares", []))
    items = "".join(f"<li>{html.escape(f)}</li>" for f in a["findings"])
    recs = "".join(f"<li>{html.escape(x)}</li>" for x in a["recommendations"])
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>PQC TLS check</title>
<style>{tcc.CSS} .card {{ background:#fff; border:1px solid var(--line); border-radius:12px; padding:24px; max-width:760px; margin:40px auto; }}
.big {{ font-size:28px; font-weight:700; color:{colour}; margin:4px 0 12px; }}</style></head>
<body><div class="card">
<div class="muted">Post-quantum TLS check · your client</div>
<div class="big">{tcc.STATUS_LABEL.get(a['status'], a['status'])}</div>
<p><b>{html.escape(friendly_client(rec.get('user_agent', '')) or 'Your client')}</b></p>
<dl><dt>Groups offered</dt><dd>{chips}</dd>
<dt>Key shares sent</dt><dd>{tcc.group_chips(rec.get('key_shares', []), rec.get('key_shares', []))}</dd>
<dt>TLS versions</dt><dd>{html.escape(', '.join(rec.get('versions', [])))}</dd></dl>
<h4 style="margin-top:16px">Findings</h4><ul>{items}</ul>
{'<h4>Recommended actions</h4><ul>' + recs + '</ul>' if recs else ''}
<p class="muted">This result has been recorded. The page itself was served over a classical TLS connection, and the
collector only looks at what your client offers.</p>
</div></body></html>"""


class Collector:
    def __init__(self, log_path, report_path, names, resolve, quiet):
        self.log_path, self.report_path, self.names, self.resolve, self.quiet = \
            log_path, report_path, names, resolve, quiet
        self.lock = threading.Lock()
        self.dirty, self.count = False, 0

    def label(self, ip):
        if ip in self.names:
            return self.names[ip]
        if self.resolve:
            try:
                return socket.gethostbyaddr(ip)[0]
            except OSError:
                pass
        return ""

    def on_request(self, rec, tls):
        tls.settimeout(8)
        data = b""
        try:
            while b"\r\n\r\n" not in data and len(data) < 32768:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
        except (OSError, ssl.SSLError):
            pass
        text = data.decode("latin-1")
        m = re.search(r"(?im)^user-agent:\s*(.+?)\s*$", text)
        if m:
            rec["user_agent"] = m.group(1)[:300]
        if not re.match(r"^[A-Z]+ \S+ HTTP/1\.[01]", text):
            return
        path = text.split(" ", 2)[1] if " " in text else "/"
        if path.startswith("/favicon"):
            body, ctype, code = b"", "image/x-icon", "404 Not Found"
        elif path.startswith("/json"):
            a = tcc.assess_client(dict(rec, software=rec.get("user_agent", "")))
            body = json.dumps({k: a.get(k) for k in ("status", "groups", "key_shares", "versions", "pq_offered",
                                                     "findings", "recommendations")}, indent=2).encode()
            ctype, code = "application/json", "200 OK"
        else:
            body, ctype, code = result_page(rec).encode(), "text/html; charset=utf-8", "200 OK"
        hdr = (f"HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
               f"Cache-Control: no-store\r\nConnection: close\r\nServer: pqc-tls-collector/{VERSION}\r\n\r\n")
        try:
            tls.sendall(hdr.encode() + body)
        except (OSError, ssl.SSLError):
            pass

    def on_capture(self, rec):
        ip = rec.get("peer_ip", "")
        if ip.startswith("::ffff:"):
            ip = rec["peer_ip"] = ip[7:]
        rec["name"] = self.label(ip)
        with self.lock:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
            self.dirty = True
            self.count += 1
        if not self.quiet:
            if rec.get("error"):
                print(f"{rec['time']}  {ip:<39} error: {rec['error']}", flush=True)
            else:
                a = tcc.assess_client(dict(rec))
                who = friendly_client(rec.get("user_agent", "")) or "(no HTTP request)"
                print(f"{rec['time']}  {ip:<39} {tcc.STATUS_LABEL[a['status']]:<10} {who[:34]:<34} "
                      f"shares {', '.join(rec.get('key_shares', []))}", flush=True)


def load_log(path):
    out = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except FileNotFoundError:
        pass
    return out


def aggregate(raw):
    """One row per source address + distinct ClientHello. Requests with and without a User-Agent merge,
    so a browser that stopped at the certificate warning and then clicked through counts once."""
    groups = collections.OrderedDict()
    for r in raw:
        if r.get("error"):
            key = (r.get("peer_ip", ""), "error", r["error"].split(":")[0])
        else:
            key = (r.get("peer_ip", ""), tuple(r.get("groups", [])), tuple(r.get("key_shares", [])),
                   tuple(r.get("versions", [])), tuple(r.get("alpn", [])))
        groups.setdefault(key, []).append(r)
    rows = []
    for key, recs in groups.items():
        first, last, n = recs[0], recs[-1], len(recs)
        ip = first.get("peer_ip", "")
        name = next((x.get("name") for x in reversed(recs) if x.get("name")), "")
        uas = [u for u, _ in collections.Counter(x.get("user_agent") for x in recs if x.get("user_agent")).most_common()]
        client = "; ".join(dict.fromkeys(friendly_client(u) for u in uas)) or "unknown TLS client (no HTTP request)"
        row = {"machine": f"{name} ({ip})" if name else ip, "client": client,
               "software": uas[0] if uas else "", "user_agent": " | ".join(uas[:3]),
               "applies_to": f"{n}× · last {last.get('time', '')[:16].replace('T', ' ')}",
               "method": "collector (observed)",
               "notes": [f"First seen {first.get('time', '')}, last seen {last.get('time', '')}, {n} connection(s)."]}
        if first.get("error"):
            row.update(client="(no TLS ClientHello)", error=first["error"],
                       recommendations=["Probably plain HTTP, a port scan or a health check. Ignore unless you "
                                        "expected a real client from this address."])
        else:
            for k in ("groups", "key_shares", "versions", "sni", "alpn", "weak_suites"):
                row[k] = first.get(k)
            row["handshake"] = last.get("handshake", "")
        rows.append(tcc.assess_client(row))
    return rows


def write_report(log_path, report_path):
    raw = load_log(log_path)
    rows = aggregate(raw)
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    doc = tcc.render_report(
        rows, "TLS/HTTPS Client Post-Quantum Readiness (observed)",
        f"Generated {now} · {len(raw)} connection(s) from {len({r.get('peer_ip') for r in raw})} source(s) · "
        f"{len(rows)} distinct client(s) · tls_pqc_collector {VERSION}",
        columns=("Source", "Client", "Seen"),
        legend_extra="Each row is a distinct ClientHello from one source address. Client names come from the "
                     "HTTP User-Agent when the client made a request.")
    tmp = report_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(doc)
    os.replace(tmp, report_path)
    return rows


def main():
    ap = argparse.ArgumentParser(description="Record TLS clients' key-exchange offers and report PQ readiness.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="Then open https://<collector-host>:8443/ in each browser, or point any TLS client at it.")
    ap.add_argument("--listen", default="0.0.0.0:8443", help="address:port (default 0.0.0.0:8443)")
    ap.add_argument("--cert", help="PEM certificate (chain) to serve; default: generate a self-signed one")
    ap.add_argument("--key", help="PEM private key for --cert")
    ap.add_argument("--capture-only", action="store_true", help="record ClientHellos and close; no TLS/HTTP")
    ap.add_argument("--state-dir", default=".pqc-tls-collector", help="where the generated certificate is kept")
    ap.add_argument("--log", default="tls_clients_observed.jsonl", help="JSON-lines capture log (appended)")
    ap.add_argument("-o", "--output", default="tls_clients_observed_report.html", help="HTML report path")
    ap.add_argument("--names", help="CSV of ip,name to label sources")
    ap.add_argument("--resolve", action="store_true", help="reverse-DNS source addresses without a --names entry")
    ap.add_argument("--duration", type=float, help="stop after this many seconds")
    ap.add_argument("--report-only", action="store_true", help="just rebuild the HTML report from --log")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    if args.report_only:
        rows = write_report(args.log, args.output)
        print(f"{len(rows)} distinct client(s). Report: {os.path.abspath(args.output)}")
        return
    col = Collector(args.log, args.output, load_names(args.names), args.resolve, args.quiet)
    ctx, mode = (None, "capture-only") if args.capture_only else make_context(args.cert, args.key, args.state_dir)
    host, port = parse_listen(args.listen)
    try:
        srv = tcc.CaptureServer((host, port), col.on_capture, ssl_context=ctx,
                                on_request=col.on_request if ctx else None, timeout=10)
    except OSError as e:
        sys.exit(f"Cannot listen on {host}:{port}: {e}")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"PQC TLS collector listening on {host}:{port} - {mode}", file=sys.stderr)
    print(f"Open https://<this-host>:{port}/ in each browser, or point TLS clients at it.", file=sys.stderr)
    print(f"Log: {os.path.abspath(args.log)}   Report: {os.path.abspath(args.output)}   (Ctrl-C to stop)",
          file=sys.stderr)
    if os.path.exists(args.log):
        write_report(args.log, args.output)
    deadline = time.monotonic() + args.duration if args.duration else None
    try:
        while deadline is None or time.monotonic() < deadline:
            time.sleep(1)
            if col.dirty:
                col.dirty = False
                write_report(args.log, args.output)
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
        if col.count:
            write_report(args.log, args.output)
        print(f"\nStopped. {col.count} connection(s) recorded this run. Report: {os.path.abspath(args.output)}",
              file=sys.stderr)


if __name__ == "__main__":
    main()
