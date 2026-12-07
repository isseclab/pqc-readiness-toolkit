#!/usr/bin/env python3
"""
tls_client_check.py - Check whether the TLS/HTTPS clients on this machine offer
post-quantum key exchange, and merge results from many machines into one
HTML report.

Run it on each client machine (workstation, app server, CI runner, jump host).
It needs no network access and changes nothing. It starts a throwaway TLS
listener on 127.0.0.1 and points every HTTPS client it can find at it:

  curl, wget, openssl s_client, Python (ssl), Node.js, Java, Go, PowerShell/.NET,
  and headless Chrome/Chromium/Edge/Brave/Firefox (each with a temporary profile)

From each client's first message (the TLS ClientHello) it records which
key-exchange groups the client offers, which ones it sends key shares for,
and which TLS versions it offers. The listener then closes the connection,
so the clients just report a failed connection.

Ratings:
  PQ ready   - offers a hybrid ML-KEM group (X25519MLKEM768 etc.) and sends a key share for it
  Partial    - lists ML-KEM but sends no key share for it (used only if the server asks for it), or
               only offers the obsolete pre-standard X25519Kyber768Draft00
  Not ready  - classical key exchange only, or no TLS 1.3

Usage:
  python3 tls_client_check.py                        # check this machine, write <hostname>_tls_clients.json
  python3 tls_client_check.py --html                 # also write an HTML report for this machine
  python3 tls_client_check.py --no-browsers          # skip launching headless browsers
  python3 tls_client_check.py report results/*.json -o tls_clients_report.html

This file is deliberately standalone (standard library only, Python 3.8+) so you
can copy it to machines on its own. tls_pqc_collector.py imports its code.
"""

import argparse
import datetime as dt
import getpass
import glob
import html
import json
import os
import platform
import queue
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

VERSION = "1.0"

GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00", 0x639a: "SecP256r1Kyber768Draft00",
}
MLKEM = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"}
DRAFT = {"X25519Kyber768Draft00", "SecP256r1Kyber768Draft00"}
PQ_ALL = MLKEM | DRAFT
VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
WEAK_SUITES = {  # suite id -> reason (high severity when offered)
    0x0004: "RC4", 0x0005: "RC4", 0xc007: "RC4", 0xc011: "RC4", 0x0018: "RC4 (anonymous)",
    0x000a: "3DES", 0xc008: "3DES", 0xc012: "3DES", 0x0016: "3DES", 0x0013: "3DES",
    0x0001: "NULL encryption", 0x0002: "NULL encryption", 0x003b: "NULL encryption",
    0x0003: "EXPORT", 0x0006: "EXPORT", 0x0008: "EXPORT", 0x0014: "EXPORT", 0x0017: "EXPORT (anonymous)",
    0x001b: "anonymous DH", 0x0034: "anonymous DH", 0x003a: "anonymous DH", 0xc018: "anonymous ECDH",
}
STATUS_ORDER = {"not_ready": 0, "partial": 1, "error": 2, "ready": 3}
STATUS_LABEL = {"ready": "PQ ready", "partial": "Partial", "not_ready": "Not ready", "error": "Error"}


def gname(g):
    return GROUPS.get(g, f"0x{g:04x}")


def is_grease(v):
    return (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)


# ----------------------------------------------------------- ClientHello
def peek_client_hello(conn, timeout=10.0):
    """Peek (without consuming) until a whole ClientHello is buffered; return its handshake body."""
    deadline = time.monotonic() + timeout
    want = 5
    while True:
        conn.settimeout(max(0.05, deadline - time.monotonic()))
        data = conn.recv(65536, socket.MSG_PEEK)
        if not data:
            raise ConnectionError("connection closed before ClientHello")
        if data[0] != 22:
            raise ValueError("not a TLS ClientHello (plain HTTP or another protocol?)")
        hs, p = b"", 0
        while p + 5 <= len(data) and data[p] == 22:
            ln = struct.unpack(">H", data[p + 3:p + 5])[0]
            if p + 5 + ln > len(data):
                break
            hs += data[p + 5:p + 5 + ln]
            p += 5 + ln
        if len(hs) >= 4:
            if hs[0] != 1:
                raise ValueError("first TLS message is not a ClientHello")
            mlen = struct.unpack(">I", b"\x00" + hs[1:4])[0]
            if len(hs) >= 4 + mlen:
                return hs[4:4 + mlen]
        if time.monotonic() > deadline:
            raise TimeoutError("incomplete ClientHello")
        time.sleep(0.02)


def parse_client_hello(b):
    p = 0
    legacy_version = struct.unpack(">H", b[p:p + 2])[0]
    p += 34
    p += 1 + b[p]                                          # session id
    n = struct.unpack(">H", b[p:p + 2])[0]
    suites = [struct.unpack(">H", b[p + 2 + i:p + 4 + i])[0] for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + b[p]                                          # compression methods
    out = {"legacy_version": legacy_version, "suites": [s for s in suites if not is_grease(s)],
           "groups": [], "key_shares": [], "versions": [], "sni": "", "alpn": [], "ext_ids": []}
    if p + 2 > len(b):
        return out
    end = p + 2 + struct.unpack(">H", b[p:p + 2])[0]
    p += 2
    while p + 4 <= end:
        et, el = struct.unpack(">HH", b[p:p + 4])
        d = b[p + 4:p + 4 + el]
        p += 4 + el
        if not is_grease(et):
            out["ext_ids"].append(et)
        if et == 0 and len(d) > 5:
            out["sni"] = d[5:5 + struct.unpack(">H", d[3:5])[0]].decode("idna", "replace")
        elif et == 10:
            out["groups"] = [g for g in (struct.unpack(">H", d[2 + i:4 + i])[0] for i in range(0, len(d) - 2, 2))
                             if not is_grease(g)]
        elif et == 51:
            q, e2 = 2, 2 + struct.unpack(">H", d[:2])[0]
            while q + 4 <= e2:
                g, kl = struct.unpack(">HH", d[q:q + 4])
                if not is_grease(g):
                    out["key_shares"].append(g)
                q += 4 + kl
        elif et == 43:
            out["versions"] = [v for v in (struct.unpack(">H", d[1 + i:3 + i])[0] for i in range(0, d[0], 2))
                               if not is_grease(v)]
        elif et == 16 and len(d) > 2:
            q = 2
            while q < len(d):
                ln = d[q]
                out["alpn"].append(d[q + 1:q + 1 + ln].decode("ascii", "replace"))
                q += 1 + ln
    if not out["versions"]:
        out["versions"] = [legacy_version]
    return out


def to_record(ch):
    """Names instead of codepoints, for storage and display."""
    return {"groups": [gname(g) for g in ch["groups"]], "key_shares": [gname(g) for g in ch["key_shares"]],
            "versions": [VERSIONS.get(v, hex(v)) for v in ch["versions"]], "sni": ch["sni"], "alpn": ch["alpn"],
            "weak_suites": sorted({WEAK_SUITES[s] for s in ch["suites"] if s in WEAK_SUITES}),
            "suite_count": len(ch["suites"])}


# --------------------------------------------------------------- listener
class CaptureServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """Records each client's ClientHello. If ssl_context is given, completes the handshake and calls
    on_request(rec, tls_socket) so the caller can answer (e.g. with an HTTP page)."""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, on_capture, ssl_context=None, on_request=None, timeout=10.0):
        self.on_capture, self.ssl_context, self.on_request, self.capture_timeout = \
            on_capture, ssl_context, on_request, timeout
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, _Handler)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        conn, srv = self.request, self.server
        rec = {"peer_ip": self.client_address[0], "peer_port": self.client_address[1],
               "time": dt.datetime.now().astimezone().isoformat(timespec="seconds")}
        try:
            rec.update(to_record(parse_client_hello(peek_client_hello(conn, srv.capture_timeout))))
        except Exception as e:
            rec["error"] = f"{type(e).__name__}: {e}"
        if rec.get("error", "").startswith("ValueError: not a TLS"):
            try:   # a plain-HTTP visitor: tell them to use https
                if re.match(rb"^[A-Z]{3,7} ", conn.recv(16, socket.MSG_PEEK)):
                    msg = b"This is a TLS endpoint. Use https:// instead of http://\n"
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: "
                                 + str(len(msg)).encode() + b"\r\nConnection: close\r\n\r\n" + msg)
            except OSError:
                pass
        if srv.ssl_context is None or rec.get("error"):
            if not rec.get("error"):
                try:   # fatal alert: handshake_failure, so clients stop quickly
                    conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                except OSError:
                    pass
            srv.on_capture(rec)
            return
        try:
            conn.settimeout(srv.capture_timeout)
            tls = srv.ssl_context.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError) as e:
            rec["handshake"] = f"not completed ({type(e).__name__})"
            srv.on_capture(rec)
            return
        rec["handshake"] = f"completed ({tls.version()})"
        try:
            if srv.on_request:
                srv.on_request(rec, tls)
        finally:
            srv.on_capture(rec)
            try:
                tls.close()
            except OSError:
                pass


# ------------------------------------------------------------- assessment
def assess_client(rec):
    findings, recs, issues = [], [], []
    if rec.get("error"):
        rec.update(status="error", findings=[rec["error"]], recommendations=rec.get("recommendations", []),
                   issues=[], issues_high=0, issues_low=0, pq_offered=[], pq_shares=[])
        return rec
    groups, shares, versions = rec.get("groups", []), rec.get("key_shares", []), rec.get("versions", [])
    pq = [g for g in groups if g in PQ_ALL]
    pq_ml = [g for g in pq if g in MLKEM]
    pq_shares = [g for g in shares if g in PQ_ALL]
    rec["pq_offered"], rec["pq_shares"] = pq, pq_shares
    sw = rec.get("software", "")
    if "TLS 1.3" not in versions:
        rec["status"] = "not_ready"
        findings.append(f"Doesn't offer TLS 1.3 (offers {', '.join(versions) or '?'}). PQ key exchange needs TLS 1.3.")
    elif any(g in MLKEM for g in pq_shares):
        rec["status"] = "ready"
        findings.append(f"Offers {', '.join(pq_ml)} and sends a key share for "
                        f"{', '.join(g for g in pq_shares if g in MLKEM)}, so PQ-ready servers negotiate it directly.")
    elif pq_ml:
        rec["status"] = "partial"
        findings.append(f"Lists {', '.join(pq_ml)} but only sends key shares for {', '.join(shares) or 'nothing'}. "
                        "It gets PQ only from servers that insist on it with a HelloRetryRequest. Most pick the "
                        "classical share.")
        recs.append("Configure the client to send an X25519MLKEM768 key share (e.g. put it first in its group "
                    "list; OpenSSL 3.5's defaults already do this).")
    elif pq:
        rec["status"] = "partial"
        findings.append(f"Only offers the obsolete pre-standard {', '.join(pq)}. Current servers expect "
                        "X25519MLKEM768.")
        recs.append(f"Update {sw or 'this client'} to a version that offers X25519MLKEM768.")
    else:
        rec["status"] = "not_ready"
        findings.append(f"Classical key exchange only (offers {', '.join(groups[:6]) or 'no groups'}).")
    if rec["status"] != "ready" and not recs:
        recs.append(upgrade_advice(rec.get("client", ""), sw))
    for v in ("TLS 1.0", "TLS 1.1", "SSL 3.0"):
        if v in versions or (v == "TLS 1.0" and rec.get("legacy_min") == v):
            issues.append(("low" if v != "SSL 3.0" else "high", f"Offers {v}", "deprecated protocol"))
    for w in rec.get("weak_suites", []):
        issues.append(("high", f"Offers {w} cipher suites", "broken or obsolete"))
    for sev, what, why in sorted(issues, key=lambda x: x[0] != "high"):
        findings.append(f"{sev.capitalize()}: {what} – {why}.")
    rec.update(issues=[{"severity": s, "item": w, "reason": y} for s, w, y in issues],
               issues_high=sum(1 for i in issues if i[0] == "high"),
               issues_low=sum(1 for i in issues if i[0] == "low"),
               findings=findings, recommendations=recs + rec.get("recommendations", []))
    return rec


def upgrade_advice(client, sw):
    c = f"{client} {sw}".lower()
    if "openssl" in c or "curl" in c or "wget" in c or "python" in c or "node" in c:
        return ("This client uses OpenSSL older than 3.5 (or a build without ML-KEM). OpenSSL 3.5+ offers "
                "X25519MLKEM768 with a key share by default: upgrade the OS/runtime, or use a build linked "
                "against OpenSSL 3.5+.")
    if "java" in c:
        return ("Java's TLS stack only offers hybrid ML-KEM in recent releases: check your JDK vendor's release "
                "notes for X25519MLKEM768 support and upgrade.")
    if "go " in c or c.startswith("go"):
        return "Go 1.24+ offers X25519MLKEM768 by default: rebuild programs with a current Go toolchain."
    if "powershell" in c or ".net" in c or "schannel" in c:
        return ("Windows Schannel/.NET: hybrid ML-KEM depends on the Windows version. Check Microsoft's current "
                "guidance for PQC TLS support.")
    if any(b in c for b in ("chrome", "chromium", "edge", "brave", "firefox")):
        return "Update the browser: current Chrome, Edge, Brave and Firefox offer X25519MLKEM768 by default."
    return "Upgrade this client or its TLS library to a version that offers X25519MLKEM768."


# ------------------------------------------------------------ local check
def run(cmd, timeout=20, env=None, cwd=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env=env, cwd=cwd)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "", str(e)


def first_line(s):
    return (s or "").strip().splitlines()[0].strip() if (s or "").strip() else ""


def machine_info():
    pretty = ""
    try:
        with open("/etc/os-release") as fh:
            for line in fh:
                if line.startswith("PRETTY_NAME="):
                    pretty = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    if not pretty:
        pretty = f"macOS {platform.mac_ver()[0]}" if platform.system() == "Darwin" else \
            f"{platform.system()} {platform.release()}"
    try:
        user = getpass.getuser()
    except Exception:
        user = ""
    info = {"hostname": socket.gethostname(), "os": pretty, "user": user, "python": platform.python_version()}
    if shutil.which("update-crypto-policies"):
        _, out, _ = run(["update-crypto-policies", "--show"])
        info["crypto_policy"] = first_line(out)
    return info


BROWSERS = [
    ("Google Chrome", ["google-chrome", "google-chrome-stable", "chrome",
                       "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                       r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                       r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"], "chromium"),
    ("Chromium", ["chromium", "chromium-browser", "/Applications/Chromium.app/Contents/MacOS/Chromium"], "chromium"),
    ("Microsoft Edge", ["microsoft-edge", "microsoft-edge-stable", "msedge",
                        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"], "chromium"),
    ("Brave", ["brave-browser", "brave", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"], "chromium"),
    ("Firefox", ["firefox", "/Applications/Firefox.app/Contents/MacOS/firefox",
                 r"C:\Program Files\Mozilla Firefox\firefox.exe"], "firefox"),
]


def find_exe(candidates):
    for c in candidates:
        if os.path.isabs(c):
            if os.path.exists(c):
                return c
        else:
            p = shutil.which(c)
            if p:
                return p
    return None


JAVA_PROBE = """
import javax.net.ssl.*;
public class TlsProbe { public static void main(String[] a) throws Exception {
  try { SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket("127.0.0.1", Integer.parseInt(a[0]));
        s.setSoTimeout(5000); s.startHandshake(); } catch (Exception e) { } } }
"""

GO_PROBE = """package main
import ("crypto/tls"; "os")
func main() { c, err := tls.Dial("tcp", "127.0.0.1:"+os.Args[1], &tls.Config{InsecureSkipVerify: true}); if err == nil { c.Close() } }
"""


def live_clients(include_browsers=True, verbose=False):
    q = queue.Queue()
    srv = CaptureServer(("127.0.0.1", 0), q.put, timeout=8)
    port = srv.server_address[1]
    url = f"https://127.0.0.1:{port}/"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tmp = tempfile.mkdtemp(prefix="tlscheck-")
    results = []

    def collect(client, software, fn, wait=15):
        while not q.empty():
            q.get_nowait()
        if verbose:
            print(f"  testing {client}…", file=sys.stderr)
        t = threading.Thread(target=lambda: _quiet(fn), daemon=True)
        t.start()
        try:
            rec = q.get(timeout=wait)
        except queue.Empty:
            rec = {"error": "client did not connect (it may need a proxy exception for 127.0.0.1, or it failed "
                            "to start)"}
        t.join(timeout=wait)
        rec.update(client=client, software=software, applies_to="live test (default settings)",
                   method="live capture")
        results.append(rec)

    env_noproxy = dict(os.environ, NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")

    curl = shutil.which("curl")
    if curl:
        _, out, _ = run([curl, "-V"])
        collect("curl", first_line(out), lambda: run([curl, "-sk", "--max-time", "6", "--noproxy", "*", url],
                                                     env=env_noproxy))
    wget = shutil.which("wget")
    if wget:
        _, out, _ = run([wget, "--version"])
        collect("wget", first_line(out), lambda: run([wget, "-q", "--no-check-certificate", "-T", "6", "-t", "1",
                                                      "--no-proxy", "-O", os.devnull, url]))
    openssl = shutil.which("openssl")
    if openssl:
        _, out, _ = run([openssl, "version"])
        collect("openssl s_client", first_line(out),
                lambda: run([openssl, "s_client", "-connect", f"127.0.0.1:{port}"], timeout=10))

    def py():
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", port), timeout=6) as s:
            ctx.wrap_socket(s)
    collect(f"Python {platform.python_version()} ssl", ssl.OPENSSL_VERSION, py)

    node = shutil.which("node")
    if node:
        _, out, _ = run([node, "-p", "process.version + ' (OpenSSL ' + process.versions.openssl + ')'"])
        js = (f"require('https').get('{url}',{{rejectUnauthorized:false,timeout:5000}})"
              ".on('error',()=>{}).on('timeout',function(){this.destroy()})")
        collect("Node.js", "Node " + first_line(out), lambda: run([node, "-e", js], timeout=10))

    java = shutil.which("java")
    if java:
        _, out, err = run([java, "-version"])
        ver = next((l for l in (err + out).splitlines() if "version" in l), "java")
        src = os.path.join(tmp, "TlsProbe.java")
        with open(src, "w") as fh:
            fh.write(JAVA_PROBE)
        env = {k: v for k, v in os.environ.items() if k not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")}
        collect("Java (default SSLSocketFactory)", ver.strip(), lambda: run([java, src, str(port)], timeout=40,
                                                                             env=env), wait=45)

    go = shutil.which("go")
    if go:
        _, out, _ = run([go, "version"])
        gdir = os.path.join(tmp, "goprobe")
        os.makedirs(gdir, exist_ok=True)
        with open(os.path.join(gdir, "main.go"), "w") as fh:
            fh.write(GO_PROBE)
        m = re.search(r"go(\d+)\.(\d+)", out or "")
        gover = f"{m.group(1)}.{m.group(2)}" if m else "1.21"
        with open(os.path.join(gdir, "go.mod"), "w") as fh:
            # the go directive sets the default GODEBUG values, so match the toolchain like a current project would
            fh.write(f"module goprobe\n\ngo {gover}\n")
        genv = dict(os.environ, GOFLAGS="-mod=mod", GOTOOLCHAIN="local")
        collect("Go crypto/tls (programs built with this toolchain)", first_line(out),
                lambda: run([go, "run", ".", str(port)], timeout=90, env=genv, cwd=gdir), wait=95)

    for exe in ("pwsh", "powershell"):
        ps = shutil.which(exe)
        if ps:
            _, out, _ = run([ps, "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])
            cmd = ("try { $h = New-Object System.Net.Http.HttpClientHandler; "
                   "$h.ServerCertificateCustomValidationCallback = { $true }; "
                   "$c = New-Object System.Net.Http.HttpClient($h); $c.Timeout = [TimeSpan]::FromSeconds(5); "
                   f"$c.GetAsync('{url}').Wait() }} catch {{ }}")
            collect(f"PowerShell/.NET ({exe})", f"PowerShell {first_line(out)}",
                    lambda: run([ps, "-NoProfile", "-Command", cmd], timeout=30), wait=35)
            break

    if include_browsers:
        for name, candidates, kind in BROWSERS:
            exe = find_exe(candidates)
            if not exe:
                continue
            _, out, err = run([exe, "--version"], timeout=20)
            ver = first_line(out or err) or name
            prof = tempfile.mkdtemp(prefix="profile-", dir=tmp)
            if kind == "chromium":
                cmd = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                       f"--user-data-dir={prof}", "--no-proxy-server", "--ignore-certificate-errors",
                       "--dump-dom", url]
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    cmd.insert(1, "--no-sandbox")
            else:
                cmd = [exe, "--headless", "--no-remote", "--profile", prof, "--screenshot",
                       os.path.join(prof, "s.png"), url]
            collect(name, ver, lambda c=cmd: run(c, timeout=40), wait=45)
    srv.shutdown()
    srv.server_close()
    shutil.rmtree(tmp, ignore_errors=True)
    return results


def _quiet(fn):
    try:
        fn()
    except Exception:
        pass


def collect_local(include_browsers=True, verbose=False):
    info = machine_info()
    results = live_clients(include_browsers, verbose)
    for r in results:
        r["machine"] = info["hostname"]
        assess_client(r)
    notes = []
    if info.get("crypto_policy"):
        notes.append(f"System crypto policy: {info['crypto_policy']} (RHEL/Fedora). It controls the groups that "
                     "OpenSSL-based clients offer.")
    if any(r["client"].startswith("Go ") for r in results):
        notes.append("Go: the result reflects a program built with this toolchain and a matching go.mod. Existing Go "
                     "programs can differ: a go.mod 'go' directive older than 1.24, or GODEBUG=tlsmlkem=0, turns "
                     "X25519MLKEM768 off.")
    notes.append("Browsers were run headless with throwaway profiles. Managed browser policies can still change "
                 "their behaviour, e.g. Chrome's PostQuantumKeyAgreementEnabled policy.")
    return {"tool": "tls_client_check", "version": VERSION,
            "generated": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "machine": info, "notes": notes, "results": results}


# ------------------------------------------------------------------ report
def esc(s):
    return html.escape(str(s), quote=True)


CSS = """
  :root { --bg:#f7f7f5; --card:#fff; --ink:#1d1d1b; --muted:#6b6b66; --line:#e4e3de;
          --ready:#1f7a4d; --partial:#b26b00; --notready:#b3261e; --error:#5f6368; }
  * { box-sizing:border-box; font-feature-settings:"calt" 0, "liga" 0 !important; font-variant-ligatures:none; }
  body { margin:0; font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); }
  .wrap { max-width:1280px; margin:0 auto; padding:32px 24px 64px; }
  h1 { font-size:24px; margin:0 0 4px; } h4 { margin:0 0 6px; font-size:13px; }
  .sub { color:var(--muted); margin-bottom:24px; }
  .tiles { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .tile { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; cursor:pointer; }
  .tile.active { outline:2px solid var(--ink); }
  .tile .n { font-size:28px; font-weight:650; } .tile .l { color:var(--muted); font-size:13px; }
  .tile.ready .n { color:var(--ready); } .tile.partial .n { color:var(--partial); }
  .tile.not_ready .n { color:var(--notready); } .tile.error .n { color:var(--error); }
  .bar { height:8px; border-radius:4px; background:var(--line); overflow:hidden; margin:4px 0 24px; display:flex; }
  .bar span { display:block; height:100%; }
  .tools { display:flex; gap:8px; margin-bottom:12px; }
  input { flex:1; padding:8px 12px; border:1px solid var(--line); border-radius:8px; font:inherit; background:var(--card); }
  button { padding:8px 12px; border:1px solid var(--line); border-radius:8px; background:var(--card); font:inherit; cursor:pointer; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
  th { text-align:left; font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted);
       padding:10px 12px; border-bottom:1px solid var(--line); background:#fbfbf9; cursor:pointer; user-select:none; }
  td { padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; }
  tr.row { cursor:pointer; } tr.row:hover { background:#fafaf7; }
  tr.detail { display:none; background:#fcfcfa; } tr.detail.open { display:table-row; }
  .strong { font-weight:600; } .muted { color:var(--muted); font-weight:400; }
  .mono, code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; color:#fff; white-space:nowrap; }
  .badge.ready { background:var(--ready); } .badge.partial { background:var(--partial); }
  .badge.not_ready { background:var(--notready); } .badge.error { background:var(--error); }
  .cols { display:grid; grid-template-columns:1fr 1.2fr; gap:24px; }
  @media (max-width:800px) { .cols { grid-template-columns:1fr; } }
  ul { margin:0 0 12px; padding-left:18px; } li { overflow-wrap:anywhere; }
  dl { margin:0; display:grid; grid-template-columns:120px 1fr; gap:6px 12px; }
  dt { color:var(--muted); font-size:12px; } dd { margin:0; overflow-wrap:anywhere; }
  .chip { display:inline-block; font:11px ui-monospace,Menlo,Consolas,monospace; padding:1px 6px; margin:1px 0;
          border:1px solid var(--line); border-radius:4px; background:#fff; }
  .chip.pq { border-color:var(--ready); color:var(--ready); font-weight:600; }
  .chip.draft { border-color:var(--partial); color:var(--partial); }
  .chip.share { box-shadow:0 0 0 2px #1d1d1b22; }
  .chip.low { border-color:var(--partial); color:var(--partial); border-style:dashed; }
  .sev { display:inline-block; font-size:12px; font-weight:600; padding:0 6px; border-radius:4px; }
  .sev.high { color:var(--notready); background:#fbeaea; } .sev.low { color:var(--partial); background:#fdf3e3; }
  .machine { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 16px; margin:0 0 12px; }
  .machine ul { margin:4px 0 0; }
  .legend { color:var(--muted); font-size:12px; margin-top:16px; }
  @media print { tr.detail { display:table-row; } .tools { display:none; } }
"""

JS = """
  let filter = "all";
  function toggle(i) { document.getElementById("d"+i).classList.toggle("open"); }
  function expandAll(on) { document.querySelectorAll("tr.detail").forEach(r => {
      if (r.previousElementSibling.style.display !== "none") r.classList.toggle("open", on); }); }
  function apply() {
    const q = document.getElementById("q").value.toLowerCase().trim();
    document.querySelectorAll("tr.row").forEach(r => {
      const ok = (filter === "all" || r.dataset.status === filter) && (!q || r.dataset.search.includes(q));
      r.style.display = ok ? "" : "none";
      if (!ok) r.nextElementSibling.classList.remove("open");
    });
  }
  document.querySelectorAll(".tile").forEach(t => t.onclick = () => {
    filter = (filter === t.dataset.f) ? "all" : t.dataset.f;
    document.querySelectorAll(".tile").forEach(x => x.classList.toggle("active", x.dataset.f === filter && filter !== "all"));
    apply();
  });
  const dir = {};
  document.querySelectorAll("th").forEach(th => th.onclick = () => {
    const k = +th.dataset.k, tb = document.querySelector("tbody");
    dir[k] = !dir[k];
    const pairs = [...tb.querySelectorAll("tr.row")].map(r => [r, r.nextElementSibling]);
    pairs.sort((a, b) => {
      const ca = a[0].children[k], cb = b[0].children[k];
      const x = ca.dataset.sort !== undefined ? +ca.dataset.sort : ca.innerText.toLowerCase();
      const y = cb.dataset.sort !== undefined ? +cb.dataset.sort : cb.innerText.toLowerCase();
      return (x < y ? -1 : x > y ? 1 : 0) * (dir[k] ? 1 : -1);
    });
    pairs.forEach(([r, d]) => { tb.appendChild(r); tb.appendChild(d); });
  });
"""


def group_chips(groups, shares=()):
    out = []
    for g in groups:
        cls = ["chip"] + (["pq"] if g in MLKEM else ["draft"] if g in DRAFT else []) + \
              (["share"] if g in shares else [])
        title = ' title="key share sent"' if g in shares else ""
        out.append(f'<span class="{" ".join(cls)}"{title}>{esc(g)}</span>')
    return " ".join(out) or '<span class="muted">none</span>'


def render_report(results, title, subtitle, machines=None, columns=("Machine", "Client", "Applies to"),
                  legend_extra=""):
    counts = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    rated = len(results) - counts["error"]
    pct = round(100 * counts["ready"] / rated) if rated else 0
    results = sorted(results, key=lambda r: (STATUS_ORDER[r["status"]], str(r.get("machine", "")).lower(),
                                             str(r.get("client", "")).lower()))
    rows = []
    for i, r in enumerate(results):
        hi, lo = r.get("issues_high", 0), r.get("issues_low", 0)
        hyg = "—" if r["status"] == "error" else (" ".join(
            ([f'<span class="sev high">{hi} high</span>'] if hi else []) +
            ([f'<span class="sev low">{lo} low</span>'] if lo else [])) or '<span class="muted">clean</span>')
        shares = r.get("key_shares", [])
        detail = ""
        if r["status"] != "error":
            vers = " ".join(f'<span class="chip{" low" if v in ("TLS 1.0", "TLS 1.1") else ""}">{esc(v)}</span>'
                            for v in r.get("versions", []))
            detail = f"""<dl>
              <dt>Software</dt><dd><code>{esc(r.get('software', ''))}</code></dd>
              <dt>Method</dt><dd>{esc(r.get('method', ''))}</dd>
              <dt>Groups offered</dt><dd>{group_chips(r.get('groups', []), shares)}</dd>
              <dt>Key shares sent</dt><dd>{group_chips(shares, shares)}</dd>
              <dt>TLS versions</dt><dd>{vers}</dd>
              <dt>ALPN / SNI</dt><dd>{esc(', '.join(r.get('alpn', [])) or '—')} / {esc(r.get('sni') or '—')}</dd>
              {'<dt>User agent</dt><dd>' + esc(r['user_agent']) + '</dd>' if r.get('user_agent') else ''}
              {'<dt>Handshake</dt><dd>' + esc(r['handshake']) + '</dd>' if r.get('handshake') else ''}
            </dl>"""
        notes = "".join(f"<li>{esc(n)}</li>" for n in r.get("notes", []))
        findings = "".join(f"<li>{esc(f)}</li>" for f in r.get("findings", []))
        recs = "".join(f"<li>{esc(x)}</li>" for x in r.get("recommendations", []))
        c1, c2, c3 = r.get("machine", ""), r.get("client", ""), r.get("applies_to", "")
        sw = r.get("software", "")
        search = esc(" ".join(str(x) for x in (c1, c2, c3, sw, r.get("user_agent", ""),
                                                STATUS_LABEL[r["status"]])).lower())
        pqo = " ".join(f'<span class="chip {"pq" if g in MLKEM else "draft"}{" share" if g in shares else ""}">'
                       f'{esc(g)}</span>' for g in r.get("pq_offered", [])) or "—"
        rows.append(f"""
        <tr class="row" data-status="{r['status']}" data-search="{search}" onclick="toggle({i})">
          <td><span class="badge {r['status']}">{STATUS_LABEL[r['status']]}</span></td>
          <td class="strong">{esc(c1)}</td>
          <td>{esc(c2)}{'' if sw in ('', c2) else '<div class="muted mono">' + esc(sw[:90]) + '</div>'}</td>
          <td>{esc(c3)}</td>
          <td>{group_chips(shares, shares) if r['status'] != 'error' else '—'}</td>
          <td>{pqo}</td>
          <td data-sort="{hi * 1000 + lo}">{hyg}</td>
        </tr>
        <tr class="detail" id="d{i}"><td colspan="7"><div class="cols">
          <div><h4>Findings</h4><ul>{findings}</ul>
            {'<h4>Recommended actions</h4><ul>' + recs + '</ul>' if recs else ''}
            {'<h4>Notes</h4><ul>' + notes + '</ul>' if notes else ''}</div>
          <div>{detail}</div></div></td></tr>""")
    mblocks = ""
    for m in machines or []:
        info = m.get("machine", {})
        items = "".join(f"<li>{esc(n)}</li>" for n in m.get("notes", []))
        mblocks += (f'<div class="machine"><b>{esc(info.get("hostname", ""))}</b> '
                    f'<span class="muted">· {esc(info.get("os", ""))} · user {esc(info.get("user", ""))} · '
                    f'checked {esc(m.get("generated", ""))}</span><ul>{items}</ul></div>')
    bar = "".join(f'<span style="width:{100 * counts[k] / max(len(results), 1):.2f}%;background:var(--{c})"></span>'
                  for k, c in (("ready", "ready"), ("partial", "partial"), ("not_ready", "notready"), ("error", "error")))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title><style>{CSS}</style></head>
<body><div class="wrap">
  <h1>{esc(title)}</h1>
  <div class="sub">{esc(subtitle)}</div>
  <div class="tiles">
    <div class="tile" data-f="all"><div class="n">{pct}%</div><div class="l">of clients PQ ready</div></div>
    <div class="tile ready" data-f="ready"><div class="n">{counts['ready']}</div><div class="l">PQ ready (ML-KEM key share)</div></div>
    <div class="tile partial" data-f="partial"><div class="n">{counts['partial']}</div><div class="l">Partial</div></div>
    <div class="tile not_ready" data-f="not_ready"><div class="n">{counts['not_ready']}</div><div class="l">Not ready</div></div>
    <div class="tile error" data-f="error"><div class="n">{counts['error']}</div><div class="l">Errors</div></div>
  </div>
  <div class="bar">{bar}</div>
  {mblocks}
  <div class="tools">
    <input id="q" placeholder="Filter by machine, client, software or status…" oninput="apply()">
    <button onclick="expandAll(true)">Expand all</button><button onclick="expandAll(false)">Collapse all</button>
  </div>
  <table><thead><tr><th data-k="0">Status</th><th data-k="1">{esc(columns[0])}</th><th data-k="2">{esc(columns[1])}</th>
    <th data-k="3">{esc(columns[2])}</th><th data-k="4">Key shares sent</th><th data-k="5">PQ groups offered</th>
    <th data-k="6">Other issues</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
  <p class="legend">
    <b>PQ ready</b>: the client offers a hybrid ML-KEM group and sends a key share for it, so PQ-ready servers
    use it straight away. <b>Partial</b>: it lists ML-KEM without a key share (PQ only happens if the server
    insists), or offers only the obsolete Kyber draft. <b>Not ready</b>: classical groups only, or no TLS 1.3.
    In the details, PQ groups are green, the obsolete draft is amber, and groups with a key share are outlined.
    {legend_extra}
  </p>
</div><script>{JS}</script></body></html>"""


# --------------------------------------------------------------------- main
def main_report(argv):
    ap = argparse.ArgumentParser(prog="tls_client_check.py report",
                                 description="Merge JSON results from many machines into one HTML report.")
    ap.add_argument("files", nargs="+")
    ap.add_argument("-o", "--output", default="tls_clients_report.html")
    args = ap.parse_args(argv)
    paths = []
    for f in args.files:
        paths += sorted(glob.glob(f)) or [f]
    machines, results = [], []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError) as e:
            print(f"skipping {p}: {e}", file=sys.stderr)
            continue
        if d.get("tool") != "tls_client_check":
            print(f"skipping {p}: not a tls_client_check result", file=sys.stderr)
            continue
        machines.append(d)
        results += d["results"]
    if not results:
        sys.exit("No results to report.")
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render_report(results, "TLS/HTTPS Client Post-Quantum Readiness",
                               f"Generated {now} · {len(machines)} machine(s) · {len(results)} client(s) · "
                               f"tls_client_check {VERSION}", machines))
    print(f"Report: {os.path.abspath(args.output)}")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "report":
        return main_report(sys.argv[2:])
    ap = argparse.ArgumentParser(description="Check this machine's TLS/HTTPS clients for post-quantum key exchange.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="To merge results from many machines:\n"
                                        "  python3 tls_client_check.py report results/*.json -o report.html")
    ap.add_argument("-o", "--output", help="JSON output path (default: <hostname>_tls_clients.json)")
    ap.add_argument("--html", nargs="?", const=True, help="also write an HTML report (optional path)")
    ap.add_argument("--no-browsers", action="store_true", help="don't launch headless browsers")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()
    data = collect_local(include_browsers=not args.no_browsers, verbose=not args.quiet)
    host = re.sub(r"[^A-Za-z0-9._-]", "_", data["machine"]["hostname"]) or "machine"
    out = args.output or f"{host}_tls_clients.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    if not args.quiet:
        print(f"\nTLS client PQC check - {data['machine']['hostname']} ({data['machine']['os']})")
        for r in data["results"]:
            print(f"  {STATUS_LABEL[r['status']]:<10} {r['client'][:44]:<44} key shares: "
                  f"{', '.join(r.get('key_shares', [])) or r.get('error', '-')}")
    print(f"\nResults: {os.path.abspath(out)}")
    if args.html:
        path = args.html if isinstance(args.html, str) else f"{host}_tls_clients_report.html"
        now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(render_report(data["results"], "TLS/HTTPS Client Post-Quantum Readiness",
                                   f"Generated {now} · {host} · tls_client_check {VERSION}", [data]))
        print(f"Report:  {os.path.abspath(path)}")
    sys.exit(2 if any(r["status"] in ("not_ready", "partial") for r in data["results"]) else 0)


if __name__ == "__main__":
    main()
