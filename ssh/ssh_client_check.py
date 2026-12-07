#!/usr/bin/env python3
"""
ssh_client_check.py - Check whether the SSH clients on this machine will use
post-quantum key exchange, and merge results from many machines into one
HTML report.

Run it on each client machine (laptop, jump host, CI runner, automation box).
It needs no network access and no credentials, and it changes nothing:

  1. OpenSSH configuration: for the default settings and for every host named in
     ~/.ssh/config (plus any --hosts you add), `ssh -G` prints the key-exchange
     list the client would really use after all config files, Match blocks and
     crypto policies are applied. The script also lists which files set
     KexAlgorithms.
  2. Live capture: it starts a throwaway SSH listener on 127.0.0.1, connects to it
     with every SSH client it can find (OpenSSH, Paramiko, AsyncSSH, PuTTY's plink,
     Dropbear's dbclient), records the algorithm list each one sends, and
     disconnects before authentication.

A client is rated on the algorithm it puts FIRST, because the client's
preference order decides what a session uses:
  PQ ready   - prefers an ML-KEM hybrid (mlkem768x25519-sha256 etc.)
  Partial    - prefers the sntrup761 hybrid (quantum-resistant, not the NIST standard)
  Not ready  - prefers classical key exchange, even if it supports PQ further down the list

Usage:
  python3 ssh_client_check.py                         # check this machine, write <hostname>_ssh_clients.json
  python3 ssh_client_check.py --hosts bastion,git01   # also evaluate these host names with ssh -G
  python3 ssh_client_check.py --html                  # also write an HTML report for this machine
  python3 ssh_client_check.py report results/*.json -o ssh_clients_report.html   # merge many machines

This file is deliberately standalone (standard library only, Python 3.8+) so you
can copy it to machines on its own or push it out with Ansible or similar.
ssh_pqc_collector.py imports its protocol and report code.
"""

import argparse
import asyncio
import datetime as dt
import getpass
import glob
import html
import json
import os
import platform
import queue
import re
import secrets
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

VERSION = "1.0"

# ---------------------------------------------------------------- algorithms
PQ_MLKEM = ("mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384")
PQ_OTHER = ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")
PQ_ALL = PQ_MLKEM + PQ_OTHER
STRICT_KEX_CLIENT = "kex-strict-c-v00@openssh.com"

# (category, regex, severity, reason). Kept in step with ssh_pqc_scan.py.
LEGACY_RULES = [
    ("kex", r"^diffie-hellman-group1-sha1$", "high", "1024-bit DH group with SHA-1"),
    ("kex", r"^diffie-hellman-group-exchange-sha1$", "high", "SHA-1 and possibly weak negotiated groups"),
    ("kex", r"^rsa1024-sha1$", "high", "1024-bit RSA with SHA-1"),
    ("kex", r"^diffie-hellman-group14-sha1$", "high", "SHA-1 exchange hash"),
    ("hostkey", r"^ssh-dss(-cert-v01@openssh\.com)?$", "high", "DSA: 1024-bit, removed from OpenSSH"),
    ("hostkey", r"^ssh-rsa(-cert-v01@openssh\.com)?$", "low", "accepts RSA host keys signed with SHA-1"),
    ("ciphers", r"^none$", "high", "no encryption"),
    ("ciphers", r"^(arcfour|rc4)", "high", "RC4 is broken"),
    ("ciphers", r"^(3des|des)", "high", "64-bit block cipher (Sweet32)"),
    ("ciphers", r"^(blowfish|cast128)", "high", "64-bit block cipher"),
    ("ciphers", r"-cbc(@.*)?$", "high", "CBC mode (plaintext-recovery attacks)"),
    ("macs", r"^none$", "high", "no integrity protection"),
    ("macs", r"md5", "high", "MD5"),
    ("macs", r"^hmac-sha1", "low", "HMAC-SHA1 is still sound, but SHA-2 is best practice"),
    ("macs", r"^umac-64", "low", "64-bit tag"),
]

STATUS_ORDER = {"not_ready": 0, "partial": 1, "error": 2, "ready": 3}
STATUS_LABEL = {"ready": "PQ ready", "partial": "Partial", "not_ready": "Not ready", "error": "Error"}


def is_marker(alg):
    """Pseudo-algorithms that signal extensions rather than real key exchange."""
    return alg.startswith(("ext-info-", "kex-strict-"))


# ------------------------------------------------------------ SSH protocol
def name_list(lst):
    data = ",".join(lst).encode()
    return struct.pack(">I", len(data)) + data


def build_packet(payload, block=8):
    pad = block - ((5 + len(payload)) % block)
    if pad < 4:
        pad += block
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + secrets.token_bytes(pad)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf += chunk
    return buf


def read_ident(sock):
    """Read the peer's SSH identification string, skipping any preamble lines."""
    for _ in range(50):
        line = b""
        while not line.endswith(b"\n"):
            c = sock.recv(1)
            if not c:
                raise ConnectionError("connection closed before SSH identification")
            line += c
            if len(line) > 1024:
                raise ValueError("identification line too long")
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        if text.startswith("SSH-"):
            return text
    raise ValueError("no SSH identification string received")


def parse_kexinit(payload):
    pos = 17
    out = {}
    for f in ("kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
              "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"):
        n = struct.unpack(">I", payload[pos:pos + 4])[0]
        pos += 4
        out[f] = [a for a in payload[pos:pos + n].decode("ascii", "replace").split(",") if a]
        pos += n
    return out


def read_kexinit(sock):
    for _ in range(8):
        length = struct.unpack(">I", recv_exact(sock, 4))[0]
        if length < 5 or length > 256 * 1024:
            raise ValueError(f"unexpected packet length {length}")
        body = recv_exact(sock, length)
        payload = body[1:length - body[0]]
        if payload and payload[0] == 20:
            return parse_kexinit(payload)
    raise ValueError("peer did not send KEXINIT")


SERVER_IDENT = "SSH-2.0-OpenSSH_10.2 pqc-collector"


def server_kexinit():
    """A modern server's offer, so clients go ahead and send their own KEXINIT."""
    payload = bytes([20]) + secrets.token_bytes(16)
    payload += name_list(list(PQ_ALL) + [
        "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1",
        "kex-strict-s-v00@openssh.com"])
    payload += name_list(["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"])
    ciphers = ["chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
               "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "aes256-cbc"]
    macs = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256",
            "hmac-sha2-512", "hmac-sha1"]
    payload += name_list(ciphers) * 2 + name_list(macs) * 2
    payload += name_list(["none", "zlib@openssh.com"]) * 2 + name_list([]) * 2 + b"\x00" + b"\x00" * 4
    return build_packet(payload)


def disconnect_packet(message):
    msg = message.encode()
    payload = bytes([1]) + struct.pack(">I", 11) + struct.pack(">I", len(msg)) + msg + struct.pack(">I", 0)
    return build_packet(payload)


def capture_client(conn, timeout=10.0, farewell=None):
    """Server side of the handshake up to the client's KEXINIT. Returns a dict."""
    conn.settimeout(timeout)
    conn.sendall((SERVER_IDENT + "\r\n").encode())
    ident = read_ident(conn)
    conn.sendall(server_kexinit())
    k = read_kexinit(conn)
    if farewell:
        try:
            conn.sendall(disconnect_packet(farewell(ident, k)))
        except OSError:
            pass
    return {"banner": ident, "kex": k["kex"], "hostkey": k["hostkey"],
            "ciphers": list(dict.fromkeys(k["enc_c2s"] + k["enc_s2c"])),
            "macs": list(dict.fromkeys(k["mac_c2s"] + k["mac_s2c"]))}


class CaptureServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """Threaded listener that hands every captured client KEXINIT to on_capture()."""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, on_capture, farewell=None, timeout=10.0):
        self.on_capture, self.farewell, self.capture_timeout = on_capture, farewell, timeout
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, _CaptureHandler)


class _CaptureHandler(socketserver.BaseRequestHandler):
    def handle(self):
        peer = self.client_address
        rec = {"peer_ip": peer[0], "peer_port": peer[1],
               "time": dt.datetime.now().astimezone().isoformat(timespec="seconds")}
        try:
            rec.update(capture_client(self.request, self.server.capture_timeout, self.server.farewell))
        except Exception as e:
            rec["error"] = f"{type(e).__name__}: {e}"
        self.server.on_capture(rec)


# --------------------------------------------------------------- assessment
def software_from_banner(banner):
    parts = banner.split("-", 2)
    return parts[2] if len(parts) > 2 else banner


def openssh_version(text):
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def classify_legacy(lists):
    out = []
    for cat in ("kex", "hostkey", "ciphers", "macs"):
        for algo in lists.get(cat, []):
            for rule_cat, pattern, sev, reason in LEGACY_RULES:
                if rule_cat == cat and re.search(pattern, algo):
                    out.append({"category": cat, "algorithm": algo, "severity": sev, "reason": reason})
                    break
    return sorted(out, key=lambda x: x["severity"] != "high")


def suggested_kex_line(kex):
    weak = {x["algorithm"] for x in classify_legacy({"kex": kex}) if x["severity"] == "high"}
    real = [a for a in kex if not is_marker(a) and a not in weak]
    pq = [a for a in PQ_MLKEM if a in real] + [a for a in PQ_OTHER if a in real]
    if not pq:
        return None
    rest = [a for a in real if a not in pq]
    return "KexAlgorithms " + ",".join(pq + rest)


def assess_client(rec, check_strict=True):
    """Rate one client's algorithm lists. rec needs kex/hostkey/ciphers/macs and software."""
    findings, recs = [], []
    if rec.get("error"):
        rec.update(status="error", preferred="", pq_supported=[], legacy=[], legacy_high=0, legacy_low=0,
                   findings=[rec["error"]], recommendations=rec.get("recommendations", []))
        return rec
    kex = rec.get("kex", [])
    real = [a for a in kex if not is_marker(a)]
    preferred = real[0] if real else ""
    pq = [a for a in real if a in PQ_ALL]
    rec["preferred"], rec["pq_supported"] = preferred, pq
    sw = rec.get("software", "")
    ver = openssh_version(sw)

    if preferred in PQ_MLKEM:
        rec["status"] = "ready"
        findings.append(f"Prefers {preferred} (ML-KEM hybrid).")
    elif preferred in PQ_OTHER:
        rec["status"] = "partial"
        findings.append(f"Prefers {preferred}: post-quantum hybrid, but not the NIST-standardised ML-KEM.")
    elif pq:
        rec["status"] = "not_ready"
        findings.append(f"Supports {', '.join(pq)} but prefers classical {preferred}. Sessions stay classical "
                        "even with PQ-ready servers.")
        line = suggested_kex_line(kex)
        target = rec.get("applies_to", "")
        per_host = rec.get("method", "").startswith("config") and target and not target.startswith("default")
        where = (f"in the 'Host {target}' block of the SSH config" if per_host
                 else "in ~/.ssh/config under 'Host *' (or the system ssh_config)")
        if ver or "openssh" in sw.lower():
            recs.append(f"Move the PQ algorithm to the front of KexAlgorithms {where}:  {line}")
        else:
            recs.append("Reorder this client's key-exchange preferences so the PQ algorithm comes first.")
    else:
        rec["status"] = "not_ready"
        findings.append(f"No post-quantum key exchange offered (prefers {preferred or 'nothing'}).")

    if rec["status"] != "ready":
        if ver:
            if ver < (8, 5):
                recs.append(f"{sw}: upgrade the OpenSSH client (9.9+ for ML-KEM, 10.0+ for ML-KEM by default).")
            elif ver < (9, 9):
                recs.append(f"{sw} cannot do ML-KEM. Upgrade the OpenSSH client to 9.9+ (10.0+ for it as the default).")
            elif not any(a in PQ_MLKEM for a in pq):
                recs.append(f"{sw} supports mlkem768x25519-sha256 but doesn't offer it: a KexAlgorithms setting "
                            "or crypto policy is overriding the defaults.")
        elif "paramiko" in sw.lower() and not pq:
            recs.append(f"{sw}: older Paramiko releases have no post-quantum key exchange. Upgrade Paramiko "
                        "(recent releases prefer mlkem768x25519-sha256) or use the system OpenSSH client.")
        elif "asyncssh" in sw.lower() and not pq:
            recs.append(f"{sw}: upgrade AsyncSSH and the 'cryptography' package (or install liboqs) to get "
                        "ML-KEM/sntrup761 hybrids.")
        elif "putty" in sw.lower():
            recs.append("Upgrade PuTTY (0.83+ supports mlkem768x25519-sha256) and check the KEX preference "
                        "order in its settings.")
        elif not pq:
            recs.append(f"Check whether {sw or 'this client'} has a version with ML-KEM support.")

    lists = {c: rec.get(c, []) for c in ("kex", "hostkey", "ciphers", "macs")}
    legacy = classify_legacy(lists)
    if check_strict and kex and STRICT_KEX_CLIENT not in kex:
        legacy.insert(0, {"category": "kex", "algorithm": STRICT_KEX_CLIENT + " (missing)", "severity": "high",
                          "reason": "no Terrapin (CVE-2023-48795) countermeasure"})
        recs.append("Upgrade the client to a version with the Terrapin fix (OpenSSH 9.6+, Paramiko 3.4+, "
                    "PuTTY 0.80+).")
    high = [x for x in legacy if x["severity"] == "high"]
    low = [x for x in legacy if x["severity"] == "low"]
    for x in high + low:
        findings.append(f"{x['severity'].capitalize()}: {x['algorithm']} – {x['reason']}.")
    if any(not x["algorithm"].endswith("(missing)") for x in high):
        low_sw = sw.lower()
        if "paramiko" in low_sw:
            recs.append("These are Paramiko's built-in fallbacks. To refuse them, pass disabled_algorithms="
                        "{'ciphers': [...], 'macs': [...], 'kex': [...]} to SSHClient.connect()/Transport.")
        elif "asyncssh" in low_sw:
            recs.append("These are AsyncSSH fallbacks. Restrict them with the kex_algs, encryption_algs and "
                        "mac_algs options of asyncssh.connect().")
        else:
            recs.append("Remove the high-severity algorithms from the client's configuration unless an old "
                        "server still needs them.")
    rec.update(legacy=legacy, legacy_high=len(high), legacy_low=len(low),
               findings=findings, recommendations=recs + rec.get("recommendations", []))
    return rec


# ------------------------------------------------------------ local checks
CONFIG_FILES = ["~/.ssh/config", "/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*.conf",
                "/etc/crypto-policies/back-ends/openssh.config",
                "/usr/local/etc/ssh/ssh_config", "/opt/homebrew/etc/ssh/ssh_config",
                "%PROGRAMDATA%/ssh/ssh_config"]


def run(cmd, timeout=15, stdin=subprocess.DEVNULL):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=stdin)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "", str(e)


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
        pretty = f"{platform.system()} {platform.release()}"
        if platform.system() == "Darwin":
            pretty = f"macOS {platform.mac_ver()[0]}"
    try:
        user = getpass.getuser()
    except Exception:
        user = ""
    return {"hostname": socket.gethostname(), "os": pretty, "user": user,
            "python": platform.python_version()}


def kex_config_sources():
    """Every KexAlgorithms line in the usual client config locations."""
    found = []
    for pattern in CONFIG_FILES:
        for path in sorted(glob.glob(os.path.expandvars(os.path.expanduser(pattern)))):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for n, line in enumerate(fh, 1):
                        s = line.strip()
                        if re.match(r"(?i)^kexalgorithms\b", s):
                            found.append(f"{path}:{n}: {s}")
            except OSError:
                continue
    return found


def config_hosts():
    """Concrete host names from 'Host' lines in ~/.ssh/config (wildcards and negations skipped)."""
    hosts = []
    path = os.path.expanduser("~/.ssh/config")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = re.match(r"(?i)^\s*host\s+(.+)$", line)
                if m:
                    for h in m.group(1).split():
                        if not any(c in h for c in "*?!") and h not in hosts:
                            hosts.append(h)
    except OSError:
        pass
    return hosts[:100]


def ssh_G(ssh, host):
    code, out, err = run([ssh, "-G", host])
    if code != 0:
        return None, err.strip()
    vals = {}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        if k in ("kexalgorithms", "hostkeyalgorithms", "ciphers", "macs"):
            vals[k] = [a for a in v.strip().split(",") if a]
    return vals, ""


def check_openssh_config(ssh, version_text, extra_hosts):
    """Evaluate the effective client settings for the default and for each named host."""
    results = []
    default, err = ssh_G(ssh, "pqc-default-check.invalid")
    if default is None:
        return [{"client": "OpenSSH", "applies_to": "default", "method": "config (ssh -G)",
                 "software": version_text, "error": f"ssh -G failed: {err}"}]

    def mkrec(applies, vals, note=""):
        return {"client": "OpenSSH", "applies_to": applies, "method": "config (ssh -G)",
                "software": version_text, "kex": vals.get("kexalgorithms", []),
                "hostkey": vals.get("hostkeyalgorithms", []), "ciphers": vals.get("ciphers", []),
                "macs": vals.get("macs", []), "notes": [note] if note else []}

    same, hosts = [], list(dict.fromkeys(config_hosts() + extra_hosts))
    for h in hosts:
        vals, err = ssh_G(ssh, h)
        if vals is None:
            continue
        if vals.get("kexalgorithms") == default.get("kexalgorithms") and h not in extra_hosts:
            same.append(h)
        else:
            results.append(mkrec(h, vals, "Effective settings for this host name."))
    note = "Default for any host without its own KexAlgorithms."
    if same:
        note += f" Also applies to these hosts in ~/.ssh/config: {', '.join(same)}."
    results.insert(0, mkrec("default (all hosts)", default, note))
    # ssh -G lists what the client will send, but not the Terrapin marker; that comes from the live test.
    for r in results:
        r["_skip_strict"] = True
    return results


def live_clients(ssh_path):
    """Connect each available SSH client to a loopback capture listener."""
    q = queue.Queue()
    srv = CaptureServer(("127.0.0.1", 0), q.put, farewell=lambda i, k: "pqc client check - capture complete",
                        timeout=8)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    results = []

    def collect(label, version, fn, timeout=12):
        while not q.empty():
            q.get_nowait()
        try:
            fn()
        except Exception:
            pass  # failing to log in is expected; we only need the KEXINIT
        try:
            rec = q.get(timeout=timeout)
        except queue.Empty:
            rec = {"error": "client did not connect or send its algorithm list"}
        rec.update(client=label, applies_to="live test (default settings)", method="live capture")
        rec["software"] = software_from_banner(rec.get("banner", "")) if rec.get("banner") else version
        results.append(rec)

    devnull = os.devnull
    if ssh_path:
        cmd = [ssh_path, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
               "-o", f"UserKnownHostsFile={devnull}", "-o", "GlobalKnownHostsFile=" + devnull,
               "-o", "ConnectTimeout=5", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
               "-o", "LogLevel=QUIET", "-p", str(port), "pqc-check@127.0.0.1", "true"]
        collect("OpenSSH", "", lambda: run(cmd, timeout=10))

    try:
        import paramiko  # noqa: F401

        def go_paramiko():
            t = paramiko.Transport(("127.0.0.1", port))
            try:
                t.start_client(timeout=6)
            finally:
                t.close()
        collect(f"Paramiko {paramiko.__version__} (Python {platform.python_version()})",
                f"paramiko_{paramiko.__version__}", go_paramiko)
    except ImportError:
        pass

    try:
        import asyncssh

        async def _a():
            conn = await asyncssh.connect("127.0.0.1", port=port, known_hosts=None, username="pqc-check",
                                          client_keys=None, agent_path=None, password=None,
                                          login_timeout=6, connect_timeout=6)
            conn.close()

        def go_asyncssh():
            asyncio.run(asyncio.wait_for(_a(), 8))
        collect(f"AsyncSSH {asyncssh.__version__} (Python {platform.python_version()})",
                f"AsyncSSH_{asyncssh.__version__}", go_asyncssh)
    except ImportError:
        pass

    plink = shutil.which("plink")
    if plink:
        collect("PuTTY plink", "", lambda: run([plink, "-batch", "-ssh", "-P", str(port), "pqc-check@127.0.0.1",
                                                "exit"], timeout=10))
    dbclient = shutil.which("dbclient")
    if dbclient:
        collect("Dropbear dbclient", "", lambda: run([dbclient, "-y", "-y", "-p", str(port),
                                                      "pqc-check@127.0.0.1", "true"], timeout=10))
    srv.shutdown()
    srv.server_close()
    return results


def other_tools():
    """Tools worth knowing about that the checks above don't fully cover."""
    notes = []
    if shutil.which("ansible"):
        _, out, _ = run(["ansible", "--version"])
        first = out.splitlines()[0] if out else "ansible"
        notes.append(f"{first}: uses the system OpenSSH client by default (covered above). Any inventory with "
                     "ansible_connection=paramiko or network_cli with paramiko is not PQ.")
    for tool, hint in (("putty", "PuTTY GUI: check Connection → SSH → Kex for the algorithm order."),
                       ("winscp", "WinSCP uses PuTTY's SSH code: check its version and KEX order."),
                       ("git", "git uses the system OpenSSH client for ssh:// remotes (covered above).")):
        if shutil.which(tool):
            notes.append(hint)
    return notes


def collect_local(extra_hosts, do_live=True):
    info = machine_info()
    results, notes = [], []
    ssh = shutil.which("ssh")
    version_text = ""
    if ssh:
        _, out, err = run([ssh, "-V"])
        version_text = (err or out).strip().split(",")[0]
        results += check_openssh_config(ssh, version_text, extra_hosts)
    else:
        notes.append("No OpenSSH client (ssh) found on PATH.")
    if do_live:
        results += live_clients(ssh)
    for r in results:
        r["machine"] = info["hostname"]
        skip = r.pop("_skip_strict", False)
        assess_client(r, check_strict=not skip)
    return {"tool": "ssh_client_check", "version": VERSION,
            "generated": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "machine": info, "config_sources": kex_config_sources(), "notes": notes + other_tools(),
            "results": results}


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
  .cols { display:grid; grid-template-columns:1fr 1.4fr; gap:24px; }
  @media (max-width:800px) { .cols { grid-template-columns:1fr; } }
  ul { margin:0 0 12px; padding-left:18px; } li { overflow-wrap:anywhere; }
  dl { margin:0; display:grid; grid-template-columns:110px 1fr; gap:6px 12px; }
  dt { color:var(--muted); font-size:12px; } dd { margin:0; overflow-wrap:anywhere; }
  .chip { display:inline-block; font:11px ui-monospace,Menlo,Consolas,monospace; padding:1px 6px; margin:1px 0;
          border:1px solid var(--line); border-radius:4px; background:#fff; }
  .chip.pq { border-color:var(--ready); color:var(--ready); font-weight:600; }
  .chip.first { box-shadow:0 0 0 2px #1d1d1b22; }
  .chip.high { border-color:var(--notready); color:var(--notready); }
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


def chips(algos, preferred="", sev=None):
    sev = sev or {}
    out = []
    first_done = False
    for a in algos:
        cls = ["chip"]
        if a in PQ_ALL:
            cls.append("pq")
        elif a in sev:
            cls.append(sev[a][0])
        if a == preferred and not first_done:
            cls.append("first")
            first_done = True
        title = f' title="{esc(sev[a][0])}: {esc(sev[a][1])}"' if a in sev else ""
        out.append(f'<span class="{" ".join(cls)}"{title}>{esc(a)}</span>')
    return " ".join(out) or '<span class="muted">none</span>'


def render_report(results, title, subtitle, machines=None, columns=("Machine", "Client", "Applies to"),
                  legend_extra=""):
    """results: assessed client records. machines: optional list of per-machine context dicts."""
    counts = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    rated = len(results) - counts["error"]
    pct = round(100 * counts["ready"] / rated) if rated else 0
    results = sorted(results, key=lambda r: (STATUS_ORDER[r["status"]], str(r.get("machine", "")).lower(),
                                             str(r.get("client", "")).lower()))
    rows = []
    for i, r in enumerate(results):
        hi, lo = r.get("legacy_high", 0), r.get("legacy_low", 0)
        if r["status"] == "error":
            hyg = "—"
        else:
            parts = ([f'<span class="sev high">{hi} high</span>'] if hi else []) + \
                    ([f'<span class="sev low">{lo} low</span>'] if lo else [])
            hyg = " ".join(parts) or '<span class="muted">clean</span>'
        sevmap = {x["algorithm"]: (x["severity"], x["reason"]) for x in r.get("legacy", [])}
        pq = ", ".join(r.get("pq_supported", [])) or "—"
        detail = ""
        if r["status"] != "error":
            detail = f"""<dl>
              <dt>Software</dt><dd><code>{esc(r.get('banner') or r.get('software', ''))}</code></dd>
              <dt>Method</dt><dd>{esc(r.get('method', ''))}</dd>
              <dt>Key exchange</dt><dd>{chips(r.get('kex', []), r.get('preferred', ''), sevmap)}</dd>
              <dt>Host keys</dt><dd>{chips(r.get('hostkey', []), '', sevmap)}</dd>
              <dt>Ciphers</dt><dd>{chips(r.get('ciphers', []), '', sevmap)}</dd>
              <dt>MACs</dt><dd>{chips(r.get('macs', []), '', sevmap)}</dd>
            </dl>"""
        notes = "".join(f"<li>{esc(n)}</li>" for n in r.get("notes", []))
        findings = "".join(f"<li>{esc(f)}</li>" for f in r.get("findings", []))
        recs = "".join(f"<li>{esc(x)}</li>" for x in r.get("recommendations", []))
        c1, c2, c3 = (r.get("machine", ""), r.get("client", ""), r.get("applies_to", ""))
        search = esc(" ".join(str(x) for x in (c1, c2, c3, r.get("software", ""), STATUS_LABEL[r["status"]])).lower())
        rows.append(f"""
        <tr class="row" data-status="{r['status']}" data-search="{search}" onclick="toggle({i})">
          <td><span class="badge {r['status']}">{STATUS_LABEL[r['status']]}</span></td>
          <td class="strong">{esc(c1)}</td>
          <td>{esc(c2)}{'' if r.get('software', '') in ('', c2) else '<div class="muted mono">' + esc(r.get('software', '')) + '</div>'}</td>
          <td>{esc(c3)}</td>
          <td class="mono">{esc(r.get('preferred', '') or '—')}</td>
          <td class="mono">{esc(pq)}</td>
          <td data-sort="{hi * 1000 + lo}">{hyg}</td>
        </tr>
        <tr class="detail" id="d{i}"><td colspan="7"><div class="cols">
          <div><h4>Findings</h4><ul>{findings}</ul>
            {'<h4>Recommended actions</h4><ul>' + recs + '</ul>' if recs else ''}
            {'<h4>Notes</h4><ul>' + notes + '</ul>' if notes else ''}</div>
          <div>{detail}</div></div></td></tr>""")

    mblocks = ""
    for m in machines or []:
        items = [f"<li><b>Config lines setting KexAlgorithms:</b> "
                 f"{'<br>'.join('<code>' + esc(s) + '</code>' for s in m.get('config_sources', [])) or 'none (built-in defaults)'}</li>"]
        items += [f"<li>{esc(n)}</li>" for n in m.get("notes", [])]
        info = m.get("machine", {})
        mblocks += (f'<div class="machine"><b>{esc(info.get("hostname", ""))}</b> '
                    f'<span class="muted">· {esc(info.get("os", ""))} · user {esc(info.get("user", ""))} · '
                    f'checked {esc(m.get("generated", ""))}</span><ul>{"".join(items)}</ul></div>')

    bar = "".join(f'<span style="width:{100 * counts[k] / max(len(results), 1):.2f}%;background:var(--{c})"></span>'
                  for k, c in (("ready", "ready"), ("partial", "partial"), ("not_ready", "notready"), ("error", "error")))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title><style>{CSS}</style></head>
<body><div class="wrap">
  <h1>{esc(title)}</h1>
  <div class="sub">{esc(subtitle)}</div>
  <div class="tiles">
    <div class="tile" data-f="all"><div class="n">{pct}%</div><div class="l">of clients prefer ML-KEM</div></div>
    <div class="tile ready" data-f="ready"><div class="n">{counts['ready']}</div><div class="l">PQ ready (ML-KEM first)</div></div>
    <div class="tile partial" data-f="partial"><div class="n">{counts['partial']}</div><div class="l">Partial (sntrup761 first)</div></div>
    <div class="tile not_ready" data-f="not_ready"><div class="n">{counts['not_ready']}</div><div class="l">Not ready (classical first)</div></div>
    <div class="tile error" data-f="error"><div class="n">{counts['error']}</div><div class="l">Errors</div></div>
  </div>
  <div class="bar">{bar}</div>
  {mblocks}
  <div class="tools">
    <input id="q" placeholder="Filter by machine, client, software or status…" oninput="apply()">
    <button onclick="expandAll(true)">Expand all</button><button onclick="expandAll(false)">Collapse all</button>
  </div>
  <table><thead><tr><th data-k="0">Status</th><th data-k="1">{esc(columns[0])}</th><th data-k="2">{esc(columns[1])}</th>
    <th data-k="3">{esc(columns[2])}</th><th data-k="4">Preferred KEX</th><th data-k="5">PQ KEX supported</th>
    <th data-k="6">Legacy algorithms</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
  <p class="legend">
    Clients are rated on the key exchange they list <b>first</b>, because the client's preference order decides
    what a session uses. <b>PQ ready</b>: prefers an ML-KEM hybrid. <b>Partial</b>: prefers the sntrup761 hybrid, which is
    quantum-resistant but not the NIST standard. <b>Not ready</b>: prefers classical key exchange. That includes clients
    that support PQ further down their list, since they only get PQ from servers that support nothing else.
    In the details, PQ algorithms are shown in green and the preferred one is outlined.
    Legacy algorithms are rated <span class="sev high">high</span> (remove) or <span class="sev low">low</span>
    (remove when convenient). Hover over a highlighted algorithm to see why it's flagged. {legend_extra}
  </p>
</div><script>{JS}</script></body></html>"""


# --------------------------------------------------------------------- main
def print_summary(data):
    m = data["machine"]
    print(f"\nSSH client PQC check - {m['hostname']} ({m['os']})")
    for r in data["results"]:
        print(f"  {STATUS_LABEL[r['status']]:<10} {r['client']:<40} {r['applies_to']:<30} "
              f"prefers {r.get('preferred') or '-'}")
    if data["config_sources"]:
        print("  KexAlgorithms set in:")
        for s in data["config_sources"]:
            print("    " + s)


def main_report(argv):
    ap = argparse.ArgumentParser(prog="ssh_client_check.py report",
                                 description="Merge JSON results from many machines into one HTML report.")
    ap.add_argument("files", nargs="+", help="JSON files written by ssh_client_check.py (globs allowed)")
    ap.add_argument("-o", "--output", default="ssh_clients_report.html")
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
        if d.get("tool") != "ssh_client_check":
            print(f"skipping {p}: not an ssh_client_check result", file=sys.stderr)
            continue
        machines.append(d)
        results += d["results"]
    if not results:
        sys.exit("No results to report.")
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render_report(results, "SSH Client Post-Quantum Readiness",
                               f"Generated {now} · {len(machines)} machine(s) · {len(results)} client configuration(s) · "
                               f"ssh_client_check {VERSION}", machines))
    print(f"Report: {os.path.abspath(args.output)}")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "report":
        return main_report(sys.argv[2:])
    ap = argparse.ArgumentParser(description="Check this machine's SSH clients for post-quantum key exchange.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="To merge results from many machines:\n"
                                        "  python3 ssh_client_check.py report results/*.json -o report.html")
    ap.add_argument("--hosts", default="", help="comma-separated host names to evaluate with ssh -G")
    ap.add_argument("-o", "--output", help="JSON output path (default: <hostname>_ssh_clients.json)")
    ap.add_argument("--html", nargs="?", const=True, help="also write an HTML report (optional path)")
    ap.add_argument("--no-live", action="store_true", help="skip the loopback live capture")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    data = collect_local([h.strip() for h in args.hosts.split(",") if h.strip()], do_live=not args.no_live)
    host = re.sub(r"[^A-Za-z0-9._-]", "_", data["machine"]["hostname"]) or "machine"
    out = args.output or f"{host}_ssh_clients.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    if not args.quiet:
        print_summary(data)
    print(f"\nResults: {os.path.abspath(out)}")
    if args.html:
        path = args.html if isinstance(args.html, str) else f"{host}_ssh_clients_report.html"
        now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(render_report(data["results"], "SSH Client Post-Quantum Readiness",
                                   f"Generated {now} · {host} · ssh_client_check {VERSION}", [data]))
        print(f"Report:  {os.path.abspath(path)}")
    bad = any(r["status"] in ("not_ready", "partial") for r in data["results"])
    sys.exit(2 if bad else 0)


if __name__ == "__main__":
    main()
