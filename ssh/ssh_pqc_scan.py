#!/usr/bin/env python3
"""
ssh_pqc_scan.py - Check SSH servers for post-quantum key exchange support
and write a self-contained HTML report.

It needs no credentials and no third-party packages. SSH servers advertise
their algorithms (SSH_MSG_KEXINIT) before authentication, so the script
connects, reads that message and disconnects. Nothing is logged in to or changed.

Targets can be given as any mix of:
  - a hostname or IP:            web01   10.0.0.5   10.0.0.5:2222   [2001:db8::1]:22
  - a CIDR range:                10.0.0.0/24  (expanded to its host addresses)
  - a .txt file:                 one target per line, '#' comments allowed
  - a .csv file:                 uses a host/hostname/ip/address/target column
                                 (first column if no header matches) and an
                                 optional 'port' column

Examples:
  python3 ssh_pqc_scan.py web01
  python3 ssh_pqc_scan.py hosts.txt -o ssh_report.html
  python3 ssh_pqc_scan.py inventory.csv 10.0.5.0/24 --workers 64 --csv results.csv
"""

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import sys
import time

VERSION = "1.2"

# ---------------------------------------------------------------- algorithms
PQ_MLKEM = {
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
}
PQ_OTHER = {
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
# Legacy algorithm rules: (category, regex, severity, reason).
#   high - known practical weakness or broken primitive; remove.
#   low  - not practically exploitable today, but below current best practice;
#          remove when convenient (often still in OpenSSH defaults).
LEGACY_RULES = [
    ("kex", r"^diffie-hellman-group1-sha1$", "high", "1024-bit DH group with SHA-1"),
    ("kex", r"^diffie-hellman-group-exchange-sha1$", "high", "SHA-1 and possibly weak negotiated groups"),
    ("kex", r"^rsa1024-sha1$", "high", "1024-bit RSA with SHA-1"),
    ("kex", r"^diffie-hellman-group14-sha1$", "high", "SHA-1 exchange hash"),
    ("hostkey", r"^ssh-dss(-cert-v01@openssh\.com)?$", "high", "DSA: 1024-bit, removed from OpenSSH"),
    ("hostkey", r"^ssh-rsa(-cert-v01@openssh\.com)?$", "low", "RSA signatures with SHA-1 (disabled by default since OpenSSH 8.8)"),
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
SEVERITY_RANK = {"high": 0, "low": 1}
STRICT_KEX = "kex-strict-s-v00@openssh.com"  # Terrapin (CVE-2023-48795) countermeasure

STATUS_ORDER = {"not_ready": 0, "partial": 1, "error": 2, "ready": 3}
STATUS_LABEL = {
    "ready": "PQ ready",
    "partial": "Partial",
    "not_ready": "Not ready",
    "error": "Unreachable",
}

# ------------------------------------------------------------- target input
HOST_COLUMNS = ("host", "hostname", "ip", "address", "ip_address", "target", "fqdn", "name")
MAX_CIDR_HOSTS = 4096


def split_host_port(token, default_port):
    token = token.strip()
    m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", token)  # [v6]:port
    if m:
        return m.group(1), int(m.group(2) or default_port)
    if token.count(":") == 1:  # host:port (a bare IPv6 address has several colons)
        host, port = token.split(":")
        if port.isdigit():
            return host, int(port)
    return token, default_port


def expand_token(token, default_port, port_override=None):
    """Turn one target string into a list of (host, port)."""
    token = token.strip()
    if not token or token.startswith("#"):
        return []
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if net.num_addresses > MAX_CIDR_HOSTS:
                raise SystemExit(f"CIDR {token} has {net.num_addresses} addresses; the limit is {MAX_CIDR_HOSTS}.")
            hosts = list(net.hosts()) or [net.network_address]
            return [(str(h), port_override or default_port) for h in hosts]
    host, port = split_host_port(token, default_port)
    return [(host, port_override or port)]


def load_targets(items, default_port):
    targets = []
    for item in items:
        if os.path.isfile(item):
            if item.lower().endswith(".csv"):
                targets += load_csv(item, default_port)
            else:
                with open(item, encoding="utf-8-sig") as fh:
                    for line in fh:
                        line = line.split("#", 1)[0].strip()
                        for tok in re.split(r"[\s,]+", line):
                            targets += expand_token(tok, default_port)
        else:
            targets += expand_token(item, default_port)
    seen, unique = set(), []
    for t in targets:
        key = (t[0].lower(), t[1])
        if key not in seen:
            seen.add(key)
            unique.append(t)
    return unique


def load_csv(path, default_port):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.reader(fh))
    rows = [r for r in rows if any(c.strip() for c in r)]
    if not rows:
        return []
    header = [c.strip().lower() for c in rows[0]]
    host_idx = next((header.index(c) for c in HOST_COLUMNS if c in header), None)
    port_idx = header.index("port") if "port" in header else None
    if host_idx is None:  # no recognisable header: first column, every row
        host_idx, body = 0, rows
        if expand_token_safe(rows[0][0]) is None:
            body = rows[1:]
    else:
        body = rows[1:]
    out = []
    for r in body:
        if host_idx >= len(r) or not r[host_idx].strip():
            continue
        override = None
        if port_idx is not None and port_idx < len(r) and r[port_idx].strip().isdigit():
            override = int(r[port_idx].strip())
        out += expand_token(r[host_idx], default_port, override)
    return out


def expand_token_safe(tok):
    """Rough check that a cell looks like a host, so a header row is skipped."""
    tok = tok.strip()
    if re.match(r"^[A-Za-z0-9.\-:\[\]/_]+$", tok) and tok.lower() not in HOST_COLUMNS:
        return tok
    return None


# ------------------------------------------------------------------ probing
def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def read_banner(sock):
    """Read lines until the SSH identification string (RFC 4253 4.2)."""
    for _ in range(50):
        line = b""
        while not line.endswith(b"\n"):
            c = sock.recv(1)
            if not c:
                raise ConnectionError("connection closed before SSH banner")
            line += c
            if len(line) > 1024:
                raise ValueError("banner line too long")
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        if text.startswith("SSH-"):
            return text
    raise ValueError("no SSH banner received (not an SSH service?)")


def name_list(lst):
    data = ",".join(lst).encode()
    return struct.pack(">I", len(data)) + data


def build_client_kexinit():
    """A normal-looking KEXINIT, so servers that wait for the client's message also respond."""
    payload = bytes([20]) + secrets.token_bytes(16)
    payload += name_list(sorted(PQ_MLKEM | PQ_OTHER) + [
        "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
        "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1"])
    payload += name_list(["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"])
    ciphers = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
               "aes256-ctr", "aes128-ctr"]
    macs = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"]
    payload += name_list(ciphers) * 2 + name_list(macs) * 2
    payload += name_list(["none"]) * 2 + name_list([]) * 2
    payload += b"\x00" + b"\x00\x00\x00\x00"
    block = 8
    pad = block - ((5 + len(payload)) % block)
    if pad < 4:
        pad += block
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + secrets.token_bytes(pad)


def read_kexinit(sock):
    for _ in range(5):  # skip any SSH_MSG_IGNORE/DEBUG that precede KEXINIT
        length = struct.unpack(">I", recv_exact(sock, 4))[0]
        if length < 5 or length > 256 * 1024:
            raise ValueError(f"unexpected packet length {length}")
        body = recv_exact(sock, length)
        pad = body[0]
        payload = body[1:length - pad]
        if payload and payload[0] == 20:
            return parse_kexinit(payload)
    raise ValueError("server did not send KEXINIT")


def parse_kexinit(payload):
    pos = 17  # message code + 16-byte cookie
    fields = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
              "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]
    out = {}
    for f in fields:
        n = struct.unpack(">I", payload[pos:pos + 4])[0]
        pos += 4
        raw = payload[pos:pos + n].decode("ascii", "replace")
        pos += n
        out[f] = [a for a in raw.split(",") if a]
    return out


TRANSIENT_ERRORS = ("connection closed", "Connection reset", "timed out")


def probe_with_retry(host, port, timeout, retries):
    """Retry transient failures, e.g. sshd's MaxStartups dropping bursts of connections."""
    for attempt in range(retries + 1):
        r = probe(host, port, timeout)
        if r["status"] != "error" or not any(t in r["error"] for t in TRANSIENT_ERRORS) or attempt == retries:
            return r
        time.sleep(0.5 * (attempt + 1) + secrets.randbelow(500) / 1000)
    return r


def probe(host, port, timeout):
    result = {"host": host, "port": port, "ip": "", "banner": "", "software": "",
              "kex": [], "hostkey": [], "ciphers": [], "macs": [], "error": "", "elapsed_ms": 0}
    start = time.monotonic()
    sock = None
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        last_err = None
        for family, stype, proto, _, addr in infos:
            try:
                sock = socket.socket(family, stype, proto)
                sock.settimeout(timeout)
                sock.connect(addr)
                result["ip"] = addr[0]
                break
            except OSError as e:
                last_err = e
                sock.close()
                sock = None
        if sock is None:
            raise last_err or OSError("could not connect")
        banner = read_banner(sock)
        result["banner"] = banner
        parts = banner.split("-", 2)
        result["software"] = parts[2] if len(parts) > 2 else ""
        sock.sendall(f"SSH-2.0-PQCScan_{VERSION}\r\n".encode())
        sock.sendall(build_client_kexinit())
        k = read_kexinit(sock)
        result["kex"] = k["kex"]
        result["hostkey"] = k["hostkey"]
        result["ciphers"] = list(dict.fromkeys(k["enc_s2c"] + k["enc_c2s"]))
        result["macs"] = list(dict.fromkeys(k["mac_s2c"] + k["mac_c2s"]))
    except socket.gaierror as e:
        result["error"] = f"DNS lookup failed: {e.strerror or e}"
    except socket.timeout:
        result["error"] = "timed out"
    except ConnectionRefusedError:
        result["error"] = "connection refused"
    except Exception as e:  # report every other failure per host and keep going
        result["error"] = f"{type(e).__name__}: {e}"
    finally:
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        result["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    return assess(result)


# --------------------------------------------------------------- assessment
def openssh_version(software):
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", software)
    return (int(m.group(1)), int(m.group(2))) if m else None


def assess(r):
    findings, recs = [], []
    if r["error"]:
        r.update(status="error", pq_kex=[], findings=[r["error"]],
                 recommendations=["Check that the host is up and that SSH listens on this port, "
                                  "and that a firewall isn't blocking the scanner."])
        return r

    kex = r["kex"]
    mlkem = [a for a in kex if a in PQ_MLKEM]
    other_pq = [a for a in kex if a in PQ_OTHER]
    r["pq_kex"] = mlkem + other_pq
    r["strict_kex"] = STRICT_KEX in kex
    ver = openssh_version(r["software"])
    sw = r["software"] or "unknown"

    if mlkem:
        r["status"] = "ready"
        findings.append(f"Offers ML-KEM hybrid key exchange ({', '.join(mlkem)}).")
    elif other_pq:
        r["status"] = "partial"
        findings.append(f"Offers PQ hybrid key exchange, but only sntrup761 ({', '.join(other_pq)}), "
                        "not the NIST-standardised ML-KEM.")
    else:
        r["status"] = "not_ready"
        findings.append("No post-quantum key exchange offered. Sessions can be recorded now and decrypted later.")

    if r["status"] != "ready":
        if ver and ver < (8, 5):
            recs.append(f"{sw} predates PQ support. Upgrade to OpenSSH 10.0 or later (ML-KEM hybrid is the default there).")
        elif ver and ver < (9, 9):
            if not other_pq:
                recs.append(f"{sw} supports sntrup761x25519-sha512 but it isn't offered: check for a KexAlgorithms "
                            "override in sshd_config (and files in sshd_config.d).")
            recs.append(f"Upgrade {sw} to OpenSSH 9.9+ (ideally 10.0+) to get mlkem768x25519-sha256.")
        elif ver:
            recs.append(f"{sw} supports mlkem768x25519-sha256 but doesn't offer it. A KexAlgorithms line in "
                        "sshd_config (or sshd_config.d, or a system crypto policy) is overriding the defaults. "
                        "Add mlkem768x25519-sha256 at the front of the list.")
        else:
            recs.append(f"Not OpenSSH ({sw}). Check the vendor's documentation or roadmap for ML-KEM "
                        "(mlkem768x25519-sha256) support.")

    legacy = classify_legacy(r)
    high = [x for x in legacy if x["severity"] == "high"]
    low = [x for x in legacy if x["severity"] == "low"]
    if not r["strict_kex"] and ver is not None:
        high.append({"category": "kex", "algorithm": STRICT_KEX + " (missing)", "severity": "high",
                     "reason": "no Terrapin (CVE-2023-48795) countermeasure"})
    for sev, items in (("High", high), ("Low", low)):
        for x in items:
            findings.append(f"{sev}: {x['algorithm']} – {x['reason']}.")
    if any(x["algorithm"].startswith(STRICT_KEX) for x in high):
        recs.append("Upgrade to OpenSSH 9.6 or later to get the Terrapin fix.")
    if any(not x["algorithm"].startswith(STRICT_KEX) for x in high):
        recs.append("Remove the high-severity algorithms unless a specific old client still needs them.")
    if low:
        recs.append("Optional hardening: drop the low-severity algorithms (most are still in OpenSSH's defaults) "
                    "once you've confirmed no clients depend on them.")
    r["legacy"] = high + low
    r["weak"] = {c: [x["algorithm"] for x in legacy if x["category"] == c] for c in ("kex", "hostkey", "ciphers", "macs")}
    r["legacy_high"] = len(high)
    r["legacy_low"] = len(low)
    r["findings"], r["recommendations"] = findings, recs
    return r


def classify_legacy(r):
    out = []
    for cat in ("kex", "hostkey", "ciphers", "macs"):
        for algo in r[cat]:
            for rule_cat, pattern, sev, reason in LEGACY_RULES:
                if rule_cat == cat and re.search(pattern, algo):
                    out.append({"category": cat, "algorithm": algo, "severity": sev, "reason": reason})
                    break
    return sorted(out, key=lambda x: SEVERITY_RANK[x["severity"]])


# ------------------------------------------------------------------- report
def esc(s):
    return html.escape(str(s), quote=True)


def algo_chips(algos, highlight=(), sev=None):
    sev = sev or {}
    out = []
    for a in algos:
        if a in highlight:
            out.append(f'<span class="chip pq">{esc(a)}</span>')
        elif a in sev:
            out.append(f'<span class="chip {sev[a][0]}" title="{esc(sev[a][0])}: {esc(sev[a][1])}">{esc(a)}</span>')
        else:
            out.append(f'<span class="chip">{esc(a)}</span>')
    return " ".join(out) or '<span class="muted">none</span>'


def render_html(results, meta):
    counts = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    scanned = len(results) - counts["error"]
    pct = round(100 * counts["ready"] / scanned) if scanned else 0
    results = sorted(results, key=lambda r: (STATUS_ORDER[r["status"]], r["host"].lower(), r["port"]))

    rows = []
    for i, r in enumerate(results):
        pq = ", ".join(r.get("pq_kex", [])) or "—"
        hi, lo = r.get("legacy_high", 0), r.get("legacy_low", 0)
        if r["status"] == "error":
            hyg = "—"
        else:
            parts = ([f'<span class="sev high">{hi} high</span>'] if hi else []) + \
                    ([f'<span class="sev low">{lo} low</span>'] if lo else [])
            hyg = " ".join(parts) or '<span class="muted">clean</span>'
        sevmap = {x["algorithm"]: (x["severity"], x["reason"]) for x in r.get("legacy", [])}
        detail = ""
        if r["status"] != "error":
            detail = f"""
            <dl>
              <dt>Banner</dt><dd><code>{esc(r['banner'])}</code></dd>
              <dt>Resolved IP</dt><dd>{esc(r['ip'])}</dd>
              <dt>Key exchange</dt><dd>{algo_chips(r['kex'], r['pq_kex'], sevmap)}</dd>
              <dt>Host keys</dt><dd>{algo_chips(r['hostkey'], (), sevmap)}</dd>
              <dt>Ciphers</dt><dd>{algo_chips(r['ciphers'], (), sevmap)}</dd>
              <dt>MACs</dt><dd>{algo_chips(r['macs'], (), sevmap)}</dd>
            </dl>"""
        findings = "".join(f"<li>{esc(f)}</li>" for f in r["findings"])
        recs = "".join(f"<li>{esc(x)}</li>" for x in r["recommendations"])
        search = esc(f"{r['host']} {r['ip']} {r['software']} {STATUS_LABEL[r['status']]}".lower())
        rows.append(f"""
        <tr class="row" data-status="{r['status']}" data-search="{search}" onclick="toggle({i})">
          <td><span class="badge {r['status']}">{STATUS_LABEL[r['status']]}</span></td>
          <td class="host">{esc(r['host'])}<span class="muted">:{r['port']}</span></td>
          <td>{esc(r['software'] or r['error'])}</td>
          <td class="mono">{esc(pq)}</td>
          <td data-sort="{hi*1000+lo}">{hyg}</td>
        </tr>
        <tr class="detail" id="d{i}" data-status="{r['status']}" data-search="{search}"><td colspan="5">
          <div class="cols">
            <div><h4>Findings</h4><ul>{findings}</ul>
                 {'<h4>Recommended actions</h4><ul>' + recs + '</ul>' if recs else ''}</div>
            <div>{detail}</div>
          </div>
        </td></tr>""")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SSH Post-Quantum Readiness Report</title>
<style>
  :root {{ --bg:#f7f7f5; --card:#fff; --ink:#1d1d1b; --muted:#6b6b66; --line:#e4e3de;
          --ready:#1f7a4d; --partial:#b26b00; --notready:#b3261e; --error:#5f6368; }}
  * {{ box-sizing:border-box; font-feature-settings:"calt" 0, "liga" 0 !important; font-variant-ligatures:none; }}
  body {{ margin:0; font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); }}
  .wrap {{ max-width:1200px; margin:0 auto; padding:32px 24px 64px; }}
  h1 {{ font-size:24px; margin:0 0 4px; }} h4 {{ margin:0 0 6px; font-size:13px; }}
  .sub {{ color:var(--muted); margin-bottom:24px; }}
  .tiles {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:20px; }}
  .tile {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; cursor:pointer; }}
  .tile.active {{ outline:2px solid var(--ink); }}
  .tile .n {{ font-size:28px; font-weight:650; }} .tile .l {{ color:var(--muted); font-size:13px; }}
  .tile.ready .n {{ color:var(--ready); }} .tile.partial .n {{ color:var(--partial); }}
  .tile.not_ready .n {{ color:var(--notready); }} .tile.error .n {{ color:var(--error); }}
  .bar {{ height:8px; border-radius:4px; background:var(--line); overflow:hidden; margin:4px 0 24px; display:flex; }}
  .bar span {{ display:block; height:100%; }}
  .tools {{ display:flex; gap:8px; margin-bottom:12px; }}
  input {{ flex:1; padding:8px 12px; border:1px solid var(--line); border-radius:8px; font:inherit; background:var(--card); }}
  button {{ padding:8px 12px; border:1px solid var(--line); border-radius:8px; background:var(--card); font:inherit; cursor:pointer; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  th {{ text-align:left; font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted);
        padding:10px 12px; border-bottom:1px solid var(--line); background:#fbfbf9; cursor:pointer; user-select:none; }}
  td {{ padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
  tr.row {{ cursor:pointer; }} tr.row:hover {{ background:#fafaf7; }}
  tr.detail {{ display:none; background:#fcfcfa; }} tr.detail.open {{ display:table-row; }}
  .host {{ font-weight:600; }} .muted {{ color:var(--muted); font-weight:400; }}
  .mono, code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; color:#fff; white-space:nowrap; }}
  .badge.ready {{ background:var(--ready); }} .badge.partial {{ background:var(--partial); }}
  .badge.not_ready {{ background:var(--notready); }} .badge.error {{ background:var(--error); }}
  .cols {{ display:grid; grid-template-columns:1fr 1.4fr; gap:24px; }}
  @media (max-width:800px) {{ .cols {{ grid-template-columns:1fr; }} }}
  ul {{ margin:0 0 12px; padding-left:18px; }}
  dl {{ margin:0; display:grid; grid-template-columns:110px 1fr; gap:6px 12px; }}
  dt {{ color:var(--muted); font-size:12px; }} dd {{ margin:0; }}
  .chip {{ display:inline-block; font:11px ui-monospace,Menlo,Consolas,monospace; padding:1px 6px; margin:1px 0;
           border:1px solid var(--line); border-radius:4px; background:#fff; }}
  .chip.pq {{ border-color:var(--ready); color:var(--ready); font-weight:600; }}
  .chip.high {{ border-color:var(--notready); color:var(--notready); }}
  .chip.low {{ border-color:var(--partial); color:var(--partial); border-style:dashed; }}
  .sev {{ display:inline-block; font-size:12px; font-weight:600; padding:0 6px; border-radius:4px; }}
  .sev.high {{ color:var(--notready); background:#fbeaea; }} .sev.low {{ color:var(--partial); background:#fdf3e3; }}
  .legend {{ color:var(--muted); font-size:12px; margin-top:16px; }}
  @media print {{ tr.detail {{ display:table-row; }} .tools {{ display:none; }} }}
</style></head>
<body><div class="wrap">
  <h1>SSH Post-Quantum Readiness Report</h1>
  <div class="sub">Generated {esc(meta['generated'])} · {len(results)} target(s) · scan took {meta['duration']:.1f}s ·
    ssh_pqc_scan {VERSION}</div>

  <div class="tiles">
    <div class="tile" data-f="all"><div class="n">{pct}%</div><div class="l">of reachable hosts PQ ready</div></div>
    <div class="tile ready" data-f="ready"><div class="n">{counts['ready']}</div><div class="l">PQ ready (ML-KEM)</div></div>
    <div class="tile partial" data-f="partial"><div class="n">{counts['partial']}</div><div class="l">Partial (sntrup761 only)</div></div>
    <div class="tile not_ready" data-f="not_ready"><div class="n">{counts['not_ready']}</div><div class="l">Not ready (no PQ KEX)</div></div>
    <div class="tile error" data-f="error"><div class="n">{counts['error']}</div><div class="l">Unreachable / error</div></div>
  </div>
  <div class="bar">
    {''.join(f'<span style="width:{100*counts[k]/max(len(results),1):.2f}%;background:var(--{c})"></span>'
             for k, c in (("ready","ready"),("partial","partial"),("not_ready","notready"),("error","error")))}
  </div>

  <div class="tools">
    <input id="q" placeholder="Filter by host, IP, software or status…" oninput="apply()">
    <button onclick="expandAll(true)">Expand all</button><button onclick="expandAll(false)">Collapse all</button>
  </div>
  <table id="t">
    <thead><tr><th data-k="0">Status</th><th data-k="1">Host</th><th data-k="2">SSH software</th>
      <th data-k="3">PQ key exchange offered</th><th data-k="4">Legacy algorithms</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
  <p class="legend">
    <b>PQ ready</b>: the server offers an ML-KEM hybrid (mlkem768x25519-sha256 etc.).
    <b>Partial</b>: it offers only the older sntrup761x25519 hybrid. That is still quantum-resistant, but it isn't the NIST standard.
    <b>Not ready</b>: classical key exchange only.
    <b>Legacy algorithms</b> are rated <span class="sev high">high</span> (broken or practically weak: remove) or
    <span class="sev low">low</span> (sound today but below best practice, often still in OpenSSH defaults: remove when convenient).
    Hover over a highlighted algorithm to see why it's flagged.
    This report covers key exchange only. SSH host and user keys (Ed25519, RSA, ECDSA) have no standardised PQ replacement yet.
    A session only uses PQ key exchange when the <i>client</i> supports it too. The client's preference order decides which algorithm is used.
    Click a row for details.
  </p>
</div>
<script>
  let filter = "all";
  function toggle(i) {{ document.getElementById("d"+i).classList.toggle("open"); }}
  function expandAll(on) {{ document.querySelectorAll("tr.detail").forEach(r => {{
      if (r.previousElementSibling.style.display !== "none") r.classList.toggle("open", on); }}); }}
  function apply() {{
    const q = document.getElementById("q").value.toLowerCase().trim();
    document.querySelectorAll("tr.row").forEach(r => {{
      const ok = (filter === "all" || r.dataset.status === filter) && (!q || r.dataset.search.includes(q));
      r.style.display = ok ? "" : "none";
      if (!ok) r.nextElementSibling.classList.remove("open");
    }});
  }}
  document.querySelectorAll(".tile").forEach(t => t.onclick = () => {{
    filter = (filter === t.dataset.f) ? "all" : t.dataset.f;
    document.querySelectorAll(".tile").forEach(x => x.classList.toggle("active", x.dataset.f === filter && filter !== "all"));
    apply();
  }});
  const dir = {{}};
  document.querySelectorAll("th").forEach(th => th.onclick = () => {{
    const k = +th.dataset.k, tb = document.querySelector("tbody");
    dir[k] = !dir[k];
    const pairs = [...tb.querySelectorAll("tr.row")].map(r => [r, r.nextElementSibling]);
    pairs.sort((a, b) => {{
      const ca = a[0].children[k], cb = b[0].children[k];
      const x = ca.dataset.sort !== undefined ? +ca.dataset.sort : ca.innerText.toLowerCase();
      const y = cb.dataset.sort !== undefined ? +cb.dataset.sort : cb.innerText.toLowerCase();
      return (x < y ? -1 : x > y ? 1 : 0) * (dir[k] ? 1 : -1);
    }});
    pairs.forEach(([r, d]) => {{ tb.appendChild(r); tb.appendChild(d); }});
  }});
</script>
</body></html>"""


def write_csv(results, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "port", "ip", "status", "software", "pq_kex", "strict_kex",
                    "legacy_high", "legacy_low", "error", "recommendations"])
        for r in results:
            w.writerow([r["host"], r["port"], r["ip"], STATUS_LABEL[r["status"]], r["software"],
                        " ".join(r.get("pq_kex", [])), r.get("strict_kex", ""),
                        " ".join(x["algorithm"] for x in r.get("legacy", []) if x["severity"] == "high"),
                        " ".join(x["algorithm"] for x in r.get("legacy", []) if x["severity"] == "low"),
                        r["error"],
                        " | ".join(r["recommendations"])])


# --------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Scan SSH servers for post-quantum key exchange and write an HTML report.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Examples:")[1])
    ap.add_argument("targets", nargs="+", help="hostnames, IPs, host:port, CIDR ranges, or .txt/.csv files")
    ap.add_argument("-p", "--port", type=int, default=22, help="default SSH port (default 22)")
    ap.add_argument("-o", "--output", default="ssh_pqc_report.html", help="HTML report path")
    ap.add_argument("-w", "--workers", type=int, default=32, help="parallel connections (default 32)")
    ap.add_argument("-t", "--timeout", type=float, default=5.0, help="per-host timeout in seconds (default 5)")
    ap.add_argument("-r", "--retries", type=int, default=2, help="retries for dropped/timed-out connections (default 2)")
    ap.add_argument("--csv", help="also write results to this CSV file")
    ap.add_argument("--json", help="also write full results to this JSON file")
    ap.add_argument("-q", "--quiet", action="store_true", help="no per-host progress output")
    args = ap.parse_args()

    targets = load_targets(args.targets, args.port)
    if not targets:
        sys.exit("No targets found.")
    print(f"Scanning {len(targets)} target(s) with {min(args.workers, len(targets))} workers…", file=sys.stderr)

    start = time.monotonic()
    results = []
    with cf.ThreadPoolExecutor(max_workers=max(1, min(args.workers, len(targets)))) as pool:
        futs = {pool.submit(probe_with_retry, h, p, args.timeout, args.retries): (h, p) for h, p in targets}
        for n, fut in enumerate(cf.as_completed(futs), 1):
            r = fut.result()
            results.append(r)
            if not args.quiet:
                print(f"[{n}/{len(targets)}] {r['host']}:{r['port']:<5} {STATUS_LABEL[r['status']]:<12} "
                      f"{r['software'] or r['error']}", file=sys.stderr)
    meta = {"generated": dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
            "duration": time.monotonic() - start}

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render_html(results, meta))
    if args.csv:
        write_csv(results, args.csv)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"tool": "ssh_pqc_scan", "version": VERSION, "meta": meta, "results": results}, fh, indent=2)

    c = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    print(f"\nDone in {meta['duration']:.1f}s - ready {c['ready']}, partial {c['partial']}, "
          f"not ready {c['not_ready']}, unreachable {c['error']}", file=sys.stderr)
    print(f"Report: {os.path.abspath(args.output)}", file=sys.stderr)
    # Exit 2 if any reachable host is not ready, so it can gate CI or monitoring
    sys.exit(2 if c["not_ready"] or c["partial"] else 0)


if __name__ == "__main__":
    main()
