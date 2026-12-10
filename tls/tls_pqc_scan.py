#!/usr/bin/env python3
"""
tls_pqc_scan.py - Check HTTPS and other TLS services (mail, LDAP, databases, RDP...)
for post-quantum key exchange and write a self-contained HTML report.

It needs no third-party packages and no OpenSSL with ML-KEM support. The
scanner builds TLS 1.3 ClientHello messages itself and reads only the
server's first reply, so it never completes a handshake or sends HTTP
requests on those connections. For each target it checks:

  - Browser-like negotiation: offers X25519MLKEM768 + X25519 (with key shares)
    the way current Chrome, Edge and Firefox do, and records which group the
    server picks. This decides the status.
  - Every PQ group the server supports: X25519MLKEM768, SecP256r1MLKEM768,
    SecP384r1MLKEM1024, pure ML-KEM, and the obsolete draft X25519Kyber768Draft00.
  - Protocol versions: TLS 1.3 (required for PQ), TLS 1.2, and legacy TLS 1.0/1.1.
  - The certificate (key type and size, signature algorithm, expiry, trust)
    and the HTTP response headers, fetched with Python's ssl module.
  - What terminates TLS (web server, load balancer, CDN, mail or database server,
    TLS library and OS where visible), with the evidence, and a fix guide for it:
    what to upgrade, the config lines to set, and a command to check the result.
    Unless --passive is given, identification also sends two extra probes per
    target: a request for a page that doesn't exist (error pages often name the
    product; it shows as a 404 in the server's log) and one TLS ClientHello
    offering only x448/ffdhe groups (accepted by OpenSSL, not by most others).

Besides HTTPS it speaks the STARTTLS step of SMTP (25/587), IMAP (143), POP3 (110),
FTP (21), LDAP (389), PostgreSQL (5432), MySQL/MariaDB (3306), XMPP (5222) and RDP
(3389), and plain TLS on any other port (465, 993, 995, 636, 990, 8443...). The
protocol comes from the URL scheme (smtp://, ldap://...), from --protocol, from a
'protocol' CSV column, or from the port number.

Targets can be any mix of:
  - hostnames / IPs:      www.example.com   10.0.0.5   10.0.0.5:8443   [2001:db8::1]:443
  - URLs:                 https://app.example.com:8443/login   smtp://mail.example.com   ldap://dc01:389
  - CIDR ranges:          10.0.0.0/28
  - .txt files:           one target per line, '#' comments allowed
  - .csv files:           host/hostname/url/ip/address/target column, optional port and sni columns

Examples:
  python3 tls_pqc_scan.py www.example.com
  python3 tls_pqc_scan.py sites.txt -o tls_report.html --csv tls_results.csv
  python3 tls_pqc_scan.py 10.0.5.10 --sni intranet.example.com
  python3 tls_pqc_scan.py smtp://mail.example.com:587 imaps://mail.example.com ldap://dc01
  python3 tls_pqc_scan.py 10.0.5.0/28 --protocol rdp
  python3 tls_pqc_scan.py sites.txt --passive        # no extra fingerprinting probes
"""

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import warnings

VERSION = "1.1"

# ------------------------------------------------------------- TLS constants
GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00", 0x639a: "SecP256r1Kyber768Draft00",
}
MLKEM_GROUPS = (0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202, 0x0200)
DRAFT_GROUPS = (0x6399, 0x639a)
PQ_PROBE_ORDER = MLKEM_GROUPS + DRAFT_GROUPS
CLASSICAL_GROUPS = (0x001d, 0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0101)

VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()

CIPHERS_13 = [0x1301, 0x1302, 0x1303]
CIPHERS_12 = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014,
              0x009c, 0x009d, 0x002f, 0x0035]
CIPHERS_LEGACY = [0xc013, 0xc014, 0xc009, 0xc00a, 0x0033, 0x0039, 0x002f, 0x0035, 0x000a]
SIG_ALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0808,
            0x0201, 0x0203]
ALERTS = {10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 42: "bad_certificate",
          47: "illegal_parameter", 50: "decode_error", 70: "protocol_version", 71: "insufficient_security",
          80: "internal_error", 86: "inappropriate_fallback", 109: "missing_extension",
          112: "unrecognized_name", 120: "no_application_protocol"}

STATUS_ORDER = {"not_ready": 0, "partial": 1, "error": 2, "ready": 3}
STATUS_LABEL = {"ready": "PQ ready", "partial": "Partial", "not_ready": "Not ready", "error": "Unreachable"}


def gname(g):
    return GROUPS.get(g, f"0x{g:04x}")


# --------------------------------------------------------- ClientHello build
def u8(n):
    return struct.pack(">B", n)


def u16(n):
    return struct.pack(">H", n)


def vec8(b):
    return u8(len(b)) + b


def vec16(b):
    return u16(len(b)) + b


def ext(t, body):
    return u16(t) + vec16(body)


def mlkem768_encap_key():
    """A well-formed ML-KEM-768 encapsulation key: 3x256 coefficients < q, 12-bit packed, plus rho.
    Servers accept it and reply with a ServerHello; we never need the private key."""
    q, out = 3329, bytearray()
    for _ in range(3 * 256 // 2):
        a, b = secrets.randbelow(q), secrets.randbelow(q)
        out += bytes([a & 0xff, (a >> 8) | ((b & 0x0f) << 4), b >> 4])
    return bytes(out) + secrets.token_bytes(32)


def key_share_entry(group):
    if group == 0x11ec:          # X25519MLKEM768 = ML-KEM-768 ek || X25519
        key = mlkem768_encap_key() + secrets.token_bytes(32)
    elif group == 0x001d:
        key = secrets.token_bytes(32)
    else:
        raise ValueError(f"no key share builder for {gname(group)}")
    return u16(group) + vec16(key)


def client_hello(sni, groups, key_shares=(), versions=(0x0304,), ciphers=None, legacy_version=0x0303,
                 alpn=(b"h2", b"http/1.1")):
    tls13 = 0x0304 in versions
    if ciphers is None:
        ciphers = (CIPHERS_13 if tls13 else []) + CIPHERS_12
    exts = b""
    if sni and not _is_ip(sni):
        name = sni.encode("idna")
        exts += ext(0, vec16(u8(0) + vec16(name)))
    exts += ext(23, b"")                                   # extended_master_secret
    exts += ext(65281, b"\x00")                            # renegotiation_info
    exts += ext(10, vec16(b"".join(u16(g) for g in groups)))
    exts += ext(11, vec8(b"\x00"))                         # ec_point_formats
    exts += ext(35, b"")                                   # session_ticket
    if alpn:
        exts += ext(16, vec16(b"".join(vec8(p) for p in alpn)))
    exts += ext(13, vec16(b"".join(u16(s) for s in SIG_ALGS)))
    if tls13:
        exts += ext(51, vec16(b"".join(key_share_entry(g) for g in key_shares)))
        exts += ext(45, vec8(b"\x01"))                     # psk_key_exchange_modes
        exts += ext(43, vec8(b"".join(u16(v) for v in versions)))
    body = (u16(legacy_version) + secrets.token_bytes(32) + vec8(secrets.token_bytes(32))
            + vec16(b"".join(u16(c) for c in ciphers)) + vec8(b"\x00") + vec16(exts))
    hs = u8(1) + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + vec16(hs)


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ------------------------------------------------------- ServerHello parse
def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def read_server_reply(sock):
    """Return ('hello', info) for ServerHello/HRR, ('alert', name) or raise."""
    hs = b""
    for _ in range(20):
        hdr = sock.recv(5, socket.MSG_WAITALL) if hasattr(socket, "MSG_WAITALL") else recv_exact(sock, 5)
        if len(hdr) < 5:
            if not hdr and not hs:
                raise ConnectionError("connection closed without a reply")
            hdr += recv_exact(sock, 5 - len(hdr))
        ctype, _ver, length = hdr[0], hdr[1:3], struct.unpack(">H", hdr[3:5])[0]
        if length > 18432:
            raise ValueError("not a TLS response (bad record length)")
        body = recv_exact(sock, length)
        if ctype == 21:
            desc = body[1] if len(body) > 1 else -1
            return "alert", ALERTS.get(desc, f"alert {desc}")
        if ctype != 22:
            raise ValueError(f"unexpected TLS record type {ctype}")
        hs += body
        if len(hs) >= 4:
            mlen = struct.unpack(">I", b"\x00" + hs[1:4])[0]
            if len(hs) >= 4 + mlen:
                if hs[0] != 2:
                    raise ValueError(f"unexpected handshake message {hs[0]}")
                return "hello", parse_server_hello(hs[4:4 + mlen])
    raise ValueError("no ServerHello received")


def parse_server_hello(b):
    p = 0
    legacy_version = struct.unpack(">H", b[p:p + 2])[0]
    p += 2
    random = b[p:p + 32]
    p += 32
    sid_len = b[p]
    p += 1 + sid_len
    cipher = struct.unpack(">H", b[p:p + 2])[0]
    p += 3
    info = {"hrr": random == HRR_RANDOM, "version": legacy_version, "cipher": cipher, "group": None}
    if p + 2 <= len(b):
        end = p + 2 + struct.unpack(">H", b[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            et, el = struct.unpack(">HH", b[p:p + 4])
            data = b[p + 4:p + 4 + el]
            p += 4 + el
            if et == 43 and len(data) >= 2:
                info["version"] = struct.unpack(">H", data[:2])[0]
            elif et == 51 and len(data) >= 2:
                info["group"] = struct.unpack(">H", data[:2])[0]
    return info


# ------------------------------------------------------------ STARTTLS
class NoTLS(Exception):
    """The service answered but does not offer TLS (no STARTTLS, or the upgrade was refused)."""


# scheme -> (default port, how TLS starts)
PROTOCOLS = {
    "https": (443, "tls"), "tls": (443, "tls"),
    "smtp": (25, "smtp"), "submission": (587, "smtp"), "smtps": (465, "tls"),
    "imap": (143, "imap"), "imaps": (993, "tls"), "pop3": (110, "pop3"), "pop3s": (995, "tls"),
    "ftp": (21, "ftp"), "ftps": (990, "tls"), "ldap": (389, "ldap"), "ldaps": (636, "tls"),
    "postgres": (5432, "postgres"), "postgresql": (5432, "postgres"), "mysql": (3306, "mysql"),
    "xmpp": (5222, "xmpp"), "rdp": (3389, "rdp"),
}
# when a target has no scheme, guess the protocol from the port
PORT_PROTOCOL = {25: "smtp", 587: "submission", 465: "smtps", 143: "imap", 993: "imaps", 110: "pop3",
                 995: "pop3s", 21: "ftp", 990: "ftps", 389: "ldap", 636: "ldaps", 5432: "postgres",
                 3306: "mysql", 5222: "xmpp", 3389: "rdp"}
HTTP_LIKE = {"https"}


def _lines(sock, until, limit=64):
    """Read CRLF lines until until(line) is true; return them."""
    out, buf = [], b""
    while len(out) < limit:
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("connection closed during STARTTLS negotiation")
            buf += chunk
            if len(buf) > 65536:
                raise ValueError("reply too long")
        line, buf = buf.split(b"\n", 1)
        text = line.decode("utf-8", "replace").rstrip("\r")
        out.append(text)
        if until(text):
            if buf:
                raise ValueError("unexpected data after reply (possible STARTTLS injection)")
            return out
    raise ValueError("reply too long")


def _smtp_reply(sock):
    return _lines(sock, lambda l: len(l) < 4 or l[3] != "-")


def starttls(sock, mode, host):
    """Run the plaintext part of the protocol and ask for TLS. Returns the service banner."""
    if mode == "tls":
        return ""
    if mode == "smtp":
        greet = _smtp_reply(sock)
        if not greet[0].startswith("220"):
            raise NoTLS(f"unexpected greeting: {greet[0][:80]}")
        sock.sendall(b"EHLO pqc-scan.invalid\r\n")
        caps = _smtp_reply(sock)
        if not any(l[4:].strip().upper().startswith("STARTTLS") for l in caps):
            raise NoTLS("STARTTLS not offered")
        sock.sendall(b"STARTTLS\r\n")
        rep = _smtp_reply(sock)
        if not rep[-1].startswith("220"):
            raise NoTLS(f"STARTTLS refused: {rep[-1][:80]}")
        return greet[0][4:].strip()
    if mode == "imap":
        greet = _lines(sock, lambda l: True)
        if not greet[0].startswith("* OK"):
            raise NoTLS(f"unexpected greeting: {greet[0][:80]}")
        sock.sendall(b"a1 STARTTLS\r\n")
        rep = _lines(sock, lambda l: l.startswith("a1 "))
        if not rep[-1].upper().startswith("A1 OK"):
            raise NoTLS(f"STARTTLS refused: {rep[-1][:80]}")
        return re.sub(r"^\* OK (\[[^\]]*\] )?", "", greet[0])
    if mode == "pop3":
        greet = _lines(sock, lambda l: True)
        if not greet[0].startswith("+OK"):
            raise NoTLS(f"unexpected greeting: {greet[0][:80]}")
        sock.sendall(b"STLS\r\n")
        rep = _lines(sock, lambda l: True)
        if not rep[0].startswith("+OK"):
            raise NoTLS(f"STLS refused: {rep[0][:80]}")
        return greet[0][3:].strip()
    if mode == "ftp":
        greet = _smtp_reply(sock)
        if not greet[0].startswith("220"):
            raise NoTLS(f"unexpected greeting: {greet[0][:80]}")
        sock.sendall(b"AUTH TLS\r\n")
        rep = _smtp_reply(sock)
        if not rep[-1].startswith("234"):
            raise NoTLS(f"AUTH TLS refused: {rep[-1][:80]}")
        return greet[0][4:].strip()
    if mode == "ldap":
        oid = b"1.3.6.1.4.1.1466.20037"
        req = b"\x77" + bytes([len(oid) + 2]) + b"\x80" + bytes([len(oid)]) + oid
        msg = b"\x02\x01\x01" + req
        sock.sendall(b"\x30" + bytes([len(msg)]) + msg)
        data = recv_exact(sock, 2)
        ln = data[1]
        if ln & 0x80:
            n = ln & 0x7f
            lb = recv_exact(sock, n)
            ln = int.from_bytes(lb, "big")
            data += lb
        body = recv_exact(sock, ln)
        i = body.find(b"\x78")
        if i < 0:
            raise NoTLS("LDAP server did not answer the StartTLS request")
        j = i + 2 if body[i + 1] < 0x80 else i + 2 + (body[i + 1] & 0x7f)
        if body[j:j + 2] != b"\x0a\x01" or body[j + 2] != 0:
            raise NoTLS(f"LDAP StartTLS refused (resultCode {body[j + 2] if len(body) > j + 2 else '?'})")
        return ""
    if mode == "postgres":
        sock.sendall(struct.pack(">II", 8, 80877103))
        rep = recv_exact(sock, 1)
        if rep != b"S":
            raise NoTLS("PostgreSQL server does not accept SSL")
        return ""
    if mode == "mysql":
        hdr = recv_exact(sock, 4)
        payload = recv_exact(sock, int.from_bytes(hdr[:3], "little"))
        if payload[0] == 0xff:
            raise NoTLS(f"MySQL error: {payload[3:].decode('utf-8', 'replace')[:80]}")
        end = payload.index(b"\x00", 1)
        version = payload[1:end].decode("ascii", "replace")
        caps = struct.unpack("<H", payload[end + 1 + 4 + 8 + 1:end + 1 + 4 + 8 + 3])[0]
        if not caps & 0x0800:
            raise NoTLS(f"MySQL {version} does not offer TLS")
        flags = 0x0800 | 0x0200 | 0x8000 | 0x0001 | 0x00080000
        req = struct.pack("<IIB", flags, 16777216, 33) + b"\x00" * 23
        sock.sendall(len(req).to_bytes(3, "little") + b"\x01" + req)
        return f"MySQL protocol, server {version}"
    if mode == "xmpp":
        sock.sendall((f"<?xml version='1.0'?><stream:stream to='{host}' xmlns='jabber:client' "
                      "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>").encode())
        data = b""
        while b"</stream:features>" not in data and b"</stream:stream>" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
        if b"<starttls" not in data:
            raise NoTLS("XMPP server does not offer STARTTLS")
        sock.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
        rep = b""
        while b"<proceed" not in rep and b"<failure" not in rep:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rep += chunk
        if b"<proceed" not in rep:
            raise NoTLS("XMPP STARTTLS refused")
        return ""
    if mode == "rdp":
        neg_req = b"\x01\x00\x08\x00" + struct.pack("<I", 0x0000000B)     # SSL | HYBRID | HYBRID_EX
        x224 = bytes([6 + len(neg_req), 0xe0, 0, 0, 0, 0, 0]) + neg_req
        sock.sendall(b"\x03\x00" + struct.pack(">H", 4 + len(x224)) + x224)
        tpkt = recv_exact(sock, 4)
        body = recv_exact(sock, struct.unpack(">H", tpkt[2:4])[0] - 4)
        neg = body[7:]
        if len(neg) < 8:
            raise NoTLS("RDP server only offers legacy 'Standard RDP Security' (no TLS)")
        if neg[0] == 0x03:
            code = struct.unpack("<I", neg[4:8])[0]
            raise NoTLS(f"RDP negotiation failure code {code} (TLS not allowed)")
        proto = struct.unpack("<I", neg[4:8])[0]
        if proto == 0:
            raise NoTLS("RDP server selected legacy 'Standard RDP Security' (no TLS)")
        return {1: "RDP: TLS", 2: "RDP: CredSSP (NLA) over TLS", 8: "RDP: CredSSP early user auth over TLS"}.get(
            proto, f"RDP protocol {proto}")
    raise ValueError(f"unknown protocol mode {mode}")


def open_service(host, port, proto, sni, timeout):
    """TCP connect + STARTTLS (if needed). Returns (socket, banner)."""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        s.settimeout(timeout)
        banner = starttls(s, PROTOCOLS[proto][1], sni or host)
        return s, banner
    except Exception:
        s.close()
        raise


def probe_hello(host, port, sni, timeout, proto="https", **kw):
    """One ClientHello; returns dict(kind='hello'|'alert'|'notls'|'error', ...)."""
    if proto not in HTTP_LIKE:
        kw.setdefault("alpn", None)
    try:
        s, banner = open_service(host, port, proto, sni, timeout)
        with s:
            s.sendall(client_hello(sni, **kw))
            kind, val = read_server_reply(s)
            if kind == "alert":
                return {"kind": "alert", "alert": val, "banner": banner}
            return {"kind": "hello", "banner": banner, **val}
    except NoTLS as e:
        return {"kind": "notls", "error": str(e)}
    except socket.timeout:
        return {"kind": "error", "error": "timed out"}
    except ConnectionRefusedError:
        return {"kind": "error", "error": "connection refused"}
    except socket.gaierror as e:
        return {"kind": "error", "error": f"DNS lookup failed: {e.strerror or e}"}
    except (ConnectionError, OSError, ValueError, struct.error, IndexError) as e:
        return {"kind": "error", "error": f"{type(e).__name__}: {e}"}


# ------------------------------------------------------- certificate (DER)
OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "2.5.4.3": "CN", "2.5.4.10": "O",
}


def der_tlv(d, p):
    tag = d[p]
    p += 1
    ln = d[p]
    p += 1
    if ln & 0x80:
        n = ln & 0x7f
        ln = int.from_bytes(d[p:p + n], "big")
        p += n
    return tag, p, p + ln


def der_children(d, start, end):
    out, p = [], start
    while p < end:
        t, s, e = der_tlv(d, p)
        out.append((t, s, e))
        p = e
    return out


def der_oid(b):
    first = b[0]
    parts, val = [first // 40, first % 40], 0
    for c in b[1:]:
        val = (val << 7) | (c & 0x7f)
        if not c & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


def der_time(tag, b):
    s = b.decode("ascii")
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return dt.datetime.strptime(s, fmt).replace(tzinfo=dt.timezone.utc)


def der_name(d, s, e):
    vals = {}
    for _t, rs, re_ in der_children(d, s, e):            # SET
        for _t2, as_, ae in der_children(d, rs, re_):      # SEQUENCE {oid, value}
            kids = der_children(d, as_, ae)
            if len(kids) == 2:
                key = OIDS.get(der_oid(d[kids[0][1]:kids[0][2]]))
                if key:
                    vals[key] = d[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return vals


def parse_cert(der):
    _t, s, e = der_tlv(der, 0)
    cert = der_children(der, s, e)
    tbs = der_children(der, cert[0][1], cert[0][2])
    i = 1 if tbs[0][0] == 0xa0 else 0                      # optional [0] version
    sig_alg = der_children(der, cert[1][1], cert[1][2])
    sig_oid = der_oid(der[sig_alg[0][1]:sig_alg[0][2]])
    issuer = der_name(der, tbs[i + 2][1], tbs[i + 2][2])
    validity = der_children(der, tbs[i + 3][1], tbs[i + 3][2])
    subject = der_name(der, tbs[i + 4][1], tbs[i + 4][2])
    spki = der_children(der, tbs[i + 5][1], tbs[i + 5][2])
    alg = der_children(der, spki[0][1], spki[0][2])
    key_oid = der_oid(der[alg[0][1]:alg[0][2]])
    key_type, key_bits = OIDS.get(key_oid, key_oid), None
    if key_type == "EC" and len(alg) > 1 and alg[1][0] == 0x06:
        key_type = "ECDSA " + OIDS.get(der_oid(der[alg[1][1]:alg[1][2]]), "?")
    elif key_type in ("RSA", "RSASSA-PSS"):
        bits = der[spki[1][1] + 1:spki[1][2]]                # BIT STRING minus unused-bits byte
        _t, rs, re_ = der_tlv(bits, 0)
        n = der_children(bits, rs, re_)[0]
        key_bits = (int.from_bytes(bits[n[1]:n[2]], "big")).bit_length()
        key_type = f"RSA {key_bits}"
    return {"subject": subject.get("CN", "") or subject.get("O", ""),
            "issuer": issuer.get("CN", "") or issuer.get("O", ""),
            "not_before": der_time(validity[0][0], der[validity[0][1]:validity[0][2]]).isoformat(),
            "not_after": der_time(validity[1][0], der[validity[1][1]:validity[1][2]]).isoformat(),
            "key": key_type, "key_bits": key_bits, "signature": OIDS.get(sig_oid, sig_oid)}


def fetch_cert_and_server(host, port, sni, timeout, proto="https"):
    """Classical TLS connection with Python's ssl: certificate, trust result, Server header."""
    out = {"trusted": None, "trust_error": "", "cert": None, "server_header": "", "negotiated": ""}
    server_name = sni if sni and not _is_ip(sni) else None
    try:
        ctx = ssl.create_default_context()
        raw, _ = open_service(host, port, proto, sni, timeout)
        with raw:
            with ctx.wrap_socket(raw, server_hostname=server_name or host):
                out["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        out["trusted"], out["trust_error"] = False, e.verify_message or str(e)
    except (ssl.SSLError, OSError, NoTLS, ValueError) as e:
        out["trust_error"] = f"{type(e).__name__}: {e}"
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            pass
        raw, banner = open_service(host, port, proto, sni, timeout)
        out["server_header"] = banner[:120]
        with raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as s:
                der = s.getpeercert(binary_form=True)
                out["negotiated"] = f"{s.version()} {s.cipher()[0] if s.cipher() else ''}"
                if der:
                    try:
                        out["cert"] = parse_cert(der)
                    except Exception as e:
                        out["cert"] = {"error": f"could not parse certificate: {e}"}
                if proto in HTTP_LIKE:
                    hosthdr = sni or host
                    if ":" in hosthdr and not hosthdr.startswith("["):
                        hosthdr = f"[{hosthdr}]"
                    s.sendall(f"HEAD / HTTP/1.1\r\nHost: {hosthdr}\r\nUser-Agent: tls_pqc_scan/{VERSION}\r\n"
                              f"Connection: close\r\n\r\n".encode())
                    s.settimeout(timeout)
                    data = b""
                    while b"\r\n\r\n" not in data and len(data) < 16384:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    status, hdrs, cookies = parse_http_head(data)
                    out["headers"], out["cookie_names"], out["http_status"] = hdrs, cookies, status
                    if "server" in hdrs:
                        out["server_header"] = hdrs["server"][:120]
                    if "strict-transport-security" in hdrs:
                        out["hsts"] = hdrs["strict-transport-security"][:200]
    except (ssl.SSLError, OSError, UnicodeError, NoTLS, ValueError) as e:
        if not out["cert"]:
            out["cert_error"] = f"{type(e).__name__}: {e}"
    return out


def parse_http_head(data):
    """Status code, headers (lower-case names, first value, truncated) and cookie names from a response head."""
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else "")
    hdrs, cookies = {}, []
    for line in lines[1:60]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "set-cookie":
            name = v.split("=", 1)[0].strip()
            if name and len(cookies) < 20:
                cookies.append(name[:60])
            continue
        if k not in hdrs and len(hdrs) < 40:
            hdrs[k] = v[:200]
    return (int(m.group(1)) if m else 0), hdrs, cookies


def fetch_error_page(host, port, sni, timeout):
    """Active probe: request a page that doesn't exist. Default error pages often name the server software."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    server_name = sni if sni and not _is_ip(sni) else None
    path = f"/pqc-scan-{secrets.token_hex(6)}.html"
    data = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as s:
                hosthdr = sni or host
                if ":" in hosthdr and not hosthdr.startswith("["):
                    hosthdr = f"[{hosthdr}]"
                s.sendall(f"GET {path} HTTP/1.1\r\nHost: {hosthdr}\r\nUser-Agent: tls_pqc_scan/{VERSION}\r\n"
                          f"Accept: text/html\r\nConnection: close\r\n\r\n".encode())
                s.settimeout(timeout)
                while len(data) < 65536:
                    chunk = s.recv(8192)
                    if not chunk:
                        break
                    data += chunk
                    if b"\r\n\r\n" in data and len(data.split(b"\r\n\r\n", 1)[1]) >= 16384:
                        break
    except (ssl.SSLError, OSError, ValueError):
        if not data:
            return None
    status, hdrs, _ = parse_http_head(data)
    body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
    if "chunked" in hdrs.get("transfer-encoding", "").lower():
        body = re.sub(rb"(?m)^[0-9a-fA-F]+\r\n", b"", body)
    return {"status": status, "server": hdrs.get("server", ""), "body": body[:16384].decode("utf-8", "replace").strip()}


# ------------------------------------------------------------------- probe
def scan(target):
    host, port, sni, label, timeout, hygiene = (target[k] for k in ("host", "port", "sni", "label", "timeout",
                                                                    "hygiene"))
    active = target.get("active", True)
    proto = target.get("proto", "https")
    r = {"target": label, "host": host, "port": port, "sni": sni or "", "protocol": proto, "ip": "", "error": "",
         "no_tls": "", "browser_group": "", "browser_version": "", "browser_hrr": False, "pq_groups": [],
         "versions": {}, "cert": None, "trusted": None, "trust_error": "", "server_header": "", "hsts": "",
         "headers": {}, "cookie_names": [], "legacy_groups": [], "fingerprint": "active" if active else "passive",
         "elapsed_ms": 0}
    start = time.monotonic()
    try:
        r["ip"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
    except socket.gaierror as e:
        r["error"] = f"DNS lookup failed: {e.strerror or e}"
        return assess(r, start)

    def hello(**kw):
        return probe_hello(host, port, sni, timeout, proto=proto, **kw)

    def add_cert():
        c = fetch_cert_and_server(host, port, sni or (host if not _is_ip(host) else ""), timeout, proto)
        r.update(cert=c.get("cert"), trusted=c["trusted"], trust_error=c["trust_error"],
                 server_header=c["server_header"] or r["server_header"], hsts=c.get("hsts", ""),
                 classical_negotiated=c["negotiated"], cert_error=c.get("cert_error", ""),
                 headers=c.get("headers", {}), cookie_names=c.get("cookie_names", []))
        if active and proto in HTTP_LIKE:
            page = fetch_error_page(host, port, sni or (host if not _is_ip(host) else ""), timeout)
            if page:
                r["error_page"] = page

    # 1. Browser-like: X25519MLKEM768 + X25519 key shares, TLS 1.3 and 1.2
    b = hello(groups=[0x11ec, 0x001d, 0x0017, 0x0018], key_shares=[0x11ec, 0x001d], versions=(0x0304, 0x0303))
    if b["kind"] == "notls":
        r["no_tls"] = b["error"]
        return assess(r, start)
    if b["kind"] == "error":
        r["error"] = b["error"]
        return assess(r, start)
    r["server_header"] = b.get("banner", "")[:120]
    if b["kind"] == "alert":
        # retry without the large PQ key share: some old servers or middleboxes choke on it
        b2 = hello(groups=[0x001d, 0x0017, 0x0018], key_shares=[0x001d], versions=(0x0304, 0x0303))
        r["browser_note"] = f"Server rejected the modern ClientHello ({b['alert']})."
        if b2["kind"] == "hello":
            r["browser_note"] += " A classical-only ClientHello worked, so the PQ key share itself causes the failure."
            b = b2
        else:
            # maybe a legacy-only server: see whether any older protocol version answers
            legacy = {}
            for v in (0x0303, 0x0302, 0x0301):
                p = hello(groups=[0x001d, 0x0017, 0x0018], versions=(v,), legacy_version=v,
                          ciphers=CIPHERS_12 + CIPHERS_LEGACY, alpn=(b"http/1.1",) if proto in HTTP_LIKE else None)
                legacy[VERSIONS[v]] = p["kind"] == "hello" and p["version"] == v
            if not any(legacy.values()):
                r["error"] = f"TLS handshake refused: {b['alert']}"
                return assess(r, start)
            r.pop("browser_note", None)
            r["versions"] = {"TLS 1.3": False, **legacy}
            r["browser_version"] = next(k for k, on in legacy.items() if on)
            if hygiene:
                add_cert()
            return assess(r, start)
    r["browser_version"] = VERSIONS.get(b["version"], hex(b["version"]))
    r["browser_hrr"] = b["hrr"]
    r["browser_group"] = gname(b["group"]) if b.get("group") is not None else ""
    r["versions"]["TLS 1.3"] = b["version"] == 0x0304

    # 2. Enumerate PQ groups: offer the remaining PQ groups with no key share; the server answers with a
    #    HelloRetryRequest naming one it supports, or an alert if it supports none.
    if r["versions"]["TLS 1.3"]:
        remaining = list(PQ_PROBE_ORDER)
        for _ in range(len(PQ_PROBE_ORDER)):
            p = hello(groups=remaining, key_shares=[], versions=(0x0304,))
            if p["kind"] != "hello" or p.get("group") not in remaining:
                break
            r["pq_groups"].append(gname(p["group"]))
            remaining.remove(p["group"])
            if not remaining:
                break

    # 3. Fingerprint probe: x448/ffdhe groups only (OpenSSL and Java accept them; BoringSSL, Go, Schannel don't)
    if active and r["versions"]["TLS 1.3"]:
        p = hello(groups=[0x001e, 0x0100, 0x0101], key_shares=[], versions=(0x0304,))
        if p["kind"] == "hello" and p.get("group") in (0x001e, 0x0100, 0x0101):
            r["legacy_groups"].append(gname(p["group"]))

    # 4. Protocol versions, certificate, banner / Server header
    if hygiene:
        for v in (0x0303, 0x0302, 0x0301):
            p = hello(groups=[0x001d, 0x0017, 0x0018], versions=(v,), legacy_version=v,
                      ciphers=CIPHERS_12 + CIPHERS_LEGACY if v < 0x0303 else CIPHERS_12,
                      alpn=(b"http/1.1",) if proto in HTTP_LIKE else None)
            r["versions"][VERSIONS[v]] = p["kind"] == "hello" and p["version"] == v
        add_cert()
    return assess(r, start)


# --------------------------------------------------------------- assessment
def assess(r, start):
    r["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    r["software"] = identify(r) if not r.get("error") else {}
    if r.get("error_page"):
        r["error_page"]["body"] = r["error_page"]["body"][:600]      # keep the report and JSON small
    findings, recs, issues = [], [], []
    if r["error"]:
        r.update(status="error", findings=[r["error"]], recommendations=[
            f"Check that the host is up, that {r.get('protocol', 'https').upper()} listens on this port, and that "
            "a firewall or WAF isn't blocking the scanner."], issues=[], issues_high=0, issues_low=0)
        return r
    if r.get("no_tls"):
        r.update(status="not_ready", issues=[{"severity": "high", "item": "No TLS", "reason": r["no_tls"]}],
                 issues_high=1, issues_low=0,
                 findings=[f"The service answered but offers no TLS: {r['no_tls']}. Traffic is sent in "
                           "plaintext unless something else (e.g. a VPN) protects it.",
                           f"High: No TLS – {r['no_tls']}."],
                 recommendations=["Enable TLS (STARTTLS) on this service and require it, then enable "
                                  "X25519MLKEM768."])
        return r
    who = "a modern browser" if r.get("protocol", "https") in HTTP_LIKE else "a modern client"

    mlkem = [g for g in r["pq_groups"] if g not in ("X25519Kyber768Draft00", "SecP256r1Kyber768Draft00")]
    draft = [g for g in r["pq_groups"] if g in ("X25519Kyber768Draft00", "SecP256r1Kyber768Draft00")]
    bg = r["browser_group"]
    tls13 = r["versions"].get("TLS 1.3")

    if not tls13:
        r["status"] = "not_ready"
        findings.append("TLS 1.3 not supported. Post-quantum key exchange requires TLS 1.3.")
    elif bg in GROUPS.values() and bg in [gname(g) for g in MLKEM_GROUPS]:
        r["status"] = "ready"
        findings.append(f"{who.capitalize()} negotiates {bg} (hybrid ML-KEM)"
                        + (" after a HelloRetryRequest." if r["browser_hrr"] else "."))
    elif mlkem:
        r["status"] = "partial"
        findings.append(f"Supports {', '.join(mlkem)}, but {who} offering X25519MLKEM768 and X25519 gets "
                        f"classical {bg or '?'}. The server prefers classical groups.")
    elif draft:
        r["status"] = "partial"
        findings.append(f"Only supports the pre-standard {', '.join(draft)}, which current clients no longer "
                        "send. Clients get classical key exchange.")
    else:
        r["status"] = "not_ready"
        findings.append(f"No post-quantum key exchange. {who.capitalize()} negotiates classical {bg or '?'}.")

    r["fix"] = fix_plan(r, r["software"])
    if r["fix"]:
        recs.append(r["fix"]["summary"])
    if r.get("browser_note"):
        findings.append(r["browser_note"])
        recs.append("Something in front of this server rejects ClientHellos carrying a large PQ key share. "
                    "Modern browsers send exactly this, so check the WAF, load balancer or middlebox for "
                    "ClientHello size limits.")
    if r["browser_hrr"] and r["status"] == "ready":
        findings.append("The server forced a HelloRetryRequest even though the browser sent its preferred share, "
                        "which adds a round trip. Check the group preference order.")

    # hygiene
    for v in ("TLS 1.0", "TLS 1.1"):
        if r["versions"].get(v):
            issues.append(("high", f"{v} enabled", "deprecated protocol (RFC 8996)"))
    if r["versions"].get("TLS 1.2") is False and r["versions"].get("TLS 1.3"):
        findings.append("TLS 1.2 is disabled (TLS 1.3 only). Fine for PQ, but check older clients.")
    c = r.get("cert") or {}
    if c and "error" not in c:
        if c.get("key_bits") and c["key_bits"] < 2048:
            issues.append(("high", f"{c['key']} certificate key", "below 2048 bits"))
        if c.get("signature") in ("sha1WithRSA", "md5WithRSA", "ecdsa-with-SHA1"):
            issues.append(("high", f"{c['signature']} certificate signature", "broken hash"))
        try:
            na = dt.datetime.fromisoformat(c["not_after"])
            days = (na - dt.datetime.now(dt.timezone.utc)).days
            if days < 0:
                issues.append(("high", "Certificate expired", f"{-days} days ago"))
            elif days < 30:
                issues.append(("low", "Certificate expires soon", f"in {days} days"))
        except (KeyError, ValueError):
            pass
        if not c.get("key", "").startswith("ML-DSA"):
            findings.append(f"Certificate uses classical {c.get('key')} / {c.get('signature')}. That's expected: "
                            "post-quantum certificates aren't available in the public WebPKI yet.")
    if r.get("trusted") is False:
        issues.append(("low", "Certificate not trusted by this machine",
                       r.get("trust_error") or "verification failed (often fine for internal CAs)"))
    if r.get("server_header") and r.get("hsts") == "" and r.get("trusted"):
        issues.append(("low", "No Strict-Transport-Security header", "on the response to HEAD /"))
    issues.sort(key=lambda x: x[0] != "high")
    for sev, what, why in issues:
        findings.append(f"{sev.capitalize()}: {what} – {why}.")
    if any(s == "high" and "TLS 1." in w for s, w, _ in issues):
        recs.append("Disable TLS 1.0 and 1.1.")
    r.update(issues=[{"severity": s, "item": w, "reason": y} for s, w, y in issues],
             issues_high=sum(1 for i in issues if i[0] == "high"),
             issues_low=sum(1 for i in issues if i[0] == "low"),
             findings=findings, recommendations=recs)
    return r


# ------------------------------------------------------------ fingerprinting
# What answers on this address, from evidence the scan already has (banner, HTTP headers, certificate) plus,
# unless --passive, two extra probes: a request for a page that doesn't exist (default error pages often name the
# product) and one TLS 1.3 ClientHello offering only x448/ffdhe groups (OpenSSL and Java accept those; BoringSSL,
# AWS-LC, Go, Schannel and rustls don't).
PRODUCTS = {
    # id: (display name, kind, TLS library family, fix guide)
    "apache": ("Apache httpd", "web server", "openssl", "apache"),
    "nginx": ("nginx", "web server", "openssl", "nginx"),
    "openresty": ("OpenResty (nginx)", "web server", "openssl", "nginx"),
    "tengine": ("Tengine (nginx)", "web server", "openssl", "nginx"),
    "haproxy": ("HAProxy", "load balancer", "openssl", "haproxy"),
    "iis": ("Microsoft IIS", "web server", "schannel", "windows"),
    "httpsys": ("Windows HTTP.sys", "web server", "schannel", "windows"),
    "exchange": ("Microsoft Exchange", "mail server", "schannel", "windows"),
    "rdp": ("Windows Remote Desktop", "remote access", "schannel", "windows"),
    "msftp": ("Microsoft FTP Service (IIS)", "file transfer", "schannel", "windows"),
    "litespeed": ("LiteSpeed", "web server", "boringssl", "vendor"),
    "caddy": ("Caddy", "web server", "go", "caddy"),
    "traefik": ("Traefik", "reverse proxy", "go", "traefik"),
    "go": ("Go-based server (e.g. Traefik, Caddy or a Go program)", "web server", "go", "go"),
    "envoy": ("Envoy", "proxy", "boringssl", "envoy"),
    "tomcat": ("Apache Tomcat", "application server", "java", "java"),
    "jetty": ("Eclipse Jetty", "application server", "java", "java"),
    "javaapp": ("Java application server", "application server", "java", "java"),
    "kestrel": ("ASP.NET Core Kestrel", "application server", "os", "kestrel"),
    "cloudflare": ("Cloudflare", "CDN", "vendor", "cloudflare"),
    "cloudfront": ("Amazon CloudFront", "CDN", "vendor", "cloudfront"),
    "aws_elb": ("AWS Elastic Load Balancer", "load balancer", "vendor", "aws_elb"),
    "akamai": ("Akamai", "CDN", "vendor", "akamai"),
    "fastly": ("Fastly", "CDN", "vendor", "fastly"),
    "azure_fd": ("Azure Front Door", "CDN", "vendor", "azure_fd"),
    "azure_appgw": ("Azure Application Gateway", "load balancer", "vendor", "vendor"),
    "azure_app": ("Azure App Service", "hosting platform", "vendor", "azure_app"),
    "google_lb": ("Google Cloud load balancer", "load balancer", "vendor", "google_lb"),
    "f5": ("F5 BIG-IP", "load balancer", "vendor", "f5"),
    "netscaler": ("Citrix NetScaler", "load balancer", "vendor", "vendor"),
    "imperva": ("Imperva", "WAF/CDN", "vendor", "vendor"),
    "sucuri": ("Sucuri", "WAF/CDN", "vendor", "vendor"),
    "vercel": ("Vercel", "hosting platform", "vendor", "vendor"),
    "netlify": ("Netlify", "hosting platform", "vendor", "vendor"),
    "github": ("GitHub Pages", "hosting platform", "vendor", "vendor"),
    "postfix": ("Postfix", "mail server", "openssl", "postfix"),
    "exim": ("Exim", "mail server", "openssl", "exim"),
    "sendmail": ("Sendmail", "mail server", "openssl", "openssl"),
    "dovecot": ("Dovecot", "mail server", "openssl", "dovecot"),
    "cyrus": ("Cyrus IMAP", "mail server", "openssl", "openssl"),
    "courier": ("Courier", "mail server", "openssl", "openssl"),
    "vsftpd": ("vsftpd", "file transfer", "openssl", "openssl"),
    "proftpd": ("ProFTPD", "file transfer", "openssl", "openssl"),
    "pureftpd": ("Pure-FTPd", "file transfer", "openssl", "openssl"),
    "filezilla": ("FileZilla Server", "file transfer", "openssl", "openssl"),
    "postgres": ("PostgreSQL", "database", "openssl", "postgres"),
    "mysql": ("MySQL", "database", "openssl", "mysql"),
    "mariadb": ("MariaDB", "database", "openssl", "mysql"),
    "ldap": ("LDAP directory", "directory", "unknown", "ldap"),
}
FRONT_KINDS = ("CDN", "load balancer", "WAF/CDN", "hosting platform")

# Server header / banner patterns: (product, regex with optional version group)
SERVER_RULES = [
    ("cloudflare", r"\bcloudflare\b"), ("cloudfront", r"\bcloudfront\b"), ("aws_elb", r"\bawselb(?:/([\d.]+))?"),
    ("akamai", r"\bakamai(?:ghost|netstorage)\b"), ("azure_appgw", r"microsoft-azure-application-gateway(?:/(\S+))?"),
    ("google_lb", r"^(?:google frontend|gws|gse|esf)\b"), ("f5", r"\bbig-?ip\b"), ("netlify", r"\bnetlify\b"),
    ("vercel", r"\bvercel\b"), ("github", r"^github\.com$"), ("sucuri", r"sucuri/cloudproxy"),
    ("openresty", r"\bopenresty(?:/([\d.]+))?"), ("tengine", r"\btengine(?:/([\d.]+))?"),
    ("nginx", r"\bnginx(?:/([\d.]+))?"), ("apache", r"\bapache(?:/(\d[\d.]*))?(?!-coyote)(?![\w-])"),
    ("tomcat", r"apache-coyote|apache tomcat(?:/([\d.]+))?"), ("iis", r"microsoft-iis(?:/([\d.]+))?"),
    ("httpsys", r"microsoft-httpapi(?:/([\d.]+))?"), ("litespeed", r"\b(?:open)?litespeed\b"),
    ("caddy", r"\bcaddy\b"), ("envoy", r"\b(?:istio-)?envoy\b"), ("haproxy", r"\bhaproxy\b"),
    ("jetty", r"\bjetty(?:\(([\d.]+)|/([\d.]+))?"), ("kestrel", r"\bkestrel\b"),
    ("javaapp", r"\b(?:wildfly|jboss|weblogic|websphere|glassfish|payara)\b"),
    # mail / ftp banners
    ("exchange", r"microsoft esmtp mail service|microsoft exchange"), ("postfix", r"\bpostfix\b"),
    ("exim", r"\bexim(?:\s+([\d.]+))?"), ("sendmail", r"\bsendmail(?:\s+([\d.]+))?"), ("dovecot", r"\bdovecot\b"),
    ("cyrus", r"\bcyrus\b"), ("courier", r"\bcourier\b"), ("vsftpd", r"\bvsftpd(?:\s+([\d.]+))?"),
    ("proftpd", r"\bproftpd(?:\s+([\d.]+))?"), ("pureftpd", r"pure-?ftpd"), ("filezilla", r"filezilla server(?:\s+([\d.]+))?"),
    ("msftp", r"microsoft ftp service"), ("mariadb", r"mysql protocol, server (?:5\.5\.5-)?([\d.]+)-mariadb"),
    ("mysql", r"mysql protocol, server ([\d.]+)"), ("rdp", r"^rdp:"),
]
OS_RULES = [("Ubuntu", r"\(ubuntu\)|ubuntu"), ("Debian", r"\(debian\)|debian"), ("Red Hat Enterprise Linux", r"red hat"),
            ("Rocky Linux", r"rocky"), ("AlmaLinux", r"almalinux"), ("CentOS", r"centos"), ("Fedora", r"fedora"),
            ("Windows", r"\(win(?:32|64)\)|microsoft")]
# Distribution packages whose version identifies the release (conservative; used only as a hint)
DISTRO_HINTS = {("Ubuntu", "apache", "2.4.52"): "22.04", ("Ubuntu", "apache", "2.4.58"): "24.04",
                ("Ubuntu", "nginx", "1.18.0"): "20.04 or 22.04", ("Ubuntu", "nginx", "1.24.0"): "24.04",
                ("Debian", "nginx", "1.22.1"): "12", ("Red Hat Enterprise Linux", "apache", "2.4.37"): "8"}
DISTRO_OPENSSL = {("Ubuntu", "20.04 or 22.04"): "1.1.1 or 3.0", ("Ubuntu", "20.04"): "1.1.1", ("Ubuntu", "22.04"): "3.0",
                  ("Ubuntu", "24.04"): "3.0", ("Ubuntu", "26.04"): "3.5", ("Debian", "11"): "1.1.1",
                  ("Debian", "12"): "3.0", ("Debian", "13"): "3.5", ("Red Hat Enterprise Linux", "8"): "1.1.1"}
# Package version strings in banners that name the release, e.g. 10.11.14-MariaDB-0ubuntu0.24.04.1, 1:2.3.19-deb12u1
RELEASE_RULES = [("Ubuntu", r"ubuntu\d*[.~](2\d\.04)"), ("Debian", r"deb(1[0-9])u\d")]
# Response headers and cookies that reveal a CDN, load balancer or platform in front
HEADER_RULES = [
    ("cloudflare", "cf-ray", None), ("cloudfront", "x-amz-cf-id", None), ("cloudfront", "via", r"cloudfront"),
    ("azure_fd", "x-azure-ref", None), ("akamai", "akamai-grn", None), ("akamai", "x-akamai-transformed", None),
    ("fastly", "x-served-by", r"\bcache-[a-z]"), ("fastly", "x-fastly-request-id", None),
    ("imperva", "x-iinfo", None), ("imperva", "x-cdn", r"imperva|incapsula"), ("sucuri", "x-sucuri-id", None),
    ("google_lb", "via", r"\b1\.1 google\b"), ("vercel", "x-vercel-id", None), ("netlify", "x-nf-request-id", None),
    ("github", "x-github-request-id", None),
]
COOKIE_RULES = [("aws_elb", r"^AWSALB(?:CORS)?$"), ("f5", r"^BIGipServer"), ("netscaler", r"^NSC_"),
                ("azure_app", r"^ARRAffinity(?:SameSite)?$"), ("imperva", r"^(?:visid_incap|incap_ses)_")]
POWERED_RULES = [("iis", r"asp\.net"), ("javaapp", r"servlet|jsp|jboss|wildfly"), ("kestrel", r"^asp\.net core")]
ERROR_PAGE_RULES = [
    ("apache", r"<address>apache(?:/(\d[\d.]*))?[^<]*server at"), ("nginx", r"<center>nginx(?:/([\d.]+))?</center>"),
    ("openresty", r"<center>openresty(?:/([\d.]+))?</center>"), ("tomcat", r"apache tomcat(?:/([\d.]+))?"),
    ("iis", r"iis (?:\d+\.\d+ )?detailed error|http error 404\.0|microsoft-iis|<title>iis"),
    ("httpsys", r"<h2>not found</h2>\s*<hr><p>http error 404\. the requested resource is not found"),
    ("jetty", r"powered by jetty"), ("litespeed", r"litespeed"), ("cloudfront", r"generated by cloudfront"),
    ("akamai", r"reference&#32;&#35;|akamaighost"), ("envoy", r"^no healthy upstream$"), ("cloudflare", r"cloudflare"),
    ("go", r"^404 page not found\s*$"), ("javaapp", r"wildfly|jboss|weblogic|websphere|glassfish"),
]


def _match(rules, text):
    for pid, rx in rules:
        m = re.search(rx, text, re.I)
        if m:
            return pid, next((g for g in m.groups() if g), "") if m.groups() else ""
    return None, ""


def identify(r):
    """Work out what terminates TLS here. Returns a dict with the product, versions, front device and evidence."""
    banner = r.get("server_header", "") or ""
    headers = r.get("headers") or {}
    proto = r.get("protocol", "https")
    ev, cands = [], []          # cands: (product, version, weight, evidence)

    pid, ver = _match(SERVER_RULES, banner)
    if pid:
        src = "Server header" if proto in HTTP_LIKE else "service banner"
        cands.append((pid, ver, 3, f"{src}: {banner[:100]}"))
    for hp, name, rx in HEADER_RULES:
        val = headers.get(name)
        if val is not None and (rx is None or re.search(rx, val, re.I)):
            cands.append((hp, "", 3, f"{name} response header"))
    for name in r.get("cookie_names", []):
        cp, _ = _match(COOKIE_RULES, name)
        if cp:
            cands.append((cp, "", 2, f"{name} cookie"))
    xpb = headers.get("x-powered-by", "")
    if xpb:
        xp, _ = _match(POWERED_RULES, xpb)
        if xp:
            cands.append((xp, "", 1, f"X-Powered-By: {xpb[:60]}"))
    page = r.get("error_page") or {}
    if page.get("body") or page.get("server"):
        if page.get("server") and page["server"] != banner:
            sp, sv = _match(SERVER_RULES, page["server"])
            if sp:
                cands.append((sp, sv, 3, f"Server header on error page: {page['server'][:80]}"))
        ep, ev_ver = _match(ERROR_PAGE_RULES, (page.get("body") or "")[:16384])
        if ep:
            cands.append((ep, ev_ver, 2, f"the default {page.get('status', '404')} error page names it"))
    issuer = ((r.get("cert") or {}).get("issuer") or "").lower()
    if issuer.startswith("amazon") or issuer == "amazon":
        cands.append(("aws_elb", "", 1, "certificate issued by Amazon (AWS Certificate Manager)"))
    elif "microsoft azure" in issuer:
        cands.append(("azure_app", "", 1, "certificate issued by a Microsoft Azure CA"))
    if proto == "rdp" or banner.lower().startswith("rdp:"):
        cands.append(("rdp", "", 3, "Remote Desktop protocol"))
    elif proto in ("postgres", "postgresql"):
        cands.append(("postgres", "", 3, "PostgreSQL protocol"))
    elif proto == "ldap" or proto == "ldaps":
        cands.append(("ldap", "", 1, "LDAP protocol"))

    if not cands:
        out = {"id": "", "name": "", "kind": "", "version": "", "label": "", "evidence": [], "confidence": "none"}
    else:
        # The device in front (CDN / LB / platform) terminates TLS; anything else seen is the origin behind it.
        fronts = [c for c in cands if PRODUCTS[c[0]][1] in FRONT_KINDS]
        others = [c for c in cands if PRODUCTS[c[0]][1] not in FRONT_KINDS]
        best = max(fronts or others, key=lambda c: c[2])
        same = [c for c in cands if c[0] == best[0]]
        version = next((c[1] for c in same if c[1]), "")
        weight = sum(c[2] for c in same)
        name, kind, lib, guide = PRODUCTS[best[0]]
        out = {"id": best[0], "name": name, "kind": kind, "version": version, "guide": guide,
               "tls_library": {"openssl": "OpenSSL", "schannel": "Windows Schannel", "go": "Go crypto/tls",
                               "java": "Java (JSSE)", "boringssl": "BoringSSL"}.get(lib, ""),
               "evidence": [c[3] for c in same], "confidence": "high" if weight >= 3 else "medium" if weight >= 2 else "low"}
        if fronts and others:
            origin = max(others, key=lambda c: c[2])
            if origin[0] != best[0]:
                oname = PRODUCTS[origin[0]][0]
                out["origin"] = oname + (f" {origin[1]}" if origin[1] else "")
                out["evidence"].append(f"behind it: {oname} ({origin[3]})")
    # TLS library version and OS from the banner (Apache with ServerTokens Full shows OpenSSL/x.y.z)
    m = re.search(r"openssl/(\d+\.\d+\.\d+\w*)", banner, re.I)
    if m:
        out["tls_library"], out["tls_library_version"] = "OpenSSL", m.group(1)
    osname, _ = _match(OS_RULES, banner)
    if osname and out.get("id") not in ("exchange", "iis", "httpsys", "msftp", "rdp"):
        out["os"] = osname
        rel = DISTRO_HINTS.get((osname, out.get("id"), out.get("version")))
        rosname, rrel = _match(RELEASE_RULES, banner)
        if not rel and rosname == osname and rrel:
            rel = rrel
            out["evidence"].append(f"the version string names {osname} {rrel}")
        if rel:
            out["os_release"] = rel
            if not rrel:
                out["evidence"].append(f"{out['name']} {out['version']} is the {osname} {rel} package")
            if not out.get("tls_library_version") and (osname, rel) in DISTRO_OPENSSL:
                out["tls_library"] = "OpenSSL"
                out["tls_library_version_hint"] = DISTRO_OPENSSL[(osname, rel)]
    if out.get("id") in ("iis", "httpsys", "exchange", "msftp", "rdp"):
        out["os"] = "Windows"
        if r.get("versions", {}).get("TLS 1.3"):
            out["os_release"] = "Server 2022 or later"
            out["evidence"].append("TLS 1.3 is enabled, which Windows Server only has from 2022")
        elif r.get("versions", {}).get("TLS 1.3") is False:
            out["os_release"] = "Server 2019 or earlier, or TLS 1.3 turned off"
    # x448/ffdhe probe: only a positive answer means something
    if r.get("legacy_groups"):
        out["evidence"].append(f"accepts {', '.join(r['legacy_groups'])} in TLS 1.3, typical of OpenSSL (or Java)")
        if not out.get("tls_library"):
            out["tls_library"] = "OpenSSL (likely)"
        if not out.get("id"):
            out.update(id="openssl_generic", name="OpenSSL-based server", kind="server", guide="openssl",
                       confidence="low")
    if out.get("id"):
        parts = [out["name"] + (f" {out['version']}" if out.get("version") else "")]
        if out.get("tls_library_version"):
            parts.append(f"OpenSSL {out['tls_library_version']}")
        if out.get("os"):
            parts.append(out["os"] + (f" {out['os_release']}" if out.get("os_release") and out["os"] != "Windows" else ""))
        out["label"] = parts[0] + (f" ({', '.join(parts[1:])})" if len(parts) > 1 else "")
        if out.get("origin"):
            out["label"] += f" → {out['origin']}"
    return out


def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) if v else ()


# ------------------------------------------------------------------ fixes
def verify_cmd(r):
    st = {"smtp": "smtp", "imap": "imap", "pop3": "pop3", "ftp": "ftp", "ldap": "ldap", "postgres": "postgres",
          "mysql": "mysql", "xmpp": "xmpp"}.get(PROTOCOLS.get(r.get("protocol", "https"), (0, "tls"))[1])
    host = r.get("host", "")
    hp = f"[{host}]:{r['port']}" if ":" in host else f"{host}:{r['port']}"
    sni = r.get("sni") or ("" if _is_ip(host) else host)
    cmd = f"openssl s_client -connect {hp}" + (f" -servername {sni}" if sni else "") + \
        (f" -starttls {st}" if st else "") + " -groups X25519MLKEM768 -brief </dev/null"
    return cmd


OPENSSL_UPGRADE = {
    "Ubuntu": "Ubuntu 24.04 and older ship OpenSSL 3.0, which has no ML-KEM. Ubuntu 26.04 LTS ships OpenSSL 3.5.",
    "Debian": "Debian 12 ships OpenSSL 3.0, which has no ML-KEM. Debian 13 (trixie) ships OpenSSL 3.5.",
    "Red Hat Enterprise Linux": "RHEL 10.1 and later use hybrid ML-KEM by default. On RHEL 9.7 and later you can "
                                "turn it on with: update-crypto-policies --set DEFAULT:PQ",
    "Rocky Linux": "Rocky/Alma 10.1 and later use hybrid ML-KEM by default; on 9.7 and later run: "
                   "update-crypto-policies --set DEFAULT:PQ",
    "AlmaLinux": "Alma/Rocky 10.1 and later use hybrid ML-KEM by default; on 9.7 and later run: "
                 "update-crypto-policies --set DEFAULT:PQ",
    "CentOS": "CentOS 7/8 are end of life and their OpenSSL has no ML-KEM: move to a current RHEL-family release.",
}
GROUPS_LINE = "X25519MLKEM768:X25519:prime256v1:secp384r1"
CHECK_LIB = {"nginx": "`nginx -V`", "apache": "`apache2ctl -V` or `httpd -V`, or ServerTokens Full in the Server header",
             "haproxy": "`haproxy -vv`", "postfix": "`ldd $(postconf -h daemon_directory)/smtpd | grep -i ssl`",
             "dovecot": "`dovecot --build-options`", "exim": "`exim -bV`",
             "postgres": "`ldd $(command -v postgres) | grep -i ssl`",
             "mysql": "SHOW STATUS LIKE 'Tls_library_version'"}
CONFIG = {
    "nginx": ("nginx.conf (http or server block)",
              "# Simplest: delete any ssl_ecdh_curve line - the default 'auto' uses OpenSSL 3.5's list,\n"
              "# which already prefers X25519MLKEM768. To pin the list explicitly:\n"
              f"ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve {GROUPS_LINE};",
              "nginx refuses to start if ssl_ecdh_curve names X25519MLKEM768 but nginx is linked against OpenSSL "
              "older than 3.5. Check with `nginx -V` first, and run `nginx -t` before reloading."),
    "apache": ("ssl.conf or the VirtualHost (mod_ssl)",
               "# Simplest: remove any SSLOpenSSLConfCmd Curves/Groups line so OpenSSL 3.5's default list applies.\n"
               f"# To pin the list explicitly:\nSSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups {GROUPS_LINE}",
               "Check which OpenSSL mod_ssl uses with `httpd -V` / `apache2ctl -V` and the error log at start-up; "
               "run `apachectl configtest` before reloading."),
    "haproxy": ("haproxy.cfg, global section",
                "global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256",
                "Needs HAProxy linked against OpenSSL 3.5+ or AWS-LC (HAProxy Community 3.3+ and Enterprise 3.2+ "
                "ship with AWS-LC). `haproxy -vv` shows the library."),
    "postfix": ("main.cf",
                "# Postfix 3.11+ built against OpenSSL 3.5 already prefers it. For older Postfix:\n"
                "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1",
                "Run `postconf -d tls_eecdh_auto_curves` to see the default, `postfix reload` to apply."),
    "dovecot": ("dovecot.conf / conf.d/10-ssl.conf",
                "# Leave ssl_curve_list empty to use OpenSSL 3.5's default list, or set:\n"
                f"ssl_curve_list = {GROUPS_LINE}",
                "Check the OpenSSL version Dovecot uses with `dovecot --build-options`."),
    "exim": ("Exim configuration (main section)",
             "# Keep the default so OpenSSL 3.5's group list applies:\ntls_eccurve = auto",
             "`exim -bV` shows the TLS library Exim was built with."),
    "postgres": ("postgresql.conf",
                 "# PostgreSQL 18 and later (the default list has no PQ group):\n"
                 "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'",
                 "Older releases take a single curve in ssl_ecdh_curve and can't offer a hybrid group: upgrade "
                 "PostgreSQL (and make sure it's linked against OpenSSL 3.5+)."),
    "mysql": ("my.cnf",
              "# MySQL/MariaDB take the TLS library's default groups: no setting to add.\n"
              "# Check the library with:  SHOW STATUS LIKE 'Tls_library_version';",
              "Needs a build linked against OpenSSL 3.5+ (distribution packages follow the OS's OpenSSL)."),
    "caddy": ("Caddyfile",
              "# Caddy on Go 1.24+ offers X25519MLKEM768 by default: remove any 'curves' list that leaves it out,\n"
              "# or name it explicitly:\nexample.com {\n    tls {\n        curves x25519mlkem768 x25519 secp256r1\n    }\n}",
              "`caddy version` shows the build; current releases are built with a recent Go."),
    "traefik": ("Traefik dynamic configuration (TLS options)",
                "tls:\n  options:\n    default:\n      curvePreferences:\n        - X25519MLKEM768\n"
                "        - X25519\n        - CurveP256",
                "Recent Traefik releases negotiate hybrid ML-KEM by default; a curvePreferences list without it "
                "turns it off."),
    "go": ("the program's tls.Config",
           "// Go 1.24+ enables X25519MLKEM768 by default. Rebuild with a current Go and make sure\n"
           "// CurvePreferences is unset or includes it:\ncfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, "
           "tls.X25519, tls.CurveP256}",
           "`go version -m <binary>` shows the Go version a binary was built with."),
    "envoy": ("Envoy listener: DownstreamTlsContext.common_tls_context.tls_params",
              "tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n  ecdh_curves:\n    - X25519MLKEM768\n"
              "    - X25519\n    - P-256",
              "Needs a recent Envoy build whose BoringSSL recognises X25519MLKEM768."),
    "java": ("JVM options (or the server's TLS connector)",
             "# JDK 27+ offers X25519MLKEM768 by default. If a named-groups list is pinned, include it:\n"
             "-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1",
             "Earlier JDKs have no hybrid ML-KEM in TLS. Alternatives: Tomcat with its OpenSSL connector on "
             "OpenSSL 3.5+, or terminate TLS in a PQ-capable proxy in front."),
    "kestrel": ("the host operating system",
                "# Kestrel uses the OS TLS library: OpenSSL on Linux (needs 3.5+), Schannel on Windows\n"
                "# (Windows Server 2025 with the PQ update, see the Windows guidance).",
                ""),
    "windows": ("PowerShell (as administrator) or Group Policy",
                "# Windows Server 2025 (with the 14 July 2026 update KB5099536 or later)\n"
                "Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0\nGet-TlsEccCurve      # check: X25519_MLKEM768 first\n"
                "# Group Policy: Computer Configuration > Administrative Templates > Network >\n"
                "#   SSL Configuration Settings > ECC Curve Order",
                "Windows ships the ML-KEM groups switched off. TLS 1.3 is needed, which Windows Server only has from "
                "2022; hybrid ML-KEM needs Server 2025 (or Windows 11 24H2/25H2 with KB5089573). On older servers, "
                "put a PQ-capable reverse proxy or load balancer in front."),
    "aws_elb": ("the HTTPS/TLS listener's security policy",
                "aws elbv2 modify-listener --listener-arn <listener-arn> \\\n"
                "    --ssl-policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
                "Policies with PQ in the name offer hybrid ML-KEM; FIPS variants exist "
                "(ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09). The backend connection to your targets is separate."),
    "f5": ("the Client SSL profile",
           "# BIG-IP 17.5.1+: Local Traffic > Profiles > SSL > Client > (profile) > DH Groups\nX25519MLKEM768:DEFAULT",
           "BIG-IP 17.5.0 only had the obsolete X25519Kyber768 draft; 21.1 adds SecP256r1/SecP384r1 ML-KEM groups."),
}
VENDOR_TEXT = {
    "cloudflare": "Cloudflare supports hybrid ML-KEM at its edge for visitors. If this name isn't getting it, check "
                  "that the hostname is proxied through Cloudflare and that no custom TLS restriction removes it. The "
                  "Cloudflare-to-origin connection is separate: make the origin PQ-capable too.",
    "cloudfront": "TLS is terminated by CloudFront: choose a security policy for the distribution that offers "
                  "post-quantum (ML-KEM) key exchange per AWS's current documentation. The origin connection is separate.",
    "akamai": "Akamai offers X25519MLKEM768 at the edge as an opt-in for Ion and Dynamic Site Accelerator on Enhanced "
              "TLS: enable it for this property (or ask your Akamai account team).",
    "fastly": "Fastly offers hybrid ML-KEM to clients at the edge, normally already on. For the Fastly-to-origin leg, "
              "turn on post-quantum key exchange in the origin host's Advanced TLS options.",
    "azure_fd": "Azure Front Door: set the custom domain's TLS key exchange policy to one with hybrid post-quantum "
                "groups (generally available since November 2026). It covers client-to-edge only.",
    "azure_app": "Azure App Service is rolling out X25519MLKEM768 on its front ends (from November 2026) with no "
                 "configuration needed. If a custom TLS front (Application Gateway, Front Door) is in the path, "
                 "configure that instead.",
    "google_lb": "Google Cloud load balancers negotiate post-quantum key exchange by default; check that the SSL "
                 "policy's post-quantum-key-exchange setting isn't DEFERRED.",
    "vendor": "TLS is terminated by this vendor's platform: check its current documentation for hybrid ML-KEM "
              "(X25519MLKEM768) support and how to enable it.",
    "ldap": "Find out which directory server this is. Active Directory uses Windows Schannel (see the Windows "
            "guidance); OpenLDAP and 389-DS use the system OpenSSL (3.5+ needed).",
    "litespeed": "LiteSpeed uses its own TLS stack: update to a current release and check LiteSpeed's documentation "
                 "for X25519MLKEM768 support.",
}


def fix_plan(r, sw):
    """Structured remediation for this target, or None when nothing needs changing."""
    sw = sw or {}
    status, tls13 = r.get("status"), r.get("versions", {}).get("TLS 1.3")
    if status in ("ready", "error") or r.get("no_tls"):
        return None
    guide = sw.get("guide") or ("openssl" if sw.get("tls_library", "").startswith("OpenSSL") else "")
    who = sw.get("label") or "the TLS terminator"
    steps, caveats = [], []
    libv = sw.get("tls_library_version")
    oslabel = sw.get("os")
    mlkem = [g for g in r.get("pq_groups", []) if "Kyber" not in g]

    name = sw.get("name") or "the TLS terminator"
    if status == "partial" and mlkem:
        summary = (f"{name} already supports {', '.join(mlkem)} but prefers classical groups: put X25519MLKEM768 "
                   "first in its group list.")
    elif status == "partial":
        summary = f"{name} only offers the obsolete Kyber draft: upgrade its TLS library to one with X25519MLKEM768."
    elif not tls13:
        summary = f"Enable TLS 1.3 on {name}, then hybrid ML-KEM (X25519MLKEM768)."
        if guide != "windows":
            steps.append("Turn on TLS 1.3: post-quantum key exchange only exists in TLS 1.3.")
    else:
        summary = f"Enable hybrid ML-KEM (X25519MLKEM768) on {name}."

    lib_family = PRODUCTS.get(sw.get("id", ""), ("", "", "", ""))[2]
    needs_upgrade = False
    if guide in ("apache", "nginx", "haproxy", "postfix", "dovecot", "exim", "postgres", "mysql", "openssl") \
            or lib_family == "openssl":
        hint = sw.get("tls_library_version_hint", "")
        if libv and _vtuple(libv) < (3, 5):
            needs_upgrade = True
            steps.append(f"Upgrade the TLS library: OpenSSL {libv} has no ML-KEM; OpenSSL 3.5 or later is needed.")
            summary = (f"Upgrade {name} to a build on OpenSSL 3.5 or later (it uses {libv}), then enable hybrid "
                       "ML-KEM (X25519MLKEM768).")
        elif libv:
            steps.append(f"OpenSSL {libv} supports ML-KEM, so the configuration is what's switching it off.")
        elif hint and _vtuple(hint.split(" or ")[-1]) < (3, 5):
            needs_upgrade = True
            steps.append(f"This looks like the {oslabel} {sw.get('os_release')} package, which uses OpenSSL "
                         f"{hint}: no ML-KEM. OpenSSL 3.5 or later is needed."
                         + (" " + OPENSSL_UPGRADE[oslabel].split(". ", 1)[-1] if oslabel in OPENSSL_UPGRADE else ""))
            oslabel = None                      # already covered
            summary = (f"Upgrade {name}: the {sw.get('os')} {sw.get('os_release')} package uses OpenSSL {hint}, which has no "
                       "ML-KEM. Move to a release with OpenSSL 3.5+, then enable hybrid ML-KEM (X25519MLKEM768).")
        elif hint:
            steps.append(f"The {oslabel} {sw.get('os_release')} package uses OpenSSL {hint}, which supports ML-KEM, so "
                         "the configuration is what's switching it off.")
        else:
            how = CHECK_LIB.get(guide, "`openssl version` on the server")
            steps.append(f"Check which OpenSSL it uses ({how}). OpenSSL 3.5 or later is needed for ML-KEM.")
        if oslabel in OPENSSL_UPGRADE:
            steps.append(OPENSSL_UPGRADE[oslabel])
    if guide == "windows":
        if sw.get("os_release", "").startswith("Server 2019"):
            summary = (f"{name}: this Windows server has no TLS 1.3. Hybrid ML-KEM needs Windows Server 2025, so "
                       "upgrade it or put a PQ-capable reverse proxy in front.")
            steps.append("This server has no TLS 1.3, so it's Windows Server 2019 or older (or TLS 1.3 is turned off). "
                         "Hybrid ML-KEM needs Windows Server 2025.")
        else:
            steps.append("Make sure it runs Windows Server 2025 with the 14 July 2026 update (KB5099536) or later. "
                         "Windows Server 2022 has TLS 1.3 but no hybrid ML-KEM.")
    if guide in CONFIG and needs_upgrade:
        where, snippet = "", ""
        steps.append("Don't change the configuration yet: on this OpenSSL the X25519MLKEM768 name is unknown and the "
                     "server would refuse the new configuration. After the upgrade the default settings offer it; "
                     "only check that no setting pins a classical-only group list. If the OS can't be upgraded soon, "
                     "a PQ-capable reverse proxy in front (e.g. Caddy, which brings its own TLS) is the quickest route.")
    elif guide in CONFIG:
        where, snippet, note = CONFIG[guide]
        if guide == "mysql":
            steps.append("There's no group setting to change: MySQL and MariaDB use the TLS library's defaults, so "
                         "a build on OpenSSL 3.5+ offers X25519MLKEM768.")
        elif guide in ("aws_elb", "f5"):
            steps.append(f"Change {where}.")
        else:
            steps.append(f"Set the key-exchange groups in {where}.")
        if note:
            caveats.append(note)
    else:
        where, snippet = "", ""
        if guide in VENDOR_TEXT:
            steps.append(VENDOR_TEXT[guide])
        elif not guide:
            steps.append("The software answering here couldn't be identified. Find the device that terminates TLS for "
                         "this address (web server, load balancer, CDN or WAF), upgrade it to a version with hybrid "
                         "ML-KEM (OpenSSL 3.5+, BoringSSL/AWS-LC, Go 1.24+, JDK 27+, Windows Server 2025) and enable "
                         "X25519MLKEM768.")
        if guide == "litespeed":
            steps[-1] = VENDOR_TEXT["litespeed"]
    if sw.get("origin"):
        caveats.append(f"TLS is terminated by {sw['name']}; the origin ({sw['origin']}) is a separate connection "
                       "that needs its own upgrade to be protected end to end.")
    caveats.append("Clients without ML-KEM support fall back to classical key exchange automatically, so enabling it "
                   "doesn't break them. Don't make it the only group unless every client supports it.")
    if r.get("browser_note"):
        caveats.append("Something in the path rejected the larger PQ ClientHello: check WAF, load balancer and "
                       "firewall ClientHello size limits before rolling out.")
    verify = verify_cmd(r)
    return {"summary": summary, "steps": steps, "config_where": where, "config": snippet,
            "verify": verify, "verify_note": "Needs OpenSSL 3.5+ where you run it; success shows "
            "'Negotiated TLS1.3 group: X25519MLKEM768'. Or re-run this scan.", "caveats": caveats}


# ----------------------------------------------------------------- targets
HOST_COLUMNS = ("url", "host", "hostname", "ip", "address", "ip_address", "target", "fqdn", "name")
MAX_CIDR_HOSTS = 4096


def _proto_and_port(scheme, port, default_port, proto_override):
    """Work out (protocol, port) from an explicit scheme, explicit port, --protocol and --port."""
    proto = proto_override or scheme
    if proto and proto not in PROTOCOLS:
        raise SystemExit(f"Unknown protocol '{proto}'. Known: {', '.join(sorted(PROTOCOLS))}")
    if port is None:
        port = default_port or (PROTOCOLS[proto][0] if proto else 443)
    if not proto:
        proto = PORT_PROTOCOL.get(port, "https")
    return proto, port


def _label(host, port, proto):
    hp = f"[{host}]" if ":" in host else host
    if proto == "https":
        return hp if port == 443 else f"{hp}:{port}"
    return f"{proto}://{hp}:{port}"


def parse_target(token, default_port, sni_override=None, port_override=None, proto_override=None):
    """Returns a list of (host, port, sni, label, protocol)."""
    token = token.strip()
    if not token or token.startswith("#"):
        return []
    if "/" in token and "://" not in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if net.num_addresses > MAX_CIDR_HOSTS:
                raise SystemExit(f"CIDR {token} has {net.num_addresses} addresses; the limit is {MAX_CIDR_HOSTS}.")
            proto, port = _proto_and_port(None, port_override, default_port, proto_override)
            return [(str(h), port, sni_override, _label(str(h), port, proto), proto)
                    for h in (list(net.hosts()) or [net.network_address])]
    scheme = None
    if "://" in token:
        scheme = token.split("://", 1)[0].lower()
    else:
        token = "x://" + token
    u = urllib.parse.urlsplit(token)
    host = u.hostname
    if not host:
        return []
    try:
        port = u.port
    except ValueError:
        port = None
    proto, port = _proto_and_port(scheme, port_override or port, default_port, proto_override)
    sni = sni_override if sni_override is not None else (host if not _is_ip(host) else "")
    return [(host, port, sni, _label(host, port, proto), proto)]


def load_targets(items, default_port, sni_override, proto_override=None):
    out = []
    for item in items:
        if os.path.isfile(item):
            if item.lower().endswith(".csv"):
                out += load_csv(item, default_port, sni_override, proto_override)
            else:
                with open(item, encoding="utf-8-sig") as fh:
                    for line in fh:
                        line = line.split("#", 1)[0].strip()
                        for tok in line.split():
                            out += parse_target(tok, default_port, sni_override, proto_override=proto_override)
        else:
            out += parse_target(item, default_port, sni_override, proto_override=proto_override)
    seen, uniq = set(), []
    for t in out:
        k = (t[0].lower(), t[1], (t[2] or "").lower(), t[4])
        if k not in seen:
            seen.add(k)
            uniq.append(t)
    return uniq


def load_csv(path, default_port, sni_override, proto_override=None):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [r for r in csv.reader(fh) if any(c.strip() for c in r)]
    if not rows:
        return []
    header = [c.strip().lower() for c in rows[0]]
    hi = next((header.index(c) for c in HOST_COLUMNS if c in header), None)
    pi = header.index("port") if "port" in header else None
    si = header.index("sni") if "sni" in header else None
    pri = next((header.index(c) for c in ("protocol", "proto", "service", "scheme") if c in header), None)
    body = rows[1:] if hi is not None else rows
    hi = hi or 0
    out = []

    def cell(r, i):
        return r[i].strip() if i is not None and i < len(r) else ""
    for r in body:
        if not cell(r, hi):
            continue
        port = int(cell(r, pi)) if cell(r, pi).isdigit() else None
        sni = cell(r, si) or sni_override
        proto = proto_override or cell(r, pri).lower() or None
        out += parse_target(r[hi], default_port, sni, port, proto)
    return out


# ------------------------------------------------------------------- report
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
  dl { margin:0; display:grid; grid-template-columns:130px 1fr; gap:6px 12px; }
  dt { color:var(--muted); font-size:12px; } dd { margin:0; overflow-wrap:anywhere; }
  .chip { display:inline-block; font:11px ui-monospace,Menlo,Consolas,monospace; padding:1px 6px; margin:1px 0;
          border:1px solid var(--line); border-radius:4px; background:#fff; }
  .chip.pq { border-color:var(--ready); color:var(--ready); font-weight:600; }
  .chip.high { border-color:var(--notready); color:var(--notready); }
  .chip.off { color:var(--muted); text-decoration:line-through; }
  .sev { display:inline-block; font-size:12px; font-weight:600; padding:0 6px; border-radius:4px; }
  .sev.high { color:var(--notready); background:#fbeaea; } .sev.low { color:var(--partial); background:#fdf3e3; }
  .legend { color:var(--muted); font-size:12px; margin-top:16px; }
  .fix { border:1px solid var(--line); border-radius:8px; padding:10px 12px; background:var(--card); margin:4px 0 12px; }
  .fix ol { margin:4px 0 8px; padding-left:20px; } .fix li { margin:2px 0; }
  pre.code { background:#1d1d1b; color:#f2f1ec; padding:8px 10px; border-radius:6px; overflow:auto; white-space:pre;
             font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; margin:4px 0 8px; }
  .conf { font-size:11px; color:var(--muted); }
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


def version_chips(versions):
    out = []
    for v in ("TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"):
        if v not in versions:
            continue
        on = versions[v]
        cls = "chip " + ("high" if on and v in ("TLS 1.0", "TLS 1.1") else "" if on else "off")
        out.append(f'<span class="{cls}">{esc(v)}</span>')
    return " ".join(out)


def render_html(results, meta):
    counts = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    rated = len(results) - counts["error"]
    pct = round(100 * counts["ready"] / rated) if rated else 0
    results = sorted(results, key=lambda r: (STATUS_ORDER[r["status"]], r["target"].lower()))
    pq_names = {gname(g) for g in PQ_PROBE_ORDER}
    rows = []
    for i, r in enumerate(results):
        hi, lo = r.get("issues_high", 0), r.get("issues_low", 0)
        hyg = "—" if r["status"] == "error" else (" ".join(
            ([f'<span class="sev high">{hi} high</span>'] if hi else []) +
            ([f'<span class="sev low">{lo} low</span>'] if lo else [])) or '<span class="muted">clean</span>')
        bg = r.get("browser_group") or "—"
        bgc = f'<span class="chip pq">{esc(bg)}</span>' if bg in pq_names else f'<span class="mono">{esc(bg)}</span>'
        pq = " ".join(f'<span class="chip pq">{esc(g)}</span>' for g in r.get("pq_groups", [])) or "—"
        c = r.get("cert") or {}
        cert_s = f"{c.get('key', '')}" if c and "error" not in c else "—"
        sw = r.get("software") or {}
        sw_label = sw.get("label") or r.get("server_header") or ""
        detail = ""
        if r["status"] != "error":
            cert_html = "—"
            if c and "error" not in c:
                cert_html = (f"{esc(c['subject'])} <span class='muted'>issued by</span> {esc(c['issuer'])}<br>"
                             f"<code>{esc(c['key'])}</code> · <code>{esc(c['signature'])}</code><br>"
                             f"<span class='muted'>valid until</span> {esc(c['not_after'][:10])} · "
                             + ("trusted" if r.get("trusted") else
                                "not trusted: " + esc(r.get("trust_error", "")) if r.get("trusted") is False else
                                "trust not checked: " + esc(r.get("trust_error", ""))))
            elif r.get("cert_error"):
                cert_html = esc(r["cert_error"])
            detail = f"""<dl>
              <dt>Address</dt><dd>{esc(r['ip'])}:{r['port']}{' · SNI ' + esc(r['sni']) if r['sni'] else ' · no SNI'}</dd>
              <dt>Detected</dt><dd>{esc(sw_label or 'not identified')}{f" <span class='conf'>({esc(sw.get('confidence'))} confidence)</span>" if sw.get('label') else ''}
                {('<ul>' + ''.join(f'<li>{esc(e)}</li>' for e in sw.get('evidence', [])) + '</ul>') if sw.get('evidence') else ''}</dd>
              <dt>Server / banner</dt><dd>{esc(r.get('server_header') or '—')}</dd>
              <dt>Modern-client result</dt><dd>{esc(r.get('browser_version', ''))} · {bgc}{' (after HelloRetryRequest)' if r.get('browser_hrr') else ''}</dd>
              <dt>PQ groups supported</dt><dd>{pq}</dd>
              <dt>Protocol versions</dt><dd>{version_chips(r.get('versions', {}))}</dd>
              <dt>Certificate</dt><dd>{cert_html}</dd>
              <dt>HSTS</dt><dd>{esc(r.get('hsts') or '—')}</dd>
            </dl>"""
        findings = "".join(f"<li>{esc(f)}</li>" for f in r["findings"])
        recs = "".join(f"<li>{esc(x)}</li>" for x in r["recommendations"])
        fx = r.get("fix")
        fix_html = ""
        if fx:
            fix_html = ('<h4>How to fix</h4><div class="fix"><ol>' + "".join(f"<li>{esc(x)}</li>" for x in fx["steps"]) +
                        "</ol>" + (f'<div class="muted">{esc(fx["config_where"])}:</div><pre class="code">{esc(fx["config"])}</pre>'
                                   if fx.get("config") else "") +
                        f'<div class="muted">Check the result:</div><pre class="code">{esc(fx["verify"])}</pre>'
                        f'<div class="muted small">{esc(fx["verify_note"])}</div>' +
                        ("<ul>" + "".join(f'<li class="muted">{esc(c)}</li>' for c in fx["caveats"]) + "</ul>"
                         if fx.get("caveats") else "") + "</div>")
        search = esc(f"{r['target']} {r['ip']} {r.get('server_header', '')} {sw_label} {STATUS_LABEL[r['status']]}".lower())
        rows.append(f"""
        <tr class="row" data-status="{r['status']}" data-search="{search}" onclick="toggle({i})">
          <td><span class="badge {r['status']}">{STATUS_LABEL[r['status']]}</span></td>
          <td class="strong">{esc(r['target'])}<div class="muted mono">{esc(r['ip'])}</div></td>
          <td>{esc(sw_label or r['error'] or '')}{'<div class="sev high">no TLS</div>' if r.get('no_tls') else ''}</td>
          <td>{bgc if r['status'] != 'error' else '—'}</td>
          <td>{pq if r['status'] != 'error' else '—'}</td>
          <td>{version_chips(r.get('versions', {})) or '—'}</td>
          <td>{esc(cert_s)}</td>
          <td data-sort="{hi * 1000 + lo}">{hyg}</td>
        </tr>
        <tr class="detail" id="d{i}"><td colspan="8"><div class="cols">
          <div><h4>Findings</h4><ul>{findings}</ul>
            {'<h4>Recommended actions</h4><ul>' + recs + '</ul>' if recs else ''}{fix_html}</div>
          <div>{detail}</div></div></td></tr>""")
    bar = "".join(f'<span style="width:{100 * counts[k] / max(len(results), 1):.2f}%;background:var(--{c})"></span>'
                  for k, c in (("ready", "ready"), ("partial", "partial"), ("not_ready", "notready"), ("error", "error")))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TLS Post-Quantum Readiness Report</title><style>{CSS}</style></head>
<body><div class="wrap">
  <h1>TLS Post-Quantum Readiness Report</h1>
  <div class="sub">Generated {esc(meta['generated'])} · {len(results)} target(s) · scan took {meta['duration']:.1f}s ·
    tls_pqc_scan {VERSION}</div>
  <div class="tiles">
    <div class="tile" data-f="all"><div class="n">{pct}%</div><div class="l">of reachable services PQ ready</div></div>
    <div class="tile ready" data-f="ready"><div class="n">{counts['ready']}</div><div class="l">PQ ready (clients get ML-KEM)</div></div>
    <div class="tile partial" data-f="partial"><div class="n">{counts['partial']}</div><div class="l">Partial</div></div>
    <div class="tile not_ready" data-f="not_ready"><div class="n">{counts['not_ready']}</div><div class="l">Not ready</div></div>
    <div class="tile error" data-f="error"><div class="n">{counts['error']}</div><div class="l">Unreachable / error</div></div>
  </div>
  <div class="bar">{bar}</div>
  <div class="tools">
    <input id="q" placeholder="Filter by host, IP, server software or status…" oninput="apply()">
    <button onclick="expandAll(true)">Expand all</button><button onclick="expandAll(false)">Collapse all</button>
  </div>
  <table><thead><tr><th data-k="0">Status</th><th data-k="1">Site</th><th data-k="2">Server</th>
    <th data-k="3">Modern client gets</th><th data-k="4">PQ groups supported</th><th data-k="5">Versions</th>
    <th data-k="6">Cert key</th><th data-k="7">Other issues</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
  <p class="legend">
    <b>Modern client gets</b> is the key-exchange group the server picks when offered X25519MLKEM768 and X25519, the way
    current Chrome, Edge, Firefox and OpenSSL 3.5+ clients connect. <b>PQ ready</b>: such clients negotiate a hybrid
    ML-KEM group. Non-HTTPS services (smtp://, imap://, ldap://, postgres://, rdp:// …) are tested after their
    STARTTLS step; a service that offers no TLS at all is <b>Not ready</b> with a high-severity finding.
    <b>Partial</b>: the server supports ML-KEM but prefers classical groups, or supports only the obsolete
    pre-standard Kyber draft. <b>Not ready</b>: no PQ key exchange, or no TLS 1.3.
    Certificates are informational: PQ (ML-DSA) certificates aren't available in the public WebPKI yet, so
    classical certificates are expected. The status covers the TLS terminator answering on this address. That may be a CDN,
    load balancer or WAF rather than the application server. <b>Server</b> is what the scan identified as terminating TLS,
    from the banner, response headers and certificate, plus (unless the scan ran with --passive) the default error page and
    one extra handshake. Each row's details show the evidence and a fix guide. Click a row for details.
  </p>
</div><script>{JS}</script></body></html>"""


def write_csv(results, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["target", "protocol", "ip", "port", "sni", "status", "no_tls", "server", "software", "software_confidence",
                    "tls_library", "browser_group", "pq_groups", "tls13",
                    "tls12", "tls11", "tls10", "cert_key", "cert_signature", "cert_expires", "trusted",
                    "issues_high", "issues_low", "error", "recommendations", "fix_config"])
        for r in results:
            v, c = r.get("versions", {}), r.get("cert") or {}
            w.writerow([r["target"], r.get("protocol", "https"), r["ip"], r["port"], r["sni"],
                        STATUS_LABEL[r["status"]], r.get("no_tls", ""),
                        r.get("server_header", ""), (r.get("software") or {}).get("label", ""),
                        (r.get("software") or {}).get("confidence", ""),
                        " ".join(x for x in ((r.get("software") or {}).get("tls_library", ""),
                                             (r.get("software") or {}).get("tls_library_version", "")) if x),
                        r.get("browser_group", ""), " ".join(r.get("pq_groups", [])),
                        v.get("TLS 1.3", ""), v.get("TLS 1.2", ""), v.get("TLS 1.1", ""), v.get("TLS 1.0", ""),
                        c.get("key", ""), c.get("signature", ""), (c.get("not_after") or "")[:10], r.get("trusted", ""),
                        r.get("issues_high", ""), r.get("issues_low", ""), r["error"], " | ".join(r["recommendations"]),
                        ((r.get("fix") or {}).get("config") or "")])


# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Scan HTTPS/TLS servers for post-quantum key exchange.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("Examples:")[1])
    ap.add_argument("targets", nargs="+", help="hostnames, URLs, IPs, host:port, CIDR ranges, or .txt/.csv files")
    ap.add_argument("-p", "--port", type=int, help="port for targets without one (default: the protocol's port, 443 for HTTPS)")
    ap.add_argument("--protocol", "--starttls", dest="protocol", choices=sorted(PROTOCOLS),
                    help="protocol for every target (default: from the URL scheme or the port)")
    ap.add_argument("--sni", help="server name to send for every target (useful when scanning by IP)")
    ap.add_argument("-o", "--output", default="tls_pqc_report.html", help="HTML report path")
    ap.add_argument("-w", "--workers", type=int, default=16, help="parallel targets (default 16)")
    ap.add_argument("-t", "--timeout", type=float, default=6.0, help="per-connection timeout in seconds (default 6)")
    ap.add_argument("--pq-only", action="store_true", help="skip protocol-version, certificate and header checks")
    ap.add_argument("--passive", action="store_true",
                    help="identify the server only from what the scan already sees; skip the extra fingerprinting "
                         "probes (a request for a missing page, and one extra ClientHello)")
    ap.add_argument("--csv", help="also write results to this CSV file")
    ap.add_argument("--json", help="also write full results to this JSON file")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    targets = load_targets(args.targets, args.port, args.sni, args.protocol)
    if not targets:
        sys.exit("No targets found.")
    print(f"Scanning {len(targets)} target(s) with {min(args.workers, len(targets))} workers…", file=sys.stderr)
    jobs = [{"host": h, "port": p, "sni": s, "label": l, "proto": pr, "timeout": args.timeout,
             "hygiene": not args.pq_only, "active": not args.passive} for h, p, s, l, pr in targets]
    start, results = time.monotonic(), []
    with cf.ThreadPoolExecutor(max_workers=max(1, min(args.workers, len(jobs)))) as pool:
        for n, r in enumerate(cf.as_completed([pool.submit(scan, j) for j in jobs]), 1):
            r = r.result()
            results.append(r)
            if not args.quiet:
                detail = r["error"] or (f"no TLS: {r['no_tls']}" if r.get("no_tls") else
                                        f"{r.get('browser_version', '')} {r.get('browser_group', '')}")
                print(f"[{n}/{len(jobs)}] {r['target']:<40} {STATUS_LABEL[r['status']]:<12} {detail}", file=sys.stderr)
    meta = {"generated": dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
            "duration": time.monotonic() - start}
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render_html(results, meta))
    if args.csv:
        write_csv(results, args.csv)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"tool": "tls_pqc_scan", "version": VERSION, "meta": meta, "results": results}, fh, indent=2, default=str)
    c = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    print(f"\nDone in {meta['duration']:.1f}s - ready {c['ready']}, partial {c['partial']}, "
          f"not ready {c['not_ready']}, unreachable {c['error']}", file=sys.stderr)
    print(f"Report: {os.path.abspath(args.output)}", file=sys.stderr)
    sys.exit(2 if c["not_ready"] or c["partial"] else 0)


if __name__ == "__main__":
    main()
