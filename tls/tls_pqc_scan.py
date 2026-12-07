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
    and the HTTP Server header, fetched with Python's ssl module.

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

VERSION = "1.0"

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
                    for line in data.decode("latin-1").split("\r\n")[1:]:
                        if line.lower().startswith("server:"):
                            out["server_header"] = line.split(":", 1)[1].strip()[:120]
                        if line.lower().startswith("strict-transport-security:"):
                            out["hsts"] = line.split(":", 1)[1].strip()[:200]
    except (ssl.SSLError, OSError, UnicodeError, NoTLS, ValueError) as e:
        if not out["cert"]:
            out["cert_error"] = f"{type(e).__name__}: {e}"
    return out


# ------------------------------------------------------------------- probe
def scan(target):
    host, port, sni, label, timeout, hygiene = (target[k] for k in ("host", "port", "sni", "label", "timeout",
                                                                    "hygiene"))
    proto = target.get("proto", "https")
    r = {"target": label, "host": host, "port": port, "sni": sni or "", "protocol": proto, "ip": "", "error": "",
         "no_tls": "", "browser_group": "", "browser_version": "", "browser_hrr": False, "pq_groups": [],
         "versions": {}, "cert": None, "trusted": None, "trust_error": "", "server_header": "", "hsts": "",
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
                 classical_negotiated=c["negotiated"], cert_error=c.get("cert_error", ""))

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

    # 3. Protocol versions, certificate, banner / Server header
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
    sw = r.get("server_header", "")

    if not tls13:
        r["status"] = "not_ready"
        findings.append("TLS 1.3 not supported. Post-quantum key exchange requires TLS 1.3.")
        recs.append("Enable TLS 1.3 on this server or load balancer first, then enable X25519MLKEM768.")
    elif bg in GROUPS.values() and bg in [gname(g) for g in MLKEM_GROUPS]:
        r["status"] = "ready"
        findings.append(f"{who.capitalize()} negotiates {bg} (hybrid ML-KEM)"
                        + (" after a HelloRetryRequest." if r["browser_hrr"] else "."))
    elif mlkem:
        r["status"] = "partial"
        findings.append(f"Supports {', '.join(mlkem)}, but {who} offering X25519MLKEM768 and X25519 gets "
                        f"classical {bg or '?'}. The server prefers classical groups.")
        recs.append("Put X25519MLKEM768 first in the server's group/curve preference list "
                    "(e.g. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;).")
    elif draft:
        r["status"] = "partial"
        findings.append(f"Only supports the pre-standard {', '.join(draft)}, which current clients no longer "
                        "send. Clients get classical key exchange.")
        recs.append("Upgrade the TLS stack to one with X25519MLKEM768 (the final standard codepoint).")
    else:
        r["status"] = "not_ready"
        findings.append(f"No post-quantum key exchange. {who.capitalize()} negotiates classical {bg or '?'}.")

    if r["status"] in ("not_ready",) and tls13:
        recs.append(stack_advice(sw, r.get("protocol", "https")))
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


def stack_advice(server_header, proto="https"):
    s = (server_header or "").lower()
    mode = PROTOCOLS.get(proto, (0, "tls"))[1]
    openssl_note = ("It uses the system TLS library (usually OpenSSL): run it on OpenSSL 3.5+ and make sure its "
                    "curve/group setting includes X25519MLKEM768, or is left at the library default.")
    if "postfix" in s:
        return "Postfix: " + openssl_note + " In Postfix the setting is tls_eecdh_auto_curves."
    if "exim" in s:
        return "Exim: " + openssl_note + " In Exim the setting is tls_eccurve."
    if "dovecot" in s:
        return "Dovecot: " + openssl_note + " In Dovecot the setting is ssl_curve_list."
    if "microsoft esmtp" in s or "microsoft exchange" in s or mode == "rdp":
        return ("Windows (Exchange/RDP) uses Schannel: hybrid ML-KEM depends on Windows support, so check "
                "Microsoft's current guidance. For RDP, a PQ-capable gateway can protect sessions in the meantime.")
    if mode == "postgres":
        return "PostgreSQL: " + openssl_note + " In PostgreSQL the setting is ssl_ecdh_curve (newer releases also have ssl_groups)."
    if mode == "mysql":
        return "MySQL/MariaDB: " + openssl_note + " Check the server's TLS group/curve options for your version."
    if mode == "ldap":
        return "LDAP (OpenLDAP/AD): " + openssl_note + " Active Directory uses Schannel: check Microsoft's guidance."
    if mode in ("smtp", "imap", "pop3", "ftp", "xmpp") or proto in ("smtps", "imaps", "pop3s", "ftps", "ldaps"):
        return "This service: " + openssl_note
    if "nginx" in s or "openresty" in s:
        return ("nginx: build or install against OpenSSL 3.5+ (or a TLS library with ML-KEM), then set "
                "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;")
    if "apache" in s or "httpd" in s:
        return ("Apache httpd: use mod_ssl linked against OpenSSL 3.5+, then set "
                "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1")
    if "microsoft-iis" in s or "microsoft-httpapi" in s:
        return ("IIS/HTTP.sys uses Windows Schannel: hybrid ML-KEM TLS depends on Windows/Schannel support, so check "
                "Microsoft's current guidance, or put a PQ-capable reverse proxy or CDN in front.")
    if "cloudflare" in s:
        return "Cloudflare supports X25519MLKEM768 at the edge: check that it isn't disabled for this zone."
    if any(x in s for x in ("awselb", "cloudfront", "amazon")):
        return "AWS load balancer/CDN: choose a TLS security policy that includes post-quantum (ML-KEM) key exchange."
    if "envoy" in s or "istio" in s:
        return "Envoy: use a build whose BoringSSL supports X25519MLKEM768 and add it to ecdh_curves."
    if re.search(r"\b(caddy|traefik)\b", s):
        return "Go-based servers (Caddy, Traefik...) get X25519MLKEM768 by default from Go 1.24: upgrade the build."
    return ("Upgrade the TLS terminator (web server, load balancer, CDN or WAF) to a version with hybrid ML-KEM "
            "(X25519MLKEM768), e.g. OpenSSL 3.5+, BoringSSL/AWS-LC, Go 1.24+, Java with ML-KEM TLS support, "
            "and enable it.")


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
              <dt>Server / banner</dt><dd>{esc(r.get('server_header') or '—')}</dd>
              <dt>Modern-client result</dt><dd>{esc(r.get('browser_version', ''))} · {bgc}{' (after HelloRetryRequest)' if r.get('browser_hrr') else ''}</dd>
              <dt>PQ groups supported</dt><dd>{pq}</dd>
              <dt>Protocol versions</dt><dd>{version_chips(r.get('versions', {}))}</dd>
              <dt>Certificate</dt><dd>{cert_html}</dd>
              <dt>HSTS</dt><dd>{esc(r.get('hsts') or '—')}</dd>
            </dl>"""
        findings = "".join(f"<li>{esc(f)}</li>" for f in r["findings"])
        recs = "".join(f"<li>{esc(x)}</li>" for x in r["recommendations"])
        search = esc(f"{r['target']} {r['ip']} {r.get('server_header', '')} {STATUS_LABEL[r['status']]}".lower())
        rows.append(f"""
        <tr class="row" data-status="{r['status']}" data-search="{search}" onclick="toggle({i})">
          <td><span class="badge {r['status']}">{STATUS_LABEL[r['status']]}</span></td>
          <td class="strong">{esc(r['target'])}<div class="muted mono">{esc(r['ip'])}</div></td>
          <td>{esc(r.get('server_header') or r['error'] or '')}{'<div class="sev high">no TLS</div>' if r.get('no_tls') else ''}</td>
          <td>{bgc if r['status'] != 'error' else '—'}</td>
          <td>{pq if r['status'] != 'error' else '—'}</td>
          <td>{version_chips(r.get('versions', {})) or '—'}</td>
          <td>{esc(cert_s)}</td>
          <td data-sort="{hi * 1000 + lo}">{hyg}</td>
        </tr>
        <tr class="detail" id="d{i}"><td colspan="8"><div class="cols">
          <div><h4>Findings</h4><ul>{findings}</ul>
            {'<h4>Recommended actions</h4><ul>' + recs + '</ul>' if recs else ''}</div>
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
    load balancer or WAF rather than the application server. Click a row for details.
  </p>
</div><script>{JS}</script></body></html>"""


def write_csv(results, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["target", "protocol", "ip", "port", "sni", "status", "no_tls", "server", "browser_group", "pq_groups", "tls13",
                    "tls12", "tls11", "tls10", "cert_key", "cert_signature", "cert_expires", "trusted",
                    "issues_high", "issues_low", "error", "recommendations"])
        for r in results:
            v, c = r.get("versions", {}), r.get("cert") or {}
            w.writerow([r["target"], r.get("protocol", "https"), r["ip"], r["port"], r["sni"],
                        STATUS_LABEL[r["status"]], r.get("no_tls", ""),
                        r.get("server_header", ""), r.get("browser_group", ""), " ".join(r.get("pq_groups", [])),
                        v.get("TLS 1.3", ""), v.get("TLS 1.2", ""), v.get("TLS 1.1", ""), v.get("TLS 1.0", ""),
                        c.get("key", ""), c.get("signature", ""), (c.get("not_after") or "")[:10], r.get("trusted", ""),
                        r.get("issues_high", ""), r.get("issues_low", ""), r["error"], " | ".join(r["recommendations"])])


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
    ap.add_argument("--csv", help="also write results to this CSV file")
    ap.add_argument("--json", help="also write full results to this JSON file")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    targets = load_targets(args.targets, args.port, args.sni, args.protocol)
    if not targets:
        sys.exit("No targets found.")
    print(f"Scanning {len(targets)} target(s) with {min(args.workers, len(targets))} workers…", file=sys.stderr)
    jobs = [{"host": h, "port": p, "sni": s, "label": l, "proto": pr, "timeout": args.timeout,
             "hygiene": not args.pq_only} for h, p, s, l, pr in targets]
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
