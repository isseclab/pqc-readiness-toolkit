#!/usr/bin/env python3
"""
ikev2_pqc_scan.py - Check IPsec VPN gateways (IKEv2) for post-quantum key
exchange and write a self-contained HTML report.

IKEv2 gets post-quantum protection by adding ML-KEM key exchanges on top of the
classical (EC)DH exchange: RFC 9370 "Multiple Key Exchanges", with ML-KEM-512/768/1024
as additional key-exchange transforms 35/36/37. A gateway's first reply
(IKE_SA_INIT) shows which proposal it accepts. That happens before any
authentication, so the scanner needs no credentials and never builds a tunnel.

For each gateway it sends a handful of IKE_SA_INIT requests over UDP and records:
  - Modern initiator: what a PQ-capable client gets when it offers ML-KEM as an
    optional additional key exchange. This decides the status.
  - ML-KEM inventory: which of ML-KEM-512/768/1024 the gateway accepts, as an
    additional key exchange or as the main one.
  - Post-quantum preshared keys (RFC 8784 PPK), an interim PQ option.
  - Weak settings: DH groups 1/2/5/22-24, 3DES/DES, MD5, SHA-1.
  - IKEv1: whether the gateway still answers IKEv1 Main Mode (deprecated by RFC 9395).
  - Vendor IDs, which often identify the gateway's software.

Targets can be any mix of:
  - hostnames / IPs:   vpn.example.com   203.0.113.10   203.0.113.10:4500
  - CIDR ranges:       203.0.113.0/28
  - .txt files:        one target per line, '#' comments allowed
  - .csv files:        host/hostname/ip/address/target column, optional port column

Port 4500 (NAT traversal) is handled automatically (non-ESP marker).

Examples:
  python3 ikev2_pqc_scan.py vpn.example.com
  python3 ikev2_pqc_scan.py gateways.txt -o ike_report.html --csv ike_results.csv
  python3 ikev2_pqc_scan.py 203.0.113.0/28 --no-ikev1 --no-weak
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

VERSION = "1.0"

# ----------------------------------------------------------- IKEv2 numbers
T_ENCR, T_PRF, T_INTEG, T_KE = 1, 2, 3, 4
T_ADDKE = {6: 1, 7: 2, 8: 3, 9: 4, 10: 5, 11: 6, 12: 7}          # transform type -> ADDKE number
ENCR = {2: "DES", 3: "3DES", 12: "AES-CBC", 13: "AES-CTR", 18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16",
        28: "ChaCha20-Poly1305"}
AEAD = {18, 19, 20, 28}
PRF = {1: "HMAC-MD5", 2: "HMAC-SHA1", 4: "AES128-XCBC", 5: "HMAC-SHA2-256", 6: "HMAC-SHA2-384", 7: "HMAC-SHA2-512",
       8: "AES128-CMAC"}
INTEG = {1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 5: "AES-XCBC-96", 12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192",
         14: "HMAC-SHA2-512-256"}
KE = {0: "NONE", 1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072", 16: "MODP-4096",
      17: "MODP-6144", 18: "MODP-8192", 19: "ECP-256", 20: "ECP-384", 21: "ECP-521", 22: "MODP-1024-160",
      23: "MODP-2048-224", 24: "MODP-2048-256", 31: "Curve25519", 32: "Curve448",
      35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}
MLKEM = (36, 37, 35)
CLASSICAL_GOOD = [31, 19, 20, 21, 14, 15, 16, 32]
WEAK_GROUPS = {1: "high", 2: "high", 5: "high", 22: "low", 23: "low", 24: "low"}
ALL_GROUPS = CLASSICAL_GOOD + [5, 2, 22, 23, 24, 1]
NOTIFY = {7: "INVALID_SYNTAX", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD", 24: "AUTHENTICATION_FAILED",
          16388: "NAT_DETECTION_SOURCE_IP", 16389: "NAT_DETECTION_DESTINATION_IP", 16390: "COOKIE",
          16404: "MULTIPLE_AUTH_SUPPORTED", 16406: "REDIRECT_SUPPORTED", 16418: "CHILDLESS_IKEV2_SUPPORTED",
          16430: "IKEV2_FRAGMENTATION_SUPPORTED", 16431: "SIGNATURE_HASH_ALGORITHMS", 16435: "USE_PPK",
          16438: "INTERMEDIATE_EXCHANGE_SUPPORTED", 16441: "USE_PPK_INT"}

# (EC)DH public values that are always valid: the group generator (g^1)
P256_G = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                       "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
P384_G = bytes.fromhex("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
                       "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
P521_G = bytes.fromhex("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
                       "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650")
MODP_LEN = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 17: 768, 18: 1024, 22: 128, 23: 256, 24: 256}

STATUS_ORDER = {"not_ready": 0, "partial": 1, "error": 2, "ready": 3}
STATUS_LABEL = {"ready": "PQ ready", "partial": "Partial", "not_ready": "Not ready", "error": "Unassessed"}


def kname(k):
    return KE.get(k, f"group {k}")


def mlkem_ek(k):
    """Well-formed ML-KEM encapsulation key for k = 2/3/4 (512/768/1024)."""
    q, out = 3329, bytearray()
    for _ in range(k * 256 // 2):
        a, b = secrets.randbelow(q), secrets.randbelow(q)
        out += bytes([a & 0xff, (a >> 8) | ((b & 0x0f) << 4), b >> 4])
    return bytes(out) + secrets.token_bytes(32)


def ke_data(group):
    if group == 31:
        return secrets.token_bytes(32)
    if group == 32:
        return secrets.token_bytes(56)
    if group == 19:
        return P256_G
    if group == 20:
        return P384_G
    if group == 21:
        return P521_G
    if group in MODP_LEN:
        return (2).to_bytes(MODP_LEN[group], "big")
    if group in (35, 36, 37):
        return mlkem_ek({35: 2, 36: 3, 37: 4}[group])
    raise ValueError(f"no key-exchange data for group {group}")


# ------------------------------------------------------- message building
def transform(ttype, tid, keylen=None, last=False):
    attrs = struct.pack(">HH", 0x800E, keylen) if keylen else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def proposal(num, transforms, last):
    body = b"".join(transform(t, i, k, last=(n == len(transforms) - 1)) for n, (t, i, k) in enumerate(transforms))
    return struct.pack(">BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(transforms)) + body


def build_transforms(encr, prf, integ, ke, addke1=None):
    """encr: list of (id, keylen); others: id lists. AEAD proposals get no INTEG."""
    out = [(T_ENCR, i, k) for i, k in encr]
    out += [(T_PRF, i, None) for i in prf]
    if not all(i in AEAD for i, _ in encr):
        out += [(T_INTEG, i, None) for i in integ]
    out += [(T_KE, g, None) for g in ke]
    if addke1:
        out += [(6, g, None) for g in addke1]
    return out


def payload(next_type, body):
    return struct.pack(">BBH", next_type, 0, 4 + len(body)) + body


def ike_sa_init(proposals, ke_group, cookie=None, ppk=True, spi_i=None, nonce=None):
    """Build IKE_SA_INIT. A COOKIE retry must reuse the same SPIi and nonce (the cookie covers them)."""
    spi_i = spi_i or secrets.token_bytes(8)
    nonce = nonce or secrets.token_bytes(32)
    sa_body = b"".join(proposal(n + 1, p, n == len(proposals) - 1) for n, p in enumerate(proposals))
    chain = []
    if cookie:
        chain.append((41, struct.pack(">BBH", 0, 0, 16390) + cookie))
    chain.append((33, sa_body))
    chain.append((34, struct.pack(">HH", ke_group, 0) + ke_data(ke_group)))
    chain.append((40, nonce))
    chain.append((41, struct.pack(">BBH", 0, 0, 16438)))                    # INTERMEDIATE_EXCHANGE_SUPPORTED
    chain.append((41, struct.pack(">BBH", 0, 0, 16430)))                    # IKEV2_FRAGMENTATION_SUPPORTED
    if ppk:
        chain.append((41, struct.pack(">BBH", 0, 0, 16435)))                # USE_PPK
    body = b""
    for n, (ptype, pbody) in enumerate(chain):
        nxt = chain[n + 1][0] if n + 1 < len(chain) else 0
        body += payload(nxt, pbody)
    hdr = spi_i + b"\x00" * 8 + struct.pack(">BBBBII", chain[0][0], 0x20, 34, 0x08, 0, 28 + len(body))
    return spi_i, hdr + body


def parse_ikev2(data, spi_i):
    if len(data) < 28 or data[:8] != spi_i:
        raise ValueError("not a reply to our request")
    nxt, ver, xchg, flags = data[16], data[17], data[18], data[19]
    if ver >> 4 != 2:
        raise ValueError(f"unexpected IKE version {ver >> 4}")
    out = {"notify": [], "notify_data": {}, "vendor_ids": [], "sa": None, "ke_group": None, "responder_spi":
           data[8:16].hex()}
    p = 28
    while nxt and p + 4 <= len(data):
        cur = nxt
        nxt, _crit, ln = struct.unpack(">BBH", data[p:p + 4])
        body = data[p + 4:p + ln]
        if cur == 33:
            out["sa"] = parse_sa(body)
        elif cur == 34:
            out["ke_group"] = struct.unpack(">H", body[:2])[0]
        elif cur == 41:
            spi_size = body[1]
            ntype = struct.unpack(">H", body[2:4])[0]
            out["notify"].append(ntype)
            out["notify_data"][ntype] = body[4 + spi_size:]
        elif cur == 43:
            out["vendor_ids"].append(body)
        if ln < 4:
            break
        p += ln
    return out


def parse_sa(body):
    """The responder's chosen proposal: {type: [ids...]} plus key lengths."""
    if len(body) < 8:
        return None
    plen, ntrans = struct.unpack(">H", body[2:4])[0], body[7]
    spi_size = body[6]
    p, chosen = 8 + spi_size, {"encr": None, "keylen": None, "prf": None, "integ": None, "ke": None, "addke": {}}
    for _ in range(ntrans):
        tlen, ttype, tid = struct.unpack(">H", body[p + 2:p + 4])[0], body[p + 4], struct.unpack(">H", body[p + 6:p + 8])[0]
        attrs = body[p + 8:p + tlen]
        if ttype == T_ENCR:
            chosen["encr"] = tid
            if len(attrs) >= 4 and struct.unpack(">H", attrs[:2])[0] == 0x800E:
                chosen["keylen"] = struct.unpack(">H", attrs[2:4])[0]
        elif ttype == T_PRF:
            chosen["prf"] = tid
        elif ttype == T_INTEG:
            chosen["integ"] = tid
        elif ttype == T_KE:
            chosen["ke"] = tid
        elif ttype in T_ADDKE:
            chosen["addke"][T_ADDKE[ttype]] = tid
        p += tlen
    return chosen


# ---------------------------------------------------------------- probing
class Prober:
    def __init__(self, host, port, timeout, retries, delay=0.2, backoff=35.0):
        self.host, self.port, self.timeout, self.retries = host, port, timeout, retries
        self.delay, self.backoff = delay, backoff
        self.answered, self.rate_limited, self.last = False, False, 0.0
        info = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
        self.family, self.addr = info[0], info[4]
        self.ip = self.addr[0]
        self.marker = b"\x00\x00\x00\x00" if port == 4500 else b""
        self.sent = 0

    def exchange(self, packet, match):
        """Send and wait for a matching reply. If a gateway that has been answering goes quiet, it is
        probably limiting half-open IKE SAs per peer: wait for them to expire and try once more."""
        data, err = self._exchange(packet, match)
        if data is None and self.answered and err == "no response" and self.backoff > 0:
            self.rate_limited = True
            time.sleep(self.backoff)
            data, err = self._exchange(packet, match)
        if data is not None:
            self.answered = True
        return data, err

    def _exchange(self, packet, match):
        wait = self.delay - (time.monotonic() - self.last)
        if wait > 0:
            time.sleep(wait)
        self.last = time.monotonic()
        s = socket.socket(self.family, socket.SOCK_DGRAM)
        try:
            s.settimeout(self.timeout)
            for _ in range(self.retries + 1):
                s.sendto(self.marker + packet, self.addr)
                self.sent += 1
                deadline = time.monotonic() + self.timeout
                while time.monotonic() < deadline:
                    try:
                        s.settimeout(max(0.05, deadline - time.monotonic()))
                        data, src = s.recvfrom(65535)
                    except socket.timeout:
                        break
                    except ConnectionRefusedError:
                        return None, "ICMP port unreachable (no IKE service)"
                    if self.marker and data.startswith(self.marker):
                        data = data[4:]
                    if match(data):
                        return data, None
            return None, "no response"
        finally:
            s.close()

    def init(self, proposals, ke_group, ppk=True):
        """IKE_SA_INIT with cookie and INVALID_KE handling. Returns dict(kind=..., ...)."""
        cookie, tried = None, set()
        spi, nonce = secrets.token_bytes(8), secrets.token_bytes(32)
        for _ in range(5):
            spi, pkt = ike_sa_init(proposals, ke_group, cookie, ppk, spi, nonce)
            data, err = self.exchange(pkt, lambda d: len(d) >= 28 and d[:8] == spi)
            if data is None:
                return {"kind": "none", "error": err}
            try:
                r = parse_ikev2(data, spi)
            except (ValueError, struct.error, IndexError) as e:
                return {"kind": "error", "error": str(e)}
            if 16390 in r["notify"]:                                   # COOKIE: resend with it
                cookie = r["notify_data"][16390]
                continue
            if 17 in r["notify"]:                                      # INVALID_KE_PAYLOAD: use the group asked for
                want = struct.unpack(">H", r["notify_data"][17][:2])[0]
                if want in tried or want == ke_group:
                    return {**r, "kind": "reject", "reason": "INVALID_KE_PAYLOAD"}
                tried.add(ke_group)
                ke_group, cookie = want, None
                spi, nonce = secrets.token_bytes(8), secrets.token_bytes(32)
                continue
            if r["sa"]:
                return {**r, "kind": "accept", "ke_payload_group": ke_group}
            names = [NOTIFY.get(n, str(n)) for n in r["notify"]]
            return {**r, "kind": "reject", "reason": ", ".join(names) or "no SA"}
        return {"kind": "error", "error": "too many retries (cookie/KE loop)"}


def broad_proposals(ke):
    """Every common algorithm, so that only the DH group decides whether the gateway accepts."""
    return [
        build_transforms([(20, 256), (20, 128), (28, None)], [6, 5, 7, 2, 1], [], ke),
        build_transforms([(12, 256), (12, 192), (12, 128), (3, None)], [6, 5, 7, 2, 1], [12, 13, 14, 2, 1], ke),
    ]


def modern_proposals(addke1, ke=None):
    ke = ke or CLASSICAL_GOOD
    return [
        build_transforms([(20, 256), (20, 128), (28, None)], [6, 5, 7], [], ke, addke1),
        build_transforms([(12, 256), (12, 128)], [6, 5, 7], [12, 13, 14], ke, addke1),
    ]


def ikev1_main_mode():
    """IKEv1 Main Mode request with common transforms; any IKEv1 answer means IKEv1 is enabled."""
    def tv(t, v):
        return struct.pack(">HH", 0x8000 | t, v)
    combos = [(7, 256, 4, 14), (7, 256, 2, 14), (7, 128, 2, 2), (5, None, 2, 2), (5, None, 1, 2), (7, 256, 2, 5)]
    items = []                                                         # encr, key length, hash, DH group x auth
    for enc, kl, hsh, grp in combos:
        for auth in (1, 3):
            items.append(tv(1, enc) + (tv(14, kl) if kl else b"") + tv(2, hsh) + tv(3, auth) + tv(4, grp)
                         + tv(11, 1) + tv(12, 28800))
    tpayloads = b""
    for n, attrs in enumerate(items):
        last = n == len(items) - 1
        body = struct.pack(">BBH", n + 1, 1, 0) + attrs                 # transform #, KEY_IKE, reserved
        tpayloads += struct.pack(">BBH", 0 if last else 3, 0, 4 + len(body)) + body
    prop_body = struct.pack(">BBBB", 1, 1, 0, len(items)) + tpayloads    # proposal #, PROTO_ISAKMP, SPI size, #trans
    prop = struct.pack(">BBH", 0, 0, 4 + len(prop_body)) + prop_body
    sa_body = struct.pack(">II", 1, 1) + prop                             # DOI IPsec, SIT_IDENTITY_ONLY
    vid_body = bytes.fromhex("afcad71368a1f1c96b8696fc77570100")          # DPD, invites vendor IDs back
    sa = struct.pack(">BBH", 13, 0, 4 + len(sa_body)) + sa_body
    vid = struct.pack(">BBH", 0, 0, 4 + len(vid_body)) + vid_body
    icookie = secrets.token_bytes(8)
    body = sa + vid
    hdr = icookie + b"\x00" * 8 + struct.pack(">BBBBII", 1, 0x10, 2, 0, 0, 28 + len(body))
    return icookie, hdr + body


def parse_ikev1_vids(data):
    vids, nxt, p = [], data[16], 28
    notify = None
    while nxt and p + 4 <= len(data):
        cur = nxt
        nxt, _r, ln = struct.unpack(">BBH", data[p:p + 4])
        if cur == 13:
            vids.append(data[p + 4:p + ln])
        if cur == 11 and ln >= 12:
            notify = struct.unpack(">H", data[p + 10:p + 12])[0]
        if ln < 4:
            break
        p += ln
    return vids, notify


KNOWN_VIDS = [
    ("882fe56d6fd20dbc2251613b2ebe5beb", "strongSwan"),
    ("afcad71368a1f1c96b8696fc77570100", "Dead Peer Detection (RFC 3706)"),
    ("4a131c81070358455c5728f20e95452f", "NAT-Traversal (RFC 3947)"),
    ("12f5f28c457168a9702d9fe274cc", "Cisco Unity"),
    ("1e2b516905991c7d7c96fcbfb587e461", "Microsoft Windows"),
    ("4048b7d56ebce88525e7de7f00d6c2d3", "IKE Fragmentation"),
    ("09002689dfd6b712", "XAUTH"),
    ("4f45", "Libreswan/Openswan"),
]


def describe_vid(v):
    h = v.hex()
    for prefix, name in KNOWN_VIDS:
        if h.startswith(prefix):
            return name
    if v and all(32 <= c < 127 for c in v):
        return v.decode()
    return h


# -------------------------------------------------------------------- scan
def scan(t):
    host, port, timeout, retries = t["host"], t["port"], t["timeout"], t["retries"]
    r = {"target": t["label"], "host": host, "port": port, "ip": "", "error": "", "ikev2": False,
         "modern": None, "mlkem_addke": [], "mlkem_primary": [], "ppk": False, "intermediate": False,
         "classical_groups": [], "weak_groups": [], "weak_algs": [], "ikev1": None, "vendor_ids": [],
         "probes": 0, "elapsed_ms": 0}
    start = time.monotonic()
    try:
        pr = Prober(host, port, timeout, retries, t.get("delay", 0.2), t.get("backoff", 35.0))
        r["ip"] = pr.ip
    except socket.gaierror as e:
        r["error"] = f"DNS lookup failed: {e.strerror or e}"
        return finish(r, start, None)

    # 1. Modern initiator: ML-KEM-768/1024/512 offered as optional ADDKE1
    m = pr.init(modern_proposals([36, 37, 35, 0]), 31)
    if m["kind"] in ("none", "error"):
        # plain classical offer, in case the gateway chokes on unknown transforms
        m2 = pr.init(modern_proposals(None), 31, ppk=False)
        if m2["kind"] in ("none", "error"):
            r["error"] = m.get("error") or m2.get("error")
        else:
            m = m2
            r["modern_note"] = "Gateway ignored the request carrying ML-KEM transforms, but answered a classical one."
    if m["kind"] in ("accept", "reject"):
        r["ikev2"] = True
        r["vendor_ids"] += [describe_vid(v) for v in m.get("vendor_ids", [])]
        r["intermediate"] = 16438 in m.get("notify", [])
        r["ppk"] = 16435 in m.get("notify", [])
        if m["kind"] == "accept":
            sa = m["sa"]
            r["modern"] = {"encr": ENCR.get(sa["encr"], sa["encr"]), "keylen": sa["keylen"],
                           "prf": PRF.get(sa["prf"], sa["prf"]), "integ": INTEG.get(sa["integ"], sa["integ"])
                           if sa["integ"] else None, "ke": kname(sa["ke"]),
                           "addke": {k: kname(v) for k, v in sorted(sa["addke"].items())}}
        else:
            r["modern"] = {"rejected": m.get("reason", "")}

    if r["ikev2"]:
        # 2. ML-KEM inventory: each ML-KEM as a mandatory ADDKE1, then as the primary key exchange
        for g in MLKEM:
            p = pr.init(modern_proposals([g]), 31, ppk=False)
            if p["kind"] == "accept" and p["sa"]["addke"].get(1) == g:
                r["mlkem_addke"].append(kname(g))
        for g in MLKEM:
            p = pr.init(modern_proposals(None, ke=[g]), g, ppk=False)
            if p["kind"] == "accept" and p["sa"]["ke"] == g:
                r["mlkem_primary"].append(kname(g))
        if t["weak"]:
            # 3. Weak (and with --full, all classical) DH groups: offer a set, remove the chosen one, repeat.
            #    Every accepted probe leaves a half-open SA on the gateway, so the full inventory is opt-in.
            pools = [(list(WEAK_GROUPS), "weak_groups")] + ([(list(CLASSICAL_GOOD), "classical_groups")]
                                                            if t.get("full") else [])
            for pool, key in pools:
                for _ in range(len(pool)):
                    p = pr.init(broad_proposals(pool), pool[0], ppk=False)
                    g = p["sa"]["ke"] if p["kind"] == "accept" else None
                    if g not in pool:
                        break
                    r[key].append(kname(g))
                    pool.remove(g)
                    if not pool:
                        break
            # 4. Weak ciphers / hashes
            weak_tests = [
                ("3DES encryption", "high", build_transforms([(3, None)], [6, 5, 2, 1], [12, 2, 1], ALL_GROUPS)),
                ("DES encryption", "high", build_transforms([(2, None)], [6, 5, 2, 1], [12, 2, 1], ALL_GROUPS)),
                ("MD5 PRF/integrity", "high", build_transforms([(12, 256), (12, 128), (3, None)], [1], [1], ALL_GROUPS)),
                ("SHA-1 PRF/integrity", "low", build_transforms([(12, 256), (12, 128), (3, None)], [2], [2], ALL_GROUPS)),
            ]
            for name, sev, trans in weak_tests:
                p = pr.init([trans], 31, ppk=False)
                if p["kind"] == "accept":
                    r["weak_algs"].append({"name": name, "severity": sev})

    # 5. IKEv1
    if t["ikev1"]:
        cookie, pkt = ikev1_main_mode()
        data, _ = pr.exchange(pkt, lambda d: len(d) >= 28 and d[:8] == cookie)
        if data is None:
            r["ikev1"] = False
        else:
            vids, notify = parse_ikev1_vids(data)
            r["vendor_ids"] += [describe_vid(v) for v in vids]
            if data[16] == 1 and notify is None:          # SA payload back: a proposal was accepted
                r["ikev1"] = "accepted"
                if not r["ikev2"] and r["error"]:
                    r["error"] = ""
            else:
                r["ikev1"] = False
                r["ikev1_note"] = (f"The IKE daemon answers IKEv1 but rejected every proposal "
                                   f"({ {14: 'NO-PROPOSAL-CHOSEN'}.get(notify, notify) }), so IKEv1 is probably "
                                   "disabled for unknown peers.")
    r["vendor_ids"] = list(dict.fromkeys(r["vendor_ids"]))
    r["probes"] = pr.sent
    r["rate_limited"] = pr.rate_limited
    return finish(r, start, pr)


def finish(r, start, pr):
    r["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    findings, recs, issues = [], [], []
    if r["error"] and not r["ikev2"] and not r["ikev1"]:
        r.update(status="error", findings=[f"{r['error']}. UDP gives no answer when a port is filtered, so this "
                                           "can mean a firewall, no IKE service, or a gateway that ignores unknown "
                                           "peers."],
                 recommendations=["Check the address and port (500, or 4500 for NAT traversal), and that the "
                                  "scanner's IP isn't filtered."], issues=[], issues_high=0, issues_low=0)
        return r
    m = r.get("modern") or {}
    addke = (m.get("addke") or {}) if isinstance(m, dict) else {}
    pq_now = [v for v in addke.values() if v.startswith("ML-KEM")] or \
             ([m["ke"]] if m.get("ke", "").startswith("ML-KEM") else [])
    vid = ", ".join(r["vendor_ids"]).lower()
    if not r["ikev2"]:
        r["status"] = "not_ready"
        findings.append("No IKEv2 answer. The gateway only answers IKEv1, which has no PQ key exchange.")
    elif pq_now:
        r["status"] = "ready"
        findings.append(f"A PQ-capable initiator negotiates {m['ke']} + {', '.join(pq_now)} (hybrid ML-KEM).")
    elif r["mlkem_addke"] or r["mlkem_primary"]:
        r["status"] = "partial"
        findings.append(f"Accepts {', '.join(r['mlkem_addke'] + r['mlkem_primary'])}, but when ML-KEM is optional "
                        "it chooses classical-only key exchange.")
        recs.append("Make the ML-KEM additional key exchange preferred (or mandatory) in the gateway's IKE proposals.")
    elif m.get("rejected") and not r["ikev1"]:
        r["status"] = "error"
        findings.append(f"The gateway answers IKEv2 but rejected every proposal offered ({m['rejected']}), so its "
                        "PQ support can't be assessed from here. It may only accept specific peers (by IP) or "
                        "algorithms the scanner doesn't offer.")
        recs.append("Scan from an address the gateway accepts as a peer, or check its IKE proposal configuration "
                    "directly.")
    else:
        r["status"] = "not_ready"
        what = m.get("ke") if m.get("ke") else f"nothing ({m.get('rejected', '?')})"
        findings.append(f"No post-quantum key exchange. A PQ-capable initiator gets classical {what}.")

    if r["status"] == "not_ready" or (r["status"] == "partial" and not (r["mlkem_addke"] or r["mlkem_primary"])):
        if "strongswan" in vid:
            recs.append("strongSwan: upgrade to 6.0+ and add an ML-KEM additional key exchange to the IKE proposals, "
                        "e.g. aes256gcm16-prfsha384-x25519-ke1_mlkem768.")
        elif "cisco" in vid:
            recs.append("Cisco: check the platform's release notes for IKEv2 multiple key exchanges (RFC 9370) "
                        "with ML-KEM, and use RFC 8784 PPK where available in the meantime.")
        elif "windows" in vid or "microsoft" in vid:
            recs.append("Windows RRAS/Always On VPN: check Microsoft's current guidance on PQC for IKEv2.")
        else:
            recs.append("Upgrade the VPN gateway to a version that supports IKEv2 multiple key exchanges (RFC 9370) "
                        "with ML-KEM-768 (transform 36), and add it to the IKE proposals. Where that isn't "
                        "available yet, RFC 8784 post-quantum preshared keys are an interim option.")
    if r.get("modern_note"):
        findings.append(r["modern_note"])
        recs.append("Something rejects IKE_SA_INIT messages carrying ML-KEM transforms or large KE payloads. Check "
                    "the gateway and any firewall for UDP fragment handling.")
    if r["ikev2"] and not r["intermediate"] and not (r["mlkem_addke"] or pq_now) and r["status"] != "error":
        findings.append("Doesn't advertise IKE_INTERMEDIATE (RFC 9242), which RFC 9370 additional key exchanges "
                        "need.")
    if r.get("rate_limited"):
        findings.append("The gateway started dropping probes part-way through (a per-peer limit on half-open IKE "
                        "SAs). The scanner waited and retried, but later results may be incomplete. Re-run with "
                        "--workers 1 --delay 10 for this gateway if anything looks missing.")
    if r.get("ikev1_note"):
        findings.append(r["ikev1_note"])
    if r["ppk"]:
        findings.append("The gateway software supports post-quantum preshared keys (RFC 8784 PPK). That protects "
                        "only peers with a PPK configured, which the scanner can't see, so it doesn't change the status.")
    if r["classical_groups"]:
        findings.append(f"Classical DH groups accepted: {', '.join(r['classical_groups'])}.")
    for g in r["weak_groups"]:
        gid = next(k for k, v in KE.items() if v == g)
        issues.append((WEAK_GROUPS[gid], f"DH group {g} accepted", "too small or deprecated (RFC 8247)"))
    for w in r["weak_algs"]:
        issues.append((w["severity"], f"{w['name']} accepted",
                       "broken" if w["severity"] == "high" else "deprecated, but not practically broken"))
    if r["ikev1"]:
        issues.append(("high", "IKEv1 enabled", "deprecated (RFC 9395) and has no PQ key exchange"))
        recs.append("Disable IKEv1 once no peers depend on it.")
    if any(w.endswith("accepted") for _, w, _ in issues):
        recs.append("Remove the weak DH groups and algorithms from the gateway's proposals.")
    issues.sort(key=lambda x: x[0] != "high")
    for sev, what, why in issues:
        findings.append(f"{sev.capitalize()}: {what} – {why}.")
    r.update(issues=[{"severity": s, "item": w, "reason": y} for s, w, y in issues],
             issues_high=sum(1 for i in issues if i[0] == "high"),
             issues_low=sum(1 for i in issues if i[0] == "low"),
             findings=findings, recommendations=list(dict.fromkeys(recs)))
    return r


# ----------------------------------------------------------------- targets
HOST_COLUMNS = ("host", "hostname", "ip", "address", "ip_address", "target", "fqdn", "name", "gateway")
MAX_CIDR_HOSTS = 4096


def parse_target(token, default_port, port_override=None):
    token = token.strip()
    if not token or token.startswith("#"):
        return []
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            return []
        if net.num_addresses > MAX_CIDR_HOSTS:
            raise SystemExit(f"CIDR {token} has {net.num_addresses} addresses; the limit is {MAX_CIDR_HOSTS}.")
        port = port_override or default_port
        return [(str(h), port, _label(str(h), port)) for h in (list(net.hosts()) or [net.network_address])]
    m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", token)
    if m:
        host, port = m.group(1), int(m.group(2) or 0) or None
    elif token.count(":") == 1:
        host, p = token.split(":")
        port = int(p) if p.isdigit() else None
    else:
        host, port = token, None
    port = port_override or port or default_port
    return [(host, port, _label(host, port))]


def _label(host, port):
    hp = f"[{host}]" if ":" in host else host
    return hp if port == 500 else f"{hp}:{port}"


def load_targets(items, default_port):
    out = []
    for item in items:
        if os.path.isfile(item):
            if item.lower().endswith(".csv"):
                with open(item, newline="", encoding="utf-8-sig") as fh:
                    rows = [r for r in csv.reader(fh) if any(c.strip() for c in r)]
                if not rows:
                    continue
                header = [c.strip().lower() for c in rows[0]]
                hi = next((header.index(c) for c in HOST_COLUMNS if c in header), None)
                pi = header.index("port") if "port" in header else None
                body = rows[1:] if hi is not None else rows
                for r in body:
                    h = r[hi or 0].strip() if (hi or 0) < len(r) else ""
                    port = int(r[pi]) if pi is not None and pi < len(r) and r[pi].strip().isdigit() else None
                    out += parse_target(h, default_port, port)
            else:
                with open(item, encoding="utf-8-sig") as fh:
                    for line in fh:
                        for tok in line.split("#", 1)[0].split():
                            out += parse_target(tok, default_port)
        else:
            out += parse_target(item, default_port)
    seen, uniq = set(), []
    for t in out:
        if (t[0].lower(), t[1]) not in seen:
            seen.add((t[0].lower(), t[1]))
            uniq.append(t)
    return uniq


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
  dl { margin:0; display:grid; grid-template-columns:150px 1fr; gap:6px 12px; }
  dt { color:var(--muted); font-size:12px; } dd { margin:0; overflow-wrap:anywhere; }
  .chip { display:inline-block; font:11px ui-monospace,Menlo,Consolas,monospace; padding:1px 6px; margin:1px 0;
          border:1px solid var(--line); border-radius:4px; background:#fff; }
  .chip.pq { border-color:var(--ready); color:var(--ready); font-weight:600; }
  .chip.high { border-color:var(--notready); color:var(--notready); }
  .chip.low { border-color:var(--partial); color:var(--partial); border-style:dashed; }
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


def chip(s, cls=""):
    return f'<span class="chip {cls}">{esc(s)}</span>'


def render_html(results, meta):
    counts = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    rated = len(results) - counts["error"]
    pct = round(100 * counts["ready"] / rated) if rated else 0
    results = sorted(results, key=lambda r: (STATUS_ORDER[r["status"]], r["target"].lower()))
    rows = []
    for i, r in enumerate(results):
        hi, lo = r.get("issues_high", 0), r.get("issues_low", 0)
        hyg = "—" if r["status"] == "error" else (" ".join(
            ([f'<span class="sev high">{hi} high</span>'] if hi else []) +
            ([f'<span class="sev low">{lo} low</span>'] if lo else [])) or '<span class="muted">clean</span>')
        m = r.get("modern") or {}
        if m.get("ke"):
            neg = chip(m["ke"]) + "".join(" + " + chip(v, "pq" if v.startswith("ML-KEM") else "")
                                          for v in (m.get("addke") or {}).values() if v != "NONE")
        else:
            neg = esc(m.get("rejected", "—")) if r["status"] != "error" else "—"
        pq = " ".join(chip(g, "pq") for g in r.get("mlkem_addke", [])) + \
            " ".join(chip(g + " (main KE)", "pq") for g in r.get("mlkem_primary", []))
        pq = pq or "—"
        detail = ""
        if r["status"] != "error":
            suite = "—"
            if m.get("encr"):
                suite = (f"{m['encr']}{'-' + str(m['keylen']) if m.get('keylen') else ''} · PRF {m.get('prf')}"
                         + (f" · {m['integ']}" if m.get("integ") else ""))
            weak = " ".join(chip(g, WEAK_GROUPS[next(k for k, v in KE.items() if v == g)]) for g in r["weak_groups"])
            weak += " ".join(chip(w["name"], w["severity"]) for w in r["weak_algs"])
            detail = f"""<dl>
              <dt>Address</dt><dd>{esc(r['ip'])} UDP {r['port']}</dd>
              <dt>IKEv2</dt><dd>{'yes' if r['ikev2'] else 'no'}{' · IKE_INTERMEDIATE' if r.get('intermediate') else ''}{' · PPK (RFC 8784)' if r.get('ppk') else ''}</dd>
              <dt>Modern initiator gets</dt><dd>{neg}</dd>
              <dt>Cipher suite chosen</dt><dd>{esc(suite)}</dd>
              <dt>ML-KEM accepted</dt><dd>{pq}</dd>
              <dt>Classical groups</dt><dd>{' '.join(chip(g) for g in r['classical_groups']) or '—'}</dd>
              <dt>Weak options accepted</dt><dd>{weak or '—'}</dd>
              <dt>IKEv1</dt><dd>{esc(r['ikev1']) if r['ikev1'] else ('no answer' if r['ikev1'] is False else 'not tested')}</dd>
              <dt>Vendor IDs</dt><dd>{'<br>'.join(esc(v) for v in r['vendor_ids']) or '—'}</dd>
              <dt>Probes sent</dt><dd>{r.get('probes', 0)}</dd>
            </dl>"""
        findings = "".join(f"<li>{esc(f)}</li>" for f in r["findings"])
        recs = "".join(f"<li>{esc(x)}</li>" for x in r["recommendations"])
        search = esc(f"{r['target']} {r['ip']} {' '.join(r['vendor_ids'])} {STATUS_LABEL[r['status']]}".lower())
        rows.append(f"""
        <tr class="row" data-status="{r['status']}" data-search="{search}" onclick="toggle({i})">
          <td><span class="badge {r['status']}">{STATUS_LABEL[r['status']]}</span></td>
          <td class="strong">{esc(r['target'])}<div class="muted mono">{esc(r['ip'])}</div></td>
          <td>{esc(', '.join(v for v in r['vendor_ids'] if not v.startswith(('Dead Peer', 'NAT-T', 'IKE Frag')))[:80] or r['error'] or '')}</td>
          <td>{neg}</td>
          <td>{pq}</td>
          <td>{'<span class="sev high">yes</span>' if r.get('ikev1') else ('no' if r.get('ikev1') is False else '—')}</td>
          <td data-sort="{hi * 1000 + lo}">{hyg}</td>
        </tr>
        <tr class="detail" id="d{i}"><td colspan="7"><div class="cols">
          <div><h4>Findings</h4><ul>{findings}</ul>
            {'<h4>Recommended actions</h4><ul>' + recs + '</ul>' if recs else ''}</div>
          <div>{detail}</div></div></td></tr>""")
    bar = "".join(f'<span style="width:{100 * counts[k] / max(len(results), 1):.2f}%;background:var(--{c})"></span>'
                  for k, c in (("ready", "ready"), ("partial", "partial"), ("not_ready", "notready"), ("error", "error")))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>IPsec/IKEv2 Post-Quantum Readiness Report</title><style>{CSS}</style></head>
<body><div class="wrap">
  <h1>IPsec/IKEv2 Post-Quantum Readiness Report</h1>
  <div class="sub">Generated {esc(meta['generated'])} · {len(results)} gateway(s) · scan took {meta['duration']:.1f}s ·
    ikev2_pqc_scan {VERSION}</div>
  <div class="tiles">
    <div class="tile" data-f="all"><div class="n">{pct}%</div><div class="l">of responding gateways PQ ready</div></div>
    <div class="tile ready" data-f="ready"><div class="n">{counts['ready']}</div><div class="l">PQ ready (ML-KEM negotiated)</div></div>
    <div class="tile partial" data-f="partial"><div class="n">{counts['partial']}</div><div class="l">Partial</div></div>
    <div class="tile not_ready" data-f="not_ready"><div class="n">{counts['not_ready']}</div><div class="l">Not ready</div></div>
    <div class="tile error" data-f="error"><div class="n">{counts['error']}</div><div class="l">Unassessed (no answer / all rejected)</div></div>
  </div>
  <div class="bar">{bar}</div>
  <div class="tools">
    <input id="q" placeholder="Filter by gateway, IP, vendor or status…" oninput="apply()">
    <button onclick="expandAll(true)">Expand all</button><button onclick="expandAll(false)">Collapse all</button>
  </div>
  <table><thead><tr><th data-k="0">Status</th><th data-k="1">Gateway</th><th data-k="2">Vendor IDs</th>
    <th data-k="3">Modern initiator gets</th><th data-k="4">ML-KEM accepted</th><th data-k="5">IKEv1</th>
    <th data-k="6">Other issues</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
  <p class="legend">
    <b>Modern initiator gets</b> is the key exchange the gateway picks when offered Curve25519/ECP/MODP plus an optional
    ML-KEM additional key exchange (RFC 9370), as a PQ-capable client such as strongSwan 6 would.
    <b>PQ ready</b>: hybrid ML-KEM is negotiated. <b>Partial</b>: ML-KEM is accepted, but only when the initiator insists on it. <b>Not ready</b>: classical key exchange only, or IKEv1 only.
    <b>Unassessed</b>: no answer, which over UDP can mean a firewall, no IKE service, or a gateway that ignores unknown peers.
    It also covers a gateway that rejected every proposal, typically one that only talks to known peer addresses.
    Support for RFC 8784 post-quantum preshared keys (PPK) is shown but doesn't change the status, because whether a
    PPK is configured for a given peer isn't visible from outside. IKE authentication (certificates, PSKs) isn't covered: post-quantum signatures for IKEv2
    are still being standardised. Click a row for details.
  </p>
</div><script>{JS}</script></body></html>"""


def write_csv(results, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["target", "ip", "port", "status", "vendor_ids", "negotiated_ke", "negotiated_addke",
                    "mlkem_addke", "mlkem_primary", "ppk", "ikev1", "weak_groups", "weak_algorithms",
                    "issues_high", "issues_low", "error", "recommendations"])
        for r in results:
            m = r.get("modern") or {}
            w.writerow([r["target"], r["ip"], r["port"], STATUS_LABEL[r["status"]], " | ".join(r["vendor_ids"]),
                        m.get("ke", ""), " ".join((m.get("addke") or {}).values()), " ".join(r["mlkem_addke"]),
                        " ".join(r["mlkem_primary"]), r["ppk"], r["ikev1"], " ".join(r["weak_groups"]),
                        " ".join(w_["name"] for w_ in r["weak_algs"]), r.get("issues_high", ""),
                        r.get("issues_low", ""), r["error"], " | ".join(r["recommendations"])])


def main():
    ap = argparse.ArgumentParser(description="Scan IPsec/IKEv2 VPN gateways for post-quantum key exchange.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("Examples:")[1])
    ap.add_argument("targets", nargs="+", help="hostnames, IPs, host:port, CIDR ranges, or .txt/.csv files")
    ap.add_argument("-p", "--port", type=int, default=500, help="UDP port (default 500; 4500 = NAT-T)")
    ap.add_argument("-o", "--output", default="ike_pqc_report.html", help="HTML report path")
    ap.add_argument("-w", "--workers", type=int, default=8, help="parallel gateways (default 8)")
    ap.add_argument("-t", "--timeout", type=float, default=3.0, help="seconds to wait for each reply (default 3)")
    ap.add_argument("-r", "--retries", type=int, default=1, help="resends per request (default 1)")
    ap.add_argument("--no-weak", action="store_true", help="skip the weak DH group / algorithm probes")
    ap.add_argument("--full", action="store_true", help="also list every classical DH group (more probes)")
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between probes to one gateway (default 0.2)")
    ap.add_argument("--backoff", type=float, default=35.0,
                    help="seconds to wait when a gateway starts dropping probes (default 35; 0 = don't)")
    ap.add_argument("--no-ikev1", action="store_true", help="skip the IKEv1 probe")
    ap.add_argument("--csv", help="also write results to this CSV file")
    ap.add_argument("--json", help="also write full results to this JSON file")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    targets = load_targets(args.targets, args.port)
    if not targets:
        sys.exit("No targets found.")
    print(f"Scanning {len(targets)} gateway(s) with {min(args.workers, len(targets))} workers…", file=sys.stderr)
    jobs = [{"host": h, "port": p, "label": l, "timeout": args.timeout, "retries": args.retries,
             "weak": not args.no_weak, "ikev1": not args.no_ikev1, "full": args.full, "delay": args.delay,
             "backoff": args.backoff} for h, p, l in targets]
    start, results = time.monotonic(), []
    with cf.ThreadPoolExecutor(max_workers=max(1, min(args.workers, len(jobs)))) as pool:
        for n, f in enumerate(cf.as_completed([pool.submit(scan, j) for j in jobs]), 1):
            r = f.result()
            results.append(r)
            if not args.quiet:
                m = r.get("modern") or {}
                detail = r["error"] if r["status"] == "error" else \
                    f"{m.get('ke', m.get('rejected', ''))} {' '.join((m.get('addke') or {}).values())}"
                print(f"[{n}/{len(jobs)}] {r['target']:<32} {STATUS_LABEL[r['status']]:<12} {detail}", file=sys.stderr)
    meta = {"generated": dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
            "duration": time.monotonic() - start}
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render_html(results, meta))
    if args.csv:
        write_csv(results, args.csv)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"meta": meta, "tool": "ikev2_pqc_scan", "results": results}, fh, indent=2, default=str)
    c = {k: sum(1 for r in results if r["status"] == k) for k in STATUS_LABEL}
    print(f"\nDone in {meta['duration']:.1f}s - ready {c['ready']}, partial {c['partial']}, "
          f"not ready {c['not_ready']}, unassessed {c['error']}", file=sys.stderr)
    print(f"Report: {os.path.abspath(args.output)}", file=sys.stderr)
    sys.exit(2 if c["not_ready"] or c["partial"] else 0)


if __name__ == "__main__":
    main()
