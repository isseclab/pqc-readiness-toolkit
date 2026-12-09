#!/usr/bin/env python3
"""
pqc_report.py - Combine the results of every tool in this toolkit into one
executive report, and export a CycloneDX 1.6 cryptographic bill of materials (CBOM).

Feed it any mix of result files or folders. Each file is recognised automatically:

  ssh/ssh_pqc_scan.py --json            SSH servers
  ssh/ssh_client_check.py               SSH clients (*_ssh_clients.json)
  ssh/ssh_pqc_collector.py              SSH clients observed (*.jsonl)
  tls/tls_pqc_scan.py --json            TLS services (HTTPS, mail, LDAP, databases, RDP...)
  tls/tls_client_check.py               TLS clients (*_tls_clients.json)
  tls/tls_pqc_collector.py              TLS clients observed (*.jsonl)
  ipsec/ikev2_pqc_scan.py --json        IPsec/IKEv2 VPN gateways

Examples:
  python3 pqc_report.py results/ -o pqc_summary.html --cbom pqc_cbom.json
  python3 pqc_report.py ssh.json tls.json ike.json clients/ --org "Example Corp" --csv all_assets.csv

The HTML report is self-contained. The CBOM lists every algorithm, certificate
and protocol endpoint observed, with NIST quantum security levels, in the
CycloneDX 1.6 format that CBOM tooling understands.
"""

import argparse
import collections
import csv
import datetime as dt
import glob
import html
import json
import os
import re
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("ssh", "tls"):
    sys.path.insert(0, os.path.join(HERE, sub))

VERSION = "1.0"
STATUS_LABEL = {"ready": "PQ ready", "partial": "Partial", "not_ready": "Not ready", "error": "Unassessed"}
STATUS_ORDER = {"not_ready": 0, "partial": 1, "error": 2, "ready": 3}
CATEGORIES = [
    ("ssh_server", "SSH servers"), ("ssh_client", "SSH clients"),
    ("tls_server", "TLS services"), ("tls_client", "TLS clients"),
    ("ike_gateway", "IPsec/IKEv2 VPN gateways"),
]
CAT_LABEL = dict(CATEGORIES)


# ----------------------------------------------------------------- loading
def find_files(items):
    out = []
    for it in items:
        if os.path.isdir(it):
            for ext in ("*.json", "*.jsonl"):
                out += sorted(glob.glob(os.path.join(it, "**", ext), recursive=True))
        else:
            out += sorted(glob.glob(it)) or [it]
    return list(dict.fromkeys(out))


def load(path):
    """Return (kind, payload) or (None, reason)."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as e:
        return None, str(e)
    if path.endswith(".jsonl"):
        recs = []
        for line in text.splitlines():
            try:
                recs.append(json.loads(line))
            except ValueError:
                continue
        if any("key_shares" in r or "groups" in r for r in recs):
            return "tls_collector", recs
        if any("banner" in r and "kex" in r for r in recs):
            return "ssh_collector", recs
        return None, "unrecognised JSON-lines file"
    try:
        d = json.loads(text)
    except ValueError as e:
        return None, f"not JSON ({e})"
    tool = d.get("tool") if isinstance(d, dict) else None
    if tool in ("ssh_pqc_scan", "tls_pqc_scan", "ikev2_pqc_scan", "ssh_client_check", "tls_client_check"):
        return tool, d
    res = d.get("results") if isinstance(d, dict) else None
    if isinstance(res, list) and res:      # older files without a "tool" key
        r0 = res[0]
        if "browser_group" in r0:
            return "tls_pqc_scan", d
        if "kex" in r0 and "banner" in r0:
            return "ssh_pqc_scan", d
        if "mlkem_addke" in r0:
            return "ikev2_pqc_scan", d
    return None, "unrecognised JSON file"


# --------------------------------------------------------------- normalise
def asset(category, name, r, summary, algorithms, source, extra=None):
    a = {"category": category, "name": name, "status": r.get("status", "error"), "summary": summary,
         "findings": r.get("findings", []), "recommendations": r.get("recommendations", []),
         "issues_high": r.get("issues_high", r.get("legacy_high", 0)) or 0,
         "issues_low": r.get("issues_low", r.get("legacy_low", 0)) or 0,
         "algorithms": algorithms, "source": source}
    a.update(extra or {})
    return a


def from_ssh_server(d, src):
    out = []
    for r in d["results"]:
        name = f"{r['host']}:{r['port']}"
        pq = r.get("pq_kex") or []
        summary = r["error"] if r.get("error") else (f"offers {', '.join(pq)}" if pq else
                                                       f"classical only ({(r.get('kex') or ['?'])[0]})")
        out.append(asset("ssh_server", name, r, summary,
                         {"kex": [k for k in r.get("kex", []) if not k.startswith(("ext-info", "kex-strict"))],
                          "hostkey": r.get("hostkey", []), "cipher": r.get("ciphers", []), "mac": r.get("macs", [])}, src,
                         {"protocol": "ssh", "endpoint": name,
                          "software": (r.get("identified") or {}).get("label") or r.get("software", ""),
                          "negotiated": pq[0] if pq else "",
                          "identified": {k: v for k, v in (r.get("identified") or {}).items()
                                         if k in ("id", "name", "version", "os", "os_release", "evidence", "confidence")
                                         and v} or None,
                          "fix": r.get("fix")}))
    return out


def ssh_client_assets(records, src):
    out = []
    for r in records:
        name = f"{r.get('machine', '')} · {r.get('client', '')} · {r.get('applies_to', '')}".strip(" ·")
        summary = r.get("error") or f"prefers {r.get('preferred') or '?'}"
        out.append(asset("ssh_client", name, r, summary,
                         {"kex": [a for a in r.get("kex", []) if not a.startswith(("ext-info", "kex-strict"))],
                          "hostkey": r.get("hostkey", []), "cipher": r.get("ciphers", []), "mac": r.get("macs", [])},
                         src, {"protocol": "ssh", "role": "client", "software": r.get("software", ""),
                               "negotiated": r.get("preferred", "")}))
    return out


def from_tls_server(d, src):
    out = []
    for r in d["results"]:
        name = r["target"]
        if r.get("error"):
            summary = r["error"]
        elif r.get("no_tls"):
            summary = f"no TLS: {r['no_tls']}"
        else:
            summary = f"{r.get('browser_version', '')} {r.get('browser_group', '')}".strip()
        groups = list(dict.fromkeys(([r["browser_group"]] if r.get("browser_group") else []) + r.get("pq_groups", [])))
        sw = r.get("software") if isinstance(r.get("software"), dict) else {}
        out.append(asset("tls_server", name, r, summary, {"kex": groups}, src,
                         {"protocol": "tls", "endpoint": f"{r.get('host')}:{r.get('port')}",
                          "service": r.get("protocol", "https"),
                          "software": sw.get("label") or r.get("server_header", ""),
                          "negotiated": r.get("browser_group", ""), "cert": r.get("cert"),
                          "tls_versions": [v for v, on in (r.get("versions") or {}).items() if on],
                          "identified": {k: sw[k] for k in ("id", "name", "kind", "version", "tls_library",
                                                            "tls_library_version", "os", "os_release", "origin",
                                                            "evidence", "confidence") if sw.get(k)} or None,
                          "fix": r.get("fix")}))
    return out


def tls_client_assets(records, src):
    out = []
    for r in records:
        name = f"{r.get('machine', '')} · {r.get('client', '')} · {r.get('applies_to', '')}".strip(" ·")
        shares = r.get("key_shares", [])
        summary = r.get("error") or f"key shares: {', '.join(shares) or 'none'}"
        out.append(asset("tls_client", name, r, summary, {"kex": r.get("groups", [])}, src,
                         {"protocol": "tls", "role": "client", "software": r.get("software", ""),
                          "negotiated": shares[0] if shares else "",
                          "tls_versions": r.get("versions", [])}))
    return out


def from_ike(d, src):
    out = []
    for r in d["results"]:
        m = r.get("modern") or {}
        addke = [v for v in (m.get("addke") or {}).values() if v != "NONE"]
        if r.get("status") == "error":
            summary = r.get("error") or m.get("rejected") or "unassessed"
        elif m.get("ke"):
            summary = " + ".join([m["ke"]] + addke)
        else:
            summary = "IKEv1 only" if r.get("ikev1") else (m.get("rejected") or "")
        kex = list(dict.fromkeys(([m["ke"]] if m.get("ke") else []) + addke + r.get("mlkem_addke", [])
                                 + r.get("mlkem_primary", []) + r.get("classical_groups", []) + r.get("weak_groups", [])))
        algs = {"kex": kex}
        if m.get("encr"):
            algs["cipher"] = [f"{m['encr']}-{m['keylen']}" if m.get("keylen") else m["encr"]]
            algs["prf"] = [m["prf"]] if m.get("prf") else []
            algs["mac"] = [m["integ"]] if m.get("integ") else []
        out.append(asset("ike_gateway", r["target"], r, summary, algs, src,
                         {"protocol": "ike", "endpoint": f"{r.get('ip') or r.get('host')}:{r.get('port')}",
                          "software": ", ".join(r.get("vendor_ids", [])), "negotiated": " + ".join(addke) or m.get("ke", ""),
                          "ikev1": bool(r.get("ikev1"))}))
    return out


def normalise(kind, payload, src):
    if kind == "ssh_pqc_scan":
        return from_ssh_server(payload, src)
    if kind == "ssh_client_check":
        return ssh_client_assets(payload["results"], src)
    if kind == "ssh_collector":
        import ssh_pqc_collector
        return ssh_client_assets(ssh_pqc_collector.aggregate(payload), src)
    if kind == "tls_pqc_scan":
        return from_tls_server(payload, src)
    if kind == "tls_client_check":
        return tls_client_assets(payload["results"], src)
    if kind == "tls_collector":
        import tls_pqc_collector
        return tls_client_assets(tls_pqc_collector.aggregate(payload), src)
    if kind == "ikev2_pqc_scan":
        return from_ike(payload, src)
    return []


# --------------------------------------------------------- algorithm catalog
# name pattern -> (display name, primitive, parameter set, classical bits, NIST quantum category, family)
#   NIST category: 0 = broken by a quantum computer; 1/3/5 = ML-KEM-512/768/1024 equivalents; None = not assessed
CATALOG = [
    (r"^(mlkem768x25519-sha256|X25519MLKEM768)$", "X25519MLKEM768", "kem", "768", 128, 3, "hybrid ML-KEM"),
    (r"^(mlkem768nistp256-sha256|SecP256r1MLKEM768)$", "SecP256r1MLKEM768", "kem", "768", 128, 3, "hybrid ML-KEM"),
    (r"^(mlkem1024nistp384-sha384|SecP384r1MLKEM1024)$", "SecP384r1MLKEM1024", "kem", "1024", 192, 5, "hybrid ML-KEM"),
    (r"^(ML-KEM-512|MLKEM512)$", "ML-KEM-512", "kem", "512", 128, 1, "ML-KEM"),
    (r"^(ML-KEM-768|MLKEM768)$", "ML-KEM-768", "kem", "768", 192, 3, "ML-KEM"),
    (r"^(ML-KEM-1024|MLKEM1024)$", "ML-KEM-1024", "kem", "1024", 256, 5, "ML-KEM"),
    (r"^sntrup761x25519-sha512(@openssh\.com)?$", "sntrup761x25519-sha512", "kem", "761", 128, None, "hybrid NTRU Prime"),
    (r"^(X25519Kyber768Draft00|SecP256r1Kyber768Draft00)$", None, "kem", "768", 128, None, "pre-standard Kyber draft"),
    (r"^(curve25519-sha256(@libssh\.org)?|x25519|Curve25519)$", "X25519", "key-agree", None, 128, 0, "ECDH"),
    (r"^(curve448-sha512|x448|Curve448)$", "X448", "key-agree", None, 224, 0, "ECDH"),
    (r"^(ecdh-sha2-nistp256|secp256r1|ECP-256)$", "ECDH-P256", "key-agree", None, 128, 0, "ECDH"),
    (r"^(ecdh-sha2-nistp384|secp384r1|ECP-384)$", "ECDH-P384", "key-agree", None, 192, 0, "ECDH"),
    (r"^(ecdh-sha2-nistp521|secp521r1|ECP-521)$", "ECDH-P521", "key-agree", None, 256, 0, "ECDH"),
    (r"^(diffie-hellman-group1-sha1|MODP-1024|MODP-768)$", "FFDH-1024", "key-agree", "1024", 80, 0, "finite-field DH"),
    (r"^(MODP-1536)$", "FFDH-1536", "key-agree", "1536", 96, 0, "finite-field DH"),
    (r"^(diffie-hellman-group14-sha(1|256)|MODP-2048|ffdhe2048|MODP-2048-2\d\d)$", "FFDH-2048", "key-agree", "2048",
     112, 0, "finite-field DH"),
    (r"^(diffie-hellman-group15-sha512|MODP-3072|ffdhe3072)$", "FFDH-3072", "key-agree", "3072", 128, 0, "finite-field DH"),
    (r"^(diffie-hellman-group16-sha512|MODP-4096|ffdhe4096)$", "FFDH-4096", "key-agree", "4096", 152, 0, "finite-field DH"),
    (r"^(diffie-hellman-group18-sha512|MODP-8192)$", "FFDH-8192", "key-agree", "8192", 200, 0, "finite-field DH"),
    (r"^diffie-hellman-group-exchange-sha(1|256)$", "FFDH-GEX", "key-agree", None, None, 0, "finite-field DH"),
    (r"^(ssh-ed25519(-cert-v01@openssh\.com)?|Ed25519)$", "Ed25519", "signature", None, 128, 0, "EdDSA"),
    (r"^(ssh-ed448|Ed448)$", "Ed448", "signature", None, 224, 0, "EdDSA"),
    (r"^ecdsa-sha2-nistp256", "ECDSA-P256", "signature", None, 128, 0, "ECDSA"),
    (r"^ecdsa-sha2-nistp384", "ECDSA-P384", "signature", None, 192, 0, "ECDSA"),
    (r"^ecdsa-sha2-nistp521", "ECDSA-P521", "signature", None, 256, 0, "ECDSA"),
    (r"^rsa-sha2-(256|512)", "RSA-SHA2", "signature", None, 112, 0, "RSA"),
    (r"^ssh-rsa", "RSA-SHA1", "signature", None, 80, 0, "RSA"),
    (r"^ssh-dss", "DSA", "signature", "1024", 80, 0, "DSA"),
    (r"^(sk-|webauthn-)", None, "signature", None, 128, 0, "FIDO"),
    (r"^(chacha20-poly1305@openssh\.com|ChaCha20-Poly1305)$", "ChaCha20-Poly1305", "ae", "256", 256, 5, "symmetric"),
    (r"^(aes256-gcm@openssh\.com|AES-GCM-16-256)$", "AES-256-GCM", "ae", "256", 256, 5, "symmetric"),
    (r"^(aes128-gcm@openssh\.com|AES-GCM-16-128)$", "AES-128-GCM", "ae", "128", 128, 1, "symmetric"),
    (r"^(aes256-ctr|aes256-cbc|AES-CBC-256)$", None, "block-cipher", "256", 256, 5, "symmetric"),
    (r"^(aes192-ctr|aes192-cbc|AES-CBC-192)$", None, "block-cipher", "192", 192, 3, "symmetric"),
    (r"^(aes128-ctr|aes128-cbc|AES-CBC-128)$", None, "block-cipher", "128", 128, 1, "symmetric"),
    (r"^(3des-cbc|3DES)$", "3DES", "block-cipher", "168", 112, 0, "symmetric"),
    (r"^(hmac-sha2-256|HMAC-SHA2-256)", None, "mac", "256", 256, None, "HMAC"),
    (r"^(hmac-sha2-512|HMAC-SHA2-512|HMAC-SHA2-384)", None, "mac", None, 256, None, "HMAC"),
    (r"^(hmac-sha1|HMAC-SHA1)", None, "mac", "160", 128, None, "HMAC"),
    (r"^(hmac-md5|HMAC-MD5)", None, "mac", "128", 0, None, "HMAC"),
    (r"^umac-", None, "mac", None, 128, None, "UMAC"),
]
PQ_FAMILIES = {"hybrid ML-KEM", "ML-KEM", "hybrid NTRU Prime", "pre-standard Kyber draft"}


def classify(name):
    for pat, disp, prim, pset, cls, nist, fam in CATALOG:
        if re.search(pat, name or ""):
            return {"name": disp or name, "primitive": prim, "parameterSet": pset, "classical": cls, "nist": nist,
                    "family": fam}
    return {"name": name, "primitive": "unknown", "parameterSet": None, "classical": None, "nist": None,
            "family": "other"}


def cert_algs(c):
    key = c.get("key", "")
    m = re.match(r"RSA (\d+)", key)
    if m:
        pk = {"name": f"RSA-{m.group(1)}", "primitive": "signature", "parameterSet": m.group(1),
              "classical": 112 if int(m.group(1)) >= 2048 else 80, "nist": 0, "family": "RSA"}
    elif key.startswith("ECDSA"):
        curve = key.split()[-1]
        pk = {"name": f"ECDSA-{curve}", "primitive": "signature", "parameterSet": None,
              "classical": {"P-256": 128, "P-384": 192, "P-521": 256}.get(curve), "nist": 0, "family": "ECDSA",
              "curve": curve}
    elif key.startswith("ML-DSA"):
        lvl = {"44": 2, "65": 3, "87": 5}.get(key.split("-")[-1])
        pk = {"name": key, "primitive": "signature", "parameterSet": key.split("-")[-1], "classical": None,
              "nist": lvl, "family": "ML-DSA"}
    else:
        pk = {"name": key or "unknown", "primitive": "signature", "parameterSet": None, "classical": None,
              "nist": 0 if key in ("Ed25519", "Ed448") else None, "family": key or "other"}
    sig = c.get("signature", "")
    sg = {"name": sig, "primitive": "signature", "parameterSet": None, "classical": None,
          "nist": 0 if re.search(r"RSA|ecdsa|Ed", sig, re.I) else None, "family": "signature"}
    return pk, sg


# ------------------------------------------------------------------- CBOM
def bref(prefix, name):
    return f"{prefix}:{re.sub(r'[^A-Za-z0-9._:@/-]+', '-', name)}"


def build_cbom(assets, org, generated):
    comps, deps, alg_refs = [], {}, {}

    def alg_component(info):
        ref = bref("crypto/algorithm", info["name"])
        if ref in alg_refs:
            return ref
        props = {"primitive": info["primitive"]}
        if info.get("parameterSet"):
            props["parameterSetIdentifier"] = str(info["parameterSet"])
        if info.get("curve"):
            props["curve"] = info["curve"]
        if info["classical"] is not None:
            props["classicalSecurityLevel"] = int(info["classical"])
        if info["nist"] is not None:
            props["nistQuantumSecurityLevel"] = int(info["nist"])
        props["cryptoFunctions"] = {"kem": ["keygen", "encapsulate", "decapsulate"], "key-agree": ["keygen"],
                                    "signature": ["sign", "verify"], "ae": ["encrypt", "decrypt"],
                                    "block-cipher": ["encrypt", "decrypt"], "mac": ["tag"]}.get(info["primitive"],
                                                                                                 ["other"])
        comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": info["name"],
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "properties": [{"name": "pqc:family", "value": info["family"]},
                               {"name": "pqc:quantumVulnerable",
                                "value": "false" if info["family"] in PQ_FAMILIES or info["primitive"] in
                                ("ae", "block-cipher", "mac") and info["nist"] != 0 else "true"}]}
        comps.append(comp)
        alg_refs[ref] = comp
        return ref

    proto_type = {"ssh": "ssh", "tls": "tls", "ike": "ike"}
    for n, a in enumerate(assets):
        refs = []
        for cat, names in a["algorithms"].items():
            for nm in names:
                if nm:
                    refs.append(alg_component(classify(nm)))
        refs = list(dict.fromkeys(refs))
        pref = bref(f"crypto/protocol/{a['category']}", f"{a['name']}#{n}")
        props = [{"name": "pqc:category", "value": CAT_LABEL[a["category"]]},
                 {"name": "pqc:status", "value": STATUS_LABEL[a["status"]]},
                 {"name": "pqc:summary", "value": a["summary"] or ""}]
        for k in ("endpoint", "software", "service", "negotiated", "role"):
            if a.get(k):
                props.append({"name": f"pqc:{k}", "value": str(a[k])})
        pp = {"type": proto_type.get(a.get("protocol"), "other")}
        vers = a.get("tls_versions")
        if a.get("protocol") == "tls" and vers:
            pp["version"] = vers[0].replace("TLS ", "")
        if a.get("protocol") == "ssh":
            pp["version"] = "2.0"
        if a.get("protocol") == "ike":
            pp["version"] = "2"
            ike = {}
            for key, src in (("encr", "cipher"), ("prf", "prf"), ("integ", "mac"), ("ke", "kex")):
                vals = [bref("crypto/algorithm", classify(x)["name"]) for x in a["algorithms"].get(src, []) if x]
                if vals:
                    ike[key] = list(dict.fromkeys(vals))
            if ike:
                pp["ikev2TransformTypes"] = ike
        if refs:
            pp["cryptoRefArray"] = refs
        comps.append({"type": "cryptographic-asset", "bom-ref": pref, "name": f"{a['protocol'].upper()} · {a['name']}"
                      if a.get("protocol") else a["name"],
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
                      "properties": props})
        deps.setdefault(pref, []).extend(refs)
        c = a.get("cert")
        if c and not c.get("error"):
            pk, sg = cert_algs(c)
            pk_ref, sg_ref = alg_component(pk), alg_component(sg)
            cref = bref("crypto/certificate", f"{a['name']}#{n}")
            cp = {"subjectName": c.get("subject", ""), "issuerName": c.get("issuer", ""),
                  "notValidBefore": c.get("not_before"), "notValidAfter": c.get("not_after"),
                  "signatureAlgorithmRef": sg_ref, "subjectPublicKeyRef": pk_ref, "certificateFormat": "X.509"}
            comps.append({"type": "cryptographic-asset", "bom-ref": cref,
                          "name": f"Certificate {c.get('subject') or '?'} ({a['name']})",
                          "cryptoProperties": {"assetType": "certificate",
                                               "certificateProperties": {k: v for k, v in cp.items() if v}}})
            deps.setdefault(cref, []).extend([pk_ref, sg_ref])
            deps[pref].append(cref)
    for ref in alg_refs:
        deps.setdefault(ref, [])
    uniq_deps = [{"ref": r, "dependsOn": list(dict.fromkeys(d))} for r, d in deps.items()]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": generated,
                     "tools": {"components": [{"type": "application", "name": "pqc-readiness-toolkit",
                                               "version": VERSION}]},
                     "component": {"type": "application", "bom-ref": "assessment",
                                   "name": f"PQC readiness assessment{(' - ' + org) if org else ''}"}},
        "components": comps, "dependencies": uniq_deps}


# ------------------------------------------------------------------ report
def esc(s):
    return html.escape(str(s), quote=True)


def normalise_rec(rec):
    """Group near-identical recommendations: strip software/version specifics and the example config line."""
    r = re.sub(r"\s+", " ", rec).strip()
    r = re.sub(r":\s+KexAlgorithms .*$", ".", r)
    r = re.sub(r"^\S*(OpenSSH|paramiko|AsyncSSH|PuTTY)[^\s:]*[: ]+", "", r, flags=re.I)
    r = re.sub(r"^[A-Za-z][\w ./()-]{0,40}: (?=It uses the system TLS library)", "", r)
    r = re.sub(r"(or is left at the library default\.).*$", r"\1", r)
    r = r.replace("It uses the system TLS library", "These services use the system TLS library")
    r = re.sub(r"\b(OpenSSH_|OpenSSH )[\d.p]+\S*", "OpenSSH", r)
    return r


REC_TYPES = [("critical", "Critical", r"Enable TLS|plaintext"),
             ("hygiene", "Hygiene", r"Terrapin|TLS 1\.0|IKEv1|\bweak\b|\blegacy\b|high-severity|fallbacks|hardening|Sweet32"),
             ("pq", "PQ migration", r"ML-?KEM|X25519MLKEM768|post-quantum|\bPQ\b|sntrup|upgrade"),
             ("hygiene", "Hygiene", r".")]
REC_ORDER = {"critical": 0, "pq": 1, "hygiene": 2}


def rec_type(text):
    for key, label, pat in REC_TYPES:
        if re.search(pat, text, re.I):
            return key, label
    return "hygiene", "Hygiene"


def render(assets, files, org, generated_h, title):
    by_cat = collections.OrderedDict((k, [a for a in assets if a["category"] == k]) for k, _ in CATEGORIES)
    by_cat = collections.OrderedDict((k, v) for k, v in by_cat.items() if v)
    total = len(assets)
    assessed = [a for a in assets if a["status"] != "error"]
    ready = sum(1 for a in assessed if a["status"] == "ready")
    counts = collections.Counter(a["status"] for a in assets)
    pct = round(100 * ready / len(assessed)) if assessed else 0
    servers = [a for a in assessed if a["category"] in ("ssh_server", "tls_server", "ike_gateway")]
    clients = [a for a in assessed if a["category"] in ("ssh_client", "tls_client")]

    def pct_of(lst):
        return round(100 * sum(1 for a in lst if a["status"] == "ready") / len(lst)) if lst else None

    headline = (f"{ready} of {len(assessed)} assessed endpoints ({pct}%) use post-quantum key exchange by default "
                f"today.")
    sub = []
    if servers:
        sub.append(f"servers and gateways: {pct_of(servers)}% PQ ready")
    if clients:
        sub.append(f"clients: {pct_of(clients)}% PQ ready")
    no_tls = [a for a in assets if a["category"] == "tls_server" and a["summary"].startswith("no TLS")]
    ikev1 = [a for a in assets if a.get("ikev1")]
    high = sum(a["issues_high"] for a in assets)

    # risk highlights
    risks = []
    if no_tls:
        risks.append(f"{len(no_tls)} service(s) offer no TLS at all, so traffic is sent in plaintext.")
    nr = [a for a in assessed if a["status"] == "not_ready"]
    if nr:
        risks.append(f"{len(nr)} endpoint(s) use only classical key exchange: traffic recorded today could be "
                     "decrypted once a cryptographically relevant quantum computer exists.")
    cp = [a for a in assessed if a["status"] == "partial"]
    if cp:
        risks.append(f"{len(cp)} endpoint(s) are Partial: they support PQ key exchange but don't use the NIST "
                     "standard by default, usually a configuration fix.")
    if ikev1:
        risks.append(f"{len(ikev1)} VPN gateway(s) still accept IKEv1.")
    if high:
        risks.append(f"{high} high-severity legacy-cryptography finding(s) (deprecated protocols, broken ciphers, "
                     "weak groups or keys).")

    # remediation ranking
    recmap = collections.OrderedDict()
    for a in assets:
        for rec in a["recommendations"]:
            k = normalise_rec(rec)
            e = recmap.setdefault(k, {"text": rec, "key": k, "variants": set(), "assets": [], "worst": 3})
            e["variants"].add(rec)
            if a["name"] not in e["assets"]:
                e["assets"].append(a["name"])
            e["worst"] = min(e["worst"], STATUS_ORDER[a["status"]])
    order = REC_ORDER
    for e in recmap.values():
        e["type"], e["type_label"] = rec_type(e["text"])
        if len(e["variants"]) > 1:
            e["text"] = e["key"] + " (The setting name for each product is in that asset's details.)"
    recs = sorted(recmap.values(), key=lambda e: (order[e["type"]], e["worst"], -len(e["assets"])))[:20]

    # algorithm inventory
    inv = collections.OrderedDict()
    for a in assets:
        seen = set()
        for cat, names in a["algorithms"].items():
            if cat != "kex":
                continue
            for nm in names:
                info = classify(nm)
                if info["name"] in seen:
                    continue
                seen.add(info["name"])
                e = inv.setdefault(info["name"], {"info": info, "offer": 0, "used": 0})
                e["offer"] += 1
        if a.get("negotiated"):
            for part in a["negotiated"].split(" + "):
                nm = classify(part.strip())["name"]
                if nm in inv:
                    inv[nm]["used"] += 1
    inv_rows = sorted(inv.values(), key=lambda e: (e["info"]["family"] not in PQ_FAMILIES, -e["used"], -e["offer"]))
    certs = [(a["name"], a["cert"]) for a in assets if a.get("cert") and not a["cert"].get("error")]

    def badge(s):
        return f'<span class="badge {s}">{STATUS_LABEL[s]}</span>'

    cat_cards = ""
    for k, lst in by_cat.items():
        c = collections.Counter(a["status"] for a in lst)
        n_ass = sum(1 for a in lst if a["status"] != "error")
        p = round(100 * c["ready"] / n_ass) if n_ass else 0
        bar = "".join(f'<span style="width:{100 * c[s] / len(lst):.2f}%;background:var(--{v})"></span>'
                      for s, v in (("ready", "ready"), ("partial", "partial"), ("not_ready", "notready"),
                                   ("error", "error")))
        cat_cards += f"""<div class="card"><div class="cl">{esc(CAT_LABEL[k])}</div>
          <div class="cn">{p}%<span class="muted"> PQ ready</span></div><div class="bar">{bar}</div>
          <div class="muted small">{len(lst)} total · {c['ready']} ready · {c['partial']} partial ·
          {c['not_ready']} not ready{f" · {c['error']} unassessed" if c['error'] else ''}</div></div>"""

    sections = ""
    for k, lst in by_cat.items():
        rows = ""
        for i, a in enumerate(sorted(lst, key=lambda a: (STATUS_ORDER[a["status"]], a["name"].lower()))):
            hi, lo = a["issues_high"], a["issues_low"]
            hyg = " ".join(([f'<span class="sev high">{hi} high</span>'] if hi else []) +
                           ([f'<span class="sev low">{lo} low</span>'] if lo else [])) or '<span class="muted">—</span>'
            f = "".join(f"<li>{esc(x)}</li>" for x in a["findings"])
            r = "".join(f"<li>{esc(x)}</li>" for x in a["recommendations"])
            rid = f"{k}{i}"
            rows += f"""<tr class="row" onclick="t('{rid}')"><td>{badge(a['status'])}</td>
              <td class="strong">{esc(a['name'])}<div class="muted mono">{esc(a.get('software', ''))[:80]}</div></td>
              <td class="mono">{esc(a['summary'])}</td><td>{hyg}</td></tr>
              <tr class="detail" id="{rid}"><td colspan="4"><div class="cols"><div><h4>Findings</h4><ul>{f}</ul></div>
              <div>{'<h4>Recommended actions</h4><ul>' + r + '</ul>' if r else ''}
              <div class="muted small">Source: {esc(os.path.basename(a['source']))}</div></div></div></td></tr>"""
        sections += f"""<h2>{esc(CAT_LABEL[k])} <span class="muted">({len(lst)})</span></h2>
          <table><thead><tr><th>Status</th><th>Asset</th><th>Key exchange</th><th>Other issues</th></tr></thead>
          <tbody>{rows}</tbody></table>"""

    rec_rows = "".join(
        f"""<tr><td class="num">{n + 1}</td><td><span class="rt {e['type']}">{esc(e['type_label'])}</span></td>
            <td>{esc(e['text'])}<div class="muted small">
            {esc(', '.join(e['assets'][:6]))}{f' and {len(e["assets"]) - 6} more' if len(e['assets']) > 6 else ''}</div></td>
            <td class="num">{len(e['assets'])}</td></tr>""" for n, e in enumerate(recs))
    inv_html = "".join(
        f"""<tr><td class="mono">{esc(e['info']['name'])}</td><td>{esc(e['info']['family'])}</td>
            <td>{'<span class="chip pq">post-quantum</span>' if e['info']['family'] in PQ_FAMILIES else
                 '<span class="chip vuln">quantum-vulnerable</span>' if e['info']['nist'] == 0 else '—'}</td>
            <td class="num">{e['offer']}</td><td class="num">{e['used']}</td></tr>""" for e in inv_rows)
    cert_html = "".join(
        f"""<tr><td>{esc(n)}</td><td>{esc(c.get('subject', ''))}</td><td class="mono">{esc(c.get('key', ''))}</td>
            <td class="mono">{esc(c.get('signature', ''))}</td><td>{esc((c.get('not_after') or '')[:10])}</td></tr>"""
        for n, c in certs)
    file_list = "".join(f"<li><code>{esc(os.path.basename(p))}</code> <span class='muted'>({esc(k)}, {n} asset(s))</span></li>"
                        for p, k, n in files)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title><style>
  :root {{ --bg:#f7f7f5; --card:#fff; --ink:#1d1d1b; --muted:#6b6b66; --line:#e4e3de;
          --ready:#1f7a4d; --partial:#b26b00; --notready:#b3261e; --error:#5f6368; }}
  * {{ box-sizing:border-box; font-feature-settings:"calt" 0, "liga" 0 !important; font-variant-ligatures:none; }}
  body {{ margin:0; font:14px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:40px 24px 72px; }}
  h1 {{ font-size:28px; margin:0 0 4px; }} h2 {{ font-size:19px; margin:36px 0 12px; }} h4 {{ margin:0 0 6px; font-size:13px; }}
  .sub, .muted {{ color:var(--muted); font-weight:400; }} .small {{ font-size:12px; }}
  .hero {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:22px 24px; margin:24px 0; }}
  .hero .big {{ font-size:22px; font-weight:650; margin-bottom:6px; }}
  .hero ul {{ margin:10px 0 0; padding-left:20px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:12px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }}
  .cl {{ font-weight:600; }} .cn {{ font-size:26px; font-weight:650; margin:4px 0; }}
  .bar {{ height:8px; border-radius:4px; background:var(--line); overflow:hidden; margin:6px 0; display:flex; }}
  .bar span {{ display:block; height:100%; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  th {{ text-align:left; font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted);
       padding:9px 12px; border-bottom:1px solid var(--line); background:#fbfbf9; }}
  td {{ padding:9px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
  td.num {{ text-align:right; width:70px; }} .strong {{ font-weight:600; }}
  .mono, code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; }}
  tr.row {{ cursor:pointer; }} tr.row:hover {{ background:#fafaf7; }}
  tr.detail {{ display:none; background:#fcfcfa; }} tr.detail.open {{ display:table-row; }}
  .cols {{ display:grid; grid-template-columns:1fr 1fr; gap:24px; }} ul {{ margin:0 0 10px; padding-left:18px; }}
  li {{ overflow-wrap:anywhere; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; color:#fff; white-space:nowrap; }}
  .badge.ready {{ background:var(--ready); }} .badge.partial {{ background:var(--partial); }}
  .badge.not_ready {{ background:var(--notready); }} .badge.error {{ background:var(--error); }}
  .sev {{ display:inline-block; font-size:12px; font-weight:600; padding:0 6px; border-radius:4px; }}
  .sev.high {{ color:var(--notready); background:#fbeaea; }} .sev.low {{ color:var(--partial); background:#fdf3e3; }}
  .chip {{ display:inline-block; font-size:11px; padding:1px 6px; border-radius:4px; border:1px solid var(--line); }}
  .chip.pq {{ border-color:var(--ready); color:var(--ready); font-weight:600; }}
  .chip.vuln {{ border-color:var(--notready); color:var(--notready); }}
  .note {{ color:var(--muted); font-size:12px; margin-top:28px; }}
  .rt {{ display:inline-block; font-size:11px; font-weight:600; padding:1px 7px; border-radius:999px; white-space:nowrap; }}
  .rt.critical {{ background:#b3261e; color:#fff; }} .rt.pq {{ background:#e6f2ec; color:#1f7a4d; }}
  .rt.hygiene {{ background:#efeee9; color:#4a4a45; }}
  @media print {{ tr.detail {{ display:table-row; }} body {{ background:#fff; }} }}
</style></head>
<body><div class="wrap">
  <h1>{esc(title)}</h1>
  <div class="sub">{esc(org + ' · ') if org else ''}Generated {esc(generated_h)} · {total} asset(s) from {len(files)} result file(s) ·
    pqc_report {VERSION}</div>
  <div class="hero"><div class="big">{esc(headline)}</div>
    <div class="muted">{esc(('; '.join(sub))[:1].upper() + ('; '.join(sub))[1:])}{'.' if sub else ''}
      {counts['partial']} partial · {counts['not_ready']} not ready{f" · {counts['error']} unassessed" if counts['error'] else ''}.</div>
    {'<ul>' + ''.join(f'<li>{esc(x)}</li>' for x in risks) + '</ul>' if risks else ''}</div>
  <div class="grid">{cat_cards}</div>

  <h2>Top remediation actions</h2>
  <table><thead><tr><th>#</th><th>Type</th><th>Action and affected assets</th><th>Assets</th></tr></thead><tbody>{rec_rows or
    '<tr><td colspan=4 class="muted">No actions needed.</td></tr>'}</tbody></table>
  <p class="muted small"><b>Critical</b>: traffic currently in plaintext. <b>PQ migration</b>: enables post-quantum key
    exchange. <b>Hygiene</b>: legacy algorithms and protocols to retire. Within each type, actions are ranked by the
    worst status among the affected assets, then by how many assets they fix.</p>

  {sections}

  <h2>Key-exchange inventory</h2>
  <table><thead><tr><th>Algorithm</th><th>Family</th><th>Quantum</th><th>Assets offering</th>
    <th>Assets using</th></tr></thead><tbody>{inv_html}</tbody></table>
  <p class="muted small">"Using" counts the algorithm a server negotiates with a modern client, or that a client prefers.
    The full inventory (ciphers, MACs, host keys, certificates) is in the CBOM export.</p>

  {'<h2>Certificates</h2><table><thead><tr><th>Asset</th><th>Subject</th><th>Key</th><th>Signature</th><th>Expires</th></tr></thead><tbody>' + cert_html + '</tbody></table><p class="muted small">Every current certificate uses quantum-vulnerable signatures (RSA/ECDSA). That is expected until post-quantum (ML-DSA) certificates are supported by the CAs and clients you depend on. Track these for the later signature migration.</p>' if certs else ''}

  <h2>Scope and method</h2>
  <ul class="small">{file_list}</ul>
  <p class="note">Endpoints are rated on post-quantum <b>key exchange</b>, which protects against "harvest now, decrypt
    later". A connection is protected only when both ends support it, and for clients and servers the rating reflects
    default behaviour with a modern peer. Results show what was reachable from where each tool ran. Load balancers,
    CDNs, proxies and firewalls can answer instead of the server behind them. Click any row for findings and fixes.</p>
</div>
<script>function t(id){{document.getElementById(id).classList.toggle('open')}}</script>
</body></html>"""


def write_csv(assets, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["category", "asset", "status", "key_exchange", "software", "issues_high", "issues_low",
                    "recommendations", "source"])
        for a in assets:
            w.writerow([CAT_LABEL[a["category"]], a["name"], STATUS_LABEL[a["status"]], a["summary"],
                        a.get("software", ""), a["issues_high"], a["issues_low"], " | ".join(a["recommendations"]),
                        os.path.basename(a["source"])])


def main():
    ap = argparse.ArgumentParser(description="Combine PQC toolkit results into one report and a CycloneDX CBOM.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("Examples:")[1])
    ap.add_argument("inputs", nargs="+", help="result files or folders (searched recursively)")
    ap.add_argument("-o", "--output", default="pqc_summary.html", help="HTML report path")
    ap.add_argument("--cbom", help="also write a CycloneDX 1.6 CBOM (JSON) to this path")
    ap.add_argument("--csv", help="also write one CSV row per asset")
    ap.add_argument("--org", default="", help="organisation name shown on the report")
    ap.add_argument("--title", default="Post-Quantum Cryptography Readiness Summary")
    args = ap.parse_args()

    assets, files = [], []
    for p in find_files(args.inputs):
        kind, payload = load(p)
        if kind is None:
            print(f"skipping {p}: {payload}", file=sys.stderr)
            continue
        got = normalise(kind, payload, p)
        files.append((p, kind, len(got)))
        assets += got
        print(f"{p}: {kind}, {len(got)} asset(s)", file=sys.stderr)
    if not assets:
        sys.exit("No results found.")
    now = dt.datetime.now().astimezone()
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render(assets, files, args.org, now.strftime("%Y-%m-%d %H:%M %Z"), args.title))
    print(f"Report: {os.path.abspath(args.output)}", file=sys.stderr)
    if args.cbom:
        bom = build_cbom(assets, args.org, now.isoformat(timespec="seconds"))
        with open(args.cbom, "w", encoding="utf-8") as fh:
            json.dump(bom, fh, indent=2)
        print(f"CBOM:   {os.path.abspath(args.cbom)} ({len(bom['components'])} components)", file=sys.stderr)
    if args.csv:
        write_csv(assets, args.csv)
        print(f"CSV:    {os.path.abspath(args.csv)}", file=sys.stderr)


if __name__ == "__main__":
    main()
