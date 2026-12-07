"""Target validation and expansion, using the CLI scanners' own parsers so the workbench accepts
exactly what the tools accept."""
import csv
import io
import os
import re
import sys

from . import config, scope

for _sub in ("ssh", "tls", "ipsec"):
    _p = os.path.join(config.TOOLS, _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

SAFE = re.compile(r"^[A-Za-z0-9.:/\[\]_@%~+=?&#-]{1,300}$")
MAX_TARGETS_PER_LIST = 20000


def _tools():
    import ssh_pqc_scan
    import tls_pqc_scan
    import ikev2_pqc_scan
    return ssh_pqc_scan, tls_pqc_scan, ikev2_pqc_scan


def expand(scanner, value, sni=None, protocol=None):
    """One saved target -> list of concrete targets as dicts. Raises ValueError if it can't be parsed."""
    ssh, tls, ike = _tools()
    value = value.strip()
    if not SAFE.match(value):
        raise ValueError("contains characters that aren't valid in a host name, address or URL")
    try:
        if scanner == "ssh":
            out = [{"host": h, "port": p} for h, p in ssh.expand_token(value, 22)]
        elif scanner == "tls":
            out = [{"host": h, "port": p, "sni": s, "label": l, "protocol": pr}
                   for h, p, s, l, pr in tls.parse_target(value, None, sni or None, None, protocol or None)]
        elif scanner == "ike":
            out = [{"host": h, "port": p} for h, p, _ in ike.parse_target(value, 500)]
        else:
            raise ValueError(f"unknown scanner {scanner}")
    except SystemExit as e:                      # the tools exit on e.g. oversized CIDR ranges
        raise ValueError(str(e))
    if not out:
        raise ValueError("not a host name, address, range or URL")
    for t in out:
        if not t["host"] or not (0 < int(t["port"]) < 65536):
            raise ValueError("invalid host or port")
    return out


def parse_text(scanner, text):
    """Pasted text or CSV -> list of {value, sni, protocol}, plus a list of error strings."""
    items, errors = [], []
    text = (text or "").replace("\r\n", "\n")
    first = text.lstrip().split("\n", 1)[0].lower()
    if "," in first and any(c in first for c in ("host", "url", "ip", "address", "target")):
        rows = list(csv.DictReader(io.StringIO(text)))
        for n, r in enumerate(rows, 2):
            r = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
            val = next((r[c] for c in ("url", "host", "hostname", "ip", "address", "target", "fqdn", "name")
                        if r.get(c)), "")
            if not val:
                continue
            if r.get("port", "").isdigit() and "://" not in val and ":" not in val:
                val = f"{val}:{r['port']}"
            items.append({"value": val, "sni": r.get("sni") or None,
                          "protocol": (r.get("protocol") or r.get("proto") or "").lower() or None, "line": n})
    else:
        for n, line in enumerate(text.split("\n"), 1):
            line = line.split("#", 1)[0].strip()
            for tok in line.replace(",", " ").split():
                items.append({"value": tok, "sni": None, "protocol": None, "line": n})
    return items, errors


def validate(scanner, items):
    good, errors, seen = [], [], set()
    for it in items:
        try:
            expand(scanner, it["value"], it.get("sni"), it.get("protocol"))
        except ValueError as e:
            errors.append(f"line {it.get('line', '?')}: {it['value'][:60]}: {e}")
            continue
        k = (it["value"].lower(), (it.get("sni") or "").lower(), it.get("protocol") or "")
        if k not in seen:
            seen.add(k)
            good.append(it)
    if len(good) > MAX_TARGETS_PER_LIST:
        errors.append(f"too many targets (max {MAX_TARGETS_PER_LIST})")
    return good, errors


def build_input(scanner, saved, policy, path):
    """Expand saved targets, apply the scope guard, write the scanner's input file.
    Returns (n_accepted, skipped[(target, reason)])."""
    accepted, skipped, seen = [], [], set()
    resolved = {}
    for t in saved:
        try:
            concrete = expand(scanner, t["value"], t.get("sni"), t.get("protocol"))
        except ValueError as e:
            skipped.append((t["value"], str(e)))
            continue
        for c in concrete:
            host = c["host"]
            if host not in resolved:
                resolved[host] = scope.check(host, policy)
            ok, reason, _ = resolved[host]
            label = c.get("label") or f"{host}:{c['port']}"
            if not ok:
                skipped.append((label, reason))
                continue
            key = (host.lower(), c["port"], (c.get("sni") or "").lower(), c.get("protocol"))
            if key not in seen:
                seen.add(key)
                accepted.append(c)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        if scanner == "tls":
            w = csv.writer(fh)
            w.writerow(["url", "sni", "protocol"])
            for c in accepted:
                h = f"[{c['host']}]" if ":" in c["host"] else c["host"]
                w.writerow([f"{c['protocol']}://{h}:{c['port']}", c.get("sni") or "", c["protocol"]])
        else:
            for c in accepted:
                h = f"[{c['host']}]" if ":" in c["host"] else c["host"]
                fh.write(f"{h}:{c['port']}\n")
    return len(accepted), skipped
