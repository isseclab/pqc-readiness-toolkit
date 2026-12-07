"""Scope guard: internal addresses are always allowed; public ones only after an admin acknowledges
public assessment. Checked at run time, after DNS resolution."""
import ipaddress
import json
import socket

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",     # RFC 1918
    "100.64.0.0/10",                                     # RFC 6598 shared address space
    "127.0.0.0/8", "169.254.0.0/16",                     # loopback, link-local
    "::1/128", "fc00::/7", "fe80::/10")]                 # IPv6 loopback, ULA, link-local


def is_internal(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a in n for n in INTERNAL_NETS)


def resolve(host):
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
    except socket.gaierror:
        return []


def load_policy(con):
    from .db import get_setting
    return {"public_ack": get_setting(con, "public_ack", "0") == "1",
            "allow_list": json.loads(get_setting(con, "allow_list", "[]") or "[]")}


def _allow_list_ok(host, ips, allow):
    if not allow:
        return True
    for entry in allow:
        entry = entry.strip().lower()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if any(ipaddress.ip_address(i) in net for i in ips):
                return True
        except ValueError:
            h = host.lower().rstrip(".")
            if h == entry.lstrip(".") or h.endswith("." + entry.lstrip(".")):
                return True
    return False


def check(host, policy):
    """Return (allowed, reason, ips)."""
    ips = resolve(host)
    if not ips:
        return True, "unresolved (the scanner will report it)", ips
    public = [i for i in ips if not is_internal(i)]
    if public and not policy["public_ack"]:
        return False, f"public address {public[0]}: public assessment not acknowledged", ips
    if not _allow_list_ok(host, ips, policy["allow_list"]):
        return False, "outside the allow-list", ips
    return True, "", ips


def classify_text(hosts):
    """For warnings when saving a list: which hosts are or resolve to public addresses."""
    out = []
    for h in hosts:
        ips = resolve(h)
        if any(not is_internal(i) for i in ips):
            out.append(h)
    return out
