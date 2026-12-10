#!/usr/bin/env python3
"""
ssh_pqc_collector.py - Record which key-exchange algorithms SSH *clients* offer,
by having them connect to a throwaway SSH endpoint.

The collector behaves like an SSH server up to the point where both sides
exchange algorithm lists (SSH_MSG_KEXINIT), which happens before encryption
and authentication. It records the client's list and its identification
string, sends a disconnect message telling the user what was recorded, and
closes the connection. No keys, passwords or session data are involved, and
nobody can log in.

Point any SSH client at it once and it shows up in the report: OpenSSH,
PuTTY/plink, WinSCP, Paramiko/Ansible, AsyncSSH, Go/Java/.NET libraries,
network-management tools, CI runners, and so on.

  python3 ssh_pqc_collector.py                           # listen on 0.0.0.0:2222
  python3 ssh_pqc_collector.py --listen 10.0.0.5:2222 --names assets.csv
  python3 ssh_pqc_collector.py --duration 3600           # stop after an hour
  python3 ssh_pqc_collector.py --report-only             # rebuild the report from the log

Then from each client:   ssh -p 2222 test@<collector-host>
The client prints something like:
  Received disconnect from 10.0.0.5 port 2222:11: PQC collector: recorded OpenSSH_8.9p1 ... -> Not ready

Every capture is appended to a JSON-lines log (default ssh_clients_observed.jsonl)
and the HTML report is rewritten as captures arrive.
"""

import argparse
import csv
import datetime as dt
import json
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ssh_client_check as scc  # noqa: E402

VERSION = "1.0"


def parse_listen(s):
    if s.isdigit():                       # just a port
        host, port = "", s
    elif s.startswith("["):
        host, _, port = s[1:].partition("]:")
    elif s.count(":") == 1:
        host, port = s.split(":")
    else:
        host, port = s, "2222"
    try:
        port = int(port or 2222)
    except ValueError:
        port = -1
    if not 0 < port < 65536:
        raise SystemExit(f"--listen {s!r}: expected PORT, HOST:PORT or [IPv6]:PORT with a port from 1 to 65535")
    return host or "0.0.0.0", port


def load_names(path):
    names = {}
    if not path:
        return names
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.reader(fh):
            if len(row) >= 2 and row[0].strip() and not row[0].strip().lower() in ("ip", "address"):
                names[row[0].strip()] = row[1].strip()
    return names


class Collector:
    def __init__(self, log_path, report_path, names, resolve, quiet):
        self.log_path, self.report_path, self.names = log_path, report_path, names
        self.resolve, self.quiet = resolve, quiet
        self.lock = threading.Lock()
        self.dirty = False
        self.count = 0

    def label(self, ip):
        if ip in self.names:
            return self.names[ip]
        if self.resolve:
            try:
                return socket.gethostbyaddr(ip)[0]
            except OSError:
                pass
        return ""

    def farewell(self, ident, k):
        rec = {"kex": k["kex"], "hostkey": k["hostkey"], "ciphers": k["enc_c2s"], "macs": k["mac_c2s"],
               "software": scc.software_from_banner(ident)}
        scc.assess_client(rec)
        return (f"PQC collector: recorded {rec['software'][:60]} - prefers {rec['preferred'] or '?'} -> "
                f"{scc.STATUS_LABEL[rec['status']]}. Nothing else was sent; disconnecting.")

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
                a = scc.assess_client({"kex": rec["kex"], "hostkey": rec["hostkey"], "ciphers": rec["ciphers"],
                                       "macs": rec["macs"], "software": scc.software_from_banner(rec["banner"])})
                print(f"{rec['time']}  {ip:<39} {scc.STATUS_LABEL[a['status']]:<10} {a['software'][:40]:<40} "
                      f"prefers {a['preferred']}", flush=True)

    def write_report(self):
        with self.lock:
            self.dirty = False
        write_report(self.log_path, self.report_path)


def load_log(path):
    recs = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        recs.append(json.loads(line))
                    except ValueError:
                        continue
    except FileNotFoundError:
        pass
    return recs


def aggregate(raw):
    """One report row per distinct (source IP, client software, algorithm lists)."""
    groups = {}
    for r in raw:
        if r.get("error"):
            # connections that never reached KEXINIT (port scanners, health checks, etc.)
            key = (r.get("peer_ip", ""), "error", r["error"].split(":")[0])
        else:
            key = (r.get("peer_ip", ""), r.get("banner", ""), tuple(r.get("kex", [])), tuple(r.get("ciphers", [])),
                   tuple(r.get("macs", [])), tuple(r.get("hostkey", [])))
        g = groups.setdefault(key, {"recs": []})
        g["recs"].append(r)
    rows = []
    for key, g in groups.items():
        first, last = g["recs"][0], g["recs"][-1]
        n = len(g["recs"])
        ip = first.get("peer_ip", "")
        name = next((x.get("name") for x in reversed(g["recs"]) if x.get("name")), "")
        seen = f"{n}× · last {last.get('time', '')[:16].replace('T', ' ')}"
        row = {"machine": f"{name} ({ip})" if name else ip, "applies_to": seen, "method": "collector (observed)",
               "notes": [f"First seen {first.get('time', '')}, last seen {last.get('time', '')}, {n} connection(s)."]}
        if first.get("error"):
            row.update(client="(no SSH handshake)", software="", error=first["error"],
                       recommendations=["Probably a port scan, health check or non-SSH client. Ignore unless "
                                        "you expected a real client from this address."])
        else:
            row.update(client=scc.software_from_banner(first["banner"]), banner=first["banner"],
                       software=scc.software_from_banner(first["banner"]), kex=first["kex"],
                       hostkey=first["hostkey"], ciphers=first["ciphers"], macs=first["macs"])
        rows.append(scc.assess_client(row))
    return rows


def write_report(log_path, report_path):
    raw = load_log(log_path)
    rows = aggregate(raw)
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    sources = len({r.get("peer_ip") for r in raw})
    html_doc = scc.render_report(
        rows, "SSH Client Post-Quantum Readiness (observed)",
        f"Generated {now} · {len(raw)} connection(s) from {sources} source(s) · {len(rows)} distinct client(s) · "
        f"ssh_pqc_collector {VERSION}",
        columns=("Source", "Client", "Seen"),
        legend_extra="Each row is a distinct client (source address + software + algorithm lists) that connected "
                     "to the collector.")
    tmp = report_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(html_doc)
    os.replace(tmp, report_path)
    return rows


def main():
    ap = argparse.ArgumentParser(description="Record SSH clients' key-exchange offers and report PQ readiness.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="From each client run:  ssh -p 2222 test@<collector-host>")
    ap.add_argument("--listen", default="0.0.0.0:2222", help="address:port to listen on (default 0.0.0.0:2222)")
    ap.add_argument("--log", default="ssh_clients_observed.jsonl", help="JSON-lines capture log (appended)")
    ap.add_argument("-o", "--output", default="ssh_clients_observed_report.html", help="HTML report path")
    ap.add_argument("--names", help="CSV of ip,name to label sources (e.g. from your asset inventory)")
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
    host, port = parse_listen(args.listen)
    try:
        srv = scc.CaptureServer((host, port), col.on_capture, farewell=col.farewell, timeout=15)
    except OSError as e:
        sys.exit(f"Cannot listen on {host}:{port}: {e}")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"PQC SSH collector listening on {host}:{port}. Connect with:  ssh -p {port} test@<this-host>",
          file=sys.stderr)
    print(f"Log: {os.path.abspath(args.log)}   Report: {os.path.abspath(args.output)}   (Ctrl-C to stop)",
          file=sys.stderr)
    if os.path.exists(args.log):
        col.write_report()
    deadline = time.monotonic() + args.duration if args.duration else None
    try:
        while deadline is None or time.monotonic() < deadline:
            time.sleep(1)
            if col.dirty:
                col.write_report()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
        if col.dirty or col.count:
            col.write_report()
        print(f"\nStopped. {col.count} connection(s) recorded this run. Report: {os.path.abspath(args.output)}",
              file=sys.stderr)


if __name__ == "__main__":
    main()
