# PQC Readiness Toolkit

Hands-on tools for checking how ready an organisation's infrastructure is for
post-quantum cryptography (PQC). Each protocol gets the same three tools, because
a connection is only protected when **both** ends support post-quantum key exchange:

| | Servers | Clients on a machine | Any client (observed) |
|---|---|---|---|
| **SSH** | [`ssh/ssh_pqc_scan.py`](ssh/) | [`ssh/ssh_client_check.py`](ssh/#local-client-check-ssh_client_checkpy) | [`ssh/ssh_pqc_collector.py`](ssh/#client-collector-ssh_pqc_collectorpy) |
| **HTTPS / TLS** | [`tls/tls_pqc_scan.py`](tls/) | [`tls/tls_client_check.py`](tls/#local-client-check-tls_client_checkpy) | [`tls/tls_pqc_collector.py`](tls/#client-collector-tls_pqc_collectorpy) |
| VPN (IPsec/IKEv2, SSL VPN) | Planned | | |

- **Scanners** connect to the servers you list and record what they offer and negotiate.
- **Client checks** run on a machine and test every client on it (OpenSSH, Paramiko,
  curl, Python, Java, browsers…) against a throwaway listener on `127.0.0.1`.
  Results from many machines merge into one report.
- **Collectors** are throwaway endpoints that record what any connecting client
  offers. They suit apps, devices, libraries and browsers you can't run a script on.

Every tool writes a self-contained HTML report (filterable, sortable, printable)
and rates each item **PQ ready**, **Partial** or **Not ready**, with specific
recommended fixes.

## Why

A cryptographically relevant quantum computer would break the RSA and
elliptic-curve cryptography most protocols rely on today. Traffic captured now
can be decrypted later ("harvest now, decrypt later"), so the key exchange that
protects long-lived data needs migrating first. NIST standardised the first PQC
algorithms in 2024: ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
The tools focus on hybrid ML-KEM key exchange, which is deployable today in SSH
(`mlkem768x25519-sha256`) and TLS 1.3 (`X25519MLKEM768`).

## Quick start

```bash
git clone git@github.com:isseclab/pqc-readiness-toolkit.git
cd pqc-readiness-toolkit

# servers
python3 ssh/ssh_pqc_scan.py hosts.txt -o ssh_report.html
python3 tls/tls_pqc_scan.py sites.txt -o tls_report.html

# this machine's clients
python3 ssh/ssh_client_check.py --html
python3 tls/tls_client_check.py --html

# observe other clients (then connect to them from each client)
python3 ssh/ssh_pqc_collector.py          # ssh -p 2222 test@<this-host>
python3 tls/tls_pqc_collector.py          # https://<this-host>:8443/
```

See each folder's README for options, ratings and limitations.

## A typical assessment

1. **Inventory:** collect the hosts, sites and IP ranges in scope into `.txt`/`.csv` files.
2. **Scan servers:** run both scanners and fix the easy wins first. These are
   usually upgrades or a `KexAlgorithms` / group-list override that leaves PQ out.
3. **Check clients:** push the client checks to admin workstations, jump hosts, CI
   runners and app servers, then merge the results with the `report` subcommand.
4. **Observe the rest:** run the collectors for a few days and point browsers,
   automation, appliances and third-party tools at them.
5. **Report:** the HTML reports are the evidence. The pairing of server and client
   results shows which connections actually end up on PQ key exchange today.

## Requirements

Python 3.8 or later, standard library only. The TLS tools build and parse TLS
handshake messages themselves, so they work on machines whose OpenSSL has no
ML-KEM support.

## Scope and ethics

Only scan systems you own or have written permission to test. The scanners stop
after the unauthenticated handshake and change nothing on the target, but scans
can still trip intrusion-detection alerts. The collectors open a listening port:
run them on an internal interface and stop them when you're done.

## License

MIT. See [LICENSE](LICENSE).
