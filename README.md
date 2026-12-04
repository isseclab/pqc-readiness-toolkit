# PQC Readiness Toolkit

Hands-on tools for checking how ready an organisation's infrastructure is for
post-quantum cryptography (PQC). Each tool focuses on one protocol, works
without credentials where possible, and produces a report that both
engineers and decision-makers can read.

## Why

A cryptographically relevant quantum computer would break the RSA and
elliptic-curve cryptography that most protocols rely on today. Traffic
captured now can be decrypted later ("harvest now, decrypt later"), so key
exchange that protects long-lived data needs migrating first. NIST
standardised the first PQC algorithms in 2024: ML-KEM (FIPS 203), ML-DSA
(FIPS 204) and SLH-DSA (FIPS 205).

## Tools

| Protocol | Tool | Status |
|----------|------|--------|
| SSH      | [`ssh/ssh_pqc_scan.py`](ssh/) | Available |
| TLS (web servers, load balancers, APIs) | — | Planned |
| VPN (IPsec/IKEv2, SSL VPN) | — | Planned |
| SSH clients (jump hosts, CI, automation libraries) | — | Planned |

## Quick start

```bash
git clone <this repo>
cd pqc/ssh
python3 ssh_pqc_scan.py hosts.txt -o ssh_report.html
```

See each tool's README for details.

## Requirements

Python 3.8 or later. The tools use only the standard library.

## Scope and ethics

Only scan systems you own or have written permission to test. The scanners
connect only as far as the unauthenticated handshake and change nothing on
the target, but a scan can still trip intrusion-detection alerts.

## License

MIT. See [LICENSE](LICENSE).
