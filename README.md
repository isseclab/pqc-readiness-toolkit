# PQC Readiness Toolkit

Hands-on tools for checking how ready an organisation's infrastructure is for
post-quantum cryptography (PQC). A connection is protected only when **both**
ends support post-quantum key exchange, so each protocol gets tools for both sides:

| | Servers | Clients on a machine | Any client (observed) |
|---|---|---|---|
| **SSH** | [`ssh/ssh_pqc_scan.py`](ssh/) | [`ssh/ssh_client_check.py`](ssh/#local-client-check-ssh_client_checkpy) | [`ssh/ssh_pqc_collector.py`](ssh/#client-collector-ssh_pqc_collectorpy) |
| **TLS**: HTTPS, SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL, MySQL, XMPP, RDP | [`tls/tls_pqc_scan.py`](tls/) | [`tls/tls_client_check.py`](tls/#local-client-check-tls_client_checkpy) | [`tls/tls_pqc_collector.py`](tls/#client-collector-tls_pqc_collectorpy) |
| **IPsec VPN (IKEv2)** | [`ipsec/ikev2_pqc_scan.py`](ipsec/) | | |

Plus [`pqc_report.py`](#combined-report-and-cbom), which combines everything into one executive
report and a **CycloneDX 1.6 CBOM** (cryptographic bill of materials).

- **Scanners** connect to the servers you list and record what they offer and negotiate. They stop before authentication and change nothing.
- **Client checks** run on a machine and test every client on it (OpenSSH, Paramiko, PuTTY, curl, Python, Node, Java, Go, browsers…) against a throwaway listener on `127.0.0.1`. Results from many machines merge into one report.
- **Collectors** are throwaway endpoints that record what any connecting client offers. They suit apps, devices and browsers you can't run a script on.

Every tool writes a self-contained HTML report (filterable, sortable,
printable) and rates each item **PQ ready**, **Partial** or **Not ready**, with
specific fixes, plus high/low findings for legacy cryptography.

📖 **[User Guide](docs/USER_GUIDE.md)**: concepts, every tool in detail, reading results, a remediation playbook, a full-assessment walkthrough, and troubleshooting.

🛠️ **[PQC Workbench](workbench/)** (Phase 1): a self-hosted web workbench (Docker) that runs these tools from the browser and tracks progress over time with charts. See the [design](docs/WORKBENCH_DESIGN.md).

## Why

A cryptographically relevant quantum computer would break the RSA, Diffie–Hellman
and elliptic-curve cryptography most protocols rely on today. Traffic captured
now can be decrypted later ("harvest now, decrypt later"), so the **key exchange**
protecting long-lived data needs migrating first. NIST standardised ML-KEM
(FIPS 203) in 2024. It is deployable today as hybrid key exchange in SSH
(`mlkem768x25519-sha256`), TLS 1.3 (`X25519MLKEM768`) and IKEv2 (RFC 9370
additional key exchanges).

## Quick start

```bash
git clone git@github.com:isseclab/pqc-readiness-toolkit.git
cd pqc-readiness-toolkit

# servers and services
python3 ssh/ssh_pqc_scan.py hosts.txt --json results/ssh.json
python3 tls/tls_pqc_scan.py sites.txt smtp://mail.example.com ldap://dc01 --json results/tls.json
python3 ipsec/ikev2_pqc_scan.py vpn.example.com --json results/ike.json

# this machine's clients
python3 ssh/ssh_client_check.py -o results/$(hostname)_ssh_clients.json --html
python3 tls/tls_client_check.py -o results/$(hostname)_tls_clients.json --html

# observe other clients (then connect to them from each client)
python3 ssh/ssh_pqc_collector.py --log results/ssh_observed.jsonl   # ssh -p 2222 test@<this-host>
python3 tls/tls_pqc_collector.py --log results/tls_observed.jsonl   # https://<this-host>:8443/

# one combined report + CBOM
python3 pqc_report.py results/ --org "Example Corp" -o summary.html --cbom cbom.json
```

## Combined report and CBOM

`pqc_report.py` reads any mix of result files (it recognises each tool's output
automatically) and produces:

- an **executive summary**: headline readiness, readiness per category, risk highlights, and the top remediation actions, grouped *Critical / PQ migration / Hygiene* and ranked by how many assets each fixes;
- per-category tables, a key-exchange algorithm inventory and a certificate inventory;
- `--cbom`: a **CycloneDX 1.6 CBOM** of every algorithm (with NIST quantum security categories), certificate and protocol endpoint, validated against the official schema;
- `--csv`: one row per asset, for tracking remediation.

See [`examples/`](examples/) for a sample summary and CBOM from a lab run.

## Requirements

Python 3.8 or later, standard library only. The TLS and IKE tools build and
parse handshake messages themselves, so they work on machines whose OpenSSL
has no ML-KEM support.

## Scope and ethics

Only scan systems you own or have written permission to test. The scanners stop
after the unauthenticated handshake and change nothing on the target, but scans
can still trip intrusion-detection alerts. Tell the SOC first (the user guide
lists what each tool leaves in logs). The collectors open a listening port: run
them on an internal interface and stop them when you're done.

## License

MIT. See [LICENSE](LICENSE).
