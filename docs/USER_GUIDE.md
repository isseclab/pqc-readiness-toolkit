# PQC Readiness Toolkit: User Guide

This guide explains how to use the toolkit to assess an organisation's readiness
for post-quantum cryptography (PQC). It covers the background you need, planning an assessment,
every tool in detail, how to read and act on the results, and how to package
the findings for a client.

**Contents**

1. [Concepts](#1-concepts)
2. [Installation and requirements](#2-installation-and-requirements)
3. [Quick start](#3-quick-start)
4. [Planning an assessment](#4-planning-an-assessment)
5. [Tool reference](#5-tool-reference)
   - [5.1 SSH server scanner](#51-ssh-server-scanner-sshssh_pqc_scanpy)
   - [5.2 SSH client check](#52-ssh-client-check-sshssh_client_checkpy)
   - [5.3 SSH client collector](#53-ssh-client-collector-sshssh_pqc_collectorpy)
   - [5.4 TLS service scanner](#54-tls-service-scanner-tlstls_pqc_scanpy)
   - [5.5 TLS client check](#55-tls-client-check-tlstls_client_checkpy)
   - [5.6 TLS client collector](#56-tls-client-collector-tlstls_pqc_collectorpy)
   - [5.7 IKEv2 VPN scanner](#57-ikev2-vpn-scanner-ipsecikev2_pqc_scanpy)
   - [5.8 Combined report and CBOM](#58-combined-report-and-cbom-pqc_reportpy)
6. [Reading the results](#6-reading-the-results)
7. [Remediation playbook](#7-remediation-playbook)
8. [Running a full assessment](#8-running-a-full-assessment)
9. [Troubleshooting](#9-troubleshooting)
10. [What the tools send, and what they leave in logs](#10-what-the-tools-send-and-what-they-leave-in-logs)
11. [Validation status and field-test checklist](#11-validation-status-and-field-test-checklist)
12. [Glossary](#12-glossary)

---

## 1. Concepts

### 1.1 What the threat is

A cryptographically relevant quantum computer (CRQC) would break the public-key
algorithms almost every protocol uses today: RSA, Diffie–Hellman, and
elliptic-curve cryptography (ECDH, ECDSA, Ed25519). Symmetric algorithms such as
AES-256 and SHA-2 are not meaningfully affected.

The urgent part is **harvest now, decrypt later**. An attacker can record
encrypted traffic today and decrypt it once a CRQC exists. Anything that must
stay confidential for years is already exposed if its **key exchange** is
classical. Signatures (certificates, host keys) are a later problem: a forged
signature only matters at the moment someone forges it, so recorded traffic
can't be attacked that way.

That's why this toolkit focuses on **post-quantum key exchange**, the part that
is both urgent and deployable today.

### 1.2 Hybrid ML-KEM

NIST standardised ML-KEM (FIPS 203, 2024) as the main post-quantum key
encapsulation mechanism. Protocols deploy it as a **hybrid**: ML-KEM combined
with a classical exchange such as X25519, so the connection stays secure if
either algorithm holds. The names you'll see:

| Protocol | Hybrid ML-KEM name | Older / interim options |
|---|---|---|
| SSH | `mlkem768x25519-sha256` (also `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) | `sntrup761x25519-sha512`: quantum-resistant NTRU Prime hybrid, widely deployed since OpenSSH 9.0, but not a NIST standard |
| TLS 1.3 | `X25519MLKEM768` (also `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) | `X25519Kyber768Draft00`: pre-standard draft, now obsolete |
| IKEv2 | Classical (EC)DH plus ML-KEM-768 (or 512/1024) as an *additional key exchange* (RFC 9370) | RFC 8784 post-quantum preshared keys (PPK) |

### 1.3 Both ends must support it, and the client usually decides

A connection uses PQ key exchange only if **both** the client and the server
support it. In SSH, the **client's preference order** decides which algorithm
wins. In TLS 1.3 the server picks, but usually from the key shares the client
chose to send. In practice:

- A PQ-ready server talking to an old client still gets a classical session.
- A client that *supports* PQ but lists it after a classical algorithm will
  usually end up classical.

So the toolkit assesses **servers** (scanners), **clients on machines you
control** (client checks) and **clients you can't run code on** (collectors).

### 1.4 Ratings used everywhere

| Status | Meaning |
|---|---|
| **PQ ready** | Uses hybrid ML-KEM by default with a modern peer |
| **Partial** | Supports PQ key exchange but won't use the NIST standard by default. Typically sntrup761 only, ML-KEM supported but not preferred, or a pre-standard draft. Usually fixed by configuration |
| **Not ready** | Classical key exchange only (or no TLS at all, or IKEv1 only) |
| **Unreachable / Unassessed / Error** | Couldn't be assessed: no answer, refused, not the expected protocol, or (IKE) every proposal rejected |

Separately, every report lists **legacy cryptography** findings as **high**
(broken or practically weak: remove) or **low** (sound today but below best
practice: remove when convenient).

---

## 2. Installation and requirements

- **Python 3.8 or later.** All tools use the standard library only. Tested on Python 3.10 and 3.13.
- **No ML-KEM-capable OpenSSL needed.** The TLS and IKE tools build and parse handshake messages themselves.
- **Operating systems:** the scanners and collectors run anywhere Python does. The client checks run on Linux and macOS, and on Windows for the parts that apply (OpenSSH for Windows, PowerShell/.NET, browsers).

```bash
git clone git@github.com:isseclab/pqc-readiness-toolkit.git
cd pqc-readiness-toolkit
chmod +x ssh/*.py tls/*.py ipsec/*.py pqc_report.py     # optional
python3 ssh/ssh_pqc_scan.py -h                          # every tool has -h
```

Network access each tool needs:

| Tool | Needs |
|---|---|
| `ssh_pqc_scan.py` | TCP to the targets' SSH ports |
| `tls_pqc_scan.py` | TCP to the targets' TLS / STARTTLS ports |
| `ikev2_pqc_scan.py` | UDP 500 (and/or 4500) to the gateways, with replies allowed back |
| `ssh_client_check.py`, `tls_client_check.py` | None: everything happens on `127.0.0.1` |
| `ssh_pqc_collector.py`, `tls_pqc_collector.py` | An inbound port reachable by the clients you want to test (default 2222 / 8443) |
| `pqc_report.py` | None |

> **Authorisation.** Only scan systems you own or have **written permission**
> to test. The scanners stop before authentication and change nothing, but
> they make many short connections that intrusion detection can flag (see
> [section 10](#10-what-the-tools-send-and-what-they-leave-in-logs)).

---

## 3. Quick start

```bash
# Servers
python3 ssh/ssh_pqc_scan.py   hosts.txt  -o ssh_report.html  --json results/ssh.json
python3 tls/tls_pqc_scan.py   sites.txt  -o tls_report.html  --json results/tls.json
python3 ipsec/ikev2_pqc_scan.py vpn.example.com -o ike_report.html --json results/ike.json

# This machine's clients
python3 ssh/ssh_client_check.py --html -o results/$(hostname)_ssh_clients.json
python3 tls/tls_client_check.py --html -o results/$(hostname)_tls_clients.json

# One combined report + CBOM
python3 pqc_report.py results/ --org "Example Corp" -o summary.html --cbom cbom.json
```

Open the HTML files in any browser. Click a row to see its findings,
recommended fixes and the full algorithm lists.

---

## 4. Planning an assessment

### 4.1 Scope

Agree on the scope with the client in writing:

- **Address ranges and host names.** Internal and/or external.
- **Protocols.** SSH, HTTPS, mail (SMTP/IMAP/POP3), directory (LDAP), databases (PostgreSQL/MySQL), RDP, VPN (IKEv2, SSL VPN portals).
- **Client populations.** Admin workstations, jump hosts, CI/CD runners, automation servers (Ansible, Terraform), application servers making outbound TLS calls, user browsers, and managed devices.
- **Vantage points.** Results describe what answers *from where you scan*. Scanning from the internet measures CDNs, load balancers and VPN concentrators. Scanning internally measures the servers behind them. Do both where it matters.
- **Timing and notification.** Agree a window and tell the SOC (section 10).

### 4.2 Target files

All scanners accept any mix of command-line targets, CIDR ranges, `.txt`
files (one per line, `#` comments) and `.csv` files. Duplicates are removed.

**CSV columns understood:**

| Tool | Host column (first match) | Optional columns |
|---|---|---|
| SSH scanner | `host`, `hostname`, `ip`, `address`, `ip_address`, `target`, `fqdn`, `name` | `port` |
| TLS scanner | `url`, `host`, `hostname`, `ip`, `address`, `ip_address`, `target`, `fqdn`, `name` | `port`, `sni`, `protocol` (or `proto`, `service`, `scheme`) |
| IKE scanner | `host`, `hostname`, `ip`, `address`, `ip_address`, `target`, `fqdn`, `name`, `gateway` | `port` |

Other columns (owner, environment...) are ignored, so you can usually feed
an export from the client's CMDB directly. CIDR ranges are capped at 4,096
addresses per entry.

### 4.3 Suggested folder layout

```
engagement-examplecorp/
├── targets/        hosts.txt  sites.csv  gateways.txt  assets.csv (ip,name for collectors)
├── results/        *.json  *.jsonl          ← everything pqc_report.py reads
└── reports/        *.html  summary.html  cbom.json
```

Keep target lists and results **out of the toolkit repo**. The repo's
`.gitignore` already blocks the usual names, but a separate folder per
engagement is safer.

---

## 5. Tool reference

### 5.1 SSH server scanner (`ssh/ssh_pqc_scan.py`)

**What it does.** Connects to each SSH server, reads its identification banner
and the algorithm list it sends before authentication (`SSH_MSG_KEXINIT`),
then disconnects. It never logs in.

```bash
python3 ssh/ssh_pqc_scan.py web01 10.0.0.5:2222 [2001:db8::1]:22
python3 ssh/ssh_pqc_scan.py hosts.txt inventory.csv 10.0.5.0/24 -w 64 --csv ssh.csv --json ssh.json
```

| Option | Default | Description |
|---|---|---|
| `-p, --port` | 22 | Port for targets without one |
| `-o, --output` | `ssh_pqc_report.html` | HTML report |
| `-w, --workers` | 32 | Parallel connections |
| `-t, --timeout` | 5 | Per-host timeout (seconds) |
| `-r, --retries` | 2 | Retries for dropped/timed-out connections |
| `--csv`, `--json` | | Extra outputs. The JSON feeds `pqc_report.py` |
| `-q` | | No per-host progress |

**Rating.** *PQ ready* = offers an ML-KEM hybrid. *Partial* = offers only
sntrup761. *Not ready* = classical only. The client decides what a session
actually uses, so a server is rated on what it *offers*.

**Identification and fix guides.** The banner names the SSH software, so no extra probes are
needed. The scanner reports the product and version (OpenSSH, OpenSSH for Windows, Dropbear,
libssh, Go, Cisco, MikroTik and others) and, for Ubuntu and Debian packages, the OS release
(e.g. `OpenSSH_9.6p1 Ubuntu-3ubuntu13` is the Ubuntu 24.04 package). Each server that isn't
PQ ready gets a fix guide:

- **OpenSSH 9.9 and later not offering ML-KEM:** a `KexAlgorithms` setting is overriding the
  defaults. The guide shows how to find it (`sshd -T`, `sshd_config.d`, crypto policies) and the
  line to set.
- **OpenSSH 8.5 to 9.8:** upgrade to 9.9+ (10.0+ uses ML-KEM by default), with the distribution
  release that ships it, plus an interim `sntrup761x25519` line if even that isn't offered.
- **OpenSSH for Windows before 10.0:** no PQ key exchange at all. Win32-OpenSSH 10.0 adds
  `mlkem768x25519-sha256` and `sntrup761x25519-sha512`.
- **Network devices and other implementations:** vendor-specific guidance.

Each guide ends with a check command (`ssh -v -o KexAlgorithms=mlkem768x25519-sha256 ... | grep
'kex: algorithm'`) and caveats (keep a session open while reloading sshd; change hardening
baselines at their source).

**Exit code** 2 if any reachable host is Partial or Not ready (useful in CI and
scheduled jobs), otherwise 0.

### 5.2 SSH client check (`ssh/ssh_client_check.py`)

**What it does.** Runs on a client machine and answers "will this machine's SSH
clients use PQ key exchange?" It has two parts:

1. **Configuration (`ssh -G`).** For the defaults, every concrete `Host` in
   `~/.ssh/config`, and any `--hosts` you add, `ssh -G <host>` prints the
   algorithm list the client will *actually* use after all config files,
   `Match` blocks and crypto policies are applied. Hosts that behave like the
   default are folded into the default row. The report also lists every file
   and line that sets `KexAlgorithms`.
2. **Live capture.** It starts a throwaway SSH listener on `127.0.0.1`, connects
   to it with every client it finds (the `ssh` command, Paramiko and AsyncSSH
   in the running Python, PuTTY `plink`, Dropbear `dbclient`), and records
   exactly what each one sends.

```bash
python3 ssh/ssh_client_check.py                         # writes <hostname>_ssh_clients.json
python3 ssh/ssh_client_check.py --html                  # plus an HTML report for this machine
python3 ssh/ssh_client_check.py --hosts bastion,git01   # extra host names to evaluate
python3 ssh/ssh_client_check.py report 'results/*_ssh_clients.json' -o ssh_clients.html
```

| Option | Description |
|---|---|
| `--hosts a,b` | Extra host names for `ssh -G` |
| `-o` | JSON output path (default `<hostname>_ssh_clients.json`) |
| `--html [path]` | Also write a single-machine HTML report |
| `--no-live` | Skip the loopback live capture |
| `report FILES -o OUT` | Merge many machines' JSON files into one report |

**Rating.** Clients are rated on the algorithm they list **first**. A client
that supports sntrup761 or ML-KEM *after* `curve25519-sha256` is **Not ready**,
because it gets classical sessions even with PQ-ready servers. The report gives
the exact `KexAlgorithms` line that fixes it.

**Python libraries.** The live test only sees libraries installed for the
Python interpreter running the script. Run it with each interpreter that
matters (e.g. the Ansible controller's venv), or use the collector.

### 5.3 SSH client collector (`ssh/ssh_pqc_collector.py`)

**What it does.** Acts as an SSH server up to the algorithm exchange, records
what each connecting client offers, then sends a disconnect message telling
the user their result:

```
Received disconnect from 10.0.0.5 port 2222:11: PQC collector: recorded OpenSSH_8.9p1 ... - prefers curve25519-sha256 -> Not ready.
```

No keys exist and nobody can log in. Use it for anything you can't run a
script on: network-management tools, Java/Go/.NET applications, appliances, CI
jobs, PuTTY/WinSCP on locked-down desktops.

```bash
python3 ssh/ssh_pqc_collector.py --listen 10.0.0.5:2222 --names targets/assets.csv
# from each client:  ssh -p 2222 test@10.0.0.5
python3 ssh/ssh_pqc_collector.py --report-only          # rebuild the report from the log
```

| Option | Default | Description |
|---|---|---|
| `--listen` | `0.0.0.0:2222` | Address and port |
| `--log` | `ssh_clients_observed.jsonl` | Capture log (appended). Feed it to `pqc_report.py` |
| `-o` | `ssh_clients_observed_report.html` | Report, rewritten as captures arrive |
| `--names` | | CSV `ip,name` to label sources |
| `--resolve` | | Reverse DNS for sources without a `--names` entry |
| `--duration` | | Stop after N seconds |
| `--report-only` | | Rebuild the report and exit |

It needs `ssh_client_check.py` in the same folder. Rows are one per distinct
(source address, client software, algorithm lists), with a count of how often
each was seen.

### 5.4 TLS service scanner (`tls/tls_pqc_scan.py`)

**What it does.** For each HTTPS site or TLS service it sends hand-built TLS 1.3
ClientHello messages and reads only the server's first reply:

1. **Modern-client negotiation.** Offers `X25519MLKEM768` and `X25519` with key
   shares, as current browsers and OpenSSL 3.5+ do, and records the group the
   server picks. *This decides the status.*
2. **PQ group inventory.** Every PQ group accepted: `X25519MLKEM768`,
   `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, pure `MLKEM512/768/1024`, and the
   obsolete `X25519Kyber768Draft00`.
3. **Protocol versions.** TLS 1.3, 1.2, 1.1, 1.0. 1.0 and 1.1 are high-severity findings.
4. **Certificate and identity.** Key type and size, signature algorithm, expiry,
   trust against this machine's CA store, plus the HTTP `Server` header and HSTS
   for HTTPS, or the service banner (e.g. `ESMTP Postfix`, `Dovecot ready`) for
   other protocols.

It also detects middleboxes that reject large PQ ClientHellos. Real browsers
hit the same failure.

**Server identification and fix guides.**

The scanner works out what terminates TLS on each address and writes a fix guide for it.

**What it looks at:**
- **Always (passive):** the service banner or HTTP `Server` header, the other response headers and cookies
  from the existing `HEAD /` request (CDN and load-balancer markers such as `cf-ray`, `x-amz-cf-id`,
  `x-azure-ref`, `AWSALB` and `BIGipServer` cookies), and the certificate issuer.
- **Unless `--passive`:** two extra probes per target. One is a `GET` for a page that doesn't exist
  (`/pqc-scan-<random>.html`), because default error pages often name the product even when the header
  is hidden; it shows up as a 404 in the server's access log. The other is one TLS 1.3 ClientHello
  offering only `x448`/`ffdhe` groups, which OpenSSL and Java accept and BoringSSL, AWS-LC, Go and
  Windows Schannel don't.

**What it reports:** product and version, TLS library and version where visible (e.g. Apache with
`ServerTokens Full` shows `OpenSSL/3.0.13`), the OS and, for common distribution packages, the release
(e.g. nginx 1.24.0 on Ubuntu is the 24.04 package, which uses OpenSSL 3.0). When a CDN or load balancer
is in front, it's named as the terminator and the origin behind it is listed separately. Each row's
details list the evidence and a confidence level.

**The fix guide** has the steps (what to upgrade, if anything), the exact configuration lines for that
product, an `openssl s_client ... -groups X25519MLKEM768` command to check the result, and caveats.
Guides cover nginx, Apache, HAProxy, IIS/Exchange/RDP (Windows Schannel), Caddy, Traefik, Go, Envoy,
Tomcat/Jetty (Java), Postfix, Dovecot, Exim, PostgreSQL, MySQL/MariaDB, AWS load balancers, F5 BIG-IP,
Cloudflare, CloudFront, Akamai, Fastly, Azure Front Door, Azure App Service and Google Cloud load
balancers. Unidentified servers get general guidance.

**Protocols and STARTTLS.** Besides HTTPS it performs the plaintext "upgrade to TLS" step for:

| Scheme | Default port | TLS starts with |
|---|---|---|
| `https`, `tls` | 443 | Direct TLS |
| `smtp`, `submission` | 25, 587 | `EHLO` + `STARTTLS` |
| `smtps` | 465 | Direct TLS |
| `imap` / `imaps` | 143 / 993 | `STARTTLS` / direct |
| `pop3` / `pop3s` | 110 / 995 | `STLS` / direct |
| `ftp` / `ftps` | 21 / 990 | `AUTH TLS` / direct |
| `ldap` / `ldaps` | 389 / 636 | LDAP StartTLS extended operation / direct |
| `postgres` | 5432 | PostgreSQL `SSLRequest` |
| `mysql` | 3306 | MySQL/MariaDB SSL capability handshake |
| `xmpp` | 5222 | XMPP `<starttls/>` (uses the SNI/host as the XMPP domain) |
| `rdp` | 3389 | RDP X.224 negotiation (TLS / CredSSP) |

The protocol comes from, in order: `--protocol`, a CSV `protocol` column, the
URL scheme (`smtp://mail.example.com`), or the port number (25 → smtp, 389 →
ldap, 3389 → rdp...). Unknown ports default to HTTPS.

A service that answers but offers **no TLS at all** (no STARTTLS, or RDP with
legacy "Standard RDP Security") is rated **Not ready** with a high-severity
"No TLS" finding: its traffic is currently plaintext.

```bash
python3 tls/tls_pqc_scan.py www.example.com https://app.example.com:8443/login
python3 tls/tls_pqc_scan.py smtp://mail.example.com:587 imaps://mail.example.com ldap://dc01
python3 tls/tls_pqc_scan.py 10.0.5.10 --sni intranet.example.com
python3 tls/tls_pqc_scan.py 10.0.5.0/28 --protocol rdp
python3 tls/tls_pqc_scan.py sites.csv -o tls_report.html --csv tls.csv --json tls.json
```

| Option | Default | Description |
|---|---|---|
| `-p, --port` | protocol default | Port for targets without one |
| `--protocol` / `--starttls` | from scheme/port | Force a protocol for every target |
| `--sni` | target host name | Server name to send (essential when scanning IPs of name-based sites) |
| `-w, --workers` | 16 | Parallel targets |
| `-t, --timeout` | 6 | Per-connection timeout |
| `--pq-only` | | Skip version, certificate and header checks (faster) |
| `--passive` | | No extra identification probes (no 404 request, no extra ClientHello) |
| `--csv`, `--json` | | Extra outputs |

**What you're measuring:** the TLS terminator that answers on that address.
That's often a CDN, load balancer, reverse proxy or WAF rather than the
application. The identification names it (and the origin behind it when a CDN
or load balancer is in front), and the fix guide is specific to that product.

**Certificates** are informational. Post-quantum (ML-DSA) certificates aren't
available from public CAs yet, so RSA/ECDSA certificates are expected.

### 5.5 TLS client check (`tls/tls_client_check.py`)

**What it does.** Runs on a client machine or application server. It starts a TLS
listener on `127.0.0.1`, connects to it with every HTTPS client it finds, and
records each one's ClientHello: which groups it offers, which it sends key
shares for, and which TLS versions it offers. Clients tested when present:

`curl`, `wget`, `openssl s_client`, Python `ssl` (the interpreter running the
script), Node.js, Java (default `SSLSocketFactory`), Go (a probe built with the
installed toolchain), PowerShell/.NET, and headless Chrome, Chromium, Edge,
Brave and Firefox. Each browser runs with a throwaway profile, so the user's
own browser data is untouched.

```bash
python3 tls/tls_client_check.py --html
python3 tls/tls_client_check.py --no-browsers -o results/$(hostname)_tls_clients.json
python3 tls/tls_client_check.py report 'results/*_tls_clients.json' -o tls_clients.html
```

**Rating.** *PQ ready* = offers an ML-KEM hybrid **and sends a key share for
it**. *Partial* = lists ML-KEM without a key share (it gets PQ only if the
server forces a retry), or offers only the obsolete Kyber draft. *Not ready* =
classical groups only, or no TLS 1.3.

**Why results differ on one machine.** Each runtime brings its own TLS
library. In testing, the system `curl` and `wget` (linked to the OS's OpenSSL
3.0) sent classical shares only, while Python, Node.js and Chrome on the same
machine sent `X25519MLKEM768`. The report shows the library behind each client.

**Go caveat.** Go 1.24+ enables `X25519MLKEM768` by default, but only for
programs whose `go.mod` declares Go 1.24 or later. An older `go` directive, or
`GODEBUG=tlsmlkem=0`, turns it off. The probe matches the installed toolchain.
Existing Go programs may differ, so test those with the collector.

### 5.6 TLS client collector (`tls/tls_pqc_collector.py`)

**What it does.** A small HTTPS endpoint that records the ClientHello of anything
that connects, completes a normal TLS handshake, and serves a page showing the
visitor their own result. `/json` returns the same as JSON. It's the easiest way
to test real browsers, including managed ones, mobile devices and other
people's machines, plus applications and appliances that make TLS connections.

```bash
python3 tls/tls_pqc_collector.py                                 # 0.0.0.0:8443, self-signed certificate
python3 tls/tls_pqc_collector.py --cert site.pem --key site.key  # internal-CA cert: no browser warning
python3 tls/tls_pqc_collector.py --names targets/assets.csv --duration 7200
python3 tls/tls_pqc_collector.py --capture-only                  # record and close, no TLS/HTTP
```

| Option | Default | Description |
|---|---|---|
| `--listen` | `0.0.0.0:8443` | Address and port |
| `--cert`, `--key` | generated | Certificate to serve |
| `--capture-only` | | Record ClientHellos, then close |
| `--state-dir` | `.pqc-tls-collector` | Where the generated certificate and **private key** live |
| `--log`, `-o`, `--names`, `--resolve`, `--duration`, `--report-only` | | As for the SSH collector |

- The ClientHello is recorded **before** any certificate warning, so even users who don't click through are captured. Clicking through adds the browser's User-Agent to the report.
- Rows are grouped by source address and identical ClientHello. Client names come from the User-Agent where available.
- It needs `tls_client_check.py` in the same folder, and the `openssl` command to generate its certificate. Without it, use `--cert/--key` or `--capture-only`.

### 5.7 IKEv2 VPN scanner (`ipsec/ikev2_pqc_scan.py`)

**What it does.** Sends crafted `IKE_SA_INIT` requests over UDP and reads each
gateway's choice. Probes:

- **Modern initiator** (decides the status): Curve25519/ECP/MODP plus ML-KEM-768/1024/512 or *none* as an optional RFC 9370 additional key exchange.
- **ML-KEM inventory:** each ML-KEM as a mandatory additional exchange, and as the main exchange.
- **Weak options:** DH groups 1/2/5 (high) and 22–24 (low), 3DES/DES and MD5 (high), SHA-1 (low).
- **IKEv1:** an IKEv1 Main Mode offer. *Accepted* is a high finding. A *rejection* is only a note.
- **PPK (RFC 8784)** support and **vendor IDs.**

```bash
python3 ipsec/ikev2_pqc_scan.py vpn.example.com 203.0.113.11:4500
python3 ipsec/ikev2_pqc_scan.py gateways.txt --json results/ike.json --csv ike.csv
python3 ipsec/ikev2_pqc_scan.py vpn.example.com --full --workers 1     # full DH group list
```

| Option | Default | Description |
|---|---|---|
| `-p, --port` | 500 | UDP port. 4500 adds NAT-T framing automatically |
| `-w, --workers` | 8 | Gateways in parallel |
| `-t, --timeout` / `-r, --retries` | 3 / 1 | Reply wait and resends |
| `--delay` | 0.2 | Seconds between probes to one gateway |
| `--backoff` | 35 | Wait when a gateway starts dropping probes (0 = off) |
| `--full` | | List every classical DH group (more probes) |
| `--no-weak`, `--no-ikev1` | | Skip those probes |

**Ratings.** *PQ ready* = ML-KEM negotiated by the modern initiator.
*Partial* = ML-KEM accepted only when insisted on. *Not ready* = classical
only, or IKEv1 only. *Unassessed* = no answer, or every proposal rejected
(typically gateways that only talk to known peers). PPK support is shown but
doesn't change the status, because whether a PPK is configured for a given
peer isn't visible from outside.

**Gateway rate limits.** Each *accepted* probe leaves a half-open IKE SA for
about 30 seconds, and gateways cap half-open SAs per peer (strongSwan's default
is 5). The scanner keeps accepted probes few (the full group list is opt-in),
paces probes, and backs off and retries when a responsive gateway goes quiet.
Affected results are flagged. Several gateways served by **one** IKE daemon
share that budget, so scan them with `--workers 1`.

**Not covered:** IKE authentication (certificates/PSK/EAP), WireGuard (silent
to unauthenticated packets), OpenVPN over UDP. SSL VPN portals are HTTPS, so
use the TLS scanner for those.

### 5.8 Combined report and CBOM (`pqc_report.py`)

**What it does.** Reads the output of every tool, recognising each file type
automatically, and produces:

- **An executive summary (HTML):** the headline readiness figure, readiness per category (SSH servers, SSH clients, TLS services, TLS clients, VPN gateways), risk highlights, and the **top remediation actions**. Actions are grouped as *Critical* (plaintext), *PQ migration* and *Hygiene*, then ranked by severity and by how many assets each fixes. Near-identical advice for different products is merged.
- **Per-category tables** with findings and fixes for every asset.
- **A key-exchange inventory:** each algorithm, whether it's post-quantum or quantum-vulnerable, how many assets offer it, and how many use it.
- **A certificate inventory**, for planning the later move to post-quantum signatures.
- **A CycloneDX 1.6 CBOM** (`--cbom`): every algorithm (with primitive, parameter set, classical security level and NIST quantum security category), every certificate, and every protocol endpoint, with dependencies linking them. It validates against the official CycloneDX 1.6 schema.
- **A CSV** (`--csv`) with one row per asset.

```bash
python3 pqc_report.py results/ --org "Example Corp" -o summary.html --cbom cbom.json --csv assets.csv
```

**Inputs recognised:** `--json` output of the three scanners, the client
checks' `*_ssh_clients.json` / `*_tls_clients.json`, and the collectors'
`*.jsonl` logs. Unrecognised files are skipped with a message, so pointing it
at a whole results folder is safe.

---

## 6. Reading the results

### 6.1 Report layout

Every HTML report has summary tiles (click one to filter), a search box, and a
sortable table. Click a row for:

- **Findings:** what was observed, PQ status first, then high and low legacy findings.
- **Recommended actions:** specific to the detected software and version where possible.
- **Details:** full algorithm lists. PQ algorithms are green, high-severity ones red, low-severity ones dashed amber. Hover over a highlighted algorithm to see why it was flagged.

### 6.2 Common patterns and what they mean

| You see | Meaning | Usual fix |
|---|---|---|
| SSH server **Partial**, OpenSSH 9.0–9.8 | sntrup761 hybrid only | Upgrade to OpenSSH 9.9+ (10.0+ for ML-KEM by default) |
| SSH server **Not ready**, OpenSSH ≥ 9.9 | A `KexAlgorithms` override (hardening guide, crypto policy) leaves PQ out | Add `mlkem768x25519-sha256` to the front of the list |
| SSH client **Not ready** but "supports sntrup761" | e.g. OpenSSH 8.5–8.9: PQ is in the list but not first | Put the PQ algorithm first (the report gives the line), then upgrade |
| TLS service **Partial**, "server prefers classical" | ML-KEM enabled but lower in the server's group preference | Put `X25519MLKEM768` first |
| TLS service **Not ready** on Postfix/Dovecot/PostgreSQL/OpenLDAP | Linked to an OpenSSL older than 3.5 | Upgrade OpenSSL / the OS. In testing, an unmodified Dovecot became **PQ ready** just by running on OpenSSL 3.5 |
| TLS service **Not ready** with a **No TLS** finding | Plaintext protocol (no STARTTLS) | Enable and require TLS. This is the most urgent kind of finding |
| "Server rejected the modern ClientHello… the PQ key share itself causes the failure" | A middlebox or old stack can't handle large ClientHellos | Fix or upgrade the device: real browsers will fail the same way |
| TLS client **Not ready** for curl/wget but **PQ ready** for browsers | System OpenSSL < 3.5 | OS upgrade, or tools built against OpenSSL 3.5+ |
| IKE **Partial** "accepts ML-KEM when insisted" | ML-KEM configured as optional, with classical preferred | Make the ML-KEM additional key exchange preferred or mandatory |
| IKE **Unassessed**, "rejected every proposal" | Gateway only talks to known peers | Scan from an allowed peer address, or review its configuration directly |

### 6.3 Pairing servers and clients

The question clients care about is "which of our connections are actually
protected?" Use the combined report: a connection between a **PQ ready**
server and a **PQ ready** client uses ML-KEM. Any other pairing generally
doesn't. A PQ-ready SSH server used mostly by Not-ready clients protects
nothing in practice, so prioritise accordingly.

---

## 7. Remediation playbook

This section gives general guidance. Always check the vendor's current
documentation for the exact version you run.

### 7.1 OpenSSH

- **ML-KEM needs OpenSSH 9.9+.** From 10.0, `mlkem768x25519-sha256` is the default first choice on both client and server.
- **Distribution packages:** Ubuntu 24.04 ships 9.6 and Debian 12 ships 9.2 (sntrup761 only). Ubuntu 25.10/26.04 and Debian 13 ship 10.x. RHEL 10.1+ uses ML-KEM for SSH by default.
- **Windows:** the OpenSSH for Windows builds before 10.0 have no PQ key exchange; Win32-OpenSSH 10.0 adds both hybrids.
- **Check the effective configuration**, not just the main file. Servers: `sshd -T | grep -i kexalgorithms`. Clients: `ssh -G <host> | grep -i kexalgorithms`.
- **Look for overrides** in `sshd_config.d/` and `ssh_config.d/` drop-ins, and in system crypto policies (RHEL/Fedora `update-crypto-policies`).
- **Older clients that can't be upgraded yet** (8.5–8.9): put `sntrup761x25519-sha512@openssh.com` first. The client check prints the exact line.
- **Hygiene:** remove high-severity algorithms first. Low-severity ones (`hmac-sha1`, `umac-64`) are still in OpenSSH's defaults and can wait.

### 7.2 TLS services built on OpenSSL

Postfix, Dovecot, Exim, OpenLDAP, PostgreSQL, MySQL/MariaDB, nginx, Apache,
HAProxy and most Linux services get TLS from the system OpenSSL.
**OpenSSL 3.5+ offers and prefers `X25519MLKEM768` by default.** So the fix is usually:

1. Move to an OS or build that ships OpenSSL 3.5+.
2. Check that the service doesn't pin a classical-only group list. The setting
   is named differently per product: Postfix `tls_eecdh_auto_curves`, Dovecot
   `ssl_curve_list`, Exim `tls_eccurve`, nginx `ssl_ecdh_curve`, Apache
   `SSLOpenSSLConfCmd Groups`, HAProxy `ssl-default-bind-curves`, PostgreSQL 18+
   `ssl_groups`. Either leave it at the library default or put `X25519MLKEM768` first.
   Old hardening guides often pin a classical-only list, which silently turns PQ off.

Which releases ship OpenSSL 3.5: Debian 13 (trixie), Ubuntu 26.04 LTS, RHEL 10.1+
(on by default; RHEL 9.7+ can opt in with `update-crypto-policies --set DEFAULT:PQ`).
Debian 12 and Ubuntu 22.04/24.04 ship OpenSSL 3.0, which has no ML-KEM.
3. Re-scan to confirm.

Daemons that sanitise their environment (Dovecot did in testing) ignore
`LD_LIBRARY_PATH` tricks. Test with the real deployment method, not a manual
start.

### 7.3 Other TLS stacks

- **CDNs and cloud load balancers:** usually a policy or setting. AWS ALB/NLB: a security policy with `PQ` in the name (e.g. `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`). Azure Front Door: a TLS key exchange policy with hybrid PQ groups. F5 BIG-IP 17.5.1+: add `X25519MLKEM768` to the client SSL profile's DH groups. Re-scan the public endpoint afterwards; the CDN-to-origin leg is a separate connection.
- **Go services:** build with Go 1.24+ and a `go.mod` declaring 1.24+.
- **Java:** JDK 27+ offers `X25519MLKEM768` by default; earlier JDKs have no hybrid ML-KEM in TLS, so use Tomcat's OpenSSL connector on OpenSSL 3.5+ or terminate TLS in front.
- **Windows (IIS, Exchange, RDP, AD LDAPS):** Windows Server 2025 with the 14 July 2026 update (KB5099536) or later has hybrid ML-KEM in Schannel, switched off by default. Turn it on with `Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0` (or the ECC Curve Order Group Policy). Server 2022 has TLS 1.3 but no ML-KEM; older servers have neither, so put a PQ-capable reverse proxy in front.
- **Other appliances:** check the vendor's current PQC guidance. A PQ-capable reverse proxy or gateway in front can protect traffic in the meantime.

### 7.4 IKEv2 VPNs

- **strongSwan 6.0+:** add an ML-KEM additional key exchange to the IKE proposals, e.g. `aes256gcm16-prfsha384-x25519-ke1_mlkem768`. Listing `ke1_none` before it makes ML-KEM optional and *not preferred*. That's the **Partial** case.
- **Commercial gateways:** check for "RFC 9370 / multiple key exchanges / ML-KEM" support in current releases. Where it isn't available yet, **RFC 8784 PPK** gives quantum resistance for peers with a configured PPK.
- **Disable IKEv1** and remove weak groups and algorithms (MODP-1024/1536, 3DES, MD5).

### 7.5 Clients and fleets

- Upgrade OS images and runtimes (OpenSSL 3.5+, OpenSSH 9.9+/10.x, current browsers).
- Check automation libraries: recent Paramiko releases prefer ML-KEM, older ones have none. Pin minimum versions in requirements files.
- Re-run the client checks after rollouts, and keep the JSON files to show progress over time.

---

## 8. Running a full assessment

A complete engagement, start to finish:

```bash
E=~/engagements/examplecorp; T=$E/targets; R=$E/results; mkdir -p $R $E/reports

# 1. Servers (from inside the network; repeat from outside for internet-facing assets)
python3 ssh/ssh_pqc_scan.py   $T/ssh_hosts.txt  --json $R/ssh_servers.json -o $E/reports/ssh_servers.html
python3 tls/tls_pqc_scan.py   $T/services.csv   --json $R/tls_services.json -o $E/reports/tls_services.html
python3 ipsec/ikev2_pqc_scan.py $T/gateways.txt --json $R/ike.json -o $E/reports/ike.html

# 2. Clients you manage: run on each machine, collect the JSON files into $R
python3 ssh/ssh_client_check.py -o $R/$(hostname)_ssh_clients.json
python3 tls/tls_client_check.py -o $R/$(hostname)_tls_clients.json

# 3. Clients you don't manage: run the collectors for a few days
python3 ssh/ssh_pqc_collector.py --listen 10.0.0.5:2222 --log $R/ssh_observed.jsonl --names $T/assets.csv
python3 tls/tls_pqc_collector.py --listen 10.0.0.5:8443 --log $R/tls_observed.jsonl --names $T/assets.csv

# 4. One report and CBOM
python3 pqc_report.py $R --org "Example Corp" -o $E/reports/summary.html --cbom $E/reports/cbom.json --csv $E/reports/assets.csv
```

### 8.1 Pushing the client checks with Ansible

Both client checks are single files with no dependencies:

```yaml
- hosts: workstations:jumphosts:ci_runners
  gather_facts: false
  tasks:
    - name: SSH client check
      ansible.builtin.script: ../ssh/ssh_client_check.py -q -o /tmp/{{ inventory_hostname }}_ssh_clients.json
      args: { executable: python3 }
      ignore_errors: true            # exit code 2 just means "not everything is PQ ready"

    - name: TLS client check
      ansible.builtin.script: ../tls/tls_client_check.py -q --no-browsers -o /tmp/{{ inventory_hostname }}_tls_clients.json
      args: { executable: python3 }
      ignore_errors: true

    - name: Fetch results
      ansible.builtin.fetch:
        src: "/tmp/{{ inventory_hostname }}_{{ item }}.json"
        dest: results/
        flat: true
      loop: [ssh_clients, tls_clients]
```

(`--no-browsers` avoids launching browsers on servers. Leave it off for workstations.)

### 8.2 Recurring checks

Every scanner and client check exits with code **2** when anything is Partial
or Not ready. Use that to fail a CI job or alert from a scheduled run, and keep
dated result folders to show progress.

### 8.3 What to hand the client

- `summary.html`: the executive summary and action list (prints cleanly to PDF from a browser).
- The per-tool HTML reports, as technical evidence.
- `cbom.json`: the CycloneDX 1.6 CBOM, for their inventory or risk tooling.
- `assets.csv`: for tracking remediation in a spreadsheet or ticketing system.

---

## 9. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Everything **Unreachable** | Firewall, wrong port, or scanning from the wrong network. Try `nc -vz host port` |
| SSH: some hosts fail during a big scan | sshd `MaxStartups` dropping bursts of connections. The default retries usually cover it. Lower `-w` for many targets behind one sshd |
| TLS: name-based sites show the wrong certificate | Scanning by IP without SNI. Add `--sni name`, or use host names |
| TLS: every site looks identical | A TLS-inspecting proxy or firewall is answering. Scan from a network path without inspection |
| TLS: "TLS handshake refused: handshake_failure" | Server only accepts ciphers/curves the scanner doesn't offer, or requires client certificates |
| STARTTLS: "unexpected greeting" | Wrong protocol for the port. Set the scheme or `--protocol` |
| IKE: **Unassessed**, no response | UDP 500 filtered, no IKE service, or a gateway that ignores unknown peers. Check with the network team |
| IKE: "dropping probes part-way" note | Per-peer half-open limit. Re-run that gateway with `--workers 1 --delay 10` |
| Client check: a client is missing | It isn't on `PATH`, or the Python library isn't installed for the interpreter running the script |
| Client check: "client did not connect" | A proxy setting caught `127.0.0.1` (add it to `NO_PROXY`), or the tool failed to start |
| TLS client check: Java/Go slow | First run compiles a small probe (Go `go run`, Java source launch). It's fine |
| Collector: nothing arrives | Host firewall (Windows may prompt), wrong interface in `--listen`, or clients can't route to it |
| `pqc_report.py` skips a file | It isn't output from these tools (e.g. an HTML report, or the CSV instead of `--json`) |

---

## 10. What the tools send, and what they leave in logs

Tell the client's SOC before scanning. Typical traces:

| Tool | Traffic | What the target typically logs |
|---|---|---|
| SSH scanner | One TCP connection per host (plus retries), banner + KEXINIT, then close | sshd: "Connection closed by … [preauth]" or a kex-negotiation message |
| TLS scanner | About 6–10 short connections per target (each probe, version tests, one certificate fetch, one `HEAD /` for HTTPS) | Web servers: TLS handshake errors and one `HEAD /` request with user agent `tls_pqc_scan/<version>`. Mail/LDAP/DB: a few connections that disconnect after STARTTLS |
| IKE scanner | About 10–40 UDP `IKE_SA_INIT` packets per gateway, plus one IKEv1 packet | "received proposals unacceptable", NO_PROPOSAL_CHOSEN, half-open SA timeouts |
| Collectors | Inbound only | n/a. They only log what connects to them |
| Client checks | Loopback only. Browsers run headless with throwaway profiles | n/a |

Nothing authenticates, nothing is written to targets, and no exploits are
attempted.

---

## 11. Validation status and field-test checklist

### 11.1 Tested in the lab

| Area | Tested against |
|---|---|
| SSH servers | OpenSSH 9.6 (default, and hardened with weak algorithms), simulated OpenSSH 10 with ML-KEM, closed ports, DNS failures, a 254-target scan |
| SSH clients | OpenSSH 9.6 (default and reordered), Paramiko 3.4.0 (no PQ) and 5.1.0 (ML-KEM first), AsyncSSH 2.24, PuTTY plink 0.81, non-SSH connections |
| TLS / HTTPS | OpenSSL 3.5 `s_server` (default; classical-preferred; all ML-KEM variants), OpenSSL 3.0, Go 1.24 `net/http`, a TLS 1.0-only server with an RSA-1024 certificate |
| STARTTLS | Postfix (SMTP), Dovecot (IMAP, POP3, IMAPS, POP3S), OpenLDAP, vsftpd, PostgreSQL 16, MariaDB 10.11, xrdp (RDP), a plaintext-only SMTP server, and Dovecot on OpenSSL 3.5 (PQ ready) |
| TLS clients | curl, wget, `openssl s_client` (3.0 and 3.5), Python 3.10/3.13, Node.js 22, Java 21, Go 1.24, headless Chrome |
| IKEv2 | strongSwan 6.0.3 with ML-KEM required, ML-KEM optional, classical-only with weak algorithms and IKEv1, PPK. Cookies, INVALID_KE retries, NAT-T port 4500, and per-peer rate limiting with backoff |
| CBOM | Validated against the official CycloneDX 1.6 JSON schema |

### 11.2 Not yet validated against real-world products

The protocol handling follows the RFCs, but these haven't been tested yet.
Treat their first results with care and report anything odd:

- Commercial VPN gateways: Cisco, Palo Alto, Fortinet, Juniper, Check Point, Windows RRAS/Always On VPN, Libreswan.
- Windows Schannel servers: IIS, Exchange SMTP, AD LDAPS/StartTLS, Windows RDP.
- XMPP servers.
- Exim and Microsoft SMTP STARTTLS variations.
- Major CDNs and cloud load balancers, scanned from a network without TLS inspection.
- macOS and Windows client checks, PowerShell/.NET, Firefox/Edge/Brave headless runs.

### 11.3 Field-test checklist

For each item, note the command, what you expected, what the report said, and
anything that looks wrong.

1. **SSH:** scan your own servers. Compare each result with `sshd -T | grep kexalgorithms` on the host.
2. **SSH clients:** run `ssh_client_check.py --html` on the Ubuntu 22.04 laptop. Expect the default row to be **Partial** (sntrup761 first, thanks to your `Host *` override) and your config file listed as the source.
3. **HTTPS:** scan a few well-known sites (e.g. a Cloudflare-fronted site, GitHub, a site on plain nginx). Cross-check with `openssl s_client -groups X25519MLKEM768 -connect host:443` from an OpenSSL 3.5+ machine where available.
4. **Mail / LDAP / DB:** scan any real mail server, directory or database you're allowed to (`smtp://`, `imap://`, `ldap://`, `postgres://`). Check that banners and certificates match what you know.
5. **RDP:** scan a Windows host on 3389 (`rdp://host`). Expect TLS 1.2/1.3 and a classical group.
6. **TLS clients:** run `tls_client_check.py --html` on the laptop and on any Windows/macOS machine. Compare the browsers' results with the collector's result page in the same browser.
7. **Collectors:** run both collectors on the laptop. Connect from another machine (`ssh -p 2222 test@laptop`, and a browser to `https://laptop:8443/`) and from a phone.
8. **VPN:** scan any IKEv2 gateway you're permitted to test (home router or firewall VPN, a lab strongSwan/Libreswan). Note the vendor IDs and whether the result is Unassessed.
9. **Combined report:** put all the JSON/JSONL files in one folder, run `pqc_report.py`, and check that the headline numbers match the individual reports.

---

## 12. Glossary

| Term | Meaning |
|---|---|
| **CBOM** | Cryptographic Bill of Materials: an inventory of cryptographic assets. CycloneDX 1.6 defines the format used here |
| **CRQC** | Cryptographically relevant quantum computer: one able to break RSA/ECC |
| **Harvest now, decrypt later** | Recording encrypted traffic today to decrypt it once a CRQC exists |
| **Hybrid key exchange** | Classical and post-quantum key exchange combined, so the connection is safe if either holds |
| **KEM** | Key encapsulation mechanism: how ML-KEM establishes a shared secret |
| **KEXINIT** | The SSH message listing each side's supported algorithms, sent before authentication |
| **Key share** | In TLS 1.3, the public key a client sends up front for the groups it most wants to use |
| **HelloRetryRequest** | A TLS 1.3 server's request for a key share in a different group (costs a round trip) |
| **ML-KEM** | Module-Lattice-based KEM, the NIST post-quantum standard (FIPS 203). Parameter sets 512/768/1024 |
| **ML-DSA** | Module-Lattice-based Digital Signature Algorithm (FIPS 204), the future replacement for RSA/ECDSA signatures |
| **NIST security category** | 1–5 scale of post-quantum strength. 0 = broken by a quantum computer. ML-KEM-512/768/1024 are categories 1/3/5 |
| **PPK** | Post-quantum preshared key (RFC 8784), an interim PQ option for IKEv2 |
| **RFC 9370** | Multiple key exchanges in IKEv2, the mechanism IKEv2 uses to add ML-KEM |
| **SNI** | Server Name Indication: the host name a TLS client sends so the server can choose the right site/certificate |
| **sntrup761** | Streamlined NTRU Prime, used in OpenSSH's earlier PQ hybrid. Quantum-resistant, but not a NIST standard |
| **STARTTLS** | Upgrading a plaintext protocol connection (SMTP, IMAP, LDAP...) to TLS |
