# TLS post-quantum readiness tools (HTTPS, mail, LDAP, databases, RDP)

For HTTPS, post-quantum protection today means **hybrid ML-KEM key exchange in
TLS 1.3**: the `X25519MLKEM768` group, which current Chrome, Edge, Firefox,
OpenSSL 3.5+, Go 1.24+ and major CDNs use. As with SSH, a connection only gets it
when both the client and the server support it, so there are tools for both sides:

| Tool | Answers | Runs on |
|---|---|---|
| [`tls_pqc_scan.py`](#server-scanner-tls_pqc_scanpy) | Do my **sites and TLS services** (HTTPS, SMTP, IMAP, LDAP, PostgreSQL, RDP…) negotiate PQ key exchange? | Any machine that can reach them |
| [`tls_client_check.py`](#local-client-check-tls_client_checkpy) | Do the HTTPS **clients on this machine** offer it? | Each client machine or app server |
| [`tls_pqc_collector.py`](#client-collector-tls_pqc_collectorpy) | What do **browsers, apps and devices** offer? | One machine that clients connect to |

All three need only Python 3.8+ and its standard library. They work even when the
local OpenSSL has no ML-KEM support, because they build and parse the TLS
handshake messages themselves.

## Ratings

| Status | Server (scanner) | Client (check / collector) |
|---|---|---|
| **PQ ready** | A browser offering `X25519MLKEM768` + `X25519` gets a hybrid ML-KEM group | Offers a hybrid ML-KEM group **and sends a key share for it** |
| **Partial** | Supports ML-KEM but prefers classical groups, or only supports the obsolete pre-standard `X25519Kyber768Draft00` | Lists ML-KEM without a key share (PQ only if the server insists), or only the Kyber draft |
| **Not ready** | No PQ groups, or no TLS 1.3 | Classical groups only, or no TLS 1.3 |

Certificates are reported for information only. Post-quantum (ML-DSA)
certificates aren't available in the public WebPKI yet, so classical RSA/ECDSA
certificates are expected and don't affect the status.

---

## Server scanner: `tls_pqc_scan.py`

```bash
python3 tls_pqc_scan.py www.example.com
python3 tls_pqc_scan.py https://app.example.com:8443/login   # URLs are fine
python3 tls_pqc_scan.py sites.txt -o tls_report.html --csv tls_results.csv
python3 tls_pqc_scan.py 10.0.5.10 --sni intranet.example.com  # scan by IP, send a host name
python3 tls_pqc_scan.py 10.0.5.0/28 --pq-only                 # just the PQ checks, faster
python3 tls_pqc_scan.py smtp://mail.example.com:587 ldap://dc01   # STARTTLS services
python3 tls_pqc_scan.py sites.txt --passive                   # identify servers without extra probes
```

For each target it runs several short probes. It sends a ClientHello, reads the
server's first reply and closes the connection:

1. **Browser-like negotiation.** It offers `X25519MLKEM768` and `X25519` with key
   shares, as current browsers do, and records the group the server picks. This
   decides the status.
2. **PQ group inventory.** It finds every PQ group the server accepts:
   `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, pure `MLKEM512/768/1024`,
   and the obsolete `X25519Kyber768Draft00`.
3. **Protocol versions.** TLS 1.3, 1.2, 1.1 and 1.0. TLS 1.0/1.1 count as high-severity findings.
4. **Certificate and headers.** Key type and size, signature algorithm, expiry,
   trust (against this machine's CA store), the `Server` header and HSTS. These
   come from one normal HTTPS request (`HEAD /`).

It also notices when something in the path (a WAF, load balancer or old
middlebox) rejects ClientHellos carrying a large PQ key share. Real browsers
hit the same failure.

### Server identification and fix guides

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

### Other TLS protocols (STARTTLS)

Besides HTTPS, the scanner performs the plaintext "upgrade to TLS" step of:

| Scheme | Default port | How TLS starts |
|---|---|---|
| `smtp`, `submission` / `smtps` | 25, 587 / 465 | `EHLO` + `STARTTLS` / direct |
| `imap` / `imaps` | 143 / 993 | `STARTTLS` / direct |
| `pop3` / `pop3s` | 110 / 995 | `STLS` / direct |
| `ftp` / `ftps` | 21 / 990 | `AUTH TLS` / direct |
| `ldap` / `ldaps` | 389 / 636 | LDAP StartTLS extended operation / direct |
| `postgres` | 5432 | PostgreSQL `SSLRequest` |
| `mysql` | 3306 | MySQL/MariaDB SSL handshake |
| `xmpp` | 5222 | XMPP `<starttls/>` |
| `rdp` | 3389 | RDP negotiation (TLS / CredSSP) |

The protocol comes from `--protocol`, a CSV `protocol` column, the URL scheme
(`smtp://mail.example.com:587`, `ldap://dc01`) or the port number. A service
that answers but offers **no TLS at all** is rated Not ready with a
high-severity "No TLS" finding. The report shows each service's banner (e.g.
`ESMTP Postfix`, `Dovecot ready`, `MariaDB`) and gives product-specific advice.

```bash
python3 tls_pqc_scan.py smtp://mail.example.com imaps://mail.example.com ldap://dc01 postgres://db01
python3 tls_pqc_scan.py 10.0.5.0/28 --protocol rdp
```

**Inputs:** hostnames, `host:port`, URLs, IPs, CIDR ranges, `.txt` files (one per
line, `#` comments), and `.csv` files with a `url`/`host`/`hostname`/`ip`/
`address`/`target` column plus optional `port` and `sni` columns.

| Option | Default | Description |
|---|---|---|
| `-o, --output` | `tls_pqc_report.html` | HTML report path |
| `-p, --port` | protocol default | Port for targets that don't specify one |
| `--protocol` | from scheme/port | Force a protocol (`smtp`, `imap`, `ldap`, `postgres`, `rdp`…) for every target |
| `--sni NAME` | target host name | Server name to send (useful when scanning IPs) |
| `-w, --workers` | `16` | Parallel targets |
| `-t, --timeout` | `6` | Per-connection timeout in seconds |
| `--pq-only` | | Skip version, certificate and header checks |
| `--passive` | | Identify servers only from what the scan already sees: no 404 probe, no extra ClientHello |
| `--csv FILE` / `--json FILE` | | Also write CSV / full JSON results |

Exit code `2` means at least one reachable site is Partial or Not ready.

**What you're actually measuring:** the TLS terminator that answers on that
address. That's often a CDN, load balancer, reverse proxy or WAF rather than the
application server. The identification above names it, and lists the origin
separately when a CDN or load balancer is in front.

---

## Local client check: `tls_client_check.py`

Run it **on each client machine or app server**. It's a single file with no network
access needed. It starts a TLS listener on `127.0.0.1`, connects to it with every
HTTPS client it finds, and records what each one offers:

`curl`, `wget`, `openssl s_client`, Python's `ssl` module, Node.js, Java, Go,
PowerShell/.NET, and headless Chrome, Chromium, Edge, Brave and Firefox (each
with a throwaway profile).

```bash
python3 tls_client_check.py                    # writes <hostname>_tls_clients.json
python3 tls_client_check.py --html             # ...plus an HTML report for this machine
python3 tls_client_check.py --no-browsers      # don't launch browsers
python3 tls_client_check.py report results/*.json -o tls_clients_report.html   # merge many machines
```

These tools often differ on the same machine. For example, `curl` and `wget`
built against the system's OpenSSL 3.0 send classical key shares only, while a
Python or Node.js runtime that bundles OpenSSL 3.5 sends `X25519MLKEM768`.
The report shows exactly which runtime is behind each one.

Notes:
- **Go:** the probe is built with the installed toolchain. Existing Go programs can
  differ: a `go.mod` with a `go` directive older than 1.24, or `GODEBUG=tlsmlkem=0`,
  turns ML-KEM off.
- **Java:** the check uses the JDK's default `SSLSocketFactory`. Apps that bundle
  their own TLS provider (e.g. BouncyCastle) are best tested with the collector.
- **Browsers:** managed browser policies can change behaviour, e.g. Chrome's
  `PostQuantumKeyAgreementEnabled`. Test managed browsers with the collector.

---

## Client collector: `tls_pqc_collector.py`

An HTTPS endpoint that records the ClientHello of anything that connects, then
serves a page showing the visitor's own result. This is the easiest way to
test real browsers, including managed ones, mobile devices and other people's
machines.

```bash
python3 tls_pqc_collector.py                                   # 0.0.0.0:8443, self-signed certificate
python3 tls_pqc_collector.py --cert site.pem --key site.key    # trusted cert: no browser warning
python3 tls_pqc_collector.py --names assets.csv --duration 7200
python3 tls_pqc_collector.py --report-only
```

Then open `https://<collector-host>:8443/` in each browser, or point any TLS
client at it. `/json` returns the result as JSON, for scripts.

- With the default self-signed certificate, browsers show a warning first. The
  ClientHello is recorded **before** the warning, so the test works even if
  nobody clicks through. Clicking through adds the browser's User-Agent to the
  report. With a certificate from your internal CA, there's no warning at all.
- The certificate is generated with the `openssl` command-line tool and kept in
  `.pqc-tls-collector/`. Without `openssl` (and without `--cert/--key`) the collector
  runs in capture-only mode.
- Each capture goes to `tls_clients_observed.jsonl`, and the report is rewritten
  as captures arrive. Rows are grouped by source address and identical ClientHello.
- It needs `tls_client_check.py` next to it, because it reuses that file's code.
- It opens a listening port: bind it to an internal interface and stop it when
  you're done.

---

## Limitations

- **Key exchange only.** PQ certificates and signatures (ML-DSA) are informational until the WebPKI supports them.
- **HTTP/3 (QUIC)** uses the same TLS 1.3 key exchange, but these tools test TCP-based TLS only.
- **Encrypted Client Hello (ECH):** the scanner doesn't send ECH, and the collector records the outer ClientHello, which carries the same key-exchange groups.
- **Middleboxes:** results reflect the network path from where you run the tool. A proxy or TLS-inspecting firewall in between will answer instead of the real server.
