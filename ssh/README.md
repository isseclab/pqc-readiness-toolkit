# SSH post-quantum readiness tools

A session only uses post-quantum key exchange when **both** ends support it, and
the **client's** preference order decides which algorithm wins. So an SSH
assessment covers both sides:

| Tool | Answers | Runs on |
|---|---|---|
| [`ssh_pqc_scan.py`](#server-scanner-ssh_pqc_scanpy) | Do my **servers** offer PQ key exchange? | Any machine that can reach the servers |
| [`ssh_client_check.py`](#local-client-check-ssh_client_checkpy) | Will the SSH **clients on this machine** use it? | Each client machine (laptop, jump host, CI runner) |
| [`ssh_pqc_collector.py`](#client-collector-ssh_pqc_collectorpy) | What do **arbitrary clients** (apps, devices, libraries) offer? | One machine that clients connect to |

All three need only Python 3.8+ and its standard library. None of them
authenticate or change anything. They read the algorithm lists that SSH
exchanges in the clear before login (`SSH_MSG_KEXINIT`).

## Ratings

| Status | Server (scanner) | Client (check / collector) |
|---|---|---|
| **PQ ready** | Offers an ML-KEM hybrid (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) | Lists an ML-KEM hybrid **first** |
| **Partial** | Offers only `sntrup761x25519-sha512`: quantum-resistant, but not the NIST standard | Lists `sntrup761x25519-sha512` first |
| **Not ready** | Classical key exchange only | Lists a classical algorithm first, **even if it supports PQ further down** |

A client that supports PQ but lists it after `curve25519-sha256` gets classical
sessions even with PQ-ready servers. That's the most common client-side gap, and
it's why clients are rated on their *first* choice.

### Legacy algorithms

Separately from PQ status, every report flags legacy algorithms at two severity levels:

| Severity | Meaning | Examples |
|---|---|---|
| **High** | Broken or practically weak: remove | SHA-1 key exchange (`diffie-hellman-group1/14-sha1`, `group-exchange-sha1`), `ssh-dss`, CBC ciphers, 3DES, RC4, Blowfish, MD5 MACs, `none`, and a missing Terrapin (CVE-2023-48795) strict-kex countermeasure |
| **Low** | Sound today but below best practice: remove when convenient | `hmac-sha1*`, `umac-64*`, `ssh-rsa` (SHA-1 signatures) |

A stock modern OpenSSH typically shows a few **low** findings (`hmac-sha1`,
`umac-64`) because they are still in its default lists. That's expected and not
a misconfiguration. The rules live in `LEGACY_RULES` near the top of each script.

### OpenSSH versions

| Version | PQ key exchange |
|---|---|
| < 8.5 | None |
| 8.5 – 8.9 | Supports `sntrup761x25519-sha512@openssh.com`, but not as the first choice (clients rate *Not ready* unless reconfigured) |
| 9.0 – 9.8 | `sntrup761x25519-sha512` is the default |
| 9.9 | Adds `mlkem768x25519-sha256` |
| ≥ 10.0 | `mlkem768x25519-sha256` is the default |

When a recent version doesn't offer PQ key exchange, a `KexAlgorithms` line
(in `ssh_config`/`sshd_config`, a `.d/` drop-in file, or a system crypto policy)
is overriding the defaults.

---

## Server scanner: `ssh_pqc_scan.py`

Connects to each server, reads its banner and algorithm list, and disconnects.

```bash
python3 ssh_pqc_scan.py web01                          # single host
python3 ssh_pqc_scan.py 10.0.0.5:2222 [2001:db8::1]:22  # host:port, IPv6
python3 ssh_pqc_scan.py hosts.txt -o report.html        # text file
python3 ssh_pqc_scan.py inventory.csv --csv results.csv # CSV file
python3 ssh_pqc_scan.py 10.0.5.0/24 -w 64               # CIDR range (max 4096 addresses)
```

You can mix several targets and files in one run. Duplicates are removed.

- **Text file:** one target per line (`host`, `host:port`, `[ipv6]:port` or a CIDR range). `#` starts a comment.
- **CSV file:** the scanner uses the first column named `host`, `hostname`, `ip`, `address`, `ip_address`, `target`, `fqdn` or `name`, and an optional `port` column. Other columns are ignored.

| Option | Default | Description |
|---|---|---|
| `-o, --output` | `ssh_pqc_report.html` | HTML report path |
| `-p, --port` | `22` | Port for targets that don't specify one |
| `-w, --workers` | `32` | Parallel connections |
| `-t, --timeout` | `5` | Per-host timeout in seconds |
| `-r, --retries` | `2` | Retries for dropped or timed-out connections |
| `--csv FILE` / `--json FILE` | | Also write CSV / full JSON results |
| `-q, --quiet` | | No per-host progress output |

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

**sshd `MaxStartups`:** sshd can drop bursts of simultaneous connections. If many
targets sit behind one sshd (for example a load balancer), lower `--workers`.

---

## Local client check: `ssh_client_check.py`

Run it **on each client machine**. It's a single file, so you can copy it on its
own or push it out with Ansible. It doesn't need network access.

```bash
python3 ssh_client_check.py                         # writes <hostname>_ssh_clients.json
python3 ssh_client_check.py --html                  # ...plus an HTML report for this machine
python3 ssh_client_check.py --hosts bastion,git01   # also evaluate these host names
python3 ssh_client_check.py report results/*.json -o ssh_clients_report.html   # merge many machines
```

What it checks:

1. **OpenSSH configuration.** `ssh -G` prints the algorithm list the client would
   really use after every config file, `Match` block and crypto policy is applied.
   It does this for the defaults, for every concrete host in `~/.ssh/config` and
   for any `--hosts`. Hosts whose settings differ from the default get their own
   row. The report also lists every file and line that sets `KexAlgorithms`.
2. **Live capture.** It starts a throwaway SSH listener on `127.0.0.1` and connects
   to it with every client it finds: the OpenSSH `ssh` command, Paramiko and
   AsyncSSH (in the Python running the script), PuTTY's `plink` and Dropbear's
   `dbclient`. It records exactly what each one sends.

The live capture catches things that version numbers can't. For example, recent
Paramiko releases prefer `mlkem768x25519-sha256`, while older ones offer no PQ at all.

Exit code `2` means at least one client is Partial or Not ready.

**Rolling it out:** run it on each machine (e.g. an Ansible `script` task),
collect the `*_ssh_clients.json` files in one folder, then run the `report`
subcommand once to get a single fleet-wide report.

---

## Client collector: `ssh_pqc_collector.py`

A throwaway SSH endpoint that records what any connecting client offers. It
covers anything that speaks SSH: desktop clients, network-management tools,
Java/Go/.NET libraries, appliances, CI jobs.

```bash
python3 ssh_pqc_collector.py                            # listen on 0.0.0.0:2222
python3 ssh_pqc_collector.py --listen 10.0.0.5:2222 --names assets.csv --duration 3600
python3 ssh_pqc_collector.py --report-only              # rebuild the report from the log
```

Then from each client: `ssh -p 2222 test@<collector-host>`. The client gets an
immediate answer in the disconnect message:

```
Received disconnect from 10.0.0.5 port 2222:11: PQC collector: recorded OpenSSH_8.9p1 ... - prefers curve25519-sha256 -> Not ready. ...
```

- Each capture is appended to `ssh_clients_observed.jsonl`, and the HTML report is rewritten as captures arrive.
- `--names` takes a CSV of `ip,name` to label sources from your asset inventory. `--resolve` uses reverse DNS instead.
- Repeat connections from the same client are counted, not duplicated.
- The collector never completes a key exchange, so nobody can log in and no keys exist.
  It still opens a listening port, so bind it to an internal interface and stop it
  when you're done.
- It needs `ssh_client_check.py` next to it, because it reuses that file's code.

---

## Limitations

- **Key exchange only.** SSH host and user keys (Ed25519, RSA, ECDSA) have no standardised PQ replacement yet.
- **What's offered isn't always what's used.** A session uses the first algorithm in the client's list that the server also supports. Combine the server scan with the client checks to see which pairs actually end up on PQ.
- **Libraries in other runtimes.** The local check tests Python libraries in the interpreter it runs under. Other interpreters, and Java/Go/.NET apps with their own SSH libraries, are best tested by pointing them at the collector.
