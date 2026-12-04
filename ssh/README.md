# SSH post-quantum readiness scanner

`ssh_pqc_scan.py` checks SSH servers for post-quantum key exchange and writes
a self-contained HTML report. Optionally it also writes CSV and JSON.

## How it works

Before authentication, an SSH server sends a `SSH_MSG_KEXINIT` message listing
every algorithm it supports. The scanner connects, reads the banner and that
message, then disconnects. It needs no credentials, no agent on the host and
no third-party packages, and it never logs in.

## Usage

```bash
python3 ssh_pqc_scan.py web01                          # single host
python3 ssh_pqc_scan.py 10.0.0.5:2222 [2001:db8::1]:22  # host:port, IPv6
python3 ssh_pqc_scan.py hosts.txt -o report.html        # text file
python3 ssh_pqc_scan.py inventory.csv --csv results.csv # CSV file
python3 ssh_pqc_scan.py 10.0.5.0/24 -w 64               # CIDR range (max 4096 addresses)
```

You can mix several targets and files in one run. Duplicates are removed.

### Input formats

- **Text file:** one target per line (`host`, `host:port`, `[ipv6]:port` or a CIDR range). `#` starts a comment.
- **CSV file:** the scanner uses the first column named `host`, `hostname`, `ip`, `address`, `ip_address`, `target`, `fqdn` or `name`, and an optional `port` column. Other columns are ignored. If no header matches, it uses the first column.

See [`examples/`](examples/) for samples.

### Options

| Option | Default | Description |
|---|---|---|
| `-o, --output` | `ssh_pqc_report.html` | HTML report path |
| `-p, --port` | `22` | Port for targets that don't specify one |
| `-w, --workers` | `32` | Parallel connections |
| `-t, --timeout` | `5` | Per-host timeout in seconds |
| `-r, --retries` | `2` | Retries for dropped or timed-out connections |
| `--csv FILE` | | Also write a CSV summary |
| `--json FILE` | | Also write full results as JSON |
| `-q, --quiet` | | No per-host progress output |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Every reachable host is PQ ready |
| `2` | At least one host is Partial or Not ready, useful for CI and scheduled checks |

Unreachable hosts don't affect the exit code.

## Statuses

| Status | Meaning |
|---|---|
| **PQ ready** | The server offers an ML-KEM hybrid: `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` or `mlkem1024nistp384-sha384` |
| **Partial** | It offers only `sntrup761x25519-sha512`, which is quantum-resistant but not the NIST standard |
| **Not ready** | Classical key exchange only |
| **Unreachable** | Connection refused, timed out, DNS failure or not an SSH service |

Each finding comes with a fix for the specific OpenSSH version detected.

### Legacy algorithms

Separately from PQ status, the report flags legacy algorithms at two severity levels:

| Severity | Meaning | Examples |
|---|---|---|
| **High** | Broken or practically weak: remove | SHA-1 key exchange (`diffie-hellman-group1/14-sha1`, `group-exchange-sha1`), `ssh-dss`, CBC ciphers, 3DES, RC4, Blowfish, MD5 MACs, `none`, and a missing Terrapin (CVE-2023-48795) strict-kex countermeasure |
| **Low** | Sound today but below best practice: remove when convenient | `hmac-sha1*`, `umac-64*`, `ssh-rsa` (SHA-1 signatures) |

A stock modern OpenSSH typically shows a few **low** findings (`hmac-sha1`,
`umac-64`) because they are still in its default lists. That is expected and
not a misconfiguration. The rules live in `LEGACY_RULES` at the top of the
script, so they are easy to adjust.

### OpenSSH versions

| Version | PQ key exchange |
|---|---|
| < 9.0 | None |
| 9.0 – 9.8 | `sntrup761x25519-sha512` by default |
| 9.9 | adds `mlkem768x25519-sha256` |
| ≥ 10.0 | `mlkem768x25519-sha256` is the default |

When a recent version doesn't offer PQ key exchange, a `KexAlgorithms` line in
`sshd_config`, in `sshd_config.d/`, or from a system crypto policy is
overriding the defaults.

## Limitations

- **Key exchange only.** SSH host and user keys (Ed25519, RSA, ECDSA) have no standardised PQ replacement yet.
- **Server side only.** The client's preference order decides which algorithm a session uses, so a PQ-ready server still falls back to classical key exchange with an old client.
- **sshd `MaxStartups`.** sshd can drop bursts of simultaneous connections. If many targets sit behind one sshd (for example a load balancer), lower `--workers`. The default retries handle occasional drops.
