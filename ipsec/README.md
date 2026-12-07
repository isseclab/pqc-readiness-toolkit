# IPsec / IKEv2 post-quantum readiness scanner

IKEv2 VPNs get post-quantum protection by running one or more **ML-KEM key
exchanges in addition to** the classical (EC)DH exchange (RFC 9370,
"Multiple Key Exchanges in IKEv2", with ML-KEM-512/768/1024 registered as
key-exchange methods 35/36/37). A gateway's first reply (`IKE_SA_INIT`) shows
which proposal it accepts, before any authentication. So
`ikev2_pqc_scan.py` needs no credentials and never builds a tunnel.

Python 3.8+, standard library only.

```bash
python3 ikev2_pqc_scan.py vpn.example.com
python3 ikev2_pqc_scan.py gateways.txt -o ike_report.html --csv ike.csv --json ike.json
python3 ikev2_pqc_scan.py 203.0.113.10:4500          # NAT-T port (non-ESP marker added automatically)
python3 ikev2_pqc_scan.py 203.0.113.0/28 --no-ikev1   # range, skip the IKEv1 probe
```

## What it checks

| Probe | How |
|---|---|
| **Modern initiator** (decides the status) | Offers Curve25519/ECP/MODP plus ML-KEM-768/1024/512 **or none** as an optional additional key exchange, like a PQ-capable client (e.g. strongSwan 6), and records what the gateway picks |
| **ML-KEM inventory** | Offers each ML-KEM as a mandatory additional key exchange, then as the main key exchange |
| **Weak options** | DH groups 1/2/5 (high) and 22–24 (low), 3DES/DES and MD5 (high), SHA-1 PRF/integrity (low) |
| **IKEv1** | Sends an IKEv1 Main Mode proposal. If the gateway accepts it, that's a high finding (IKEv1 is deprecated by RFC 9395 and has no PQ key exchange). An IKEv1 *rejection* only means the daemon speaks IKEv1 but won't negotiate it, and is reported as a note |
| **PPK** | Records whether the gateway supports RFC 8784 post-quantum preshared keys. This is shown but doesn't affect the status: whether a PPK is configured for a given peer isn't visible from outside |
| **Vendor IDs** | Decoded where known (strongSwan, Cisco Unity, Microsoft, XAUTH, DPD, NAT-T...), otherwise shown as text or hex |

With `--full` it also lists every classical DH group the gateway accepts.

## Ratings

| Status | Meaning |
|---|---|
| **PQ ready** | The modern-initiator probe negotiates a hybrid ML-KEM key exchange |
| **Partial** | ML-KEM is accepted, but only when the initiator insists on it. When it's optional, the gateway picks classical-only |
| **Not ready** | Classical key exchange only, or IKEv1 only |
| **Unassessed** | No answer (over UDP that can mean a firewall, no IKE service, or a gateway that ignores unknown peers), or the gateway rejected every proposal (typically one that only talks to known peer IPs) |

## Options

| Option | Default | Description |
|---|---|---|
| `-p, --port` | `500` | UDP port; `4500` uses NAT-T framing |
| `-o, --output` | `ike_pqc_report.html` | HTML report |
| `-w, --workers` | `8` | Gateways scanned in parallel |
| `-t, --timeout` | `3` | Seconds to wait for each reply |
| `-r, --retries` | `1` | Resends per request (UDP can drop packets) |
| `--delay` | `0.2` | Seconds between probes to one gateway |
| `--backoff` | `35` | Seconds to wait when a gateway starts dropping probes (`0` = don't) |
| `--full` | | Also list every classical DH group (more probes) |
| `--no-weak` | | Skip weak group/algorithm probes |
| `--no-ikev1` | | Skip the IKEv1 probe |
| `--csv` / `--json` | | Also write CSV / full JSON (the JSON feeds `pqc_report.py`) |

## Rate limits on gateways

Every *accepted* probe leaves a half-open IKE SA on the gateway until it times
out (often about 30 seconds). Gateways limit half-open SAs per peer address
(strongSwan's `block_threshold` defaults to 5), and once the limit is hit they
silently drop further packets from that address. The scanner keeps accepted
probes to a minimum (the full classical inventory is opt-in), paces its
probes, and when a gateway that was answering goes quiet, waits `--backoff`
seconds and retries. Such results are marked in the report. If anything looks
incomplete for a gateway, re-run it alone with `--workers 1 --delay 10`.

Scanning many gateways behind **one** IKE daemon (e.g. several virtual IPs on
one cluster) shares a single per-peer budget. Scan those with `--workers 1`.

## Limitations

- **Key exchange only.** IKE authentication (certificates, PSKs, EAP) isn't assessed: post-quantum signatures for IKEv2 are still being standardised.
- **Remote-access gateways** may only answer peers they expect: by address, or after an SSL VPN portal login for IKE-based clients. Those show as Unassessed.
- **WireGuard** can't be assessed remotely, because it ignores unauthenticated packets. **OpenVPN** uses TLS for its control channel: review its `tls-groups` setting, or use the TLS tools on its TCP port if it runs over TCP.
- **SSL VPN portals** (Fortinet, Palo Alto GlobalProtect, Cisco AnyConnect/Secure Client, Ivanti...) are HTTPS: scan them with `tls/tls_pqc_scan.py`.
