# PQC Workbench

A self-hosted web workbench for post-quantum readiness assessments. Run it on a
VM, add target lists, run the toolkit's SSH, TLS and IKEv2 scanners from the
browser, and watch progress over time with history and charts.

**Status: Phase 1 (core).** Working: setup, local accounts with roles, target
lists, run-now scans with live logs, scope guard, dashboard with
readiness-over-time and status-mix charts, recent changes, asset inventory with
per-asset history, audit log. Coming in Phase 2: schedules, compare view,
collectors, client-check uploads, reports/CBOM export. See
[the design](../docs/WORKBENCH_DESIGN.md).

## Quick start (Docker)

Build from the **repository root** (the image includes the CLI tools):

```bash
docker build -f workbench/Dockerfile -t ghcr.io/isseclab/pqc-workbench:latest .
cd workbench && docker compose up -d
docker compose logs | grep -A2 "first-time setup"      # the one-time admin setup link
```

Open the link, replacing `<this-host>` with the VM's name or address. Create
the admin account, then:

1. **Scans → New target list.** Choose the scanner (SSH, TLS services or IKEv2 VPN) and paste targets.
2. **Run now.** The run page shows the live log. Results land on the dashboard and in **Assets**.
3. Run it again later: the charts and **Recent changes** show what improved or regressed.

The browser warns about the self-signed certificate on first visit. To use your
own, replace `server.crt` and `server.key` in the `/data/tls/` folder of the
volume and restart the container.

## Configuration

Environment variables (set them in `docker-compose.yml`):

| Variable | Default | Meaning |
|---|---|---|
| `PQC_HTTPS_PORT` | `443` | Port for the web UI |
| `PQC_MAX_RUNS` | `2` | Scans that may run at the same time |
| `PQC_SESSION_HOURS` | `8` | Idle sign-out time |
| `PQC_API_WORKERS` | `4` | Concurrent API processes |
| `PQC_LISTEN_IPV6` | `0` | `1` to also listen on IPv6 |
| `PQC_SSH_COLLECTOR_PORT`, `PQC_TLS_COLLECTOR_PORT` | `2222`, `8443` | Reserved for the collectors (Phase 2) |

Running several instances on one VM (e.g. one per client) works if each gets
its own ports and its own volume.

## Networking

**Host networking is the default** (`network_mode: host`). Scans and, later,
the collectors then behave exactly as if run on the VM. **Bridge mode** works
too: remove `network_mode` and publish the ports (`443`, plus `2222`/`8443`
for the collectors). The limitations are in [design section
4.2](../docs/WORKBENCH_DESIGN.md#42-networking-modes): collectors may not see
real client addresses, and new collector ports need a restart. Kubernetes isn't
supported yet.

## Scan scope

Scans always reach **internal addresses**: RFC 1918, `100.64/10`, loopback,
link-local and IPv6 ULA. Targets that are, or resolve to, **public
addresses are skipped** until an admin ticks the public-assessment
acknowledgement in **Settings**. That's recorded in the audit log. An optional
allow-list narrows scanning further. Skipped targets are listed in each run's
log.

## Roles

| Role | Can |
|---|---|
| **Viewer** | See the dashboard, assets, runs and reports |
| **Operator** | Also manage target lists and start or cancel scans |
| **Admin** | Also manage users, scope and settings, and read the audit log |

Accounts lock after 10 failed sign-ins (an admin can unlock them), and nginx
rate-limits sign-in attempts.

## Data, backup and upgrades

Everything lives in the `/data` volume: the SQLite database, every run's raw
output, logs and reports, and the TLS certificate.

- **Backup:** stop the container and copy the volume, or `docker run --rm -v pqc-data:/data -v $PWD:/b debian tar czf /b/pqc-backup.tgz /data`.
- **Upgrade:** rebuild or pull the image, then `docker compose up -d`. Database migrations run automatically at start.

## How it's put together

```
nginx (HTTPS, static UI, security headers)
  └── /api/* → fcgiwrap → api/api.py (CGI, one short-lived process per request, runs as www-data)
scheduler (runner/scheduler.py, runs as pqcscan) → launches the CLI scanners → ingests results into SQLite
s6-overlay supervises nginx, fcgiwrap and the scheduler
```

The web tier never starts scans. It only queues them in the database, and the
scheduler runs them as a separate unprivileged account using argument lists
(no shell). Results are ingested with `pqc_report.py`'s own parsing, so the
workbench and the CLI reports always agree.

The workbench's own HTTPS offers `X25519MLKEM768` when the image's OpenSSL is
3.5 or newer (Debian 13, the default base, ships 3.5).

## Publishing the image (private, GitHub Container Registry)

```bash
echo $GITHUB_TOKEN | docker login ghcr.io -u isseclab --password-stdin   # token needs write:packages
docker build -f workbench/Dockerfile -t ghcr.io/isseclab/pqc-workbench:0.1.0 -t ghcr.io/isseclab/pqc-workbench:latest .
docker push ghcr.io/isseclab/pqc-workbench:0.1.0 && docker push ghcr.io/isseclab/pqc-workbench:latest
```

The package is private by default. Machines that pull it need `docker login ghcr.io` with a token that has `read:packages`.

## Development notes

- Build argument `BASE_IMAGE` (default `debian:trixie-slim`) selects the base. `S6_ARCH` (default `x86_64`, use `aarch64` on ARM) selects the s6-overlay build.
- The UI is plain HTML/JS with Chart.js 4.6.3 bundled in `ui/vendor/` (MIT). There's no build step, and the strict Content-Security-Policy allows no inline scripts or styles.
- The API, scheduler and ingest use only the Python standard library.
