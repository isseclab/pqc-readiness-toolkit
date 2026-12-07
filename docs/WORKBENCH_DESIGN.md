# PQC Workbench: Design

**Status:** Approved design, open questions resolved · **Applies to:** `workbench/` (not yet built)

The PQC Workbench is a self-hosted web application that an infosec analyst or
engineer downloads, runs on a VM, and uses to assess their organisation's
post-quantum readiness over time. It wraps the existing CLI tools: scans can be
started on demand or on a schedule, every result is stored, and progress is
shown as history and time-series charts.

---

## 1. Goals and non-goals

### Goals
- **Workbench on a VM.** One `docker compose up -d` (or a plain install script) gives a working, HTTPS-protected web UI.
- **Scan from the UI.** SSH, TLS (HTTPS + STARTTLS services) and IKEv2 scans on demand or on a schedule, using the existing scanners unchanged.
- **History.** Every run is kept, with time-series charts of readiness, per-asset status timelines, and diffs between any two points in time.
- **Clients too.** Run the SSH/TLS collectors from the UI, and ingest results from the client checks run on endpoints (manual upload or scripted push).
- **Deliverables.** Generate the combined HTML report, a CycloneDX 1.6 CBOM and CSV for any date.
- **Works offline.** No internet access needed at runtime. All UI assets are bundled.
- **The CLI stays first-class.** The tools in `ssh/`, `tls/`, `ipsec/` and `pqc_report.py` keep working on their own, and the workbench imports their output.

### Non-goals (for now)
- Multi-tenancy. **One organisation per install.** Consultants run one instance per client (see 4.4).
- Kubernetes support.
- A Python web framework or long-running application server (no Flask, Django, FastAPI or gunicorn).
- Agents installed on endpoints. Client checks stay as standalone scripts.
- Authenticated scanning, i.e. logging in to targets to read configuration.

---

## 2. Architecture

```
┌──────────────────────────── container (or VM) ────────────────────────────┐
│                                                                            │
│  Browser ──HTTPS──► nginx ──┬── static UI  (/srv/ui: HTML, JS, CSS, charts)│
│                             └── /api/*  ──► fcgiwrap ──► Python CGI (api/) │
│                                                  │  reads/writes           │
│                                                  ▼                         │
│                                         /data/workbench.db (SQLite, WAL)   │
│                                                  ▲                         │
│  scheduler (tick every 60 s) ──► job runner ─────┘ ingest                  │
│                                      │                                     │
│                                      └──► ssh_pqc_scan.py / tls_pqc_scan.py│
│                                           / ikev2_pqc_scan.py  (unchanged) │
│                                                                            │
│  collector manager ──► ssh_pqc_collector.py / tls_pqc_collector.py         │
│                                                                            │
│  s6-overlay supervises: nginx · fcgiwrap · scheduler · collectors          │
└────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Components

| Component | Implementation | Notes |
|---|---|---|
| Web server | nginx | TLS termination, static files, security headers, request size limits, `/api/` → FastCGI |
| API | Python CGI scripts run through `fcgiwrap` | One short-lived process per request. Standard library only (`sqlite3`, `json`, `hashlib`...). No framework |
| Database | SQLite in WAL mode at `/data/workbench.db` | Single file, easy backup. WAL allows concurrent readers while the runner writes |
| Scheduler | Small Python loop supervised by s6, ticking every 60 s | Finds due schedules and queued jobs and starts the runner. Not a web server |
| Job runner | Python | Launches the scanners with argument lists (never a shell string), captures logs, stores raw output, ingests results |
| Collector manager | Python, invoked by the scheduler tick | Starts and stops collectors per the desired state in the database |
| Process supervisor | s6-overlay | Restarts crashed processes, orders startup, handles clean shutdown |
| Scanners and report | The existing CLI tools | Mounted read-only at `/opt/pqc/` |

### 2.2 Why this shape

- **The web tier never scans.** The API only writes job requests to the database. Scans run under a separate unprivileged account (`pqcscan`), so a compromise of the web tier can't directly drive network scans, and long scans never hit HTTP timeouts.
- **CGI is enough.** API traffic is low (one analyst, a handful of viewers) and each request is a quick SQLite query. Process-per-request is simple, isolated, and needs no application server.
- **The same files work without Docker.** The plain install uses identical code, with systemd units in place of s6.

### 2.3 Accounts and file permissions

| Account | Runs | Can write |
|---|---|---|
| `nginx` (`www-data`) | nginx, fcgiwrap, API | `/data/workbench.db` (API tables), `/data/uploads/` |
| `pqcscan` | scheduler, runner, collectors | `/data/runs/`, `/data/collectors/`, `/data/workbench.db` |
| root | s6 only (privileges dropped for children) | none |

---

## 3. Data model (SQLite, draft)

```sql
-- people and access
CREATE TABLE users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT,
  password_hash TEXT,                 -- scrypt (hashlib.scrypt), per-user salt
  role TEXT NOT NULL CHECK (role IN ('admin','operator','viewer')),
  auth_source TEXT NOT NULL DEFAULT 'local',   -- 'local' now; 'ldap'/'oidc' later
  disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT, last_login_at TEXT);
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,                -- random 256-bit token (stored hashed)
  user_id INTEGER REFERENCES users(id), csrf_token TEXT,
  created_at TEXT, expires_at TEXT, ip TEXT, user_agent TEXT);
CREATE TABLE api_tokens (             -- for scripted client-check uploads (phase 3; upload-only scope first)
  id INTEGER PRIMARY KEY, name TEXT, token_hash TEXT UNIQUE, scope TEXT,
  created_by INTEGER REFERENCES users(id), created_at TEXT, last_used_at TEXT, revoked INTEGER DEFAULT 0);
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY, at TEXT, user_id INTEGER, action TEXT, object TEXT, detail TEXT, ip TEXT);

-- what to scan
CREATE TABLE target_lists (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE, scanner TEXT CHECK (scanner IN ('ssh','tls','ike')),
  description TEXT, tags TEXT,        -- JSON array, e.g. ["site:hq","env:prod"]
  created_at TEXT, updated_at TEXT);
CREATE TABLE targets (
  id INTEGER PRIMARY KEY, list_id INTEGER REFERENCES target_lists(id) ON DELETE CASCADE,
  value TEXT NOT NULL,                -- host, host:port, URL (smtp://...), CIDR
  sni TEXT, protocol TEXT, tags TEXT);
CREATE TABLE schedules (
  id INTEGER PRIMARY KEY, name TEXT, list_id INTEGER REFERENCES target_lists(id),
  cron TEXT NOT NULL,                 -- 5-field cron; presets in the UI
  options TEXT,                       -- JSON: workers, timeout, --full, --pq-only ...
  enabled INTEGER DEFAULT 1, next_run_at TEXT, last_run_id INTEGER, created_by INTEGER);

-- what happened
CREATE TABLE runs (
  id INTEGER PRIMARY KEY, kind TEXT CHECK (kind IN ('ssh','tls','ike','upload','collector')),
  list_id INTEGER, schedule_id INTEGER, triggered_by TEXT,   -- 'schedule:3' | 'user:alice' | 'token:ci'
  state TEXT CHECK (state IN ('queued','running','done','failed','cancelled')),
  queued_at TEXT, started_at TEXT, finished_at TEXT, exit_code INTEGER,
  summary TEXT,                       -- JSON: counts by status
  raw_path TEXT, log_path TEXT, tool_version TEXT);
CREATE TABLE assets (                 -- one row per thing we track over time
  id INTEGER PRIMARY KEY, category TEXT,   -- ssh_server|ssh_client|tls_server|tls_client|ike_gateway
  key TEXT NOT NULL,                  -- stable identity, e.g. 'tls:smtp://mail.example.com:25'
  display_name TEXT, tags TEXT, first_seen TEXT, last_seen TEXT,
  current_status TEXT, current_observation_id INTEGER,
  UNIQUE (category, key));
CREATE TABLE observations (           -- one row per asset per run; drives history and charts
  id INTEGER PRIMARY KEY, asset_id INTEGER REFERENCES assets(id), run_id INTEGER REFERENCES runs(id),
  observed_at TEXT, status TEXT, negotiated TEXT, software TEXT,
  issues_high INTEGER, issues_low INTEGER,
  pq_algorithms TEXT, detail TEXT);   -- JSON: findings, recommendations, algorithm lists, cert
CREATE INDEX obs_asset_time ON observations(asset_id, observed_at);
CREATE INDEX obs_run ON observations(run_id);

-- collectors
CREATE TABLE collectors (
  id INTEGER PRIMARY KEY, kind TEXT CHECK (kind IN ('ssh','tls')), listen TEXT,
  desired_state TEXT CHECK (desired_state IN ('running','stopped')), actual_state TEXT,
  started_at TEXT, log_path TEXT, names_csv TEXT);

-- settings (key/value)
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
  -- public_ack (0/1), public_ack_by, public_ack_at, allow_list (JSON CIDRs/domains),
  -- raw_retention_days (NULL = keep everything), report_org_name, smtp_*, slack_webhook, syslog_target, ...
CREATE TABLE schema_version (version INTEGER);
```

**Asset identity.** Each observation is attached to an asset by a stable key
derived from the scanner output: `ssh:host:port`, `tls:<scheme>://host:port[#sni]`,
`ike:host:port`, `ssh_client:<machine>/<client>/<applies_to>`, and for collectors
`<kind>_observed:<source-ip>/<fingerprint>`. A changing key (e.g. a renamed host)
creates a new asset, and the old one ages out of "current" views after N days
without being seen.

**Ingest** reuses `pqc_report.py`'s parsing and normalisation (`load()` and
`normalise()`), so the CLI and the workbench classify results identically. The
raw JSON of every run is kept on disk (`/data/runs/<id>/`), so history can be
re-ingested if the classification logic improves.

---

## 4. Deployment

### 4.1 Docker (default)

```yaml
# docker-compose.yml
services:
  pqc-workbench:
    image: ghcr.io/isseclab/pqc-workbench:latest
    network_mode: host                 # default: scans and collectors behave as if run on the VM
    restart: unless-stopped
    volumes:
      - pqc-data:/data
    environment:
      PQC_HTTPS_PORT: "443"
      PQC_SSH_COLLECTOR_PORT: "2222"
      PQC_TLS_COLLECTOR_PORT: "8443"
      PQC_TZ: "UTC"
volumes:
  pqc-data: {}
```

- **First start:** creates the database, generates a self-signed HTTPS certificate under `/data/tls/`, and prints a one-time **admin setup link** to the container log (`docker compose logs`).
- **Image:** Debian slim + nginx + fcgiwrap + python3 + s6-overlay + the toolkit. Optional client tools (e.g. `openssl`) are included. No compilers.
- **Registry:** GitHub Container Registry (`ghcr.io/isseclab/pqc-workbench`), private while the workbench is being built. Pulling a private image needs `docker login ghcr.io` with a GitHub token that has `read:packages`.
- **Upgrades:** `docker compose pull && docker compose up -d`. Database migrations run automatically at start (`schema_version`).

### 4.2 Networking modes

| | Host networking (default) | Bridge networking (supported, with limitations) |
|---|---|---|
| UI | Listens on `PQC_HTTPS_PORT` | Publish it: `-p 443:443` |
| SSH/TLS scans | From the VM's address | Translated to the VM's address. Works |
| IKE (UDP 500/4500) | Normal | Usually works, but source-port rewriting can confuse some gateways, and it conflicts with any IKE daemon on the host |
| Collectors | Any port, real client IPs | Ports must be published at container start. Client IPs may appear as the Docker gateway (userland proxy, rootless Docker), which hides *which* machine connected |
| New collector port from the UI | Immediate | Needs a container restart with the new published port |

The UI shows a banner when it detects bridge mode (the container's address is
in a private Docker range), explaining these limitations.

**Kubernetes:** not supported in this version.

### 4.3 Plain install (no Docker)

`workbench/install.sh` for Debian/Ubuntu and RHEL-family systems:
1. Installs nginx, fcgiwrap and python3 from the distro.
2. Creates the `pqcscan` account and `/var/lib/pqc-workbench` (the equivalent of `/data`).
3. Installs an nginx site config and systemd units: `pqc-scheduler.service` and per-collector template units `pqc-collector@.service`.
4. Prints the admin setup link.

### 4.4 Several instances (consultants)

One organisation per install. For several clients, run one instance per client:
preferably a **VM per client**, or several containers on one VM with distinct
ports (`PQC_HTTPS_PORT`, `PQC_SSH_COLLECTOR_PORT`, `PQC_TLS_COLLECTOR_PORT`)
and separate volumes. Ending an engagement means exporting reports, then
deleting the container and volume.

### 4.5 Backup and restore
- **Backup:** `sqlite3 .backup` via a UI or CLI action into `/data/backups/`, or snapshot the volume. Everything lives under `/data`.
- **Restore:** stop the container, replace `/data`, start it again.

---

## 5. Scanning, scheduling and collectors

### 5.1 Job flow
1. A user clicks **Run now**, or a schedule becomes due. A `runs` row is inserted with `state='queued'`.
2. The scheduler tick (every 60 s, or immediately via a wake-up file the API touches) picks queued runs. Concurrency limit: 2 runs at a time by default (configurable).
3. The runner writes the target list to `/data/runs/<id>/targets.csv` and launches the scanner, e.g. `["python3", "/opt/pqc/tls/tls_pqc_scan.py", "targets.csv", "--json", "result.json", "-o", "report.html", "-q", ...]`. There's no shell, and every option comes from a validated allow-list.
4. stdout/stderr go to `/data/runs/<id>/log.txt`, and the UI tails it live.
5. On exit, the results are ingested into `observations`, `assets.current_*` is updated, and `runs.summary` is stored. Exit code 2 ("something not ready") counts as **success**.
6. Cancellation: the API sets `state='cancelled'`, and the runner sends SIGTERM, then SIGKILL after 10 s.

### 5.2 Scope guard
Targets can be **entered freely**: any IP, range or host name. What's limited is what a run will actually **touch**:

- **Internal addresses are always allowed:** RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), RFC 6598 shared space (`100.64/10`), loopback, link-local, and IPv6 ULA (`fc00::/7`) and link-local (`fe80::/10`).
- **Public addresses are blocked until an admin acknowledges public assessment.** Settings has a checkbox: *"I am authorised to assess public-facing assets for this organisation and accept responsibility for scans of public addresses."* It's unchecked on a new install. Checking it is recorded in the audit log with the admin's name and the time, and unchecking it blocks public addresses again.
- **The check happens at run time, after DNS resolution.** A host name that resolves to a public address is skipped while acknowledgement is off. Skipped targets appear in the run log and on the run page as *"skipped: public address, public assessment not acknowledged"*, so nothing fails silently.
- When saving a target list, the UI warns (without blocking) if it contains public addresses or names that resolve to them while acknowledgement is off.
- **Optional allow-list** (admin): CIDRs and domain suffixes that further restrict scanning even when public assessment is acknowledged. Useful for pinning a workbench to one client's ranges.

### 5.3 Schedules
- Presets: hourly, daily at a set time, weekly on a set day and time, monthly. Advanced users can write a cron expression.
- Schedules that would overlap (the previous run of the same schedule still running) are skipped and logged.
- Default timezone UTC, configurable (`PQC_TZ`).

### 5.4 Collectors
- The UI sets the desired state (running/stopped) and the port. The collector manager reconciles each tick, running the existing collector scripts under `pqcscan` with their logs in `/data/collectors/<id>/`.
- Captures are ingested incrementally every tick: new lines from the `.jsonl` log become `observations` on `*_client` assets.
- The TLS collector's certificate defaults to the workbench's HTTPS certificate, and admins can upload a trusted one.

### 5.5 Client checks (endpoints)
- The **Client checks** page offers `ssh_client_check.py` and `tls_client_check.py` for download.
- **Manual upload** of the resulting `*_clients.json` files.
- **Scripted push:** an upload-only API token plus a ready-made one-liner (`curl -H "Authorization: Bearer …" -F file=@… https://workbench/api/upload`) and an Ansible snippet.

---

## 6. User interface

A single-page app written in plain HTML/JS (no build step, no framework that
needs Node at runtime), with a bundled chart library (e.g. Chart.js, MIT
licence, vendored into `ui/vendor/`).

| Screen | Contents |
|---|---|
| **Dashboard** | Headline readiness. A tile per category (SSH servers, SSH clients, TLS services, TLS clients, VPN gateways). **Time-series charts** (below). Recent changes: improvements and regressions since the previous run. Upcoming and running scans |
| **Assets** | Searchable, filterable inventory (category, status, tag, software). Each asset page has a **status timeline**, current findings and fixes, algorithm lists, certificate, and the history of negotiated algorithms |
| **Scans** | Target lists (paste, CSV import, tags), Run now, schedules, run history with live logs and per-run reports |
| **Compare** | Pick two runs or dates: new, removed, improved and regressed assets, with the reason for each change |
| **Collectors** | Start/stop SSH and TLS collectors, ports, live captures, connection instructions to give users |
| **Client checks** | Downloads, upload form, API-token one-liners, list of machines with their last check date |
| **Reports** | Combined HTML report, CycloneDX 1.6 CBOM and CSV for "now" or any past date, plus per-run tool reports |
| **Settings** (admin) | Users and roles, public-assessment acknowledgement and optional allow-list, HTTPS certificate, notifications, retention, backup, organisation name, timezone |

### 6.1 Time-series charts
- **PQ readiness % over time:** one line per category. The headline chart.
- **Status mix over time:** stacked area (Ready / Partial / Not ready / Unassessed), per category or tag.
- **Algorithm adoption:** share of assets using `X25519MLKEM768` / `mlkem768x25519-sha256` / ML-KEM IKE vs classical.
- **Legacy findings over time:** high and low counts, showing hygiene work alongside PQ migration.
- **Per-asset timeline:** coloured status strip with a marker for each run.

Data points come from `observations` grouped by day (or by run, for short
ranges). For each day, the chart uses each asset's latest observation, so
assets scanned at different frequencies are comparable.

---

## 7. Security

| Area | Design |
|---|---|
| Transport | HTTPS only (HTTP redirects). TLS 1.2+, and **X25519MLKEM768 offered where the image's OpenSSL supports it**, so the workbench practises what it measures. HSTS |
| Authentication | Local accounts. Passwords hashed with scrypt. Session cookie `Secure; HttpOnly; SameSite=Strict`, idle timeout 8 h. Login rate limiting (nginx `limit_req` plus per-account lockout after repeated failures) |
| Authorisation | Roles checked in the API on every request. **Admin:** users, settings, scope. **Operator:** targets, scans, schedules, collectors, uploads. **Viewer:** read-only |
| CSRF | Per-session token required on all state-changing requests |
| Input handling | Targets parsed and validated server-side, and scanners always launched with argument lists. All output HTML-escaped. Strict Content-Security-Policy (no inline scripts, no external origins) |
| Privilege separation | The web tier can only queue jobs. Scans run as `pqcscan`. No `sudo` in the container |
| Scope guard | Internal addresses always allowed. Public addresses only after an admin acknowledges public assessment (audited), checked at run time after DNS resolution. Optional admin allow-list (5.2) |
| Audit | Logins, user changes, target/scope changes, scans started/cancelled, uploads, report exports |
| Secrets | The collector's TLS private key and the workbench certificate live under `/data/tls/` with mode 0600 |
| Future | LDAP/AD and OIDC (SSO) plug in via `users.auth_source`. API tokens get scopes |

---

## 8. Repository layout

```
workbench/
├── Dockerfile
├── docker-compose.yml
├── install.sh                  # plain (non-Docker) install
├── rootfs/                     # files copied into the image
│   ├── etc/nginx/...           # site config, security headers
│   └── etc/s6-overlay/...      # service definitions
├── api/                        # CGI endpoints (python, stdlib only)
│   ├── lib/                    # db, auth, sessions, validation, ingest
│   └── *.py                    # one script per resource
├── runner/                     # scheduler, job runner, collector manager
├── ui/                         # static SPA
│   └── vendor/                 # bundled chart library
├── migrations/                 # numbered SQL files
└── tests/                      # API, ingest and end-to-end tests (lab containers)
```

The existing `ssh/`, `tls/`, `ipsec/` and `pqc_report.py` are copied into the
image at `/opt/pqc/` unchanged.

---

## 9. Build phases

### Phase 1: Core
- Dockerfile, compose file, s6 services, first-start setup (database, certificate, admin setup link).
- Database and migrations. Ingest via `pqc_report.py`'s normalisation.
- Local login with roles, sessions, CSRF, audit log.
- Scope guard: internal-only by default, plus the public-assessment acknowledgement (5.2).
- Target lists (paste and CSV import), **Run now** for SSH/TLS/IKE, live logs, run history.
- Dashboard with readiness tiles and the **readiness-over-time** and **status-mix** charts. Assets list and asset detail with timeline.

**Done when:** on a fresh VM, `docker compose up -d` → set up admin → add targets → run all three scanners → the dashboard and asset timelines show the results, and a second run adds a second point to the charts.

### Phase 2: Operations
- Schedules. Compare view. Collectors start/stop with live captures.
- Client-check uploads (manual). Reports page (combined HTML, CBOM, CSV, any date).
- Algorithm-adoption and legacy-findings charts. Tags and tag filters.
- Plain `install.sh`.

**Done when:** a weekly schedule runs unattended for several cycles, the Compare view shows a deliberately introduced regression, and reports and the CBOM generate for a past date.

### Phase 3: Hardening and extras
- API tokens and the scripted upload one-liner and Ansible snippet.
- Optional allow-list, a login lockout policy, a security review of the image.
- Notifications on regressions and failed runs, in this order: **email (SMTP)**, then **Slack** (webhook), then **syslog/SIEM**.
- Retention: **keep everything by default**, with an option to expire raw run outputs after a set period (e.g. 1 year) while keeping observations forever. Backup/restore actions.
- Hooks for LDAP/AD and OIDC (implementation may move to a later phase).

---

## 10. Decisions (formerly open questions)

| # | Question | Decision |
|---|---|---|
| 1 | Product name | **PQC Workbench** for now |
| 2 | Image publishing | **GitHub Container Registry**, private during development |
| 3 | Default scope | Targets can be entered freely. Runs only touch **internal addresses** until an admin ticks the **public-assessment acknowledgement** (audited). See 5.2 |
| 4 | Notifications | **Email (SMTP) first, then Slack, then syslog/SIEM** |
| 5 | Data retention | **Keep everything by default**, with an option to expire raw outputs (e.g. after 1 year) while keeping observations |
| 6 | Licence | **MIT**, same as the toolkit. Bundled components: Chart.js (MIT), s6-overlay (ISC) |
