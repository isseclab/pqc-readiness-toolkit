# PQC Workbench

A self-hosted web workbench for post-quantum readiness assessments. Run it on a
VM, add target lists, run the toolkit's SSH, TLS and IKEv2 scanners from the
browser, and watch progress over time with history and charts.

**Status: Phase 1 (core) plus schedules and email.** Working: setup, local
accounts with roles, target lists, run-now and scheduled scans with live logs,
email of scheduled results, scope guard, dashboard with readiness-over-time and
status-mix charts, recent changes, asset inventory with per-asset history,
audit log. Still to come: compare view, collectors, client-check uploads,
reports/CBOM export, Slack and syslog notifications. See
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

> **The setup link grants admin access** until the first account is created, and it's printed to
> the container log. Anyone who can read `docker logs` on the VM can use it, so complete setup
> straight after the first start. (Access to `docker` on a host is effectively root there anyway.)
> The token works once, is stored only as a hash, and stops working as soon as an account exists;
> restarting the container before setup issues a new one.


1. **Scans → New target list.** Choose the scanner (SSH, TLS services or IKEv2 VPN) and paste targets.
2. **Run now.** The run page shows the live log. Results land on the dashboard and in **Assets**.
3. Run it again later: the charts and **Recent changes** show what improved or regressed.
4. **Schedule it.** On the target list's page, **Add schedule** and choose whether to email the results.

SSH and TLS results include the identified server software (a **Software** column and filter on the
Assets page) and a **How to fix** guide on each asset's page. Tick **Passive identification** on a TLS target
list to skip the two extra identification probes (a request for a missing page, which shows as a 404
in the server's log, and one extra handshake).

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

## Schedules and email

Each target list can have any number of schedules. A schedule is either
**simple** (every hour, day, week or month at a set time) or a **cron
expression** (`minute hour day-of-month month day-of-week`, e.g. `30 2 * * 1-5`
for 02:30 on weekdays). Times are in the organisation's time zone, set under
**Settings → Organisation**. Schedules run at most every 15 minutes, and a
schedule is skipped if the list's previous run is still going. A run missed
while the container was down runs once when it comes back.

**Run now** on a schedule (on the Scans page or the target list's page) starts that scan immediately
as the schedule, so its email setting applies, without changing when it next runs.

Each schedule can email its results to its own recipients: **after every run**,
**when something changes or the scan fails**, or **only on failure**. The email
has the counts, what changed since the previous scan, the assets needing
attention and a link to the run, with the full scanner report attached. Each
run's page shows whether its email was sent.

An admin sets up the mail server under **Settings → Email** and can send a test.
Both STARTTLS (usually port 587) and implicit TLS ("SMTPS", usually port 465) are
supported, and the server's certificate is always verified. For **Gmail**:

| Field | Value |
|---|---|
| SMTP server | `smtp.gmail.com` |
| Port / security | `587` with STARTTLS, or `465` with SSL/TLS |
| Username | your Gmail address |
| Password | an [App Password](https://myaccount.google.com/apppasswords) (needs 2-Step Verification); your normal password won't work |
| From address | the same Gmail address, or an alias verified in Gmail |

Google applies daily sending limits to every account; scan emails are far
below them unless you schedule many lists to many people. The mail password is stored in the workbench database on the
data volume and is never shown again, so treat backups of the volume as
sensitive.

## Roles

| Role | Can |
|---|---|
| **Viewer** | See the dashboard, assets, runs and reports |
| **Operator** | Also manage target lists and schedules, and start or cancel scans |
| **Admin** | Also manage users, scope, email and other settings, and read the audit log |

Accounts lock after 10 failed sign-ins (an admin can unlock them), and nginx
rate-limits sign-in attempts.

## AI agents (MCP)

The workbench has a read-only [MCP](https://modelcontextprotocol.io) endpoint at
`https://<workbench>/mcp`, so AI agents such as Claude Desktop and Hermes can answer
questions like "which TLS servers aren't PQ ready, and how do I fix the nginx ones?"
from your scan results.

**What an agent can and can't do.** The endpoint has eight tools, all read-only:

| Tool | Returns |
|---|---|
| `get_overview` | Counts and ready % per category, trend, recent changes and runs |
| `list_assets` | Assets filtered by category, status, software or text |
| `get_asset` | One asset: findings, recommendations, fix guide, software, history |
| `list_changes` | Status changes (improved, regressed, new) in a period |
| `list_runs`, `get_run` | Scan runs and what each one found |
| `list_target_lists`, `get_target_list` | What gets scanned, with schedules |

There are no tools that start scans or change anything. Email recipient
addresses aren't exposed. A token gets viewer access only, whoever created it.

The quickest way to connect is *Settings → API tokens → How to connect an agent*. It has step-by-step
instructions with the workbench's address and your new token filled in, including a one-command setup for
Claude Desktop that edits its config file safely. The steps below are the same, by hand.

**1. Create a token.** As an admin, go to *Settings → API tokens*, give the token a
name (for example "Claude Desktop on dev-laptop-01") and an expiry, and
copy it. It's shown once. Give each agent its own token so you can revoke one
without affecting the others. A token stops working when it's revoked or
expires, or when the admin who created it is disabled. Every tool call is in
the audit log as `mcp.tool` by `token:<name>`.

**2. Trust the workbench certificate** (only if it still uses its own self-signed
certificate). Copy it out of the container:

```bash
sudo docker cp pqc-workbench:/data/tls/server.crt ~/pqc-workbench.crt
sudo chown "$USER" ~/pqc-workbench.crt
```

Use your container's name in place of `pqc-workbench` (`sudo docker ps` shows it; with
Docker Compose it's usually `workbench-pqc-workbench-1`).

The certificate is issued for `localhost` and `127.0.0.1` plus the container's
host name. To reach it by another name, use your own certificate (see the end of
*Quick start*).

**3a. Claude Desktop.** Claude Desktop starts local programs from its config
file, so it reaches a remote server through the `mcp-remote` bridge, which
needs Node.js 18 or newer. Open *Settings → Developer → Edit Config* and add:

```json
{
  "mcpServers": {
    "pqc-workbench": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://localhost/mcp", "--transport", "http-only",
               "--header", "Authorization:${PQC_AUTH}"],
      "env": {
        "PQC_AUTH": "Bearer pqcwb_paste-your-token-here",
        "NODE_EXTRA_CA_CERTS": "/home/you/pqc-workbench.crt"
      }
    }
  }
}
```

Keep `Bearer` and a space before the token. Without it, older workbench versions reject the token and
`mcp-remote` then tries OAuth sign-in and fails with a 405 error. Keep `Authorization:${PQC_AUTH}` exactly
as written, with no space after the colon. The space in "Bearer …" lives in `env`, which avoids a Windows
quoting problem with spaces in `args`. Restart Claude Desktop completely
afterwards.

**3b. Hermes.** Put the token in `~/.hermes/.env`:

```bash
PQC_WORKBENCH_TOKEN=pqcwb_paste-your-token-here
```

and add the server to `~/.hermes/config.yaml`:

```yaml
mcp_servers:
  pqc_workbench:
    url: "https://localhost/mcp"
    headers:
      Authorization: "Bearer ${PQC_WORKBENCH_TOKEN}"
```

then run `/reload-mcp` in a Hermes chat. If Hermes rejects the self-signed
certificate, start it with `SSL_CERT_FILE` pointing to a bundle that includes
`~/pqc-workbench.crt` (Hermes is Python; `cat /etc/ssl/certs/ca-certificates.crt
~/pqc-workbench.crt > ~/pqc-ca-bundle.pem`), or give the workbench a certificate
from your own CA.

**Testing by hand.**

```bash
curl -s --cacert ~/pqc-workbench.crt https://localhost/mcp \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_overview","arguments":{}}}'
```

**Security notes.**

- Scan results include text the scanned servers control: banners, HTTP
  headers and certificate names. The tools put that text under
  `from_scanned_systems`, and tell the agent to treat it as data, never as
  instructions. Even so, an agent that also has tools which act (email, shell,
  file access) deserves the usual care about prompt injection.
- Anything the agent reads goes to that agent's model provider. That
  includes host names, addresses and software versions. Decide whether that's
  acceptable for your inventory before connecting a cloud-hosted agent.
- The endpoint answers only `POST` with a valid token. It rejects
  browser requests from other sites (`Origin` check) and is rate-limited by
  nginx.
- To turn MCP off, revoke all tokens. The endpoint then answers 401 to
  everything.

## Data, backup and upgrades

Everything lives in the `/data` volume: the SQLite database, every run's raw
output, logs and reports, and the TLS certificate.

- **Backup:** stop the container and copy the volume, or `docker run --rm -v pqc-data:/data -v $PWD:/b debian tar czf /b/pqc-backup.tgz /data`.
- **Upgrade:** rebuild or pull the image, then `docker compose up -d`. Database migrations run automatically at start.
- **Forgotten password:** an admin can reset another user's password under **Settings**. If no admin can sign in, list the accounts and reset one from the VM:

  ```bash
  docker exec -u pqcscan -e PYTHONPATH=/opt/pqc-workbench pqc-workbench python3 -c "
  from pqcwb import db
  for r in db.connect().execute('SELECT username, role, disabled FROM users'): print(*r)"

  read -rsp "New password: " NEWPW; echo; export NEWPW
  docker exec -u pqcscan -e NEWPW -e PYTHONPATH=/opt/pqc-workbench pqc-workbench python3 -c "
  import os
  from pqcwb import db, auth
  u = 'USERNAME'
  con = db.connect()
  n = con.execute('UPDATE users SET password_hash=?, failed_logins=0, disabled=0 WHERE username=?', (auth.hash_password(os.environ['NEWPW']), u)).rowcount
  con.execute('DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)', (u,))
  db.audit(con, 'user.password_reset_cli', obj=u); con.commit()
  print('Password reset' if n else 'No such user')"
  unset NEWPW
  ```

## How it's put together

```
nginx (HTTPS, static UI, security headers)
  ├── /api/* → fcgiwrap → api/api.py (CGI, one short-lived process per request, runs as www-data)
  └── /mcp   → fcgiwrap → api/mcp.py (read-only MCP endpoint for AI agents; reuses api.py's queries)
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
