"""Paths and settings, from environment variables with container defaults."""
import os

HOME = os.environ.get("PQC_HOME", "/opt/pqc-workbench")      # workbench code (api, runner, ui, migrations)
TOOLS = os.environ.get("PQC_TOOLS", "/opt/pqc")                # the CLI toolkit (ssh/, tls/, ipsec/, pqc_report.py)
DATA = os.environ.get("PQC_DATA", "/data")                     # everything that persists
DB_PATH = os.path.join(DATA, "workbench.db")
RUNS_DIR = os.path.join(DATA, "runs")
UPLOADS_DIR = os.path.join(DATA, "uploads")
TLS_DIR = os.path.join(DATA, "tls")
MIGRATIONS = os.path.join(HOME, "migrations")

PYTHON = os.environ.get("PQC_PYTHON", "python3")
MAX_CONCURRENT_RUNS = int(os.environ.get("PQC_MAX_RUNS", "2"))
SESSION_HOURS = int(os.environ.get("PQC_SESSION_HOURS", "8"))
HTTPS_PORT = int(os.environ.get("PQC_HTTPS_PORT", "443"))

SCANNERS = {
    "ssh": os.path.join(TOOLS, "ssh", "ssh_pqc_scan.py"),
    "tls": os.path.join(TOOLS, "tls", "tls_pqc_scan.py"),
    "ike": os.path.join(TOOLS, "ipsec", "ikev2_pqc_scan.py"),
}
