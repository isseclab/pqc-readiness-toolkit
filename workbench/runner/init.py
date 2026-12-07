#!/usr/bin/env python3
"""First-start / every-start initialisation (runs as root before the services start).

- creates the data folders with the right owners and permissions
- applies database migrations
- generates a self-signed HTTPS certificate if none is present
- prints a one-time admin setup link while no users exist
"""
import grp
import os
import pwd
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqcwb import auth, config, db  # noqa: E402

WEB_USER = os.environ.get("PQC_WEB_USER", "www-data")
SCAN_USER = os.environ.get("PQC_SCAN_USER", "pqcscan")
GROUP = os.environ.get("PQC_GROUP", "pqc")


def chown(path, user, group, mode):
    os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)
    os.chmod(path, mode)


def main():
    for d, mode in ((config.DATA, 0o2770), (config.RUNS_DIR, 0o2770), (config.UPLOADS_DIR, 0o2770),
                    (config.TLS_DIR, 0o2750), (os.path.join(config.DATA, "collectors"), 0o2770),
                    (os.path.join(config.DATA, "backups"), 0o2770)):
        os.makedirs(d, exist_ok=True)
        chown(d, SCAN_USER, GROUP, mode)

    con = db.connect()
    version = db.migrate(con)
    for f in (config.DB_PATH, config.DB_PATH + "-wal", config.DB_PATH + "-shm"):
        if os.path.exists(f):
            chown(f, SCAN_USER, GROUP, 0o660)
    print(f"pqc-workbench: database ready (schema v{version})", flush=True)

    cert, key = os.path.join(config.TLS_DIR, "server.crt"), os.path.join(config.TLS_DIR, "server.key")
    if not (os.path.exists(cert) and os.path.exists(key)):
        host = socket.gethostname()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "825", "-subj", f"/CN={host}/O=PQC Workbench",
                        "-addext", f"subjectAltName=DNS:{host},DNS:localhost,IP:127.0.0.1"],
                       check=True, capture_output=True)
        print("pqc-workbench: generated a self-signed HTTPS certificate (replace /data/tls/server.crt and "
              "server.key with your own if you like)", flush=True)
    chown(key, "root", GROUP, 0o640)
    chown(cert, "root", GROUP, 0o644)

    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        token = auth.new_setup_token(con)
        port = config.HTTPS_PORT
        url = f"https://<this-host>{'' if port == 443 else ':' + str(port)}/#/setup?token={token}"
        bar = "=" * 78
        print(f"\n{bar}\n PQC Workbench first-time setup: open this link to create the admin account\n\n"
              f"   {url}\n\n (the token works once; restarting the container issues a new one)\n{bar}\n",
              flush=True)
    con.close()
    for f in (config.DB_PATH + "-wal", config.DB_PATH + "-shm"):
        if os.path.exists(f):
            chown(f, SCAN_USER, GROUP, 0o660)


if __name__ == "__main__":
    main()
