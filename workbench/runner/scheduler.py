#!/usr/bin/env python3
"""PQC Workbench scheduler and job runner.

Runs as the unprivileged scan account under the process supervisor. Every couple of seconds it:
  - starts queued runs (up to PQC_MAX_RUNS at a time) by launching the CLI scanners with argument
    lists (never a shell), after applying the scope guard to every target;
  - cancels runs the API marked as cancelled;
  - ingests finished runs into assets/observations;
  - queues runs for schedules that are due, and emails results of scheduled runs.
The web tier never starts processes; it only inserts rows into `runs`.
"""
import json
import os
import datetime as dt
import signal
import subprocess
import sys
import threading
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pqcwb import config, cron, db, ingest, notify, scope, targets  # noqa: E402

TICK = 2.0
OPTION_RULES = {   # option -> (applies to scanners, CLI flag, type, min, max)
    "workers": (("ssh", "tls", "ike"), "--workers", int, 1, 128),
    "timeout": (("ssh", "tls", "ike"), "--timeout", float, 1, 60),
    "retries": (("ssh", "ike"), "--retries", int, 0, 5),
    "pq_only": (("tls",), "--pq-only", bool, None, None),
    "passive": (("tls",), "--passive", bool, None, None),
    "full": (("ike",), "--full", bool, None, None),
    "no_weak": (("ike",), "--no-weak", bool, None, None),
    "no_ikev1": (("ike",), "--no-ikev1", bool, None, None),
}


def option_args(scanner, options):
    args = []
    for k, v in (options or {}).items():
        rule = OPTION_RULES.get(k)
        if not rule or scanner not in rule[0]:
            continue
        _, flag, typ, lo, hi = rule
        if typ is bool:
            if v is True:
                args.append(flag)
        else:
            try:
                val = typ(v)
            except (TypeError, ValueError):
                continue
            if lo <= val <= hi:
                args += [flag, str(val)]
    return args


def log(msg):
    print(f"{db.now()} scheduler: {msg}", flush=True)


class Runner:
    def __init__(self):
        self.con = db.connect()
        self.children = {}          # run_id -> (Popen, run_dir)

    def after(self, run_id):
        """A run reached a final state: email its results if it came from a schedule that asks for it."""
        r = self.con.execute("SELECT schedule_id FROM runs WHERE id=?", (run_id,)).fetchone()
        if not r or not r["schedule_id"]:
            return

        def work():
            res = notify.notify_run(run_id)
            if res:
                log(f"run {run_id}: email {res[:160]}")
        threading.Thread(target=work, daemon=True).start()

    def fire_schedules(self):
        now = dt.datetime.now(dt.timezone.utc)
        zone = db.get_setting(self.con, "timezone", "UTC") or "UTC"
        if not cron.valid_tz(zone):
            zone = "UTC"
        for s in db.rows(self.con.execute(
                "SELECT s.*, l.name AS list_name, l.scanner FROM schedules s JOIN target_lists l ON l.id = s.list_id "
                "WHERE s.enabled=1 AND (s.next_run_at IS NULL OR s.next_run_at <= ?)", (cron.utc_iso(now),))):
            try:
                nxt = cron.next_iso(s["cron"], zone, now)
            except cron.CronError as e:
                log(f"schedule {s['id']}: disabled, invalid ({e})")
                self.con.execute("UPDATE schedules SET enabled=0, next_run_at=NULL WHERE id=?", (s["id"],))
                continue
            if s["next_run_at"] is None:            # new or re-enabled: just work out the first firing
                self.con.execute("UPDATE schedules SET next_run_at=? WHERE id=?", (nxt, s["id"]))
                continue
            label = s["name"] or f"#{s['id']}"
            active = self.con.execute("SELECT id FROM runs WHERE list_id=? AND state IN ('queued','running')",
                                      (s["list_id"],)).fetchone()
            run_id = None
            if active:
                log(f"schedule {label}: skipped, run {active['id']} of this list is still going")
            else:
                run_id = self.con.execute(
                    "INSERT INTO runs (kind, list_id, list_name, schedule_id, triggered_by, state, queued_at, options) "
                    "VALUES (?,?,?,?,?,?,?,?)", (s["scanner"], s["list_id"], s["list_name"], s["id"],
                                                 f"schedule:{label}", "queued", db.now(), "{}")).lastrowid
                log(f"schedule {label}: queued run {run_id}")
            self.con.execute("UPDATE schedules SET next_run_at=?, last_fired_at=?, last_run_id=COALESCE(?, last_run_id) "
                             "WHERE id=?", (nxt, db.now(), run_id, s["id"]))

    def recover(self):
        n = self.con.execute("UPDATE runs SET state='failed', finished_at=?, error='interrupted by a restart' "
                             "WHERE state='running'", (db.now(),)).rowcount
        if n:
            log(f"marked {n} interrupted run(s) as failed")

    def start(self, run):
        run_id, scanner = run["id"], run["kind"]
        run_dir = os.path.join(config.RUNS_DIR, str(run_id))
        os.makedirs(run_dir, exist_ok=True)
        logf = os.path.join(run_dir, "log.txt")
        saved = db.rows(self.con.execute("SELECT value, sni, protocol FROM targets WHERE list_id=?",
                                         (run["list_id"],)))
        list_row = self.con.execute("SELECT options FROM target_lists WHERE id=?", (run["list_id"],)).fetchone()
        options = {**json.loads(list_row["options"] if list_row else "{}"), **json.loads(run["options"] or "{}")}
        policy = scope.load_policy(self.con)
        ext = "csv" if scanner == "tls" else "txt"
        tfile = os.path.join(run_dir, f"targets.{ext}")
        n_ok, skipped = targets.build_input(scanner, saved, policy, tfile)
        with open(logf, "w", encoding="utf-8") as fh:
            fh.write(f"Run {run_id}: {scanner} scan of '{run['list_name']}', {n_ok} target(s) in scope, "
                     f"{len(skipped)} skipped\n")
            for t, why in skipped[:500]:
                fh.write(f"  skipped {t}: {why}\n")
            if len(skipped) > 500:
                fh.write(f"  ... and {len(skipped) - 500} more\n")
        with open(os.path.join(run_dir, "skipped.json"), "w") as fh:
            json.dump(skipped, fh)
        self.con.execute("UPDATE runs SET state='running', started_at=?, run_dir=? WHERE id=?",
                         (db.now(), run_dir, run_id))
        if n_ok == 0:
            self.con.execute("UPDATE runs SET state='done', finished_at=?, exit_code=0, summary=?, error=? "
                             "WHERE id=?", (db.now(), json.dumps({"skipped": len(skipped)}),
                                            "no targets in scope", run_id))
            log(f"run {run_id}: nothing in scope")
            self.after(run_id)
            return
        cmd = [config.PYTHON, config.SCANNERS[scanner], tfile, "--json", os.path.join(run_dir, "result.json"),
               "-o", os.path.join(run_dir, "report.html"), "-q"] + option_args(scanner, options)
        env = {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "LANG": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1"}
        fh = open(logf, "a", encoding="utf-8")
        fh.write("$ " + " ".join(cmd[1:]) + "\n")
        fh.flush()
        p = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=run_dir,
                             env=env, start_new_session=True)
        fh.close()
        self.children[run_id] = (p, run_dir)
        self.con.execute("UPDATE runs SET pid=? WHERE id=?", (p.pid, run_id))
        log(f"run {run_id}: started {scanner} scan ({n_ok} targets), pid {p.pid}")

    def finish(self, run_id, p, run_dir):
        state = self.con.execute("SELECT state FROM runs WHERE id=?", (run_id,)).fetchone()["state"]
        code = p.returncode
        if state == "cancelled":
            self.con.execute("UPDATE runs SET finished_at=?, exit_code=? WHERE id=?", (db.now(), code, run_id))
            log(f"run {run_id}: cancelled")
            return
        result = os.path.join(run_dir, "result.json")
        skipped = len(json.load(open(os.path.join(run_dir, "skipped.json"))))
        if code in (0, 2) and os.path.exists(result):
            try:
                kind, n, counts = ingest.ingest_file(self.con, result, run_id)
                with open(result) as fh:
                    version = json.load(fh).get("version", "")
                self.con.execute("UPDATE runs SET state='done', finished_at=?, exit_code=?, summary=?, "
                                 "tool_version=? WHERE id=?",
                                 (db.now(), code, json.dumps({**counts, "assets": n, "skipped": skipped}),
                                  version, run_id))
                log(f"run {run_id}: done, {n} asset(s) {counts}")
                self.after(run_id)
                return
            except Exception as e:
                err = f"ingest failed: {e}"
                traceback.print_exc()
        else:
            try:
                with open(os.path.join(run_dir, "log.txt"), encoding="utf-8", errors="replace") as fh:
                    tail = fh.read()[-600:]
            except OSError:
                tail = ""
            err = f"scanner exited with code {code}. {tail.strip()[-400:]}"
        self.con.execute("UPDATE runs SET state='failed', finished_at=?, exit_code=?, error=? WHERE id=?",
                         (db.now(), code, err, run_id))
        log(f"run {run_id}: failed ({err[:120]})")
        self.after(run_id)

    def tick(self):
        self.fire_schedules()
        # finished children
        for run_id, (p, run_dir) in list(self.children.items()):
            if p.poll() is not None:
                del self.children[run_id]
                self.finish(run_id, p, run_dir)
        # cancellations
        for r in self.con.execute("SELECT id FROM runs WHERE state='cancelled' AND finished_at IS NULL"):
            if r["id"] in self.children:
                p, _ = self.children[r["id"]]
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            else:
                self.con.execute("UPDATE runs SET finished_at=? WHERE id=?", (db.now(), r["id"]))
        # queued runs
        free = config.MAX_CONCURRENT_RUNS - len(self.children)
        if free > 0:
            for r in db.rows(self.con.execute("SELECT * FROM runs WHERE state='queued' AND kind IN "
                                              "('ssh','tls','ike') ORDER BY id LIMIT ?", (free,))):
                try:
                    self.start(r)
                except Exception as e:
                    traceback.print_exc()
                    self.con.execute("UPDATE runs SET state='failed', finished_at=?, error=? WHERE id=?",
                                     (db.now(), f"could not start: {e}", r["id"]))
                    self.after(r["id"])

    def loop(self):
        self.recover()
        log(f"started (max {config.MAX_CONCURRENT_RUNS} concurrent runs)")
        stop = {"flag": False}
        signal.signal(signal.SIGTERM, lambda *a: stop.update(flag=True))
        signal.signal(signal.SIGINT, lambda *a: stop.update(flag=True))
        while not stop["flag"]:
            try:
                self.tick()
            except Exception:
                traceback.print_exc()
            time.sleep(TICK)
        for run_id, (p, _) in self.children.items():
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        log("stopped")


if __name__ == "__main__":
    Runner().loop()
