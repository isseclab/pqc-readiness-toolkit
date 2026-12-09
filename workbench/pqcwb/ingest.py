"""Load tool output into assets/observations, using pqc_report.py's parsing so the CLI report and the
workbench classify results identically."""
import json
import os
import sys

from . import config
from .db import now

if config.TOOLS not in sys.path:
    sys.path.insert(0, config.TOOLS)
for _sub in ("ssh", "tls"):
    _p = os.path.join(config.TOOLS, _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _report():
    import pqc_report
    return pqc_report


def pq_algorithms(asset):
    rpt = _report()
    out = []
    for name in asset.get("algorithms", {}).get("kex", []):
        info = rpt.classify(name)
        if info["family"] in rpt.PQ_FAMILIES and info["name"] not in out:
            out.append(info["name"])
    return out


def asset_key(a):
    return f"{a['category']}:{a['name']}"


def ingest_file(con, path, run_id, observed_at=None):
    """Returns (kind, n_assets_seen, summary_counts). No-response results are counted, not stored."""
    rpt = _report()
    kind, payload = rpt.load(path)
    if kind is None:
        raise ValueError(f"unrecognised result file: {payload}")
    assets = rpt.normalise(kind, payload, path)
    t = observed_at or now()
    counts = {"ready": 0, "partial": 0, "not_ready": 0, "error": 0}
    con.execute("BEGIN")
    try:
        for a in assets:
            counts[a["status"]] = counts.get(a["status"], 0) + 1
            if a["status"] == "error":
                # No response (nothing at that address, port closed, filtered...). Not an asset: it's only
                # counted in the run summary, and a known asset keeps its last real status.
                continue
            key = asset_key(a)
            row = con.execute("SELECT id FROM assets WHERE category=? AND key=?", (a["category"], key)).fetchone()
            if row:
                asset_id = row["id"]
            else:
                asset_id = con.execute(
                    "INSERT INTO assets (category, key, display_name, first_seen, last_seen) VALUES (?,?,?,?,?)",
                    (a["category"], key, a["name"], t, t)).lastrowid
            detail = {k: a.get(k) for k in ("findings", "recommendations", "algorithms", "cert", "endpoint",
                                            "service", "protocol", "role", "tls_versions", "ikev1", "identified", "fix")
                      if a.get(k) not in (None, [], {})}
            obs_id = con.execute(
                "INSERT INTO observations (asset_id, run_id, observed_at, status, summary, negotiated, software, "
                "issues_high, issues_low, pq_algorithms, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (asset_id, run_id, t, a["status"], a.get("summary", ""), a.get("negotiated", ""),
                 (a.get("software") or "")[:300], int(a.get("issues_high") or 0), int(a.get("issues_low") or 0),
                 json.dumps(pq_algorithms(a)), json.dumps(detail, default=str))).lastrowid
            con.execute("UPDATE assets SET last_seen=?, current_status=?, current_observation_id=?, display_name=? "
                        "WHERE id=?", (t, a["status"], obs_id, a["name"], asset_id))
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return kind, sum(1 for a in assets if a["status"] != "error"), counts
