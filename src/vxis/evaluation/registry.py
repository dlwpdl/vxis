"""Local registry for human-confirmed report quality regressions."""

import argparse
import json
import sqlite3
from pathlib import Path

from .report_qa import check, digest, evaluate


def register(db, manifest, failed, case_id, reviewer, note):
    result = evaluate(manifest, failed)
    case = next((c for c in manifest["cases"] if c["id"] == case_id), None)
    check(case and case["split"] != "blind", "unknown or private case")
    check(
        reviewer.strip()
        and reviewer.strip().casefold() != failed["producer"].strip().casefold()
        and note.strip(),
        "independent reviewer and rationale required",
    )
    reason = dict((r["id"], r["reason"]) for r in result["review"]).get(case_id)
    check(
        reason in {"citation", "disagreement", "duplicate", "missing"}, "no confirmed report defect"
    )
    with db:
        db.execute("""CREATE TABLE IF NOT EXISTS cases (
        manifest TEXT, case_id TEXT, failed_run TEXT, reason TEXT, reviewer TEXT,
        note TEXT, recorded_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(manifest,case_id))""")
        cur = db.execute(
            """INSERT INTO cases (manifest,case_id,failed_run,reason,reviewer,note)
        VALUES (?,?,?,?,?,?) ON CONFLICT(manifest,case_id) DO NOTHING""",
            (digest(manifest), case_id, result["hash"], reason, reviewer.strip(), note.strip()),
        )
    return "registered" if cur.rowcount else "already registered"


def replay(db, manifest, run):
    result = evaluate(manifest, run)
    rows = db.execute(
        "SELECT case_id,reason,failed_run FROM cases WHERE manifest=? ORDER BY case_id",
        (digest(manifest),),
    ).fetchall()
    check(rows, "no confirmed cases for this manifest")
    errors = {r["id"]: r["reason"] for r in result["review"]}
    return [
        {
            "id": key,
            "original": reason,
            "current": errors.get(key, "pass"),
            "source_run": origin,
            "checked_run": result["hash"],
        }
        for key, reason, origin in rows
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["register", "replay"])
    for arg in ("database", "manifest", "run"):
        parser.add_argument(arg, type=Path)
    for arg in ("case", "reviewer", "note"):
        parser.add_argument("--" + arg, default="")
    args = parser.parse_args()
    m, r = [json.loads(p.read_text(encoding="utf-8-sig")) for p in (args.manifest, args.run)]
    if args.action == "replay":
        db = sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True)
    else:
        db = sqlite3.connect(args.database)
    try:
        if args.action == "register":
            print(register(db, m, r, args.case, args.reviewer, args.note))
            return 0
        checks = replay(db, m, r)
        print(json.dumps(checks, indent=2))
        return int(any(c["current"] != "pass" for c in checks))
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
