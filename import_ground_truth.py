#!/usr/bin/env python3
"""
Load KNOWN answers for a scan so the database can compute detection accuracy and false-positive rate.

  python import_ground_truth.py ground_truth.csv --scan-id 1 [--db vulnscan.db]

CSV columns: host_ip, rule_id, expected (present|absent), source_note
  present = the weakness really exists on that host (e.g. you opened port 445 on purpose)
  absent  = the host really is fine for that rule
Only enter what you KNOW (e.g. listeners you started yourself). Results: v_eval_metrics.
"""
import argparse
import csv

import db


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_file")
    ap.add_argument("--scan-id", type=int, required=True)
    ap.add_argument("--db", default=None)
    a = ap.parse_args()
    db.init_db(a.db)
    with open(a.csv_file, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    n = 0
    with db.connect(a.db) as conn, db.transaction(conn):
        if not conn.execute("SELECT 1 FROM scans WHERE id=?", (a.scan_id,)).fetchone():
            raise SystemExit(f"scan {a.scan_id} does not exist")
        for i, r in enumerate(rows, start=2):
            exp = (r.get("expected") or "").strip().lower()
            if exp not in ("present", "absent"):
                raise SystemExit(f"Row {i}: expected must be present or absent")
            if not conn.execute("SELECT 1 FROM rules WHERE rule_id=?", (r["rule_id"].strip(),)).fetchone():
                raise SystemExit(f"Row {i}: unknown rule_id {r['rule_id']!r}")
            conn.execute(
                """INSERT INTO evaluation_ground_truth (scan_id,host_ip,rule_id,expected,source_note,added_at)
                   VALUES (?,?,?,?,?,?) ON CONFLICT(scan_id,host_ip,rule_id)
                   DO UPDATE SET expected=excluded.expected, source_note=excluded.source_note""",
                (a.scan_id, r["host_ip"].strip(), r["rule_id"].strip(), exp,
                 (r.get("source_note") or "").strip() or None, db.utc_now()))
            n += 1
    print(f"Loaded {n} ground-truth row(s) for scan {a.scan_id}.")


if __name__ == "__main__":
    main()
