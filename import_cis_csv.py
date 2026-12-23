#!/usr/bin/env python3
"""
Load CIS (or any) benchmark recommendations into the CIS tables from a CSV file.
Run it later, once the team has a LICENSED copy of the benchmark. See cis_import_template.csv.

  python import_cis_csv.py my_cis.csv --benchmark "CIS Microsoft Windows 11 Enterprise" \\
        --version v3.0.0 --target-os "Windows 11" [--db vulnscan.db] [--link-rules]

CSV columns (header row required; only rec_number and title are mandatory):
  rec_number, title, section_title, profile_level (L1/L2/BL/NG/Other),
  assessment_type (Automated/Manual), check_method, expected_value, remediation_summary,
  project_severity (Critical/High/Medium/Low), notes, rule_id
Write titles/summaries in YOUR OWN words (CIS text is copyrighted).
If a row has rule_id and --link-rules is given, the rule is linked to that recommendation.
"""
import argparse
import csv

import db

COLS = ("rec_number", "title", "section_title", "profile_level", "assessment_type", "check_method",
        "expected_value", "remediation_summary", "project_severity", "notes")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_file")
    ap.add_argument("--benchmark", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--target-os")
    ap.add_argument("--publisher", default="CIS")
    ap.add_argument("--source-note")
    ap.add_argument("--license-note")
    ap.add_argument("--db", default=None)
    ap.add_argument("--link-rules", action="store_true")
    a = ap.parse_args()

    db.init_db(a.db)
    with open(a.csv_file, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    db._reject_secrets(rows, "csv")
    n = linked = 0
    with db.connect(a.db) as conn, db.transaction(conn):
        conn.execute(
            """INSERT INTO benchmarks (publisher,name,version,target_os,source_note,license_note,added_at)
               VALUES (?,?,?,?,?,?,?) ON CONFLICT(publisher,name,version) DO NOTHING""",
            (a.publisher, a.benchmark, a.version, a.target_os, a.source_note, a.license_note, db.utc_now()))
        bid = conn.execute("SELECT id FROM benchmarks WHERE publisher=? AND name=? AND version=?",
                           (a.publisher, a.benchmark, a.version)).fetchone()["id"]
        for i, r in enumerate(rows, start=2):
            if not (r.get("rec_number") or "").strip() or not (r.get("title") or "").strip():
                raise SystemExit(f"Row {i}: rec_number and title are required.")
            v = {c: (r.get(c) or "").strip() or None for c in COLS}
            v["assessment_type"] = v["assessment_type"] or "Automated"
            conn.execute(
                """INSERT INTO benchmark_recommendations
                     (benchmark_id,rec_number,section_title,title,profile_level,assessment_type,
                      check_method,expected_value,remediation_summary,project_severity,notes,added_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(benchmark_id,rec_number) DO UPDATE SET
                     section_title=excluded.section_title,title=excluded.title,
                     profile_level=excluded.profile_level,assessment_type=excluded.assessment_type,
                     check_method=excluded.check_method,expected_value=excluded.expected_value,
                     remediation_summary=excluded.remediation_summary,
                     project_severity=excluded.project_severity,notes=excluded.notes""",
                (bid, v["rec_number"], v["section_title"], v["title"], v["profile_level"],
                 v["assessment_type"], v["check_method"], v["expected_value"],
                 v["remediation_summary"], v["project_severity"], v["notes"], db.utc_now()))
            n += 1
            rid = (r.get("rule_id") or "").strip()
            if a.link_rules and rid:
                rec = conn.execute("SELECT id FROM benchmark_recommendations WHERE benchmark_id=? AND rec_number=?",
                                   (bid, v["rec_number"])).fetchone()["id"]
                if not conn.execute("SELECT 1 FROM rules WHERE rule_id=?", (rid,)).fetchone():
                    raise SystemExit(f"Row {i}: rule_id {rid!r} is not in the rulebook.")
                conn.execute("INSERT OR IGNORE INTO rule_benchmark_map (rule_id,recommendation_id) VALUES (?,?)",
                             (rid, rec))
                linked += 1
    print(f"Loaded {n} recommendation(s) into benchmark '{a.benchmark} {a.version}'; {linked} rule link(s).")


if __name__ == "__main__":
    main()
