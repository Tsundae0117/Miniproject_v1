#!/usr/bin/env python3
"""
import_cve_csv.py : load YOUR CVE rules (cve_rules.csv) into Winnie's database. Edits none of her files.
Same style as her import_cis_csv.py.

  python import_cve_csv.py cve_rules.csv --db vulnscan.db [--yaml-out cve_rules.yaml]
  python import_cve_csv.py --link-results --db vulnscan.db      # after a scan: attach CVEs to failed results

What it does:
  1. adds one rule per CVE to the rulebook (rule_id = cve_id, rule_source 'nvd', severity from your CSV)
  2. stores each CVE in the cve_cache table (cve_id, cvss_score, description, affected_software)
  3. --link-results fills check_result_cves for every FAILED CVE result, so findings can show their CVE
run_pipeline.py --cve-csv does all of this automatically; use this script to load/inspect on its own.
CVE details must come from official sources (Microsoft Security Update Guide, NVD), written in your own words.
"""
import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
_team = os.environ.get("VULNSCAN_DIR") or str(HERE.parent / "database")      # repo layout: ../database
if Path(_team).is_dir():
    sys.path.append(_team)

import db  # noqa: E402  (Winnie's file)
from win_checks import cve  # noqa: E402


def load_rules(entries, db_path=None) -> int:
    db.init_db(db_path)
    return db.load_rules(cve.rules_from_entries(entries), db_path)


def load_cve_cache(entries, db_path=None) -> int:
    """Upsert every CVE into cve_cache."""
    db.init_db(db_path)
    with db.connect(db_path) as conn, db.transaction(conn):
        for e in entries:
            conn.execute(
                """INSERT INTO cve_cache (cve_id, cvss_score, description, affected_software, fetched_at)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(cve_id) DO UPDATE SET cvss_score=excluded.cvss_score,
                     description=excluded.description, affected_software=excluded.affected_software,
                     fetched_at=excluded.fetched_at""",
                (e.cve_id, e.cvss_score, e.description or e.title, e.affected_software, db.utc_now()))
    return len(entries)


def link_results(db_path=None) -> int:
    """Attach CVEs to FAILED check results whose rule_id is a cached CVE. Safe to repeat. Returns rows now linked."""
    with db.connect(db_path) as conn, db.transaction(conn):
        conn.execute(
            """INSERT OR IGNORE INTO check_result_cves (check_result_id, cve_id)
               SELECT cr.id, cr.rule_id FROM check_results cr
               JOIN cve_cache c ON c.cve_id = cr.rule_id WHERE cr.status = 'failed'""")
        return conn.execute("SELECT COUNT(*) AS n FROM check_result_cves").fetchone()["n"]


def write_yaml(entries, path) -> None:
    import yaml
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump({"rules": cve.rules_from_entries(entries)}, f, sort_keys=False, allow_unicode=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Load CVE rules from a CSV into the database")
    ap.add_argument("csv_file", nargs="?")
    ap.add_argument("--db", default=None)
    ap.add_argument("--yaml-out", help="also write the rules as a YAML rulebook file")
    ap.add_argument("--link-results", action="store_true", help="link failed CVE results to cve_cache")
    a = ap.parse_args(argv)
    if not a.csv_file and not a.link_results:
        ap.error("give a csv_file and/or --link-results")
    if a.csv_file:
        try:
            entries = cve.load_cve_csv(a.csv_file)
        except ValueError as exc:
            raise SystemExit(f"CSV problem: {exc}")
        n = load_rules(entries, a.db)
        load_cve_cache(entries, a.db)
        if a.yaml_out:
            write_yaml(entries, a.yaml_out)
        print(f"Loaded {len(entries)} CVE rule(s) into the rulebook ({n} rules touched) and cve_cache.")
    if a.link_results:
        print(f"check_result_cves now holds {link_results(a.db)} link(s).")


if __name__ == "__main__":
    main()
