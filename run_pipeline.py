##!/usr/bin/env python3
"""
run_pipeline.py : Shima's scan JSON -> WinRM checks (this module) -> Winnie's database.

It does NOT edit anyone's file. It borrows Winnie's import_scan_json.py as it is and swaps in a wrapper around
its build_host() for the duration of the run, so every host gets our checks before db.save_host_result().
Everything except the options below is passed straight to import_scan_json.py.

  python run_pipeline.py nmap_scan.json --i-have-authorization --db vulnscan.db ^
      --rules-yaml rules_sample.yaml --rules-yaml rules_nmap_exposure.yaml --winrm-user labadmin
  (password: env WINCHECK_PASS, else you are asked. It is never taken from the command line.)

  python run_pipeline.py scan.json --i-have-authorization --db test.db --mock-evidence tests/fixtures/mock_evidence.json

  Add --cve-csv cve_rules.csv to also check your hand-written CVE list (see README, 'CVE rules').
      (no VM needed: canned evidence, for a Mac demo)

Winnie's/Shima's files (db.py, import_scan_json.py, ...) are found in ../database automatically, or set VULNSCAN_DIR.
Authorised lab VMs only.
"""
import argparse
import getpass
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
_team = os.environ.get("VULNSCAN_DIR") or str(HERE.parent / "database")   # repo layout: ../database
if Path(_team).is_dir():
    sys.path.append(_team)

from win_checks import MockCollector, WinRMCredentials, merge_into_host, run_windows_checks  # noqa: E402


def run(argv=None) -> None:
    ap = argparse.ArgumentParser(
        description="Run Windows checks over WinRM and save through Winnie's importer.",
        epilog="All other options (json_file, --db, --rules-yaml, --scope, --i-have-authorization ...) go to "
               "import_scan_json.py unchanged.")
    ap.add_argument("--winrm-user", help="admin account on the target VMs (password: env WINCHECK_PASS or prompt)")
    ap.add_argument("--winrm-https", action="store_true", help="use WinRM over HTTPS (5986) instead of HTTP (5985)")
    ap.add_argument("--winrm-port", type=int)
    ap.add_argument("--winrm-timeout", type=int, default=30)
    ap.add_argument("--winrm-insecure-tls", action="store_true", help="skip HTTPS certificate validation (lab only)")
    ap.add_argument("--cve-csv", help="your cve_rules.csv: also check each CVE (build/revision vs fixed build)")
    ap.add_argument("--mock-evidence", help="JSON file of canned evidence {ip: evidence}; no WinRM is used")
    mine, rest = ap.parse_known_args(argv)

    import import_scan_json                       # Winnie's file, used as is

    cve_entries = None
    if mine.cve_csv:
        import import_cve_csv
        import yaml
        from win_checks import cve as cve_mod
        if "--rules-yaml" not in rest:
            ap.error("--cve-csv needs at least one --rules-yaml (e.g. rules_sample.yaml) so the normal rules are loaded too")
        try:
            cve_entries = cve_mod.load_cve_csv(mine.cve_csv)
        except ValueError as exc:
            ap.error(f"CVE CSV problem: {exc}")
        tmp_yaml = Path(tempfile.mkdtemp()) / "cve_rules_generated.yaml"
        tmp_yaml.write_text(yaml.safe_dump({"rules": cve_mod.rules_from_entries(cve_entries)}, sort_keys=False), encoding="utf-8")
        rest += ["--rules-yaml", str(tmp_yaml)]                 # Winnie's importer loads our CVE rules like any rulebook

    collector, creds = None, None
    if mine.mock_evidence:
        collector = MockCollector(mine.mock_evidence)
    else:
        user = mine.winrm_user or os.environ.get("WINCHECK_USER")
        if user:
            pw = os.environ.get("WINCHECK_PASS") or getpass.getpass(f"WinRM password for {user}: ")
            creds = WinRMCredentials(user, pw, port=mine.winrm_port, use_https=mine.winrm_https,
                                     verify_tls=not mine.winrm_insecure_tls, timeout=mine.winrm_timeout)
        else:
            print("[win_checks] no --winrm-user: WinRM rules will be saved as not_checked (no credentials)")

    original = import_scan_json.build_host

    def build_with_winrm(h, enabled_rule_ids, scaninfo):
        host = original(h, enabled_rule_ids, scaninfo)            # Winnie's host dict (ports, RDP-001, ...)
        try:
            win = run_windows_checks(h, creds, scaninfo, collector=collector, enabled_rules=enabled_rule_ids,
                                     cve_entries=cve_entries)
            merge_into_host(host, win)
            counts = Counter(c["status"] for c in host["checks"])
            print(f"[win_checks] {h['ip']}: winrm={host['winrm_status']}  " +
                  "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        except Exception as exc:                                  # never abort the whole scan because of one host
            print(f"[win_checks] {h.get('ip')}: skipped ({type(exc).__name__}); WinRM rules stored as not_checked")
        return host

    saved_argv = sys.argv
    import_scan_json.build_host = build_with_winrm
    sys.argv = ["import_scan_json.py"] + rest
    try:
        import_scan_json.main()
        if cve_entries:                                           # after the scan: fill cve_cache and link failed CVE results
            dbp = argparse.ArgumentParser(add_help=False)
            dbp.add_argument("--db", default=None)
            db_path = dbp.parse_known_args(rest)[0].db
            import_cve_csv.load_cve_cache(cve_entries, db_path)
            print(f"[win_checks] CVE results linked: {import_cve_csv.link_results(db_path)}")
    finally:
        import_scan_json.build_host = original
        sys.argv = saved_argv


if __name__ == "__main__":
    run()
