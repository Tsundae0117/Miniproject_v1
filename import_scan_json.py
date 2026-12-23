#!/usr/bin/env python3
"""
import_scan_json.py : save a scanner JSON (schema_version "1.0") into the database.

This is the DATABASE side of the pipeline. It reads the file the scanner teammate's own
nmap_to_json.py / discover.py writes, WITHOUT any change to her scripts, and adds:
  * hostname and service names stored per host/port
  * port-exposure rules decided from the port data (port_rules.py)
  * provenance: tool, version, command, timings, file hash (scan_sources)
  * duplicate protection: the same file cannot be imported twice
  * the scanner's own start/finish time on the scan

  python import_scan_json.py nmap_scan.json --i-have-authorization --db vulnscan.db ^
      --rules-yaml rules_sample.yaml --rules-yaml rules_nmap_exposure.yaml ^
      --scope "127.0.0.1-6" --notes "Loopback lab scan on one machine"
"""
import argparse
import json

import db
import port_rules
import seed_data


def build_host(h, enabled_rule_ids, scaninfo):
    h = {**h, "is_reachable": bool(h.get("alive"))}
    return {
        "ip": h["ip"],
        "hostname": h.get("ptr") or h.get("hostname"),
        "is_reachable": h["is_reachable"],
        "winrm_status": "unknown",             # Nmap / discover.py do no WinRM
        "discovery_method": h.get("alive_reason"),
        "ports": [
            {"port": p["port"], "protocol": p.get("protocol", "tcp"), "state": p["state"],
             "service_name": p.get("service_name"), "service_version": p.get("service_version"),
             "latency_ms": p.get("latency_ms")}
            for p in h.get("ports", []) if p["state"] in ("open", "closed", "filtered")
        ],
        "checks": port_rules.evaluate_enabled(h, enabled_rule_ids, scaninfo),
    }


def main():
    ap = argparse.ArgumentParser(description="Save a scanner JSON (schema 1.0) into the database")
    ap.add_argument("json_file")
    ap.add_argument("--db", default=None, help="database file (default: vulnscan.db)")
    ap.add_argument("--rules-yaml", action="append", default=None, help="rulebook YAML; repeatable")
    ap.add_argument("--scope", default=None, help="override the scope text (default: source_cidr in the file)")
    ap.add_argument("--started-by", default="scanner")
    ap.add_argument("--notes", default=None, help="free-text label (e.g. lab setup)")
    ap.add_argument("--sample", action="store_true", help="mark this scan as sample/test data")
    ap.add_argument("--allow-duplicate", action="store_true")
    ap.add_argument("--i-have-authorization", action="store_true")
    args = ap.parse_args()
    if not args.i_have_authorization:
        ap.error("add --i-have-authorization to confirm permission to scan")

    with open(args.json_file, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("schema_version") != "1.0":
        raise SystemExit(f"Unexpected schema_version: {data.get('schema_version')!r}")

    db.init_db(args.db)
    digest = db.sha256_of_file(args.json_file)
    prior = db.find_scan_by_sha256(digest, args.db)
    if prior and not args.allow_duplicate:
        raise SystemExit(f"This file was already imported as scan {prior}. Use --allow-duplicate to import it again.")

    if args.rules_yaml:
        for y in args.rules_yaml:
            db.load_rules_from_yaml(y, args.db)
    else:
        with db.connect(args.db) as conn:
            n_rules = conn.execute("SELECT COUNT(*) AS n FROM rules").fetchone()["n"]
        if n_rules == 0:
            print("Rulebook is empty: loading seed_data.SAMPLE_RULES")
            db.load_rules(seed_data.SAMPLE_RULES, args.db)
    with db.connect(args.db) as conn:
        enabled = [r["rule_id"] for r in conn.execute("SELECT rule_id FROM rules WHERE enabled = 1")]

    scanner = data.get("scanner", {})
    scope = args.scope or scanner.get("source_cidr")
    if not scope:
        raise SystemExit("No scope: the file has no scanner.source_cidr; pass --scope")
    scan_id = db.create_scan(scope=scope, authorization_confirmed=True, started_by=args.started_by,
                             is_sample=args.sample, notes=args.notes,
                             started_at=scanner.get("started_at"), db_path=args.db)
    try:
        for h in data["hosts"]:
            db.save_host_result(scan_id, build_host(h, enabled, data.get("scaninfo")), db_path=args.db)
            for p in h.get("ports", []):
                if p["state"] == "error":
                    db.log_event(scan_id, f"Probe error on TCP/{p['port']}: {p.get('error')}",
                                 level="warning", host_ip=h["ip"], db_path=args.db)
        s = data.get("stats", {})
        db.log_event(scan_id, f"{s.get('hosts_alive')} alive, {s.get('hosts_unknown')} unknown "
                              f"of {s.get('addresses_expanded')} addresses", db_path=args.db)
        db.record_scan_source(scan_id, source_file=args.json_file, sha256=digest, scanner=scanner,
                              stats=s, json_schema_version=data.get("schema_version"), db_path=args.db)
        db.finish_scan(scan_id, "completed", args.db, finished_at=scanner.get("finished_at"))
        print(f"Scan {scan_id} saved: {len(data['hosts'])} host(s)")
    except BaseException as exc:
        db.log_event(scan_id, f"Save aborted: {exc}", level="error", db_path=args.db)
        db.finish_scan(scan_id, "failed", args.db)
        raise


if __name__ == "__main__":
    main()
