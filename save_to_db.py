import argparse
import json

import db
import seed_data


def rdp_check(ports):
    """RDP-001 can be decided from the port scan alone (INTERFACE_CONTRACT)."""
    state = next((p["state"] for p in ports if p["port"] == 3389), None)
    if state is None:
        return None
    base = {"rule_id": "RDP-001", "expected_value": "TCP/3389 not open"}
    if state == "open":
        return {**base, "status": "failed", "observed_value": "TCP/3389 open"}
    if state == "closed":
        return {**base, "status": "passed", "observed_value": "TCP/3389 closed"}
    if state == "filtered":
        return {**base, "status": "not_checked",
                "reason_not_checked": "TCP/3389 filtered: no reply, state unknown"}
    return {**base, "status": "error", "reason_not_checked": "Probe error on TCP/3389"}


def build_host(h):
    ports = h.get("ports", [])
    host = {
        "ip": h["ip"],
        "is_reachable": bool(h.get("alive")),
        "winrm_status": "unknown",             # discover.py does no WinRM
        "discovery_method": h.get("alive_reason"),
        "ports": [
            {"port": p["port"], "protocol": p.get("protocol", "tcp"), "state": p["state"]}
            for p in ports if p["state"] in ("open", "closed", "filtered")
        ],
        "checks": [],
    }
    check = rdp_check(ports)
    if check:
        host["checks"].append(check)
    return host


def main():
    ap = argparse.ArgumentParser(description="Save a discover.py scan.json into the database")
    ap.add_argument("json_file")
    ap.add_argument("--db", default=None, help="database file (default: vulnscan.db)")
    ap.add_argument("--rules-yaml", default=None)
    ap.add_argument("--started-by", default="scanner")
    ap.add_argument("--i-have-authorization", action="store_true")
    args = ap.parse_args()
    if not args.i_have_authorization:
        ap.error("add --i-have-authorization to confirm permission to scan")

    with open(args.json_file, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("schema_version") != "1.0":
        raise SystemExit(f"Unexpected schema_version: {data.get('schema_version')!r}")

    db.init_db(args.db)
    if args.rules_yaml:
        db.load_rules_from_yaml(args.rules_yaml, args.db)
    else:
        with db.connect(args.db) as conn:
            n_rules = conn.execute("SELECT COUNT(*) AS n FROM rules").fetchone()["n"]
        if n_rules == 0:
            print("Rulebook is empty: loading seed_data.SAMPLE_RULES")
            db.load_rules(seed_data.SAMPLE_RULES, args.db)

    scan_id = db.create_scan(scope=data["scanner"]["source_cidr"],
                             authorization_confirmed=True,
                             started_by=args.started_by, db_path=args.db)
    try:
        for h in data["hosts"]:
            db.save_host_result(scan_id, build_host(h), db_path=args.db)
            for p in h.get("ports", []):
                if p["state"] == "error":
                    db.log_event(scan_id, f"Probe error on TCP/{p['port']}: {p.get('error')}",
                                 level="warning", host_ip=h["ip"], db_path=args.db)
        s = data.get("stats", {})
        db.log_event(scan_id,
                     f"{s.get('hosts_alive')} alive, {s.get('hosts_unknown')} unknown "
                     f"of {s.get('addresses_expanded')} addresses",
                     db_path=args.db)
        db.finish_scan(scan_id, "completed", args.db)
	
        # --- add these three lines ---
        with db.connect(args.db) as conn, db.transaction(conn):
            conn.execute("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?",
                         (data["scanner"]["started_at"], data["scanner"]["finished_at"], scan_id))
        # --- end of added lines ---
        print(f"Scan {scan_id} saved: {len(data['hosts'])} host(s)")
    except BaseException as exc:
        db.log_event(scan_id, f"Save aborted: {exc}", level="error", db_path=args.db)
        db.finish_scan(scan_id, "failed", args.db)
        raise


if __name__ == "__main__":
    main()