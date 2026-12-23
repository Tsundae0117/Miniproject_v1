"""
verify.py : automated self-check for the database part. Run:  python verify.py

It uses a TEMPORARY database, so it never touches vulnscan.db.
Prints PASS/FAIL for each rule of the design and exits with code 0 only if everything passes.
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

import db
import queries as q
import seed_data

RESULTS: list[tuple[bool, str]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    RESULTS.append((bool(condition), name))
    print(f"  [{'PASS' if condition else 'FAIL'}] {name}" + (f"  -> {detail}" if detail and not condition else ""))


def raises(exc_types, func, *args, **kwargs) -> bool:
    try:
        func(*args, **kwargs)
    except exc_types:
        return True
    except Exception:
        return False
    return False


def main() -> int:
    tmp = tempfile.TemporaryDirectory()
    path = Path(tmp.name) / "verify.db"

    print("1. Schema and connection safety")
    db.init_db(path)
    db.init_db(path)  # second call must not fail (idempotent)
    check("init_db() can be run twice safely", True)
    with db.connect(path) as conn:
        check("foreign_keys PRAGMA is ON", conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1)
        check("WAL journal mode is ON", conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal")
        check("foreign key violation is rejected",
              raises(sqlite3.IntegrityError, conn.execute,
                     "INSERT INTO hosts (scan_id, ip) VALUES (9999, '10.0.0.1')"))
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        check("no table or column can hold passwords",
              not any(db._SECRET_KEY_PATTERN.search(c[1]) for t in tables
                      for c in conn.execute(f"PRAGMA table_info({t})")))

    print("2. Scan authorization and input rules")
    check("scan without authorization is refused",
          raises(PermissionError, db.create_scan, "10.0.0.0/24", False, db_path=path))
    check("scan without scope is refused", raises(ValueError, db.create_scan, " ", True, db_path=path))
    db.load_rules(seed_data.SAMPLE_RULES, path)
    sid = db.create_scan("10.0.0.0/24", True, "verify", "verify run", is_sample=True, db_path=path)
    check("credential-like keys are rejected",
          raises(ValueError, db.save_host_result, sid,
                 {"ip": "10.0.0.5", "is_reachable": True, "winrm_password": "x"}, db_path=path))
    check("unknown rule_id is rejected",
          raises(ValueError, db.save_host_result, sid,
                 {"ip": "10.0.0.6", "checks": [{"rule_id": "NOPE-1", "status": "passed"}]}, db_path=path))
    check("not_checked without a reason is rejected",
          raises(ValueError, db.save_host_result, sid,
                 {"ip": "10.0.0.7", "checks": [{"rule_id": "FW-001", "status": "not_checked"}]}, db_path=path))
    check("invalid severity in a rule is rejected",
          raises(ValueError, db.load_rules, [{"rule_id": "X-1", "title": "t", "default_severity": "Severe"}], path))
    with db.connect(path) as conn:
        conn.execute("INSERT INTO hosts (scan_id, ip) VALUES (?, '10.9.9.9')", (sid,))
        check("DB itself rejects a 'failed' result that has no severity",
              raises(sqlite3.IntegrityError, conn.execute,
                     "INSERT INTO check_results (host_id, rule_id, status, checked_at) "
                     "SELECT id, 'FW-001', 'failed', 'x' FROM hosts WHERE ip = '10.9.9.9'"))
        conn.execute("DELETE FROM hosts WHERE ip = '10.9.9.9'")

    print("3. 'not_checked' is never 'passed'")
    db.save_host_result(sid, {"ip": "10.0.0.20", "hostname": "AUTHFAIL", "is_reachable": True,
                              "winrm_status": "auth_failed"}, db_path=path)
    db.save_host_result(sid, {"ip": "10.0.0.21", "hostname": "OFFLINE", "is_reachable": False,
                              "winrm_status": "unreachable"}, db_path=path)
    db.save_host_result(sid, {"ip": "10.0.0.22", "hostname": "OK", "is_reachable": True, "winrm_status": "ok",
                              "checks": [{"rule_id": "FW-001", "status": "failed", "observed_value": "Off",
                                          "expected_value": "On"},
                                         {"rule_id": "SMB-001", "status": "passed"}]}, db_path=path)
    db.finish_scan(sid, "completed", path)
    comp = {r["ip"]: r for r in q.host_compliance(sid, path)}
    n_rules = len(seed_data.SAMPLE_RULES)
    check("auth-failed host: all rules stored as not_checked, 0 passed",
          comp["10.0.0.20"]["not_checked"] == n_rules and comp["10.0.0.20"]["passed"] == 0)
    check("auth-failed host: compliance % is None (not 100%)", comp["10.0.0.20"]["compliance_pct"] is None)
    check("unreachable host: all rules not_checked", comp["10.0.0.21"]["not_checked"] == n_rules)
    check("failed result without severity gets the rule's default severity",
          [f for f in q.findings(sid, db_path=path) if f["ip"] == "10.0.0.22"][0]["severity"] == "High")
    check("compliance excludes not_checked from the denominator (1 passed, 1 failed = 50%)",
          comp["10.0.0.22"]["compliance_pct"] == 50.0 and comp["10.0.0.22"]["not_checked"] == n_rules - 2)
    risk = {r["ip"]: r["risk"] for r in q.network_map(sid, path)}
    check("map: unchecked hosts shown as 'Not checked', never 'Clean'",
          risk["10.0.0.20"] == "Not checked" and risk["10.0.0.21"] == "Not checked")
    check("map: failed host shows its worst severity", risk["10.0.0.22"] == "High")
    summ = q.scan_summary(sid, path)
    check("summary counts add up to total results",
          summ["passed"] + summ["failed"] + summ["not_checked"] + summ["error"] == 3 * n_rules)

    print("4. Safe handling of hostile text")
    evil = "x'); DROP TABLE hosts;--"
    db.save_host_result(sid, {"ip": "10.0.0.30", "hostname": evil, "is_reachable": True}, db_path=path)
    with db.connect(path) as conn:
        check("SQL-injection style text is stored as plain text, tables survive",
              conn.execute("SELECT hostname FROM hosts WHERE ip='10.0.0.30'").fetchone()[0] == evil)

    print("4b. HTML viewer (view_db.py)")
    import view_db
    xss = "<script>alert(1)</script>"
    db.save_host_result(sid, {"ip": "10.0.0.31", "hostname": xss, "is_reachable": True}, db_path=path)
    page = view_db.build_page(path, sid)
    check("viewer page is generated", page.startswith("<!doctype html>") and "Database Viewer" in page)
    check("viewer escapes hostile HTML from the database",
          xss not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page)
    check("viewer loads nothing from the internet", "http://" not in page.replace("http://www.w3.org", "")
          and "https://" not in page)

    print("5. Scan comparison (uses the sample data)")
    sample_db = Path(tmp.name) / "sample.db"
    seed_data.seed(sample_db)
    cmp_ = q.compare_scans(1, 2, sample_db)
    ident = lambda key: sorted((i["ip"], i["rule_id"]) for i in cmp_[key])
    check("NEW  = RDP host gets PWD-001", ident("new") == [("192.168.56.13", "PWD-001")])
    check("FIXED = firewall-off host fixed FW-001 and ACC-001",
          ident("fixed") == [("192.168.56.11", "ACC-001"), ("192.168.56.11", "FW-001")])
    check("UNCHANGED = SMBv1 and RDP findings",
          ident("unchanged") == [("192.168.56.12", "SMB-001"), ("192.168.56.13", "RDP-001")])
    check("auth-failed host never produces fixed/new findings",
          not any(i["ip"] == "192.168.56.14" for k in ("new", "fixed", "unchanged") for i in cmp_[k]))
    tr = q.trend(sample_db)
    check("trend: 4 failed findings in scan 1, 3 in scan 2", [t["failed_total"] for t in tr] == [4, 3])
    rep = {(r["ip"], r["rule_id"]) for r in q.repeat_offenders(2, sample_db)}
    check("repeat offenders: SMB-001 and RDP-001", rep == {("192.168.56.12", "SMB-001"), ("192.168.56.13", "RDP-001")})
    check("sample scans are flagged is_sample", all(s["is_sample"] == 1 for s in q.list_scans(sample_db)))

    # A fixed finding must not be claimed 'fixed' if the new scan could not check it.
    unverified = Path(tmp.name) / "unverified.db"
    db.init_db(unverified)
    db.load_rules(seed_data.SAMPLE_RULES, unverified)
    a = db.create_scan("10.1.0.0/24", True, db_path=unverified)
    db.save_host_result(a, {"ip": "10.1.0.5", "is_reachable": True, "winrm_status": "ok",
                            "checks": [{"rule_id": "SMB-001", "status": "failed"}]}, db_path=unverified)
    db.finish_scan(a, "completed", unverified)
    b = db.create_scan("10.1.0.0/24", True, db_path=unverified)
    db.save_host_result(b, {"ip": "10.1.0.5", "is_reachable": True, "winrm_status": "auth_failed"},
                        db_path=unverified)
    db.finish_scan(b, "completed", unverified)
    c2 = q.compare_scans(a, b, unverified)
    check("finding that could not be re-checked is 'not_verified', NOT 'fixed'",
          len(c2["fixed"]) == 0 and len(c2["not_verified"]) == 1)

    print("6. Parallel scan workers (no 'database is locked')")
    par = Path(tmp.name) / "parallel.db"
    db.init_db(par)
    db.load_rules(seed_data.SAMPLE_RULES, par)
    psid = db.create_scan("10.2.0.0/24", True, db_path=par)
    errors: list[BaseException] = []

    def worker(n: int) -> None:
        try:
            for i in range(10):
                db.save_host_result(psid, {
                    "ip": f"10.2.{n}.{i}", "is_reachable": True, "winrm_status": "ok",
                    "ports": [{"port": 445, "state": "open"}],
                    "checks": [{"rule_id": "SMB-001", "status": "failed", "observed_value": "True"}],
                }, db_path=par)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    with db.connect(par) as conn:
        total = conn.execute("SELECT COUNT(*) FROM hosts WHERE scan_id = ?", (psid,)).fetchone()[0]
    check("8 threads x 10 hosts written with no errors", not errors and total == 80,
          detail=str(errors[:1]) + f" hosts={total}")

    print("7. Seed script safety and YAML rulebook")
    real = Path(tmp.name) / "real.db"
    db.init_db(real)
    db.create_scan("10.3.0.0/24", True, "real user", db_path=real)  # is_sample defaults to 0
    check("seed --reset refuses a database that holds real scans", seed_data._has_real_scans(real))
    try:
        import yaml  # noqa: F401
        y = Path(tmp.name) / "yaml.db"
        db.init_db(y)
        loaded = db.load_rules_from_yaml(Path(__file__).with_name("rules_sample.yaml"), y)
        check("rules_sample.yaml loads all rules", loaded == len(seed_data.SAMPLE_RULES))
    except ImportError:
        print("  [SKIP] PyYAML not installed (only needed for YAML rulebooks: pip install pyyaml)")

    print("8. v2: migration, Nmap import, provenance, evaluation, CIS tables")
    import json
    import subprocess
    import port_rules
    here = Path(__file__).resolve().parent
    fx = here / "tests" / "fixtures"
    # the scanner teammate's files live in her own part of the repo; run those checks only if present
    HAVE = (here / "nmap_to_json.py").exists() and (fx / "nmap_fake.xml").exists()
    if HAVE:
        import nmap_to_json
    else:
        print("  [SKIP] scanner files (nmap_to_json.py, tests/fixtures/nmap_fake.xml) not in this folder")

    # 8a. a version-1 database is upgraded without losing data, and a backup is made
    old = Path(tmp.name) / "old_v1.db"
    c1 = sqlite3.connect(str(old))
    c1.executescript((fx / "schema_v1.sql").read_text(encoding="utf-8"))
    c1.execute("INSERT INTO scans (started_at,status,scope,authorization_confirmed) VALUES ('2026-01-01T00:00:00Z','completed','10.0.0.0/24',1)")
    c1.execute("INSERT INTO rules (rule_id,title,default_severity) VALUES ('X-1','old rule','Low')")
    c1.commit(); c1.close()
    check("v1 database is detected as version 1", db.get_schema_version(old) == 1)
    db.init_db(old)
    with db.connect(old) as conn:
        check("migration keeps old scans and rules",
              conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1 and
              conn.execute("SELECT data_source FROM rules WHERE rule_id='X-1'").fetchone()[0] == "winrm")
        check("migration adds ports.latency_ms", db._has_column(conn, "ports", "latency_ms"))
    check("migrated database reports version 2", db.get_schema_version(old) == 2)
    check("a backup file was written before migrating", any(Path(tmp.name).glob("old_v1.db.v1-backup-*")))
    db.init_db(old)
    check("running init_db again on v2 is harmless", db.get_schema_version(old) == 2)

    nd = Path(tmp.name) / "nmap.db"
    db.init_db(nd)
    db.load_rules(seed_data.SAMPLE_RULES, nd)
    db.load_rules_from_yaml(here / "rules_nmap_exposure.yaml", nd)

    if HAVE:
        # 8b. real Nmap file (teammate's) -> JSON -> database
        data = nmap_to_json.convert(str(fx / "nmap_fake.xml"), "127.0.0.0/29")
        check("scanner's nmap_to_json: 6 hosts, 11 ports each",
              len(data["hosts"]) == 6 and all(len(h["ports"]) == 11 for h in data["hosts"]))
        jf = Path(tmp.name) / "nmap_scan.json"
        jf.write_text(json.dumps(data), encoding="utf-8")
        cmd = [sys.executable, str(Path(__file__).with_name("import_scan_json.py")), str(jf), "--db", str(nd),
               "--i-have-authorization", "--rules-yaml", str(Path(__file__).with_name("rules_sample.yaml")),
               "--rules-yaml", str(Path(__file__).with_name("rules_nmap_exposure.yaml")),
               "--scope", "127.0.0.1-6"]
        r1 = subprocess.run(cmd, capture_output=True, text=True)
        check("import_scan_json.py imports the real Nmap file", r1.returncode == 0, r1.stderr[-300:])
        r2 = subprocess.run(cmd, capture_output=True, text=True)
        check("importing the same file twice is refused", r2.returncode != 0 and "already imported" in (r2.stderr + r2.stdout))
        with db.connect(nd) as conn:
            n_hosts = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
            smb = conn.execute("SELECT COUNT(*) FROM v_findings WHERE rule_id='EXP-SMB-445'").fetchone()[0]
            rdp = conn.execute("SELECT COUNT(*) FROM check_results WHERE rule_id='RDP-001' AND status='passed'").fetchone()[0]
            ldap = conn.execute("SELECT ip FROM v_findings WHERE rule_id='EXP-LDAP-389'").fetchall()
            host1 = conn.execute("SELECT hostname FROM hosts WHERE ip='127.0.0.1'").fetchone()[0]
            svc = conn.execute("SELECT service_name FROM ports p JOIN hosts h ON h.id=p.host_id WHERE h.ip='127.0.0.1' AND port=445").fetchone()[0]
            nc = conn.execute("SELECT reason_not_checked FROM v_not_checked WHERE rule_id='FW-001' LIMIT 1").fetchone()[0]
            src = conn.execute("SELECT elapsed_seconds, tool_version FROM scan_sources").fetchone()
            nscan = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        check("6 hosts stored, one scan only", n_hosts == 6 and nscan == 1)
        check("SMB 445 open on all 6 hosts -> 6 findings", smb == 6)
        check("RDP closed everywhere -> RDP-001 passed 6 times", rdp == 6)
        check("LDAP 389 finding only on 127.0.0.3", [x[0] for x in ldap] == ["127.0.0.3"])
        check("hostname and service name are kept", host1 == "localhost" and svc == "microsoft-ds")
        check("WinRM rules are not_checked with an honest reason", nc.startswith("WinRM status"))
        check("provenance saved (elapsed about 3 s, Nmap 7.993)", src and 3.0 <= src[0] <= 3.46 and src[1] == "7.993")

    # 8c. extraports inference (hand-made data; only inferred when range covers the port)
    h = {"is_reachable": True, "ports": [], "extraports": [{"state": "closed", "count": 997}]}
    si = {"scans": [{"protocol": "tcp", "services": "1-1000,3389"}]}
    check("closed port hidden in extraports -> passed (inferred)",
          port_rules.evaluate("RDP-001", h, si)["status"] == "passed")
    check("port outside the scanned range -> not_checked, not passed",
          port_rules.evaluate("EXP-MSSQL-1433", h, si)["status"] == "not_checked")
    check("unknown extraports state -> not_checked",
          port_rules.evaluate("RDP-001", {**h, "extraports": [{"state": "closed", "count": 1}, {"state": "filtered", "count": 2}]}, si)["status"] == "not_checked")

    if HAVE:
        # 8d. evaluation metrics (NULL when nothing to divide by)
        sid = 1
        m0 = q.evaluation_metrics(sid, nd)
        check("no ground truth yet -> 0 rows and no made-up accuracy figure",
              m0["ground_truth_rows"] == 0 and m0.get("detection_accuracy_pct") is None)
        with db.connect(nd) as conn, db.transaction(conn):
            for ip, rid, exp in [("127.0.0.1", "EXP-SMB-445", "present"), ("127.0.0.2", "EXP-SMB-445", "present"),
                                 ("127.0.0.1", "EXP-LDAP-389", "absent"), ("127.0.0.3", "EXP-LDAP-389", "absent"),
                                 ("127.0.0.1", "FW-001", "present")]:
                conn.execute("INSERT INTO evaluation_ground_truth (scan_id,host_ip,rule_id,expected,added_at) VALUES (?,?,?,?,?)",
                             (sid, ip, rid, exp, db.utc_now()))
        m = q.evaluation_metrics(sid, nd)
        check("TP=2 FP=1 TN=1 FN=0, not_evaluated=1", (m["true_positives"], m["false_positives"],
              m["true_negatives"], m["false_negatives"], m["not_evaluated"]) == (2, 1, 1, 0, 1), str(m))
        check("accuracy 75.0, false-positive rate 50.0 (not_checked excluded)",
              m["detection_accuracy_pct"] == 75.0 and m["false_positive_rate_pct"] == 50.0, str(m))
        check("scan time comes from the scanner's timestamps (about 3 s)", 3.0 <= m["scan_seconds"] <= 3.46)

    # 8e. CIS tables exist, are empty, and the importer works
    check("CIS tables are created empty", q.cis_coverage(nd)[-1]["recommendations"] == 0)
    csvf = Path(tmp.name) / "cis.csv"
    csvf.write_text("rec_number,title,assessment_type,rule_id\n9.1.1,Firewall on,Automated,FW-001\n", encoding="utf-8")
    r3 = subprocess.run([sys.executable, str(Path(__file__).with_name("import_cis_csv.py")), str(csvf),
                         "--benchmark", "Test benchmark", "--version", "v0", "--db", str(nd), "--link-rules"],
                        capture_output=True, text=True)
    check("import_cis_csv.py loads and links a recommendation", r3.returncode == 0 and
          q.cis_coverage(nd)[-1]["linked_to_a_rule"] == 1, r3.stderr[-300:])
    check("rule_source/data_source validated", raises(ValueError, db.load_rules,
          [{"rule_id": "Z", "title": "t", "default_severity": "Low", "data_source": "bogus"}], nd))

    failed = [name for ok, name in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} of {len(RESULTS)} checks passed.")
    if failed:
        print("FAILED:", *failed, sep="\n  - ")
    tmp.cleanup()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
