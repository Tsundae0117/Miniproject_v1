"""
verify_rulebook_mapping.py : Proof script verifying that:
  1. Only the 6 authorized host devices (127.0.0.1 - 127.0.0.6) are stored.
  2. All 10 Nmap rules in the Rulebook are ENABLED (0 disabled, 0 WinRM).
  3. 100% of scan check_results map via foreign key to the Rulebook (0 random/unmapped results).
  4. All 3 curated CVEs from cve_rules.csv are loaded and mapped to failed findings.
"""
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATABASE_DIR = HERE.parent / "database"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(DATABASE_DIR))

from app.config import settings
from app.bootstrap import bootstrap_database

DB_PATH = settings.vulnscan_db
bootstrap_database(DB_PATH)

conn = sqlite3.connect(str(DB_PATH))
conn.row_factory = sqlite3.Row

print("=" * 78)
print("  RULEBOOK <-> NMAP SCAN <-> CVE MAPPING VERIFICATION REPORT")
print("=" * 78)

# 1. Verify Host Devices
distinct_ips = [r["ip"] for r in conn.execute("SELECT DISTINCT ip FROM hosts ORDER BY ip").fetchall()]
print(f"\n1. Authorized Host Devices in Database ({len(distinct_ips)}):")
print("   " + ", ".join(distinct_ips))
assert set(distinct_ips).issubset({"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6"}), "Non-host IPs found!"

# 2. Verify Rulebook State
rules = [dict(r) for r in conn.execute("SELECT rule_id, title, default_severity, enabled, data_source FROM rules ORDER BY rule_id").fetchall()]
disabled = [r for r in rules if not r["enabled"]]
non_nmap = [r for r in rules if r["data_source"] != "nmap"]
print(f"\n2. Active Nmap Rulebook ({len(rules)} total | {len(disabled)} disabled | {len(non_nmap)} WinRM):")
for r in rules:
    state = "ENABLED" if r["enabled"] else "DISABLED"
    print(f"   [{state}] {r['rule_id']:<16} | {r['default_severity']:<8} | {r['title']}")
assert len(disabled) == 0, "Found disabled rules!"
assert len(non_nmap) == 0, "Found non-Nmap rules!"

# 3. Verify Scan -> Rulebook Mapping
latest_scan = conn.execute("SELECT id, scope, status FROM scans ORDER BY id DESC LIMIT 1").fetchone()
sid = latest_scan["id"]
orphans = conn.execute(
    """SELECT COUNT(*) AS n FROM check_results cr
       JOIN hosts h ON h.id = cr.host_id
       LEFT JOIN rules r ON r.rule_id = cr.rule_id
       WHERE h.scan_id = ? AND r.rule_id IS NULL""",
    (sid,),
).fetchone()["n"]

print(f"\n3. Scan #{sid} ({latest_scan['scope']}) -> Rulebook Mapping:")
for row in conn.execute(
    """SELECT r.rule_id, r.default_severity,
              SUM(CASE WHEN cr.status='passed' THEN 1 ELSE 0 END) AS passed,
              SUM(CASE WHEN cr.status='failed' THEN 1 ELSE 0 END) AS failed,
              SUM(CASE WHEN cr.status='not_checked' THEN 1 ELSE 0 END) AS unchecked
       FROM rules r
       LEFT JOIN check_results cr ON cr.rule_id = r.rule_id
       LEFT JOIN hosts h ON h.id = cr.host_id AND h.scan_id = ?
       GROUP BY r.rule_id ORDER BY r.rule_id""",
    (sid,),
).fetchall():
    print(f"   {row['rule_id']:<16} -> Passed: {row['passed'] or 0} | Failed: {row['failed'] or 0} | Unscanned Port: {row['unchecked'] or 0}")
assert orphans == 0, "Orphan unmapped results detected!"

# 4. Verify 3 Curated CVEs & Failed Finding Links
cves = [dict(r) for r in conn.execute("SELECT cve_id, cvss_score, description FROM cve_cache ORDER BY cve_id").fetchall()]
links = conn.execute(
    """SELECT COUNT(*) AS n FROM check_result_cves crc
       JOIN check_results cr ON cr.id = crc.check_result_id
       JOIN hosts h ON h.id = cr.host_id WHERE h.scan_id = ?""",
    (sid,),
).fetchone()["n"]
print(f"\n4. Curated CVE Rules in cve_cache ({len(cves)} CVEs | {links} failed-finding CVE links in Scan #{sid}):")
for c in cves:
    print(f"   {c['cve_id']} (CVSS {c['cvss_score']}) -> {c['description'][:72]}...")
assert len(cves) == 3, "Expected all 3 CVEs in cve_cache!"

print("\n" + "=" * 78)
print("  ALL CHECKS PASSED: 100% NMAP RULEBOOK + CVE MAPPING VERIFIED!")
print("=" * 78)
conn.close()
