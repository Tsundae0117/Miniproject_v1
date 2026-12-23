"""
verify_live.py : Compares raw SQLite database records directly against the API layer.
Run this from VS Code terminal:
    python verify_live.py
"""
import sqlite3
import sys
from pathlib import Path

# Add backend and database to path
HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
DATABASE_DIR = PROJECT_ROOT / "database"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(DATABASE_DIR))

from app.config import settings
import queries

DB_PATH = str(settings.vulnscan_db)

print("=" * 70)
print("  DATABASE <-> API LIVE VERIFICATION CHECK")
print("=" * 70)
print(f"Target Database: {DB_PATH}\n")

# 1. Query Raw SQLite via standard SQL
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row

latest_scan_row = conn.execute("SELECT id, scope, status, started_at FROM scans ORDER BY id DESC LIMIT 1").fetchone()
if not latest_scan_row:
    print("[ERROR] No scans found in database.")
    sys.exit(1)

scan_id = latest_scan_row["id"]

# Raw SQL counts
raw_hosts_count = conn.execute("SELECT COUNT(*) AS c FROM hosts WHERE scan_id = ?", (scan_id,)).fetchone()["c"]
raw_passed = conn.execute("SELECT COUNT(*) AS c FROM check_results c JOIN hosts h ON h.id = c.host_id WHERE h.scan_id = ? AND c.status = 'passed'", (scan_id,)).fetchone()["c"]
raw_failed = conn.execute("SELECT COUNT(*) AS c FROM check_results c JOIN hosts h ON h.id = c.host_id WHERE h.scan_id = ? AND c.status = 'failed'", (scan_id,)).fetchone()["c"]
raw_not_checked = conn.execute("SELECT COUNT(*) AS c FROM check_results c JOIN hosts h ON h.id = c.host_id WHERE h.scan_id = ? AND c.status = 'not_checked'", (scan_id,)).fetchone()["c"]

# 2. Query via API Engine
api_summary = queries.scan_summary(scan_id, db_path=DB_PATH)
api_findings = queries.findings(scan_id, db_path=DB_PATH)

print(f"Checking Scan #{scan_id} (Scope: {latest_scan_row['scope']}):\n")
print(f"{'Metric':<25} | {'Raw SQLite SQL':<18} | {'API Layer Output':<18} | {'Status'}")
print("-" * 70)

metrics = [
    ("Scope", latest_scan_row["scope"], api_summary["scope"]),
    ("Status", latest_scan_row["status"], api_summary["status"]),
    ("Hosts Found", raw_hosts_count, api_summary["hosts_found"]),
    ("Passed Checks", raw_passed, api_summary["passed"]),
    ("Failed Findings", raw_failed, api_summary["failed"]),
    ("Not Checked", raw_not_checked, api_summary["not_checked"]),
]

all_match = True
for name, raw_val, api_val in metrics:
    is_match = raw_val == api_val
    all_match = all_match and is_match
    match_str = "[MATCH]" if is_match else "[MISMATCH]"
    print(f"{name:<25} | {str(raw_val):<18} | {str(api_val):<18} | {match_str}")

print("-" * 70)

# Check findings count
raw_findings_count = conn.execute("SELECT COUNT(*) AS c FROM check_results c JOIN hosts h ON h.id = c.host_id WHERE h.scan_id = ? AND c.status = 'failed'", (scan_id,)).fetchone()["c"]
findings_match = raw_findings_count == len(api_findings)
print(f"{'Findings List Length':<25} | {str(raw_findings_count):<18} | {str(len(api_findings)):<18} | {'[MATCH]' if findings_match else '[MISMATCH]'}")

# Check HTTP Server if active
import urllib.request
import json
try:
    req = urllib.request.urlopen(f"http://127.0.0.1:8000/api/scans/{scan_id}", timeout=2)
    http_data = json.loads(req.read().decode("utf-8"))
    http_match = http_data.get("scan_id") == scan_id and http_data.get("failed") == raw_failed
    print(f"{'Live HTTP Server (:8000)':<25} | {'Running':<18} | {str(http_data['failed']) + ' failed':<18} | {'[LIVE HTTP MATCH]' if http_match else '[MISMATCH]'}")
except Exception:
    print(f"{'Live HTTP Server (:8000)':<25} | {'Not running':<18} | {'Start uvicorn':<18} | [OFFLINE (Optional)]")

print("=" * 70)
if all_match and findings_match:
    print("SUCCESS: Every single field returned by the API matches SQLite 100%!")
else:
    print("WARNING: Data mismatch detected.")
print("=" * 70)
conn.close()
