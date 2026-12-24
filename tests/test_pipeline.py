"""
End-to-end: Shima's REAL scripts (discover.py, nmap_to_json.py) -> run_pipeline.py -> Winnie's REAL importer + database.
Needs everyone's files (env VULNSCAN_DIR, or a sibling folder named database/). Skipped without them. Loopback only; nothing leaves the machine.
"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIX = HERE / "fixtures"
sys.path.insert(0, str(ROOT))
TEAM = (
    Path(os.environ["VULNSCAN_DIR"])
    if os.environ.get("VULNSCAN_DIR")
    else (ROOT if (ROOT / "db.py").exists() else ROOT.parent / "database")
)
NEEDED = ("db.py", "port_rules.py", "seed_data.py", "import_scan_json.py", "nmap_to_json.py")
HAVE = all((TEAM / f).exists() for f in NEEDED)
HAVE_DISCOVER = HAVE and (TEAM / "discover.py").exists()
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


@unittest.skipUnless(HAVE, "needs everyone's files in VULNSCAN_DIR")
class TestPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        import tests.test_win_checks as base  # noqa: F401  (reuses the same path setup)
        cls.healthy = json.loads((FIX / "mock_evidence.json").read_text())["192.168.56.10"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def sh(self, *args):
        subprocess.run([sys.executable, *map(str, args)], check=True, capture_output=True, env=ENV)

    def pipeline(self, scan_json, evidence, name):
        import run_pipeline
        ev_path = self.dir / f"{name}_evidence.json"
        ev_path.write_text(json.dumps(evidence))
        db_path = self.dir / f"{name}.db"
        run_pipeline.run([str(scan_json), "--i-have-authorization", "--db", str(db_path),
                          "--rules-yaml", str(TEAM / "rules_sample.yaml"),
                          "--rules-yaml", str(TEAM / "rules_nmap_exposure.yaml"),
                          "--mock-evidence", str(ev_path)])
        con = sqlite3.connect(db_path)
        con.row_factory = sqlite3.Row
        return con

    def results(self, con, ip):
        rows = con.execute("""SELECT c.rule_id, c.status, c.severity, c.reason_not_checked FROM check_results c
                              JOIN hosts h ON h.id = c.host_id WHERE h.ip = ?""", (ip,)).fetchall()
        return {r["rule_id"]: r for r in rows}

    @unittest.skipUnless(HAVE_DISCOVER, "discover.py not in the team folder")
    def test_discover_py_output_loopback(self):
        out = self.dir / "discover.json"
        self.sh(TEAM / "discover.py", "127.0.0.1/32", "-o", out, "--timeout", "0.5")
        con = self.pipeline(out, {"*": self.healthy}, "disc")
        r = self.results(con, "127.0.0.1")
        for rid in ("FW-001", "SMB-001", "PWD-001", "LOCK-001", "ACC-001", "UPD-001"):
            self.assertEqual(r[rid]["status"], "passed", rid)
        self.assertEqual(con.execute("SELECT winrm_status FROM hosts").fetchone()[0], "ok")

    def test_nmap_to_json_output_with_failures(self):
        out = self.dir / "nmap.json"
        self.sh(TEAM / "nmap_to_json.py", FIX / "nmap_sample.xml", "192.168.56.12/32", "-o", out)
        bad = json.loads(json.dumps(self.healthy))
        bad["smb1"] = True
        con = self.pipeline(out, {"192.168.56.12": bad}, "nmap")
        r = self.results(con, "192.168.56.12")
        self.assertEqual((r["SMB-001"]["status"], r["SMB-001"]["severity"]), ("failed", "High"))
        self.assertEqual(r["RDP-001"]["status"], "passed")                 # 3389 closed in the XML
        self.assertEqual(r["EXP-SMB-445"]["status"], "failed")              # Winnie's own port rules still run
        row = con.execute("SELECT hostname, os_name FROM hosts").fetchone()
        self.assertEqual(row["hostname"], "SRV-SMB1-01")                    # from Winnie's build_host
        self.assertEqual(row["os_name"], "Microsoft Windows 11 Pro")        # from our module

    def test_login_failure_saved_as_not_checked(self):
        out = self.dir / "nmap2.json"
        self.sh(TEAM / "nmap_to_json.py", FIX / "nmap_sample.xml", "192.168.56.12/32", "-o", out)
        fail = {"192.168.56.12": {"_error": {"winrm_status": "auth_failed", "message": "rejected"}}}
        con = self.pipeline(out, fail, "fail")
        r = self.results(con, "192.168.56.12")
        self.assertEqual(r["PWD-001"]["status"], "not_checked")
        self.assertIn("auth_failed", r["PWD-001"]["reason_not_checked"])
        self.assertEqual(r["RDP-001"]["status"], "passed")
        self.assertEqual(con.execute("SELECT winrm_status FROM hosts").fetchone()[0], "auth_failed")

    def test_no_credentials_runs_cleanly(self):
        import run_pipeline
        out = self.dir / "nmap3.json"
        self.sh(TEAM / "nmap_to_json.py", FIX / "nmap_sample.xml", "192.168.56.12/32", "-o", out)
        db_path = self.dir / "nocreds.db"
        env_backup = {k: os.environ.pop(k, None) for k in ("WINCHECK_USER", "WINCHECK_PASS")}
        try:
            run_pipeline.run([str(out), "--i-have-authorization", "--db", str(db_path),
                              "--rules-yaml", str(TEAM / "rules_sample.yaml")])
        finally:
            for k, v in env_backup.items():
                if v is not None:
                    os.environ[k] = v
        con = sqlite3.connect(db_path)
        rows = con.execute("SELECT status, reason_not_checked FROM check_results WHERE rule_id='FW-001'").fetchall()
        self.assertEqual(rows[0][0], "not_checked")
        self.assertIn("No WinRM credentials", rows[0][1])

    def test_importer_is_restored_after_run(self):
        import import_scan_json, run_pipeline
        self.assertNotEqual(import_scan_json.build_host.__name__, "build_with_winrm")


if __name__ == "__main__":
    unittest.main()
