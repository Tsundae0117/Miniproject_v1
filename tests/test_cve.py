"""Tests for the CVE rules feature. Entries in the fixture CSV are FAKE (CVE-0000-xxxx), for tests only."""
import json
import os
import sqlite3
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
HAVE = all((TEAM / f).exists() for f in ("db.py", "port_rules.py", "seed_data.py", "import_scan_json.py", "nmap_to_json.py"))
if HAVE:
    sys.path.append(str(TEAM))

from win_checks import MockCollector, cve, run_windows_checks  # noqa: E402
from win_checks.collectors import POWERSHELL_SCRIPT  # noqa: E402

ENTRIES = {e.cve_id: e for e in cve.load_cve_csv(FIX / "cve_rules_example.csv")}
HEALTHY = json.loads((FIX / "mock_evidence.json").read_text())["192.168.56.10"]


def evidence(build="22631", revision=4000, **kw):
    e = json.loads(json.dumps(HEALTHY))
    e["os"] = {"name": "Windows", "version": "10.0", "build": build, "revision": revision}
    e["errors"] = kw.get("errors", {})
    return e


class TestParsing(unittest.TestCase):
    def test_fixed_in(self):
        self.assertEqual(cve.parse_fixed_in("22631:4602; 19045:5247"), {"22631": 4602, "19045": 5247})
        for bad in ("", "22631", "22631:abc", "x:1"):
            with self.assertRaises(ValueError):
                cve.parse_fixed_in(bad)

    def test_csv_loads_and_validates(self):
        self.assertEqual(set(ENTRIES), {"CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"})
        self.assertEqual(ENTRIES["CVE-0000-0001"].severity, "Critical")
        self.assertIsNone(ENTRIES["CVE-0000-0002"].remediation)

    def write(self, text):
        p = Path(tempfile.mkdtemp()) / "x.csv"
        p.write_text("cve_id,title,fixed_in,severity,cvss_score\n" + text, encoding="utf-8")
        return p

    def test_csv_errors_name_the_row(self):
        cases = ["CVE-1,t,22631:1,High,5", "CVE-2024-1111,t,22631:1,Severe,5", "CVE-2024-1111,t,22631:1,High,11",
                 "CVE-2024-1111,t,bad,High,5", "CVE-2024-1111,,22631:1,High,5"]
        for c in cases:
            with self.assertRaises(ValueError) as cm:
                cve.load_cve_csv(self.write(c))
            self.assertIn("Row 2", str(cm.exception), c)

    def test_duplicate_and_missing_column(self):
        with self.assertRaises(ValueError):
            cve.load_cve_csv(self.write("CVE-2024-1111,t,22631:1,High,5\nCVE-2024-1111,t,22631:1,High,5"))
        p = Path(tempfile.mkdtemp()) / "y.csv"
        p.write_text("cve_id,title\nCVE-2024-1111,t\n")
        with self.assertRaises(ValueError):
            cve.load_cve_csv(p)

    def test_template_is_header_only(self):
        self.assertEqual(cve.load_cve_csv(ROOT / "cve_rules_template.csv"), [])

    def test_rules_for_the_rulebook(self):
        r = cve.rules_from_entries(ENTRIES.values())[0]
        self.assertEqual((r["rule_source"], r["data_source"], r["default_severity"]), ("nvd", "winrm", "Critical"))


class TestEvaluate(unittest.TestCase):
    def test_fixed_boundaries(self):
        e = ENTRIES["CVE-0000-0001"]                       # 22631 fixed from revision 4602
        for rev, want in ((4601, "failed"), (4602, "passed"), (9999, "passed"), (0, "failed")):
            self.assertEqual(cve.evaluate_cve(e, evidence(revision=rev))["status"], want, rev)

    def test_observed_text(self):
        e = ENTRIES["CVE-0000-0001"]
        self.assertIn("older than fixed build 22631.4602", cve.evaluate_cve(e, evidence(revision=10))["observed_value"])

    def test_uncovered_build_is_not_checked_never_passed(self):
        c = cve.evaluate_cve(ENTRIES["CVE-0000-0003"], evidence(build="22631"))       # entry only covers 19045
        self.assertEqual(c["status"], "not_checked")
        self.assertIn("22631", c["reason_not_checked"])

    def test_missing_data_is_error(self):
        e = ENTRIES["CVE-0000-0001"]
        self.assertEqual(cve.evaluate_cve(e, evidence(revision=None))["status"], "error")
        self.assertEqual(cve.evaluate_cve(e, evidence(revision="abc"))["status"], "error")
        self.assertEqual(cve.evaluate_cve(e, {})["status"], "error")
        self.assertEqual(cve.evaluate_cve(e, evidence(errors={"os_revision": "Access denied"}))["status"], "error")
        self.assertEqual(cve.evaluate_cve(e, evidence(errors={"os": "boom"}))["status"], "error")

    def test_no_severity_in_check(self):
        self.assertNotIn("severity", cve.evaluate_cve(ENTRIES["CVE-0000-0001"], evidence()))

    def test_script_reads_revision_read_only(self):
        self.assertIn("UBR", POWERSHELL_SCRIPT)


class TestEngine(unittest.TestCase):
    HOST = {"ip": "192.168.56.10", "alive": True, "ports": [{"port": 3389, "protocol": "tcp", "state": "closed"}]}

    def run_it(self, ev, **kw):
        return run_windows_checks(self.HOST, collector=MockCollector({"*": ev}), cve_entries=ENTRIES.values(), **kw)

    def test_cve_checks_added(self):
        r = self.run_it(evidence(revision=4000))
        got = {c["rule_id"]: c["status"] for c in r["checks"] if c["rule_id"].startswith("CVE-")}
        self.assertEqual(got, {"CVE-0000-0001": "failed", "CVE-0000-0002": "passed", "CVE-0000-0003": "not_checked"})

    def test_opt_in_only(self):
        r = run_windows_checks(self.HOST, collector=MockCollector({"*": evidence()}))
        self.assertFalse([c for c in r["checks"] if c["rule_id"].startswith("CVE-")])

    def test_enabled_rules_filter_applies_to_cves(self):
        r = self.run_it(evidence(), enabled_rules=["CVE-0000-0001"])
        self.assertEqual([c["rule_id"] for c in r["checks"]], ["CVE-0000-0001"])

    def test_login_failure_makes_cves_not_checked(self):
        bad = {"*": {"_error": {"winrm_status": "auth_failed", "message": "rejected"}}}
        r = run_windows_checks(self.HOST, collector=MockCollector(bad), cve_entries=ENTRIES.values())
        for c in r["checks"]:
            if c["rule_id"].startswith("CVE-"):
                self.assertEqual(c["status"], "not_checked")
                self.assertIn("auth_failed", c["reason_not_checked"])


@unittest.skipUnless(HAVE, "needs Winnie's files (../database or VULNSCAN_DIR)")
class TestWithWinniesDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import subprocess
        import run_pipeline
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        subprocess.run([sys.executable, str(TEAM / "nmap_to_json.py"), str(FIX / "nmap_sample.xml"),
                        "192.168.56.12/32", "-o", str(d / "s.json")], check=True, capture_output=True,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        (d / "ev.json").write_text(json.dumps({"192.168.56.12": evidence(revision=4000)}))
        cls.db = d / "t.db"
        run_pipeline.run([str(d / "s.json"), "--i-have-authorization", "--db", str(cls.db),
                          "--rules-yaml", str(TEAM / "rules_sample.yaml"),
                          "--rules-yaml", str(TEAM / "rules_nmap_exposure.yaml"),
                          "--mock-evidence", str(d / "ev.json"), "--cve-csv", str(FIX / "cve_rules_example.csv")])
        cls.con = sqlite3.connect(cls.db)
        cls.con.row_factory = sqlite3.Row

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        cls.tmp.cleanup()

    def rows(self, sql, *a):
        return self.con.execute(sql, a).fetchall()

    def test_results_and_severity_from_csv(self):
        r = {x["rule_id"]: x for x in self.rows(
            "SELECT rule_id,status,severity FROM check_results WHERE rule_id LIKE 'CVE-%'")}
        self.assertEqual((r["CVE-0000-0001"]["status"], r["CVE-0000-0001"]["severity"]), ("failed", "Critical"))
        self.assertEqual(r["CVE-0000-0002"]["status"], "passed")
        self.assertEqual(r["CVE-0000-0003"]["status"], "not_checked")

    def test_rules_cache_and_links(self):
        self.assertEqual(self.rows("SELECT rule_source FROM rules WHERE rule_id='CVE-0000-0001'")[0][0], "nvd")
        self.assertEqual(self.rows("SELECT cvss_score FROM cve_cache WHERE cve_id='CVE-0000-0001'")[0][0], 9.8)
        linked = self.rows("""SELECT c.rule_id FROM check_result_cves l JOIN check_results c ON c.id=l.check_result_id""")
        self.assertEqual([x[0] for x in linked], ["CVE-0000-0001"])         # only the FAILED one is linked

    def test_normal_rules_still_work(self):
        r = {x["rule_id"]: x["status"] for x in self.rows("SELECT rule_id,status FROM check_results")}
        self.assertEqual(r["SMB-001"], "passed")                             # the mock evidence here is a healthy host
        self.assertEqual(r["RDP-001"], "passed")                             # 3389 closed in the Nmap sample


if __name__ == "__main__":
    unittest.main()
