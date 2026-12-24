"""
Tests for win_checks. Run from the module folder:   python -m unittest discover -s tests -v

Pure tests need nothing else. Integration tests need Winnie's files (db.py, port_rules.py, seed_data.py,
import_scan_json.py, schema.sql): put them in the folder named by the VULNSCAN_DIR environment variable.
Without them those tests are skipped. This module never modifies her files.
"""
import base64
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIX = HERE / "fixtures"
sys.path.insert(0, str(ROOT))


def _find_teammate_dir():
    cands = [Path(os.environ["VULNSCAN_DIR"])] if os.environ.get("VULNSCAN_DIR") else []
    cands += [ROOT, ROOT.parent / "database", ROOT.parent]
    for c in cands:
        if all((c / f).exists() for f in ("db.py", "port_rules.py", "seed_data.py", "import_scan_json.py")):
            return c
    return None


TEAM = _find_teammate_dir()
if TEAM:
    sys.path.append(str(TEAM))

from win_checks import (CollectorError, MockCollector, WinRMCredentials, merge_into_host,  # noqa: E402
                        run_windows_checks)
from win_checks import engine, rules  # noqa: E402
from win_checks.collectors import (POWERSHELL_SCRIPT, classify_exception, compact_script,  # noqa: E402
                                   parse_ps_output)

HEALTHY = json.loads((FIX / "mock_evidence.json").read_text())["192.168.56.10"]
HOSTS = {h["ip"]: h for h in json.loads((FIX / "mock_hosts.json").read_text())}


def ev(**changes):
    e = json.loads(json.dumps(HEALTHY))
    e.update(changes)
    return e


def status_of(rule_id, evidence):
    return rules.evaluate_rule(rule_id, evidence)


class TestRules(unittest.TestCase):
    def test_healthy_all_pass(self):
        for rid in rules.WINRM_RULES:
            self.assertEqual(status_of(rid, HEALTHY)["status"], "passed", rid)

    def test_firewall(self):
        bad = ev(firewall={"Domain": "True", "Private": "True", "Public": "False"})
        c = status_of("FW-001", bad)
        self.assertEqual((c["status"], c["observed_value"]), ("failed", "Public profile = Off"))
        self.assertEqual(status_of("FW-001", ev(firewall={"Domain": True, "Private": True, "Public": True}))["status"], "passed")
        self.assertEqual(status_of("FW-001", ev(firewall={"Domain": "True", "Private": "True"}))["status"], "error")
        self.assertEqual(status_of("FW-001", ev(firewall={"Domain": "True", "Private": "True", "Public": "NotConfigured"}))["status"], "error")

    def test_smb1(self):
        self.assertEqual(status_of("SMB-001", ev(smb1=True))["status"], "failed")
        self.assertEqual(status_of("SMB-001", ev(smb1="False"))["status"], "passed")
        self.assertEqual(status_of("SMB-001", ev(smb1="maybe"))["status"], "error")

    def test_password_length_boundaries(self):
        def lines(n):
            return [f"Minimum password length:    {n}", "Lockout threshold:   5"]
        for n, want in ((0, "failed"), (8, "failed"), (13, "failed"), (14, "passed"), (20, "passed")):
            self.assertEqual(status_of("PWD-001", ev(net_accounts=lines(n)))["status"], want, n)

    def test_lockout(self):
        def lines(v):
            return ["Minimum password length: 14", f"Lockout threshold:     {v}"]
        self.assertEqual(status_of("LOCK-001", ev(net_accounts=lines("Never")))["status"], "failed")
        self.assertEqual(status_of("LOCK-001", ev(net_accounts=lines(0)))["status"], "failed")
        self.assertEqual(status_of("LOCK-001", ev(net_accounts=lines(5)))["status"], "passed")
        self.assertEqual(status_of("LOCK-001", ev(net_accounts=lines("abc")))["status"], "error")

    def test_guest(self):
        self.assertEqual(status_of("ACC-001", ev(guest_enabled=True))["observed_value"], "Guest enabled")
        self.assertEqual(status_of("ACC-001", ev(guest_enabled=False))["status"], "passed")

    def test_wuauserv(self):
        self.assertEqual(status_of("UPD-001", ev(wuauserv_start_type="Disabled"))["status"], "failed")
        self.assertEqual(status_of("UPD-001", ev(wuauserv_start_type=4))["status"], "failed")      # enum as number
        for ok in ("Manual", "Automatic", 3):
            self.assertEqual(status_of("UPD-001", ev(wuauserv_start_type=ok))["status"], "passed")
        self.assertEqual(status_of("UPD-001", ev(wuauserv_start_type=""))["status"], "error")

    def test_missing_evidence_is_never_pass(self):
        for rid in rules.WINRM_RULES:
            c = status_of(rid, {})
            self.assertEqual(c["status"], "error", rid)
            self.assertTrue(c["reason_not_checked"])

    def test_failed_query_section_becomes_error_with_reason(self):
        c = status_of("SMB-001", ev(smb1=None, errors={"smb1": "The term 'Get-SmbServerConfiguration' is not recognized"}))
        self.assertEqual(c["status"], "error")
        self.assertIn("Get-SmbServerConfiguration", c["reason_not_checked"])

    def test_non_english_net_accounts_is_error_not_pass(self):
        german = ["Minimale Kennwortlänge:   14", "Sperrschwelle:   5"]
        self.assertEqual(status_of("PWD-001", ev(net_accounts=german))["status"], "error")
        self.assertEqual(status_of("LOCK-001", ev(net_accounts=german))["status"], "error")

    def test_check_shape_matches_contract(self):
        for rid in rules.WINRM_RULES:
            c = status_of(rid, HEALTHY)
            self.assertNotIn("severity", c)                       # the database fills severity
            self.assertEqual(c["expected_value"], rules.expected_text(rid))
            self.assertRegex(c["checked_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn("reason_not_checked", status_of("FW-001", {}))
        self.assertNotIn("reason_not_checked", status_of("FW-001", HEALTHY))


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.mock = MockCollector(FIX / "mock_evidence.json")

    def run_ip(self, ip, **kw):
        return run_windows_checks(HOSTS[ip], collector=self.mock, **kw)

    def by_id(self, result):
        return {c["rule_id"]: c for c in result["checks"]}

    @unittest.skipUnless(TEAM, "needs Winnie's port_rules.py (set VULNSCAN_DIR)")
    def test_healthy_host(self):
        r = self.run_ip("192.168.56.10")
        self.assertEqual(r["winrm_status"], "ok")
        self.assertEqual((r["os_name"], r["os_build"]), ("Microsoft Windows 11 Pro", "22631"))
        self.assertEqual({c["status"] for c in r["checks"]}, {"passed"})
        self.assertEqual(len(r["checks"]), 7)

    @unittest.skipUnless(TEAM, "needs Winnie's port_rules.py (set VULNSCAN_DIR)")
    def test_failures_found(self):
        self.assertEqual(self.by_id(self.run_ip("192.168.56.11"))["FW-001"]["status"], "failed")
        self.assertEqual(self.by_id(self.run_ip("192.168.56.11"))["ACC-001"]["status"], "failed")
        self.assertEqual(self.by_id(self.run_ip("192.168.56.12"))["SMB-001"]["status"], "failed")
        r13 = self.by_id(self.run_ip("192.168.56.13"))
        self.assertEqual((r13["PWD-001"]["status"], r13["RDP-001"]["status"]), ("failed", "failed"))

    @unittest.skipUnless(TEAM, "needs Winnie's port_rules.py (set VULNSCAN_DIR)")
    def test_login_failure_not_checked_but_rdp_still_evaluated(self):
        r = self.run_ip("192.168.56.14")
        c = self.by_id(r)
        self.assertEqual(r["winrm_status"], "auth_failed")
        self.assertIsNone(r["os_name"])
        for rid in rules.WINRM_RULES:
            self.assertEqual(c[rid]["status"], "not_checked")
            self.assertIn("auth_failed", c[rid]["reason_not_checked"])
        self.assertEqual(c["RDP-001"]["status"], "passed")

    def test_unreachable_host_collector_never_called(self):
        class Boom:
            def collect(self, *a, **k):
                raise AssertionError("must not connect to an unreachable host")
        r = run_windows_checks(HOSTS["192.168.56.15"], collector=Boom())
        self.assertEqual((r["winrm_status"], r["checks"]), ("unreachable", []))

    def test_no_credentials_means_not_checked(self):
        host = {**HOSTS["192.168.56.10"]}
        r = run_windows_checks(host, enabled_rules=rules.WINRM_RULES)
        self.assertEqual(r["winrm_status"], "unknown")
        self.assertEqual({c["status"] for c in r["checks"]}, {"not_checked"})
        self.assertTrue(all("No WinRM credentials" in c["reason_not_checked"] for c in r["checks"]))

    def test_enabled_rules_filter(self):
        r = self.run_ip("192.168.56.10", enabled_rules=["FW-001", "SMB-001"])
        self.assertEqual({c["rule_id"] for c in r["checks"]}, {"FW-001", "SMB-001"})

    def test_collector_crash_is_error_and_redacts_password(self):
        class Crash:
            def collect(self, *a, **k):
                raise RuntimeError("boom hunter2 boom")
        r = run_windows_checks(HOSTS["192.168.56.10"], credentials={"username": "u", "password": "hunter2"},
                               collector=Crash(), enabled_rules=rules.WINRM_RULES)
        self.assertEqual({c["status"] for c in r["checks"]}, {"error"})
        self.assertNotIn("hunter2", json.dumps(r))

    def test_rdp_error_when_port_rules_missing(self):
        orig = engine._port_rules
        engine._port_rules = lambda: None
        try:
            r = run_windows_checks(HOSTS["192.168.56.10"], collector=self.mock)
        finally:
            engine._port_rules = orig
        c = self.by_id(r)
        self.assertEqual(c["RDP-001"]["status"], "error")
        self.assertEqual(c["FW-001"]["status"], "passed")

    def test_output_has_only_expected_keys_and_no_secret_keys(self):
        r = self.run_ip("192.168.56.10")
        self.assertEqual(set(r), {"winrm_status", "os_name", "os_version", "os_build", "checks"})
        secret = re.compile(r"pass(word|wd)?|secret|token|credential|apikey|api_key", re.I)   # same as db.py

        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    self.assertIsNone(secret.search(str(k)), f"secret-looking key {k!r}")
                    walk(v)
            elif isinstance(o, list):
                for i in o:
                    walk(i)
        walk(r)

    def test_credentials_repr_hides_password(self):
        c = WinRMCredentials("admin", "hunter2")
        self.assertNotIn("hunter2", repr(c))
        self.assertNotIn("hunter2", str(c))


class TestCollectors(unittest.TestCase):
    def test_classify_exception(self):
        class InvalidCredentialsError(Exception): pass
        class ConnectTimeout(Exception): pass
        class WinRMOperationTimeoutError(Exception): pass
        self.assertEqual(classify_exception(InvalidCredentialsError("the specified credentials were rejected"))[0], "auth_failed")
        self.assertEqual(classify_exception(Exception("401 Unauthorized"))[0], "auth_failed")
        self.assertEqual(classify_exception(Exception("[Errno 111] Connection refused"))[0], "not_enabled")
        self.assertEqual(classify_exception(Exception("[WinError 10061] actively refused"))[0], "not_enabled")
        self.assertEqual(classify_exception(ConnectTimeout("x"))[0], "unreachable")
        self.assertEqual(classify_exception(Exception("No route to host"))[0], "unreachable")
        self.assertEqual(classify_exception(WinRMOperationTimeoutError("slow"))[0], "unknown")
        self.assertEqual(classify_exception(Exception("something odd"))[0], "unknown")

    def test_classify_redacts_secrets(self):
        _, msg = classify_exception(Exception("bad login for pw hunter2"), secrets=("hunter2",))
        self.assertNotIn("hunter2", msg)

    def test_statuses_are_schema_legal(self):
        with self.assertRaises(ValueError):
            CollectorError("timeout", "x")
        with self.assertRaises(ValueError):
            CollectorError("ok", "x")

    def test_parse_ps_output(self):
        self.assertEqual(parse_ps_output('\ufeff{"a": 1}\r\n')["a"], 1)
        for bad in ("", "no json", "{not json}"):
            with self.assertRaises(CollectorError):
                parse_ps_output(bad)

    def test_powershell_script_is_read_only_and_short(self):
        self.assertIsNone(re.search(r"\b(Set|New|Remove|Disable|Enable|Start|Stop|Restart|Invoke|Add|Clear|Install)-[A-Za-z]",
                                    POWERSHELL_SCRIPT))
        self.assertIn("Get-NetFirewallProfile", POWERSHELL_SCRIPT)
        encoded = base64.b64encode(compact_script().encode("utf-16-le"))
        self.assertLess(len(encoded), 7500, "encoded script must stay under the 8191-char command limit")

    def test_mock_collector_unknown_ip_is_unreachable(self):
        with self.assertRaises(CollectorError) as cm:
            MockCollector({}).collect({"ip": "10.0.0.1"})
        self.assertEqual(cm.exception.winrm_status, "unreachable")


@unittest.skipUnless(TEAM, "needs Winnie's files (set VULNSCAN_DIR)")
class TestAgainstWinniesDatabase(unittest.TestCase):
    """Real round trip: Winnie's build_host() -> merge our output -> Winnie's save_host_result()."""

    @classmethod
    def setUpClass(cls):
        import db, seed_data, import_scan_json  # her files, imported read-only
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = Path(cls.tmp.name) / "test.db"
        db.init_db(cls.path)
        db.load_rules(seed_data.SAMPLE_RULES, cls.path)
        with db.connect(cls.path) as conn:
            enabled = [r["rule_id"] for r in conn.execute("SELECT rule_id FROM rules WHERE enabled = 1")]
        cls.scan = db.create_scan("192.168.56.0/24", True, "test", is_sample=True, db_path=cls.path)
        mock = MockCollector(FIX / "mock_evidence.json")
        for raw in HOSTS.values():
            host = import_scan_json.build_host(raw, enabled, None)          # her function, unchanged
            win = run_windows_checks(raw, collector=mock, enabled_rules=enabled)
            merge_into_host(host, win)
            db._reject_secrets(host, "host")                                # her secret filter
            db.save_host_result(cls.scan, host, db_path=cls.path)           # her save function
        cls.db = sqlite3.connect(cls.path)
        cls.db.row_factory = sqlite3.Row

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls.tmp.cleanup()

    def results(self, ip):
        rows = self.db.execute(
            """SELECT c.rule_id, c.status, c.severity, c.reason_not_checked FROM check_results c
               JOIN hosts h ON h.id = c.host_id WHERE h.scan_id = ? AND h.ip = ?""", (self.scan, ip)).fetchall()
        return {r["rule_id"]: r for r in rows}

    def test_every_host_has_all_seven_rules(self):
        for ip in HOSTS:
            self.assertEqual(len(self.results(ip)), 7, ip)

    def test_clean_host(self):
        self.assertEqual({r["status"] for r in self.results("192.168.56.10").values()}, {"passed"})

    def test_failures_get_default_severity_from_the_rulebook(self):
        r = self.results("192.168.56.11")
        self.assertEqual((r["FW-001"]["status"], r["FW-001"]["severity"]), ("failed", "High"))
        self.assertEqual((r["ACC-001"]["status"], r["ACC-001"]["severity"]), ("failed", "Low"))
        self.assertEqual(self.results("192.168.56.12")["SMB-001"]["severity"], "High")
        r13 = self.results("192.168.56.13")
        self.assertEqual((r13["PWD-001"]["severity"], r13["RDP-001"]["severity"]), ("Medium", "Medium"))

    def test_auth_failed_host(self):
        r = self.results("192.168.56.14")
        self.assertEqual(r["RDP-001"]["status"], "passed")
        for rid in rules.WINRM_RULES:
            self.assertEqual(r[rid]["status"], "not_checked")
        winrm = self.db.execute("SELECT winrm_status FROM hosts WHERE ip='192.168.56.14'").fetchone()[0]
        self.assertEqual(winrm, "auth_failed")

    def test_unreachable_host_all_not_checked(self):
        r = self.results("192.168.56.15")
        self.assertEqual({x["status"] for x in r.values()}, {"not_checked"})
        self.assertEqual({x["reason_not_checked"] for x in r.values()}, {"Host unreachable"})

    def test_os_fields_saved(self):
        row = self.db.execute("SELECT os_name, os_build FROM hosts WHERE ip='192.168.56.12'").fetchone()
        self.assertEqual((row[0], row[1]), ("Microsoft Windows Server 2019 Standard", "17763"))


if __name__ == "__main__":
    unittest.main()
