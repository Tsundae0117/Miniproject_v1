win_checks : Windows security-check engine (Chaitra's module)
Agent-less, read-only Windows checks over WinRM. Academic prototype, authorised lab VMs only.
Shima: IP + ports  ->  win_checks.run_windows_checks()  ->  host dict (Winnie's contract)  ->  Winnie's db.save_host_result()
This module never touches the database and never modifies teammates' files. It only imports port_rules.py (for RDP-001) and, in tests, db.py, seed_data.py and import_scan_json.py as read-only reference.

Files:

File
Purpose

win_checks/engine.py
run_windows_checks() and merge_into_host()


win_checks/rules.py
The rule table: evidence -> passed / failed / not_checked / error



win_checks/collectors.py
WinRMCollector (real, pywinrm + one read-only PowerShell script) and MockCollector(tests)



run_pipeline.py
The entry point. Shima's JSON -> WinRM checks -> Winnie's import_scan_json.py -> database. Edits nobody's file



win_checks/cve.py, import_cve_csv.py, cve_rules_template.csv
Optional CVE rules (see below)



tests/
57 tests + fixtures (6 mock hosts that mirror Winnie's sample story; end-to-end tests use Shima's real scripts)



demo.py
Print results for the mock hosts, or for one real lab VM

The call
from win_checks import run_windows_checks, merge_into_host, WinRMCredentials

win = run_windows_checks(raw_host, WinRMCredentials("labadmin", pw), scaninfo, enabled_rules=enabled)
# -> {"winrm_status": "ok", "os_name": ..., "os_version": ..., "os_build": ..., "checks": [ ... ]}
Hook point in Winnie's pipeline (import_scan_json.py, build_host), without editing her file:
host = import_scan_json.build_host(h, enabled, scaninfo)                       # hers
merge_into_host(host, run_windows_checks(h, creds, scaninfo, enabled_rules=enabled))   # mine
db.save_host_result(scan_id, host)                                             # hers
Pass the raw scanner host h to run_windows_checks (it needs extraports). Pass enabled_rules: the database rejects a result whose rule_id is not in its rulebook.
Where this lives in the team repo
NetworkVulnerabilityScanner_miniproject/
├── database/            Winnie's and Shima's files (db.py, import_scan_json.py, port_rules.py, nmap_to_json.py, ...)
└── win_checks_module/   this module (sibling folder). It finds ../database by itself; VULNSCAN_DIR overrides.
Run everything from the repo root:
python database/nmap_to_json.py win_checks_module/tests/fixtures/nmap_sample.xml 192.168.56.12/32 -o sample.json
python win_checks_module/run_pipeline.py sample.json --i-have-authorization --db test.db ^
    --rules-yaml database/rules_sample.yaml --rules-yaml database/rules_nmap_exposure.yaml ^
    --mock-evidence win_checks_module/tests/fixtures/mock_evidence.json
python -m unittest discover -s win_checks_module/tests -v

Run the whole pipeline
set VULNSCAN_DIR=C:\path\to\folder_with_everyones_files
python discover.py 192.168.56.20/32 -o scan.json            # Shima (or her nmap + nmap_to_json.py)
python run_pipeline.py scan.json --i-have-authorization --db vulnscan.db ^
    --rules-yaml rules_sample.yaml --rules-yaml rules_nmap_exposure.yaml --winrm-user labadmin
The password comes from env WINCHECK_PASS or a prompt, never from the command line. For a Mac demo with no VM add --mock-evidence tests/fixtures/mock_evidence.json. Everything else is passed to Winnie's importer unchanged. How it works: it swaps a wrapper around import_scan_json.build_host() for the run, then restores it. Shima's own save_to_db.py is a simpler second saver and is not used here (it would need a similar 2-line wrapper).

Confirmed against Shima's real scripts: her host entries are ip, alive, alive_reason, ptr, ports[] (port, protocol, state, latency_ms, service_name for Nmap). She writes no extraports or scaninfo, and only alive hosts appear in her file, so a host she cannot find is never passed to this module.




CVE rules (optional, hand-written list)
Checks a host against CVEs you list. Only those; this is not a vulnerability database.
1. Fill cve_rules.csv (start from cve_rules_template.csv) from OFFICIAL sources (Microsoft Security Update Guide, NVD),
   in your own words. One row per CVE: cve_id, title, affected_software, fixed_in, cvss_score, severity, description, source_url, remediation. fixed_in is build:revision pairs, e.g. 22631:4602;19045:5247 (the revision is the number after the dot in the build, e.g. 22631.4602). severity is PROJECT severity (Critical/High/Medium/Low), not CVSS.
2. Run: python win_checks_module/run_pipeline.py scan.json ... --rules-yaml database/rules_sample.yaml --cve-csv cve_rules.csv
   (needs at least one --rules-yaml). It adds one rule per CVE (rule_id = cve_id, rule_source nvd), fills cve_cache, and links every FAILED CVE result in check_result_cves. Load without scanning: python win_checks_module/import_cve_csv.py cve_rules.csv --db vulnscan.db.
3. Results: revision >= fixed -> passed; below -> failed; a Windows build not listed in the row -> not_checked
   (we cannot say another build is safe); unreadable build/revision -> error. Never a false pass.

   
Try it with the fake data: add --cve-csv win_checks_module/tests/fixtures/cve_rules_example.csv --mock-evidence win_checks_module/tests/fixtures/mock_evidence_cve_demo.json (use a throwaway --db). The entries in tests/fixtures/cve_rules_example.csv are FAKE (CVE-0000-xxxx) and for tests only. Do not load them into the real database. Honest limits: covers only your listed CVEs and builds; a wrong fixed_in number gives wrong findings, so copy it carefully; untested on a real VM.
Rules (IDs, wording and thresholds from Winnie's rules_sample.yaml / seed_data.py)



Rule: 
Source
passed when



FW-001
WinRM Get-NetFirewallProfile
Domain, Private and Public all On



SMB-001
WinRM Get-SmbServerConfiguration
EnableSMB1Protocol is False



PWD-001
WinRM net accounts
Minimum password length >= 14

LOCK-001
WinRM net accounts
Lockout threshold > 0 ("Never" = 0 = failed)



ACC-001
WinRM Get-LocalUser (built-in Guest, SID ending -501)
Guest disabled



UPD-001
WinRM Get-Service wuauserv
StartType is not Disabled



RDP-001
Sheema's ports, via Winnie's port_rules.evaluate()



TCP/3389 not open (works even if WinRM fails)

Status rules
- Safe -> passed. Unsafe -> failed (no severity sent; the database adds the rule's default).
- Could not check (no credentials, bad login, WinRM off, host down) -> not_checked + reason. Never a pass.
- A query that broke or returned junk -> error + reason. Missing data is never a pass.
- winrm_status is only ever ok, auth_failed, unreachable, not_enabled or unknown (the schema's list).
- Unreachable host: no checks returned; the database stores all rules as "Host unreachable".
- No password appears in any output; WinRMCredentials hides it from repr(); errors are redacted.

Run the tests
pip install -r requirements.txt            # only needed for real WinRM
set VULNSCAN_DIR=C:\path\to\winnie_files   # Mac/Linux: export VULNSCAN_DIR=/path/to/winnie_files
python -m unittest discover -s tests -v    # 57 tests; the 31 database/pipeline tests are skipped if the team files are not found
python demo.py --mock

Testing on a real lab VM (from your Mac)
1. On the VM, in an admin PowerShell: Enable-PSRemoting -Force (lab only). On Windows 10/11 a host-only network is
   often classed as Public; if it complains, add -SkipNetworkProfileCheck. Windows Server usually has WinRM on already. Use an administrator account (some queries need admin). Do not weaken WinRM settings; NTLM over 5985 is encrypted by pywinrm. If the password is right but you still get auth_failed, tell me the exact message (a UAC remote-token setting can be the cause).
2. python demo.py --ip <vm-ip> --ports 5985,445,3389 (login via WINCHECK_USER / WINCHECK_PASS or the prompt).
GitHub-Slack integration test.
Honest limits (say these if asked)
- The real collector is untested against a live Windows VM: it was built and tested with mock evidence only. Failure classification (auth_failed / not_enabled / unreachable) is a best-effort read of pywinrm error messages; confirm it on your VM (wrong password, WinRM stopped, VM off).
- net accounts is parsed in English and reflects the machine's local policy. Other languages give error, not a pass.
- Get-LocalUser does not exist on domain controllers, so ACC-001 gives error there.
- Only the six WinRM rules plus RDP-001. No extra rule IDs.
