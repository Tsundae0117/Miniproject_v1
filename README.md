Agent-less Windows Vulnerability Scanner

An academic prototype that discovers hosts on an authorised network, checks selected ports, runs read-only Windows security checks over WinRM and stores the results in SQLite. Nothing is installed on the target machines.

Authorised use only. Scan only machines that you own or have permission to test, such as an isolated lab.

Features
Host and port scan results from Nmap, converted to JSON
Read-only Windows checks over WinRM (firewall, SMBv1, password and lockout policy, Guest account, Windows Update service) and an RDP port check
Rule results marked passed, failed, not_checked or error, so unchecked items never look safe
Optional checks against a hand-written CVE list (cve_rules.csv)
SQLite storage with a self-contained HTML viewer
Web dashboard built with React and Vite
Tech stack
Layer	Technology
Frontend	React 18, Vite, Chart.js, vis-network, lucide-react
Scanner and checks	Python 3.10+, Nmap, pywinrm, PyYAML
Database	SQLite
Setup

Requirements: Python 3.10+, Nmap and Node.js.

powershell
git clone https://github.com/Tsundae0117/Miniproject_v1.git
cd Miniproject_v1
pip install -r requirements.txt pyyaml
Try it with sample data
powershell
python seed_data.py --db sample.db
python view_db.py --db sample.db

This creates sample (not real) scan data and opens it in your browser.

Scan an authorised lab
powershell
nmap -sT -sV -p 135,139,445,3389,5985 -oX scan.xml 192.168.56.20
python nmap_to_json.py scan.xml 192.168.56.20/32 -o scan.json
python import_scan_json.py scan.json --i-have-authorization --db vulnscan.db --rules-yaml rules_sample.yaml --rules-yaml rules_nmap_exposure.yaml
python view_db.py --db vulnscan.db

To add the Windows checks (needs the win_checks package):

powershell
python run_pipeline.py scan.json --i-have-authorization --db vulnscan.db --rules-yaml rules_sample.yaml --rules-yaml rules_nmap_exposure.yaml --winrm-user labadmin

The password is read from the WINCHECK_PASS environment variable or a prompt. Use either this command or import_scan_json.py for a given scan file, as the same file cannot be imported twice.

Team
Name	GitHub
Srujan S Rao	Tsundae0117
Chaitra Shree Y S	Cha-itra
Thejaswini V Bhat	ThejaswiniBhat-oss
Sheema Sadiyah Tadipatri	sheemas-lang

B.M.S. Institute of Technology and Management, Department of CSE, 2026-27.
