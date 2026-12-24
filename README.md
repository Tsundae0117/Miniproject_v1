# Agent-less Windows Vulnerability Scanner

An academic prototype that discovers hosts on an authorised network, checks selected ports, runs read-only Windows security checks over WinRM and stores the results in SQLite. Nothing is installed on the target machines.

> **Authorised use only.** Scan only machines that you own or have permission to test, such as an isolated lab.

## Features

- Nmap host and port scan results, converted to JSON
- Read-only Windows security checks over WinRM
- Results marked `passed`, `failed`, `not_checked` or `error`, so unchecked items never look safe
- CVE rules loaded from a hand-written CSV file
- SQLite storage with a self-contained HTML viewer
- Web dashboard built with React and Vite

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | React 18, Vite, Chart.js, vis-network, lucide-react |
| Scanner and checks | Python 3.10+, Nmap, pywinrm, PyYAML |
| Database | SQLite |

## Setup

Requirements: Python 3.10+ and Nmap.

```powershell
git clone https://github.com/Tsundae0117/Miniproject_v1.git
cd Miniproject_v1
pip install -r requirements.txt pyyaml
```

## Try It With Sample Data

```powershell
python seed_data.py --db sample.db
python view_db.py --db sample.db
```

This loads sample (not real) scan data and opens it in your browser.

## Scan an Authorised Lab

Replace `192.168.56.20` with the IP address of your test machine.

```powershell
nmap -sT -sV -p 135,139,445,3389,5985 -oX scan.xml 192.168.56.20
python nmap_to_json.py scan.xml 192.168.56.20/32 -o scan.json
python import_scan_json.py scan.json --i-have-authorization --db vulnscan.db --rules-yaml rules_sample.yaml --rules-yaml rules_nmap_exposure.yaml
python view_db.py --db vulnscan.db
```


## Team

| Name | GitHub |
|---|---|
| Srujan S Rao | [Tsundae0117](https://github.com/Tsundae0117) |
| Chaitra Shree Y S | [Cha-itra](https://github.com/Cha-itra) |
| Thejaswini V Bhat | [ThejaswiniBhat-oss](https://github.com/ThejaswiniBhat-oss) |
| Sheema Sadiyah Tadipatri | [sheemas-lang](https://github.com/sheemas-lang) |

B.M.S. Institute of Technology and Management, Department of CSE, 2026-27.
