# Agent-less Windows System Vulnerability & Network Scanner Backend

A centralized, agent-less Windows vulnerability and network scanner backend API built with **FastAPI**, **SQLite**, **Nmap**, **pywinrm**, and **Pydantic**.

This project provides an automated security assessment pipeline for private Windows networks without requiring any permanent agents or software installed on target machines.

---

## Key Features

- **Agent-less Architecture**: Remote configuration collection utilizes native Windows Remote Management (**WinRM** / WS-Management via `pywinrm`), executing non-intrusive PowerShell and WMI queries.
- **Network Discovery & Service Identification**: Scans private IP ranges using **Nmap** (via subprocess) to discover live hosts, open ports, and running services.
- **Strict Authorization Guardrails**: Scans strictly require explicit operator confirmation (`authorization_confirmed=True`) and are restricted to RFC 1918 private subnets and loopback scopes.
- **Zero-Credential Storage**: WinRM credentials reside only in ephemeral worker memory during scan execution and are **never** persisted to SQLite or logs.
- **Rule-Based Vulnerability Evaluation**:
  - Port exposure rules (`port_rules.py`) evaluate network-level exposure (e.g. SMB 445, RDP 3389, Telnet 23, VNC 5900, RPC 135).
  - System configuration rules evaluate Windows Firewall state, SMBv1 protocol deprecation, minimum password length, account lockout policies, Guest account status, Windows Update service, and UAC.
- **Project Severity Ratings**: Assigns project-level severity (`Critical`, `High`, `Medium`, `Low`).
- **Honest Compliance & Coverage**: In adherence to the project contract, un-evaluated rules are saved as `not_checked` with an explicit reason—never counted as `passed`. Host compliance % is always reported alongside coverage %.
- **Multi-Format Reporting**: Export reports as structured JSON, tabular CSV, or a self-contained, printable HTML executive summary.

---

## Directory Structure

```
backend/
├── app/
│   ├── main.py              # FastAPI application, CORS, lifespan bootstrap
│   ├── config.py            # Environment configuration & path resolutions
│   ├── bootstrap.py         # DB auto-initialization & rulebook loading
│   ├── schemas.py           # Pydantic request and response schemas
│   │
│   ├── api/                 # REST API endpoints
│   │   ├── health.py        # GET /api/health
│   │   ├── scans.py         # POST/GET /api/scans, cancel, logs
│   │   ├── devices.py       # GET /api/scans/{id}/devices, host details
│   │   ├── findings.py      # GET /api/scans/{id}/findings (filters)
│   │   ├── rules.py         # GET /api/rules
│   │   ├── dashboard.py     # GET /api/dashboard/{summary, topology, trend, repeat-offenders}
│   │   └── reports.py       # GET /api/scans/{id}/report?format={json,csv,html}
│   │
│   └── services/            # Core scanner services
│       ├── scope_validator.py  # IP / CIDR parsing and authorization validation
│       ├── nmap_scanner.py     # Nmap process execution, XML parsing, simulation mode
│       ├── winrm_collector.py  # Agent-less Windows configuration auditing via WinRM
│       ├── rule_engine.py      # Port and configuration rule evaluation
│       ├── scan_runner.py      # Background scan orchestrator & cancellation
│       └── report_builder.py   # Multi-format report generation (JSON/CSV/HTML)
│
├── rules/
│   └── winrm_checks.yaml    # Windows security configuration rules
│
├── tests/                   # Pytest test suite
│   ├── conftest.py
│   ├── test_health.py
│   ├── test_scope_validator.py
│   ├── test_rule_engine.py
│   ├── test_scans_api.py
│   ├── test_dashboard_api.py
│   └── test_reports_api.py
│
├── requirements.txt
├── .env.example
└── README.md
```

---

## Getting Started

### 1. Prerequisites
- **Python 3.10+** (tested up to Python 3.13)
- **Nmap** (Optional for live discovery, recommended; fallback simulation is included for testing)

### 2. Virtual Environment Setup
Open a terminal in the `backend/` folder:

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Environment Configuration (Optional)
Copy `.env.example` to `.env`:
```powershell
copy .env.example .env
```

### 4. Running the API Server
Start the Uvicorn server:
```powershell
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Once running:
- **Interactive OpenAPI Documentation (Swagger UI)**: `http://localhost:8000/docs`
- **ReDoc UI**: `http://localhost:8000/redoc`
- **Health Check**: `http://localhost:8000/api/health`

---

## API Endpoints Reference

### Health
- `GET /api/health` - Checks system status, SQLite database connectivity, and Nmap availability.

### Scan Management
- `POST /api/scans` - Initiates a scan in background. Requires `scope` and `authorization_confirmed=True`.
- `GET /api/scans` - Lists all scan history (newest first).
- `GET /api/scans/{scan_id}` - Gets summary metrics for a specific scan.
- `POST /api/scans/{scan_id}/cancel` - Requests immediate cancellation of an active scan.
- `GET /api/scans/{scan_id}/log` - Retrieves detailed scan logs and diagnostic events.

### Devices
- `GET /api/scans/{scan_id}/devices` - Lists examined hosts with compliance %, coverage %, and check status counts.
- `GET /api/scans/{scan_id}/devices/{ip}` - Detailed inspection of a host (open ports and rule outcomes).

### Findings
- `GET /api/scans/{scan_id}/findings` - Lists all failed checks sorted by severity (worst first).
  - Query parameters: `?severity=Critical` and/or `?ip=192.168.1.10`.

### Rules
- `GET /api/rules` - Lists all configured rules in the rulebook with default severities, CIS references, and remediations.

### Dashboard
- `GET /api/dashboard/summary` - Metrics for summary cards and donut charts (latest or specific scan).
- `GET /api/dashboard/topology` - Network topology formatted as nodes & edges for `vis-network`.
- `GET /api/dashboard/trend` - Historical findings trend over time for `Chart.js`.
- `GET /api/dashboard/repeat-offenders` - Hosts failing identical rules across multiple scans.

### Reports
- `GET /api/scans/{scan_id}/report?format=json` - Complete JSON report data.
- `GET /api/scans/{scan_id}/report?format=csv` - CSV export of findings for spreadsheets.
- `GET /api/scans/{scan_id}/report?format=html` - Printable executive HTML report.

---

## Example Scan Request

```json
POST /api/scans
Content-Type: application/json

{
  "scope": "192.168.1.0/24",
  "authorization_confirmed": true,
  "started_by": "sec-admin",
  "notes": "Weekly Windows workstation compliance audit",
  "credentials": {
    "username": "scanner_svc",
    "password": "SecurePassword123!",
    "port": 5985,
    "use_ssl": false,
    "timeout": 15
  }
}
```

---

## Running Automated Tests

Run the complete backend test suite:
```powershell
pytest tests/
```

Run the existing database verification script:
```powershell
python ../database/verify.py
```
