# Agent-less Windows Vulnerability & Network Scanner — Frontend Dashboard

Modern React + Vite cybersecurity dashboard connected to the FastAPI + SQLite scanner backend.

## Features

- **Live Backend + SQLite Handshake Pill**: Real-time health check (`/api/health`) displaying database connectivity, schema version, loaded rule count, Nmap/Simulation readiness, and round-trip latency.
- **Dark / Classroom Projector Light Mode Toggle**: High-contrast severity badges (`Critical`, `High`, `Medium`, `Low`, `Clean`, `Partially checked`, `Not checked`) designed to remain legible on projectors.
- **Interactive Network Risk Topology (`vis-network`)**: Color-coded and dashed-border node graph with click-to-inspect host side drawer.
- **Honest Compliance & Coverage Reporting**: Always displays `compliance_pct` right alongside `coverage_pct` and `not_checked` counts so partially checked hosts never mislead operators.
- **Chart.js Visual Analytics**: Project Severity Donut Chart + Multi-Scan Security Posture Trend Line Chart + Unchecked Data Source breakdown.
- **Authorized Scan Launcher & Live Console**: Enforces RFC 1918 private IP scope and explicit authorization confirmation, supports ephemeral in-memory WinRM credentials, streams live scan logs, and supports active scan cancellation.
- **Scan-to-Scan Comparison & Multi-Format Exports**: Compare two scans (`New`, `Verified Fixed`, `Unchanged`, `Not Verified`) and export reports in `HTML`, `CSV`, or `JSON`.

## Running Full-Stack Locally (Two Terminals)

### Terminal 1 — Start the FastAPI Backend (`:8000`)
```powershell
cd D:\Projects\NetworkVulnerabilityScanner_miniproject\backend
.\venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Terminal 2 — Start the React + Vite Frontend (`:5173`)
```powershell
cd D:\Projects\NetworkVulnerabilityScanner_miniproject\frontend
npm install
npm run dev
```

Open **[http://127.0.0.1:5173](http://127.0.0.1:5173)** in your browser.
