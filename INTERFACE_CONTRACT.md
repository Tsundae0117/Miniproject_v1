# Interface Contract: how the other parts talk to the database

One page for the **scanner**, **rule-engine** and **dashboard** teammates.
Nobody needs to write SQL: call the functions below.

```
Scanner (Nmap + WinRM) --> db.save_host_result()  --> SQLite --> queries.*  --> Dashboard (Flask)
Rule engine            --> (checks list inside the host dict)
```

## Rules everyone follows

1. **Never send passwords or tokens.** Any key containing `pass`, `secret`, `token` or `credential` is rejected.
2. **Severity is project severity:** `Critical`, `High`, `Medium`, `Low`. It is not CVSS.
3. **A check that could not run is `not_checked` with a reason. Never `passed`.** Any enabled rule you do not
   send a result for is stored as `not_checked` automatically.
4. **An open port is an observation.** It goes in `ports`. Only a rule evaluation makes a `failed` finding.
5. Timestamps are UTC ISO-8601 (`2026-10-11T09:30:00Z`). Leave `checked_at` out and the database stamps it.
6. A scan is refused unless `authorization_confirmed=True`.

## 1. Scanner teammate: the 4 calls

```python
import db

db.init_db()                                        # once, safe to repeat
db.load_rules_from_yaml("rules_sample.yaml")        # once (or db.load_rules(list_of_dicts))

scan_id = db.create_scan(
    scope="192.168.56.0/24",                         # IP range or target list
    authorization_confirmed=True,                    # admin ticked the authorization box
    started_by="admin",                              # label only
)

for host in discovered_hosts:                        # safe to call from worker threads
    db.save_host_result(scan_id, host)

db.finish_scan(scan_id, "completed")                 # or "failed" / "cancelled"
```

Optional: `db.log_event(scan_id, "WinRM auth failed", level="warning", host_ip="192.168.56.14")`

### The `host` dictionary (what `save_host_result` accepts)

| Field | Type | Required | Notes |
|---|---|---|---|
| `ip` | str | **yes** | unique within a scan |
| `hostname` | str / null | no | |
| `is_reachable` | bool | no (default false) | did it answer discovery? |
| `os_name`, `os_version`, `os_build` | str / null | no | usually from WinRM |
| `winrm_status` | str | no (default `unknown`) | `ok`, `auth_failed`, `unreachable`, `not_enabled`, `unknown` |
| `discovery_method` | str / null | no | e.g. `"nmap host discovery"` |
| `ports` | list | no | see below |
| `checks` | list | no | see below (from the rule engine) |

**Port item:** `{"port": 445, "protocol": "tcp", "state": "open", "service_name": "microsoft-ds", "service_version": null}`
`protocol` defaults to `tcp`. `state` is `open`, `closed` or `filtered`. `service_*` are optional.

**Check item (one per rule evaluated):**

| Field | Required | Notes |
|---|---|---|
| `rule_id` | **yes** | must exist in the rulebook, e.g. `"SMB-001"` |
| `status` | **yes** | `passed`, `failed`, `not_checked`, `error` |
| `severity` | no | only used when `failed`. Omit it to use the rule's default severity |
| `observed_value` | no | what the scanner saw, e.g. `"EnableSMB1Protocol = True"` |
| `expected_value` | no | what the rule expects |
| `reason_not_checked` | **yes if** `not_checked` or `error` | e.g. `"Access denied"` |
| `checked_at` | no | UTC ISO-8601 |

### Example: a normal host

```json
{
  "ip": "192.168.56.12",
  "hostname": "SRV-SMB1-01",
  "is_reachable": true,
  "os_name": "Windows Server 2019",
  "os_version": "10.0",
  "os_build": "17763",
  "winrm_status": "ok",
  "discovery_method": "nmap host discovery",
  "ports": [
    {"port": 135,  "protocol": "tcp", "state": "open",   "service_name": "msrpc"},
    {"port": 445,  "protocol": "tcp", "state": "open",   "service_name": "microsoft-ds"},
    {"port": 3389, "protocol": "tcp", "state": "closed", "service_name": "ms-wbt-server"}
  ],
  "checks": [
    {"rule_id": "SMB-001", "status": "failed",
     "observed_value": "EnableSMB1Protocol = True", "expected_value": "EnableSMB1Protocol = False"},
    {"rule_id": "FW-001", "status": "passed",
     "observed_value": "Domain/Private/Public = On", "expected_value": "Domain/Private/Public = On"}
  ]
}
```
Rules in the rulebook that are not listed in `checks` are saved as `not_checked` ("No result supplied by the rule engine").

### Example: WinRM login failed (still save the host)

```json
{
  "ip": "192.168.56.14", "hostname": "WS-AUTHFAIL-01", "is_reachable": true, "winrm_status": "auth_failed",
  "ports": [{"port": 5985, "state": "open", "service_name": "wsman"}],
  "checks": [{"rule_id": "RDP-001", "status": "passed", "observed_value": "TCP/3389 closed"}]
}
```
`RDP-001` can be evaluated from Nmap alone. Every WinRM-based rule is saved as `not_checked` with reason
`WinRM status: auth_failed`.

### Example: host did not respond

```json
{"ip": "192.168.56.15", "is_reachable": false, "winrm_status": "unreachable"}
```
All rules are saved as `not_checked` with reason `Host unreachable`.

## 2. Rule-engine teammate

Rulebook = YAML (see `rules_sample.yaml`), loaded with `db.load_rules_from_yaml(path)`:

```yaml
rules:
- rule_id: SMB-001                 # required, unique
  title: SMBv1 protocol disabled   # required
  default_severity: High           # required: Critical | High | Medium | Low
  description: ...                 # optional
  cis_reference: ...               # optional (guidance reference)
  check_description: ...           # optional (what is queried)
  remediation: ...                 # optional (suggested fix shown on the dashboard)
  rule_version: '1'                # optional
  enabled: true                    # optional; false = rule is skipped
```
The engine returns a list of **check items** (table above) for each host; the scanner puts that list in `host["checks"]`.

## 3. Dashboard teammate: read-only functions in `queries.py`

All return plain lists/dicts, ready for `jsonify()`.

| Function | Returns | Use for |
|---|---|---|
| `latest_scan_id()` / `previous_scan_id(id)` / `list_scans()` | id / id / list | scan picker, history |
| `scan_summary(scan_id)` | dict: `hosts_found`, `hosts_reachable`, `hosts_checked`, `rules_applied`, `passed`, `failed`, `not_checked`, `error`, `failed_by_severity` | summary cards, donut chart |
| `host_compliance(scan_id)` | list per host: counts + `compliance_pct` + `coverage_pct` | host table |
| `network_map(scan_id)` | list per host: `ip`, `hostname`, `risk`, `open_ports`, `finding_count`, `not_checked_count` | vis-network nodes |
| `host_details(scan_id, ip)` | `{host, ports, results}` | side panel on node click |
| `findings(scan_id, severity=None)` | failed results with remediation | findings table, PDF report |
| `compare_scans(old_id, new_id)` | `{new, fixed, unchanged, not_verified, newly_checked}` | scan comparison |
| `trend()` | list per completed scan, oldest first | Chart.js line chart |
| `repeat_offenders(min_scans=2)` | list | repeat-offender table |
| `scan_log(scan_id)` | list | "why was this not checked" |

`network_map()[i]["risk"]` is one of `Critical`, `High`, `Medium`, `Low`, `Clean`, `Partially checked`, `Not checked`.
Suggested colours: red, orange, yellow, blue, green, **hatched/light grey**, **grey**. Also show the text label so it
stays readable on a projector.

**Always show `compliance_pct` together with `coverage_pct` and the `not_checked` count.** A host with 1 of 7 rules
evaluated can say 100% compliance, and the coverage number is what keeps that honest.

Flask example:

```python
from flask import Flask, jsonify
import queries

app = Flask(__name__)

@app.route("/api/summary")
def summary():
    return jsonify(queries.scan_summary(queries.latest_scan_id()))

@app.route("/api/topology")
def topology():
    scan_id = queries.latest_scan_id()
    rows = queries.network_map(scan_id)
    nodes = [{"id": "scanner", "label": "Scanner"}] + [
        {"id": r["ip"], "label": r["hostname"] or r["ip"], "risk": r["risk"],
         "title": f'{r["open_ports"]} open ports, {r["finding_count"]} findings, {r["not_checked_count"]} not checked'}
        for r in rows]
    edges = [{"from": "scanner", "to": r["ip"]} for r in rows]
    return jsonify(nodes=nodes, edges=edges)
```

## Database file location

Default: `vulnscan.db` next to `db.py`. Override with the environment variable `VULNSCAN_DB` or pass `db_path=` to any function.
Everyone must point to the **same file**. Each function opens its own connection, so threads can call them safely.
