# Interface Contract: v2 addendum (additions only; everything in INTERFACE_CONTRACT.md still holds)

**Scanner side.** `db.create_scan(..., started_at=None)` and `db.finish_scan(..., finished_at=None)` accept the
scanner's own UTC timestamps. `db.record_scan_source(scan_id, source_file, sha256, scanner, stats)` stores
provenance. A port dict may carry `latency_ms`. A host dict may carry `hostname`.
**Rule engine side.** A rule may set `rule_source` (project / nmap_exposure / cis / nvd) and `data_source`
(nmap / winrm / other). Enabled rules with no result become `not_checked`; Nmap-based rules say
"port not in scan data", WinRM rules say "WinRM status: ...".
**Dashboard side.** New in `queries.py`: `scan_source()`, `evaluation_metrics()`, `cis_coverage()`,
`not_evaluated_by_data_source()`. Readable views for DB Browser: `v_scan_overview, v_hosts, v_ports,
v_open_ports, v_services, v_findings, v_not_checked, v_rules, v_scan_sources, v_cis_coverage,
v_eval_confusion, v_eval_metrics`.

**Importing a scanner JSON:** `import_scan_json.py` (database side) reads the scanner's JSON 1.0 unchanged and adds port-exposure rules, provenance and duplicate protection.
