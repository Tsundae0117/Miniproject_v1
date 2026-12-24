from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, Optional

from app.config import settings
import queries

HTML_REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerability Scan Report - Scan #{{ summary.scan_id }}</title>
    <style>
        :root {
            --bg-color: #f8fafc;
            --text-color: #1e293b;
            --card-bg: #ffffff;
            --border-color: #e2e8f0;
            --primary: #2563eb;
            --critical: #dc2626;
            --high: #ea580c;
            --medium: #d97706;
            --low: #3b82f6;
            --passed: #16a34a;
            --not-checked: #64748b;
        }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-color);
            line-height: 1.5;
            margin: 0;
            padding: 2rem;
        }
        .container {
            max-width: 1100px;
            margin: 0 auto;
        }
        .header {
            background: var(--card-bg);
            padding: 2rem;
            border-radius: 8px;
            border: 1px solid var(--border-color);
            margin-bottom: 2rem;
            box-shadow: 0 1px 3px rgba(0,0,0,0.05);
        }
        .header h1 {
            margin: 0 0 0.5rem 0;
            color: #0f172a;
            font-size: 1.75rem;
        }
        .meta-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-top: 1rem;
        }
        .meta-item {
            font-size: 0.9rem;
        }
        .meta-label {
            font-weight: 600;
            color: #64748b;
            text-transform: uppercase;
            font-size: 0.75rem;
        }
        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        .card {
            background: var(--card-bg);
            padding: 1.25rem;
            border-radius: 8px;
            border: 1px solid var(--border-color);
            text-align: center;
            box-shadow: 0 1px 2px rgba(0,0,0,0.05);
        }
        .card-number {
            font-size: 1.75rem;
            font-weight: 700;
            margin-bottom: 0.25rem;
        }
        .card-label {
            font-size: 0.8rem;
            font-weight: 600;
            text-transform: uppercase;
            color: #64748b;
        }
        .badge {
            display: inline-block;
            padding: 0.2rem 0.6rem;
            font-size: 0.75rem;
            font-weight: 600;
            border-radius: 9999px;
            text-transform: uppercase;
        }
        .badge-Critical { background: #fee2e2; color: #991b1b; }
        .badge-High { background: #ffedd5; color: #9a3412; }
        .badge-Medium { background: #fef3c7; color: #92400e; }
        .badge-Low { background: #dbeafe; color: #1e40af; }
        .badge-passed { background: #dcfce7; color: #166534; }
        .badge-status { background: #e0f2fe; color: #0369a1; }
        .section {
            background: var(--card-bg);
            padding: 1.5rem;
            border-radius: 8px;
            border: 1px solid var(--border-color);
            margin-bottom: 2rem;
            box-shadow: 0 1px 3px rgba(0,0,0,0.05);
        }
        .section h2 {
            margin-top: 0;
            font-size: 1.25rem;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 0.75rem;
            color: #0f172a;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9rem;
            margin-top: 1rem;
        }
        th, td {
            padding: 0.75rem 1rem;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }
        th {
            background: #f8fafc;
            color: #475569;
            font-weight: 600;
            text-transform: uppercase;
            font-size: 0.75rem;
        }
        tr:hover {
            background: #f1f5f9;
        }
        .code {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 0.85rem;
            background: #f1f5f9;
            padding: 0.15rem 0.4rem;
            border-radius: 4px;
        }
        @media print {
            body { background: #fff; padding: 0; }
            .container { max-width: 100%; }
            .section, .header { box-shadow: none; border-color: #cbd5e1; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Agent-less Windows Vulnerability & Network Scan Report</h1>
            <div class="meta-grid">
                <div class="meta-item">
                    <div class="meta-label">Scan ID</div>
                    <div>#{{ summary.scan_id }}</div>
                </div>
                <div class="meta-item">
                    <div class="meta-label">Scope</div>
                    <div><span class="code">{{ summary.scope }}</span></div>
                </div>
                <div class="meta-item">
                    <div class="meta-label">Status</div>
                    <div><span class="badge badge-status">{{ summary.status }}</span></div>
                </div>
                <div class="meta-item">
                    <div class="meta-label">Started (UTC)</div>
                    <div>{{ summary.started_at or 'N/A' }}</div>
                </div>
                <div class="meta-item">
                    <div class="meta-label">Finished (UTC)</div>
                    <div>{{ summary.finished_at or 'In Progress' }}</div>
                </div>
            </div>
        </div>

        <div class="cards">
            <div class="card">
                <div class="card-number">{{ summary.hosts_found }}</div>
                <div class="card-label">Hosts Found</div>
            </div>
            <div class="card">
                <div class="card-number">{{ summary.hosts_checked }}</div>
                <div class="card-label">Hosts Checked</div>
            </div>
            <div class="card">
                <div class="card-number" style="color: var(--passed)">{{ summary.passed }}</div>
                <div class="card-label">Passed</div>
            </div>
            <div class="card">
                <div class="card-number" style="color: var(--critical)">{{ summary.failed_by_severity.Critical }}</div>
                <div class="card-label">Critical</div>
            </div>
            <div class="card">
                <div class="card-number" style="color: var(--high)">{{ summary.failed_by_severity.High }}</div>
                <div class="card-label">High</div>
            </div>
            <div class="card">
                <div class="card-number" style="color: var(--medium)">{{ summary.failed_by_severity.Medium }}</div>
                <div class="card-label">Medium</div>
            </div>
            <div class="card">
                <div class="card-number" style="color: var(--low)">{{ summary.failed_by_severity.Low }}</div>
                <div class="card-label">Low</div>
            </div>
            <div class="card">
                <div class="card-number" style="color: var(--not-checked)">{{ summary.not_checked }}</div>
                <div class="card-label">Not Checked</div>
            </div>
        </div>

        <div class="section">
            <h2>Discovered Host Compliance</h2>
            <table>
                <thead>
                    <tr>
                        <th>Host IP</th>
                        <th>Hostname</th>
                        <th>Reachable</th>
                        <th>Compliance %</th>
                        <th>Coverage %</th>
                        <th>Passed</th>
                        <th>Failed</th>
                        <th>Not Checked</th>
                    </tr>
                </thead>
                <tbody>
                    {% for h in hosts %}
                    <tr>
                        <td><strong>{{ h.ip }}</strong></td>
                        <td>{{ h.hostname or '-' }}</td>
                        <td>{{ 'Yes' if h.is_reachable else 'No' }}</td>
                        <td>{{ h.compliance_pct ~ '%' if h.compliance_pct is not none else 'N/A' }}</td>
                        <td>{{ h.coverage_pct ~ '%' if h.coverage_pct is not none else 'N/A' }}</td>
                        <td style="color: var(--passed)">{{ h.passed }}</td>
                        <td style="color: var(--critical)">{{ h.failed }}</td>
                        <td style="color: var(--not-checked)">{{ h.not_checked }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>Vulnerability Findings ({{ findings|length }})</h2>
            {% if findings %}
            <table>
                <thead>
                    <tr>
                        <th>Severity</th>
                        <th>Target IP</th>
                        <th>Rule ID</th>
                        <th>Finding & Mapped CVE</th>
                        <th>Why It Failed</th>
                        <th>Remediation</th>
                    </tr>
                </thead>
                <tbody>
                    {% for f in findings %}
                    <tr>
                        <td><span class="badge badge-{{ f.severity }}">{{ f.severity }}</span></td>
                        <td><strong>{{ f.ip }}</strong></td>
                        <td><span class="code">{{ f.rule_id }}</span></td>
                        <td>
                            <strong>{{ f.title }}</strong>
                            {% if f.cves %}
                            <br><span class="code">{% for c in f.cves %}{{ c.cve_id }} (CVSS {{ c.cvss_score }}){% if not loop.last %}, {% endif %}{% endfor %}</span>
                            {% endif %}
                        </td>
                        <td><small>{{ f.why_failed or f.observed_value or '-' }}</small></td>
                        <td><small>{{ f.remediation or 'Review firewall & service configuration.' }}</small></td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <p style="color: var(--passed); font-weight: 500;">No failed vulnerability findings identified in this scan.</p>
            {% endif %}
        </div>
    </div>
</body>
</html>
"""


def build_report_data(scan_id: int, db_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Compile all scan data (enriched with CVE mappings & Why-It-Failed) for JSON, CSV, and HTML."""
    from app.services.cve_mapper import RULE_TO_CVE_MAP, get_cve_metadata_index, link_failed_findings_to_cves
    from app.services.rule_engine import build_why_failed
    import db

    target_db = db_path or settings.vulnscan_db
    link_failed_findings_to_cves(scan_id=scan_id, db_path=target_db)
    cve_index = get_cve_metadata_index(target_db)

    summary = queries.scan_summary(scan_id, db_path=target_db)
    hosts = queries.host_compliance(scan_id, db_path=target_db)
    findings = queries.findings(scan_id, db_path=target_db)
    log = queries.scan_log(scan_id, db_path=target_db)

    with db.connect(target_db) as conn:
        desc_map = {r["rule_id"]: r["description"] for r in conn.execute("SELECT rule_id, description FROM rules")}

    for f in findings:
        rid = f["rule_id"]
        desc = desc_map.get(rid)
        f["why_failed"] = build_why_failed(rid, f["title"], desc, f.get("observed_value"), f.get("expected_value"))
        f["cves"] = [cve_index[cid] for cid in RULE_TO_CVE_MAP.get(rid, []) if cid in cve_index]

    return {
        "scan_id": scan_id,
        "summary": summary,
        "hosts": hosts,
        "findings": findings,
        "scan_log": log,
    }


def generate_json_report(scan_id: int, db_path: Optional[Path | str] = None) -> str:
    """Generate JSON report string."""
    data = build_report_data(scan_id, db_path)
    return json.dumps(data, indent=2)


def generate_csv_report(scan_id: int, db_path: Optional[Path | str] = None) -> str:
    """Generate CSV findings export."""
    data = build_report_data(scan_id, db_path)
    output = io.StringIO()
    writer = csv.writer(output)

    # Header
    writer.writerow([
        "Scan ID",
        "Target IP",
        "Hostname",
        "Rule ID",
        "Title",
        "Severity",
        "Mapped CVE(s)",
        "Observed Value",
        "Expected Value",
        "Why It Failed",
        "Remediation",
    ])

    for f in data["findings"]:
        cve_str = "; ".join(f"{c['cve_id']} (CVSS {c['cvss_score']})" for c in f.get("cves", []))
        writer.writerow([
            scan_id,
            f.get("ip"),
            f.get("hostname") or "",
            f.get("rule_id"),
            f.get("title"),
            f.get("severity"),
            cve_str,
            f.get("observed_value") or "",
            f.get("expected_value") or "",
            f.get("why_failed") or "",
            f.get("remediation") or "",
        ])

    return output.getvalue()


def generate_html_report(scan_id: int, db_path: Optional[Path | str] = None) -> str:
    """Render HTML executive report with Jinja2."""
    from jinja2 import Template

    data = build_report_data(scan_id, db_path)
    template = Template(HTML_REPORT_TEMPLATE)
    return template.render(
        summary=data["summary"],
        hosts=data["hosts"],
        findings=data["findings"],
    )
