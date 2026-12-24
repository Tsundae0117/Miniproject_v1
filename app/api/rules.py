from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Query

from app.config import settings
from app.schemas import CveBadgeItem, RuleResponse
from app.services.cve_mapper import RULE_TO_CVE_MAP, get_cve_metadata_index, link_failed_findings_to_cves
from app.services.rule_engine import get_port_for_rule, get_port_spec_for_rule
import db
import queries

router = APIRouter(prefix="/api/rules", tags=["Rules"])


@router.get("", response_model=List[RuleResponse])
def get_rules(
    enabled_only: bool = Query(False, description="Filter for enabled rules only"),
    rule_source: Optional[str] = Query(None, description="Filter by rule source: project, nmap_exposure, cis, nvd"),
    data_source: Optional[str] = Query(None, description="Filter by data source: nmap, winrm, other"),
) -> List[RuleResponse]:
    """Retrieve all security rules configured in the scanner database along with their TCP port and mapped CVEs."""
    target_db = settings.vulnscan_db
    cve_index = get_cve_metadata_index(target_db)

    query = "SELECT * FROM rules WHERE 1=1"
    params: List[Any] = []

    if enabled_only:
        query += " AND enabled = 1"
    if rule_source:
        query += " AND rule_source = ?"
        params.append(rule_source)
    if data_source:
        query += " AND data_source = ?"
        params.append(data_source)

    query += " ORDER BY CASE default_severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, rule_id"

    with db.connect(target_db) as conn:
        rows = [dict(r) for r in conn.execute(query, tuple(params)).fetchall()]

    out: List[RuleResponse] = []
    for r in rows:
        rid = r["rule_id"]
        r["enabled"] = bool(r.get("enabled"))
        r["port"] = get_port_for_rule(rid)
        r["port_spec"] = get_port_spec_for_rule(rid)
        cve_ids = RULE_TO_CVE_MAP.get(rid, [])
        r["mapped_cves"] = [CveBadgeItem(**cve_index[cid]) for cid in cve_ids if cid in cve_index]
        out.append(RuleResponse(**r))

    return out


@router.get("/mapping")
def get_rulebook_scan_mapping(
    scan_id: Optional[int] = Query(None, description="Scan ID to verify against the Rulebook (defaults to latest scan)"),
) -> Dict[str, Any]:
    """
    Audit and verify 100% traceability between a scan's check_results, the SQLite `rules` Rulebook,
    and the 3 curated CVE rules in `cve_cache` / `check_result_cves`.
    """
    target_db = settings.vulnscan_db
    sid = scan_id or queries.latest_scan_id(db_path=target_db, completed_only=False)
    cve_index = get_cve_metadata_index(target_db)

    if sid is not None:
        link_failed_findings_to_cves(scan_id=sid, db_path=target_db)

    with db.connect(target_db) as conn:
        rules_rows = [
            dict(r)
            for r in conn.execute(
                """SELECT * FROM rules
                   ORDER BY CASE default_severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, rule_id"""
            ).fetchall()
        ]

        total_rules = len(rules_rows)
        enabled_rules = sum(1 for r in rules_rows if r["enabled"])
        disabled_rules = total_rules - enabled_rules

        per_rule_counts: Dict[str, Dict[str, int]] = {}
        orphan_count = 0
        total_check_rows = 0
        scan_meta = None
        cve_hit_counts: Dict[str, int] = {cid: 0 for cid in cve_index}

        if sid is not None:
            srow = conn.execute("SELECT id, scope, status, notes, started_at FROM scans WHERE id = ?", (sid,)).fetchone()
            if srow:
                scan_meta = dict(srow)

            for r in conn.execute(
                """SELECT cr.rule_id,
                          SUM(CASE WHEN cr.status = 'passed' THEN 1 ELSE 0 END) AS passed,
                          SUM(CASE WHEN cr.status = 'failed' THEN 1 ELSE 0 END) AS failed,
                          SUM(CASE WHEN cr.status IN ('not_checked', 'error') THEN 1 ELSE 0 END) AS not_checked
                   FROM check_results cr
                   JOIN hosts h ON h.id = cr.host_id
                   WHERE h.scan_id = ?
                   GROUP BY cr.rule_id""",
                (sid,),
            ).fetchall():
                per_rule_counts[r["rule_id"]] = {
                    "passed": r["passed"] or 0,
                    "failed": r["failed"] or 0,
                    "not_checked": r["not_checked"] or 0,
                }
                total_check_rows += (r["passed"] or 0) + (r["failed"] or 0) + (r["not_checked"] or 0)

            orphan_count = int(
                conn.execute(
                    """SELECT COUNT(*) AS n
                       FROM check_results cr
                       JOIN hosts h ON h.id = cr.host_id
                       LEFT JOIN rules r ON r.rule_id = cr.rule_id
                       WHERE h.scan_id = ? AND r.rule_id IS NULL""",
                    (sid,),
                ).fetchone()["n"]
            )

            for crow in conn.execute(
                """SELECT crc.cve_id, COUNT(*) AS hits
                   FROM check_result_cves crc
                   JOIN check_results cr ON cr.id = crc.check_result_id
                   JOIN hosts h ON h.id = cr.host_id
                   WHERE h.scan_id = ?
                   GROUP BY crc.cve_id""",
                (sid,),
            ).fetchall():
                cve_hit_counts[crow["cve_id"]] = crow["hits"]

    rules_breakdown = []
    for r in rules_rows:
        rid = r["rule_id"]
        counts = per_rule_counts.get(rid, {"passed": 0, "failed": 0, "not_checked": 0})
        cve_ids = RULE_TO_CVE_MAP.get(rid, [])
        rules_breakdown.append({
            "rule_id": rid,
            "port": get_port_for_rule(rid),
            "port_spec": get_port_spec_for_rule(rid),
            "title": r["title"],
            "default_severity": r["default_severity"],
            "enabled": bool(r["enabled"]),
            "data_source": r["data_source"],
            "check_description": r["check_description"],
            "remediation": r["remediation"],
            "mapped_cves": [cve_index[cid] for cid in cve_ids if cid in cve_index],
            "passed_count": counts["passed"],
            "failed_count": counts["failed"],
            "not_checked_count": counts["not_checked"],
            "evaluated_count": counts["passed"] + counts["failed"],
        })

    # Reverse map: which rules trigger each CVE
    cve_to_rules: Dict[str, List[str]] = {cid: [] for cid in cve_index}
    for rid, cids in RULE_TO_CVE_MAP.items():
        for cid in cids:
            if cid in cve_to_rules:
                cve_to_rules[cid].append(rid)

    cve_catalog = [
        {
            **meta,
            "mapped_rule_ids": sorted(cve_to_rules.get(cid, [])),
            "failed_findings_in_scan": cve_hit_counts.get(cid, 0),
        }
        for cid, meta in sorted(cve_index.items())
    ]

    return {
        "scan": scan_meta,
        "verified_100_pct_mapped": orphan_count == 0 and disabled_rules == 0,
        "orphan_results_count": orphan_count,
        "total_check_results_in_scan": total_check_rows,
        "total_rules": total_rules,
        "enabled_rules": enabled_rules,
        "disabled_rules": disabled_rules,
        "rules_breakdown": rules_breakdown,
        "cve_catalog": cve_catalog,
    }
