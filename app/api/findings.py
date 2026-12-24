from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, status

from app.config import settings
from app.schemas import CveBadgeItem, FindingResponse
from app.services.cve_mapper import RULE_TO_CVE_MAP, get_cve_metadata_index, link_failed_findings_to_cves
from app.services.rule_engine import build_why_failed, get_port_for_rule
import db
import queries

router = APIRouter(prefix="/api/scans/{scan_id}/findings", tags=["Findings"])


@router.get("", response_model=List[FindingResponse])
def get_scan_findings(
    scan_id: int,
    severity: Optional[str] = Query(None, description="Filter by project severity: Critical, High, Medium, Low"),
    ip: Optional[str] = Query(None, description="Filter by target host IP address"),
) -> List[FindingResponse]:
    """
    Retrieve all failed findings for a given scan, sorted by severity (worst first).
    Enriched with Why-It-Failed explanation, probed service name, and mapped CVE entries.
    """
    if severity and severity not in db.SEVERITIES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid severity '{severity}'. Must be one of: {list(db.SEVERITIES)}",
        )

    target_db = settings.vulnscan_db
    try:
        queries.scan_summary(scan_id, db_path=target_db)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan #{scan_id} not found.")

    # Ensure CVE links exist for any failed results in this scan
    link_failed_findings_to_cves(scan_id=scan_id, db_path=target_db)
    cve_index = get_cve_metadata_index(target_db)

    base_findings = queries.findings(scan_id, severity=severity, db_path=target_db)
    if ip:
        base_findings = [r for r in base_findings if r["ip"] == ip.strip()]

    # Fetch rule descriptions, port services, and linked CVEs from SQLite
    with db.connect(target_db) as conn:
        rule_desc_map = {
            r["rule_id"]: r["description"]
            for r in conn.execute("SELECT rule_id, description FROM rules").fetchall()
        }
        port_svc_map: Dict[tuple, Optional[str]] = {
            (r["ip"], r["port"]): r["service_name"]
            for r in conn.execute(
                """SELECT h.ip, p.port, p.service_name
                   FROM ports p JOIN hosts h ON h.id = p.host_id
                   WHERE h.scan_id = ?""",
                (scan_id,),
            ).fetchall()
        }
        linked_cves_map: Dict[tuple, List[str]] = {}
        for row in conn.execute(
            """SELECT h.ip, cr.rule_id, crc.cve_id
               FROM check_result_cves crc
               JOIN check_results cr ON cr.id = crc.check_result_id
               JOIN hosts h ON h.id = cr.host_id
               WHERE h.scan_id = ?
               ORDER BY crc.cve_id""",
            (scan_id,),
        ).fetchall():
            linked_cves_map.setdefault((row["ip"], row["rule_id"]), []).append(row["cve_id"])

    enriched: List[FindingResponse] = []
    for f in base_findings:
        rid = f["rule_id"]
        host_ip = f["ip"]
        port_num = get_port_for_rule(rid)
        svc_name = port_svc_map.get((host_ip, port_num)) if port_num else None
        desc = rule_desc_map.get(rid)

        cve_ids = linked_cves_map.get((host_ip, rid)) or RULE_TO_CVE_MAP.get(rid, [])
        cve_items = [CveBadgeItem(**cve_index[cid]) for cid in cve_ids if cid in cve_index]

        why_failed = build_why_failed(
            rule_id=rid,
            title=f["title"],
            description=desc,
            observed_value=f.get("observed_value"),
            expected_value=f.get("expected_value"),
            service_name=svc_name,
        )

        enriched.append(
            FindingResponse(
                ip=host_ip,
                hostname=f.get("hostname"),
                rule_id=rid,
                title=f["title"],
                description=desc,
                cis_reference=f.get("cis_reference"),
                severity=f["severity"],
                port=port_num,
                service_name=svc_name,
                observed_value=f.get("observed_value"),
                expected_value=f.get("expected_value"),
                why_failed=why_failed,
                remediation=f.get("remediation"),
                cves=cve_items,
            )
        )

    return enriched
