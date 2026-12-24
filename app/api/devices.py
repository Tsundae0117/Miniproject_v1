from __future__ import annotations

from typing import List
from fastapi import APIRouter, HTTPException, status

from app.config import settings
from app.schemas import HostComplianceResponse, HostDetailResponse
from app.services.cve_mapper import RULE_TO_CVE_MAP, get_cve_metadata_index, link_failed_findings_to_cves
from app.services.rule_engine import build_why_failed, get_port_for_rule
import db
import queries

router = APIRouter(prefix="/api/scans/{scan_id}/devices", tags=["Devices"])


@router.get("", response_model=List[HostComplianceResponse])
def get_scan_devices(scan_id: int) -> List[HostComplianceResponse]:
    """
    List all devices examined in this scan with compliance %, coverage %, and finding counts.
    """
    try:
        queries.scan_summary(scan_id, db_path=settings.vulnscan_db)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan #{scan_id} not found.")

    hosts = queries.host_compliance(scan_id, db_path=settings.vulnscan_db)
    return [HostComplianceResponse(**h) for h in hosts]


@router.get("/{ip}", response_model=HostDetailResponse)
def get_device_details(scan_id: int, ip: str) -> HostDetailResponse:
    """
    Retrieve complete details for a specific host: metadata, probed TCP ports,
    and all Rulebook evaluation results enriched with Why-It-Failed and mapped CVEs.
    """
    target_db = settings.vulnscan_db
    details = queries.host_details(scan_id, ip, db_path=target_db)
    if details is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {ip} was not found in scan #{scan_id}.",
        )

    link_failed_findings_to_cves(scan_id=scan_id, db_path=target_db)
    cve_index = get_cve_metadata_index(target_db)

    with db.connect(target_db) as conn:
        rule_desc_map = {
            r["rule_id"]: r["description"]
            for r in conn.execute("SELECT rule_id, description FROM rules").fetchall()
        }

    port_svc_by_num = {p["port"]: p.get("service_name") for p in details["ports"]}

    for res in details["results"]:
        rid = res["rule_id"]
        port_num = get_port_for_rule(rid)
        desc = rule_desc_map.get(rid)
        res["port"] = port_num
        res["description"] = desc
        if res["status"] == "failed":
            res["why_failed"] = build_why_failed(
                rule_id=rid,
                title=res["title"],
                description=desc,
                observed_value=res.get("observed_value"),
                expected_value=res.get("expected_value"),
                service_name=port_svc_by_num.get(port_num) if port_num else None,
            )
            cve_ids = RULE_TO_CVE_MAP.get(rid, [])
            res["cves"] = [cve_index[cid] for cid in cve_ids if cid in cve_index]
        else:
            res["why_failed"] = None
            res["cves"] = []

    return HostDetailResponse(**details)
