from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, status

from app.config import settings
from app.schemas import DashboardTopologyResponse, ScanSummaryResponse
import queries

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=Optional[ScanSummaryResponse])
def get_dashboard_summary(
    scan_id: Optional[int] = Query(None, description="Optional scan ID. Defaults to latest completed scan.")
) -> Optional[ScanSummaryResponse]:
    """Fetch high-level overview metrics for the dashboard cards and donut charts."""
    sid = scan_id or queries.latest_scan_id(db_path=settings.vulnscan_db)
    if sid is None:
        return None

    try:
        summary = queries.scan_summary(sid, db_path=settings.vulnscan_db)
        return ScanSummaryResponse(**summary)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan #{sid} not found.")


@router.get("/topology", response_model=DashboardTopologyResponse)
def get_dashboard_topology(
    scan_id: Optional[int] = Query(None, description="Optional scan ID. Defaults to latest completed scan.")
) -> DashboardTopologyResponse:
    """
    Generate graph topology (nodes and edges) formatted for vis-network.
    Nodes are assigned risk levels: Critical, High, Medium, Low, Clean, Partially checked, Not checked.
    """
    sid = scan_id or queries.latest_scan_id(db_path=settings.vulnscan_db)
    if sid is None:
        return DashboardTopologyResponse(scan_id=None, nodes=[], edges=[])

    rows = queries.network_map(sid, db_path=settings.vulnscan_db)

    nodes = [
        {
            "id": "scanner",
            "label": "Scanner",
            "risk": "Clean",
            "title": "Central Agent-less Scanner",
        }
    ]

    for r in rows:
        nodes.append({
            "id": r["ip"],
            "ip": r["ip"],
            "hostname": r["hostname"],
            "label": r["hostname"] or r["ip"],
            "risk": r["risk"],
            "is_reachable": bool(r["is_reachable"]),
            "winrm_status": r["winrm_status"],
            "open_ports": r["open_ports"],
            "finding_count": r["finding_count"],
            "passed_count": r["passed_count"],
            "not_checked_count": r["not_checked_count"],
            "title": f"{r['open_ports']} open ports, {r['finding_count']} findings, {r['not_checked_count']} not checked",
        })

    edges = [{"from": "scanner", "to": r["ip"]} for r in rows]

    return DashboardTopologyResponse(scan_id=sid, nodes=nodes, edges=edges)


@router.get("/compare")
def compare_dashboard_scans(
    old_scan_id: Optional[int] = Query(None, description="Baseline older scan ID"),
    new_scan_id: Optional[int] = Query(None, description="Newer scan ID (defaults to latest completed scan)"),
) -> Dict[str, Any]:
    """Compare two scans to show new, fixed, unchanged, newly_checked, and not_verified findings."""
    target_new = new_scan_id or queries.latest_scan_id(db_path=settings.vulnscan_db)
    if target_new is None:
        return {
            "available": False,
            "old_scan_id": None,
            "new_scan_id": None,
            "diff": {"new": [], "fixed": [], "unchanged": [], "not_verified": [], "newly_checked": []},
        }

    target_old = old_scan_id or queries.previous_scan_id(target_new, db_path=settings.vulnscan_db)
    if target_old is None:
        return {
            "available": False,
            "old_scan_id": None,
            "new_scan_id": target_new,
            "diff": {"new": [], "fixed": [], "unchanged": [], "not_verified": [], "newly_checked": []},
        }

    try:
        diff = queries.compare_scans(target_old, target_new, db_path=settings.vulnscan_db)
        return {
            "available": True,
            "old_scan_id": target_old,
            "new_scan_id": target_new,
            "diff": diff,
        }
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))


@router.get("/not-evaluated", response_model=List[Dict[str, Any]])
def get_not_evaluated_breakdown(
    scan_id: Optional[int] = Query(None, description="Optional scan ID. Defaults to latest completed scan.")
) -> List[Dict[str, Any]]:
    """Return not_checked counts grouped by required data_source (nmap / winrm)."""
    sid = scan_id or queries.latest_scan_id(db_path=settings.vulnscan_db)
    if sid is None:
        return []
    return queries.not_evaluated_by_data_source(sid, db_path=settings.vulnscan_db)


@router.get("/trend", response_model=List[Dict[str, Any]])
def get_dashboard_trend() -> List[Dict[str, Any]]:
    """Retrieve historical vulnerability findings trend across all completed scans for Chart.js."""
    return queries.trend(db_path=settings.vulnscan_db)


@router.get("/repeat-offenders", response_model=List[Dict[str, Any]])
def get_repeat_offenders(
    min_scans: int = Query(2, ge=2, description="Minimum number of scans a host must have failed the same rule")
) -> List[Dict[str, Any]]:
    """Identify hosts that repeatedly fail the same security rule across multiple scans."""
    return queries.repeat_offenders(min_scans=min_scans, db_path=settings.vulnscan_db)
