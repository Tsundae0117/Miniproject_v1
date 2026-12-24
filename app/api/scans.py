from __future__ import annotations

from typing import Any, Dict, List
from fastapi import APIRouter, HTTPException, status

from app.config import settings
from app.schemas import ScanCreateRequest, ScanCreateResponse, ScanLogItem, ScanSummaryResponse
from app.services.scan_runner import cancel_scan, start_scan
import queries

router = APIRouter(prefix="/api/scans", tags=["Scans"])


@router.post("", response_model=ScanCreateResponse, status_code=status.HTTP_202_ACCEPTED)
def initiate_scan(request: ScanCreateRequest) -> ScanCreateResponse:
    """
    Initiate a new network vulnerability scan.
    Requires explicit authorization_confirmed=True.
    Starts background discovery and security configuration auditing.
    """
    try:
        scan_id = start_scan(request)
        return ScanCreateResponse(
            scan_id=scan_id,
            status="running",
            message=f"Scan {scan_id} initiated for scope: {request.scope}",
        )
    except PermissionError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Failed to start scan: {e}")


@router.get("", response_model=List[Dict[str, Any]])
def list_all_scans() -> List[Dict[str, Any]]:
    """List all recorded scans, newest first."""
    return queries.list_scans(db_path=settings.vulnscan_db)


@router.get("/{scan_id}", response_model=ScanSummaryResponse)
def get_scan_summary(scan_id: int) -> ScanSummaryResponse:
    """Fetch complete summary and statistics for a specific scan."""
    try:
        summary = queries.scan_summary(scan_id, db_path=settings.vulnscan_db)
        return ScanSummaryResponse(**summary)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan #{scan_id} not found.")


@router.post("/{scan_id}/cancel")
def cancel_running_scan(scan_id: int) -> Dict[str, Any]:
    """Request immediate cancellation of an active scan."""
    cancelled = cancel_scan(scan_id, db_path=settings.vulnscan_db)
    if not cancelled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Scan #{scan_id} is not actively running or cannot be cancelled.",
        )
    return {"scan_id": scan_id, "status": "cancelled", "message": f"Scan #{scan_id} cancellation requested."}


@router.get("/{scan_id}/log", response_model=List[ScanLogItem])
def get_scan_execution_log(scan_id: int) -> List[ScanLogItem]:
    """Retrieve detailed execution logs for a scan."""
    try:
        # Verify scan exists
        queries.scan_summary(scan_id, db_path=settings.vulnscan_db)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan #{scan_id} not found.")

    rows = queries.scan_log(scan_id, db_path=settings.vulnscan_db)
    return [ScanLogItem(**r) for r in rows]
