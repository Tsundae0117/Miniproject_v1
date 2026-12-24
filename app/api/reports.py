from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse

from app.config import settings
from app.services.report_builder import (
    generate_csv_report,
    generate_html_report,
    generate_json_report,
)
import queries

router = APIRouter(prefix="/api/scans/{scan_id}/report", tags=["Reports"])


@router.get("")
def get_scan_report(
    scan_id: int,
    format: str = Query("json", description="Report export format: json, csv, or html"),
) -> Response:
    """Generate and download audit reports in JSON, CSV, or formatted executive HTML."""
    try:
        queries.scan_summary(scan_id, db_path=settings.vulnscan_db)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan #{scan_id} not found.")

    fmt = format.lower().strip()

    if fmt == "csv":
        csv_data = generate_csv_report(scan_id, db_path=settings.vulnscan_db)
        return Response(
            content=csv_data,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}_report.csv"'},
        )

    elif fmt == "html":
        html_data = generate_html_report(scan_id, db_path=settings.vulnscan_db)
        return HTMLResponse(content=html_data)

    elif fmt == "json":
        json_data = generate_json_report(scan_id, db_path=settings.vulnscan_db)
        return Response(
            content=json_data,
            media_type="application/json",
            headers={"Content-Disposition": f'inline; filename="scan_{scan_id}_report.json"'},
        )

    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported format '{format}'. Supported formats are: json, csv, html.",
        )
