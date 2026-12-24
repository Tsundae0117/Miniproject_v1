from __future__ import annotations

import sqlite3
from fastapi import APIRouter
from app.config import settings
from app.schemas import HealthResponse
from app.services.nmap_scanner import is_nmap_installed
import db

router = APIRouter(prefix="/api", tags=["Health"])


@router.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Check backend operational health, database accessibility, and Nmap status."""
    db_connected = False
    total_scans = 0
    enabled_rules = 0
    schema_ver = 0
    try:
        schema_ver = db.get_schema_version(settings.vulnscan_db)
        with db.connect(settings.vulnscan_db) as conn:
            row = conn.execute("SELECT 1").fetchone()
            db_connected = row is not None
            total_scans = int(conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"])
            enabled_rules = int(conn.execute("SELECT COUNT(*) AS n FROM rules WHERE enabled = 1").fetchone()["n"])
    except Exception:
        db_connected = False

    return HealthResponse(
        status="healthy" if db_connected else "degraded",
        app_version=settings.app_version,
        database_connected=db_connected,
        database_path=str(settings.vulnscan_db),
        nmap_available=is_nmap_installed(),
        schema_version=schema_ver,
        total_scans=total_scans,
        enabled_rules=enabled_rules,
        server_time_utc=db.utc_now(),
    )
