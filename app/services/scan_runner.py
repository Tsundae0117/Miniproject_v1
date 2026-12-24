from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Dict, Optional

from app.config import settings
from app.schemas import ScanCreateRequest
from app.services.cve_mapper import link_failed_findings_to_cves
from app.services.nmap_scanner import run_nmap_scan
from app.services.rule_engine import evaluate_nmap_rulebook
from app.services.scope_validator import validate_scope
import db

logger = logging.getLogger("scanner.runner")

_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SCANS: Dict[int, Dict[str, Any]] = {}


def is_scan_active(scan_id: int) -> bool:
    with _ACTIVE_LOCK:
        return scan_id in _ACTIVE_SCANS


def cancel_scan(scan_id: int, db_path: Optional[Path | str] = None) -> bool:
    """Signal an active scan to cancel and mark status as cancelled."""
    target_db = db_path or settings.vulnscan_db
    with _ACTIVE_LOCK:
        entry = _ACTIVE_SCANS.get(scan_id)
        if not entry:
            with db.connect(target_db) as conn:
                row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
                if row and row["status"] == "running":
                    db.finish_scan(scan_id, "cancelled", target_db)
                    db.log_event(scan_id, "Scan marked as cancelled by operator.", level="warning", db_path=target_db)
                    return True
            return False

        entry["cancel_event"].set()

    db.finish_scan(scan_id, "cancelled", target_db)
    db.log_event(scan_id, "Cancellation requested by operator.", level="warning", db_path=target_db)
    return True


def start_scan(request: ScanCreateRequest, db_path: Optional[Path | str] = None) -> int:
    """
    Validate requested host scope (restricted strictly to the 6 authorized host devices)
    and required TCP ports, create scan record, and launch background Nmap + Rulebook worker.
    """
    target_db = db_path or settings.vulnscan_db

    # 1. Strict validation: only the 6 authorized host devices (127.0.0.1 - 127.0.0.6)
    clean_scope, target_ips = validate_scope(request.scope, enforce_host_allowlist=True)

    # 2. Create scan row in SQLite
    notes = request.notes or f"TCP Ports: {request.ports}"
    scan_id = db.create_scan(
        scope=clean_scope,
        authorization_confirmed=True,
        started_by=request.started_by,
        notes=notes,
        is_sample=request.is_sample,
        db_path=target_db,
    )

    cancel_event = threading.Event()
    worker_thread = threading.Thread(
        target=_scan_worker,
        args=(scan_id, request, clean_scope, target_ips, cancel_event, target_db),
        daemon=True,
    )

    with _ACTIVE_LOCK:
        _ACTIVE_SCANS[scan_id] = {
            "cancel_event": cancel_event,
            "thread": worker_thread,
        }

    worker_thread.start()
    return scan_id


def _scan_worker(
    scan_id: int,
    request: ScanCreateRequest,
    clean_scope: str,
    target_ips: list[str],
    cancel_event: threading.Event,
    db_path: Path | str,
) -> None:
    """Background execution: Nmap TCP scan -> Rulebook evaluation -> CVE linking -> SQLite persistence."""
    logger.info("Starting Nmap rulebook scan worker for scan_id=%d", scan_id)
    db.log_event(
        scan_id,
        f"Scan #{scan_id} started on {clean_scope} ({len(target_ips)} host(s)) | Selected TCP Ports: {request.ports}",
        db_path=db_path,
    )

    try:
        def log_cb(msg: str, lvl: str = "info", host_ip: Optional[str] = None):
            db.log_event(scan_id, msg, level=lvl, host_ip=host_ip, db_path=db_path)

        def cancel_chk() -> bool:
            return cancel_event.is_set()

        if cancel_chk():
            raise InterruptedError("Cancelled before Nmap discovery started.")

        # Step 1: Execute Nmap TCP discovery & port scan on the selected ports
        nmap_data = run_nmap_scan(
            scope=clean_scope,
            ports=request.ports,
            log_callback=log_cb,
            cancel_check=cancel_chk,
            simulation=request.simulation,
        )

        if cancel_chk():
            raise InterruptedError("Cancelled after Nmap discovery completed.")

        scanner_info = nmap_data.get("scanner", {})
        scaninfo = nmap_data.get("scaninfo")
        discovered_hosts = nmap_data.get("hosts", [])

        total_passed = 0
        total_failed = 0
        total_unchecked = 0

        # Step 2: Evaluate each host strictly against the active Nmap Rulebook in SQLite
        for h in discovered_hosts:
            if cancel_chk():
                raise InterruptedError("Cancelled during Rulebook evaluation.")

            ip = h["ip"]
            is_reachable = bool(h.get("alive"))
            ports = [
                {
                    "port": p["port"],
                    "protocol": p.get("protocol", "tcp"),
                    "state": p["state"],
                    "service_name": p.get("service_name"),
                    "service_version": p.get("service_version"),
                    "latency_ms": p.get("latency_ms"),
                }
                for p in h.get("ports", [])
                if p["state"] in ("open", "closed", "filtered")
            ]

            host_dict = {
                "ip": ip,
                "hostname": h.get("ptr") or h.get("hostname"),
                "is_reachable": is_reachable,
                "os_name": None,
                "os_version": None,
                "os_build": None,
                "winrm_status": "not_enabled",
                "discovery_method": h.get("alive_reason", "nmap"),
                "ports": ports,
            }

            checks = evaluate_nmap_rulebook(
                host=host_dict,
                db_path=db_path,
                selected_ports_spec=request.ports,
                scaninfo=scaninfo,
            )
            host_dict["checks"] = checks

            for c in checks:
                if c["status"] == "passed":
                    total_passed += 1
                elif c["status"] == "failed":
                    total_failed += 1
                else:
                    total_unchecked += 1

            db.save_host_result(scan_id, host_dict, auto_not_checked=True, db_path=db_path)

        # Step 3: Map all failed findings in this scan to the 3 curated CVEs in check_result_cves
        cve_links = link_failed_findings_to_cves(scan_id=scan_id, db_path=db_path)
        log_cb(
            f"Rulebook evaluation complete: {total_passed} passed, {total_failed} failed ({cve_links} CVE link(s) mapped), {total_unchecked} not_checked.",
            "info",
        )

        # Step 4: Record scan provenance
        stats = nmap_data.get("stats", {})
        try:
            db.record_scan_source(
                scan_id=scan_id,
                source_file=f"nmap_scan_{scan_id}.json",
                sha256=None,
                scanner=scanner_info,
                stats=stats,
                json_schema_version=nmap_data.get("schema_version", "1.0"),
                db_path=db_path,
            )
        except Exception as e:
            logger.warning("Could not record scan provenance: %s", e)

        # Step 5: Mark scan completed
        db.finish_scan(scan_id, "completed", db_path=db_path)
        log_cb("Scan completed successfully.", "info")

    except InterruptedError as e:
        logger.warning("Scan %d was cancelled: %s", scan_id, e)
        db.finish_scan(scan_id, "cancelled", db_path=db_path)
        db.log_event(scan_id, f"Scan cancelled: {e}", level="warning", db_path=db_path)

    except Exception as e:
        logger.exception("Scan %d failed with error: %s", scan_id, e)
        db.finish_scan(scan_id, "failed", db_path=db_path)
        db.log_event(scan_id, f"Scan failed: {e}", level="error", db_path=db_path)

    finally:
        try:
            with db.connect(db_path) as conn:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            if Path(db_path).resolve() == Path(settings.vulnscan_db).resolve():
                import view_db
                viewer_path = Path(db_path).resolve().parent / "db_viewer.html"
                viewer_path.write_text(view_db.build_page(Path(db_path), None), encoding="utf-8")
        except Exception:
            pass
        with _ACTIVE_LOCK:
            _ACTIVE_SCANS.pop(scan_id, None)
