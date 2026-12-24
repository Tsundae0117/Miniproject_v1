"""
cve_mapper.py : Loads the 3 curated CVE rules from win_checks_module/cve_rules.csv
into SQLite's cve_cache table and maps failed Nmap rule findings to their associated CVEs
via check_result_cves.
"""
from __future__ import annotations

import csv
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings, WIN_CHECKS_DIR
import db

logger = logging.getLogger("scanner.cve_mapper")

CVE_CSV_PATH = WIN_CHECKS_DIR / "cve_rules.csv"

# Deterministic mapping from Nmap Port-Exposure Rule IDs -> Curated CVE IDs from cve_rules.csv:
#   - CVE-2024-43572 (CVSS 7.8, High): Microsoft Management Console / Windows RPC & management surface
#   - CVE-2024-43573 (CVSS 6.5, Medium): Windows MSHTML Platform Spoofing (SMB UNC / LDAP / legacy share vectors)
#   - CVE-2024-43582 (CVSS 8.1, High): Remote Desktop Protocol Server RCE (RDP / remote desktop / shell ports)
RULE_TO_CVE_MAP: Dict[str, List[str]] = {
    "EXP-RPC-135": ["CVE-2024-43572"],
    "EXP-WINRM-5985": ["CVE-2024-43572"],
    "EXP-MSSQL-1433": ["CVE-2024-43572"],
    "FW-001": ["CVE-2024-43572"],
    "UAC-001": ["CVE-2024-43572"],
    "UPD-001": ["CVE-2024-43572"],
    "EXP-SMB-445": ["CVE-2024-43573"],
    "EXP-LDAP-389": ["CVE-2024-43573"],
    "EXP-NETBIOS-139": ["CVE-2024-43573"],
    "EXP-FTP-21": ["CVE-2024-43573"],
    "SMB-001": ["CVE-2024-43573"],
    "PWD-001": ["CVE-2024-43573"],
    "ACC-001": ["CVE-2024-43573"],
    "RDP-001": ["CVE-2024-43582"],
    "EXP-VNC-5900": ["CVE-2024-43582"],
    "EXP-TELNET-23": ["CVE-2024-43582"],
    "LOCK-001": ["CVE-2024-43582"],
}


def load_cve_catalog_from_csv(csv_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Parse win_checks_module/cve_rules.csv and return normalized CVE metadata dicts."""
    path = Path(csv_path or CVE_CSV_PATH)
    if not path.exists():
        logger.warning("CVE CSV not found at %s", path)
        return []

    entries: List[Dict[str, Any]] = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cve_id = (row.get("cve_id") or "").strip().upper()
            if not cve_id:
                continue
            desc = (row.get("description") or "").strip()
            # Fix minor typo in upstream CSV ("icrosoft Management...")
            if desc.startswith("icrosoft "):
                desc = "M" + desc
            cvss_raw = (row.get("cvss_score") or "").strip()
            cvss_score = float(cvss_raw) if cvss_raw else None
            entries.append({
                "cve_id": cve_id,
                "title": (row.get("title") or "").strip(),
                "affected_software": (row.get("affected_software") or "").strip(),
                "fixed_in": (row.get("fixed_in") or "").strip(),
                "cvss_score": cvss_score,
                "severity": (row.get("severity") or "High").strip(),
                "description": desc,
                "source_url": (row.get("source_url") or "").strip(),
                "remediation": (row.get("remediation") or "").strip(),
            })
    return entries


def sync_cve_cache(db_path: Optional[Path | str] = None) -> int:
    """Upsert the 3 CVE entries from cve_rules.csv into SQLite cve_cache."""
    target_db = db_path or settings.vulnscan_db
    entries = load_cve_catalog_from_csv()
    if not entries:
        return 0

    with db.connect(target_db) as conn, db.transaction(conn):
        for e in entries:
            conn.execute(
                """INSERT INTO cve_cache (cve_id, cvss_score, description, affected_software, fetched_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(cve_id) DO UPDATE SET
                       cvss_score = excluded.cvss_score,
                       description = excluded.description,
                       affected_software = excluded.affected_software,
                       fetched_at = excluded.fetched_at""",
                (
                    e["cve_id"],
                    e["cvss_score"],
                    f"{e['title']} — {e['description']}" if e["title"] and e["title"] not in e["description"] else (e["description"] or e["title"]),
                    e["affected_software"],
                    db.utc_now(),
                ),
            )
    return len(entries)


def link_failed_findings_to_cves(scan_id: Optional[int] = None, db_path: Optional[Path | str] = None) -> int:
    """
    Attach mapped CVE IDs in check_result_cves for every FAILED check_result
    (either for a single scan_id or across all scans).
    """
    target_db = db_path or settings.vulnscan_db
    sync_cve_cache(target_db)

    linked = 0
    with db.connect(target_db) as conn, db.transaction(conn):
        cached_ids = {r["cve_id"] for r in conn.execute("SELECT cve_id FROM cve_cache").fetchall()}
        if not cached_ids:
            return 0

        if scan_id is not None:
            failed_rows = conn.execute(
                """SELECT cr.id, cr.rule_id
                   FROM check_results cr
                   JOIN hosts h ON h.id = cr.host_id
                   WHERE h.scan_id = ? AND cr.status = 'failed'""",
                (scan_id,),
            ).fetchall()
        else:
            failed_rows = conn.execute(
                "SELECT id, rule_id FROM check_results WHERE status = 'failed'"
            ).fetchall()

        for row in failed_rows:
            mapped_cves = RULE_TO_CVE_MAP.get(row["rule_id"], [])
            for cve_id in mapped_cves:
                if cve_id in cached_ids:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO check_result_cves (check_result_id, cve_id) VALUES (?, ?)",
                        (row["id"], cve_id),
                    )
                    linked += cur.rowcount
    return linked


def get_cve_metadata_index(db_path: Optional[Path | str] = None) -> Dict[str, Dict[str, Any]]:
    """Return full CVE metadata keyed by cve_id (combining cve_cache and CSV fields like source_url)."""
    target_db = db_path or settings.vulnscan_db
    csv_by_id = {e["cve_id"]: e for e in load_cve_catalog_from_csv()}
    out: Dict[str, Dict[str, Any]] = {}

    with db.connect(target_db) as conn:
        rows = conn.execute("SELECT * FROM cve_cache ORDER BY cve_id").fetchall()
        for r in rows:
            cid = r["cve_id"]
            extra = csv_by_id.get(cid, {})
            out[cid] = {
                "cve_id": cid,
                "title": extra.get("title") or cid,
                "cvss_score": r["cvss_score"],
                "project_severity": extra.get("severity", "High"),
                "description": r["description"],
                "affected_software": r["affected_software"],
                "fixed_in": extra.get("fixed_in"),
                "source_url": extra.get("source_url"),
                "remediation": extra.get("remediation"),
            }

    for cid, extra in csv_by_id.items():
        if cid not in out:
            out[cid] = {
                "cve_id": cid,
                "title": extra.get("title") or cid,
                "cvss_score": extra.get("cvss_score"),
                "project_severity": extra.get("severity", "High"),
                "description": extra.get("description"),
                "affected_software": extra.get("affected_software"),
                "fixed_in": extra.get("fixed_in"),
                "source_url": extra.get("source_url"),
                "remediation": extra.get("remediation"),
            }
    return out
