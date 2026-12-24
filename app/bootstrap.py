from __future__ import annotations

import logging
from pathlib import Path

from app.config import settings, BACKEND_DIR
from app.services.cve_mapper import link_failed_findings_to_cves, sync_cve_cache
import db

logger = logging.getLogger("scanner.bootstrap")


def bootstrap_database(db_path: Path | str | None = None, purge_winrm_rules: bool = True) -> None:
    """
    Ensure SQLite schema v2 exists, load the authoritative Nmap-only rulebook
    (all rules enabled), and sync/link the 3 curated CVE entries from cve_rules.csv.
    """
    target_db = Path(db_path or settings.vulnscan_db)
    logger.info("Initializing database at: %s", target_db)

    # 1. Initialize DB schema (schema v2 with all 14 tables and 12 views)
    db.init_db(target_db)

    # 2. Load the authoritative Nmap-only rulebook (all 10 port rules enabled)
    nmap_rulebook = BACKEND_DIR / "rules" / "nmap_rulebook.yaml"
    if nmap_rulebook.exists():
        count = db.load_rules_from_yaml(nmap_rulebook, target_db)
        logger.info("Loaded %d active Nmap rules from %s", count, nmap_rulebook.name)

    # 3. Remove unused WinRM rules when not referenced by sample seed fixtures
    if purge_winrm_rules:
        with db.connect(target_db) as conn, db.transaction(conn):
            has_sample_scans = conn.execute(
                "SELECT 1 FROM scans WHERE is_sample = 1 LIMIT 1"
            ).fetchone() is not None
            if not has_sample_scans:
                conn.execute(
                    """DELETE FROM check_results
                       WHERE rule_id IN (SELECT rule_id FROM rules WHERE data_source != 'nmap')"""
                )
                conn.execute("DELETE FROM rules WHERE data_source != 'nmap'")
            # Guarantee no Nmap rule stays disabled
            conn.execute("UPDATE rules SET enabled = 1 WHERE data_source = 'nmap'")

    # 4. Sync the 3 CVEs from win_checks_module/cve_rules.csv and link failed findings
    n_cves = sync_cve_cache(target_db)
    n_links = link_failed_findings_to_cves(db_path=target_db)
    logger.info("Synced %d CVE entries into cve_cache (%d finding-CVE links)", n_cves, n_links)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    bootstrap_database()
