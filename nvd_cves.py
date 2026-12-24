"""
fetch_nvd_cves.py : downloads REAL CVE records from the official NVD API 2.0
and loads them into the cve_cache table of the scanner database.

What it fills (exactly the columns in schema.sql):
    cve_id, cvss_score, description, affected_software, fetched_at

What it does NOT touch: scans, hosts, ports, rules, check_results.
It never overwrites anything except existing cve_cache rows with the same cve_id.

Every value comes from NVD. The CVE IDs in DEFAULT_CVES below are only
lookup keys: if an ID does not exist in NVD, the script reports it as
"not found" and stores nothing for it.

Usage (PowerShell, inside scanner-lab):
    python fetch_nvd_cves.py --db nmap_test.db
    python fetch_nvd_cves.py --db nmap_test.db --cve CVE-2019-0708 --cve CVE-2017-0144
    python fetch_nvd_cves.py --db nmap_test.db --keyword "windows smb" --limit 20
    python fetch_nvd_cves.py --db nmap_test.db --api-key YOUR_KEY    # faster (optional)

Needs internet access and Python 3.9+. No extra packages (standard library only).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Lookup keys only. Grouped by the Nmap port a scan would show on a Windows host.
DEFAULT_CVES = [
    # 445/tcp microsoft-ds (SMB)
    "CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145", "CVE-2020-0796",
    # 3389/tcp ms-wbt-server (RDP)
    "CVE-2019-0708", "CVE-2019-1181", "CVE-2019-1182",
    # 135/tcp msrpc
    "CVE-2008-4250", "CVE-2003-0352", "CVE-2022-26809",
    # 5985/tcp wsman (WinRM)
    "CVE-2020-1472",
]

MAX_PRODUCTS_STORED = 15


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------
# Talking to NVD
# ---------------------------------------------------------------------
def nvd_get(params: dict, api_key: str | None, retries: int = 4) -> dict:
    url = NVD_URL + "?" + urllib.parse.urlencode(params)
    headers = {"User-Agent": "ghost-audit-student-project"}
    if api_key:
        headers["apiKey"] = api_key
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            # 403/429/503 = rate limited or busy: wait and retry
            if e.code in (403, 429, 503) and attempt < retries - 1:
                wait = 10 * (attempt + 1)
                print(f"  NVD said HTTP {e.code}; waiting {wait}s and retrying...")
                time.sleep(wait)
                continue
            raise
        except urllib.error.URLError as e:
            if attempt < retries - 1:
                time.sleep(5)
                continue
            raise RuntimeError(f"Could not reach NVD: {e.reason}") from e
    raise RuntimeError("NVD request failed after retries")


# ---------------------------------------------------------------------
# Turning one NVD record into one cve_cache row
# ---------------------------------------------------------------------
def pick_cvss(metrics: dict) -> float | None:
    """Newest CVSS version first; prefer the 'Primary' (NVD) score."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [m for m in entries if m.get("type") == "Primary"]
        chosen = (primary or entries)[0]
        score = (chosen.get("cvssData") or {}).get("baseScore")
        if score is not None:
            return float(score)
    return None


def pick_description(descriptions: list) -> str | None:
    for d in descriptions or []:
        if d.get("lang") == "en":
            return " ".join(d.get("value", "").split())
    return None


def pick_products(configurations: list) -> str | None:
    """Distinct 'vendor:product' pairs from vulnerable CPE matches."""
    seen: list[str] = []

    def walk(nodes):
        for node in nodes or []:
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", True):
                    continue
                parts = m.get("criteria", "").split(":")
                # cpe:2.3:<part>:<vendor>:<product>:...
                if len(parts) > 4:
                    pair = f"{parts[3]}:{parts[4]}"
                    if pair not in seen:
                        seen.append(pair)
            walk(node.get("children"))

    for cfg in configurations or []:
        walk(cfg.get("nodes"))

    if not seen:
        return None
    shown = seen[:MAX_PRODUCTS_STORED]
    text = "; ".join(shown)
    if len(seen) > MAX_PRODUCTS_STORED:
        text += f"; (+{len(seen) - MAX_PRODUCTS_STORED} more)"
    return text


def parse_cve(item: dict, fetched_at: str) -> dict:
    cve = item["cve"]
    return {
        "cve_id": cve["id"],
        "cvss_score": pick_cvss(cve.get("metrics") or {}),
        "description": pick_description(cve.get("descriptions")),
        "affected_software": pick_products(cve.get("configurations")),
        "fetched_at": fetched_at,
    }


# ---------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------
def open_db(db_path: Path, schema_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    # schema.sql is safe to re-run (CREATE ... IF NOT EXISTS)
    conn.executescript(schema_path.read_text(encoding="utf-8"))
    return conn


def upsert(conn: sqlite3.Connection, row: dict) -> None:
    # Upsert (not INSERT OR REPLACE) so existing links in check_result_cves survive.
    conn.execute(
        """
        INSERT INTO cve_cache (cve_id, cvss_score, description, affected_software, fetched_at)
        VALUES (:cve_id, :cvss_score, :description, :affected_software, :fetched_at)
        ON CONFLICT(cve_id) DO UPDATE SET
            cvss_score = excluded.cvss_score,
            description = excluded.description,
            affected_software = excluded.affected_software,
            fetched_at = excluded.fetched_at
        """,
        row,
    )


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Load real NVD CVE records into cve_cache.")
    ap.add_argument("--db", default="vulnscan.db", help="database file (default: vulnscan.db)")
    ap.add_argument("--schema", default=str(Path(__file__).with_name("schema.sql")),
                    help="path to schema.sql (default: next to this script)")
    ap.add_argument("--cve", action="append", default=[], help="CVE ID to fetch (repeatable)")
    ap.add_argument("--keyword", help="also search NVD by keyword, e.g. 'windows smb'")
    ap.add_argument("--limit", type=int, default=20, help="max keyword results (default 20)")
    ap.add_argument("--api-key", default=os.environ.get("NVD_API_KEY"),
                    help="optional NVD API key (or set NVD_API_KEY)")
    ap.add_argument("--csv", default="nvd_cves.csv", help="also save a CSV copy (default nvd_cves.csv)")
    args = ap.parse_args()

    schema_path = Path(args.schema)
    if not schema_path.exists():
        print(f"schema.sql not found at {schema_path}. Pass --schema or run from scanner-lab.")
        return 1

    # Without a key NVD allows ~5 requests / 30 s, so pause 6.5 s between requests.
    pause = 0.7 if args.api_key else 6.5

    ids = list(dict.fromkeys(args.cve or DEFAULT_CVES))
    fetched_at = utc_now()
    rows: list[dict] = []
    not_found: list[str] = []

    for n, cve_id in enumerate(ids, 1):
        print(f"[{n}/{len(ids)}] {cve_id} ...", end=" ", flush=True)
        data = nvd_get({"cveId": cve_id}, args.api_key)
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            print("not found in NVD (skipped)")
            not_found.append(cve_id)
        else:
            row = parse_cve(vulns[0], fetched_at)
            rows.append(row)
            print(f"CVSS {row['cvss_score']}")
        time.sleep(pause)

    if args.keyword:
        print(f"Keyword search: {args.keyword!r} (limit {args.limit})")
        data = nvd_get({"keywordSearch": args.keyword,
                        "resultsPerPage": min(args.limit, 2000)}, args.api_key)
        known = {r["cve_id"] for r in rows}
        for item in data.get("vulnerabilities", [])[: args.limit]:
            row = parse_cve(item, fetched_at)
            if row["cve_id"] not in known:
                rows.append(row)
                known.add(row["cve_id"])

    if not rows:
        print("Nothing to save.")
        return 1

    conn = open_db(Path(args.db), schema_path)
    with conn:
        for row in rows:
            upsert(conn, row)
    total = conn.execute("SELECT COUNT(*) FROM cve_cache").fetchone()[0]
    conn.close()

    with open(args.csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["cve_id", "cvss_score", "description",
                                          "affected_software", "fetched_at"])
        w.writeheader()
        w.writerows(rows)

    print(f"\nSaved {len(rows)} CVE record(s) into cve_cache in {args.db} (table now has {total}).")
    print(f"CSV copy: {args.csv}")
    if not_found:
        print("Not found in NVD (check the IDs): " + ", ".join(not_found))
    return 0


if __name__ == "__main__":
    sys.exit(main())
