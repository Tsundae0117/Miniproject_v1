"""
cve.py : a small, hand-curated "CVE rules" list that a Windows host is checked against.

How it works (deliberately simple and honest):
  * You write cve_rules.csv by hand from OFFICIAL sources (Microsoft Security Update Guide / NVD).
  * Each row says: for Windows build B, the fix arrived in revision R.   fixed_in = "22631:4602;19045:5247"
  * The collector reads the host's build number and revision (UBR) over WinRM.
  * revision >= R  -> passed      revision < R  -> failed
  * A build that is NOT in the row -> not_checked (we cannot say a different build is safe or unsafe)
  * Build/revision unreadable -> error. Never a pass.

It covers ONLY the CVEs you list. It is not a vulnerability database. Rule_id = cve_id, rule_source = 'nvd'.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .rules import ERROR, FAILED, NOT_CHECKED, PASSED, QueryProblem, make_check

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SEVERITIES = ("Critical", "High", "Medium", "Low")
REQUIRED_COLUMNS = ("cve_id", "title", "fixed_in", "severity")
OPTIONAL_COLUMNS = ("affected_software", "cvss_score", "description", "source_url", "remediation")


@dataclass(frozen=True)
class CveEntry:
    cve_id: str
    title: str
    fixed_in: dict                       # {"22631": 4602, ...}  build -> first fixed revision
    severity: str                        # PROJECT severity (not CVSS)
    cvss_score: Optional[float] = None
    description: Optional[str] = None
    affected_software: Optional[str] = None
    source_url: Optional[str] = None
    remediation: Optional[str] = None

    @property
    def rule_id(self) -> str:
        return self.cve_id

    def expected_text(self) -> str:
        return "Updated to fixed build: " + ", ".join(f"{b}.{r}" for b, r in sorted(self.fixed_in.items()))


def parse_fixed_in(text: str) -> dict:
    """'22631:4602;19045:5247' -> {'22631': 4602, '19045': 5247}. Raises ValueError on bad input."""
    out: dict = {}
    for part in (text or "").split(";"):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(\d+)\s*:\s*(\d+)", part)
        if not m:
            raise ValueError(f"bad fixed_in item {part!r} (use build:revision, e.g. 22631:4602)")
        out[m.group(1)] = int(m.group(2))
    if not out:
        raise ValueError("fixed_in is empty")
    return out


def load_cve_csv(path) -> list[CveEntry]:
    """Read and validate the CSV. Raises ValueError naming the row on any problem."""
    with open(Path(path), newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"CSV is missing column(s): {', '.join(missing)}")
        rows = list(reader)
    entries: list[CveEntry] = []
    seen: set = set()
    for i, r in enumerate(rows, start=2):                       # row 1 is the header
        def val(k):
            return (r.get(k) or "").strip() or None
        try:
            cve_id = (val("cve_id") or "").upper()
            if not CVE_ID_RE.match(cve_id):
                raise ValueError(f"cve_id {cve_id!r} is not like CVE-2024-12345")
            if cve_id in seen:
                raise ValueError(f"duplicate cve_id {cve_id}")
            seen.add(cve_id)
            if not val("title"):
                raise ValueError("title is required")
            if val("severity") not in SEVERITIES:
                raise ValueError(f"severity must be one of {SEVERITIES} (project severity, not CVSS)")
            cvss = None
            if val("cvss_score") is not None:
                cvss = float(val("cvss_score"))
                if not 0 <= cvss <= 10:
                    raise ValueError("cvss_score must be between 0 and 10")
            entries.append(CveEntry(cve_id=cve_id, title=val("title"), fixed_in=parse_fixed_in(val("fixed_in") or ""),
                                    severity=val("severity"), cvss_score=cvss, description=val("description"),
                                    affected_software=val("affected_software"), source_url=val("source_url"),
                                    remediation=val("remediation")))
        except ValueError as exc:
            raise ValueError(f"Row {i}: {exc}") from None
    return entries


def rules_from_entries(entries) -> list[dict]:
    """Rulebook dicts in Winnie's format (for db.load_rules / a rules YAML)."""
    return [{
        "rule_id": e.cve_id,
        "title": f"{e.cve_id}: {e.title}",
        "description": e.description or e.title,
        "default_severity": e.severity,
        "check_description": "WinRM: Windows build + revision (UBR) compared with the fixed build from the CVE entry",
        "remediation": e.remediation or "Install the Windows security update that fixes this CVE (see the source link).",
        "rule_source": "nvd",
        "data_source": "winrm",
        "rule_version": "1",
    } for e in entries]


def evaluate_cve(entry: CveEntry, evidence: dict, now: Optional[str] = None) -> dict:
    """One CVE entry against one host's evidence. Never raises: problems become status 'error'."""
    expected = entry.expected_text()
    try:
        errors = evidence.get("errors") or {}
        if "os" in errors:
            raise QueryProblem(f"Query failed: {errors['os']}")
        info = evidence.get("os") or {}
        build = str(info.get("build") or "").strip()
        if not build:
            raise QueryProblem("Windows build number not reported")
        if build not in entry.fixed_in:
            covered = ", ".join(sorted(entry.fixed_in))
            return make_check(entry.cve_id, NOT_CHECKED, expected, now=now,
                              reason=f"Windows build {build} is not covered by this CVE entry (covers: {covered})")
        if "os_revision" in errors:
            raise QueryProblem(f"Query failed: {errors['os_revision']}")
        try:
            revision = int(str(info.get("revision")).strip())
        except (TypeError, ValueError):
            raise QueryProblem("Windows revision (UBR) not reported") from None
        fixed = entry.fixed_in[build]
        if revision >= fixed:
            return make_check(entry.cve_id, PASSED, expected, f"Build {build}.{revision} (fixed from {build}.{fixed})", now=now)
        return make_check(entry.cve_id, FAILED, expected, f"Build {build}.{revision} is older than fixed build {build}.{fixed}", now=now)
    except QueryProblem as exc:
        return make_check(entry.cve_id, ERROR, expected, reason=str(exc), now=now)
    except Exception as exc:
        return make_check(entry.cve_id, ERROR, expected, reason=f"Unexpected {type(exc).__name__}: {exc}", now=now)
