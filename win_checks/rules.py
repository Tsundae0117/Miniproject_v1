"""
rules.py : the Windows rule table. Turns raw evidence into passed / failed / not_checked / error.

Pure logic: no network, no WinRM, no database. That is why it can be unit-tested on a Mac.

Rule IDs, expected-value wording and thresholds follow Winnie's rules_sample.yaml and seed_data.py.
Severity is NOT set here: the database fills it from the rule's default_severity when a check fails.

Golden rule (same as the database's): missing or unusable evidence is NEVER "passed".
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

PASSED, FAILED, NOT_CHECKED, ERROR = "passed", "failed", "not_checked", "error"

MIN_PASSWORD_LENGTH = 14                      # PWD-001 title: "at least 14"
FIREWALL_PROFILES = ("Domain", "Private", "Public")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class QueryProblem(Exception):
    """Evidence for a rule is missing or unusable -> the rule's status becomes 'error'."""


@dataclass(frozen=True)
class Outcome:
    status: str
    observed: Optional[str] = None


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _get(evidence: dict, key: str, section: Optional[str] = None) -> Any:
    """Return evidence[key], or raise QueryProblem if that query failed or returned nothing."""
    errors = evidence.get("errors") or {}
    section = section or key
    if section in errors:
        raise QueryProblem(f"Query failed: {errors[section]}")
    value = evidence.get(key)
    if value is None:
        raise QueryProblem(f"No data returned for '{key}'")
    return value


def _to_bool(value: Any, what: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    raise QueryProblem(f"Unexpected value for {what}: {value!r}")


def parse_net_accounts(raw: Any) -> dict:
    """
    Read `net accounts` output (list of lines or one string).
    Returns {'min_length': int, 'lockout_threshold': int} for whichever lines were found.
    'Never' (no lockout) is 0. English Windows only: other languages simply give no match -> error.
    """
    text = "\n".join(raw) if isinstance(raw, (list, tuple)) else str(raw or "")
    found: dict = {}
    for line in text.splitlines():
        m = re.match(r"\s*minimum password length\b[\s:]*(.+?)\s*$", line, re.I)
        if m:
            found["min_length"] = _int_or_problem(m.group(1), "Minimum password length")
        m = re.match(r"\s*lockout threshold\b[\s:]*(.+?)\s*$", line, re.I)
        if m:
            v = m.group(1)
            found["lockout_threshold"] = 0 if v.strip().lower() == "never" else _int_or_problem(v, "Lockout threshold")
    return found


def _int_or_problem(text: str, what: str) -> int:
    try:
        return int(str(text).strip())
    except ValueError:
        raise QueryProblem(f"Could not read a number for '{what}' (got {text!r})") from None


def _net_accounts_value(evidence: dict, key: str, label: str) -> int:
    parsed = parse_net_accounts(_get(evidence, "net_accounts"))
    if key not in parsed:
        raise QueryProblem(f"'{label}' line not found in `net accounts` output (non-English Windows?)")
    return parsed[key]


# ---------------------------------------------------------------------------
# One evaluator per rule. Each returns Outcome or raises QueryProblem.
# ---------------------------------------------------------------------------
def check_fw(ev: dict) -> Outcome:
    fw = _get(ev, "firewall")
    if not isinstance(fw, dict):
        raise QueryProblem("Firewall data has an unexpected shape")
    norm = {str(k).strip().title(): str(v).strip().lower() for k, v in fw.items()}
    missing = [p for p in FIREWALL_PROFILES if p not in norm]
    if missing:
        raise QueryProblem(f"Firewall profile(s) not reported: {', '.join(missing)}")
    odd = [p for p in FIREWALL_PROFILES if norm[p] not in ("true", "false")]
    if odd:
        raise QueryProblem(f"Unexpected firewall value for: {', '.join(odd)}")
    off = [p for p in FIREWALL_PROFILES if norm[p] == "false"]
    if off:
        return Outcome(FAILED, ", ".join(f"{p} profile = Off" for p in off))
    return Outcome(PASSED, "Domain/Private/Public = On")


def check_smb1(ev: dict) -> Outcome:
    enabled = _to_bool(_get(ev, "smb1"), "EnableSMB1Protocol")
    return Outcome(FAILED if enabled else PASSED, f"EnableSMB1Protocol = {enabled}")


def check_pwd(ev: dict) -> Outcome:
    n = _net_accounts_value(ev, "min_length", "Minimum password length")
    return Outcome(PASSED if n >= MIN_PASSWORD_LENGTH else FAILED, str(n))


def check_lockout(ev: dict) -> Outcome:
    n = _net_accounts_value(ev, "lockout_threshold", "Lockout threshold")
    return Outcome(PASSED if n > 0 else FAILED, str(n))


def check_guest(ev: dict) -> Outcome:
    enabled = _to_bool(_get(ev, "guest_enabled", "guest"), "Guest account Enabled")
    return Outcome(FAILED if enabled else PASSED, "Guest enabled" if enabled else "Guest disabled")


_START_MODES = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}


def check_wuauserv(ev: dict) -> Outcome:
    raw = _get(ev, "wuauserv_start_type", "wuauserv")
    if isinstance(raw, int) and not isinstance(raw, bool):
        raw = _START_MODES.get(raw)
    mode = str(raw or "").strip()
    if not mode:
        raise QueryProblem("Service start type was empty")
    return Outcome(FAILED if mode.lower() == "disabled" else PASSED, f"wuauserv = {mode}")


# rule_id -> (expected_value text, evaluator). Wording copied from seed_data.EXPECTED.
RULES: dict[str, tuple[str, Callable[[dict], Outcome]]] = {
    "FW-001": ("Domain/Private/Public = On", check_fw),
    "SMB-001": ("EnableSMB1Protocol = False", check_smb1),
    "PWD-001": (">= 14", check_pwd),
    "LOCK-001": ("threshold > 0", check_lockout),
    "ACC-001": ("Guest disabled", check_guest),
    "UPD-001": ("wuauserv not Disabled", check_wuauserv),
}
WINRM_RULES = tuple(RULES)          # RDP-001 is NOT here: it comes from Nmap ports (port_rules.py)


def expected_text(rule_id: str) -> str:
    return RULES[rule_id][0]


def make_check(rule_id: str, status: str, expected: Optional[str] = None, observed: Optional[str] = None,
               reason: Optional[str] = None, now: Optional[str] = None) -> dict:
    """Build one check item in Winnie's contract shape. No severity, no secrets."""
    check = {"rule_id": rule_id, "status": status, "checked_at": now or utc_now()}
    if expected is not None:
        check["expected_value"] = expected
    if observed is not None:
        check["observed_value"] = observed
    if status in (NOT_CHECKED, ERROR):
        check["reason_not_checked"] = reason or "No reason given"
    return check


def evaluate_rule(rule_id: str, evidence: dict, now: Optional[str] = None) -> dict:
    """Evaluate one WinRM rule against evidence. Never raises: a broken query becomes status 'error'."""
    expected, fn = RULES[rule_id]
    try:
        out = fn(evidence)
        return make_check(rule_id, out.status, expected, out.observed, now=now)
    except QueryProblem as exc:
        return make_check(rule_id, ERROR, expected, reason=str(exc), now=now)
    except Exception as exc:  # defensive: a bug here must not become a silent pass
        return make_check(rule_id, ERROR, expected, reason=f"Unexpected {type(exc).__name__}: {exc}", now=now)
