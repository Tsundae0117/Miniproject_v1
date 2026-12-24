"""
engine.py : run_windows_checks(): the one function Shima's runner (or import_scan_json) calls.

Input : one host dict (Shima's JSON host: ip, alive/is_reachable, ports, extraports), credentials, scaninfo.
Output: ONLY what the host dict needs from this module:
        {"winrm_status", "os_name", "os_version", "os_build", "checks": [...]}
It never touches the database and never puts credentials in the output.
"""
from __future__ import annotations

import logging
from typing import Any, Iterable, Optional

from . import cve as cve_mod
from . import rules
from .collectors import CollectorError, WinRMCollector, WinRMCredentials

log = logging.getLogger("win_checks")
RDP_RULE = "RDP-001"


def _port_rules():
    """Winnie's port_rules.py (must be importable). None if it is not."""
    try:
        import port_rules
        return port_rules
    except ImportError:
        return None


def _rdp_check(host: dict, scaninfo: Optional[dict], now: str) -> dict:
    """RDP-001 comes from Shima's port list via Winnie's own port_rules.evaluate(). Works even if WinRM fails."""
    pr = _port_rules()
    if pr is None:
        return rules.make_check(RDP_RULE, rules.ERROR, "TCP/3389 not open",
                                reason="port_rules.py could not be imported, so RDP-001 was not evaluated", now=now)
    check = dict(pr.evaluate(RDP_RULE, host, scaninfo))
    check.setdefault("checked_at", now)
    return check


def _secrets(credentials: Any) -> tuple:
    if isinstance(credentials, WinRMCredentials):
        return (credentials.password,)
    if isinstance(credentials, dict):
        return (credentials.get("password"),)
    return ()


def run_windows_checks(host: dict, credentials: Any = None, scaninfo: Optional[dict] = None,
                       collector: Any = None, enabled_rules: Optional[Iterable[str]] = None,
                       cve_entries: Optional[Iterable] = None) -> dict:
    """
    host          Shima's host dict. Needs 'ip'. Reachable = is_reachable, else alive.
    credentials   WinRMCredentials or dict {username, password, ...}. Not needed if `collector` is given.
    scaninfo      the scan file's 'scaninfo' (lets port_rules infer closed ports hidden by extraports).
    collector     tests/demos pass a MockCollector. Default: the real WinRMCollector.
    cve_entries   optional list of cve.CveEntry (from cve.load_cve_csv). Each becomes one rule (rule_id = cve_id).
    enabled_rules rule_ids enabled in the database. Rules not in this set are skipped, because
                  save_host_result() rejects a result whose rule_id is not in the rulebook.
    """
    ip = host.get("ip") if isinstance(host, dict) else None
    if not ip:
        raise ValueError("host['ip'] is required")
    now = rules.utc_now()
    wanted = None if enabled_rules is None else set(enabled_rules)

    def want(rule_id: str) -> bool:
        return wanted is None or rule_id in wanted

    result: dict = {"winrm_status": "unknown", "os_name": None, "os_version": None, "os_build": None, "checks": []}
    reachable = bool(host.get("is_reachable", host.get("alive")))

    if not reachable:
        # Same as Winnie's port_rules: nothing evaluated. save_host_result() stores everything as "Host unreachable".
        result["winrm_status"] = "unreachable"
        return result

    if want(RDP_RULE):
        result["checks"].append(_rdp_check(host, scaninfo, now))

    winrm_rules = [r for r in rules.WINRM_RULES if want(r)]
    cves = [c for c in (cve_entries or []) if want(c.cve_id)]
    if not winrm_rules and not cves:
        return result

    def fill(status: str, reason: str) -> None:
        for rid in winrm_rules:
            result["checks"].append(rules.make_check(rid, status, rules.expected_text(rid), reason=reason, now=now))
        for c in cves:
            result["checks"].append(rules.make_check(c.cve_id, status, c.expected_text(), reason=reason, now=now))

    if collector is None:
        if credentials is None:
            fill(rules.NOT_CHECKED, "No WinRM credentials supplied")
            return result
        collector = WinRMCollector(credentials)

    try:
        evidence = collector.collect(host, scaninfo)
    except CollectorError as exc:
        result["winrm_status"] = exc.winrm_status
        fill(rules.NOT_CHECKED, f"WinRM status: {exc.winrm_status} ({exc.message})")
        return result
    except Exception as exc:  # the collector itself broke: "query broke" -> error, never a pass
        msg = f"{type(exc).__name__}: {exc}"
        for s in _secrets(credentials):
            if s:
                msg = msg.replace(s, "[redacted]")
        log.warning("Collector crashed for %s: %s", ip, msg)
        fill(rules.ERROR, f"Collector crashed: {msg[:200]}")
        return result

    result["winrm_status"] = "ok"
    info = evidence.get("os") or {}
    for key, src in (("os_name", "name"), ("os_version", "version"), ("os_build", "build")):
        value = info.get(src)
        result[key] = str(value) if value not in (None, "") else None
    for rid in winrm_rules:
        result["checks"].append(rules.evaluate_rule(rid, evidence, now))
    for c in cves:
        result["checks"].append(cve_mod.evaluate_cve(c, evidence, now))
    return result


def merge_into_host(host: dict, win: dict) -> dict:
    """
    Fold run_windows_checks() output into a host dict already in Winnie's format (e.g. from
    import_scan_json.build_host). Checks are merged by rule_id; ours win. Returns the same dict.
    """
    host["winrm_status"] = win["winrm_status"]
    for key in ("os_name", "os_version", "os_build"):
        if win.get(key) is not None:
            host[key] = win[key]
    merged = {c["rule_id"]: c for c in host.get("checks", [])}
    for c in win["checks"]:
        merged[c["rule_id"]] = c
    host["checks"] = list(merged.values())
    return host
