"""
port_rules.py : decide port-exposure rules from Nmap port data alone (no WinRM needed).

A port-exposure rule says: "TCP/<port> should NOT be open".
  open      -> failed       (finding)
  closed    -> passed
  filtered  -> not_checked  (no reply: state genuinely unknown)
  not scanned / not in the data -> not_checked (never passed)

Nmap hides closed ports when there are many ("extraports"), so a port that is not listed may
still be known to be closed. It is inferred ONLY when all three are true:
  1. the scan's service range (scaninfo) includes that port,
  2. the host has exactly one extraports state, and
  3. the port is not listed individually.
Otherwise it stays not_checked. The observed_value says when a state was inferred.

PORT_RULES maps rule_id -> (port, protocol). The rules themselves (titles, severity, remediation)
live in the rulebook: rules_sample.yaml (RDP-001) and rules_nmap_exposure.yaml (proposed, disabled).
"""
from __future__ import annotations

from typing import Optional

PORT_RULES = {
    "RDP-001": (3389, "tcp"),
    "EXP-SMB-445": (445, "tcp"),
    "EXP-TELNET-23": (23, "tcp"),
    "EXP-FTP-21": (21, "tcp"),
    "EXP-NETBIOS-139": (139, "tcp"),
    "EXP-VNC-5900": (5900, "tcp"),
    "EXP-MSSQL-1433": (1433, "tcp"),
    "EXP-RPC-135": (135, "tcp"),
    "EXP-LDAP-389": (389, "tcp"),
    "EXP-WINRM-5985": (5985, "tcp"),
}


def parse_service_ranges(spec: Optional[str]) -> list[tuple[int, int]]:
    """'1-1024,3389,5985-5986' -> [(1,1024),(3389,3389),(5985,5986)]. Bad input -> []."""
    out: list[tuple[int, int]] = []
    if not spec:
        return out
    try:
        for part in str(spec).split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                out.append((int(a), int(b)))
            else:
                out.append((int(part), int(part)))
    except ValueError:
        return []
    return out


def in_scanned_range(port: int, scaninfo: Optional[dict], protocol: str = "tcp") -> bool:
    if not scaninfo:
        return False
    for si in scaninfo.get("scans", []):
        if si.get("protocol", "tcp") == protocol:
            if any(a <= port <= b for a, b in parse_service_ranges(si.get("services"))):
                return True
    return False


def port_state(host: dict, port: int, protocol: str, scaninfo: Optional[dict]):
    """Return (state, basis). state is open/closed/filtered/error/None; basis explains it."""
    for p in host.get("ports", []):
        if p["port"] == port and p.get("protocol", "tcp") == protocol:
            return p["state"], "listed"
    extra = host.get("extraports") or []
    if len(extra) == 1 and in_scanned_range(port, scaninfo, protocol):
        st = extra[0].get("state")
        if st in ("closed", "filtered"):
            return st, f"inferred: Nmap summarised {extra[0].get('count')} {st} ports as extraports"
    return None, "not in scan data"


def evaluate(rule_id: str, host: dict, scaninfo: Optional[dict] = None) -> dict:
    """Return a check dict for db.save_host_result(). Always returns a result (never None)."""
    port, proto = PORT_RULES[rule_id]
    label = f"{proto.upper()}/{port}"
    base = {"rule_id": rule_id, "expected_value": f"{label} not open"}
    state, basis = port_state(host, port, proto, scaninfo)
    note = f" ({basis})" if basis.startswith("inferred") else ""
    if state == "open":
        return {**base, "status": "failed", "observed_value": f"{label} open"}
    if state == "closed":
        return {**base, "status": "passed", "observed_value": f"{label} closed{note}"}
    if state == "filtered":
        return {**base, "status": "not_checked",
                "reason_not_checked": f"{label} filtered: no reply, state unknown{note}"}
    if state is None:
        return {**base, "status": "not_checked",
                "reason_not_checked": f"{label} not in the scan data (port not scanned, or hidden by extraports)"}
    return {**base, "status": "error", "reason_not_checked": f"Probe error on {label} (state {state})"}


def evaluate_enabled(host: dict, enabled_rule_ids, scaninfo: Optional[dict] = None) -> list[dict]:
    """Evaluate every enabled port rule that the database knows about. Only for reachable hosts."""
    if not host.get("is_reachable"):
        return []
    return [evaluate(r, host, scaninfo) for r in PORT_RULES if r in set(enabled_rule_ids)]
