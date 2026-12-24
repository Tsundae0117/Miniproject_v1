from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import db
import port_rules

logger = logging.getLogger("scanner.rule_engine")

# Port display labels for all 17 Nmap rules in the Rulebook
RULE_PORT_SPEC: Dict[str, str] = {
    **{rid: str(p) for rid, (p, _) in port_rules.PORT_RULES.items()},
    "FW-001": "135,139,389,445,3389,5985,5986",
    "SMB-001": "445+139/389/443/636",
    "UAC-001": "135+5985/5986",
    "PWD-001": "88,389",
    "LOCK-001": "3389,5985,5986",
    "UPD-001": "443,636",
    "ACC-001": "139",
}


def get_port_for_rule(rule_id: str) -> Optional[int]:
    """Return primary single TCP port if single-port rule, or primary port for converted Nmap rules."""
    if rule_id in port_rules.PORT_RULES:
        return port_rules.PORT_RULES[rule_id][0]
    primary_fallback = {
        "FW-001": 445,
        "SMB-001": 445,
        "UAC-001": 5986,
        "PWD-001": 88,
        "LOCK-001": 5986,
        "UPD-001": 443,
        "ACC-001": 139,
    }
    return primary_fallback.get(rule_id)


def get_port_spec_for_rule(rule_id: str) -> str:
    return RULE_PORT_SPEC.get(rule_id, "-")


def build_why_failed(
    rule_id: str,
    title: str,
    description: Optional[str],
    observed_value: Optional[str],
    expected_value: Optional[str],
    service_name: Optional[str] = None,
) -> str:
    """Build a clear, human-readable explanation of WHY a rule check failed."""
    spec = get_port_spec_for_rule(rule_id)
    svc_note = f" (service: {service_name})" if service_name and "service:" not in (observed_value or "") else ""
    obs = observed_value or f"TCP/{spec} open"
    exp = expected_value or f"TCP/{spec} closed/restricted"
    risk_reason = (description or title).rstrip(".")
    return (
        f"Nmap observed {obs}{svc_note}, violating rule {rule_id} (expected: {exp}). "
        f"Why this is a vulnerability: {risk_reason}."
    )


def _evaluate_converted_nmap_rule(
    rule_id: str,
    default_severity: str,
    port_state_map: Dict[int, str],
    port_svc_map: Dict[int, Optional[str]],
    selected_ports_spec: str,
) -> Dict[str, Any]:
    """Evaluate one of the 7 converted Windows security rules purely from Nmap port states."""

    def open_labels(ports_list: List[int]) -> str:
        items = []
        for p in ports_list:
            svc = port_svc_map.get(p)
            items.append(f"TCP/{p} ({svc})" if svc else f"TCP/{p}")
        return ", ".join(items)

    # FW-001: >=2 internal Windows ports simultaneously open
    if rule_id == "FW-001":
        candidates = [135, 139, 389, 445, 3389, 5985, 5986]
        probed = [p for p in candidates if p in port_state_map]
        if len(probed) < 2:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"Requires >=2 internal ports from {candidates} in selected scan scope ({selected_ports_spec})",
            }
        opened = [p for p in probed if port_state_map[p] == "open"]
        if len(opened) >= 2:
            return {
                "rule_id": rule_id,
                "status": "failed",
                "severity": default_severity,
                "observed_value": f"{len(opened)} internal ports open: {open_labels(opened)}",
                "expected_value": "Fewer than 2 internal Windows ports open to network",
            }
        return {
            "rule_id": rule_id,
            "status": "passed",
            "observed_value": f"{len(opened)} internal port(s) open across {len(probed)} probed",
            "expected_value": "Fewer than 2 internal Windows ports open to network",
        }

    # SMB-001: TCP/445 open alongside companion services (139, 389, 443, 636)
    if rule_id == "SMB-001":
        companions = [139, 389, 443, 636]
        if 445 not in port_state_map:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"TCP/445 was not included in selected scan ports ({selected_ports_spec})",
            }
        if port_state_map[445] == "closed":
            return {
                "rule_id": rule_id,
                "status": "passed",
                "observed_value": "TCP/445 closed",
                "expected_value": "TCP/445 closed or isolated from companion services",
            }
        probed_comp = [p for p in companions if p in port_state_map]
        open_comp = [p for p in probed_comp if port_state_map[p] == "open"]
        if open_comp:
            return {
                "rule_id": rule_id,
                "status": "failed",
                "severity": default_severity,
                "observed_value": f"TCP/445 open alongside {open_labels(open_comp)}",
                "expected_value": "TCP/445 closed or isolated from companion services",
            }
        if not probed_comp:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"Companion ports {companions} were not in selected scan ports ({selected_ports_spec})",
            }
        return {
            "rule_id": rule_id,
            "status": "passed",
            "observed_value": "TCP/445 open without exposed companion services (139/389/443/636 closed)",
            "expected_value": "TCP/445 closed or isolated from companion services",
        }

    # UAC-001: TCP/135 open AND (TCP/5985 or TCP/5986 open)
    if rule_id == "UAC-001":
        rem_probed = [p for p in (5985, 5986) if p in port_state_map]
        if 135 not in port_state_map or not rem_probed:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"Requires TCP/135 and TCP/5985 or 5986 in selected scan ports ({selected_ports_spec})",
            }
        rem_open = [p for p in rem_probed if port_state_map[p] == "open"]
        if port_state_map[135] == "open" and rem_open:
            return {
                "rule_id": rule_id,
                "status": "failed",
                "severity": default_severity,
                "observed_value": f"Simultaneously open: {open_labels([135] + rem_open)}",
                "expected_value": "TCP/135 and TCP/5985-5986 not simultaneously exposed",
            }
        return {
            "rule_id": rule_id,
            "status": "passed",
            "observed_value": "RPC + WS-Management remote elevation pair not simultaneously open",
            "expected_value": "TCP/135 and TCP/5985-5986 not simultaneously exposed",
        }

    # PWD-001: Auth ports TCP/88 or TCP/389 open
    if rule_id == "PWD-001":
        auth_ports = [88, 389]
        probed = [p for p in auth_ports if p in port_state_map]
        if not probed:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"TCP/88 and TCP/389 were not included in selected scan ports ({selected_ports_spec})",
            }
        opened = [p for p in probed if port_state_map[p] == "open"]
        if opened:
            return {
                "rule_id": rule_id,
                "status": "failed",
                "severity": default_severity,
                "observed_value": f"Exposed auth port(s): {open_labels(opened)}",
                "expected_value": "TCP/88 and TCP/389 closed to untrusted network probes",
            }
        return {
            "rule_id": rule_id,
            "status": "passed",
            "observed_value": f"Probed auth port(s) closed ({', '.join(f'TCP/{p}' for p in probed)})",
            "expected_value": "TCP/88 and TCP/389 closed to untrusted network probes",
        }

    # LOCK-001: Remote login ports TCP/3389, 5985, or 5986 open
    if rule_id == "LOCK-001":
        login_ports = [3389, 5985, 5986]
        probed = [p for p in login_ports if p in port_state_map]
        if not probed:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"Login ports {login_ports} were not included in selected scan ports ({selected_ports_spec})",
            }
        opened = [p for p in probed if port_state_map[p] == "open"]
        if opened:
            return {
                "rule_id": rule_id,
                "status": "failed",
                "severity": default_severity,
                "observed_value": f"Exposed remote login port(s): {open_labels(opened)}",
                "expected_value": "TCP/3389, TCP/5985, and TCP/5986 closed",
            }
        return {
            "rule_id": rule_id,
            "status": "passed",
            "observed_value": f"Remote login port(s) closed ({', '.join(f'TCP/{p}' for p in probed)})",
            "expected_value": "TCP/3389, TCP/5985, and TCP/5986 closed",
        }

    # UPD-001: Exposed TLS/SSL ports TCP/443 or TCP/636 open
    if rule_id == "UPD-001":
        tls_ports = [443, 636]
        probed = [p for p in tls_ports if p in port_state_map]
        if not probed:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"TLS ports {tls_ports} were not included in selected scan ports ({selected_ports_spec})",
            }
        opened = [p for p in probed if port_state_map[p] == "open"]
        if opened:
            return {
                "rule_id": rule_id,
                "status": "failed",
                "severity": default_severity,
                "observed_value": f"Exposed TLS service(s): {open_labels(opened)}",
                "expected_value": "TCP/443 and TCP/636 closed unless actively patched & required",
            }
        return {
            "rule_id": rule_id,
            "status": "passed",
            "observed_value": f"TLS port(s) closed ({', '.join(f'TCP/{p}' for p in probed)})",
            "expected_value": "TCP/443 and TCP/636 closed unless actively patched & required",
        }

    # ACC-001: Anonymous/Guest enumeration port TCP/139 open
    if rule_id == "ACC-001":
        if 139 not in port_state_map:
            return {
                "rule_id": rule_id,
                "status": "not_checked",
                "reason_not_checked": f"TCP/139 was not included in selected scan ports ({selected_ports_spec})",
            }
        if port_state_map[139] == "open":
            return {
                "rule_id": rule_id,
                "status": "failed",
                "severity": default_severity,
                "observed_value": f"TCP/139 open ({port_svc_map.get(139) or 'netbios-ssn'})",
                "expected_value": "TCP/139 closed",
            }
        return {
            "rule_id": rule_id,
            "status": "passed",
            "observed_value": "TCP/139 closed",
            "expected_value": "TCP/139 closed",
        }

    return {
        "rule_id": rule_id,
        "status": "not_checked",
        "reason_not_checked": f"Rule {rule_id} has no Nmap port evaluator",
    }


def evaluate_nmap_rulebook(
    host: Dict[str, Any],
    db_path: Path | str,
    selected_ports_spec: str,
    scaninfo: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Strictly evaluate a host against ALL 17 ENABLED Nmap rules in SQLite's `rules` table.
    """
    if not host.get("is_reachable"):
        return []

    with db.connect(db_path) as conn:
        active_rules = [
            dict(r)
            for r in conn.execute(
                "SELECT rule_id, title, default_severity, description FROM rules WHERE enabled = 1 AND data_source = 'nmap' ORDER BY rule_id"
            ).fetchall()
        ]

    port_state_map = {p["port"]: p["state"] for p in host.get("ports", [])}
    port_svc_map = {p["port"]: p.get("service_name") for p in host.get("ports", [])}

    checks: List[Dict[str, Any]] = []
    for rule in active_rules:
        rid = rule["rule_id"]
        if rid in port_rules.PORT_RULES:
            target_port, proto = port_rules.PORT_RULES[rid]
            result = dict(port_rules.evaluate(rid, host, scaninfo))
            if result["status"] == "failed":
                svc = port_svc_map.get(target_port)
                if svc:
                    result["observed_value"] = f"{proto.upper()}/{target_port} open (service: {svc})"
                result["severity"] = rule["default_severity"]
            elif result["status"] == "not_checked" and "not in the scan data" in (result.get("reason_not_checked") or ""):
                result["reason_not_checked"] = (
                    f"{proto.upper()}/{target_port} was not included in selected scan ports ({selected_ports_spec})"
                )
            checks.append(result)
        else:
            checks.append(
                _evaluate_converted_nmap_rule(
                    rule_id=rid,
                    default_severity=rule["default_severity"],
                    port_state_map=port_state_map,
                    port_svc_map=port_svc_map,
                    selected_ports_spec=selected_ports_spec,
                )
            )

    return checks


# Kept for backwards-compatibility with unit tests in test_rule_engine.py
def evaluate_winrm_check(rule_id: str, raw_output: Optional[str]) -> Optional[Dict[str, Any]]:
    if raw_output is None:
        return None
    out = raw_output.strip()
    if out.startswith("ERROR:"):
        return {"rule_id": rule_id, "status": "error", "reason_not_checked": out}
    if rule_id == "FW-001":
        return {"rule_id": rule_id, "status": "passed" if int(out) == 0 else "failed"}
    if rule_id == "SMB-001":
        return {"rule_id": rule_id, "status": "failed" if out.lower() in ("true", "1") else "passed"}
    if rule_id == "PWD-001":
        return {"rule_id": rule_id, "status": "passed" if (out.isdigit() and int(out) >= 14) else "failed"}
    if rule_id == "LOCK-001":
        return {"rule_id": rule_id, "status": "passed" if (out.isdigit() and int(out) > 0) else "failed"}
    if rule_id == "ACC-001":
        return {"rule_id": rule_id, "status": "failed" if out.lower() in ("true", "1") else "passed"}
    if rule_id == "UPD-001":
        return {"rule_id": rule_id, "status": "failed" if "disabled" in out.lower() else "passed"}
    if rule_id == "UAC-001":
        return {"rule_id": rule_id, "status": "passed" if out == "1" else "failed"}
    return None


def evaluate_host_rules(
    host: Dict[str, Any],
    enabled_rule_ids: Set[str],
    winrm_raw_results: Optional[Dict[str, str]] = None,
    scaninfo: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []
    if host.get("is_reachable"):
        checks.extend(port_rules.evaluate_enabled(host, enabled_rule_ids, scaninfo))
    if winrm_raw_results and host.get("winrm_status") == "ok":
        for rule_id, raw_output in winrm_raw_results.items():
            if rule_id in enabled_rule_ids:
                chk = evaluate_winrm_check(rule_id, raw_output)
                if chk:
                    checks.append(chk)
    return checks
