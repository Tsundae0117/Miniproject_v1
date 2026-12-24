from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional, Tuple

from app.schemas import WinRMCredentials

logger = logging.getLogger("scanner.winrm")


class WinRMCollector:
    """
    Agent-less collector for Windows security configurations via WinRM (WS-Management).
    Connects to authorized targets using provided credentials and runs read-only queries.
    Never stores credentials.
    """

    def __init__(self, ip: str, credentials: Optional[WinRMCredentials] = None):
        self.ip = ip
        self.credentials = credentials
        self.session = None

    def collect(self) -> Dict[str, Any]:
        """
        Attempt to collect OS and security configuration data.
        Returns a dict containing:
          - winrm_status: 'ok', 'auth_failed', 'unreachable', 'not_enabled', or 'unknown'
          - os_name, os_version, os_build, hostname
          - raw_results: dict mapping rule_id or check_key to output string
        """
        if not self.credentials:
            return {
                "winrm_status": "unknown",
                "os_name": None,
                "os_version": None,
                "os_build": None,
                "hostname": None,
                "raw_results": {},
            }

        try:
            import winrm
            from winrm.exceptions import InvalidCredentialsError, WinRMTransportError
        except ImportError:
            logger.warning("pywinrm is not installed; WinRM checks cannot run.")
            return {
                "winrm_status": "not_enabled",
                "os_name": None,
                "os_version": None,
                "os_build": None,
                "hostname": None,
                "raw_results": {},
            }

        endpoint = f"{'https' if self.credentials.use_ssl else 'http'}://{self.ip}:{self.credentials.port}/wsman"
        try:
            self.session = winrm.Session(
                endpoint,
                auth=(self.credentials.username, self.credentials.password),
                transport="ntlm",
                server_cert_validation="ignore",
                read_timeout_sec=self.credentials.timeout,
                operation_timeout_sec=self.credentials.timeout,
            )

            # Test connection & collect OS information
            os_info = self._get_os_info()
            raw_results = self._run_security_queries()

            return {
                "winrm_status": "ok",
                "os_name": os_info.get("Caption") or os_info.get("os_name"),
                "os_version": os_info.get("Version") or os_info.get("os_version"),
                "os_build": str(os_info.get("BuildNumber") or os_info.get("os_build") or ""),
                "hostname": os_info.get("CSName") or os_info.get("hostname"),
                "raw_results": raw_results,
            }

        except InvalidCredentialsError:
            logger.warning("WinRM authentication failed for host %s", self.ip)
            return {
                "winrm_status": "auth_failed",
                "os_name": None,
                "os_version": None,
                "os_build": None,
                "hostname": None,
                "raw_results": {},
            }
        except WinRMTransportError as e:
            err_str = str(e).lower()
            status = "unreachable" if "timed out" in err_str or "refused" in err_str else "not_enabled"
            logger.warning("WinRM transport error for %s (%s): %s", self.ip, status, e)
            return {
                "winrm_status": status,
                "os_name": None,
                "os_version": None,
                "os_build": None,
                "hostname": None,
                "raw_results": {},
            }
        except Exception as e:
            logger.error("Unexpected WinRM failure for host %s: %s", self.ip, e)
            return {
                "winrm_status": "unreachable",
                "os_name": None,
                "os_version": None,
                "os_build": None,
                "hostname": None,
                "raw_results": {},
            }

    def _execute_ps(self, script: str) -> Tuple[int, str, str]:
        """Execute a PowerShell script block on the remote host."""
        if not self.session:
            return 1, "", "No active session"
        resp = self.session.run_ps(script)
        stdout = resp.std_out.decode("utf-8", errors="replace").strip()
        stderr = resp.std_err.decode("utf-8", errors="replace").strip()
        return resp.status_code, stdout, stderr

    def _get_os_info(self) -> Dict[str, Any]:
        """Fetch OS Caption, Version, BuildNumber and Hostname."""
        cmd = """
        try {
            Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, CSName | ConvertTo-Json -Compress
        } catch {
            Get-WmiObject Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, CSName | ConvertTo-Json -Compress
        }
        """
        code, out, _ = self._execute_ps(cmd)
        if code == 0 and out:
            try:
                return json.loads(out)
            except json.JSONDecodeError:
                pass
        return {}

    def _run_security_queries(self) -> Dict[str, str]:
        """Run standard queries for the defined WinRM rules."""
        queries = {
            "FW-001": "@(Get-NetFirewallProfile | Where-Object { $_.Enabled -ne 1 }).Count",
            "SMB-001": "try { (Get-SmbServerConfiguration).EnableSMB1Protocol } catch { 'False' }",
            "PWD-001": "$v = (net accounts | Select-String 'Minimum password length') -replace '\\D+',''; if ($v) { [int]$v } else { 0 }",
            "LOCK-001": "$v = (net accounts | Select-String 'Lockout threshold') -replace '\\D+',''; if ($v) { [int]$v } else { 0 }",
            "ACC-001": "try { (Get-LocalUser -Name Guest).Enabled } catch { (net user Guest | Select-String 'Account active.*Yes') -ne $null }",
            "UPD-001": "try { (Get-Service wuauserv).StartType } catch { 'Disabled' }",
            "UAC-001": "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA",
        }

        results = {}
        for rule_id, ps_cmd in queries.items():
            code, stdout, stderr = self._execute_ps(ps_cmd)
            if code == 0:
                results[rule_id] = stdout
            else:
                results[rule_id] = f"ERROR: {stderr or stdout or 'Non-zero return code'}"
        return results
