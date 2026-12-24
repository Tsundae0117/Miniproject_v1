"""
collectors.py : get raw Windows evidence for one host. Two collectors, ONE evidence format.

  WinRMCollector : real. pywinrm + one read-only PowerShell script (Get-* cmdlets and `net accounts` only).
  MockCollector  : for tests/demos on a Mac. Reads canned evidence from a dict or a JSON file.

Evidence format (what rules.py reads; internal, never saved to the database):
  {
    "os": {"name": str, "version": str, "build": str, "revision": str},   # revision = UBR, used by CVE rules
    "firewall": {"Domain": "True", "Private": "True", "Public": "False"},
    "smb1": bool,
    "net_accounts": [lines of `net accounts` output],
    "guest_enabled": bool,
    "wuauserv_start_type": "Manual",
    "errors": {"<section>": "message when that query failed"}
  }
A collector that cannot get ANY evidence raises CollectorError(winrm_status, message) using only
the winrm_status words Winnie's schema allows.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

WINRM_STATUSES = ("ok", "auth_failed", "unreachable", "not_enabled", "unknown")


class CollectorError(Exception):
    """Evidence could not be collected at all. winrm_status is one of the schema's allowed words."""

    def __init__(self, winrm_status: str, message: str):
        if winrm_status not in WINRM_STATUSES or winrm_status == "ok":
            raise ValueError(f"CollectorError winrm_status must be a failure word, got {winrm_status!r}")
        super().__init__(message)
        self.winrm_status = winrm_status
        self.message = message


@dataclass
class WinRMCredentials:
    """Login details. The password is hidden from repr()/logs and is never copied into any output."""
    username: str
    password: str = field(repr=False)
    transport: str = "ntlm"          # ntlm works for local accounts over HTTP 5985 in a lab
    port: Optional[int] = None       # default 5985 (HTTP) or 5986 (HTTPS)
    use_https: bool = False
    verify_tls: bool = True
    timeout: int = 30                # seconds

    @property
    def effective_port(self) -> int:
        return self.port or (5986 if self.use_https else 5985)

    @classmethod
    def from_any(cls, obj: Any) -> "WinRMCredentials":
        if isinstance(obj, cls):
            return obj
        if isinstance(obj, dict):
            return cls(**obj)
        raise TypeError("credentials must be a WinRMCredentials or a dict with username/password")


# ---------------------------------------------------------------------------
# The ONE PowerShell script. Read-only: only Get-* cmdlets and `net accounts`.
# Each section has its own try/catch so one failure does not hide the others.
# Missing values THROW (never default to $false) so a gap can never look like a pass.
# ---------------------------------------------------------------------------
POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$out = [ordered]@{ os=$null; firewall=$null; smb1=$null; net_accounts=$null; guest_enabled=$null; wuauserv_start_type=$null; errors=[ordered]@{} }
try { $o = Get-CimInstance -ClassName Win32_OperatingSystem
  $out.os = [ordered]@{ name=[string]$o.Caption; version=[string]$o.Version; build=[string]$o.BuildNumber; revision=$null } } catch { $out.errors['os'] = $_.Exception.Message }
try { $out.os.revision = [string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR).UBR } catch { $out.errors['os_revision'] = $_.Exception.Message }
try { $fw = [ordered]@{}
  foreach ($p in Get-NetFirewallProfile -PolicyStore ActiveStore) { $fw[[string]$p.Name] = [string]$p.Enabled }
  $out.firewall = $fw } catch { $out.errors['firewall'] = $_.Exception.Message }
try { $v = (Get-SmbServerConfiguration).EnableSMB1Protocol
  if ($null -eq $v) { throw 'EnableSMB1Protocol not returned' }
  $out.smb1 = [bool]$v } catch { $out.errors['smb1'] = $_.Exception.Message }
try { $na = @(& net.exe accounts 2>&1 | ForEach-Object { [string]$_ })
  if ($LASTEXITCODE -ne 0) { throw "net accounts exit code $LASTEXITCODE" }
  $out.net_accounts = $na } catch { $out.errors['net_accounts'] = $_.Exception.Message }
try { $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
  if ($null -eq $g) { throw 'Built-in Guest account (RID 501) not found' }
  $out.guest_enabled = [bool]$g.Enabled } catch { $out.errors['guest'] = $_.Exception.Message }
try { $out.wuauserv_start_type = [string](Get-Service -Name wuauserv).StartType } catch { $out.errors['wuauserv'] = $_.Exception.Message }
ConvertTo-Json -InputObject $out -Depth 5 -Compress
"""


def compact_script(script: str = POWERSHELL_SCRIPT) -> str:
    """Strip blank lines and indentation (keeps the encoded command short for WinRM)."""
    return "\n".join(line.strip() for line in script.strip().splitlines() if line.strip())


def parse_ps_output(text: str) -> dict:
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise CollectorError("unknown", "PowerShell returned no JSON")
    try:
        evidence = json.loads(text[start:end + 1])
    except ValueError:
        raise CollectorError("unknown", "PowerShell output was not valid JSON") from None
    if not isinstance(evidence, dict):
        raise CollectorError("unknown", "PowerShell JSON had an unexpected shape")
    return evidence


# ---------------------------------------------------------------------------
# Turn a pywinrm / requests exception into a schema-legal winrm_status
# (matches class names and message text, so it needs no import and is testable on a Mac)
# ---------------------------------------------------------------------------
_AUTH_NAMES = {"InvalidCredentialsError", "AuthenticationError", "BasicAuthDisabledError"}
_READ_TIMEOUT_NAMES = {"ReadTimeout", "ReadTimeoutError", "WinRMOperationTimeoutError"}
_AUTH_WORDS = ("access is denied", "invalid credentials", "authentication failed", "logon failure",
               "credentials were rejected", "unauthorized")
_REFUSED_WORDS = ("refused", "actively refused", "errno 111", "winerror 10061")
_UNREACHABLE_WORDS = ("timed out", "no route to host", "network is unreachable", "name or service not known",
                      "getaddrinfo failed", "failed to resolve", "connecttimeout")


def classify_exception(exc: BaseException, secrets=()) -> tuple[str, str]:
    """Return (winrm_status, short message with any secret redacted)."""
    names = {c.__name__ for c in type(exc).__mro__}
    msg = str(exc) or type(exc).__name__
    for s in secrets:
        if s:
            msg = msg.replace(s, "[redacted]")
    msg = " ".join(msg.split())[:200]
    low = msg.lower()
    if names & _AUTH_NAMES or re.search(r"\b401\b", low) or any(w in low for w in _AUTH_WORDS):
        return "auth_failed", msg
    if names & _READ_TIMEOUT_NAMES:
        return "unknown", f"Connected but timed out waiting for a reply: {msg}"
    if any(w in low for w in _REFUSED_WORDS):
        return "not_enabled", msg
    if "ConnectTimeout" in names or any(w in low for w in _UNREACHABLE_WORDS):
        return "unreachable", msg
    return "unknown", msg


# ---------------------------------------------------------------------------
# Real collector
# ---------------------------------------------------------------------------
class WinRMCollector:
    """Logs in over WinRM and runs the single read-only script. Needs `pip install pywinrm`."""

    def __init__(self, credentials: Any):
        self.creds = WinRMCredentials.from_any(credentials)

    def _preflight(self, host: dict, scaninfo: Optional[dict]) -> None:
        """If Shima's data already shows the WinRM port closed, do not even try to log in."""
        port = self.creds.effective_port
        state = None
        try:
            from port_rules import port_state          # Winnie's helper (also handles extraports)
            state, _ = port_state(host, port, "tcp", scaninfo)
        except ImportError:
            state = next((p.get("state") for p in host.get("ports", [])
                          if p.get("port") == port and p.get("protocol", "tcp") == "tcp"), None)
        if state == "closed":
            raise CollectorError("not_enabled", f"TCP/{port} is closed")

    def collect(self, host: dict, scaninfo: Optional[dict] = None) -> dict:
        self._preflight(host, scaninfo)
        try:
            import winrm
        except ImportError:
            raise CollectorError("unknown", "pywinrm is not installed (pip install pywinrm)") from None
        c = self.creds
        url = f"{'https' if c.use_https else 'http'}://{host['ip']}:{c.effective_port}/wsman"
        try:
            session = winrm.Session(
                url, auth=(c.username, c.password), transport=c.transport,
                server_cert_validation="validate" if c.verify_tls else "ignore",
                operation_timeout_sec=c.timeout, read_timeout_sec=c.timeout + 15)
            resp = session.run_ps(compact_script())
        except Exception as exc:
            status, msg = classify_exception(exc, secrets=(c.password,))
            raise CollectorError(status, msg) from None
        if resp.status_code != 0:
            err = resp.std_err.decode("utf-8", "replace") if isinstance(resp.std_err, bytes) else str(resp.std_err)
            raise CollectorError("unknown", f"PowerShell exit code {resp.status_code}: {' '.join(err.split())[:150]}")
        return parse_ps_output(resp.std_out.decode("utf-8", "replace"))


# ---------------------------------------------------------------------------
# Mock collector (tests only)
# ---------------------------------------------------------------------------
class MockCollector:
    """
    Canned evidence, keyed by IP. `source` is a dict, or a path to a JSON file shaped {ip: evidence}.
    An entry {"_error": {"winrm_status": "auth_failed", "message": "..."}} simulates a failed login.
    The key "*" is a fallback for any IP. An IP with no entry behaves like an unreachable host.
    """

    def __init__(self, source: Any):
        if isinstance(source, (str, Path)):
            source = json.loads(Path(source).read_text(encoding="utf-8"))
        self.data: dict = dict(source)

    def collect(self, host: dict, scaninfo: Optional[dict] = None) -> dict:
        ev = self.data.get(host["ip"], self.data.get("*"))
        if ev is None:
            raise CollectorError("unreachable", "No mock evidence for this IP")
        if "_error" in ev:
            e = ev["_error"]
            raise CollectorError(e.get("winrm_status", "unknown"), e.get("message", "mock failure"))
        return ev
