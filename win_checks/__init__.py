"""win_checks : agent-less Windows security checks over WinRM (read-only). Plugs into Winnie's host-dict contract."""
from .collectors import CollectorError, MockCollector, WinRMCollector, WinRMCredentials
from .engine import merge_into_host, run_windows_checks

__all__ = ["run_windows_checks", "merge_into_host", "WinRMCredentials", "WinRMCollector",
           "MockCollector", "CollectorError"]
