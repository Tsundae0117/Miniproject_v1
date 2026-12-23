#!/usr/bin/env python3
"""
demo.py : try the module by hand. Prints results only. Does NOT touch any database.

  python demo.py --mock                          # six fake hosts, works on a Mac with no VM
  python demo.py --ip 192.168.56.20 --ports 5985,445,3389   # ONE real lab VM you are authorised to test
      (login from env WINCHECK_USER / WINCHECK_PASS, or you are asked; pip install pywinrm)
Put Winnie's files on the path first:  set VULNSCAN_DIR=<her folder>   (needed for the RDP-001 rule)
"""
import argparse
import getpass
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
_team = os.environ.get("VULNSCAN_DIR") or str(HERE.parent / "database")   # repo layout: ../database
if Path(_team).is_dir():
    sys.path.append(_team)

from win_checks import MockCollector, WinRMCredentials, run_windows_checks  # noqa: E402


def show(ip, result):
    print(f"\n{ip}   winrm_status={result['winrm_status']}   OS={result['os_name']} {result['os_build'] or ''}")
    for c in result["checks"]:
        detail = c.get("observed_value") or c.get("reason_not_checked") or ""
        print(f"  {c['rule_id']:9} {c['status']:12} {detail}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--ip")
    ap.add_argument("--ports", default="5985", help="open ports from the scanner, e.g. 5985,445,3389")
    ap.add_argument("--json", action="store_true", help="print the raw result dict instead of a table")
    a = ap.parse_args()
    if a.mock:
        hosts = json.loads((HERE / "tests/fixtures/mock_hosts.json").read_text())
        mock = MockCollector(HERE / "tests/fixtures/mock_evidence.json")
        for h in hosts:
            r = run_windows_checks(h, collector=mock)
            print(json.dumps(r, indent=1)) if a.json else show(h["ip"], r)
    elif a.ip:
        user = os.environ.get("WINCHECK_USER") or input("WinRM username: ")
        pw = os.environ.get("WINCHECK_PASS") or getpass.getpass("WinRM password: ")
        ports = [{"port": int(p), "protocol": "tcp", "state": "open"} for p in a.ports.split(",") if p.strip()]
        host = {"ip": a.ip, "alive": True, "ports": ports}
        r = run_windows_checks(host, credentials=WinRMCredentials(user, pw))
        print(json.dumps(r, indent=1)) if a.json else show(a.ip, r)
    else:
        ap.error("use --mock or --ip")


if __name__ == "__main__":
    main()
