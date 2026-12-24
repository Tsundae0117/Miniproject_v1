#!/usr/bin/env python3
"""Authorized local TCP connect scanner. Test against 127.0.0.1 only unless you own the range."""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

PORT_LIST = [135, 139, 445, 3389, 5985, 5986, 88, 389, 636, 80, 443]
DISCOVERY_PORTS = [445, 3389, 5985, 135, 443]


def tcp_connect(ip: str, port: int, timeout: float) -> dict:
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            latency_ms = round((time.perf_counter() - start) * 1000, 1)
            return {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "latency_ms": latency_ms,
            }
    except socket.timeout:
        return {"port": port, "protocol": "tcp", "state": "filtered", "latency_ms": None}
    except ConnectionRefusedError:
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        return {
            "port": port,
            "protocol": "tcp",
            "state": "closed",
            "latency_ms": latency_ms,
        }
    except OSError as exc:
        winerr = getattr(exc, "winerror", None)
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        if winerr == 10061:
            return {
                "port": port,
                "protocol": "tcp",
                "state": "closed",
                "latency_ms": latency_ms,
            }
        if winerr in (10060, 10035):
            return {
                "port": port,
                "protocol": "tcp",
                "state": "filtered",
                "latency_ms": None,
            }
        return {
            "port": port,
            "protocol": "tcp",
            "state": "error",
            "latency_ms": None,
            "error": f"{type(exc).__name__}:{winerr or exc}",
        }


def expand_targets(cidr: str) -> list[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 1024:
        raise ValueError("range too large; use a smaller CIDR for this lab")
    if net.num_addresses == 1:
        return [str(net.network_address)]
    return [str(ip) for ip in net.hosts()]


def discover_host(ip: str, timeout: float) -> dict:
    for port in DISCOVERY_PORTS:
        result = tcp_connect(ip, port, timeout)
        if result["state"] in ("open", "closed"):
            return {
                "ip": ip,
                "alive": True,
                "alive_reason": f"tcp_{result['state']}:{port}",
            }
    return {
        "ip": ip,
        "alive": False,
        "alive_reason": "all_discovery_ports_filtered",
    }


def scan_host(ip: str, timeout: float) -> list[dict]:
    ports: list[dict] = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = [pool.submit(tcp_connect, ip, p, timeout) for p in PORT_LIST]
        for fut in as_completed(futs):
            ports.append(fut.result())
    ports.sort(key=lambda r: r["port"])
    return ports


def run_scan(cidr: str, timeout: float = 0.5) -> dict:
    started = datetime.now(timezone.utc)
    targets = expand_targets(cidr)
    hosts: list[dict] = []

    with ThreadPoolExecutor(max_workers=64) as pool:
        futs = [pool.submit(discover_host, ip, timeout) for ip in targets]
        for fut in as_completed(futs):
            host = fut.result()
            if host["alive"]:
                host["ptr"] = None
                host["ports"] = scan_host(host["ip"], timeout)
                hosts.append(host)

    finished = datetime.now(timezone.utc)
    return {
        "schema_version": "1.0",
        "scanner": {
            "name": "win-agentless-discovery",
            "mode": "tcp_connect",
            "started_at": started.isoformat().replace("+00:00", "Z"),
            "finished_at": finished.isoformat().replace("+00:00", "Z"),
            "source_cidr": cidr,
            "port_list": PORT_LIST,
            "connect_timeout_seconds": timeout,
        },
        "hosts": sorted(hosts, key=lambda h: ipaddress.ip_address(h["ip"])),
        "stats": {
            "addresses_expanded": len(targets),
            "hosts_alive": len(hosts),
            "hosts_unknown": len(targets) - len(hosts),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="TCP connect discovery (authorized lab use)")
    parser.add_argument("cidr", help="e.g. 127.0.0.1/32")
    parser.add_argument("-o", "--output", default="scan.json")
    parser.add_argument("--timeout", type=float, default=0.5)
    args = parser.parse_args()
    result = run_scan(args.cidr, timeout=args.timeout)
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
    print(
        f"alive={result['stats']['hosts_alive']} "
        f"unknown={result['stats']['hosts_unknown']} -> {args.output}"
    )


if __name__ == "__main__":
    main()
