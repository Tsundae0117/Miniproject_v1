from __future__ import annotations

import ipaddress
import re
from typing import List, Tuple

from app.config import settings

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

# The 6 authorized project host devices
AUTHORIZED_HOST_IPS = (
    "127.0.0.1",
    "127.0.0.2",
    "127.0.0.3",
    "127.0.0.4",
    "127.0.0.5",
    "127.0.0.6",
)


def is_private_ip(ip_obj: ipaddress.IPv4Address) -> bool:
    """Check if IPv4 address belongs to RFC 1918, loopback, or link-local."""
    return any(ip_obj in net for net in PRIVATE_NETWORKS)


def parse_scope_to_ips(scope: str) -> List[ipaddress.IPv4Address]:
    """
    Parse a scope string into a list of IPv4Address objects.
    Supports:
      - CIDR: '192.168.1.0/24'
      - Single IP: '192.168.1.15'
      - Short range: '127.0.0.1-6'
      - Full range: '192.168.1.10-192.168.1.20'
      - Comma list: '192.168.1.10, 192.168.1.11'
    """
    scope = scope.strip()
    if not scope:
        raise ValueError("Scope cannot be empty.")

    # 1. Comma-separated list
    if "," in scope:
        ips: List[ipaddress.IPv4Address] = []
        for part in scope.split(","):
            ips.extend(parse_scope_to_ips(part.strip()))
        return sorted(list(set(ips)))

    # 2. CIDR notation
    if "/" in scope:
        try:
            net = ipaddress.ip_network(scope, strict=False)
            if not isinstance(net, ipaddress.IPv4Network):
                raise ValueError("Only IPv4 targets are supported.")
            # For small networks (/31, /32), include all addresses; otherwise exclude network/broadcast
            if net.num_addresses <= 2:
                return list(net)
            return list(net.hosts())
        except ValueError as e:
            raise ValueError(f"Invalid CIDR scope '{scope}': {e}") from e

    # 3. Short hyphen range: e.g. 127.0.0.1-6
    short_range_match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$", scope)
    if short_range_match:
        prefix, start_s, end_s = short_range_match.groups()
        start, end = int(start_s), int(end_s)
        if start > end or start < 0 or end > 255:
            raise ValueError(f"Invalid range in scope '{scope}'.")
        return [ipaddress.IPv4Address(f"{prefix}{i}") for i in range(start, end + 1)]

    # 4. Full hyphen range: e.g. 192.168.1.10-192.168.1.20
    full_range_match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})-(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$", scope)
    if full_range_match:
        start_ip = ipaddress.IPv4Address(full_range_match.group(1))
        end_ip = ipaddress.IPv4Address(full_range_match.group(2))
        if int(start_ip) > int(end_ip):
            raise ValueError(f"Start IP {start_ip} is greater than End IP {end_ip}.")
        count = int(end_ip) - int(start_ip) + 1
        if count > settings.max_hosts_per_scan:
            raise ValueError(f"Range contains {count} hosts, exceeding maximum allowed ({settings.max_hosts_per_scan}).")
        return [ipaddress.IPv4Address(int(start_ip) + i) for i in range(count)]

    # 5. Single IP
    try:
        ip = ipaddress.IPv4Address(scope)
        return [ip]
    except ValueError as e:
        raise ValueError(f"Invalid IP address or unrecognized scope format '{scope}': {e}") from e


def validate_scope(
    scope: str,
    allow_public: bool = False,
    enforce_host_allowlist: bool = False,
) -> Tuple[str, List[str]]:
    """
    Validate requested scope:
      - Expands addresses
      - Verifies host count <= max_hosts_per_scan
      - Verifies all IPs are in private RFC 1918 / loopback ranges
      - Optionally enforces the 6 authorized host devices (127.0.0.1 - 127.0.0.6)
    Returns (cleaned_scope_string, list_of_ip_strings).
    """
    ip_objs = parse_scope_to_ips(scope)
    if not ip_objs:
        raise ValueError(f"No valid IP addresses resolved from scope '{scope}'.")

    if len(ip_objs) > settings.max_hosts_per_scan:
        raise ValueError(
            f"Scope contains {len(ip_objs)} hosts, exceeding maximum allowed of {settings.max_hosts_per_scan}."
        )

    if not allow_public:
        for ip in ip_objs:
            if not is_private_ip(ip):
                raise ValueError(
                    f"Address {ip} is not a private IP. Scans are restricted to authorized private ranges (RFC 1918 / loopback)."
                )

    ip_strs = [str(ip) for ip in ip_objs]
    if enforce_host_allowlist:
        allowed_set = set(AUTHORIZED_HOST_IPS)
        disallowed = [ip for ip in ip_strs if ip not in allowed_set]
        if disallowed:
            raise ValueError(
                f"Target IP(s) {', '.join(disallowed)} are outside the 6 authorized host devices (127.0.0.1-6)."
            )

    return scope.strip(), ip_strs
