#!/usr/bin/env python3
"""Convert an Nmap XML file (-oX) into the same JSON format discover.py writes."""

import argparse
import ipaddress
import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

TS = "%Y-%m-%dT%H:%M:%SZ"


def iso(epoch):
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime(TS)


def convert(xml_path, cidr):
    root = ET.parse(xml_path).getroot()
    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        if status is None or status.get("state") != "up":
            continue
        addr = next((a.get("addr") for a in h.findall("address")
                     if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if addr is None:
            continue
        ptr = next((n.get("name") for n in h.findall("hostnames/hostname")), None)

        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            raw = st.get("state") if st is not None else "unknown"
            svc = p.find("service")
            entry = {
                "port": int(p.get("portid")),
                "protocol": p.get("protocol", "tcp"),
                "state": raw if raw in ("open", "closed", "filtered") else "error",
                "latency_ms": None,
                "service_name": svc.get("name") if svc is not None else None,
            }
            if entry["state"] == "error":
                entry["error"] = f"nmap state: {raw}"
            ports.append(entry)
        ports.sort(key=lambda r: r["port"])

        extra = h.find("ports/extraports")
        if extra is not None:
            print(f"WARNING {addr}: Nmap summarised {extra.get('count')} '{extra.get('state')}' "
                  "ports as extraports; they are not listed individually", file=sys.stderr)

        hosts.append({
            "ip": addr,
            "alive": True,
            "alive_reason": "nmap:" + (status.get("reason") or "up"),
            "ptr": ptr,
            "ports": ports,
        })

    now = datetime.now(timezone.utc).strftime(TS)
    fin = root.find("runstats/finished")
    rs_hosts = root.find("runstats/hosts")
    started = iso(root.get("start")) if root.get("start") else now
    finished = iso(fin.get("time")) if fin is not None and fin.get("time") else now
    total = int(rs_hosts.get("total")) if rs_hosts is not None else len(hosts)

    return {
        "schema_version": "1.0",
        "scanner": {
            "name": "nmap",
            "mode": "converted_from_nmap_xml",
            "nmap_version": root.get("version"),
            "nmap_args": root.get("args"),
            "started_at": started,
            "finished_at": finished,
            "source_cidr": cidr,
        },
        "hosts": sorted(hosts, key=lambda h: ipaddress.ip_address(h["ip"])),
        "stats": {
            "addresses_expanded": total,
            "hosts_alive": len(hosts),
            "hosts_unknown": total - len(hosts),
        },
    }


def main():
    ap = argparse.ArgumentParser(description="Nmap XML -> discover.py-style JSON")
    ap.add_argument("xml_file")
    ap.add_argument("cidr", help="the target range you scanned, e.g. 127.0.0.0/29")
    ap.add_argument("-o", "--output", default="nmap_scan.json")
    args = ap.parse_args()
    ipaddress.ip_network(args.cidr, strict=False)  # catches typos

    result = convert(args.xml_file, args.cidr)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    s = result["stats"]
    print(f"alive={s['hosts_alive']} unknown={s['hosts_unknown']} -> {args.output}")


if __name__ == "__main__":
    main()