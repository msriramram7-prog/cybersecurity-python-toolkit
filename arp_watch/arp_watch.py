#!/usr/bin/env python3
import argparse
import os
import sys
import time
from collections import defaultdict

ARP_TABLE_PATH = "/proc/net/arp"


def read_arp_table():
    """Read Linux /proc/net/arp and return list of (ip, mac, interface) tuples."""
    if not os.path.exists(ARP_TABLE_PATH):
        print(f"[!] {ARP_TABLE_PATH} not found. This tool requires Linux.")
        sys.exit(1)

    entries = []
    with open(ARP_TABLE_PATH, "r", encoding="utf-8") as f:
        lines = f.readlines()[1:]  # skip header
        for line in lines:
            parts = line.split()
            if len(parts) >= 6:
                ip, _, flags, mac, _, iface = parts[:6]
                # Skip incomplete entries (00:00:00:00:00:00)
                if mac != "00:00:00:00:00:00" and flags != "0x0":
                    entries.append((ip, mac.lower(), iface))
    return entries


def check_duplicates(entries):
    """Detect duplicate MAC addresses mapped to multiple IPs (possible ARP spoofing)."""
    mac_to_ips = defaultdict(list)
    for ip, mac, _ in entries:
        mac_to_ips[mac].append(ip)
    return {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}


def print_table(entries):
    print(f"{'IP Address':<18} {'MAC Address':<20} {'Interface'}")
    print("-" * 52)
    for ip, mac, iface in entries:
        print(f"{ip:<18} {mac:<20} {iface}")
    print("-" * 52)

    dups = check_duplicates(entries)
    if dups:
        print("\n[!] WARNING: Possible ARP Spoofing / Duplicate MAC detected!")
        for mac, ips in dups.items():
            print(f"    MAC {mac} -> IPs: {', '.join(ips)}")
    else:
        print("[OK] No duplicate MAC addresses detected.")


def watch_mode(interval):
    print(f"[*] Monitoring ARP table every {interval}s (Ctrl+C to stop)...")
    prev_map = {ip: mac for ip, mac, _ in read_arp_table()}
    try:
        while True:
            time.sleep(interval)
            current = read_arp_table()
            curr_map = {ip: mac for ip, mac, _ in current}

            for ip, mac in curr_map.items():
                if ip in prev_map and prev_map[ip] != mac:
                    print(f"[!] ALERT: IP {ip} changed MAC: {prev_map[ip]} -> {mac}")
                elif ip not in prev_map:
                    print(f"[+] New device: {ip} ({mac})")

            dups = check_duplicates(current)
            if dups:
                for mac, ips in dups.items():
                    print(f"[!] DUPLICATE MAC: {mac} -> {', '.join(ips)}")

            prev_map = curr_map
    except KeyboardInterrupt:
        print("\n[*] Monitoring stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="ARP Watch - Lightweight Linux ARP Table & Spoofing Detector"
    )
    parser.add_argument(
        "-w", "--watch", action="store_true", help="Continuously monitor ARP table for changes"
    )
    parser.add_argument(
        "-i", "--interval", type=int, default=5, help="Watch interval in seconds (default: 5)"
    )
    args = parser.parse_args()

    entries = read_arp_table()
    if not entries:
        print("[*] ARP table is currently empty.")
    else:
        print_table(entries)

    if args.watch:
        watch_mode(args.interval)


if __name__ == "__main__":
    main()
