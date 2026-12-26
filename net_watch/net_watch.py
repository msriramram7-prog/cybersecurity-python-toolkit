#!/usr/bin/env python3
import argparse
import socket
import struct
import sys
from datetime import datetime

PROTO_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


def parse_ipv4_header(data):
    version_ihl = data[0]
    ihl = (version_ihl & 0xF) * 4
    proto = data[9]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    return ihl, proto, src_ip, dst_ip


def parse_ports(data, proto):
    if proto in (6, 17) and len(data) >= 4:
        src_port, dst_port = struct.unpack("!HH", data[:4])
        return src_port, dst_port
    return None, None


def main():
    parser = argparse.ArgumentParser(
        description="Net Watch - Lightweight Raw Packet Sniffer & Traffic Analyzer"
    )
    parser.add_argument("-c", "--count", type=int, default=20, help="Number of packets to capture (default: 20)")
    parser.add_argument("-p", "--proto", choices=["all", "tcp", "udp", "icmp"], default="all", help="Protocol filter")
    args = parser.parse_args()

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except PermissionError:
        print("[!] Permission denied. Run with sudo: sudo python3 net_watch.py")
        sys.exit(1)

    print(f"[*] Net Watch started | Capturing {args.count} packets | Filter: {args.proto.upper()}")
    print("-" * 75)

    captured = 0
    try:
        while captured < args.count:
            raw_data, _ = sock.recvfrom(65535)
            if len(raw_data) < 34:
                continue

            eth_proto = struct.unpack("!H", raw_data[12:14])[0]
            if eth_proto != 0x0800:  # IPv4 only
                continue

            ip_data = raw_data[14:]
            ihl, proto, src_ip, dst_ip = parse_ipv4_header(ip_data)
            proto_name = PROTO_MAP.get(proto, f"OTHER({proto})")

            if args.proto != "all" and proto_name.lower() != args.proto:
                continue

            src_port, dst_port = parse_ports(ip_data[ihl:], proto)
            ts = datetime.now().strftime("%H:%M:%S")
            captured += 1

            if src_port is not None:
                print(f"[{captured:02d}] {ts} | {proto_name:<4} | {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({len(raw_data)} bytes)")
            else:
                print(f"[{captured:02d}] {ts} | {proto_name:<4} | {src_ip} -> {dst_ip} ({len(raw_data)} bytes)")
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user.")
    finally:
        sock.close()

    print("-" * 75)
    print(f"[*] Done. Captured {captured} packets.")


if __name__ == "__main__":
    main()
