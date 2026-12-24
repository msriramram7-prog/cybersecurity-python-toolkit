#!/usr/bin/env python3
import argparse
import concurrent.futures
import socket
import sys


def parse_ports(port_str):
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = map(int, part.split("-", 1))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def scan_port(host, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            if result != 0:
                return None

            banner = ""
            try:
                if port in (80, 8080, 8000):
                    s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                data = s.recv(1024)
                banner = data.decode("utf-8", errors="ignore").strip().splitlines()[0]
            except Exception:
                banner = "No banner"

            return (port, banner)
    except Exception:
        return None


def main():
    parser = argparse.ArgumentParser(
        description="Port Scout - Fast Multi-Threaded Port & Banner Grabber"
    )
    parser.add_argument("-H", "--host", required=True, help="Target IP or domain")
    parser.add_argument(
        "-p", "--ports", default="21,22,23,25,53,80,110,139,443,445,3306,8080",
        help="Ports or ranges (e.g., 22,80,443 or 1-1024)"
    )
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of threads")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds")
    args = parser.parse_args()

    try:
        target_ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.host}")
        sys.exit(1)

    ports = parse_ports(args.ports)
    print(f"[*] Scanning {args.host} ({target_ip}) | {len(ports)} ports | {args.threads} threads")
    print("-" * 60)

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(scan_port, target_ip, p, args.timeout): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                port, banner = res
                open_ports.append(res)
                print(f"[OPEN] Port {port:<5} | Banner: {banner}")

    print("-" * 60)
    print(f"[+] Scan complete. {len(open_ports)} open port(s) found.")


if __name__ == "__main__":
    main()
