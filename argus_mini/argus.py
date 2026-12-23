#!/usr/bin/env python3
import argparse
import concurrent.futures
import json
import socket
import ssl
import urllib.request
from datetime import datetime
from urllib.parse import urlparse

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

def check_headers(url):
    result = {"url": url, "status": None, "headers": {}, "missing": [], "grade": "F"}
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ArgusMini/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            result["status"] = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            present = 0
            for h in SECURITY_HEADERS:
                val = resp_headers.get(h.lower())
                if val:
                    result["headers"][h] = val
                    present += 1
                else:
                    result["missing"].append(h)

            if present >= 5:
                result["grade"] = "A"
            elif present >= 4:
                result["grade"] = "B"
            elif present >= 2:
                result["grade"] = "C"
            elif present == 1:
                result["grade"] = "D"
    except Exception as e:
        result["error"] = str(e)
    return result

def scan_port(host, port, timeout=0.6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((host, port)) == 0:
            banner = ""
            try:
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(128).decode(errors="ignore").splitlines()[0]
            except Exception:
                pass
            return {"port": port, "state": "OPEN", "banner": banner}
    except Exception:
        pass
    finally:
        s.close()
    return None

def parse_ports(port_str):
    ports = set()
    for part in port_str.split(","):
        if "-" in part:
            start, end = map(int, part.split("-"))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(ports)

def main():
    parser = argparse.ArgumentParser(description="Argus Mini - Web Security Header & Port Recon CLI")
    parser.add_argument("-u", "--url", help="Target URL for security header analysis (e.g., https://example.com)")
    parser.add_argument("-H", "--host", default="127.0.0.1", help="Target host/IP for port scan (default: 127.0.0.1)")
    parser.add_argument("-p", "--ports", default="21-25,80,443,3306,8080", help="Ports or range (default: 21-25,80,443,3306,8080)")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of threads (default: 50)")
    parser.add_argument("-o", "--output", default="scan_report.json", help="Output JSON file")
    args = parser.parse_args()

    report = {
        "timestamp": datetime.now().isoformat(),
        "host": args.host,
        "open_ports": [],
        "header_analysis": None,
    }

    if args.url:
        print(f"\n[*] Analyzing HTTP Security Headers for {args.url} ...")
        header_res = check_headers(args.url)
        report["header_analysis"] = header_res
        if "error" in header_res:
            print(f"    [!] Error: {header_res['error']}")
        else:
            print(f"    Status: {header_res['status']} | Security Grade: {header_res['grade']}")
            for h, v in header_res["headers"].items():
                print(f"    [OK] {h}: {v}")
            for h in header_res["missing"]:
                print(f"    [MISSING] {h}")

    ports = parse_ports(args.ports)
    print(f"\n[*] Scanning {len(ports)} ports on {args.host} with {args.threads} threads ...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = [executor.submit(scan_port, args.host, p) for p in ports]
        for f in concurrent.futures.as_completed(futures):
            res = f.result()
            if res:
                report["open_ports"].append(res)
                b = f" | Banner: {res['banner']}" if res["banner"] else ""
                print(f"    [OPEN] Port {res['port']}{b}")

    if not report["open_ports"]:
        print("    [-] No open ports found in selected range.")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=4)
    print(f"\n[+] Report saved to {args.output}")

if __name__ == "__main__":
    main()
