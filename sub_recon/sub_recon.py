#!/usr/bin/env python3
import argparse
import concurrent.futures
import json
import socket
import sys

DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "webdisk", "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap",
    "test", "blog", "dev", "staging", "api", "cdn", "admin", "portal", "vpn",
    "shop", "app", "docs", "support", "status", "git", "db", "static", "assets"
]


def load_wordlist(path):
    if not path:
        return DEFAULT_WORDLIST
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        return words
    except FileNotFoundError:
        print(f"[!] Wordlist file not found: {path}")
        sys.exit(1)


def resolve_subdomain(sub, domain):
    fqdn = f"{sub}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return (fqdn, ip)
    except socket.gaierror:
        return None


def main():
    parser = argparse.ArgumentParser(
        description="Sub Recon - Fast Multi-Threaded Subdomain Enumerator"
    )
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g., example.com)")
    parser.add_argument("-w", "--wordlist", help="Path to custom wordlist file")
    parser.add_argument("-t", "--threads", type=int, default=20, help="Number of threads")
    parser.add_argument("-o", "--output", help="Save results to a JSON file")
    args = parser.parse_args()

    domain = args.domain.strip().lower()
    words = load_wordlist(args.wordlist)

    print(f"[*] Enumerating subdomains for {domain} | {len(words)} words | {args.threads} threads")
    print("-" * 60)

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(resolve_subdomain, w, domain): w for w in words}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                fqdn, ip = res
                found.append({"subdomain": fqdn, "ip": ip})
                print(f"[FOUND] {fqdn:<35} -> {ip}")

    print("-" * 60)
    print(f"[+] Enumeration complete. {len(found)} subdomain(s) found.")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"domain": domain, "results": found}, f, indent=2)
        print(f"[+] Results saved to {args.output}")


if __name__ == "__main__":
    main()
