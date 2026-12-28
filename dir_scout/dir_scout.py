#!/usr/bin/env python3
import argparse
import concurrent.futures
import sys
import urllib.error
import urllib.request

DEFAULT_PATHS = [
    "admin",
    "administrator",
    "login",
    "dashboard",
    "robots.txt",
    "sitemap.xml",
    ".git",
    ".env",
    "backup",
    "backups",
    "config",
    "uploads",
    "images",
    "api",
    "docs",
    "test",
    "dev",
    "phpinfo.php",
    "wp-admin",
    "wp-login.php",
]


def check_path(base_url, path, timeout=5):
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "DirScout/1.0 (Security Auditing Toolkit)"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return path, resp.status, url
    except urllib.error.HTTPError as e:
        # Report interesting status codes (401/403 mean protected resource exists)
        if e.code in (301, 302, 401, 403):
            return path, e.code, url
        return None
    except Exception:
        return None


def load_wordlist(wordlist_path):
    if not wordlist_path:
        return DEFAULT_PATHS
    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            return [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {wordlist_path}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Dir Scout - Lightweight Multi-threaded Web Directory Scanner"
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL (e.g., https://example.com)")
    parser.add_argument("-w", "--wordlist", help="Optional custom wordlist file")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of threads (default: 10)")
    parser.add_argument("--timeout", type=int, default=5, help="Request timeout in seconds (default: 5)")
    args = parser.parse_args()

    base_url = args.url if args.url.startswith(("http://", "https://")) else f"https://{args.url}"
    paths = load_wordlist(args.wordlist)

    print(f"[*] Scanning {base_url} with {len(paths)} paths ({args.threads} threads)...")
    print("-" * 60)

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = [executor.submit(check_path, base_url, p, args.timeout) for p in paths]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                path, status, url = result
                found.append((status, url))
                print(f"[{status}] {url}")

    print("-" * 60)
    print(f"[*] Scan complete. Found {len(found)} interesting path(s).")


if __name__ == "__main__":
    main()
