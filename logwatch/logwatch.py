#!/usr/bin/env python3
import argparse
import json
import re
from collections import Counter

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)

def analyze_log(filepath, threshold=3):
    ip_counts = Counter()
    user_counts = Counter()
    total_failed = 0

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = FAILED_RE.search(line)
            if match:
                user, ip = match.groups()
                ip_counts[ip] += 1
                user_counts[user] += 1
                total_failed += 1

    alerts = [
        {"ip": ip, "failed_attempts": count, "severity": "HIGH"}
        for ip, count in ip_counts.most_common()
        if count >= threshold
    ]

    return {
        "log_file": filepath,
        "total_failed_attempts": total_failed,
        "threshold": threshold,
        "alerts": alerts,
        "top_targeted_users": dict(user_counts.most_common(5)),
    }

def main():
    parser = argparse.ArgumentParser(description="LogWatch - SSH Brute-Force Detector")
    parser.add_argument("-f", "--file", default="auth.log", help="Path to auth log file")
    parser.add_argument("-t", "--threshold", type=int, default=3, help="Alert threshold (default: 3)")
    parser.add_argument("-o", "--output", default="alerts.json", help="Output JSON report")
    args = parser.parse_args()

    result = analyze_log(args.file, args.threshold)

    print(f"\n[*] Analyzed: {result['log_file']}")
    print(f"[*] Total Failed Logins: {result['total_failed_attempts']}")
    print(f"[*] Alert Threshold: {result['threshold']}\n")

    if result["alerts"]:
        print("=== BRUTE-FORCE ALERTS ===")
        for alert in result["alerts"]:
            print(f"[ALERT] {alert['ip']} -> {alert['failed_attempts']} failed attempts ({alert['severity']})")
    else:
        print("[-] No brute-force activity detected.")

    print("\n=== Top Targeted Users ===")
    for user, count in result["top_targeted_users"].items():
        print(f"  {user}: {count}")

    with open(args.output, "w") as f:
        json.dump(result, f, indent=4)
    print(f"\n[+] Report saved to {args.output}")

if __name__ == "__main__":
    main()
