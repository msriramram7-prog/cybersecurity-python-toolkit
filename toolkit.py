#!/usr/bin/env python3
import os
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TOOLS = {
    "1": ("Argus Mini (HTTP Headers & Port Scan)", "argus_mini/argus.py", False),
    "2": ("LogWatch (SSH Brute-Force Log Analyzer)", "logwatch/logwatch.py", False),
    "3": ("FIM Guard (File Integrity Monitor)", "fim_guard/fim_guard.py", False),
    "4": ("Port Scout (TCP Port Scanner)", "port_scout/port_scout.py", False),
    "5": ("Sub Recon (Subdomain Enumerator)", "sub_recon/sub_recon.py", False),
    "6": ("Hash Scout (Hash ID & Cracker)", "hash_scout/hash_scout.py", False),
    "7": ("Net Watch (Raw Packet Sniffer - sudo)", "net_watch/net_watch.py", True),
    "8": ("SSL Check (SSL/TLS Cert Analyzer)", "ssl_check/ssl_check.py", False),
    "9": ("Dir Scout (Web Directory Scanner)", "dir_scout/dir_scout.py", False),
    "10": ("ARP Watch (ARP Table & Spoofing Detector)", "arp_watch/arp_watch.py", False),
}


def print_banner():
    print("\n" + "=" * 55)
    print("   CYBERSECURITY PYTHON TOOLKIT — MASTER MENU")
    print("=" * 55)
    for key, (name, _, _) in TOOLS.items():
        print(f"  [{key}] {name}")
    print("  [0] Exit")
    print("=" * 55)


def run_tool(choice):
    name, rel_path, needs_sudo = TOOLS[choice]
    script_path = os.path.join(BASE_DIR, rel_path)

    if not os.path.exists(script_path):
        print(f"[!] Tool not found: {script_path}")
        return

    extra_args = input(f"[*] Enter arguments for {name} (or press Enter for none): ").strip()
    cmd = (["sudo"] if needs_sudo else []) + [sys.executable, script_path]
    if extra_args:
        cmd.extend(extra_args.split())

    print(f"\n[*] Running: {' '.join(cmd)}\n" + "-" * 55)
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print("\n[!] Execution stopped by user.")
    print("-" * 55)


def main():
    while True:
        print_banner()
        choice = input("Select a tool [0-10]: ").strip()
        if choice == "0":
            print("Bye!")
            break
        elif choice in TOOLS:
            run_tool(choice)
        else:
            print("[!] Invalid choice. Please enter a number from 0 to 10.")


if __name__ == "__main__":
    main()
