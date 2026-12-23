#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import stat
import time
from datetime import datetime

CHUNK_SIZE = 65536

def sha256_file(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()

def scan_directory(target_dir):
    snapshot = {}
    for root, _, files in os.walk(target_dir):
        for name in sorted(files):
            full_path = os.path.join(root, name)
            rel_path = os.path.relpath(full_path, target_dir)
            try:
                st = os.stat(full_path)
                snapshot[rel_path] = {
                    "sha256": sha256_file(full_path),
                    "size": st.st_size,
                    "mode": oct(stat.S_IMODE(st.st_mode)),
                }
            except (PermissionError, FileNotFoundError):
                continue
    return snapshot

def init_baseline(target_dir, baseline_file):
    data = {
        "created_at": datetime.now().isoformat(),
        "target_dir": os.path.abspath(target_dir),
        "files": scan_directory(target_dir),
    }
    with open(baseline_file, "w") as f:
        json.dump(data, f, indent=4)
    print(f"[+] Baseline created: {baseline_file} ({len(data['files'])} files tracked)")

def compare_snapshots(baseline_files, current_files):
    added = []
    deleted = []
    modified = []

    for path, meta in current_files.items():
        if path not in baseline_files:
            added.append({"file": path, "new_sha256": meta["sha256"], "mode": meta["mode"]})
        else:
            old = baseline_files[path]
            changes = []
            if meta["sha256"] != old["sha256"]:
                changes.append("CONTENT/HASH")
            if meta["size"] != old["size"]:
                changes.append(f"SIZE ({old['size']} -> {meta['size']})")
            if meta["mode"] != old["mode"]:
                changes.append(f"PERMS ({old['mode']} -> {meta['mode']})")
            if changes:
                modified.append({"file": path, "changes": changes})

    for path in baseline_files:
        if path not in current_files:
            deleted.append({"file": path})

    return added, deleted, modified

def run_check(target_dir, baseline_file, quiet_ok=False):
    if not os.path.exists(baseline_file):
        print(f"[!] Baseline not found: {baseline_file}. Run 'init' first.")
        return False

    with open(baseline_file, "r") as f:
        baseline = json.load(f)

    current_files = scan_directory(target_dir)
    added, deleted, modified = compare_snapshots(baseline["files"], current_files)

    has_alert = bool(added or deleted or modified)
    if not has_alert:
        if not quiet_ok:
            print(f"[OK] {datetime.now().strftime('%H:%M:%S')} - Integrity verified. No changes detected.")
        return False

    print(f"\n[!!!] INTEGRITY ALERT at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} [!!!]")
    for item in modified:
        print(f"  [MODIFIED] {item['file']} -> {', '.join(item['changes'])}")
    for item in added:
        print(f"  [ADDED]    {item['file']} (mode: {item['mode']})")
    for item in deleted:
        print(f"  [DELETED]  {item['file']}")
    return True

def watch_directory(target_dir, baseline_file, interval):
    print(f"[*] Watching '{target_dir}' every {interval}s... (Press Ctrl+C to stop)")
    try:
        while True:
            run_check(target_dir, baseline_file, quiet_ok=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[*] Stopped monitoring.")

def main():
    parser = argparse.ArgumentParser(description="FIM Guard - File Integrity Monitor")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser("init", help="Create clean baseline snapshot")
    p_init.add_argument("-d", "--dir", default="target_dir", help="Directory to monitor")
    p_init.add_argument("-b", "--baseline", default="baseline.json", help="Baseline JSON path")

    p_check = subparsers.add_parser("check", help="One-time integrity check against baseline")
    p_check.add_argument("-d", "--dir", default="target_dir", help="Directory to monitor")
    p_check.add_argument("-b", "--baseline", default="baseline.json", help="Baseline JSON path")

    p_watch = subparsers.add_parser("watch", help="Continuous real-time monitoring")
    p_watch.add_argument("-d", "--dir", default="target_dir", help="Directory to monitor")
    p_watch.add_argument("-b", "--baseline", default="baseline.json", help="Baseline JSON path")
    p_watch.add_argument("-i", "--interval", type=int, default=3, help="Scan interval in seconds")

    args = parser.parse_args()

    if args.command == "init":
        init_baseline(args.dir, args.baseline)
    elif args.command == "check":
        run_check(args.dir, args.baseline)
    elif args.command == "watch":
        watch_directory(args.dir, args.baseline, args.interval)

if __name__ == "__main__":
    main()
