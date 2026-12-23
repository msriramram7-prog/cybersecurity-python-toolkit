# Cybersecurity Python Toolkit

A collection of hands-on CLI security tools built in Python covering Recon, Log Analysis, and Host Security.

## Tools Included

### 1. Argus Mini (`argus_mini/argus.py`)
Multi-threaded HTTP security header analyzer and port scanner.
- **Usage:** `./argus.py -u https://example.com -H 127.0.0.1 -p 20-100,443,8080 -o report.json`

### 2. LogWatch (`logwatch/logwatch.py`)
SSH authentication log analyzer and brute-force attack detector using regex.
- **Usage:** `./logwatch.py -f auth.log -t 3 -o alerts.json`

### 3. FIM Guard (`fim_guard/fim_guard.py`)
SHA-256 File Integrity Monitor with baseline snapshotting, diff detection, and live watch mode.
- **Usage:**
  - `./fim_guard.py init -d target_dir -b baseline.json`
  - `./fim_guard.py check -d target_dir -b baseline.json`
  - `./fim_guard.py watch -d target_dir -b baseline.json -i 3`
