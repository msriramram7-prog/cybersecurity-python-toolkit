# Cybersecurity Python Toolkit

A collection of **10 lightweight, zero-dependency Python CLI tools** built for reconnaissance, log analysis, host integrity monitoring, password auditing, network packet inspection, SSL/TLS analysis, web directory scanning, and ARP spoofing detection.

---

## Tools Overview

| Tool | Path | Category | Description |
| :--- | :--- | :--- | :--- |
| **Argus Mini** | `argus_mini/argus.py` | Recon | HTTP security header analyzer and multi-threaded port scanner |
| **LogWatch** | `logwatch/logwatch.py` | Log Analysis | SSH `auth.log` analyzer for detecting repeated failed logins and brute-force attempts with JSON alert export |
| **FIM Guard** | `fim_guard/fim_guard.py` | Host Security | File integrity monitor using SHA-256 hash baselines and live watch mode to detect added, modified, or deleted files |
| **Port Scout** | `port_scout/port_scout.py` | Recon | Fast multi-threaded TCP port scanner with service banner grabbing |
| **Sub Recon** | `sub_recon/sub_recon.py` | Recon | Wordlist-based DNS subdomain enumerator with JSON output |
| **Hash Scout** | `hash_scout/hash_scout.py` | Password Security | Hash identifier and dictionary cracker supporting MD5, SHA-1, SHA-256, and SHA-512 |
| **Net Watch** | `net_watch/net_watch.py` | Network Security | Lightweight raw packet sniffer and traffic analyzer supporting TCP, UDP, and ICMP filtering |
| **SSL Check** | `ssl_check/ssl_check.py` | Web/Crypto Security | Lightweight SSL/TLS certificate, expiry date, issuer, TLS version, and cipher suite analyzer |
| **Dir Scout** | `dir_scout/dir_scout.py` | Web Recon | Multi-threaded web directory and file scanner with custom wordlist support |
| **ARP Watch** | `arp_watch/arp_watch.py` | Network Defense | Linux ARP table viewer and duplicate MAC / spoofing detector with live watch mode |

---

## Requirements

* **Python 3.x** (uses only the Python Standard Library — no external `pip` packages required)
* Linux (Kali/Ubuntu) recommended for `net_watch` (raw sockets require `sudo`) and `arp_watch` (reads `/proc/net/arp`)

---

## Quick Start (Master Menu)

Launch all 10 tools from a single interactive menu:
```bash
python3 toolkit.py
```

---

## Usage Examples

### 1. Argus Mini (`argus_mini/argus.py`)
Check HTTP security headers and scan common ports.
```bash
python3 argus_mini/argus.py
```

### 2. LogWatch (`logwatch/logwatch.py`)
Parse SSH auth logs to detect brute-force attempts and export JSON alerts.
```bash
python3 logwatch/logwatch.py
```

### 3. FIM Guard (`fim_guard/fim_guard.py`)
Create a SHA-256 baseline and monitor files for unauthorized changes.
```bash
python3 fim_guard/fim_guard.py
```

### 4. Port Scout (`port_scout/port_scout.py`)
Scan open TCP ports and grab service banners.
```bash
python3 port_scout/port_scout.py
```

### 5. Sub Recon (`sub_recon/sub_recon.py`)
Enumerate subdomains for a target domain using a wordlist.
```bash
python3 sub_recon/sub_recon.py
```

### 6. Hash Scout (`hash_scout/hash_scout.py`)
Identify hash algorithms and test passwords using a dictionary wordlist.
```bash
python3 hash_scout/hash_scout.py
```

### 7. Net Watch (`net_watch/net_watch.py`)
Capture and inspect live IPv4 packets (requires root privileges).
```bash
sudo python3 net_watch/net_watch.py
```

### 8. SSL Check (`ssl_check/ssl_check.py`)
Analyze SSL/TLS certificates, expiry dates, TLS versions, and cipher suites.
```bash
python3 ssl_check/ssl_check.py -d github.com
```

### 9. Dir Scout (`dir_scout/dir_scout.py`)
Scan hidden web directories and files using default or custom wordlists.
```bash
python3 dir_scout/dir_scout.py -u [https://example.com](https://example.com)
```

### 10. ARP Watch (`arp_watch/arp_watch.py`)
Inspect the local ARP table and detect duplicate MAC addresses or spoofing attempts.
```bash
python3 arp_watch/arp_watch.py -w
```

---

## Disclaimer

This toolkit is intended strictly for **educational purposes, defensive security auditing, and authorized testing** on systems you own or have explicit permission to test.

---

## Author

**Sriram M**  
GitHub: [msriramram7-prog](https://github.com/msriramram7-prog)
