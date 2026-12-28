#!/usr/bin/env python3
import argparse
import socket
import ssl
import sys
from datetime import datetime, timezone


def check_ssl(hostname, port=443, timeout=5):
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                cipher = ssock.cipher()
                return cert, tls_version, cipher
    except socket.gaierror:
        print(f"[!] Error: Could not resolve hostname '{hostname}'")
        sys.exit(1)
    except ssl.SSLCertVerificationError as e:
        print(f"[!] SSL Verification Failed: {e}")
        sys.exit(1)
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        print(f"[!] Connection Error: {e}")
        sys.exit(1)


def parse_dn(dn_tuple):
    info = {}
    for item in dn_tuple:
        for key, value in item:
            info[key] = value
    return info


def main():
    parser = argparse.ArgumentParser(
        description="SSL Check - Lightweight SSL/TLS Certificate & Expiry Analyzer"
    )
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g., github.com)")
    parser.add_argument("-p", "--port", type=int, default=443, help="Target port (default: 443)")
    args = parser.parse_args()

    domain = args.domain.replace("https://", "").replace("http://", "").split("/")[0]
    print(f"[*] Checking SSL/TLS certificate for {domain}:{args.port} ...")
    print("-" * 60)

    cert, tls_version, cipher = check_ssl(domain, args.port)

    subject = parse_dn(cert.get("subject", ()))
    issuer = parse_dn(cert.get("issuer", ()))

    not_before_str = cert.get("notBefore")
    not_after_str = cert.get("notAfter")

    not_before = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    days_left = (not_after - now).days

    print(f"Domain      : {subject.get('commonName', 'N/A')}")
    print(f"Issuer      : {issuer.get('organizationName', 'N/A')} ({issuer.get('commonName', 'N/A')})")
    print(f"TLS Version : {tls_version}")
    print(f"Cipher      : {cipher[0]} ({cipher[2]} bits)")
    print(f"Valid From  : {not_before.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"Expires On  : {not_after.strftime('%Y-%m-%d %H:%M:%S UTC')}")

    if days_left < 0:
        print(f"Status      : [EXPIRED] ({abs(days_left)} days ago)")
    elif days_left <= 30:
        print(f"Status      : [WARNING] Expiring soon ({days_left} days left)")
    else:
        print(f"Status      : [OK] Valid ({days_left} days left)")

    print("-" * 60)


if __name__ == "__main__":
    main()
