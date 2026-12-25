#!/usr/bin/env python3
import argparse
import hashlib
import sys

HASH_MAP = {
    32: ("md5", hashlib.md5),
    40: ("sha1", hashlib.sha1),
    64: ("sha256", hashlib.sha256),
    128: ("sha512", hashlib.sha512),
}

DEFAULT_WORDLIST = [
    "password", "123456", "admin", "qwerty", "letmein", "welcome",
    "monkey", "dragon", "master", "football", "shadow", "kali",
    "cyber", "secret", "password123", "root", "toor", "test123"
]


def identify_hash(target_hash):
    clean = target_hash.strip().lower()
    if not all(c in "0123456789abcdef" for c in clean):
        return None, None
    return HASH_MAP.get(len(clean), (None, None))


def load_wordlist(path):
    if not path:
        return DEFAULT_WORDLIST
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] Wordlist file not found: {path}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Hash Scout - Hash Identifier & Dictionary Cracker"
    )
    parser.add_argument("-H", "--hash", required=True, help="Target hash string")
    parser.add_argument("-w", "--wordlist", help="Path to custom wordlist file")
    parser.add_argument("-t", "--type", help="Hash algorithm (md5, sha1, sha256, sha512)")
    args = parser.parse_args()

    target = args.hash.strip().lower()
    algo_name = args.type.lower() if args.type else None

    if algo_name:
        hash_fn = getattr(hashlib, algo_name, None)
        if not hash_fn:
            print(f"[!] Unsupported algorithm: {algo_name}")
            sys.exit(1)
    else:
        algo_name, hash_fn = identify_hash(target)
        if not algo_name:
            print("[!] Could not identify hash type. Use -t (md5/sha1/sha256/sha512).")
            sys.exit(1)

    words = load_wordlist(args.wordlist)
    print(f"[*] Target Hash : {target}")
    print(f"[*] Detected    : {algo_name.upper()}")
    print(f"[*] Wordlist    : {len(words)} words")
    print("-" * 60)

    for word in words:
        digest = hash_fn(word.encode("utf-8")).hexdigest()
        if digest == target:
            print(f"[CRACKED] {target} -> {word}")
            return

    print("[-] Password not found in wordlist.")


if __name__ == "__main__":
    main()
