#!/usr/bin/env python3
"""Scan benchmark export files for accidental credential or raw IPv4 leaks without printing matched values."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


PATTERNS = {
    "ipv4": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "query_token": re.compile(rb"(?:token|auth|key|code|secret)=[A-Za-z0-9_-]{12,}", re.I),
    "authorization": re.compile(rb"(?:authorization\s*:|bearer\s+[A-Za-z0-9_.-]{16,})", re.I),
    "proxy_credentials": re.compile(rb'"(?:password|username|uuid|subscriptionUrl)"\s*:', re.I),
    "proxy_uri": re.compile(rb"\b(?:socks5?|http|https)://[^/\s:@]+:[^/\s@]+@", re.I),
}


def scan_bytes(data: bytes) -> dict[str, int]:
    return {name: len(pattern.findall(data)) for name, pattern in PATTERNS.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--fail-on-match", action="store_true", help="Exit non-zero if any pattern matches")
    args = parser.parse_args()
    total_hits = 0
    for path in args.files:
        counts = scan_bytes(path.read_bytes())
        total_hits += sum(counts.values())
        print(f"{path.name} {json.dumps(counts, sort_keys=True)}")
    return 1 if args.fail_on_match and total_hits > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
