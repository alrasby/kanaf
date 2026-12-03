#!/usr/bin/env python3
"""Compare active phishing sources offline and export regional hostnames for review.

Inputs are the hostname-only active outputs of PhishDestroy and
Phishing.Database at reviewed revisions. The result is a review queue. Review
ownership and scope before signing any hostname into the Kanaf DNS feed.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from signed_feed import DNS_LABEL, check_domains

SOURCES = (
    "https://github.com/PhishDestroy/destroylist/blob/main/rootlist/active_root_domains.txt",
    "https://github.com/Phishing-Database/Phishing.Database/blob/master/phishing-domains-ACTIVE.txt",
)
SUFFIXES = Path(__file__).resolve().parents[1] / "app/src/main/assets/regional_domain_suffixes.txt"


def regional_hosts(source: Path, suffixes: set[bytes]) -> set[bytes]:
    hosts = set()
    with source.open(encoding="utf-8-sig") as rows:
        for row in rows:
            name = row.strip().rstrip(".").lower()
            try:
                host = name.encode("idna")
            except UnicodeError:
                continue
            labels = host.split(b".")
            if len(labels) < 2 or labels[-1] not in suffixes or len(host) > 253:
                continue
            if all(DNS_LABEL.fullmatch(label) for label in labels):
                hosts.add(host)
    return hosts


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__, epilog="Sources: " + " · ".join(SOURCES))
    cli.add_argument("--phishdestroy", required=True, type=Path)
    cli.add_argument("--phishing-database", required=True, type=Path)
    cli.add_argument("--output", required=True, type=Path)
    args = cli.parse_args()
    suffixes = set(SUFFIXES.read_bytes().splitlines())
    common = regional_hosts(args.phishdestroy, suffixes) & regional_hosts(args.phishing_database, suffixes)
    payload = b"".join(host + b"\n" for host in sorted(common))
    if payload:
        check_domains(payload)
    with args.output.open("xb") as output:
        output.write(payload)
    print(f"{len(common)} exact hostname matches for publisher review.")


if __name__ == "__main__":
    main()
