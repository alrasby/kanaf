#!/usr/bin/env python3
"""Build a corroborated regional overlay and publish it through Kanaf's signed DNS channel."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen
from zipfile import ZipFile

from regional_domain_candidates import SUFFIXES
from signed_feed import DNS_LABEL, check_domains, create_feed, verify_feed

DESTROY_ACTIVE = "https://raw.githubusercontent.com/PhishDestroy/destroylist/main/rootlist/active_root_domains.txt"
DATABASE_REF = "https://api.github.com/repos/Phishing-Database/Phishing.Database/git/ref/heads/master"
DATABASE_RAW = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database"
DATABASE_DIR = "phishing-domains-ACTIVE"
DATABASE_MAX = 32 * 1024 * 1024
INTEL_SEARCH = "https://api.destroy.tools/v1/intel/search"
PUBLIC_SUFFIXES = "https://publicsuffix.org/list/public_suffix_list.dat"

# Exact provider brand labels linked to known target markets. Global brands do not imply a country.
BRANDS = {
    "oman post": "OM", "royal oman police": "OM", "bank muscat": "OM",
    "emirates post": "AE", "dubai police": "AE", "emirates nbd": "AE", "etisalat": "AE",
    "saudi post": "SA", "absher": "SA", "al rajhi bank": "SA",
    "qatar post": "QA", "qatar national bank": "QA",
    "bahrain post": "BH", "benefitpay": "BH",
    "kuwait post": "KW", "kuwait finance house": "KW",
    "egypt post": "EG", "jordan post": "JO", "barid al maghrib": "MA",
    "la poste tunisienne": "TN",
}
# Never add known legitimate service domains, or hosts underneath them, automatically.
OFFICIAL_DOMAINS = frozenset("""
omanpost.om rop.gov.om bankmuscat.com emiratespost.ae dubaipolice.gov.ae emiratesnbd.com
etisalat.ae eand.ae splonline.com.sa absher.sa alrajhibank.com.sa qatarpost.qa qnb.com
bahrainpost.gov.bh benefit.bh kfh.com egyptpost.org jordanpost.com.jo poste.ma poste.tn
""".split())


def download(url: str, maximum: int) -> bytes:
    request = Request(url, headers={"User-Agent": "Kanaf regional phishing feed/1.0"})
    with urlopen(request, timeout=20) as response:
        target = urlsplit(response.geturl())
        if target.scheme != "https" or target.netloc != urlsplit(url).netloc:
            raise ValueError("Unexpected source redirect")
        data = response.read(maximum + 1)
    if not data or len(data) > maximum:
        raise ValueError("Source payload outside size bounds")
    return data


def hostname(value: str) -> str:
    # Indicator feeds provide ASCII DNS names, including A-labels for IDNs.
    if not isinstance(value, str) or not value.isascii() or not 4 <= len(value) <= 253:
        return ""
    host = value.rstrip(".").lower().encode("ascii")
    labels = host.split(b".")
    if len(labels) < 2 or len(host) > 253 or not re.search(rb"[a-z]", labels[-1]):
        return ""
    return host.decode("ascii") if all(DNS_LABEL.fullmatch(label) for label in labels) else ""


def hosts(data: bytes) -> set[str]:
    return {host for row in data.decode("utf-8-sig").splitlines() if (host := hostname(row.strip()))}


def active_database() -> set[str]:
    # The upstream replaced its single active file with a manifest and numbered
    # text shards. Pin every fetch to one current commit to prevent mixed days.
    ref = json.loads(download(DATABASE_REF, 64 * 1024))
    if not isinstance(ref, dict) or ref.get("ref") != "refs/heads/master":
        raise ValueError("Unexpected phishing database ref")
    obj = ref.get("object")
    revision = obj.get("sha") if isinstance(obj, dict) and obj.get("type") == "commit" else None
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Unexpected phishing database revision")
    root = f"{DATABASE_RAW}/{revision}/{DATABASE_DIR}"
    manifest = download(f"{root}/{DATABASE_DIR}.manifest.txt", 4096).decode("ascii")
    rows = manifest.splitlines()
    if not rows or len(rows) > 64:
        raise ValueError("Unexpected phishing database manifest size")
    # Upstream can repeat the same shard in its manifest; download it once.
    parts: dict[int, str] = {}
    for row in rows:
        match = re.fullmatch(r"phishing-domains-ACTIVE([1-9][0-9]?)\.txt", row)
        if not match:
            raise ValueError("Unexpected phishing database shard name")
        parts[int(match[1])] = row
    if len(parts) > 32 or sorted(parts) != list(range(1, len(parts) + 1)):
        raise ValueError("Incomplete phishing database shard sequence")
    remaining = DATABASE_MAX
    result: set[str] = set()
    for index in sorted(parts):
        if remaining <= 0:
            raise ValueError("Phishing database exceeds aggregate size bound")
        data = download(f"{root}/{parts[index]}", remaining)
        remaining -= len(data)
        shard = hosts(data)
        if not shard:
            raise ValueError("Phishing database shard contains no valid domains")
        result.update(shard)
    return result


def suffix_rules(data: bytes) -> set[str]:
    rules = set()
    for line in data.decode("utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("//"):
            rules.add(line.encode("idna").decode("ascii"))
    if len(rules) < 1000:
        raise ValueError("Public Suffix List is incomplete")
    return rules


def eligible(host: str, rules: set[str]) -> bool:
    if any(host == name or host.endswith("." + name) for name in OFFICIAL_DOMAINS):
        return False
    tail = host.partition(".")[2]
    return host not in rules and ("*." + tail not in rules or "!" + host in rules)


def discover() -> dict:
    destroy = hosts(download(DESTROY_ACTIVE, 16 * 1024 * 1024))
    database = active_database()
    rules = suffix_rules(download(PUBLIC_SUFFIXES, 2 * 1024 * 1024))
    if len(destroy) < 1000 or len(database) < 1000:
        raise ValueError("Active sources are incomplete")
    corroborated = {host for host in destroy & database if eligible(host, rules)}
    suffixes = set(SUFFIXES.read_text(encoding="ascii").splitlines())
    accepted = {
        host: {"suffix": host.rsplit(".", 1)[1]}
        for host in corroborated if host.rsplit(".", 1)[1] in suffixes
    }
    review: dict[str, dict] = {}
    for brand, country in BRANDS.items():
        query = urlencode({"q": f'"{brand}"', "limit": 10})
        results = json.loads(download(f"{INTEL_SEARCH}?{query}", 256 * 1024))["results"]
        if not isinstance(results, list) or len(results) > 10:
            raise ValueError("Unexpected intelligence search response")
        for item in results:
            host = hostname(item.get("domain"))
            if not host or not eligible(host, rules) or item.get("site_status") != "alive":
                continue
            evidence = {"target_brand": brand, "target_country": country}
            labelled = (item.get("brand") or "").strip().casefold() == brand
            if labelled and host in corroborated:
                accepted[host] = evidence
                review.pop(host, None)
            elif host not in accepted:
                review[host] = {**evidence, "exact_brand_label": labelled,
                                "corroborated": host in corroborated}
    return {"accepted": accepted, "review": review}


def publish(report: dict, channel: Path, public: Path, private: Path) -> bool:
    current = channel / "domains.zip"
    version, digest = verify_feed(current, public, domains=True)
    with ZipFile(current) as archive:
        previous = set(archive.read("signatures.tsv").decode("ascii").splitlines())
    state_file = channel / "regional-overlay.json"
    if state_file.exists():
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if state["payload_sha256"] != digest:
            raise ValueError("The live signed database changed outside the regional publisher")
        previous_overlay = set(state["hosts"])
        if not previous_overlay <= previous:
            raise ValueError("Regional overlay contains domains absent from the signed database")
    else:
        previous_overlay = set()

    base = previous - previous_overlay
    accepted = set(report["accepted"])
    if any(hostname(host) != host for host in accepted) or len(accepted) > 2500:
        raise ValueError("Unexpected regional overlay")
    overlay = accepted - base
    merged = base | overlay
    if merged == previous:
        return False
    payload = "".join(host + "\n" for host in sorted(merged)).encode("ascii")
    check_domains(payload)

    from tempfile import TemporaryDirectory
    with TemporaryDirectory(prefix="kanaf-regional-publish-") as tmp:
        database = Path(tmp) / "domains.txt"
        archive = Path(tmp) / "domains.zip"
        database.write_bytes(payload)
        create_feed(database, private, version + 1, archive, domains=True,
                    passphrase_env="KANAF_PUBLISHER_PASSPHRASE")
        verify_feed(archive, public, domains=True)
        current.write_bytes(archive.read_bytes())
    state_file.write_text(json.dumps({
        "payload_sha256": hashlib.sha256(payload).hexdigest(), "hosts": sorted(overlay),
    }, indent=2) + "\n", encoding="utf-8")
    return True


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--report", type=Path, required=True)
    cli.add_argument("--channel", type=Path)
    cli.add_argument("--public-key", type=Path)
    cli.add_argument("--private-key", type=Path)
    args = cli.parse_args()
    if args.channel is None:
        result = discover()
        args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        sources = result["accepted"]
        print(f"Eligible exact hosts: {len(sources)}; brand/region confirmed: "
              f"{sum('target_brand' in entry for entry in sources.values())}; "
              f"further review: {len(result['review'])}.")
    elif args.public_key and args.private_key and os.environ.get("KANAF_PUBLISHER_PASSPHRASE"):
        result = json.loads(args.report.read_text(encoding="utf-8"))
        print("Signed regional feed changed." if publish(
            result, args.channel, args.public_key, args.private_key
        ) else "The signed regional feed is unchanged.")
    else:
        cli.error("Publishing requires the pinned public key, encrypted key and passphrase")


if __name__ == "__main__":
    main()
