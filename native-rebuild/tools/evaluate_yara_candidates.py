#!/usr/bin/env python3
"""Measure reviewed YARA candidates on a local, labeled APK corpus."""
import argparse
import csv
import hashlib
import io
import json
import re
from importlib.metadata import version
from pathlib import Path

ENGINE_VERSION = "0.13.0"
MAX_APK_BYTES = 64 * 1024 * 1024


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def evaluate(rules, manifest, directory, baseline=None):
    import yara_x

    if version("yara-x") != ENGINE_VERSION:
        raise ValueError(f"Expected yara-x=={ENGINE_VERSION}")
    rule_bytes = rules.read_bytes()
    manifest_bytes = manifest.read_bytes()
    rows = csv.DictReader(io.StringIO(manifest_bytes.decode("utf-8")), delimiter="\t", strict=True)
    if rows.fieldnames != ["sha256", "label"]:
        raise ValueError("Expected TSV columns sha256 and label")
    def make_scanner(source):
        scanner = yara_x.Scanner(yara_x.compile(source.decode("utf-8")))
        scanner.set_timeout(10)
        return scanner

    def scan(scanner, data):
        try:
            return sorted({rule.identifier for rule in scanner.scan(data).matching_rules})
        except (yara_x.ScanError, yara_x.TimeoutError):
            return None

    candidate_scanner = make_scanner(rule_bytes)
    baseline_bytes = baseline.read_bytes() if baseline is not None else None
    baseline_scanner = make_scanner(baseline_bytes) if baseline_bytes is not None else None
    counts = {label: dict(matched=0, unmatched=0, incomplete=0)
              for label in ("benign", "malicious")}
    paired = {label: dict(candidate_only=0, baseline_only=0, both_matched=0, neither_matched=0, incomplete=0)
              for label in counts}
    matches = {}
    seen = set()
    for row in rows:
        digest, label = row["sha256"], row["label"]
        if (None in row or label not in counts or
                not re.fullmatch(r"[a-f0-9]{64}", digest or "") or digest in seen):
            raise ValueError(f"Invalid or duplicate sample at manifest line {rows.line_num}")
        seen.add(digest)
        group = counts[label]
        try:
            with (directory / f"{digest}.apk").open("rb") as sample:
                data = sample.read(MAX_APK_BYTES + 1)
            if len(data) > MAX_APK_BYTES or sha256(data) != digest:
                raise ValueError("Sample size or digest mismatch")
        except (OSError, ValueError):
            group["incomplete"] += 1
            paired[label]["incomplete"] += 1
            continue
        identifiers = scan(candidate_scanner, data)
        if identifiers is None:
            group["incomplete"] += 1
        else:
            group["matched" if identifiers else "unmatched"] += 1
        if identifiers:
            matches[digest] = identifiers
        if baseline_scanner is not None:
            original = scan(baseline_scanner, data)
            if original is None or identifiers is None:
                outcome = "incomplete"
            elif original and identifiers:
                outcome = "both_matched"
            elif original:
                outcome = "baseline_only"
            elif identifiers:
                outcome = "candidate_only"
            else:
                outcome = "neither_matched"
            paired[label][outcome] += 1

    report = {
        "engine": ENGINE_VERSION,
        "rules_sha256": sha256(rule_bytes),
        "manifest_sha256": sha256(manifest_bytes),
        "raw_apk_counts": counts,
        "matched_identifiers": matches,
        "both_labels_measured": all(group["matched"] + group["unmatched"] for group in counts.values()),
    }
    if baseline_bytes is not None:
        report["baseline_comparison"] = {
            "baseline_sha256": sha256(baseline_bytes),
            "raw_apk_paired_counts": paired,
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("rules", "manifest", "directory"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--baseline", type=Path, help="Compare a candidate pack against an existing YARA pack")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.rules, args.manifest, args.directory, args.baseline), indent=2))


if __name__ == "__main__":
    main()
