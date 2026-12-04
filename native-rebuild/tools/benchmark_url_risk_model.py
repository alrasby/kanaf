#!/usr/bin/env python3
"""Compare fixed URL-pilot weights with a verified domain feed, offline."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import urllib.parse
import zipfile

from signed_feed import verify_feed
from train_url_risk_model import COLUMNS, lexical_features

# Manually selected public homepages, kept outside training and calibration.
# These controls cover regional service categories, not all regional traffic.
REGIONAL_CONTROLS = (
    "https://gov.om/", "https://cbo.gov.om/", "https://www.bankmuscat.com/",
    "https://www.my.gov.sa/", "https://www.sama.gov.sa/", "https://www.alrajhibank.com.sa/",
    "https://u.ae/", "https://www.centralbank.ae/", "https://www.emiratesnbd.com/",
    "https://www.gov.bh/", "https://www.cbb.gov.bh/",
    "https://www.e.gov.kw/", "https://www.cbk.gov.kw/",
    "https://hukoomi.gov.qa/", "https://www.qcb.gov.qa/",
    "https://portal.jordan.gov.jo/", "https://www.cbj.gov.jo/",
    "https://www.cbe.org.eg/", "https://www.bkam.ma/",
)
REGIONAL_SUFFIXES = {"om", "sa", "ae", "bh", "kw", "qa", "jo", "eg", "ma",
                     "dz", "tn", "iq", "lb", "ps", "ly", "sd", "sy", "ye",
                     "mr", "so", "dj", "km"}


def domain_match(host, domains):
    host = host.rstrip(".").lower()
    if len(host) > 253 or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-." for c in host):
        return False
    while "." in host:
        if host in domains:
            return True
        host = host.split(".", 1)[1]
    return False


def evidence(urls, domains, bias, weights):
    # Collapse URL variants from the same host. An alert on any observed URL
    # counts as an alert for that host, while feed lookups are hostname-only.
    hosts = {}
    for url in set(urls):
        try:
            parts = urllib.parse.urlsplit(url)
            host = (parts.hostname or "").rstrip(".").lower()
        except ValueError:
            continue
        if parts.scheme not in {"http", "https"} or not host:
            continue
        vector = lexical_features(url)
        score = None
        if vector is not None:
            logit = bias + sum(weight * feature for weight, feature in zip(weights, vector))
            score = 1 / (1 + math.exp(-max(-40, min(40, logit))))
        baseline, previous_score = hosts.get(host, (domain_match(host, domains), None))
        if previous_score is not None:
            score = previous_score if score is None else max(previous_score, score)
        hosts[host] = baseline, score
    return hosts


def compare(hosts, threshold):
    baseline = sum(match for match, _ in hosts.values())
    extra = sum(not match and score is not None and score >= threshold
                for match, score in hosts.values())
    return {
        "hosts": len(hosts),
        "hosts_scored": sum(score is not None for _, score in hosts.values()),
        "signed_feed_alerts": baseline,
        "model_additional_alerts": extra,
        "combined_alerts": baseline + extra,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--training-dir", type=Path, required=True)
    parser.add_argument("--phishing-urls", type=Path, required=True)
    parser.add_argument("--signed-domains", type=Path, required=True)
    parser.add_argument("--publisher-key", type=Path, required=True)
    args = parser.parse_args()
    if args.phishing_urls.stat().st_size > 5_000_000:
        parser.error("phishing snapshot exceeds 5 MB")
    version, feed_sha = verify_feed(args.signed_domains, args.publisher_key, domains=True)
    with zipfile.ZipFile(args.signed_domains) as archive:
        domains = set(archive.read("signatures.tsv").decode("ascii").splitlines())
    model = (args.training_dir / "url_risk_model.txt").read_bytes()
    magic, columns, model_version, bias, *weights = model.decode("ascii").splitlines()
    if magic != "KanafURLML-1" or int(columns) != COLUMNS or len(weights) != COLUMNS:
        parser.error("unexpected URL pilot format")
    metrics = json.loads((args.training_dir / "evaluation.json").read_text(encoding="utf-8"))
    if metrics["model_version"] != model_version:
        parser.error("model version differs from the training report")
    threshold = float(metrics["threshold_selected_on_validation"])
    if not math.isfinite(threshold) or not 0 < threshold < 1:
        parser.error("invalid validation threshold")
    dataset = args.phishing_urls.read_bytes()
    values = float(bias), list(map(float, weights))
    phishing = evidence(dataset.decode("utf-8-sig").splitlines(), domains, *values)
    if not phishing:
        parser.error("no phishing hosts available for comparison")
    regional = {host: result for host, result in phishing.items()
                if host.rsplit(".", 1)[-1] in REGIONAL_SUFFIXES}
    benign = evidence(REGIONAL_CONTROLS, domains, *values)
    print(json.dumps({
        "threshold_from_training_validation": threshold,
        "model_sha256": hashlib.sha256(model).hexdigest(),
        "phishing_snapshot_sha256": hashlib.sha256(dataset).hexdigest(),
        "signed_feed_version": version,
        "signed_feed_sha256": feed_sha,
        "phishing_snapshot": compare(phishing, threshold),
        "phishing_with_regional_country_suffix": compare(regional, threshold),
        "regional_public_homepage_controls": compare(benign, threshold),
    }, indent=2))


if __name__ == "__main__":
    main()
