import hashlib
import os
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from signed_feed import create_feed, verify_feed
from update_regional_domains import eligible, hostname, publish


class RegionalPublisherTest(TestCase):
    def test_dns_publisher_keeps_base_and_replaces_previous_overlay(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {
            "KANAF_PUBLISHER_PASSPHRASE": "disposable-test-password"
        }):
            root = Path(directory)
            key = root / "encrypted.pem"
            pub = root / "public.pem"
            run(["openssl", "genpkey", "-algorithm", "RSA", "-aes-256-cbc",
                 "-pass", "env:KANAF_PUBLISHER_PASSPHRASE", "-out", str(key)],
                check=True, capture_output=True)
            run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub),
                 "-passin", "env:KANAF_PUBLISHER_PASSPHRASE"], check=True)
            baseline = root / "base.txt"
            baseline.write_bytes(b"existing.example\n")
            signed = root / "domains.zip"
            create_feed(baseline, key, 1, signed, domains=True,
                        passphrase_env="KANAF_PUBLISHER_PASSPHRASE")
            report = {"accepted": {"lookalike.example": {"target_country": "OM"}}}
            self.assertTrue(publish(report, root, pub, key))
            self.assertFalse(publish(report, root, pub, key))
            with ZipFile(signed) as archive:
                self.assertEqual(archive.read("signatures.tsv"), b"existing.example\nlookalike.example\n")
            self.assertTrue(publish({"accepted": {}}, root, pub, key))
            self.assertEqual(verify_feed(signed, pub, domains=True),
                             (3, hashlib.sha256(b"existing.example\n").hexdigest()))

    def test_whole_domains_only_and_public_suffix_protection(self):
        self.assertEqual(hostname("lookalike.example/login"), "")
        self.assertEqual(hostname("HTTPS://lookalike.example"), "")
        self.assertEqual(hostname("faß.example"), "")
        self.assertEqual(hostname("xn--fa-hia.example"), "xn--fa-hia.example")
        self.assertFalse(eligible("sub.bankmuscat.com", set()))
        self.assertFalse(eligible("pages.dev", {"pages.dev"}))
        self.assertFalse(eligible("example.ck", {"*.ck"}))
        self.assertTrue(eligible("lookalike.example", set()))

class ActiveDatabaseTest(TestCase):
    revision = "a" * 40

    def feed(self, manifest, shards, *, ref=None, budget=None):
        import json
        from contextlib import ExitStack
        from update_regional_domains import DATABASE_DIR, DATABASE_RAW, DATABASE_REF, active_database

        root = f"{DATABASE_RAW}/{self.revision}/{DATABASE_DIR}"
        snapshot = ref if ref is not None else {
            "ref": "refs/heads/master", "object": {"type": "commit", "sha": self.revision}
        }
        responses = {
            DATABASE_REF: json.dumps(snapshot).encode("ascii"),
            f"{root}/{DATABASE_DIR}.manifest.txt": manifest.encode("ascii"),
            **{f"{root}/{name}": value for name, value in shards.items()},
        }
        calls = []

        def download(url, maximum):
            calls.append((url, maximum))
            data = responses[url]
            if isinstance(data, Exception):
                raise data
            if not data or len(data) > maximum:
                raise ValueError("Source payload outside size bounds")
            return data

        self.calls = calls
        with ExitStack() as stack:
            stack.enter_context(patch("update_regional_domains.download", side_effect=download))
            if budget is not None:
                stack.enter_context(patch("update_regional_domains.DATABASE_MAX", budget))
            return active_database()

    def test_duplicate_manifest_fetches_each_pinned_shard_once(self):
        parts = {"phishing-domains-ACTIVE1.txt": b"first.example\n",
                 "phishing-domains-ACTIVE2.txt": b"second.example\nfirst.example\n"}
        manifest = "phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n"
        self.assertEqual(self.feed(manifest, parts), {"first.example", "second.example"})
        self.assertEqual(len(self.calls), 4)
        self.assertTrue(all(self.revision in url for url, _ in self.calls[1:]))

    def test_rejects_gap_before_fetch(self):
        with self.assertRaises(ValueError):
            self.feed("phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE3.txt\n", {})
        self.assertEqual(len(self.calls), 2)

    def test_rejects_traversal_and_non_text(self):
        for name in ("../phishing-domains-ACTIVE1.txt", "phishing-domains-ACTIVE1.adblock", "https://example.invalid/feed.txt"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.feed(name + "\n", {})
            self.assertEqual(len(self.calls), 2)

    def test_rejects_invalid_ref_before_fetch(self):
        for ref in (
            {"ref": "refs/heads/other", "object": {"type": "commit", "sha": self.revision}},
            {"ref": "refs/heads/master", "object": {"type": "tag", "sha": self.revision}},
            {"ref": "refs/heads/master", "object": {"type": "commit", "sha": "../bad"}},
        ):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                self.feed("phishing-domains-ACTIVE1.txt\n", {}, ref=ref)
            self.assertEqual(len(self.calls), 1)

    def test_missing_shard_propagates_http_failure(self):
        from urllib.error import HTTPError
        with self.assertRaises(HTTPError):
            self.feed("phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n", {
                "phishing-domains-ACTIVE1.txt": b"first.example\n",
                "phishing-domains-ACTIVE2.txt": HTTPError("https://example.invalid", 404, "Not Found", {}, None),
            })

    def test_aggregate_bound(self):
        with self.assertRaises(ValueError):
            self.feed("phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n", {
                "phishing-domains-ACTIVE1.txt": b"first.example\n",
                "phishing-domains-ACTIVE2.txt": b"second.example\n",
            }, budget=20)
        self.assertEqual(self.calls[-1][1], 6)

    def test_rejects_empty_or_invalid_shard(self):
        with self.assertRaises(ValueError):
            self.feed("phishing-domains-ACTIVE1.txt\n", {
                "phishing-domains-ACTIVE1.txt": b"<html>not a feed</html>",
            })

    def test_empty_manifest_fails_closed(self):
        with self.assertRaises(ValueError):
            self.feed("", {})

