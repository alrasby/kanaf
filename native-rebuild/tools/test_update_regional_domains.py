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
