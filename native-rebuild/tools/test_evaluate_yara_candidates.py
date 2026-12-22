import hashlib
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
import tempfile
import unittest

from evaluate_yara_candidates import ENGINE_VERSION, evaluate


class YaraCandidateComparisonTest(unittest.TestCase):
    def test_paired_evaluation_separates_new_hits_overlap_and_unreadable_samples(self):
        try:
            runtime = version("yara-x")
        except PackageNotFoundError:
            self.skipTest("Pinned YARA-X runtime is unavailable")
        if runtime != ENGINE_VERSION:
            self.skipTest("Pinned YARA-X version is unavailable")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate, baseline, manifest = (root / name for name in ("candidate.yar", "baseline.yar", "corpus.tsv"))
            candidate.write_text('rule Candidate { strings: $tag = "candidate-fixture" condition: $tag }')
            baseline.write_text('rule Baseline { strings: $tag = "baseline-fixture" condition: $tag }')
            fixtures = [
                (b"candidate-fixture", "malicious"),
                (b"candidate-fixture baseline-fixture", "malicious"),
                (b"baseline-fixture", "malicious"),
                (b"benign candidate-fixture", "benign"),
                (b"plain fixture", "benign"),
            ]
            rows = ["sha256\tlabel", f"{'a' * 64}\tmalicious"]
            for data, label in fixtures:
                digest = hashlib.sha256(data).hexdigest()
                (root / f"{digest}.apk").write_bytes(data)
                rows.append(f"{digest}\t{label}")
            manifest.write_text("\n".join(rows) + "\n")

            report = evaluate(candidate, manifest, root, baseline)
            counts = report["baseline_comparison"]["raw_apk_paired_counts"]
            self.assertEqual(counts["malicious"], dict(candidate_only=1, baseline_only=1,
                             both_matched=1, neither_matched=0, incomplete=1))
            self.assertEqual(counts["benign"], dict(candidate_only=1, baseline_only=0,
                             both_matched=0, neither_matched=1, incomplete=0))
            self.assertEqual(report["raw_apk_counts"]["malicious"], dict(matched=2, unmatched=1, incomplete=1))
            self.assertNotIn("baseline_comparison", evaluate(candidate, manifest, root))
