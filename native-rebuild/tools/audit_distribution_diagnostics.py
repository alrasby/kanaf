#!/usr/bin/env python3
"""Keep standardized antivirus QA fixtures out of the distribution APK."""
import sys
import zipfile
from pathlib import Path

DEBUG_ONLY = {
    "assets/kanaf_test.hdb",
    "assets/kanaf_test.ndb",
    "assets/kanaf_test.yar",
    "assets/signatures.tsv",
}
DISTRIBUTION_CONTROLS = {"assets/kanaf_health.ndb", "assets/kanaf_health.yar"}
STANDARD_SAMPLE_TEXT = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"

with zipfile.ZipFile(Path(sys.argv[1])) as apk:
    entries = set(apk.namelist())
    if entries & DEBUG_ONLY or not DISTRIBUTION_CONTROLS <= entries:
        raise SystemExit("Incorrect diagnostic asset set in distribution APK")
    dex = [name for name in entries if name.startswith("classes") and name.endswith(".dex")]
    if not dex or any(STANDARD_SAMPLE_TEXT in apk.read(name) for name in dex):
        raise SystemExit("Distribution code contains the standardized QA test sample")
print("Distribution APK packages only the local scanner diagnostic controls.")
