# Kanaf production-source and physical-device acceptance decisions

Prepared 16 November 2026. None of these sources are pre-approved as an
effective production antivirus feed merely because they can be downloaded.

## 1. Rights-cleared YARA subset

Candidate: https://github.com/Neo23x0/signature-base
Upstream default license is Detection Rule License (DRL) 1.1:
https://github.com/Neo23x0/signature-base/blob/master/LICENSE
It permits modification and redistribution, but mandates rule author
attribution both in distributed rules AND detection outputs; individual
rule metadata may specify stricter or different terms.

Publisher acceptance checklist:
- Pin the exact upstream Git commit and record the raw rule SHA-256.
- Review each selected rule license and its author/source metadata.
- Exclude any rule without sufficient permission or whose dependencies
  cannot be built by the pinned YARA-X runtime.
- Compile against the actual YARA-X 0.13.0 ARM64 engine and validate
  independent benign/APK test sets. An EICAR match is NOT a malware
  effectiveness result.
- Implement author attribution in the app result display before enabling
  rules subject to DRL.
- Sign the published rule bundle, review false positives, version and
  rollback-protect it. Do NOT silently label every ad domain as malware.

## 2. ClamAV and mobile memory

Official engine: https://github.com/Cisco-Talos/clamav (GPLv2 software;
publisher must review source-distribution obligations for its Android app).
Official databases and freshclam:
https://docs.clamav.net/manual/Signatures.html
Private mirrors: https://docs.clamav.net/appendix/CvdPrivateMirror.html

The currently bundled Android bridge accepts a limited pinned
production_clamav.hsb, NOT a full standard CVD database. The complete
CVD format can include many rule types and ClamAV's full-size standard
database commonly requires multiple GiB of memory. Never replace the
bridge with a full database or unpack random unsigned bytecode on device
without first proving license, resource and security viability.
Confirm official signature redistribution rights separately from the
engine's GPLv2 license; do not assume one automatically governs the other.

## 3. APK threat AI: training is not sufficient

University of New Brunswick's CCCS-CIC-AndMal-2020 source:
https://www.unb.ca/cic/datasets/andmal2020.html
The dataset states redistribution is permitted with required citations.
However, many features are dynamic observations (API/network/battery/logcat)
requiring a running app. Kanaf's present on-device Android APK scanner
primarily extracts ZIP/DEX/manifest structure. Training on unavailable
features would make the reported accuracy meaningless at inference time.

Before adopting weights, align the training and inference feature schemas,
obtain a legally usable independent external holdout (not synthetic tests),
deduplicate package-family and near-identical variants, split by time and
publisher to reduce leakage, report per-family recall, false positives,
ROC-AUC and calibration, and measure model latency/RAM/battery on ARM64.
Document corpus dates, sample hashes, labels, licenses and provenance.
No weights may pass release validation without independent evidence.

## 4. Physical-device acceptance: preserve exact signed bytes

Firebase Test Lab: https://firebase.google.com/docs/test-lab
Supports real physical Android devices, gcloud/CI integration and
instrumentation. Current documented physical instrumentation cap is
45 minutes: https://firebase.google.com/docs/test-lab/android/instrumentation-test
It cannot alone replace a real 24-hour sustained battery test.

AWS Device Farm: https://docs.aws.amazon.com/devicefarm/latest/developerguide/
Offers real devices but AWS docs say it re-signs Android apps and devices
do not have cellular carriers. If a provider changes the APK signing
certificate or bytes, its result MUST NOT claim validation of the original
release SHA-256. Hardware QA of the original signed APK and real
Wi-Fi-to-cellular handoff remains necessary.

## 5. Owner-controlled private signing key (not stored in Git)

Create the app-signing identity on the publisher's machine, outside the repo.
These commands work from `native-rebuild` in Bash, including Git Bash on
Windows with JDK 17's `keytool` on PATH.

```sh
KANAF_SIGNER_PRIVATE_DIR="$HOME/kanaf-app-signing" \
  bash tools/create_owner_signing_key.sh direct-app
keytool -exportcert -rfc -alias kanaf-direct-app \
  -keystore "$HOME/kanaf-app-signing/kanaf-direct-app.p12" \
  -file "$HOME/kanaf-app-signing/kanaf-app-signing-public.pem"
```

Use this owner-controlled app-signing key to sign direct-distribution APKs.
During the first Play App Signing enrollment, choose to supply this same
app-signing key through Google's encrypted import process. Create a separate
`play-upload` key with the same script to authenticate Play uploads. The APK
installed by Play is signed by Play with the imported app-signing key.
Retain the key file and password with the publisher. The public certificate
can be shared.

For subsequent releases retain `kanaf.nabdhserv.net`, retain the app-signing
certificate and increase `versionCode`. The owner's public certificate is
pinned in `rules/publisher/kanaf-app-signing-public.pem`. The direct build
checks the keystore before building and verifies the resulting APK signer.
When supplied, `KANAF_APP_SIGNING_CERT_SHA256` must match that certificate. Test update identity with `verify-update OLD.apk
NEW.apk` and compare the actual Play-delivered and direct APKs via
`verify-channel-identity DIRECT.apk PLAY-DELIVERED.apk` in
`tools/build_approved_release.sh`. Public debug APKs with different package
names or certificates require a separate initial installation.

Google documentation:
https://developer.android.com/studio/publish/app-signing

## Owner-device signing test

The Android workflow packages an unsigned, non-debug `Kanaf Owner Test` APK
for ARM64 with package `kanaf.nabdhserv.net`, version code 3, and the two
publisher feed URLs. Use the workflow artifact's `OWNER-SHA256SUMS.txt`
to confirm the unsigned download. On the owner's machine, use Git Bash:

```sh
bash tools/sign_owner_candidate.sh /path/to/Kanaf-Owner-Candidate-arm64-unsigned.apk EXPECTED_SHA256
```

The local signer uses the Android SDK's verified apksigner JAR and prompts
for the owner keystore password. It saves the signed APK only after its
signer matches the pinned public certificate. The change from `com.kanaf.alrasby` to `kanaf.nabdhserv.net` requires a
separate initial installation. Subsequent releases can update this package
when the app-signing certificate matches and the version code increases. An approved
release that follows this candidate should use version code 4 or higher.

For automation on a trusted publisher-controlled runner, point
`KANAF_OWNER_KEYSTORE_FILE` to the retained PKCS12 and
`KANAF_OWNER_PASSWORD_FILE` to a short-lived file provided by the runner's
local secret manager. The signing wrapper then runs without a prompt.
The unsigned input digest and pinned output certificate are still verified.
Public builds supply only the unsigned candidate and its digest.
This owner test is available before the complete Release/Play approvals.

The existing GitHub Actions workflow also supports the manual
`sign_owner_candidate` option after Android tests pass. The repository owner
must provision the `kanaf-android-signing` deployment environment, restrict
it to the reviewed release branch, configure required approval where available,
and populate its `KANAF_ANDROID_KEYSTORE_BASE64` and
`KANAF_ANDROID_KEYSTORE_PASSWORD` secrets through GitHub Settings. The signing
job uses the existing key, verifies the APK against the committed public
certificate, and uploads only the signed candidate and its checksum. App
release approval and Google Play enrollment are separate steps.

## Play upload signing from GitHub on Windows

Run the following in Git Bash. The publisher workstation needs OpenSSL, which
is already present in the Git Bash setup used for the feed key.

```bash
bash native-rebuild/tools/create_play_upload_key.sh
```

Keep the encrypted upload PKCS12 and its password. In repository Settings,
create the environment `kanaf-play-signing` and restrict deployments to
`fix/official-clamav-android-stability`. Use required reviewers if available.

- Environment secret `KANAF_PLAY_UPLOAD_KEYSTORE_BASE64` contains the Base64
  of `$HOME/kanaf-play-upload/kanaf-play-upload.p12`. Copy directly to the
  clipboard with `base64 -w 0 "$HOME/kanaf-play-upload/kanaf-play-upload.p12" | clip.exe`.
- Environment secret `KANAF_PLAY_UPLOAD_PASSWORD` contains the upload password.
- Environment variable `KANAF_PLAY_UPLOAD_CERT_SHA256` contains the public
  fingerprint from `$HOME/kanaf-play-upload/kanaf-play-upload.sha256`.

Use the manual `sign_play_bundle` option in the Kanaf Android workflow.
After CI succeeds, the signing job checks the AAB digest and verifies the
resulting upload certificate. GitHub provides Java for the signing job.
Register the public upload certificate where Play Console requests it. Keep
the permanent Android app-signing key separate and use Play App Signing
enrollment for the certificate that signs Play-delivered APKs. This workflow
produces a signed review AAB. Publication remains subject to release QA and
Play review.

## 6. Final gates that cannot be self-certified

- No source rule admission until licensing, false positives, compat,
  upstream hash and output attribution have been reviewed.
- No AI claims until the independent holdout and matching runtime feature
  extractor can be reproduced; do not rely on in-sample accuracy.
- No signed Release without publisher key and independent QA.
- No 24-hour battery or exact signed-byte VPN claim from a short cloud test.
- A retained Draft PR and successful CI are NOT product certification.
