# Kanaf Google Play policy review

Reviewed on 3 December 2026 for Android application ID `kanaf.nabdhserv.net`.
The Kanaf 1.0 review bundle is for internal validation. Play Console approval
and acceptance on physical devices are pending.

## What the Play build implements

| Area | Build evidence and remaining requirement |
| --- | --- |
| Target SDK and native packaging | API 36, minSdk 26, ARM64 native engines. CI validates the AAB and its 16 KiB alignment setting. Verify runtime on a 16 KiB physical device. |
| Installed-app visibility | `QUERY_ALL_PACKAGES` supports on-device inspection of accessible APKs. The app shows a separate disclosure before the first broad user-initiated scan. Monitoring remains opt-in. Google requires a declaration explaining why launcher-only visibility does not cover this core feature. |
| Shared files | Play removes both `MANAGE_EXTERNAL_STORAGE` and `READ_EXTERNAL_STORAGE`. Users choose files or folders through Android's document picker. Automatic scans from Home cover accessible installed-app APKs. |
| VPN and foreground service | Play uses Cloudflare's security-only DoH endpoint and publisher-signed threat domains. The compiled Play configuration disables cross-app advertising filters. Submit the VpnService and `specialUse` foreground service declarations with a video showing in-app and Quick Settings consent, the notification and how to stop filtering. |
| Foreground device scan | Declare the `dataSync` type for user-requested local file processing. The private service shows an ongoing notification with a Stop action and holds a time-bounded partial wake lock. The scan does not upload files. Capture the start, screen-off continuation and stop behavior for the Play declaration. |
| Updates | Hash and hostname lists are downloaded over HTTPS and verified with the publisher key. Downloaded updates are data. Native engine binaries are supplied through an app release. |
| App identity and uploading | CI signs the review AAB with the separate Play upload key and verifies its public certificate. Google Play App Signing signs Play-delivered APKs. If the publisher wants direct APKs under this ID to update Play installations, enroll the already pinned app-signing identity through Google's supported encrypted import at first setup. |
| Security classification and efficacy | Samsung App Protection previously classified an older test APK. Repeat the check on the exact signed release. Test native-engine recovery, detection coverage, false positives, battery and network changes on physical ARM64 phones. |
| Licenses | Review the obligations for ClamAV and its redistributed official CVDs, YARA-X, research rules and signed data. Provide notices and any applicable corresponding source before distributing. |

Official policies on package visibility, scoped storage, VPN and foreground
services are linked below.

- [Target API requirement](https://developer.android.com/google/play/requirements/target-sdk)
- [16 KiB native compatibility](https://developer.android.com/guide/practices/page-sizes)
- [Broad package visibility](https://support.google.com/googleplay/android-developer/answer/10158779)
- [All-files access](https://support.google.com/googleplay/android-developer/answer/10467955)
- [VpnService policy](https://support.google.com/googleplay/android-developer/answer/12564964)
- [Device and Network Abuse and foreground services](https://support.google.com/googleplay/android-developer/answer/16559646)
- [Play App Signing](https://developer.android.com/studio/publish/app-signing)

## Stable signatures for direct preview installs

The Play application uses `kanaf.nabdhserv.net`. Play App Signing maintains
the identity of APKs delivered from Play, including the testing tracks. The
upload key signs the AAB accepted by Play.

Sideloaded previews use the separate package `kanaf.nabdhserv.net.preview`.
The development APK is signed with the build worker's debug certificate.
For updates on top of a previous stable preview, use the
`kanaf-preview-permanent-signed-apk` artifact with an increasing version code.

Create a dedicated preview key on a publisher-controlled interactive machine
(or private Codespace with JDK) once using
`KANAF_SIGNER_PRIVATE_DIR="$HOME/kanaf-preview-signing" bash native-rebuild/tools/create_owner_signing_key.sh preview`.
Retain an encrypted owner backup. Add `KANAF_PREVIEW_KEYSTORE_BASE64` and
`KANAF_PREVIEW_PASSWORD` as secrets in the restricted environment
`kanaf-preview-signing`. Set its `KANAF_PREVIEW_CERT_SHA256` environment
variable to the public certificate fingerprint reported by keytool. Select
`sign_stable_preview` for the first verified build. To sign previews
automatically on this branch, enable the repository Actions variable
`KANAF_ENABLE_STABLE_PREVIEW=true` after the verified run succeeds.

Android requires a matching signing identity for an in-place update. A
development preview with a different debug certificate cannot be updated in
place by the first permanently signed preview. Preserve needed data before
migrating an existing preview installation.

## Data safety review

Use the actual signed Play build and applicable policies to submit the
questionnaire. The following describes data flows visible in the source.

| Feature | Data flow to document |
| --- | --- |
| APK, file and folder scans | APKs, selected files, labels, SHA-256 values and package-signing comparisons are processed on the phone. Sharing a report is initiated by the user. |
| Optional DNS VPN | Permitted DNS requests go to the Cloudflare security resolver over HTTPS. Cloudflare may process queried hostnames and the connecting IP. Optional diagnostics are RAM-only and cleared when disabled or the session ends. |
| Optional destination check | When the user chooses to check a link destination, contacted web servers can receive the URL and connecting IP. Document redirect requests as part of the feature. |
| Shared-link inspection | Links shared to Kanaf are checked locally upon receipt. DNS reputation and destination checks require a separate user action. |
| Threat-list downloads | The HTTPS host receives a request and the connection IP. Update requests do not send scan files or installed-app inventories. |
| Vault and settings | Encrypted vault copies, settings and app-permission baselines are held locally. Users can delete vault contents and clear the app's data. |

The Play build links to the public Android privacy policy in Settings. Use
this same URL in Play Console. [Kanaf for Android privacy policy](https://github.com/alrasby/kanaf/blob/409446c7777d1f4449d80385eafe20d139b80b8c/docs/KANAF_ANDROID_PRIVACY.md) Review the sending and
transient processing exceptions in the Data safety guidance before making
any declaration. [Data safety guidance](https://support.google.com/googleplay/android-developer/answer/10787469)

## Release checks

1. Use the same physical phone that previously interrupted the scan and a
   lower-memory ARM64 phone. Capture the APK/build revision, scope and report
   after a large inventory scan, screen-off and resume, and cancellation.
   Verify DNS consent and disconnect, IPv4 and IPv6, and battery use. Verify
   a signed feed refresh and repeat link inspection offline with the stored feed.
2. Complete the applicable declarations in Play Console and submit the signed
   AAB to testing. For a newly created personal developer account that falls
   under the testing requirement, Google requires 12 testers opted in for
   14 continuous days before applying for production access.
3. Confirm the package and signing certificate of the actual Play-delivered
   APK. Retain the reviewed artifact hashes. Production access remains a
   Google review decision.

[Testing requirements for new personal accounts](https://support.google.com/googleplay/android-developer/answer/14151465)

## Product priorities

- Preserve a completed-scan summary that shows what each engine inspected,
  skipped or could not read. Make the retry action available from that result.
- Show the date and coverage of each signed database and the reason when it is
  stale or unavailable. Refresh the phishing feed with verified sources suited
  to users in the regions the app serves.
- Add a local export for concise detection evidence, including the detected
  rule and relevant file digest. Keep uploading or sharing that report an
  explicit user action.
