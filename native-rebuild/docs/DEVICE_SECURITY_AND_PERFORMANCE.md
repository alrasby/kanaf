# Kanaf Android security and resource review

Reviewed on 3 December 2026. Scope includes the Android app source, merged
Google Play manifest, native library provenance, and an ARM64 scanner workload
on an Android emulator.

| Area | Evidence and residual risk |
| --- | --- |
| MainActivity and PlaybackService | Kanaf Android has no PlaybackService or media playback service. Compose-scoped work and disposed observers bound the Activity lifetime. File and folder scans now use interruptible dispatch and the application resolver. An external document provider may still delay an active I/O call. |
| Native scanner | The app-private scanner runs in a separate process. The last client disconnect now ends abandoned native work, and cancelled clients unbind promptly. Full ClamAV loading requires at least 1.5 GiB of available RAM and falls back with an incomplete-coverage status when memory is insufficient. The scanner and main app still share an Android UID, so process separation contains crashes rather than providing a privilege boundary. |
| Network and abuse | DNS uses HTTPS to configured resolvers with a bounded worker pool and queue, an outbound budget of 64 queries/second with a 128-query burst, and bounded response reads. Provider probes are interrupted when the tunnel closes. Local DNS statistics refresh only while the screen is resumed. |
| Permissions | The merged Play manifest uses an explicit permission and exported-component audit. Removed the optional WorkManager and profile installer diagnostic receivers from Play builds. Play uses Android's file picker. Direct builds request legacy storage read access only through Android 10. Package visibility is required for installed-app scanning. |
| Supply chain | ClamAV is pinned to the upstream 1.4.7 security release. YARA-X still uses 0.13.0, with rules compiled from bundled source and only the hash module imported in production. The public YARA-X advisories covering DEX-module use and untrusted rule deserialization do not establish exploitability of this app because it uses neither path. Keep tracking the dependency. |
| Data handling | Shared documents require a read grant. Scans and shared-link inspection are local. Signed release feeds, optional DNS, and explicit destination checks are the documented network paths. Report sharing is user-initiated. Static inspection cannot prove the absence of hidden behavior or vulnerabilities. |

The CI artifact contains process PSS and sampled heap/CPU for the exercised
workload. Emulated values do not measure a physical phone's battery draw or
prove the absence of native memory retention under sustained use.

## Run a private physical-device performance session

Install the **same signed APK** under review on an actual ARM64 phone.
Record its SHA-256 and Android version separately before measurement.

1. Connect owner-controlled Android phone with ADB enabled.
2. Run: KANAF_ADB_SERIAL=DEVICE bash tools/capture_android_perf.sh start
3. Open/close the app 20 times, scan apps and permitted Downloads, run DNS on/off,
   try Wi-Fi and cellular, and repeat in Arabic and English.
4. Run: KANAF_ADB_SERIAL=DEVICE bash tools/capture_android_perf.sh snapshot
5. After an ordinary 24-hour use period including idle, run:
   KANAF_ADB_SERIAL=DEVICE bash tools/capture_android_perf.sh finish

Each command records process PSS, native and Java heap, procstats, CPU use,
app battery estimates and frame stats under private local-only output folders.
No global battery statistics are reset; no report is uploaded. Retest on at
least two different ARM64 phones, including a device with 16KiB pages if
possible. Use Android Studio Memory Profiler and Perfetto for heap retaining
paths and thread leaks; one meminfo sample cannot prove no leak.
Review DoH-only VPN route/packet leakage separately with physical capture.

For Kanaf Preview, set `KANAF_PROFILE_PACKAGE=kanaf.nabdhserv.net.preview` in
the same capture command. Compare an idle sample, in-scan peak, and post-scan
sample after repetitions. Use identical devices and workloads for comparisons.

Upstream advisories:
https://blog.clamav.net/2026/11/clamav-155-147-security-patch-release.html?m=0
https://github.com/VirusTotal/yara-x/security/advisories/GHSA-2v6w-4pgp-3529
https://github.com/VirusTotal/yara-x/security/advisories/GHSA-2jx3-ff3v-j7jj

Android references:
https://developer.android.com/topic/performance/measuring-performance
https://developer.android.com/tools/dumpsys
https://developer.android.com/topic/performance/memory/guide/service-bindings
