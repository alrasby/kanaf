# Open detection sources for Kanaf

Kanaf's normal Android scan runs locally using file hashes, ClamAV and YARA-X.
The next source should earn its place by finding additional threats with
acceptable false alarms, processing time, and memory use on Android.

| Source | Use in Kanaf | Verification before use |
| --- | --- | --- |
| Cisco Talos ClamAV | Existing local engine and verified official database. `clamd`, `freshclam`, `ajilach/clamav-rest`, and `EclipseFdn/clamav-rest` are candidates for a separately hosted scan service. | Verify rights for each distribution channel. Measure time to first result, memory, and low-memory fallback before an Android upgrade. A server pilot needs an isolated worker and explicit opt-in. |
| VirusTotal YARA-X | Existing local content engine. Evaluate an engine upgrade and rule-source changes independently. | Compile each pack against the shipped runtime and validate the actual Android scan path. |
| ESET and ReversingLabs | Existing sources. Use licensed Android file hashes and analyze candidate rules for DEX or APK content. | Keep the pinned commit, source digest and notices. Count a file hash once across engines. |
| Gen Digital (AVG/Avast), Neo23x0, Sophos YaraML, ditekSHen, Google Cloud Threat Intelligence, Trellix, Malpedia and YARA Forge | Candidate YARA rule sources or indexes. Evaluate Android-relevant subsets. Avast `yaramod` and `yarang` may help inspect or manage rules in development. | Review the exact file and upstream rights, rule dependencies, attribution in detection output and overlap. Give derived packs credit for the original source. |
| Elastic protections artifacts | Evaluate applicability and rights for individual artifacts before intake. | Review redistribution, notices, and any hosted-service limits for the intended use. |
| Hypatia and LoveLaceAV | Reference designs for low-overhead file hashing and targeted rescans. | Benchmark against Kanaf's exact index at expected database sizes. Any future probabilistic filter may rule out non-members, with positive results confirmed against exact records. Review AGPL obligations before importing code. |
| LibreAV | Reference for offline permission and intent features. | Use independent labeled data and calibrated results. Permission combinations are explanatory signals in an app review. |
| Quark-Engine, MobSF and CAPE Sandbox | Quark and MobSF are candidates for lab corroboration of suspicious APKs; CAPE is a sandboxing reference for supported sample types. | Keep analysis in isolated workers. Measure tool coverage for Android before relying on any verdict. Extracted APK entries require their own evaluation and Android support. |
| Sanesecurity, fangfrisch and Linux Malware Detect | Candidates for a separate server-side evaluation lane. `fangfrisch` manages feeds and Sanesecurity rules mainly target server workloads. | Confirm each feed's rights, coverage and clean-file error rate for the proposed distribution. |
| MalwareBazaar, ThreatFox, URLhaus, YARAify, SSLBL and Feodo Tracker | Evaluate hashes or network indicators by type; prioritize an offline signed APK hash feed and DNS-relevant domains. | Verify current terms, access, retention, redistribution rights and quota. Keep C2, phishing, malware infrastructure and advertising labels distinct. |
| Google Safe Browsing, Google Web Risk, OpenPhish, PhishTank, AlienVault OTX, AbuseIPDB and Hybrid Analysis | Compare for domain reputation or lab enrichment. IP reputation requires different evidence than an APK detection. | Verify eligibility and privacy policy for each integration; external lookups may disclose URLs, hashes, or IPs. |
| VirusTotal Public API and Kaspersky OpenTIP | Candidate analyst lookup tools under their applicable service terms. | Verify permitted app and lookup usage before enabling a production dependency. |
| AVG/Avast, Kaspersky, Antiy, Tencent, Qihoo 360, Huorong, Rising and Jiangmin | Review SDK, OEM and publication options if applicable. The published reports and indicators can be evaluated under their specific terms. | Require vendor terms for shipping SDKs, signatures, or provider-branded verdicts. |
| Bitdefender, Sophos, ESET, Avira, Trellix, IKARUS, K7, Varist, SentinelOne and OPSWAT OEM offerings | Commercial integrations to evaluate if an agreement fits a free app. | Confirm Android support, redistribution, data handling, costs at scale, and expected incremental detection. |
| Wazuh, Suricata, Sigma, Velociraptor, OSSEC, Lynis and rkhunter | Optional tools for operating or monitoring a future test lab or scan backend. | Evaluate relevance to server events, privacy, and operating cost. |
| ClamTk, ClamWin and Kapitano | Interface and scan-workflow references for desktop use. | Keep the Android workflow tailored to scoped storage and device resource limits. |

## Measure the detection gain before enabling a source

1. Pin the source revision, individual files and license notices. Track whether the rule matches a full APK hash, raw byte content, an extracted entry or a network indicator.
2. Use `evaluate_yara_candidates.py --baseline` on the same local, labeled APK corpus to count added hits, duplicate hits, added false alarms and incomplete paired checks. Run a cross-engine validation against ClamAV before attributing extra coverage to Kanaf.
3. Measure cold start, warm scans, maximum memory, battery use and screen-off completion using the release runtime on a physical device. A matched diagnostic fixture verifies integration; independent benign and malicious APK labels are needed for a coverage claim.
4. Keep candidate admission and rollout reversible with versioned signed packages and a publisher follow-up release when a rule generates false alerts.

## If the publisher chooses a hybrid service

Keep local scanning available and pilot opt-in hash lookup separately from uploads. The app should identify the destination and the data involved in each action. Give the deep-scan service an isolated worker, authenticated short-lived requests, strict upload and archive limits, bounded scan time and concurrency, and verifiable retention and cleanup. Record errors and timeouts as incomplete scans. Keep ClamAV's daemon port private. Have the publisher confirm data retention, disclosures and cost before testing with user files.
