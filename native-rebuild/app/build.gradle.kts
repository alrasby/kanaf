import groovy.json.JsonSlurper
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.PublicKey
import java.security.interfaces.RSAPublicKey
import java.security.cert.CertificateFactory
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.zip.ZipFile

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}
val playSecurityOnly = providers.gradleProperty("kanafPlayDnsSecurityOnly")
    .orNull?.also { require(it == "true" || it == "false") {
        "kanafPlayDnsSecurityOnly must be true or false"
    } } == "true"
val officialClamAssets = providers.gradleProperty("kanafOfficialClamAssets").orNull
    ?.let { project.file(it) }
val signatureAssets = providers.gradleProperty("kanafSignatureAssets").orNull
    ?.let { project.file(it) }
val nativeRuleManifest = JsonSlurper().parseText(providers.fileContents(
    layout.projectDirectory.file("src/main/assets/native_rules_provenance.json")
).asText.get()) as Map<*, *>
val nativeRuleDigests = nativeRuleManifest["assets"] as Map<*, *>
fun nativeRuleDigest(name: String, property: String): String {
    val expected = providers.gradleProperty(property).orNull
        ?: (nativeRuleDigests[name] as? String ?: error("Missing reviewed native rule digest: $name"))
    if (expected.isEmpty()) return expected
    require(expected.matches(Regex("[0-9a-f]{64}"))) { "Invalid reviewed native rule digest: $name" }
    val content = providers.fileContents(layout.projectDirectory.file("src/main/assets/$name")).asBytes.get()
    val actual = MessageDigest.getInstance("SHA-256").digest(content).joinToString("") { "%02x".format(it) }
    require(actual == expected) { "Native rule asset does not match its reviewed digest: $name" }
    return expected
}
val clamRuleDigest = nativeRuleDigest("production_clamav.hsb", "kanafNativeClamRuleSha256")
val yaraRuleDigest = nativeRuleDigest("production_yara.yar", "kanafNativeYaraRuleSha256")
val ownerCandidate = providers.gradleProperty("kanafOwnerCandidate").orNull == "true"
if (ownerCandidate) {
    require(officialClamAssets != null && signatureAssets != null &&
        (providers.gradleProperty("kanafSignatureMinVersion").orNull?.toLongOrNull() ?: 0L) > 0 &&
        !providers.gradleProperty("kanafSignaturePublicKeyBase64").orNull.isNullOrBlank() &&
        !providers.gradleProperty("kanafSignatureFeedHttpsUrl").orNull.isNullOrBlank() &&
        !providers.gradleProperty("kanafDomainFeedHttpsUrl").orNull.isNullOrBlank()) {
        "The owner candidate requires the official ClamAV assets and the signed publisher feeds."
    }
}
val officialClamFiles = listOf("main.cvd", "daily.cvd", "bytecode.cvd")
val officialClamDigests = officialClamAssets?.let { root ->
    officialClamFiles.map { name ->
        val file = root.resolve("official-clamav").resolve(name)
        require(file.isFile && file.length() in 512L..256L * 1024 * 1024) {
            "Missing or oversized official ClamAV asset: $name"
        }
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count == -1) break
                digest.update(buffer, 0, count)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.joinToString(",")
}.orEmpty()

android {
    namespace = "com.kanaf.alrasby"
    officialClamAssets?.let { sourceSets.getByName("main").assets.srcDir(it) }
    signatureAssets?.let { directory ->
        require(directory.resolve("production_signatures.zip").isFile) {
            "Missing signed signature bootstrap ZIP"
        }
        sourceSets.getByName("debug").assets.srcDir(directory)
        sourceSets.getByName("release").assets.srcDir(directory)
    }
    androidResources.noCompress += "cvd"
    compileSdk = 36
    ndkVersion = "27.2.12479018"
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    defaultConfig {
        buildConfigField("String", "KANAF_OFFICIAL_CLAM_DIGESTS", "\"$officialClamDigests\"")
        val revision = providers.environmentVariable("GITHUB_SHA").orNull.orEmpty()
            .takeIf { it.matches(Regex("[0-9a-f]{40}")) }?.take(7) ?: "local"
        buildConfigField("String", "KANAF_BUILD_REVISION", "\"$revision\"")
        manifestPlaceholders["kanafAppLabel"] = "Kanaf"
        applicationId = "kanaf.nabdhserv.net"
        minSdk = 26
        targetSdk = 36
        versionCode = providers.gradleProperty("kanafReleaseVersionCode").orNull?.toInt() ?: 1
        versionName = providers.gradleProperty("kanafReleaseVersionName").orNull ?: "1.0"
        // Community behavior is unchanged unless the explicit Play flag is passed.
        buildConfigField("boolean", "KANAF_PLAY_DNS_SECURITY_ONLY", "$playSecurityOnly")
        // The published FGS specialUse justification MUST match DNS behavior
        // in the exact compiled distribution, never the community defaults.
        manifestPlaceholders["kanafDnsServicePurpose"] = if (playSecurityOnly)
            "User-initiated DNS-only VPN for malware and phishing protection via encrypted HTTPS"
        else
            "User-initiated DNS-only VPN for optional local ad and tracking domain filtering"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Supply only a trusted PUBLIC key through an explicit release Gradle
        // property or CI configuration; no key = authenticated updates disabled.
        val publicKey = providers.gradleProperty("kanafSignaturePublicKeyBase64")
            .orNull.orEmpty()
        require(publicKey.matches(Regex("[A-Za-z0-9+/=]*"))) {
            "Invalid Base64 public-key configuration"
        }
        val minFeedVersion = providers.gradleProperty("kanafSignatureMinVersion")
            .orNull?.toLong() ?: 0L
        require(minFeedVersion >= 0L) { "Negative production signature feed floor" }
        require(publicKey.isBlank() || minFeedVersion > 0L) {
            "A production signing key requires a positive app-pinned minimum feed version"
        }
        buildConfigField("long", "KANAF_SIGNATURE_MIN_VERSION", "${minFeedVersion}L")
        buildConfigField("String", "KANAF_SIGNATURE_PUBLIC_KEY_BASE64", "\"$publicKey\"")
        val feedUrl = providers.gradleProperty("kanafSignatureFeedHttpsUrl")
            .orNull.orEmpty()
        require(feedUrl.isBlank() ||
            feedUrl.matches(Regex("https://[A-Za-z0-9.-]+(?::443)?/[A-Za-z0-9/_-]+\\.zip"))) {
            "Threat feed URL must be an HTTPS publisher ZIP without credentials or redirects"
        }
        buildConfigField("String", "KANAF_SIGNATURE_FEED_URL", "\"$feedUrl\"")
        val domainFeedUrl = providers.gradleProperty("kanafDomainFeedHttpsUrl").orNull.orEmpty()
        require(domainFeedUrl.isBlank() || (publicKey.isNotBlank() &&
            domainFeedUrl.matches(Regex("https://[A-Za-z0-9.-]+(?::443)?/[A-Za-z0-9/_-]+\\.zip")))) {
            "Domain updates require a pinned publisher key and HTTPS ZIP endpoint"
        }
        buildConfigField("String", "KANAF_DOMAIN_FEED_URL", "\"$domainFeedUrl\"")
        val modelKey = providers.gradleProperty("kanafModelPublicKeyBase64")
            .orNull.orEmpty()
        require(modelKey.matches(Regex("[A-Za-z0-9+/=]*"))) {
            "Invalid machine-learning signing public key"
        }
        buildConfigField("String", "KANAF_MODEL_PUBLIC_KEY_BASE64", "\"$modelKey\"")
        buildConfigField("String", "KANAF_NATIVE_CLAM_RULE_SHA256", "\"$clamRuleDigest\"")
        buildConfigField("String", "KANAF_NATIVE_YARA_RULE_SHA256", "\"$yaraRuleDigest\"")
        val urlModelKey = providers.gradleProperty("kanafUrlModelPublicKeyBase64")
            .orNull.orEmpty()
        require(urlModelKey.matches(Regex("[A-Za-z0-9+/=]*"))) {
            "Invalid URL model verification key"
        }
        val urlWeights = file("src/main/assets/url_risk_model.txt")
        val urlProof = file("src/main/assets/url_risk_model.sig")
        require(if (urlModelKey.isBlank()) !urlWeights.exists() && !urlProof.exists()
                else urlWeights.isFile && urlProof.isFile) {
            "Experimental URL AI requires signed weights and build-pinned key, or NONE."
        }
        buildConfigField("String", "KANAF_URL_MODEL_PUBLIC_KEY_BASE64", "\"$urlModelKey\"")
        val modelFile = file("src/main/assets/validated_model.txt")
        val modelSignature = file("src/main/assets/validated_model.sig")
        require(if (modelKey.isBlank()) !modelFile.exists() && !modelSignature.exists()
                else modelFile.isFile && modelSignature.isFile) {
            "Kanaf AI requires BOTH signed model assets and a build-pinned public key, or NONE."
        }
        // ARM64-only packaging for the experimental runtime CI. Normal APKs unchanged.
        if (providers.gradleProperty("kanafArm64Runtime").orNull == "true") {
            ndk { abiFilters += "arm64-v8a" }
        }
    }
    // Never release an unsigned package. Signing secrets are supplied only
    // through the publisher's secure local/CI environment, never Gradle files.
    signingConfigs {
        create("kanafPublisher") {
            val location = System.getenv("KANAF_RELEASE_KEYSTORE_FILE")
            if (!location.isNullOrBlank()) storeFile = file(location)
            storePassword = System.getenv("KANAF_RELEASE_STORE_PASSWORD")
            keyAlias = System.getenv("KANAF_RELEASE_KEY_ALIAS")
            keyPassword = System.getenv("KANAF_RELEASE_KEY_PASSWORD")
        }
    }
    buildTypes {
        getByName("debug") {
            if (officialClamAssets != null) {
                val crashDiagnostics = providers.gradleProperty("kanafCrashDiagnosticsTest").orNull == "true"
                val coverageTest = providers.gradleProperty("kanafCoverageTest").orNull == "true"
                val deviceScanTest = providers.gradleProperty("kanafDeviceScanTest").orNull == "true"
                val engineRecoveryTest = providers.gradleProperty("kanafEngineRecoveryTest").orNull == "true"
                val typographyTest = providers.gradleProperty("kanafTypographyTest").orNull == "true"
                val betaCandidate = providers.gradleProperty("kanafBetaCandidate").orNull == "true"
                val preinstallTest = providers.gradleProperty("kanafPreinstallTest").orNull == "true"
                val protectionTest = providers.gradleProperty("kanafProtectionTest").orNull == "true"
                val signedUpdatesTest = providers.gradleProperty("kanafSignedUpdatesTest").orNull == "true"
                applicationIdSuffix = when {
                    signedUpdatesTest -> ".beta.phishing"
                    protectionTest -> ".beta.protection"
                    preinstallTest -> ".beta.preinstall"
                    betaCandidate -> ".beta"
                    typographyTest -> ".fulltest.typography"
                    engineRecoveryTest -> ".fulltest.enginerecovery"
                    deviceScanTest -> ".fulltest.devicescan"
                    coverageTest -> ".fulltest.coverage"
                    crashDiagnostics -> ".fulltest.diagnostics"
                    else -> ".fulltest"
                }
                manifestPlaceholders["kanafAppLabel"] = when {
                    signedUpdatesTest -> "Kanaf Phishing Protection Beta"
                    protectionTest -> "Kanaf Protection Beta"
                    preinstallTest -> "Kanaf Beta"
                    betaCandidate -> "Kanaf Beta"
                    typographyTest -> "Kanaf UI Test"
                    engineRecoveryTest -> "Kanaf Engine Test"
                    deviceScanTest -> "Kanaf Scan Test"
                    coverageTest -> "Kanaf Coverage Test"
                    else -> "Kanaf Test"
                }
                versionNameSuffix = if (betaCandidate || preinstallTest || protectionTest || signedUpdatesTest) "-beta" else "-full-clamav-test"
            }
        }
        getByName("release") {
            signingConfig = signingConfigs.getByName("kanafPublisher")
        }
        if (ownerCandidate) {
            create("playPreview") {
                initWith(getByName("release"))
                signingConfig = signingConfigs.getByName("debug")
                applicationIdSuffix = ".preview"
                versionNameSuffix = "-preview"
                manifestPlaceholders["kanafAppLabel"] = "Kanaf Preview"
                matchingFallbacks += "release"
            }
            create("ownerCandidate") {
                initWith(getByName("release"))
                signingConfig = null
                manifestPlaceholders["kanafAppLabel"] = "Kanaf"
                matchingFallbacks += "release"
            }
        }
    }
    val distributionSources = listOf("release") + if (ownerCandidate) listOf("ownerCandidate", "playPreview") else emptyList()
    if (playSecurityOnly) {
        (distributionSources + "debug").forEach { source ->
            sourceSets.getByName(source).manifest.srcFile("src/playStore/AndroidManifest.xml")
        }
    }
    distributionSources.forEach { source ->
        sourceSets.getByName(source).java.srcDir("src/productionDiagnostics/java")
        sourceSets.getByName(source).assets.srcDir("src/productionDiagnostics/assets")
    }
    if (ownerCandidate) {
        listOf("ownerCandidate", "playPreview").forEach { variant ->
            sourceSets.getByName(variant).assets.srcDir(requireNotNull(signatureAssets))
        }
    }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
/**
 * A release fails CLOSED unless real publisher assets + independent review
 * exist. This does not issue a certification: a signed APK and device tests
 * must still pass the separate post-package check_release_readiness.py.
 *
 * Run: gradle :app:verifyKanafProductionInputs
 */
val verifyKanafProductionInputs = tasks.register("verifyKanafProductionInputs") {
    group = "verification"
    description = "Refuse production builds backed only by EICAR/debug or unsigned inputs"
    doLast {
        fun block(reason: String): Nothing =
            error("KANAF_PRODUCTION_RELEASE_BLOCKED: $reason")
        fun property(name: String): String =
            providers.gradleProperty(name).orNull.orEmpty().trim()
        // Explicit release identity prevents accidental Play distribution of
        // the feature-complete community ad-filtering variant.
        val distribution = property("kanafReleaseDistribution")
        if (distribution != "play" && distribution != "direct")
            block("release-distribution-must-be-explicit-play-or-direct")
        val playDnsMode = property("kanafPlayDnsSecurityOnly") == "true"
        if (distribution == "play" && !playDnsMode)
            block("play-distribution-requires-security-only-dns")
        if (distribution == "direct" && playDnsMode)
            block("direct-distribution-must-not-impersonate-play")
        val store = System.getenv("KANAF_RELEASE_KEYSTORE_FILE")?.let { file(it) }
        if (store?.isFile != true ||
            listOf("KANAF_RELEASE_STORE_PASSWORD", "KANAF_RELEASE_KEY_ALIAS",
                "KANAF_RELEASE_KEY_PASSWORD").any {
                    System.getenv(it).isNullOrBlank()
                }) {
            block("owner-controlled-release-keystore-unconfigured")
        }
        if (distribution == "direct") {
            val password = System.getenv("KANAF_RELEASE_STORE_PASSWORD").toCharArray()
            val ownerCertificate = try {
                KeyStore.getInstance(store, password)
                    .getCertificate(System.getenv("KANAF_RELEASE_KEY_ALIAS"))
            } catch (_: Exception) {
                block("direct-app-signing-keystore-unreadable")
            } finally {
                password.fill('\u0000')
            }
            val pinned = rootProject.file("rules/publisher/kanaf-app-signing-public.pem")
                .inputStream().use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
            if (ownerCertificate == null || !ownerCertificate.encoded.contentEquals(pinned.encoded)) {
                block("direct-app-signing-certificate-mismatch")
            }
        }
        if (officialClamAssets == null)
            block("missing-official-clamav-databases")
        if ((property("kanafReleaseVersionCode").toIntOrNull() ?: 0) !in 1..2_100_000_000 ||
            property("kanafReleaseVersionName").isBlank()) {
            block("missing-or-invalid-release-version")
        }
        fun sha(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it.toInt() and 255) }
        fun publisherKey(name: String): RSAPublicKey {
            val encoded = property(name)
            if (encoded.isBlank()) block("missing-publisher-key:$name")
            val key = runCatching {
                KeyFactory.getInstance("RSA").generatePublic(
                    X509EncodedKeySpec(
                        Base64.getDecoder().decode(encoded)
                    )
                ) as RSAPublicKey
            }.getOrNull() ?: block("invalid-publisher-key:$name")
            if (key.modulus.bitLength() < 2048) block("weak-publisher-key:$name")
            return key
        }
        fun verified(bytes: ByteArray, signature: ByteArray,
                     key: PublicKey, label: String) {
            val ok = runCatching {
                Signature.getInstance("SHA256withRSA").run {
                    initVerify(key)
                    update(bytes)
                    verify(signature)
                }
            }.getOrDefault(false)
            if (!ok) block("invalid-signature:$label")
        }
        val feedKey = publisherKey("kanafSignaturePublicKeyBase64")
        val modelKey = publisherKey("kanafModelPublicKeyBase64")
        val minVersion = property("kanafSignatureMinVersion").toLongOrNull()
            ?: block("missing-minimum-threat-feed-version")
        if (minVersion <= 0) block("invalid-minimum-threat-feed-version")
        if (property("kanafSignatureFeedHttpsUrl").isBlank()) {
            block("missing-production-HTTPS-feed")
        }
        val fileRoot = file("src/main/assets")
        val nativeFiles = listOf(
            Triple("production_clamav.hsb", "kanafNativeClamRuleSha256", 8 * 1024 * 1024),
            Triple("production_yara.yar", "kanafNativeYaraRuleSha256", 4 * 1024 * 1024)
        )
        val nativeHashes = nativeFiles.map { (name, key, max) ->
            val input = fileRoot.resolve(name)
            if (!input.isFile || input.length() !in 1L..max.toLong())
                block("missing-or-oversized-production-native-rule:$name")
            val digest = sha(input.readBytes())
            if (property(key) != digest) block("native-rule-digest-mismatch:$name")
            digest
        }
        val model = fileRoot.resolve("validated_model.txt")
        val signature = fileRoot.resolve("validated_model.sig")
        if (!model.isFile || model.length() !in 1L..4096L || !signature.isFile)
            block("missing-signed-production-malware-model")
        val modelBytes = model.readBytes()
        val modelSignature = runCatching {
            Base64.getDecoder().decode(signature.readText().trim())
        }.getOrNull() ?: block("invalid-production-malware-model-signature")
        verified(modelBytes, modelSignature, modelKey, "production-malware-model")
        val lines = modelBytes.toString(Charsets.US_ASCII).split("\n")
        if (lines.size != 18 || lines[0] != "KanafML-1" || lines[1] != "1" ||
            lines.last() != "" || lines[2].contains("fixture", true) ||
            lines[2].contains("synthetic", true) || lines[2].contains("pilot", true)) {
            block("production-model-format-or-provenance-invalid")
        }
        val feedFile = (signatureAssets ?: fileRoot).resolve("production_signatures.zip")
        if (!feedFile.isFile || feedFile.length() !in 1L..(32L * 1024 * 1024 + 16384))
            block("missing-or-oversized-signed-threat-feed")
        val database: ByteArray
        val manifest: String
        ZipFile(feedFile).use { archive ->
            val entries = archive.entries().asSequence().toList()
            if (entries.map { it.name }.toSet() !=
                setOf("signatures.tsv", "manifest.txt") || entries.size != 2)
                block("invalid-threat-feed-archive-layout")
            fun read(name: String, max: Long): ByteArray {
                val entry = archive.getEntry(name)
                    ?: block("missing-threat-feed-entry:$name")
                if (entry.size !in 1L..max) block("oversized-threat-feed-entry:$name")
                val bytes = archive.getInputStream(entry).use { it.readBytes() }
                if (bytes.size.toLong() != entry.size) block("truncated-feed-entry:$name")
                return bytes
            }
            database = read("signatures.tsv", 32L * 1024 * 1024)
            manifest = read("manifest.txt", 4096).toString(Charsets.US_ASCII)
        }
        val meta = Regex("([1-9][0-9]*)\\n([0-9a-f]{64})\\n([A-Za-z0-9+/]+={0,2})\\n")
            .matchEntire(manifest) ?: block("malformed-threat-feed-manifest")
        val version = meta.groupValues[1].toLongOrNull() ?: block("bad-feed-version")
        if (version < minVersion) block("signed-threat-feed-below-version-floor")
        if (meta.groupValues[2] != sha(database)) block("signed-feed-digest-mismatch")
        val feedSignature = runCatching {
            Base64.getDecoder().decode(meta.groupValues[3])
        }.getOrNull() ?: block("invalid-threat-feed-signature-encoding")
        verified("Kanaf-DB-v1\n$version\n${meta.groupValues[2]}\n".toByteArray(Charsets.US_ASCII),
            feedSignature, feedKey, "production-threat-feed")
        // A binary release can never be protected only by EICAR/demo records.
        val rows = database.toString(Charsets.UTF_8).lineSequence()
            .filter { it.isNotBlank() && !it.startsWith("#") }.toList()
        if (rows.isEmpty() || rows.any {
            !it.matches(Regex("[0-9a-fA-F]{64}\\t[A-Za-z0-9_.:+-]{1,128}"))
        } || rows.none { !it.contains("eicar", true) && !it.contains("test", true) }) {
            block("test-only-or-malformed-production-threat-feed")
        }
        // Independent approval is intentionally NOT minted from this job.
        // It must be a separately signed QA report against these exact hashes.
        val qaFile = System.getenv("KANAF_QA_ATTESTATION")?.let { file(it) }
            ?: block("missing-independent-QA-attestation")
        val qaSig = System.getenv("KANAF_QA_ATTESTATION_SIGNATURE")?.let { file(it) }
            ?: block("missing-independent-QA-signature")
        val qaKeyPath = System.getenv("KANAF_QA_PUBLIC_KEY_DER")?.let { file(it) }
            ?: block("missing-independent-QA-public-key")
        if (!qaFile.isFile || !qaSig.isFile || !qaKeyPath.isFile)
            block("missing-independent-QA-artifact")
        val qaKey = runCatching {
            KeyFactory.getInstance("RSA").generatePublic(
                X509EncodedKeySpec(qaKeyPath.readBytes())
            ) as RSAPublicKey
        }.getOrNull() ?: block("invalid-independent-QA-key")
        if (qaKey.modulus.bitLength() < 2048 ||
            qaKey.encoded.contentEquals(feedKey.encoded) ||
            qaKey.encoded.contentEquals(modelKey.encoded)) {
            block("QA-signing-key-must-be-independent-and-strong")
        }
        verified(qaFile.readBytes(), qaSig.readBytes(), qaKey, "independent-QA-attestation")
        // Canonical strict line format: independently reviewed exact release inputs.
        val expected = listOf(
            "Kanaf-Production-Assets-v1", sha(modelBytes), sha(database),
            nativeHashes[0], nativeHashes[1]
        )
        val declared = qaFile.readLines(Charsets.US_ASCII)
        if (declared.size < 7 || declared.take(5) != expected ||
            declared[5].isBlank() || declared[6].isBlank()) {
            block("QA-reviewed-assets-differ-from-build-or-audit-IDs-missing")
        }
        logger.lifecycle("Kanaf production input cryptographic preflight passed; final signed-artifact + hardware QA gate remains mandatory.")
    }
}
val verifyKanafPlayDnsPolicy = tasks.register("verifyKanafPlayDnsPolicy") {
    group = "verification"
    description = "Refuse a Play candidate that has advertising DNS enabled"
    doLast {
        check(providers.gradleProperty("kanafPlayDnsSecurityOnly").orNull == "true") {
            "KANAF_PLAY_DNS_POLICY_BLOCKED: use -PkanafPlayDnsSecurityOnly=true"
        }
    }
}
tasks.matching { it.name == "preReleaseBuild" }.configureEach {
    dependsOn(verifyKanafProductionInputs)
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.7")
    implementation("androidx.work:work-runtime-ktx:2.10.2")
    implementation("androidx.documentfile:documentfile:1.0.1")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    // Android test and debug configurations do not inherit main Compose BOM
    // constraints reliably; pin the matching platform explicitly.
    androidTestImplementation(platform("androidx.compose:compose-bom:2024.12.01"))
    debugImplementation(platform("androidx.compose:compose-bom:2024.12.01"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
