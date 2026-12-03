package com.kanaf.alrasby.engine

import android.content.Context
import android.util.AtomicFile
import com.kanaf.alrasby.BuildConfig
import java.io.File
import java.util.Base64

/** Only publisher-authenticated domains are added to the local threat policy. */
internal object DnsThreatFeed {
    private const val MAX_BYTES = 2 * 1024 * 1024
    private const val MAX_HOSTS = 50_000
    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val lock = Any()
    private fun storage(context: Context) = AtomicFile(File(context.filesDir, "verified-dns-threats.bundle"))
    val configured get() = BuildConfig.KANAF_DOMAIN_FEED_URL.isNotBlank() &&
        BuildConfig.KANAF_SIGNATURE_PUBLIC_KEY_BASE64.isNotBlank()

    data class Active(
        val version: Long, val count: Int, val policy: DnsDomainPolicy,
        val installedAt: Long = 0, val regionalCount: Int = 0, val sha256: String? = null
    )

    private fun activeFeed(
        context: Context, version: Long, domains: Set<String>, installedAt: Long, sha256: String
    ): Active {
        val suffixes = context.assets.open("regional_domain_suffixes.txt").bufferedReader().useLines {
            it.toSet()
        }
        return Active(version, domains.size, DnsDomainPolicy.forBuild(domains), installedAt,
            domains.count { it.substringAfterLast('.') in suffixes }, sha256)
    }
    @Volatile private var active: Active? = null

    internal fun parseDomains(bytes: ByteArray): Set<String> {
        require(bytes.size in 1..MAX_BYTES && bytes.last() == '\n'.code.toByte())
        val domains = linkedSetOf<String>()
        for (line in bytes.toString(Charsets.US_ASCII).dropLast(1).lineSequence()) {
            require(line.length in 4..253)
            val labels = line.split('.')
            require(labels.size >= 2 && labels.all(label::matches) && labels.last().any { it in 'a'..'z' })
            require(domains.add(line) && domains.size <= MAX_HOSTS)
        }
        return domains
    }

    fun current(context: Context): Active = active ?: synchronized(lock) {
        active ?: runCatching {
            val file = storage(context)
            if (configured && !file.baseFile.exists() && !File(file.baseFile.path + ".bak").exists()) {
                runCatching {
                    val parsed = context.assets.open("production_domains.zip").use {
                        SignedFeedPackage.parse(it, maxPayloadBytes = MAX_BYTES)
                    }
                    val key = Base64.getDecoder().decode(BuildConfig.KANAF_SIGNATURE_PUBLIC_KEY_BASE64)
                    install(context, parsed, key)
                }
            }
            val record = file.openRead().use(VerifiedSignatureBundle::read)
            activeFeed(context, record.version, parseDomains(record.bytes), file.baseFile.lastModified(), record.sha256)
        }.getOrDefault(Active(0, 0, DnsDomainPolicy.forBuild())).also { active = it }
    }

    fun update(context: Context): Long {
        check(configured)
        val parsed = try {
            SignedFeedHttp.download(BuildConfig.KANAF_DOMAIN_FEED_URL, MAX_BYTES)
        } catch (failure: Exception) {
            ProtectionHealth.domainUpdateFailed(context, rejected = false)
            throw failure
        }
        val version = try {
            val key = Base64.getDecoder().decode(BuildConfig.KANAF_SIGNATURE_PUBLIC_KEY_BASE64)
            install(context, parsed, key)
        } catch (failure: Exception) {
            ProtectionHealth.domainUpdateFailed(context, rejected = true)
            throw failure
        }
        ProtectionHealth.checkedDomains(context)
        return version
    }

    internal fun install(context: Context, parsed: SignedFeedPackage.Parsed, key: ByteArray): Long {
        val manifest = parsed.manifest
        check(SignedSignatureUpdate.verifyDomains(manifest, key)) { "invalid-domain-feed-signature" }
        val hosts = parseDomains(parsed.bytes)
        synchronized(lock) {
            val file = storage(context)
            val previous = try {
                file.openRead().use(VerifiedSignatureBundle::read)
            } catch (_: java.io.FileNotFoundException) {
                check(!file.baseFile.exists() && !File(file.baseFile.path + ".bak").exists())
                null
            }
            if (previous?.version == manifest.version && previous.sha256 == manifest.sha256 &&
                previous.bytes.contentEquals(parsed.bytes)) return manifest.version
            VerifiedSignatureBundle.requireNewer(manifest.version, previous?.version ?: 0L, 0L)
            val out = file.startWrite()
            try {
                VerifiedSignatureBundle.write(out, manifest.version, manifest.sha256, parsed.bytes)
                file.finishWrite(out)
            } catch (failure: Exception) {
                file.failWrite(out)
                throw failure
            }
            active = activeFeed(context, manifest.version, hosts, file.baseFile.lastModified(), manifest.sha256)
            ProtectionHealth.recordDomainUpdate(context)
            return manifest.version
        }
    }
}
