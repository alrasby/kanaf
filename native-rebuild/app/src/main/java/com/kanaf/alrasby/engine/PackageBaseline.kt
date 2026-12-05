package com.kanaf.alrasby.engine

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/** Local certificate/permission history; rotation is checked against Android's
 * signing lineage before raising a changed-certificate warning. */
object PackageBaseline {
    data class Snapshot(val version: Long, val certificates: Set<String>, val permissions: Set<String>)
    data class Change(val baselineExists: Boolean, val addedPermissions: Set<String>,
                      val unverifiedSignerChange: Boolean, val signerChanged: Boolean = unverifiedSignerChange)
    internal data class SensitiveChange(val packageName: String, val permissions: Set<String>, val observedAt: Long)
    private const val RECENT_SENSITIVE_KEY = "@recent-sensitive-changes"
    private const val MAX_BASELINES = 2_500
    private const val MAX_RECENT_CHANGES = 32
    private const val RECENT_MS = 30L * 24 * 60 * 60 * 1000

    private fun prefs(context: Context) = context.getSharedPreferences("kanaf_package_baselines", Context.MODE_PRIVATE)
    private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 255) }

    @Suppress("DEPRECATION")
    fun snapshot(context: Context, name: String): Snapshot {
        val flags = PackageManager.GET_PERMISSIONS or if (Build.VERSION.SDK_INT >= 28)
            PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val info = context.packageManager.getPackageInfo(name, flags)
        return fromPackageInfo(info)
    }

    @Suppress("DEPRECATION")
    fun fromPackageInfo(info: android.content.pm.PackageInfo): Snapshot {
        val certs = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners
            else info.signatures
        require(!certs.isNullOrEmpty()) { "signing-certificate-unavailable" }
        return Snapshot(if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong(),
            certs.map { digest(it.toByteArray()) }.toSet(), info.requestedPermissions.orEmpty().toSet())
    }

    fun compare(previous: Snapshot?, current: Snapshot, lineageVerified: Boolean): Change = Change(
        previous != null, current.permissions - (previous?.permissions ?: current.permissions),
        previous != null && previous.certificates != current.certificates && !lineageVerified,
        previous != null && previous.certificates != current.certificates)

    fun read(context: Context, name: String): Snapshot? = prefs(context).getString(name, null)?.let { text ->
        runCatching {
            val json = JSONObject(text)
            fun strings(key: String): Set<String> = json.getJSONArray(key).let { array ->
                (0 until array.length()).map { array.getString(it) }.toSet()
            }
            Snapshot(json.getLong("version"), strings("certificates"), strings("permissions"))
        }.getOrNull()
    }

    fun inspect(context: Context, name: String, current: Snapshot): Change {
        val previous = read(context, name)
        val lineage = previous != null && previous.certificates.size == 1 && current.certificates.size == 1 &&
            Build.VERSION.SDK_INT >= 28 && previous.certificates.all { hex ->
                val bytes = ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
                context.packageManager.hasSigningCertificate(name, bytes, PackageManager.CERT_INPUT_SHA256)
            }
        return compare(previous, current, lineage)
    }

    private fun encode(snapshot: Snapshot) = JSONObject().put("version", snapshot.version)
        .put("certificates", JSONArray(snapshot.certificates.sorted()))
        .put("permissions", JSONArray(snapshot.permissions.sorted())).toString()

    internal fun recentSensitiveChanges(context: Context, now: Long = System.currentTimeMillis()): List<SensitiveChange> =
        runCatching {
            val rows = JSONArray(prefs(context).getString(RECENT_SENSITIVE_KEY, "[]"))
            (0 until minOf(rows.length(), MAX_RECENT_CHANGES)).mapNotNull { index ->
                val event = rows.getJSONObject(index)
                val observedAt = event.getLong("observed")
                if (observedAt !in (now - RECENT_MS)..now) return@mapNotNull null
                val permissions = event.getJSONArray("permissions")
                val names = (0 until permissions.length()).map { permissions.getString(it) }
                    .filter(PrivacyAudit::isSensitive).toSet()
                SensitiveChange(event.getString("package"), names, observedAt)
                    .takeIf { names.isNotEmpty() }
            }
        }.getOrDefault(emptyList())

    @Synchronized
    fun saveMissing(context: Context, snapshots: Map<String, Snapshot>) {
        val store = prefs(context)
        val existing = store.all.keys - RECENT_SENSITIVE_KEY
        val editor = store.edit()
        snapshots.entries.filterNot { it.key in existing }.take((MAX_BASELINES - existing.size).coerceAtLeast(0))
            .forEach { (name, snapshot) -> editor.putString(name, encode(snapshot)) }
        check(editor.commit()) { "package-baseline-seed-failed" }
    }

    @Synchronized
    fun save(context: Context, name: String, snapshot: Snapshot) {
        val store = prefs(context)
        if (!store.contains(name) && (store.all.keys - RECENT_SENSITIVE_KEY).size >= MAX_BASELINES) return
        val previous = read(context, name)
        val editor = store.edit().putString(name, encode(snapshot))
        val addedSensitive = previous?.let {
            (snapshot.permissions - it.permissions).filter(PrivacyAudit::isSensitive).toSet()
        }.orEmpty()
        if (addedSensitive.isNotEmpty()) {
            val now = System.currentTimeMillis()
            val existing = recentSensitiveChanges(context, now)
            // Save the event and the new baseline together so a background review
            // cannot consume the change before it reaches the audit screen.
            val latest = SensitiveChange(name, addedSensitive, now)
            val retained = listOf(latest) + existing
            val rows = JSONArray()
            retained.take(MAX_RECENT_CHANGES).forEach { change ->
                rows.put(JSONObject().put("package", change.packageName)
                    .put("permissions", JSONArray(change.permissions.sorted()))
                    .put("observed", change.observedAt))
            }
            editor.putString(RECENT_SENSITIVE_KEY, rows.toString())
        }
        check(editor.commit()) { "package-baseline-save-failed" }
    }
}
