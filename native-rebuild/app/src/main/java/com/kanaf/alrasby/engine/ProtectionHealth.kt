package com.kanaf.alrasby.engine

import android.content.Context
import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import com.kanaf.alrasby.BuildConfig
import androidx.work.*
import java.util.concurrent.TimeUnit

object ProtectionHealth {
    private fun prefs(context: Context) = context.getSharedPreferences("kanaf_protection_health", Context.MODE_PRIVATE)
    internal fun recordScan(context: Context, report: AutomaticDeviceScan.Report) {
        val prefix = if (report.targetedRetry) "batch_" else "inventory_"
        val edit = prefs(context).edit()
            .putLong(prefix + "time", System.currentTimeMillis())
            .putInt(prefix + "attempted", report.appApksAttempted + report.sharedFilesAttempted)
            .putInt(prefix + "matches", report.matches)
            .putInt(prefix + "incomplete", report.incomplete)
            .putInt(prefix + "pending", report.retryTargets.size)
            .putBoolean(prefix + "scope_limited", report.truncated || report.inventoryIssues > 0)
        if (!report.targetedRetry) {
            edit.putBoolean("inventory_quick", report.quickScan).remove("batch_time")
        }
        edit.apply()
    }

    /** Saved reports are snapshots; repeat visits to a file must not inflate totals. */
    internal fun scanCoverageSummary(context: Context, arabic: Boolean, includeBatch: Boolean = true): String {
        val store = prefs(context)
        fun tr(ar: String, en: String) = if (arabic) ar else en
        fun entry(prefix: String, label: String): String? {
            val time = store.getLong(prefix + "time", 0)
            if (time <= 0) return null
            val date = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT,
                java.text.DateFormat.SHORT).format(java.util.Date(time))
            val attempted = store.getInt(prefix + "attempted", 0)
            val incomplete = store.getInt(prefix + "incomplete", 0)
            val completed = (attempted - incomplete).coerceAtLeast(0)
            val matches = store.getInt(prefix + "matches", 0)
            val pending = store.getInt(prefix + "pending", 0)
            val scope = if (store.getBoolean(prefix + "scope_limited", false))
                tr("\nبقيت عناصر خارج نطاق هذه المحاولة.", "\nSome items were outside this attempt's coverage.")
            else ""
            return "$label · $date\n" + tr(
                "اكتمل فحص $completed من $attempted · غير مكتمل $incomplete · تطابقات $matches · في الانتظار عند الحفظ $pending",
                "$completed of $attempted fully inspected · $incomplete incomplete · $matches matches · $pending pending at save"
            ) + scope
        }
        val inventoryLabel = if (store.getBoolean("inventory_quick", false))
            tr("آخر فحص سريع", "Last quick scan")
        else tr("آخر فحص معمّق", "Last deep scan")
        val inventory = entry("inventory_", inventoryLabel) ?: store.getLong("last_scan", 0)
            .takeIf { it > 0 }?.let {
                val matches = store.getInt("matches", 0)
                val incomplete = store.getInt("incomplete", 0)
                tr("نتيجة سابقة بنطاق غير مسجّل · تطابقات $matches · غير مكتمل $incomplete",
                    "Earlier result with unrecorded scope · $matches matches · $incomplete incomplete")
            }
        return listOfNotNull(inventory,
            if (includeBatch) entry("batch_", tr("آخر دفعة متابعة", "Last follow-up batch")) else null)
            .joinToString("\n\n")
    }
    fun checkedUpdates(context: Context) {
        prefs(context).edit().putLong("last_update_check", System.currentTimeMillis()).apply()
    }
    fun recordDomainUpdate(context: Context) {
        prefs(context).edit().putLong("last_domain_update", System.currentTimeMillis()).apply()
    }
    fun signedUpdatesConfigured() = ThreatRuleUpdater().availability().configured || DnsThreatFeed.configured
    fun autoUpdateEnabled(context: Context) =
        signedUpdatesConfigured() && prefs(context).getBoolean("auto_update", !BuildConfig.DEBUG)

    fun scheduleAutoUpdates(context: Context) {
        if (!autoUpdateEnabled(context)) return
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            "kanaf-signed-rule-updates", ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<SignedRuleUpdateWorker>(24, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED)
                    .setRequiresBatteryNotLow(true).build()).build())
    }

    fun checkedDomains(context: Context) {
        val now = System.currentTimeMillis()
        prefs(context).edit().putLong("last_domain_check", now)
            .putLong("last_domain_attempt", now).remove("last_domain_error").apply()
    }

    internal fun domainUpdateFailed(context: Context, rejected: Boolean) {
        prefs(context).edit().putLong("last_domain_attempt", System.currentTimeMillis())
            .putString("last_domain_error", if (rejected) "rejected" else "unavailable").apply()
    }
    fun setAutoUpdate(context: Context, enabled: Boolean) {
        check(!enabled || signedUpdatesConfigured())
        check(prefs(context).edit().putBoolean("auto_update", enabled).commit())
        if (enabled) scheduleAutoUpdates(context)
        else WorkManager.getInstance(context).cancelUniqueWork("kanaf-signed-rule-updates")
    }
    fun describe(context: Context, arabic: Boolean, includeDiagnostics: Boolean = false): String {
        val store = prefs(context)
        fun tr(ar: String, en: String) = if (arabic) ar else en
        fun state(value: Boolean) = if (value) tr("مفعل", "On") else tr("متوقف", "Off")
        fun date(value: Long) = value.takeIf { it > 0 }?.let {
            java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT)
                .format(java.util.Date(it))
        } ?: tr("لم يُسجل بعد", "Not recorded")
        val now = System.currentTimeMillis()
        fun ageWarning(value: Long, days: Long, warning: String): String = when {
            value <= 0 || value > now -> " · " + tr("تعذر التحقق من الحداثة", "Freshness unknown")
            now - value >= TimeUnit.DAYS.toMillis(days) -> "\n⚠ " + warning
            else -> ""
        }
        val clam = OfficialClamDatabase.describe(context)
        val daily = clam.firstOrNull { it.name == "daily.cvd" }
        val releaseDates = runCatching {
            context.assets.open("publisher_feed_provenance.tsv").bufferedReader().useLines { lines ->
                lines.map { line ->
                    val (kind, digest, seconds) = line.split('\t')
                    (kind to digest) to seconds.toLong().also { check(it in 1..32_503_680_000L) } * 1000L
                }.toMap()
            }
        }.getOrDefault(emptyMap())
        fun publisherDate(kind: String, digest: String?, installed: Long, maxAge: Long): String {
            val published = digest?.let { releaseDates[kind to it] }
            val since = published ?: installed
            return "\n" + tr("تاريخ التثبيت", "Installed") + " " + date(installed) +
                "\n" + if (published == null) {
                    tr("تاريخ النشر غير متاح.", "Publication date unavailable.") +
                        ageWarning(since, maxAge, tr("مضت مدة طويلة على تثبيت القائمة. تحقق من التحديثات.",
                            "This feed has been installed for an extended period. Check for updates."))
                } else {
                    tr("تاريخ النشر في قناة كنف", "Published on the Kanaf feed channel") +
                        " " + date(published) + ageWarning(since, maxAge,
                        tr("هذه القائمة متقادمة. تحقق من التحديثات.", "This feed is stale. Check for updates."))
                }
        }
        val repo = runCatching { SignatureRepository(context).status() }.getOrNull()
        val domains = DnsThreatFeed.current(context)
        val domainCheckFailure = when (store.getString("last_domain_error", null)) {
            "rejected" -> tr("رُفض التحديث. تُستخدم آخر قائمة معتمدة عند توفرها.",
                "The update was rejected. The last verified list is used when available.")
            "unavailable" -> tr("تعذّر جلب التحديث. تُستخدم آخر قائمة معتمدة عند توفرها.",
                "The update could not be fetched. The last verified list is used when available.")
            else -> null
        }
        val notifications = Build.VERSION.SDK_INT < 33 || context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        val diagnostics = if (includeDiagnostics) "\n" + listOf(
            "Signed feed SHA-256: " + (repo?.sha256 ?: "unavailable"),
            "Bundled ClamAV rules SHA-256: " + com.kanaf.alrasby.BuildConfig.KANAF_NATIVE_CLAM_RULE_SHA256,
            "Bundled YARA-X rules SHA-256: " + com.kanaf.alrasby.BuildConfig.KANAF_NATIVE_YARA_RULE_SHA256,
            "Rule sources: ESET Research (BSD-2-Clause); ReversingLabs (MIT)"
        ).joinToString("\n") else ""
        return listOf(
            tr("بناء كنف", "Kanaf build") + ": " + com.kanaf.alrasby.BuildConfig.VERSION_NAME +
                " · " + com.kanaf.alrasby.BuildConfig.KANAF_BUILD_REVISION,
            tr("قاعدة ClamAV الرسمية", "Official ClamAV database") + ": " +
                when {
                    !OfficialClamDatabase.bundled -> tr("تُستخدم قواعد محلية محدودة", "Uses limited local rules")
                    daily == null -> tr("مضمّنة، وتاريخ قاعدة daily غير متاح", "Bundled; daily database date unavailable")
                    else -> tr("قواعد عامة تشمل أندرويد", "General malware rules including Android") + "\n" +
                        clam.joinToString("\n") {
                            "${it.name} · v${it.version} · ${it.signatures} · ${date(it.builtAt)}"
                        } + ageWarning(daily.builtAt, 7, tr(
                            "قاعدة ClamAV اليومية متقادمة. تحقق من توفر إصدار أحدث من كنف.",
                            "The ClamAV daily database is stale. Check for a newer Kanaf release."))
                },
            tr("إصدارات المحركات في هذا البناء", "Engine versions in this build") + ": ClamAV 1.4.7 · YARA-X 0.13.0",
            tr("حزمة بصمات الناشر", "Publisher hash feed") + ": " + (repo?.let {
                "v${it.version} · ${it.count} · " + tr("بصمات تطابق الملف الكامل", "exact-file hashes") +
                    publisherDate("hash", it.sha256, it.installedAt, 30)
            } ?: tr("غير متاحة", "Unavailable")),
            tr("قائمة النطاقات الموقّعة", "Signed domain feed") + ": " +
                when {
                    domains.version > 0 -> "v${domains.version} · ${domains.count} · " +
                        tr("نطاقات خبيثة وتصيّد منها ${domains.regionalCount} تحت امتدادات عربية",
                            "malware and phishing domains, ${domains.regionalCount} under Arab-region suffixes") +
                        publisherDate("domains", domains.sha256, domains.installedAt, 7)
                    DnsThreatFeed.configured -> tr("بانتظار أول تحديث", "Awaiting first update")
                    else -> tr("مصدر الناشر غير مهيّأ", "Publisher endpoint not configured")
                },
            tr("آخر تحقق ناجح من التحديثات", "Last successful update check") + ": " + date(store.getLong("last_update_check", 0)),
            tr("آخر تحقق ناجح من قائمة النطاقات", "Last successful domain feed check") + ": " +
                date(store.getLong("last_domain_check", 0)) +
                (domainCheckFailure?.let { "\n⚠ $it · " + date(store.getLong("last_domain_attempt", 0)) } ?: ""),
            tr("التحديث اليومي التلقائي", "Automatic daily updates") + ": " + state(autoUpdateEnabled(context)),
            scanCoverageSummary(context, arabic).ifBlank { tr("لم يُسجّل فحص للجهاز.", "No device scan recorded.") },
            tr("حماية DNS تعمل الآن", "DNS protection currently running") + ": " + state(KanafDnsVpnService.isRunning()),
            tr("مراقبة التثبيت مفعلة", "Install scanning enabled") + ": " + state(ProtectionControl.installWatchEnabled(context)),
            tr("مراجعة تغيّر التطبيقات في الخلفية", "Background installation inventory") + ": " + ProtectionControl.inventoryStatus(context),
            tr("فحص المجلد الدوري مفعل", "Scheduled folder check enabled") + ": " + state(ProtectionControl.periodicEnabled(context)),
            tr("إذن الإشعارات", "Notification permission") + ": " + state(notifications),
            tr("المراقبة والجدولة تخضعان لقيود أندرويد والبطارية.", "Android and battery restrictions apply to monitoring and scheduling.")
        ).joinToString("\n") + diagnostics
    }
}

class SignedRuleUpdateWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        if (isStopped || !ProtectionHealth.autoUpdateEnabled(applicationContext)) return Result.success()
        val updater = ThreatRuleUpdater()
        val hashesOk = !updater.availability().configured || runCatching { updater.update(applicationContext) }.isSuccess
        val domainsOk = !DnsThreatFeed.configured || runCatching { DnsThreatFeed.update(applicationContext) }.isSuccess
        return if (hashesOk && domainsOk) Result.success()
        else if (runAttemptCount < 2) Result.retry() else Result.failure()
    }
}
