package com.kanaf.alrasby

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

internal object StabilityDiagnostics {
    internal data class Event(val scanner: Boolean, val reason: Int, val time: Long) {
        fun description(arabic: Boolean): String {
            val process = if (scanner) KanafMessage("عملية المحرك", "Scanner process")
                else KanafMessage("التطبيق", "App process")
            val cause = when (reason) {
                ApplicationExitInfo.REASON_CRASH -> KanafMessage("انهيار", "Crash")
                ApplicationExitInfo.REASON_CRASH_NATIVE -> KanafMessage("انهيار في الكود الأصلي", "Native crash")
                ApplicationExitInfo.REASON_LOW_MEMORY -> KanafMessage("ضغط الذاكرة", "Memory pressure")
                ApplicationExitInfo.REASON_ANR -> KanafMessage("عدم الاستجابة", "Not responding")
                else -> KanafMessage("استهلاك موارد مرتفع", "Excessive resource use")
            }
            val date = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM,
                if (arabic) java.util.Locale.forLanguageTag("ar") else java.util.Locale.ENGLISH)
                .format(Date(time))
            return if (arabic) "${process.ar} · ${cause.ar} · $date"
                else "${process.en} · ${cause.en} · $date"
        }
    }

    /** Only OS reason codes, process roles and timestamps. Avoid raw messages, traces and file names. */
    fun read(context: Context): List<Event>? {
        if (Build.VERSION.SDK_INT < 30) return null
        val packageName = context.packageName
        return runCatching {
            val manager = context.getSystemService(ActivityManager::class.java)
            manager.getHistoricalProcessExitReasons(null, 0, 24).mapNotNull { exit ->
                val scanner = exit.processName == "$packageName:scanner"
                if ((!scanner && exit.processName != packageName) || !isFailure(exit.reason)) null
                else Event(scanner, exit.reason, exit.timestamp)
            }.take(4)
        }.getOrNull()
    }

    internal fun isFailure(reason: Int): Boolean = when (reason) {
        ApplicationExitInfo.REASON_CRASH, ApplicationExitInfo.REASON_CRASH_NATIVE,
        ApplicationExitInfo.REASON_LOW_MEMORY, ApplicationExitInfo.REASON_ANR,
        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> true
        else -> false
    }
}

@Composable
internal fun StabilityDiagnosticsCard(arabic: Boolean) {
    val context = LocalContext.current
    val app = context.applicationContext
    fun tr(ar: String, en: String) = if (arabic) ar else en
    var history by remember { mutableStateOf<List<StabilityDiagnostics.Event>?>(null) }
    var loaded by remember { mutableStateOf(false) }
    LaunchedEffect(app) {
        history = withContext(Dispatchers.IO) { StabilityDiagnostics.read(app) }
        loaded = true
    }
    val events = history.orEmpty().map { it.description(arabic) }
    Text(tr("استقرار الفحص والتطبيق", "Scanner and app stability"),
        style = MaterialTheme.typography.titleMedium,
        modifier = Modifier.testTag("stability_diagnostics"))
    if (events.isEmpty()) {
        Text(when {
            !loaded -> tr("جارٍ قراءة سجل أندرويد…", "Reading Android exit history…")
            history == null -> tr("سجل الإغلاق غير متاح على هذا الجهاز.", "Exit history is unavailable on this device.")
            else -> tr("لا توجد أعطال ضمن سجل الإغلاق الأخير المتاح.", "No failures in the recent available exit history.")
        }, style = MaterialTheme.typography.bodySmall)
    } else {
        events.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
        TextButton(onClick = {
            val body = (listOf("Kanaf ${BuildConfig.VERSION_NAME} / ${BuildConfig.KANAF_BUILD_REVISION}",
                "Android API ${Build.VERSION.SDK_INT}") + events).joinToString("\n")
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, body)
            }
            runCatching {
                context.startActivity(Intent.createChooser(send, tr("تقرير الاستقرار", "Stability report")))
            }
        }) { Text(tr("مشاركة تقرير الاستقرار", "Share stability report")) }
    }
}
