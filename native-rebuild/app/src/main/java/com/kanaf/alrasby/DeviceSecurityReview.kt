package com.kanaf.alrasby

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.kanaf.alrasby.engine.DeviceSecurityAudit
import com.kanaf.alrasby.engine.InstalledAppInventory
import com.kanaf.alrasby.engine.PrivacyAudit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Date

@Composable
internal fun DeviceSecurityReview(language: KanafLanguage, busy: Boolean, onOpenApp: (String) -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val scope = rememberCoroutineScope()
    var device by remember { mutableStateOf<DeviceSecurityAudit.Device?>(null) }
    var recent by remember { mutableStateOf<List<DeviceSecurityAudit.PermissionChange>?>(null) }
    var reviewing by remember { mutableStateOf(false) }
    var inventoryCount by remember { mutableStateOf<Int?>(null) }
    var message by remember { mutableStateOf<KanafMessage?>(null) }
    val arabic = language.isArabic()
    val locale = language.resolvedLocale()
    fun tr(ar: String, en: String) = if (arabic) ar else en

    LaunchedEffect(lifecycle, app) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            val snapshot = withContext(Dispatchers.IO) {
                DeviceSecurityAudit.readDevice(app) to DeviceSecurityAudit.observedPermissions(app)
            }
            device = snapshot.first
            if (!reviewing) recent = snapshot.second
        }
    }

    fun open(action: String, fallback: String = Settings.ACTION_SETTINGS) {
        val result = runCatching { context.startActivity(Intent(action)) }
            .recoverCatching { context.startActivity(Intent(fallback)) }
        message = if (result.isFailure)
            KanafMessage("تعذّر فتح إعدادات أندرويد.", "Unable to open Android settings.") else null
    }

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(9.dp)) {
        Text(tr("مراجعة إعدادات الحماية", "Security settings review"),
            style = MaterialTheme.typography.titleLarge,
            modifier = Modifier.testTag("device_security_review"))
        HorizontalDivider()

        Text(tr("تصحيح أمان أندرويد", "Android security patch"),
            style = MaterialTheme.typography.titleMedium)
        val patch = device?.patch
        val patchDate = patch?.date?.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale))
        val patchAge = patch?.ageDays
        Text(when {
            device == null -> tr("جارٍ التحقق…", "Checking…")
            patchDate == null -> tr("تاريخ التصحيح غير متاح.", "Patch date is unavailable.")
            patchAge == null -> tr("$patchDate · راجع تاريخ الجهاز.", "$patchDate · Check your device date.")
            patchAge > 90 -> tr("$patchDate · مضى عليه أكثر من 90 يومًا.", "$patchDate · More than 90 days old.")
            else -> tr("$patchDate · مضى عليه $patchAge يومًا.", "$patchDate · $patchAge days old.")
        }, modifier = Modifier.testTag("device_security_patch"))
        OutlinedButton(onClick = { open("android.settings.SYSTEM_UPDATE_SETTINGS", Settings.ACTION_DEVICE_INFO_SETTINGS) }) {
            Text(tr("فتح تحديثات النظام", "Open system updates"))
        }

        HorizontalDivider()
        Text(tr("قفل الشاشة", "Screen lock"), style = MaterialTheme.typography.titleMedium)
        Text(when (device?.secureLock) {
            true -> tr("تم إعداد قفل شاشة آمن.", "A secure screen lock is configured.")
            false -> tr("أضف رمز PIN أو نمطًا أو كلمة مرور.", "Set a PIN, pattern, or password.")
            null -> if (device == null) tr("جارٍ التحقق…", "Checking…")
                else tr("تعذّر تحديد حالة القفل.", "Screen lock status is unavailable.")
        }, modifier = Modifier.testTag("device_secure_lock"))
        OutlinedButton(onClick = { open(Settings.ACTION_SECURITY_SETTINGS) }) {
            Text(tr("فتح إعدادات القفل", "Open screen lock settings"))
        }

        HorizontalDivider()
        Text(tr("تغييرات الأذونات الحساسة", "Sensitive permission changes"),
            style = MaterialTheme.typography.titleMedium)
        Text(tr("يعرض كنف طلبات الأذونات الجديدة التي رصدها خلال 30 يومًا. تبدأ المقارنة بعد وجود قراءة سابقة.",
            "Kanaf shows newly requested permissions observed in the last 30 days. Comparison starts after an earlier review."),
            style = MaterialTheme.typography.bodySmall)
        Button(enabled = !reviewing && !busy, modifier = Modifier.testTag("compare_sensitive_permissions"),
            onClick = {
                reviewing = true
                scope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            InstalledAppInventory().load(app).size to DeviceSecurityAudit.observedPermissions(app)
                        }
                        recent = result.second
                        inventoryCount = result.first
                        message = null
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        message = KanafMessage("تعذّرت مراجعة التطبيقات المتاحة.", "Unable to review visible apps.")
                    } finally {
                        reviewing = false
                    }
                }
            }) { Text(tr("مقارنة أذونات التطبيقات المتاحة", "Compare visible app permissions")) }
        if (reviewing) LinearProgressIndicator(Modifier.fillMaxWidth())
        inventoryCount?.let {
            Text(tr("تطبيقات روجعت: $it", "Apps reviewed: $it"),
                modifier = Modifier.testTag("permission_review_scope"), style = MaterialTheme.typography.bodySmall)
        }
        if (recent?.isEmpty() == true) Text(tr("لم تُسجّل تغييرات أذونات حديثة.",
            "No recent permission changes were recorded."))
        recent.orEmpty().forEachIndexed { index, event ->
            key(index, event.packageName, event.observedAt) {
                HorizontalDivider()
                Text(event.label, style = MaterialTheme.typography.titleSmall)
                Text(PrivacyAudit.describe(event.permissions, arabic), style = MaterialTheme.typography.bodySmall)
                Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, locale)
                    .format(Date(event.observedAt)), style = MaterialTheme.typography.labelSmall)
                TextButton(onClick = { onOpenApp(event.packageName) }) {
                    Text(tr("مراجعة أذونات التطبيق في أندرويد", "Review app permissions in Android"))
                }
            }
        }
        message?.let { Text(tr(it.ar, it.en), color = MaterialTheme.colorScheme.error) }
    }
}
