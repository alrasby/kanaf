package com.kanaf.alrasby.engine

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import java.time.LocalDate
import java.time.temporal.ChronoUnit

internal object DeviceSecurityAudit {
    private val isoDate = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")

    data class Patch(val date: LocalDate?, val ageDays: Long?)
    data class Device(val patch: Patch, val secureLock: Boolean?)
    data class PermissionChange(
        val packageName: String, val label: String, val permissions: List<PrivacyAudit.Permission>,
        val observedAt: Long
    )

    fun patch(raw: String, today: LocalDate): Patch {
        val date = raw.takeIf(isoDate::matches)?.let {
            runCatching { LocalDate.parse(it) }.getOrNull()
        }
        val days = date?.let { ChronoUnit.DAYS.between(it, today) }?.takeIf { it >= 0 }
        return Patch(date, days)
    }

    fun readDevice(context: Context): Device {
        val secure = runCatching { context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure }.getOrNull()
        return Device(patch(Build.VERSION.SECURITY_PATCH.orEmpty(), LocalDate.now()), secure)
    }

    fun observedPermissions(context: Context): List<PermissionChange> =
        PackageBaseline.recentSensitiveChanges(context).mapNotNull { event ->
            runCatching {
                val info = context.packageManager.getApplicationInfo(event.packageName, 0)
                val label = context.packageManager.getApplicationLabel(info).toString()
                    .replace('\n', ' ').trim().take(80).ifBlank { event.packageName }
                val permissions = PrivacyAudit.load(context, event.packageName).filter { it.name in event.permissions }
                PermissionChange(event.packageName, label, permissions, event.observedAt)
                    .takeIf { permissions.isNotEmpty() }
            }.getOrNull()
        }
}
