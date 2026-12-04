package com.kanaf.alrasby

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Runs a user-started local scan while the screen and app UI are inactive. */
internal class DeviceScanService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val controller get() = (application as KanafApplication).deviceScan
    private var scanJob: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?) = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            controller.stop()
            if (scanJob == null && !controller.state.value.active) stopSelf()
            return START_NOT_STICKY
        }
        if (scanJob != null) return START_NOT_STICKY
        val request = controller.takeRequest()
        if (request == null) {
            stopSelf()
            return START_NOT_STICKY
        }
        try {
            val arabic = KanafUiPreferences(this).language().isArabic()
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, if (arabic) "فحص الجهاز" else "Device scan",
                    NotificationManager.IMPORTANCE_LOW))
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification(arabic),
                if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0)
            wakeLock = getSystemService(PowerManager::class.java)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$packageName:deviceScan").apply {
                    setReferenceCounted(false)
                    // Upper bound exceeds the scan deadline by 30 seconds.
                    acquire(com.kanaf.alrasby.engine.AutomaticDeviceScan.MAX_RUNTIME_MS + 30_000L)
                }
        } catch (failure: RuntimeException) {
            controller.startFailed(failure)
            releaseWakeLock()
            stopSelf()
            return START_NOT_STICKY
        }
        scanJob = scope.launch {
            try {
                controller.run(request)
            } finally {
                scanJob = null
                releaseWakeLock()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        controller.stop()
        stopSelf()
    }

    override fun onDestroy() {
        if (scanJob?.isActive == true) controller.onServiceInterrupted()
        scope.cancel()
        releaseWakeLock()
        super.onDestroy()
    }

    private fun releaseWakeLock() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
    }

    private fun notification(arabic: Boolean): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }, PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 0,
            Intent(this, DeviceScanService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.kanaf_status_icon)
            .setContentTitle(if (arabic) "كنف يفحص الجهاز" else "Kanaf is scanning your device")
            .setContentText(if (arabic) "الفحص المحلي مستمر عند إطفاء الشاشة"
                else "Local scan continues with the screen off")
            .setContentIntent(open)
            .setProgress(0, 0, true)
            .setOngoing(true)
            .setSilent(true)
            .addAction(0, if (arabic) "إيقاف الفحص" else "Stop scan", stop)
            .build()
    }

    private companion object {
        const val CHANNEL = "kanaf_device_scan"
        const val NOTIFICATION_ID = 15042
        const val STOP = "kanaf.device_scan.STOP"
    }
}
