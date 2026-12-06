package com.kanaf.alrasby

import android.app.ActivityManager
import android.app.Application
import android.app.ApplicationExitInfo
import android.content.Intent
import androidx.core.content.ContextCompat
import android.os.Build
import android.os.Process
import android.os.PowerManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.kanaf.alrasby.engine.AutomaticDeviceScan
import com.kanaf.alrasby.engine.DeviceSecurityAudit
import com.kanaf.alrasby.engine.ProtectionHealth
import com.kanaf.alrasby.engine.ScanRetryQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext

/** UI access to the process-wide, foreground-service scan. */
internal class DeviceScanSession(application: Application) : AndroidViewModel(application) {
    private val controller = (application as KanafApplication).deviceScan
    val state = controller.state

    init { controller.restoreInterruption(viewModelScope) }

    fun start(includeSharedStorage: Boolean, retryTargets: List<AutomaticDeviceScan.RetryTarget>? = null,
              quick: Boolean = false) =
        controller.start(includeSharedStorage, retryTargets, quick = quick)

    fun resume() = controller.resume()
    fun scanNextBatch() = controller.scanNextBatch()
    fun stop() = controller.stop()
}

internal class DeviceScanController(private val application: Application) {
    data class State(
        val active: Boolean = false,
        val progress: AutomaticDeviceScan.Progress? = null,
        val result: Result<AutomaticDeviceScan.Report>? = null,
        val interruption: Interruption? = null,
        val settings: DeviceSecurityAudit.Device? = null,
        val queued: ScanRetryQueue.Batch? = null
    )

    data class Interruption(
        val attempted: Int, val phase: String, val build: String?, val exitReason: Int? = null,
        val canResume: Boolean = true, val nativeStage: String? = null
    )

    private val checkpoint = application.getSharedPreferences("device_scan_checkpoint", 0)
    private val retryQueue = ScanRetryQueue(application)
    private val current = MutableStateFlow(State())
    val state = current.asStateFlow()
    private val cancellation = AtomicBoolean(false)
    private var pending: Request? = null
    @Volatile private var running: Request? = null

    data class Request(
        val includeSharedStorage: Boolean,
        val retryTargets: List<AutomaticDeviceScan.RetryTarget>?,
        val deferOfficial: Boolean, val quick: Boolean,
        val reuseCompletedTargets: Boolean
    )

    fun restoreInterruption(scope: CoroutineScope) {
        if (current.value.active || current.value.result != null) return
        val previous = checkpoint.getInt("attempted", -1).takeIf { it >= 0 }?.let {
            Interruption(it, checkpoint.getString("phase", "").orEmpty(),
                checkpoint.getString("build", null), canResume = !checkpoint.getBoolean("targeted", false),
                nativeStage = checkpoint.getString("native_stage", null))
        }
        current.value = current.value.copy(interruption = previous)
        scope.launch {
            val queued = withContext(Dispatchers.IO) { retryQueue.read() }
            current.update { state ->
                if (!state.active && state.result == null && state.queued == null) state.copy(queued = queued)
                else state
            }
        }
        if (previous != null && Build.VERSION.SDK_INT >= 30) {
            val pid = checkpoint.getInt("pid", 0)
            val started = checkpoint.getLong("started", 0L)
            if (pid > 0 && pid != Process.myPid() && started > 0) {
                scope.launch {
                    val reason = withContext(Dispatchers.IO) {
                        runCatching {
                            val manager = application.getSystemService(ActivityManager::class.java)
                            manager.getHistoricalProcessExitReasons(application.packageName, pid, 8)
                                .firstOrNull { it.processName == application.packageName &&
                                    it.timestamp >= started }?.reason
                        }.getOrNull()
                    }
                    current.update { state ->
                        if (state.interruption === previous) state.copy(
                            interruption = previous.copy(exitReason = reason)) else state
                    }
                }
            }
        }
    }

    internal fun requestForResume(): Request {
        val sameScope = checkpoint.getBoolean("shared", false)
        val stage = current.value.interruption?.nativeStage ?: checkpoint.getString("native_stage", null)
        val quick = checkpoint.getBoolean("quick", false)
        val saved = current.value.queued?.takeIf {
            !quick && it.includeShared == sameScope && checkpoint.getBoolean("native_inventory_saved", false)
        }
        return Request(sameScope, saved?.targets,
            deferOfficial = stage == "CLAMAV_OFFICIAL" || checkpoint.getBoolean("defer_official", false),
            quick = quick, reuseCompletedTargets = saved != null)
    }

    fun resume() = start(requestForResume())

    fun scanNextBatch() {
        val queued = current.value.queued ?: return
        val stage = current.value.interruption?.nativeStage
        start(queued.includeShared, queued.targets, deferOfficial = stage == "CLAMAV_OFFICIAL",
            reuseCompletedTargets = true)
    }

    fun start(includeSharedStorage: Boolean, retryTargets: List<AutomaticDeviceScan.RetryTarget>?,
              deferOfficial: Boolean = false, quick: Boolean = false,
              reuseCompletedTargets: Boolean = false) =
        start(Request(includeSharedStorage, retryTargets, deferOfficial, quick, reuseCompletedTargets))

    private fun start(request: Request) {
        if (current.value.active) return
        cancellation.set(false)
        val previous = current.value
        pending = request
        current.value = State(active = true, progress = AutomaticDeviceScan.Progress(0, 0, "inventory"),
            queued = previous.queued)
        try {
            ContextCompat.startForegroundService(application, Intent(application, DeviceScanService::class.java))
        } catch (failure: RuntimeException) {
            pending = null
            current.value = previous.copy(result = Result.failure(failure))
        }
    }

    fun takeRequest(): Request? = pending.also {
        pending = null
        running = it
    }

    fun startFailed(failure: RuntimeException) {
        running = null
        current.value = State(result = Result.failure(failure), queued = current.value.queued)
    }

    suspend fun run(request: Request) {
        val (includeSharedStorage, retryTargets, deferOfficial, quick, reuseCompletedTargets) = request
        val power = application.getSystemService(PowerManager::class.java)
        var lastProgress = AutomaticDeviceScan.Progress(0, 0, "inventory")
        val (result, settings, queued) = withContext(Dispatchers.IO) {
            var queued = current.value.queued ?: retryQueue.read()
            val settings = if (quick) runCatching { DeviceSecurityAudit.readDevice(application) }.getOrNull() else null
            val result = try {
                checkpoint.edit().putInt("attempted", 0).putInt("pid", Process.myPid())
                    .putLong("started", System.currentTimeMillis()).putString("phase", "inventory")
                    .putString("build", BuildConfig.KANAF_BUILD_REVISION)
                    .putBoolean("targeted", retryTargets != null)
                    .putBoolean("shared", includeSharedStorage)
                    .putBoolean("quick", quick)
                    .putBoolean("defer_official", deferOfficial)
                    .remove("native_inventory_saved")
                    .remove("native_stage").commit()
                if (!retryTargets.isNullOrEmpty()) {
                    queued = ScanRetryQueue.Batch(includeSharedStorage, retryTargets)
                    runCatching { retryQueue.write(queued) }
                }
                var lastSaved = 0
                var phase = "inventory"
                var nativeStage: String? = null
                var savedOfficialStage = false
                val report = runInterruptible {
                    AutomaticDeviceScan().run(application, includeSharedStorage,
                        retryTargets = retryTargets,
                        screenInteractive = { power.isInteractive },
                        deferOfficialOnResume = deferOfficial,
                        quickScan = quick,
                        reuseCompletedTargets = reuseCompletedTargets,
                        onPendingNativeChecks = { targets, canResumeFromQueue ->
                            if (targets.isNotEmpty() && running === request) {
                                queued = ScanRetryQueue.Batch(includeSharedStorage, targets)
                                val saved = runCatching { retryQueue.write(queued) }.isSuccess
                                if (saved && canResumeFromQueue && !quick) {
                                    checkpoint.edit().putBoolean("native_inventory_saved", true).commit()
                                }
                                current.update { state ->
                                    if (running === request) state.copy(queued = queued) else state
                                }
                            }
                        },
                        onFirstFinding = {
                            if (running === request && checkpoint.getBoolean("native_inventory_saved", false)) {
                                checkpoint.edit().remove("native_inventory_saved").commit()
                            }
                        },
                        cancelled = cancellation::get, progress = { progress ->
                            if (progress.phase != "done") lastProgress = progress
                            current.update { if (running === request) it.copy(progress = progress) else it }
                            if (running === request && progress.phase != "done" &&
                                (progress.attempted - lastSaved >= 48 || progress.phase != phase ||
                                    progress.nativeStage != nativeStage)) {
                                val save = checkpoint.edit().putInt("attempted", progress.attempted)
                                    .putString("phase", progress.phase)
                                    .putString("native_stage", progress.nativeStage)
                                if (!savedOfficialStage && progress.nativeStage == "CLAMAV_OFFICIAL") {
                                    savedOfficialStage = save.commit()
                                } else save.apply()
                                lastSaved = progress.attempted
                                phase = progress.phase
                                nativeStage = progress.nativeStage
                            }
                        })
                }
                queued = report.retryTargets.takeIf { it.isNotEmpty() }
                    ?.let { ScanRetryQueue.Batch(includeSharedStorage, it) }
                runCatching { retryQueue.write(queued) }
                ProtectionHealth.recordScan(application, report.matches, report.incomplete)
                if (report.stopReason != AutomaticDeviceScan.StopReason.TIME_LIMIT || retryTargets != null) {
                    checkpoint.edit().clear().commit()
                } else {
                    checkpoint.edit().putInt("attempted", lastProgress.attempted)
                        .putString("phase", lastProgress.phase).commit()
                }
                Result.success(report)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                checkpoint.edit().putInt("attempted", lastProgress.attempted)
                    .putString("phase", lastProgress.phase).commit()
                Result.failure(failure)
            }
            Triple(result, settings.takeIf { result.isSuccess }, queued)
        }
        running = null
        val interrupted = result.isFailure && retryTargets == null
        current.value = State(result = result, interruption = if (interrupted) {
            Interruption(lastProgress.attempted, lastProgress.phase, BuildConfig.KANAF_BUILD_REVISION,
                nativeStage = lastProgress.nativeStage)
        } else null, settings = settings, queued = queued)
    }

    fun stop() {
        cancellation.set(true)
    }

    fun onServiceInterrupted() {
        running = null
        val state = current.value
        if (!state.active) return
        val progress = state.progress
        current.value = State(interruption = Interruption(
            progress?.attempted ?: 0, progress?.phase ?: "inventory", BuildConfig.KANAF_BUILD_REVISION,
            canResume = !checkpoint.getBoolean("targeted", false), nativeStage = progress?.nativeStage),
            queued = state.queued)
    }
}

internal fun DeviceScanController.Interruption.description(): KanafMessage {
    val phaseAr = when (phase) {
        "inventory" -> "حصر التطبيقات"
        "apps" -> "التطبيقات المثبتة"
        "files" -> "الملفات المشتركة"
        "quick" -> "الفحص المحلي الأولي"
        "deep" -> nativeStage?.let { com.kanaf.alrasby.engine.ScanEvidenceText.workerStage(it, true) }
            ?: "الفحص المعمّق"
        "done" -> "حفظ النتيجة"
        else -> "غير معروفة"
    }
    val phaseEn = when (phase) {
        "inventory" -> "listing installed apps"
        "apps" -> "installed apps"
        "files" -> "shared files"
        "quick" -> "initial local inspection"
        "deep" -> nativeStage?.let { com.kanaf.alrasby.engine.ScanEvidenceText.workerStage(it, false) }
            ?: "deep inspection"
        "done" -> "saving the result"
        else -> "unknown"
    }
    val reason = when (exitReason) {
        ApplicationExitInfo.REASON_CRASH -> KanafMessage("انهيار التطبيق", "App crash")
        ApplicationExitInfo.REASON_CRASH_NATIVE -> KanafMessage("انهيار في الكود الأصلي للتطبيق", "Native app crash")
        ApplicationExitInfo.REASON_LOW_MEMORY -> KanafMessage("أوقف أندرويد التطبيق بسبب الذاكرة", "Android stopped the app due to memory pressure")
        ApplicationExitInfo.REASON_ANR -> KanafMessage("توقف التطبيق عن الاستجابة", "App stopped responding")
        ApplicationExitInfo.REASON_USER_REQUESTED -> KanafMessage(
            "أنهى أندرويد التطبيق استجابةً لإجراء من المستخدم",
            "Android ended the app in response to a user action"
        )
        ApplicationExitInfo.REASON_PACKAGE_UPDATED -> KanafMessage("حُدّث التطبيق", "The app was updated")
        null -> KanafMessage("لم يبلّغ أندرويد عن السبب", "Android did not report a reason")
        else -> KanafMessage("رمز أندرويد $exitReason", "Android code $exitReason")
    }
    return KanafMessage(
        "توقف فحص الجهاز. آخر مرحلة محفوظة: $phaseAr · آخر عدّاد: $attempted. ${reason.ar}. البناء ${build ?: "غير معروف"}.",
        "Device scan interrupted. Last saved phase: $phaseEn · Last counter: $attempted. ${reason.en}. Build ${build ?: "unknown"}."
    )
}
