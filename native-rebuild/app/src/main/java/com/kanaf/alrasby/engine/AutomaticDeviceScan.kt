package com.kanaf.alrasby.engine

import com.kanaf.alrasby.BuildConfig

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.SystemClock
import java.io.File
import java.nio.file.Files
import java.util.ArrayDeque

/**
 * One-tap, user-initiated inventory scan: installed package APKs and accessible
 * primary shared-storage documents. No picker, uploads, quarantine or deletion.
 *
 * Android private application data and protected OS areas remain out of scope
 * even with All files access. Results NEVER claim full malware-free status.
 */
class AutomaticDeviceScan {
    enum class StopReason { CANCELLED, TIME_LIMIT, COVERAGE_LIMIT }
    data class RetryTarget(
        val file: File, val display: String, val installed: Boolean, val isSplit: Boolean,
        val packageName: String? = null, val packageUpdatedAt: Long? = null,
        val timedEvidenceKey: String? = null
    )
    private data class InstalledPackage(val app: ApplicationInfo, val updatedAt: Long) {
        fun targets() = (listOfNotNull(app.sourceDir) + app.splitSourceDirs.orEmpty()).distinct().map { path ->
            RetryTarget(File(path), app.packageName.take(96), true, path != app.sourceDir, app.packageName, updatedAt)
        }
    }
    private data class NativeCandidate(
        val target: RetryTarget,
        val hashVerdict: AntivirusEngine.Verdict, val issues: MutableSet<String>,
        val cacheKey: String?
    )
    data class Finding(
        val source: String, val label: String, val isSignature: Boolean,
        val engines: List<String> = emptyList()
    )
    data class Progress(
        val attempted: Int, val applications: Int, val phase: String,
        val appApks: Int = 0, val sharedFiles: Int = 0, val nativeAttempted: Int = 0,
        val hashed: Int = 0, val nativeReturned: Int = 0, val nativeStage: String? = null,
        val initialLocalCheckReturned: Boolean = false
    )
    data class WorkerFailure(val stage: String?, val reason: String)

    data class Report(
        val installedApps: Int, val appApksAttempted: Int,
        val sharedFilesAttempted: Int, val hashed: Int, val nativeChecked: Int,
        val matches: Int, val incomplete: Int, val structuralWarnings: Int,
        val truncated: Boolean, val sharedStorageGranted: Boolean,
        val signaturesReady: Boolean, val findings: List<Finding>,
        val storedApksAttempted: Int = 0,
        val nativeInstalledAttempts: Int = 0,
        val nativeSharedAttempts: Int = 0,
        val incompleteReasons: Map<String, Int> = emptyMap(),
        val testSamples: Int = 0,
        val inventoryIssues: Int = 0,
        val workerFailures: Int = 0,
        val nativePaused: Boolean = false,
        val workerFailureStages: List<String> = emptyList(),
        val yaraPaused: Boolean = false,
        val clamavCompleted: Int = 0,
        val yaraCompleted: Int = 0,
        val stopReason: StopReason? = null,
        val retryTargets: List<RetryTarget> = emptyList(),
        val targetedRetry: Boolean = false,
        val reusedChecks: Int = 0,
        val localClamavCompleted: Int = 0,
        val officialClamavCompleted: Int = 0,
        val workerFailureReasons: Map<WorkerFailure, Int> = emptyMap(),
        val quickScan: Boolean = false,
        val elapsedMillis: Long = 0,
        val firstNativeResultMillis: Long? = null,
        val reusedLocalChecks: Int = 0,
        val refreshedQueuedApps: Int = 0,
        val retryLimitsReached: Int = 0,
        val extraDeepChecks: Int = 0
    )

    companion object {
        private const val MAX_APK_FILES = 1400
        private const val MAX_SHARED_FILES = 4000
        internal const val MAX_RETRY_TARGETS = MAX_APK_FILES + MAX_SHARED_FILES
        private const val MAX_DIRECTORIES = 1600
        private const val MAX_DEPTH = 12
        internal const val MAX_RUNTIME_MS = 8 * 60_000L
        private const val MAX_HASH_BYTES = 256L * 1024 * 1024
        fun sharedStorageGranted(): Boolean = when {
            BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY -> false
            Build.VERSION.SDK_INT >= 30 -> Environment.isExternalStorageManager()
            else -> true // Android <= 10: request READ_EXTERNAL_STORAGE in the direct-build UI.
        }
    }

    private fun preferredApp(flags: Int): Boolean =
        flags and ApplicationInfo.FLAG_SYSTEM == 0 || flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0

    /** Injectable limits for emulator QA; never exceed production ceilings. */
    data class Limits(
        val apkFiles: Int = MAX_APK_FILES,
        val sharedFiles: Int = MAX_SHARED_FILES,
        val nativeChecks: Int = DeepScanBudget.MAX_ATTEMPTS,
        val durationMs: Long = MAX_RUNTIME_MS,
        val hashBytes: Long = MAX_HASH_BYTES
    ) {
        init {
            require(apkFiles in 1..MAX_APK_FILES)
            require(sharedFiles in 1..MAX_SHARED_FILES)
            require(nativeChecks in 0..DeepScanBudget.MAX_ATTEMPTS)
            require(durationMs in 1..MAX_RUNTIME_MS)
            require(hashBytes in 1..MAX_HASH_BYTES)
        }
    }

    fun run(
        context: Context,
        includeSharedStorage: Boolean,
        cancelled: () -> Boolean = { false },
        progress: (Progress) -> Unit = {},
        limits: Limits = Limits(),
        retryTargets: List<RetryTarget>? = null,
        screenInteractive: () -> Boolean = { true },
        deferOfficialOnResume: Boolean = false,
        quickScan: Boolean = false,
        reuseCompletedTargets: Boolean = false,
        onPendingNativeChecks: (List<RetryTarget>, Boolean) -> Unit = { _, _ -> },
        onFirstFinding: () -> Unit = {}
    ): Report {
        val start = SystemClock.elapsedRealtime()
        fun stopped() = cancelled() || Thread.currentThread().isInterrupted ||
            SystemClock.elapsedRealtime() - start > limits.durationMs

        progress(Progress(0, 0, "inventory"))
        val canReadShared = includeSharedStorage && sharedStorageGranted()
        val packageManager = context.packageManager
        val applications = runCatching {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else packageManager.getInstalledPackages(0)
        }.getOrNull()
        // Spend the initial content-scan budget on user-installed/updated apps.
        // The deep scan also reaches factory packages within the visible scope.
        val packages = applications.orEmpty()
            .mapNotNull { info -> info.applicationInfo?.let { InstalledPackage(it, info.lastUpdateTime) } }
            .filter { retryTargets != null || !quickScan || preferredApp(it.app.flags) }
            .sortedWith(compareBy<InstalledPackage> { !preferredApp(it.app.flags) }
                .thenByDescending { it.updatedAt }.thenBy { it.app.packageName })
        progress(Progress(0, packages.size, "apps"))
        val signatures = SignatureRepository(context).loadScanSignatures()
        val cache = signatures?.let {
            CompletedDeviceChecks(context, it).also { store -> runCatching { store.trim() } }
        }
        try {
            return inspect(context, canReadShared, includeSharedStorage, packages, applications != null, signatures, cache,
                start, cancelled, ::stopped, progress,
                limits.copy(nativeChecks = DeepScanBudget.limit(limits.nativeChecks, quickScan, retryTargets != null)),
                retryTargets, screenInteractive, deferOfficialOnResume, quickScan, reuseCompletedTargets,
                onPendingNativeChecks, onFirstFinding)
        } finally {
            runCatching { cache?.close() }
        }
    }

    private fun inspect(
        context: Context,
        canReadShared: Boolean,
        includeSharedStorage: Boolean,
        packages: List<InstalledPackage>,
        inventoryAvailable: Boolean,
        signatures: Map<String, String>?,
        cache: CompletedDeviceChecks?,
        start: Long,
        cancelled: () -> Boolean,
        stopped: () -> Boolean,
        progress: (Progress) -> Unit,
        limits: Limits,
        retryTargets: List<RetryTarget>?,
        screenInteractive: () -> Boolean,
        deferOfficialOnResume: Boolean,
        quickScan: Boolean,
        reuseCompletedTargets: Boolean,
        onPendingNativeChecks: (List<RetryTarget>, Boolean) -> Unit,
        onFirstFinding: () -> Unit
    ): Report {
        val allocation = NativeScanAllocation(limits.nativeChecks, canReadShared)
        val hashEngine = HashSignatureEngine(signatures,
            StreamScanner(maxBytes = limits.hashBytes,
                maxDurationNanos = 25_000_000_000L,
                signatures = signatures.orEmpty()))
        var apkAttempted = 0
        var sharedAttempted = 0
        var hashed = 0
        var reusedChecks = 0
        var reusedLocalChecks = 0
        var refreshedQueuedApps = 0
        var retryLimitsReached = 0
        var nativeChecked = 0
        var nativeReturned = 0
        var firstNativeResultMillis: Long? = null
        var initialLocalReport: Pair<File, NativeScannerBridge.Report>? = null
        var nativeInstalledAttempts = 0
        var nativeSharedAttempts = 0
        val pending = ArrayList<NativeCandidate>(limits.nativeChecks)
        val retryable = ArrayList<RetryTarget>(DeepScanBudget.BATCH_SIZE)
        val interruptedWork = ArrayList<RetryTarget>()
        val deferred = ArrayList<RetryTarget>()
        var localClamavCompleted = 0
        var officialClamavCompleted = 0
        var clamavCompleted = 0
        var yaraCompleted = 0
        val recovery = DeviceNativeScanRecovery(OfficialClamDatabase.bundled)
        val failureStages = linkedSetOf<String>()
        val failureReasons = linkedMapOf<WorkerFailure, Int>()
        var recordedFailures = 0
        val apkInspector = ApkStructureInspector()
        var storedApksAttempted = 0
        var matched = 0
        var testSamples = 0
        var incomplete = 0
        var inventoryIssues = if (inventoryAvailable) 0 else 1
        var structuralWarnings = 0
        var truncated = false
        val findings = ArrayList<Finding>(16)
        fun addFinding(finding: Finding) {
            if (findings.isEmpty()) onFirstFinding()
            if (findings.size < 20) findings.add(finding)
        }
        val incompleteReasons = linkedMapOf<String, Int>()
        fun reason(text: String) { incompleteReasons[text.take(120)] = (incompleteReasons[text.take(120)] ?: 0) + 1 }
        val processed = HashSet<String>()
        var notifiedAt = 0
        var notifiedPhase = "apps"
        var notifiedTime = SystemClock.elapsedRealtime()

        fun emitProgress(phase: String, stage: String? = null) {
            notifiedPhase = phase
            progress(Progress(apkAttempted + sharedAttempted, packages.size, phase,
                apkAttempted, sharedAttempted, nativeChecked, hashed, nativeReturned, stage,
                initialLocalReport != null))
        }

        fun notifyProgress(phase: String) {
            val attempted = apkAttempted + sharedAttempted
            val now = SystemClock.elapsedRealtime()
            if (phase != notifiedPhase || attempted - notifiedAt >= 12 ||
                (attempted != notifiedAt && (attempted == 1 || now - notifiedTime >= 250))) {
                notifiedAt = attempted
                notifiedTime = now
                notifiedPhase = phase
                emitProgress(phase)
            }
        }

        fun recordFirstNativeResult(report: NativeScannerBridge.Report) {
            if (firstNativeResultMillis == null &&
                (report.localClamavSha256 != null || report.clamav !is AntivirusEngine.Verdict.Incomplete ||
                    report.yaraX !is AntivirusEngine.Verdict.Incomplete)) {
                firstNativeResultMillis = SystemClock.elapsedRealtime() - start
            }
        }

        fun complete(candidate: NativeCandidate, unavailable: String? = null) {
            val (target, hashVerdict, issues) = candidate
            val (file, display) = target
            val skip = when {
                stopped() -> "scan-stopped"
                unavailable != null -> unavailable
                recovery.mode == DeviceNativeScanRecovery.Mode.PAUSED -> "native-paused-after-worker-failures"
                else -> null
            }
            val native = if (skip == null) {
                nativeChecked++
                if (target.installed) nativeInstalledAttempts++ else nativeSharedAttempts++
                emitProgress("deep")
                val deferredOfficialReason = when {
                    !OfficialClamDatabase.bundled -> null
                    quickScan -> "clamav-official-deferred-quick-scan"
                    deferOfficialOnResume -> "clamav-official-deferred-on-resume"
                    !screenInteractive() -> "clamav-official-deferred-screen-off"
                    else -> null
                }
                recovery.scan(stopped, observe = { report ->
                    if (recovery.failures > recordedFailures) {
                        recordedFailures = recovery.failures
                        report.interruptedStage?.let(failureStages::add)
                        val failure = report.clamav as AntivirusEngine.Verdict.Incomplete
                        val detail = WorkerFailure(report.interruptedStage, failure.reason)
                        failureReasons[detail] = (failureReasons[detail] ?: 0) + 1
                    }
                }) { allowOfficial, allowYara ->
                    val cachedLocal = initialLocalReport?.takeIf {
                        it.first == file && (it.second.localClamavSha256 != null ||
                            it.second.yaraX !is AntivirusEngine.Verdict.Incomplete)
                    }?.second
                    fun scanLocal() = if (allowYara && cachedLocal != null) cachedLocal
                    else NativeScannerBridge.scan(context, Uri.fromFile(file), allowOfficial = false, allowYara,
                        onStage = { emitProgress("deep", it.name) }, cancelled = stopped)
                    var deferred = deferredOfficialReason
                    val report = if (allowOfficial && deferred == null) {
                        var screenTurnedOff = false
                        val attempted = NativeScannerBridge.scan(context, Uri.fromFile(file), allowOfficial = true, allowYara,
                            onStage = { emitProgress("deep", it.name) }, cancelled = {
                                if (!screenInteractive()) screenTurnedOff = true
                                stopped() || screenTurnedOff
                            })
                        if (screenTurnedOff && !stopped()) {
                            deferred = "clamav-official-deferred-screen-off"
                            scanLocal()
                        } else attempted
                    } else scanLocal()
                    if (deferred != null && report.clamav ==
                        AntivirusEngine.Verdict.Incomplete("clamav-official-skipped-after-worker-exit")) {
                        report.copy(clamav = AntivirusEngine.Verdict.Incomplete(deferred))
                    } else report
                }.also {
                    recordFirstNativeResult(it)
                    nativeReturned++
                    emitProgress("deep")
                }
            } else null
            val clam = native?.clamav
                ?: AntivirusEngine.Verdict.Incomplete(requireNotNull(skip))
            val yara = native?.yaraX
                ?: AntivirusEngine.Verdict.Incomplete(requireNotNull(skip))
            if (quickScan && issues.isEmpty() && native != null &&
                hashVerdict is AntivirusEngine.Verdict.NoKnownMatch && hashVerdict.canReuseQuickCheck(native)) {
                candidate.cacheKey?.let { key -> runCatching {
                    cache?.let { it.record(it.localKey(key)) }
                } }
            }
            val hashedSha = when (hashVerdict) {
                is AntivirusEngine.Verdict.Detected -> hashVerdict.sha256
                is AntivirusEngine.Verdict.NoKnownMatch -> hashVerdict.sha256
                is AntivirusEngine.Verdict.Incomplete -> null
            }
            if (hashedSha != null && native?.localClamavSha256 == hashedSha) localClamavCompleted++
            if (hashedSha != null && native?.officialClamavSha256 == hashedSha) officialClamavCompleted++
            if (clam !is AntivirusEngine.Verdict.Incomplete) clamavCompleted++
            if (yara !is AntivirusEngine.Verdict.Incomplete) yaraCompleted++
            fun addIncomplete(reports: List<EngineConsensus.Report>) = reports.forEach {
                (it.verdict as? AntivirusEngine.Verdict.Incomplete)?.let { verdict ->
                    issues.add(verdict.reason.removePrefix("INCOMPLETE:"))
                }
            }
            when (val consensus = AutomaticScanVerdicts.evaluate(hashVerdict, clam, yara)) {
                is EngineConsensus.Decision.Threat -> {
                    val diagnosticOnly = consensus.detections.all {
                        ThreatFamily.classify((it.verdict as AntivirusEngine.Verdict.Detected).threatName) == ThreatFamily.Kind.TEST_SAMPLE
                    }
                    if (diagnosticOnly) testSamples++ else matched++
                    val match = consensus.detections.first().verdict
                        as AntivirusEngine.Verdict.Detected
                    addFinding(Finding(display, match.threatName, true, consensus.detections.map { it.engineId }))
                    // A confirmed detection may coexist with an unavailable engine.
                    // The report should still expose the incomplete coverage.
                    addIncomplete(consensus.incomplete)
                }
                is EngineConsensus.Decision.NoKnownMatch -> {
                    if (issues.isEmpty() && hashVerdict is AntivirusEngine.Verdict.NoKnownMatch &&
                        hashVerdict.sameContent(clam) && hashVerdict.sameContent(yara)) {
                        candidate.cacheKey?.let { key -> runCatching { cache?.record(key) } }
                    }
                }
                is EngineConsensus.Decision.Inconclusive -> {
                    addIncomplete(consensus.incomplete)
                    if (consensus.reason != "scan-incomplete") issues.add(consensus.reason)
                    if (consensus.uncorroboratedDetections.isNotEmpty()) {
                        addFinding(Finding(display, "File changed between engine scans; rescan required", false))
                    }
                }
            }
        }

        fun record(target: RetryTarget, issues: MutableSet<String>): NativeCandidate? {
            val (file, display, installedApp, isSplit) = target
            val apk = installedApp || file.name.endsWith(".apk", ignoreCase = true)
            val archived = apk || file.name.endsWith(".zip", ignoreCase = true)
            if (stopped()) { truncated = true; issues.add("scan-stopped"); return null }
            if (!file.isFile || !file.canRead() || file.length() <= 0 ||
                file.length() > limits.hashBytes) {
                issues.add("file-unreadable-empty-or-size-limit")
                return null
            }
            // All three engines must describe the same immutable file snapshot.
            // The SHA-256 adapter reads first; native JNI copies a second time.
            // A changed input invalidates an apparent detection rather than
            // silently treating two different versions as one malicious file.
            val hashVerdict = hashEngine.scan({ file.inputStream() }, stopped)
            if (hashVerdict is AntivirusEngine.Verdict.NoKnownMatch ||
                hashVerdict is AntivirusEngine.Verdict.Detected) {
                hashed++ // Number of successfully computed SHA-256 hashes.
            }
            val structuralCheck = apk && file.length() <= 32L * 1024 * 1024
            val key = (hashVerdict as? AntivirusEngine.Verdict.NoKnownMatch)?.let {
                cache?.key(it.sha256, apk, isSplit, structuralCheck)
            }
            if ((retryTargets == null || reuseCompletedTargets) && key != null && cache != null && !stopped()) {
                if (runCatching { cache.contains(key) }.getOrDefault(false)) {
                    reusedChecks++
                    return null
                }
                if (quickScan && runCatching { cache.contains(cache.localKey(key)) }.getOrDefault(false)) {
                    reusedLocalChecks++
                    issues.add("clamav-official-deferred-quick-scan")
                    return null
                }
            }
            var structuralWarning = false
            if (structuralCheck && !stopped()) {
                when (val parsed = runCatching {
                    file.inputStream().use { apkInspector.inspect(it, requireDex = !isSplit, stopped) }
                }.getOrNull()) {
                    is ApkStructureInspector.Result.Complete ->
                        if (parsed.summary.unsafePaths > 0) {
                            structuralWarnings++
                            structuralWarning = true
                            addFinding(Finding(display, "Unsafe APK archive paths", false))
                        }
                    is ApkStructureInspector.Result.Incomplete ->
                        issues.add("apk-structure-${parsed.reason}")
                    null -> issues.add("apk-structure-incomplete")
                }
            }
            val candidate = NativeCandidate(target, hashVerdict, issues, key.takeUnless { structuralWarning })
            val unavailable = when {
                file.length() > NativeScannerBridge.inputLimit -> "copy-size-limit"
                retryTargets != null && pending.size >= limits.nativeChecks -> "native-budget-limit"
                retryTargets == null && !allocation.reserve(installedApp, archived) -> "native-budget-limit"
                else -> null
            }
            if (unavailable == null) return candidate
            complete(candidate, unavailable)
            return null
        }

        fun countIssues(issues: Set<String>, target: RetryTarget, evidenceKey: String? = null) {
            if (issues.isNotEmpty()) {
                incomplete++
                issues.forEach(::reason)
                if ("scan-stopped" in issues || ("scanner-interrupted" in issues && stopped())) {
                    interruptedWork.add(target)
                } else if ("native-budget-limit" in issues || "native-extension-deferred" in issues ||
                    "clamav-official-deferred-quick-scan" in issues) {
                    deferred.add(target)
                } else {
                    val next = ScanRetryPolicy.next(target, issues, evidenceKey)
                    if (next != null) retryable.add(next)
                    else if ("retry-source-unavailable" !in issues) retryLimitsReached++
                }
            }
        }

        fun recordOrCountFailure(target: RetryTarget) {
            val file = target.file
            val issues = linkedSetOf<String>()
            val candidate = try {
                record(target, issues)
            } catch (_: java.io.IOException) {
                issues.add("file-read-failed")
                null
            } catch (_: SecurityException) {
                issues.add("file-read-failed")
                null
            }
            if (candidate == null) countIssues(issues, target)
            else pending.add(candidate)
            // Show the first local engine result before a cold official database load.
            // This probe remains queued for normal coverage and is counted only once.
            if (candidate != null && retryTargets == null && initialLocalReport == null &&
                file.length() <= 64L * 1024 * 1024 && !stopped()) {
                // A failed probe must not be reused as the result for this file.
                emitProgress("quick")
                val report = NativeScannerBridge.scan(context, Uri.fromFile(file), allowOfficial = false,
                    onStage = { emitProgress("quick", it.name) }, cancelled = stopped)
                recordFirstNativeResult(report)
                initialLocalReport = file to report
                emitProgress("quick")
            }
        }

        if (retryTargets != null) {
            val queuedPackages = retryTargets.asSequence().filter { it.installed }.mapNotNull { it.packageName }.toSet()
            val livePackages = packages.filter { it.app.packageName in queuedPackages }
                .associate { it.app.packageName to it.targets() }
            val installedPaths = packages.flatMap { listOfNotNull(it.app.sourceDir) + it.app.splitSourceDirs.orEmpty() }.toSet()
            val replacements = retryTargets.asSequence().filter { it.installed }.mapNotNull { target ->
                val name = target.packageName ?: return@mapNotNull null
                val live = livePackages[name].orEmpty()
                if (live.isNotEmpty() && live.none { it.file == target.file &&
                        (target.packageUpdatedAt == null || it.packageUpdatedAt == target.packageUpdatedAt) }) name
                else null
            }.toSet()
            refreshedQueuedApps = replacements.size
            val refreshed = packages.filter { it.app.packageName in replacements }
                .flatMap { livePackages.getValue(it.app.packageName) }
            val root = if (canReadShared) runCatching {
                Environment.getExternalStorageDirectory().canonicalFile
            }.getOrNull() else null
            val ordered = (refreshed + retryTargets.filterNot { it.installed && it.packageName in replacements })
                .distinctBy { it.file.path }
            val remaining = ordered.take(MAX_RETRY_TARGETS)
            if (ordered.size > remaining.size) truncated = true
            val selected = remaining.take(DeepScanBudget.BATCH_SIZE)
            deferred.addAll(remaining.drop(selected.size))
            for ((index, target) in selected.withIndex()) {
                if (stopped()) {
                    deferred.addAll(0, selected.drop(index))
                    break
                }
                if (target.installed) apkAttempted++ else sharedAttempted++
                notifyProgress(if (target.installed) "apps" else "files")
                val temporarilyUnavailable = (target.installed && !inventoryAvailable) ||
                    (!target.installed && root == null)
                if (temporarilyUnavailable) {
                    incomplete++
                    reason(if (target.installed) "retry-inventory-unavailable" else "retry-storage-unavailable")
                    deferred.add(target)
                    continue
                }
                val allowed = if (target.installed) {
                    target.packageName?.let { name -> livePackages[name].orEmpty().any { it.file == target.file } }
                        ?: (target.file.path in installedPaths)
                } else {
                    root != null && runCatching {
                        val path = target.file.canonicalPath
                        val prefix = root.path + File.separator
                        val relative = path.removePrefix(prefix).lowercase(java.util.Locale.ROOT)
                        path == target.file.absolutePath && path.startsWith(prefix) &&
                            !relative.startsWith("android/data/") && !relative.startsWith("android/obb/")
                    }.getOrDefault(false)
                }
                if (allowed) recordOrCountFailure(target)
                else countIssues(setOf("retry-source-unavailable"), target)
            }
        } else {
            for (app in packages) {
                if (stopped() || apkAttempted >= limits.apkFiles) {
                    truncated = true
                    break
                }
                val targets = app.targets()
                if (targets.isEmpty()) {
                    inventoryIssues++
                    continue
                }
                for (target in targets) {
                    if (stopped() || apkAttempted >= limits.apkFiles) {
                        truncated = true
                        break
                    }
                    if (!processed.add(target.file.path)) continue
                    apkAttempted++
                    notifyProgress("apps")
                    recordOrCountFailure(target)
                }
            }

            if (canReadShared && !stopped()) {
                notifyProgress("files")
                val root = Environment.getExternalStorageDirectory()
                val rootCanonical = runCatching { root.canonicalPath }.getOrNull()
                if (rootCanonical == null || !root.isDirectory || !root.canRead()) {
                    inventoryIssues++
                } else {
                    val queue = ArrayDeque<Pair<File, Int>>()
                    queue.add(root to 0)
                    var dirs = 0
                    while (queue.isNotEmpty()) {
                        if (stopped() || sharedAttempted >= limits.sharedFiles ||
                            dirs >= MAX_DIRECTORIES) {
                            truncated = true
                            break
                        }
                        val (dir, depth) = queue.removeFirst()
                        dirs++
                        try {
                            Files.newDirectoryStream(dir.toPath()).use { entries ->
                                for (path in entries) {
                                    val entry = path.toFile()
                                    if (stopped() || sharedAttempted >= limits.sharedFiles) {
                                        truncated = true
                                        break
                                    }
                                    if (runCatching { Files.isSymbolicLink(entry.toPath()) }.getOrDefault(true))
                                        continue
                                    val canonical = runCatching { entry.canonicalPath }.getOrNull()
                                    if (canonical == null ||
                                        !canonical.startsWith(rootCanonical + File.separator)) {
                                        inventoryIssues++
                                        continue
                                    }
                                    if (entry.isDirectory) {
                                        if (depth == 0 && entry.name.equals("Android", true)) {
                                            // Android/data and obb are private/restricted.
                                            // Scanning everything else avoids false coverage.
                                            entry.listFiles()?.filterNot {
                                                it.name.equals("data", true) ||
                                                    it.name.equals("obb", true)
                                            }?.forEach {
                                                if (it.isDirectory && depth + 2 <= MAX_DEPTH)
                                                    queue.add(it to 2)
                                            }
                                        } else if (depth < MAX_DEPTH) {
                                            queue.add(entry to (depth + 1))
                                        } else truncated = true
                                        continue
                                    }
                                    if (!entry.isFile || !processed.add(canonical)) continue
                                    sharedAttempted++
                                    if (entry.name.endsWith(".apk", ignoreCase = true))
                                        storedApksAttempted++
                                    notifyProgress("files")
                                    recordOrCountFailure(RetryTarget(File(canonical),
                                        entry.name.replace('\n', ' ').take(90), false, false))
                                }
                            }
                        } catch (_: java.io.IOException) {
                            inventoryIssues++
                        } catch (_: java.nio.file.DirectoryIteratorException) {
                            inventoryIssues++
                        } catch (_: SecurityException) {
                            inventoryIssues++
                        }
                    }
                }
            }
        }
        if (pending.isNotEmpty() && !stopped()) notifyProgress("deep")
        // Within the reserved budgets, run installed apps (newest first), then shared archives.
        val nativeCandidates = pending.sortedBy { candidate ->
            when {
                candidate.target.installed -> 0
                candidate.target.file.extension.equals("apk", true) || candidate.target.file.extension.equals("zip", true) -> 1
                else -> 2
            }
        }
        if (retryTargets == null && !stopped()) {
            // Findings live in the session report. Revisit the inventory following an interrupted
            // scan with findings so the next report cannot silently drop their evidence.
            val canResumeFromQueue = !truncated && inventoryIssues == 0 && findings.isEmpty() &&
                (!includeSharedStorage || canReadShared)
            onPendingNativeChecks((nativeCandidates.map { it.target } + deferred + retryable)
                .distinctBy { it.file.path }, canResumeFromQueue)
        }
        nativeCandidates.forEach { candidate ->
            val deferredExtra = nativeChecked >= DeepScanBudget.BATCH_SIZE && !stopped() &&
                !DeepScanBudget.mayAttempt(nativeChecked, screenInteractive(),
                    workerHealthy = recovery.failures == 0 && recovery.mode != DeviceNativeScanRecovery.Mode.PAUSED,
                    completedContentCheck = if (OfficialClamDatabase.bundled)
                        officialClamavCompleted > 0 else localClamavCompleted > 0 || yaraCompleted > 0)
            complete(candidate, "native-extension-deferred".takeIf { deferredExtra })
            countIssues(candidate.issues, candidate.target, candidate.cacheKey)
        }
        val stopReason = when {
            cancelled() || Thread.currentThread().isInterrupted -> StopReason.CANCELLED
            SystemClock.elapsedRealtime() - start > limits.durationMs -> StopReason.TIME_LIMIT
            truncated -> StopReason.COVERAGE_LIMIT
            else -> null
        }
        notifyProgress("done")
        return Report(
            packages.size, apkAttempted, sharedAttempted, hashed, nativeChecked,
            matched, incomplete, structuralWarnings, stopReason != null,
            canReadShared, signatures != null, findings,
            storedApksAttempted, nativeInstalledAttempts, nativeSharedAttempts,
            incompleteReasons.toMap(), testSamples, inventoryIssues, recovery.failures,
            recovery.mode == DeviceNativeScanRecovery.Mode.PAUSED, failureStages.toList(),
            recovery.yaraPaused, clamavCompleted, yaraCompleted, stopReason,
            (interruptedWork + deferred + retryable).distinctBy { it.file.path },
            retryTargets != null, reusedChecks, localClamavCompleted, officialClamavCompleted,
            failureReasons.toMap(), quickScan, SystemClock.elapsedRealtime() - start, firstNativeResultMillis,
            reusedLocalChecks, refreshedQueuedApps, retryLimitsReached,
            (nativeChecked - DeepScanBudget.BATCH_SIZE).coerceAtLeast(0)
        )
    }
}
