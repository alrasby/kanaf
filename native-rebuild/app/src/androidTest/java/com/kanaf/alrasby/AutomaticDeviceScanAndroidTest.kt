package com.kanaf.alrasby

import android.app.ActivityManager
import android.os.PowerManager
import android.os.SystemClock
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.kanaf.alrasby.engine.AutomaticDeviceScan
import com.kanaf.alrasby.engine.ProtectionHealth
import com.kanaf.alrasby.engine.ScanRetryQueue
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.runBlocking
import kotlin.coroutines.EmptyCoroutineContext

/**
 * Actual Android package enumeration and bounded APK access, not a UI mock.
 * Native scans intentionally disabled here; partial work must stay incomplete.
 */
@RunWith(AndroidJUnit4::class)
class AutomaticDeviceScanAndroidTest {
    @Test fun savedCoverageSeparatesWholeScopeAndFollowUpCounts() {
        val target = InstrumentationRegistry.getInstrumentation().targetContext
        val isolated = object : android.content.ContextWrapper(target) {
            override fun getSharedPreferences(name: String, mode: Int) =
                super.getSharedPreferences("coverage_test_$name", mode)
        }
        val preferences = isolated.getSharedPreferences("kanaf_protection_health", 0)
        preferences.edit().clear().putLong("last_scan", 1L).putInt("matches", 2).commit()
        try {
            assertTrue(ProtectionHealth.scanCoverageSummary(isolated, false).contains("unrecorded scope"))
            val deep = AutomaticDeviceScan.Report(installedApps = 120, appApksAttempted = 120,
                sharedFilesAttempted = 0, hashed = 120, nativeChecked = 105, matches = 2,
                incomplete = 15, structuralWarnings = 0, truncated = true,
                sharedStorageGranted = false, signaturesReady = true,
                findings = listOf(AutomaticDeviceScan.Finding("private-file.apk", "Example", true)))
            ProtectionHealth.recordScan(isolated, deep)
            ProtectionHealth.recordScan(isolated, deep.copy(appApksAttempted = 5, hashed = 5, nativeChecked = 4,
                matches = 0, incomplete = 1, truncated = false, findings = emptyList(), targetedRetry = true))
            val saved = ProtectionHealth.scanCoverageSummary(isolated, false)
            assertTrue(saved.contains("105 of 120 fully inspected · 15 incomplete · 2 matches"))
            assertTrue(saved.contains("4 of 5 fully inspected · 1 incomplete · 0 matches"))
            assertTrue(saved.contains("outside this attempt's coverage"))
            assertFalse(saved.contains("private-file.apk"))
            assertFalse(ProtectionHealth.scanCoverageSummary(isolated, false, includeBatch = false).contains("follow-up"))
            ProtectionHealth.recordScan(isolated, deep.copy(quickScan = true))
            val refreshed = ProtectionHealth.scanCoverageSummary(isolated, false)
            assertTrue(refreshed.contains("Last quick scan"))
            assertFalse(refreshed.contains("Last follow-up"))
        } finally {
            preferences.edit().clear().commit()
        }
    }

    @Test fun activeDeviceScanKeepsItsOwnerAfterActivityRecreation() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            lateinit var session: DeviceScanSession
            scenario.onActivity { activity ->
                session = ViewModelProvider(activity)[DeviceScanSession::class.java]
                session.start(includeSharedStorage = false)
                assertTrue(session.state.value.active)
            }
            scenario.recreate()
            scenario.onActivity { replacement ->
                assertSame(session, ViewModelProvider(replacement)[DeviceScanSession::class.java])
                assertTrue(session.state.value.active || session.state.value.result != null)
                session.stop()
            }
            val deadline = SystemClock.elapsedRealtime() + 5_000
            while (session.state.value.active && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(50)
            assertFalse(session.state.value.active)
        }
    }

    @Test fun foregroundScanContinuesAfterActivityClosesAndScreenSleeps() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val power = context.getSystemService(PowerManager::class.java)
        val manager = context.getSystemService(ActivityManager::class.java)
        val target = AutomaticDeviceScan.RetryTarget(java.io.File(context.applicationInfo.sourceDir),
            context.packageName, installed = true, isSplit = false)
        lateinit var session: DeviceScanSession
        fun shell(command: String) = android.os.ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand(command)
        ).bufferedReader().use { it.readText() }
        fun await(timeoutMs: Long, ready: () -> Boolean): Boolean {
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            while (!ready() && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(100)
            return ready()
        }

        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                scenario.onActivity { activity ->
                    session = ViewModelProvider(activity)[DeviceScanSession::class.java]
                    session.start(includeSharedStorage = false, retryTargets = listOf(target))
                }
                @Suppress("DEPRECATION")
                val foreground = await(5_000) {
                    manager.getRunningServices(50).any {
                        it.service.className == DeviceScanService::class.java.name && it.foreground
                    }
                }
                assertTrue("Scan has a foreground service", foreground)
                shell("input keyevent KEYCODE_SLEEP")
                assertTrue("Screen is off", await(5_000) { !power.isInteractive })
                assertTrue("Scan still running when screen goes off", session.state.value.active)
            }
            assertTrue("Scan produced a report with the Activity closed",
                await(200_000) { session.state.value.result?.isSuccess == true })
            assertFalse("Screen stayed off through completion", power.isInteractive)
            val report = session.state.value.result!!.getOrThrow()
            assertEquals(1, report.appApksAttempted)
            assertEquals(1, report.hashed)
            assertEquals(1, report.nativeChecked)
        } finally {
            (context.applicationContext as KanafApplication).deviceScan.stop()
            shell("input keyevent KEYCODE_WAKEUP")
            shell("wm dismiss-keyguard")
        }
    }

    @Test fun interruptionReportRestoresLastPhaseCounterAndOriginalBuild() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = context.getSharedPreferences("device_scan_checkpoint", 0)
        prefs.edit().clear().putInt("attempted", 1224).putString("phase", "files")
            .putString("build", "previous").commit()
        try {
            val controller = DeviceScanController(context.applicationContext as KanafApplication)
            controller.restoreInterruption(CoroutineScope(EmptyCoroutineContext))
            val interruption = checkNotNull(controller.state.value.interruption)
            assertFalse(controller.state.value.active)
            assertEquals(1224, interruption.attempted)
            assertTrue(interruption.description().en.contains("shared files"))
            assertTrue(interruption.description().en.contains("Build previous"))
        } finally {
            prefs.edit().clear().commit()
        }
    }

    @Test fun appOnlyScanIsBoundedAndHonestAboutUnavailableNativeChecks() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val started = android.os.SystemClock.elapsedRealtime()
        val signatures = com.kanaf.alrasby.engine.SignatureRepository(context).loadScanSignatures().orEmpty()
        assertTrue("File scanning has bundled Android signatures", signatures.values.any { it.startsWith("Android.") })
        val updates = mutableListOf<AutomaticDeviceScan.Progress>()
        var inventoryComplete: Boolean? = null
        val result = AutomaticDeviceScan().run(
            context, includeSharedStorage = false,
            progress = updates::add,
            onPendingNativeChecks = { _, complete -> inventoryComplete = complete },
            limits = AutomaticDeviceScan.Limits(
                apkFiles = 5, sharedFiles = 1, nativeChecks = 0,
                durationMs = 20_000L, hashBytes = 16L * 1024 * 1024
            )
        )
        assertTrue("Expected installed packages", result.installedApps > 0)
        assertTrue("Must attempt an APK", result.appApksAttempted > 0)
        assertEquals("No shared file reads without permission", 0, result.sharedFilesAttempted)
        assertFalse("App-only scan must not claim shared storage", result.sharedStorageGranted)
        assertEquals("Native engine deliberately unavailable", 0, result.nativeChecked)
        assertTrue("Unavailable engine must not become clean", result.incomplete > 0)
        assertTrue("App-only QA must be bounded", result.appApksAttempted <= 5)
        assertEquals("A capped inventory must keep inventory resumption available", false, inventoryComplete)
        assertTrue("Bounded scan must terminate",
            android.os.SystemClock.elapsedRealtime() - started < 35_000L)
        assertEquals("inventory", updates.first().phase)
        assertEquals("apps", updates[1].phase)
        assertEquals(result.installedApps, updates[1].applications)
        assertEquals(0, updates[1].appApks)
        assertEquals(1, updates.first { it.appApks > 0 }.appApks)
        assertTrue(result.incomplete <= result.appApksAttempted)
        assertTrue(result.incompleteReasons.values.all { it <= result.incomplete })
        assertEquals("done", updates.last().phase)
        val cancelled = AutomaticDeviceScan().run(context, includeSharedStorage = false, cancelled = { true })
        assertEquals(AutomaticDeviceScan.StopReason.CANCELLED, cancelled.stopReason)
        assertEquals(0, cancelled.appApksAttempted)
    }

    @Test fun quickScanRunsLocalEnginesWithoutLoadingTheOfficialDatabase() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val target = AutomaticDeviceScan.RetryTarget(java.io.File(context.applicationInfo.sourceDir),
            context.packageName, installed = true, isSplit = false)
        val updates = mutableListOf<AutomaticDeviceScan.Progress>()
        val report = AutomaticDeviceScan().run(context, includeSharedStorage = false, quickScan = true,
            retryTargets = listOf(target), progress = updates::add)

        assertTrue(report.quickScan)
        assertEquals(1, report.hashed)
        assertEquals(1, report.localClamavCompleted)
        assertEquals(0, report.officialClamavCompleted)
        assertEquals(1, report.incompleteReasons["clamav-official-deferred-quick-scan"])
        assertFalse(updates.any { it.nativeStage == "CLAMAV_OFFICIAL" })
        val first = checkNotNull(report.firstNativeResultMillis)
        assertTrue(first in 0..report.elapsedMillis)
        InstrumentationRegistry.getInstrumentation().sendStatus(2, android.os.Bundle().apply {
            putString("kanaf_timing", "single-installed-apk first_engine_ms=$first total_ms=${report.elapsedMillis}")
        })
    }

    @Test fun repeatedQuickScanReusesLocalEvidenceButStillQueuesTheOfficialCheck() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val testApk = java.io.File(instrumentation.context.applicationInfo.sourceDir)
        val target = AutomaticDeviceScan.RetryTarget(testApk, "Android test fixture",
            installed = true, isSplit = false)
        fun scan(quick: Boolean, reuse: Boolean, nativeChecks: Int = 1) =
            AutomaticDeviceScan().run(context, includeSharedStorage = false, quickScan = quick,
                retryTargets = listOf(target), reuseCompletedTargets = reuse,
                limits = AutomaticDeviceScan.Limits(nativeChecks = nativeChecks))

        val first = scan(quick = true, reuse = false)
        assertEquals(1, first.localClamavCompleted)
        assertEquals(1, first.yaraCompleted)
        assertEquals(listOf(target), first.retryTargets)
        val repeated = scan(quick = true, reuse = true)
        assertEquals(1, repeated.hashed)
        assertEquals(1, repeated.reusedLocalChecks)
        assertEquals(0, repeated.nativeChecked)
        assertEquals(0, repeated.reusedChecks)
        assertEquals(1, repeated.incompleteReasons["clamav-official-deferred-quick-scan"])
        assertEquals(listOf(target), repeated.retryTargets)
        val deep = scan(quick = false, reuse = true, nativeChecks = 0)
        assertEquals(0, deep.reusedLocalChecks)
        assertEquals(0, deep.reusedChecks)
        assertEquals(listOf(target), deep.retryTargets)
        instrumentation.sendStatus(2, android.os.Bundle().apply {
            putString("kanaf_timing", "same-apk bytes=${testApk.length()} fresh_ms=${first.elapsedMillis} " +
                "reuse_ms=${repeated.elapsedMillis} fresh_native=${first.nativeChecked} reuse_native=${repeated.nativeChecked}")
        })
    }

    @Test fun screenOffPolicyCompletesLocalChecksAndReportsDeferredOfficialRules() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val target = AutomaticDeviceScan.RetryTarget(java.io.File(context.applicationInfo.sourceDir),
            context.packageName, installed = true, isSplit = false)
        val updates = mutableListOf<AutomaticDeviceScan.Progress>()
        val report = AutomaticDeviceScan().run(context, includeSharedStorage = false,
            retryTargets = listOf(target), progress = updates::add, screenInteractive = { false })

        assertEquals(1, report.nativeChecked)
        assertEquals(1, report.localClamavCompleted)
        assertEquals(0, report.officialClamavCompleted)
        assertEquals(1, report.incompleteReasons["clamav-official-deferred-screen-off"])
        assertEquals(listOf(target), report.retryTargets)
        assertFalse(updates.any { it.nativeStage == "CLAMAV_OFFICIAL" })
    }

    @Test fun targetedRetryKeepsItemsBeyondTheCurrentBatch() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val missing = List(100) { index ->
            AutomaticDeviceScan.RetryTarget(java.io.File(context.cacheDir, "missing-$index.apk"),
                "Uninstalled package", installed = true, isSplit = false)
        }
        val installed = AutomaticDeviceScan.RetryTarget(java.io.File(context.applicationInfo.sourceDir),
            context.packageName, installed = true, isSplit = false)
        val report = AutomaticDeviceScan().run(context, includeSharedStorage = false,
            retryTargets = missing + installed)

        assertEquals(100, report.appApksAttempted)
        assertEquals(0, report.nativeChecked)
        assertEquals(listOf(installed), report.retryTargets)
    }

    @Test fun pendingBatchRestoresInFreshControllerWithItsOriginalScope() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val store = ScanRetryQueue(context)
        val prefs = context.getSharedPreferences("device_scan_checkpoint", 0)
        val previous = store.read()
        val target = AutomaticDeviceScan.RetryTarget(java.io.File(context.applicationInfo.sourceDir),
            context.packageName, installed = true, isSplit = false, packageName = context.packageName,
            packageUpdatedAt = 123L, timedEvidenceKey = "retained-time-limit")
        val expected = ScanRetryQueue.Batch(includeShared = false, targets = listOf(target))
        try {
            prefs.edit().clear().putInt("attempted", 100).putString("phase", "deep").commit()
            store.write(expected)
            val restored = DeviceScanController(context.applicationContext as KanafApplication)
            restored.restoreInterruption(this)
            val deadline = SystemClock.elapsedRealtime() + 5_000
            while (restored.state.value.queued == null && SystemClock.elapsedRealtime() < deadline) {
                kotlinx.coroutines.delay(20)
            }
            assertEquals(expected, restored.state.value.queued)
            assertNull(restored.requestForResume().retryTargets)
            prefs.edit().putBoolean("native_inventory_saved", true).commit()
            assertEquals(expected.targets, restored.requestForResume().retryTargets)
            assertTrue(restored.requestForResume().reuseCompletedTargets)
            prefs.edit().putBoolean("shared", true).commit()
            assertNull(restored.requestForResume().retryTargets)
        } finally {
            store.write(previous)
            prefs.edit().clear().commit()
        }
    }

    @Test fun retryFindsCurrentApkWhenQueuedPackageHasBeenUpdated() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val outdated = AutomaticDeviceScan.RetryTarget(java.io.File(context.cacheDir, "old-base.apk"),
            context.packageName, installed = true, isSplit = false, packageName = context.packageName,
            packageUpdatedAt = 123L)
        val outside = AutomaticDeviceScan.RetryTarget(java.io.File(context.cacheDir, "old-download.apk"),
            "Old download", installed = false, isSplit = false)
        val report = AutomaticDeviceScan().run(context, includeSharedStorage = false,
            retryTargets = listOf(outdated, outside), limits = AutomaticDeviceScan.Limits(nativeChecks = 0))

        assertEquals(1, report.refreshedQueuedApps)
        assertTrue(report.hashed > 0)
        assertTrue(report.retryTargets.none { it.file == outdated.file })
        assertTrue(report.retryTargets.any { it.file.path == context.applicationInfo.sourceDir })
        assertTrue(outside in report.retryTargets)
        assertEquals(1, report.incompleteReasons["retry-storage-unavailable"])
    }

    @Test fun targetedRetryChecksOnlyItsSelectedInstalledApk() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val target = AutomaticDeviceScan.RetryTarget(java.io.File(context.applicationInfo.sourceDir),
            context.packageName, installed = true, isSplit = false)
        val report = AutomaticDeviceScan().run(context, includeSharedStorage = false,
            limits = AutomaticDeviceScan.Limits(nativeChecks = 0), retryTargets = listOf(target))
        assertTrue(report.targetedRetry)
        assertEquals(1, report.appApksAttempted)
        assertEquals(0, report.sharedFilesAttempted)
        assertEquals(1, report.hashed)
    }
}
