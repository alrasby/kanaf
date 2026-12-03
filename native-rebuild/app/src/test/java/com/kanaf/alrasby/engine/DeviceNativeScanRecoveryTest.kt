package com.kanaf.alrasby.engine

import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceNativeScanRecoveryTest {
    private fun DeviceNativeScanRecovery.receive(reason: String) =
        scan(stopped = { false }, observe = {}) { _, _ -> NativeScanProtocol.unavailable(reason) }

    @Test fun processFailuresAllowOneFallbackBeforePausing() {
        val recovery = DeviceNativeScanRecovery(officialAvailable = true)
        recovery.receive("INCOMPLETE:clamav-scan-time-limit")
        assertEquals(DeviceNativeScanRecovery.Mode.FULL, recovery.mode)
        assertEquals(0, recovery.failures)

        recovery.receive("scanner-native-crash")
        assertEquals(DeviceNativeScanRecovery.Mode.LOCAL, recovery.mode)
        recovery.receive("scanner-process-disconnected")
        assertEquals(DeviceNativeScanRecovery.Mode.PAUSED, recovery.mode)
        assertEquals(2, recovery.failures)
    }

    @Test fun memoryFallbackPreservesLocalChecksButStopsAfterProcessFailure() {
        val recovery = DeviceNativeScanRecovery(officialAvailable = true)
        recovery.receive("clamav-official-device-memory")
        assertEquals(DeviceNativeScanRecovery.Mode.LOCAL, recovery.mode)
        assertEquals(0, recovery.failures)
        recovery.receive("scanner-worker-crash")
        assertEquals(DeviceNativeScanRecovery.Mode.PAUSED, recovery.mode)
        assertEquals(1, recovery.failures)
    }

    @Test fun officialClamCrashRetriesSameFileWithLocalClamAndYara() {
        val recovery = DeviceNativeScanRecovery(officialAvailable = true)
        val attempts = mutableListOf<Pair<Boolean, Boolean>>()
        recovery.scan(stopped = { false }, observe = {}) { official, yara ->
            attempts.add(official to yara)
            if (official) NativeScanProtocol.unavailable("scanner-native-crash").copy(
                interruptedStage = NativeScanProtocol.Stage.CLAMAV_OFFICIAL.name)
            else NativeScanProtocol.unavailable("no-test-input")
        }
        assertEquals(listOf(true to true, false to true), attempts)
        assertEquals(DeviceNativeScanRecovery.Mode.LOCAL, recovery.mode)
    }

    @Test fun consecutiveYaraAndOfficialFailuresStillRunLocalClamOnTheSameFile() {
        val recovery = DeviceNativeScanRecovery(officialAvailable = true)
        val attempts = mutableListOf<Pair<Boolean, Boolean>>()
        val localReport = NativeScanProtocol.unavailable("clamav-official-skipped-after-worker-exit")
            .copy(localClamavSha256 = "a".repeat(64))

        val result = recovery.scan(stopped = { false }, observe = {}) { official, yara ->
            attempts.add(official to yara)
            when {
                yara -> NativeScanProtocol.unavailable("scanner-native-crash")
                    .copy(interruptedStage = NativeScanProtocol.Stage.YARA_X.name)
                official -> NativeScanProtocol.unavailable("scanner-worker-out-of-memory")
                    .copy(interruptedStage = NativeScanProtocol.Stage.CLAMAV_OFFICIAL.name)
                else -> localReport
            }
        }

        assertEquals(listOf(true to true, true to false, false to false), attempts)
        assertEquals(2, recovery.failures)
        assertEquals(localReport, result)
        assertEquals(DeviceNativeScanRecovery.Mode.LOCAL, recovery.mode)
    }

    @Test fun aStoppedScanDoesNotRetryTheFileAfterYaraInterrupted() {
        val recovery = DeviceNativeScanRecovery(officialAvailable = true)
        var attempts = 0
        recovery.scan(stopped = { true }, observe = {}) { _, _ ->
            attempts++
            NativeScanProtocol.unavailable("scanner-native-crash").copy(interruptedStage = "YARA_X")
        }
        assertEquals(1, attempts)
        assertEquals(DeviceNativeScanRecovery.Mode.FULL, recovery.mode)
    }
}
