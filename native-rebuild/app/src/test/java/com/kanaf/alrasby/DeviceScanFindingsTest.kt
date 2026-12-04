package com.kanaf.alrasby

import com.kanaf.alrasby.engine.AutomaticDeviceScan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceScanFindingsTest {
    private val report = AutomaticDeviceScan.Report(
        installedApps = 3, appApksAttempted = 3, sharedFilesAttempted = 0,
        hashed = 3, nativeChecked = 2, matches = 0, incomplete = 1,
        structuralWarnings = 0, truncated = false, sharedStorageGranted = false,
        signaturesReady = true, findings = emptyList()
    )

    @Test fun partialInspectionDoesNotLeadWithNoMatchInEitherLanguage() {
        assertEquals("Scan incomplete", report.summary(false).lineSequence().first())
        assertEquals("الفحص غير مكتمل", report.summary(true).lineSequence().first())
        assertTrue(report.summary(false).contains("2 of 3 files fully inspected"))
    }

    @Test fun actualMatchTakesPriorityOverCoverageAndBenignDiagnostics() {
        val testSample = AutomaticDeviceScan.Finding("diagnostic.txt", "Kanaf.EICAR.Test", true)
        val match = AutomaticDeviceScan.Finding("affected.apk", "Android.Test.Family", true, listOf("clamav"))
        val result = report.copy(matches = 1, findings = listOf(testSample, match))
        assertEquals("Review threat matches", result.summary(false).lineSequence().first())
        assertEquals(match, result.priorityFindings().first())
        assertTrue(match.evidence(false).contains("ClamAV"))
    }

    @Test fun emptyInspectionDoesNotPresentACompletedScan() {
        val result = report.copy(appApksAttempted = 0, hashed = 0, nativeChecked = 0, incomplete = 0)
        assertEquals("No files inspected in this attempt", result.summary(false).lineSequence().first())
    }
}
