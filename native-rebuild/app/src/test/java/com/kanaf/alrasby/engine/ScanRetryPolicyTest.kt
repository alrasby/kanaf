package com.kanaf.alrasby.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.File

class ScanRetryPolicyTest {
    private val target = AutomaticDeviceScan.RetryTarget(File("example.apk"), "Example", true, false)

    @Test fun aSecondTimeoutStopsRetryingOnlyTheSameContentAndRules() {
        val issues = setOf("clamav-scan-time-limit", "yara-input-size-limit")
        val retried = checkNotNull(ScanRetryPolicy.next(target, issues, "rules1:content1"))
        assertNull(ScanRetryPolicy.next(retried, issues, "rules1:content1"))
        assertEquals("rules2:content1", ScanRetryPolicy.next(retried, issues, "rules2:content1")?.timedEvidenceKey)
        assertEquals("rules1:content2", ScanRetryPolicy.next(retried, issues, "rules1:content2")?.timedEvidenceKey)
    }

    @Test fun deterministicLimitsYieldToUnfinishedWorkButTemporaryFailuresStayQueued() {
        val limit = "clamav-archive-entry-limit"
        assertNull(ScanRetryPolicy.next(target, setOf(limit), "rules1:content1"))
        assertEquals(target, ScanRetryPolicy.next(target,
            setOf(limit, "clamav-official-deferred-screen-off"), "rules1:content1"))
        assertEquals(target, ScanRetryPolicy.next(target, setOf("apk-structure-time-limit"), null))
    }
}
