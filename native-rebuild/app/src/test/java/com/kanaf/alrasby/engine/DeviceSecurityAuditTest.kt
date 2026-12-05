package com.kanaf.alrasby.engine

import java.time.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DeviceSecurityAuditTest {
    private val today = LocalDate.of(2026, 12, 5)

    @Test fun acceptsReportedPatchDateAndComputesItsAge() {
        val patch = DeviceSecurityAudit.patch("2026-09-05", today)
        assertEquals(LocalDate.of(2026, 9, 5), patch.date)
        assertEquals(91L, patch.ageDays)
    }

    @Test fun malformedOrFutureDatesDoNotAcquireACredibleAge() {
        assertNull(DeviceSecurityAudit.patch("2026-02-30", today).date)
        assertNull(DeviceSecurityAudit.patch("", today).date)
        val future = DeviceSecurityAudit.patch("2026-12-06", today)
        assertEquals(LocalDate.of(2026, 12, 6), future.date)
        assertNull(future.ageDays)
    }
}
