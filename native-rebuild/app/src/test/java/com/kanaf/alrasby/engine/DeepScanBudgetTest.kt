package com.kanaf.alrasby.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeepScanBudgetTest {
    @Test fun quickAndTargetedRequestsKeepTheirExistingAttemptCaps() {
        assertEquals(12, DeepScanBudget.limit(300, quick = true, targeted = false))
        assertEquals(100, DeepScanBudget.limit(300, quick = false, targeted = true))
        assertEquals(300, DeepScanBudget.limit(300, quick = false, targeted = false))
        assertEquals(5, DeepScanBudget.limit(5, quick = false, targeted = false))
    }

    @Test fun extraWorkRequiresAnInteractiveScreenAndAnEngineThatCompletedAContentCheck() {
        assertTrue(DeepScanBudget.mayAttempt(99, false, false, false))
        assertFalse(DeepScanBudget.mayAttempt(100, false, true, true))
        assertFalse(DeepScanBudget.mayAttempt(100, true, false, true))
        assertFalse(DeepScanBudget.mayAttempt(100, true, true, false))
        assertTrue(DeepScanBudget.mayAttempt(100, true, true, true))
        assertFalse(DeepScanBudget.mayAttempt(101, true, false, true))
    }
}
