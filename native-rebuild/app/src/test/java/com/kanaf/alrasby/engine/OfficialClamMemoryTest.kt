package com.kanaf.alrasby.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OfficialClamMemoryTest {
    private val mib = 1024L * 1024

    @Test fun warmedDatabaseNeedsHeadroomButNotEnoughRamForASecondCopy() {
        fun allowed(available: Long, warm: Boolean, lowMemory: Boolean = false) =
            OfficialClamDatabase.memoryAllowsOfficial(false, lowMemory, 4096 * mib,
                available * mib, 400 * mib, warm)

        assertTrue(allowed(1600, warm = false))
        assertFalse(allowed(1000, warm = false))
        assertTrue(allowed(1000, warm = true))
        assertFalse(allowed(655, warm = true))
        assertFalse(allowed(1600, warm = true, lowMemory = true))
    }
}
