package com.kanaf.alrasby

import androidx.test.platform.app.InstrumentationRegistry
import com.kanaf.alrasby.engine.SignatureRepository
import com.kanaf.alrasby.engine.ThreatRuleUpdater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class SignedHashFeedChannelAndroidTest {
    @Test fun authenticatesBundledAndDownloadedHashDatabase() {
        assumeTrue(BuildConfig.APPLICATION_ID.endsWith(".beta.signedupdates"))
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val repository = SignatureRepository(context)
        val updater = ThreatRuleUpdater()

        assertTrue(updater.availability().configured)
        val initial = repository.status()
        assertEquals(BuildConfig.KANAF_SIGNATURE_MIN_VERSION, initial.version)
        assertTrue(initial.count > 0)

        val downloadedVersion = updater.update(context)
        assertTrue(downloadedVersion >= initial.version)
        assertEquals(downloadedVersion, repository.status().version)
    }
}
