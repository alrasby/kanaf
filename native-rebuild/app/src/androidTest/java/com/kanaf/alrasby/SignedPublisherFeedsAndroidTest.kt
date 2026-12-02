package com.kanaf.alrasby

import androidx.test.platform.app.InstrumentationRegistry
import com.kanaf.alrasby.engine.DnsRuleCategory
import com.kanaf.alrasby.engine.DnsThreatFeed
import com.kanaf.alrasby.engine.LinkInspector
import com.kanaf.alrasby.engine.SignatureRepository
import com.kanaf.alrasby.engine.ThreatRuleUpdater
import com.kanaf.alrasby.engine.VerifiedSignatureBundle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class SignedPublisherFeedsAndroidTest {
    @Test fun authenticatesBundledAndDownloadedHashDatabase() {
        assumeTrue(BuildConfig.APPLICATION_ID.endsWith(".beta.phishing"))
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

    @Test fun downloadsPublisherDomainsAndAppliesThemToDnsAndLinkChecks() {
        assumeTrue(BuildConfig.APPLICATION_ID.endsWith(".beta.phishing"))
        val context = InstrumentationRegistry.getInstrumentation().targetContext

        assertTrue(DnsThreatFeed.configured)
        val version = DnsThreatFeed.update(context)
        val verified = DnsThreatFeed.current(context)
        assertEquals(version, verified.version)
        assertTrue(verified.count > 0)
        assertEquals(version, DnsThreatFeed.update(context))

        val record = context.filesDir.resolve("verified-dns-threats.bundle").inputStream()
            .use(VerifiedSignatureBundle::read)
        val host = DnsThreatFeed.parseDomains(record.bytes).first()
        assertEquals(DnsRuleCategory.SECURITY_THREAT, verified.policy.classify("www.$host"))
        val link = LinkInspector.inspectText("https://$host", verified.policy::matchesThreat).items.single()
        assertTrue(LinkInspector.Signal.SIGNED_THREAT_DOMAIN in link.signals)
        assertFalse(verified.policy.matchesThreat("example.com"))
    }
}
