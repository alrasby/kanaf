package com.kanaf.alrasby

import androidx.test.platform.app.InstrumentationRegistry
import com.kanaf.alrasby.engine.DnsThreatFeed
import com.kanaf.alrasby.engine.LinkInspector
import com.kanaf.alrasby.engine.SignedFeedPackage
import com.kanaf.alrasby.engine.SignedSignatureUpdate
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64
import org.junit.Assert.*
import org.junit.Test

class SignedDomainFeedAndroidTest {
    @Test fun authenticatedFeedProtectsLinksAndRejectsTamperingAndRollback() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val file = java.io.File(context.filesDir, "verified-dns-threats.bundle")
        assertFalse("Run this test on a fresh installation without a domain feed", file.exists())
        try {
            val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            fun payload(version: Long, hosts: String): SignedFeedPackage.Parsed {
                val bytes = hosts.toByteArray(Charsets.US_ASCII)
                val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                val proof = Signature.getInstance("SHA256withRSA").run {
                    initSign(keys.private)
                    update("Kanaf-DNS-v1\n$version\n$digest\n".toByteArray(Charsets.US_ASCII))
                    Base64.getEncoder().encodeToString(sign())
                }
                return SignedFeedPackage.Parsed(bytes, SignedSignatureUpdate.Manifest(version, digest, proof))
            }
            val approved = payload(2, "phishing-fixture.example\n")
            assertFalse(SignedSignatureUpdate.verify(approved.manifest, keys.public.encoded))
            assertEquals(2L, DnsThreatFeed.install(context, approved, keys.public.encoded))
            val changed = approved.copy(bytes = "unrelated.example\n".toByteArray())
            assertTrue(runCatching { DnsThreatFeed.install(context, changed, keys.public.encoded) }.isFailure)
            assertTrue(runCatching {
                DnsThreatFeed.install(context, payload(1, "older.example\n"), keys.public.encoded)
            }.isFailure)
            val policy = DnsThreatFeed.current(context).policy
            assertTrue(policy.matchesThreat("sub.phishing-fixture.example"))
            assertFalse(policy.matchesThreat("notphishing-fixture.example"))
            val link = LinkInspector.inspectText("https://phishing-fixture.example", policy::matchesThreat).items.single()
            assertTrue(LinkInspector.Signal.SIGNED_THREAT_DOMAIN in link.signals)
        } finally {
            file.delete()
        }
    }
}
