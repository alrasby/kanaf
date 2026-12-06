package com.kanaf.alrasby

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kanaf.alrasby.engine.CompletedDeviceChecks
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.MessageDigest
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class CompletedDeviceChecksAndroidTest {
    @Test
    fun persistedChecksRequireSameContentRulesAndApkPolicy() {
        val context = ApplicationProvider.getApplicationContext<KanafApplication>()
        val sha = MessageDigest.getInstance("SHA-256").digest(UUID.randomUUID().toString().toByteArray())
            .joinToString("") { "%02x".format(it) }
        fun CompletedDeviceChecks.baseKey() = key(sha, apk = true, isSplit = false, structuralCheck = true)
        CompletedDeviceChecks(context, emptyMap()).use {
            assertFalse(it.contains(it.baseKey()))
            it.record(it.localKey(it.baseKey()))
            assertFalse(it.contains(it.baseKey()))
            it.record(it.baseKey())
        }
        CompletedDeviceChecks(context, emptyMap()).use {
            assertTrue(it.contains(it.baseKey()))
            assertTrue(it.contains(it.localKey(it.baseKey())))
            assertFalse(it.contains(it.key(sha, apk = true, isSplit = true, structuralCheck = true)))
            assertFalse(it.contains(it.key(sha, apk = true, isSplit = false, structuralCheck = false)))
            assertFalse(it.contains(it.key("0".repeat(64), apk = true, isSplit = false, structuralCheck = true)))
        }
        CompletedDeviceChecks(context, mapOf(sha to "Publisher.Test.Rule")).use {
            assertFalse(it.contains(it.baseKey()))
            assertFalse(it.contains(it.localKey(it.baseKey())))
        }
    }
}
