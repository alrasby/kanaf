package com.kanaf.alrasby.engine

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ScanCacheCleanupTest {
    @get:Rule val directory = TemporaryFolder()

    @Test fun onlyOldPrivateScanScratchIsRemoved() {
        val now = System.currentTimeMillis()
        val old = now - 2 * 24 * 60 * 60 * 1000L
        val cache = directory.newFolder("cache")
        fun file(name: String, modified: Long) = File(cache, name).apply {
            writeText("12345")
            assertTrue(setLastModified(modified))
        }
        val scan = file("kanaf-scan-123.bin", old)
        val review = file("apk-review-789.apk", old)
        val recent = file("kanaf-scan-434.bin", now)
        val other = file("vault.dat", old)
        val child = File(cache, "kanaf-scan-456.bin").apply { mkdir() }
        val link = File(cache, "kanaf-scan-567.bin").also {
            Files.createSymbolicLink(it.toPath(), other.toPath())
        }

        assertEquals(ScanCacheCleanup.Result(2, 10), ScanCacheCleanup.inspect(cache, now))
        assertTrue(scan.exists())
        assertEquals(ScanCacheCleanup.Result(2, 10), ScanCacheCleanup.clean(cache, now))
        assertFalse(scan.exists())
        assertFalse(review.exists())
        assertTrue(recent.isFile)
        assertTrue(other.isFile)
        assertTrue(child.isDirectory)
        assertTrue(Files.isSymbolicLink(link.toPath()))
    }
}
