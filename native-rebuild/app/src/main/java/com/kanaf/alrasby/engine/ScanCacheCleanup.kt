package com.kanaf.alrasby.engine

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.BasicFileAttributes

/** Only old scratch files created by Kanaf's scanner and APK review. */
internal object ScanCacheCleanup {
    private const val MIN_AGE_MS = 24 * 60 * 60 * 1000L
    private val scratchName = Regex(
        "(?:kanaf-scan-[0-9]+\\.bin|apk-review-[0-9]+\\.apk|" +
            "kanaf-(?:diagnostic|benign)-[0-9]+\\.txt|" +
            "kanaf-clam-(?:prod-|hash-control-)?[0-9]+\\.(?:ndb|hsb))"
    )

    data class Result(val count: Int, val bytes: Long)

    fun inspect(cacheDir: File, now: Long = System.currentTimeMillis()): Result =
        process(cacheDir, now, remove = false)

    fun clean(cacheDir: File, now: Long = System.currentTimeMillis()): Result =
        process(cacheDir, now, remove = true)

    private fun process(cacheDir: File, now: Long, remove: Boolean): Result {
        var count = 0
        var bytes = 0L
        Files.newDirectoryStream(cacheDir.toPath()) { scratchName.matches(it.fileName.toString()) }.use { files ->
            for (file in files) {
                val attributes = runCatching {
                    Files.readAttributes(file, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
                }.getOrNull() ?: continue
                if (!attributes.isRegularFile || attributes.lastModifiedTime().toMillis() > now - MIN_AGE_MS) continue
                if (remove && !runCatching { Files.deleteIfExists(file) }.getOrDefault(false)) continue
                bytes += attributes.size()
                count++
            }
        }
        return Result(count, bytes)
    }
}
