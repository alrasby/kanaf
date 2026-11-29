package com.kanaf.alrasby.engine

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import java.io.File

/** Package and signer metadata for the same bytes that produced the file's SHA-256. */
internal object ApkPreinstallReview {
    data class Review(
        val packageName: String,
        val candidate: PackageBaseline.Snapshot,
        val installed: PackageBaseline.Snapshot?
    )

    sealed interface Result {
        data class Reviewed(val review: Review) : Result
        data class Unavailable(val reason: String) : Result
    }

    fun read(context: Context, uri: Uri, expectedHash: String, cancelled: () -> Boolean): Result {
        val file = File.createTempFile("apk-review-", ".apk", context.cacheDir)
        return try {
            val input = context.contentResolver.openInputStream(uri)
                ?: return Result.Unavailable("file-unreadable")
            val copy = input.use { source ->
                file.outputStream().use { output ->
                    BoundedStreamCopier(maxBytes = NativeScannerBridge.OFFICIAL_CLAM_INPUT_LIMIT)
                        .copy(source, output, cancelled)
                }
            }
            when {
                copy is BoundedStreamCopier.Result.Incomplete -> Result.Unavailable("copy-${copy.reason}")
                (copy as BoundedStreamCopier.Result.Complete).sha256 != expectedHash ->
                    Result.Unavailable("file-changed-between-engines")
                else -> inspectApk(context, file)
            }
        } catch (_: Exception) {
            Result.Unavailable("apk-metadata-unavailable")
        } finally {
            file.delete()
        }
    }

    @Suppress("DEPRECATION")
    fun inspectApk(context: Context, file: File): Result {
        val flags = PackageManager.GET_PERMISSIONS or if (Build.VERSION.SDK_INT >= 28)
            PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val info = context.packageManager.getPackageArchiveInfo(file.absolutePath, flags)
            ?: return Result.Unavailable("apk-metadata-unavailable")
        val candidate = runCatching { PackageBaseline.fromPackageInfo(info) }.getOrNull()
            ?: return Result.Unavailable("apk-signer-unavailable")
        val installed = runCatching { PackageBaseline.snapshot(context, info.packageName) }.getOrNull()
        return Result.Reviewed(Review(info.packageName, candidate, installed))
    }
}
