package com.kanaf.alrasby.engine

import android.app.ActivityManager
import android.content.Context
import com.kanaf.alrasby.BuildConfig
import java.io.DataInputStream
import java.io.File

/** Only called by the serial scanner worker. The APK contains original, unmodified Cisco CVDs. */
internal object OfficialClamDatabase {
    private val names = listOf("main.cvd", "daily.cvd", "bytecode.cvd")
    private val digests = BuildConfig.KANAF_OFFICIAL_CLAM_DIGESTS.split(',')
    private val limit = 256L * 1024 * 1024
    val bundled = digests.size == names.size && digests.all(ProductionNativeRulePolicy::validHash)
    private var staged: File? = null

    data class DatabaseInfo(val name: String, val version: Int, val signatures: Int, val builtAt: Long)

    fun describe(context: Context): List<DatabaseInfo> = if (!bundled) emptyList() else
        names.mapNotNull { name ->
            runCatching {
                val header = ByteArray(512)
                DataInputStream(context.assets.open("official-clamav/$name")).use { it.readFully(header) }
                val fields = header.toString(Charsets.US_ASCII).trim().split(':')
                // The human-readable timestamp has colons; parse the fields following it from the end.
                check(fields.first() == "ClamAV-VDB" && fields.size >= 9)
                val epochSeconds = fields.last().toLong()
                check(epochSeconds in 1..32_503_680_000L)
                DatabaseInfo(name, fields[fields.size - 7].toInt(), fields[fields.size - 6].toInt(),
                    epochSeconds * 1000)
            }.getOrNull()
        }

    fun prepare(context: Context): File {
        check(bundled)
        val memory = ActivityManager.MemoryInfo()
        val manager = context.getSystemService(ActivityManager::class.java)
        manager.getMemoryInfo(memory)
        check(memoryAllowsOfficial(manager.isLowRamDevice, memory.lowMemory, memory.totalMem,
            memory.availMem, memory.threshold, staged != null)) {
            staged = null
            "clamav-official-device-memory"
        }
        staged?.let { return it }
        val root = File(context.noBackupFilesDir, "official-clamav")
        check(root.isDirectory || root.mkdirs())
        val folder = File(root, digests.joinToString("-") { it.take(16) })
        check(folder.isDirectory || folder.mkdirs())
        names.zip(digests).forEach { (name, sha) ->
            val file = File(folder, name)
            if (file.isFile && StagedFileIntegrity.verify(file, sha, file.length(), limit)) return@forEach
            val partial = File(folder, "$name.partial")
            try {
                val copied = context.assets.open("official-clamav/$name").use { input ->
                    partial.outputStream().use { BoundedStreamCopier(maxBytes = limit).copy(input, it) }
                }
                check(copied is BoundedStreamCopier.Result.Complete && copied.sha256 == sha)
                check(partial.renameTo(file))
            } finally {
                partial.delete()
            }
        }
        root.listFiles()?.filter { it.isDirectory && it != folder }?.forEach { it.deleteRecursively() }
        staged = folder
        return folder
    }

    // On a warm scan the database is already resident. Preserve headroom above Android's
    // low-memory threshold without requiring a second database's worth of free memory.
    internal fun memoryAllowsOfficial(lowRamDevice: Boolean, lowMemory: Boolean, total: Long,
                                      available: Long, threshold: Long, warm: Boolean): Boolean {
        val mib = 1024L * 1024
        val reserve = if (warm) threshold + 256 * mib else maxOf(1536 * mib, threshold + 256 * mib)
        return !lowRamDevice && !lowMemory && total >= 3072 * mib && available >= reserve
    }
}
