package com.kanaf.alrasby.engine

import android.content.Context
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Local, non-backed-up work list. AutomaticDeviceScan revalidates every source before reading. */
internal class ScanRetryQueue(context: Context) {
    data class Batch(val includeShared: Boolean, val targets: List<AutomaticDeviceScan.RetryTarget>)

    private val storage = AtomicFile(File(context.noBackupFilesDir, "device-scan-remaining.json"))

    fun read(): Batch? = runCatching {
        val record = JSONObject(storage.readFully().toString(Charsets.UTF_8))
        check(record.getInt("version") == 1)
        val entries = record.getJSONArray("targets")
        check(entries.length() in 1..AutomaticDeviceScan.MAX_RETRY_TARGETS)
        Batch(record.getBoolean("shared"), List(entries.length()) { index ->
            val entry = entries.getJSONObject(index)
            val display = entry.getString("display")
            val installed = entry.getBoolean("installed")
            // Old inventory records stored the package name as their display value, capped at 96.
            val name = when {
                !installed -> null
                !entry.has("package") -> display.takeIf { it.length < 96 && LEGACY_PACKAGE.matches(it) }
                entry.isNull("package") -> null
                else -> entry.getString("package")
            }
            AutomaticDeviceScan.RetryTarget(File(entry.getString("path")), display,
                installed, entry.getBoolean("split"), name,
                entry.optLong("updatedAt", -1).takeIf { it >= 0 },
                entry.optString("timedEvidenceKey").takeIf { it.isNotEmpty() })
        })
    }.getOrNull()

    fun write(batch: Batch?) {
        if (batch == null || batch.targets.isEmpty()) {
            storage.delete()
            return
        }
        val entries = JSONArray()
        batch.targets.take(AutomaticDeviceScan.MAX_RETRY_TARGETS).forEach { target ->
            entries.put(JSONObject().put("path", target.file.path).put("display", target.display)
                .put("installed", target.installed).put("split", target.isSplit)
                .put("package", target.packageName ?: JSONObject.NULL).put("updatedAt", target.packageUpdatedAt)
                .put("timedEvidenceKey", target.timedEvidenceKey))
        }
        val record = JSONObject().put("version", 1).put("shared", batch.includeShared)
            .put("targets", entries)
        val stream = storage.startWrite()
        try {
            stream.write(record.toString().toByteArray(Charsets.UTF_8))
        } catch (failure: Exception) {
            storage.failWrite(stream)
            throw failure
        }
        storage.finishWrite(stream)
    }

    private companion object {
        val LEGACY_PACKAGE = Regex("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")
    }
}
