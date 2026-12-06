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
            AutomaticDeviceScan.RetryTarget(File(entry.getString("path")), entry.getString("display"),
                entry.getBoolean("installed"), entry.getBoolean("split"))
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
                .put("installed", target.installed).put("split", target.isSplit))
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
}
