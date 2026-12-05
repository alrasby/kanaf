package com.kanaf.alrasby.engine

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import java.util.Locale

/** Examines metadata for user-granted documents. File contents are never opened. */
internal object DeviceStorageReview {
    enum class Category { TEMPORARY, UNFINISHED_DOWNLOAD, LARGE }
    data class Candidate(
        val uri: Uri, val name: String, val mime: String, val bytes: Long,
        val modified: Long, val flags: Int, val category: Category
    ) {
        val canDelete: Boolean get() = modified > 0 && (flags and Document.FLAG_SUPPORTS_DELETE) != 0
    }

    data class Report(val candidates: List<Candidate>, val reviewed: Int, val limited: Boolean)
    data class Deletion(val removed: List<Candidate>, val remaining: List<Candidate>)

    private const val DAY_MS = 86_400_000L
    private const val LARGE_BYTES = 64L * 1024 * 1024
    private const val MAX_DOCUMENTS = 2_000
    private const val MAX_RESULTS = 60
    private val partialSuffixes = setOf("crdownload", "download", "part", "partial")
    private val columns = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME,
        Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED, Document.COLUMN_FLAGS)

    internal fun categorize(name: String, bytes: Long, modified: Long, now: Long): Category? {
        if (bytes !in 1..(8L shl 40)) return null
        val suffix = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        if (modified in 1..(now - 7 * DAY_MS)) {
            if (suffix in partialSuffixes) return Category.UNFINISHED_DOWNLOAD
            if (suffix == "tmp") return Category.TEMPORARY
        }
        return if (bytes >= LARGE_BYTES) Category.LARGE else null
    }

    fun inspect(context: Context, tree: Uri?, documents: List<Uri>): Report {
        val resolver = context.contentResolver
        val now = System.currentTimeMillis()
        val deadline = SystemClock.elapsedRealtime() + 15_000L
        val candidates = mutableListOf<Candidate>()
        var reviewed = 0
        var limited = false
        fun hasBudget() = !Thread.currentThread().isInterrupted && reviewed < MAX_DOCUMENTS &&
            SystemClock.elapsedRealtime() < deadline
        if (tree == null) {
            for (uri in documents.distinct()) {
                if (!hasBudget()) { limited = true; break }
                reviewed++
                val result = runCatching { readOne(resolver, uri, now) }
                result.getOrNull()?.let(candidates::add)
                if (result.isFailure) limited = true
            }
        } else {
            val root = DocumentsContract.getTreeDocumentId(tree)
            val pending = ArrayDeque<Pair<String, Int>>()
            val seen = hashSetOf(root)
            pending.add(root to 0)
            while (pending.isNotEmpty() && hasBudget()) {
                val (directory, depth) = pending.removeFirst()
                val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, directory)
                val accessible = runCatching {
                    resolver.query(children, columns, null, null, null)?.use { rows ->
                        while (hasBudget() && rows.moveToNext()) {
                            reviewed++
                            val id = rows.getString(0)
                            if (id.isNullOrBlank() || !seen.add(id)) continue
                            if (rows.getString(2) == Document.MIME_TYPE_DIR) {
                                if (depth < 8) pending.add(id to depth + 1) else limited = true
                            } else candidate(DocumentsContract.buildDocumentUriUsingTree(tree, id), rows, now)
                                ?.let(candidates::add)
                        }
                        true
                    } ?: false
                }.getOrDefault(false)
                if (!accessible) limited = true
            }
            limited = limited || pending.isNotEmpty() || !hasBudget()
        }
        return Report(candidates.sortedWith(compareBy<Candidate> { it.category }.thenByDescending { it.bytes })
            .take(MAX_RESULTS), reviewed, limited || candidates.size > MAX_RESULTS)
    }

    fun deleteSelected(context: Context, selected: List<Candidate>): Deletion {
        val resolver = context.contentResolver
        val removed = mutableListOf<Candidate>()
        val remaining = mutableListOf<Candidate>()
        for (entry in selected.distinctBy { it.uri }) {
            val success = runCatching {
                entry.canDelete && readOne(resolver, entry.uri, System.currentTimeMillis()) == entry &&
                    DocumentsContract.deleteDocument(resolver, entry.uri)
            }.getOrDefault(false)
            if (success) removed.add(entry) else remaining.add(entry)
        }
        return Deletion(removed, remaining)
    }

    private fun readOne(resolver: ContentResolver, uri: Uri, now: Long): Candidate? {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT)
        return resolver.query(uri, columns, null, null, null)?.use { rows ->
            if (rows.moveToFirst()) candidate(uri, rows, now) else null
        }
    }

    private fun candidate(uri: Uri, row: android.database.Cursor, now: Long): Candidate? {
        val name = row.getString(1) ?: return null
        val mime = row.getString(2) ?: return null
        if (mime == Document.MIME_TYPE_DIR) return null
        val bytes = row.getLong(3)
        val modified = row.getLong(4)
        val category = categorize(name, bytes, modified, now) ?: return null
        return Candidate(uri, name, mime, bytes, modified, row.getInt(5), category)
    }
}
