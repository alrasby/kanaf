package com.kanaf.alrasby.engine

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import java.util.Locale
import java.util.concurrent.TimeUnit

/** Uses temporary Android document grants for review and exact duplicate detection. */
internal object DeviceStorageReview {
    enum class Category { TEMPORARY, UNFINISHED_DOWNLOAD, LARGE, DUPLICATE }
    data class Candidate(
        val uri: Uri, val name: String, val mime: String, val bytes: Long,
        val modified: Long, val flags: Int, val category: Category
    ) {
        val canDelete: Boolean get() = modified > 0 && (flags and Document.FLAG_SUPPORTS_DELETE) != 0
    }

    data class DuplicateGroup(val keep: Candidate, val copies: List<Candidate>, val sha256: String)
    data class Report(
        val candidates: List<Candidate>, val reviewed: Int, val limited: Boolean,
        val duplicates: List<DuplicateGroup> = emptyList(), val duplicateReview: Boolean = false
    )
    data class Deletion(val removed: List<Candidate>, val remaining: List<Candidate>)

    private const val DAY_MS = 86_400_000L
    private const val LARGE_BYTES = 64L * 1024 * 1024
    private const val MAX_DOCUMENTS = 2_000
    private const val MAX_RESULTS = 60
    private const val MAX_DUPLICATE_FILE = 128L * 1024 * 1024
    private const val MAX_DUPLICATE_BYTES = 512L * 1024 * 1024
    private const val MAX_DUPLICATE_GROUPS = 20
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

    fun inspect(context: Context, tree: Uri?, documents: List<Uri>, duplicates: Boolean = false): Report {
        val resolver = context.contentResolver
        val now = System.currentTimeMillis()
        val deadline = SystemClock.elapsedRealtime() + 15_000L
        val candidates = mutableListOf<Candidate>()
        require(!duplicates || tree != null)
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
                            } else candidate(DocumentsContract.buildDocumentUriUsingTree(tree, id), rows, now, duplicates)
                                ?.let(candidates::add)
                        }
                        true
                    } ?: false
                }.getOrDefault(false)
                if (!accessible) limited = true
            }
            limited = limited || pending.isNotEmpty() || !hasBudget()
        }
        if (duplicates) {
            var bytesLeft = MAX_DUPLICATE_BYTES
            val hashDeadline = SystemClock.elapsedRealtime() + 20_000L
            val matches = mutableMapOf<Pair<Long, String>, MutableList<Candidate>>()
            var partial = limited
            for (bucket in candidates.groupBy { it.bytes }.values) {
                if (bucket.size < 2) continue
                for (entry in bucket) {
                    if (entry.bytes > bytesLeft || SystemClock.elapsedRealtime() >= hashDeadline ||
                        Thread.currentThread().isInterrupted) { partial = true; break }
                    bytesLeft -= entry.bytes
                    val digest = digest(resolver, entry, hashDeadline)
                    if (digest == null) partial = true
                    else matches.getOrPut(entry.bytes to digest) { mutableListOf() }.add(entry)
                }
            }
            val groups = groupMatches(matches)
            var remainingRows = MAX_RESULTS
            val visible = groups.take(MAX_DUPLICATE_GROUPS).mapNotNull { group ->
                if (remainingRows < 2) null
                else {
                    val shown = group.copies.take(remainingRows - 1)
                    remainingRows -= shown.size + 1
                    group.copy(copies = shown)
                }
            }
            val clipped = groups.sumOf { it.copies.size } != visible.sumOf { it.copies.size }
            return Report(emptyList(), reviewed, partial || clipped, visible, duplicateReview = true)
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

    internal fun groupMatches(matches: Map<Pair<Long, String>, List<Candidate>>): List<DuplicateGroup> =
        matches.mapNotNull { (key, same) ->
            if (same.size < 2) null
            else {
                // Keep a read-only copy if possible, otherwise keep the oldest known copy.
                val ordered = same.sortedWith(
                    compareBy<Candidate> { it.canDelete }.thenBy { it.modified }.thenBy { it.uri.toString() })
                DuplicateGroup(ordered.first(), ordered.drop(1), key.second)
            }
        }.sortedByDescending { group -> group.copies.sumOf { it.bytes } }

    internal fun selectedCopies(groups: List<DuplicateGroup>, selected: Set<Uri>): Set<Uri> {
        val keepUris = groups.mapTo(hashSetOf()) { it.keep.uri }
        return groups.flatMap { it.copies }.map { it.uri }.filter { it in selected && it !in keepUris }.toSet()
    }

    fun deleteCopies(context: Context, groups: List<DuplicateGroup>, selected: Set<Uri>): Deletion {
        val resolver = context.contentResolver
        val removed = mutableListOf<Candidate>()
        val remaining = mutableListOf<Candidate>()
        val deadline = SystemClock.elapsedRealtime() + 25_000L
        val allowed = selectedCopies(groups, selected)
        for (group in groups) {
            val copies = group.copies.filter { it.uri in allowed }
            if (copies.isEmpty()) continue
            val keeperVerified = digest(resolver, group.keep, deadline) == group.sha256
            for (entry in copies) {
                val success = runCatching {
                    keeperVerified && entry.canDelete &&
                        digest(resolver, entry, deadline) == group.sha256 &&
                        readOne(resolver, group.keep.uri, 0L, duplicates = true) == group.keep &&
                        DocumentsContract.deleteDocument(resolver, entry.uri)
                }.getOrDefault(false)
                if (success) removed.add(entry) else remaining.add(entry)
            }
        }
        return Deletion(removed, remaining)
    }

    private fun digest(resolver: ContentResolver, entry: Candidate, deadline: Long): String? {
        fun stopped() = Thread.currentThread().isInterrupted || SystemClock.elapsedRealtime() >= deadline
        return runCatching {
            if (stopped() || readOne(resolver, entry.uri, 0L, duplicates = true) != entry) return null
            val stream = resolver.openInputStream(entry.uri) ?: return null
            val result = stream.use {
                StreamScanner(maxBytes = entry.bytes, maxDurationNanos = TimeUnit.SECONDS.toNanos(8))
                    .scan(it, ::stopped)
            } as? StreamScanner.Result.Completed ?: return null
            result.sha256.takeIf {
                result.bytesRead == entry.bytes && !stopped() &&
                    readOne(resolver, entry.uri, 0L, duplicates = true) == entry
            }
        }.getOrNull()
    }

    private fun readOne(resolver: ContentResolver, uri: Uri, now: Long, duplicates: Boolean = false): Candidate? {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT)
        return resolver.query(uri, columns, null, null, null)?.use { rows ->
            if (rows.moveToFirst()) candidate(uri, rows, now, duplicates) else null
        }
    }

    private fun candidate(uri: Uri, row: android.database.Cursor, now: Long, duplicates: Boolean = false): Candidate? {
        val name = row.getString(1) ?: return null
        val mime = row.getString(2) ?: return null
        if (mime == Document.MIME_TYPE_DIR) return null
        val bytes = row.getLong(3)
        val modified = row.getLong(4)
        val flags = row.getInt(5)
        val category = if (duplicates) {
            if (bytes !in 1..MAX_DUPLICATE_FILE || modified <= 0 ||
                (flags and Document.FLAG_VIRTUAL_DOCUMENT) != 0) return null
            Category.DUPLICATE
        } else categorize(name, bytes, modified, now) ?: return null
        return Candidate(uri, name, mime, bytes, modified, flags, category)
    }
}
