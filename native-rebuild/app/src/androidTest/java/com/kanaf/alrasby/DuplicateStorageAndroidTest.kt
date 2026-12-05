package com.kanaf.alrasby

import android.net.Uri
import android.provider.DocumentsContract.Document
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.kanaf.alrasby.engine.DeviceStorageReview
import com.kanaf.alrasby.engine.StreamScanner
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DuplicateStorageAndroidTest {
    @Test fun fullContentGroupsKeepOneCopyEvenIfAllEntriesAreMarked() {
        fun entry(name: String, ageOrder: Long, writable: Boolean) = DeviceStorageReview.Candidate(
            Uri.parse("content://test.kanaf/document/$name"), name, "text/plain", 3, ageOrder,
            if (writable) Document.FLAG_SUPPORTS_DELETE else 0, DeviceStorageReview.Category.DUPLICATE
        )
        fun hash(text: String) = (StreamScanner().scan(text.byteInputStream())
            as StreamScanner.Result.Completed).sha256
        val older = entry("older.txt", 1, true)
        val readOnly = entry("retained.txt", 2, false)
        val other = entry("different.txt", 3, true)
        val groups = DeviceStorageReview.groupMatches(
            mapOf((3L to hash("abc")) to listOf(older, readOnly), (3L to hash("xyz")) to listOf(other))
        )
        val group = groups.single()
        assertEquals(readOnly, group.keep)
        assertEquals(listOf(older), group.copies)
        assertEquals(setOf(older.uri),
            DeviceStorageReview.selectedCopies(groups, setOf(older.uri, readOnly.uri, other.uri)))
    }
}
