package com.kanaf.alrasby.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DeviceStorageReviewTest {
    private val day = 86_400_000L
    private val now = 20 * day

    @Test fun classifiesOldTemporaryFilesAndUnfinishedDownloads() {
        assertEquals(DeviceStorageReview.Category.TEMPORARY,
            DeviceStorageReview.categorize("old.TMP", 42, now - 8 * day, now))
        assertEquals(DeviceStorageReview.Category.UNFINISHED_DOWNLOAD,
            DeviceStorageReview.categorize("download.crdownload", 42, now - 7 * day, now))
        assertNull(DeviceStorageReview.categorize("active.part", 42, now - day, now))
        assertNull(DeviceStorageReview.categorize("unknown.tmp", 42, 0, now))
    }

    @Test fun largePersonalFilesAreForReviewAndNormalSmallFilesAreIgnored() {
        assertEquals(DeviceStorageReview.Category.LARGE,
            DeviceStorageReview.categorize("personal-video.mp4", 64L * 1024 * 1024, now, now))
        assertNull(DeviceStorageReview.categorize("photo.jpg", 2L * 1024 * 1024, now - 7 * day, now))
        assertNull(DeviceStorageReview.categorize("empty.tmp", 0, now - 7 * day, now))
    }
}
