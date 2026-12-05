package com.kanaf.alrasby

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.kanaf.alrasby.engine.PackageBaseline
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PermissionReviewHistoryAndroidTest {
    @Test fun aChangeSurvivesSavingAndReadingTheUpdatedBaseline() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = context.getSharedPreferences("kanaf_package_baselines", Context.MODE_PRIVATE)
        val historyKey = "@recent-sensitive-changes"
        val priorHistory = prefs.getString(historyKey, null)
        val name = "kanaf.test.permissionreview"
        val camera = "android.permission.CAMERA"
        val internet = "android.permission.INTERNET"
        try {
            PackageBaseline.save(context, name, PackageBaseline.Snapshot(1, setOf("test"), emptySet()))
            assertTrue(PackageBaseline.recentSensitiveChanges(context).none { it.packageName == name })
            val updated = PackageBaseline.Snapshot(2, setOf("test"), setOf(camera, internet))
            PackageBaseline.save(context, name, updated)
            PackageBaseline.save(context, name, updated)
            assertEquals(updated, PackageBaseline.read(context, name))
            val event = PackageBaseline.recentSensitiveChanges(context).single { it.packageName == name }
            assertEquals(setOf(camera), event.permissions)
        } finally {
            prefs.edit().remove(name).putString(historyKey, priorHistory).commit()
        }
    }
}
