package com.kanaf.alrasby

import androidx.compose.ui.semantics.SemanticsActions
import androidx.lifecycle.ViewModelProvider
import com.kanaf.alrasby.engine.AutomaticDeviceScan
import java.io.File
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.sp
import androidx.test.platform.app.InstrumentationRegistry
import android.os.Build
import android.content.Intent
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** Actual Compose-screen regression: content, locale, navigation and footer. */
class KanafUiNavigationTest {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()

    @After fun resetPresentation() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val settings = KanafUiPreferences(context)
        settings.setLanguage(KanafLanguage.SYSTEM)
        KanafSection.OPTIONAL.forEach { settings.setSectionVisible(it, true) }
    }

    @Test fun footerAndAboutLiveOnlyInsideSettingsAndLanguageChangesImmediately() {
        rule.onNodeWithText("Made with ❤️ By NabdhServ.Net").assertDoesNotExist()
        rule.onNodeWithTag("settings_button").performClick()
        rule.onNodeWithTag("lang_en").performScrollTo().performClick()
        rule.onNodeWithText("Language & display").assertExists()
        if (BuildConfig.KANAF_MODEL_PUBLIC_KEY_BASE64.isBlank() &&
            BuildConfig.KANAF_URL_MODEL_PUBLIC_KEY_BASE64.isBlank()) {
            rule.onNodeWithTag("kanaf_ai_status").assertDoesNotExist()
        }
        rule.onNodeWithText("About Kanaf").assertExists()
        rule.onNodeWithText("Made with ❤️ By NabdhServ.Net").assertExists()
        rule.onNodeWithTag("lang_ar").performScrollTo().performClick()
        rule.onNodeWithText("اللغة والعرض").assertExists()
        rule.onNodeWithText("حول كنف").assertExists()
        rule.onNodeWithTag("lang_en").performScrollTo().performClick()
        rule.onNodeWithText("Language & display").assertExists()
        rule.onNodeWithTag("settings_button").performClick()
        rule.onNodeWithTag("nav_scan").assertExists()
        rule.onNodeWithText("Made with ❤️ By NabdhServ.Net").assertDoesNotExist()
    }

    @Test fun storageCleanupShowsReviewBeforeDelete() {
        rule.onNodeWithTag("deep_device_scan").assertExists()
        rule.onNodeWithTag("open_storage_cleanup").performScrollTo().performClick()
        rule.onNodeWithTag("review_device_folder").assertExists()
        rule.onNodeWithTag("review_download_files").assertExists()
        rule.onNodeWithTag("find_duplicate_files").assertExists()
        rule.onNodeWithTag("review_scan_cache").performScrollTo().assertExists()
        rule.onNodeWithTag("open_android_storage").assertExists()
        rule.onNodeWithTag("scan_cache_size").assertDoesNotExist()
        rule.onNodeWithTag("review_scan_cache").performClick()
        rule.waitUntil(10_000) {
            rule.onAllNodes(androidx.compose.ui.test.hasTestTag("scan_cache_size"))
                .fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test fun oneTapHomeAndIndependentDnsPageDoNotCrowdScreen() {
        rule.onNodeWithTag("device_scan_button").assertExists()
        rule.onNodeWithTag("open_dns_page").assertExists()
        rule.onNodeWithTag("dns_filter_switch").assertDoesNotExist()
        rule.onNodeWithTag("open_dns_page").performScrollTo().performClick()
        // Android 8 has no system Private DNS; it was added in Android 9.
        if (Build.VERSION.SDK_INT >= 28) {
            rule.onNodeWithTag("dns_system_off").assertExists()
            rule.onNodeWithTag("dns_system_auto").assertExists()
        }
        if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY) {
            rule.onNodeWithTag("dns_provider_security_cloudflare-dns_com").assertExists()
            rule.onNodeWithTag("dns_provider_switch_security_cloudflare-dns_com").assertExists()
            rule.onNodeWithTag("dns_provider_dns_adguard-dns_com").assertDoesNotExist()
        } else {
            rule.onNodeWithTag("dns_provider_dns_adguard-dns_com").assertExists()
            rule.onNodeWithTag("dns_provider_family_adguard-dns_com").assertExists()
            rule.onNodeWithTag("dns_provider_switch_dns_adguard_com").assertExists()
            rule.onNodeWithTag("dns_provider_switch_dns_adguard-dns_com").assertExists()
            rule.onNodeWithTag("dns_provider_switch_family_adguard-dns_com").assertExists()
        }
        rule.onNodeWithTag("dns_add_quick_tile").assertExists()
        rule.onNodeWithTag("dns_filter_switch").assertExists()
        rule.onNodeWithTag("dns_refresh_stats").assertExists()
        rule.onNodeWithTag("dns_check_coverage").assertExists()
        rule.onNodeWithTag("dns_advanced_options").assertExists()
    }

    @Test fun oneTapScanExplainsFilesAccessWithoutForcingIt() {
        rule.onNodeWithTag("device_scan_button").performClick()
        rule.onNodeWithTag("scan_apps_only").assertExists()
        rule.onNodeWithTag("grant_files_for_auto_scan").assertExists()
    }

    @Test fun scanResultShowsPendingCountAndRunsNextBatch() {
        rule.onNodeWithTag("settings_button").performClick()
        rule.onNodeWithTag("lang_en").performScrollTo().performClick()
        rule.onNodeWithTag("settings_button").performClick()
        val activity = rule.activity
        val targets = List(101) { index ->
            AutomaticDeviceScan.RetryTarget(File(activity.cacheDir, "missing-scan-$index.apk"),
                "Unavailable APK", installed = true, isSplit = false)
        }
        val session = rule.runOnIdle {
            ViewModelProvider(activity)[DeviceScanSession::class.java].also {
                it.start(includeSharedStorage = false, retryTargets = targets)
            }
        }
        rule.waitUntil(10_000) { session.state.value.result?.getOrNull()?.retryTargets?.size == 1 }
        rule.onNodeWithTag("device_scan_summary").performScrollTo().assertExists()
        rule.onNodeWithText("Items waiting for another scan: 1").assertExists()
        rule.onNodeWithTag("retry_incomplete_device_scan").performScrollTo().performClick()
        rule.waitUntil(10_000) {
            session.state.value.result?.getOrNull()?.let {
                it.appApksAttempted == 1 && it.retryTargets.isEmpty()
            } == true
        }
        rule.onNodeWithTag("retry_incomplete_device_scan").assertDoesNotExist()
        rule.onNodeWithTag("nav_engines").performScrollTo().performClick()
        rule.onNodeWithTag("stability_diagnostics").performScrollTo().assertExists()
        rule.onNodeWithTag("engine_latest_scan").performScrollTo().assertExists()
        rule.onNodeWithTag("engine_screen_self_test").performScrollTo().assertExists()
    }

    @Test fun quickScanResultShowsEngineCountsAndLinksToSecuritySettings() {
        val activity = rule.activity
        val target = AutomaticDeviceScan.RetryTarget(File(activity.cacheDir, "missing-quick-scan.apk"),
            "Unavailable APK", installed = true, isSplit = false)
        val session = rule.runOnIdle {
            ViewModelProvider(activity)[DeviceScanSession::class.java].also {
                it.start(includeSharedStorage = false, retryTargets = listOf(target), quick = true)
            }
        }
        rule.waitUntil(10_000) { session.state.value.result?.getOrNull()?.quickScan == true }
        rule.onNodeWithTag("device_scan_engine_coverage").performScrollTo().assertExists()
        rule.onNodeWithTag("scan_open_security_review").performScrollTo().performClick()
        rule.onNodeWithTag("device_security_patch").performScrollTo().assertExists()
        rule.onNodeWithTag("device_secure_lock").performScrollTo().assertExists()
    }

    @Test fun featureDescriptionsHaveCompactReadableTextInBothLanguages() {
        fun assertDescription(text: String) {
            val layouts = mutableListOf<TextLayoutResult>()
            rule.onNodeWithText(text, substring = true).performScrollTo()
                .performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
            val layout = layouts.single()
            assertEquals(13.sp, layout.layoutInput.style.fontSize)
            assertEquals(19.sp, layout.layoutInput.style.lineHeight)
            assertFalse(layout.hasVisualOverflow)
        }

        for (arabic in listOf(false, true)) {
            rule.onNodeWithTag("settings_button").performClick()
            rule.onNodeWithTag(if (arabic) "lang_ar" else "lang_en").performScrollTo().performClick()
            rule.onNodeWithTag("settings_button").performClick()
            assertDescription(
                if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY) {
                    if (arabic) "افحص التطبيقات على جهازك" else "Scan apps on this device"
                } else {
                    if (arabic) "افحص التطبيقات والملفات المتاحة بضغطة واحدة"
                    else "One-tap inspection of installed apps"
                }
            )
            rule.onNodeWithTag("settings_button").performClick()
            rule.onNodeWithTag("open_engine_diagnostics").performScrollTo().performClick()
            assertDescription(if (arabic) "اختبر ClamAV وYARA-X باستخدام عينة"
                else "Run the native ClamAV and YARA-X engines")
            rule.onNodeWithTag("settings_button").performClick()
        }
    }

    @Test fun sharedTextAutomaticallyDisplaysActualDomain() {
        val activity = rule.activity
        val launchIntent = activity.intent
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        try {
            rule.runOnIdle {
                instrumentation.callActivityOnNewIntent(activity, Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_TEXT, "https://claimed.example@actual.example/login")
                })
            }
            rule.waitUntil(10_000) {
                rule.onAllNodes(androidx.compose.ui.test.hasTestTag("inspected_link_host"))
                    .fetchSemanticsNodes().isNotEmpty()
            }
            rule.onNodeWithText("\u2066actual.example\u2069").assertExists()
        } finally {
            // ActivityScenario locates the original launch intent when closing the Activity.
            rule.runOnIdle { activity.intent = launchIntent }
        }
    }

    @Test fun securityReviewShowsPatchLockAndPermissionsTogether() {
        rule.onNodeWithTag("nav_protection").performScrollTo().performClick()
        rule.onNodeWithTag("open_security_review").performScrollTo().performClick()
        rule.onNodeWithTag("device_security_review").assertExists()
        rule.onNodeWithTag("device_security_patch").assertExists()
        rule.onNodeWithTag("device_secure_lock").assertExists()
        rule.onNodeWithTag("compare_sensitive_permissions").performScrollTo().performClick()
        rule.waitUntil(20_000) {
            rule.onAllNodes(androidx.compose.ui.test.hasTestTag("permission_review_scope"))
                .fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test fun connectionReviewShowsAnAndroidStatus() {
        rule.onNodeWithTag("nav_protection").performScrollTo().performClick()
        rule.onNodeWithTag("review_current_connection").performScrollTo().performClick()
        rule.onNodeWithTag("connection_review_result").assertExists()
    }

    @Test fun advancedScanToolsMovedAwayFromHome() {
        rule.onNodeWithTag("home_native_engines_test").assertDoesNotExist()
        rule.onNodeWithTag("open_scan_tools").assertDoesNotExist()
        rule.onNodeWithTag("nav_scan").performClick()
        rule.onNodeWithTag("quick_scan_option").assertExists()
        rule.onNodeWithTag("deep_scan_option").assertExists()
        rule.onNodeWithTag("home_native_engines_test").assertExists()
        rule.onNodeWithTag("manual_file_scan").assertExists()
        if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY) {
            rule.onNodeWithTag("request_storage_scan_access").assertDoesNotExist()
            rule.onNodeWithTag("manual_folder_scan").assertExists()
        } else {
            rule.onNodeWithTag("request_storage_scan_access").assertExists()
        }
    }

    @Test fun hideAndShowLinksTabWithoutHidingScanOrSettings() {
        rule.onNodeWithTag("settings_button").performClick()
        rule.onNodeWithTag("nav_switch_links").performScrollTo().performClick()
        val settings = KanafUiPreferences(
            InstrumentationRegistry.getInstrumentation().targetContext
        )
        assertFalse(settings.hiddenSections().isEmpty())
        rule.onNodeWithTag("settings_button").performClick()
        rule.onNodeWithTag("nav_scan").assertExists()
        rule.onNodeWithTag("nav_links").assertDoesNotExist()
        rule.onNodeWithTag("settings_button").performClick()
        rule.onNodeWithTag("nav_switch_links").performScrollTo().performClick()
        rule.onNodeWithTag("settings_button").performClick()
        rule.onNodeWithTag("nav_links").assertExists()
    }
}
