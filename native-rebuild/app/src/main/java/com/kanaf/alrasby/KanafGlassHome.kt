package com.kanaf.alrasby

import androidx.activity.compose.BackHandler
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.List
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material.icons.outlined.DateRange
import androidx.compose.material.icons.outlined.Build
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.kanaf.alrasby.engine.LinkDomainReputation
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import com.kanaf.alrasby.engine.LinkInspector
import com.kanaf.alrasby.engine.KanafUrlAi
import com.kanaf.alrasby.engine.KanafPrivacyDisclosure
import com.kanaf.alrasby.engine.DnsProviderStore
import com.kanaf.alrasby.engine.EncryptedVault
import com.kanaf.alrasby.engine.InstalledAppInventory
import com.kanaf.alrasby.engine.AutomaticDeviceScan
import com.kanaf.alrasby.engine.DeviceSecurityAudit
import com.kanaf.alrasby.engine.PrivacyAudit
import com.kanaf.alrasby.engine.ProtectionHealth
import com.kanaf.alrasby.engine.ProtectionControl
import com.kanaf.alrasby.engine.ThreatRuleUpdater
import com.kanaf.alrasby.engine.DnsActivityLog
import com.kanaf.alrasby.engine.DnsDiagnosticPreferences
import com.kanaf.alrasby.engine.SafeRedirectInspector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.repeatOnLifecycle

private const val SCAN_TOOLS_PAGE = 10
private const val DIAGNOSTICS_PAGE = 11
private const val CLEANUP_PAGE = 12
private const val SECURITY_REVIEW_PAGE = 13
private val Teal = Color(0xFF146C70)
private val Aqua = Color(0xFF3DDFB0)
private val Night = Color(0xFF0A1729)

internal val Typography.kanafDescription
    get() = bodyMedium.copy(fontSize = 13.sp, lineHeight = 19.sp)

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun KanafGlassHome(
    busy: Boolean,
    deviceScanActive: Boolean,
    sharedText: String?,
    sharedFileRequest: Long? = null,
    sharedTextRequest: Long? = null,
    uiLanguage: KanafLanguage,
    hiddenSections: Set<String>,
    onLanguageChange: (KanafLanguage) -> Unit,
    onSectionVisibilityChanged: (KanafSection, Boolean) -> Unit,
    scanHistory: List<String>,
    watchNewApps: Boolean,
    periodicChecks: Boolean,
    protectionStatus: String,
    onWatchNewApps: (Boolean) -> Unit,
    onChangePeriodic: (Boolean) -> Unit,
    onRunScopedCheck: () -> Unit,
    onRefreshProtection: () -> Unit,
    hasScanReport: Boolean,
    canImportSignedFeed: Boolean,
    signedFeedStatus: String,
    onImportSignedFeed: () -> Unit,
    onShareReport: () -> Unit,
    vaultItems: List<EncryptedVault.Entry>,
    vaultStatus: String,
    installedApps: List<InstalledAppInventory.Entry>,
    appsLoaded: Boolean,
    appsStatus: String,
    apkAuditStatus: String,
    onAuditApps: () -> Unit,
    onLoadApps: () -> Unit,
    onOpenAppDetails: (String) -> Unit,
    onAddToVault: () -> Unit,
    onQuarantineDocument: () -> Unit,
    onRestoreVault: (String) -> Unit,
    onDeleteVault: (String) -> Unit,
    keepSessionHistory: Boolean,
    onSessionHistoryChanged: (Boolean) -> Unit,
    onClearHistory: () -> Unit,
    status: String,
    selfTestStatus: String,
    aiModelStatus: String,
    urlRiskModel: KanafUrlAi?,
    onTestEngines: () -> Unit,
    onPickFile: () -> Unit,
    deviceScanStatus: String,
    deviceScanSummary: String,
    savedDeviceScanCoverage: String,
    deviceScanSettings: DeviceSecurityAudit.Device?,
    deviceScanFindings: List<AutomaticDeviceScan.Finding>,
    pendingDeviceScanItems: Int,
    onDeviceScan: (deep: Boolean) -> Unit,
    canResumeDeviceScan: Boolean,
    onResumeDeviceScan: () -> Unit,
    onOpenScanBatterySettings: () -> Unit,
    scanInterrupted: Boolean,
    lastEngineCounts: String?,
    onShareDetectionReport: (() -> Unit)?,
    onScanChosenFolder: () -> Unit,
    fileScanSummary: String,
    onRetryFileScan: (() -> Unit)?,
    onRetryIncompleteScan: (() -> Unit)?,
    onStopDeviceScan: () -> Unit,
    autoScanProgress: String,
    sharedStorageAccess: Boolean,
    scanAccessStatus: String,
    onRequestSharedStorage: () -> Unit,
    rulesUpdateStatus: String,
    onUpdateThreatRules: () -> Unit,
    vpnRequested: Boolean,
    vpnStatus: String,
    onVpnToggle: (Boolean) -> Unit,
    onVpnRefresh: () -> Unit,
    privateDnsStatus: String,
    privateDnsAvailable: Boolean,
    privateDnsCompatible: Boolean,
    privateDnsActionStatus: String,
    onOpenPrivateDnsSettings: () -> Unit,
    onChoosePrivateDns: (String?) -> Unit,
    selectedDnsProvider: String,
    onSelectDnsProvider: (String) -> Unit,
    dnsSessionStats: String,
    dnsBusy: Boolean,
    dnsCoverageStatus: String,
    onRefreshDnsStats: () -> Unit,
    onCheckDnsCoverage: () -> Unit,
    onAddDnsQuickTile: () -> Unit,
    dnsQuickTileStatus: String,
    onOpenSystemApps: () -> Unit,
    onOpenWebsite: () -> Unit
) {
    val hostContext = LocalContext.current
    val appContext = hostContext.applicationContext
    val hostLifecycle = (hostContext as? LifecycleOwner)?.lifecycle
    val panelScope = rememberCoroutineScope()
    var healthSummary by remember { mutableStateOf("") }
    var installSummary by remember { mutableStateOf("") }
    var autoUpdates by remember { mutableStateOf(ProtectionHealth.autoUpdateEnabled(appContext)) }
    var ruleLicenses by remember { mutableStateOf("") }
    var healthError by remember { mutableStateOf("") }
    var dnsLogEnabled by remember { mutableStateOf(false) }
    var dnsLogEntries by remember { mutableStateOf(emptyList<DnsActivityLog.Entry>()) }
    var localExceptions by remember { mutableStateOf(emptySet<String>()) }
    var exceptionInput by remember { mutableStateOf("") }
    var dnsLogError by remember { mutableStateOf("") }
    var page by remember { mutableIntStateOf(if (sharedText.isNullOrBlank()) 0 else 1) }
    // Android Back returns to the main screen instead of exiting from a subpage.
    BackHandler(enabled = page != 0) {
        page = when (page) {
            DIAGNOSTICS_PAGE -> 5
            SECURITY_REVIEW_PAGE -> 8
            else -> 0
        }
    }
    var linkInput by remember { mutableStateOf(sharedText.orEmpty()) }
    var linkReport by remember { mutableStateOf<LinkInspector.Report?>(null) }
    var confirmVaultSave by remember { mutableStateOf(false) }
    var confirmQuarantine by remember { mutableStateOf(false) }
    var confirmVpn by remember { mutableStateOf(false) }
    var showPrivacyPolicy by remember { mutableStateOf(false) }
    val uriHandler = LocalUriHandler.current
    var privacyLinkFailed by remember { mutableStateOf(false) }
    var customPrivateDns by rememberSaveable { mutableStateOf("") }
    var detailsOpen by rememberSaveable { mutableStateOf(false) }
    var cachePreview by remember { mutableStateOf<com.kanaf.alrasby.engine.ScanCacheCleanup.Result?>(null) }
    var cleaning by remember { mutableStateOf(false) }
    var confirmCleanup by remember { mutableStateOf(false) }
    var storageMessage by remember { mutableStateOf<KanafMessage?>(null) }
    LaunchedEffect(deviceScanActive) {
        if (deviceScanActive) detailsOpen = false
    }
    var fileDetailsOpen by remember(status) { mutableStateOf(false) }
    var dnsAdvanced by rememberSaveable { mutableStateOf(false) }
    var deleteVaultId by remember { mutableStateOf<String?>(null) }
    var appSearch by remember { mutableStateOf("") }
    LaunchedEffect(sharedFileRequest) {
        if (sharedFileRequest != null) page = SCAN_TOOLS_PAGE
    }
    suspend fun inspectLinks(input: String): LinkInspector.Report = withContext(Dispatchers.IO) {
        val feed = com.kanaf.alrasby.engine.DnsThreatFeed.current(appContext)
        LinkInspector.inspectText(input, feed.policy::matchesThreat)
    }
    var linkRequest by remember { mutableIntStateOf(0) }
    LaunchedEffect(sharedText, sharedTextRequest) {
        if (!sharedText.isNullOrBlank()) {
            linkInput = sharedText
            linkReport = null
            page = 1
            linkRequest++
            val request = linkRequest
            val result = inspectLinks(sharedText)
            if (request == linkRequest && linkInput == sharedText) linkReport = result
        }
    }
    var headerHeight by remember { mutableIntStateOf(0) }
    val headerPadding = with(LocalDensity.current) { headerHeight.toDp() }
    val scrollState = rememberScrollState()
    LaunchedEffect(page, uiLanguage) {
        scrollState.scrollTo(0)
        if (page == 8) {
            healthSummary = withContext(Dispatchers.IO) { ProtectionHealth.describe(appContext, uiLanguage.isArabic()) }
            installSummary = ProtectionControl.lastInstallResult(appContext)
        }
        if (page == 9) {
            DnsDiagnosticPreferences.initialize(appContext)
            dnsLogEnabled = DnsActivityLog.enabled
            localExceptions = DnsActivityLog.allowed()
            dnsLogEntries = DnsActivityLog.snapshot()
        }
    }
    // Refresh only while the DNS screen is visible, with no domain-history storage.
    val refreshDnsStats by rememberUpdatedState(onRefreshDnsStats)
    LaunchedEffect(page, vpnRequested, hostLifecycle) {
        if (page == 9 && vpnRequested) {
            hostLifecycle?.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                while (true) {
                    refreshDnsStats()
                    delay(2000)
                }
            }
        }
    }
    val arabic = uiLanguage.isArabic()
    fun tr(ar: String, en: String) = if (arabic) ar else en
    val descriptionStyle = MaterialTheme.typography.kanafDescription
    val supportingDescriptionStyle = MaterialTheme.typography.bodySmall.copy(fontSize = 11.5.sp)
    if (confirmQuarantine) {
        AlertDialog(
            onDismissRequest = { confirmQuarantine = false },
            title = { Text(tr("حجر مستند مختار", "Quarantine a selected document")) },
            text = { Text(tr(
                "تنبيه: بعد حفظ نسخة مشفرة والتحقق منها، سيحاول كنف حذف المستند الأصلي من موفّر أندرويد إذا سمح بذلك. قد يصبح الوصول إلى الملف متعذرًا إلا من الخزنة، وفقدان مفتاح الجهاز يجعل استعادته مستحيلة. لا يمكن حجر ملفات التطبيقات الأخرى أو النظام بهذه الطريقة. هل توافق؟",
                "Warning: after storing and verifying an encrypted copy, Kanaf will ask Android's document provider to DELETE the selected original if allowed. Losing the device key can make recovery impossible. This does not isolate other apps or system files. Continue?"
            )) },
            confirmButton = {
                TextButton(onClick = { confirmQuarantine = false; onQuarantineDocument() }) {
                    Text(tr("أوافق وأختار المستند", "Agree and choose document"))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmQuarantine = false }) {
                    Text(tr("إلغاء", "Cancel"))
                }
            }
        )
    }
    if (confirmVaultSave) {
        AlertDialog(
            onDismissRequest = { confirmVaultSave = false },
            title = { Text(tr("إضافة نسخة مشفرة", "Save encrypted copy")) },
            text = { Text(tr(
                "سيختار المستخدم ملفًا لنسخه إلى خزنة كنف المشفرة (16 ميجابايت كحد أقصى). الملف الأصلي لن يُحذف أو يُعزل عن التطبيقات الأخرى. لا تفتح ملفات غير موثوقة.",
                "Choose a file to copy into Kanaf's encrypted vault (up to 16 MiB). The original remains accessible to other apps: this is not automatic quarantine. Do not open untrusted files."
            )) },
            confirmButton = {
                TextButton(onClick = { confirmVaultSave = false; onAddToVault() }) {
                    Text(tr("اختيار ملف", "Choose file"))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmVaultSave = false }) {
                    Text(tr("إلغاء", "Cancel"))
                }
            }
        )
    }
    deleteVaultId?.let { selected ->
        AlertDialog(
            onDismissRequest = { deleteVaultId = null },
            title = { Text(tr("حذف النسخة المشفرة؟", "Delete encrypted copy?")) },
            text = { Text(tr(
                "سيُحذف الملف المشفر المخزن داخل كنف فقط. لا يمكن التراجع عن الحذف، ولن يتأثر الملف الأصلي.",
                "This permanently deletes only the copy stored in Kanaf. The original file remains unchanged."
            )) },
            confirmButton = {
                TextButton(onClick = { deleteVaultId = null; onDeleteVault(selected) }) {
                    Text(tr("حذف النسخة", "Delete copy"))
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteVaultId = null }) {
                    Text(tr("إلغاء", "Cancel"))
                }
            }
        )
    }
    if (confirmVpn) {
        AlertDialog(
            onDismissRequest = { confirmVpn = false },
            title = { Text(tr(KanafPrivacyDisclosure.VPN_TITLE_AR,
                KanafPrivacyDisclosure.VPN_TITLE_EN)) },
            text = {
                Column(Modifier.heightIn(max = 340.dp).verticalScroll(rememberScrollState())) {
                    Text(tr(KanafPrivacyDisclosure.VPN_AR, KanafPrivacyDisclosure.VPN_EN),
                        style = descriptionStyle)
                }
            },
            confirmButton = {
                TextButton(onClick = { confirmVpn = false; onVpnToggle(true) }) {
                    Text(tr("أوافق وأفعّل DNS", "Agree & enable DNS"))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmVpn = false }) { Text(tr("إلغاء", "Cancel")) }
            }
        )
    }
    if (showPrivacyPolicy) {
        AlertDialog(
            onDismissRequest = { showPrivacyPolicy = false },
            title = { Text(tr("سياسة خصوصية كنف", "Kanaf privacy policy")) },
            text = {
                Column(Modifier.heightIn(max = 400.dp).verticalScroll(rememberScrollState())) {
                    Text(tr(KanafPrivacyDisclosure.PRIVACY_AR,
                        KanafPrivacyDisclosure.PRIVACY_EN), style = descriptionStyle)
                }
            },
            confirmButton = {
                TextButton(onClick = { showPrivacyPolicy = false }) {
                    Text(tr("إغلاق", "Close"))
                }
            }
        )
    }
    if (confirmCleanup) {
        AlertDialog(
            onDismissRequest = { confirmCleanup = false },
            title = { Text(tr("تنظيف ملفات كنف المؤقتة؟", "Clean Kanaf temporary files?")) },
            text = { Text(tr("سيُحذف فقط ما أنشأه الفحص من ملفات مؤقتة مضى عليها يوم.",
                "Kanaf will delete temporary scan files older than one day.")) },
            confirmButton = {
                TextButton(enabled = !busy && !cleaning, onClick = {
                    confirmCleanup = false
                    cleaning = true
                    panelScope.launch {
                        val cleaned = withContext(Dispatchers.IO) {
                            runCatching { com.kanaf.alrasby.engine.ScanCacheCleanup.clean(appContext.cacheDir) }
                        }.getOrNull()
                        cachePreview = null
                        storageMessage = if (cleaned == null) KanafMessage(
                            "تعذر تنظيف الملفات المؤقتة.", "Kanaf could not clean its temporary files.")
                        else {
                            val bytes = android.text.format.Formatter.formatFileSize(appContext, cleaned.bytes)
                            KanafMessage("حُذف ${cleaned.count} ملف ووُفّر $bytes.",
                                "Removed ${cleaned.count} files and freed $bytes.")
                        }
                        cleaning = false
                    }
                }) { Text(tr("تنظيف الآن", "Clean now")) }
            },
            dismissButton = { TextButton(onClick = { confirmCleanup = false }) { Text(tr("إلغاء", "Cancel")) } }
        )
    }
    fun signalText(signal: LinkInspector.Signal): String = when (signal) {
        LinkInspector.Signal.UNENCRYPTED_HTTP -> tr("اتصال HTTP غير مشفر", "Unencrypted HTTP connection")
        LinkInspector.Signal.USER_INFO -> tr("عنوان قد يخفي المضيف الحقيقي باستخدام @", "User-info (@) may disguise the real host")
        LinkInspector.Signal.IP_ADDRESS -> tr("رابط يستخدم عنوان IP مباشرة", "Direct IP address instead of a domain")
        LinkInspector.Signal.PUNYCODE -> tr("اسم نطاق دولي مشفر يحتاج للتحقق", "Encoded international domain needs verification")
        LinkInspector.Signal.NONSTANDARD_PORT -> tr("منفذ اتصال غير معتاد", "Nonstandard connection port")
        LinkInspector.Signal.LONG_URL -> tr("عنوان طويل بصورة غير اعتيادية", "Unusually long link")
        LinkInspector.Signal.INVALID_HOST -> tr("تعذر تحليل عنوان المضيف بثقة", "Unable to parse the host reliably")
        LinkInspector.Signal.AD_TRACKER -> tr("نطاق إعلانات أو تتبع معروف، وليس دليلًا على برمجية خبيثة", "Known ad/tracker host; not proof of malware")
        LinkInspector.Signal.SIGNED_THREAT_DOMAIN -> tr("النطاق موجود في قائمة التهديدات الموقّعة. تجنّب فتح الرابط.",
            "Domain is listed in the signed threat feed. Avoid opening the link.")
    }
    val dark = isSystemInDarkTheme()
    val background = if (dark) Night else Color(0xFFF2F7F7)
    val ink = if (dark) Color(0xFFF0FBFA) else Night
    val secondary = if (dark) Color(0xFFB4CDCF) else Color(0xFF47666C)
    val card = if (dark) Color(0xFF153F48).copy(alpha = 0.78f)
        else Color(0xFFB9DDD5).copy(alpha = 0.55f)
    val stroke = if (dark) Color(0xFF80D9C9).copy(alpha = 0.28f)
        else Color(0xFF70ABA0).copy(alpha = 0.30f)

    CompositionLocalProvider(LocalLayoutDirection provides if (arabic) LayoutDirection.Rtl else LayoutDirection.Ltr) {
    MaterialTheme(colorScheme = if (dark) darkColorScheme(primary = Aqua, surface = Night, onSurface = ink)
        else lightColorScheme(primary = Teal, surface = background, onSurface = ink)) {
        Box(
            Modifier.fillMaxSize().background(
                Brush.verticalGradient(
                    if (dark) listOf(Night, Color(0xFF123C47), Night)
                    else listOf(Color(0xFFE2F5F0), background, Color(0xFFE8EEF8))
                )
            ),
            contentAlignment = Alignment.TopCenter
        ) {
            Box(
                Modifier.widthIn(max = 680.dp).fillMaxWidth().fillMaxHeight()
                    .windowInsetsPadding(WindowInsets.safeDrawing)
                    .padding(horizontal = 14.dp, vertical = 10.dp)
            ) {
                // Keep header and navigation reachable while lengthy cards scroll.
                Column(
                    Modifier.fillMaxSize()
                        .verticalScroll(scrollState)
                        .padding(top = headerPadding + 10.dp, bottom = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(9.dp)
                ) {
                if (page == 0) {
                    GlassPanel(card, stroke) {
                        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            KanafShieldEmblem(busy = deviceScanActive, dark = dark)
                        }
                        Text(
                            if (deviceScanActive) tr("جارٍ فحص جهازك", "Scanning your device")
                            else tr("كنف يحمي خصوصيتك", "Kanaf protects your privacy"),
                            color = ink, style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center
                        )
                        Text(tr(
                            if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY)
                                "افحص التطبيقات على جهازك.\nاختر ملفاتك من قسم الفحص."
                            else "افحص التطبيقات والملفات المتاحة بضغطة واحدة. لا اختيار ملفات ولا حذف تلقائي.",
                            if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY)
                                "Scan apps on this device.\nSelect files in Scan."
                            else "One-tap inspection of installed apps and accessible files. No picker or automatic deletion."
                        ), color = secondary, style = descriptionStyle,
                            modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
                        Spacer(Modifier.height(14.dp))
                        Button(onClick = { onDeviceScan(false) }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
                                .testTag("device_scan_button"),
                            shape = RoundedCornerShape(20.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (dark) Aqua else Teal,
                                contentColor = if (dark) Night else Color.White
                            )
                        ) {
                            Text(if (deviceScanActive) tr("جارٍ الفحص…", "Scanning…")
                                else tr("فحص حماية سريع", "Quick security scan"),
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                        }
                        if (!deviceScanActive) {
                            OutlinedButton(onClick = { onDeviceScan(true) }, enabled = !busy,
                                modifier = Modifier.fillMaxWidth().testTag("deep_device_scan")) {
                                Text(tr("فحص معمّق باستخدام قاعدة ClamAV الرسمية",
                                    "Deep scan with the official ClamAV database"))
                            }
                        }
                        if (deviceScanActive) {
                            Spacer(Modifier.height(8.dp))
                            LinearProgressIndicator(Modifier.fillMaxWidth(), color = Aqua)
                            if (autoScanProgress.isNotBlank()) {
                                Text(autoScanProgress, color = secondary,
                                    style = MaterialTheme.typography.bodySmall)
                            }
                            TextButton(onClick = onStopDeviceScan,
                                modifier = Modifier.fillMaxWidth()
                                    .testTag("stop_device_scan")) {
                                Text(tr("إيقاف الفحص", "Stop scan"))
                            }
                        }
                        Text(
                            if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY)
                                tr("لفحص الملفات، اختر ملفًا أو مجلدًا من قسم الفحص.",
                                    "To scan files, select a file or folder in Scan.")
                            else if (sharedStorageAccess)
                                tr("إذن الملفات المشتركة متاح", "Shared-files permission available")
                            else tr("فحص التطبيقات متاح؛ إذن الملفات يوسّع نطاق الفحص.",
                                "App scanning is available; files permission expands coverage."),
                            color = secondary, style = supportingDescriptionStyle
                        )
                    }
                    if ((deviceScanStatus.isNotBlank() || pendingDeviceScanItems > 0 ||
                            savedDeviceScanCoverage.isNotBlank()) && !deviceScanActive) {
                        GlassPanel(card, stroke) {
                            Text(tr("نتيجة الفحص", "Scan result"),
                                color = ink, fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.titleMedium)
                            if (deviceScanSummary.isNotBlank()) {
                                Text(deviceScanSummary, color = ink, style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.testTag("device_scan_summary"))
                                lastEngineCounts?.let {
                                    Text(it, color = secondary, style = MaterialTheme.typography.bodySmall,
                                        modifier = Modifier.testTag("device_scan_engine_coverage"))
                                }
                                deviceScanSettings?.let { settings ->
                                    HorizontalDivider(color = stroke)
                                    Text(tr("إعدادات الحماية", "Security settings"), color = ink,
                                        fontWeight = FontWeight.SemiBold)
                                    val patchAge = settings.patch.ageDays
                                    Text(when {
                                        patchAge == null -> tr("تعذّر تحديد عمر تصحيح الأمان.", "Security patch age is unavailable.")
                                        patchAge > 90 -> tr("مضى على تصحيح الأمان أكثر من 90 يومًا.", "The security patch is more than 90 days old.")
                                        else -> tr("مضى على تصحيح الأمان ${patchAge} يومًا.", "Security patch age: ${patchAge} days.")
                                    }, color = secondary, style = MaterialTheme.typography.bodySmall)
                                    Text(when (settings.secureLock) {
                                        true -> tr("تم إعداد قفل شاشة آمن.", "A secure screen lock is configured.")
                                        false -> tr("اضبط قفل الشاشة برمز أو نمط أو كلمة مرور.", "Set a screen lock with a PIN, pattern, or password.")
                                        null -> tr("تعذّر تحديد حالة قفل الشاشة.", "Screen lock status is unavailable.")
                                    }, color = secondary, style = MaterialTheme.typography.bodySmall)
                                    TextButton(onClick = { page = SECURITY_REVIEW_PAGE },
                                        modifier = Modifier.testTag("scan_open_security_review")) {
                                        Text(tr("مراجعة إعدادات الحماية", "Review security settings"))
                                    }
                                }
                                if (!detailsOpen) deviceScanFindings.take(3).forEach { finding ->
                                    HorizontalDivider(color = stroke)
                                    Text(finding.source, color = ink, fontWeight = FontWeight.SemiBold,
                                        style = MaterialTheme.typography.bodyMedium)
                                    Text(finding.evidence(uiLanguage.isArabic()), color = secondary,
                                        style = MaterialTheme.typography.bodySmall)
                                    Text(finding.action(uiLanguage.isArabic()), color = ink,
                                        style = MaterialTheme.typography.bodySmall)
                                }
                            }
                            if (savedDeviceScanCoverage.isNotBlank()) {
                                Text(savedDeviceScanCoverage, color = secondary, style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.testTag("saved_device_scan_coverage"))
                            }
                            onRetryIncompleteScan?.let { retry ->
                                Text(tr(
                                    "عناصر تنتظر إعادة الفحص: $pendingDeviceScanItems",
                                    "Items waiting for another scan: $pendingDeviceScanItems"
                                ), color = secondary, style = MaterialTheme.typography.bodySmall)
                                Button(onClick = retry, enabled = !busy,
                                    modifier = Modifier.fillMaxWidth().testTag("retry_incomplete_device_scan")) {
                                    Text(tr("فحص الدفعة التالية", "Scan next batch"))
                                }
                            }
                            if (canResumeDeviceScan) {
                                OutlinedButton(onClick = onResumeDeviceScan, enabled = !busy,
                                    modifier = Modifier.fillMaxWidth()) {
                                    Text(tr("استئناف فحص الجهاز", "Resume device scan"))
                                }
                            }
                            if (scanInterrupted) {
                                TextButton(onClick = onOpenScanBatterySettings, enabled = !busy) {
                                    Text(tr("فتح إعدادات كنف لمراجعة البطارية", "Open Kanaf settings to review battery use"))
                                }
                            }
                            if (deviceScanStatus.isNotBlank() && (detailsOpen || deviceScanSummary.isBlank())) {
                                Text(deviceScanStatus, color = secondary, style = MaterialTheme.typography.bodySmall)
                            }
                            if (deviceScanSummary.isNotBlank()) {
                                TextButton(onClick = { detailsOpen = !detailsOpen },
                                    modifier = Modifier.fillMaxWidth().testTag("scan_report_details")) {
                                    Text(if (detailsOpen) tr("إخفاء التفاصيل", "Hide details")
                                        else tr("عرض التقرير", "View report"))
                                }
                            }
                            onShareDetectionReport?.let { share ->
                                TextButton(onClick = share, enabled = !busy) {
                                    Text(tr("مشاركة ملخص التنبيه", "Share detection summary"))
                                }
                            }
                            TextButton(onClick = onShareReport, enabled = !busy, modifier = Modifier.testTag("export_device_report")) {
                                Text(tr("تصدير تقرير الفحص", "Export scan report"))
                            }
                        }
                    }
                    OutlinedButton(onClick = { page = CLEANUP_PAGE }, enabled = !deviceScanActive,
                        modifier = Modifier.fillMaxWidth().testTag("open_storage_cleanup")) {
                        Text(tr("التخزين والتنظيف", "Storage & cleanup"))
                    }
                    val homeSections = KanafSection.entries.filter { it.id !in hiddenSections } + listOf(null)
                    homeSections.chunked(3).forEach { row ->
                        Row(Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            row.forEach { section ->
                                val title = when (section) {
                                    KanafSection.SCAN -> tr("الفحص", "Scan")
                                    KanafSection.LINKS -> tr("الروابط", "Links")
                                    KanafSection.APPS -> tr("التطبيقات", "Apps")
                                    KanafSection.VAULT -> tr("الخزنة", "Vault")
                                    KanafSection.PROTECTION -> tr("الحماية", "Protection")
                                    KanafSection.HISTORY -> tr("السجل", "History")
                                    KanafSection.ENGINES -> tr("المحركات", "Engines")
                                    null -> tr("حماية DNS", "DNS protection")
                                }
                                val symbol = when (section) {
                                    KanafSection.SCAN -> Icons.Outlined.Search
                                    KanafSection.LINKS -> Icons.Outlined.Share
                                    KanafSection.APPS -> Icons.Outlined.List
                                    KanafSection.VAULT -> Icons.Outlined.Lock
                                    KanafSection.PROTECTION -> Icons.Outlined.Warning
                                    KanafSection.HISTORY -> Icons.Outlined.DateRange
                                    KanafSection.ENGINES -> Icons.Outlined.Build
                                    null -> Icons.Outlined.Share
                                }
                                Surface(
                                    onClick = { page = when {
                                        section == null -> 9
                                        section == KanafSection.SCAN -> SCAN_TOOLS_PAGE
                                        else -> section.page
                                    } },
                                    modifier = Modifier.weight(1f).testTag(
                                        if (section != null) "nav_" + section.id
                                        else "open_dns_page"),
                                    shape = RoundedCornerShape(18.dp), color = card,
                                    border = androidx.compose.foundation.BorderStroke(1.dp, stroke)
                                ) {
                                    Column(
                                        Modifier.fillMaxWidth().heightIn(min = 78.dp)
                                            .padding(horizontal = 6.dp, vertical = 12.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Icon(symbol, contentDescription = null,
                                            tint = if (dark) Aqua else Teal,
                                            modifier = Modifier.size(22.dp))
                                        Text(title, color = ink,
                                            style = MaterialTheme.typography.labelMedium,
                                            textAlign = TextAlign.Center)
                                    }
                                }
                            }
                            repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
                        }
                    }
                }
                if (page == CLEANUP_PAGE) {
                    GlassPanel(card, stroke) {
                        Text(tr("التخزين والتنظيف", "Storage & cleanup"), color = ink,
                            fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleLarge)
                        StorageReview(arabic = arabic, busy = busy)
                        HorizontalDivider(color = stroke)
                        OutlinedButton(onClick = {
                            cleaning = true
                            storageMessage = null
                            panelScope.launch {
                                val preview = withContext(Dispatchers.IO) {
                                    runCatching { com.kanaf.alrasby.engine.ScanCacheCleanup.inspect(appContext.cacheDir) }
                                }
                                cachePreview = preview.getOrNull()
                                if (cachePreview == null) storageMessage =
                                    KanafMessage("تعذرت مراجعة ملفات كنف المؤقتة.", "Kanaf could not review its temporary files.")
                                cleaning = false
                            }
                        }, enabled = !busy && !cleaning, modifier = Modifier.fillMaxWidth().testTag("review_scan_cache")) {
                            Text(tr("مراجعة ملفات كنف المؤقتة", "Review Kanaf temporary files"))
                        }
                        cachePreview?.let { preview ->
                            val size = android.text.format.Formatter.formatFileSize(appContext, preview.bytes)
                            Text(tr("${preview.count} ملف · $size", "${preview.count} files · $size"),
                                color = ink, modifier = Modifier.testTag("scan_cache_size"))
                            if (preview.count > 0) {
                                Button(onClick = { confirmCleanup = true }, enabled = !busy && !cleaning,
                                    modifier = Modifier.fillMaxWidth()) {
                                    Text(tr("تنظيف ملفات كنف المؤقتة", "Clean Kanaf temporary files"))
                                }
                            }
                        }
                        Button(onClick = {
                            val opened = runCatching { hostContext.startActivity(
                                android.content.Intent(android.os.storage.StorageManager.ACTION_MANAGE_STORAGE)) }
                                .recoverCatching { hostContext.startActivity(
                                    android.content.Intent(android.provider.Settings.ACTION_INTERNAL_STORAGE_SETTINGS)) }
                            storageMessage = if (opened.isFailure) KanafMessage(
                                "تعذر فتح مدير المساحة على هذا الجهاز.", "This device could not open its storage manager.") else null
                        }, enabled = !cleaning, modifier = Modifier.fillMaxWidth().testTag("open_android_storage")) {
                            Text(tr("إدارة مساحة الجهاز في أندرويد", "Manage Android storage"))
                        }
                        storageMessage?.let { Text(tr(it.ar, it.en), color = secondary) }
                    }
                }
                if (page == 9) {
                    GlassPanel(card, stroke) {
                        Text(tr("Kanaf DNS", "Kanaf DNS"), color = ink,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold)
                        Text(if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY)
                            tr("حماية DNS من البرمجيات الخبيثة والتصيد عبر مزوّد مشفر، دون حجب الإعلانات.",
                                "Encrypted malware/phishing DNS protection without ad blocking.")
                        else tr("مرشح محلي للإعلانات والتتبع، مع DNS مشفر واختيار مزوّد واحد.",
                                "Local ad/tracker blocking with encrypted DNS and one selected provider."),
                            color = secondary, style = supportingDescriptionStyle)
                        Row(
                            modifier = Modifier.fillMaxWidth().heightIn(min = 60.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    if (vpnRequested) tr("الحماية مفعّلة", "Filtering active")
                                    else tr("الحماية متوقفة", "Filtering off"),
                                    color = ink, style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    if (vpnRequested)
                                        tr("الاتصال عبر المزوّد المختار", "Using selected provider")
                                    else tr("فعّل بعد اختيار المزوّد", "Choose a provider, then enable"),
                                    color = secondary, style = supportingDescriptionStyle
                                )
                            }
                            Switch(
                                checked = vpnRequested,
                                enabled = if (vpnRequested) true else !dnsBusy && privateDnsCompatible,
                                onCheckedChange = { enabled ->
                                    if (enabled) confirmVpn = true else onVpnToggle(false)
                                },
                                modifier = Modifier.testTag("dns_filter_switch")
                            )
                        }
                        OutlinedButton(
                            onClick = onAddDnsQuickTile,
                            modifier = Modifier.fillMaxWidth()
                                .heightIn(min = 48.dp).testTag("dns_add_quick_tile"),
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Text(tr("إضافة مفتاح Kanaf DNS للإعدادات السريعة",
                                "Add Kanaf DNS to Quick Settings"))
                        }
                        if (dnsQuickTileStatus.isNotBlank()) {
                            Text(dnsQuickTileStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall)
                        }
                        if (!privateDnsCompatible) {
                            Text(tr(
                                "المزوّد الصارم في إعدادات الهاتف يمنع تشغيل المرشح؛ اختر «تلقائي» من إعدادات Android.",
                                "A strict Android Private DNS provider blocks Kanaf; choose Automatic in phone settings."
                            ), color = secondary, style = supportingDescriptionStyle)
                        }
                    }

                    GlassPanel(card, stroke) {
                        Text(tr("اختر مزوّد DNS", "Choose DNS provider"),
                            color = ink, style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold)
                        Text(tr(
                            "فعّل نطاقًا واحدًا. يمكنك التبديل بين المزوّدين أثناء التشغيل بعد التحقق من الاتصال المشفّر.",
                            "Enable one provider. Switch securely while filtering after the new provider is verified."
                        ), color = secondary, style = supportingDescriptionStyle)
                        for (host in DnsProviderStore.choices) {
                            val chosen = selectedDnsProvider == host
                            val providerActive = chosen && vpnRequested
                            val canToggle = !dnsBusy && (providerActive || privateDnsCompatible)
                            val subtitle = when (host) {
                                DnsProviderStore.PLAY_SECURITY ->
                                    tr("حماية البرمجيات الخبيثة والتصيد، دون حجب الإعلانات",
                                       "Malware/phishing protection; no ad blocking")
                                "dns.adguard.com" ->
                                    tr("اسم قديم لنفس خادم AdGuard القياسي",
                                        "Legacy alias of the standard AdGuard server")
                                "family.adguard-dns.com" ->
                                    tr("إعلانات وتتبع وحماية عائلية", "Ads, tracking and family filtering")
                                else ->
                                    tr("إعلانات وتتبع", "Ads and tracking")
                            }
                            fun requestActivation() {
                                if (privateDnsCompatible) {
                                    onSelectDnsProvider(host)
                                    if (!vpnRequested) confirmVpn = true
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth()
                                    .heightIn(min = 60.dp)
                                    .clickable(enabled = canToggle) {
                                        if (providerActive) onVpnToggle(false)
                                        else requestActivation()
                                    }
                                    .testTag("dns_provider_" + host.replace('.', '_')),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(host, color = ink,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = if (chosen)
                                            FontWeight.Bold else FontWeight.Medium)
                                    Text(
                                        subtitle + if (chosen && !vpnRequested)
                                            tr(" · محفوظ للاستخدام", " · saved choice") else "",
                                        color = secondary,
                                        style = MaterialTheme.typography.labelSmall)
                                }
                                Switch(
                                    checked = providerActive,
                                    enabled = canToggle,
                                    onCheckedChange = { enable ->
                                        if (enable) requestActivation()
                                        else if (providerActive) onVpnToggle(false)
                                    },
                                    modifier = Modifier.testTag(
                                        "dns_provider_switch_" + host.replace('.', '_')
                                    )
                                )
                            }
                        }
                        if (vpnStatus.isNotBlank())
                            Text(vpnStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 4)
                    }

                    GlassPanel(card, stroke) {
                        Text(tr("سجل DNS المحلي", "Local DNS diagnostics"), color = ink,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text(tr("اختياري: آخر 64 حدثًا في الذاكرة فقط، ويمسح عند إيقاف DNS أو السجل. غياب النطاق قد يعني أنه غير موجود أو أن المزود حجبه؛ لا يجزم كنف بالسبب.",
                            "Opt-in: last 64 events in RAM only, cleared on DNS stop or logging disable. NXDOMAIN may mean nonexistent or provider-blocked; Kanaf cannot determine which."),
                            color = secondary, style = MaterialTheme.typography.bodySmall)
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Text(tr("تفعيل السجل المؤقت", "Enable temporary diagnostics"), color = ink, modifier = Modifier.weight(1f))
                            Switch(checked = dnsLogEnabled, modifier = Modifier.testTag("dns_diagnostics_switch"), onCheckedChange = { enabled ->
                                DnsDiagnosticPreferences.setEnabled(appContext, enabled)
                                dnsLogEnabled = enabled
                                dnsLogEntries = DnsActivityLog.snapshot()
                            })
                        }
                        Row {
                            TextButton(onClick = { dnsLogEntries = DnsActivityLog.snapshot() }) {
                                Text(tr("تحديث السجل", "Refresh log"))
                            }
                            TextButton(onClick = { DnsActivityLog.clear(); dnsLogEntries = emptyList() }) {
                                Text(tr("مسح السجل", "Clear log"))
                            }
                        }
                        dnsLogEntries.take(16).forEach { entry ->
                            Text(entry.host + " · " + entry.reason + " · " + entry.source,
                                color = secondary, style = MaterialTheme.typography.bodySmall)
                        }
                        Text(tr("استثناء نطاق من قواعد الإعلانات المحلية فقط؛ لا يتجاوز حجب مزود DNS ولا قواعد التهديدات.",
                            "Exact-domain exception for local ad rules only. Cannot override upstream or security blocking."),
                            color = secondary, style = MaterialTheme.typography.bodySmall)
                        OutlinedTextField(value = exceptionInput, onValueChange = { exceptionInput = it.take(253) },
                            label = { Text("example.com") }, singleLine = true, modifier = Modifier.fillMaxWidth().testTag("dns_exception_input"))
                        TextButton(modifier = Modifier.testTag("dns_exception_add"), onClick = {
                            val host = DnsActivityLog.validHost(exceptionInput)
                            if (host == null || localExceptions.size >= 50) dnsLogError = tr("نطاق غير صالح أو تجاوز الحد", "Invalid domain or limit reached")
                            else {
                                val next = localExceptions + host
                                DnsDiagnosticPreferences.setAllowed(appContext, next)
                                localExceptions = next; exceptionInput = ""; dnsLogError = ""
                            }
                        }) { Text(tr("إضافة استثناء محلي", "Add local exception")) }
                        if (dnsLogError.isNotBlank()) Text(dnsLogError, color = MaterialTheme.colorScheme.error)
                        localExceptions.sorted().forEach { host ->
                            TextButton(onClick = {
                                val next = localExceptions - host
                                DnsDiagnosticPreferences.setAllowed(appContext, next)
                                localExceptions = next
                            }) { Text(host + tr(" · إزالة", " · Remove")) }
                        }
                    }

                    GlassPanel(card, stroke) {
                        Text(tr("اتصال DNS والتغطية", "DNS connection & coverage"),
                            color = ink, style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold)
                        Text(tr(
                            "عدادات مؤقتة وسجل تشخيص اختياري. يدعم كنف طلبات DNS عبر IPv4 وIPv6 الموجهة إلى خادمه، لكن فحص الاتصال لا يثبت منع كل التجاوزات.",
                            "Session-only counters with optional temporary diagnostic history. Kanaf handles IPv4 and IPv6 queries to its DNS servers, but this check cannot prove leak prevention."
                        ), color = secondary, style = supportingDescriptionStyle)
                        Text(dnsSessionStats, color = ink,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.testTag("dns_session_stats"))
                        Row(Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = onRefreshDnsStats,
                                modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                    .testTag("dns_refresh_stats")
                            ) { Text(tr("تحديث العدادات", "Refresh counts"),
                                style = MaterialTheme.typography.labelMedium) }
                            OutlinedButton(
                                onClick = onCheckDnsCoverage,
                                modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                    .testTag("dns_check_coverage")
                            ) { Text(tr("فحص الاتصال", "Check connection"),
                                style = MaterialTheme.typography.labelMedium) }
                        }
                        if (dnsCoverageStatus.isNotBlank()) {
                            Text(dnsCoverageStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.testTag("dns_coverage_status"))
                        }
                    }

                    if (privateDnsAvailable) GlassPanel(card, stroke) {
                        Text(tr("DNS الخاص بالنظام", "Android Private DNS"),
                            color = ink, style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold)
                        Text(privateDnsStatus, color = secondary,
                            style = MaterialTheme.typography.bodySmall)
                        Row(Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                onClick = onOpenPrivateDnsSettings,
                                modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                    .testTag("dns_system_off")
                            ) { Text(tr("متوقف", "Off")) }
                            OutlinedButton(
                                onClick = onOpenPrivateDnsSettings,
                                modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                    .testTag("dns_system_auto")
                            ) { Text(tr("تلقائي", "Automatic")) }
                        }
                        Text(tr(
                            "الزران يفتحان إعدادات Android مباشرة؛ لا يستطيع كنف تغيير وضع النظام دون صلاحية خاصة. وضع «تلقائي» متوافق مع مرشح كنف المشفّر.",
                            "Both buttons open Android settings directly. Kanaf cannot change the system mode without special permission. Automatic works with encrypted Kanaf DNS."
                        ), color = secondary, style = supportingDescriptionStyle)
                    }

                    TextButton(
                        onClick = { dnsAdvanced = !dnsAdvanced },
                        modifier = Modifier.fillMaxWidth().testTag("dns_advanced_options")
                    ) {
                        Text(if (dnsAdvanced)
                            tr("إخفاء الخيارات المتقدمة", "Hide advanced options")
                            else tr("خيارات إضافية", "More options"))
                    }
                    if (dnsAdvanced) {
                        GlassPanel(card, stroke) {
                            Text(tr("مزوّد خاص في إعدادات Android",
                                "Custom Android Private DNS provider"),
                                color = ink, style = MaterialTheme.typography.titleMedium)
                            OutlinedTextField(
                                value = customPrivateDns,
                                onValueChange = { customPrivateDns = it.take(253) },
                                modifier = Modifier.fillMaxWidth()
                                    .testTag("dns_custom_provider"),
                                singleLine = true,
                                label = { Text(tr("اسم المزوّد", "Provider hostname")) }
                            )
                            OutlinedButton(
                                onClick = { onChoosePrivateDns(customPrivateDns.trim()) },
                                enabled = customPrivateDns.isNotBlank(),
                                modifier = Modifier.fillMaxWidth()
                                    .testTag("dns_add_provider")
                            ) {
                                Text(tr("نسخ الاسم وفتح إعدادات Android",
                                    "Copy hostname & open Android settings"))
                            }
                            OutlinedButton(onClick = onVpnRefresh,
                                modifier = Modifier.fillMaxWidth()) {
                                Text(tr("تحديث حالة Kanaf DNS", "Refresh Kanaf DNS status"))
                            }
                            if (privateDnsActionStatus.isNotBlank()) {
                                Text(privateDnsActionStatus, color = secondary,
                                    style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                if (page == SCAN_TOOLS_PAGE) {
                    if (hasScanReport && fileScanSummary.isNotBlank()) {
                        GlassPanel(card, stroke) {
                            Text(fileScanSummary, color = ink, modifier = Modifier.testTag("file_scan_result"),
                                style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            onRetryFileScan?.let { retry ->
                                Button(onClick = retry, enabled = !busy) {
                                    Text(tr("إعادة الفحص", "Scan again"))
                                }
                            }
                            TextButton(onClick = { fileDetailsOpen = !fileDetailsOpen }) {
                                Text(if (fileDetailsOpen) tr("إخفاء التفاصيل", "Hide details")
                                    else tr("عرض التفاصيل", "View details"))
                            }
                            if (fileDetailsOpen) {
                                Text(status, color = secondary, style = MaterialTheme.typography.bodySmall)
                            }
                            TextButton(onClick = onShareReport, enabled = !busy) {
                                Text(tr("مشاركة التقرير", "Share report"))
                            }
                        }
                    }

                    GlassPanel(card, stroke) {
                        Text(tr("خيارات الفحص والأذونات", "Scan options & permissions"),
                            color = ink, style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold)
                        Button(onClick = { onDeviceScan(false); page = 0 }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().testTag("quick_scan_option")) {
                            Text(tr("فحص سريع للتطبيقات المثبّتة والمحدّثة", "Quick scan of installed and updated apps"))
                        }
                        OutlinedButton(onClick = { onDeviceScan(true); page = 0 }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().testTag("deep_scan_option")) {
                            Text(tr("فحص معمّق لجميع التطبيقات المتاحة", "Deep scan of all accessible apps"))
                        }
                        Text(tr("لملف أو مجلد محدد، استخدم الفحص المخصص.",
                            "Use a custom scan for a specific file or folder."),
                            color = secondary, style = supportingDescriptionStyle)
                        if (!BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY) {
                            OutlinedButton(onClick = onRequestSharedStorage,
                                modifier = Modifier.fillMaxWidth().testTag("request_storage_scan_access")) {
                                Text(if (sharedStorageAccess)
                                    tr("إدارة إذن الملفات المشتركة", "Manage shared-files permission")
                                    else tr("السماح بفحص الملفات المشتركة", "Allow shared-files access"))
                            }
                        }
                        if (scanAccessStatus.isNotBlank()) {
                            Text(scanAccessStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall)
                        }
                        OutlinedButton(onClick = onPickFile, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().testTag("manual_file_scan")) {
                            Text(tr("فحص ملف منفرد", "Scan individual file"))
                        }
                        OutlinedButton(onClick = onScanChosenFolder, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().testTag("manual_folder_scan")) {
                            Text(tr("فحص مجلد محدد", "Scan selected folder"))
                        }
                        OutlinedButton(onClick = onTestEngines, enabled = !busy,
                            modifier = Modifier.fillMaxWidth()
                                .testTag("home_native_engines_test")) {
                            Text(tr("اختبار محركي ClamAV وYARA-X", "Self-test ClamAV and YARA-X"))
                        }
                        if (selfTestStatus.isNotBlank()) {
                            Text(selfTestStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall)
                        }
                        if (!hasScanReport && status.isNotBlank()) {
                            Text(status, color = secondary, modifier = Modifier.testTag("file_scan_result"),
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }

                if (page == 1) {
                    GlassPanel(card, stroke) {
                        Text(tr("تحليل الروابط والنصوص", "Link and text inspection"),
                            color = ink, style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold)
                        Text(tr(
                            "ألصق رابطًا أو نصًا يحتوي على روابط، أو شاركه إلى كنف من تطبيق آخر.",
                            "Paste a link or message containing links, or share text to Kanaf from another app."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        OutlinedTextField(
                            value = linkInput,
                            onValueChange = {
                                linkRequest++
                                linkInput = it.take(LinkInspector.MAX_TEXT_CHARS + 1)
                                linkReport = null
                            },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp),
                            label = { Text(tr("الرابط أو النص", "Link or message text")) },
                            maxLines = 7
                        )
                        Spacer(Modifier.height(12.dp))
                        Button(
                            onClick = {
                                val input = linkInput
                                val request = ++linkRequest
                                panelScope.launch {
                                    val result = inspectLinks(input)
                                    if (request == linkRequest && input == linkInput) linkReport = result
                                }
                            },
                            enabled = linkInput.isNotBlank(),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Text(tr("تحليل محلي", "Inspect locally"))
                        }
                        Text(tr(
                            "يفحص كنف بنية الرابط محليًا. يمكنك أيضًا طلب التحقق من النطاق عبر DNS.",
                            "Kanaf inspects link structure locally. You can also request a DNS check for the domain."
                        ), color = secondary, style = supportingDescriptionStyle)
                    }
                    linkReport?.let { report ->
                        GlassPanel(card, stroke) {
                            Text(tr("نتائج تحليل الروابط", "Link inspection results"),
                                color = ink, style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold)
                            if (report.truncated) {
                                Text(tr(
                                    "تم الوصول إلى حد النص أو عدد الروابط. النتائج جزئية ولا تشمل كل المحتوى.",
                                    "Text or link count limit reached. Results are partial."
                                ), color = secondary)
                            }
                            if (report.items.isEmpty()) {
                                Text(tr("لم يتم العثور على روابط HTTP/HTTPS قابلة للتحليل. لم يُفحص النص بحثًا عن تهديدات.",
                                    "No HTTP/HTTPS links were found. The text was not scanned for threats."),
                                    color = secondary)
                            }
                        }
                        report.items.forEachIndexed { index, item ->
                            GlassPanel(card, stroke) {
                                Text(tr("النطاق الفعلي", "Actual domain"), color = secondary,
                                    style = MaterialTheme.typography.bodySmall)
                                Text(item.host?.let { "\u2066$it\u2069" }
                                    ?: tr("مضيف غير قابل للتحليل", "Unparseable host"),
                                    color = ink, style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold, modifier = Modifier.testTag("inspected_link_host"))
                                if (LinkInspector.Signal.SIGNED_THREAT_DOMAIN in item.signals) {
                                    Text(tr("نطاق مدرج في قائمة التهديدات الموقّعة. تجنب فتحه أو إدخال بياناتك.",
                                        "This domain is on the signed threat list. Avoid opening it or entering your details."),
                                        color = MaterialTheme.colorScheme.error)
                                }
                                Text(item.url.take(240) + if (item.url.length > 240) "…" else "",
                                    color = secondary, style = MaterialTheme.typography.bodySmall)
                                item.host?.takeIf(LinkDomainReputation::supports)?.let { host ->
                                    key(report, index, item.url) {
                                        val scope = rememberCoroutineScope()
                                        var checking by remember { mutableStateOf(false) }
                                        var reputation by remember {
                                            mutableStateOf<LinkDomainReputation.Result?>(null)
                                        }
                                        Text(tr("يُرسل اسم النطاق فقط إلى Cloudflare عبر DNS مشفّر.",
                                            "Only the hostname is sent to Cloudflare over encrypted DNS."),
                                            color = secondary, style = MaterialTheme.typography.bodySmall)
                                        TextButton(enabled = !checking, onClick = {
                                            checking = true
                                            reputation = null
                                            scope.launch {
                                                try {
                                                    reputation = withContext(Dispatchers.IO) {
                                                        LinkDomainReputation.check(host)
                                                    }
                                                } finally {
                                                    checking = false
                                                }
                                            }
                                        }) {
                                            Text(if (checking) tr("جارٍ التحقق…", "Checking…")
                                                else tr("فحص النطاق عبر Cloudflare", "Check domain with Cloudflare"))
                                        }
                                        when (reputation) {
                                            LinkDomainReputation.Result.BLOCKED -> Text(tr(
                                                "أعاد Cloudflare Security عنوان الحجب لهذا النطاق.",
                                                "Cloudflare Security returned a blocking address."),
                                                color = MaterialTheme.colorScheme.error)
                                            LinkDomainReputation.Result.NOT_BLOCKED -> Text(tr(
                                                "لم يحجب Cloudflare النطاق. سلامة الصفحة غير مؤكدة.",
                                                "Cloudflare did not block the domain. Page safety is unverified."),
                                                color = secondary)
                                            LinkDomainReputation.Result.UNAVAILABLE -> Text(tr(
                                                "تعذّر الحصول على نتيجة DNS قابلة للتفسير.",
                                                "No conclusive DNS response was available."), color = secondary)
                                            null -> Unit
                                        }
                                    }
                                }
                                if (item.verdict != LinkInspector.Verdict.INVALID) key(report, item.url) {
                                    val scope = rememberCoroutineScope()
                                    var redirectBusy by remember { mutableStateOf(false) }
                                    var redirects by remember { mutableStateOf<SafeRedirectInspector.Result?>(null) }
                                    Text(tr("كشف الوجهة يتصل بالموقع ويرسل عنوان الرابط الكامل وعنوان IP لاتصالك، دون ملفات تعريف ارتباط. HTTPS فقط.",
                                        "Destination inspection contacts the site with the full URL and your connection IP, without cookies. HTTPS only."),
                                        color = secondary, style = MaterialTheme.typography.bodySmall)
                                    TextButton(enabled = !redirectBusy, onClick = {
                                        redirectBusy = true
                                        scope.launch {
                                            try { redirects = withContext(Dispatchers.IO) { SafeRedirectInspector.inspect(item.url) } }
                                            finally { redirectBusy = false }
                                        }
                                    }) { Text(tr("كشف الوجهة وإعادة التوجيه", "Inspect destination and redirects")) }
                                    redirects?.let { result ->
                                        Text(result.chain.joinToString("\n→ ") + "\n" + result.reason,
                                            color = secondary, style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                                Spacer(Modifier.height(8.dp))
                                Text(when (item.verdict) {
                                    LinkInspector.Verdict.REVIEW ->
                                        tr("مؤشرات تستدعي التحقق؛ ليست إثباتًا على وجود خطر.",
                                            "Review these indicators; they do not prove maliciousness.")
                                    LinkInspector.Verdict.INVALID ->
                                        tr("تعذر تحليل الرابط بدقة؛ لا تعتبره موثوقًا.",
                                            "Could not parse this URL reliably; do not assume it is trustworthy.")
                                    LinkInspector.Verdict.NOT_VERIFIED ->
                                        tr("لم تظهر مؤشرات بنيوية معروفة؛ سلامة الرابط غير مؤكدة.",
                                            "No structural flags found; the link's safety is not verified.")
                                }, color = if (dark) Aqua else Teal)
                                if (item.verdict != LinkInspector.Verdict.INVALID) {
                                    val urlScore = urlRiskModel?.evaluate(item.url)
                                    if (urlScore != null) {
                                        Spacer(Modifier.height(8.dp))
                                        Text(tr(
                                            "Kanaf AI تجريبي — مؤشر تشابه مع روابط التصيّد في بيانات التدريب: " +
                                                (urlScore * 100).toInt() + "%؛ ليس حكمًا بوجود تصيّد أو تأكيدًا للسلامة.",
                                            "Experimental Kanaf AI — similarity to historical phishing URL patterns: " +
                                                (urlScore * 100).toInt() + "%. Not a phishing verdict or proof of safety."
                                        ), modifier = Modifier.testTag("url_ai_score"),
                                            color = if (dark) Aqua else Teal,
                                            style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                                item.signals.forEach { signal ->
                                    Text("• " + signalText(signal), color = secondary,
                                        style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                }

                if (page == 2) {
                    GlassPanel(card, stroke) {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(tr("سجل فحوصات الجلسة", "Session scan history"), color = ink,
                                style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                            TextButton(onClick = onClearHistory, enabled = scanHistory.isNotEmpty()) {
                                Text(tr("مسح", "Clear"))
                            }
                        }
                        Text(
                            if (keepSessionHistory) tr(
                                "آخر عشر نتائج مختصرة فقط، دون حفظ أسماء الملفات. يُمسح السجل عند إغلاق التطبيق.",
                                "Up to ten short results, without file names. History is cleared when the app closes."
                            ) else tr(
                                "سجل الجلسة معطل. لن تُحفظ نتائج الفحوصات التالية في السجل.",
                                "Session history is disabled. Future scan results will not be added to history."
                            ),
                            color = secondary, style = MaterialTheme.typography.bodySmall
                        )
                    }
                    if (scanHistory.isEmpty()) {
                        GlassPanel(card, stroke) {
                            Text(tr("لا توجد فحوصات في هذه الجلسة.", "No scans in this session."),
                                color = secondary)
                        }
                    } else {
                        scanHistory.forEachIndexed { index, summary ->
                            GlassPanel(card, stroke) {
                                Text(tr("الفحص", "Scan") + " " + (scanHistory.size - index),
                                    color = if (dark) Aqua else Teal,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.SemiBold)
                                Spacer(Modifier.height(8.dp))
                                Text(summary, color = secondary, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
                if (page == 3) {
                    GlassPanel(card, stroke) { StabilityDiagnosticsCard(arabic) }
                    GlassPanel(card, stroke) {
                        Text(tr("محركات الكشف", "Detection engines"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(tr("عدد الفحوص المكتملة في آخر محاولة", "Completed checks in the latest scan"),
                            color = ink, style = MaterialTheme.typography.titleSmall)
                        Text(lastEngineCounts ?: tr("ستظهر الأعداد بعد أول فحص في هذه الجلسة.",
                            "Counts will appear after the first scan in this session."),
                            color = secondary, style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.testTag("engine_latest_scan"))
                        if (autoScanProgress.isNotBlank()) {
                            Text(autoScanProgress, color = secondary, style = MaterialTheme.typography.bodySmall)
                        }
                        OutlinedButton(onClick = onTestEngines, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().testTag("engine_screen_self_test")) {
                            Text(tr("اختبار تشغيل المحركين", "Run both engine self-tests"))
                        }
                        if (selfTestStatus.isNotBlank()) {
                            Text(selfTestStatus, color = secondary, style = MaterialTheme.typography.bodySmall)
                        }
                        Spacer(Modifier.height(10.dp))
                        Text("ClamAV 1.4.7", color = if (dark) Aqua else Teal,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(tr(
                            "مكتبة ARM64 أصلية. لا تُعتمد نتائجها حتى تنجح قواعد الاختبار والفحص الذاتي.",
                            "Native ARM64 library. Results are accepted only after rule verification and self-tests."
                        ), color = secondary, style = descriptionStyle)
                        if (com.kanaf.alrasby.engine.OfficialClamDatabase.bundled) {
                            Text(tr(
                                "ملفات ClamAV الرسمية مضمّنة: main وdaily وbytecode. يتحقق المحرك من توقيعاتها قبل تشغيلها.",
                                "Official ClamAV main, daily and bytecode databases are included. The engine verifies their signatures before use."
                            ), color = secondary, style = descriptionStyle)
                        }
                        Spacer(Modifier.height(16.dp))
                        Text("YARA-X 0.13.0", color = if (dark) Aqua else Teal,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(tr(
                            "تشمل الحزمة الإضافية 177 بصمة تطابق ملفات أندرويد بعينها، تغطي 15 عائلة وحملة، وثلاث قواعد محتوى لملفات Linux/ELF.",
                            "Supplemental rules include 177 Android exact-file hashes across 15 families and campaigns, plus three Linux/ELF content rules."
                        ), color = secondary, style = descriptionStyle)
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("مصادر القواعد وتراخيصها", "Rule sources and licences"), color = ink,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text("ClamAV · GPL-2.0\nESET Research · BSD-2-Clause\nReversingLabs · MIT", color = secondary)
                        TextButton(onClick = {
                            panelScope.launch {
                                ruleLicenses = withContext(Dispatchers.IO) {
                                    runCatching {
                                        listOf("ClamAV-GPL-2.0.txt", "ESET-BSD-2-Clause.txt", "ReversingLabs-MIT.txt").joinToString("\n\n") { name ->
                                            appContext.assets.open(name).bufferedReader().use { it.readText() }
                                        }
                                    }.getOrDefault("Licence notices unavailable")
                                }
                            }
                        }) { Text(tr("عرض إشعارات الترخيص", "Read licence notices")) }
                        if (ruleLicenses.isNotBlank()) Text(ruleLicenses, color = secondary,
                            style = MaterialTheme.typography.bodySmall)
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("نطاق فحص الملفات", "File scanning coverage"), color = ink,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        val officialIncluded = com.kanaf.alrasby.engine.OfficialClamDatabase.bundled
                        Text(if (officialIncluded) tr(
                            "يفحص ClamAV ملفات حتى 256 ميبيبايت عند توافر القاعدة الرسمية والذاكرة اللازمة. يفحص YARA-X ملفات حتى 64 ميبيبايت.",
                            "ClamAV scans up to 256 MiB when the official database and sufficient memory are available. YARA-X scans up to 64 MiB."
                        ) else tr(
                            "تضم هذه النسخة قواعد محلية وتفحص المحركات ملفات حتى 64 ميبيبايت.",
                            "This build includes local rules and scans files up to 64 MiB with its native engines."
                        ), color = secondary, style = descriptionStyle)
                        Text(tr(
                            "يوضح التقرير المحركات التي فحصت الملف وأي جزء تعذّر بسبب حد الحجم أو الوقت أو الوصول إلى الملف.",
                            "The report shows which engines scanned the file and whether size, time, or file access limited the result."
                        ), color = secondary, style = descriptionStyle)
                    }
                }
                if (page == 3 && canImportSignedFeed) {
                    GlassPanel(card, stroke) {
                        Text(tr("قواعد التهديدات الموقعة", "Authenticated threat database"), color = ink,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(tr(
                            "استيراد قاعدة بصمات SHA-256 من حزمة موقعة بواسطة مفتاح الإنتاج المثبت داخل التطبيق. لا يمكن الوثوق بمفتاح أو قاعدة يأتيان من مصدر غير مُعتمد.",
                            "Import an offline SHA-256 database only if its RSA signature verifies against the production key pinned inside Kanaf. An untrusted source cannot supply its own key."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        OutlinedButton(onClick = onImportSignedFeed,
                            enabled = canImportSignedFeed && !busy,
                            modifier = Modifier.fillMaxWidth()) {
                            Text(tr("استيراد قاعدة موقعة", "Import signed database"))
                        }
                        if (signedFeedStatus.isNotBlank()) {
                            Text(signedFeedStatus, color = secondary, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                if (page == DIAGNOSTICS_PAGE) {
                    GlassPanel(card, stroke) {
                        Text(tr("اختبار تشغيل المحركين", "Engine self-test"), color = ink,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(8.dp))
                        Text(tr(
                            "اختبر ClamAV وYARA-X باستخدام عينة التشخيص الآمنة المدمجة، دون اختيار ملف أو الاتصال بالإنترنت.",
                            "Run the native ClamAV and YARA-X engines on the built-in harmless diagnostic sample, entirely offline."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        Button(
                            onClick = onTestEngines, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Text(if (busy) tr("جارٍ الاختبار…", "Testing…")
                                else tr("اختبار المحركين الآن", "Test both engines"))
                        }
                        if (selfTestStatus.isNotBlank()) {
                            Spacer(Modifier.height(12.dp))
                            Text(selfTestStatus, color = secondary,
                                style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
                if (page == 5) {
                    GlassPanel(card, stroke) {
                        TextButton(onClick = { page = DIAGNOSTICS_PAGE }, modifier = Modifier.testTag("open_engine_diagnostics")) {
                            Text(tr("تشخيص محركات الفحص", "Scanner diagnostics"))
                        }
                    }
                    if (aiModelStatus.isNotBlank()) GlassPanel(card, stroke) {
                        Text(tr("Kanaf AI — تحليل محلي", "Kanaf AI — on-device analysis"),
                            color = ink, style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold)
                        Text(aiModelStatus, color = secondary,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.testTag("kanaf_ai_status"))
                        Text(tr(
                            "نموذج الروابط التجريبي منفصل عن نموذج APK. كلاهما محلي، ولا يصل للرسائل أو المكالمات خفية ولا يحذف الملفات. لا تُعتمد درجات النموذج التجريبي لتحديد سلامة الروابط.",
                            "The experimental URL model is separate from APK scanning. Both are offline and never secretly access messages/calls or delete files. Pilot scores do not establish link safety."
                        ), color = secondary, style = supportingDescriptionStyle)
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("اللغة والعرض", "Language & display"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(tr(
                            "تتغير لغة الواجهة واتجاهها فورًا دون إعادة تشغيل. تتوفر العربية والإنجليزية حاليًا؛ اللغات الأخرى تتبع الإنجليزية مؤقتًا حتى تكتمل ترجمتها.",
                            "Language and layout direction change immediately without a restart. Arabic and English are currently available; other system languages use English until translated."
                        ), color = secondary, style = supportingDescriptionStyle)
                        Spacer(Modifier.height(10.dp))
                        listOf(KanafLanguage.SYSTEM, KanafLanguage.ARABIC, KanafLanguage.ENGLISH)
                            .forEach { option ->
                                val label = when (option) {
                                    KanafLanguage.SYSTEM -> tr("اتّباع لغة النظام", "Follow system language")
                                    KanafLanguage.ARABIC -> tr("العربية", "Arabic")
                                    KanafLanguage.ENGLISH -> tr("الإنجليزية", "English")
                                }
                                val detail = when (option) {
                                    KanafLanguage.SYSTEM -> tr("تلقائي حسب إعدادات جهازك", "Automatic, based on device settings")
                                    KanafLanguage.ARABIC -> tr("واجهة عربية واتجاه من اليمين إلى اليسار", "Arabic with right-to-left layout")
                                    KanafLanguage.ENGLISH -> tr("واجهة إنجليزية واتجاه من اليسار إلى اليمين", "English with left-to-right layout")
                                }
                                Row(
                                    Modifier.fillMaxWidth().clickable { onLanguageChange(option) }
                                        .heightIn(min = 48.dp).padding(vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    RadioButton(selected = uiLanguage == option,
                                        modifier = Modifier.testTag("lang_" + option.storedValue),
                                        onClick = { onLanguageChange(option) })
                                    Spacer(Modifier.width(8.dp))
                                    Column(Modifier.weight(1f)) {
                                        Text(label, color = ink, style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold)
                                        Text(detail, color = secondary,
                                            style = supportingDescriptionStyle)
                                    }
                                }
                            }
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("تخصيص الأقسام العلوية", "Customize top sections"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(tr(
                            "أظهر أو أخفِ الأقسام غير الضرورية لك لتبقى الواجهة بسيطة. الإخفاء لا يعطل الميزة ولا يمسح بياناتها. يظل الفحص وزر الإعدادات متاحين دائمًا.",
                            "Show or hide optional sections to simplify navigation. Hiding a section does not disable its feature or delete data. Scan and Settings always remain accessible."
                        ), color = secondary, style = supportingDescriptionStyle)
                        Spacer(Modifier.height(8.dp))
                        KanafSection.OPTIONAL.forEach { section ->
                            val label = when (section) {
                                KanafSection.LINKS -> tr("تحليل الروابط", "Link inspection")
                                KanafSection.APPS -> tr("مراجعة التطبيقات", "App review")
                                KanafSection.VAULT -> tr("الخزنة المشفرة", "Encrypted vault")
                                KanafSection.PROTECTION -> tr("الحماية والمراقبة", "Protection & monitoring")
                                KanafSection.HISTORY -> tr("سجل الجلسة", "Session history")
                                KanafSection.ENGINES -> tr("محركات الكشف", "Detection engines")
                                KanafSection.SCAN -> tr("الفحص", "Scan")
                            }
                            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp),
                                verticalAlignment = Alignment.CenterVertically) {
                                Text(label, color = ink, style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.weight(1f))
                                Spacer(Modifier.width(12.dp))
                                Switch(
                                    modifier = Modifier.testTag("nav_switch_" + section.id),
                                    checked = section.id !in hiddenSections,
                                    onCheckedChange = { enabled ->
                                        onSectionVisibilityChanged(section, enabled)
                                    }
                                )
                            }
                        }
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("إعدادات الخصوصية", "Privacy settings"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(onClick = { showPrivacyPolicy = true },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                .testTag("kanaf_privacy_policy")) {
                            Text(tr("قراءة سياسة الخصوصية", "Read privacy policy"))
                        }
                        if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY) {
                            TextButton(onClick = {
                                privacyLinkFailed = runCatching {
                                    uriHandler.openUri(KanafPrivacyDisclosure.PLAY_POLICY_URL)
                                }.isFailure
                            }) { Text(tr("سياسة الخصوصية على الويب", "Online privacy policy")) }
                            if (privacyLinkFailed) {
                                Text(tr("تعذّر فتح المتصفح.", "Could not open a browser."),
                                    color = MaterialTheme.colorScheme.error)
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween) {
                            Column(Modifier.weight(1f)) {
                                Text(tr("سجل فحوصات الجلسة", "Session scan history"),
                                    color = ink, style = MaterialTheme.typography.titleMedium)
                                Text(tr(
                                    "الاحتفاظ بآخر عشر نتائج مختصرة في الذاكرة فقط، دون أسماء الملفات. إيقاف هذا الخيار يمسح السجل فورًا.",
                                    "Store up to ten brief scan results in memory, without file names. Disabling this option clears the session history immediately."
                                ), color = secondary, style = supportingDescriptionStyle)
                            }
                            Spacer(Modifier.width(12.dp))
                            Switch(checked = keepSessionHistory, onCheckedChange = onSessionHistoryChanged)
                        }
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("أذونات ونطاق الحماية", "Permissions & protection scope"),
                            color = ink, style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold)
                        Text(if (BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY) tr(
                            "يفحص كنف حزم التطبيقات بطلبك ويقرأ الملفات والمجلدات التي تختارها في أندرويد. تبقى بيانات التطبيقات الأخرى محمية.",
                            "Kanaf scans installed APKs on request and reads the files and folders you select in Android. Other apps' private data stays protected."
                        ) else tr(
                            "يفحص كنف حزم التطبيقات بطلب المستخدم دون اختيار ملف، ويمكنه فحص الملفات المشتركة بعد إذن أندرويد. لا يستطيع قراءة بيانات التطبيقات الخاصة أو ملفات النظام.",
                            "Kanaf scans installed APKs on request without a file picker. It inspects shared files with Android's special access, but cannot read private app data or protected system files."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        OutlinedButton(onClick = onOpenSystemApps,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                            Text(tr("إدارة التطبيقات والأذونات عبر أندرويد",
                                "Manage apps & permissions in Android"))
                        }
                        Text(tr(
                            "يفتح إعدادات أندرويد الرسمية لإدارة الأذونات يدويًا. لا يغيّر كنف أذونات التطبيقات الأخرى.",
                            "Opens official Android settings for manual controls. Kanaf does not modify other apps' permissions."
                        ), color = secondary, style = supportingDescriptionStyle)
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("تحديث قواعد ومحركات الكشف", "Threat rules & engine updates"),
                            color = ink, style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold)
                        Text(tr(
                            "يتحقق كنف من قاعدة تهديدات موقعة من الناشر. تحديث ملفات المحركات الأصلية يتطلب تحديث التطبيق نفسه.",
                            "Kanaf checks a publisher-signed threat database. Native engine binaries update through application releases."
                        ), color = secondary, style = supportingDescriptionStyle)
                        OutlinedButton(onClick = onUpdateThreatRules, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                .testTag("update_detection_rules")) {
                            Text(tr("التحقق من تحديثات الكشف", "Check detection updates"))
                        }
                        if (rulesUpdateStatus.isNotBlank()) {
                            Text(rulesUpdateStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("حول كنف", "About Kanaf"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(tr(
                            "كنف يوفّر فحص الملفات محليًا وتحليل الروابط ومراجعة التطبيقات وخزنة مشفرة.",
                            "Kanaf provides local file scanning, link inspection, app review and an encrypted vault."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(8.dp))
                        Text(tr(
                            "لا تُرفع ملفات الفحص لخوادم. تُخزن اختيارات الواجهة داخل الجهاز. يبقى الحجر اليدوي وحذف الأصل متاحين فقط عند اختيارك وموافقتك الصريحة.",
                            "Selected files are not uploaded. Presentation settings stay on-device. Manual document quarantine and original deletion require your explicit selection and consent."
                        ), color = secondary, style = supportingDescriptionStyle)
                    }
                }
                if (page == 6) {
                    GlassPanel(card, stroke) {
                        Text(tr("الخزنة المشفرة", "Encrypted vault"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(8.dp))
                        Text(tr(
                            "تحتفظ كنف بنسخة مشفرة محليًا بمفتاح من Android Keystore. لا تتصل بالإنترنت ولا تحفظ أسماء الملفات. تبقى الملفات الأصلية في مكانها؛ ليست هذه ميزة حجر تلقائي.",
                            "Kanaf keeps an encrypted local copy using Android Keystore. No uploads or original filenames are stored. Original files are unchanged; this is not automatic quarantine."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        Button(onClick = { confirmVaultSave = true }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            shape = RoundedCornerShape(16.dp)) {
                            Text(tr("إضافة ملف إلى الخزنة", "Add file to vault"))
                        }
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(onClick = { confirmQuarantine = true }, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                            shape = RoundedCornerShape(16.dp)) {
                            Text(tr("حجر مستند مختار (قد يحذف الأصل)",
                                "Quarantine selected document (may delete original)"))
                        }
                        Text(tr(
                            "ملفات حتى 64 ميجابايت. يؤدي مسح بيانات التطبيق أو فقدان مفتاح Keystore إلى تعذر استعادة النسخ المشفرة.",
                            "Files up to 16 MiB. Clearing app data or losing the Android Keystore key makes vault files unrecoverable."
                        ), color = secondary, style = supportingDescriptionStyle)
                        if (vaultStatus.isNotBlank()) {
                            Spacer(Modifier.height(12.dp))
                            Text(vaultStatus, color = ink, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    if (vaultItems.isEmpty()) {
                        GlassPanel(card, stroke) {
                            Text(tr("الخزنة فارغة حاليًا", "No encrypted copies yet"),
                                color = secondary)
                        }
                    } else vaultItems.forEachIndexed { index, entry ->
                        GlassPanel(card, stroke) {
                            Text(tr("نسخة مشفرة", "Encrypted copy") + " #${index + 1}",
                                color = ink, style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold)
                            Text(tr("المعرّف: ", "ID: ") + entry.id.take(8) +
                                " · " + (entry.storedBytes / 1024) + " KiB",
                                color = secondary, style = MaterialTheme.typography.bodySmall)
                            Text(java.text.DateFormat.getDateTimeInstance(
                                java.text.DateFormat.MEDIUM,
                                java.text.DateFormat.SHORT,
                                uiLanguage.resolvedLocale()
                            ).format(java.util.Date(entry.savedAtMillis)),
                                color = secondary, style = MaterialTheme.typography.bodySmall)
                            Spacer(Modifier.height(8.dp))
                            Row(Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { onRestoreVault(entry.id) },
                                    enabled = !busy,
                                    modifier = Modifier.weight(1f)) {
                                    Text(tr("استعادة إلى ملف", "Restore file"))
                                }
                                OutlinedButton(onClick = { deleteVaultId = entry.id },
                                    enabled = !busy,
                                    modifier = Modifier.weight(1f)) {
                                    Text(tr("حذف النسخة", "Delete copy"))
                                }
                            }
                        }
                    }
                }
                if (page == 7) {
                    GlassPanel(card, stroke) {
                        Text(tr("مراجعة التطبيقات", "App review"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(tr(
                            "يعرض كنف التطبيقات القابلة للتشغيل التي يسمح أندرويد برؤيتها، مع عدد الأذونات المطلوبة. هذه مراجعة معلومات وليست كشفًا عن الفيروسات، ولا يغيّر كنف أي إذن من تلقاء نفسه.",
                            "Lists launchable apps visible under Android package rules, with their requested permission counts. This is information review, NOT malware detection. Kanaf cannot silently change permissions."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        Button(onClick = onLoadApps, enabled = !busy,
                            modifier = Modifier.fillMaxWidth().testTag("privacy_load_apps")) {
                            Text(tr("عرض التطبيقات المتاحة", "List visible applications"))
                        }
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(onClick = onAuditApps, enabled = !busy,
                            modifier = Modifier.fillMaxWidth()) {
                            Text(tr("فحص APK للتطبيقات الظاهرة (محدود)",
                                "Audit visible installed APKs (limited)"))
                        }
                        if (apkAuditStatus.isNotBlank()) {
                            Text(apkAuditStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall)
                        }
                        if (appsStatus.isNotBlank()) {
                            Text(appsStatus, color = secondary, style = MaterialTheme.typography.bodySmall)
                        }
                        if (appsLoaded) {
                            Spacer(Modifier.height(12.dp))
                            OutlinedTextField(value = appSearch,
                                onValueChange = { appSearch = it.take(80) },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                label = { Text(tr("بحث بالاسم أو الحزمة", "Search name or package")) })
                        }
                    }
                    if (appsLoaded) {
                        val matches = installedApps.filter {
                            it.displayName.contains(appSearch, ignoreCase = true) ||
                                it.packageName.contains(appSearch, ignoreCase = true)
                        }
                        GlassPanel(card, stroke) {
                            Text(tr("المعروض: ", "Matches: ") + matches.size +
                                tr(" (أول 60 نتيجة)", " (first 60 shown)"),
                                color = secondary, style = MaterialTheme.typography.bodySmall)
                        }
                        matches.take(60).forEach { entry ->
                            GlassPanel(card, stroke) {
                                Text(entry.displayName, color = ink,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold)
                                Text(entry.packageName, color = secondary,
                                    style = MaterialTheme.typography.bodySmall)
                                Text(if (entry.requestedPermissionCount != null) {
                                    tr("عدد الأذونات المعلنة: ", "Declared permission count: ") +
                                        entry.requestedPermissionCount
                                } else tr("بيانات الأذونات غير متاحة", "Permission data unavailable"),
                                    color = secondary, style = MaterialTheme.typography.bodySmall)
                                val privacyText = PrivacyAudit.describe(entry.privacy, uiLanguage.isArabic())
                                if (privacyText.isNotBlank()) Text(privacyText, color = secondary,
                                    style = MaterialTheme.typography.bodySmall)
                                val addedSensitive = PrivacyAudit.requestedLabels(
                                    entry.permissionChanges, uiLanguage.isArabic())
                                if (addedSensitive.isNotEmpty()) {
                                    Text(tr("أذونات حساسة طلبها التطبيق مؤخرًا", "Newly requested sensitive permissions"),
                                        color = ink, fontWeight = FontWeight.SemiBold,
                                        style = MaterialTheme.typography.bodyMedium)
                                    Text(addedSensitive.joinToString(" · "), color = secondary,
                                        style = MaterialTheme.typography.bodySmall)
                                }
                                val otherAdded = entry.permissionChanges.filterNot(PrivacyAudit::isSensitive)
                                if (otherAdded.isNotEmpty()) Text(
                                    tr("أذونات أخرى أُضيفت: ", "Other newly requested permissions: ") +
                                        otherAdded.joinToString(), color = secondary,
                                    style = MaterialTheme.typography.bodySmall)
                                if (entry.signerChanged) Text(tr(
                                    "تغيرت شهادة التوقيع ولم يُتحقق من تسلسلها؛ راجع المصدر.",
                                    "Signing certificate changed without verified lineage; review the source."),
                                    color = MaterialTheme.colorScheme.error)
                                Text(tr("الأذونات الحساسة ليست دليل إصابة. المقارنة تبدأ من أول مراجعة.",
                                    "Sensitive permissions are not proof of malware. Comparison starts after the first review."),
                                    color = secondary, style = MaterialTheme.typography.labelSmall)
                                Spacer(Modifier.height(8.dp))
                                OutlinedButton(
                                    onClick = { onOpenAppDetails(entry.packageName) },
                                    modifier = Modifier.fillMaxWidth()) {
                                    Text(if (addedSensitive.isNotEmpty())
                                        tr("مراجعة الأذونات في أندرويد", "Review permissions in Android")
                                    else tr("إدارة التطبيق في أندرويد", "Manage in Android Settings"))
                                }
                            }
                        }
                    }
                }
                if (page == SECURITY_REVIEW_PAGE) {
                    GlassPanel(card, stroke) {
                        DeviceSecurityReview(language = uiLanguage, busy = busy, onOpenApp = onOpenAppDetails)
                    }
                }
                if (page == 8) {
                    GlassPanel(card, stroke) {
                        Button(onClick = { page = SECURITY_REVIEW_PAGE },
                            modifier = Modifier.fillMaxWidth().testTag("open_security_review")) {
                            Text(tr("مراجعة إعدادات الحماية", "Review security settings"))
                        }
                        ConnectionReview(arabic = arabic, ink = ink, secondary = secondary)
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("حالة الحماية", "Protection health"), color = ink, modifier = Modifier.testTag("protection_health_title"),
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(healthSummary, color = secondary, style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("protection_health_summary"))
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Text(tr("تحديثات موقعة يومية", "Daily signed updates"), modifier = Modifier.weight(1f), color = ink)
                            Switch(checked = autoUpdates, modifier = Modifier.testTag("auto_rule_updates_switch"),
                                enabled = ProtectionHealth.signedUpdatesConfigured(),
                                onCheckedChange = { enabled ->
                                    runCatching { ProtectionHealth.setAutoUpdate(appContext, enabled) }
                                        .onSuccess { autoUpdates = enabled; healthError = "" }
                                        .onFailure { healthError = tr("تعذر تغيير الجدولة", "Could not change scheduling") }
                                })
                        }
                        Text(tr("يتحقق كنف من القوائم الموقّعة يوميًا عند توفر الاتصال، وفق جدولة أندرويد.",
                            "Kanaf checks signed feeds daily when connected, subject to Android scheduling."),
                            color = secondary, style = supportingDescriptionStyle)
                        TextButton(onClick = {
                            panelScope.launch {
                                healthSummary = withContext(Dispatchers.IO) { ProtectionHealth.describe(appContext, uiLanguage.isArabic()) }
                                installSummary = ProtectionControl.lastInstallResult(appContext)
                            }
                        }) { Text(tr("تحديث الحالة", "Refresh health")) }
                        if (healthError.isNotBlank()) Text(healthError, color = MaterialTheme.colorScheme.error)
                        if (installSummary.isNotBlank()) {
                            Text(tr("آخر فحص لتثبيت أو تحديث", "Last install/update scan"), color = ink, fontWeight = FontWeight.Bold)
                            Text(installSummary, color = secondary, style = MaterialTheme.typography.bodySmall)
                            val packageName = installSummary.lineSequence().firstOrNull()
                                ?.takeIf { it.startsWith("Package: ") }?.removePrefix("Package: ")?.substringBefore(';')
                            if (packageName != null && packageName.matches(Regex("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+"))) {
                                OutlinedButton(onClick = { onOpenAppDetails(packageName) }, modifier = Modifier.fillMaxWidth()) {
                                    Text(tr("مراجعة التطبيق وأذوناته في أندرويد", "Review app and permissions in Android"))
                                }
                            }
                        }
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("مراقبة التطبيقات بإذن المستخدم", "Opt-in app monitoring"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(tr(
                            "يفحص كنف ملفات APK المتاحة للتطبيق الجديد أو المحدّث، ويقارن الصلاحيات وشهادة التوقيع عند وجود سجل سابق. يرصد الأحداث أثناء حياة العملية، ويستخدم مراجعة تغيّر التطبيقات في الخلفية كل 15 دقيقة تقريبًا أو لاحقًا وفق قيود أندرويد. تظهر حالات تعذر الفحص بوضوح.",
                            "Kanaf scans accessible APKs after install/update broadcasts and compares permissions and signing certificates with an existing baseline. Live process broadcasts are backed by a delta inventory approximately every 15 minutes or later under Android limits; incomplete checks are reported."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(tr("فحص التثبيت والتحديث", "Scan installs and updates"),
                                modifier = Modifier.weight(1f), color = ink)
                            Switch(checked = watchNewApps, onCheckedChange = onWatchNewApps)
                        }
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("الفحص الدوري للملفات", "Scheduled scoped file check"), color = ink,
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text(tr(
                            "اختر مجلدًا محددًا تمنح كنف حق قراءته. يعمل الفحص كل 24 ساعة تقريبًا بحسب قيود البطارية، ويطابق بصمات SHA-256 لحد أقصى 32 ملفًا ضمن المجلد ومجلداته الفرعية في الدورة. لا يفحص الجهاز كله ولا يعمل كحماية فورية.",
                            "Choose a folder explicitly. Android schedules an approximate 24-hour check of up to 32 files in the selected folder and its subfolders against local SHA-256 signatures. This is not a whole-device or realtime scan."
                        ), color = secondary, style = descriptionStyle)
                        Spacer(Modifier.height(12.dp))
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(tr("فحص مجلد محدد دوريًا", "Periodic selected-folder check"),
                                modifier = Modifier.weight(1f), color = ink)
                            Switch(checked = periodicChecks, onCheckedChange = onChangePeriodic)
                        }
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(onClick = onRunScopedCheck, enabled = periodicChecks && !busy,
                            modifier = Modifier.fillMaxWidth()) {
                            Text(tr("طلب فحص المجلد الآن", "Request folder check now"))
                        }
                        TextButton(onClick = onRefreshProtection, modifier = Modifier.fillMaxWidth()) {
                            Text(tr("تحديث نتيجة آخر فحص", "Refresh last check status"))
                        }
                        if (protectionStatus.isNotBlank()) {
                            Text(protectionStatus, color = secondary,
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    GlassPanel(card, stroke) {
                        Text(tr("حدود الحماية الحالية", "Protection scope and limits"), color = ink,
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(tr(
                            "بصمات ESET لأندرويد وقواعد محتوى ESET وReversingLabs لملفات Linux/ELF محدودة النطاق. على أندرويد الحديث لا يمكن للتطبيق العادي قراءة ملفات جميع التطبيقات أو اعتراض استخدامها. لا يُصدر كنف حكم سلامة عند تعذر الفحص.",
                            "ESET Android file hashes and ESET/ReversingLabs Linux/ELF content rules have limited scope. Android limits inspection of unrelated apps and private files. Kanaf does not declare unchecked content safe."
                        ), color = secondary, style = descriptionStyle)
                    }
                }
                if (page == 5) {
                Text(
                    "Made with ❤️ By NabdhServ.Net",
                    modifier = Modifier.fillMaxWidth()
                        .clip(RoundedCornerShape(50))
                        .border(1.dp, stroke, RoundedCornerShape(50))
                        .background(card, RoundedCornerShape(50))
                        .clickable(onClick = onOpenWebsite)
                        .padding(horizontal = 16.dp, vertical = 13.dp),
                    color = ink,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center
                )
                }
                } // scrollable page content
                Column(
                    Modifier.fillMaxWidth()
                        .onSizeChanged { headerHeight = it.height }
                        .clip(RoundedCornerShape(bottomStart = 20.dp, bottomEnd = 20.dp))
                        .background(Brush.verticalGradient(listOf(
                            card.copy(alpha = 0.98f), card.copy(alpha = 0.92f)
                        )))
                        .padding(horizontal = 8.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier.size(48.dp).clip(RoundedCornerShape(14.dp))
                            .background(Color(0xFFD4F0EB)),
                        contentAlignment = Alignment.Center
                    ) {
                        Image(painterResource(R.drawable.kanaf_launcher_foreground),
                            contentDescription = null, modifier = Modifier.size(48.dp))
                    }
                    Spacer(Modifier.width(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text(tr("كنف", "Kanaf"), color = ink,
                            style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                        Text(tr("مركز الأمان والخصوصية", "Security & privacy studio"),
                            color = secondary, style = MaterialTheme.typography.labelSmall)
                    }
                    OutlinedButton(
                        onClick = { page = if (page != 0) 0 else 5 },
                        modifier = Modifier.testTag("settings_button"),
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = if (page == 5) Teal.copy(alpha = 0.14f) else card,
                            contentColor = if (dark) Aqua else Teal
                        ),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                    ) {
                        Text(if (page != 0) "⌂" else "⚙",
                            style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.width(5.dp))
                        Text(if (page != 0) tr("الرئيسية", "Home")
                            else tr("الإعدادات", "Settings"),
                            style = MaterialTheme.typography.labelMedium)
                    }
                }
                if (busy && page != 0) {
                    Surface(
                        color = card,
                        shape = RoundedCornerShape(16.dp),
                        tonalElevation = 2.dp
                    ) {
                        Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                            Text(tr("العملية مستمرة", "Operation in progress"),
                                color = ink, style = MaterialTheme.typography.labelLarge)
                            if (autoScanProgress.isNotBlank()) {
                                Text(autoScanProgress, color = secondary,
                                    style = MaterialTheme.typography.labelSmall,
                                    modifier = Modifier.weight(1f))
                            }
                        }
                    }
                }
                }
            } // header overlays the scrolling cards
        }
    }
    }
}

@Composable
private fun GlassPanel(
    fill: Color,
    outline: Color,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        Modifier.fillMaxWidth()
            .shadow(6.dp, RoundedCornerShape(22.dp), clip = false,
                ambientColor = Color(0xFF146C70).copy(alpha = 0.08f),
                spotColor = Color(0xFF0A1729).copy(alpha = 0.07f))
            .clip(RoundedCornerShape(22.dp))
            .background(Brush.linearGradient(listOf(
                fill.copy(alpha = (fill.alpha + 0.06f).coerceAtMost(1f)),
                fill,
                fill.copy(alpha = (fill.alpha - 0.08f).coerceAtLeast(0f))
            )))
            .border(1.dp, outline, RoundedCornerShape(22.dp))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        content = content
    )
}
