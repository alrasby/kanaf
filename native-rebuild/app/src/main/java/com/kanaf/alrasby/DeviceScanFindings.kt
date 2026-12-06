package com.kanaf.alrasby

import com.kanaf.alrasby.engine.AutomaticDeviceScan
import com.kanaf.alrasby.engine.ThreatFamily

internal fun AutomaticDeviceScan.Finding.evidence(arabic: Boolean): String = when {
    isSignature -> {
        val names = engines.joinToString(" · ") {
            when (it) {
                "clamav" -> "ClamAV"
                "yara-x" -> "YARA-X"
                else -> "SHA-256"
            }
        }
        val family = ThreatFamily.label(label, arabic)
        if (arabic) "تطابق $family ($label) · $names" else "$family match ($label) · $names"
    }
    label == "Unsafe APK archive paths" ->
        if (arabic) "مسارات غير آمنة داخل أرشيف APK" else "Unsafe paths inside the APK archive"
    else -> if (arabic) "تغيّر محتوى الملف أثناء الفحص" else "File content changed during inspection"
}

internal fun AutomaticDeviceScan.Finding.action(arabic: Boolean): String = when {
    isSignature && ThreatFamily.classify(label) == ThreatFamily.Kind.TEST_SAMPLE ->
        if (arabic) "عينة اختبار. لا يلزم اتخاذ إجراء." else "Test sample. No action is needed."
    isSignature ->
        if (arabic) "تجنب فتح الملف أو تشغيل التطبيق. تحقق من الناشر للحصول على نسخة موثوقة."
        else "Avoid opening the file or running the app. Check the publisher for a trusted copy."
    label == "Unsafe APK archive paths" ->
        if (arabic) "تجنب تثبيت الحزمة أو فكّها واحصل على نسخة موثوقة."
        else "Avoid installing or extracting the package and obtain a trusted copy."
    else -> if (arabic) "أعد الفحص بعد انتهاء تعديل الملف." else "Rescan once the file has finished changing."
}

internal fun AutomaticDeviceScan.Finding.explanation(arabic: Boolean) =
    "$source · ${evidence(arabic)}\n${action(arabic)}"

/** Excludes file names, paths, installed package names, links, and file contents. */
internal fun AutomaticDeviceScan.Report.detectionReport(arabic: Boolean): String = buildString {
    appendLine(if (arabic) "كنف · مراجعة تنبيه محتمل" else "Kanaf · Detection review")
    appendLine("${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) · ${BuildConfig.KANAF_BUILD_REVISION}")
    appendLine("ClamAV 1.4.7 · YARA-X 0.13.0")
    appendLine(if (arabic) "تطابقات $matches · تحذيرات بنيوية $structuralWarnings · نتائج غير مكتملة $incomplete"
        else "$matches matches · $structuralWarnings archive warnings · $incomplete incomplete inspections")
    findings.map { it.evidence(arabic) }.distinct().take(6).forEach { appendLine(it) }
}

internal fun AutomaticDeviceScan.Report.timingSummary(arabic: Boolean): String = buildString {
    val seconds = (elapsedMillis + 999) / 1_000
    appendLine(if (arabic) "مدة الفحص: ${seconds} ث" else "Scan duration: ${seconds} s")
    firstNativeResultMillis?.let {
        val first = (it + 999) / 1_000
        appendLine(if (arabic) "أول نتيجة من المحركات خلال ${first} ث"
            else "First engine result in ${first} s")
    }
    if (reusedLocalChecks > 0) appendLine(if (arabic)
        "أُعيد استخدام الفحص المحلي لـ $reusedLocalChecks ملفًا · الفحص الرسمي مؤجّل."
        else "Reused local checks for $reusedLocalChecks files · Official scan deferred.")
    if (refreshedQueuedApps > 0) appendLine(if (arabic)
        "حُدّثت دفعة الفحص بالحزم الحالية لـ $refreshedQueuedApps تطبيقًا."
        else "Refreshed queued packages for $refreshedQueuedApps updated apps.")
    if (retryLimitsReached > 0) appendLine(if (arabic)
        "بقي فحص $retryLimitsReached ملفًا غير مكتمل بسبب حدود الفحص أو تكرار انتهاء المهلة. لم تُدرج في الدفعة التالية."
        else "$retryLimitsReached files remain incomplete after inspection limits or repeated timeouts. They were left out of the next batch.")
    if (extraDeepChecks > 0) appendLine(if (arabic)
        "بدأ كنف فحص $extraDeepChecks ملفًا إضافيًا في الجلسة نفسها."
        else "Started $extraDeepChecks additional file checks in this session.")
}

internal fun AutomaticDeviceScan.Report.summary(arabic: Boolean): String = buildString {
    val attempted = appApksAttempted + sharedFilesAttempted
    val completed = (attempted - incomplete).coerceAtLeast(0)
    val headline = when {
        matches > 0 -> if (arabic) "راجع تطابقات التهديد" else "Review threat matches"
        structuralWarnings > 0 -> if (arabic) "راجع تحذيرات بنية الملفات" else "Review archive warnings"
        attempted == 0 -> if (arabic) "لم يُفحص أي ملف في هذه المحاولة" else "No files inspected in this attempt"
        quickScan && stopReason == null ->
            if (arabic) "انتهى الفحص السريع بالقواعد المحلية" else "Quick scan finished with local rules"
        incomplete > 0 || truncated || inventoryIssues > 0 ->
            if (arabic) "الفحص غير مكتمل" else "Scan incomplete"
        else -> if (arabic) "لا تطابقات مع القواعد المستخدمة" else "No matches in the rules checked"
    }
    if (targetedRetry) appendLine(if (arabic) "نتيجة الدفعة الحالية" else "Current batch result")
    appendLine(headline)
    append(timingSummary(arabic))
    appendLine(if (arabic) "اكتمل فحص $completed من $attempted ملفًا · فحص غير مكتمل: $incomplete"
        else "$completed of $attempted files fully inspected · Incomplete: $incomplete")
    if (quickScan) appendLine(if (arabic)
        "تطبيقات المستخدم وتحديثات النظام المتاحة · بصمات: $hashed · محاولات محلية: $nativeChecked. القاعدة الرسمية ضمن الفحص المعمّق."
        else "Visible user apps and updated system apps · Hashes: $hashed · Local engine attempts: $nativeChecked. Deep scan uses the official database.")
    if (matches > 0 || structuralWarnings > 0) {
        appendLine(if (arabic) "تطابقات تهديد: $matches · تحذيرات بنيوية: $structuralWarnings"
            else "Threat matches: $matches · Archive warnings: $structuralWarnings")
    }
    if (truncated || inventoryIssues > 0) {
        appendLine(if (arabic) "بقيت عناصر خارج نطاق هذه المحاولة."
            else "Some items were outside the coverage of this attempt.")
    }
}.trimEnd()

internal fun AutomaticDeviceScan.Report.priorityFindings(): List<AutomaticDeviceScan.Finding> =
    findings.sortedBy {
        when {
            it.isSignature && ThreatFamily.classify(it.label) != ThreatFamily.Kind.TEST_SAMPLE -> 0
            !it.isSignature -> 1
            else -> 2
        }
    }
