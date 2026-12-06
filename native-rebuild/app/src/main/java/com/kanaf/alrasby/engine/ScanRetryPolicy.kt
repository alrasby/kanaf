package com.kanaf.alrasby.engine

internal object ScanRetryPolicy {
    private val fixedLimits = setOf(
        "copy-size-limit", "yara-input-size-limit",
        "apk-structure-entry-limit", "apk-structure-entry-size-limit", "apk-structure-expanded-size-limit",
        "apk-structure-missing-required-apk-components",
        "clamav-archive-entry-limit", "clamav-archive-depth-limit", "clamav-expanded-size-limit"
    )
    private val perFileTimeLimits = setOf("apk-structure-time-limit", "clamav-scan-time-limit")

    fun next(target: AutomaticDeviceScan.RetryTarget, issues: Set<String>,
             evidenceKey: String?): AutomaticDeviceScan.RetryTarget? {
        val actionable = issues - fixedLimits
        if (actionable.isEmpty() || actionable == setOf("retry-source-unavailable")) return null
        // Keep retries for worker failures, storage access, and session/screen deferrals.
        // Spend the per-file budget only on time limits for this exact content and rule set.
        if (evidenceKey == null || !perFileTimeLimits.containsAll(actionable)) return target
        if (target.timedEvidenceKey == evidenceKey) return null
        return target.copy(timedEvidenceKey = evidenceKey)
    }
}
