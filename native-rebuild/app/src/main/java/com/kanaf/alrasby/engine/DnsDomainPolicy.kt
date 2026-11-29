package com.kanaf.alrasby.engine

import com.kanaf.alrasby.BuildConfig
import java.util.Locale

enum class DnsRuleCategory { SECURITY_THREAT, AD_TRACKER, ALLOWED }

/**
 * A threat is NEVER inferred from an advertising hostname.
 * Publisher-signed threat domains are checked ahead of optional ad blocking.
 */
class DnsDomainPolicy(
    private val verifiedThreatHosts: Set<String>,
    private val allowAdTrackerBlocking: Boolean
) {
    fun classify(raw: String): DnsRuleCategory {
        val host = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (host.isEmpty() || host.length > 253 ||
            host.any { it !in "abcdefghijklmnopqrstuvwxyz0123456789-." })
            return DnsRuleCategory.ALLOWED
        if (matchesThreat(host))
            return DnsRuleCategory.SECURITY_THREAT
        if (allowAdTrackerBlocking && !DnsActivityLog.locallyAllowed(host) && AdDomainRules.isAdOrTracker(host))
            return DnsRuleCategory.AD_TRACKER
        return DnsRuleCategory.ALLOWED
    }
    fun matchesThreat(raw: String): Boolean {
        var host = raw.trimEnd('.').lowercase(Locale.ROOT)
        if (host.length > 253 || host.any { it !in "abcdefghijklmnopqrstuvwxyz0123456789-." }) return false
        while (host.contains('.')) {
            if (host in verifiedThreatHosts) return true
            host = host.substringAfter('.')
        }
        return false
    }
    companion object {
        fun forBuild(threatHosts: Set<String> = emptySet()) = DnsDomainPolicy(
            verifiedThreatHosts = threatHosts,
            allowAdTrackerBlocking = !BuildConfig.KANAF_PLAY_DNS_SECURITY_ONLY
        )
    }
}
