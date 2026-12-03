package com.kanaf.alrasby.engine

/** Bound outbound DNS forwarding independently of the queue and worker count. */
internal class DnsUpstreamBudget(private val nowNanos: () -> Long = System::nanoTime) {
    private var available = 128.0
    private var sampledAt = nowNanos()

    @Synchronized fun acquire(): Boolean {
        val now = nowNanos()
        available = (available + (now - sampledAt).coerceAtLeast(0L) / 1_000_000_000.0 * 64).coerceAtMost(128.0)
        sampledAt = now
        if (available < 1) return false
        available -= 1
        return true
    }
}
