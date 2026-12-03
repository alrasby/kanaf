package com.kanaf.alrasby.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsUpstreamBudgetTest {
    @Test fun capsBurstAndRestoresBudgetGradually() {
        var time = 0L
        val budget = DnsUpstreamBudget { time }
        repeat(128) { assertTrue(budget.acquire()) }
        assertFalse(budget.acquire())
        time += 500_000_000
        repeat(32) { assertTrue(budget.acquire()) }
        assertFalse(budget.acquire())
        time += 10_000_000_000
        repeat(128) { assertTrue(budget.acquire()) }
        assertFalse(budget.acquire())
    }
}
