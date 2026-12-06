package com.kanaf.alrasby.engine

internal object DeepScanBudget {
    const val BATCH_SIZE = 100
    const val MAX_ATTEMPTS = 3 * BATCH_SIZE
    const val QUICK_ATTEMPTS = 12

    fun limit(requested: Int, quick: Boolean, targeted: Boolean): Int = when {
        quick -> minOf(requested, QUICK_ATTEMPTS)
        targeted -> minOf(requested, BATCH_SIZE)
        else -> minOf(requested, MAX_ATTEMPTS)
    }

    fun mayAttempt(attempts: Int, screenInteractive: Boolean, workerHealthy: Boolean,
                   completedContentCheck: Boolean): Boolean =
        attempts < BATCH_SIZE || (screenInteractive && workerHealthy && completedContentCheck)
}
