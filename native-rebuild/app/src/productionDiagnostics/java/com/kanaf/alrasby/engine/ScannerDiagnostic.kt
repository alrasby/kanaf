package com.kanaf.alrasby.engine

/** Local control used to test content and hash matching in distributed builds. */
internal object ScannerDiagnostic {
    const val usesEicar = false
    const val clamLabel = "Kanaf.ScannerHealth.Test"
    const val yaraLabel = "Kanaf_ScannerHealth_Test"
    const val clamRulesAsset = "kanaf_health.ndb"
    const val yaraRulesAsset = "kanaf_health.yar"
    const val clamRulesSha256 = "5e5e4f4e16247e274b381f39146bc6a0978e8cf0bbf48697a2c2e3467298392c"
    const val yaraRulesSha256 = "30a46c43e5678e703819add4f23d1789264ba9e7815e2ac060a792e43509cd78"
    val sample = "Kanaf scanner health check: positive local control.".toByteArray(Charsets.US_ASCII)
}
