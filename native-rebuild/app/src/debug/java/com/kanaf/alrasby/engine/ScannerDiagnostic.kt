package com.kanaf.alrasby.engine

/** Standard EICAR QA fixture. Only the debug source set packages this sample. */
internal object ScannerDiagnostic {
    const val usesEicar = true
    const val clamLabel = "Kanaf.EICAR.Test"
    const val yaraLabel = "Kanaf_EICAR_Test"
    const val clamRulesAsset = "kanaf_test.ndb"
    const val yaraRulesAsset = "kanaf_test.yar"
    const val clamRulesSha256 = "f7a0ea8212c9251375ccf756743c34f59732e4edb29ee9cf58e48397c53c93be"
    const val yaraRulesSha256 = "6512c037bf11c594476492bd9e1cef968349a79a3a06f50aafa26e4ef3fc0993"
    val sample = (
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}" + 36.toChar() +
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + 36.toChar() + "H+H*"
    ).toByteArray(Charsets.US_ASCII)

}
