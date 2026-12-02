package com.kanaf.alrasby.engine

/** Native self-test must match the intended test signature, not an arbitrary rule. */
internal object NativeSelfTestPolicy {
    fun expected(engine: String, outcome: String, eicar: Boolean = true): Boolean = when (engine) {
        "clamav" -> {
            val expected = if (eicar) "Kanaf.EICAR.Test" else "Kanaf.ScannerHealth.Test"
            outcome == "DETECTED:$expected" || outcome == "DETECTED:$expected.UNOFFICIAL"
        }
        "yara-x" -> outcome == if (eicar) "DETECTED:Kanaf_EICAR_Test" else "DETECTED:Kanaf_ScannerHealth_Test"
        else -> false
    }
}
