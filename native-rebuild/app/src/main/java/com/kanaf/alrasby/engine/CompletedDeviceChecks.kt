package com.kanaf.alrasby.engine

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.kanaf.alrasby.BuildConfig
import java.security.MessageDigest

/** Reuse finding-free inspections only within the scope that originally completed. */
internal class CompletedDeviceChecks(context: Context, signatures: Map<String, String>) :
    SQLiteOpenHelper(context, "completed-device-checks.db", null, 1) {
    private val rules = MessageDigest.getInstance("SHA-256").apply {
        val policy = listOf(
            "device-checks-v1", BuildConfig.VERSION_CODE.toString(), BuildConfig.KANAF_BUILD_REVISION,
            BuildConfig.KANAF_NATIVE_CLAM_RULE_SHA256, BuildConfig.KANAF_NATIVE_YARA_RULE_SHA256,
            BuildConfig.KANAF_OFFICIAL_CLAM_DIGESTS
        )
        (policy + signatures.toSortedMap().map { (sha, label) -> "$sha=$label" }).forEach {
            update(it.toByteArray(Charsets.UTF_8))
            update(0)
        }
    }.digest().joinToString("") { "%02x".format(it) }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE completed (entry TEXT NOT NULL UNIQUE)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

    fun key(sha: String, apk: Boolean, isSplit: Boolean, structuralCheck: Boolean) =
        "$rules:$sha:$apk:$isSplit:$structuralCheck"

    fun localKey(fullKey: String) = "$fullKey:local"

    fun contains(key: String): Boolean = readableDatabase.rawQuery(
        "SELECT 1 FROM completed WHERE entry = ?", arrayOf(key)
    ).use { it.moveToFirst() }

    fun record(key: String) = writableDatabase.execSQL(
        "INSERT OR IGNORE INTO completed (entry) VALUES (?)", arrayOf(key)
    )

    fun trim() = writableDatabase.execSQL(
        "DELETE FROM completed WHERE rowid <= COALESCE(" +
            "(SELECT rowid FROM completed ORDER BY rowid DESC LIMIT 1 OFFSET 8000), 0)"
    )
}

internal fun AntivirusEngine.Verdict.NoKnownMatch.sameContent(other: AntivirusEngine.Verdict) =
    other is AntivirusEngine.Verdict.NoKnownMatch && sha256 == other.sha256

internal fun AntivirusEngine.Verdict.NoKnownMatch.canReuseQuickCheck(native: NativeScannerBridge.Report) =
    native.clamav == AntivirusEngine.Verdict.Incomplete("clamav-official-deferred-quick-scan") &&
        native.localClamavSha256 == sha256 && sameContent(native.yaraX)
