package io.github.wonceylan.wishghost.audit

import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

interface AuditLogRepository {
    fun append(
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        redactedCount: Int = 0,
        summary: String = "",
        timestampSec: Long = System.currentTimeMillis() / 1000L,
    ): AuditEntry

    fun recent(limit: Int = 30): List<AuditEntry>

    fun exportJsonl(limit: Int? = null): String

    fun verifyIntegrity(): ChainVerificationResult
}

/**
 * 基于 Android SQLite 的防篡改哈希链审计日志存储。
 * 每条记录在数据库事务内读取上一条 entry_hash 作为 prev_hash，写入后不可修改。
 */
class SqliteAuditLogStore(
    context: Context,
    dbName: String = DEFAULT_DB_NAME,
) : SQLiteOpenHelper(context.applicationContext, dbName, null, DB_VERSION), AuditLogRepository {

    private val lock = Any()

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE $TABLE_AUDIT (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_sec INTEGER NOT NULL,
                task_id TEXT NOT NULL,
                action TEXT NOT NULL,
                result_code TEXT NOT NULL,
                local_requires_approval INTEGER NOT NULL,
                redacted_count INTEGER NOT NULL,
                summary TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """.trimIndent(),
        )
        db.execSQL("CREATE INDEX idx_audit_timestamp ON $TABLE_AUDIT(timestamp_sec DESC)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Phase 1 schema v1: future migrations must preserve existing hash chain records.
    }

    override fun append(
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        redactedCount: Int,
        summary: String,
        timestampSec: Long,
    ): AuditEntry = synchronized(lock) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            val prevHash = queryLatestEntryHash(db) ?: AuditHashChain.GENESIS_HASH
            val entry = AuditHashChain.createChainedEntry(
                prevHash = prevHash,
                timestampSec = timestampSec,
                taskId = taskId,
                action = action,
                resultCode = resultCode,
                localRequiresApproval = localRequiresApproval,
                redactedCount = redactedCount,
                summary = summary,
            )
            val values = ContentValues().apply {
                put("timestamp_sec", entry.timestampSec)
                put("task_id", entry.taskId)
                put("action", entry.action)
                put("result_code", entry.resultCode)
                put("local_requires_approval", if (entry.localRequiresApproval) 1 else 0)
                put("redacted_count", entry.redactedCount)
                put("summary", entry.summary)
                put("prev_hash", entry.prevHash)
                put("entry_hash", entry.entryHash)
            }
            val rowId = db.insertOrThrow(TABLE_AUDIT, null, values)
            db.setTransactionSuccessful()
            entry.copy(id = rowId)
        } finally {
            db.endTransaction()
        }
    }

    override fun recent(limit: Int): List<AuditEntry> = synchronized(lock) {
        val safeLimit = limit.coerceIn(1, 500)
        val list = mutableListOf<AuditEntry>()
        readableDatabase.rawQuery(
            "SELECT * FROM $TABLE_AUDIT ORDER BY id DESC LIMIT ?",
            arrayOf(safeLimit.toString()),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                list.add(cursor.toAuditEntry())
            }
        }
        list
    }

    override fun exportJsonl(limit: Int?): String = synchronized(lock) {
        val entries = if (limit == null) {
            queryAllAscending()
        } else {
            recent(limit).asReversed()
        }
        AuditHashChain.toJsonl(entries)
    }

    override fun verifyIntegrity(): ChainVerificationResult = synchronized(lock) {
        AuditHashChain.verifyChain(queryAllAscending())
    }

    private fun queryAllAscending(): List<AuditEntry> {
        val list = mutableListOf<AuditEntry>()
        readableDatabase.rawQuery(
            "SELECT * FROM $TABLE_AUDIT ORDER BY id ASC",
            null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                list.add(cursor.toAuditEntry())
            }
        }
        return list
    }

    private fun queryLatestEntryHash(db: SQLiteDatabase): String? {
        db.rawQuery(
            "SELECT entry_hash FROM $TABLE_AUDIT ORDER BY id DESC LIMIT 1",
            null,
        ).use { cursor ->
            return if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    }

    private fun Cursor.toAuditEntry(): AuditEntry = AuditEntry(
        id = getLong(getColumnIndexOrThrow("id")),
        timestampSec = getLong(getColumnIndexOrThrow("timestamp_sec")),
        taskId = getString(getColumnIndexOrThrow("task_id")),
        action = getString(getColumnIndexOrThrow("action")),
        resultCode = getString(getColumnIndexOrThrow("result_code")),
        localRequiresApproval = getInt(getColumnIndexOrThrow("local_requires_approval")) != 0,
        redactedCount = getInt(getColumnIndexOrThrow("redacted_count")),
        summary = getString(getColumnIndexOrThrow("summary")),
        prevHash = getString(getColumnIndexOrThrow("prev_hash")),
        entryHash = getString(getColumnIndexOrThrow("entry_hash")),
    )

    companion object {
        const val DEFAULT_DB_NAME = "muse_executor_audit.db"
        private const val DB_VERSION = 1
        private const val TABLE_AUDIT = "audit_logs"
    }
}
