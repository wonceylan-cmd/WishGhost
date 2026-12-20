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
 * - 每条记录在数据库事务内读取上一条 entry_hash 作为 prev_hash，写入后不可修改；
 * - 滚动保留最近 5000 条记录（按写入批次节流清理，并记录被清理边界的 anchor_prev_hash）；
 * - 导出与完整性校验采用按主键游标分页的流式读取，避免全表载入内存。
 */
class SqliteAuditLogStore(
    context: Context,
    dbName: String = DEFAULT_DB_NAME,
    maxEntries: Int = AuditRetentionPolicy.DEFAULT_MAX_ENTRIES,
    pruneInterval: Int = AuditRetentionPolicy.DEFAULT_PRUNE_INTERVAL,
) : SQLiteOpenHelper(context.applicationContext, dbName, null, DB_VERSION), AuditLogRepository {

    private val lock = Any()
    private val safeMaxEntries = maxEntries.coerceAtLeast(1)
    private val safePruneInterval = pruneInterval.coerceAtLeast(1)
    private var writesSinceLastPrune: Int = safePruneInterval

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
        db.execSQL("CREATE TABLE IF NOT EXISTS $TABLE_META (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Phase 1 schema v1 -> v2: preserve existing hash chain records and add retention anchor metadata table.
        if (oldVersion < 2) {
            db.execSQL("CREATE TABLE IF NOT EXISTS $TABLE_META (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        }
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
            val prevHash = queryLatestEntryHash(db) ?: queryAnchorPrevHash(db) ?: AuditHashChain.GENESIS_HASH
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
            if (AuditRetentionPolicy.shouldAttemptPrune(writesSinceLastPrune, safePruneInterval)) {
                pruneExcessEntriesLocked(db)
                writesSinceLastPrune = 0
            } else {
                writesSinceLastPrune++
            }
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
        val sb = StringBuilder()
        exportJsonlToLocked(sb, limit)
        sb.toString()
    }

    fun exportJsonlTo(out: Appendable, limit: Int? = null): Int = synchronized(lock) {
        exportJsonlToLocked(out, limit)
    }

    override fun verifyIntegrity(): ChainVerificationResult = synchronized(lock) {
        val db = readableDatabase
        val anchorPrevHash = queryAnchorPrevHash(db) ?: AuditHashChain.GENESIS_HASH
        AuditHashChain.verifyChainStreaming(
            entriesAscending = streamEntriesAscending(db, limit = null),
            initialPrevHash = anchorPrevHash,
        )
    }

    private fun exportJsonlToLocked(out: Appendable, limit: Int?): Int {
        return AuditHashChain.streamToJsonl(
            entries = streamEntriesAscending(readableDatabase, limit),
            out = out,
        )
    }

    private fun pruneExcessEntriesLocked(db: SQLiteDatabase) {
        db.rawQuery(
            "SELECT id, entry_hash FROM $TABLE_AUDIT ORDER BY id DESC LIMIT 1 OFFSET ?",
            arrayOf(safeMaxEntries.toString()),
        ).use { cursor ->
            if (cursor.moveToFirst()) {
                val cutoffId = cursor.getLong(0)
                val cutoffEntryHash = cursor.getString(1)
                val metaValues = ContentValues().apply {
                    put("key", META_KEY_ANCHOR_PREV_HASH)
                    put("value", cutoffEntryHash)
                }
                db.insertWithOnConflict(TABLE_META, null, metaValues, SQLiteDatabase.CONFLICT_REPLACE)
                db.delete(TABLE_AUDIT, "id <= ?", arrayOf(cutoffId.toString()))
            }
        }
    }

    private fun streamEntriesAscending(db: SQLiteDatabase, limit: Int?): Sequence<AuditEntry> = sequence {
        if (limit != null && limit <= 0) return@sequence

        var lastSeenId = if (limit != null) {
            val offset = (limit - 1).coerceAtLeast(0)
            var minIdInclusive = 0L
            db.rawQuery(
                "SELECT id FROM $TABLE_AUDIT ORDER BY id DESC LIMIT 1 OFFSET ?",
                arrayOf(offset.toString()),
            ).use { cursor ->
                if (cursor.moveToFirst()) {
                    minIdInclusive = cursor.getLong(0)
                }
            }
            (minIdInclusive - 1L).coerceAtLeast(0L)
        } else {
            0L
        }

        var remaining = limit ?: Int.MAX_VALUE
        val batch = ArrayList<AuditEntry>(STREAM_BATCH_SIZE)
        while (remaining > 0) {
            batch.clear()
            val batchLimit = minOf(STREAM_BATCH_SIZE, remaining)
            db.rawQuery(
                "SELECT * FROM $TABLE_AUDIT WHERE id > ? ORDER BY id ASC LIMIT ?",
                arrayOf(lastSeenId.toString(), batchLimit.toString()),
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    val entry = cursor.toAuditEntry()
                    batch.add(entry)
                    lastSeenId = entry.id
                }
            }
            if (batch.isEmpty()) break
            for (entry in batch) {
                yield(entry)
            }
            remaining -= batch.size
            if (batch.size < batchLimit) break
        }
    }

    private fun queryAnchorPrevHash(db: SQLiteDatabase): String? {
        return runCatching {
            db.rawQuery(
                "SELECT value FROM $TABLE_META WHERE key = ? LIMIT 1",
                arrayOf(META_KEY_ANCHOR_PREV_HASH),
            ).use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
        }.getOrNull()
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
        private const val DB_VERSION = 2
        private const val TABLE_AUDIT = "audit_logs"
        private const val TABLE_META = "audit_meta"
        private const val META_KEY_ANCHOR_PREV_HASH = "anchor_prev_hash"
        private const val STREAM_BATCH_SIZE = 200
    }
}
