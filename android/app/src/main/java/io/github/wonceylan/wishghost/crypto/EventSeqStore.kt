package io.github.wonceylan.wishghost.crypto

import android.content.Context
import android.content.SharedPreferences

/**
 * 主动上报事件独立单调递增序号存储器（与 task.request / task.response 的 seq 完全隔离）。
 */
interface EventSeqStore {
    val sendLock: Any
        get() = this

    fun nextSeq(): Long
    fun currentSeq(): Long
}

/**
 * 内存版事件序号存储器（适用于 JVM 单元测试）。
 */
class InMemoryEventSeqStore(
    initialSeq: Long = 0L,
) : EventSeqStore {

    private val lock = Any()
    override val sendLock: Any = Any()
    private var lastSeq: Long = initialSeq.coerceAtLeast(0L)

    override fun nextSeq(): Long = synchronized(lock) {
        lastSeq += 1L
        lastSeq
    }

    override fun currentSeq(): Long = synchronized(lock) { lastSeq }
}

/**
 * 持久化事件序号存储器：基于应用私有 SharedPreferences 持久化上行事件 seq，
 * 确保应用或服务重启后 seq 仍严格单调递增且与任务信道 seq 独立。
 */
class SharedPrefsEventSeqStore(
    context: Context,
    private val prefsKey: String = KEY_UI_CHANGED_SEQ,
) : EventSeqStore {

    private val lock = Any()
    override val sendLock: Any = Any()
    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private var lastSeq: Long = prefs.getLong(prefsKey, 0L).coerceAtLeast(0L)

    override fun nextSeq(): Long = synchronized(lock) {
        lastSeq += 1L
        prefs.edit().putLong(prefsKey, lastSeq).apply()
        lastSeq
    }

    override fun currentSeq(): Long = synchronized(lock) { lastSeq }

    companion object {
        private const val PREFS_NAME = "muse_executor_event_seq"
        private const val KEY_UI_CHANGED_SEQ = "ui_changed_seq_v1"
    }
}
