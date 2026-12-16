package io.github.wonceylan.wishghost.crypto

import android.content.Context
import android.content.SharedPreferences
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * 防重放保护存储接口：
 * - task_id 去重表（带 expires_at 过期清理）
 * - 每对端 sender_id 单调递增 seq 校验与持久化
 */
interface ReplayProtectionStore {
    fun check(
        msgType: String,
        taskId: String,
        senderId: String,
        seq: Long,
        nowSec: Long = System.currentTimeMillis() / 1000L,
    )

    fun record(
        msgType: String,
        taskId: String,
        senderId: String,
        seq: Long,
        expiresAtSec: Long,
        nowSec: Long = System.currentTimeMillis() / 1000L,
    )

    fun lastSeqFor(senderId: String): Long
}

/**
 * 内存版防重放保护实现（适用于 JVM 单元测试与纯逻辑场景）。
 */
class InMemoryReplayStore(
    private val maxTaskEntries: Int = 2048,
) : ReplayProtectionStore {

    private val lock = Any()
    private val seenTaskExpiry = LinkedHashMap<String, Long>()
    private val lastSeqBySender = HashMap<String, Long>()

    override fun check(
        msgType: String,
        taskId: String,
        senderId: String,
        seq: Long,
        nowSec: Long,
    ) = synchronized(lock) {
        if (seq < 1L) {
            throw ProtocolCryptoException(ErrorCodes.ERR_REPLAY_DETECTED, "seq 必须为正整数")
        }
        pruneExpiredLocked(nowSec)
        val taskKey = "$msgType|$taskId"
        if (seenTaskExpiry.containsKey(taskKey)) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_REPLAY_DETECTED,
                "检测到重复 task_id: $taskId",
            )
        }
        val lastSeq = lastSeqBySender[senderId] ?: 0L
        if (seq <= lastSeq) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_REPLAY_DETECTED,
                "检测到过期或重放 seq: $seq <= $lastSeq (sender=$senderId)",
            )
        }
    }

    override fun record(
        msgType: String,
        taskId: String,
        senderId: String,
        seq: Long,
        expiresAtSec: Long,
        nowSec: Long,
    ) = synchronized(lock) {
        pruneExpiredLocked(nowSec)
        while (seenTaskExpiry.size >= maxTaskEntries) {
            val oldestKey = seenTaskExpiry.entries.firstOrNull()?.key ?: break
            seenTaskExpiry.remove(oldestKey)
        }
        seenTaskExpiry["$msgType|$taskId"] = expiresAtSec + CryptoConstants.MAX_CLOCK_SKEW_SECONDS
        val prev = lastSeqBySender[senderId] ?: 0L
        if (seq > prev) {
            lastSeqBySender[senderId] = seq
        }
    }

    override fun lastSeqFor(senderId: String): Long = synchronized(lock) {
        lastSeqBySender[senderId] ?: 0L
    }

    private fun pruneExpiredLocked(nowSec: Long) {
        val it = seenTaskExpiry.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (entry.value < nowSec) {
                it.remove()
            }
        }
    }
}

/**
 * 持久化防重放保护（基于应用私有 SharedPreferences）：
 * 持久化每个 sender_id 最近消费成功的 seq 及未过期的 task_id 去重表，应用重启后依然防重放。
 */
class SharedPrefsReplayStore(
    context: Context,
    private val maxTaskEntries: Int = 512,
) : ReplayProtectionStore {

    @Serializable
    private data class PersistedReplayState(
        val lastSeqBySender: Map<String, Long> = emptyMap(),
        val seenTaskExpiry: Map<String, Long> = emptyMap(),
    )

    private val lock = Any()
    private val json = Json { ignoreUnknownKeys = true }
    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val seenTaskExpiry = LinkedHashMap<String, Long>()
    private val lastSeqBySender = HashMap<String, Long>()

    init {
        loadFromPrefsLocked()
    }

    override fun check(
        msgType: String,
        taskId: String,
        senderId: String,
        seq: Long,
        nowSec: Long,
    ) = synchronized(lock) {
        if (seq < 1L) {
            throw ProtocolCryptoException(ErrorCodes.ERR_REPLAY_DETECTED, "seq 必须为正整数")
        }
        pruneExpiredLocked(nowSec)
        val taskKey = "$msgType|$taskId"
        if (seenTaskExpiry.containsKey(taskKey)) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_REPLAY_DETECTED,
                "检测到重复 task_id: $taskId",
            )
        }
        val lastSeq = lastSeqBySender[senderId] ?: 0L
        if (seq <= lastSeq) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_REPLAY_DETECTED,
                "检测到重放或乱序 seq: $seq <= $lastSeq (sender=$senderId)",
            )
        }
    }

    override fun record(
        msgType: String,
        taskId: String,
        senderId: String,
        seq: Long,
        expiresAtSec: Long,
        nowSec: Long,
    ) = synchronized(lock) {
        pruneExpiredLocked(nowSec)
        while (seenTaskExpiry.size >= maxTaskEntries) {
            val oldestKey = seenTaskExpiry.entries.firstOrNull()?.key ?: break
            seenTaskExpiry.remove(oldestKey)
        }
        seenTaskExpiry["$msgType|$taskId"] = expiresAtSec + CryptoConstants.MAX_CLOCK_SKEW_SECONDS
        val prev = lastSeqBySender[senderId] ?: 0L
        if (seq > prev) {
            lastSeqBySender[senderId] = seq
        }
        saveToPrefsLocked()
    }

    override fun lastSeqFor(senderId: String): Long = synchronized(lock) {
        lastSeqBySender[senderId] ?: 0L
    }

    fun resetAll() = synchronized(lock) {
        seenTaskExpiry.clear()
        lastSeqBySender.clear()
        prefs.edit().remove(KEY_STATE).apply()
    }

    private fun pruneExpiredLocked(nowSec: Long) {
        val it = seenTaskExpiry.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < nowSec) {
                it.remove()
            }
        }
    }

    private fun loadFromPrefsLocked() {
        val raw = prefs.getString(KEY_STATE, null) ?: return
        val parsed = runCatching { json.decodeFromString<PersistedReplayState>(raw) }.getOrNull() ?: return
        lastSeqBySender.putAll(parsed.lastSeqBySender)
        seenTaskExpiry.putAll(parsed.seenTaskExpiry)
    }

    private fun saveToPrefsLocked() {
        val payload = json.encodeToString(
            PersistedReplayState(
                lastSeqBySender = HashMap(lastSeqBySender),
                seenTaskExpiry = LinkedHashMap(seenTaskExpiry),
            ),
        )
        prefs.edit().putString(KEY_STATE, payload).apply()
    }

    companion object {
        private const val PREFS_NAME = "muse_executor_replay_guard"
        private const val KEY_STATE = "replay_state_v1"
    }
}
