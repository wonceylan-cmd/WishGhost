package io.github.wonceylan.wishghost.audit

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.MessageDigest

@Serializable
data class AuditEntry(
    val id: Long = 0L,
    @SerialName("timestamp_sec") val timestampSec: Long,
    @SerialName("task_id") val taskId: String,
    val action: String,
    @SerialName("result_code") val resultCode: String,
    @SerialName("local_requires_approval") val localRequiresApproval: Boolean,
    @SerialName("redacted_count") val redactedCount: Int,
    val summary: String,
    @SerialName("prev_hash") val prevHash: String,
    @SerialName("entry_hash") val entryHash: String,
)

data class ChainVerificationResult(
    val valid: Boolean,
    val checkedCount: Int,
    val brokenIndex: Int? = null,
    val reason: String? = null,
)

/**
 * 审计日志滚动保留策略常量与节流判定（控制修剪频率，避免每次写入全表扫描）。
 */
object AuditRetentionPolicy {
    const val DEFAULT_MAX_ENTRIES: Int = 5_000
    const val DEFAULT_PRUNE_INTERVAL: Int = 100

    fun shouldAttemptPrune(
        writesSinceLastPrune: Int,
        pruneInterval: Int = DEFAULT_PRUNE_INTERVAL,
    ): Boolean = writesSinceLastPrune >= pruneInterval.coerceAtLeast(1)
}

/**
 * 纯逻辑 SHA-256 哈希链构造、校验与 JSONL 导出工具。
 */
object AuditHashChain {

    const val GENESIS_HASH: String = "0000000000000000000000000000000000000000000000000000000000000000"

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun computeEntryHash(
        prevHash: String,
        timestampSec: Long,
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        redactedCount: Int,
        summary: String,
    ): String {
        val canonical = buildString {
            append("muse-audit-v1\n")
            append(sanitizeField(prevHash)).append('\n')
            append(timestampSec).append('\n')
            append(sanitizeField(taskId)).append('\n')
            append(sanitizeField(action)).append('\n')
            append(sanitizeField(resultCode)).append('\n')
            append(localRequiresApproval).append('\n')
            append(redactedCount).append('\n')
            append(sanitizeField(summary))
        }
        return sha256Hex(canonical.toByteArray(Charsets.UTF_8))
    }

    fun createChainedEntry(
        prevHash: String,
        timestampSec: Long,
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        redactedCount: Int,
        summary: String,
        id: Long = 0L,
    ): AuditEntry {
        val cleanSummary = sanitizeField(summary)
        val entryHash = computeEntryHash(
            prevHash = prevHash,
            timestampSec = timestampSec,
            taskId = taskId,
            action = action,
            resultCode = resultCode,
            localRequiresApproval = localRequiresApproval,
            redactedCount = redactedCount,
            summary = cleanSummary,
        )
        return AuditEntry(
            id = id,
            timestampSec = timestampSec,
            taskId = sanitizeField(taskId),
            action = sanitizeField(action),
            resultCode = sanitizeField(resultCode),
            localRequiresApproval = localRequiresApproval,
            redactedCount = redactedCount,
            summary = cleanSummary,
            prevHash = prevHash,
            entryHash = entryHash,
        )
    }

    fun verifyChain(
        entriesAscending: List<AuditEntry>,
        initialPrevHash: String = GENESIS_HASH,
    ): ChainVerificationResult = verifyChainStreaming(entriesAscending.asSequence(), initialPrevHash)

    fun verifyChainStreaming(
        entriesAscending: Sequence<AuditEntry>,
        initialPrevHash: String = GENESIS_HASH,
    ): ChainVerificationResult {
        var expectedPrevHash = initialPrevHash
        var index = 0
        for (entry in entriesAscending) {
            if (entry.prevHash != expectedPrevHash) {
                return ChainVerificationResult(
                    valid = false,
                    checkedCount = index + 1,
                    brokenIndex = index,
                    reason = "第 ${index + 1} 条记录 prev_hash 断链",
                )
            }
            val recomputed = computeEntryHash(
                prevHash = entry.prevHash,
                timestampSec = entry.timestampSec,
                taskId = entry.taskId,
                action = entry.action,
                resultCode = entry.resultCode,
                localRequiresApproval = entry.localRequiresApproval,
                redactedCount = entry.redactedCount,
                summary = entry.summary,
            )
            if (entry.entryHash != recomputed) {
                return ChainVerificationResult(
                    valid = false,
                    checkedCount = index + 1,
                    brokenIndex = index,
                    reason = "第 ${index + 1} 条记录 entry_hash 校验失败（内容疑似被篡改）",
                )
            }
            expectedPrevHash = entry.entryHash
            index++
        }
        return ChainVerificationResult(
            valid = true,
            checkedCount = index,
        )
    }

    fun streamToJsonl(entries: Sequence<AuditEntry>, out: Appendable): Int {
        var count = 0
        for (entry in entries) {
            if (count > 0) {
                out.append('\n')
            }
            out.append(json.encodeToString(entry))
            count++
        }
        return count
    }

    fun toJsonl(entries: List<AuditEntry>): String {
        if (entries.isEmpty()) return ""
        val sb = StringBuilder(entries.size * 192)
        streamToJsonl(entries.asSequence(), sb)
        return sb.toString()
    }

    private fun sanitizeField(value: String): String =
        value.replace("\r", " ").replace("\n", " ").trim()

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val hexChars = CharArray(digest.size * 2)
        val digits = "0123456789abcdef"
        for (i in digest.indices) {
            val v = digest[i].toInt() and 0xFF
            hexChars[i * 2] = digits[v ushr 4]
            hexChars[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(hexChars)
    }
}
