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

    fun verifyChain(entriesAscending: List<AuditEntry>): ChainVerificationResult {
        var expectedPrevHash = GENESIS_HASH
        entriesAscending.forEachIndexed { index, entry ->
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
        }
        return ChainVerificationResult(
            valid = true,
            checkedCount = entriesAscending.size,
        )
    }

    fun toJsonl(entries: List<AuditEntry>): String {
        if (entries.isEmpty()) return ""
        return entries.joinToString(separator = "\n") { entry ->
            json.encodeToString(entry)
        }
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
