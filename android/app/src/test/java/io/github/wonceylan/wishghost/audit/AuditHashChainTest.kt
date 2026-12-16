package io.github.wonceylan.wishghost.audit

import io.github.wonceylan.wishghost.guard.ErrorCodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditHashChainTest {

    @Test
    fun `valid multi-entry hash chain verifies cleanly and exports JSONL`() {
        val e1 = AuditHashChain.createChainedEntry(
            id = 1,
            prevHash = AuditHashChain.GENESIS_HASH,
            timestampSec = 1797336600L,
            taskId = "task-001",
            action = "device.status",
            resultCode = ErrorCodes.OK,
            localRequiresApproval = false,
            redactedCount = 0,
            summary = "只读设备状态采集成功",
        )
        val e2 = AuditHashChain.createChainedEntry(
            id = 2,
            prevHash = e1.entryHash,
            timestampSec = 1797336610L,
            taskId = "task-002",
            action = "ui.tap",
            resultCode = ErrorCodes.ERR_NOT_IMPLEMENTED_PHASE1,
            localRequiresApproval = true,
            redactedCount = 0,
            summary = "阶段一拦截写操作",
        )
        val e3 = AuditHashChain.createChainedEntry(
            id = 3,
            prevHash = e2.entryHash,
            timestampSec = 1797336620L,
            taskId = "task-003",
            action = "ui.tree",
            resultCode = ErrorCodes.OK,
            localRequiresApproval = false,
            redactedCount = 2,
            summary = "已脱敏 2 处敏感文本",
        )

        val entries = listOf(e1, e2, e3)
        val verification = AuditHashChain.verifyChain(entries)
        assertTrue(verification.valid)
        assertEquals(3, verification.checkedCount)
        assertEquals(64, e1.entryHash.length)

        val jsonl = AuditHashChain.toJsonl(entries)
        val lines = jsonl.lines()
        assertEquals(3, lines.size)
        assertTrue(lines[0].contains("\"task_id\":\"task-001\""))
        assertTrue(lines[1].contains("\"prev_hash\":\"${e1.entryHash}\""))
        assertTrue(lines[2].contains("\"redacted_count\":2"))
    }

    @Test
    fun `detects tampered payload and broken prevHash`() {
        val e1 = AuditHashChain.createChainedEntry(
            id = 1,
            prevHash = AuditHashChain.GENESIS_HASH,
            timestampSec = 1797336600L,
            taskId = "task-001",
            action = "ui.tree",
            resultCode = ErrorCodes.OK,
            localRequiresApproval = false,
            redactedCount = 1,
            summary = "原始摘要",
        )
        val e2 = AuditHashChain.createChainedEntry(
            id = 2,
            prevHash = e1.entryHash,
            timestampSec = 1797336605L,
            taskId = "task-002",
            action = "appops.query",
            resultCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
            localRequiresApproval = true,
            redactedCount = 0,
            summary = "Shizuku 降级",
        )

        val tamperedContent = listOf(e1, e2.copy(summary = "被篡改的摘要"))
        val contentResult = AuditHashChain.verifyChain(tamperedContent)
        assertFalse(contentResult.valid)
        assertEquals(1, contentResult.brokenIndex)

        val brokenPrev = listOf(e1, e2.copy(prevHash = AuditHashChain.GENESIS_HASH))
        val prevResult = AuditHashChain.verifyChain(brokenPrev)
        assertFalse(prevResult.valid)
        assertEquals(1, prevResult.brokenIndex)
    }
}
