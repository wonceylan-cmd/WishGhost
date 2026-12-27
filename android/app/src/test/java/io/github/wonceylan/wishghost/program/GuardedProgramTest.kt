package io.github.wonceylan.wishghost.program

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.executor.OperationActionExecutor
import io.github.wonceylan.wishghost.executor.ReadOnlyActionExecutor
import io.github.wonceylan.wishghost.executor.TaskExecutionEngine
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPrompter
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationRequest
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotProcessor
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreePayload
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class GuardedProgramTest {

    private class InMemoryAuditLog : AuditLogRepository {
        val entries = mutableListOf<AuditEntry>()

        override fun append(
            taskId: String,
            action: String,
            resultCode: String,
            localRequiresApproval: Boolean,
            redactedCount: Int,
            summary: String,
            timestampSec: Long,
        ): AuditEntry {
            val prev = entries.lastOrNull()?.entryHash ?: AuditHashChain.GENESIS_HASH
            val entry = AuditHashChain.createChainedEntry(
                prevHash = prev,
                timestampSec = timestampSec,
                taskId = taskId,
                action = action,
                resultCode = resultCode,
                localRequiresApproval = localRequiresApproval,
                redactedCount = redactedCount,
                summary = summary,
                id = (entries.size + 1).toLong(),
            )
            entries.add(entry)
            return entry
        }

        override fun recent(limit: Int): List<AuditEntry> = entries.takeLast(limit).asReversed()
        override fun exportJsonl(limit: Int?): String = AuditHashChain.toJsonl(entries)
        override fun verifyIntegrity(): ChainVerificationResult = AuditHashChain.verifyChain(entries)
    }

    private fun makeTree(
        pkg: String = "com.example.notes",
        activity: String = "com.example.notes.MainActivity",
        texts: List<String> = listOf("搜索", "新建笔记"),
    ): UiTreePayload {
        val nodes = texts.mapIndexed { idx, txt ->
            UiNodeSnapshot(
                index = idx,
                parentIndex = if (idx == 0) -1 else 0,
                className = "android.widget.TextView",
                viewId = "com.example.notes:id/item_$idx",
                text = txt,
                contentDescription = null,
                bounds = UiBounds(10, 20 + idx * 80, 200, 80 + idx * 80),
                clickable = true,
                editable = false,
                password = false,
                redacted = false,
            )
        }
        return UiSnapshotProcessor.annotateTree(
            UiTreePayload(
                packageName = pkg,
                activityClassName = activity,
                nodeCount = nodes.size,
                truncated = false,
                redactedCount = 0,
                nodes = nodes,
            ),
            capturedAtMs = 1_700_000_000_000L,
        )
    }

    @Test
    fun `save list delete roundtrip persists to file store and hides sensitive defaults in list`() {
        val tempDir = Files.createTempDirectory("guarded_programs_test").toFile()
        try {
            val store = FileGuardedProgramStore(tempDir)
            var nowSec = 1_800_000_100L
            val handlers = ProgramActionHandlers(
                store = store,
                stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
                isPausedProvider = { false },
                nowSecProvider = { nowSec },
            )

            val saveParams = buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "daily_note_search")
                        put("description", "打开笔记并搜索")
                        put(
                            "params",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("name", "query")
                                        put("required", true)
                                        put("sensitive", false)
                                        put("description", "搜索关键词")
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("name", "secret_tag")
                                        put("required", false)
                                        put("sensitive", true)
                                        put("default_value", "TOP_SECRET_VALUE_999")
                                        put("description", "敏感标签")
                                    },
                                )
                            },
                        )
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "app.launch")
                                        put("params", buildJsonObject { put("package_name", "com.example.notes") })
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "ui.input")
                                        put("params", buildJsonObject { put("text", "{{query}} {{secret_tag}}") })
                                    },
                                )
                            },
                        )
                    },
                )
            }

            val saved = handlers.executeProgramAction("t-save", "program.save", saveParams)
            assertTrue(saved.ok)
            assertEquals(ErrorCodes.OK, saved.code)
            assertEquals("daily_note_search", (saved.data["name"] as? JsonPrimitive)?.contentOrNull)
            assertEquals(2, (saved.data["step_count"] as? JsonPrimitive)?.intOrNull)
            assertEquals(1_800_000_100L, (saved.data["created_at_sec"] as? JsonPrimitive)?.longOrNull)

            // 使用新 FileGuardedProgramStore 实例模拟重启后读取
            val reloadedHandlers = ProgramActionHandlers(
                store = FileGuardedProgramStore(tempDir),
                stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
                isPausedProvider = { false },
            )
            val listed = reloadedHandlers.executeProgramAction("t-list", "program.list", JsonObject(emptyMap()))
            assertTrue(listed.ok)
            assertEquals(1, (listed.data["count"] as? JsonPrimitive)?.intOrNull)
            val listRaw = listed.data.toString()
            assertFalse("program.list must never leak sensitive default values", listRaw.contains("TOP_SECRET_VALUE_999"))
            val item = listed.data["programs"]!!.jsonArray[0].jsonObject
            assertEquals("daily_note_search", (item["name"] as? JsonPrimitive)?.contentOrNull)
            assertEquals(2, (item["step_count"] as? JsonPrimitive)?.intOrNull)
            assertEquals(1_800_000_100L, (item["created_at_sec"] as? JsonPrimitive)?.longOrNull)
            val paramMeta = item["params"]!!.jsonArray[1].jsonObject
            assertEquals("secret_tag", (paramMeta["name"] as? JsonPrimitive)?.contentOrNull)
            assertEquals(true, (paramMeta["sensitive"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals(true, (paramMeta["has_default"] as? JsonPrimitive)?.booleanOrNull)
            assertNull(paramMeta["default_value"])

            // 删除已保存程序
            val deleted = reloadedHandlers.executeProgramAction(
                "t-del",
                "program.delete",
                buildJsonObject { put("name", "daily_note_search") },
            )
            assertTrue(deleted.ok)
            assertEquals(true, (deleted.data["deleted"] as? JsonPrimitive)?.booleanOrNull)

            // 再次删除返回 ERR_PROGRAM_NOT_FOUND
            val deletedAgain = reloadedHandlers.executeProgramAction(
                "t-del-2",
                "program.delete",
                buildJsonObject { put("name", "daily_note_search") },
            )
            assertFalse(deletedAgain.ok)
            assertEquals(ErrorCodes.ERR_PROGRAM_NOT_FOUND, deletedAgain.code)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `parameter substitution works and missing required param aborts before any step executes`() {
        val store = InMemoryGuardedProgramStore()
        val executed = mutableListOf<Pair<String, JsonObject>>()
        val audits = mutableListOf<Triple<String, String, String>>()

        val handlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { action, params ->
                executed.add(action to params)
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = { UiTreeCaptureResult.Success(makeTree(texts = listOf("搜索框", "北京天气"))) },
            auditLogger = { _, act, code, _, _, sum -> audits.add(Triple(act, code, sum)) },
        )

        val saveRes = handlers.executeProgramAction(
            "t-1",
            "program.save",
            buildJsonObject {
                put("name", "search_city")
                put(
                    "params",
                    buildJsonArray {
                        add(JsonPrimitive("city"))
                        add(
                            buildJsonObject {
                                put("name", "tap_x")
                                put("required", true)
                            },
                        )
                    },
                )
                put(
                    "steps",
                    buildJsonArray {
                        add(
                            buildJsonObject {
                                put("action", "ui.tap")
                                put(
                                    "params",
                                    buildJsonObject {
                                        put("x", "{{tap_x}}")
                                        put("y", 300)
                                    },
                                )
                                put(
                                    "expect",
                                    buildJsonObject {
                                        put("text", "{{city}}天气")
                                    },
                                )
                            },
                        )
                        add(
                            buildJsonObject {
                                put("action", "ui.input")
                                put("params", buildJsonObject { put("text", "查询:{{city}}") })
                            },
                        )
                    },
                )
            },
        )
        assertTrue(saveRes.ok)

        // 缺参报错，绝不执行任何一步
        val missingRes = handlers.executeProgramAction(
            "t-missing",
            "program.run",
            buildJsonObject {
                put("name", "search_city")
                put("args", buildJsonObject { put("city", "北京") })
            },
        )
        assertFalse(missingRes.ok)
        assertEquals(ErrorCodes.ERR_MISSING_PARAM, missingRes.code)
        assertTrue("No step should execute on missing param", executed.isEmpty())
        val missingArr = missingRes.data["missing_params"] as? JsonArray
        assertNotNull(missingArr)
        assertEquals(listOf("tap_x"), missingArr!!.map { (it as JsonPrimitive).content })

        // 补齐参数后正确替换（数字保持数字类型，字符串正确内插，expect 同步替换）
        val okRes = handlers.executeProgramAction(
            "t-ok",
            "program.run",
            buildJsonObject {
                put("name", "search_city")
                put(
                    "args",
                    buildJsonObject {
                        put("city", "北京")
                        put("tap_x", 180)
                    },
                )
            },
        )
        assertTrue(okRes.ok)
        assertEquals(ErrorCodes.OK, okRes.code)
        assertEquals(2, executed.size)
        assertEquals("ui.tap", executed[0].first)
        val xPrim = executed[0].second["x"] as JsonPrimitive
        assertFalse("Whole numeric placeholder should preserve numeric type", xPrim.isString)
        assertEquals(180, xPrim.intOrNull)
        assertEquals("查询:北京", (executed[1].second["text"] as JsonPrimitive).content)
        assertTrue(audits.any { it.first == "program.run.start" })
        assertTrue(audits.any { it.first == "program.run.end" })
    }

    @Test
    fun `expect mismatch stops immediately before blind tap and returns failed step with expected and actual summary`() {
        val store = InMemoryGuardedProgramStore()
        val executed = mutableListOf<String>()
        val audits = mutableListOf<Pair<String, String>>()
        val tree = makeTree(texts = listOf("首页", "我的"))
        val expectedRef = tree.nodes[0].ref!!

        val handlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { action, _ ->
                executed.add(action)
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = { UiTreeCaptureResult.Success(tree) },
            auditLogger = { _, act, code, _, _, _ -> audits.add(act to code) },
        )

        val runRes = handlers.executeProgramAction(
            "t-expect-fail",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "guarded_flow")
                        put(
                            "steps",
                            buildJsonArray {
                                // 第 1 步：text + ref + fingerprint 全部满足，正常执行
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "首页") })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "首页")
                                                put("ref", expectedRef)
                                                put("fingerprint", tree.fingerprint)
                                            },
                                        )
                                    },
                                )
                                // 第 2 步：expect 文本不存在，必须在误点前立即停步
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "不存在的按钮") })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "确认发布")
                                            },
                                        )
                                    },
                                )
                                // 第 3 步：绝不应被执行
                                add(
                                    buildJsonObject {
                                        put("action", "ui.back")
                                    },
                                )
                            },
                        )
                    },
                )
                put("save_on_success", true)
            },
        )

        assertFalse(runRes.ok)
        assertEquals(ErrorCodes.ERR_EXPECT_FAILED, runRes.code)
        assertEquals(listOf("ui.tap"), executed)
        assertEquals(1, (runRes.data["failed_step"] as? JsonPrimitive)?.intOrNull)
        assertEquals(2, (runRes.data["failed_step_number"] as? JsonPrimitive)?.intOrNull)
        assertEquals("确认发布", (runRes.data["expected"]?.jsonObject?.get("text") as? JsonPrimitive)?.contentOrNull)
        assertEquals(tree.fingerprint, (runRes.data["actual"]?.jsonObject?.get("fingerprint") as? JsonPrimitive)?.contentOrNull)
        assertNull("Failed inline program must not be saved even with save_on_success=true", store.get("guarded_flow"))
        assertTrue(audits.any { it.first == "program.run.failed" && it.second == ErrorCodes.ERR_EXPECT_FAILED })
    }

    @Test
    fun `expect polling waits until condition appears within timeout`() {
        val store = InMemoryGuardedProgramStore()
        var nowMs = 10_000L
        var pollCount = 0
        val executed = mutableListOf<String>()

        val handlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { action, _ ->
                executed.add(action)
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = {
                pollCount++
                if (pollCount < 3) {
                    UiTreeCaptureResult.Success(makeTree(texts = listOf("加载中...")))
                } else {
                    UiTreeCaptureResult.Success(makeTree(texts = listOf("加载完成", "继续")))
                }
            },
            nowMsProvider = { nowMs },
            sleepMs = { dt -> nowMs += dt },
            expectPollIntervalMs = 200L,
        )

        val res = handlers.executeProgramAction(
            "t-poll",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "wait_and_tap")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "继续") })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "继续")
                                                put("timeout_ms", 1000)
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
                put("save_on_success", true)
            },
        )

        assertTrue(res.ok)
        assertEquals(3, pollCount)
        assertEquals(listOf("ui.tap"), executed)
        assertEquals(true, (res.data["saved"] as? JsonPrimitive)?.booleanOrNull)
        assertNotNull("Successful inline program with save_on_success=true should be stored", store.get("wait_and_tap"))
    }

    @Test
    fun `expect polling retries transient window-not-ready errors and fails only on true mismatch timeout or permanent block`() {
        // 1. 瞬态「窗口未就绪/无可用无障碍窗口」在超时内持续重试，窗口就绪且满足条件后成功推进
        var nowMs = 20_000L
        var pollCount = 0
        val executed = mutableListOf<String>()
        val transientThenSuccessHandlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { action, _ ->
                executed.add(action)
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = {
                pollCount++
                when (pollCount) {
                    1 -> UiTreeCaptureResult.Blocked(
                        errorCode = ErrorCodes.ERR_ACTION_FAILED,
                        message = "虚拟屏 displayId=2 当前无可用无障碍窗口",
                    )
                    2 -> UiTreeCaptureResult.Blocked(
                        errorCode = ErrorCodes.ERR_ACTION_FAILED,
                        message = "虚拟屏 displayId=2 窗口根节点不可用",
                    )
                    3 -> UiTreeCaptureResult.Blocked(
                        errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                        message = "当前无法获取活动窗口根节点（无障碍服务未就绪或无活动窗口）",
                    )
                    else -> UiTreeCaptureResult.Success(makeTree(texts = listOf("页面就绪", "发送")))
                }
            },
            nowMsProvider = { nowMs },
            sleepMs = { dt -> nowMs += dt },
            expectPollIntervalMs = 200L,
        )
        val okRes = transientThenSuccessHandlers.executeProgramAction(
            "t-transient-ok",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "wait_window_ready")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("text", "发送") })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "发送")
                                                put("timeout_ms", 1200)
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertTrue(okRes.ok)
        assertEquals(4, pollCount)
        assertEquals(listOf("display.tap"), executed)

        // 2. 瞬态窗口未就绪恢复后若界面仍真不满足 expect，超时后仍以 ERR_EXPECT_FAILED 终止
        var mismatchNowMs = 30_000L
        var mismatchPolls = 0
        val mismatchExecuted = mutableListOf<String>()
        val transientThenMismatchHandlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { action, _ ->
                mismatchExecuted.add(action)
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = {
                mismatchPolls++
                if (mismatchPolls == 1) {
                    UiTreeCaptureResult.Blocked(
                        errorCode = ErrorCodes.ERR_ACTION_FAILED,
                        message = "虚拟屏 displayId=2 当前无可用无障碍窗口",
                    )
                } else {
                    UiTreeCaptureResult.Success(makeTree(texts = listOf("错误页面")))
                }
            },
            nowMsProvider = { mismatchNowMs },
            sleepMs = { dt -> mismatchNowMs += dt },
            expectPollIntervalMs = 200L,
        )
        val mismatchRes = transientThenMismatchHandlers.executeProgramAction(
            "t-transient-mismatch",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "mismatch_after_ready")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("text", "确认") })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "确认")
                                                put("timeout_ms", 600)
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertFalse(mismatchRes.ok)
        assertEquals(ErrorCodes.ERR_EXPECT_FAILED, mismatchRes.code)
        assertTrue(mismatchPolls >= 3)
        assertTrue(mismatchExecuted.isEmpty())

        // 3. 持续窗口未就绪直至超时，期间多次重试并在超时后终止（不误判为安全策略拦截）
        var stuckNowMs = 40_000L
        var stuckPolls = 0
        val stuckHandlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
            isPausedProvider = { false },
            uiTreeProvider = {
                stuckPolls++
                UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=2 当前无可用无障碍窗口",
                )
            },
            nowMsProvider = { stuckNowMs },
            sleepMs = { dt -> stuckNowMs += dt },
            expectPollIntervalMs = 200L,
        )
        val stuckRes = stuckHandlers.executeProgramAction(
            "t-transient-timeout",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "stuck_window")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("text", "确认") })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "确认")
                                                put("timeout_ms", 600)
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertFalse(stuckRes.ok)
        assertEquals(ErrorCodes.ERR_EXPECT_FAILED, stuckRes.code)
        assertTrue(stuckPolls >= 3)
        assertEquals(true, (stuckRes.data["actual"]?.jsonObject?.get("transient_error") as? JsonPrimitive)?.booleanOrNull)

        // 4. 安全黑名单 / 无障碍服务未开启等非瞬态错误必须立即拦截终止，绝不空等重试
        var secPolls = 0
        val secHandlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
            isPausedProvider = { false },
            uiTreeProvider = {
                secPolls++
                UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    message = "命中安全黑名单",
                )
            },
            nowMsProvider = { 50_000L },
            sleepMs = {},
            expectPollIntervalMs = 200L,
        )
        val secRes = secHandlers.executeProgramAction(
            "t-sec-block",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "blocked_window")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "继续") })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "继续")
                                                put("timeout_ms", 1000)
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertFalse(secRes.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, secRes.code)
        assertEquals(1, secPolls)
    }

    @Test
    fun `safety gates remain enforced during program replay including hard deny, blacklist, and sensitive confirmation`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val programStore = InMemoryGuardedProgramStore()
        val now = 1_800_005_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        var promptOutcome: SensitiveConfirmationOutcome = SensitiveConfirmationOutcome.DENIED
        val promptRequests = mutableListOf<SensitiveConfirmationRequest>()
        val confirmGate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = SensitiveConfirmationPrompter { req ->
                promptRequests.add(req)
                promptOutcome
            },
        )

        val executedSafeOps = mutableListOf<String>()
        val operationExecutor = object : OperationActionExecutor {
            override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
                if (action == "app.launch") {
                    val pkg = (params["package_name"] as? JsonPrimitive)?.contentOrNull
                    val guard = OperationSafetyGuard.evaluateTargetPackage(pkg)
                    if (guard is WindowGuardResult.Blocked) {
                        return ActionExecutionOutcome(false, guard.code, guard.reason, localRequiresApproval = true)
                    }
                    executedSafeOps.add("$action:$pkg")
                    return ActionExecutionOutcome(true, ErrorCodes.OK, "success")
                }
                if (action == "ui.tap") {
                    val text = (params["text"] as? JsonPrimitive)?.contentOrNull
                    if (OperationSafetyGuard.containsSensitiveNodeKeyword(text)) {
                        return ActionExecutionOutcome(
                            ok = false,
                            code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                            message = "目标文本命中硬拒绝关键词",
                            localRequiresApproval = true,
                        )
                    }
                    when (val decision = confirmGate.checkAndConfirm(action, 0, "com.example.chat", text)) {
                        is ConfirmationGateDecision.Rejected -> {
                            return ActionExecutionOutcome(
                                ok = false,
                                code = decision.errorCode,
                                message = decision.message,
                                localRequiresApproval = true,
                            )
                        }
                        is ConfirmationGateDecision.Approved -> {
                            executedSafeOps.add("$action:$text:confirmed")
                            return ActionExecutionOutcome(true, ErrorCodes.OK, "success", localRequiresApproval = true)
                        }
                        else -> {
                            executedSafeOps.add("$action:$text")
                            return ActionExecutionOutcome(true, ErrorCodes.OK, "success")
                        }
                    }
                }
                return ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            }
        }

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    return ActionExecutionOutcome(true, ErrorCodes.OK, "success")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { now },
            operationExecutor = operationExecutor,
            programStore = programStore,
            programUiTreeProvider = { UiTreeCaptureResult.Success(makeTree(texts = listOf("发送", "立即付款"))) },
        )

        var seq = 1L
        suspend fun sendTask(taskId: String, action: String, params: JsonObject): JsonObject {
            val inner = buildJsonObject {
                put("action", action)
                put("params", params)
                put("requires_approval", false)
            }.toString()
            val req = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq++,
                senderId = config.brainId,
                recipientId = config.deviceId,
                innerPayloadJson = inner,
                senderKeys = brainKeys,
                recipientEcdhPubKey = EnvelopeCodec.let {
                    io.github.wonceylan.wishghost.crypto.PublicKeyCodec.fromSpkiBase64(
                        phoneKeys.getEcdhPublicKeySpkiBase64(),
                        "phone_ecdh",
                    )
                },
                issuedAtSec = now,
                ttlSeconds = 60,
            )
            val respRaw = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(req))
            assertNotNull(respRaw)
            val opened = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = respRaw!!,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = io.github.wonceylan.wishghost.crypto.PublicKeyCodec.fromSpkiBase64(
                    phoneKeys.getSignPublicKeySpkiBase64(),
                    "phone_sign",
                ),
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                nowSec = now,
            )
            return opened.innerJson
        }

        // 1) 硬拒绝：程序里包含「立即付款」不能绕过，停步且不触发弹窗
        val payResp = sendTask(
            "task-prog-hard-deny",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "try_pay")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "立即付款") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertEquals(false, (payResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (payResp["code"] as? JsonPrimitive)?.contentOrNull)
        assertTrue("Hard deny must not invoke confirmation prompt", promptRequests.isEmpty())

        // 2) 黑名单拒绝：程序里启动支付宝被直接拦截
        val blacklistResp = sendTask(
            "task-prog-blacklist",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "try_alipay")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "app.launch")
                                        put("params", buildJsonObject { put("package_name", "com.eg.android.AlipayGphone") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertEquals(false, (blacklistResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (blacklistResp["code"] as? JsonPrimitive)?.contentOrNull)

        // 3) 敏感词本地确认弹窗：用户拒绝 -> 立即停步
        promptOutcome = SensitiveConfirmationOutcome.DENIED
        val deniedResp = sendTask(
            "task-prog-confirm-deny",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "send_msg")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "发送") })
                                        put("expect", buildJsonObject { put("text", "发送") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertEquals(false, (deniedResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_USER_DENIED, (deniedResp["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(1, promptRequests.size)

        // 4) 敏感词本地确认弹窗：用户批准 -> 放行并记录审计
        promptOutcome = SensitiveConfirmationOutcome.APPROVED
        val approvedResp = sendTask(
            "task-prog-confirm-ok",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "send_msg")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "发送") })
                                        put("expect", buildJsonObject { put("text", "发送") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertEquals(true, (approvedResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.OK, (approvedResp["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (approvedResp["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull)
        assertTrue(executedSafeOps.contains("ui.tap:发送:confirmed"))

        // 5) 校验完整审计哈希链：包含 start / step / failed / end
        assertTrue(auditLog.verifyIntegrity().valid)
        val actionsLogged = auditLog.entries.map { it.action }
        assertTrue(actionsLogged.contains("program.run.start"))
        assertTrue(actionsLogged.contains("program.run.step"))
        assertTrue(actionsLogged.contains("program.run.failed"))
        assertTrue(actionsLogged.contains("program.run.end"))
    }

    @Test
    fun `rejects nested program actions and management actions inside steps`() {
        val store = InMemoryGuardedProgramStore()
        val handlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
            isPausedProvider = { false },
        )

        listOf("program.run", "program.delete", "update.install", "token.rotate").forEach { forbidden ->
            val res = handlers.executeProgramAction(
                "t-bad-$forbidden",
                "program.save",
                buildJsonObject {
                    put("name", "bad_prog")
                    put(
                        "steps",
                        buildJsonArray {
                            add(buildJsonObject { put("action", forbidden) })
                        },
                    )
                },
            )
            assertFalse("Action $forbidden must be rejected in program steps", res.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, res.code)
        }
    }

    @Test
    fun `program run passes whitelisted diagnostics including display input without leaking plaintext`() {
        val store = InMemoryGuardedProgramStore()
        var nowMs = 1_700_100_000_000L
        val secretInput = "ProgramSecretInput_20261220"
        val sensitiveArg = "SensitiveToken_ABCXYZ"
        val audits = mutableListOf<Triple<String, String, String>>()

        val handlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { action, params ->
                nowMs += 40L
                when (action) {
                    "display.launch" -> ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = buildJsonObject {
                            put("display_id", 2)
                            put("started_at_ms", nowMs - 40L)
                            put("finished_at_ms", nowMs)
                            put("duration_ms", 40L)
                            put("launch_api", "already_foreground_reused")
                            put("task_reused", true)
                            put("focused_display_id_before", 0)
                            put("focused_display_id_after", 0)
                            put("display0_package", "com.tencent.mm")
                            put("ime_display_id", 0)
                            put("ime_focused_window_package", "com.tencent.mm")
                            put("ime_bound_to_method", true)
                            put("ime_input_shown", true)
                        },
                        auditSummary = "display.launch 成功：display_id=2, launch_api=already_foreground_reused",
                    )
                    "display.input" -> {
                        val txt = (params["text"] as? JsonPrimitive)?.contentOrNull.orEmpty()
                        ActionExecutionOutcome(
                            ok = true,
                            code = ErrorCodes.OK,
                            message = "success",
                            data = buildJsonObject {
                                put("display_id", 2)
                                put("text_length", txt.length)
                                put("started_at_ms", nowMs - 40L)
                                put("finished_at_ms", nowMs)
                                put("duration_ms", 540L)
                                put("input_path", "accessibility_set_text")
                                put("target_was_focused", true)
                                put("focused_display_id_before", 0)
                                put("focused_display_id_after", 0)
                                put("display0_package", "com.tencent.mm")
                                put("ime_display_id", 0)
                                put("ime_focused_window_package", "com.tencent.mm")
                                put("ime_bound_to_method", true)
                                put("ime_input_shown", true)
                                put("unexpected_plaintext_leak", txt)
                                put(
                                    "ime_focus",
                                    buildJsonObject {
                                        put("probe_available", true)
                                        put("drift_detected", false)
                                        put(
                                            "rechecks",
                                            buildJsonArray {
                                                listOf(0, 150, 500).forEach { d ->
                                                    add(
                                                        buildJsonObject {
                                                            put("delay_ms", d)
                                                            put("probe_available", true)
                                                            put("drift_detected", false)
                                                            put(
                                                                "state",
                                                                buildJsonObject {
                                                                    put("focused_display_id", 0)
                                                                    put("ime_display_id", 0)
                                                                    put("ime_input_shown", true)
                                                                },
                                                            )
                                                        },
                                                    )
                                                }
                                            },
                                        )
                                    },
                                )
                            },
                            auditSummary = "display.input 成功：text=$txt",
                        )
                    }
                    else -> ActionExecutionOutcome(true, ErrorCodes.OK, "success")
                }
            },
            isPausedProvider = { false },
            auditLogger = { _, act, code, _, _, sum -> audits.add(Triple(act, code, sum)) },
            nowMsProvider = { nowMs },
        )

        val res = handlers.executeProgramAction(
            "t-obs",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "obs_flow")
                        put(
                            "params",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("name", "token")
                                        put("required", true)
                                        put("sensitive", true)
                                    },
                                )
                            },
                        )
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "display.launch")
                                        put("params", buildJsonObject { put("display_id", 2); put("package_name", "com.larus.nova") })
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "display.input")
                                        put("params", buildJsonObject { put("display_id", 2); put("text", "$secretInput {{token}}") })
                                    },
                                )
                            },
                        )
                    },
                )
                put("args", buildJsonObject { put("token", sensitiveArg) })
            },
        )

        assertTrue(res.ok)
        assertNotNull((res.data["started_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertNotNull((res.data["finished_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(80L, (res.data["duration_ms"] as? JsonPrimitive)?.longOrNull)

        val steps = res.data["steps"]!!.jsonArray
        assertEquals(2, steps.size)

        val launchStep = steps[0].jsonObject
        assertEquals("already_foreground_reused", (launchStep["launch_api"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (launchStep["task_reused"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(40L, (launchStep["duration_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals("com.tencent.mm", (launchStep["display0_package"] as? JsonPrimitive)?.contentOrNull)

        val inputStep = steps[1].jsonObject
        assertEquals(540L, (inputStep["duration_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals("accessibility_set_text", (inputStep["input_path"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (inputStep["target_was_focused"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(0, (inputStep["focused_display_id_before"] as? JsonPrimitive)?.intOrNull)
        assertEquals(0, (inputStep["focused_display_id_after"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (inputStep["display0_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(0, (inputStep["ime_display_id"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (inputStep["ime_focused_window_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (inputStep["ime_bound_to_method"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (inputStep["ime_input_shown"] as? JsonPrimitive)?.booleanOrNull)
        assertNull("Non-whitelisted field must be stripped", inputStep["unexpected_plaintext_leak"])
        val rechecks = inputStep["ime_focus"]!!.jsonObject["rechecks"]!!.jsonArray
        assertEquals(listOf(0, 150, 500), rechecks.map { (it.jsonObject["delay_ms"] as JsonPrimitive).intOrNull })

        val stepAudits = audits.filter { it.first == "program.run.step" }
        assertEquals(2, stepAudits.size)
        val inputAudit = stepAudits[1].third
        assertTrue("display.input audit must NOT discard diagnostics", inputAudit.contains("input_path=accessibility_set_text"))
        assertTrue(inputAudit.contains("target_was_focused=true"))
        assertTrue(inputAudit.contains("duration_ms=540"))
        assertTrue(inputAudit.contains("ime_display=0"))
        assertTrue(inputAudit.contains("rechecks=[0ms:ok@ime=0,150ms:ok@ime=0,500ms:ok@ime=0]"))

        val fullSerialized = res.data.toString() + audits.joinToString("\n") { it.third }
        assertFalse(fullSerialized.contains(secretInput))
        assertFalse(fullSerialized.contains(sensitiveArg))
    }

    @Test
    fun `program run enforces inter-step delay bounds, applies delays between steps, and aborts on pause`() {
        val store = InMemoryGuardedProgramStore()
        var nowMs = 50_000L
        var paused = false
        val sleepTrace = mutableListOf<Long>()
        val executedSteps = mutableListOf<String>()

        val handlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { action, _ ->
                executedSteps.add(action)
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { paused },
            nowMsProvider = { nowMs },
            sleepMs = { dt ->
                sleepTrace.add(dt)
                nowMs += dt
                if (sleepTrace.size == 2) {
                    // Simulate pause triggered mid-wait during second test below when configured
                }
            },
            expectPollIntervalMs = 200L,
        )

        // 1. 步间延迟正常生效（program.run step_delay_ms=500，第 1 步支持单步 delay_ms=300 覆盖，末步后不等待）
        val okRes = handlers.executeProgramAction(
            "t-delay-ok",
            "program.run",
            buildJsonObject {
                put("step_delay_ms", 500)
                put(
                    "program",
                    buildJsonObject {
                        put("name", "delayed_flow")
                        put(
                            "steps",
                            buildJsonArray {
                                add(buildJsonObject { put("action", "ui.back"); put("delay_ms", 300) })
                                add(buildJsonObject { put("action", "ui.home") })
                                add(buildJsonObject { put("action", "ui.tree") })
                            },
                        )
                    },
                )
            },
        )
        assertTrue(okRes.ok)
        assertEquals(listOf("ui.back", "ui.home", "ui.tree"), executedSteps)
        assertEquals(listOf(200L, 100L, 200L, 200L, 100L), sleepTrace)
        assertEquals(800L, (okRes.data["duration_ms"] as? JsonPrimitive)?.longOrNull)
        val steps = okRes.data["steps"]!!.jsonArray
        assertEquals(300L, (steps[0].jsonObject["delay_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(500L, (steps[1].jsonObject["delay_ms"] as? JsonPrimitive)?.longOrNull)
        assertNull(steps[2].jsonObject["delay_ms"])

        // 2. 步间延迟上限与非法类型校验
        val overMaxRun = handlers.executeProgramAction(
            "t-delay-over",
            "program.run",
            buildJsonObject {
                put("step_delay_ms", GuardedProgramParser.MAX_STEP_DELAY_MS + 1L)
                put(
                    "program",
                    buildJsonObject {
                        put("name", "too_long")
                        put("steps", buildJsonArray { add(buildJsonObject { put("action", "ui.back") }) })
                    },
                )
            },
        )
        assertFalse(overMaxRun.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, overMaxRun.code)

        val negativeStepSave = handlers.executeProgramAction(
            "t-delay-neg",
            "program.save",
            buildJsonObject {
                put("name", "neg_delay")
                put(
                    "steps",
                    buildJsonArray {
                        add(buildJsonObject { put("action", "ui.back"); put("delay_ms", -10) })
                    },
                )
            },
        )
        assertFalse(negativeStepSave.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, negativeStepSave.code)

        // 3. 步间等待期间触发一键停用 -> 立即中断，绝不执行下一步
        val pauseExecuted = mutableListOf<String>()
        var pauseNowMs = 60_000L
        var isPausedDuringDelay = false
        var chunks = 0
        val pauseHandlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { action, _ ->
                pauseExecuted.add(action)
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { isPausedDuringDelay },
            nowMsProvider = { pauseNowMs },
            sleepMs = { dt ->
                pauseNowMs += dt
                chunks++
                if (chunks == 1) {
                    isPausedDuringDelay = true
                }
            },
            expectPollIntervalMs = 200L,
        )
        val pausedRes = pauseHandlers.executeProgramAction(
            "t-delay-pause",
            "program.run",
            buildJsonObject {
                put("delay_ms", 1000)
                put(
                    "program",
                    buildJsonObject {
                        put("name", "pause_mid_delay")
                        put(
                            "steps",
                            buildJsonArray {
                                add(buildJsonObject { put("action", "ui.back") })
                                add(buildJsonObject { put("action", "ui.home") })
                            },
                        )
                    },
                )
            },
        )
        assertFalse(pausedRes.ok)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, pausedRes.code)
        assertEquals(listOf("ui.back"), pauseExecuted)
    }

    @Test
    fun `expect polling reuses verified tree for immediate action and falls back when expired or ui changed`() {
        var nowMs = 100_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })
        val tree = makeTree(texts = listOf("加载完成", "提交保存"))
        val submitRef = tree.nodes[1].ref!!

        var captureCalls = 0
        val tappedCoords = mutableListOf<Triple<Int, Float, Float>>()
        val fakeShizuku = object : ShizukuVirtualDisplayOperations {
            override fun ping() = ShizukuOperationResult.Success("pong")
            override fun createVirtualDisplay(name: String, width: Int, height: Int, densityDpi: Int) =
                ShizukuOperationResult.Success(2)
            override fun destroyVirtualDisplay(displayId: Int) = ShizukuOperationResult.Success(Unit)
            override fun launchAppOnDisplay(packageName: String, activityName: String?, displayId: Int) =
                ShizukuOperationResult.Success(Unit)
            override fun listDisplayTasks(displayId: Int) =
                ShizukuOperationResult.Success(VirtualDisplayTasksPayload(displayId, 0, 0, emptyList()))
            override fun switchTaskOnDisplay(displayId: Int, taskId: Int?, packageName: String?) =
                ShizukuOperationResult.Success(VirtualDisplaySwitchResult(displayId, 1, "com.example.notes", null, true))
            override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> {
                tappedCoords.add(Triple(displayId, x, y))
                return ShizukuOperationResult.Success(Unit)
            }
            override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long) =
                ShizukuOperationResult.Success(Unit)
            override fun injectSwipe(displayId: Int, x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) =
                ShizukuOperationResult.Success(Unit)
            override fun injectKey(displayId: Int, keyCode: Int) = ShizukuOperationResult.Success(Unit)
            override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int) =
                ShizukuOperationResult.Success(byteArrayOf(1, 2, 3))
        }

        val vdHandlers = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ ->
                captureCalls++
                UiTreeCaptureResult.Success(tree)
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            snapshotRegistry = registry,
            nowMsProvider = { nowMs },
        )

        var beforeDispatchHook: (() -> Unit)? = null
        val programHandlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { action, params ->
                beforeDispatchHook?.invoke()
                vdHandlers.executeVirtualDisplayAction(action, params)
            },
            isPausedProvider = { false },
            uiTreeProvider = {
                captureCalls++
                UiTreeCaptureResult.Success(tree)
            },
            nowMsProvider = { nowMs },
            snapshotRegistry = registry,
        )

        // 1. expect 校验通过后，紧接着的 display.tap（text / coords / ref）全部直接复用刚校验过的树，不重复采集
        val reuseRes = programHandlers.executeProgramAction(
            "t-reuse-ok",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "reuse_expect_tree")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("text", "提交保存") })
                                        put("expect", buildJsonObject { put("display_id", 2); put("text", "加载完成") })
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("x", 100); put("y", 130) })
                                        put("expect", buildJsonObject { put("display_id", 2); put("text", "加载完成") })
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("ref", submitRef); put("fingerprint", tree.fingerprint) })
                                        put("expect", buildJsonObject { put("display_id", 2); put("text", "加载完成") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertTrue(reuseRes.ok)
        assertEquals("Each of the 3 steps should capture tree once during expect and reuse it in action", 3, captureCalls)
        assertEquals(3, tappedCoords.size)

        // 2. 树过期（超过短有效期）-> action 必须回退重采
        captureCalls = 0
        beforeDispatchHook = {
            nowMs += UiSnapshotRegistry.DEFAULT_COORD_TAP_SNAPSHOT_TTL_MS + 500L
        }
        val expiredRes = programHandlers.executeProgramAction(
            "t-reuse-expired",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "expired_expect_tree")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("text", "提交保存") })
                                        put("expect", buildJsonObject { put("display_id", 2); put("text", "加载完成") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertTrue(expiredRes.ok)
        assertEquals("Expired verified tree must trigger re-capture in action", 2, captureCalls)

        // 3. 界面变化事件（notifyUiChanged）到达 -> action 必须回退重采
        captureCalls = 0
        beforeDispatchHook = {
            nowMs += 50L
            registry.notifyUiChanged(displayId = 2, eventType = 32, packageName = "com.example.notes", timestampMs = nowMs)
        }
        val uiChangedRes = programHandlers.executeProgramAction(
            "t-reuse-changed",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "ui_changed_expect_tree")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "display.tap")
                                        put("params", buildJsonObject { put("display_id", 2); put("x", 100); put("y", 130) })
                                        put("expect", buildJsonObject { put("display_id", 2); put("text", "加载完成") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertTrue(uiChangedRes.ok)
        assertEquals("UI change after expect must trigger re-capture in action", 2, captureCalls)
    }

    @Test
    fun `program_run checks deadline before each step, during expect wait, and during inter-step delay`() {
        var nowMs = 5_000_000L
        val dispatchedSteps = mutableListOf<String>()
        val auditLog = InMemoryAuditLog()

        val handlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { action, _ ->
                dispatchedSteps.add(action)
                nowMs += 3_000L
                ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = {
                UiTreeCaptureResult.Success(makeTree(texts = listOf("加载中")))
            },
            auditLogger = { tId, act, code, reqApproval, redacted, sum ->
                auditLog.append(tId, act, code, reqApproval, redacted, sum, nowMs / 1000L)
            },
            nowMsProvider = { nowMs },
            nowSecProvider = { nowMs / 1000L },
            sleepMs = { duration -> nowMs += duration },
            expectPollIntervalMs = 200L,
        )

        // 1. 3 步程序总 deadline=5000ms：第 1 步耗 3000ms、第 2 步耗 3000ms -> 第 3 步前检测到超期立即中止
        val stepDeadlineRes = handlers.executeProgramAction(
            taskId = "t-prog-deadline-steps",
            action = "program.run",
            params = buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "three_step_deadline")
                        put(
                            "steps",
                            buildJsonArray {
                                add(buildJsonObject { put("action", "ui.tap"); put("params", buildJsonObject { put("x", 1); put("y", 1) }) })
                                add(buildJsonObject { put("action", "ui.back"); put("params", buildJsonObject {}) })
                                add(buildJsonObject { put("action", "ui.home"); put("params", buildJsonObject {}) })
                            },
                        )
                    },
                )
            },
            deadlineAtMs = nowMs + 5_000L,
        )
        assertFalse(stepDeadlineRes.ok)
        assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, stepDeadlineRes.code)
        assertEquals(listOf("ui.tap", "ui.back"), dispatchedSteps)
        assertEquals(2, (stepDeadlineRes.data["completed_steps"] as? JsonPrimitive)?.intOrNull)
        assertEquals("ui.home", (stepDeadlineRes.data["failed_action"] as? JsonPrimitive)?.contentOrNull)
        assertTrue(auditLog.entries.any { it.taskId == "t-prog-deadline-steps" && it.resultCode == ErrorCodes.ERR_RELAY_TIMEOUT })

        // 2. expect 等待超时受 run deadline 裁剪：expect.timeout_ms=10000 但 run deadline=600ms -> 600ms 停止且不派发步骤
        dispatchedSteps.clear()
        val expectStartMs = nowMs
        val expectDeadlineRes = handlers.executeProgramAction(
            taskId = "t-prog-deadline-expect",
            action = "program.run",
            params = buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "expect_deadline_test")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("x", 1); put("y", 1) })
                                        put(
                                            "expect",
                                            buildJsonObject {
                                                put("text", "永远不会出现的文本")
                                                put("timeout_ms", 10_000)
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
            deadlineAtMs = expectStartMs + 600L,
        )
        assertFalse(expectDeadlineRes.ok)
        assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, expectDeadlineRes.code)
        assertTrue("Action must never be dispatched after expect hits run deadline", dispatchedSteps.isEmpty())
        assertEquals(600L, nowMs - expectStartMs)

        // 3. 步间 delay 受 run deadline 裁剪：delay_ms=5000 但 run deadline 仅剩 500ms -> 及时中止且不执行第 2 步
        dispatchedSteps.clear()
        val delayStartMs = nowMs
        val delayDeadlineRes = handlers.executeProgramAction(
            taskId = "t-prog-deadline-delay",
            action = "program.run",
            params = buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "inter_step_delay_deadline")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("x", 1); put("y", 1) })
                                        put("delay_ms", 5_000)
                                    },
                                )
                                add(buildJsonObject { put("action", "ui.home"); put("params", buildJsonObject {}) })
                            },
                        )
                    },
                )
            },
            deadlineAtMs = delayStartMs + 3_500L,
        )
        assertFalse(delayDeadlineRes.ok)
        assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, delayDeadlineRes.code)
        assertEquals(listOf("ui.tap"), dispatchedSteps)
        assertEquals(3_500L, nowMs - delayStartMs)
    }
}
