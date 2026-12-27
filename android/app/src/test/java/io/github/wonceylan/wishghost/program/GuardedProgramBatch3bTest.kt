package io.github.wonceylan.wishghost.program

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryEventSeqStore
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotProcessor
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreePayload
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
import java.io.File
import java.nio.file.Files
import java.util.Calendar
import java.util.TimeZone

class GuardedProgramBatch3bTest {

    private class FakeAuditLog : AuditLogRepository {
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

    private class RecordingAlarmBackend : ProgramTriggerAlarmBackend {
        val scheduled = LinkedHashMap<String, Long>()
        val canceled = mutableListOf<String>()

        override fun schedule(triggerId: String, triggerAtMs: Long): Boolean {
            scheduled[triggerId] = triggerAtMs
            return true
        }

        override fun cancel(triggerId: String) {
            scheduled.remove(triggerId)
            canceled.add(triggerId)
        }
    }

    private fun makeTree(
        pkg: String = "com.example.demo",
        texts: List<String> = listOf("首页", "确认"),
        viewIds: List<String?> = emptyList(),
    ): UiTreePayload {
        val nodes = texts.mapIndexed { idx, txt ->
            UiNodeSnapshot(
                index = idx,
                parentIndex = if (idx == 0) -1 else 0,
                className = "android.widget.TextView",
                viewId = viewIds.getOrNull(idx) ?: "$pkg:id/item_$idx",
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
                activityClassName = "$pkg.MainActivity",
                nodeCount = nodes.size,
                truncated = false,
                redactedCount = 0,
                nodes = nodes,
            ),
            capturedAtMs = 1_750_000_000_000L,
        )
    }

    // ------------------------------------------------------------------
    // 1. 条件分支（if：UI 条件 + 变量条件 + 跳步/提前结束/安全硬拦截）
    // ------------------------------------------------------------------

    @Test
    fun `if step branches correctly on UI existence and variable conditions`() {
        var currentTexts = listOf("首页", "跳过广告")
        val executed = mutableListOf<String>()
        val handlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { action, params ->
                val text = (params["text"] as? JsonPrimitive)?.contentOrNull ?: action
                executed.add("$action:$text")
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = { UiTreeCaptureResult.Success(makeTree(texts = currentTexts)) },
        )

        val programObj = buildJsonObject {
            put("name", "if_branch_demo")
            put("variables", buildJsonObject { put("mode", "fast") })
            put(
                "steps",
                buildJsonArray {
                    add(
                        buildJsonObject {
                            put("action", "if")
                            put("label", "check_ad")
                            put(
                                "params",
                                buildJsonObject {
                                    put(
                                        "condition",
                                        buildJsonObject {
                                            put("type", "ui_exists")
                                            put("text", "跳过广告")
                                        },
                                    )
                                    put("then_goto", "dismiss_ad")
                                    put("else_goto", "check_mode")
                                },
                            )
                        },
                    )
                    add(
                        buildJsonObject {
                            put("action", "ui.tap")
                            put("label", "dismiss_ad")
                            put("params", buildJsonObject { put("text", "跳过广告") })
                        },
                    )
                    add(
                        buildJsonObject {
                            put("action", "if")
                            put("label", "check_mode")
                            put(
                                "params",
                                buildJsonObject {
                                    put(
                                        "condition",
                                        buildJsonObject {
                                            put("var", "mode")
                                            put("op", "equals")
                                            put("value", "fast")
                                        },
                                    )
                                    put("then_goto", "fast_path")
                                    put("else_goto", "end")
                                },
                            )
                        },
                    )
                    add(
                        buildJsonObject {
                            put("action", "ui.tap")
                            put("label", "fast_path")
                            put("params", buildJsonObject { put("text", "快速入口") })
                        },
                    )
                },
            )
        }

        // Case A: 广告存在 -> 走 dismiss_ad -> 再走 fast_path
        val resA = handlers.executeProgramAction("t-if-a", "program.run", buildJsonObject { put("program", programObj) })
        assertTrue(resA.ok)
        assertEquals(listOf("ui.tap:跳过广告", "ui.tap:快速入口"), executed)

        // Case B: 广告不存在 -> 跳过 dismiss_ad 直接走 fast_path
        executed.clear()
        currentTexts = listOf("首页")
        val resB = handlers.executeProgramAction("t-if-b", "program.run", buildJsonObject { put("program", programObj) })
        assertTrue(resB.ok)
        assertEquals(listOf("ui.tap:快速入口"), executed)

        // Case C: UI 条件遇到安全黑名单 -> 强制立即拦截，绝不降级继续
        val blockedHandlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
            isPausedProvider = { false },
            uiTreeProvider = {
                UiTreeCaptureResult.Blocked(ErrorCodes.ERR_BLACKLISTED_PACKAGE, "命中黑名单")
            },
        )
        val resBlocked = blockedHandlers.executeProgramAction("t-if-blk", "program.run", buildJsonObject { put("program", programObj) })
        assertFalse(resBlocked.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, resBlocked.code)
    }

    // ------------------------------------------------------------------
    // 2. 循环上限、变量动态引用与防死循环硬封顶
    // ------------------------------------------------------------------

    @Test
    fun `loop supports inline steps with dynamic vars, until exit, jump-back cap, and rejects over-cap definitions`() {
        val store = InMemoryGuardedProgramStore()
        var scrollCalls = 0
        val tappedTexts = mutableListOf<String>()

        val handlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { action, params ->
                if (action == "ui.swipe") {
                    scrollCalls++
                }
                if (action == "ui.tap") {
                    tappedTexts.add((params["text"] as? JsonPrimitive)?.contentOrNull.orEmpty())
                }
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
            uiTreeProvider = {
                if (scrollCalls >= 3) {
                    UiTreeCaptureResult.Success(makeTree(texts = listOf("已经到底了")))
                } else {
                    UiTreeCaptureResult.Success(makeTree(texts = listOf("列表项 $scrollCalls")))
                }
            },
        )

        // 1) 超过硬上限 max_iterations > 20 在解析期直接拒绝
        val overCap = handlers.executeProgramAction(
            "t-loop-over",
            "program.save",
            buildJsonObject {
                put("name", "bad_loop")
                put(
                    "steps",
                    buildJsonArray {
                        add(
                            buildJsonObject {
                                put("action", "loop")
                                put("params", buildJsonObject { put("max_iterations", 21) })
                                put("steps", buildJsonArray { add(buildJsonObject { put("action", "ui.back") }) })
                            },
                        )
                    },
                )
            },
        )
        assertFalse(overCap.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, overCap.code)

        // 2) 内联 loop + 动态循环变量 {{idx}} + until 条件在第 3 轮提前退出
        val inlineLoopRes = handlers.executeProgramAction(
            "t-loop-inline",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "scroll_until_end")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "loop")
                                        put(
                                            "params",
                                            buildJsonObject {
                                                put("max_iterations", 10)
                                                put("var", "idx")
                                                put(
                                                    "until",
                                                    buildJsonObject {
                                                        put("type", "ui_exists")
                                                        put("text", "已经到底了")
                                                    },
                                                )
                                                put("on_limit", "fail")
                                            },
                                        )
                                        put(
                                            "steps",
                                            buildJsonArray {
                                                add(
                                                    buildJsonObject {
                                                        put("action", "ui.tap")
                                                        put("params", buildJsonObject { put("text", "第{{idx}}轮") })
                                                    },
                                                )
                                                add(
                                                    buildJsonObject {
                                                        put("action", "ui.swipe")
                                                        put(
                                                            "params",
                                                            buildJsonObject {
                                                                put("x1", 500)
                                                                put("y1", 1200)
                                                                put("x2", 500)
                                                                put("y2", 300)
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
                    },
                )
            },
        )
        assertTrue(inlineLoopRes.ok)
        assertEquals(3, scrollCalls)
        assertEquals(listOf("第0轮", "第1轮", "第2轮"), tappedTexts)

        // 3) 内联 loop 未满足 until 且触及上限 + on_limit=fail -> 返回 ERR_PROGRAM_LIMIT_EXCEEDED
        val neverFoundHandlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
            isPausedProvider = { false },
            uiTreeProvider = { UiTreeCaptureResult.Success(makeTree(texts = listOf("还在加载"))) },
        )
        val limitFailRes = neverFoundHandlers.executeProgramAction(
            "t-loop-limit-fail",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "loop_hit_cap")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "loop")
                                        put(
                                            "params",
                                            buildJsonObject {
                                                put("max_iterations", 2)
                                                put("until", buildJsonObject { put("type", "ui_exists"); put("text", "永不出现") })
                                                put("on_limit", "fail")
                                            },
                                        )
                                        put("steps", buildJsonArray { add(buildJsonObject { put("action", "ui.back") }) })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertFalse(limitFailRes.ok)
        assertEquals(ErrorCodes.ERR_PROGRAM_LIMIT_EXCEEDED, limitFailRes.code)

        // 4) 恶意 if 无限回跳被程序总步数硬封顶 max_total_steps 强制终止
        var backCalls = 0
        val infHandlers = ProgramActionHandlers(
            store = store,
            stepActionDispatcher = { _, _ ->
                backCalls++
                ActionExecutionOutcome(true, ErrorCodes.OK, "success")
            },
            isPausedProvider = { false },
        )
        val infRes = infHandlers.executeProgramAction(
            "t-inf-guard",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "anti_infinite_jump")
                        put("max_total_steps", 8)
                        put("variables", buildJsonObject { put("n", 0) })
                        put(
                            "steps",
                            buildJsonArray {
                                add(buildJsonObject { put("action", "ui.back"); put("label", "top") })
                                add(
                                    buildJsonObject {
                                        put("action", "set_var")
                                        put("params", buildJsonObject { put("name", "n"); put("increment", 1) })
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "if")
                                        put(
                                            "params",
                                            buildJsonObject {
                                                put("condition", buildJsonObject { put("var", "n"); put("op", "lt"); put("value", 999) })
                                                put("then_goto", "top")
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
        assertFalse(infRes.ok)
        assertEquals(ErrorCodes.ERR_PROGRAM_LIMIT_EXCEEDED, infRes.code)
        assertTrue("Hard cap must stop infinite jumps well below 10 calls", backCalls <= 4)
    }

    // ------------------------------------------------------------------
    // 3. wait_for 超时策略与单步 on_fail（stop/skip，安全拒绝永不可跳过）
    // ------------------------------------------------------------------

    @Test
    fun `wait_for timeout policies and on_fail skip work while security hard blocks can never be skipped`() {
        var nowMs = 100_000L
        var pollCount = 0
        val executed = mutableListOf<String>()

        val handlers = ProgramActionHandlers(
            store = InMemoryGuardedProgramStore(),
            stepActionDispatcher = { action, params ->
                val text = (params["text"] as? JsonPrimitive)?.contentOrNull ?: action
                executed.add("$action:$text")
                when (text) {
                    "可跳过失败" -> ActionExecutionOutcome(false, ErrorCodes.ERR_NODE_NOT_FOUND, "未找到节点")
                    "立即付款" -> ActionExecutionOutcome(false, ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, "命中金融硬拒绝", localRequiresApproval = true)
                    else -> ActionExecutionOutcome(true, ErrorCodes.OK, "success")
                }
            },
            isPausedProvider = { false },
            uiTreeProvider = {
                pollCount++
                UiTreeCaptureResult.Success(makeTree(texts = listOf("常规页")))
            },
            nowMsProvider = { nowMs },
            sleepMs = { dt -> nowMs += dt },
            expectPollIntervalMs = 200L,
        )

        // 1) wait_for 超时 + on_timeout=stop -> ERR_WAIT_TIMEOUT
        val stopRes = handlers.executeProgramAction(
            "t-wait-stop",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "wait_stop")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "wait_for")
                                        put(
                                            "params",
                                            buildJsonObject {
                                                put("text", "永不出现")
                                                put("timeout_ms", 600)
                                                put("on_timeout", "stop")
                                            },
                                        )
                                    },
                                )
                                add(buildJsonObject { put("action", "ui.back") })
                            },
                        )
                    },
                )
            },
        )
        assertFalse(stopRes.ok)
        assertEquals(ErrorCodes.ERR_WAIT_TIMEOUT, stopRes.code)
        assertTrue(executed.isEmpty())
        assertTrue(pollCount >= 3)

        // 2) wait_for 超时 + on_timeout=goto:fallback & 普通失败 on_fail=skip 正常继续
        executed.clear()
        val skipAndGotoRes = handlers.executeProgramAction(
            "t-wait-goto",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "wait_goto_and_skip")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "wait_for")
                                        put(
                                            "params",
                                            buildJsonObject {
                                                put("text", "弹窗广告")
                                                put("timeout_ms", 400)
                                                put("on_timeout", "goto:after_ad")
                                            },
                                        )
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "不应执行的广告关闭") })
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("label", "after_ad")
                                        put("params", buildJsonObject { put("text", "可跳过失败") })
                                        put("on_fail", "skip")
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "最终步骤") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertTrue(skipAndGotoRes.ok)
        assertEquals(listOf("ui.tap:可跳过失败", "ui.tap:最终步骤"), executed)
        assertEquals(2, (skipAndGotoRes.data["skipped_steps"] as? JsonPrimitive)?.intOrNull)

        // 3) 即使标注 on_fail=skip，安全硬拒绝（ERR_SENSITIVE_NODE_BLOCKED）绝对不能跳过
        executed.clear()
        val secBlockRes = handlers.executeProgramAction(
            "t-sec-no-skip",
            "program.run",
            buildJsonObject {
                put(
                    "program",
                    buildJsonObject {
                        put("name", "cannot_skip_security")
                        put(
                            "steps",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "立即付款") })
                                        put("on_fail", "skip")
                                    },
                                )
                                add(
                                    buildJsonObject {
                                        put("action", "ui.tap")
                                        put("params", buildJsonObject { put("text", "不应到达") })
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        assertFalse(secBlockRes.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, secBlockRes.code)
        assertEquals(listOf("ui.tap:立即付款"), executed)
    }

    // ------------------------------------------------------------------
    // 4. 触发器：绑定（默认关）/持久化/重启恢复/匹配/审计/加密事件/program.list 摘要
    // ------------------------------------------------------------------

    @Test
    fun `triggers default disabled, persist across reload, restore alarms, enforce blacklist and OTP suppression, and emit encrypted events`() {
        val tempProgDir = Files.createTempDirectory("wg_prog_3b").toFile()
        val tempTrigDir = Files.createTempDirectory("wg_trig_3b").toFile()
        try {
            val brainKeys = SoftwarePhoneKeyProvider()
            val phoneKeys = SoftwarePhoneKeyProvider()
            val config = PairingConfig(
                relayUrl = "wss://relay.example.invalid:8443/v1/ws",
                deviceToken = "placeholder_device_token_123456",
                brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
                brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
                deviceId = "phone-01",
                brainId = "brain-main",
            )
            val eventSeqStore = InMemoryEventSeqStore()
            val sentEnvelopes = mutableListOf<String>()
            val auditLog = FakeAuditLog()
            val alarmBackend = RecordingAlarmBackend()
            var nowMs = 1_800_000_000_000L
            val executedRuns = mutableListOf<Pair<String, String>>()

            val programStore = FileGuardedProgramStore(tempProgDir)
            val triggerStore = FileProgramTriggerStore(tempTrigDir)

            lateinit var handlers: ProgramActionHandlers
            val coordinator = ProgramTriggerCoordinator(
                programStore = programStore,
                triggerStore = triggerStore,
                alarmBackend = alarmBackend,
                eventSender = EncryptedProgramTriggerEventSender(
                    configProvider = { config },
                    phoneKeys = phoneKeys,
                    eventSeqStore = eventSeqStore,
                    isPausedProvider = { false },
                    envelopeSender = { raw ->
                        sentEnvelopes.add(raw)
                        true
                    },
                    canSendProvider = { true },
                    nowSecProvider = { nowMs / 1000L },
                ),
                isPausedProvider = { false },
                auditLogger = { tId, act, code, reqApproval, redacted, sum ->
                    auditLog.append(tId, act, code, reqApproval, redacted, sum, nowMs / 1000L)
                },
                programRunner = { tId, progName, progArgs, trigVars ->
                    executedRuns.add(progName to (trigVars["_trigger_type"]?.contentOrNull ?: ""))
                    handlers.executeTriggeredProgram(tId, progName, progArgs, trigVars)
                },
                nowMsProvider = { nowMs },
                nowSecProvider = { nowMs / 1000L },
                timeZoneProvider = { TimeZone.getTimeZone("UTC") },
            )

            handlers = ProgramActionHandlers(
                store = programStore,
                stepActionDispatcher = { _, _ -> ActionExecutionOutcome(true, ErrorCodes.OK, "success") },
                isPausedProvider = { false },
                auditLogger = { tId, act, code, reqApproval, redacted, sum ->
                    auditLog.append(tId, act, code, reqApproval, redacted, sum, nowMs / 1000L)
                },
                nowMsProvider = { nowMs },
                nowSecProvider = { nowMs / 1000L },
                triggerCoordinator = coordinator,
            )

            // 保存程序（带控制流）
            val saved = handlers.executeProgramAction(
                "t-save",
                "program.save",
                buildJsonObject {
                    put(
                        "program",
                        buildJsonObject {
                            put("name", "morning_routine")
                            put("params", buildJsonArray { add(buildJsonObject { put("name", "secret_note"); put("required", false); put("sensitive", true) }) })
                            put(
                                "steps",
                                buildJsonArray {
                                    add(buildJsonObject { put("action", "set_var"); put("params", buildJsonObject { put("name", "done"); put("value", true) }) })
                                    add(buildJsonObject { put("action", "ui.back") })
                                },
                            )
                        },
                    )
                },
            )
            assertTrue(saved.ok)

            // 1) 绑定黑名单包名通知触发器 -> 必须硬拒绝 ERR_BLACKLISTED_PACKAGE
            val blkBind = handlers.executeProgramAction(
                "t-trg-blk",
                "program.trigger",
                buildJsonObject {
                    put("op", "bind")
                    put("program_name", "morning_routine")
                    put("type", "notification")
                    put(
                        "config",
                        buildJsonObject {
                            put("package_name", "com.eg.android.AlipayGphone")
                            put("keywords", buildJsonArray { add(JsonPrimitive("账单")) })
                        },
                    )
                },
            )
            assertFalse(blkBind.ok)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blkBind.code)

            // 2) 绑定定时（每日）触发器（不传 enabled -> 默认关闭，绝不注册 AlarmManager！）
            val schedBind = handlers.executeProgramAction(
                "t-trg-sched",
                "program.trigger",
                buildJsonObject {
                    put("op", "bind")
                    put("trigger_id", "trg_daily_0830")
                    put("program_name", "morning_routine")
                    put("type", "schedule")
                    put("config", buildJsonObject { put("mode", "daily"); put("hour", 8); put("minute", 30) })
                    put("args", buildJsonObject { put("secret_note", "TRIGGER_SECRET_SHOULD_NOT_LEAK") })
                },
            )
            assertTrue(schedBind.ok)
            assertEquals(false, (schedBind.data["trigger"]?.jsonObject?.get("enabled") as? JsonPrimitive)?.booleanOrNull)
            assertFalse("Disabled schedule trigger must not register alarm", alarmBackend.scheduled.containsKey("trg_daily_0830"))
            assertFalse("Trigger args must not leak in response", schedBind.data.toString().contains("TRIGGER_SECRET_SHOULD_NOT_LEAK"))

            // 启用定时触发器 -> 注册 AlarmManager
            val schedEnable = handlers.executeProgramAction(
                "t-trg-enable",
                "program.trigger",
                buildJsonObject {
                    put("op", "enable")
                    put("trigger_id", "trg_daily_0830")
                },
            )
            assertTrue(schedEnable.ok)
            assertEquals(true, (schedEnable.data["trigger"]?.jsonObject?.get("enabled") as? JsonPrimitive)?.booleanOrNull)
            assertTrue(alarmBackend.scheduled.containsKey("trg_daily_0830"))

            // 3) 绑定通知关键词触发器（含 all 模式）与应用打开触发器
            val notifBind = handlers.executeProgramAction(
                "t-trg-notif",
                "program.trigger",
                buildJsonObject {
                    put("op", "bind")
                    put("trigger_id", "trg_notif_chat")
                    put("program_name", "morning_routine")
                    put("type", "notification")
                    put("enabled", true)
                    put(
                        "config",
                        buildJsonObject {
                            put("package_name", "com.example.chat")
                            put("keywords", buildJsonArray { add(JsonPrimitive("日报")); add(JsonPrimitive("提醒")) })
                            put("match_mode", "all")
                            put("cooldown_sec", 60)
                        },
                    )
                },
            )
            assertTrue(notifBind.ok)

            val appOpenBind = handlers.executeProgramAction(
                "t-trg-open",
                "program.trigger",
                buildJsonObject {
                    put("op", "bind")
                    put("trigger_id", "trg_open_notes")
                    put("program_name", "morning_routine")
                    put("type", "app_open")
                    put("enabled", true)
                    put("config", buildJsonObject { put("package_name", "com.example.notes"); put("cooldown_sec", 60) })
                },
            )
            assertTrue(appOpenBind.ok)

            // 4) program.list 必须包含 control_flow 与 triggers 摘要，且绝不泄露 args 明文
            val listed = handlers.executeProgramAction("t-list", "program.list", JsonObject(emptyMap()))
            assertTrue(listed.ok)
            assertFalse(listed.data.toString().contains("TRIGGER_SECRET_SHOULD_NOT_LEAK"))
            val progItem = listed.data["programs"]!!.jsonArray[0].jsonObject
            assertEquals(1, (progItem["control_flow"]?.jsonObject?.get("set_var_count") as? JsonPrimitive)?.intOrNull)
            assertEquals(3, (progItem["triggers"]?.jsonObject?.get("total") as? JsonPrimitive)?.intOrNull)
            assertEquals(3, (progItem["triggers"]?.jsonObject?.get("enabled") as? JsonPrimitive)?.intOrNull)

            // 5) 通知匹配：仅含 1 个关键词不触发；含 OTP 验证码不触发；同时含两个关键词触发并经 events 上报加密信封
            val partialNotif = coordinator.evaluateNotificationAndTrigger("com.example.chat", "日报", "普通内容", false, nowMs)
            assertTrue(partialNotif.isEmpty())
            val otpNotif = coordinator.evaluateNotificationAndTrigger("com.example.chat", "日报提醒", "您的验证码是 123456", false, nowMs)
            assertTrue("OTP notifications must never trigger programs", otpNotif.isEmpty())

            val matchedNotif = coordinator.evaluateNotificationAndTrigger("com.example.chat", "每日日报", "请查收今日提醒", false, nowMs)
            assertEquals(1, matchedNotif.size)
            assertTrue(matchedNotif[0].executed && matchedNotif[0].ok && matchedNotif[0].eventSent)
            assertEquals(1, sentEnvelopes.size)

            // 解密验证脑端事件信封（走现有 event.notification 通道，内层 event=program_triggered）
            val openedEvent = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = sentEnvelopes[0],
                expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = PublicKeyCodec.fromSpkiBase64(phoneKeys.getSignPublicKeySpkiBase64(), "phone_sign"),
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                nowSec = nowMs / 1000L,
            )
            assertEquals("program_triggered", (openedEvent.innerJson["event"] as? JsonPrimitive)?.contentOrNull)
            assertEquals("trg_notif_chat", (openedEvent.innerJson["trigger_id"] as? JsonPrimitive)?.contentOrNull)
            assertEquals("morning_routine", (openedEvent.innerJson["program_name"] as? JsonPrimitive)?.contentOrNull)
            assertEquals("completed", (openedEvent.innerJson["phase"] as? JsonPrimitive)?.contentOrNull)

            // 冷却期内重复通知不重复触发
            val cooldownHit = coordinator.evaluateNotificationAndTrigger("com.example.chat", "每日日报", "请查收今日提醒", false, nowMs + 10_000L)
            assertEquals(1, cooldownHit.size)
            assertFalse(cooldownHit[0].executed)
            assertEquals("cooldown", cooldownHit[0].skippedReason)

            // 6) 应用打开触发器：待机（isListenerActive=false）绝不触发；仅活跃监听时触发
            val standbyOpen = coordinator.evaluateAppOpenAndTrigger("com.example.notes", isListenerActive = false, nowMs = nowMs + 70_000L)
            assertTrue("app_open trigger must never fire when listener is inactive (standby zero polling)", standbyOpen.isEmpty())
            val activeOpen = coordinator.evaluateAppOpenAndTrigger("com.example.notes", isListenerActive = true, nowMs = nowMs + 70_000L)
            assertEquals(1, activeOpen.size)
            assertTrue(activeOpen[0].executed && activeOpen[0].ok)

            // 7) 定时触发器触发后每日模式自动续排次日，且重启后可从磁盘恢复
            val prevAlarmAt = alarmBackend.scheduled["trg_daily_0830"]!!
            val alarmRes = coordinator.dispatchAlarmTrigger("trg_daily_0830", nowMs = prevAlarmAt)
            assertTrue(alarmRes.executed && alarmRes.ok)
            val nextAlarmAt = alarmBackend.scheduled["trg_daily_0830"]!!
            assertTrue("Daily trigger must reschedule strictly after fire time", nextAlarmAt > prevAlarmAt)

            // 模拟重启：全新 FileProgramTriggerStore + 空 AlarmBackend -> restoreScheduledAlarms 恢复已启用定时闹钟
            val rebootAlarms = RecordingAlarmBackend()
            val rebootCoordinator = ProgramTriggerCoordinator(
                programStore = FileGuardedProgramStore(tempProgDir),
                triggerStore = FileProgramTriggerStore(tempTrigDir),
                alarmBackend = rebootAlarms,
                nowMsProvider = { nowMs },
                timeZoneProvider = { TimeZone.getTimeZone("UTC") },
            )
            val restoredCount = rebootCoordinator.restoreScheduledAlarms(nowMs)
            assertEquals(1, restoredCount)
            assertTrue(rebootAlarms.scheduled.containsKey("trg_daily_0830"))

            // 8) 审计链完整有效，包含触发与完成记录
            assertTrue(auditLog.verifyIntegrity().valid)
            assertTrue(auditLog.entries.any { it.action == "program.trigger.fired" })
            assertTrue(auditLog.entries.any { it.action == "program.trigger.completed" })

            // 9) 删除程序联动清理所有绑定触发器并取消闹钟
            val delProg = handlers.executeProgramAction("t-del-prog", "program.delete", buildJsonObject { put("name", "morning_routine") })
            assertTrue(delProg.ok)
            assertEquals(3, (delProg.data["deleted_triggers"] as? JsonPrimitive)?.intOrNull)
            assertTrue(triggerStore.list().isEmpty())
            assertFalse(alarmBackend.scheduled.containsKey("trg_daily_0830"))
        } finally {
            tempProgDir.deleteRecursively()
            tempTrigDir.deleteRecursively()
        }
    }

    // ------------------------------------------------------------------
    // 5. 旧版 program JSON 持久化文件向后兼容
    // ------------------------------------------------------------------

    @Test
    fun `legacy stored program JSON without new control-flow fields loads and executes seamlessly`() {
        val tempDir = Files.createTempDirectory("wg_legacy_prog").toFile()
        try {
            // 模拟旧版本（Batch 3b 之前）落盘的 JSON（无 variables / max_total_steps / on_fail / save_as / steps）
            val legacyJson = """
                {
                  "program": {
                    "name": "legacy_note_flow",
                    "description": "旧版线性程序",
                    "params": [
                      { "name": "kw", "required": true, "sensitive": false }
                    ],
                    "steps": [
                      {
                        "action": "app.launch",
                        "params": { "package_name": "com.example.notes" }
                      },
                      {
                        "action": "ui.input",
                        "params": { "text": "{{kw}}" },
                        "expect": { "text": "搜索", "timeout_ms": 1000 }
                      }
                    ],
                    "step_delay_ms": 0
                  },
                  "created_at_sec": 1700000000,
                  "updated_at_sec": 1700000000
                }
            """.trimIndent()
            File(tempDir, "legacy_note_flow.json").writeText(legacyJson, Charsets.UTF_8)

            val store = FileGuardedProgramStore(tempDir)
            val executed = mutableListOf<Pair<String, JsonObject>>()
            val handlers = ProgramActionHandlers(
                store = store,
                stepActionDispatcher = { act, p ->
                    executed.add(act to p)
                    ActionExecutionOutcome(true, ErrorCodes.OK, "success")
                },
                isPausedProvider = { false },
                uiTreeProvider = { UiTreeCaptureResult.Success(makeTree(texts = listOf("搜索"))) },
            )

            val listed = handlers.executeProgramAction("t-legacy-list", "program.list", JsonObject(emptyMap()))
            assertTrue(listed.ok)
            assertEquals(1, (listed.data["count"] as? JsonPrimitive)?.intOrNull)
            val item = listed.data["programs"]!!.jsonArray[0].jsonObject
            assertEquals(false, (item["control_flow"]?.jsonObject?.get("wait_for_count") as? JsonPrimitive)?.intOrNull?.let { it > 0 })
            assertEquals(0, (item["triggers"]?.jsonObject?.get("total") as? JsonPrimitive)?.intOrNull)

            val runRes = handlers.executeProgramAction(
                "t-legacy-run",
                "program.run",
                buildJsonObject {
                    put("name", "legacy_note_flow")
                    put("args", buildJsonObject { put("kw", "周报") })
                },
            )
            assertTrue(runRes.ok)
            assertEquals(2, executed.size)
            assertEquals("app.launch", executed[0].first)
            assertEquals("周报", (executed[1].second["text"] as? JsonPrimitive)?.contentOrNull)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `schedule next fire calculation handles once and daily wrap-around accurately`() {
        val tz = TimeZone.getTimeZone("UTC")
        val cal = Calendar.getInstance(tz).apply {
            set(2026, Calendar.DECEMBER, 27, 9, 0, 0)
            set(Calendar.MILLISECOND, 0)
        }
        val nowMs = cal.timeInMillis

        // 每日 10:30 -> 当天 10:30
        val sameDay = ProgramTriggerParser.computeNextScheduleFireAtMs(
            ProgramTriggerConfig(mode = "daily", hour = 10, minute = 30),
            nowMs,
            tz,
        )
        assertNotNull(sameDay)
        assertEquals(nowMs + 90L * 60L * 1000L, sameDay)

        // 每日 08:30（已过 09:00）-> 次日 08:30
        val nextDay = ProgramTriggerParser.computeNextScheduleFireAtMs(
            ProgramTriggerConfig(mode = "daily", hour = 8, minute = 30),
            nowMs,
            tz,
        )
        assertNotNull(nextDay)
        assertEquals(nowMs + (23L * 60L + 30L) * 60L * 1000L, nextDay)

        // 一次性过期时间返回 null
        val expiredOnce = ProgramTriggerParser.computeNextScheduleFireAtMs(
            ProgramTriggerConfig(mode = "once", triggerAtMs = nowMs - 1_000L),
            nowMs,
            tz,
        )
        assertNull(expiredOnce)
    }
}
