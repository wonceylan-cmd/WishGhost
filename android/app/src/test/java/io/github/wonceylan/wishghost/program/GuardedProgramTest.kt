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
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreePayload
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
}
