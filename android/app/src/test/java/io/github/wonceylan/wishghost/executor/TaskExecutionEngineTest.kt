package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.shizuku.ShizukuAppOpsOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.update.SelfUpdateActionExecutor
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TaskExecutionEngineTest {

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

    @Test
    fun `end to end encrypted dispatch handles readonly, shizuku, phase2 operation, unsupported action, and replay`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val now = 1_800_001_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        val fakeAppOps = object : ShizukuAppOpsOperations {
            override fun queryAppOps(packageName: String?, hours: Int): ShizukuOperationResult<String> {
                return ShizukuOperationResult.Success(
                    """{"hours":$hours,"source":"hidden_api","app_count":1,"total_background_count":2,"apps":[{"package_name":"${packageName ?: "com.example.tracker"}","background_count":2}]}""",
                )
            }
        }

        val fakeExecutor = object : ReadOnlyActionExecutor {
            override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                if (action == "appops.query") {
                    return AppOpsActionHandler.execute(params, fakeAppOps)
                }
                return ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = buildJsonObject { put("mock_action", action) },
                )
            }
        }

        var currentForegroundPkg = "com.example.notes"
        var currentForegroundCls = "com.example.notes.MainActivity"
        val fakeOperationExecutor = object : OperationActionExecutor {
            override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
                val targetPkg = (params["package_name"] as? JsonPrimitive)?.contentOrNull
                val textQuery = (params["text"] as? JsonPrimitive)?.contentOrNull
                if (action == "app.launch") {
                    val pkgGuard = OperationSafetyGuard.evaluateTargetPackage(targetPkg)
                    if (pkgGuard is WindowGuardResult.Blocked) {
                        return ActionExecutionOutcome(
                            ok = false,
                            code = pkgGuard.code,
                            message = pkgGuard.reason,
                            auditSummary = "$action 拦截：${pkgGuard.code}",
                        )
                    }
                }
                val tapGuard = OperationSafetyGuard.evaluateTapOrLongPress(
                    foregroundPackage = currentForegroundPkg,
                    foregroundClassName = currentForegroundCls,
                    textQuery = textQuery,
                )
                if (tapGuard is WindowGuardResult.Blocked) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = tapGuard.code,
                        message = tapGuard.reason,
                        auditSummary = "$action 拦截：${tapGuard.code}",
                    )
                }
                return ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = buildJsonObject { put("mock_op", action) },
                    auditSummary = "$action 成功",
                )
            }
        }

        var paused = false
        val fakeVirtualDisplayExecutor = object : VirtualDisplayActionExecutor {
            override fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome {
                return when (action) {
                    "display.capture" -> {
                        val bytes = byteArrayOf(1, 2, 3, 4)
                        ActionExecutionOutcome(
                            ok = true,
                            code = ErrorCodes.OK,
                            message = "success",
                            data = buildJsonObject {
                                put("display_id", 2)
                                put("byte_count", bytes.size)
                                put("image_base64", Base64Strict.encode(bytes))
                            },
                            auditSummary = "display.capture 成功：display_id=2, bytes=${bytes.size}",
                        )
                    }
                    "display.tree" -> ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        redactedCount = 1,
                        data = buildJsonObject {
                            put("display_id", 2)
                            put("redacted_count", 1)
                        },
                        auditSummary = "display.tree 成功：display_id=2, redacted=1",
                    )
                    "display.tasks" -> ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        redactedCount = 1,
                        data = buildJsonObject {
                            put("display_id", 2)
                            put("task_count", 1)
                            put("redacted_count", 1)
                        },
                        auditSummary = "display.tasks 成功：display_id=2, count=1, redacted=1",
                    )
                    "display.switch" -> ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = buildJsonObject {
                            put("display_id", 2)
                            put("task_id", 102)
                            put("package_name", "com.xingin.xhs")
                            put("switched", true)
                        },
                        auditSummary = "display.switch 成功：display_id=2, task_id=102, pkg=com.xingin.xhs",
                    )
                    "display.input" -> ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = buildJsonObject {
                            put("display_id", 2)
                            put("text_length", (params["text"] as? JsonPrimitive)?.content?.length ?: 0)
                            put("input_path", "direct_set_text")
                        },
                        auditSummary = "display.input 成功",
                    )
                    else -> ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = buildJsonObject { put("mock_vd", action) },
                        auditSummary = "$action 成功",
                    )
                }
            }
        }
        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = fakeExecutor,
            isPausedProvider = { paused },
            nowSecProvider = { now },
            operationExecutor = fakeOperationExecutor,
            virtualDisplayExecutor = fakeVirtualDisplayExecutor,
        )

        fun sendFromBrain(taskId: String, seq: Long, innerJson: String): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = now,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        // 1. Read-only action device.status -> OK
        val req1 = sendFromBrain("task-exec-001", 1L, """{"action":"device.status","params":{},"requires_approval":false}""")
        val resp1Raw = engine.onEncryptedEnvelopeReceived(req1)
        assertNotNull(resp1Raw)
        val resp1 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp1Raw!!,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-001",
            expectedSeq = 1L,
            nowSec = now,
        )
        assertEquals(true, (resp1.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.OK, (resp1.innerJson["code"] as? JsonPrimitive)?.contentOrNull)

        // 2. appops.query -> OK with default hours=24, local_requires_approval=false, and audit log entry
        val req2 = sendFromBrain("task-exec-002", 2L, """{"action":"appops.query","params":{},"requires_approval":false}""")
        val resp2Raw = engine.onEncryptedEnvelopeReceived(req2)!!
        val resp2 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp2Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-002",
            expectedSeq = 2L,
            nowSec = now,
        )
        assertEquals(true, (resp2.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.OK, (resp2.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(
            false,
            (resp2.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )
        assertEquals(
            "24",
            (resp2.innerJson["data"]?.jsonObject?.get("hours") as? JsonPrimitive)?.content,
        )
        assertTrue(auditLog.entries.last().summary.contains("appops.query 成功"))

        // 2b. shizuku.exec -> ERR_SHIZUKU_INACTIVE
        val req2b = sendFromBrain("task-exec-002b", 3L, """{"action":"shizuku.exec","params":{},"requires_approval":false}""")
        val resp2bRaw = engine.onEncryptedEnvelopeReceived(req2b)!!
        val resp2b = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp2bRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-002b",
            expectedSeq = 3L,
            nowSec = now,
        )
        assertEquals(false, (resp2b.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, (resp2b.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(
            true,
            (resp2b.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )

        // 3. Phase 2 normal operation ui.tap -> allowed by policy (local_requires_approval=false) & OK
        val req3 = sendFromBrain("task-exec-003", 4L, """{"action":"ui.tap","params":{"x":10,"y":20},"requires_approval":false}""")
        val resp3Raw = engine.onEncryptedEnvelopeReceived(req3)!!
        val resp3 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp3Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-003",
            expectedSeq = 4L,
            nowSec = now,
        )
        assertEquals(true, (resp3.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.OK, (resp3.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(
            false,
            (resp3.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )

        // 4. Unsupported action custom.unknown -> ERR_UNSUPPORTED_ACTION & local_requires_approval=true
        val req4 = sendFromBrain("task-exec-004", 5L, """{"action":"custom.unknown","params":{},"requires_approval":false}""")
        val resp4Raw = engine.onEncryptedEnvelopeReceived(req4)!!
        val resp4 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp4Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-004",
            expectedSeq = 5L,
            nowSec = now,
        )
        assertEquals(false, (resp4.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_UNSUPPORTED_ACTION, (resp4.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(
            true,
            (resp4.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )

        // 5. Blacklisted package operation -> ERR_BLACKLISTED_PACKAGE
        currentForegroundPkg = "com.eg.android.AlipayGphone"
        currentForegroundCls = "com.alipay.mobile.quinox.LauncherActivity"
        val req5 = sendFromBrain("task-exec-005", 6L, """{"action":"ui.tap","params":{"x":100,"y":200},"requires_approval":false}""")
        val resp5Raw = engine.onEncryptedEnvelopeReceived(req5)!!
        val resp5 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp5Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-005",
            expectedSeq = 6L,
            nowSec = now,
        )
        assertEquals(false, (resp5.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (resp5.innerJson["code"] as? JsonPrimitive)?.contentOrNull)

        // 6. Sensitive keyword node operation in normal app -> ERR_SENSITIVE_NODE_BLOCKED
        currentForegroundPkg = "com.example.notes"
        currentForegroundCls = "com.example.notes.MainActivity"
        val req6 = sendFromBrain("task-exec-006", 7L, """{"action":"ui.tap","params":{"text":"确认付款"},"requires_approval":false}""")
        val resp6Raw = engine.onEncryptedEnvelopeReceived(req6)!!
        val resp6 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp6Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-006",
            expectedSeq = 7L,
            nowSec = now,
        )
        assertEquals(false, (resp6.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (resp6.innerJson["code"] as? JsonPrimitive)?.contentOrNull)

        // 7. Replay of req1 -> dropped (null) and logged
        assertNull(engine.onEncryptedEnvelopeReceived(req1))
        assertEquals(ErrorCodes.ERR_REPLAY_DETECTED, auditLog.entries.last().resultCode)

        // 8. Phase 3 virtual display actions (display.capture audit logs bytes only, display.tree propagates redacted_count)
        val reqVdCapture = sendFromBrain(
            "task-exec-008",
            8L,
            """{"action":"display.capture","params":{"display_id":2},"requires_approval":true}""",
        )
        val respVdCaptureRaw = engine.onEncryptedEnvelopeReceived(reqVdCapture)!!
        val respVdCapture = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respVdCaptureRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-008",
            expectedSeq = 8L,
            nowSec = now,
        )
        assertEquals(true, (respVdCapture.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(
            false,
            (respVdCapture.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )
        val captureAudit = auditLog.entries.last()
        assertTrue(captureAudit.summary.contains("bytes=4"))
        assertFalse(captureAudit.summary.contains(Base64Strict.encode(byteArrayOf(1, 2, 3, 4))))

        val reqVdTree = sendFromBrain(
            "task-exec-009",
            9L,
            """{"action":"display.tree","params":{"display_id":2},"requires_approval":false}""",
        )
        val respVdTreeRaw = engine.onEncryptedEnvelopeReceived(reqVdTree)!!
        val respVdTree = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respVdTreeRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-009",
            expectedSeq = 9L,
            nowSec = now,
        )
        assertEquals(true, (respVdTree.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(
            1,
            (respVdTree.innerJson["policy"]?.jsonObject?.get("redacted_count") as? JsonPrimitive)?.contentOrNull?.toIntOrNull(),
        )

        // 9. Paused state -> ERR_EXECUTOR_PAUSED
        paused = true
        val req7 = sendFromBrain("task-exec-010", 10L, """{"action":"device.status","params":{}}""")
        val resp7Raw = engine.onEncryptedEnvelopeReceived(req7)!!
        val resp7 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp7Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-010",
            expectedSeq = 10L,
            nowSec = now,
        )
        assertFalse((resp7.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull ?: true)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, (resp7.innerJson["code"] as? JsonPrimitive)?.contentOrNull)

        // 10. Phase 3 virtual display input & long_press policy + audit sanitization
        paused = false
        val vdInputSecret = "vd_secret_input_text_9988"
        val reqVdInput = sendFromBrain(
            "task-exec-011",
            11L,
            """{"action":"display.input","params":{"display_id":2,"text":"$vdInputSecret"},"requires_approval":true}""",
        )
        val respVdInputRaw = engine.onEncryptedEnvelopeReceived(reqVdInput)!!
        val respVdInput = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respVdInputRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-011",
            expectedSeq = 11L,
            nowSec = now,
        )
        assertEquals(true, (respVdInput.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(
            false,
            (respVdInput.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )
        val vdInputAudit = auditLog.entries.last()
        assertEquals("display.input", vdInputAudit.action)
        assertEquals(
            "direct_set_text",
            (respVdInput.innerJson["data"]?.jsonObject?.get("input_path") as? JsonPrimitive)?.content,
        )
        assertTrue(vdInputAudit.summary.contains("text_length=${vdInputSecret.length}"))
        assertTrue(vdInputAudit.summary.contains("input_path=direct_set_text"))
        assertFalse(vdInputAudit.summary.contains(vdInputSecret))

        val reqVdLongPress = sendFromBrain(
            "task-exec-012",
            12L,
            """{"action":"display.long_press","params":{"display_id":2,"x":120,"y":240},"requires_approval":true}""",
        )
        val respVdLongPressRaw = engine.onEncryptedEnvelopeReceived(reqVdLongPress)!!
        val respVdLongPress = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respVdLongPressRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-012",
            expectedSeq = 12L,
            nowSec = now,
        )
        assertEquals(true, (respVdLongPress.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(
            false,
            (respVdLongPress.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )
        assertEquals("display.long_press", auditLog.entries.last().action)

        // 11. Phase 3 virtual display multi-app actions: display.tasks & display.switch
        val reqVdTasks = sendFromBrain(
            "task-exec-013",
            13L,
            """{"action":"display.tasks","params":{"display_id":2},"requires_approval":true}""",
        )
        val respVdTasksRaw = engine.onEncryptedEnvelopeReceived(reqVdTasks)!!
        val respVdTasks = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respVdTasksRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-013",
            expectedSeq = 13L,
            nowSec = now,
        )
        assertEquals(true, (respVdTasks.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(
            false,
            (respVdTasks.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )
        assertEquals(
            1,
            (respVdTasks.innerJson["policy"]?.jsonObject?.get("redacted_count") as? JsonPrimitive)?.contentOrNull?.toIntOrNull(),
        )
        assertEquals("display.tasks", auditLog.entries.last().action)

        val reqVdSwitch = sendFromBrain(
            "task-exec-014",
            14L,
            """{"action":"display.switch","params":{"display_id":2,"task_id":102},"requires_approval":true}""",
        )
        val respVdSwitchRaw = engine.onEncryptedEnvelopeReceived(reqVdSwitch)!!
        val respVdSwitch = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respVdSwitchRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exec-014",
            expectedSeq = 14L,
            nowSec = now,
        )
        assertEquals(true, (respVdSwitch.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(
            false,
            (respVdSwitch.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )
        assertEquals("display.switch", auditLog.entries.last().action)

        // Audit hash chain must remain intact across all 15 entries and never contain display.input plaintext
        assertFalse(auditLog.exportJsonl().contains(vdInputSecret))
        val integrity = auditLog.verifyIntegrity()
        assertTrue(integrity.valid)
        assertEquals(15, integrity.checkedCount)
    }

    @Test
    fun `end to end encrypted dispatch handles update_install success, failure, and audit hash chain`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val now = 1_800_002_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.com:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        var nextOutcome = ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "已提交系统安装会话，等待用户点击系统确认弹窗完成安装",
            data = buildJsonObject {
                put("status", "pending_user_action")
                put("session_id", 101)
                put("requested_version_name", "0.3.6-phase3")
            },
            auditSummary = "update.install 成功：session_id=101, version=0.3.6-phase3",
        )
        val fakeSelfUpdateExecutor = object : SelfUpdateActionExecutor {
            override fun executeSelfUpdate(action: String, params: JsonObject): ActionExecutionOutcome {
                return nextOutcome
            }
        }

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { now },
            selfUpdateExecutor = fakeSelfUpdateExecutor,
        )

        fun sendFromBrain(taskId: String, seq: Long, innerJson: String): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = now,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        // 1. update.install success -> OK + audit entry
        val reqOk = sendFromBrain(
            "task-update-001",
            1L,
            """{"action":"update.install","params":{"url":"https://relay.example.com/apk/0.3.6.apk","sha256":"${"a".repeat(64)}","version_name":"0.3.6-phase3"},"requires_approval":true}""",
        )
        val respOkRaw = engine.onEncryptedEnvelopeReceived(reqOk)!!
        val respOk = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respOkRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-update-001",
            expectedSeq = 1L,
            nowSec = now,
        )
        assertEquals(true, (respOk.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.OK, (respOk.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(
            "101",
            (respOk.innerJson["data"]?.jsonObject?.get("session_id") as? JsonPrimitive)?.content,
        )
        assertEquals("update.install", auditLog.entries.last().action)
        assertEquals(ErrorCodes.OK, auditLog.entries.last().resultCode)

        // 2. update.install failure -> ERR_ACTION_FAILED + explicit audit log
        nextOutcome = ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = "APK 签名证书与当前应用不一致，拒绝安装",
            auditSummary = "update.install 失败：APK 签名证书与当前应用不一致，拒绝安装",
        )
        val reqFail = sendFromBrain(
            "task-update-002",
            2L,
            """{"action":"update.install","params":{"url":"https://relay.example.com/apk/bad.apk","sha256":"${"b".repeat(64)}","version_name":"0.3.6-phase3"}}""",
        )
        val respFailRaw = engine.onEncryptedEnvelopeReceived(reqFail)!!
        val respFail = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respFailRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-update-002",
            expectedSeq = 2L,
            nowSec = now,
        )
        assertEquals(false, (respFail.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, (respFail.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertTrue(auditLog.entries.last().summary.contains("签名证书"))

        val integrity = auditLog.verifyIntegrity()
        assertTrue(integrity.valid)
        assertEquals(2, integrity.checkedCount)
    }

    @Test
    fun `end to end encrypted dispatch handles token_rotate, updates pairing, triggers reconnect, and never logs tokens`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val now = 1_800_003_000L

        val initialToken = "old_device_token_secret_0123456789abcdef"
        val rotatedToken = "new_device_token_secret_fedcba9876543210"
        var storedConfig = PairingConfig(
            relayUrl = "wss://relay.example.com:8443/v1/ws",
            deviceToken = initialToken,
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        var reconnectConfig: PairingConfig? = null
        var paused = false
        val rotateHandler = TokenRotationActionHandlers(
            configSaver = { updated -> storedConfig = updated },
            onRotatedReconnect = { updated -> reconnectConfig = updated },
            isPausedProvider = { paused },
        )

        val engine = TaskExecutionEngine(
            configProvider = { storedConfig },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            isPausedProvider = { paused },
            nowSecProvider = { now },
            tokenRotateExecutor = rotateHandler,
        )

        fun sendFromBrain(taskId: String, seq: Long, innerJson: String): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = now,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        // 1. Invalid short token -> ERR_INVALID_PARAMS, no save/reconnect, and invalid value not logged
        val badSecretInput = "bad-secret-999"
        val reqInvalid = sendFromBrain(
            "task-rotate-001",
            1L,
            """{"action":"token.rotate","params":{"new_device_token":"$badSecretInput"}}""",
        )
        val respInvalidRaw = engine.onEncryptedEnvelopeReceived(reqInvalid)!!
        val respInvalid = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respInvalidRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-rotate-001",
            expectedSeq = 1L,
            nowSec = now,
        )
        assertEquals(false, (respInvalid.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, (respInvalid.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(initialToken, storedConfig.deviceToken)
        assertNull(reconnectConfig)

        // 2. Valid token.rotate -> updates storedConfig, triggers reconnect with new token, returns OK
        val reqValid = sendFromBrain(
            "task-rotate-002",
            2L,
            """{"action":"token.rotate","params":{"new_device_token":"$rotatedToken"},"requires_approval":true}""",
        )
        val respValidRaw = engine.onEncryptedEnvelopeReceived(reqValid)!!
        val respValid = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respValidRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-rotate-002",
            expectedSeq = 2L,
            nowSec = now,
        )
        assertEquals(true, (respValid.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.OK, (respValid.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (respValid.innerJson["data"]?.jsonObject?.get("rotated") as? JsonPrimitive)?.booleanOrNull)
        assertEquals(rotatedToken, storedConfig.deviceToken)
        assertNotNull(reconnectConfig)
        assertEquals(rotatedToken, reconnectConfig?.deviceToken)

        // Response payload must not echo any token values
        val respStr = respValid.innerJson.toString()
        assertFalse(respStr.contains(initialToken))
        assertFalse(respStr.contains(rotatedToken))

        // 3. Paused state -> ERR_EXECUTOR_PAUSED
        paused = true
        val reqPaused = sendFromBrain(
            "task-rotate-003",
            3L,
            """{"action":"token.rotate","params":{"new_device_token":"another_valid_token_0123456789"}}""",
        )
        val respPausedRaw = engine.onEncryptedEnvelopeReceived(reqPaused)!!
        val respPaused = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respPausedRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-rotate-003",
            expectedSeq = 3L,
            nowSec = now,
        )
        assertEquals(false, (respPaused.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, (respPaused.innerJson["code"] as? JsonPrimitive)?.contentOrNull)

        // Audit log & JSONL export must never contain any token values
        val exported = auditLog.exportJsonl()
        assertFalse(exported.contains(initialToken))
        assertFalse(exported.contains(rotatedToken))
        assertFalse(exported.contains(badSecretInput))
        assertFalse(exported.contains("another_valid_token_0123456789"))

        val integrity = auditLog.verifyIntegrity()
        assertTrue(integrity.valid)
        assertEquals(3, integrity.checkedCount)
    }
}
