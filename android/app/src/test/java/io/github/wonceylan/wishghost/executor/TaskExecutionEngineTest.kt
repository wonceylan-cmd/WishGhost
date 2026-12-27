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
import io.github.wonceylan.wishghost.service.AccessibilityServiceProfile
import io.github.wonceylan.wishghost.service.AccessibilityServiceProfileInput
import io.github.wonceylan.wishghost.service.AccessibilityServiceProfilePolicy
import io.github.wonceylan.wishghost.service.ConnectionState
import io.github.wonceylan.wishghost.service.FollowModeState
import io.github.wonceylan.wishghost.service.ForegroundWindowInfo
import io.github.wonceylan.wishghost.shizuku.ShizukuAppOpsOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.update.SelfUpdateActionExecutor
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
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

    @Test
    fun `pure query tasks do not upgrade accessibility profile while UI tasks do without breaking keepalive`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val now = 1_800_002_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        var taskActiveNow = false
        var uiTaskActiveNow = false
        var wakeLockActiveNow = false
        var wakeLockAcquires = 0
        val observedProfilesByAction = linkedMapOf<String, AccessibilityServiceProfile>()
        val uiTaskCallbacks = mutableListOf<Boolean>()
        val taskCallbacks = mutableListOf<Boolean>()

        fun recordObservedProfile(action: String) {
            if (action == "device.status") {
                // device.status 走免锁快通道，不触发任务执行态与 WakeLock，且始终保持 IDLE_LIGHT
                assertFalse("Fast-path device.status must not toggle taskExecuting", taskActiveNow)
                assertFalse("Fast-path device.status must not acquire task WakeLock", wakeLockActiveNow)
            } else {
                assertTrue("Expected general taskExecuting=true during $action", taskActiveNow)
                assertTrue("Expected WakeLock keepalive active during $action", wakeLockActiveNow)
            }
            observedProfilesByAction[action] = AccessibilityServiceProfilePolicy.resolveDesiredProfile(
                AccessibilityServiceProfileInput(
                    isPaused = false,
                    followModeState = FollowModeState.STANDBY,
                    connectionState = ConnectionState.CONNECTED,
                    isTaskExecuting = taskActiveNow,
                    isUiTaskExecuting = uiTaskActiveNow,
                    hasActiveVirtualDisplay = false,
                    isKeepAliveActive = wakeLockActiveNow,
                    hasActiveHandoff = false,
                ),
            )
        }

        val trackingWakeLock = object : TaskWakeLockManager {
            override fun <T> withTaskWakeLock(maxDurationMs: Long, block: () -> T): T {
                wakeLockAcquires++
                wakeLockActiveNow = true
                return try {
                    block()
                } finally {
                    wakeLockActiveNow = false
                }
            }

            override suspend fun <T> withTaskWakeLockSuspend(maxDurationMs: Long, block: suspend () -> T): T {
                wakeLockAcquires++
                wakeLockActiveNow = true
                return try {
                    block()
                } finally {
                    wakeLockActiveNow = false
                }
            }
        }

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    recordObservedProfile(action)
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            isPausedProvider = { false },
            wakeLockManager = trackingWakeLock,
            nowSecProvider = { now },
            operationExecutor = object : OperationActionExecutor {
                override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
                    recordObservedProfile(action)
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            onTaskExecutionStateChanged = { executing ->
                taskActiveNow = executing
                taskCallbacks.add(executing)
            },
            onUiTaskExecutionStateChanged = { uiExecuting ->
                uiTaskActiveNow = uiExecuting
                uiTaskCallbacks.add(uiExecuting)
            },
            virtualDisplayExecutor = object : VirtualDisplayActionExecutor {
                override fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome {
                    recordObservedProfile(action)
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            programExecutor = object : io.github.wonceylan.wishghost.program.ProgramActionExecutor {
                override fun executeProgramAction(taskId: String, action: String, params: JsonObject): ActionExecutionOutcome {
                    recordObservedProfile(action)
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
        )

        var seq = 1L
        suspend fun dispatchAction(action: String) {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = "task-profile-${seq}",
                seq = seq++,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = """{"action":"$action","params":{}}""",
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = now,
            )
            val respRaw = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(env))
            assertNotNull("Expected response for $action", respRaw)
        }

        // 1. Pure query / metadata actions MUST keep IDLE_LIGHT (never trigger onUiTaskExecutionStateChanged)
        val nonUiActions = listOf(
            "device.status",
            "apps.list",
            "appops.query",
            "battery.stats",
            "privacy.audit_report",
            "app.foreground",
            "program.list",
        )
        nonUiActions.forEach { dispatchAction(it) }

        nonUiActions.forEach { action ->
            assertEquals("Pure query $action must stay IDLE_LIGHT", AccessibilityServiceProfile.IDLE_LIGHT, observedProfilesByAction[action])
        }
        assertTrue("No UI task callbacks should fire for pure queries", uiTaskCallbacks.isEmpty())
        val queuedNonUiCount = nonUiActions.count { it != "device.status" }
        assertEquals(queuedNonUiCount, wakeLockAcquires)
        assertEquals(queuedNonUiCount * 2, taskCallbacks.size)
        assertFalse(engine.isExecutingTask())
        assertFalse(engine.isExecutingUiTask())

        // 2. UI / virtual display / program.run actions MUST upgrade immediately to ACTIVE_FULL
        val uiActions = listOf(
            "ui.tree",
            "ui.tap",
            "display.tap",
            "program.run",
        )
        uiActions.forEach { dispatchAction(it) }

        uiActions.forEach { action ->
            assertEquals("UI action $action must upgrade to ACTIVE_FULL", AccessibilityServiceProfile.ACTIVE_FULL, observedProfilesByAction[action])
        }
        assertEquals(listOf(true, false, true, false, true, false, true, false), uiTaskCallbacks)
        assertFalse(engine.isExecutingTask())
        assertFalse(engine.isExecutingUiTask())
    }

    @Test
    fun `apps_list full enumeration stops promptly when task timeout cancels coroutine`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val now = 1_800_003_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        var processedCount = 0
        val slowAppsExecutor = object : ReadOnlyActionExecutor {
            override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                error("Expected executeReadOnlySuspend to be called")
            }

            override suspend fun executeReadOnlySuspend(action: String, params: JsonObject): ActionExecutionOutcome {
                val ctx = currentCoroutineContext()
                return AppsListActionHandler.execute(
                    params = params,
                    lookupSinglePackage = { null },
                    enumerateLauncherApps = { _, checkCancelled ->
                        val result = mutableListOf<AppsListEntry>()
                        for (i in 0 until 500) {
                            checkCancelled()
                            processedCount++
                            Thread.sleep(5L)
                            result.add(AppsListEntry("com.example.app$i", "App $i", "1.0", isSystem = false))
                        }
                        result
                    },
                    checkCancelled = { ctx.ensureActive() },
                )
            }
        }

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = slowAppsExecutor,
            isPausedProvider = { false },
            nowSecProvider = { now },
            taskTimeoutMs = 40L,
        )

        val env = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-apps-timeout-1",
            seq = 1L,
            senderId = "brain-main",
            recipientId = "phone-01",
            innerPayloadJson = """{"action":"apps.list","params":{}}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = now,
        )

        val respRaw = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(env))!!
        val resp = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-apps-timeout-1",
            expectedSeq = 1L,
            nowSec = now,
        )

        assertEquals(false, (resp.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, (resp.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertTrue("Expected loop to stop early after cancellation, processed=$processedCount", processedCount in 1..60)
    }

    @Test
    fun `queued task expired while waiting for taskMutex is dropped without execution, wakelock, or accessibility upgrade`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        var nowSec = 1_800_010_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        val firstTaskEntered = CompletableDeferred<Unit>()
        val releaseFirstTask = CompletableDeferred<Unit>()
        var opExecCalls = 0
        var wakeLockAcquires = 0
        val uiStateEvents = mutableListOf<Boolean>()

        val trackingWakeLock = object : TaskWakeLockManager {
            override fun <T> withTaskWakeLock(maxDurationMs: Long, block: () -> T): T {
                wakeLockAcquires++
                return block()
            }

            override suspend fun <T> withTaskWakeLockSuspend(maxDurationMs: Long, block: suspend () -> T): T {
                wakeLockAcquires++
                return block()
            }
        }

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject) =
                    ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")

                override suspend fun executeReadOnlySuspend(action: String, params: JsonObject): ActionExecutionOutcome {
                    firstTaskEntered.complete(Unit)
                    releaseFirstTask.await()
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            operationExecutor = object : OperationActionExecutor {
                override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
                    opExecCalls++
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            isPausedProvider = { false },
            wakeLockManager = trackingWakeLock,
            nowSecProvider = { nowSec },
            onUiTaskExecutionStateChanged = { uiStateEvents.add(it) },
        )

        fun sealReq(taskId: String, seq: Long, innerJson: String, ttlSec: Long = 30L): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = nowSec,
                ttlSeconds = ttlSec,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        val task1Job = async(Dispatchers.Default) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-exp-001", 1L, """{"action":"apps.list","params":{}}""", ttlSec = 120L),
            )
        }
        withTimeout(2_000L) { firstTaskEntered.await() }

        // Task 2 (UI task) arrives while Task 1 holds taskMutex -> enters queue
        val task2Job = async(Dispatchers.Default) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-exp-002", 2L, """{"action":"ui.tap","params":{"x":10,"y":20}}""", ttlSec = 30L),
            )
        }
        withTimeout(2_000L) {
            while (engine.queueDepth() < 1) {
                delay(5L)
            }
        }

        // Advance clock past Task 2's expires_at/TTL before Task 1 releases taskMutex
        nowSec += 35L
        releaseFirstTask.complete(Unit)

        val resp1Raw = task1Job.await()!!
        val resp2Raw = task2Job.await()!!

        val resp1 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp1Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exp-001",
            expectedSeq = 1L,
            nowSec = nowSec,
        )
        assertEquals(true, (resp1.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)

        val resp2 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp2Raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-exp-002",
            expectedSeq = 2L,
            nowSec = nowSec,
        )
        assertEquals(false, (resp2.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_ENVELOPE_EXPIRED, (resp2.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (resp2.innerJson["data"]?.jsonObject?.get("expired") as? JsonPrimitive)?.booleanOrNull)
        assertEquals("Expired queued UI task must never execute", 0, opExecCalls)
        assertTrue("Expired queued UI task must never upgrade accessibility profile", uiStateEvents.isEmpty())
        assertEquals("WakeLock must only be acquired for Task 1, not expired Task 2", 1, wakeLockAcquires)
        assertTrue(auditLog.entries.any { it.taskId == "task-exp-002" && it.resultCode == ErrorCodes.ERR_ENVELOPE_EXPIRED })
        assertEquals(0, engine.queueDepth())
        assertNull(engine.currentTaskAction())
    }

    @Test
    fun `queue backpressure rejects tasks above limit 2 with ERR_DEVICE_BUSY while device_status and handoff_resume bypass taskMutex`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val nowSec = 1_800_020_000L
        var nowMs = nowSec * 1000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        val firstTaskEntered = CompletableDeferred<Unit>()
        val releaseFirstTask = CompletableDeferred<Unit>()
        val executedOps = mutableListOf<String>()
        var observedActiveAction: String? = null
        var observedQueueDepth = 0

        lateinit var engine: TaskExecutionEngine
        val readOnlyExecutor = object : ReadOnlyActionExecutor {
            override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                if (action == "device.status") {
                    return DeviceStatusPayloadBuilder.buildOutcome(
                        DeviceStatusSnapshot(
                            batteryPercent = 90,
                            charging = true,
                            chargePlug = "usb",
                            networkType = "wifi",
                            internetValidated = true,
                            vpnActive = false,
                            screenInteractive = true,
                            mainDisplayInteractive = true,
                            mainDisplayState = 2,
                            mainDisplayStateName = "ON",
                            displays = emptyList(),
                            batteryOptimizationIgnored = true,
                            accessibilityActive = true,
                            accessibilityProfileSnapshot = null,
                            notificationListenerJson = buildJsonObject { put("status", "ready") },
                            notificationListenerWireValue = "ready",
                            shizukuStatus = ShizukuStatus.READY,
                            shizukuUserServiceBound = true,
                            shizukuExpectedVersion = 1,
                            shizukuHandshakeStatus = "matched",
                            shizukuServiceVersion = 1,
                            shizukuCapabilities = emptyList(),
                            shizukuError = null,
                            dhizukuStatusWireValue = "inactive",
                            dhizukuUserServiceBound = false,
                            dhizukuUninstallBlocked = null,
                            paused = false,
                            connectionStateName = "CONNECTED",
                            sdkInt = 35,
                            deviceModel = "TestPhone",
                            appVersionName = "0.6.8",
                            appVersionCode = 66L,
                            currentTaskAction = observedActiveAction,
                            queueDepth = observedQueueDepth,
                            virtualDisplays = listOf(5, 2),
                            desiredProfile = AccessibilityServiceProfile.ACTIVE_FULL.name,
                            profileObserverAlive = true,
                        ),
                    )
                }
                return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
            }

            override suspend fun executeReadOnlySuspend(action: String, params: JsonObject): ActionExecutionOutcome {
                if (action == "apps.list") {
                    firstTaskEntered.complete(Unit)
                    releaseFirstTask.await()
                }
                return executeReadOnly(action, params)
            }
        }

        engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = readOnlyExecutor,
            operationExecutor = object : OperationActionExecutor {
                override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
                    executedOps.add(action)
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { nowSec },
            nowMsProvider = { nowMs },
            onQueueStatusChanged = { activeAction, depth ->
                observedActiveAction = activeAction
                observedQueueDepth = depth
            },
        )

        fun sealReq(taskId: String, seq: Long, innerJson: String): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = nowSec,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        // 1. Task 1 holds taskMutex
        val task1Job = async(Dispatchers.Default) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-busy-001", 1L, """{"action":"apps.list","params":{}}"""),
            )
        }
        withTimeout(2_000L) { firstTaskEntered.await() }
        assertEquals("apps.list", engine.currentTaskAction())
        assertEquals(0, engine.queueDepth())

        // 2. Tasks 2 & 3 fill the queue to MAX_QUEUED_TASKS = 2
        val task2Job = async(Dispatchers.Default) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-busy-002", 2L, """{"action":"ui.tap","params":{"x":1,"y":2}}"""),
            )
        }
        val task3Job = async(Dispatchers.Default) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-busy-003", 3L, """{"action":"ui.back","params":{}}"""),
            )
        }
        withTimeout(2_000L) {
            while (engine.queueDepth() < TaskExecutionEngine.MAX_QUEUED_TASKS) {
                delay(5L)
            }
        }
        assertEquals(2, engine.queueDepth())

        // 3. Task 4 exceeds queue limit -> fails fast with ERR_DEVICE_BUSY and active task details
        nowMs += 1_500L
        val busyRespRaw = withTimeout(1_000L) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-busy-004", 4L, """{"action":"ui.swipe","params":{"x1":0,"y1":0,"x2":10,"y2":10}}"""),
            )
        }!!
        val busyResp = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = busyRespRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-busy-004",
            expectedSeq = 4L,
            nowSec = nowSec,
        )
        assertEquals(false, (busyResp.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_DEVICE_BUSY, (busyResp.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        val busyData = busyResp.innerJson["data"]!!.jsonObject
        assertEquals(2, (busyData["queue_depth"] as? JsonPrimitive)?.intOrNull)
        assertEquals(2, (busyData["max_queue_depth"] as? JsonPrimitive)?.intOrNull)
        assertEquals("apps.list", (busyData["active_task_action"] as? JsonPrimitive)?.contentOrNull)
        assertEquals("task-busy-001", (busyData["active_task_id"] as? JsonPrimitive)?.contentOrNull)
        assertEquals("ui.swipe", (busyData["rejected_action"] as? JsonPrimitive)?.contentOrNull)
        assertTrue((busyData["active_task_elapsed_ms"] as? JsonPrimitive)?.longOrNull ?: -1L >= 1_500L)

        // 4. device.status fast path bypasses taskMutex and queue limit, exposing live diagnostic fields
        val statusRespRaw = withTimeout(1_000L) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-busy-status", 5L, """{"action":"device.status","params":{}}"""),
            )
        }!!
        val statusResp = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = statusRespRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-busy-status",
            expectedSeq = 5L,
            nowSec = nowSec,
        )
        assertEquals(true, (statusResp.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        val statusData = statusResp.innerJson["data"]!!.jsonObject
        assertEquals("apps.list", (statusData["current_task_action"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(2, (statusData["queue_depth"] as? JsonPrimitive)?.intOrNull)
        assertEquals(
            listOf(2, 5),
            statusData["virtual_displays"]!!.jsonArray.map { (it as JsonPrimitive).intOrNull },
        )
        assertEquals("ACTIVE_FULL", (statusData["desired_profile"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (statusData["profile_observer_alive"] as? JsonPrimitive)?.booleanOrNull)

        // 5. handoff.resume is also exempt from queue backpressure and does not return ERR_DEVICE_BUSY
        val handoffRespRaw = withTimeout(1_000L) {
            engine.onEncryptedEnvelopeReceived(
                sealReq("task-busy-handoff", 6L, """{"action":"handoff.resume","params":{}}"""),
            )
        }!!
        val handoffResp = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = handoffRespRaw,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-busy-handoff",
            expectedSeq = 6L,
            nowSec = nowSec,
        )
        assertTrue(
            "handoff.resume must bypass queue backpressure",
            (handoffResp.innerJson["code"] as? JsonPrimitive)?.contentOrNull != ErrorCodes.ERR_DEVICE_BUSY,
        )

        // 6. Release Task 1 -> queued Tasks 2 & 3 complete, rejected Task 4 never ran
        releaseFirstTask.complete(Unit)
        assertNotNull(task1Job.await())
        assertNotNull(task2Job.await())
        assertNotNull(task3Job.await())
        assertEquals(listOf("ui.tap", "ui.back"), executedOps)
        assertEquals(0, engine.queueDepth())
        assertNull(engine.currentTaskAction())
    }

    @Test
    fun `zero-subscription standby checks live foreground blacklist at task start and upgrades to ACTIVE_FULL via relay without accessibility events`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val now = 1_800_007_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        var currentLiveForeground = ForegroundWindowInfo(
            packageName = "com.eg.android.AlipayGphone",
            activityClassName = null,
            guardCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
            blocked = true,
            message = "当前应用命中本地安全黑名单，拒绝采集或执行操作",
        )
        var inspectCalls = 0
        val executedActions = mutableListOf<String>()
        val observedEventTypes = mutableMapOf<String, Int>()
        val uiStateTransitions = mutableListOf<Boolean>()
        var uiTaskActive = false

        fun currentEffectiveEventTypes(): Int {
            val profile = AccessibilityServiceProfilePolicy.resolveDesiredProfile(
                isPaused = false,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.CONNECTED,
                hasActiveTaskOrVirtualDisplay = uiTaskActive,
            )
            return AccessibilityServiceProfilePolicy.specFor(profile).eventTypes
        }

        // Standby starts with eventTypes=0 (zero accessibility event delivery)
        assertEquals(0, currentEffectiveEventTypes())

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    executedActions.add(action)
                    observedEventTypes[action] = currentEffectiveEventTypes()
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { now },
            operationExecutor = object : OperationActionExecutor {
                override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
                    executedActions.add(action)
                    observedEventTypes[action] = currentEffectiveEventTypes()
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            virtualDisplayExecutor = object : VirtualDisplayActionExecutor {
                override fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome {
                    executedActions.add(action)
                    observedEventTypes[action] = currentEffectiveEventTypes()
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
                }
            },
            onUiTaskExecutionStateChanged = { uiExecuting ->
                uiTaskActive = uiExecuting
                uiStateTransitions.add(uiExecuting)
            },
            foregroundWindowInspector = {
                inspectCalls++
                currentLiveForeground
            },
        )

        var seq = 1L
        suspend fun sendAndOpen(action: String): JsonObject {
            val taskId = "task-zerosub-$seq"
            val currentSeq = seq++
            val req = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = currentSeq,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = """{"action":"$action","params":{}}""",
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = now,
            )
            val respRaw = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(req))!!
            return EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = respRaw,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = "phone-01",
                expectedRecipientId = "brain-main",
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                expectedTaskId = taskId,
                expectedSeq = currentSeq,
                nowSec = now,
            ).innerJson
        }

        // 1. Live foreground is blacklisted Alipay -> ui.tap / ui.tree / app.launch blocked at task start
        //    without upgrading to ACTIVE_FULL and without invoking action handlers!
        listOf("ui.tap", "ui.tree", "app.launch").forEach { action ->
            val resp = sendAndOpen(action)
            assertEquals(false, (resp["ok"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (resp["code"] as? JsonPrimitive)?.contentOrNull)
            assertEquals(true, (resp["data"]!!.jsonObject["blocked"] as? JsonPrimitive)?.booleanOrNull)
        }
        assertEquals(3, inspectCalls)
        assertTrue("Blocked main-screen tasks must not invoke handlers", executedActions.isEmpty())
        assertTrue("Blocked main-screen tasks must not upgrade to ACTIVE_FULL", uiStateTransitions.isEmpty())
        assertEquals(0, currentEffectiveEventTypes())

        // 2. Virtual display & device.wake & device.status are NOT blocked by main-screen blacklisted app
        val vdResp = sendAndOpen("display.tap")
        assertEquals(true, (vdResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertTrue(observedEventTypes["display.tap"]!! != 0)

        val wakeResp = sendAndOpen("device.wake")
        assertEquals(true, (wakeResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertTrue(observedEventTypes["device.wake"]!! != 0)

        val statusResp = sendAndOpen("device.status")
        assertEquals(true, (statusResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(0, observedEventTypes["device.status"])
        assertEquals(3, inspectCalls) // not called for display.tap / device.wake / device.status

        // 3. Switch live foreground to allowed app -> relay UI task upgrades immediately to ACTIVE_FULL
        //    (without needing any accessibility event) and executes normally, then drops back to eventTypes=0
        currentLiveForeground = ForegroundWindowInfo(
            packageName = "com.ss.android.ugc.aweme",
            activityClassName = null,
            guardCode = ErrorCodes.OK,
            blocked = false,
            message = "ok",
        )
        val allowedTapResp = sendAndOpen("ui.tap")
        assertEquals(true, (allowedTapResp["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(4, inspectCalls)
        assertEquals(
            AccessibilityServiceProfilePolicy.specFor(AccessibilityServiceProfile.ACTIVE_FULL).eventTypes,
            observedEventTypes["ui.tap"],
        )
        assertEquals(0, currentEffectiveEventTypes())
    }

    @Test
    fun `blocking hung task is isolated on timeout, releases taskMutex immediately, and display_tree is not inflated by handoff budget`() = runBlocking {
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
        val now = 1_700_000_900L
        var nowMs = 1_700_000_900_000L
        val hangLatch = java.util.concurrent.CountDownLatch(1)
        val handoffCoordinator = io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator(
            isPausedProvider = { false },
            eventSender = io.github.wonceylan.wishghost.service.HandoffEventSender { true },
            bringToMainDisplay = { _, _ -> false },
            defaultTimeoutMs = 120_000L,
        )

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = InMemoryReplayStore(),
            auditLog = InMemoryAuditLog(),
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    return when (action) {
                        "appops.query" -> {
                            // 模拟纯同步不可协程取消的阻塞（如 Binder IPC 卡死）
                            try {
                                hangLatch.await(10, java.util.concurrent.TimeUnit.SECONDS)
                            } catch (_: InterruptedException) {
                                // expected interrupt on timeout
                            }
                            ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "late")
                        }
                        "apps.list" -> ActionExecutionOutcome(
                            ok = true,
                            code = ErrorCodes.OK,
                            message = "fast_after_timeout",
                        )
                        else -> ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "ok")
                    }
                }
            },
            virtualDisplayExecutor = object : VirtualDisplayActionExecutor {
                override fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome {
                    if (action == "display.tree") {
                        try {
                            hangLatch.await(10, java.util.concurrent.TimeUnit.SECONDS)
                        } catch (_: InterruptedException) {
                            // expected interrupt on timeout
                        }
                    }
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "ok")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { now },
            nowMsProvider = { nowMs },
            taskTimeoutMs = 120L,
            passwordHandoffCoordinator = handoffCoordinator,
        )

        fun sealReq(taskId: String, seq: Long, innerJson: String): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = config.brainId,
                recipientId = config.deviceId,
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = now,
                ttlSeconds = 60L,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        try {
            // 1. Synchronous blocking appops.query times out near 120ms (NOT waiting 10s!) and releases taskMutex
            val t0 = System.nanoTime()
            val rawTimeoutResp = engine.onEncryptedEnvelopeReceived(
                sealReq("task-block-001", 1L, """{"action":"appops.query","params":{}}"""),
            )!!
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
            val timeoutResp = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = rawTimeoutResp,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                expectedTaskId = "task-block-001",
                expectedSeq = 1L,
                nowSec = now,
            ).innerJson
            assertEquals(false, (timeoutResp["ok"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, (timeoutResp["code"] as? JsonPrimitive)?.contentOrNull)
            assertTrue("Blocking task must timeout promptly, elapsed=${elapsedMs}ms", elapsedMs < 2_000L)
            assertFalse("taskMutex and executingTask must be released after timeout", engine.isExecutingTask())
            assertEquals(null, engine.oldestTaskAgeMs(nowMs))

            // 2. Subsequent apps.list succeeds immediately without zombie blockage
            val rawNextResp = engine.onEncryptedEnvelopeReceived(
                sealReq("task-block-002", 2L, """{"action":"apps.list","params":{"package":"com.tencent.mobileqq"}}"""),
            )!!
            val nextResp = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = rawNextResp,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                expectedTaskId = "task-block-002",
                expectedSeq = 2L,
                nowSec = now,
            ).innerJson
            assertEquals(true, (nextResp["ok"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals("fast_after_timeout", (nextResp["message"] as? JsonPrimitive)?.contentOrNull)

            // 3. display.tree uses taskTimeoutMs (120ms), NOT inflated by 120s passwordHandoffCoordinator budget!
            val td0 = System.nanoTime()
            val rawTreeTimeout = engine.onEncryptedEnvelopeReceived(
                sealReq("task-block-003", 3L, """{"action":"display.tree","params":{"display_id":2}}"""),
            )!!
            val treeElapsedMs = (System.nanoTime() - td0) / 1_000_000L
            val treeResp = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = rawTreeTimeout,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                expectedTaskId = "task-block-003",
                expectedSeq = 3L,
                nowSec = now,
            ).innerJson
            assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, (treeResp["code"] as? JsonPrimitive)?.contentOrNull)
            assertTrue("display.tree must not inherit 120s handoff budget, elapsed=${treeElapsedMs}ms", treeElapsedMs < 2_000L)
        } finally {
            hangLatch.countDown()
            engine.shutdown()
        }
    }

    @Test
    fun `worker Error returns sealed failure instead of silent drop, device_status bypasses hung display_tree, and parallel probes share bounded deadline`() = runBlocking {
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
        val now = 1_700_001_000L
        val treeStarted = java.util.concurrent.CountDownLatch(1)
        val hangLatch = java.util.concurrent.CountDownLatch(1)

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = InMemoryReplayStore(),
            auditLog = InMemoryAuditLog(),
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    return when (action) {
                        "device.status" -> ActionExecutionOutcome(
                            ok = true,
                            code = ErrorCodes.OK,
                            message = "fast_status_ok",
                        )
                        "apps.list" -> throw AssertionError("simulated fatal Error inside worker")
                        else -> ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "ok")
                    }
                }
            },
            virtualDisplayExecutor = object : VirtualDisplayActionExecutor {
                override fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome {
                    if (action == "display.tree") {
                        treeStarted.countDown()
                        try {
                            hangLatch.await(10, java.util.concurrent.TimeUnit.SECONDS)
                        } catch (_: InterruptedException) {
                            // interrupted on timeout
                        }
                    }
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "ok")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { now },
            taskTimeoutMs = 400L,
        )

        fun sealReq(taskId: String, seq: Long, innerJson: String): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = config.brainId,
                recipientId = config.deviceId,
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = now,
                ttlSeconds = 60L,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        try {
            // 1. Throwable/Error inside worker must return a sealed error envelope instead of escaping & causing 65s timeout
            val rawErrResp = engine.onEncryptedEnvelopeReceived(
                sealReq("task-err-001", 1L, """{"action":"apps.list","params":{}}"""),
            )!!
            val errResp = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = rawErrResp,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                expectedTaskId = "task-err-001",
                expectedSeq = 1L,
                nowSec = now,
            ).innerJson
            assertEquals(false, (errResp["ok"] as? JsonPrimitive)?.booleanOrNull)
            assertTrue((errResp["message"] as? JsonPrimitive)?.contentOrNull.orEmpty().contains("AssertionError"))

            // 2. While display.tree is hanging, concurrent device.status fast-path returns immediately (< 150ms)
            val treeDeferred = async(Dispatchers.Default) {
                engine.onEncryptedEnvelopeReceived(
                    sealReq("task-tree-hang-002", 2L, """{"action":"display.tree","params":{"display_id":90}}"""),
                )
            }
            assertTrue(treeStarted.await(2, java.util.concurrent.TimeUnit.SECONDS))
            val s0 = System.nanoTime()
            val rawStatusResp = engine.onEncryptedEnvelopeReceived(
                sealReq("task-status-fast-003", 3L, """{"action":"device.status","params":{}}"""),
            )!!
            val statusElapsedMs = (System.nanoTime() - s0) / 1_000_000L
            val statusResp = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = rawStatusResp,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                expectedTaskId = "task-status-fast-003",
                expectedSeq = 3L,
                nowSec = now,
            ).innerJson
            assertEquals(true, (statusResp["ok"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals("fast_status_ok", (statusResp["message"] as? JsonPrimitive)?.contentOrNull)
            assertTrue("device.status must bypass hung display.tree, elapsed=${statusElapsedMs}ms", statusElapsedMs < 250L)

            val rawTreeResp = treeDeferred.await()!!
            val treeResp = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = rawTreeResp,
                expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                expectedTaskId = "task-tree-hang-002",
                expectedSeq = 2L,
                nowSec = now,
            ).innerJson
            assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, (treeResp["code"] as? JsonPrimitive)?.contentOrNull)

            // 3. StatusProbeParallelRunner runs 4 hanging probes in parallel under shared deadline (NOT 4x serial)
            val probePool = java.util.concurrent.Executors.newCachedThreadPool()
            try {
                val p0 = System.nanoTime()
                val res = StatusProbeParallelRunner.runFourBounded(
                    executor = probePool,
                    timeoutMs = 200L,
                    fallback1 = "fb1",
                    probe1 = { Thread.sleep(3_000L); "late1" },
                    fallback2 = "fb2",
                    probe2 = { Thread.sleep(3_000L); "late2" },
                    fallback3 = "fb3",
                    probe3 = { Thread.sleep(3_000L); "late3" },
                    fallback4 = "fb4",
                    probe4 = { Thread.sleep(3_000L); "late4" },
                )
                val probeElapsedMs = (System.nanoTime() - p0) / 1_000_000L
                assertEquals("fb1", res.first)
                assertEquals("fb2", res.second)
                assertEquals("fb3", res.third)
                assertEquals("fb4", res.fourth)
                assertTrue("4 hanging probes must share 200ms parallel deadline, elapsed=${probeElapsedMs}ms", probeElapsedMs < 650L)
            } finally {
                probePool.shutdownNow()
            }
        } finally {
            hangLatch.countDown()
            engine.shutdown()
        }
    }
}
