package io.github.wonceylan.wishghost.guard

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.HandoffEventPayload
import io.github.wonceylan.wishghost.crypto.InMemoryEventSeqStore
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.executor.ReadOnlyActionExecutor
import io.github.wonceylan.wishghost.executor.TaskExecutionEngine
import io.github.wonceylan.wishghost.service.ActiveHandoffState
import io.github.wonceylan.wishghost.service.EncryptedHandoffEventSender
import io.github.wonceylan.wishghost.service.HandoffEventSender
import io.github.wonceylan.wishghost.service.HandoffOutcome
import io.github.wonceylan.wishghost.service.HandoffOutcomeStatus
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class PasswordHandoffTest {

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
    fun `triggers handoff for password flag, password inputType, and editable password or otp keywords`() {
        val byFlag = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.forum",
            foregroundClassName = "com.example.forum.LoginActivity",
            isPassword = true,
            isEditable = true,
        )
        assertTrue(byFlag is HandoffTriggerDecision.TriggerHandoff)
        byFlag as HandoffTriggerDecision.TriggerHandoff
        assertEquals(PasswordHandoffPolicy.REASON_PASSWORD_INPUT, byFlag.reason)
        assertEquals("com.example.forum", byFlag.packageName)

        val textPwdType = PasswordHandoffPolicy.INPUT_TYPE_CLASS_TEXT or
            PasswordHandoffPolicy.INPUT_TYPE_TEXT_VARIATION_PASSWORD
        val numPwdType = PasswordHandoffPolicy.INPUT_TYPE_CLASS_NUMBER or
            PasswordHandoffPolicy.INPUT_TYPE_NUMBER_VARIATION_PASSWORD
        assertTrue(PasswordHandoffPolicy.isPasswordInputType(textPwdType))
        assertTrue(PasswordHandoffPolicy.isPasswordInputType(numPwdType))
        assertFalse(PasswordHandoffPolicy.isPasswordInputType(PasswordHandoffPolicy.INPUT_TYPE_CLASS_TEXT))

        val byInputType = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.forum",
            foregroundClassName = "com.example.forum.LoginActivity",
            inputType = numPwdType,
        )
        assertTrue(byInputType is HandoffTriggerDecision.TriggerHandoff)
        assertEquals(PasswordHandoffPolicy.REASON_PASSWORD_INPUT, (byInputType as HandoffTriggerDecision.TriggerHandoff).reason)

        val byOtpKeyword = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.forum",
            foregroundClassName = "com.example.forum.VerifyActivity",
            isEditable = true,
            className = "android.widget.EditText",
            hintText = "请输入短信验证码",
        )
        assertTrue(byOtpKeyword is HandoffTriggerDecision.TriggerHandoff)
        assertEquals(PasswordHandoffPolicy.REASON_OTP_INPUT, (byOtpKeyword as HandoffTriggerDecision.TriggerHandoff).reason)

        val byPwdKeyword = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.forum",
            foregroundClassName = "com.example.forum.LoginActivity",
            className = "androidx.appcompat.widget.AppCompatEditText",
            viewIdResourceName = "com.example.forum:id/et_password",
        )
        assertTrue(byPwdKeyword is HandoffTriggerDecision.TriggerHandoff)
        assertEquals(PasswordHandoffPolicy.REASON_PASSWORD_INPUT, (byPwdKeyword as HandoffTriggerDecision.TriggerHandoff).reason)

        val normalInput = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.notes",
            foregroundClassName = "com.example.notes.SearchActivity",
            isEditable = true,
            className = "android.widget.EditText",
            hintText = "搜索笔记",
        )
        assertEquals(HandoffTriggerDecision.NotApplicable, normalInput)

        val nonEditableLabel = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.forum",
            foregroundClassName = "com.example.forum.LoginActivity",
            isEditable = false,
            className = "android.widget.TextView",
            labelText = "忘记密码？",
        )
        assertEquals(HandoffTriggerDecision.NotApplicable, nonEditableLabel)
    }

    @Test
    fun `hard denies banking, payment, blacklisted package, sensitive activity, and financial keywords without triggering handoff`() {
        val alipayDecision = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.eg.android.AlipayGphone",
            foregroundClassName = "com.eg.android.AlipayGphone.AlipayLogin",
            isPassword = true,
            isEditable = true,
            hintText = "请输入密码",
        )
        assertTrue(alipayDecision is HandoffTriggerDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (alipayDecision as HandoffTriggerDecision.HardDeny).code)

        val bankDecision = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.icbc",
            foregroundClassName = "com.icbc.LoginActivity",
            isPassword = true,
            isEditable = true,
        )
        assertTrue(bankDecision is HandoffTriggerDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (bankDecision as HandoffTriggerDecision.HardDeny).code)

        val selfDecision = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "io.github.wonceylan.wishghost",
            foregroundClassName = "io.github.wonceylan.wishghost.ui.MainActivity",
            isPassword = true,
            isEditable = true,
        )
        assertTrue(selfDecision is HandoffTriggerDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (selfDecision as HandoffTriggerDecision.HardDeny).code)

        val wechatPayDecision = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.tencent.mm",
            foregroundClassName = "com.tencent.mm.plugin.wallet.pay.ui.WalletPayUI",
            isPassword = true,
            isEditable = true,
        )
        assertTrue(wechatPayDecision is HandoffTriggerDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, (wechatPayDecision as HandoffTriggerDecision.HardDeny).code)

        val financialKeywordDecision = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.shop",
            foregroundClassName = "com.example.shop.CheckoutActivity",
            isPassword = true,
            isEditable = true,
            hintText = "请输入支付密码完成付款",
        )
        assertTrue(financialKeywordDecision is HandoffTriggerDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (financialKeywordDecision as HandoffTriggerDecision.HardDeny).code)

        val walletKeywordDecision = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = "com.example.app",
            foregroundClassName = "com.example.app.SecurityActivity",
            isEditable = true,
            className = "android.widget.EditText",
            viewIdResourceName = "com.example.app:id/wallet_pin",
            contentDescription = "银行钱包验证",
        )
        assertTrue(walletKeywordDecision is HandoffTriggerDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (walletKeywordDecision as HandoffTriggerDecision.HardDeny).code)
    }

    @Test
    fun `coordinator times out with ERR_HANDOFF_TIMEOUT and records start and timeout audits`() {
        val audits = mutableListOf<Triple<String, String, String>>()
        val sentEvents = mutableListOf<HandoffEventPayload>()
        val stateTransitions = mutableListOf<ActiveHandoffState?>()

        val coordinator = PasswordHandoffCoordinator(
            defaultTimeoutMs = 120L,
            isPausedProvider = { false },
            eventSender = HandoffEventSender { payload ->
                sentEvents.add(payload)
                true
            },
            onHandoffStateChanged = { stateTransitions.add(it) },
            auditLogger = { _, action, resultCode, _, summary ->
                audits.add(Triple(action, resultCode, summary))
            },
            handoffIdFactory = { "ho-timeout-001" },
            pollIntervalMs = 20L,
        )

        val outcome = coordinator.performHandoff(
            action = "ui.input",
            packageName = "com.example.forum",
            reason = PasswordHandoffPolicy.REASON_PASSWORD_INPUT,
            displayId = 0,
            taskId = "task-timeout-1",
            timeoutMsOverride = 120L,
        )

        assertEquals(HandoffOutcomeStatus.TIMEOUT, outcome.status)
        assertEquals("ho-timeout-001", outcome.handoffId)
        assertTrue(outcome.eventSent)
        assertEquals(1, sentEvents.size)
        assertNull(coordinator.currentActiveHandoff())
        assertEquals(2, stateTransitions.size)
        assertNotNull(stateTransitions[0])
        assertNull(stateTransitions[1])

        val actionOutcome = coordinator.toActionOutcome("ui.input", outcome)
        assertFalse(actionOutcome.ok)
        assertEquals(ErrorCodes.ERR_HANDOFF_TIMEOUT, actionOutcome.code)
        assertEquals(true, actionOutcome.data["handoff"]?.jsonPrimitive?.booleanOrNull)
        assertEquals(true, actionOutcome.data["handoff_timeout"]?.jsonPrimitive?.booleanOrNull)
        assertEquals(false, actionOutcome.data["handoff_completed"]?.jsonPrimitive?.booleanOrNull)

        assertEquals(2, audits.size)
        assertEquals(PasswordHandoffCoordinator.AUDIT_ACTION_START, audits[0].first)
        assertEquals(ErrorCodes.OK, audits[0].second)
        assertEquals(PasswordHandoffCoordinator.AUDIT_ACTION_TIMEOUT, audits[1].first)
        assertEquals(ErrorCodes.ERR_HANDOFF_TIMEOUT, audits[1].second)
    }

    @Test
    fun `coordinator resumes on matching handoff_id and brings virtual display app to main screen`() {
        val audits = mutableListOf<Triple<String, String, String>>()
        val startedLatch = CountDownLatch(1)
        var broughtPkg: String? = null
        var broughtDisplayId = -1

        val coordinator = PasswordHandoffCoordinator(
            defaultTimeoutMs = 5_000L,
            isPausedProvider = { false },
            eventSender = HandoffEventSender { true },
            bringToMainDisplay = { pkg, displayId ->
                broughtPkg = pkg
                broughtDisplayId = displayId
                true
            },
            onHandoffStateChanged = { state ->
                if (state != null) startedLatch.countDown()
            },
            auditLogger = { _, action, resultCode, _, summary ->
                audits.add(Triple(action, resultCode, summary))
            },
            handoffIdFactory = { "ho-resume-001" },
            pollIntervalMs = 20L,
        )

        val outcomeRef = AtomicReference<HandoffOutcome?>()
        val worker = Thread {
            outcomeRef.set(
                coordinator.performHandoff(
                    action = "display.input",
                    packageName = "com.example.forum",
                    reason = PasswordHandoffPolicy.REASON_OTP_INPUT,
                    displayId = 2,
                    taskId = "task-resume-1",
                ),
            )
        }
        worker.start()

        assertTrue("Handoff should become active", startedLatch.await(2, TimeUnit.SECONDS))
        assertEquals("ho-resume-001", coordinator.currentActiveHandoff()?.handoffId)

        val wrongResume = coordinator.resumeHandoff(source = "remote", expectedHandoffId = "ho-other")
        assertFalse(wrongResume.resumed)
        assertEquals("ho-resume-001", wrongResume.handoffId)

        val okResume = coordinator.resumeHandoff(source = "remote", expectedHandoffId = "ho-resume-001")
        assertTrue(okResume.resumed)
        assertEquals("ho-resume-001", okResume.handoffId)

        worker.join(2_000L)
        val outcome = outcomeRef.get()
        assertNotNull(outcome)
        outcome!!
        assertEquals(HandoffOutcomeStatus.RESUMED, outcome.status)
        assertEquals("remote", outcome.resumedBy)
        assertTrue(outcome.fromVirtualDisplay)
        assertTrue(outcome.broughtToMainDisplay)
        assertEquals("com.example.forum", broughtPkg)
        assertEquals(2, broughtDisplayId)
        assertNull(coordinator.currentActiveHandoff())

        val actionOutcome = coordinator.toActionOutcome("display.input", outcome)
        assertTrue(actionOutcome.ok)
        assertEquals(ErrorCodes.OK, actionOutcome.code)
        assertEquals("handoff_resumed", actionOutcome.message)
        assertEquals(true, actionOutcome.data["handoff_completed"]?.jsonPrimitive?.booleanOrNull)
        assertEquals("remote", actionOutcome.data["resumed_by"]?.jsonPrimitive?.contentOrNull)

        assertEquals(2, audits.size)
        assertEquals(PasswordHandoffCoordinator.AUDIT_ACTION_START, audits[0].first)
        assertEquals(PasswordHandoffCoordinator.AUDIT_ACTION_COMPLETE, audits[1].first)
        assertEquals(ErrorCodes.OK, audits[1].second)
    }

    @Test
    fun `action policy and task engine fast path allow handoff_resume and unblock active handoff`() = runBlocking {
        val allowDecision = ActionPolicy.evaluate("handoff.resume", remoteRequiresApproval = true, isPaused = false)
        assertTrue(allowDecision is PolicyDecision.AllowHandoff)
        assertFalse(allowDecision.localRequiresApproval)

        val pausedDecision = ActionPolicy.evaluate("handoff.resume", isPaused = true)
        assertTrue(pausedDecision is PolicyDecision.Reject)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, (pausedDecision as PolicyDecision.Reject).errorCode)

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

        val startedLatch = CountDownLatch(1)
        val coordinator = PasswordHandoffCoordinator(
            defaultTimeoutMs = 5_000L,
            isPausedProvider = { false },
            eventSender = HandoffEventSender { true },
            onHandoffStateChanged = { if (it != null) startedLatch.countDown() },
            handoffIdFactory = { "ho-engine-001" },
            pollIntervalMs = 20L,
        )

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "ok")
                }
            },
            isPausedProvider = { false },
            passwordHandoffCoordinator = coordinator,
            nowSecProvider = { now },
        )

        val outcomeRef = AtomicReference<HandoffOutcome?>()
        val worker = Thread {
            outcomeRef.set(
                coordinator.performHandoff(
                    action = "ui.input",
                    packageName = "com.example.forum",
                    reason = PasswordHandoffPolicy.REASON_PASSWORD_INPUT,
                    taskId = "task-blocked-1",
                ),
            )
        }
        worker.start()
        assertTrue(startedLatch.await(2, TimeUnit.SECONDS))

        val resumeReqEnv = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-resume-fast-001",
            seq = 1L,
            senderId = config.brainId,
            recipientId = config.deviceId,
            innerPayloadJson = """{"action":"handoff.resume","params":{"handoff_id":"ho-engine-001"},"requires_approval":false}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = io.github.wonceylan.wishghost.crypto.PublicKeyCodec.fromSpkiBase64(
                phoneKeys.getEcdhPublicKeySpkiBase64(),
                "phone_ecdh_pubkey",
            ),
            issuedAtSec = now,
            ttlSeconds = 60L,
        )

        val responseRaw = engine.onEncryptedEnvelopeReceived(
            EnvelopeCodec.encodeEnvelopeJson(resumeReqEnv),
        )
        assertNotNull(responseRaw)

        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = responseRaw!!,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = config.deviceId,
            expectedRecipientId = config.brainId,
            senderSignPubKey = io.github.wonceylan.wishghost.crypto.PublicKeyCodec.fromSpkiBase64(
                phoneKeys.getSignPublicKeySpkiBase64(),
                "phone_sign_pubkey",
            ),
            recipientKeys = brainKeys,
            nowSec = now,
        )
        val respJson = opened.innerJson
        assertEquals(true, respJson["ok"]?.jsonPrimitive?.booleanOrNull)
        assertEquals(ErrorCodes.OK, respJson["code"]?.jsonPrimitive?.contentOrNull)
        assertEquals("ho-engine-001", respJson["data"]?.jsonObject?.get("handoff_id")?.jsonPrimitive?.contentOrNull)

        worker.join(2_000L)
        assertEquals(HandoffOutcomeStatus.RESUMED, outcomeRef.get()?.status)
    }

    @Test
    fun `encrypted handoff event and audit logs never capture or leak secrets and block blacklisted packages`() {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val seqStore = InMemoryEventSeqStore()
        val now = 1_800_003_000L
        val sentEnvelopes = mutableListOf<String>()

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        val sender = EncryptedHandoffEventSender(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = seqStore,
            isPausedProvider = { false },
            envelopeSender = { raw ->
                sentEnvelopes.add(raw)
                true
            },
            nowSecProvider = { now },
            taskIdFactory = { "evt-ho-test-0001" },
        )

        // Blacklisted package must never emit event.handoff
        val blockedSent = sender.sendHandoffEvent(
            HandoffEventPayload(
                handoffId = "ho-blocked-1",
                taskId = "task-blocked",
                packageName = "com.eg.android.AlipayGphone",
                reason = PasswordHandoffPolicy.REASON_PASSWORD_INPUT,
                timeoutSec = 180L,
            ),
        )
        assertFalse(blockedSent)
        assertTrue(sentEnvelopes.isEmpty())

        // Normal app emits encrypted event.handoff containing ONLY non-sensitive metadata
        val secretSample = "MySuperSecretPass!987654"
        val otpSample = "482910"
        val allowedSent = sender.sendHandoffEvent(
            HandoffEventPayload(
                handoffId = "ho-safe-001",
                taskId = "task-safe-001",
                packageName = "com.example.forum",
                reason = PasswordHandoffPolicy.REASON_OTP_INPUT,
                timeoutSec = 180L,
                displayId = 2,
                fromVirtualDisplay = true,
                broughtToMainDisplay = true,
            ),
        )
        assertTrue(allowedSent)
        assertEquals(1, sentEnvelopes.size)

        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = sentEnvelopes.single(),
            expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_HANDOFF,
            expectedSenderId = config.deviceId,
            expectedRecipientId = config.brainId,
            senderSignPubKey = io.github.wonceylan.wishghost.crypto.PublicKeyCodec.fromSpkiBase64(
                phoneKeys.getSignPublicKeySpkiBase64(),
                "phone_sign_pubkey",
            ),
            recipientKeys = brainKeys,
            nowSec = now,
        )
        val payloadObj = opened.innerJson
        val payloadText = payloadObj.toString()
        val allowedKeys = setOf(
            "event",
            "handoff_id",
            "task_id",
            "package_name",
            "reason",
            "timeout_sec",
            "display_id",
            "from_virtual_display",
            "brought_to_main_display",
        )
        assertEquals(allowedKeys, payloadObj.keys)
        assertEquals("handoff", payloadObj["event"]?.jsonPrimitive?.contentOrNull)
        assertFalse(payloadText.contains(secretSample))
        assertFalse(payloadText.contains(otpSample))

        // Verify SensitiveDataRedactor also redacts password and OTP values on UI nodes
        val redactedPassword = SensitiveDataRedactor.redactNodeText(
            value = secretSample,
            isPassword = true,
            className = "android.widget.EditText",
            viewIdResourceName = "com.example.forum:id/et_password",
            hintText = "请输入密码",
            isEditable = true,
        )
        assertTrue(redactedPassword.redactedCount > 0)
        assertEquals(SensitiveDataRedactor.REDACTED_PLACEHOLDER, redactedPassword.text)
        assertFalse(redactedPassword.text.orEmpty().contains(secretSample))

        val redactedOtp = SensitiveDataRedactor.redactNodeText(
            value = "您的验证码是 $otpSample，5分钟内有效",
            isPassword = false,
            className = "android.widget.EditText",
            viewIdResourceName = "com.example.forum:id/et_otp",
            hintText = "短信验证码",
            isEditable = true,
        )
        assertTrue(redactedOtp.redactedCount > 0)
        assertEquals(SensitiveDataRedactor.REDACTED_PLACEHOLDER, redactedOtp.text)
        assertFalse(redactedOtp.text.orEmpty().contains(otpSample))
    }
}
