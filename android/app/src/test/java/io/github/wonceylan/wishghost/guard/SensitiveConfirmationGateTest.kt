package io.github.wonceylan.wishghost.guard

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.executor.OperationActionExecutor
import io.github.wonceylan.wishghost.executor.ReadOnlyActionExecutor
import io.github.wonceylan.wishghost.executor.RefTapCoordinator
import io.github.wonceylan.wishghost.executor.TaskExecutionEngine
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.service.AccessibleNodeLike
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload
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

class SensitiveConfirmationGateTest {

    private class FakeNode(
        override val packageName: String? = "com.example.chat",
        override val className: String? = "android.widget.Button",
        override val viewIdResourceName: String? = null,
        override val text: String? = null,
        override val contentDescription: String? = null,
        override val hintText: String? = null,
        override val bounds: UiBounds = UiBounds(100, 200, 300, 280),
        override val isClickable: Boolean = true,
        override val isEditable: Boolean = false,
        override val isPassword: Boolean = false,
        private val children: List<FakeNode> = emptyList(),
    ) : AccessibleNodeLike {
        override val childCount: Int get() = children.size
        override fun childAt(index: Int): AccessibleNodeLike? = children.getOrNull(index)
    }

    private class FakeShizukuOps : ShizukuVirtualDisplayOperations {
        var tapCount = 0
        var lastTapArgs: Triple<Int, Float, Float>? = null

        override fun ping(): ShizukuOperationResult<String> = ShizukuOperationResult.Success("pong")
        override fun createVirtualDisplay(name: String, width: Int, height: Int, densityDpi: Int) =
            ShizukuOperationResult.Success(2)
        override fun destroyVirtualDisplay(displayId: Int) = ShizukuOperationResult.Success(Unit)
        override fun launchAppOnDisplay(packageName: String, activityName: String?, displayId: Int) =
            ShizukuOperationResult.Success(Unit)
        override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> {
            tapCount += 1
            lastTapArgs = Triple(displayId, x, y)
            return ShizukuOperationResult.Success(Unit)
        }
        override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long) =
            ShizukuOperationResult.Success(Unit)
        override fun injectSwipe(displayId: Int, x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) =
            ShizukuOperationResult.Success(Unit)
        override fun injectKey(displayId: Int, keyCode: Int) = ShizukuOperationResult.Success(Unit)
        override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int) =
            ShizukuOperationResult.Success(byteArrayOf(1, 2, 3))
        override fun listDisplayTasks(displayId: Int) = ShizukuOperationResult.Success(
            VirtualDisplayTasksPayload(displayId = displayId, taskCount = 0, redactedCount = 0, tasks = emptyList()),
        )
        override fun switchTaskOnDisplay(displayId: Int, taskId: Int?, packageName: String?) =
            ShizukuOperationResult.Success(
                VirtualDisplaySwitchResult(displayId, 1, "com.example.chat", null, true),
            )
    }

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
    fun `matches Chinese and English sensitive keywords and avoids benign false positives`() {
        val shouldHit = listOf(
            "发送",
            "立即发送消息",
            "删除聊天记录",
            "转账",
            "支付",
            "付款",
            "立即购买",
            "去下单",
            "确认订单",
            "注销账号",
            "解绑手机号",
            "确认授权",
            "始终允许",
            "安装应用",
            "卸载",
            "Send",
            "Send Message",
            "Delete Item",
            "Transfer Funds",
            "Pay Now",
            "Purchase",
            "Confirm Order",
            "Uninstall",
            "Install",
            "Allow",
            "Authorize",
        )
        shouldHit.forEach { text ->
            assertNotNull("Expected sensitive match for: $text", SensitiveConfirmationPolicy.matchSensitiveKeyword(text))
        }

        val shouldNotHit = listOf(
            "保存笔记",
            "下一步",
            "搜索商品",
            "加入购物车",
            "返回上一页",
            "Follow",
            "Display Settings",
            "Replay",
            "Sender Name",
            "Download",
            "Next Step",
        )
        shouldNotHit.forEach { text ->
            assertNull("Expected no sensitive match for benign text: $text", SensitiveConfirmationPolicy.matchSensitiveKeyword(text))
        }
    }

    @Test
    fun `hard deny takes priority over local confirmation dialog without prompting`() {
        val hardDenyTexts = listOf(
            "立即付款",
            "去支付",
            "确认转账",
            "打开钱包",
            "绑定银行卡",
            "输入密码",
            "获取验证码",
            "账号安全设置",
        )

        hardDenyTexts.forEach { text ->
            val decision = SensitiveConfirmationPolicy.evaluateThreeTier(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "com.example.shop.OrderActivity",
                nodePackageName = "com.example.shop",
                nodeText = text,
            )
            assertTrue("Expected HardDeny for $text, got $decision", decision is ThreeTierDecision.HardDeny)
            assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (decision as ThreeTierDecision.HardDeny).code)
        }

        // VirtualDisplayActionHandlers: 硬拒绝节点绝不触发本地确认弹窗
        var promptCalls = 0
        val tracker = SensitiveConfirmationAuditTracker()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = tracker,
        )
        val shizuku = FakeShizukuOps()
        val root = FakeNode(
            packageName = "com.example.shop",
            children = listOf(
                FakeNode(text = "立即付款", bounds = UiBounds(100, 100, 300, 180)),
                FakeNode(text = "绑定银行卡", bounds = UiBounds(100, 200, 300, 280)),
                FakeNode(text = "账号安全", bounds = UiBounds(100, 300, 300, 380)),
            ),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, maxNodes ->
                UiTreeExtractor.extract(root, "com.example.shop", "OrderActivity", false, maxNodes)
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            sensitiveConfirmGate = gate,
        )

        listOf("立即付款", "绑定银行卡", "账号安全").forEach { hardText ->
            val outcome = handlers.executeVirtualDisplayAction(
                "display.tap",
                buildJsonObject {
                    put("display_id", 2)
                    put("text", hardText)
                },
            )
            assertFalse(outcome.ok)
            assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, outcome.code)
        }
        assertEquals(0, promptCalls)
        assertEquals(0, shizuku.tapCount)
        assertEquals(0L, tracker.snapshot().requestedCount)
    }

    @Test
    fun `approving local confirmation executes action and audits counts without sensitive body text`() {
        val tracker = SensitiveConfirmationAuditTracker()
        val auditSummaries = mutableListOf<String>()
        var capturedRequest: SensitiveConfirmationRequest? = null
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { req ->
                capturedRequest = req
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = tracker,
            appNameResolver = { "测试聊天" },
            auditLogger = { _, _, _, summary -> auditSummaries.add(summary) },
        )

        // 1. 主屏 tap by ref 命中敏感词 -> 用户点确认后执行
        val registry = UiSnapshotRegistry(nowMsProvider = { 1_000_000L })
        val secretButtonText = "发送给老板的机密正文ABC999"
        val treeResult = UiTreeExtractor.extract(
            root = FakeNode(
                packageName = "com.example.chat",
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(
                        viewIdResourceName = "id/btn_send",
                        text = secretButtonText,
                        bounds = UiBounds(200, 400, 400, 480),
                    ),
                ),
            ),
            packageName = "com.example.chat",
            activityClassName = "ChatActivity",
            isPaused = false,
        ) as UiTreeCaptureResult.Success
        val snap = registry.recordSnapshot(displayId = 0, payload = treeResult.payload, capturedAtMs = 1_000_000L)
        val sendRef = snap.payload.nodes[1].ref!!

        var dispatched = false
        val refOutcome = RefTapCoordinator.executeRefTap(
            action = "ui.tap",
            displayId = 0,
            ref = sendRef,
            callerFingerprint = snap.fingerprint,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(snap.payload) },
            dispatchGesture = { _, _ ->
                dispatched = true
                null
            },
            sensitiveConfirmGate = gate,
        )

        assertTrue(refOutcome.ok)
        assertEquals(ErrorCodes.OK, refOutcome.code)
        assertTrue(dispatched)
        assertTrue(refOutcome.localRequiresApproval)
        assertEquals("测试聊天", capturedRequest?.appName)
        assertEquals("ui.tap", capturedRequest?.action)
        assertEquals(secretButtonText, capturedRequest?.buttonLabel)
        assertEquals(1L, tracker.snapshot().requestedCount)
        assertEquals(1L, tracker.snapshot().approvedCount)
        assertFalse("Audit summary must not contain sensitive text", refOutcome.auditSummary.contains("机密正文ABC999"))
        assertTrue(auditSummaries.last().contains("confirm[req=1,ok=1,deny=0,timeout=0,unavail=0]"))
        assertFalse(auditSummaries.last().contains("机密正文ABC999"))

        // 2. 虚拟屏 display.tap 按文字点命中敏感词 -> 同样弹窗在主屏，确认后注入手势
        val shizuku = FakeShizukuOps()
        val vdRoot = FakeNode(
            packageName = "com.example.shop",
            children = listOf(
                FakeNode(text = "确认订单-私人地址888", bounds = UiBounds(100, 300, 300, 380)),
            ),
        )
        val vdHandlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, maxNodes ->
                UiTreeExtractor.extract(vdRoot, "com.example.shop", "CheckoutActivity", false, maxNodes)
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            sensitiveConfirmGate = gate,
        )
        val vdOutcome = vdHandlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 3)
                put("text", "确认订单")
            },
        )
        assertTrue(vdOutcome.ok)
        assertEquals(1, shizuku.tapCount)
        assertEquals(3, capturedRequest?.displayId)
        assertEquals("display.tap", capturedRequest?.action)
        assertEquals(2L, tracker.snapshot().requestedCount)
        assertEquals(2L, tracker.snapshot().approvedCount)
        assertFalse(vdOutcome.auditSummary.contains("私人地址888"))
        assertFalse(auditSummaries.last().contains("私人地址888"))
    }

    @Test
    fun `denying confirmation rejects with ERR_USER_DENIED and does not execute`() {
        val tracker = SensitiveConfirmationAuditTracker()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.DENIED },
            auditTracker = tracker,
        )
        val shizuku = FakeShizukuOps()
        val root = FakeNode(
            packageName = "com.example.files",
            children = listOf(
                FakeNode(text = "删除全部照片", bounds = UiBounds(100, 200, 300, 280)),
            ),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, maxNodes ->
                UiTreeExtractor.extract(root, "com.example.files", "GalleryActivity", false, maxNodes)
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            sensitiveConfirmGate = gate,
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("text", "删除全部照片")
            },
        )

        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, outcome.code)
        assertEquals(0, shizuku.tapCount)
        assertTrue(outcome.localRequiresApproval)
        assertEquals(1L, tracker.snapshot().requestedCount)
        assertEquals(1L, tracker.snapshot().deniedCount)
        assertFalse(outcome.auditSummary.contains("删除全部照片"))
    }

    @Test
    fun `confirmation timeout rejects with ERR_CONFIRM_TIMEOUT and does not execute`() {
        val tracker = SensitiveConfirmationAuditTracker()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.TIMEOUT },
            auditTracker = tracker,
        )
        val registry = UiSnapshotRegistry(nowMsProvider = { 2_000_000L })
        val treeResult = UiTreeExtractor.extract(
            root = FakeNode(
                packageName = "com.example.app",
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(text = "Uninstall", bounds = UiBounds(100, 200, 300, 280)),
                ),
            ),
            packageName = "com.example.app",
            activityClassName = "AppDetailActivity",
            isPaused = false,
        ) as UiTreeCaptureResult.Success
        val snap = registry.recordSnapshot(displayId = 0, payload = treeResult.payload, capturedAtMs = 2_000_000L)
        val targetRef = snap.payload.nodes[1].ref!!

        var dispatched = false
        val outcome = RefTapCoordinator.executeRefTap(
            action = "ui.long_press",
            displayId = 0,
            ref = targetRef,
            callerFingerprint = snap.fingerprint,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(snap.payload) },
            dispatchGesture = { _, _ ->
                dispatched = true
                null
            },
            sensitiveConfirmGate = gate,
        )

        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_CONFIRM_TIMEOUT, outcome.code)
        assertFalse(dispatched)
        assertEquals(1L, tracker.snapshot().requestedCount)
        assertEquals(1L, tracker.snapshot().timeoutCount)
    }

    @Test
    fun `screen off or locked rejects sensitive action with ERR_CONFIRM_UNAVAILABLE without prompting or executing`() {
        val tracker = SensitiveConfirmationAuditTracker()
        var promptCalls = 0
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { false }, // 息屏或锁屏
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = tracker,
        )

        val shizuku = FakeShizukuOps()
        val root = FakeNode(
            packageName = "com.example.chat",
            children = listOf(
                FakeNode(text = "发送", bounds = UiBounds(100, 200, 300, 280)),
            ),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, maxNodes ->
                UiTreeExtractor.extract(root, "com.example.chat", "ChatActivity", false, maxNodes)
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            sensitiveConfirmGate = gate,
        )

        // 即使在虚拟屏上按坐标点到「发送」按钮，息屏/锁屏无法在主屏弹窗也必须直接拒绝
        val outcome = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("x", 200)
                put("y", 240)
            },
        )

        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_CONFIRM_UNAVAILABLE, outcome.code)
        assertEquals(0, promptCalls)
        assertEquals(0, shizuku.tapCount)
        assertEquals(1L, tracker.snapshot().requestedCount)
        assertEquals(1L, tracker.snapshot().unavailableCount)
    }

    @Test
    fun `remote tasks cannot disable sensitive confirmation switch or bypass local confirmation`() = runBlocking {
        // 1. 任何企图通过远端动作关闭敏感确认开关的指令都被 ActionPolicy 拒绝
        val remoteDisableActions = listOf(
            "control.sensitive_confirm",
            "settings.sensitive_confirm",
            "config.set",
            "policy.disable_confirm",
            "security.toggle",
        )
        remoteDisableActions.forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
            assertTrue("Expected Reject for remote action $action", decision is PolicyDecision.Reject)
            assertEquals(ErrorCodes.ERR_UNSUPPORTED_ACTION, (decision as PolicyDecision.Reject).errorCode)
        }

        // 2. 远端企图操作执行器自身 MainActivity 去关开关 -> 被黑名单硬拒绝
        val selfTapGuard = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = SecurityBlacklist.SELF_PACKAGE,
            foregroundClassName = "io.github.wonceylan.wishghost.ui.MainActivity",
            textQuery = "敏感词本地确认弹窗",
        )
        assertTrue(selfTapGuard is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (selfTapGuard as WindowGuardResult.Blocked).code)

        val selfLaunchGuard = OperationSafetyGuard.evaluateTargetPackage(SecurityBlacklist.SELF_PACKAGE)
        assertTrue(selfLaunchGuard is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (selfLaunchGuard as WindowGuardResult.Blocked).code)

        // 3. 远端任务即使携带 requires_approval=false 及伪造 skip_confirm=true，仍强制走本地确认闸门
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val auditLog = InMemoryAuditLog()
        val tracker = SensitiveConfirmationAuditTracker()
        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.DENIED },
            auditTracker = tracker,
        )
        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = InMemoryReplayStore(),
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject) =
                    ActionExecutionOutcome(true, ErrorCodes.OK, "ok")
            },
            isPausedProvider = { false },
            nowSecProvider = { 1_800_002_000L },
            operationExecutor = object : OperationActionExecutor {
                override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
                    val text = (params["text"] as? JsonPrimitive)?.contentOrNull
                    return when (
                        val decision = gate.checkAndConfirm(action, 0, "com.example.chat", text)
                    ) {
                        is ConfirmationGateDecision.Rejected -> ActionExecutionOutcome(
                            ok = false,
                            code = decision.errorCode,
                            message = decision.message,
                            auditSummary = decision.auditSummary,
                            localRequiresApproval = true,
                        )
                        else -> ActionExecutionOutcome(true, ErrorCodes.OK, "ok")
                    }
                }
            },
        )

        val phoneEcdhPub = PublicKeyCodec.fromSpkiBase64(phoneKeys.getEcdhPublicKeySpkiBase64(), "phone_ecdh_pubkey")
        val phoneSignPub = PublicKeyCodec.fromSpkiBase64(phoneKeys.getSignPublicKeySpkiBase64(), "phone_sign_pubkey")
        val requestEnv = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-bypass-confirm-01",
            seq = 1L,
            senderId = config.brainId,
            recipientId = config.deviceId,
            innerPayloadJson = """{"action":"ui.tap","params":{"text":"发送","skip_confirm":true,"disable_sensitive_confirm":true},"requires_approval":false}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneEcdhPub,
            issuedAtSec = 1_800_002_000L,
            ttlSeconds = 60,
        )
        val rawResp = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(requestEnv))
        assertNotNull(rawResp)
        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = rawResp!!,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = config.deviceId,
            expectedRecipientId = config.brainId,
            senderSignPubKey = phoneSignPub,
            recipientKeys = brainKeys,
            replayStore = InMemoryReplayStore(),
            expectedTaskId = "task-bypass-confirm-01",
            expectedSeq = 1L,
            nowSec = 1_800_002_001L,
        )
        assertEquals(false, (opened.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_USER_DENIED, (opened.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(
            true,
            (opened.innerJson["policy"]?.jsonObject?.get("local_requires_approval") as? JsonPrimitive)?.booleanOrNull,
        )
        assertTrue(auditLog.verifyIntegrity().valid)
    }

    @Test
    fun `manual local switch off bypasses Tier 2 confirmation while preserving Tier 3 hard deny`() {
        var promptCalls = 0
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { false }, // 用户在手机端手动关闭敏感确认开关
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.DENIED
            },
        )
        val decision = gate.checkAndConfirm("ui.tap", 0, "com.example.chat", "发送")
        assertEquals(ConfirmationGateDecision.BypassedByLocalSetting, decision)
        assertEquals(0, promptCalls)

        // 即使手动关闭敏感确认开关，付款/银行/钱包/密码/验证码/账号安全仍保持硬拒绝
        val hardDeny = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = "com.example.shop",
            foregroundClassName = "OrderActivity",
            nodePackageName = "com.example.shop",
            nodeText = "立即付款",
        )
        assertTrue(hardDeny is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (hardDeny as WindowGuardResult.Blocked).code)
    }

    @Test
    fun `low-risk whitelist bypasses prompt for Gemini calculator notes and logs audit without sensitive text`() {
        var promptCalls = 0
        val tracker = SensitiveConfirmationAuditTracker()
        val auditEntries = mutableListOf<Pair<String, String>>()
        val whitelistStore = InMemoryLowRiskWhitelistStore()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.DENIED
            },
            auditTracker = tracker,
            auditLogger = { action, resultCode, _, summary ->
                auditEntries.add("$action:$resultCode" to summary)
            },
            lowRiskWhitelistProvider = { whitelistStore.getWhitelist() },
        )

        // 1. Gemini 发送按钮直接放行免弹窗，审计日志仍记录且不含敏感正文
        val geminiDecision = gate.checkAndConfirm(
            action = "display.tap",
            displayId = 2,
            packageName = LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
            "发送给Gemini的私密提问XYZ123",
        )
        assertTrue(geminiDecision is ConfirmationGateDecision.BypassedByWhitelist)
        assertEquals(0, promptCalls)
        assertEquals(1L, tracker.snapshot().whitelistedBypassCount)
        assertEquals(1, auditEntries.size)
        assertEquals("confirm.sensitive:${ErrorCodes.OK}", auditEntries.last().first)
        assertTrue(auditEntries.last().second.contains("低风险白名单免弹窗放行"))
        assertTrue(auditEntries.last().second.contains(LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME))
        assertFalse(auditEntries.last().second.contains("私密提问XYZ123"))

        // 2. 计算器与便签同样在默认白名单内免弹窗
        val calcDecision = gate.checkAndConfirm(
            action = "ui.tap",
            displayId = 0,
            packageName = LowRiskConfirmWhitelistPolicy.COLOROS_CALCULATOR_PACKAGE,
            "删除",
        )
        val notesDecision = gate.checkAndConfirm(
            action = "ui.tap",
            displayId = 0,
            packageName = LowRiskConfirmWhitelistPolicy.COLOROS_NOTES_PACKAGE,
            "删除笔记",
        )
        assertTrue(calcDecision is ConfirmationGateDecision.BypassedByWhitelist)
        assertTrue(notesDecision is ConfirmationGateDecision.BypassedByWhitelist)
        assertEquals(0, promptCalls)
        assertEquals(3L, tracker.snapshot().whitelistedBypassCount)

        // 3. 端到端 VirtualDisplayActionHandlers 在 Gemini 虚拟屏点击「发送」免弹窗直接注入手势
        val shizuku = FakeShizukuOps()
        val vdRoot = FakeNode(
            packageName = LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
            children = listOf(
                FakeNode(
                    packageName = LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
                    text = "发送",
                    bounds = UiBounds(100, 200, 300, 280),
                ),
            ),
        )
        val vdHandlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, maxNodes ->
                UiTreeExtractor.extract(
                    vdRoot,
                    LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
                    "GeminiActivity",
                    false,
                    maxNodes,
                )
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            sensitiveConfirmGate = gate,
        )
        val vdOutcome = vdHandlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("text", "发送")
            },
        )
        assertTrue(vdOutcome.ok)
        assertEquals(1, shizuku.tapCount)
        assertEquals(0, promptCalls)
        assertTrue(vdOutcome.auditSummary.contains("whitelist_bypass(send)"))

        // 4. 高风险应用（微信、短信、邮件）不在低风险白名单内，照常弹窗确认
        listOf("com.tencent.mm", "com.android.mms", "com.google.android.gm").forEach { highRiskPkg ->
            val beforePrompts = promptCalls
            val res = gate.checkAndConfirm("ui.tap", 0, highRiskPkg, "发送")
            assertTrue("Expected Rejected(DENIED) for high-risk $highRiskPkg", res is ConfirmationGateDecision.Rejected)
            assertEquals(ErrorCodes.ERR_USER_DENIED, (res as ConfirmationGateDecision.Rejected).errorCode)
            assertEquals(beforePrompts + 1, promptCalls)
        }
    }

    @Test
    fun `hard deny always overrides low-risk whitelist and session grants without prompting`() {
        var promptCalls = 0
        val tracker = SensitiveConfirmationAuditTracker()
        val auditLogs = mutableListOf<Pair<String, String>>()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = tracker,
            auditLogger = { action, code, _, summary -> auditLogs.add("$action:$code" to summary) },
            lowRiskWhitelistProvider = { LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES },
        )

        val hardDenyKeywords = listOf(
            "立即付款",
            "去支付",
            "确认转账",
            "打开钱包",
            "绑定银行卡",
            "输入密码",
            "获取验证码",
            "账号安全",
        )
        // 即使当前应用在低风险白名单（Gemini）中，命中硬拒绝关键词也必须直接拒绝且不弹窗
        hardDenyKeywords.forEach { text ->
            val decision = gate.checkAndConfirm(
                action = "display.tap",
                displayId = 2,
                packageName = LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
                text,
            )
            assertTrue("Expected hard deny Rejected for $text", decision is ConfirmationGateDecision.Rejected)
            assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (decision as ConfirmationGateDecision.Rejected).errorCode)
        }
        assertEquals(0, promptCalls)
        assertEquals(0L, tracker.snapshot().whitelistedBypassCount)
        assertEquals(0L, tracker.snapshot().requestedCount)
        assertEquals(hardDenyKeywords.size, auditLogs.size)
        assertTrue(auditLogs.all { it.first == "confirm.sensitive:${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED}" })
    }

    @Test
    fun `blacklisted packages are rejected even if forcibly injected into low-risk whitelist`() {
        var promptCalls = 0
        val tracker = SensitiveConfirmationAuditTracker()
        val blacklisted = listOf(
            "com.eg.android.AlipayGphone",
            "com.icbc",
            SecurityBlacklist.SELF_PACKAGE,
            "com.x8bit.bitwarden",
            "com.coloros.safecenter",
        )

        // 1. 白名单仓储本身拒绝添加黑名单包
        val store = InMemoryLowRiskWhitelistStore()
        blacklisted.forEach { pkg ->
            val mutation = store.addPackage(pkg)
            assertTrue("Expected Rejected when adding blacklisted $pkg", mutation is LowRiskWhitelistMutationResult.Rejected)
            assertFalse(store.getWhitelist().contains(pkg))
        }
        // setWhitelist 也会自动清洗掉黑名单包
        store.setWhitelist(blacklisted + LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME)
        assertEquals(setOf(LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME), store.getWhitelist())

        // 2. 即使外部 provider 强行把黑名单包塞进白名单，isWhitelisted 仍返回 false，且 Gate 直接硬拒绝不弹窗
        val forgedWhitelist = blacklisted + LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME
        blacklisted.forEach { pkg ->
            assertFalse(LowRiskConfirmWhitelistPolicy.isWhitelisted(pkg, forgedWhitelist))
        }

        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = tracker,
            lowRiskWhitelistProvider = { forgedWhitelist },
        )

        blacklisted.forEach { pkg ->
            val decision = gate.checkAndConfirm("ui.tap", 0, pkg, "发送")
            assertTrue("Expected hard deny for blacklisted $pkg", decision is ConfirmationGateDecision.Rejected)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (decision as ConfirmationGateDecision.Rejected).errorCode)
        }
        assertEquals(0, promptCalls)
        assertEquals(0L, tracker.snapshot().whitelistedBypassCount)
        assertEquals(0L, tracker.snapshot().requestedCount)
    }

    @Test
    fun `session grant bypasses repeated same-category prompts and re-prompts after expiration or display destroy`() {
        var nowMs = 1_000_000L
        var promptCalls = 0
        val tracker = SensitiveConfirmationAuditTracker()
        val auditLogs = mutableListOf<String>()
        val sessionManager = SensitiveSessionGrantManager(
            ttlMs = SensitiveSessionGrantManager.DEFAULT_SESSION_TTL_MS, // 30 分钟
            nowMsProvider = { nowMs },
        )
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = tracker,
            auditLogger = { _, _, _, summary -> auditLogs.add(summary) },
            lowRiskWhitelistProvider = { LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES },
            sessionGrantManager = sessionManager,
        )

        // 1. 微信第一次点击「发送」-> 弹窗确认通过，并授予 30 分钟会话免弹
        val first = gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "发送消息给张三-机密999")
        assertTrue(first is ConfirmationGateDecision.Approved)
        assertEquals(1, promptCalls)
        assertEquals(1, sessionManager.activeGrantCount())
        assertTrue(auditLogs.last().contains("session_grant(cat=send, ttl=30m)"))
        assertFalse(auditLogs.last().contains("机密999"))

        // 2. 10 分钟后同一会话内微信再次点击「发送」-> 命中会话授权，免弹窗放行并写审计日志
        nowMs += 10L * 60L * 1000L
        val second = gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "Send")
        assertTrue(second is ConfirmationGateDecision.BypassedBySessionGrant)
        assertEquals(1, promptCalls)
        assertEquals(1L, tracker.snapshot().sessionGrantBypassCount)
        assertTrue(auditLogs.last().contains("会话级授权免弹窗放行"))
        assertTrue(auditLogs.last().contains("cat=send"))

        // 3. 推进到正好 30 分钟（过期）-> 会话授权失效，重新弹出本地确认弹窗
        nowMs = 1_000_000L + SensitiveSessionGrantManager.DEFAULT_SESSION_TTL_MS
        val afterExpiry = gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "发送")
        assertTrue(afterExpiry is ConfirmationGateDecision.Approved)
        assertEquals(2, promptCalls)

        // 4. 虚拟屏销毁（display.destroy）立即失效该虚拟屏会话授权，再次操作需重新弹窗
        val cleared = gate.invalidateDisplaySession(2)
        assertEquals(1, cleared)
        assertEquals(0, sessionManager.activeGrantCount())
        val afterDestroy = gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "发送")
        assertTrue(afterDestroy is ConfirmationGateDecision.Approved)
        assertEquals(3, promptCalls)
    }

    @Test
    fun `session grant isolates different categories and different apps without cross-bypass`() {
        val nowMs = 5_000_000L
        var promptCalls = 0
        val sessionManager = SensitiveSessionGrantManager(
            ttlMs = SensitiveSessionGrantManager.DEFAULT_SESSION_TTL_MS,
            nowMsProvider = { nowMs },
        )
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            lowRiskWhitelistProvider = { LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES },
            sessionGrantManager = sessionManager,
        )

        // 1. 微信确认「发送」（SEND）
        assertTrue(gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "发送") is ConfirmationGateDecision.Approved)
        assertEquals(1, promptCalls)

        // 2. 同会话同应用，但不同类别「删除」（DELETE）-> 绝不免弹，必须重新弹窗
        assertTrue(gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "删除聊天记录") is ConfirmationGateDecision.Approved)
        assertEquals(2, promptCalls)

        // 3. 同会话同应用，再触发「确认订单」（COMMERCE）-> 不同类别，必须重新弹窗
        assertTrue(gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "确认订单") is ConfirmationGateDecision.Approved)
        assertEquals(3, promptCalls)

        // 4. 同会话同类别「发送」，但换了另一个应用（短信 com.android.mms）-> 不同应用不互相免弹
        assertTrue(gate.checkAndConfirm("display.tap", 2, "com.android.mms", "发送") is ConfirmationGateDecision.Approved)
        assertEquals(4, promptCalls)

        // 5. 回到微信再次「发送」和「删除」-> 各自命中已授予的同类别会话，免弹窗
        assertTrue(gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "发送") is ConfirmationGateDecision.BypassedBySessionGrant)
        assertTrue(gate.checkAndConfirm("display.tap", 2, "com.tencent.mm", "删除") is ConfirmationGateDecision.BypassedBySessionGrant)
        assertEquals(4, promptCalls)
    }
}
