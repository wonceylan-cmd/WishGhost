package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.guard.DangerousPermissionCategory
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HandoffTriggerDecision
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationAuditTracker
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.BlackFrameAnalysis
import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import io.github.wonceylan.wishghost.ocr.OcrRawBlock
import io.github.wonceylan.wishghost.ocr.OcrRecognitionResult
import io.github.wonceylan.wishghost.ocr.OnDeviceOcrEngine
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
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class PermissionSwitchExecutorBypassTest {

    @Before
    fun setUp() {
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.auditLogger = null
    }

    @After
    fun tearDown() {
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.auditLogger = null
    }

    private fun makeTree(
        pkg: String = "com.example.shop",
        activity: String = "CheckoutActivity",
        nodes: List<UiNodeSnapshot>,
        capturedAtMs: Long = 1_000_000L,
    ): UiTreePayload = UiSnapshotProcessor.annotateTree(
        UiTreePayload(
            packageName = pkg,
            activityClassName = activity,
            nodeCount = nodes.size,
            truncated = false,
            redactedCount = nodes.count { it.redacted },
            nodes = nodes,
        ),
        capturedAtMs = capturedAtMs,
    )

    private fun makeNode(
        index: Int,
        text: String? = null,
        desc: String? = null,
        viewId: String? = null,
        className: String = "android.widget.Button",
        bounds: UiBounds = UiBounds(100, 200, 300, 280),
        clickable: Boolean = true,
        editable: Boolean = false,
        password: Boolean = false,
        redacted: Boolean = false,
    ): UiNodeSnapshot = UiNodeSnapshot(
        index = index,
        parentIndex = if (index == 0) -1 else 0,
        className = className,
        viewId = viewId,
        text = text,
        contentDescription = desc,
        bounds = bounds,
        clickable = clickable,
        editable = editable,
        password = password,
        redacted = redacted,
    )

    private class GateHarness {
        var promptCount: Int = 0
        val auditEvents = mutableListOf<Pair<String, String>>()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCount += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            auditLogger = { action, code, _, summary ->
                auditEvents += action to "$code|$summary"
            },
            sessionGrantManager = null,
        )

        fun bypassAudits(): List<Pair<String, String>> =
            auditEvents.filter { it.first == DangerousPermissionSwitches.AUDIT_ACTION_BYPASS }

        fun clear() {
            promptCount = 0
            auditEvents.clear()
        }
    }

    private fun fakeShizuku(tapped: MutableList<Triple<Int, Float, Float>> = mutableListOf()): ShizukuVirtualDisplayOperations =
        object : ShizukuVirtualDisplayOperations {
            override fun ping() = ShizukuOperationResult.Success("pong")
            override fun createVirtualDisplay(name: String, width: Int, height: Int, densityDpi: Int) =
                ShizukuOperationResult.Success(2)
            override fun destroyVirtualDisplay(displayId: Int) = ShizukuOperationResult.Success(Unit)
            override fun launchAppOnDisplay(packageName: String, activityName: String?, displayId: Int) =
                ShizukuOperationResult.Success(Unit)
            override fun listDisplayTasks(displayId: Int) =
                ShizukuOperationResult.Success(VirtualDisplayTasksPayload(displayId, 0, 0, emptyList()))
            override fun switchTaskOnDisplay(displayId: Int, taskId: Int?, packageName: String?) =
                ShizukuOperationResult.Success(VirtualDisplaySwitchResult(displayId, 1, "com.example.shop", null, true))
            override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> {
                tapped.add(Triple(displayId, x, y))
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

    private fun fakeOcrEngine(vararg blocks: OcrRawBlock): OnDeviceOcrEngine =
        object : OnDeviceOcrEngine {
            override val engineName: String = "fake-ocr"
            override val isAvailable: Boolean = true
            override fun recognize(frame: OcrImageFrame): OcrRecognitionResult =
                OcrRecognitionResult.Success(
                    engineName = engineName,
                    rawBlocks = blocks.toList(),
                )
        }

    private val nonBlackFrame = BlackFrameAnalysis(
        isBlackFrame = false,
        sampleCount = 16,
        meanLuminance = 128.0,
        luminanceVariance = 500.0,
        reason = "ok",
    )

    @Test
    fun `OperationSafetyGuard pure helpers respect category isolation and mixed keywords`() {
        val noneOn: (DangerousPermissionCategory) -> Boolean = { false }
        val payOnly: (DangerousPermissionCategory) -> Boolean = { it == DangerousPermissionCategory.PAYMENT_CREDENTIALS }
        val accOnly: (DangerousPermissionCategory) -> Boolean = { it == DangerousPermissionCategory.ACCOUNT_SECURITY }
        val bothOn: (DangerousPermissionCategory) -> Boolean = {
            it == DangerousPermissionCategory.PAYMENT_CREDENTIALS || it == DangerousPermissionCategory.ACCOUNT_SECURITY
        }

        // Keyword checks
        assertTrue(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("立即付款", noneOn))
        assertFalse(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("立即付款", payOnly))
        assertTrue(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("立即付款", accOnly))

        assertTrue(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("账号安全", noneOn))
        assertTrue(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("账号安全", payOnly))
        assertFalse(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("账号安全", accOnly))

        // Mixed keywords require ALL matched categories enabled
        assertTrue(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("确认付款并账号安全", payOnly))
        assertTrue(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("确认付款并账号安全", accOnly))
        assertFalse(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("确认付款并账号安全", bothOn))

        // Ordinary confirm keywords are never blocked by OperationSafetyGuard
        assertFalse(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("发送", noneOn))
        assertFalse(OperationSafetyGuard.isSensitiveNodeKeywordBlocked("删除", noneOn))

        // Password node attribute maps to PAYMENT_CREDENTIALS
        assertTrue(OperationSafetyGuard.isSensitiveTargetNodeBlocked(isPassword = true, isCategoryEnabled = noneOn))
        assertTrue(OperationSafetyGuard.isSensitiveTargetNodeBlocked(isPassword = true, isCategoryEnabled = accOnly))
        assertFalse(OperationSafetyGuard.isSensitiveTargetNodeBlocked(isPassword = true, isCategoryEnabled = payOnly))

        assertTrue(OperationSafetyGuard.isSensitiveTargetNodeBlocked(viewIdResourceName = "id/et_password", isCategoryEnabled = noneOn))
        assertFalse(OperationSafetyGuard.isSensitiveTargetNodeBlocked(viewIdResourceName = "id/et_password", isCategoryEnabled = payOnly))

        // Password node + ACCOUNT_SECURITY keyword requires both switches
        assertTrue(
            OperationSafetyGuard.isSensitiveTargetNodeBlocked(
                isPassword = true,
                text = "账号安全",
                isCategoryEnabled = payOnly,
            ),
        )
        assertFalse(
            OperationSafetyGuard.isSensitiveTargetNodeBlocked(
                isPassword = true,
                text = "账号安全",
                isCategoryEnabled = bothOn,
            ),
        )
        // PasswordHandoffPolicy (called in production before OperationSafetyGuard at tap entry points)
        // must also honor PAYMENT_CREDENTIALS / ACCOUNT_SECURITY while keeping self package hard-denied.
        assertTrue(
            PasswordHandoffPolicy.evaluateNode(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "CheckoutActivity",
                labelText = "立即付款",
                isCategoryEnabled = noneOn,
            ) is HandoffTriggerDecision.HardDeny,
        )
        assertEquals(
            HandoffTriggerDecision.NotApplicable,
            PasswordHandoffPolicy.evaluateNode(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "CheckoutActivity",
                labelText = "立即付款",
                isCategoryEnabled = payOnly,
            ),
        )
        assertTrue(
            PasswordHandoffPolicy.evaluateNode(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "SecurityActivity",
                labelText = "账号安全",
                isCategoryEnabled = payOnly,
            ) is HandoffTriggerDecision.HardDeny,
        )
        assertEquals(
            HandoffTriggerDecision.NotApplicable,
            PasswordHandoffPolicy.evaluateNode(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "SecurityActivity",
                labelText = "账号安全",
                isCategoryEnabled = accOnly,
            ),
        )
        assertTrue(
            PasswordHandoffPolicy.evaluateNode(
                foregroundPackage = SecurityBlacklist.SELF_PACKAGE,
                foregroundClassName = "MainActivity",
                labelText = "立即付款",
                isCategoryEnabled = { true },
            ) is HandoffTriggerDecision.HardDeny,
        )
    }

    @Test
    fun `display tap by text view_id and node honors PAYMENT_CREDENTIALS and ACCOUNT_SECURITY switches`() {
        val harness = GateHarness()
        val tapped = mutableListOf<Triple<Int, Float, Float>>()
        val tree = makeTree(
            nodes = listOf(
                makeNode(0, className = "android.widget.FrameLayout", bounds = UiBounds(0, 0, 1080, 1920), clickable = false),
                makeNode(1, text = "立即付款", bounds = UiBounds(100, 200, 300, 280)),
                makeNode(2, text = "账号安全", bounds = UiBounds(100, 320, 300, 400)),
                makeNode(3, text = "登录", viewId = "com.example.shop:id/et_password", bounds = UiBounds(100, 440, 300, 520), password = true),
                makeNode(4, text = "发送", bounds = UiBounds(100, 560, 300, 640)),
                makeNode(5, text = "删除", bounds = UiBounds(100, 680, 300, 760)),
                makeNode(6, text = "[REDACTED]", bounds = UiBounds(100, 800, 300, 880), redacted = true),
            ),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku(tapped),
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> UiTreeCaptureResult.Success(tree) },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            snapshotRegistry = UiSnapshotRegistry(nowMsProvider = { 1_000_000L }),
            sensitiveConfirmGate = harness.gate,
        )

        // 1. All switches OFF -> text, view_id, password node all blocked
        val payOff = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "立即付款") })
        assertFalse(payOff.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, payOff.code)

        val accOff = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "账号安全") })
        assertFalse(accOff.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, accOff.code)

        val pwdIdOff = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("view_id", "com.example.shop:id/et_password") })
        assertFalse(pwdIdOff.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, pwdIdOff.code)
        assertEquals(0, tapped.size)

        // 2. PAYMENT_CREDENTIALS ON -> text="立即付款" & view_id password succeed without confirm, single bypass audit each
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS, true)
        val payOn = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "立即付款") })
        assertTrue("Expected ok for payOn, got $payOn", payOn.ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)
        assertTrue(harness.bypassAudits().first().second.contains("payment_credentials"))

        harness.clear()
        val pwdIdOn = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("view_id", "com.example.shop:id/et_password") })
        assertTrue("Expected ok for pwdIdOn, got $pwdIdOn", pwdIdOn.ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)
        assertTrue(harness.bypassAudits().first().second.contains("payment_credentials"))

        // ACCOUNT_SECURITY still OFF -> blocked
        val accStillOff = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "账号安全") })
        assertFalse(accStillOff.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, accStillOff.code)

        // 3. ACCOUNT_SECURITY ON -> text="账号安全" succeeds without confirm, single bypass audit
        harness.clear()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.ACCOUNT_SECURITY, true)
        val accOn = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "账号安全") })
        assertTrue("Expected ok for accOn, got $accOn", accOn.ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)
        assertTrue(harness.bypassAudits().first().second.contains("account_security"))

        // 4. All 5 switches ON -> redacted stays blocked; ordinary 发送 / 删除 still prompt
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)
        val redactedRes = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "[REDACTED]") })
        assertFalse(redactedRes.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, redactedRes.code)

        harness.clear()
        val sendRes = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "发送") })
        assertTrue(sendRes.ok)
        assertEquals(1, harness.promptCount)
        assertEquals(0, harness.bypassAudits().size)

        val delRes = handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("text", "删除") })
        assertTrue(delRes.ok)
        assertEquals(2, harness.promptCount)
        assertEquals(0, harness.bypassAudits().size)
    }

    @Test
    fun `CoordTapCoordinator honors switches without live capture on confident hit and keeps fallback for oversized or overlapping`() {
        val nowMs = 1_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })
        val harness = GateHarness()
        val nodes = listOf(
            makeNode(0, className = "android.widget.FrameLayout", bounds = UiBounds(0, 0, 1080, 2400), clickable = false),
            makeNode(1, text = "立即付款", bounds = UiBounds(100, 200, 300, 280)),
            makeNode(2, text = "账号安全", bounds = UiBounds(100, 320, 300, 400)),
            makeNode(3, text = "登录", viewId = "id/et_pwd", bounds = UiBounds(100, 440, 300, 520), password = true),
            makeNode(4, text = "[REDACTED]", bounds = UiBounds(100, 560, 300, 640), redacted = true),
            makeNode(5, text = "发送", bounds = UiBounds(100, 680, 300, 760)),
        )
        registry.recordSnapshot(0, makeTree(nodes = nodes, capturedAtMs = nowMs), capturedAtMs = nowMs)

        var liveCalls = 0
        var tapCalls = 0

        fun tap(x: Float, y: Float, tree: List<UiNodeSnapshot> = nodes) = CoordTapCoordinator.executeCoordsTap(
            action = "ui.tap",
            displayId = 0,
            x = x,
            y = y,
            registry = registry,
            expectedPackageName = "com.example.shop",
            expectedActivityClassName = "CheckoutActivity",
            liveTreeProvider = {
                liveCalls++
                UiTreeCaptureResult.Success(makeTree(nodes = tree))
            },
            dispatchGesture = {
                tapCalls++
                null
            },
            sensitiveConfirmGate = harness.gate,
        )

        // OFF -> blocked
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tap(200f, 240f).code)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tap(200f, 360f).code)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tap(200f, 480f).code)
        assertEquals(0, tapCalls)

        // PAYMENT_CREDENTIALS ON -> payment & password succeed, avoid live capture, single bypass audit, no prompt
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS, true)
        val payOn = tap(200f, 240f)
        assertTrue(payOn.ok)
        assertEquals(0, liveCalls)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        harness.clear()
        val pwdOn = tap(200f, 480f)
        assertTrue(pwdOn.ok)
        assertEquals(0, liveCalls)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        // ACCOUNT_SECURITY still OFF -> blocked
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tap(200f, 360f).code)

        // ACCOUNT_SECURITY ON -> succeeds, avoids live capture
        harness.clear()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.ACCOUNT_SECURITY, true)
        val accOn = tap(200f, 360f)
        assertTrue(accOn.ok)
        assertEquals(0, liveCalls)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        // All switches ON -> redacted still blocked; ordinary 发送 still prompts
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tap(200f, 600f).code)

        harness.clear()
        val sendOn = tap(200f, 720f)
        assertTrue(sendOn.ok)
        assertEquals(1, harness.promptCount)
        assertEquals(0, harness.bypassAudits().size)

        // Oversized WebView node with payment keyword when PAYMENT_CREDENTIALS ON must fall back to live tree
        val webViewNodes = listOf(
            makeNode(0, text = "立即付款", className = "android.webkit.WebView", bounds = UiBounds(0, 0, 1080, 1800)),
        )
        registry.recordSnapshot(0, makeTree(nodes = webViewNodes, capturedAtMs = nowMs), capturedAtMs = nowMs)
        val webAssessment = CoordTapCoordinator.assessSnapshotHitAtCoords(makeTree(nodes = webViewNodes), 500f, 500f)
        assertTrue("Expected UncertainFallback for WebView when switch ON, got $webAssessment", webAssessment is CoordTapCoordinator.SnapshotCoordAssessment.UncertainFallback)

        // Overlapping competing node with payment keyword when PAYMENT_CREDENTIALS ON must fall back to live tree
        val overlapNodes = listOf(
            makeNode(0, text = "确定", bounds = UiBounds(100, 200, 300, 280)),
            makeNode(1, text = "立即付款", bounds = UiBounds(100, 200, 300, 280)),
        )
        val overlapAssessment = CoordTapCoordinator.assessSnapshotHitAtCoords(makeTree(nodes = overlapNodes), 200f, 240f)
        assertTrue("Expected UncertainFallback for overlapping nodes when switch ON, got $overlapAssessment", overlapAssessment is CoordTapCoordinator.SnapshotCoordAssessment.UncertainFallback)
    }

    @Test
    fun `RefTapCoordinator honors switches and keeps self package and ordinary confirm intact`() {
        val nowMs = 1_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })
        val harness = GateHarness()
        val tree = makeTree(
            nodes = listOf(
                makeNode(0, text = "立即付款", bounds = UiBounds(100, 200, 300, 280)),
                makeNode(1, text = "账号安全", bounds = UiBounds(100, 320, 300, 400)),
                makeNode(2, text = "登录", viewId = "id/et_pwd", bounds = UiBounds(100, 440, 300, 520)),
                makeNode(3, text = "删除", bounds = UiBounds(100, 560, 300, 640)),
            ),
            capturedAtMs = nowMs,
        )
        registry.recordSnapshot(0, tree, capturedAtMs = nowMs)
        val payRef = tree.nodes[0].ref!!
        val accRef = tree.nodes[1].ref!!
        val pwdRef = tree.nodes[2].ref!!
        val delRef = tree.nodes[3].ref!!

        fun tapRef(ref: String, payload: UiTreePayload = tree) = RefTapCoordinator.executeRefTap(
            action = "ui.tap",
            displayId = 0,
            ref = ref,
            callerFingerprint = payload.fingerprint,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(payload) },
            dispatchGesture = { _, _ -> null },
            sensitiveConfirmGate = harness.gate,
        )

        // OFF -> blocked
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tapRef(payRef).code)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tapRef(accRef).code)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tapRef(pwdRef).code)

        // PAYMENT_CREDENTIALS ON -> pay & pwdId succeed with single bypass audit and no prompt
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS, true)
        assertTrue(tapRef(payRef).ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        harness.clear()
        assertTrue(tapRef(pwdRef).ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)
        assertTrue(harness.bypassAudits().first().second.contains("payment_credentials"))

        // ACCOUNT_SECURITY still OFF -> blocked
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, tapRef(accRef).code)

        // ACCOUNT_SECURITY ON -> succeeds
        harness.clear()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.ACCOUNT_SECURITY, true)
        assertTrue(tapRef(accRef).ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        // All switches ON -> ordinary 删除 still prompts; self package still hard-denied
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)
        harness.clear()
        assertTrue(tapRef(delRef).ok)
        assertEquals(1, harness.promptCount)
        assertEquals(0, harness.bypassAudits().size)

        val selfTree = makeTree(
            pkg = SecurityBlacklist.SELF_PACKAGE,
            activity = "MainActivity",
            nodes = listOf(makeNode(0, text = "普通按钮")),
            capturedAtMs = nowMs + 100L,
        )
        registry.recordSnapshot(0, selfTree, capturedAtMs = nowMs + 100L)
        val selfRes = tapRef(selfTree.nodes[0].ref!!, selfTree)
        assertFalse(selfRes.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, selfRes.code)
    }

    @Test
    fun `OcrCoordinator honors switches keeps redacted blocked and ordinary confirm intact`() {
        val harness = GateHarness()
        val engine = fakeOcrEngine(
            OcrRawBlock("确认付款", UiBounds(100, 200, 300, 280)),
            OcrRawBlock("账号安全", UiBounds(100, 320, 300, 400)),
            OcrRawBlock("验证码：123456", UiBounds(100, 440, 300, 520)),
            OcrRawBlock("发送", UiBounds(100, 560, 300, 640)),
        )
        var tapCalls = 0

        fun ocrTap(query: String) = OcrCoordinator.executeTapByOcrText(
            action = "ui.tap_text_ocr",
            displayId = 0,
            queryText = query,
            packageName = "com.example.shop",
            ocrEngine = engine,
            frameProvider = { OcrImageFrame(1080, 1920, 1080, 1920, jpegBytes = byteArrayOf(1)) },
            dispatchTap = { _, _ ->
                tapCalls++
                null
            },
            sensitiveConfirmGate = harness.gate,
            blackFrameDetector = { nonBlackFrame },
        )

        // OFF -> blocked both at query pre-check and matched-block check
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, ocrTap("确认付款").code)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, ocrTap("确认").code)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, ocrTap("账号安全").code)
        assertEquals(0, tapCalls)

        // PAYMENT_CREDENTIALS ON -> full query and partial query matching "确认付款" succeed with single bypass audit
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS, true)
        assertTrue(ocrTap("确认付款").ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        harness.clear()
        assertTrue(ocrTap("确认").ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        // ACCOUNT_SECURITY still OFF -> blocked
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, ocrTap("账号安全").code)

        // ACCOUNT_SECURITY ON -> succeeds
        harness.clear()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.ACCOUNT_SECURITY, true)
        assertTrue(ocrTap("账号安全").ok)
        assertEquals(0, harness.promptCount)
        assertEquals(1, harness.bypassAudits().size)

        // All switches ON -> redacted OCR block still blocked; ordinary 发送 still prompts
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, ocrTap("验证码").code)

        harness.clear()
        assertTrue(ocrTap("发送").ok)
        assertEquals(1, harness.promptCount)
        assertEquals(0, harness.bypassAudits().size)
    }
}
