package io.github.wonceylan.wishghost.ocr

import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationAuditTracker
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreePayload
import io.github.wonceylan.wishghost.shizuku.IMuseShizukuService
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuServiceBridge
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OcrFallbackAndTapTest {

    private class FakeOcrEngine(
        override val engineName: String = "mock-mlkit-chinese",
        override val isAvailable: Boolean = true,
        private val blocksProvider: (OcrImageFrame) -> OcrRecognitionResult,
    ) : OnDeviceOcrEngine {
        var recognizeCalls: Int = 0

        override fun recognize(frame: OcrImageFrame): OcrRecognitionResult {
            recognizeCalls++
            return blocksProvider(frame)
        }
    }

    private class FakeShizukuOps : ShizukuVirtualDisplayOperations {
        val tappedCoords = mutableListOf<Triple<Int, Float, Float>>()
        var nextDisplayId = 2

        override fun ping(): ShizukuOperationResult<String> = ShizukuOperationResult.Success("pong")
        override fun createVirtualDisplay(
            name: String,
            width: Int,
            height: Int,
            densityDpi: Int,
        ): ShizukuOperationResult<Int> = ShizukuOperationResult.Success(nextDisplayId++)

        override fun destroyVirtualDisplay(displayId: Int): ShizukuOperationResult<Unit> =
            ShizukuOperationResult.Success(Unit)

        override fun launchAppOnDisplay(
            packageName: String,
            activityName: String?,
            displayId: Int,
        ): ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)

        override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> {
            tappedCoords.add(Triple(displayId, x, y))
            return ShizukuOperationResult.Success(Unit)
        }

        override fun injectLongPress(
            displayId: Int,
            x: Float,
            y: Float,
            durationMs: Long,
        ): ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)

        override fun injectSwipe(
            displayId: Int,
            x1: Float,
            y1: Float,
            x2: Float,
            y2: Float,
            durationMs: Long,
        ): ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)

        override fun injectKey(displayId: Int, keyCode: Int): ShizukuOperationResult<Unit> =
            ShizukuOperationResult.Success(Unit)

        override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ShizukuOperationResult<ByteArray> =
            ShizukuOperationResult.Success(byteArrayOf(1, 2, 3, 4))

        override fun listDisplayTasks(displayId: Int): ShizukuOperationResult<VirtualDisplayTasksPayload> =
            ShizukuOperationResult.Success(VirtualDisplayTasksPayload(displayId = displayId, taskCount = 0, tasks = emptyList()))

        override fun switchTaskOnDisplay(
            displayId: Int,
            taskId: Int?,
            packageName: String?,
        ): ShizukuOperationResult<VirtualDisplaySwitchResult> =
            ShizukuOperationResult.Success(
                VirtualDisplaySwitchResult(
                    displayId = displayId,
                    taskId = taskId ?: 1,
                    packageName = packageName ?: "com.example.demo",
                    switched = true,
                ),
            )
    }

    private fun makeNode(
        index: Int,
        text: String? = null,
        clickable: Boolean = false,
        bounds: UiBounds = UiBounds(0, 0, 100, 50),
    ): UiNodeSnapshot = UiNodeSnapshot(
        index = index,
        parentIndex = if (index == 0) -1 else 0,
        className = "android.view.View",
        viewId = null,
        text = text,
        contentDescription = null,
        bounds = bounds,
        clickable = clickable,
        editable = false,
        password = false,
        redacted = false,
    )

    @Test
    fun `fallback policy triggers on sparse or empty tree and respects threshold and force_ocr`() {
        // 空树 -> 触发 sparse_tree
        val emptyDecision = OcrFallbackPolicy.evaluateTrigger(emptyList(), forceOcr = false)
        assertTrue(emptyDecision is OcrTriggerDecision.Triggered)
        assertEquals(OcrFallbackPolicy.REASON_SPARSE_TREE, (emptyDecision as OcrTriggerDecision.Triggered).reason)

        // 2 个有效节点 + 2 个无文本不可交互容器 -> 仍低于阈值 3 -> 触发 sparse_tree
        val sparseNodes = listOf(
            makeNode(0, text = null, clickable = false),
            makeNode(1, text = null, clickable = false),
            makeNode(2, text = "标题"),
            makeNode(3, text = null, clickable = true),
        )
        val sparseDecision = OcrFallbackPolicy.evaluateTrigger(sparseNodes, forceOcr = false)
        assertTrue(sparseDecision is OcrTriggerDecision.Triggered)
        assertEquals(2, (sparseDecision as OcrTriggerDecision.Triggered).meaningfulNodeCount)
        assertEquals(OcrFallbackPolicy.REASON_SPARSE_TREE, sparseDecision.reason)

        // 达到阈值 3 -> 默认不触发
        val richNodes = listOf(
            makeNode(0, text = "首页"),
            makeNode(1, text = "搜索"),
            makeNode(2, text = "我的"),
        )
        val richDecision = OcrFallbackPolicy.evaluateTrigger(richNodes, forceOcr = false)
        assertTrue(richDecision is OcrTriggerDecision.NotTriggered)
        assertEquals(3, (richDecision as OcrTriggerDecision.NotTriggered).meaningfulNodeCount)

        // 丰富树但显式 force_ocr=true -> 触发 force_ocr
        val forcedDecision = OcrFallbackPolicy.evaluateTrigger(richNodes, forceOcr = true)
        assertTrue(forcedDecision is OcrTriggerDecision.Triggered)
        assertEquals(OcrFallbackPolicy.REASON_FORCE_OCR, (forcedDecision as OcrTriggerDecision.Triggered).reason)
    }

    @Test
    fun `coordinate mapper scales virtual display frame bounds and computes normalized coordinates`() {
        // 截图帧 720x1280，虚拟屏逻辑分辨率 1080x1920（1.5x）
        val processed = OcrCoordinateMapper.processRawBlocks(
            engineName = "mock-mlkit-chinese",
            rawBlocks = listOf(
                OcrRawBlock(
                    text = "立即体验",
                    bounds = UiBounds(left = 120, top = 640, right = 360, bottom = 720),
                    confidence = 0.962f,
                ),
            ),
            frameWidth = 720,
            frameHeight = 1280,
            displayWidth = 1080,
            displayHeight = 1920,
        )

        assertEquals(1, processed.blocks.size)
        val block = processed.blocks.first()
        assertEquals(OcrTextBlock.SOURCE_OCR, block.source)
        assertEquals(UiBounds(left = 180, top = 960, right = 540, bottom = 1080), block.bounds)
        assertEquals(0.1667, block.normalizedBounds.left, 0.0001)
        assertEquals(0.5, block.normalizedBounds.top, 0.0001)
        assertEquals(0.5, block.normalizedBounds.right, 0.0001)
        assertEquals(0.5625, block.normalizedBounds.bottom, 0.0001)
        assertFalse(block.redacted)
    }

    @Test
    fun `ocr redaction masks verification codes and bank card numbers without leaking plaintext`() {
        var recycled = false
        val engine = FakeOcrEngine {
            OcrRecognitionResult.Success(
                engineName = "mock-mlkit-chinese",
                rawBlocks = listOf(
                    OcrRawBlock("短信验证码：482910，5分钟有效", UiBounds(10, 10, 400, 60)),
                    OcrRawBlock("尾号卡 6222 0212 3456 7890", UiBounds(10, 80, 500, 130)),
                    OcrRawBlock("普通按钮", UiBounds(10, 150, 200, 210)),
                ),
            )
        }

        val augment = OcrCoordinator.runTreeFallbackIfNeeded(
            nodes = emptyList(),
            forceOcr = false,
            ocrEngine = engine,
            frameProvider = {
                OcrImageFrame(
                    frameWidth = 1080,
                    frameHeight = 1920,
                    displayWidth = 1080,
                    displayHeight = 1920,
                    onRecycle = { recycled = true },
                )
            },
        )

        assertTrue("Frame must always be recycled after local OCR", recycled)
        assertTrue(augment.triggered)
        assertEquals(3, augment.blocks.size)
        assertEquals(2, augment.redactedCount)

        assertFalse(augment.blocks[0].text.contains("482910"))
        assertTrue(augment.blocks[0].text.contains(SensitiveDataRedactor.REDACTED_PLACEHOLDER))
        assertTrue(augment.blocks[0].redacted)

        assertFalse(augment.blocks[1].text.contains("6222"))
        assertTrue(augment.blocks[1].text.contains(SensitiveDataRedactor.REDACTED_PLACEHOLDER))
        assertTrue(augment.blocks[1].redacted)

        assertEquals("普通按钮", augment.blocks[2].text)
        assertFalse(augment.blocks[2].redacted)

        val audit = augment.auditSuffix()
        assertTrue(audit.contains("ocr=triggered"))
        assertTrue(audit.contains("redacted=2"))
        assertFalse(audit.contains("482910"))
        assertFalse(audit.contains("6222"))
    }

    @Test
    fun `ocr text matching prefers exact over contains and falls back to contains when unique`() {
        val blocks = listOf(
            OcrTextBlock(
                text = "系统设置",
                bounds = UiBounds(0, 0, 200, 80),
                normalizedBounds = OcrNormalizedBounds(0.0, 0.0, 0.2, 0.05),
            ),
            OcrTextBlock(
                text = "设置",
                bounds = UiBounds(300, 100, 420, 180),
                normalizedBounds = OcrNormalizedBounds(0.3, 0.06, 0.42, 0.1),
            ),
            OcrTextBlock(
                text = "点击继续浏览",
                bounds = UiBounds(100, 500, 400, 580),
                normalizedBounds = OcrNormalizedBounds(0.1, 0.26, 0.4, 0.3),
            ),
        )

        // 精确优先：虽然“系统设置”在前，但“设置”精确匹配胜出
        val exact = OcrTextMatcher.match(blocks, "设置")
        assertTrue(exact is OcrMatchResult.SingleMatch)
        val exactHit = exact as OcrMatchResult.SingleMatch
        assertEquals(OcrTextMatcher.MATCH_EXACT, exactHit.matchType)
        assertEquals("设置", exactHit.block.text)
        assertEquals(UiBounds(300, 100, 420, 180), exactHit.block.bounds)

        // 包含兜底：无精确匹配时命中唯一包含项
        val contains = OcrTextMatcher.match(blocks, "继续")
        assertTrue(contains is OcrMatchResult.SingleMatch)
        val containsHit = contains as OcrMatchResult.SingleMatch
        assertEquals(OcrTextMatcher.MATCH_CONTAINS, containsHit.matchType)
        assertEquals("点击继续浏览", containsHit.block.text)

        // 无匹配
        assertEquals(OcrMatchResult.NoMatch, OcrTextMatcher.match(blocks, "不存在的文字"))
    }

    @Test
    fun `multi-match refuses blind tap and returns redacted candidates`() {
        val engine = FakeOcrEngine {
            OcrRecognitionResult.Success(
                engineName = "mock-mlkit-chinese",
                rawBlocks = listOf(
                    OcrRawBlock("关注 验证码：112233", UiBounds(10, 100, 300, 160)),
                    OcrRawBlock("关注 账号二", UiBounds(10, 300, 300, 360)),
                ),
            )
        }
        var tapCount = 0
        val outcome = OcrCoordinator.executeTapByOcrText(
            action = "ui.tap_text_ocr",
            displayId = 0,
            queryText = "关注",
            packageName = "com.example.app",
            ocrEngine = engine,
            frameProvider = {
                OcrImageFrame(1080, 1920, 1080, 1920)
            },
            dispatchTap = { _, _ ->
                tapCount++
                null
            },
        )

        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_OCR_AMBIGUOUS_MATCH, outcome.code)
        assertEquals("Must never blind-tap on multiple OCR matches", 0, tapCount)
        assertEquals(1, outcome.redactedCount)

        val candidates = outcome.data["candidates"] as? JsonArray
        assertNotNull(candidates)
        assertEquals(2, candidates!!.size)
        val firstText = candidates[0].jsonObject["text"]?.let { (it as JsonPrimitive).contentOrNull }.orEmpty()
        assertFalse("Candidate text must be redacted", firstText.contains("112233"))
        assertTrue(firstText.contains(SensitiveDataRedactor.REDACTED_PLACEHOLDER))
        assertTrue(outcome.auditSummary.contains(ErrorCodes.ERR_OCR_AMBIGUOUS_MATCH))
        assertTrue(outcome.auditSummary.contains("candidates=2"))
    }

    @Test
    fun `hard deny and Tier 2 sensitive confirmation gate apply to OCR tap`() {
        var tapCount = 0
        val engine = FakeOcrEngine {
            OcrRecognitionResult.Success(
                engineName = "mock-mlkit-chinese",
                rawBlocks = listOf(
                    OcrRawBlock("发送消息", UiBounds(100, 200, 300, 280)),
                    OcrRawBlock("银行卡 6222 0212 3456 7890", UiBounds(100, 400, 600, 460)),
                ),
            )
        }

        // 1. 查询词命中硬拒绝关键词（付款）-> 直接硬拒绝，连 OCR 都不跑
        val hardDeniedQuery = OcrCoordinator.executeTapByOcrText(
            action = "ui.tap_text_ocr",
            displayId = 0,
            queryText = "确认付款",
            packageName = "com.example.shop",
            ocrEngine = engine,
            frameProvider = { OcrImageFrame(1080, 1920, 1080, 1920) },
            dispatchTap = { _, _ -> tapCount++; null },
        )
        assertFalse(hardDeniedQuery.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, hardDeniedQuery.code)
        assertEquals(0, engine.recognizeCalls)
        assertEquals(0, tapCount)

        // 2. 命中已脱敏 OCR 块（银行卡）-> 硬拒绝
        val hardDeniedRedacted = OcrCoordinator.executeTapByOcrText(
            action = "ui.tap_text_ocr",
            displayId = 0,
            queryText = "REDACTED",
            packageName = "com.example.shop",
            ocrEngine = engine,
            frameProvider = { OcrImageFrame(1080, 1920, 1080, 1920) },
            dispatchTap = { _, _ -> tapCount++; null },
        )
        assertFalse(hardDeniedRedacted.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, hardDeniedRedacted.code)
        assertEquals(0, tapCount)

        // 3. 命中 Tier 2 敏感词（发送）且用户拒绝 -> ERR_USER_DENIED，不点按
        val denyGate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.DENIED },
            auditTracker = SensitiveConfirmationAuditTracker(),
        )
        val userDenied = OcrCoordinator.executeTapByOcrText(
            action = "ui.tap_text_ocr",
            displayId = 0,
            queryText = "发送消息",
            packageName = "com.example.chat",
            ocrEngine = engine,
            frameProvider = { OcrImageFrame(1080, 1920, 1080, 1920) },
            dispatchTap = { _, _ -> tapCount++; null },
            sensitiveConfirmGate = denyGate,
        )
        assertFalse(userDenied.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, userDenied.code)
        assertTrue(userDenied.localRequiresApproval)
        assertEquals(0, tapCount)

        // 4. 命中 Tier 2 敏感词（发送）且用户确认 -> 执行点按
        val approveGate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.APPROVED },
            auditTracker = SensitiveConfirmationAuditTracker(),
        )
        val userApproved = OcrCoordinator.executeTapByOcrText(
            action = "ui.tap_text_ocr",
            displayId = 0,
            queryText = "发送消息",
            packageName = "com.example.chat",
            ocrEngine = engine,
            frameProvider = { OcrImageFrame(1080, 1920, 1080, 1920) },
            dispatchTap = { _, _ -> tapCount++; null },
            sensitiveConfirmGate = approveGate,
        )
        assertTrue(userApproved.ok)
        assertEquals(ErrorCodes.OK, userApproved.code)
        assertTrue(userApproved.localRequiresApproval)
        assertEquals(1, tapCount)
        assertEquals(200.0, (userApproved.data["x"] as JsonPrimitive).doubleOrNull!!, 0.1)
        assertEquals(240.0, (userApproved.data["y"] as JsonPrimitive).doubleOrNull!!, 0.1)
    }

    @Test
    fun `virtual display tree fallback and display tap_text_ocr map coordinates accurately`() {
        val fakeShizuku = FakeShizukuOps()
        val fakeOcr = FakeOcrEngine {
            OcrRecognitionResult.Success(
                engineName = "mock-mlkit-chinese",
                rawBlocks = listOf(
                    // 在 720x1280 帧上的坐标，映射到 1080x1920 虚拟屏应为 (300, 600, 600, 750) -> 中心 (450, 675)
                    OcrRawBlock("开始探索", UiBounds(200, 400, 400, 500)),
                    OcrRawBlock("登录验证码 998877", UiBounds(20, 20, 300, 80)),
                ),
            )
        }
        val handler = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ ->
                UiTreeCaptureResult.Success(
                    UiTreePayload(
                        packageName = "com.example.canvas",
                        activityClassName = ".CanvasActivity",
                        nodeCount = 1,
                        truncated = false,
                        redactedCount = 0,
                        nodes = listOf(makeNode(0, text = null, clickable = false)),
                    ),
                )
            },
            snapshotRegistry = UiSnapshotRegistry(),
            ocrEngine = fakeOcr,
            displayFrameProvider = { _, dispW, dispH ->
                OcrImageFrame(
                    frameWidth = 720,
                    frameHeight = 1280,
                    displayWidth = dispW,
                    displayHeight = dispH,
                )
            },
        )

        // 先创建 1080x1920 虚拟屏
        val createRes = handler.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject {
                put("width", 1080)
                put("height", 1920)
            },
        )
        assertTrue(createRes.ok)
        val displayId = (createRes.data["display_id"] as JsonPrimitive).intOrNull!!

        // display.tree 因无障碍节点稀疏自动触发 OCR 兜底
        val treeRes = handler.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject { put("display_id", displayId) },
        )
        assertTrue(treeRes.ok)
        assertEquals(true, (treeRes.data["ocr_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(OcrFallbackPolicy.REASON_SPARSE_TREE, (treeRes.data["ocr_trigger_reason"] as JsonPrimitive).contentOrNull)
        assertEquals(1, treeRes.redactedCount)
        val ocrBlocks = treeRes.data["ocr_blocks"]!!.jsonArray
        assertEquals(2, ocrBlocks.size)
        assertEquals(OcrTextBlock.SOURCE_OCR, (ocrBlocks[0].jsonObject["source"] as JsonPrimitive).contentOrNull)
        assertFalse((ocrBlocks[1].jsonObject["text"] as JsonPrimitive).contentOrNull!!.contains("998877"))

        // display.tap_text_ocr 精确映射虚拟屏坐标 (450, 675)
        val tapRes = handler.executeVirtualDisplayAction(
            "display.tap_text_ocr",
            buildJsonObject {
                put("display_id", displayId)
                put("text", "开始探索")
            },
        )
        assertTrue(tapRes.ok)
        assertEquals(1, fakeShizuku.tappedCoords.size)
        val (tappedDisplay, tappedX, tappedY) = fakeShizuku.tappedCoords.first()
        assertEquals(displayId, tappedDisplay)
        assertEquals(450f, tappedX, 0.5f)
        assertEquals(675f, tappedY, 0.5f)

        // display.tap 参数 source=ocr 同样生效
        val tapSourceRes = handler.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", displayId)
                put("text", "探索")
                put("source", "ocr")
            },
        )
        assertTrue(tapSourceRes.ok)
        assertEquals(2, fakeShizuku.tappedCoords.size)
    }

    @Test
    fun `virtual display OCR reuses ShizukuServiceBridge captureFrame source and falls back cleanly on failure`() {
        val capturedArgs = mutableListOf<Triple<Int, Int, Int>>()
        val tappedCoords = mutableListOf<Triple<Int, Float, Float>>()
        var frameToReturn: ByteArray? = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x01, 0x02)
        var currentStatus = ShizukuStatus.READY

        val fakeUserService = object : IMuseShizukuService {
            override fun asBinder(): android.os.IBinder? = null
            override fun destroy() {}
            override fun ping(): String = "pong"
            override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int = 2
            override fun destroyVirtualDisplay(displayId: Int): Boolean = true
            override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean = true
            override fun injectTap(displayId: Int, x: Float, y: Float): Boolean {
                tappedCoords.add(Triple(displayId, x, y))
                return true
            }
            override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long): Boolean = true
            override fun injectSwipe(
                displayId: Int,
                x1: Float,
                y1: Float,
                x2: Float,
                y2: Float,
                durationMs: Long,
            ): Boolean = true
            override fun injectKey(displayId: Int, keyCode: Int): Boolean = true
            override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? {
                capturedArgs.add(Triple(displayId, maxWidth, quality))
                return frameToReturn
            }
            override fun dumpDisplayTreeViaUiAutomation(displayId: Int, maxNodes: Int, timeoutMs: Int): String =
                """{"display_id":$displayId,"ok":false,"error_code":"ERR_ACTION_FAILED","diagnostic":"stub"}"""
            override fun wakeUpDevice(reason: String?, method: String?, force: Boolean): String =
                """{"ok":true,"woken":true,"method":"stub"}"""
            override fun startMirrorWithPipe(
                displayId: Int,
                writeFd: android.os.ParcelFileDescriptor?,
                width: Int,
                height: Int,
                fps: Int,
                bitrateBps: Int,
                autoOffTimeoutMs: Long,
            ): Boolean = false
            override fun stopMirror(displayId: Int, reason: String?): Boolean = false
            override fun requestMirrorKeyFrame(displayId: Int): Boolean = false
            override fun getMirrorSnapshot(displayId: Int): String = "{}"
            override fun attachMirrorOverlaySurface(
                displayId: Int,
                overlaySurface: android.view.Surface?,
                width: Int,
                height: Int,
            ): Boolean = false
            override fun detachMirrorOverlaySurface(displayId: Int): Boolean = false
            override fun getServiceVersion(): Int = io.github.wonceylan.wishghost.shizuku.ShizukuServiceContract.USER_SERVICE_VERSION
            override fun getCapabilities(): Array<String> = io.github.wonceylan.wishghost.shizuku.ShizukuServiceContract.SUPPORTED_CAPABILITIES.toTypedArray()
            override fun forceStopPackage(packageName: String?): String = """{"ok":true,"code":"OK","verifiedStopped":true,"remainingPids":[]}"""
            override fun installApkFromPath(apkPath: String?, expectedPackageName: String?): String = """{"ok":true,"code":"OK"}"""
            override fun uninstallPackage(packageName: String?): String = """{"ok":true,"code":"OK"}"""
            override fun clearPackageCache(packageName: String?): String = """{"ok":true,"code":"OK","dataPreserved":true}"""
            override fun executeWhitelistedFileOp(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeSystemSettingOp(requestJson: String?): String = """{"ok":false,"code":"ERR_UNSUPPORTED_ON_DEVICE"}"""
            override fun executePermissionOp(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeDiagnosticQuery(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeReadonlyShellTemplate(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeShellCommand(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun queryAppOps(packageName: String?, hours: Int): String = "{}"
            override fun queryBatteryStats(packageName: String?, topN: Int): String = "{}"
            override fun listDisplayTasks(displayId: Int): String =
                """{"display_id":$displayId,"task_count":0,"redacted_count":0,"tasks":[]}"""
            override fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String =
                """{"display_id":$displayId,"task_id":1,"package_name":"com.example.demo","switched":true}"""
            override fun wakeVirtualDisplayIfNeeded(displayId: Int): String =
                """{"display_id":$displayId,"triggered":false,"woken":false,"degraded":false,"reason":"already_awake"}"""
            override fun destroyVirtualDisplayWithMigration(displayId: Int): String =
                """{"display_id":$displayId,"destroyed":true}"""
            override fun getDisplayPowerState(displayId: Int): String =
                """{"display_id":$displayId,"device_interactive":true,"main_display_interactive":true,"main_display_state":2,"virtual_display_state":2,"virtual_display_interactive":true,"virtual_display_awake":true}"""
            override fun createVirtualDisplayWithReport(name: String?, width: Int, height: Int, densityDpi: Int): String =
                """{"display_id":2,"ime_policy_applied":true,"ime_policy":2,"ime_policy_name":"HIDE","ime_policy_degraded":false}"""
            override fun launchAppOnDisplayWithOptions(
                packageName: String?,
                activityName: String?,
                displayId: Int,
                keepTaskOnDestroy: Boolean,
            ): Boolean = true
            override fun destroyVirtualDisplayWithPolicy(displayId: Int, migratePolicy: String?): String =
                """{"display_id":$displayId,"destroyed":true}"""
            override fun createVirtualDisplayWithOptions(
                name: String?,
                width: Int,
                height: Int,
                densityDpi: Int,
                ownFocus: Boolean,
            ): String = """{"display_id":2,"own_focus":$ownFocus,"flags":0,"ime_policy_applied":true,"ime_policy":0,"ime_policy_name":"LOCAL","ime_policy_degraded":false}"""
            override fun createVirtualDisplayWithImePolicy(
                name: String?,
                width: Int,
                height: Int,
                densityDpi: Int,
                ownFocus: Boolean,
                imePolicyMode: String?,
            ): String = """{"display_id":2,"own_focus":$ownFocus,"flags":0,"ime_policy_applied":true,"ime_policy":0,"ime_policy_name":"LOCAL","ime_policy_degraded":false}"""
            override fun launchAppOnDisplayWithFocusMode(
                packageName: String?,
                activityName: String?,
                displayId: Int,
                keepTaskOnDestroy: Boolean,
                focusMode: String?,
            ): String = """{"launched":true,"display_id":$displayId,"package_name":"${packageName ?: ""}","keep_task_on_destroy":$keepTaskOnDestroy,"focus_mode":"${focusMode ?: "launch_behind_restore"}"}"""
            override fun probeMainDisplayFocusAndIme(): String = """{"available":false}"""
            override fun recoverMainDisplayImeBinding(virtualDisplayId: Int, baselineJson: String?, allowFocusBounce: Boolean): String =
                """{"virtual_display_id":$virtualDisplayId,"attempted":false,"recovered":false,"skipped_reason":"mock"}"""
            override fun recoverMainDisplayImeBindingWithOptions(
                virtualDisplayId: Int,
                baselineJson: String?,
                allowFocusBounce: Boolean,
                bounceOnImeInputHidden: Boolean,
            ): String = """{"virtual_display_id":$virtualDisplayId,"attempted":false,"recovered":false,"skipped_reason":"mock"}"""
            override fun getActiveDisplayIds(): IntArray = IntArray(0)
        }

        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { currentStatus },
            serviceProvider = { fakeUserService },
            onError = { _, _, _ -> },
        )

        var lastSeenFrameBytes: ByteArray? = null
        val fakeOcr = FakeOcrEngine { frame ->
            lastSeenFrameBytes = frame.jpegBytes
            OcrRecognitionResult.Success(
                engineName = "mock-mlkit-chinese",
                rawBlocks = listOf(
                    OcrRawBlock("确认进入", UiBounds(200, 400, 400, 500)),
                ),
            )
        }

        // 不注入 displayFrameProvider，验证默认路径直接复用 ShizukuServiceBridge.captureFrame（与 display.capture 同源）
        val handler = VirtualDisplayActionHandlers(
            shizukuOps = bridge,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ ->
                UiTreeCaptureResult.Success(
                    UiTreePayload(
                        packageName = "com.example.canvas",
                        activityClassName = ".CanvasActivity",
                        nodeCount = 3,
                        truncated = false,
                        redactedCount = 0,
                        nodes = listOf(
                            makeNode(0, text = "标题"),
                            makeNode(1, text = "内容"),
                            makeNode(2, text = "底部"),
                        ),
                    ),
                )
            },
            snapshotRegistry = UiSnapshotRegistry(),
            ocrEngine = fakeOcr,
        )

        val createRes = handler.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject {
                put("width", 1080)
                put("height", 1920)
            },
        )
        assertTrue(createRes.ok)
        val displayId = (createRes.data["display_id"] as JsonPrimitive).intOrNull!!

        // 1. display.tree force_ocr=true 通过 ShizukuServiceBridge.captureFrame 成功取帧并完成 OCR
        val treeRes = handler.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject {
                put("display_id", displayId)
                put("force_ocr", true)
            },
        )
        assertTrue(treeRes.ok)
        assertEquals(true, (treeRes.data["ocr_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(null, treeRes.data["ocr_error"])
        assertEquals(1, (treeRes.data["ocr_block_count"] as JsonPrimitive).intOrNull)
        assertNotNull(lastSeenFrameBytes)
        assertEquals(1, capturedArgs.size)
        assertEquals(Triple(displayId, 1080, 90), capturedArgs[0])

        // 2. display.tap_text_ocr 复用同一 Shizuku 帧源并准确点击虚拟屏中心坐标 (300, 450)
        val tapRes = handler.executeVirtualDisplayAction(
            "display.tap_text_ocr",
            buildJsonObject {
                put("display_id", displayId)
                put("text", "确认进入")
            },
        )
        assertTrue(tapRes.ok)
        assertEquals(2, capturedArgs.size)
        assertEquals(Triple(displayId, 1080, 90), capturedArgs[1])
        assertEquals(1, tappedCoords.size)
        assertEquals(displayId, tappedCoords[0].first)
        assertEquals(300f, tappedCoords[0].second, 0.5f)
        assertEquals(450f, tappedCoords[0].third, 0.5f)

        // 3. 虚拟屏取帧失败（ImageReader 返回 null）时：display.tree 降级保留界面树并报告 ocr_error；display.tap_text_ocr 返回 ERR_OCR_UNAVAILABLE
        frameToReturn = null
        val treeEmptyRes = handler.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject {
                put("display_id", displayId)
                put("force_ocr", true)
            },
        )
        assertTrue(treeEmptyRes.ok)
        assertEquals(true, (treeEmptyRes.data["ocr_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("无法获取当前屏幕帧执行本地 OCR", (treeEmptyRes.data["ocr_error"] as JsonPrimitive).contentOrNull)
        assertEquals(0, (treeEmptyRes.data["ocr_block_count"] as JsonPrimitive).intOrNull)

        val tapEmptyRes = handler.executeVirtualDisplayAction(
            "display.tap_text_ocr",
            buildJsonObject {
                put("display_id", displayId)
                put("text", "确认进入")
            },
        )
        assertFalse(tapEmptyRes.ok)
        assertEquals(ErrorCodes.ERR_OCR_UNAVAILABLE, tapEmptyRes.code)
        assertEquals("Must not tap when virtual display frame is unavailable", 1, tappedCoords.size)

        // 4. Shizuku 掉线时同样安全回退，绝不崩溃或误触主屏
        currentStatus = ShizukuStatus.NOT_RUNNING
        val tapOfflineRes = handler.executeVirtualDisplayAction(
            "display.tap_text_ocr",
            buildJsonObject {
                put("display_id", displayId)
                put("text", "确认进入")
            },
        )
        assertFalse(tapOfflineRes.ok)
        assertEquals(ErrorCodes.ERR_OCR_UNAVAILABLE, tapOfflineRes.code)
        assertEquals(1, tappedCoords.size)
    }
}
