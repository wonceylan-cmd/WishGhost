package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.guard.ErrorCodes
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
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CoordTapCoordinatorTest {

    private fun makeTree(
        pkg: String = "com.example.shop",
        activity: String = "CheckoutActivity",
        truncated: Boolean = false,
        nodes: List<UiNodeSnapshot>,
        capturedAtMs: Long = 1_000_000L,
    ): UiTreePayload {
        return UiSnapshotProcessor.annotateTree(
            UiTreePayload(
                packageName = pkg,
                activityClassName = activity,
                nodeCount = nodes.size,
                truncated = truncated,
                redactedCount = 0,
                nodes = nodes,
            ),
            capturedAtMs = capturedAtMs,
        )
    }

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

    @Test
    fun `fresh snapshot blocks sensitive pay bank wallet password and otp nodes without live tree capture`() {
        val nowMs = 1_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })
        val nodes = listOf(
            makeNode(0, text = null, className = "android.widget.FrameLayout", bounds = UiBounds(0, 0, 1080, 2400), clickable = false),
            makeNode(1, text = "立即付款", bounds = UiBounds(100, 200, 300, 280)),
            makeNode(2, text = "中国银行储蓄卡", bounds = UiBounds(100, 320, 400, 400)),
            makeNode(3, text = "我的钱包", bounds = UiBounds(100, 440, 400, 520)),
            makeNode(4, text = "******", viewId = "id/et_pwd", bounds = UiBounds(100, 560, 400, 640), editable = true, password = true),
            makeNode(5, text = "获取验证码", bounds = UiBounds(100, 680, 400, 760)),
        )
        registry.recordSnapshot(0, makeTree(nodes = nodes, capturedAtMs = nowMs), capturedAtMs = nowMs)

        var liveCaptureCalls = 0
        var tapCalls = 0
        val sensitivePoints = listOf(
            200f to 240f, // 付款
            200f to 360f, // 银行
            200f to 480f, // 钱包
            200f to 600f, // 密码
            200f to 720f, // 验证码
        )

        for ((x, y) in sensitivePoints) {
            val out = CoordTapCoordinator.executeCoordsTap(
                action = "ui.tap",
                displayId = 0,
                x = x,
                y = y,
                registry = registry,
                expectedPackageName = "com.example.shop",
                expectedActivityClassName = "CheckoutActivity",
                liveTreeProvider = {
                    liveCaptureCalls++
                    UiTreeCaptureResult.Success(makeTree(nodes = nodes))
                },
                dispatchGesture = {
                    tapCalls++
                    null
                },
            )
            assertFalse("Sensitive point ($x,$y) must be blocked", out.ok)
            assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, out.code)
        }

        assertEquals("Should hit fresh snapshot and avoid live capture", 0, liveCaptureCalls)
        assertEquals("Must never dispatch gesture for sensitive nodes", 0, tapCalls)
    }

    @Test
    fun `expired snapshot or ui change event falls back to live tree capture`() {
        var nowMs = 2_000_000L
        val registry = UiSnapshotRegistry(
            nowMsProvider = { nowMs },
            coordTapSnapshotTtlMs = 3_000L,
        )
        val safeTree = makeTree(
            nodes = listOf(
                makeNode(0, text = "普通按钮", bounds = UiBounds(100, 200, 300, 280)),
            ),
            capturedAtMs = nowMs,
        )
        val liveSensitiveTree = makeTree(
            nodes = listOf(
                makeNode(0, text = "确认支付", bounds = UiBounds(100, 200, 300, 280)),
            ),
            capturedAtMs = nowMs,
        )
        registry.recordSnapshot(0, safeTree, capturedAtMs = nowMs)

        // 1. 快照过期（> 3000ms）-> 回退全量抓树，发现实时树已变成敏感按钮“确认支付”，立即拦截
        nowMs += 3_500L
        var liveCalls = 0
        var tapCalls = 0
        val expiredOutcome = CoordTapCoordinator.executeCoordsTap(
            action = "ui.tap",
            displayId = 0,
            x = 200f,
            y = 240f,
            registry = registry,
            expectedPackageName = "com.example.shop",
            expectedActivityClassName = "CheckoutActivity",
            liveTreeProvider = {
                liveCalls++
                UiTreeCaptureResult.Success(liveSensitiveTree)
            },
            dispatchGesture = {
                tapCalls++
                null
            },
        )
        assertEquals(1, liveCalls)
        assertEquals(0, tapCalls)
        assertFalse(expiredOutcome.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, expiredOutcome.code)

        // 2. 未过期但收到界面变化事件（notifyUiChanged）-> 同样立即失效并回退全量抓树
        nowMs += 1_000L
        registry.recordSnapshot(0, safeTree, capturedAtMs = nowMs)
        nowMs += 100L
        registry.notifyUiChanged(displayId = 0, eventType = 2048, packageName = "com.example.shop", timestampMs = nowMs)

        val afterUiChangeOutcome = CoordTapCoordinator.executeCoordsTap(
            action = "ui.tap",
            displayId = 0,
            x = 200f,
            y = 240f,
            registry = registry,
            expectedPackageName = "com.example.shop",
            expectedActivityClassName = "CheckoutActivity",
            liveTreeProvider = {
                liveCalls++
                UiTreeCaptureResult.Success(liveSensitiveTree)
            },
            dispatchGesture = {
                tapCalls++
                null
            },
        )
        assertEquals(2, liveCalls)
        assertEquals(0, tapCalls)
        assertFalse(afterUiChangeOutcome.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, afterUiChangeOutcome.code)
    }

    @Test
    fun `missing snapshot or unknown region falls back to full tree capture`() {
        val nowMs = 3_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })

        // 1. 无快照 -> 回退全量抓树并放行普通坐标
        var liveCalls = 0
        var tapCalls = 0
        val treeWithNormalBtn = makeTree(
            nodes = listOf(
                makeNode(0, text = null, className = "android.widget.FrameLayout", bounds = UiBounds(0, 0, 1080, 2400), clickable = false),
                makeNode(1, text = "下一题", bounds = UiBounds(100, 200, 300, 280)),
            ),
            capturedAtMs = nowMs,
        )
        val noSnapRes = CoordTapCoordinator.executeCoordsTap(
            action = "ui.tap",
            displayId = 0,
            x = 200f,
            y = 240f,
            registry = registry,
            expectedPackageName = "com.example.shop",
            liveTreeProvider = {
                liveCalls++
                UiTreeCaptureResult.Success(treeWithNormalBtn)
            },
            dispatchGesture = {
                tapCalls++
                null
            },
        )
        assertTrue(noSnapRes.ok)
        assertEquals(1, liveCalls)
        assertEquals(1, tapCalls)

        // 2. 坐标落在未知区域（仅命中无文本无描述的空白容器，hitNode == null）-> 保守回退全量抓树
        val unknownRegionRes = CoordTapCoordinator.executeCoordsTap(
            action = "ui.tap",
            displayId = 0,
            x = 900f,
            y = 1800f,
            registry = registry,
            expectedPackageName = "com.example.shop",
            liveTreeProvider = {
                liveCalls++
                UiTreeCaptureResult.Success(treeWithNormalBtn)
            },
            dispatchGesture = {
                tapCalls++
                null
            },
        )
        assertTrue(unknownRegionRes.ok)
        assertEquals("Unknown region must fall back to live tree capture", 2, liveCalls)
        assertEquals(2, tapCalls)
    }

    @Test
    fun `normal coords on fresh snapshot allow tap without full tree capture including display tap`() {
        val nowMs = 4_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })
        val vdTree = makeTree(
            pkg = "com.example.reader",
            activity = "ReaderActivity",
            nodes = listOf(
                makeNode(0, text = null, className = "android.widget.FrameLayout", bounds = UiBounds(0, 0, 1080, 1920), clickable = false),
                makeNode(1, text = "上一章", bounds = UiBounds(80, 1600, 320, 1720)),
                makeNode(2, text = "下一章", bounds = UiBounds(720, 1600, 980, 1720)),
            ),
            capturedAtMs = nowMs,
        )
        registry.recordSnapshot(2, vdTree, capturedAtMs = nowMs)

        var vdTreeCalls = 0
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
                ShizukuOperationResult.Success(VirtualDisplaySwitchResult(displayId, 1, "com.example.reader", null, true))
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

        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ ->
                vdTreeCalls++
                UiTreeCaptureResult.Success(vdTree)
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            snapshotRegistry = registry,
        )

        val tapRes = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("x", 850)
                put("y", 1660)
            },
        )
        assertTrue(tapRes.ok)
        assertEquals(ErrorCodes.OK, tapRes.code)
        assertEquals("Fresh snapshot should bypass full tree capture", 0, vdTreeCalls)
        assertEquals(listOf(Triple(2, 850f, 1660f)), tappedCoords)
    }
}
