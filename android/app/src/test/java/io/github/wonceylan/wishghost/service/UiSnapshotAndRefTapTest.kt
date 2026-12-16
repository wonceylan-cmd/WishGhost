package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.executor.RefTapCoordinator
import io.github.wonceylan.wishghost.executor.UiTreeResponseBuilder
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UiSnapshotAndRefTapTest {

    private class FakeNode(
        override val packageName: String? = "com.example.shop",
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

    private fun extractPayload(
        root: FakeNode,
        pkg: String = "com.example.shop",
        activity: String = "HomeActivity",
    ): UiTreePayload {
        val result = UiTreeExtractor.extract(
            root = root,
            packageName = pkg,
            activityClassName = activity,
        )
        assertTrue("Expected Success, got $result", result is UiTreeCaptureResult.Success)
        return (result as UiTreeCaptureResult.Success).payload
    }

    @Test
    fun `ref assignment is stable across captures and minor sub-grid jitter and disambiguates duplicates`() {
        val root1 = FakeNode(
            className = "android.widget.FrameLayout",
            isClickable = false,
            bounds = UiBounds(0, 0, 1080, 2400),
            children = listOf(
                FakeNode(
                    viewIdResourceName = "com.example.shop:id/btn_search",
                    text = "搜索",
                    bounds = UiBounds(32, 64, 232, 144),
                ),
                FakeNode(
                    text = "删除",
                    bounds = UiBounds(400, 64, 520, 144),
                ),
                FakeNode(
                    text = "删除",
                    bounds = UiBounds(404, 68, 524, 148), // same 16px grid bucket -> #2
                ),
            ),
        )
        // Second capture with minor 2px jitter within the same 16px grid bucket
        val root2 = FakeNode(
            className = "android.widget.FrameLayout",
            isClickable = false,
            bounds = UiBounds(0, 0, 1080, 2400),
            children = listOf(
                FakeNode(
                    viewIdResourceName = "com.example.shop:id/btn_search",
                    text = "搜索",
                    bounds = UiBounds(34, 66, 234, 146),
                ),
                FakeNode(
                    text = "删除",
                    bounds = UiBounds(400, 64, 520, 144),
                ),
                FakeNode(
                    text = "删除",
                    bounds = UiBounds(404, 68, 524, 148),
                ),
            ),
        )

        val p1 = extractPayload(root1)
        val p2 = extractPayload(root2)

        assertNull(p1.nodes[0].ref) // non-clickable, no text/desc/viewId container
        val searchRef1 = p1.nodes[1].ref
        val searchRef2 = p2.nodes[1].ref
        assertNotNull(searchRef1)
        assertTrue(searchRef1!!.startsWith(UiSnapshotProcessor.REF_PREFIX))
        assertEquals(searchRef1, searchRef2)

        val dup1 = p1.nodes[2].ref
        val dup2 = p1.nodes[3].ref
        assertNotNull(dup1)
        assertNotNull(dup2)
        assertNotEquals(dup1, dup2)
        assertEquals("$dup1#2", dup2)
        assertEquals(3, p1.refCount)
    }

    @Test
    fun `screen fingerprint stays identical for same screen and changes when UI changes`() {
        val rootA = FakeNode(
            className = "android.widget.FrameLayout",
            isClickable = false,
            children = listOf(
                FakeNode(viewIdResourceName = "id/ok", text = "确认", bounds = UiBounds(100, 100, 300, 180)),
            ),
        )
        val rootSame = FakeNode(
            className = "android.widget.FrameLayout",
            isClickable = false,
            children = listOf(
                FakeNode(viewIdResourceName = "id/ok", text = "确认", bounds = UiBounds(100, 100, 300, 180)),
            ),
        )
        val rootTextChanged = FakeNode(
            className = "android.widget.FrameLayout",
            isClickable = false,
            children = listOf(
                FakeNode(viewIdResourceName = "id/ok", text = "取消", bounds = UiBounds(100, 100, 300, 180)),
            ),
        )

        val pA = extractPayload(rootA)
        val pSame = extractPayload(rootSame)
        val pChanged = extractPayload(rootTextChanged)
        val pOtherActivity = extractPayload(rootA, activity = "DetailActivity")

        assertTrue(pA.fingerprint.startsWith(UiSnapshotProcessor.FINGERPRINT_PREFIX))
        assertEquals(pA.fingerprint, pSame.fingerprint)
        assertNotEquals(pA.fingerprint, pChanged.fingerprint)
        assertNotEquals(pA.fingerprint, pOtherActivity.fingerprint)
    }

    @Test
    fun `diff returns unchanged shortcut when fingerprint matches and delta when elements change`() {
        var nowMs = 1_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })

        val treeV1 = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(viewIdResourceName = "id/title", text = "首页", bounds = UiBounds(16, 16, 200, 64), isClickable = false),
                    FakeNode(viewIdResourceName = "id/btn_a", text = "按钮A", bounds = UiBounds(16, 100, 200, 180)),
                    FakeNode(viewIdResourceName = "id/btn_b", text = "按钮B", bounds = UiBounds(16, 200, 200, 280)),
                ),
            ),
        )

        val firstRes = registry.recordAndBuildTreeResult(
            displayId = 0,
            rawPayload = treeV1,
            sinceFingerprint = null,
            diffRequested = false,
        )
        assertEquals(UiSnapshotRegistry.DIFF_MODE_FULL, firstRes.diffMode)
        assertFalse(firstRes.unchanged)
        val fp1 = firstRes.payload.fingerprint

        // Unchanged query
        nowMs += 5_000L
        val unchangedRes = registry.recordAndBuildTreeResult(
            displayId = 0,
            rawPayload = treeV1,
            sinceFingerprint = fp1,
            diffRequested = true,
        )
        assertTrue(unchangedRes.unchanged)
        assertEquals(UiSnapshotRegistry.DIFF_MODE_UNCHANGED, unchangedRes.diffMode)
        val unchangedJson = UiTreeResponseBuilder.buildResponseData(unchangedRes)
        assertEquals(true, (unchangedJson["unchanged"] as? JsonPrimitive)?.booleanOrNull)
        assertNull(unchangedJson["nodes"])

        // Changed screen: btn_a moves slightly within same 16px bucket (same ref, changed bounds),
        // btn_b removed, btn_c added
        nowMs += 5_000L
        val treeV2 = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(viewIdResourceName = "id/title", text = "首页", bounds = UiBounds(16, 16, 200, 64), isClickable = false),
                    FakeNode(viewIdResourceName = "id/btn_a", text = "按钮A", bounds = UiBounds(18, 102, 202, 182)),
                    FakeNode(viewIdResourceName = "id/btn_c", text = "按钮C", bounds = UiBounds(16, 320, 200, 400)),
                ),
            ),
        )

        val deltaRes = registry.recordAndBuildTreeResult(
            displayId = 0,
            rawPayload = treeV2,
            sinceFingerprint = fp1,
            diffRequested = true,
        )
        assertFalse(deltaRes.unchanged)
        assertEquals(UiSnapshotRegistry.DIFF_MODE_DELTA, deltaRes.diffMode)
        assertNotNull(deltaRes.diff)
        val diff = deltaRes.diff!!
        assertEquals(1, diff.addedCount)
        assertEquals("按钮C", diff.added.first().text)
        assertEquals(1, diff.removedCount)
        assertEquals("按钮B", diff.removed.first().text)
        assertEquals(1, diff.changedCount)
        assertEquals("按钮A", diff.changed.first().node.text)
        assertTrue("bounds" in diff.changed.first().changedFields)

        val deltaJson = UiTreeResponseBuilder.buildResponseData(deltaRes)
        assertEquals("delta", (deltaJson["diff_mode"] as? JsonPrimitive)?.contentOrNull)
        assertNull(deltaJson["nodes"])
        assertEquals(1, (deltaJson["diff"]!!.jsonObject["added_count"] as? JsonPrimitive)?.intOrNull)

        // Unknown baseline fingerprint falls back to full
        val fallbackRes = registry.recordAndBuildTreeResult(
            displayId = 0,
            rawPayload = treeV2,
            sinceFingerprint = "fp_unknown_00000000",
            diffRequested = true,
        )
        assertFalse(fallbackRes.unchanged)
        assertEquals(UiSnapshotRegistry.DIFF_MODE_FULL, fallbackRes.diffMode)
        val fallbackJson = UiTreeResponseBuilder.buildResponseData(fallbackRes)
        assertTrue(fallbackJson["nodes"] is JsonArray)
    }

    @Test
    fun `tap by ref succeeds when fingerprint matches and rejects with ERR_SCREEN_CHANGED when screen mutates`() {
        var nowMs = 2_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })

        val screen1 = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(viewIdResourceName = "id/buy", text = "加入购物车", bounds = UiBounds(100, 200, 300, 280)),
                ),
            ),
        )
        val snap = registry.recordSnapshot(displayId = 0, payload = screen1, capturedAtMs = nowMs)
        val targetRef = snap.payload.nodes[1].ref!!

        // 1. Live screen matches -> tap succeeds at center (200, 240)
        var tappedX = -1f
        var tappedY = -1f
        val okOutcome = RefTapCoordinator.executeRefTap(
            action = "ui.tap",
            displayId = 0,
            ref = targetRef,
            callerFingerprint = snap.fingerprint,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(screen1) },
            dispatchGesture = { x, y ->
                tappedX = x
                tappedY = y
                null
            },
        )
        assertTrue(okOutcome.ok)
        assertEquals(ErrorCodes.OK, okOutcome.code)
        assertEquals(200f, tappedX, 0.01f)
        assertEquals(240f, tappedY, 0.01f)
        assertEquals("ref", (okOutcome.data["mode"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(targetRef, (okOutcome.data["ref"] as? JsonPrimitive)?.contentOrNull)

        // 2. Live screen changed -> reject blind tap with ERR_SCREEN_CHANGED, gesture NOT dispatched
        val screen2 = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(viewIdResourceName = "id/other", text = "广告弹窗关闭", bounds = UiBounds(100, 200, 300, 280)),
                ),
            ),
        )
        var dispatchedOnChanged = false
        val changedOutcome = RefTapCoordinator.executeRefTap(
            action = "ui.tap",
            displayId = 0,
            ref = targetRef,
            callerFingerprint = snap.fingerprint,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(screen2) },
            dispatchGesture = { _, _ ->
                dispatchedOnChanged = true
                null
            },
        )
        assertFalse(changedOutcome.ok)
        assertEquals(ErrorCodes.ERR_SCREEN_CHANGED, changedOutcome.code)
        assertFalse(dispatchedOnChanged)
        assertEquals(snap.fingerprint, (changedOutcome.data["expected_fingerprint"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(screen2.fingerprint, (changedOutcome.data["current_fingerprint"] as? JsonPrimitive)?.contentOrNull)
    }

    @Test
    fun `tap by ref rejects with ERR_REF_EXPIRED after 120 seconds TTL`() {
        var nowMs = 3_000_000L
        val registry = UiSnapshotRegistry(
            refTtlMs = UiSnapshotRegistry.DEFAULT_REF_TTL_MS,
            nowMsProvider = { nowMs },
        )

        val screen = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(viewIdResourceName = "id/next", text = "下一步", bounds = UiBounds(50, 100, 250, 180)),
                ),
            ),
        )
        val snap = registry.recordSnapshot(displayId = 0, payload = screen, capturedAtMs = nowMs)
        val targetRef = snap.payload.nodes[1].ref!!

        // Advance clock by 121 seconds (> 120s TTL)
        nowMs += 121_000L
        var gestureCalled = false
        val expiredOutcome = RefTapCoordinator.executeRefTap(
            action = "ui.tap",
            displayId = 0,
            ref = targetRef,
            callerFingerprint = null,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(screen) },
            dispatchGesture = { _, _ ->
                gestureCalled = true
                null
            },
        )
        assertFalse(expiredOutcome.ok)
        assertEquals(ErrorCodes.ERR_REF_EXPIRED, expiredOutcome.code)
        assertFalse(gestureCalled)
        assertEquals(true, (expiredOutcome.data["expired"] as? JsonPrimitive)?.booleanOrNull)
    }

    @Test
    fun `tap by ref preserves hard reject on sensitive payment and password nodes`() {
        val nowMs = 4_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })

        val screen = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(
                    FakeNode(viewIdResourceName = "id/pay_btn", text = "立即支付", bounds = UiBounds(100, 500, 400, 600)),
                    FakeNode(viewIdResourceName = "id/pwd", text = "123456", isPassword = true, isEditable = true, bounds = UiBounds(100, 300, 400, 380)),
                ),
            ),
        )
        val snap = registry.recordSnapshot(displayId = 0, payload = screen, capturedAtMs = nowMs)
        val payRef = snap.payload.nodes[1].ref!!
        val pwdRef = snap.payload.nodes[2].ref!!

        var tapped = false
        val payOutcome = RefTapCoordinator.executeRefTap(
            action = "ui.tap",
            displayId = 0,
            ref = payRef,
            callerFingerprint = snap.fingerprint,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(screen) },
            dispatchGesture = { _, _ ->
                tapped = true
                null
            },
        )
        assertFalse(payOutcome.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, payOutcome.code)
        assertFalse(tapped)

        val pwdOutcome = RefTapCoordinator.executeRefTap(
            action = "ui.tap",
            displayId = 0,
            ref = pwdRef,
            callerFingerprint = snap.fingerprint,
            registry = registry,
            liveTreeProvider = { UiTreeCaptureResult.Success(screen) },
            dispatchGesture = { _, _ ->
                tapped = true
                null
            },
        )
        assertFalse(pwdOutcome.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, pwdOutcome.code)
        assertFalse(tapped)
    }

    @Test
    fun `ref and fingerprint are isolated per displayId and virtual display tap by ref and diff work`() {
        var nowMs = 5_000_000L
        val registry = UiSnapshotRegistry(nowMsProvider = { nowMs })

        val mainScreen = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(FakeNode(text = "主屏按钮", bounds = UiBounds(10, 10, 110, 90))),
            ),
        )
        var vdScreen = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(FakeNode(text = "虚拟屏按钮", bounds = UiBounds(200, 400, 400, 500))),
            ),
        )
        registry.recordSnapshot(displayId = 0, payload = mainScreen, capturedAtMs = nowMs)

        val injectedTaps = mutableListOf<Triple<Int, Float, Float>>()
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
                ShizukuOperationResult.Success(VirtualDisplaySwitchResult(displayId, 1, "com.example", null, true))
            override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> {
                injectedTaps.add(Triple(displayId, x, y))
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

        val handler = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> UiTreeCaptureResult.Success(vdScreen) },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            snapshotRegistry = registry,
        )

        // 1. display.tree on display 2
        val treeOut = handler.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject { put("display_id", 2) },
        )
        assertTrue(treeOut.ok)
        val vdFp = (treeOut.data["fingerprint"] as? JsonPrimitive)?.contentOrNull!!
        val vdNodes = treeOut.data["nodes"]!!.jsonArray
        val vdRef = (vdNodes[1].jsonObject["ref"] as? JsonPrimitive)?.contentOrNull!!
        val mainRef = registry.getLatestSnapshot(0)!!.payload.nodes[1].ref!!

        // 2. Main screen ref must NOT exist on virtual display 2 (displayId isolation)
        val crossDisplayTap = handler.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("ref", mainRef)
            },
        )
        assertFalse(crossDisplayTap.ok)
        assertEquals(ErrorCodes.ERR_NODE_NOT_FOUND, crossDisplayTap.code)

        // 3. display.tree unchanged diff shortcut on display 2
        val unchangedOut = handler.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject {
                put("display_id", 2)
                put("since_fingerprint", vdFp)
            },
        )
        assertTrue(unchangedOut.ok)
        assertEquals(true, (unchangedOut.data["unchanged"] as? JsonPrimitive)?.booleanOrNull)

        // 4. display.tap by ref on display 2 succeeds at center (300, 450)
        val vdTapOk = handler.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("ref", vdRef)
                put("fingerprint", vdFp)
            },
        )
        assertTrue(vdTapOk.ok)
        assertEquals(1, injectedTaps.size)
        assertEquals(Triple(2, 300f, 450f), injectedTaps[0])

        // 5. Mutate virtual display 2 -> tap with stale ref rejected with ERR_SCREEN_CHANGED
        vdScreen = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                isClickable = false,
                children = listOf(FakeNode(text = "虚拟屏新页面", bounds = UiBounds(200, 400, 400, 500))),
            ),
        )
        val vdTapChanged = handler.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("ref", vdRef)
                put("fingerprint", vdFp)
            },
        )
        assertFalse(vdTapChanged.ok)
        assertEquals(ErrorCodes.ERR_SCREEN_CHANGED, vdTapChanged.code)

        // 6. Destroy display 2 clears its snapshot bucket without affecting display 0
        val destroyOut = handler.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject { put("display_id", 2) },
        )
        assertTrue(destroyOut.ok)
        assertNull(registry.getLatestSnapshot(2))
        assertNotNull(registry.getLatestSnapshot(0))
    }
}
