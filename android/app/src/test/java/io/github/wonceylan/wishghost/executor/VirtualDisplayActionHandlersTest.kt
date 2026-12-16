package io.github.wonceylan.wishghost.executor

import android.view.KeyEvent
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.service.AccessibleNodeLike
import io.github.wonceylan.wishghost.service.ClipboardBridge
import io.github.wonceylan.wishghost.service.DisplayInputResult
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.service.UiTreePayload
import io.github.wonceylan.wishghost.service.VirtualDisplayInputHelper
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayCreateResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayDestroyResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayDestroyTaskReport
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayLaunchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTaskInfo
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayWakeResult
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
import org.junit.Assert.assertTrue
import org.junit.Test

class VirtualDisplayActionHandlersTest {

    private class FakeShizukuOps : ShizukuVirtualDisplayOperations {
        var nextCreateResult: ShizukuOperationResult<Int> = ShizukuOperationResult.Success(2)
        var nextCreateReportResult: ShizukuOperationResult<VirtualDisplayCreateResult>? = null
        var nextDestroyResult: ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)
        var nextDestroyReportResult: ShizukuOperationResult<VirtualDisplayDestroyResult>? = null
        var nextPowerSnapshotProvider: (Int) -> io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot = { displayId ->
            io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot(
                displayId = displayId,
                deviceInteractive = false,
                mainDisplayInteractive = false,
                mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                virtualDisplayState = HiddenApiSupport.DISPLAY_STATE_ON,
                virtualDisplayInteractive = true,
                virtualDisplayAwake = true,
            )
        }
        var nextWakeResult: ShizukuOperationResult<VirtualDisplayWakeResult> = ShizukuOperationResult.Success(
            VirtualDisplayWakeResult(
                displayId = 2,
                triggered = false,
                woken = false,
                degraded = false,
                reason = "already_awake",
            ),
        )
        val callOrder = mutableListOf<String>()
        var nextLaunchResult: ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)
        var nextLaunchReportResult: ShizukuOperationResult<VirtualDisplayLaunchResult>? = null
        val tapResultQueue = ArrayDeque<ShizukuOperationResult<Unit>>()
        val longPressResultQueue = ArrayDeque<ShizukuOperationResult<Unit>>()
        val swipeResultQueue = ArrayDeque<ShizukuOperationResult<Unit>>()
        val keyResultQueue = ArrayDeque<ShizukuOperationResult<Unit>>()
        var nextTapResult: ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)
        var nextLongPressResult: ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)
        var nextSwipeResult: ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)
        var nextKeyResult: ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)
        var nextCaptureResult: ShizukuOperationResult<ByteArray> =
            ShizukuOperationResult.Success(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x01, 0x02, 0xFF.toByte(), 0xD9.toByte()))
        var nextTasksResult: ShizukuOperationResult<VirtualDisplayTasksPayload> =
            ShizukuOperationResult.Success(
                VirtualDisplayTasksPayload(
                    displayId = 2,
                    taskCount = 2,
                    redactedCount = 0,
                    tasks = listOf(
                        VirtualDisplayTaskInfo(
                            taskId = 101,
                            packageName = "com.ss.android.ugc.aweme",
                            activityName = "com.ss.android.ugc.aweme.main.MainActivity",
                            isForeground = true,
                        ),
                        VirtualDisplayTaskInfo(
                            taskId = 102,
                            packageName = "com.xingin.xhs",
                            activityName = "com.xingin.xhs.index.v2.IndexActivityV2",
                            isForeground = false,
                        ),
                    ),
                ),
            )
        var nextSwitchResult: ShizukuOperationResult<VirtualDisplaySwitchResult> =
            ShizukuOperationResult.Success(
                VirtualDisplaySwitchResult(
                    displayId = 2,
                    taskId = 102,
                    packageName = "com.xingin.xhs",
                    activityName = "com.xingin.xhs.index.v2.IndexActivityV2",
                    switched = true,
                ),
            )

        var lastCreateArgs: List<Any>? = null
        var lastCreateOwnFocus: Boolean? = null
        var lastDestroyedDisplayId: Int? = null
        var lastDestroyMigrateTasks: Boolean? = null
        var lastLaunchArgs: Triple<String, String?, Int>? = null
        var lastLaunchKeepTaskOnDestroy: Boolean? = null
        var lastLaunchFocusMode: String? = null
        var lastTapArgs: Triple<Int, Float, Float>? = null
        var lastLongPressArgs: List<Any>? = null
        var lastSwipeArgs: List<Any>? = null
        var lastKeyArgs: Pair<Int, Int>? = null
        var lastCaptureArgs: Triple<Int, Int, Int>? = null
        var lastListTasksDisplayId: Int? = null
        var lastSwitchArgs: Triple<Int, Int?, String?>? = null

        override fun ping(): ShizukuOperationResult<String> = ShizukuOperationResult.Success("pong")

        override fun createVirtualDisplay(
            name: String,
            width: Int,
            height: Int,
            densityDpi: Int,
        ): ShizukuOperationResult<Int> {
            lastCreateArgs = listOf(name, width, height, densityDpi)
            return nextCreateResult
        }

        override fun createVirtualDisplayWithReport(
            name: String,
            width: Int,
            height: Int,
            densityDpi: Int,
        ): ShizukuOperationResult<VirtualDisplayCreateResult> =
            createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus = true)

        override fun createVirtualDisplayWithReport(
            name: String,
            width: Int,
            height: Int,
            densityDpi: Int,
            ownFocus: Boolean,
        ): ShizukuOperationResult<VirtualDisplayCreateResult> {
            lastCreateArgs = listOf(name, width, height, densityDpi)
            lastCreateOwnFocus = ownFocus
            nextCreateReportResult?.let { return it }
            val flags = HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = ownFocus) { _, fallback -> fallback }
            return when (val res = nextCreateResult) {
                is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                    VirtualDisplayCreateResult(
                        displayId = res.value,
                        ownFocus = ownFocus,
                        flags = flags,
                        flagsHex = "0x${flags.toUInt().toString(16)}",
                        imePolicyApplied = true,
                        imePolicy = HiddenApiSupport.DISPLAY_IME_POLICY_HIDE,
                        imePolicyName = "HIDE",
                        imePolicyDegraded = false,
                        imePolicyApi = "IWindowManager.setDisplayImePolicy(HIDE)",
                    ),
                )
                is ShizukuOperationResult.Failure -> res
            }
        }

        override fun destroyVirtualDisplay(displayId: Int): ShizukuOperationResult<Unit> {
            lastDestroyedDisplayId = displayId
            callOrder += "destroy:$displayId"
            return nextDestroyResult
        }

        override fun destroyVirtualDisplayWithReport(displayId: Int): ShizukuOperationResult<VirtualDisplayDestroyResult> {
            return destroyVirtualDisplayWithReport(displayId, migrateTasks = null)
        }

        override fun destroyVirtualDisplayWithReport(
            displayId: Int,
            migrateTasks: Boolean?,
        ): ShizukuOperationResult<VirtualDisplayDestroyResult> {
            lastDestroyedDisplayId = displayId
            lastDestroyMigrateTasks = migrateTasks
            callOrder += "destroy:$displayId"
            nextDestroyReportResult?.let { return it }
            return when (val res = nextDestroyResult) {
                is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                    VirtualDisplayDestroyResult(displayId = displayId, destroyed = true),
                )
                is ShizukuOperationResult.Failure -> res
            }
        }

        override fun getDisplayPowerState(displayId: Int): ShizukuOperationResult<io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot> {
            return ShizukuOperationResult.Success(nextPowerSnapshotProvider(displayId))
        }

        override fun wakeVirtualDisplayIfNeeded(displayId: Int): ShizukuOperationResult<VirtualDisplayWakeResult> {
            callOrder += "wake:$displayId"
            return nextWakeResult
        }

        override fun launchAppOnDisplay(
            packageName: String,
            activityName: String?,
            displayId: Int,
        ): ShizukuOperationResult<Unit> =
            launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = false)

        override fun launchAppOnDisplay(
            packageName: String,
            activityName: String?,
            displayId: Int,
            keepTaskOnDestroy: Boolean,
        ): ShizukuOperationResult<Unit> {
            lastLaunchArgs = Triple(packageName, activityName, displayId)
            lastLaunchKeepTaskOnDestroy = keepTaskOnDestroy
            return nextLaunchResult
        }

        override fun launchAppOnDisplayWithReport(
            packageName: String,
            activityName: String?,
            displayId: Int,
            keepTaskOnDestroy: Boolean,
            focusMode: String,
        ): ShizukuOperationResult<VirtualDisplayLaunchResult> {
            lastLaunchArgs = Triple(packageName, activityName, displayId)
            lastLaunchKeepTaskOnDestroy = keepTaskOnDestroy
            lastLaunchFocusMode = focusMode
            nextLaunchReportResult?.let { return it }
            return when (val res = nextLaunchResult) {
                is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                    VirtualDisplayLaunchResult(
                        launched = true,
                        displayId = displayId,
                        packageName = packageName,
                        activityName = activityName,
                        keepTaskOnDestroy = keepTaskOnDestroy,
                        focusMode = focusMode,
                        launchApi = "IActivityTaskManager.startActivityAsUser",
                        intentFlags = 0x10000000,
                        intentFlagsHex = "0x10000000",
                        launchBehindRequested = focusMode == "launch_behind" || focusMode == "launch_behind_restore",
                        launchBehindApplied = focusMode == "launch_behind" || focusMode == "launch_behind_restore",
                        restoreAttempted = focusMode == "restore_main_focus" || focusMode == "launch_behind_restore",
                        restoreSucceeded = focusMode == "restore_main_focus" || focusMode == "launch_behind_restore",
                    ),
                )
                is ShizukuOperationResult.Failure -> res
            }
        }

        override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> {
            callOrder += "tap:$displayId"
            lastTapArgs = Triple(displayId, x, y)
            return if (tapResultQueue.isNotEmpty()) tapResultQueue.removeFirst() else nextTapResult
        }

        override fun injectLongPress(
            displayId: Int,
            x: Float,
            y: Float,
            durationMs: Long,
        ): ShizukuOperationResult<Unit> {
            callOrder += "long_press:$displayId"
            lastLongPressArgs = listOf(displayId, x, y, durationMs)
            return if (longPressResultQueue.isNotEmpty()) longPressResultQueue.removeFirst() else nextLongPressResult
        }

        override fun injectSwipe(
            displayId: Int,
            x1: Float,
            y1: Float,
            x2: Float,
            y2: Float,
            durationMs: Long,
        ): ShizukuOperationResult<Unit> {
            callOrder += "swipe:$displayId"
            lastSwipeArgs = listOf(displayId, x1, y1, x2, y2, durationMs)
            return if (swipeResultQueue.isNotEmpty()) swipeResultQueue.removeFirst() else nextSwipeResult
        }

        override fun injectKey(displayId: Int, keyCode: Int): ShizukuOperationResult<Unit> {
            callOrder += "key:$displayId"
            lastKeyArgs = displayId to keyCode
            return if (keyResultQueue.isNotEmpty()) keyResultQueue.removeFirst() else nextKeyResult
        }

        override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ShizukuOperationResult<ByteArray> {
            lastCaptureArgs = Triple(displayId, maxWidth, quality)
            return nextCaptureResult
        }

        override fun listDisplayTasks(displayId: Int): ShizukuOperationResult<VirtualDisplayTasksPayload> {
            lastListTasksDisplayId = displayId
            return nextTasksResult
        }

        override fun switchTaskOnDisplay(
            displayId: Int,
            taskId: Int?,
            packageName: String?,
        ): ShizukuOperationResult<VirtualDisplaySwitchResult> {
            lastSwitchArgs = Triple(displayId, taskId, packageName)
            return nextSwitchResult
        }
    }

    private class FakeNode(
        override val packageName: String? = "com.example.demo",
        override val className: String? = "android.widget.TextView",
        override val viewIdResourceName: String? = null,
        override val text: String? = null,
        override val contentDescription: String? = null,
        override val hintText: String? = null,
        override val bounds: UiBounds = UiBounds(0, 0, 100, 50),
        override val isClickable: Boolean = false,
        override val isEditable: Boolean = false,
        override var isPassword: Boolean = false,
        override val isEnabled: Boolean = true,
        override val isFocused: Boolean = false,
        override val isVisibleToUser: Boolean = true,
        override val isPasswordInputType: Boolean = false,
        private val onClick: () -> Boolean = { true },
        private val onFocus: () -> Boolean = { true },
        private val onSetText: (String) -> Boolean = { true },
        private val onPaste: () -> Boolean = { true },
        private val onRefresh: (FakeNode) -> Boolean = { true },
        private val children: List<FakeNode> = emptyList(),
    ) : AccessibleNodeLike {
        var lastSetText: String? = null
            private set
        var clickCount: Int = 0
            private set
        var focusCount: Int = 0
            private set
        var pasteCount: Int = 0
            private set
        val actionLog: MutableList<String> = mutableListOf()

        override val childCount: Int get() = children.size
        override fun childAt(index: Int): AccessibleNodeLike? = children.getOrNull(index)
        override fun performClick(): Boolean {
            clickCount++
            actionLog.add("click")
            return onClick()
        }
        override fun performFocus(): Boolean {
            focusCount++
            actionLog.add("focus")
            return onFocus()
        }
        override fun performSetText(text: String): Boolean {
            lastSetText = text
            actionLog.add("setText:$text")
            return onSetText(text)
        }
        override fun performPaste(): Boolean {
            pasteCount++
            actionLog.add("paste")
            return onPaste()
        }
        override fun refresh(): Boolean = onRefresh(this)
    }

    private class FakeClipboardBridge(
        private val allowSet: Boolean = true,
    ) : ClipboardBridge {
        var currentText: String? = null
            private set
        var setCalls: Int = 0
            private set
        var clearCalls: Int = 0
            private set

        override fun setText(text: String): Boolean {
            setCalls++
            if (!allowSet) return false
            currentText = text
            return true
        }

        override fun clear() {
            clearCalls++
            currentText = null
        }
    }

    @Test
    fun `handles all shizuku virtual display actions with defaults and custom parameters`() {
        val shizuku = FakeShizukuOps()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ ->
                UiTreeCaptureResult.Blocked(ErrorCodes.ERR_ACTION_FAILED, "unused")
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
        )

        val createDefault = handlers.executeVirtualDisplayAction("display.create", JsonObject(emptyMap()))
        assertTrue(createDefault.ok)
        assertEquals(ErrorCodes.OK, createDefault.code)
        assertEquals(listOf("muse-vd", 720, 1600, 320), shizuku.lastCreateArgs)
        assertEquals(2, (createDefault.data["display_id"] as JsonPrimitive).intOrNull)

        val createCustom = handlers.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject {
                put("name", "vd-douyin")
                put("width", 1080)
                put("height", 2400)
                put("density_dpi", 420)
            },
        )
        assertTrue(createCustom.ok)
        assertEquals(listOf("vd-douyin", 1080, 2400, 420), shizuku.lastCreateArgs)

        val launch = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.ss.android.ugc.aweme")
            },
        )
        assertTrue(launch.ok)
        assertEquals(Triple("com.ss.android.ugc.aweme", null, 2), shizuku.lastLaunchArgs)

        val tasks = handlers.executeVirtualDisplayAction(
            "display.tasks",
            buildJsonObject { put("display_id", 2) },
        )
        assertTrue(tasks.ok)
        assertEquals(2, shizuku.lastListTasksDisplayId)
        assertEquals(2, (tasks.data["task_count"] as JsonPrimitive).intOrNull)
        val taskArr = tasks.data["tasks"] as JsonArray
        assertEquals(2, taskArr.size)
        assertEquals(101, (taskArr[0].jsonObject["task_id"] as JsonPrimitive).intOrNull)
        assertEquals("com.ss.android.ugc.aweme", (taskArr[0].jsonObject["package_name"] as JsonPrimitive).contentOrNull)
        assertEquals(true, (taskArr[0].jsonObject["is_foreground"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (taskArr[1].jsonObject["is_foreground"] as JsonPrimitive).booleanOrNull)

        val switchByPkg = handlers.executeVirtualDisplayAction(
            "display.switch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertTrue(switchByPkg.ok)
        assertEquals(Triple(2, null, "com.xingin.xhs"), shizuku.lastSwitchArgs)
        assertEquals(102, (switchByPkg.data["task_id"] as JsonPrimitive).intOrNull)
        assertEquals(true, (switchByPkg.data["switched"] as JsonPrimitive).booleanOrNull)

        val switchById = handlers.executeVirtualDisplayAction(
            "display.switch",
            buildJsonObject {
                put("display_id", 2)
                put("task_id", 102)
            },
        )
        assertTrue(switchById.ok)
        assertEquals(Triple(2, 102, null), shizuku.lastSwitchArgs)

        val tap = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("x", 120.5)
                put("y", 340.5)
            },
        )
        assertTrue(tap.ok)
        assertEquals(Triple(2, 120.5f, 340.5f), shizuku.lastTapArgs)

        val longPressDefault = handlers.executeVirtualDisplayAction(
            "display.long_press",
            buildJsonObject {
                put("display_id", 2)
                put("x", 150)
                put("y", 250)
            },
        )
        assertTrue(longPressDefault.ok)
        assertEquals(listOf(2, 150f, 250f, 650L), shizuku.lastLongPressArgs)
        assertEquals(650, (longPressDefault.data["duration_ms"] as JsonPrimitive).intOrNull)

        val longPressCustom = handlers.executeVirtualDisplayAction(
            "display.long_press",
            buildJsonObject {
                put("display_id", 2)
                put("x", 150)
                put("y", 250)
                put("duration_ms", 1200)
            },
        )
        assertTrue(longPressCustom.ok)
        assertEquals(listOf(2, 150f, 250f, 1200L), shizuku.lastLongPressArgs)

        val swipe = handlers.executeVirtualDisplayAction(
            "display.swipe",
            buildJsonObject {
                put("display_id", 2)
                put("x1", 100)
                put("y1", 1200)
                put("x2", 100)
                put("y2", 300)
                put("duration_ms", 450)
            },
        )
        assertTrue(swipe.ok)
        assertEquals(listOf(2, 100f, 1200f, 100f, 300f, 450L), shizuku.lastSwipeArgs)

        val key = handlers.executeVirtualDisplayAction(
            "display.key",
            buildJsonObject {
                put("display_id", 2)
                put("key_code", KeyEvent.KEYCODE_BACK)
            },
        )
        assertTrue(key.ok)
        assertEquals(2 to KeyEvent.KEYCODE_BACK, shizuku.lastKeyArgs)

        val captureBytes = byteArrayOf(10, 20, 30, 40, 50)
        shizuku.nextCaptureResult = ShizukuOperationResult.Success(captureBytes)
        val capture = handlers.executeVirtualDisplayAction(
            "display.capture",
            buildJsonObject {
                put("display_id", 2)
                put("max_width", 540)
                put("quality", 75)
            },
        )
        assertTrue(capture.ok)
        assertEquals(Triple(2, 540, 75), shizuku.lastCaptureArgs)
        val expectedB64 = Base64Strict.encode(captureBytes)
        assertEquals(expectedB64, (capture.data["image_base64"] as JsonPrimitive).contentOrNull)
        assertEquals(captureBytes.size, (capture.data["byte_count"] as JsonPrimitive).intOrNull)
        assertTrue(capture.auditSummary.contains("bytes=${captureBytes.size}"))
        assertFalse(capture.auditSummary.contains(expectedB64))

        val destroy = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject { put("display_id", 2) },
        )
        assertTrue(destroy.ok)
        assertEquals(2, shizuku.lastDestroyedDisplayId)
        assertEquals(true, (destroy.data["destroyed"] as JsonPrimitive).booleanOrNull)
    }

    @Test
    fun `validates parameters strictly and rejects display_id less than or equal to 0`() {
        val shizuku = FakeShizukuOps()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
        )

        val invalidCases = listOf(
            "display.create" to buildJsonObject { put("width", 0) },
            "display.create" to buildJsonObject { put("name", "   ") },
            "display.destroy" to buildJsonObject { put("display_id", 0) },
            "display.destroy" to buildJsonObject { put("display_id", "2") },
            "display.launch" to buildJsonObject { put("display_id", 2) },
            "display.tasks" to buildJsonObject { put("display_id", 0) },
            "display.tasks" to buildJsonObject { put("display_id", "2") },
            "display.switch" to buildJsonObject { put("display_id", 0); put("task_id", 1) },
            "display.switch" to buildJsonObject { put("display_id", 2) },
            "display.switch" to buildJsonObject { put("display_id", 2); put("task_id", 0) },
            "display.switch" to buildJsonObject { put("display_id", 2); put("package_name", "  ") },
            "display.tap" to buildJsonObject {
                put("display_id", 2)
                put("x", -1)
                put("y", 10)
            },
            "display.tap" to buildJsonObject {
                put("display_id", 2)
            },
            "display.tap" to buildJsonObject {
                put("display_id", 2)
                put("text", 123)
            },
            "display.long_press" to buildJsonObject {
                put("display_id", 0)
                put("x", 10)
                put("y", 20)
            },
            "display.long_press" to buildJsonObject {
                put("display_id", 2)
                put("x", 10)
                put("y", 20)
                put("duration_ms", 0)
            },
            "display.input" to buildJsonObject {
                put("display_id", 0)
                put("text", "hello")
            },
            "display.input" to buildJsonObject {
                put("display_id", 2)
            },
            "display.input" to buildJsonObject {
                put("display_id", 2)
                put("text", 12345)
            },
            "display.swipe" to buildJsonObject {
                put("display_id", 2)
                put("x1", 10)
                put("y1", 20)
                put("x2", 30)
                put("y2", 40)
                put("duration_ms", 0)
            },
            "display.key" to buildJsonObject {
                put("display_id", 2)
                put("key_code", 0)
            },
            "display.capture" to buildJsonObject {
                put("display_id", 2)
                put("quality", 101)
            },
            "display.tree" to buildJsonObject {
                put("display_id", -1)
            },
            "display.tree" to buildJsonObject {
                put("display_id", 2)
                put("max_nodes", 0)
            },
        )

        invalidCases.forEach { (action, params) ->
            val outcome = handlers.executeVirtualDisplayAction(action, params)
            assertFalse("Expected validation failure for $action $params", outcome.ok)
            assertEquals("Expected ERR_INVALID_PARAMS for $action $params", ErrorCodes.ERR_INVALID_PARAMS, outcome.code)
        }
    }

    @Test
    fun `enforces blacklist sensitive activity fusing and paused state`() {
        val shizuku = FakeShizukuOps()
        var paused = false
        var windowGuard: WindowGuardResult = WindowGuardResult.Allowed

        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { paused },
            displayWindowGuardProvider = { windowGuard },
        )

        val blockedPkg = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.eg.android.AlipayGphone")
            },
        )
        assertFalse(blockedPkg.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blockedPkg.code)

        val blockedSwitchPkg = handlers.executeVirtualDisplayAction(
            "display.switch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.eg.android.AlipayGphone")
            },
        )
        assertFalse(blockedSwitchPkg.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blockedSwitchPkg.code)

        shizuku.nextSwitchResult = ShizukuOperationResult.Failure(
            code = ErrorCodes.ERR_FOREGROUND_CONFLICT,
            message = "目标应用正位于主屏 Display0 前台",
            status = ShizukuStatus.READY,
        )
        val conflictSwitch = handlers.executeVirtualDisplayAction(
            "display.switch",
            buildJsonObject {
                put("display_id", 2)
                put("task_id", 101)
            },
        )
        assertFalse(conflictSwitch.ok)
        assertEquals(ErrorCodes.ERR_FOREGROUND_CONFLICT, conflictSwitch.code)

        val fusedActivity = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", SecurityBlacklist.WECHAT_PACKAGE)
                put("activity_name", "com.tencent.mm.plugin.wallet.ui.WalletBalanceManagerUI")
            },
        )
        assertFalse(fusedActivity.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, fusedActivity.code)

        windowGuard = WindowGuardResult.Blocked(
            code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
            reason = "敏感支付页禁止操作",
        )
        listOf(
            "display.tap" to buildJsonObject { put("display_id", 2); put("x", 10); put("y", 20) },
            "display.long_press" to buildJsonObject { put("display_id", 2); put("x", 10); put("y", 20) },
            "display.input" to buildJsonObject { put("display_id", 2); put("text", "secret-input") },
            "display.swipe" to buildJsonObject { put("display_id", 2); put("x1", 10); put("y1", 20); put("x2", 30); put("y2", 40) },
            "display.key" to buildJsonObject { put("display_id", 2); put("key_code", 4) },
            "display.capture" to buildJsonObject { put("display_id", 2) },
        ).forEach { (action, params) ->
            val res = handlers.executeVirtualDisplayAction(action, params)
            assertFalse(res.ok)
            assertEquals(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, res.code)
        }

        paused = true
        val pausedRes = handlers.executeVirtualDisplayAction("display.create", JsonObject(emptyMap()))
        assertFalse(pausedRes.ok)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, pausedRes.code)
    }

    @Test
    fun `display tree reuses existing UiTreeExtractor serialization and redaction`() {
        val shizuku = FakeShizukuOps()
        val root = FakeNode(
            packageName = "com.example.shop",
            children = listOf(
                FakeNode(text = "secret123", isPassword = true),
                FakeNode(text = "短信验证码：654321"),
                FakeNode(text = "立即下单", isClickable = true),
            ),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { displayId, maxNodes ->
                assertEquals(3, displayId)
                UiTreeExtractor.extract(
                    root = root,
                    packageName = "com.example.shop",
                    activityClassName = "com.example.shop.OrderActivity",
                    isPaused = false,
                    maxNodes = maxNodes,
                )
            },
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject {
                put("display_id", 3)
                put("max_nodes", 500)
            },
        )
        assertTrue(outcome.ok)
        assertEquals(ErrorCodes.OK, outcome.code)
        assertEquals(2, outcome.redactedCount)
        assertEquals(3, (outcome.data["display_id"] as JsonPrimitive).intOrNull)
        assertEquals("com.example.shop", (outcome.data["package_name"] as JsonPrimitive).contentOrNull)
        assertEquals(4, (outcome.data["node_count"] as JsonPrimitive).intOrNull)
        assertEquals(2, (outcome.data["redacted_count"] as JsonPrimitive).intOrNull)

        val nodes = outcome.data["nodes"] as JsonArray
        assertEquals("[REDACTED]", (nodes[1].jsonObject["text"] as JsonPrimitive).contentOrNull)
        assertEquals("短信验证码：[REDACTED]", (nodes[2].jsonObject["text"] as JsonPrimitive).contentOrNull)
        assertEquals("立即下单", (nodes[3].jsonObject["text"] as JsonPrimitive).contentOrNull)
        assertTrue(outcome.auditSummary.contains("redacted=2"))
    }

    @Test
    fun `propagates Shizuku inactive failure explicitly without fallback`() {
        val shizuku = FakeShizukuOps().apply {
            nextTapResult = ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 服务未运行，绝不静默回退主屏",
                status = ShizukuStatus.NOT_RUNNING,
            )
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("x", 100)
                put("y", 200)
            },
        )
        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, outcome.code)
        assertTrue(outcome.message.contains("绝不静默回退主屏"))
    }

    @Test
    fun `display tap supports text and view_id lookup in virtual display tree and rejects sensitive targets`() {
        val shizuku = FakeShizukuOps()
        val root = FakeNode(
            packageName = "com.example.shop",
            children = listOf(
                FakeNode(
                    text = "搜索商品",
                    viewIdResourceName = "com.example.shop:id/search_btn",
                    bounds = UiBounds(100, 200, 300, 280),
                    isClickable = true,
                ),
                FakeNode(
                    text = "立即付款",
                    viewIdResourceName = "com.example.shop:id/pay_btn",
                    bounds = UiBounds(100, 400, 300, 480),
                    isClickable = true,
                ),
                FakeNode(
                    text = "secret",
                    viewIdResourceName = "com.example.shop:id/et_pwd",
                    bounds = UiBounds(100, 500, 300, 560),
                    isPassword = true,
                ),
                FakeNode(
                    text = "无边界按钮",
                    viewIdResourceName = "com.example.shop:id/empty_btn",
                    bounds = UiBounds(0, 0, 0, 0),
                ),
            ),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, maxNodes ->
                UiTreeExtractor.extract(
                    root = root,
                    packageName = "com.example.shop",
                    activityClassName = "com.example.shop.HomeActivity",
                    isPaused = false,
                    maxNodes = maxNodes,
                )
            },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
        )

        // 1. 按 text 查找并计算中心坐标注入点按
        val tapByText = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("text", "搜索")
            },
        )
        assertTrue(tapByText.ok)
        assertEquals(Triple(2, 200f, 240f), shizuku.lastTapArgs)
        assertEquals("text", (tapByText.data["mode"] as JsonPrimitive).contentOrNull)

        // 2. 按 view_id 查找并计算中心坐标注入点按
        shizuku.lastTapArgs = null
        val tapByViewId = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("view_id", "com.example.shop:id/search_btn")
            },
        )
        assertTrue(tapByViewId.ok)
        assertEquals(Triple(2, 200f, 240f), shizuku.lastTapArgs)
        assertEquals("view_id", (tapByViewId.data["mode"] as JsonPrimitive).contentOrNull)

        // 3. 敏感词拒绝（text 查询与 view_id 命中的敏感节点）
        shizuku.lastTapArgs = null
        val sensitiveByText = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("text", "立即付款")
            },
        )
        assertFalse(sensitiveByText.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, sensitiveByText.code)
        assertEquals(null, shizuku.lastTapArgs)

        val sensitiveByViewId = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("view_id", "com.example.shop:id/pay_btn")
            },
        )
        assertFalse(sensitiveByViewId.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, sensitiveByViewId.code)
        assertEquals(null, shizuku.lastTapArgs)

        val sensitivePasswordNode = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("view_id", "com.example.shop:id/et_pwd")
            },
        )
        assertFalse(sensitivePasswordNode.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, sensitivePasswordNode.code)

        // 4. 节点不存在与空 bounds
        val notFound = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("text", "不存在的按钮")
            },
        )
        assertFalse(notFound.ok)
        assertEquals(ErrorCodes.ERR_NODE_NOT_FOUND, notFound.code)

        val emptyBounds = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("view_id", "com.example.shop:id/empty_btn")
            },
        )
        assertFalse(emptyBounds.ok)
        assertEquals(ErrorCodes.ERR_GESTURE_FAILED, emptyBounds.code)
    }

    @Test
    fun `display input fills editable node, rejects password, and logs only text length in audit`() {
        val secretText = "MySensitiveSearchQuery_9876"
        var capturedDisplayId = -1
        var capturedText = ""
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = FakeShizukuOps(),
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            displayInputProvider = { displayId, text ->
                capturedDisplayId = displayId
                capturedText = text
                DisplayInputResult.Success(displayId, text.length)
            },
        )

        val okOutcome = handlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 3)
                put("text", secretText)
            },
        )
        assertTrue(okOutcome.ok)
        assertEquals(3, capturedDisplayId)
        assertEquals(secretText, capturedText)
        assertEquals(secretText.length, (okOutcome.data["text_length"] as JsonPrimitive).intOrNull)
        assertTrue(okOutcome.auditSummary.contains("text_length=${secretText.length}"))
        assertFalse(okOutcome.auditSummary.contains(secretText))
        assertFalse(okOutcome.data.toString().contains(secretText))

        // 密码框拒绝且审计不记明文
        val pwdHandlers = VirtualDisplayActionHandlers(
            shizukuOps = FakeShizukuOps(),
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            displayInputProvider = { _, _ ->
                DisplayInputResult.Failure(
                    errorCode = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                    message = "目标输入框为密码框，拒绝在虚拟屏填入文本",
                )
            },
        )
        val pwdOutcome = pwdHandlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 3)
                put("text", secretText)
            },
        )
        assertFalse(pwdOutcome.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, pwdOutcome.code)
        assertTrue(pwdOutcome.auditSummary.contains("text_length=${secretText.length}"))
        assertFalse(pwdOutcome.auditSummary.contains(secretText))
    }

    @Test
    fun `VirtualDisplayInputHelper prioritizes focused editable node and blocks password fields`() {
        val unfocusedEditable = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = false,
        )
        val focusedEditable = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = true,
        )
        val rootWithFocus = FakeNode(
            packageName = "com.example.notes",
            children = listOf(unfocusedEditable, focusedEditable),
        )
        val focusRes = VirtualDisplayInputHelper.findAndInput(2, rootWithFocus, "hello-vd")
        assertTrue(focusRes is DisplayInputResult.Success)
        assertEquals("hello-vd", focusedEditable.lastSetText)
        assertEquals(null, unfocusedEditable.lastSetText)

        // 无聚焦时回退到可见可编辑节点
        val fallbackEditable = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = false,
            isVisibleToUser = true,
        )
        val fallbackRoot = FakeNode(
            packageName = "com.example.notes",
            children = listOf(FakeNode(text = "标签"), fallbackEditable),
        )
        val fallbackRes = VirtualDisplayInputHelper.findAndInput(2, fallbackRoot, "fallback-ok")
        assertTrue(fallbackRes is DisplayInputResult.Success)
        assertEquals("fallback-ok", fallbackEditable.lastSetText)

        // 密码框硬拒绝（isPassword / isPasswordInputType / hintText / viewId）
        listOf(
            FakeNode(packageName = "com.example.notes", isEditable = true, isFocused = true, isPassword = true),
            FakeNode(packageName = "com.example.notes", isEditable = true, isPasswordInputType = true),
            FakeNode(packageName = "com.example.notes", isEditable = true, hintText = "请输入登录密码"),
            FakeNode(packageName = "com.example.notes", isEditable = true, viewIdResourceName = "com.example:id/et_password"),
        ).forEach { pwdNode ->
            val pwdRoot = FakeNode(packageName = "com.example.notes", children = listOf(pwdNode))
            val res = VirtualDisplayInputHelper.findAndInput(2, pwdRoot, "123456")
            assertTrue("Expected failure for password node", res is DisplayInputResult.Failure)
            assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (res as DisplayInputResult.Failure).errorCode)
            assertEquals(null, pwdNode.lastSetText)
        }

        // 无可编辑节点返回 ERR_FOCUS_NOT_EDITABLE
        val noEditableRoot = FakeNode(packageName = "com.example.notes", children = listOf(FakeNode(text = "只读文本")))
        val noEditableRes = VirtualDisplayInputHelper.findAndInput(2, noEditableRoot, "abc")
        assertTrue(noEditableRes is DisplayInputResult.Failure)
        assertEquals(ErrorCodes.ERR_FOCUS_NOT_EDITABLE, (noEditableRes as DisplayInputResult.Failure).errorCode)
    }

    @Test
    fun `VirtualDisplayInputHelper scans all windows, prefers focused then largest area, focuses 300ms before setText, and falls back to clipboard paste`() {
        // 1. 跨窗口扫描：无聚焦节点时选择面积最大的可见可用 editable 节点（便签标题小框 vs 正文大框）
        val smallTitleField = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = false,
            bounds = UiBounds(0, 100, 800, 200), // area = 80_000
        )
        val invisibleHugeField = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = false,
            isVisibleToUser = false,
            bounds = UiBounds(0, 0, 1080, 2000), // invisible should lose to visible
        )
        val largeNoteBodyField = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = false,
            bounds = UiBounds(0, 220, 1080, 1820), // area = 1_728_000
        )
        val window1 = FakeNode(packageName = "com.example.notes", children = listOf(smallTitleField, invisibleHugeField))
        val window2 = FakeNode(packageName = "com.example.notes", children = listOf(largeNoteBodyField))

        val sleepLog = mutableListOf<Long>()
        val clipboard1 = FakeClipboardBridge()
        val largestRes = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(window1, window2),
            text = "便签正文内容",
            sleepMs = { ms ->
                sleepLog.add(ms)
                largeNoteBodyField.actionLog.add("sleep:$ms")
            },
            clipboardBridge = clipboard1,
        )
        assertTrue(largestRes is DisplayInputResult.Success)
        assertEquals("便签正文内容", largeNoteBodyField.lastSetText)
        assertEquals(null, smallTitleField.lastSetText)
        assertEquals(null, invisibleHugeField.lastSetText)
        assertEquals(1, largeNoteBodyField.clickCount)
        assertEquals(1, largeNoteBodyField.focusCount)
        assertEquals(listOf(300L), sleepLog)
        assertEquals(
            listOf("click", "focus", "sleep:300", "setText:便签正文内容"),
            largeNoteBodyField.actionLog,
        )
        // SET_TEXT 成功不应触碰剪贴板
        assertEquals(0, clipboard1.setCalls)
        assertEquals(0, clipboard1.clearCalls)

        // 2. 跨窗口扫描：第二个窗口的已聚焦节点优先于第一个窗口面积更大的未聚焦节点
        val unfocusedHuge = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = false,
            bounds = UiBounds(0, 0, 1080, 1800),
        )
        val focusedSmall = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = true,
            bounds = UiBounds(0, 0, 200, 60),
        )
        val focusedWinsRes = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(
                FakeNode(packageName = "com.example.notes", children = listOf(unfocusedHuge)),
                FakeNode(packageName = "com.example.notes", children = listOf(focusedSmall)),
            ),
            text = "focused-wins",
            sleepMs = {},
            clipboardBridge = FakeClipboardBridge(),
        )
        assertTrue(focusedWinsRes is DisplayInputResult.Success)
        assertEquals("focused-wins", focusedSmall.lastSetText)
        assertEquals(null, unfocusedHuge.lastSetText)

        // 3. SET_TEXT 失败时回退剪贴板 ACTION_PASTE，并在用后清空剪贴板
        var clipSeenDuringPaste: String? = null
        val clipboardFallback = FakeClipboardBridge()
        val setTextFailPasteOk = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            onSetText = { false },
            onPaste = {
                clipSeenDuringPaste = clipboardFallback.currentText
                true
            },
        )
        val pasteSleepLog = mutableListOf<Long>()
        val pasteRes = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(FakeNode(packageName = "com.example.notes", children = listOf(setTextFailPasteOk))),
            text = "paste-secret-note",
            sleepMs = { pasteSleepLog.add(it) },
            clipboardBridge = clipboardFallback,
        )
        assertTrue(pasteRes is DisplayInputResult.Success)
        assertEquals(17, (pasteRes as DisplayInputResult.Success).textLength)
        assertEquals(1, setTextFailPasteOk.pasteCount)
        assertEquals("paste-secret-note", clipSeenDuringPaste)
        assertEquals(1, clipboardFallback.setCalls)
        assertEquals(1, clipboardFallback.clearCalls)
        assertEquals(null, clipboardFallback.currentText)
        assertEquals(listOf(300L, 100L), pasteSleepLog)

        // 4. SET_TEXT 与 ACTION_PASTE 均失败时仍清空剪贴板并返回 ERR_ACTION_FAILED
        val clipboardBothFail = FakeClipboardBridge()
        val bothFailNode = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            onSetText = { false },
            onPaste = { false },
        )
        val bothFailRes = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(FakeNode(packageName = "com.example.notes", children = listOf(bothFailNode))),
            text = "fail-secret",
            sleepMs = {},
            clipboardBridge = clipboardBothFail,
        )
        assertTrue(bothFailRes is DisplayInputResult.Failure)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, (bothFailRes as DisplayInputResult.Failure).errorCode)
        assertEquals(1, clipboardBothFail.setCalls)
        assertEquals(1, clipboardBothFail.clearCalls)
        assertEquals(null, clipboardBothFail.currentText)

        // 5. 密码框在聚焦前后均硬拒绝，绝不点击、不填字、不写入剪贴板
        val pwdClipboard = FakeClipboardBridge()
        val passwordNode = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = true,
            isPassword = true,
        )
        val pwdRes = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(FakeNode(packageName = "com.example.notes", children = listOf(passwordNode))),
            text = "pwd-secret",
            sleepMs = {},
            clipboardBridge = pwdClipboard,
        )
        assertTrue(pwdRes is DisplayInputResult.Failure)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (pwdRes as DisplayInputResult.Failure).errorCode)
        assertEquals(0, passwordNode.clickCount)
        assertEquals(0, passwordNode.focusCount)
        assertEquals(null, passwordNode.lastSetText)
        assertEquals(0, passwordNode.pasteCount)
        assertEquals(0, pwdClipboard.setCalls)

        // 聚焦后动态变为密码框也硬拒绝
        val dynamicClipboard = FakeClipboardBridge()
        val dynamicPwdNode = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isPassword = false,
            onRefresh = { node ->
                node.isPassword = true
                true
            },
        )
        val dynamicPwdRes = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(FakeNode(packageName = "com.example.notes", children = listOf(dynamicPwdNode))),
            text = "dynamic-pwd-secret",
            sleepMs = {},
            clipboardBridge = dynamicClipboard,
        )
        assertTrue(dynamicPwdRes is DisplayInputResult.Failure)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (dynamicPwdRes as DisplayInputResult.Failure).errorCode)
        assertEquals(null, dynamicPwdNode.lastSetText)
        assertEquals(0, dynamicPwdNode.pasteCount)
        assertEquals(0, dynamicClipboard.setCalls)
    }

    @Test
    fun `notifies lifecycle callbacks on virtual display create and destroy`() {
        val shizuku = FakeShizukuOps()
        val createdIds = mutableListOf<Int>()
        val destroyedIds = mutableListOf<Int>()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            onVirtualDisplayCreated = { createdIds.add(it) },
            onVirtualDisplayDestroyed = { destroyedIds.add(it) },
        )

        shizuku.nextCreateResult = ShizukuOperationResult.Success(11)
        val createRes = handlers.executeVirtualDisplayAction("display.create", JsonObject(emptyMap()))
        assertTrue(createRes.ok)
        assertEquals(listOf(11), createdIds)

        val destroyRes = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject { put("display_id", 11) },
        )
        assertTrue(destroyRes.ok)
        assertEquals(listOf(11), destroyedIds)

        // If UserService reports ERR_INVALID_PARAMS (already gone), still notify destroyed
        shizuku.nextDestroyResult = ShizukuOperationResult.Failure(
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "虚拟屏 displayId=12 不存在或已销毁",
            status = ShizukuStatus.READY,
        )
        val missingDestroyRes = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject { put("display_id", 12) },
        )
        assertFalse(missingDestroyRes.ok)
        assertEquals(listOf(11, 12), destroyedIds)
    }

    @Test
    fun `already-awake virtual display injects directly without calling wake even when main screen is off and exposes full wake diagnostics`() {
        val shizuku = FakeShizukuOps().apply {
            nextPowerSnapshotProvider = { displayId ->
                io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot(
                    displayId = displayId,
                    deviceInteractive = false,
                    mainDisplayInteractive = false,
                    mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayState = HiddenApiSupport.DISPLAY_STATE_ON,
                    virtualDisplayInteractive = true,
                    virtualDisplayAwake = true,
                )
            }
        }
        val audits = mutableListOf<Triple<String, String, String>>()
        val registry = UiSnapshotRegistry()
        val treePayload = UiTreePayload(
            packageName = "com.coloros.calculator",
            activityClassName = "com.coloros.calculator.Calculator",
            nodeCount = 1,
            truncated = false,
            redactedCount = 0,
            nodes = listOf(
                UiNodeSnapshot(
                    index = 0,
                    parentIndex = -1,
                    className = "android.widget.Button",
                    text = "7",
                    contentDescription = "7",
                    viewId = "com.coloros.calculator:id/digit_7",
                    clickable = true,
                    editable = false,
                    password = false,
                    redacted = false,
                    bounds = UiBounds(100, 200, 200, 300),
                ),
            ),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> UiTreeCaptureResult.Success(treePayload) },
            displayInputProvider = { displayId, text ->
                shizuku.callOrder += "input:$displayId"
                DisplayInputResult.Success(displayId, text.length)
            },
            snapshotRegistry = registry,
            auditLogger = { action, code, summary -> audits += Triple(action, code, summary) },
        )

        // 1. display.tree 获取 ref，再按 ref 点按（模拟真机复现路径）
        val treeRes = handlers.executeVirtualDisplayAction("display.tree", buildJsonObject { put("display_id", 2) })
        assertTrue(treeRes.ok)
        val digitRef = treeRes.data["nodes"]!!.jsonArray[0].jsonObject["ref"]!!.let { (it as JsonPrimitive).content }
        val refTapRes = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("ref", digitRef)
            },
        )
        assertTrue(refTapRes.ok)
        val refWake = refTapRes.data["wake"]!!.jsonObject
        assertEquals(false, (refWake["wake_attempted"] as JsonPrimitive).booleanOrNull)
        assertEquals(2, (refWake["target_display_id"] as JsonPrimitive).intOrNull)
        assertEquals(false, (refWake["main_display_interactive_before"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (refWake["main_display_interactive_after"] as JsonPrimitive).booleanOrNull)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_ON, (refWake["virtual_display_state_before"] as JsonPrimitive).intOrNull)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_ON, (refWake["virtual_display_state_after"] as JsonPrimitive).intOrNull)
        assertEquals("already_awake", (refWake["reason"] as JsonPrimitive).content)
        assertEquals(false, (refWake["retried"] as JsonPrimitive).booleanOrNull)

        // 2. coords / long_press / swipe / input / key 均直接注入、不调用 wake
        assertTrue(handlers.executeVirtualDisplayAction("display.tap", buildJsonObject { put("display_id", 2); put("x", 100); put("y", 200) }).ok)
        assertTrue(handlers.executeVirtualDisplayAction("display.long_press", buildJsonObject { put("display_id", 2); put("x", 120); put("y", 240) }).ok)
        assertTrue(handlers.executeVirtualDisplayAction("display.swipe", buildJsonObject { put("display_id", 2); put("x1", 10); put("y1", 20); put("x2", 100); put("y2", 200) }).ok)
        assertTrue(handlers.executeVirtualDisplayAction("display.input", buildJsonObject { put("display_id", 2); put("text", "hello") }).ok)
        assertTrue(handlers.executeVirtualDisplayAction("display.key", buildJsonObject { put("display_id", 2); put("key_code", KeyEvent.KEYCODE_BACK) }).ok)

        assertEquals(
            listOf("tap:2", "tap:2", "long_press:2", "swipe:2", "input:2", "key:2"),
            shizuku.callOrder,
        )
        assertTrue("已醒虚拟屏绝不应触发 display.wake 审计", audits.isEmpty())

        // 3. 即使已醒虚拟屏注入失败，也不应盲目唤醒主屏
        shizuku.callOrder.clear()
        shizuku.tapResultQueue.addLast(
            ShizukuOperationResult.Failure(ErrorCodes.ERR_GESTURE_FAILED, "gesture failed", ShizukuStatus.READY),
        )
        val failedWhileAwake = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject { put("display_id", 2); put("x", 50); put("y", 60) },
        )
        assertFalse(failedWhileAwake.ok)
        assertEquals(listOf("tap:2"), shizuku.callOrder)
        val failWake = failedWhileAwake.data["wake"]!!.jsonObject
        assertEquals(false, (failWake["wake_attempted"] as JsonPrimitive).booleanOrNull)
        assertEquals("already_awake_no_retry", (failWake["reason"] as JsonPrimitive).content)
        assertTrue(audits.isEmpty())
    }

    @Test
    fun `inject-first only wakes and retries when injection fails on asleep virtual display and records full diagnostics`() {
        var awakeNow = false
        val shizuku = FakeShizukuOps().apply {
            nextPowerSnapshotProvider = { displayId ->
                io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot(
                    displayId = displayId,
                    deviceInteractive = false,
                    mainDisplayInteractive = false,
                    mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayState = if (awakeNow) HiddenApiSupport.DISPLAY_STATE_ON else HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayInteractive = awakeNow,
                    virtualDisplayAwake = awakeNow,
                )
            }
            nextWakeResult = ShizukuOperationResult.Success(
                VirtualDisplayWakeResult(
                    displayId = 2,
                    triggered = true,
                    woken = true,
                    degraded = false,
                    deviceInteractive = false,
                    displayState = HiddenApiSupport.DISPLAY_STATE_ON,
                    mainDisplayInteractiveBefore = false,
                    mainDisplayInteractiveAfter = false,
                    mainDisplayStateBefore = HiddenApiSupport.DISPLAY_STATE_OFF,
                    mainDisplayStateAfter = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayStateBefore = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayStateAfter = HiddenApiSupport.DISPLAY_STATE_ON,
                    virtualDisplayInteractiveBefore = false,
                    virtualDisplayInteractiveAfter = true,
                    api = "IPowerManager.wakeUpWithDisplayId(5)",
                    reason = "ok",
                ),
            )
        }
        val audits = mutableListOf<Triple<String, String, String>>()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> UiTreeCaptureResult.Blocked(ErrorCodes.ERR_ACCESSIBILITY_INACTIVE, "skip") },
            auditLogger = { action, code, summary ->
                if (action == VirtualDisplayActionHandlers.ACTION_DISPLAY_WAKE) {
                    awakeNow = true
                }
                audits += Triple(action, code, summary)
            },
        )

        // 1. 即使虚拟屏显示 STATE_OFF，若首次注入直接成功 -> 仍不触发唤醒
        val firstOk = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject { put("display_id", 2); put("x", 10); put("y", 20) },
        )
        assertTrue(firstOk.ok)
        assertEquals(listOf("tap:2"), shizuku.callOrder)
        assertEquals(false, (firstOk.data["wake"]!!.jsonObject["wake_attempted"] as JsonPrimitive).booleanOrNull)
        assertEquals("inject_first_succeeded", (firstOk.data["wake"]!!.jsonObject["reason"] as JsonPrimitive).content)
        assertTrue(audits.isEmpty())

        // 2. 首次注入失败 (ERR_GESTURE_FAILED) -> 定向唤醒虚拟屏 -> 重试注入成功
        shizuku.callOrder.clear()
        shizuku.tapResultQueue.addLast(
            ShizukuOperationResult.Failure(ErrorCodes.ERR_GESTURE_FAILED, "dropped while asleep", ShizukuStatus.READY),
        )
        shizuku.tapResultQueue.addLast(ShizukuOperationResult.Success(Unit))

        val retryOk = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject { put("display_id", 2); put("x", 100); put("y", 200) },
        )
        assertTrue(retryOk.ok)
        assertEquals(listOf("tap:2", "wake:2", "tap:2"), shizuku.callOrder)
        assertTrue(retryOk.auditSummary.contains("wake=ok(IPowerManager.wakeUpWithDisplayId(5))"))
        val wakeJson = retryOk.data["wake"]!!.jsonObject
        assertEquals(true, (wakeJson["wake_attempted"] as JsonPrimitive).booleanOrNull)
        assertEquals("IPowerManager.wakeUpWithDisplayId(5)", (wakeJson["wake_method"] as JsonPrimitive).content)
        assertEquals(2, (wakeJson["target_display_id"] as JsonPrimitive).intOrNull)
        assertEquals(true, (wakeJson["woken"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (wakeJson["retried"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (wakeJson["main_display_interactive_before"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (wakeJson["main_display_interactive_after"] as JsonPrimitive).booleanOrNull)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_OFF, (wakeJson["virtual_display_state_before"] as JsonPrimitive).intOrNull)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_ON, (wakeJson["virtual_display_state_after"] as JsonPrimitive).intOrNull)

        assertEquals(1, audits.size)
        assertEquals(VirtualDisplayActionHandlers.ACTION_DISPLAY_WAKE, audits[0].first)
        assertEquals(ErrorCodes.OK, audits[0].second)
        assertTrue(audits[0].third.contains("main_interactive=false->false"))
        assertTrue(audits[0].third.contains("vd_state=1->2"))
        assertTrue(audits[0].third.contains("wake_method=IPowerManager.wakeUpWithDisplayId(5)"))
    }

    @Test
    fun `injection actions degrade gracefully and record audit when wake API is unavailable or Shizuku wake fails on asleep display`() {
        val shizuku = FakeShizukuOps().apply {
            nextPowerSnapshotProvider = { displayId ->
                io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot(
                    displayId = displayId,
                    deviceInteractive = false,
                    mainDisplayInteractive = false,
                    mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayInteractive = false,
                    virtualDisplayAwake = false,
                )
            }
            nextWakeResult = ShizukuOperationResult.Success(
                VirtualDisplayWakeResult(
                    displayId = 2,
                    triggered = true,
                    woken = false,
                    degraded = true,
                    deviceInteractive = false,
                    displayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    mainDisplayInteractiveBefore = false,
                    mainDisplayInteractiveAfter = false,
                    virtualDisplayStateBefore = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayStateAfter = HiddenApiSupport.DISPLAY_STATE_OFF,
                    api = null,
                    reason = "per_display_wake_api_unavailable",
                ),
            )
            tapResultQueue.addLast(
                ShizukuOperationResult.Failure(ErrorCodes.ERR_GESTURE_FAILED, "asleep", ShizukuStatus.READY),
            )
        }
        val audits = mutableListOf<Triple<String, String, String>>()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> UiTreeCaptureResult.Blocked(ErrorCodes.ERR_ACCESSIBILITY_INACTIVE, "skip") },
            displayInputProvider = { _, _ ->
                DisplayInputResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "input failed on asleep display")
            },
            auditLogger = { action, code, summary -> audits += Triple(action, code, summary) },
        )

        val tapRes = handlers.executeVirtualDisplayAction(
            "display.tap",
            buildJsonObject {
                put("display_id", 2)
                put("x", 50)
                put("y", 60)
            },
        )
        assertFalse(tapRes.ok)
        assertTrue(tapRes.auditSummary.contains("wake=degraded"))
        val tapWake = tapRes.data["wake"]!!.jsonObject
        assertEquals(true, (tapWake["wake_attempted"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (tapWake["degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (tapWake["retried"] as JsonPrimitive).booleanOrNull)
        assertEquals(1, audits.size)
        assertEquals(VirtualDisplayActionHandlers.AUDIT_RESULT_DEGRADED, audits[0].second)

        // Shizuku wake 返回 Failure 时，display.input 同样降级审计留痕且不泄漏明文
        shizuku.nextWakeResult = ShizukuOperationResult.Failure(
            code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
            message = "Shizuku 未运行",
            status = ShizukuStatus.NOT_RUNNING,
        )
        val inputRes = handlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 2)
                put("text", "secret")
            },
        )
        assertFalse(inputRes.ok)
        assertFalse(inputRes.auditSummary.contains("secret"))
        assertTrue(inputRes.auditSummary.contains("wake=degraded(${ErrorCodes.ERR_SHIZUKU_INACTIVE})"))
        assertEquals(2, audits.size)
        assertEquals(VirtualDisplayActionHandlers.AUDIT_RESULT_DEGRADED, audits[1].second)
    }

    @Test
    fun `display destroy reports task migration success and failure degradation in data and audit`() {
        val shizuku = FakeShizukuOps()
        val audits = mutableListOf<Triple<String, String, String>>()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            auditLogger = { action, code, summary -> audits += Triple(action, code, summary) },
        )

        // 1. 回迁成功
        shizuku.nextDestroyReportResult = ShizukuOperationResult.Success(
            VirtualDisplayDestroyResult(
                displayId = 3,
                destroyed = true,
                migrationAttempted = true,
                migratedTaskIds = listOf(102, 101),
                failedTaskIds = emptyList(),
                migrationDegraded = false,
                migrationApi = "IActivityTaskManager.moveRootTaskToDisplay(2)",
                display0ForegroundRestored = true,
            ),
        )
        val okRes = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject { put("display_id", 3) },
        )
        assertTrue(okRes.ok)
        assertEquals(2, (okRes.data["migrated_task_count"] as JsonPrimitive).intOrNull)
        assertEquals(0, (okRes.data["failed_task_count"] as JsonPrimitive).intOrNull)
        assertEquals(false, (okRes.data["migration_degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (okRes.data["display0_foreground_restored"] as JsonPrimitive).booleanOrNull)
        assertTrue(okRes.auditSummary.contains("migrated=2"))
        assertEquals(1, audits.size)
        assertEquals(VirtualDisplayActionHandlers.ACTION_DISPLAY_MIGRATE_TASKS, audits[0].first)
        assertEquals(ErrorCodes.OK, audits[0].second)

        // 2. 回迁失败降级销毁
        shizuku.nextDestroyReportResult = ShizukuOperationResult.Success(
            VirtualDisplayDestroyResult(
                displayId = 4,
                destroyed = true,
                migrationAttempted = true,
                migratedTaskIds = emptyList(),
                failedTaskIds = listOf(201),
                migrationDegraded = true,
                migrationError = "task_201:move_task_to_display_api_unavailable",
                display0ForegroundRestored = false,
            ),
        )
        val degradedRes = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject { put("display_id", 4) },
        )
        assertTrue(degradedRes.ok)
        assertEquals(true, (degradedRes.data["destroyed"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (degradedRes.data["migration_degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals(1, (degradedRes.data["failed_task_count"] as JsonPrimitive).intOrNull)
        assertTrue(degradedRes.auditSummary.contains("任务回迁降级"))
        assertEquals(2, audits.size)
        assertEquals(VirtualDisplayActionHandlers.AUDIT_RESULT_DEGRADED, audits[1].second)
    }

    @Test
    fun `display create records IME policy diagnostics and audit log, and launch destroy validate and propagate keep_task_on_destroy and migrate_tasks`() {
        val shizuku = FakeShizukuOps()
        val audits = mutableListOf<Triple<String, String, String>>()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            auditLogger = { action, code, summary -> audits += Triple(action, code, summary) },
        )

        // 1. display.create 成功设置 HIDE(2) 并写入诊断与审计
        val createOk = handlers.executeVirtualDisplayAction("display.create", buildJsonObject { })
        assertTrue(createOk.ok)
        val imeOk = createOk.data["ime_policy"]!!.jsonObject
        assertEquals(true, (imeOk["applied"] as JsonPrimitive).booleanOrNull)
        assertEquals(2, (imeOk["policy"] as JsonPrimitive).intOrNull)
        assertEquals("HIDE", (imeOk["policy_name"] as JsonPrimitive).contentOrNull)
        assertEquals(false, (imeOk["degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals(VirtualDisplayActionHandlers.ACTION_DISPLAY_IME_POLICY, audits[0].first)
        assertEquals(ErrorCodes.OK, audits[0].second)

        // 2. display.create IME policy 失败/降级时显式记录到诊断与 DEGRADED 审计
        shizuku.nextCreateReportResult = ShizukuOperationResult.Success(
            VirtualDisplayCreateResult(
                displayId = 3,
                imePolicyApplied = false,
                imePolicyDegraded = true,
                imePolicyFallbackApplied = false,
                imePolicyApi = "IWindowManager.setDisplayImePolicy",
                imePolicyError = "hide_failed(SecurityException:denied)",
            ),
        )
        val createDegraded = handlers.executeVirtualDisplayAction("display.create", buildJsonObject { })
        assertTrue(createDegraded.ok)
        val imeDeg = createDegraded.data["ime_policy"]!!.jsonObject
        assertEquals(false, (imeDeg["applied"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (imeDeg["degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals("hide_failed(SecurityException:denied)", (imeDeg["error"] as JsonPrimitive).contentOrNull)
        assertEquals(VirtualDisplayActionHandlers.ACTION_DISPLAY_IME_POLICY, audits[1].first)
        assertEquals(VirtualDisplayActionHandlers.AUDIT_RESULT_DEGRADED, audits[1].second)
        assertTrue(audits[1].third.contains("SecurityException:denied"))

        // 3. display.launch 默认 keep_task_on_destroy=false，显式 true 透传，非布尔拒绝
        val launchDefault = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.coloros.calculator")
            },
        )
        assertTrue(launchDefault.ok)
        assertEquals(false, shizuku.lastLaunchKeepTaskOnDestroy)
        assertEquals(false, (launchDefault.data["keep_task_on_destroy"] as JsonPrimitive).booleanOrNull)

        val launchKeep = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.google.android.apps.bard")
                put("keep_task_on_destroy", true)
            },
        )
        assertTrue(launchKeep.ok)
        assertEquals(true, shizuku.lastLaunchKeepTaskOnDestroy)
        assertEquals(true, (launchKeep.data["keep_task_on_destroy"] as JsonPrimitive).booleanOrNull)

        val launchInvalidKeep = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.example.app")
                put("keep_task_on_destroy", "true")
            },
        )
        assertFalse(launchInvalidKeep.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, launchInvalidKeep.code)

        // 4. display.destroy 默认 migrate_tasks=null，显式 true/false 透传，非布尔拒绝，且返回新旧报告字段
        val destroyInvalid = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject {
                put("display_id", 2)
                put("migrate_tasks", "false")
            },
        )
        assertFalse(destroyInvalid.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, destroyInvalid.code)

        shizuku.nextDestroyReportResult = ShizukuOperationResult.Success(
            VirtualDisplayDestroyResult(
                displayId = 2,
                destroyed = true,
                migrationAttempted = true,
                migratedTaskIds = listOf(101),
                failedTaskIds = emptyList(),
                migrationDegraded = false,
                migrationApi = "IActivityTaskManager.moveRootTaskToDisplay(2)",
                display0ForegroundRestored = true,
                migratePolicy = "auto",
                migratedTasks = listOf(
                    VirtualDisplayDestroyTaskReport(
                        taskId = 101,
                        packageName = "com.google.android.apps.bard",
                        action = "migrated",
                        reason = "keep_task_on_destroy",
                        keptOnDestroy = true,
                    ),
                ),
                destroyedTasks = listOf(
                    VirtualDisplayDestroyTaskReport(
                        taskId = 102,
                        packageName = "com.coloros.calculator",
                        action = "destroyed",
                        reason = "temporary_task",
                        keptOnDestroy = false,
                        removeAttempted = true,
                        removeSucceeded = true,
                    ),
                ),
                skippedTasks = listOf(
                    VirtualDisplayDestroyTaskReport(
                        taskId = 103,
                        packageName = "com.unknown.popup",
                        action = "skipped",
                        reason = "untracked_default_no_migrate",
                        keptOnDestroy = false,
                        removeAttempted = true,
                        removeSucceeded = false,
                        removeError = "not_supported",
                    ),
                ),
                display0ForegroundVerified = true,
                display0ForegroundTargetTaskId = 50,
                display0ForegroundActualTaskId = 50,
            ),
        )
        val destroyAuto = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject { put("display_id", 2) },
        )
        assertTrue(destroyAuto.ok)
        assertEquals(null, shizuku.lastDestroyMigrateTasks)
        assertEquals("auto", (destroyAuto.data["migrate_policy"] as JsonPrimitive).contentOrNull)
        assertEquals(1, (destroyAuto.data["migrated_task_count"] as JsonPrimitive).intOrNull)
        assertEquals(1, (destroyAuto.data["destroyed_task_count"] as JsonPrimitive).intOrNull)
        assertEquals(1, (destroyAuto.data["skipped_task_count"] as JsonPrimitive).intOrNull)
        assertEquals(true, (destroyAuto.data["display0_foreground_verified"] as JsonPrimitive).booleanOrNull)
        assertEquals(101, (destroyAuto.data["migrated_tasks"]!!.jsonArray[0].jsonObject["task_id"] as JsonPrimitive).intOrNull)
        assertEquals("com.coloros.calculator", (destroyAuto.data["destroyed_tasks"]!!.jsonArray[0].jsonObject["package_name"] as JsonPrimitive).contentOrNull)
        assertEquals("untracked_default_no_migrate", (destroyAuto.data["skipped_tasks"]!!.jsonArray[0].jsonObject["reason"] as JsonPrimitive).contentOrNull)

        handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject {
                put("display_id", 2)
                put("migrate_tasks", true)
            },
        )
        assertEquals(true, shizuku.lastDestroyMigrateTasks)

        handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject {
                put("display_id", 2)
                put("migrate_tasks", false)
            },
        )
        assertEquals(false, shizuku.lastDestroyMigrateTasks)
    }

    @Test
    fun `display create validates own_focus and reports flags, and display launch validates focus_mode and surfaces focus diagnostics without blocking on restore failure`() {
        val shizuku = FakeShizukuOps()
        val audits = mutableListOf<Triple<String, String, String>>()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            auditLogger = { action, code, summary -> audits += Triple(action, code, summary) },
        )

        // 1. display.create 默认 own_focus=true，传 false 时不带 OWN_FOCUS，非布尔拒绝
        val createDefault = handlers.executeVirtualDisplayAction("display.create", buildJsonObject { })
        assertTrue(createDefault.ok)
        assertEquals(true, shizuku.lastCreateOwnFocus)
        assertEquals(true, (createDefault.data["own_focus"] as JsonPrimitive).booleanOrNull)
        val defaultFlags = (createDefault.data["flags"] as JsonPrimitive).intOrNull!!
        assertEquals(HiddenApiSupport.FLAG_OWN_FOCUS, defaultFlags and HiddenApiSupport.FLAG_OWN_FOCUS)

        val createNoOwnFocus = handlers.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject { put("own_focus", false) },
        )
        assertTrue(createNoOwnFocus.ok)
        assertEquals(false, shizuku.lastCreateOwnFocus)
        assertEquals(false, (createNoOwnFocus.data["own_focus"] as JsonPrimitive).booleanOrNull)
        val noOwnFocusFlags = (createNoOwnFocus.data["flags"] as JsonPrimitive).intOrNull!!
        assertEquals(0, noOwnFocusFlags and HiddenApiSupport.FLAG_OWN_FOCUS)
        assertEquals(defaultFlags and HiddenApiSupport.FLAG_OWN_FOCUS.inv(), noOwnFocusFlags)

        val createInvalidOwnFocus = handlers.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject { put("own_focus", "false") },
        )
        assertFalse(createInvalidOwnFocus.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, createInvalidOwnFocus.code)

        // 2. display.launch focus_mode 参数校验与默认/空值回退/四档策略透传
        val launchDefault = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.coloros.calculator")
            },
        )
        assertTrue(launchDefault.ok)
        assertEquals("launch_behind_restore", shizuku.lastLaunchFocusMode)
        assertEquals("launch_behind_restore", (launchDefault.data["focus_mode"] as JsonPrimitive).contentOrNull)
        assertEquals(true, (launchDefault.data["focus"]!!.jsonObject["launch_behind_requested"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (launchDefault.data["focus"]!!.jsonObject["restore_attempted"] as JsonPrimitive).booleanOrNull)

        for (blankMode in listOf("", "   ")) {
            val launchBlank = handlers.executeVirtualDisplayAction(
                "display.launch",
                buildJsonObject {
                    put("display_id", 2)
                    put("package_name", "com.coloros.calculator")
                    put("focus_mode", blankMode)
                },
            )
            assertTrue("Expected ok=true for blank focus_mode '$blankMode'", launchBlank.ok)
            assertEquals("launch_behind_restore", shizuku.lastLaunchFocusMode)
            assertEquals("launch_behind_restore", (launchBlank.data["focus_mode"] as JsonPrimitive).contentOrNull)
        }

        for (mode in listOf("default", "launch_behind", "restore_main_focus", "launch_behind_restore")) {
            val res = handlers.executeVirtualDisplayAction(
                "display.launch",
                buildJsonObject {
                    put("display_id", 2)
                    put("package_name", "com.coloros.calculator")
                    put("focus_mode", " $mode ")
                },
            )
            assertTrue("Expected ok=true for $mode", res.ok)
            assertEquals(mode, shizuku.lastLaunchFocusMode)
            assertEquals(mode, (res.data["focus_mode"] as JsonPrimitive).contentOrNull)
            assertEquals(mode, (res.data["focus"]!!.jsonObject["mode"] as JsonPrimitive).contentOrNull)
        }

        val invalidMode = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.coloros.calculator")
                put("focus_mode", "magic_mode")
            },
        )
        assertFalse(invalidMode.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, invalidMode.code)

        val nonStringMode = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.coloros.calculator")
                put("focus_mode", 123)
            },
        )
        assertFalse(nonStringMode.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, nonStringMode.code)

        // 3. 焦点恢复降级/异常不阻断 launch，且完整诊断字段与 restore_attempts 透传
        shizuku.nextLaunchReportResult = ShizukuOperationResult.Success(
            VirtualDisplayLaunchResult(
                launched = true,
                displayId = 2,
                packageName = "com.coloros.calculator",
                focusMode = "launch_behind_restore",
                taskReused = false,
                taskId = 901,
                launchApi = "IActivityTaskManager.startActivityAsUser",
                intentFlags = 0x10050000,
                intentFlagsHex = "0x10050000",
                launchBehindRequested = true,
                launchBehindApplied = false,
                launchBehindApi = "ActivityOptions.makeTaskLaunchBehind+setLaunchDisplayId",
                launchBehindFallback = true,
                launchBehindError = "SecurityException:denied",
                restoreAttempted = true,
                restoreSucceeded = false,
                restoreDegraded = true,
                restoreError = "IWindowManager.setFocusedDisplay(0):SecurityException:denied",
                taskAppearanceConfirmed = true,
                taskAppearanceWaitMs = 130L,
                display0TaskIdBefore = 50,
                display0PackageBefore = "com.tencent.mm",
                focusedDisplayIdBefore = 0,
                focusedDisplayIdAfter = 2,
                restoreAttempts = listOf(
                    HiddenApiSupport.FocusRestoreAttempt(
                        api = "IWindowManager.setFocusedDisplay(0)",
                        ok = false,
                        error = "SecurityException:denied",
                    ),
                    HiddenApiSupport.FocusRestoreAttempt(
                        api = "IActivityTaskManager.moveTaskToFront(5,task=50,d0)",
                        ok = false,
                        error = "focused_display_remained_2",
                        focusedDisplayIdAfter = 2,
                    ),
                ),
            ),
        )
        val degradedLaunch = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.coloros.calculator")
                put("focus_mode", "launch_behind_restore")
            },
        )
        assertTrue(degradedLaunch.ok)
        val focusObj = degradedLaunch.data["focus"]!!.jsonObject
        assertEquals(true, (focusObj["launch_behind_fallback"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (focusObj["restore_degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (focusObj["restore_succeeded"] as JsonPrimitive).booleanOrNull)
        assertEquals(2, focusObj["restore_attempts"]!!.jsonArray.size)
        assertTrue(audits.any { it.first == VirtualDisplayActionHandlers.ACTION_DISPLAY_FOCUS_POLICY && it.second == VirtualDisplayActionHandlers.AUDIT_RESULT_DEGRADED })
    }
}
