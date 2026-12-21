package io.github.wonceylan.wishghost.executor

import android.view.KeyEvent
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveActionCategory
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveSessionGrantManager
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.BlackFrameAnalysis
import io.github.wonceylan.wishghost.ocr.BlackFrameDetector
import io.github.wonceylan.wishghost.service.AccessibleNodeLike
import io.github.wonceylan.wishghost.service.ClipboardBridge
import io.github.wonceylan.wishghost.service.DisplayInputResult
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.MainDisplayOverlayBounceHelper
import io.github.wonceylan.wishghost.service.MainDisplayOverlayBounceOutcome
import io.github.wonceylan.wishghost.service.OverlayAddResult
import io.github.wonceylan.wishghost.service.OverlayRemoveResult
import io.github.wonceylan.wishghost.service.OverlayWindowSession
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.service.UiTreePayload
import io.github.wonceylan.wishghost.service.VirtualDisplayInputHelper
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import io.github.wonceylan.wishghost.shizuku.ImeBindingRecoveryReport
import io.github.wonceylan.wishghost.shizuku.MainDisplayFocusAndImeReport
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
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
        var lastCreateImePolicyMode: String? = null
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
        var probeMainDisplayProvider: (() -> ShizukuOperationResult<MainDisplayFocusAndImeReport>)? = null
        var recoverImeBindingProvider: ((Int, MainDisplayFocusAndImeReport?, Boolean) -> ShizukuOperationResult<ImeBindingRecoveryReport>)? = null
        var recoverImeBindingWithOptionsProvider: ((Int, MainDisplayFocusAndImeReport?, Boolean, Boolean) -> ShizukuOperationResult<ImeBindingRecoveryReport>)? = null
        val recoverImeBindingCalls = mutableListOf<Triple<Int, MainDisplayFocusAndImeReport?, Boolean>>()
        val recoverImeBindingBounceOnHiddenCalls = mutableListOf<Boolean>()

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
        ): ShizukuOperationResult<VirtualDisplayCreateResult> =
            createVirtualDisplayWithReport(
                name = name,
                width = width,
                height = height,
                densityDpi = densityDpi,
                ownFocus = ownFocus,
                imePolicyMode = HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE,
            )

        override fun createVirtualDisplayWithReport(
            name: String,
            width: Int,
            height: Int,
            densityDpi: Int,
            ownFocus: Boolean,
            imePolicyMode: String,
        ): ShizukuOperationResult<VirtualDisplayCreateResult> {
            lastCreateArgs = listOf(name, width, height, densityDpi)
            lastCreateOwnFocus = ownFocus
            lastCreateImePolicyMode = imePolicyMode
            nextCreateReportResult?.let { return it }
            val flags = HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = ownFocus) { _, fallback -> fallback }
            val normalized = HiddenApiSupport.normalizeImePolicyMode(imePolicyMode) ?: HiddenApiSupport.IME_POLICY_MODE_LOCAL
            val policyVal = HiddenApiSupport.imePolicyValueForMode(normalized)
            val policyName = HiddenApiSupport.imePolicyNameForValue(policyVal)
            return when (val res = nextCreateResult) {
                is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                    VirtualDisplayCreateResult(
                        displayId = res.value,
                        ownFocus = ownFocus,
                        flags = flags,
                        flagsHex = "0x${flags.toUInt().toString(16)}",
                        imePolicyApplied = true,
                        imePolicy = policyVal,
                        imePolicyName = policyName,
                        imePolicyRequested = policyName,
                        imePolicyDegraded = false,
                        imePolicyApi = "IWindowManager.setDisplayImePolicy($policyName)",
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

        override fun probeMainDisplayFocusAndIme(): ShizukuOperationResult<MainDisplayFocusAndImeReport> {
            probeMainDisplayProvider?.let { return it() }
            return super.probeMainDisplayFocusAndIme()
        }

        override fun recoverMainDisplayImeBinding(
            virtualDisplayId: Int,
            baseline: MainDisplayFocusAndImeReport?,
            allowFocusBounce: Boolean,
        ): ShizukuOperationResult<ImeBindingRecoveryReport> =
            recoverMainDisplayImeBinding(
                virtualDisplayId = virtualDisplayId,
                baseline = baseline,
                allowFocusBounce = allowFocusBounce,
                bounceOnImeInputHidden = false,
            )

        override fun recoverMainDisplayImeBinding(
            virtualDisplayId: Int,
            baseline: MainDisplayFocusAndImeReport?,
            allowFocusBounce: Boolean,
            bounceOnImeInputHidden: Boolean,
        ): ShizukuOperationResult<ImeBindingRecoveryReport> {
            recoverImeBindingCalls += Triple(virtualDisplayId, baseline, allowFocusBounce)
            recoverImeBindingBounceOnHiddenCalls += bounceOnImeInputHidden
            recoverImeBindingWithOptionsProvider?.let {
                return it(virtualDisplayId, baseline, allowFocusBounce, bounceOnImeInputHidden)
            }
            recoverImeBindingProvider?.let { return it(virtualDisplayId, baseline, allowFocusBounce) }
            return super.recoverMainDisplayImeBinding(
                virtualDisplayId,
                baseline,
                allowFocusBounce,
                bounceOnImeInputHidden,
            )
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

        // 三条填字路径透出 input_path 至 data["input_path"] 与 auditSummary，且绝不泄露明文
        listOf(
            VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT,
            VirtualDisplayInputHelper.INPUT_PATH_CLICK_FOCUS_FALLBACK,
            VirtualDisplayInputHelper.INPUT_PATH_PASTE_FALLBACK,
        ).forEach { expectedPath ->
            val pathHandlers = VirtualDisplayActionHandlers(
                shizukuOps = FakeShizukuOps(),
                isPausedProvider = { false },
                displayWindowGuardProvider = { WindowGuardResult.Allowed },
                displayInputProvider = { displayId, text ->
                    DisplayInputResult.Success(displayId, text.length, inputPath = expectedPath)
                },
            )
            val pathOutcome = pathHandlers.executeVirtualDisplayAction(
                "display.input",
                buildJsonObject {
                    put("display_id", 3)
                    put("text", secretText)
                },
            )
            assertTrue(pathOutcome.ok)
            assertEquals(expectedPath, (pathOutcome.data["input_path"] as JsonPrimitive).content)
            assertTrue(pathOutcome.auditSummary.contains("input_path=$expectedPath"))
            assertTrue(pathOutcome.auditSummary.contains("text_length=${secretText.length}"))
            assertFalse(pathOutcome.auditSummary.contains(secretText))
            assertFalse(pathOutcome.data.toString().contains(secretText))
        }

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
    fun `VirtualDisplayInputHelper scans all windows, prefers focused then largest area, tries setText directly first, and falls back to focus and clipboard paste`() {
        // 1. 跨窗口扫描：无聚焦节点时选择面积最大的可见可用 editable 节点（便签标题小框 vs 正文大框）
        //    直接 ACTION_SET_TEXT 成功时不触发 click/focus，避免抢走主屏键盘焦点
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
        assertEquals(
            VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT,
            (largestRes as DisplayInputResult.Success).inputPath,
        )
        assertEquals("便签正文内容", largeNoteBodyField.lastSetText)
        assertEquals(null, smallTitleField.lastSetText)
        assertEquals(null, invisibleHugeField.lastSetText)
        assertEquals(0, largeNoteBodyField.clickCount)
        assertEquals(0, largeNoteBodyField.focusCount)
        assertEquals(emptyList<Long>(), sleepLog)
        assertEquals(
            listOf("setText:便签正文内容"),
            largeNoteBodyField.actionLog,
        )
        // SET_TEXT 成功不应触碰剪贴板
        assertEquals(0, clipboard1.setCalls)
        assertEquals(0, clipboard1.clearCalls)

        // 1b. 未聚焦节点首次直接 ACTION_SET_TEXT 失败时，才降级 click + focus + 300ms 等待后重试 ACTION_SET_TEXT
        var setTextAttempt = 0
        lateinit var retryAfterFocusNode: FakeNode
        retryAfterFocusNode = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = false,
            onSetText = {
                setTextAttempt++
                setTextAttempt >= 2
            },
        )
        val retrySleepLog = mutableListOf<Long>()
        val retryClipboard = FakeClipboardBridge()
        val retryRes = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(FakeNode(packageName = "com.example.notes", children = listOf(retryAfterFocusNode))),
            text = "retry-after-focus",
            sleepMs = { ms ->
                retrySleepLog.add(ms)
                retryAfterFocusNode.actionLog.add("sleep:$ms")
            },
            clipboardBridge = retryClipboard,
        )
        assertTrue(retryRes is DisplayInputResult.Success)
        assertEquals(
            VirtualDisplayInputHelper.INPUT_PATH_CLICK_FOCUS_FALLBACK,
            (retryRes as DisplayInputResult.Success).inputPath,
        )
        assertEquals(1, retryAfterFocusNode.clickCount)
        assertEquals(1, retryAfterFocusNode.focusCount)
        assertEquals(listOf(300L), retrySleepLog)
        assertEquals(
            listOf("setText:retry-after-focus", "click", "focus", "sleep:300", "setText:retry-after-focus"),
            retryAfterFocusNode.actionLog,
        )
        assertEquals(0, retryClipboard.setCalls)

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
        assertEquals(0, focusedSmall.clickCount)
        assertEquals(0, focusedSmall.focusCount)
        assertEquals(null, unfocusedHuge.lastSetText)

        // 3. 未聚焦节点 SET_TEXT 两次均失败时，降级聚焦后回退剪贴板 ACTION_PASTE，并在用后清空剪贴板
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
        assertEquals(
            VirtualDisplayInputHelper.INPUT_PATH_PASTE_FALLBACK,
            pasteRes.inputPath,
        )
        assertEquals(1, setTextFailPasteOk.clickCount)
        assertEquals(1, setTextFailPasteOk.focusCount)
        assertEquals(1, setTextFailPasteOk.pasteCount)
        assertEquals("paste-secret-note", clipSeenDuringPaste)
        assertEquals(1, clipboardFallback.setCalls)
        assertEquals(1, clipboardFallback.clearCalls)
        assertEquals(null, clipboardFallback.currentText)
        assertEquals(listOf(300L, 100L), pasteSleepLog)

        // 3b. 已聚焦节点直接 ACTION_SET_TEXT 失败时，跳过 click/focus 直接回退剪贴板 ACTION_PASTE
        val focusedClipboard = FakeClipboardBridge()
        val focusedPasteNode = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isFocused = true,
            onSetText = { false },
            onPaste = { true },
        )
        val focusedPasteSleepLog = mutableListOf<Long>()
        val focusedPasteRes = VirtualDisplayInputHelper.inputIntoNode(
            displayId = 2,
            target = focusedPasteNode,
            text = "paste-focused",
            sleepMs = { focusedPasteSleepLog.add(it) },
            clipboardBridge = focusedClipboard,
            alreadyFocused = true,
        )
        assertTrue(focusedPasteRes is DisplayInputResult.Success)
        assertEquals(
            VirtualDisplayInputHelper.INPUT_PATH_PASTE_FALLBACK,
            (focusedPasteRes as DisplayInputResult.Success).inputPath,
        )
        assertEquals(0, focusedPasteNode.clickCount)
        assertEquals(0, focusedPasteNode.focusCount)
        assertEquals(1, focusedPasteNode.pasteCount)
        assertEquals(listOf(100L), focusedPasteSleepLog)
        assertEquals(listOf("setText:paste-focused", "paste"), focusedPasteNode.actionLog)
        assertEquals(1, focusedClipboard.clearCalls)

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
        var refreshCount = 0
        val dynamicClipboard = FakeClipboardBridge()
        val dynamicPwdNode = FakeNode(
            packageName = "com.example.notes",
            isEditable = true,
            isPassword = false,
            onSetText = { false },
            onRefresh = { node ->
                refreshCount++
                if (refreshCount >= 2) {
                    node.isPassword = true
                }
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
        assertEquals(1, dynamicPwdNode.clickCount)
        assertEquals(1, dynamicPwdNode.focusCount)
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

        // 1. display.create 默认设置 LOCAL(0) 并写入诊断与审计，同时支持 ime_policy=hide 切换回退及非法参数拒绝
        val createOk = handlers.executeVirtualDisplayAction("display.create", buildJsonObject { })
        assertTrue(createOk.ok)
        assertEquals("local", shizuku.lastCreateImePolicyMode)
        val imeOk = createOk.data["ime_policy"]!!.jsonObject
        assertEquals(true, (imeOk["applied"] as JsonPrimitive).booleanOrNull)
        assertEquals(0, (imeOk["policy"] as JsonPrimitive).intOrNull)
        assertEquals("LOCAL", (imeOk["policy_name"] as JsonPrimitive).contentOrNull)
        assertEquals("LOCAL", (imeOk["requested_policy"] as JsonPrimitive).contentOrNull)
        assertEquals(false, (imeOk["degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals(VirtualDisplayActionHandlers.ACTION_DISPLAY_IME_POLICY, audits[0].first)
        assertEquals(ErrorCodes.OK, audits[0].second)

        val createHide = handlers.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject { put("ime_policy", "hide") },
        )
        assertTrue(createHide.ok)
        assertEquals("hide", shizuku.lastCreateImePolicyMode)
        val imeHide = createHide.data["ime_policy"]!!.jsonObject
        assertEquals(2, (imeHide["policy"] as JsonPrimitive).intOrNull)
        assertEquals("HIDE", (imeHide["policy_name"] as JsonPrimitive).contentOrNull)

        val createInvalidIme = handlers.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject { put("ime_policy", "invalid_policy") },
        )
        assertFalse(createInvalidIme.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, createInvalidIme.code)

        // 2. display.create IME policy 失败/降级时显式记录到诊断与 DEGRADED 审计
        shizuku.nextCreateReportResult = ShizukuOperationResult.Success(
            VirtualDisplayCreateResult(
                displayId = 3,
                imePolicyApplied = false,
                imePolicyRequested = "LOCAL",
                imePolicyDegraded = true,
                imePolicyFallbackApplied = false,
                imePolicyApi = "IWindowManager.setDisplayImePolicy",
                imePolicyError = "local_failed(SecurityException:denied)",
            ),
        )
        val createDegraded = handlers.executeVirtualDisplayAction("display.create", buildJsonObject { })
        assertTrue(createDegraded.ok)
        val imeDeg = createDegraded.data["ime_policy"]!!.jsonObject
        assertEquals(false, (imeDeg["applied"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (imeDeg["degraded"] as JsonPrimitive).booleanOrNull)
        assertEquals("local_failed(SecurityException:denied)", (imeDeg["error"] as JsonPrimitive).contentOrNull)
        assertEquals(VirtualDisplayActionHandlers.ACTION_DISPLAY_IME_POLICY, audits[2].first)
        assertEquals(VirtualDisplayActionHandlers.AUDIT_RESULT_DEGRADED, audits[2].second)
        assertTrue(audits[2].third.contains("SecurityException:denied"))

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

    @Test
    fun `VirtualDisplayInputHelper allowFocusFallback false blocks click and focus fallback and records targetWasFocused and selectionPath`() {
        val clipboard = FakeClipboardBridge()
        var setTextCalls = 0
        val unfocusedSetTextFails = FakeNode(
            packageName = "com.example.xiaodou",
            isEditable = true,
            isFocused = false,
            onSetText = {
                setTextCalls++
                false
            },
            onPaste = { false },
        )
        val root = FakeNode(
            packageName = "com.example.xiaodou",
            children = listOf(unfocusedSetTextFails),
        )

        val noFallbackFail = VirtualDisplayInputHelper.findAndInputAcrossWindows(
            displayId = 2,
            roots = listOf(root),
            text = "secret-no-fallback",
            sleepMs = {},
            clipboardBridge = clipboard,
            allowFocusFallback = false,
        )
        assertTrue(noFallbackFail is DisplayInputResult.Failure)
        val failure = noFallbackFail as DisplayInputResult.Failure
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, failure.errorCode)
        assertEquals(false, failure.targetWasFocused)
        assertEquals(VirtualDisplayInputHelper.SELECTION_PATH_WINDOW_SCAN, failure.selectionPath)
        assertEquals(1, setTextCalls)
        assertEquals(0, unfocusedSetTextFails.clickCount)
        assertEquals(0, unfocusedSetTextFails.focusCount)
        assertEquals(1, unfocusedSetTextFails.pasteCount)
        assertEquals(1, clipboard.clearCalls)
        assertTrue(failure.message.contains("已禁用点击聚焦降级"))

        // 允许 paste 成功时，allowFocusFallback=false 仍可走 paste，绝不 click/focus
        val unfocusedPasteOk = FakeNode(
            packageName = "com.example.xiaodou",
            isEditable = true,
            isFocused = false,
            onSetText = { false },
            onPaste = { true },
        )
        val pasteOkRes = VirtualDisplayInputHelper.inputIntoNode(
            displayId = 2,
            target = unfocusedPasteOk,
            text = "paste-without-focus",
            sleepMs = {},
            clipboardBridge = clipboard,
            alreadyFocused = false,
            allowFocusFallback = false,
            selectionPath = VirtualDisplayInputHelper.SELECTION_PATH_FOCUS_INPUT,
        )
        assertTrue(pasteOkRes is DisplayInputResult.Success)
        val success = pasteOkRes as DisplayInputResult.Success
        assertEquals(VirtualDisplayInputHelper.INPUT_PATH_PASTE_FALLBACK, success.inputPath)
        assertEquals(false, success.targetWasFocused)
        assertEquals(VirtualDisplayInputHelper.SELECTION_PATH_FOCUS_INPUT, success.selectionPath)
        assertEquals(0, unfocusedPasteOk.clickCount)
        assertEquals(0, unfocusedPasteOk.focusCount)
    }

    @Test
    fun `display input samples baseline, runs 0 150 500ms rechecks, skips when clean, recovers on delayed drift, and keeps zero plaintext`() {
        val secretInput = "UltraSecretMessage_20261220"
        val baseline = MainDisplayFocusAndImeReport(
            available = true,
            focusedDisplayId = 0,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            imeDisplayId = 0,
            imeFocusedWindowPackage = "com.tencent.mm",
            imeFocusedWindowPresent = true,
            imeBoundToMethod = true,
            imeInputShown = true,
        )

        // 1. 全程无漂移（0 / 150 / 500ms 均健康）-> 跳过恢复与 Bounce，完整记录基线、复查与节点诊断
        val cleanSleepTrace = mutableListOf<Long>()
        val cleanShizuku = FakeShizukuOps().apply {
            probeMainDisplayProvider = { ShizukuOperationResult.Success(baseline) }
        }
        val cleanAudits = mutableListOf<Triple<String, String, String>>()
        var seenAllowFallback: Boolean? = null
        val cleanHandlers = VirtualDisplayActionHandlers(
            shizukuOps = cleanShizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            displayInputWithOptionsProvider = { displayId, text, allowFallback ->
                seenAllowFallback = allowFallback
                DisplayInputResult.Success(
                    displayId = displayId,
                    textLength = text.length,
                    inputPath = VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT,
                    targetWasFocused = true,
                    selectionPath = VirtualDisplayInputHelper.SELECTION_PATH_FOCUS_INPUT,
                )
            },
            sleepMs = { cleanSleepTrace += it },
            auditLogger = { action, code, summary -> cleanAudits += Triple(action, code, summary) },
        )
        val cleanOutcome = cleanHandlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 2)
                put("text", secretInput)
                put("allow_focus_fallback", false)
            },
        )
        assertTrue(cleanOutcome.ok)
        assertEquals(false, seenAllowFallback)
        assertEquals(false, (cleanOutcome.data["allow_focus_fallback"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (cleanOutcome.data["target_was_focused"] as JsonPrimitive).booleanOrNull)
        assertEquals(VirtualDisplayInputHelper.SELECTION_PATH_FOCUS_INPUT, (cleanOutcome.data["selection_path"] as JsonPrimitive).contentOrNull)
        assertEquals(listOf(150L, 350L), cleanSleepTrace)
        assertTrue(cleanShizuku.recoverImeBindingCalls.isEmpty())
        val cleanImeFocus = cleanOutcome.data["ime_focus"]!!.jsonObject
        assertEquals(true, (cleanImeFocus["probe_available"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (cleanImeFocus["drift_detected"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (cleanImeFocus["recovery_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (cleanImeFocus["bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (cleanImeFocus["final_binding_healthy"] as JsonPrimitive).booleanOrNull)
        assertEquals(3, cleanImeFocus["rechecks"]!!.jsonArray.size)
        assertEquals(listOf(0, 150, 500), cleanImeFocus["rechecks"]!!.jsonArray.map { (it.jsonObject["delay_ms"] as JsonPrimitive).intOrNull })
        assertTrue(cleanAudits.isEmpty())
        assertFalse(cleanOutcome.data.toString().contains(secretInput))
        assertFalse(cleanOutcome.auditSummary.contains(secretInput))

        // 2. 0ms 正常，150ms 出现延迟绑定漂移 (focusedDisplayId=0 但 imeDisplayId=2) -> 先常规恢复(不切虚拟屏Bounce)，
        //    仍短路的场景默认触发主屏 1x1 透明可聚焦悬浮窗闪现救活，500ms 复查健康
        var probeCallCount = 0
        val driftSleepTrace = mutableListOf<Long>()
        val driftAudits = mutableListOf<Triple<String, String, String>>()
        val overlayBounceDurations = mutableListOf<Long>()
        val driftShizuku = FakeShizukuOps().apply {
            probeMainDisplayProvider = {
                probeCallCount++
                when (probeCallCount) {
                    1 -> ShizukuOperationResult.Success(baseline) // pre-input baseline
                    2 -> ShizukuOperationResult.Success(baseline) // 0ms clean
                    3 -> ShizukuOperationResult.Success(
                        baseline.copy(
                            focusedDisplayId = 0,
                            imeDisplayId = 2,
                            imeFocusedWindowPackage = "com.xiaodou",
                            imeInputShown = false,
                        ),
                    ) // 150ms delayed hijack to virtual display 2
                    else -> ShizukuOperationResult.Success(
                        baseline.copy(imeInputShown = false),
                    ) // post-overlay & 500ms after overlay bounce recovered binding
                }
            }
            recoverImeBindingProvider = { vdId, _, allowBounce ->
                ShizukuOperationResult.Success(
                    ImeBindingRecoveryReport(
                        virtualDisplayId = vdId,
                        attempted = true,
                        recovered = false,
                        degraded = true,
                        triggerReason = "ime_client_on_display_2",
                        regularRestoreAttempted = true,
                        regularRestoreSucceeded = false,
                        bounceTriggered = allowBounce,
                        bounceStrategy = if (allowBounce) "display_focus_bounce" else null,
                        stateAfter = baseline.copy(
                            focusedDisplayId = 0,
                            imeDisplayId = 2,
                            imeFocusedWindowPackage = "com.xiaodou",
                            imeInputShown = false,
                        ),
                    ),
                )
            }
        }
        val driftHandlers = VirtualDisplayActionHandlers(
            shizukuOps = driftShizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            displayInputWithOptionsProvider = { displayId, text, _ ->
                DisplayInputResult.Success(
                    displayId = displayId,
                    textLength = text.length,
                    inputPath = VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT,
                    targetWasFocused = false,
                    selectionPath = VirtualDisplayInputHelper.SELECTION_PATH_WINDOW_SCAN,
                )
            },
            sleepMs = { driftSleepTrace += it },
            auditLogger = { action, code, summary -> driftAudits += Triple(action, code, summary) },
            mainDisplayOverlayBounceProvider = { durationMs ->
                overlayBounceDurations += durationMs
                MainDisplayOverlayBounceOutcome(
                    overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                    triggered = true,
                    added = true,
                    windowFocused = true,
                    removed = true,
                    dwellMs = durationMs,
                )
            },
        )

        val driftOutcome = driftHandlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 2)
                put("text", secretInput)
                put("allow_focus_fallback", false)
            },
        )
        assertTrue(driftOutcome.ok)
        assertEquals(false, (driftOutcome.data["target_was_focused"] as JsonPrimitive).booleanOrNull)
        assertEquals(VirtualDisplayInputHelper.SELECTION_PATH_WINDOW_SCAN, (driftOutcome.data["selection_path"] as JsonPrimitive).contentOrNull)
        assertEquals(listOf(150L, 350L), driftSleepTrace)
        assertEquals(1, driftShizuku.recoverImeBindingCalls.size)
        assertEquals(2, driftShizuku.recoverImeBindingCalls[0].first)
        assertEquals(false, driftShizuku.recoverImeBindingCalls[0].third)
        assertEquals(listOf(MainDisplayOverlayBounceOutcome.DEFAULT_DWELL_MS), overlayBounceDurations)

        val driftImeFocus = driftOutcome.data["ime_focus"]!!.jsonObject
        assertEquals(true, (driftImeFocus["drift_detected"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (driftImeFocus["recovery_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (driftImeFocus["recovery_succeeded"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (driftImeFocus["bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (driftImeFocus["bounce_succeeded"] as JsonPrimitive).booleanOrNull)
        assertEquals(MainDisplayOverlayBounceOutcome.STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE, (driftImeFocus["bounce_strategy"] as JsonPrimitive).contentOrNull)
        assertEquals(MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY, (driftImeFocus["overlay_type"] as JsonPrimitive).contentOrNull)
        assertEquals(true, (driftImeFocus["overlay_added"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (driftImeFocus["overlay_window_focused"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (driftImeFocus["overlay_removed"] as JsonPrimitive).booleanOrNull)
        assertEquals(120L, (driftImeFocus["overlay_dwell_ms"] as JsonPrimitive).longOrNull)
        assertEquals(true, (driftImeFocus["final_binding_healthy"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (driftImeFocus["ime_input_shown_preserved"] as JsonPrimitive).booleanOrNull)
        val stage150 = driftImeFocus["rechecks"]!!.jsonArray[1].jsonObject
        assertEquals(150, (stage150["delay_ms"] as JsonPrimitive).intOrNull)
        assertEquals(true, (stage150["drift_detected"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (stage150["recovery_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(1, driftAudits.size)
        assertEquals(VirtualDisplayActionHandlers.ACTION_DISPLAY_IME_RECOVERY, driftAudits[0].first)
        assertFalse(driftAudits[0].third.contains(secretInput))
        assertFalse(driftOutcome.data.toString().contains(secretInput))
        assertFalse(driftOutcome.auditSummary.contains(secretInput))

        // 3. 非法 allow_focus_fallback 参数类型校验
        val invalidFallbackParam = cleanHandlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 2)
                put("text", "abc")
                put("allow_focus_fallback", "false")
            },
        )
        assertFalse(invalidFallbackParam.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, invalidFallbackParam.code)
    }

    @Test
    fun `handleInput handleLaunch and handleDestroy record unified timing and focus IME observability without plaintext`() {
        var clockMs = 1_700_000_000_000L
        val secretText = "UnifiedObsSecret_987654"
        val baseline = MainDisplayFocusAndImeReport(
            available = true,
            focusedDisplayId = 0,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            imeDisplayId = 0,
            imeFocusedWindowPackage = "com.tencent.mm",
            imeFocusedWindowPresent = true,
            imeBoundToMethod = true,
            imeInputShown = true,
        )
        val fakeShizuku = FakeShizukuOps().apply {
            probeMainDisplayProvider = { ShizukuOperationResult.Success(baseline) }
            nextLaunchReportResult = ShizukuOperationResult.Success(
                VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = 2,
                    packageName = "com.larus.nova",
                    focusMode = "launch_behind_restore",
                    taskReused = true,
                    taskId = 901,
                    launchApi = "already_foreground_reused",
                    display0TaskIdBefore = 50,
                    display0PackageBefore = "com.tencent.mm",
                    display0PackageAfter = "com.tencent.mm",
                    focusedDisplayIdBefore = 0,
                    focusedDisplayIdAfter = 0,
                    imeDisplayIdBefore = 0,
                    imeDisplayIdAfter = 0,
                    imeFocusedWindowPackageBefore = "com.tencent.mm",
                    imeFocusedWindowPackageAfter = "com.tencent.mm",
                    imeBoundToMethodBefore = true,
                    imeBoundToMethodAfter = true,
                    imeInputShownBefore = true,
                    imeInputShownAfter = true,
                ),
            )
            nextDestroyReportResult = ShizukuOperationResult.Success(
                VirtualDisplayDestroyResult(
                    displayId = 2,
                    destroyed = true,
                    display0ForegroundRestored = true,
                    display0FocusRestored = true,
                    focusedDisplayIdBefore = 0,
                    focusedDisplayIdAfter = 0,
                    display0PackageBefore = "com.tencent.mm",
                    display0PackageAfter = "com.tencent.mm",
                    imeDisplayIdBefore = 0,
                    imeDisplayIdAfter = 0,
                    imeFocusedWindowPackageBefore = "com.tencent.mm",
                    imeFocusedWindowPackageAfter = "com.tencent.mm",
                    imeBoundToMethodBefore = true,
                    imeBoundToMethodAfter = true,
                    imeInputShownBefore = true,
                    imeInputShownAfter = true,
                ),
            )
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            displayInputWithOptionsProvider = { displayId, text, _ ->
                clockMs += 25L
                DisplayInputResult.Success(
                    displayId = displayId,
                    textLength = text.length,
                    inputPath = VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT,
                    targetWasFocused = true,
                    selectionPath = VirtualDisplayInputHelper.SELECTION_PATH_FOCUS_INPUT,
                )
            },
            sleepMs = { dt -> clockMs += dt },
            nowMsProvider = { clockMs },
        )

        val launchOutcome = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.larus.nova")
            },
        )
        assertTrue(launchOutcome.ok)
        assertNotNull((launchOutcome.data["started_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertNotNull((launchOutcome.data["finished_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertNotNull((launchOutcome.data["duration_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals("already_foreground_reused", (launchOutcome.data["launch_api"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (launchOutcome.data["task_reused"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(0, (launchOutcome.data["focused_display_id_before"] as? JsonPrimitive)?.intOrNull)
        assertEquals(0, (launchOutcome.data["focused_display_id_after"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (launchOutcome.data["display0_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(0, (launchOutcome.data["ime_display_id"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (launchOutcome.data["ime_focused_window_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (launchOutcome.data["ime_bound_to_method"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (launchOutcome.data["ime_input_shown"] as? JsonPrimitive)?.booleanOrNull)

        val inputOutcome = handlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 2)
                put("text", secretText)
            },
        )
        assertTrue(inputOutcome.ok)
        assertEquals(525L, (inputOutcome.data["duration_ms"] as? JsonPrimitive)?.longOrNull)
        assertNotNull((inputOutcome.data["started_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertNotNull((inputOutcome.data["finished_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT, (inputOutcome.data["input_path"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (inputOutcome.data["target_was_focused"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(0, (inputOutcome.data["focused_display_id_before"] as? JsonPrimitive)?.intOrNull)
        assertEquals(0, (inputOutcome.data["focused_display_id_after"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (inputOutcome.data["display0_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(0, (inputOutcome.data["ime_display_id"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (inputOutcome.data["ime_focused_window_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (inputOutcome.data["ime_bound_to_method"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (inputOutcome.data["ime_input_shown"] as? JsonPrimitive)?.booleanOrNull)
        val rechecks = inputOutcome.data["ime_focus"]!!.jsonObject["rechecks"]!!.jsonArray
        assertEquals(listOf(0, 150, 500), rechecks.map { (it.jsonObject["delay_ms"] as JsonPrimitive).intOrNull })
        assertFalse(inputOutcome.data.toString().contains(secretText))
        assertFalse(inputOutcome.auditSummary.contains(secretText))
        assertTrue(inputOutcome.auditSummary.contains("duration_ms=525"))
        assertTrue(inputOutcome.auditSummary.contains("rechecks=[0ms:ok"))

        val destroyOutcome = handlers.executeVirtualDisplayAction(
            "display.destroy",
            buildJsonObject {
                put("display_id", 2)
            },
        )
        assertTrue(destroyOutcome.ok)
        assertNotNull((destroyOutcome.data["started_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertNotNull((destroyOutcome.data["finished_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertNotNull((destroyOutcome.data["duration_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(0, (destroyOutcome.data["focused_display_id_before"] as? JsonPrimitive)?.intOrNull)
        assertEquals(0, (destroyOutcome.data["focused_display_id_after"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (destroyOutcome.data["display0_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(0, (destroyOutcome.data["ime_display_id"] as? JsonPrimitive)?.intOrNull)
        assertEquals("com.tencent.mm", (destroyOutcome.data["ime_focused_window_package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (destroyOutcome.data["ime_bound_to_method"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (destroyOutcome.data["ime_input_shown"] as? JsonPrimitive)?.booleanOrNull)
        assertTrue(destroyOutcome.auditSummary.contains("d0_pkg=com.tencent.mm"))
    }

    @Test
    fun `display input reproduces device timeline 0ms regular restore then 150ms overlay bounce once with zero plaintext`() {
        val secretInput = "RealDeviceTimelineSecret_423"
        val baseline = MainDisplayFocusAndImeReport(
            available = true,
            focusedDisplayId = 0,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            imeDisplayId = 0,
            imeFocusedWindowPackage = "com.tencent.mm",
            imeFocusedWindowPresent = true,
            imeBoundToMethod = true,
            imeInputShown = true,
        )

        var probeCall = 0
        val audits = mutableListOf<Triple<String, String, String>>()
        val overlayCalls = mutableListOf<Long>()
        val shizuku = FakeShizukuOps().apply {
            probeMainDisplayProvider = {
                probeCall++
                when (probeCall) {
                    1 -> ShizukuOperationResult.Success(baseline) // baseline
                    2 -> ShizukuOperationResult.Success(
                        baseline.copy(focusedDisplayId = 2, imeInputShown = false),
                    ) // 0ms: focus drift
                    3 -> ShizukuOperationResult.Success(
                        baseline.copy(focusedDisplayId = 0, imeDisplayId = 0, imeInputShown = false),
                    ) // 150ms: binding healthy, only ime_input_shown=false -> trigger overlay bounce
                    4 -> ShizukuOperationResult.Success(
                        baseline.copy(focusedDisplayId = 0, imeDisplayId = 0, imeInputShown = true),
                    ) // post-overlay probe: rebuilt InputConnection & keyboard shown again
                    else -> ShizukuOperationResult.Success(
                        baseline.copy(focusedDisplayId = 0, imeDisplayId = 0, imeInputShown = true),
                    ) // 500ms: healthy & shown
                }
            }
            recoverImeBindingWithOptionsProvider = { vdId, _, _, _ ->
                // 0ms: 仅调用常规恢复拉回焦点，不触发 Shizuku 旧切虚拟屏 Bounce
                ShizukuOperationResult.Success(
                    ImeBindingRecoveryReport(
                        virtualDisplayId = vdId,
                        attempted = true,
                        recovered = true,
                        degraded = false,
                        triggerReason = "focused_display_remained_2",
                        regularRestoreAttempted = true,
                        regularRestoreSucceeded = true,
                        bounceTriggered = false,
                        stateAfter = baseline.copy(focusedDisplayId = 0, imeInputShown = false),
                    ),
                )
            }
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            displayInputWithOptionsProvider = { displayId, text, _ ->
                DisplayInputResult.Success(displayId, text.length, VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT)
            },
            sleepMs = {},
            auditLogger = { a, c, s -> audits += Triple(a, c, s) },
            mainDisplayOverlayBounceProvider = { durationMs ->
                overlayCalls += durationMs
                MainDisplayOverlayBounceOutcome(
                    overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                    triggered = true,
                    added = true,
                    windowFocused = true,
                    removed = true,
                    dwellMs = durationMs,
                )
            },
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 2)
                put("text", secretInput)
            },
        )
        assertTrue(outcome.ok)
        // 仅 0ms 调用了一次常规恢复，150ms 直接走主屏悬浮窗而不走 Shizuku 切虚拟屏 Bounce
        assertEquals(1, shizuku.recoverImeBindingCalls.size)
        assertEquals(listOf(false), shizuku.recoverImeBindingBounceOnHiddenCalls)
        assertEquals(listOf(MainDisplayOverlayBounceOutcome.DEFAULT_DWELL_MS), overlayCalls)
        val imeFocus = outcome.data["ime_focus"]!!.jsonObject
        assertEquals(true, (imeFocus["recovery_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (imeFocus["bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (imeFocus["bounce_succeeded"] as JsonPrimitive).booleanOrNull)
        assertEquals(MainDisplayOverlayBounceOutcome.STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE, (imeFocus["bounce_strategy"] as JsonPrimitive).contentOrNull)
        assertEquals(MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY, (imeFocus["overlay_type"] as JsonPrimitive).contentOrNull)
        assertEquals(true, (imeFocus["overlay_added"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (imeFocus["overlay_removed"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (imeFocus["overlay_window_focused"] as JsonPrimitive).booleanOrNull)
        assertEquals(120L, (imeFocus["overlay_dwell_ms"] as JsonPrimitive).longOrNull)
        assertEquals(true, (imeFocus["final_binding_healthy"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (imeFocus["ime_input_shown_preserved"] as JsonPrimitive).booleanOrNull)
        val rechecks = imeFocus["rechecks"]!!.jsonArray
        assertEquals(true, (rechecks[0].jsonObject["recovery_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (rechecks[0].jsonObject["recovery"]!!.jsonObject["bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (rechecks[1].jsonObject["recovery_triggered"] as JsonPrimitive).booleanOrNull)
        val rec150 = rechecks[1].jsonObject["recovery"]!!.jsonObject
        assertEquals(true, (rec150["bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(MainDisplayOverlayBounceOutcome.STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE, (rec150["bounce_strategy"] as JsonPrimitive).contentOrNull)
        assertEquals(true, (rec150["ime_input_shown_after"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (rechecks[2].jsonObject["recovery_triggered"] as JsonPrimitive).booleanOrNull)
        assertFalse(outcome.data.toString().contains(secretInput))
        assertFalse(outcome.auditSummary.contains(secretInput))
        assertTrue(audits.all { !it.third.contains(secretInput) })
    }

    @Test
    fun `display input falls back to legacy Shizuku bounce when overlay unavailable and records overlay error`() {
        val baseline = MainDisplayFocusAndImeReport(
            available = true,
            focusedDisplayId = 0,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            imeDisplayId = 0,
            imeFocusedWindowPackage = "com.tencent.mm",
            imeFocusedWindowPresent = true,
            imeBoundToMethod = true,
            imeInputShown = true,
        )
        var probeCall = 0
        val shizuku = FakeShizukuOps().apply {
            probeMainDisplayProvider = {
                probeCall++
                when (probeCall) {
                    1, 2 -> ShizukuOperationResult.Success(baseline)
                    else -> ShizukuOperationResult.Success(baseline.copy(imeInputShown = false))
                }
            }
            recoverImeBindingWithOptionsProvider = { vdId, _, allowBounce, bounceOnHidden ->
                ShizukuOperationResult.Success(
                    ImeBindingRecoveryReport(
                        virtualDisplayId = vdId,
                        attempted = true,
                        recovered = true,
                        degraded = false,
                        bounceTriggered = allowBounce,
                        bounceSucceeded = true,
                        bounceStrategy = "display_focus_bounce",
                        stateAfter = baseline.copy(imeInputShown = false),
                    ),
                )
            }
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            displayInputWithOptionsProvider = { displayId, text, _ ->
                DisplayInputResult.Success(displayId, text.length, VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT)
            },
            sleepMs = {},
            mainDisplayOverlayBounceProvider = {
                MainDisplayOverlayBounceOutcome(
                    overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                    triggered = true,
                    added = false,
                    removed = false,
                    error = "BadTokenException:accessibility_overlay_blocked",
                )
            },
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.input",
            buildJsonObject {
                put("display_id", 2)
                put("text", "fallback-test")
            },
        )
        assertTrue(outcome.ok)
        assertEquals(listOf(true), shizuku.recoverImeBindingBounceOnHiddenCalls)
        val imeFocus = outcome.data["ime_focus"]!!.jsonObject
        assertEquals("display_focus_bounce", (imeFocus["bounce_strategy"] as JsonPrimitive).contentOrNull)
        assertEquals(false, (imeFocus["overlay_added"] as JsonPrimitive).booleanOrNull)
        assertEquals("BadTokenException:accessibility_overlay_blocked", (imeFocus["overlay_error"] as JsonPrimitive).contentOrNull)
        assertEquals(false, (imeFocus["ime_input_shown_preserved"] as JsonPrimitive).booleanOrNull)
    }

    @Test
    fun `display input skips bounce on 150ms when main display switched app, 500ms first drop, baseline hidden, or already bounced at 0ms`() {
        val secretInput = "NoBounceSecret_0423"
        val baselineShown = MainDisplayFocusAndImeReport(
            available = true,
            focusedDisplayId = 0,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            imeDisplayId = 0,
            imeFocusedWindowPackage = "com.tencent.mm",
            imeFocusedWindowPresent = true,
            imeBoundToMethod = true,
            imeInputShown = true,
        )

        fun runScenario(
            probes: List<MainDisplayFocusAndImeReport>,
            recoverProvider: ((Int, MainDisplayFocusAndImeReport?, Boolean, Boolean) -> ShizukuOperationResult<ImeBindingRecoveryReport>)? = null,
        ): Triple<FakeShizukuOps, ActionExecutionOutcome, Int> {
            var idx = 0
            var overlayCount = 0
            val shizuku = FakeShizukuOps().apply {
                probeMainDisplayProvider = {
                    val item = probes[idx.coerceAtMost(probes.lastIndex)]
                    idx++
                    ShizukuOperationResult.Success(item)
                }
                recoverImeBindingWithOptionsProvider = recoverProvider
            }
            val handlers = VirtualDisplayActionHandlers(
                shizukuOps = shizuku,
                isPausedProvider = { false },
                displayWindowGuardProvider = { WindowGuardResult.Allowed },
                displayInputWithOptionsProvider = { displayId, text, _ ->
                    DisplayInputResult.Success(displayId, text.length, VirtualDisplayInputHelper.INPUT_PATH_DIRECT_SET_TEXT)
                },
                sleepMs = {},
                mainDisplayOverlayBounceProvider = { durationMs ->
                    overlayCount++
                    MainDisplayOverlayBounceOutcome(
                        overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                        triggered = true,
                        added = true,
                        windowFocused = true,
                        removed = true,
                        dwellMs = durationMs,
                    )
                },
            )
            val outcome = handlers.executeVirtualDisplayAction(
                "display.input",
                buildJsonObject {
                    put("display_id", 2)
                    put("text", secretInput)
                },
            )
            assertFalse(outcome.data.toString().contains(secretInput))
            assertFalse(outcome.auditSummary.contains(secretInput))
            return Triple(shizuku, outcome, overlayCount)
        }

        // 1. 主屏切应用（150ms 切换到 com.android.settings / task 60）-> 不触发恢复也不触发 Bounce
        val switchedReport = MainDisplayFocusAndImeReport(
            available = true,
            focusedDisplayId = 0,
            display0TaskId = 60,
            display0Package = "com.android.settings",
            focusedRootTaskId = 60,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.android.settings",
            focusedWindowPackage = "com.android.settings",
            imeDisplayId = 0,
            imeFocusedWindowPackage = "com.android.settings",
            imeFocusedWindowPresent = true,
            imeBoundToMethod = true,
            imeInputShown = false,
        )
        val (switchOps, switchOutcome, switchOverlay) = runScenario(
            listOf(baselineShown, baselineShown, switchedReport, switchedReport),
        )
        assertTrue(switchOps.recoverImeBindingCalls.isEmpty())
        assertEquals(0, switchOverlay)
        assertEquals(false, (switchOutcome.data["ime_focus"]!!.jsonObject["bounce_triggered"] as JsonPrimitive).booleanOrNull)

        // 2. 500ms 首次掉键盘（0ms/150ms 键盘均显示，500ms 才收起）-> 不触发
        val (drop500Ops, drop500Outcome, drop500Overlay) = runScenario(
            listOf(
                baselineShown,
                baselineShown,
                baselineShown,
                baselineShown.copy(imeInputShown = false),
            ),
        )
        assertTrue(drop500Ops.recoverImeBindingCalls.isEmpty())
        assertEquals(0, drop500Overlay)
        assertEquals(false, (drop500Outcome.data["ime_focus"]!!.jsonObject["bounce_triggered"] as JsonPrimitive).booleanOrNull)

        // 3. 基线键盘本收起 -> 0/150/500ms 均绝不触发
        val baselineHidden = baselineShown.copy(imeInputShown = false)
        val (baseHiddenOps, baseHiddenOutcome, baseHiddenOverlay) = runScenario(
            listOf(baselineHidden, baselineHidden, baselineHidden, baselineHidden),
        )
        assertTrue(baseHiddenOps.recoverImeBindingCalls.isEmpty())
        assertEquals(0, baseHiddenOverlay)
        assertEquals(false, (baseHiddenOutcome.data["ime_focus"]!!.jsonObject["bounce_triggered"] as JsonPrimitive).booleanOrNull)

        // 4. 0ms 已经通过悬浮窗 Bounce 过 1 次 -> 150ms 即使键盘仍未显示也不得触发第二次 Bounce
        val (alreadyBouncedOps, alreadyBouncedOutcome, alreadyOverlayCount) = runScenario(
            probes = listOf(
                baselineShown,
                baselineShown.copy(focusedDisplayId = 0, imeDisplayId = 2, imeInputShown = false), // 0ms: binding drift
                baselineShown.copy(focusedDisplayId = 0, imeDisplayId = 0, imeInputShown = false), // post-overlay at 0ms
                baselineShown.copy(focusedDisplayId = 0, imeDisplayId = 0, imeInputShown = false), // 150ms: still hidden -> must NOT bounce 2nd time
                baselineShown.copy(focusedDisplayId = 0, imeDisplayId = 0, imeInputShown = false), // 500ms
            ),
            recoverProvider = { vdId, _, allowBounce, _ ->
                ShizukuOperationResult.Success(
                    ImeBindingRecoveryReport(
                        virtualDisplayId = vdId,
                        attempted = true,
                        recovered = false,
                        degraded = true,
                        regularRestoreAttempted = true,
                        regularRestoreSucceeded = false,
                        bounceTriggered = allowBounce,
                        stateAfter = baselineShown.copy(focusedDisplayId = 0, imeDisplayId = 2, imeInputShown = false),
                    ),
                )
            },
        )
        assertEquals(1, alreadyBouncedOps.recoverImeBindingCalls.size)
        assertEquals(listOf(false), alreadyBouncedOps.recoverImeBindingBounceOnHiddenCalls)
        assertEquals(1, alreadyOverlayCount)
        assertEquals(true, (alreadyBouncedOutcome.data["ime_focus"]!!.jsonObject["bounce_triggered"] as JsonPrimitive).booleanOrNull)
    }

    @Test
    fun `display launch switch app bounce triggers after 100ms delay when preserved true and main display focused`() {
        var clockMs = 100_000L
        val events = mutableListOf<String>()
        val audits = mutableListOf<Triple<String, String, String>>()
        val bounceDurations = mutableListOf<Long>()

        val healthyMainProbe = MainDisplayFocusAndImeReport(
            available = true,
            focusedDisplayId = 0,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            imeDisplayId = 0,
            imeFocusedWindowPackage = "com.tencent.mm",
            imeFocusedWindowPresent = true,
            imeBoundToMethod = true,
            imeInputShown = true,
        )
        var probeCalls = 0
        val shizuku = FakeShizukuOps().apply {
            probeMainDisplayProvider = {
                probeCalls++
                events += "probe:$probeCalls@$clockMs"
                ShizukuOperationResult.Success(healthyMainProbe)
            }
            nextLaunchReportResult = ShizukuOperationResult.Success(
                VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = 2,
                    packageName = "com.xingin.xhs",
                    focusMode = "launch_behind_restore",
                    taskReused = true,
                    taskId = 102,
                    launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                    restoreAttempted = false,
                    restoreSucceeded = false,
                    restoreApi = "skipped_no_focus_drift",
                    focusedDisplayIdBefore = 0,
                    focusedDisplayIdAfter = 0,
                    display0PackageBefore = "com.tencent.mm",
                    display0PackageAfter = "com.tencent.mm",
                    imeDisplayIdBefore = 0,
                    imeDisplayIdAfter = 0,
                    imeFocusedWindowPackageBefore = "com.tencent.mm",
                    imeFocusedWindowPackageAfter = "com.tencent.mm",
                    imeBoundToMethodBefore = true,
                    imeBoundToMethodAfter = true,
                    imeInputShownBefore = true,
                    imeInputShownAfter = true,
                    imeInputShownPreserved = true,
                    moveTaskToFront = true,
                ),
            )
        }

        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            sleepMs = { dt ->
                events += "sleep:$dt@$clockMs"
                clockMs += dt
            },
            nowMsProvider = { clockMs },
            auditLogger = { a, c, s -> audits += Triple(a, c, s) },
            mainDisplayOverlayBounceProvider = { durationMs ->
                events += "bounce:$durationMs@$clockMs"
                bounceDurations += durationMs
                clockMs += durationMs
                MainDisplayOverlayBounceOutcome(
                    overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                    triggered = true,
                    added = true,
                    windowFocused = true,
                    removed = true,
                    dwellMs = durationMs,
                    forceRemoved = true,
                    forceRemoveReason = "post_focus_cap",
                )
            },
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )

        assertTrue(outcome.ok)
        assertEquals(listOf(MainDisplayOverlayBounceOutcome.MIN_DWELL_MS), bounceDurations)
        assertEquals(listOf("sleep:100@100000", "probe:1@100100", "bounce:100@100100", "probe:2@100200"), events)

        assertEquals(true, (outcome.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (outcome.data["switch_app_bounce_succeeded"] as JsonPrimitive).booleanOrNull)
        assertEquals(100L, (outcome.data["switch_app_bounce_delay_ms"] as JsonPrimitive).longOrNull)
        assertEquals("move_task_to_front_preserved_ime_remediation", (outcome.data["switch_app_bounce_reason"] as JsonPrimitive).contentOrNull)
        assertNull(outcome.data["switch_app_bounce_skip_reason"])

        val bounceObj = outcome.data["switch_app_bounce"]!!.jsonObject
        assertEquals(true, (bounceObj["evaluated"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (bounceObj["move_task_to_front"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (bounceObj["triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (bounceObj["succeeded"] as JsonPrimitive).booleanOrNull)
        assertEquals(100L, (bounceObj["delay_ms"] as JsonPrimitive).longOrNull)
        assertEquals(MainDisplayOverlayBounceOutcome.STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE, (bounceObj["strategy"] as JsonPrimitive).contentOrNull)
        assertEquals(true, (bounceObj["overlay_removed"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (bounceObj["overlay_force_removed"] as JsonPrimitive).booleanOrNull)
        assertEquals("post_focus_cap", (bounceObj["overlay_force_remove_reason"] as JsonPrimitive).contentOrNull)

        assertTrue(audits.any { it.first == VirtualDisplayActionHandlers.ACTION_DISPLAY_IME_RECOVERY && it.second == ErrorCodes.OK })
        assertTrue(outcome.auditSummary.contains("switch_bounce_triggered=true"))
        assertTrue(outcome.auditSummary.contains("switch_bounce_delay_ms=100"))
    }

    @Test
    fun `display launch switch app bounce triggers when baseline shown even if imeInputShownAfter is false`() {
        var clockMs = 150_000L
        val events = mutableListOf<String>()
        val bounceDurations = mutableListOf<Long>()
        var probeCount = 0
        val shizuku = FakeShizukuOps().apply {
            probeMainDisplayProvider = {
                probeCount++
                events += "probe:$probeCount@$clockMs"
                ShizukuOperationResult.Success(
                    MainDisplayFocusAndImeReport(
                        available = true,
                        focusedDisplayId = 0,
                        display0TaskId = 50,
                        display0Package = "com.tencent.mm",
                        focusedRootTaskId = 50,
                        focusedRootTaskDisplayId = 0,
                        focusedRootTaskPackage = "com.tencent.mm",
                        focusedWindowPackage = "com.tencent.mm",
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = "com.tencent.mm",
                        imeFocusedWindowPresent = true,
                        imeBoundToMethod = true,
                        imeInputShown = probeCount >= 2,
                    ),
                )
            }
            nextLaunchReportResult = ShizukuOperationResult.Success(
                VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = 2,
                    packageName = "com.xingin.xhs",
                    focusMode = "launch_behind_restore",
                    taskReused = true,
                    taskId = 102,
                    launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                    restoreAttempted = false,
                    restoreSucceeded = false,
                    restoreApi = "skipped_no_focus_drift",
                    focusedDisplayIdBefore = 0,
                    focusedDisplayIdAfter = 0,
                    display0PackageBefore = "com.tencent.mm",
                    display0PackageAfter = "com.tencent.mm",
                    imeDisplayIdBefore = 0,
                    imeDisplayIdAfter = 0,
                    imeFocusedWindowPackageBefore = "com.tencent.mm",
                    imeFocusedWindowPackageAfter = "com.tencent.mm",
                    imeBoundToMethodBefore = true,
                    imeBoundToMethodAfter = true,
                    imeInputShownBefore = true,
                    imeInputShownAfter = false,
                    imeInputShownPreserved = false,
                    moveTaskToFront = true,
                ),
            )
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            sleepMs = { dt ->
                events += "sleep:$dt@$clockMs"
                clockMs += dt
            },
            nowMsProvider = { clockMs },
            mainDisplayOverlayBounceProvider = { durationMs ->
                events += "bounce:$durationMs@$clockMs"
                bounceDurations += durationMs
                clockMs += durationMs
                MainDisplayOverlayBounceOutcome(
                    overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                    triggered = true,
                    added = true,
                    windowFocused = true,
                    removed = true,
                    dwellMs = durationMs,
                    forceRemoved = true,
                    forceRemoveReason = "post_focus_cap",
                )
            },
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )

        assertTrue(outcome.ok)
        assertEquals(listOf(MainDisplayOverlayBounceOutcome.MIN_DWELL_MS), bounceDurations)
        assertEquals(listOf("sleep:100@150000", "probe:1@150100", "bounce:100@150100", "probe:2@150200"), events)
        assertEquals(true, (outcome.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (outcome.data["switch_app_bounce_succeeded"] as JsonPrimitive).booleanOrNull)
        assertEquals(100L, (outcome.data["switch_app_bounce_delay_ms"] as JsonPrimitive).longOrNull)
        assertEquals(
            "move_task_to_front_baseline_ime_hidden_remediation",
            (outcome.data["switch_app_bounce_reason"] as JsonPrimitive).contentOrNull,
        )
        assertNull(outcome.data["switch_app_bounce_skip_reason"])
        assertEquals(true, (outcome.data["ime_input_shown"] as JsonPrimitive).booleanOrNull)

        val focusObj = outcome.data["focus"]!!.jsonObject
        assertEquals(false, (focusObj["ime_input_shown_preserved"] as JsonPrimitive).booleanOrNull)

        val bounceObj = outcome.data["switch_app_bounce"]!!.jsonObject
        assertEquals(true, (bounceObj["ime_input_shown_after"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (bounceObj["ime_input_shown_preserved_after"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (bounceObj["overlay_force_removed"] as JsonPrimitive).booleanOrNull)
    }

    @Test
    fun `display launch switch app bounce skips when baseline hidden, baseline unknown, or no moveTaskToFront`() {
        var bounceCalls = 0
        val sleepCalls = mutableListOf<Long>()
        val shizuku = FakeShizukuOps()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            sleepMs = { dt -> sleepCalls += dt },
            mainDisplayOverlayBounceProvider = { durationMs ->
                bounceCalls++
                MainDisplayOverlayBounceOutcome(triggered = true, added = true, removed = true, dwellMs = durationMs)
            },
        )

        // 1. 本来没开键盘 (imeInputShownBefore = false，即使 computeImeInputShownPreserved(false,false)==true) -> 绝不触发、绝不强弹
        shizuku.nextLaunchReportResult = ShizukuOperationResult.Success(
            VirtualDisplayLaunchResult(
                launched = true,
                displayId = 2,
                packageName = "com.xingin.xhs",
                focusMode = "launch_behind_restore",
                taskReused = true,
                taskId = 102,
                launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                focusedDisplayIdAfter = 0,
                imeInputShownBefore = false,
                imeInputShownAfter = false,
                imeInputShownPreserved = true,
                moveTaskToFront = true,
            ),
        )
        val baselineClosed = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertTrue(baselineClosed.ok)
        assertEquals(0, bounceCalls)
        assertTrue(sleepCalls.isEmpty())
        assertEquals(false, (baselineClosed.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("baseline_keyboard_not_shown", (baselineClosed.data["switch_app_bounce_skip_reason"] as JsonPrimitive).contentOrNull)
        assertEquals(0L, (baselineClosed.data["switch_app_bounce_delay_ms"] as JsonPrimitive).longOrNull)

        // 2. 基线键盘状态未知 (imeInputShownBefore = null) -> 绝不强弹
        shizuku.nextLaunchReportResult = ShizukuOperationResult.Success(
            VirtualDisplayLaunchResult(
                launched = true,
                displayId = 2,
                packageName = "com.xingin.xhs",
                focusMode = "launch_behind_restore",
                taskReused = true,
                taskId = 102,
                launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                focusedDisplayIdAfter = 0,
                imeInputShownBefore = null,
                imeInputShownAfter = false,
                imeInputShownPreserved = null,
                moveTaskToFront = true,
            ),
        )
        val baselineUnknown = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertTrue(baselineUnknown.ok)
        assertEquals(0, bounceCalls)
        assertEquals(false, (baselineUnknown.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("baseline_keyboard_unknown", (baselineUnknown.data["switch_app_bounce_skip_reason"] as JsonPrimitive).contentOrNull)

        // 3. 非 moveTaskToFront（如 already_foreground_reused）-> 不触发
        shizuku.nextLaunchReportResult = ShizukuOperationResult.Success(
            VirtualDisplayLaunchResult(
                launched = true,
                displayId = 2,
                packageName = "com.xingin.xhs",
                focusMode = "launch_behind_restore",
                taskReused = true,
                taskId = 102,
                launchApi = "already_foreground_reused",
                focusedDisplayIdAfter = 0,
                imeInputShownBefore = true,
                imeInputShownAfter = true,
                imeInputShownPreserved = true,
                moveTaskToFront = false,
            ),
        )
        val reusedForeground = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertTrue(reusedForeground.ok)
        assertEquals(0, bounceCalls)
        assertEquals(false, (reusedForeground.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("no_move_task_to_front", (reusedForeground.data["switch_app_bounce_skip_reason"] as JsonPrimitive).contentOrNull)
    }

    @Test
    fun `display launch switch app bounce respects 500ms cooldown and triggers again after cooldown expires`() {
        var clockMs = 200_000L
        var bounceCalls = 0
        val shizuku = FakeShizukuOps().apply {
            nextLaunchReportResult = ShizukuOperationResult.Success(
                VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = 2,
                    packageName = "com.xingin.xhs",
                    focusMode = "launch_behind_restore",
                    taskReused = true,
                    taskId = 102,
                    launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                    focusedDisplayIdAfter = 0,
                    imeInputShownBefore = true,
                    imeInputShownAfter = true,
                    imeInputShownPreserved = true,
                    moveTaskToFront = true,
                ),
            )
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            sleepMs = { dt -> clockMs += dt },
            nowMsProvider = { clockMs },
            mainDisplayOverlayBounceProvider = { durationMs ->
                bounceCalls++
                clockMs += durationMs
                MainDisplayOverlayBounceOutcome(triggered = true, added = true, removed = true, dwellMs = durationMs)
            },
        )

        // 第 1 次：100ms 延迟后触发，结束于 200_200L
        val first = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertEquals(true, (first.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(1, bounceCalls)

        // 第 2 次：距上次仅 300ms（<=500ms）-> 冷却内不触发
        clockMs += 300L
        val insideCooldown = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertEquals(false, (insideCooldown.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("cooldown_active", (insideCooldown.data["switch_app_bounce_skip_reason"] as JsonPrimitive).contentOrNull)
        assertEquals(1, bounceCalls)

        // 第 3 次：刚好 500ms（仍不满足 >500ms）-> 冷却内不触发
        clockMs += 200L
        val boundaryCooldown = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertEquals(false, (boundaryCooldown.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("cooldown_active", (boundaryCooldown.data["switch_app_bounce_skip_reason"] as JsonPrimitive).contentOrNull)
        assertEquals(1, bounceCalls)

        // 第 4 次：超过 500ms（501ms）-> 允许再次触发
        clockMs += 1L
        val afterCooldown = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertEquals(true, (afterCooldown.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(2, bounceCalls)
    }

    @Test
    fun `display launch switch app bounce skips when main display focus is not restored`() {
        var bounceCalls = 0
        val shizuku = FakeShizukuOps()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            sleepMs = {},
            mainDisplayOverlayBounceProvider = { durationMs ->
                bounceCalls++
                MainDisplayOverlayBounceOutcome(triggered = true, added = true, removed = true, dwellMs = durationMs)
            },
        )

        // 1. launch report 本身显示主屏未恢复焦点（focusedDisplayIdAfter = 2）-> 不触发
        shizuku.nextLaunchReportResult = ShizukuOperationResult.Success(
            VirtualDisplayLaunchResult(
                launched = true,
                displayId = 2,
                packageName = "com.xingin.xhs",
                focusMode = "launch_behind_restore",
                taskReused = true,
                taskId = 102,
                launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                restoreAttempted = true,
                restoreSucceeded = false,
                focusedDisplayIdAfter = 2,
                imeInputShownBefore = true,
                imeInputShownAfter = true,
                imeInputShownPreserved = true,
                moveTaskToFront = true,
            ),
        )
        val reportUnfocused = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertTrue(reportUnfocused.ok)
        assertEquals(0, bounceCalls)
        assertEquals(false, (reportUnfocused.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("main_display_focus_not_restored", (reportUnfocused.data["switch_app_bounce_skip_reason"] as JsonPrimitive).contentOrNull)

        // 2. launch report 显示 focusedDisplayIdAfter=0，但 100ms 延迟后复探主屏已失焦（focusedDisplayId=2）-> 不触发
        shizuku.nextLaunchReportResult = ShizukuOperationResult.Success(
            VirtualDisplayLaunchResult(
                launched = true,
                displayId = 2,
                packageName = "com.xingin.xhs",
                focusMode = "launch_behind_restore",
                taskReused = true,
                taskId = 102,
                launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                focusedDisplayIdAfter = 0,
                imeInputShownBefore = true,
                imeInputShownAfter = true,
                imeInputShownPreserved = true,
                moveTaskToFront = true,
            ),
        )
        shizuku.probeMainDisplayProvider = {
            ShizukuOperationResult.Success(
                MainDisplayFocusAndImeReport(
                    available = true,
                    focusedDisplayId = 2,
                    imeDisplayId = 2,
                    imeInputShown = false,
                ),
            )
        }
        val postDelayUnfocused = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertTrue(postDelayUnfocused.ok)
        assertEquals(0, bounceCalls)
        assertEquals(false, (postDelayUnfocused.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals("main_display_focus_not_restored", (postDelayUnfocused.data["switch_app_bounce_skip_reason"] as JsonPrimitive).contentOrNull)
        assertEquals(100L, (postDelayUnfocused.data["switch_app_bounce_delay_ms"] as JsonPrimitive).longOrNull)
    }

    @Test
    fun `display launch switch app bounce enforces forced removal via helper and degrades safely on dwell exception`() {
        var now = 300_000L
        var sessionRemovedCount = 0
        val shizuku = FakeShizukuOps().apply {
            nextLaunchReportResult = ShizukuOperationResult.Success(
                VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = 2,
                    packageName = "com.xingin.xhs",
                    focusMode = "launch_behind_restore",
                    taskReused = true,
                    taskId = 102,
                    launchApi = "IActivityTaskManager.moveTaskToFront(5)",
                    focusedDisplayIdAfter = 0,
                    imeInputShownBefore = true,
                    imeInputShownAfter = true,
                    imeInputShownPreserved = true,
                    moveTaskToFront = true,
                ),
            )
        }

        // 1. 经由 MainDisplayOverlayBounceHelper 执行停留异常时，finally 强制移除仍保证完成且不阻塞 launch
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            sleepMs = { dt -> now += dt },
            nowMsProvider = { now },
            mainDisplayOverlayBounceProvider = { durationMs ->
                MainDisplayOverlayBounceHelper.flashOverlay(
                    requestedDwellMs = durationMs,
                    maxPostFocusDwellMs = MainDisplayOverlayBounceOutcome.MAX_POST_FOCUS_DWELL_MS,
                    isPaused = { false },
                    addOverlay = {
                        OverlayAddResult(
                            added = true,
                            session = object : OverlayWindowSession {
                                override fun hasGainedWindowFocus(): Boolean = true
                                override fun remove(): OverlayRemoveResult {
                                    sessionRemovedCount++
                                    return OverlayRemoveResult(removed = true)
                                }
                            },
                        )
                    },
                    sleepMs = {
                        now += 40L
                        throw IllegalStateException("dwell_timeout_simulated")
                    },
                    nowMs = { now },
                )
            },
        )

        val outcome = handlers.executeVirtualDisplayAction(
            "display.launch",
            buildJsonObject {
                put("display_id", 2)
                put("package_name", "com.xingin.xhs")
            },
        )
        assertTrue(outcome.ok)
        assertEquals(1, sessionRemovedCount)
        assertEquals(true, (outcome.data["switch_app_bounce_triggered"] as JsonPrimitive).booleanOrNull)
        assertEquals(false, (outcome.data["switch_app_bounce_succeeded"] as JsonPrimitive).booleanOrNull)
        val bounceObj = outcome.data["switch_app_bounce"]!!.jsonObject
        assertEquals(true, (bounceObj["overlay_added"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (bounceObj["overlay_removed"] as JsonPrimitive).booleanOrNull)
        assertTrue((bounceObj["overlay_error"] as JsonPrimitive).content.contains("dwell_timeout_simulated"))
    }

    @Test
    fun `clearVirtualDisplayState clears displayDimensions snapshots session grants and display windows on shizuku loss`() {
        val shizuku = FakeShizukuOps()
        val registry = UiSnapshotRegistry()
        val sessionGrants = SensitiveSessionGrantManager()
        val confirmGate = SensitiveConfirmationGate(
            prompter = { SensitiveConfirmationOutcome.APPROVED },
            sessionGrantManager = sessionGrants,
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            snapshotRegistry = registry,
            sensitiveConfirmGate = confirmGate,
        )

        val createOutcome = handlers.executeVirtualDisplayAction(
            "display.create",
            buildJsonObject {
                put("width", 1080)
                put("height", 2400)
                put("density_dpi", 440)
            },
        )
        assertTrue(createOutcome.ok)
        assertEquals(1080 to 2400, handlers.trackedDisplayDimensions(2))

        val sampleNode = UiNodeSnapshot(
            index = 0,
            parentIndex = -1,
            className = "android.widget.TextView",
            viewId = null,
            text = "Hello",
            contentDescription = null,
            bounds = UiBounds(0, 0, 100, 50),
            clickable = false,
            editable = false,
            password = false,
            redacted = false,
        )
        registry.recordSnapshot(
            displayId = 0,
            payload = UiTreePayload(packageName = "com.example.main", activityClassName = null, nodeCount = 1, truncated = false, redactedCount = 0, nodes = listOf(sampleNode)),
        )
        registry.recordSnapshot(
            displayId = 2,
            payload = UiTreePayload(packageName = "com.example.vd", activityClassName = null, nodeCount = 1, truncated = false, redactedCount = 0, nodes = listOf(sampleNode)),
        )

        sessionGrants.grant(0, "com.example.main", SensitiveActionCategory.SEND)
        sessionGrants.grant(2, "com.example.vd", SensitiveActionCategory.SEND)
        ExecutorRuntimeState.updateDisplayWindow(2, "com.example.vd", "VdActivity")

        handlers.clearVirtualDisplayState("shizuku_user_service_lost")

        assertNull(handlers.trackedDisplayDimensions(2))
        assertNull(registry.getLatestSnapshot(2))
        assertNotNull(registry.getLatestSnapshot(0))
        assertNull(sessionGrants.findValidGrant(2, "com.example.vd", SensitiveActionCategory.SEND))
        assertNotNull(sessionGrants.findValidGrant(0, "com.example.main", SensitiveActionCategory.SEND))
        assertNull(ExecutorRuntimeState.getDisplayWindow(2))
    }

    @Test
    fun `display capture rejects black frame as suspected secure window and degrades on analyzer error`() {
        val shizuku = FakeShizukuOps()
        val fakeBytes = byteArrayOf(1, 2, 3, 4, 5)
        shizuku.nextCaptureResult = ShizukuOperationResult.Success(fakeBytes)

        val blackHandlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            blackFrameAnalyzer = {
                BlackFrameAnalysis(
                    isBlackFrame = true,
                    sampleCount = 576,
                    meanLuminance = 0.0,
                    luminanceVariance = 0.0,
                    reason = BlackFrameDetector.REASON_SUSPECTED_SECURE_WINDOW,
                )
            },
        )
        val blocked = blackHandlers.executeVirtualDisplayAction(
            "display.capture",
            buildJsonObject { put("display_id", 2) },
        )
        assertFalse(blocked.ok)
        assertEquals(ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED, blocked.code)
        assertTrue(blocked.message.contains("FLAG_SECURE"))
        assertEquals(true, (blocked.data["suspected_secure_window"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (blocked.data["black_frame"] as JsonPrimitive).booleanOrNull)
        assertEquals(576, (blocked.data["sample_count"] as JsonPrimitive).intOrNull)
        assertNull(blocked.data["image_base64"])
        assertTrue(blocked.auditSummary.contains(ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED))

        val throwingHandlers = VirtualDisplayActionHandlers(
            shizukuOps = shizuku,
            isPausedProvider = { false },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
            blackFrameAnalyzer = { throw IllegalStateException("decoder failure") },
        )
        val degraded = throwingHandlers.executeVirtualDisplayAction(
            "display.capture",
            buildJsonObject { put("display_id", 2) },
        )
        assertTrue(degraded.ok)
        assertEquals(ErrorCodes.OK, degraded.code)
        assertEquals(Base64Strict.encode(fakeBytes), (degraded.data["image_base64"] as JsonPrimitive).contentOrNull)
    }
}
