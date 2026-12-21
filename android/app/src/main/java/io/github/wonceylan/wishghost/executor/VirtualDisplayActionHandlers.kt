package io.github.wonceylan.wishghost.executor

import android.graphics.BitmapFactory
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HandoffTriggerDecision
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPolicy
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.BlackFrameAnalysis
import io.github.wonceylan.wishghost.ocr.BlackFrameDetector
import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import io.github.wonceylan.wishghost.ocr.OcrTextBlock
import io.github.wonceylan.wishghost.ocr.OnDeviceOcrEngine
import java.util.concurrent.ConcurrentHashMap
import io.github.wonceylan.wishghost.service.DisplayInputResult
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.FocusedInputMetadata
import io.github.wonceylan.wishghost.service.MainDisplayOverlayBounceOutcome
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import io.github.wonceylan.wishghost.shizuku.ImeBindingRecoveryReport
import io.github.wonceylan.wishghost.shizuku.MainDisplayFocusAndImeReport
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayDestroyTaskReport
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayLaunchResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/**
 * 第三阶段虚拟屏动作执行器接口（与 Shizuku / 无障碍框架解耦，便于 JVM 单元测试）。
 */
interface VirtualDisplayActionExecutor {
    fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome
}

/**
 * 第三阶段虚拟屏协议动作处理器：
 * - display.create / display.destroy / display.launch / display.tap / display.long_press /
 *   display.swipe / display.key / display.capture：对接 ShizukuManager；
 * - display.tap 支持坐标 (x, y) 或 text / view_id 在虚拟屏界面树定位中心坐标后注入点按（敏感词拒绝）；
 * - display.input：通过无障碍在指定虚拟屏查找聚焦/可编辑节点执行 ACTION_SET_TEXT 填字（密码框拒绝，审计只记长度）；
 * - display.tree：按 displayId 通过无障碍服务 getWindowsOnAllDisplays 读取界面树，
 *   复用 UiTreeExtractor 脱敏与序列化格式。
 *
 * 强制校验：一键停用检查、严格参数校验、黑名单/敏感 Activity 熔断、审计摘要脱敏（截图仅记字节数、输入仅记长度）。
 */
class VirtualDisplayActionHandlers(
    internal val shizukuOps: ShizukuVirtualDisplayOperations = ShizukuManager,
    internal val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
    internal val displayTreeProvider: (displayId: Int, maxNodes: Int) -> UiTreeCaptureResult = { displayId, maxNodes ->
        val service = ExecutorRuntimeState.currentAccessibilityService()
        if (service == null) {
            UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法读取虚拟屏界面树",
            )
        } else {
            service.captureDisplayWindowTree(displayId = displayId, maxNodes = maxNodes)
        }
    },
    internal val displayWindowGuardProvider: (displayId: Int) -> WindowGuardResult = { displayId ->
        ExecutorRuntimeState.currentAccessibilityService()?.inspectDisplayWindow(displayId)
            ?: WindowGuardResult.Allowed
    },
    internal val displayInputProvider: ((displayId: Int, text: String) -> DisplayInputResult)? = null,
    internal val onVirtualDisplayCreated: (Int) -> Unit = {},
    internal val onVirtualDisplayDestroyed: (Int) -> Unit = {},
    internal val snapshotRegistry: UiSnapshotRegistry = ExecutorRuntimeState.uiSnapshotRegistry,
    internal val sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    internal val passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
    internal val displayInputMetaProvider: (displayId: Int) -> FocusedInputMetadata? = { displayId ->
        ExecutorRuntimeState.currentAccessibilityService()?.inspectDisplayTargetInputNode(displayId)
    },
    internal val ocrEngine: OnDeviceOcrEngine? = null,
    internal val displayFrameProvider: ((displayId: Int, displayWidth: Int, displayHeight: Int) -> OcrImageFrame?)? = null,
    internal val auditLogger: (action: String, resultCode: String, summary: String) -> Unit = { _, _, _ -> },
    internal val displayInputWithOptionsProvider: ((displayId: Int, text: String, allowFocusFallback: Boolean) -> DisplayInputResult)? = null,
    internal val sleepMs: (Long) -> Unit = { durationMs ->
        if (durationMs > 0L) {
            try {
                Thread.sleep(durationMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    },
    internal val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    internal val mainDisplayOverlayBounceProvider: ((durationMs: Long) -> MainDisplayOverlayBounceOutcome)? = null,
    internal val blackFrameAnalyzer: (ByteArray) -> BlackFrameAnalysis = BlackFrameDetector::analyzeJpegBytes,
) : VirtualDisplayActionExecutor {

    internal val displayDimensions = ConcurrentHashMap<Int, Pair<Int, Int>>()
    internal val bounceCooldownLock = Any()
    internal var lastBounceAtMs: Long? = null

    internal val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun clearVirtualDisplayState(reason: String = "shizuku_user_service_lost") {
        displayDimensions.clear()
        snapshotRegistry.clearVirtualDisplays()
        sensitiveConfirmGate?.invalidateVirtualDisplaySessions(reason)
        ExecutorRuntimeState.clearVirtualDisplayWindows()
    }

    internal fun trackedDisplayIds(): Set<Int> = displayDimensions.keys.toSet()

    fun releaseLocalVirtualDisplayState(displayId: Int) {
        if (displayId <= 0) return
        displayDimensions.remove(displayId)
        snapshotRegistry.clearDisplay(displayId)
        sensitiveConfirmGate?.invalidateDisplaySession(displayId)
        ExecutorRuntimeState.clearDisplayWindow(displayId)
        onVirtualDisplayDestroyed(displayId)
    }

    internal fun trackedDisplayDimensions(displayId: Int): Pair<Int, Int>? = displayDimensions[displayId]

    override fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行虚拟屏动作",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        return when (action) {
            "display.create" -> handleCreate(params)
            "display.destroy" -> handleDestroy(params)
            "display.launch" -> handleLaunch(params)
            "display.tasks" -> handleTasks(params)
            "display.switch" -> handleSwitch(params)
            "display.tap" -> handleTap(params)
            "display.tap_text_ocr" -> handleTapTextOcr(action = "display.tap_text_ocr", params = params)
            "display.long_press" -> handleLongPress(params)
            "display.swipe" -> handleSwipe(params)
            "display.input" -> handleInput(params)
            "display.key" -> handleKey(params)
            "display.capture" -> handleCapture(params)
            "display.tree" -> handleTree(params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的虚拟屏动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }


    companion object {
        internal const val DEFAULT_VIRTUAL_DISPLAY_NAME = "muse-vd"
        internal const val MAX_DISPLAY_NAME_LENGTH = 64
        internal const val MAX_DISPLAY_DIMENSION = 8192
        internal const val MAX_DISPLAY_DPI = 2400
        internal const val DEFAULT_LONG_PRESS_DURATION_MS = 650L
        internal const val DEFAULT_SWIPE_DURATION_MS = 300L
        internal const val MAX_GESTURE_DURATION_MS = 60_000L
        internal const val DEFAULT_CAPTURE_MAX_WIDTH = 720
        internal const val DEFAULT_CAPTURE_QUALITY = 80
        internal const val DEFAULT_OCR_CAPTURE_QUALITY = 90
        internal const val CAPTURE_MIME_TYPE = "image/jpeg"
        internal const val ACTION_DISPLAY_WAKE = "display.wake"
        internal const val ACTION_DISPLAY_IME_POLICY = "display.ime_policy"
        internal const val ACTION_DISPLAY_MIGRATE_TASKS = "display.migrate_tasks"
        internal const val ACTION_DISPLAY_FOCUS_POLICY = "display.focus_policy"
        internal const val ACTION_DISPLAY_IME_RECOVERY = "display.ime_recovery"
        internal const val AUDIT_RESULT_DEGRADED = "DEGRADED"
        internal const val INPUT_RECHECK_DELAY_150_MS = 150L
        internal val INPUT_RECHECK_DELAYS_MS = longArrayOf(0L, INPUT_RECHECK_DELAY_150_MS, 500L)
        internal const val SWITCH_APP_BOUNCE_DELAY_MS = 100L
        internal const val SWITCH_APP_BOUNCE_COOLDOWN_MS = 500L
        internal val RETRYABLE_SHIZUKU_FAILURE_CODES = setOf(
            ErrorCodes.ERR_GESTURE_FAILED,
            ErrorCodes.ERR_ACTION_FAILED,
        )
        internal val RETRYABLE_INPUT_FAILURE_CODES = setOf(
            ErrorCodes.ERR_GESTURE_FAILED,
            ErrorCodes.ERR_ACTION_FAILED,
            ErrorCodes.ERR_NODE_NOT_FOUND,
        )

        internal fun focusImeReportToJson(report: MainDisplayFocusAndImeReport): JsonObject = buildJsonObject {
            put("available", report.available)
            if (report.focusedDisplayId != null) put("focused_display_id", report.focusedDisplayId)
            if (report.display0TaskId != null) put("display0_task_id", report.display0TaskId)
            if (report.display0Package != null) put("display0_package", report.display0Package)
            if (report.focusedRootTaskId != null) put("focused_root_task_id", report.focusedRootTaskId)
            if (report.focusedRootTaskDisplayId != null) put("focused_root_task_display_id", report.focusedRootTaskDisplayId)
            if (report.focusedRootTaskPackage != null) put("focused_root_task_package", report.focusedRootTaskPackage)
            if (report.focusedWindowPackage != null) put("focused_window_package", report.focusedWindowPackage)
            if (report.imeDisplayId != null) put("ime_display_id", report.imeDisplayId)
            if (report.imeFocusedWindowPackage != null) put("ime_focused_window_package", report.imeFocusedWindowPackage)
            if (report.imeFocusedWindowPresent != null) put("ime_focused_window_present", report.imeFocusedWindowPresent)
            if (report.imeBoundToMethod != null) put("ime_bound_to_method", report.imeBoundToMethod)
            if (report.imeInputShown != null) put("ime_input_shown", report.imeInputShown)
            if (report.imeShowRequested != null) put("ime_show_requested", report.imeShowRequested)
        }

        internal fun imeRecoveryReportToJson(report: ImeBindingRecoveryReport): JsonObject = buildJsonObject {
            put("virtual_display_id", report.virtualDisplayId)
            put("attempted", report.attempted)
            put("recovered", report.recovered)
            put("degraded", report.degraded)
            if (report.triggerReason != null) put("trigger_reason", report.triggerReason)
            put("regular_restore_attempted", report.regularRestoreAttempted)
            put("regular_restore_succeeded", report.regularRestoreSucceeded)
            if (report.regularRestoreApi != null) put("regular_restore_api", report.regularRestoreApi)
            if (report.regularRestoreError != null) put("regular_restore_error", report.regularRestoreError)
            put("bounce_triggered", report.bounceTriggered)
            if (report.bounceTriggerReason != null) put("bounce_trigger_reason", report.bounceTriggerReason)
            put("bounce_succeeded", report.bounceSucceeded)
            if (report.bounceStrategy != null) put("bounce_strategy", report.bounceStrategy)
            if (report.bounceError != null) put("bounce_error", report.bounceError)
            if (report.skippedReason != null) put("skipped_reason", report.skippedReason)
            if (report.imeInputShownPreserved != null) put("ime_input_shown_preserved", report.imeInputShownPreserved)
            if (report.imeInputShownAfter != null) put("ime_input_shown_after", report.imeInputShownAfter)
            if (report.overlayType != null) put("overlay_type", report.overlayType)
            if (report.overlayTriggered != null) put("overlay_triggered", report.overlayTriggered)
            if (report.overlayAdded != null) put("overlay_added", report.overlayAdded)
            if (report.overlayWindowFocused != null) put("overlay_window_focused", report.overlayWindowFocused)
            if (report.overlayRemoved != null) put("overlay_removed", report.overlayRemoved)
            if (report.overlayDwellMs != null) put("overlay_dwell_ms", report.overlayDwellMs)
            if (report.overlayError != null) put("overlay_error", report.overlayError)
            if (report.stateAfter != null) put("state_after", focusImeReportToJson(report.stateAfter))
        }
    }
}
