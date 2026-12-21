package io.github.wonceylan.wishghost.shizuku

import android.app.ActivityOptions
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.os.SystemClock
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import kotlin.system.exitProcess

@Serializable
data class VirtualDisplayTaskInfo(
    @SerialName("task_id") val taskId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    @SerialName("is_foreground") val isForeground: Boolean,
    val redacted: Boolean = false,
)

@Serializable
data class VirtualDisplayTasksPayload(
    @SerialName("display_id") val displayId: Int,
    @SerialName("task_count") val taskCount: Int,
    @SerialName("redacted_count") val redactedCount: Int = 0,
    val tasks: List<VirtualDisplayTaskInfo>,
)

@Serializable
data class VirtualDisplaySwitchResult(
    @SerialName("display_id") val displayId: Int,
    @SerialName("task_id") val taskId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    val switched: Boolean = true,
)

@Serializable
data class VirtualDisplayPowerSnapshot(
    @SerialName("display_id") val displayId: Int,
    @SerialName("device_interactive") val deviceInteractive: Boolean? = null,
    @SerialName("main_display_interactive") val mainDisplayInteractive: Boolean? = null,
    @SerialName("main_display_state") val mainDisplayState: Int? = null,
    @SerialName("virtual_display_state") val virtualDisplayState: Int? = null,
    @SerialName("virtual_display_interactive") val virtualDisplayInteractive: Boolean? = null,
    @SerialName("virtual_display_awake") val virtualDisplayAwake: Boolean = false,
)

@Serializable
data class VirtualDisplayWakeResult(
    @SerialName("display_id") val displayId: Int,
    val triggered: Boolean = false,
    val woken: Boolean = false,
    val degraded: Boolean = false,
    @SerialName("device_interactive") val deviceInteractive: Boolean? = null,
    @SerialName("display_state") val displayState: Int? = null,
    @SerialName("main_display_interactive_before") val mainDisplayInteractiveBefore: Boolean? = null,
    @SerialName("main_display_interactive_after") val mainDisplayInteractiveAfter: Boolean? = null,
    @SerialName("main_display_state_before") val mainDisplayStateBefore: Int? = null,
    @SerialName("main_display_state_after") val mainDisplayStateAfter: Int? = null,
    @SerialName("virtual_display_state_before") val virtualDisplayStateBefore: Int? = null,
    @SerialName("virtual_display_state_after") val virtualDisplayStateAfter: Int? = null,
    @SerialName("virtual_display_interactive_before") val virtualDisplayInteractiveBefore: Boolean? = null,
    @SerialName("virtual_display_interactive_after") val virtualDisplayInteractiveAfter: Boolean? = null,
    @SerialName("device_interactive_before") val deviceInteractiveBefore: Boolean? = null,
    @SerialName("device_interactive_after") val deviceInteractiveAfter: Boolean? = null,
    val api: String? = null,
    val reason: String? = null,
)

@Serializable
data class VirtualDisplayCreateResult(
    @SerialName("display_id") val displayId: Int,
    @SerialName("own_focus") val ownFocus: Boolean = true,
    val flags: Int = 0,
    @SerialName("flags_hex") val flagsHex: String? = null,
    @SerialName("ime_policy_applied") val imePolicyApplied: Boolean = false,
    @SerialName("ime_policy") val imePolicy: Int? = null,
    @SerialName("ime_policy_name") val imePolicyName: String? = null,
    @SerialName("ime_policy_requested") val imePolicyRequested: String? = null,
    @SerialName("ime_policy_degraded") val imePolicyDegraded: Boolean = false,
    @SerialName("ime_policy_fallback_applied") val imePolicyFallbackApplied: Boolean = false,
    @SerialName("ime_policy_api") val imePolicyApi: String? = null,
    @SerialName("ime_policy_error") val imePolicyError: String? = null,
)

@Serializable
data class VirtualDisplayLaunchResult(
    val launched: Boolean = true,
    @SerialName("display_id") val displayId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    @SerialName("keep_task_on_destroy") val keepTaskOnDestroy: Boolean = false,
    @SerialName("focus_mode") val focusMode: String = MuseShizukuServiceCore.DEFAULT_FOCUS_MODE,
    @SerialName("task_reused") val taskReused: Boolean = false,
    @SerialName("task_id") val taskId: Int? = null,
    @SerialName("launch_api") val launchApi: String? = null,
    @SerialName("intent_flags") val intentFlags: Int? = null,
    @SerialName("intent_flags_hex") val intentFlagsHex: String? = null,
    @SerialName("launch_behind_requested") val launchBehindRequested: Boolean = false,
    @SerialName("launch_behind_applied") val launchBehindApplied: Boolean = false,
    @SerialName("launch_behind_api") val launchBehindApi: String? = null,
    @SerialName("launch_behind_fallback") val launchBehindFallback: Boolean = false,
    @SerialName("launch_behind_error") val launchBehindError: String? = null,
    @SerialName("restore_attempted") val restoreAttempted: Boolean = false,
    @SerialName("restore_succeeded") val restoreSucceeded: Boolean = false,
    @SerialName("restore_degraded") val restoreDegraded: Boolean = false,
    @SerialName("restore_api") val restoreApi: String? = null,
    @SerialName("restore_error") val restoreError: String? = null,
    @SerialName("task_appearance_confirmed") val taskAppearanceConfirmed: Boolean? = null,
    @SerialName("task_appearance_wait_ms") val taskAppearanceWaitMs: Long? = null,
    @SerialName("display0_task_id_before") val display0TaskIdBefore: Int? = null,
    @SerialName("display0_package_before") val display0PackageBefore: String? = null,
    @SerialName("focused_display_id_before") val focusedDisplayIdBefore: Int? = null,
    @SerialName("focused_display_id_after") val focusedDisplayIdAfter: Int? = null,
    @SerialName("restore_attempts") val restoreAttempts: List<HiddenApiSupport.FocusRestoreAttempt> = emptyList(),
    @SerialName("focus_drift_detected") val focusDriftDetected: Boolean? = null,
    @SerialName("ime_desync_detected") val imeDesyncDetected: Boolean? = null,
    @SerialName("ime_healthy_after") val imeHealthyAfter: Boolean? = null,
    @SerialName("ime_connection_healthy_after") val imeConnectionHealthyAfter: Boolean? = null,
    @SerialName("ime_input_shown_preserved") val imeInputShownPreserved: Boolean? = null,
    @SerialName("ime_input_shown_before") val imeInputShownBefore: Boolean? = null,
    @SerialName("ime_input_shown_after") val imeInputShownAfter: Boolean? = null,
    @SerialName("display0_package_after") val display0PackageAfter: String? = null,
    @SerialName("ime_display_id_before") val imeDisplayIdBefore: Int? = null,
    @SerialName("ime_display_id_after") val imeDisplayIdAfter: Int? = null,
    @SerialName("ime_focused_window_package_before") val imeFocusedWindowPackageBefore: String? = null,
    @SerialName("ime_focused_window_package_after") val imeFocusedWindowPackageAfter: String? = null,
    @SerialName("ime_bound_to_method_before") val imeBoundToMethodBefore: Boolean? = null,
    @SerialName("ime_bound_to_method_after") val imeBoundToMethodAfter: Boolean? = null,
    @SerialName("move_task_to_front") val moveTaskToFront: Boolean? = null,
)

@Serializable
data class MainDisplayFocusAndImeReport(
    val available: Boolean = true,
    @SerialName("focused_display_id") val focusedDisplayId: Int? = null,
    @SerialName("display0_task_id") val display0TaskId: Int? = null,
    @SerialName("display0_package") val display0Package: String? = null,
    @SerialName("focused_root_task_id") val focusedRootTaskId: Int? = null,
    @SerialName("focused_root_task_display_id") val focusedRootTaskDisplayId: Int? = null,
    @SerialName("focused_root_task_package") val focusedRootTaskPackage: String? = null,
    @SerialName("focused_window_package") val focusedWindowPackage: String? = null,
    @SerialName("ime_display_id") val imeDisplayId: Int? = null,
    @SerialName("ime_focused_window_package") val imeFocusedWindowPackage: String? = null,
    @SerialName("ime_focused_window_present") val imeFocusedWindowPresent: Boolean? = null,
    @SerialName("ime_bound_to_method") val imeBoundToMethod: Boolean? = null,
    @SerialName("ime_input_shown") val imeInputShown: Boolean? = null,
    @SerialName("ime_show_requested") val imeShowRequested: Boolean? = null,
) {
    fun toState(): HiddenApiSupport.MainDisplayFocusAndImeState {
        val hasIme = imeDisplayId != null ||
            imeFocusedWindowPackage != null ||
            imeFocusedWindowPresent != null ||
            imeBoundToMethod != null ||
            imeInputShown != null ||
            imeShowRequested != null
        return HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = focusedDisplayId,
            focusedRootTaskId = focusedRootTaskId,
            focusedRootTaskDisplayId = focusedRootTaskDisplayId,
            focusedRootTaskPackage = focusedRootTaskPackage,
            focusedWindowPackage = focusedWindowPackage,
            ime = if (hasIme) {
                HiddenApiSupport.ImeFocusSnapshot(
                    imeDisplayId = imeDisplayId,
                    imeFocusedWindowPackage = imeFocusedWindowPackage,
                    imeFocusedWindowPresent = imeFocusedWindowPresent,
                    imeBoundToMethod = imeBoundToMethod,
                    imeInputShown = imeInputShown,
                    imeShowRequested = imeShowRequested,
                )
            } else {
                null
            },
        )
    }

    companion object {
        fun fromState(
            state: HiddenApiSupport.MainDisplayFocusAndImeState?,
            display0TaskId: Int? = null,
            display0Package: String? = null,
            available: Boolean = state?.hasAnySignal == true ||
                display0TaskId != null ||
                !display0Package.isNullOrBlank(),
        ): MainDisplayFocusAndImeReport = MainDisplayFocusAndImeReport(
            available = available,
            focusedDisplayId = state?.focusedDisplayId,
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            focusedRootTaskId = state?.focusedRootTaskId,
            focusedRootTaskDisplayId = state?.focusedRootTaskDisplayId,
            focusedRootTaskPackage = state?.focusedRootTaskPackage,
            focusedWindowPackage = state?.focusedWindowPackage,
            imeDisplayId = state?.ime?.imeDisplayId,
            imeFocusedWindowPackage = state?.ime?.imeFocusedWindowPackage,
            imeFocusedWindowPresent = state?.ime?.imeFocusedWindowPresent,
            imeBoundToMethod = state?.ime?.imeBoundToMethod,
            imeInputShown = state?.ime?.imeInputShown,
            imeShowRequested = state?.ime?.imeShowRequested,
        )
    }
}

@Serializable
data class ImeBindingRecoveryReport(
    @SerialName("virtual_display_id") val virtualDisplayId: Int,
    val attempted: Boolean = false,
    val recovered: Boolean = false,
    val degraded: Boolean = false,
    @SerialName("trigger_reason") val triggerReason: String? = null,
    @SerialName("regular_restore_attempted") val regularRestoreAttempted: Boolean = false,
    @SerialName("regular_restore_succeeded") val regularRestoreSucceeded: Boolean = false,
    @SerialName("regular_restore_api") val regularRestoreApi: String? = null,
    @SerialName("regular_restore_error") val regularRestoreError: String? = null,
    @SerialName("regular_restore_attempts") val regularRestoreAttempts: List<HiddenApiSupport.FocusRestoreAttempt> = emptyList(),
    @SerialName("bounce_triggered") val bounceTriggered: Boolean = false,
    @SerialName("bounce_trigger_reason") val bounceTriggerReason: String? = null,
    @SerialName("bounce_succeeded") val bounceSucceeded: Boolean = false,
    @SerialName("bounce_strategy") val bounceStrategy: String? = null,
    @SerialName("bounce_error") val bounceError: String? = null,
    @SerialName("bounce_attempts") val bounceAttempts: List<HiddenApiSupport.FocusBounceAttempt> = emptyList(),
    @SerialName("skipped_reason") val skippedReason: String? = null,
    @SerialName("ime_input_shown_preserved") val imeInputShownPreserved: Boolean? = null,
    @SerialName("ime_input_shown_after") val imeInputShownAfter: Boolean? = null,
    @SerialName("overlay_type") val overlayType: String? = null,
    @SerialName("overlay_triggered") val overlayTriggered: Boolean? = null,
    @SerialName("overlay_added") val overlayAdded: Boolean? = null,
    @SerialName("overlay_window_focused") val overlayWindowFocused: Boolean? = null,
    @SerialName("overlay_removed") val overlayRemoved: Boolean? = null,
    @SerialName("overlay_dwell_ms") val overlayDwellMs: Long? = null,
    @SerialName("overlay_error") val overlayError: String? = null,
    @SerialName("state_before") val stateBefore: MainDisplayFocusAndImeReport? = null,
    @SerialName("state_after") val stateAfter: MainDisplayFocusAndImeReport? = null,
)

@Serializable
data class VirtualDisplayDestroyTaskReport(
    @SerialName("task_id") val taskId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    val action: String,
    val reason: String,
    @SerialName("kept_on_destroy") val keptOnDestroy: Boolean = false,
    @SerialName("remove_attempted") val removeAttempted: Boolean = false,
    @SerialName("remove_succeeded") val removeSucceeded: Boolean? = null,
    @SerialName("remove_api") val removeApi: String? = null,
    @SerialName("remove_error") val removeError: String? = null,
)

@Serializable
data class VirtualDisplayDestroyResult(
    @SerialName("display_id") val displayId: Int,
    val destroyed: Boolean,
    @SerialName("migration_attempted") val migrationAttempted: Boolean = false,
    @SerialName("migrated_task_ids") val migratedTaskIds: List<Int> = emptyList(),
    @SerialName("failed_task_ids") val failedTaskIds: List<Int> = emptyList(),
    @SerialName("migration_degraded") val migrationDegraded: Boolean = false,
    @SerialName("migration_api") val migrationApi: String? = null,
    @SerialName("migration_error") val migrationError: String? = null,
    @SerialName("display0_foreground_restored") val display0ForegroundRestored: Boolean = false,
    @SerialName("migrate_policy") val migratePolicy: String = MuseShizukuServiceCore.MIGRATE_POLICY_AUTO,
    @SerialName("migrated_tasks") val migratedTasks: List<VirtualDisplayDestroyTaskReport> = emptyList(),
    @SerialName("destroyed_tasks") val destroyedTasks: List<VirtualDisplayDestroyTaskReport> = emptyList(),
    @SerialName("skipped_tasks") val skippedTasks: List<VirtualDisplayDestroyTaskReport> = emptyList(),
    @SerialName("display0_foreground_verified") val display0ForegroundVerified: Boolean? = null,
    @SerialName("display0_foreground_target_task_id") val display0ForegroundTargetTaskId: Int? = null,
    @SerialName("display0_foreground_actual_task_id") val display0ForegroundActualTaskId: Int? = null,
    @SerialName("display0_focus_restored") val display0FocusRestored: Boolean = false,
    @SerialName("display0_focus_recheck_drifted") val display0FocusRecheckDrifted: Boolean = false,
    @SerialName("focused_display_id_before") val focusedDisplayIdBefore: Int? = null,
    @SerialName("focused_display_id_after") val focusedDisplayIdAfter: Int? = null,
    @SerialName("display0_package_before") val display0PackageBefore: String? = null,
    @SerialName("display0_package_after") val display0PackageAfter: String? = null,
    @SerialName("ime_display_id_before") val imeDisplayIdBefore: Int? = null,
    @SerialName("ime_display_id_after") val imeDisplayIdAfter: Int? = null,
    @SerialName("ime_focused_window_package_before") val imeFocusedWindowPackageBefore: String? = null,
    @SerialName("ime_focused_window_package_after") val imeFocusedWindowPackageAfter: String? = null,
    @SerialName("ime_bound_to_method_before") val imeBoundToMethodBefore: Boolean? = null,
    @SerialName("ime_bound_to_method_after") val imeBoundToMethodAfter: Boolean? = null,
    @SerialName("ime_input_shown_before") val imeInputShownBefore: Boolean? = null,
    @SerialName("ime_input_shown_after") val imeInputShownAfter: Boolean? = null,
)

interface VirtualDisplayHandle {
    val displayId: Int
    val imePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome?
        get() = null
    fun captureFrame(maxWidth: Int, quality: Int): ByteArray? = null
    fun release()
}

interface VirtualDisplayBackend {
    fun processUid(): Int
    fun fakePackageName(): String
    fun uptimeMillis(): Long = SystemClock.uptimeMillis()
    fun sleepMs(durationMs: Long) {
        if (durationMs > 0L) {
            Thread.sleep(durationMs)
        }
    }

    fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
    ): VirtualDisplayHandle

    fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
        imePolicy: Int,
    ): VirtualDisplayHandle = createVirtualDisplay(name, width, height, densityDpi, flags)

    fun displayExists(displayId: Int): Boolean
    fun getDisplay0ForegroundPackage(): String?
    fun getDisplay0ForegroundTask(): HiddenApiSupport.DisplayTaskRecord? = null
    fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow?
    fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord>
    fun moveTaskToFront(taskId: Int, displayId: Int): Boolean
    fun moveTaskToFrontWithDiagnostics(
        taskId: Int,
        displayId: Int,
        launchBehind: Boolean = false,
    ): HiddenApiSupport.MoveTaskToFrontOutcome =
        HiddenApiSupport.MoveTaskToFrontOutcome(
            moved = moveTaskToFront(taskId, displayId),
            api = "moveTaskToFront",
            launchBehindRequested = launchBehind,
            launchBehindApplied = false,
        )

    fun getDisplayPowerState(displayId: Int): HiddenApiSupport.DisplayPowerState =
        HiddenApiSupport.DisplayPowerState(
            deviceInteractive = true,
            displayState = HiddenApiSupport.DISPLAY_STATE_ON,
        )

    fun wakeVirtualDisplay(displayId: Int, uptimeMs: Long): HiddenApiSupport.PerDisplayWakeOutcome =
        HiddenApiSupport.PerDisplayWakeOutcome(
            woken = false,
            degraded = true,
            api = null,
            reason = "not_implemented",
        )

    fun moveTaskToDisplayBackground(
        taskId: Int,
        targetDisplayId: Int = HiddenApiSupport.DEFAULT_DISPLAY_ID,
    ): HiddenApiSupport.MoveTaskToDisplayOutcome =
        HiddenApiSupport.MoveTaskToDisplayOutcome(
            moved = false,
            placedInBackground = false,
            error = "not_implemented",
        )

    fun restoreDisplay0ForegroundTask(taskId: Int): Boolean = false
    fun restoreMainDisplayFocus(
        display0TaskId: Int?,
        display0Package: String?,
    ): HiddenApiSupport.FocusRestoreOutcome =
        HiddenApiSupport.FocusRestoreOutcome(
            attempted = true,
            restored = false,
            degraded = true,
            error = "not_implemented",
            display0TaskIdBefore = display0TaskId,
            display0PackageBefore = display0Package,
        )

    fun restoreMainDisplayFocusWithBaseline(
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
    ): HiddenApiSupport.FocusRestoreOutcome = restoreMainDisplayFocus(display0TaskId, display0Package)

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
        allowFocusBounce: Boolean = true,
    ): HiddenApiSupport.ImeBindingRecoveryOutcome =
        recoverMainDisplayImeBinding(
            virtualDisplayId = virtualDisplayId,
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            baselineState = baselineState,
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = false,
        )

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean,
    ): HiddenApiSupport.ImeBindingRecoveryOutcome {
        val stateBefore = getMainDisplayFocusAndImeState()
        val regular = restoreMainDisplayFocusWithBaseline(display0TaskId, display0Package, baselineState)
        val stateAfter = getMainDisplayFocusAndImeState()
        return HiddenApiSupport.ImeBindingRecoveryOutcome(
            virtualDisplayId = virtualDisplayId,
            attempted = regular.attempted,
            recovered = regular.restored && regular.imeConnectionHealthyAfter != false,
            degraded = !regular.restored,
            regularRestoreAttempted = regular.attempted,
            regularRestoreSucceeded = regular.restored,
            regularRestoreOutcome = regular,
            bounceTriggered = false,
            stateBefore = stateBefore,
            stateAfter = stateAfter,
        )
    }

    fun getFocusedDisplayId(): Int? = null
    fun getMainDisplayFocusAndImeState(): HiddenApiSupport.MainDisplayFocusAndImeState? =
        getFocusedDisplayId()?.let { HiddenApiSupport.MainDisplayFocusAndImeState(focusedDisplayId = it) }
    fun removeTask(taskId: Int): HiddenApiSupport.RemoveTaskOutcome =
        HiddenApiSupport.RemoveTaskOutcome(
            removed = false,
            error = "not_implemented",
        )
    fun launchApp(packageName: String, activityName: String?, displayId: Int): Int
    fun launchAppWithDiagnostics(
        packageName: String,
        activityName: String?,
        displayId: Int,
        launchBehind: Boolean = false,
    ): HiddenApiSupport.LaunchAppOutcome =
        HiddenApiSupport.LaunchAppOutcome(
            startResult = launchApp(packageName, activityName, displayId),
            launchApi = "launchApp",
            intentFlags = Intent.FLAG_ACTIVITY_NEW_TASK,
            launchBehindRequested = launchBehind,
            launchBehindApplied = false,
        )
    fun injectMotionEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        x: Float,
        y: Float,
    ): Boolean

    fun injectKeyEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        keyCode: Int,
    ): Boolean

    fun queryAppOps(packageName: String?, hours: Int): String

    fun queryBatteryStats(packageName: String?, topN: Int): String =
        BatteryStatsDumpParser.parseToJson(
            dumpOutput = "",
            packageFilter = packageName,
            topN = topN,
            source = "unavailable",
        )

    fun shutdown()
}

/**
 * 纯 JVM 可测试的像素缓冲区 rowStride 裁剪与等比缩放计算工具。
 */
internal object FrameBufferProcessor {
    fun stripRowStridePadding(
        buffer: ByteBuffer,
        width: Int,
        height: Int,
        pixelStride: Int,
        rowStride: Int,
    ): ByteArray {
        require(width > 0 && height > 0) { "图像宽高必须大于 0: ${width}x$height" }
        require(pixelStride > 0) { "pixelStride 必须大于 0: $pixelStride" }
        val tightRowBytes = width * pixelStride
        require(rowStride >= tightRowBytes) {
            "rowStride ($rowStride) 小于行有效字节数 ($tightRowBytes)"
        }

        val dup = buffer.duplicate()
        dup.position(0)
        val requiredBytes = (height - 1) * rowStride + tightRowBytes
        require(dup.remaining() >= requiredBytes) {
            "图像缓冲区字节不足: remaining=${dup.remaining()}, required=$requiredBytes"
        }

        val output = ByteArray(height * tightRowBytes)
        if (rowStride == tightRowBytes) {
            dup.get(output, 0, output.size)
            return output
        }

        val rowScratch = ByteArray(tightRowBytes)
        for (row in 0 until height) {
            dup.position(row * rowStride)
            dup.get(rowScratch, 0, tightRowBytes)
            System.arraycopy(rowScratch, 0, output, row * tightRowBytes, tightRowBytes)
        }
        return output
    }

    fun computeScaledSize(width: Int, height: Int, maxWidth: Int): Pair<Int, Int> {
        if (maxWidth <= 0 || width <= maxWidth) {
            return width to height
        }
        val targetWidth = maxWidth
        val targetHeight = maxOf(1, ((height.toLong() * targetWidth) / width).toInt())
        return targetWidth to targetHeight
    }
}

internal class AndroidVirtualDisplayHandle(
    override val displayId: Int,
    private val virtualDisplay: VirtualDisplay,
    private val imageReader: ImageReader,
    override val imePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome? = null,
) : VirtualDisplayHandle {

    private val released = java.util.concurrent.atomic.AtomicBoolean(false)
    private val imageLock = Any()
    private var retainedImage: Image? = null

    fun onImageAvailable(reader: ImageReader) {
        synchronized(imageLock) {
            if (released.get()) return
            val fresh = runCatching { reader.acquireLatestImage() }.getOrNull() ?: return
            runCatching { retainedImage?.close() }
            retainedImage = fresh
        }
    }

    override fun captureFrame(maxWidth: Int, quality: Int): ByteArray? {
        val rawWidth: Int
        val rawHeight: Int
        val tightBytes: ByteArray
        synchronized(imageLock) {
            if (released.get()) return null
            val fresh = runCatching { imageReader.acquireLatestImage() }.getOrNull()
            if (fresh != null) {
                runCatching { retainedImage?.close() }
                retainedImage = fresh
            }
            val image = retainedImage ?: return null
            rawWidth = image.width
            rawHeight = image.height
            val plane = image.planes.firstOrNull() ?: return null
            tightBytes = FrameBufferProcessor.stripRowStridePadding(
                buffer = plane.buffer,
                width = rawWidth,
                height = rawHeight,
                pixelStride = plane.pixelStride,
                rowStride = plane.rowStride,
            )
        }

        val rawBitmap = Bitmap.createBitmap(rawWidth, rawHeight, Bitmap.Config.ARGB_8888)
        var finalBitmap: Bitmap = rawBitmap
        try {
            rawBitmap.copyPixelsFromBuffer(ByteBuffer.wrap(tightBytes))
            val (targetWidth, targetHeight) = FrameBufferProcessor.computeScaledSize(rawWidth, rawHeight, maxWidth)
            if (targetWidth != rawWidth || targetHeight != rawHeight) {
                finalBitmap = Bitmap.createScaledBitmap(rawBitmap, targetWidth, targetHeight, true)
            }
            val out = ByteArrayOutputStream()
            val ok = finalBitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)
            return if (ok) out.toByteArray() else null
        } finally {
            if (finalBitmap !== rawBitmap) {
                runCatching { finalBitmap.recycle() }
            }
            runCatching { rawBitmap.recycle() }
        }
    }

    override fun release() {
        if (!released.compareAndSet(false, true)) return
        runCatching { imageReader.setOnImageAvailableListener(null, null) }
        synchronized(imageLock) {
            runCatching { retainedImage?.close() }
            retainedImage = null
        }
        runCatching { virtualDisplay.surface = null }
        runCatching { virtualDisplay.release() }
        runCatching { imageReader.close() }
    }
}

internal class AndroidVirtualDisplayBackend(
    private val rawBaseContext: Context?,
) : VirtualDisplayBackend {

    private val fakeContext = FakeContext(rawBaseContext)
    private val appOpsReader = AndroidAppOpsReader(fakeContext)
    private val batteryStatsReader = AndroidBatteryStatsReader(fakeContext)
    private val handlerLock = Any()

    @Volatile
    private var readerThread: HandlerThread? = null

    @Volatile
    private var readerHandler: Handler? = null

    override fun processUid(): Int = Process.myUid()

    override fun fakePackageName(): String = fakeContext.packageName

    override fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
    ): VirtualDisplayHandle = createVirtualDisplay(
        name = name,
        width = width,
        height = height,
        densityDpi = densityDpi,
        flags = flags,
        imePolicy = HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY,
    )

    override fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
        imePolicy: Int,
    ): VirtualDisplayHandle {
        HiddenApiSupport.ensureExempted()
        val myUid = FakeContext.resolveProcessUid { Process.myUid() }
        var downgradeError: String? = null

        // Issue #1: root(uid=0) 模式下借鉴 Droidance (Apache-2.0) 在独立 app_process 中主动降级为
        // uid/gid=2000 (com.android.shell) 仅负责建屏/读帧/释放；主特权进程保持 root 不变。
        // 已是 uid=2000 时跳过此分支，完全走原有直连路径。
        if (ShellDisplayHelperProtocol.shouldUseShellDowngradeHelper(myUid)) {
            val apkPath = ShellDisplayHelperLauncher.resolveOwnApkPath(rawBaseContext)
            if (apkPath.isNullOrBlank()) {
                downgradeError = "apk_path_unavailable"
                runCatching {
                    android.util.Log.w("MuseShizukuVD", "ShellDisplayHelper skipped: $downgradeError")
                }
            } else {
                when (
                    val launchResult = ShellDisplayHelperLauncher.launch(
                        apkPath = apkPath,
                        name = name,
                        width = width,
                        height = height,
                        densityDpi = densityDpi,
                        flags = flags,
                        imePolicy = imePolicy,
                    )
                ) {
                    is ShellDisplayHelperLauncher.LaunchResult.Success -> return launchResult.handle
                    is ShellDisplayHelperLauncher.LaunchResult.Failure -> {
                        downgradeError = launchResult.reason
                        runCatching {
                            android.util.Log.w(
                                "MuseShizukuVD",
                                "ShellDisplayHelper downgrade failed, falling back to direct createVirtualDisplay: $downgradeError",
                            )
                        }
                    }
                }
            }
        }

        return createVirtualDisplayDirect(
            name = name,
            width = width,
            height = height,
            densityDpi = densityDpi,
            flags = flags,
            imePolicy = imePolicy,
            myUid = myUid,
            downgradeError = downgradeError,
        )
    }

    private fun buildCreateDiagnostics(
        myUid: Int,
        downgradeError: String?,
    ): String {
        val shizukuUid = runCatching { rikka.shizuku.Shizuku.getUid() }.getOrNull()
        val pm = runCatching {
            rawBaseContext?.packageManager
                ?: HiddenApiSupport.resolveSystemContext()?.packageManager
        }.getOrNull()
        var pkgErr: String? = null
        val pkgsForUid0 = if (pm == null) {
            pkgErr = "pm_null"
            null
        } else {
            try {
                pm.getPackagesForUid(0)?.toList()
            } catch (t: Throwable) {
                pkgErr = "${t.javaClass.simpleName}:${t.message ?: "unknown"}"
                null
            }
        }
        return ShellIdentityDiagnostics.formatDiagnosticSuffix(
            processUid = myUid,
            shizukuUid = shizukuUid,
            packageName = fakeContext.packageName,
            packagesForUid0 = pkgsForUid0,
            packagesForUid0Error = pkgErr,
            downgradeError = downgradeError,
        )
    }

    private fun createVirtualDisplayDirect(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
        imePolicy: Int,
        myUid: Int,
        downgradeError: String?,
    ): VirtualDisplayHandle {
        val handler = getOrCreateReaderHandler()
        val imageReader = ImageReader.newInstance(
            width,
            height,
            PixelFormat.RGBA_8888,
            IMAGE_READER_MAX_IMAGES,
        )

        val displayManager = fakeContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
        if (displayManager == null) {
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 无法通过 FakeContext 获取 DisplayManager $diag")
        }

        val virtualDisplay = try {
            displayManager.createVirtualDisplay(
                name,
                width,
                height,
                densityDpi,
                imageReader.surface,
                flags,
            )
        } catch (t: Throwable) {
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            if (t is SecurityException) {
                throw SecurityException("${t.message ?: "SecurityException"} $diag", t)
            }
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: ${t.javaClass.simpleName}: ${t.message ?: "unknown"} $diag",
                t,
            )
        }

        if (virtualDisplay == null) {
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: DisplayManager.createVirtualDisplay 返回 null $diag")
        }

        val displayId = virtualDisplay.display?.displayId ?: -1
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { virtualDisplay.surface = null }
            runCatching { virtualDisplay.release() }
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 创建虚拟屏返回无效 displayId=$displayId $diag")
        }

        // 按可配置策略设置虚拟屏 IME policy（v0.4.24 起默认 DISPLAY_IME_POLICY_LOCAL(0) 隔离主屏 IME 上下文，可回退 HIDE(2)）；
        // 仅在 ROM 明确拒绝首选策略时降级尝试备选策略，并将结果/失败/异常写入诊断结构与 logcat（不静默吞掉）。
        val imeOutcome = HiddenApiSupport.setDisplayImePolicyForVirtualDisplay(
            displayId = displayId,
            preferredPolicy = imePolicy,
        )
        runCatching {
            val tag = "MuseShizukuVD"
            if (imeOutcome.applied && !imeOutcome.degraded) {
                android.util.Log.i(tag, "setDisplayImePolicy ok: displayId=$displayId, policy=${imeOutcome.policy}(${imeOutcome.policyName}), api=${imeOutcome.api}")
            } else {
                android.util.Log.w(tag, "setDisplayImePolicy degraded/failed: displayId=$displayId, applied=${imeOutcome.applied}, policy=${imeOutcome.policy}, error=${imeOutcome.error}")
            }
        }

        val handle = AndroidVirtualDisplayHandle(
            displayId = displayId,
            virtualDisplay = virtualDisplay,
            imageReader = imageReader,
            imePolicyOutcome = imeOutcome,
        )
        // 持续消费并仅保留最新 1 帧，避免缓冲区阻塞的同时确保静态屏幕也可截图
        imageReader.setOnImageAvailableListener({ reader ->
            handle.onImageAvailable(reader)
        }, handler)
        return handle
    }

    override fun displayExists(displayId: Int): Boolean {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) return false
        return runCatching {
            val dm = fakeContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            dm?.getDisplay(displayId) != null
        }.getOrDefault(false)
    }

    override fun getDisplay0ForegroundPackage(): String? {
        return HiddenApiSupport.getDisplay0ForegroundPackage()
    }

    override fun getDisplay0ForegroundTask(): HiddenApiSupport.DisplayTaskRecord? {
        return HiddenApiSupport.getDisplay0ForegroundTask()
    }

    override fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow? {
        return HiddenApiSupport.getDisplayForegroundWindow(displayId)
    }

    override fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord> {
        return HiddenApiSupport.listTasksForDisplay(displayId)
    }

    override fun moveTaskToFront(taskId: Int, displayId: Int): Boolean {
        return HiddenApiSupport.moveTaskToFront(taskId, displayId)
    }

    override fun moveTaskToFrontWithDiagnostics(
        taskId: Int,
        displayId: Int,
        launchBehind: Boolean,
    ): HiddenApiSupport.MoveTaskToFrontOutcome {
        return HiddenApiSupport.moveTaskToFrontWithOptions(taskId, displayId, launchBehind = launchBehind)
    }

    override fun getDisplayPowerState(displayId: Int): HiddenApiSupport.DisplayPowerState {
        return HiddenApiSupport.getDisplayPowerState(fakeContext, displayId)
    }

    override fun wakeVirtualDisplay(displayId: Int, uptimeMs: Long): HiddenApiSupport.PerDisplayWakeOutcome {
        return HiddenApiSupport.wakeUpVirtualDisplay(fakeContext, displayId, uptimeMs)
    }

    override fun moveTaskToDisplayBackground(
        taskId: Int,
        targetDisplayId: Int,
    ): HiddenApiSupport.MoveTaskToDisplayOutcome {
        return HiddenApiSupport.moveTaskToDisplayBackground(taskId, targetDisplayId)
    }

    override fun restoreDisplay0ForegroundTask(taskId: Int): Boolean {
        return HiddenApiSupport.restoreDisplay0ForegroundTask(taskId)
    }

    override fun restoreMainDisplayFocus(
        display0TaskId: Int?,
        display0Package: String?,
    ): HiddenApiSupport.FocusRestoreOutcome {
        return HiddenApiSupport.restoreMainDisplayFocus(display0TaskId, display0Package)
    }

    override fun restoreMainDisplayFocusWithBaseline(
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState?,
    ): HiddenApiSupport.FocusRestoreOutcome {
        return HiddenApiSupport.restoreMainDisplayFocus(
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            baselineState = baselineState,
        )
    }

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState?,
        allowFocusBounce: Boolean,
        bounceOnImeInputHidden: Boolean,
    ): HiddenApiSupport.ImeBindingRecoveryOutcome {
        return HiddenApiSupport.recoverMainDisplayImeBinding(
            virtualDisplayId = virtualDisplayId,
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            baselineState = baselineState,
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = bounceOnImeInputHidden,
        )
    }

    override fun getFocusedDisplayId(): Int? {
        return HiddenApiSupport.getFocusedDisplayId()
    }

    override fun getMainDisplayFocusAndImeState(): HiddenApiSupport.MainDisplayFocusAndImeState {
        return HiddenApiSupport.getMainDisplayFocusAndImeState()
    }

    override fun removeTask(taskId: Int): HiddenApiSupport.RemoveTaskOutcome {
        return HiddenApiSupport.removeTask(taskId)
    }

    override fun injectMotionEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        x: Float,
        y: Float,
    ): Boolean {
        return HiddenApiSupport.injectMotionEvent(displayId, action, downTimeMs, eventTimeMs, x, y)
    }

    override fun injectKeyEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        keyCode: Int,
    ): Boolean {
        return HiddenApiSupport.injectKeyEvent(displayId, action, downTimeMs, eventTimeMs, keyCode)
    }

    override fun queryAppOps(packageName: String?, hours: Int): String {
        return appOpsReader.queryAppOps(packageName, hours)
    }

    override fun queryBatteryStats(packageName: String?, topN: Int): String {
        return batteryStatsReader.queryBatteryStats(packageName, topN)
    }

    override fun launchApp(packageName: String, activityName: String?, displayId: Int): Int {
        return launchAppWithDiagnostics(packageName, activityName, displayId, launchBehind = false).startResult
    }

    override fun launchAppWithDiagnostics(
        packageName: String,
        activityName: String?,
        displayId: Int,
        launchBehind: Boolean,
    ): HiddenApiSupport.LaunchAppOutcome {
        val intent = if (!activityName.isNullOrBlank()) {
            val resolvedClass = if (activityName.startsWith(".")) {
                packageName + activityName
            } else {
                activityName
            }
            Intent(Intent.ACTION_MAIN).apply {
                addCategory(Intent.CATEGORY_LAUNCHER)
                component = ComponentName(packageName, resolvedClass)
            }
        } else {
            val pm = fakeContext.packageManager
            pm.getLaunchIntentForPackage(packageName)
                ?: throw IllegalStateException("${ErrorCodes.ERR_APP_NOT_FOUND}: 未找到应用启动入口: $packageName")
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (launchBehind) {
            // FLAG_ACTIVITY_NO_USER_ACTION 防止主屏前台 Activity 收到伪造的 onUserLeaveHint()；
            // FLAG_ACTIVITY_NO_ANIMATION 减少虚拟屏启动过渡动画对窗口状态切换的扰动。
            intent.addFlags(Intent.FLAG_ACTIVITY_NO_USER_ACTION or Intent.FLAG_ACTIVITY_NO_ANIMATION)
        }
        val intentFlags = intent.flags

        var behindApplied = false
        var behindApi: String? = null
        var behindFallback = false
        var behindError: String? = null

        val primaryOptions = if (launchBehind) {
            try {
                @Suppress("DEPRECATION")
                val opts = ActivityOptions.makeTaskLaunchBehind().apply {
                    setLaunchDisplayId(displayId)
                }
                behindApplied = true
                behindApi = "ActivityOptions.makeTaskLaunchBehind+setLaunchDisplayId"
                opts
            } catch (t: Throwable) {
                behindFallback = true
                behindError = "makeTaskLaunchBehind_failed:${t.javaClass.simpleName}:${t.message ?: "unknown"}"
                ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }
            }
        } else {
            ActivityOptions.makeBasic().apply {
                setLaunchDisplayId(displayId)
            }
        }

        return try {
            val (startRes, api) = HiddenApiSupport.startActivityAsShellWithApi(
                intent = intent,
                optionsBundle = primaryOptions.toBundle(),
                callingPackageName = fakeContext.packageName,
            )
            if (launchBehind && behindApplied && startRes < 0) {
                val fallbackOpts = ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }
                val (fbRes, fbApi) = HiddenApiSupport.startActivityAsShellWithApi(
                    intent = intent,
                    optionsBundle = fallbackOpts.toBundle(),
                    callingPackageName = fakeContext.packageName,
                )
                HiddenApiSupport.LaunchAppOutcome(
                    startResult = fbRes,
                    launchApi = fbApi,
                    intentFlags = intentFlags,
                    launchBehindRequested = true,
                    launchBehindApplied = false,
                    launchBehindApi = behindApi,
                    launchBehindFallback = true,
                    launchBehindError = "startResult_negative($startRes)_fallback_basic",
                )
            } else {
                HiddenApiSupport.LaunchAppOutcome(
                    startResult = startRes,
                    launchApi = api,
                    intentFlags = intentFlags,
                    launchBehindRequested = launchBehind,
                    launchBehindApplied = behindApplied,
                    launchBehindApi = behindApi,
                    launchBehindFallback = behindFallback,
                    launchBehindError = behindError,
                )
            }
        } catch (t: Throwable) {
            if (launchBehind && behindApplied) {
                val fallbackOpts = ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }
                val (fbRes, fbApi) = HiddenApiSupport.startActivityAsShellWithApi(
                    intent = intent,
                    optionsBundle = fallbackOpts.toBundle(),
                    callingPackageName = fakeContext.packageName,
                )
                HiddenApiSupport.LaunchAppOutcome(
                    startResult = fbRes,
                    launchApi = fbApi,
                    intentFlags = intentFlags,
                    launchBehindRequested = true,
                    launchBehindApplied = false,
                    launchBehindApi = behindApi,
                    launchBehindFallback = true,
                    launchBehindError = "launch_behind_exception(${t.javaClass.simpleName}:${t.message ?: "unknown"})_fallback_basic",
                )
            } else {
                throw t
            }
        }
    }

    override fun shutdown() {
        synchronized(handlerLock) {
            readerHandler = null
            readerThread?.quitSafely()
            readerThread = null
        }
    }

    private fun getOrCreateReaderHandler(): Handler {
        readerHandler?.let { return it }
        return synchronized(handlerLock) {
            readerHandler ?: run {
                val thread = HandlerThread("muse-vd-image-reader").apply { start() }
                val handler = Handler(thread.looper)
                readerThread = thread
                readerHandler = handler
                handler
            }
        }
    }

    companion object {
        private const val IMAGE_READER_MAX_IMAGES = 4
    }
}

/**
 * 与 Binder Stub 解耦的核心服务逻辑层，便于在纯 JVM 单元测试中直接验证虚拟屏生命周期、
 * 黑名单拦截、Display0 前台冲突检查与资源释放逻辑。
 */
internal class MuseShizukuServiceCore(
    private val backend: VirtualDisplayBackend,
    private val virtualDisplayFlagsProvider: () -> Int = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
    private val virtualDisplayFlagsForOwnFocusProvider: ((Boolean) -> Int)? = null,
) {
    private var packageAliasesByPackage: Map<String, Set<String>> = DEFAULT_PACKAGE_ALIAS_LOOKUP

    constructor(
        backend: VirtualDisplayBackend,
        packageAliasGroups: List<Set<String>>,
        virtualDisplayFlagsProvider: () -> Int = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
        virtualDisplayFlagsForOwnFocusProvider: ((Boolean) -> Int)? = null,
    ) : this(backend, virtualDisplayFlagsProvider, virtualDisplayFlagsForOwnFocusProvider) {
        packageAliasesByPackage = buildPackageAliasLookup(packageAliasGroups)
    }

    internal fun isSameApplicationPackage(
        requestedPackage: String?,
        candidatePackage: String?,
    ): Boolean = isSameApplicationPackage(
        requestedPackage = requestedPackage,
        candidatePackage = candidatePackage,
        aliasLookup = packageAliasesByPackage,
    )

    private class DisplayTaskRetentionState {
        val keptTaskIds = LinkedHashSet<Int>()
        val tempTaskIds = LinkedHashSet<Int>()
        val packagePolicies = LinkedHashMap<String, Boolean>()

        fun snapshot(): DisplayTaskRetentionSnapshot = DisplayTaskRetentionSnapshot(
            keptTaskIds = keptTaskIds.toSet(),
            tempTaskIds = tempTaskIds.toSet(),
            packagePolicies = packagePolicies.toMap(),
        )
    }

    private data class DisplayTaskRetentionSnapshot(
        val keptTaskIds: Set<Int> = emptySet(),
        val tempTaskIds: Set<Int> = emptySet(),
        val packagePolicies: Map<String, Boolean> = emptyMap(),
    )

    private data class TaskDestroyDecision(
        val shouldMigrate: Boolean,
        val keptOnDestroy: Boolean,
        val reason: String,
    )

    private val sessionLock = Any()
    private val sessions = LinkedHashMap<Int, VirtualDisplayHandle>()
    private val retentionStates = LinkedHashMap<Int, DisplayTaskRetentionState>()
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun releaseAllResources() {
        val toRelease = synchronized(sessionLock) {
            val copy = sessions.values.toList()
            sessions.clear()
            retentionStates.clear()
            copy
        }
        for (handle in toRelease) {
            runCatching { handle.release() }
        }
        runCatching { backend.shutdown() }
    }

    fun activeDisplayIds(): Set<Int> {
        return synchronized(sessionLock) {
            sessions.keys.toSet()
        }
    }

    fun ping(): String {
        HiddenApiSupport.ensureExempted()
        val count = synchronized(sessionLock) { sessions.size }
        return "pong:uid=${backend.processUid()},pkg=${backend.fakePackageName()},displays=$count"
    }

    fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int {
        return createVirtualDisplayWithReportInternal(name, width, height, densityDpi).displayId
    }

    fun createVirtualDisplayWithReport(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean = true,
        imePolicyMode: String? = DEFAULT_IME_POLICY_MODE,
    ): String {
        return json.encodeToString(
            createVirtualDisplayWithReportInternal(
                name = name,
                width = width,
                height = height,
                densityDpi = densityDpi,
                ownFocus = ownFocus,
                imePolicyMode = imePolicyMode,
            ),
        )
    }

    internal fun createVirtualDisplayWithReportInternal(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean = true,
        imePolicyMode: String? = DEFAULT_IME_POLICY_MODE,
    ): VirtualDisplayCreateResult {
        if (width < 0 || height < 0 || densityDpi < 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: createVirtualDisplay 尺寸与 DPI 不可为负数")
        }
        val normalizedImePolicyMode = HiddenApiSupport.normalizeImePolicyMode(imePolicyMode)
            ?: throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: ime_policy 非法: $imePolicyMode")
        val requestedImePolicy = HiddenApiSupport.imePolicyValueForMode(normalizedImePolicyMode)
        val safeName = name?.trim()?.takeIf { it.isNotEmpty() } ?: MuseShizukuUserService.DEFAULT_VIRTUAL_DISPLAY_NAME
        val targetWidth = if (width == 0) HiddenApiSupport.DEFAULT_VD_WIDTH else width
        val targetHeight = if (height == 0) HiddenApiSupport.DEFAULT_VD_HEIGHT else height
        val targetDpi = if (densityDpi == 0) HiddenApiSupport.DEFAULT_VD_DPI else densityDpi
        val flags = virtualDisplayFlagsForOwnFocusProvider?.invoke(ownFocus) ?: run {
            val baseFlags = virtualDisplayFlagsProvider()
            if (ownFocus) baseFlags else (baseFlags and HiddenApiSupport.FLAG_OWN_FOCUS.inv())
        }

        val handle = backend.createVirtualDisplay(
            name = safeName,
            width = targetWidth,
            height = targetHeight,
            densityDpi = targetDpi,
            flags = flags,
            imePolicy = requestedImePolicy,
        )
        if (handle.displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { handle.release() }
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 创建虚拟屏返回无效 displayId=${handle.displayId}")
        }

        synchronized(sessionLock) {
            sessions[handle.displayId] = handle
            retentionStates[handle.displayId] = DisplayTaskRetentionState()
        }
        val imeOutcome = handle.imePolicyOutcome
        return VirtualDisplayCreateResult(
            displayId = handle.displayId,
            ownFocus = ownFocus,
            flags = flags,
            flagsHex = "0x${flags.toUInt().toString(16)}",
            imePolicyApplied = imeOutcome?.applied ?: false,
            imePolicy = imeOutcome?.policy,
            imePolicyName = imeOutcome?.policyName,
            imePolicyRequested = imeOutcome?.requestedPolicyName ?: HiddenApiSupport.imePolicyNameForValue(requestedImePolicy),
            imePolicyDegraded = imeOutcome?.degraded ?: false,
            imePolicyFallbackApplied = imeOutcome?.fallbackApplied ?: false,
            imePolicyApi = imeOutcome?.api,
            imePolicyError = imeOutcome?.error,
        )
    }

    fun destroyVirtualDisplay(displayId: Int): Boolean {
        return destroyVirtualDisplayWithMigrationInternal(displayId, migrateTasks = null).destroyed
    }

    fun destroyVirtualDisplayWithMigration(displayId: Int, migrateTasks: Boolean? = null): String {
        return json.encodeToString(destroyVirtualDisplayWithMigrationInternal(displayId, migrateTasks))
    }

    /**
     * 销毁虚拟屏并根据任务保留策略处理任务：
     * - 默认（migrateTasks=null）：仅回迁显式标记 keep_task_on_destroy=true 的保留长任务（如 Gemini 深度研究），
     *   临时任务与未标记任务不回迁主屏（保护主屏体验与输入法/焦点不被未知任务打扰），尝试 removeTask 清理后随 release 销毁；
     * - migrateTasks=true：回迁虚拟屏上全部任务；
     * - migrateTasks=false：全部不回迁，尝试 removeTask 清理后随 release 销毁；
     * - 时序：若迁移导致 Display0 前台被临时顶起，必须在 handle.release() 完成之后再恢复并校验 Display0 原前台，避免 release 二次破坏焦点。
     */
    internal fun destroyVirtualDisplayWithMigrationInternal(
        displayId: Int,
        migrateTasks: Boolean? = null,
    ): VirtualDisplayDestroyResult {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止销毁主屏或无效 displayId=$displayId")
        }
        val handleAndRetention = synchronized(sessionLock) {
            val h = sessions[displayId] ?: return@synchronized null
            val r = retentionStates[displayId]?.snapshot() ?: DisplayTaskRetentionSnapshot()
            h to r
        } ?: return VirtualDisplayDestroyResult(
            displayId = displayId,
            destroyed = false,
            migratePolicy = resolveMigratePolicyName(migrateTasks),
        )
        val (handle, retentionSnapshot) = handleAndRetention
        val migratePolicy = resolveMigratePolicyName(migrateTasks)

        var migrationAttempted = false
        val migratedTaskIds = mutableListOf<Int>()
        val failedTaskIds = mutableListOf<Int>()
        val migratedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
        val destroyedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
        val skippedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
        var migrationDegraded = false
        var migrationApi: String? = null
        val migrationErrors = mutableListOf<String>()
        var display0ForegroundRestored = false
        var display0ForegroundVerified: Boolean? = null
        var display0ForegroundTargetTaskId: Int? = null
        var display0ForegroundActualTaskId: Int? = null
        var display0FocusRestored = false
        var display0FocusRecheckDrifted = false
        var focusedDisplayIdAfter: Int? = null

        var display0FgTask: HiddenApiSupport.DisplayTaskRecord? = null
        var display0FgPkg: String? = null
        var focusedDisplayBefore: Int? = null
        var baselineFocusAndIme: HiddenApiSupport.MainDisplayFocusAndImeState? = null
        var needsDisplay0ForegroundRestore = false

        try {
            display0FgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
            display0FgPkg = display0FgTask?.packageName?.trim()?.takeIf { it.isNotEmpty() }
                ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
            baselineFocusAndIme = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
            focusedDisplayBefore = baselineFocusAndIme?.focusedDisplayId
                ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
            val tasksOnDisplay = try {
                backend.listDisplayTasks(displayId)
            } catch (t: Throwable) {
                migrationAttempted = true
                migrationDegraded = true
                migrationErrors += "list_tasks_failed:${t.message ?: t.javaClass.simpleName}"
                emptyList()
            }

            if (tasksOnDisplay.isNotEmpty()) {
                val decisions = tasksOnDisplay.map { task ->
                    task to classifyTaskForDestroy(task, migrateTasks, retentionSnapshot)
                }
                val tasksToMigrate = decisions.filter { it.second.shouldMigrate }
                val tasksToDrop = decisions.filter { !it.second.shouldMigrate }

                if (tasksToMigrate.isNotEmpty()) {
                    migrationAttempted = true
                    // 按 Z-order 逆序（后台任务先回迁，前台任务后回迁）迁回主屏，
                    // 恢复主屏原前台后可保持虚拟屏内任务栈的相对顺序。
                    for ((task, decision) in tasksToMigrate.asReversed()) {
                        val outcome = try {
                            backend.moveTaskToDisplayBackground(task.taskId, HiddenApiSupport.DEFAULT_DISPLAY_ID)
                        } catch (t: Throwable) {
                            HiddenApiSupport.MoveTaskToDisplayOutcome(
                                moved = false,
                                placedInBackground = false,
                                error = "exception:${t.message ?: t.javaClass.simpleName}",
                            )
                        }
                        val sanitizedAct = sanitizeTaskActivity(task.packageName, task.activityClassName)
                        if (outcome.moved) {
                            migratedTaskIds += task.taskId
                            migratedTasks += VirtualDisplayDestroyTaskReport(
                                taskId = task.taskId,
                                packageName = task.packageName,
                                activityName = sanitizedAct,
                                action = "migrated",
                                reason = decision.reason,
                                keptOnDestroy = decision.keptOnDestroy,
                            )
                            if (migrationApi == null && !outcome.api.isNullOrBlank()) {
                                migrationApi = outcome.api
                            }
                            if (!outcome.placedInBackground) {
                                needsDisplay0ForegroundRestore = true
                            }
                        } else {
                            failedTaskIds += task.taskId
                            migrationDegraded = true
                            val errMsg = outcome.error?.takeIf { it.isNotBlank() } ?: "move_failed"
                            migrationErrors += "task_${task.taskId}:$errMsg"
                            skippedTasks += VirtualDisplayDestroyTaskReport(
                                taskId = task.taskId,
                                packageName = task.packageName,
                                activityName = sanitizedAct,
                                action = "migration_failed",
                                reason = "${decision.reason}; $errMsg",
                                keptOnDestroy = decision.keptOnDestroy,
                            )
                        }
                    }
                }

                // 临时任务与未标记保留任务：不回迁主屏，release 前先尝试 removeTask 主动清理（失败不阻断 destroy）
                for ((task, decision) in tasksToDrop) {
                    val sanitizedAct = sanitizeTaskActivity(task.packageName, task.activityClassName)
                    val removeOutcome = try {
                        backend.removeTask(task.taskId)
                    } catch (t: Throwable) {
                        HiddenApiSupport.RemoveTaskOutcome(
                            removed = false,
                            error = "exception:${t.message ?: t.javaClass.simpleName}",
                        )
                    }
                    if (removeOutcome.removed) {
                        destroyedTasks += VirtualDisplayDestroyTaskReport(
                            taskId = task.taskId,
                            packageName = task.packageName,
                            activityName = sanitizedAct,
                            action = "destroyed",
                            reason = decision.reason,
                            keptOnDestroy = decision.keptOnDestroy,
                            removeAttempted = true,
                            removeSucceeded = true,
                            removeApi = removeOutcome.api,
                        )
                    } else {
                        skippedTasks += VirtualDisplayDestroyTaskReport(
                            taskId = task.taskId,
                            packageName = task.packageName,
                            activityName = sanitizedAct,
                            action = "skipped",
                            reason = decision.reason,
                            keptOnDestroy = decision.keptOnDestroy,
                            removeAttempted = true,
                            removeSucceeded = false,
                            removeApi = removeOutcome.api,
                            removeError = removeOutcome.error,
                        )
                    }
                }
            }
        } finally {
            synchronized(sessionLock) {
                sessions.remove(displayId)
                retentionStates.remove(displayId)
            }
            runCatching { handle.release() }.onFailure { err ->
                migrationErrors += "release_failed:${err.message ?: err.javaClass.simpleName}"
            }
        }

        // 关键时序修复（包1 + 0.4.21 全路径恢复）：
        // 无论本次 destroy 是否回迁任务（含全临时任务、无任务或 onTop=false 回迁），
        // 均必须在 handle.release() 完成后恢复主屏 Display 0 / Task 焦点（若主屏前台任务被挤掉则先恢复其前台），
        // 随后延迟 100ms 复查焦点显示器与主屏前台任务，仅在检测到漂移时补恢复一次。
        display0ForegroundTargetTaskId = display0FgTask?.taskId

        var fgRestoreAttempted = false
        var fgRestoreOk = false

        fun isDisplay0ForegroundDisplaced(actualTask: HiddenApiSupport.DisplayTaskRecord?): Boolean {
            val targetTask = display0FgTask ?: return false
            if (actualTask != null) {
                return actualTask.taskId != targetTask.taskId
            }
            val actualPkg = runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()
            return !actualPkg.isNullOrEmpty() && !actualPkg.equals(targetTask.packageName, ignoreCase = true)
        }

        fun isDisplay0FocusDrifted(focusedDisplay: Int?): Boolean {
            return focusedDisplay != null && focusedDisplay != HiddenApiSupport.DEFAULT_DISPLAY_ID
        }

        fun restoreDisplay0ForegroundIfNeeded(
            forceForegroundRestore: Boolean,
            actualTask: HiddenApiSupport.DisplayTaskRecord?,
        ) {
            val targetTask = display0FgTask ?: return
            if (!forceForegroundRestore && !isDisplay0ForegroundDisplaced(actualTask)) {
                return
            }
            fgRestoreAttempted = true
            val restoreAttempt = runCatching {
                backend.restoreDisplay0ForegroundTask(targetTask.taskId)
            }
            val restoreCallOk = restoreAttempt.getOrDefault(false)
            val restoreErr = restoreAttempt.exceptionOrNull()
            if (restoreErr != null) {
                migrationErrors += "restore_d0_fg_exception:${restoreErr.message ?: restoreErr.javaClass.simpleName}"
            } else if (!restoreCallOk) {
                migrationErrors += "restore_d0_fg_failed:task_${targetTask.taskId}"
            }
            fgRestoreOk = restoreCallOk
        }

        val fgAfterRelease = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        val focusedAfterRelease = runCatching { backend.getFocusedDisplayId() }.getOrNull()
        restoreDisplay0ForegroundIfNeeded(
            forceForegroundRestore = needsDisplay0ForegroundRestore,
            actualTask = fgAfterRelease,
        )
        val initialFocusOutcome = safeRestoreMainDisplayFocus(
            display0TaskId = display0FgTask?.taskId,
            display0Package = display0FgPkg,
            focusedDisplayBefore = focusedAfterRelease ?: focusedDisplayBefore,
            baselineState = baselineFocusAndIme,
        )

        runCatching { backend.sleepMs(DESTROY_FOCUS_RECHECK_DELAY_MS) }

        val recheckFgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        val recheckFocusAndIme = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
        val recheckFocusedDisplay = recheckFocusAndIme?.focusedDisplayId
            ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
        val fgDrifted = isDisplay0ForegroundDisplaced(recheckFgTask)
        val focusDrifted = isDisplay0FocusDrifted(recheckFocusedDisplay)

        var retryFocusOutcome: HiddenApiSupport.FocusRestoreOutcome? = null
        val finalFgTask: HiddenApiSupport.DisplayTaskRecord?
        val finalFocusAndIme: HiddenApiSupport.MainDisplayFocusAndImeState?
        val finalFocusedDisplay: Int?
        if (fgDrifted || focusDrifted) {
            display0FocusRecheckDrifted = true
            if (fgDrifted || (needsDisplay0ForegroundRestore && !fgRestoreOk)) {
                restoreDisplay0ForegroundIfNeeded(
                    forceForegroundRestore = true,
                    actualTask = recheckFgTask,
                )
            }
            retryFocusOutcome = safeRestoreMainDisplayFocus(
                display0TaskId = display0FgTask?.taskId,
                display0Package = display0FgPkg,
                focusedDisplayBefore = recheckFocusedDisplay ?: focusedDisplayBefore,
                baselineState = baselineFocusAndIme,
            )
            finalFgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
            finalFocusAndIme = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
            finalFocusedDisplay = finalFocusAndIme?.focusedDisplayId
                ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
        } else {
            finalFgTask = recheckFgTask
            finalFocusAndIme = recheckFocusAndIme
            finalFocusedDisplay = recheckFocusedDisplay
        }

        val effectiveFocusOutcome = retryFocusOutcome ?: initialFocusOutcome
        display0FocusRestored = effectiveFocusOutcome.restored
        focusedDisplayIdAfter = finalFocusedDisplay ?: effectiveFocusOutcome.focusedDisplayIdAfter
        if (!effectiveFocusOutcome.restored && !effectiveFocusOutcome.error.isNullOrBlank()) {
            migrationErrors += "restore_d0_focus_failed:${effectiveFocusOutcome.error}"
        }

        display0ForegroundActualTaskId = finalFgTask?.taskId
        val fgVerified: Boolean? = if (display0FgTask != null) {
            when {
                fgRestoreAttempted && !fgRestoreOk -> false
                finalFgTask != null -> finalFgTask.taskId == display0FgTask.taskId
                else -> {
                    val afterPkg = runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()
                    if (!afterPkg.isNullOrEmpty()) {
                        afterPkg.equals(display0FgTask.packageName, ignoreCase = true)
                    } else {
                        null
                    }
                }
            }
        } else {
            null
        }
        val focusVerified: Boolean? = finalFocusedDisplay?.let { it == HiddenApiSupport.DEFAULT_DISPLAY_ID }
        display0ForegroundVerified = when {
            fgVerified == false || focusVerified == false -> false
            fgVerified == true -> true
            focusVerified == true -> true
            else -> null
        }

        val recoveryExecutedAndSucceeded = (effectiveFocusOutcome.restored || (fgRestoreAttempted && fgRestoreOk)) &&
            (!fgRestoreAttempted || fgRestoreOk)
        display0ForegroundRestored = recoveryExecutedAndSucceeded && display0ForegroundVerified != false

        if (fgRestoreAttempted && fgRestoreOk && fgVerified == false) {
            migrationErrors += "restore_d0_fg_verify_mismatch:expected=${display0FgTask?.taskId},actual=${finalFgTask?.taskId}"
        } else if (focusVerified == false) {
            migrationErrors += "restore_d0_focus_verify_mismatch:expected=0,actual=$finalFocusedDisplay"
        }

        val display0PkgAfter = finalFgTask?.packageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: finalFocusAndIme?.focusedWindowPackage?.trim()?.takeIf { it.isNotEmpty() }
            ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }

        return VirtualDisplayDestroyResult(
            displayId = displayId,
            destroyed = true,
            migrationAttempted = migrationAttempted,
            migratedTaskIds = migratedTaskIds,
            failedTaskIds = failedTaskIds,
            migrationDegraded = migrationDegraded,
            migrationApi = migrationApi,
            migrationError = migrationErrors.takeIf { it.isNotEmpty() }?.joinToString("; "),
            display0ForegroundRestored = display0ForegroundRestored,
            migratePolicy = migratePolicy,
            migratedTasks = migratedTasks,
            destroyedTasks = destroyedTasks,
            skippedTasks = skippedTasks,
            display0ForegroundVerified = display0ForegroundVerified,
            display0ForegroundTargetTaskId = display0ForegroundTargetTaskId,
            display0ForegroundActualTaskId = display0ForegroundActualTaskId,
            display0FocusRestored = display0FocusRestored,
            display0FocusRecheckDrifted = display0FocusRecheckDrifted,
            focusedDisplayIdBefore = focusedDisplayBefore,
            focusedDisplayIdAfter = focusedDisplayIdAfter,
            display0PackageBefore = display0FgPkg,
            display0PackageAfter = display0PkgAfter,
            imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
            imeDisplayIdAfter = finalFocusAndIme?.ime?.imeDisplayId,
            imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
            imeFocusedWindowPackageAfter = finalFocusAndIme?.ime?.imeFocusedWindowPackage,
            imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
            imeBoundToMethodAfter = finalFocusAndIme?.ime?.imeBoundToMethod,
            imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
            imeInputShownAfter = finalFocusAndIme?.ime?.imeInputShown,
        )
    }

    private fun resolveMigratePolicyName(migrateTasks: Boolean?): String = when (migrateTasks) {
        true -> MIGRATE_POLICY_ALL
        false -> MIGRATE_POLICY_NONE
        null -> MIGRATE_POLICY_AUTO
    }

    private fun classifyTaskForDestroy(
        task: HiddenApiSupport.DisplayTaskRecord,
        migrateTasks: Boolean?,
        retention: DisplayTaskRetentionSnapshot,
    ): TaskDestroyDecision {
        return when (migrateTasks) {
            true -> TaskDestroyDecision(
                shouldMigrate = true,
                keptOnDestroy = task.taskId in retention.keptTaskIds ||
                    retention.packagePolicies[task.packageName.lowercase()] == true,
                reason = "explicit_migrate_all",
            )
            false -> TaskDestroyDecision(
                shouldMigrate = false,
                keptOnDestroy = false,
                reason = "explicit_migrate_none",
            )
            null -> {
                val pkgKey = task.packageName.lowercase()
                when {
                    task.taskId in retention.keptTaskIds -> TaskDestroyDecision(
                        shouldMigrate = true,
                        keptOnDestroy = true,
                        reason = "keep_task_on_destroy",
                    )
                    task.taskId in retention.tempTaskIds -> TaskDestroyDecision(
                        shouldMigrate = false,
                        keptOnDestroy = false,
                        reason = "temporary_task",
                    )
                    retention.packagePolicies[pkgKey] == true -> TaskDestroyDecision(
                        shouldMigrate = true,
                        keptOnDestroy = true,
                        reason = "keep_package_policy",
                    )
                    retention.packagePolicies[pkgKey] == false -> TaskDestroyDecision(
                        shouldMigrate = false,
                        keptOnDestroy = false,
                        reason = "temporary_package_policy",
                    )
                    else -> {
                        // 判定不了归属的未标记任务（例如应用内跨包跳出的弹窗/浏览器任务）：
                        // 默认不回迁以保护主屏体验，避免未知任务在 destroy 时意外顶起抢占主屏焦点与输入法。
                        TaskDestroyDecision(
                            shouldMigrate = false,
                            keptOnDestroy = false,
                            reason = "untracked_default_no_migrate",
                        )
                    }
                }
            }
        }
    }

    private fun sanitizeTaskActivity(packageName: String, activityName: String?): String? {
        if (activityName == null) return null
        return if (SecurityBlacklist.isSensitiveActivity(packageName, activityName)) {
            "[REDACTED]"
        } else {
            activityName
        }
    }

    fun getDisplayPowerState(displayId: Int): String {
        return json.encodeToString(getDisplayPowerStateInternal(displayId))
    }

    internal fun getDisplayPowerStateInternal(displayId: Int): VirtualDisplayPowerSnapshot {
        requireVirtualDisplayExists(displayId, "getDisplayPowerState")
        val state = runCatching { backend.getDisplayPowerState(displayId) }
            .getOrElse { HiddenApiSupport.DisplayPowerState(deviceInteractive = null, displayState = null) }
        return VirtualDisplayPowerSnapshot(
            displayId = displayId,
            deviceInteractive = state.deviceInteractive,
            mainDisplayInteractive = state.mainDisplayInteractive,
            mainDisplayState = state.mainDisplayState,
            virtualDisplayState = state.displayState,
            virtualDisplayInteractive = state.virtualDisplayInteractive,
            virtualDisplayAwake = state.isVirtualDisplayAwake,
        )
    }

    fun wakeVirtualDisplayIfNeeded(displayId: Int): String {
        return json.encodeToString(wakeVirtualDisplayIfNeededInternal(displayId))
    }

    internal fun wakeVirtualDisplayIfNeededInternal(displayId: Int): VirtualDisplayWakeResult {
        requireVirtualDisplayExists(displayId, "wakeVirtualDisplayIfNeeded")
        val beforeState = runCatching {
            backend.getDisplayPowerState(displayId)
        }.getOrElse { err ->
            return VirtualDisplayWakeResult(
                displayId = displayId,
                triggered = true,
                woken = false,
                degraded = true,
                reason = "query_power_state_failed:${err.message ?: err.javaClass.simpleName}",
            )
        }

        if (!beforeState.shouldWakeVirtualDisplay) {
            return VirtualDisplayWakeResult(
                displayId = displayId,
                triggered = false,
                woken = false,
                degraded = false,
                deviceInteractive = beforeState.deviceInteractive,
                displayState = beforeState.displayState,
                mainDisplayInteractiveBefore = beforeState.mainDisplayInteractive,
                mainDisplayInteractiveAfter = beforeState.mainDisplayInteractive,
                mainDisplayStateBefore = beforeState.mainDisplayState,
                mainDisplayStateAfter = beforeState.mainDisplayState,
                virtualDisplayStateBefore = beforeState.displayState,
                virtualDisplayStateAfter = beforeState.displayState,
                virtualDisplayInteractiveBefore = beforeState.virtualDisplayInteractive,
                virtualDisplayInteractiveAfter = beforeState.virtualDisplayInteractive,
                deviceInteractiveBefore = beforeState.deviceInteractive,
                deviceInteractiveAfter = beforeState.deviceInteractive,
                api = null,
                reason = "already_awake",
            )
        }

        val outcome = runCatching {
            backend.wakeVirtualDisplay(displayId, backend.uptimeMillis())
        }.getOrElse { err ->
            HiddenApiSupport.PerDisplayWakeOutcome(
                woken = false,
                degraded = true,
                api = null,
                reason = "exception:${err.message ?: err.javaClass.simpleName}",
            )
        }
        val afterState = runCatching {
            backend.getDisplayPowerState(displayId)
        }.getOrNull() ?: beforeState

        return VirtualDisplayWakeResult(
            displayId = displayId,
            triggered = true,
            woken = outcome.woken,
            degraded = outcome.degraded,
            deviceInteractive = afterState.deviceInteractive,
            displayState = afterState.displayState,
            mainDisplayInteractiveBefore = beforeState.mainDisplayInteractive,
            mainDisplayInteractiveAfter = afterState.mainDisplayInteractive,
            mainDisplayStateBefore = beforeState.mainDisplayState,
            mainDisplayStateAfter = afterState.mainDisplayState,
            virtualDisplayStateBefore = beforeState.displayState,
            virtualDisplayStateAfter = afterState.displayState,
            virtualDisplayInteractiveBefore = beforeState.virtualDisplayInteractive,
            virtualDisplayInteractiveAfter = afterState.virtualDisplayInteractive,
            deviceInteractiveBefore = beforeState.deviceInteractive,
            deviceInteractiveAfter = afterState.deviceInteractive,
            api = outcome.api,
            reason = outcome.reason,
        )
    }

    fun launchAppOnDisplay(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean = false,
    ): Boolean {
        return launchAppOnDisplayWithReportInternal(
            packageName = packageName,
            activityName = activityName,
            displayId = displayId,
            keepTaskOnDestroy = keepTaskOnDestroy,
            focusMode = DEFAULT_FOCUS_MODE,
        ).launched
    }

    fun launchAppOnDisplayWithFocusMode(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean = false,
        focusMode: String? = DEFAULT_FOCUS_MODE,
    ): String {
        return json.encodeToString(
            launchAppOnDisplayWithReportInternal(
                packageName = packageName,
                activityName = activityName,
                displayId = displayId,
                keepTaskOnDestroy = keepTaskOnDestroy,
                focusMode = focusMode,
            ),
        )
    }

    internal fun launchAppOnDisplayWithReportInternal(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean = false,
        focusMode: String? = DEFAULT_FOCUS_MODE,
    ): VirtualDisplayLaunchResult {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: launchAppOnDisplay 缺少有效 packageName")
        }
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止向主屏或无效 displayId=$displayId 启动应用")
        }
        val normalizedFocusMode = normalizeFocusMode(focusMode)
            ?: throw IllegalArgumentException(
                "${ErrorCodes.ERR_INVALID_PARAMS}: focus_mode 非法: $focusMode（允许值: ${SUPPORTED_FOCUS_MODES.joinToString("/")}）",
            )

        if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标应用命中本地安全黑名单，拒绝在虚拟屏启动: $pkg",
            )
        }
        val act = activityName?.trim()?.takeIf { it.isNotEmpty() }
        if (act != null && SecurityBlacklist.isSensitiveActivity(pkg, act)) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标 Activity 命中敏感页面熔断规则，拒绝启动: $pkg/$act",
            )
        }

        val displayExists = synchronized(sessionLock) { sessions.containsKey(displayId) } ||
            backend.displayExists(displayId)
        if (!displayExists) {
            throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")
        }

        // 主屏前台冲突检查：若目标包名正位于 Display 0 前台，拒绝在虚拟屏重复启动
        val display0ForegroundPkg = backend.getDisplay0ForegroundPackage()?.trim()
        if (!display0ForegroundPkg.isNullOrEmpty() && display0ForegroundPkg.equals(pkg, ignoreCase = true)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 $pkg 正位于主屏 Display0 前台，拒绝在虚拟屏启动以避免窗口栈冲突",
            )
        }

        val launchBehind = isLaunchBehindMode(normalizedFocusMode)
        val restoreFocus = isRestoreMainFocusMode(normalizedFocusMode)
        val d0FgTask = if (restoreFocus) {
            runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        } else {
            null
        }
        val baselineFocusAndIme = if (restoreFocus) {
            runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
        } else {
            null
        }
        val focusedDisplayBefore = if (restoreFocus) {
            baselineFocusAndIme?.focusedDisplayId
                ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
        } else {
            null
        }

        // 续改1 核心机制与理由（避免后台切前台及新建任务 launch 触发主屏焦点拉锯顶掉软键盘）：
        // 1. 优先零焦点扰动：虚拟屏创建时已启用 OWN_FOCUS | OWN_DISPLAY_GROUP + DISPLAY_IME_POLICY_HIDE，
        //    moveTaskToFront 携带 MOVE_TASK_NO_USER_ACTION + ActivityOptions.makeTaskLaunchBehind().setLaunchDisplayId(displayId)，
        //    startActivityAsUser 携带 FLAG_ACTIVITY_NO_USER_ACTION | FLAG_ACTIVITY_NO_ANIMATION + makeTaskLaunchBehind。
        // 2. 消除无条件“先等 80ms 再强拉 setFocusedDisplay(0)”的自我拉锯：
        //    此前无论 launch_behind 是否真正抢走焦点，都会先 sleep 80ms 再无条件调用 restoreMainDisplayFocus，
        //    既给了 ViewRootImpl/IMMS 失焦退键盘的时间窗，又会在主屏未失焦时制造不必要的焦点抖动。
        //    现改为：在切应用/启动后立即(0ms)及稳定复查期探测主屏焦点域与 IME 状态；仅当检测到焦点或 IME 失步时
        //    才触发恢复（未漂移则跳过恢复，返回 restore_api=skipped_no_focus_drift）。
        // 3. 恢复校验包含 IME 连接与窗口焦点：若必须恢复，restoreMainDisplayFocusWithBaseline 会透传基线快照，
        //    即使 focusedDisplayId 已是 0 但 IMMS 客户端/焦点窗口/绑定/软键盘已失步，setFocusedDisplay(0) 不会假阳性提前返回，
        //    而是继续推进到 setFocusedRootTask / setFocusedTask / moveTaskToFront(d0TaskId, 0) 重锚定主屏任务焦点。
        //    全程绝不对主屏输入框执行 ACTION_FOCUS，绝不强行弹软键盘，绝不弹窗。
        fun probeDriftEvaluation(strictImeInputShownCheck: Boolean): Pair<HiddenApiSupport.MainDisplayFocusAndImeState?, HiddenApiSupport.MainDisplayFocusEvaluation?> {
            val currentState = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
                ?: runCatching { backend.getFocusedDisplayId() }
                    .getOrNull()
                    ?.let { HiddenApiSupport.MainDisplayFocusAndImeState(focusedDisplayId = it) }
            val hasSignal = baselineFocusAndIme?.hasAnySignal == true || currentState?.hasAnySignal == true
            if (!hasSignal) {
                return currentState to null
            }
            val eval = HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                current = currentState ?: HiddenApiSupport.MainDisplayFocusAndImeState(),
                baseline = baselineFocusAndIme,
                expectedDisplay0TaskId = d0FgTask?.taskId,
                expectedDisplay0Package = d0FgTask?.packageName,
                strictImeInputShownCheck = strictImeInputShownCheck,
            )
            return currentState to eval
        }

        // 优先将虚拟屏上已存在的匹配任务切至前台，避免冷启或破坏多应用栈状态；
        // 若命中已有任务、该任务已在虚拟屏前台且未指定新 Activity（或指定的 activity_name 与当前前台一致），
        // 则直接复用短路返回（跳过 moveTaskToFront 与焦点恢复，避免主屏输入法抖动/退出）；
        // 若任务在虚拟屏后台或指定了不同 Activity，则保持非扰动切换 + 漂移按需恢复流程。
        val existingTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
        val resolvedAct = act?.let { if (it.startsWith(".")) pkg + it else it }
        fun isActivityMatch(task: HiddenApiSupport.DisplayTaskRecord): Boolean {
            if (act == null) return true
            val taskAct = task.activityClassName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
            val taskPkg = task.packageName.trim()
            val resolvedTaskAct = if (taskAct.startsWith(".") && taskPkg.isNotEmpty()) taskPkg + taskAct else taskAct
            return taskAct.equals(resolvedAct, ignoreCase = true) ||
                taskAct.equals(act, ignoreCase = true) ||
                resolvedTaskAct.equals(resolvedAct, ignoreCase = true)
        }
        val matchingTask = if (act == null) {
            existingTasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) && it.isForeground }
                ?: existingTasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) }
                ?: existingTasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) && it.isForeground }
                ?: existingTasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) }
        } else {
            existingTasks.firstOrNull { task ->
                task.packageName.equals(pkg, ignoreCase = true) && isActivityMatch(task)
            } ?: existingTasks.firstOrNull { task ->
                isSameApplicationPackage(pkg, task.packageName) && isActivityMatch(task)
            }
        }
        if (matchingTask != null) {
            if (SecurityBlacklist.isSensitiveActivity(matchingTask.packageName, matchingTask.activityClassName)) {
                throw IllegalStateException(
                    "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标已有任务正位于敏感 Activity，拒绝切换至虚拟屏前台: $pkg",
                )
            }
            if (matchingTask.isForeground && isActivityMatch(matchingTask)) {
                recordReusedTaskRetention(
                    displayId = displayId,
                    taskId = matchingTask.taskId,
                    packageName = pkg,
                    keepTaskOnDestroy = keepTaskOnDestroy,
                    actualTaskPackageName = matchingTask.packageName,
                )
                val shortCircuitHasIme = baselineFocusAndIme?.ime != null
                return VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = displayId,
                    packageName = pkg,
                    activityName = act,
                    keepTaskOnDestroy = keepTaskOnDestroy,
                    focusMode = normalizedFocusMode,
                    taskReused = true,
                    taskId = matchingTask.taskId,
                    launchApi = LAUNCH_API_ALREADY_FOREGROUND_REUSED,
                    launchBehindRequested = false,
                    launchBehindApplied = false,
                    launchBehindApi = null,
                    launchBehindFallback = false,
                    launchBehindError = null,
                    restoreAttempted = false,
                    restoreSucceeded = false,
                    restoreDegraded = false,
                    restoreApi = RESTORE_API_SKIPPED_ALREADY_FOREGROUND,
                    restoreError = null,
                    taskAppearanceConfirmed = true,
                    taskAppearanceWaitMs = 0L,
                    display0TaskIdBefore = d0FgTask?.taskId,
                    display0PackageBefore = d0FgTask?.packageName ?: baselineFocusAndIme?.focusedWindowPackage,
                    focusedDisplayIdBefore = focusedDisplayBefore,
                    focusedDisplayIdAfter = focusedDisplayBefore,
                    restoreAttempts = emptyList(),
                    focusDriftDetected = if (restoreFocus) false else null,
                    imeDesyncDetected = if (restoreFocus && shortCircuitHasIme) false else null,
                    imeHealthyAfter = if (restoreFocus && shortCircuitHasIme) true else null,
                    imeConnectionHealthyAfter = if (restoreFocus && shortCircuitHasIme) true else null,
                    imeInputShownPreserved = if (restoreFocus && baselineFocusAndIme?.ime?.imeInputShown != null) true else null,
                    imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
                    imeInputShownAfter = baselineFocusAndIme?.ime?.imeInputShown,
                    display0PackageAfter = baselineFocusAndIme?.focusedWindowPackage ?: d0FgTask?.packageName,
                    imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
                    imeDisplayIdAfter = baselineFocusAndIme?.ime?.imeDisplayId,
                    imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
                    imeFocusedWindowPackageAfter = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
                    imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
                    imeBoundToMethodAfter = baselineFocusAndIme?.ime?.imeBoundToMethod,
                    moveTaskToFront = false,
                )
            }
            val moveOutcome = backend.moveTaskToFrontWithDiagnostics(
                taskId = matchingTask.taskId,
                displayId = displayId,
                launchBehind = launchBehind,
            )
            if (moveOutcome.moved) {
                recordReusedTaskRetention(
                    displayId = displayId,
                    taskId = matchingTask.taskId,
                    packageName = pkg,
                    keepTaskOnDestroy = keepTaskOnDestroy,
                    actualTaskPackageName = matchingTask.packageName,
                )
                var restoreOutcome: HiddenApiSupport.FocusRestoreOutcome? = null
                var driftDetectedFlag: Boolean? = null
                var imeDesyncDetectedFlag: Boolean? = null
                var latestState: HiddenApiSupport.MainDisplayFocusAndImeState? = null
                if (restoreFocus) {
                    // 1) 立即 (0ms) 校验焦点与 IME 状态：若发生同步抢占/失步，不等 80ms 立即恢复
                    val (immState, immEval) = probeDriftEvaluation(strictImeInputShownCheck = true)
                    latestState = immState
                    if (immEval != null) {
                        driftDetectedFlag = immEval.driftDetected
                        imeDesyncDetectedFlag = immEval.imeDesynced
                    }
                    if (immEval?.driftDetected == true) {
                        restoreOutcome = safeRestoreMainDisplayFocus(
                            d0FgTask?.taskId,
                            d0FgTask?.packageName,
                            focusedDisplayBefore,
                            baselineFocusAndIme,
                        )
                    }

                    // 2) 80ms 稳定窗口复查：始终启用 strictImeInputShownCheck=true 如实观测键盘显隐与连接状态，
                    //    绝不因前面做过一次恢复就屏蔽二次掉键盘或未显示状态；仅在发生新漂移/连接失步时再次触发恢复。
                    runCatching { backend.sleepMs(FOCUS_RESTORE_REUSE_SETTLE_MS) }
                    val (settleState, settleEval) = probeDriftEvaluation(strictImeInputShownCheck = true)
                    if (settleState != null) {
                        latestState = settleState
                    }
                    if (settleEval != null) {
                        driftDetectedFlag = (driftDetectedFlag == true) || settleEval.driftDetected
                        imeDesyncDetectedFlag = (imeDesyncDetectedFlag == true) || settleEval.imeDesynced
                    }
                    val shouldRecoverAtSettle = if (settleEval?.driftDetected == true) {
                        if (restoreOutcome == null) {
                            true
                        } else {
                            settleEval.focusDrifted ||
                                settleEval.imeConnectionDesynced ||
                                (settleEval.imeInputShownHidden && restoreOutcome?.imeInputShownAfter == true)
                        }
                    } else {
                        false
                    }
                    if (shouldRecoverAtSettle) {
                        restoreOutcome = safeRestoreMainDisplayFocus(
                            d0FgTask?.taskId,
                            d0FgTask?.packageName,
                            focusedDisplayBefore,
                            baselineFocusAndIme,
                        )
                    } else if (restoreOutcome == null && immEval == null && settleEval == null) {
                        // 所有焦点/IME 探针均不可用时的保守兜底
                        restoreOutcome = safeRestoreMainDisplayFocus(
                            d0FgTask?.taskId,
                            d0FgTask?.packageName,
                            focusedDisplayBefore,
                            baselineFocusAndIme,
                        )
                    }
                }
                val resolvedRestoreApi = when {
                    restoreOutcome != null -> restoreOutcome.api
                    restoreFocus -> RESTORE_API_SKIPPED_NO_FOCUS_DRIFT
                    else -> null
                }
                val resolvedFocusedAfter = latestState?.focusedDisplayId
                    ?: restoreOutcome?.focusedDisplayIdAfter
                    ?: focusedDisplayBefore
                val finalEval = latestState?.let { state ->
                    if (baselineFocusAndIme?.hasAnySignal == true || state.hasAnySignal) {
                        HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                            current = state,
                            baseline = baselineFocusAndIme,
                            expectedDisplay0TaskId = d0FgTask?.taskId,
                            expectedDisplay0Package = d0FgTask?.packageName,
                            strictImeInputShownCheck = true,
                        )
                    } else {
                        null
                    }
                }
                val resolvedImeInputShownAfter = latestState?.ime?.imeInputShown
                    ?: restoreOutcome?.imeInputShownAfter
                val resolvedImeConnectionHealthyAfter = if (latestState?.ime != null && finalEval != null) {
                    !finalEval.focusDrifted && !finalEval.imeConnectionDesynced
                } else {
                    restoreOutcome?.imeConnectionHealthyAfter
                }
                val resolvedImeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
                    before = baselineFocusAndIme?.ime?.imeInputShown,
                    after = resolvedImeInputShownAfter,
                ) ?: restoreOutcome?.imeInputShownPreserved
                val resolvedImeHealthyAfter = if (latestState?.ime != null && finalEval != null) {
                    finalEval.healthy
                } else {
                    restoreOutcome?.imeHealthyAfter
                }
                return VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = displayId,
                    packageName = pkg,
                    activityName = act,
                    keepTaskOnDestroy = keepTaskOnDestroy,
                    focusMode = normalizedFocusMode,
                    taskReused = true,
                    taskId = matchingTask.taskId,
                    launchApi = moveOutcome.api,
                    launchBehindRequested = moveOutcome.launchBehindRequested,
                    launchBehindApplied = moveOutcome.launchBehindApplied,
                    launchBehindApi = moveOutcome.launchBehindApi,
                    launchBehindFallback = moveOutcome.launchBehindFallback,
                    launchBehindError = moveOutcome.launchBehindError,
                    restoreAttempted = restoreOutcome?.attempted ?: false,
                    restoreSucceeded = restoreOutcome?.restored ?: false,
                    restoreDegraded = restoreOutcome?.degraded ?: false,
                    restoreApi = resolvedRestoreApi,
                    restoreError = restoreOutcome?.error,
                    taskAppearanceConfirmed = true,
                    taskAppearanceWaitMs = 0L,
                    display0TaskIdBefore = restoreOutcome?.display0TaskIdBefore ?: d0FgTask?.taskId,
                    display0PackageBefore = restoreOutcome?.display0PackageBefore ?: d0FgTask?.packageName,
                    focusedDisplayIdBefore = restoreOutcome?.focusedDisplayIdBefore ?: focusedDisplayBefore,
                    focusedDisplayIdAfter = resolvedFocusedAfter,
                    restoreAttempts = restoreOutcome?.attempts.orEmpty(),
                    focusDriftDetected = driftDetectedFlag,
                    imeDesyncDetected = imeDesyncDetectedFlag ?: restoreOutcome?.imeDesyncDetected,
                    imeHealthyAfter = resolvedImeHealthyAfter,
                    imeConnectionHealthyAfter = resolvedImeConnectionHealthyAfter,
                    imeInputShownPreserved = resolvedImeInputShownPreserved,
                    imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
                    imeInputShownAfter = resolvedImeInputShownAfter,
                    display0PackageAfter = latestState?.focusedWindowPackage
                        ?: runCatching { backend.getDisplay0ForegroundTask()?.packageName ?: backend.getDisplay0ForegroundPackage() }.getOrNull()
                        ?: d0FgTask?.packageName,
                    imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
                    imeDisplayIdAfter = latestState?.ime?.imeDisplayId,
                    imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
                    imeFocusedWindowPackageAfter = latestState?.ime?.imeFocusedWindowPackage,
                    imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
                    imeBoundToMethodAfter = latestState?.ime?.imeBoundToMethod,
                    moveTaskToFront = true,
                )
            }
        }

        val beforeTaskIds = existingTasks.map { it.taskId }.toSet()
        val launchOutcome = backend.launchAppWithDiagnostics(pkg, act, displayId, launchBehind = launchBehind)
        if (launchOutcome.startResult < 0) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: 启动应用失败 (startResult=${launchOutcome.startResult}, package=$pkg, displayId=$displayId)",
            )
        }

        var waitedMs = 0L
        var taskAppeared = false
        var afterTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
        var restoreOutcome: HiddenApiSupport.FocusRestoreOutcome? = null
        var driftDetectedFlag: Boolean? = null
        var imeDesyncDetectedFlag: Boolean? = null
        var latestState: HiddenApiSupport.MainDisplayFocusAndImeState? = null
        var sawAnyProbeSignal = false

        fun checkAndRecoverLaunchDriftIfNeeded() {
            val (state, eval) = probeDriftEvaluation(strictImeInputShownCheck = true)
            if (state != null) {
                latestState = state
            }
            if (eval != null) {
                sawAnyProbeSignal = true
                driftDetectedFlag = (driftDetectedFlag == true) || eval.driftDetected
                imeDesyncDetectedFlag = (imeDesyncDetectedFlag == true) || eval.imeDesynced
                val shouldRecover = if (eval.driftDetected) {
                    if (restoreOutcome == null) {
                        true
                    } else {
                        eval.focusDrifted ||
                            eval.imeConnectionDesynced ||
                            (eval.imeInputShownHidden && restoreOutcome?.imeInputShownAfter == true)
                    }
                } else {
                    false
                }
                if (shouldRecover) {
                    restoreOutcome = safeRestoreMainDisplayFocus(
                        d0FgTask?.taskId,
                        d0FgTask?.packageName,
                        focusedDisplayBefore,
                        baselineFocusAndIme,
                    )
                }
            }
        }

        if (restoreFocus) {
            checkAndRecoverLaunchDriftIfNeeded()
            taskAppeared = hasLaunchedTaskAppeared(afterTasks, beforeTaskIds, pkg)
            while (!taskAppeared && waitedMs < FOCUS_RESTORE_POLL_MAX_MS) {
                runCatching { backend.sleepMs(FOCUS_RESTORE_POLL_STEP_MS) }
                waitedMs += FOCUS_RESTORE_POLL_STEP_MS
                afterTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
                taskAppeared = hasLaunchedTaskAppeared(afterTasks, beforeTaskIds, pkg)
                checkAndRecoverLaunchDriftIfNeeded()
            }
            val settleMs = if (waitedMs == 0L) FOCUS_RESTORE_INITIAL_SETTLE_MS else FOCUS_RESTORE_POST_APPEAR_SETTLE_MS
            runCatching { backend.sleepMs(settleMs) }
            waitedMs += settleMs
            checkAndRecoverLaunchDriftIfNeeded()
            if (restoreOutcome == null && !sawAnyProbeSignal) {
                // 所有焦点/IME 探针均不可用时的保守兜底
                restoreOutcome = safeRestoreMainDisplayFocus(
                    d0FgTask?.taskId,
                    d0FgTask?.packageName,
                    focusedDisplayBefore,
                    baselineFocusAndIme,
                )
            }
        }

        recordLaunchedTasksRetention(
            displayId = displayId,
            packageName = pkg,
            beforeTaskIds = beforeTaskIds,
            existingTasks = existingTasks,
            afterTasks = afterTasks,
            keepTaskOnDestroy = keepTaskOnDestroy,
        )

        val launchedTaskId = afterTasks.firstOrNull {
            it.taskId !in beforeTaskIds && isSameApplicationPackage(pkg, it.packageName)
        }?.taskId
            ?: afterTasks.firstOrNull { it.taskId !in beforeTaskIds }?.taskId
            ?: afterTasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) }?.taskId

        val resolvedRestoreApi = when {
            restoreOutcome != null -> restoreOutcome?.api
            restoreFocus -> RESTORE_API_SKIPPED_NO_FOCUS_DRIFT
            else -> null
        }
        val resolvedFocusedAfter = latestState?.focusedDisplayId
            ?: restoreOutcome?.focusedDisplayIdAfter
            ?: focusedDisplayBefore
        val finalEval = latestState?.let { state ->
            if (baselineFocusAndIme?.hasAnySignal == true || state.hasAnySignal) {
                HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                    current = state,
                    baseline = baselineFocusAndIme,
                    expectedDisplay0TaskId = d0FgTask?.taskId,
                    expectedDisplay0Package = d0FgTask?.packageName,
                    strictImeInputShownCheck = true,
                )
            } else {
                null
            }
        }
        val resolvedImeInputShownAfter = latestState?.ime?.imeInputShown
            ?: restoreOutcome?.imeInputShownAfter
        val resolvedImeConnectionHealthyAfter = if (latestState?.ime != null && finalEval != null) {
            !finalEval.focusDrifted && !finalEval.imeConnectionDesynced
        } else {
            restoreOutcome?.imeConnectionHealthyAfter
        }
        val resolvedImeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
            before = baselineFocusAndIme?.ime?.imeInputShown,
            after = resolvedImeInputShownAfter,
        ) ?: restoreOutcome?.imeInputShownPreserved
        val resolvedImeHealthyAfter = if (latestState?.ime != null && finalEval != null) {
            finalEval.healthy
        } else {
            restoreOutcome?.imeHealthyAfter
        }

        return VirtualDisplayLaunchResult(
            launched = true,
            displayId = displayId,
            packageName = pkg,
            activityName = act,
            keepTaskOnDestroy = keepTaskOnDestroy,
            focusMode = normalizedFocusMode,
            taskReused = false,
            taskId = launchedTaskId,
            launchApi = launchOutcome.launchApi,
            intentFlags = launchOutcome.intentFlags,
            intentFlagsHex = "0x${launchOutcome.intentFlags.toUInt().toString(16)}",
            launchBehindRequested = launchOutcome.launchBehindRequested,
            launchBehindApplied = launchOutcome.launchBehindApplied,
            launchBehindApi = launchOutcome.launchBehindApi,
            launchBehindFallback = launchOutcome.launchBehindFallback,
            launchBehindError = launchOutcome.launchBehindError,
            restoreAttempted = restoreOutcome?.attempted ?: false,
            restoreSucceeded = restoreOutcome?.restored ?: false,
            restoreDegraded = restoreOutcome?.degraded ?: false,
            restoreApi = resolvedRestoreApi,
            restoreError = restoreOutcome?.error,
            taskAppearanceConfirmed = if (restoreFocus) taskAppeared else null,
            taskAppearanceWaitMs = if (restoreFocus) waitedMs else null,
            display0TaskIdBefore = restoreOutcome?.display0TaskIdBefore ?: d0FgTask?.taskId,
            display0PackageBefore = restoreOutcome?.display0PackageBefore ?: d0FgTask?.packageName,
            focusedDisplayIdBefore = restoreOutcome?.focusedDisplayIdBefore ?: focusedDisplayBefore,
            focusedDisplayIdAfter = resolvedFocusedAfter,
            restoreAttempts = restoreOutcome?.attempts.orEmpty(),
            focusDriftDetected = driftDetectedFlag,
            imeDesyncDetected = imeDesyncDetectedFlag ?: restoreOutcome?.imeDesyncDetected,
            imeHealthyAfter = resolvedImeHealthyAfter,
            imeConnectionHealthyAfter = resolvedImeConnectionHealthyAfter,
            imeInputShownPreserved = resolvedImeInputShownPreserved,
            imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
            imeInputShownAfter = resolvedImeInputShownAfter,
            display0PackageAfter = latestState?.focusedWindowPackage
                ?: runCatching { backend.getDisplay0ForegroundTask()?.packageName ?: backend.getDisplay0ForegroundPackage() }.getOrNull()
                ?: d0FgTask?.packageName,
            imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
            imeDisplayIdAfter = latestState?.ime?.imeDisplayId,
            imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
            imeFocusedWindowPackageAfter = latestState?.ime?.imeFocusedWindowPackage,
            imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
            imeBoundToMethodAfter = latestState?.ime?.imeBoundToMethod,
            moveTaskToFront = false,
        )
    }

    private fun hasLaunchedTaskAppeared(
        afterTasks: List<HiddenApiSupport.DisplayTaskRecord>,
        beforeTaskIds: Set<Int>,
        pkg: String,
    ): Boolean {
        return afterTasks.any { it.taskId !in beforeTaskIds } ||
            afterTasks.any { isSameApplicationPackage(pkg, it.packageName) }
    }

    private fun safeRestoreMainDisplayFocus(
        display0TaskId: Int?,
        display0Package: String?,
        focusedDisplayBefore: Int?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
    ): HiddenApiSupport.FocusRestoreOutcome {
        return try {
            if (baselineState != null) {
                backend.restoreMainDisplayFocusWithBaseline(display0TaskId, display0Package, baselineState)
            } else {
                backend.restoreMainDisplayFocus(display0TaskId, display0Package)
            }
        } catch (t: Throwable) {
            HiddenApiSupport.FocusRestoreOutcome(
                attempted = true,
                restored = false,
                degraded = true,
                error = "exception:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
                display0TaskIdBefore = display0TaskId,
                display0PackageBefore = display0Package,
                focusedDisplayIdBefore = focusedDisplayBefore,
            )
        }
    }

    private fun recordReusedTaskRetention(
        displayId: Int,
        taskId: Int,
        packageName: String,
        keepTaskOnDestroy: Boolean,
        actualTaskPackageName: String? = null,
    ) {
        val pkgKey = packageName.lowercase()
        val actualPkgKey = actualTaskPackageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() && it != pkgKey }
        synchronized(sessionLock) {
            val state = retentionStates.getOrPut(displayId) { DisplayTaskRetentionState() }
            if (keepTaskOnDestroy) {
                state.keptTaskIds.add(taskId)
                state.tempTaskIds.remove(taskId)
                state.packagePolicies[pkgKey] = true
                if (actualPkgKey != null) {
                    state.packagePolicies[actualPkgKey] = true
                }
            } else {
                // 若任务已被显式标记为长任务（例如 Gemini 深度研究），后续默认 launch(keep=false) 复用唤醒时不降级丢失保留标记；
                // 调用方仍可通过 display.destroy(migrate_tasks=false) 强制不回迁。
                if (taskId !in state.keptTaskIds) {
                    state.tempTaskIds.add(taskId)
                    if (!state.packagePolicies.containsKey(pkgKey)) {
                        state.packagePolicies[pkgKey] = false
                    }
                    if (actualPkgKey != null && !state.packagePolicies.containsKey(actualPkgKey)) {
                        state.packagePolicies[actualPkgKey] = false
                    }
                }
            }
        }
    }

    private fun recordLaunchedTasksRetention(
        displayId: Int,
        packageName: String,
        beforeTaskIds: Set<Int>,
        existingTasks: List<HiddenApiSupport.DisplayTaskRecord>,
        afterTasks: List<HiddenApiSupport.DisplayTaskRecord>,
        keepTaskOnDestroy: Boolean,
    ) {
        val pkgKey = packageName.lowercase()
        val diffTasks = afterTasks.filter { it.taskId !in beforeTaskIds }
        synchronized(sessionLock) {
            val state = retentionStates.getOrPut(displayId) { DisplayTaskRetentionState() }
            val hasActiveKeptTaskForPkg = existingTasks.any {
                isSameApplicationPackage(packageName, it.packageName) && it.taskId in state.keptTaskIds
            }
            if (keepTaskOnDestroy) {
                state.packagePolicies[pkgKey] = true
                for (t in diffTasks) {
                    if (isSameApplicationPackage(packageName, t.packageName) || diffTasks.size == 1) {
                        state.keptTaskIds.add(t.taskId)
                        state.tempTaskIds.remove(t.taskId)
                    }
                }
            } else {
                if (!hasActiveKeptTaskForPkg) {
                    state.packagePolicies[pkgKey] = false
                }
                for (t in diffTasks) {
                    if (t.taskId !in state.keptTaskIds) {
                        state.tempTaskIds.add(t.taskId)
                    }
                }
            }
        }
    }

    fun listDisplayTasks(displayId: Int): String {
        requireVirtualDisplayExists(displayId, "listDisplayTasks")
        val rawTasks = backend.listDisplayTasks(displayId)
        var redactedCount = 0
        val sanitized = ArrayList<VirtualDisplayTaskInfo>(rawTasks.size)

        for (task in rawTasks) {
            if (SecurityBlacklist.isSelfPackage(task.packageName) ||
                SecurityBlacklist.isPackageBlacklisted(task.packageName)
            ) {
                redactedCount++
                continue
            }
            if (SecurityBlacklist.isSensitiveActivity(task.packageName, task.activityClassName)) {
                redactedCount++
                sanitized += VirtualDisplayTaskInfo(
                    taskId = task.taskId,
                    packageName = task.packageName,
                    activityName = "[REDACTED]",
                    isForeground = task.isForeground,
                    redacted = true,
                )
                continue
            }
            sanitized += VirtualDisplayTaskInfo(
                taskId = task.taskId,
                packageName = task.packageName,
                activityName = task.activityClassName,
                isForeground = task.isForeground,
                redacted = false,
            )
        }

        return json.encodeToString(
            VirtualDisplayTasksPayload(
                displayId = displayId,
                taskCount = sanitized.size,
                redactedCount = redactedCount,
                tasks = sanitized,
            ),
        )
    }

    fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String {
        requireVirtualDisplayExists(displayId, "switchTaskOnDisplay")
        if (taskId != UNSPECIFIED_TASK_ID && taskId <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay task_id 必须为正整数")
        }
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() }
        if (packageName != null && pkg == null) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay package_name 不可为空白字符串")
        }
        val hasTaskId = taskId > 0
        if (!hasTaskId && pkg == null) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay 需要提供有效 task_id 或 package_name")
        }

        if (pkg != null) {
            if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
                throw IllegalArgumentException(
                    "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标应用命中本地安全黑名单，拒绝切换至虚拟屏前台: $pkg",
                )
            }
            val display0Fg = backend.getDisplay0ForegroundPackage()?.trim()
            if (!display0Fg.isNullOrEmpty() && display0Fg.equals(pkg, ignoreCase = true)) {
                throw IllegalStateException(
                    "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 $pkg 正位于主屏 Display0 前台，拒绝在虚拟屏切换前台以避免窗口栈冲突",
                )
            }
        }

        val tasks = backend.listDisplayTasks(displayId)
        val target = if (hasTaskId) {
            val byId = tasks.firstOrNull { it.taskId == taskId }
                ?: throw IllegalStateException(
                    "${ErrorCodes.ERR_APP_NOT_FOUND}: 虚拟屏 displayId=$displayId 中未找到任务 task_id=$taskId",
                )
            if (pkg != null && !isSameApplicationPackage(pkg, byId.packageName)) {
                throw IllegalArgumentException(
                    "${ErrorCodes.ERR_INVALID_PARAMS}: task_id=$taskId 所属包名 (${byId.packageName}) 与 package_name=$pkg 不一致",
                )
            }
            byId
        } else {
            tasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) }
                ?: tasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) }
                ?: throw IllegalStateException(
                    "${ErrorCodes.ERR_APP_NOT_FOUND}: 虚拟屏 displayId=$displayId 中未找到应用 $pkg 的任务",
                )
        }

        if (SecurityBlacklist.isSelfPackage(target.packageName) ||
            SecurityBlacklist.isPackageBlacklisted(target.packageName)
        ) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标任务命中本地安全黑名单，拒绝切换至虚拟屏前台: ${target.packageName}",
            )
        }
        if (SecurityBlacklist.isSensitiveActivity(target.packageName, target.activityClassName)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标任务正位于敏感 Activity，拒绝切换至虚拟屏前台: ${target.packageName}/${target.activityClassName}",
            )
        }
        val display0Fg = backend.getDisplay0ForegroundPackage()?.trim()
        if (!display0Fg.isNullOrEmpty() && display0Fg.equals(target.packageName, ignoreCase = true)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 ${target.packageName} 正位于主屏 Display0 前台，拒绝在虚拟屏切换前台以避免窗口栈冲突",
            )
        }

        if (!backend.moveTaskToFront(target.taskId, displayId)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: 切换任务至虚拟屏前台失败 (task_id=${target.taskId}, display_id=$displayId)",
            )
        }

        return json.encodeToString(
            VirtualDisplaySwitchResult(
                displayId = displayId,
                taskId = target.taskId,
                packageName = target.packageName,
                activityName = target.activityClassName,
                switched = true,
            ),
        )
    }

    fun injectTap(displayId: Int, x: Float, y: Float): Boolean {
        requireVirtualDisplayExists(displayId, "injectTap")
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectTap 坐标 (x, y) 必须为非负有限数值")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x, y)) {
            return false
        }
        backend.sleepMs(TAP_HOLD_MS)
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x, y)
    }

    fun injectLongPress(
        displayId: Int,
        x: Float,
        y: Float,
        durationMs: Long = DEFAULT_LONG_PRESS_DURATION_MS,
    ): Boolean {
        requireVirtualDisplayExists(displayId, "injectLongPress")
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f ||
            durationMs !in 1L..MAX_SWIPE_DURATION_MS
        ) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectLongPress 坐标与 durationMs 参数非法")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x, y)) {
            return false
        }
        backend.sleepMs(durationMs)
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x, y)
    }

    fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): Boolean {
        requireVirtualDisplayExists(displayId, "injectSwipe")
        if (!x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite() ||
            x1 < 0f || y1 < 0f || x2 < 0f || y2 < 0f || durationMs <= 0L
        ) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectSwipe 坐标与 durationMs 参数非法")
        }
        val steps = buildSwipeSteps(x1, y1, x2, y2, durationMs)
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x1, y1)) {
            return false
        }
        for (step in steps) {
            if (step.delayMs > 0L) {
                backend.sleepMs(step.delayMs)
            }
            val moveTime = backend.uptimeMillis().coerceAtLeast(downTime)
            if (!backend.injectMotionEvent(displayId, MOTION_ACTION_MOVE, downTime, moveTime, step.x, step.y)) {
                runCatching {
                    backend.injectMotionEvent(displayId, MOTION_ACTION_CANCEL, downTime, moveTime, step.x, step.y)
                }
                return false
            }
        }
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x2, y2)
    }

    fun injectKey(displayId: Int, keyCode: Int): Boolean {
        requireVirtualDisplayExists(displayId, "injectKey")
        if (keyCode <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectKey 需要提供有效 keyCode（> 0）")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectKeyEvent(displayId, KEY_ACTION_DOWN, downTime, downTime, keyCode)) {
            return false
        }
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectKeyEvent(displayId, KEY_ACTION_UP, downTime, upTime, keyCode)
    }

    fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 执行 captureFrame")
        }
        if (maxWidth < 0 || quality < 0 || quality > 100) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: captureFrame 参数非法: maxWidth=$maxWidth, quality=$quality")
        }
        val handle = synchronized(sessionLock) { sessions[displayId] }
            ?: throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")

        // 截图前强制校验虚拟屏前台包名与 Activity：命中黑名单或敏感页立即熔断拒绝
        val fg = backend.getDisplayForegroundWindow(displayId)
        when (val guard = SecurityBlacklist.evaluateWindow(fg?.packageName, fg?.activityClassName)) {
            is WindowGuardResult.Blocked -> {
                throw IllegalStateException("${guard.code}: ${guard.reason} (displayId=$displayId)")
            }
            WindowGuardResult.Allowed -> Unit
        }

        val targetQuality = if (quality == 0) DEFAULT_CAPTURE_QUALITY else quality
        return handle.captureFrame(maxWidth, targetQuality)
    }

    fun queryAppOps(packageName: String?, hours: Int): String {
        if (hours <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: queryAppOps hours 必须大于 0: hours=$hours")
        }
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        return backend.queryAppOps(pkgFilter, hours)
    }

    fun queryBatteryStats(packageName: String?, topN: Int): String {
        if (topN !in BatteryStatsDumpParser.MIN_TOP_N..BatteryStatsDumpParser.MAX_TOP_N) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_INVALID_PARAMS}: queryBatteryStats topN 必须在 ${BatteryStatsDumpParser.MIN_TOP_N}..${BatteryStatsDumpParser.MAX_TOP_N} 之间: topN=$topN",
            )
        }
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        return backend.queryBatteryStats(pkgFilter, topN)
    }

    fun probeMainDisplayFocusAndIme(): String {
        return json.encodeToString(probeMainDisplayFocusAndImeInternal())
    }

    internal fun probeMainDisplayFocusAndImeInternal(): MainDisplayFocusAndImeReport {
        val d0Task = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        val d0Pkg = d0Task?.packageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val state = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
            ?: runCatching { backend.getFocusedDisplayId() }
                .getOrNull()
                ?.let { HiddenApiSupport.MainDisplayFocusAndImeState(focusedDisplayId = it) }
        return MainDisplayFocusAndImeReport.fromState(
            state = state,
            display0TaskId = d0Task?.taskId,
            display0Package = d0Pkg,
        )
    }

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baselineJson: String?,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean = false,
    ): String {
        val baselineReport = baselineJson?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            runCatching { decodeJson.decodeFromString<MainDisplayFocusAndImeReport>(raw) }.getOrNull()
        }
        return json.encodeToString(
            recoverMainDisplayImeBindingInternal(
                virtualDisplayId = virtualDisplayId,
                baselineReport = baselineReport,
                allowFocusBounce = allowFocusBounce,
                bounceOnImeInputHidden = bounceOnImeInputHidden,
            ),
        )
    }

    internal fun recoverMainDisplayImeBindingInternal(
        virtualDisplayId: Int,
        baselineReport: MainDisplayFocusAndImeReport? = null,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean = false,
    ): ImeBindingRecoveryReport {
        if (virtualDisplayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$virtualDisplayId 执行 IME 绑定恢复")
        }
        val d0Task = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        val resolvedD0TaskId = baselineReport?.display0TaskId?.takeIf { it > 0 } ?: d0Task?.taskId
        val resolvedD0Pkg = baselineReport?.display0Package?.trim()?.takeIf { it.isNotEmpty() }
            ?: d0Task?.packageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val baselineState = baselineReport?.toState()
        val outcome = backend.recoverMainDisplayImeBinding(
            virtualDisplayId = virtualDisplayId,
            display0TaskId = resolvedD0TaskId,
            display0Package = resolvedD0Pkg,
            baselineState = baselineState,
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = bounceOnImeInputHidden,
        )
        val imeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
            before = baselineReport?.imeInputShown ?: outcome.stateBefore?.ime?.imeInputShown,
            after = outcome.stateAfter?.ime?.imeInputShown,
        )
        return ImeBindingRecoveryReport(
            virtualDisplayId = virtualDisplayId,
            attempted = outcome.attempted,
            recovered = outcome.recovered,
            degraded = outcome.degraded,
            triggerReason = outcome.triggerReason,
            regularRestoreAttempted = outcome.regularRestoreAttempted,
            regularRestoreSucceeded = outcome.regularRestoreSucceeded,
            regularRestoreApi = outcome.regularRestoreOutcome?.api,
            regularRestoreError = outcome.regularRestoreOutcome?.error,
            regularRestoreAttempts = outcome.regularRestoreOutcome?.attempts.orEmpty(),
            bounceTriggered = outcome.bounceTriggered,
            bounceTriggerReason = outcome.bounceTriggerReason,
            bounceSucceeded = outcome.bounceSucceeded,
            bounceStrategy = outcome.bounceStrategy,
            bounceError = outcome.bounceError,
            bounceAttempts = outcome.bounceAttempts,
            skippedReason = outcome.skippedReason,
            imeInputShownPreserved = imeInputShownPreserved,
            imeInputShownAfter = outcome.stateAfter?.ime?.imeInputShown,
            stateBefore = MainDisplayFocusAndImeReport.fromState(
                state = outcome.stateBefore,
                display0TaskId = resolvedD0TaskId,
                display0Package = resolvedD0Pkg,
            ),
            stateAfter = MainDisplayFocusAndImeReport.fromState(
                state = outcome.stateAfter,
                display0TaskId = resolvedD0TaskId,
                display0Package = resolvedD0Pkg,
            ),
        )
    }

    private val decodeJson = Json {
        ignoreUnknownKeys = true
    }

    private fun requireVirtualDisplayExists(displayId: Int, actionName: String) {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 执行 $actionName")
        }
        val exists = synchronized(sessionLock) { sessions.containsKey(displayId) } ||
            backend.displayExists(displayId)
        if (!exists) {
            throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")
        }
    }

    internal data class SwipeStep(
        val x: Float,
        val y: Float,
        val delayMs: Long,
    )

    companion object {
        internal const val MOTION_ACTION_DOWN = 0
        internal const val MOTION_ACTION_UP = 1
        internal const val MOTION_ACTION_MOVE = 2
        internal const val MOTION_ACTION_CANCEL = 3
        internal const val KEY_ACTION_DOWN = 0
        internal const val KEY_ACTION_UP = 1

        internal const val TAP_HOLD_MS = 16L
        internal const val DEFAULT_LONG_PRESS_DURATION_MS = 650L
        internal const val TARGET_SWIPE_STEP_MS = 12L
        internal const val MAX_SWIPE_STEP_MS = 16L
        internal const val MAX_SWIPE_DURATION_MS = 60_000L
        internal const val DEFAULT_CAPTURE_QUALITY = 80
        internal const val UNSPECIFIED_TASK_ID = -1
        internal const val MIGRATE_POLICY_AUTO = "auto"
        internal const val MIGRATE_POLICY_ALL = "all"
        internal const val MIGRATE_POLICY_NONE = "none"

        internal const val FOCUS_MODE_DEFAULT = "default"
        internal const val FOCUS_MODE_LAUNCH_BEHIND = "launch_behind"
        internal const val FOCUS_MODE_RESTORE_MAIN_FOCUS = "restore_main_focus"
        internal const val FOCUS_MODE_LAUNCH_BEHIND_RESTORE = "launch_behind_restore"
        internal const val DEFAULT_FOCUS_MODE = FOCUS_MODE_LAUNCH_BEHIND_RESTORE
        internal const val DEFAULT_IME_POLICY_MODE = HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE
        internal val SUPPORTED_FOCUS_MODES = setOf(
            FOCUS_MODE_DEFAULT,
            FOCUS_MODE_LAUNCH_BEHIND,
            FOCUS_MODE_RESTORE_MAIN_FOCUS,
            FOCUS_MODE_LAUNCH_BEHIND_RESTORE,
        )

        internal const val FOCUS_RESTORE_POLL_MAX_MS = 400L
        internal const val FOCUS_RESTORE_POLL_STEP_MS = 50L
        internal const val FOCUS_RESTORE_INITIAL_SETTLE_MS = 80L
        internal const val FOCUS_RESTORE_POST_APPEAR_SETTLE_MS = 50L
        internal const val FOCUS_RESTORE_REUSE_SETTLE_MS = 80L
        internal const val DESTROY_FOCUS_RECHECK_DELAY_MS = 100L
        internal const val LAUNCH_API_ALREADY_FOREGROUND_REUSED = "already_foreground_reused"
        internal const val RESTORE_API_SKIPPED_ALREADY_FOREGROUND = "skipped_already_foreground"
        internal const val RESTORE_API_SKIPPED_NO_FOCUS_DRIFT = "skipped_no_focus_drift"

        /**
         * 可扩展的应用包名别名等价表：同一集合内的包名在「同一虚拟屏内任务复用判定」中视为同一应用。
         * - Gemini 独立启动器包 com.google.android.apps.bard 实际运行在 com.google.android.googlequicksearchbox 任务内。
         */
        internal val PACKAGE_ALIAS_GROUPS: List<Set<String>> = listOf(
            setOf(
                "com.google.android.apps.bard",
                "com.google.android.googlequicksearchbox",
            ),
        )

        private val DEFAULT_PACKAGE_ALIAS_LOOKUP: Map<String, Set<String>> =
            buildPackageAliasLookup(PACKAGE_ALIAS_GROUPS)

        internal fun buildPackageAliasLookup(groups: List<Set<String>>): Map<String, Set<String>> {
            val lookup = LinkedHashMap<String, MutableSet<String>>()
            for (group in groups) {
                val normalized = group.mapNotNull { it.trim().lowercase().takeIf(String::isNotEmpty) }.toSet()
                if (normalized.size < 2) continue
                for (pkg in normalized) {
                    lookup.getOrPut(pkg) { LinkedHashSet() }.addAll(normalized)
                }
            }
            return lookup.mapValues { it.value.toSet() }
        }

        internal fun isSameApplicationPackage(
            requestedPackage: String?,
            candidatePackage: String?,
            aliasLookup: Map<String, Set<String>> = DEFAULT_PACKAGE_ALIAS_LOOKUP,
        ): Boolean {
            val req = requestedPackage?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
            val cand = candidatePackage?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
            if (req == cand) return true
            return aliasLookup[req]?.contains(cand) == true
        }

        internal fun normalizeFocusMode(raw: String?): String? {
            if (raw == null) return DEFAULT_FOCUS_MODE
            val cleaned = raw.trim().lowercase()
            if (cleaned.isEmpty()) return DEFAULT_FOCUS_MODE
            return cleaned.takeIf { it in SUPPORTED_FOCUS_MODES }
        }

        internal fun isLaunchBehindMode(mode: String): Boolean =
            mode == FOCUS_MODE_LAUNCH_BEHIND || mode == FOCUS_MODE_LAUNCH_BEHIND_RESTORE

        internal fun isRestoreMainFocusMode(mode: String): Boolean =
            mode == FOCUS_MODE_RESTORE_MAIN_FOCUS || mode == FOCUS_MODE_LAUNCH_BEHIND_RESTORE

        internal fun buildSwipeSteps(
            x1: Float,
            y1: Float,
            x2: Float,
            y2: Float,
            durationMs: Long,
        ): List<SwipeStep> {
            val safeDuration = durationMs.coerceIn(1L, MAX_SWIPE_DURATION_MS)
            val steps = if (safeDuration <= MAX_SWIPE_STEP_MS) {
                1
            } else {
                ((safeDuration + TARGET_SWIPE_STEP_MS - 1L) / TARGET_SWIPE_STEP_MS).toInt()
            }
            var prevElapsed = 0L
            return (1..steps).map { i ->
                val elapsed = (safeDuration * i) / steps
                val delay = (elapsed - prevElapsed).coerceAtLeast(0L)
                prevElapsed = elapsed
                val fraction = i.toFloat() / steps.toFloat()
                SwipeStep(
                    x = x1 + (x2 - x1) * fraction,
                    y = y1 + (y2 - y1) * fraction,
                    delayMs = delay,
                )
            }
        }
    }
}

/**
 * 运行在 Shizuku 高权限独立进程中的 UserService（第三阶段小包 2 + 小包 3）。
 *
 * 已实现能力：
 * - ping：返回服务进程健康状态；
 * - createVirtualDisplay：基于 uid 感知的 FakeContext（uid=2000 为 com.android.shell，uid=0 为 root）创建虚拟屏并持续挂载 RGBA_8888 ImageReader；
 * - destroyVirtualDisplay / destroy：释放 VirtualDisplay 与 ImageReader；
 * - launchAppOnDisplay：校验黑名单与 Display0 前台冲突后，通过 ActivityOptions.setLaunchDisplayId + NEW_TASK 启动应用；
 * - injectTap / injectSwipe / injectKey：反射 InputManagerGlobal.injectInputEvent + setDisplayId 定向注入虚拟屏；
 * - captureFrame：校验虚拟屏前台非黑名单/非敏感 Activity 后，读取 ImageReader 最新帧裁剪 rowStride 并压缩 JPEG。
 */
class MuseShizukuUserService private constructor(
    backend: VirtualDisplayBackend,
) : IMuseShizukuService.Stub() {

    constructor() : this(AndroidVirtualDisplayBackend(null))

    constructor(context: Context) : this(AndroidVirtualDisplayBackend(context))

    private val core = MuseShizukuServiceCore(
        backend = backend,
        virtualDisplayFlagsProvider = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
        virtualDisplayFlagsForOwnFocusProvider = { ownFocus ->
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = ownFocus)
        },
    )

    override fun destroy() {
        core.releaseAllResources()
        exitProcess(0)
    }

    override fun ping(): String = core.ping()

    override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int =
        core.createVirtualDisplay(name, width, height, densityDpi)

    override fun createVirtualDisplayWithReport(name: String?, width: Int, height: Int, densityDpi: Int): String =
        core.createVirtualDisplayWithReport(name, width, height, densityDpi)

    override fun createVirtualDisplayWithOptions(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
    ): String = core.createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus = ownFocus)

    override fun createVirtualDisplayWithImePolicy(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
        imePolicyMode: String?,
    ): String = core.createVirtualDisplayWithReport(
        name = name,
        width = width,
        height = height,
        densityDpi = densityDpi,
        ownFocus = ownFocus,
        imePolicyMode = imePolicyMode,
    )

    override fun destroyVirtualDisplay(displayId: Int): Boolean =
        core.destroyVirtualDisplay(displayId)

    override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean =
        core.launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = false)

    override fun launchAppOnDisplayWithOptions(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
    ): Boolean = core.launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = keepTaskOnDestroy)

    override fun launchAppOnDisplayWithFocusMode(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
        focusMode: String?,
    ): String = core.launchAppOnDisplayWithFocusMode(
        packageName = packageName,
        activityName = activityName,
        displayId = displayId,
        keepTaskOnDestroy = keepTaskOnDestroy,
        focusMode = focusMode,
    )

    override fun injectTap(displayId: Int, x: Float, y: Float): Boolean =
        core.injectTap(displayId, x, y)

    override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long): Boolean =
        core.injectLongPress(displayId, x, y, durationMs)

    override fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): Boolean = core.injectSwipe(displayId, x1, y1, x2, y2, durationMs)

    override fun injectKey(displayId: Int, keyCode: Int): Boolean =
        core.injectKey(displayId, keyCode)

    override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? =
        core.captureFrame(displayId, maxWidth, quality)

    override fun queryAppOps(packageName: String?, hours: Int): String =
        core.queryAppOps(packageName, hours)

    override fun listDisplayTasks(displayId: Int): String =
        core.listDisplayTasks(displayId)

    override fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String =
        core.switchTaskOnDisplay(displayId, taskId, packageName)

    override fun wakeVirtualDisplayIfNeeded(displayId: Int): String =
        core.wakeVirtualDisplayIfNeeded(displayId)

    override fun destroyVirtualDisplayWithMigration(displayId: Int): String =
        core.destroyVirtualDisplayWithMigration(displayId, migrateTasks = null)

    override fun destroyVirtualDisplayWithPolicy(displayId: Int, migratePolicy: String?): String {
        val migrateTasks = when (migratePolicy?.trim()?.lowercase()) {
            "all", "true" -> true
            "none", "false" -> false
            else -> null
        }
        return core.destroyVirtualDisplayWithMigration(displayId, migrateTasks = migrateTasks)
    }

    override fun getDisplayPowerState(displayId: Int): String =
        core.getDisplayPowerState(displayId)

    override fun queryBatteryStats(packageName: String?, topN: Int): String =
        core.queryBatteryStats(packageName, topN)

    override fun probeMainDisplayFocusAndIme(): String =
        core.probeMainDisplayFocusAndIme()

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baselineJson: String?,
        allowFocusBounce: Boolean,
    ): String = core.recoverMainDisplayImeBinding(
        virtualDisplayId = virtualDisplayId,
        baselineJson = baselineJson,
        allowFocusBounce = allowFocusBounce,
        bounceOnImeInputHidden = false,
    )

    override fun recoverMainDisplayImeBindingWithOptions(
        virtualDisplayId: Int,
        baselineJson: String?,
        allowFocusBounce: Boolean,
        bounceOnImeInputHidden: Boolean,
    ): String = core.recoverMainDisplayImeBinding(
        virtualDisplayId = virtualDisplayId,
        baselineJson = baselineJson,
        allowFocusBounce = allowFocusBounce,
        bounceOnImeInputHidden = bounceOnImeInputHidden,
    )

    companion object {
        const val DEFAULT_VIRTUAL_DISPLAY_NAME = "muse-vd"
    }
}
