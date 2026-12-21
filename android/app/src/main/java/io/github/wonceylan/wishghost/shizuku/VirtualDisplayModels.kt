package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.service.UiTreePayload
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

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

@Serializable
data class UiAutomationTreeFallbackResult(
    @SerialName("display_id") val displayId: Int,
    val ok: Boolean = false,
    val source: String = SOURCE_UIAUTOMATION_FALLBACK,
    @SerialName("error_code") val errorCode: String? = null,
    @SerialName("error_message") val errorMessage: String? = null,
    @SerialName("timed_out") val timedOut: Boolean = false,
    @SerialName("elapsed_ms") val elapsedMs: Long = 0L,
    val api: String? = null,
    val diagnostic: String? = null,
    val payload: UiTreePayload? = null,
) {
    companion object {
        const val SOURCE_UIAUTOMATION_FALLBACK = "uiautomation_fallback"
    }
}

@Serializable
data class DeviceWakeResult(
    val ok: Boolean = false,
    val woken: Boolean = false,
    @SerialName("already_awake") val alreadyAwake: Boolean = false,
    @SerialName("interactive_before") val interactiveBefore: Boolean? = null,
    @SerialName("interactive_after") val interactiveAfter: Boolean? = null,
    val method: String? = null,
    @SerialName("attempted_methods") val attemptedMethods: List<String> = emptyList(),
    @SerialName("elapsed_ms") val elapsedMs: Long = 0L,
    @SerialName("error_code") val errorCode: String? = null,
    @SerialName("error_message") val errorMessage: String? = null,
    val diagnostic: String? = null,
) {
    companion object {
        const val METHOD_AUTO = "auto"
        const val METHOD_POWER_MANAGER = "power_manager"
        const val METHOD_KEYCODE_WAKEUP = "keycode_wakeup"
        const val METHOD_ALREADY_INTERACTIVE = "already_interactive"
        const val DEFAULT_REASON = "muse_device_wake"
        const val MAX_REASON_LENGTH = 64
        val ALLOWED_METHODS: Set<String> = setOf(
            METHOD_AUTO,
            METHOD_POWER_MANAGER,
            METHOD_KEYCODE_WAKEUP,
        )
    }
}

