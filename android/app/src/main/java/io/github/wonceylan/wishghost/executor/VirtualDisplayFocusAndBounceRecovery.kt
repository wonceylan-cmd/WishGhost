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
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.ACTION_DISPLAY_IME_RECOVERY
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.AUDIT_RESULT_DEGRADED
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.INPUT_RECHECK_DELAY_150_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.INPUT_RECHECK_DELAYS_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.SWITCH_APP_BOUNCE_DELAY_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.SWITCH_APP_BOUNCE_COOLDOWN_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.focusImeReportToJson
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.imeRecoveryReportToJson

internal data class InputImeStageSnapshot(
    val delayMs: Long,
    val probeAvailable: Boolean,
    val driftDetected: Boolean,
    val focusDrifted: Boolean?,
    val imeBindingDrifted: Boolean?,
    val imeInputShownHidden: Boolean?,
    val driftReasons: List<String>,
    val state: MainDisplayFocusAndImeReport?,
    val recoveryTriggered: Boolean,
    val recovery: ImeBindingRecoveryReport?,
) {
    fun toJsonObject(): JsonObject = buildJsonObject {
        put("delay_ms", delayMs)
        put("probe_available", probeAvailable)
        put("drift_detected", driftDetected)
        if (focusDrifted != null) put("focus_drifted", focusDrifted)
        if (imeBindingDrifted != null) put("ime_binding_drifted", imeBindingDrifted)
        if (imeInputShownHidden != null) put("ime_input_shown_hidden", imeInputShownHidden)
        if (driftReasons.isNotEmpty()) {
            put("drift_reasons", buildJsonArray { driftReasons.forEach { add(JsonPrimitive(it)) } })
        }
        if (state != null) {
            put("state", focusImeReportToJson(state))
        }
        put("recovery_triggered", recoveryTriggered)
        if (recovery != null) {
            put("recovery", imeRecoveryReportToJson(recovery))
        }
    }
}

internal data class InputImeFocusAudit(
    val probeAvailable: Boolean,
    val baseline: MainDisplayFocusAndImeReport?,
    val rechecks: List<InputImeStageSnapshot>,
    val driftDetected: Boolean,
    val recoveryTriggered: Boolean,
    val recoverySucceeded: Boolean?,
    val bounceTriggered: Boolean,
    val bounceSucceeded: Boolean?,
    val bounceTriggerReason: String?,
    val bounceStrategy: String?,
    val overlayType: String?,
    val overlayTriggered: Boolean?,
    val overlayAdded: Boolean?,
    val overlayWindowFocused: Boolean?,
    val overlayRemoved: Boolean?,
    val overlayDwellMs: Long?,
    val overlayError: String?,
    val finalState: MainDisplayFocusAndImeReport?,
    val finalBindingHealthy: Boolean?,
    val imeInputShownPreserved: Boolean?,
    val auditSuffix: String,
) {
    fun toJsonObject(): JsonObject = buildJsonObject {
        put("probe_available", probeAvailable)
        if (baseline != null) {
            put("baseline", focusImeReportToJson(baseline))
        }
        put("rechecks", buildJsonArray { rechecks.forEach { add(it.toJsonObject()) } })
        put("drift_detected", driftDetected)
        put("recovery_triggered", recoveryTriggered)
        if (recoverySucceeded != null) put("recovery_succeeded", recoverySucceeded)
        put("bounce_triggered", bounceTriggered)
        if (bounceSucceeded != null) put("bounce_succeeded", bounceSucceeded)
        if (bounceTriggerReason != null) put("bounce_trigger_reason", bounceTriggerReason)
        if (bounceStrategy != null) put("bounce_strategy", bounceStrategy)
        if (overlayType != null) put("overlay_type", overlayType)
        if (overlayTriggered != null) put("overlay_triggered", overlayTriggered)
        if (overlayAdded != null) put("overlay_added", overlayAdded)
        if (overlayWindowFocused != null) put("overlay_window_focused", overlayWindowFocused)
        if (overlayRemoved != null) put("overlay_removed", overlayRemoved)
        if (overlayDwellMs != null) put("overlay_dwell_ms", overlayDwellMs)
        if (overlayError != null) put("overlay_error", overlayError)
        if (finalState != null) put("final_state", focusImeReportToJson(finalState))
        if (finalBindingHealthy != null) put("final_binding_healthy", finalBindingHealthy)
        if (imeInputShownPreserved != null) put("ime_input_shown_preserved", imeInputShownPreserved)
        baseline?.focusedDisplayId?.let { put("focused_display_id_before", it) }
        finalState?.focusedDisplayId?.let { put("focused_display_id_after", it) }
        (baseline?.display0Package ?: baseline?.focusedWindowPackage)?.let { put("display0_package_before", it) }
        (finalState?.display0Package ?: finalState?.focusedWindowPackage)?.let { put("display0_package_after", it) }
        baseline?.imeDisplayId?.let { put("ime_display_id_before", it) }
        finalState?.imeDisplayId?.let { put("ime_display_id_after", it) }
        baseline?.imeFocusedWindowPackage?.let { put("ime_focused_window_package_before", it) }
        finalState?.imeFocusedWindowPackage?.let { put("ime_focused_window_package_after", it) }
        baseline?.imeBoundToMethod?.let { put("ime_bound_to_method_before", it) }
        finalState?.imeBoundToMethod?.let { put("ime_bound_to_method_after", it) }
        baseline?.imeInputShown?.let { put("ime_input_shown_before", it) }
        finalState?.imeInputShown?.let { put("ime_input_shown_after", it) }
    }
}

internal fun VirtualDisplayActionHandlers.isSameMainDisplayTaskAndPackage(
    baseline: MainDisplayFocusAndImeReport,
    current: MainDisplayFocusAndImeReport,
): Boolean {
    val baseTaskId = baseline.display0TaskId?.takeIf { it > 0 }
    val curTaskId = current.display0TaskId?.takeIf { it > 0 }
    if (baseTaskId != null && curTaskId != null && baseTaskId != curTaskId) {
        return false
    }
    val basePkg = baseline.display0Package?.trim()?.takeIf { it.isNotEmpty() }
        ?: baseline.focusedWindowPackage?.trim()?.takeIf { it.isNotEmpty() }
    val curD0Pkg = current.display0Package?.trim()?.takeIf { it.isNotEmpty() }
    if (basePkg != null && curD0Pkg != null && !basePkg.equals(curD0Pkg, ignoreCase = true)) {
        return false
    }
    if (curTaskId == null &&
        baseTaskId != null &&
        (current.focusedRootTaskDisplayId == null || current.focusedRootTaskDisplayId == HiddenApiSupport.DEFAULT_DISPLAY_ID) &&
        current.focusedRootTaskId != null &&
        current.focusedRootTaskId > 0 &&
        current.focusedRootTaskId != baseTaskId
    ) {
        return false
    }
    if (curD0Pkg == null &&
        basePkg != null &&
        (current.focusedDisplayId == null || current.focusedDisplayId == HiddenApiSupport.DEFAULT_DISPLAY_ID) &&
        !current.focusedWindowPackage.isNullOrBlank() &&
        !current.focusedWindowPackage.equals(basePkg, ignoreCase = true)
    ) {
        return false
    }
    return true
}

internal data class SwitchAppBounceReport(
    val evaluated: Boolean,
    val moveTaskToFront: Boolean,
    val triggered: Boolean,
    val succeeded: Boolean? = null,
    val reason: String,
    val skipReason: String? = null,
    val delayMs: Long = 0L,
    val cooldownMs: Long = SWITCH_APP_BOUNCE_COOLDOWN_MS,
    val cooldownRemainingMs: Long? = null,
    val strategy: String? = null,
    val overlayType: String? = null,
    val overlayAdded: Boolean? = null,
    val overlayWindowFocused: Boolean? = null,
    val overlayRemoved: Boolean? = null,
    val overlayDwellMs: Long? = null,
    val overlayForceRemoved: Boolean? = null,
    val overlayForceRemoveReason: String? = null,
    val overlayError: String? = null,
    val imeInputShownAfter: Boolean? = null,
    val imeInputShownPreservedAfter: Boolean? = null,
) {
    fun toJsonObject(): JsonObject = buildJsonObject {
        put("evaluated", evaluated)
        put("move_task_to_front", moveTaskToFront)
        put("triggered", triggered)
        if (succeeded != null) put("succeeded", succeeded)
        put("reason", reason)
        if (skipReason != null) put("skip_reason", skipReason)
        put("delay_ms", delayMs)
        put("cooldown_ms", cooldownMs)
        if (cooldownRemainingMs != null) put("cooldown_remaining_ms", cooldownRemainingMs)
        if (strategy != null) put("strategy", strategy)
        if (overlayType != null) put("overlay_type", overlayType)
        if (overlayAdded != null) put("overlay_added", overlayAdded)
        if (overlayWindowFocused != null) put("overlay_window_focused", overlayWindowFocused)
        if (overlayRemoved != null) put("overlay_removed", overlayRemoved)
        if (overlayDwellMs != null) put("overlay_dwell_ms", overlayDwellMs)
        if (overlayForceRemoved != null) put("overlay_force_removed", overlayForceRemoved)
        if (overlayForceRemoveReason != null) put("overlay_force_remove_reason", overlayForceRemoveReason)
        if (overlayError != null) put("overlay_error", overlayError)
        if (imeInputShownAfter != null) put("ime_input_shown_after", imeInputShownAfter)
        if (imeInputShownPreservedAfter != null) put("ime_input_shown_preserved_after", imeInputShownPreservedAfter)
    }
}

internal fun VirtualDisplayActionHandlers.recordBounceTimestamp(timestampMs: Long = nowMsProvider()) {
    synchronized(bounceCooldownLock) {
        lastBounceAtMs = timestampMs
    }
}

internal fun VirtualDisplayActionHandlers.cooldownRemainingMs(nowMs: Long): Long {
    val last = synchronized(bounceCooldownLock) { lastBounceAtMs } ?: return 0L
    val elapsed = (nowMs - last).coerceAtLeast(0L)
    return if (elapsed <= SWITCH_APP_BOUNCE_COOLDOWN_MS) {
        (SWITCH_APP_BOUNCE_COOLDOWN_MS - elapsed) + 1L
    } else {
        0L
    }
}

internal fun VirtualDisplayActionHandlers.isReportMainDisplayFocusRestored(report: VirtualDisplayLaunchResult): Boolean {
    if (report.focusedDisplayIdAfter != HiddenApiSupport.DEFAULT_DISPLAY_ID) return false
    if (report.restoreAttempted && !report.restoreSucceeded) return false
    if (report.imeDisplayIdAfter != null && report.imeDisplayIdAfter != HiddenApiSupport.DEFAULT_DISPLAY_ID) return false
    if (report.imeConnectionHealthyAfter == false) return false
    return true
}

internal fun VirtualDisplayActionHandlers.evaluateAndRunSwitchAppBounceAfterLaunch(
    displayId: Int,
    packageName: String,
    report: VirtualDisplayLaunchResult,
): SwitchAppBounceReport {
    val hadMoveTaskToFront = report.moveTaskToFront
        ?: (report.launchApi?.contains("moveTaskToFront", ignoreCase = true) == true)
    if (!hadMoveTaskToFront) {
        return SwitchAppBounceReport(
            evaluated = false,
            moveTaskToFront = false,
            triggered = false,
            reason = "no_move_task_to_front",
            skipReason = "no_move_task_to_front",
            delayMs = 0L,
        )
    }

    // 门控1：仅当基线键盘已打开 (ime_input_shown_before == true) 时才触发补救；
    // 不再要求 ime_input_shown_preserved == true（切应用 moveTaskToFront 收掉键盘时正是需要弹回的场景）；
    // 基线未打开键盘 (false) 或未知 (null) 时绝不触发、绝不强弹。
    if (report.imeInputShownBefore != true) {
        val skipReason = if (report.imeInputShownBefore == false) {
            "baseline_keyboard_not_shown"
        } else {
            "baseline_keyboard_unknown"
        }
        return SwitchAppBounceReport(
            evaluated = true,
            moveTaskToFront = true,
            triggered = false,
            reason = skipReason,
            skipReason = skipReason,
            delayMs = 0L,
        )
    }

    // 门控2：距上次 Bounce 冷却 > 500ms 防抖
    val cooldownBeforeDelay = cooldownRemainingMs(nowMsProvider())
    if (cooldownBeforeDelay > 0L) {
        return SwitchAppBounceReport(
            evaluated = true,
            moveTaskToFront = true,
            triggered = false,
            reason = "cooldown_active",
            skipReason = "cooldown_active",
            delayMs = 0L,
            cooldownRemainingMs = cooldownBeforeDelay,
        )
    }

    // 门控3（前置确认）：确认主屏 Display 0 已恢复焦点，避免与未恢复状态撞车
    if (!isReportMainDisplayFocusRestored(report)) {
        return SwitchAppBounceReport(
            evaluated = true,
            moveTaskToFront = true,
            triggered = false,
            reason = "main_display_focus_not_restored",
            skipReason = "main_display_focus_not_restored",
            delayMs = 0L,
        )
    }

    // 延迟约 100ms 事后补救，避免在 moveTaskToFront 刚发出瞬间撞车
    val delayStartedAtMs = nowMsProvider()
    runCatching { sleepMs(SWITCH_APP_BOUNCE_DELAY_MS) }
    val elapsedDelayMs = (nowMsProvider() - delayStartedAtMs).coerceAtLeast(0L)
    val reportedDelayMs = if (elapsedDelayMs > 0L) elapsedDelayMs else SWITCH_APP_BOUNCE_DELAY_MS

    // 门控3（延迟后复核）：若探针可用，再次确认主屏 Display 0 仍持有焦点
    val postDelayProbe = when (val probeRes = runCatching { shizukuOps.probeMainDisplayFocusAndIme() }.getOrNull()) {
        is ShizukuOperationResult.Success -> probeRes.value.takeIf { it.available }
        else -> null
    }
    if (postDelayProbe != null) {
        val mainDisplayFocusedAfterDelay = postDelayProbe.focusedDisplayId == HiddenApiSupport.DEFAULT_DISPLAY_ID &&
            (postDelayProbe.focusedRootTaskDisplayId == null ||
                postDelayProbe.focusedRootTaskDisplayId == HiddenApiSupport.DEFAULT_DISPLAY_ID) &&
            (postDelayProbe.imeDisplayId == null ||
                postDelayProbe.imeDisplayId == HiddenApiSupport.DEFAULT_DISPLAY_ID)
        if (!mainDisplayFocusedAfterDelay) {
            return SwitchAppBounceReport(
                evaluated = true,
                moveTaskToFront = true,
                triggered = false,
                reason = "main_display_focus_not_restored",
                skipReason = "main_display_focus_not_restored",
                delayMs = reportedDelayMs,
            )
        }
    }

    // 门控2（并发二次校验）：确保延迟期间没有刚触发过 Bounce
    val cooldownAfterDelay = cooldownRemainingMs(nowMsProvider())
    if (cooldownAfterDelay > 0L) {
        return SwitchAppBounceReport(
            evaluated = true,
            moveTaskToFront = true,
            triggered = false,
            reason = "cooldown_active",
            skipReason = "cooldown_active",
            delayMs = reportedDelayMs,
            cooldownRemainingMs = cooldownAfterDelay,
        )
    }

    // 门控4：复用 MainDisplayOverlayBounceHelper（1x1 透明悬浮窗，拿焦点后 <=100ms 强制移除 + finally/超时熔断）
    val overlayOutcome = runCatching {
        invokeMainDisplayOverlayBounce(
            durationMs = MainDisplayOverlayBounceOutcome.MIN_DWELL_MS,
            maxPostFocusDwellMs = MainDisplayOverlayBounceOutcome.MAX_POST_FOCUS_DWELL_MS,
        )
    }.getOrElse { err ->
        MainDisplayOverlayBounceOutcome(
            overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
            triggered = true,
            added = false,
            removed = false,
            error = "overlay_exception:${err.javaClass.simpleName}:${err.message ?: "unknown"}",
        )
    }

    val postBounceProbe = when (val probeRes = runCatching { shizukuOps.probeMainDisplayFocusAndIme() }.getOrNull()) {
        is ShizukuOperationResult.Success -> probeRes.value.takeIf { it.available }
        else -> null
    }
    val imeShownAfterBounce = postBounceProbe?.imeInputShown
    val preservedAfterBounce = HiddenApiSupport.computeImeInputShownPreserved(
        before = report.imeInputShownBefore,
        after = imeShownAfterBounce,
    )

    val triggerReason = when (report.imeInputShownAfter) {
        false -> "move_task_to_front_baseline_ime_hidden_remediation"
        true -> "move_task_to_front_preserved_ime_remediation"
        null -> "move_task_to_front_baseline_ime_remediation"
    }

    val recoveryCode = if (overlayOutcome.succeeded) ErrorCodes.OK else AUDIT_RESULT_DEGRADED
    val recoverySummary = buildString {
        append("display.ime_recovery ")
        append(if (recoveryCode == ErrorCodes.OK) "成功" else "降级")
        append("：scene=switch_app_move_task_to_front")
        append(", display_id=").append(displayId)
        append(", pkg=").append(packageName)
        append(", bounce_triggered=true")
        append(", bounce_reason=").append(triggerReason)
        append(", bounce_succeeded=").append(overlayOutcome.succeeded)
        append(", bounce_strategy=").append(MainDisplayOverlayBounceOutcome.STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE)
        append(", delay_ms=").append(reportedDelayMs)
        append(", overlay_type=").append(overlayOutcome.overlayType)
        append(", overlay_added=").append(overlayOutcome.added)
        append(", overlay_removed=").append(overlayOutcome.removed)
        if (overlayOutcome.dwellMs != null) {
            append(", overlay_dwell_ms=").append(overlayOutcome.dwellMs)
        }
        if (overlayOutcome.windowFocused != null) {
            append(", overlay_focused=").append(overlayOutcome.windowFocused)
        }
        if (overlayOutcome.forceRemoved) {
            append(", overlay_force_removed=true")
            if (!overlayOutcome.forceRemoveReason.isNullOrBlank()) {
                append(", overlay_force_reason=").append(overlayOutcome.forceRemoveReason)
            }
        }
        if (!overlayOutcome.error.isNullOrBlank()) {
            append(", overlay_error=").append(overlayOutcome.error)
        }
        if (imeShownAfterBounce != null) {
            append(", ime_shown_after=").append(imeShownAfterBounce)
        }
    }
    runCatching { auditLogger(ACTION_DISPLAY_IME_RECOVERY, recoveryCode, recoverySummary) }

    return SwitchAppBounceReport(
        evaluated = true,
        moveTaskToFront = true,
        triggered = true,
        succeeded = overlayOutcome.succeeded,
        reason = triggerReason,
        skipReason = null,
        delayMs = reportedDelayMs,
        strategy = MainDisplayOverlayBounceOutcome.STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE,
        overlayType = overlayOutcome.overlayType,
        overlayAdded = overlayOutcome.added,
        overlayWindowFocused = overlayOutcome.windowFocused,
        overlayRemoved = overlayOutcome.removed,
        overlayDwellMs = overlayOutcome.dwellMs,
        overlayForceRemoved = overlayOutcome.forceRemoved,
        overlayForceRemoveReason = overlayOutcome.forceRemoveReason,
        overlayError = overlayOutcome.error,
        imeInputShownAfter = imeShownAfterBounce,
        imeInputShownPreservedAfter = preservedAfterBounce,
    )
}

internal fun VirtualDisplayActionHandlers.invokeMainDisplayOverlayBounce(
    durationMs: Long = MainDisplayOverlayBounceOutcome.DEFAULT_DWELL_MS,
    maxPostFocusDwellMs: Long? = null,
): MainDisplayOverlayBounceOutcome {
    return try {
        mainDisplayOverlayBounceProvider?.let { return it(durationMs) }
        val service = ExecutorRuntimeState.currentAccessibilityService()
            ?: return MainDisplayOverlayBounceOutcome(
                overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                triggered = true,
                added = false,
                removed = false,
                error = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
            )
        service.flashFocusBounceOverlay(
            durationMs = durationMs,
            maxPostFocusDwellMs = maxPostFocusDwellMs,
        )
    } finally {
        recordBounceTimestamp(nowMsProvider())
    }
}

internal fun VirtualDisplayActionHandlers.runInputImeRechecksAndRecovery(
    displayId: Int,
    textLength: Int,
    baseline: MainDisplayFocusAndImeReport?,
): InputImeFocusAudit {
    if (baseline == null || !baseline.available) {
        return InputImeFocusAudit(
            probeAvailable = false,
            baseline = null,
            rechecks = emptyList(),
            driftDetected = false,
            recoveryTriggered = false,
            recoverySucceeded = null,
            bounceTriggered = false,
            bounceSucceeded = null,
            bounceTriggerReason = null,
            bounceStrategy = null,
            overlayType = null,
            overlayTriggered = null,
            overlayAdded = null,
            overlayWindowFocused = null,
            overlayRemoved = null,
            overlayDwellMs = null,
            overlayError = null,
            finalState = null,
            finalBindingHealthy = null,
            imeInputShownPreserved = null,
            auditSuffix = "",
        )
    }

    val baselineState = baseline.toState()
    val rechecks = mutableListOf<InputImeStageSnapshot>()
    var anyBindingDrift = false
    var anyRecoveryTriggered = false
    var lastRecoverySucceeded: Boolean? = null
    var anyBounceTriggered = false
    var bounceAttemptedInInput = false
    var lastBounceSucceeded: Boolean? = null
    var lastBounceTriggerReason: String? = null
    var lastBounceStrategy: String? = null
    var lastOverlayType: String? = null
    var lastOverlayTriggered: Boolean? = null
    var lastOverlayAdded: Boolean? = null
    var lastOverlayWindowFocused: Boolean? = null
    var lastOverlayRemoved: Boolean? = null
    var lastOverlayDwellMs: Long? = null
    var lastOverlayError: String? = null
    var latestStateReport: MainDisplayFocusAndImeReport? = null

    var elapsedMs = 0L
    for (targetDelayMs in INPUT_RECHECK_DELAYS_MS) {
        val sleepStep = (targetDelayMs - elapsedMs).coerceAtLeast(0L)
        if (sleepStep > 0L) {
            runCatching { sleepMs(sleepStep) }
            elapsedMs = targetDelayMs
        }

        val currentReport = when (val probeRes = runCatching { shizukuOps.probeMainDisplayFocusAndIme() }.getOrNull()) {
            is ShizukuOperationResult.Success -> probeRes.value.takeIf { it.available }
            else -> null
        }

        if (currentReport == null) {
            rechecks += InputImeStageSnapshot(
                delayMs = targetDelayMs,
                probeAvailable = false,
                driftDetected = false,
                focusDrifted = null,
                imeBindingDrifted = null,
                imeInputShownHidden = null,
                driftReasons = emptyList(),
                state = null,
                recoveryTriggered = false,
                recovery = null,
            )
            continue
        }

        val sameMainDisplayTask = isSameMainDisplayTaskAndPackage(baseline, currentReport)
        val eval = if (sameMainDisplayTask) {
            HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                current = currentReport.toState(),
                baseline = baselineState,
                expectedDisplay0TaskId = baseline.display0TaskId,
                expectedDisplay0Package = baseline.display0Package,
                strictImeInputShownCheck = true,
            )
        } else {
            HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                current = currentReport.toState(),
                baseline = null,
                expectedDisplay0TaskId = currentReport.display0TaskId,
                expectedDisplay0Package = currentReport.display0Package,
                strictImeInputShownCheck = false,
            )
        }
        val bindingDrift = eval.focusDrifted || eval.imeConnectionDesynced
        val shouldBounceOnImeHidden = targetDelayMs == INPUT_RECHECK_DELAY_150_MS &&
            sameMainDisplayTask &&
            baseline.imeInputShown == true &&
            eval.imeInputShownHidden &&
            !bounceAttemptedInInput
        val stageDriftDetected = bindingDrift || shouldBounceOnImeHidden
        val driftReasons = buildList {
            addAll(eval.focusReasons)
            addAll(eval.imeReasons.filter { it != "ime_input_hidden_after_baseline_shown" })
            if (shouldBounceOnImeHidden) {
                add("ime_input_hidden_after_baseline_shown")
            }
        }.distinct()

        var recoveryReport: ImeBindingRecoveryReport? = null
        if (stageDriftDetected) {
            anyBindingDrift = true
            anyRecoveryTriggered = true
            val recoveryBaseline = if (sameMainDisplayTask) baseline else currentReport

            // 1. 仅存在真实焦点/IME连接漂移时，先走常规恢复（关闭 Shizuku 旧切屏 Bounce，仅做焦/任务拉回）
            var regularReport: ImeBindingRecoveryReport? = null
            var afterRegularReport: MainDisplayFocusAndImeReport = currentReport
            var regularFullyResolved = false
            if (bindingDrift) {
                regularReport = when (
                    val recRes = runCatching {
                        shizukuOps.recoverMainDisplayImeBinding(
                            virtualDisplayId = displayId,
                            baseline = recoveryBaseline,
                            allowFocusBounce = false,
                            bounceOnImeInputHidden = false,
                        )
                    }.getOrNull()
                ) {
                    is ShizukuOperationResult.Success -> recRes.value
                    is ShizukuOperationResult.Failure -> ImeBindingRecoveryReport(
                        virtualDisplayId = displayId,
                        attempted = true,
                        recovered = false,
                        degraded = true,
                        triggerReason = driftReasons.firstOrNull(),
                        regularRestoreAttempted = true,
                        regularRestoreSucceeded = false,
                        regularRestoreError = "${recRes.code}:${recRes.message}",
                    )
                    null -> ImeBindingRecoveryReport(
                        virtualDisplayId = displayId,
                        attempted = true,
                        recovered = false,
                        degraded = true,
                        triggerReason = driftReasons.firstOrNull(),
                        regularRestoreAttempted = true,
                        regularRestoreSucceeded = false,
                        regularRestoreError = "exception",
                    )
                }
                afterRegularReport = regularReport.stateAfter ?: currentReport
                val afterRegularEval = if (sameMainDisplayTask) {
                    HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                        current = afterRegularReport.toState(),
                        baseline = baselineState,
                        expectedDisplay0TaskId = baseline.display0TaskId,
                        expectedDisplay0Package = baseline.display0Package,
                        strictImeInputShownCheck = shouldBounceOnImeHidden,
                    )
                } else {
                    HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                        current = afterRegularReport.toState(),
                        baseline = null,
                        expectedDisplay0TaskId = afterRegularReport.display0TaskId,
                        expectedDisplay0Package = afterRegularReport.display0Package,
                        strictImeInputShownCheck = false,
                    )
                }
                regularFullyResolved = !afterRegularEval.focusDrifted &&
                    !afterRegularEval.imeConnectionDesynced &&
                    (!shouldBounceOnImeHidden || !afterRegularEval.imeInputShownHidden)
            }

            // 2. 常规恢复未完全解决（或仅 150ms 显隐未保留）时，默认使用主屏 Display 0 1x1 透明可聚焦悬浮窗闪现 100-150ms 救活；
            //    仅当 TYPE_ACCESSIBILITY_OVERLAY 不可用（added=false）时，才回退到旧 Shizuku 切虚拟屏 Bounce 路径。
            if (regularFullyResolved || bounceAttemptedInInput) {
                recoveryReport = regularReport
            } else {
                val afterRegEvalForReason = if (sameMainDisplayTask) {
                    HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                        current = afterRegularReport.toState(),
                        baseline = baselineState,
                        expectedDisplay0TaskId = baseline.display0TaskId,
                        expectedDisplay0Package = baseline.display0Package,
                        strictImeInputShownCheck = shouldBounceOnImeHidden,
                    )
                } else {
                    null
                }
                val bounceReason = when {
                    !bindingDrift && shouldBounceOnImeHidden ->
                        "ime_input_hidden_rebuild_connection:ime_input_hidden_after_baseline_shown"
                    afterRegularReport.focusedDisplayId == HiddenApiSupport.DEFAULT_DISPLAY_ID &&
                        afterRegEvalForReason?.imeConnectionDesynced == true ->
                        "main_display_already_focused_short_circuit:${afterRegEvalForReason.imeReasons.joinToString(",")}"
                    shouldBounceOnImeHidden && afterRegEvalForReason?.imeInputShownHidden == true ->
                        "regular_restore_ime_input_still_hidden:ime_input_hidden_after_baseline_shown"
                    else ->
                        "regular_restore_ineffective:${afterRegEvalForReason?.reason ?: regularReport?.triggerReason ?: "binding_still_drifted"}"
                }

                val overlayOutcome = runCatching {
                    invokeMainDisplayOverlayBounce(MainDisplayOverlayBounceOutcome.DEFAULT_DWELL_MS)
                }.getOrElse { err ->
                    MainDisplayOverlayBounceOutcome(
                        overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                        triggered = true,
                        added = false,
                        removed = false,
                        error = "overlay_exception:${err.javaClass.simpleName}:${err.message ?: "unknown"}",
                    )
                }

                if (overlayOutcome.added) {
                    val postOverlayReport = when (val postRes = runCatching { shizukuOps.probeMainDisplayFocusAndIme() }.getOrNull()) {
                        is ShizukuOperationResult.Success -> postRes.value.takeIf { it.available } ?: afterRegularReport
                        else -> afterRegularReport
                    }
                    val postEval = if (sameMainDisplayTask) {
                        HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                            current = postOverlayReport.toState(),
                            baseline = baselineState,
                            expectedDisplay0TaskId = baseline.display0TaskId,
                            expectedDisplay0Package = baseline.display0Package,
                            strictImeInputShownCheck = false,
                        )
                    } else {
                        HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                            current = postOverlayReport.toState(),
                            baseline = null,
                            expectedDisplay0TaskId = postOverlayReport.display0TaskId,
                            expectedDisplay0Package = postOverlayReport.display0Package,
                            strictImeInputShownCheck = false,
                        )
                    }
                    val postBindingHealthy = !postEval.focusDrifted && !postEval.imeConnectionDesynced
                    val bounceOk = overlayOutcome.succeeded && postBindingHealthy
                    val combinedBounceErr = listOfNotNull(
                        overlayOutcome.error,
                        if (!postBindingHealthy) (postEval.reason ?: "post_overlay_binding_unhealthy") else null,
                    ).takeIf { it.isNotEmpty() }?.joinToString("; ")
                    recoveryReport = ImeBindingRecoveryReport(
                        virtualDisplayId = displayId,
                        attempted = true,
                        recovered = bounceOk,
                        degraded = !bounceOk,
                        triggerReason = driftReasons.firstOrNull(),
                        regularRestoreAttempted = regularReport?.regularRestoreAttempted ?: false,
                        regularRestoreSucceeded = regularReport?.regularRestoreSucceeded ?: false,
                        regularRestoreApi = regularReport?.regularRestoreApi,
                        regularRestoreError = regularReport?.regularRestoreError,
                        regularRestoreAttempts = regularReport?.regularRestoreAttempts.orEmpty(),
                        bounceTriggered = true,
                        bounceTriggerReason = bounceReason,
                        bounceSucceeded = bounceOk,
                        bounceStrategy = MainDisplayOverlayBounceOutcome.STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE,
                        bounceError = combinedBounceErr,
                        imeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
                            before = recoveryBaseline.imeInputShown,
                            after = postOverlayReport.imeInputShown,
                        ),
                        imeInputShownAfter = postOverlayReport.imeInputShown,
                        overlayType = overlayOutcome.overlayType,
                        overlayTriggered = overlayOutcome.triggered,
                        overlayAdded = overlayOutcome.added,
                        overlayWindowFocused = overlayOutcome.windowFocused,
                        overlayRemoved = overlayOutcome.removed,
                        overlayDwellMs = overlayOutcome.dwellMs,
                        overlayError = overlayOutcome.error,
                        stateBefore = currentReport,
                        stateAfter = postOverlayReport,
                    )
                } else {
                    // 主屏无障碍悬浮窗不可用时，回退至旧 Shizuku 切虚拟屏 Bounce，并完整保留悬浮窗失败原因
                    val fallbackReport = when (
                        val recRes = runCatching {
                            shizukuOps.recoverMainDisplayImeBinding(
                                virtualDisplayId = displayId,
                                baseline = recoveryBaseline,
                                allowFocusBounce = true,
                                bounceOnImeInputHidden = shouldBounceOnImeHidden,
                            )
                        }.getOrNull()
                    ) {
                        is ShizukuOperationResult.Success -> recRes.value
                        is ShizukuOperationResult.Failure -> ImeBindingRecoveryReport(
                            virtualDisplayId = displayId,
                            attempted = true,
                            recovered = false,
                            degraded = true,
                            triggerReason = driftReasons.firstOrNull(),
                            bounceTriggered = true,
                            bounceTriggerReason = bounceReason,
                            bounceSucceeded = false,
                            bounceError = "${recRes.code}:${recRes.message}",
                        )
                        null -> ImeBindingRecoveryReport(
                            virtualDisplayId = displayId,
                            attempted = true,
                            recovered = false,
                            degraded = true,
                            triggerReason = driftReasons.firstOrNull(),
                            bounceTriggered = true,
                            bounceTriggerReason = bounceReason,
                            bounceSucceeded = false,
                            bounceError = "exception",
                        )
                    }
                    val mergedStateAfter = fallbackReport.stateAfter ?: afterRegularReport
                    recoveryReport = fallbackReport.copy(
                        imeInputShownAfter = fallbackReport.imeInputShownAfter ?: mergedStateAfter.imeInputShown,
                        overlayType = overlayOutcome.overlayType,
                        overlayTriggered = overlayOutcome.triggered,
                        overlayAdded = overlayOutcome.added,
                        overlayWindowFocused = overlayOutcome.windowFocused,
                        overlayRemoved = overlayOutcome.removed,
                        overlayDwellMs = overlayOutcome.dwellMs,
                        overlayError = overlayOutcome.error,
                    )
                }
            }

            lastRecoverySucceeded = recoveryReport?.recovered
            if (recoveryReport?.bounceTriggered == true) {
                anyBounceTriggered = true
                bounceAttemptedInInput = true
                lastBounceSucceeded = recoveryReport.bounceSucceeded
                if (!recoveryReport.bounceTriggerReason.isNullOrBlank()) {
                    lastBounceTriggerReason = recoveryReport.bounceTriggerReason
                }
                if (!recoveryReport.bounceStrategy.isNullOrBlank()) {
                    lastBounceStrategy = recoveryReport.bounceStrategy
                }
            } else if (shouldBounceOnImeHidden) {
                bounceAttemptedInInput = true
            }
            if (recoveryReport?.overlayTriggered != null) {
                lastOverlayType = recoveryReport.overlayType
                lastOverlayTriggered = recoveryReport.overlayTriggered
                lastOverlayAdded = recoveryReport.overlayAdded
                lastOverlayWindowFocused = recoveryReport.overlayWindowFocused
                lastOverlayRemoved = recoveryReport.overlayRemoved
                lastOverlayDwellMs = recoveryReport.overlayDwellMs
                lastOverlayError = recoveryReport.overlayError
            }
            latestStateReport = recoveryReport?.stateAfter ?: currentReport
        } else {
            latestStateReport = currentReport
        }

        rechecks += InputImeStageSnapshot(
            delayMs = targetDelayMs,
            probeAvailable = true,
            driftDetected = stageDriftDetected,
            focusDrifted = eval.focusDrifted,
            imeBindingDrifted = eval.imeConnectionDesynced,
            imeInputShownHidden = eval.imeInputShownHidden,
            driftReasons = driftReasons,
            state = currentReport,
            recoveryTriggered = recoveryReport != null,
            recovery = recoveryReport,
        )
    }

    val finalEval = latestStateReport?.let { finalReport ->
        if (isSameMainDisplayTaskAndPackage(baseline, finalReport)) {
            HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                current = finalReport.toState(),
                baseline = baselineState,
                expectedDisplay0TaskId = baseline.display0TaskId,
                expectedDisplay0Package = baseline.display0Package,
                strictImeInputShownCheck = false,
            )
        } else {
            HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                current = finalReport.toState(),
                baseline = null,
                expectedDisplay0TaskId = finalReport.display0TaskId,
                expectedDisplay0Package = finalReport.display0Package,
                strictImeInputShownCheck = false,
            )
        }
    }
    val finalBindingHealthy = finalEval?.let { !it.focusDrifted && !it.imeConnectionDesynced }
    val imeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
        before = baseline.imeInputShown,
        after = latestStateReport?.imeInputShown,
    )

    if (anyRecoveryTriggered) {
        val recoveryCode = if (lastRecoverySucceeded == true && finalBindingHealthy != false) {
            ErrorCodes.OK
        } else {
            AUDIT_RESULT_DEGRADED
        }
        val recoveryAuditSummary = buildString {
            append("display.ime_recovery ")
            append(if (recoveryCode == ErrorCodes.OK) "成功" else "降级")
            append("：display_id=").append(displayId)
            append(", text_length=").append(textLength)
            append(", recovered=").append(lastRecoverySucceeded)
            append(", bounce_triggered=").append(anyBounceTriggered)
            if (anyBounceTriggered) {
                append(", bounce_succeeded=").append(lastBounceSucceeded)
                if (!lastBounceStrategy.isNullOrBlank()) {
                    append(", bounce_strategy=").append(lastBounceStrategy)
                }
                if (!lastBounceTriggerReason.isNullOrBlank()) {
                    append(", bounce_reason=").append(lastBounceTriggerReason)
                }
                if (lastOverlayTriggered == true) {
                    append(", overlay_type=").append(lastOverlayType)
                    append(", overlay_added=").append(lastOverlayAdded)
                    append(", overlay_removed=").append(lastOverlayRemoved)
                    if (lastOverlayDwellMs != null) {
                        append(", overlay_dwell_ms=").append(lastOverlayDwellMs)
                    }
                    if (lastOverlayWindowFocused != null) {
                        append(", overlay_focused=").append(lastOverlayWindowFocused)
                    }
                    if (!lastOverlayError.isNullOrBlank()) {
                        append(", overlay_error=").append(lastOverlayError)
                    }
                }
            }
            append(", ime_shown_after=").append(latestStateReport?.imeInputShown)
            append(", final_binding_healthy=").append(finalBindingHealthy)
        }
        runCatching { auditLogger(ACTION_DISPLAY_IME_RECOVERY, recoveryCode, recoveryAuditSummary) }
    }

    val recheckAuditPart = if (rechecks.isNotEmpty()) {
        rechecks.joinToString(",", prefix = ", rechecks=[", postfix = "]") { snap ->
            val stateLabel = when {
                !snap.probeAvailable -> "unavail"
                snap.driftDetected -> "drift(rec=${snap.recoveryTriggered})"
                else -> "ok"
            }
            val imeDisp = snap.state?.imeDisplayId?.let { "@ime=$it" }.orEmpty()
            val shown = snap.state?.imeInputShown?.let { "/shown=$it" }.orEmpty()
            "${snap.delayMs}ms:$stateLabel$imeDisp$shown"
        }
    } else {
        ""
    }

    val suffix = if (anyBindingDrift || anyRecoveryTriggered) {
        buildString {
            append(", ime_drift=").append(anyBindingDrift)
            append(", recovery=").append(anyRecoveryTriggered).append("/").append(lastRecoverySucceeded)
            if (anyBounceTriggered) {
                append(", bounce=").append(lastBounceSucceeded)
                if (!lastBounceStrategy.isNullOrBlank()) {
                    append("(").append(lastBounceStrategy).append(")")
                }
            }
            append(recheckAuditPart)
        }
    } else {
        ", ime_drift=false$recheckAuditPart"
    }

    return InputImeFocusAudit(
        probeAvailable = true,
        baseline = baseline,
        rechecks = rechecks,
        driftDetected = anyBindingDrift,
        recoveryTriggered = anyRecoveryTriggered,
        recoverySucceeded = lastRecoverySucceeded,
        bounceTriggered = anyBounceTriggered,
        bounceSucceeded = lastBounceSucceeded,
        bounceTriggerReason = lastBounceTriggerReason,
        bounceStrategy = lastBounceStrategy,
        overlayType = lastOverlayType,
        overlayTriggered = lastOverlayTriggered,
        overlayAdded = lastOverlayAdded,
        overlayWindowFocused = lastOverlayWindowFocused,
        overlayRemoved = lastOverlayRemoved,
        overlayDwellMs = lastOverlayDwellMs,
        overlayError = lastOverlayError,
        finalState = latestStateReport,
        finalBindingHealthy = finalBindingHealthy,
        imeInputShownPreserved = imeInputShownPreserved,
        auditSuffix = suffix,
    )
}

internal fun VirtualDisplayActionHandlers.buildFocusImeAuditSuffix(
    durationMs: Long?,
    startedAtMs: Long?,
    finishedAtMs: Long?,
    focusedDisplayBefore: Int?,
    focusedDisplayAfter: Int?,
    display0Package: String?,
    imeDisplayId: Int?,
    imeFocusedWindowPackage: String?,
    imeBoundToMethod: Boolean?,
    imeInputShown: Boolean?,
): String = buildString {
    if (durationMs != null) append(", duration_ms=").append(durationMs)
    if (startedAtMs != null) append(", started_at_ms=").append(startedAtMs)
    if (finishedAtMs != null) append(", finished_at_ms=").append(finishedAtMs)
    if (focusedDisplayBefore != null || focusedDisplayAfter != null) {
        append(", focused_display=").append(focusedDisplayBefore).append("->").append(focusedDisplayAfter)
    }
    if (!display0Package.isNullOrBlank()) append(", d0_pkg=").append(display0Package)
    if (imeDisplayId != null) append(", ime_display=").append(imeDisplayId)
    if (!imeFocusedWindowPackage.isNullOrBlank()) append(", ime_win=").append(imeFocusedWindowPackage)
    if (imeBoundToMethod != null) append(", ime_bound=").append(imeBoundToMethod)
    if (imeInputShown != null) append(", ime_shown=").append(imeInputShown)
}
