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
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.RETRYABLE_INPUT_FAILURE_CODES

internal fun VirtualDisplayActionHandlers.handleInput(params: JsonObject): ActionExecutionOutcome {
    val action = "display.input"
    val startedAtMs = nowMsProvider()
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val text = params.strictStringParam("text")
        ?: return invalidParams(action, "display.input 缺少有效的 text 字符串参数")

    val allowFocusFallback = if (params.hasNonNull("allow_focus_fallback")) {
        params.strictBooleanParam("allow_focus_fallback")
            ?: return invalidParams(action, "display.input 参数 allow_focus_fallback 若提供则必须为布尔值")
    } else {
        true
    }

    checkDisplayWindowGuard(action, displayId)?.let { guardOutcome ->
        return guardOutcome.copy(
            auditSummary = "display.input 拦截：${guardOutcome.code} (display_id=$displayId, text_length=${text.length})",
        )
    }

    if (passwordHandoffCoordinator != null) {
        val trackedWindow = ExecutorRuntimeState.getDisplayWindow(displayId)
        val targetMeta = runCatching { displayInputMetaProvider(displayId) }.getOrNull()
        if (targetMeta != null) {
            when (
                val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                    foregroundPackage = trackedWindow?.first ?: targetMeta.packageName,
                    foregroundClassName = trackedWindow?.second,
                    nodePackageName = targetMeta.packageName,
                    isPassword = targetMeta.isPassword,
                    isPasswordInputType = targetMeta.isPasswordInputType,
                    inputType = targetMeta.inputType,
                    isEditable = targetMeta.isEditable,
                    className = targetMeta.className,
                    viewIdResourceName = targetMeta.viewIdResourceName,
                    hintText = targetMeta.hintText,
                    contentDescription = targetMeta.contentDescription,
                )
            ) {
                is HandoffTriggerDecision.HardDeny -> {
                    return blockedOutcome(
                        action = action,
                        code = handoffDecision.code,
                        reason = handoffDecision.reason,
                        displayId = displayId,
                    ).copy(
                        auditSummary = "display.input 拦截：${handoffDecision.code} (display_id=$displayId, text_length=${text.length})",
                    )
                }
                is HandoffTriggerDecision.TriggerHandoff -> {
                    // 红线：绝不调用 displayInputProvider 代填，直接交接至主屏等待用户本人填写
                    val outcome = passwordHandoffCoordinator.performHandoff(
                        action = action,
                        packageName = handoffDecision.packageName,
                        reason = handoffDecision.reason,
                        displayId = displayId,
                    )
                    return passwordHandoffCoordinator.toActionOutcome(action, outcome)
                }
                HandoffTriggerDecision.NotApplicable -> Unit
            }
        }
    }

    val baselineProbe = when (val probeRes = runCatching { shizukuOps.probeMainDisplayFocusAndIme() }.getOrNull()) {
        is ShizukuOperationResult.Success -> probeRes.value.takeIf { it.available }
        else -> null
    }

    val (result, wakeAudit) = executeInjectionWithLazyWake(
        triggerAction = action,
        displayId = displayId,
        isSuccess = { it is DisplayInputResult.Success },
        isRetryableFailure = { res ->
            res is DisplayInputResult.Failure && res.errorCode in RETRYABLE_INPUT_FAILURE_CODES
        },
        inject = { invokeDisplayInput(displayId, text, allowFocusFallback) },
    )

    val imeFocusAudit = runInputImeRechecksAndRecovery(
        displayId = displayId,
        textLength = text.length,
        baseline = baselineProbe,
    )
    val finishedAtMs = nowMsProvider()
    val durationMs = (finishedAtMs - startedAtMs).coerceAtLeast(0L)
    val resolvedFocusedBefore = imeFocusAudit.baseline?.focusedDisplayId
    val resolvedFocusedAfter = imeFocusAudit.finalState?.focusedDisplayId
    val resolvedDisplay0Pkg = imeFocusAudit.finalState?.display0Package
        ?: imeFocusAudit.finalState?.focusedWindowPackage
        ?: imeFocusAudit.baseline?.display0Package
        ?: imeFocusAudit.baseline?.focusedWindowPackage
    val resolvedImeDisplayId = imeFocusAudit.finalState?.imeDisplayId
        ?: imeFocusAudit.baseline?.imeDisplayId
    val resolvedImeWindowPkg = imeFocusAudit.finalState?.imeFocusedWindowPackage
        ?: imeFocusAudit.baseline?.imeFocusedWindowPackage
    val resolvedImeBound = imeFocusAudit.finalState?.imeBoundToMethod
        ?: imeFocusAudit.baseline?.imeBoundToMethod
    val resolvedImeShown = imeFocusAudit.finalState?.imeInputShown
        ?: imeFocusAudit.baseline?.imeInputShown
    val inputTimingAuditSuffix = buildFocusImeAuditSuffix(
        durationMs = durationMs,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs,
        focusedDisplayBefore = resolvedFocusedBefore,
        focusedDisplayAfter = resolvedFocusedAfter,
        display0Package = resolvedDisplay0Pkg,
        imeDisplayId = resolvedImeDisplayId,
        imeFocusedWindowPackage = resolvedImeWindowPkg,
        imeBoundToMethod = resolvedImeBound,
        imeInputShown = resolvedImeShown,
    )

    fun JsonObjectBuilder.putInputCommonDiagnostics(
        inputPath: String?,
        targetWasFocused: Boolean?,
        selectionPath: String?,
    ) {
        put("display_id", displayId)
        put("text_length", text.length)
        put("allow_focus_fallback", allowFocusFallback)
        put("started_at_ms", startedAtMs)
        put("finished_at_ms", finishedAtMs)
        put("duration_ms", durationMs)
        if (!inputPath.isNullOrBlank()) {
            put("input_path", inputPath)
        }
        if (targetWasFocused != null) {
            put("target_was_focused", targetWasFocused)
        }
        if (!selectionPath.isNullOrBlank()) {
            put("selection_path", selectionPath)
        }
        if (resolvedFocusedBefore != null) {
            put("focused_display_id_before", resolvedFocusedBefore)
        }
        if (resolvedFocusedAfter != null) {
            put("focused_display_id_after", resolvedFocusedAfter)
        }
        if (resolvedDisplay0Pkg != null) {
            put("display0_package", resolvedDisplay0Pkg)
        }
        if (resolvedImeDisplayId != null) {
            put("ime_display_id", resolvedImeDisplayId)
        }
        if (resolvedImeWindowPkg != null) {
            put("ime_focused_window_package", resolvedImeWindowPkg)
        }
        if (resolvedImeBound != null) {
            put("ime_bound_to_method", resolvedImeBound)
        }
        if (resolvedImeShown != null) {
            put("ime_input_shown", resolvedImeShown)
        }
        put("wake", wakeAudit.toJsonObject())
        put("ime_focus", imeFocusAudit.toJsonObject())
    }

    return when (result) {
        is DisplayInputResult.Success -> ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                putInputCommonDiagnostics(
                    inputPath = result.inputPath,
                    targetWasFocused = result.targetWasFocused,
                    selectionPath = result.selectionPath,
                )
            },
            // 审计摘要严格只记录长度、填字/命中路径与焦点/IME 状态，绝不记录输入文本明文
            auditSummary = buildString {
                append("display.input 成功：display_id=").append(displayId)
                append(", text_length=").append(text.length)
                append(", allow_focus_fallback=").append(allowFocusFallback)
                if (!result.inputPath.isNullOrBlank()) {
                    append(", input_path=").append(result.inputPath)
                }
                if (!result.selectionPath.isNullOrBlank()) {
                    append(", selection_path=").append(result.selectionPath)
                }
                if (result.targetWasFocused != null) {
                    append(", target_was_focused=").append(result.targetWasFocused)
                }
                append(inputTimingAuditSuffix)
                append(imeFocusAudit.auditSuffix)
                append(wakeAudit.auditSuffix)
            },
        )
        is DisplayInputResult.Failure -> ActionExecutionOutcome(
            ok = false,
            code = result.errorCode,
            message = result.message,
            data = buildJsonObject {
                putInputCommonDiagnostics(
                    inputPath = result.inputPath,
                    targetWasFocused = result.targetWasFocused,
                    selectionPath = result.selectionPath,
                )
            },
            // 审计摘要严格只记录长度、填字/命中路径与焦点/IME 状态，绝不记录输入文本明文
            auditSummary = buildString {
                append("display.input 失败(").append(result.errorCode).append(")：display_id=").append(displayId)
                append(", text_length=").append(text.length)
                append(", allow_focus_fallback=").append(allowFocusFallback)
                if (!result.inputPath.isNullOrBlank()) {
                    append(", input_path=").append(result.inputPath)
                }
                if (!result.selectionPath.isNullOrBlank()) {
                    append(", selection_path=").append(result.selectionPath)
                }
                if (result.targetWasFocused != null) {
                    append(", target_was_focused=").append(result.targetWasFocused)
                }
                append(inputTimingAuditSuffix)
                append(imeFocusAudit.auditSuffix)
                append(wakeAudit.auditSuffix)
            },
        )
    }
}

internal fun VirtualDisplayActionHandlers.invokeDisplayInput(
    displayId: Int,
    text: String,
    allowFocusFallback: Boolean,
): DisplayInputResult {
    if (displayInputWithOptionsProvider != null) {
        return displayInputWithOptionsProvider.invoke(displayId, text, allowFocusFallback)
    }
    if (displayInputProvider != null) {
        return displayInputProvider.invoke(displayId, text)
    }
    val service = ExecutorRuntimeState.currentAccessibilityService()
    return if (service == null) {
        DisplayInputResult.Failure(
            errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
            message = "无障碍服务未开启或尚未绑定，无法在虚拟屏执行文本输入",
        )
    } else {
        service.performDisplayInput(
            displayId = displayId,
            text = text,
            allowFocusFallback = allowFocusFallback,
        )
    }
}
