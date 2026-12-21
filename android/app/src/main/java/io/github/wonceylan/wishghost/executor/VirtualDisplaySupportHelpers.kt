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
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.ACTION_DISPLAY_WAKE
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.AUDIT_RESULT_DEGRADED
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.RETRYABLE_SHIZUKU_FAILURE_CODES

internal data class WakeInjectionAudit(
    val targetDisplayId: Int,
    val wakeAttempted: Boolean = false,
    val wakeMethod: String? = null,
    val triggered: Boolean = false,
    val woken: Boolean = false,
    val degraded: Boolean = false,
    val retried: Boolean = false,
    val reason: String? = null,
    val mainDisplayInteractiveBefore: Boolean? = null,
    val mainDisplayInteractiveAfter: Boolean? = null,
    val mainDisplayStateBefore: Int? = null,
    val mainDisplayStateAfter: Int? = null,
    val virtualDisplayStateBefore: Int? = null,
    val virtualDisplayStateAfter: Int? = null,
    val virtualDisplayInteractiveBefore: Boolean? = null,
    val virtualDisplayInteractiveAfter: Boolean? = null,
    val deviceInteractiveBefore: Boolean? = null,
    val deviceInteractiveAfter: Boolean? = null,
    val auditSuffix: String = "",
) {
    fun withAfterSnapshot(
        after: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
        retried: Boolean,
    ): WakeInjectionAudit {
        return copy(
            retried = retried,
            mainDisplayInteractiveAfter = after?.mainDisplayInteractive ?: mainDisplayInteractiveAfter,
            mainDisplayStateAfter = after?.mainDisplayState ?: mainDisplayStateAfter,
            virtualDisplayStateAfter = after?.virtualDisplayState ?: virtualDisplayStateAfter,
            virtualDisplayInteractiveAfter = after?.virtualDisplayInteractive ?: virtualDisplayInteractiveAfter,
            deviceInteractiveAfter = after?.deviceInteractive ?: deviceInteractiveAfter,
        )
    }

    fun toJsonObject(): JsonObject = buildJsonObject {
        put("wake_attempted", wakeAttempted)
        put("wake_method", wakeMethod)
        put("target_display_id", targetDisplayId)
        put("triggered", triggered)
        put("woken", woken)
        put("degraded", degraded)
        put("retried", retried)
        if (wakeMethod != null) put("api", wakeMethod)
        if (reason != null) put("reason", reason)
        put("main_display_interactive_before", mainDisplayInteractiveBefore)
        put("main_display_interactive_after", mainDisplayInteractiveAfter)
        put("main_display_state_before", mainDisplayStateBefore)
        put("main_display_state_after", mainDisplayStateAfter)
        put("virtual_display_state_before", virtualDisplayStateBefore)
        put("virtual_display_state_after", virtualDisplayStateAfter)
        put("virtual_display_interactive_before", virtualDisplayInteractiveBefore)
        put("virtual_display_interactive_after", virtualDisplayInteractiveAfter)
        put("device_interactive_before", deviceInteractiveBefore)
        put("device_interactive_after", deviceInteractiveAfter)
    }
}

internal fun VirtualDisplayActionHandlers.queryPowerSnapshot(displayId: Int): io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot? {
    return when (val res = runCatching { shizukuOps.getDisplayPowerState(displayId) }.getOrNull()) {
        is ShizukuOperationResult.Success -> res.value
        else -> null
    }
}

internal fun VirtualDisplayActionHandlers.buildNoWakeAudit(
    displayId: Int,
    before: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
    after: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
    reason: String,
): WakeInjectionAudit {
    return WakeInjectionAudit(
        targetDisplayId = displayId,
        wakeAttempted = false,
        wakeMethod = null,
        triggered = false,
        woken = false,
        degraded = false,
        retried = false,
        reason = reason,
        mainDisplayInteractiveBefore = before?.mainDisplayInteractive,
        mainDisplayInteractiveAfter = after?.mainDisplayInteractive ?: before?.mainDisplayInteractive,
        mainDisplayStateBefore = before?.mainDisplayState,
        mainDisplayStateAfter = after?.mainDisplayState ?: before?.mainDisplayState,
        virtualDisplayStateBefore = before?.virtualDisplayState,
        virtualDisplayStateAfter = after?.virtualDisplayState ?: before?.virtualDisplayState,
        virtualDisplayInteractiveBefore = before?.virtualDisplayInteractive,
        virtualDisplayInteractiveAfter = after?.virtualDisplayInteractive ?: before?.virtualDisplayInteractive,
        deviceInteractiveBefore = before?.deviceInteractive,
        deviceInteractiveAfter = after?.deviceInteractive ?: before?.deviceInteractive,
        auditSuffix = "",
    )
}

internal fun <T> VirtualDisplayActionHandlers.executeShizukuInjectionWithLazyWake(
    triggerAction: String,
    displayId: Int,
    inject: () -> ShizukuOperationResult<T>,
): Pair<ShizukuOperationResult<T>, WakeInjectionAudit> {
    return executeInjectionWithLazyWake(
        triggerAction = triggerAction,
        displayId = displayId,
        isSuccess = { it is ShizukuOperationResult.Success },
        isRetryableFailure = { res ->
            res is ShizukuOperationResult.Failure && res.code in RETRYABLE_SHIZUKU_FAILURE_CODES
        },
        inject = inject,
    )
}

/**
 * 虚拟屏息屏防漏光注入协调器（0.4.13）：
 * 1. 先查虚拟屏电源态快照；
 * 2. 注入先行，不预先调用唤醒 API（成功则零唤醒返回完整诊断）；
 * 3. 若首次注入失败且虚拟屏本身已 awake（STATE_ON / isDisplayInteractive==true），绝不重复唤醒；
 * 4. 仅当首次注入因可重试错误失败且虚拟屏未 awake 时，才调用定向唤醒、写 display.wake 审计并重试一次注入。
 */
internal fun <T> VirtualDisplayActionHandlers.executeInjectionWithLazyWake(
    triggerAction: String,
    displayId: Int,
    isSuccess: (T) -> Boolean,
    isRetryableFailure: (T) -> Boolean,
    inject: () -> T,
): Pair<T, WakeInjectionAudit> {
    val before = queryPowerSnapshot(displayId)
    val firstResult = inject()
    if (isSuccess(firstResult)) {
        val after = queryPowerSnapshot(displayId)
        val reason = if (before?.virtualDisplayAwake == true) "already_awake" else "inject_first_succeeded"
        return firstResult to buildNoWakeAudit(displayId, before, after, reason)
    }

    if (!isRetryableFailure(firstResult)) {
        val after = queryPowerSnapshot(displayId)
        return firstResult to buildNoWakeAudit(displayId, before, after, "non_retryable_failure")
    }

    if (before?.virtualDisplayAwake == true) {
        val after = queryPowerSnapshot(displayId)
        return firstResult to buildNoWakeAudit(displayId, before, after, "already_awake_no_retry")
    }

    val wakeAudit = invokePerDisplayWakeForRetry(triggerAction, displayId, before)
    if (wakeAudit.woken) {
        val retryResult = inject()
        val after = queryPowerSnapshot(displayId)
        return retryResult to wakeAudit.withAfterSnapshot(after, retried = true)
    }

    val after = queryPowerSnapshot(displayId)
    return firstResult to wakeAudit.withAfterSnapshot(after, retried = false)
}

/**
 * 仅在首次注入失败且虚拟屏未 awake 时触发的定向唤醒与 display.wake 审计。
 */
internal fun VirtualDisplayActionHandlers.invokePerDisplayWakeForRetry(
    triggerAction: String,
    displayId: Int,
    before: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
): WakeInjectionAudit {
    return when (val res = runCatching { shizukuOps.wakeVirtualDisplayIfNeeded(displayId) }.getOrNull()) {
        is ShizukuOperationResult.Success -> {
            val wake = res.value
            val mainBefore = wake.mainDisplayInteractiveBefore ?: before?.mainDisplayInteractive
            val mainAfter = wake.mainDisplayInteractiveAfter ?: mainBefore
            val mainStateBefore = wake.mainDisplayStateBefore ?: before?.mainDisplayState
            val mainStateAfter = wake.mainDisplayStateAfter ?: mainStateBefore
            val vdStateBefore = wake.virtualDisplayStateBefore ?: wake.displayState ?: before?.virtualDisplayState
            val vdStateAfter = wake.virtualDisplayStateAfter ?: wake.displayState ?: vdStateBefore
            val vdInteractiveBefore = wake.virtualDisplayInteractiveBefore ?: before?.virtualDisplayInteractive
            val vdInteractiveAfter = wake.virtualDisplayInteractiveAfter ?: vdInteractiveBefore
            val devBefore = wake.deviceInteractiveBefore ?: before?.deviceInteractive ?: wake.deviceInteractive
            val devAfter = wake.deviceInteractiveAfter ?: wake.deviceInteractive ?: devBefore

            if (!wake.triggered) {
                WakeInjectionAudit(
                    targetDisplayId = displayId,
                    wakeAttempted = false,
                    wakeMethod = null,
                    triggered = false,
                    woken = false,
                    degraded = false,
                    reason = wake.reason ?: "already_awake",
                    mainDisplayInteractiveBefore = mainBefore,
                    mainDisplayInteractiveAfter = mainAfter,
                    mainDisplayStateBefore = mainStateBefore,
                    mainDisplayStateAfter = mainStateAfter,
                    virtualDisplayStateBefore = vdStateBefore,
                    virtualDisplayStateAfter = vdStateAfter,
                    virtualDisplayInteractiveBefore = vdInteractiveBefore,
                    virtualDisplayInteractiveAfter = vdInteractiveAfter,
                    deviceInteractiveBefore = devBefore,
                    deviceInteractiveAfter = devAfter,
                )
            } else {
                val resultCode = if (wake.degraded) AUDIT_RESULT_DEGRADED else ErrorCodes.OK
                val summary = buildString {
                    append("display.wake ")
                    append(if (wake.degraded) "降级" else "成功")
                    append("：trigger=").append(triggerAction)
                    append(", display_id=").append(displayId)
                    append(", main_interactive=").append(mainBefore).append("->").append(mainAfter)
                    append(", vd_state=").append(vdStateBefore).append("->").append(vdStateAfter)
                    if (wake.api != null) {
                        append(", wake_method=").append(wake.api)
                    }
                    if (!wake.reason.isNullOrBlank()) {
                        append(", reason=").append(wake.reason)
                    }
                }
                runCatching { auditLogger(ACTION_DISPLAY_WAKE, resultCode, summary) }
                val suffix = if (wake.degraded) {
                    ", wake=degraded(${wake.reason ?: "unavailable"})"
                } else {
                    ", wake=ok(${wake.api ?: "per_display"})"
                }
                WakeInjectionAudit(
                    targetDisplayId = displayId,
                    wakeAttempted = true,
                    wakeMethod = wake.api,
                    triggered = true,
                    woken = wake.woken,
                    degraded = wake.degraded,
                    reason = wake.reason,
                    mainDisplayInteractiveBefore = mainBefore,
                    mainDisplayInteractiveAfter = mainAfter,
                    mainDisplayStateBefore = mainStateBefore,
                    mainDisplayStateAfter = mainStateAfter,
                    virtualDisplayStateBefore = vdStateBefore,
                    virtualDisplayStateAfter = vdStateAfter,
                    virtualDisplayInteractiveBefore = vdInteractiveBefore,
                    virtualDisplayInteractiveAfter = vdInteractiveAfter,
                    deviceInteractiveBefore = devBefore,
                    deviceInteractiveAfter = devAfter,
                    auditSuffix = suffix,
                )
            }
        }
        is ShizukuOperationResult.Failure -> {
            val reason = "${res.code}:${res.message}"
            val summary = "display.wake 降级：trigger=$triggerAction, display_id=$displayId, main_interactive=${before?.mainDisplayInteractive}->${before?.mainDisplayInteractive}, vd_state=${before?.virtualDisplayState}->${before?.virtualDisplayState}, reason=$reason"
            runCatching { auditLogger(ACTION_DISPLAY_WAKE, AUDIT_RESULT_DEGRADED, summary) }
            WakeInjectionAudit(
                targetDisplayId = displayId,
                wakeAttempted = true,
                wakeMethod = null,
                triggered = true,
                woken = false,
                degraded = true,
                reason = res.code,
                mainDisplayInteractiveBefore = before?.mainDisplayInteractive,
                mainDisplayInteractiveAfter = before?.mainDisplayInteractive,
                mainDisplayStateBefore = before?.mainDisplayState,
                mainDisplayStateAfter = before?.mainDisplayState,
                virtualDisplayStateBefore = before?.virtualDisplayState,
                virtualDisplayStateAfter = before?.virtualDisplayState,
                virtualDisplayInteractiveBefore = before?.virtualDisplayInteractive,
                virtualDisplayInteractiveAfter = before?.virtualDisplayInteractive,
                deviceInteractiveBefore = before?.deviceInteractive,
                deviceInteractiveAfter = before?.deviceInteractive,
                auditSuffix = ", wake=degraded(${res.code})",
            )
        }
        null -> {
            val summary = "display.wake 降级：trigger=$triggerAction, display_id=$displayId, main_interactive=${before?.mainDisplayInteractive}->${before?.mainDisplayInteractive}, vd_state=${before?.virtualDisplayState}->${before?.virtualDisplayState}, reason=exception"
            runCatching { auditLogger(ACTION_DISPLAY_WAKE, AUDIT_RESULT_DEGRADED, summary) }
            WakeInjectionAudit(
                targetDisplayId = displayId,
                wakeAttempted = true,
                wakeMethod = null,
                triggered = true,
                woken = false,
                degraded = true,
                reason = "exception",
                mainDisplayInteractiveBefore = before?.mainDisplayInteractive,
                mainDisplayInteractiveAfter = before?.mainDisplayInteractive,
                mainDisplayStateBefore = before?.mainDisplayState,
                mainDisplayStateAfter = before?.mainDisplayState,
                virtualDisplayStateBefore = before?.virtualDisplayState,
                virtualDisplayStateAfter = before?.virtualDisplayState,
                virtualDisplayInteractiveBefore = before?.virtualDisplayInteractive,
                virtualDisplayInteractiveAfter = before?.virtualDisplayInteractive,
                deviceInteractiveBefore = before?.deviceInteractive,
                deviceInteractiveAfter = before?.deviceInteractive,
                auditSuffix = ", wake=degraded(exception)",
            )
        }
    }
}

internal fun VirtualDisplayActionHandlers.checkDisplayWindowGuard(action: String, displayId: Int): ActionExecutionOutcome? {
    return when (val guard = displayWindowGuardProvider(displayId)) {
        WindowGuardResult.Allowed -> null
        is WindowGuardResult.Blocked -> blockedOutcome(
            action = action,
            code = guard.code,
            reason = guard.reason,
            displayId = displayId,
        )
    }
}

internal fun VirtualDisplayActionHandlers.parseRequiredVirtualDisplayId(
    @Suppress("UNUSED_PARAMETER") action: String,
    params: JsonObject,
): Int? {
    val displayId = params.strictIntParam("display_id") ?: return null
    if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) return null
    return displayId
}

internal fun VirtualDisplayActionHandlers.invalidDisplayIdOutcome(action: String, params: JsonObject): ActionExecutionOutcome {
    val raw = params.strictIntParam("display_id")
    val msg = if (raw != null && raw <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
        "禁止对主屏或无效 display_id=$raw 执行 $action，必须指定独立虚拟屏（display_id > 0）"
    } else {
        "$action 需要提供有效的正整数 display_id（> 0）"
    }
    return invalidParams(action, msg)
}

internal fun VirtualDisplayActionHandlers.parseOptionalIntInRange(
    params: JsonObject,
    key: String,
    defaultValue: Int,
    min: Int,
    max: Int,
): Int? {
    if (!params.hasNonNull(key)) return defaultValue
    val parsed = params.strictIntParam(key) ?: return null
    if (parsed !in min..max) return null
    return parsed
}

internal fun VirtualDisplayActionHandlers.shizukuFailureOutcome(
    action: String,
    failure: ShizukuOperationResult.Failure,
    wakeAudit: WakeInjectionAudit? = null,
): ActionExecutionOutcome {
    val data = buildJsonObject {
        if (failure.code == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
            failure.code == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED
        ) {
            put("blocked", true)
            put("fused", failure.code == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
        }
        wakeAudit?.let { put("wake", it.toJsonObject()) }
    }
    return ActionExecutionOutcome(
        ok = false,
        code = failure.code,
        message = failure.message,
        data = data,
        auditSummary = "$action 失败：${failure.code} (${failure.status.wireValue})${wakeAudit?.auditSuffix.orEmpty()}",
    )
}

internal fun VirtualDisplayActionHandlers.blockedOutcome(
    action: String,
    code: String,
    reason: String,
    displayId: Int,
): ActionExecutionOutcome {
    return ActionExecutionOutcome(
        ok = false,
        code = code,
        message = reason,
        data = buildJsonObject {
            put("display_id", displayId)
            put("blocked", true)
            put("fused", code == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
        },
        auditSummary = "$action 拦截：$code (display_id=$displayId)",
    )
}

internal fun VirtualDisplayActionHandlers.invalidParams(action: String, message: String): ActionExecutionOutcome {
    return ActionExecutionOutcome(
        ok = false,
        code = ErrorCodes.ERR_INVALID_PARAMS,
        message = message,
        auditSummary = "$action 参数非法：$message",
    )
}

internal fun JsonObject.hasNonNull(key: String): Boolean {
    val elem = this[key] ?: return false
    return elem !is JsonNull
}

internal fun JsonObject.strictStringParam(key: String): String? {
    val prim = this[key] as? JsonPrimitive ?: return null
    if (!prim.isString) return null
    return prim.content
}

internal fun JsonObject.strictIntParam(key: String): Int? {
    val prim = this[key] as? JsonPrimitive ?: return null
    if (prim.isString) return null
    return prim.intOrNull
}

internal fun JsonObject.strictLongParam(key: String): Long? {
    val prim = this[key] as? JsonPrimitive ?: return null
    if (prim.isString) return null
    return prim.longOrNull
}

internal fun JsonObject.strictBooleanParam(key: String): Boolean? {
    val prim = this[key] as? JsonPrimitive ?: return null
    if (prim.isString) return null
    return prim.booleanOrNull
}

internal fun JsonObject.strictFloatParam(key: String): Float? {
    val prim = this[key] as? JsonPrimitive ?: return null
    if (prim.isString) return null
    return prim.doubleOrNull?.toFloat()
}
