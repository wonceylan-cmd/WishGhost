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
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.MAX_DISPLAY_DIMENSION
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.DEFAULT_LONG_PRESS_DURATION_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.MAX_GESTURE_DURATION_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.DEFAULT_OCR_CAPTURE_QUALITY

internal fun VirtualDisplayActionHandlers.handleTap(params: JsonObject): ActionExecutionOutcome {
    val action = "display.tap"
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val hasX = params.hasNonNull("x")
    val hasY = params.hasNonNull("y")
    val x = params.strictFloatParam("x")
    val y = params.strictFloatParam("y")
    if (hasX || hasY) {
        if (x == null || y == null || !x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
            return invalidParams(action, "display.tap 坐标参数 x, y 必须为非负有限数值")
        }
    }

    if (params.hasNonNull("ref") && params.strictStringParam("ref") == null) {
        return invalidParams(action, "display.tap 参数 ref 必须为字符串")
    }
    if (params.hasNonNull("fingerprint") && params.strictStringParam("fingerprint") == null) {
        return invalidParams(action, "display.tap 参数 fingerprint 必须为字符串")
    }
    if (params.hasNonNull("expected_fingerprint") && params.strictStringParam("expected_fingerprint") == null) {
        return invalidParams(action, "display.tap 参数 expected_fingerprint 必须为字符串")
    }
    if (params.hasNonNull("text") && params.strictStringParam("text") == null) {
        return invalidParams(action, "display.tap 参数 text 必须为字符串")
    }
    if (params.hasNonNull("view_id") && params.strictStringParam("view_id") == null) {
        return invalidParams(action, "display.tap 参数 view_id 必须为字符串")
    }

    val refQuery = params.strictStringParam("ref")?.trim()
    val fpQuery = (params.strictStringParam("fingerprint") ?: params.strictStringParam("expected_fingerprint"))?.trim()
    val textQuery = params.strictStringParam("text")?.trim()
    val viewIdQuery = params.strictStringParam("view_id")?.trim()

    if (params.hasNonNull("source")) {
        val sourceRaw = params.strictStringParam("source")?.trim()?.lowercase()
        if (sourceRaw == null || (sourceRaw != OcrTextBlock.SOURCE_OCR && sourceRaw != "a11y")) {
            return invalidParams(action, "display.tap 参数 source 仅支持 'ocr' 或 'a11y'")
        }
        if (sourceRaw == OcrTextBlock.SOURCE_OCR) {
            return handleTapTextOcr(action = action, params = params)
        }
    }

    if (!textQuery.isNullOrEmpty() && OperationSafetyGuard.isSensitiveNodeKeywordBlocked(textQuery)) {
        return blockedSensitiveNodeOutcome(
            action = action,
            displayId = displayId,
            reason = "目标文本命中敏感操作关键词，拒绝执行 display.tap",
        )
    }
    if (!viewIdQuery.isNullOrEmpty() && OperationSafetyGuard.isSensitiveTargetNodeBlocked(viewIdResourceName = viewIdQuery)) {
        return blockedSensitiveNodeOutcome(
            action = action,
            displayId = displayId,
            reason = "目标 view_id 命中敏感节点保护规则，拒绝执行 display.tap",
        )
    }

    checkDisplayWindowGuard(action, displayId)?.let { return it }

    if (x != null && y != null) {
        val trackedWindow = ExecutorRuntimeState.getDisplayWindow(displayId)
        var tapWakeAudit: WakeInjectionAudit? = null
        return CoordTapCoordinator.executeCoordsTap(
            action = action,
            displayId = displayId,
            x = x,
            y = y,
            registry = snapshotRegistry,
            expectedPackageName = trackedWindow?.first,
            expectedActivityClassName = trackedWindow?.second,
            liveTreeProvider = { displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES) },
            dispatchGesture = {
                val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
                    shizukuOps.injectTap(displayId, x, y)
                }
                tapWakeAudit = wakeAudit
                when (result) {
                    is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
                    is ShizukuOperationResult.Success -> null
                }
            },
            extraSuccessData = {
                tapWakeAudit?.let { put("wake", it.toJsonObject()) }
            },
            includeDisplayIdInData = true,
            sensitiveConfirmGate = sensitiveConfirmGate,
            passwordHandoffCoordinator = passwordHandoffCoordinator,
            successAuditBuilder = { _, confirmAuditSuffix ->
                "display.tap 成功：display_id=$displayId, (${x.toInt()},${y.toInt()})$confirmAuditSuffix${tapWakeAudit?.auditSuffix.orEmpty()}"
            },
        )
    }

    if (!refQuery.isNullOrEmpty()) {
        var refWakeAudit: WakeInjectionAudit? = null
        return RefTapCoordinator.executeRefTap(
            action = action,
            displayId = displayId,
            ref = refQuery,
            callerFingerprint = fpQuery,
            registry = snapshotRegistry,
            liveTreeProvider = { displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES) },
            dispatchGesture = { centerX, centerY ->
                val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
                    shizukuOps.injectTap(displayId, centerX, centerY)
                }
                refWakeAudit = wakeAudit
                when (result) {
                    is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
                    is ShizukuOperationResult.Success -> null
                }
            },
            extraSuccessData = {
                refWakeAudit?.let { put("wake", it.toJsonObject()) }
            },
            extraAuditSuffix = { refWakeAudit?.auditSuffix.orEmpty() },
            includeDisplayIdInData = true,
            sensitiveConfirmGate = sensitiveConfirmGate,
            passwordHandoffCoordinator = passwordHandoffCoordinator,
        )
    }

    val lookupMode: String
    val lookupValue: String
    when {
        !viewIdQuery.isNullOrEmpty() -> {
            lookupMode = "view_id"
            lookupValue = viewIdQuery
        }
        !textQuery.isNullOrEmpty() -> {
            lookupMode = "text"
            lookupValue = textQuery
        }
        else -> {
            return invalidParams(action, "display.tap 需要提供有效坐标 (x, y)、ref、text 或 view_id")
        }
    }

    val trackedWindowForLookup = ExecutorRuntimeState.getDisplayWindow(displayId)
    val reusedExpectTree = ExpectTreeReuseContext.getFreshTree(
        displayId = displayId,
        expectedPackageName = trackedWindowForLookup?.first,
        expectedActivityClassName = trackedWindowForLookup?.second,
    )
    val payload = reusedExpectTree ?: when (val capture = displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES)) {
        is UiTreeCaptureResult.Blocked -> {
            return ActionExecutionOutcome(
                ok = false,
                code = capture.errorCode,
                message = capture.message,
                data = buildJsonObject {
                    put("display_id", displayId)
                    if (capture.errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
                        capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED
                    ) {
                        put("blocked", true)
                        put("fused", capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                    }
                },
                auditSummary = "display.tap 拦截：${capture.errorCode} (display_id=$displayId)",
            )
        }
        is UiTreeCaptureResult.Success -> capture.payload
    }

    val targetNode = findTargetNodeInTree(
        nodes = payload.nodes,
        lookupMode = lookupMode,
        query = lookupValue,
    ) ?: return ActionExecutionOutcome(
        ok = false,
        code = ErrorCodes.ERR_NODE_NOT_FOUND,
        message = "虚拟屏 displayId=$displayId 界面树中未找到匹配目标节点",
        data = buildJsonObject {
            put("display_id", displayId)
            put("mode", lookupMode)
        },
        auditSummary = "display.tap 失败：${ErrorCodes.ERR_NODE_NOT_FOUND} (display_id=$displayId, $lookupMode)",
    )

    if (passwordHandoffCoordinator != null) {
        when (
            val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                foregroundPackage = payload.packageName,
                foregroundClassName = payload.activityClassName,
                nodePackageName = payload.packageName,
                isPassword = targetNode.password,
                isEditable = targetNode.editable,
                className = targetNode.className,
                viewIdResourceName = targetNode.viewId,
                labelText = targetNode.text,
                contentDescription = targetNode.contentDescription,
            )
        ) {
            is HandoffTriggerDecision.HardDeny -> {
                return blockedOutcome(
                    action = action,
                    code = handoffDecision.code,
                    reason = handoffDecision.reason,
                    displayId = displayId,
                )
            }
            is HandoffTriggerDecision.TriggerHandoff -> {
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

    val sensitiveNode = targetNode.redacted ||
        OperationSafetyGuard.isSensitiveTargetNodeBlocked(
            isPassword = targetNode.password,
            viewIdResourceName = targetNode.viewId,
            className = targetNode.className,
            text = targetNode.text,
            contentDescription = targetNode.contentDescription,
        )
    if (sensitiveNode) {
        return blockedSensitiveNodeOutcome(
            action = action,
            displayId = displayId,
            reason = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行 display.tap",
        )
    }

    val bounds = targetNode.bounds
    val centerX = (bounds.left + bounds.right) / 2f
    val centerY = (bounds.top + bounds.bottom) / 2f
    if (!hasValidBounds(bounds) || centerX < 0f || centerY < 0f) {
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_GESTURE_FAILED,
            message = "目标节点屏幕坐标无效，无法注入点按",
            data = buildJsonObject {
                put("display_id", displayId)
                put("mode", lookupMode)
            },
            auditSummary = "display.tap 失败：${ErrorCodes.ERR_GESTURE_FAILED} (display_id=$displayId, $lookupMode)",
        )
    }

    // Tier 2：硬拒绝通过后，检查敏感词主屏本地弹窗确认（虚拟屏操作同样在主屏弹窗）
    var confirmedByUser = false
    var confirmAuditSuffix = ""
    if (sensitiveConfirmGate != null) {
        val pageTitle = UiTreeExtractor.extractPageTitle(payload.nodes)
        when (
            val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                action = action,
                displayId = displayId,
                packageName = payload.packageName,
                activityClassName = payload.activityClassName,
                pageTitle = pageTitle,
                textCandidates = listOf(textQuery, targetNode.text, targetNode.contentDescription),
                nodeIsPassword = targetNode.password,
                nodeViewIdResourceName = targetNode.viewId,
                nodeClassName = targetNode.className,
            )
        ) {
            is ConfirmationGateDecision.Rejected -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = confirm.errorCode,
                    message = confirm.message,
                    data = buildJsonObject {
                        put("display_id", displayId)
                        put("mode", lookupMode)
                        put("confirmation_required", true)
                        put("confirmed", false)
                    },
                    auditSummary = confirm.auditSummary,
                    localRequiresApproval = true,
                )
            }
            is ConfirmationGateDecision.Approved -> {
                confirmedByUser = true
                confirmAuditSuffix = ", ${confirm.auditTag}"
            }
            is ConfirmationGateDecision.BypassedByWhitelist -> {
                confirmAuditSuffix = ", whitelist_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
            }
            is ConfirmationGateDecision.BypassedBySessionGrant -> {
                confirmAuditSuffix = ", session_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
            }
            ConfirmationGateDecision.NotSensitive,
            ConfirmationGateDecision.BypassedByLocalSetting,
            -> Unit
        }
    }

    val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
        shizukuOps.injectTap(displayId, centerX, centerY)
    }
    return when (result) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
        is ShizukuOperationResult.Success -> ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("display_id", displayId)
                put("mode", lookupMode)
                put("x", centerX.toDouble())
                put("y", centerY.toDouble())
                if (confirmedByUser) {
                    put("confirmation_required", true)
                    put("confirmed", true)
                }
                put(
                    "bounds",
                    buildJsonObject {
                        put("left", bounds.left)
                        put("top", bounds.top)
                        put("right", bounds.right)
                        put("bottom", bounds.bottom)
                    },
                )
                put("wake", wakeAudit.toJsonObject())
            },
            auditSummary = "display.tap 成功：display_id=$displayId, $lookupMode @(${centerX.toInt()},${centerY.toInt()})$confirmAuditSuffix${wakeAudit.auditSuffix}",
            localRequiresApproval = confirmedByUser,
        )
    }
}

internal fun VirtualDisplayActionHandlers.handleTapTextOcr(
    action: String,
    params: JsonObject,
): ActionExecutionOutcome {
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)
    val textQuery = params.strictStringParam("text")?.trim().orEmpty()
    if (textQuery.isEmpty()) {
        return invalidParams(action, "$action 缺少有效的 text 字符串参数")
    }

    checkDisplayWindowGuard(action, displayId)?.let { return it }

    val trackedPkg = ExecutorRuntimeState.getDisplayWindow(displayId)?.first
    var ocrWakeAudit: WakeInjectionAudit? = null
    return OcrCoordinator.executeTapByOcrText(
        action = action,
        displayId = displayId,
        queryText = textQuery,
        packageName = trackedPkg,
        ocrEngine = ocrEngine,
        frameProvider = { acquireVirtualDisplayFrameForOcr(displayId) },
        dispatchTap = { targetX, targetY ->
            val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
                shizukuOps.injectTap(displayId, targetX, targetY)
            }
            ocrWakeAudit = wakeAudit
            when (result) {
                is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
                is ShizukuOperationResult.Success -> null
            }
        },
        extraSuccessData = {
            ocrWakeAudit?.let { put("wake", it.toJsonObject()) }
        },
        extraAuditSuffix = { ocrWakeAudit?.auditSuffix.orEmpty() },
        sensitiveConfirmGate = sensitiveConfirmGate,
        includeDisplayIdInData = true,
    )
}

internal fun VirtualDisplayActionHandlers.acquireVirtualDisplayFrameForOcr(displayId: Int): OcrImageFrame? {
    val (dispW, dispH) = displayDimensions[displayId]
        ?: (HiddenApiSupport.DEFAULT_VD_WIDTH to HiddenApiSupport.DEFAULT_VD_HEIGHT)
    if (displayFrameProvider != null) {
        return displayFrameProvider.invoke(displayId, dispW, dispH)
    }
    val captureMaxWidth = dispW.coerceIn(1, MAX_DISPLAY_DIMENSION)
    val capture = shizukuOps.captureFrame(
        displayId = displayId,
        maxWidth = captureMaxWidth,
        quality = DEFAULT_OCR_CAPTURE_QUALITY,
    )
    if (capture !is ShizukuOperationResult.Success || capture.value.isEmpty()) {
        return null
    }
    val bytes = capture.value
    val (frameW, frameH) = runCatching {
        val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
        if (opts.outWidth > 0 && opts.outHeight > 0) {
            opts.outWidth to opts.outHeight
        } else {
            dispW to dispH
        }
    }.getOrDefault(dispW to dispH)
    return OcrImageFrame(
        frameWidth = frameW,
        frameHeight = frameH,
        displayWidth = dispW,
        displayHeight = dispH,
        jpegBytes = bytes,
    )
}

internal fun VirtualDisplayActionHandlers.handleLongPress(params: JsonObject): ActionExecutionOutcome {
    val action = "display.long_press"
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val x = params.strictFloatParam("x")
    val y = params.strictFloatParam("y")
    if (x == null || y == null || !x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
        return invalidParams(action, "display.long_press 需要提供非负有限坐标 x, y")
    }

    val durationMs = if (params.hasNonNull("duration_ms")) {
        val parsed = params.strictLongParam("duration_ms")
        if (parsed == null || parsed !in 1L..MAX_GESTURE_DURATION_MS) {
            return invalidParams(action, "duration_ms 必须为 1..${MAX_GESTURE_DURATION_MS} 之间的整数")
        }
        parsed
    } else {
        DEFAULT_LONG_PRESS_DURATION_MS
    }

    checkDisplayWindowGuard(action, displayId)?.let { return it }

    val trackedWindow = ExecutorRuntimeState.getDisplayWindow(displayId)
    var longPressWakeAudit: WakeInjectionAudit? = null
    return CoordTapCoordinator.executeCoordsTap(
        action = action,
        displayId = displayId,
        x = x,
        y = y,
        registry = snapshotRegistry,
        expectedPackageName = trackedWindow?.first,
        expectedActivityClassName = trackedWindow?.second,
        liveTreeProvider = { displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES) },
        dispatchGesture = {
            val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
                shizukuOps.injectLongPress(displayId, x, y, durationMs)
            }
            longPressWakeAudit = wakeAudit
            when (result) {
                is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
                is ShizukuOperationResult.Success -> null
            }
        },
        modeLabel = null,
        extraSuccessData = {
            put("duration_ms", durationMs)
            longPressWakeAudit?.let { put("wake", it.toJsonObject()) }
        },
        includeDisplayIdInData = true,
        sensitiveConfirmGate = sensitiveConfirmGate,
        passwordHandoffCoordinator = passwordHandoffCoordinator,
        successAuditBuilder = { _, confirmAuditSuffix ->
            "display.long_press 成功：display_id=$displayId, (${x.toInt()},${y.toInt()}), ${durationMs}ms$confirmAuditSuffix${longPressWakeAudit?.auditSuffix.orEmpty()}"
        },
    )
}
