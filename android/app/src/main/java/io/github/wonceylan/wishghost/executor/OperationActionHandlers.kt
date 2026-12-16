package io.github.wonceylan.wishghost.executor

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.view.accessibility.AccessibilityNodeInfo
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
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.MuseAccessibilityService
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/**
 * 第二阶段受控操作动作执行器接口（与 Android 系统服务解耦，便于单元测试）。
 */
interface OperationActionExecutor {
    fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome
}

/**
 * Android 端第二阶段受控操作动作实现：
 * - ui.tap / ui.long_press：支持坐标 (x, y) 或 text / view_id 节点查找，敏感文本/节点拒绝并返回 ERR_SENSITIVE_NODE_BLOCKED
 * - ui.swipe：支持 (x1, y1, x2, y2, duration_ms) 滑动手势
 * - ui.input：向当前聚焦可编辑节点输入文本（密码框与非可编辑节点拒绝并返回 ERR_FOCUS_NOT_EDITABLE）
 * - ui.back / ui.home：执行全局返回/桌面导航
 * - app.launch：校验黑名单后通过 PackageManager 启动目标应用
 *
 * 所有操作执行前均强制校验执行器未停用且当前前台窗口非黑名单、非敏感 Activity、非执行器自身。
 */
class AndroidOperationActionExecutor(
    private val contextProvider: () -> Context? = {
        val service = ExecutorRuntimeState.currentAccessibilityService()
        service?.applicationContext ?: service
    },
    private val snapshotRegistry: UiSnapshotRegistry = ExecutorRuntimeState.uiSnapshotRegistry,
    private val sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    private val passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
    private val ocrEngine: OnDeviceOcrEngine? = null,
    private val mainScreenFrameProvider: (() -> OcrImageFrame?)? = null,
) : OperationActionExecutor {

    constructor(context: Context) : this(contextProvider = { context.applicationContext })

    override fun executeOperation(action: String, params: JsonObject): ActionExecutionOutcome {
        if (ExecutorRuntimeState.isPaused.value) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行操作",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        return when (action) {
            "ui.tap" -> withForegroundGuard(action) { service ->
                handleTapOrLongPress(service = service, action = action, params = params, isLongPress = false)
            }
            "ui.tap_text_ocr" -> withForegroundGuard(action) { service ->
                handleTapTextOcr(service = service, action = action, params = params)
            }
            "ui.long_press" -> withForegroundGuard(action) { service ->
                handleTapOrLongPress(service = service, action = action, params = params, isLongPress = true)
            }
            "ui.swipe" -> withForegroundGuard(action) { service ->
                handleSwipe(service = service, params = params)
            }
            "ui.input" -> withForegroundGuard(action) { service ->
                handleInput(service = service, params = params)
            }
            "ui.back" -> withForegroundGuard(action) { service ->
                handleGlobalNavigation(service = service, action = action, isHome = false)
            }
            "ui.home" -> withForegroundGuard(action) { service ->
                handleGlobalNavigation(service = service, action = action, isHome = true)
            }
            "app.launch" -> handleAppLaunch(params = params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的操作动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    private inline fun withForegroundGuard(
        action: String,
        block: (MuseAccessibilityService) -> ActionExecutionOutcome,
    ): ActionExecutionOutcome {
        val service = ExecutorRuntimeState.currentAccessibilityService()
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法执行 $action",
                auditSummary = "$action 失败：无障碍服务未绑定",
            )

        val fg = service.inspectForegroundWindow()
        if (fg.blocked) {
            return blockedForegroundOutcome(action, fg.guardCode, fg.message)
        }
        return block(service)
    }

    private fun handleTapOrLongPress(
        service: MuseAccessibilityService,
        action: String,
        params: JsonObject,
        isLongPress: Boolean,
    ): ActionExecutionOutcome {
        val durationMs = if (isLongPress) {
            parseDurationMs(params, DEFAULT_LONG_PRESS_DURATION_MS)
                ?: return invalidParams(action, "duration_ms 必须为 1..${MAX_GESTURE_DURATION_MS} 之间的整数")
        } else {
            0L
        }

        val hasX = params.hasNonNull("x")
        val hasY = params.hasNonNull("y")
        val x = params.floatParam("x")
        val y = params.floatParam("y")

        if (hasX || hasY) {
            if (x == null || y == null || !x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
                return invalidParams(action, "$action 坐标参数 x/y 必须为非负有限数值")
            }
        }

        if (params.hasNonNull("ref") && params.stringParam("ref") == null) {
            return invalidParams(action, "$action 参数 ref 必须为字符串")
        }
        if (params.hasNonNull("fingerprint") && params.stringParam("fingerprint") == null) {
            return invalidParams(action, "$action 参数 fingerprint 必须为字符串")
        }
        if (params.hasNonNull("expected_fingerprint") && params.stringParam("expected_fingerprint") == null) {
            return invalidParams(action, "$action 参数 expected_fingerprint 必须为字符串")
        }

        val refQuery = params.stringParam("ref")?.trim()
        val fpQuery = (params.stringParam("fingerprint") ?: params.stringParam("expected_fingerprint"))?.trim()
        val textQuery = params.stringParam("text")?.trim()
        val viewIdQuery = params.stringParam("view_id")?.trim()
        if (params.hasNonNull("source")) {
            val sourceRaw = params.stringParam("source")?.trim()?.lowercase()
            if (sourceRaw == null || (sourceRaw != OcrTextBlock.SOURCE_OCR && sourceRaw != "a11y")) {
                return invalidParams(action, "$action 参数 source 仅支持 'ocr' 或 'a11y'")
            }
            if (sourceRaw == OcrTextBlock.SOURCE_OCR) {
                if (isLongPress) {
                    return invalidParams(action, "ui.long_press 暂不支持 source=ocr，请改用 ui.tap / ui.tap_text_ocr")
                }
                return handleTapTextOcr(service = service, action = action, params = params)
            }
        }

        if (!textQuery.isNullOrEmpty() && OperationSafetyGuard.containsSensitiveNodeKeyword(textQuery)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标文本命中敏感操作关键词，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED}",
            )
        }

        if (x != null && y != null) {
            // 坐标点按兜底检查：若当前活动窗口界面树可用，按坐标命中节点执行硬拒绝与敏感词确认
            var confirmedByUser = false
            var confirmAuditSuffix = ""
            val treeCapture = runCatching {
                service.captureActiveWindowTree(maxNodes = UiTreeExtractor.DEFAULT_MAX_NODES)
            }.getOrNull()
            if (treeCapture is UiTreeCaptureResult.Success) {
                val hitNode = SensitiveConfirmationPolicy.findDeepestNodeAt(treeCapture.payload.nodes, x, y)
                if (hitNode != null) {
                    if (passwordHandoffCoordinator != null) {
                        when (
                            val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                                foregroundPackage = treeCapture.payload.packageName,
                                foregroundClassName = treeCapture.payload.activityClassName,
                                nodePackageName = treeCapture.payload.packageName,
                                isPassword = hitNode.password,
                                isEditable = hitNode.editable,
                                className = hitNode.className,
                                viewIdResourceName = hitNode.viewId,
                                labelText = hitNode.text,
                                contentDescription = hitNode.contentDescription,
                            )
                        ) {
                            is HandoffTriggerDecision.HardDeny -> {
                                return ActionExecutionOutcome(
                                    ok = false,
                                    code = handoffDecision.code,
                                    message = handoffDecision.reason,
                                    auditSummary = "$action 拦截：${handoffDecision.code}",
                                )
                            }
                            is HandoffTriggerDecision.TriggerHandoff -> {
                                val outcome = passwordHandoffCoordinator.performHandoff(
                                    action = action,
                                    packageName = handoffDecision.packageName,
                                    reason = handoffDecision.reason,
                                    displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                                )
                                return passwordHandoffCoordinator.toActionOutcome(action, outcome)
                            }
                            HandoffTriggerDecision.NotApplicable -> Unit
                        }
                    }

                    val hardBlocked = hitNode.password ||
                        hitNode.redacted ||
                        OperationSafetyGuard.isSensitiveTargetNode(
                            isPassword = hitNode.password,
                            viewIdResourceName = hitNode.viewId,
                            className = hitNode.className,
                            text = hitNode.text,
                            contentDescription = hitNode.contentDescription,
                        )
                    if (hardBlocked) {
                        return ActionExecutionOutcome(
                            ok = false,
                            code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                            message = "目标坐标命中敏感支付/密码/验证码保护规则，拒绝执行 $action",
                            auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED}",
                        )
                    }
                    if (sensitiveConfirmGate != null) {
                        val pageTitle = UiTreeExtractor.extractPageTitle(treeCapture.payload.nodes)
                        when (
                            val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                                action = action,
                                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                                packageName = treeCapture.payload.packageName,
                                activityClassName = treeCapture.payload.activityClassName,
                                pageTitle = pageTitle,
                                textCandidates = listOf(hitNode.text, hitNode.contentDescription),
                            )
                        ) {
                            is ConfirmationGateDecision.Rejected -> {
                                return ActionExecutionOutcome(
                                    ok = false,
                                    code = confirm.errorCode,
                                    message = confirm.message,
                                    data = buildJsonObject {
                                        put("mode", "coords")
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
                }
            }

            val dispatched = if (isLongPress) {
                service.dispatchLongPress(x, y, durationMs)
            } else {
                service.dispatchTap(x, y)
            }
            if (!dispatched) {
                return gestureFailed(action, "坐标 ($x, $y) 手势派发失败或被取消")
            }
            val data = buildJsonObject {
                put("mode", "coords")
                put("x", x.toDouble())
                put("y", y.toDouble())
                if (isLongPress) {
                    put("duration_ms", durationMs)
                }
                if (confirmedByUser) {
                    put("confirmation_required", true)
                    put("confirmed", true)
                }
            }
            return ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = data,
                auditSummary = "$action 成功：coords=(${x.toInt()},${y.toInt()})$confirmAuditSuffix",
                localRequiresApproval = confirmedByUser,
            )
        }

        if (!refQuery.isNullOrEmpty()) {
            return RefTapCoordinator.executeRefTap(
                action = action,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                ref = refQuery,
                callerFingerprint = fpQuery,
                registry = snapshotRegistry,
                liveTreeProvider = { service.captureActiveWindowTree(maxNodes = UiTreeExtractor.DEFAULT_MAX_NODES) },
                dispatchGesture = { targetX, targetY ->
                    val dispatched = if (isLongPress) {
                        service.dispatchLongPress(targetX, targetY, durationMs)
                    } else {
                        service.dispatchTap(targetX, targetY)
                    }
                    if (!dispatched) {
                        gestureFailed(action, "目标节点手势派发失败或被取消")
                    } else {
                        null
                    }
                },
                extraSuccessData = {
                    if (isLongPress) {
                        put("duration_ms", durationMs)
                    }
                },
                includeDisplayIdInData = false,
                sensitiveConfirmGate = sensitiveConfirmGate,
                passwordHandoffCoordinator = passwordHandoffCoordinator,
            )
        }

        val lookupMode: String
        val node: AccessibilityNodeInfo?
        when {
            !viewIdQuery.isNullOrEmpty() -> {
                lookupMode = "view_id"
                node = service.findNodeByViewId(viewIdQuery)
            }
            !textQuery.isNullOrEmpty() -> {
                lookupMode = "text"
                node = service.findNodeByText(textQuery)
            }
            else -> {
                return invalidParams(action, "$action 需要提供有效坐标 (x, y)、ref、text 或 view_id")
            }
        }

        if (node == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_NODE_NOT_FOUND,
                message = "未找到匹配目标节点",
                auditSummary = "$action 失败：${ErrorCodes.ERR_NODE_NOT_FOUND} ($lookupMode)",
            )
        }

        val rect = Rect()
        val nodePkg: String?
        val nodeText: String?
        val nodeDesc: String?
        val nodeHint: String?
        val nodeViewId: String?
        val nodeClass: String?
        val nodeIsPassword: Boolean
        val nodeIsEditable: Boolean
        val nodeInputType: Int
        try {
            node.getBoundsInScreen(rect)
            nodePkg = node.packageName?.toString()
            nodeIsPassword = node.isPassword
            nodeIsEditable = node.isEditable
            nodeInputType = node.inputType
            nodeText = if (nodeIsPassword) null else node.text?.toString()
            nodeDesc = node.contentDescription?.toString()
            nodeHint = node.hintText?.toString()
            nodeViewId = node.viewIdResourceName
            nodeClass = node.className?.toString()
        } finally {
            recycleNodeSafely(node)
        }

        if (OperationSafetyGuard.isPackageBlocked(nodePkg)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标节点所属应用命中安全黑名单，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_BLACKLISTED_PACKAGE}",
            )
        }

        if (passwordHandoffCoordinator != null) {
            when (
                val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                    foregroundPackage = ExecutorRuntimeState.foregroundPackage,
                    foregroundClassName = ExecutorRuntimeState.foregroundClassName,
                    nodePackageName = nodePkg,
                    isPassword = nodeIsPassword,
                    inputType = nodeInputType,
                    isEditable = nodeIsEditable,
                    className = nodeClass,
                    viewIdResourceName = nodeViewId,
                    hintText = nodeHint,
                    labelText = nodeText,
                    contentDescription = nodeDesc,
                )
            ) {
                is HandoffTriggerDecision.HardDeny -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = handoffDecision.code,
                        message = handoffDecision.reason,
                        auditSummary = "$action 拦截：${handoffDecision.code}",
                    )
                }
                is HandoffTriggerDecision.TriggerHandoff -> {
                    val outcome = passwordHandoffCoordinator.performHandoff(
                        action = action,
                        packageName = handoffDecision.packageName,
                        reason = handoffDecision.reason,
                        displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                    )
                    return passwordHandoffCoordinator.toActionOutcome(action, outcome)
                }
                HandoffTriggerDecision.NotApplicable -> Unit
            }
        }

        val sensitiveByNode = OperationSafetyGuard.isSensitiveTargetNode(
            isPassword = nodeIsPassword,
            viewIdResourceName = nodeViewId,
            hintText = nodeHint,
            className = nodeClass,
            text = nodeText,
            contentDescription = nodeDesc,
        )

        if (sensitiveByNode) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED}",
            )
        }

        if (rect.isEmpty || rect.centerX() < 0 || rect.centerY() < 0) {
            return gestureFailed(action, "目标节点屏幕坐标无效，无法派发手势")
        }

        // Tier 2：硬拒绝通过后，检查敏感词本地弹窗确认
        var confirmedByUser = false
        var confirmAuditSuffix = ""
        if (sensitiveConfirmGate != null) {
            when (
                val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                    action = action,
                    displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                    packageName = nodePkg ?: ExecutorRuntimeState.foregroundPackage,
                    activityClassName = ExecutorRuntimeState.foregroundClassName,
                    pageTitle = null,
                    textCandidates = listOf(textQuery, nodeText, nodeDesc, nodeHint),
                )
            ) {
                is ConfirmationGateDecision.Rejected -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = confirm.errorCode,
                        message = confirm.message,
                        data = buildJsonObject {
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

        val targetX = rect.centerX().toFloat()
        val targetY = rect.centerY().toFloat()
        val dispatched = if (isLongPress) {
            service.dispatchLongPress(targetX, targetY, durationMs)
        } else {
            service.dispatchTap(targetX, targetY)
        }
        if (!dispatched) {
            return gestureFailed(action, "目标节点手势派发失败或被取消")
        }

        val data = buildJsonObject {
            put("mode", lookupMode)
            put("x", targetX.toDouble())
            put("y", targetY.toDouble())
            if (isLongPress) {
                put("duration_ms", durationMs)
            }
            if (confirmedByUser) {
                put("confirmation_required", true)
                put("confirmed", true)
            }
            put(
                "bounds",
                buildJsonObject {
                    put("left", rect.left)
                    put("top", rect.top)
                    put("right", rect.right)
                    put("bottom", rect.bottom)
                },
            )
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "$action 成功：$lookupMode @(${rect.centerX()},${rect.centerY()})$confirmAuditSuffix",
            localRequiresApproval = confirmedByUser,
        )
    }

    private fun handleTapTextOcr(
        service: MuseAccessibilityService,
        action: String,
        params: JsonObject,
    ): ActionExecutionOutcome {
        val textQuery = params.stringParam("text")?.trim().orEmpty()
        if (textQuery.isEmpty()) {
            return invalidParams(action, "$action 缺少有效的 text 字符串参数")
        }
        val fgPkg = service.inspectForegroundWindow().packageName ?: ExecutorRuntimeState.foregroundPackage
        return OcrCoordinator.executeTapByOcrText(
            action = action,
            displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
            queryText = textQuery,
            packageName = fgPkg,
            ocrEngine = ocrEngine,
            frameProvider = {
                mainScreenFrameProvider?.invoke() ?: service.captureLocalScreenshotForOcr()
            },
            dispatchTap = { targetX, targetY ->
                if (!service.dispatchTap(targetX, targetY)) {
                    gestureFailed(action, "OCR 目标坐标 (${targetX.toInt()}, ${targetY.toInt()}) 手势派发失败或被取消")
                } else {
                    null
                }
            },
            sensitiveConfirmGate = sensitiveConfirmGate,
            includeDisplayIdInData = false,
        )
    }

    private fun handleSwipe(
        service: MuseAccessibilityService,
        params: JsonObject,
    ): ActionExecutionOutcome {
        val action = "ui.swipe"
        val x1 = params.floatParam("x1")
        val y1 = params.floatParam("y1")
        val x2 = params.floatParam("x2")
        val y2 = params.floatParam("y2")
        if (x1 == null || y1 == null || x2 == null || y2 == null ||
            !x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite() ||
            x1 < 0f || y1 < 0f || x2 < 0f || y2 < 0f
        ) {
            return invalidParams(action, "ui.swipe 需要提供非负有限坐标 x1, y1, x2, y2")
        }

        val durationMs = parseDurationMs(params, DEFAULT_SWIPE_DURATION_MS)
            ?: return invalidParams(action, "duration_ms 必须为 1..${MAX_GESTURE_DURATION_MS} 之间的整数")

        val dispatched = service.dispatchSwipe(x1, y1, x2, y2, durationMs)
        if (!dispatched) {
            return gestureFailed(action, "滑动手势派发失败或被取消")
        }

        val data = buildJsonObject {
            put("x1", x1.toDouble())
            put("y1", y1.toDouble())
            put("x2", x2.toDouble())
            put("y2", y2.toDouble())
            put("duration_ms", durationMs)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "ui.swipe 成功：(${x1.toInt()},${y1.toInt()})->(${x2.toInt()},${y2.toInt()}), ${durationMs}ms",
        )
    }

    private fun handleInput(
        service: MuseAccessibilityService,
        params: JsonObject,
    ): ActionExecutionOutcome {
        val action = "ui.input"
        val text = params.stringParam("text")
            ?: return invalidParams(action, "ui.input 缺少有效的 text 字符串参数")

        if (passwordHandoffCoordinator != null) {
            val focusedMeta = runCatching { service.inspectFocusedInputNode() }.getOrNull()
            if (focusedMeta != null) {
                when (
                    val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                        foregroundPackage = ExecutorRuntimeState.foregroundPackage,
                        foregroundClassName = ExecutorRuntimeState.foregroundClassName,
                        nodePackageName = focusedMeta.packageName,
                        isPassword = focusedMeta.isPassword,
                        isPasswordInputType = focusedMeta.isPasswordInputType,
                        inputType = focusedMeta.inputType,
                        isEditable = focusedMeta.isEditable,
                        className = focusedMeta.className,
                        viewIdResourceName = focusedMeta.viewIdResourceName,
                        hintText = focusedMeta.hintText,
                        contentDescription = focusedMeta.contentDescription,
                    )
                ) {
                    is HandoffTriggerDecision.HardDeny -> {
                        return ActionExecutionOutcome(
                            ok = false,
                            code = handoffDecision.code,
                            message = handoffDecision.reason,
                            data = buildJsonObject {
                                put("blocked", true)
                            },
                            auditSummary = "ui.input 拦截：${handoffDecision.code}",
                        )
                    }
                    is HandoffTriggerDecision.TriggerHandoff -> {
                        // 红线：绝不调用 setFocusedText 代填，直接进入主屏交接等待用户本人填写
                        val outcome = passwordHandoffCoordinator.performHandoff(
                            action = action,
                            packageName = handoffDecision.packageName,
                            reason = handoffDecision.reason,
                            displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                        )
                        return passwordHandoffCoordinator.toActionOutcome(action, outcome)
                    }
                    HandoffTriggerDecision.NotApplicable -> Unit
                }
            }
        }

        val ok = service.setFocusedText(text)
        if (!ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_FOCUS_NOT_EDITABLE,
                message = "当前无聚焦的可编辑输入节点，或目标为受保护的密码/黑名单输入框",
                data = buildJsonObject {
                    put("text_length", text.length)
                },
                auditSummary = "ui.input 失败(${ErrorCodes.ERR_FOCUS_NOT_EDITABLE})：text_length=${text.length}",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("text_length", text.length)
            },
            auditSummary = "ui.input 成功：text_length=${text.length}",
        )
    }

    private fun handleGlobalNavigation(
        service: MuseAccessibilityService,
        action: String,
        isHome: Boolean,
    ): ActionExecutionOutcome {
        val ok = if (isHome) service.globalHome() else service.globalBack()
        if (!ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "系统全局导航动作 $action 执行失败",
                auditSummary = "$action 失败：${ErrorCodes.ERR_ACTION_FAILED}",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("global_action", if (isHome) "home" else "back")
            },
            auditSummary = "$action 成功",
        )
    }

    private fun handleAppLaunch(params: JsonObject): ActionExecutionOutcome {
        val action = "app.launch"
        val service = ExecutorRuntimeState.currentAccessibilityService()
        val ctx: Context?
        if (service != null) {
            val fg = service.inspectForegroundWindow()
            if (fg.blocked) {
                return blockedForegroundOutcome(action, fg.guardCode, fg.message)
            }
            ctx = contextProvider() ?: service.applicationContext ?: service
        } else {
            val providedCtx = contextProvider()
                ?: return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                    message = "无障碍服务未开启或尚未绑定，无法校验前台窗口并启动应用",
                    auditSummary = "app.launch 失败：无障碍服务未绑定",
                )
            val guard = SecurityBlacklist.evaluateWindow(
                ExecutorRuntimeState.foregroundPackage,
                ExecutorRuntimeState.foregroundClassName,
            )
            if (guard is WindowGuardResult.Blocked) {
                return blockedForegroundOutcome(action, guard.code, guard.reason)
            }
            ctx = providedCtx
        }

        val packageName = params.stringParam("package_name")?.trim().orEmpty()
        if (packageName.isEmpty()) {
            return invalidParams(action, "app.launch 缺少有效的 package_name 参数")
        }

        if (OperationSafetyGuard.isPackageBlocked(packageName)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标应用命中本地安全黑名单，拒绝启动: $packageName",
                auditSummary = "app.launch 拦截：${ErrorCodes.ERR_BLACKLISTED_PACKAGE} ($packageName)",
            )
        }

        val launchIntent = runCatching {
            ctx.packageManager.getLaunchIntentForPackage(packageName)
        }.getOrNull() ?: return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_APP_NOT_FOUND,
            message = "未找到可启动的应用: $packageName",
            auditSummary = "app.launch 失败：${ErrorCodes.ERR_APP_NOT_FOUND} ($packageName)",
        )

        if (SecurityBlacklist.isSensitiveActivity(packageName, launchIntent.component?.className)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                message = "目标启动入口命中敏感 Activity 熔断规则，拒绝启动",
                auditSummary = "app.launch 拦截：${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED} ($packageName)",
            )
        }

        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            ctx.startActivity(launchIntent)
            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("package_name", packageName)
                },
                auditSummary = "app.launch 成功：pkg=$packageName",
            )
        } catch (_: ActivityNotFoundException) {
            ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                message = "未找到可启动的应用 Activity: $packageName",
                auditSummary = "app.launch 失败：${ErrorCodes.ERR_APP_NOT_FOUND} ($packageName)",
            )
        } catch (e: Exception) {
            ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "启动应用失败：${e.javaClass.simpleName}",
                auditSummary = "app.launch 失败：${e.javaClass.simpleName} ($packageName)",
            )
        }
    }

    private fun blockedForegroundOutcome(
        action: String,
        guardCode: String,
        reason: String,
    ): ActionExecutionOutcome {
        return ActionExecutionOutcome(
            ok = false,
            code = guardCode,
            message = reason,
            data = buildJsonObject {
                put("blocked", true)
                put("fused", guardCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
            },
            auditSummary = "$action 拦截：$guardCode",
        )
    }

    private fun invalidParams(action: String, message: String): ActionExecutionOutcome {
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = message,
            auditSummary = "$action 参数非法：$message",
        )
    }

    private fun gestureFailed(action: String, message: String): ActionExecutionOutcome {
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_GESTURE_FAILED,
            message = message,
            auditSummary = "$action 失败：${ErrorCodes.ERR_GESTURE_FAILED}",
        )
    }

    private fun parseDurationMs(params: JsonObject, defaultValue: Long): Long? {
        if (!params.hasNonNull("duration_ms")) return defaultValue
        val prim = params["duration_ms"] as? JsonPrimitive ?: return null
        if (prim.isString) return null
        val parsed = prim.longOrNull ?: return null
        if (parsed !in 1L..MAX_GESTURE_DURATION_MS) return null
        return parsed
    }

    private fun JsonObject.hasNonNull(key: String): Boolean {
        val elem = this[key] ?: return false
        return elem !is JsonNull
    }

    private fun JsonObject.floatParam(key: String): Float? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (prim.isString) return null
        return prim.doubleOrNull?.toFloat()
    }

    private fun JsonObject.stringParam(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content
    }

    @Suppress("DEPRECATION")
    private fun recycleNodeSafely(node: AccessibilityNodeInfo?) {
        if (node != null) {
            runCatching { node.recycle() }
        }
    }

    companion object {
        private const val DEFAULT_LONG_PRESS_DURATION_MS = 650L
        private const val DEFAULT_SWIPE_DURATION_MS = 300L
        private const val MAX_GESTURE_DURATION_MS = 60_000L
    }
}
