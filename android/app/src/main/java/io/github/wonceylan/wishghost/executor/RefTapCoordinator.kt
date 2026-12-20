package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HandoffTriggerDecision
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.RefLookupResult
import io.github.wonceylan.wishghost.service.UiSnapshotProcessor
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeQueryResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

/**
 * 纯 JVM 可测试的 ui.tree / display.tree 增量 diff 参数解析与响应组装器。
 */
internal object UiTreeResponseBuilder {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    data class DiffRequestParams(
        val sinceFingerprint: String?,
        val diffRequested: Boolean,
    )

    fun parseDiffParams(params: JsonObject): Result<DiffRequestParams> {
        val sinceKey = when {
            params.containsKey("since_fingerprint") && params["since_fingerprint"] !is JsonNull -> "since_fingerprint"
            params.containsKey("last_fingerprint") && params["last_fingerprint"] !is JsonNull -> "last_fingerprint"
            params.containsKey("fingerprint") && params["fingerprint"] !is JsonNull -> "fingerprint"
            else -> null
        }

        val sinceFp = if (sinceKey != null) {
            val prim = params[sinceKey] as? JsonPrimitive
            if (prim == null || !prim.isString || prim.content.trim().isEmpty()) {
                return Result.failure(IllegalArgumentException("$sinceKey 必须为非空字符串"))
            }
            prim.content.trim()
        } else {
            null
        }

        val diffFlag = if (params.containsKey("diff") && params["diff"] !is JsonNull) {
            val prim = params["diff"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.booleanOrNull else null
            if (parsed == null) {
                return Result.failure(IllegalArgumentException("diff 必须为布尔值"))
            }
            parsed
        } else {
            false
        }

        return Result.success(
            DiffRequestParams(
                sinceFingerprint = sinceFp,
                diffRequested = diffFlag,
            ),
        )
    }

    fun buildResponseData(
        result: UiTreeQueryResult,
        displayId: Int? = null,
    ): JsonObject {
        val payload = result.payload
        return when (result.diffMode) {
            UiSnapshotRegistry.DIFF_MODE_UNCHANGED -> buildJsonObject {
                if (displayId != null) put("display_id", displayId)
                put("unchanged", true)
                put("diff_mode", UiSnapshotRegistry.DIFF_MODE_UNCHANGED)
                put("fingerprint", payload.fingerprint)
                result.previousFingerprint?.let { put("previous_fingerprint", it) }
                payload.packageName?.let { put("package_name", it) }
                payload.activityClassName?.let { put("activity_class", it) }
                put("node_count", payload.nodeCount)
                put("ref_count", payload.refCount)
                put("truncated", payload.truncated)
                put("redacted_count", payload.redactedCount)
                put("snapshot_ts_ms", payload.snapshotTsMs)
            }
            UiSnapshotRegistry.DIFF_MODE_DELTA -> buildJsonObject {
                if (displayId != null) put("display_id", displayId)
                put("unchanged", false)
                put("diff_mode", UiSnapshotRegistry.DIFF_MODE_DELTA)
                put("fingerprint", payload.fingerprint)
                result.previousFingerprint?.let { put("previous_fingerprint", it) }
                payload.packageName?.let { put("package_name", it) }
                payload.activityClassName?.let { put("activity_class", it) }
                put("node_count", payload.nodeCount)
                put("ref_count", payload.refCount)
                put("truncated", payload.truncated)
                put("redacted_count", payload.redactedCount)
                put("snapshot_ts_ms", payload.snapshotTsMs)
                result.diff?.let { diffPayload ->
                    put("diff", json.encodeToJsonElement(diffPayload))
                }
            }
            else -> {
                val serialized = json.encodeToJsonElement(payload).jsonObject
                buildJsonObject {
                    if (displayId != null) put("display_id", displayId)
                    put("unchanged", false)
                    put("diff_mode", UiSnapshotRegistry.DIFF_MODE_FULL)
                    result.previousFingerprint?.let { put("previous_fingerprint", it) }
                    serialized.forEach { (key, value) ->
                        put(key, value)
                    }
                }
            }
        }
    }
}

/**
 * 纯 JVM 可测试的 tap-by-ref 协调器（主屏 displayId=0 与虚拟屏 displayId>0 统一复用）：
 * 1. 按 displayId 在 UiSnapshotRegistry 查找 ref 并校验 120s TTL（过期返回 ERR_REF_EXPIRED）；
 * 2. 派发手势前实时重读当前屏幕树计算 fingerprint，与读屏快照不一致拒绝盲点（返回 ERR_SCREEN_CHANGED）；
 * 3. 完整保留包名黑名单与支付/密码/验证码敏感节点硬拒绝；
 * 4. 坐标校验通过后调用注入器并返回结构化结果。
 */
internal object RefTapCoordinator {

    fun executeRefTap(
        action: String,
        displayId: Int,
        ref: String,
        callerFingerprint: String?,
        registry: UiSnapshotRegistry,
        liveTreeProvider: () -> UiTreeCaptureResult,
        dispatchGesture: (x: Float, y: Float) -> ActionExecutionOutcome?,
        extraSuccessData: JsonObjectBuilder.() -> Unit = {},
        extraAuditSuffix: () -> String = { "" },
        includeDisplayIdInData: Boolean = (displayId > UiSnapshotRegistry.DEFAULT_DISPLAY_ID),
        sensitiveConfirmGate: SensitiveConfirmationGate? = null,
        passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
    ): ActionExecutionOutcome {
        val normalizedRef = ref.trim()
        if (normalizedRef.isEmpty()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$action 参数 ref 必须为非空字符串",
                auditSummary = "$action 参数非法：ref 为空",
            )
        }

        val resolved = when (
            val lookup = registry.resolveRefForTap(
                displayId = displayId,
                ref = normalizedRef,
                callerFingerprint = callerFingerprint,
            )
        ) {
            is RefLookupResult.Expired -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_REF_EXPIRED,
                    message = lookup.message,
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("mode", "ref")
                        put("ref", normalizedRef)
                        put("expired", true)
                        lookup.ageMs?.let { put("age_ms", it) }
                    },
                    auditSummary = "$action 拒绝：${ErrorCodes.ERR_REF_EXPIRED} (display_id=$displayId, ref=$normalizedRef)",
                )
            }
            is RefLookupResult.NotFound -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_NODE_NOT_FOUND,
                    message = lookup.message,
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("mode", "ref")
                        put("ref", normalizedRef)
                    },
                    auditSummary = "$action 失败：${ErrorCodes.ERR_NODE_NOT_FOUND} (display_id=$displayId, ref=$normalizedRef)",
                )
            }
            is RefLookupResult.Resolved -> lookup
        }

        val reusedExpectTree = ExpectTreeReuseContext.getFreshTree(displayId = displayId)
        val livePayload = if (reusedExpectTree != null) {
            reusedExpectTree
        } else {
            when (val capture = liveTreeProvider()) {
                is UiTreeCaptureResult.Blocked -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = capture.errorCode,
                        message = capture.message,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            if (capture.errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
                                capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED
                            ) {
                                put("blocked", true)
                                put("fused", capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                            }
                        },
                        auditSummary = "$action 拦截：${capture.errorCode} (display_id=$displayId, ref=$normalizedRef)",
                    )
                }
                is UiTreeCaptureResult.Success -> {
                    if (capture.payload.fingerprint.isBlank()) {
                        UiSnapshotProcessor.annotateTree(capture.payload)
                    } else {
                        capture.payload
                    }
                }
            }
        }

        if (livePayload.fingerprint != resolved.expectedFingerprint) {
            val treeAction = if (displayId == UiSnapshotRegistry.DEFAULT_DISPLAY_ID) "ui.tree" else "display.tree"
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SCREEN_CHANGED,
                message = "屏幕内容已变化（fingerprint 不一致），拒绝盲点，请重新调用 $treeAction 读取最新界面",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("mode", "ref")
                    put("ref", normalizedRef)
                    put("expected_fingerprint", resolved.expectedFingerprint)
                    put("current_fingerprint", livePayload.fingerprint)
                },
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_SCREEN_CHANGED} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        val targetNode = livePayload.nodes.firstOrNull { it.ref == normalizedRef } ?: resolved.cachedNode

        if (OperationSafetyGuard.isPackageBlocked(livePayload.packageName)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标节点所属应用命中安全黑名单，拒绝执行 $action",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("blocked", true)
                },
                auditSummary = "$action 拦截：${ErrorCodes.ERR_BLACKLISTED_PACKAGE} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        if (passwordHandoffCoordinator != null) {
            when (
                val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                    foregroundPackage = livePayload.packageName,
                    foregroundClassName = livePayload.activityClassName,
                    nodePackageName = livePayload.packageName,
                    isPassword = targetNode.password,
                    isEditable = targetNode.editable,
                    className = targetNode.className,
                    viewIdResourceName = targetNode.viewId,
                    labelText = targetNode.text,
                    contentDescription = targetNode.contentDescription,
                )
            ) {
                is HandoffTriggerDecision.HardDeny -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = handoffDecision.code,
                        message = handoffDecision.reason,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            put("blocked", true)
                        },
                        auditSummary = "$action 拦截：${handoffDecision.code} (display_id=$displayId, ref=$normalizedRef)",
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

        val sensitiveNode = targetNode.password ||
            targetNode.redacted ||
            OperationSafetyGuard.isSensitiveTargetNode(
                isPassword = targetNode.password,
                viewIdResourceName = targetNode.viewId,
                className = targetNode.className,
                text = targetNode.text,
                contentDescription = targetNode.contentDescription,
            )
        if (sensitiveNode) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行 $action",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("blocked", true)
                },
                auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        val bounds = targetNode.bounds
        val centerX = (bounds.left + bounds.right) / 2f
        val centerY = (bounds.top + bounds.bottom) / 2f
        if (!UiSnapshotProcessor.hasValidBounds(bounds) || centerX < 0f || centerY < 0f) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_GESTURE_FAILED,
                message = "目标节点屏幕坐标无效，无法派发手势",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("mode", "ref")
                    put("ref", normalizedRef)
                },
                auditSummary = "$action 失败：${ErrorCodes.ERR_GESTURE_FAILED} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        // Tier 2：硬拒绝通过后，检查敏感词本地弹窗确认（主屏可见弹窗，息屏/锁屏/拒绝/超时均不执行）
        var confirmedByUser = false
        var confirmAuditSuffix = ""
        if (sensitiveConfirmGate != null) {
            val pageTitle = io.github.wonceylan.wishghost.service.UiTreeExtractor.extractPageTitle(livePayload.nodes)
            when (
                val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                    action = action,
                    displayId = displayId,
                    packageName = livePayload.packageName,
                    activityClassName = livePayload.activityClassName,
                    pageTitle = pageTitle,
                    textCandidates = listOf(targetNode.text, targetNode.contentDescription),
                )
            ) {
                is ConfirmationGateDecision.Rejected -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = confirm.errorCode,
                        message = confirm.message,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            put("mode", "ref")
                            put("ref", normalizedRef)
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

        val failure = dispatchGesture(centerX, centerY)
        if (failure != null) {
            return failure
        }

        val data = buildJsonObject {
            if (includeDisplayIdInData) put("display_id", displayId)
            put("mode", "ref")
            put("ref", normalizedRef)
            put("fingerprint", livePayload.fingerprint)
            put("x", centerX.toDouble())
            put("y", centerY.toDouble())
            if (confirmedByUser) {
                put("confirmation_required", true)
                put("confirmed", true)
            }
            extraSuccessData()
            put(
                "bounds",
                buildJsonObject {
                    put("left", bounds.left)
                    put("top", bounds.top)
                    put("right", bounds.right)
                    put("bottom", bounds.bottom)
                },
            )
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "$action 成功：display_id=$displayId, ref=$normalizedRef @(${centerX.toInt()},${centerY.toInt()})$confirmAuditSuffix${extraAuditSuffix()}",
            localRequiresApproval = confirmedByUser,
        )
    }
}
