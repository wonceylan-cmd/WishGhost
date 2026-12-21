package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HandoffTriggerDecision
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPolicy
import io.github.wonceylan.wishghost.service.CoordSnapshotLookupResult
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.service.UiTreePayload
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * 纯 JVM 可测试的坐标点按/长按轻量敏感检查协调器（主屏 displayId=0 与虚拟屏 displayId>0 共用）：
 *
 * 优化策略：
 * - 优先复用 ExpectTreeReuseContext（program.run expect 刚校验通过的树）或 UiSnapshotRegistry 中
 *   未过期且未收到界面变化事件的最近快照做坐标命中敏感检查，免去 100-200ms 全量抓树；
 * - 保守回退原则：快照缺失、过期、期间收到无障碍界面变化事件、包名/Activity 不匹配、快照截断、
 *   坐标落在未知区域或命中不确定（重叠/无文本标识/超大容器）时，一律回退全量实时抓树检查，绝不盲放；
 * - 敏感拦截零回归：付款/银行/钱包/密码/验证码等硬拒绝、密码交接与 Tier 2 确认弹窗与全量抓树完全一致。
 */
internal object CoordTapCoordinator {

    private const val OVERSIZED_CONTAINER_MIN_WIDTH_PX = 900
    private const val OVERSIZED_CONTAINER_MIN_HEIGHT_PX = 1400

    sealed class SnapshotCoordAssessment {
        data class ConfidentHit(
            val payload: UiTreePayload,
            val hitNode: UiNodeSnapshot,
        ) : SnapshotCoordAssessment()

        data class SensitiveImmediateBlock(
            val payload: UiTreePayload,
            val hitNode: UiNodeSnapshot,
        ) : SnapshotCoordAssessment()

        data class UncertainFallback(val reason: String) : SnapshotCoordAssessment()
    }

    fun assessSnapshotHitAtCoords(
        payload: UiTreePayload,
        x: Float,
        y: Float,
    ): SnapshotCoordAssessment {
        if (payload.truncated) {
            return SnapshotCoordAssessment.UncertainFallback("snapshot_truncated")
        }
        val ix = x.toInt()
        val iy = y.toInt()
        val containing = payload.nodes.filter { node ->
            val b = node.bounds
            b.left < b.right && b.top < b.bottom &&
                ix in b.left..b.right && iy in b.top..b.bottom
        }
        if (containing.isEmpty()) {
            return SnapshotCoordAssessment.UncertainFallback("coords_outside_known_nodes")
        }

        val hitNode = SensitiveConfirmationPolicy.findDeepestNodeAt(payload.nodes, x, y)
        if (hitNode == null) {
            // 若命中了无文本但含敏感 viewId / password 属性的交互节点，仍立即拦截
            val sensitiveUnlabeled = containing
                .filter { node ->
                    !isOversizedOrWebContainer(node) &&
                        (node.clickable || node.editable || !node.viewId.isNullOrBlank() || node.password || node.redacted) &&
                        isSensitiveOrHandoffNode(payload, node)
                }
                .minByOrNull { nodeArea(it.bounds) }
            if (sensitiveUnlabeled != null) {
                return SnapshotCoordAssessment.SensitiveImmediateBlock(payload, sensitiveUnlabeled)
            }
            return SnapshotCoordAssessment.UncertainFallback("coords_in_unknown_region")
        }

        if (isSensitiveOrHandoffNode(payload, hitNode)) {
            return SnapshotCoordAssessment.SensitiveImmediateBlock(payload, hitNode)
        }

        if (isOversizedOrWebContainer(hitNode)) {
            return SnapshotCoordAssessment.UncertainFallback("hit_oversized_or_webview_node")
        }

        val hitArea = nodeArea(hitNode.bounds)
        val competingNodes = containing.filter { other ->
            other !== hitNode &&
                nodeArea(other.bounds) <= hitArea &&
                isMeaningfulNode(other)
        }
        if (competingNodes.isNotEmpty()) {
            val sensitiveCompeting = competingNodes.firstOrNull { isSensitiveOrHandoffNode(payload, it) }
            if (sensitiveCompeting != null) {
                return SnapshotCoordAssessment.SensitiveImmediateBlock(payload, sensitiveCompeting)
            }
            return SnapshotCoordAssessment.UncertainFallback("ambiguous_overlapping_node")
        }

        return SnapshotCoordAssessment.ConfidentHit(payload, hitNode)
    }

    fun executeCoordsTap(
        action: String,
        displayId: Int,
        x: Float,
        y: Float,
        registry: UiSnapshotRegistry,
        expectedPackageName: String? = null,
        expectedActivityClassName: String? = null,
        liveTreeProvider: () -> UiTreeCaptureResult,
        dispatchGesture: () -> ActionExecutionOutcome?,
        modeLabel: String? = "coords",
        extraSuccessData: JsonObjectBuilder.(confirmedByUser: Boolean) -> Unit = {},
        extraAuditSuffix: () -> String = { "" },
        includeDisplayIdInData: Boolean = (displayId > UiSnapshotRegistry.DEFAULT_DISPLAY_ID),
        sensitiveConfirmGate: SensitiveConfirmationGate? = null,
        passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
        sensitiveBlockMessage: String = if (displayId == UiSnapshotRegistry.DEFAULT_DISPLAY_ID) {
            "目标坐标命中敏感支付/密码/验证码保护规则，拒绝执行 $action"
        } else {
            "虚拟屏目标坐标命中敏感支付/密码/验证码保护规则，拒绝执行 $action"
        },
        successAuditBuilder: ((confirmedByUser: Boolean, confirmAuditSuffix: String) -> String)? = null,
    ): ActionExecutionOutcome {
        var resolvedPayload: UiTreePayload? = null
        var resolvedHitNode: UiNodeSnapshot? = null

        val expectReused = ExpectTreeReuseContext.getFreshTree(
            displayId = displayId,
            expectedPackageName = expectedPackageName,
            expectedActivityClassName = expectedActivityClassName,
        )
        val candidatePayload = expectReused ?: when (
            val lookup = registry.resolveFreshSnapshotForCoords(
                displayId = displayId,
                expectedPackageName = expectedPackageName,
                expectedActivityClassName = expectedActivityClassName,
            )
        ) {
            is CoordSnapshotLookupResult.Fresh -> lookup.snapshot.payload
            is CoordSnapshotLookupResult.FallbackRequired -> null
        }

        if (candidatePayload != null) {
            when (val assessment = assessSnapshotHitAtCoords(candidatePayload, x, y)) {
                is SnapshotCoordAssessment.ConfidentHit -> {
                    resolvedPayload = assessment.payload
                    resolvedHitNode = assessment.hitNode
                }
                is SnapshotCoordAssessment.SensitiveImmediateBlock -> {
                    resolvedPayload = assessment.payload
                    resolvedHitNode = assessment.hitNode
                }
                is SnapshotCoordAssessment.UncertainFallback -> Unit
            }
        }

        // 快照未命中或不确定时，保守回退全量抓树检查
        if (resolvedPayload == null) {
            when (val liveCapture = liveTreeProvider()) {
                is UiTreeCaptureResult.Success -> {
                    val recorded = registry.recordSnapshot(
                        displayId = displayId,
                        payload = liveCapture.payload,
                    )
                    resolvedPayload = recorded.payload
                    resolvedHitNode = SensitiveConfirmationPolicy.findDeepestNodeAt(
                        recorded.payload.nodes,
                        x,
                        y,
                    )
                }
                is UiTreeCaptureResult.Blocked -> {
                    if (liveCapture.errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
                        liveCapture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED ||
                        liveCapture.errorCode == ErrorCodes.ERR_EXECUTOR_PAUSED
                    ) {
                        return ActionExecutionOutcome(
                            ok = false,
                            code = liveCapture.errorCode,
                            message = liveCapture.message,
                            data = buildJsonObject {
                                if (includeDisplayIdInData) put("display_id", displayId)
                                put("blocked", true)
                            },
                            auditSummary = buildBlockedAudit(action, liveCapture.errorCode, displayId, includeDisplayIdInData),
                        )
                    }
                }
            }
        }

        var confirmedByUser = false
        var confirmAuditSuffix = ""

        val payload = resolvedPayload
        val hitNode = resolvedHitNode
        if (payload != null && hitNode != null) {
            if (passwordHandoffCoordinator != null) {
                when (
                    val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                        foregroundPackage = payload.packageName,
                        foregroundClassName = payload.activityClassName,
                        nodePackageName = payload.packageName,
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
                            data = buildJsonObject {
                                if (includeDisplayIdInData) put("display_id", displayId)
                                put("blocked", true)
                            },
                            auditSummary = buildBlockedAudit(action, handoffDecision.code, displayId, includeDisplayIdInData),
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

            val hardBlocked = hitNode.redacted ||
                OperationSafetyGuard.isSensitiveTargetNodeBlocked(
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
                    message = sensitiveBlockMessage,
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("blocked", true)
                    },
                    auditSummary = buildBlockedAudit(
                        action = action,
                        code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                        displayId = displayId,
                        includeDisplayId = includeDisplayIdInData,
                    ),
                )
            }

            if (sensitiveConfirmGate != null) {
                val pageTitle = UiTreeExtractor.extractPageTitle(payload.nodes)
                when (
                    val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                        action = action,
                        displayId = displayId,
                        packageName = payload.packageName,
                        activityClassName = payload.activityClassName,
                        pageTitle = pageTitle,
                        textCandidates = listOf(hitNode.text, hitNode.contentDescription),
                        nodeIsPassword = hitNode.password,
                        nodeViewIdResourceName = hitNode.viewId,
                        nodeClassName = hitNode.className,
                    )
                ) {
                    is ConfirmationGateDecision.Rejected -> {
                        return ActionExecutionOutcome(
                            ok = false,
                            code = confirm.errorCode,
                            message = confirm.message,
                            data = buildJsonObject {
                                if (includeDisplayIdInData) put("display_id", displayId)
                                if (modeLabel != null) put("mode", modeLabel)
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

        val failure = dispatchGesture()
        if (failure != null) {
            return failure
        }

        val data = buildJsonObject {
            if (includeDisplayIdInData) put("display_id", displayId)
            if (modeLabel != null) put("mode", modeLabel)
            put("x", x.toDouble())
            put("y", y.toDouble())
            if (confirmedByUser) {
                put("confirmation_required", true)
                put("confirmed", true)
            }
            extraSuccessData(confirmedByUser)
        }
        val audit = successAuditBuilder?.invoke(confirmedByUser, confirmAuditSuffix)
            ?: "$action 成功：coords=(${x.toInt()},${y.toInt()})$confirmAuditSuffix${extraAuditSuffix()}"
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = audit,
            localRequiresApproval = confirmedByUser,
        )
    }

    private fun isSensitiveOrHandoffNode(
        payload: UiTreePayload,
        node: UiNodeSnapshot,
    ): Boolean {
        if (node.redacted) return true
        if (OperationSafetyGuard.isSensitiveTargetNodeBlocked(
                isPassword = node.password,
                viewIdResourceName = node.viewId,
                className = node.className,
                text = node.text,
                contentDescription = node.contentDescription,
            )
        ) {
            return true
        }
        val handoff = PasswordHandoffPolicy.evaluateNode(
            foregroundPackage = payload.packageName,
            foregroundClassName = payload.activityClassName,
            nodePackageName = payload.packageName,
            isPassword = node.password,
            isEditable = node.editable,
            className = node.className,
            viewIdResourceName = node.viewId,
            labelText = node.text,
            contentDescription = node.contentDescription,
        )
        return handoff !is HandoffTriggerDecision.NotApplicable
    }

    private fun isMeaningfulNode(node: UiNodeSnapshot): Boolean {
        return node.clickable ||
            node.editable ||
            !node.viewId.isNullOrBlank() ||
            !node.text.isNullOrBlank() ||
            !node.contentDescription.isNullOrBlank() ||
            node.password ||
            node.redacted
    }

    private fun isOversizedOrWebContainer(node: UiNodeSnapshot): Boolean {
        val cls = node.className.orEmpty()
        if (cls.contains("WebView", ignoreCase = true)) return true
        val width = (node.bounds.right - node.bounds.left).coerceAtLeast(0)
        val height = (node.bounds.bottom - node.bounds.top).coerceAtLeast(0)
        return width >= OVERSIZED_CONTAINER_MIN_WIDTH_PX && height >= OVERSIZED_CONTAINER_MIN_HEIGHT_PX
    }

    private fun nodeArea(bounds: UiBounds): Long {
        return (bounds.right - bounds.left).toLong().coerceAtLeast(0L) *
            (bounds.bottom - bounds.top).toLong().coerceAtLeast(0L)
    }

    private fun buildBlockedAudit(
        action: String,
        code: String,
        displayId: Int,
        includeDisplayId: Boolean,
    ): String {
        return if (includeDisplayId) {
            "$action 拦截：$code (display_id=$displayId)"
        } else {
            "$action 拦截：$code"
        }
    }
}
