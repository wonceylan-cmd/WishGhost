package io.github.wonceylan.wishghost.guard

/**
 * 第二阶段受控操作安全守卫（纯 Kotlin 逻辑，与 Android Framework 解耦，便于 JVM 单元测试）。
 *
 * 负责在操作执行前校验：
 * 1. 前台窗口或目标包名是否命中本地安全黑名单 / 敏感 Activity 熔断；
 * 2. 目标文本或节点属性是否命中密码、支付、转账、验证码等敏感词保护规则。
 */
object OperationSafetyGuard {

    val sensitiveNodeKeywords: List<String> = listOf(
        "付款",
        "转账",
        "钱包",
        "银行",
        "密码",
        "验证码",
        "支付",
        "口令",
        "校验码",
        "账号安全",
        "password",
        "passwd",
        "passcode",
    )

    fun isPackageBlocked(packageName: String?): Boolean {
        return SecurityBlacklist.isSelfPackage(packageName) ||
            SecurityBlacklist.isPackageBlacklisted(packageName)
    }

    fun containsSensitiveNodeKeyword(value: String?): Boolean {
        val text = value?.trim().orEmpty()
        if (text.isEmpty()) return false
        val lower = text.lowercase()
        return sensitiveNodeKeywords.any { lower.contains(it) }
    }

    fun isSensitiveTargetNode(
        isPassword: Boolean = false,
        viewIdResourceName: String? = null,
        hintText: String? = null,
        className: String? = null,
        text: String? = null,
        contentDescription: String? = null,
    ): Boolean {
        if (SensitiveDataRedactor.isPasswordOrSensitiveNode(
                isPassword = isPassword,
                viewIdResourceName = viewIdResourceName,
                hintText = hintText,
                className = className,
            )
        ) {
            return true
        }
        return containsSensitiveNodeKeyword(text) ||
            containsSensitiveNodeKeyword(contentDescription) ||
            containsSensitiveNodeKeyword(hintText)
    }

    fun evaluateTargetPackage(packageName: String?): WindowGuardResult {
        if (isPackageBlocked(packageName)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "目标应用命中本地安全黑名单，拒绝执行操作",
            )
        }
        return WindowGuardResult.Allowed
    }

    fun evaluateTapOrLongPress(
        foregroundPackage: String?,
        foregroundClassName: String?,
        textQuery: String? = null,
        nodePackageName: String? = null,
        nodeText: String? = null,
        nodeContentDescription: String? = null,
        nodeHintText: String? = null,
        nodeViewIdResourceName: String? = null,
        nodeClassName: String? = null,
        nodeIsPassword: Boolean = false,
        pageTitle: String? = null,
    ): WindowGuardResult {
        val windowResult = SecurityBlacklist.evaluateWindow(foregroundPackage, foregroundClassName, pageTitle)
        if (windowResult is WindowGuardResult.Blocked) {
            return windowResult
        }

        if (containsSensitiveNodeKeyword(textQuery)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                reason = "目标文本命中敏感操作关键词，拒绝执行操作",
            )
        }

        if (isPackageBlocked(nodePackageName)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "目标节点所属应用命中安全黑名单，拒绝执行操作",
            )
        }

        when (
            val boundary = BoundaryPolicy.evaluateAction(
                foregroundPackage = foregroundPackage,
                activityClassName = foregroundClassName,
                pageTitle = pageTitle,
                nodePackageName = nodePackageName,
                textCandidates = listOf(textQuery, nodeText, nodeContentDescription, nodeHintText),
                viewIdResourceName = nodeViewIdResourceName,
            )
        ) {
            is BoundaryDecision.HardDeny -> {
                return WindowGuardResult.Blocked(
                    code = boundary.code,
                    reason = boundary.reason,
                )
            }
            is BoundaryDecision.Handoff -> {
                return WindowGuardResult.Blocked(
                    code = boundary.code,
                    reason = boundary.reason,
                )
            }
            is BoundaryDecision.Confirm,
            is BoundaryDecision.Allow,
            -> Unit
        }

        if (isSensitiveTargetNode(
                isPassword = nodeIsPassword,
                viewIdResourceName = nodeViewIdResourceName,
                hintText = nodeHintText,
                className = nodeClassName,
                text = nodeText,
                contentDescription = nodeContentDescription,
            )
        ) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                reason = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行操作",
            )
        }

        return WindowGuardResult.Allowed
    }
}
