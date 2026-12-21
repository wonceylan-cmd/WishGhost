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

    /**
     * 开关感知版敏感关键词前置检查（热路径零分配）：
     * - 命中任一敏感关键词且对应危险权限开关未开启时返回 true（继续拦截）；
     * - 所有命中关键词的对应分类开关均已开启时返回 false（放行至 SensitiveConfirmationGate 统一判定与审计）。
     */
    fun isSensitiveNodeKeywordBlocked(
        value: String?,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): Boolean {
        val text = value?.trim().orEmpty()
        if (text.isEmpty()) return false
        val lower = text.lowercase()
        for (kw in sensitiveNodeKeywords) {
            if (lower.contains(kw) && !isCategoryEnabled(classifySensitiveNodeKeyword(kw))) {
                return true
            }
        }
        return false
    }

    /**
     * 开关感知版敏感节点前置检查（复用现有关键词分类映射与 SensitiveDataRedactor 判定）：
     * - 密码/敏感输入字段属性归属 PAYMENT_CREDENTIALS；
     * - 文本/描述/hint 中的敏感关键词按 classifySensitiveNodeKeyword 归属。
     */
    fun isSensitiveTargetNodeBlocked(
        isPassword: Boolean = false,
        viewIdResourceName: String? = null,
        hintText: String? = null,
        className: String? = null,
        text: String? = null,
        contentDescription: String? = null,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): Boolean {
        if (SensitiveDataRedactor.isPasswordOrSensitiveNode(
                isPassword = isPassword,
                viewIdResourceName = viewIdResourceName,
                hintText = hintText,
                className = className,
            ) && !isCategoryEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS)
        ) {
            return true
        }
        return isSensitiveNodeKeywordBlocked(text, isCategoryEnabled) ||
            isSensitiveNodeKeywordBlocked(contentDescription, isCategoryEnabled) ||
            isSensitiveNodeKeywordBlocked(hintText, isCategoryEnabled)
    }

    fun classifySensitiveNodeKeyword(keyword: String): DangerousPermissionCategory =
        if (keyword.equals("账号安全", ignoreCase = true)) {
            DangerousPermissionCategory.ACCOUNT_SECURITY
        } else {
            DangerousPermissionCategory.PAYMENT_CREDENTIALS
        }

    fun findMatchedSensitiveNodeKeywords(value: String?): List<String> {
        val text = value?.trim().orEmpty()
        if (text.isEmpty()) return emptyList()
        val lower = text.lowercase()
        return sensitiveNodeKeywords.filter { lower.contains(it) }
    }

    fun evaluateTargetPackage(
        packageName: String?,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): WindowGuardResult {
        if (SecurityBlacklist.isSelfPackage(packageName)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "目标应用为执行器自身，拒绝执行操作",
            )
        }
        if (SecurityBlacklist.isPackageBlacklisted(packageName)) {
            val category = SecurityBlacklist.classifyBlacklistedPackage(packageName)
            if (category != null && isCategoryEnabled(category)) {
                DangerousPermissionSwitches.recordBypass(
                    source = "operation_safety_guard.target_package",
                    category = category,
                    reason = "blacklisted_package:${packageName.orEmpty().trim()}",
                    target = packageName,
                )
                return WindowGuardResult.Allowed
            }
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
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): WindowGuardResult {
        val windowResult = SecurityBlacklist.evaluateWindow(
            packageName = foregroundPackage,
            activityClassName = foregroundClassName,
            pageTitle = pageTitle,
            isCategoryEnabled = isCategoryEnabled,
        )
        if (windowResult is WindowGuardResult.Blocked) {
            return windowResult
        }

        val queryBypass = evaluateSensitiveKeywordsWithSwitches(listOf(textQuery), isCategoryEnabled)
        if (!queryBypass.allowed) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                reason = "目标文本命中敏感操作关键词，拒绝执行操作",
            )
        }
        if (queryBypass.bypassedCategories.isNotEmpty()) {
            DangerousPermissionSwitches.recordBypass(
                source = "operation_safety_guard.text_query",
                categories = queryBypass.bypassedCategories,
                reason = "sensitive_query:${queryBypass.bypassedKeywords.joinToString(",")}",
                target = foregroundPackage,
            )
        }

        if (isPackageBlocked(nodePackageName)) {
            if (SecurityBlacklist.isSelfPackage(nodePackageName)) {
                return WindowGuardResult.Blocked(
                    code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    reason = "目标节点所属应用为执行器自身，拒绝执行操作",
                )
            }
            val category = SecurityBlacklist.classifyBlacklistedPackage(nodePackageName)
            if (category != null && isCategoryEnabled(category)) {
                DangerousPermissionSwitches.recordBypass(
                    source = "operation_safety_guard.node_package",
                    category = category,
                    reason = "blacklisted_node_package:${nodePackageName.orEmpty().trim()}",
                    target = nodePackageName,
                )
            } else {
                return WindowGuardResult.Blocked(
                    code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    reason = "目标节点所属应用命中安全黑名单，拒绝执行操作",
                )
            }
        }

        when (
            val boundary = BoundaryPolicy.evaluateAction(
                foregroundPackage = foregroundPackage,
                activityClassName = foregroundClassName,
                pageTitle = pageTitle,
                nodePackageName = nodePackageName,
                textCandidates = listOf(textQuery, nodeText, nodeContentDescription, nodeHintText),
                viewIdResourceName = nodeViewIdResourceName,
                isCategoryEnabled = isCategoryEnabled,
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
            is BoundaryDecision.Allow -> {
                if (boundary.bypassedCategories.isNotEmpty()) {
                    DangerousPermissionSwitches.recordBypass(
                        source = "boundary_policy.action",
                        categories = boundary.bypassedCategories,
                        reason = boundary.reason,
                        target = nodePackageName ?: foregroundPackage,
                    )
                }
            }
            is BoundaryDecision.Confirm -> Unit
        }

        val isPasswordNode = SensitiveDataRedactor.isPasswordOrSensitiveNode(
            isPassword = nodeIsPassword,
            viewIdResourceName = nodeViewIdResourceName,
            hintText = nodeHintText,
            className = nodeClassName,
        )
        val nodeBypass = evaluateSensitiveKeywordsWithSwitches(
            listOf(nodeText, nodeContentDescription, nodeHintText),
            isCategoryEnabled,
        )
        if (isPasswordNode && !isCategoryEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                reason = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行操作",
            )
        }
        if (!nodeBypass.allowed) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                reason = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行操作",
            )
        }
        if (isPasswordNode || nodeBypass.bypassedCategories.isNotEmpty()) {
            val bypassed = LinkedHashSet<DangerousPermissionCategory>().apply {
                if (isPasswordNode) add(DangerousPermissionCategory.PAYMENT_CREDENTIALS)
                addAll(nodeBypass.bypassedCategories)
            }
            DangerousPermissionSwitches.recordBypass(
                source = "operation_safety_guard.target_node",
                categories = bypassed,
                reason = buildString {
                    if (isPasswordNode) append("password_or_sensitive_field")
                    if (nodeBypass.bypassedKeywords.isNotEmpty()) {
                        if (isNotEmpty()) append(",")
                        append(nodeBypass.bypassedKeywords.joinToString(","))
                    }
                },
                target = nodePackageName ?: foregroundPackage,
            )
        }

        return WindowGuardResult.Allowed
    }

    internal data class SensitiveKeywordBypassResult(
        val allowed: Boolean,
        val bypassedCategories: Set<DangerousPermissionCategory> = emptySet(),
        val bypassedKeywords: List<String> = emptyList(),
    )

    internal fun evaluateSensitiveKeywordsWithSwitches(
        candidates: List<String?>,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean,
    ): SensitiveKeywordBypassResult {
        val bypassedCategories = LinkedHashSet<DangerousPermissionCategory>()
        val bypassedKeywords = LinkedHashSet<String>()
        for (candidate in candidates) {
            val matches = findMatchedSensitiveNodeKeywords(candidate)
            for (kw in matches) {
                val cat = classifySensitiveNodeKeyword(kw)
                if (!isCategoryEnabled(cat)) {
                    return SensitiveKeywordBypassResult(allowed = false)
                }
                bypassedCategories.add(cat)
                bypassedKeywords.add(kw)
            }
        }
        return SensitiveKeywordBypassResult(
            allowed = true,
            bypassedCategories = bypassedCategories,
            bypassedKeywords = bypassedKeywords.toList(),
        )
    }
}
