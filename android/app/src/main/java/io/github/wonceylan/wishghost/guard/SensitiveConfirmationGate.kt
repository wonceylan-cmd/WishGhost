package io.github.wonceylan.wishghost.guard

import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import java.util.concurrent.atomic.AtomicLong

/**
 * 三档操作安全判定结果（纯 Kotlin 逻辑，便于 JVM 单元测试）：
 * - Tier 1 (AutoAllow)：普通非敏感操作，直接执行；
 * - Tier 2 (RequireConfirmation)：命中敏感操作词，需在手机主屏本地弹窗确认；
 * - Tier 3 (HardDeny)：命中黑名单/敏感 Activity/付款/银行/钱包/密码/验证码/账号安全，最高优先级硬拒绝且不弹窗。
 */
sealed class ThreeTierDecision {
    data object AutoAllow : ThreeTierDecision()

    data class RequireConfirmation(
        val matchedKeyword: String,
        val buttonLabel: String,
    ) : ThreeTierDecision()

    data class HardDeny(
        val code: String,
        val reason: String,
    ) : ThreeTierDecision()
}

/**
 * 敏感词动作类别（用于会话级授权隔离：不同类别互不免弹）。
 */
enum class SensitiveActionCategory(
    val wireName: String,
    val displayNameZh: String,
) {
    SEND("send", "发送"),
    DELETE("delete", "删除"),
    COMMERCE("commerce", "下单/购买"),
    ACCOUNT_CHANGE("account_change", "注销/解绑"),
    PERMISSION_AUTH("permission_auth", "授权/允许"),
    APP_INSTALL("app_install", "安装/卸载"),
    FINANCIAL("financial", "支付/转账"),
    SETTINGS_CHANGE("settings_change", "系统设置变更"),
    PHONE_CALL("phone_call", "拨打电话"),
    SHELL_EXEC("shell_exec", "执行 Shell 命令"),
    PERSONAL_DATA("personal_data", "读取个人数据"),
    SMS_SEND("sms_send", "发送短信"),
    SENSOR_CAPTURE("sensor_capture", "相机/麦克风采集"),
    CLIPBOARD_ACCESS("clipboard_access", "剪贴板读写"),
    DEVICE_ADMIN("device_admin", "设备锁屏/擦除"),
}

/**
 * 敏感词本地确认策略（纯 Kotlin 逻辑，独立实现）：
 *
 * 1. 优先级：硬拒绝（SecurityBlacklist + OperationSafetyGuard）> 敏感词本地弹窗确认（含低风险白名单/会话授权）> 普通放行；
 * 2. 中文敏感词按子串匹配，英文敏感词按单词边界匹配（避免 follow 误命中 allow、display 误命中 pay 等）；
 * 3. 超时固定默认 30 秒，超时或锁屏/息屏无法弹窗时自动拒绝，绝不盲执行。
 */
object SensitiveConfirmationPolicy {

    const val DEFAULT_CONFIRM_TIMEOUT_MS: Long = 30_000L
    const val MAX_DISPLAY_LABEL_LENGTH: Int = 64

    val chineseSensitiveKeywords: List<String> = listOf(
        "发送",
        "删除",
        "转账",
        "支付",
        "付款",
        "购买",
        "下单",
        "确认订单",
        "提交订单",
        "注销",
        "解绑",
        "授权",
        "允许",
        "安装",
        "卸载",
    )

    val englishSensitiveKeywords: List<String> = listOf(
        "send",
        "delete",
        "remove",
        "transfer",
        "pay",
        "payment",
        "purchase",
        "confirm order",
        "place order",
        "submit order",
        "checkout",
        "uninstall",
        "install",
        "authorize",
        "authorise",
        "allow",
        "grant",
        "unbind",
        "unlink",
        "deactivate",
    )

    private val englishKeywordMatchers: List<Pair<String, Regex>> = englishSensitiveKeywords.map { kw ->
        val pattern = kw.trim().split(Regex("\\s+")).joinToString("\\s+") { Regex.escape(it) }
        kw to Regex("\\b$pattern\\b", RegexOption.IGNORE_CASE)
    }

    /**
     * 检查候选文案（查询词/节点 text/contentDescription/hintText）是否命中敏感词。
     * 返回命中的规范敏感词，未命中返回 null。
     */
    fun matchSensitiveKeyword(vararg candidates: String?): String? {
        for (raw in candidates) {
            val text = raw?.trim().orEmpty()
            if (text.isEmpty()) continue
            val matchedCn = chineseSensitiveKeywords.firstOrNull { text.contains(it) }
            if (matchedCn != null) return matchedCn
            val matchedEn = englishKeywordMatchers.firstOrNull { (_, regex) -> regex.containsMatchIn(text) }?.first
            if (matchedEn != null) return matchedEn
        }
        return null
    }

    /**
     * 将命中的规范敏感词归类，用于会话级授权按类别隔离（不同类别不互相免弹）。
     */
    fun classifyKeyword(keyword: String?): SensitiveActionCategory {
        return when (keyword?.trim()?.lowercase()) {
            "发送", "send" -> SensitiveActionCategory.SEND
            "删除", "delete", "remove" -> SensitiveActionCategory.DELETE
            "购买", "下单", "确认订单", "提交订单",
            "purchase", "confirm order", "place order", "submit order", "checkout",
            -> SensitiveActionCategory.COMMERCE
            "注销", "解绑", "unbind", "unlink", "deactivate" -> SensitiveActionCategory.ACCOUNT_CHANGE
            "授权", "允许", "authorize", "authorise", "allow", "grant" -> SensitiveActionCategory.PERMISSION_AUTH
            "安装", "卸载", "install", "uninstall" -> SensitiveActionCategory.APP_INSTALL
            "转账", "支付", "付款", "transfer", "pay", "payment" -> SensitiveActionCategory.FINANCIAL
            else -> SensitiveActionCategory.PERMISSION_AUTH
        }
    }

    /**
     * 选取用于本地确认弹窗展示的目标按钮文案（截断长度，仅用于本地主屏弹窗，绝不写入审计日志）。
     */
    fun resolveDisplayButtonLabel(vararg candidates: String?): String {
        val raw = candidates.firstOrNull { !it.isNullOrBlank() }?.trim().orEmpty()
        if (raw.isEmpty()) return "（无文案）"
        val singleLine = raw.replace("\r", " ").replace("\n", " ").trim()
        return if (singleLine.length > MAX_DISPLAY_LABEL_LENGTH) {
            singleLine.take(MAX_DISPLAY_LABEL_LENGTH - 1) + "…"
        } else {
            singleLine
        }
    }

    /**
     * 三档综合评估：硬拒绝永远优先于敏感词弹窗确认。
     */
    fun evaluateThreeTier(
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
        nodeIsRedacted: Boolean = false,
    ): ThreeTierDecision {
        // Tier 3：硬拒绝最高优先级（黑名单、敏感 Activity、付款/银行/钱包/密码/验证码/账号安全）
        val hardGuard = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = foregroundPackage,
            foregroundClassName = foregroundClassName,
            textQuery = textQuery,
            nodePackageName = nodePackageName,
            nodeText = nodeText,
            nodeContentDescription = nodeContentDescription,
            nodeHintText = nodeHintText,
            nodeViewIdResourceName = nodeViewIdResourceName,
            nodeClassName = nodeClassName,
            nodeIsPassword = nodeIsPassword,
        )
        if (hardGuard is WindowGuardResult.Blocked) {
            return ThreeTierDecision.HardDeny(code = hardGuard.code, reason = hardGuard.reason)
        }
        if (nodeIsRedacted) {
            return ThreeTierDecision.HardDeny(
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                reason = "目标节点已脱敏保护，硬拒绝执行操作",
            )
        }

        // Tier 2：敏感词本地确认弹窗
        val matched = matchSensitiveKeyword(textQuery, nodeText, nodeContentDescription, nodeHintText)
        if (matched != null) {
            val label = resolveDisplayButtonLabel(nodeText, nodeContentDescription, textQuery, nodeHintText)
            return ThreeTierDecision.RequireConfirmation(
                matchedKeyword = matched,
                buttonLabel = label,
            )
        }

        // Tier 1：普通操作直接放行
        return ThreeTierDecision.AutoAllow
    }

    /**
     * 根据坐标 (x, y) 在界面树快照中查找面积最小且包含该坐标的可见节点，用于坐标点按的敏感节点兜底检测。
     */
    fun findDeepestNodeAt(nodes: List<UiNodeSnapshot>, x: Float, y: Float): UiNodeSnapshot? {
        val ix = x.toInt()
        val iy = y.toInt()
        return nodes
            .asSequence()
            .filter { node ->
                val b = node.bounds
                b.left < b.right && b.top < b.bottom &&
                    ix in b.left..b.right && iy in b.top..b.bottom &&
                    (!node.text.isNullOrBlank() || !node.contentDescription.isNullOrBlank() || node.password || node.redacted)
            }
            .minByOrNull { node ->
                val b = node.bounds
                (b.right - b.left).toLong() * (b.bottom - b.top).toLong()
            }
    }
}

data class SensitiveConfirmationRequest(
    val action: String,
    val displayId: Int,
    val appName: String,
    val packageName: String?,
    val buttonLabel: String,
    val matchedKeyword: String,
    val timeoutMs: Long = SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS,
    val category: SensitiveActionCategory = SensitiveConfirmationPolicy.classifyKeyword(matchedKeyword),
    val detail: String? = null,
    val requiredPassphrase: String? = null,
)

/**
 * 会话级授权作用域键：按 (displayId, packageName, category) 隔离。
 * - 不同虚拟屏/主屏之间隔离；
 * - 不同应用之间隔离（避免在微信确认发送后自动放行短信/邮件发送）；
 * - 不同敏感动作类别之间隔离（如确认「发送」不会免弹「删除」）。
 */
data class SensitiveSessionGrantKey(
    val displayId: Int,
    val normalizedPackageName: String,
    val category: SensitiveActionCategory,
)

data class SensitiveSessionGrant(
    val key: SensitiveSessionGrantKey,
    val grantedAtMs: Long,
    val expiresAtMs: Long,
)

/**
 * 会话级授权管理器（方案三，线程安全）：
 *
 * 会话范围定义：固定 30 分钟时间盒（DEFAULT_SESSION_TTL_MS）+ 虚拟屏销毁联动失效。
 * 设计理由：
 * 1. 同时覆盖主屏（无虚拟屏生命周期，依赖 30 分钟固定时间盒收敛权限窗口）与虚拟屏（虚拟屏销毁时立即失效，且受 30 分钟上限兜底）；
 * 2. 固定时间盒不因命中免弹而无限顺延，防止一次确认演变为永久免弹；
 * 3. 黑名单包与 FINANCIAL 类别永不授予或命中会话免弹。
 */
class SensitiveSessionGrantManager(
    private val ttlMs: Long = DEFAULT_SESSION_TTL_MS,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
) {
    private val lock = Any()
    private val grants = LinkedHashMap<SensitiveSessionGrantKey, SensitiveSessionGrant>()

    fun nowMs(): Long = nowMsProvider()

    fun ttlMinutes(): Long = (ttlMs / 60_000L).coerceAtLeast(1L)

    fun grant(
        displayId: Int,
        packageName: String?,
        category: SensitiveActionCategory,
    ): SensitiveSessionGrant? = synchronized(lock) {
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        if (pkg.isEmpty() || OperationSafetyGuard.isPackageBlocked(pkg)) {
            return null
        }
        if (category == SensitiveActionCategory.FINANCIAL) {
            return null
        }
        val now = nowMsProvider()
        val key = SensitiveSessionGrantKey(
            displayId = displayId,
            normalizedPackageName = pkg,
            category = category,
        )
        val grant = SensitiveSessionGrant(
            key = key,
            grantedAtMs = now,
            expiresAtMs = now + ttlMs,
        )
        grants[key] = grant
        grant
    }

    fun findValidGrant(
        displayId: Int,
        packageName: String?,
        category: SensitiveActionCategory,
    ): SensitiveSessionGrant? = synchronized(lock) {
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        if (pkg.isEmpty() || OperationSafetyGuard.isPackageBlocked(pkg)) {
            return null
        }
        if (category == SensitiveActionCategory.FINANCIAL) {
            return null
        }
        val key = SensitiveSessionGrantKey(
            displayId = displayId,
            normalizedPackageName = pkg,
            category = category,
        )
        val existing = grants[key] ?: return null
        val now = nowMsProvider()
        if (now >= existing.expiresAtMs) {
            grants.remove(key)
            return null
        }
        existing
    }

    fun invalidateDisplay(displayId: Int): Int = synchronized(lock) {
        val before = grants.size
        grants.keys.removeIf { it.displayId == displayId }
        before - grants.size
    }

    fun invalidateVirtualDisplays(): Int = synchronized(lock) {
        val before = grants.size
        grants.keys.removeIf { it.displayId > 0 }
        before - grants.size
    }

    fun clearAll(): Int = synchronized(lock) {
        val count = grants.size
        grants.clear()
        count
    }

    fun activeGrantCount(): Int = synchronized(lock) {
        val now = nowMsProvider()
        grants.entries.removeIf { (_, grant) -> now >= grant.expiresAtMs }
        grants.size
    }

    companion object {
        const val DEFAULT_SESSION_TTL_MS: Long = 30L * 60L * 1000L
    }
}

enum class SensitiveConfirmationOutcome {
    APPROVED,
    DENIED,
    TIMEOUT,
    SCREEN_LOCKED_OR_OFF,
    UNAVAILABLE,
}

fun interface SensitiveConfirmationPrompter {
    fun requestConfirmation(request: SensitiveConfirmationRequest): SensitiveConfirmationOutcome
}

data class SensitiveConfirmationStats(
    val requestedCount: Long = 0L,
    val approvedCount: Long = 0L,
    val deniedCount: Long = 0L,
    val timeoutCount: Long = 0L,
    val unavailableCount: Long = 0L,
    val whitelistedBypassCount: Long = 0L,
    val sessionGrantBypassCount: Long = 0L,
) {
    fun toAuditTag(): String {
        val base = "confirm[req=$requestedCount,ok=$approvedCount,deny=$deniedCount,timeout=$timeoutCount,unavail=$unavailableCount]"
        return if (whitelistedBypassCount > 0L || sessionGrantBypassCount > 0L) {
            "$base[wl=$whitelistedBypassCount,sess=$sessionGrantBypassCount]"
        } else {
            base
        }
    }
}

/**
 * 敏感词确认审计计数器（线程安全）：
 * 仅统计请求/确认/拒绝/超时/不可用/白名单免弹/会话免弹次数，严禁存储或输出敏感正文与按钮文案。
 */
class SensitiveConfirmationAuditTracker {
    private val requested = AtomicLong(0L)
    private val approved = AtomicLong(0L)
    private val denied = AtomicLong(0L)
    private val timeout = AtomicLong(0L)
    private val unavailable = AtomicLong(0L)
    private val whitelistedBypass = AtomicLong(0L)
    private val sessionGrantBypass = AtomicLong(0L)

    fun recordRequest(): Long = requested.incrementAndGet()

    fun recordOutcome(outcome: SensitiveConfirmationOutcome): SensitiveConfirmationStats {
        when (outcome) {
            SensitiveConfirmationOutcome.APPROVED -> approved.incrementAndGet()
            SensitiveConfirmationOutcome.DENIED -> denied.incrementAndGet()
            SensitiveConfirmationOutcome.TIMEOUT -> timeout.incrementAndGet()
            SensitiveConfirmationOutcome.SCREEN_LOCKED_OR_OFF,
            SensitiveConfirmationOutcome.UNAVAILABLE,
            -> unavailable.incrementAndGet()
        }
        return snapshot()
    }

    fun recordWhitelistBypass(): SensitiveConfirmationStats {
        whitelistedBypass.incrementAndGet()
        return snapshot()
    }

    fun recordSessionGrantBypass(): SensitiveConfirmationStats {
        sessionGrantBypass.incrementAndGet()
        return snapshot()
    }

    fun snapshot(): SensitiveConfirmationStats = SensitiveConfirmationStats(
        requestedCount = requested.get(),
        approvedCount = approved.get(),
        deniedCount = denied.get(),
        timeoutCount = timeout.get(),
        unavailableCount = unavailable.get(),
        whitelistedBypassCount = whitelistedBypass.get(),
        sessionGrantBypassCount = sessionGrantBypass.get(),
    )

    fun resetForTest() {
        requested.set(0L)
        approved.set(0L)
        denied.set(0L)
        timeout.set(0L)
        unavailable.set(0L)
        whitelistedBypass.set(0L)
        sessionGrantBypass.set(0L)
    }
}

sealed class ConfirmationGateDecision {
    /** 未命中敏感词，直接放行 */
    data object NotSensitive : ConfirmationGateDecision()

    /** 本地敏感确认开关已被用户在手机上手动关闭，跳过弹窗 */
    data object BypassedByLocalSetting : ConfirmationGateDecision()

    /** 命中低风险应用白名单，免弹窗放行（仍写审计日志） */
    data class BypassedByWhitelist(
        val packageName: String,
        val category: SensitiveActionCategory,
        val stats: SensitiveConfirmationStats,
        val auditTag: String,
    ) : ConfirmationGateDecision()

    /** 命中同会话同应用同类别有效授权，免弹窗放行（仍写审计日志） */
    data class BypassedBySessionGrant(
        val packageName: String,
        val category: SensitiveActionCategory,
        val stats: SensitiveConfirmationStats,
        val auditTag: String,
    ) : ConfirmationGateDecision()

    /** 用户在主屏确认弹窗中点击了确认 */
    data class Approved(
        val stats: SensitiveConfirmationStats,
        val auditTag: String,
    ) : ConfirmationGateDecision()

    /** 拒绝/超时/息屏锁屏无法弹窗/黑名单或硬拒绝兜底，拦截操作不执行 */
    data class Rejected(
        val errorCode: String,
        val message: String,
        val stats: SensitiveConfirmationStats,
        val auditSummary: String,
    ) : ConfirmationGateDecision()
}

/**
 * 敏感词本地确认闸门（纯 Kotlin，可直接在 JVM 单测中注入假弹窗/息屏状态/白名单/会话时钟/审计回调）。
 *
 * 注意：
 * - 硬拒绝（SecurityBlacklist + OperationSafetyGuard）永远优先于白名单、会话授权与本地弹窗确认；
 * - 审计日志只记录动作类型、结果码、包名/类别与确认计数，绝不记录敏感按钮正文或用户输入正文；
 * - 开关状态仅来源于手机本地设置，绝不接受远端任务参数关闭。
 */
class SensitiveConfirmationGate(
    private val isEnabledProvider: () -> Boolean = { true },
    private val screenCanPromptProvider: () -> Boolean = { true },
    private val prompter: SensitiveConfirmationPrompter,
    private val auditTracker: SensitiveConfirmationAuditTracker = defaultAuditTracker,
    private val appNameResolver: (String?) -> String = { pkg -> pkg?.takeIf { it.isNotBlank() } ?: "未知应用" },
    private val timeoutMs: Long = SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS,
    private val auditLogger: ((action: String, resultCode: String, localRequiresApproval: Boolean, summary: String) -> Unit)? = null,
    private val lowRiskWhitelistProvider: () -> Collection<String> = { LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES },
    private val sessionGrantManager: SensitiveSessionGrantManager? = SensitiveSessionGrantManager(),
    private val onConfirmationActiveChanged: ((Boolean) -> Unit)? = null,
) {

    fun checkAndConfirm(
        action: String,
        displayId: Int,
        packageName: String?,
        vararg textCandidates: String?,
    ): ConfirmationGateDecision {
        return checkAndConfirmWithContext(
            action = action,
            displayId = displayId,
            packageName = packageName,
            activityClassName = null,
            pageTitle = null,
            textCandidates = textCandidates.toList(),
        )
    }

    fun checkAndConfirmWithContext(
        action: String,
        displayId: Int,
        packageName: String?,
        activityClassName: String? = null,
        pageTitle: String? = null,
        textCandidates: List<String?> = emptyList(),
        nodeIsPassword: Boolean = false,
        nodeViewIdResourceName: String? = null,
        nodeHintText: String? = null,
        nodeClassName: String? = null,
    ): ConfirmationGateDecision {
        val displayTag = if (displayId > 0) "display_id=$displayId" else "main_display"
        val candidateArray = textCandidates.toTypedArray()
        var bypassedBySwitch = false

        // Tier 4 / Tier 3 最高优先级兜底：执行器自身永远硬拒绝；黑名单包仅在对应危险权限开关开启时放行并记审计
        if (OperationSafetyGuard.isPackageBlocked(packageName)) {
            val bypassCategory = if (SecurityBlacklist.isSelfPackage(packageName)) {
                null
            } else {
                SecurityBlacklist.classifyBlacklistedPackage(packageName)
                    ?.takeIf { DangerousPermissionSwitches.isEnabled(it) }
            }
            if (bypassCategory != null) {
                bypassedBySwitch = true
                val stats = auditTracker.snapshot()
                val auditSummary = "$action 危险权限开关放行(category=${bypassCategory.wireName}, pkg=${packageName.orEmpty().trim()}, $displayTag, ${stats.toAuditTag()})"
                auditLogger?.invoke(DangerousPermissionSwitches.AUDIT_ACTION_BYPASS, ErrorCodes.OK, false, auditSummary)
            } else {
                val stats = auditTracker.snapshot()
                val auditSummary = "$action 命中安全黑名单硬拒绝（$displayTag, ${stats.toAuditTag()}）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_BLACKLISTED_PACKAGE, false, auditSummary)
                return ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    message = "目标应用命中本地安全黑名单，硬拒绝执行 $action",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
        }

        // 四档边界策略判定（提权链硬拒绝 / 开发者与SIM交接 / 设置按页分级 / 安装卸载权限拨号）
        // 严格规则：会话授权仅免 CONFIRM 档，永不免 HANDOFF / HARD_DENY；白名单永不覆盖 HARD_DENY / HANDOFF。
        val boundary = BoundaryPolicy.evaluateAction(
            foregroundPackage = packageName,
            activityClassName = activityClassName,
            pageTitle = pageTitle,
            textCandidates = textCandidates,
        )
        when (boundary) {
            is BoundaryDecision.HardDeny -> {
                val stats = auditTracker.snapshot()
                val auditSummary = "$action 命中边界硬拒绝(${boundary.code}, signal=${boundary.matchedSignal}, $displayTag, ${stats.toAuditTag()})"
                auditLogger?.invoke("boundary.guard", boundary.code, false, auditSummary)
                return ConfirmationGateDecision.Rejected(
                    errorCode = boundary.code,
                    message = boundary.reason,
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            is BoundaryDecision.Handoff -> {
                val stats = auditTracker.snapshot()
                val auditSummary = "$action 命中边界交接本人(${boundary.code}, signal=${boundary.matchedSignal}, $displayTag, ${stats.toAuditTag()})"
                auditLogger?.invoke("boundary.guard", boundary.code, false, auditSummary)
                return ConfirmationGateDecision.Rejected(
                    errorCode = boundary.code,
                    message = boundary.reason,
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            is BoundaryDecision.Allow -> {
                if (boundary.bypassedCategories.isNotEmpty()) {
                    bypassedBySwitch = true
                    val stats = auditTracker.snapshot()
                    val catNames = boundary.bypassedCategories.joinToString(",") { it.wireName }
                    val auditSummary = "$action 危险权限开关放行(categories=$catNames, reason=${boundary.reason}, $displayTag, ${stats.toAuditTag()})"
                    auditLogger?.invoke(DangerousPermissionSwitches.AUDIT_ACTION_BYPASS, ErrorCodes.OK, false, auditSummary)
                }
            }
            is BoundaryDecision.Confirm -> Unit
        }

        // Tier 3 最高优先级兜底：付款/银行/钱包/密码/验证码/账号安全硬拒绝，白名单与会话授权永不可覆盖（仅对应危险权限开关开启时放行并记审计）
        val isPasswordNode = SensitiveDataRedactor.isPasswordOrSensitiveNode(
            isPassword = nodeIsPassword,
            viewIdResourceName = nodeViewIdResourceName,
            hintText = nodeHintText,
            className = nodeClassName,
        )
        val keywordBypass = OperationSafetyGuard.evaluateSensitiveKeywordsWithSwitches(
            candidates = textCandidates,
            isCategoryEnabled = DangerousPermissionSwitches::isEnabled,
        )
        if ((isPasswordNode && !DangerousPermissionSwitches.isEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS)) ||
            !keywordBypass.allowed
        ) {
            val stats = auditTracker.snapshot()
            val auditSummary = "$action 命中支付/密码/验证码硬拒绝规则（$displayTag, ${stats.toAuditTag()}）"
            auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, false, auditSummary)
            return ConfirmationGateDecision.Rejected(
                errorCode = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标操作命中付款/银行/钱包/密码/验证码/账号安全硬拒绝规则，拒绝执行 $action",
                stats = stats,
                auditSummary = auditSummary,
            )
        }
        if (isPasswordNode || keywordBypass.bypassedCategories.isNotEmpty()) {
            bypassedBySwitch = true
            val stats = auditTracker.snapshot()
            val bypassedCategories = if (isPasswordNode) {
                LinkedHashSet<DangerousPermissionCategory>().apply {
                    add(DangerousPermissionCategory.PAYMENT_CREDENTIALS)
                    addAll(keywordBypass.bypassedCategories)
                }
            } else {
                keywordBypass.bypassedCategories
            }
            val catNames = bypassedCategories.joinToString(",") { it.wireName }
            val detailReason = if (isPasswordNode) {
                buildString {
                    append("password_or_sensitive_field")
                    if (keywordBypass.bypassedKeywords.isNotEmpty()) {
                        append(",")
                        append(keywordBypass.bypassedKeywords.joinToString(","))
                    }
                }
            } else {
                keywordBypass.bypassedKeywords.joinToString(",")
            }
            val auditSummary = "$action 危险权限开关放行(categories=$catNames, keywords=$detailReason, $displayTag, ${stats.toAuditTag()})"
            auditLogger?.invoke(DangerousPermissionSwitches.AUDIT_ACTION_BYPASS, ErrorCodes.OK, false, auditSummary)
        }

        // 若目标动作已因危险权限开关放行（黑名单包 / 边界策略 / 敏感词），跳过后续 Confirm 档敏感词弹窗；
        // 对应 permission_switch.bypass 审计日志已在上面各分支记录。
        if (bypassedBySwitch) {
            return ConfirmationGateDecision.NotSensitive
        }

        val boundaryConfirm = boundary as? BoundaryDecision.Confirm
        val matchedKeyword = SensitiveConfirmationPolicy.matchSensitiveKeyword(*candidateArray)
        if (boundaryConfirm == null && matchedKeyword == null) {
            return ConfirmationGateDecision.NotSensitive
        }
        val matched = matchedKeyword ?: boundaryConfirm!!.matchedSignal
        val category = boundaryConfirm?.category ?: SensitiveConfirmationPolicy.classifyKeyword(matchedKeyword)
        val detail = boundaryConfirm?.displayDetail

        if (!isEnabledProvider() && boundaryConfirm == null) {
            return ConfirmationGateDecision.BypassedByLocalSetting
        }

        // 方案一：低风险应用白名单免弹窗（黑名单包与系统设置/权限/安装器/拨号器均被 isPermanentlyBlocked 拦截），仍写入审计日志
        val normalizedPkg = packageName?.trim().orEmpty()
        if (normalizedPkg.isNotEmpty() &&
            LowRiskConfirmWhitelistPolicy.isWhitelisted(normalizedPkg, lowRiskWhitelistProvider())
        ) {
            val stats = auditTracker.recordWhitelistBypass()
            val tag = stats.toAuditTag()
            val auditSummary = "$action 低风险白名单免弹窗放行（pkg=$normalizedPkg, cat=${category.wireName}, $displayTag, $tag）"
            auditLogger?.invoke("confirm.sensitive", ErrorCodes.OK, false, auditSummary)
            return ConfirmationGateDecision.BypassedByWhitelist(
                packageName = normalizedPkg,
                category = category,
                stats = stats,
                auditTag = tag,
            )
        }

        // 方案三：同一会话（同 displayId + 同应用 + 同敏感类别 + 30 分钟时间盒未过期）免弹窗放行，仍写入审计日志
        val validSessionGrant = sessionGrantManager?.findValidGrant(
            displayId = displayId,
            packageName = normalizedPkg,
            category = category,
        )
        if (validSessionGrant != null) {
            val stats = auditTracker.recordSessionGrantBypass()
            val tag = stats.toAuditTag()
            val remainMin = ((validSessionGrant.expiresAtMs - sessionGrantManager.nowMs() + 59_999L) / 60_000L)
                .coerceAtLeast(1L)
            val auditSummary = "$action 会话级授权免弹窗放行（pkg=$normalizedPkg, cat=${category.wireName}, remain=${remainMin}m, $displayTag, $tag）"
            auditLogger?.invoke("confirm.sensitive", ErrorCodes.OK, false, auditSummary)
            return ConfirmationGateDecision.BypassedBySessionGrant(
                packageName = normalizedPkg,
                category = category,
                stats = stats,
                auditTag = tag,
            )
        }

        auditTracker.recordRequest()

        val outcome = if (!screenCanPromptProvider()) {
            SensitiveConfirmationOutcome.SCREEN_LOCKED_OR_OFF
        } else {
            val request = SensitiveConfirmationRequest(
                action = action,
                displayId = displayId,
                appName = appNameResolver(packageName),
                packageName = packageName,
                buttonLabel = SensitiveConfirmationPolicy.resolveDisplayButtonLabel(*candidateArray),
                matchedKeyword = matched,
                timeoutMs = timeoutMs,
                category = category,
                detail = detail,
            )
            onConfirmationActiveChanged?.invoke(true)
            try {
                runCatching { prompter.requestConfirmation(request) }
                    .getOrDefault(SensitiveConfirmationOutcome.UNAVAILABLE)
            } finally {
                onConfirmationActiveChanged?.invoke(false)
            }
        }

        val stats = auditTracker.recordOutcome(outcome)
        val tag = stats.toAuditTag()

        return when (outcome) {
            SensitiveConfirmationOutcome.APPROVED -> {
                val granted = sessionGrantManager?.grant(
                    displayId = displayId,
                    packageName = normalizedPkg,
                    category = category,
                )
                val sessionSuffix = if (granted != null) {
                    ", session_grant(cat=${category.wireName}, ttl=${sessionGrantManager.ttlMinutes()}m)"
                } else {
                    ""
                }
                val auditSummary = "$action 敏感操作本地确认通过（$displayTag, $tag$sessionSuffix）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.OK, true, auditSummary)
                ConfirmationGateDecision.Approved(
                    stats = stats,
                    auditTag = tag,
                )
            }
            SensitiveConfirmationOutcome.DENIED -> {
                val auditSummary = "$action 敏感操作用户拒绝（$displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_USER_DENIED, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_USER_DENIED,
                    message = "用户在本地确认弹窗中拒绝执行敏感操作 $action",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            SensitiveConfirmationOutcome.TIMEOUT -> {
                val auditSummary = "$action 敏感操作确认超时自动拒绝（$displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_CONFIRM_TIMEOUT, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_CONFIRM_TIMEOUT,
                    message = "敏感操作 $action 本地确认超过 ${timeoutMs / 1000L} 秒未响应，已自动拒绝",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            SensitiveConfirmationOutcome.SCREEN_LOCKED_OR_OFF -> {
                val auditSummary = "$action 息屏/锁屏无法弹窗确认，直接拒绝（$displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_CONFIRM_UNAVAILABLE, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                    message = "手机当前处于息屏或锁屏状态，无法在主屏弹出确认窗口，已拒绝执行敏感操作 $action",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            SensitiveConfirmationOutcome.UNAVAILABLE -> {
                val auditSummary = "$action 本地确认弹窗不可用，直接拒绝（$displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_CONFIRM_UNAVAILABLE, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                    message = "无法在主屏展示本地确认弹窗，已拒绝执行敏感操作 $action",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
        }
    }

    /**
     * 显式敏感动作强制本地确认入口（用于 file.delete / app.install / app.uninstall / app.clear_cache 等确认档动作）：
     * - 不受普通“敏感词本地确认”开关关闭影响，默认不允许低风险白名单或会话免弹跳过；
     * - 息屏/锁屏/弹窗不可用时直接拒绝（ERR_CONFIRM_UNAVAILABLE），用户拒绝返回 ERR_USER_DENIED，超时返回 ERR_CONFIRM_TIMEOUT；
     * - 审计日志只记录动作、类别、目标标识与确认计数，不记录文件内容等敏感正文。
     */
    fun confirmExplicitSensitiveAction(
        action: String,
        displayId: Int = 0,
        packageName: String? = null,
        category: SensitiveActionCategory,
        targetLabel: String,
        detail: String,
        matchedKeyword: String = action,
        allowLowRiskWhitelist: Boolean = false,
        allowSessionGrant: Boolean = false,
        requiredPassphrase: String? = null,
    ): ConfirmationGateDecision {
        val displayTag = if (displayId > 0) "display_id=$displayId" else "main_display"
        val normalizedPkg = packageName?.trim().orEmpty()

        if (allowLowRiskWhitelist &&
            normalizedPkg.isNotEmpty() &&
            LowRiskConfirmWhitelistPolicy.isWhitelisted(normalizedPkg, lowRiskWhitelistProvider())
        ) {
            val stats = auditTracker.recordWhitelistBypass()
            val tag = stats.toAuditTag()
            val auditSummary = "$action 低风险白名单免弹窗放行（pkg=$normalizedPkg, cat=${category.wireName}, $displayTag, $tag）"
            auditLogger?.invoke("confirm.sensitive", ErrorCodes.OK, false, auditSummary)
            return ConfirmationGateDecision.BypassedByWhitelist(
                packageName = normalizedPkg,
                category = category,
                stats = stats,
                auditTag = tag,
            )
        }

        if (allowSessionGrant && normalizedPkg.isNotEmpty()) {
            val validSessionGrant = sessionGrantManager?.findValidGrant(
                displayId = displayId,
                packageName = normalizedPkg,
                category = category,
            )
            if (validSessionGrant != null) {
                val stats = auditTracker.recordSessionGrantBypass()
                val tag = stats.toAuditTag()
                val auditSummary = "$action 会话级授权免弹窗放行（pkg=$normalizedPkg, cat=${category.wireName}, $displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.OK, false, auditSummary)
                return ConfirmationGateDecision.BypassedBySessionGrant(
                    packageName = normalizedPkg,
                    category = category,
                    stats = stats,
                    auditTag = tag,
                )
            }
        }

        auditTracker.recordRequest()

        val outcome = if (!screenCanPromptProvider()) {
            SensitiveConfirmationOutcome.SCREEN_LOCKED_OR_OFF
        } else {
            val resolvedAppName = if (normalizedPkg.isNotEmpty()) {
                appNameResolver(normalizedPkg)
            } else {
                "WishGhost 本地安全确认"
            }
            val request = SensitiveConfirmationRequest(
                action = action,
                displayId = displayId,
                appName = resolvedAppName,
                packageName = normalizedPkg.ifEmpty { null },
                buttonLabel = SensitiveConfirmationPolicy.resolveDisplayButtonLabel(targetLabel),
                matchedKeyword = matchedKeyword,
                timeoutMs = timeoutMs,
                category = category,
                detail = detail,
                requiredPassphrase = requiredPassphrase,
            )
            onConfirmationActiveChanged?.invoke(true)
            try {
                runCatching { prompter.requestConfirmation(request) }
                    .getOrDefault(SensitiveConfirmationOutcome.UNAVAILABLE)
            } finally {
                onConfirmationActiveChanged?.invoke(false)
            }
        }

        val stats = auditTracker.recordOutcome(outcome)
        val tag = stats.toAuditTag()

        return when (outcome) {
            SensitiveConfirmationOutcome.APPROVED -> {
                if (allowSessionGrant && normalizedPkg.isNotEmpty()) {
                    sessionGrantManager?.grant(
                        displayId = displayId,
                        packageName = normalizedPkg,
                        category = category,
                    )
                }
                val auditSummary = "$action 敏感操作本地确认通过（cat=${category.wireName}, $displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.OK, true, auditSummary)
                ConfirmationGateDecision.Approved(
                    stats = stats,
                    auditTag = tag,
                )
            }
            SensitiveConfirmationOutcome.DENIED -> {
                val auditSummary = "$action 敏感操作用户拒绝（cat=${category.wireName}, $displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_USER_DENIED, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_USER_DENIED,
                    message = "用户在本地确认弹窗中拒绝执行敏感操作 $action",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            SensitiveConfirmationOutcome.TIMEOUT -> {
                val auditSummary = "$action 敏感操作确认超时自动拒绝（cat=${category.wireName}, $displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_CONFIRM_TIMEOUT, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_CONFIRM_TIMEOUT,
                    message = "敏感操作 $action 本地确认超过 ${timeoutMs / 1000L} 秒未响应，已自动拒绝",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            SensitiveConfirmationOutcome.SCREEN_LOCKED_OR_OFF -> {
                val auditSummary = "$action 息屏/锁屏无法弹窗确认，直接拒绝（cat=${category.wireName}, $displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_CONFIRM_UNAVAILABLE, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                    message = "手机当前处于息屏或锁屏状态，无法在主屏弹出确认窗口，已拒绝执行敏感操作 $action",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
            SensitiveConfirmationOutcome.UNAVAILABLE -> {
                val auditSummary = "$action 本地确认弹窗不可用，直接拒绝（cat=${category.wireName}, $displayTag, $tag）"
                auditLogger?.invoke("confirm.sensitive", ErrorCodes.ERR_CONFIRM_UNAVAILABLE, true, auditSummary)
                ConfirmationGateDecision.Rejected(
                    errorCode = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                    message = "无法在主屏展示本地确认弹窗，已拒绝执行敏感操作 $action",
                    stats = stats,
                    auditSummary = auditSummary,
                )
            }
        }
    }

    fun invalidateDisplaySession(displayId: Int): Int {
        val cleared = sessionGrantManager?.invalidateDisplay(displayId) ?: 0
        if (cleared > 0) {
            auditLogger?.invoke(
                "confirm.session.clear",
                ErrorCodes.OK,
                false,
                "虚拟屏 display_id=$displayId 销毁，已失效 $cleared 项会话级敏感授权",
            )
        }
        return cleared
    }

    fun invalidateVirtualDisplaySessions(reason: String): Int {
        val cleared = sessionGrantManager?.invalidateVirtualDisplays() ?: 0
        if (cleared > 0) {
            auditLogger?.invoke(
                "confirm.session.clear",
                ErrorCodes.OK,
                false,
                "虚拟屏会话已清理，失效 $cleared 项会话级敏感授权（reason=$reason）",
            )
        }
        return cleared
    }

    fun clearAllSessions(reason: String): Int {
        val cleared = sessionGrantManager?.clearAll() ?: 0
        if (cleared > 0) {
            auditLogger?.invoke(
                "confirm.session.clear",
                ErrorCodes.OK,
                false,
                "已清除全部 $cleared 项会话级敏感授权（reason=$reason）",
            )
        }
        return cleared
    }

    companion object {
        val defaultAuditTracker: SensitiveConfirmationAuditTracker = SensitiveConfirmationAuditTracker()
        val defaultSessionGrantManager: SensitiveSessionGrantManager = SensitiveSessionGrantManager()
    }
}
