package io.github.wonceylan.wishghost.guard

/**
 * 密码/OTP 主屏交接判定结果（纯 Kotlin 逻辑，与 Android Framework 解耦，便于 JVM 单元测试）。
 *
 * 优先级（严格不可逆转）：
 * 1. HardDeny：银行/钱包/支付/密码管理器/账号安全/自身包名/敏感 Activity/金融关键词，始终硬拒绝，绝不 handoff；
 * 2. TriggerHandoff：普通应用的密码/OTP 输入框，进入主屏人工交接状态，绝不代填或读取输入内容；
 * 3. NotApplicable：普通非密码/OTP 节点，按原有路径处理。
 */
sealed class HandoffTriggerDecision {
    data object NotApplicable : HandoffTriggerDecision()

    data class HardDeny(
        val code: String,
        val reason: String,
    ) : HandoffTriggerDecision()

    data class TriggerHandoff(
        val reason: String,
        val packageName: String,
    ) : HandoffTriggerDecision()
}

/**
 * 密码/OTP 主屏交接触发判定策略（借鉴 Agent-VScreen handoff 思路，独立实现）。
 *
 * 触发条件（满足其一且未命中黑名单/金融硬拒绝）：
 * 1. 节点 isPassword == true；
 * 2. 输入类型（inputType）属于密码/数字密码变体；
 * 3. 节点为输入框（isEditable == true 或类名为 EditText 等输入控件）且文案/hint/viewId/描述含密码或验证码关键词。
 */
object PasswordHandoffPolicy {

    const val DEFAULT_HANDOFF_TIMEOUT_SEC: Long = 180L
    const val MIN_HANDOFF_TIMEOUT_SEC: Long = 10L
    const val MAX_HANDOFF_TIMEOUT_SEC: Long = 600L

    const val REASON_PASSWORD_INPUT = "password_input"
    const val REASON_OTP_INPUT = "otp_input"

    // 与 android.text.InputType 常量位定义一致，纯 JVM 可测
    const val INPUT_TYPE_MASK_CLASS = 0x0000000f
    const val INPUT_TYPE_MASK_VARIATION = 0x00000ff0
    const val INPUT_TYPE_CLASS_TEXT = 0x00000001
    const val INPUT_TYPE_CLASS_NUMBER = 0x00000002
    const val INPUT_TYPE_TEXT_VARIATION_PASSWORD = 0x00000080
    const val INPUT_TYPE_TEXT_VARIATION_VISIBLE_PASSWORD = 0x00000090
    const val INPUT_TYPE_TEXT_VARIATION_WEB_PASSWORD = 0x000000e0
    const val INPUT_TYPE_NUMBER_VARIATION_PASSWORD = 0x00000010

    /**
     * 金融/支付/银行/钱包/账号安全硬拒绝关键词：即使出现在输入框附近也绝不 handoff，必须硬拒绝。
     */
    val hardDenyFinancialKeywords: List<String> = listOf(
        "付款",
        "转账",
        "钱包",
        "银行",
        "支付",
        "账号安全",
        "payment",
        "wallet",
        "bank",
    )

    val otpKeywords: List<String> = listOf(
        "验证码",
        "校验码",
        "动态码",
        "动态密码",
        "确认码",
        "安全码",
        "otp",
        "verify_code",
        "verifycode",
        "sms_code",
        "smscode",
        "auth_code",
        "authcode",
        "verification",
    )

    val passwordKeywords: List<String> = listOf(
        "密码",
        "口令",
        "password",
        "passwd",
        "pwd",
        "passcode",
        "pin_code",
        "pincode",
    )

    private val inputClassHints: List<String> = listOf(
        "edittext",
        "textinput",
        "autocompletetextview",
        "extractedittext",
        "searchautocomplete",
    )

    fun isPasswordInputType(inputType: Int): Boolean {
        if (inputType <= 0) return false
        val inputClass = inputType and INPUT_TYPE_MASK_CLASS
        val inputVariation = inputType and INPUT_TYPE_MASK_VARIATION
        return when (inputClass) {
            INPUT_TYPE_CLASS_TEXT -> {
                inputVariation == INPUT_TYPE_TEXT_VARIATION_PASSWORD ||
                    inputVariation == INPUT_TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                    inputVariation == INPUT_TYPE_TEXT_VARIATION_WEB_PASSWORD
            }
            INPUT_TYPE_CLASS_NUMBER -> {
                inputVariation == INPUT_TYPE_NUMBER_VARIATION_PASSWORD
            }
            else -> false
        }
    }

    fun isInputClassName(className: String?): Boolean {
        val lower = className?.trim()?.lowercase().orEmpty()
        if (lower.isEmpty()) return false
        return inputClassHints.any { lower.contains(it) }
    }

    fun clampTimeoutSec(timeoutSec: Long?): Long {
        if (timeoutSec == null) return DEFAULT_HANDOFF_TIMEOUT_SEC
        return timeoutSec.coerceIn(MIN_HANDOFF_TIMEOUT_SEC, MAX_HANDOFF_TIMEOUT_SEC)
    }

    fun evaluateNode(
        foregroundPackage: String?,
        foregroundClassName: String?,
        nodePackageName: String? = null,
        isPassword: Boolean = false,
        isPasswordInputType: Boolean = false,
        inputType: Int = 0,
        isEditable: Boolean = false,
        className: String? = null,
        viewIdResourceName: String? = null,
        hintText: String? = null,
        labelText: String? = null,
        contentDescription: String? = null,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): HandoffTriggerDecision {
        // 1. 黑名单与敏感 Activity 最高优先级硬拒绝，绝不进入 handoff（开关已开时按五类策略放行，自身包永不放宽）
        val windowGuard = SecurityBlacklist.evaluateWindow(
            packageName = foregroundPackage,
            activityClassName = foregroundClassName,
            isCategoryEnabled = isCategoryEnabled,
        )
        if (windowGuard is WindowGuardResult.Blocked) {
            return HandoffTriggerDecision.HardDeny(
                code = windowGuard.code,
                reason = windowGuard.reason,
            )
        }

        val effectivePkg = nodePackageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: foregroundPackage?.trim()?.takeIf { it.isNotEmpty() }

        if (OperationSafetyGuard.isPackageBlocked(effectivePkg)) {
            val bypassed = !SecurityBlacklist.isSelfPackage(effectivePkg) &&
                SecurityBlacklist.classifyBlacklistedPackage(effectivePkg)?.let(isCategoryEnabled) == true
            if (!bypassed) {
                return HandoffTriggerDecision.HardDeny(
                    code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    reason = "目标应用命中本地安全黑名单，拒绝 handoff",
                )
            }
        }
        if (!SecurityBlacklist.evaluateSensitiveActivityWithSwitches(
                packageName = effectivePkg,
                activityClassName = foregroundClassName,
                isCategoryEnabled = isCategoryEnabled,
            ).allowed
        ) {
            return HandoffTriggerDecision.HardDeny(
                code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                reason = "当前页面命中敏感支付/凭证/账号安全 Activity 熔断规则，拒绝 handoff",
            )
        }

        val combinedMeta = listOfNotNull(
            viewIdResourceName,
            hintText,
            labelText,
            contentDescription,
        ).joinToString(" ").lowercase()

        // 2. 支付/银行/钱包/转账/账号安全关键词：对应开关未开时硬拒绝，绝不 handoff；开关已开时放行后续判定
        if (combinedMeta.isNotBlank() &&
            hardDenyFinancialKeywords.any { kw ->
                combinedMeta.contains(kw) &&
                    !isCategoryEnabled(OperationSafetyGuard.classifySensitiveNodeKeyword(kw))
            }
        ) {
            return HandoffTriggerDecision.HardDeny(
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                reason = "目标节点命中支付/银行/钱包/账号安全硬拒绝规则，拒绝 handoff",
            )
        }

        // 3. 密码/OTP 输入框触发判定
        val byInputType = isPasswordInputType || isPasswordInputType(inputType)
        val isInputBox = isEditable || isInputClassName(className)
        val hasOtpKeyword = combinedMeta.isNotBlank() && otpKeywords.any { combinedMeta.contains(it) }
        val hasPasswordKeyword = combinedMeta.isNotBlank() && passwordKeywords.any { combinedMeta.contains(it) }

        val shouldTrigger = isPassword ||
            byInputType ||
            (isInputBox && (hasPasswordKeyword || hasOtpKeyword))

        if (!shouldTrigger) {
            return HandoffTriggerDecision.NotApplicable
        }

        val reason = if (hasOtpKeyword) REASON_OTP_INPUT else REASON_PASSWORD_INPUT
        return HandoffTriggerDecision.TriggerHandoff(
            reason = reason,
            packageName = effectivePkg ?: "unknown",
        )
    }
}
