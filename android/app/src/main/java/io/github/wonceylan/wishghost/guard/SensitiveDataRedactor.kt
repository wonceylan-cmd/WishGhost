package io.github.wonceylan.wishghost.guard

data class RedactionResult(
    val text: String?,
    val redactedCount: Int,
)

/**
 * 本地敏感数据脱敏器。
 * 在界面节点树提取阶段即对密码输入框、验证码、银行卡号、身份证号及明文密钥做 [REDACTED] 替换。
 */
object SensitiveDataRedactor {

    const val REDACTED_PLACEHOLDER = "[REDACTED]"

    private val sensitiveFieldKeywords = listOf(
        "password",
        "passwd",
        "pwd",
        "passcode",
        "pin_code",
        "pincode",
        "cvv",
        "cvc",
        "secret",
        "otp",
        "verify_code",
        "verifycode",
        "sms_code",
        "smscode",
        "auth_code",
        "authcode",
        "token",
        "密码",
        "口令",
        "验证码",
        "校验码",
        "安全码",
    )

    // 中文/英文验证码关键字在前的模式，例如：“验证码：123456”、“verification code is 482910”
    private val otpAfterKeywordRegex = Regex(
        pattern = """(?i)((?:短信|动态|登录|安全|交易|支付)?(?:验证码|校验码|动态码|动态密码|确认码|安全码|口令)|(?:verification|verify|security|auth|login|one[- ]?time|sms)\s*code|otp|passcode|pin\s*code)(\s*(?:为|是|:|：|#|=|is|are)?\s*)([A-Za-z0-9]{4,8})(?![A-Za-z0-9])"""
    )

    // 验证码数字在前、关键字在后的模式，例如：“482910 是您的验证码”、“839201 is your verification code”
    private val otpBeforeKeywordRegex = Regex(
        pattern = """(?i)(?<![A-Za-z0-9])(\d{4,8})(\s*(?:为|是|is)?\s*(?:您|你|your|the)?(?:的)?\s*(?:短信|动态|登录|安全)?(?:验证码|校验码|动态码|verification\s*code|verify\s*code|security\s*code|otp|passcode))"""
    )

    // 银行卡号（16~19 位数字，允许每 4 位空格或短横线分隔）
    private val bankCardRegex = Regex(
        pattern = """(?<!\d)(?:\d{4}[ -]?){3}\d{4,7}(?!\d)"""
    )

    // 中国大陆 18 位身份证号
    private val cnIdCardRegex = Regex(
        pattern = """(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx](?![0-9A-Za-z])"""
    )

    // 常见明文 Bearer / API Token
    private val secretTokenRegex = Regex(
        pattern = """(?i)\b(Bearer\s+[A-Za-z0-9._~+/=-]{12,}|sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,})\b"""
    )

    private val standaloneOtpDigitsRegex = Regex("""^\d{4,8}$""")

    fun isPasswordOrSensitiveNode(
        isPassword: Boolean,
        viewIdResourceName: String? = null,
        hintText: String? = null,
        className: String? = null,
    ): Boolean {
        if (isPassword) return true
        val combined = listOfNotNull(viewIdResourceName, hintText, className)
            .joinToString(" ")
            .lowercase()
        if (combined.isBlank()) return false
        return sensitiveFieldKeywords.any { combined.contains(it) }
    }

    fun redactNodeText(
        value: String?,
        isPassword: Boolean = false,
        viewIdResourceName: String? = null,
        hintText: String? = null,
        className: String? = null,
        isEditable: Boolean = false,
    ): RedactionResult {
        if (value.isNullOrEmpty()) {
            return RedactionResult(text = value, redactedCount = 0)
        }
        if (isPasswordOrSensitiveNode(isPassword, viewIdResourceName, hintText, className)) {
            return RedactionResult(text = REDACTED_PLACEHOLDER, redactedCount = 1)
        }
        if (isEditable && standaloneOtpDigitsRegex.matches(value.trim())) {
            return RedactionResult(text = REDACTED_PLACEHOLDER, redactedCount = 1)
        }
        return redactText(value)
    }

    fun redactText(input: String?): RedactionResult {
        if (input.isNullOrEmpty()) {
            return RedactionResult(text = input, redactedCount = 0)
        }

        var result = input
        var count = 0

        result = otpAfterKeywordRegex.replace(result) { match ->
            val code = match.groupValues[3]
            if (code.any { it.isDigit() }) {
                count++
                "${match.groupValues[1]}${match.groupValues[2]}$REDACTED_PLACEHOLDER"
            } else {
                match.value
            }
        }

        result = otpBeforeKeywordRegex.replace(result) { match ->
            count++
            "$REDACTED_PLACEHOLDER${match.groupValues[2]}"
        }

        result = secretTokenRegex.replace(result) {
            count++
            REDACTED_PLACEHOLDER
        }

        result = cnIdCardRegex.replace(result) {
            count++
            REDACTED_PLACEHOLDER
        }

        result = bankCardRegex.replace(result) { match ->
            val digitsOnly = match.value.filter { it.isDigit() }
            if (digitsOnly.length in 16..19) {
                count++
                REDACTED_PLACEHOLDER
            } else {
                match.value
            }
        }

        return RedactionResult(text = result, redactedCount = count)
    }
}
