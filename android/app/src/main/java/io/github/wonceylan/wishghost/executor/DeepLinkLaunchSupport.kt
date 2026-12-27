package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.util.Locale

data class ValidatedLaunchRequest(
    val packageName: String?,
    val activityName: String?,
    val uri: String?,
    val uriScheme: String?,
    val uriHost: String?,
    val extras: Map<String, String>,
)

sealed class LaunchValidationResult {
    data class Valid(val request: ValidatedLaunchRequest) : LaunchValidationResult()
    data class Rejected(val code: String, val message: String) : LaunchValidationResult()
}

/**
 * 深链启动与显式 Activity 参数校验器（纯 Kotlin，JVM 单测可直接覆盖）：
 * - 仅允许 ACTION_VIEW 深链与显式 Activity（禁止任意 intent_action）；
 * - 禁止危险 URI scheme（file/content/javascript/data/intent/tel/sms 等）及金融/支付深链；
 * - 黑名单应用与敏感 Activity 熔断口径不变；
 * - extras 仅允许字符串键值（上限 20 条），严格拒绝密码/验证码/凭证/Token 类键名。
 */
object DeepLinkLaunchValidator {

    const val MAX_URI_LENGTH = 2048
    const val MAX_EXTRAS_COUNT = 20
    const val MAX_EXTRA_KEY_LENGTH = 128
    const val MAX_EXTRA_VALUE_LENGTH = 1024

    private val PACKAGE_REGEX = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")
    private val ACTIVITY_REGEX = Regex("^[A-Za-z0-9_.$]{1,256}$")
    private val URI_SCHEME_REGEX = Regex("^([a-zA-Z][a-zA-Z0-9+.-]{0,31}):(.*)$", RegexOption.DOT_MATCHES_ALL)

    val BLOCKED_URI_SCHEMES: Set<String> = setOf(
        "file",
        "content",
        "javascript",
        "data",
        "intent",
        "tel",
        "telprompt",
        "sms",
        "smsto",
        "mms",
        "mmsto",
        "sip",
        "voicemail",
        "package",
        "blob",
        "about",
        // 支付/钱包类专属深链 scheme 硬拒绝
        "alipays",
        "alipay",
        "alipayqr",
        "upwrp",
        "uppaywallet",
        "bankabc",
        "icbc",
        "cmbmobilebank",
        "bocmbc",
        "ccbmobilebank",
    )

    private val SENSITIVE_URI_SUBSTRINGS: List<String> = listOf(
        "weixin://wxpay",
        "weixin://dl/pay",
        "weixin://dl/wallet",
        "weixin://dl/business/pay",
        "tenpay",
        "paypassword",
        "confirmdevicecredential",
        "chooselock",
        "deleteaccount",
        "freezeaccount",
    )

    private val FORBIDDEN_EXTRA_KEY_TOKENS: List<String> = listOf(
        "password",
        "passwd",
        "pwd",
        "passcode",
        "pincode",
        "pin",
        "otp",
        "totp",
        "hotp",
        "cvv",
        "cvc",
        "secret",
        "token",
        "authcode",
        "verifycode",
        "verificationcode",
        "smscode",
        "securitycode",
        "credential",
        "privatekey",
        "sessionkey",
        "cookie",
        "密码",
        "口令",
        "验证码",
        "校验码",
        "安全码",
        "动态码",
    )

    fun isForbiddenExtraKey(rawKey: String): Boolean {
        val trimmed = rawKey.trim()
        if (trimmed.isEmpty()) return true
        if (SensitiveDataRedactor.isPasswordOrSensitiveNode(isPassword = false, viewIdResourceName = trimmed)) {
            return true
        }
        val lower = trimmed.lowercase(Locale.US)
        val compact = lower.replace(Regex("[_\\-.\\s]+"), "")
        val segments = lower.split(Regex("[^a-z0-9\u4e00-\u9fff]+")).filter { it.isNotEmpty() }
        return FORBIDDEN_EXTRA_KEY_TOKENS.any { token ->
            if (token == "pin" || token == "otp" || token == "pwd" || token == "cvv" || token == "cvc") {
                segments.any { it == token } || compact == token
            } else {
                compact.contains(token)
            }
        }
    }

    fun validate(params: JsonObject): LaunchValidationResult {
        // 禁止任意 intent action 注入（仅允许 VIEW 深链或显式 Activity）
        for (forbiddenKey in listOf("intent_action", "action", "flags", "mime_type", "type")) {
            val elem = params[forbiddenKey]
            if (elem != null && elem !is JsonNull) {
                val str = (elem as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                val allowedViewAlias = forbiddenKey in setOf("intent_action", "action") &&
                    (str.equals("VIEW", ignoreCase = true) || str.equals("android.intent.action.VIEW", ignoreCase = true))
                if (!allowedViewAlias) {
                    return LaunchValidationResult.Rejected(
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "app.launch 仅允许 VIEW 类深链与显式 Activity，不支持参数 '$forbiddenKey'",
                    )
                }
            }
        }

        val packageName = parseOptionalString(params, "package_name")?.let { raw ->
            if (!PACKAGE_REGEX.matches(raw) || raw.length > 256) {
                return LaunchValidationResult.Rejected(ErrorCodes.ERR_INVALID_PARAMS, "package_name 格式非法")
            }
            raw
        }
        val activityNameRaw = parseOptionalString(params, "activity_name")
        val uriRaw = parseOptionalString(params, "uri")

        if (packageName == null && uriRaw == null) {
            return LaunchValidationResult.Rejected(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "app.launch 至少需要提供有效的 package_name 或 uri 参数",
            )
        }
        if (activityNameRaw != null && packageName == null) {
            return LaunchValidationResult.Rejected(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "指定 activity_name 时必须同时提供 package_name",
            )
        }

        val resolvedActivity = activityNameRaw?.let { raw ->
            if (!ACTIVITY_REGEX.matches(raw) || raw.contains("..")) {
                return LaunchValidationResult.Rejected(ErrorCodes.ERR_INVALID_PARAMS, "activity_name 格式非法")
            }
            if (raw.startsWith(".")) "$packageName$raw" else raw
        }

        var uriScheme: String? = null
        var uriHost: String? = null
        if (uriRaw != null) {
            if (uriRaw.length > MAX_URI_LENGTH || uriRaw.any { it.isISOControl() }) {
                return LaunchValidationResult.Rejected(
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "uri 长度超限或包含非法控制字符",
                )
            }
            val match = URI_SCHEME_REGEX.matchEntire(uriRaw)
                ?: return LaunchValidationResult.Rejected(
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "uri 必须包含合法的 scheme（例如 https:// 或自定义应用深链）",
                )
            val scheme = match.groupValues[1].lowercase(Locale.US)
            if (scheme in BLOCKED_URI_SCHEMES) {
                val isPaymentScheme = scheme in setOf(
                    "alipays", "alipay", "alipayqr", "upwrp", "uppaywallet",
                    "bankabc", "icbc", "cmbmobilebank", "bocmbc", "ccbmobilebank",
                )
                return LaunchValidationResult.Rejected(
                    code = if (isPaymentScheme) ErrorCodes.ERR_BLACKLISTED_PACKAGE else ErrorCodes.ERR_INVALID_PARAMS,
                    message = "深链 URI scheme '$scheme' 被安全策略禁止",
                )
            }
            val lowerUri = uriRaw.lowercase(Locale.US)
            if (SENSITIVE_URI_SUBSTRINGS.any { lowerUri.contains(it) }) {
                return LaunchValidationResult.Rejected(
                    code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                    message = "目标深链 URI 命中支付/账号安全熔断规则，拒绝启动",
                )
            }
            uriScheme = scheme
            uriHost = extractHostSafely(match.groupValues[2])
        }

        // 包名与显式 Activity 黑名单 / 敏感页护栏（保持既有口径不变）
        if (packageName != null) {
            if (OperationSafetyGuard.isPackageBlocked(packageName)) {
                return LaunchValidationResult.Rejected(
                    code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    message = "目标应用命中本地安全黑名单，拒绝启动: $packageName",
                )
            }
            if (resolvedActivity != null) {
                when (val guard = SecurityBlacklist.evaluateWindow(packageName, resolvedActivity)) {
                    is WindowGuardResult.Blocked -> {
                        return LaunchValidationResult.Rejected(code = guard.code, message = guard.reason)
                    }
                    WindowGuardResult.Allowed -> Unit
                }
            }
        }

        // extras 校验：仅字符串键值、上限 20 条、严禁密码/验证码类键名
        val extras = LinkedHashMap<String, String>()
        val extrasElem = params["extras"]
        if (extrasElem != null && extrasElem !is JsonNull) {
            val extrasObj = extrasElem as? JsonObject
                ?: return LaunchValidationResult.Rejected(ErrorCodes.ERR_INVALID_PARAMS, "extras 必须为字符串键值 JSON 对象")
            if (extrasObj.size > MAX_EXTRAS_COUNT) {
                return LaunchValidationResult.Rejected(
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "extras 键值对数量不能超过 $MAX_EXTRAS_COUNT 个",
                )
            }
            for ((k, v) in extrasObj) {
                val key = k.trim()
                if (key.isEmpty() || key.length > MAX_EXTRA_KEY_LENGTH || key.any(Char::isISOControl)) {
                    return LaunchValidationResult.Rejected(ErrorCodes.ERR_INVALID_PARAMS, "extras 键名长度超限或含非法字符")
                }
                if (isForbiddenExtraKey(key)) {
                    return LaunchValidationResult.Rejected(
                        code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                        message = "extras 禁止传入密码/验证码/凭证类敏感键名：$key",
                    )
                }
                val prim = v as? JsonPrimitive
                if (prim == null || !prim.isString) {
                    return LaunchValidationResult.Rejected(
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "extras['$key'] 必须为字符串值",
                    )
                }
                if (prim.content.length > MAX_EXTRA_VALUE_LENGTH) {
                    return LaunchValidationResult.Rejected(
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "extras['$key'] 字符串长度不能超过 $MAX_EXTRA_VALUE_LENGTH",
                    )
                }
                extras[key] = prim.content
            }
        }

        return LaunchValidationResult.Valid(
            ValidatedLaunchRequest(
                packageName = packageName,
                activityName = resolvedActivity,
                uri = uriRaw,
                uriScheme = uriScheme,
                uriHost = uriHost,
                extras = extras,
            ),
        )
    }

    fun evaluateResolvedTarget(
        resolvedPackage: String?,
        resolvedActivity: String?,
    ): WindowGuardResult {
        val pkg = resolvedPackage?.trim().orEmpty()
        if (pkg.isEmpty()) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                reason = "未解析到可启动的目标应用",
            )
        }
        if (OperationSafetyGuard.isPackageBlocked(pkg)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "解析后的目标应用命中本地安全黑名单，拒绝启动: $pkg",
            )
        }
        return SecurityBlacklist.evaluateWindow(pkg, resolvedActivity)
    }

    private fun parseOptionalString(params: JsonObject, key: String): String? {
        val elem = params[key] ?: return null
        if (elem is JsonNull) return null
        val prim = elem as? JsonPrimitive ?: return ""
        if (!prim.isString) return ""
        return prim.content.trim()
    }

    private fun extractHostSafely(ssp: String): String? {
        if (!ssp.startsWith("//")) return null
        val afterSlashes = ssp.substring(2)
        val authority = afterSlashes.substringBefore('/').substringBefore('?').substringBefore('#')
        val hostPort = authority.substringAfter('@')
        return hostPort.substringBefore(':').trim().takeIf { it.isNotEmpty() }?.take(128)
    }
}
