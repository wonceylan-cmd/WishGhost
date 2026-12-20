package io.github.wonceylan.wishghost.service

import android.content.ComponentName
import android.content.Context
import android.content.SharedPreferences
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * 通知监听服务三态状态（用于本地 UI 展示与 device.status.notificationListener 上报）。
 */
enum class NotificationListenerStatus(
    val wireValue: String,
    val displayNameZh: String,
) {
    CONNECTED("connected", "已授权（服务已绑定）"),
    AUTHORIZED_UNBOUND("authorized_unbound", "已授权（等待系统绑定）"),
    UNAUTHORIZED("unauthorized", "未授权"),
}

data class NotificationListenerStatusSnapshot(
    val authorized: Boolean,
    val connected: Boolean,
    val status: NotificationListenerStatus,
    val whitelistCount: Int,
) {
    fun toJsonObject(): JsonObject = buildJsonObject {
        put("authorized", authorized)
        put("connected", connected)
        put("status", status.wireValue)
        put("whitelistCount", whitelistCount)
    }
}

sealed class NotificationFilterDecision {
    data class Allow(val packageName: String) : NotificationFilterDecision()
    data object DropInvalid : NotificationFilterDecision()
    data object DropBlacklisted : NotificationFilterDecision()
    data object DropNotWhitelisted : NotificationFilterDecision()
}

sealed class WhitelistMutationResult {
    data class Updated(val whitelist: Set<String>) : WhitelistMutationResult()
    data class Rejected(val reason: String) : WhitelistMutationResult()
}

data class SanitizedFieldResult(
    val text: String,
    val redactedCount: Int,
    val truncated: Boolean,
)

/**
 * 通知白名单仓储接口（便于 JVM 单元测试与 Android SharedPreferences 持久化解耦）。
 */
interface NotificationWhitelistRepository {
    fun getWhitelist(): Set<String>
    fun addPackage(packageName: String): WhitelistMutationResult
    fun removePackage(packageName: String): WhitelistMutationResult
    fun setWhitelist(packages: Collection<String>): WhitelistMutationResult
    fun resetToDefault(): Set<String>
}

/**
 * 通知监听白名单与黑名单强制过滤策略：
 * - 黑名单包（银行/钱包/支付/密码管理器/系统安全设置/执行器自身）拥有绝对优先级，即使误入白名单也永久拒绝；
 * - 仅允许白名单内应用包名通过（默认包含 Gemini 实际包名 com.google.android.googlequicksearchbox 与豆包 com.larus.doubaom）；
 * - 非白名单包直接丢弃，不记录不上传。
 */
object NotificationFilterPolicy {

    const val GEMINI_PACKAGE_NAME = "com.google.android.googlequicksearchbox"
    const val DOUBAO_PACKAGE_NAME = "com.larus.doubaom"

    val DEFAULT_WHITELIST_PACKAGES: Set<String> = linkedSetOf(
        GEMINI_PACKAGE_NAME,
        DOUBAO_PACKAGE_NAME,
    )

    private val PACKAGE_NAME_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    fun isValidPackageName(packageName: String?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || pkg.length > 256) return false
        return PACKAGE_NAME_REGEX.matches(pkg)
    }

    fun isPermanentlyBlocked(packageName: String?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) return true
        return SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)
    }

    /**
     * 规范化并清洗白名单集合：移除非法包名及所有命中安全黑名单的包名。
     */
    fun sanitizeWhitelist(rawPackages: Collection<String>): Set<String> {
        val out = LinkedHashSet<String>()
        for (raw in rawPackages) {
            val pkg = raw.trim()
            if (!isValidPackageName(pkg)) continue
            if (isPermanentlyBlocked(pkg)) continue
            out.add(pkg)
        }
        return out
    }

    /**
     * 对通知来源包名执行严格准入评估：
     * 1. 空或非法包名 -> DropInvalid
     * 2. 黑名单/执行器自身 -> DropBlacklisted（即使误入 whitelist 也坚决拒绝）
     * 3. 未命中清洗后的白名单 -> DropNotWhitelisted
     * 4. 命中白名单 -> Allow
     */
    fun evaluatePackage(
        packageName: String?,
        whitelist: Collection<String>,
    ): NotificationFilterDecision {
        val pkg = packageName?.trim().orEmpty()
        if (!isValidPackageName(pkg)) {
            return NotificationFilterDecision.DropInvalid
        }
        if (isPermanentlyBlocked(pkg)) {
            return NotificationFilterDecision.DropBlacklisted
        }
        val normalizedPkg = pkg.lowercase()
        val allowed = whitelist.any { candidate ->
            val cleaned = candidate.trim()
            cleaned.equals(normalizedPkg, ignoreCase = true) && !isPermanentlyBlocked(cleaned)
        }
        return if (allowed) {
            NotificationFilterDecision.Allow(pkg)
        } else {
            NotificationFilterDecision.DropNotWhitelisted
        }
    }
}

/**
 * 通知文本本地脱敏与截断器：
 * - 先脱敏、后截断，避免截断恰好切开敏感数字串导致局部明文泄露；
 * - 复用 SensitiveDataRedactor，并增强通知场景的密码/口令/PIN、银行卡号（15~19位含分隔符）、
 *   Google G-XXXXXX 验证码、独立 4~8 位数字验证码及 code/代码 后置数字串打码。
 */
object NotificationSanitizer {

    const val DEFAULT_MAX_TITLE_LENGTH = 120
    const val DEFAULT_MAX_TEXT_LENGTH = 300
    private const val MAX_RAW_INPUT_LENGTH = 4_096
    private const val ELLIPSIS = "..."

    private val whitespaceRegex = Regex("""[\r\n\t\u000B\u000C]+""")
    private val multiSpaceRegex = Regex(""" {2,}""")

    // 密码 / 口令 / PIN 后置敏感值（如 “密码：Abc12345”、“password: secret99”、“PIN=4321”）
    private val passwordAfterKeywordRegex = Regex(
        pattern = """(?i)((?:登录|交易|支付|临时|初始|账户|账号|开机|解锁|取款|查询|服务|动态)?(?:密码|口令)|password|passwd|pwd|passcode|pin(?:\s*code)?)(\s*(?:为|是|:|：|#|=|is|are)?\s*)(?!\[REDACTED])([A-Za-z0-9!@#$%^&*._-]{4,32})(?![A-Za-z0-9!@#$%^&*._-])"""
    )

    // Google 等常见带前缀验证码（如 G-482910）
    private val prefixedOtpRegex = Regex(
        pattern = """(?<![A-Za-z0-9])G-\d{6}(?!\d)"""
    )

    // 通用 code/代码 后置 4~8 位数字（如 “code: 482910”、“代码 654321”）
    private val genericCodeDigitsRegex = Regex(
        pattern = """(?i)(代码|code)(\s*(?:为|是|:|：|#|=|is)?\s*)(\d{4,8})(?!\d)"""
    )

    // 银行卡号或长敏感数字串（15~19 位数字，允许空格或短横线分隔，覆盖 Amex/Visa/MC/银联）
    private val extendedCardDigitsRegex = Regex(
        pattern = """(?<!\d)(?:\d[ -]?){14,18}\d(?!\d)"""
    )

    // 整段纯数字 4~8 位（独立验证码通知）
    private val standaloneDigitsRegex = Regex("""^\d{4,8}$""")

    fun sanitizeField(
        raw: String?,
        maxLength: Int,
    ): SanitizedFieldResult {
        if (raw.isNullOrBlank() || maxLength <= 0) {
            return SanitizedFieldResult(text = "", redactedCount = 0, truncated = false)
        }

        val normalizedInput = normalizeWhitespace(raw)
        if (normalizedInput.isEmpty()) {
            return SanitizedFieldResult(text = "", redactedCount = 0, truncated = false)
        }

        val boundedRaw = if (normalizedInput.length > MAX_RAW_INPUT_LENGTH) {
            normalizedInput.substring(0, MAX_RAW_INPUT_LENGTH)
        } else {
            normalizedInput
        }
        val wasPreBounded = normalizedInput.length > MAX_RAW_INPUT_LENGTH

        val redacted = redactNotificationText(boundedRaw)
        val redactedText = redacted.text.orEmpty()

        val truncatedText: String
        val truncated: Boolean
        if (redactedText.length > maxLength) {
            truncatedText = truncateSafely(redactedText, maxLength)
            truncated = true
        } else {
            truncatedText = redactedText
            truncated = wasPreBounded
        }

        return SanitizedFieldResult(
            text = truncatedText,
            redactedCount = redacted.redactedCount,
            truncated = truncated,
        )
    }

    fun redactNotificationText(input: String): io.github.wonceylan.wishghost.guard.RedactionResult {
        val base = SensitiveDataRedactor.redactText(input)
        var result = base.text.orEmpty()
        var count = base.redactedCount

        if (standaloneDigitsRegex.matches(result.trim())) {
            return io.github.wonceylan.wishghost.guard.RedactionResult(
                text = SensitiveDataRedactor.REDACTED_PLACEHOLDER,
                redactedCount = count + 1,
            )
        }

        result = prefixedOtpRegex.replace(result) {
            count++
            SensitiveDataRedactor.REDACTED_PLACEHOLDER
        }

        result = passwordAfterKeywordRegex.replace(result) { match ->
            count++
            "${match.groupValues[1]}${match.groupValues[2]}${SensitiveDataRedactor.REDACTED_PLACEHOLDER}"
        }

        result = genericCodeDigitsRegex.replace(result) { match ->
            count++
            "${match.groupValues[1]}${match.groupValues[2]}${SensitiveDataRedactor.REDACTED_PLACEHOLDER}"
        }

        result = extendedCardDigitsRegex.replace(result) { match ->
            val digitsOnly = match.value.filter { it.isDigit() }
            if (digitsOnly.length in 15..19) {
                count++
                SensitiveDataRedactor.REDACTED_PLACEHOLDER
            } else {
                match.value
            }
        }

        return io.github.wonceylan.wishghost.guard.RedactionResult(
            text = result,
            redactedCount = count,
        )
    }

    private fun normalizeWhitespace(input: String): String {
        val singleLine = whitespaceRegex.replace(input, " ")
        return multiSpaceRegex.replace(singleLine, " ").trim()
    }

    private fun truncateSafely(text: String, maxLength: Int): String {
        if (text.length <= maxLength) return text
        if (maxLength <= ELLIPSIS.length) {
            return text.substring(0, maxLength)
        }
        var cut = maxLength - ELLIPSIS.length
        // 避免把 [REDACTED] 占位符截成半截
        val placeholder = SensitiveDataRedactor.REDACTED_PLACEHOLDER
        val openBracket = text.lastIndexOf('[', startIndex = (cut - 1).coerceAtLeast(0))
        if (openBracket >= 0 && openBracket < cut) {
            val endOfPlaceholder = openBracket + placeholder.length
            if (endOfPlaceholder > cut && text.regionMatches(openBracket, placeholder, 0, placeholder.length)) {
                cut = openBracket
            }
        }
        val prefix = text.substring(0, cut).trimEnd()
        return if (prefix.length + ELLIPSIS.length <= maxLength) {
            prefix + ELLIPSIS
        } else {
            text.substring(0, maxLength - ELLIPSIS.length) + ELLIPSIS
        }
    }
}

/**
 * 内存版白名单存储器（适用于 JVM 单元测试）。
 */
class InMemoryNotificationWhitelistStore(
    initialPackages: Collection<String> = NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES,
) : NotificationWhitelistRepository {

    private val lock = Any()
    private val packages = LinkedHashSet<String>(NotificationFilterPolicy.sanitizeWhitelist(initialPackages))

    override fun getWhitelist(): Set<String> = synchronized(lock) {
        LinkedHashSet(packages)
    }

    override fun addPackage(packageName: String): WhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        if (!NotificationFilterPolicy.isValidPackageName(pkg)) {
            return WhitelistMutationResult.Rejected("包名格式非法：$pkg")
        }
        if (NotificationFilterPolicy.isPermanentlyBlocked(pkg)) {
            return WhitelistMutationResult.Rejected("该包名命中安全黑名单（银行/钱包/支付/密码管理器/系统安全），禁止加入通知白名单")
        }
        packages.add(pkg)
        WhitelistMutationResult.Updated(LinkedHashSet(packages))
    }

    override fun removePackage(packageName: String): WhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        packages.removeIf { it.equals(pkg, ignoreCase = true) }
        WhitelistMutationResult.Updated(LinkedHashSet(packages))
    }

    override fun setWhitelist(packages: Collection<String>): WhitelistMutationResult = synchronized(lock) {
        val sanitized = NotificationFilterPolicy.sanitizeWhitelist(packages)
        this.packages.clear()
        this.packages.addAll(sanitized)
        WhitelistMutationResult.Updated(LinkedHashSet(this.packages))
    }

    override fun resetToDefault(): Set<String> = synchronized(lock) {
        packages.clear()
        packages.addAll(NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES)
        LinkedHashSet(packages)
    }
}

/**
 * 基于 SharedPreferences 的通知白名单持久化存储器。
 */
class SharedPrefsNotificationWhitelistStore internal constructor(
    private val prefs: SharedPreferences,
) : NotificationWhitelistRepository {

    constructor(context: Context) : this(
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
    )

    private val lock = Any()

    override fun getWhitelist(): Set<String> = synchronized(lock) {
        if (!prefs.contains(KEY_WHITELIST_PACKAGES)) {
            return LinkedHashSet(NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES)
        }
        ensureVersionMergedLocked()
    }

    override fun addPackage(packageName: String): WhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        if (!NotificationFilterPolicy.isValidPackageName(pkg)) {
            return WhitelistMutationResult.Rejected("包名格式非法，请输入如 com.example.app 格式的包名")
        }
        if (NotificationFilterPolicy.isPermanentlyBlocked(pkg)) {
            return WhitelistMutationResult.Rejected("该包名命中安全黑名单（银行/钱包/支付/密码管理器/系统安全），禁止加入通知白名单")
        }
        val next = LinkedHashSet(getWhitelist())
        next.add(pkg)
        persistWhitelistLocked(next)
        WhitelistMutationResult.Updated(next)
    }

    override fun removePackage(packageName: String): WhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        val next = LinkedHashSet(getWhitelist())
        next.removeIf { it.equals(pkg, ignoreCase = true) }
        persistWhitelistLocked(next)
        WhitelistMutationResult.Updated(next)
    }

    override fun setWhitelist(packages: Collection<String>): WhitelistMutationResult = synchronized(lock) {
        val next = LinkedHashSet(NotificationFilterPolicy.sanitizeWhitelist(packages))
        persistWhitelistLocked(next)
        WhitelistMutationResult.Updated(next)
    }

    override fun resetToDefault(): Set<String> = synchronized(lock) {
        val defaults = LinkedHashSet(NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES)
        persistWhitelistLocked(defaults)
        defaults
    }

    /**
     * 对已落盘的老版本白名单执行版本号增量合并：
     * - 保留老用户已有自定义增删结果；
     * - 仅将 storedVersion 之后新增的默认包名合并进白名单并更新版本号。
     */
    private fun ensureVersionMergedLocked(): Set<String> {
        val stored = prefs.getStringSet(KEY_WHITELIST_PACKAGES, emptySet()).orEmpty()
        val sanitized = LinkedHashSet(NotificationFilterPolicy.sanitizeWhitelist(stored))
        val storedVersion = prefs.getInt(KEY_WHITELIST_DEFAULTS_VERSION, INITIAL_DEFAULTS_VERSION)
        if (storedVersion >= CURRENT_DEFAULTS_VERSION) {
            return sanitized
        }

        val merged = LinkedHashSet(sanitized)
        for (version in (storedVersion + 1)..CURRENT_DEFAULTS_VERSION) {
            val additions = VERSION_DEFAULT_ADDITIONS[version] ?: continue
            merged.addAll(NotificationFilterPolicy.sanitizeWhitelist(additions))
        }
        persistWhitelistLocked(merged)
        return merged
    }

    private fun persistWhitelistLocked(packages: Set<String>) {
        prefs.edit()
            .putStringSet(KEY_WHITELIST_PACKAGES, LinkedHashSet(packages))
            .putInt(KEY_WHITELIST_DEFAULTS_VERSION, CURRENT_DEFAULTS_VERSION)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "muse_executor_notification_prefs"
        private const val KEY_WHITELIST_PACKAGES = "notification_whitelist_v1"
        internal const val KEY_WHITELIST_DEFAULTS_VERSION = "notification_whitelist_defaults_version"
        internal const val INITIAL_DEFAULTS_VERSION = 1
        internal const val CURRENT_DEFAULTS_VERSION = 2

        private val VERSION_DEFAULT_ADDITIONS: Map<Int, Set<String>> = mapOf(
            1 to setOf(NotificationFilterPolicy.GEMINI_PACKAGE_NAME),
            2 to setOf(NotificationFilterPolicy.DOUBAO_PACKAGE_NAME),
        )
    }
}

/**
 * 通知访问权限与运行状态解析工具。
 */
object NotificationListenerStatusHelper {

    private const val ENABLED_NOTIFICATION_LISTENERS = "enabled_notification_listeners"

    fun resolveStatus(
        authorized: Boolean,
        connected: Boolean,
    ): NotificationListenerStatus = when {
        authorized && connected -> NotificationListenerStatus.CONNECTED
        authorized -> NotificationListenerStatus.AUTHORIZED_UNBOUND
        else -> NotificationListenerStatus.UNAUTHORIZED
    }

    fun isComponentEnabledInSetting(
        enabledListenersSetting: String?,
        fullComponent: String,
        shortComponent: String,
    ): Boolean {
        if (enabledListenersSetting.isNullOrBlank()) return false
        return enabledListenersSetting.split(':').any { entry ->
            val trimmed = entry.trim()
            trimmed.equals(fullComponent, ignoreCase = true) ||
                trimmed.equals(shortComponent, ignoreCase = true)
        }
    }

    fun isPermissionGranted(context: Context): Boolean {
        val appContext = context.applicationContext
        val component = ComponentName(appContext, MuseNotificationListenerService::class.java)
        val rawSetting = runCatching {
            Settings.Secure.getString(appContext.contentResolver, ENABLED_NOTIFICATION_LISTENERS)
        }.getOrNull()
        if (isComponentEnabledInSetting(rawSetting, component.flattenToString(), component.flattenToShortString())) {
            return true
        }
        return runCatching {
            NotificationManagerCompat.getEnabledListenerPackages(appContext).contains(appContext.packageName)
        }.getOrDefault(false)
    }

    fun buildStatusSnapshot(
        context: Context,
        whitelistStore: NotificationWhitelistRepository = SharedPrefsNotificationWhitelistStore(context),
    ): NotificationListenerStatusSnapshot {
        val authorized = isPermissionGranted(context)
        val connected = ExecutorRuntimeState.notificationListenerConnected.value
        val status = resolveStatus(authorized = authorized, connected = connected)
        return NotificationListenerStatusSnapshot(
            authorized = authorized,
            connected = connected,
            status = status,
            whitelistCount = whitelistStore.getWhitelist().size,
        )
    }
}
