package io.github.wonceylan.wishghost.guard

import android.content.Context
import android.content.SharedPreferences

sealed class LowRiskWhitelistMutationResult {
    data class Updated(val whitelist: Set<String>) : LowRiskWhitelistMutationResult()
    data class Rejected(val reason: String) : LowRiskWhitelistMutationResult()
}

/**
 * 敏感词本地确认低风险应用白名单仓储接口（便于 JVM 单测与 SharedPreferences 持久化解耦）。
 */
interface LowRiskWhitelistRepository {
    fun getWhitelist(): Set<String>
    fun addPackage(packageName: String): LowRiskWhitelistMutationResult
    fun removePackage(packageName: String): LowRiskWhitelistMutationResult
    fun setWhitelist(packages: Collection<String>): LowRiskWhitelistMutationResult
    fun resetToDefault(): Set<String>
}

/**
 * 低风险应用免弹窗白名单策略（方案一）：
 *
 * 1. 默认包含 Gemini（com.google.android.googlequicksearchbox）、计算器、便签常见包名
 *    （当前开发机未连接 ADB 实机，按目标机 realme/OPPO ColorOS 及 Google/AOSP 常见包名预置）；
 * 2. 安全黑名单（银行/钱包/支付/密码管理器/系统安全设置/执行器自身）拥有绝对最高优先级：
 *    黑名单包禁止加入白名单，且即使因历史数据或外部误配混入白名单集合，判定时仍强制拒绝；
 * 3. 白名单仅豁免 Tier 2 敏感词本地弹窗（如 Gemini 发送按钮），绝不覆盖 Tier 3 硬拒绝
 *    （付款/银行/钱包/密码/验证码/账号安全）。
 */
object LowRiskConfirmWhitelistPolicy {

    const val GEMINI_PACKAGE_NAME = "com.google.android.googlequicksearchbox"

    // 计算器常见包名（ColorOS/OPPO/OnePlus + Google/AOSP，未连实机 ADB 时按常见包名预置）
    const val COLOROS_CALCULATOR_PACKAGE = "com.coloros.calculator"
    const val ONEPLUS_CALCULATOR_PACKAGE = "com.oneplus.calculator"
    const val GOOGLE_CALCULATOR_PACKAGE = "com.google.android.calculator"
    const val AOSP_CALCULATOR_PACKAGE = "com.android.calculator2"

    // 便签常见包名（ColorOS/OPPO + Google Keep，未连实机 ADB 时按常见包名预置）
    const val COLOROS_NOTES_PACKAGE = "com.coloros.note"
    const val OPLUS_NOTES_PACKAGE = "com.oplus.notes"
    const val GOOGLE_KEEP_PACKAGE = "com.google.android.keep"

    val DEFAULT_WHITELIST_PACKAGES: Set<String> = linkedSetOf(
        GEMINI_PACKAGE_NAME,
        COLOROS_CALCULATOR_PACKAGE,
        ONEPLUS_CALCULATOR_PACKAGE,
        GOOGLE_CALCULATOR_PACKAGE,
        AOSP_CALCULATOR_PACKAGE,
        COLOROS_NOTES_PACKAGE,
        OPLUS_NOTES_PACKAGE,
        GOOGLE_KEEP_PACKAGE,
    )

    val DEFAULT_PACKAGE_LABELS: Map<String, String> = mapOf(
        GEMINI_PACKAGE_NAME to "Gemini / Google（默认）",
        COLOROS_CALCULATOR_PACKAGE to "ColorOS 计算器（常见默认）",
        ONEPLUS_CALCULATOR_PACKAGE to "OnePlus 计算器（常见默认）",
        GOOGLE_CALCULATOR_PACKAGE to "Google 计算器（常见默认）",
        AOSP_CALCULATOR_PACKAGE to "AOSP 计算器（常见默认）",
        COLOROS_NOTES_PACKAGE to "ColorOS 便签（常见默认）",
        OPLUS_NOTES_PACKAGE to "OPPO/realme 便签（常见默认）",
        GOOGLE_KEEP_PACKAGE to "Google Keep 便签（常见默认）",
    )

    private val PACKAGE_NAME_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    fun isValidPackageName(packageName: String?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || pkg.length > 256) return false
        return PACKAGE_NAME_REGEX.matches(pkg)
    }

    /**
     * 黑名单包（含执行器自身）及系统设置/权限/安装器/拨号器永久禁止免弹窗。
     */
    fun isPermanentlyBlocked(packageName: String?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) return true
        return SecurityBlacklist.isSelfPackage(pkg) ||
            SecurityBlacklist.isPackageBlacklisted(pkg) ||
            BoundaryPolicy.isNeverWhitelistPackage(pkg)
    }

    /**
     * 清洗白名单：移除非法包名及所有命中安全黑名单的包名。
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
     * 判断包名是否命中低风险免弹窗白名单：
     * - 非法/空包名 -> false
     * - 命中黑名单/自身 -> 强制 false（即使误入白名单集合也绝不放行）
     * - 命中清洗后的白名单 -> true
     */
    fun isWhitelisted(
        packageName: String?,
        whitelist: Collection<String>,
    ): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (!isValidPackageName(pkg)) return false
        if (isPermanentlyBlocked(pkg)) return false
        val normalized = pkg.lowercase()
        return whitelist.any { candidate ->
            val cleaned = candidate.trim()
            cleaned.equals(normalized, ignoreCase = true) && !isPermanentlyBlocked(cleaned)
        }
    }
}

/**
 * 内存版低风险白名单存储器（适用于 JVM 单元测试）。
 */
class InMemoryLowRiskWhitelistStore(
    initialPackages: Collection<String> = LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES,
) : LowRiskWhitelistRepository {

    private val lock = Any()
    private val packages = LinkedHashSet<String>(LowRiskConfirmWhitelistPolicy.sanitizeWhitelist(initialPackages))

    override fun getWhitelist(): Set<String> = synchronized(lock) {
        LinkedHashSet(packages)
    }

    override fun addPackage(packageName: String): LowRiskWhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        if (!LowRiskConfirmWhitelistPolicy.isValidPackageName(pkg)) {
            return LowRiskWhitelistMutationResult.Rejected("包名格式非法：$pkg")
        }
        if (LowRiskConfirmWhitelistPolicy.isPermanentlyBlocked(pkg)) {
            return LowRiskWhitelistMutationResult.Rejected("该包名命中安全黑名单（银行/钱包/支付/密码管理器/系统安全），禁止加入低风险白名单")
        }
        packages.add(pkg)
        LowRiskWhitelistMutationResult.Updated(LinkedHashSet(packages))
    }

    override fun removePackage(packageName: String): LowRiskWhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        packages.removeIf { it.equals(pkg, ignoreCase = true) }
        LowRiskWhitelistMutationResult.Updated(LinkedHashSet(packages))
    }

    override fun setWhitelist(packages: Collection<String>): LowRiskWhitelistMutationResult = synchronized(lock) {
        val sanitized = LowRiskConfirmWhitelistPolicy.sanitizeWhitelist(packages)
        this.packages.clear()
        this.packages.addAll(sanitized)
        LowRiskWhitelistMutationResult.Updated(LinkedHashSet(this.packages))
    }

    override fun resetToDefault(): Set<String> = synchronized(lock) {
        packages.clear()
        packages.addAll(LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES)
        LinkedHashSet(packages)
    }
}

/**
 * 基于 SharedPreferences 的低风险免弹窗白名单持久化存储器。
 */
class SharedPrefsLowRiskWhitelistStore(
    context: Context,
) : LowRiskWhitelistRepository {

    private val lock = Any()
    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun getWhitelist(): Set<String> = synchronized(lock) {
        if (!prefs.contains(KEY_WHITELIST_PACKAGES)) {
            return LinkedHashSet(LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES)
        }
        val stored = prefs.getStringSet(KEY_WHITELIST_PACKAGES, emptySet()).orEmpty()
        LowRiskConfirmWhitelistPolicy.sanitizeWhitelist(stored)
    }

    override fun addPackage(packageName: String): LowRiskWhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        if (!LowRiskConfirmWhitelistPolicy.isValidPackageName(pkg)) {
            return LowRiskWhitelistMutationResult.Rejected("包名格式非法，请输入如 com.example.app 格式的包名")
        }
        if (LowRiskConfirmWhitelistPolicy.isPermanentlyBlocked(pkg)) {
            return LowRiskWhitelistMutationResult.Rejected("该包名命中安全黑名单（银行/钱包/支付/密码管理器/系统安全），禁止加入低风险白名单")
        }
        val next = LinkedHashSet(getWhitelist())
        next.add(pkg)
        prefs.edit().putStringSet(KEY_WHITELIST_PACKAGES, LinkedHashSet(next)).apply()
        LowRiskWhitelistMutationResult.Updated(next)
    }

    override fun removePackage(packageName: String): LowRiskWhitelistMutationResult = synchronized(lock) {
        val pkg = packageName.trim()
        val next = LinkedHashSet(getWhitelist())
        next.removeIf { it.equals(pkg, ignoreCase = true) }
        prefs.edit().putStringSet(KEY_WHITELIST_PACKAGES, LinkedHashSet(next)).apply()
        LowRiskWhitelistMutationResult.Updated(next)
    }

    override fun setWhitelist(packages: Collection<String>): LowRiskWhitelistMutationResult = synchronized(lock) {
        val next = LinkedHashSet(LowRiskConfirmWhitelistPolicy.sanitizeWhitelist(packages))
        prefs.edit().putStringSet(KEY_WHITELIST_PACKAGES, LinkedHashSet(next)).apply()
        LowRiskWhitelistMutationResult.Updated(next)
    }

    override fun resetToDefault(): Set<String> = synchronized(lock) {
        val defaults = LinkedHashSet(LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES)
        prefs.edit().putStringSet(KEY_WHITELIST_PACKAGES, LinkedHashSet(defaults)).apply()
        defaults
    }

    companion object {
        private const val PREFS_NAME = "muse_executor_low_risk_whitelist_prefs"
        private const val KEY_WHITELIST_PACKAGES = "low_risk_confirm_whitelist_v1"
    }
}
