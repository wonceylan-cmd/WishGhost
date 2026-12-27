package io.github.wonceylan.wishghost.dhizuku

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.BoundaryPolicy
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Locale

data class AppTargetMetadata(
    val packageName: String,
    val appLabel: String? = null,
    val isSystem: Boolean = false,
    val isPersistent: Boolean = false,
    val uid: Int = -1,
)

interface AppTargetInspector {
    fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata?
}

interface DhizukuAppActionExecutor {
    fun executeDhizukuAppAction(action: String, params: JsonObject): ActionExecutionOutcome
}

/**
 * 冻结/解冻/隐藏/取消隐藏应用本地安全护栏（纯 Kotlin，JVM 单测可直接验证）：
 * 1. 永远拒绝冻结/隐藏 WishGhost 自身、Dhizuku、Shizuku；
 * 2. 永远拒绝系统关键应用（核心系统包名、设置/权限/安装器/拨号、持久化系统进程、SYSTEM_UID/PHONE_UID）；
 * 3. 永远拒绝付款/银行/钱包/密码/验证码/账号安全类应用（沿用 SecurityBlacklist 与 OperationSafetyGuard）。
 */
object AppManagementGuard {

    val protectedControllerPackages: Set<String> = setOf(
        SecurityBlacklist.SELF_PACKAGE,
        DhizukuManager.DHIZUKU_MANAGER_PACKAGE,
        "moe.shizuku.privileged.api",
    )

    val criticalSystemPackages: Set<String> = buildSet {
        add("android")
        add("com.android.systemui")
        add("com.android.phone")
        add("com.android.shell")
        add("com.android.keyguard")
        add("com.android.se")
        add("com.android.nfc")
        add("com.android.bluetooth")
        add("com.android.networkstack")
        add("com.android.systemconfig")
        add("com.android.wallpapercropper")
        add("com.android.companiondevicemanager")
        add("com.android.externalstorage")
        add("com.android.documentsui")
        add("com.android.webview")
        add("com.google.android.webview")
        add("com.android.inputmethod.latin")
        add("com.oppo.launcher")
        add("com.android.launcher")
        add("com.android.launcher3")
        addAll(BoundaryPolicy.settingsPackages)
        addAll(BoundaryPolicy.permissionControllerPackages)
        addAll(BoundaryPolicy.packageInstallerPackages)
        addAll(BoundaryPolicy.dialerPackages)
    }.map { it.lowercase(Locale.US) }.toSet()

    val criticalSystemPackagePrefixes: List<String> = listOf(
        "com.android.providers.",
        "com.android.server.",
        "com.android.internal.",
        "com.android.inputmethod.",
        "com.oplus.safecenter",
        "com.coloros.safecenter",
    )

    private val sensitivePackageTokens: List<String> = listOf(
        "bank",
        "wallet",
        "alipay",
        "unionpay",
        "wxpay",
        "tenpay",
        "authenticator",
        "keepass",
        "bitwarden",
        "1password",
        "onepassword",
        "lastpass",
        "dashlane",
        "nordpass",
        "protonpass",
        "keychain",
        "credential",
        "password",
        "passwd",
        "passcode",
    )

    fun evaluateTarget(
        action: String,
        target: AppTargetMetadata,
    ): WindowGuardResult {
        val pkg = target.packageName.trim()
        val lowerPkg = pkg.lowercase(Locale.US)

        if (SecurityBlacklist.isSelfPackage(pkg) || lowerPkg in protectedControllerPackages) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "禁止对 WishGhost 自身或特权桥接组件执行 $action：$pkg",
            )
        }

        if (SecurityBlacklist.isPackageBlacklisted(pkg) ||
            OperationSafetyGuard.containsSensitiveNodeKeyword(pkg) ||
            OperationSafetyGuard.containsSensitiveNodeKeyword(target.appLabel) ||
            containsSensitivePackageToken(lowerPkg)
        ) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "目标应用属于付款/银行/钱包/密码/验证码/安全敏感类应用，拒绝执行 $action：$pkg",
            )
        }

        if (lowerPkg in criticalSystemPackages ||
            criticalSystemPackagePrefixes.any { lowerPkg.startsWith(it) } ||
            target.isPersistent ||
            target.uid == 1000 ||
            target.uid == 1001
        ) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "目标应用属于系统关键应用，拒绝执行 $action：$pkg",
            )
        }

        return WindowGuardResult.Allowed
    }

    /**
     * 卸载应用专项硬拒绝护栏（app.uninstall）：
     * 在通用护栏基础上进一步硬拒绝全部系统应用（FLAG_SYSTEM / FLAG_UPDATED_SYSTEM_APP）
     * 与 BoundaryPolicy.protectedUninstallKeywords 命中的受保护应用，统一返回 ERR_UNINSTALL_PROTECTED_BLOCKED。
     */
    fun evaluateUninstallTarget(target: AppTargetMetadata): WindowGuardResult {
        val pkg = target.packageName.trim()
        val lowerPkg = pkg.lowercase(Locale.US)
        val lowerLabel = target.appLabel?.trim()?.lowercase(Locale.US).orEmpty()

        if (SecurityBlacklist.isSelfPackage(pkg) || lowerPkg in protectedControllerPackages) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
                reason = "严禁卸载 WishGhost 自身或特权桥接组件：$pkg",
            )
        }

        val protectedHit = BoundaryPolicy.protectedUninstallKeywords.firstOrNull { kw ->
            val lowerKw = kw.lowercase(Locale.US)
            lowerPkg.contains(lowerKw) || (lowerLabel.isNotEmpty() && lowerLabel.contains(lowerKw))
        }
        if (protectedHit != null) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
                reason = "目标应用命中受保护应用卸载硬拒绝规则（$protectedHit）：$pkg",
            )
        }

        if (target.isSystem ||
            target.isPersistent ||
            target.uid == 1000 ||
            target.uid == 1001 ||
            lowerPkg in criticalSystemPackages ||
            criticalSystemPackagePrefixes.any { lowerPkg.startsWith(it) }
        ) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
                reason = "严禁卸载系统应用或核心系统组件：$pkg",
            )
        }

        return when (val base = evaluateTarget("app.uninstall", target)) {
            is WindowGuardResult.Blocked -> WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
                reason = base.reason,
            )
            WindowGuardResult.Allowed -> WindowGuardResult.Allowed
        }
    }

    private fun containsSensitivePackageToken(lowerPkg: String): Boolean {
        val segments = lowerPkg.split('.', '_', '-')
        return sensitivePackageTokens.any { token ->
            segments.any { seg -> seg == token || seg.contains(token) }
        }
    }
}

class AndroidAppTargetInspector(
    context: Context,
) : AppTargetInspector {

    private val appContext = context.applicationContext

    override fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata? {
        val pm = appContext.packageManager
        val flagsLong = if (includeUninstalled) {
            (PackageManager.MATCH_UNINSTALLED_PACKAGES or PackageManager.MATCH_DISABLED_COMPONENTS).toLong()
        } else {
            PackageManager.MATCH_DISABLED_COMPONENTS.toLong()
        }
        val appInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(flagsLong))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, flagsLong.toInt())
            }
        }.getOrNull() ?: return null

        val label = runCatching { pm.getApplicationLabel(appInfo)?.toString() }.getOrNull()
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val isPersistent = (appInfo.flags and ApplicationInfo.FLAG_PERSISTENT) != 0
        val appUid = appInfo.uid % 100_000

        return AppTargetMetadata(
            packageName = packageName,
            appLabel = label,
            isSystem = isSystem,
            isPersistent = isPersistent,
            uid = if (appUid == Process.SYSTEM_UID || appUid == Process.PHONE_UID) appUid else appInfo.uid,
        )
    }
}

/**
 * Dhizuku 应用管理动作处理器：app.freeze / app.unfreeze / app.hide / app.unhide。
 */
class DhizukuAppActionHandlers(
    private val policyOps: DhizukuDevicePolicyOperations = LazyDhizukuManagerOperations,
    private val targetInspector: AppTargetInspector? = null,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
) : DhizukuAppActionExecutor {

    override fun executeDhizukuAppAction(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        if (action !in SUPPORTED_ACTIONS) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的 Dhizuku 应用管理动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }

        val packageName = parsePackageName(params)
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$action 缺少有效的 package_name 参数",
                auditSummary = "$action 参数非法：package_name",
            )

        val isUnhide = action == ACTION_APP_UNHIDE
        val inspectedMeta = targetInspector?.inspect(packageName, includeUninstalled = isUnhide || action == ACTION_APP_UNFREEZE)
        if (targetInspector != null && inspectedMeta == null && !isUnhide) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                message = "未找到目标应用: $packageName",
                auditSummary = "$action 失败：未找到应用 $packageName",
            )
        }

        val effectiveMeta = inspectedMeta ?: AppTargetMetadata(packageName = packageName)
        when (val guard = AppManagementGuard.evaluateTarget(action, effectiveMeta)) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    auditSummary = "$action 安全护栏拒绝：pkg=$packageName (${guard.code})",
                )
            }
            is WindowGuardResult.Allowed -> Unit
        }

        val dhizukuStatus = policyOps.currentStatus()
        DhizukuStatusResolver.checkExecutionPrecondition(dhizukuStatus, action)?.let { failure ->
            return ActionExecutionOutcome(
                ok = false,
                code = failure.code,
                message = failure.message,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("dhizuku_status", failure.status.wireValue)
                },
                auditSummary = "$action 不可用：pkg=$packageName, dhizuku_status=${failure.status.wireValue}",
            )
        }

        val opResult = when (action) {
            ACTION_APP_FREEZE -> policyOps.setPackageSuspended(packageName, true)
            ACTION_APP_UNFREEZE -> policyOps.setPackageSuspended(packageName, false)
            ACTION_APP_HIDE -> policyOps.setPackageHidden(packageName, true)
            ACTION_APP_UNHIDE -> policyOps.setPackageHidden(packageName, false)
            else -> return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的动作: $action",
            )
        }

        return when (opResult) {
            is DhizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = opResult.code,
                message = opResult.message,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("dhizuku_status", opResult.status.wireValue)
                },
                auditSummary = "$action 失败：pkg=$packageName, code=${opResult.code}, msg=${opResult.message}",
            )
            is DhizukuOperationResult.Success -> {
                val stateField = when (action) {
                    ACTION_APP_FREEZE -> "suspended" to true
                    ACTION_APP_UNFREEZE -> "suspended" to false
                    ACTION_APP_HIDE -> "hidden" to true
                    else -> "hidden" to false
                }
                val data = buildJsonObject {
                    put("package_name", packageName)
                    put(stateField.first, stateField.second)
                    put("channel", "dhizuku")
                }
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = data,
                    auditSummary = "$action 成功：pkg=$packageName, ${stateField.first}=${stateField.second}, channel=dhizuku",
                )
            }
        }
    }

    private fun parsePackageName(params: JsonObject): String? {
        val prim = params["package_name"] as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        val cleaned = prim.content.trim()
        if (cleaned.isEmpty() || cleaned.length > MAX_PACKAGE_NAME_LENGTH || cleaned.any { it.isWhitespace() || it.isISOControl() }) {
            return null
        }
        return if (cleaned == "android" || PACKAGE_PATTERN.matches(cleaned)) cleaned else null
    }

    private object LazyDhizukuManagerOperations : DhizukuDevicePolicyOperations {
        override fun currentStatus(): DhizukuStatus = DhizukuManager.currentStatus()

        override fun setPackageSuspended(packageName: String, suspended: Boolean): DhizukuOperationResult<Unit> =
            DhizukuManager.setPackageSuspended(packageName, suspended)

        override fun setPackageHidden(packageName: String, hidden: Boolean): DhizukuOperationResult<Unit> =
            DhizukuManager.setPackageHidden(packageName, hidden)

        override fun setUninstallBlocked(packageName: String, blocked: Boolean): DhizukuOperationResult<Boolean> =
            DhizukuManager.setUninstallBlocked(packageName, blocked)

        override fun isUninstallBlocked(packageName: String): DhizukuOperationResult<Boolean> =
            DhizukuManager.isUninstallBlocked(packageName)
    }

    companion object {
        const val ACTION_APP_FREEZE = "app.freeze"
        const val ACTION_APP_UNFREEZE = "app.unfreeze"
        const val ACTION_APP_HIDE = "app.hide"
        const val ACTION_APP_UNHIDE = "app.unhide"

        val SUPPORTED_ACTIONS: Set<String> = setOf(
            ACTION_APP_FREEZE,
            ACTION_APP_UNFREEZE,
            ACTION_APP_HIDE,
            ACTION_APP_UNHIDE,
        )

        private const val MAX_PACKAGE_NAME_LENGTH = 256
        private val PACKAGE_PATTERN = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")

        fun createAndroid(
            context: Context,
            isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
        ): DhizukuAppActionHandlers {
            val appCtx = context.applicationContext
            return DhizukuAppActionHandlers(
                policyOps = DhizukuManager,
                targetInspector = AndroidAppTargetInspector(appCtx),
                isPausedProvider = isPausedProvider,
            )
        }
    }
}
