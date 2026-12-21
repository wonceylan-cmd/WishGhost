package io.github.wonceylan.wishghost.guard

import android.content.Context
import android.content.SharedPreferences

/**
 * 危险权限手动开关五分类（默认全关 = 维持现有四档边界与黑名单拦截行为）。
 *
 * 注意：
 * - 每个枚举项绑定唯一 bit 位，用于热路径无锁位掩码缓存读取；
 * - 开关仅允许用户在 WishGhost 主屏设置页手动切换，严禁暴露任何远端/MCP 拨开关动作；
 * - 执行器自身包名（io.github.wonceylan.wishghost）、紧急号码、受保护应用卸载、未知来源 APK 直装
 *   以及归类拿不准的安全项永不受开关放宽。
 */
enum class DangerousPermissionCategory(
    val wireName: String,
    val displayNameZh: String,
    val prefsKey: String,
    val bit: Int,
) {
    DEVELOPER(
        wireName = "developer",
        displayNameZh = "开发者选项与 SIM 卡管理",
        prefsKey = "switch_developer_v1",
        bit = 1 shl 0,
    ),
    PRIVILEGE(
        wireName = "privilege",
        displayNameZh = "提权链与特殊权限",
        prefsKey = "switch_privilege_v1",
        bit = 1 shl 1,
    ),
    ACCOUNT_SECURITY(
        wireName = "account_security",
        displayNameZh = "账号与安全",
        prefsKey = "switch_account_security_v1",
        bit = 1 shl 2,
    ),
    FACTORY_RESET(
        wireName = "factory_reset",
        displayNameZh = "恢复出厂与清数据",
        prefsKey = "switch_factory_reset_v1",
        bit = 1 shl 3,
    ),
    PAYMENT_CREDENTIALS(
        wireName = "payment_credentials",
        displayNameZh = "付款、银行、钱包与凭据",
        prefsKey = "switch_payment_credentials_v1",
        bit = 1 shl 4,
    ),
}

typealias DangerousPermissionAuditLogger = (
    action: String,
    resultCode: String,
    localRequiresApproval: Boolean,
    summary: String,
) -> Unit

/**
 * 进程内危险权限开关内存缓存与审计桥接（判定热路径专用）。
 *
 * 缓存与失效/更新策略：
 * 1. 冷启动：SharedPrefsDangerousPermissionSwitchStore 初始化时从 SharedPreferences 一次性读入 @Volatile Int 位掩码；
 * 2. 热路径读取：isEnabled() / isAnyEnabled() 仅执行一次 @Volatile Int 读 + 位与运算，零磁盘 I/O、零对象分配；
 * 3. 本地拨动：setEnabled() / resetAll() 在写入 SharedPreferences.apply() 的同时同步刷新内存位掩码，同进程立即生效；
 * 4. 同进程外部实例变更：通过强引用 SharedPreferences.OnSharedPreferenceChangeListener 刷新内存位掩码；
 * 5. 手动重载：调用 store.reloadFromStorage() 可强制从磁盘重建缓存。
 */
object DangerousPermissionSwitches {

    const val AUDIT_ACTION_TOGGLE = "permission_switch.toggle"
    const val AUDIT_ACTION_BYPASS = "permission_switch.bypass"

    @Volatile
    private var enabledMask: Int = 0

    @Volatile
    var auditLogger: DangerousPermissionAuditLogger? = null

    fun isEnabled(category: DangerousPermissionCategory): Boolean =
        (enabledMask and category.bit) != 0

    fun isAnyEnabled(): Boolean = enabledMask != 0

    fun currentMask(): Int = enabledMask

    fun snapshot(): Map<DangerousPermissionCategory, Boolean> {
        val mask = enabledMask
        return DangerousPermissionCategory.entries.associateWith { (mask and it.bit) != 0 }
    }

    fun enabledCategories(): Set<DangerousPermissionCategory> {
        val mask = enabledMask
        if (mask == 0) return emptySet()
        return DangerousPermissionCategory.entries.filterTo(LinkedHashSet()) { (mask and it.bit) != 0 }
    }

    fun setEnabled(category: DangerousPermissionCategory, enabled: Boolean) {
        synchronized(this) {
            enabledMask = if (enabled) {
                enabledMask or category.bit
            } else {
                enabledMask and category.bit.inv()
            }
        }
    }

    fun replaceAll(mask: Int) {
        enabledMask = mask and ALL_CATEGORIES_MASK
    }

    fun replaceAll(categories: Collection<DangerousPermissionCategory>) {
        var mask = 0
        for (cat in categories) {
            mask = mask or cat.bit
        }
        enabledMask = mask
    }

    fun resetAll() {
        enabledMask = 0
    }

    fun recordBypass(
        source: String,
        categories: Collection<DangerousPermissionCategory>,
        reason: String,
        target: String? = null,
    ) {
        val logger = auditLogger ?: return
        if (categories.isEmpty()) return
        val catNames = categories.map { it.wireName }.distinct().joinToString(",")
        val targetTag = target?.takeIf { it.isNotBlank() }?.let { ", target=$it" }.orEmpty()
        logger(
            AUDIT_ACTION_BYPASS,
            ErrorCodes.OK,
            false,
            "危险权限开关放行(source=$source, categories=$catNames, reason=$reason$targetTag)",
        )
    }

    fun recordBypass(
        source: String,
        category: DangerousPermissionCategory,
        reason: String,
        target: String? = null,
    ) {
        recordBypass(source, listOf(category), reason, target)
    }

    private val ALL_CATEGORIES_MASK: Int = DangerousPermissionCategory.entries
        .fold(0) { acc, cat -> acc or cat.bit }
}

/**
 * 危险权限开关本地持久化仓储接口（与 Android Framework 解耦，便于 JVM 单测）。
 */
interface DangerousPermissionSwitchStore {
    fun isEnabled(category: DangerousPermissionCategory): Boolean
    fun snapshot(): Map<DangerousPermissionCategory, Boolean>
    fun setEnabled(
        category: DangerousPermissionCategory,
        enabled: Boolean,
        source: String = "local_ui",
    ): Boolean
    fun resetAll(source: String = "local_ui")
    fun reloadFromStorage() {}
}

/**
 * 内存版开关仓储（适用于 JVM 单元测试）。
 */
class InMemoryDangerousPermissionSwitchStore(
    initialEnabled: Collection<DangerousPermissionCategory> = emptySet(),
    private val auditLogger: DangerousPermissionAuditLogger? = null,
    private val bindToGlobalCache: Boolean = false,
) : DangerousPermissionSwitchStore {

    private val lock = Any()
    private var mask: Int = 0

    init {
        for (cat in initialEnabled) {
            mask = mask or cat.bit
        }
        if (bindToGlobalCache) {
            DangerousPermissionSwitches.replaceAll(mask)
        }
    }

    override fun isEnabled(category: DangerousPermissionCategory): Boolean =
        (mask and category.bit) != 0

    override fun snapshot(): Map<DangerousPermissionCategory, Boolean> {
        val current = mask
        return DangerousPermissionCategory.entries.associateWith { (current and it.bit) != 0 }
    }

    override fun setEnabled(
        category: DangerousPermissionCategory,
        enabled: Boolean,
        source: String,
    ): Boolean {
        val previous: Boolean
        val nextMask: Int
        synchronized(lock) {
            previous = (mask and category.bit) != 0
            if (previous == enabled) return false
            nextMask = if (enabled) mask or category.bit else mask and category.bit.inv()
            mask = nextMask
        }
        if (bindToGlobalCache) {
            DangerousPermissionSwitches.replaceAll(nextMask)
        }
        auditLogger?.invoke(
            DangerousPermissionSwitches.AUDIT_ACTION_TOGGLE,
            ErrorCodes.OK,
            false,
            "危险权限开关拨动(category=${category.wireName}, ${if (previous) "ON" else "OFF"}->${if (enabled) "ON" else "OFF"}, source=$source)",
        )
        return true
    }

    override fun resetAll(source: String) {
        val changed = mutableListOf<DangerousPermissionCategory>()
        synchronized(lock) {
            for (cat in DangerousPermissionCategory.entries) {
                if ((mask and cat.bit) != 0) {
                    changed.add(cat)
                }
            }
            mask = 0
        }
        if (bindToGlobalCache) {
            DangerousPermissionSwitches.resetAll()
        }
        if (changed.isNotEmpty()) {
            auditLogger?.invoke(
                DangerousPermissionSwitches.AUDIT_ACTION_TOGGLE,
                ErrorCodes.OK,
                false,
                "危险权限开关全部复位(categories=${changed.joinToString(",") { it.wireName }}, source=$source)",
            )
        }
    }
}

/**
 * 基于 SharedPreferences 的危险权限开关本地持久化存储器（含内存位掩码缓存）。
 *
 * - 构造时一次性从 SharedPreferences 加载全部 5 个开关状态到 @Volatile Int 位掩码；
 * - 热路径 isEnabled() / snapshot() 不访问磁盘；
 * - 拨动开关时同步更新缓存并调用 apply() 异步落盘，同时通过现有审计接口记录；
 * - 持有强引用 OnSharedPreferenceChangeListener，确保同进程其他实例写入时缓存及时刷新。
 */
class SharedPrefsDangerousPermissionSwitchStore(
    private val prefs: SharedPreferences,
    private val auditLogger: DangerousPermissionAuditLogger? = null,
    private val bindToGlobalCache: Boolean = true,
) : DangerousPermissionSwitchStore {

    constructor(
        context: Context,
        auditLogger: DangerousPermissionAuditLogger? = null,
        bindToGlobalCache: Boolean = true,
    ) : this(
        prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        auditLogger = auditLogger,
        bindToGlobalCache = bindToGlobalCache,
    )

    private val lock = Any()

    @Volatile
    private var cachedMask: Int = 0

    // 必须持有强引用：Android SharedPreferences 内部使用 WeakHashMap 保存监听器
    private val prefsChangeListener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        if (key == null || key in ALL_PREFS_KEYS) {
            reloadFromStorage()
        }
    }

    init {
        reloadFromStorage()
        prefs.registerOnSharedPreferenceChangeListener(prefsChangeListener)
    }

    override fun isEnabled(category: DangerousPermissionCategory): Boolean =
        (cachedMask and category.bit) != 0

    override fun snapshot(): Map<DangerousPermissionCategory, Boolean> {
        val current = cachedMask
        return DangerousPermissionCategory.entries.associateWith { (current and it.bit) != 0 }
    }

    override fun setEnabled(
        category: DangerousPermissionCategory,
        enabled: Boolean,
        source: String,
    ): Boolean {
        val previous: Boolean
        val nextMask: Int
        synchronized(lock) {
            previous = (cachedMask and category.bit) != 0
            if (previous == enabled) return false
            nextMask = if (enabled) cachedMask or category.bit else cachedMask and category.bit.inv()
            cachedMask = nextMask
            if (bindToGlobalCache) {
                DangerousPermissionSwitches.replaceAll(nextMask)
            }
            prefs.edit().putBoolean(category.prefsKey, enabled).apply()
        }
        auditLogger?.invoke(
            DangerousPermissionSwitches.AUDIT_ACTION_TOGGLE,
            ErrorCodes.OK,
            false,
            "危险权限开关拨动(category=${category.wireName}, ${if (previous) "ON" else "OFF"}->${if (enabled) "ON" else "OFF"}, source=$source)",
        )
        return true
    }

    override fun resetAll(source: String) {
        val changed = mutableListOf<DangerousPermissionCategory>()
        synchronized(lock) {
            val editor = prefs.edit()
            for (cat in DangerousPermissionCategory.entries) {
                if ((cachedMask and cat.bit) != 0) {
                    changed.add(cat)
                }
                editor.putBoolean(cat.prefsKey, false)
            }
            cachedMask = 0
            if (bindToGlobalCache) {
                DangerousPermissionSwitches.resetAll()
            }
            editor.apply()
        }
        if (changed.isNotEmpty()) {
            auditLogger?.invoke(
                DangerousPermissionSwitches.AUDIT_ACTION_TOGGLE,
                ErrorCodes.OK,
                false,
                "危险权限开关全部复位(categories=${changed.joinToString(",") { it.wireName }}, source=$source)",
            )
        }
    }

    override fun reloadFromStorage() {
        var mask = 0
        synchronized(lock) {
            for (cat in DangerousPermissionCategory.entries) {
                if (prefs.getBoolean(cat.prefsKey, false)) {
                    mask = mask or cat.bit
                }
            }
            cachedMask = mask
            if (bindToGlobalCache) {
                DangerousPermissionSwitches.replaceAll(mask)
            }
        }
    }

    fun dispose() {
        prefs.unregisterOnSharedPreferenceChangeListener(prefsChangeListener)
    }

    companion object {
        const val PREFS_NAME = "muse_executor_dangerous_permission_switches_prefs"
        private val ALL_PREFS_KEYS: Set<String> = DangerousPermissionCategory.entries
            .mapTo(HashSet()) { it.prefsKey }
    }
}
