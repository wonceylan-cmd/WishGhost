package io.github.wonceylan.wishghost.shizuku

import android.content.ContentResolver
import android.content.Context
import android.content.ContextParams
import android.content.ContextWrapper
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Looper
import android.os.Process
import androidx.annotation.RequiresApi

/**
 * 参考 scrcpy FakeContext 实现的 uid 感知上下文。
 *
 * Shizuku UserService 可能运行在 shell (uid=2000) 或 root (uid=0) 进程中：
 * - uid=2000 (Process.SHELL_UID)：固定使用 `com.android.shell`，与既有 adb/无线调试行为完全一致；
 * - uid=0 (Process.ROOT_UID)：使用 `root`（对应 AOSP `AppOpsService.resolvePackageName` 对 root 的规范映射），
 *   避免误冒用属于 uid=2000 的 `com.android.shell` 或属于 uid=1000 的 `android`；
 * - uid=1000 (Process.SYSTEM_UID)：优先使用 baseContext 包名，缺失时回退到 `android`；
 * - 其他 uid（如普通应用进程）：优先使用 baseContext 的真实包名以匹配调用 uid，缺失时回退到 `com.android.shell`。
 */
class FakeContext(
    base: Context? = null,
    uid: Int = resolveProcessUid(),
) : ContextWrapper(base) {

    val processUid: Int = uid

    val resolvedPackageName: String = resolvePackageNameForUid(
        uid = processUid,
        basePackageName = runCatching { base?.packageName }.getOrNull(),
    )

    @Volatile
    private var cachedDisplayManager: DisplayManager? = null

    override fun getPackageName(): String = resolvedPackageName

    override fun getOpPackageName(): String = resolvedPackageName

    override fun getAttributionTag(): String? = null

    override fun getApplicationContext(): Context = this

    override fun createAttributionContext(attributionTag: String?): Context = this

    @RequiresApi(Build.VERSION_CODES.S)
    override fun createContext(contextParams: ContextParams): Context = this

    override fun createDeviceProtectedStorageContext(): Context = this

    override fun getApplicationInfo(): ApplicationInfo {
        val pm = resolvePackageManagerOrNull()
        if (pm != null) {
            runCatching {
                @Suppress("DEPRECATION")
                return pm.getApplicationInfo(resolvedPackageName, 0)
            }
        }
        return createFallbackApplicationInfo(
            baseInfo = baseContext?.applicationInfo,
            packageName = resolvedPackageName,
            uid = processUid,
        )
    }

    override fun getPackageManager(): PackageManager {
        return resolvePackageManagerOrNull() ?: super.getPackageManager()
    }

    override fun getContentResolver(): ContentResolver {
        return baseContext?.contentResolver
            ?: HiddenApiSupport.resolveSystemContext()?.contentResolver
            ?: super.getContentResolver()
    }

    override fun getMainLooper(): Looper {
        return baseContext?.mainLooper
            ?: HiddenApiSupport.resolveSystemContext()?.mainLooper
            ?: Looper.getMainLooper()
    }

    override fun getSystemService(name: String): Any? {
        if (name == DISPLAY_SERVICE) {
            return getOrCreateDisplayManager()
        }
        return baseContext?.getSystemService(name)
            ?: HiddenApiSupport.resolveSystemContext()?.getSystemService(name)
    }

    override fun getSystemServiceName(serviceClass: Class<*>): String? {
        if (serviceClass == DisplayManager::class.java) {
            return DISPLAY_SERVICE
        }
        return baseContext?.getSystemServiceName(serviceClass)
            ?: HiddenApiSupport.resolveSystemContext()?.getSystemServiceName(serviceClass)
    }

    private fun getOrCreateDisplayManager(): DisplayManager {
        cachedDisplayManager?.let { return it }
        return synchronized(this) {
            cachedDisplayManager ?: HiddenApiSupport.createDisplayManager(this).also {
                cachedDisplayManager = it
            }
        }
    }

    private fun resolvePackageManagerOrNull(): PackageManager? {
        return baseContext?.packageManager
            ?: HiddenApiSupport.resolveSystemContext()?.packageManager
    }

    companion object {
        const val ROOT_UID = 0
        const val SYSTEM_UID = 1000
        const val SHELL_UID = 2000

        const val SHELL_PACKAGE_NAME = "com.android.shell"
        const val ROOT_PACKAGE_NAME = "root"
        const val SYSTEM_PACKAGE_NAME = "android"

        /**
         * 保留给既有 shell 路径与测试引用，等价于 [SHELL_PACKAGE_NAME]。
         * 运行时请求系统服务请使用 [FakeContext.getPackageName] 或 [currentPackageName]。
         */
        const val PACKAGE_NAME = SHELL_PACKAGE_NAME

        internal fun resolveProcessUid(uidProvider: () -> Int = { Process.myUid() }): Int {
            // JVM 单元测试环境下 android.os.Process.myUid() 为 stub 会抛异常，安全回退到 SHELL_UID。
            return runCatching { uidProvider() }.getOrDefault(SHELL_UID)
        }

        fun resolvePackageNameForUid(
            uid: Int,
            basePackageName: String? = null,
        ): String {
            val normalizedBase = basePackageName?.trim()?.takeIf { it.isNotEmpty() }
            return when (uid) {
                SHELL_UID -> SHELL_PACKAGE_NAME
                ROOT_UID -> ROOT_PACKAGE_NAME
                SYSTEM_UID -> normalizedBase ?: SYSTEM_PACKAGE_NAME
                else -> normalizedBase ?: SHELL_PACKAGE_NAME
            }
        }

        fun currentPackageName(
            uid: Int = resolveProcessUid(),
            basePackageName: String? = null,
        ): String = resolvePackageNameForUid(uid = uid, basePackageName = basePackageName)

        internal fun createFallbackApplicationInfo(
            baseInfo: ApplicationInfo?,
            packageName: String,
            uid: Int,
        ): ApplicationInfo {
            return if (baseInfo != null) {
                ApplicationInfo(baseInfo).apply {
                    this.packageName = packageName
                    this.uid = uid
                }
            } else {
                ApplicationInfo().apply {
                    this.packageName = packageName
                    this.uid = uid
                }
            }
        }
    }
}
