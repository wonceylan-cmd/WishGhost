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
import androidx.annotation.RequiresApi

/**
 * 参考 scrcpy FakeContext 实现的 shell 伪装上下文。
 *
 * Shizuku UserService 运行在 shell (uid=2000) 进程中，创建虚拟屏与调用系统服务时
 * DisplayManager / AppOps 会校验 callingPackage / opPackageName 与 uid 是否匹配。
 * 通过强制暴露包名为 `com.android.shell`，避免被系统以包名与 uid 不符为由拒绝。
 */
class FakeContext(
    base: Context? = null,
) : ContextWrapper(base) {

    @Volatile
    private var cachedDisplayManager: DisplayManager? = null

    override fun getPackageName(): String = PACKAGE_NAME

    override fun getOpPackageName(): String = PACKAGE_NAME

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
                return pm.getApplicationInfo(PACKAGE_NAME, 0)
            }
        }
        val baseInfo = baseContext?.applicationInfo
        return if (baseInfo != null) {
            ApplicationInfo(baseInfo).apply {
                packageName = PACKAGE_NAME
            }
        } else {
            ApplicationInfo().apply {
                packageName = PACKAGE_NAME
            }
        }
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
        const val PACKAGE_NAME = "com.android.shell"
    }
}
