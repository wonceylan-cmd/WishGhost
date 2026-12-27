package io.github.wonceylan.wishghost.dhizuku

import android.app.PendingIntent
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelFileDescriptor
import com.rosan.dhizuku.api.Dhizuku
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.InputStream
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@Serializable
data class DhizukuSuspendResultPayload(
    val ok: Boolean,
    val failedPackages: List<String> = emptyList(),
    val error: String? = null,
)

@Serializable
data class DhizukuSilentInstallPayload(
    val ok: Boolean,
    val status: String,
    val sessionId: Int = -1,
    val message: String? = null,
)

/**
 * 与 Android 运行时解耦的 Dhizuku DevicePolicyManager / PackageInstaller 委托接口，
 * 便于在 JVM 单元测试中直接覆盖核心业务逻辑。
 */
interface DhizukuPrivilegedBackend {
    fun ping(): String = "pong:dhizuku"
    fun setUninstallBlocked(packageName: String, blocked: Boolean): Boolean
    fun isUninstallBlocked(packageName: String): Boolean
    fun setPackagesSuspended(packageNames: Array<String>, suspended: Boolean): List<String>
    fun isPackageSuspended(packageName: String): Boolean
    fun setApplicationHidden(packageName: String, hidden: Boolean): Boolean
    fun isApplicationHidden(packageName: String): Boolean
    fun silentInstallApk(
        apkStream: InputStream,
        apkSizeBytes: Long,
        expectedPackageName: String,
        requestedVersionName: String,
    ): DhizukuSilentInstallPayload
    fun silentUninstallPackage(packageName: String): DhizukuSilentInstallPayload =
        DhizukuSilentInstallPayload(
            ok = false,
            status = "not_implemented",
            message = "当前后端未实现静默卸载",
        )
    fun lockNow(): DhizukuSilentInstallPayload =
        DhizukuSilentInstallPayload(
            ok = false,
            status = "not_implemented",
            message = "当前后端未实现锁屏",
        )
    fun wipeData(flags: Int): DhizukuSilentInstallPayload =
        DhizukuSilentInstallPayload(
            ok = false,
            status = "not_implemented",
            message = "当前后端未实现设备擦除",
        )
}

/**
 * 纯逻辑可测试的 Dhizuku UserService 核心调度器。
 */
class MuseDhizukuServiceCore(
    private val backend: DhizukuPrivilegedBackend,
) {
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun ping(): String = backend.ping()

    fun setUninstallBlocked(packageName: String, blocked: Boolean): Boolean {
        val pkg = packageName.trim()
        require(pkg.isNotEmpty()) { "packageName 不可为空" }
        return backend.setUninstallBlocked(pkg, blocked)
    }

    fun isUninstallBlocked(packageName: String): Boolean {
        val pkg = packageName.trim()
        require(pkg.isNotEmpty()) { "packageName 不可为空" }
        return backend.isUninstallBlocked(pkg)
    }

    fun setPackagesSuspendedJson(packageNames: Array<String>, suspended: Boolean): String {
        val cleanPkgs = packageNames.map { it.trim() }.filter { it.isNotEmpty() }.toTypedArray()
        if (cleanPkgs.isEmpty()) {
            return json.encodeToString(
                DhizukuSuspendResultPayload(
                    ok = false,
                    error = "packageNames 不可为空",
                ),
            )
        }
        return runCatching {
            val failed = backend.setPackagesSuspended(cleanPkgs, suspended)
            json.encodeToString(
                DhizukuSuspendResultPayload(
                    ok = failed.isEmpty(),
                    failedPackages = failed,
                    error = if (failed.isEmpty()) null else "部分应用操作失败: ${failed.joinToString(",")}",
                ),
            )
        }.getOrElse { err ->
            json.encodeToString(
                DhizukuSuspendResultPayload(
                    ok = false,
                    failedPackages = cleanPkgs.toList(),
                    error = err.message ?: err.javaClass.simpleName,
                ),
            )
        }
    }

    fun isPackageSuspended(packageName: String): Boolean {
        val pkg = packageName.trim()
        require(pkg.isNotEmpty()) { "packageName 不可为空" }
        return backend.isPackageSuspended(pkg)
    }

    fun setApplicationHidden(packageName: String, hidden: Boolean): Boolean {
        val pkg = packageName.trim()
        require(pkg.isNotEmpty()) { "packageName 不可为空" }
        return backend.setApplicationHidden(pkg, hidden)
    }

    fun isApplicationHidden(packageName: String): Boolean {
        val pkg = packageName.trim()
        require(pkg.isNotEmpty()) { "packageName 不可为空" }
        return backend.isApplicationHidden(pkg)
    }

    fun silentInstallApkJson(
        apkStream: InputStream?,
        apkSizeBytes: Long,
        expectedPackageName: String?,
        requestedVersionName: String?,
    ): String {
        val pkg = expectedPackageName?.trim().orEmpty()
        val versionName = requestedVersionName?.trim().orEmpty()
        if (apkStream == null || apkSizeBytes <= 0L || pkg.isEmpty()) {
            return json.encodeToString(
                DhizukuSilentInstallPayload(
                    ok = false,
                    status = "invalid_params",
                    message = "静默安装参数非法",
                ),
            )
        }
        val payload = runCatching {
            backend.silentInstallApk(apkStream, apkSizeBytes, pkg, versionName)
        }.getOrElse { err ->
            DhizukuSilentInstallPayload(
                ok = false,
                status = "failed",
                message = err.message ?: err.javaClass.simpleName,
            )
        }
        return json.encodeToString(payload)
    }

    fun silentUninstallPackageJson(packageName: String?): String {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) {
            return json.encodeToString(
                DhizukuSilentInstallPayload(
                    ok = false,
                    status = "invalid_params",
                    message = "静默卸载参数非法",
                ),
            )
        }
        val payload = runCatching {
            backend.silentUninstallPackage(pkg)
        }.getOrElse { err ->
            DhizukuSilentInstallPayload(
                ok = false,
                status = "failed",
                message = err.message ?: err.javaClass.simpleName,
            )
        }
        return json.encodeToString(payload)
    }

    fun lockNowJson(): String {
        val payload = runCatching {
            backend.lockNow()
        }.getOrElse { err ->
            DhizukuSilentInstallPayload(
                ok = false,
                status = "failed",
                message = err.message ?: err.javaClass.simpleName,
            )
        }
        return json.encodeToString(payload)
    }

    fun wipeDataJson(flags: Int): String {
        val payload = runCatching {
            backend.wipeData(flags)
        }.getOrElse { err ->
            DhizukuSilentInstallPayload(
                ok = false,
                status = "failed",
                message = err.message ?: err.javaClass.simpleName,
            )
        }
        return json.encodeToString(payload)
    }
}

/**
 * 运行在 Dhizuku Device Owner 进程内的 Android 特权后端实现。
 */
class AndroidDhizukuPrivilegedBackend(
    private val context: Context,
) : DhizukuPrivilegedBackend {

    private fun requireDpmAndAdmin(): Pair<DevicePolicyManager, ComponentName> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: throw IllegalStateException("无法获取 DevicePolicyManager")
        val admin = Dhizuku.getOwnerComponent(dpm)
            ?: throw IllegalStateException("当前未检测到活跃的 Dhizuku Device Owner 组件")
        return dpm to admin
    }

    override fun ping(): String = "pong:dhizuku:uid=${android.os.Process.myUid()}:pkg=${context.packageName}"

    override fun setUninstallBlocked(packageName: String, blocked: Boolean): Boolean {
        val (dpm, admin) = requireDpmAndAdmin()
        dpm.setUninstallBlocked(admin, packageName, blocked)
        return dpm.isUninstallBlocked(admin, packageName) == blocked
    }

    override fun isUninstallBlocked(packageName: String): Boolean {
        val (dpm, admin) = requireDpmAndAdmin()
        return dpm.isUninstallBlocked(admin, packageName)
    }

    override fun setPackagesSuspended(packageNames: Array<String>, suspended: Boolean): List<String> {
        val (dpm, admin) = requireDpmAndAdmin()
        return dpm.setPackagesSuspended(admin, packageNames, suspended)?.toList().orEmpty()
    }

    override fun isPackageSuspended(packageName: String): Boolean {
        val (dpm, admin) = requireDpmAndAdmin()
        return dpm.isPackageSuspended(admin, packageName)
    }

    override fun setApplicationHidden(packageName: String, hidden: Boolean): Boolean {
        val (dpm, admin) = requireDpmAndAdmin()
        return dpm.setApplicationHidden(admin, packageName, hidden)
    }

    override fun isApplicationHidden(packageName: String): Boolean {
        val (dpm, admin) = requireDpmAndAdmin()
        return dpm.isApplicationHidden(admin, packageName)
    }

    override fun silentInstallApk(
        apkStream: InputStream,
        apkSizeBytes: Long,
        expectedPackageName: String,
        requestedVersionName: String,
    ): DhizukuSilentInstallPayload {
        // 确保 Dhizuku Device Owner 活跃
        requireDpmAndAdmin()

        val packageInstaller = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(expectedPackageName)
            setInstallReason(PackageManager.INSTALL_REASON_POLICY)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
        }

        var sessionId = -1
        var session: PackageInstaller.Session? = null
        val callbackAction = "io.github.wonceylan.wishghost.dhizuku.INSTALL_RESULT.${UUID.randomUUID()}"
        val latch = CountDownLatch(1)
        val resultRef = AtomicReference<DhizukuSilentInstallPayload?>()
        var receiverRegistered = false

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent == null) return
                val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, Int.MIN_VALUE)
                if (status == Int.MIN_VALUE) return
                val sid = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, sessionId)
                val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                val payload = when (status) {
                    PackageInstaller.STATUS_SUCCESS -> DhizukuSilentInstallPayload(
                        ok = true,
                        status = "silent_installed",
                        sessionId = sid,
                        message = "Dhizuku 静默安装成功 ($requestedVersionName)",
                    )
                    PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                        runCatching { packageInstaller.abandonSession(sid) }
                        DhizukuSilentInstallPayload(
                            ok = false,
                            status = "requires_user_action",
                            sessionId = sid,
                            message = "系统仍要求用户交互确认，回退系统安装弹窗",
                        )
                    }
                    else -> {
                        runCatching { packageInstaller.abandonSession(sid) }
                        DhizukuSilentInstallPayload(
                            ok = false,
                            status = "failed",
                            sessionId = sid,
                            message = msg?.takeIf { it.isNotBlank() } ?: "静默安装失败(status=$status)",
                        )
                    }
                }
                resultRef.compareAndSet(null, payload)
                latch.countDown()
            }
        }

        return try {
            val filter = IntentFilter(callbackAction)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                context.registerReceiver(receiver, filter)
            }
            receiverRegistered = true

            sessionId = packageInstaller.createSession(params)
            session = packageInstaller.openSession(sessionId)
            session.openWrite("base.apk", 0L, apkSizeBytes).use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = apkStream.read(buffer)
                    if (read < 0) break
                    if (read > 0) {
                        output.write(buffer, 0, read)
                    }
                }
                session.fsync(output)
            }

            val callbackIntent = Intent(callbackAction).setPackage(context.packageName)
            val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val statusReceiver = PendingIntent.getBroadcast(
                context,
                sessionId,
                callbackIntent,
                piFlags,
            )
            session.commit(statusReceiver.intentSender)
            session.close()
            session = null

            val completed = latch.await(SILENT_INSTALL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            if (!completed) {
                runCatching { packageInstaller.abandonSession(sessionId) }
                DhizukuSilentInstallPayload(
                    ok = false,
                    status = "timeout",
                    sessionId = sessionId,
                    message = "Dhizuku 静默安装等待结果超时，回退系统安装弹窗",
                )
            } else {
                resultRef.get() ?: DhizukuSilentInstallPayload(
                    ok = false,
                    status = "unknown",
                    sessionId = sessionId,
                    message = "Dhizuku 静默安装未返回明确结果",
                )
            }
        } catch (e: SecurityException) {
            if (sessionId >= 0) {
                runCatching { session?.abandon() }
                runCatching { packageInstaller.abandonSession(sessionId) }
            }
            DhizukuSilentInstallPayload(
                ok = false,
                status = "security_exception",
                sessionId = sessionId,
                message = "Dhizuku PackageInstaller 无静默安装权限：${e.message ?: e.javaClass.simpleName}",
            )
        } catch (e: Exception) {
            if (sessionId >= 0) {
                runCatching { session?.abandon() }
                runCatching { packageInstaller.abandonSession(sessionId) }
            }
            DhizukuSilentInstallPayload(
                ok = false,
                status = "failed",
                sessionId = sessionId,
                message = "Dhizuku 静默安装异常：${e.message ?: e.javaClass.simpleName}",
            )
        } finally {
            runCatching { session?.close() }
            if (receiverRegistered) {
                runCatching { context.unregisterReceiver(receiver) }
            }
        }
    }

    override fun silentUninstallPackage(packageName: String): DhizukuSilentInstallPayload {
        requireDpmAndAdmin()
        val packageInstaller = context.packageManager.packageInstaller
        val callbackAction = "io.github.wonceylan.wishghost.dhizuku.UNINSTALL_RESULT.${UUID.randomUUID()}"
        val latch = CountDownLatch(1)
        val resultRef = AtomicReference<DhizukuSilentInstallPayload?>()
        var receiverRegistered = false

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent == null) return
                val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, Int.MIN_VALUE)
                if (status == Int.MIN_VALUE) return
                val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                val payload = when (status) {
                    PackageInstaller.STATUS_SUCCESS -> DhizukuSilentInstallPayload(
                        ok = true,
                        status = "silent_uninstalled",
                        message = "Dhizuku 静默卸载成功 ($packageName)",
                    )
                    else -> DhizukuSilentInstallPayload(
                        ok = false,
                        status = "failed",
                        message = msg?.takeIf { it.isNotBlank() } ?: "Dhizuku 静默卸载失败(status=$status)",
                    )
                }
                resultRef.compareAndSet(null, payload)
                latch.countDown()
            }
        }

        return try {
            val filter = IntentFilter(callbackAction)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                context.registerReceiver(receiver, filter)
            }
            receiverRegistered = true

            val callbackIntent = Intent(callbackAction).setPackage(context.packageName)
            val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val statusReceiver = PendingIntent.getBroadcast(
                context,
                packageName.hashCode(),
                callbackIntent,
                piFlags,
            )
            packageInstaller.uninstall(packageName, statusReceiver.intentSender)
            val completed = latch.await(SILENT_INSTALL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            if (!completed) {
                DhizukuSilentInstallPayload(
                    ok = false,
                    status = "timeout",
                    message = "Dhizuku 静默卸载等待结果超时",
                )
            } else {
                resultRef.get() ?: DhizukuSilentInstallPayload(
                    ok = false,
                    status = "unknown",
                    message = "Dhizuku 静默卸载未返回明确结果",
                )
            }
        } catch (e: Exception) {
            DhizukuSilentInstallPayload(
                ok = false,
                status = "failed",
                message = "Dhizuku 静默卸载异常：${e.message ?: e.javaClass.simpleName}",
            )
        } finally {
            if (receiverRegistered) {
                runCatching { context.unregisterReceiver(receiver) }
            }
        }
    }

    override fun lockNow(): DhizukuSilentInstallPayload {
        val (dpm, _) = requireDpmAndAdmin()
        dpm.lockNow()
        return DhizukuSilentInstallPayload(
            ok = true,
            status = "locked",
            message = "Dhizuku DevicePolicyManager.lockNow 已执行",
        )
    }

    override fun wipeData(flags: Int): DhizukuSilentInstallPayload {
        val (dpm, _) = requireDpmAndAdmin()
        // 仅允许标准标志位（0 或 WIPE_EXTERNAL_STORAGE），绝不传入破坏 FRP 的标志
        val safeFlags = flags and DevicePolicyManager.WIPE_EXTERNAL_STORAGE
        @Suppress("DEPRECATION")
        dpm.wipeData(safeFlags)
        return DhizukuSilentInstallPayload(
            ok = true,
            status = "wipe_triggered",
            message = "Dhizuku DevicePolicyManager.wipeData 已提交",
        )
    }

    companion object {
        private const val SILENT_INSTALL_TIMEOUT_MS = 25_000L
    }
}

/**
 * Dhizuku UserService AIDL 服务端宿主：由 Dhizuku Server 进程反射实例化。
 */
class MuseDhizukuUserService(
    context: Context,
) : IMuseDhizukuService.Stub() {

    private val core = MuseDhizukuServiceCore(AndroidDhizukuPrivilegedBackend(context))

    override fun ping(): String = core.ping()

    override fun onDhizukuServiceCreate() {
        // 由 Dhizuku 服务端在创建时调用，保持轻量无副作用
    }

    override fun onDhizukuServiceDestroy() {
        // 由 Dhizuku 服务端在退出时调用
    }

    override fun setUninstallBlocked(packageName: String?, blocked: Boolean): Boolean =
        core.setUninstallBlocked(packageName.orEmpty(), blocked)

    override fun isUninstallBlocked(packageName: String?): Boolean =
        core.isUninstallBlocked(packageName.orEmpty())

    override fun setPackagesSuspended(packageNames: Array<out String>?, suspended: Boolean): String {
        val pkgs = packageNames?.map { it }?.toTypedArray() ?: emptyArray()
        return core.setPackagesSuspendedJson(pkgs, suspended)
    }

    override fun isPackageSuspended(packageName: String?): Boolean =
        core.isPackageSuspended(packageName.orEmpty())

    override fun setApplicationHidden(packageName: String?, hidden: Boolean): Boolean =
        core.setApplicationHidden(packageName.orEmpty(), hidden)

    override fun isApplicationHidden(packageName: String?): Boolean =
        core.isApplicationHidden(packageName.orEmpty())

    override fun silentInstallApk(
        apkPfd: ParcelFileDescriptor?,
        apkSizeBytes: Long,
        expectedPackageName: String?,
        requestedVersionName: String?,
    ): String {
        if (apkPfd == null) {
            return core.silentInstallApkJson(null, apkSizeBytes, expectedPackageName, requestedVersionName)
        }
        return ParcelFileDescriptor.AutoCloseInputStream(apkPfd).use { input ->
            core.silentInstallApkJson(input, apkSizeBytes, expectedPackageName, requestedVersionName)
        }
    }

    override fun silentUninstallPackage(packageName: String?): String =
        core.silentUninstallPackageJson(packageName)

    override fun lockNow(): String = core.lockNowJson()

    override fun wipeData(flags: Int): String = core.wipeDataJson(flags)
}
