package io.github.wonceylan.wishghost.shizuku

import android.content.Context
import android.os.ParcelFileDescriptor
import io.github.wonceylan.wishghost.mirror.MirrorEncoderConfig
import io.github.wonceylan.wishghost.mirror.PipeWriterMirrorSink
import kotlin.system.exitProcess

/**
 * 运行在 Shizuku 高权限独立进程中的 UserService（第三阶段小包 2 + 小包 3）。
 *
 * 已实现能力：
 * - ping：返回服务进程健康状态；
 * - createVirtualDisplay：基于 uid 感知的 FakeContext（uid=2000 为 com.android.shell，uid=0 为 root；uid=0 优先通过降权 shell helper 建屏）创建虚拟屏并持续挂载 RGBA_8888 ImageReader；
 * - destroyVirtualDisplay / destroy：释放 VirtualDisplay 与 ImageReader；
 * - launchAppOnDisplay：校验黑名单与 Display0 前台冲突后，通过 ActivityOptions.setLaunchDisplayId + NEW_TASK 启动应用；
 * - injectTap / injectSwipe / injectKey：反射 InputManagerGlobal.injectInputEvent + setDisplayId 定向注入虚拟屏；
 * - captureFrame：校验虚拟屏前台非黑名单/非敏感 Activity 后，读取 ImageReader 最新帧裁剪 rowStride 并压缩 JPEG。
 */
class MuseShizukuUserService private constructor(
    backend: VirtualDisplayBackend,
) : IMuseShizukuService.Stub() {

    constructor() : this(AndroidVirtualDisplayBackend(null))

    constructor(context: Context) : this(AndroidVirtualDisplayBackend(context))

    private val core = MuseShizukuServiceCore(
        backend = backend,
        virtualDisplayFlagsProvider = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
        virtualDisplayFlagsForOwnFocusProvider = { ownFocus ->
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = ownFocus)
        },
    )

    override fun destroy() {
        core.releaseAllResources()
        exitProcess(0)
    }

    override fun ping(): String = core.ping()

    override fun getServiceVersion(): Int = core.getServiceVersion()

    override fun getCapabilities(): Array<String> = core.getCapabilities().toTypedArray()

    override fun onTransact(code: Int, data: android.os.Parcel, reply: android.os.Parcel?, flags: Int): Boolean {
        val handled = super.onTransact(code, data, reply, flags)
        if (!handled && !UserServiceTransactionGuard.isSystemTransactionCode(code)) {
            writeUnknownTransactionError(code, reply)
            return true
        }
        return handled
    }

    private fun writeUnknownTransactionError(code: Int, reply: android.os.Parcel?) {
        val err = UserServiceTransactionGuard.handleUnknownCode(
            code = code,
            serviceVersion = core.getServiceVersion(),
            onRecord = { unknownCode, msg ->
                core.recordUnknownTransaction(unknownCode, msg)
                runCatching { android.util.Log.e(LOG_TAG, msg) }
            },
        )
        reply?.writeException(err)
    }

    override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int =
        core.createVirtualDisplay(name, width, height, densityDpi)

    override fun createVirtualDisplayWithReport(name: String?, width: Int, height: Int, densityDpi: Int): String =
        core.createVirtualDisplayWithReport(name, width, height, densityDpi)

    override fun createVirtualDisplayWithOptions(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
    ): String = core.createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus = ownFocus)

    override fun createVirtualDisplayWithImePolicy(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
        imePolicyMode: String?,
    ): String = core.createVirtualDisplayWithReport(
        name = name,
        width = width,
        height = height,
        densityDpi = densityDpi,
        ownFocus = ownFocus,
        imePolicyMode = imePolicyMode,
    )

    override fun getActiveDisplayIds(): IntArray =
        core.activeDisplayIds().sorted().toIntArray()

    override fun destroyVirtualDisplay(displayId: Int): Boolean =
        core.destroyVirtualDisplay(displayId)

    override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean =
        core.launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = false)

    override fun launchAppOnDisplayWithOptions(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
    ): Boolean = core.launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = keepTaskOnDestroy)

    override fun launchAppOnDisplayWithFocusMode(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
        focusMode: String?,
    ): String = core.launchAppOnDisplayWithFocusMode(
        packageName = packageName,
        activityName = activityName,
        displayId = displayId,
        keepTaskOnDestroy = keepTaskOnDestroy,
        focusMode = focusMode,
    )

    override fun injectTap(displayId: Int, x: Float, y: Float): Boolean =
        core.injectTap(displayId, x, y)

    override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long): Boolean =
        core.injectLongPress(displayId, x, y, durationMs)

    override fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): Boolean = core.injectSwipe(displayId, x1, y1, x2, y2, durationMs)

    override fun injectKey(displayId: Int, keyCode: Int): Boolean =
        core.injectKey(displayId, keyCode)

    override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? =
        core.captureFrame(displayId, maxWidth, quality)

    override fun dumpDisplayTreeViaUiAutomation(displayId: Int, maxNodes: Int, timeoutMs: Int): String =
        core.dumpDisplayTreeViaUiAutomation(displayId, maxNodes, timeoutMs)

    override fun wakeUpDevice(reason: String?, method: String?, force: Boolean): String =
        core.wakeUpDevice(reason, method, force)

    override fun forceStopPackage(packageName: String?): String =
        core.forceStopPackage(packageName)

    override fun installApkFromPath(apkPath: String?, expectedPackageName: String?): String =
        core.installApkFromPath(apkPath, expectedPackageName)

    override fun uninstallPackage(packageName: String?): String =
        core.uninstallPackage(packageName)

    override fun clearPackageCache(packageName: String?): String =
        core.clearPackageCache(packageName)

    override fun executeWhitelistedFileOp(requestJson: String?): String =
        core.executeWhitelistedFileOp(requestJson)

    override fun executeSystemSettingOp(requestJson: String?): String =
        core.executeSystemSettingOp(requestJson)

    override fun executePermissionOp(requestJson: String?): String =
        core.executePermissionOp(requestJson)

    override fun executeDiagnosticQuery(requestJson: String?): String =
        core.executeDiagnosticQuery(requestJson)

    override fun executeReadonlyShellTemplate(requestJson: String?): String =
        core.executeReadonlyShellTemplate(requestJson)

    override fun executeShellCommand(requestJson: String?): String =
        core.executeShellCommand(requestJson)

    override fun startMirrorWithPipe(
        displayId: Int,
        writeFd: ParcelFileDescriptor?,
        width: Int,
        height: Int,
        fps: Int,
        bitrateBps: Int,
        autoOffTimeoutMs: Long,
    ): Boolean {
        if (writeFd == null) {
            val reason = "writeFd_null: Binder 未传递有效管道写端(displayId=$displayId, ${width}x$height@${fps}fps)"
            runCatching { android.util.Log.e(LOG_TAG, "startMirrorWithPipe rejected: $reason") }
            core.recordMirrorStartFailure(displayId, reason)
            return false
        }
        val safeConfig = MirrorEncoderConfig(
            width = width,
            height = height,
            fps = fps,
            bitrateBps = bitrateBps,
            autoOffTimeoutMs = autoOffTimeoutMs,
        )
        val outStream = ParcelFileDescriptor.AutoCloseOutputStream(writeFd)
        return core.startMirrorWithPipe(displayId, outStream, safeConfig)
    }

    override fun stopMirror(displayId: Int, reason: String?): Boolean =
        core.stopMirror(displayId, reason ?: "manual")

    override fun requestMirrorKeyFrame(displayId: Int): Boolean =
        core.requestMirrorKeyFrame(displayId)

    override fun getMirrorSnapshot(displayId: Int): String =
        core.getMirrorSnapshotJson(displayId)

    override fun attachMirrorOverlaySurface(
        displayId: Int,
        overlaySurface: android.view.Surface?,
        width: Int,
        height: Int,
    ): Boolean = core.attachMirrorOverlaySurface(displayId, overlaySurface, width, height)

    override fun detachMirrorOverlaySurface(displayId: Int): Boolean =
        core.detachMirrorOverlaySurface(displayId)

    override fun queryAppOps(packageName: String?, hours: Int): String =
        core.queryAppOps(packageName, hours)

    override fun listDisplayTasks(displayId: Int): String =
        core.listDisplayTasks(displayId)

    override fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String =
        core.switchTaskOnDisplay(displayId, taskId, packageName)

    override fun wakeVirtualDisplayIfNeeded(displayId: Int): String =
        core.wakeVirtualDisplayIfNeeded(displayId)

    override fun destroyVirtualDisplayWithMigration(displayId: Int): String =
        core.destroyVirtualDisplayWithMigration(displayId, migrateTasks = null)

    override fun destroyVirtualDisplayWithPolicy(displayId: Int, migratePolicy: String?): String {
        val migrateTasks = when (migratePolicy?.trim()?.lowercase()) {
            "all", "true" -> true
            "none", "false" -> false
            else -> null
        }
        return core.destroyVirtualDisplayWithMigration(displayId, migrateTasks = migrateTasks)
    }

    override fun getDisplayPowerState(displayId: Int): String =
        core.getDisplayPowerState(displayId)

    override fun queryBatteryStats(packageName: String?, topN: Int): String =
        core.queryBatteryStats(packageName, topN)

    override fun probeMainDisplayFocusAndIme(): String =
        core.probeMainDisplayFocusAndIme()

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baselineJson: String?,
        allowFocusBounce: Boolean,
    ): String = core.recoverMainDisplayImeBinding(
        virtualDisplayId = virtualDisplayId,
        baselineJson = baselineJson,
        allowFocusBounce = allowFocusBounce,
        bounceOnImeInputHidden = false,
    )

    override fun recoverMainDisplayImeBindingWithOptions(
        virtualDisplayId: Int,
        baselineJson: String?,
        allowFocusBounce: Boolean,
        bounceOnImeInputHidden: Boolean,
    ): String = core.recoverMainDisplayImeBinding(
        virtualDisplayId = virtualDisplayId,
        baselineJson = baselineJson,
        allowFocusBounce = allowFocusBounce,
        bounceOnImeInputHidden = bounceOnImeInputHidden,
    )

    companion object {
        private const val LOG_TAG = "MuseShizukuUserSvc"
        const val DEFAULT_VIRTUAL_DISPLAY_NAME = "muse-vd"
    }
}
