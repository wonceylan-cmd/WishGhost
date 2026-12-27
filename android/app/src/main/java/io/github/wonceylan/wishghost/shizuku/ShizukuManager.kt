package io.github.wonceylan.wishghost.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import android.os.Looper
import io.github.wonceylan.wishghost.guard.ErrorCodes
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import rikka.shizuku.Shizuku
import rikka.shizuku.ShizukuProvider

/**
 * Shizuku 四态运行状态（与 device.status.shizuku_status 协议字段严格对齐）。
 */
enum class ShizukuStatus(
    val wireValue: String,
    val displayNameZh: String,
) {
    NOT_INSTALLED("not_installed", "未安装"),
    NOT_RUNNING("not_running", "未运行 / 已掉线"),
    UNAUTHORIZED("unauthorized", "未授权"),
    READY("ready", "已就绪"),
}

/**
 * Shizuku UserService 绑定状态。
 */
enum class UserServiceBindState(val displayNameZh: String) {
    UNBOUND("未绑定"),
    BINDING("绑定中"),
    BOUND("已绑定"),
    FAILED("绑定失败 / 已断开"),
}

/**
 * Shizuku 运行态快照，供控制台 UI 与上层执行引擎订阅。
 */
data class ShizukuRuntimeSnapshot(
    val status: ShizukuStatus = ShizukuStatus.NOT_INSTALLED,
    val userServiceBindState: UserServiceBindState = UserServiceBindState.UNBOUND,
    val lastErrorCode: String? = null,
    val lastErrorMessage: String? = null,
    val updatedAtMs: Long = 0L,
    val handshake: UserServiceHandshakeResult? = null,
) {
    val isReady: Boolean
        get() = status == ShizukuStatus.READY

    val isUserServiceBound: Boolean
        get() = userServiceBindState == UserServiceBindState.BOUND

    val serviceVersion: Int?
        get() = handshake?.serviceVersion

    val serviceCapabilities: Set<String>
        get() = handshake?.capabilities.orEmpty()
}

/**
 * Shizuku 骨架操作统一返回结构。
 * 任何掉线、未授权或未实现情形均显式返回 Failure，绝不静默回退主屏。
 */
sealed class ShizukuOperationResult<out T> {
    data class Success<T>(val value: T) : ShizukuOperationResult<T>()
    data class Failure(
        val code: String,
        val message: String,
        val status: ShizukuStatus,
    ) : ShizukuOperationResult<Nothing>()
}

/**
 * 授权请求结果。
 */
sealed class ShizukuPermissionRequestResult {
    data object AlreadyGranted : ShizukuPermissionRequestResult()
    data object Requested : ShizukuPermissionRequestResult()
    data class NotInstalled(val message: String) : ShizukuPermissionRequestResult()
    data class NotRunning(val message: String) : ShizukuPermissionRequestResult()
    data class ShouldOpenManager(val message: String) : ShizukuPermissionRequestResult()
    data class Error(val message: String) : ShizukuPermissionRequestResult()
}

/**
 * 第三阶段 Shizuku 虚拟屏与输入注入接口骨架。
 */
interface ShizukuVirtualDisplayOperations {
    fun ping(): ShizukuOperationResult<String>
    fun handshake(): ShizukuOperationResult<UserServiceHandshakeResult> =
        ShizukuOperationResult.Failure(
            code = ShizukuStatusResolver.CODE_LEGACY_SERVICE,
            message = ShizukuServiceHandshakeEvaluator.LEGACY_NO_VERSION_MESSAGE,
            status = ShizukuStatus.READY,
        )
    fun createVirtualDisplay(
        name: String = "muse-vd",
        width: Int = HiddenApiSupport.DEFAULT_VD_WIDTH,
        height: Int = HiddenApiSupport.DEFAULT_VD_HEIGHT,
        densityDpi: Int = HiddenApiSupport.DEFAULT_VD_DPI,
    ): ShizukuOperationResult<Int>

    fun createVirtualDisplayWithReport(
        name: String = "muse-vd",
        width: Int = HiddenApiSupport.DEFAULT_VD_WIDTH,
        height: Int = HiddenApiSupport.DEFAULT_VD_HEIGHT,
        densityDpi: Int = HiddenApiSupport.DEFAULT_VD_DPI,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        when (val res = createVirtualDisplay(name, width, height, densityDpi)) {
            is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                VirtualDisplayCreateResult(displayId = res.value),
            )
            is ShizukuOperationResult.Failure -> res
        }

    fun createVirtualDisplayWithReport(
        name: String = "muse-vd",
        width: Int = HiddenApiSupport.DEFAULT_VD_WIDTH,
        height: Int = HiddenApiSupport.DEFAULT_VD_HEIGHT,
        densityDpi: Int = HiddenApiSupport.DEFAULT_VD_DPI,
        ownFocus: Boolean,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        when (val res = createVirtualDisplayWithReport(name, width, height, densityDpi)) {
            is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                res.value.copy(ownFocus = ownFocus),
            )
            is ShizukuOperationResult.Failure -> res
        }

    fun createVirtualDisplayWithReport(
        name: String = "muse-vd",
        width: Int = HiddenApiSupport.DEFAULT_VD_WIDTH,
        height: Int = HiddenApiSupport.DEFAULT_VD_HEIGHT,
        densityDpi: Int = HiddenApiSupport.DEFAULT_VD_DPI,
        ownFocus: Boolean,
        imePolicyMode: String,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus)

    fun destroyVirtualDisplay(displayId: Int): ShizukuOperationResult<Unit>
    fun getActiveDisplayIds(): ShizukuOperationResult<List<Int>> =
        ShizukuOperationResult.Success(emptyList())
    fun destroyVirtualDisplayWithReport(displayId: Int): ShizukuOperationResult<VirtualDisplayDestroyResult> =
        when (val res = destroyVirtualDisplay(displayId)) {
            is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                VirtualDisplayDestroyResult(displayId = displayId, destroyed = true),
            )
            is ShizukuOperationResult.Failure -> res
        }

    fun destroyVirtualDisplayWithReport(
        displayId: Int,
        migrateTasks: Boolean?,
    ): ShizukuOperationResult<VirtualDisplayDestroyResult> =
        destroyVirtualDisplayWithReport(displayId)

    fun getDisplayPowerState(displayId: Int): ShizukuOperationResult<VirtualDisplayPowerSnapshot> =
        ShizukuOperationResult.Success(
            VirtualDisplayPowerSnapshot(
                displayId = displayId,
                deviceInteractive = true,
                mainDisplayInteractive = true,
                mainDisplayState = HiddenApiSupport.DISPLAY_STATE_ON,
                virtualDisplayState = HiddenApiSupport.DISPLAY_STATE_ON,
                virtualDisplayInteractive = true,
                virtualDisplayAwake = true,
            ),
        )

    fun wakeVirtualDisplayIfNeeded(displayId: Int): ShizukuOperationResult<VirtualDisplayWakeResult> =
        ShizukuOperationResult.Success(
            VirtualDisplayWakeResult(
                displayId = displayId,
                triggered = false,
                woken = false,
                degraded = false,
                reason = "already_awake",
            ),
        )
    fun launchAppOnDisplay(
        packageName: String,
        activityName: String? = null,
        displayId: Int,
    ): ShizukuOperationResult<Unit>

    fun launchAppOnDisplay(
        packageName: String,
        activityName: String? = null,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
    ): ShizukuOperationResult<Unit> = launchAppOnDisplay(packageName, activityName, displayId)

    fun launchAppOnDisplayWithReport(
        packageName: String,
        activityName: String? = null,
        displayId: Int,
        keepTaskOnDestroy: Boolean = false,
        focusMode: String = MuseShizukuServiceCore.DEFAULT_FOCUS_MODE,
    ): ShizukuOperationResult<VirtualDisplayLaunchResult> =
        when (val res = launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy)) {
            is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(
                VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = displayId,
                    packageName = packageName,
                    activityName = activityName,
                    keepTaskOnDestroy = keepTaskOnDestroy,
                    focusMode = focusMode,
                ),
            )
            is ShizukuOperationResult.Failure -> res
        }

    fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit>
    fun injectLongPress(
        displayId: Int,
        x: Float,
        y: Float,
        durationMs: Long = MuseShizukuServiceCore.DEFAULT_LONG_PRESS_DURATION_MS,
    ): ShizukuOperationResult<Unit>
    fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): ShizukuOperationResult<Unit>

    fun injectKey(displayId: Int, keyCode: Int): ShizukuOperationResult<Unit>
    fun captureFrame(
        displayId: Int,
        maxWidth: Int = 720,
        quality: Int = 80,
    ): ShizukuOperationResult<ByteArray>

    fun dumpDisplayTreeViaUiAutomation(
        displayId: Int,
        maxNodes: Int = io.github.wonceylan.wishghost.service.UiTreeExtractor.DEFAULT_MAX_NODES,
        timeoutMs: Int = UiAutomationTreeFallbackCore.DEFAULT_TIMEOUT_MS,
    ): ShizukuOperationResult<UiAutomationTreeFallbackResult> =
        ShizukuOperationResult.Failure(
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = "UiAutomation 虚拟屏读树兜底未配置",
            status = ShizukuStatus.NOT_RUNNING,
        )

    fun listDisplayTasks(displayId: Int): ShizukuOperationResult<VirtualDisplayTasksPayload>

    fun switchTaskOnDisplay(
        displayId: Int,
        taskId: Int? = null,
        packageName: String? = null,
    ): ShizukuOperationResult<VirtualDisplaySwitchResult>

    fun probeMainDisplayFocusAndIme(): ShizukuOperationResult<MainDisplayFocusAndImeReport> =
        ShizukuOperationResult.Success(MainDisplayFocusAndImeReport(available = false))

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baseline: MainDisplayFocusAndImeReport? = null,
        allowFocusBounce: Boolean = true,
    ): ShizukuOperationResult<ImeBindingRecoveryReport> =
        ShizukuOperationResult.Success(
            ImeBindingRecoveryReport(
                virtualDisplayId = virtualDisplayId,
                attempted = false,
                recovered = false,
                skippedReason = "not_implemented",
            ),
        )

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baseline: MainDisplayFocusAndImeReport? = null,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean,
    ): ShizukuOperationResult<ImeBindingRecoveryReport> =
        recoverMainDisplayImeBinding(virtualDisplayId, baseline, allowFocusBounce)
}

/**
 * 第三阶段 Shizuku AppOps 直读接口。
 */
interface ShizukuAppOpsOperations {
    fun queryAppOps(
        packageName: String? = null,
        hours: Int = 24,
    ): ShizukuOperationResult<String>
}

/**
 * 息屏主动唤醒主屏接口（供 `device.wake` 动作应对 MIUI/HyperOS 息屏挂起）。
 */
interface ShizukuDeviceWakeOperations {
    fun wakeUpDevice(
        reason: String = DeviceWakeResult.DEFAULT_REASON,
        method: String = DeviceWakeResult.METHOD_AUTO,
        force: Boolean = false,
    ): ShizukuOperationResult<DeviceWakeResult>
}

/**
 * 纯逻辑状态判定与安全前置守卫（无 Android 运行时依赖，便于 JVM 单元测试）。
 */
object ShizukuStatusResolver {
    const val DEFAULT_DISPLAY_ID = 0
    const val CODE_NOT_IMPLEMENTED = "ERR_SHIZUKU_NOT_IMPLEMENTED"
    const val CODE_VERSION_MISMATCH = "ERR_SHIZUKU_VERSION_MISMATCH"
    const val CODE_LEGACY_SERVICE = "ERR_SHIZUKU_LEGACY_SERVICE"
    const val CODE_UNKNOWN_TRANSACTION = "ERR_SHIZUKU_UNKNOWN_TRANSACTION"
    const val CODE_CAPABILITY_UNSUPPORTED = "ERR_SHIZUKU_CAPABILITY_UNSUPPORTED"

    fun resolveStatus(
        binderAlive: Boolean,
        isPreV11: Boolean,
        permissionGranted: Boolean,
        managerInstalled: Boolean,
    ): ShizukuStatus {
        if (!binderAlive || isPreV11) {
            return if (managerInstalled) {
                ShizukuStatus.NOT_RUNNING
            } else {
                ShizukuStatus.NOT_INSTALLED
            }
        }
        return if (permissionGranted) {
            ShizukuStatus.READY
        } else {
            ShizukuStatus.UNAUTHORIZED
        }
    }

    fun buildInactiveMessage(status: ShizukuStatus, actionName: String): String {
        val reason = when (status) {
            ShizukuStatus.NOT_INSTALLED -> "未安装 Shizuku（not_installed）"
            ShizukuStatus.NOT_RUNNING -> "Shizuku 服务未运行或已掉线（not_running）"
            ShizukuStatus.UNAUTHORIZED -> "Shizuku 尚未授予本应用权限（unauthorized）"
            ShizukuStatus.READY -> "Shizuku 状态异常"
        }
        return "$reason，拒绝执行 $actionName，绝不静默回退主屏"
    }

    fun checkExecutionPrecondition(
        status: ShizukuStatus,
        actionName: String,
        displayId: Int? = null,
    ): ShizukuOperationResult.Failure? {
        if (status != ShizukuStatus.READY) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = buildInactiveMessage(status, actionName),
                status = status,
            )
        }
        if (displayId != null && displayId <= DEFAULT_DISPLAY_ID) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "禁止对主屏或无效 displayId=$displayId 执行 $actionName，必须指定独立虚拟屏（displayId > 0）",
                status = status,
            )
        }
        return null
    }

    private val KNOWN_BUSINESS_ERROR_CODES = listOf(
        ErrorCodes.ERR_BLACKLISTED_PACKAGE,
        ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
        ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
        ErrorCodes.ERR_HANDOFF_REQUIRED,
        ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
        ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
        ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
        ErrorCodes.ERR_FOREGROUND_CONFLICT,
        ErrorCodes.ERR_APP_NOT_FOUND,
        ErrorCodes.ERR_INVALID_PARAMS,
        ErrorCodes.ERR_GESTURE_FAILED,
        ErrorCodes.ERR_ACTION_FAILED,
        ErrorCodes.ERR_RELAY_TIMEOUT,
    )

    fun mapServiceThrowable(
        err: Throwable,
        actionName: String,
        statusBeforeCall: ShizukuStatus,
        statusAfterCall: ShizukuStatus,
    ): Pair<ShizukuOperationResult.Failure, Boolean> {
        val rawMsg = err.message?.trim().orEmpty()
        if (rawMsg.contains(CODE_UNKNOWN_TRANSACTION)) {
            return ShizukuOperationResult.Failure(
                code = CODE_UNKNOWN_TRANSACTION,
                message = rawMsg,
                status = statusBeforeCall,
            ) to false
        }
        val lowerMsg = rawMsg.lowercase()
        if (lowerMsg.contains("unknown transaction") ||
            err is NoSuchMethodError ||
            err is AbstractMethodError
        ) {
            return ShizukuOperationResult.Failure(
                code = CODE_LEGACY_SERVICE,
                message = "${ShizukuServiceHandshakeEvaluator.LEGACY_NO_VERSION_MESSAGE}（$actionName）",
                status = statusBeforeCall,
            ) to false
        }
        if (err is UnsupportedOperationException) {
            return ShizukuOperationResult.Failure(
                code = CODE_NOT_IMPLEMENTED,
                message = err.message ?: "$actionName 尚未实现",
                status = statusBeforeCall,
            ) to false
        }
        val matchedCode = KNOWN_BUSINESS_ERROR_CODES.firstOrNull { code ->
            rawMsg.startsWith("$code:") || rawMsg == code
        }
        if (matchedCode != null) {
            return ShizukuOperationResult.Failure(
                code = matchedCode,
                message = rawMsg.removePrefix("$matchedCode:").trim().ifEmpty { rawMsg },
                status = statusBeforeCall,
            ) to false
        }
        if (err is android.os.RemoteException || statusAfterCall != ShizukuStatus.READY) {
            val msg = "Shizuku UserService 调用 $actionName 异常（可能已掉线）：${rawMsg.ifEmpty { err.javaClass.simpleName }}，绝不回退主屏"
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = msg,
                status = statusAfterCall,
            ) to true
        }
        return ShizukuOperationResult.Failure(
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = rawMsg.ifEmpty { "$actionName 执行失败: ${err.javaClass.simpleName}" },
            status = statusBeforeCall,
        ) to false
    }
}

/**
 * UserService 自动绑定与等待协调器：
 * 当 Shizuku 已授权 READY 但 UserService 尚未绑定时，自动触发 bindUserService 并阻塞等待绑定完成（默认超时 10 秒）。
 */
internal class UserServiceBindCoordinator(
    private val serviceProvider: () -> IMuseShizukuService?,
    private val snapshotProvider: () -> ShizukuRuntimeSnapshot,
    private val triggerBind: () -> ShizukuOperationResult<Unit>,
    private val onBindTimeout: (actionName: String, timeoutMs: Long, status: ShizukuStatus) -> ShizukuOperationResult<IMuseShizukuService>,
    private val isMainThreadProvider: () -> Boolean = {
        runCatching { Looper.myLooper() == Looper.getMainLooper() }.getOrDefault(false)
    },
) {
    private val waitLock = ReentrantLock()
    private val waitCondition = waitLock.newCondition()

    fun signalStateChanged() {
        waitLock.withLock {
            waitCondition.signalAll()
        }
    }

    fun ensureBound(
        actionName: String,
        timeoutMs: Long = ShizukuManager.USER_SERVICE_BIND_TIMEOUT_MS,
    ): ShizukuOperationResult<IMuseShizukuService> {
        serviceProvider()?.let { return ShizukuOperationResult.Success(it) }

        val initialSnapshot = snapshotProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(initialSnapshot.status, actionName)?.let { failure ->
            return failure
        }

        if (isMainThreadProvider()) {
            if (initialSnapshot.userServiceBindState != UserServiceBindState.BINDING) {
                val bindRes = triggerBind()
                if (bindRes is ShizukuOperationResult.Failure) {
                    return bindRes
                }
                serviceProvider()?.let { return ShizukuOperationResult.Success(it) }
            }
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku UserService 正在绑定中，无法在主线程阻塞等待，拒绝执行 $actionName（绝不静默回退主屏）",
                status = initialSnapshot.status,
            )
        }

        val isStaleBinding = initialSnapshot.userServiceBindState == UserServiceBindState.BINDING &&
            initialSnapshot.updatedAtMs > 0L &&
            (System.currentTimeMillis() - initialSnapshot.updatedAtMs) >= timeoutMs.coerceAtLeast(1L)
        if (initialSnapshot.userServiceBindState != UserServiceBindState.BINDING || isStaleBinding) {
            val bindRes = triggerBind()
            if (bindRes is ShizukuOperationResult.Failure) {
                return bindRes
            }
            serviceProvider()?.let { return ShizukuOperationResult.Success(it) }
        }

        if (Thread.currentThread().isInterrupted) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "等待 Shizuku UserService 绑定被中断，拒绝执行 $actionName（绝不静默回退主屏）",
                status = initialSnapshot.status,
            )
        }

        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.coerceAtLeast(1L))
        waitLock.withLock {
            while (true) {
                serviceProvider()?.let { bound ->
                    return ShizukuOperationResult.Success(bound)
                }
                val snapshot = snapshotProvider()
                if (snapshot.status != ShizukuStatus.READY) {
                    return ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                        message = ShizukuStatusResolver.buildInactiveMessage(snapshot.status, actionName),
                        status = snapshot.status,
                    )
                }
                if (snapshot.userServiceBindState == UserServiceBindState.FAILED) {
                    return ShizukuOperationResult.Failure(
                        code = snapshot.lastErrorCode ?: ErrorCodes.ERR_SHIZUKU_INACTIVE,
                        message = snapshot.lastErrorMessage
                            ?: "绑定 Shizuku UserService 失败，拒绝执行 $actionName（绝不静默回退主屏）",
                        status = snapshot.status,
                    )
                }
                val remainingNs = deadlineNs - System.nanoTime()
                if (remainingNs <= 0L) {
                    break
                }
                try {
                    waitCondition.awaitNanos(remainingNs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                        message = "等待 Shizuku UserService 绑定被中断，拒绝执行 $actionName（绝不静默回退主屏）",
                        status = snapshot.status,
                    )
                }
            }
        }

        serviceProvider()?.let { bound ->
            return ShizukuOperationResult.Success(bound)
        }
        return onBindTimeout(actionName, timeoutMs, snapshotProvider().status)
    }
}

/**
 * 可测试的 Shizuku UserService 业务调用桥接层，统一承担前置状态检查、参数校验、
 * 自动绑定等待、Binder 调用与业务/掉线错误码映射。
 */
internal class ShizukuServiceBridge(
    private val refreshStatusProvider: () -> ShizukuStatus,
    private val serviceProvider: () -> IMuseShizukuService?,
    private val onError: (code: String, message: String, status: ShizukuStatus) -> Unit,
    private val autoBindServiceProvider: ((actionName: String, timeoutMs: Long) -> ShizukuOperationResult<IMuseShizukuService>)? = null,
    private val bindTimeoutMs: Long = ShizukuManager.USER_SERVICE_BIND_TIMEOUT_MS,
    private val processUidProvider: () -> Int? = { FakeContext.resolveProcessUid() },
    private val shizukuUidProvider: () -> Int? = { runCatching { Shizuku.getUid() }.getOrNull() },
    private val packagesForUid0Provider: () -> Pair<List<String>?, String?> = { null to null },
    private val uiAutomationIpcGraceMs: Long = DEFAULT_UIAUTOMATION_IPC_GRACE_MS,
    private val handshakeProvider: () -> UserServiceHandshakeResult? = { null },
    private val onHandshakeResult: ((UserServiceHandshakeResult) -> Unit)? = null,
    private val expectedServiceVersion: Int = ShizukuServiceContract.USER_SERVICE_VERSION,
    private val defaultIpcTimeoutMs: Long = DEFAULT_IPC_TIMEOUT_MS,
    private val appOpsIpcTimeoutMs: Long = APPOPS_IPC_TIMEOUT_MS,
) : ShizukuVirtualDisplayOperations, ShizukuAppOpsOperations, ShizukuBatteryStatsOperations, ShizukuDeviceWakeOperations, ShizukuAppLifecycleOperations, ShizukuSystemControlOperations, ShizukuShellExecOperations {

    companion object {
        internal const val DEFAULT_UIAUTOMATION_IPC_GRACE_MS = 1_500L
        internal const val DEFAULT_IPC_TIMEOUT_MS = 15_000L
        internal const val APPOPS_IPC_TIMEOUT_MS = 22_000L
        private val ipcThreadSeq = AtomicInteger(0)
        internal val sharedIpcExecutor = Executors.newCachedThreadPool { runnable ->
            Thread(runnable, "MuseShizukuIpc-${ipcThreadSeq.incrementAndGet()}").apply { isDaemon = true }
        }
    }

    private val json = Json {
        ignoreUnknownKeys = true
    }

    override fun handshake(): ShizukuOperationResult<UserServiceHandshakeResult> {
        return invokeServiceOperation(actionName = "handshake", displayId = null) { service ->
            val result = ShizukuServiceHandshakeEvaluator.performHandshake(
                service = service,
                expectedVersion = expectedServiceVersion,
            )
            onHandshakeResult?.invoke(result)
            when (result.status) {
                UserServiceHandshakeStatus.MATCHED -> ShizukuOperationResult.Success(result)
                UserServiceHandshakeStatus.VERSION_MISMATCH,
                UserServiceHandshakeStatus.LEGACY_NO_VERSION,
                UserServiceHandshakeStatus.FAILED,
                -> ShizukuOperationResult.Failure(
                    code = result.errorCode ?: ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = result.message ?: ShizukuServiceHandshakeEvaluator.LEGACY_NO_VERSION_MESSAGE,
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun ping(): ShizukuOperationResult<String> {
        return invokeServiceOperation(actionName = "ping", displayId = null) { service ->
            val response = service.ping()
            if (response.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService ping 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(response)
            }
        }
    }

    override fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
    ): ShizukuOperationResult<Int> {
        return when (val res = createVirtualDisplayWithReport(name, width, height, densityDpi)) {
            is ShizukuOperationResult.Success -> ShizukuOperationResult.Success(res.value.displayId)
            is ShizukuOperationResult.Failure -> res
        }
    }

    override fun createVirtualDisplayWithReport(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus = true)

    override fun createVirtualDisplayWithReport(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        createVirtualDisplayWithReport(
            name = name,
            width = width,
            height = height,
            densityDpi = densityDpi,
            ownFocus = ownFocus,
            imePolicyMode = HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE,
        )

    override fun createVirtualDisplayWithReport(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
        imePolicyMode: String,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "createVirtualDisplay")?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (name.isBlank() || width <= 0 || height <= 0 || densityDpi <= 0) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "createVirtualDisplay 参数非法：name 不可为空且 width/height/densityDpi 必须大于 0",
                status = status,
            )
        }
        val normalizedImePolicy = HiddenApiSupport.normalizeImePolicyMode(imePolicyMode)
            ?: return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "createVirtualDisplay 参数非法：ime_policy 仅支持 local 或 hide",
                status = status,
            )
        val result = invokeServiceOperation(actionName = "createVirtualDisplay", displayId = null) { service ->
            val rawJson = if (normalizedImePolicy == HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE) {
                if (ownFocus) {
                    service.createVirtualDisplayWithReport(name, width, height, densityDpi)
                } else {
                    service.createVirtualDisplayWithOptions(name, width, height, densityDpi, ownFocus)
                }
            } else {
                service.createVirtualDisplayWithImePolicy(name, width, height, densityDpi, ownFocus, normalizedImePolicy)
            }
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService createVirtualDisplay 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<VirtualDisplayCreateResult>(rawJson)
                }.fold(
                    onSuccess = { report ->
                        if (report.displayId > ShizukuStatusResolver.DEFAULT_DISPLAY_ID) {
                            ShizukuOperationResult.Success(report)
                        } else {
                            ShizukuOperationResult.Failure(
                                code = ErrorCodes.ERR_ACTION_FAILED,
                                message = "createVirtualDisplay 返回无效 displayId=${report.displayId}",
                                status = ShizukuStatus.READY,
                            )
                        }
                    },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析虚拟屏创建诊断结果失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
        return if (result is ShizukuOperationResult.Failure) {
            val shizukuUid = runCatching { shizukuUidProvider() }.getOrNull()
            val appUid = runCatching { processUidProvider() }.getOrNull()
            val (pkgs, pkgsErr) = runCatching { packagesForUid0Provider() }.getOrDefault(null to "query_failed")
            val fallbackPkg = shizukuUid?.let { FakeContext.currentPackageName(uid = it) }
            val enriched = ShellIdentityDiagnostics.appendAppSideDiagnosticsIfMissing(
                message = result.message,
                appProcessUid = appUid,
                shizukuUid = shizukuUid,
                fallbackPackageName = fallbackPkg,
                packagesForUid0 = pkgs,
                packagesForUid0Error = pkgsErr,
            )
            result.copy(message = enriched)
        } else {
            result
        }
    }

    override fun destroyVirtualDisplay(displayId: Int): ShizukuOperationResult<Unit> {
        return invokeServiceOperation(actionName = "destroyVirtualDisplay", displayId = displayId) { service ->
            val destroyed = service.destroyVirtualDisplay(displayId)
            if (destroyed) {
                ShizukuOperationResult.Success(Unit)
            } else {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "虚拟屏 displayId=$displayId 不存在或已销毁",
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun destroyVirtualDisplayWithReport(displayId: Int): ShizukuOperationResult<VirtualDisplayDestroyResult> {
        return destroyVirtualDisplayWithReport(displayId, migrateTasks = null)
    }

    override fun destroyVirtualDisplayWithReport(
        displayId: Int,
        migrateTasks: Boolean?,
    ): ShizukuOperationResult<VirtualDisplayDestroyResult> {
        return invokeServiceOperation(actionName = "destroyVirtualDisplay", displayId = displayId) { service ->
            parseDestroyVirtualDisplayWithReport(service, displayId, migrateTasks)
        }
    }

    override fun getActiveDisplayIds(): ShizukuOperationResult<List<Int>> {
        return invokeServiceOperation(actionName = "getActiveDisplayIds", displayId = null) { service ->
            parseActiveDisplayIds(service)
        }
    }

    fun getActiveDisplayIdsWithoutAutoBind(): ShizukuOperationResult<List<Int>> {
        return invokeServiceOperationIfBound(actionName = "getActiveDisplayIds", displayId = null) { service ->
            parseActiveDisplayIds(service)
        }
    }

    fun destroyVirtualDisplayWithReportWithoutAutoBind(
        displayId: Int,
        migrateTasks: Boolean? = null,
    ): ShizukuOperationResult<VirtualDisplayDestroyResult> {
        return invokeServiceOperationIfBound(actionName = "destroyVirtualDisplay", displayId = displayId) { service ->
            parseDestroyVirtualDisplayWithReport(service, displayId, migrateTasks)
        }
    }

    private fun parseActiveDisplayIds(service: IMuseShizukuService): ShizukuOperationResult<List<Int>> {
        val ids = service.getActiveDisplayIds() ?: IntArray(0)
        return ShizukuOperationResult.Success(
            ids.filter { it > ShizukuStatusResolver.DEFAULT_DISPLAY_ID }.sorted(),
        )
    }

    private fun parseDestroyVirtualDisplayWithReport(
        service: IMuseShizukuService,
        displayId: Int,
        migrateTasks: Boolean?,
    ): ShizukuOperationResult<VirtualDisplayDestroyResult> {
        val rawJson = if (migrateTasks == null) {
            service.destroyVirtualDisplayWithMigration(displayId)
        } else {
            val policy = if (migrateTasks) MuseShizukuServiceCore.MIGRATE_POLICY_ALL else MuseShizukuServiceCore.MIGRATE_POLICY_NONE
            service.destroyVirtualDisplayWithPolicy(displayId, policy)
        }
        return if (rawJson.isNullOrBlank()) {
            ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "UserService destroyVirtualDisplayWithMigration 返回空响应",
                status = ShizukuStatus.READY,
            )
        } else {
            runCatching {
                json.decodeFromString<VirtualDisplayDestroyResult>(rawJson)
            }.fold(
                onSuccess = { report ->
                    if (report.destroyed) {
                        ShizukuOperationResult.Success(report)
                    } else {
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_INVALID_PARAMS,
                            message = "虚拟屏 displayId=$displayId 不存在或已销毁",
                            status = ShizukuStatus.READY,
                        )
                    }
                },
                onFailure = { err ->
                    ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "解析虚拟屏销毁回迁结果失败: ${err.message ?: err.javaClass.simpleName}",
                        status = ShizukuStatus.READY,
                    )
                },
            )
        }
    }

    override fun getDisplayPowerState(displayId: Int): ShizukuOperationResult<VirtualDisplayPowerSnapshot> {
        return invokeServiceOperation(actionName = "getDisplayPowerState", displayId = displayId) { service ->
            val rawJson = service.getDisplayPowerState(displayId)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService getDisplayPowerState 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<VirtualDisplayPowerSnapshot>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析虚拟屏电源状态失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun wakeVirtualDisplayIfNeeded(displayId: Int): ShizukuOperationResult<VirtualDisplayWakeResult> {
        return invokeServiceOperation(actionName = "wakeVirtualDisplayIfNeeded", displayId = displayId) { service ->
            val rawJson = service.wakeVirtualDisplayIfNeeded(displayId)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService wakeVirtualDisplayIfNeeded 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<VirtualDisplayWakeResult>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析虚拟屏定向唤醒结果失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun launchAppOnDisplay(
        packageName: String,
        activityName: String?,
        displayId: Int,
    ): ShizukuOperationResult<Unit> =
        launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = false)

    override fun launchAppOnDisplay(
        packageName: String,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
    ): ShizukuOperationResult<Unit> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "launchAppOnDisplay", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        val pkg = packageName.trim()
        if (pkg.isEmpty()) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "launchAppOnDisplay 缺少有效的 packageName",
                status = status,
            )
        }
        if (io.github.wonceylan.wishghost.guard.SecurityBlacklist.isSelfPackage(pkg) ||
            io.github.wonceylan.wishghost.guard.SecurityBlacklist.isPackageBlacklisted(pkg)
        ) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标应用命中本地安全黑名单，拒绝在虚拟屏启动: $pkg",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "launchAppOnDisplay", displayId = displayId) { service ->
            val launched = service.launchAppOnDisplayWithOptions(pkg, activityName, displayId, keepTaskOnDestroy)
            if (launched) {
                ShizukuOperationResult.Success(Unit)
            } else {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "在虚拟屏 displayId=$displayId 启动应用 $pkg 失败",
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun launchAppOnDisplayWithReport(
        packageName: String,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
        focusMode: String,
    ): ShizukuOperationResult<VirtualDisplayLaunchResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "launchAppOnDisplay", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        val pkg = packageName.trim()
        if (pkg.isEmpty()) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "launchAppOnDisplay 缺少有效的 packageName",
                status = status,
            )
        }
        val normalizedMode = MuseShizukuServiceCore.normalizeFocusMode(focusMode)
            ?: return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "focus_mode 非法: $focusMode（允许值: ${MuseShizukuServiceCore.SUPPORTED_FOCUS_MODES.joinToString("/")}）",
                status = status,
            )
        if (io.github.wonceylan.wishghost.guard.SecurityBlacklist.isSelfPackage(pkg) ||
            io.github.wonceylan.wishghost.guard.SecurityBlacklist.isPackageBlacklisted(pkg)
        ) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标应用命中本地安全黑名单，拒绝在虚拟屏启动: $pkg",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "launchAppOnDisplay", displayId = displayId) { service ->
            val rawJson = service.launchAppOnDisplayWithFocusMode(
                pkg,
                activityName,
                displayId,
                keepTaskOnDestroy,
                normalizedMode,
            )
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService launchAppOnDisplayWithFocusMode 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<VirtualDisplayLaunchResult>(rawJson)
                }.fold(
                    onSuccess = { report ->
                        if (report.launched) {
                            ShizukuOperationResult.Success(report)
                        } else {
                            ShizukuOperationResult.Failure(
                                code = ErrorCodes.ERR_ACTION_FAILED,
                                message = "在虚拟屏 displayId=$displayId 启动应用 $pkg 失败",
                                status = ShizukuStatus.READY,
                            )
                        }
                    },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析虚拟屏启动焦点诊断结果失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "injectTap", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "injectTap 坐标 (x, y) 必须为非负有限数值",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "injectTap", displayId = displayId) { service ->
            val injected = service.injectTap(displayId, x, y)
            if (injected) {
                ShizukuOperationResult.Success(Unit)
            } else {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_GESTURE_FAILED,
                    message = "虚拟屏 displayId=$displayId 点击注入失败",
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun injectLongPress(
        displayId: Int,
        x: Float,
        y: Float,
        durationMs: Long,
    ): ShizukuOperationResult<Unit> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "injectLongPress", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f ||
            durationMs !in 1L..MuseShizukuServiceCore.MAX_SWIPE_DURATION_MS
        ) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "injectLongPress 坐标与 durationMs 参数非法",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "injectLongPress", displayId = displayId) { service ->
            val injected = service.injectLongPress(displayId, x, y, durationMs)
            if (injected) {
                ShizukuOperationResult.Success(Unit)
            } else {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_GESTURE_FAILED,
                    message = "虚拟屏 displayId=$displayId 长按注入失败",
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): ShizukuOperationResult<Unit> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "injectSwipe", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (!x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite() ||
            x1 < 0f || y1 < 0f || x2 < 0f || y2 < 0f || durationMs <= 0L
        ) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "injectSwipe 坐标与 durationMs 参数非法",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "injectSwipe", displayId = displayId) { service ->
            val injected = service.injectSwipe(displayId, x1, y1, x2, y2, durationMs)
            if (injected) {
                ShizukuOperationResult.Success(Unit)
            } else {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_GESTURE_FAILED,
                    message = "虚拟屏 displayId=$displayId 滑动注入失败",
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun injectKey(displayId: Int, keyCode: Int): ShizukuOperationResult<Unit> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "injectKey", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (keyCode <= 0) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "injectKey 需要提供有效 keyCode（> 0）",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "injectKey", displayId = displayId) { service ->
            val injected = service.injectKey(displayId, keyCode)
            if (injected) {
                ShizukuOperationResult.Success(Unit)
            } else {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 按键注入失败 (keyCode=$keyCode)",
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun captureFrame(
        displayId: Int,
        maxWidth: Int,
        quality: Int,
    ): ShizukuOperationResult<ByteArray> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "captureFrame", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (maxWidth < 0 || quality !in 1..100) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "captureFrame 参数非法：maxWidth>=0 且 quality 需在 1..100 之间",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "captureFrame", displayId = displayId) { service ->
            val frame = service.captureFrame(displayId, maxWidth, quality)
            if (frame != null && frame.isNotEmpty()) {
                ShizukuOperationResult.Success(frame)
            } else {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 暂无可用帧或截图失败",
                    status = ShizukuStatus.READY,
                )
            }
        }
    }

    override fun dumpDisplayTreeViaUiAutomation(
        displayId: Int,
        maxNodes: Int,
        timeoutMs: Int,
    ): ShizukuOperationResult<UiAutomationTreeFallbackResult> {
        val safeMax = maxNodes.coerceIn(1, io.github.wonceylan.wishghost.service.UiTreeExtractor.DEFAULT_MAX_NODES)
        val safeTimeout = UiAutomationTreeFallbackCore.clampTimeoutMs(timeoutMs)
        val ipcTimeoutMs = (safeTimeout.toLong() + uiAutomationIpcGraceMs.coerceAtLeast(0L)).coerceAtLeast(100L)
        return invokeServiceOperation(
            actionName = "dumpDisplayTreeViaUiAutomation",
            displayId = displayId,
            ipcTimeoutMs = null,
        ) { service ->
            val startedNs = System.nanoTime()
            val executor = Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "MuseUiAutomationIpc").apply { isDaemon = true }
            }
            val rawJson = try {
                val future = executor.submit<String?> {
                    service.dumpDisplayTreeViaUiAutomation(displayId, safeMax, safeTimeout)
                }
                try {
                    future.get(ipcTimeoutMs, TimeUnit.MILLISECONDS)
                } catch (_: TimeoutException) {
                    future.cancel(true)
                    val elapsed = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - startedNs).coerceAtLeast(0L))
                    return@invokeServiceOperation ShizukuOperationResult.Success(
                        UiAutomationTreeFallbackResult(
                            displayId = displayId,
                            ok = false,
                            errorCode = ErrorCodes.ERR_ACTION_FAILED,
                            errorMessage = "UiAutomation 兜底 IPC 调用超时（${ipcTimeoutMs}ms）",
                            timedOut = true,
                            elapsedMs = elapsed,
                            diagnostic = "ipc_timeout(${ipcTimeoutMs}ms)",
                        ),
                    )
                } catch (e: ExecutionException) {
                    throw (e.cause ?: e)
                }
            } finally {
                executor.shutdownNow()
            }
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService dumpDisplayTreeViaUiAutomation 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<UiAutomationTreeFallbackResult>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析 UiAutomation 读树兜底结果失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    fun startMirrorWithPipe(
        displayId: Int,
        writeFd: android.os.ParcelFileDescriptor,
        config: io.github.wonceylan.wishghost.mirror.MirrorEncoderConfig,
    ): ShizukuOperationResult<Boolean> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "startMirrorWithPipe", displayId)?.let { failure ->
            return failure
        }
        return invokeServiceOperation(actionName = "startMirrorWithPipe", displayId = displayId) { service ->
            val ok = service.startMirrorWithPipe(
                displayId,
                writeFd,
                config.width,
                config.height,
                config.fps,
                config.bitrateBps,
                config.autoOffTimeoutMs,
            )
            if (!ok) {
                ShizukuServiceHandshakeEvaluator.checkHandshakeCompatibility(
                    handshake = handshakeProvider(),
                    requiredCapability = ShizukuServiceContract.CAP_MIRROR_PIPE,
                    status = ShizukuStatus.READY,
                )?.let { return@invokeServiceOperation it }
            }
            ShizukuOperationResult.Success(ok)
        }
    }

    fun stopMirror(displayId: Int, reason: String = "manual"): ShizukuOperationResult<Boolean> {
        val status = refreshStatusProvider()
        if (status != ShizukuStatus.READY) {
            return ShizukuOperationResult.Success(false)
        }
        val service = serviceProvider() ?: return ShizukuOperationResult.Success(false)
        return runCatching {
            ShizukuOperationResult.Success(service.stopMirror(displayId, reason))
        }.getOrElse { err ->
            ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "stopMirror IPC 失败: ${err.message ?: err.javaClass.simpleName}",
                status = status,
            )
        }
    }

    fun requestMirrorKeyFrame(displayId: Int): ShizukuOperationResult<Boolean> {
        val service = serviceProvider() ?: return ShizukuOperationResult.Success(false)
        return runCatching {
            ShizukuOperationResult.Success(service.requestMirrorKeyFrame(displayId))
        }.getOrElse { err ->
            ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "requestMirrorKeyFrame IPC 失败: ${err.message ?: err.javaClass.simpleName}",
                status = refreshStatusProvider(),
            )
        }
    }

    fun getMirrorSnapshot(displayId: Int): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "getMirrorSnapshot", displayId)?.let { failure ->
            return failure
        }
        return invokeServiceOperation(actionName = "getMirrorSnapshot", displayId = displayId) { service ->
            ShizukuOperationResult.Success(service.getMirrorSnapshot(displayId) ?: "{}")
        }
    }

    fun attachMirrorOverlaySurface(
        displayId: Int,
        overlaySurface: android.view.Surface,
        width: Int,
        height: Int,
    ): ShizukuOperationResult<Boolean> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "attachMirrorOverlaySurface", displayId)?.let { failure ->
            return failure
        }
        return invokeServiceOperation(actionName = "attachMirrorOverlaySurface", displayId = displayId) { service ->
            val ok = service.attachMirrorOverlaySurface(displayId, overlaySurface, width, height)
            if (!ok) {
                ShizukuServiceHandshakeEvaluator.checkHandshakeCompatibility(
                    handshake = handshakeProvider(),
                    requiredCapability = ShizukuServiceContract.CAP_MIRROR_OVERLAY,
                    status = ShizukuStatus.READY,
                )?.let { return@invokeServiceOperation it }
            }
            ShizukuOperationResult.Success(ok)
        }
    }

    fun detachMirrorOverlaySurface(displayId: Int): ShizukuOperationResult<Boolean> {
        val status = refreshStatusProvider()
        if (status != ShizukuStatus.READY) {
            return ShizukuOperationResult.Success(false)
        }
        val service = serviceProvider() ?: return ShizukuOperationResult.Success(false)
        return runCatching {
            ShizukuOperationResult.Success(service.detachMirrorOverlaySurface(displayId))
        }.getOrElse { err ->
            ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "detachMirrorOverlaySurface IPC 失败: ${err.message ?: err.javaClass.simpleName}",
                status = status,
            )
        }
    }

    override fun wakeUpDevice(
        reason: String,
        method: String,
        force: Boolean,
    ): ShizukuOperationResult<DeviceWakeResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "device.wake", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        val normalizedMethod = method.trim().lowercase().ifEmpty { DeviceWakeResult.METHOD_AUTO }
        if (normalizedMethod !in DeviceWakeResult.ALLOWED_METHODS) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "device.wake 参数 method 非法：仅支持 auto / power_manager / keycode_wakeup",
                status = status,
            )
        }
        val safeReason = reason.trim()
            .ifEmpty { DeviceWakeResult.DEFAULT_REASON }
            .take(DeviceWakeResult.MAX_REASON_LENGTH)
        return invokeServiceOperation(actionName = "device.wake", displayId = null) { service ->
            val rawJson = service.wakeUpDevice(safeReason, normalizedMethod, force)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService wakeUpDevice 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<DeviceWakeResult>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析息屏唤醒结果失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun currentStatus(): ShizukuStatus = refreshStatusProvider()

    override fun forceStopPackage(packageName: String): ShizukuOperationResult<ShizukuForceStopResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "app.force_stop", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "app.force_stop", displayId = null) { service ->
            val rawJson = service.forceStopPackage(packageName)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService forceStopPackage 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching { json.decodeFromString<ShizukuForceStopResult>(rawJson) }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析 app.force_stop 响应失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun installApkFromPath(
        apkPath: String,
        expectedPackageName: String,
    ): ShizukuOperationResult<ShizukuPackageOpResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "app.install", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(
            actionName = "app.install",
            displayId = null,
            ipcTimeoutMs = maxOf(appOpsIpcTimeoutMs, 45_000L),
        ) { service ->
            val rawJson = service.installApkFromPath(apkPath, expectedPackageName)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService installApkFromPath 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching { json.decodeFromString<ShizukuPackageOpResult>(rawJson) }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析 app.install 响应失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun uninstallPackage(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "app.uninstall", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(
            actionName = "app.uninstall",
            displayId = null,
            ipcTimeoutMs = maxOf(appOpsIpcTimeoutMs, 25_000L),
        ) { service ->
            val rawJson = service.uninstallPackage(packageName)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService uninstallPackage 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching { json.decodeFromString<ShizukuPackageOpResult>(rawJson) }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析 app.uninstall 响应失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun clearPackageCache(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "app.clear_cache", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "app.clear_cache", displayId = null) { service ->
            val rawJson = service.clearPackageCache(packageName)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService clearPackageCache 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching { json.decodeFromString<ShizukuPackageOpResult>(rawJson) }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析 app.clear_cache 响应失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun executeWhitelistedFileOp(requestJson: String): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "file.op", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "file.op", displayId = null) { service ->
            val rawJson = service.executeWhitelistedFileOp(requestJson)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService executeWhitelistedFileOp 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun executeSystemSettingOp(requestJson: String): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "settings.op", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "settings.op", displayId = null) { service ->
            val rawJson = service.executeSystemSettingOp(requestJson)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService executeSystemSettingOp 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun executePermissionOp(requestJson: String): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "permission.op", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "permission.op", displayId = null) { service ->
            val rawJson = service.executePermissionOp(requestJson)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService executePermissionOp 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun executeDiagnosticQuery(requestJson: String): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "diagnostic.query", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "diagnostic.query", displayId = null) { service ->
            val rawJson = service.executeDiagnosticQuery(requestJson)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService executeDiagnosticQuery 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun executeReadonlyShellTemplate(requestJson: String): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "shell.readonly", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "shell.readonly", displayId = null) { service ->
            val rawJson = service.executeReadonlyShellTemplate(requestJson)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService executeReadonlyShellTemplate 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun executeShellCommand(requestJson: String): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "shell.exec", displayId = null)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        return invokeServiceOperation(actionName = "shell.exec", displayId = null) { service ->
            val rawJson = service.executeShellCommand(requestJson)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService executeShellCommand 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun queryAppOps(
        packageName: String?,
        hours: Int,
    ): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "queryAppOps")?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (hours <= 0) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "queryAppOps 参数非法：hours 必须为正整数",
                status = status,
            )
        }
        val normalizedPkg = packageName?.trim()?.takeIf { it.isNotEmpty() }
        if (packageName != null && normalizedPkg == null) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "queryAppOps 参数非法：packageName 不可为空白字符串",
                status = status,
            )
        }
        return invokeServiceOperation(
            actionName = "queryAppOps",
            displayId = null,
            ipcTimeoutMs = appOpsIpcTimeoutMs,
        ) { service ->
            val rawJson = service.queryAppOps(normalizedPkg, hours)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService queryAppOps 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun queryBatteryStats(
        packageName: String?,
        topN: Int,
    ): ShizukuOperationResult<String> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "queryBatteryStats")?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (topN !in BatteryStatsDumpParser.MIN_TOP_N..BatteryStatsDumpParser.MAX_TOP_N) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "queryBatteryStats 参数非法：top_n 必须在 ${BatteryStatsDumpParser.MIN_TOP_N}..${BatteryStatsDumpParser.MAX_TOP_N} 之间",
                status = status,
            )
        }
        val normalizedPkg = packageName?.trim()?.takeIf { it.isNotEmpty() }
        if (packageName != null && normalizedPkg == null) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "queryBatteryStats 参数非法：package_name 不可为空白字符串",
                status = status,
            )
        }
        return invokeServiceOperation(
            actionName = "queryBatteryStats",
            displayId = null,
            ipcTimeoutMs = appOpsIpcTimeoutMs,
        ) { service ->
            val rawJson = service.queryBatteryStats(normalizedPkg, topN)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService queryBatteryStats 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                ShizukuOperationResult.Success(rawJson)
            }
        }
    }

    override fun listDisplayTasks(displayId: Int): ShizukuOperationResult<VirtualDisplayTasksPayload> {
        return invokeServiceOperation(actionName = "listDisplayTasks", displayId = displayId) { service ->
            val rawJson = service.listDisplayTasks(displayId)
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService listDisplayTasks 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<VirtualDisplayTasksPayload>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析虚拟屏任务列表失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun switchTaskOnDisplay(
        displayId: Int,
        taskId: Int?,
        packageName: String?,
    ): ShizukuOperationResult<VirtualDisplaySwitchResult> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, "switchTaskOnDisplay", displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        if (taskId != null && taskId <= 0) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "switchTaskOnDisplay task_id 必须为正整数",
                status = status,
            )
        }
        val normalizedPkg = packageName?.trim()?.takeIf { it.isNotEmpty() }
        if (packageName != null && normalizedPkg == null) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "switchTaskOnDisplay package_name 不可为空白字符串",
                status = status,
            )
        }
        if (taskId == null && normalizedPkg == null) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "switchTaskOnDisplay 需要提供有效 task_id 或 package_name",
                status = status,
            )
        }
        if (normalizedPkg != null &&
            (io.github.wonceylan.wishghost.guard.SecurityBlacklist.isSelfPackage(normalizedPkg) ||
                io.github.wonceylan.wishghost.guard.SecurityBlacklist.isPackageBlacklisted(normalizedPkg))
        ) {
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标应用命中本地安全黑名单，拒绝切换至虚拟屏前台: $normalizedPkg",
                status = status,
            )
        }
        return invokeServiceOperation(actionName = "switchTaskOnDisplay", displayId = displayId) { service ->
            val rawJson = service.switchTaskOnDisplay(
                displayId,
                taskId ?: MuseShizukuServiceCore.UNSPECIFIED_TASK_ID,
                normalizedPkg,
            )
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService switchTaskOnDisplay 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<VirtualDisplaySwitchResult>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析虚拟屏任务切换响应失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun probeMainDisplayFocusAndIme(): ShizukuOperationResult<MainDisplayFocusAndImeReport> {
        return invokeServiceOperation(actionName = "probeMainDisplayFocusAndIme", displayId = null) { service ->
            val rawJson = service.probeMainDisplayFocusAndIme()
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService probeMainDisplayFocusAndIme 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<MainDisplayFocusAndImeReport>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析主屏焦点与 IME 状态探测结果失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baseline: MainDisplayFocusAndImeReport?,
        allowFocusBounce: Boolean,
    ): ShizukuOperationResult<ImeBindingRecoveryReport> =
        recoverMainDisplayImeBinding(
            virtualDisplayId = virtualDisplayId,
            baseline = baseline,
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = false,
        )

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baseline: MainDisplayFocusAndImeReport?,
        allowFocusBounce: Boolean,
        bounceOnImeInputHidden: Boolean,
    ): ShizukuOperationResult<ImeBindingRecoveryReport> {
        return invokeServiceOperation(actionName = "recoverMainDisplayImeBinding", displayId = virtualDisplayId) { service ->
            val baselineJson = baseline?.let { json.encodeToString(it) }
            val rawJson = if (!bounceOnImeInputHidden) {
                service.recoverMainDisplayImeBinding(virtualDisplayId, baselineJson, allowFocusBounce)
            } else {
                service.recoverMainDisplayImeBindingWithOptions(
                    virtualDisplayId,
                    baselineJson,
                    allowFocusBounce,
                    true,
                )
            }
            if (rawJson.isNullOrBlank()) {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "UserService recoverMainDisplayImeBinding 返回空响应",
                    status = ShizukuStatus.READY,
                )
            } else {
                runCatching {
                    json.decodeFromString<ImeBindingRecoveryReport>(rawJson)
                }.fold(
                    onSuccess = { ShizukuOperationResult.Success(it) },
                    onFailure = { err ->
                        ShizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "解析主屏 IME 绑定恢复结果失败: ${err.message ?: err.javaClass.simpleName}",
                            status = ShizukuStatus.READY,
                        )
                    },
                )
            }
        }
    }

    private inline fun <T> invokeServiceOperation(
        actionName: String,
        displayId: Int?,
        ipcTimeoutMs: Long? = defaultIpcTimeoutMs,
        crossinline binderCall: (IMuseShizukuService) -> ShizukuOperationResult<T>,
    ): ShizukuOperationResult<T> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, actionName, displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        val bound = serviceProvider() ?: run {
            val autoBind = autoBindServiceProvider
            if (autoBind == null) {
                val msg = "Shizuku UserService 尚未绑定，拒绝执行 $actionName（绝不静默回退主屏）"
                onError(ErrorCodes.ERR_SHIZUKU_INACTIVE, msg, status)
                return ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = msg,
                    status = status,
                )
            }
            when (val bindResult = autoBind(actionName, bindTimeoutMs)) {
                is ShizukuOperationResult.Success -> bindResult.value
                is ShizukuOperationResult.Failure -> {
                    onError(bindResult.code, bindResult.message, bindResult.status)
                    return bindResult
                }
            }
        }
        return invokeBoundCall(bound, actionName, status, ipcTimeoutMs, binderCall)
    }

    private inline fun <T> invokeServiceOperationIfBound(
        actionName: String,
        displayId: Int?,
        ipcTimeoutMs: Long? = defaultIpcTimeoutMs,
        crossinline binderCall: (IMuseShizukuService) -> ShizukuOperationResult<T>,
    ): ShizukuOperationResult<T> {
        val status = refreshStatusProvider()
        ShizukuStatusResolver.checkExecutionPrecondition(status, actionName, displayId)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }
        val bound = serviceProvider() ?: run {
            val msg = "Shizuku UserService 未绑定或已断开，跳过 $actionName（不自动重绑，不假装已销毁）"
            return ShizukuOperationResult.Failure(
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = msg,
                status = status,
            )
        }
        return invokeBoundCall(bound, actionName, status, ipcTimeoutMs, binderCall)
    }

    private inline fun <T> invokeBoundCall(
        bound: IMuseShizukuService,
        actionName: String,
        status: ShizukuStatus,
        ipcTimeoutMs: Long? = defaultIpcTimeoutMs,
        crossinline binderCall: (IMuseShizukuService) -> ShizukuOperationResult<T>,
    ): ShizukuOperationResult<T> {
        return runCatching {
            val effectiveTimeout = ipcTimeoutMs?.takeIf { it > 0L }
            if (effectiveTimeout == null) {
                binderCall(bound)
            } else {
                val future = sharedIpcExecutor.submit<ShizukuOperationResult<T>> {
                    binderCall(bound)
                }
                try {
                    future.get(effectiveTimeout, TimeUnit.MILLISECONDS)
                } catch (_: TimeoutException) {
                    future.cancel(true)
                    ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_RELAY_TIMEOUT,
                        message = "Shizuku UserService IPC 调用 $actionName 超时（>${effectiveTimeout}ms）",
                        status = status,
                    )
                } catch (_: InterruptedException) {
                    future.cancel(true)
                    Thread.currentThread().interrupt()
                    ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_RELAY_TIMEOUT,
                        message = "Shizuku UserService IPC 调用 $actionName 被中断",
                        status = status,
                    )
                } catch (e: ExecutionException) {
                    throw (e.cause ?: e)
                }
            }
        }.getOrElse { err ->
            val afterStatus = refreshStatusProvider()
            val (failure, isBinderInactive) = ShizukuStatusResolver.mapServiceThrowable(
                err = err,
                actionName = actionName,
                statusBeforeCall = status,
                statusAfterCall = afterStatus,
            )
            if (isBinderInactive) {
                onError(failure.code, failure.message, failure.status)
            }
            failure
        }
    }
}

/**
 * 第三阶段 Shizuku 生命周期、授权与 UserService 管理器。
 *
 * 严格约束：
 * 1. 检测 Shizuku 安装、Binder 在线与授权状态，映射到 not_installed / not_running / unauthorized / ready；
 * 2. 掉线、未运行或未授权时明确返回错误并记录到状态快照，绝不静默回退抢主屏；
 * 3. 已完整接线 ping / createVirtualDisplay / destroyVirtualDisplay / launchAppOnDisplay /
 *    injectTap / injectSwipe / injectKey / captureFrame 到 IMuseShizukuService。
 */
object ShizukuManager : ShizukuVirtualDisplayOperations, ShizukuAppOpsOperations, ShizukuBatteryStatsOperations, ShizukuDeviceWakeOperations, ShizukuAppLifecycleOperations, ShizukuSystemControlOperations, ShizukuShellExecOperations {

    const val SHIZUKU_MANAGER_PACKAGE = ShizukuProvider.MANAGER_APPLICATION_ID
    const val REQUEST_CODE_SHIZUKU_PERMISSION = 3001
    const val USER_SERVICE_BIND_TIMEOUT_MS = 10_000L
    // 工作区未提交改动已将版本从 13 升至 15（方法 29..34）；本次新增握手方法 35..36 与 onTransact 守卫，递增至 16。
    internal const val USER_SERVICE_VERSION = ShizukuServiceContract.USER_SERVICE_VERSION
    private const val USER_SERVICE_TAG = "muse_shizuku_service"
    private const val USER_SERVICE_PROCESS_SUFFIX = "shizuku"

    private val handshakeExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "MuseShizukuHandshake").apply { isDaemon = true }
    }

    private val lock = Any()
    private val _state = MutableStateFlow(ShizukuRuntimeSnapshot())
    val state: StateFlow<ShizukuRuntimeSnapshot> = _state.asStateFlow()

    @Volatile
    private var initialized = false

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var userService: IMuseShizukuService? = null

    @Volatile
    private var boundServiceArgs: Shizuku.UserServiceArgs? = null

    private val userServiceLostListeners = CopyOnWriteArraySet<(String) -> Unit>()

    fun addUserServiceLostListener(listener: (String) -> Unit) {
        userServiceLostListeners.add(listener)
    }

    fun removeUserServiceLostListener(listener: (String) -> Unit) {
        userServiceLostListeners.remove(listener)
    }

    private fun notifyUserServiceLost(reason: String) {
        for (listener in userServiceLostListeners) {
            runCatching { listener(reason) }
        }
    }

    private val bindCoordinator = UserServiceBindCoordinator(
        serviceProvider = { userService },
        snapshotProvider = { _state.value },
        triggerBind = {
            val ctx = appContext
            if (ctx == null) {
                val status = refreshStatusWithoutContext()
                val msg = "ShizukuManager 尚未初始化 Context，无法自动绑定 UserService（绝不静默回退主屏）"
                updateError(ErrorCodes.ERR_SHIZUKU_INACTIVE, msg, status)
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = msg,
                    status = status,
                )
            } else {
                bindUserService(ctx)
            }
        },
        onBindTimeout = { actionName, timeoutMs, fallbackStatus ->
            handleBindTimeout(actionName, timeoutMs, fallbackStatus)
        },
    )

    private val serviceBridge = ShizukuServiceBridge(
        refreshStatusProvider = ::refreshStatusWithoutContext,
        serviceProvider = { userService },
        onError = ::updateError,
        autoBindServiceProvider = { actionName, timeoutMs ->
            bindCoordinator.ensureBound(actionName, timeoutMs)
        },
        bindTimeoutMs = USER_SERVICE_BIND_TIMEOUT_MS,
        processUidProvider = { FakeContext.resolveProcessUid() },
        shizukuUidProvider = { runCatching { Shizuku.getUid() }.getOrNull() },
        packagesForUid0Provider = {
            val pm = runCatching { appContext?.packageManager }.getOrNull()
            if (pm == null) {
                null to "pm_null"
            } else {
                try {
                    pm.getPackagesForUid(0)?.toList() to null
                } catch (t: Throwable) {
                    null to "${t.javaClass.simpleName}:${t.message ?: "unknown"}"
                }
            }
        },
        handshakeProvider = { _state.value.handshake },
        onHandshakeResult = { result -> applyHandshakeResult(userService, result) },
    )

    private val binderReceivedListener = Shizuku.OnBinderReceivedListener {
        val ctx = appContext
        if (ctx != null) {
            refreshStatus(ctx)
        } else {
            refreshStatusWithoutContext()
        }
    }

    private val binderDeadListener = Shizuku.OnBinderDeadListener {
        var lost = false
        synchronized(lock) {
            val prev = _state.value
            lost = userService != null || prev.isUserServiceBound
            userService = null
            boundServiceArgs = null
            val installed = appContext?.let { isShizukuInstalled(it) } ?: false
            val nextStatus = if (installed) ShizukuStatus.NOT_RUNNING else ShizukuStatus.NOT_INSTALLED
            _state.value = ShizukuRuntimeSnapshot(
                status = nextStatus,
                userServiceBindState = UserServiceBindState.FAILED,
                lastErrorCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                lastErrorMessage = ShizukuStatusResolver.buildInactiveMessage(nextStatus, "Shizuku Binder"),
                updatedAtMs = System.currentTimeMillis(),
                handshake = null,
            )
        }
        bindCoordinator.signalStateChanged()
        if (lost) {
            notifyUserServiceLost("shizuku_binder_dead")
        }
    }

    private val permissionResultListener = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
        if (requestCode != REQUEST_CODE_SHIZUKU_PERMISSION) return@OnRequestPermissionResultListener
        val granted = grantResult == PackageManager.PERMISSION_GRANTED
        val ctx = appContext
        val status = if (ctx != null) refreshStatus(ctx) else refreshStatusWithoutContext()
        if (!granted) {
            updateError(
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "用户拒绝或取消了 Shizuku 授权，虚拟屏通道保持禁用，绝不静默回退主屏",
                status = status,
            )
        }
    }

    private val userServiceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val stub = service?.let { IMuseShizukuService.Stub.asInterface(it) }
            synchronized(lock) {
                userService = stub
                val current = _state.value
                val nextBindState = if (stub != null) {
                    UserServiceBindState.BOUND
                } else {
                    UserServiceBindState.FAILED
                }
                _state.value = current.copy(
                    userServiceBindState = nextBindState,
                    lastErrorCode = if (stub != null) null else ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    lastErrorMessage = if (stub != null) null else "UserService 连接返回空 Binder，绝不回退主屏",
                    updatedAtMs = System.currentTimeMillis(),
                    handshake = null,
                )
            }
            bindCoordinator.signalStateChanged()
            if (stub != null) {
                scheduleHandshakeAsync(stub)
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            synchronized(lock) {
                userService = null
                val currentStatus = evaluateLiveStatus(appContext)
                _state.value = ShizukuRuntimeSnapshot(
                    status = currentStatus,
                    userServiceBindState = UserServiceBindState.FAILED,
                    lastErrorCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    lastErrorMessage = "Shizuku UserService 已断开连接，已禁止虚拟屏操作且绝不静默回退主屏",
                    updatedAtMs = System.currentTimeMillis(),
                    handshake = null,
                )
            }
            bindCoordinator.signalStateChanged()
            notifyUserServiceLost("shizuku_user_service_disconnected")
        }
    }

    fun initialize(context: Context) {
        val appCtx = context.applicationContext
        appContext = appCtx
        if (!initialized) {
            synchronized(lock) {
                if (!initialized) {
                    runCatching {
                        Shizuku.addBinderReceivedListenerSticky(binderReceivedListener)
                        Shizuku.addBinderDeadListener(binderDeadListener)
                        Shizuku.addRequestPermissionResultListener(permissionResultListener)
                    }
                    initialized = true
                }
            }
        }
        val status = refreshStatus(appCtx)
        val bound = userService
        if (status == ShizukuStatus.READY && bound != null) {
            scheduleHandshakeAsync(bound)
        }
    }

    private fun scheduleHandshakeAsync(bound: IMuseShizukuService) {
        runCatching {
            handshakeExecutor.execute {
                if (userService !== bound) return@execute
                val result = ShizukuServiceHandshakeEvaluator.performHandshake(
                    service = bound,
                    expectedVersion = USER_SERVICE_VERSION,
                )
                applyHandshakeResult(bound, result)
            }
        }
    }

    private fun applyHandshakeResult(
        bound: IMuseShizukuService?,
        result: UserServiceHandshakeResult,
    ) {
        synchronized(lock) {
            if (bound != null && userService !== bound) return
            val prev = _state.value
            val isHandshakeError = prev.lastErrorCode == ShizukuStatusResolver.CODE_VERSION_MISMATCH ||
                prev.lastErrorCode == ShizukuStatusResolver.CODE_LEGACY_SERVICE
            val nextErrorCode = when (result.status) {
                UserServiceHandshakeStatus.MATCHED -> if (isHandshakeError) null else prev.lastErrorCode
                UserServiceHandshakeStatus.VERSION_MISMATCH,
                UserServiceHandshakeStatus.LEGACY_NO_VERSION,
                UserServiceHandshakeStatus.FAILED,
                -> result.errorCode
            }
            val nextErrorMsg = when (result.status) {
                UserServiceHandshakeStatus.MATCHED -> if (isHandshakeError) null else prev.lastErrorMessage
                UserServiceHandshakeStatus.VERSION_MISMATCH,
                UserServiceHandshakeStatus.LEGACY_NO_VERSION,
                UserServiceHandshakeStatus.FAILED,
                -> result.message
            }
            _state.value = prev.copy(
                lastErrorCode = nextErrorCode,
                lastErrorMessage = nextErrorMsg,
                updatedAtMs = System.currentTimeMillis(),
                handshake = result,
            )
        }
    }

    fun isShizukuInstalled(context: Context): Boolean {
        val pm = context.applicationContext.packageManager
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(SHIZUKU_MANAGER_PACKAGE, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(SHIZUKU_MANAGER_PACKAGE, 0)
            }
            true
        }.getOrDefault(false)
    }

    fun isShizukuRunning(): Boolean {
        return runCatching { Shizuku.pingBinder() }.getOrDefault(false)
    }

    fun isAuthorized(): Boolean {
        if (!isShizukuRunning()) return false
        val preV11 = runCatching { Shizuku.isPreV11() }.getOrDefault(true)
        if (preV11) return false
        return runCatching {
            Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
    }

    fun refreshStatus(context: Context): ShizukuStatus {
        val appCtx = context.applicationContext
        appContext = appCtx
        return updateSnapshot(evaluateLiveStatus(appCtx))
    }

    private fun refreshStatusWithoutContext(): ShizukuStatus {
        return updateSnapshot(evaluateLiveStatus(appContext))
    }

    private fun evaluateLiveStatus(context: Context?): ShizukuStatus {
        val binderAlive = isShizukuRunning()
        val isPreV11 = if (binderAlive) {
            runCatching { Shizuku.isPreV11() }.getOrDefault(true)
        } else {
            false
        }
        val permissionGranted = if (binderAlive && !isPreV11) {
            runCatching {
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
            }.getOrDefault(false)
        } else {
            false
        }
        val managerInstalled = context?.let { isShizukuInstalled(it) } ?: false
        return ShizukuStatusResolver.resolveStatus(
            binderAlive = binderAlive,
            isPreV11 = isPreV11,
            permissionGranted = permissionGranted,
            managerInstalled = managerInstalled,
        )
    }

    private fun updateSnapshot(nextStatus: ShizukuStatus): ShizukuStatus {
        var lost = false
        synchronized(lock) {
            val prev = _state.value
            val wasReadyOrBound = prev.status == ShizukuStatus.READY || prev.isUserServiceBound
            if (nextStatus != ShizukuStatus.READY) {
                lost = userService != null || prev.isUserServiceBound
                userService = null
                boundServiceArgs = null
            }
            val nextBindState = when {
                nextStatus != ShizukuStatus.READY && prev.userServiceBindState == UserServiceBindState.BOUND ->
                    UserServiceBindState.FAILED
                nextStatus != ShizukuStatus.READY -> UserServiceBindState.UNBOUND
                userService != null -> UserServiceBindState.BOUND
                else -> prev.userServiceBindState
            }
            val nextErrorCode = when {
                nextStatus == ShizukuStatus.READY && prev.lastErrorCode == ErrorCodes.ERR_SHIZUKU_INACTIVE -> null
                nextStatus != ShizukuStatus.READY && wasReadyOrBound -> ErrorCodes.ERR_SHIZUKU_INACTIVE
                else -> prev.lastErrorCode
            }
            val nextErrorMsg = when {
                nextStatus == ShizukuStatus.READY && prev.lastErrorCode == ErrorCodes.ERR_SHIZUKU_INACTIVE -> null
                nextStatus != ShizukuStatus.READY && wasReadyOrBound ->
                    ShizukuStatusResolver.buildInactiveMessage(nextStatus, "Shizuku 通道")
                else -> prev.lastErrorMessage
            }
            _state.value = ShizukuRuntimeSnapshot(
                status = nextStatus,
                userServiceBindState = nextBindState,
                lastErrorCode = nextErrorCode,
                lastErrorMessage = nextErrorMsg,
                updatedAtMs = System.currentTimeMillis(),
                handshake = if (nextStatus == ShizukuStatus.READY && userService != null) prev.handshake else null,
            )
        }
        if (nextStatus != ShizukuStatus.READY) {
            bindCoordinator.signalStateChanged()
        }
        if (lost) {
            notifyUserServiceLost("shizuku_status_${nextStatus.wireValue}")
        }
        return nextStatus
    }

    fun requestPermission(
        context: Context,
        requestCode: Int = REQUEST_CODE_SHIZUKU_PERMISSION,
    ): ShizukuPermissionRequestResult {
        initialize(context)
        return when (val status = refreshStatus(context)) {
            ShizukuStatus.NOT_INSTALLED -> {
                val msg = ShizukuStatusResolver.buildInactiveMessage(status, "申请 Shizuku 授权")
                updateError(ErrorCodes.ERR_SHIZUKU_INACTIVE, msg, status)
                ShizukuPermissionRequestResult.NotInstalled(msg)
            }
            ShizukuStatus.NOT_RUNNING -> {
                val msg = ShizukuStatusResolver.buildInactiveMessage(status, "申请 Shizuku 授权")
                updateError(ErrorCodes.ERR_SHIZUKU_INACTIVE, msg, status)
                ShizukuPermissionRequestResult.NotRunning(msg)
            }
            ShizukuStatus.READY -> ShizukuPermissionRequestResult.AlreadyGranted
            ShizukuStatus.UNAUTHORIZED -> {
                val shouldRationale = runCatching { Shizuku.shouldShowRequestPermissionRationale() }
                    .getOrDefault(false)
                if (shouldRationale) {
                    val msg = "此前已拒绝 Shizuku 授权，请前往 Shizuku 应用手动允许 WishGhost"
                    updateError(ErrorCodes.ERR_SHIZUKU_INACTIVE, msg, status)
                    ShizukuPermissionRequestResult.ShouldOpenManager(msg)
                } else {
                    runCatching {
                        Shizuku.requestPermission(requestCode)
                    }.fold(
                        onSuccess = { ShizukuPermissionRequestResult.Requested },
                        onFailure = { err ->
                            val msg = "请求 Shizuku 授权失败：${err.message ?: err.javaClass.simpleName}"
                            updateError(ErrorCodes.ERR_SHIZUKU_INACTIVE, msg, status)
                            ShizukuPermissionRequestResult.Error(msg)
                        },
                    )
                }
            }
        }
    }

    fun bindUserService(context: Context): ShizukuOperationResult<Unit> {
        initialize(context)
        val status = refreshStatus(context)
        ShizukuStatusResolver.checkExecutionPrecondition(status, "bindUserService")?.let { failure ->
            updateError(failure.code, failure.message, failure.status)
            return failure
        }

        if (userService != null) {
            return ShizukuOperationResult.Success(Unit)
        }

        val appCtx = context.applicationContext
        val isDebuggable = (appCtx.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val args = Shizuku.UserServiceArgs(
            ComponentName(appCtx, MuseShizukuUserService::class.java),
        )
            .daemon(false)
            .processNameSuffix(USER_SERVICE_PROCESS_SUFFIX)
            .tag(USER_SERVICE_TAG)
            .version(USER_SERVICE_VERSION)
            .debuggable(isDebuggable)

        synchronized(lock) {
            boundServiceArgs = args
            _state.value = _state.value.copy(
                userServiceBindState = UserServiceBindState.BINDING,
                lastErrorCode = null,
                lastErrorMessage = null,
                updatedAtMs = System.currentTimeMillis(),
            )
        }

        return runCatching {
            Shizuku.bindUserService(args, userServiceConnection)
        }.fold(
            onSuccess = { ShizukuOperationResult.Success(Unit) },
            onFailure = { err ->
                val msg = "绑定 Shizuku UserService 失败：${err.message ?: err.javaClass.simpleName}（绝不回退主屏）"
                synchronized(lock) {
                    userService = null
                    boundServiceArgs = null
                    _state.value = _state.value.copy(
                        userServiceBindState = UserServiceBindState.FAILED,
                        lastErrorCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                        lastErrorMessage = msg,
                        updatedAtMs = System.currentTimeMillis(),
                    )
                }
                bindCoordinator.signalStateChanged()
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = msg,
                    status = status,
                )
            },
        )
    }

    fun unbindUserService(context: Context) {
        val appCtx = context.applicationContext
        var hadService = false
        val args = synchronized(lock) {
            val currentArgs = boundServiceArgs
            hadService = userService != null || _state.value.isUserServiceBound
            userService = null
            boundServiceArgs = null
            currentArgs
        } ?: Shizuku.UserServiceArgs(
            ComponentName(appCtx, MuseShizukuUserService::class.java),
        )
            .tag(USER_SERVICE_TAG)
            .processNameSuffix(USER_SERVICE_PROCESS_SUFFIX)
            .version(USER_SERVICE_VERSION)

        runCatching {
            Shizuku.unbindUserService(args, userServiceConnection, true)
        }
        synchronized(lock) {
            _state.value = _state.value.copy(
                userServiceBindState = UserServiceBindState.UNBOUND,
                updatedAtMs = System.currentTimeMillis(),
                handshake = null,
            )
        }
        bindCoordinator.signalStateChanged()
        if (hadService) {
            notifyUserServiceLost("shizuku_user_service_unbound")
        }
    }

    override fun handshake(): ShizukuOperationResult<UserServiceHandshakeResult> = serviceBridge.handshake()

    override fun ping(): ShizukuOperationResult<String> = serviceBridge.ping()

    override fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
    ): ShizukuOperationResult<Int> = serviceBridge.createVirtualDisplay(name, width, height, densityDpi)

    override fun createVirtualDisplayWithReport(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        serviceBridge.createVirtualDisplayWithReport(name, width, height, densityDpi)

    override fun createVirtualDisplayWithReport(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        serviceBridge.createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus)

    override fun createVirtualDisplayWithReport(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
        imePolicyMode: String,
    ): ShizukuOperationResult<VirtualDisplayCreateResult> =
        serviceBridge.createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus, imePolicyMode)

    override fun destroyVirtualDisplay(displayId: Int): ShizukuOperationResult<Unit> =
        serviceBridge.destroyVirtualDisplay(displayId)

    override fun getActiveDisplayIds(): ShizukuOperationResult<List<Int>> =
        serviceBridge.getActiveDisplayIds()

    fun isUserServiceBound(): Boolean = userService != null && _state.value.isReady

    fun getActiveDisplayIdsWithoutAutoBind(): ShizukuOperationResult<List<Int>> =
        serviceBridge.getActiveDisplayIdsWithoutAutoBind()

    fun destroyVirtualDisplayWithReportWithoutAutoBind(
        displayId: Int,
        migrateTasks: Boolean? = null,
    ): ShizukuOperationResult<VirtualDisplayDestroyResult> =
        serviceBridge.destroyVirtualDisplayWithReportWithoutAutoBind(displayId, migrateTasks)

    fun destroyAllActiveVirtualDisplays(
        trackedDisplayIds: Set<Int>,
        reason: String,
        onDisplayReleased: (Int) -> Unit = {},
    ): VirtualDisplayDestroyAllReport = VirtualDisplayPauseDestroyCoordinator.destroyAll(
        trackedDisplayIds = trackedDisplayIds,
        reason = reason,
        isChannelReadyAndBound = { isUserServiceBound() },
        unboundReasonProvider = {
            val snap = _state.value
            if (snap.status != ShizukuStatus.READY) {
                ShizukuStatusResolver.buildInactiveMessage(snap.status, "destroyAllVirtualDisplays")
            } else {
                "Shizuku UserService ${snap.userServiceBindState.displayNameZh}"
            }
        },
        queryRemoteActiveDisplayIds = { serviceBridge.getActiveDisplayIdsWithoutAutoBind() },
        destroySingleDisplay = { displayId, migrateTasks ->
            serviceBridge.destroyVirtualDisplayWithReportWithoutAutoBind(displayId, migrateTasks)
        },
        onDisplayReleased = onDisplayReleased,
    )

    override fun destroyVirtualDisplayWithReport(displayId: Int): ShizukuOperationResult<VirtualDisplayDestroyResult> =
        serviceBridge.destroyVirtualDisplayWithReport(displayId)

    override fun destroyVirtualDisplayWithReport(
        displayId: Int,
        migrateTasks: Boolean?,
    ): ShizukuOperationResult<VirtualDisplayDestroyResult> =
        serviceBridge.destroyVirtualDisplayWithReport(displayId, migrateTasks)

    override fun getDisplayPowerState(displayId: Int): ShizukuOperationResult<VirtualDisplayPowerSnapshot> =
        serviceBridge.getDisplayPowerState(displayId)

    override fun wakeVirtualDisplayIfNeeded(displayId: Int): ShizukuOperationResult<VirtualDisplayWakeResult> =
        serviceBridge.wakeVirtualDisplayIfNeeded(displayId)

    override fun launchAppOnDisplay(
        packageName: String,
        activityName: String?,
        displayId: Int,
    ): ShizukuOperationResult<Unit> = serviceBridge.launchAppOnDisplay(packageName, activityName, displayId)

    override fun launchAppOnDisplay(
        packageName: String,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
    ): ShizukuOperationResult<Unit> =
        serviceBridge.launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy)

    override fun launchAppOnDisplayWithReport(
        packageName: String,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
        focusMode: String,
    ): ShizukuOperationResult<VirtualDisplayLaunchResult> =
        serviceBridge.launchAppOnDisplayWithReport(packageName, activityName, displayId, keepTaskOnDestroy, focusMode)

    override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> =
        serviceBridge.injectTap(displayId, x, y)

    override fun injectLongPress(
        displayId: Int,
        x: Float,
        y: Float,
        durationMs: Long,
    ): ShizukuOperationResult<Unit> = serviceBridge.injectLongPress(displayId, x, y, durationMs)

    override fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): ShizukuOperationResult<Unit> = serviceBridge.injectSwipe(displayId, x1, y1, x2, y2, durationMs)

    override fun injectKey(displayId: Int, keyCode: Int): ShizukuOperationResult<Unit> =
        serviceBridge.injectKey(displayId, keyCode)

    override fun captureFrame(
        displayId: Int,
        maxWidth: Int,
        quality: Int,
    ): ShizukuOperationResult<ByteArray> = serviceBridge.captureFrame(displayId, maxWidth, quality)

    override fun dumpDisplayTreeViaUiAutomation(
        displayId: Int,
        maxNodes: Int,
        timeoutMs: Int,
    ): ShizukuOperationResult<UiAutomationTreeFallbackResult> =
        serviceBridge.dumpDisplayTreeViaUiAutomation(displayId, maxNodes, timeoutMs)

    override fun wakeUpDevice(
        reason: String,
        method: String,
        force: Boolean,
    ): ShizukuOperationResult<DeviceWakeResult> =
        serviceBridge.wakeUpDevice(reason, method, force)

    override fun currentStatus(): ShizukuStatus = serviceBridge.currentStatus()

    override fun forceStopPackage(packageName: String): ShizukuOperationResult<ShizukuForceStopResult> =
        serviceBridge.forceStopPackage(packageName)

    override fun installApkFromPath(
        apkPath: String,
        expectedPackageName: String,
    ): ShizukuOperationResult<ShizukuPackageOpResult> =
        serviceBridge.installApkFromPath(apkPath, expectedPackageName)

    override fun uninstallPackage(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> =
        serviceBridge.uninstallPackage(packageName)

    override fun clearPackageCache(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> =
        serviceBridge.clearPackageCache(packageName)

    override fun executeWhitelistedFileOp(requestJson: String): ShizukuOperationResult<String> =
        serviceBridge.executeWhitelistedFileOp(requestJson)

    override fun executeSystemSettingOp(requestJson: String): ShizukuOperationResult<String> =
        serviceBridge.executeSystemSettingOp(requestJson)

    override fun executePermissionOp(requestJson: String): ShizukuOperationResult<String> =
        serviceBridge.executePermissionOp(requestJson)

    override fun executeDiagnosticQuery(requestJson: String): ShizukuOperationResult<String> =
        serviceBridge.executeDiagnosticQuery(requestJson)

    override fun executeReadonlyShellTemplate(requestJson: String): ShizukuOperationResult<String> =
        serviceBridge.executeReadonlyShellTemplate(requestJson)

    override fun executeShellCommand(requestJson: String): ShizukuOperationResult<String> =
        serviceBridge.executeShellCommand(requestJson)

    fun startMirrorWithPipe(
        displayId: Int,
        writeFd: android.os.ParcelFileDescriptor,
        config: io.github.wonceylan.wishghost.mirror.MirrorEncoderConfig,
    ): ShizukuOperationResult<Boolean> =
        serviceBridge.startMirrorWithPipe(displayId, writeFd, config)

    fun stopMirror(displayId: Int, reason: String = "manual"): ShizukuOperationResult<Boolean> =
        serviceBridge.stopMirror(displayId, reason)

    fun requestMirrorKeyFrame(displayId: Int): ShizukuOperationResult<Boolean> =
        serviceBridge.requestMirrorKeyFrame(displayId)

    fun getMirrorSnapshot(displayId: Int): ShizukuOperationResult<String> =
        serviceBridge.getMirrorSnapshot(displayId)

    fun attachMirrorOverlaySurface(
        displayId: Int,
        overlaySurface: android.view.Surface,
        width: Int,
        height: Int,
    ): ShizukuOperationResult<Boolean> =
        serviceBridge.attachMirrorOverlaySurface(displayId, overlaySurface, width, height)

    fun detachMirrorOverlaySurface(displayId: Int): ShizukuOperationResult<Boolean> =
        serviceBridge.detachMirrorOverlaySurface(displayId)

    override fun queryAppOps(
        packageName: String?,
        hours: Int,
    ): ShizukuOperationResult<String> = serviceBridge.queryAppOps(packageName, hours)

    override fun queryBatteryStats(
        packageName: String?,
        topN: Int,
    ): ShizukuOperationResult<String> = serviceBridge.queryBatteryStats(packageName, topN)

    override fun listDisplayTasks(displayId: Int): ShizukuOperationResult<VirtualDisplayTasksPayload> =
        serviceBridge.listDisplayTasks(displayId)

    override fun switchTaskOnDisplay(
        displayId: Int,
        taskId: Int?,
        packageName: String?,
    ): ShizukuOperationResult<VirtualDisplaySwitchResult> =
        serviceBridge.switchTaskOnDisplay(displayId, taskId, packageName)

    override fun probeMainDisplayFocusAndIme(): ShizukuOperationResult<MainDisplayFocusAndImeReport> =
        serviceBridge.probeMainDisplayFocusAndIme()

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baseline: MainDisplayFocusAndImeReport?,
        allowFocusBounce: Boolean,
    ): ShizukuOperationResult<ImeBindingRecoveryReport> =
        serviceBridge.recoverMainDisplayImeBinding(virtualDisplayId, baseline, allowFocusBounce)

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baseline: MainDisplayFocusAndImeReport?,
        allowFocusBounce: Boolean,
        bounceOnImeInputHidden: Boolean,
    ): ShizukuOperationResult<ImeBindingRecoveryReport> =
        serviceBridge.recoverMainDisplayImeBinding(
            virtualDisplayId,
            baseline,
            allowFocusBounce,
            bounceOnImeInputHidden,
        )

    private fun handleBindTimeout(
        actionName: String,
        timeoutMs: Long,
        fallbackStatus: ShizukuStatus,
    ): ShizukuOperationResult<IMuseShizukuService> {
        val currentStatus = appContext?.let { refreshStatus(it) } ?: fallbackStatus
        val timeoutSec = (timeoutMs / 1000L).coerceAtLeast(1L)
        val msg = "自动绑定 Shizuku UserService 超时（${timeoutSec}s），拒绝执行 $actionName（绝不静默回退主屏）"
        synchronized(lock) {
            userService?.let { bound ->
                return ShizukuOperationResult.Success(bound)
            }
            _state.value = _state.value.copy(
                status = currentStatus,
                userServiceBindState = UserServiceBindState.FAILED,
                lastErrorCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                lastErrorMessage = msg,
                updatedAtMs = System.currentTimeMillis(),
            )
        }
        bindCoordinator.signalStateChanged()
        return ShizukuOperationResult.Failure(
            code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
            message = msg,
            status = currentStatus,
        )
    }

    private fun updateError(code: String, message: String, status: ShizukuStatus) {
        synchronized(lock) {
            _state.value = _state.value.copy(
                status = status,
                lastErrorCode = code,
                lastErrorMessage = message,
                updatedAtMs = System.currentTimeMillis(),
            )
        }
    }
}
