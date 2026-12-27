package io.github.wonceylan.wishghost.dhizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.RemoteException
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.UserServiceBindState
import io.github.wonceylan.wishghost.update.SilentInstallResult
import io.github.wonceylan.wishghost.update.SilentPackageInstaller
import com.rosan.dhizuku.api.Dhizuku
import com.rosan.dhizuku.api.DhizukuRequestPermissionListener
import com.rosan.dhizuku.api.DhizukuUserServiceArgs
import com.rosan.dhizuku.api.DhizukuUserServiceError
import com.rosan.dhizuku.api.DhizukuUserServiceErrorListener
import com.rosan.dhizuku.shared.DhizukuVariables
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Dhizuku 四态运行状态（未安装 / 未激活 / 未授权 / 已授权）。
 */
enum class DhizukuStatus(
    val wireValue: String,
    val displayNameZh: String,
) {
    NOT_INSTALLED("not_installed", "未安装"),
    NOT_ACTIVE("not_active", "未激活"),
    UNAUTHORIZED("unauthorized", "未授权"),
    AUTHORIZED("authorized", "已授权"),
}

data class DhizukuRuntimeSnapshot(
    val status: DhizukuStatus = DhizukuStatus.NOT_INSTALLED,
    val userServiceBindState: UserServiceBindState = UserServiceBindState.UNBOUND,
    val ownerPackageName: String? = null,
    val selfUninstallBlocked: Boolean? = null,
    val lastErrorCode: String? = null,
    val lastErrorMessage: String? = null,
    val updatedAtMs: Long = 0L,
) {
    val isAuthorized: Boolean
        get() = status == DhizukuStatus.AUTHORIZED

    val isUserServiceBound: Boolean
        get() = userServiceBindState == UserServiceBindState.BOUND
}

sealed class DhizukuOperationResult<out T> {
    data class Success<T>(val value: T) : DhizukuOperationResult<T>()
    data class Failure(
        val code: String,
        val message: String,
        val status: DhizukuStatus,
    ) : DhizukuOperationResult<Nothing>()
}

sealed class DhizukuPermissionRequestResult {
    data object AlreadyGranted : DhizukuPermissionRequestResult()
    data object Requested : DhizukuPermissionRequestResult()
    data class NotInstalled(val message: String) : DhizukuPermissionRequestResult()
    data class NotActive(val message: String) : DhizukuPermissionRequestResult()
    data class Error(val message: String) : DhizukuPermissionRequestResult()
}

interface DhizukuDevicePolicyOperations {
    fun currentStatus(): DhizukuStatus
    fun setPackageSuspended(packageName: String, suspended: Boolean): DhizukuOperationResult<Unit>
    fun setPackageHidden(packageName: String, hidden: Boolean): DhizukuOperationResult<Unit>
    fun setUninstallBlocked(packageName: String, blocked: Boolean): DhizukuOperationResult<Boolean>
    fun isUninstallBlocked(packageName: String): DhizukuOperationResult<Boolean>
}

/**
 * 纯逻辑 Dhizuku 状态判定与错误映射器（便于 JVM 单元测试）。
 */
object DhizukuStatusResolver {

    fun resolveStatus(
        managerInstalled: Boolean,
        deviceOwnerActive: Boolean,
        binderAlive: Boolean,
        permissionGranted: Boolean,
    ): DhizukuStatus {
        if (!managerInstalled) {
            return DhizukuStatus.NOT_INSTALLED
        }
        if (!deviceOwnerActive || !binderAlive) {
            return DhizukuStatus.NOT_ACTIVE
        }
        return if (permissionGranted) {
            DhizukuStatus.AUTHORIZED
        } else {
            DhizukuStatus.UNAUTHORIZED
        }
    }

    fun buildUnavailableMessage(status: DhizukuStatus, actionName: String): String {
        val reason = when (status) {
            DhizukuStatus.NOT_INSTALLED -> "未安装 Dhizuku（not_installed）"
            DhizukuStatus.NOT_ACTIVE -> "Dhizuku 未激活或未持有设备所有者（not_active）"
            DhizukuStatus.UNAUTHORIZED -> "Dhizuku 尚未授予 WishGhost 权限（unauthorized）"
            DhizukuStatus.AUTHORIZED -> "Dhizuku 通道不可用"
        }
        return "$reason，无法通过 Dhizuku 执行 $actionName"
    }

    fun checkExecutionPrecondition(
        status: DhizukuStatus,
        actionName: String,
    ): DhizukuOperationResult.Failure? {
        if (status != DhizukuStatus.AUTHORIZED) {
            return DhizukuOperationResult.Failure(
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = buildUnavailableMessage(status, actionName),
                status = status,
            )
        }
        return null
    }

    fun mapThrowable(
        err: Throwable,
        actionName: String,
        statusBeforeCall: DhizukuStatus,
        statusAfterCall: DhizukuStatus,
    ): Pair<DhizukuOperationResult.Failure, Boolean> {
        val rawMsg = err.message?.trim().orEmpty()
        if (err is RemoteException || statusAfterCall != DhizukuStatus.AUTHORIZED) {
            return DhizukuOperationResult.Failure(
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = "Dhizuku 通道调用 $actionName 中断：${rawMsg.ifEmpty { err.javaClass.simpleName }}",
                status = statusAfterCall,
            ) to true
        }
        if (err is SecurityException) {
            return DhizukuOperationResult.Failure(
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = "Dhizuku 权限受限，无法执行 $actionName：${rawMsg.ifEmpty { "SecurityException" }}",
                status = statusBeforeCall,
            ) to false
        }
        return DhizukuOperationResult.Failure(
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = rawMsg.ifEmpty { "$actionName 执行失败：${err.javaClass.simpleName}" },
            status = statusBeforeCall,
        ) to false
    }
}

/**
 * Dhizuku UserService 自动绑定与等待协调器。
 */
internal class DhizukuUserServiceBindCoordinator(
    private val serviceProvider: () -> IMuseDhizukuService?,
    private val snapshotProvider: () -> DhizukuRuntimeSnapshot,
    private val triggerBind: () -> DhizukuOperationResult<Unit>,
    private val onBindTimeout: (actionName: String, timeoutMs: Long, status: DhizukuStatus) -> DhizukuOperationResult<IMuseDhizukuService>,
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
        timeoutMs: Long = DhizukuManager.USER_SERVICE_BIND_TIMEOUT_MS,
    ): DhizukuOperationResult<IMuseDhizukuService> {
        serviceProvider()?.let { return DhizukuOperationResult.Success(it) }

        val initialSnapshot = snapshotProvider()
        DhizukuStatusResolver.checkExecutionPrecondition(initialSnapshot.status, actionName)?.let { failure ->
            return failure
        }

        if (isMainThreadProvider()) {
            if (initialSnapshot.userServiceBindState != UserServiceBindState.BINDING) {
                val bindRes = triggerBind()
                if (bindRes is DhizukuOperationResult.Failure) {
                    return bindRes
                }
                serviceProvider()?.let { return DhizukuOperationResult.Success(it) }
            }
            return DhizukuOperationResult.Failure(
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = "Dhizuku UserService 正在绑定中，无法在主线程阻塞等待 $actionName",
                status = initialSnapshot.status,
            )
        }

        if (initialSnapshot.userServiceBindState != UserServiceBindState.BINDING) {
            val bindRes = triggerBind()
            if (bindRes is DhizukuOperationResult.Failure) {
                return bindRes
            }
            serviceProvider()?.let { return DhizukuOperationResult.Success(it) }
        }

        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.coerceAtLeast(1L))
        waitLock.withLock {
            while (true) {
                serviceProvider()?.let { bound ->
                    return DhizukuOperationResult.Success(bound)
                }
                val snapshot = snapshotProvider()
                if (snapshot.status != DhizukuStatus.AUTHORIZED) {
                    return DhizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                        message = DhizukuStatusResolver.buildUnavailableMessage(snapshot.status, actionName),
                        status = snapshot.status,
                    )
                }
                if (snapshot.userServiceBindState == UserServiceBindState.FAILED) {
                    return DhizukuOperationResult.Failure(
                        code = snapshot.lastErrorCode ?: ErrorCodes.ERR_DHIZUKU_INACTIVE,
                        message = snapshot.lastErrorMessage ?: "绑定 Dhizuku UserService 失败，无法执行 $actionName",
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
                    return DhizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                        message = "等待 Dhizuku UserService 绑定被中断",
                        status = snapshot.status,
                    )
                }
            }
        }

        serviceProvider()?.let { bound ->
            return DhizukuOperationResult.Success(bound)
        }
        return onBindTimeout(actionName, timeoutMs, snapshotProvider().status)
    }
}

/**
 * 可单元测试的 Dhizuku DevicePolicy 与静默安装桥接层。
 */
internal class DhizukuServiceBridge(
    private val refreshStatusProvider: () -> DhizukuStatus,
    private val serviceProvider: () -> IMuseDhizukuService?,
    private val ensureBoundProvider: (actionName: String, timeoutMs: Long) -> DhizukuOperationResult<IMuseDhizukuService>,
    private val onError: (code: String, message: String, status: DhizukuStatus) -> Unit,
    private val onRemoteDisconnected: () -> Unit,
    private val onSelfUninstallStateUpdated: (Boolean) -> Unit = {},
    private val selfPackageNameProvider: () -> String? = { null },
    private val bindTimeoutMs: Long = DhizukuManager.USER_SERVICE_BIND_TIMEOUT_MS,
) : DhizukuDevicePolicyOperations, SilentPackageInstaller {

    private val json = Json {
        ignoreUnknownKeys = true
    }

    override fun currentStatus(): DhizukuStatus = refreshStatusProvider()

    override fun setPackageSuspended(packageName: String, suspended: Boolean): DhizukuOperationResult<Unit> {
        val actionName = if (suspended) "app.freeze" else "app.unfreeze"
        return invokeServiceOperation(actionName) { service ->
            val raw = service.setPackagesSuspended(arrayOf(packageName), suspended)
            val parsed = runCatching {
                json.decodeFromString<DhizukuSuspendResultPayload>(raw)
            }.getOrNull()
            when {
                parsed == null -> DhizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "Dhizuku 返回的冻结状态格式异常",
                    status = DhizukuStatus.AUTHORIZED,
                )
                parsed.ok -> DhizukuOperationResult.Success(Unit)
                else -> DhizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = parsed.error ?: "Dhizuku ${if (suspended) "冻结" else "解冻"}应用失败：$packageName",
                    status = DhizukuStatus.AUTHORIZED,
                )
            }
        }
    }

    override fun setPackageHidden(packageName: String, hidden: Boolean): DhizukuOperationResult<Unit> {
        val actionName = if (hidden) "app.hide" else "app.unhide"
        return invokeServiceOperation(actionName) { service ->
            val ok = service.setApplicationHidden(packageName, hidden)
            if (ok) {
                DhizukuOperationResult.Success(Unit)
            } else {
                DhizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "Dhizuku ${if (hidden) "隐藏" else "取消隐藏"}应用失败：$packageName",
                    status = DhizukuStatus.AUTHORIZED,
                )
            }
        }
    }

    override fun setUninstallBlocked(packageName: String, blocked: Boolean): DhizukuOperationResult<Boolean> {
        return invokeServiceOperation("setUninstallBlocked") { service ->
            val ok = service.setUninstallBlocked(packageName, blocked)
            val actual = runCatching { service.isUninstallBlocked(packageName) }.getOrDefault(blocked)
            if (packageName == selfPackageNameProvider()) {
                onSelfUninstallStateUpdated(actual)
            }
            if (ok || actual == blocked) {
                DhizukuOperationResult.Success(actual)
            } else {
                DhizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "设置防卸载状态失败：$packageName (blocked=$blocked)",
                    status = DhizukuStatus.AUTHORIZED,
                )
            }
        }
    }

    override fun isUninstallBlocked(packageName: String): DhizukuOperationResult<Boolean> {
        return invokeServiceOperation("isUninstallBlocked") { service ->
            val blocked = service.isUninstallBlocked(packageName)
            if (packageName == selfPackageNameProvider()) {
                onSelfUninstallStateUpdated(blocked)
            }
            DhizukuOperationResult.Success(blocked)
        }
    }

    override fun trySilentInstall(
        apkFile: File,
        expectedPackageName: String,
        requestedVersionName: String,
    ): SilentInstallResult {
        val status = refreshStatusProvider()
        if (status != DhizukuStatus.AUTHORIZED) {
            return SilentInstallResult.UnavailableOrFailed(
                reason = "dhizuku_${status.wireValue}",
                attempted = false,
            )
        }
        val bound = when (val res = ensureBoundProvider("update.install.silent", bindTimeoutMs)) {
            is DhizukuOperationResult.Failure -> {
                return SilentInstallResult.UnavailableOrFailed(
                    reason = res.message,
                    attempted = false,
                )
            }
            is DhizukuOperationResult.Success -> res.value
        }

        return try {
            val pfd = ParcelFileDescriptor.open(apkFile, ParcelFileDescriptor.MODE_READ_ONLY)
            val rawJson = pfd.use {
                bound.silentInstallApk(
                    it,
                    apkFile.length(),
                    expectedPackageName,
                    requestedVersionName,
                )
            }
            val parsed = runCatching {
                json.decodeFromString<DhizukuSilentInstallPayload>(rawJson)
            }.getOrNull()
            when {
                parsed != null && parsed.ok -> SilentInstallResult.Installed(
                    sessionId = parsed.sessionId,
                    channel = "dhizuku",
                )
                else -> SilentInstallResult.UnavailableOrFailed(
                    reason = parsed?.message ?: "Dhizuku 静默安装返回未知状态",
                    attempted = true,
                )
            }
        } catch (t: Throwable) {
            val after = refreshStatusProvider()
            val (failure, lost) = DhizukuStatusResolver.mapThrowable(
                err = t,
                actionName = "update.install.silent",
                statusBeforeCall = status,
                statusAfterCall = after,
            )
            if (lost) {
                onRemoteDisconnected()
            }
            SilentInstallResult.UnavailableOrFailed(
                reason = failure.message,
                attempted = true,
            )
        }
    }

    fun trySilentUninstall(packageName: String): DhizukuOperationResult<Unit> {
        return invokeServiceOperation("app.uninstall") { service ->
            val rawJson = service.silentUninstallPackage(packageName)
            val parsed = runCatching {
                json.decodeFromString<DhizukuSilentInstallPayload>(rawJson)
            }.getOrNull()
            when {
                parsed != null && parsed.ok -> DhizukuOperationResult.Success(Unit)
                else -> DhizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = parsed?.message ?: "Dhizuku 静默卸载返回未知状态",
                    status = DhizukuStatus.AUTHORIZED,
                )
            }
        }
    }

    fun lockDeviceNow(): DhizukuOperationResult<Unit> {
        return invokeServiceOperation("device.lock") { service ->
            val rawJson = service.lockNow()
            val parsed = runCatching {
                json.decodeFromString<DhizukuSilentInstallPayload>(rawJson)
            }.getOrNull()
            when {
                parsed != null && parsed.ok -> DhizukuOperationResult.Success(Unit)
                else -> DhizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = parsed?.message ?: "Dhizuku 锁屏返回未知状态",
                    status = DhizukuStatus.AUTHORIZED,
                )
            }
        }
    }

    fun wipeDeviceData(flags: Int = 0): DhizukuOperationResult<Unit> {
        return invokeServiceOperation("device.wipe") { service ->
            val rawJson = service.wipeData(flags)
            val parsed = runCatching {
                json.decodeFromString<DhizukuSilentInstallPayload>(rawJson)
            }.getOrNull()
            when {
                parsed != null && parsed.ok -> DhizukuOperationResult.Success(Unit)
                else -> DhizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = parsed?.message ?: "Dhizuku 设备擦除返回未知状态",
                    status = DhizukuStatus.AUTHORIZED,
                )
            }
        }
    }

    private inline fun <T> invokeServiceOperation(
        actionName: String,
        call: (IMuseDhizukuService) -> DhizukuOperationResult<T>,
    ): DhizukuOperationResult<T> {
        val status = refreshStatusProvider()
        DhizukuStatusResolver.checkExecutionPrecondition(status, actionName)?.let { failure ->
            onError(failure.code, failure.message, failure.status)
            return failure
        }

        val service = serviceProvider() ?: when (val bindRes = ensureBoundProvider(actionName, bindTimeoutMs)) {
            is DhizukuOperationResult.Failure -> {
                onError(bindRes.code, bindRes.message, bindRes.status)
                return bindRes
            }
            is DhizukuOperationResult.Success -> bindRes.value
        }

        return try {
            val result = call(service)
            if (result is DhizukuOperationResult.Failure) {
                onError(result.code, result.message, result.status)
            }
            result
        } catch (t: Throwable) {
            val statusAfter = refreshStatusProvider()
            val (failure, connectionLost) = DhizukuStatusResolver.mapThrowable(
                err = t,
                actionName = actionName,
                statusBeforeCall = status,
                statusAfterCall = statusAfter,
            )
            if (connectionLost) {
                onRemoteDisconnected()
            }
            onError(failure.code, failure.message, failure.status)
            failure
        }
    }
}

/**
 * Dhizuku 通道管理器（单例）。
 * - Shizuku 主通道保持独立；Dhizuku 仅作为增强通道。
 * - 无 Dhizuku、未激活、未授权时全部静默降级，不报错、不崩溃、不弹骚扰提示。
 */
object DhizukuManager : DhizukuDevicePolicyOperations, SilentPackageInstaller {

    const val DHIZUKU_MANAGER_PACKAGE = DhizukuVariables.OFFICIAL_PACKAGE_NAME
    const val USER_SERVICE_BIND_TIMEOUT_MS = 10_000L

    private val _state = MutableStateFlow(DhizukuRuntimeSnapshot())
    val state: StateFlow<DhizukuRuntimeSnapshot> = _state.asStateFlow()

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var initialized: Boolean = false

    @Volatile
    private var userService: IMuseDhizukuService? = null

    private val userServiceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val stub = service?.let { IMuseDhizukuService.Stub.asInterface(it) }
            userService = stub
            _state.value = _state.value.copy(
                userServiceBindState = if (stub != null) {
                    UserServiceBindState.BOUND
                } else {
                    UserServiceBindState.FAILED
                },
                lastErrorCode = if (stub != null) null else ErrorCodes.ERR_DHIZUKU_INACTIVE,
                lastErrorMessage = if (stub != null) null else "Dhizuku UserService 返回空 Binder",
                updatedAtMs = System.currentTimeMillis(),
            )
            bindCoordinator.signalStateChanged()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            userService = null
            _state.value = _state.value.copy(
                userServiceBindState = UserServiceBindState.UNBOUND,
                updatedAtMs = System.currentTimeMillis(),
            )
            bindCoordinator.signalStateChanged()
        }
    }

    private val userServiceErrorListener = DhizukuUserServiceErrorListener { _, reason, cause ->
        userService = null
        val errDesc = "${DhizukuUserServiceError.toString(reason)}${cause?.message?.let { ": $it" }.orEmpty()}"
        _state.value = _state.value.copy(
            userServiceBindState = UserServiceBindState.FAILED,
            lastErrorCode = ErrorCodes.ERR_DHIZUKU_INACTIVE,
            lastErrorMessage = "Dhizuku UserService 启动失败（$errDesc）",
            updatedAtMs = System.currentTimeMillis(),
        )
        bindCoordinator.signalStateChanged()
    }

    private val bindCoordinator = DhizukuUserServiceBindCoordinator(
        serviceProvider = { userService },
        snapshotProvider = { _state.value },
        triggerBind = {
            val ctx = appContext ?: return@DhizukuUserServiceBindCoordinator DhizukuOperationResult.Failure(
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = "DhizukuManager 尚未初始化",
                status = _state.value.status,
            )
            bindUserService(ctx)
        },
        onBindTimeout = { actionName, timeoutMs, currentStatus ->
            val message = "等待 Dhizuku UserService 绑定超时（>${timeoutMs}ms），无法执行 $actionName"
            recordError(ErrorCodes.ERR_DHIZUKU_INACTIVE, message, currentStatus)
            DhizukuOperationResult.Failure(
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = message,
                status = currentStatus,
            )
        },
    )

    private val bridge = DhizukuServiceBridge(
        refreshStatusProvider = {
            val ctx = appContext
            if (ctx == null) _state.value.status else refreshStatus(ctx)
        },
        serviceProvider = { userService },
        ensureBoundProvider = { actionName, timeoutMs ->
            bindCoordinator.ensureBound(actionName, timeoutMs)
        },
        onError = { code, message, status ->
            recordError(code, message, status)
        },
        onRemoteDisconnected = {
            userService = null
            _state.value = _state.value.copy(
                userServiceBindState = UserServiceBindState.UNBOUND,
                updatedAtMs = System.currentTimeMillis(),
            )
            bindCoordinator.signalStateChanged()
        },
        onSelfUninstallStateUpdated = { blocked ->
            _state.value = _state.value.copy(
                selfUninstallBlocked = blocked,
                updatedAtMs = System.currentTimeMillis(),
            )
        },
        selfPackageNameProvider = { appContext?.packageName },
    )

    fun initialize(context: Context) {
        appContext = context.applicationContext
        if (!initialized) {
            initialized = true
        }
        refreshStatus(context)
    }

    fun refreshStatus(context: Context? = appContext): DhizukuStatus {
        val ctx = context?.applicationContext ?: appContext ?: return DhizukuStatus.NOT_INSTALLED
        appContext = ctx

        val ownerComponent = runCatching { Dhizuku.getOwnerComponent(ctx) }.getOrNull()
        val managerInstalled = ownerComponent != null || isPackageInstalled(ctx, DHIZUKU_MANAGER_PACKAGE)
        val deviceOwnerActive = ownerComponent != null
        val binderAlive = if (deviceOwnerActive) {
            runCatching { Dhizuku.init(ctx) && Dhizuku.isInitialized() }.getOrDefault(false)
        } else {
            false
        }
        val permissionGranted = if (binderAlive) {
            runCatching { Dhizuku.isPermissionGranted() }.getOrDefault(false)
        } else {
            false
        }

        val resolved = DhizukuStatusResolver.resolveStatus(
            managerInstalled = managerInstalled,
            deviceOwnerActive = deviceOwnerActive,
            binderAlive = binderAlive,
            permissionGranted = permissionGranted,
        )

        val prev = _state.value
        val nextBindState = if (resolved != DhizukuStatus.AUTHORIZED) {
            userService = null
            UserServiceBindState.UNBOUND
        } else {
            prev.userServiceBindState
        }

        _state.value = prev.copy(
            status = resolved,
            userServiceBindState = nextBindState,
            ownerPackageName = ownerComponent?.packageName,
            selfUninstallBlocked = if (resolved == DhizukuStatus.AUTHORIZED) prev.selfUninstallBlocked else null,
            lastErrorCode = if (resolved == DhizukuStatus.AUTHORIZED) prev.lastErrorCode else null,
            lastErrorMessage = if (resolved == DhizukuStatus.AUTHORIZED) prev.lastErrorMessage else null,
            updatedAtMs = System.currentTimeMillis(),
        )
        bindCoordinator.signalStateChanged()
        return resolved
    }

    fun requestPermission(
        context: Context,
        onPermissionResult: ((DhizukuStatus) -> Unit)? = null,
    ): DhizukuPermissionRequestResult {
        val ctx = context.applicationContext
        appContext = ctx
        return when (refreshStatus(ctx)) {
            DhizukuStatus.NOT_INSTALLED -> DhizukuPermissionRequestResult.NotInstalled(
                "未安装 Dhizuku，已保持现有路径降级运行",
            )
            DhizukuStatus.NOT_ACTIVE -> DhizukuPermissionRequestResult.NotActive(
                "Dhizuku 尚未激活设备所有者（Device Owner），请在 Dhizuku 中完成激活",
            )
            DhizukuStatus.AUTHORIZED -> {
                onPermissionResult?.invoke(DhizukuStatus.AUTHORIZED)
                DhizukuPermissionRequestResult.AlreadyGranted
            }
            DhizukuStatus.UNAUTHORIZED -> {
                runCatching {
                    Dhizuku.requestPermission(
                        object : DhizukuRequestPermissionListener() {
                            override fun onRequestPermission(grantResult: Int) {
                                val next = refreshStatus(ctx)
                                onPermissionResult?.invoke(next)
                            }
                        },
                    )
                    DhizukuPermissionRequestResult.Requested
                }.getOrElse { err ->
                    val msg = "发起 Dhizuku 授权失败：${err.message ?: err.javaClass.simpleName}"
                    recordError(ErrorCodes.ERR_DHIZUKU_INACTIVE, msg, DhizukuStatus.UNAUTHORIZED)
                    DhizukuPermissionRequestResult.Error(msg)
                }
            }
        }
    }

    fun bindUserService(context: Context = appContext ?: error("Context required")): DhizukuOperationResult<Unit> {
        val ctx = context.applicationContext
        appContext = ctx
        val status = refreshStatus(ctx)
        DhizukuStatusResolver.checkExecutionPrecondition(status, "bindUserService")?.let { failure ->
            return failure
        }
        if (userService != null) {
            return DhizukuOperationResult.Success(Unit)
        }
        val args = DhizukuUserServiceArgs(ComponentName(ctx, MuseDhizukuUserService::class.java))
        _state.value = _state.value.copy(
            userServiceBindState = UserServiceBindState.BINDING,
            lastErrorCode = null,
            lastErrorMessage = null,
            updatedAtMs = System.currentTimeMillis(),
        )
        return runCatching {
            val dispatched = Dhizuku.bindUserService(
                args,
                userServiceConnection,
                USER_SERVICE_BIND_TIMEOUT_MS,
                userServiceErrorListener,
            )
            if (dispatched) {
                DhizukuOperationResult.Success(Unit)
            } else {
                val msg = "Dhizuku.bindUserService 返回 false"
                recordError(ErrorCodes.ERR_DHIZUKU_INACTIVE, msg, status)
                DhizukuOperationResult.Failure(ErrorCodes.ERR_DHIZUKU_INACTIVE, msg, status)
            }
        }.getOrElse { err ->
            userService = null
            _state.value = _state.value.copy(
                userServiceBindState = UserServiceBindState.FAILED,
                lastErrorCode = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                lastErrorMessage = "绑定 Dhizuku UserService 失败：${err.message ?: err.javaClass.simpleName}",
                updatedAtMs = System.currentTimeMillis(),
            )
            bindCoordinator.signalStateChanged()
            DhizukuOperationResult.Failure(
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = _state.value.lastErrorMessage!!,
                status = status,
            )
        }
    }

    fun unbindUserService(context: Context? = appContext) {
        if (context == null && appContext == null) return
        runCatching {
            Dhizuku.unbindUserService(userServiceConnection, true)
        }
        userService = null
        _state.value = _state.value.copy(
            userServiceBindState = UserServiceBindState.UNBOUND,
            updatedAtMs = System.currentTimeMillis(),
        )
        bindCoordinator.signalStateChanged()
    }

    override fun currentStatus(): DhizukuStatus = bridge.currentStatus()

    override fun setPackageSuspended(packageName: String, suspended: Boolean): DhizukuOperationResult<Unit> =
        bridge.setPackageSuspended(packageName, suspended)

    override fun setPackageHidden(packageName: String, hidden: Boolean): DhizukuOperationResult<Unit> =
        bridge.setPackageHidden(packageName, hidden)

    override fun setUninstallBlocked(packageName: String, blocked: Boolean): DhizukuOperationResult<Boolean> =
        bridge.setUninstallBlocked(packageName, blocked)

    override fun isUninstallBlocked(packageName: String): DhizukuOperationResult<Boolean> =
        bridge.isUninstallBlocked(packageName)

    fun setSelfUninstallBlocked(context: Context, blocked: Boolean): DhizukuOperationResult<Boolean> {
        val ctx = context.applicationContext
        appContext = ctx
        return setUninstallBlocked(ctx.packageName, blocked)
    }

    /**
     * 在后台线程同步 WishGhost 自身的防卸载状态：
     * 仅在 Dhizuku 已授权时执行；未安装/未激活/未授权时静默跳过，绝不报错或弹窗。
     */
    fun syncSelfUninstallProtection(
        context: Context,
        desiredBlocked: Boolean,
    ): DhizukuOperationResult<Boolean>? {
        val ctx = context.applicationContext
        appContext = ctx
        if (refreshStatus(ctx) != DhizukuStatus.AUTHORIZED) {
            return null
        }
        val currentRes = isUninstallBlocked(ctx.packageName)
        if (currentRes is DhizukuOperationResult.Success && currentRes.value == desiredBlocked) {
            return currentRes
        }
        return setUninstallBlocked(ctx.packageName, desiredBlocked)
    }

    override fun trySilentInstall(
        apkFile: File,
        expectedPackageName: String,
        requestedVersionName: String,
    ): SilentInstallResult = bridge.trySilentInstall(apkFile, expectedPackageName, requestedVersionName)

    fun trySilentUninstall(packageName: String): DhizukuOperationResult<Unit> =
        bridge.trySilentUninstall(packageName)

    fun lockDeviceNow(): DhizukuOperationResult<Unit> =
        bridge.lockDeviceNow()

    fun wipeDeviceData(flags: Int = 0): DhizukuOperationResult<Unit> =
        bridge.wipeDeviceData(flags)

    private fun recordError(code: String, message: String, status: DhizukuStatus) {
        _state.value = _state.value.copy(
            status = status,
            lastErrorCode = code,
            lastErrorMessage = message,
            updatedAtMs = System.currentTimeMillis(),
        )
        bindCoordinator.signalStateChanged()
    }

    private fun isPackageInstalled(context: Context, packageName: String): Boolean {
        return runCatching {
            val pm = context.packageManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, 0)
            }
            true
        }.getOrDefault(false)
    }
}
