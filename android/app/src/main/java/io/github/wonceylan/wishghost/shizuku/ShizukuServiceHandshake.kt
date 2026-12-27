package io.github.wonceylan.wishghost.shizuku

import android.os.IBinder
import android.os.RemoteException
import io.github.wonceylan.wishghost.guard.ErrorCodes

/**
 * Shizuku UserService AIDL 契约与版本常量（单一事实来源）。
 *
 * 版本变更记录：
 * - 13：提交基线 HEAD（0ba2540），含方法 1..28（至 wakeUpDevice）；
 * - 14：工作区未提交改动——围观镜像包三管道控制面，新增方法 29..32；
 * - 15：工作区未提交改动——围观镜像悬浮窗直显 Surface，新增方法 33..34；
 * - 16：本任务——AIDL 版本握手（新增方法 35 getServiceVersion / 36 getCapabilities）、
 *       ping 回报版本字段 ver=16、Stub.onTransact 未知事务码显式报错与记录。
 * - 17：第二批扩展——新增方法 37..41（forceStopPackage / installApkFromPath / uninstallPackage /
 *       clearPackageCache / executeWhitelistedFileOp）。
 * - 18：第三批上半扩展——新增方法 42..45（executeSystemSettingOp / executePermissionOp /
 *       executeDiagnosticQuery / executeReadonlyShellTemplate）。
 * - 19：第四批高风险扩展——新增方法 46（executeShellCommand）。
 */
object ShizukuServiceContract {
    const val USER_SERVICE_VERSION = 19
    // AIDL 对 `= N` 的方法会生成 `IBinder.FIRST_CALL_TRANSACTION + N`（FIRST_CALL_TRANSACTION = 1）
    const val TRANSACTION_DESTROY = IBinder.FIRST_CALL_TRANSACTION + 16777114
    const val MIN_KNOWN_TRANSACTION_CODE = IBinder.FIRST_CALL_TRANSACTION + 1
    const val MAX_KNOWN_TRANSACTION_CODE = IBinder.FIRST_CALL_TRANSACTION + 46

    const val CAP_PING_V2 = "ping_v2"
    const val CAP_VERSION_HANDSHAKE = "version_handshake"
    const val CAP_VIRTUAL_DISPLAY = "virtual_display"
    const val CAP_INPUT_INJECTION = "input_injection"
    const val CAP_FRAME_CAPTURE = "frame_capture"
    const val CAP_UIAUTOMATION_TREE = "uiautomation_tree"
    const val CAP_DEVICE_WAKE = "device_wake"
    const val CAP_MIRROR_PIPE = "mirror_pipe"
    const val CAP_MIRROR_OVERLAY = "mirror_overlay"
    const val CAP_APP_OPS = "app_ops"
    const val CAP_BATTERY_STATS = "battery_stats"
    const val CAP_IME_RECOVERY = "ime_recovery"
    const val CAP_APP_LIFECYCLE = "app_lifecycle"
    const val CAP_WHITELISTED_FILE_OPS = "whitelisted_file_ops"
    const val CAP_SYSTEM_SETTINGS = "system_settings"
    const val CAP_PERMISSION_CONTROL = "permission_control"
    const val CAP_DIAGNOSTICS = "diagnostics"
    const val CAP_READONLY_SHELL = "readonly_shell"
    const val CAP_SHELL_EXEC = "shell_exec"

    val SUPPORTED_CAPABILITIES: List<String> = listOf(
        CAP_PING_V2,
        CAP_VERSION_HANDSHAKE,
        CAP_VIRTUAL_DISPLAY,
        CAP_INPUT_INJECTION,
        CAP_FRAME_CAPTURE,
        CAP_UIAUTOMATION_TREE,
        CAP_DEVICE_WAKE,
        CAP_MIRROR_PIPE,
        CAP_MIRROR_OVERLAY,
        CAP_APP_OPS,
        CAP_BATTERY_STATS,
        CAP_IME_RECOVERY,
        CAP_APP_LIFECYCLE,
        CAP_WHITELISTED_FILE_OPS,
        CAP_SYSTEM_SETTINGS,
        CAP_PERMISSION_CONTROL,
        CAP_DIAGNOSTICS,
        CAP_READONLY_SHELL,
        CAP_SHELL_EXEC,
    )

    val KNOWN_TRANSACTION_CODES: Set<Int> =
        (MIN_KNOWN_TRANSACTION_CODE..MAX_KNOWN_TRANSACTION_CODE).toSet() + TRANSACTION_DESTROY
}

/**
 * UserService 版本握手结果状态。
 */
enum class UserServiceHandshakeStatus(val wireValue: String) {
    MATCHED("matched"),
    VERSION_MISMATCH("version_mismatch"),
    LEGACY_NO_VERSION("legacy_no_version"),
    FAILED("failed"),
}

/**
 * UserService 握手结果快照（无 Android 运行时依赖，便于 JVM 单测与 UI 渲染）。
 */
data class UserServiceHandshakeResult(
    val status: UserServiceHandshakeStatus,
    val expectedVersion: Int = ShizukuServiceContract.USER_SERVICE_VERSION,
    val serviceVersion: Int? = null,
    val capabilities: Set<String> = emptySet(),
    val pingResponse: String? = null,
    val errorCode: String? = null,
    val message: String? = null,
    val checkedAtMs: Long = 0L,
) {
    val isMatched: Boolean
        get() = status == UserServiceHandshakeStatus.MATCHED

    fun supports(capability: String): Boolean = capability in capabilities
}

/**
 * 未知事务码记录（供诊断与单测断言）。
 */
data class UnknownTransactionRecord(
    val code: Int,
    val message: String,
    val recordedAtMs: Long,
)

/**
 * Stub.onTransact 事务码守卫：拦截未知用户事务码并生成明确错误码与文案，杜绝静默返回 false。
 */
internal object UserServiceTransactionGuard {
    const val FIRST_CALL_TRANSACTION = IBinder.FIRST_CALL_TRANSACTION
    const val LAST_CALL_TRANSACTION = IBinder.LAST_CALL_TRANSACTION

    fun isSystemTransactionCode(code: Int): Boolean =
        code < FIRST_CALL_TRANSACTION || code > LAST_CALL_TRANSACTION

    fun isKnownUserTransactionCode(code: Int): Boolean =
        code in ShizukuServiceContract.KNOWN_TRANSACTION_CODES

    fun isUnknownUserTransactionCode(code: Int): Boolean =
        !isSystemTransactionCode(code) && !isKnownUserTransactionCode(code)

    fun formatUnknownTransactionMessage(
        code: Int,
        serviceVersion: Int = ShizukuServiceContract.USER_SERVICE_VERSION,
    ): String =
        "${ShizukuStatusResolver.CODE_UNKNOWN_TRANSACTION}: 未知事务码 code=$code" +
            "（当前 UserService 版本=$serviceVersion，" +
            "支持 ${ShizukuServiceContract.MIN_KNOWN_TRANSACTION_CODE}..${ShizukuServiceContract.MAX_KNOWN_TRANSACTION_CODE} " +
            "与 destroy=${ShizukuServiceContract.TRANSACTION_DESTROY}），请更新应用或重启服务"

    fun handleUnknownCode(
        code: Int,
        serviceVersion: Int = ShizukuServiceContract.USER_SERVICE_VERSION,
        onRecord: (code: Int, message: String) -> Unit,
    ): UnsupportedOperationException {
        val msg = formatUnknownTransactionMessage(code, serviceVersion)
        onRecord(code, msg)
        return UnsupportedOperationException(msg)
    }
}

/**
 * 纯逻辑版本握手评估器（无 Android Binder 依赖，可直接通过 Fake IMuseShizukuService 单测）。
 */
internal object ShizukuServiceHandshakeEvaluator {

    fun formatVersionMismatchMessage(serviceVersion: Int, expectedVersion: Int): String =
        "服务版本 $serviceVersion，应用需要 $expectedVersion，请重启服务/更新"

    const val LEGACY_NO_VERSION_MESSAGE = "服务过旧无版本回报，请重启服务"

    fun formatCapabilityUnsupportedMessage(
        capability: String,
        handshake: UserServiceHandshakeResult?,
    ): String = when (handshake?.status) {
        null, UserServiceHandshakeStatus.LEGACY_NO_VERSION ->
            "服务过旧无版本回报，不支持指令 $capability，请重启服务"
        UserServiceHandshakeStatus.VERSION_MISMATCH ->
            "服务版本 ${handshake.serviceVersion}，应用需要 ${handshake.expectedVersion}，不支持指令 $capability，请重启服务/更新"
        else ->
            "当前 UserService（v${handshake.serviceVersion ?: "?"}）不支持指令 $capability，请重启服务/更新"
    }

    fun isLegacyNoVersionThrowable(err: Throwable): Boolean {
        if (err is NoSuchMethodError ||
            err is AbstractMethodError ||
            err is UnsupportedOperationException
        ) {
            return true
        }
        val msg = err.message?.lowercase().orEmpty()
        if (msg.contains("unknown transaction") ||
            msg.contains("err_shizuku_unknown_transaction") ||
            msg.contains("getserviceversion") ||
            msg.contains("transaction_getserviceversion") ||
            msg.contains("not implemented") ||
            msg.contains("no such method")
        ) {
            return true
        }
        // 非 DeadObjectException 的一般 RemoteException 若提示不支持/未知方法，视为旧服务
        if (err is RemoteException && !err.javaClass.simpleName.contains("DeadObject")) {
            if (msg.contains("unsupported") || msg.contains("unknown") || msg.contains("invalid")) {
                return true
            }
        }
        return false
    }

    fun performHandshake(
        service: IMuseShizukuService,
        expectedVersion: Int = ShizukuServiceContract.USER_SERVICE_VERSION,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): UserServiceHandshakeResult {
        val checkedAt = nowMsProvider()
        val reportedVersion = try {
            service.getServiceVersion()
        } catch (err: Throwable) {
            if (isLegacyNoVersionThrowable(err)) {
                val pingBestEffort = runCatching { service.ping() }.getOrNull()
                return UserServiceHandshakeResult(
                    status = UserServiceHandshakeStatus.LEGACY_NO_VERSION,
                    expectedVersion = expectedVersion,
                    serviceVersion = null,
                    capabilities = emptySet(),
                    pingResponse = pingBestEffort,
                    errorCode = ShizukuStatusResolver.CODE_LEGACY_SERVICE,
                    message = LEGACY_NO_VERSION_MESSAGE,
                    checkedAtMs = checkedAt,
                )
            }
            val detail = err.message?.trim()?.takeIf { it.isNotEmpty() } ?: err.javaClass.simpleName
            return UserServiceHandshakeResult(
                status = UserServiceHandshakeStatus.FAILED,
                expectedVersion = expectedVersion,
                serviceVersion = null,
                capabilities = emptySet(),
                pingResponse = null,
                errorCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "UserService 版本握手失败：$detail，请重启服务",
                checkedAtMs = checkedAt,
            )
        }

        // 旧 Stub 未知事务码静默返回 false 时，AIDL Proxy 从空 reply Parcel 读到默认 0
        if (reportedVersion <= 0) {
            val pingBestEffort = runCatching { service.ping() }.getOrNull()
            return UserServiceHandshakeResult(
                status = UserServiceHandshakeStatus.LEGACY_NO_VERSION,
                expectedVersion = expectedVersion,
                serviceVersion = null,
                capabilities = emptySet(),
                pingResponse = pingBestEffort,
                errorCode = ShizukuStatusResolver.CODE_LEGACY_SERVICE,
                message = LEGACY_NO_VERSION_MESSAGE,
                checkedAtMs = checkedAt,
            )
        }

        val capabilities = runCatching {
            service.getCapabilities()
                ?.mapNotNull { it?.trim()?.takeIf(String::isNotEmpty) }
                ?.toSet()
                .orEmpty()
        }.getOrDefault(emptySet())

        val pingResponse = runCatching { service.ping() }.getOrNull()

        if (reportedVersion != expectedVersion) {
            return UserServiceHandshakeResult(
                status = UserServiceHandshakeStatus.VERSION_MISMATCH,
                expectedVersion = expectedVersion,
                serviceVersion = reportedVersion,
                capabilities = capabilities,
                pingResponse = pingResponse,
                errorCode = ShizukuStatusResolver.CODE_VERSION_MISMATCH,
                message = formatVersionMismatchMessage(reportedVersion, expectedVersion),
                checkedAtMs = checkedAt,
            )
        }

        return UserServiceHandshakeResult(
            status = UserServiceHandshakeStatus.MATCHED,
            expectedVersion = expectedVersion,
            serviceVersion = reportedVersion,
            capabilities = capabilities,
            pingResponse = pingResponse,
            errorCode = null,
            message = "服务版本 v$reportedVersion，能力 ${capabilities.size} 项（已匹配）",
            checkedAtMs = checkedAt,
        )
    }

    /**
     * 若当前握手状态表明服务过旧或版本不匹配，返回明确错误；否则返回 null。
     */
    fun checkHandshakeCompatibility(
        handshake: UserServiceHandshakeResult?,
        requiredCapability: String? = null,
        status: ShizukuStatus = ShizukuStatus.READY,
    ): ShizukuOperationResult.Failure? {
        if (handshake == null) return null
        return when (handshake.status) {
            UserServiceHandshakeStatus.LEGACY_NO_VERSION -> ShizukuOperationResult.Failure(
                code = ShizukuStatusResolver.CODE_LEGACY_SERVICE,
                message = if (requiredCapability != null) {
                    formatCapabilityUnsupportedMessage(requiredCapability, handshake)
                } else {
                    handshake.message ?: LEGACY_NO_VERSION_MESSAGE
                },
                status = status,
            )
            UserServiceHandshakeStatus.VERSION_MISMATCH -> ShizukuOperationResult.Failure(
                code = ShizukuStatusResolver.CODE_VERSION_MISMATCH,
                message = if (requiredCapability != null && !handshake.supports(requiredCapability)) {
                    formatCapabilityUnsupportedMessage(requiredCapability, handshake)
                } else {
                    handshake.message ?: formatVersionMismatchMessage(
                        serviceVersion = handshake.serviceVersion ?: -1,
                        expectedVersion = handshake.expectedVersion,
                    )
                },
                status = status,
            )
            UserServiceHandshakeStatus.MATCHED -> {
                if (requiredCapability != null &&
                    handshake.capabilities.isNotEmpty() &&
                    !handshake.supports(requiredCapability)
                ) {
                    ShizukuOperationResult.Failure(
                        code = ShizukuStatusResolver.CODE_CAPABILITY_UNSUPPORTED,
                        message = formatCapabilityUnsupportedMessage(requiredCapability, handshake),
                        status = status,
                    )
                } else {
                    null
                }
            }
            UserServiceHandshakeStatus.FAILED -> null
        }
    }
}
