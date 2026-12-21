package io.github.wonceylan.wishghost.shizuku

import android.content.Context
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.Process
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.io.PrintStream
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.system.exitProcess

/**
 * Issue #1 修复：root（uid=0）模式下通过独立 shell（uid/gid=2000）app_process helper 建屏。
 *
 * 借鉴 Droidance (https://github.com/ybblab/Droidance, Apache-2.0) 的做法：
 * - root 启动场景下不直接在主特权进程内 setuid（降权不可逆，且内核 Binder proc->cred
 *   在打开 /dev/binder 时即已固定，运行中降权无法改变既有进程的 callingUid）；
 * - 改为通过 `su -g 2000 2000 -c ...`（兼容回退 `su 2000 -c ...` / `setpriv`）在 execve
 *   `/system/bin/app_process` 前完成 uid/gid=2000 降权；
 * - helper 入口硬校验 `Process.myUid() == 2000` 并解析 `/proc/self/status` 确认有效 UID/GID
 *   为 2000 且能力集（CapEff / CapPrm）清零，再以 FakeContext(uid=2000, "com.android.shell")
 *   执行 VirtualDisplay 创建、ImageReader 帧读取与释放；
 * - 已是 uid=2000（adb/无线调试 Shizuku）时走原路径不变，不拉起任何 helper。
 */
internal object ShellDisplayHelperProtocol {
    const val SHELL_UID = FakeContext.SHELL_UID
    const val SHELL_GID = 2000
    const val SHELL_PACKAGE_NAME = FakeContext.SHELL_PACKAGE_NAME
    const val PROTO_PREFIX = "WG_VD_PROTO:"
    const val READY_PREFIX = "${PROTO_PREFIX}READY:"
    const val FRAME_PREFIX = "${PROTO_PREFIX}FRAME:"
    const val ERROR_PREFIX = "${PROTO_PREFIX}ERROR:"
    const val LINE_EMPTY = "${PROTO_PREFIX}EMPTY"
    const val LINE_RELEASED = "${PROTO_PREFIX}RELEASED"
    const val CMD_CAPTURE = "CAPTURE"
    const val CMD_RELEASE = "RELEASE"
    const val APP_PROCESS_BIN = "/system/bin/app_process"
    val HELPER_CLASS_NAME: String = ShellDisplayHelperMain::class.java.name

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    @Serializable
    data class ShellHelperReadyPayload(
        @SerialName("display_id") val displayId: Int,
        val uid: Int,
        val gid: Int? = null,
        @SerialName("cap_eff") val capEff: Long? = null,
        @SerialName("cap_prm") val capPrm: Long? = null,
        @SerialName("package_name") val packageName: String,
        @SerialName("downgrade_method") val downgradeMethod: String? = null,
        @SerialName("ime_applied") val imeApplied: Boolean = false,
        @SerialName("ime_policy") val imePolicy: Int? = null,
        @SerialName("ime_policy_name") val imePolicyName: String? = null,
        @SerialName("ime_requested_policy") val imeRequestedPolicy: Int? = null,
        @SerialName("ime_requested_policy_name") val imeRequestedPolicyName: String? = null,
        @SerialName("ime_degraded") val imeDegraded: Boolean = false,
        @SerialName("ime_fallback_applied") val imeFallbackApplied: Boolean = false,
        @SerialName("ime_api") val imeApi: String? = null,
        @SerialName("ime_error") val imeError: String? = null,
    ) {
        fun toImePolicyOutcome(): HiddenApiSupport.DisplayImePolicyOutcome {
            return HiddenApiSupport.DisplayImePolicyOutcome(
                applied = imeApplied,
                policy = imePolicy,
                policyName = imePolicyName,
                requestedPolicy = imeRequestedPolicy,
                requestedPolicyName = imeRequestedPolicyName,
                degraded = imeDegraded,
                fallbackApplied = imeFallbackApplied,
                api = imeApi,
                error = imeError,
            )
        }
    }

    data class ShellPrivilegeCheckResult(
        val ok: Boolean,
        val uid: Int,
        val gid: Int? = null,
        val capEff: Long? = null,
        val capPrm: Long? = null,
        val failureReason: String? = null,
    )

    data class ShellLaunchArgs(
        val apkPath: String,
        val name: String,
        val width: Int,
        val height: Int,
        val densityDpi: Int,
        val flags: Int,
        val imePolicy: Int,
        val downgradeMethod: String = "unknown",
    )

    sealed class ProtocolMessage {
        data class Ready(val payload: ShellHelperReadyPayload) : ProtocolMessage()
        data class Frame(val bytes: ByteArray) : ProtocolMessage()
        data object Empty : ProtocolMessage()
        data object Released : ProtocolMessage()
        data class Error(val message: String) : ProtocolMessage()
    }

    /**
     * 仅在主特权进程处于 root (uid=0) 时启用 shell 降权 helper；
     * uid=2000（adb / 无线调试）及其他 uid 均走原有直连路径。
     */
    fun shouldUseShellDowngradeHelper(processUid: Int): Boolean = processUid == FakeContext.ROOT_UID

    fun parseProcStatusEffectiveId(procStatusText: String, fieldName: String): Int? {
        val prefix = "$fieldName:"
        val line = procStatusText.lineSequence().firstOrNull { it.startsWith(prefix) } ?: return null
        val columns = line.removePrefix(prefix).trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        // Linux /proc/self/status 格式：real eff saved fs
        val effToken = columns.getOrNull(1) ?: columns.getOrNull(0) ?: return null
        return effToken.toIntOrNull()
    }

    fun parseProcStatusHexField(procStatusText: String, fieldName: String): Long? {
        val prefix = "$fieldName:"
        val line = procStatusText.lineSequence().firstOrNull { it.startsWith(prefix) } ?: return null
        val hexToken = line.removePrefix(prefix).trim().split(Regex("\\s+")).firstOrNull() ?: return null
        return runCatching { java.lang.Long.parseUnsignedLong(hexToken, 16) }.getOrNull()
    }

    /**
     * 入口硬校验：必须为 uid=2000、有效 gid=2000（来自 /proc/self/status），且 CapEff/CapPrm 清零。
     * 参考 Droidance (Apache-2.0) 在 sidecar 启动时验证降权与能力集清零的策略。
     */
    fun evaluateHelperPrivilege(
        processUid: Int,
        procStatusText: String?,
    ): ShellPrivilegeCheckResult {
        if (processUid != SHELL_UID) {
            return ShellPrivilegeCheckResult(
                ok = false,
                uid = processUid,
                failureReason = "uid_not_shell(actual=$processUid,expected=$SHELL_UID)",
            )
        }
        if (procStatusText.isNullOrBlank()) {
            return ShellPrivilegeCheckResult(
                ok = false,
                uid = processUid,
                failureReason = "proc_status_unavailable",
            )
        }
        val effUid = parseProcStatusEffectiveId(procStatusText, "Uid")
        val effGid = parseProcStatusEffectiveId(procStatusText, "Gid")
        val capEff = parseProcStatusHexField(procStatusText, "CapEff")
        val capPrm = parseProcStatusHexField(procStatusText, "CapPrm")

        if (effUid != null && effUid != SHELL_UID) {
            return ShellPrivilegeCheckResult(
                ok = false,
                uid = processUid,
                gid = effGid,
                capEff = capEff,
                capPrm = capPrm,
                failureReason = "euid_not_shell(actual=$effUid,expected=$SHELL_UID)",
            )
        }
        if (effGid != null && effGid != SHELL_GID) {
            return ShellPrivilegeCheckResult(
                ok = false,
                uid = processUid,
                gid = effGid,
                capEff = capEff,
                capPrm = capPrm,
                failureReason = "egid_not_shell(actual=$effGid,expected=$SHELL_GID)",
            )
        }
        if (capEff == null) {
            return ShellPrivilegeCheckResult(
                ok = false,
                uid = processUid,
                gid = effGid,
                capEff = null,
                capPrm = capPrm,
                failureReason = "cap_eff_missing",
            )
        }
        if (capEff != 0L) {
            return ShellPrivilegeCheckResult(
                ok = false,
                uid = processUid,
                gid = effGid,
                capEff = capEff,
                capPrm = capPrm,
                failureReason = "cap_eff_nonzero(0x${java.lang.Long.toUnsignedString(capEff, 16)})",
            )
        }
        if (capPrm != null && capPrm != 0L) {
            return ShellPrivilegeCheckResult(
                ok = false,
                uid = processUid,
                gid = effGid,
                capEff = capEff,
                capPrm = capPrm,
                failureReason = "cap_prm_nonzero(0x${java.lang.Long.toUnsignedString(capPrm, 16)})",
            )
        }
        return ShellPrivilegeCheckResult(
            ok = true,
            uid = processUid,
            gid = effGid,
            capEff = capEff,
            capPrm = capPrm,
            failureReason = null,
        )
    }

    internal fun quotePosixArg(value: String): String {
        return "'" + value.replace("'", "'\\''") + "'"
    }

    fun buildShellHelperInnerCommand(args: ShellLaunchArgs): String {
        val nameB64 = Base64.getEncoder().encodeToString(args.name.toByteArray(Charsets.UTF_8))
        return buildString {
            append("CLASSPATH=")
            append(quotePosixArg(args.apkPath))
            append(' ')
            append(APP_PROCESS_BIN)
            append(" /system/bin ")
            append(HELPER_CLASS_NAME)
            append(" --name-b64=")
            append(quotePosixArg(nameB64))
            append(" --width=")
            append(args.width)
            append(" --height=")
            append(args.height)
            append(" --dpi=")
            append(args.densityDpi)
            append(" --flags=")
            append(args.flags)
            append(" --ime-policy=")
            append(args.imePolicy)
            append(" --method=")
            append(quotePosixArg(args.downgradeMethod))
        }
    }

    /**
     * 按优先级构造降权执行命令列表：
     * 1. `su -g 2000 2000 -c ...`（借鉴 Droidance 在 Magisk/KernelSU 环境的降权参数）；
     * 2. `su 2000 -c ...`（兼容不支持 `-g` 的 su 实现）；
     * 3. `setpriv --reuid=2000 --regid=2000 --clear-groups -- /system/bin/sh -c ...`。
     */
    fun buildDowngradeCommands(
        innerCommandBuilder: (method: String) -> String,
        suBinary: String = "su",
        setprivBinary: String = "setpriv",
    ): List<Pair<String, List<String>>> {
        val m1 = "su -g 2000 2000"
        val m2 = "su 2000"
        val m3 = "setpriv 2000:2000"
        return listOf(
            m1 to listOf(suBinary, "-g", SHELL_GID.toString(), SHELL_UID.toString(), "-c", innerCommandBuilder(m1)),
            m2 to listOf(suBinary, SHELL_UID.toString(), "-c", innerCommandBuilder(m2)),
            m3 to listOf(
                setprivBinary,
                "--reuid=$SHELL_UID",
                "--regid=$SHELL_GID",
                "--clear-groups",
                "--",
                "/system/bin/sh",
                "-c",
                innerCommandBuilder(m3),
            ),
        )
    }

    fun parseHelperArgs(args: Array<String>): ShellLaunchArgs {
        val map = LinkedHashMap<String, String>()
        for (raw in args) {
            val idx = raw.indexOf('=')
            if (idx > 2 && raw.startsWith("--")) {
                map[raw.substring(2, idx)] = raw.substring(idx + 1)
            }
        }
        val nameB64 = map["name-b64"]
            ?: throw IllegalArgumentException("missing --name-b64")
        val name = String(Base64.getDecoder().decode(nameB64), Charsets.UTF_8)
        val width = map["width"]?.toIntOrNull()
            ?: throw IllegalArgumentException("missing or invalid --width")
        val height = map["height"]?.toIntOrNull()
            ?: throw IllegalArgumentException("missing or invalid --height")
        val dpi = map["dpi"]?.toIntOrNull()
            ?: throw IllegalArgumentException("missing or invalid --dpi")
        val flags = map["flags"]?.toIntOrNull()
            ?: throw IllegalArgumentException("missing or invalid --flags")
        val imePolicy = map["ime-policy"]?.toIntOrNull()
            ?: HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY
        val method = map["method"]?.takeIf { it.isNotBlank() } ?: "unknown"
        return ShellLaunchArgs(
            apkPath = "",
            name = name,
            width = width,
            height = height,
            densityDpi = dpi,
            flags = flags,
            imePolicy = imePolicy,
            downgradeMethod = method,
        )
    }

    fun sanitizeSingleLine(raw: String): String {
        return raw.replace('\r', ' ').replace('\n', ' ').trim()
    }

    fun encodeReady(payload: ShellHelperReadyPayload): String =
        READY_PREFIX + json.encodeToString(payload)

    fun encodeFrame(jpegBytes: ByteArray): String =
        FRAME_PREFIX + Base64.getEncoder().encodeToString(jpegBytes)

    fun encodeError(message: String): String =
        ERROR_PREFIX + sanitizeSingleLine(message)

    fun parseProtocolLine(line: String?): ProtocolMessage? {
        if (line == null || !line.startsWith(PROTO_PREFIX)) return null
        return when {
            line.startsWith(READY_PREFIX) -> {
                val payloadJson = line.removePrefix(READY_PREFIX)
                runCatching {
                    ProtocolMessage.Ready(json.decodeFromString<ShellHelperReadyPayload>(payloadJson))
                }.getOrElse { err ->
                    ProtocolMessage.Error("ready_decode_failed:${err.javaClass.simpleName}:${err.message ?: "unknown"}")
                }
            }
            line.startsWith(FRAME_PREFIX) -> {
                val b64 = line.removePrefix(FRAME_PREFIX)
                runCatching {
                    ProtocolMessage.Frame(Base64.getDecoder().decode(b64))
                }.getOrElse { err ->
                    ProtocolMessage.Error("frame_decode_failed:${err.javaClass.simpleName}:${err.message ?: "unknown"}")
                }
            }
            line == LINE_EMPTY -> ProtocolMessage.Empty
            line == LINE_RELEASED -> ProtocolMessage.Released
            line.startsWith(ERROR_PREFIX) -> ProtocolMessage.Error(line.removePrefix(ERROR_PREFIX))
            else -> null
        }
    }
}

/**
 * 统一格式化 Issue #1 排查所需的身份诊断信息：
 * Process.myUid()、Shizuku.getUid()、实际传入的 packageName、getPackagesForUid(0) 结果及降权错误。
 */
internal object ShellIdentityDiagnostics {
    fun formatPackagesForUid0(
        packages: List<String>?,
        error: String? = null,
    ): String {
        if (!error.isNullOrBlank()) {
            return "error(${ShellDisplayHelperProtocol.sanitizeSingleLine(error)})"
        }
        return when {
            packages == null -> "null"
            packages.isEmpty() -> "[]"
            else -> "[${packages.joinToString(",")}]"
        }
    }

    fun formatDiagnosticSuffix(
        processUid: Int?,
        shizukuUid: Int?,
        packageName: String?,
        packagesForUid0: List<String>?,
        packagesForUid0Error: String? = null,
        downgradeError: String? = null,
    ): String {
        val parts = mutableListOf<String>()
        parts += "processUid=${processUid ?: "unavailable"}"
        parts += "shizukuUid=${shizukuUid ?: "unavailable"}"
        parts += "packageName=${packageName?.takeIf { it.isNotBlank() } ?: "null"}"
        parts += "packagesForUid0=${formatPackagesForUid0(packagesForUid0, packagesForUid0Error)}"
        if (!downgradeError.isNullOrBlank()) {
            parts += "downgradeError=${ShellDisplayHelperProtocol.sanitizeSingleLine(downgradeError)}"
        }
        return "[diag: ${parts.joinToString(", ")}]"
    }

    /**
     * App 侧（ShizukuManager）补全缺失的诊断字段，避免重复拼接。
     * UserService 侧可能无法调用 Shizuku.getUid()，此处由持有 Shizuku Binder 的 App 进程补齐。
     */
    fun appendAppSideDiagnosticsIfMissing(
        message: String,
        appProcessUid: Int?,
        shizukuUid: Int?,
        fallbackPackageName: String?,
        packagesForUid0: List<String>?,
        packagesForUid0Error: String? = null,
    ): String {
        val missing = mutableListOf<String>()
        if (!message.contains("processUid=") && appProcessUid != null) {
            missing += "processUid=$appProcessUid"
        }
        if (appProcessUid != null && message.contains("processUid=") && !message.contains("appProcessUid=")) {
            missing += "appProcessUid=$appProcessUid"
        }
        val hasRealShizukuUid = message.contains("shizukuUid=") && !message.contains("shizukuUid=unavailable")
        if (!hasRealShizukuUid) {
            missing += "shizukuUid=${shizukuUid ?: "unavailable"}"
        }
        if (!message.contains("packageName=") && !fallbackPackageName.isNullOrBlank()) {
            missing += "packageName=$fallbackPackageName"
        }
        val hasPackagesForUid0 = message.contains("packagesForUid0=") && !message.contains("packagesForUid0=error(")
        if (!hasPackagesForUid0) {
            missing += "packagesForUid0=${formatPackagesForUid0(packagesForUid0, packagesForUid0Error)}"
        }
        if (missing.isEmpty()) return message
        return "$message [app-diag: ${missing.joinToString(", ")}]"
    }
}

internal class ShellHelperVirtualDisplayHandle(
    override val displayId: Int,
    override val imePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome?,
    val downgradeMethod: String?,
    val helperUid: Int,
    private val process: java.lang.Process,
    private val writer: BufferedWriter,
    private val reader: BufferedReader,
    private val stderrBuffer: StringBuilder,
) : VirtualDisplayHandle {

    private val released = AtomicBoolean(false)
    private val ioLock = Any()

    override fun captureFrame(maxWidth: Int, quality: Int): ByteArray? {
        synchronized(ioLock) {
            if (released.get() || !process.isAlive) return null
            try {
                writer.write("${ShellDisplayHelperProtocol.CMD_CAPTURE} $maxWidth $quality\n")
                writer.flush()
                while (true) {
                    val line = reader.readLine() ?: return null
                    when (val msg = ShellDisplayHelperProtocol.parseProtocolLine(line)) {
                        is ShellDisplayHelperProtocol.ProtocolMessage.Frame -> return msg.bytes
                        is ShellDisplayHelperProtocol.ProtocolMessage.Empty -> return null
                        is ShellDisplayHelperProtocol.ProtocolMessage.Error -> {
                            runCatching {
                                android.util.Log.w(TAG, "helper capture error: ${msg.message}")
                            }
                            return null
                        }
                        is ShellDisplayHelperProtocol.ProtocolMessage.Released -> return null
                        is ShellDisplayHelperProtocol.ProtocolMessage.Ready -> continue
                        null -> continue
                    }
                }
            } catch (t: Throwable) {
                runCatching {
                    android.util.Log.w(TAG, "helper capture IPC failed: ${t.javaClass.simpleName}: ${t.message}")
                }
                return null
            }
        }
        return null
    }

    override fun release() {
        if (!released.compareAndSet(false, true)) return
        synchronized(ioLock) {
            runCatching {
                writer.write("${ShellDisplayHelperProtocol.CMD_RELEASE}\n")
                writer.flush()
            }
            runCatching {
                process.waitFor(RELEASE_WAIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            }
            runCatching { writer.close() }
            runCatching { reader.close() }
            if (process.isAlive) {
                runCatching { process.destroyForcibly() }
            }
            val stderrNote = synchronized(stderrBuffer) {
                stderrBuffer.toString().trim()
            }
            if (stderrNote.isNotEmpty()) {
                runCatching {
                    android.util.Log.d(TAG, "helper exited (displayId=$displayId), stderr=${stderrNote.take(300)}")
                }
            }
        }
    }

    companion object {
        private const val TAG = "MuseShellVdHelper"
        private const val RELEASE_WAIT_TIMEOUT_MS = 2_000L
    }
}

internal object ShellDisplayHelperLauncher {
    private const val TAG = "MuseShellVdHelper"
    private const val STARTUP_TIMEOUT_MS = 12_000L
    private const val MAX_STDERR_CHARS = 2048

    sealed class LaunchResult {
        data class Success(
            val handle: ShellHelperVirtualDisplayHandle,
            val method: String,
        ) : LaunchResult()

        data class Failure(
            val reason: String,
        ) : LaunchResult()
    }

    private fun resolveSuBinary(): String {
        val candidates = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/debug_ramdisk/su")
        return candidates.firstOrNull { path ->
            runCatching {
                val f = File(path)
                f.exists() && f.canExecute()
            }.getOrDefault(false)
        } ?: "su"
    }

    private fun resolveSetprivBinary(): String {
        val candidates = listOf("/system/bin/setpriv", "/vendor/bin/setpriv")
        return candidates.firstOrNull { path ->
            runCatching {
                val f = File(path)
                f.exists() && f.canExecute()
            }.getOrDefault(false)
        } ?: "setpriv"
    }

    fun resolveOwnApkPath(baseContext: Context?): String? {
        val candidates = mutableListOf<String?>()
        candidates += runCatching { baseContext?.applicationInfo?.sourceDir }.getOrNull()
        candidates += runCatching { baseContext?.packageResourcePath }.getOrNull()

        val candidatePackages = buildList {
            runCatching { baseContext?.packageName }
                .getOrNull()
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?.let { add(it) }
            if (!contains(SecurityBlacklist.SELF_PACKAGE)) {
                add(SecurityBlacklist.SELF_PACKAGE)
            }
        }
        val sysPm = runCatching { HiddenApiSupport.resolveSystemContext()?.packageManager }.getOrNull()
        for (pkg in candidatePackages) {
            candidates += runCatching {
                @Suppress("DEPRECATION")
                sysPm?.getApplicationInfo(pkg, 0)?.sourceDir
            }.getOrNull()
        }

        candidates += runCatching {
            ShellDisplayHelperMain::class.java.protectionDomain?.codeSource?.location?.path
        }.getOrNull()

        return candidates
            .mapNotNull { it?.trim()?.takeIf(String::isNotEmpty) }
            .firstOrNull { path ->
                runCatching {
                    val file = File(path)
                    file.isFile && file.canRead()
                }.getOrDefault(false)
            }
    }

    fun launch(
        apkPath: String,
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
        imePolicy: Int,
    ): LaunchResult {
        val suBin = resolveSuBinary()
        val setprivBin = resolveSetprivBinary()
        val attempts = ShellDisplayHelperProtocol.buildDowngradeCommands(
            innerCommandBuilder = { method ->
                ShellDisplayHelperProtocol.buildShellHelperInnerCommand(
                    ShellDisplayHelperProtocol.ShellLaunchArgs(
                        apkPath = apkPath,
                        name = name,
                        width = width,
                        height = height,
                        densityDpi = densityDpi,
                        flags = flags,
                        imePolicy = imePolicy,
                        downgradeMethod = method,
                    ),
                )
            },
            suBinary = suBin,
            setprivBinary = setprivBin,
        )

        val failures = mutableListOf<String>()
        for ((method, command) in attempts) {
            val result = tryLaunchOnce(method, command)
            if (result is LaunchResult.Success) {
                return result
            }
            if (result is LaunchResult.Failure) {
                failures += "[$method: ${result.reason}]"
            }
        }
        return LaunchResult.Failure(failures.joinToString("; "))
    }

    private fun tryLaunchOnce(method: String, command: List<String>): LaunchResult {
        val process = try {
            ProcessBuilder(command)
                .redirectErrorStream(false)
                .start()
        } catch (t: Throwable) {
            return LaunchResult.Failure("spawn_failed:${t.javaClass.simpleName}:${t.message ?: "unknown"}")
        }

        val stderrBuffer = StringBuilder()
        val stderrThread = Thread({
            runCatching {
                process.errorStream.bufferedReader(Charsets.UTF_8).use { errReader ->
                    val buf = CharArray(256)
                    while (true) {
                        val n = errReader.read(buf)
                        if (n <= 0) break
                        synchronized(stderrBuffer) {
                            if (stderrBuffer.length < MAX_STDERR_CHARS) {
                                val remaining = MAX_STDERR_CHARS - stderrBuffer.length
                                stderrBuffer.append(buf, 0, minOf(n, remaining))
                            }
                        }
                    }
                }
            }
        }, "wg-shell-vd-stderr").apply {
            isDaemon = true
            start()
        }

        val reader = BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8))
        val writer = BufferedWriter(OutputStreamWriter(process.outputStream, Charsets.UTF_8))

        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "wg-shell-vd-init").apply { isDaemon = true }
        }
        val initFuture = executor.submit<ShellDisplayHelperProtocol.ProtocolMessage?> {
            while (true) {
                val line = reader.readLine() ?: return@submit null
                val msg = ShellDisplayHelperProtocol.parseProtocolLine(line) ?: continue
                if (msg is ShellDisplayHelperProtocol.ProtocolMessage.Ready ||
                    msg is ShellDisplayHelperProtocol.ProtocolMessage.Error
                ) {
                    return@submit msg
                }
            }
            @Suppress("UNREACHABLE_CODE")
            null
        }

        val firstMsg = try {
            initFuture.get(STARTUP_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (t: Throwable) {
            initFuture.cancel(true)
            cleanupFailedProcess(process, writer, reader, stderrThread)
            val errTail = readStderrSnippet(stderrBuffer)
            return LaunchResult.Failure(
                "startup_timeout_or_err:${t.javaClass.simpleName}:${t.message ?: "timeout"}$errTail",
            )
        } finally {
            executor.shutdownNow()
        }

        when (firstMsg) {
            is ShellDisplayHelperProtocol.ProtocolMessage.Ready -> {
                val payload = firstMsg.payload
                if (payload.uid != ShellDisplayHelperProtocol.SHELL_UID) {
                    cleanupFailedProcess(process, writer, reader, stderrThread)
                    return LaunchResult.Failure("unexpected_helper_uid:${payload.uid}")
                }
                if (payload.displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
                    cleanupFailedProcess(process, writer, reader, stderrThread)
                    return LaunchResult.Failure("invalid_display_id:${payload.displayId}")
                }
                val handle = ShellHelperVirtualDisplayHandle(
                    displayId = payload.displayId,
                    imePolicyOutcome = payload.toImePolicyOutcome(),
                    downgradeMethod = payload.downgradeMethod ?: method,
                    helperUid = payload.uid,
                    process = process,
                    writer = writer,
                    reader = reader,
                    stderrBuffer = stderrBuffer,
                )
                runCatching {
                    android.util.Log.i(
                        TAG,
                        "ShellDisplayHelper ready: displayId=${payload.displayId}, uid=${payload.uid}, " +
                            "gid=${payload.gid}, capEff=${payload.capEff}, pkg=${payload.packageName}, method=$method",
                    )
                }
                return LaunchResult.Success(handle = handle, method = method)
            }
            is ShellDisplayHelperProtocol.ProtocolMessage.Error -> {
                cleanupFailedProcess(process, writer, reader, stderrThread)
                val errTail = readStderrSnippet(stderrBuffer)
                return LaunchResult.Failure("helper_error:${firstMsg.message}$errTail")
            }
            else -> {
                cleanupFailedProcess(process, writer, reader, stderrThread)
                val exitCode = runCatching {
                    if (!process.isAlive) process.exitValue() else null
                }.getOrNull()
                val errTail = readStderrSnippet(stderrBuffer)
                return LaunchResult.Failure("eof_before_ready(exitCode=${exitCode ?: "alive"})$errTail")
            }
        }
    }

    private fun readStderrSnippet(stderrBuffer: StringBuilder): String {
        val text = synchronized(stderrBuffer) { stderrBuffer.toString().trim() }
        return if (text.isEmpty()) "" else ", stderr=${ShellDisplayHelperProtocol.sanitizeSingleLine(text).take(300)}"
    }

    private fun cleanupFailedProcess(
        process: java.lang.Process,
        writer: BufferedWriter,
        reader: BufferedReader,
        stderrThread: Thread,
    ) {
        runCatching { writer.close() }
        runCatching { reader.close() }
        runCatching { process.destroyForcibly() }
        runCatching { process.waitFor(500L, TimeUnit.MILLISECONDS) }
        runCatching { stderrThread.join(200L) }
    }
}

/**
 * 以 uid/gid=2000（com.android.shell）运行的独立 app_process 入口，仅负责：
 * 1. 校验自身处于 uid=2000、gid=2000 且能力集（CapEff / CapPrm）清零；
 * 2. 创建 VirtualDisplay + ImageReader 并应用 IME policy；
 * 3. 通过 stdin/stdout 协议响应主进程的 CAPTURE 与 RELEASE 请求；
 * 4. 父进程退出（stdin EOF）时自动释放虚拟屏资源，不留残留。
 */
object ShellDisplayHelperMain {
    private const val IMAGE_READER_MAX_IMAGES = 4

    @JvmStatic
    fun main(args: Array<String>) {
        val protoOut: PrintStream = System.out
        fun emit(line: String) {
            synchronized(protoOut) {
                protoOut.println(line)
                protoOut.flush()
            }
        }

        val myUid = runCatching { Process.myUid() }.getOrElse { -1 }
        val procStatus = runCatching { File("/proc/self/status").readText(Charsets.UTF_8) }.getOrNull()
        val privCheck = ShellDisplayHelperProtocol.evaluateHelperPrivilege(myUid, procStatus)
        if (!privCheck.ok) {
            emit(ShellDisplayHelperProtocol.encodeError("privilege_check_failed:${privCheck.failureReason}"))
            exitProcess(10)
        }

        val parsed = try {
            ShellDisplayHelperProtocol.parseHelperArgs(args)
        } catch (t: Throwable) {
            emit(ShellDisplayHelperProtocol.encodeError("bad_args:${t.javaClass.simpleName}:${t.message ?: "unknown"}"))
            exitProcess(11)
        }

        var readerThread: HandlerThread? = null
        var handle: AndroidVirtualDisplayHandle? = null
        try {
            if (Looper.myLooper() == null) {
                runCatching { Looper.prepareMainLooper() }
            }
            HiddenApiSupport.ensureExempted()

            val fakeContext = FakeContext(base = null, uid = FakeContext.SHELL_UID)
            val thread = HandlerThread("wg-shell-vd-reader").apply { start() }
            readerThread = thread
            val handler = Handler(thread.looper)

            val imageReader = ImageReader.newInstance(
                parsed.width,
                parsed.height,
                PixelFormat.RGBA_8888,
                IMAGE_READER_MAX_IMAGES,
            )

            val displayManager = fakeContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            if (displayManager == null) {
                runCatching { imageReader.close() }
                emit(ShellDisplayHelperProtocol.encodeError("${ErrorCodes.ERR_ACTION_FAILED}: DisplayManager=null"))
                exitProcess(12)
            }

            val virtualDisplay = try {
                displayManager.createVirtualDisplay(
                    parsed.name,
                    parsed.width,
                    parsed.height,
                    parsed.densityDpi,
                    imageReader.surface,
                    parsed.flags,
                )
            } catch (t: Throwable) {
                runCatching { imageReader.close() }
                emit(
                    ShellDisplayHelperProtocol.encodeError(
                        "${t.javaClass.simpleName}:${t.message ?: "createVirtualDisplay_failed"} " +
                            "(helperUid=$myUid,pkg=${fakeContext.packageName})",
                    ),
                )
                exitProcess(13)
            }

            if (virtualDisplay == null) {
                runCatching { imageReader.close() }
                emit(ShellDisplayHelperProtocol.encodeError("createVirtualDisplay_returned_null"))
                exitProcess(14)
            }

            val displayId = virtualDisplay.display?.displayId ?: -1
            if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
                runCatching { virtualDisplay.surface = null }
                runCatching { virtualDisplay.release() }
                runCatching { imageReader.close() }
                emit(ShellDisplayHelperProtocol.encodeError("invalid_display_id:$displayId"))
                exitProcess(15)
            }

            val imeOutcome = HiddenApiSupport.setDisplayImePolicyForVirtualDisplay(
                displayId = displayId,
                preferredPolicy = parsed.imePolicy,
            )

            val createdHandle = AndroidVirtualDisplayHandle(
                displayId = displayId,
                virtualDisplay = virtualDisplay,
                imageReader = imageReader,
                imePolicyOutcome = imeOutcome,
            )
            handle = createdHandle
            imageReader.setOnImageAvailableListener({ reader ->
                createdHandle.onImageAvailable(reader)
            }, handler)

            emit(
                ShellDisplayHelperProtocol.encodeReady(
                    ShellDisplayHelperProtocol.ShellHelperReadyPayload(
                        displayId = displayId,
                        uid = myUid,
                        gid = privCheck.gid,
                        capEff = privCheck.capEff,
                        capPrm = privCheck.capPrm,
                        packageName = fakeContext.packageName,
                        downgradeMethod = parsed.downgradeMethod,
                        imeApplied = imeOutcome.applied,
                        imePolicy = imeOutcome.policy,
                        imePolicyName = imeOutcome.policyName,
                        imeRequestedPolicy = imeOutcome.requestedPolicy,
                        imeRequestedPolicyName = imeOutcome.requestedPolicyName,
                        imeDegraded = imeOutcome.degraded,
                        imeFallbackApplied = imeOutcome.fallbackApplied,
                        imeApi = imeOutcome.api,
                        imeError = imeOutcome.error,
                    ),
                ),
            )

            val stdinReader = BufferedReader(InputStreamReader(System.`in`, Charsets.UTF_8))
            var explicitRelease = false
            while (true) {
                val cmdLine = stdinReader.readLine() ?: break
                val trimmed = cmdLine.trim()
                if (trimmed.isEmpty()) continue
                when {
                    trimmed == ShellDisplayHelperProtocol.CMD_RELEASE -> {
                        explicitRelease = true
                        break
                    }
                    trimmed.startsWith(ShellDisplayHelperProtocol.CMD_CAPTURE) -> {
                        val parts = trimmed.split(Regex("\\s+"))
                        val maxWidth = parts.getOrNull(1)?.toIntOrNull() ?: 720
                        val quality = parts.getOrNull(2)?.toIntOrNull() ?: 70
                        try {
                            val jpeg = createdHandle.captureFrame(maxWidth = maxWidth, quality = quality)
                            if (jpeg != null && jpeg.isNotEmpty()) {
                                emit(ShellDisplayHelperProtocol.encodeFrame(jpeg))
                            } else {
                                emit(ShellDisplayHelperProtocol.LINE_EMPTY)
                            }
                        } catch (t: Throwable) {
                            emit(
                                ShellDisplayHelperProtocol.encodeError(
                                    "capture_failed:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
                                ),
                            )
                        }
                    }
                    else -> {
                        emit(ShellDisplayHelperProtocol.encodeError("unknown_cmd:$trimmed"))
                    }
                }
            }

            runCatching { createdHandle.release() }
            handle = null
            if (explicitRelease) {
                emit(ShellDisplayHelperProtocol.LINE_RELEASED)
            }
            exitProcess(0)
        } catch (t: Throwable) {
            emit(ShellDisplayHelperProtocol.encodeError("fatal:${t.javaClass.simpleName}:${t.message ?: "unknown"}"))
            exitProcess(16)
        } finally {
            runCatching { handle?.release() }
            runCatching { readerThread?.quitSafely() }
        }
    }
}
