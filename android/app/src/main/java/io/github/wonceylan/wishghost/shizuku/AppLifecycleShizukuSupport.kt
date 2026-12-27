package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.dhizuku.AppManagementGuard
import io.github.wonceylan.wishghost.dhizuku.AppTargetMetadata
import io.github.wonceylan.wishghost.executor.FileDeletePrecheckDto
import io.github.wonceylan.wishghost.executor.FileDeleteResultDto
import io.github.wonceylan.wishghost.executor.FileListResultDto
import io.github.wonceylan.wishghost.executor.FileReadResultDto
import io.github.wonceylan.wishghost.executor.FileTransferConstants
import io.github.wonceylan.wishghost.executor.FileWhitelistPolicy
import io.github.wonceylan.wishghost.executor.FileWriteResultDto
import io.github.wonceylan.wishghost.executor.LocalFileTransferBackend
import io.github.wonceylan.wishghost.executor.ShizukuFileOpRequest
import io.github.wonceylan.wishghost.executor.WhitelistPathResolution
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.update.SelfUpdateValidator
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.util.Locale
import java.util.concurrent.TimeUnit

@Serializable
data class ShizukuForceStopResult(
    val ok: Boolean,
    val code: String = ErrorCodes.OK,
    val message: String = "success",
    val packageName: String = "",
    val commandExitCode: Int = -1,
    val wasRunning: Boolean = false,
    val verifiedStopped: Boolean = false,
    val remainingPids: List<Int> = emptyList(),
    val probeSource: String = "ps",
    val executorUid: Int = -1,
)

@Serializable
data class ShizukuPackageOpResult(
    val ok: Boolean,
    val code: String = ErrorCodes.OK,
    val message: String = "success",
    val packageName: String = "",
    val commandExitCode: Int = -1,
    val channel: String = "shizuku",
    val method: String = "",
    val dataPreserved: Boolean = true,
    val externalCacheFilesDeleted: Int = 0,
    val executorUid: Int = -1,
)

/**
 * Shizuku 应用生命周期与白名单文件兜底能力接口（供 ShizukuManager 与单测复用）。
 */
interface ShizukuAppLifecycleOperations {
    fun currentStatus(): ShizukuStatus
    fun forceStopPackage(packageName: String): ShizukuOperationResult<ShizukuForceStopResult>
    fun installApkFromPath(apkPath: String, expectedPackageName: String): ShizukuOperationResult<ShizukuPackageOpResult>
    fun uninstallPackage(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult>
    fun clearPackageCache(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult>
    fun executeWhitelistedFileOp(requestJson: String): ShizukuOperationResult<String>
}

/**
 * 进程状态回读解析器（纯 Kotlin，便于 JVM 单元测试）：
 * 解析 `ps -A -o PID,NAME` 与 `pidof <pkg>` 输出，识别主进程及 `pkg:*` 子进程，防止强停假成功。
 */
object ProcessStateProbeParser {
    private val whitespaceRegex = Regex("\\s+")

    fun parsePsOutput(psOutput: String, packageName: String): List<Int> {
        val target = packageName.trim()
        if (target.isEmpty() || psOutput.isBlank()) return emptyList()
        val pids = LinkedHashSet<Int>()
        for (rawLine in psOutput.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val parts = line.split(whitespaceRegex, limit = 2)
            if (parts.size < 2) continue
            val pid = parts[0].toIntOrNull() ?: continue
            if (pid <= 0) continue
            val procName = parts[1].trim().substringBefore(' ')
            if (procName == target || procName.startsWith("$target:")) {
                pids.add(pid)
            }
        }
        return pids.sorted()
    }

    fun parsePidofOutput(pidofOutput: String): List<Int> {
        if (pidofOutput.isBlank()) return emptyList()
        return pidofOutput.trim()
            .split(whitespaceRegex)
            .mapNotNull { it.toIntOrNull()?.takeIf { pid -> pid > 0 } }
            .distinct()
            .sorted()
    }
}

internal data class ShizukuShellResult(
    val exitCode: Int,
    val output: String,
    val timedOut: Boolean = false,
)

/**
 * 运行于 Shizuku UserService 内的纯逻辑执行核（可注入 shellRunner / cacheCleaner 进行 JVM 单测）。
 */
internal class ShizukuAppLifecycleExecutorCore(
    private val uidProvider: () -> Int = { runCatching { android.os.Process.myUid() }.getOrDefault(2000) },
    private val shellRunner: (command: List<String>, stdinFile: File?, timeoutMs: Long) -> ShizukuShellResult = ::defaultRunShellCommand,
    private val platformCacheCleaner: (packageName: String) -> Pair<Boolean, String> = ::defaultDeleteAppCacheViaBinder,
    private val sleepMs: (Long) -> Unit = { ms -> Thread.sleep(ms) },
    private val whitelistPolicyProvider: () -> FileWhitelistPolicy = { FileWhitelistPolicy.createAndroid(null) },
) {
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    fun forceStopPackageJson(rawPackageName: String?): String =
        json.encodeToString(forceStopPackage(rawPackageName))

    fun forceStopPackage(rawPackageName: String?): ShizukuForceStopResult {
        val pkg = sanitizePackageName(rawPackageName)
            ?: return ShizukuForceStopResult(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "app.force_stop 包名非法",
                executorUid = uidProvider(),
            )

        // UserService 侧二次安全护栏（纵深防御）
        when (val guard = AppManagementGuard.evaluateTarget("app.force_stop", AppTargetMetadata(packageName = pkg))) {
            is WindowGuardResult.Blocked -> return ShizukuForceStopResult(
                ok = false,
                code = guard.code,
                message = guard.reason,
                packageName = pkg,
                executorUid = uidProvider(),
            )
            WindowGuardResult.Allowed -> Unit
        }

        val uid = uidProvider()
        val beforeProbe = probeRunningPids(pkg)
        val stopCmd = shellRunner(listOf("am", "force-stop", pkg), null, FORCE_STOP_TIMEOUT_MS)
        if (stopCmd.timedOut) {
            return ShizukuForceStopResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "am force-stop 执行超时（>${FORCE_STOP_TIMEOUT_MS}ms）",
                packageName = pkg,
                commandExitCode = stopCmd.exitCode,
                wasRunning = beforeProbe.first.isNotEmpty(),
                verifiedStopped = false,
                remainingPids = beforeProbe.first,
                probeSource = beforeProbe.second,
                executorUid = uid,
            )
        }
        if (stopCmd.exitCode != 0 || containsFatalShellError(stopCmd.output)) {
            val detail = stopCmd.output.trim().take(240).ifEmpty { "exit=${stopCmd.exitCode}" }
            return ShizukuForceStopResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "am force-stop 执行失败：$detail",
                packageName = pkg,
                commandExitCode = stopCmd.exitCode,
                wasRunning = beforeProbe.first.isNotEmpty(),
                verifiedStopped = false,
                remainingPids = beforeProbe.first,
                probeSource = beforeProbe.second,
                executorUid = uid,
            )
        }

        // 强停后回读进程状态验证（最多 3 次短轮询，绝不假成功）
        var latestPids: List<Int> = emptyList()
        var latestSource = beforeProbe.second
        var probeSucceeded = false
        for (attempt in 0 until VERIFY_POLL_ATTEMPTS) {
            val (pids, source, ok) = probeRunningPidsWithStatus(pkg)
            latestPids = pids
            latestSource = source
            probeSucceeded = ok
            if (ok && pids.isEmpty()) {
                return ShizukuForceStopResult(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    packageName = pkg,
                    commandExitCode = stopCmd.exitCode,
                    wasRunning = beforeProbe.first.isNotEmpty(),
                    verifiedStopped = true,
                    remainingPids = emptyList(),
                    probeSource = latestSource,
                    executorUid = uid,
                )
            }
            if (attempt < VERIFY_POLL_ATTEMPTS - 1) {
                runCatching { sleepMs(VERIFY_POLL_INTERVAL_MS) }
            }
        }

        if (!probeSucceeded) {
            return ShizukuForceStopResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "am force-stop 已执行，但无法回读进程状态验证结果（不返回假成功）",
                packageName = pkg,
                commandExitCode = stopCmd.exitCode,
                wasRunning = beforeProbe.first.isNotEmpty(),
                verifiedStopped = false,
                remainingPids = latestPids,
                probeSource = latestSource,
                executorUid = uid,
            )
        }

        return ShizukuForceStopResult(
            ok = false,
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = "am force-stop 后回读检测到目标进程仍在运行（remaining_pids=${latestPids.joinToString(",")}）",
            packageName = pkg,
            commandExitCode = stopCmd.exitCode,
            wasRunning = true,
            verifiedStopped = false,
            remainingPids = latestPids,
            probeSource = latestSource,
            executorUid = uid,
        )
    }

    fun installApkFromPathJson(rawApkPath: String?, rawExpectedPkg: String?): String =
        json.encodeToString(installApkFromPath(rawApkPath, rawExpectedPkg))

    fun installApkFromPath(rawApkPath: String?, rawExpectedPkg: String?): ShizukuPackageOpResult {
        val uid = uidProvider()
        val expectedPkg = sanitizePackageName(rawExpectedPkg)
            ?: return ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "installApkFromPath 缺少合法包名",
                executorUid = uid,
            )

        if (SecurityBlacklist.isSelfPackage(expectedPkg)) {
            return ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "自身包更新必须走 update.install 专用通道，禁止通过 app.install 安装",
                packageName = expectedPkg,
                executorUid = uid,
            )
        }

        when (val guard = AppManagementGuard.evaluateTarget("app.install", AppTargetMetadata(packageName = expectedPkg))) {
            is WindowGuardResult.Blocked -> return ShizukuPackageOpResult(
                ok = false,
                code = guard.code,
                message = guard.reason,
                packageName = expectedPkg,
                executorUid = uid,
            )
            WindowGuardResult.Allowed -> Unit
        }

        val resolved = when (val r = whitelistPolicyProvider().resolveForRead(rawApkPath.orEmpty())) {
            is WhitelistPathResolution.Denied -> return ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
                message = "APK 路径未通过白名单校验：${r.message}",
                packageName = expectedPkg,
                executorUid = uid,
            )
            is WhitelistPathResolution.Allowed -> r
        }

        val apkPath = resolved.resolvedPath
        if (!apkPath.fileName.toString().lowercase(Locale.US).endsWith(".apk") ||
            !Files.isRegularFile(apkPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            return ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "目标路径不是普通 .apk 文件",
                packageName = expectedPkg,
                executorUid = uid,
            )
        }

        val apkFile = apkPath.toFile()
        val size = apkFile.length()
        if (size <= 0L || size > SelfUpdateValidator.MAX_APK_SIZE_BYTES) {
            return ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_FILE_TOO_LARGE,
                message = "APK 文件大小非法或超出限制（${size} B）",
                packageName = expectedPkg,
                executorUid = uid,
            )
        }

        // 通过 stdin 流式喂给 `cmd package install -r -S <size>`，兼容 Android 10-15 SELinux
        val cmdRes = shellRunner(
            listOf("cmd", "package", "install", "-r", "-S", size.toString()),
            apkFile,
            INSTALL_TIMEOUT_MS,
        )
        val outTrim = cmdRes.output.trim()
        val succeeded = !cmdRes.timedOut && cmdRes.exitCode == 0 && outTrim.contains("Success")
        return if (succeeded) {
            ShizukuPackageOpResult(
                ok = true,
                code = ErrorCodes.OK,
                message = "Shizuku 静默安装已提交成功",
                packageName = expectedPkg,
                commandExitCode = cmdRes.exitCode,
                channel = "shizuku",
                method = "cmd_package_install_stream",
                executorUid = uid,
            )
        } else {
            ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = if (cmdRes.timedOut) {
                    "Shizuku 静默安装超时"
                } else {
                    "Shizuku 静默安装失败：${outTrim.take(240).ifEmpty { "exit=${cmdRes.exitCode}" }}"
                },
                packageName = expectedPkg,
                commandExitCode = cmdRes.exitCode,
                channel = "shizuku",
                method = "cmd_package_install_stream",
                executorUid = uid,
            )
        }
    }

    fun uninstallPackageJson(rawPackageName: String?): String =
        json.encodeToString(uninstallPackage(rawPackageName))

    fun uninstallPackage(rawPackageName: String?): ShizukuPackageOpResult {
        val uid = uidProvider()
        val pkg = sanitizePackageName(rawPackageName)
            ?: return ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "app.uninstall 包名非法",
                executorUid = uid,
            )

        when (val guard = AppManagementGuard.evaluateUninstallTarget(AppTargetMetadata(packageName = pkg))) {
            is WindowGuardResult.Blocked -> return ShizukuPackageOpResult(
                ok = false,
                code = guard.code,
                message = guard.reason,
                packageName = pkg,
                executorUid = uid,
            )
            WindowGuardResult.Allowed -> Unit
        }

        val cmdRes = shellRunner(
            listOf("cmd", "package", "uninstall", "--user", "0", pkg),
            null,
            UNINSTALL_TIMEOUT_MS,
        )
        val outTrim = cmdRes.output.trim()
        val succeeded = !cmdRes.timedOut && cmdRes.exitCode == 0 && outTrim.contains("Success")
        return if (succeeded) {
            ShizukuPackageOpResult(
                ok = true,
                code = ErrorCodes.OK,
                message = "Shizuku 卸载命令返回 Success",
                packageName = pkg,
                commandExitCode = cmdRes.exitCode,
                channel = "shizuku",
                method = "cmd_package_uninstall",
                executorUid = uid,
            )
        } else {
            ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = if (cmdRes.timedOut) {
                    "Shizuku 卸载执行超时"
                } else {
                    "Shizuku 卸载失败：${outTrim.take(240).ifEmpty { "exit=${cmdRes.exitCode}" }}"
                },
                packageName = pkg,
                commandExitCode = cmdRes.exitCode,
                channel = "shizuku",
                method = "cmd_package_uninstall",
                executorUid = uid,
            )
        }
    }

    fun clearPackageCacheJson(rawPackageName: String?): String =
        json.encodeToString(clearPackageCache(rawPackageName))

    /**
     * 仅清除缓存，严禁调用 `pm clear`（会清除应用数据）！
     */
    fun clearPackageCache(rawPackageName: String?): ShizukuPackageOpResult {
        val uid = uidProvider()
        val pkg = sanitizePackageName(rawPackageName)
            ?: return ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "app.clear_cache 包名非法",
                executorUid = uid,
            )

        when (val guard = AppManagementGuard.evaluateTarget("app.clear_cache", AppTargetMetadata(packageName = pkg))) {
            is WindowGuardResult.Blocked -> return ShizukuPackageOpResult(
                ok = false,
                code = guard.code,
                message = guard.reason,
                packageName = pkg,
                executorUid = uid,
            )
            WindowGuardResult.Allowed -> Unit
        }

        val (binderOk, binderDetail) = runCatching { platformCacheCleaner(pkg) }
            .getOrElse { err -> false to (err.message ?: err.javaClass.simpleName) }

        val externalDeleted = cleanExternalCacheSafely(pkg)

        return if (binderOk) {
            ShizukuPackageOpResult(
                ok = true,
                code = ErrorCodes.OK,
                message = "已清除应用缓存（仅缓存，应用数据保留）",
                packageName = pkg,
                commandExitCode = 0,
                channel = "shizuku",
                method = binderDetail,
                dataPreserved = true,
                externalCacheFilesDeleted = externalDeleted,
                executorUid = uid,
            )
        } else {
            ShizukuPackageOpResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "清除应用缓存失败（不会降级为 pm clear 以免清数据）：$binderDetail",
                packageName = pkg,
                commandExitCode = -1,
                channel = "shizuku",
                method = binderDetail,
                dataPreserved = true,
                externalCacheFilesDeleted = externalDeleted,
                executorUid = uid,
            )
        }
    }

    /**
     * 在 Shizuku UserService 进程内执行受白名单约束的文件操作（仅作 Android 11+ Scoped Storage 兜底）。
     */
    fun executeWhitelistedFileOpJson(requestJson: String?): String {
        val req = runCatching {
            json.decodeFromString<ShizukuFileOpRequest>(requestJson.orEmpty())
        }.getOrElse {
            return json.encodeToString(
                FileListResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "Shizuku 文件操作请求 JSON 解析失败",
                ),
            )
        }

        val backend = LocalFileTransferBackend(whitelistPolicy = whitelistPolicyProvider())
        return when (req.op) {
            "list" -> json.encodeToString(
                backend.listDirectory(
                    path = req.path,
                    limit = req.limit,
                    includeHidden = req.includeHidden,
                ),
            )
            "read" -> json.encodeToString(
                backend.readChunk(
                    path = req.path,
                    offset = req.offset,
                    length = req.length,
                ),
            )
            "write" -> {
                val bytes = runCatching {
                    val b64 = req.dataBase64.orEmpty()
                    if (b64.isEmpty()) ByteArray(0) else Base64Strict.decode(b64, "data_base64")
                }.getOrElse {
                    return json.encodeToString(
                        FileWriteResultDto(
                            ok = false,
                            code = ErrorCodes.ERR_INVALID_PARAMS,
                            message = "data_base64 解码失败",
                            path = req.path,
                        ),
                    )
                }
                json.encodeToString(
                    backend.writeChunk(
                        path = req.path,
                        chunkBytes = bytes,
                        offset = req.offset,
                        uploadId = req.uploadId,
                        totalSize = req.totalSize,
                        expectedSha256 = req.expectedSha256,
                        expectedChunkSha256 = req.expectedChunkSha256,
                        finalChunk = req.finalChunk,
                        overwrite = req.overwrite,
                    ),
                )
            }
            "precheck_delete" -> json.encodeToString(backend.precheckDelete(req.path))
            "delete" -> json.encodeToString(backend.deleteRegularFile(req.path))
            else -> json.encodeToString(
                FileListResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "不支持的 Shizuku 文件操作类型：${req.op}",
                ),
            )
        }
    }

    private fun probeRunningPids(packageName: String): Pair<List<Int>, String> {
        val (pids, source, _) = probeRunningPidsWithStatus(packageName)
        return pids to source
    }

    private fun probeRunningPidsWithStatus(packageName: String): Triple<List<Int>, String, Boolean> {
        val psRes = shellRunner(listOf("ps", "-A", "-o", "PID,NAME"), null, PROBE_TIMEOUT_MS)
        if (!psRes.timedOut && psRes.exitCode == 0 && psRes.output.isNotBlank()) {
            return Triple(ProcessStateProbeParser.parsePsOutput(psRes.output, packageName), "ps", true)
        }
        val pidofRes = shellRunner(listOf("pidof", packageName), null, PROBE_TIMEOUT_MS)
        if (!pidofRes.timedOut && (pidofRes.exitCode == 0 || pidofRes.exitCode == 1)) {
            return Triple(ProcessStateProbeParser.parsePidofOutput(pidofRes.output), "pidof", true)
        }
        return Triple(emptyList(), "unavailable", false)
    }

    private fun cleanExternalCacheSafely(packageName: String): Int {
        val extCacheDir = runCatching {
            Paths.get("/storage/emulated/0/Android/data/$packageName/cache")
        }.getOrNull() ?: return 0
        if (!Files.exists(extCacheDir, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(extCacheDir) ||
            !Files.isDirectory(extCacheDir, LinkOption.NOFOLLOW_LINKS)
        ) {
            return 0
        }
        val canonicalCacheRoot = runCatching { extCacheDir.toRealPath() }.getOrNull() ?: return 0
        var deleted = 0
        fun deleteChildren(dir: Path) {
            runCatching {
                Files.newDirectoryStream(dir).use { stream ->
                    for (child in stream) {
                        if (Files.isSymbolicLink(child)) continue
                        val realChild = runCatching { child.toRealPath() }.getOrNull() ?: continue
                        if (!realChild.startsWith(canonicalCacheRoot)) continue
                        if (Files.isDirectory(child, LinkOption.NOFOLLOW_LINKS)) {
                            deleteChildren(child)
                            runCatching { Files.deleteIfExists(child) }
                        } else if (Files.isRegularFile(child, LinkOption.NOFOLLOW_LINKS)) {
                            if (runCatching { Files.deleteIfExists(child) }.getOrDefault(false)) {
                                deleted++
                            }
                        }
                    }
                }
            }
        }
        deleteChildren(canonicalCacheRoot)
        return deleted
    }

    private fun containsFatalShellError(output: String): Boolean {
        val lower = output.lowercase(Locale.US)
        return lower.contains("securityexception") ||
            lower.contains("permission denied") ||
            lower.contains("unknown package") ||
            lower.contains("exception occurred")
    }

    private fun sanitizePackageName(raw: String?): String? {
        val cleaned = raw?.trim().orEmpty()
        if (cleaned.isEmpty() || cleaned.length > MAX_PACKAGE_NAME_LENGTH || cleaned.any { it.isWhitespace() || it.isISOControl() }) {
            return null
        }
        return if (PACKAGE_NAME_PATTERN.matches(cleaned)) cleaned else null
    }

    companion object {
        private const val FORCE_STOP_TIMEOUT_MS = 10_000L
        private const val PROBE_TIMEOUT_MS = 5_000L
        private const val INSTALL_TIMEOUT_MS = 45_000L
        private const val UNINSTALL_TIMEOUT_MS = 25_000L
        private const val VERIFY_POLL_ATTEMPTS = 3
        private const val VERIFY_POLL_INTERVAL_MS = 200L
        private const val MAX_SHELL_OUTPUT_BYTES = 512 * 1024
        private const val MAX_PACKAGE_NAME_LENGTH = 256
        private val PACKAGE_NAME_PATTERN = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")

        internal fun defaultRunShellCommand(
            command: List<String>,
            stdinFile: File?,
            timeoutMs: Long,
        ): ShizukuShellResult {
            val process = ProcessBuilder(command)
                .redirectErrorStream(true)
                .start()

            val buffer = ByteArrayOutputStream()
            val readerThread = Thread {
                runCatching {
                    process.inputStream.use { input ->
                        val chunk = ByteArray(8192)
                        while (true) {
                            val r = input.read(chunk)
                            if (r < 0) break
                            if (buffer.size() < MAX_SHELL_OUTPUT_BYTES) {
                                val allowed = minOf(r, MAX_SHELL_OUTPUT_BYTES - buffer.size())
                                buffer.write(chunk, 0, allowed)
                            }
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            if (stdinFile != null) {
                runCatching {
                    process.outputStream.use { out ->
                        FileInputStream(stdinFile).use { input ->
                            val buf = ByteArray(64 * 1024)
                            while (true) {
                                val r = input.read(buf)
                                if (r < 0) break
                                if (r > 0) out.write(buf, 0, r)
                            }
                            out.flush()
                        }
                    }
                }
            } else {
                runCatching { process.outputStream.close() }
            }

            val finished = process.waitFor(timeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                readerThread.join(500L)
                return ShizukuShellResult(-1, buffer.toString(Charsets.UTF_8.name()), timedOut = true)
            }
            readerThread.join(1_000L)
            return ShizukuShellResult(process.exitValue(), buffer.toString(Charsets.UTF_8.name()), timedOut = false)
        }

        /**
         * 通过反射调用系统 IPackageManager.deleteApplicationCacheFilesAsUser(pkg, 0, null) 仅清除应用缓存（绝不清数据）。
         */
        internal fun defaultDeleteAppCacheViaBinder(packageName: String): Pair<Boolean, String> {
            HiddenApiSupport.ensureExempted()
            return try {
                val smClass = Class.forName("android.os.ServiceManager")
                val getService = smClass.getMethod("getService", String::class.java)
                val binder = getService.invoke(null, "package")
                    ?: return false to "ServiceManager.getService(package) 返回空"
                val stubClass = Class.forName("android.content.pm.IPackageManager\$Stub")
                val asInterface = stubClass.getMethod("asInterface", android.os.IBinder::class.java)
                val pmService = asInterface.invoke(null, binder)
                    ?: return false to "IPackageManager.Stub.asInterface 返回空"
                val observerClass = Class.forName("android.content.pm.IPackageDataObserver")

                val asUserMethod = runCatching {
                    pmService.javaClass.getMethod(
                        "deleteApplicationCacheFilesAsUser",
                        String::class.java,
                        Int::class.javaPrimitiveType,
                        observerClass,
                    )
                }.getOrNull()
                if (asUserMethod != null) {
                    asUserMethod.invoke(pmService, packageName, 0, null)
                    return true to "ipackagemanager_delete_cache_as_user"
                }

                val legacyMethod = pmService.javaClass.getMethod(
                    "deleteApplicationCacheFiles",
                    String::class.java,
                    observerClass,
                )
                legacyMethod.invoke(pmService, packageName, null)
                true to "ipackagemanager_delete_cache"
            } catch (e: java.lang.reflect.InvocationTargetException) {
                val target = e.targetException ?: e
                false to "${target.javaClass.simpleName}: ${target.message ?: "failed"}"
            } catch (e: Exception) {
                false to "${e.javaClass.simpleName}: ${e.message ?: "failed"}"
            }
        }
    }
}
