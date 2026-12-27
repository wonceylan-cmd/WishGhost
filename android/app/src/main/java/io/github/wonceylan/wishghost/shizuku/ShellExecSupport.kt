package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.BoundaryPolicy
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * 第四批 `shell.exec` 完整 Shell 执行通道接口（经 Shizuku UserService）。
 */
interface ShizukuShellExecOperations {
    fun currentStatus(): ShizukuStatus
    fun executeShellCommand(requestJson: String): ShizukuOperationResult<String>
}

data class ValidatedShellExecRequest(
    val command: String,
    val commandSha256: String,
    val commandLength: Int,
    val timeoutMs: Long,
    val maxOutputBytes: Int,
)

sealed class ShellExecValidationResult {
    data class Allowed(val request: ValidatedShellExecRequest) : ShellExecValidationResult()
    data class Denied(val code: String, val message: String) : ShellExecValidationResult()
}

/**
 * `shell.exec` 纯逻辑命令守卫（App 侧与 Shizuku UserService 侧双重校验，纵深防御）：
 * 1. 命令长度、超时、输出字节数硬上限；
 * 2. 严禁交互式命令与后台常驻命令（`&` 后台符、`nohup`/`setsid`/`screen`/`tmux`/`disown`、`vi`/`top`/`less`/`tail -f`/`logcat` 无 `-d`、嵌套 `sh`/`bash`/`su`/`sudo` 等）；
 * 3. 永不放宽项硬拒绝：自身包保护、受保护应用卸载、未知来源 APK `pm install`、紧急号码拨打、经 shell 触发出厂擦除或 `rm -rf /`；
 * 4. 审计指纹：仅产出命令 SHA-256 哈希与长度，绝不将原始命令敏感段写入审计。
 */
object ShellExecGuard {
    const val MAX_COMMAND_LENGTH: Int = 2048
    const val MIN_TIMEOUT_MS: Int = 1_000
    const val DEFAULT_TIMEOUT_MS: Int = 10_000
    const val MAX_TIMEOUT_MS: Int = 30_000
    const val MIN_OUTPUT_BYTES: Int = 256
    const val DEFAULT_OUTPUT_BYTES: Int = 16_384
    const val MAX_OUTPUT_BYTES: Int = 65_536

    private val backgroundCommandNames: Set<String> = setOf(
        "nohup",
        "setsid",
        "disown",
        "screen",
        "tmux",
        "daemonize",
        "start-stop-daemon",
        "at",
        "batch",
        "crontab",
    )

    private val interactiveCommandNames: Set<String> = setOf(
        "sh",
        "bash",
        "ash",
        "dash",
        "zsh",
        "ksh",
        "csh",
        "fish",
        "su",
        "sudo",
        "vi",
        "vim",
        "nvim",
        "nano",
        "ed",
        "ex",
        "less",
        "more",
        "top",
        "htop",
        "watch",
        "man",
        "info",
        "ssh",
        "telnet",
        "ftp",
        "sftp",
        "socat",
        "read",
        "select",
    )

    private val protectedPackagesLower: Set<String> = setOf(
        SecurityBlacklist.SELF_PACKAGE.lowercase(Locale.US),
        "moe.shizuku.privileged.api",
        "com.rosan.dhizuku",
        "com.coloros.safecenter",
        "com.oplus.safecenter",
        "com.oplus.securitypermission",
        "com.coloros.securitypermission",
    )

    private val pmInstallRegex = Regex("""(?i)\b(?:pm|cmd\s+package)\s+install(?:-[a-z-]+)?\b""")
    private val pmUninstallRegex = Regex("""(?i)\b(?:pm|cmd\s+package)\s+uninstall\b""")
    private val selfTamperRegex = Regex("""(?i)\b(?:pm\s+(?:clear|disable|disable-user|hide|uninstall)|cmd\s+package\s+(?:uninstall|disable|hide)|am\s+force-stop|am\s+kill|killall)\b""")
    private val wipeOrDestructiveRegex = Regex("""(?i)(?:master_clear|--wipe_data|wipe-data|wipe_data|factory_reset|\brm\s+-[^\n;]*r[^\n;]*f[^\n;]*\s+/(?:\s|$|[;&|]))""")
    private val telEmergencyRegex = Regex("""(?i)tel:\s*([0-9+\-() ]+)""")
    private val tailFollowRegex = Regex("""(?i)\btail\b[^;&|\n]*(?:\s-(?:[a-zA-Z]*[fF])|\s--follow\b)""")
    private val ncListenRegex = Regex("""(?i)\b(?:nc|netcat|ncat)\b[^;&|\n]*\s-(?:[a-zA-Z]*l)""")
    private val logcatCommandRegex = Regex("""(?i)(?:^|[;&|\n(])\s*(?:/system/bin/)?logcat\b([^\n;&|]*)""")
    private val subshellCommandBoundaryRegex = Regex("""(?:^|[;&|\n(]|\|\||&&)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:/[A-Za-z0-9_./-]+/)?([A-Za-z0-9_.-]+)""")

    fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format(Locale.US, "%02x", b))
        }
        return sb.toString()
    }

    fun validate(params: JsonObject): ShellExecValidationResult {
        val cmdElem = params["command"]
        if (cmdElem == null || cmdElem is JsonNull) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "shell.exec 缺少必填字符串参数 command",
            )
        }
        val cmdPrim = cmdElem as? JsonPrimitive
        if (cmdPrim == null || !cmdPrim.isString) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "shell.exec 参数 command 必须为字符串",
            )
        }
        val rawCommand = cmdPrim.content
        val trimmed = rawCommand.trim()
        if (trimmed.isEmpty()) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "shell.exec 命令不可为空",
            )
        }
        if (rawCommand.length > MAX_COMMAND_LENGTH) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                message = "shell.exec 命令长度 ${rawCommand.length} 超出上限（最大 $MAX_COMMAND_LENGTH 字符）",
            )
        }
        if (rawCommand.any { it == '\u0000' }) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                message = "shell.exec 命令禁止包含 NUL 字节",
            )
        }

        val timeoutMs = parseOptionalInt(params, "timeout_ms", DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
            ?: return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "timeout_ms 必须为 $MIN_TIMEOUT_MS..$MAX_TIMEOUT_MS 之间的整数",
            )

        val maxOutputBytes = parseOptionalInt(params, "max_output_bytes", DEFAULT_OUTPUT_BYTES, MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES)
            ?: return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "max_output_bytes 必须为 $MIN_OUTPUT_BYTES..$MAX_OUTPUT_BYTES 之间的整数",
            )

        // 1. 后台常驻操作符 `&` 检查（排除 `&&`、`2>&1`、`>&2`、`&>` 与引号内部文本）
        if (containsBackgroundAmpersand(rawCommand)) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                message = "shell.exec 禁止后台常驻命令（检测到 `&` 后台执行符）",
            )
        }

        // 2. 命令位置检测交互式与后台常驻命令
        val normalizedForBoundary = stripQuotedStrings(rawCommand)
        for (match in subshellCommandBoundaryRegex.findAll(normalizedForBoundary)) {
            val token = match.groupValues[1].lowercase(Locale.US)
            if (token in backgroundCommandNames) {
                return ShellExecValidationResult.Denied(
                    code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                    message = "shell.exec 禁止后台常驻或计划任务命令：$token",
                )
            }
            if (token in interactiveCommandNames) {
                return ShellExecValidationResult.Denied(
                    code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                    message = "shell.exec 禁止交互式、提权或嵌套 Shell 命令：$token",
                )
            }
        }

        // 3. 流式阻塞/监听命令拦截
        if (tailFollowRegex.containsMatchIn(normalizedForBoundary)) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                message = "shell.exec 禁止阻塞跟随命令（tail -f / --follow）",
            )
        }
        if (ncListenRegex.containsMatchIn(normalizedForBoundary)) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                message = "shell.exec 禁止常驻网络监听命令（nc -l）",
            )
        }
        for (m in logcatCommandRegex.findAll(normalizedForBoundary)) {
            val args = m.groupValues[1]
            val hasDumpFlag = Regex("""(?:^|\s)-[a-zA-Z]*d""").containsMatchIn(args)
            if (!hasDumpFlag) {
                return ShellExecValidationResult.Denied(
                    code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                    message = "shell.exec 禁止无 `-d` 的持续流式 logcat（会无限阻塞），请加 `-d` 参数",
                )
            }
        }

        // 4. 永不放宽项：未知来源 APK 安装、受保护/自身应用篡改与卸载、紧急呼叫、Shell 擦除
        if (pmInstallRegex.containsMatchIn(rawCommand)) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
                message = "禁止经 shell.exec 执行 pm/cmd package install（未知来源 APK 直装永不放宽）",
            )
        }

        val lowerCmd = rawCommand.lowercase(Locale.US)
        if (pmUninstallRegex.containsMatchIn(rawCommand) &&
            protectedPackagesLower.any { lowerCmd.contains(it) }
        ) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
                message = "禁止经 shell.exec 卸载受保护应用或执行器自身",
            )
        }
        if (lowerCmd.contains(SecurityBlacklist.SELF_PACKAGE.lowercase(Locale.US)) &&
            selfTamperRegex.containsMatchIn(rawCommand)
        ) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "禁止经 shell.exec 停用、清除或篡改 WishGhost 自身包",
            )
        }

        for (telMatch in telEmergencyRegex.findAll(rawCommand)) {
            val digits = telMatch.groupValues[1].filter { it.isDigit() }
            if (digits in BoundaryPolicy.emergencyNumbers) {
                return ShellExecValidationResult.Denied(
                    code = ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
                    message = "禁止经 shell.exec 拨打紧急号码",
                )
            }
        }

        if (wipeOrDestructiveRegex.containsMatchIn(rawCommand)) {
            return ShellExecValidationResult.Denied(
                code = ErrorCodes.ERR_COMMAND_NOT_ALLOWED,
                message = "禁止经 shell.exec 触发恢复出厂/数据擦除或根目录破坏命令",
            )
        }

        return ShellExecValidationResult.Allowed(
            ValidatedShellExecRequest(
                command = rawCommand,
                commandSha256 = sha256Hex(rawCommand),
                commandLength = rawCommand.length,
                timeoutMs = timeoutMs.toLong(),
                maxOutputBytes = maxOutputBytes,
            ),
        )
    }

    /**
     * 引号感知地检测独立后台执行符 `&`（允许 `&&`、`2>&1`、`>&2`、`&>`、`<&1`）。
     */
    internal fun containsBackgroundAmpersand(command: String): Boolean {
        var inSingleQuote = false
        var inDoubleQuote = false
        var escaped = false
        var i = 0
        while (i < command.length) {
            val c = command[i]
            if (escaped) {
                escaped = false
                i++
                continue
            }
            if (!inSingleQuote && c == '\\') {
                escaped = true
                i++
                continue
            }
            if (!inDoubleQuote && c == '\'') {
                inSingleQuote = !inSingleQuote
                i++
                continue
            }
            if (!inSingleQuote && c == '"') {
                inDoubleQuote = !inDoubleQuote
                i++
                continue
            }
            if (!inSingleQuote && !inDoubleQuote) {
                if (c == '#') {
                    // 跳过行尾注释直到换行
                    val nl = command.indexOf('\n', i)
                    if (nl < 0) break
                    i = nl + 1
                    continue
                }
                if (c == '&') {
                    val prev = if (i > 0) command[i - 1] else ' '
                    val next = if (i + 1 < command.length) command[i + 1] else ' '
                    val isLogicalAnd = prev == '&' || next == '&'
                    val isFdRedirect = prev == '>' || prev == '<' || next == '>'
                    if (!isLogicalAnd && !isFdRedirect) {
                        return true
                    }
                }
            }
            i++
        }
        return false
    }

    private fun stripQuotedStrings(command: String): String {
        val sb = StringBuilder(command.length)
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (c in command) {
            if (escaped) {
                escaped = false
                sb.append(' ')
                continue
            }
            if (!inSingle && c == '\\') {
                escaped = true
                sb.append(' ')
                continue
            }
            if (!inDouble && c == '\'') {
                inSingle = !inSingle
                sb.append(' ')
                continue
            }
            if (!inSingle && c == '"') {
                inDouble = !inDouble
                sb.append(' ')
                continue
            }
            if (inSingle || inDouble) {
                sb.append(' ')
            } else {
                sb.append(c)
            }
        }
        return sb.toString()
    }

    private fun parseOptionalInt(
        params: JsonObject,
        key: String,
        defaultValue: Int,
        min: Int,
        max: Int,
    ): Int? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return defaultValue
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) return null
        val parsed = prim.intOrNull ?: return null
        return if (parsed in min..max) parsed else null
    }
}

/**
 * Shizuku UserService 侧 `shell.exec` 进程输出快照。
 */
data class ShellExecRunOutput(
    val exitCode: Int,
    val output: String,
    val timedOut: Boolean,
    val truncated: Boolean,
    val outputBytes: Int,
)

/**
 * Shizuku UserService 侧 `shell.exec` 核心执行器（纯 JVM 可单测）。
 */
internal class ShizukuShellExecExecutorCore(
    private val commandRunner: (command: String, timeoutMs: Long, maxBytes: Int) -> ShellExecRunOutput = ::runShellCommandCapped,
    private val uidProvider: () -> Int = { runCatching { android.os.Process.myUid() }.getOrDefault(-1) },
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    fun executeShellCommandJson(requestJson: String?): String {
        val req = runCatching { json.parseToJsonElement(requestJson.orEmpty()) as? JsonObject }.getOrNull()
            ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "shell.exec 请求 JSON 非法")

        val validated = when (val v = ShellExecGuard.validate(req)) {
            is ShellExecValidationResult.Denied -> return errorJson(v.code, v.message)
            is ShellExecValidationResult.Allowed -> v.request
        }

        val runRes = commandRunner(validated.command, validated.timeoutMs, validated.maxOutputBytes)
        val redacted = SensitiveDataRedactor.redactText(runRes.output)
        val safeOutput = redacted.text.orEmpty()
        val ok = !runRes.timedOut && runRes.exitCode == 0

        return json.encodeToString(
            buildJsonObject {
                put("ok", ok)
                put(
                    "code",
                    when {
                        runRes.timedOut -> ErrorCodes.ERR_RELAY_TIMEOUT
                        runRes.exitCode == 0 -> ErrorCodes.OK
                        else -> ErrorCodes.ERR_ACTION_FAILED
                    },
                )
                put(
                    "message",
                    when {
                        runRes.timedOut -> "shell.exec 执行超时（>${validated.timeoutMs}ms，已强制终止进程）"
                        runRes.exitCode == 0 -> "success"
                        else -> "shell.exec 返回非零退出码（exit=${runRes.exitCode}）"
                    },
                )
                put("command_sha256", validated.commandSha256)
                put("command_length", validated.commandLength)
                put("exit_code", runRes.exitCode)
                put("timed_out", runRes.timedOut)
                put("truncated", runRes.truncated)
                put("output_bytes", runRes.outputBytes)
                put("max_output_bytes", validated.maxOutputBytes)
                put("redacted_count", redacted.redactedCount)
                put("output", safeOutput)
                put("executor_uid", uidProvider())
            },
        )
    }

    private fun errorJson(code: String, message: String): String =
        json.encodeToString(
            buildJsonObject {
                put("ok", false)
                put("code", code)
                put("message", message)
            },
        )

    companion object {
        fun runShellCommandCapped(
            command: String,
            timeoutMs: Long,
            maxBytes: Int,
        ): ShellExecRunOutput {
            return runCatching {
                val proc = ProcessBuilder("sh", "-c", command)
                    .redirectErrorStream(true)
                    .start()
                // 立即关闭标准输入，杜绝任何隐式交互读阻塞
                runCatching { proc.outputStream.close() }

                val baos = ByteArrayOutputStream()
                var truncated = false
                val readerThread = Thread {
                    runCatching {
                        proc.inputStream.use { input ->
                            val buf = ByteArray(4096)
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                val remain = maxBytes - baos.size()
                                if (remain > 0) {
                                    val toWrite = minOf(n, remain)
                                    baos.write(buf, 0, toWrite)
                                    if (toWrite < n) {
                                        truncated = true
                                    }
                                } else {
                                    truncated = true
                                }
                            }
                        }
                    }
                }.apply {
                    isDaemon = true
                    start()
                }

                val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                    runCatching { proc.waitFor(500L, TimeUnit.MILLISECONDS) }
                }
                runCatching { readerThread.join(1_000L) }
                val bytes = baos.toByteArray()
                val exitCode = if (finished) proc.exitValue() else -1
                ShellExecRunOutput(
                    exitCode = exitCode,
                    output = String(bytes, Charsets.UTF_8),
                    timedOut = !finished,
                    truncated = truncated,
                    outputBytes = bytes.size,
                )
            }.getOrElse { err ->
                ShellExecRunOutput(
                    exitCode = -1,
                    output = "exec_error: ${err.javaClass.simpleName}",
                    timedOut = false,
                    truncated = false,
                    outputBytes = 0,
                )
            }
        }
    }
}
