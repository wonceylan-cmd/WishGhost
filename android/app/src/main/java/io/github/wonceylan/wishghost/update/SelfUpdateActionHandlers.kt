package io.github.wonceylan.wishghost.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.RelayProfile
import io.github.wonceylan.wishghost.config.RelayProfileBundle
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.transport.TlsConfigFactory
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.ConnectionSpec
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

data class ApkMetadata(
    val packageName: String,
    val longVersionCode: Long,
    val versionName: String?,
    val signerSha256Hexes: Set<String>,
)

sealed class ValidationOutcome<out T> {
    data class Valid<T>(val value: T) : ValidationOutcome<T>()
    data class Invalid(val code: String, val message: String) : ValidationOutcome<Nothing>()
}

sealed class ApkDownloadResult {
    data class Success(
        val file: File,
        val byteCount: Long,
        val actualSha256Hex: String,
    ) : ApkDownloadResult()

    data class Failure(
        val message: String,
    ) : ApkDownloadResult()
}

sealed class InstallSessionResult {
    data class Submitted(
        val sessionId: Int,
        val canRequestPackageInstalls: Boolean,
    ) : InstallSessionResult()

    data class Failure(
        val message: String,
    ) : InstallSessionResult()
}

sealed class SilentInstallResult {
    data class Installed(
        val sessionId: Int,
        val channel: String = "dhizuku",
    ) : SilentInstallResult()

    data class UnavailableOrFailed(
        val reason: String,
        val attempted: Boolean,
    ) : SilentInstallResult()
}

interface SilentPackageInstaller {
    fun trySilentInstall(
        apkFile: File,
        expectedPackageName: String,
        requestedVersionName: String,
    ): SilentInstallResult
}

interface ApkDownloader {
    fun downloadAndVerifySha256(url: String, expectedSha256Hex: String): ApkDownloadResult
}

interface ApkPackageInspector {
    fun getCurrentAppMetadata(): ApkMetadata?
    fun inspectApkFile(apkFile: File): ApkMetadata?
}

interface PackageInstallerSubmitter {
    fun submitInstallSession(
        apkFile: File,
        expectedPackageName: String,
        requestedVersionName: String,
    ): InstallSessionResult
}

interface SelfUpdateActionExecutor {
    fun executeSelfUpdate(action: String, params: JsonObject): ActionExecutionOutcome
}

/**
 * 纯 JVM 可测试的自更新强校验逻辑：
 * 1. 仅允许 https 且域名严格匹配已配对的 relay_url 域名（禁止跨域名下载）；
 * 2. 严格 64 位十六进制 SHA-256 校验；
 * 3. 目标 APK 签名证书与当前应用一致、包名一致、versionCode 严格大于当前版本。
 */
object SelfUpdateValidator {

    const val MAX_APK_SIZE_BYTES = 100L * 1024L * 1024L
    const val MAX_VERSION_NAME_LENGTH = 128

    private val sha256Pattern = Regex("^[0-9a-f]{64}$")

    fun extractHost(relayUrl: String?): String? {
        val raw = relayUrl?.trim().orEmpty()
        if (raw.isEmpty()) return null
        return runCatching {
            URI(raw).host?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() }
        }.getOrNull()
    }

    /**
     * 提取双中继配置包内全部档位（主用 + 备用）允许的下载域名集合；
     * 若未配置 bundle，则回退提取单配置 [fallbackConfig] 的 relay_url 域名。
     */
    fun extractAllowedHosts(
        bundle: RelayProfileBundle?,
        fallbackConfig: PairingConfig? = null,
    ): Set<String> {
        val hosts = LinkedHashSet<String>()
        bundle?.profiles?.forEach { profile ->
            extractHost(profile.relayUrl)?.let { hosts.add(it) }
        }
        if (hosts.isEmpty()) {
            extractHost(fallbackConfig?.relayUrl)?.let { hosts.add(it) }
        }
        return hosts
    }

    fun validateDownloadUrl(rawUrl: String?, allowedHost: String?): ValidationOutcome<String> {
        val hosts = listOfNotNull(allowedHost?.trim()?.takeIf { it.isNotEmpty() })
        return validateDownloadUrl(rawUrl = rawUrl, allowedHosts = hosts)
    }

    fun validateDownloadUrl(rawUrl: String?, allowedHosts: Collection<String>): ValidationOutcome<String> {
        val normalizedAllowedHosts = allowedHosts
            .mapNotNull { it.trim().lowercase(Locale.US).takeIf { h -> h.isNotEmpty() } }
            .toCollection(LinkedHashSet())
        if (normalizedAllowedHosts.isEmpty()) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "未配置有效的更新下载域名（请先完成 relay_url 配对）",
            )
        }
        val trimmed = rawUrl?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install 缺少有效的 url 参数",
            )
        }
        if (trimmed.any { it.isWhitespace() || it.isISOControl() }) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install url 包含非法空白或控制字符",
            )
        }

        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install url 格式非法",
            )
        }

        if (!uri.scheme.equals("https", ignoreCase = true)) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install 仅允许 https 协议下载更新",
            )
        }

        if (uri.rawUserInfo != null || uri.userInfo != null) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install url 禁止包含用户信息（userinfo）",
            )
        }

        val rawAuth = uri.rawAuthority.orEmpty()
        if (rawAuth.contains('@') || rawAuth.contains('\\')) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install url authority 格式非法",
            )
        }

        val host = uri.host?.trim()?.lowercase(Locale.US).orEmpty()
        if (host !in normalizedAllowedHosts) {
            val allowedDisplay = normalizedAllowedHosts.joinToString(" / ")
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install 仅允许域名 $allowedDisplay（当前：$host）",
            )
        }

        if (uri.port != -1 && uri.port !in 1..65535) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install url 端口非法：${uri.port}",
            )
        }

        val path = uri.rawPath.orEmpty()
        if (path.isEmpty() || path == "/") {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install url 必须包含具体的 APK 下载路径",
            )
        }

        return ValidationOutcome.Valid(trimmed)
    }

    fun validateSha256(rawSha256: String?): ValidationOutcome<String> {
        val normalized = rawSha256?.trim()?.lowercase(Locale.US).orEmpty()
        if (!sha256Pattern.matches(normalized)) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install sha256 必须为 64 位十六进制 SHA-256 摘要",
            )
        }
        return ValidationOutcome.Valid(normalized)
    }

    fun validateVersionName(rawVersionName: String?): ValidationOutcome<String> {
        val trimmed = rawVersionName?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > MAX_VERSION_NAME_LENGTH || trimmed.any { it.isISOControl() }) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "update.install version_name 必须为 1..${MAX_VERSION_NAME_LENGTH} 字符的非空字符串",
            )
        }
        return ValidationOutcome.Valid(trimmed)
    }

    fun validateApkAgainstCurrent(
        current: ApkMetadata,
        candidate: ApkMetadata,
    ): ValidationOutcome<Unit> {
        if (current.signerSha256Hexes.isEmpty()) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "无法读取当前应用签名证书，拒绝安装更新",
            )
        }
        if (candidate.signerSha256Hexes.isEmpty()) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "目标 APK 缺少有效签名证书，拒绝安装",
            )
        }
        if (candidate.signerSha256Hexes != current.signerSha256Hexes) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "APK 签名证书与当前应用不一致，拒绝安装",
            )
        }
        if (candidate.packageName != current.packageName) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "APK 包名不一致：期望 ${current.packageName}，实际 ${candidate.packageName}",
            )
        }
        if (candidate.longVersionCode <= current.longVersionCode) {
            return ValidationOutcome.Invalid(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "APK versionCode 必须大于当前版本：当前 ${current.longVersionCode}，目标 ${candidate.longVersionCode}",
            )
        }
        return ValidationOutcome.Valid(Unit)
    }

    fun streamToFileWithSha256(
        input: InputStream,
        targetFile: File,
        expectedSha256Hex: String,
        maxBytes: Long = MAX_APK_SIZE_BYTES,
    ): ApkDownloadResult {
        val digest = MessageDigest.getInstance("SHA-256")
        var totalBytes = 0L
        val buffer = ByteArray(16 * 1024)
        try {
            FileOutputStream(targetFile).use { out ->
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    if (read == 0) continue
                    totalBytes += read
                    if (totalBytes > maxBytes) {
                        return ApkDownloadResult.Failure(
                            "APK 文件大小超过限制（最大 ${maxBytes / (1024L * 1024L)} MiB）",
                        )
                    }
                    digest.update(buffer, 0, read)
                    out.write(buffer, 0, read)
                }
                out.flush()
            }
        } catch (e: Exception) {
            runCatching { targetFile.delete() }
            return ApkDownloadResult.Failure("写入缓存 APK 失败：${e.message ?: e.javaClass.simpleName}")
        }

        if (totalBytes <= 0L) {
            runCatching { targetFile.delete() }
            return ApkDownloadResult.Failure("下载的 APK 文件为空（0 字节）")
        }

        val actualSha256 = bytesToHexLower(digest.digest())
        val expectedBytes = expectedSha256Hex.lowercase(Locale.US).toByteArray(Charsets.US_ASCII)
        val actualBytes = actualSha256.toByteArray(Charsets.US_ASCII)
        if (!MessageDigest.isEqual(expectedBytes, actualBytes)) {
            runCatching { targetFile.delete() }
            return ApkDownloadResult.Failure(
                "APK SHA-256 校验失败：期望 $expectedSha256Hex，实际 $actualSha256",
            )
        }

        return ApkDownloadResult.Success(
            file = targetFile,
            byteCount = totalBytes,
            actualSha256Hex = actualSha256,
        )
    }

    fun bytesToHexLower(bytes: ByteArray): String {
        val hexChars = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            hexChars[i * 2] = digits[v ushr 4]
            hexChars[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(hexChars)
    }
}

/**
 * 第三阶段签名自更新协议处理器（update.install）。
 */
class SelfUpdateActionHandlers(
    private val downloader: ApkDownloader? = null,
    private val packageInspector: ApkPackageInspector? = null,
    private val installerSubmitter: PackageInstallerSubmitter? = null,
    private val silentInstaller: SilentPackageInstaller? = null,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
    private val allowedHostProvider: () -> String? = { null },
    private val allowedHostsProvider: (() -> Set<String>)? = null,
) : SelfUpdateActionExecutor {

    override fun executeSelfUpdate(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行自更新",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        if (action != ACTION_UPDATE_INSTALL) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的自更新动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }

        val resolvedAllowedHosts = allowedHostsProvider?.invoke()
            ?: allowedHostProvider()?.trim()?.takeIf { it.isNotEmpty() }?.let { setOf(it) }
            ?: emptySet()
        val url = when (
            val v = SelfUpdateValidator.validateDownloadUrl(
                rawUrl = params.strictStringParam("url"),
                allowedHosts = resolvedAllowedHosts,
            )
        ) {
            is ValidationOutcome.Invalid -> return invalidOutcome(action, v.code, v.message)
            is ValidationOutcome.Valid -> v.value
        }
        val expectedSha256 = when (val v = SelfUpdateValidator.validateSha256(params.strictStringParam("sha256"))) {
            is ValidationOutcome.Invalid -> return invalidOutcome(action, v.code, v.message)
            is ValidationOutcome.Valid -> v.value
        }
        val versionName = when (val v = SelfUpdateValidator.validateVersionName(params.strictStringParam("version_name"))) {
            is ValidationOutcome.Invalid -> return invalidOutcome(action, v.code, v.message)
            is ValidationOutcome.Valid -> v.value
        }

        val activeDownloader = downloader
        val activeInspector = packageInspector
        val activeSubmitter = installerSubmitter
        if (activeDownloader == null || activeInspector == null || activeSubmitter == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "自更新执行器未绑定 Android 上下文组件",
                auditSummary = "$action 失败：自更新执行器未初始化",
            )
        }

        val currentMeta = activeInspector.getCurrentAppMetadata()
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "无法读取当前应用包信息与签名证书",
                auditSummary = "$action 失败：无法读取当前应用包信息",
            )

        val downloadRes = activeDownloader.downloadAndVerifySha256(url, expectedSha256)
        if (downloadRes is ApkDownloadResult.Failure) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = downloadRes.message,
                auditSummary = "$action 失败：${downloadRes.message}",
            )
        }
        val downloaded = downloadRes as ApkDownloadResult.Success
        val apkFile = downloaded.file

        return try {
            val candidateMeta = activeInspector.inspectApkFile(apkFile)
            if (candidateMeta == null) {
                deleteFileQuietly(apkFile)
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "无法解析下载的 APK 安装包元数据",
                    auditSummary = "$action 失败：APK 解析失败",
                )
            }

            when (val apkCheck = SelfUpdateValidator.validateApkAgainstCurrent(currentMeta, candidateMeta)) {
                is ValidationOutcome.Invalid -> {
                    deleteFileQuietly(apkFile)
                    return ActionExecutionOutcome(
                        ok = false,
                        code = apkCheck.code,
                        message = apkCheck.message,
                        auditSummary = "$action 失败：${apkCheck.message}",
                    )
                }
                is ValidationOutcome.Valid -> Unit
            }

            val silentOutcome = silentInstaller?.trySilentInstall(
                apkFile = apkFile,
                expectedPackageName = currentMeta.packageName,
                requestedVersionName = versionName,
            )
            if (silentOutcome is SilentInstallResult.Installed) {
                deleteFileQuietly(apkFile)
                val data = buildJsonObject {
                    put("status", "silent_installed")
                    put("requires_user_confirmation", false)
                    put("install_channel", silentOutcome.channel)
                    put("session_id", silentOutcome.sessionId)
                    put("package_name", currentMeta.packageName)
                    put("requested_version_name", versionName)
                    put("apk_version_name", candidateMeta.versionName ?: versionName)
                    put("current_version_code", currentMeta.longVersionCode)
                    put("target_version_code", candidateMeta.longVersionCode)
                    put("sha256", downloaded.actualSha256Hex)
                    put("byte_count", downloaded.byteCount)
                }
                return ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "已通过 ${silentOutcome.channel} 静默安装完成更新",
                    data = data,
                    auditSummary = "$action 静默安装成功：channel=${silentOutcome.channel}, session_id=${silentOutcome.sessionId}, version=$versionName, version_code=${currentMeta.longVersionCode}->${candidateMeta.longVersionCode}, bytes=${downloaded.byteCount}",
                )
            }

            val silentFallbackReason = (silentOutcome as? SilentInstallResult.UnavailableOrFailed)
                ?.takeIf { it.attempted }
                ?.reason

            when (val submitRes = activeSubmitter.submitInstallSession(apkFile, currentMeta.packageName, versionName)) {
                is InstallSessionResult.Failure -> {
                    deleteFileQuietly(apkFile)
                    val failMsg = if (silentFallbackReason != null) {
                        "静默安装失败（$silentFallbackReason），且回退系统安装弹窗失败：${submitRes.message}"
                    } else {
                        submitRes.message
                    }
                    ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = failMsg,
                        auditSummary = "$action 失败：$failMsg",
                    )
                }
                is InstallSessionResult.Submitted -> {
                    // PackageInstaller 已在 commit 前将 APK 流完整写入系统会话暂存区，可清理缓存 APK
                    deleteFileQuietly(apkFile)
                    val data = buildJsonObject {
                        put("status", "pending_user_action")
                        put("requires_user_confirmation", true)
                        put("install_channel", if (silentFallbackReason != null) "system_prompt_fallback" else "system_prompt")
                        if (silentFallbackReason != null) {
                            put("silent_fallback_reason", silentFallbackReason)
                        }
                        put("session_id", submitRes.sessionId)
                        put("package_name", currentMeta.packageName)
                        put("requested_version_name", versionName)
                        put("apk_version_name", candidateMeta.versionName ?: versionName)
                        put("current_version_code", currentMeta.longVersionCode)
                        put("target_version_code", candidateMeta.longVersionCode)
                        put("sha256", downloaded.actualSha256Hex)
                        put("byte_count", downloaded.byteCount)
                        put("can_request_package_installs", submitRes.canRequestPackageInstalls)
                    }
                    val message = if (silentFallbackReason != null) {
                        "Dhizuku 静默安装失败（$silentFallbackReason），已自动回退系统安装确认弹窗"
                    } else {
                        "已提交系统安装会话，等待用户点击系统确认弹窗完成安装"
                    }
                    val fallbackAuditSuffix = if (silentFallbackReason != null) ", fallback_from_silent=$silentFallbackReason" else ""
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = message,
                        data = data,
                        auditSummary = "$action 成功：session_id=${submitRes.sessionId}, version=$versionName, version_code=${currentMeta.longVersionCode}->${candidateMeta.longVersionCode}, bytes=${downloaded.byteCount}$fallbackAuditSuffix",
                    )
                }
            }
        } catch (e: Exception) {
            deleteFileQuietly(apkFile)
            val errMsg = "自更新执行异常：${e.message ?: e.javaClass.simpleName}"
            ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = errMsg,
                auditSummary = "$action 异常：${e.javaClass.simpleName}",
            )
        }
    }

    private fun invalidOutcome(action: String, code: String, message: String): ActionExecutionOutcome {
        return ActionExecutionOutcome(
            ok = false,
            code = code,
            message = message,
            auditSummary = "$action 参数非法：$message",
        )
    }

    private fun deleteFileQuietly(file: File) {
        runCatching {
            if (file.exists()) {
                file.delete()
            }
        }
    }

    private fun JsonObject.strictStringParam(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content
    }

    companion object {
        const val ACTION_UPDATE_INSTALL = "update.install"

        fun createAndroid(
            context: Context,
            configProvider: () -> PairingConfig?,
            bundleProvider: () -> RelayProfileBundle? = { null },
            isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
        ): SelfUpdateActionHandlers {
            val appCtx = context.applicationContext
            return SelfUpdateActionHandlers(
                downloader = OkHttpApkDownloader(appCtx, configProvider, bundleProvider),
                packageInspector = AndroidApkPackageInspector(appCtx),
                installerSubmitter = AndroidPackageInstallerSubmitter(appCtx),
                silentInstaller = io.github.wonceylan.wishghost.dhizuku.DhizukuManager,
                isPausedProvider = isPausedProvider,
                allowedHostProvider = { SelfUpdateValidator.extractHost(configProvider()?.relayUrl) },
                allowedHostsProvider = {
                    SelfUpdateValidator.extractAllowedHosts(
                        bundle = bundleProvider(),
                        fallbackConfig = configProvider(),
                    )
                },
            )
        }
    }
}

class OkHttpApkDownloader(
    context: Context,
    private val configProvider: () -> PairingConfig?,
    private val bundleProvider: () -> RelayProfileBundle? = { null },
) : ApkDownloader {

    private val cacheRoot = File(context.applicationContext.cacheDir, CACHE_SUBDIR)

    override fun downloadAndVerifySha256(url: String, expectedSha256Hex: String): ApkDownloadResult {
        val currentBundle = bundleProvider()
        val currentConfig = configProvider()
        val allowedHosts = SelfUpdateValidator.extractAllowedHosts(currentBundle, currentConfig)
        val matched = resolveDownloadTarget(url, currentBundle, currentConfig)
        val request = when (
            val reqResult = buildDownloadRequest(
                url = url,
                deviceToken = matched?.deviceToken,
                allowedHosts = allowedHosts,
            )
        ) {
            is ValidationOutcome.Invalid -> return ApkDownloadResult.Failure(reqResult.message)
            is ValidationOutcome.Valid -> reqResult.value
        }

        if (!cacheRoot.exists() && !cacheRoot.mkdirs()) {
            return ApkDownloadResult.Failure("无法创建本地更新缓存目录")
        }
        cleanupCacheDir(cacheRoot)

        val stamp = System.currentTimeMillis()
        val tmpFile = File(cacheRoot, "update-$stamp.apk.tmp")
        val finalFile = File(cacheRoot, "update-$stamp.apk")

        val client = try {
            buildHttpClient(matched)
        } catch (e: Exception) {
            return ApkDownloadResult.Failure("初始化安全下载客户端失败：${e.message ?: e.javaClass.simpleName}")
        }

        val deviceToken = matched?.deviceToken?.trim()
        return try {
            client.newCall(request).execute().use { response ->
                val finalReqUrl = response.request.url
                val finalHost = finalReqUrl.host.lowercase(Locale.US)
                if (!finalReqUrl.isHttps || finalHost !in allowedHosts) {
                    return ApkDownloadResult.Failure("下载请求域名或协议校验失败")
                }
                if (!response.isSuccessful) {
                    return ApkDownloadResult.Failure("下载 APK 失败：HTTP ${response.code}")
                }
                val body = response.body
                    ?: return ApkDownloadResult.Failure("下载 APK 失败：服务端返回空响应体")
                val declaredLen = body.contentLength()
                if (declaredLen > SelfUpdateValidator.MAX_APK_SIZE_BYTES) {
                    return ApkDownloadResult.Failure(
                        "APK 大小超出限制（${declaredLen} 字节 > ${SelfUpdateValidator.MAX_APK_SIZE_BYTES} 字节）",
                    )
                }

                val streamResult = body.byteStream().use { input ->
                    SelfUpdateValidator.streamToFileWithSha256(
                        input = input,
                        targetFile = tmpFile,
                        expectedSha256Hex = expectedSha256Hex,
                        maxBytes = SelfUpdateValidator.MAX_APK_SIZE_BYTES,
                    )
                }
                if (streamResult is ApkDownloadResult.Failure) {
                    runCatching { tmpFile.delete() }
                    return streamResult
                }
                val ok = streamResult as ApkDownloadResult.Success
                if (!tmpFile.renameTo(finalFile)) {
                    runCatching {
                        tmpFile.copyTo(finalFile, overwrite = true)
                        tmpFile.delete()
                    }.onFailure { err ->
                        runCatching { tmpFile.delete() }
                        runCatching { finalFile.delete() }
                        return ApkDownloadResult.Failure("移动缓存 APK 失败：${err.message ?: err.javaClass.simpleName}")
                    }
                }
                ApkDownloadResult.Success(
                    file = finalFile,
                    byteCount = ok.byteCount,
                    actualSha256Hex = ok.actualSha256Hex,
                )
            }
        } catch (e: Exception) {
            runCatching { tmpFile.delete() }
            runCatching { finalFile.delete() }
            val rawMsg = e.message ?: e.javaClass.simpleName
            val safeMsg = if (!deviceToken.isNullOrEmpty() && rawMsg.contains(deviceToken)) {
                rawMsg.replace(deviceToken, "***REDACTED***")
            } else {
                rawMsg
            }
            ApkDownloadResult.Failure("下载 APK 网络异常：$safeMsg")
        }
    }

    private fun buildHttpClient(target: DownloadTargetCredentials?): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .callTimeout(25, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.RESTRICTED_TLS))

        val pem = target?.tlsCaPem?.takeIf { it.isNotBlank() }
        val configuredHost = target?.host?.takeIf { it.isNotBlank() }

        if (pem != null && configuredHost != null) {
            val tls = TlsConfigFactory.buildCustomCaTls(pem)
            builder.sslSocketFactory(tls.sslSocketFactory, tls.trustManager)
        }
        return builder.build()
    }

    private fun cleanupCacheDir(dir: File) {
        runCatching {
            dir.listFiles()?.forEach { child ->
                if (child.isFile) {
                    child.delete()
                }
            }
        }
    }

    internal data class DownloadTargetCredentials(
        val host: String,
        val deviceToken: String,
        val tlsCaPem: String?,
    )

    companion object {
        private const val CACHE_SUBDIR = "self_update"

        /**
         * 按下载 URL 的域名匹配对应中继档位凭据（优先活跃档，其次备用档），
         * 确保向备用中继域名下载更新时自动使用该档位对应的 device_token 与自签 CA 钉扎证书。
         */
        internal fun resolveDownloadTarget(
            url: String,
            bundle: RelayProfileBundle?,
            fallbackConfig: PairingConfig? = null,
        ): DownloadTargetCredentials? {
            val targetHost = SelfUpdateValidator.extractHost(url)
            if (bundle != null && bundle.profiles.isNotEmpty()) {
                val ordered: List<RelayProfile> = buildList {
                    add(bundle.activeProfile())
                    bundle.profiles.forEachIndexed { idx, p ->
                        if (idx != bundle.activeIndex) add(p)
                    }
                }
                val matched = if (targetHost != null) {
                    ordered.firstOrNull { SelfUpdateValidator.extractHost(it.relayUrl) == targetHost }
                } else {
                    null
                }
                val selected = matched ?: bundle.activeProfile()
                val host = SelfUpdateValidator.extractHost(selected.relayUrl).orEmpty()
                return DownloadTargetCredentials(
                    host = host,
                    deviceToken = selected.deviceToken,
                    tlsCaPem = selected.tlsCaPem,
                )
            }
            val cfg = fallbackConfig ?: return null
            val host = SelfUpdateValidator.extractHost(cfg.relayUrl).orEmpty()
            return DownloadTargetCredentials(
                host = host,
                deviceToken = cfg.deviceToken,
                tlsCaPem = cfg.tlsCaPem,
            )
        }

        internal fun buildDownloadRequest(
            url: String,
            deviceToken: String?,
            allowedHost: String?,
        ): ValidationOutcome<Request> {
            val hosts = listOfNotNull(allowedHost?.trim()?.takeIf { it.isNotEmpty() })
            return buildDownloadRequest(url = url, deviceToken = deviceToken, allowedHosts = hosts)
        }

        internal fun buildDownloadRequest(
            url: String,
            deviceToken: String?,
            allowedHosts: Collection<String>,
        ): ValidationOutcome<Request> {
            val expectedHosts = allowedHosts
                .mapNotNull { it.trim().lowercase(Locale.US).takeIf { h -> h.isNotEmpty() } }
                .toCollection(LinkedHashSet())
            if (expectedHosts.isEmpty()) {
                return ValidationOutcome.Invalid(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "未配置有效的更新下载域名（relay_url 缺失或非法）",
                )
            }
            val httpUrl = url.toHttpUrlOrNull()
            val urlHost = httpUrl?.host?.lowercase(Locale.US)
            if (httpUrl == null || !httpUrl.isHttps || urlHost == null || urlHost !in expectedHosts) {
                val allowedDisplay = expectedHosts.joinToString(" / ") { "https://$it" }
                return ValidationOutcome.Invalid(
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "下载地址校验失败：仅允许 $allowedDisplay",
                )
            }
            val token = deviceToken?.trim().orEmpty()
            if (token.isEmpty()) {
                return ValidationOutcome.Invalid(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "未配置有效的 device_token，无法鉴权下载更新",
                )
            }
            val request = Request.Builder()
                .url(httpUrl)
                .header("Authorization", "Bearer $token")
                .get()
                .build()
            return ValidationOutcome.Valid(request)
        }
    }
}

class AndroidApkPackageInspector(
    context: Context,
) : ApkPackageInspector {

    private val appContext = context.applicationContext

    override fun getCurrentAppMetadata(): ApkMetadata? {
        return runCatching {
            val pm = appContext.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    appContext.packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(appContext.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            toMetadata(pkgInfo)
        }.getOrNull()
    }

    override fun inspectApkFile(apkFile: File): ApkMetadata? {
        if (!apkFile.exists() || !apkFile.isFile) return null
        return runCatching {
            val pm = appContext.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    apkFile.absolutePath,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.GET_SIGNING_CERTIFICATES)
            } ?: return null
            toMetadata(pkgInfo)
        }.getOrNull()
    }

    private fun toMetadata(pkgInfo: PackageInfo): ApkMetadata {
        val signingInfo = pkgInfo.signingInfo
        val signers = signingInfo?.apkContentsSigners?.takeIf { it.isNotEmpty() }
            ?: signingInfo?.signingCertificateHistory
        val md = MessageDigest.getInstance("SHA-256")
        val signerHexes = signers?.map { sig ->
            SelfUpdateValidator.bytesToHexLower(md.digest(sig.toByteArray()))
        }?.toSet().orEmpty()

        return ApkMetadata(
            packageName = pkgInfo.packageName.orEmpty(),
            longVersionCode = pkgInfo.longVersionCode,
            versionName = pkgInfo.versionName,
            signerSha256Hexes = signerHexes,
        )
    }
}

class AndroidPackageInstallerSubmitter(
    context: Context,
) : PackageInstallerSubmitter {

    private val appContext = context.applicationContext

    override fun submitInstallSession(
        apkFile: File,
        expectedPackageName: String,
        requestedVersionName: String,
    ): InstallSessionResult {
        val pm = appContext.packageManager
        val canRequestInstalls = runCatching { pm.canRequestPackageInstalls() }.getOrDefault(false)
        val packageInstaller = pm.packageInstaller

        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(expectedPackageName)
            setInstallReason(PackageManager.INSTALL_REASON_USER)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }

        var sessionId = -1
        var session: PackageInstaller.Session? = null
        return try {
            sessionId = packageInstaller.createSession(params)
            session = packageInstaller.openSession(sessionId)
            apkFile.inputStream().use { input ->
                session.openWrite("base.apk", 0L, apkFile.length()).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        if (read > 0) {
                            output.write(buffer, 0, read)
                        }
                    }
                    session.fsync(output)
                }
            }

            val callbackIntent = Intent(appContext, SelfUpdateInstallReceiver::class.java).apply {
                action = SelfUpdateInstallReceiver.ACTION_INSTALL_RESULT
                putExtra(SelfUpdateInstallReceiver.EXTRA_REQUESTED_VERSION_NAME, requestedVersionName)
                putExtra(SelfUpdateInstallReceiver.EXTRA_APK_PATH, apkFile.absolutePath)
            }
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val statusReceiver = PendingIntent.getBroadcast(
                appContext,
                sessionId,
                callbackIntent,
                flags,
            )
            session.commit(statusReceiver.intentSender)
            InstallSessionResult.Submitted(
                sessionId = sessionId,
                canRequestPackageInstalls = canRequestInstalls,
            )
        } catch (e: SecurityException) {
            if (sessionId >= 0) {
                runCatching { session?.abandon() }
            }
            InstallSessionResult.Failure("无安装权限提交 PackageInstaller 会话：${e.message ?: e.javaClass.simpleName}")
        } catch (e: Exception) {
            if (sessionId >= 0) {
                runCatching { session?.abandon() }
            }
            InstallSessionResult.Failure("提交 PackageInstaller 会话失败：${e.message ?: e.javaClass.simpleName}")
        } finally {
            runCatching { session?.close() }
        }
    }
}
