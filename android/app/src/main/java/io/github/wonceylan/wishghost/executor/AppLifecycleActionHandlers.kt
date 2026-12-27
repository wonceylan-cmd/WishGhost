package io.github.wonceylan.wishghost.executor

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import io.github.wonceylan.wishghost.crypto.ConstantTime
import io.github.wonceylan.wishghost.dhizuku.AndroidAppTargetInspector
import io.github.wonceylan.wishghost.dhizuku.AppManagementGuard
import io.github.wonceylan.wishghost.dhizuku.AppTargetInspector
import io.github.wonceylan.wishghost.dhizuku.AppTargetMetadata
import io.github.wonceylan.wishghost.dhizuku.DhizukuManager
import io.github.wonceylan.wishghost.dhizuku.DhizukuOperationResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuStatus
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveActionCategory
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.shizuku.ShizukuAppLifecycleOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuForceStopResult
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuPackageOpResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.update.AndroidApkPackageInspector
import io.github.wonceylan.wishghost.update.ApkMetadata
import io.github.wonceylan.wishghost.update.SelfUpdateValidator
import io.github.wonceylan.wishghost.update.SilentInstallResult
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest
import java.util.Locale

interface DhizukuPackageLifecycleOperations {
    fun currentStatus(): DhizukuStatus
    fun trySilentInstall(apkFile: File, expectedPackageName: String, requestedVersionName: String): SilentInstallResult
    fun trySilentUninstall(packageName: String): DhizukuOperationResult<Unit>
}

interface InstalledApkInspector {
    fun inspectApkFile(apkFile: File): ApkMetadata?
    fun getInstalledPackageMetadata(packageName: String): ApkMetadata?
}

class AndroidInstalledApkInspector(
    context: Context,
) : InstalledApkInspector {
    private val appContext = context.applicationContext
    private val archiveInspector = AndroidApkPackageInspector(appContext)

    override fun inspectApkFile(apkFile: File): ApkMetadata? = archiveInspector.inspectApkFile(apkFile)

    override fun getInstalledPackageMetadata(packageName: String): ApkMetadata? {
        return runCatching {
            val pm = appContext.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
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

interface AppLifecycleActionExecutor {
    fun executeAppLifecycleAction(action: String, params: JsonObject): ActionExecutionOutcome
}

/**
 * 应用生命周期动作处理器（第二批）：
 * 1. app.force_stop：经 Shizuku shell `am force-stop`，护栏与 freeze 一致，强停后回读进程状态验证不假成功；
 * 2. app.install：手动开关 + 确认档，仅允许手机白名单目录内已有 APK 文件（远程字节/URL直装硬拒绝），
 *    自身包继续走 update.install 原护栏，经 Dhizuku/Shizuku 静默安装后回读包名与签名校验；
 * 3. app.uninstall：手动开关 + 确认档，受保护应用/系统/自身硬拒绝，卸载后回读确认已移除；
 * 4. app.clear_cache：手动开关 + 确认档，仅清缓存不清数据（绝不调用 pm clear）。
 */
class AppLifecycleActionHandlers(
    private val shizukuOps: ShizukuAppLifecycleOperations = LazyShizukuAppLifecycleOperations,
    private val dhizukuOps: DhizukuPackageLifecycleOperations = LazyDhizukuPackageLifecycleOperations,
    private val targetInspector: AppTargetInspector? = null,
    private val apkInspector: InstalledApkInspector? = null,
    private val whitelistPolicy: FileWhitelistPolicy = FileWhitelistPolicy.createAndroid(null),
    private val sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    private val isAppPackageOpsEnabledProvider: () -> Boolean = { ExecutorRuntimeState.appPackageOpsEnabled.value },
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
) : AppLifecycleActionExecutor {

    override fun executeAppLifecycleAction(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        return when (action) {
            ACTION_APP_FORCE_STOP -> handleForceStop(params)
            ACTION_APP_INSTALL -> handleInstall(params)
            ACTION_APP_UNINSTALL -> handleUninstall(params)
            ACTION_APP_CLEAR_CACHE -> handleClearCache(params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的应用生命周期动作：$action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    // -----------------------------------------------------------------------
    // 1. app.force_stop
    // -----------------------------------------------------------------------

    private fun handleForceStop(params: JsonObject): ActionExecutionOutcome {
        val packageName = parsePackageName(params)
            ?: return invalidParams(ACTION_APP_FORCE_STOP, "缺少有效的 package_name 参数")

        val inspectedMeta = targetInspector?.inspect(packageName, includeUninstalled = false)
        if (targetInspector != null && inspectedMeta == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                message = "未找到已安装的目标应用：$packageName",
                data = buildJsonObject { put("package_name", packageName) },
                auditSummary = "$ACTION_APP_FORCE_STOP 失败：未找到应用 $packageName",
            )
        }

        val effectiveMeta = inspectedMeta ?: AppTargetMetadata(packageName = packageName)
        when (val guard = AppManagementGuard.evaluateTarget(ACTION_APP_FORCE_STOP, effectiveMeta)) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    data = buildJsonObject { put("package_name", packageName) },
                    auditSummary = "$ACTION_APP_FORCE_STOP 安全护栏拒绝：pkg=$packageName (${guard.code})",
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        val shizukuStatus = shizukuOps.currentStatus()
        if (shizukuStatus != ShizukuStatus.READY) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 通道不可用（${shizukuStatus.wireValue}），无法执行 $ACTION_APP_FORCE_STOP",
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("shizuku_status", shizukuStatus.wireValue)
                    put("verified_stopped", false)
                },
                auditSummary = "$ACTION_APP_FORCE_STOP 不可用：pkg=$packageName, shizuku_status=${shizukuStatus.wireValue}",
            )
        }

        return when (val op = shizukuOps.forceStopPackage(packageName)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = op.code,
                message = op.message,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("shizuku_status", op.status.wireValue)
                    put("verified_stopped", false)
                },
                auditSummary = "$ACTION_APP_FORCE_STOP 失败：pkg=$packageName, code=${op.code}",
            )
            is ShizukuOperationResult.Success -> {
                val res = op.value
                val data = buildJsonObject {
                    put("package_name", packageName)
                    put("channel", "shizuku")
                    put("command_exit_code", res.commandExitCode)
                    put("was_running", res.wasRunning)
                    put("verified_stopped", res.verifiedStopped)
                    put("probe_source", res.probeSource)
                    if (res.executorUid >= 0) put("executor_uid", res.executorUid)
                    put(
                        "remaining_pids",
                        buildJsonArray {
                            res.remainingPids.forEach { add(JsonPrimitive(it)) }
                        },
                    )
                }
                if (res.ok && res.verifiedStopped && res.remainingPids.isEmpty()) {
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = data,
                        auditSummary = "$ACTION_APP_FORCE_STOP 成功：pkg=$packageName, was_running=${res.wasRunning}, verified_stopped=true, probe=${res.probeSource}",
                    )
                } else {
                    ActionExecutionOutcome(
                        ok = false,
                        code = res.code.ifBlank { ErrorCodes.ERR_ACTION_FAILED },
                        message = res.message.ifBlank { "强停应用后进程校验未通过（不返回假成功）" },
                        data = data,
                        auditSummary = "$ACTION_APP_FORCE_STOP 校验失败：pkg=$packageName, verified_stopped=${res.verifiedStopped}, remaining=${res.remainingPids.size}",
                    )
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // 2. app.install (手动开关 + 确认档 + 仅白名单本地 APK + 包名签名回读)
    // -----------------------------------------------------------------------

    private fun handleInstall(params: JsonObject): ActionExecutionOutcome {
        // 永不放宽红线：严禁远程下发任意 APK 字节流或远程 URL 直装未知来源 APK
        val forbiddenParam = FORBIDDEN_REMOTE_APK_PARAMS.firstOrNull { key ->
            params.containsKey(key) && params[key] !is JsonNull
        }
        if (forbiddenParam != null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
                message = "严禁远程下发 APK 字节或 URL 直装未知来源应用（命中非法参数 $forbiddenParam）；仅允许安装已在手机白名单目录中的本地 APK 并经本地确认",
                data = buildJsonObject {
                    put("installed", false)
                    put("unknown_source_blocked", true)
                    put("rejected_param", forbiddenParam)
                },
                auditSummary = "$ACTION_APP_INSTALL 硬拒绝：未知来源远程载荷参数 $forbiddenParam (${ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED})",
            )
        }

        if (!isAppPackageOpsEnabledProvider()) {
            return appOpsDisabledOutcome(ACTION_APP_INSTALL)
        }

        val apkPathRaw = parseOptionalString(params, "apk_path")
            ?: parseOptionalString(params, "path")
            ?: return invalidParams(ACTION_APP_INSTALL, "缺少必填字符串参数 apk_path（仅允许手机白名单目录中的 .apk 文件）")

        val expectedPkgParam = if (params.containsKey("expected_package_name") && params["expected_package_name"] !is JsonNull) {
            parsePackageName(params, key = "expected_package_name")
                ?: return invalidParams(ACTION_APP_INSTALL, "expected_package_name 格式非法")
        } else {
            null
        }
        val expectedSha256Param = if (params.containsKey("expected_sha256") && params["expected_sha256"] !is JsonNull) {
            val raw = parseOptionalString(params, "expected_sha256")?.lowercase(Locale.US)
            if (raw == null || !FileTransferConstants.SHA256_HEX_REGEX.matches(raw)) {
                return invalidParams(ACTION_APP_INSTALL, "expected_sha256 必须为 64 位十六进制 SHA-256 摘要")
            }
            raw
        } else {
            null
        }

        val channel = parseChannelParam(params)
            ?: return invalidParams(ACTION_APP_INSTALL, "channel 仅支持 auto / dhizuku / shizuku")

        val resolved = when (val r = whitelistPolicy.resolveForRead(apkPathRaw)) {
            is WhitelistPathResolution.Denied -> {
                val mappedCode = if (r.code == ErrorCodes.ERR_FILE_NOT_FOUND) {
                    ErrorCodes.ERR_FILE_NOT_FOUND
                } else {
                    ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED
                }
                return ActionExecutionOutcome(
                    ok = false,
                    code = mappedCode,
                    message = "APK 路径未通过本地白名单校验（仅允许手机白名单目录内文件）：${r.message}",
                    data = buildJsonObject {
                        put("apk_path", apkPathRaw)
                        put("installed", false)
                        put("unknown_source_blocked", mappedCode == ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED)
                    },
                    auditSummary = "$ACTION_APP_INSTALL 路径拒绝：path=$apkPathRaw, code=$mappedCode",
                )
            }
            is WhitelistPathResolution.Allowed -> r
        }

        val canonicalApkPath = resolved.resolvedPath
        val apkFile = canonicalApkPath.toFile()
        if (!canonicalApkPath.fileName.toString().lowercase(Locale.US).endsWith(".apk") ||
            !Files.isRegularFile(canonicalApkPath, LinkOption.NOFOLLOW_LINKS)
        ) {
            return invalidParams(ACTION_APP_INSTALL, "apk_path 必须指向白名单目录内已存在的普通 .apk 文件")
        }

        val apkSize = runCatching { Files.size(canonicalApkPath) }.getOrDefault(-1L)
        if (apkSize <= 0L || apkSize > SelfUpdateValidator.MAX_APK_SIZE_BYTES) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_FILE_TOO_LARGE,
                message = "APK 文件大小非法或超出限制（${apkSize} B，最大 ${SelfUpdateValidator.MAX_APK_SIZE_BYTES / (1024L * 1024L)} MiB）",
                data = buildJsonObject {
                    put("apk_path", canonicalApkPath.toString())
                    put("installed", false)
                },
                auditSummary = "$ACTION_APP_INSTALL 大小超限：path=$canonicalApkPath, size=$apkSize",
            )
        }

        val actualSha256 = runCatching { LocalFileTransferBackend.computeFileSha256(canonicalApkPath) }.getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "无法读取本地 APK 摘要：${err.message ?: err.javaClass.simpleName}",
                auditSummary = "$ACTION_APP_INSTALL 读取失败：path=$canonicalApkPath",
            )
        }

        if (expectedSha256Param != null && !ConstantTime.equals(expectedSha256Param, actualSha256)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_HASH_MISMATCH,
                message = "APK SHA-256 校验失败：期望 $expectedSha256Param，实际 $actualSha256",
                data = buildJsonObject {
                    put("apk_path", canonicalApkPath.toString())
                    put("actual_sha256", actualSha256)
                    put("installed", false)
                },
                auditSummary = "$ACTION_APP_INSTALL 摘要不匹配：path=$canonicalApkPath, actual_sha256=$actualSha256",
            )
        }

        val inspector = apkInspector
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "APK 包元数据检查器未初始化，拒绝安装",
                auditSummary = "$ACTION_APP_INSTALL 失败：inspector 未初始化",
            )

        val apkMeta = inspector.inspectApkFile(apkFile)
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "无法解析本地 APK 的包名与签名证书，拒绝安装",
                data = buildJsonObject {
                    put("apk_path", canonicalApkPath.toString())
                    put("apk_sha256", actualSha256)
                    put("installed", false)
                },
                auditSummary = "$ACTION_APP_INSTALL 解析失败：path=$canonicalApkPath, sha256=$actualSha256",
            )

        if (apkMeta.packageName.isBlank() || apkMeta.signerSha256Hexes.isEmpty()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "APK 缺少有效包名或签名证书，拒绝安装",
                auditSummary = "$ACTION_APP_INSTALL 签名缺失：path=$canonicalApkPath",
            )
        }

        if (expectedPkgParam != null && apkMeta.packageName != expectedPkgParam) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "APK 实际包名（${apkMeta.packageName}）与 expected_package_name（$expectedPkgParam）不一致",
                auditSummary = "$ACTION_APP_INSTALL 包名不符：expected=$expectedPkgParam, actual=${apkMeta.packageName}",
            )
        }

        // 自身包必须走 update.install 原护栏（同证书、更高 versionCode、配对域名白名单）
        if (SecurityBlacklist.isSelfPackage(apkMeta.packageName)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "WishGhost 自身更新必须走 update.install 原签名自更新护栏，禁止通过 app.install 安装自身",
                data = buildJsonObject {
                    put("package_name", apkMeta.packageName)
                    put("installed", false)
                },
                auditSummary = "$ACTION_APP_INSTALL 硬拒绝自身包：pkg=${apkMeta.packageName}",
            )
        }

        when (val guard = AppManagementGuard.evaluateTarget(ACTION_APP_INSTALL, AppTargetMetadata(packageName = apkMeta.packageName))) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    data = buildJsonObject {
                        put("package_name", apkMeta.packageName)
                        put("installed", false)
                    },
                    auditSummary = "$ACTION_APP_INSTALL 安全护栏拒绝：pkg=${apkMeta.packageName} (${guard.code})",
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "本地确认闸门未就绪，拒绝执行 $ACTION_APP_INSTALL",
                localRequiresApproval = true,
                auditSummary = "$ACTION_APP_INSTALL 拒绝：确认闸门不可用 pkg=${apkMeta.packageName}",
            )

        val signerPreview = apkMeta.signerSha256Hexes.sorted().first().take(16)
        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_APP_INSTALL,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = apkMeta.packageName,
                category = SensitiveActionCategory.APP_INSTALL,
                targetLabel = "安装应用: ${apkMeta.packageName}",
                detail = "将静默安装白名单本地 APK：\n包名：${apkMeta.packageName}\n版本：${apkMeta.versionName ?: "?"} (${apkMeta.longVersionCode})\n文件：$canonicalApkPath\n签名指纹：${signerPreview}…",
                matchedKeyword = "安装",
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
        ) {
            is ConfirmationGateDecision.Rejected -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("package_name", apkMeta.packageName)
                        put("apk_path", canonicalApkPath.toString())
                        put("apk_sha256", actualSha256)
                        put("installed", false)
                    },
                    auditSummary = "$ACTION_APP_INSTALL 确认拦截：pkg=${apkMeta.packageName}, code=${decision.errorCode}",
                )
            }
            else -> Unit
        }

        // 按通道策略执行静默安装（Dhizuku / Shizuku）
        val installOutcome = executeSilentInstallChannel(
            channel = channel,
            apkFile = apkFile,
            canonicalApkPath = canonicalApkPath.toString(),
            apkMeta = apkMeta,
        )
        if (!installOutcome.ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = installOutcome.code,
                message = installOutcome.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", apkMeta.packageName)
                    put("apk_path", canonicalApkPath.toString())
                    put("apk_sha256", actualSha256)
                    put("installed", false)
                    put("verified", false)
                    put("dhizuku_status", dhizukuOps.currentStatus().wireValue)
                    put("shizuku_status", shizukuOps.currentStatus().wireValue)
                },
                auditSummary = "$ACTION_APP_INSTALL 安装失败：pkg=${apkMeta.packageName}, code=${installOutcome.code}",
            )
        }

        // 安装后回读系统已安装包名、版本号与签名证书校验（绝不假成功）
        val installedMeta = inspector.getInstalledPackageMetadata(apkMeta.packageName)
        val verified = installedMeta != null &&
            installedMeta.packageName == apkMeta.packageName &&
            installedMeta.longVersionCode == apkMeta.longVersionCode &&
            installedMeta.signerSha256Hexes == apkMeta.signerSha256Hexes

        if (!verified) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "静默安装通道返回成功，但回读已安装包名/版本/签名校验未通过（不返回假成功）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", apkMeta.packageName)
                    put("channel", installOutcome.usedChannel)
                    put("installed", installedMeta != null)
                    put("verified", false)
                    put("expected_version_code", apkMeta.longVersionCode)
                    installedMeta?.let { put("actual_version_code", it.longVersionCode) }
                },
                auditSummary = "$ACTION_APP_INSTALL 回读校验失败：pkg=${apkMeta.packageName}, channel=${installOutcome.usedChannel}",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            localRequiresApproval = true,
            data = buildJsonObject {
                put("installed", true)
                put("verified", true)
                put("channel", installOutcome.usedChannel)
                put("package_name", installedMeta!!.packageName)
                put("version_name", installedMeta.versionName ?: apkMeta.versionName.orEmpty())
                put("version_code", installedMeta.longVersionCode)
                put("apk_path", canonicalApkPath.toString())
                put("apk_sha256", actualSha256)
                put("apk_size_bytes", apkSize)
                put(
                    "signer_sha256",
                    buildJsonArray {
                        installedMeta.signerSha256Hexes.sorted().forEach { add(JsonPrimitive(it)) }
                    },
                )
            },
            auditSummary = "$ACTION_APP_INSTALL 成功：pkg=${installedMeta.packageName}, ver=${installedMeta.longVersionCode}, signer=${signerPreview}, sha256=$actualSha256, channel=${installOutcome.usedChannel}",
        )
    }

    // -----------------------------------------------------------------------
    // 3. app.uninstall (手动开关 + 确认档 + 受保护/系统/自身硬拒绝 + 回读验证)
    // -----------------------------------------------------------------------

    private fun handleUninstall(params: JsonObject): ActionExecutionOutcome {
        if (!isAppPackageOpsEnabledProvider()) {
            return appOpsDisabledOutcome(ACTION_APP_UNINSTALL)
        }

        val packageName = parsePackageName(params)
            ?: return invalidParams(ACTION_APP_UNINSTALL, "缺少有效的 package_name 参数")
        val channel = parseChannelParam(params)
            ?: return invalidParams(ACTION_APP_UNINSTALL, "channel 仅支持 auto / dhizuku / shizuku")

        val inspectedMeta = targetInspector?.inspect(packageName, includeUninstalled = false)
        if (targetInspector != null && inspectedMeta == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                message = "未找到已安装的目标应用：$packageName",
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("uninstalled", false)
                },
                auditSummary = "$ACTION_APP_UNINSTALL 失败：未找到应用 $packageName",
            )
        }

        val effectiveMeta = inspectedMeta ?: AppTargetMetadata(packageName = packageName)
        when (val guard = AppManagementGuard.evaluateUninstallTarget(effectiveMeta)) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("uninstalled", false)
                    },
                    auditSummary = "$ACTION_APP_UNINSTALL 硬拒绝：pkg=$packageName (${guard.code})",
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "本地确认闸门未就绪，拒绝执行 $ACTION_APP_UNINSTALL",
                localRequiresApproval = true,
                auditSummary = "$ACTION_APP_UNINSTALL 拒绝：确认闸门不可用 pkg=$packageName",
            )

        val displayLabel = effectiveMeta.appLabel?.takeIf { it.isNotBlank() } ?: packageName
        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_APP_UNINSTALL,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = packageName,
                category = SensitiveActionCategory.APP_INSTALL,
                targetLabel = "卸载应用: $displayLabel",
                detail = "将静默卸载应用：\n名称：$displayLabel\n包名：$packageName",
                matchedKeyword = "卸载",
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
        ) {
            is ConfirmationGateDecision.Rejected -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("uninstalled", false)
                    },
                    auditSummary = "$ACTION_APP_UNINSTALL 确认拦截：pkg=$packageName, code=${decision.errorCode}",
                )
            }
            else -> Unit
        }

        val uninstallOutcome = executeSilentUninstallChannel(channel = channel, packageName = packageName)
        if (!uninstallOutcome.ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = uninstallOutcome.code,
                message = uninstallOutcome.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("uninstalled", false)
                    put("verified_uninstalled", false)
                    put("dhizuku_status", dhizukuOps.currentStatus().wireValue)
                    put("shizuku_status", shizukuOps.currentStatus().wireValue)
                },
                auditSummary = "$ACTION_APP_UNINSTALL 失败：pkg=$packageName, code=${uninstallOutcome.code}",
            )
        }

        val stillInstalled = targetInspector?.inspect(packageName, includeUninstalled = false) != null
        if (stillInstalled) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "卸载通道返回成功，但回读检测到应用仍处于已安装状态（不返回假成功）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("channel", uninstallOutcome.usedChannel)
                    put("uninstalled", false)
                    put("verified_uninstalled", false)
                },
                auditSummary = "$ACTION_APP_UNINSTALL 回读校验失败：pkg=$packageName 仍已安装",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            localRequiresApproval = true,
            data = buildJsonObject {
                put("package_name", packageName)
                put("channel", uninstallOutcome.usedChannel)
                put("uninstalled", true)
                put("verified_uninstalled", true)
            },
            auditSummary = "$ACTION_APP_UNINSTALL 成功：pkg=$packageName, channel=${uninstallOutcome.usedChannel}, verified_uninstalled=true",
        )
    }

    // -----------------------------------------------------------------------
    // 4. app.clear_cache (手动开关 + 确认档 + 仅清缓存不清数据)
    // -----------------------------------------------------------------------

    private fun handleClearCache(params: JsonObject): ActionExecutionOutcome {
        if (params.containsKey("clear_data") || params.containsKey("include_data")) {
            return invalidParams(ACTION_APP_CLEAR_CACHE, "本动作仅允许清除缓存，严禁清除应用数据（不支持 clear_data / include_data）")
        }

        if (!isAppPackageOpsEnabledProvider()) {
            return appOpsDisabledOutcome(ACTION_APP_CLEAR_CACHE)
        }

        val packageName = parsePackageName(params)
            ?: return invalidParams(ACTION_APP_CLEAR_CACHE, "缺少有效的 package_name 参数")

        val inspectedMeta = targetInspector?.inspect(packageName, includeUninstalled = false)
        if (targetInspector != null && inspectedMeta == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                message = "未找到已安装的目标应用：$packageName",
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("cache_cleared", false)
                },
                auditSummary = "$ACTION_APP_CLEAR_CACHE 失败：未找到应用 $packageName",
            )
        }

        val effectiveMeta = inspectedMeta ?: AppTargetMetadata(packageName = packageName)
        when (val guard = AppManagementGuard.evaluateTarget(ACTION_APP_CLEAR_CACHE, effectiveMeta)) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("cache_cleared", false)
                    },
                    auditSummary = "$ACTION_APP_CLEAR_CACHE 安全护栏拒绝：pkg=$packageName (${guard.code})",
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "本地确认闸门未就绪，拒绝执行 $ACTION_APP_CLEAR_CACHE",
                localRequiresApproval = true,
                auditSummary = "$ACTION_APP_CLEAR_CACHE 拒绝：确认闸门不可用 pkg=$packageName",
            )

        val displayLabel = effectiveMeta.appLabel?.takeIf { it.isNotBlank() } ?: packageName
        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_APP_CLEAR_CACHE,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = packageName,
                category = SensitiveActionCategory.SETTINGS_CHANGE,
                targetLabel = "清除缓存: $displayLabel",
                detail = "仅清除应用缓存（保留登录态与应用数据）：\n名称：$displayLabel\n包名：$packageName",
                matchedKeyword = "清除缓存",
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
        ) {
            is ConfirmationGateDecision.Rejected -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("cache_cleared", false)
                        put("data_preserved", true)
                    },
                    auditSummary = "$ACTION_APP_CLEAR_CACHE 确认拦截：pkg=$packageName, code=${decision.errorCode}",
                )
            }
            else -> Unit
        }

        val shizukuStatus = shizukuOps.currentStatus()
        if (shizukuStatus != ShizukuStatus.READY) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 通道不可用（${shizukuStatus.wireValue}），无法执行 $ACTION_APP_CLEAR_CACHE",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("shizuku_status", shizukuStatus.wireValue)
                    put("cache_cleared", false)
                    put("data_preserved", true)
                },
                auditSummary = "$ACTION_APP_CLEAR_CACHE 不可用：pkg=$packageName, shizuku_status=${shizukuStatus.wireValue}",
            )
        }

        return when (val op = shizukuOps.clearPackageCache(packageName)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = op.code,
                message = op.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("shizuku_status", op.status.wireValue)
                    put("cache_cleared", false)
                    put("data_preserved", true)
                },
                auditSummary = "$ACTION_APP_CLEAR_CACHE 失败：pkg=$packageName, code=${op.code}",
            )
            is ShizukuOperationResult.Success -> {
                val res = op.value
                val data = buildJsonObject {
                    put("package_name", packageName)
                    put("channel", res.channel)
                    put("method", res.method)
                    put("cache_cleared", res.ok)
                    put("data_preserved", true)
                    put("external_cache_files_deleted", res.externalCacheFilesDeleted)
                }
                if (res.ok) {
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        localRequiresApproval = true,
                        data = data,
                        auditSummary = "$ACTION_APP_CLEAR_CACHE 成功：pkg=$packageName, method=${res.method}, data_preserved=true",
                    )
                } else {
                    ActionExecutionOutcome(
                        ok = false,
                        code = res.code.ifBlank { ErrorCodes.ERR_ACTION_FAILED },
                        message = res.message,
                        localRequiresApproval = true,
                        data = data,
                        auditSummary = "$ACTION_APP_CLEAR_CACHE 失败：pkg=$packageName, code=${res.code}",
                    )
                }
            }
        }
    }

    private data class ChannelOpResult(
        val ok: Boolean,
        val code: String,
        val message: String,
        val usedChannel: String = "",
    )

    private fun executeSilentInstallChannel(
        channel: String,
        apkFile: File,
        canonicalApkPath: String,
        apkMeta: ApkMetadata,
    ): ChannelOpResult {
        val tryDhizuku = channel == CHANNEL_AUTO || channel == CHANNEL_DHIZUKU
        val tryShizuku = channel == CHANNEL_AUTO || channel == CHANNEL_SHIZUKU
        var dhizukuError: String? = null

        if (tryDhizuku && dhizukuOps.currentStatus() == DhizukuStatus.AUTHORIZED) {
            when (
                val dRes = dhizukuOps.trySilentInstall(
                    apkFile = apkFile,
                    expectedPackageName = apkMeta.packageName,
                    requestedVersionName = apkMeta.versionName.orEmpty(),
                )
            ) {
                is SilentInstallResult.Installed -> return ChannelOpResult(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    usedChannel = dRes.channel,
                )
                is SilentInstallResult.UnavailableOrFailed -> {
                    dhizukuError = dRes.reason
                    if (channel == CHANNEL_DHIZUKU) {
                        return ChannelOpResult(
                            ok = false,
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "Dhizuku 静默安装失败：${dRes.reason}",
                        )
                    }
                }
            }
        } else if (channel == CHANNEL_DHIZUKU) {
            return ChannelOpResult(
                ok = false,
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = "Dhizuku 通道不可用（${dhizukuOps.currentStatus().wireValue}），无法执行 $ACTION_APP_INSTALL",
            )
        }

        if (tryShizuku && shizukuOps.currentStatus() == ShizukuStatus.READY) {
            return when (val sRes = shizukuOps.installApkFromPath(canonicalApkPath, apkMeta.packageName)) {
                is ShizukuOperationResult.Success -> {
                    if (sRes.value.ok) {
                        ChannelOpResult(ok = true, code = ErrorCodes.OK, message = "success", usedChannel = "shizuku")
                    } else {
                        ChannelOpResult(
                            ok = false,
                            code = sRes.value.code.ifBlank { ErrorCodes.ERR_ACTION_FAILED },
                            message = sRes.value.message,
                        )
                    }
                }
                is ShizukuOperationResult.Failure -> ChannelOpResult(
                    ok = false,
                    code = sRes.code,
                    message = sRes.message,
                )
            }
        }

        if (dhizukuError != null) {
            return ChannelOpResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "Dhizuku 静默安装失败（$dhizukuError），且 Shizuku 通道不可用（${shizukuOps.currentStatus().wireValue}）",
            )
        }

        return ChannelOpResult(
            ok = false,
            code = if (channel == CHANNEL_SHIZUKU) ErrorCodes.ERR_SHIZUKU_INACTIVE else ErrorCodes.ERR_SHIZUKU_INACTIVE,
            message = "Dhizuku（${dhizukuOps.currentStatus().wireValue}）与 Shizuku（${shizukuOps.currentStatus().wireValue}）静默安装通道均不可用",
        )
    }

    private fun executeSilentUninstallChannel(
        channel: String,
        packageName: String,
    ): ChannelOpResult {
        val tryDhizuku = channel == CHANNEL_AUTO || channel == CHANNEL_DHIZUKU
        val tryShizuku = channel == CHANNEL_AUTO || channel == CHANNEL_SHIZUKU
        var dhizukuError: String? = null

        if (tryDhizuku && dhizukuOps.currentStatus() == DhizukuStatus.AUTHORIZED) {
            when (val dRes = dhizukuOps.trySilentUninstall(packageName)) {
                is DhizukuOperationResult.Success -> return ChannelOpResult(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    usedChannel = "dhizuku",
                )
                is DhizukuOperationResult.Failure -> {
                    dhizukuError = dRes.message
                    if (channel == CHANNEL_DHIZUKU) {
                        return ChannelOpResult(ok = false, code = dRes.code, message = dRes.message)
                    }
                }
            }
        } else if (channel == CHANNEL_DHIZUKU) {
            return ChannelOpResult(
                ok = false,
                code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                message = "Dhizuku 通道不可用（${dhizukuOps.currentStatus().wireValue}），无法执行 $ACTION_APP_UNINSTALL",
            )
        }

        if (tryShizuku && shizukuOps.currentStatus() == ShizukuStatus.READY) {
            return when (val sRes = shizukuOps.uninstallPackage(packageName)) {
                is ShizukuOperationResult.Success -> {
                    if (sRes.value.ok) {
                        ChannelOpResult(ok = true, code = ErrorCodes.OK, message = "success", usedChannel = "shizuku")
                    } else {
                        ChannelOpResult(
                            ok = false,
                            code = sRes.value.code.ifBlank { ErrorCodes.ERR_ACTION_FAILED },
                            message = sRes.value.message,
                        )
                    }
                }
                is ShizukuOperationResult.Failure -> ChannelOpResult(
                    ok = false,
                    code = sRes.code,
                    message = sRes.message,
                )
            }
        }

        if (dhizukuError != null) {
            return ChannelOpResult(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "Dhizuku 卸载失败（$dhizukuError），且 Shizuku 不可用（${shizukuOps.currentStatus().wireValue}）",
            )
        }

        return ChannelOpResult(
            ok = false,
            code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
            message = "Dhizuku（${dhizukuOps.currentStatus().wireValue}）与 Shizuku（${shizukuOps.currentStatus().wireValue}）卸载通道均不可用",
        )
    }

    private fun appOpsDisabledOutcome(action: String): ActionExecutionOutcome = ActionExecutionOutcome(
        ok = false,
        code = ErrorCodes.ERR_APP_MANAGEMENT_DISABLED,
        message = "本地「应用安装/卸载/清缓存」手动开关未开启，请在手机 WishGhost 权限页手动开启后再执行 $action",
        data = buildJsonObject {
            put("app_package_ops_enabled", false)
        },
        auditSummary = "$action 拦截：本地手动开关未开启（${ErrorCodes.ERR_APP_MANAGEMENT_DISABLED}）",
    )

    private fun invalidParams(action: String, detail: String): ActionExecutionOutcome = ActionExecutionOutcome(
        ok = false,
        code = ErrorCodes.ERR_INVALID_PARAMS,
        message = "$action 参数非法：$detail",
        auditSummary = "$action 参数非法：$detail",
    )

    private fun parsePackageName(params: JsonObject, key: String = "package_name"): String? {
        val prim = params[key] as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        val cleaned = prim.content.trim()
        if (cleaned.isEmpty() || cleaned.length > MAX_PACKAGE_NAME_LENGTH || cleaned.any { it.isWhitespace() || it.isISOControl() }) {
            return null
        }
        return if (cleaned == "android" || PACKAGE_PATTERN.matches(cleaned)) cleaned else null
    }

    private fun parseOptionalString(params: JsonObject, key: String): String? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return null
        val prim = elem as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content.trim().takeIf { it.isNotEmpty() }
    }

    private fun parseChannelParam(params: JsonObject): String? {
        val elem = params["channel"]
        if (elem == null || elem is JsonNull) return CHANNEL_AUTO
        val prim = elem as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        val normalized = prim.content.trim().lowercase(Locale.US)
        return normalized.takeIf { it in ALLOWED_CHANNELS }
    }

    private object LazyShizukuAppLifecycleOperations : ShizukuAppLifecycleOperations {
        override fun currentStatus(): ShizukuStatus = ShizukuManager.currentStatus()
        override fun forceStopPackage(packageName: String): ShizukuOperationResult<ShizukuForceStopResult> =
            ShizukuManager.forceStopPackage(packageName)
        override fun installApkFromPath(apkPath: String, expectedPackageName: String): ShizukuOperationResult<ShizukuPackageOpResult> =
            ShizukuManager.installApkFromPath(apkPath, expectedPackageName)
        override fun uninstallPackage(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> =
            ShizukuManager.uninstallPackage(packageName)
        override fun clearPackageCache(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> =
            ShizukuManager.clearPackageCache(packageName)
        override fun executeWhitelistedFileOp(requestJson: String): ShizukuOperationResult<String> =
            ShizukuManager.executeWhitelistedFileOp(requestJson)
    }

    private object LazyDhizukuPackageLifecycleOperations : DhizukuPackageLifecycleOperations {
        override fun currentStatus(): DhizukuStatus = DhizukuManager.currentStatus()
        override fun trySilentInstall(apkFile: File, expectedPackageName: String, requestedVersionName: String): SilentInstallResult =
            DhizukuManager.trySilentInstall(apkFile, expectedPackageName, requestedVersionName)
        override fun trySilentUninstall(packageName: String): DhizukuOperationResult<Unit> =
            DhizukuManager.trySilentUninstall(packageName)
    }

    companion object {
        const val ACTION_APP_FORCE_STOP = "app.force_stop"
        const val ACTION_APP_INSTALL = "app.install"
        const val ACTION_APP_UNINSTALL = "app.uninstall"
        const val ACTION_APP_CLEAR_CACHE = "app.clear_cache"

        const val CHANNEL_AUTO = "auto"
        const val CHANNEL_DHIZUKU = "dhizuku"
        const val CHANNEL_SHIZUKU = "shizuku"
        val ALLOWED_CHANNELS: Set<String> = setOf(CHANNEL_AUTO, CHANNEL_DHIZUKU, CHANNEL_SHIZUKU)

        val SUPPORTED_ACTIONS: Set<String> = setOf(
            ACTION_APP_FORCE_STOP,
            ACTION_APP_INSTALL,
            ACTION_APP_UNINSTALL,
            ACTION_APP_CLEAR_CACHE,
        )

        val FORBIDDEN_REMOTE_APK_PARAMS: List<String> = listOf(
            "apk_base64",
            "data_base64",
            "apk_bytes",
            "bytes",
            "url",
            "download_url",
            "remote_url",
            "content",
            "content_base64",
        )

        private const val MAX_PACKAGE_NAME_LENGTH = 256
        private val PACKAGE_PATTERN = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")

        fun createAndroid(
            context: Context,
            sensitiveConfirmGate: SensitiveConfirmationGate? = null,
            isAppPackageOpsEnabledProvider: () -> Boolean = { ExecutorRuntimeState.appPackageOpsEnabled.value },
            isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
        ): AppLifecycleActionHandlers {
            val appCtx = context.applicationContext
            return AppLifecycleActionHandlers(
                shizukuOps = LazyShizukuAppLifecycleOperations,
                dhizukuOps = LazyDhizukuPackageLifecycleOperations,
                targetInspector = AndroidAppTargetInspector(appCtx),
                apkInspector = AndroidInstalledApkInspector(appCtx),
                whitelistPolicy = FileWhitelistPolicy.createAndroid(appCtx),
                sensitiveConfirmGate = sensitiveConfirmGate,
                isAppPackageOpsEnabledProvider = isAppPackageOpsEnabledProvider,
                isPausedProvider = isPausedProvider,
            )
        }
    }
}
