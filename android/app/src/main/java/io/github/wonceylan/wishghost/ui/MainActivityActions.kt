package io.github.wonceylan.wishghost.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import io.github.wonceylan.wishghost.R
import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.config.PairingConfigParser
import io.github.wonceylan.wishghost.config.PairingParseResult
import io.github.wonceylan.wishghost.crypto.AndroidKeystorePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.dhizuku.DhizukuManager
import io.github.wonceylan.wishghost.dhizuku.DhizukuOperationResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuPermissionRequestResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuStatus
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.LowRiskConfirmWhitelistPolicy
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistMutationResult
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SharedPrefsLowRiskWhitelistStore
import io.github.wonceylan.wishghost.service.ConnectionState
import io.github.wonceylan.wishghost.service.ExecutorForegroundService
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.FollowModePolicy
import io.github.wonceylan.wishghost.service.FollowModeState
import io.github.wonceylan.wishghost.service.MuseAccessibilityService
import io.github.wonceylan.wishghost.service.NotificationFilterPolicy
import io.github.wonceylan.wishghost.service.NotificationListenerStatus
import io.github.wonceylan.wishghost.service.NotificationListenerStatusHelper
import io.github.wonceylan.wishghost.service.SharedPrefsNotificationWhitelistStore
import io.github.wonceylan.wishghost.service.WhitelistMutationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuPermissionRequestResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuStatusResolver
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

import io.github.wonceylan.wishghost.ui.MainActivity.ConsoleTab
import io.github.wonceylan.wishghost.ui.MainActivity.Palette

internal fun MainActivity.copyPhoneKeysJsonToClipboard() {
    val signB64 = cachedSignPubB64
    val ecdhB64 = cachedEcdhPubB64
    if (signB64.isNullOrBlank() || ecdhB64.isNullOrBlank()) {
        showToast("本机公钥尚未加载完成，请稍候重试")
        return
    }
    val jsonObj = buildJsonObject {
        put("phone_sign_pubkey", signB64)
        put("phone_ecdh_pubkey", ecdhB64)
    }
    copyTextToClipboard(
        label = "muse_phone_pubkeys_json",
        content = prettyJson.encodeToString(jsonObj),
        toastMessage = "已复制手机公钥 JSON（可直接填入大脑端配置）",
    )
}

internal fun MainActivity.copyTextToClipboard(label: String, content: String?, toastMessage: String) {
    if (content.isNullOrBlank()) {
        showToast("内容尚未就绪")
        return
    }
    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText(label, content))
    showToast(toastMessage)
}

internal fun MainActivity.onPauseToggled(paused: Boolean) {
    configStore.setPaused(paused)
    if (!paused) {
        configStore.setFollowSleeping(false)
        ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
    }
    ExecutorRuntimeState.setPaused(paused)
    auditStore.append(
        taskId = "local-ui",
        action = if (paused) "control.pause" else "control.resume",
        resultCode = if (paused) ErrorCodes.ERR_EXECUTOR_PAUSED else ErrorCodes.OK,
        localRequiresApproval = false,
        summary = if (paused) "用户在控制台开启一键停用并立即断连" else "用户在控制台恢复启用并重连",
    )
    runCatching {
        if (paused) {
            ExecutorForegroundService.sendPause(this)
        } else {
            ExecutorForegroundService.sendResume(this)
        }
    }
    refreshAllUi()
}

internal fun MainActivity.onSensitiveConfirmToggled(enabled: Boolean) {
    configStore.setSensitiveConfirmEnabled(enabled)
    ExecutorRuntimeState.setSensitiveConfirmEnabled(enabled)
    auditStore.append(
        taskId = "local-ui",
        action = "control.sensitive_confirm",
        resultCode = ErrorCodes.OK,
        localRequiresApproval = false,
        summary = if (enabled) {
            "用户在手机控制台开启敏感词本地确认弹窗"
        } else {
            "用户在手机控制台手动关闭敏感词本地确认弹窗（付款/银行/钱包/密码/验证码/账号安全仍保持硬拒绝）"
        },
    )
    showToast(if (enabled) "已开启敏感词本地确认弹窗" else "已手动关闭敏感词本地确认弹窗（硬拒绝仍生效）")
    refreshAllUi()
}

internal fun MainActivity.importPairingConfig() {
    val raw = pairingJsonInput.text?.toString().orEmpty()
    when (val parsed = PairingConfigParser.parseAndValidate(raw)) {
        is PairingParseResult.Invalid -> {
            val msg = "校验失败：\n• " + parsed.errors.joinToString("\n• ")
            pairingFeedbackView.setTextColor(Palette.ERR_TEXT)
            pairingFeedbackView.text = msg
            auditStore.append(
                taskId = "local-pairing",
                action = "config.import",
                resultCode = ErrorCodes.ERR_INVALID_PARAMS,
                localRequiresApproval = false,
                summary = "配对配置校验失败（${parsed.errors.size} 项错误）",
            )
        }
        is PairingParseResult.Valid -> {
            runCatching {
                configStore.save(parsed.config)
            }.onSuccess {
                pairingJsonInput.setText("")
                val paused = configStore.isPaused()
                pairingFeedbackView.setTextColor(Palette.OK_TEXT)
                pairingFeedbackView.text = if (paused) {
                    "已通过 Keystore AES-256-GCM 加密保存（当前处于一键停用状态，恢复启用后自动连接）"
                } else {
                    "已加密保存并触发常驻服务建立 WSS 连接（输入框已清空）"
                }
                auditStore.append(
                    taskId = "local-pairing",
                    action = "config.import",
                    resultCode = ErrorCodes.OK,
                    localRequiresApproval = false,
                    summary = "已导入配对配置（device_id=${parsed.config.deviceId}，caPinned=${parsed.config.tlsCaPem != null}）",
                )
                runCatching { ExecutorForegroundService.reloadConfig(this) }
            }.onFailure { err ->
                pairingFeedbackView.setTextColor(Palette.ERR_TEXT)
                pairingFeedbackView.text = "加密存储失败：${err.message ?: err.javaClass.simpleName}"
            }
        }
    }
    refreshAllUi()
}

internal fun MainActivity.clearPairingConfig() {
    configStore.clear()
    ExecutorRuntimeState.relayTransportHook?.stop("config_cleared")
    runCatching { ExecutorForegroundService.reloadConfig(this) }
    pairingFeedbackView.setTextColor(Palette.TEXT_BODY)
    pairingFeedbackView.text = "已清除本地配对配置并断开中继连接"
    auditStore.append(
        taskId = "local-pairing",
        action = "config.clear",
        resultCode = ErrorCodes.OK,
        localRequiresApproval = false,
        summary = "用户在控制台清除配对配置并断开连接",
    )
    refreshAllUi()
}

internal fun MainActivity.openAccessibilitySettings() {
    runCatching {
        startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
    }.onFailure {
        showToast("无法打开无障碍设置页：${it.message}")
    }
}

internal fun MainActivity.openNotificationListenerSettings() {
    runCatching {
        startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
    }.onFailure {
        runCatching {
            startActivity(Intent(Settings.ACTION_SETTINGS))
            showToast("请手动在系统设置中找到「通知使用权 / 通知访问权限」开启 WishGhost")
        }.onFailure { fallbackErr ->
            showToast("无法打开通知访问设置页：${fallbackErr.message}")
        }
    }
}

internal fun MainActivity.onAddNotificationWhitelistClicked() {
    val pkg = notificationWhitelistInput.text?.toString()?.trim().orEmpty()
    if (pkg.isEmpty()) {
        showToast("请输入要添加的应用包名")
        return
    }
    when (val res = notificationWhitelistStore.addPackage(pkg)) {
        is WhitelistMutationResult.Updated -> {
            notificationWhitelistInput.setText("")
            showToast("已加入通知白名单（当前共 ${res.whitelist.size} 项）")
            refreshNotificationWhitelistSection()
        }
        is WhitelistMutationResult.Rejected -> {
            showToast(res.reason)
        }
    }
}

internal fun MainActivity.onRemoveNotificationWhitelistClicked() {
    val pkg = notificationWhitelistInput.text?.toString()?.trim().orEmpty()
    if (pkg.isEmpty()) {
        showToast("请输入要移除的应用包名")
        return
    }
    when (val res = notificationWhitelistStore.removePackage(pkg)) {
        is WhitelistMutationResult.Updated -> {
            notificationWhitelistInput.setText("")
            showToast("已更新通知白名单（当前共 ${res.whitelist.size} 项）")
            refreshNotificationWhitelistSection()
        }
        is WhitelistMutationResult.Rejected -> {
            showToast(res.reason)
        }
    }
}

internal fun MainActivity.onResetNotificationWhitelistClicked() {
    val defaults = notificationWhitelistStore.resetToDefault()
    notificationWhitelistInput.setText("")
    showToast("已恢复默认通知白名单（共 ${defaults.size} 项）")
    refreshNotificationWhitelistSection()
}

internal fun MainActivity.onAddLowRiskWhitelistClicked() {
    val pkg = lowRiskWhitelistInput.text?.toString()?.trim().orEmpty()
    if (pkg.isEmpty()) {
        showToast("请输入要添加的低风险应用包名")
        return
    }
    when (val res = lowRiskWhitelistStore.addPackage(pkg)) {
        is LowRiskWhitelistMutationResult.Updated -> {
            lowRiskWhitelistInput.setText("")
            auditStore.append(
                taskId = "local-ui",
                action = "confirm.whitelist.add",
                resultCode = ErrorCodes.OK,
                localRequiresApproval = false,
                summary = "用户在控制台添加敏感确认低风险白名单包：$pkg（共 ${res.whitelist.size} 项）",
            )
            showToast("已加入低风险免弹窗白名单（当前共 ${res.whitelist.size} 项）")
            refreshLowRiskWhitelistSection()
            refreshAuditSection()
        }
        is LowRiskWhitelistMutationResult.Rejected -> {
            auditStore.append(
                taskId = "local-ui",
                action = "confirm.whitelist.add",
                resultCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                localRequiresApproval = false,
                summary = "拒绝添加低风险白名单包（$pkg）：${res.reason}",
            )
            showToast(res.reason)
            refreshAuditSection()
        }
    }
}

internal fun MainActivity.onRemoveLowRiskWhitelistClicked() {
    val pkg = lowRiskWhitelistInput.text?.toString()?.trim().orEmpty()
    if (pkg.isEmpty()) {
        showToast("请输入要移除的应用包名")
        return
    }
    when (val res = lowRiskWhitelistStore.removePackage(pkg)) {
        is LowRiskWhitelistMutationResult.Updated -> {
            lowRiskWhitelistInput.setText("")
            auditStore.append(
                taskId = "local-ui",
                action = "confirm.whitelist.remove",
                resultCode = ErrorCodes.OK,
                localRequiresApproval = false,
                summary = "用户在控制台移除敏感确认低风险白名单包：$pkg（剩余 ${res.whitelist.size} 项）",
            )
            showToast("已更新低风险免弹窗白名单（当前共 ${res.whitelist.size} 项）")
            refreshLowRiskWhitelistSection()
            refreshAuditSection()
        }
        is LowRiskWhitelistMutationResult.Rejected -> {
            showToast(res.reason)
        }
    }
}

internal fun MainActivity.onResetLowRiskWhitelistClicked() {
    val defaults = lowRiskWhitelistStore.resetToDefault()
    lowRiskWhitelistInput.setText("")
    auditStore.append(
        taskId = "local-ui",
        action = "confirm.whitelist.reset",
        resultCode = ErrorCodes.OK,
        localRequiresApproval = false,
        summary = "用户在控制台恢复默认低风险免弹窗白名单（共 ${defaults.size} 项）",
    )
    showToast("已恢复默认低风险白名单（共 ${defaults.size} 项）")
    refreshLowRiskWhitelistSection()
    refreshAuditSection()
}

internal fun MainActivity.onClearSensitiveSessionsClicked() {
    val cleared = SensitiveConfirmationGate.defaultSessionGrantManager.clearAll()
    if (cleared > 0) {
        auditStore.append(
            taskId = "local-ui",
            action = "confirm.session.clear",
            resultCode = ErrorCodes.OK,
            localRequiresApproval = false,
            summary = "用户在控制台手动清除了 $cleared 项敏感确认会话级免弹授权",
        )
        showToast("已清除 $cleared 项会话级免弹授权")
    } else {
        showToast("当前没有活跃的会话级免弹授权")
    }
    refreshStatusViewsOnly()
    refreshAuditSection()
}

internal fun MainActivity.onDhizukuAuthClicked() {
    when (
        val result = DhizukuManager.requestPermission(this) { nextStatus ->
            runOnUiThread {
                if (nextStatus == DhizukuStatus.AUTHORIZED) {
                    auditStore.append(
                        taskId = "local-dhizuku",
                        action = "dhizuku.auth.grant",
                        resultCode = ErrorCodes.OK,
                        localRequiresApproval = false,
                        summary = "Dhizuku 授权成功",
                    )
                    syncDhizukuUninstallProtectionAsync()
                    showToast("Dhizuku 已授权就绪")
                }
                refreshAllUi()
            }
        }
    ) {
        DhizukuPermissionRequestResult.AlreadyGranted -> {
            syncDhizukuUninstallProtectionAsync()
            showToast("Dhizuku 已授权（静默更新、应用冻结/隐藏与防卸载已就绪）")
        }
        DhizukuPermissionRequestResult.Requested -> {
            auditStore.append(
                taskId = "local-dhizuku",
                action = "dhizuku.auth.request",
                resultCode = ErrorCodes.OK,
                localRequiresApproval = false,
                summary = "用户在控制台发起 Dhizuku 授权请求",
            )
            showToast("已发起 Dhizuku 授权请求，请在弹窗中允许")
        }
        is DhizukuPermissionRequestResult.NotInstalled -> {
            showToast("未安装 Dhizuku，已自动保持现有路径降级运行")
        }
        is DhizukuPermissionRequestResult.NotActive -> {
            showToast("Dhizuku 未激活设备所有者，已保持现有路径降级运行")
        }
        is DhizukuPermissionRequestResult.Error -> {
            showToast(result.message)
        }
    }
    refreshAllUi()
}

internal fun MainActivity.onUninstallProtectToggled(enabled: Boolean) {
    configStore.setUninstallProtectionEnabled(enabled)
    val status = DhizukuManager.refreshStatus(this)
    if (status != DhizukuStatus.AUTHORIZED) {
        auditStore.append(
            taskId = "local-ui",
            action = "control.uninstall_protect",
            resultCode = ErrorCodes.OK,
            localRequiresApproval = false,
            summary = "用户在控制台设置防卸载偏好=$enabled（Dhizuku 当前${status.displayNameZh}，授权后生效）",
        )
        showToast(
            if (enabled) {
                "已记录开启防卸载偏好（Dhizuku 当前${status.displayNameZh}）"
            } else {
                "已关闭防卸载偏好（Dhizuku 当前${status.displayNameZh}，可直接卸载）"
            },
        )
        refreshStatusViewsOnly()
        refreshAuditSection()
        return
    }

    uiScope.launch {
        val result = withContext(Dispatchers.IO) {
            DhizukuManager.setSelfUninstallBlocked(this@onUninstallProtectToggled, enabled)
        }
        when (result) {
            is DhizukuOperationResult.Success -> {
                auditStore.append(
                    taskId = "local-ui",
                    action = "control.uninstall_protect",
                    resultCode = ErrorCodes.OK,
                    localRequiresApproval = false,
                    summary = if (result.value) {
                        "用户在控制台开启 Dhizuku 禁止卸载 WishGhost 自身"
                    } else {
                        "用户在控制台关闭 Dhizuku 禁止卸载保护（已解除阻止卸载）"
                    },
                )
                showToast(
                    if (result.value) {
                        "已通过 Dhizuku 开启禁止卸载保护"
                    } else {
                        "已解除禁止卸载保护，现在可正常卸载 WishGhost"
                    },
                )
            }
            is DhizukuOperationResult.Failure -> {
                auditStore.append(
                    taskId = "local-ui",
                    action = "control.uninstall_protect",
                    resultCode = result.code,
                    localRequiresApproval = false,
                    summary = "切换 Dhizuku 防卸载失败：${result.message}",
                )
                showToast("同步防卸载状态失败：${result.message}")
            }
        }
        refreshStatusViewsOnly()
        refreshAuditSection()
    }
}

internal fun MainActivity.syncDhizukuUninstallProtectionAsync() {
    val desired = configStore.isUninstallProtectionEnabled()
    uiScope.launch {
        val status = withContext(Dispatchers.IO) {
            DhizukuManager.refreshStatus(this@syncDhizukuUninstallProtectionAsync)
        }
        if (status != DhizukuStatus.AUTHORIZED) return@launch
        val result = withContext(Dispatchers.IO) {
            DhizukuManager.syncSelfUninstallProtection(this@syncDhizukuUninstallProtectionAsync, desired)
        }
        if (result is DhizukuOperationResult.Success) {
            refreshStatusViewsOnly()
        }
    }
}

internal fun MainActivity.onShizukuAuthClicked() {
    when (val result = ShizukuManager.requestPermission(this)) {
        ShizukuPermissionRequestResult.AlreadyGranted -> {
            showToast("Shizuku 已授权就绪（ready）")
        }
        ShizukuPermissionRequestResult.Requested -> {
            auditStore.append(
                taskId = "local-shizuku",
                action = "shizuku.auth.request",
                resultCode = ErrorCodes.OK,
                localRequiresApproval = false,
                summary = "用户在控制台发起 Shizuku 授权请求",
            )
            showToast("已发起 Shizuku 授权弹窗，请在弹窗中允许")
        }
        is ShizukuPermissionRequestResult.NotInstalled -> {
            auditStore.append(
                taskId = "local-shizuku",
                action = "shizuku.auth.request",
                resultCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                localRequiresApproval = false,
                summary = result.message,
            )
            showToast(result.message)
        }
        is ShizukuPermissionRequestResult.NotRunning -> {
            auditStore.append(
                taskId = "local-shizuku",
                action = "shizuku.auth.request",
                resultCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                localRequiresApproval = false,
                summary = result.message,
            )
            showToast(result.message)
        }
        is ShizukuPermissionRequestResult.ShouldOpenManager -> {
            auditStore.append(
                taskId = "local-shizuku",
                action = "shizuku.auth.request",
                resultCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                localRequiresApproval = false,
                summary = result.message,
            )
            showToast(result.message)
            val launchIntent = packageManager.getLaunchIntentForPackage(ShizukuManager.SHIZUKU_MANAGER_PACKAGE)
            if (launchIntent != null) {
                runCatching { startActivity(launchIntent) }
            }
        }
        is ShizukuPermissionRequestResult.Error -> {
            auditStore.append(
                taskId = "local-shizuku",
                action = "shizuku.auth.request",
                resultCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                localRequiresApproval = false,
                summary = result.message,
            )
            showToast(result.message)
        }
    }
    refreshAllUi()
}

internal fun MainActivity.onShizukuBindTestClicked() {
    when (val bindRes = ShizukuManager.bindUserService(this)) {
        is ShizukuOperationResult.Failure -> {
            auditStore.append(
                taskId = "local-shizuku",
                action = "shizuku.userservice.bind",
                resultCode = bindRes.code,
                localRequiresApproval = false,
                summary = bindRes.message,
            )
            showToast(bindRes.message)
        }
        is ShizukuOperationResult.Success -> {
            val pingMsg = when (val pingRes = ShizukuManager.ping()) {
                is ShizukuOperationResult.Success -> "ping=${pingRes.value}"
                is ShizukuOperationResult.Failure -> "${pingRes.code}: ${pingRes.message}"
            }
            showToast("已触发 UserService 绑定（$pingMsg）")
        }
    }
    refreshAllUi()
}

internal fun MainActivity.requestBatteryOptimizationExemption() {
    val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
        data = Uri.parse("package:$packageName")
    }
    runCatching {
        startActivity(intent)
    }.onFailure {
        runCatching {
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }.onFailure { fallbackErr ->
            showToast("无法打开电池优化设置：${fallbackErr.message}")
        }
    }
}

internal fun MainActivity.startForegroundServiceSafely() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
    }
    runCatching {
        ExecutorForegroundService.startOrRefresh(this)
        showToast("常驻连接服务已启动/刷新")
    }.onFailure {
        showToast("启动常驻服务失败：${it.message}")
    }
    refreshAllUi()
}

internal fun MainActivity.verifyAuditChain() {
    val result = auditStore.verifyIntegrity()
    val msg = if (result.valid) {
        "哈希链校验通过（共 ${result.checkedCount} 条记录）"
    } else {
        "哈希链校验失败：${result.reason}"
    }
    showToast(msg)
    refreshAuditSection()
}

internal fun MainActivity.copyAuditJsonlToClipboard() {
    val jsonl = auditStore.exportJsonl(limit = 100)
    if (jsonl.isEmpty()) {
        showToast("当前暂无可导出的审计日志")
        return
    }
    copyTextToClipboard("muse_audit_jsonl", jsonl, "已复制最近 100 条 JSONL 审计日志到剪贴板")
}

internal fun MainActivity.onHandoffResumeClicked() {
    val coordinator = ExecutorRuntimeState.passwordHandoffCoordinator
    if (coordinator == null) {
        showToast("当前没有运行中的主屏交接任务")
        return
    }
    val res = coordinator.resumeHandoff("ui")
    showToast(res.message)
    refreshStatusViewsOnly()
}
