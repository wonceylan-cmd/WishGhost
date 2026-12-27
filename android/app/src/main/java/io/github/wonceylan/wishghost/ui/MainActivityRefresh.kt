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

internal fun MainActivity.refreshStatusViewsOnly() {
    val activeHandoff = ExecutorRuntimeState.activeHandoff.value
    if (isHandoffCardViewInitialized()) {
        if (activeHandoff != null) {
            handoffCardView.visibility = View.VISIBLE
            val remainSec = ((activeHandoff.deadlineAtMs - System.currentTimeMillis() + 999L) / 1000L)
                .coerceAtLeast(0L)
            val vdHint = when {
                !activeHandoff.fromVirtualDisplay -> "请在主屏当前应用中亲自填写，执行器绝不读取或代填。"
                activeHandoff.broughtToMainDisplay -> "目标应用已从虚拟屏 #${activeHandoff.displayId} 带到主屏，请亲自填写后点击下方继续。"
                else -> "目标应用位于虚拟屏 #${activeHandoff.displayId}，请手动切换到主屏打开该应用亲自填写后点击下方继续。"
            }
            handoffInfoView.text =
                "应用：${activeHandoff.packageName}\n原因：检测到${activeHandoff.reasonDisplayZh()}（${activeHandoff.reason}）\n剩余等待：约 ${remainSec}s（总超时 ${activeHandoff.timeoutSec}s）\n提示：$vdHint"
        } else {
            handoffCardView.visibility = View.GONE
        }
    }

    val paused = ExecutorRuntimeState.isPaused.value
    suppressPauseListener = true
    pauseSwitch.isChecked = paused
    suppressPauseListener = false

    pauseRowContainer.background = if (paused) {
        createPillDrawable(Palette.ERR_BG, Palette.ERR_BORDER, 12)
    } else {
        createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
    }

    val confirmEnabled = ExecutorRuntimeState.sensitiveConfirmEnabled.value
    suppressSensitiveConfirmListener = true
    sensitiveConfirmSwitch.isChecked = confirmEnabled
    suppressSensitiveConfirmListener = false
    val confirmStats = SensitiveConfirmationGate.defaultAuditTracker.snapshot()
    val activeSessionGrants = SensitiveConfirmationGate.defaultSessionGrantManager.activeGrantCount()
    sensitiveConfirmStatsView.text =
        "统计：请求 ${confirmStats.requestedCount} · 确认 ${confirmStats.approvedCount} · 白名单 ${confirmStats.whitelistedBypassCount} · 会话 ${confirmStats.sessionGrantBypassCount} · 拒绝 ${confirmStats.deniedCount} · 超时 ${confirmStats.timeoutCount} · 活跃授权 $activeSessionGrants"

    val connState = ExecutorRuntimeState.connectionState.value
    connectionStatusView.text = connState.displayNameZh
    connectionDetailView.text = ExecutorRuntimeState.connectionDetail.value

    val (connBg, connBorder, connText, connDot) = when {
        paused -> QuadTone(Palette.ERR_BG, Palette.ERR_BORDER, Palette.ERR_TEXT, Palette.ERR_DOT)
        connState == ConnectionState.CONNECTED -> QuadTone(Palette.OK_BG, Palette.OK_BORDER, Palette.OK_TEXT, Palette.OK_DOT)
        connState == ConnectionState.HIBERNATING_SCREEN_OFF -> QuadTone(Palette.WARN_BG, Palette.WARN_BORDER, Palette.WARN_TEXT, Palette.WARN_DOT)
        connState == ConnectionState.CONNECTING -> QuadTone(Palette.BRAND_SOFT, Palette.BRAND_BORDER, Palette.BRAND_DARK, Palette.BRAND)
        else -> QuadTone(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, Palette.NEUTRAL_TEXT, Palette.TEXT_MUTED)
    }
    connectionPillContainer.background = createPillDrawable(connBg, connBorder, 20)
    connectionStatusView.setTextColor(connText)
    (connectionDotView.background as? GradientDrawable)?.setColor(connDot)

    headerStatusPill.text = shortConnectionLabel(paused, connState)
    headerStatusPill.background = createPillDrawable(connBg, connBorder, 20)
    headerStatusPill.setTextColor(connText)

    val followState = if (paused) FollowModeState.PAUSED else ExecutorRuntimeState.followModeState.value
    followModeStatusView.text = "跟随：${followState.displayNameZh}"
    when (followState) {
        FollowModeState.STANDBY -> {
            followModeStatusView.background = createPillDrawable(Palette.OK_BG, Palette.OK_BORDER, 20)
            followModeStatusView.setTextColor(Palette.OK_TEXT)
        }
        FollowModeState.SLEEPING -> {
            followModeStatusView.background = createPillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 20)
            followModeStatusView.setTextColor(Palette.WARN_TEXT)
        }
        FollowModeState.PAUSED -> {
            followModeStatusView.background = createPillDrawable(Palette.ERR_BG, Palette.ERR_BORDER, 20)
            followModeStatusView.setTextColor(Palette.ERR_TEXT)
        }
    }
    lastMuseSeenView.text = "跟随目标（${FollowModePolicy.MUSE_PACKAGE_NAME}）最近活跃：${formatLastMuseSeen(ExecutorRuntimeState.lastMuseSeenMs.value)}"

    val a11yEnabled = isAccessibilityServiceEnabled()
    val a11yBound = ExecutorRuntimeState.accessibilityConnected.value
    when {
        a11yEnabled && a11yBound -> {
            accessibilityStatusView.text = "已启用且已绑定"
            accessibilityStatusView.setTextColor(Palette.OK_TEXT)
            setDotColor(accessibilityDotView, Palette.OK_DOT)
        }
        a11yEnabled -> {
            accessibilityStatusView.text = "已启用（等待绑定）"
            accessibilityStatusView.setTextColor(Palette.WARN_TEXT)
            setDotColor(accessibilityDotView, Palette.WARN_DOT)
        }
        else -> {
            accessibilityStatusView.text = "未启用（点击开启）"
            accessibilityStatusView.setTextColor(Palette.ERR_TEXT)
            setDotColor(accessibilityDotView, Palette.ERR_DOT)
        }
    }

    val notifSnapshot = NotificationListenerStatusHelper.buildStatusSnapshot(this, notificationWhitelistStore)
    when (notifSnapshot.status) {
        NotificationListenerStatus.CONNECTED -> {
            notificationListenerStatusView.text = "已绑定（白名单 ${notifSnapshot.whitelistCount} 项）"
            notificationListenerStatusView.setTextColor(Palette.OK_TEXT)
            setDotColor(notificationListenerDotView, Palette.OK_DOT)
        }
        NotificationListenerStatus.AUTHORIZED_UNBOUND -> {
            notificationListenerStatusView.text = "已授权（等待绑定）"
            notificationListenerStatusView.setTextColor(Palette.WARN_TEXT)
            setDotColor(notificationListenerDotView, Palette.WARN_DOT)
        }
        NotificationListenerStatus.UNAUTHORIZED -> {
            notificationListenerStatusView.text = "未授权（点击开启）"
            notificationListenerStatusView.setTextColor(Palette.ERR_TEXT)
            setDotColor(notificationListenerDotView, Palette.ERR_DOT)
        }
    }
    if (isNotificationAccessBtnInitialized()) {
        notificationAccessBtn.text = if (notifSnapshot.authorized) {
            "通知访问权限：已授权（点此设置）"
        } else {
            "通知访问权限：未授权（点此开启）"
        }
    }

    val shizukuSnapshot = ShizukuManager.state.value
    when (shizukuSnapshot.status) {
        ShizukuStatus.READY -> {
            val hs = shizukuSnapshot.handshake
            when (hs?.status) {
                io.github.wonceylan.wishghost.shizuku.UserServiceHandshakeStatus.VERSION_MISMATCH -> {
                    shizukuStatusView.text = "已就绪 · 版本不匹配（v${hs.serviceVersion}/需v${hs.expectedVersion}）"
                    shizukuStatusView.setTextColor(Palette.ERR_TEXT)
                    setDotColor(shizukuDotView, Palette.ERR_DOT)
                }
                io.github.wonceylan.wishghost.shizuku.UserServiceHandshakeStatus.LEGACY_NO_VERSION -> {
                    shizukuStatusView.text = "已就绪 · 服务过旧无版本回报"
                    shizukuStatusView.setTextColor(Palette.ERR_TEXT)
                    setDotColor(shizukuDotView, Palette.ERR_DOT)
                }
                io.github.wonceylan.wishghost.shizuku.UserServiceHandshakeStatus.MATCHED -> {
                    shizukuStatusView.text = "已就绪 · ${shizukuSnapshot.userServiceBindState.displayNameZh} · v${hs.serviceVersion}"
                    shizukuStatusView.setTextColor(Palette.OK_TEXT)
                    setDotColor(shizukuDotView, Palette.OK_DOT)
                }
                else -> {
                    shizukuStatusView.text = "已就绪 · ${shizukuSnapshot.userServiceBindState.displayNameZh}"
                    shizukuStatusView.setTextColor(Palette.OK_TEXT)
                    setDotColor(shizukuDotView, Palette.OK_DOT)
                }
            }
        }
        ShizukuStatus.UNAUTHORIZED -> {
            shizukuStatusView.text = "未授权（点击授权）"
            shizukuStatusView.setTextColor(Palette.WARN_TEXT)
            setDotColor(shizukuDotView, Palette.WARN_DOT)
        }
        ShizukuStatus.NOT_INSTALLED -> {
            shizukuStatusView.text = "未安装"
            shizukuStatusView.setTextColor(Palette.ERR_TEXT)
            setDotColor(shizukuDotView, Palette.ERR_DOT)
        }
        ShizukuStatus.NOT_RUNNING -> {
            shizukuStatusView.text = "未运行 / 已掉线"
            shizukuStatusView.setTextColor(Palette.ERR_TEXT)
            setDotColor(shizukuDotView, Palette.ERR_DOT)
        }
    }

    if (!shizukuSnapshot.lastErrorMessage.isNullOrBlank()) {
        shizukuErrorView.visibility = View.VISIBLE
        shizukuErrorView.text = "Shizuku 报错 [${shizukuSnapshot.lastErrorCode ?: ErrorCodes.ERR_SHIZUKU_INACTIVE}]：${shizukuSnapshot.lastErrorMessage}"
        shizukuErrorView.background = createPillDrawable(Palette.ERR_BG, Palette.ERR_BORDER, 10)
        shizukuErrorView.setTextColor(Palette.ERR_TEXT)
    } else if (shizukuSnapshot.status != ShizukuStatus.READY) {
        shizukuErrorView.visibility = View.VISIBLE
        shizukuErrorView.text = "Shizuku 提示：${ShizukuStatusResolver.buildInactiveMessage(shizukuSnapshot.status, "虚拟屏操作")}"
        shizukuErrorView.background = createPillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 10)
        shizukuErrorView.setTextColor(Palette.WARN_TEXT)
    } else {
        shizukuErrorView.visibility = View.GONE
    }

    if (isShizukuAuthBtnInitialized()) {
        shizukuAuthBtn.text = when (shizukuSnapshot.status) {
            ShizukuStatus.NOT_INSTALLED -> "检测 Shizuku 状态（未安装）"
            ShizukuStatus.NOT_RUNNING -> "检测 Shizuku 状态（未运行 / 已掉线）"
            ShizukuStatus.UNAUTHORIZED -> "申请 Shizuku 授权"
            ShizukuStatus.READY -> "Shizuku 已授权（点击刷新状态）"
        }
    }

    val dhizukuSnapshot = DhizukuManager.state.value
    val dhizukuStatus = dhizukuSnapshot.status
    val protectEnabled = configStore.isUninstallProtectionEnabled()
    if (isDhizukuOverviewStatusViewInitialized()) {
        when (dhizukuStatus) {
            DhizukuStatus.AUTHORIZED -> {
                val protectText = when (dhizukuSnapshot.selfUninstallBlocked) {
                    true -> "防卸载已开启"
                    false -> "防卸载已关闭"
                    null -> if (protectEnabled) "防卸载同步中" else "防卸载已关闭"
                }
                dhizukuOverviewStatusView.text = "${dhizukuStatus.displayNameZh} · $protectText"
                dhizukuOverviewStatusView.setTextColor(Palette.OK_TEXT)
                setDotColor(dhizukuOverviewDotView, Palette.OK_DOT)
            }
            DhizukuStatus.UNAUTHORIZED -> {
                dhizukuOverviewStatusView.text = "${dhizukuStatus.displayNameZh}（可前往权限页授权）"
                dhizukuOverviewStatusView.setTextColor(Palette.WARN_TEXT)
                setDotColor(dhizukuOverviewDotView, Palette.WARN_DOT)
            }
            DhizukuStatus.NOT_ACTIVE,
            DhizukuStatus.NOT_INSTALLED,
            -> {
                dhizukuOverviewStatusView.text = "${dhizukuStatus.displayNameZh}（降级走现有通道）"
                dhizukuOverviewStatusView.setTextColor(Palette.NEUTRAL_TEXT)
                setDotColor(dhizukuOverviewDotView, Palette.TEXT_MUTED)
            }
        }
    }

    if (isDhizukuPermStatusViewInitialized()) {
        dhizukuPermStatusView.text = "Dhizuku 状态：${dhizukuStatus.displayNameZh}"
        when (dhizukuStatus) {
            DhizukuStatus.AUTHORIZED -> {
                dhizukuPermStatusView.setTextColor(Palette.OK_TEXT)
                setDotColor(dhizukuPermDotView, Palette.OK_DOT)
                dhizukuPermHintView.text =
                    "已接入 Device Owner 增强通道：支持静默覆盖更新（失败自动回退系统弹窗）、app.freeze/hide 与自身防卸载保护。"
            }
            DhizukuStatus.UNAUTHORIZED -> {
                dhizukuPermStatusView.setTextColor(Palette.WARN_TEXT)
                setDotColor(dhizukuPermDotView, Palette.WARN_DOT)
                dhizukuPermHintView.text =
                    "已检测到 Dhizuku 激活，点击下方按钮即可申请授权；未授权前所有功能静默降级走现有路径。"
            }
            DhizukuStatus.NOT_ACTIVE -> {
                dhizukuPermStatusView.setTextColor(Palette.NEUTRAL_TEXT)
                setDotColor(dhizukuPermDotView, Palette.WARN_DOT)
                dhizukuPermHintView.text =
                    "已安装 Dhizuku 但尚未激活设备所有者（Device Owner），当前静默降级走 Shizuku 与系统安装确认。"
            }
            DhizukuStatus.NOT_INSTALLED -> {
                dhizukuPermStatusView.setTextColor(Palette.NEUTRAL_TEXT)
                setDotColor(dhizukuPermDotView, Palette.TEXT_MUTED)
                dhizukuPermHintView.text =
                    "未安装 Dhizuku（可选增强通道），当前静默降级走 Shizuku 与现有系统安装确认流程。"
            }
        }
    }

    if (isDhizukuAuthBtnInitialized()) {
        dhizukuAuthBtn.text = when (dhizukuStatus) {
            DhizukuStatus.NOT_INSTALLED -> "刷新 Dhizuku 状态（未安装）"
            DhizukuStatus.NOT_ACTIVE -> "刷新 Dhizuku 状态（未激活）"
            DhizukuStatus.UNAUTHORIZED -> "申请 Dhizuku 授权"
            DhizukuStatus.AUTHORIZED -> "Dhizuku 已授权（点击刷新状态）"
        }
    }

    if (isUninstallProtectSwitchInitialized()) {
        suppressUninstallProtectListener = true
        uninstallProtectSwitch.isChecked = protectEnabled
        suppressUninstallProtectListener = false
    }

    if (isAppPackageOpsSwitchInitialized()) {
        suppressAppPackageOpsListener = true
        appPackageOpsSwitch.isChecked = configStore.isAppPackageOpsEnabled()
        suppressAppPackageOpsListener = false
    }

    refreshHighRiskSwitchesUi()
    refreshDangerousPermissionSwitches()
    refreshMirrorSwitchCard()
    refreshRelayProfileCard()
    pairingSummaryView.text = RelayProfileCardUiSpec.formatOverviewPairingSummary(configStore.loadBundle())
}

internal fun MainActivity.refreshAllUi() {
    refreshStatusViewsOnly()

    val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
    val ignoringBattery = pm.isIgnoringBatteryOptimizations(packageName)
    if (ignoringBattery) {
        batteryStatusView.text = "已豁免（保活就绪）"
        batteryStatusView.setTextColor(Palette.OK_TEXT)
        setDotColor(batteryDotView, Palette.OK_DOT)
    } else {
        batteryStatusView.text = "未豁免（建议开启）"
        batteryStatusView.setTextColor(Palette.WARN_TEXT)
        setDotColor(batteryDotView, Palette.WARN_DOT)
    }

    pairingSummaryView.text = RelayProfileCardUiSpec.formatOverviewPairingSummary(configStore.loadBundle())
    refreshPairingSelfCheckNotifHint()

    refreshNotificationWhitelistSection()
    refreshLowRiskWhitelistSection()
    refreshAuditSection()
}

internal fun MainActivity.refreshLowRiskWhitelistSection() {
    val whitelist = lowRiskWhitelistStore.getWhitelist()
    lowRiskWhitelistSummaryView.text =
        "白名单应用内触发 Tier 2 敏感词（如发送/删除）免弹窗放行并记审计日志（当前 ${whitelist.size} 项）；微信/短信/邮件保留弹窗；付款/银行/钱包/密码/验证码/账号安全与黑名单永远硬拒绝。点按名单右侧「移除」可直接移出。"

    val renderSeq = ++lowRiskWhitelistRenderSeq
    lowRiskWhitelistListContainer.removeAllViews()
    if (whitelist.isEmpty()) {
        lowRiskWhitelistListContainer.addView(
            TextView(this).apply {
                text = "（低风险白名单为空，所有敏感词动作均需弹窗确认）"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(dp(2), dp(8), dp(2), dp(8))
            },
        )
        return
    }

    val items = LowRiskAppPickerPolicy.buildWhitelistItems(whitelist)
    val placeholderIcon = createAppIconPlaceholderDrawable()
    val iconViews = HashMap<String, ImageView>(items.size)
    val labelViews = HashMap<String, TextView>(items.size)

    items.forEachIndexed { index, item ->
        if (index > 0) {
            lowRiskWhitelistListContainer.addView(
                View(this).apply {
                    setBackgroundColor(Palette.BORDER_HAIRLINE)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        dp(1),
                    )
                },
            )
        }
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(2), dp(8), dp(2), dp(8))
        }
        val iconView = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            setImageDrawable(placeholderIcon)
            layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply {
                marginEnd = dp(8)
            }
        }
        val textCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        val titleView = TextView(this).apply {
            text = item.displayLabel
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        val pkgView = TextView(this).apply {
            text = item.packageName
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
            typeface = Typeface.MONOSPACE
            setTextColor(Palette.TEXT_MUTED)
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
            setPadding(0, dp(1), 0, 0)
        }
        textCol.addView(titleView)
        textCol.addView(pkgView)

        val removePill = TextView(this).apply {
            text = "移除"
            gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.ERR_TEXT)
            background = createPillDrawable(Palette.ERR_BG, Palette.ERR_BORDER, 8)
            setPadding(dp(10), dp(5), dp(10), dp(5))
            isClickable = true
            isFocusable = true
            setOnClickListener {
                onRemoveSingleLowRiskWhitelistItem(item.packageName, titleView.text.toString())
            }
        }

        row.addView(iconView)
        row.addView(textCol)
        row.addView(removePill)
        lowRiskWhitelistListContainer.addView(row)

        iconViews[item.packageName] = iconView
        labelViews[item.packageName] = titleView
    }

    // Async resolve installed app icons & labels without blocking UI thread
    uiScope.launch {
        val resolvedMeta = withContext(Dispatchers.IO) {
            items.associate { item ->
                val label = resolveInstalledAppLabel(packageManager, item.packageName)
                val icon = runCatching { packageManager.getApplicationIcon(item.packageName) }.getOrNull()
                item.packageName to Pair(label, icon)
            }
        }
        if (lowRiskWhitelistRenderSeq != renderSeq) return@launch
        for ((pkg, meta) in resolvedMeta) {
            val (installedLabel, icon) = meta
            if (!installedLabel.isNullOrBlank()) {
                labelViews[pkg]?.text = LowRiskAppPickerPolicy.buildDisplayLabel(pkg, installedLabel)
            }
            if (icon != null) {
                iconViews[pkg]?.setImageDrawable(icon)
            }
        }
    }
}

internal fun MainActivity.refreshNotificationWhitelistSection() {
    val whitelist = notificationWhitelistStore.getWhitelist()
    notificationWhitelistSummaryView.text =
        "仅监听白名单包名通知（当前 ${whitelist.size} 项）；非白名单直接丢弃不记录不上传；银行/钱包/支付/密码管理器等黑名单包永久拒绝。"
    notificationWhitelistListView.text = if (whitelist.isEmpty()) {
        "（白名单为空，当前不会采集任何通知）"
    } else {
        whitelist.joinToString("\n") { pkg ->
            when {
                pkg.equals(NotificationFilterPolicy.GEMINI_PACKAGE_NAME, ignoreCase = true) ->
                    "• $pkg  (Gemini / Google 默认)"
                pkg.equals(NotificationFilterPolicy.DOUBAO_PACKAGE_NAME, ignoreCase = true) ->
                    "• $pkg  (豆包默认)"
                else -> "• $pkg"
            }
        }
    }
}

internal fun MainActivity.refreshAuditSection() {
    val entries = auditStore.recent(limit = 20)
    val integrity = auditStore.verifyIntegrity()
    if (integrity.valid) {
        auditSummaryView.text = "哈希链完整 · 共 ${integrity.checkedCount} 条记录（展示最近 ${entries.size} 条）"
        auditSummaryView.background = createPillDrawable(Palette.OK_BG, Palette.OK_BORDER, 10)
        auditSummaryView.setTextColor(Palette.OK_TEXT)
    } else {
        auditSummaryView.text = "哈希链异常 · ${integrity.reason}"
        auditSummaryView.background = createPillDrawable(Palette.ERR_BG, Palette.ERR_BORDER, 10)
        auditSummaryView.setTextColor(Palette.ERR_TEXT)
    }

    auditListContainer.removeAllViews()
    if (entries.isEmpty()) {
        auditListContainer.addView(
            TextView(this).apply {
                text = "暂无审计记录。切换停用开关、导入配对或执行远端任务后将自动写入哈希链。"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(dp(2), dp(6), dp(2), dp(6))
            },
        )
        return
    }

    val formatter = SimpleDateFormat("MM-dd HH:mm:ss", Locale.CHINA)
    entries.forEach { entry ->
        auditListContainer.addView(buildAuditRow(entry, formatter))
    }
}

internal fun MainActivity.buildAuditRow(entry: AuditEntry, formatter: SimpleDateFormat): View {
    val ts = formatter.format(Date(entry.timestampSec * 1000L))
    val hashPrefix = entry.entryHash.take(8)
    val isOk = entry.resultCode == ErrorCodes.OK

    val rowCard = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        val p = dp(10)
        setPadding(p, p, p, p)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            bottomMargin = dp(8)
        }
    }

    val topRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    val actionView = TextView(this).apply {
        text = entry.action
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    val resultBadge = TextView(this).apply {
        text = entry.resultCode
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
        setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        setPadding(dp(7), dp(2), dp(7), dp(2))
        if (isOk) {
            background = createPillDrawable(Palette.OK_BG, Palette.OK_BORDER, 6)
            setTextColor(Palette.OK_TEXT)
        } else {
            background = createPillDrawable(Palette.ERR_BG, Palette.ERR_BORDER, 6)
            setTextColor(Palette.ERR_TEXT)
        }
    }
    topRow.addView(actionView)
    topRow.addView(resultBadge)

    val summaryView = TextView(this).apply {
        text = entry.summary
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTextColor(Palette.TEXT_BODY)
        setPadding(0, dp(5), 0, dp(5))
    }

    val metaView = TextView(this).apply {
        text = "$ts · 脱敏 ${entry.redactedCount} · #$hashPrefix"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
        typeface = Typeface.MONOSPACE
        setTextColor(Palette.TEXT_MUTED)
    }

    rowCard.addView(topRow)
    rowCard.addView(summaryView)
    rowCard.addView(metaView)
    return rowCard
}

internal fun MainActivity.isAccessibilityServiceEnabled(): Boolean {
    val enabledServices = Settings.Secure.getString(
        contentResolver,
        Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
    ) ?: return false
    val expected = ComponentName(this, MuseAccessibilityService::class.java).flattenToString()
    val expectedShort = ComponentName(this, MuseAccessibilityService::class.java).flattenToShortString()
    return enabledServices.split(':').any {
        it.equals(expected, ignoreCase = true) || it.equals(expectedShort, ignoreCase = true)
    }
}
