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

internal fun MainActivity.buildConsoleView(): View {
    val shell = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(Palette.BG_CANVAS)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.MATCH_PARENT,
        )
    }

    // 顶部固定导航与品牌栏
    val topChrome = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setBackgroundColor(Palette.BG_CANVAS)
        setPadding(dp(16), dp(12), dp(16), dp(10))
    }

    topChrome.addView(buildBrandHeader())
    topChrome.addView(buildHandoffCard())
    topChrome.addView(buildSegmentedBar())

    val divider = View(this).apply {
        setBackgroundColor(Palette.BORDER_HAIRLINE)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(1),
        )
    }

    contentScroll = ScrollView(this).apply {
        setBackgroundColor(Palette.BG_CANVAS)
        isFillViewport = true
        isVerticalScrollBarEnabled = false
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            0,
            1f,
        )
    }

    val pageHost = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(14), dp(16), dp(28))
    }

    val overviewTab = buildOverviewTab().also { tabContainers[ConsoleTab.OVERVIEW] = it }
    val permissionsTab = buildPermissionsTab().also { tabContainers[ConsoleTab.PERMISSIONS] = it }
    val pairingTab = buildPairingTab().also { tabContainers[ConsoleTab.PAIRING] = it }
    val auditTab = buildAuditTab().also { tabContainers[ConsoleTab.AUDIT] = it }

    pageHost.addView(overviewTab)
    pageHost.addView(permissionsTab)
    pageHost.addView(pairingTab)
    pageHost.addView(auditTab)

    contentScroll.addView(pageHost)

    shell.addView(topChrome)
    shell.addView(divider)
    shell.addView(contentScroll)

    ViewCompat.setOnApplyWindowInsetsListener(shell) { view, insets ->
        val sysBars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
        view.setPadding(sysBars.left, sysBars.top, sysBars.right, sysBars.bottom)
        insets
    }

    selectTab(ConsoleTab.OVERVIEW)
    return shell
}

internal fun MainActivity.buildBrandHeader(): View {
    val header = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, 0, 0, dp(12))
    }

    val topRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }

    val logo = ImageView(this).apply {
        setImageResource(R.drawable.ic_wishghost_logo)
        contentDescription = "WishGhost"
        layoutParams = LinearLayout.LayoutParams(dp(40), dp(40)).apply {
            marginEnd = dp(10)
        }
    }

    val titleRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }

    val titleView = TextView(this).apply {
        text = "WishGhost"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
        letterSpacing = -0.02f
        maxLines = 1
        isSingleLine = true
    }

    val versionName = runCatching {
        packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()
    }.getOrDefault("")
    val versionBadge = TextView(this).apply {
        text = if (versionName.isNotBlank()) "v$versionName" else "控制台"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.BRAND_DARK)
        maxLines = 1
        isSingleLine = true
        background = createPillDrawable(Palette.BRAND_SOFT, Palette.BRAND_BORDER, 8)
        setPadding(dp(6), dp(2), dp(6), dp(2))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            marginStart = dp(8)
        }
    }

    titleRow.addView(titleView)
    titleRow.addView(versionBadge)

    headerStatusPill = TextView(this).apply {
        text = "检查中"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTypeface(null, Typeface.BOLD)
        maxLines = 1
        isSingleLine = true
        setPadding(dp(10), dp(5), dp(10), dp(5))
        background = createPillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 20)
        setTextColor(Palette.NEUTRAL_TEXT)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            marginStart = dp(8)
        }
        setOnClickListener { selectTab(ConsoleTab.OVERVIEW) }
    }

    topRow.addView(logo)
    topRow.addView(titleRow)
    topRow.addView(headerStatusPill)

    val subtitleView = TextView(this).apply {
        text = "零入站监听 · E2EE 双向验签 · 本地隐私硬拦截"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, dp(6), 0, 0)
    }

    header.addView(topRow)
    header.addView(subtitleView)
    return header
}

internal fun MainActivity.buildHandoffCard(): View {
    handoffCardView = createCard("需要您在主屏亲自填写密码/验证码", accentStroke = Palette.WARN_DOT).apply {
        visibility = View.GONE
        background = GradientDrawable().apply {
            setColor(Palette.WARN_BG)
            cornerRadius = dp(14).toFloat()
            setStroke(dp(1), Palette.WARN_DOT)
        }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            bottomMargin = dp(10)
        }
    }
    handoffInfoView = createInfoLine().apply {
        setTextColor(Palette.WARN_TEXT)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
    }
    handoffResumeBtn = createPrimaryButton("已填好，继续", fillColor = Palette.OK_TEXT) {
        onHandoffResumeClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(10)
        }
    }
    handoffCardView.addView(handoffInfoView)
    handoffCardView.addView(handoffResumeBtn)
    return handoffCardView
}

internal fun MainActivity.buildSegmentedBar(): View {
    val bar = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        background = GradientDrawable().apply {
            setColor(Palette.BG_SEGMENT)
            cornerRadius = dp(12).toFloat()
        }
        val pad = dp(4)
        setPadding(pad, pad, pad, pad)
    }

    val tabs = listOf(
        ConsoleTab.OVERVIEW to "总览",
        ConsoleTab.PERMISSIONS to "权限",
        ConsoleTab.PAIRING to "密钥配对",
        ConsoleTab.AUDIT to "审计日志",
    )

    tabs.forEach { (tab, label) ->
        val btn = TextView(this).apply {
            text = label
            gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setPadding(dp(2), dp(8), dp(2), dp(8))
            maxLines = 2
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { selectTab(tab) }
        }
        tabButtons[tab] = btn
        bar.addView(btn)
    }

    return bar
}

internal fun MainActivity.selectTab(tab: ConsoleTab) {
    currentTab = tab
    tabContainers.forEach { (key, view) ->
        view.visibility = if (key == tab) View.VISIBLE else View.GONE
    }
    tabButtons.forEach { (key, btn) ->
        val selected = key == tab
        btn.setTextColor(if (selected) Palette.BRAND_DARK else Palette.TEXT_MUTED)
        btn.setTypeface(null, if (selected) Typeface.BOLD else Typeface.NORMAL)
        btn.background = if (selected) {
            GradientDrawable().apply {
                setColor(Palette.BG_SURFACE)
                cornerRadius = dp(9).toFloat()
            }
        } else {
            null
        }
        btn.elevation = if (selected) dp(1).toFloat() else 0f
    }
    if (isContentScrollInitialized()) {
        contentScroll.post { contentScroll.scrollTo(0, 0) }
    }
}

internal fun MainActivity.buildOverviewTab(): LinearLayout {
    val container = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
    }

    // 1. 实时连接与运行总览卡
    val heroCard = createCard("运行状态与信道总览")

    val heroBadgesRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, 0, 0, dp(8))
    }

    connectionPillContainer = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 20)
        setPadding(dp(10), dp(5), dp(12), dp(5))
    }
    connectionDotView = View(this).apply {
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Palette.TEXT_MUTED)
        }
        layoutParams = LinearLayout.LayoutParams(dp(8), dp(8)).apply {
            marginEnd = dp(6)
        }
    }
    connectionStatusView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
    }
    connectionPillContainer.addView(connectionDotView)
    connectionPillContainer.addView(connectionStatusView)

    followModeStatusView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTypeface(null, Typeface.BOLD)
        setPadding(dp(10), dp(5), dp(10), dp(5))
        background = createPillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 20)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            marginStart = dp(8)
        }
    }

    val connectionPillSlot = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    connectionPillSlot.addView(connectionPillContainer)

    heroBadgesRow.addView(connectionPillSlot)
    heroBadgesRow.addView(followModeStatusView)

    connectionDetailView = createInfoLine().apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        setTextColor(Palette.TEXT_BODY)
    }
    lastMuseSeenView = createInfoLine().apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
    }

    pairingSummaryView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_BODY)
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(8)
        }
        setOnClickListener { selectTab(ConsoleTab.PAIRING) }
    }

    heroCard.addView(heroBadgesRow)
    heroCard.addView(connectionDetailView)
    heroCard.addView(lastMuseSeenView)
    heroCard.addView(pairingSummaryView)

    val quickPairingRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(2)
        }
    }
    val quickOfferQrBtn = createPrimaryButton("本机公钥二维码") {
        openPhoneQrOfferPage()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            topMargin = dp(8)
            marginEnd = dp(8)
        }
    }
    val quickScanQrBtn = createSecondaryButton("扫大脑回程码") {
        openQrScanPage()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            topMargin = dp(8)
        }
    }
    quickPairingRow.addView(quickOfferQrBtn)
    quickPairingRow.addView(quickScanQrBtn)
    heroCard.addView(quickPairingRow)
    container.addView(heroCard)

    // 2. 2x2 系统能力就绪矩阵（点击直达对应授权页）
    val matrixCard = createCard("系统能力与权限就绪")
    val row1 = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            bottomMargin = dp(8)
        }
    }
    val row2 = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
    }

    val a11yTile = createStatusTile("无障碍服务") { openAccessibilitySettings() }
    accessibilityDotView = a11yTile.dotView
    accessibilityStatusView = a11yTile.statusView

    val notifTile = createStatusTile("通知监听") { openNotificationListenerSettings() }
    notificationListenerDotView = notifTile.dotView
    notificationListenerStatusView = notifTile.statusView

    val shizukuTile = createStatusTile("Shizuku 桥接") { onShizukuAuthClicked() }
    shizukuDotView = shizukuTile.dotView
    shizukuStatusView = shizukuTile.statusView

    val batteryTile = createStatusTile("电池保活") { requestBatteryOptimizationExemption() }
    batteryDotView = batteryTile.dotView
    batteryStatusView = batteryTile.statusView

    val dhizukuTile = createStatusTile("Dhizuku 增强（可选）") { selectTab(ConsoleTab.PERMISSIONS) }
    dhizukuOverviewDotView = dhizukuTile.dotView
    dhizukuOverviewStatusView = dhizukuTile.statusView
    (dhizukuTile.rootView.layoutParams as LinearLayout.LayoutParams).apply {
        width = LinearLayout.LayoutParams.MATCH_PARENT
        weight = 0f
        topMargin = dp(8)
    }

    (a11yTile.rootView.layoutParams as LinearLayout.LayoutParams).marginEnd = dp(8)
    (shizukuTile.rootView.layoutParams as LinearLayout.LayoutParams).marginEnd = dp(8)
    row1.addView(a11yTile.rootView)
    row1.addView(notifTile.rootView)
    row2.addView(shizukuTile.rootView)
    row2.addView(batteryTile.rootView)

    shizukuErrorView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        background = createPillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 10)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(10)
        }
        visibility = View.GONE
    }

    val quickActionsRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(12)
        }
    }
    val quickStartBtn = createPrimaryButton("启动 / 刷新常驻服务") {
        startForegroundServiceSafely()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.1f).apply {
            marginEnd = dp(8)
        }
    }
    val managePermsBtn = createSecondaryButton("权限与白名单 ›") {
        selectTab(ConsoleTab.PERMISSIONS)
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.9f)
    }
    quickActionsRow.addView(quickStartBtn)
    quickActionsRow.addView(managePermsBtn)

    matrixCard.addView(row1)
    matrixCard.addView(row2)
    matrixCard.addView(dhizukuTile.rootView)
    matrixCard.addView(shizukuErrorView)
    matrixCard.addView(quickActionsRow)
    container.addView(matrixCard)

    // 3. 应急控制与安全护栏开关卡
    val controlCard = createCard("应急控制与安全护栏")

    pauseRowContainer = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            bottomMargin = dp(10)
        }
    }
    val pauseTextCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(10)
        }
    }
    pauseTextCol.addView(
        TextView(this).apply {
            text = "一键停用开关"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.ERR_TEXT)
        },
    )
    pauseTextCol.addView(
        TextView(this).apply {
            text = "开启后立即断开连接并拒绝一切远端任务"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(2), 0, 0)
        },
    )
    pauseSwitch = createStyledSwitch(Palette.ERR_DOT).apply {
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressPauseListener) return@setOnCheckedChangeListener
            onPauseToggled(isChecked)
        }
    }
    pauseRowContainer.addView(pauseTextCol)
    pauseRowContainer.addView(pauseSwitch)

    val confirmRowContainer = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }
    val confirmTextCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(10)
        }
    }
    confirmTextCol.addView(
        TextView(this).apply {
            text = "敏感词本地确认弹窗"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
        },
    )
    confirmTextCol.addView(
        TextView(this).apply {
            text = "默认开启，仅本机手动可关，远端不可关闭"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(2), 0, 0)
        },
    )
    sensitiveConfirmSwitch = createStyledSwitch(Palette.BRAND).apply {
        isChecked = true
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressSensitiveConfirmListener) return@setOnCheckedChangeListener
            onSensitiveConfirmToggled(isChecked)
        }
    }
    confirmRowContainer.addView(confirmTextCol)
    confirmRowContainer.addView(sensitiveConfirmSwitch)

    sensitiveConfirmStatsView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(dp(2), dp(8), dp(2), 0)
    }

    controlCard.addView(pauseRowContainer)
    controlCard.addView(confirmRowContainer)
    controlCard.addView(sensitiveConfirmStatsView)
    container.addView(controlCard)

    return container
}
