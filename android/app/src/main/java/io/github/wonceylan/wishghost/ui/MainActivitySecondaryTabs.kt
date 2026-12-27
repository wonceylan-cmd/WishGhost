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

internal fun MainActivity.buildPermissionsTab(): LinearLayout {
    val container = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
    }

    // 1. 系统权限与常驻服务
    val systemCard = createCard("系统权限与服务调度")
    systemCard.addView(
        createSecondaryButton("打开无障碍服务设置") {
            openAccessibilitySettings()
        },
    )
    notificationAccessBtn = createSecondaryButton("通知访问权限设置") {
        openNotificationListenerSettings()
    }
    shizukuAuthBtn = createSecondaryButton("申请 Shizuku 授权 / 刷新状态") {
        onShizukuAuthClicked()
    }
    val shizukuBindTestBtn = createSecondaryButton("测试绑定 Shizuku UserService（骨架）") {
        onShizukuBindTestClicked()
    }
    val batteryBtn = createSecondaryButton("申请电池优化豁免") {
        requestBatteryOptimizationExemption()
    }
    val serviceBtn = createPrimaryButton("启动 / 刷新常驻连接服务") {
        startForegroundServiceSafely()
    }

    systemCard.addView(notificationAccessBtn)
    systemCard.addView(shizukuAuthBtn)
    systemCard.addView(shizukuBindTestBtn)
    systemCard.addView(batteryBtn)
    systemCard.addView(serviceBtn)
    container.addView(systemCard)

    // 1.5 Dhizuku 增强通道与防卸载开关
    val dhizukuCard = createCard("Dhizuku 增强通道（Device Owner）")
    val dhizukuStatusRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }
    dhizukuPermDotView = View(this).apply {
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Palette.TEXT_MUTED)
        }
        layoutParams = LinearLayout.LayoutParams(dp(8), dp(8)).apply {
            marginEnd = dp(8)
        }
    }
    dhizukuPermStatusView = TextView(this).apply {
        text = "Dhizuku 状态：检测中..."
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    dhizukuStatusRow.addView(dhizukuPermDotView)
    dhizukuStatusRow.addView(dhizukuPermStatusView)

    dhizukuPermHintView = createInfoLine().apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(dp(2), dp(8), dp(2), dp(2))
    }

    dhizukuAuthBtn = createSecondaryButton("申请 Dhizuku 授权 / 刷新状态") {
        onDhizukuAuthClicked()
    }

    val uninstallProtectRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(10)
        }
    }
    val uninstallProtectCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(10)
        }
    }
    uninstallProtectCol.addView(
        TextView(this).apply {
            text = "禁止卸载自身（防误删保护）"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
        },
    )
    uninstallProtectCol.addView(
        TextView(this).apply {
            text = "Dhizuku 已授权时通过 DevicePolicyManager 阻止卸载本应用；如需卸载请先关闭"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(2), 0, 0)
        },
    )
    uninstallProtectSwitch = createStyledSwitch(Palette.BRAND).apply {
        isChecked = configStore.isUninstallProtectionEnabled()
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressUninstallProtectListener) return@setOnCheckedChangeListener
            onUninstallProtectToggled(isChecked)
        }
    }
    uninstallProtectRow.addView(uninstallProtectCol)
    uninstallProtectRow.addView(uninstallProtectSwitch)

    dhizukuCard.addView(dhizukuStatusRow)
    dhizukuCard.addView(dhizukuPermHintView)
    dhizukuCard.addView(dhizukuAuthBtn)
    dhizukuCard.addView(uninstallProtectRow)
    container.addView(dhizukuCard)

    // 1.7 应用安装/卸载/清缓存本地手动开关（默认关闭；与危险权限五开关完全独立，开启后仍须逐次经主屏确认档）
    val appPkgOpsCard = createCard("应用安装 / 卸载 / 清缓存（本地手动开关）")
    val appPkgOpsRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }
    val appPkgOpsCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(10)
        }
    }
    appPkgOpsCol.addView(
        TextView(this).apply {
            text = "允许远程发起应用安装/卸载/清缓存"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
        },
    )
    appPkgOpsCol.addView(
        TextView(this).apply {
            text = "默认关闭，仅限本人在手机手动开启。开启后 app.install（仅白名单本地 APK）/ app.uninstall / app.clear_cache 仍须逐次通过主屏确认弹窗；系统、自身、受保护应用与远程 APK 字节直装永不放宽。"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(2), 0, 0)
        },
    )
    appPackageOpsSwitch = createStyledSwitch(Palette.BRAND).apply {
        isChecked = configStore.isAppPackageOpsEnabled()
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressAppPackageOpsListener) return@setOnCheckedChangeListener
            onAppPackageOpsToggled(isChecked)
        }
    }
    appPkgOpsRow.addView(appPkgOpsCol)
    appPkgOpsRow.addView(appPackageOpsSwitch)
    appPkgOpsCard.addView(appPkgOpsRow)
    container.addView(appPkgOpsCard)

    // 1.75 第四批高风险能力独立本地手动开关（6 类独立默认关 + device.wipe 本地预武装）
    container.addView(buildHighRiskSwitchesCard())

    // 1.8 危险权限手动开关（默认全关，拨开即生效）
    container.addView(buildDangerousPermissionSwitchesCard())

    // 1.9 围观镜像开关（默认关，仅限本地拨动，仅镜像虚拟副屏，默认 30 分钟自动关）
    container.addView(buildMirrorSwitchCard())

    // 2. 通知监听白名单
    val notifWhitelistCard = createCard("通知监听白名单（默认含 Gemini）")
    notificationWhitelistSummaryView = createInfoLine().apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTextColor(Palette.TEXT_MUTED)
    }
    notificationWhitelistListView = createMonospaceInfoLine()
    notificationWhitelistInput = createStyledInput(
        hintText = "输入应用包名（如 com.example.app）",
        singleLine = true,
    )
    val whitelistBtnRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(8), 0, 0)
    }
    val addWhitelistBtn = createPrimaryButton("添加") {
        onAddNotificationWhitelistClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(6)
        }
    }
    val removeWhitelistBtn = createSecondaryButton("移除") {
        onRemoveNotificationWhitelistClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(6)
        }
    }
    val resetWhitelistBtn = createSecondaryButton("恢复默认") {
        onResetNotificationWhitelistClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    whitelistBtnRow.addView(addWhitelistBtn)
    whitelistBtnRow.addView(removeWhitelistBtn)
    whitelistBtnRow.addView(resetWhitelistBtn)

    notifWhitelistCard.addView(notificationWhitelistSummaryView)
    notifWhitelistCard.addView(notificationWhitelistListView)
    notifWhitelistCard.addView(notificationWhitelistInput)
    notifWhitelistCard.addView(whitelistBtnRow)
    container.addView(notifWhitelistCard)

    // 3. 敏感确认低风险白名单
    val lowRiskCard = createCard("低风险免弹窗白名单（默认含 Gemini/计算器/便签）")
    lowRiskWhitelistSummaryView = createInfoLine().apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTextColor(Palette.TEXT_MUTED)
    }
    lowRiskWhitelistListContainer = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
        setPadding(dp(10), dp(4), dp(10), dp(4))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(6)
            bottomMargin = dp(4)
        }
    }
    val lowRiskBtnRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(6), 0, 0)
    }
    val addLowRiskBtn = createPrimaryButton("添加应用") {
        onAddLowRiskWhitelistClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.15f).apply {
            marginEnd = dp(6)
        }
    }
    val removeLowRiskBtn = createSecondaryButton("点选移除") {
        onRemoveLowRiskWhitelistClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.95f).apply {
            marginEnd = dp(6)
        }
    }
    val resetLowRiskBtn = createSecondaryButton("恢复默认") {
        onResetLowRiskWhitelistClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.9f)
    }
    lowRiskBtnRow.addView(addLowRiskBtn)
    lowRiskBtnRow.addView(removeLowRiskBtn)
    lowRiskBtnRow.addView(resetLowRiskBtn)

    val lowRiskManualFallbackLink = TextView(this).apply {
        text = "高级：手动输入包名 ›"
        gravity = Gravity.END
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.BRAND)
        setPadding(dp(4), dp(8), dp(4), dp(2))
        isClickable = true
        isFocusable = true
        setOnClickListener {
            showManualLowRiskPackageDialog(allowRemove = true)
        }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )
    }
    val clearSessionsBtn = createDangerOutlineButton("清除当前全部会话级免弹授权") {
        onClearSensitiveSessionsClicked()
    }

    lowRiskCard.addView(lowRiskWhitelistSummaryView)
    lowRiskCard.addView(lowRiskWhitelistListContainer)
    lowRiskCard.addView(lowRiskBtnRow)
    lowRiskCard.addView(lowRiskManualFallbackLink)
    lowRiskCard.addView(clearSessionsBtn)
    container.addView(lowRiskCard)

    return container
}

internal fun MainActivity.buildPairingTab(): LinearLayout {
    val container = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
    }

    // 0. 中继配置卡片（双档切换 + 自动故障切换开关 + 单档扫码添加备用引导）
    container.addView(buildRelayProfileCard())

    // 1. 扫码配对主入口与自动自检卡片（推荐：WG1P 一发 + WG1R 一扫 + 双端指纹人工确认）
    val qrCard = createCard("一键扫码配对（推荐 · 密文回程 + 指纹确认）")
    qrCard.addView(
        TextView(this).apply {
            text = "1. 先展示手机公钥二维码（WG1P）给大脑端识别；\n" +
                "2. 再扫描大脑端生成的密文回程码（WG1R）并人工核对 12 位大脑指纹；\n" +
                "3. 相机权限仅在扫码页按需申请，绝不常驻或后台开启。"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(Palette.TEXT_BODY)
            setPadding(0, 0, 0, dp(6))
        },
    )

    val qrEntryRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    val showOfferQrBtn = createPrimaryButton("1. 展示手机二维码") {
        openPhoneQrOfferPage()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            topMargin = dp(8)
            marginEnd = dp(8)
        }
    }
    val scanReturnQrBtn = createPrimaryButton("2. 扫描大脑回程码", fillColor = Palette.OK_TEXT) {
        openQrScanPage()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            topMargin = dp(8)
        }
    }
    qrEntryRow.addView(showOfferQrBtn)
    qrEntryRow.addView(scanReturnQrBtn)
    qrCard.addView(qrEntryRow)

    qrSelfCheckContainer = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        val p = dp(12)
        setPadding(p, p, p, p)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(12)
        }
    }
    qrSelfCheckTitleView = TextView(this).apply {
        text = "配对自检：配对完成后自动校验「中继连通 + 签名验通」"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
    }
    qrSelfCheckDetailView = TextView(this).apply {
        text = "点击下方「自检中继与签名」可随时复测当前已导入配对。"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, dp(4), 0, 0)
    }
    qrSelfCheckNotifBtn = createSecondaryButton("开启通知权限（推荐保活）") {
        requestNotificationPermissionForPairing()
    }.apply {
        visibility = View.GONE
    }
    qrSelfCheckContainer.addView(qrSelfCheckTitleView)
    qrSelfCheckContainer.addView(qrSelfCheckDetailView)
    qrSelfCheckContainer.addView(qrSelfCheckNotifBtn)
    qrCard.addView(qrSelfCheckContainer)

    val selfCheckBtnRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    val runSelfCheckBtn = createSecondaryButton("自检中继与签名") {
        runPairingSelfCheck(trigger = "manual")
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            topMargin = dp(8)
            marginEnd = dp(8)
        }
    }
    val copyDiagBtn = createSecondaryButton("复制脱敏诊断") {
        copyPairingDiagnosticsFromMain()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            topMargin = dp(8)
        }
    }
    selfCheckBtnRow.addView(runSelfCheckBtn)
    selfCheckBtnRow.addView(copyDiagBtn)
    qrCard.addView(selfCheckBtnRow)
    container.addView(qrCard)

    // 1. 本机公钥卡片
    val keyCard = createCard("本机公钥（Android Keystore）")
    phoneKeyStorageView = createInfoLine().apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTextColor(Palette.BRAND_DARK)
        setTypeface(null, Typeface.BOLD)
    }
    phoneSignPubKeyView = createMonospaceInfoLine()
    phoneEcdhPubKeyView = createMonospaceInfoLine()

    val copyJsonBtn = createPrimaryButton("复制配对公钥 JSON（SPKI Base64）") {
        copyPhoneKeysJsonToClipboard()
    }
    val pemRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(8), 0, 0)
    }
    val copySignPemBtn = createSecondaryButton("复制签名 PEM") {
        copyTextToClipboard("phone_sign_pubkey_pem", cachedSignPubPem, "已复制手机签名公钥 (PEM)")
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    val copyEcdhPemBtn = createSecondaryButton("复制协商 PEM") {
        copyTextToClipboard("phone_ecdh_pubkey_pem", cachedEcdhPubPem, "已复制手机协商公钥 (PEM)")
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    pemRow.addView(copySignPemBtn)
    pemRow.addView(copyEcdhPemBtn)

    keyCard.addView(phoneKeyStorageView)
    keyCard.addView(phoneSignPubKeyView)
    keyCard.addView(phoneEcdhPubKeyView)
    keyCard.addView(copyJsonBtn)
    keyCard.addView(pemRow)
    container.addView(keyCard)

    // 2. 配对配置导入卡片（旧 JSON 兜底入口，保持完全兼容）
    val pairingCard = createCard("旧 JSON 手动导入（兜底入口 · 保存后自动连接）")
    pairingJsonInput = createStyledInput(
        hintText = """粘贴配对 JSON（支持可选 brain_ecdh_pubkey、sender_id/brain_id、tls_ca_pem）：
{"relay_url":"wss://relay.example.com:8443/v1/ws","device_id":"YOUR_DEVICE_ID","device_token":"<token>","brain_sign_pubkey":"<P256_SPKI_B64>"}""",
        singleLine = false,
    ).apply {
        minLines = 5
        maxLines = 9
        gravity = Gravity.TOP or Gravity.START
        typeface = Typeface.MONOSPACE
    }
    pairingFeedbackView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTextColor(Palette.TEXT_BODY)
        setPadding(dp(2), dp(8), dp(2), dp(8))
    }
    val pairingBtnRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    val importBtn = createPrimaryButton("校验保存并连接") {
        importPairingConfig()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    val clearBtn = createDangerOutlineButton("清除配对并断开") {
        clearPairingConfig()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    pairingBtnRow.addView(importBtn)
    pairingBtnRow.addView(clearBtn)

    pairingCard.addView(pairingJsonInput)
    pairingCard.addView(pairingFeedbackView)
    pairingCard.addView(pairingBtnRow)
    container.addView(pairingCard)

    return container
}

internal fun MainActivity.buildAuditTab(): LinearLayout {
    val container = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
    }

    // 隐私审计报告入口卡片
    val privacyAuditCard = createCard(PrivacyAuditReportUiSpec.ENTRY_CARD_TITLE)
    privacyAuditCard.addView(
        TextView(this).apply {
            text = PrivacyAuditReportUiSpec.ENTRY_CARD_DESC
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(Palette.TEXT_BODY)
            setLineSpacing(dp(2).toFloat(), 1f)
            setPadding(0, 0, 0, dp(4))
        },
    )
    privacyAuditCard.addView(
        createPrimaryButton(PrivacyAuditReportUiSpec.ENTRY_BUTTON_LABEL) {
            openPrivacyAuditReportPage()
        },
    )
    container.addView(privacyAuditCard)

    val auditCard = createCard("本地哈希链审计日志（最近 20 条）")
    auditSummaryView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_BODY)
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
        setPadding(dp(10), dp(8), dp(10), dp(8))
    }
    val auditBtnRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(10), 0, dp(10))
    }
    val refreshAuditBtn = createSecondaryButton("刷新") {
        refreshAuditSection()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.75f).apply {
            marginEnd = dp(6)
        }
    }
    val verifyChainBtn = createPrimaryButton("校验链完整性") {
        verifyAuditChain()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.3f).apply {
            marginEnd = dp(6)
        }
    }
    val copyJsonlBtn = createSecondaryButton("复制 JSONL") {
        copyAuditJsonlToClipboard()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.95f)
    }
    auditBtnRow.addView(refreshAuditBtn)
    auditBtnRow.addView(verifyChainBtn)
    auditBtnRow.addView(copyJsonlBtn)

    auditListContainer = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
    }
    auditCard.addView(auditSummaryView)
    auditCard.addView(auditBtnRow)
    auditCard.addView(auditListContainer)
    container.addView(auditCard)

    return container
}
