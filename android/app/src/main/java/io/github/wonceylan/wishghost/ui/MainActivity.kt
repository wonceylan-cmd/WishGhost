package io.github.wonceylan.wishghost.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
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
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.config.PairingConfigParser
import io.github.wonceylan.wishghost.config.PairingParseResult
import io.github.wonceylan.wishghost.crypto.AndroidKeystorePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.LowRiskConfirmWhitelistPolicy
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistMutationResult
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SharedPrefsLowRiskWhitelistStore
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

/**
 * 第一阶段极简本地控制台（纯 Kotlin 视图布局，零额外 UI 库依赖）。
 * 提供：实时连接状态展示、本机 Keystore 公钥导出与复制、配对 JSON 导入并启动连接、
 * 无障碍与电池优化快捷入口、一键停用开关及最近哈希链审计日志展示。
 */
class MainActivity : ComponentActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var stateObserverJob: Job? = null

    private lateinit var configStore: EncryptedPairingConfigStore
    private lateinit var auditStore: SqliteAuditLogStore
    private lateinit var phoneKeys: AndroidKeystorePhoneKeyProvider
    private lateinit var notificationWhitelistStore: SharedPrefsNotificationWhitelistStore
    private lateinit var lowRiskWhitelistStore: SharedPrefsLowRiskWhitelistStore

    private lateinit var connectionStatusView: TextView
    private lateinit var connectionDetailView: TextView
    private lateinit var handoffCardView: LinearLayout
    private lateinit var handoffInfoView: TextView
    private lateinit var handoffResumeBtn: Button
    private lateinit var followModeStatusView: TextView
    private lateinit var lastMuseSeenView: TextView
    private lateinit var accessibilityStatusView: TextView
    private lateinit var notificationListenerStatusView: TextView
    private lateinit var shizukuStatusView: TextView
    private lateinit var shizukuErrorView: TextView
    private lateinit var batteryStatusView: TextView
    private lateinit var pairingSummaryView: TextView
    private lateinit var pauseSwitch: Switch
    private lateinit var sensitiveConfirmSwitch: Switch
    private lateinit var sensitiveConfirmStatsView: TextView
    private lateinit var notificationAccessBtn: Button
    private lateinit var shizukuAuthBtn: Button
    private lateinit var notificationWhitelistSummaryView: TextView
    private lateinit var notificationWhitelistListView: TextView
    private lateinit var notificationWhitelistInput: EditText
    private lateinit var lowRiskWhitelistSummaryView: TextView
    private lateinit var lowRiskWhitelistListView: TextView
    private lateinit var lowRiskWhitelistInput: EditText

    private lateinit var phoneKeyStorageView: TextView
    private lateinit var phoneSignPubKeyView: TextView
    private lateinit var phoneEcdhPubKeyView: TextView

    private lateinit var pairingJsonInput: EditText
    private lateinit var pairingFeedbackView: TextView
    private lateinit var auditListContainer: LinearLayout
    private lateinit var auditSummaryView: TextView

    private var cachedSignPubB64: String? = null
    private var cachedEcdhPubB64: String? = null
    private var cachedSignPubPem: String? = null
    private var cachedEcdhPubPem: String? = null

    private var suppressPauseListener = false
    private var suppressSensitiveConfirmListener = false

    private val prettyJson = Json { prettyPrint = true }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            runCatching { ExecutorForegroundService.startOrRefresh(this) }
            showToast("通知权限已授予，常驻服务已刷新")
        } else {
            showToast("未授予通知权限，无法显示常驻状态栏通知")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        configStore = EncryptedPairingConfigStore(this)
        auditStore = SqliteAuditLogStore(this)
        phoneKeys = AndroidKeystorePhoneKeyProvider(this)
        notificationWhitelistStore = SharedPrefsNotificationWhitelistStore(this)
        lowRiskWhitelistStore = SharedPrefsLowRiskWhitelistStore(this)
        ExecutorRuntimeState.hydrateFromStorage(
            paused = configStore.isPaused(),
            followSleeping = configStore.isFollowSleeping(),
            lastMuseSeenMs = configStore.getLastMuseSeenMs(),
            sensitiveConfirmEnabled = configStore.isSensitiveConfirmEnabled(),
        )
        ShizukuManager.initialize(this)

        setContentView(buildConsoleView())
        loadPhonePublicKeysAsync()
        refreshAllUi()
    }

    override fun onStart() {
        super.onStart()
        startObservingRuntimeState()
    }

    override fun onResume() {
        super.onResume()
        ExecutorRuntimeState.hydrateFromStorage(
            paused = configStore.isPaused(),
            followSleeping = configStore.isFollowSleeping(),
            lastMuseSeenMs = configStore.getLastMuseSeenMs(),
            sensitiveConfirmEnabled = configStore.isSensitiveConfirmEnabled(),
        )
        ensureConnectionServiceStartedOnOpen()
        ShizukuManager.refreshStatus(this)
        refreshAllUi()
    }

    private fun ensureConnectionServiceStartedOnOpen() {
        val isPaused = configStore.isPaused()
        val hasPairingConfig = runCatching { configStore.load() != null }.getOrDefault(false)
        val shouldStart = FollowModePolicy.shouldStartServiceOnAppLaunch(
            hasPairingConfig = hasPairingConfig,
            isPaused = isPaused,
            isServiceRunning = ExecutorRuntimeState.isForegroundServiceRunning.value,
            followModeState = ExecutorRuntimeState.followModeState.value,
        )
        if (!shouldStart) return

        configStore.setFollowSleeping(false)
        ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
        runCatching {
            ExecutorForegroundService.startOrRefresh(this)
        }
    }

    override fun onStop() {
        stateObserverJob?.cancel()
        stateObserverJob = null
        super.onStop()
    }

    override fun onDestroy() {
        uiScope.cancel()
        auditStore.close()
        super.onDestroy()
    }

    private fun startObservingRuntimeState() {
        stateObserverJob?.cancel()
        stateObserverJob = uiScope.launch {
            combine(
                ExecutorRuntimeState.isPaused,
                ExecutorRuntimeState.connectionState,
                ExecutorRuntimeState.connectionDetail,
                ExecutorRuntimeState.accessibilityConnected,
                ExecutorRuntimeState.notificationListenerConnected,
                ExecutorRuntimeState.followModeState,
                ExecutorRuntimeState.lastMuseSeenMs,
                ShizukuManager.state,
                ExecutorRuntimeState.activeHandoff,
            ) { values ->
                values
            }.collect {
                refreshStatusViewsOnly()
            }
        }
    }

    private fun loadPhonePublicKeysAsync() {
        uiScope.launch {
            phoneSignPubKeyView.text = "签名公钥 (ECDSA P-256)：正在读取 Android Keystore..."
            phoneEcdhPubKeyView.text = "协商公钥 (ECDH P-256)：正在读取 Android Keystore..."
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val signB64 = phoneKeys.getSignPublicKeySpkiBase64()
                    val ecdhB64 = phoneKeys.getEcdhPublicKeySpkiBase64()
                    val signPem = PublicKeyCodec.spkiBase64ToPem(signB64)
                    val ecdhPem = PublicKeyCodec.spkiBase64ToPem(ecdhB64)
                    listOf(signB64, ecdhB64, signPem, ecdhPem, phoneKeys.keyStorageSummary())
                }
            }
            result.onSuccess { list ->
                cachedSignPubB64 = list[0]
                cachedEcdhPubB64 = list[1]
                cachedSignPubPem = list[2]
                cachedEcdhPubPem = list[3]
                phoneKeyStorageView.text = "密钥托管：${list[4]}"
                val signFp = PublicKeyCodec.shortFingerprint(list[0])
                val ecdhFp = PublicKeyCodec.shortFingerprint(list[1])
                phoneSignPubKeyView.text = "签名公钥 [$signFp]：\n${list[0]}"
                phoneEcdhPubKeyView.text = "协商公钥 [$ecdhFp]：\n${list[1]}"
            }.onFailure { err ->
                phoneKeyStorageView.text = "密钥加载失败：${err.message ?: err.javaClass.simpleName}"
            }
        }
    }

    private fun buildConsoleView(): View {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#F4F6F8"))
            isFillViewport = true
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(16)
            setPadding(pad, pad, pad, dp(28))
        }

        // 标题栏
        root.addView(
            TextView(this).apply {
                text = "Muse 执行器控制台（第一阶段·只读安全基线）"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#111827"))
            },
        )
        root.addView(
            TextView(this).apply {
                text = "零入站监听 · E2EE 双向验签 · 本地黑名单与脱敏 · 写操作强制拦截"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTextColor(Color.parseColor("#4B5563"))
                setPadding(0, dp(4), 0, dp(12))
            },
        )

        // 0. 密码/验证码主屏交接提示卡片（仅在等待人工填写时展示，绝不代填或读取密码）
        handoffCardView = createCard("需要您在主屏亲自填写密码/验证码").apply {
            visibility = View.GONE
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#FFFBEB"))
                cornerRadius = dp(12).toFloat()
                setStroke(dp(2), Color.parseColor("#D97706"))
            }
        }
        handoffInfoView = createInfoLine().apply {
            setTextColor(Color.parseColor("#92400E"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
        }
        handoffResumeBtn = Button(this).apply {
            text = "已填好，继续"
            isAllCaps = false
            setTextColor(Color.WHITE)
            setTypeface(null, Typeface.BOLD)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#059669"))
                cornerRadius = dp(8).toFloat()
            }
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = dp(8)
            }
            layoutParams = lp
            setOnClickListener { onHandoffResumeClicked() }
        }
        handoffCardView.addView(handoffInfoView)
        handoffCardView.addView(handoffResumeBtn)
        root.addView(handoffCardView)

        // 1. 状态与一键停用卡片
        val statusCard = createCard("运行状态与应急控制")
        connectionStatusView = createInfoLine().apply {
            setTypeface(null, Typeface.BOLD)
        }
        connectionDetailView = createInfoLine().apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(Color.parseColor("#4B5563"))
        }
        followModeStatusView = createInfoLine().apply {
            setTypeface(null, Typeface.BOLD)
        }
        lastMuseSeenView = createInfoLine().apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(Color.parseColor("#4B5563"))
        }
        accessibilityStatusView = createInfoLine()
        notificationListenerStatusView = createInfoLine().apply {
            setTypeface(null, Typeface.BOLD)
            setOnClickListener { openNotificationListenerSettings() }
        }
        shizukuStatusView = createInfoLine().apply {
            setTypeface(null, Typeface.BOLD)
        }
        shizukuErrorView = createInfoLine().apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        }
        batteryStatusView = createInfoLine()
        pairingSummaryView = createInfoLine()

        val pauseRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(10), 0, dp(4))
        }
        val pauseLabel = TextView(this).apply {
            text = "一键停用开关（开启后立即断连且拒绝一切任务）"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#B91C1C"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        pauseSwitch = Switch(this).apply {
            setOnCheckedChangeListener { _, isChecked ->
                if (suppressPauseListener) return@setOnCheckedChangeListener
                onPauseToggled(isChecked)
            }
        }
        pauseRow.addView(pauseLabel)
        pauseRow.addView(pauseSwitch)

        val sensitiveConfirmRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, dp(2))
        }
        val sensitiveConfirmLabel = TextView(this).apply {
            text = "敏感词本地确认弹窗（默认开，仅本机手动可关，远端不可关闭）"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#B45309"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        sensitiveConfirmSwitch = Switch(this).apply {
            isChecked = true
            setOnCheckedChangeListener { _, isChecked ->
                if (suppressSensitiveConfirmListener) return@setOnCheckedChangeListener
                onSensitiveConfirmToggled(isChecked)
            }
        }
        sensitiveConfirmRow.addView(sensitiveConfirmLabel)
        sensitiveConfirmRow.addView(sensitiveConfirmSwitch)
        sensitiveConfirmStatsView = createInfoLine().apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Color.parseColor("#4B5563"))
        }

        statusCard.addView(connectionStatusView)
        statusCard.addView(connectionDetailView)
        statusCard.addView(followModeStatusView)
        statusCard.addView(lastMuseSeenView)
        statusCard.addView(accessibilityStatusView)
        statusCard.addView(notificationListenerStatusView)
        statusCard.addView(shizukuStatusView)
        statusCard.addView(shizukuErrorView)
        statusCard.addView(batteryStatusView)
        statusCard.addView(pairingSummaryView)
        statusCard.addView(pauseRow)
        statusCard.addView(sensitiveConfirmRow)
        statusCard.addView(sensitiveConfirmStatsView)
        root.addView(statusCard)

        // 2. 本机公钥卡片（Android Keystore，供配对复制）
        val keyCard = createCard("本机公钥（Android Keystore，供大脑端配对）")
        phoneKeyStorageView = createInfoLine()
        phoneSignPubKeyView = createMonospaceInfoLine()
        phoneEcdhPubKeyView = createMonospaceInfoLine()

        val copyJsonBtn = createActionButton("复制配对公钥 JSON（SPKI Base64）") {
            copyPhoneKeysJsonToClipboard()
        }
        val pemRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val copySignPemBtn = createActionButton("复制签名 PEM") {
            copyTextToClipboard("phone_sign_pubkey_pem", cachedSignPubPem, "已复制手机签名公钥 (PEM)")
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
                topMargin = dp(6)
            }
        }
        val copyEcdhPemBtn = createActionButton("复制协商 PEM") {
            copyTextToClipboard("phone_ecdh_pubkey_pem", cachedEcdhPubPem, "已复制手机协商公钥 (PEM)")
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                topMargin = dp(6)
            }
        }
        pemRow.addView(copySignPemBtn)
        pemRow.addView(copyEcdhPemBtn)

        keyCard.addView(phoneKeyStorageView)
        keyCard.addView(phoneSignPubKeyView)
        keyCard.addView(phoneEcdhPubKeyView)
        keyCard.addView(copyJsonBtn)
        keyCard.addView(pemRow)
        root.addView(keyCard)

        // 3. 系统权限与设置快捷入口卡片
        val systemCard = createCard("系统权限与常驻服务")
        val accessibilityBtn = createActionButton("打开无障碍服务设置") {
            openAccessibilitySettings()
        }
        notificationAccessBtn = createActionButton("打开通知访问权限设置（需手动授权）") {
            openNotificationListenerSettings()
        }
        shizukuAuthBtn = createActionButton("申请 Shizuku 授权 / 刷新状态") {
            onShizukuAuthClicked()
        }
        val shizukuBindTestBtn = createActionButton("测试绑定 Shizuku UserService（骨架）") {
            onShizukuBindTestClicked()
        }
        val batteryBtn = createActionButton("申请电池优化豁免") {
            requestBatteryOptimizationExemption()
        }
        val serviceBtn = createActionButton("启动 / 刷新常驻连接服务") {
            startForegroundServiceSafely()
        }
        systemCard.addView(accessibilityBtn)
        systemCard.addView(notificationAccessBtn)
        systemCard.addView(shizukuAuthBtn)
        systemCard.addView(shizukuBindTestBtn)
        systemCard.addView(batteryBtn)
        systemCard.addView(serviceBtn)
        root.addView(systemCard)

        // 3.5 通知监听白名单查看与管理卡片
        val notifWhitelistCard = createCard("通知监听白名单（默认含 Gemini）")
        notificationWhitelistSummaryView = createInfoLine().apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(Color.parseColor("#4B5563"))
        }
        notificationWhitelistListView = createMonospaceInfoLine()
        notificationWhitelistInput = EditText(this).apply {
            hint = "输入可配置白名单包名（如 com.example.app），黑名单包永久拒绝"
            setSingleLine(true)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setBackgroundColor(Color.parseColor("#F9FAFB"))
            val p = dp(10)
            setPadding(p, p, p, p)
        }
        val whitelistBtnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(6), 0, 0)
        }
        val addWhitelistBtn = createActionButton("添加包名") {
            onAddNotificationWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val removeWhitelistBtn = createActionButton("移除包名") {
            onRemoveNotificationWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val resetWhitelistBtn = createActionButton("恢复默认") {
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
        root.addView(notifWhitelistCard)

        // 3.6 敏感词确认低风险应用白名单与会话授权管理卡片
        val lowRiskCard = createCard("敏感确认低风险白名单（免弹窗，默认含 Gemini/计算器/便签）")
        lowRiskWhitelistSummaryView = createInfoLine().apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(Color.parseColor("#4B5563"))
        }
        lowRiskWhitelistListView = createMonospaceInfoLine()
        lowRiskWhitelistInput = EditText(this).apply {
            hint = "输入低风险应用包名（如 com.example.notes），黑名单与硬拒绝永不豁免"
            setSingleLine(true)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setBackgroundColor(Color.parseColor("#F9FAFB"))
            val p = dp(10)
            setPadding(p, p, p, p)
        }
        val lowRiskBtnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(6), 0, 0)
        }
        val addLowRiskBtn = createActionButton("添加包名") {
            onAddLowRiskWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val removeLowRiskBtn = createActionButton("移除包名") {
            onRemoveLowRiskWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val resetLowRiskBtn = createActionButton("恢复默认") {
            onResetLowRiskWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        lowRiskBtnRow.addView(addLowRiskBtn)
        lowRiskBtnRow.addView(removeLowRiskBtn)
        lowRiskBtnRow.addView(resetLowRiskBtn)
        val clearSessionsBtn = createActionButton("清除当前全部会话级免弹授权") {
            onClearSensitiveSessionsClicked()
        }

        lowRiskCard.addView(lowRiskWhitelistSummaryView)
        lowRiskCard.addView(lowRiskWhitelistListView)
        lowRiskCard.addView(lowRiskWhitelistInput)
        lowRiskCard.addView(lowRiskBtnRow)
        lowRiskCard.addView(clearSessionsBtn)
        root.addView(lowRiskCard)

        // 4. 配对配置 JSON 导入卡片
        val pairingCard = createCard("配对配置导入（保存后自动建立 WSS 连接）")
        pairingJsonInput = EditText(this).apply {
            hint = """粘贴配对 JSON（支持可选 brain_ecdh_pubkey、sender_id/brain_id、tls_ca_pem）：
{"relay_url":"wss://relay.example.com:8443/v1/ws","device_id":"YOUR_DEVICE_ID","device_token":"<token>","brain_sign_pubkey":"<P256_SPKI_B64>"}"""
            minLines = 4
            maxLines = 8
            gravity = Gravity.TOP or Gravity.START
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setBackgroundColor(Color.parseColor("#F9FAFB"))
            val p = dp(10)
            setPadding(p, p, p, p)
        }
        pairingFeedbackView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(Color.parseColor("#374151"))
            setPadding(0, dp(6), 0, dp(6))
        }
        val pairingBtnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val importBtn = createActionButton("校验保存并连接") {
            importPairingConfig()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        val clearBtn = createActionButton("清除配对并断开") {
            clearPairingConfig()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        pairingBtnRow.addView(importBtn)
        pairingBtnRow.addView(clearBtn)

        pairingCard.addView(pairingJsonInput)
        pairingCard.addView(pairingFeedbackView)
        pairingCard.addView(pairingBtnRow)
        root.addView(pairingCard)

        // 5. 哈希链审计日志卡片
        val auditCard = createCard("本地哈希链审计日志（最近 20 条）")
        auditSummaryView = createInfoLine()
        val auditBtnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(6), 0, dp(8))
        }
        val refreshAuditBtn = createActionButton("刷新") {
            refreshAuditSection()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val verifyChainBtn = createActionButton("校验链完整性") {
            verifyAuditChain()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val copyJsonlBtn = createActionButton("复制 JSONL") {
            copyAuditJsonlToClipboard()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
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
        root.addView(auditCard)

        scroll.addView(root)
        return scroll
    }

    private fun copyPhoneKeysJsonToClipboard() {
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

    private fun copyTextToClipboard(label: String, content: String?, toastMessage: String) {
        if (content.isNullOrBlank()) {
            showToast("内容尚未就绪")
            return
        }
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText(label, content))
        showToast(toastMessage)
    }

    private fun onPauseToggled(paused: Boolean) {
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

    private fun onSensitiveConfirmToggled(enabled: Boolean) {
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

    private fun importPairingConfig() {
        val raw = pairingJsonInput.text?.toString().orEmpty()
        when (val parsed = PairingConfigParser.parseAndValidate(raw)) {
            is PairingParseResult.Invalid -> {
                val msg = "校验失败：\n• " + parsed.errors.joinToString("\n• ")
                pairingFeedbackView.setTextColor(Color.parseColor("#B91C1C"))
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
                    pairingFeedbackView.setTextColor(Color.parseColor("#047857"))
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
                    pairingFeedbackView.setTextColor(Color.parseColor("#B91C1C"))
                    pairingFeedbackView.text = "加密存储失败：${err.message ?: err.javaClass.simpleName}"
                }
            }
        }
        refreshAllUi()
    }

    private fun clearPairingConfig() {
        configStore.clear()
        ExecutorRuntimeState.relayTransportHook?.stop("config_cleared")
        runCatching { ExecutorForegroundService.reloadConfig(this) }
        pairingFeedbackView.setTextColor(Color.parseColor("#374151"))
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

    private fun openAccessibilitySettings() {
        runCatching {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }.onFailure {
            showToast("无法打开无障碍设置页：${it.message}")
        }
    }

    private fun openNotificationListenerSettings() {
        // 严格遵守手动授权原则：仅跳转到系统「通知使用权」设置页，由用户手动开启，绝不代点
        runCatching {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        }.onFailure {
            runCatching {
                startActivity(Intent(Settings.ACTION_SETTINGS))
                showToast("请手动在系统设置中找到「通知使用权 / 通知访问权限」开启 Muse 执行器")
            }.onFailure { fallbackErr ->
                showToast("无法打开通知访问设置页：${fallbackErr.message}")
            }
        }
    }

    private fun onAddNotificationWhitelistClicked() {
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

    private fun onRemoveNotificationWhitelistClicked() {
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

    private fun onResetNotificationWhitelistClicked() {
        val defaults = notificationWhitelistStore.resetToDefault()
        notificationWhitelistInput.setText("")
        showToast("已恢复默认通知白名单（共 ${defaults.size} 项）")
        refreshNotificationWhitelistSection()
    }

    private fun onAddLowRiskWhitelistClicked() {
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

    private fun onRemoveLowRiskWhitelistClicked() {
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

    private fun onResetLowRiskWhitelistClicked() {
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

    private fun onClearSensitiveSessionsClicked() {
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

    private fun onShizukuAuthClicked() {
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

    private fun onShizukuBindTestClicked() {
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

    private fun requestBatteryOptimizationExemption() {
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

    private fun startForegroundServiceSafely() {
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

    private fun verifyAuditChain() {
        val result = auditStore.verifyIntegrity()
        val msg = if (result.valid) {
            "哈希链校验通过（共 ${result.checkedCount} 条记录）"
        } else {
            "哈希链校验失败：${result.reason}"
        }
        showToast(msg)
        refreshAuditSection()
    }

    private fun copyAuditJsonlToClipboard() {
        val jsonl = auditStore.exportJsonl(limit = 100)
        if (jsonl.isEmpty()) {
            showToast("当前暂无可导出的审计日志")
            return
        }
        copyTextToClipboard("muse_audit_jsonl", jsonl, "已复制最近 100 条 JSONL 审计日志到剪贴板")
    }

    private fun onHandoffResumeClicked() {
        val coordinator = ExecutorRuntimeState.passwordHandoffCoordinator
        if (coordinator == null) {
            showToast("当前没有运行中的主屏交接任务")
            return
        }
        val res = coordinator.resumeHandoff("ui")
        showToast(res.message)
        refreshStatusViewsOnly()
    }

    private fun refreshStatusViewsOnly() {
        val activeHandoff = ExecutorRuntimeState.activeHandoff.value
        if (::handoffCardView.isInitialized) {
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

        val confirmEnabled = ExecutorRuntimeState.sensitiveConfirmEnabled.value
        suppressSensitiveConfirmListener = true
        sensitiveConfirmSwitch.isChecked = confirmEnabled
        suppressSensitiveConfirmListener = false
        val confirmStats = SensitiveConfirmationGate.defaultAuditTracker.snapshot()
        val activeSessionGrants = SensitiveConfirmationGate.defaultSessionGrantManager.activeGrantCount()
        sensitiveConfirmStatsView.text =
            "敏感确认统计：请求 ${confirmStats.requestedCount} | 确认 ${confirmStats.approvedCount} | 白名单免弹 ${confirmStats.whitelistedBypassCount} | 会话免弹 ${confirmStats.sessionGrantBypassCount} | 拒绝 ${confirmStats.deniedCount} | 超时 ${confirmStats.timeoutCount} | 不可用 ${confirmStats.unavailableCount} | 活跃会话授权 $activeSessionGrants"

        connectionStatusView.text = "连接状态：${ExecutorRuntimeState.connectionState.value.displayNameZh}"
        connectionDetailView.text = "连接详情：${ExecutorRuntimeState.connectionDetail.value}"

        val followState = if (paused) FollowModeState.PAUSED else ExecutorRuntimeState.followModeState.value
        followModeStatusView.text = "跟随模式：${followState.displayNameZh}（跟随 ${FollowModePolicy.MUSE_PACKAGE_NAME}）"
        followModeStatusView.setTextColor(
            when (followState) {
                FollowModeState.STANDBY -> Color.parseColor("#047857")
                FollowModeState.SLEEPING -> Color.parseColor("#B45309")
                FollowModeState.PAUSED -> Color.parseColor("#B91C1C")
            },
        )
        lastMuseSeenView.text = "上次见到 Muse：${formatLastMuseSeen(ExecutorRuntimeState.lastMuseSeenMs.value)}"

        val a11yEnabled = isAccessibilityServiceEnabled()
        val a11yBound = ExecutorRuntimeState.accessibilityConnected.value
        accessibilityStatusView.text = when {
            a11yEnabled && a11yBound -> "无障碍服务：已启用且已绑定（只读模式）"
            a11yEnabled -> "无障碍服务：系统已启用（等待绑定）"
            else -> "无障碍服务：未启用"
        }

        val notifSnapshot = NotificationListenerStatusHelper.buildStatusSnapshot(this, notificationWhitelistStore)
        notificationListenerStatusView.text = when (notifSnapshot.status) {
            NotificationListenerStatus.CONNECTED -> "通知访问权限：已授权（服务已绑定，白名单 ${notifSnapshot.whitelistCount} 项）"
            NotificationListenerStatus.AUTHORIZED_UNBOUND -> "通知访问权限：已授权（等待系统绑定，点击可查看设置）"
            NotificationListenerStatus.UNAUTHORIZED -> "通知访问权限：未授权（点击前往系统设置手动开启）"
        }
        notificationListenerStatusView.setTextColor(
            when (notifSnapshot.status) {
                NotificationListenerStatus.CONNECTED -> Color.parseColor("#047857")
                NotificationListenerStatus.AUTHORIZED_UNBOUND -> Color.parseColor("#B45309")
                NotificationListenerStatus.UNAUTHORIZED -> Color.parseColor("#B91C1C")
            },
        )
        if (::notificationAccessBtn.isInitialized) {
            notificationAccessBtn.text = if (notifSnapshot.authorized) {
                "通知访问权限：已授权（点击打开系统设置）"
            } else {
                "通知访问权限：未授权（点击前往系统设置手动开启）"
            }
        }

        val shizukuSnapshot = ShizukuManager.state.value
        shizukuStatusView.text = when (shizukuSnapshot.status) {
            ShizukuStatus.NOT_INSTALLED -> "Shizuku 状态：未安装（not_installed）"
            ShizukuStatus.NOT_RUNNING -> "Shizuku 状态：未运行 / 已掉线（not_running）"
            ShizukuStatus.UNAUTHORIZED -> "Shizuku 状态：未授权（unauthorized）"
            ShizukuStatus.READY ->
                "Shizuku 状态：已就绪（ready | UserService：${shizukuSnapshot.userServiceBindState.displayNameZh}）"
        }
        shizukuStatusView.setTextColor(
            when (shizukuSnapshot.status) {
                ShizukuStatus.READY -> Color.parseColor("#047857")
                ShizukuStatus.UNAUTHORIZED -> Color.parseColor("#B45309")
                ShizukuStatus.NOT_INSTALLED, ShizukuStatus.NOT_RUNNING -> Color.parseColor("#B91C1C")
            },
        )
        if (!shizukuSnapshot.lastErrorMessage.isNullOrBlank()) {
            shizukuErrorView.visibility = View.VISIBLE
            shizukuErrorView.text = "Shizuku 报错 [${shizukuSnapshot.lastErrorCode ?: ErrorCodes.ERR_SHIZUKU_INACTIVE}]：${shizukuSnapshot.lastErrorMessage}"
            shizukuErrorView.setTextColor(Color.parseColor("#B91C1C"))
        } else if (shizukuSnapshot.status != ShizukuStatus.READY) {
            shizukuErrorView.visibility = View.VISIBLE
            shizukuErrorView.text = "Shizuku 限制：${ShizukuStatusResolver.buildInactiveMessage(shizukuSnapshot.status, "虚拟屏操作")}"
            shizukuErrorView.setTextColor(Color.parseColor("#B45309"))
        } else {
            shizukuErrorView.visibility = View.GONE
        }
        if (::shizukuAuthBtn.isInitialized) {
            shizukuAuthBtn.text = when (shizukuSnapshot.status) {
                ShizukuStatus.NOT_INSTALLED -> "检测 Shizuku 状态（未安装）"
                ShizukuStatus.NOT_RUNNING -> "检测 Shizuku 状态（未运行 / 已掉线）"
                ShizukuStatus.UNAUTHORIZED -> "申请 Shizuku 授权"
                ShizukuStatus.READY -> "Shizuku 已授权（点击刷新状态）"
            }
        }
    }

    private fun refreshAllUi() {
        refreshStatusViewsOnly()

        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        val ignoringBattery = pm.isIgnoringBatteryOptimizations(packageName)
        batteryStatusView.text = if (ignoringBattery) {
            "电池优化豁免：已豁免（后台保活就绪）"
        } else {
            "电池优化豁免：未豁免（建议开启）"
        }

        val savedConfig = configStore.load()
        pairingSummaryView.text = if (savedConfig != null) {
            "当前配对：${savedConfig.safeDisplaySummary()}"
        } else {
            "当前配对：尚未导入配对配置"
        }

        refreshNotificationWhitelistSection()
        refreshLowRiskWhitelistSection()
        refreshAuditSection()
    }

    private fun refreshLowRiskWhitelistSection() {
        val whitelist = lowRiskWhitelistStore.getWhitelist()
        lowRiskWhitelistSummaryView.text =
            "白名单应用内触发 Tier 2 敏感词（如发送/删除）直接免弹窗放行并写审计日志（当前 ${whitelist.size} 项）；微信/短信/邮件保留弹窗；付款/银行/钱包/密码/验证码/账号安全与黑名单永远硬拒绝。"
        lowRiskWhitelistListView.text = if (whitelist.isEmpty()) {
            "（低风险白名单为空，所有敏感词动作均需弹窗确认）"
        } else {
            whitelist.joinToString("\n") { pkg ->
                val label = LowRiskConfirmWhitelistPolicy.DEFAULT_PACKAGE_LABELS[pkg]
                if (label != null) "• $pkg（$label）" else "• $pkg"
            }
        }
    }

    private fun refreshNotificationWhitelistSection() {
        val whitelist = notificationWhitelistStore.getWhitelist()
        notificationWhitelistSummaryView.text =
            "仅监听白名单包名通知（当前 ${whitelist.size} 项）；非白名单直接丢弃不记录不上传；银行/钱包/支付/密码管理器等黑名单包永久拒绝。"
        notificationWhitelistListView.text = if (whitelist.isEmpty()) {
            "（白名单为空，当前不会采集任何通知）"
        } else {
            whitelist.joinToString("\n") { pkg ->
                if (pkg.equals(NotificationFilterPolicy.GEMINI_PACKAGE_NAME, ignoreCase = true)) {
                    "• $pkg（Gemini / Google 默认）"
                } else {
                    "• $pkg"
                }
            }
        }
    }

    private fun refreshAuditSection() {
        val entries = auditStore.recent(limit = 20)
        val integrity = auditStore.verifyIntegrity()
        auditSummaryView.text = if (integrity.valid) {
            "链状态：完整（共 ${integrity.checkedCount} 条，展示最近 ${entries.size} 条）"
        } else {
            "链状态：异常（${integrity.reason}）"
        }

        auditListContainer.removeAllViews()
        if (entries.isEmpty()) {
            auditListContainer.addView(
                TextView(this).apply {
                    text = "暂无审计记录。切换停用开关、导入配对或执行远端任务后将自动写入哈希链。"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    setTextColor(Color.parseColor("#6B7280"))
                },
            )
            return
        }

        val formatter = SimpleDateFormat("MM-dd HH:mm:ss", Locale.CHINA)
        entries.forEach { entry ->
            auditListContainer.addView(buildAuditRow(entry, formatter))
        }
    }

    private fun buildAuditRow(entry: AuditEntry, formatter: SimpleDateFormat): View {
        val ts = formatter.format(Date(entry.timestampSec * 1000L))
        val hashPrefix = entry.entryHash.take(8)
        return TextView(this).apply {
            text = "[$ts] ${entry.action} -> ${entry.resultCode} (脱敏:${entry.redactedCount} | #$hashPrefix)\n${entry.summary}"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Color.parseColor("#1F2937"))
            setBackgroundColor(Color.parseColor("#F9FAFB"))
            val p = dp(8)
            setPadding(p, p, p, p)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(6)
            }
        }
    }

    private fun isAccessibilityServiceEnabled(): Boolean {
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

    private fun createCard(title: String): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(10).toFloat()
                setStroke(dp(1), Color.parseColor("#E5E7EB"))
            }
            val p = dp(14)
            setPadding(p, p, p, p)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(12)
            }
        }
        card.addView(
            TextView(this).apply {
                text = title
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#111827"))
                setPadding(0, 0, 0, dp(8))
            },
        )
        return card
    }

    private fun createInfoLine(): TextView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
        setTextColor(Color.parseColor("#374151"))
        setPadding(0, dp(2), 0, dp(2))
    }

    private fun createMonospaceInfoLine(): TextView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        typeface = Typeface.MONOSPACE
        setTextColor(Color.parseColor("#1F2937"))
        setBackgroundColor(Color.parseColor("#F9FAFB"))
        setTextIsSelectable(true)
        val p = dp(8)
        setPadding(p, p, p, p)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(4)
            bottomMargin = dp(4)
        }
    }

    private fun createActionButton(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        isAllCaps = false
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(6)
        }
    }

    private fun formatLastMuseSeen(lastSeenMs: Long): String {
        if (lastSeenMs <= 0L) return "尚未检测到"
        val formatter = SimpleDateFormat("MM-dd HH:mm:ss", Locale.CHINA)
        val formattedTime = formatter.format(Date(lastSeenMs))
        val elapsedSec = ((System.currentTimeMillis() - lastSeenMs) / 1000L).coerceAtLeast(0L)
        val elapsedLabel = when {
            elapsedSec < 60L -> "刚刚"
            elapsedSec < 3600L -> "${elapsedSec / 60L} 分钟前"
            elapsedSec < 86400L -> "${elapsedSec / 3600L} 小时前"
            else -> "${elapsedSec / 86400L} 天前"
        }
        return "$formattedTime（$elapsedLabel）"
    }

    private fun showToast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics,
    ).toInt()
}
