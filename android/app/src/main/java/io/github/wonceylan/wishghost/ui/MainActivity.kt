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

/**
 * WishGhost 本地控制台（纯 Kotlin 轻量化视图系统，零额外 UI 库依赖）。
 * 提供：实时连接与权限总览、本机 Keystore 公钥导出、配对 JSON 导入与连接、
 * 通知/低风险白名单管理、一键停用与敏感操作确认开关，以及本地哈希链审计日志。
 */
class MainActivity : ComponentActivity() {

    private enum class ConsoleTab {
        OVERVIEW,
        PERMISSIONS,
        PAIRING,
        AUDIT,
    }

    private object Palette {
        val BG_CANVAS = Color.parseColor("#F5F7FA")
        val BG_SURFACE = Color.parseColor("#FFFFFF")
        val BG_SUBTLE = Color.parseColor("#F8FAFC")
        val BG_SEGMENT = Color.parseColor("#E9EEF5")
        val BORDER_HAIRLINE = Color.parseColor("#E5E9F0")
        val BORDER_INPUT = Color.parseColor("#CBD5E1")

        val TEXT_PRIMARY = Color.parseColor("#0F172A")
        val TEXT_BODY = Color.parseColor("#334155")
        val TEXT_MUTED = Color.parseColor("#64748B")

        val BRAND = Color.parseColor("#2563EB")
        val BRAND_DARK = Color.parseColor("#1D4ED8")
        val BRAND_SOFT = Color.parseColor("#EFF6FF")
        val BRAND_BORDER = Color.parseColor("#BFDBFE")

        val OK_TEXT = Color.parseColor("#047857")
        val OK_BG = Color.parseColor("#ECFDF5")
        val OK_BORDER = Color.parseColor("#A7F3D0")
        val OK_DOT = Color.parseColor("#10B981")

        val WARN_TEXT = Color.parseColor("#B45309")
        val WARN_BG = Color.parseColor("#FFFBEB")
        val WARN_BORDER = Color.parseColor("#FDE68A")
        val WARN_DOT = Color.parseColor("#F59E0B")

        val ERR_TEXT = Color.parseColor("#B91C1C")
        val ERR_BG = Color.parseColor("#FEF2F2")
        val ERR_BORDER = Color.parseColor("#FECACA")
        val ERR_DOT = Color.parseColor("#EF4444")

        val NEUTRAL_TEXT = Color.parseColor("#475569")
        val NEUTRAL_BG = Color.parseColor("#F1F5F9")
        val NEUTRAL_BORDER = Color.parseColor("#E2E8F0")
    }

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var stateObserverJob: Job? = null

    private lateinit var configStore: EncryptedPairingConfigStore
    private lateinit var auditStore: SqliteAuditLogStore
    private lateinit var phoneKeys: AndroidKeystorePhoneKeyProvider
    private lateinit var notificationWhitelistStore: SharedPrefsNotificationWhitelistStore
    private lateinit var lowRiskWhitelistStore: SharedPrefsLowRiskWhitelistStore

    private lateinit var contentScroll: ScrollView
    private val tabButtons = mutableMapOf<ConsoleTab, TextView>()
    private val tabContainers = mutableMapOf<ConsoleTab, LinearLayout>()
    private var currentTab: ConsoleTab = ConsoleTab.OVERVIEW

    private lateinit var headerStatusPill: TextView
    private lateinit var connectionStatusView: TextView
    private lateinit var connectionDotView: View
    private lateinit var connectionPillContainer: LinearLayout
    private lateinit var connectionDetailView: TextView
    private lateinit var handoffCardView: LinearLayout
    private lateinit var handoffInfoView: TextView
    private lateinit var handoffResumeBtn: Button
    private lateinit var followModeStatusView: TextView
    private lateinit var lastMuseSeenView: TextView
    private lateinit var accessibilityStatusView: TextView
    private lateinit var accessibilityDotView: View
    private lateinit var notificationListenerStatusView: TextView
    private lateinit var notificationListenerDotView: View
    private lateinit var shizukuStatusView: TextView
    private lateinit var shizukuDotView: View
    private lateinit var shizukuErrorView: TextView
    private lateinit var batteryStatusView: TextView
    private lateinit var batteryDotView: View
    private lateinit var pairingSummaryView: TextView
    private lateinit var pauseRowContainer: LinearLayout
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

    private fun buildBrandHeader(): View {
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

    private fun buildHandoffCard(): View {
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

    private fun buildSegmentedBar(): View {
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

    private fun selectTab(tab: ConsoleTab) {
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
        if (::contentScroll.isInitialized) {
            contentScroll.post { contentScroll.scrollTo(0, 0) }
        }
    }

    private fun buildOverviewTab(): LinearLayout {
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

    private fun buildPermissionsTab(): LinearLayout {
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
        lowRiskWhitelistListView = createMonospaceInfoLine()
        lowRiskWhitelistInput = createStyledInput(
            hintText = "输入低风险应用包名（黑名单永不豁免）",
            singleLine = true,
        )
        val lowRiskBtnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(8), 0, 0)
        }
        val addLowRiskBtn = createPrimaryButton("添加") {
            onAddLowRiskWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val removeLowRiskBtn = createSecondaryButton("移除") {
            onRemoveLowRiskWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val resetLowRiskBtn = createSecondaryButton("恢复默认") {
            onResetLowRiskWhitelistClicked()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        lowRiskBtnRow.addView(addLowRiskBtn)
        lowRiskBtnRow.addView(removeLowRiskBtn)
        lowRiskBtnRow.addView(resetLowRiskBtn)
        val clearSessionsBtn = createDangerOutlineButton("清除当前全部会话级免弹授权") {
            onClearSensitiveSessionsClicked()
        }

        lowRiskCard.addView(lowRiskWhitelistSummaryView)
        lowRiskCard.addView(lowRiskWhitelistListView)
        lowRiskCard.addView(lowRiskWhitelistInput)
        lowRiskCard.addView(lowRiskBtnRow)
        lowRiskCard.addView(clearSessionsBtn)
        container.addView(lowRiskCard)

        return container
    }

    private fun buildPairingTab(): LinearLayout {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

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

        // 2. 配对配置导入卡片
        val pairingCard = createCard("配对配置导入（保存后自动建立 WSS 连接）")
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

    private fun buildAuditTab(): LinearLayout {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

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

    private fun clearPairingConfig() {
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

    private fun openAccessibilitySettings() {
        runCatching {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }.onFailure {
            showToast("无法打开无障碍设置页：${it.message}")
        }
    }

    private fun openNotificationListenerSettings() {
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
        if (::notificationAccessBtn.isInitialized) {
            notificationAccessBtn.text = if (notifSnapshot.authorized) {
                "通知访问权限：已授权（点此设置）"
            } else {
                "通知访问权限：未授权（点此开启）"
            }
        }

        val shizukuSnapshot = ShizukuManager.state.value
        when (shizukuSnapshot.status) {
            ShizukuStatus.READY -> {
                shizukuStatusView.text = "已就绪 · ${shizukuSnapshot.userServiceBindState.displayNameZh}"
                shizukuStatusView.setTextColor(Palette.OK_TEXT)
                setDotColor(shizukuDotView, Palette.OK_DOT)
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
        if (ignoringBattery) {
            batteryStatusView.text = "已豁免（保活就绪）"
            batteryStatusView.setTextColor(Palette.OK_TEXT)
            setDotColor(batteryDotView, Palette.OK_DOT)
        } else {
            batteryStatusView.text = "未豁免（建议开启）"
            batteryStatusView.setTextColor(Palette.WARN_TEXT)
            setDotColor(batteryDotView, Palette.WARN_DOT)
        }

        val savedConfig = configStore.load()
        pairingSummaryView.text = if (savedConfig != null) {
            "当前配对：${savedConfig.safeDisplaySummary()}  ›"
        } else {
            "当前配对：尚未导入配对配置（点击前往导入）  ›"
        }

        refreshNotificationWhitelistSection()
        refreshLowRiskWhitelistSection()
        refreshAuditSection()
    }

    private fun refreshLowRiskWhitelistSection() {
        val whitelist = lowRiskWhitelistStore.getWhitelist()
        lowRiskWhitelistSummaryView.text =
            "白名单应用内触发 Tier 2 敏感词（如发送/删除）免弹窗放行并记审计日志（当前 ${whitelist.size} 项）；微信/短信/邮件保留弹窗；付款/银行/钱包/密码/验证码/账号安全与黑名单永远硬拒绝。"
        lowRiskWhitelistListView.text = if (whitelist.isEmpty()) {
            "（低风险白名单为空，所有敏感词动作均需弹窗确认）"
        } else {
            whitelist.joinToString("\n") { pkg ->
                val label = LowRiskConfirmWhitelistPolicy.DEFAULT_PACKAGE_LABELS[pkg]
                if (label != null) "• $pkg  ($label)" else "• $pkg"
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

    private fun refreshAuditSection() {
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

    private fun buildAuditRow(entry: AuditEntry, formatter: SimpleDateFormat): View {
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

    private data class QuadTone(
        val bg: Int,
        val border: Int,
        val text: Int,
        val dot: Int,
    )

    private data class StatusTileViews(
        val rootView: LinearLayout,
        val dotView: View,
        val statusView: TextView,
    )

    private fun createStatusTile(title: String, onClick: () -> Unit): StatusTileViews {
        val tileBg = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        val ripple = RippleDrawable(
            ColorStateList.valueOf(Color.parseColor("#182563EB")),
            tileBg,
            tileBg,
        )
        val tile = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = ripple
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val dot = View(this).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Palette.TEXT_MUTED)
            }
            layoutParams = LinearLayout.LayoutParams(dp(7), dp(7)).apply {
                marginEnd = dp(6)
            }
        }
        val titleView = TextView(this).apply {
            text = title
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val chevron = TextView(this).apply {
            text = "›"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTextColor(Palette.TEXT_MUTED)
        }
        headerRow.addView(dot)
        headerRow.addView(titleView)
        headerRow.addView(chevron)

        val statusView = TextView(this).apply {
            text = "检测中..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(4), 0, 0)
        }

        tile.addView(headerRow)
        tile.addView(statusView)
        return StatusTileViews(tile, dot, statusView)
    }

    private fun createCard(title: String, accentStroke: Int = Palette.BORDER_HAIRLINE): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(Palette.BG_SURFACE)
                cornerRadius = dp(16).toFloat()
                setStroke(dp(1), accentStroke)
            }
            elevation = dp(1).toFloat()
            val p = dp(16)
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
                setTextColor(Palette.TEXT_PRIMARY)
                setPadding(0, 0, 0, dp(10))
            },
        )
        return card
    }

    private fun createInfoLine(): TextView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
        setTextColor(Palette.TEXT_BODY)
        setPadding(0, dp(2), 0, dp(2))
    }

    private fun createMonospaceInfoLine(): TextView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        typeface = Typeface.MONOSPACE
        setTextColor(Palette.TEXT_PRIMARY)
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
        setTextIsSelectable(true)
        val p = dp(10)
        setPadding(p, p, p, p)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(6)
            bottomMargin = dp(4)
        }
    }

    private fun createStyledInput(hintText: String, singleLine: Boolean): EditText = EditText(this).apply {
        hint = hintText
        setHintTextColor(Color.parseColor("#94A3B8"))
        setTextColor(Palette.TEXT_PRIMARY)
        setSingleLine(singleLine)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        inputType = if (singleLine) {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        } else {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_INPUT, 10)
        val p = dp(11)
        setPadding(p, p, p, p)
        setOnFocusChangeListener { v, hasFocus ->
            v.background = createPillDrawable(
                if (hasFocus) Palette.BG_SURFACE else Palette.BG_SUBTLE,
                if (hasFocus) Palette.BRAND else Palette.BORDER_INPUT,
                10,
            )
        }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(6)
        }
    }

    private fun createPrimaryButton(
        label: String,
        fillColor: Int = Palette.BRAND,
        onClick: () -> Unit,
    ): Button = createPillButton(
        label = label,
        bgColor = fillColor,
        strokeColor = fillColor,
        textColor = Color.WHITE,
        rippleColor = Color.parseColor("#33FFFFFF"),
        onClick = onClick,
    )

    private fun createSecondaryButton(label: String, onClick: () -> Unit): Button = createPillButton(
        label = label,
        bgColor = Palette.BG_SUBTLE,
        strokeColor = Palette.BORDER_INPUT,
        textColor = Palette.TEXT_PRIMARY,
        rippleColor = Color.parseColor("#182563EB"),
        onClick = onClick,
    )

    private fun createDangerOutlineButton(label: String, onClick: () -> Unit): Button = createPillButton(
        label = label,
        bgColor = Palette.ERR_BG,
        strokeColor = Palette.ERR_BORDER,
        textColor = Palette.ERR_TEXT,
        rippleColor = Color.parseColor("#18DC2626"),
        onClick = onClick,
    )

    private fun createPillButton(
        label: String,
        bgColor: Int,
        strokeColor: Int,
        textColor: Int,
        rippleColor: Int,
        onClick: () -> Unit,
    ): Button = Button(this).apply {
        text = label
        isAllCaps = false
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(textColor)
        stateListAnimator = null
        elevation = 0f
        minHeight = dp(44)
        minimumHeight = dp(44)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        val shape = createPillDrawable(bgColor, strokeColor, 10)
        background = RippleDrawable(ColorStateList.valueOf(rippleColor), shape, shape)
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(8)
        }
    }

    private fun shortConnectionLabel(paused: Boolean, connState: ConnectionState): String {
        if (paused) return "已停用"
        return when (connState) {
            ConnectionState.USER_PAUSED -> "已停用"
            ConnectionState.DISCONNECTED -> "未连接"
            ConnectionState.CONNECTING -> "连接中"
            ConnectionState.CONNECTED -> "已连接"
            ConnectionState.BACKOFF_RETRY -> "重连中"
            ConnectionState.HIBERNATING_SCREEN_OFF -> "休眠中"
        }
    }

    private fun createStyledSwitch(checkedTrackColor: Int): Switch = Switch(this).apply {
        thumbTintList = ColorStateList.valueOf(Color.WHITE)
        trackTintList = ColorStateList(
            arrayOf(
                intArrayOf(android.R.attr.state_checked),
                intArrayOf(),
            ),
            intArrayOf(
                checkedTrackColor,
                Color.parseColor("#CBD5E1"),
            ),
        )
    }

    private fun createPillDrawable(fillColor: Int, strokeColor: Int, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fillColor)
            cornerRadius = dp(radiusDp).toFloat()
            setStroke(dp(1), strokeColor)
        }

    private fun setDotColor(dot: View, color: Int) {
        (dot.background as? GradientDrawable)?.setColor(color)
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
