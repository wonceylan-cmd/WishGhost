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
import android.view.Display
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
import io.github.wonceylan.wishghost.guard.DangerousPermissionCategory
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.LowRiskConfirmWhitelistPolicy
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistMutationResult
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SharedPrefsDangerousPermissionSwitchStore
import io.github.wonceylan.wishghost.guard.SharedPrefsLowRiskWhitelistStore
import io.github.wonceylan.wishghost.mirror.MirrorSwitchPolicy
import io.github.wonceylan.wishghost.mirror.SharedPrefsMirrorSwitchStore
import io.github.wonceylan.wishghost.pairing.PairingSelfCheckReport
import io.github.wonceylan.wishghost.pairing.SharedPrefsPairingSessionStore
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

    internal enum class ConsoleTab {
        OVERVIEW,
        PERMISSIONS,
        PAIRING,
        AUDIT,
    }

    internal object Palette {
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

    internal val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    internal var stateObserverJob: Job? = null

    internal lateinit var configStore: EncryptedPairingConfigStore
    internal lateinit var auditStore: SqliteAuditLogStore
    internal lateinit var phoneKeys: AndroidKeystorePhoneKeyProvider
    internal lateinit var notificationWhitelistStore: SharedPrefsNotificationWhitelistStore
    internal lateinit var lowRiskWhitelistStore: SharedPrefsLowRiskWhitelistStore
    internal lateinit var dangerousPermissionSwitchStore: SharedPrefsDangerousPermissionSwitchStore
    internal lateinit var mirrorSwitchStore: SharedPrefsMirrorSwitchStore
    internal lateinit var pairingSessionStore: SharedPrefsPairingSessionStore
    internal val dangerousPermissionSwitchRows =
        mutableMapOf<DangerousPermissionCategory, DangerousPermissionSwitchRowViews>()
    internal var mirrorSwitchCardViews: MirrorSwitchCardViews? = null
    internal var relayProfileCardViews: RelayProfileCardViews? = null

    internal lateinit var contentScroll: ScrollView
    internal val tabButtons = mutableMapOf<ConsoleTab, TextView>()
    internal val tabContainers = mutableMapOf<ConsoleTab, LinearLayout>()
    internal var currentTab: ConsoleTab = ConsoleTab.OVERVIEW

    internal lateinit var headerStatusPill: TextView
    internal lateinit var connectionStatusView: TextView
    internal lateinit var connectionDotView: View
    internal lateinit var connectionPillContainer: LinearLayout
    internal lateinit var connectionDetailView: TextView
    internal lateinit var handoffCardView: LinearLayout
    internal lateinit var handoffInfoView: TextView
    internal lateinit var handoffResumeBtn: Button
    internal lateinit var followModeStatusView: TextView
    internal lateinit var lastMuseSeenView: TextView
    internal lateinit var accessibilityStatusView: TextView
    internal lateinit var accessibilityDotView: View
    internal lateinit var notificationListenerStatusView: TextView
    internal lateinit var notificationListenerDotView: View
    internal lateinit var shizukuStatusView: TextView
    internal lateinit var shizukuDotView: View
    internal lateinit var shizukuErrorView: TextView
    internal lateinit var dhizukuOverviewStatusView: TextView
    internal lateinit var dhizukuOverviewDotView: View
    internal lateinit var batteryStatusView: TextView
    internal lateinit var batteryDotView: View
    internal lateinit var pairingSummaryView: TextView
    internal lateinit var pauseRowContainer: LinearLayout
    internal lateinit var pauseSwitch: Switch
    internal lateinit var sensitiveConfirmSwitch: Switch
    internal lateinit var sensitiveConfirmStatsView: TextView
    internal lateinit var notificationAccessBtn: Button
    internal lateinit var shizukuAuthBtn: Button
    internal lateinit var dhizukuPermStatusView: TextView
    internal lateinit var dhizukuPermDotView: View
    internal lateinit var dhizukuPermHintView: TextView
    internal lateinit var dhizukuAuthBtn: Button
    internal lateinit var uninstallProtectSwitch: Switch
    internal lateinit var appPackageOpsSwitch: Switch
    internal val highRiskSwitchRows = LinkedHashMap<io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch, HighRiskSwitchRowViews>()
    internal lateinit var wipeArmStatusView: TextView
    internal lateinit var wipeArmBtn: Button
    internal lateinit var wipeDisarmBtn: Button
    internal lateinit var notificationWhitelistSummaryView: TextView
    internal lateinit var notificationWhitelistListView: TextView
    internal lateinit var notificationWhitelistInput: EditText
    internal lateinit var lowRiskWhitelistSummaryView: TextView
    internal lateinit var lowRiskWhitelistListContainer: LinearLayout
    internal var lowRiskWhitelistRenderSeq: Int = 0

    internal lateinit var phoneKeyStorageView: TextView
    internal lateinit var phoneSignPubKeyView: TextView
    internal lateinit var phoneEcdhPubKeyView: TextView

    internal lateinit var pairingJsonInput: EditText
    internal lateinit var pairingFeedbackView: TextView
    internal lateinit var qrSelfCheckContainer: LinearLayout
    internal lateinit var qrSelfCheckTitleView: TextView
    internal lateinit var qrSelfCheckDetailView: TextView
    internal lateinit var qrSelfCheckNotifBtn: Button
    internal var lastSelfCheckReport: PairingSelfCheckReport? = null
    internal var selfCheckJob: Job? = null
    internal lateinit var auditListContainer: LinearLayout
    internal lateinit var auditSummaryView: TextView

    internal var cachedSignPubB64: String? = null
    internal var cachedEcdhPubB64: String? = null
    internal var cachedSignPubPem: String? = null
    internal var cachedEcdhPubPem: String? = null

    internal var suppressPauseListener = false
    internal var suppressSensitiveConfirmListener = false
    internal var suppressUninstallProtectListener = false
    internal var suppressAppPackageOpsListener = false
    internal var suppressHighRiskSwitchListeners = false
    internal var suppressDangerousSwitchListeners = false
    internal var suppressMirrorSwitchListener = false
    internal var suppressAutoFailoverListener = false
    private val hostActivityToken: String by lazy {
        "${javaClass.name}@${System.identityHashCode(this)}"
    }

    internal val prettyJson = Json { prettyPrint = true }

    internal val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            runCatching { ExecutorForegroundService.startOrRefresh(this) }
            showToast("通知权限已授予，常驻服务已刷新")
        } else {
            showToast("未授予通知权限，无法显示常驻状态栏通知")
        }
        refreshPairingSelfCheckNotifHint()
    }

    internal val qrPairingLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        onQrPairingActivityResult(result.resultCode, result.data)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        configStore = EncryptedPairingConfigStore(this)
        auditStore = SqliteAuditLogStore(this)
        phoneKeys = AndroidKeystorePhoneKeyProvider(this)
        pairingSessionStore = SharedPrefsPairingSessionStore(this)
        notificationWhitelistStore = SharedPrefsNotificationWhitelistStore(this)
        lowRiskWhitelistStore = SharedPrefsLowRiskWhitelistStore(this)
        dangerousPermissionSwitchStore = SharedPrefsDangerousPermissionSwitchStore(
            context = this,
            auditLogger = { action, resultCode, localRequiresApproval, summary ->
                runCatching {
                    auditStore.append(
                        taskId = "local-ui",
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = localRequiresApproval,
                        summary = summary,
                    )
                }
            },
            bindToGlobalCache = true,
        )
        mirrorSwitchStore = SharedPrefsMirrorSwitchStore(
            context = this,
            onExternalChange = { next ->
                runOnUiThread {
                    if (!isDestroyed && !isFinishing) {
                        ExecutorRuntimeState.setMirrorState(
                            MirrorSwitchPolicy.mergePersistedIntoRuntime(
                                ExecutorRuntimeState.mirrorState.value,
                                next,
                            ),
                        )
                        refreshMirrorSwitchCard()
                    }
                }
            },
        )
        ExecutorRuntimeState.setMirrorState(
            MirrorSwitchPolicy.mergePersistedIntoRuntime(
                ExecutorRuntimeState.mirrorState.value,
                mirrorSwitchStore.loadSnapshot(),
            ),
        )
        ExecutorRuntimeState.hydrateFromStorage(
            paused = configStore.isPaused(),
            followSleeping = configStore.isFollowSleeping(),
            lastMuseSeenMs = configStore.getLastMuseSeenMs(),
            sensitiveConfirmEnabled = configStore.isSensitiveConfirmEnabled(),
            relayBundle = configStore.loadBundle(),
            autoFailoverEnabled = configStore.isAutoFailoverEnabled(),
            appPackageOpsEnabled = configStore.isAppPackageOpsEnabled(),
            highRiskSwitches = configStore.highRiskSwitchSnapshot(),
        )
        ShizukuManager.initialize(this)
        DhizukuManager.initialize(this)

        setContentView(buildConsoleView())
        loadPhonePublicKeysAsync()
        syncDhizukuUninstallProtectionAsync()
        refreshAllUi()
    }

    override fun onStart() {
        super.onStart()
        startObservingRuntimeState()
    }

    override fun onResume() {
        super.onResume()
        val onMainDisplay = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            (display?.displayId ?: Display.DEFAULT_DISPLAY) == Display.DEFAULT_DISPLAY
        } else {
            true
        }
        ExecutorRuntimeState.onHostActivityResumed(hostActivityToken, onMainDisplay)
        ExecutorRuntimeState.hydrateFromStorage(
            paused = configStore.isPaused(),
            followSleeping = configStore.isFollowSleeping(),
            lastMuseSeenMs = configStore.getLastMuseSeenMs(),
            sensitiveConfirmEnabled = configStore.isSensitiveConfirmEnabled(),
            relayBundle = configStore.loadBundle(),
            autoFailoverEnabled = configStore.isAutoFailoverEnabled(),
            appPackageOpsEnabled = configStore.isAppPackageOpsEnabled(),
            highRiskSwitches = configStore.highRiskSwitchSnapshot(),
        )
        ensureConnectionServiceStartedOnOpen()
        dangerousPermissionSwitchStore.reloadFromStorage()
        mirrorSwitchStore.reloadFromStorage()
        ExecutorRuntimeState.setMirrorState(
            MirrorSwitchPolicy.mergePersistedIntoRuntime(
                ExecutorRuntimeState.mirrorState.value,
                mirrorSwitchStore.loadSnapshot(),
            ),
        )
        if (mirrorSwitchStore.isEnabled() && ExecutorRuntimeState.isForegroundServiceRunning.value) {
            runCatching { ExecutorForegroundService.sendMirrorSync(this) }
        }
        ShizukuManager.refreshStatus(this)
        DhizukuManager.refreshStatus(this)
        syncDhizukuUninstallProtectionAsync()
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

    override fun onPause() {
        ExecutorRuntimeState.onHostActivityPausedOrStopped(hostActivityToken)
        super.onPause()
    }

    override fun onStop() {
        ExecutorRuntimeState.onHostActivityPausedOrStopped(hostActivityToken)
        stateObserverJob?.cancel()
        stateObserverJob = null
        super.onStop()
    }

    override fun onDestroy() {
        ExecutorRuntimeState.onHostActivityPausedOrStopped(hostActivityToken)
        uiScope.cancel()
        if (::dangerousPermissionSwitchStore.isInitialized) {
            dangerousPermissionSwitchStore.dispose()
        }
        if (::mirrorSwitchStore.isInitialized) {
            mirrorSwitchStore.dispose()
        }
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
                DhizukuManager.state,
                ExecutorRuntimeState.activeHandoff,
                ExecutorRuntimeState.mirrorState,
                ExecutorRuntimeState.activeRelayProfileIndex,
                ExecutorRuntimeState.activeRelayProfileName,
                ExecutorRuntimeState.autoFailoverEnabled,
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

    internal fun isContentScrollInitialized(): Boolean = ::contentScroll.isInitialized
    internal fun isHandoffCardViewInitialized(): Boolean = ::handoffCardView.isInitialized
    internal fun isNotificationAccessBtnInitialized(): Boolean = ::notificationAccessBtn.isInitialized
    internal fun isShizukuAuthBtnInitialized(): Boolean = ::shizukuAuthBtn.isInitialized
    internal fun isDhizukuOverviewStatusViewInitialized(): Boolean = ::dhizukuOverviewStatusView.isInitialized
    internal fun isDhizukuPermStatusViewInitialized(): Boolean = ::dhizukuPermStatusView.isInitialized
    internal fun isDhizukuAuthBtnInitialized(): Boolean = ::dhizukuAuthBtn.isInitialized
    internal fun isUninstallProtectSwitchInitialized(): Boolean = ::uninstallProtectSwitch.isInitialized
    internal fun isAppPackageOpsSwitchInitialized(): Boolean = ::appPackageOpsSwitch.isInitialized
    internal fun isWipeArmViewsInitialized(): Boolean = ::wipeArmStatusView.isInitialized && ::wipeArmBtn.isInitialized && ::wipeDisarmBtn.isInitialized
    internal fun isQrSelfCheckInitialized(): Boolean = ::qrSelfCheckContainer.isInitialized
}
