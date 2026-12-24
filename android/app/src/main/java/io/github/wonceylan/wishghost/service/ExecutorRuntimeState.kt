package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.RelayFailoverPolicy
import io.github.wonceylan.wishghost.config.RelayProfileBundle
import io.github.wonceylan.wishghost.config.RelayProfileNaming
import io.github.wonceylan.wishghost.mirror.MirrorSwitchState
import io.github.wonceylan.wishghost.mirror.RuntimeForegroundActivities
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * 手机端连接状态机（对齐 protocol.md 第 6 节）。
 */
enum class ConnectionState(val displayNameZh: String) {
    USER_PAUSED("已一键停用（最高优先级断连）"),
    DISCONNECTED("未连接"),
    CONNECTING("连接中（主动出站 WSS 握手）"),
    CONNECTED("已连接（自适应心跳）"),
    BACKOFF_RETRY("退避重连中"),
    HIBERNATING_SCREEN_OFF("息屏省电休眠中"),
}

/**
 * 跟随模式状态：
 * - STANDBY：待命（正在跟随或准备跟随 Muse，允许连接与亮屏重连）
 * - SLEEPING：休眠（超过 30 分钟未见 Muse 且无任务执行，已断开 WSS 并停止前台服务）
 * - PAUSED：停用（用户一键停用，最高优先级，禁止跟随模式自动唤醒）
 */
enum class FollowModeState(val displayNameZh: String) {
    STANDBY("待命"),
    SLEEPING("休眠"),
    PAUSED("停用"),
}

data class StartupBroadcastDecision(
    val shouldHandle: Boolean,
    val shouldResetFollowSleep: Boolean,
    val shouldRestoreStandby: Boolean,
    val shouldStartForegroundService: Boolean,
)

/**
 * 跟随模式策略常量与纯逻辑判定。
 */
object FollowModePolicy {
    const val MUSE_PACKAGE_NAME = "com.facebook.aura"
    const val FOLLOW_SLEEP_TIMEOUT_MS = 30L * 60L * 1000L
    const val FOLLOW_CHECK_INTERVAL_MS = 60L * 1000L
    const val ACTION_MY_PACKAGE_REPLACED = "android.intent.action.MY_PACKAGE_REPLACED"
    const val ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED"

    fun isMusePackage(packageName: String?): Boolean = packageName == MUSE_PACKAGE_NAME

    fun shouldWakeOnMuseForeground(
        isPaused: Boolean,
        isServiceRunning: Boolean,
        followModeState: FollowModeState,
    ): Boolean {
        if (isPaused) return false
        return !isServiceRunning || followModeState != FollowModeState.STANDBY
    }

    fun shouldEnterFollowSleep(
        nowMs: Long,
        lastMuseSeenMs: Long,
        standbyStartedAtMs: Long,
        isPaused: Boolean,
        isTaskExecuting: Boolean,
        hasActiveVirtualDisplay: Boolean = false,
        timeoutMs: Long = FOLLOW_SLEEP_TIMEOUT_MS,
    ): Boolean {
        if (isPaused || isTaskExecuting || hasActiveVirtualDisplay) return false
        val referenceMs = maxOf(lastMuseSeenMs, standbyStartedAtMs)
        if (referenceMs <= 0L) return false
        return (nowMs - referenceMs) > timeoutMs
    }

    fun canReconnectOnScreenOn(
        followModeState: FollowModeState,
        isPaused: Boolean,
    ): Boolean = !isPaused && followModeState == FollowModeState.STANDBY

    fun evaluateStartupBroadcast(
        action: String?,
        hasPairingConfig: Boolean,
        isPaused: Boolean,
    ): StartupBroadcastDecision {
        val isPackageReplaced = action == ACTION_MY_PACKAGE_REPLACED
        val isBootCompleted = action == ACTION_BOOT_COMPLETED
        if (!isPackageReplaced && !isBootCompleted) {
            return StartupBroadcastDecision(
                shouldHandle = false,
                shouldResetFollowSleep = false,
                shouldRestoreStandby = false,
                shouldStartForegroundService = false,
            )
        }
        val canActivate = !isPaused && hasPairingConfig
        return StartupBroadcastDecision(
            shouldHandle = true,
            shouldResetFollowSleep = isPackageReplaced || canActivate,
            shouldRestoreStandby = canActivate,
            shouldStartForegroundService = canActivate,
        )
    }

    fun shouldStartServiceOnAppLaunch(
        hasPairingConfig: Boolean,
        isPaused: Boolean,
        isServiceRunning: Boolean,
        followModeState: FollowModeState,
    ): Boolean {
        if (!hasPairingConfig || isPaused) return false
        return !isServiceRunning || followModeState != FollowModeState.STANDBY
    }
}

/**
 * 下一包（第二包）WSS 中继客户端接线接口。
 */
interface RelayTransportHook {
    fun start(config: PairingConfig)
    fun stop(reason: String)
    fun currentState(): ConnectionState
    fun isConnected(): Boolean = currentState() == ConnectionState.CONNECTED
    fun sendEnvelope(rawEnvelopeJson: String): Boolean = false
    fun onKeepAliveStateChanged() {}
}

/**
 * 界面变化事件上报钩子（无障碍服务 -> 防抖与加密上报器）。
 */
interface UiEventReporterHook {
    fun onUiEvent(
        displayId: Int,
        packageName: String,
        eventType: Int,
        timestampMs: Long = System.currentTimeMillis(),
    )
}

/**
 * 通知监听事件上报钩子（通知监听服务 -> 白名单过滤、脱敏截断、防抖与加密上报器）。
 */
interface NotificationEventReporterHook {
    fun onNotificationPosted(
        packageName: String,
        title: String?,
        text: String?,
        postTime: Long,
        isOngoing: Boolean,
        receivedAtMs: Long = System.currentTimeMillis(),
    )
}

/**
 * 下一包（第二包）E2EE 信封验签、解密与只读动作调度接口。
 */
interface TaskDispatcherHook {
    suspend fun onEncryptedEnvelopeReceived(rawEnvelopeJson: String): String?
}

/**
 * 进程内运行态共享中心（线程安全）。
 */
object ExecutorRuntimeState {

    private val _isPaused = MutableStateFlow(false)
    val isPaused: StateFlow<Boolean> = _isPaused.asStateFlow()

    private val _sensitiveConfirmEnabled = MutableStateFlow(true)
    val sensitiveConfirmEnabled: StateFlow<Boolean> = _sensitiveConfirmEnabled.asStateFlow()

    private val _connectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _connectionDetail = MutableStateFlow("尚未建立连接")
    val connectionDetail: StateFlow<String> = _connectionDetail.asStateFlow()

    private val _accessibilityConnected = MutableStateFlow(false)
    val accessibilityConnected: StateFlow<Boolean> = _accessibilityConnected.asStateFlow()

    private val _notificationListenerConnected = MutableStateFlow(false)
    val notificationListenerConnected: StateFlow<Boolean> = _notificationListenerConnected.asStateFlow()

    private val _followModeState = MutableStateFlow(FollowModeState.STANDBY)
    val followModeState: StateFlow<FollowModeState> = _followModeState.asStateFlow()

    private val _lastMuseSeenMs = MutableStateFlow(0L)
    val lastMuseSeenMs: StateFlow<Long> = _lastMuseSeenMs.asStateFlow()

    private val _standbyStartedAtMs = MutableStateFlow(0L)
    val standbyStartedAtMs: StateFlow<Long> = _standbyStartedAtMs.asStateFlow()

    private val _isForegroundServiceRunning = MutableStateFlow(false)
    val isForegroundServiceRunning: StateFlow<Boolean> = _isForegroundServiceRunning.asStateFlow()

    private val _isTaskExecuting = MutableStateFlow(false)
    val isTaskExecuting: StateFlow<Boolean> = _isTaskExecuting.asStateFlow()

    private val _activeVirtualDisplayIds = MutableStateFlow<Set<Int>>(emptySet())
    val activeVirtualDisplayIds: StateFlow<Set<Int>> = _activeVirtualDisplayIds.asStateFlow()

    private val _isKeepAliveActive = MutableStateFlow(false)
    val isKeepAliveActive: StateFlow<Boolean> = _isKeepAliveActive.asStateFlow()

    private val _activeHandoff = MutableStateFlow<ActiveHandoffState?>(null)
    val activeHandoff: StateFlow<ActiveHandoffState?> = _activeHandoff.asStateFlow()

    private val _mirrorState = MutableStateFlow(MirrorSwitchState())
    val mirrorState: StateFlow<MirrorSwitchState> = _mirrorState.asStateFlow()

    private val _activeRelayProfileIndex = MutableStateFlow(0)
    val activeRelayProfileIndex: StateFlow<Int> = _activeRelayProfileIndex.asStateFlow()

    private val _activeRelayProfileName = MutableStateFlow<String?>(null)
    val activeRelayProfileName: StateFlow<String?> = _activeRelayProfileName.asStateFlow()

    private val _activeRelayProfileHost = MutableStateFlow<String?>(null)
    val activeRelayProfileHost: StateFlow<String?> = _activeRelayProfileHost.asStateFlow()

    private val _relayProfileCount = MutableStateFlow(0)
    val relayProfileCount: StateFlow<Int> = _relayProfileCount.asStateFlow()

    private val _autoFailoverEnabled = MutableStateFlow(false)
    val autoFailoverEnabled: StateFlow<Boolean> = _autoFailoverEnabled.asStateFlow()

    private val hostForegroundActivities = RuntimeForegroundActivities<String>()
    private val _isHostInForeground = MutableStateFlow(false)
    val isHostInForeground: StateFlow<Boolean> = _isHostInForeground.asStateFlow()

    private val activeSensitiveConfirmationCount = AtomicInteger(0)
    private val _isSensitiveConfirmationActive = MutableStateFlow(false)
    val isSensitiveConfirmationActive: StateFlow<Boolean> = _isSensitiveConfirmationActive.asStateFlow()

    @Volatile
    var foregroundPackage: String? = null
        private set

    @Volatile
    var foregroundClassName: String? = null
        private set

    private val displayWindows = ConcurrentHashMap<Int, Pair<String?, String?>>()

    @Volatile
    private var accessibilityServiceRef: WeakReference<MuseAccessibilityService>? = null

    @Volatile
    private var notificationListenerServiceRef: WeakReference<MuseNotificationListenerService>? = null

    @Volatile
    var relayTransportHook: RelayTransportHook? = null

    @Volatile
    var taskDispatcherHook: TaskDispatcherHook? = null

    @Volatile
    var uiEventReporterHook: UiEventReporterHook? = null

    @Volatile
    var notificationEventReporterHook: NotificationEventReporterHook? = null

    @Volatile
    var passwordHandoffCoordinator: PasswordHandoffCoordinator? = null

    val uiSnapshotRegistry: UiSnapshotRegistry = UiSnapshotRegistry()

    fun hydrateFromStorage(
        paused: Boolean,
        followSleeping: Boolean,
        lastMuseSeenMs: Long,
        sensitiveConfirmEnabled: Boolean = true,
        relayBundle: RelayProfileBundle? = null,
        autoFailoverEnabled: Boolean? = null,
    ) {
        _sensitiveConfirmEnabled.value = sensitiveConfirmEnabled
        if (lastMuseSeenMs > _lastMuseSeenMs.value) {
            _lastMuseSeenMs.value = lastMuseSeenMs
        }
        setPaused(paused)
        if (!paused) {
            _followModeState.value = if (followSleeping && !_isForegroundServiceRunning.value) {
                FollowModeState.SLEEPING
            } else {
                FollowModeState.STANDBY
            }
        }
        if (relayBundle != null || autoFailoverEnabled != null) {
            if (relayBundle != null) {
                syncRelayProfilesFromBundle(relayBundle, autoFailoverEnabled)
            } else if (autoFailoverEnabled != null) {
                _autoFailoverEnabled.value = autoFailoverEnabled
            }
        }
    }

    fun updateActiveRelayProfile(
        index: Int,
        name: String?,
        hostSummary: String? = null,
        profileCount: Int = if (name != null) maxOf(1, index + 1) else 0,
        secretTokens: Collection<String> = emptyList(),
    ) {
        val redacted = RelayFailoverPolicy.sanitizeReasonForLog(name, secretTokens)
        val safeName = RelayProfileNaming.sanitizeName(redacted)
        val safeHost = RelayFailoverPolicy.sanitizeReasonForLog(hostSummary, secretTokens)
            ?.take(64)
            ?.takeIf { it.isNotEmpty() }
        _activeRelayProfileIndex.value = index.coerceAtLeast(0)
        _activeRelayProfileName.value = safeName
        _activeRelayProfileHost.value = safeHost
        _relayProfileCount.value = profileCount.coerceAtLeast(0)
    }

    fun syncRelayProfilesFromBundle(
        bundle: RelayProfileBundle?,
        autoFailoverEnabled: Boolean? = null,
    ) {
        if (bundle == null) {
            _activeRelayProfileIndex.value = 0
            _activeRelayProfileName.value = null
            _activeRelayProfileHost.value = null
            _relayProfileCount.value = 0
        } else {
            val active = bundle.activeProfile()
            val secrets = bundle.profiles.map { it.deviceToken }
            val fallbackName = "中继 ${bundle.activeIndex + 1}"
            val safeName = RelayProfileNaming.sanitizeName(
                RelayFailoverPolicy.sanitizeReasonForLog(active.name, secrets),
            ) ?: fallbackName
            _activeRelayProfileIndex.value = bundle.activeIndex
            _activeRelayProfileName.value = safeName
            _activeRelayProfileHost.value = active.hostSummary()
            _relayProfileCount.value = bundle.profiles.size
        }
        if (autoFailoverEnabled != null) {
            _autoFailoverEnabled.value = autoFailoverEnabled
        }
    }

    fun setAutoFailoverEnabled(enabled: Boolean) {
        _autoFailoverEnabled.value = enabled
    }

    fun setSensitiveConfirmEnabled(enabled: Boolean) {
        _sensitiveConfirmEnabled.value = enabled
    }

    fun setPaused(paused: Boolean) {
        _isPaused.value = paused
        if (paused) {
            _followModeState.value = FollowModeState.PAUSED
            _connectionState.value = ConnectionState.USER_PAUSED
            _connectionDetail.value = "已一键停用（已立即断开连接，绝不自动重连）"
            relayTransportHook?.stop("user_paused")
        } else {
            val hookState = relayTransportHook?.currentState()
            _connectionState.value = if (hookState == null || hookState == ConnectionState.USER_PAUSED) {
                ConnectionState.DISCONNECTED
            } else {
                hookState
            }
            if (_followModeState.value == FollowModeState.PAUSED) {
                _followModeState.value = FollowModeState.STANDBY
            }
        }
    }

    fun recordMuseSeen(timestampMs: Long) {
        if (timestampMs > _lastMuseSeenMs.value) {
            _lastMuseSeenMs.value = timestampMs
        }
    }

    fun markFollowStandby(nowMs: Long = System.currentTimeMillis()) {
        if (_isPaused.value) {
            _followModeState.value = FollowModeState.PAUSED
            return
        }
        _followModeState.value = FollowModeState.STANDBY
        if (nowMs > _standbyStartedAtMs.value) {
            _standbyStartedAtMs.value = nowMs
        }
    }

    fun enterFollowSleep() {
        if (_isPaused.value) {
            _followModeState.value = FollowModeState.PAUSED
            return
        }
        _followModeState.value = FollowModeState.SLEEPING
    }

    fun setForegroundServiceRunning(running: Boolean) {
        _isForegroundServiceRunning.value = running
    }

    fun setTaskExecuting(executing: Boolean) {
        _isTaskExecuting.value = executing
    }

    fun setActiveVirtualDisplays(displayIds: Set<Int>) {
        _activeVirtualDisplayIds.value = displayIds.toSet()
    }

    fun setKeepAliveActive(active: Boolean) {
        _isKeepAliveActive.value = active
    }

    fun setActiveHandoff(state: ActiveHandoffState?) {
        _activeHandoff.value = state
    }

    fun setMirrorState(state: MirrorSwitchState) {
        _mirrorState.value = state
    }

    fun onHostActivityResumed(activityToken: String, onMainDisplay: Boolean = true) {
        _isHostInForeground.value = hostForegroundActivities.resume(activityToken, onMainDisplay)
    }

    fun onHostActivityPausedOrStopped(activityToken: String) {
        _isHostInForeground.value = hostForegroundActivities.remove(activityToken)
    }

    fun beginSensitiveConfirmation() {
        val count = activeSensitiveConfirmationCount.incrementAndGet()
        _isSensitiveConfirmationActive.value = count > 0
    }

    fun endSensitiveConfirmation() {
        val count = activeSensitiveConfirmationCount.updateAndGet { prev -> (prev - 1).coerceAtLeast(0) }
        _isSensitiveConfirmationActive.value = count > 0
    }

    fun hasActiveVirtualDisplay(): Boolean = _activeVirtualDisplayIds.value.isNotEmpty()

    fun hasActiveTaskOrVirtualDisplay(): Boolean =
        _isTaskExecuting.value ||
            _activeVirtualDisplayIds.value.isNotEmpty() ||
            _isKeepAliveActive.value ||
            _activeHandoff.value != null

    fun updateConnectionState(state: ConnectionState, detail: String? = null) {
        if (_isPaused.value && state != ConnectionState.USER_PAUSED) {
            _connectionState.value = ConnectionState.USER_PAUSED
            _connectionDetail.value = "已一键停用（已立即断开连接，绝不自动重连）"
            return
        }
        _connectionState.value = state
        if (detail != null) {
            _connectionDetail.value = detail
        }
    }

    fun registerAccessibilityService(service: MuseAccessibilityService) {
        accessibilityServiceRef = WeakReference(service)
        _accessibilityConnected.value = true
    }

    fun unregisterAccessibilityService(service: MuseAccessibilityService) {
        if (accessibilityServiceRef?.get() === service) {
            accessibilityServiceRef = null
        }
        _accessibilityConnected.value = false
    }

    fun currentAccessibilityService(): MuseAccessibilityService? = accessibilityServiceRef?.get()

    fun registerNotificationListenerService(service: MuseNotificationListenerService) {
        notificationListenerServiceRef = WeakReference(service)
        _notificationListenerConnected.value = true
    }

    fun unregisterNotificationListenerService(service: MuseNotificationListenerService) {
        if (notificationListenerServiceRef?.get() === service) {
            notificationListenerServiceRef = null
        }
        _notificationListenerConnected.value = false
    }

    fun currentNotificationListenerService(): MuseNotificationListenerService? = notificationListenerServiceRef?.get()

    fun updateForegroundWindow(packageName: String?, className: String?) {
        if (!packageName.isNullOrBlank()) {
            foregroundPackage = packageName
        }
        if (!className.isNullOrBlank()) {
            foregroundClassName = className
        }
    }

    fun updateDisplayWindow(displayId: Int, packageName: String?, className: String?) {
        if (displayId < 0) return
        val prev = displayWindows[displayId]
        val nextPkg = packageName?.takeIf { it.isNotBlank() } ?: prev?.first
        val nextCls = className?.takeIf { it.isNotBlank() } ?: prev?.second
        if (nextPkg != null || nextCls != null) {
            displayWindows[displayId] = nextPkg to nextCls
        }
    }

    fun getDisplayWindow(displayId: Int): Pair<String?, String?>? = displayWindows[displayId]

    fun clearDisplayWindow(displayId: Int) {
        if (displayId > 0) {
            displayWindows.remove(displayId)
        }
    }

    fun clearVirtualDisplayWindows(): Int {
        val keys = displayWindows.keys.filter { it > 0 }
        var removed = 0
        for (key in keys) {
            if (displayWindows.remove(key) != null) {
                removed++
            }
        }
        return removed
    }
}
