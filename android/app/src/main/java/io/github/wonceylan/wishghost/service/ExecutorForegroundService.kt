package io.github.wonceylan.wishghost.service

import android.app.ActivityOptions
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.view.Display
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import io.github.wonceylan.wishghost.R
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.config.RelayProfileSwitchResult
import io.github.wonceylan.wishghost.config.RelaySwitchNotificationSpec
import io.github.wonceylan.wishghost.crypto.AndroidKeystorePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.SharedPrefsEventSeqStore
import io.github.wonceylan.wishghost.crypto.SharedPrefsReplayStore
import io.github.wonceylan.wishghost.dhizuku.DhizukuAppActionHandlers
import io.github.wonceylan.wishghost.dhizuku.DhizukuManager
import io.github.wonceylan.wishghost.dhizuku.DhizukuOperationResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuStatus
import io.github.wonceylan.wishghost.executor.AndroidOperationActionExecutor
import io.github.wonceylan.wishghost.executor.AndroidReadOnlyActionExecutor
import io.github.wonceylan.wishghost.executor.AppLifecycleActionHandlers
import io.github.wonceylan.wishghost.executor.FileTransferActionHandlers
import io.github.wonceylan.wishghost.executor.SystemControlActionHandlers
import io.github.wonceylan.wishghost.executor.TaskExecutionEngine
import io.github.wonceylan.wishghost.executor.TokenRotationActionHandlers
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.SharedPrefsDangerousPermissionSwitchStore
import io.github.wonceylan.wishghost.guard.SharedPrefsLowRiskWhitelistStore
import io.github.wonceylan.wishghost.mirror.AndroidDirectOverlaySurfaceBridge
import io.github.wonceylan.wishghost.mirror.HybridMirrorSessionBackend
import io.github.wonceylan.wishghost.mirror.LocalH264OverlayDecoder
import io.github.wonceylan.wishghost.mirror.MirrorFloatingWindowManager
import io.github.wonceylan.wishghost.mirror.MirrorOverlayRenderMode
import io.github.wonceylan.wishghost.mirror.MirrorRuntimePhase
import io.github.wonceylan.wishghost.mirror.MirrorSwitchCoordinator
import io.github.wonceylan.wishghost.mirror.MirrorSwitchPolicy
import io.github.wonceylan.wishghost.mirror.MirrorSwitchState
import io.github.wonceylan.wishghost.mirror.NoOpMirrorSinkFactory
import io.github.wonceylan.wishghost.mirror.RelayMirrorSinkFactory
import io.github.wonceylan.wishghost.mirror.SharedPrefsMirrorSwitchStore
import io.github.wonceylan.wishghost.mirror.ShizukuMirrorSessionBackend
import io.github.wonceylan.wishghost.ocr.MlKitChineseOcrEngine
import io.github.wonceylan.wishghost.program.AndroidProgramTriggerAlarmBackend
import io.github.wonceylan.wishghost.program.EncryptedProgramTriggerEventSender
import io.github.wonceylan.wishghost.program.FileGuardedProgramStore
import io.github.wonceylan.wishghost.program.FileProgramTriggerStore
import io.github.wonceylan.wishghost.program.ProgramTriggerCoordinator
import io.github.wonceylan.wishghost.shizuku.DestroyAllStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import java.io.File
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.UserServiceBindState
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayDestroyAllReport
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayPauseDestroyCoordinator
import io.github.wonceylan.wishghost.transport.RelayWebSocketClient
import io.github.wonceylan.wishghost.ui.AndroidSensitiveConfirmationPrompter
import io.github.wonceylan.wishghost.ui.MainActivity
import io.github.wonceylan.wishghost.update.SelfUpdateActionHandlers
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 本地常驻前景服务：
 * - 托管 OkHttp WSS 长连接客户端（RelayWebSocketClient）与 E2EE 只读任务执行引擎（TaskExecutionEngine）；
 * - 实时在常驻通知栏展示当前连接状态与心跳/休眠详情；
 * - 提供最高优先级「一键停用 / 恢复启用」通知栏快捷操作，停用即刻断连且绝不自动重连。
 */
class ExecutorForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private lateinit var configStore: EncryptedPairingConfigStore
    private lateinit var auditStore: SqliteAuditLogStore
    private lateinit var phoneKeys: AndroidKeystorePhoneKeyProvider
    private lateinit var replayStore: SharedPrefsReplayStore
    private lateinit var eventSeqStore: SharedPrefsEventSeqStore
    private lateinit var taskEngine: TaskExecutionEngine
    private lateinit var relayFailoverCoordinator: RelayFailoverCoordinator
    private lateinit var relayClient: RelayWebSocketClient
    private lateinit var uiChangeReporter: UiChangeEventReporter
    private lateinit var notificationWhitelistStore: SharedPrefsNotificationWhitelistStore
    private lateinit var lowRiskWhitelistStore: SharedPrefsLowRiskWhitelistStore
    private lateinit var dangerousPermissionSwitchStore: SharedPrefsDangerousPermissionSwitchStore
    private lateinit var mirrorSwitchStore: SharedPrefsMirrorSwitchStore
    private lateinit var mirrorBackend: ShizukuMirrorSessionBackend
    private lateinit var mirrorFloatingWindowManager: MirrorFloatingWindowManager
    private lateinit var hybridMirrorBackend: HybridMirrorSessionBackend<android.view.Surface>
    private lateinit var mirrorSwitchCoordinator: MirrorSwitchCoordinator
    private var dangerousSwitchAuditLoggerRef: ((String, String, Boolean, String) -> Unit)? = null
    private var runtimeAuditLogHookRef: ((String, String, String, String) -> Unit)? = null
    private lateinit var sensitiveConfirmGate: SensitiveConfirmationGate
    private lateinit var notificationEventReporter: NotificationEventReporter
    private lateinit var powerManager: PowerManager
    private lateinit var keepAliveController: TaskKeepAliveController
    private lateinit var passwordHandoffCoordinator: PasswordHandoffCoordinator
    private lateinit var programStore: FileGuardedProgramStore
    private lateinit var programTriggerStore: FileProgramTriggerStore
    private lateinit var programTriggerCoordinator: ProgramTriggerCoordinator
    private lateinit var ocrEngine: MlKitChineseOcrEngine
    private lateinit var virtualDisplayHandlers: VirtualDisplayActionHandlers

    private var notificationObserverJob: Job? = null
    private var followModeCheckJob: Job? = null
    private var shizukuObserverJob: Job? = null
    private var pauseDestroyJob: Job? = null
    private var stopServiceJob: Job? = null
    private var mirrorTickJob: Job? = null
    private var mirrorVisibilityObserverJob: Job? = null
    private val mirrorTickLock = Any()

    private val shizukuUserServiceLostListener: (String) -> Unit = { reason ->
        cleanupOnShizukuUserServiceLost(reason)
    }

    @Volatile
    private var isStoppingForFollowSleep: Boolean = false

    override fun onCreate() {
        super.onCreate()
        configStore = EncryptedPairingConfigStore(this)
        auditStore = SqliteAuditLogStore(this)
        val runtimeAuditHook: (String, String, String, String) -> Unit =
            { taskId, action, resultCode, summary ->
                runCatching {
                    auditStore.append(
                        taskId = taskId,
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = false,
                        summary = summary,
                    )
                }
            }
        runtimeAuditLogHookRef = runtimeAuditHook
        ExecutorRuntimeState.auditLogHook = runtimeAuditHook
        phoneKeys = AndroidKeystorePhoneKeyProvider(this)
        replayStore = SharedPrefsReplayStore(this)
        eventSeqStore = SharedPrefsEventSeqStore(this)
        powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
        keepAliveController = TaskKeepAliveController(
            wakeLockBackend = AndroidWakeLockLeaseBackend(this),
            auditLogger = { action, resultCode, summary ->
                runCatching {
                    auditStore.append(
                        taskId = "keepalive",
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = false,
                        summary = summary,
                    )
                }
            },
            onStateChanged = { snapshot ->
                ExecutorRuntimeState.setActiveVirtualDisplays(snapshot.activeVirtualDisplayIds)
                ExecutorRuntimeState.setKeepAliveActive(snapshot.isActive)
                ExecutorRuntimeState.relayTransportHook?.onKeepAliveStateChanged()
            },
            scope = serviceScope,
        )

        lowRiskWhitelistStore = SharedPrefsLowRiskWhitelistStore(this)
        val dangerousSwitchAuditLogger: (String, String, Boolean, String) -> Unit =
            { action, resultCode, localRequiresApproval, summary ->
                runCatching {
                    auditStore.append(
                        taskId = "dangerous-switch",
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = localRequiresApproval,
                        summary = summary,
                    )
                }
            }
        dangerousSwitchAuditLoggerRef = dangerousSwitchAuditLogger
        dangerousPermissionSwitchStore = SharedPrefsDangerousPermissionSwitchStore(
            context = this,
            auditLogger = dangerousSwitchAuditLogger,
            bindToGlobalCache = true,
        )
        DangerousPermissionSwitches.auditLogger = dangerousSwitchAuditLogger

        // 围观镜像开关协调器（支持手机主屏悬浮窗本地直渲染 + 可选盲中继 H.264 加密推流）
        // 默认关零开销：未开启时不创建悬浮窗、编码器、解码器、EGL、管道、Sink 或后台线程。
        mirrorSwitchStore = SharedPrefsMirrorSwitchStore(this)
        mirrorBackend = ShizukuMirrorSessionBackend(
            onUnexpectedStop = { displayId, reason ->
                if (::mirrorSwitchCoordinator.isInitialized) {
                    val stillTracked = ExecutorRuntimeState.activeVirtualDisplayIds.value.contains(displayId)
                    if (!stillTracked) {
                        // 虚拟副屏已销毁触发的管道 EOF：保持开关并进入等待重建，不误关用户开关
                        mirrorSwitchCoordinator.onVirtualDisplayDestroyed(displayId)
                    } else {
                        mirrorSwitchCoordinator.disable(
                            reason = "mirror_pipe_closed:$reason",
                            source = MirrorSwitchPolicy.SOURCE_LIFECYCLE,
                        )
                    }
                }
            },
        )
        mirrorFloatingWindowManager = MirrorFloatingWindowManager(
            context = this,
            onSurfaceReady = { surfaceHandle ->
                serviceScope.launch(Dispatchers.IO) {
                    if (::hybridMirrorBackend.isInitialized) {
                        hybridMirrorBackend.onOverlaySurfaceAvailable(surfaceHandle)
                    }
                }
            },
            onSurfaceDestroyed = {
                serviceScope.launch(Dispatchers.IO) {
                    if (::hybridMirrorBackend.isInitialized) {
                        hybridMirrorBackend.onOverlaySurfaceDestroyed("overlay_surface_destroyed")
                    }
                }
            },
            onCloseRequested = {
                serviceScope.launch(Dispatchers.IO) {
                    if (!::mirrorSwitchCoordinator.isInitialized) return@launch
                    // 停止按钮语义：直接关闭围观镜像开关（敏感确认进行中 coordinator 内部硬拦截）
                    mirrorSwitchCoordinator.disable(
                        reason = MirrorSwitchPolicy.STOP_REASON_OVERLAY_CLOSE,
                        source = MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY,
                    )
                }
            },
            onPauseToggleRequested = {
                serviceScope.launch(Dispatchers.IO) {
                    if (!::mirrorSwitchCoordinator.isInitialized) return@launch
                    // 暂停按钮语义：暂停/恢复镜像显示与推流，绝不销毁虚拟副屏；敏感确认进行中硬拦截
                    mirrorSwitchCoordinator.togglePause(
                        source = MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY,
                    )
                }
            },
            backendLastErrorProvider = {
                if (::mirrorSwitchCoordinator.isInitialized) {
                    mirrorSwitchCoordinator.currentState().lastError
                } else {
                    null
                }
            },
        )
        mirrorFloatingWindowManager.onHostForegroundChanged(ExecutorRuntimeState.isHostInForeground.value)
        mirrorFloatingWindowManager.onSensitiveConfirmationChanged(ExecutorRuntimeState.isSensitiveConfirmationActive.value)
        val relaySinkFactory = RelayMirrorSinkFactory(
            pairingConfigProvider = { configStore.load() },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            envelopeSender = { rawEnvelopeJson ->
                if (::relayClient.isInitialized) relayClient.sendEnvelope(rawEnvelopeJson) else false
            },
            canSendProvider = {
                ::relayClient.isInitialized && relayClient.isConnected()
            },
            onRequestKeyFrame = { displayId ->
                mirrorBackend.requestKeyFrame(displayId)
            },
        )
        hybridMirrorBackend = HybridMirrorSessionBackend(
            pipeBackend = mirrorBackend,
            directOverlayBridge = AndroidDirectOverlaySurfaceBridge(),
            overlayEnabledProvider = { mirrorSwitchStore.loadSnapshot().overlayEnabled },
            relayPushEnabledProvider = { mirrorSwitchStore.loadSnapshot().relayPushEnabled },
            overlayPermissionGrantedProvider = { mirrorFloatingWindowManager.hasOverlayPermission() },
            overlaySurfaceProvider = { mirrorFloatingWindowManager.currentSurfaceHandle() },
            localDecoderSinkFactory = { displayId, config, surfaceHandle, onFirstFrame, onErr ->
                LocalH264OverlayDecoder(
                    displayId = displayId,
                    width = config.width,
                    height = config.height,
                    outputSurface = surfaceHandle.surface,
                    onFirstFrameRendered = onFirstFrame,
                    onError = onErr,
                )
            },
            relaySinkFactory = relaySinkFactory,
            onOverlayRenderModeChanged = { displayId, mode, err ->
                mirrorFloatingWindowManager.onRenderModeChanged(displayId, mode, err)
                if (::mirrorSwitchCoordinator.isInitialized) {
                    mirrorSwitchCoordinator.updateOverlayStatus(
                        permissionGranted = mirrorFloatingWindowManager.hasOverlayPermission(),
                        renderMode = mode,
                        error = err,
                        displayId = displayId,
                    )
                }
            },
            onOverlayFirstFrame = { displayId ->
                mirrorFloatingWindowManager.onFirstFrameRendered(
                    displayId = displayId,
                    mode = MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE,
                )
            },
            onRequestPipeKeyFrame = { displayId ->
                mirrorBackend.requestKeyFrame(displayId)
            },
        )
        mirrorSwitchCoordinator = MirrorSwitchCoordinator(
            store = mirrorSwitchStore,
            backend = hybridMirrorBackend,
            sinkFactory = NoOpMirrorSinkFactory,
            activeVirtualDisplayProvider = {
                val localId = ExecutorRuntimeState.activeVirtualDisplayIds.value.firstOrNull { it > 0 }
                if (localId != null) {
                    localId
                } else if (android.os.Looper.myLooper() != android.os.Looper.getMainLooper()) {
                    when (val res = runCatching { ShizukuManager.getActiveDisplayIds() }.getOrNull()) {
                        is ShizukuOperationResult.Success -> res.value.firstOrNull { it > 0 }
                        else -> null
                    }
                } else {
                    null
                }
            },
            auditLogger = { action, resultCode, localRequiresApproval, summary ->
                runCatching {
                    auditStore.append(
                        taskId = "mirror-switch",
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = localRequiresApproval,
                        summary = summary,
                    )
                }
            },
            onStateChanged = { nextState ->
                val withPerm = nextState.copy(
                    overlayPermissionGranted = mirrorFloatingWindowManager.hasOverlayPermission(),
                )
                ExecutorRuntimeState.setMirrorState(withPerm)
                mirrorFloatingWindowManager.syncState(
                    switchEnabled = withPerm.enabled,
                    overlayChannelEnabled = withPerm.overlayEnabled,
                    activeDisplayId = withPerm.activeDisplayId,
                    lastError = withPerm.lastError,
                    isPaused = withPerm.runtimePhase == MirrorRuntimePhase.PAUSED,
                )
                updateMirrorNotificationAndTimer(withPerm)
            },
            sensitiveConfirmationActiveProvider = {
                ExecutorRuntimeState.isSensitiveConfirmationActive.value
            },
        )
        if (mirrorSwitchCoordinator.currentState().enabled &&
            mirrorSwitchCoordinator.currentState().runtimePhase == MirrorRuntimePhase.WAITING_FOR_DISPLAY
        ) {
            serviceScope.launch(Dispatchers.IO) {
                mirrorSwitchCoordinator.retryIfNeeded()
            }
        }
        sensitiveConfirmGate = SensitiveConfirmationGate(
            isEnabledProvider = {
                ExecutorRuntimeState.sensitiveConfirmEnabled.value && configStore.isSensitiveConfirmEnabled()
            },
            screenCanPromptProvider = {
                AndroidSensitiveConfirmationPrompter.isMainScreenReadyForPrompt(this)
            },
            prompter = AndroidSensitiveConfirmationPrompter { this },
            appNameResolver = { pkg -> AndroidSensitiveConfirmationPrompter.resolveAppLabel(this, pkg) },
            auditLogger = { action, resultCode, localRequiresApproval, summary ->
                runCatching {
                    auditStore.append(
                        taskId = "sensitive-confirm",
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = localRequiresApproval,
                        summary = summary,
                    )
                }
            },
            lowRiskWhitelistProvider = { lowRiskWhitelistStore.getWhitelist() },
            sessionGrantManager = SensitiveConfirmationGate.defaultSessionGrantManager,
            onConfirmationActiveChanged = { active ->
                if (::mirrorFloatingWindowManager.isInitialized) {
                    mirrorFloatingWindowManager.onSensitiveConfirmationChanged(active)
                }
            },
        )

        relayFailoverCoordinator = RelayFailoverCoordinator(
            storage = configStore,
            isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            isHibernatingProvider = {
                ::relayClient.isInitialized && relayClient.isHibernatingNow()
            },
            onSwitchNotification = { spec -> postRelaySwitchNotification(spec) },
            auditLogger = { action, resultCode, summary ->
                runCatching {
                    auditStore.append(
                        taskId = "relay-failover",
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = false,
                        summary = summary,
                    )
                }
            },
            onReconnectWithConfig = { nextConfig ->
                if (!ExecutorRuntimeState.isPaused.value && !configStore.isPaused() &&
                    ::relayClient.isInitialized
                ) {
                    relayClient.start(nextConfig)
                }
            },
            autoFailoverFastCheckProvider = { ExecutorRuntimeState.autoFailoverEnabled.value },
        )

        relayClient = RelayWebSocketClient(
            context = this,
            scope = serviceScope,
            isAutoFailoverEnabledProvider = { ExecutorRuntimeState.autoFailoverEnabled.value },
            onConnectedFailoverReset = { transform ->
                relayFailoverCoordinator.onConnected(transform)
            },
            onConnectionFailure = { reason, hasNetwork ->
                relayFailoverCoordinator.onConnectionFailure(reason, hasNetwork)
            },
            relayProfileLookupProvider = { normalizedKey ->
                val bundle = configStore.loadBundle()
                if (bundle != null) {
                    val idx = bundle.profiles.indexOfFirst { profile ->
                        io.github.wonceylan.wishghost.config.RelayProfileNaming.normalizeRelayUrlKey(profile.relayUrl) == normalizedKey
                    }
                    if (idx >= 0) bundle.pairingConfigAt(idx) else null
                } else {
                    null
                }
            },
        )

        passwordHandoffCoordinator = PasswordHandoffCoordinator(
            isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            eventSender = EncryptedHandoffEventSender(
                configProvider = { configStore.load() },
                phoneKeys = phoneKeys,
                eventSeqStore = eventSeqStore,
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
                envelopeSender = { rawEnvelopeJson -> relayClient.sendEnvelope(rawEnvelopeJson) },
                canSendProvider = { relayClient.isConnected() },
            ),
            bringToMainDisplay = { pkg, _ -> bringPackageToMainDisplay(pkg) },
            onHandoffStateChanged = { state ->
                ExecutorRuntimeState.setActiveHandoff(state)
                updateHandoffNotification(state)
                ExecutorRuntimeState.relayTransportHook?.onKeepAliveStateChanged()
            },
            auditLogger = { taskId, action, resultCode, localRequiresApproval, summary ->
                runCatching {
                    auditStore.append(
                        taskId = taskId,
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = localRequiresApproval,
                        summary = summary,
                    )
                }
            },
        )

        ocrEngine = MlKitChineseOcrEngine()

        programStore = FileGuardedProgramStore(AndroidProgramTriggerAlarmBackend.programStoreDir(this))
        programTriggerStore = FileProgramTriggerStore(AndroidProgramTriggerAlarmBackend.triggerStoreDir(this))
        programTriggerCoordinator = ProgramTriggerCoordinator(
            programStore = programStore,
            triggerStore = programTriggerStore,
            alarmBackend = AndroidProgramTriggerAlarmBackend(this),
            eventSender = EncryptedProgramTriggerEventSender(
                configProvider = { configStore.load() },
                phoneKeys = phoneKeys,
                eventSeqStore = eventSeqStore,
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
                envelopeSender = { rawEnvelopeJson ->
                    if (::relayClient.isInitialized) relayClient.sendEnvelope(rawEnvelopeJson) else false
                },
                canSendProvider = {
                    ::relayClient.isInitialized && relayClient.isConnected()
                },
            ),
            isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            auditLogger = { tId, act, resCode, reqApproval, redacted, sum ->
                runCatching {
                    auditStore.append(
                        taskId = tId,
                        action = act,
                        resultCode = resCode,
                        localRequiresApproval = reqApproval,
                        redactedCount = redacted,
                        summary = sum,
                    )
                }
            },
            programRunner = { tId, progName, progArgs, trigVars ->
                kotlinx.coroutines.runBlocking {
                    taskEngine.executeTriggeredProgram(
                        taskId = tId,
                        programName = progName,
                        args = progArgs,
                        triggerContextVars = trigVars,
                    )
                }
            },
            asyncDispatcher = { block ->
                serviceScope.launch(Dispatchers.IO) { block() }
            },
        )

        virtualDisplayHandlers = VirtualDisplayActionHandlers(
            onVirtualDisplayCreated = { displayId ->
                keepAliveController.onVirtualDisplayCreated(displayId)
                if (::mirrorFloatingWindowManager.isInitialized) {
                    mirrorFloatingWindowManager.onVirtualDisplayCreated(displayId)
                }
                if (::mirrorSwitchCoordinator.isInitialized) {
                    mirrorSwitchCoordinator.onVirtualDisplayCreated(displayId)
                }
            },
            onVirtualDisplayDestroyed = { displayId ->
                keepAliveController.onVirtualDisplayDestroyed(displayId)
                if (::mirrorFloatingWindowManager.isInitialized) {
                    mirrorFloatingWindowManager.onVirtualDisplayDestroyed(displayId)
                }
                if (::mirrorSwitchCoordinator.isInitialized) {
                    mirrorSwitchCoordinator.onVirtualDisplayDestroyed(displayId)
                }
            },
            sensitiveConfirmGate = sensitiveConfirmGate,
            passwordHandoffCoordinator = passwordHandoffCoordinator,
            ocrEngine = ocrEngine,
            auditLogger = { action, resultCode, summary ->
                runCatching {
                    auditStore.append(
                        taskId = "vd-lifecycle",
                        action = action,
                        resultCode = resultCode,
                        localRequiresApproval = false,
                        summary = summary,
                    )
                }
            },
        )

        taskEngine = TaskExecutionEngine(
            configProvider = { configStore.load() },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditStore,
            actionExecutor = AndroidReadOnlyActionExecutor(
                context = this,
                ocrEngine = ocrEngine,
            ),
            isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            wakeLockManager = keepAliveController,
            operationExecutor = AndroidOperationActionExecutor(
                contextProvider = { this.applicationContext },
                sensitiveConfirmGate = sensitiveConfirmGate,
                passwordHandoffCoordinator = passwordHandoffCoordinator,
                ocrEngine = ocrEngine,
            ),
            onTaskExecutionStateChanged = { executing ->
                ExecutorRuntimeState.setTaskExecuting(executing)
                FollowModePolicy.renewStandbyOnTaskActivity(
                    isPaused = ExecutorRuntimeState.isPaused.value || configStore.isPaused(),
                    followModeState = ExecutorRuntimeState.followModeState.value,
                    nowMs = System.currentTimeMillis(),
                    markFollowStandby = { ts -> ExecutorRuntimeState.markFollowStandby(ts) },
                )
                if (!executing) {
                    ExecutorRuntimeState.relayTransportHook?.onKeepAliveStateChanged()
                }
            },
            onUiTaskExecutionStateChanged = { uiExecuting ->
                ExecutorRuntimeState.setUiTaskExecuting(uiExecuting)
            },
            onQueueStatusChanged = { currentAction, queueDepth ->
                ExecutorRuntimeState.updateTaskQueueState(
                    currentAction = currentAction,
                    queueDepth = queueDepth,
                    activeTaskStartedAtMs = taskEngine.activeTaskStartedAtMs(),
                    oldestQueuedTaskAtMs = taskEngine.oldestQueuedTaskAtMs(),
                )
            },
            virtualDisplayExecutor = virtualDisplayHandlers,
            selfUpdateExecutor = SelfUpdateActionHandlers.createAndroid(
                context = this,
                configProvider = { configStore.load() },
                bundleProvider = { configStore.loadBundle() },
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
            tokenRotateExecutor = TokenRotationActionHandlers(
                configSaver = { updated -> configStore.save(updated) },
                onRotatedReconnect = { updated ->
                    serviceScope.launch {
                        // 先让当前 WSS 连接完成 task.response 回包，再使用新令牌重连
                        delay(250L)
                        if (!ExecutorRuntimeState.isPaused.value && !configStore.isPaused()) {
                            val latest = configStore.load() ?: updated
                            relayClient.start(latest)
                        }
                    }
                },
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
            programStore = programStore,
            programTriggerCoordinator = programTriggerCoordinator,
            passwordHandoffCoordinator = passwordHandoffCoordinator,
            dhizukuAppExecutor = DhizukuAppActionHandlers.createAndroid(
                context = this,
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
            fileTransferExecutor = FileTransferActionHandlers.createAndroid(
                context = this,
                sensitiveConfirmGate = sensitiveConfirmGate,
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
            appLifecycleExecutor = AppLifecycleActionHandlers.createAndroid(
                context = this,
                sensitiveConfirmGate = sensitiveConfirmGate,
                isAppPackageOpsEnabledProvider = {
                    ExecutorRuntimeState.appPackageOpsEnabled.value && configStore.isAppPackageOpsEnabled()
                },
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
            systemControlExecutor = SystemControlActionHandlers.createAndroid(
                context = this,
                sensitiveConfirmGate = sensitiveConfirmGate,
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
            highRiskExecutor = io.github.wonceylan.wishghost.executor.HighRiskActionHandlers.createAndroid(
                context = this,
                sensitiveConfirmGate = sensitiveConfirmGate,
                switchEnabledProvider = { category ->
                    ExecutorRuntimeState.isHighRiskSwitchEnabled(category) &&
                        configStore.isHighRiskSwitchEnabled(category)
                },
                wipeArmManager = ExecutorRuntimeState.wipeArmStateManager,
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
            foregroundWindowInspector = {
                ExecutorRuntimeState.currentAccessibilityService()?.inspectForegroundWindow()
            },
        )
        uiChangeReporter = UiChangeEventReporter(
            configProvider = { configStore.load() },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditStore,
            isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            envelopeSender = { rawEnvelopeJson -> relayClient.sendEnvelope(rawEnvelopeJson) },
            scope = serviceScope,
            canSendProvider = { relayClient.isConnected() },
        )
        notificationWhitelistStore = SharedPrefsNotificationWhitelistStore(this)
        notificationEventReporter = NotificationEventReporter(
            configProvider = { configStore.load() },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditStore,
            whitelistProvider = { notificationWhitelistStore.getWhitelist() },
            isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            envelopeSender = { rawEnvelopeJson -> relayClient.sendEnvelope(rawEnvelopeJson) },
            scope = serviceScope,
            canSendProvider = { relayClient.isConnected() },
        )

        ExecutorRuntimeState.taskDispatcherHook = taskEngine
        ExecutorRuntimeState.relayTransportHook = relayClient
        ExecutorRuntimeState.uiEventReporterHook = uiChangeReporter
        ExecutorRuntimeState.notificationEventReporterHook = notificationEventReporter
        ExecutorRuntimeState.passwordHandoffCoordinator = passwordHandoffCoordinator
        ExecutorRuntimeState.programTriggerRuntimeHook = programTriggerCoordinator
        ExecutorRuntimeState.setForegroundServiceRunning(true)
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

        ensureNotificationChannel()
        ShizukuManager.addUserServiceLostListener(shizukuUserServiceLostListener)
        ShizukuManager.initialize(this)
        DhizukuManager.initialize(this)
        prewarmShizukuUserServiceAsync()
        syncDhizukuUninstallProtectionAsync()
        runCatching { programTriggerCoordinator.restoreScheduledAlarms() }
        ensureBackgroundWatchers()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_EMERGENCY_PAUSE -> {
                isStoppingForFollowSleep = false
                configStore.setPaused(true)
                ExecutorRuntimeState.setPaused(true)
                passwordHandoffCoordinator.cancelForPause()
                updateHandoffNotification(null)
                if (::mirrorFloatingWindowManager.isInitialized) {
                    mirrorFloatingWindowManager.close(MirrorSwitchPolicy.STOP_REASON_USER_PAUSED)
                }
                if (::mirrorSwitchCoordinator.isInitialized) {
                    mirrorSwitchCoordinator.disable(
                        reason = MirrorSwitchPolicy.STOP_REASON_USER_PAUSED,
                        source = MirrorSwitchPolicy.SOURCE_LIFECYCLE,
                    )
                }
                uiChangeReporter.onPaused()
                notificationEventReporter.onPaused()
                relayClient.stop("user_paused")
                sensitiveConfirmGate.clearAllSessions("user_paused")
                if (pauseDestroyJob?.isActive != true) {
                    pauseDestroyJob = serviceScope.launch(Dispatchers.IO) {
                        val report = executeDestroyAllVirtualDisplays("user_paused")
                        if (ExecutorRuntimeState.isPaused.value || configStore.isPaused()) {
                            keepAliveController.clearVirtualDisplays("user_paused")
                            virtualDisplayHandlers.clearVirtualDisplayState("user_paused")
                        }
                        runCatching {
                            auditStore.append(
                                taskId = "vd-lifecycle",
                                action = VirtualDisplayPauseDestroyCoordinator.ACTION_DISPLAY_DESTROY_ALL,
                                resultCode = report.auditCode,
                                localRequiresApproval = false,
                                summary = report.auditSummary,
                            )
                        }
                        runCatching {
                            auditStore.append(
                                taskId = "local-control",
                                action = "control.pause",
                                resultCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                                localRequiresApproval = false,
                                summary = "触发一键停用，已立即断开 WSS 连接；${report.auditSummary}",
                            )
                        }
                    }
                }
            }
            ACTION_RESUME -> {
                isStoppingForFollowSleep = false
                configStore.setPaused(false)
                configStore.setFollowSleeping(false)
                ExecutorRuntimeState.setPaused(false)
                ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
                auditStore.append(
                    taskId = "local-control",
                    action = "control.resume",
                    resultCode = ErrorCodes.OK,
                    localRequiresApproval = false,
                    summary = "恢复执行器启用状态",
                )
                ensureBackgroundWatchers()
                syncTransportWithConfig()
            }
            ACTION_MUSE_FOREGROUND -> {
                val paused = configStore.isPaused() || ExecutorRuntimeState.isPaused.value
                if (paused) {
                    ExecutorRuntimeState.setPaused(true)
                    relayClient.stop("user_paused")
                } else {
                    isStoppingForFollowSleep = false
                    val wasSleeping = configStore.isFollowSleeping() ||
                        ExecutorRuntimeState.followModeState.value == FollowModeState.SLEEPING
                    configStore.setFollowSleeping(false)
                    ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
                    ensureBackgroundWatchers()
                    val currentConnState = relayClient.currentState()
                    if (currentConnState == ConnectionState.DISCONNECTED ||
                        currentConnState == ConnectionState.USER_PAUSED ||
                        currentConnState == ConnectionState.HIBERNATING_SCREEN_OFF
                    ) {
                        syncTransportWithConfig()
                    }
                    if (wasSleeping) {
                        auditStore.append(
                            taskId = "follow-mode",
                            action = "follow.wake",
                            resultCode = ErrorCodes.OK,
                            localRequiresApproval = false,
                            summary = "检测到目标应用进入前台，退出跟随休眠并恢复常驻连接服务",
                        )
                    }
                }
            }
            ACTION_RELOAD_CONFIG -> {
                isStoppingForFollowSleep = false
                val paused = configStore.isPaused()
                ExecutorRuntimeState.setPaused(paused)
                if (!paused) {
                    configStore.setFollowSleeping(false)
                    ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
                }
                ensureBackgroundWatchers()
                syncTransportWithConfig()
            }
            ACTION_SWITCH_RELAY_PROFILE -> {
                isStoppingForFollowSleep = false
                val targetIndex = intent.getIntExtra(EXTRA_RELAY_PROFILE_INDEX, -1)
                val paused = configStore.isPaused()
                ExecutorRuntimeState.setPaused(paused)
                if (!paused) {
                    configStore.setFollowSleeping(false)
                    ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
                }
                ensureBackgroundWatchers()
                val res = relayFailoverCoordinator.switchToProfile(
                    index = targetIndex,
                    source = RelayFailoverCoordinator.SOURCE_SERVICE_ACTION,
                )
                if (res is RelayProfileSwitchResult.AlreadyActive && !paused &&
                    relayClient.currentState() != ConnectionState.CONNECTED &&
                    relayClient.currentState() != ConnectionState.CONNECTING
                ) {
                    syncTransportWithConfig()
                }
            }
            ACTION_SWITCH_RELAY_BACKUP -> {
                isStoppingForFollowSleep = false
                val paused = configStore.isPaused()
                ExecutorRuntimeState.setPaused(paused)
                if (!paused) {
                    configStore.setFollowSleeping(false)
                    ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
                }
                ensureBackgroundWatchers()
                relayFailoverCoordinator.switchToBackupProfile(
                    source = RelayFailoverCoordinator.SOURCE_SERVICE_ACTION,
                )
            }
            ACTION_SYNC_RELAY_FAILOVER -> {
                relayFailoverCoordinator.onAutoFailoverPreferenceChanged(
                    configStore.isAutoFailoverEnabled(),
                )
            }
            ACTION_HANDOFF_RESUME -> {
                passwordHandoffCoordinator.resumeHandoff("notification")
            }
            ACTION_PROGRAM_TRIGGER_ALARM -> {
                val triggerId = intent.getStringExtra(EXTRA_TRIGGER_ID)?.trim()
                if (!triggerId.isNullOrEmpty() && ::programTriggerCoordinator.isInitialized) {
                    programTriggerCoordinator.onAlarmFired(triggerId, System.currentTimeMillis())
                }
            }
            ACTION_MIRROR_ENABLE -> {
                serviceScope.launch(Dispatchers.IO) {
                    if (::mirrorSwitchCoordinator.isInitialized) {
                        mirrorSwitchStore.reloadFromStorage()
                        mirrorSwitchCoordinator.syncFromStore()
                        mirrorSwitchCoordinator.enable(source = MirrorSwitchPolicy.SOURCE_LOCAL_UI)
                    }
                }
            }
            ACTION_MIRROR_DISABLE -> {
                val reason = intent.getStringExtra(EXTRA_MIRROR_REASON)
                    ?.takeIf { it.isNotBlank() }
                    ?: MirrorSwitchPolicy.STOP_REASON_NOTIFICATION
                val source = if (reason == MirrorSwitchPolicy.STOP_REASON_MANUAL) {
                    MirrorSwitchPolicy.SOURCE_LOCAL_UI
                } else {
                    MirrorSwitchPolicy.SOURCE_LOCAL_NOTIFICATION
                }
                serviceScope.launch(Dispatchers.IO) {
                    if (::mirrorSwitchCoordinator.isInitialized) {
                        mirrorSwitchCoordinator.disable(reason = reason, source = source)
                    }
                }
            }
            ACTION_MIRROR_SYNC -> {
                serviceScope.launch(Dispatchers.IO) {
                    if (::mirrorSwitchCoordinator.isInitialized) {
                        mirrorSwitchStore.reloadFromStorage()
                        val updated = mirrorSwitchCoordinator.syncFromStore()
                        if (::mirrorFloatingWindowManager.isInitialized) {
                            mirrorFloatingWindowManager.syncState(
                                switchEnabled = updated.enabled,
                                overlayChannelEnabled = updated.overlayEnabled,
                                activeDisplayId = updated.activeDisplayId,
                                lastError = updated.lastError,
                                isPaused = updated.runtimePhase == MirrorRuntimePhase.PAUSED,
                            )
                        }
                        if (updated.enabled && ::hybridMirrorBackend.isInitialized) {
                            if (updated.runtimePhase == MirrorRuntimePhase.RUNNING) {
                                hybridMirrorBackend.reconcileChannels()
                            } else if (updated.overlayEnabled && mirrorFloatingWindowManager.hasOverlayPermission()) {
                                mirrorSwitchCoordinator.retryNowIfNeeded()
                            } else {
                                mirrorSwitchCoordinator.retryIfNeeded()
                            }
                        }
                    }
                }
            }
            ACTION_STOP_SERVICE -> {
                isStoppingForFollowSleep = true
                followModeCheckJob?.cancel()
                notificationObserverJob?.cancel()
                shizukuObserverJob?.cancel()
                mirrorVisibilityObserverJob?.cancel()
                mirrorVisibilityObserverJob = null
                mirrorTickJob?.cancel()
                mirrorTickJob = null
                if (::mirrorFloatingWindowManager.isInitialized) {
                    mirrorFloatingWindowManager.close(MirrorSwitchPolicy.STOP_REASON_SERVICE_STOPPED)
                }
                if (::mirrorSwitchCoordinator.isInitialized) {
                    mirrorSwitchCoordinator.disable(
                        reason = MirrorSwitchPolicy.STOP_REASON_SERVICE_STOPPED,
                        source = MirrorSwitchPolicy.SOURCE_LIFECYCLE,
                    )
                }
                if (ExecutorRuntimeState.uiEventReporterHook === uiChangeReporter) {
                    ExecutorRuntimeState.uiEventReporterHook = null
                }
                if (ExecutorRuntimeState.notificationEventReporterHook === notificationEventReporter) {
                    ExecutorRuntimeState.notificationEventReporterHook = null
                }
                if (ExecutorRuntimeState.programTriggerRuntimeHook === programTriggerCoordinator) {
                    ExecutorRuntimeState.programTriggerRuntimeHook = null
                }
                uiChangeReporter.shutdown()
                notificationEventReporter.shutdown()
                ExecutorRuntimeState.setForegroundServiceRunning(false)
                relayClient.stop("service_stopped")
                sensitiveConfirmGate.clearAllSessions("service_stopped")
                if (stopServiceJob?.isActive != true) {
                    val pendingPauseJob = pauseDestroyJob
                    stopServiceJob = serviceScope.launch(Dispatchers.IO) {
                        if (pendingPauseJob?.isActive == true) {
                            pendingPauseJob.join()
                        } else {
                            val report = executeDestroyAllVirtualDisplays("service_stopped")
                            runCatching {
                                auditStore.append(
                                    taskId = "vd-lifecycle",
                                    action = VirtualDisplayPauseDestroyCoordinator.ACTION_DISPLAY_DESTROY_ALL,
                                    resultCode = report.auditCode,
                                    localRequiresApproval = false,
                                    summary = report.auditSummary,
                                )
                            }
                        }
                        keepAliveController.forceReleaseAll("service_stopped")
                        virtualDisplayHandlers.clearVirtualDisplayState("service_stopped")
                        if (ShizukuManager.state.value.isUserServiceBound) {
                            runCatching { ShizukuManager.unbindUserService(this@ExecutorForegroundService) }
                        }
                        withContext(Dispatchers.Main) {
                            ServiceCompat.stopForeground(
                                this@ExecutorForegroundService,
                                ServiceCompat.STOP_FOREGROUND_REMOVE,
                            )
                            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                            runCatching { manager.cancel(NOTIFICATION_ID) }
                            stopSelf()
                        }
                    }
                }
                return START_NOT_STICKY
            }
            else -> {
                isStoppingForFollowSleep = false
                val paused = configStore.isPaused()
                ExecutorRuntimeState.setPaused(paused)
                if (!paused) {
                    configStore.setFollowSleeping(false)
                    ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
                }
                ensureBackgroundWatchers()
                syncTransportWithConfig()
            }
        }

        ExecutorRuntimeState.setForegroundServiceRunning(true)
        val foregroundType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildStatusNotification(),
            foregroundType,
        )
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        val paused = ExecutorRuntimeState.isPaused.value || configStore.isPaused()
        val hasConfig = runCatching { configStore.load() != null }.getOrDefault(false)
        if (paused || !hasConfig || isStoppingForFollowSleep) {
            return
        }
        // ColorOS 划掉最近任务卡片后系统常延迟/忽略 START_STICKY：注册一次性 2 秒后自恢复（零轮询）
        runCatching {
            val alarmManager = getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return@runCatching
            val restartIntent = Intent(applicationContext, ExecutorForegroundService::class.java)
                .setAction(ACTION_START_OR_REFRESH)
            val pi = PendingIntent.getForegroundService(
                applicationContext,
                REQ_TASK_REMOVED_RECOVERY,
                restartIntent,
                PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE,
            )
            val triggerAt = android.os.SystemClock.elapsedRealtime() + TASK_REMOVED_RECOVERY_DELAY_MS
            alarmManager.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
        }
    }

    private fun prewarmShizukuUserServiceAsync() {
        serviceScope.launch(Dispatchers.IO) {
            runCatching {
                if (ShizukuManager.refreshStatus(this@ExecutorForegroundService) == ShizukuStatus.READY &&
                    !ShizukuManager.state.value.isUserServiceBound
                ) {
                    ShizukuManager.bindUserService(this@ExecutorForegroundService)
                }
            }
        }
    }

    override fun onDestroy() {
        followModeCheckJob?.cancel()
        notificationObserverJob?.cancel()
        shizukuObserverJob?.cancel()
        mirrorVisibilityObserverJob?.cancel()
        mirrorVisibilityObserverJob = null
        mirrorTickJob?.cancel()
        mirrorTickJob = null
        if (::mirrorFloatingWindowManager.isInitialized) {
            mirrorFloatingWindowManager.close(MirrorSwitchPolicy.STOP_REASON_SERVICE_DESTROY)
        }
        if (::mirrorSwitchCoordinator.isInitialized) {
            mirrorSwitchCoordinator.disable(
                reason = MirrorSwitchPolicy.STOP_REASON_SERVICE_DESTROY,
                source = MirrorSwitchPolicy.SOURCE_LIFECYCLE,
            )
        }
        ExecutorRuntimeState.setForegroundServiceRunning(false)
        ExecutorRuntimeState.setTaskExecuting(false)
        ExecutorRuntimeState.setUiTaskExecuting(false)
        if (ExecutorRuntimeState.relayTransportHook === relayClient) {
            ExecutorRuntimeState.relayTransportHook = null
        }
        if (ExecutorRuntimeState.taskDispatcherHook === taskEngine) {
            ExecutorRuntimeState.taskDispatcherHook = null
        }
        if (ExecutorRuntimeState.uiEventReporterHook === uiChangeReporter) {
            ExecutorRuntimeState.uiEventReporterHook = null
        }
        if (ExecutorRuntimeState.notificationEventReporterHook === notificationEventReporter) {
            ExecutorRuntimeState.notificationEventReporterHook = null
        }
        if (ExecutorRuntimeState.passwordHandoffCoordinator === passwordHandoffCoordinator) {
            ExecutorRuntimeState.passwordHandoffCoordinator = null
        }
        if (::programTriggerCoordinator.isInitialized &&
            ExecutorRuntimeState.programTriggerRuntimeHook === programTriggerCoordinator
        ) {
            ExecutorRuntimeState.programTriggerRuntimeHook = null
        }
        passwordHandoffCoordinator.cancelForPause()
        updateHandoffNotification(null)
        uiChangeReporter.shutdown()
        notificationEventReporter.shutdown()
        keepAliveController.forceReleaseAll("service_destroy")
        virtualDisplayHandlers.clearVirtualDisplayState("service_destroy")
        sensitiveConfirmGate.clearAllSessions("service_destroy")
        ShizukuManager.removeUserServiceLostListener(shizukuUserServiceLostListener)
        if (ShizukuManager.state.value.isUserServiceBound) {
            ShizukuManager.unbindUserService(this)
        }
        if (DhizukuManager.state.value.isUserServiceBound) {
            DhizukuManager.unbindUserService(this)
        }
        relayClient.shutdown()
        taskEngine.shutdown()
        ocrEngine.close()
        serviceScope.cancel()
        if (::dangerousPermissionSwitchStore.isInitialized) {
            dangerousPermissionSwitchStore.dispose()
        }
        if (::mirrorSwitchStore.isInitialized) {
            mirrorSwitchStore.dispose()
        }
        if (DangerousPermissionSwitches.auditLogger === dangerousSwitchAuditLoggerRef) {
            DangerousPermissionSwitches.auditLogger = null
        }
        if (ExecutorRuntimeState.auditLogHook === runtimeAuditLogHookRef) {
            ExecutorRuntimeState.auditLogHook = null
        }
        runtimeAuditLogHookRef = null
        auditStore.close()
        super.onDestroy()
    }

    private fun syncTransportWithConfig() {
        val bundle = relayFailoverCoordinator.syncRuntimeStateFromStorage()
        if (ExecutorRuntimeState.isPaused.value || configStore.isPaused()) {
            relayClient.stop("user_paused")
            return
        }
        val config = bundle?.activePairingConfig()
        if (config == null) {
            relayClient.stop("unpaired")
            ExecutorRuntimeState.updateConnectionState(
                ConnectionState.DISCONNECTED,
                "尚未导入配对配置，请先在控制台粘贴配对 JSON",
            )
            return
        }
        relayClient.start(config)
    }

    private fun syncDhizukuUninstallProtectionAsync() {
        serviceScope.launch {
            runCatching {
                val desired = configStore.isUninstallProtectionEnabled()
                if (DhizukuManager.refreshStatus(this@ExecutorForegroundService) != DhizukuStatus.AUTHORIZED) {
                    return@runCatching
                }
                when (val res = DhizukuManager.syncSelfUninstallProtection(this@ExecutorForegroundService, desired)) {
                    is DhizukuOperationResult.Success -> {
                        auditStore.append(
                            taskId = "local-dhizuku",
                            action = "dhizuku.uninstall_protect",
                            resultCode = ErrorCodes.OK,
                            localRequiresApproval = false,
                            summary = "Dhizuku 自动同步防卸载保护状态：blocked=${res.value}",
                        )
                    }
                    else -> Unit
                }
            }
        }
    }

    private fun ensureBackgroundWatchers() {
        if (notificationObserverJob?.isActive != true) {
            observeStateForNotification()
        }
        if (followModeCheckJob?.isActive != true) {
            startFollowModeWatcher()
        }
        if (shizukuObserverJob?.isActive != true) {
            observeShizukuForVirtualDisplayCleanup()
        }
        if (mirrorVisibilityObserverJob?.isActive != true) {
            observeMirrorVisibilitySignals()
        }
    }

    private fun observeMirrorVisibilitySignals() {
        mirrorVisibilityObserverJob?.cancel()
        mirrorVisibilityObserverJob = serviceScope.launch {
            combine(
                ExecutorRuntimeState.isHostInForeground,
                ExecutorRuntimeState.isSensitiveConfirmationActive,
            ) { hostForeground, sensitiveActive ->
                hostForeground to sensitiveActive
            }.collect { (hostForeground, sensitiveActive) ->
                if (::mirrorFloatingWindowManager.isInitialized) {
                    mirrorFloatingWindowManager.onHostForegroundChanged(hostForeground)
                    mirrorFloatingWindowManager.onSensitiveConfirmationChanged(sensitiveActive)
                }
            }
        }
    }

    private fun observeShizukuForVirtualDisplayCleanup() {
        shizukuObserverJob?.cancel()
        shizukuObserverJob = serviceScope.launch {
            var hadBoundUserService = false
            ShizukuManager.state.collect { snapshot ->
                val isBoundAndReady = snapshot.status == ShizukuStatus.READY &&
                    snapshot.userServiceBindState == UserServiceBindState.BOUND
                if (isBoundAndReady) {
                    hadBoundUserService = true
                } else if (hadBoundUserService &&
                    (snapshot.status != ShizukuStatus.READY ||
                        snapshot.userServiceBindState == UserServiceBindState.FAILED ||
                        snapshot.userServiceBindState == UserServiceBindState.UNBOUND)
                ) {
                    hadBoundUserService = false
                    cleanupOnShizukuUserServiceLost("shizuku_user_service_lost")
                }
            }
        }
    }

    private fun executeDestroyAllVirtualDisplays(reason: String): VirtualDisplayDestroyAllReport {
        val trackedSnapshot = (ExecutorRuntimeState.activeVirtualDisplayIds.value +
            virtualDisplayHandlers.trackedDisplayIds()).toSet()
        return try {
            ShizukuManager.destroyAllActiveVirtualDisplays(
                trackedDisplayIds = trackedSnapshot,
                reason = reason,
                onDisplayReleased = { displayId ->
                    virtualDisplayHandlers.releaseLocalVirtualDisplayState(displayId)
                },
            )
        } catch (t: Throwable) {
            VirtualDisplayDestroyAllReport(
                status = DestroyAllStatus.FAILED,
                reason = reason,
                skippedDisplayIds = trackedSnapshot.filter { it > 0 }.sorted(),
                degraded = true,
                auditCode = VirtualDisplayPauseDestroyCoordinator.AUDIT_RESULT_DEGRADED,
                auditSummary = "停用销毁虚拟屏异常（$reason）：${t.message ?: t.javaClass.simpleName}",
            )
        }
    }

    private fun cleanupOnShizukuUserServiceLost(reason: String) {
        keepAliveController.clearVirtualDisplays(reason)
        virtualDisplayHandlers.clearVirtualDisplayState(reason)
        if (::mirrorSwitchCoordinator.isInitialized) {
            serviceScope.launch(Dispatchers.IO) {
                mirrorSwitchCoordinator.onShizukuUserServiceLost(reason)
            }
        }
    }

    private fun observeStateForNotification() {
        notificationObserverJob?.cancel()
        notificationObserverJob = serviceScope.launch {
            combine(
                ExecutorRuntimeState.isPaused,
                ExecutorRuntimeState.connectionState,
                ExecutorRuntimeState.connectionDetail,
                ExecutorRuntimeState.activeRelayProfileName,
            ) { paused, state, detail, relayName ->
                listOf(paused, state, detail, relayName)
            }.collect {
                if (isStoppingForFollowSleep) return@collect
                val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                runCatching { manager.notify(NOTIFICATION_ID, buildStatusNotification()) }
            }
        }
    }

    private fun startFollowModeWatcher() {
        followModeCheckJob?.cancel()
        followModeCheckJob = serviceScope.launch {
            while (isActive) {
                delay(FollowModePolicy.FOLLOW_CHECK_INTERVAL_MS)
                checkFollowModeIdleTimeout()
            }
        }
    }

    private fun checkFollowModeIdleTimeout() {
        if (isStoppingForFollowSleep) return
        if (ExecutorRuntimeState.isPaused.value || configStore.isPaused()) return
        if (ExecutorRuntimeState.followModeState.value != FollowModeState.STANDBY) return
        // 待机零订阅（WAKE_ONLY eventTypes=0）下禁止 30 分钟跟随休眠停服，避免无自动唤醒路径导致永久断连
        val wakeOnlyEventTypes = AccessibilityServiceProfilePolicy.specFor(
            AccessibilityServiceProfile.WAKE_ONLY,
        ).eventTypes
        if (!FollowModePolicy.shouldAllowAutoFollowSleep(wakeOnlyEventTypes)) {
            return
        }

        val nowMs = System.currentTimeMillis()
        val a11yService = ExecutorRuntimeState.currentAccessibilityService()
        val activeProfile = a11yService?.currentActiveProfile()
            ?: AccessibilityServiceProfilePolicy.resolveCurrentDesiredProfile()
        // 零订阅待机下禁止 60 秒轮询回退 rootInActiveWindow 或依赖陈旧包名续期，跟随待命续期只靠任务或显式唤醒
        if (FollowModePolicy.shouldCheckForegroundInIdleTimeout(activeProfile) && powerManager.isInteractive) {
            val museInForegroundNow = FollowModePolicy.isMusePackage(ExecutorRuntimeState.foregroundPackage)
            if (museInForegroundNow) {
                ExecutorRuntimeState.recordMuseSeen(nowMs)
                configStore.setLastMuseSeenMs(nowMs)
                return
            }
        }

        val isTaskExecuting = taskEngine.isExecutingTask() || ExecutorRuntimeState.isTaskExecuting.value
        val hasActiveVirtualDisplay = ExecutorRuntimeState.hasActiveVirtualDisplay()
        val hasActiveHandoff = ExecutorRuntimeState.activeHandoff.value != null
        val shouldSleep = FollowModePolicy.shouldEnterFollowSleep(
            nowMs = nowMs,
            lastMuseSeenMs = ExecutorRuntimeState.lastMuseSeenMs.value,
            standbyStartedAtMs = ExecutorRuntimeState.standbyStartedAtMs.value,
            isPaused = ExecutorRuntimeState.isPaused.value || configStore.isPaused(),
            isTaskExecuting = isTaskExecuting,
            hasActiveVirtualDisplay = hasActiveVirtualDisplay,
            hasActiveHandoff = hasActiveHandoff,
        )
        if (shouldSleep) {
            enterFollowSleep()
        }
    }

    private fun enterFollowSleep() {
        if (isStoppingForFollowSleep) return
        if (ExecutorRuntimeState.isPaused.value || configStore.isPaused()) return
        if (taskEngine.isExecutingTask() || ExecutorRuntimeState.hasActiveTaskOrVirtualDisplay()) return

        isStoppingForFollowSleep = true
        notificationObserverJob?.cancel()
        notificationObserverJob = null

        configStore.setFollowSleeping(true)
        ExecutorRuntimeState.enterFollowSleep()
        if (ExecutorRuntimeState.uiEventReporterHook === uiChangeReporter) {
            ExecutorRuntimeState.uiEventReporterHook = null
        }
        if (ExecutorRuntimeState.notificationEventReporterHook === notificationEventReporter) {
            ExecutorRuntimeState.notificationEventReporterHook = null
        }
        if (::programTriggerCoordinator.isInitialized &&
            ExecutorRuntimeState.programTriggerRuntimeHook === programTriggerCoordinator
        ) {
            ExecutorRuntimeState.programTriggerRuntimeHook = null
        }
        uiChangeReporter.shutdown()
        notificationEventReporter.shutdown()
        relayClient.stop("follow_sleep")
        sensitiveConfirmGate.clearAllSessions("follow_sleep")

        auditStore.append(
            taskId = "follow-mode",
            action = "follow.sleep",
            resultCode = ErrorCodes.OK,
            localRequiresApproval = false,
            summary = "距上次见到目标应用已超过 30 分钟且无任务执行，断开 WSS 并停止前台服务进入跟随休眠",
        )

        ExecutorRuntimeState.setForegroundServiceRunning(false)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching { manager.cancel(NOTIFICATION_ID) }
        followModeCheckJob?.cancel()
        followModeCheckJob = null
        stopSelf()
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)

        val handoffChannel = NotificationChannel(
            HANDOFF_CHANNEL_ID,
            "密码/验证码主屏交接提醒",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "任务遇到密码或验证码输入框时提示您在主屏亲自填写，绝不代填"
            setShowBadge(true)
        }
        manager.createNotificationChannel(handoffChannel)

        val mirrorChannel = NotificationChannel(
            MIRROR_CHANNEL_ID,
            "围观镜像状态提醒",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "围观镜像开启期间常驻明示，并提供本地一键关闭按钮"
            setShowBadge(false)
        }
        manager.createNotificationChannel(mirrorChannel)

        val relaySwitchChannel = NotificationChannel(
            RelaySwitchNotificationSpec.CHANNEL_ID_RELAY_SWITCH,
            "中继自动切换提醒",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "主用中继持续异常并自动切换至备用中继时发出本地提醒"
            setShowBadge(true)
        }
        manager.createNotificationChannel(relaySwitchChannel)
    }

    private fun postRelaySwitchNotification(spec: RelaySwitchNotificationSpec) {
        ensureNotificationChannel()
        val openConsoleIntent = PendingIntent.getActivity(
            this,
            REQ_RELAY_SWITCH_OPEN_UI,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(this, spec.channelId)
            .setSmallIcon(io.github.wonceylan.wishghost.R.drawable.ic_stat_wishghost)
            .setContentTitle(spec.title)
            .setContentText(spec.contentText)
            .setStyle(NotificationCompat.BigTextStyle().bigText(spec.bigText))
            .setAutoCancel(true)
            .setContentIntent(openConsoleIntent)
            .build()
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching { manager.notify(spec.notificationId, notification) }
    }

    private fun bringPackageToMainDisplay(packageName: String): Boolean {
        if (io.github.wonceylan.wishghost.guard.OperationSafetyGuard.isPackageBlocked(packageName)) {
            return false
        }
        val launchIntent = runCatching {
            packageManager.getLaunchIntentForPackage(packageName)
        }.getOrNull() ?: return false
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val options = ActivityOptions.makeBasic()
                    .setLaunchDisplayId(Display.DEFAULT_DISPLAY)
                    .toBundle()
                startActivity(launchIntent, options)
            } else {
                startActivity(launchIntent)
            }
            true
        }.getOrDefault(false)
    }

    private fun updateMirrorNotificationAndTimer(
        state: MirrorSwitchState,
        fromTick: Boolean = false,
    ) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val spec = MirrorSwitchPolicy.buildNotificationSpec(state, System.currentTimeMillis())
        if (spec == null) {
            synchronized(mirrorTickLock) {
                mirrorTickJob?.cancel()
                mirrorTickJob = null
            }
            runCatching { manager.cancel(MIRROR_NOTIFICATION_ID) }
            return
        }
        ensureNotificationChannel()

        val openConsoleIntent = PendingIntent.getActivity(
            this,
            REQ_MIRROR_OPEN_UI,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val disableIntent = PendingIntent.getService(
            this,
            REQ_MIRROR_DISABLE,
            Intent(this, ExecutorForegroundService::class.java)
                .setAction(ACTION_MIRROR_DISABLE)
                .putExtra(EXTRA_MIRROR_REASON, MirrorSwitchPolicy.STOP_REASON_NOTIFICATION),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(this, MIRROR_CHANNEL_ID)
            .setSmallIcon(io.github.wonceylan.wishghost.R.drawable.ic_stat_wishghost)
            .setContentTitle(spec.title)
            .setContentText(spec.contentText)
            .setStyle(NotificationCompat.BigTextStyle().bigText(spec.bigText))
            .setOngoing(spec.isOngoing)
            .setAutoCancel(false)
            .setOnlyAlertOnce(spec.isOnlyAlertOnce)
            .setContentIntent(openConsoleIntent)
            .addAction(0, spec.actionLabel, disableIntent)
            .build()
        runCatching { manager.notify(MIRROR_NOTIFICATION_ID, notification) }

        val shouldRestartForShortRetry = !fromTick &&
            state.runtimePhase == MirrorRuntimePhase.ERROR &&
            ::mirrorSwitchCoordinator.isInitialized &&
            mirrorSwitchCoordinator.nextRetryDelayMs() != null

        synchronized(mirrorTickLock) {
            if (shouldRestartForShortRetry) {
                mirrorTickJob?.cancel()
                mirrorTickJob = null
            }
            if (mirrorTickJob?.isActive != true) {
                mirrorTickJob = serviceScope.launch(Dispatchers.IO) {
                    while (isActive) {
                        if (!::mirrorSwitchCoordinator.isInitialized) break
                        val beforeDelay = mirrorSwitchCoordinator.currentState()
                        if (!beforeDelay.enabled) break
                        val retryDelayMs = mirrorSwitchCoordinator.nextRetryDelayMs()
                        val waitMs = if (retryDelayMs != null) {
                            retryDelayMs.coerceIn(500L, MirrorSwitchPolicy.NOTIFICATION_TICK_INTERVAL_MS)
                        } else {
                            MirrorSwitchPolicy.NOTIFICATION_TICK_INTERVAL_MS
                        }
                        delay(waitMs)
                        if (!::mirrorSwitchCoordinator.isInitialized) break
                        val beforeCheck = mirrorSwitchCoordinator.currentState()
                        val expired = if (MirrorSwitchPolicy.isNeverAutoOff(beforeCheck.autoOffMinutes)) {
                            false
                        } else {
                            mirrorSwitchCoordinator.checkAutoOff()
                        }
                        if (expired) break
                        mirrorSwitchCoordinator.retryIfNeeded()
                        val current = mirrorSwitchCoordinator.currentState()
                        if (!current.enabled) break
                        updateMirrorNotificationAndTimer(current, fromTick = true)
                    }
                }
            }
        }
    }

    private fun updateHandoffNotification(state: ActiveHandoffState?) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (state == null) {
            runCatching { manager.cancel(HANDOFF_NOTIFICATION_ID) }
            return
        }

        val openConsoleIntent = PendingIntent.getActivity(
            this,
            REQ_HANDOFF_OPEN_UI,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val resumeIntent = PendingIntent.getService(
            this,
            REQ_HANDOFF_RESUME,
            Intent(this, ExecutorForegroundService::class.java).setAction(ACTION_HANDOFF_RESUME),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val appLabel = AndroidSensitiveConfirmationPrompter.resolveAppLabel(this, state.packageName)
        val vdHint = when {
            !state.fromVirtualDisplay -> "请在主屏本人填写后点击「已填好，继续」"
            state.broughtToMainDisplay -> "已将 $appLabel 带到主屏，请本人填写后点击「已填好，继续」"
            else -> "$appLabel 位于虚拟屏 #${state.displayId}，请切回主屏亲自填写后点击「已填好，继续」"
        }
        val notification = NotificationCompat.Builder(this, HANDOFF_CHANNEL_ID)
            .setSmallIcon(io.github.wonceylan.wishghost.R.drawable.ic_stat_wishghost)
            .setContentTitle("需要您在主屏填写${state.reasonDisplayZh()}（$appLabel）")
            .setContentText("$vdHint（超时 ${state.timeoutSec}s，绝不代填）")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText("$vdHint。超时 ${state.timeoutSec} 秒后任务将自动中止。执行器绝不读取、记录或代填密码/验证码。"),
            )
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_REMINDER)
            .setOngoing(true)
            .setAutoCancel(false)
            .setContentIntent(openConsoleIntent)
            .addAction(0, "已填好，继续", resumeIntent)
            .build()
        runCatching { manager.notify(HANDOFF_NOTIFICATION_ID, notification) }
    }

    private fun buildStatusNotification(): Notification {
        val paused = ExecutorRuntimeState.isPaused.value
        val state = ExecutorRuntimeState.connectionState.value
        val detail = ExecutorRuntimeState.connectionDetail.value
        val activeRelayName = ExecutorRuntimeState.activeRelayProfileName.value
        val relaySuffix = activeRelayName?.let { " · $it" }.orEmpty()

        val openConsoleIntent = PendingIntent.getActivity(
            this,
            REQ_OPEN_UI,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val toggleAction = if (paused) ACTION_RESUME else ACTION_EMERGENCY_PAUSE
        val toggleLabel = if (paused) "恢复启用" else "一键停用"
        val togglePendingIntent = PendingIntent.getService(
            this,
            REQ_TOGGLE_PAUSE,
            Intent(this, ExecutorForegroundService::class.java).setAction(toggleAction),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = when {
            paused -> "WishGhost 执行器已停用"
            state == ConnectionState.CONNECTED -> "WishGhost 执行器已连接$relaySuffix"
            state == ConnectionState.HIBERNATING_SCREEN_OFF -> "WishGhost 执行器息屏休眠中"
            else -> "WishGhost 执行器：${state.displayNameZh}$relaySuffix"
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(io.github.wonceylan.wishghost.R.drawable.ic_stat_wishghost)
            .setContentTitle(title)
            .setContentText(detail.ifBlank { state.displayNameZh })
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openConsoleIntent)
            .addAction(0, toggleLabel, togglePendingIntent)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "muse_executor_status_channel"
        const val HANDOFF_CHANNEL_ID = "muse_executor_handoff_channel"
        const val MIRROR_CHANNEL_ID = "muse_executor_mirror_channel"
        const val NOTIFICATION_ID = 1001
        const val HANDOFF_NOTIFICATION_ID = 1002
        const val MIRROR_NOTIFICATION_ID = 1003
        const val ACTION_START_OR_REFRESH = "io.github.wonceylan.wishghost.action.START_OR_REFRESH"
        const val ACTION_RELOAD_CONFIG = "io.github.wonceylan.wishghost.action.RELOAD_CONFIG"
        const val ACTION_SWITCH_RELAY_PROFILE = "io.github.wonceylan.wishghost.action.SWITCH_RELAY_PROFILE"
        const val ACTION_SWITCH_RELAY_BACKUP = "io.github.wonceylan.wishghost.action.SWITCH_RELAY_BACKUP"
        const val ACTION_SYNC_RELAY_FAILOVER = "io.github.wonceylan.wishghost.action.SYNC_RELAY_FAILOVER"
        const val ACTION_MUSE_FOREGROUND = "io.github.wonceylan.wishghost.action.MUSE_FOREGROUND"
        const val ACTION_EMERGENCY_PAUSE = "io.github.wonceylan.wishghost.action.EMERGENCY_PAUSE"
        const val ACTION_RESUME = "io.github.wonceylan.wishghost.action.RESUME"
        const val ACTION_HANDOFF_RESUME = "io.github.wonceylan.wishghost.action.HANDOFF_RESUME"
        const val ACTION_MIRROR_ENABLE = "io.github.wonceylan.wishghost.action.MIRROR_ENABLE"
        const val ACTION_MIRROR_DISABLE = "io.github.wonceylan.wishghost.action.MIRROR_DISABLE"
        const val ACTION_MIRROR_SYNC = "io.github.wonceylan.wishghost.action.MIRROR_SYNC"
        const val ACTION_PROGRAM_TRIGGER_ALARM = "io.github.wonceylan.wishghost.action.PROGRAM_TRIGGER_ALARM"
        const val ACTION_STOP_SERVICE = "io.github.wonceylan.wishghost.action.STOP_SERVICE"
        const val EXTRA_MIRROR_REASON = "mirror_reason"
        const val EXTRA_RELAY_PROFILE_INDEX = "relay_profile_index"
        const val EXTRA_TRIGGER_ID = "trigger_id"

        private const val REQ_OPEN_UI = 2001
        private const val REQ_TOGGLE_PAUSE = 2002
        private const val REQ_HANDOFF_OPEN_UI = 2003
        private const val REQ_HANDOFF_RESUME = 2004
        private const val REQ_MIRROR_OPEN_UI = 2005
        private const val REQ_MIRROR_DISABLE = 2006
        private const val REQ_RELAY_SWITCH_OPEN_UI = 2007
        private const val REQ_TASK_REMOVED_RECOVERY = 2008
        private const val TASK_REMOVED_RECOVERY_DELAY_MS = 2_000L

        fun startOrRefresh(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_START_OR_REFRESH)
            context.startForegroundService(intent)
        }

        fun wakeFromMuse(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_MUSE_FOREGROUND)
            context.startForegroundService(intent)
        }

        fun reloadConfig(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_RELOAD_CONFIG)
            context.startForegroundService(intent)
        }

        fun switchRelayProfile(context: Context, index: Int) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_SWITCH_RELAY_PROFILE)
                .putExtra(EXTRA_RELAY_PROFILE_INDEX, index)
            context.startForegroundService(intent)
        }

        fun switchRelayToBackup(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_SWITCH_RELAY_BACKUP)
            context.startForegroundService(intent)
        }

        fun syncRelayFailoverSetting(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_SYNC_RELAY_FAILOVER)
            context.startForegroundService(intent)
        }

        fun sendPause(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_EMERGENCY_PAUSE)
            context.startForegroundService(intent)
        }

        fun sendResume(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_RESUME)
            context.startForegroundService(intent)
        }

        fun sendMirrorEnable(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_MIRROR_ENABLE)
            context.startForegroundService(intent)
        }

        fun sendMirrorDisable(context: Context, reason: String = MirrorSwitchPolicy.STOP_REASON_MANUAL) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_MIRROR_DISABLE)
                .putExtra(EXTRA_MIRROR_REASON, reason)
            context.startForegroundService(intent)
        }

        fun sendMirrorSync(context: Context) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_MIRROR_SYNC)
            context.startForegroundService(intent)
        }

        fun fireProgramTriggerAlarm(context: Context, triggerId: String) {
            val intent = Intent(context, ExecutorForegroundService::class.java)
                .setAction(ACTION_PROGRAM_TRIGGER_ALARM)
                .putExtra(EXTRA_TRIGGER_ID, triggerId)
            context.startForegroundService(intent)
        }
    }
}
