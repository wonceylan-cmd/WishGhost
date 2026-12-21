package io.github.wonceylan.wishghost.service

import android.app.ActivityOptions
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
import io.github.wonceylan.wishghost.crypto.AndroidKeystorePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.SharedPrefsEventSeqStore
import io.github.wonceylan.wishghost.crypto.SharedPrefsReplayStore
import io.github.wonceylan.wishghost.dhizuku.DhizukuAppActionHandlers
import io.github.wonceylan.wishghost.dhizuku.DhizukuManager
import io.github.wonceylan.wishghost.dhizuku.DhizukuOperationResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuStatus
import io.github.wonceylan.wishghost.executor.AndroidOperationActionExecutor
import io.github.wonceylan.wishghost.executor.AndroidReadOnlyActionExecutor
import io.github.wonceylan.wishghost.executor.TaskExecutionEngine
import io.github.wonceylan.wishghost.executor.TokenRotationActionHandlers
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.SharedPrefsDangerousPermissionSwitchStore
import io.github.wonceylan.wishghost.guard.SharedPrefsLowRiskWhitelistStore
import io.github.wonceylan.wishghost.ocr.MlKitChineseOcrEngine
import io.github.wonceylan.wishghost.program.FileGuardedProgramStore
import io.github.wonceylan.wishghost.shizuku.DestroyAllStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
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
    private lateinit var relayClient: RelayWebSocketClient
    private lateinit var uiChangeReporter: UiChangeEventReporter
    private lateinit var notificationWhitelistStore: SharedPrefsNotificationWhitelistStore
    private lateinit var lowRiskWhitelistStore: SharedPrefsLowRiskWhitelistStore
    private lateinit var dangerousPermissionSwitchStore: SharedPrefsDangerousPermissionSwitchStore
    private var dangerousSwitchAuditLoggerRef: ((String, String, Boolean, String) -> Unit)? = null
    private lateinit var sensitiveConfirmGate: SensitiveConfirmationGate
    private lateinit var notificationEventReporter: NotificationEventReporter
    private lateinit var powerManager: PowerManager
    private lateinit var keepAliveController: TaskKeepAliveController
    private lateinit var passwordHandoffCoordinator: PasswordHandoffCoordinator
    private lateinit var ocrEngine: MlKitChineseOcrEngine
    private lateinit var virtualDisplayHandlers: VirtualDisplayActionHandlers

    private var notificationObserverJob: Job? = null
    private var followModeCheckJob: Job? = null
    private var shizukuObserverJob: Job? = null
    private var pauseDestroyJob: Job? = null
    private var stopServiceJob: Job? = null

    private val shizukuUserServiceLostListener: (String) -> Unit = { reason ->
        cleanupOnShizukuUserServiceLost(reason)
    }

    @Volatile
    private var isStoppingForFollowSleep: Boolean = false

    override fun onCreate() {
        super.onCreate()
        configStore = EncryptedPairingConfigStore(this)
        auditStore = SqliteAuditLogStore(this)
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
        )

        relayClient = RelayWebSocketClient(
            context = this,
            scope = serviceScope,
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

        virtualDisplayHandlers = VirtualDisplayActionHandlers(
            onVirtualDisplayCreated = { displayId ->
                keepAliveController.onVirtualDisplayCreated(displayId)
            },
            onVirtualDisplayDestroyed = { displayId ->
                keepAliveController.onVirtualDisplayDestroyed(displayId)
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
                if (!executing) {
                    ExecutorRuntimeState.relayTransportHook?.onKeepAliveStateChanged()
                }
            },
            virtualDisplayExecutor = virtualDisplayHandlers,
            selfUpdateExecutor = SelfUpdateActionHandlers.createAndroid(
                context = this,
                configProvider = { configStore.load() },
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
            programStore = FileGuardedProgramStore(File(filesDir, "guarded_programs")),
            passwordHandoffCoordinator = passwordHandoffCoordinator,
            dhizukuAppExecutor = DhizukuAppActionHandlers.createAndroid(
                context = this,
                isPausedProvider = { ExecutorRuntimeState.isPaused.value || configStore.isPaused() },
            ),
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
        ExecutorRuntimeState.setForegroundServiceRunning(true)
        ExecutorRuntimeState.hydrateFromStorage(
            paused = configStore.isPaused(),
            followSleeping = configStore.isFollowSleeping(),
            lastMuseSeenMs = configStore.getLastMuseSeenMs(),
            sensitiveConfirmEnabled = configStore.isSensitiveConfirmEnabled(),
        )

        ensureNotificationChannel()
        ShizukuManager.addUserServiceLostListener(shizukuUserServiceLostListener)
        ShizukuManager.initialize(this)
        DhizukuManager.initialize(this)
        syncDhizukuUninstallProtectionAsync()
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
            ACTION_HANDOFF_RESUME -> {
                passwordHandoffCoordinator.resumeHandoff("notification")
            }
            ACTION_STOP_SERVICE -> {
                isStoppingForFollowSleep = true
                followModeCheckJob?.cancel()
                notificationObserverJob?.cancel()
                shizukuObserverJob?.cancel()
                if (ExecutorRuntimeState.uiEventReporterHook === uiChangeReporter) {
                    ExecutorRuntimeState.uiEventReporterHook = null
                }
                if (ExecutorRuntimeState.notificationEventReporterHook === notificationEventReporter) {
                    ExecutorRuntimeState.notificationEventReporterHook = null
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

    override fun onDestroy() {
        followModeCheckJob?.cancel()
        notificationObserverJob?.cancel()
        shizukuObserverJob?.cancel()
        ExecutorRuntimeState.setForegroundServiceRunning(false)
        ExecutorRuntimeState.setTaskExecuting(false)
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
        ocrEngine.close()
        serviceScope.cancel()
        if (::dangerousPermissionSwitchStore.isInitialized) {
            dangerousPermissionSwitchStore.dispose()
        }
        if (DangerousPermissionSwitches.auditLogger === dangerousSwitchAuditLoggerRef) {
            DangerousPermissionSwitches.auditLogger = null
        }
        auditStore.close()
        super.onDestroy()
    }

    private fun syncTransportWithConfig() {
        if (ExecutorRuntimeState.isPaused.value || configStore.isPaused()) {
            relayClient.stop("user_paused")
            return
        }
        val config = configStore.load()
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
    }

    private fun observeStateForNotification() {
        notificationObserverJob?.cancel()
        notificationObserverJob = serviceScope.launch {
            combine(
                ExecutorRuntimeState.isPaused,
                ExecutorRuntimeState.connectionState,
                ExecutorRuntimeState.connectionDetail,
            ) { paused, state, detail ->
                Triple(paused, state, detail)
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

        val nowMs = System.currentTimeMillis()
        val a11yService = ExecutorRuntimeState.currentAccessibilityService()
        val museInForegroundNow = powerManager.isInteractive && (
            a11yService?.isMuseCurrentlyInForeground() == true ||
                (a11yService == null && FollowModePolicy.isMusePackage(ExecutorRuntimeState.foregroundPackage))
            )
        if (museInForegroundNow) {
            ExecutorRuntimeState.recordMuseSeen(nowMs)
            configStore.setLastMuseSeenMs(nowMs)
            return
        }

        val isTaskExecuting = taskEngine.isExecutingTask() || ExecutorRuntimeState.isTaskExecuting.value
        val hasActiveVirtualDisplay = ExecutorRuntimeState.hasActiveVirtualDisplay()
        val shouldSleep = FollowModePolicy.shouldEnterFollowSleep(
            nowMs = nowMs,
            lastMuseSeenMs = ExecutorRuntimeState.lastMuseSeenMs.value,
            standbyStartedAtMs = ExecutorRuntimeState.standbyStartedAtMs.value,
            isPaused = ExecutorRuntimeState.isPaused.value || configStore.isPaused(),
            isTaskExecuting = isTaskExecuting,
            hasActiveVirtualDisplay = hasActiveVirtualDisplay,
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
            state == ConnectionState.CONNECTED -> "WishGhost 执行器已连接"
            state == ConnectionState.HIBERNATING_SCREEN_OFF -> "WishGhost 执行器息屏休眠中"
            else -> "WishGhost 执行器：${state.displayNameZh}"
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
        const val NOTIFICATION_ID = 1001
        const val HANDOFF_NOTIFICATION_ID = 1002
        const val ACTION_START_OR_REFRESH = "io.github.wonceylan.wishghost.action.START_OR_REFRESH"
        const val ACTION_RELOAD_CONFIG = "io.github.wonceylan.wishghost.action.RELOAD_CONFIG"
        const val ACTION_MUSE_FOREGROUND = "io.github.wonceylan.wishghost.action.MUSE_FOREGROUND"
        const val ACTION_EMERGENCY_PAUSE = "io.github.wonceylan.wishghost.action.EMERGENCY_PAUSE"
        const val ACTION_RESUME = "io.github.wonceylan.wishghost.action.RESUME"
        const val ACTION_HANDOFF_RESUME = "io.github.wonceylan.wishghost.action.HANDOFF_RESUME"
        const val ACTION_STOP_SERVICE = "io.github.wonceylan.wishghost.action.STOP_SERVICE"

        private const val REQ_OPEN_UI = 2001
        private const val REQ_TOGGLE_PAUSE = 2002
        private const val REQ_HANDOFF_OPEN_UI = 2003
        private const val REQ_HANDOFF_RESUME = 2004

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
    }
}
