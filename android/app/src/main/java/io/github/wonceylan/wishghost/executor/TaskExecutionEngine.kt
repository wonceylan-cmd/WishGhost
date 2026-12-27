package io.github.wonceylan.wishghost.executor

import android.content.Context
import android.os.PowerManager
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.ProtocolCryptoException
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.ReplayProtectionStore
import io.github.wonceylan.wishghost.crypto.ResponsePolicyInfo
import io.github.wonceylan.wishghost.crypto.TaskResponsePayload
import io.github.wonceylan.wishghost.dhizuku.DhizukuAppActionExecutor
import io.github.wonceylan.wishghost.dhizuku.DhizukuAppActionHandlers
import io.github.wonceylan.wishghost.guard.ActionPolicy
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.PolicyDecision
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPolicy
import io.github.wonceylan.wishghost.program.GuardedProgramStore
import io.github.wonceylan.wishghost.program.InMemoryGuardedProgramStore
import io.github.wonceylan.wishghost.program.ProgramActionExecutor
import io.github.wonceylan.wishghost.program.ProgramActionHandlers
import io.github.wonceylan.wishghost.program.ProgramTriggerCoordinator
import io.github.wonceylan.wishghost.service.ForegroundWindowInfo
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.TaskDispatcherHook
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.update.SelfUpdateActionExecutor
import io.github.wonceylan.wishghost.update.SelfUpdateActionHandlers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * 任务执行期短暂 WakeLock 管理器：在任务执行期间持有 PARTIAL_WAKE_LOCK，超时上限 10 分钟防泄漏并在 finally 强制释放。
 */
interface TaskWakeLockManager {
    fun <T> withTaskWakeLock(maxDurationMs: Long = MAX_WAKELOCK_MS, block: () -> T): T
    suspend fun <T> withTaskWakeLockSuspend(maxDurationMs: Long = MAX_WAKELOCK_MS, block: suspend () -> T): T

    companion object {
        const val MAX_WAKELOCK_MS = 10L * 60L * 1000L
    }
}

object NoOpTaskWakeLockManager : TaskWakeLockManager {
    override fun <T> withTaskWakeLock(maxDurationMs: Long, block: () -> T): T = block()
    override suspend fun <T> withTaskWakeLockSuspend(maxDurationMs: Long, block: suspend () -> T): T = block()
}

class AndroidTaskWakeLockManager(
    context: Context,
) : TaskWakeLockManager {

    private val powerManager = context.applicationContext.getSystemService(Context.POWER_SERVICE) as PowerManager

    override fun <T> withTaskWakeLock(maxDurationMs: Long, block: () -> T): T {
        val safeTimeout = maxDurationMs.coerceIn(1_000L, TaskWakeLockManager.MAX_WAKELOCK_MS)
        val wl = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKELOCK_TAG).apply {
            setReferenceCounted(false)
        }
        wl.acquire(safeTimeout)
        return try {
            block()
        } finally {
            if (wl.isHeld) {
                runCatching { wl.release() }
            }
        }
    }

    override suspend fun <T> withTaskWakeLockSuspend(maxDurationMs: Long, block: suspend () -> T): T {
        val safeTimeout = maxDurationMs.coerceIn(1_000L, TaskWakeLockManager.MAX_WAKELOCK_MS)
        val wl = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKELOCK_TAG).apply {
            setReferenceCounted(false)
        }
        wl.acquire(safeTimeout)
        return try {
            block()
        } finally {
            if (wl.isHeld) {
                runCatching { wl.release() }
            }
        }
    }

    companion object {
        private const val WAKELOCK_TAG = "MuseExecutor:TaskWakeLock"
    }
}

/**
 * 第一阶段任务调度与执行闭环：
 * 收到密文信封 -> 单任务互斥 + PARTIAL_WAKE_LOCK(<=10m) -> 验签/防重放/解密 ->
 * 本地 Guard 策略 -> 只读执行 -> 哈希链审计 -> 加密签名响应回传。
 */
class TaskExecutionEngine(
    private val configProvider: () -> PairingConfig?,
    private val phoneKeys: PhoneKeyProvider,
    private val replayStore: ReplayProtectionStore,
    private val auditLog: AuditLogRepository,
    private val actionExecutor: ReadOnlyActionExecutor,
    private val isPausedProvider: () -> Boolean,
    private val wakeLockManager: TaskWakeLockManager = NoOpTaskWakeLockManager,
    private val nowSecProvider: () -> Long = { System.currentTimeMillis() / 1000L },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val taskTimeoutMs: Long = DEFAULT_TASK_TIMEOUT_MS,
    private val maxQueuedTasks: Int = MAX_QUEUED_TASKS,
    private val operationExecutor: OperationActionExecutor = AndroidOperationActionExecutor(),
    private val onTaskExecutionStateChanged: (Boolean) -> Unit = {},
    private val onUiTaskExecutionStateChanged: (Boolean) -> Unit = {},
    private val onQueueStatusChanged: (currentTaskAction: String?, queueDepth: Int) -> Unit = { _, _ -> },
    private val virtualDisplayExecutor: VirtualDisplayActionExecutor = VirtualDisplayActionHandlers(),
    private val selfUpdateExecutor: SelfUpdateActionExecutor = SelfUpdateActionHandlers(),
    private val tokenRotateExecutor: TokenRotateActionExecutor = TokenRotationActionHandlers(),
    private val programStore: GuardedProgramStore = InMemoryGuardedProgramStore(),
    private val programUiTreeProvider: ((Int) -> UiTreeCaptureResult)? = null,
    private val programExecutor: ProgramActionExecutor? = null,
    private val programTriggerCoordinator: ProgramTriggerCoordinator? = null,
    private val passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
    private val dhizukuAppExecutor: DhizukuAppActionExecutor = DhizukuAppActionHandlers(),
    private val fileTransferExecutor: FileTransferActionExecutor = FileTransferActionHandlers(
        backend = LocalFileTransferBackend(FileWhitelistPolicy.createAndroid(null)),
    ),
    private val appLifecycleExecutor: AppLifecycleActionExecutor = AppLifecycleActionHandlers(),
    private val systemControlExecutor: SystemControlActionExecutor? = null,
    private val highRiskExecutor: HighRiskActionExecutor? = null,
    private val foregroundWindowInspector: (() -> ForegroundWindowInfo?)? = null,
) : TaskDispatcherHook {

    private val effectiveProgramExecutor: ProgramActionExecutor = programExecutor ?: ProgramActionHandlers(
        store = programStore,
        stepActionDispatcher = ::dispatchProgramStepAction,
        isPausedProvider = isPausedProvider,
        uiTreeProvider = programUiTreeProvider ?: { displayId ->
            val service = io.github.wonceylan.wishghost.service.ExecutorRuntimeState.currentAccessibilityService()
            if (service == null) {
                UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                    message = "无障碍服务未开启或尚未绑定，无法校验前置条件",
                )
            } else if (displayId == io.github.wonceylan.wishghost.service.UiSnapshotRegistry.DEFAULT_DISPLAY_ID) {
                service.captureActiveWindowTree(maxNodes = io.github.wonceylan.wishghost.service.UiTreeExtractor.DEFAULT_MAX_NODES)
            } else {
                service.captureDisplayWindowTree(
                    displayId = displayId,
                    maxNodes = io.github.wonceylan.wishghost.service.UiTreeExtractor.DEFAULT_MAX_NODES,
                )
            }
        },
        auditLogger = { tId, act, resCode, reqApproval, redacted, sum ->
            appendAuditSafe(
                taskId = tId,
                action = act,
                resultCode = resCode,
                localRequiresApproval = reqApproval,
                redactedCount = redacted,
                summary = sum,
                timestampSec = nowSecProvider(),
            )
        },
        nowMsProvider = nowMsProvider,
        nowSecProvider = nowSecProvider,
        triggerCoordinator = programTriggerCoordinator,
    )

    private val envelopeOpenMutex = Mutex()
    private val taskMutex = Mutex()
    private val queuedTasks = AtomicInteger(0)
    private val nextQueueTicket = AtomicLong(0L)
    private val queuedTaskEnqueuedAt = ConcurrentHashMap<Long, Long>()
    private val quarantinedWorkers = AtomicInteger(0)
    private val workerSeq = AtomicInteger(0)
    private val taskWorkerPool = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "MuseTaskWorker-${workerSeq.incrementAndGet()}").apply { isDaemon = true }
    }
    private val taskWorkerDispatcher = taskWorkerPool.asCoroutineDispatcher()
    private val isolatedWorkerScope = CoroutineScope(SupervisorJob() + taskWorkerDispatcher)
    @Volatile
    private var executingTask: Boolean = false
    @Volatile
    private var executingUiTask: Boolean = false
    @Volatile
    private var activeTaskInfo: ActiveTaskInfo? = null
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    fun isExecutingTask(): Boolean = executingTask

    fun isExecutingUiTask(): Boolean = executingUiTask

    fun currentTaskAction(): String? = activeTaskInfo?.action

    fun currentTaskId(): String? = activeTaskInfo?.taskId

    fun activeTaskStartedAtMs(): Long? = activeTaskInfo?.startedAtMs

    fun oldestQueuedTaskAtMs(): Long? = queuedTaskEnqueuedAt.values.minOrNull()

    fun oldestTaskAgeMs(nowMs: Long = nowMsProvider()): Long? {
        val activeStart = activeTaskInfo?.startedAtMs
        val oldestQueued = queuedTaskEnqueuedAt.values.minOrNull()
        val earliest = when {
            activeStart != null && oldestQueued != null -> minOf(activeStart, oldestQueued)
            activeStart != null -> activeStart
            else -> oldestQueued
        } ?: return null
        return (nowMs - earliest).coerceAtLeast(0L)
    }

    fun quarantinedWorkerCount(): Int = quarantinedWorkers.get()

    fun queueDepth(): Int = queuedTasks.get()

    /**
     * 执行由本地触发器（定时/通知关键词/应用打开）命中的 Guarded Program：
     * - 复用同一 taskMutex（不抢占/排队堆积在手动任务后，忙碌即返回 ERR_DEVICE_BUSY）；
     * - 复用 WakeLock、无障碍 UI 活跃租约、超时硬封顶与全部本地安全策略/确认档/审计。
     */
    suspend fun executeTriggeredProgram(
        taskId: String,
        programName: String,
        args: JsonObject = JsonObject(emptyMap()),
        triggerContextVars: Map<String, JsonPrimitive> = emptyMap(),
    ): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行触发程序",
                auditSummary = "触发程序拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
                localRequiresApproval = true,
            )
        }
        if (!taskMutex.tryLock()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_DEVICE_BUSY,
                message = "当前有任务正在执行，本次触发跳过以避免并发冲突",
                auditSummary = "触发程序跳过：${ErrorCodes.ERR_DEVICE_BUSY}",
            )
        }
        val startedMs = nowMsProvider()
        activeTaskInfo = ActiveTaskInfo(
            taskId = taskId,
            action = "program.run",
            startedAtMs = startedMs,
        )
        executingTask = true
        executingUiTask = true
        notifyQueueStatus()
        onTaskExecutionStateChanged(true)
        onUiTaskExecutionStateChanged(true)
        passwordHandoffCoordinator?.setActiveTaskId(taskId)
        return try {
            wakeLockManager.withTaskWakeLockSuspend(TaskWakeLockManager.MAX_WAKELOCK_MS) {
                val handoffBudgetMs = passwordHandoffCoordinator?.let { it.configuredTimeoutMs() + 45_000L } ?: 0L
                val progTimeoutMs = maxOf(taskTimeoutMs, PROGRAM_RUN_TIMEOUT_MS, handoffBudgetMs)
                    .coerceAtMost(io.github.wonceylan.wishghost.program.GuardedProgramParser.MAX_RUN_DURATION_MS_HARD_CAP)
                val runDeadlineAtMs = nowMsProvider() + progTimeoutMs
                executeActionWithTimeout(
                    action = "program.run",
                    timeoutMessage = "触发技能程序执行超过 ${progTimeoutMs / 1000L}s 上限",
                    exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                    overrideTimeoutMs = progTimeoutMs,
                ) {
                    val handlers = effectiveProgramExecutor as? ProgramActionHandlers
                    if (handlers != null) {
                        handlers.executeTriggeredProgram(
                            taskId = taskId,
                            programName = programName,
                            args = args,
                            triggerContextVars = triggerContextVars,
                            deadlineAtMs = runDeadlineAtMs,
                        )
                    } else {
                        effectiveProgramExecutor.executeProgramAction(
                            taskId = taskId,
                            action = "program.run",
                            params = buildJsonObject {
                                put("name", programName)
                                if (args.isNotEmpty()) put("args", args)
                            },
                            deadlineAtMs = runDeadlineAtMs,
                        )
                    }
                }
            }
        } finally {
            passwordHandoffCoordinator?.setActiveTaskId(null)
            executingUiTask = false
            onUiTaskExecutionStateChanged(false)
            executingTask = false
            activeTaskInfo = null
            notifyQueueStatus()
            onTaskExecutionStateChanged(false)
            taskMutex.unlock()
        }
    }

    fun shutdown() {
        isolatedWorkerScope.cancel()
        runCatching { taskWorkerPool.shutdownNow() }
    }

    private data class ActiveTaskInfo(
        val taskId: String,
        val action: String,
        val startedAtMs: Long,
    )

    private data class VerifiedRequestContext(
        val config: PairingConfig,
        val brainEcdhPubKey: java.security.PublicKey,
        val opened: io.github.wonceylan.wishghost.crypto.OpenedEnvelope,
        val actionRaw: String?,
        val remoteRequiresApproval: Boolean,
        val paramsObj: JsonObject?,
        val receivedAtSec: Long,
        val receivedAtMs: Long,
    )

    private fun notifyQueueStatus() {
        onQueueStatusChanged(activeTaskInfo?.action, queuedTasks.get())
    }

    private fun tryReserveQueueSlot(limit: Int): Boolean {
        while (true) {
            val current = queuedTasks.get()
            if (current >= limit) {
                return false
            }
            if (queuedTasks.compareAndSet(current, current + 1)) {
                return true
            }
        }
    }

    private fun computeQueueWaitBudgetMs(verified: VerifiedRequestContext): Long {
        val env = verified.opened.envelope
        val nowSec = nowSecProvider()
        val remainingSec = (env.expiresAt - nowSec).coerceAtLeast(0L)
        val ttlSec = (env.expiresAt - env.issuedAt).coerceAtLeast(0L)
        if (remainingSec == 0L && nowSec > env.expiresAt) {
            return 0L
        }
        val effectiveSec = minOf(
            remainingSec + CryptoConstants.MAX_CLOCK_SKEW_SECONDS,
            ttlSec + CryptoConstants.MAX_CLOCK_SKEW_SECONDS,
        ).coerceAtLeast(1L)
        return effectiveSec * 1_000L
    }

    private fun evaluateSecondaryExpiry(verified: VerifiedRequestContext): Pair<Long, Long>? {
        val env = verified.opened.envelope
        val nowSec = nowSecProvider()
        val ttlSec = (env.expiresAt - env.issuedAt).coerceAtLeast(0L)
        val waitedSec = (nowSec - verified.receivedAtSec).coerceAtLeast(0L)
        val expiredByDeadline = nowSec > env.expiresAt + CryptoConstants.MAX_CLOCK_SKEW_SECONDS ||
            (verified.receivedAtSec <= env.expiresAt && nowSec > env.expiresAt)
        val expiredByTtl = waitedSec > ttlSec
        return if (expiredByDeadline || expiredByTtl) {
            nowSec to waitedSec
        } else {
            null
        }
    }

    override suspend fun onEncryptedEnvelopeReceived(rawEnvelopeJson: String): String? {
        val verified = envelopeOpenMutex.withLock {
            val config = configProvider()
            if (config == null) {
                appendAuditSafe(
                    taskId = "unpaired",
                    action = "envelope.receive",
                    resultCode = ErrorCodes.ERR_INVALID_PARAMS,
                    localRequiresApproval = true,
                    summary = "收到密文但本地未导入配对配置，已丢弃",
                )
                return@withLock null
            }
            verifyAndOpenRequest(rawEnvelopeJson, config)
        } ?: return null

        val normalizedAction = verified.actionRaw?.trim()
        return try {
            // 快速通道：handoff.resume 允许在原任务正阻塞等待密码主屏交接时并行唤醒，避免与 taskMutex 死锁
            if (normalizedAction == "handoff.resume") {
                return processHandoffResumeFastPath(verified)
            }
            // 快速通道：device.status 免等 taskMutex 与队列背压，即使当前有慢任务阻塞也能即时诊断运行态
            if (normalizedAction == "device.status") {
                return processDeviceStatusFastPath(verified)
            }
            dispatchQueuedVerifiedRequest(verified, normalizedAction)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            val requestEnv = verified.opened.envelope
            val safeAction = normalizedAction.orEmpty().ifBlank { "unknown" }
            val errPayload = TaskResponsePayload(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "任务调度异常：${t.javaClass.simpleName}",
                policy = ResponsePolicyInfo(localRequiresApproval = false, redactedCount = 0),
            )
            appendAuditSafe(
                taskId = requestEnv.taskId,
                action = safeAction,
                resultCode = ErrorCodes.ERR_ACTION_FAILED,
                localRequiresApproval = false,
                summary = "$safeAction 调度异常：${t.javaClass.simpleName}",
                timestampSec = nowSecProvider(),
            )
            sealResponseSafely(
                requestTaskId = requestEnv.taskId,
                requestSeq = requestEnv.seq,
                config = verified.config,
                brainEcdhPubKey = verified.brainEcdhPubKey,
                payload = errPayload,
            )
        }
    }

    private suspend fun dispatchQueuedVerifiedRequest(
        verified: VerifiedRequestContext,
        normalizedAction: String?,
    ): String? {

        val safeMaxQueued = maxQueuedTasks.coerceAtLeast(0)
        var holdsTaskLock = taskMutex.tryLock()
        if (!holdsTaskLock) {
            if (!tryReserveQueueSlot(safeMaxQueued)) {
                return processBusyRejection(verified, safeMaxQueued)
            }
            val ticketId = nextQueueTicket.incrementAndGet()
            queuedTaskEnqueuedAt[ticketId] = nowMsProvider()
            notifyQueueStatus()
            val queueWaitBudgetMs = computeQueueWaitBudgetMs(verified)
            var timedOutInQueue = false
            try {
                if (queueWaitBudgetMs <= 0L) {
                    timedOutInQueue = true
                } else {
                    try {
                        withTimeout(queueWaitBudgetMs) {
                            taskMutex.lock()
                        }
                        holdsTaskLock = true
                    } catch (_: TimeoutCancellationException) {
                        timedOutInQueue = true
                    }
                }
            } finally {
                queuedTaskEnqueuedAt.remove(ticketId)
                queuedTasks.decrementAndGet()
                notifyQueueStatus()
            }
            if (timedOutInQueue && !holdsTaskLock) {
                val nowSec = nowSecProvider()
                val waitedSec = (nowSec - verified.receivedAtSec).coerceAtLeast(0L)
                return processExpiredAfterLock(
                    verified = verified,
                    nowSec = nowSec,
                    waitedSec = waitedSec,
                )
            }
        }

        val expiredCheck: Pair<Long, Long>?
        val responseOrNull: String?
        try {
            // 拿到 taskMutex 后二次校验信封 expires_at / TTL：过期直接丢弃，不执行、不升档、不拿 WakeLock
            expiredCheck = evaluateSecondaryExpiry(verified)
            if (expiredCheck != null) {
                responseOrNull = null
            } else {
                val preDecision = if (verified.paramsObj != null) {
                    ActionPolicy.evaluate(
                        action = verified.actionRaw,
                        remoteRequiresApproval = verified.remoteRequiresApproval,
                        isPaused = isPausedProvider(),
                    )
                } else {
                    null
                }
                val blockedForeground = if (preDecision != null &&
                    ActionPolicy.requiresMainScreenForegroundGuard(preDecision)
                ) {
                    foregroundWindowInspector?.let { inspector ->
                        runCatching { inspector() }.getOrNull()?.takeIf { it.blocked }
                    }
                } else {
                    null
                }
                if (blockedForeground != null && preDecision != null) {
                    responseOrNull = processForegroundBlacklistRejection(
                        verified = verified,
                        decision = preDecision,
                        fg = blockedForeground,
                    )
                } else {
                    val requiresUiAccessibility = preDecision != null &&
                        ActionPolicy.requiresUiAccessibility(preDecision)
                    val activeActionLabel = normalizedAction.orEmpty().ifBlank { "invalid.action" }
                    val lockAcquiredMs = nowMsProvider()
                    val queueWaitMs = (lockAcquiredMs - verified.receivedAtMs).coerceAtLeast(0L)
                    activeTaskInfo = ActiveTaskInfo(
                        taskId = verified.opened.envelope.taskId,
                        action = activeActionLabel,
                        startedAtMs = lockAcquiredMs,
                    )
                    executingTask = true
                    executingUiTask = requiresUiAccessibility
                    notifyQueueStatus()
                    onTaskExecutionStateChanged(true)
                    if (requiresUiAccessibility) {
                        onUiTaskExecutionStateChanged(true)
                    }
                    passwordHandoffCoordinator?.setActiveTaskId(verified.opened.envelope.taskId)
                    responseOrNull = try {
                        wakeLockManager.withTaskWakeLockSuspend(TaskWakeLockManager.MAX_WAKELOCK_MS) {
                            processVerifiedRequest(verified, queueWaitMs = queueWaitMs)
                        }
                    } finally {
                        passwordHandoffCoordinator?.setActiveTaskId(null)
                        if (requiresUiAccessibility) {
                            executingUiTask = false
                            onUiTaskExecutionStateChanged(false)
                        }
                        executingTask = false
                        activeTaskInfo = null
                        notifyQueueStatus()
                        onTaskExecutionStateChanged(false)
                    }
                }
            }
        } finally {
            if (holdsTaskLock) {
                taskMutex.unlock()
            }
        }

        if (expiredCheck != null) {
            return processExpiredAfterLock(
                verified = verified,
                nowSec = expiredCheck.first,
                waitedSec = expiredCheck.second,
            )
        }
        return responseOrNull
    }

    private fun verifyAndOpenRequest(
        rawEnvelopeJson: String,
        config: PairingConfig,
    ): VerifiedRequestContext? {
        val nowSec = nowSecProvider()
        val brainSignPubKey = try {
            PublicKeyCodec.fromSpkiBase64(config.brainSignPubKey, "brain_sign_pubkey")
        } catch (e: Exception) {
            appendAuditSafe(
                taskId = "config-error",
                action = "envelope.verify",
                resultCode = ErrorCodes.ERR_INVALID_PARAMS,
                localRequiresApproval = true,
                summary = "本地 brain_sign_pubkey 解析失败",
            )
            return null
        }

        val brainEcdhPubKey = try {
            PublicKeyCodec.fromSpkiBase64(config.effectiveBrainEcdhPubKey(), "brain_ecdh_pubkey")
        } catch (e: Exception) {
            appendAuditSafe(
                taskId = "config-error",
                action = "envelope.verify",
                resultCode = ErrorCodes.ERR_INVALID_PARAMS,
                localRequiresApproval = true,
                summary = "本地 brain_ecdh_pubkey 解析失败",
            )
            return null
        }

        // Step 1: 严格验签、防重放并解密（任一步失败立即丢弃，不向伪造发送方回包）
        val opened = try {
            EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = rawEnvelopeJson,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = config.brainId,
                expectedRecipientId = config.deviceId,
                senderSignPubKey = brainSignPubKey,
                recipientKeys = phoneKeys,
                replayStore = replayStore,
                nowSec = nowSec,
            )
        } catch (e: ProtocolCryptoException) {
            appendAuditSafe(
                taskId = extractUnverifiedTaskId(rawEnvelopeJson),
                action = "envelope.verify",
                resultCode = e.errorCode,
                localRequiresApproval = true,
                summary = "信封校验拒绝：${e.message}",
            )
            return null
        }

        val inner = opened.innerJson
        val actionRaw = (inner["action"] as? JsonPrimitive)?.contentOrNull
        val remoteRequiresApproval = (inner["requires_approval"] as? JsonPrimitive)?.booleanOrNull ?: false
        val paramsElement = inner["params"]
        val paramsObj: JsonObject? = when (paramsElement) {
            null -> JsonObject(emptyMap())
            is JsonObject -> paramsElement
            else -> null
        }

        return VerifiedRequestContext(
            config = config,
            brainEcdhPubKey = brainEcdhPubKey,
            opened = opened,
            actionRaw = actionRaw,
            remoteRequiresApproval = remoteRequiresApproval,
            paramsObj = paramsObj,
            receivedAtSec = nowSec,
            receivedAtMs = nowMsProvider(),
        )
    }

    private suspend fun processDeviceStatusFastPath(verified: VerifiedRequestContext): String? {
        val requestEnv = verified.opened.envelope
        val paramsObj = verified.paramsObj
        val (responsePayload, auditAction, auditSummary) = if (paramsObj == null) {
            Triple(
                TaskResponsePayload(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "params 字段必须为 JSON 对象",
                    policy = ResponsePolicyInfo(localRequiresApproval = true, redactedCount = 0),
                ),
                "device.status",
                "device.status 参数 params 非 JSON 对象",
            )
        } else {
            when (val decision = ActionPolicy.evaluate(verified.actionRaw, verified.remoteRequiresApproval, isPausedProvider())) {
                is PolicyDecision.Reject -> Triple(
                    TaskResponsePayload(
                        ok = false,
                        code = decision.errorCode,
                        message = decision.message,
                        policy = ResponsePolicyInfo(
                            localRequiresApproval = decision.localRequiresApproval,
                            redactedCount = 0,
                        ),
                    ),
                    decision.action.ifBlank { "device.status" },
                    "本地策略拦截：${decision.errorCode} (${decision.message})",
                )
                is PolicyDecision.AllowReadOnly -> {
                    val statusTimeoutMs = minOf(taskTimeoutMs, DEVICE_STATUS_FAST_PATH_TIMEOUT_MS)
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "device.status 快通道执行超过 ${statusTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_INVALID_PARAMS,
                        overrideTimeoutMs = statusTimeoutMs,
                    ) {
                        actionExecutor.executeReadOnlySuspend(decision.action, paramsObj)
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                else -> Triple(
                    TaskResponsePayload(
                        ok = false,
                        code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                        message = "不支持的 device.status 策略分支",
                        policy = ResponsePolicyInfo(localRequiresApproval = true, redactedCount = 0),
                    ),
                    "device.status",
                    "device.status 策略不匹配",
                )
            }
        }

        appendAuditSafe(
            taskId = requestEnv.taskId,
            action = auditAction,
            resultCode = responsePayload.code,
            localRequiresApproval = responsePayload.policy.localRequiresApproval,
            redactedCount = responsePayload.policy.redactedCount,
            summary = auditSummary,
            timestampSec = nowSecProvider(),
        )

        return sealResponseSafely(
            requestTaskId = requestEnv.taskId,
            requestSeq = requestEnv.seq,
            config = verified.config,
            brainEcdhPubKey = verified.brainEcdhPubKey,
            payload = responsePayload,
        )
    }

    private fun processBusyRejection(
        verified: VerifiedRequestContext,
        maxQueueDepth: Int,
    ): String? {
        val requestEnv = verified.opened.envelope
        val active = activeTaskInfo
        val queueDepth = queuedTasks.get()
        val nowMs = nowMsProvider()
        val requestedAction = verified.actionRaw?.trim().orEmpty().ifBlank { "unknown" }
        val payload = TaskResponsePayload(
            ok = false,
            code = ErrorCodes.ERR_DEVICE_BUSY,
            message = "设备繁忙，排队任务已达上限（queue_depth=$queueDepth, max_queue_depth=$maxQueueDepth），当前执行任务：${active?.action ?: "unknown"}",
            policy = ResponsePolicyInfo(localRequiresApproval = false, redactedCount = 0),
            data = buildJsonObject {
                put("queue_depth", queueDepth)
                put("max_queue_depth", maxQueueDepth)
                put("active_task_action", active?.action)
                put("active_task_id", active?.taskId)
                put("active_task_started_at_ms", active?.startedAtMs)
                if (active != null) {
                    put("active_task_elapsed_ms", (nowMs - active.startedAtMs).coerceAtLeast(0L))
                }
                put("rejected_action", requestedAction)
            },
        )

        appendAuditSafe(
            taskId = requestEnv.taskId,
            action = requestedAction,
            resultCode = ErrorCodes.ERR_DEVICE_BUSY,
            localRequiresApproval = false,
            summary = "队列背压拒绝：queue=$queueDepth/$maxQueueDepth, active_action=${active?.action ?: "none"}, active_task_id=${active?.taskId ?: "none"}",
            timestampSec = nowSecProvider(),
        )

        return sealResponseSafely(
            requestTaskId = requestEnv.taskId,
            requestSeq = requestEnv.seq,
            config = verified.config,
            brainEcdhPubKey = verified.brainEcdhPubKey,
            payload = payload,
        )
    }

    private fun processForegroundBlacklistRejection(
        verified: VerifiedRequestContext,
        decision: PolicyDecision,
        fg: ForegroundWindowInfo,
    ): String? {
        val requestEnv = verified.opened.envelope
        val payload = TaskResponsePayload(
            ok = false,
            code = fg.guardCode,
            message = fg.message,
            policy = ResponsePolicyInfo(
                localRequiresApproval = decision.localRequiresApproval,
                redactedCount = 0,
            ),
            data = buildJsonObject {
                put("blocked", true)
                put("fused", fg.guardCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
            },
        )
        appendAuditSafe(
            taskId = requestEnv.taskId,
            action = decision.action,
            resultCode = fg.guardCode,
            localRequiresApproval = decision.localRequiresApproval,
            summary = "任务开始前现查前台安全黑名单拦截：${decision.action} -> ${fg.guardCode} (${fg.message})",
            timestampSec = nowSecProvider(),
        )
        return sealResponseSafely(
            requestTaskId = requestEnv.taskId,
            requestSeq = requestEnv.seq,
            config = verified.config,
            brainEcdhPubKey = verified.brainEcdhPubKey,
            payload = payload,
        )
    }

    private fun processExpiredAfterLock(
        verified: VerifiedRequestContext,
        nowSec: Long,
        waitedSec: Long,
    ): String? {
        val requestEnv = verified.opened.envelope
        val actionLabel = verified.actionRaw?.trim().orEmpty().ifBlank { "envelope.expired" }
        val payload = TaskResponsePayload(
            ok = false,
            code = ErrorCodes.ERR_ENVELOPE_EXPIRED,
            message = "任务排队等待执行锁期间信封已过期，已直接丢弃且未执行（expires_at=${requestEnv.expiresAt}, now=$nowSec, waited=${waitedSec}s）",
            policy = ResponsePolicyInfo(localRequiresApproval = false, redactedCount = 0),
            data = buildJsonObject {
                put("expired", true)
                put("issued_at", requestEnv.issuedAt)
                put("expires_at", requestEnv.expiresAt)
                put("now_sec", nowSec)
                put("waited_sec", waitedSec)
            },
        )

        appendAuditSafe(
            taskId = requestEnv.taskId,
            action = actionLabel,
            resultCode = ErrorCodes.ERR_ENVELOPE_EXPIRED,
            localRequiresApproval = false,
            summary = "获锁后二次校验过期丢弃：expires_at=${requestEnv.expiresAt}, now=$nowSec, waited=${waitedSec}s",
            timestampSec = nowSec,
        )

        return sealResponseSafely(
            requestTaskId = requestEnv.taskId,
            requestSeq = requestEnv.seq,
            config = verified.config,
            brainEcdhPubKey = verified.brainEcdhPubKey,
            payload = payload,
        )
    }

    private fun processHandoffResumeFastPath(verified: VerifiedRequestContext): String? {
        val requestEnv = verified.opened.envelope
        val paramsObj = verified.paramsObj
        val (responsePayload, auditAction, auditSummary) = if (paramsObj == null) {
            Triple(
                TaskResponsePayload(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "params 字段必须为 JSON 对象",
                    policy = ResponsePolicyInfo(localRequiresApproval = true, redactedCount = 0),
                ),
                "handoff.resume",
                "handoff.resume 参数 params 非 JSON 对象",
            )
        } else {
            when (val decision = ActionPolicy.evaluate(verified.actionRaw, verified.remoteRequiresApproval, isPausedProvider())) {
                is PolicyDecision.Reject -> Triple(
                    TaskResponsePayload(
                        ok = false,
                        code = decision.errorCode,
                        message = decision.message,
                        policy = ResponsePolicyInfo(
                            localRequiresApproval = decision.localRequiresApproval,
                            redactedCount = 0,
                        ),
                    ),
                    decision.action.ifBlank { "handoff.resume" },
                    "本地策略拦截：${decision.errorCode} (${decision.message})",
                )
                is PolicyDecision.AllowHandoff -> {
                    val outcome = handleHandoffResume(paramsObj)
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                else -> Triple(
                    TaskResponsePayload(
                        ok = false,
                        code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                        message = "不支持的 handoff 动作",
                        policy = ResponsePolicyInfo(localRequiresApproval = true, redactedCount = 0),
                    ),
                    "handoff.resume",
                    "handoff.resume 策略不匹配",
                )
            }
        }

        appendAuditSafe(
            taskId = requestEnv.taskId,
            action = auditAction,
            resultCode = responsePayload.code,
            localRequiresApproval = responsePayload.policy.localRequiresApproval,
            redactedCount = responsePayload.policy.redactedCount,
            summary = auditSummary,
            timestampSec = nowSecProvider(),
        )

        return sealResponseSafely(
            requestTaskId = requestEnv.taskId,
            requestSeq = requestEnv.seq,
            config = verified.config,
            brainEcdhPubKey = verified.brainEcdhPubKey,
            payload = responsePayload,
        )
    }

    private fun handleHandoffResume(params: JsonObject): ActionExecutionOutcome {
        val handoffIdElem = params["handoff_id"]
        val handoffId: String? = when (handoffIdElem) {
            null, is JsonNull -> null
            is JsonPrimitive -> {
                if (!handoffIdElem.isString) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "handoff.resume 参数 handoff_id 必须为字符串",
                        auditSummary = "handoff.resume 参数非法：handoff_id 非字符串",
                    )
                }
                handoffIdElem.content.trim().takeIf { it.isNotEmpty() }
            }
            else -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "handoff.resume 参数 handoff_id 必须为字符串",
                    auditSummary = "handoff.resume 参数非法：handoff_id 非字符串",
                )
            }
        }

        val coordinator = passwordHandoffCoordinator
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "当前执行器未启用密码主屏交接协调器",
                auditSummary = "handoff.resume 失败：未启用协调器",
            )

        val result = coordinator.resumeHandoff(source = "protocol", expectedHandoffId = handoffId)
        return if (result.resumed) {
            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = result.message,
                data = buildJsonObject {
                    put("resumed", true)
                    result.handoffId?.let { put("handoff_id", it) }
                },
                auditSummary = "handoff.resume 成功：handoff_id=${result.handoffId ?: "unknown"}",
            )
        } else {
            ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = result.message,
                data = buildJsonObject {
                    put("resumed", false)
                    result.handoffId?.let { put("handoff_id", it) }
                },
                auditSummary = "handoff.resume 失败：${result.message}",
            )
        }
    }

    private suspend fun processVerifiedRequest(
        verified: VerifiedRequestContext,
        queueWaitMs: Long = 0L,
    ): String? {
        val config = verified.config
        val brainEcdhPubKey = verified.brainEcdhPubKey
        val requestEnv = verified.opened.envelope
        val actionRaw = verified.actionRaw
        val remoteRequiresApproval = verified.remoteRequiresApproval
        val paramsObj = verified.paramsObj

        val (responsePayload, auditAction, auditSummary) = if (paramsObj == null) {
            Triple(
                TaskResponsePayload(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "params 字段必须为 JSON 对象",
                    policy = ResponsePolicyInfo(localRequiresApproval = true, redactedCount = 0),
                ),
                actionRaw?.trim().orEmpty().ifBlank { "invalid.params" },
                "任务参数 params 非 JSON 对象",
            )
        } else {
            // Step 3: 本地零信任 Guard 策略评估（忽略远端 requires_approval）
            when (val decision = ActionPolicy.evaluate(actionRaw, remoteRequiresApproval, isPausedProvider())) {
                is PolicyDecision.Reject -> {
                    Triple(
                        TaskResponsePayload(
                            ok = false,
                            code = decision.errorCode,
                            message = decision.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval,
                                redactedCount = 0,
                            ),
                        ),
                        decision.action.ifBlank { "invalid.action" },
                        "本地策略拦截：${decision.errorCode} (${decision.message})",
                    )
                }
                is PolicyDecision.AllowReadOnly -> {
                    // Step 4: 带超时的只读动作执行（默认收紧至 <=25s，早于中继 30s 等待返回明确错误且不堵队列）
                    val roTimeoutMs = minOf(taskTimeoutMs, READ_ONLY_ACTION_TIMEOUT_CAP_MS)
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "本地只读任务执行超过 ${roTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_INVALID_PARAMS,
                        overrideTimeoutMs = roTimeoutMs,
                    ) {
                        actionExecutor.executeReadOnlySuspend(decision.action, paramsObj)
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowOperation -> {
                    // Step 4: 带超时的受控操作动作执行（为 30s 敏感词确认弹窗及密码主屏交接预留缓冲时间）
                    val handoffBudgetMs = passwordHandoffCoordinator?.let { it.configuredTimeoutMs() + 15_000L } ?: 0L
                    val opTimeoutMs = maxOf(
                        taskTimeoutMs,
                        SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 10_000L,
                        handoffBudgetMs,
                    )
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "本地操作任务执行超过 ${opTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = opTimeoutMs,
                    ) {
                        operationExecutor.executeOperation(decision.action, paramsObj)
                    }
                    val sanitizedAuditSummary = if (decision.action == "ui.input" &&
                        (outcome.data["handoff"] as? JsonPrimitive)?.booleanOrNull != true
                    ) {
                        buildUiInputAuditSummary(paramsObj, outcome)
                    } else {
                        outcome.auditSummary
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        sanitizedAuditSummary,
                    )
                }
                is PolicyDecision.AllowVirtualDisplay -> {
                    // Step 4: 分动作超时预算：仅可能触发本地确认弹窗或密码交接的交互动作延长超时；
                    // display.tree 等查询/建屏动作收紧至 <=25s，避免挂死 135s+ 堵死队列。
                    val vdTimeoutMs = when (decision.action) {
                        "display.input" -> {
                            val handoffBudgetMs = passwordHandoffCoordinator?.let { it.configuredTimeoutMs() + 15_000L } ?: 0L
                            maxOf(
                                taskTimeoutMs,
                                SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 10_000L,
                                handoffBudgetMs,
                            )
                        }
                        "display.tap", "display.tap_text_ocr", "display.long_press" -> {
                            maxOf(
                                taskTimeoutMs,
                                SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 10_000L,
                            )
                        }
                        "display.tree" -> {
                            minOf(taskTimeoutMs, DISPLAY_TREE_TIMEOUT_CAP_MS)
                        }
                        "display.tasks", "display.capture" -> {
                            minOf(taskTimeoutMs, READ_ONLY_ACTION_TIMEOUT_CAP_MS)
                        }
                        else -> taskTimeoutMs
                    }
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "虚拟屏任务执行超过 ${vdTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = vdTimeoutMs,
                    ) {
                        virtualDisplayExecutor.executeVirtualDisplayAction(decision.action, paramsObj)
                    }
                    val sanitizedAuditSummary = if (decision.action == "display.input" &&
                        (outcome.data["handoff"] as? JsonPrimitive)?.booleanOrNull != true
                    ) {
                        buildDisplayInputAuditSummary(paramsObj, outcome)
                    } else {
                        outcome.auditSummary
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        sanitizedAuditSummary,
                    )
                }
                is PolicyDecision.AllowSelfUpdate -> {
                    // Step 4: 带超时的签名自更新执行（下载/SHA-256/证书/包名/versionCode校验 + Dhizuku静默或PackageInstaller弹窗）
                    val selfUpdateTimeoutMs = maxOf(taskTimeoutMs, 60_000L)
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "自更新任务执行超过 ${selfUpdateTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = selfUpdateTimeoutMs,
                    ) {
                        selfUpdateExecutor.executeSelfUpdate(decision.action, paramsObj)
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowTokenRotate -> {
                    // Step 4: 更新本地 device_token 并触发使用新令牌重连（审计不记令牌值）
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "令牌轮换任务执行超过 ${taskTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                    ) {
                        tokenRotateExecutor.executeTokenRotate(decision.action, paramsObj, config)
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowProgram -> {
                    // Step 4: 技能回放 Guarded Programs（program.run 预留多步、本地确认弹窗与密码主屏交接超时窗口）
                    val handoffBudgetMs = passwordHandoffCoordinator?.let { it.configuredTimeoutMs() + 45_000L } ?: 0L
                    val progTimeoutMs = if (decision.action == "program.run") {
                        maxOf(taskTimeoutMs, PROGRAM_RUN_TIMEOUT_MS, handoffBudgetMs)
                    } else {
                        taskTimeoutMs
                    }
                    val runDeadlineAtMs = if (decision.action == "program.run") {
                        nowMsProvider() + progTimeoutMs
                    } else {
                        null
                    }
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "技能程序任务执行超过 ${progTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = progTimeoutMs,
                    ) {
                        effectiveProgramExecutor.executeProgramAction(
                            taskId = requestEnv.taskId,
                            action = decision.action,
                            params = paramsObj,
                            deadlineAtMs = runDeadlineAtMs,
                        )
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowHandoff -> {
                    val outcome = handleHandoffResume(paramsObj)
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowDhizukuAppControl -> {
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "Dhizuku 应用管理任务执行超过 ${taskTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                    ) {
                        dhizukuAppExecutor.executeDhizukuAppAction(decision.action, paramsObj)
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowFileTransfer -> {
                    val fileTimeoutMs = if (decision.action == FileTransferActionHandlers.ACTION_FILE_DELETE) {
                        maxOf(taskTimeoutMs, SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 10_000L)
                    } else {
                        minOf(taskTimeoutMs, READ_ONLY_ACTION_TIMEOUT_CAP_MS)
                    }
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "文件任务执行超过 ${fileTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = fileTimeoutMs,
                    ) {
                        fileTransferExecutor.executeFileAction(decision.action, paramsObj)
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowAppLifecycle -> {
                    val lifecycleTimeoutMs = when (decision.action) {
                        AppLifecycleActionHandlers.ACTION_APP_FORCE_STOP -> taskTimeoutMs
                        else -> maxOf(
                            taskTimeoutMs,
                            SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 35_000L,
                        )
                    }
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "应用生命周期任务执行超过 ${lifecycleTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = lifecycleTimeoutMs,
                    ) {
                        appLifecycleExecutor.executeAppLifecycleAction(decision.action, paramsObj)
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowSystemControl -> {
                    val sysTimeoutMs = maxOf(
                        taskTimeoutMs,
                        SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 15_000L,
                    )
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "系统控制任务执行超过 ${sysTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = sysTimeoutMs,
                    ) {
                        val executor = systemControlExecutor
                        if (executor == null) {
                            ActionExecutionOutcome(
                                ok = false,
                                code = ErrorCodes.ERR_ACTION_FAILED,
                                message = "系统控制执行器未初始化：${decision.action}",
                                auditSummary = "${decision.action} 失败：系统控制执行器未初始化",
                            )
                        } else {
                            executor.executeSystemControlAction(decision.action, paramsObj)
                        }
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = decision.localRequiresApproval || outcome.localRequiresApproval,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
                is PolicyDecision.AllowHighRisk -> {
                    val hrTimeoutMs = when (decision.action) {
                        SensorCaptureActionHandler.ACTION_MIC_RECORD -> maxOf(
                            taskTimeoutMs,
                            SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 80_000L,
                        )
                        ShellExecActionHandler.ACTION -> maxOf(
                            taskTimeoutMs,
                            SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 35_000L,
                        )
                        else -> maxOf(
                            taskTimeoutMs,
                            SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 20_000L,
                        )
                    }
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "高风险任务执行超过 ${hrTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = hrTimeoutMs,
                    ) {
                        val executor = highRiskExecutor
                        if (executor == null) {
                            ActionExecutionOutcome(
                                ok = false,
                                code = ErrorCodes.ERR_HIGH_RISK_SWITCH_DISABLED,
                                message = "高风险能力执行器未初始化：${decision.action}",
                                localRequiresApproval = true,
                                auditSummary = "${decision.action} 拒绝：高风险执行器未初始化",
                            )
                        } else {
                            executor.executeHighRiskAction(decision.action, paramsObj)
                        }
                    }
                    Triple(
                        TaskResponsePayload(
                            ok = outcome.ok,
                            code = outcome.code,
                            message = outcome.message,
                            policy = ResponsePolicyInfo(
                                localRequiresApproval = true,
                                redactedCount = outcome.redactedCount,
                            ),
                            data = outcome.data,
                        ),
                        decision.action,
                        outcome.auditSummary,
                    )
                }
            }
        }

        // Step 5: 写入本地防篡改哈希链审计日志
        val transitAgeSec = (verified.receivedAtSec - requestEnv.issuedAt).coerceAtLeast(0L)
        val timingSuffix = if (auditAction == "display.tree" || queueWaitMs >= 200L || transitAgeSec >= 3L) {
            " [q=${queueWaitMs}ms,age=${transitAgeSec}s]"
        } else {
            ""
        }
        appendAuditSafe(
            taskId = requestEnv.taskId,
            action = auditAction,
            resultCode = responsePayload.code,
            localRequiresApproval = responsePayload.policy.localRequiresApproval,
            redactedCount = responsePayload.policy.redactedCount,
            summary = auditSummary + timingSuffix,
            timestampSec = nowSecProvider(),
        )

        // Step 6: 加密并签名 task.response 信封回传
        val sealStartNs = System.nanoTime()
        val sealed = sealResponseSafely(
            requestTaskId = requestEnv.taskId,
            requestSeq = requestEnv.seq,
            config = config,
            brainEcdhPubKey = brainEcdhPubKey,
            payload = responsePayload,
        )
        if (auditAction == "display.tree") {
            val sealMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                (System.nanoTime() - sealStartNs).coerceAtLeast(0L),
            )
            runCatching {
                android.util.Log.i(
                    "MuseTreeTiming",
                    "display.tree task_id=${requestEnv.taskId} ok=${responsePayload.ok} code=${responsePayload.code} queue_wait_ms=$queueWaitMs transit_age_s=$transitAgeSec seal_ms=$sealMs env_bytes=${sealed?.toByteArray(Charsets.UTF_8)?.size ?: 0}",
                )
            }
        }
        return sealed
    }

    /**
     * 隔离式硬超时执行器：
     * - 在独立守护工作线程上执行动作（同时兼容 suspend 与同步阻塞 Binder/Shell 调用）；
     * - 超时立即取消协程 + interrupt() 中断阻塞线程 + 立即返回 ERR_RELAY_TIMEOUT 并释放 taskMutex；
     * - 即使底层 Binder 不可中断，滞留线程也会被隔离弃置（quarantine），绝不成僵尸锁死后续队列。
     */
    private suspend fun executeActionWithTimeout(
        action: String,
        timeoutMessage: String,
        exceptionErrorCode: String,
        overrideTimeoutMs: Long = taskTimeoutMs,
        block: suspend () -> ActionExecutionOutcome,
    ): ActionExecutionOutcome {
        val deferred = CompletableDeferred<ActionExecutionOutcome>()
        val workerThreadRef = AtomicReference<Thread?>(null)
        val timedOutFlag = java.util.concurrent.atomic.AtomicBoolean(false)
        val workerStateLock = Any()
        var workerFinished = false
        var countedAsQuarantined = false
        val workerJob = isolatedWorkerScope.launch {
            workerThreadRef.set(Thread.currentThread())
            try {
                val res = block()
                deferred.complete(res)
            } catch (ce: CancellationException) {
                deferred.completeExceptionally(ce)
                throw ce
            } catch (t: Throwable) {
                deferred.completeExceptionally(t)
            } finally {
                workerThreadRef.set(null)
                synchronized(workerStateLock) {
                    workerFinished = true
                    if (countedAsQuarantined) {
                        countedAsQuarantined = false
                        quarantinedWorkers.updateAndGet { prev -> (prev - 1).coerceAtLeast(0) }
                    }
                }
            }
        }
        return try {
            withTimeout(overrideTimeoutMs) {
                deferred.await()
            }
        } catch (_: TimeoutCancellationException) {
            if (timedOutFlag.compareAndSet(false, true)) {
                synchronized(workerStateLock) {
                    if (!workerFinished && !countedAsQuarantined) {
                        countedAsQuarantined = true
                        quarantinedWorkers.incrementAndGet()
                    }
                }
            }
            workerJob.cancel()
            workerThreadRef.get()?.interrupt()
            ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_RELAY_TIMEOUT,
                message = timeoutMessage,
                auditSummary = "$action 执行超时（已隔离释放队列锁）",
            )
        } catch (e: CancellationException) {
            workerJob.cancel()
            workerThreadRef.get()?.interrupt()
            throw e
        } catch (t: Throwable) {
            ActionExecutionOutcome(
                ok = false,
                code = exceptionErrorCode,
                message = "执行异常：${t.javaClass.simpleName}",
                auditSummary = "$action 执行异常：${t.javaClass.simpleName}",
            )
        }
    }

    private fun buildUiInputAuditSummary(
        params: JsonObject,
        outcome: ActionExecutionOutcome,
    ): String {
        val textLength = (params["text"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.content
            ?.length
        return if (textLength != null) {
            val status = if (outcome.ok) "成功" else "失败(${outcome.code})"
            "ui.input $status：text_length=$textLength"
        } else {
            "ui.input 失败(${outcome.code})：参数无效"
        }
    }

    private fun buildDisplayInputAuditSummary(
        params: JsonObject,
        outcome: ActionExecutionOutcome,
    ): String {
        val textLength = (params["text"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.content
            ?.length
        val displayId = (params["display_id"] as? JsonPrimitive)
            ?.takeIf { !it.isString }
            ?.content
        val inputPath = (outcome.data["input_path"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.content
            ?.takeIf { it.isNotBlank() }
        return if (textLength != null) {
            val status = if (outcome.ok) "成功" else "失败(${outcome.code})"
            buildString {
                append("display.input ").append(status)
                append("：display_id=").append(displayId ?: "?")
                append(", text_length=").append(textLength)
                if (inputPath != null) {
                    append(", input_path=").append(inputPath)
                }
            }
        } else {
            "display.input 失败(${outcome.code})：参数无效"
        }
    }

    private fun sealResponseSafely(
        requestTaskId: String,
        requestSeq: Long,
        config: PairingConfig,
        brainEcdhPubKey: java.security.PublicKey,
        payload: TaskResponsePayload,
    ): String? {
        val nowSec = nowSecProvider()
        val innerJsonStr = json.encodeToString(payload)
        return try {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_RESPONSE,
                taskId = requestTaskId,
                seq = requestSeq,
                senderId = config.deviceId,
                recipientId = config.brainId,
                innerPayloadJson = innerJsonStr,
                senderKeys = phoneKeys,
                recipientEcdhPubKey = brainEcdhPubKey,
                issuedAtSec = nowSec,
                ttlSeconds = CryptoConstants.DEFAULT_TTL_SECONDS,
            )
            EnvelopeCodec.encodeEnvelopeJson(env)
        } catch (e: ProtocolCryptoException) {
            // 若因界面树载荷过大导致超出 256 KiB，降级回传紧凑错误信封
            val fallback = TaskResponsePayload(
                ok = false,
                code = e.errorCode,
                message = "响应封装失败：${e.message}",
                policy = payload.policy,
            )
            runCatching {
                val env = EnvelopeCodec.sealEnvelope(
                    msgType = CryptoConstants.MSG_TYPE_RESPONSE,
                    taskId = requestTaskId,
                    seq = requestSeq,
                    senderId = config.deviceId,
                    recipientId = config.brainId,
                    innerPayloadJson = json.encodeToString(fallback),
                    senderKeys = phoneKeys,
                    recipientEcdhPubKey = brainEcdhPubKey,
                    issuedAtSec = nowSec,
                    ttlSeconds = CryptoConstants.DEFAULT_TTL_SECONDS,
                )
                EnvelopeCodec.encodeEnvelopeJson(env)
            }.getOrNull()
        }
    }

    private fun extractUnverifiedTaskId(rawJson: String): String {
        val obj = runCatching { json.parseToJsonElement(rawJson) as? JsonObject }.getOrNull()
        val candidate = (obj?.get("task_id") as? JsonPrimitive)?.contentOrNull?.trim()
        return if (CryptoConstants.isValidSafeId(candidate, 8, 64)) {
            candidate!!
        } else {
            "invalid-envelope"
        }
    }

    private fun appendAuditSafe(
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        redactedCount: Int = 0,
        summary: String,
        timestampSec: Long = nowSecProvider(),
    ) {
        runCatching {
            auditLog.append(
                taskId = taskId,
                action = action,
                resultCode = resultCode,
                localRequiresApproval = localRequiresApproval,
                redactedCount = redactedCount,
                summary = summary,
                timestampSec = timestampSec,
            )
        }
    }

    private fun dispatchProgramStepAction(
        stepAction: String,
        stepParams: JsonObject,
    ): ActionExecutionOutcome {
        return when (val decision = ActionPolicy.evaluate(stepAction, false, isPausedProvider())) {
            is PolicyDecision.AllowReadOnly -> actionExecutor.executeReadOnly(decision.action, stepParams)
            is PolicyDecision.AllowOperation -> operationExecutor.executeOperation(decision.action, stepParams)
            is PolicyDecision.AllowVirtualDisplay -> virtualDisplayExecutor.executeVirtualDisplayAction(decision.action, stepParams)
            is PolicyDecision.Reject -> ActionExecutionOutcome(
                ok = false,
                code = decision.errorCode,
                message = decision.message,
                auditSummary = "步骤策略拦截：${decision.errorCode}",
                localRequiresApproval = decision.localRequiresApproval,
            )
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "程序步骤禁止调用动作: $stepAction",
                auditSummary = "步骤禁止动作：$stepAction",
                localRequiresApproval = true,
            )
        }
    }

    companion object {
        const val DEFAULT_TASK_TIMEOUT_MS = 30_000L
        const val READ_ONLY_ACTION_TIMEOUT_CAP_MS = 25_000L
        const val DISPLAY_TREE_TIMEOUT_CAP_MS = 4_800L
        const val DEVICE_STATUS_FAST_PATH_TIMEOUT_MS = 5_000L
        const val PROGRAM_RUN_TIMEOUT_MS = 120_000L
        const val MAX_QUEUED_TASKS = 2
    }
}
