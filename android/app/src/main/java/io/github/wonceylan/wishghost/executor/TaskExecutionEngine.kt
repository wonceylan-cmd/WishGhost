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
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.TaskDispatcherHook
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.update.SelfUpdateActionExecutor
import io.github.wonceylan.wishghost.update.SelfUpdateActionHandlers
import kotlinx.coroutines.TimeoutCancellationException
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
    private val taskTimeoutMs: Long = DEFAULT_TASK_TIMEOUT_MS,
    private val operationExecutor: OperationActionExecutor = AndroidOperationActionExecutor(),
    private val onTaskExecutionStateChanged: (Boolean) -> Unit = {},
    private val virtualDisplayExecutor: VirtualDisplayActionExecutor = VirtualDisplayActionHandlers(),
    private val selfUpdateExecutor: SelfUpdateActionExecutor = SelfUpdateActionHandlers(),
    private val tokenRotateExecutor: TokenRotateActionExecutor = TokenRotationActionHandlers(),
    private val programStore: GuardedProgramStore = InMemoryGuardedProgramStore(),
    private val programUiTreeProvider: ((Int) -> UiTreeCaptureResult)? = null,
    private val programExecutor: ProgramActionExecutor? = null,
    private val passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
    private val dhizukuAppExecutor: DhizukuAppActionExecutor = DhizukuAppActionHandlers(),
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
        nowSecProvider = nowSecProvider,
    )

    private val envelopeOpenMutex = Mutex()
    private val taskMutex = Mutex()
    @Volatile
    private var executingTask: Boolean = false
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    fun isExecutingTask(): Boolean = executingTask

    private data class VerifiedRequestContext(
        val config: PairingConfig,
        val brainEcdhPubKey: java.security.PublicKey,
        val opened: io.github.wonceylan.wishghost.crypto.OpenedEnvelope,
        val actionRaw: String?,
        val remoteRequiresApproval: Boolean,
        val paramsObj: JsonObject?,
    )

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

        // 快速通道：handoff.resume 允许在原任务正阻塞等待密码主屏交接时并行唤醒，避免与 taskMutex 死锁
        if (verified.actionRaw?.trim() == "handoff.resume") {
            return processHandoffResumeFastPath(verified)
        }

        return taskMutex.withLock {
            executingTask = true
            onTaskExecutionStateChanged(true)
            passwordHandoffCoordinator?.setActiveTaskId(verified.opened.envelope.taskId)
            try {
                wakeLockManager.withTaskWakeLockSuspend(TaskWakeLockManager.MAX_WAKELOCK_MS) {
                    processVerifiedRequest(verified)
                }
            } finally {
                passwordHandoffCoordinator?.setActiveTaskId(null)
                executingTask = false
                onTaskExecutionStateChanged(false)
            }
        }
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
                    // Step 4: 带超时的只读动作执行
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "本地只读任务执行超过 ${taskTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_INVALID_PARAMS,
                    ) {
                        actionExecutor.executeReadOnly(decision.action, paramsObj)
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
                    // Step 4: 带超时的虚拟屏协议动作执行（为 30s 敏感词确认弹窗及密码主屏交接预留缓冲时间）
                    val handoffBudgetMs = passwordHandoffCoordinator?.let { it.configuredTimeoutMs() + 15_000L } ?: 0L
                    val vdTimeoutMs = maxOf(
                        taskTimeoutMs,
                        SensitiveConfirmationPolicy.DEFAULT_CONFIRM_TIMEOUT_MS + 10_000L,
                        handoffBudgetMs,
                    )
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
                    val outcome = executeActionWithTimeout(
                        action = decision.action,
                        timeoutMessage = "技能程序任务执行超过 ${progTimeoutMs / 1000L}s 上限",
                        exceptionErrorCode = ErrorCodes.ERR_ACTION_FAILED,
                        overrideTimeoutMs = progTimeoutMs,
                    ) {
                        effectiveProgramExecutor.executeProgramAction(requestEnv.taskId, decision.action, paramsObj)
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
            }
        }

        // Step 5: 写入本地防篡改哈希链审计日志
        appendAuditSafe(
            taskId = requestEnv.taskId,
            action = auditAction,
            resultCode = responsePayload.code,
            localRequiresApproval = responsePayload.policy.localRequiresApproval,
            redactedCount = responsePayload.policy.redactedCount,
            summary = auditSummary,
            timestampSec = nowSecProvider(),
        )

        // Step 6: 加密并签名 task.response 信封回传
        return sealResponseSafely(
            requestTaskId = requestEnv.taskId,
            requestSeq = requestEnv.seq,
            config = config,
            brainEcdhPubKey = brainEcdhPubKey,
            payload = responsePayload,
        )
    }

    private suspend fun executeActionWithTimeout(
        action: String,
        timeoutMessage: String,
        exceptionErrorCode: String,
        overrideTimeoutMs: Long = taskTimeoutMs,
        block: () -> ActionExecutionOutcome,
    ): ActionExecutionOutcome {
        return try {
            withTimeout(overrideTimeoutMs) {
                block()
            }
        } catch (_: TimeoutCancellationException) {
            ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_RELAY_TIMEOUT,
                message = timeoutMessage,
                auditSummary = "$action 执行超时",
            )
        } catch (e: Exception) {
            ActionExecutionOutcome(
                ok = false,
                code = exceptionErrorCode,
                message = "执行异常：${e.javaClass.simpleName}",
                auditSummary = "$action 执行异常：${e.javaClass.simpleName}",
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
        const val PROGRAM_RUN_TIMEOUT_MS = 120_000L
    }
}
