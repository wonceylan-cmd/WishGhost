package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.EventSeqStore
import io.github.wonceylan.wishghost.crypto.HandoffEventPayload
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * 聚焦/目标输入框的纯元数据快照（绝不包含密码/OTP 等用户输入正文）。
 */
data class FocusedInputMetadata(
    val packageName: String?,
    val className: String?,
    val viewIdResourceName: String?,
    val hintText: String?,
    val contentDescription: String?,
    val isEditable: Boolean,
    val isPassword: Boolean,
    val isPasswordInputType: Boolean,
    val inputType: Int = 0,
)

/**
 * 当前处于等待人工填写状态的主屏交接信息（仅含非敏感元数据，绝不含任何用户输入内容）。
 */
data class ActiveHandoffState(
    val handoffId: String,
    val taskId: String,
    val action: String,
    val packageName: String,
    val reason: String,
    val displayId: Int,
    val fromVirtualDisplay: Boolean,
    val broughtToMainDisplay: Boolean,
    val timeoutSec: Long,
    val startedAtMs: Long,
    val deadlineAtMs: Long,
) {
    fun reasonDisplayZh(): String = when (reason) {
        PasswordHandoffPolicy.REASON_OTP_INPUT -> "验证码输入框"
        else -> "密码输入框"
    }
}

enum class HandoffOutcomeStatus {
    RESUMED,
    TIMEOUT,
    PAUSED,
    CANCELLED,
}

data class HandoffOutcome(
    val status: HandoffOutcomeStatus,
    val handoffId: String,
    val packageName: String,
    val reason: String,
    val timeoutSec: Long,
    val displayId: Int,
    val fromVirtualDisplay: Boolean,
    val broughtToMainDisplay: Boolean,
    val resumedBy: String? = null,
    val eventSent: Boolean = false,
)

data class HandoffResumeResult(
    val resumed: Boolean,
    val handoffId: String? = null,
    val message: String,
)

fun interface HandoffEventSender {
    fun sendHandoffEvent(payload: HandoffEventPayload): Boolean
}

/**
 * 经现有加密事件通道发送 event.handoff（复用既有 EventSeqStore 与 EnvelopeCodec，不改 seq 或加密签名）。
 */
class EncryptedHandoffEventSender(
    private val configProvider: () -> PairingConfig?,
    private val phoneKeys: PhoneKeyProvider,
    private val eventSeqStore: EventSeqStore,
    private val isPausedProvider: () -> Boolean,
    private val envelopeSender: (String) -> Boolean,
    private val canSendProvider: () -> Boolean = { true },
    private val nowSecProvider: () -> Long = { System.currentTimeMillis() / 1000L },
    private val taskIdFactory: () -> String = { "evt-ho-${UUID.randomUUID()}" },
    private val sendLock: Any = eventSeqStore.sendLock,
) : HandoffEventSender {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    override fun sendHandoffEvent(payload: HandoffEventPayload): Boolean {
        if (isPausedProvider()) return false
        if (SecurityBlacklist.isSelfPackage(payload.packageName) ||
            SecurityBlacklist.isPackageBlacklisted(payload.packageName)
        ) {
            return false
        }
        val config = configProvider() ?: return false
        if (!canSendProvider()) return false

        val brainEcdhPubKey = runCatching {
            PublicKeyCodec.fromSpkiBase64(config.effectiveBrainEcdhPubKey(), "brain_ecdh_pubkey")
        }.getOrNull() ?: return false

        synchronized(sendLock) {
            if (isPausedProvider() || !canSendProvider()) return false
            val seq = eventSeqStore.nextSeq()
            val rawEnvelopeJson = runCatching {
                val env = EnvelopeCodec.sealEnvelope(
                    msgType = CryptoConstants.MSG_TYPE_EVENT_HANDOFF,
                    taskId = taskIdFactory(),
                    seq = seq,
                    senderId = config.deviceId,
                    recipientId = config.brainId,
                    innerPayloadJson = json.encodeToString(payload),
                    senderKeys = phoneKeys,
                    recipientEcdhPubKey = brainEcdhPubKey,
                    issuedAtSec = nowSecProvider(),
                    ttlSeconds = CryptoConstants.DEFAULT_TTL_SECONDS,
                )
                EnvelopeCodec.encodeEnvelopeJson(env)
            }.getOrNull() ?: return false

            return runCatching { envelopeSender(rawEnvelopeJson) }.getOrDefault(false)
        }
    }
}

/**
 * 密码/OTP 主屏交接协调器（纯 Kotlin 线程安全实现，支持 JVM 单元测试）：
 * 1. 触发后发送加密 event.handoff（仅含包名、原因、超时秒数等元数据，绝不含输入内容）；
 * 2. 若目标应用在虚拟屏，尝试将其带到主屏，否则明确标记供通知与 UI 提示用户切换；
 * 3. 挂起当前任务等待用户点击 UI/通知「已填好，继续」或远端下发 handoff.resume；
 * 4. 支持可配置超时（默认 180 秒），超时返回 ERR_HANDOFF_TIMEOUT 并记审计；
 * 5. 审计日志严格只记 handoff.start / handoff.complete / handoff.timeout，绝不记录密码/OTP 明文。
 */
class PasswordHandoffCoordinator(
    private val defaultTimeoutMs: Long = PasswordHandoffPolicy.DEFAULT_HANDOFF_TIMEOUT_SEC * 1000L,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
    private val eventSender: HandoffEventSender = HandoffEventSender { false },
    private val bringToMainDisplay: (packageName: String, displayId: Int) -> Boolean = { _, _ -> false },
    private val onHandoffStateChanged: (ActiveHandoffState?) -> Unit = {},
    private val auditLogger: (
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        summary: String,
    ) -> Unit = { _, _, _, _, _ -> },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val handoffIdFactory: () -> String = { "ho-${UUID.randomUUID().toString().replace("-", "").take(12)}" },
    private val pollIntervalMs: Long = DEFAULT_WAIT_POLL_INTERVAL_MS,
) {

    private class PendingSession(
        val state: ActiveHandoffState,
    ) {
        val latch = CountDownLatch(1)
        val status = AtomicReference<HandoffOutcomeStatus?>(null)
        val resumedBy = AtomicReference<String?>(null)

        fun complete(finalStatus: HandoffOutcomeStatus, source: String? = null): Boolean {
            if (status.compareAndSet(null, finalStatus)) {
                resumedBy.set(source)
                latch.countDown()
                return true
            }
            return false
        }
    }

    private val activeSession = AtomicReference<PendingSession?>(null)
    private val currentTaskIdRef = AtomicReference<String>("handoff-task")

    fun configuredTimeoutMs(): Long = defaultTimeoutMs.coerceAtLeast(1L)

    fun setActiveTaskId(taskId: String?) {
        currentTaskIdRef.set(taskId?.takeIf { it.isNotBlank() } ?: "handoff-task")
    }

    fun currentTaskId(): String = currentTaskIdRef.get()

    fun currentActiveHandoff(): ActiveHandoffState? = activeSession.get()?.state

    fun performHandoff(
        action: String,
        packageName: String,
        reason: String,
        displayId: Int = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
        taskId: String = currentTaskId(),
        timeoutMsOverride: Long? = null,
    ): HandoffOutcome {
        val safePkg = packageName.trim().ifEmpty { "unknown" }
        val effectiveTimeoutMs = (timeoutMsOverride ?: defaultTimeoutMs).coerceAtLeast(1L)
        val timeoutSec = ((effectiveTimeoutMs + 999L) / 1000L).coerceAtLeast(1L)
        val fromVirtualDisplay = displayId > UiSnapshotRegistry.DEFAULT_DISPLAY_ID
        val handoffId = handoffIdFactory()

        if (isPausedProvider()) {
            return HandoffOutcome(
                status = HandoffOutcomeStatus.PAUSED,
                handoffId = handoffId,
                packageName = safePkg,
                reason = reason,
                timeoutSec = timeoutSec,
                displayId = displayId,
                fromVirtualDisplay = fromVirtualDisplay,
                broughtToMainDisplay = false,
            )
        }

        // 目标应用在虚拟屏时尝试带到主屏，绝不代填
        val broughtToMain = if (fromVirtualDisplay && safePkg != "unknown") {
            runCatching { bringToMainDisplay(safePkg, displayId) }.getOrDefault(false)
        } else {
            false
        }

        val startedAtMs = nowMsProvider()
        val deadlineAtMs = startedAtMs + effectiveTimeoutMs
        val state = ActiveHandoffState(
            handoffId = handoffId,
            taskId = taskId,
            action = action,
            packageName = safePkg,
            reason = reason,
            displayId = displayId,
            fromVirtualDisplay = fromVirtualDisplay,
            broughtToMainDisplay = broughtToMain,
            timeoutSec = timeoutSec,
            startedAtMs = startedAtMs,
            deadlineAtMs = deadlineAtMs,
        )

        val session = PendingSession(state)
        activeSession.getAndSet(session)?.complete(HandoffOutcomeStatus.CANCELLED, "replaced")
        runCatching { onHandoffStateChanged(state) }

        auditLogger(
            taskId,
            AUDIT_ACTION_START,
            ErrorCodes.OK,
            true,
            "密码/验证码主屏交接开始：handoff_id=$handoffId, pkg=$safePkg, reason=$reason, display_id=$displayId, timeout_sec=$timeoutSec",
        )

        val eventPayload = HandoffEventPayload(
            event = "handoff",
            handoffId = handoffId,
            taskId = taskId,
            packageName = safePkg,
            reason = reason,
            timeoutSec = timeoutSec,
            displayId = displayId,
            fromVirtualDisplay = fromVirtualDisplay,
            broughtToMainDisplay = broughtToMain,
        )
        val eventSent = runCatching { eventSender.sendHandoffEvent(eventPayload) }.getOrDefault(false)

        try {
            val safePollMs = pollIntervalMs.coerceIn(10L, 1_000L)
            while (session.status.get() == null) {
                if (isPausedProvider()) {
                    session.complete(HandoffOutcomeStatus.PAUSED, "paused")
                    break
                }
                val remainingMs = deadlineAtMs - nowMsProvider()
                if (remainingMs <= 0L) {
                    session.complete(HandoffOutcomeStatus.TIMEOUT, "timeout")
                    break
                }
                val waitSlice = minOf(safePollMs, remainingMs)
                try {
                    session.latch.await(waitSlice, TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    session.complete(HandoffOutcomeStatus.CANCELLED, "interrupted")
                    break
                }
            }
        } finally {
            if (activeSession.compareAndSet(session, null)) {
                runCatching { onHandoffStateChanged(null) }
            }
        }

        val finalStatus = session.status.get() ?: HandoffOutcomeStatus.TIMEOUT
        val resumedBy = session.resumedBy.get()

        when (finalStatus) {
            HandoffOutcomeStatus.RESUMED -> {
                auditLogger(
                    taskId,
                    AUDIT_ACTION_COMPLETE,
                    ErrorCodes.OK,
                    true,
                    "密码/验证码主屏交接完成：handoff_id=$handoffId, pkg=$safePkg, reason=$reason, resumed_by=${resumedBy ?: "unknown"}",
                )
            }
            HandoffOutcomeStatus.TIMEOUT -> {
                auditLogger(
                    taskId,
                    AUDIT_ACTION_TIMEOUT,
                    ErrorCodes.ERR_HANDOFF_TIMEOUT,
                    true,
                    "密码/验证码主屏交接超时：handoff_id=$handoffId, pkg=$safePkg, reason=$reason, timeout_sec=$timeoutSec",
                )
            }
            HandoffOutcomeStatus.PAUSED -> {
                auditLogger(
                    taskId,
                    AUDIT_ACTION_TIMEOUT,
                    ErrorCodes.ERR_EXECUTOR_PAUSED,
                    true,
                    "密码/验证码主屏交接因一键停用中止：handoff_id=$handoffId, pkg=$safePkg, reason=$reason",
                )
            }
            HandoffOutcomeStatus.CANCELLED -> {
                auditLogger(
                    taskId,
                    AUDIT_ACTION_TIMEOUT,
                    ErrorCodes.ERR_ACTION_FAILED,
                    true,
                    "密码/验证码主屏交接被取消：handoff_id=$handoffId, pkg=$safePkg, reason=$reason",
                )
            }
        }

        return HandoffOutcome(
            status = finalStatus,
            handoffId = handoffId,
            packageName = safePkg,
            reason = reason,
            timeoutSec = timeoutSec,
            displayId = displayId,
            fromVirtualDisplay = fromVirtualDisplay,
            broughtToMainDisplay = broughtToMain,
            resumedBy = resumedBy,
            eventSent = eventSent,
        )
    }

    fun resumeHandoff(
        source: String,
        expectedHandoffId: String? = null,
    ): HandoffResumeResult {
        val current = activeSession.get()
            ?: return HandoffResumeResult(
                resumed = false,
                message = "当前没有等待中的密码/验证码主屏交接任务",
            )
        val trimmedExpected = expectedHandoffId?.trim()?.takeIf { it.isNotEmpty() }
        if (trimmedExpected != null && trimmedExpected != current.state.handoffId) {
            return HandoffResumeResult(
                resumed = false,
                handoffId = current.state.handoffId,
                message = "handoff_id 不匹配（当前等待: ${current.state.handoffId}）",
            )
        }
        val completed = current.complete(HandoffOutcomeStatus.RESUMED, source)
        return if (completed) {
            HandoffResumeResult(
                resumed = true,
                handoffId = current.state.handoffId,
                message = "已确认用户完成主屏填写，正在恢复原任务",
            )
        } else {
            HandoffResumeResult(
                resumed = false,
                handoffId = current.state.handoffId,
                message = "该主屏交接任务已结束",
            )
        }
    }

    fun cancelForPause() {
        val current = activeSession.get() ?: return
        current.complete(HandoffOutcomeStatus.PAUSED, "paused")
    }

    fun toActionOutcome(
        action: String,
        outcome: HandoffOutcome,
    ): ActionExecutionOutcome {
        return when (outcome.status) {
            HandoffOutcomeStatus.RESUMED -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "handoff_resumed",
                data = buildJsonObject {
                    put("handoff", true)
                    put("handoff_completed", true)
                    put("handoff_id", outcome.handoffId)
                    put("package_name", outcome.packageName)
                    put("reason", outcome.reason)
                    put("display_id", outcome.displayId)
                    put("from_virtual_display", outcome.fromVirtualDisplay)
                    put("brought_to_main_display", outcome.broughtToMainDisplay)
                    put("event_sent", outcome.eventSent)
                    outcome.resumedBy?.let { put("resumed_by", it) }
                },
                auditSummary = "$action 主屏交接已完成（handoff_id=${outcome.handoffId}, reason=${outcome.reason}, resumed_by=${outcome.resumedBy ?: "unknown"}）",
                localRequiresApproval = true,
            )
            HandoffOutcomeStatus.TIMEOUT -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_HANDOFF_TIMEOUT,
                message = "等待用户在主屏填写密码/验证码超时（${outcome.timeoutSec} 秒）",
                data = buildJsonObject {
                    put("handoff", true)
                    put("handoff_completed", false)
                    put("handoff_timeout", true)
                    put("handoff_id", outcome.handoffId)
                    put("package_name", outcome.packageName)
                    put("reason", outcome.reason)
                    put("timeout_sec", outcome.timeoutSec)
                    put("display_id", outcome.displayId)
                    put("from_virtual_display", outcome.fromVirtualDisplay)
                    put("brought_to_main_display", outcome.broughtToMainDisplay)
                    put("event_sent", outcome.eventSent)
                },
                auditSummary = "$action 主屏交接超时（${ErrorCodes.ERR_HANDOFF_TIMEOUT}, handoff_id=${outcome.handoffId}, reason=${outcome.reason}）",
                localRequiresApproval = true,
            )
            HandoffOutcomeStatus.PAUSED -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已一键停用，主屏交接已中止",
                data = buildJsonObject {
                    put("handoff", true)
                    put("handoff_completed", false)
                    put("handoff_id", outcome.handoffId)
                },
                auditSummary = "$action 主屏交接因一键停用中止（handoff_id=${outcome.handoffId}）",
                localRequiresApproval = true,
            )
            HandoffOutcomeStatus.CANCELLED -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "密码/验证码主屏交接已取消",
                data = buildJsonObject {
                    put("handoff", true)
                    put("handoff_completed", false)
                    put("handoff_id", outcome.handoffId)
                },
                auditSummary = "$action 主屏交接已取消（handoff_id=${outcome.handoffId}）",
                localRequiresApproval = true,
            )
        }
    }

    companion object {
        const val AUDIT_ACTION_START = "handoff.start"
        const val AUDIT_ACTION_COMPLETE = "handoff.complete"
        const val AUDIT_ACTION_TIMEOUT = "handoff.timeout"
        const val DEFAULT_WAIT_POLL_INTERVAL_MS = 100L
    }
}
