package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.EventSeqStore
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.UiChangedEventPayload
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.UUID

data class UiEventStatsSnapshot(
    val totalReportedCount: Long,
    val totalMergedRawCount: Long,
    val totalDroppedBlacklistCount: Long,
    val totalDroppedDisconnectedCount: Long,
    val totalSendFailedCount: Long,
    val pendingDisplayCount: Int,
)

/**
 * 界面变化事件防抖合并与加密主动上报器：
 * - 接收无障碍服务 TYPE_WINDOW_STATE_CHANGED / TYPE_WINDOW_CONTENT_CHANGED（带 displayId 与包名）；
 * - 命中本地安全黑名单（含执行器自身）包名的事件直接丢弃；
 * - 同一 displayId 在 2 秒防抖窗口内合并，独立 displayId 互不干扰；
 * - 通过现有中继通道主动上报加密签名信封（msg_type = "event.ui_changed"，独立单调 seq）；
 * - 审计日志只记录统计计数，绝不记录包名、窗口类名或界面内容。
 */
class UiChangeEventReporter(
    private val configProvider: () -> PairingConfig?,
    private val phoneKeys: PhoneKeyProvider,
    private val eventSeqStore: EventSeqStore,
    private val auditLog: AuditLogRepository,
    private val isPausedProvider: () -> Boolean,
    private val envelopeSender: (String) -> Boolean,
    private val scope: CoroutineScope,
    private val canSendProvider: () -> Boolean = { true },
    private val debounceMs: Long = DEFAULT_DEBOUNCE_MS,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val nowSecProvider: () -> Long = { nowMsProvider() / 1000L },
    private val taskIdFactory: () -> String = { "evt-ui-${UUID.randomUUID()}" },
    private val sendLock: Any = eventSeqStore.sendLock,
    private val monotonicNowMsProvider: () -> Long = { System.nanoTime() / 1_000_000L },
) : UiEventReporterHook {

    private data class PendingDisplayEvent(
        val displayId: Int,
        var packageName: String,
        val eventTypes: LinkedHashSet<String>,
        var mergedCount: Int,
        val firstEventMs: Long,
        var lastEventMs: Long,
        var deadlineMs: Long,
    )

    private val lock = Any()
    private val pendingByDisplay = HashMap<Int, PendingDisplayEvent>()
    private var flushJob: Job? = null

    private var stopped: Boolean = false
    private var totalReportedCount: Long = 0L
    private var totalMergedRawCount: Long = 0L
    private var totalDroppedBlacklistCount: Long = 0L
    private var totalDroppedDisconnectedCount: Long = 0L
    private var totalSendFailedCount: Long = 0L
    private var pendingAuditDroppedBlacklistCount: Long = 0L
    private var totalTimerLaunchCount: Long = 0L

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    override fun onUiEvent(
        displayId: Int,
        packageName: String,
        eventType: Int,
        timestampMs: Long,
    ) {
        if (displayId < 0) return
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return

        if (isPausedProvider()) {
            cancelAllPending()
            return
        }

        if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            synchronized(lock) {
                if (stopped) return
                totalDroppedBlacklistCount++
                pendingAuditDroppedBlacklistCount++
            }
            return
        }

        val eventTypeLabel = mapEventTypeLabel(eventType)
        val effectiveDebounceMs = debounceMs.coerceAtLeast(0L)
        synchronized(lock) {
            if (stopped || isPausedProvider()) return

            val nextDeadlineMs = monotonicNowMsProvider() + effectiveDebounceMs
            val existing = pendingByDisplay[displayId]
            if (existing != null) {
                existing.packageName = pkg
                existing.eventTypes.add(eventTypeLabel)
                existing.mergedCount += 1
                if (timestampMs > existing.lastEventMs) {
                    existing.lastEventMs = timestampMs
                }
                if (nextDeadlineMs > existing.deadlineMs) {
                    existing.deadlineMs = nextDeadlineMs
                }
            } else {
                pendingByDisplay[displayId] = PendingDisplayEvent(
                    displayId = displayId,
                    packageName = pkg,
                    eventTypes = linkedSetOf(eventTypeLabel),
                    mergedCount = 1,
                    firstEventMs = timestampMs,
                    lastEventMs = timestampMs,
                    deadlineMs = nextDeadlineMs,
                )
            }

            if (flushJob?.isActive != true) {
                totalTimerLaunchCount++
                flushJob = launchFlushLoop()
            }
        }
    }

    fun onPaused() {
        cancelAllPending()
        flushDroppedCountAuditIfNeeded()
    }

    fun shutdown() {
        synchronized(lock) {
            stopped = true
            flushJob?.cancel()
            flushJob = null
            pendingByDisplay.clear()
        }
        flushDroppedCountAuditIfNeeded()
    }

    fun flushDroppedCountAuditIfNeeded() {
        synchronized(sendLock) {
            val droppedDelta: Long
            val sentNow: Long
            val mergedNow: Long
            synchronized(lock) {
                droppedDelta = pendingAuditDroppedBlacklistCount
                if (droppedDelta <= 0L) return
                pendingAuditDroppedBlacklistCount = 0L
                sentNow = totalReportedCount
                mergedNow = totalMergedRawCount
            }
            appendCountOnlyAuditSafe(
                taskId = DEFAULT_AUDIT_TASK_ID,
                resultCode = ErrorCodes.OK,
                summary = "event.ui_changed 计数：sent=0, merged=0, dropped_blacklist=$droppedDelta, total_sent=$sentNow, total_merged=$mergedNow",
            )
        }
    }

    fun statsSnapshot(): UiEventStatsSnapshot = synchronized(lock) {
        UiEventStatsSnapshot(
            totalReportedCount = totalReportedCount,
            totalMergedRawCount = totalMergedRawCount,
            totalDroppedBlacklistCount = totalDroppedBlacklistCount,
            totalDroppedDisconnectedCount = totalDroppedDisconnectedCount,
            totalSendFailedCount = totalSendFailedCount,
            pendingDisplayCount = pendingByDisplay.size,
        )
    }

    internal fun debugTimerLaunchCount(): Long = synchronized(lock) { totalTimerLaunchCount }

    private fun cancelAllPending() {
        synchronized(lock) {
            flushJob?.cancel()
            flushJob = null
            pendingByDisplay.clear()
        }
    }

    private fun launchFlushLoop(): Job = scope.launch {
        val selfJob = coroutineContext[Job]
        while (true) {
            val dueEntries: List<PendingDisplayEvent>
            val nextWaitMs: Long
            synchronized(lock) {
                if (stopped || isPausedProvider()) {
                    pendingByDisplay.clear()
                    if (flushJob === selfJob) {
                        flushJob = null
                    }
                    return@launch
                }
                if (pendingByDisplay.isEmpty()) {
                    if (flushJob === selfJob) {
                        flushJob = null
                    }
                    return@launch
                }
                val nowMono = monotonicNowMsProvider()
                var minDeadline = Long.MAX_VALUE
                val ready = ArrayList<PendingDisplayEvent>()
                val iterator = pendingByDisplay.entries.iterator()
                while (iterator.hasNext()) {
                    val entry = iterator.next().value
                    if (entry.deadlineMs <= nowMono) {
                        ready.add(entry)
                        iterator.remove()
                    } else if (entry.deadlineMs < minDeadline) {
                        minDeadline = entry.deadlineMs
                    }
                }
                if (ready.size > 1) {
                    ready.sortWith(compareBy<PendingDisplayEvent> { it.deadlineMs }.thenBy { it.displayId })
                }
                dueEntries = ready
                nextWaitMs = if (dueEntries.isEmpty()) {
                    (minDeadline - nowMono).coerceAtLeast(1L)
                } else {
                    0L
                }
            }

            if (dueEntries.isNotEmpty()) {
                for (pending in dueEntries) {
                    flushPending(pending)
                }
            } else {
                delay(nextWaitMs)
            }
        }
    }

    private fun flushPending(pending: PendingDisplayEvent) {
        if (stopped || isPausedProvider()) {
            return
        }

        // 二次防御：出网前再次核验黑名单与停用状态
        if (SecurityBlacklist.isSelfPackage(pending.packageName) ||
            SecurityBlacklist.isPackageBlacklisted(pending.packageName)
        ) {
            synchronized(lock) {
                totalDroppedBlacklistCount++
                pendingAuditDroppedBlacklistCount++
            }
            return
        }

        val config = configProvider()
        if (config == null || !canSendProvider()) {
            synchronized(lock) {
                totalDroppedDisconnectedCount++
            }
            return
        }

        val brainEcdhPubKey = runCatching {
            PublicKeyCodec.fromSpkiBase64(config.effectiveBrainEcdhPubKey(), "brain_ecdh_pubkey")
        }.getOrNull() ?: run {
            synchronized(lock) {
                totalSendFailedCount++
            }
            return
        }

        val payload = UiChangedEventPayload(
            event = "ui_changed",
            displayId = pending.displayId,
            packageName = pending.packageName,
            eventTypes = pending.eventTypes.toList(),
            mergedCount = pending.mergedCount,
            firstEventMs = pending.firstEventMs,
            lastEventMs = pending.lastEventMs,
        )

        val taskId = taskIdFactory()
        val sent: Boolean
        val sentNow: Long
        val mergedNow: Long
        val droppedDelta: Long
        synchronized(sendLock) {
            if (stopped || isPausedProvider() || !canSendProvider()) {
                synchronized(lock) {
                    totalDroppedDisconnectedCount++
                }
                return
            }
            val seq = eventSeqStore.nextSeq()
            val rawEnvelopeJson = runCatching {
                val env = EnvelopeCodec.sealEnvelope(
                    msgType = CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED,
                    taskId = taskId,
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
            }.getOrNull() ?: run {
                synchronized(lock) {
                    totalSendFailedCount++
                }
                return
            }

            sent = runCatching { envelopeSender(rawEnvelopeJson) }.getOrDefault(false)
            if (sent) {
                synchronized(lock) {
                    totalReportedCount++
                    totalMergedRawCount += pending.mergedCount
                    droppedDelta = pendingAuditDroppedBlacklistCount
                    pendingAuditDroppedBlacklistCount = 0L
                    sentNow = totalReportedCount
                    mergedNow = totalMergedRawCount
                }
                appendCountOnlyAuditSafe(
                    taskId = taskId,
                    resultCode = ErrorCodes.OK,
                    summary = "event.ui_changed 计数：sent=1, merged=${pending.mergedCount}, dropped_blacklist=$droppedDelta, total_sent=$sentNow, total_merged=$mergedNow",
                )
            } else {
                synchronized(lock) {
                    totalSendFailedCount++
                }
            }
        }
    }

    private fun appendCountOnlyAuditSafe(
        taskId: String,
        resultCode: String,
        summary: String,
    ) {
        runCatching {
            auditLog.append(
                taskId = taskId,
                action = CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED,
                resultCode = resultCode,
                localRequiresApproval = false,
                redactedCount = 0,
                summary = summary,
                timestampSec = nowSecProvider(),
            )
        }
    }

    companion object {
        const val DEFAULT_DEBOUNCE_MS = 2_000L
        const val EVENT_TYPE_WINDOW_STATE_CHANGED = 32
        const val EVENT_TYPE_WINDOW_CONTENT_CHANGED = 2048
        private const val DEFAULT_AUDIT_TASK_ID = "event-ui-changed"

        fun mapEventTypeLabel(eventType: Int): String = when (eventType) {
            EVENT_TYPE_WINDOW_STATE_CHANGED -> "window_state_changed"
            EVENT_TYPE_WINDOW_CONTENT_CHANGED -> "window_content_changed"
            else -> "event_$eventType"
        }
    }
}
