package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.EventSeqStore
import io.github.wonceylan.wishghost.crypto.NotificationEventPayload
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.UUID

data class NotificationEventStatsSnapshot(
    val totalReportedCount: Long,
    val totalMergedRawCount: Long,
    val totalRedactedCount: Long,
    val totalDroppedNonWhitelistedCount: Long,
    val totalDroppedBlacklistCount: Long,
    val totalDroppedDisconnectedCount: Long,
    val totalSendFailedCount: Long,
    val pendingPackageCount: Int,
)

/**
 * 通知事件过滤、脱敏截断、同包防抖合并与加密主动上报器：
 * - 仅处理白名单内包名；黑名单包（银行/钱包/支付/密码管理器等）即使误入白名单也绝对拒绝；
 * - 非白名单与黑名单通知直接丢弃，不记录审计日志、不落盘、不上传；
 * - 对 title 与 text 先执行本地敏感信息打码再截断，绝不保留未脱敏原文；
 * - 同一包名在短时间窗口（默认 2 秒）内的重复通知防抖合并为 1 条，保留最新状态；
 * - 经现有加密信封事件通道（msg_type = "event.notification"，复用共享独立 eventSeqStore）上报；
 * - 审计日志仅记录上报计数与脱敏计数，绝不记录包名、标题或正文。
 */
class NotificationEventReporter(
    private val configProvider: () -> PairingConfig?,
    private val phoneKeys: PhoneKeyProvider,
    private val eventSeqStore: EventSeqStore,
    private val auditLog: AuditLogRepository,
    private val whitelistProvider: () -> Set<String>,
    private val isPausedProvider: () -> Boolean,
    private val envelopeSender: (String) -> Boolean,
    private val scope: CoroutineScope,
    private val canSendProvider: () -> Boolean = { true },
    private val debounceMs: Long = DEFAULT_DEBOUNCE_MS,
    private val maxTitleLength: Int = NotificationSanitizer.DEFAULT_MAX_TITLE_LENGTH,
    private val maxTextLength: Int = NotificationSanitizer.DEFAULT_MAX_TEXT_LENGTH,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val nowSecProvider: () -> Long = { nowMsProvider() / 1000L },
    private val taskIdFactory: () -> String = { "evt-notif-${UUID.randomUUID()}" },
    private val sendLock: Any = eventSeqStore.sendLock,
) : NotificationEventReporterHook {

    private data class PendingPackageNotification(
        val packageName: String,
        var title: String,
        var text: String,
        var postTime: Long,
        var isOngoing: Boolean,
        var mergedCount: Int,
        var redactedCount: Int,
    )

    private val lock = Any()
    private val pendingByPackage = HashMap<String, PendingPackageNotification>()
    private val pendingJobs = HashMap<String, Job>()

    private var stopped: Boolean = false
    private var totalReportedCount: Long = 0L
    private var totalMergedRawCount: Long = 0L
    private var totalRedactedCount: Long = 0L
    private var totalDroppedNonWhitelistedCount: Long = 0L
    private var totalDroppedBlacklistCount: Long = 0L
    private var totalDroppedDisconnectedCount: Long = 0L
    private var totalSendFailedCount: Long = 0L

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    override fun onNotificationPosted(
        packageName: String,
        title: String?,
        text: String?,
        postTime: Long,
        isOngoing: Boolean,
        receivedAtMs: Long,
    ) {
        if (isPausedProvider()) {
            cancelAllPending()
            return
        }

        val allowedPkg = when (val decision = NotificationFilterPolicy.evaluatePackage(packageName, whitelistProvider())) {
            is NotificationFilterDecision.Allow -> decision.packageName
            NotificationFilterDecision.DropBlacklisted -> {
                synchronized(lock) {
                    if (!stopped) totalDroppedBlacklistCount++
                }
                return
            }
            NotificationFilterDecision.DropNotWhitelisted -> {
                synchronized(lock) {
                    if (!stopped) totalDroppedNonWhitelistedCount++
                }
                return
            }
            NotificationFilterDecision.DropInvalid -> return
        }

        // 先脱敏再截断，绝不在内存中暂存未脱敏原文
        val sanitizedTitle = NotificationSanitizer.sanitizeField(title, maxTitleLength)
        val sanitizedText = NotificationSanitizer.sanitizeField(text, maxTextLength)
        val safePostTime = if (postTime > 0L) postTime else receivedAtMs
        val pkgKey = allowedPkg.lowercase()
        val combinedRedacted = sanitizedTitle.redactedCount + sanitizedText.redactedCount

        synchronized(lock) {
            if (stopped || isPausedProvider()) return

            val existing = pendingByPackage[pkgKey]
            if (existing != null) {
                if (sanitizedTitle.text.isNotEmpty()) {
                    existing.title = sanitizedTitle.text
                }
                if (sanitizedText.text.isNotEmpty()) {
                    existing.text = sanitizedText.text
                }
                if (safePostTime > existing.postTime) {
                    existing.postTime = safePostTime
                }
                existing.isOngoing = isOngoing
                existing.mergedCount += 1
                existing.redactedCount += combinedRedacted
            } else {
                pendingByPackage[pkgKey] = PendingPackageNotification(
                    packageName = allowedPkg,
                    title = sanitizedTitle.text,
                    text = sanitizedText.text,
                    postTime = safePostTime,
                    isOngoing = isOngoing,
                    mergedCount = 1,
                    redactedCount = combinedRedacted,
                )
            }

            pendingJobs.remove(pkgKey)?.cancel()
            val job = scope.launch {
                delay(debounceMs.coerceAtLeast(0L))
                val selfJob = coroutineContext[Job]
                flushPackage(pkgKey, selfJob)
            }
            pendingJobs[pkgKey] = job
        }
    }

    fun onPaused() {
        cancelAllPending()
    }

    fun shutdown() {
        synchronized(lock) {
            stopped = true
            pendingJobs.values.forEach { it.cancel() }
            pendingJobs.clear()
            pendingByPackage.clear()
        }
    }

    fun statsSnapshot(): NotificationEventStatsSnapshot = synchronized(lock) {
        NotificationEventStatsSnapshot(
            totalReportedCount = totalReportedCount,
            totalMergedRawCount = totalMergedRawCount,
            totalRedactedCount = totalRedactedCount,
            totalDroppedNonWhitelistedCount = totalDroppedNonWhitelistedCount,
            totalDroppedBlacklistCount = totalDroppedBlacklistCount,
            totalDroppedDisconnectedCount = totalDroppedDisconnectedCount,
            totalSendFailedCount = totalSendFailedCount,
            pendingPackageCount = pendingByPackage.size,
        )
    }

    private fun cancelAllPending() {
        synchronized(lock) {
            pendingJobs.values.forEach { it.cancel() }
            pendingJobs.clear()
            pendingByPackage.clear()
        }
    }

    private fun flushPackage(pkgKey: String, selfJob: Job?) {
        val pending = synchronized(lock) {
            if (stopped || isPausedProvider()) {
                if (selfJob == null || pendingJobs[pkgKey] === selfJob) {
                    pendingJobs.remove(pkgKey)
                    pendingByPackage.remove(pkgKey)
                }
                return
            }
            if (selfJob != null && pendingJobs[pkgKey] !== selfJob) {
                return
            }
            pendingJobs.remove(pkgKey)
            pendingByPackage.remove(pkgKey) ?: return
        }

        // 出网前二次核验：黑名单硬拒绝 + 白名单复核
        when (NotificationFilterPolicy.evaluatePackage(pending.packageName, whitelistProvider())) {
            is NotificationFilterDecision.Allow -> Unit
            NotificationFilterDecision.DropBlacklisted -> {
                synchronized(lock) { totalDroppedBlacklistCount++ }
                return
            }
            NotificationFilterDecision.DropNotWhitelisted -> {
                synchronized(lock) { totalDroppedNonWhitelistedCount++ }
                return
            }
            NotificationFilterDecision.DropInvalid -> return
        }

        val config = configProvider()
        if (config == null || !canSendProvider()) {
            synchronized(lock) { totalDroppedDisconnectedCount++ }
            return
        }

        val brainEcdhPubKey = runCatching {
            PublicKeyCodec.fromSpkiBase64(config.effectiveBrainEcdhPubKey(), "brain_ecdh_pubkey")
        }.getOrNull() ?: run {
            synchronized(lock) { totalSendFailedCount++ }
            return
        }

        val payload = NotificationEventPayload(
            event = "notification",
            packageName = pending.packageName,
            title = pending.title,
            text = pending.text,
            postTime = pending.postTime,
            isOngoing = pending.isOngoing,
            mergedCount = pending.mergedCount,
        )

        val taskId = taskIdFactory()
        val sentNow: Long
        val mergedNow: Long
        synchronized(sendLock) {
            if (stopped || isPausedProvider() || !canSendProvider()) {
                synchronized(lock) { totalDroppedDisconnectedCount++ }
                return
            }
            val seq = eventSeqStore.nextSeq()
            val rawEnvelopeJson = runCatching {
                val env = EnvelopeCodec.sealEnvelope(
                    msgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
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
                synchronized(lock) { totalSendFailedCount++ }
                return
            }

            val sent = runCatching { envelopeSender(rawEnvelopeJson) }.getOrDefault(false)
            if (sent) {
                synchronized(lock) {
                    totalReportedCount++
                    totalMergedRawCount += pending.mergedCount
                    totalRedactedCount += pending.redactedCount
                    sentNow = totalReportedCount
                    mergedNow = totalMergedRawCount
                }
                appendCountOnlyAuditSafe(
                    taskId = taskId,
                    redactedCount = pending.redactedCount,
                    summary = "event.notification 计数：sent=1, merged=${pending.mergedCount}, redacted=${pending.redactedCount}, total_sent=$sentNow, total_merged=$mergedNow",
                )
            } else {
                synchronized(lock) { totalSendFailedCount++ }
            }
        }
    }

    private fun appendCountOnlyAuditSafe(
        taskId: String,
        redactedCount: Int,
        summary: String,
    ) {
        runCatching {
            auditLog.append(
                taskId = taskId,
                action = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
                resultCode = ErrorCodes.OK,
                localRequiresApproval = false,
                redactedCount = redactedCount,
                summary = summary,
                timestampSec = nowSecProvider(),
            )
        }
    }

    companion object {
        const val DEFAULT_DEBOUNCE_MS = 2_000L
    }
}
