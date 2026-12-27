package io.github.wonceylan.wishghost.transport

import io.github.wonceylan.wishghost.config.RelayProfileNaming
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import java.net.URI
import java.net.URLEncoder
import kotlin.math.min
import kotlin.math.roundToLong

enum class NetworkKind(val displayNameZh: String) {
    WIFI("Wi-Fi"),
    CELLULAR_OR_OTHER("移动/其他网络"),
    NONE("无网络"),
}

/**
 * 自适应心跳策略（对齐 protocol.md 第 6 节）。
 *
 * 选型说明：采用 OkHttp 协议层 pingInterval（RFC 6455 Ping/Pong 帧）而非应用层文本 ping。
 * 原因：Go 盲中继 relay/relay.go 的 handleDeviceMessage 仅接受合法的 task.response 外层信封文本帧，
 * 任意自定义文本 ping 会被中继当作非法信封丢弃；RFC 6455 控制帧则由中继与 OkHttp 原生处理。
 * 当屏幕亮灭或网络类型切换导致档位变化时，客户端按新 pingInterval 刷新长连接。
 */
object HeartbeatPolicy {
    const val SCREEN_ON_WIFI_SECONDS = 60L
    const val SCREEN_ON_CELLULAR_SECONDS = 120L
    const val SCREEN_OFF_WIFI_SECONDS = 120L
    const val SCREEN_OFF_CELLULAR_SECONDS = 240L

    /** 息屏持续满 5 分钟（300 秒）进入省电休眠状态。 */
    const val SCREEN_OFF_HIBERNATION_MS = 300_000L

    /** 息屏后延迟切换长心跳档位的防抖时间，避免短时熄屏反复重连。 */
    const val SCREEN_OFF_RECONFIG_DEBOUNCE_MS = 15_000L

    fun intervalSeconds(isScreenInteractive: Boolean, isWifi: Boolean): Long {
        return when {
            isScreenInteractive && isWifi -> SCREEN_ON_WIFI_SECONDS
            isScreenInteractive && !isWifi -> SCREEN_ON_CELLULAR_SECONDS
            !isScreenInteractive && isWifi -> SCREEN_OFF_WIFI_SECONDS
            else -> SCREEN_OFF_CELLULAR_SECONDS
        }
    }

    fun intervalSeconds(isScreenInteractive: Boolean, networkKind: NetworkKind): Long =
        intervalSeconds(isScreenInteractive, networkKind == NetworkKind.WIFI)
}

enum class ScreenOffHibernationDecision {
    IGNORE,
    DEFER,
    HIBERNATE_NOW,
}

/**
 * 息屏 5 分钟省电休眠判定策略：
 * - 无任务且无虚拟屏（且无待回包消息）时才允许断开并休眠；
 * - 有任务或存在虚拟屏时推迟休眠，待任务结束且虚拟屏销毁后再自动休眠。
 */
object ScreenOffHibernationPolicy {
    fun evaluateTimeout(
        isStopped: Boolean,
        isPaused: Boolean,
        isHibernating: Boolean,
        isScreenInteractive: Boolean,
        hasActiveWork: Boolean,
        inFlightDispatchCount: Int,
    ): ScreenOffHibernationDecision {
        if (isStopped || isPaused || isHibernating || isScreenInteractive) {
            return ScreenOffHibernationDecision.IGNORE
        }
        return if (hasActiveWork || inFlightDispatchCount > 0) {
            ScreenOffHibernationDecision.DEFER
        } else {
            ScreenOffHibernationDecision.HIBERNATE_NOW
        }
    }

    fun shouldHibernateAfterWorkFinished(
        isStopped: Boolean,
        isPaused: Boolean,
        isHibernating: Boolean,
        isScreenInteractive: Boolean,
        deferredHibernation: Boolean,
        hasActiveWork: Boolean,
        inFlightDispatchCount: Int,
    ): Boolean {
        if (isStopped || isPaused || isHibernating || isScreenInteractive || !deferredHibernation) {
            return false
        }
        return !hasActiveWork && inFlightDispatchCount <= 0
    }
}

/**
 * 断线指数退避 + 抖动策略（protocol.md 第 6 节：min(120s, 2s * 2^k) * 抖动）。
 */
object BackoffPolicy {
    const val BASE_DELAY_MS = 2_000L
    const val MAX_DELAY_MS = 120_000L
    const val JITTER_MIN = 0.8
    const val JITTER_MAX = 1.2

    /**
     * @param attempt 失败次数（从 0 开始：2s, 4s, 8s, 16s, 32s, 64s, 120s...）
     * @param randomUnit 均匀随机数 [0.0, 1.0]，注入以便单元测试确定性校验
     */
    fun nextDelayMillis(attempt: Int, randomUnit: Double): Long {
        val safeAttempt = attempt.coerceAtLeast(0).coerceAtMost(10)
        val rawBase = BASE_DELAY_MS * (1L shl safeAttempt)
        val capped = min(MAX_DELAY_MS, rawBase)
        val clampedUnit = randomUnit.coerceIn(0.0, 1.0)
        val factor = JITTER_MIN + (JITTER_MAX - JITTER_MIN) * clampedUnit
        return (capped * factor).roundToLong().coerceAtLeast(500L)
    }
}

/**
 * 中继 WSS 端点规范化构造器（对齐 protocol.md §7.1：GET /v1/ws?device_id=<id>）。
 */
object RelayUrlBuilder {
    fun buildWebSocketUrl(relayUrl: String, deviceId: String): String {
        val trimmed = relayUrl.trim()
        val uri = URI(trimmed)
        require(uri.scheme?.equals("wss", ignoreCase = true) == true && !uri.host.isNullOrBlank()) {
            "仅允许 wss:// 加密中继地址"
        }

        val normalizedPath = when {
            uri.rawPath.isNullOrEmpty() || uri.rawPath == "/" -> "/v1/ws"
            else -> uri.rawPath.trimEnd('/')
        }

        val encodedDeviceId = URLEncoder.encode(deviceId, Charsets.UTF_8.name())
        val existingQuery = uri.rawQuery
        val finalQuery = when {
            existingQuery.isNullOrBlank() -> "device_id=$encodedDeviceId"
            existingQuery.split('&').any { it.startsWith("device_id=") } -> existingQuery
            else -> "$existingQuery&device_id=$encodedDeviceId"
        }

        val authority = if (uri.port > 0) "${uri.host}:${uri.port}" else uri.host
        return "wss://$authority$normalizedPath?$finalQuery"
    }
}

/**
 * 纯 JVM 可测的 WebSocket 响应回传与旧连接过滤策略：
 * - 拒绝非当前 activeSocket 投递的消息，防止残留旧连接抢占 seq/taskMutex 后丢弃回包；
 * - 使用规范化 URL 键比对中继身份（容忍尾部斜杠、默认端口与大小写差异）；
 * - 若任务执行期间同中继发生瞬断重连，允许经已恢复的同中继 activeSocket 回传响应，避免脑端干等 65s 超时；
 * - 跨中继故障切换后的旧中继响应不误发给新中继，改由双中继源中继一次性续传通道回传。
 */
internal object RelayResponseRoutingPolicy {
    fun normalizeRelayKey(relayUrl: String?): String {
        val trimmed = relayUrl?.trim().orEmpty()
        if (trimmed.isEmpty()) return ""
        return RelayProfileNaming.normalizeRelayUrlKey(trimmed)
    }

    fun isSameRelay(originRelayUrl: String?, activeRelayUrl: String?): Boolean {
        val originKey = normalizeRelayKey(originRelayUrl)
        val activeKey = normalizeRelayKey(activeRelayUrl)
        return originKey.isNotEmpty() && originKey == activeKey
    }

    fun shouldAcceptInboundMessage(
        isSameAsActiveSocket: Boolean,
        isStopped: Boolean,
        isPaused: Boolean,
    ): Boolean = isSameAsActiveSocket && !isStopped && !isPaused

    fun shouldDeliverResponseOnActiveSocket(
        isStopped: Boolean,
        isPaused: Boolean,
        isSameAsActiveSocket: Boolean,
        hasConnectedActiveSocket: Boolean,
        originRelayUrl: String,
        activeRelayUrl: String?,
    ): Boolean {
        if (isStopped || isPaused) return false
        if (isSameAsActiveSocket) return true
        return hasConnectedActiveSocket && isSameRelay(originRelayUrl, activeRelayUrl)
    }

    fun shouldDeliverViaOriginRelayOneShot(
        isStopped: Boolean,
        isPaused: Boolean,
        originRelayUrl: String,
        activeRelayUrl: String?,
        hasOriginProfileConfig: Boolean,
    ): Boolean {
        if (isStopped || isPaused || !hasOriginProfileConfig) return false
        val originKey = normalizeRelayKey(originRelayUrl)
        val activeKey = normalizeRelayKey(activeRelayUrl)
        return originKey.isNotEmpty() && activeKey.isNotEmpty() && originKey != activeKey
    }
}

internal enum class ResponseDeliveryRoute(val wireLabel: String) {
    SAME_SOCKET("same_socket"),
    RECONNECTED_ACTIVE("reconnected_active"),
    ORIGIN_RELAY_ONESHOT("origin_relay_oneshot"),
    QUEUED_PENDING("queued_pending"),
    EXPIRED_DROPPED("expired_dropped"),
    SEND_FAILED("send_failed"),
}

internal data class PendingResponseItem(
    val taskId: String,
    val originRelayUrl: String,
    val originRelayKey: String,
    val rawEnvelopeJson: String,
    val envelopeBytes: Int,
    val enqueuedAtMs: Long,
    val expiresAtMs: Long,
    val attempts: Int = 0,
    val lastAttemptAtMs: Long = 0L,
    val inFlightSocketId: Long? = null,
)

internal data class RecentSentResponseRecord(
    val item: PendingResponseItem,
    val sentSocketId: Long,
    val sentAtMs: Long,
)

internal data class ResponseEnvelopeMeta(
    val taskId: String,
    val expiresAtMs: Long,
)

/**
 * 纯 JVM 可测的任务响应发件箱与半开断连重发保护器：
 * - 响应在断连/重连中不丢弃，入队待 onOpen 立即冲刷；
 * - 响应发出后需经过队列清空发送确认（send confirmation）；失败或写超时立即触发重连并重发；
 * - 确认后短暂保留在 recentSent 保护窗口（4s），若该 TCP 连接在窗口内发生半开崩溃（onFailure），
 *   自动重新提升为待重发项，彻底解决“手机端成功但半开连接吞包导致脑端 65s 超时”问题；
 * - 双中继故障切换场景保留 originRelayKey，由源中继一次性续传通道回传并在送达后移除。
 */
internal class PendingResponseOutbox(
    private val maxPending: Int = MAX_PENDING_RESPONSES,
    private val maxAttempts: Int = MAX_SEND_ATTEMPTS,
    private val recentSentGuardWindowMs: Long = RECENT_SENT_RESEND_WINDOW_MS,
    private val maxRecentSent: Int = MAX_RECENT_SENT_RECORDS,
) {
    private val lock = Any()
    private val pending = LinkedHashMap<String, PendingResponseItem>()
    private val recentSent = LinkedHashMap<String, RecentSentResponseRecord>()

    fun enqueue(
        taskId: String,
        originRelayUrl: String,
        rawEnvelopeJson: String,
        expiresAtMs: Long,
        nowMs: Long,
    ): PendingResponseItem? = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        if (nowMs >= expiresAtMs) return@synchronized null
        val normalizedKey = RelayResponseRoutingPolicy.normalizeRelayKey(originRelayUrl)
        val item = PendingResponseItem(
            taskId = taskId,
            originRelayUrl = originRelayUrl,
            originRelayKey = normalizedKey,
            rawEnvelopeJson = rawEnvelopeJson,
            envelopeBytes = rawEnvelopeJson.toByteArray(Charsets.UTF_8).size,
            enqueuedAtMs = nowMs,
            expiresAtMs = expiresAtMs,
        )
        recentSent.remove(taskId)
        pending.remove(taskId)
        while (pending.size >= maxPending.coerceAtLeast(1)) {
            val oldestKey = pending.keys.firstOrNull() ?: break
            pending.remove(oldestKey)
        }
        pending[taskId] = item
        item
    }

    fun getPending(taskId: String, nowMs: Long): PendingResponseItem? = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        pending[taskId]
    }

    fun markAttemptStarted(taskId: String, socketId: Long, nowMs: Long): PendingResponseItem? = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        val existing = pending[taskId] ?: return@synchronized null
        if (existing.attempts >= maxAttempts) {
            pending.remove(taskId)
            return@synchronized null
        }
        val updated = existing.copy(
            attempts = existing.attempts + 1,
            lastAttemptAtMs = nowMs,
            inFlightSocketId = socketId,
        )
        pending[taskId] = updated
        updated
    }

    fun markConfirmed(
        taskId: String,
        socketId: Long,
        nowMs: Long,
        keepRecentGuard: Boolean = true,
    ): PendingResponseItem? = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        val removed = pending.remove(taskId) ?: return@synchronized null
        if (keepRecentGuard && nowMs < removed.expiresAtMs && recentSentGuardWindowMs > 0L) {
            recentSent.remove(taskId)
            while (recentSent.size >= maxRecentSent.coerceAtLeast(1)) {
                val oldestKey = recentSent.keys.firstOrNull() ?: break
                recentSent.remove(oldestKey)
            }
            recentSent[taskId] = RecentSentResponseRecord(
                item = removed.copy(inFlightSocketId = null),
                sentSocketId = socketId,
                sentAtMs = nowMs,
            )
        }
        removed
    }

    fun markAttemptFailed(taskId: String, nowMs: Long): Boolean = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        val existing = pending[taskId] ?: return@synchronized false
        if (existing.attempts >= maxAttempts || nowMs >= existing.expiresAtMs) {
            pending.remove(taskId)
            return@synchronized false
        }
        pending[taskId] = existing.copy(inFlightSocketId = null)
        true
    }

    /**
     * 当指定 socketId 发生断连或 onFailure 时：
     * 1. 清除该 socketId 上在途项的 inFlightSocketId；
     * 2. 将 4s 保护窗口内经该死亡 socketId 发出但尚未过期且未超重试上限的响应重新提升回待发队列。
     * 返回重新入队/恢复待发的响应数量。
     */
    fun onSocketFailed(socketId: Long, nowMs: Long): Int = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        var restored = 0
        for ((k, item) in pending.entries.toList()) {
            if (item.inFlightSocketId == socketId) {
                if (item.attempts < maxAttempts && nowMs < item.expiresAtMs) {
                    pending[k] = item.copy(inFlightSocketId = null)
                    restored++
                } else {
                    pending.remove(k)
                }
            }
        }
        val iter = recentSent.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            val rec = entry.value
            if (rec.sentSocketId == socketId) {
                iter.remove()
                val withinGuard = (nowMs - rec.sentAtMs) <= recentSentGuardWindowMs
                if (withinGuard && nowMs < rec.item.expiresAtMs && rec.item.attempts < maxAttempts) {
                    if (!pending.containsKey(rec.item.taskId)) {
                        while (pending.size >= maxPending.coerceAtLeast(1)) {
                            val oldestKey = pending.keys.firstOrNull() ?: break
                            pending.remove(oldestKey)
                        }
                        pending[rec.item.taskId] = rec.item.copy(inFlightSocketId = null)
                        restored++
                    }
                }
            }
        }
        restored
    }

    fun pollDueForRelay(relayUrl: String?, nowMs: Long): List<PendingResponseItem> = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        val targetKey = RelayResponseRoutingPolicy.normalizeRelayKey(relayUrl)
        if (targetKey.isEmpty()) return@synchronized emptyList()
        pending.values.filter {
            it.originRelayKey == targetKey &&
                it.inFlightSocketId == null &&
                it.attempts < maxAttempts
        }
    }

    fun pollCrossRelayDue(activeRelayUrl: String?, nowMs: Long): List<PendingResponseItem> = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        val activeKey = RelayResponseRoutingPolicy.normalizeRelayKey(activeRelayUrl)
        pending.values.filter {
            it.originRelayKey.isNotEmpty() &&
                it.originRelayKey != activeKey &&
                it.inFlightSocketId == null &&
                it.attempts < maxAttempts
        }
    }

    fun hasPendingForRelay(relayUrl: String?, nowMs: Long): Boolean = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        val targetKey = RelayResponseRoutingPolicy.normalizeRelayKey(relayUrl)
        if (targetKey.isEmpty()) return@synchronized false
        pending.values.any { it.originRelayKey == targetKey && it.attempts < maxAttempts }
    }

    fun pendingCount(nowMs: Long = System.currentTimeMillis()): Int = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        pending.size
    }

    fun recentSentCount(nowMs: Long = System.currentTimeMillis()): Int = synchronized(lock) {
        pruneExpiredLocked(nowMs)
        recentSent.size
    }

    fun clearAll() = synchronized(lock) {
        pending.clear()
        recentSent.clear()
    }

    private fun pruneExpiredLocked(nowMs: Long) {
        val pendingIter = pending.entries.iterator()
        while (pendingIter.hasNext()) {
            val item = pendingIter.next().value
            if (nowMs >= item.expiresAtMs || item.attempts >= maxAttempts && item.inFlightSocketId == null) {
                pendingIter.remove()
            }
        }
        val recentIter = recentSent.entries.iterator()
        while (recentIter.hasNext()) {
            val rec = recentIter.next().value
            if (nowMs >= rec.item.expiresAtMs || (nowMs - rec.sentAtMs) > recentSentGuardWindowMs) {
                recentIter.remove()
            }
        }
    }

    companion object {
        const val MAX_PENDING_RESPONSES = 32
        const val MAX_SEND_ATTEMPTS = 5
        const val RECENT_SENT_RESEND_WINDOW_MS = 4_000L
        const val MAX_RECENT_SENT_RECORDS = 8
        const val DEFAULT_FALLBACK_TTL_MS = 60_000L

        private val metaJson = Json { ignoreUnknownKeys = true }

        fun extractResponseEnvelopeMeta(
            rawEnvelopeJson: String,
            nowMs: Long = System.currentTimeMillis(),
        ): ResponseEnvelopeMeta {
            val obj = runCatching { metaJson.parseToJsonElement(rawEnvelopeJson) as? JsonObject }.getOrNull()
            val taskId = (obj?.get("task_id") as? JsonPrimitive)?.contentOrNull
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?: "resp-${nowMs}"
            val expiresAtSec = (obj?.get("expires_at") as? JsonPrimitive)?.longOrNull
            val expiresAtMs = if (expiresAtSec != null && expiresAtSec > 0L) {
                minOf(expiresAtSec * 1_000L, nowMs + 300_000L)
            } else {
                nowMs + DEFAULT_FALLBACK_TTL_MS
            }
            return ResponseEnvelopeMeta(
                taskId = taskId,
                expiresAtMs = expiresAtMs,
            )
        }
    }
}
