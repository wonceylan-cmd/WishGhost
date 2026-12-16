package io.github.wonceylan.wishghost.transport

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
