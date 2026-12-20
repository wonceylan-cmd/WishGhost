package io.github.wonceylan.wishghost.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class TransportPoliciesTest {

    @Test
    fun `adaptive heartbeat intervals match protocol matrix`() {
        // 亮屏 Wi-Fi: 60s
        assertEquals(60L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = true, isWifi = true))
        assertEquals(60L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = true, networkKind = NetworkKind.WIFI))

        // 亮屏移动: 120s
        assertEquals(120L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = true, isWifi = false))
        assertEquals(120L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = true, networkKind = NetworkKind.CELLULAR_OR_OTHER))

        // 息屏 Wi-Fi: 120s
        assertEquals(120L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = false, isWifi = true))
        assertEquals(120L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = false, networkKind = NetworkKind.WIFI))

        // 息屏移动: 240s
        assertEquals(240L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = false, isWifi = false))
        assertEquals(240L, HeartbeatPolicy.intervalSeconds(isScreenInteractive = false, networkKind = NetworkKind.CELLULAR_OR_OTHER))

        // 息屏休眠阈值: 5 分钟 (300_000 ms)
        assertEquals(300_000L, HeartbeatPolicy.SCREEN_OFF_HIBERNATION_MS)
    }

    @Test
    fun `exponential backoff caps at 120s and applies bounded jitter`() {
        // randomUnit = 0.5 -> factor = 1.0 (exact base)
        assertEquals(2_000L, BackoffPolicy.nextDelayMillis(attempt = 0, randomUnit = 0.5))
        assertEquals(4_000L, BackoffPolicy.nextDelayMillis(attempt = 1, randomUnit = 0.5))
        assertEquals(8_000L, BackoffPolicy.nextDelayMillis(attempt = 2, randomUnit = 0.5))
        assertEquals(64_000L, BackoffPolicy.nextDelayMillis(attempt = 5, randomUnit = 0.5))
        assertEquals(120_000L, BackoffPolicy.nextDelayMillis(attempt = 6, randomUnit = 0.5))
        assertEquals(120_000L, BackoffPolicy.nextDelayMillis(attempt = 20, randomUnit = 0.5))

        // Jitter range [0.8, 1.2]
        val minVal = BackoffPolicy.nextDelayMillis(attempt = 2, randomUnit = 0.0)
        val maxVal = BackoffPolicy.nextDelayMillis(attempt = 2, randomUnit = 1.0)
        assertEquals(6_400L, minVal)
        assertEquals(9_600L, maxVal)
        assertTrue(minVal < maxVal)
    }

    @Test
    fun `relay url builder normalizes path and device_id and rejects ws`() {
        assertEquals(
            "wss://relay.example.invalid:8443/v1/ws?device_id=phone-01",
            RelayUrlBuilder.buildWebSocketUrl("wss://relay.example.invalid:8443", "phone-01"),
        )
        assertEquals(
            "wss://relay.example.invalid/v1/ws?device_id=phone-01",
            RelayUrlBuilder.buildWebSocketUrl("wss://relay.example.invalid/v1/ws", "phone-01"),
        )
        try {
            RelayUrlBuilder.buildWebSocketUrl("ws://relay.example.invalid/v1/ws", "phone-01")
            fail("Expected IllegalArgumentException for ws://")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun `screen off hibernation defers when task or virtual display is active and hibernates once idle`() {
        // 1. No task and no virtual display -> hibernate immediately at 5 min
        assertEquals(
            ScreenOffHibernationDecision.HIBERNATE_NOW,
            ScreenOffHibernationPolicy.evaluateTimeout(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = false,
                hasActiveWork = false,
                inFlightDispatchCount = 0,
            ),
        )

        // 2. Active task or virtual display -> defer
        assertEquals(
            ScreenOffHibernationDecision.DEFER,
            ScreenOffHibernationPolicy.evaluateTimeout(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = false,
                hasActiveWork = true,
                inFlightDispatchCount = 0,
            ),
        )
        assertEquals(
            ScreenOffHibernationDecision.DEFER,
            ScreenOffHibernationPolicy.evaluateTimeout(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = false,
                hasActiveWork = false,
                inFlightDispatchCount = 1,
            ),
        )

        // 3. Screen on -> ignore
        assertEquals(
            ScreenOffHibernationDecision.IGNORE,
            ScreenOffHibernationPolicy.evaluateTimeout(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = true,
                hasActiveWork = false,
                inFlightDispatchCount = 0,
            ),
        )

        // 4. After work finished -> hibernate only if deferred, screen off, and no work/in-flight left
        assertTrue(
            ScreenOffHibernationPolicy.shouldHibernateAfterWorkFinished(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = false,
                deferredHibernation = true,
                hasActiveWork = false,
                inFlightDispatchCount = 0,
            ),
        )
        assertFalse(
            ScreenOffHibernationPolicy.shouldHibernateAfterWorkFinished(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = false,
                deferredHibernation = true,
                hasActiveWork = true,
                inFlightDispatchCount = 0,
            ),
        )
        assertFalse(
            ScreenOffHibernationPolicy.shouldHibernateAfterWorkFinished(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = false,
                deferredHibernation = true,
                hasActiveWork = false,
                inFlightDispatchCount = 1,
            ),
        )
        assertFalse(
            ScreenOffHibernationPolicy.shouldHibernateAfterWorkFinished(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = true,
                deferredHibernation = true,
                hasActiveWork = false,
                inFlightDispatchCount = 0,
            ),
        )
        assertFalse(
            ScreenOffHibernationPolicy.shouldHibernateAfterWorkFinished(
                isStopped = false,
                isPaused = false,
                isHibernating = false,
                isScreenInteractive = false,
                deferredHibernation = false,
                hasActiveWork = false,
                inFlightDispatchCount = 0,
            ),
        )
    }

    @Test
    fun `RelayOkHttpClientFactory reuses client via newBuilder and shuts down old dispatcher when replaced`() {
        val c1 = RelayOkHttpClientFactory.buildOrReuse(
            previousClient = null,
            previousPingIntervalSec = 60L,
            previousTlsCaPem = null,
            targetPingIntervalSec = 60L,
            targetTlsCaPem = null,
        )
        var c2: okhttp3.OkHttpClient? = null
        var c3: okhttp3.OkHttpClient? = null
        try {
            // Same TLS and ping interval -> exact same OkHttpClient instance
            c2 = RelayOkHttpClientFactory.buildOrReuse(
                previousClient = c1,
                previousPingIntervalSec = 60L,
                previousTlsCaPem = null,
                targetPingIntervalSec = 60L,
                targetTlsCaPem = null,
            )
            assertSame(c1, c2)
            RelayOkHttpClientFactory.retireReplacedClient(c1, c2)
            assertFalse(c1.dispatcher.executorService.isShutdown)

            // Changed ping interval with same TLS -> derived via newBuilder sharing dispatcher & pool
            c3 = RelayOkHttpClientFactory.buildOrReuse(
                previousClient = c2,
                previousPingIntervalSec = 60L,
                previousTlsCaPem = null,
                targetPingIntervalSec = 120L,
                targetTlsCaPem = null,
            )
            assertNotSame(c2, c3)
            assertEquals(120_000, c3.pingIntervalMillis)
            assertSame(c2.dispatcher, c3.dispatcher)
            assertSame(c2.connectionPool, c3.connectionPool)
            RelayOkHttpClientFactory.retireReplacedClient(c2, c3)
            assertFalse(c3.dispatcher.executorService.isShutdown)

            // Different standalone client replaced -> retireReplacedClient shuts down old dispatcher
            val standalone = okhttp3.OkHttpClient.Builder().build()
            try {
                RelayOkHttpClientFactory.retireReplacedClient(c3, standalone)
                assertTrue(c3.dispatcher.executorService.isShutdown)
                assertFalse(standalone.dispatcher.executorService.isShutdown)
            } finally {
                standalone.dispatcher.executorService.shutdown()
                standalone.connectionPool.evictAll()
            }
        } finally {
            c3?.dispatcher?.executorService?.shutdown()
            c3?.connectionPool?.evictAll()
            c1.dispatcher.executorService.shutdown()
            c1.connectionPool.evictAll()
        }
    }
}
