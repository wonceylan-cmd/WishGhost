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

    @Test
    fun `RelayResponseRoutingPolicy drops stale socket messages and reroutes response on same-relay reconnect only`() {
        // 1. Stale/closing socket messages must be rejected before touching seq/taskMutex
        assertFalse(
            RelayResponseRoutingPolicy.shouldAcceptInboundMessage(
                isSameAsActiveSocket = false,
                isStopped = false,
                isPaused = false,
            ),
        )
        assertTrue(
            RelayResponseRoutingPolicy.shouldAcceptInboundMessage(
                isSameAsActiveSocket = true,
                isStopped = false,
                isPaused = false,
            ),
        )
        assertFalse(
            RelayResponseRoutingPolicy.shouldAcceptInboundMessage(
                isSameAsActiveSocket = true,
                isStopped = false,
                isPaused = true,
            ),
        )

        // 2. Response delivery: same socket allowed; reconnected same-relay active socket allowed; cross-relay blocked
        assertTrue(
            RelayResponseRoutingPolicy.shouldDeliverResponseOnActiveSocket(
                isStopped = false,
                isPaused = false,
                isSameAsActiveSocket = true,
                hasConnectedActiveSocket = true,
                originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
                activeRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
            ),
        )
        assertTrue(
            RelayResponseRoutingPolicy.shouldDeliverResponseOnActiveSocket(
                isStopped = false,
                isPaused = false,
                isSameAsActiveSocket = false,
                hasConnectedActiveSocket = true,
                originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
                activeRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
            ),
        )
        assertFalse(
            RelayResponseRoutingPolicy.shouldDeliverResponseOnActiveSocket(
                isStopped = false,
                isPaused = false,
                isSameAsActiveSocket = false,
                hasConnectedActiveSocket = true,
                originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
                activeRelayUrl = "wss://backup-relay.example.invalid:9443/v1/ws",
            ),
        )
        assertFalse(
            RelayResponseRoutingPolicy.shouldDeliverResponseOnActiveSocket(
                isStopped = false,
                isPaused = false,
                isSameAsActiveSocket = false,
                hasConnectedActiveSocket = false,
                originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
                activeRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
            ),
        )
        assertFalse(
            RelayResponseRoutingPolicy.shouldDeliverResponseOnActiveSocket(
                isStopped = false,
                isPaused = true,
                isSameAsActiveSocket = true,
                hasConnectedActiveSocket = true,
                originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
                activeRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
            ),
        )

        // 3. Normalized URL equivalence (case, default :443 port, trailing slash, default /v1/ws)
        assertTrue(
            RelayResponseRoutingPolicy.shouldDeliverResponseOnActiveSocket(
                isStopped = false,
                isPaused = false,
                isSameAsActiveSocket = false,
                hasConnectedActiveSocket = true,
                originRelayUrl = "wss://cf-relay.example.invalid",
                activeRelayUrl = "WSS://CF-RELAY.EXAMPLE.INVALID:443/v1/ws/",
            ),
        )

        // 4. Dual-relay failover triggers origin-relay one-shot resumption only when origin != active
        assertTrue(
            RelayResponseRoutingPolicy.shouldDeliverViaOriginRelayOneShot(
                isStopped = false,
                isPaused = false,
                originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
                activeRelayUrl = "wss://backup-relay.example.invalid:9443/v1/ws",
                hasOriginProfileConfig = true,
            ),
        )
        assertFalse(
            RelayResponseRoutingPolicy.shouldDeliverViaOriginRelayOneShot(
                isStopped = false,
                isPaused = false,
                originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
                activeRelayUrl = "wss://cf-relay.example.invalid",
                hasOriginProfileConfig = true,
            ),
        )
    }

    @Test
    fun `PendingResponseOutbox queues across reconnect, rescues half-open failures, and routes dual-relay cross-profile`() {
        val outbox = PendingResponseOutbox(
            maxPending = 8,
            maxAttempts = 3,
            recentSentGuardWindowMs = 4_000L,
        )
        val t0 = 1_700_000_000_000L
        val rawResp = """{"v":1,"msg_type":"task.response","task_id":"task-resp-001","seq":7,"expires_at":1700000060}"""
        val meta = PendingResponseOutbox.extractResponseEnvelopeMeta(rawResp, t0)
        assertEquals("task-resp-001", meta.taskId)
        assertEquals(1_700_000_060_000L, meta.expiresAtMs)

        // 1. Enqueue while disconnected -> polled on same-relay reconnect (normalized URL)
        val enqueued = outbox.enqueue(
            taskId = meta.taskId,
            originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
            rawEnvelopeJson = rawResp,
            expiresAtMs = meta.expiresAtMs,
            nowMs = t0,
        )
        assertTrue(enqueued != null)
        assertEquals(1, outbox.pendingCount(t0))
        val due = outbox.pollDueForRelay("WSS://CF-RELAY.EXAMPLE.INVALID:443", t0 + 500L)
        assertEquals(1, due.size)
        assertEquals("task-resp-001", due[0].taskId)

        // 2. Send started & confirmed on socketId=10 -> moves to recentSent guard
        val attempt1 = outbox.markAttemptStarted("task-resp-001", socketId = 10L, nowMs = t0 + 600L)
        assertEquals(1, attempt1?.attempts)
        outbox.markConfirmed("task-resp-001", socketId = 10L, nowMs = t0 + 700L)
        assertEquals(0, outbox.pendingCount(t0 + 700L))
        assertEquals(1, outbox.recentSentCount(t0 + 700L))

        // 3. Half-open TCP death on socketId=10 within 4s window -> automatically promoted back to pending!
        val restored = outbox.onSocketFailed(socketId = 10L, nowMs = t0 + 2_500L)
        assertEquals(1, restored)
        assertEquals(1, outbox.pendingCount(t0 + 2_500L))

        // 4. Dual-relay failover to backup relay -> pollCrossRelayDue surfaces item for origin-relay one-shot
        val crossDue = outbox.pollCrossRelayDue("wss://backup-relay.example.invalid:9443/v1/ws", t0 + 2_600L)
        assertEquals(1, crossDue.size)
        assertEquals("task-resp-001", crossDue[0].taskId)

        // 5. After confirming without guard (one-shot), item is permanently cleared
        outbox.markAttemptStarted("task-resp-001", socketId = 11L, nowMs = t0 + 2_700L)
        outbox.markConfirmed("task-resp-001", socketId = 11L, nowMs = t0 + 2_800L, keepRecentGuard = false)
        assertEquals(0, outbox.pendingCount(t0 + 2_800L))
        assertEquals(0, outbox.recentSentCount(t0 + 2_800L))

        // 6. Expiry drops stale pending responses automatically
        outbox.enqueue(
            taskId = "task-exp-002",
            originRelayUrl = "wss://cf-relay.example.invalid/v1/ws",
            rawEnvelopeJson = rawResp,
            expiresAtMs = t0 + 5_000L,
            nowMs = t0 + 3_000L,
        )
        assertEquals(1, outbox.pendingCount(t0 + 4_000L))
        assertEquals(0, outbox.pendingCount(t0 + 5_001L))
    }
}
