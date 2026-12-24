package io.github.wonceylan.wishghost.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class RelayFailoverPolicyTest {

    private val cfToken = "cf_secret_token_111122223333444455556666"
    private val bageToken = "bage_secret_token_aaaabbbbccccddddeeeeffff"

    private fun generateP256SpkiBase64(): String {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return Base64.getEncoder().encodeToString(kpg.generateKeyPair().public.encoded)
    }

    private fun dualBundle(activeIndex: Int = 0): RelayProfileBundle = RelayProfileBundle(
        brainSignPubKey = generateP256SpkiBase64(),
        deviceId = "phone-01",
        brainId = "brain-main",
        profiles = listOf(
            RelayProfile(
                name = "Cloudflare",
                relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
                deviceToken = cfToken,
            ),
            RelayProfile(
                name = "BageVM",
                relayUrl = "wss://bage.27789167.xyz:9443/v1/ws",
                deviceToken = bageToken,
            ),
        ),
        activeIndex = activeIndex,
    )

    private fun singleBundle(): RelayProfileBundle = RelayProfileBundle(
        brainSignPubKey = generateP256SpkiBase64(),
        deviceId = "phone-01",
        brainId = "brain-main",
        profiles = listOf(
            RelayProfile(
                name = "Cloudflare",
                relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
                deviceToken = cfToken,
            ),
        ),
        activeIndex = 0,
    )

    @Test
    fun `disabled auto failover is zero-overhead no-op returning exact state reference`() {
        val disabledCfg = RelayFailoverConfig(enabled = false)
        val initialState = RelayFailoverState(consecutiveFailures = 0)
        val bundle = dualBundle()

        val d1 = RelayFailoverPolicy.evaluateFailure(
            state = initialState,
            config = disabledCfg,
            bundle = bundle,
            nowMs = 1_000L,
            failureReason = "timeout",
        )
        assertTrue(d1 is RelayFailoverDecision.NoOp)
        assertEquals(RelayFailoverNoOpReason.DISABLED, (d1 as RelayFailoverDecision.NoOp).reason)
        assertSame(initialState, d1.nextState)

        val d2 = RelayFailoverPolicy.evaluateDisconnectedTick(
            state = initialState,
            config = disabledCfg,
            bundle = bundle,
            nowMs = 999_999L,
        )
        assertTrue(d2 is RelayFailoverDecision.NoOp)
        assertEquals(RelayFailoverNoOpReason.DISABLED, (d2 as RelayFailoverDecision.NoOp).reason)
        assertSame(initialState, d2.nextState)

        assertSame(initialState, RelayFailoverPolicy.onConnected(initialState, disabledCfg))
        assertSame(initialState, RelayFailoverPolicy.onManualSwitch(initialState, disabledCfg, 2_000L))
    }

    @Test
    fun `guards block failover when paused hibernating offline or single profile`() {
        val cfg = RelayFailoverConfig(enabled = true, consecutiveFailureThreshold = 1)
        val state = RelayFailoverState()
        val bundle = dualBundle()

        val paused = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 1_000L, isPaused = true)
        assertEquals(RelayFailoverNoOpReason.PAUSED, (paused as RelayFailoverDecision.NoOp).reason)
        assertSame(state, paused.nextState)

        val hibernating = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 1_000L, isHibernating = true)
        assertEquals(RelayFailoverNoOpReason.HIBERNATING, (hibernating as RelayFailoverDecision.NoOp).reason)
        assertSame(state, hibernating.nextState)

        val offline = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 1_000L, hasNetwork = false)
        assertEquals(RelayFailoverNoOpReason.NO_NETWORK, (offline as RelayFailoverDecision.NoOp).reason)
        assertSame(state, offline.nextState)

        val single = RelayFailoverPolicy.evaluateFailure(state, cfg, singleBundle(), 1_000L)
        assertEquals(RelayFailoverNoOpReason.NO_BACKUP_PROFILE, (single as RelayFailoverDecision.NoOp).reason)
        assertSame(state, single.nextState)
    }

    @Test
    fun `triggers switch on consecutive failure threshold and emits redacted local notification`() {
        val cfg = RelayFailoverConfig(
            enabled = true,
            consecutiveFailureThreshold = 3,
            disconnectDurationThresholdMs = 60_000L,
            cooldownMs = 120_000L,
        )
        val bundle = dualBundle(activeIndex = 0)
        var state = RelayFailoverState()

        // 第 1 次失败
        val d1 = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, nowMs = 10_000L, failureReason = "EOF")
        assertEquals(RelayFailoverNoOpReason.THRESHOLD_NOT_MET, (d1 as RelayFailoverDecision.NoOp).reason)
        state = d1.nextState
        assertEquals(1, state.consecutiveFailures)
        assertEquals(10_000L, state.firstFailureAtMs)

        // 第 2 次失败
        val d2 = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, nowMs = 14_000L, failureReason = "HTTP 502")
        assertEquals(RelayFailoverNoOpReason.THRESHOLD_NOT_MET, (d2 as RelayFailoverDecision.NoOp).reason)
        state = d2.nextState
        assertEquals(2, state.consecutiveFailures)

        // 第 3 次失败（故意注入含真实 token 与 Bearer 凭据的错误文案，检验严格脱敏）
        val rawErrWithSecrets = "HTTP 502 Authorization: Bearer $cfToken device_token=$bageToken"
        val d3 = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, nowMs = 20_000L, failureReason = rawErrWithSecrets)
        assertTrue(d3 is RelayFailoverDecision.SwitchToBackup)
        val sw = d3 as RelayFailoverDecision.SwitchToBackup
        assertEquals(0, sw.fromIndex)
        assertEquals(1, sw.targetIndex)
        assertEquals(RelayFailoverTrigger.CONSECUTIVE_FAILURES, sw.trigger)
        assertEquals(3, sw.failureCount)
        assertEquals(10_000L, sw.outageDurationMs)

        // 切换后计数清零并记录冷却时间点
        assertEquals(0, sw.nextState.consecutiveFailures)
        assertNull(sw.nextState.firstFailureAtMs)
        assertEquals(20_000L, sw.nextState.lastSwitchAtMs)
        assertEquals(listOf(20_000L), sw.nextState.recentSwitchTimestampsMs)

        // 本地通知与审计摘要包含关键可读信息且绝对不含任何令牌明文
        assertEquals(RelaySwitchNotificationSpec.CHANNEL_ID_RELAY_SWITCH, sw.notification.channelId)
        assertEquals(RelaySwitchNotificationSpec.NOTIFICATION_ID_RELAY_SWITCH, sw.notification.notificationId)
        assertTrue(sw.notification.contentText.contains("Cloudflare"))
        assertTrue(sw.notification.contentText.contains("BageVM"))
        assertFalse(sw.notification.contentText.contains(cfToken))
        assertFalse(sw.notification.bigText.contains(cfToken))
        assertFalse(sw.notification.bigText.contains(bageToken))
        assertFalse(sw.auditSummary.contains(cfToken))
        assertFalse(sw.auditSummary.contains(bageToken))
        assertTrue(sw.auditSummary.contains("***REDACTED***"))
    }

    @Test
    fun `triggers switch on disconnect duration threshold via failure or tick`() {
        val cfg = RelayFailoverConfig(
            enabled = true,
            consecutiveFailureThreshold = 5,
            disconnectDurationThresholdMs = 45_000L,
            cooldownMs = 60_000L,
        )
        val bundle = dualBundle(activeIndex = 0)
        val d1 = RelayFailoverPolicy.evaluateFailure(RelayFailoverState(), cfg, bundle, nowMs = 100_000L)
        assertTrue(d1 is RelayFailoverDecision.NoOp)

        // 持续 44_999ms 尚未达标
        val tickEarly = RelayFailoverPolicy.evaluateDisconnectedTick(d1.nextState, cfg, bundle, nowMs = 144_999L)
        assertEquals(RelayFailoverNoOpReason.THRESHOLD_NOT_MET, (tickEarly as RelayFailoverDecision.NoOp).reason)

        // 满 45_000ms 时通过时长阈值触发切换
        val tickDue = RelayFailoverPolicy.evaluateDisconnectedTick(d1.nextState, cfg, bundle, nowMs = 145_000L)
        assertTrue(tickDue is RelayFailoverDecision.SwitchToBackup)
        val sw = tickDue as RelayFailoverDecision.SwitchToBackup
        assertEquals(RelayFailoverTrigger.DISCONNECT_DURATION, sw.trigger)
        assertEquals(1, sw.targetIndex)
        assertEquals(45_000L, sw.outageDurationMs)
    }

    @Test
    fun `cooldown and sliding flap window prevent rapid ping-pong switching`() {
        val cfg = RelayFailoverConfig(
            enabled = true,
            consecutiveFailureThreshold = 2,
            disconnectDurationThresholdMs = 0L,
            cooldownMs = 120_000L,
            flapWindowMs = 600_000L,
            maxSwitchesPerWindow = 2,
        )
        var bundle = dualBundle(activeIndex = 0)
        var state = RelayFailoverState()

        // 第 1 次切换：t = 100_000ms（0 -> 1）
        state = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 95_000L).nextState
        val sw1 = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 100_000L)
        assertTrue(sw1 is RelayFailoverDecision.SwitchToBackup)
        state = sw1.nextState
        bundle = bundle.switchTo(1)

        // 冷却期内（t = 150_000ms，距离上次仅 50s < 120s）即使连败 2 次也必须拦截
        state = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 140_000L).nextState
        val heldCooldown = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 150_000L)
        assertTrue(heldCooldown is RelayFailoverDecision.HoldCooldown)
        assertEquals(70_000L, (heldCooldown as RelayFailoverDecision.HoldCooldown).remainingCooldownMs)
        state = heldCooldown.nextState

        // 冷却期满（t = 220_000ms），允许第 2 次切换（1 -> 0）
        val sw2 = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 220_000L)
        assertTrue(sw2 is RelayFailoverDecision.SwitchToBackup)
        assertEquals(0, (sw2 as RelayFailoverDecision.SwitchToBackup).targetIndex)
        state = sw2.nextState
        bundle = bundle.switchTo(0)

        // 冷却期又满（t = 350_000ms），但 600s 窗口内已达 maxSwitchesPerWindow=2，被防震荡窗口拦截
        state = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 345_000L).nextState
        val heldFlap = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 350_000L)
        assertTrue(heldFlap is RelayFailoverDecision.HoldFlapLimit)
        // 最早一次切换在 100_000ms，需等到 700_000ms 才滑出窗口 -> retryAfter = 350_000ms
        assertEquals(350_000L, (heldFlap as RelayFailoverDecision.HoldFlapLimit).retryAfterMs)
        state = heldFlap.nextState

        // t = 700_000ms 后最早记录滑出窗口，恢复允许切换
        val sw3 = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 700_000L)
        assertTrue(sw3 is RelayFailoverDecision.SwitchToBackup)
        assertEquals(1, (sw3 as RelayFailoverDecision.SwitchToBackup).targetIndex)
    }

    @Test
    fun `onConnected resets failures while preserving cooldown and onManualSwitch starts cooldown`() {
        val cfg = RelayFailoverConfig(
            enabled = true,
            consecutiveFailureThreshold = 2,
            cooldownMs = 60_000L,
        )
        val bundle = dualBundle(activeIndex = 0)
        var state = RelayFailoverPolicy.evaluateFailure(RelayFailoverState(), cfg, bundle, 10_000L).nextState
        assertEquals(1, state.consecutiveFailures)

        // 建连成功：清零失败计数
        state = RelayFailoverPolicy.onConnected(state, cfg)
        assertEquals(0, state.consecutiveFailures)
        assertNull(state.firstFailureAtMs)

        // 用户手动切换后进入冷却期：30s 内连败不会立刻自动切回
        state = RelayFailoverPolicy.onManualSwitch(state, cfg, nowMs = 50_000L, startCooldown = true)
        assertEquals(50_000L, state.lastSwitchAtMs)
        state = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 70_000L).nextState
        val held = RelayFailoverPolicy.evaluateFailure(state, cfg, bundle, 80_000L)
        assertTrue(held is RelayFailoverDecision.HoldCooldown)
        assertEquals(30_000L, (held as RelayFailoverDecision.HoldCooldown).remainingCooldownMs)
    }
}
