package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.config.InMemoryKeyValueStore
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.RelayFailoverConfig
import io.github.wonceylan.wishghost.config.RelayFailoverPolicy
import io.github.wonceylan.wishghost.config.RelayProfile
import io.github.wonceylan.wishghost.config.RelayProfileBundle
import io.github.wonceylan.wishghost.config.RelayProfileSwitchResult
import io.github.wonceylan.wishghost.config.RelaySwitchNotificationSpec
import io.github.wonceylan.wishghost.config.RelaySwitchRejectReason
import io.github.wonceylan.wishghost.config.ReversingTestCipher
import io.github.wonceylan.wishghost.guard.ErrorCodes
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class RelayFailoverCoordinatorAndRuntimeStateTest {

    private val cfToken = "cf_secret_token_alpha_0123456789abcdef0123"
    private val bageToken = "bage_secret_token_beta_fedcba9876543210987"

    @After
    fun tearDown() {
        ExecutorRuntimeState.syncRelayProfilesFromBundle(null, autoFailoverEnabled = false)
        ExecutorRuntimeState.setPaused(false)
    }

    private fun generateP256SpkiBase64(): String {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return Base64.getEncoder().encodeToString(kpg.generateKeyPair().public.encoded)
    }

    private fun createDualStore(autoFailoverEnabled: Boolean = false): EncryptedPairingConfigStore {
        val store = EncryptedPairingConfigStore(InMemoryKeyValueStore(), ReversingTestCipher())
        val brainSign = generateP256SpkiBase64()
        val brainEcdh = generateP256SpkiBase64()
        val cf = PairingConfig(
            relayUrl = "wss://cf-relay.example.invalid/v1/ws",
            deviceToken = cfToken,
            brainSignPubKey = brainSign,
            brainEcdhPubKey = brainEcdh,
            deviceId = "phone-dual-01",
            brainId = "brain-main",
        )
        val bage = cf.copy(
            relayUrl = "wss://bage.example.invalid:9443/v1/ws",
            deviceToken = bageToken,
        )
        store.importPairing(cf, profileName = "Cloudflare")
        store.importPairing(bage, profileName = "BageVM")
        store.setAutoFailoverEnabled(autoFailoverEnabled)
        return store
    }

    @Test
    fun `disabled auto failover is zero-overhead skip with no notification audit or reconnect`() {
        val store = createDualStore(autoFailoverEnabled = false)
        val notifications = mutableListOf<RelaySwitchNotificationSpec>()
        val audits = mutableListOf<Triple<String, String, String>>()
        val reconnects = mutableListOf<PairingConfig>()

        val coordinator = RelayFailoverCoordinator(
            storage = store,
            isPausedProvider = { false },
            isHibernatingProvider = { false },
            onSwitchNotification = { notifications.add(it) },
            auditLogger = { action, code, summary -> audits.add(Triple(action, code, summary)) },
            onReconnectWithConfig = { reconnects.add(it) },
            autoFailoverFastCheckProvider = { false },
        )

        repeat(5) {
            assertFalse(coordinator.onConnectionFailure("timeout", hasNetwork = true))
        }
        coordinator.onConnected(RelayFailoverPolicy::onConnected)

        assertEquals(0, coordinator.currentFailoverState().consecutiveFailures)
        assertEquals(0, store.getActiveProfileIndex())
        assertTrue(notifications.isEmpty())
        assertTrue(audits.isEmpty())
        assertTrue(reconnects.isEmpty())
    }

    @Test
    fun `onConnected clears failure count and SwitchToBackup persists notifies audits and reconnects immediately`() {
        val store = createDualStore(autoFailoverEnabled = true)
        val notifications = mutableListOf<RelaySwitchNotificationSpec>()
        val audits = mutableListOf<Triple<String, String, String>>()
        val reconnects = mutableListOf<PairingConfig>()
        var nowMs = 10_000L

        val coordinator = RelayFailoverCoordinator(
            storage = store,
            isPausedProvider = { false },
            isHibernatingProvider = { false },
            onSwitchNotification = { notifications.add(it) },
            auditLogger = { action, code, summary -> audits.add(Triple(action, code, summary)) },
            onReconnectWithConfig = { reconnects.add(it) },
            autoFailoverFastCheckProvider = { true },
            baseConfigProvider = {
                RelayFailoverConfig(
                    enabled = true,
                    consecutiveFailureThreshold = 3,
                    disconnectDurationThresholdMs = 45_000L,
                    cooldownMs = 120_000L,
                )
            },
            clockMs = { nowMs },
        )

        // 先失败 2 次，然后 onOpen 调 RelayFailoverPolicy.onConnected 清零
        assertFalse(coordinator.onConnectionFailure("EOF", hasNetwork = true))
        nowMs += 2_000L
        assertFalse(coordinator.onConnectionFailure("HTTP 502", hasNetwork = true))
        assertEquals(2, coordinator.currentFailoverState().consecutiveFailures)

        coordinator.onConnected(RelayFailoverPolicy::onConnected)
        assertEquals(0, coordinator.currentFailoverState().consecutiveFailures)
        assertNull(coordinator.currentFailoverState().firstFailureAtMs)

        // 重新连续失败 3 次（第 3 次注入真实令牌检验脱敏）
        nowMs += 5_000L
        assertFalse(coordinator.onConnectionFailure("reset", hasNetwork = true))
        nowMs += 3_000L
        assertFalse(coordinator.onConnectionFailure("HTTP 503", hasNetwork = true))
        nowMs += 4_000L
        val switched = coordinator.onConnectionFailure(
            reason = "HTTP 502 Authorization: Bearer $cfToken device_token=$bageToken",
            hasNetwork = true,
        )
        assertTrue(switched)

        // 1. 已持久化切换到 profile[1] (BageVM)
        assertEquals(1, store.getActiveProfileIndex())
        assertEquals("BageVM", store.getActiveProfile()?.name)

        // 2. 运行态已暴露新活跃档索引与脱敏名称
        assertEquals(1, ExecutorRuntimeState.activeRelayProfileIndex.value)
        assertEquals("BageVM", ExecutorRuntimeState.activeRelayProfileName.value)
        assertEquals(2, ExecutorRuntimeState.relayProfileCount.value)
        assertTrue(ExecutorRuntimeState.autoFailoverEnabled.value)

        // 3. 按包 1 规格发本地通知且无令牌明文
        assertEquals(1, notifications.size)
        val spec = notifications[0]
        assertEquals(RelaySwitchNotificationSpec.CHANNEL_ID_RELAY_SWITCH, spec.channelId)
        assertEquals(RelaySwitchNotificationSpec.NOTIFICATION_ID_RELAY_SWITCH, spec.notificationId)
        assertEquals("Cloudflare", spec.fromProfileName)
        assertEquals("BageVM", spec.toProfileName)
        assertFalse(spec.contentText.contains(cfToken))
        assertFalse(spec.bigText.contains(cfToken))
        assertFalse(spec.bigText.contains(bageToken))

        // 4. 脱敏审计写入且不含任何令牌明文
        assertEquals(1, audits.size)
        assertEquals(RelayFailoverCoordinator.AUDIT_ACTION_AUTO_FAILOVER, audits[0].first)
        assertEquals(ErrorCodes.OK, audits[0].second)
        assertTrue(audits[0].third.contains("Cloudflare"))
        assertTrue(audits[0].third.contains("BageVM"))
        assertFalse(audits[0].third.contains(cfToken))
        assertFalse(audits[0].third.contains(bageToken))
        assertTrue(audits[0].third.contains("***REDACTED***"))

        // 5. 立即使用新档重连
        assertEquals(1, reconnects.size)
        assertEquals("wss://bage.example.invalid:9443/v1/ws", reconnects[0].relayUrl)
        assertEquals(bageToken, reconnects[0].deviceToken)

        // 6. 冷却期内再连败 3 次不会乒乓切回
        repeat(3) {
            nowMs += 5_000L
            assertFalse(coordinator.onConnectionFailure("timeout", hasNetwork = true))
        }
        assertEquals(1, store.getActiveProfileIndex())
        assertEquals(1, reconnects.size)
    }

    @Test
    fun `no network paused or hibernating blocks auto failover`() {
        val store = createDualStore(autoFailoverEnabled = true)
        var paused = false
        var hibernating = false
        val reconnects = mutableListOf<PairingConfig>()

        val coordinator = RelayFailoverCoordinator(
            storage = store,
            isPausedProvider = { paused },
            isHibernatingProvider = { hibernating },
            onSwitchNotification = {},
            auditLogger = { _, _, _ -> },
            onReconnectWithConfig = { reconnects.add(it) },
            autoFailoverFastCheckProvider = { true },
            baseConfigProvider = { RelayFailoverConfig(enabled = true, consecutiveFailureThreshold = 1) },
        )

        assertFalse(coordinator.onConnectionFailure("offline", hasNetwork = false))
        paused = true
        assertFalse(coordinator.onConnectionFailure("paused", hasNetwork = true))
        paused = false
        hibernating = true
        assertFalse(coordinator.onConnectionFailure("hibernating", hasNetwork = true))

        assertEquals(0, store.getActiveProfileIndex())
        assertTrue(reconnects.isEmpty())
    }

    @Test
    fun `manual switchToProfile and switchToBackupProfile persist audit start cooldown and reconnect`() {
        val store = createDualStore(autoFailoverEnabled = true)
        val audits = mutableListOf<Triple<String, String, String>>()
        val reconnects = mutableListOf<PairingConfig>()
        var paused = false
        var nowMs = 50_000L

        val coordinator = RelayFailoverCoordinator(
            storage = store,
            isPausedProvider = { paused },
            isHibernatingProvider = { false },
            onSwitchNotification = {},
            auditLogger = { action, code, summary -> audits.add(Triple(action, code, summary)) },
            onReconnectWithConfig = { reconnects.add(it) },
            autoFailoverFastCheckProvider = { true },
            baseConfigProvider = {
                RelayFailoverConfig(
                    enabled = true,
                    consecutiveFailureThreshold = 1,
                    cooldownMs = 60_000L,
                )
            },
            clockMs = { nowMs },
        )

        // 手动切到 1 档
        val sw1 = coordinator.switchToProfile(1, source = RelayFailoverCoordinator.SOURCE_SERVICE_ACTION)
        assertTrue(sw1 is RelayProfileSwitchResult.Switched)
        assertEquals(1, store.getActiveProfileIndex())
        assertEquals(1, ExecutorRuntimeState.activeRelayProfileIndex.value)
        assertEquals("BageVM", ExecutorRuntimeState.activeRelayProfileName.value)
        assertEquals(1, reconnects.size)
        assertEquals("wss://bage.example.invalid:9443/v1/ws", reconnects[0].relayUrl)
        assertEquals(1, audits.size)
        assertFalse(audits[0].third.contains(bageToken))
        assertFalse(audits[0].third.contains(cfToken))

        // 手动切档后启动冷却期：10s 内自动故障切换被拦截，不与用户手动选择对抗
        nowMs += 10_000L
        assertFalse(coordinator.onConnectionFailure("err", hasNetwork = true))
        assertEquals(1, store.getActiveProfileIndex())

        // 重复切到当前活跃档位 -> AlreadyActive，不触发多余重连
        val already = coordinator.switchToProfile(1)
        assertTrue(already is RelayProfileSwitchResult.AlreadyActive)
        assertEquals(1, reconnects.size)

        // 手动切换备用档（1 -> 0）
        val swBackup = coordinator.switchToBackupProfile()
        assertTrue(swBackup is RelayProfileSwitchResult.Switched)
        assertEquals(0, store.getActiveProfileIndex())
        assertEquals(0, ExecutorRuntimeState.activeRelayProfileIndex.value)
        assertEquals("Cloudflare", ExecutorRuntimeState.activeRelayProfileName.value)
        assertEquals(2, reconnects.size)
        assertEquals("wss://cf-relay.example.invalid/v1/ws", reconnects[1].relayUrl)

        // 一键停用时允许落盘切换但绝不触发重连
        paused = true
        val swWhilePaused = coordinator.switchToProfile(1)
        assertTrue(swWhilePaused is RelayProfileSwitchResult.Switched)
        assertEquals(1, store.getActiveProfileIndex())
        assertEquals(2, reconnects.size)
    }

    @Test
    fun `manual switchToBackupProfile rejects cleanly on single profile`() {
        val store = EncryptedPairingConfigStore(InMemoryKeyValueStore(), ReversingTestCipher())
        val brainSign = generateP256SpkiBase64()
        store.importPairing(
            PairingConfig(
                relayUrl = "wss://cf-relay.example.invalid/v1/ws",
                deviceToken = cfToken,
                brainSignPubKey = brainSign,
                deviceId = "phone-single-01",
            ),
            profileName = "Cloudflare",
        )
        val reconnects = mutableListOf<PairingConfig>()
        val coordinator = RelayFailoverCoordinator(
            storage = store,
            isPausedProvider = { false },
            isHibernatingProvider = { false },
            onSwitchNotification = {},
            auditLogger = { _, _, _ -> },
            onReconnectWithConfig = { reconnects.add(it) },
        )

        val res = coordinator.switchToBackupProfile()
        assertTrue(res is RelayProfileSwitchResult.Rejected)
        assertEquals(RelaySwitchRejectReason.NO_BACKUP_PROFILE, (res as RelayProfileSwitchResult.Rejected).reason)
        assertTrue(reconnects.isEmpty())
    }

    @Test
    fun `runtime state exposes active index and sanitized profile name without token leakage`() {
        val bundle = RelayProfileBundle(
            brainSignPubKey = generateP256SpkiBase64(),
            deviceId = "phone-01",
            profiles = listOf(
                RelayProfile(
                    name = "Cloudflare\n\r",
                    relayUrl = "wss://cf-relay.example.invalid/v1/ws",
                    deviceToken = cfToken,
                ),
                RelayProfile(
                    name = "BageVM $bageToken",
                    relayUrl = "wss://bage.example.invalid:9443/v1/ws",
                    deviceToken = bageToken,
                ),
            ),
            activeIndex = 1,
        )

        ExecutorRuntimeState.hydrateFromStorage(
            paused = false,
            followSleeping = false,
            lastMuseSeenMs = 0L,
            relayBundle = bundle,
            autoFailoverEnabled = true,
        )
        assertEquals(1, ExecutorRuntimeState.activeRelayProfileIndex.value)
        val exposedName = ExecutorRuntimeState.activeRelayProfileName.value
        assertTrue(exposedName != null && exposedName.contains("BageVM"))
        assertFalse(exposedName!!.contains(bageToken))
        assertEquals("bage.example.invalid:9443", ExecutorRuntimeState.activeRelayProfileHost.value)
        assertEquals(2, ExecutorRuntimeState.relayProfileCount.value)
        assertTrue(ExecutorRuntimeState.autoFailoverEnabled.value)

        // 清空配置时同步重置
        ExecutorRuntimeState.syncRelayProfilesFromBundle(null, autoFailoverEnabled = false)
        assertEquals(0, ExecutorRuntimeState.activeRelayProfileIndex.value)
        assertNull(ExecutorRuntimeState.activeRelayProfileName.value)
        assertNull(ExecutorRuntimeState.activeRelayProfileHost.value)
        assertEquals(0, ExecutorRuntimeState.relayProfileCount.value)
        assertFalse(ExecutorRuntimeState.autoFailoverEnabled.value)
    }
}
