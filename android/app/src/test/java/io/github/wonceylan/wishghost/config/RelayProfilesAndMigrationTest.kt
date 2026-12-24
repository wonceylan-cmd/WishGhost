package io.github.wonceylan.wishghost.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

internal class InMemoryKeyValueStore : KeyValueStore {
    private val map = linkedMapOf<String, Any?>()

    override fun getString(key: String, defaultValue: String?): String? =
        (map[key] as? String) ?: defaultValue

    override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
        (map[key] as? Boolean) ?: defaultValue

    override fun getInt(key: String, defaultValue: Int): Int =
        (map[key] as? Int) ?: defaultValue

    override fun getLong(key: String, defaultValue: Long): Long =
        (map[key] as? Long) ?: defaultValue

    override fun edit(block: KeyValueEditor.() -> Unit) {
        val pending = linkedMapOf<String, Any?>()
        val removals = linkedSetOf<String>()
        val editor = object : KeyValueEditor {
            override fun putString(key: String, value: String?): KeyValueEditor = apply {
                if (value == null) removals.add(key) else pending[key] = value
            }

            override fun putBoolean(key: String, value: Boolean): KeyValueEditor = apply { pending[key] = value }
            override fun putInt(key: String, value: Int): KeyValueEditor = apply { pending[key] = value }
            override fun putLong(key: String, value: Long): KeyValueEditor = apply { pending[key] = value }
            override fun remove(key: String): KeyValueEditor = apply { removals.add(key) }
        }
        editor.block()
        removals.forEach { map.remove(it) }
        map.putAll(pending)
    }

    fun rawContainsKey(key: String): Boolean = map.containsKey(key)
}

internal class ReversingTestCipher : SecretCipher {
    override fun encrypt(plainText: String): String =
        "enc:" + Base64.getEncoder().encodeToString(plainText.toByteArray(Charsets.UTF_8))

    override fun decrypt(cipherText: String): String {
        require(cipherText.startsWith("enc:"))
        return String(Base64.getDecoder().decode(cipherText.removePrefix("enc:")), Charsets.UTF_8)
    }
}

class RelayProfilesAndMigrationTest {

    private fun generateP256SpkiBase64(): String {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return Base64.getEncoder().encodeToString(kpg.generateKeyPair().public.encoded)
    }

    private fun sampleConfig(
        relayUrl: String,
        deviceToken: String,
        brainSignPubKey: String = generateP256SpkiBase64(),
        brainEcdhPubKey: String? = null,
        deviceId: String = "phone-01",
        brainId: String = "brain-main",
    ): PairingConfig = PairingConfig(
        relayUrl = relayUrl,
        deviceToken = deviceToken,
        brainSignPubKey = brainSignPubKey,
        brainEcdhPubKey = brainEcdhPubKey,
        deviceId = deviceId,
        brainId = brainId,
    )

    @Test
    fun `legacy single pairing config auto-migrates to profile 0 without losing pairing`() {
        val kv = InMemoryKeyValueStore()
        val cipher = ReversingTestCipher()
        val signKey = generateP256SpkiBase64()
        val ecdhKey = generateP256SpkiBase64()
        val legacyToken = "cf_secret_token_0123456789abcdef0123456789abcdef"
        val legacyCfg = sampleConfig(
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = legacyToken,
            brainSignPubKey = signKey,
            brainEcdhPubKey = ecdhKey,
            deviceId = "phone-xiaomi-01",
            brainId = "brain-tokyo",
        )

        // 模拟旧版只存在 pairing_config_enc，不存在 v2 配置包
        kv.edit {
            putString(
                EncryptedPairingConfigStore.KEY_ENCRYPTED_PAIRING,
                cipher.encrypt(PairingConfigParser.toJson(legacyCfg)),
            )
        }
        assertFalse(kv.rawContainsKey(EncryptedPairingConfigStore.KEY_ENCRYPTED_RELAY_BUNDLE))

        val store = EncryptedPairingConfigStore(kv, cipher)
        val loaded = store.load()
        assertEquals(legacyCfg, loaded)
        assertTrue(kv.rawContainsKey(EncryptedPairingConfigStore.KEY_ENCRYPTED_RELAY_BUNDLE))
        assertTrue(kv.rawContainsKey(EncryptedPairingConfigStore.KEY_ENCRYPTED_PAIRING))

        val bundle = store.loadBundle()
        assertNotNull(bundle)
        assertEquals(1, bundle!!.profiles.size)
        assertEquals(0, bundle.activeIndex)
        assertEquals("Cloudflare", bundle.profiles[0].name)
        assertEquals(legacyCfg.relayUrl, bundle.profiles[0].relayUrl)
        assertEquals(legacyToken, bundle.profiles[0].deviceToken)
        assertEquals(signKey, bundle.brainSignPubKey)
        assertEquals(ecdhKey, bundle.brainEcdhPubKey)
        assertEquals("phone-xiaomi-01", bundle.deviceId)
        assertEquals("brain-tokyo", bundle.brainId)

        // 重建 store 实例模拟进程重启，迁移后数据持久可读
        val reopened = EncryptedPairingConfigStore(kv, cipher)
        assertEquals(legacyCfg, reopened.load())
        assertEquals(0, reopened.getActiveProfileIndex())
    }

    @Test
    fun `manual switch persists active profile index across restarts and handles single or invalid slots`() {
        val kv = InMemoryKeyValueStore()
        val cipher = ReversingTestCipher()
        val store = EncryptedPairingConfigStore(kv, cipher)

        // 空状态切换拒绝
        val emptyRes = store.switchToBackupProfile()
        assertTrue(emptyRes is RelayProfileSwitchResult.Rejected)
        assertEquals(RelaySwitchRejectReason.NO_PROFILES, (emptyRes as RelayProfileSwitchResult.Rejected).reason)

        val signKey = generateP256SpkiBase64()
        val cfCfg = sampleConfig(
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = "cf_secret_token_0123456789abcdef0123456789abcdef",
            brainSignPubKey = signKey,
        )
        val bageCfg = sampleConfig(
            relayUrl = "wss://bagevm-relay.27789167.xyz:9443/v1/ws",
            deviceToken = "bage_secret_token_fedcba9876543210fedcba9876543210",
            brainSignPubKey = signKey,
        )

        store.importPairing(cfCfg)
        // 仅 1 档时切备用拒绝
        val noBackup = store.switchToBackupProfile()
        assertTrue(noBackup is RelayProfileSwitchResult.Rejected)
        assertEquals(RelaySwitchRejectReason.NO_BACKUP_PROFILE, (noBackup as RelayProfileSwitchResult.Rejected).reason)

        // 越界索引拒绝
        val badIdx = store.switchToProfile(2)
        assertTrue(badIdx is RelayProfileSwitchResult.Rejected)
        assertEquals(RelaySwitchRejectReason.INVALID_INDEX, (badIdx as RelayProfileSwitchResult.Rejected).reason)

        // 导入第 2 档（BageVM），不覆盖 Cloudflare，默认仍保持 profile[0] 活跃
        val importRes = store.importPairing(bageCfg)
        assertEquals(RelayProfileImportAction.ADDED_NEW_SLOT, importRes.action)
        assertEquals(2, importRes.bundle.profiles.size)
        assertEquals(0, store.getActiveProfileIndex())
        assertEquals("Cloudflare", store.getActiveProfile()?.name)
        assertEquals("BageVM", store.listProfiles()[1].name)

        // 切同档返回 AlreadyActive
        val sameRes = store.switchToProfile(0)
        assertTrue(sameRes is RelayProfileSwitchResult.AlreadyActive)

        // 手动一键切换到备用档（0 -> 1）
        val switchedToBackup = store.switchToBackupProfile()
        assertTrue(switchedToBackup is RelayProfileSwitchResult.Switched)
        val s1 = switchedToBackup as RelayProfileSwitchResult.Switched
        assertEquals(0, s1.fromIndex)
        assertEquals(1, s1.toIndex)
        assertEquals("BageVM", s1.toProfile.name)
        assertEquals(bageCfg, store.load())

        // 模拟应用重启：activeIndex=1 仍持久化生效
        val restarted = EncryptedPairingConfigStore(kv, cipher)
        assertEquals(1, restarted.getActiveProfileIndex())
        assertEquals(bageCfg, restarted.load())

        // 再次一键切回（1 -> 0）
        val switchedBack = restarted.switchToBackupProfile()
        assertTrue(switchedBack is RelayProfileSwitchResult.Switched)
        assertEquals(0, restarted.getActiveProfileIndex())
        assertEquals(cfCfg, restarted.load())
    }

    @Test
    fun `token rotation via save updates active profile token without losing backup profile`() {
        val kv = InMemoryKeyValueStore()
        val cipher = ReversingTestCipher()
        val store = EncryptedPairingConfigStore(kv, cipher)
        val signKey = generateP256SpkiBase64()

        val cfCfg = sampleConfig(
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = "cf_old_token_0123456789abcdef0123456789abcdef",
            brainSignPubKey = signKey,
        )
        val bageCfg = sampleConfig(
            relayUrl = "wss://bagevm.27789167.xyz:9443/v1/ws",
            deviceToken = "bage_token_fedcba9876543210fedcba9876543210",
            brainSignPubKey = signKey,
        )
        store.importPairing(cfCfg)
        store.importPairing(bageCfg)

        // 模拟 token.rotate：load -> copy(deviceToken = newToken) -> save
        val rotated = store.load()!!.copy(deviceToken = "cf_new_token_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        store.save(rotated)

        val bundle = store.loadBundle()!!
        assertEquals(2, bundle.profiles.size)
        assertEquals(0, bundle.activeIndex)
        assertEquals("cf_new_token_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", bundle.profiles[0].deviceToken)
        assertEquals(bageCfg.deviceToken, bundle.profiles[1].deviceToken)
    }

    @Test
    fun `rename remove clear and auto failover flag persistence work safely`() {
        val kv = InMemoryKeyValueStore()
        val cipher = ReversingTestCipher()
        val store = EncryptedPairingConfigStore(kv, cipher)
        val signKey = generateP256SpkiBase64()

        // 自动切换开关默认关闭（零开销）
        assertFalse(store.isAutoFailoverEnabled())
        store.setAutoFailoverEnabled(true)
        assertTrue(store.isAutoFailoverEnabled())
        assertTrue(EncryptedPairingConfigStore(kv, cipher).isAutoFailoverEnabled())

        store.importPairing(
            sampleConfig(
                relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
                deviceToken = "cf_token_0123456789abcdef0123456789",
                brainSignPubKey = signKey,
            ),
        )
        store.importPairing(
            sampleConfig(
                relayUrl = "wss://relay2.27789167.xyz:9443/v1/ws",
                deviceToken = "b2_token_0123456789abcdef0123456789",
                brainSignPubKey = signKey,
            ),
            profileName = "日本BageVM",
        )
        store.switchToProfile(1)

        val renamed = store.renameProfile(0, "主力CF")
        assertNotNull(renamed)
        assertEquals("主力CF", renamed!!.profiles[0].name)

        // 移除档 0 后，原档 1 变为新档 0 且 activeIndex 收敛为 0
        val afterRemove = store.removeProfile(0)
        assertNotNull(afterRemove)
        assertEquals(1, afterRemove!!.profiles.size)
        assertEquals(0, afterRemove.activeIndex)
        assertEquals("日本BageVM", afterRemove.profiles[0].name)

        // clear 同时清理 v2 与 legacy key
        store.clear()
        assertNull(store.loadBundle())
        assertNull(store.load())
        assertFalse(kv.rawContainsKey(EncryptedPairingConfigStore.KEY_ENCRYPTED_RELAY_BUNDLE))
        assertFalse(kv.rawContainsKey(EncryptedPairingConfigStore.KEY_ENCRYPTED_PAIRING))
    }

    @Test
    fun `device tokens never appear in toString or safe display summaries`() {
        val signKey = generateP256SpkiBase64()
        val tokenA = "TOP_SECRET_TOKEN_ALPHA_0123456789abcdef"
        val tokenB = "TOP_SECRET_TOKEN_BETA_fedcba9876543210"
        val p1 = RelayProfile("Cloudflare", "wss://cf-relay.27789167.xyz/v1/ws", tokenA)
        val p2 = RelayProfile("BageVM", "wss://bage.27789167.xyz:9443/v1/ws", tokenB)
        val bundle = RelayProfileBundle(
            brainSignPubKey = signKey,
            deviceId = "phone-01",
            profiles = listOf(p1, p2),
            activeIndex = 0,
        )
        val switched = RelayProfileSwitchResult.Switched(0, 1, p1, p2, bundle.switchTo(1))
        val imported = RelayProfileImportResult(bundle, RelayProfileImportAction.ADDED_NEW_SLOT, 1, 0)

        val allStrings = listOf(
            p1.toString(),
            p1.safeDisplaySummary(),
            p2.toString(),
            p2.safeDisplaySummary(),
            bundle.toString(),
            bundle.safeDisplaySummary(),
            switched.toString(),
            imported.toString(),
        )
        for (text in allStrings) {
            assertFalse("Token A leaked in: $text", text.contains(tokenA))
            assertFalse("Token B leaked in: $text", text.contains(tokenB))
        }
    }
}
