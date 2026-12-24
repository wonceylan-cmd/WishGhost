package io.github.wonceylan.wishghost.pairing

import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.config.InMemoryKeyValueStore
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.PairingConfigParser
import io.github.wonceylan.wishghost.config.RelayProfileImportAction
import io.github.wonceylan.wishghost.config.ReversingTestCipher
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 扫码配对导入双中继合并测试：
 * - 新中继作为新档加入，不覆盖原档；
 * - 同 relay_url（含端口/尾斜杠等价形式）就地替换对应档，不覆盖另一档；
 * - 已满 2 档且导入第 3 个中继时，保护当前活跃档、仅替换非活跃档；
 * - 更换不同大脑身份时整体重置为新单档，避免凭据错配。
 */
class PairingQrDualRelayImportTest {

    private fun runQrCommit(
        phoneKeys: SoftwarePhoneKeyProvider,
        brainKeys: SoftwarePhoneKeyProvider,
        configStore: EncryptedPairingConfigStore,
        sessionStore: InMemoryPairingSessionStore,
        config: PairingConfig,
        nowSec: Long,
        confirmFingerprint: Boolean = true,
    ): ReturnPairingCommitResult {
        val nonce = sessionStore.getOrCreateActiveSessionNonce()
        val offer = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneKeys.getSignPublicKeySpkiBase64(),
            phoneEcdhPubKeySpkiB64 = phoneKeys.getEcdhPublicKeySpkiBase64(),
            sessionNonce = nonce,
            issuedAtSec = nowSec,
            deviceHint = "DualRelayTest",
        )
        val qrText = PairingQrProtocol.sealReturnOfferForTest(
            phoneOffer = offer,
            config = config,
            brainSignPrivateKey = brainKeys.signKeyPair.private,
            issuedAtSec = nowSec,
            ttlSeconds = 300L,
        )
        val verified = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = qrText,
            expectedSessionNonce = nonce,
            phoneKeys = phoneKeys,
            usedOfferChecker = { sessionStore.isOfferDigestUsed(it) },
            nowSec = nowSec + 5L,
        )
        assertTrue("Expected VerifiedPendingConfirmation, got $verified", verified is ReturnQrVerifyResult.VerifiedPendingConfirmation)
        val pending = (verified as ReturnQrVerifyResult.VerifiedPendingConfirmation).pending
        return PairingQrProtocol.commitVerifiedReturnPairing(
            pending = pending,
            confirmedBrainFingerprint = if (confirmFingerprint) pending.brainSignFingerprint else "000000000000",
            configStore = configStore,
            sessionStore = sessionStore,
            nowSec = nowSec + 6L,
        )
    }

    @Test
    fun `qr scan appends backup relay without overwriting migrated primary and replaces matching relay url in place`() {
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainKeys = SoftwarePhoneKeyProvider()
        val kv = InMemoryKeyValueStore()
        val cipher = ReversingTestCipher()
        val sessionStore = InMemoryPairingSessionStore()

        val cfInitial = PairingConfig(
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = "cf_token_initial_0123456789abcdef0123456789",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-xiaomi-01",
            brainId = "brain-main",
        )
        // 模拟旧版单配置落盘
        kv.edit {
            putString(
                EncryptedPairingConfigStore.KEY_ENCRYPTED_PAIRING,
                cipher.encrypt(PairingConfigParser.toJson(cfInitial)),
            )
        }
        val configStore = EncryptedPairingConfigStore(kv, cipher)

        // 1. 扫码导入 BageVM 备用中继 -> 自动迁移 Cloudflare 为 profile[0]，BageVM 加入 profile[1]
        val bageV1 = cfInitial.copy(
            relayUrl = "wss://bagevm.27789167.xyz:9443/v1/ws",
            deviceToken = "bage_token_v1_fedcba9876543210fedcba987654",
        )
        val res1 = runQrCommit(phoneKeys, brainKeys, configStore, sessionStore, bageV1, nowSec = 1_766_600_000L)
        assertTrue(res1 is ReturnPairingCommitResult.Committed)
        val c1 = res1 as ReturnPairingCommitResult.Committed
        assertEquals(RelayProfileImportAction.ADDED_NEW_SLOT, c1.importResult?.action)
        assertEquals(1, c1.importResult?.affectedIndex)
        assertEquals(0, c1.importResult?.activeIndex)

        val bundle1 = configStore.loadBundle()!!
        assertEquals(2, bundle1.profiles.size)
        assertEquals("Cloudflare", bundle1.profiles[0].name)
        assertEquals(cfInitial.deviceToken, bundle1.profiles[0].deviceToken)
        assertEquals("BageVM", bundle1.profiles[1].name)
        assertEquals(bageV1.deviceToken, bundle1.profiles[1].deviceToken)
        // 主用档未被覆盖
        assertEquals(cfInitial, configStore.load())

        // 2. 再次扫码导入同 relay_url 的 BageVM（带尾部斜杠与大写域名，新令牌）-> 仅替换 profile[1]，不覆盖 profile[0]
        val bageV2 = cfInitial.copy(
            relayUrl = "wss://BAGEVM.27789167.xyz:9443/v1/ws/",
            deviceToken = "bage_token_v2_9999888877776666555544443333",
        )
        val res2 = runQrCommit(phoneKeys, brainKeys, configStore, sessionStore, bageV2, nowSec = 1_766_600_100L)
        assertTrue(res2 is ReturnPairingCommitResult.Committed)
        val c2 = res2 as ReturnPairingCommitResult.Committed
        assertEquals(RelayProfileImportAction.UPDATED_EXISTING_SLOT, c2.importResult?.action)
        assertEquals(1, c2.importResult?.affectedIndex)

        val bundle2 = configStore.loadBundle()!!
        assertEquals(2, bundle2.profiles.size)
        assertEquals(cfInitial.deviceToken, bundle2.profiles[0].deviceToken)
        assertEquals(bageV2.deviceToken, bundle2.profiles[1].deviceToken)
        assertEquals("BageVM", bundle2.profiles[1].name)

        // 3. 扫码导入同 relay_url 的 Cloudflare（省略默认 443 端口等价）-> 仅替换 profile[0]，不覆盖 BageVM
        val cfV2 = cfInitial.copy(
            relayUrl = "wss://cf-relay.27789167.xyz:443/v1/ws",
            deviceToken = "cf_token_v2_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        val res3 = runQrCommit(phoneKeys, brainKeys, configStore, sessionStore, cfV2, nowSec = 1_766_600_200L)
        assertTrue(res3 is ReturnPairingCommitResult.Committed)
        val c3 = res3 as ReturnPairingCommitResult.Committed
        assertEquals(RelayProfileImportAction.UPDATED_EXISTING_SLOT, c3.importResult?.action)
        assertEquals(0, c3.importResult?.affectedIndex)

        val bundle3 = configStore.loadBundle()!!
        assertEquals(2, bundle3.profiles.size)
        assertEquals(cfV2.deviceToken, bundle3.profiles[0].deviceToken)
        assertEquals(bageV2.deviceToken, bundle3.profiles[1].deviceToken)
    }

    @Test
    fun `third relay replaces inactive slot preserving active slot and new brain replaces identity`() {
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainKeys = SoftwarePhoneKeyProvider()
        val kv = InMemoryKeyValueStore()
        val cipher = ReversingTestCipher()
        val sessionStore = InMemoryPairingSessionStore()
        val configStore = EncryptedPairingConfigStore(kv, cipher)

        val cf = PairingConfig(
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = "cf_token_0123456789abcdef0123456789",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )
        val bage = cf.copy(
            relayUrl = "wss://bage.27789167.xyz:9443/v1/ws",
            deviceToken = "bage_token_0123456789abcdef01234567",
        )
        runQrCommit(phoneKeys, brainKeys, configStore, sessionStore, cf, nowSec = 1_766_700_000L)
        runQrCommit(phoneKeys, brainKeys, configStore, sessionStore, bage, nowSec = 1_766_700_050L)

        // 手动切到 BageVM（active=1）
        configStore.switchToProfile(1)
        assertEquals(1, configStore.getActiveProfileIndex())

        // 导入第 3 个同大脑中继 -> 保护当前活跃的 BageVM(slot 1)，替换非活跃的 slot 0
        val third = cf.copy(
            relayUrl = "wss://tokyo-backup.27789167.xyz/v1/ws",
            deviceToken = "third_token_0123456789abcdef0123456",
        )
        val resThird = runQrCommit(phoneKeys, brainKeys, configStore, sessionStore, third, nowSec = 1_766_700_100L)
        val cThird = resThird as ReturnPairingCommitResult.Committed
        assertEquals(RelayProfileImportAction.REPLACED_INACTIVE_SLOT, cThird.importResult?.action)
        assertEquals(0, cThird.importResult?.affectedIndex)
        assertEquals(1, cThird.importResult?.activeIndex)

        val bundleAfterThird = configStore.loadBundle()!!
        assertEquals(third.relayUrl, bundleAfterThird.profiles[0].relayUrl)
        assertEquals(bage.relayUrl, bundleAfterThird.profiles[1].relayUrl)
        assertEquals(bage.relayUrl, configStore.load()?.relayUrl)

        // 指纹未确认时拒绝导入，现有双档纹丝不动
        val unconfirmed = runQrCommit(
            phoneKeys, brainKeys, configStore, sessionStore, cf, nowSec = 1_766_700_150L, confirmFingerprint = false,
        )
        assertTrue(unconfirmed is ReturnPairingCommitResult.Rejected)
        assertEquals(PairingFailureCategory.FINGERPRINT_UNCONFIRMED, (unconfirmed as ReturnPairingCommitResult.Rejected).category)
        assertEquals(bundleAfterThird, configStore.loadBundle())

        // 更换另一台大脑（新公钥）扫码导入 -> 整体替换为新身份单档，不混用旧大脑备用档
        val newBrainKeys = SoftwarePhoneKeyProvider()
        val newBrainCfg = PairingConfig(
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = "new_brain_token_0123456789abcdef0123",
            brainSignPubKey = newBrainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = newBrainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-new",
        )
        val resNewBrain = runQrCommit(phoneKeys, newBrainKeys, configStore, sessionStore, newBrainCfg, nowSec = 1_766_700_200L)
        val cNewBrain = resNewBrain as ReturnPairingCommitResult.Committed
        assertEquals(RelayProfileImportAction.REPLACED_IDENTITY, cNewBrain.importResult?.action)
        assertEquals(1, configStore.listProfiles().size)
        assertEquals("brain-new", configStore.load()?.brainId)
    }
}
