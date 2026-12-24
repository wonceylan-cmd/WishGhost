package io.github.wonceylan.wishghost.ui

import io.github.wonceylan.wishghost.config.RelayProfile
import io.github.wonceylan.wishghost.config.RelayProfileBundle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class RelayProfileCardUiSpecTest {

    private val cfToken = "cf_ui_secret_token_11112222333344445555"
    private val bageToken = "bage_ui_secret_token_66667777888899990000"

    private fun generateP256SpkiBase64(): String {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return Base64.getEncoder().encodeToString(kpg.generateKeyPair().public.encoded)
    }

    @Test
    fun `count badge and single-profile backup hint follow profile count accurately`() {
        assertEquals("未配对", RelayProfileCardUiSpec.countBadgeText(0))
        assertEquals("单中继 1/2", RelayProfileCardUiSpec.countBadgeText(1))
        assertEquals("双中继 2/2", RelayProfileCardUiSpec.countBadgeText(2))

        assertFalse(RelayProfileCardUiSpec.shouldShowAddBackupHint(0))
        assertTrue(RelayProfileCardUiSpec.shouldShowAddBackupHint(1))
        assertFalse(RelayProfileCardUiSpec.shouldShowAddBackupHint(2))
    }

    @Test
    fun `slot subtitle and overview summary never leak device tokens`() {
        val cf = RelayProfile(
            name = "Cloudflare",
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = cfToken,
            tlsCaPem = null,
        )
        val bage = RelayProfile(
            name = "BageVM",
            relayUrl = "wss://bage.27789167.xyz:9443/v1/ws",
            deviceToken = bageToken,
            tlsCaPem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
        )

        val cfSub = RelayProfileCardUiSpec.formatSlotSubtitle(cf)
        assertEquals("cf-relay.27789167.xyz · 系统TLS", cfSub)
        assertFalse(cfSub.contains(cfToken))

        val bageSub = RelayProfileCardUiSpec.formatSlotSubtitle(bage)
        assertEquals("bage.27789167.xyz:9443 · 自签CA钉扎", bageSub)
        assertFalse(bageSub.contains(bageToken))

        val dualBundle = RelayProfileBundle(
            brainSignPubKey = generateP256SpkiBase64(),
            deviceId = "phone-01",
            profiles = listOf(cf, bage),
            activeIndex = 0,
        )
        val overviewDual = RelayProfileCardUiSpec.formatOverviewPairingSummary(dualBundle)
        assertTrue(overviewDual.contains("Cloudflare"))
        assertTrue(overviewDual.contains("BageVM"))
        assertFalse(overviewDual.contains(cfToken))
        assertFalse(overviewDual.contains(bageToken))

        val singleBundle = RelayProfileBundle(
            brainSignPubKey = generateP256SpkiBase64(),
            deviceId = "phone-01",
            profiles = listOf(cf),
            activeIndex = 0,
        )
        val overviewSingle = RelayProfileCardUiSpec.formatOverviewPairingSummary(singleBundle)
        assertTrue(overviewSingle.contains("Cloudflare"))
        assertTrue(overviewSingle.contains("备用：未配置"))
        assertFalse(overviewSingle.contains(cfToken))

        val overviewEmpty = RelayProfileCardUiSpec.formatOverviewPairingSummary(null)
        assertTrue(overviewEmpty.contains("尚未导入"))
    }

    @Test
    fun `auto failover subtitle clearly describes default off zero overhead and enabled states`() {
        val offCopy = RelayProfileCardUiSpec.formatAutoFailoverSubtitle(enabled = false, profileCount = 2)
        assertTrue(offCopy.contains("默认关闭"))
        assertTrue(offCopy.contains("零开销"))
        assertTrue(offCopy.contains("3 次"))
        assertTrue(offCopy.contains("45s"))

        val onDualCopy = RelayProfileCardUiSpec.formatAutoFailoverSubtitle(enabled = true, profileCount = 2)
        assertTrue(onDualCopy.contains("已开启"))
        assertTrue(onDualCopy.contains("本地通知"))

        val onSingleCopy = RelayProfileCardUiSpec.formatAutoFailoverSubtitle(enabled = true, profileCount = 1)
        assertTrue(onSingleCopy.contains("已开启"))
        assertTrue(onSingleCopy.contains("添加备用中继"))
    }

    @Test
    fun `add backup relay button opens phone QR offer step before scanner`() {
        assertEquals(AddBackupStartTarget.PHONE_QR_OFFER, RelayProfileCardUiSpec.ADD_BACKUP_START_TARGET)
        assertTrue(RelayProfileCardUiSpec.ADD_BACKUP_DESC.contains("展示本机二维码"))
    }
}
