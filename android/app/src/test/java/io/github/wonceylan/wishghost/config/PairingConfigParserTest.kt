package io.github.wonceylan.wishghost.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class PairingConfigParserTest {

    private fun generateTestP256SpkiBase64(): String {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return Base64.getEncoder().encodeToString(kpg.generateKeyPair().public.encoded)
    }

    @Test
    fun `parses valid pairing JSON and falls back ecdh key to sign key`() {
        val pubKey = generateTestP256SpkiBase64()
        val raw = """
            {
              "relay_url": "wss://relay.example.invalid/v1/ws",
              "device_token": "test_placeholder_token_123456",
              "brain_sign_pubkey": "$pubKey",
              "device_id": "phone-01"
            }
        """.trimIndent()

        val result = PairingConfigParser.parseAndValidate(raw)
        assertTrue(result is PairingParseResult.Valid)
        val cfg = (result as PairingParseResult.Valid).config
        assertEquals("phone-01", cfg.deviceId)
        assertEquals(PairingConfig.DEFAULT_BRAIN_ID, cfg.brainId)
        assertEquals(pubKey, cfg.effectiveBrainEcdhPubKey())
    }

    @Test
    fun `rejects cleartext ws url and malformed public key`() {
        val raw = """
            {
              "relay_url": "ws://relay.example.invalid/v1/ws",
              "device_token": "short",
              "brain_sign_pubkey": "bm90LWEtcDI1Ni1rZXk=",
              "device_id": "bad id with spaces"
            }
        """.trimIndent()

        val result = PairingConfigParser.parseAndValidate(raw)
        assertTrue(result is PairingParseResult.Invalid)
        val errors = (result as PairingParseResult.Invalid).errors
        assertTrue(errors.size >= 4)
    }

    @Test
    fun `accepts sender_id alias for brain_id and rejects malformed tls_ca_pem`() {
        val pubKey = generateTestP256SpkiBase64()
        val withSenderId = """
            {
              "relay_url": "wss://relay.example.invalid:8443/v1/ws",
              "device_token": "test_placeholder_token_123456",
              "brain_sign_pubkey": "$pubKey",
              "device_id": "phone-01",
              "sender_id": "brain-tokyo-01"
            }
        """.trimIndent()

        val valid = PairingConfigParser.parseAndValidate(withSenderId)
        assertTrue(valid is PairingParseResult.Valid)
        assertEquals("brain-tokyo-01", (valid as PairingParseResult.Valid).config.brainId)

        val badCa = """
            {
              "relay_url": "wss://relay.example.invalid:8443/v1/ws",
              "device_token": "test_placeholder_token_123456",
              "brain_sign_pubkey": "$pubKey",
              "device_id": "phone-01",
              "tls_ca_pem": "not-a-valid-pem"
            }
        """.trimIndent()
        val invalid = PairingConfigParser.parseAndValidate(badCa)
        assertTrue(invalid is PairingParseResult.Invalid)
    }
}
