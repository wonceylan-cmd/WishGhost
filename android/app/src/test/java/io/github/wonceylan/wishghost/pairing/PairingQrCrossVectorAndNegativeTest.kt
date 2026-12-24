package io.github.wonceylan.wishghost.pairing

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.PairingConfigStorage
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.HkdfSha256
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.normalizeP256SharedSecret
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 跨端向量互验（Android <-> Python brain-client）与负向安全单测（过期、防重放、会话绑定、指纹确认闸门、非配对码、密文/签名篡改）。
 */
class PairingQrCrossVectorAndNegativeTest {

    private class FixedPhoneKeyProvider(
        private val signPrivateKey: PrivateKey,
        private val signSpkiB64: String,
        private val ecdhPrivateKey: PrivateKey,
        private val ecdhSpkiB64: String,
    ) : PhoneKeyProvider {
        override fun getSignPublicKeySpkiBase64(): String = signSpkiB64
        override fun getEcdhPublicKeySpkiBase64(): String = ecdhSpkiB64

        override fun signEcdsaSha256Der(data: ByteArray): ByteArray {
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initSign(signPrivateKey)
            sig.update(data)
            return sig.sign()
        }

        override fun agreeEcdhSharedSecret(ephemeralPublicKey: PublicKey): ByteArray {
            val ka = KeyAgreement.getInstance("ECDH")
            ka.init(ecdhPrivateKey)
            ka.doPhase(ephemeralPublicKey, true)
            return normalizeP256SharedSecret(ka.generateSecret())
        }

        override fun keyStorageSummary(): String = "FixedTestKeyProvider"
    }

    private class InMemoryPairingConfigStore(
        initial: PairingConfig? = null,
    ) : PairingConfigStorage {
        private var current: PairingConfig? = initial
        private var paused: Boolean = false
        var saveCount: Int = 0
            private set

        override fun save(config: PairingConfig) {
            current = config
            saveCount++
        }

        override fun load(): PairingConfig? = current

        override fun clear() {
            current = null
        }

        override fun isPaused(): Boolean = paused

        override fun setPaused(paused: Boolean) {
            this.paused = paused
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        check(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun loadPkcs8EcPrivateKey(b64: String): PrivateKey {
        val der = Base64.getDecoder().decode(b64)
        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der))
    }

    private fun loadCrossVectors(): JsonObject {
        val stream = javaClass.classLoader!!.getResourceAsStream("qr_pairing_cross_vectors.json")
            ?: error("Missing test resource qr_pairing_cross_vectors.json")
        val raw = stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        return Json.parseToJsonElement(raw).jsonObject
    }

    private fun tamperReturnPacket(qrText: String, indexFromStartOrEnd: Int, xorMask: Int = 0x01): String {
        val raw = Base45Codec.decode(qrText.removePrefix(PairingQrProtocol.RETURN_QR_PREFIX))
        val idx = if (indexFromStartOrEnd >= 0) indexFromStartOrEnd else raw.size + indexFromStartOrEnd
        raw[idx] = (raw[idx].toInt() xor xorMask).toByte()
        return PairingQrProtocol.RETURN_QR_PREFIX + Base45Codec.encode(raw)
    }

    // ==================== 跨端向量互验 (Python <-> Android) ====================

    @Test
    fun `cross-platform vectors from python brain-client encode identically and decrypt cleanly on android`() {
        val root = loadCrossVectors()
        val keys = root["keys"]!!.jsonObject
        val phoneSignPriv = loadPkcs8EcPrivateKey(keys["phone_sign_pkcs8_b64"]!!.jsonPrimitive.content)
        val phoneEcdhPriv = loadPkcs8EcPrivateKey(keys["phone_ecdh_pkcs8_b64"]!!.jsonPrimitive.content)
        val phoneSignSpki = keys["phone_sign_spki_b64"]!!.jsonPrimitive.content
        val phoneEcdhSpki = keys["phone_ecdh_spki_b64"]!!.jsonPrimitive.content
        val brainSignSpki = keys["brain_sign_spki_b64"]!!.jsonPrimitive.content
        val brainEcdhSpki = keys["brain_ecdh_spki_b64"]!!.jsonPrimitive.content
        val testCaPem = keys["test_ca_pem"]!!.jsonPrimitive.content.trim()

        // 1. WG1P dual-key: Android encode matches Python qr_text byte-for-byte & decodes cleanly
        val wg1pDual = root["wg1p_dual"]!!.jsonObject
        val nonce1 = hexToBytes(wg1pDual["session_nonce_hex"]!!.jsonPrimitive.content)
        val androidDual = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneSignSpki,
            phoneEcdhPubKeySpkiB64 = phoneEcdhSpki,
            sessionNonce = nonce1,
            issuedAtSec = wg1pDual["issued_at"]!!.jsonPrimitive.long,
            deviceHint = wg1pDual["device_hint"]!!.jsonPrimitive.content,
        )
        assertEquals(wg1pDual["qr_text"]!!.jsonPrimitive.content, androidDual.qrText)
        assertEquals(wg1pDual["binary_bytes"]!!.jsonPrimitive.int, androidDual.binaryBytes)
        assertEquals(wg1pDual["phone_sign_fingerprint"]!!.jsonPrimitive.content, androidDual.phoneSignFingerprint)
        assertEquals(wg1pDual["phone_ecdh_fingerprint"]!!.jsonPrimitive.content, androidDual.phoneEcdhFingerprint)

        val decodedDual = PairingQrProtocol.decodePhoneOffer(wg1pDual["qr_text"]!!.jsonPrimitive.content)
        assertArrayEquals(nonce1, decodedDual.sessionNonce)
        assertEquals(phoneSignSpki, decodedDual.phoneSignPubKeySpkiB64)
        assertEquals(phoneEcdhSpki, decodedDual.phoneEcdhPubKeySpkiB64)

        // 2. WG1P single-key: Android encode matches Python qr_text byte-for-byte
        val wg1pSingle = root["wg1p_single"]!!.jsonObject
        val nonce2 = hexToBytes(wg1pSingle["session_nonce_hex"]!!.jsonPrimitive.content)
        val androidSingle = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneSignSpki,
            phoneEcdhPubKeySpkiB64 = phoneSignSpki,
            sessionNonce = nonce2,
            issuedAtSec = wg1pSingle["issued_at"]!!.jsonPrimitive.long,
            deviceHint = wg1pSingle["device_hint"]!!.jsonPrimitive.content,
        )
        assertEquals(wg1pSingle["qr_text"]!!.jsonPrimitive.content, androidSingle.qrText)
        assertEquals(wg1pSingle["binary_bytes"]!!.jsonPrimitive.int, androidSingle.binaryBytes)

        // 3. WG1R #1 (Python-issued, cf-relay, dual-key, uncompressed) -> Android decrypts & verifies
        val r1 = root["wg1r_cf_relay_dual"]!!.jsonObject
        val dualPhoneProvider = FixedPhoneKeyProvider(phoneSignPriv, phoneSignSpki, phoneEcdhPriv, phoneEcdhSpki)
        val res1 = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = r1["qr_text"]!!.jsonPrimitive.content,
            expectedSessionNonce = nonce1,
            phoneKeys = dualPhoneProvider,
            usedOfferChecker = { false },
            nowSec = r1["issued_at"]!!.jsonPrimitive.long + 30L,
        )
        assertTrue("Expected VerifiedPendingConfirmation for Python WG1R #1, got $res1", res1 is ReturnQrVerifyResult.VerifiedPendingConfirmation)
        val p1 = (res1 as ReturnQrVerifyResult.VerifiedPendingConfirmation).pending
        assertEquals(r1["relay_url"]!!.jsonPrimitive.content, p1.config.relayUrl)
        assertEquals(r1["device_id"]!!.jsonPrimitive.content, p1.config.deviceId)
        assertEquals(r1["brain_id"]!!.jsonPrimitive.content, p1.config.brainId)
        assertEquals(r1["device_token"]!!.jsonPrimitive.content, p1.config.deviceToken)
        assertEquals(brainSignSpki, p1.config.brainSignPubKey)
        assertEquals(brainEcdhSpki, p1.config.brainEcdhPubKey)
        assertNull(p1.config.tlsCaPem)
        assertEquals(r1["offer_digest_hex"]!!.jsonPrimitive.content, p1.offerDigestHex)
        assertEquals(r1["brain_sign_fingerprint"]!!.jsonPrimitive.content, p1.brainSignFingerprint)
        assertEquals(r1["brain_ecdh_fingerprint"]!!.jsonPrimitive.content, p1.brainEcdhFingerprint)
        assertEquals(r1["compressed"]!!.jsonPrimitive.boolean, p1.compressed)

        // 4. WG1R #2 (Python-issued, port-relay, single-key + CA + zlib) -> Android decrypts & verifies
        val r2 = root["wg1r_port_relay_single_ca_zlib"]!!.jsonObject
        val singlePhoneProvider = FixedPhoneKeyProvider(phoneSignPriv, phoneSignSpki, phoneSignPriv, phoneSignSpki)
        val res2 = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = r2["qr_text"]!!.jsonPrimitive.content,
            expectedSessionNonce = nonce2,
            phoneKeys = singlePhoneProvider,
            usedOfferChecker = { false },
            nowSec = r2["issued_at"]!!.jsonPrimitive.long + 30L,
        )
        assertTrue("Expected VerifiedPendingConfirmation for Python WG1R #2, got $res2", res2 is ReturnQrVerifyResult.VerifiedPendingConfirmation)
        val p2 = (res2 as ReturnQrVerifyResult.VerifiedPendingConfirmation).pending
        assertEquals(r2["relay_url"]!!.jsonPrimitive.content, p2.config.relayUrl)
        assertEquals(r2["device_id"]!!.jsonPrimitive.content, p2.config.deviceId)
        assertEquals(r2["brain_id"]!!.jsonPrimitive.content, p2.config.brainId)
        assertEquals(r2["device_token"]!!.jsonPrimitive.content, p2.config.deviceToken)
        assertEquals(brainSignSpki, p2.config.brainSignPubKey)
        assertNull(p2.config.brainEcdhPubKey)
        assertEquals(testCaPem, p2.config.tlsCaPem?.trim())
        assertTrue(p2.compressed)
    }

    // ==================== 负向四测 + 非配对码 + 密文篡改 ====================

    private data class NegativeFixture(
        val phoneKeys: SoftwarePhoneKeyProvider,
        val brainKeys: SoftwarePhoneKeyProvider,
        val sessionStore: InMemoryPairingSessionStore,
        val configStore: InMemoryPairingConfigStore,
        val nonce: ByteArray,
        val offer: PhoneQrOffer,
        val returnQr: String,
        val issuedAt: Long,
        val expiresAt: Long,
        val expectedConfig: PairingConfig,
    )

    private fun buildFixture(): NegativeFixture {
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainKeys = SoftwarePhoneKeyProvider()
        val sessionStore = InMemoryPairingSessionStore()
        val configStore = InMemoryPairingConfigStore()
        val nonce = sessionStore.getOrCreateActiveSessionNonce()
        val issuedAt = 1_766_502_000L
        val ttl = 300L
        val offer = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneKeys.getSignPublicKeySpkiBase64(),
            phoneEcdhPubKeySpkiB64 = phoneKeys.getEcdhPublicKeySpkiBase64(),
            sessionNonce = nonce,
            issuedAtSec = issuedAt,
            deviceHint = "NegTestPhone",
        )
        val cfg = PairingConfig(
            relayUrl = "wss://cf-relay.27789167.xyz/v1/ws",
            deviceToken = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-neg-01",
            brainId = "brain-main",
        )
        val returnQr = PairingQrProtocol.sealReturnOfferForTest(
            phoneOffer = offer,
            config = cfg,
            brainSignPrivateKey = brainKeys.signKeyPair.private,
            issuedAtSec = issuedAt,
            ttlSeconds = ttl,
            forceCompression = false,
        )
        return NegativeFixture(
            phoneKeys = phoneKeys,
            brainKeys = brainKeys,
            sessionStore = sessionStore,
            configStore = configStore,
            nonce = nonce,
            offer = offer,
            returnQr = returnQr,
            issuedAt = issuedAt,
            expiresAt = issuedAt + ttl,
            expectedConfig = cfg,
        )
    }

    @Test
    fun `negative 1 - expired return QR and invalid time window are rejected`() {
        val fx = buildFixture()

        // Within 15s skew past expiry -> accepted
        val skewOk = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { fx.sessionStore.isOfferDigestUsed(it) },
            nowSec = fx.expiresAt + PairingQrProtocol.MAX_CLOCK_SKEW_PAST_SECONDS,
        )
        assertTrue(skewOk is ReturnQrVerifyResult.VerifiedPendingConfirmation)

        // Past expiry + 16s -> RETURN_QR_EXPIRED
        val expired = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { fx.sessionStore.isOfferDigestUsed(it) },
            nowSec = fx.expiresAt + PairingQrProtocol.MAX_CLOCK_SKEW_PAST_SECONDS + 1L,
        )
        assertTrue(expired is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.RETURN_QR_EXPIRED, (expired as ReturnQrVerifyResult.Rejected).category)

        // Issued too far in the future (> 30s) -> RETURN_QR_EXPIRED
        val future = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { fx.sessionStore.isOfferDigestUsed(it) },
            nowSec = fx.issuedAt - PairingQrProtocol.MAX_CLOCK_SKEW_FUTURE_SECONDS - 1L,
        )
        assertTrue(future is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.RETURN_QR_EXPIRED, (future as ReturnQrVerifyResult.Rejected).category)

        // Expired between scan and user confirmation -> commit rejected, config NOT saved
        val pending = (skewOk as ReturnQrVerifyResult.VerifiedPendingConfirmation).pending
        val lateCommit = PairingQrProtocol.commitVerifiedReturnPairing(
            pending = pending,
            confirmedBrainFingerprint = pending.brainSignFingerprint,
            configStore = fx.configStore,
            sessionStore = fx.sessionStore,
            nowSec = fx.expiresAt + PairingQrProtocol.MAX_CLOCK_SKEW_PAST_SECONDS + 1L,
        )
        assertTrue(lateCommit is ReturnPairingCommitResult.Rejected)
        assertEquals(PairingFailureCategory.RETURN_QR_EXPIRED, (lateCommit as ReturnPairingCommitResult.Rejected).category)
        assertNull(fx.configStore.load())
        assertEquals(0, fx.configStore.saveCount)
    }

    @Test
    fun `negative 2 - used return QR cannot be replayed`() {
        val fx = buildFixture()

        val first = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { fx.sessionStore.isOfferDigestUsed(it) },
            nowSec = fx.issuedAt + 10L,
        )
        assertTrue(first is ReturnQrVerifyResult.VerifiedPendingConfirmation)
        val pending = (first as ReturnQrVerifyResult.VerifiedPendingConfirmation).pending

        val commit = PairingQrProtocol.commitVerifiedReturnPairing(
            pending = pending,
            confirmedBrainFingerprint = pending.brainSignFingerprint,
            configStore = fx.configStore,
            sessionStore = fx.sessionStore,
            nowSec = fx.issuedAt + 12L,
        )
        assertTrue(commit is ReturnPairingCommitResult.Committed)
        assertEquals(1, fx.configStore.saveCount)
        assertTrue(fx.sessionStore.isOfferDigestUsed(pending.offerDigestHex))

        // Replay exact same return QR -> blocked with RETURN_QR_ALREADY_USED
        val replay = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = fx.sessionStore.getActiveSessionNonce(),
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { fx.sessionStore.isOfferDigestUsed(it) },
            nowSec = fx.issuedAt + 15L,
        )
        assertTrue(replay is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.RETURN_QR_ALREADY_USED, (replay as ReturnQrVerifyResult.Rejected).category)

        // Second commit attempt with cached pending -> blocked with RETURN_QR_ALREADY_USED
        val secondCommit = PairingQrProtocol.commitVerifiedReturnPairing(
            pending = pending,
            confirmedBrainFingerprint = pending.brainSignFingerprint,
            configStore = fx.configStore,
            sessionStore = fx.sessionStore,
            nowSec = fx.issuedAt + 16L,
        )
        assertTrue(secondCommit is ReturnPairingCommitResult.Rejected)
        assertEquals(PairingFailureCategory.RETURN_QR_ALREADY_USED, (secondCommit as ReturnPairingCommitResult.Rejected).category)
        assertEquals(1, fx.configStore.saveCount)

        // Even a newly sealed return QR bound to the OLD session nonce is rejected because session rotated
        val newQrOldSession = PairingQrProtocol.sealReturnOfferForTest(
            phoneOffer = fx.offer,
            config = fx.expectedConfig,
            brainSignPrivateKey = fx.brainKeys.signKeyPair.private,
            issuedAtSec = fx.issuedAt + 20L,
            ttlSeconds = 300L,
        )
        val oldSessionRes = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = newQrOldSession,
            expectedSessionNonce = fx.sessionStore.getActiveSessionNonce(),
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { fx.sessionStore.isOfferDigestUsed(it) },
            nowSec = fx.issuedAt + 25L,
        )
        assertTrue(oldSessionRes is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.SESSION_NONCE_MISMATCH, (oldSessionRes as ReturnQrVerifyResult.Rejected).category)
    }

    @Test
    fun `negative 3 - session nonce mismatch and header nonce rewrite are rejected`() {
        val fx = buildFixture()

        // Null active session nonce -> SESSION_NONCE_MISMATCH
        val nullSession = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = null,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(nullSession is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.SESSION_NONCE_MISMATCH, (nullSession as ReturnQrVerifyResult.Rejected).category)

        // Rotated session nonce -> SESSION_NONCE_MISMATCH
        val rotatedNonce = fx.sessionStore.rotateSessionNonce()
        val mismatch = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = rotatedNonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(mismatch is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.SESSION_NONCE_MISMATCH, (mismatch as ReturnQrVerifyResult.Rejected).category)

        // Rewriting header session_nonce bytes to rotatedNonce -> fails AEAD/HKDF (CRYPTO_VERIFY_FAILED)
        val raw = Base45Codec.decode(fx.returnQr.removePrefix(PairingQrProtocol.RETURN_QR_PREFIX))
        System.arraycopy(rotatedNonce, 0, raw, 5, PairingQrProtocol.SESSION_NONCE_LEN)
        val forgedQr = PairingQrProtocol.RETURN_QR_PREFIX + Base45Codec.encode(raw)
        val forged = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = forgedQr,
            expectedSessionNonce = rotatedNonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(forged is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.CRYPTO_VERIFY_FAILED, (forged as ReturnQrVerifyResult.Rejected).category)
    }

    @Test
    fun `negative 4 - unconfirmed fingerprint does not import or mutate existing config`() {
        val fx = buildFixture()
        val existingCfg = PairingConfig(
            relayUrl = "wss://old-relay.example.invalid/v1/ws",
            deviceToken = "old_existing_token_0123456789abcdef0123456789",
            brainSignPubKey = SoftwarePhoneKeyProvider().getSignPublicKeySpkiBase64(),
            deviceId = "phone-existing",
            brainId = "brain-old",
        )
        val storeWithExisting = InMemoryPairingConfigStore(initial = existingCfg)

        // Decrypting & verifying alone must NEVER import config or consume offer
        val verifyRes = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { fx.sessionStore.isOfferDigestUsed(it) },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(verifyRes is ReturnQrVerifyResult.VerifiedPendingConfirmation)
        val pending = (verifyRes as ReturnQrVerifyResult.VerifiedPendingConfirmation).pending
        assertEquals(0, storeWithExisting.saveCount)
        assertEquals(existingCfg, storeWithExisting.load())
        assertFalse(fx.sessionStore.isOfferDigestUsed(pending.offerDigestHex))

        // Null, blank, or wrong fingerprint -> FINGERPRINT_UNCONFIRMED, config untouched, session unconsumed
        for (badFp in listOf(null, "", "   ", "000000000000", "deadbeefcafe")) {
            val res = PairingQrProtocol.commitVerifiedReturnPairing(
                pending = pending,
                confirmedBrainFingerprint = badFp,
                configStore = storeWithExisting,
                sessionStore = fx.sessionStore,
                nowSec = fx.issuedAt + 6L,
            )
            assertTrue("Expected Rejected for fp=$badFp", res is ReturnPairingCommitResult.Rejected)
            assertEquals(PairingFailureCategory.FINGERPRINT_UNCONFIRMED, (res as ReturnPairingCommitResult.Rejected).category)
            assertEquals(0, storeWithExisting.saveCount)
            assertEquals(existingCfg, storeWithExisting.load())
            assertFalse(fx.sessionStore.isOfferDigestUsed(pending.offerDigestHex))
        }

        // Only explicit matching fingerprint commits the new config
        val ok = PairingQrProtocol.commitVerifiedReturnPairing(
            pending = pending,
            confirmedBrainFingerprint = pending.brainSignFingerprint,
            configStore = storeWithExisting,
            sessionStore = fx.sessionStore,
            nowSec = fx.issuedAt + 7L,
        )
        assertTrue(ok is ReturnPairingCommitResult.Committed)
        assertEquals(1, storeWithExisting.saveCount)
        assertEquals(fx.expectedConfig.deviceId, storeWithExisting.load()?.deviceId)
        assertTrue(fx.sessionStore.isOfferDigestUsed(pending.offerDigestHex))
    }

    @Test
    fun `negative 5 - non-pairing QR codes are rejected as NOT_PAIRING_QR`() {
        val fx = buildFixture()
        val nonPairing = listOf(
            "",
            "   ",
            "https://cf-relay.27789167.xyz",
            "WIFI:T:WPA;S:Guest;P:Password;;",
            """{"relay_url":"wss://cf-relay.27789167.xyz/v1/ws","device_id":"phone-01"}""",
            fx.offer.qrText, // WG1P phone offer scanned on WG1R screen
            "WG1R:!!!INVALID_BASE45!!!",
            "WG1R:" + Base45Codec.encode("WG\u0001\u0002short".toByteArray(Charsets.ISO_8859_1)),
            "WG1R:" + Base45Codec.encode(ByteArray(120).also { it[0] = 'X'.code.toByte(); it[1] = 'X'.code.toByte() }),
            "WG1R:" + Base45Codec.encode(ByteArray(120).also { it[0] = 'W'.code.toByte(); it[1] = 'G'.code.toByte(); it[2] = 99; it[3] = 2 }),
            "WG1R:" + Base45Codec.encode(ByteArray(120).also { it[0] = 'W'.code.toByte(); it[1] = 'G'.code.toByte(); it[2] = 1; it[3] = 1 }),
        )
        for (sample in nonPairing) {
            val res = PairingQrProtocol.decryptAndVerifyReturnOffer(
                rawQrText = sample,
                expectedSessionNonce = fx.nonce,
                phoneKeys = fx.phoneKeys,
                usedOfferChecker = { false },
                nowSec = fx.issuedAt + 5L,
            )
            assertTrue("Expected Rejected for '$sample'", res is ReturnQrVerifyResult.Rejected)
            assertEquals(
                "Expected NOT_PAIRING_QR for '$sample'",
                PairingFailureCategory.NOT_PAIRING_QR,
                (res as ReturnQrVerifyResult.Rejected).category,
            )
        }
    }

    @Test
    fun `negative 6 - ciphertext tag AAD wrong key and inner brain signature tampering are rejected`() {
        val fx = buildFixture()

        // 1. Flip 1 bit in ciphertext body
        val badCt = tamperReturnPacket(fx.returnQr, PairingQrProtocol.RETURN_HEADER_LEN + 4)
        val resCt = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = badCt,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(resCt is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.CRYPTO_VERIFY_FAILED, (resCt as ReturnQrVerifyResult.Rejected).category)
        assertEquals("aead_bad_tag", resCt.technicalReason)

        // 2. Flip 1 bit in GCM auth tag
        val badTag = tamperReturnPacket(fx.returnQr, -1)
        val resTag = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = badTag,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(resTag is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.CRYPTO_VERIFY_FAILED, (resTag as ReturnQrVerifyResult.Rejected).category)

        // 3. Flip compression flag in header (AAD tampering)
        val badFlags = tamperReturnPacket(fx.returnQr, 4, PairingQrProtocol.FLAG_RETURN_ZLIB)
        val resFlags = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = badFlags,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(resFlags is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.CRYPTO_VERIFY_FAILED, (resFlags as ReturnQrVerifyResult.Rejected).category)

        // 4. Wrong phone key (return QR encrypted to phone A, decrypted by phone B)
        val otherPhone = SoftwarePhoneKeyProvider()
        val resWrongPhone = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = fx.returnQr,
            expectedSessionNonce = fx.nonce,
            phoneKeys = otherPhone,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(resWrongPhone is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.CRYPTO_VERIFY_FAILED, (resWrongPhone as ReturnQrVerifyResult.Rejected).category)

        // 5. Valid AES-GCM ciphertext to phone, but signed by wrong brain key -> brain_ecdsa_verify_failed
        val rogueBrainKeys = SoftwarePhoneKeyProvider()
        val forgedBrainSigQr = PairingQrProtocol.sealReturnOfferForTest(
            phoneOffer = fx.offer,
            config = fx.expectedConfig, // declares brainKeys.signPubKey
            brainSignPrivateKey = rogueBrainKeys.signKeyPair.private, // signed by rogue key!
            issuedAtSec = fx.issuedAt,
            ttlSeconds = 300L,
        )
        val resBadBrainSig = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = forgedBrainSigQr,
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(resBadBrainSig is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.CRYPTO_VERIFY_FAILED, (resBadBrainSig as ReturnQrVerifyResult.Rejected).category)
        assertEquals("brain_ecdsa_verify_failed", resBadBrainSig.technicalReason)

        // 6. Valid AES-GCM re-encryption with 1-bit flip inside raw64 ECDSA signature -> brain_ecdsa_verify_failed
        val raw = Base45Codec.decode(fx.returnQr.removePrefix(PairingQrProtocol.RETURN_QR_PREFIX))
        val header = raw.copyOfRange(0, PairingQrProtocol.RETURN_HEADER_LEN)
        val ephPub = P256PointCodec.compressedToPublicKey(raw.copyOfRange(37, 70))
        val gcmNonce = raw.copyOfRange(70, 82)
        val ct = raw.copyOfRange(PairingQrProtocol.RETURN_HEADER_LEN, raw.size)
        val phoneSignComp = P256PointCodec.spkiBase64ToCompressed(fx.phoneKeys.getSignPublicKeySpkiBase64())
        val phoneEcdhComp = P256PointCodec.spkiBase64ToCompressed(fx.phoneKeys.getEcdhPublicKeySpkiBase64())
        val shared = fx.phoneKeys.agreeEcdhSharedSecret(ephPub)
        val hkdfInfo = ByteArrayOutputStream().apply {
            write("wishghost-pair-v1|aes-256-gcm|".toByteArray(Charsets.UTF_8))
            write(fx.nonce)
            write(phoneSignComp)
            write(phoneEcdhComp)
        }.toByteArray()
        val aesKey = HkdfSha256.derive(ikm = shared, salt = gcmNonce, info = hkdfInfo, length = 32)
        val decCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, gcmNonce))
            updateAAD(header)
        }
        val plain = decCipher.doFinal(ct)
        plain[plain.size - 1] = (plain[plain.size - 1].toInt() xor 0x33).toByte()
        val encCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, gcmNonce))
            updateAAD(header)
        }
        val forgedCt = encCipher.doFinal(plain)
        val forgedPacket = header + forgedCt
        val resTamperedSig = PairingQrProtocol.decryptAndVerifyReturnOffer(
            rawQrText = PairingQrProtocol.RETURN_QR_PREFIX + Base45Codec.encode(forgedPacket),
            expectedSessionNonce = fx.nonce,
            phoneKeys = fx.phoneKeys,
            usedOfferChecker = { false },
            nowSec = fx.issuedAt + 5L,
        )
        assertTrue(resTamperedSig is ReturnQrVerifyResult.Rejected)
        assertEquals(PairingFailureCategory.CRYPTO_VERIFY_FAILED, (resTamperedSig as ReturnQrVerifyResult.Rejected).category)
        assertEquals("brain_ecdsa_verify_failed", resTamperedSig.technicalReason)
    }
}
