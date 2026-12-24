package io.github.wonceylan.wishghost.pairing

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.Signature

class PairingQrProtocolTest {

    @Test
    fun `base45 matches RFC 9285 vectors and rejects malformed inputs`() {
        val vectors = listOf(
            "" to "",
            "AB" to "BB8",
            "Hello!!" to "%69 VD92EX0",
            "base-45" to "UJCLQE7W581",
            "ietf!" to "QED8WEX0",
        )
        for ((plain, encoded) in vectors) {
            val raw = plain.toByteArray(Charsets.UTF_8)
            assertEquals(encoded, Base45Codec.encode(raw))
            assertArrayEquals(raw, Base45Codec.decode(encoded))
        }

        for (size in listOf(1, 2, 3, 15, 16, 33, 82, 358)) {
            val data = ByteArray(size) { i -> ((i * 73 + 19) and 0xFF).toByte() }
            assertArrayEquals(data, Base45Codec.decode(Base45Codec.encode(data)))
        }

        val badInputs = listOf("A", "ABCD", ":::", "::", "abc", "hello\n")
        for (bad in badInputs) {
            try {
                Base45Codec.decode(bad)
                fail("Expected IllegalArgumentException for '$bad'")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun `p256 point compression and ECDSA DER to raw64 roundtrip`() {
        repeat(6) {
            val keys = SoftwarePhoneKeyProvider()
            val spkiB64 = keys.getSignPublicKeySpkiBase64()
            val comp = P256PointCodec.spkiBase64ToCompressed(spkiB64)
            assertEquals(33, comp.size)
            assertTrue(comp[0] == 0x02.toByte() || comp[0] == 0x03.toByte())
            assertEquals(spkiB64, P256PointCodec.compressedToSpkiBase64(comp))

            val msg = "wishghost-p256-test-$it".toByteArray(Charsets.UTF_8)
            val derSig = keys.signEcdsaSha256Der(msg)
            val raw64 = P256PointCodec.derSignatureToRaw64(derSig)
            assertEquals(64, raw64.size)
            val reDer = P256PointCodec.raw64SignatureToDer(raw64)
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(P256PointCodec.compressedToPublicKey(comp))
            verifier.update(msg)
            assertTrue(verifier.verify(reDer))
        }

        // Reject invalid prefix and out-of-field X coordinate
        val badPrefix = ByteArray(33).also { it[0] = 0x04 }
        try {
            P256PointCodec.compressedToSpkiDer(badPrefix)
            fail("Expected failure for uncompressed prefix 0x04")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        val badX = ByteArray(33) { 0xFF.toByte() }.also { it[0] = 0x02 }
        try {
            P256PointCodec.compressedToSpkiDer(badX)
            fail("Expected failure for x >= p")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun `wg1p phone offer roundtrip works for dual-key and single-key and truncates long hint`() {
        val phoneKeys = SoftwarePhoneKeyProvider()
        val nonce = PairingQrProtocol.generateSessionNonce()
        val issuedAt = 1_766_500_100L

        val dual = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneKeys.getSignPublicKeySpkiBase64(),
            phoneEcdhPubKeySpkiB64 = phoneKeys.getEcdhPublicKeySpkiBase64(),
            sessionNonce = nonce,
            issuedAtSec = issuedAt,
            deviceHint = "23127PN0CC",
        )
        assertTrue(dual.qrText.startsWith(PairingQrProtocol.PHONE_QR_PREFIX))
        val decodedDual = PairingQrProtocol.decodePhoneOffer(dual.qrText)
        assertArrayEquals(nonce, decodedDual.sessionNonce)
        assertEquals(issuedAt, decodedDual.issuedAtSec)
        assertEquals(phoneKeys.getSignPublicKeySpkiBase64(), decodedDual.phoneSignPubKeySpkiB64)
        assertEquals(phoneKeys.getEcdhPublicKeySpkiBase64(), decodedDual.phoneEcdhPubKeySpkiB64)
        assertEquals("23127PN0CC", decodedDual.deviceHint)

        val single = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneKeys.getSignPublicKeySpkiBase64(),
            phoneEcdhPubKeySpkiB64 = phoneKeys.getSignPublicKeySpkiBase64(),
            sessionNonce = nonce,
            issuedAtSec = issuedAt,
            deviceHint = "X".repeat(60),
        )
        val decodedSingle = PairingQrProtocol.decodePhoneOffer(single.qrText)
        assertEquals(phoneKeys.getSignPublicKeySpkiBase64(), decodedSingle.phoneSignPubKeySpkiB64)
        assertEquals(phoneKeys.getSignPublicKeySpkiBase64(), decodedSingle.phoneEcdhPubKeySpkiB64)
        assertEquals(32, decodedSingle.deviceHint.toByteArray(Charsets.UTF_8).size)
        // Single-key omits second 33B compressed pubkey
        assertEquals(dual.binaryBytes - 10 - 33 + 32, single.binaryBytes)
    }

    @Test
    fun `wg1r roundtrip succeeds for both real-length relay URLs and hides device_token`() {
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainKeys = SoftwarePhoneKeyProvider()
        val nonce = PairingQrProtocol.generateSessionNonce()
        val now = 1_766_500_200L
        val offer = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneKeys.getSignPublicKeySpkiBase64(),
            phoneEcdhPubKeySpkiB64 = phoneKeys.getEcdhPublicKeySpkiBase64(),
            sessionNonce = nonce,
            issuedAtSec = now,
            deviceHint = "23127PN0CC",
        )
        val token = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b"

        val relayUrls = listOf(
            "wss://cf-relay.example.com/v1/ws",
            "wss://relay.example.com:9443/v1/ws",
        )
        for (relayUrl in relayUrls) {
            for (forceComp in listOf(false, true)) {
                val cfg = PairingConfig(
                    relayUrl = relayUrl,
                    deviceToken = token,
                    brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
                    brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
                    deviceId = "phone-xiaomi-01",
                    brainId = "brain-main",
                )
                val qrText = PairingQrProtocol.sealReturnOfferForTest(
                    phoneOffer = offer,
                    config = cfg,
                    brainSignPrivateKey = brainKeys.signKeyPair.private,
                    issuedAtSec = now,
                    ttlSeconds = 300L,
                    forceCompression = forceComp,
                )
                assertTrue(qrText.startsWith(PairingQrProtocol.RETURN_QR_PREFIX))
                // Security invariant: device_token NEVER appears in plaintext in QR text or binary packet
                assertFalse(qrText.contains(token))
                val rawPacket = Base45Codec.decode(qrText.removePrefix(PairingQrProtocol.RETURN_QR_PREFIX))
                assertFalse(String(rawPacket, Charsets.ISO_8859_1).contains(token))

                val result = PairingQrProtocol.decryptAndVerifyReturnOffer(
                    rawQrText = qrText,
                    expectedSessionNonce = nonce,
                    phoneKeys = phoneKeys,
                    usedOfferChecker = { false },
                    nowSec = now + 20L,
                )
                assertTrue("Expected VerifiedPendingConfirmation, got $result", result is ReturnQrVerifyResult.VerifiedPendingConfirmation)
                val pending = (result as ReturnQrVerifyResult.VerifiedPendingConfirmation).pending
                assertEquals(relayUrl, pending.config.relayUrl)
                assertEquals(token, pending.config.deviceToken)
                assertEquals("phone-xiaomi-01", pending.config.deviceId)
                assertEquals("brain-main", pending.config.brainId)
                assertEquals(brainKeys.getSignPublicKeySpkiBase64(), pending.config.brainSignPubKey)
                assertEquals(brainKeys.getEcdhPublicKeySpkiBase64(), pending.config.brainEcdhPubKey)
                assertEquals(forceComp, pending.compressed)
                assertEquals(PublicKeyCodec.shortFingerprint(cfg.brainSignPubKey), pending.brainSignFingerprint)
            }
        }
    }

    @Test
    fun `zxing core encodes and decodes real-length WG1P and WG1R as single scannable QR`() {
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainKeys = SoftwarePhoneKeyProvider()
        val nonce = PairingQrProtocol.generateSessionNonce()
        val now = 1_766_500_300L
        val offer = PairingQrProtocol.encodePhoneOffer(
            phoneSignPubKeySpkiB64 = phoneKeys.getSignPublicKeySpkiBase64(),
            phoneEcdhPubKeySpkiB64 = phoneKeys.getEcdhPublicKeySpkiBase64(),
            sessionNonce = nonce,
            issuedAtSec = now,
            deviceHint = "23127PN0CC",
        )
        val token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

        val payloads = listOf(
            "WG1P" to offer.qrText,
            "WG1R-cf" to PairingQrProtocol.sealReturnOfferForTest(
                phoneOffer = offer,
                config = PairingConfig(
                    relayUrl = "wss://cf-relay.example.com/v1/ws",
                    deviceToken = token,
                    brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
                    brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
                    deviceId = "phone-xiaomi-01",
                    brainId = "brain-main",
                ),
                brainSignPrivateKey = brainKeys.signKeyPair.private,
                issuedAtSec = now,
            ),
            "WG1R-port" to PairingQrProtocol.sealReturnOfferForTest(
                phoneOffer = offer,
                config = PairingConfig(
                    relayUrl = "wss://relay.example.com:9443/v1/ws",
                    deviceToken = token,
                    brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
                    brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
                    deviceId = "phone-xiaomi-01",
                    brainId = "brain-main",
                ),
                brainSignPrivateKey = brainKeys.signKeyPair.private,
                issuedAtSec = now,
            ),
        )

        val encodeHints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8",
        )
        val decodeHints = mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.CHARACTER_SET to "UTF-8",
        )

        for ((label, content) in payloads) {
            // Same 0x0 invocation as QrBitmapCodec.encodeToBitmap
            val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0, encodeHints)
            val modulesWithoutMargin = matrix.width - 4
            assertTrue("$label modules=$modulesWithoutMargin should be 4*v+17", (modulesWithoutMargin - 17) % 4 == 0)
            val version = (modulesWithoutMargin - 17) / 4
            val maxExpectedVer = if (label == "WG1P") 10 else 18
            assertTrue("$label QR version V$version exceeds $maxExpectedVer", version in 1..maxExpectedVer)

            // Integer-scale pixel render & ZXing QRCodeReader decode roundtrip
            val scale = 4
            val outW = matrix.width * scale
            val outH = matrix.height * scale
            val pixels = IntArray(outW * outH)
            for (my in 0 until matrix.height) {
                for (mx in 0 until matrix.width) {
                    val argb = if (matrix.get(mx, my)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
                    for (dy in 0 until scale) {
                        val row = (my * scale + dy) * outW + mx * scale
                        for (dx in 0 until scale) {
                            pixels[row + dx] = argb
                        }
                    }
                }
            }
            val decoded = QRCodeReader().decode(
                BinaryBitmap(HybridBinarizer(RGBLuminanceSource(outW, outH, pixels))),
                decodeHints,
            ).text
            assertEquals("$label ZXing QR roundtrip mismatch", content, decoded)
        }
    }

    @Test
    fun `in memory session store manages nonce rotation and replay ring buffer`() {
        val store = InMemoryPairingSessionStore(maxUsedEntries = 3)
        assertNull(store.getActiveSessionNonce())

        val n1 = store.getOrCreateActiveSessionNonce()
        assertEquals(PairingQrProtocol.SESSION_NONCE_LEN, n1.size)
        assertArrayEquals(n1, store.getOrCreateActiveSessionNonce())

        val n2 = store.rotateSessionNonce()
        assertFalse(n1.contentEquals(n2))
        assertArrayEquals(n2, store.getActiveSessionNonce())

        val d1 = "1".repeat(64)
        val d2 = "2".repeat(64)
        val d3 = "3".repeat(64)
        val d4 = "4".repeat(64)
        val n3 = store.markOfferConsumedAndRotate(d1)
        assertFalse(n2.contentEquals(n3))
        assertTrue(store.isOfferDigestUsed(d1))

        store.markOfferConsumedAndRotate(d2)
        store.markOfferConsumedAndRotate(d3)
        store.markOfferConsumedAndRotate(d4)
        assertFalse(store.isOfferDigestUsed(d1)) // evicted when > maxUsedEntries
        assertTrue(store.isOfferDigestUsed(d2))
        assertTrue(store.isOfferDigestUsed(d3))
        assertTrue(store.isOfferDigestUsed(d4))
    }

    @Test
    fun `failure diagnostics presents all categories and redacts secrets`() {
        for (cat in PairingFailureCategory.values()) {
            val pres = PairingFailureDiagnostics.present(cat)
            assertEquals(cat, pres.category)
            assertTrue(pres.titleZh.isNotBlank())
            assertTrue(pres.messageZh.isNotBlank())
            assertTrue(pres.nextActionZh.isNotBlank())
        }

        val secretToken = "super_secret_device_token_0123456789abcdef0123456789abcdef"
        val report = PairingFailureDiagnostics.buildRedactedDiagnosticsText(
            PairingDiagnosticsSnapshot(
                appVersion = "0.6.1",
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                summaryZh = "failed Bearer $secretToken and -----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----", // secret-scan: allow-test-fixture
                technicalCode = "device_token=$secretToken",
                phoneSignFingerprint = "1234567890abcdef_extra",
                brainSignFingerprint = "abcdef012345_extra",
                activeSessionPrefix = "0102030405060708",
                relayUrl = "wss://cf-relay.example.com/v1/ws",
                connectionState = "DISCONNECTED",
                notificationPermissionGranted = true,
            ),
        )
        assertFalse("Diagnostics must NEVER contain raw device_token", report.contains(secretToken))
        assertFalse("Diagnostics must NEVER contain PEM block", report.contains("BEGIN PRIVATE KEY")) // secret-scan: allow-test-fixture
        assertTrue(report.contains("phone_sign_fp: 1234567890ab"))
        assertTrue(report.contains("brain_sign_fp: abcdef012345"))
        assertTrue(report.contains("session_prefix: 01020304"))
        assertNotEquals(-1, report.indexOf("wss://cf-***.com/v1/ws"))
    }
}
