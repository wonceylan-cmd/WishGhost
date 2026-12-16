package io.github.wonceylan.wishghost.crypto

import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.Signature

class EnvelopeCodecTest {

    private fun hexToBytes(hex: String): ByteArray {
        check(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    @Test
    fun `hkdf sha256 matches RFC 5869 Appendix A1 official vector`() {
        val ikm = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        val salt = hexToBytes("000102030405060708090a0b0c")
        val info = hexToBytes("f0f1f2f3f4f5f6f7f8f9")
        val expectedOkm = hexToBytes(
            "3cb25f25faacd57a90434f64d0362f2a" +
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
                "34007208d5b887185865",
        )

        val okm = HkdfSha256.derive(ikm = ikm, salt = salt, info = info, length = 42)
        assertArrayEquals(expectedOkm, okm)
    }

    @Test
    fun `envelope seal and open roundtrip works for request and response with DER signature`() {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val phoneReplay = InMemoryReplayStore()
        val brainReplay = InMemoryReplayStore()
        val now = 1_800_000_000L

        // Validate SPKI & PEM formatting
        assertTrue(phoneKeys.getSignPublicKeyPem().startsWith("-----BEGIN PUBLIC KEY-----"))
        assertEquals(91, Base64Strict.decode(phoneKeys.getSignPublicKeySpkiBase64(), "sign").size)
        assertEquals(91, Base64Strict.decode(phoneKeys.getEcdhPublicKeySpkiBase64(), "ecdh").size)

        // Brain -> Phone task.request
        val reqEnv = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-roundtrip-001",
            seq = 1L,
            senderId = "brain-main",
            recipientId = "phone-01",
            innerPayloadJson = """{"action":"device.status","params":{},"requires_approval":false}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = now,
            ttlSeconds = 60L,
        )

        // Check ASN.1 DER ECDSA signature starts with SEQUENCE tag 0x30
        val sigDer = Base64Strict.decode(reqEnv.signature, "signature")
        assertEquals(0x30.toByte(), sigDer[0])

        val rawReqJson = EnvelopeCodec.encodeEnvelopeJson(reqEnv)
        val openedReq = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = rawReqJson,
            expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
            expectedSenderId = "brain-main",
            expectedRecipientId = "phone-01",
            senderSignPubKey = brainKeys.signKeyPair.public,
            recipientKeys = phoneKeys,
            replayStore = phoneReplay,
            nowSec = now + 5L,
        )
        assertEquals("device.status", (openedReq.innerJson["action"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(1L, phoneReplay.lastSeqFor("brain-main"))

        // Phone -> Brain task.response
        val respEnv = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_RESPONSE,
            taskId = reqEnv.taskId,
            seq = reqEnv.seq,
            senderId = "phone-01",
            recipientId = "brain-main",
            innerPayloadJson = """{"ok":true,"code":"OK","message":"success","policy":{"local_requires_approval":false,"redacted_count":0},"data":{"battery_percent":88}}""",
            senderKeys = phoneKeys,
            recipientEcdhPubKey = brainKeys.ecdhKeyPair.public,
            issuedAtSec = now + 6L,
            ttlSeconds = 60L,
        )
        val openedResp = EnvelopeCodec.openEnvelope(
            env = respEnv,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            replayStore = brainReplay,
            expectedTaskId = reqEnv.taskId,
            expectedSeq = reqEnv.seq,
            nowSec = now + 8L,
        )
        assertEquals("OK", (openedResp.innerJson["code"] as? JsonPrimitive)?.contentOrNull)
    }

    @Test
    fun `tampered ciphertext or metadata is rejected with ERR_BAD_SIGNATURE before decrypt`() {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replay = InMemoryReplayStore()
        val now = 1_800_000_100L

        val env = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-tamper-001",
            seq = 1L,
            senderId = "brain-main",
            recipientId = "phone-01",
            innerPayloadJson = """{"action":"ui.tree","params":{},"requires_approval":false}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = now,
        )

        // Tamper ciphertext byte
        val ctBytes = Base64Strict.decode(env.ciphertext, "ciphertext")
        ctBytes[0] = (ctBytes[0].toInt() xor 0xFF).toByte()
        val tamperedCt = env.copy(ciphertext = Base64Strict.encode(ctBytes))

        try {
            EnvelopeCodec.openEnvelope(
                env = tamperedCt,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                replayStore = replay,
                nowSec = now,
            )
            fail("Expected ERR_BAD_SIGNATURE")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_BAD_SIGNATURE, e.errorCode)
        }

        // Tamper seq in outer metadata
        val tamperedSeq = env.copy(seq = 2L)
        try {
            EnvelopeCodec.openEnvelope(
                env = tamperedSeq,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                replayStore = replay,
                nowSec = now,
            )
            fail("Expected ERR_BAD_SIGNATURE")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_BAD_SIGNATURE, e.errorCode)
        }

        // Re-sign tampered ciphertext with valid brain key -> must fail GCM tag verification with ERR_DECRYPT_FAILED
        val aad = EnvelopeCodec.buildAad(
            v = tamperedCt.v,
            msgType = tamperedCt.msgType,
            taskId = tamperedCt.taskId,
            seq = tamperedCt.seq,
            senderId = tamperedCt.senderId,
            recipientId = tamperedCt.recipientId,
            issuedAt = tamperedCt.issuedAt,
            expiresAt = tamperedCt.expiresAt,
            ephemeralPubKey = tamperedCt.ephemeralPubKey,
            nonce = tamperedCt.nonce,
        )
        val reSignedDer = Signature.getInstance("SHA256withECDSA").run {
            initSign(brainKeys.signKeyPair.private)
            update("$aad\n${tamperedCt.ciphertext}".toByteArray(Charsets.UTF_8))
            sign()
        }
        val reSigned = tamperedCt.copy(signature = Base64Strict.encode(reSignedDer))
        try {
            EnvelopeCodec.openEnvelope(
                env = reSigned,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                replayStore = replay,
                nowSec = now,
            )
            fail("Expected ERR_DECRYPT_FAILED")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_DECRYPT_FAILED, e.errorCode)
        }

        // Failed attempts must NOT poison replay store
        assertEquals(0L, replay.lastSeqFor("brain-main"))
    }

    @Test
    fun `expired and invalid timestamp envelopes are rejected while within clock skew succeeds`() {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val now = 1_800_000_200L

        val env = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-expiry-001",
            seq = 1L,
            senderId = "brain-main",
            recipientId = "phone-01",
            innerPayloadJson = """{"action":"device.status","params":{}}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = now,
            ttlSeconds = 60L,
        )

        // Expired past 15s skew -> ERR_ENVELOPE_EXPIRED
        try {
            EnvelopeCodec.openEnvelope(
                env = env,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                nowSec = now + 76L,
            )
            fail("Expected ERR_ENVELOPE_EXPIRED")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_ENVELOPE_EXPIRED, e.errorCode)
        }

        // issued_at too far in future (> 15s) -> ERR_INVALID_TIMESTAMP
        try {
            EnvelopeCodec.openEnvelope(
                env = env,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                nowSec = now - 20L,
            )
            fail("Expected ERR_INVALID_TIMESTAMP")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_INVALID_TIMESTAMP, e.errorCode)
        }

        // Within 15s clock skew past expires_at -> accepted
        val opened = EnvelopeCodec.openEnvelope(
            env = env,
            expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
            expectedSenderId = "brain-main",
            expectedRecipientId = "phone-01",
            senderSignPubKey = brainKeys.signKeyPair.public,
            recipientKeys = phoneKeys,
            nowSec = now + 70L,
        )
        assertEquals("task-expiry-001", opened.envelope.taskId)
    }

    @Test
    fun `replayed task_id and non-monotonic seq are rejected with ERR_REPLAY_DETECTED`() {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replay = InMemoryReplayStore()
        val now = 1_800_000_500L

        val env1 = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-replay-001",
            seq = 5L,
            senderId = "brain-main",
            recipientId = "phone-01",
            innerPayloadJson = """{"action":"device.status","params":{}}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = now,
        )

        // First open succeeds
        EnvelopeCodec.openEnvelope(
            env = env1,
            expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
            expectedSenderId = "brain-main",
            expectedRecipientId = "phone-01",
            senderSignPubKey = brainKeys.signKeyPair.public,
            recipientKeys = phoneKeys,
            replayStore = replay,
            nowSec = now,
        )

        // Exact replay -> ERR_REPLAY_DETECTED
        try {
            EnvelopeCodec.openEnvelope(
                env = env1,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                replayStore = replay,
                nowSec = now + 1L,
            )
            fail("Expected ERR_REPLAY_DETECTED on duplicate envelope")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_REPLAY_DETECTED, e.errorCode)
        }

        // Different task_id but older seq (4 <= 5) -> ERR_REPLAY_DETECTED
        val olderSeq = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-replay-002",
            seq = 4L,
            senderId = "brain-main",
            recipientId = "phone-01",
            innerPayloadJson = """{"action":"device.status","params":{}}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = now,
        )
        try {
            EnvelopeCodec.openEnvelope(
                env = olderSeq,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                replayStore = replay,
                nowSec = now + 1L,
            )
            fail("Expected ERR_REPLAY_DETECTED on older seq")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_REPLAY_DETECTED, e.errorCode)
        }

        // Same task_id with higher seq (6 > 5) -> ERR_REPLAY_DETECTED
        val dupTaskId = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-replay-001",
            seq = 6L,
            senderId = "brain-main",
            recipientId = "phone-01",
            innerPayloadJson = """{"action":"device.status","params":{}}""",
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = now,
        )
        try {
            EnvelopeCodec.openEnvelope(
                env = dupTaskId,
                expectedMsgType = CryptoConstants.MSG_TYPE_REQUEST,
                expectedSenderId = "brain-main",
                expectedRecipientId = "phone-01",
                senderSignPubKey = brainKeys.signKeyPair.public,
                recipientKeys = phoneKeys,
                replayStore = replay,
                nowSec = now + 1L,
            )
            fail("Expected ERR_REPLAY_DETECTED on duplicate task_id")
        } catch (e: ProtocolCryptoException) {
            assertEquals(ErrorCodes.ERR_REPLAY_DETECTED, e.errorCode)
        }
    }

    @Test
    fun `constant time comparison behaves accurately for equal and unequal inputs`() {
        assertTrue(ConstantTime.equals("token-abc-123", "token-abc-123"))
        assertFalse(ConstantTime.equals("token-abc-123", "token-abc-124"))
        assertFalse(ConstantTime.equals("short", "much-longer-string"))
        assertTrue(ConstantTime.equals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 3)))
        assertFalse(ConstantTime.equals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 4)))
        assertFalse(ConstantTime.equals(byteArrayOf(1, 2), byteArrayOf(1, 2, 3)))
    }

    @Test
    fun `event ui_changed envelope seal and open roundtrip succeeds`() {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainReplay = InMemoryReplayStore()
        val now = 1_800_000_800L

        val env = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED,
            taskId = "evt-ui-roundtrip-001",
            seq = 1L,
            senderId = "phone-01",
            recipientId = "brain-main",
            innerPayloadJson = """{"event":"ui_changed","display_id":2,"package_name":"com.tencent.mm","event_types":["window_state_changed","window_content_changed"],"merged_count":3,"first_event_ms":1800000800000,"last_event_ms":1800000801200}""",
            senderKeys = phoneKeys,
            recipientEcdhPubKey = brainKeys.ecdhKeyPair.public,
            issuedAtSec = now,
            ttlSeconds = 60L,
        )

        assertEquals(CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED, env.msgType)
        val raw = EnvelopeCodec.encodeEnvelopeJson(env)
        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            replayStore = brainReplay,
            nowSec = now + 2L,
        )
        assertEquals("com.tencent.mm", (opened.innerJson["package_name"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(1L, brainReplay.lastSeqFor("phone-01"))
    }

    @Test
    fun `event notification envelope seal and open roundtrip succeeds`() {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainReplay = InMemoryReplayStore()
        val now = 1_800_000_900L

        val env = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
            taskId = "evt-notif-roundtrip-001",
            seq = 1L,
            senderId = "phone-01",
            recipientId = "brain-main",
            innerPayloadJson = """{"event":"notification","package":"com.google.android.googlequicksearchbox","title":"Gemini","text":"Report ready","postTime":1800000900000,"isOngoing":false,"merged_count":1}""",
            senderKeys = phoneKeys,
            recipientEcdhPubKey = brainKeys.ecdhKeyPair.public,
            issuedAtSec = now,
            ttlSeconds = 60L,
        )

        assertEquals(CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION, env.msgType)
        val raw = EnvelopeCodec.encodeEnvelopeJson(env)
        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = raw,
            expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            replayStore = brainReplay,
            nowSec = now + 2L,
        )
        assertEquals("com.google.android.googlequicksearchbox", (opened.innerJson["package"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(1L, brainReplay.lastSeqFor("phone-01"))
    }
}
