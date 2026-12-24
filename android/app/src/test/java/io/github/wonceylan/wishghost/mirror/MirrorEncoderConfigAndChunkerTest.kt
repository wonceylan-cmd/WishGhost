package io.github.wonceylan.wishghost.mirror

import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class MirrorEncoderConfigAndChunkerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun defaultConfigMatches720pAndStaticNoRepeatContract() {
        val cfg = MirrorEncoderConfig()
        cfg.validate()
        assertEquals(720, cfg.width)
        assertEquals(1280, cfg.height)
        assertTrue(cfg.fps in MirrorEncoderConfig.RECOMMENDED_MIN_FPS..MirrorEncoderConfig.RECOMMENDED_MAX_FPS)
        assertEquals(null, cfg.repeatPreviousFrameAfterUs)
        assertEquals(30L * 60L * 1000L, cfg.autoOffTimeoutMs)
        assertTrue(cfg.maxChunkRawBytes <= H264Chunker.computeSafeMaxRawChunkBytes())
    }

    @Test
    fun fitSizePreservesAspectAndEvenAlignmentWithoutUpscaling() {
        // 1080x2400 -> long side clamped to 1280, width even-aligned
        val (w1, h1) = MirrorEncoderConfig.fitSize(1080, 2400, 1280)
        assertEquals(0, w1 % 2)
        assertEquals(0, h1 % 2)
        assertEquals(1280, h1)
        assertEquals(576, w1)

        // Smaller display should NOT be upscaled
        val (w2, h2) = MirrorEncoderConfig.fitSize(721, 1281, 1280)
        assertEquals(720, w2)
        assertEquals(1280, h2)
    }

    @Test(expected = IllegalArgumentException::class)
    fun configRejectsOddDimension() {
        MirrorEncoderConfig(width = 721, height = 1280).validate()
    }

    @Test(expected = IllegalArgumentException::class)
    fun configRejectsOutOfRangeFps() {
        MirrorEncoderConfig(fps = 60).validate()
    }

    @Test(expected = IllegalArgumentException::class)
    fun configRejectsOversizedChunkExceedingEnvelopeLimit() {
        MirrorEncoderConfig(maxChunkRawBytes = CryptoConstants.MAX_ENVELOPE_BYTES).validate()
    }

    @Test(expected = IllegalArgumentException::class)
    fun configRejectsZeroRepeatPreviousFrame() {
        MirrorEncoderConfig(repeatPreviousFrameAfterUs = 0L).validate()
    }

    @Test(expected = IllegalArgumentException::class)
    fun mainDisplayZeroIsHardRejected() {
        MirrorEncoderConfig.requireMirrorableDisplayId(0)
    }

    @Test(expected = IllegalArgumentException::class)
    fun negativeDisplayIdIsHardRejected() {
        MirrorEncoderConfig.requireMirrorableDisplayId(-1)
    }

    @Test
    fun virtualDisplayPositiveIdIsAllowed() {
        MirrorEncoderConfig.requireMirrorableDisplayId(2)
    }

    @Test
    fun chunkerSplitsAndReassemblesBitExact() {
        val raw = ByteArray(250_000) { idx -> ((idx * 31 + 7) and 0xFF).toByte() }
        val chunks = H264Chunker.chunkAccessUnit(
            frameId = 42L,
            data = raw,
            presentationTimeUs = 123_456L,
            isKeyFrame = true,
            maxRawChunkBytes = MirrorEncoderConfig.DEFAULT_MAX_CHUNK_RAW_BYTES,
        )
        assertEquals(3, chunks.size)
        chunks.forEachIndexed { idx, chunk ->
            assertEquals(42L, chunk.frameId)
            assertEquals(idx, chunk.chunkIndex)
            assertEquals(3, chunk.chunkCount)
            assertTrue(chunk.isKeyFrame)
            assertEquals(123_456L, chunk.presentationTimeUs)
            assertTrue(H264Chunker.estimateEnvelopeBytes(chunk.payload.size) <= CryptoConstants.MAX_ENVELOPE_BYTES)
        }
        // Reassemble even when shuffled
        val rebuilt = H264Chunker.reassembleChunks(chunks.reversed())
        assertArrayEquals(raw, rebuilt)
    }

    @Test
    fun defaultMaxChunkFitsRealEncryptedEnvelopeLimit() {
        val senderKeys = SoftwarePhoneKeyProvider()
        val recipientKeys = SoftwarePhoneKeyProvider()

        val rawChunk = ByteArray(MirrorEncoderConfig.DEFAULT_MAX_CHUNK_RAW_BYTES) { it.toByte() }
        val b64 = Base64Strict.encode(rawChunk)
        val innerJson = """{"type":"mirror.chunk","display_id":2,"frame_id":1,"chunk_index":0,"chunk_count":1,"is_keyframe":true,"pts_us":1000,"data_b64":"$b64"}"""

        val envelope = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED,
            taskId = "mirror_test_001",
            seq = 1L,
            senderId = "phone-test",
            recipientId = "brain-test",
            innerPayloadJson = innerJson,
            senderKeys = senderKeys,
            recipientEcdhPubKey = recipientKeys.ecdhKeyPair.public,
        )
        val wireBytes = EnvelopeCodec.encodeEnvelopeJson(envelope).toByteArray(Charsets.UTF_8)
        assertTrue(
            "Sealed envelope size (${wireBytes.size}) must be <= ${CryptoConstants.MAX_ENVELOPE_BYTES}",
            wireBytes.size <= CryptoConstants.MAX_ENVELOPE_BYTES,
        )
        assertTrue(wireBytes.size <= H264Chunker.estimateEnvelopeBytes(rawChunk.size))
    }

    @Test
    fun frameGateEnforcesFpsPacingAndDoesNotEmitWithoutNewCall() {
        val gate = H264FrameGate(minFrameIntervalNs = 50_000_000L) // 20fps -> 50ms
        assertTrue(gate.shouldSubmitFrame(0L))
        assertFalse(gate.shouldSubmitFrame(20_000_000L))
        assertFalse(gate.shouldSubmitFrame(49_999_999L))
        assertTrue(gate.shouldSubmitFrame(50_000_000L))
        assertEquals(2L, gate.submittedFrames)
        assertEquals(2L, gate.skippedByPacing)
    }

    @Test
    fun annexBHelperDetectsNalTypesAndPrependsConfigOnKeyFrame() {
        val sps = byteArrayOf(0x67, 0x42, 0x00, 0x1E)
        val pps = byteArrayOf(0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        val configAnnexB = H264AnnexBHelper.ensureAnnexB(sps) + H264AnnexBHelper.ensureAnnexB(pps)
        assertTrue(H264AnnexBHelper.containsNalType(configAnnexB, H264AnnexBHelper.NAL_TYPE_SPS))
        assertTrue(H264AnnexBHelper.containsNalType(configAnnexB, H264AnnexBHelper.NAL_TYPE_PPS))

        val idrRaw = byteArrayOf(0x65, 0x88.toByte(), 0x84.toByte())
        val idrAnnexB = H264AnnexBHelper.ensureAnnexB(idrRaw)
        assertTrue(H264AnnexBHelper.containsNalType(idrAnnexB, H264AnnexBHelper.NAL_TYPE_IDR))

        val merged = H264AnnexBHelper.prependConfigIfMissing(configAnnexB, idrAnnexB, isKeyFrame = true)
        assertArrayEquals(configAnnexB + idrAnnexB, merged)
    }

    @Test
    fun localFileMirrorSinkWritesPlayableAnnexBSequenceAndClosesIdempotently() {
        val file = File(tempFolder.root, "nested/mirror_test.h264")
        val sps = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E)
        val pps = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        val idr = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x65, 0x88.toByte(), 0x84.toByte())
        val pFrame = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x41, 0x9A.toByte(), 0x24)

        val sink = LocalFileMirrorSink(file)
        sink.onConfigData(sps + pps, 0L)
        sink.onEncodedFrame(idr, 1_000L, isKeyFrame = true)
        sink.onEncodedFrame(pFrame, 51_000L, isKeyFrame = false)
        sink.close()
        sink.close() // idempotent

        assertTrue(sink.isClosed)
        assertEquals(2L, sink.frameCount)
        assertEquals(1L, sink.keyFrameCount)
        assertTrue(file.exists())

        val written = file.readBytes()
        assertEquals(written.size.toLong(), sink.bytesWritten)
        assertTrue(H264AnnexBHelper.containsNalType(written, H264AnnexBHelper.NAL_TYPE_SPS))
        assertTrue(H264AnnexBHelper.containsNalType(written, H264AnnexBHelper.NAL_TYPE_PPS))
        assertTrue(H264AnnexBHelper.containsNalType(written, H264AnnexBHelper.NAL_TYPE_IDR))
    }
}
