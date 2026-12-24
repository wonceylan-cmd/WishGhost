package io.github.wonceylan.wishghost.mirror

import io.github.wonceylan.wishghost.crypto.CryptoConstants
import java.io.ByteArrayOutputStream
import kotlin.math.floor

/**
 * H.264 帧分片元数据与字节载荷（面向包三走现有加密信封传输）。
 */
data class MirrorFrameChunk(
    val frameId: Long,
    val chunkIndex: Int,
    val chunkCount: Int,
    val isKeyFrame: Boolean,
    val isCodecConfig: Boolean,
    val presentationTimeUs: Long,
    val payload: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MirrorFrameChunk) return false
        return frameId == other.frameId &&
            chunkIndex == other.chunkIndex &&
            chunkCount == other.chunkCount &&
            isKeyFrame == other.isKeyFrame &&
            isCodecConfig == other.isCodecConfig &&
            presentationTimeUs == other.presentationTimeUs &&
            payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = frameId.hashCode()
        result = 31 * result + chunkIndex
        result = 31 * result + chunkCount
        result = 31 * result + isKeyFrame.hashCode()
        result = 31 * result + isCodecConfig.hashCode()
        result = 31 * result + presentationTimeUs.hashCode()
        result = 31 * result + payload.contentHashCode()
        return result
    }
}

/**
 * 纯 JVM 可测试的 H.264 分片与信封上限估算工具。
 *
 * 膨胀计算：
 * - WishGhost 协议内层 JSON 以 RFC 4648 Base64 携带分片二进制 (`data_b64`)：膨胀 4/3；
 * - 外层信封对 AES-256-GCM 密文再次 Base64 编码：膨胀 4/3；
 * - 叠加外层/内层 JSON 元数据与 16B GCM tag，原始字节总膨胀系数为 (4/3)^2 = 16/9 ≈ 1.778。
 */
object H264Chunker {
    const val MAX_ENVELOPE_BYTES: Int = CryptoConstants.MAX_ENVELOPE_BYTES // 262_144 (256 KiB)
    const val OUTER_ENVELOPE_OVERHEAD_BYTES: Int = 1_536
    const val INNER_METADATA_OVERHEAD_BYTES: Int = 512
    const val GCM_TAG_BYTES: Int = CryptoConstants.GCM_TAG_LEN // 16

    /**
     * 估算携带 [rawPayloadBytes] 原始 H.264 字节时最终外层 JSON 信封字节上限（保守值）。
     */
    fun estimateEnvelopeBytes(rawPayloadBytes: Int): Int {
        require(rawPayloadBytes >= 0) { "rawPayloadBytes 不可为负数: $rawPayloadBytes" }
        val innerB64Bytes = ((rawPayloadBytes + 2) / 3) * 4
        val innerJsonBytes = innerB64Bytes + INNER_METADATA_OVERHEAD_BYTES
        val ciphertextBytes = innerJsonBytes + GCM_TAG_BYTES
        val outerB64Bytes = ((ciphertextBytes + 2) / 3) * 4
        return outerB64Bytes + OUTER_ENVELOPE_OVERHEAD_BYTES
    }

    /**
     * 计算保证外层信封严格 <= [maxEnvelopeBytes] 的最大单分片原始字节数。
     */
    fun computeSafeMaxRawChunkBytes(
        maxEnvelopeBytes: Int = MAX_ENVELOPE_BYTES,
    ): Int {
        val availOuterB64 = maxEnvelopeBytes - OUTER_ENVELOPE_OVERHEAD_BYTES
        require(availOuterB64 > 0) { "maxEnvelopeBytes 过小: $maxEnvelopeBytes" }
        val maxCiphertext = floor(availOuterB64 * 3.0 / 4.0).toInt()
        val maxInnerJson = maxCiphertext - GCM_TAG_BYTES
        val maxInnerB64 = maxInnerJson - INNER_METADATA_OVERHEAD_BYTES
        require(maxInnerB64 > 0) { "可用内层空间不足: $maxInnerB64" }
        // 对齐到 3 字节边界，减少 Base64 padding 浪费
        val raw = floor(maxInnerB64 * 3.0 / 4.0).toInt()
        return (raw / 3) * 3
    }

    /**
     * 将单帧或 SPS/PPS 配置 Annex-B 字节按 [maxRawChunkBytes] 切分为多个分片。
     */
    fun chunkAccessUnit(
        frameId: Long,
        data: ByteArray,
        presentationTimeUs: Long,
        isKeyFrame: Boolean,
        isCodecConfig: Boolean = false,
        maxRawChunkBytes: Int = MirrorEncoderConfig.DEFAULT_MAX_CHUNK_RAW_BYTES,
    ): List<MirrorFrameChunk> {
        require(data.isNotEmpty()) { "待分片 H.264 数据不可为空" }
        val ceiling = computeSafeMaxRawChunkBytes()
        require(maxRawChunkBytes in 1..ceiling) {
            "maxRawChunkBytes ($maxRawChunkBytes) 超出信封安全上限 ($ceiling)"
        }
        val chunkCount = (data.size + maxRawChunkBytes - 1) / maxRawChunkBytes
        val out = ArrayList<MirrorFrameChunk>(chunkCount)
        var offset = 0
        for (i in 0 until chunkCount) {
            val end = minOf(offset + maxRawChunkBytes, data.size)
            out += MirrorFrameChunk(
                frameId = frameId,
                chunkIndex = i,
                chunkCount = chunkCount,
                isKeyFrame = isKeyFrame,
                isCodecConfig = isCodecConfig,
                presentationTimeUs = presentationTimeUs,
                payload = data.copyOfRange(offset, end),
            )
            offset = end
        }
        return out
    }

    /**
     * 校验并重组同一帧的所有分片（测试与观看端解包参考实现）。
     */
    fun reassembleChunks(chunks: List<MirrorFrameChunk>): ByteArray {
        require(chunks.isNotEmpty()) { "分片列表不可为空" }
        val expectedFrameId = chunks.first().frameId
        val expectedCount = chunks.first().chunkCount
        require(expectedCount > 0 && chunks.size == expectedCount) {
            "分片数量不完整: actual=${chunks.size}, expected=$expectedCount"
        }
        val sorted = chunks.sortedBy { it.chunkIndex }
        val out = ByteArrayOutputStream()
        for (i in sorted.indices) {
            val chunk = sorted[i]
            require(chunk.frameId == expectedFrameId) { "分片 frameId 不一致" }
            require(chunk.chunkCount == expectedCount) { "分片 chunkCount 不一致" }
            require(chunk.chunkIndex == i) { "分片缺失或索引错位: expected=$i, actual=${chunk.chunkIndex}" }
            out.write(chunk.payload)
        }
        return out.toByteArray()
    }
}

/**
 * 纯 JVM 帧率限频器：仅在新帧到达时按目标最小间隔决定是否送入编码器。
 *
 * 画面不变时 SurfaceTexture 不会触发 onFrameAvailable，因此不会调用 [shouldSubmitFrame]，
 * 也不会产生任何新帧或冗余编码负载。
 */
class H264FrameGate(
    private val minFrameIntervalNs: Long,
) {
    private var lastSubmittedNs: Long = Long.MIN_VALUE

    @Volatile
    var submittedFrames: Long = 0L
        private set

    @Volatile
    var skippedByPacing: Long = 0L
        private set

    init {
        require(minFrameIntervalNs > 0L) { "minFrameIntervalNs 必须大于 0: $minFrameIntervalNs" }
    }

    @Synchronized
    fun shouldSubmitFrame(nowNs: Long): Boolean {
        if (lastSubmittedNs != Long.MIN_VALUE) {
            val elapsed = nowNs - lastSubmittedNs
            if (elapsed in 0L until minFrameIntervalNs) {
                skippedByPacing++
                return false
            }
        }
        lastSubmittedNs = nowNs
        submittedFrames++
        return true
    }

    @Synchronized
    fun reset() {
        lastSubmittedNs = Long.MIN_VALUE
        submittedFrames = 0L
        skippedByPacing = 0L
    }
}

/**
 * H.264 Annex-B 起始码与 NAL 类型辅助工具（纯 JVM）。
 */
object H264AnnexBHelper {
    val START_CODE_4: ByteArray = byteArrayOf(0x00, 0x00, 0x00, 0x01)
    const val NAL_TYPE_IDR = 5
    const val NAL_TYPE_SPS = 7
    const val NAL_TYPE_PPS = 8

    fun hasStartCode(data: ByteArray): Boolean {
        if (data.size >= 4 &&
            data[0] == 0.toByte() && data[1] == 0.toByte() &&
            data[2] == 0.toByte() && data[3] == 1.toByte()
        ) {
            return true
        }
        return data.size >= 3 &&
            data[0] == 0.toByte() && data[1] == 0.toByte() && data[2] == 1.toByte()
    }

    fun ensureAnnexB(data: ByteArray): ByteArray {
        if (data.isEmpty() || hasStartCode(data)) return data
        val out = ByteArray(START_CODE_4.size + data.size)
        System.arraycopy(START_CODE_4, 0, out, 0, START_CODE_4.size)
        System.arraycopy(data, 0, out, START_CODE_4.size, data.size)
        return out
    }

    /**
     * 检查 Annex-B 缓冲中是否包含指定 NAL 类型（例如 5=IDR, 7=SPS, 8=PPS）。
     */
    fun containsNalType(data: ByteArray, targetNalType: Int): Boolean {
        var i = 0
        while (i + 3 < data.size) {
            if (data[i] == 0.toByte() && data[i + 1] == 0.toByte()) {
                val nalHeaderIndex = when {
                    data[i + 2] == 1.toByte() -> i + 3
                    i + 4 < data.size && data[i + 2] == 0.toByte() && data[i + 3] == 1.toByte() -> i + 4
                    else -> -1
                }
                if (nalHeaderIndex in data.indices) {
                    val nalType = data[nalHeaderIndex].toInt() and 0x1F
                    if (nalType == targetNalType) return true
                    i = nalHeaderIndex + 1
                    continue
                }
            }
            i++
        }
        return false
    }

    fun isIdrOrHasSps(data: ByteArray): Boolean =
        containsNalType(data, NAL_TYPE_IDR) || containsNalType(data, NAL_TYPE_SPS)

    fun prependConfigIfMissing(configAnnexB: ByteArray?, frameAnnexB: ByteArray, isKeyFrame: Boolean): ByteArray {
        if (!isKeyFrame || configAnnexB == null || configAnnexB.isEmpty()) return frameAnnexB
        if (containsNalType(frameAnnexB, NAL_TYPE_SPS)) return frameAnnexB
        val out = ByteArray(configAnnexB.size + frameAnnexB.size)
        System.arraycopy(configAnnexB, 0, out, 0, configAnnexB.size)
        System.arraycopy(frameAnnexB, 0, out, configAnnexB.size, frameAnnexB.size)
        return out
    }
}
