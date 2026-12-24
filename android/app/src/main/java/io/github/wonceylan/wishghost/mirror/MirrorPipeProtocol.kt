package io.github.wonceylan.wishghost.mirror

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 跨进程二进制 H.264 数据面帧结构（遵循 docs/mirror-root-ipc.md 方案 C）。
 *
 * 固定 24 字节大端帧头：
 * - [0..3]   magic = "WGM1" (0x57, 0x47, 0x4D, 0x31)
 * - [4]      version = 1
 * - [5]      flags (bit0=KEY_FRAME, bit1=CODEC_CONFIG)
 * - [6..7]   reserved = 0
 * - [8..15]  presentationTimeUs (int64)
 * - [16..19] payloadLength (int32, 1..MAX_FRAME_BYTES)
 * - [20..23] displayId (int32, 必须 > 0)
 *
 * 严禁 Base64 实时流或高频 Binder byte[] 回调。
 */
data class MirrorPipeFrame(
    val displayId: Int,
    val isKeyFrame: Boolean,
    val isCodecConfig: Boolean,
    val presentationTimeUs: Long,
    val payload: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MirrorPipeFrame) return false
        return displayId == other.displayId &&
            isKeyFrame == other.isKeyFrame &&
            isCodecConfig == other.isCodecConfig &&
            presentationTimeUs == other.presentationTimeUs &&
            payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = displayId
        result = 31 * result + isKeyFrame.hashCode()
        result = 31 * result + isCodecConfig.hashCode()
        result = 31 * result + presentationTimeUs.hashCode()
        result = 31 * result + payload.contentHashCode()
        return result
    }
}

object MirrorPipeProtocol {
    const val MAGIC_0: Byte = 0x57 // 'W'
    const val MAGIC_1: Byte = 0x47 // 'G'
    const val MAGIC_2: Byte = 0x4D // 'M'
    const val MAGIC_3: Byte = 0x31 // '1'
    const val VERSION: Byte = 1
    const val HEADER_BYTES = 24
    const val FLAG_KEY_FRAME = 0x01
    const val FLAG_CODEC_CONFIG = 0x02

    // 单帧上限 4 MiB，防止损坏流触发 OOM
    const val MAX_FRAME_BYTES = 4 * 1024 * 1024

    fun encodeHeader(frame: MirrorPipeFrame): ByteArray {
        MirrorEncoderConfig.requireMirrorableDisplayId(frame.displayId)
        require(frame.payload.isNotEmpty() && frame.payload.size <= MAX_FRAME_BYTES) {
            "镜像管道帧大小非法: ${frame.payload.size} (上限 $MAX_FRAME_BYTES)"
        }
        var flags = 0
        if (frame.isKeyFrame) flags = flags or FLAG_KEY_FRAME
        if (frame.isCodecConfig) flags = flags or FLAG_CODEC_CONFIG

        val buf = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.BIG_ENDIAN)
        buf.put(MAGIC_0)
        buf.put(MAGIC_1)
        buf.put(MAGIC_2)
        buf.put(MAGIC_3)
        buf.put(VERSION)
        buf.put(flags.toByte())
        buf.putShort(0)
        buf.putLong(frame.presentationTimeUs)
        buf.putInt(frame.payload.size)
        buf.putInt(frame.displayId)
        return buf.array()
    }

    @Throws(IOException::class)
    fun writeFrame(out: OutputStream, frame: MirrorPipeFrame) {
        val header = encodeHeader(frame)
        out.write(header)
        out.write(frame.payload)
        out.flush()
    }

    /**
     * 从二进制流读取一帧；正常 EOF 返回 null；协议头非法或半包 EOF 抛 IOException。
     */
    @Throws(IOException::class)
    fun readFrame(input: InputStream): MirrorPipeFrame? {
        val header = ByteArray(HEADER_BYTES)
        val firstRead = readFullyOrEof(input, header)
        if (!firstRead) return null

        if (header[0] != MAGIC_0 || header[1] != MAGIC_1 || header[2] != MAGIC_2 || header[3] != MAGIC_3) {
            throw IOException("mirror_pipe_bad_magic")
        }
        val version = header[4]
        if (version != VERSION) {
            throw IOException("mirror_pipe_unsupported_version:$version")
        }
        val flags = header[5].toInt() and 0xFF
        val buf = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
        buf.position(8)
        val ptsUs = buf.long
        val payloadLen = buf.int
        val displayId = buf.int

        if (displayId <= 0) {
            throw IOException("mirror_pipe_forbidden_display_id:$displayId")
        }
        if (payloadLen <= 0 || payloadLen > MAX_FRAME_BYTES) {
            throw IOException("mirror_pipe_invalid_length:$payloadLen")
        }
        val payload = ByteArray(payloadLen)
        readFullyStrict(input, payload)
        return MirrorPipeFrame(
            displayId = displayId,
            isKeyFrame = (flags and FLAG_KEY_FRAME) != 0,
            isCodecConfig = (flags and FLAG_CODEC_CONFIG) != 0,
            presentationTimeUs = ptsUs,
            payload = payload,
        )
    }

    private fun readFullyOrEof(input: InputStream, dest: ByteArray): Boolean {
        var offset = 0
        while (offset < dest.size) {
            val n = input.read(dest, offset, dest.size - offset)
            if (n < 0) {
                if (offset == 0) return false
                throw EOFException("mirror_pipe_truncated_header($offset/${dest.size})")
            }
            if (n == 0) continue
            offset += n
        }
        return true
    }

    private fun readFullyStrict(input: InputStream, dest: ByteArray) {
        var offset = 0
        while (offset < dest.size) {
            val n = input.read(dest, offset, dest.size - offset)
            if (n < 0) {
                throw EOFException("mirror_pipe_truncated_payload($offset/${dest.size})")
            }
            if (n == 0) continue
            offset += n
        }
    }
}

/**
 * 编码器输出端 -> 原始二进制管道（运行在 UserService 或降权 Helper 进程）。
 *
 * 管道断开（BrokenPipe / App 退出）时触发 [onBrokenPipe]，由调用方立即停止编码器并释放资源。
 */
class PipeWriterMirrorSink(
    private val displayId: Int,
    private val outputStream: OutputStream,
    private val onBrokenPipe: (Throwable) -> Unit = {},
) : MirrorOutputSink {

    private val writeLock = Any()
    private val closed = AtomicBoolean(false)

    init {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
    }

    override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
        writeInternal(
            isKeyFrame = false,
            isCodecConfig = true,
            ptsUs = timestampUs,
            data = spsPpsAnnexB,
        )
    }

    override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
        writeInternal(
            isKeyFrame = isKeyFrame,
            isCodecConfig = false,
            ptsUs = presentationTimeUs,
            data = annexBData,
        )
    }

    private fun writeInternal(
        isKeyFrame: Boolean,
        isCodecConfig: Boolean,
        ptsUs: Long,
        data: ByteArray,
    ) {
        if (closed.get() || data.isEmpty()) return
        val frame = MirrorPipeFrame(
            displayId = displayId,
            isKeyFrame = isKeyFrame,
            isCodecConfig = isCodecConfig,
            presentationTimeUs = ptsUs,
            payload = data,
        )
        try {
            synchronized(writeLock) {
                if (closed.get()) return
                MirrorPipeProtocol.writeFrame(outputStream, frame)
            }
        } catch (t: Throwable) {
            if (closed.compareAndSet(false, true)) {
                runCatching { outputStream.close() }
                onBrokenPipe(t)
            }
        }
    }

    override fun onError(error: Throwable) {
        if (closed.compareAndSet(false, true)) {
            runCatching { outputStream.close() }
            onBrokenPipe(error)
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(writeLock) {
            runCatching { outputStream.close() }
        }
    }
}

/**
 * App 主进程读端：从 ParcelFileDescriptor 管道持续读取二进制 H.264 帧并交给 [outputSink]。
 */
class MirrorPipeReader(
    private val expectedDisplayId: Int,
    private val inputStream: InputStream,
    private val outputSink: MirrorOutputSink,
    private val isStopped: () -> Boolean = { false },
    private val onStreamClosed: (error: Throwable?) -> Unit = {},
) {
    init {
        MirrorEncoderConfig.requireMirrorableDisplayId(expectedDisplayId)
    }

    fun runLoop() {
        var failure: Throwable? = null
        try {
            while (!isStopped()) {
                val frame = MirrorPipeProtocol.readFrame(inputStream) ?: break
                if (frame.displayId != expectedDisplayId) {
                    throw IOException(
                        "mirror_pipe_display_mismatch(expected=$expectedDisplayId,actual=${frame.displayId})",
                    )
                }
                if (frame.isCodecConfig) {
                    outputSink.onConfigData(frame.payload, frame.presentationTimeUs)
                } else {
                    outputSink.onEncodedFrame(
                        annexBData = frame.payload,
                        presentationTimeUs = frame.presentationTimeUs,
                        isKeyFrame = frame.isKeyFrame,
                    )
                }
            }
        } catch (t: Throwable) {
            if (!isStopped()) {
                failure = t
                runCatching { outputSink.onError(t) }
            }
        } finally {
            runCatching { inputStream.close() }
            onStreamClosed(failure)
        }
    }
}
