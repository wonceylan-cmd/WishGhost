package io.github.wonceylan.wishghost.mirror

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.Surface
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * 基于 MediaCodec 硬件 H.264 编码器（COLOR_FormatSurface 输入）的镜像编码模块。
 *
 * 零开销承诺：
 * - 构造对象不分配任何编码器、Surface 或线程；
 * - 仅在 [start] 时创建硬件编码器与输出 drain 线程；
 * - 任意初始化异常立即清理已创建资源，避免泄露硬件编码槽位；
 * - 默认不设置 KEY_REPEAT_PREVIOUS_FRAME_AFTER，配合 GL tee 在无新帧时不 swap，
 *   实现「画面不变不产生新帧」。
 */
internal class MirrorH264Encoder(
    val config: MirrorEncoderConfig,
    private val outputSink: MirrorOutputSink,
) : MirrorEncoderHandle<Surface> {
    private val running = AtomicBoolean(false)
    private val released = AtomicBoolean(false)

    @Volatile
    private var mediaCodec: MediaCodec? = null

    @Volatile
    var inputSurface: Surface? = null
        private set

    @Volatile
    private var drainThread: Thread? = null

    @Volatile
    private var cachedSpsPpsAnnexB: ByteArray? = null

    private val encodedFrameCounter = AtomicLong(0L)
    private val encodedBytesCounter = AtomicLong(0L)
    private val keyFrameCounter = AtomicLong(0L)
    private val lastKeyFramePtsUs = AtomicLong(-1L)

    override val encodedFrameCount: Long get() = encodedFrameCounter.get()
    override val encodedBytes: Long get() = encodedBytesCounter.get()
    override val keyFrameCount: Long get() = keyFrameCounter.get()
    override val lastKeyFrameTimestampUs: Long?
        get() = lastKeyFramePtsUs.get().takeIf { it >= 0L }

    /**
     * 启动硬件编码器并创建输入 Surface。失败时自动回滚释放全部资源。
     */
    override fun start(): Surface {
        check(!released.get()) { "MirrorH264Encoder 已释放，不可重复启动" }
        check(running.compareAndSet(false, true)) { "MirrorH264Encoder 已在运行" }
        config.validate()

        var codec: MediaCodec? = null
        var surface: Surface? = null
        var codecName = "unknown"
        try {
            val format = buildVideoFormat(config, includeOptionalTuningKeys = true)
            codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            codecName = runCatching { codec.name }.getOrDefault("unknown")
            try {
                codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            } catch (firstErr: MediaCodec.CodecException) {
                val firstDiag = runCatching { firstErr.diagnosticInfo }.getOrNull().orEmpty()
                runCatching {
                    Log.w(
                        TAG,
                        "H.264 configure failed for $codecName ($firstDiag), retrying without KEY_LATENCY/KEY_BITRATE_MODE",
                        firstErr,
                    )
                }
                try {
                    codec.reset()
                } catch (_: Throwable) {
                    runCatching { codec.release() }
                    codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                    codecName = runCatching { codec.name }.getOrDefault(codecName)
                }
                val fallbackFormat = buildVideoFormat(config, includeOptionalTuningKeys = false)
                try {
                    codec.configure(fallbackFormat, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                } catch (retryErr: MediaCodec.CodecException) {
                    val retryDiag = runCatching { retryErr.diagnosticInfo }.getOrNull().orEmpty()
                    throw IllegalStateException(
                        "H.264 编码器配置失败(codec=$codecName, diagnosticInfo=$retryDiag): ${retryErr.message ?: "CodecException"}",
                        retryErr,
                    )
                } catch (retryErr: Throwable) {
                    throw IllegalStateException(
                        "H.264 编码器降级配置失败(codec=$codecName, firstDiagnosticInfo=$firstDiag): ${retryErr.message ?: retryErr.javaClass.simpleName}",
                        retryErr,
                    )
                }
            }
            surface = try {
                codec.createInputSurface()
            } catch (e: MediaCodec.CodecException) {
                val diag = runCatching { e.diagnosticInfo }.getOrNull().orEmpty()
                throw IllegalStateException(
                    "H.264 创建输入 Surface 失败(codec=$codecName, diagnosticInfo=$diag): ${e.message ?: "CodecException"}",
                    e,
                )
            }
            try {
                codec.start()
            } catch (e: MediaCodec.CodecException) {
                val diag = runCatching { e.diagnosticInfo }.getOrNull().orEmpty()
                throw IllegalStateException(
                    "H.264 编码器启动失败(codec=$codecName, diagnosticInfo=$diag): ${e.message ?: "CodecException"}",
                    e,
                )
            }

            val activeCodec = codec
            mediaCodec = activeCodec
            inputSurface = surface

            val thread = Thread({ drainLoop(activeCodec) }, "muse-mirror-h264-drain").apply {
                isDaemon = true
                start()
            }
            drainThread = thread
            runCatching {
                Log.i(
                    TAG,
                    "H.264 encoder started ($codecName): ${config.width}x${config.height} @${config.fps}fps, " +
                        "bitrate=${config.bitrateBps}, iFrame=${config.iFrameIntervalSec}s, " +
                        "repeatPrevUs=${config.repeatPreviousFrameAfterUs}",
                )
            }
            return surface
        } catch (t: Throwable) {
            running.set(false)
            released.set(true)
            runCatching { surface?.release() }
            runCatching { codec?.stop() }
            runCatching { codec?.release() }
            inputSurface = null
            mediaCodec = null
            drainThread = null
            runCatching { outputSink.onError(t) }
            throw t
        }
    }

    /**
     * 主动请求编码器立即输出一个 IDR 关键帧（供新加入观看端快速起播）。
     */
    override fun requestKeyFrame(): Boolean {
        val codec = mediaCodec ?: return false
        if (!running.get()) return false
        return runCatching {
            val params = Bundle().apply {
                putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            }
            codec.setParameters(params)
            true
        }.getOrElse { err ->
            runCatching { Log.w(TAG, "requestKeyFrame failed: ${err.message}") }
            false
        }
    }

    /**
     * 安全停止并释放编码器、输入 Surface 与 drain 线程（幂等）。
     */
    override fun release() {
        if (!released.compareAndSet(false, true)) return
        val wasRunning = running.getAndSet(false)
        val codec = mediaCodec
        val surface = inputSurface
        val thread = drainThread

        if (wasRunning && codec != null) {
            runCatching { codec.signalEndOfInputStream() }
        }
        if (thread != null && Thread.currentThread() !== thread) {
            runCatching { thread.join(DRAIN_JOIN_TIMEOUT_MS) }
            if (thread.isAlive) {
                runCatching { thread.interrupt() }
            }
        }
        drainThread = null

        runCatching { codec?.stop() }
        runCatching { codec?.release() }
        mediaCodec = null

        runCatching { surface?.release() }
        inputSurface = null
        Log.i(
            TAG,
            "H.264 encoder released: frames=${encodedFrameCounter.get()}, " +
                "bytes=${encodedBytesCounter.get()}, keyframes=${keyFrameCounter.get()}",
        )
    }

    private fun drainLoop(codec: MediaCodec) {
        val info = MediaCodec.BufferInfo()
        try {
            while (running.get() || !released.get()) {
                val outIndex = try {
                    codec.dequeueOutputBuffer(info, DEQUEUE_TIMEOUT_US)
                } catch (e: IllegalStateException) {
                    if (!running.get()) break
                    throw e
                }
                when {
                    outIndex == MediaCodec.INFO_TRY_AGAIN_LATER -> {
                        if (!running.get()) break
                    }
                    outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val fmt = runCatching { codec.outputFormat }.getOrNull()
                        val configBytes = extractCsdConfig(fmt)
                        if (configBytes != null && configBytes.isNotEmpty()) {
                            cachedSpsPpsAnnexB = configBytes
                            outputSink.onConfigData(configBytes, 0L)
                        }
                    }
                    outIndex >= 0 -> {
                        try {
                            val buf = codec.getOutputBuffer(outIndex)
                            if (buf != null && info.size > 0) {
                                buf.position(info.offset)
                                buf.limit(info.offset + info.size)
                                val bytes = ByteArray(info.size)
                                buf.get(bytes)

                                val isConfig = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                                if (isConfig) {
                                    val annexB = H264AnnexBHelper.ensureAnnexB(bytes)
                                    cachedSpsPpsAnnexB = annexB
                                    outputSink.onConfigData(annexB, info.presentationTimeUs)
                                } else {
                                    val isKeyFrame = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0 ||
                                        H264AnnexBHelper.containsNalType(bytes, H264AnnexBHelper.NAL_TYPE_IDR)
                                    val annexB = H264AnnexBHelper.ensureAnnexB(bytes)
                                    encodedFrameCounter.incrementAndGet()
                                    encodedBytesCounter.addAndGet(annexB.size.toLong())
                                    if (isKeyFrame) {
                                        keyFrameCounter.incrementAndGet()
                                        lastKeyFramePtsUs.set(info.presentationTimeUs)
                                    }
                                    outputSink.onEncodedFrame(
                                        annexBData = annexB,
                                        presentationTimeUs = info.presentationTimeUs,
                                        isKeyFrame = isKeyFrame,
                                    )
                                }
                            }
                        } finally {
                            runCatching { codec.releaseOutputBuffer(outIndex, false) }
                        }
                        if ((info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) {
                            break
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            if (running.get()) {
                Log.e(TAG, "H.264 drain loop error", t)
                runCatching { outputSink.onError(t) }
            }
        }
    }

    private fun extractCsdConfig(format: MediaFormat?): ByteArray? {
        if (format == null) return null
        val sps = format.getByteBuffer("csd-0")?.let { bb ->
            val dup = bb.duplicate()
            ByteArray(dup.remaining()).also { dup.get(it) }
        }
        val pps = format.getByteBuffer("csd-1")?.let { bb ->
            val dup = bb.duplicate()
            ByteArray(dup.remaining()).also { dup.get(it) }
        }
        if (sps == null && pps == null) return null
        val spsAnnexB = sps?.let { H264AnnexBHelper.ensureAnnexB(it) } ?: ByteArray(0)
        val ppsAnnexB = pps?.let { H264AnnexBHelper.ensureAnnexB(it) } ?: ByteArray(0)
        return spsAnnexB + ppsAnnexB
    }

    companion object {
        private const val TAG = "MuseMirrorEncoder"
        private const val DEQUEUE_TIMEOUT_US = 20_000L // 20ms
        private const val DRAIN_JOIN_TIMEOUT_MS = 1_000L

        internal fun buildVideoFormat(
            config: MirrorEncoderConfig,
            includeOptionalTuningKeys: Boolean = true,
        ): MediaFormat {
            return MediaFormat.createVideoFormat(
                MediaFormat.MIMETYPE_VIDEO_AVC,
                config.width,
                config.height,
            ).apply {
                setInteger(
                    MediaFormat.KEY_COLOR_FORMAT,
                    MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface,
                )
                setInteger(MediaFormat.KEY_BIT_RATE, config.bitrateBps)
                setInteger(MediaFormat.KEY_FRAME_RATE, config.fps)
                setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, config.iFrameIntervalSec)
                if (includeOptionalTuningKeys) {
                    // VBR 更适合静态/演示画面：静止时降低码率，变化时保留清晰度
                    setInteger(
                        MediaFormat.KEY_BITRATE_MODE,
                        MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR,
                    )
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        setInteger(MediaFormat.KEY_LATENCY, 0)
                    }
                }
                // 默认 null：不触发重复帧；仅在调用方显式指定正数时才设置 repeat-previous-frame-after
                config.repeatPreviousFrameAfterUs?.let { repeatUs ->
                    setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, repeatUs)
                }
            }
        }
    }
}
