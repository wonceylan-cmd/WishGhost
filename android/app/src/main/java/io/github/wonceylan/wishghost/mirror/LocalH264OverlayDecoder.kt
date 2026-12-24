package io.github.wonceylan.wishghost.mirror

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.util.Log
import android.view.Surface
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 本机硬件 H.264 解码器 -> 主屏悬浮窗 Surface 直出（仅在 uid=0 Root ShellDisplayHelper 等无法
 * 直接跨进程传递 Binder Surface 的场景作为无缝降级通道使用）。
 *
 * 特点：
 * - 纯本机管道接收 Annex-B H.264，**不走中继、不加密、不 Base64、不占网络**；
 * - 配置 `outputSurface` 后由硬件解码器直接 GPU 渲染至悬浮窗（`releaseOutputBuffer(index, true)`），零 CPU 拷贝；
 * - API 30+ 启用 `KEY_LOW_LATENCY = 1` 最小化解码缓冲延迟；
 * - 有界帧队列丢旧保新 + 等首个 IDR 关键帧再起播，避免延迟堆积与花屏；
 * - 关停时彻底释放 MediaCodec 与解码线程，零残留。
 */
internal class LocalH264OverlayDecoder(
    private val displayId: Int,
    private val width: Int,
    private val height: Int,
    private val outputSurface: Surface,
    private val onFirstFrameRendered: () -> Unit = {},
    private val onError: (Throwable) -> Unit = {},
) : MirrorOutputSink {

    private data class DecodablePacket(
        val data: ByteArray,
        val ptsUs: Long,
        val isKeyFrame: Boolean,
        val isConfig: Boolean,
    )

    private val closed = AtomicBoolean(false)
    private val firstFrameNotified = AtomicBoolean(false)
    private val queue = ArrayBlockingQueue<DecodablePacket>(MAX_PENDING_PACKETS)

    @Volatile
    private var cachedSpsPps: ByteArray? = null

    private val workerThread: Thread

    init {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        require(width > 0 && height > 0) { "解码尺寸非法: ${width}x$height" }
        workerThread = Thread({ runDecoderLoop() }, "wg-mirror-local-decoder-$displayId").apply {
            isDaemon = true
            start()
        }
    }

    override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
        if (closed.get() || spsPpsAnnexB.isEmpty()) return
        val copy = spsPpsAnnexB.copyOf()
        cachedSpsPps = copy
        enqueueDroppingOldest(
            DecodablePacket(
                data = copy,
                ptsUs = timestampUs,
                isKeyFrame = false,
                isConfig = true,
            ),
        )
    }

    override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
        if (closed.get() || annexBData.isEmpty()) return
        enqueueDroppingOldest(
            DecodablePacket(
                data = annexBData.copyOf(),
                ptsUs = presentationTimeUs,
                isKeyFrame = isKeyFrame,
                isConfig = false,
            ),
        )
    }

    override fun onError(error: Throwable) {
        if (!closed.get()) {
            runCatching { onError.invoke(error) }
        }
    }

    private fun enqueueDroppingOldest(packet: DecodablePacket) {
        if (closed.get()) return
        if (queue.offer(packet)) return
        // 有界队满时丢最旧非配置帧保低延迟
        val dropped = queue.poll()
        if (dropped != null && dropped.isConfig && !packet.isConfig) {
            queue.offer(dropped)
            return
        }
        queue.offer(packet)
    }

    private fun runDecoderLoop() {
        var codec: MediaCodec? = null
        val bufferInfo = MediaCodec.BufferInfo()
        var started = false
        var waitingForKeyFrame = true
        try {
            val created = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            codec = created
            val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height).apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                }
            }
            created.configure(format, outputSurface, null, 0)
            created.start()
            started = true

            while (!closed.get()) {
                val packet = queue.poll(QUEUE_POLL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                if (packet != null) {
                    if (!packet.isConfig && waitingForKeyFrame) {
                        if (!packet.isKeyFrame) {
                            drainOutput(created, bufferInfo)
                            continue
                        }
                        val cfg = cachedSpsPps
                        if (cfg != null && cfg.isNotEmpty()) {
                            submitInput(created, cfg, 0L, MediaCodec.BUFFER_FLAG_CODEC_CONFIG)
                        }
                        waitingForKeyFrame = false
                    }
                    val flags = if (packet.isConfig) MediaCodec.BUFFER_FLAG_CODEC_CONFIG else 0
                    submitInput(created, packet.data, packet.ptsUs, flags)
                }
                drainOutput(created, bufferInfo)
            }
        } catch (t: Throwable) {
            if (!closed.get()) {
                runCatching { Log.e(TAG, "Local H.264 overlay decoder error (displayId=$displayId)", t) }
                runCatching { onError.invoke(t) }
            }
        } finally {
            if (started) {
                runCatching { codec?.stop() }
            }
            runCatching { codec?.release() }
        }
    }

    private fun submitInput(codec: MediaCodec, data: ByteArray, ptsUs: Long, flags: Int) {
        val inIndex = codec.dequeueInputBuffer(CODEC_TIMEOUT_US)
        if (inIndex < 0) return
        val inBuf = codec.getInputBuffer(inIndex) ?: return
        inBuf.clear()
        if (inBuf.remaining() < data.size) {
            codec.queueInputBuffer(inIndex, 0, 0, ptsUs, 0)
            return
        }
        inBuf.put(data)
        codec.queueInputBuffer(inIndex, 0, data.size, ptsUs, flags)
    }

    private fun drainOutput(codec: MediaCodec, info: MediaCodec.BufferInfo) {
        while (!closed.get()) {
            val outIndex = codec.dequeueOutputBuffer(info, 0L)
            when {
                outIndex >= 0 -> {
                    val render = info.size > 0 && !closed.get()
                    codec.releaseOutputBuffer(outIndex, render)
                    if (render && firstFrameNotified.compareAndSet(false, true)) {
                        runCatching { onFirstFrameRendered() }
                    }
                }
                outIndex == MediaCodec.INFO_TRY_AGAIN_LATER -> return
                outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> continue
                else -> return
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        queue.clear()
        if (Thread.currentThread() !== workerThread) {
            runCatching { workerThread.interrupt() }
            runCatching { workerThread.join(CLOSE_JOIN_TIMEOUT_MS) }
        }
    }

    companion object {
        private const val TAG = "MuseOverlayDecoder"
        private const val MAX_PENDING_PACKETS = 6
        private const val QUEUE_POLL_TIMEOUT_MS = 20L
        private const val CODEC_TIMEOUT_US = 10_000L
        private const val CLOSE_JOIN_TIMEOUT_MS = 500L
    }
}
