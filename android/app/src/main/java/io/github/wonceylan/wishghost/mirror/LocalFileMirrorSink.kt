package io.github.wonceylan.wishghost.mirror

import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * 包一本地验证用 H.264 裸流（Annex-B `.h264`）落盘 Sink。
 *
 * 输出文件可直接用 `ffplay`/`vlc`/`ffmpeg -i mirror.h264 mirror.mp4` 验证播放与画质。
 * 在每个关键帧前自动补齐最近一次 SPS/PPS（若帧内尚未包含），确保任意切片或重连起播可解码。
 */
class LocalFileMirrorSink(
    val outputFile: File,
    private val prependConfigOnKeyFrame: Boolean = true,
) : MirrorOutputSink {

    private val lock = Any()
    private val closed = AtomicBoolean(false)
    private var outputStream: BufferedOutputStream? = null
    private var cachedConfigAnnexB: ByteArray? = null

    private val bytesWrittenCounter = AtomicLong(0L)
    private val frameCounter = AtomicLong(0L)
    private val keyFrameCounter = AtomicLong(0L)

    val bytesWritten: Long get() = bytesWrittenCounter.get()
    val frameCount: Long get() = frameCounter.get()
    val keyFrameCount: Long get() = keyFrameCounter.get()
    val isClosed: Boolean get() = closed.get()

    private fun ensureOpenStreamLocked(): BufferedOutputStream {
        outputStream?.let { return it }
        outputFile.parentFile?.let { parent ->
            if (!parent.exists()) {
                parent.mkdirs()
            }
        }
        return BufferedOutputStream(FileOutputStream(outputFile, false)).also {
            outputStream = it
        }
    }

    override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
        if (spsPpsAnnexB.isEmpty() || closed.get()) return
        val normalized = H264AnnexBHelper.ensureAnnexB(spsPpsAnnexB)
        synchronized(lock) {
            if (closed.get()) return
            val isFirst = cachedConfigAnnexB == null
            cachedConfigAnnexB = normalized.copyOf()
            if (isFirst) {
                val stream = ensureOpenStreamLocked()
                stream.write(normalized)
                bytesWrittenCounter.addAndGet(normalized.size.toLong())
            }
        }
    }

    override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
        if (annexBData.isEmpty() || closed.get()) return
        val normalized = H264AnnexBHelper.ensureAnnexB(annexBData)
        synchronized(lock) {
            if (closed.get()) return
            val toWrite = if (prependConfigOnKeyFrame) {
                H264AnnexBHelper.prependConfigIfMissing(cachedConfigAnnexB, normalized, isKeyFrame)
            } else {
                normalized
            }
            val stream = ensureOpenStreamLocked()
            stream.write(toWrite)
            bytesWrittenCounter.addAndGet(toWrite.size.toLong())
            frameCounter.incrementAndGet()
            if (isKeyFrame) {
                keyFrameCounter.incrementAndGet()
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(lock) {
            runCatching { outputStream?.flush() }
            runCatching { outputStream?.close() }
            outputStream = null
        }
    }
}
