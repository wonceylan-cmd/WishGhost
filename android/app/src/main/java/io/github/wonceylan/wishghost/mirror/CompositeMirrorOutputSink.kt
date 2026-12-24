package io.github.wonceylan.wishghost.mirror

import java.util.concurrent.atomic.AtomicBoolean

/**
 * 线程安全扇出 Sink（纯 JVM）：
 * 将同一路本地管道 H.264 帧同时分发给多个独立消费者（如本地悬浮窗硬件解码器 + 可选盲中继推流 Sink），
 * 实现「单一编码器 + 单一管道」复用，避免重复编码。
 *
 * 特性：
 * - 缓存最新 SPS/PPS，动态追加新消费者时立即补发配置头；
 * - 单个子 Sink 抛异常相互隔离，不拖垮另一路消费。
 */
class CompositeMirrorOutputSink : MirrorOutputSink {
    private val lock = Any()
    private val closed = AtomicBoolean(false)
    private val sinks = LinkedHashMap<String, MirrorOutputSink>()
    private var cachedConfig: Pair<ByteArray, Long>? = null

    fun putSink(key: String, sink: MirrorOutputSink) {
        val old: MirrorOutputSink?
        val configToReplay: Pair<ByteArray, Long>?
        synchronized(lock) {
            if (closed.get()) {
                runCatching { sink.close() }
                return
            }
            old = sinks.put(key, sink)
            configToReplay = cachedConfig
        }
        if (old != null && old !== sink) {
            runCatching { old.close() }
        }
        if (configToReplay != null) {
            runCatching { sink.onConfigData(configToReplay.first, configToReplay.second) }
        }
    }

    fun removeSink(key: String, closeRemoved: Boolean = true): MirrorOutputSink? {
        val removed = synchronized(lock) { sinks.remove(key) }
        if (closeRemoved && removed != null) {
            runCatching { removed.close() }
        }
        return removed
    }

    fun hasSink(key: String): Boolean = synchronized(lock) { sinks.containsKey(key) }

    fun activeSinkCount(): Int = synchronized(lock) { sinks.size }

    override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
        if (closed.get() || spsPpsAnnexB.isEmpty()) return
        val targets = synchronized(lock) {
            cachedConfig = spsPpsAnnexB.copyOf() to timestampUs
            sinks.values.toList()
        }
        targets.forEach { sink ->
            runCatching { sink.onConfigData(spsPpsAnnexB, timestampUs) }
        }
    }

    override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
        if (closed.get() || annexBData.isEmpty()) return
        val targets = synchronized(lock) { sinks.values.toList() }
        targets.forEach { sink ->
            runCatching { sink.onEncodedFrame(annexBData, presentationTimeUs, isKeyFrame) }
        }
    }

    override fun onError(error: Throwable) {
        val targets = synchronized(lock) { sinks.values.toList() }
        targets.forEach { sink ->
            runCatching { sink.onError(error) }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val targets = synchronized(lock) {
            val copy = sinks.values.toList()
            sinks.clear()
            cachedConfig = null
            copy
        }
        targets.forEach { sink ->
            runCatching { sink.close() }
        }
    }
}
