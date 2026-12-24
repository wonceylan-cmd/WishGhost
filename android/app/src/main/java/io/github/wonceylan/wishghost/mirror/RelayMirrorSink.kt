package io.github.wonceylan.wishghost.mirror

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.EventSeqStore
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * 加密主动上报的围观镜像 H.264 分片载荷（msg_type = "event.mirror_chunk"）。
 *
 * 中继只见外层密文信封（<= 262_144 B），绝不解密、绝不落盘。
 */
@Serializable
data class MirrorChunkEventPayload(
    val event: String = "mirror_chunk",
    @SerialName("display_id") val displayId: Int,
    @SerialName("frame_id") val frameId: Long,
    @SerialName("chunk_index") val chunkIndex: Int,
    @SerialName("chunk_count") val chunkCount: Int,
    @SerialName("is_key_frame") val isKeyFrame: Boolean,
    @SerialName("is_codec_config") val isCodecConfig: Boolean,
    @SerialName("pts_us") val presentationTimeUs: Long,
    val width: Int,
    val height: Int,
    val fps: Int,
    @SerialName("data_b64") val dataB64: String,
)

/**
 * 待发送的完整编码帧单元（用于有界背压队列）。
 */
data class QueuedMirrorFrame(
    val frameId: Long,
    val data: ByteArray,
    val presentationTimeUs: Long,
    val isKeyFrame: Boolean,
    val isCodecConfig: Boolean,
)

/**
 * 背压统计快照（用于诊断与单测校验）。
 */
data class MirrorBackpressureStats(
    val enqueuedFrames: Long,
    val sentFrames: Long,
    val droppedFrames: Long,
    val droppedNonKeyBeforeRecovery: Long,
    val keyFrameRequests: Long,
    val pendingCount: Int,
    val awaitingKeyFrame: Boolean,
)

/**
 * 纯 JVM 背压丢帧控制器（观看端慢 / 中继拥塞时丢旧保新、请求关键帧，绝不无限堆积）。
 *
 * 策略：
 * - 队列有界 [maxPendingFrames]；
 * - 溢出时优先丢弃队列中最旧的非关键帧（delta P-frame），保留较新的帧和关键帧；
 *   若队列全为关键帧，则丢弃最旧关键帧保最新；
 * - 发生丢帧后进入 `awaitingKeyFrame = true`：丢弃后续 P-frame 避免发出无法解码的残帧，
 *   并按 [keyFrameRequestCooldownMs] 限频调用 [onRequestKeyFrame]；
 * - 收到新 IDR 关键帧时自动恢复正常投递，并可补发缓存的 SPS/PPS（如有）。
 */
class MirrorBackpressureQueue(
    private val maxPendingFrames: Int = DEFAULT_MAX_PENDING_FRAMES,
    private val keyFrameRequestCooldownMs: Long = DEFAULT_KEYFRAME_COOLDOWN_MS,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val onRequestKeyFrame: () -> Unit = {},
) {
    init {
        require(maxPendingFrames >= 1) { "maxPendingFrames 必须 >= 1: $maxPendingFrames" }
    }

    private val lock = Any()
    private val queue = ArrayDeque<QueuedMirrorFrame>()
    private var lastConfigData: ByteArray? = null
    private var awaitingKeyFrame: Boolean = false
    private var lastKeyFrameRequestMs: Long = Long.MIN_VALUE

    private var enqueuedFrames: Long = 0L
    private var sentFrames: Long = 0L
    private var droppedFrames: Long = 0L
    private var droppedNonKeyBeforeRecovery: Long = 0L
    private var keyFrameRequests: Long = 0L

    fun enqueueConfig(spsPpsAnnexB: ByteArray, ptsUs: Long) {
        if (spsPpsAnnexB.isEmpty()) return
        synchronized(lock) {
            lastConfigData = spsPpsAnnexB.copyOf()
            // 始终保留最新 SPS/PPS，不计入视频帧容量堆积
        }
    }

    /**
     * 入队编码帧；若正在等待关键帧恢复且当前帧为非关键帧则直接丢弃。
     * @return true 表示已入队，false 表示因背压/等待关键帧被丢弃
     */
    fun enqueueFrame(frame: QueuedMirrorFrame): Boolean {
        var shouldRequestKeyFrame = false
        val accepted = synchronized(lock) {
            enqueuedFrames++
            if (awaitingKeyFrame && !frame.isKeyFrame && !frame.isCodecConfig) {
                droppedFrames++
                droppedNonKeyBeforeRecovery++
                shouldRequestKeyFrame = canRequestKeyFrameLocked()
                return@synchronized false
            }
            if (frame.isKeyFrame) {
                // 新关键帧到来：可清理排队中已被超越的旧帧，保证低延迟
                if (queue.size >= maxPendingFrames) {
                    val droppedOld = queue.size
                    queue.clear()
                    droppedFrames += droppedOld
                }
                awaitingKeyFrame = false
                queue.addLast(frame)
                return@synchronized true
            }
            if (queue.size >= maxPendingFrames) {
                val removed = dropOldestNonKeyOrOldestLocked()
                if (removed != null) {
                    droppedFrames++
                }
                awaitingKeyFrame = true
                shouldRequestKeyFrame = canRequestKeyFrameLocked()
                // 当前是 P-frame，且刚触发背压丢帧，等待关键帧恢复
                droppedFrames++
                droppedNonKeyBeforeRecovery++
                return@synchronized false
            }
            queue.addLast(frame)
            true
        }
        if (shouldRequestKeyFrame) {
            runCatching { onRequestKeyFrame() }
        }
        return accepted
    }

    /**
     * 发送失败（例如中继断开或 WebSocket 写失败）时调用：丢弃剩余旧帧并进入等待关键帧状态。
     */
    fun onSendFailure() {
        val shouldRequestKeyFrame = synchronized(lock) {
            val dropped = queue.size
            if (dropped > 0) {
                queue.clear()
                droppedFrames += dropped
            }
            awaitingKeyFrame = true
            canRequestKeyFrameLocked()
        }
        if (shouldRequestKeyFrame) {
            runCatching { onRequestKeyFrame() }
        }
    }

    /**
     * 出队下一帧；若队头为关键帧且有缓存 SPS/PPS 但帧本身缺失 SPS，则自动前置 SPS/PPS 确保可解。
     */
    fun pollNextFrame(): QueuedMirrorFrame? {
        return synchronized(lock) {
            val next = queue.pollFirst() ?: return@synchronized null
            val config = lastConfigData
            if (next.isKeyFrame && config != null && config.isNotEmpty()) {
                val withConfig = H264AnnexBHelper.prependConfigIfMissing(config, next.data, isKeyFrame = true)
                if (withConfig !== next.data) {
                    return@synchronized next.copy(data = withConfig)
                }
            }
            next
        }
    }

    fun markFrameSent() {
        synchronized(lock) {
            sentFrames++
        }
    }

    fun clear() {
        synchronized(lock) {
            queue.clear()
            lastConfigData = null
            awaitingKeyFrame = false
        }
    }

    fun stats(): MirrorBackpressureStats = synchronized(lock) {
        MirrorBackpressureStats(
            enqueuedFrames = enqueuedFrames,
            sentFrames = sentFrames,
            droppedFrames = droppedFrames,
            droppedNonKeyBeforeRecovery = droppedNonKeyBeforeRecovery,
            keyFrameRequests = keyFrameRequests,
            pendingCount = queue.size,
            awaitingKeyFrame = awaitingKeyFrame,
        )
    }

    private fun dropOldestNonKeyOrOldestLocked(): QueuedMirrorFrame? {
        val iter = queue.iterator()
        while (iter.hasNext()) {
            val candidate = iter.next()
            if (!candidate.isKeyFrame && !candidate.isCodecConfig) {
                iter.remove()
                return candidate
            }
        }
        return queue.pollFirst()
    }

    private fun canRequestKeyFrameLocked(): Boolean {
        val now = nowMsProvider()
        if (lastKeyFrameRequestMs != Long.MIN_VALUE && now - lastKeyFrameRequestMs < keyFrameRequestCooldownMs) {
            return false
        }
        lastKeyFrameRequestMs = now
        keyFrameRequests++
        return true
    }

    companion object {
        const val DEFAULT_MAX_PENDING_FRAMES = 4
        const val DEFAULT_KEYFRAME_COOLDOWN_MS = 500L
    }
}

/**
 * 盲中继 E2EE 镜像推流 Sink（包三）。
 *
 * - 将 H.264 Annex-B 帧交给 [H264Chunker] 按 <= 96 KiB 分片；
 * - 复用现有 [EnvelopeCodec.sealEnvelope]（msg_type = "event.mirror_chunk"，独立单调 seq）端到端加密；
 * - 外层密文信封严格 <= [CryptoConstants.MAX_ENVELOPE_BYTES] (262_144 B)，中继仅见密文；
 * - 内部通过 [MirrorBackpressureQueue] 异步出网，中继慢/拥塞时丢旧保新、请求关键帧，绝不阻塞编码器或无限堆积。
 */
class RelayMirrorSink(
    private val displayId: Int,
    private val config: MirrorEncoderConfig,
    private val pairingConfigProvider: () -> PairingConfig?,
    private val phoneKeys: PhoneKeyProvider,
    private val eventSeqStore: EventSeqStore,
    private val isPausedProvider: () -> Boolean,
    private val envelopeSender: (String) -> Boolean,
    private val canSendProvider: () -> Boolean = { true },
    private val onRequestKeyFrame: () -> Unit = {},
    private val maxPendingFrames: Int = MirrorBackpressureQueue.DEFAULT_MAX_PENDING_FRAMES,
    private val sendLock: Any = eventSeqStore.sendLock,
    private val nowSecProvider: () -> Long = { System.currentTimeMillis() / 1000L },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val taskIdPrefix: String = "evt-mr-",
) : MirrorOutputSink {

    private val closed = AtomicBoolean(false)
    private val frameIdGen = AtomicLong(0L)
    private val wakeLock = Object()
    private val backpressureQueue = MirrorBackpressureQueue(
        maxPendingFrames = maxPendingFrames,
        nowMsProvider = nowMsProvider,
        onRequestKeyFrame = onRequestKeyFrame,
    )
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    private val workerThread: Thread

    init {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        config.validate()
        workerThread = Thread({ runSenderLoop() }, "wg-mirror-relay-sink-$displayId").apply {
            isDaemon = true
            start()
        }
    }

    override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
        if (closed.get() || spsPpsAnnexB.isEmpty()) return
        backpressureQueue.enqueueConfig(spsPpsAnnexB, timestampUs)
    }

    override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
        if (closed.get() || annexBData.isEmpty()) return
        if (isPausedProvider()) return
        val frameId = frameIdGen.incrementAndGet()
        val enqueued = backpressureQueue.enqueueFrame(
            QueuedMirrorFrame(
                frameId = frameId,
                data = annexBData,
                presentationTimeUs = presentationTimeUs,
                isKeyFrame = isKeyFrame,
                isCodecConfig = false,
            ),
        )
        if (enqueued) {
            synchronized(wakeLock) { wakeLock.notifyAll() }
        }
    }

    fun stats(): MirrorBackpressureStats = backpressureQueue.stats()

    /**
     * 供单测/诊断直接验证分片加密后的每条外层信封均 <= MAX_ENVELOPE_BYTES。
     */
    internal fun sealFrameChunks(frame: QueuedMirrorFrame, pairing: PairingConfig): List<String> {
        val brainEcdhPubKey = PublicKeyCodec.fromSpkiBase64(
            pairing.effectiveBrainEcdhPubKey(),
            "brain_ecdh_pubkey",
        )
        val chunks = H264Chunker.chunkAccessUnit(
            frameId = frame.frameId,
            data = frame.data,
            presentationTimeUs = frame.presentationTimeUs,
            isKeyFrame = frame.isKeyFrame,
            isCodecConfig = frame.isCodecConfig,
            maxRawChunkBytes = config.maxChunkRawBytes,
        )
        val envelopes = ArrayList<String>(chunks.size)
        for (chunk in chunks) {
            val payload = MirrorChunkEventPayload(
                displayId = displayId,
                frameId = chunk.frameId,
                chunkIndex = chunk.chunkIndex,
                chunkCount = chunk.chunkCount,
                isKeyFrame = chunk.isKeyFrame,
                isCodecConfig = chunk.isCodecConfig,
                presentationTimeUs = chunk.presentationTimeUs,
                width = config.width,
                height = config.height,
                fps = config.fps,
                dataB64 = Base64Strict.encode(chunk.payload),
            )
            val rawEnvelope = synchronized(sendLock) {
                val seq = eventSeqStore.nextSeq()
                val taskId = "${taskIdPrefix}${UUID.randomUUID().toString().replace("-", "").take(24)}"
                val env = EnvelopeCodec.sealEnvelope(
                    msgType = CryptoConstants.MSG_TYPE_EVENT_MIRROR_CHUNK,
                    taskId = taskId,
                    seq = seq,
                    senderId = pairing.deviceId,
                    recipientId = pairing.brainId,
                    innerPayloadJson = json.encodeToString(payload),
                    senderKeys = phoneKeys,
                    recipientEcdhPubKey = brainEcdhPubKey,
                    issuedAtSec = nowSecProvider(),
                    ttlSeconds = CryptoConstants.DEFAULT_TTL_SECONDS,
                )
                EnvelopeCodec.encodeEnvelopeJson(env)
            }
            val sizeBytes = rawEnvelope.toByteArray(Charsets.UTF_8).size
            check(sizeBytes <= CryptoConstants.MAX_ENVELOPE_BYTES) {
                "镜像分片密文信封超过上限: $sizeBytes > ${CryptoConstants.MAX_ENVELOPE_BYTES}"
            }
            envelopes += rawEnvelope
        }
        return envelopes
    }

    private fun runSenderLoop() {
        while (!closed.get()) {
            val frame = backpressureQueue.pollNextFrame()
            if (frame == null) {
                synchronized(wakeLock) {
                    if (!closed.get() && backpressureQueue.stats().pendingCount == 0) {
                        runCatching { wakeLock.wait(200L) }
                    }
                }
                continue
            }
            if (isPausedProvider() || !canSendProvider()) {
                backpressureQueue.onSendFailure()
                continue
            }
            val pairing = pairingConfigProvider()
            if (pairing == null) {
                backpressureQueue.onSendFailure()
                continue
            }
            val envelopes = runCatching { sealFrameChunks(frame, pairing) }.getOrNull()
            if (envelopes == null) {
                backpressureQueue.onSendFailure()
                continue
            }
            var allSent = true
            for (raw in envelopes) {
                if (closed.get() || isPausedProvider() || !canSendProvider()) {
                    allSent = false
                    break
                }
                val ok = runCatching { envelopeSender(raw) }.getOrDefault(false)
                if (!ok) {
                    allSent = false
                    break
                }
            }
            if (allSent) {
                backpressureQueue.markFrameSent()
            } else {
                backpressureQueue.onSendFailure()
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        backpressureQueue.clear()
        synchronized(wakeLock) { wakeLock.notifyAll() }
        if (Thread.currentThread() !== workerThread) {
            runCatching { workerThread.join(500L) }
        }
    }
}

/**
 * 面向 ExecutorForegroundService 的盲中继镜像 Sink 工厂。
 * 开关关闭时绝不调用 createSink，保持零开销。
 */
class RelayMirrorSinkFactory(
    private val pairingConfigProvider: () -> PairingConfig?,
    private val phoneKeys: PhoneKeyProvider,
    private val eventSeqStore: EventSeqStore,
    private val isPausedProvider: () -> Boolean,
    private val envelopeSender: (String) -> Boolean,
    private val canSendProvider: () -> Boolean,
    private val onRequestKeyFrame: (displayId: Int) -> Unit,
) : MirrorSinkFactory {
    override fun createSink(displayId: Int, config: MirrorEncoderConfig): MirrorOutputSink {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        return RelayMirrorSink(
            displayId = displayId,
            config = config,
            pairingConfigProvider = pairingConfigProvider,
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            isPausedProvider = isPausedProvider,
            envelopeSender = envelopeSender,
            canSendProvider = canSendProvider,
            onRequestKeyFrame = { onRequestKeyFrame(displayId) },
        )
    }
}
