package io.github.wonceylan.wishghost.mirror

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryEventSeqStore
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.ResponsePolicyInfo
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.TaskResponsePayload
import io.github.wonceylan.wishghost.executor.CaptureEnvelopeBudget
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.ocr.BlackFrameAnalysis
import io.github.wonceylan.wishghost.shizuku.ShellDisplayHelperProtocol
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class MirrorPackage3Test {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    private fun testPairing(brainKeys: SoftwarePhoneKeyProvider): PairingConfig = PairingConfig(
        relayUrl = "https://relay.example.com",
        deviceId = "phone-test-01",
        brainId = "brain-test-01",
        deviceToken = "tok-test-secret",
        brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
        brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
    )

    @Test
    fun chunkedMirrorEnvelopesStayUnderMaxLimitAndDecryptLosslessly() {
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainKeys = SoftwarePhoneKeyProvider()
        val pairing = testPairing(brainKeys)
        val seqStore = InMemoryEventSeqStore()
        val config = MirrorEncoderConfig(width = 720, height = 1280, fps = 20)

        val sink = RelayMirrorSink(
            displayId = 2,
            config = config,
            pairingConfigProvider = { pairing },
            phoneKeys = phoneKeys,
            eventSeqStore = seqStore,
            isPausedProvider = { false },
            envelopeSender = { true },
            canSendProvider = { false },
            nowSecProvider = { 1_700_000_000L },
        )
        try {
            // 构造 220 KiB 大关键帧（超出单信封原始上限，必分 3 片）
            val rawIdr = ByteArray(220 * 1024) { idx ->
                when (idx) {
                    0, 1, 2 -> 0
                    3 -> 1
                    4 -> 0x65 // IDR slice header
                    else -> ((idx * 31 + 17) and 0xFF).toByte()
                }
            }
            val envelopes = sink.sealFrameChunks(
                QueuedMirrorFrame(
                    frameId = 7L,
                    data = rawIdr,
                    presentationTimeUs = 123_456L,
                    isKeyFrame = true,
                    isCodecConfig = false,
                ),
                pairing,
            )
            assertEquals(3, envelopes.size)

            val replay = InMemoryReplayStore()
            val decodedChunks = envelopes.map { raw ->
                val bytes = raw.toByteArray(Charsets.UTF_8)
                assertTrue(
                    "外层密文信封超限: ${bytes.size} > ${CryptoConstants.MAX_ENVELOPE_BYTES}",
                    bytes.size <= CryptoConstants.MAX_ENVELOPE_BYTES,
                )
                val opened = EnvelopeCodec.openEnvelope(
                    rawEnvelopeJson = raw,
                    expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_MIRROR_CHUNK,
                    expectedSenderId = pairing.deviceId,
                    expectedRecipientId = pairing.brainId,
                    senderSignPubKey = phoneKeys.signKeyPair.public,
                    recipientKeys = brainKeys,
                    replayStore = replay,
                    nowSec = 1_700_000_000L,
                )
                val payload = json.decodeFromString<MirrorChunkEventPayload>(opened.innerJson.toString())
                MirrorFrameChunk(
                    frameId = payload.frameId,
                    chunkIndex = payload.chunkIndex,
                    chunkCount = payload.chunkCount,
                    isKeyFrame = payload.isKeyFrame,
                    isCodecConfig = payload.isCodecConfig,
                    presentationTimeUs = payload.presentationTimeUs,
                    payload = Base64Strict.decode(payload.dataB64, "data_b64"),
                )
            }
            val reassembled = H264Chunker.reassembleChunks(decodedChunks)
            assertArrayEquals(rawIdr, reassembled)
        } finally {
            sink.close()
        }
    }

    @Test
    fun backpressureQueueDropsOldFramesRequestsKeyFrameAndRecoversOnIdr() {
        val nowMs = AtomicLong(1_000L)
        val keyFrameRequests = AtomicInteger(0)
        val queue = MirrorBackpressureQueue(
            maxPendingFrames = 2,
            keyFrameRequestCooldownMs = 500L,
            nowMsProvider = { nowMs.get() },
            onRequestKeyFrame = { keyFrameRequests.incrementAndGet() },
        )

        val spsPps = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1F)
        queue.enqueueConfig(spsPps, 0L)

        val p1 = QueuedMirrorFrame(1, byteArrayOf(0, 0, 0, 1, 0x41, 1), 50_000, isKeyFrame = false, isCodecConfig = false)
        val p2 = QueuedMirrorFrame(2, byteArrayOf(0, 0, 0, 1, 0x41, 2), 100_000, isKeyFrame = false, isCodecConfig = false)
        val p3 = QueuedMirrorFrame(3, byteArrayOf(0, 0, 0, 1, 0x41, 3), 150_000, isKeyFrame = false, isCodecConfig = false)
        val p4 = QueuedMirrorFrame(4, byteArrayOf(0, 0, 0, 1, 0x41, 4), 200_000, isKeyFrame = false, isCodecConfig = false)
        val idr = QueuedMirrorFrame(5, byteArrayOf(0, 0, 0, 1, 0x65, 9), 250_000, isKeyFrame = true, isCodecConfig = false)

        assertTrue(queue.enqueueFrame(p1))
        assertTrue(queue.enqueueFrame(p2))
        // 满队触发背压：丢帧并请求关键帧，进入 awaitingKeyFrame
        assertFalse(queue.enqueueFrame(p3))
        assertEquals(1, keyFrameRequests.get())
        assertTrue(queue.stats().awaitingKeyFrame)
        assertTrue(queue.stats().pendingCount <= 2)

        // 冷却期内再次来 P 帧：继续丢弃但不重复风暴请求关键帧
        nowMs.set(1_100L)
        assertFalse(queue.enqueueFrame(p4))
        assertEquals(1, keyFrameRequests.get())

        // 冷却期过后新 IDR 到来：立即恢复并前置 SPS/PPS
        nowMs.set(1_800L)
        assertTrue(queue.enqueueFrame(idr))
        assertFalse(queue.stats().awaitingKeyFrame)

        val drained = mutableListOf<QueuedMirrorFrame>()
        while (true) {
            drained += queue.pollNextFrame() ?: break
        }
        val recoveredIdr = drained.last()
        assertTrue(recoveredIdr.isKeyFrame)
        assertTrue(H264AnnexBHelper.containsNalType(recoveredIdr.data, H264AnnexBHelper.NAL_TYPE_SPS))
        assertTrue(queue.stats().droppedFrames >= 2)
    }

    @Test
    fun mirrorPipeProtocolRoundTripsAndRejectsMainDisplayAndTampering() {
        val out = ByteArrayOutputStream()
        val f1 = MirrorPipeFrame(
            displayId = 3,
            isKeyFrame = false,
            isCodecConfig = true,
            presentationTimeUs = 0L,
            payload = byteArrayOf(0, 0, 0, 1, 0x67, 0x42),
        )
        val f2 = MirrorPipeFrame(
            displayId = 3,
            isKeyFrame = true,
            isCodecConfig = false,
            presentationTimeUs = 50_000L,
            payload = byteArrayOf(0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33),
        )
        MirrorPipeProtocol.writeFrame(out, f1)
        MirrorPipeProtocol.writeFrame(out, f2)

        val received = mutableListOf<Pair<Boolean, ByteArray>>()
        var closedErr: Throwable? = IOException("sentinel")
        val reader = MirrorPipeReader(
            expectedDisplayId = 3,
            inputStream = ByteArrayInputStream(out.toByteArray()),
            outputSink = object : MirrorOutputSink {
                override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
                    received += true to spsPpsAnnexB
                }

                override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
                    received += isKeyFrame to annexBData
                }
            },
            onStreamClosed = { err -> closedErr = err },
        )
        reader.runLoop()
        assertNull(closedErr)
        assertEquals(2, received.size)
        assertArrayEquals(f1.payload, received[0].second)
        assertTrue(received[1].first)
        assertArrayEquals(f2.payload, received[1].second)

        // 硬拒绝主屏 displayId <= 0
        assertThrowsIllegalArgument {
            MirrorPipeProtocol.encodeHeader(f2.copy(displayId = 0))
        }

        // 篡改 magic 必须抛 IOException
        val corrupted = out.toByteArray().also { it[0] = 0x00 }
        var failed = false
        try {
            MirrorPipeProtocol.readFrame(ByteArrayInputStream(corrupted))
        } catch (_: IOException) {
            failed = true
        }
        assertTrue(failed)
    }

    @Test
    fun mirrorStartStopStateMachineRespectsZeroOverheadAutoOffAndDisplayDestroy() {
        val nowMs = AtomicLong(10_000L)
        val store = InMemoryMirrorSwitchStore(initialEnabled = false)
        val startedDisplays = mutableListOf<Int>()
        val stoppedReasons = mutableListOf<Pair<Int?, String>>()
        val createdSinks = AtomicInteger(0)
        val activeDisplay = AtomicInteger(0)

        val backend = object : MirrorSessionBackend {
            override fun startMirror(
                displayId: Int,
                config: MirrorEncoderConfig,
                outputSink: MirrorOutputSink,
            ): MirrorBackendStartResult {
                MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
                startedDisplays += displayId
                return MirrorBackendStartResult(started = true)
            }

            override fun stopMirror(displayId: Int?, reason: String) {
                stoppedReasons += displayId to reason
            }
        }
        val coordinator = MirrorSwitchCoordinator(
            store = store,
            backend = backend,
            sinkFactory = { _, _ ->
                createdSinks.incrementAndGet()
                NoOpMirrorSink()
            },
            activeVirtualDisplayProvider = { activeDisplay.get().takeIf { it > 0 } },
            nowMsProvider = { nowMs.get() },
        )

        // 关着零开销：不创建 Sink，不调 backend
        assertEquals(MirrorRuntimePhase.OFF, coordinator.currentState().runtimePhase)
        assertEquals(0, createdSinks.get())
        assertTrue(startedDisplays.isEmpty())

        // 开启但无虚拟屏 -> WAITING_FOR_DISPLAY，仍零开销
        val s1 = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, s1.runtimePhase)
        assertEquals(0, createdSinks.get())

        // 主屏创建事件硬忽略
        val sMain = coordinator.onVirtualDisplayCreated(0)
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, sMain.runtimePhase)
        assertEquals(0, createdSinks.get())

        // 虚拟副屏 #2 创建 -> 真启动
        activeDisplay.set(2)
        val sRun = coordinator.onVirtualDisplayCreated(2)
        assertEquals(MirrorRuntimePhase.RUNNING, sRun.runtimePhase)
        assertEquals(listOf(2), startedDisplays)
        assertEquals(1, createdSinks.get())

        // 副屏销毁 -> 真停止，回等待状态
        activeDisplay.set(0)
        val sDestroyed = coordinator.onVirtualDisplayDestroyed(2)
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, sDestroyed.runtimePhase)
        assertEquals(2 to MirrorSwitchPolicy.STOP_REASON_DISPLAY_DESTROYED, stoppedReasons.last())

        // 新副屏 #3 创建 -> 再次启动；到期自动关闭 -> 真停止并回关开关
        activeDisplay.set(3)
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.onVirtualDisplayCreated(3).runtimePhase)
        nowMs.set(10_000L + 30L * 60L * 1000L)
        assertTrue(coordinator.checkAutoOff())
        assertEquals(MirrorRuntimePhase.OFF, coordinator.currentState().runtimePhase)
        assertFalse(coordinator.currentState().enabled)
        assertEquals(3 to MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT, stoppedReasons.last())
    }

    @Test
    fun shellHelperMirrorPipeCommandRoundTrips() {
        val cmd = ShellDisplayHelperProtocol.MirrorStartPipeCommand(
            socketName = "wg-mirror-0123456789abcdef0123456789abcdef",
            width = 720,
            height = 1280,
            fps = 20,
            bitrateBps = 2_000_000,
            autoOffTimeoutMs = 1_800_000L,
        )
        val encoded = ShellDisplayHelperProtocol.formatMirrorStartPipeCommand(cmd)
        val parsed = ShellDisplayHelperProtocol.parseMirrorStartPipeCommand(encoded)
        assertEquals(cmd, parsed)
    }

    @Test
    fun defaultQualityScreenshotAdaptsToFitEnvelopeLimit() {
        val requestedCalls = mutableListOf<Pair<Int, Int>>()
        val fakeOps = object : ShizukuVirtualDisplayOperations {
            override fun ping(): ShizukuOperationResult<String> =
                ShizukuOperationResult.Success("pong")

            override fun createVirtualDisplay(
                name: String,
                width: Int,
                height: Int,
                densityDpi: Int,
            ): ShizukuOperationResult<Int> = ShizukuOperationResult.Success(2)

            override fun destroyVirtualDisplay(displayId: Int): ShizukuOperationResult<Unit> =
                ShizukuOperationResult.Success(Unit)

            override fun launchAppOnDisplay(
                packageName: String,
                activityName: String?,
                displayId: Int,
            ): ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)

            override fun injectTap(displayId: Int, x: Float, y: Float): ShizukuOperationResult<Unit> =
                ShizukuOperationResult.Success(Unit)

            override fun injectLongPress(
                displayId: Int,
                x: Float,
                y: Float,
                durationMs: Long,
            ): ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)

            override fun injectSwipe(
                displayId: Int,
                x1: Float,
                y1: Float,
                x2: Float,
                y2: Float,
                durationMs: Long,
            ): ShizukuOperationResult<Unit> = ShizukuOperationResult.Success(Unit)

            override fun injectKey(displayId: Int, keyCode: Int): ShizukuOperationResult<Unit> =
                ShizukuOperationResult.Success(Unit)

            override fun listDisplayTasks(displayId: Int): ShizukuOperationResult<io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload> =
                ShizukuOperationResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "unused", ShizukuStatus.READY)

            override fun switchTaskOnDisplay(
                displayId: Int,
                taskId: Int?,
                packageName: String?,
            ): ShizukuOperationResult<io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult> =
                ShizukuOperationResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "unused", ShizukuStatus.READY)

            override fun captureFrame(
                displayId: Int,
                maxWidth: Int,
                quality: Int,
            ): ShizukuOperationResult<ByteArray> {
                requestedCalls += maxWidth to quality
                // 模拟高熵复杂页面：quality > 55 时默认 720px JPEG 超出单信封原始上限（~200 KiB），
                // quality <= 55 时降到 125 KiB
                val size = if (quality > 55) 200 * 1024 else 125 * 1024
                return ShizukuOperationResult.Success(ByteArray(size) { (it * 13).toByte() })
            }
        }

        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = fakeOps,
            isPausedProvider = { false },
            blackFrameAnalyzer = {
                BlackFrameAnalysis(
                    isBlackFrame = false,
                    sampleCount = 64,
                    meanLuminance = 128.0,
                    luminanceVariance = 42.0,
                    reason = "normal_frame",
                )
            },
        )
        val outcome = handlers.executeVirtualDisplayAction(
            action = "display.capture",
            params = buildJsonObject { put("display_id", 2) },
        )
        assertTrue(outcome.ok)
        assertEquals(2, requestedCalls.size)
        assertEquals(720 to 70, requestedCalls[0])
        assertEquals(720 to 55, requestedCalls[1])
        assertTrue(outcome.data["byte_count"]!!.jsonPrimitive.int <= CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES)

        // 用真实 P-256 钥匙封包 task.response，证明外层密文信封严格 <= 262_144 B
        val phoneKeys = SoftwarePhoneKeyProvider()
        val brainKeys = SoftwarePhoneKeyProvider()
        val responsePayload = TaskResponsePayload(
            ok = outcome.ok,
            code = outcome.code,
            message = outcome.message,
            policy = ResponsePolicyInfo(localRequiresApproval = false),
            data = outcome.data,
        )
        val env = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_RESPONSE,
            taskId = "task-capture-001",
            seq = 1L,
            senderId = "phone-test-01",
            recipientId = "brain-test-01",
            innerPayloadJson = json.encodeToString(responsePayload),
            senderKeys = phoneKeys,
            recipientEcdhPubKey = brainKeys.ecdhKeyPair.public,
            issuedAtSec = 1_700_000_000L,
        )
        val encodedBytes = EnvelopeCodec.encodeEnvelopeJson(env).toByteArray(Charsets.UTF_8)
        assertTrue(
            "默认质量截图响应信封超限: ${encodedBytes.size} > ${CryptoConstants.MAX_ENVELOPE_BYTES}",
            encodedBytes.size <= CryptoConstants.MAX_ENVELOPE_BYTES,
        )
    }

    private fun assertThrowsIllegalArgument(block: () -> Unit) {
        try {
            block()
            throw AssertionError("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
