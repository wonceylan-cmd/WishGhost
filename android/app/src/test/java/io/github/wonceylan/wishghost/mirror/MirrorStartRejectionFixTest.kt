package io.github.wonceylan.wishghost.mirror

import android.os.ParcelFileDescriptor
import io.github.wonceylan.wishghost.shizuku.ShellDisplayHelperProtocol
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.ui.MirrorSwitchUiSpec
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class MirrorStartRejectionFixTest {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    private class FakePipeEndpoint(
        private val onStartRemote: (ShizukuMirrorIpcBridge, Int, MirrorEncoderConfig) -> ShizukuOperationResult<Boolean>,
    ) : MirrorPipeEndpoint {
        val readClosed = AtomicBoolean(false)
        val writeClosed = AtomicBoolean(false)

        override fun startRemote(
            ipcBridge: ShizukuMirrorIpcBridge,
            displayId: Int,
            config: MirrorEncoderConfig,
        ): ShizukuOperationResult<Boolean> = onStartRemote(ipcBridge, displayId, config)

        override fun openReadStream(): InputStream = ByteArrayInputStream(ByteArray(0))

        override fun closeRead() {
            readClosed.set(true)
        }

        override fun closeWrite() {
            writeClosed.set(true)
        }
    }

    private class FakeIpcBridge(
        var startReturn: ShizukuOperationResult<Boolean> = ShizukuOperationResult.Success(false),
        var snapshotJsonProvider: (Int) -> ShizukuOperationResult<String> = {
            ShizukuOperationResult.Success("{}")
        },
    ) : ShizukuMirrorIpcBridge {
        val snapshotRequestedDisplayIds = mutableListOf<Int>()
        val stopCalls = mutableListOf<Pair<Int, String>>()

        override fun startMirrorWithPipe(
            displayId: Int,
            writeFd: ParcelFileDescriptor,
            config: MirrorEncoderConfig,
        ): ShizukuOperationResult<Boolean> = startReturn

        override fun stopMirror(displayId: Int, reason: String): ShizukuOperationResult<Boolean> {
            stopCalls += displayId to reason
            return ShizukuOperationResult.Success(true)
        }

        override fun requestMirrorKeyFrame(displayId: Int): ShizukuOperationResult<Boolean> =
            ShizukuOperationResult.Success(true)

        override fun getMirrorSnapshot(displayId: Int): ShizukuOperationResult<String> {
            snapshotRequestedDisplayIds += displayId
            return snapshotJsonProvider(displayId)
        }
    }

    @Test
    fun switchEnabledBeforeDisplayCreatedAutoMountsAndStatusLineShowsRealFailureReason() {
        val realErr = "IllegalStateException: 创建截图路 EGLSurface 失败: 0x3003 (attempts=25)"
        val bridge = FakeIpcBridge(
            startReturn = ShizukuOperationResult.Success(false),
            snapshotJsonProvider = { id ->
                ShizukuOperationResult.Success(
                    json.encodeToString(
                        ShellDisplayHelperProtocol.ShellHelperMirrorStatusPayload(
                            displayId = id,
                            state = MirrorSessionState.ERROR.name,
                            lastError = realErr,
                        ),
                    ),
                )
            },
        )
        val backend = ShizukuMirrorSessionBackend(
            ipcBridge = bridge,
            pipeEndpointFactory = {
                FakePipeEndpoint { _, _, _ -> bridge.startReturn }
            },
        )
        var nowMs = 100_000L
        val coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(initialEnabled = false),
            backend = backend,
            sinkFactory = NoOpMirrorSinkFactory,
            activeVirtualDisplayProvider = { null },
            nowMsProvider = { nowMs },
        )

        // 1. 开关先开但尚无虚拟副屏 -> WAITING_FOR_DISPLAY
        val waiting = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertTrue(waiting.enabled)
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, waiting.runtimePhase)
        assertTrue(bridge.snapshotRequestedDisplayIds.isEmpty())

        // 2. 虚拟副屏 #2 后建 -> 自动挂载并触发真实失败透传
        nowMs += 2_000L
        val failed = coordinator.onVirtualDisplayCreated(2)
        assertEquals(MirrorRuntimePhase.ERROR, failed.runtimePhase)
        assertEquals(2, failed.activeDisplayId)
        assertEquals(listOf(2), bridge.snapshotRequestedDisplayIds)
        assertNotNull(failed.lastError)
        assertTrue("lastError 应包含真实原因: ${failed.lastError}", failed.lastError!!.contains(realErr))

        // 3. UI 状态行与通知栏均展示真实原因，不再笼统“UserService 拒绝启动镜像”
        val statusLine = MirrorSwitchUiSpec.formatStatusLine(failed, nowMs)
        assertTrue("状态行应包含真实失败原因: $statusLine", statusLine.contains(realErr))
        assertFalse("状态行不应只报笼统拒绝: $statusLine", statusLine.contains("UserService 拒绝启动镜像"))

        val notif = MirrorSwitchPolicy.buildNotificationSpec(failed, nowMs)
        assertNotNull(notif)
        assertTrue("通知文案应包含真实失败原因: ${notif!!.contentText}", notif.contentText.contains(realErr))
    }

    @Test
    fun errorStateRetriesWithExponentialBackoffAndRecoversToRunning() {
        var nowMs = 10_000L
        var activeDisplay: Int? = 2
        val attempts = AtomicInteger(0)
        val backend = object : MirrorSessionBackend {
            override fun startMirror(
                displayId: Int,
                config: MirrorEncoderConfig,
                outputSink: MirrorOutputSink,
            ): MirrorBackendStartResult {
                val n = attempts.incrementAndGet()
                return if (n <= 2) {
                    MirrorBackendStartResult(started = false, error = "transient_egl_busy_$n")
                } else {
                    MirrorBackendStartResult(started = true)
                }
            }

            override fun stopMirror(displayId: Int?, reason: String) = Unit
        }

        val coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(initialEnabled = false),
            backend = backend,
            sinkFactory = NoOpMirrorSinkFactory,
            activeVirtualDisplayProvider = { activeDisplay },
            nowMsProvider = { nowMs },
        )

        // 初次启动失败 -> ERROR，首次退避 3s
        val s0 = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(MirrorRuntimePhase.ERROR, s0.runtimePhase)
        assertEquals(1, attempts.get())
        assertEquals(3_000L, coordinator.nextRetryDelayMs())

        // 未到 3s 不重试
        nowMs += 2_999L
        assertFalse(coordinator.retryIfNeeded())
        assertEquals(1, attempts.get())

        // 满 3s 执行第 1 次自动重试，再次失败 -> 下次退避 6s
        nowMs += 1L
        assertTrue(coordinator.retryIfNeeded())
        assertEquals(2, attempts.get())
        assertEquals(MirrorRuntimePhase.ERROR, coordinator.currentState().runtimePhase)
        assertEquals(6_000L, coordinator.nextRetryDelayMs())

        // 未到 6s 不重试
        nowMs += 5_999L
        assertFalse(coordinator.retryIfNeeded())
        assertEquals(2, attempts.get())

        // 满 6s 执行第 2 次自动重试，成功恢复 RUNNING
        nowMs += 1L
        assertTrue(coordinator.retryIfNeeded())
        assertEquals(3, attempts.get())
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.currentState().runtimePhase)
        assertEquals(2, coordinator.currentState().activeDisplayId)
        assertNull(coordinator.currentState().lastError)
        assertNull(coordinator.nextRetryDelayMs())
    }

    @Test
    fun errorRetryBackoffCapsAt3s6s12s30sAndResetsWhenNewVirtualDisplayCreated() {
        var nowMs = 50_000L
        var activeDisplay: Int? = 2
        val attempts = AtomicInteger(0)
        val backend = object : MirrorSessionBackend {
            override fun startMirror(
                displayId: Int,
                config: MirrorEncoderConfig,
                outputSink: MirrorOutputSink,
            ): MirrorBackendStartResult {
                attempts.incrementAndGet()
                return MirrorBackendStartResult(started = false, error = "encoder_busy")
            }

            override fun stopMirror(displayId: Int?, reason: String) = Unit
        }
        val coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(initialEnabled = false),
            backend = backend,
            sinkFactory = NoOpMirrorSinkFactory,
            activeVirtualDisplayProvider = { activeDisplay },
            nowMsProvider = { nowMs },
        )

        coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(1, attempts.get())

        // 依次验证 3s / 6s / 12s / 30s 四次退避
        val expectedIntervals = listOf(3_000L, 6_000L, 12_000L, 30_000L)
        expectedIntervals.forEachIndexed { idx, interval ->
            assertEquals("第 ${idx + 1} 次退避时长应为 ${interval}ms", interval, coordinator.nextRetryDelayMs())
            nowMs += interval - 1L
            assertFalse(coordinator.retryIfNeeded())
            nowMs += 1L
            assertTrue(coordinator.retryIfNeeded())
            assertEquals(idx + 2, attempts.get())
        }

        // 达到上限后不再无限重试
        assertNull(coordinator.nextRetryDelayMs())
        nowMs += 120_000L
        assertFalse(coordinator.retryIfNeeded())
        assertEquals(5, attempts.get())

        // 新虚拟屏创建重置重试计数：重新进入 3s 退避周期
        activeDisplay = 3
        coordinator.onVirtualDisplayCreated(3)
        assertEquals(6, attempts.get())
        assertEquals(3, coordinator.currentState().activeDisplayId)
        assertEquals(3_000L, coordinator.nextRetryDelayMs())

        nowMs += 3_000L
        assertTrue(coordinator.retryIfNeeded())
        assertEquals(7, attempts.get())
        assertEquals(6_000L, coordinator.nextRetryDelayMs())
    }

    @Test
    fun shizukuUserServiceLostMovesRunningOrErrorBackToWaitingForDisplay() {
        val stopCalls = mutableListOf<Pair<Int?, String>>()
        var shouldStartSucceed = true
        val backend = object : MirrorSessionBackend {
            override fun startMirror(
                displayId: Int,
                config: MirrorEncoderConfig,
                outputSink: MirrorOutputSink,
            ): MirrorBackendStartResult =
                if (shouldStartSucceed) {
                    MirrorBackendStartResult(started = true)
                } else {
                    MirrorBackendStartResult(started = false, error = "egl_failed")
                }

            override fun stopMirror(displayId: Int?, reason: String) {
                stopCalls += displayId to reason
            }
        }
        val coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(initialEnabled = false),
            backend = backend,
            sinkFactory = NoOpMirrorSinkFactory,
            activeVirtualDisplayProvider = { null },
        )

        // 关着时收到失联通知 -> 保持 OFF，零开销
        val stillOff = coordinator.onShizukuUserServiceLost("shizuku_user_service_lost")
        assertEquals(MirrorRuntimePhase.OFF, stillOff.runtimePhase)
        assertTrue(stopCalls.isEmpty())

        // RUNNING 收到失联通知 -> 停止残留会话并回到 WAITING_FOR_DISPLAY
        coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.onVirtualDisplayCreated(2).runtimePhase)
        val afterLostFromRunning = coordinator.onShizukuUserServiceLost("shizuku_user_service_lost")
        assertTrue(afterLostFromRunning.enabled)
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, afterLostFromRunning.runtimePhase)
        assertNull(afterLostFromRunning.activeDisplayId)
        assertNull(afterLostFromRunning.lastError)
        assertEquals(listOf(2 to "shizuku_user_service_lost"), stopCalls)

        // ERROR 收到失联通知 -> 同样回 WAITING_FOR_DISPLAY 并清空重试计划
        shouldStartSucceed = false
        assertEquals(MirrorRuntimePhase.ERROR, coordinator.onVirtualDisplayCreated(3).runtimePhase)
        assertNotNull(coordinator.nextRetryDelayMs())
        val afterLostFromError = coordinator.onShizukuUserServiceLost("shizuku_binder_died")
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, afterLostFromError.runtimePhase)
        assertNull(afterLostFromError.activeDisplayId)
        assertNull(afterLostFromError.lastError)
        assertNull(coordinator.nextRetryDelayMs())
    }

    @Test
    fun startMirrorReturningFalseFetchesSnapshotLastErrorAndClosesResources() {
        val lastErr = "H.264 编码器配置失败(codec=c2.qti.avc.encoder, diagnosticInfo=android.media.MediaCodec.error_neg_22)"
        val bridge = FakeIpcBridge(
            startReturn = ShizukuOperationResult.Success(false),
            snapshotJsonProvider = { id ->
                ShizukuOperationResult.Success(
                    json.encodeToString(
                        ShellDisplayHelperProtocol.ShellHelperMirrorStatusPayload(
                            displayId = id,
                            state = MirrorSessionState.ERROR.name,
                            lastError = lastErr,
                        ),
                    ),
                )
            },
        )
        lateinit var lastEndpoint: FakePipeEndpoint
        val backend = ShizukuMirrorSessionBackend(
            ipcBridge = bridge,
            pipeEndpointFactory = {
                FakePipeEndpoint { _, _, _ -> bridge.startReturn }.also { lastEndpoint = it }
            },
        )
        val sink = NoOpMirrorSink()
        val result = backend.startMirror(4, MirrorEncoderConfig(), sink)

        assertFalse(result.started)
        assertEquals(listOf(4), bridge.snapshotRequestedDisplayIds)
        assertNotNull(result.error)
        assertTrue(result.error!!.contains("c2.qti.avc.encoder"))
        assertTrue(result.error!!.contains("error_neg_22"))
        assertTrue(lastEndpoint.writeClosed.get())
        assertTrue(lastEndpoint.readClosed.get())
        assertTrue(sink.isClosed)

        // snapshot 无 last_error 时回退兜底提示
        val emptyBridge = FakeIpcBridge(
            startReturn = ShizukuOperationResult.Success(false),
            snapshotJsonProvider = { ShizukuOperationResult.Success("{}") },
        )
        val fallbackBackend = ShizukuMirrorSessionBackend(
            ipcBridge = emptyBridge,
            pipeEndpointFactory = {
                FakePipeEndpoint { _, _, _ -> emptyBridge.startReturn }
            },
        )
        val fallbackRes = fallbackBackend.startMirror(5, MirrorEncoderConfig(), NoOpMirrorSink())
        assertFalse(fallbackRes.started)
        assertEquals(listOf(5), emptyBridge.snapshotRequestedDisplayIds)
        assertTrue(fallbackRes.error!!.contains("虚拟屏 #5"))
    }

    @Test
    fun mirrorSessionStartAttachesTeeBeforePrimaryEglAndStopDetachesPrimaryEglBeforeReattachingPrimary() {
        val events = mutableListOf<String>()
        val sink = object : MirrorOutputSink {
            override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) = Unit
            override fun close() {
                events += "sink.close"
            }
        }
        val session = VirtualDisplayMirrorSessionCore<String>(
            boundDisplayId = 2,
            sourceWidth = 720,
            sourceHeight = 1280,
            primaryImageReaderSurface = "primary_surface",
            attachDisplaySurface = { surf -> events += "attachDisplaySurface:$surf" },
            encoderFactory = { _, _ ->
                object : MirrorEncoderHandle<String> {
                    override val encodedFrameCount: Long = 10L
                    override val encodedBytes: Long = 2048L
                    override val keyFrameCount: Long = 1L
                    override val lastKeyFrameTimestampUs: Long? = 50_000L
                    override fun start(): String {
                        events += "encoder.start"
                        return "encoder_surface"
                    }

                    override fun requestKeyFrame(): Boolean = true
                    override fun release() {
                        events += "encoder.release"
                    }
                }
            },
            teeFactory = { _, _, _, _, _, _, _ ->
                object : MirrorSurfaceTeeHandle<String> {
                    override fun start(): String {
                        events += "tee.start"
                        return "tee_input_surface"
                    }

                    override fun attachPrimarySurface() {
                        events += "tee.attachPrimarySurface"
                    }

                    override fun detachPrimarySurface() {
                        events += "tee.detachPrimarySurface"
                    }

                    override fun release() {
                        events += "tee.release"
                    }
                }
            },
        )

        assertTrue(session.start(2, MirrorEncoderConfig(), sink))
        assertTrue(session.isRunning())
        assertEquals(
            listOf(
                "encoder.start",
                "tee.start",
                "attachDisplaySurface:tee_input_surface",
                "tee.attachPrimarySurface",
            ),
            events,
        )
        assertTrue(
            events.indexOf("attachDisplaySurface:tee_input_surface") <
                events.indexOf("tee.attachPrimarySurface"),
        )

        events.clear()
        session.stop("manual")
        assertFalse(session.isRunning())
        assertEquals(MirrorSessionState.OFF, session.snapshot().state)
        assertEquals(
            listOf(
                "tee.detachPrimarySurface",
                "attachDisplaySurface:primary_surface",
                "tee.release",
                "encoder.release",
                "sink.close",
            ),
            events,
        )
        assertTrue(
            events.indexOf("tee.detachPrimarySurface") <
                events.indexOf("attachDisplaySurface:primary_surface"),
        )
    }

    @Test
    fun mirrorSessionRollsBackDisplaySurfaceToPrimaryWhenAttachPrimarySurfaceFails() {
        val events = mutableListOf<String>()
        val sink = object : MirrorOutputSink {
            override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) = Unit
            override fun close() {
                events += "sink.close"
            }
        }
        val session = VirtualDisplayMirrorSessionCore<String>(
            boundDisplayId = 3,
            sourceWidth = 720,
            sourceHeight = 1280,
            primaryImageReaderSurface = "primary_surface",
            attachDisplaySurface = { surf -> events += "attachDisplaySurface:$surf" },
            encoderFactory = { _, _ ->
                object : MirrorEncoderHandle<String> {
                    override val encodedFrameCount: Long = 0L
                    override val encodedBytes: Long = 0L
                    override val keyFrameCount: Long = 0L
                    override val lastKeyFrameTimestampUs: Long? = null
                    override fun start(): String {
                        events += "encoder.start"
                        return "encoder_surface"
                    }

                    override fun requestKeyFrame(): Boolean = false
                    override fun release() {
                        events += "encoder.release"
                    }
                }
            },
            teeFactory = { _, _, _, _, _, _, _ ->
                object : MirrorSurfaceTeeHandle<String> {
                    override fun start(): String {
                        events += "tee.start"
                        return "tee_input_surface"
                    }

                    override fun attachPrimarySurface() {
                        events += "tee.attachPrimarySurface"
                        throw IllegalStateException("创建截图路 EGLSurface 失败: 0x3003 (attempts=25)")
                    }

                    override fun detachPrimarySurface() {
                        events += "tee.detachPrimarySurface"
                    }

                    override fun release() {
                        events += "tee.release"
                    }
                }
            },
        )

        assertFalse(session.start(3, MirrorEncoderConfig(), sink))
        assertFalse(session.isRunning())
        val snap = session.snapshot()
        assertEquals(MirrorSessionState.ERROR, snap.state)
        assertTrue(snap.lastError!!.contains("0x3003"))
        assertEquals(
            listOf(
                "encoder.start",
                "tee.start",
                "attachDisplaySurface:tee_input_surface",
                "tee.attachPrimarySurface",
                "tee.detachPrimarySurface",
                "attachDisplaySurface:primary_surface",
                "tee.release",
                "encoder.release",
                "sink.close",
            ),
            events,
        )
    }
}
