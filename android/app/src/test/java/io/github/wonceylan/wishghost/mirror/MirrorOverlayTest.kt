package io.github.wonceylan.wishghost.mirror

import io.github.wonceylan.wishghost.guard.ActionPolicy
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.PolicyDecision
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.ui.MirrorSwitchUiSpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class MirrorOverlayTest {

    private val viewport = OverlayViewportSpec(
        screenWidthPx = 1080,
        screenHeightPx = 2400,
        safeMarginPx = 16,
        topInsetPx = 72,
        bottomInsetPx = 96,
        headerBarHeightPx = 72,
        minWidthPx = 240,
        pillWidthPx = 260,
        pillHeightPx = 84,
    )

    private class RecordingSink(val name: String, val failOnFrame: Boolean = false) : MirrorOutputSink {
        val configs = mutableListOf<ByteArray>()
        val frames = mutableListOf<Pair<Boolean, ByteArray>>()
        val closed = AtomicBoolean(false)

        override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
            configs += spsPpsAnnexB.copyOf()
        }

        override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
            if (failOnFrame) throw IllegalStateException("$name simulated failure")
            frames += isKeyFrame to annexBData.copyOf()
        }

        override fun close() {
            closed.set(true)
        }
    }

    @Test
    fun switchOffNeverCreatesWindowAndHasZeroOverhead() {
        val sm = MirrorOverlayWindowStateMachine(viewport)
        val initial = sm.currentState()
        assertFalse(initial.windowExists)
        assertFalse(initial.shouldAttachRenderer)
        assertEquals(MirrorOverlayDisplayPhase.CLOSED, initial.phase)
        assertEquals(MirrorOverlayRenderMode.NONE, initial.renderMode)
        assertNull(initial.bounds)

        val syncedOff = sm.sync(
            switchEnabled = false,
            overlayChannelEnabled = true,
            permissionStatus = OverlayPermissionStatus.GRANTED,
            activeDisplayId = 3,
        )
        assertFalse(syncedOff.windowExists)
        assertFalse(syncedOff.shouldAttachRenderer)
        assertEquals(MirrorOverlayDisplayPhase.CLOSED, syncedOff.phase)
        assertNull(syncedOff.activeDisplayId)
        assertNull(syncedOff.bounds)
        assertTrue(syncedOff.statusText.contains("零开销"))

        // 即使总开关开，悬浮窗分通道关闭也绝不建窗
        val channelOff = sm.sync(
            switchEnabled = true,
            overlayChannelEnabled = false,
            permissionStatus = OverlayPermissionStatus.GRANTED,
            activeDisplayId = 3,
        )
        assertFalse(channelOff.windowExists)
        assertFalse(channelOff.shouldAttachRenderer)
        assertEquals(MirrorOverlayDisplayPhase.CLOSED, channelOff.phase)

        // 开关关时收到副屏创建事件仍绝不建窗
        val afterCreateWhileOff = sm.onVirtualDisplayCreated(4)
        assertFalse(afterCreateWhileOff.windowExists)
        assertEquals(MirrorOverlayDisplayPhase.CLOSED, afterCreateWhileOff.phase)
    }

    @Test
    fun permissionDeniedNeverCreatesWindowAndShowsClearGuideCopy() {
        val sm = MirrorOverlayWindowStateMachine(viewport)
        val deniedState = sm.sync(
            switchEnabled = true,
            overlayChannelEnabled = true,
            permissionStatus = OverlayPermissionStatus.DENIED,
            activeDisplayId = 2,
        )
        assertFalse(deniedState.windowExists)
        assertFalse(deniedState.shouldAttachRenderer)
        assertEquals(MirrorOverlayDisplayPhase.PERMISSION_REQUIRED, deniedState.phase)
        assertEquals(MirrorOverlayRenderMode.NONE, deniedState.renderMode)
        assertNull(deniedState.bounds)
        assertEquals(OverlayPermissionGuideSpec.STATUS_SWITCH_ON_WITHOUT_PERMISSION, deniedState.statusText)

        // 文案规范核验：未授 + 开关关 / 未授 + 开关开 / 已授
        assertEquals(
            OverlayPermissionGuideSpec.STATUS_DENIED_SUMMARY,
            MirrorSwitchUiSpec.formatOverlayPermissionLine(OverlayPermissionStatus.DENIED, switchEnabled = false),
        )
        assertEquals(
            OverlayPermissionGuideSpec.STATUS_SWITCH_ON_WITHOUT_PERMISSION,
            MirrorSwitchUiSpec.formatOverlayPermissionLine(OverlayPermissionStatus.DENIED, switchEnabled = true),
        )
        assertEquals(
            OverlayPermissionGuideSpec.STATUS_GRANTED_SUMMARY,
            MirrorSwitchUiSpec.formatOverlayPermissionLine(OverlayPermissionStatus.GRANTED, switchEnabled = true),
        )
        assertTrue(OverlayPermissionGuideSpec.WHY_NEEDED_BODY.contains("只看不可操控"))
        assertTrue(OverlayPermissionGuideSpec.WHY_NEEDED_BODY.contains("不走中继"))
        assertTrue(OverlayPermissionGuideSpec.WHY_NEEDED_BODY.contains("displayId > 0"))

        val waitingWithoutPerm = MirrorSwitchState(
            enabled = true,
            autoOffMinutes = 30,
            enabledAtMs = 1_000L,
            autoOffDeadlineMs = 1_801_000L,
            runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
            overlayEnabled = true,
            relayPushEnabled = false,
            overlayPermissionGranted = false,
        )
        assertTrue(MirrorSwitchUiSpec.formatStatusLine(waitingWithoutPerm, 2_000L).contains("未授予悬浮窗权限"))
        val notif = MirrorSwitchPolicy.buildNotificationSpec(waitingWithoutPerm, 2_000L)
        assertNotNull(notif)
        assertTrue(notif!!.contentText.contains("未授予悬浮窗权限"))

        // 授权返回后同步，自动以深色运行岛胶囊形态弹出；点击展开后才挂载渲染 Surface
        val grantedState = sm.sync(
            switchEnabled = true,
            overlayChannelEnabled = true,
            permissionStatus = OverlayPermissionStatus.GRANTED,
            activeDisplayId = 2,
        )
        assertTrue(grantedState.windowExists)
        assertEquals(MirrorOverlayPresentationMode.ISLAND, grantedState.presentationMode)
        assertTrue(grantedState.isMinimized)
        assertFalse(grantedState.shouldAttachRenderer)
        assertEquals("副屏运行中", grantedState.islandStatusText)
        assertNotNull(grantedState.bounds)

        val (expandedState, expandOutcome) = sm.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        assertFalse(expandOutcome.forwardToVirtualDisplay)
        assertEquals(MirrorOverlayPresentationMode.EXPANDED_VIEWER, expandedState.presentationMode)
        assertTrue(expandedState.shouldAttachRenderer)
        assertTrue(expandedState.shouldShowPlaceholder)
        assertEquals(MirrorOverlayDisplayPhase.CONNECTING, expandedState.phase)
    }

    @Test
    fun windowLifecycleHandlesDisplayCreateDestroyRecreateMinimizeExpandAndClose() {
        val sm = MirrorOverlayWindowStateMachine(viewport)
        val defaultExpandedBounds = MirrorOverlayGeometry.createDefaultBounds(viewport)

        // 1. 开关开 + 已授权 + 尚无副屏 -> 悬浮窗完全隐藏（连小胶囊也不显示）
        val waiting = sm.sync(
            switchEnabled = true,
            overlayChannelEnabled = true,
            permissionStatus = OverlayPermissionStatus.GRANTED,
            activeDisplayId = null,
        )
        assertFalse(waiting.windowExists)
        assertEquals(MirrorOverlayPresentationMode.HIDDEN, waiting.presentationMode)
        assertFalse(waiting.shouldAttachRenderer)
        assertEquals(MirrorOverlayDisplayPhase.WAITING_FOR_DISPLAY, waiting.phase)
        assertNull(waiting.bounds)
        assertTrue(waiting.statusText.contains("等待虚拟副屏创建"))

        // 2. 主屏 displayId <= 0 必须硬拒绝
        assertThrowsIllegalArgument { sm.onVirtualDisplayCreated(0) }
        assertThrowsIllegalArgument { sm.onVirtualDisplayCreated(-2) }
        assertThrowsIllegalArgument { sm.onRendererAttached(0, MirrorOverlayRenderMode.DIRECT_GL_TEE) }

        // 3. 副屏 #2 创建 -> 自动以深色小胶囊运行岛弹出（极简文案，默认不挂载渲染 Surface）
        val island = sm.onVirtualDisplayCreated(2)
        assertTrue(island.windowExists)
        assertEquals(MirrorOverlayPresentationMode.ISLAND, island.presentationMode)
        assertTrue(island.isMinimized)
        assertEquals(2, island.activeDisplayId)
        assertFalse(island.shouldAttachRenderer)
        assertEquals("副屏运行中", island.islandStatusText)
        assertEquals("副屏运行中", island.statusText)
        assertEquals(viewport.pillWidthPx, island.bounds!!.width)
        assertEquals(viewport.pillHeightPx, island.bounds!!.height)

        // 4. 点胶囊展开 -> 连接中（遮罩仍显示）-> 挂载直显（未出首帧仍保留遮罩）-> 首帧到达才撤遮罩
        val (expandedConnecting, expOutcome) = sm.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        assertFalse(expOutcome.forwardToVirtualDisplay)
        assertEquals(MirrorOverlayPresentationMode.EXPANDED_VIEWER, expandedConnecting.presentationMode)
        assertEquals(MirrorOverlayDisplayPhase.CONNECTING, expandedConnecting.phase)
        assertTrue(expandedConnecting.shouldAttachRenderer)
        assertTrue(expandedConnecting.shouldShowPlaceholder)
        assertEquals(defaultExpandedBounds.width, expandedConnecting.bounds!!.width)
        assertEquals(defaultExpandedBounds.height, expandedConnecting.bounds!!.height)
        assertEquals("正在连接·副屏#2", expandedConnecting.statusText)

        val attachedWaitingFrame = sm.onRendererAttached(2, MirrorOverlayRenderMode.DIRECT_GL_TEE)
        assertEquals(MirrorOverlayRenderMode.DIRECT_GL_TEE, attachedWaitingFrame.renderMode)
        assertTrue(attachedWaitingFrame.rendererAttached)
        assertEquals(MirrorOverlayDisplayPhase.CONNECTING, attachedWaitingFrame.phase)
        assertTrue(attachedWaitingFrame.shouldShowPlaceholder)

        val rendering = sm.onFirstFrameRendered()
        assertEquals(MirrorOverlayDisplayPhase.RENDERING, rendering.phase)
        assertTrue(rendering.firstFrameRendered)
        assertFalse(rendering.shouldShowPlaceholder)
        assertEquals("已连接·副屏#2", rendering.statusText)

        // 5. 最小化收回胶囊 -> 释放渲染 Surface，省 GPU/省电
        val (minimized, minOutcome) = sm.handleTouch(OverlayTouchTarget.MINIMIZE_BUTTON, OverlayTouchAction.TAP)
        assertTrue(minimized.isMinimized)
        assertEquals(MirrorOverlayPresentationMode.ISLAND, minimized.presentationMode)
        assertFalse(minimized.shouldAttachRenderer)
        assertEquals(MirrorOverlayRenderMode.NONE, minimized.renderMode)
        assertEquals(viewport.pillWidthPx, minimized.bounds!!.width)
        assertEquals(viewport.pillHeightPx, minimized.bounds!!.height)
        assertEquals("副屏运行中", minimized.islandStatusText)
        assertFalse(minOutcome.forwardToVirtualDisplay)

        // 6. 胶囊暂停 / 继续（不销毁虚拟副屏）
        val (paused, pauseOutcome) = sm.handleTouch(OverlayTouchTarget.ISLAND_PAUSE_BUTTON, OverlayTouchAction.TAP)
        assertFalse(pauseOutcome.forwardToVirtualDisplay)
        assertTrue(paused.isPaused)
        assertEquals(MirrorOverlayDisplayPhase.PAUSED, paused.phase)
        assertEquals("已暂停", paused.islandStatusText)
        assertEquals(2, paused.activeDisplayId)

        val (resumed, _) = sm.handleTouch(OverlayTouchTarget.ISLAND_PAUSE_BUTTON, OverlayTouchAction.TAP)
        assertFalse(resumed.isPaused)
        assertEquals("副屏运行中", resumed.islandStatusText)

        // 7. 副屏 #2 销毁 -> 悬浮窗完全隐藏（连小胶囊也收起），renderMode 归 NONE
        val stopped = sm.onVirtualDisplayDestroyed(2)
        assertFalse(stopped.windowExists)
        assertEquals(MirrorOverlayPresentationMode.HIDDEN, stopped.presentationMode)
        assertFalse(stopped.shouldAttachRenderer)
        assertNull(stopped.activeDisplayId)
        assertNull(stopped.bounds)
        assertEquals(MirrorOverlayDisplayPhase.DISPLAY_STOPPED, stopped.phase)
        assertEquals(MirrorOverlayRenderMode.NONE, stopped.renderMode)
        assertEquals("副屏已停止", stopped.statusText)

        // 即使协调器随后同步 activeDisplayId=null，也保持完全隐藏与 DISPLAY_STOPPED
        val syncedAfterDestroy = sm.sync(
            switchEnabled = true,
            overlayChannelEnabled = true,
            permissionStatus = OverlayPermissionStatus.GRANTED,
            activeDisplayId = null,
        )
        assertFalse(syncedAfterDestroy.windowExists)
        assertEquals(MirrorOverlayDisplayPhase.DISPLAY_STOPPED, syncedAfterDestroy.phase)

        // 8. 副屏 #5 重建 -> 自动再次弹出运行岛 -> 展开并首帧恢复
        val recreated = sm.onVirtualDisplayCreated(5)
        assertTrue(recreated.windowExists)
        assertEquals(MirrorOverlayPresentationMode.ISLAND, recreated.presentationMode)
        assertEquals(5, recreated.activeDisplayId)
        sm.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        sm.onRendererAttached(5, MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE)
        val hwDecode = sm.onFirstFrameRendered()
        assertEquals(MirrorOverlayDisplayPhase.RENDERING, hwDecode.phase)
        assertFalse(hwDecode.shouldShowPlaceholder)
        assertEquals("已连接·副屏#5", hwDecode.statusText)

        // 9. 尺寸档位循环：中 -> 大 -> 小 -> 中，拖动/缩放均限制在可用区内
        val (large, _) = sm.handleTouch(OverlayTouchTarget.SIZE_BUTTON, OverlayTouchAction.TAP)
        assertEquals(MirrorOverlaySizePreset.LARGE, large.bounds!!.sizePreset)
        val (small, _) = sm.handleTouch(OverlayTouchTarget.SIZE_BUTTON, OverlayTouchAction.TAP)
        assertEquals(MirrorOverlaySizePreset.SMALL, small.bounds!!.sizePreset)
        assertTrue(small.bounds!!.width < large.bounds!!.width)

        val (draggedFar, _) = sm.handleTouch(
            target = OverlayTouchTarget.HEADER_BAR,
            action = OverlayTouchAction.DRAG,
            deltaX = -5000,
            deltaY = -5000,
        )
        assertEquals(viewport.minX, draggedFar.bounds!!.x)
        assertEquals(viewport.minY, draggedFar.bounds!!.y)

        val (resizedHuge, _) = sm.handleTouch(
            target = OverlayTouchTarget.RESIZE_HANDLE,
            action = OverlayTouchAction.RESIZE_DRAG,
            deltaWidthPx = 5000,
        )
        assertTrue(resizedHuge.bounds!!.width <= viewport.maxAllowedWidthPx)
        assertTrue(resizedHuge.bounds!!.height <= viewport.usableHeight)

        // 10. 点击关闭按钮 -> 窗口销毁、开关归关
        val (closed, closeOutcome) = sm.handleTouch(OverlayTouchTarget.CLOSE_BUTTON, OverlayTouchAction.TAP)
        assertFalse(closed.windowExists)
        assertFalse(closed.switchEnabled)
        assertFalse(closed.shouldAttachRenderer)
        assertEquals(MirrorOverlayDisplayPhase.CLOSED, closed.phase)
        assertNull(closed.bounds)
        assertFalse(closeOutcome.forwardToVirtualDisplay)
    }

    @Test
    fun allOverlayTouchesAreHandledLocallyAndNeverForwardedToVirtualDisplay() {
        val sm = MirrorOverlayWindowStateMachine(viewport)
        sm.sync(
            switchEnabled = true,
            overlayChannelEnabled = true,
            permissionStatus = OverlayPermissionStatus.GRANTED,
            activeDisplayId = 2,
        )
        sm.onRendererAttached(2, MirrorOverlayRenderMode.DIRECT_GL_TEE)

        // 硬契约：构造 forwardToVirtualDisplay=true 必须直接抛异常
        assertThrowsIllegalArgument {
            OverlayTouchOutcome(
                handledLocally = false,
                localAction = "illegal_forward",
                forwardToVirtualDisplay = true,
            )
        }

        // 穷举所有目标 × 动作组合，确认绝无触摸转发
        OverlayTouchTarget.entries.forEach { target ->
            OverlayTouchAction.entries.forEach { action ->
                val outcome = MirrorOverlayTouchGuard.routeTouch(target, action)
                assertTrue("Expected handledLocally for $target/$action", outcome.handledLocally)
                assertFalse("Touch must NEVER forward for $target/$action", outcome.forwardToVirtualDisplay)

                if (target != OverlayTouchTarget.CLOSE_BUTTON) {
                    val (after, routed) = sm.handleTouch(target, action, deltaX = 12, deltaY = 16, deltaWidthPx = 20)
                    assertFalse(routed.forwardToVirtualDisplay)
                    assertEquals(0, after.forwardedTouchCount)
                }
            }
        }

        // 画面区点击与长按仅消费防误触
        val tapCanvas = MirrorOverlayTouchGuard.routeTouch(OverlayTouchTarget.VIDEO_CANVAS, OverlayTouchAction.TAP)
        assertEquals("consume_no_forward", tapCanvas.localAction)
        val longPressCanvas = MirrorOverlayTouchGuard.routeTouch(OverlayTouchTarget.VIDEO_CANVAS, OverlayTouchAction.LONG_PRESS)
        assertEquals("consume_no_forward", longPressCanvas.localAction)
    }

    @Test
    fun remoteOverlayAndFloatingActionsAreHardRejectedByActionPolicy() {
        val forbidden = listOf(
            "overlay.start",
            "overlay.stop",
            "overlay.enable",
            "overlay.toggle",
            "overlay_show",
            "floating.open",
            "floating_window.start",
            "display.overlay",
            "display.overlay_start",
            "display.overlay_stop",
            "shizuku.overlay_start",
            "mirror.overlay_start",
        )
        forbidden.forEach { action ->
            assertTrue("Expected MirrorSwitchPolicy rejection for $action", MirrorSwitchPolicy.isRemoteMirrorControlAction(action))
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
            assertTrue("Expected PolicyDecision.Reject for $action", decision is PolicyDecision.Reject)
            val reject = decision as PolicyDecision.Reject
            val expectedCode = if (action.contains('.')) ErrorCodes.ERR_UNSUPPORTED_ACTION else ErrorCodes.ERR_INVALID_PARAMS
            assertEquals("Unexpected errorCode for $action", expectedCode, reject.errorCode)
            assertTrue(reject.localRequiresApproval)
        }
    }

    @Test
    fun hybridBackendUsesDirectGlTeeFirstThenFallsBackToLocalPipeWithoutRelay() {
        var directShouldSucceed = true
        val directAttachCalls = AtomicInteger(0)
        val directDetachCalls = AtomicInteger(0)
        val pipeStartCalls = AtomicInteger(0)
        val pipeStopCalls = AtomicInteger(0)
        val relayCreated = AtomicInteger(0)
        val decoderCreated = AtomicInteger(0)
        var relayEnabled = false
        var permGranted = true
        val modes = mutableListOf<MirrorOverlayRenderMode>()
        val surface = OverlaySurfaceHandle(surface = "fake-surface", width = 420, height = 746)

        val pipeBackend = object : MirrorSessionBackend {
            override fun startMirror(displayId: Int, config: MirrorEncoderConfig, outputSink: MirrorOutputSink): MirrorBackendStartResult {
                pipeStartCalls.incrementAndGet()
                return MirrorBackendStartResult(started = true)
            }

            override fun stopMirror(displayId: Int?, reason: String) {
                pipeStopCalls.incrementAndGet()
            }
        }
        val hybrid = HybridMirrorSessionBackend(
            pipeBackend = pipeBackend,
            directOverlayBridge = object : DirectOverlaySurfaceBridge<String> {
                override fun attachOverlaySurface(displayId: Int, surface: String, width: Int, height: Int): ShizukuOperationResult<Boolean> {
                    directAttachCalls.incrementAndGet()
                    return ShizukuOperationResult.Success(directShouldSucceed)
                }

                override fun detachOverlaySurface(displayId: Int): ShizukuOperationResult<Boolean> {
                    directDetachCalls.incrementAndGet()
                    return ShizukuOperationResult.Success(true)
                }
            },
            overlayEnabledProvider = { true },
            relayPushEnabledProvider = { relayEnabled },
            overlayPermissionGrantedProvider = { permGranted },
            overlaySurfaceProvider = { surface },
            localDecoderSinkFactory = { _, _, _, _, _ ->
                decoderCreated.incrementAndGet()
                RecordingSink("decoder")
            },
            relaySinkFactory = MirrorSinkFactory { _, _ ->
                relayCreated.incrementAndGet()
                RecordingSink("relay")
            },
            onOverlayRenderModeChanged = { _, mode, _ -> modes += mode },
        )

        // 1. 权限未授且仅开悬浮窗 -> 不崩、不建管道、不建中继 Sink
        permGranted = false
        val deniedRes = hybrid.startMirror(2, MirrorEncoderConfig(), NoOpMirrorSink())
        assertFalse(deniedRes.started)
        assertTrue(deniedRes.error!!.contains("未授予悬浮窗权限"))
        assertEquals(0, directAttachCalls.get())
        assertEquals(0, pipeStartCalls.get())
        assertEquals(0, relayCreated.get())

        // 2. 权限授予后主选 Direct GL Tee：零编码管道、零中继 Sink
        permGranted = true
        val directRes = hybrid.startMirror(2, MirrorEncoderConfig(), NoOpMirrorSink())
        assertTrue(directRes.started)
        assertTrue(hybrid.isDirectOverlayActive())
        assertFalse(hybrid.isPipeRunning())
        assertEquals(MirrorOverlayRenderMode.DIRECT_GL_TEE, hybrid.currentRenderMode())
        assertEquals(0, pipeStartCalls.get())
        assertEquals(0, relayCreated.get())

        // 3. Direct GL Tee 不支持（如 Root ShellHelper）-> 自动降级本地管道硬件解码，仍零中继 Sink
        directShouldSucceed = false
        val fallbackRes = hybrid.onOverlaySurfaceAvailable(surface)!!
        assertTrue(fallbackRes.started)
        assertFalse(hybrid.isDirectOverlayActive())
        assertTrue(hybrid.isPipeRunning())
        assertEquals(MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE, hybrid.currentRenderMode())
        assertEquals(1, decoderCreated.get())
        assertEquals(1, pipeStartCalls.get())
        assertEquals(0, relayCreated.get())

        // 4. 再同时开启远端推流 -> 共用同一条 pipe，不重启第二路编码管道
        relayEnabled = true
        val bothRes = hybrid.reconcileChannels()!!
        assertTrue(bothRes.started)
        assertEquals(1, pipeStartCalls.get())
        assertEquals(1, relayCreated.get())

        // 5. 最小化销毁悬浮窗 Surface -> 停本地解码但保持远端推流不断流
        hybrid.onOverlaySurfaceDestroyed("minimized")
        assertEquals(MirrorOverlayRenderMode.NONE, hybrid.currentRenderMode())
        assertTrue(hybrid.isPipeRunning())
        assertEquals(0, pipeStopCalls.get())

        // 6. 总停 -> 释放一切
        hybrid.stopMirror(2, "manual")
        assertFalse(hybrid.isPipeRunning())
        assertEquals(1, pipeStopCalls.get())
        assertTrue(directDetachCalls.get() >= 1)
    }

    @Test
    fun compositeMirrorOutputSinkReplaysConfigIsolatesErrorsAndClosesAll() {
        val composite = CompositeMirrorOutputSink()
        val spsPps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42)
        val idr = byteArrayOf(0, 0, 0, 1, 0x65, 0x88.toByte())

        val badSink = RecordingSink("bad", failOnFrame = true)
        composite.putSink("bad", badSink)
        composite.onConfigData(spsPps, 0L)

        // 后加入的 Sink 自动补发 SPS/PPS
        val goodSink = RecordingSink("good")
        composite.putSink("good", goodSink)
        assertEquals(1, goodSink.configs.size)
        assertArrayEquals(spsPps, goodSink.configs[0])
        assertEquals(2, composite.activeSinkCount())

        // badSink 抛异常不影响 goodSink 正常收帧
        composite.onEncodedFrame(idr, 1_000L, isKeyFrame = true)
        assertEquals(1, goodSink.frames.size)
        assertTrue(goodSink.frames[0].first)
        assertArrayEquals(idr, goodSink.frames[0].second)

        composite.removeSink("bad", closeRemoved = true)
        assertTrue(badSink.closed.get())
        assertFalse(goodSink.closed.get())
        assertEquals(1, composite.activeSinkCount())

        composite.close()
        assertTrue(goodSink.closed.get())
        assertEquals(0, composite.activeSinkCount())
    }

    @Test
    fun virtualDisplaySessionSharesSingleGlTeeBetweenOverlayAndEncoder() {
        val events = mutableListOf<String>()
        val overlayTeeCreates = AtomicInteger(0)
        val encoderTeeCreates = AtomicInteger(0)
        val session = VirtualDisplayMirrorSessionCore<String>(
            boundDisplayId = 2,
            sourceWidth = 720,
            sourceHeight = 1280,
            primaryImageReaderSurface = "primary",
            attachDisplaySurface = { surf -> events += "display:$surf" },
            encoderFactory = { _, _ ->
                object : MirrorEncoderHandle<String> {
                    override val encodedFrameCount: Long = 0L
                    override val encodedBytes: Long = 0L
                    override val keyFrameCount: Long = 0L
                    override val lastKeyFrameTimestampUs: Long? = null
                    override fun start(): String {
                        events += "encoder.start"
                        return "enc_surface"
                    }

                    override fun requestKeyFrame(): Boolean = true
                    override fun release() {
                        events += "encoder.release"
                    }
                }
            },
            teeFactory = { _, _, _, _, _, _, _ ->
                encoderTeeCreates.incrementAndGet()
                throw AssertionError("Encoder must reuse existing overlay GL Tee")
            },
            overlayTeeFactory = { _, _, _, ovSurf, _, _, _ ->
                overlayTeeCreates.incrementAndGet()
                events += "overlayTee.create:$ovSurf"
                object : MirrorSurfaceTeeHandle<String> {
                    override fun start(): String {
                        events += "tee.start"
                        return "tee_in"
                    }

                    override fun attachPrimarySurface() {
                        events += "tee.attachPrimary"
                    }

                    override fun detachPrimarySurface() {
                        events += "tee.detachPrimary"
                    }

                    override fun attachEncoderSurface(surface: String, width: Int, height: Int, frameGate: H264FrameGate) {
                        events += "tee.attachEncoder:$surface"
                    }

                    override fun detachEncoderSurface() {
                        events += "tee.detachEncoder"
                    }

                    override fun detachOverlaySurface() {
                        events += "tee.detachOverlay"
                    }

                    override fun release() {
                        events += "tee.release"
                    }
                }
            },
        )

        // 先启动本地悬浮窗直显：不建编码器，只建 1 个 GL Tee
        assertTrue(session.attachOverlaySurface(2, "ov_surface", 360, 640))
        assertTrue(session.isOverlayAttached())
        assertFalse(session.isRunning())
        assertEquals(1, overlayTeeCreates.get())
        assertEquals(0, encoderTeeCreates.get())

        // 再启动远端编码：共用同一个 GL Tee，仅追加 encoder EGLSurface
        assertTrue(session.start(2, MirrorEncoderConfig(), RecordingSink("relay")))
        assertTrue(session.isRunning())
        assertEquals(0, encoderTeeCreates.get())
        assertTrue(events.contains("tee.attachEncoder:enc_surface"))

        // 停止编码：仅卸 encoder EGLSurface，不断开悬浮窗 GL Tee
        session.stop("relay_off")
        assertFalse(session.isRunning())
        assertTrue(session.isOverlayAttached())
        assertTrue(events.contains("tee.detachEncoder"))
        assertFalse(events.contains("tee.release"))

        // 最后解绑悬浮窗：完整反序恢复 primary
        session.detachOverlaySurface("overlay_off")
        assertFalse(session.isOverlayAttached())
        assertTrue(events.contains("tee.detachPrimary"))
        assertTrue(events.last() == "tee.release")
    }

    @Test
    fun retryNowIfNeededRecoversImmediatelyAfterPermissionGrantedAndBackoffExhausted() {
        var nowMs = 1_000L
        var permGranted = false
        val attempts = AtomicInteger(0)
        val backend = object : MirrorSessionBackend {
            override fun startMirror(displayId: Int, config: MirrorEncoderConfig, outputSink: MirrorOutputSink): MirrorBackendStartResult {
                attempts.incrementAndGet()
                return if (permGranted) {
                    MirrorBackendStartResult(started = true)
                } else {
                    MirrorBackendStartResult(started = false, error = OverlayPermissionGuideSpec.STATUS_DENIED_SUMMARY)
                }
            }

            override fun stopMirror(displayId: Int?, reason: String) = Unit
        }
        val coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(initialEnabled = false),
            backend = backend,
            activeVirtualDisplayProvider = { 2 },
            nowMsProvider = { nowMs },
        )

        coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(MirrorRuntimePhase.ERROR, coordinator.currentState().runtimePhase)

        // 消耗完 4 次自动退避重试
        MirrorSwitchCoordinator.RETRY_BACKOFF_MS.forEach { delayMs ->
            nowMs += delayMs
            assertTrue(coordinator.retryIfNeeded())
        }
        assertNull(coordinator.nextRetryDelayMs())
        assertFalse(coordinator.retryIfNeeded())

        // 用户授权返回后调用 retryNowIfNeeded() 立刻恢复 RUNNING
        permGranted = true
        assertTrue(coordinator.retryNowIfNeeded())
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.currentState().runtimePhase)
        assertEquals(2, coordinator.currentState().activeDisplayId)
        assertNull(coordinator.currentState().lastError)
    }

    @Test
    fun syncReentrantUpdateOverlayStatusDoesNotOverwriteActiveDisplayIdOrEmitStaleSnapshot() {
        val emitted = mutableListOf<MirrorSwitchState>()
        lateinit var coordinator: MirrorSwitchCoordinator
        val backend = object : MirrorSessionBackend {
            override fun startMirror(displayId: Int, config: MirrorEncoderConfig, outputSink: MirrorOutputSink): MirrorBackendStartResult {
                // 模拟 startMirror 内部同步回调 updateOverlayStatus(displayId = null)
                coordinator.updateOverlayStatus(
                    permissionGranted = true,
                    renderMode = MirrorOverlayRenderMode.DIRECT_GL_TEE,
                    error = null,
                    displayId = null,
                )
                return MirrorBackendStartResult(started = true)
            }

            override fun stopMirror(displayId: Int?, reason: String) = Unit
        }
        coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(initialEnabled = false),
            backend = backend,
            activeVirtualDisplayProvider = { 7 },
            onStateChanged = { emitted += it },
        )

        emitted.clear()
        val running = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(MirrorRuntimePhase.RUNNING, running.runtimePhase)
        assertEquals(7, running.activeDisplayId)
        assertEquals(MirrorOverlayRenderMode.DIRECT_GL_TEE, running.overlayRenderMode)
        assertEquals(true, running.overlayPermissionGranted)
        // 重入期间不发射中间态旧快照，最终仅发射一次完整 RUNNING 快照
        assertEquals(1, emitted.size)
        assertEquals(7, emitted[0].activeDisplayId)
        assertEquals(MirrorRuntimePhase.RUNNING, emitted[0].runtimePhase)
    }

    @Test
    fun connectingTimeoutReportsRealDiagnosticReasonSurvivesSyncAndRecoversOnFirstFrame() {
        // 1. Surface 未就绪
        var nowMs = 1_000L
        val smNoSurface = MirrorOverlayWindowStateMachine(viewport = viewport, nowMsProvider = { nowMs })
        smNoSurface.sync(true, true, OverlayPermissionStatus.GRANTED, activeDisplayId = 2)
        smNoSurface.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        nowMs += 7_999L
        assertFalse(smNoSurface.checkConnectingTimeout(nowMs).connectingTimedOut)
        nowMs += 1L
        val noSurfaceTimeout = smNoSurface.checkConnectingTimeout(nowMs)
        assertTrue(noSurfaceTimeout.connectingTimedOut)
        assertEquals(MirrorOverlayDisplayPhase.ERROR, noSurfaceTimeout.phase)
        assertTrue(noSurfaceTimeout.statusText.contains("Surface未就绪"))

        // 常规 sync(lastError = null) 不得冲掉超时诊断
        val afterSync = smNoSurface.sync(true, true, OverlayPermissionStatus.GRANTED, activeDisplayId = 2, lastError = null)
        assertTrue(afterSync.connectingTimedOut)
        assertEquals(MirrorOverlayDisplayPhase.ERROR, afterSync.phase)
        assertTrue(afterSync.statusText.contains("Surface未就绪"))

        // 超时后首帧到达自动恢复 RENDERING 并撤遮罩
        val recovered = smNoSurface.onFirstFrameRendered()
        assertFalse(recovered.connectingTimedOut)
        assertEquals(MirrorOverlayDisplayPhase.RENDERING, recovered.phase)
        assertFalse(recovered.shouldShowPlaceholder)
        assertNull(recovered.lastError)
        assertEquals("已连接·副屏#2", recovered.statusText)

        // 2. backendLastError 优先展示真实错误
        var now2 = 10_000L
        val smErr = MirrorOverlayWindowStateMachine(viewport = viewport, nowMsProvider = { now2 })
        smErr.sync(true, true, OverlayPermissionStatus.GRANTED, activeDisplayId = 3)
        smErr.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        smErr.onSurfaceReady()
        now2 += 8_000L
        val errTimeout = smErr.checkConnectingTimeout(now2, backendLastError = "EGL_BAD_SURFACE")
        assertTrue(errTimeout.statusText.contains("EGL_BAD_SURFACE"))

        // 3. 已挂载未产帧
        var now3 = 20_000L
        val smAttached = MirrorOverlayWindowStateMachine(viewport = viewport, nowMsProvider = { now3 })
        smAttached.sync(true, true, OverlayPermissionStatus.GRANTED, activeDisplayId = 4)
        smAttached.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        smAttached.onSurfaceReady()
        smAttached.onRendererAttached(4, MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE)
        now3 += 8_000L
        val attachedTimeout = smAttached.checkConnectingTimeout(now3)
        assertTrue(attachedTimeout.statusText.contains("已挂载未产帧（本地解码）"))

        // 4. 渲染通道尚未挂载
        var now4 = 30_000L
        val smUnattached = MirrorOverlayWindowStateMachine(viewport = viewport, nowMsProvider = { now4 })
        smUnattached.sync(true, true, OverlayPermissionStatus.GRANTED, activeDisplayId = 5)
        smUnattached.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        smUnattached.onSurfaceReady()
        now4 += 8_000L
        val unattachedTimeout = smUnattached.checkConnectingTimeout(now4)
        assertTrue(unattachedTimeout.statusText.contains("渲染通道尚未挂载"))
    }

    @Test
    fun runtimeIslandVisibilityDockingStyleAndSensitiveConfirmationLockWork() {
        // 尺寸令牌：215×40dp，底部五分之一默认位置
        assertEquals(215f, RuntimeIslandStyle.WIDTH_DP, 0.01f)
        assertEquals(40f, RuntimeIslandStyle.HEIGHT_DP, 0.01f)
        assertEquals(0.2f, RuntimeIslandStyle.BOTTOM_POSITION_FRACTION, 0.001f)
        assertEquals(
            (1080 - 260) / 2,
            RuntimeIslandPosition.defaultLeftPx(screenWidthPx = 1080, islandWidthPx = 260),
        )
        assertEquals(
            (2400 * 0.8f - 84 / 2f).toInt(),
            RuntimeIslandPosition.defaultTopPx(screenHeightPx = 2400, islandHeightPx = 84),
        )

        // 纯可见性规则
        assertTrue(RuntimeOverlayVisibility.shouldShow(true, true, false, false, false))
        assertFalse(RuntimeOverlayVisibility.shouldShow(false, true, false, false, false))
        assertFalse(RuntimeOverlayVisibility.shouldShow(true, false, false, false, false))
        assertFalse(RuntimeOverlayVisibility.shouldShow(true, true, true, false, false))
        assertFalse(RuntimeOverlayVisibility.shouldShow(true, true, false, true, false))
        assertFalse(RuntimeOverlayVisibility.shouldShow(true, true, false, false, true))

        // 多 Activity 前台追踪不因旧 Activity onPause 误清
        val tracker = RuntimeForegroundActivities<String>()
        assertTrue(tracker.resume("A", onMainDisplay = true))
        assertTrue(tracker.resume("B", onMainDisplay = true))
        assertTrue(tracker.remove("A"))
        assertTrue(tracker.isInForeground())
        assertFalse(tracker.remove("B"))
        assertFalse(tracker.isInForeground())

        // 状态机：前台与敏感确认期间完全隐藏且禁止岛交互绕过
        val sm = MirrorOverlayWindowStateMachine(viewport)
        sm.sync(true, true, OverlayPermissionStatus.GRANTED, activeDisplayId = 2)
        assertTrue(sm.currentState().windowExists)

        val fgHidden = sm.onHostForegroundChanged(true)
        assertFalse(fgHidden.windowExists)
        assertEquals(MirrorOverlayPresentationMode.HIDDEN, fgHidden.presentationMode)
        assertTrue(sm.onHostForegroundChanged(false).windowExists)

        val sensHidden = sm.onSensitiveConfirmationChanged(true)
        assertFalse(sensHidden.windowExists)
        assertEquals(MirrorOverlayPresentationMode.HIDDEN, sensHidden.presentationMode)
        val (_, blockedOutcome) = sm.handleTouch(OverlayTouchTarget.ISLAND_STOP_BUTTON, OverlayTouchAction.TAP)
        assertEquals("blocked_sensitive_confirmation", blockedOutcome.localAction)
        assertFalse(blockedOutcome.forwardToVirtualDisplay)
        assertTrue(sm.currentState().switchEnabled)
        assertTrue(sm.onSensitiveConfirmationChanged(false).windowExists)

        // 贴边折叠与轻点展开回完整胶囊
        val (draggedLeft, _) = sm.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.DRAG, deltaX = -1000, deltaY = 0)
        assertEquals(0, draggedLeft.bounds!!.x)
        val (folded, _) = sm.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.DRAG_END)
        assertTrue(folded.isEdgeFolded)
        assertEquals(RuntimeIslandDocking.Edge.LEFT, folded.bounds!!.dockedEdge)
        val (unfolded, unfoldOutcome) = sm.handleTouch(OverlayTouchTarget.MINIMIZED_PILL, OverlayTouchAction.TAP)
        assertEquals("unfold_pill", unfoldOutcome.localAction)
        assertFalse(unfolded.isEdgeFolded)
        assertTrue(unfolded.isMinimized)
        assertEquals(viewport.pillWidthPx, unfolded.bounds!!.width)

        // Coordinator：敏感确认中禁止运行岛暂停/停止绕过；正常情况下暂停不销虚拟屏
        var sensitiveActive = false
        val stoppedIds = mutableListOf<Int?>()
        val coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(initialEnabled = false),
            backend = object : MirrorSessionBackend {
                override fun startMirror(displayId: Int, config: MirrorEncoderConfig, outputSink: MirrorOutputSink) =
                    MirrorBackendStartResult(started = true)
                override fun stopMirror(displayId: Int?, reason: String) {
                    stoppedIds += displayId
                }
            },
            activeVirtualDisplayProvider = { 9 },
            sensitiveConfirmationActiveProvider = { sensitiveActive },
        )
        coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.currentState().runtimePhase)
        sensitiveActive = true
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.togglePause(MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY).runtimePhase)
        assertTrue(coordinator.disable(source = MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY).enabled)
        sensitiveActive = false
        val paused = coordinator.togglePause(MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY)
        assertEquals(MirrorRuntimePhase.PAUSED, paused.runtimePhase)
        assertEquals(9, paused.activeDisplayId)
        assertEquals(listOf<Int?>(9), stoppedIds)
        val resumed = coordinator.togglePause(MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY)
        assertEquals(MirrorRuntimePhase.RUNNING, resumed.runtimePhase)
        assertEquals(9, resumed.activeDisplayId)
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
