package io.github.wonceylan.wishghost.mirror

import android.view.Surface
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 悬浮窗渲染 Surface 描述（泛型化以便纯 JVM 单测注入伪 Surface）。
 */
data class OverlaySurfaceHandle<S>(
    val surface: S,
    val width: Int,
    val height: Int,
)

/**
 * 直连 GL Tee 悬浮窗 Surface 跨进程适配器（默认委托 ShizukuMirrorIpcBridge，单测可注入假实现）。
 */
interface DirectOverlaySurfaceBridge<S> {
    fun attachOverlaySurface(displayId: Int, surface: S, width: Int, height: Int): ShizukuOperationResult<Boolean>
    fun detachOverlaySurface(displayId: Int): ShizukuOperationResult<Boolean>
}

class AndroidDirectOverlaySurfaceBridge(
    private val ipcBridge: ShizukuMirrorIpcBridge = DefaultShizukuMirrorIpcBridge,
) : DirectOverlaySurfaceBridge<Surface> {
    override fun attachOverlaySurface(
        displayId: Int,
        surface: Surface,
        width: Int,
        height: Int,
    ): ShizukuOperationResult<Boolean> =
        ipcBridge.attachMirrorOverlaySurface(displayId, surface, width, height)

    override fun detachOverlaySurface(displayId: Int): ShizukuOperationResult<Boolean> =
        ipcBridge.detachMirrorOverlaySurface(displayId)
}

/**
 * 混合围观镜像会话后端（同时支持「手机主屏悬浮窗本地直渲染」与「可选远端 H.264 加密推流」）：
 *
 * 选型与运行策略：
 * 1. **主选本地直显（Direct GL Tee 1分3）**：当开启悬浮窗且存在已就绪的悬浮窗 Surface 时，
 *    优先经 AIDL 将 Surface 传给 UserService 挂载至 `VirtualDisplaySurfaceTee` 第三路输出，
 *    GPU 直接视口绘制到悬浮窗（零编解码、零管道拷贝、最低延迟）。
 * 2. **自动降级本地解码（Local Pipe + 硬件 MediaCodec 解码）**：若 `attachOverlaySurface` 返回 false
 *    （典型场景：uid=0 Root 降权 `ShellDisplayHelperMain` 无法跨 Unix Socket 传 Binder Surface，
 *    或 OEM SELinux 限制跨进程 Surface），自动回退到本机 `ParcelFileDescriptor` 管道 + 本机硬件
 *    H.264 解码直出悬浮窗 Surface——**仍不走盲中继、不加密、不 Base64、零网络流量**。
 * 3. **与远端 H.264 推流独立/共存**：
 *    - 仅悬浮窗开（默认）：绝不创建 `RelayMirrorSink`（零加密、零网络）；
 *    - 仅推流开：不挂载悬浮窗 Surface，保持既有 0.5.7 H.264 盲中继推流链路；
 *    - 两者同开：直显模式下共用同一 GL Tee（1 进 3 出）；降级模式下通过 `CompositeMirrorOutputSink`
 *      共用同一路编码器与本地管道（单编码、单管道扇出）。
 * 4. **关着与最小化零开销**：未开启或最小化释放 Surface 时不创建/持有编码器、解码器、EGL 或管道。
 */
class HybridMirrorSessionBackend<S>(
    private val pipeBackend: MirrorSessionBackend,
    private val directOverlayBridge: DirectOverlaySurfaceBridge<S>,
    private val overlayEnabledProvider: () -> Boolean,
    private val relayPushEnabledProvider: () -> Boolean,
    private val overlayPermissionGrantedProvider: () -> Boolean,
    private val overlaySurfaceProvider: () -> OverlaySurfaceHandle<S>?,
    private val localDecoderSinkFactory: (
        displayId: Int,
        config: MirrorEncoderConfig,
        surfaceHandle: OverlaySurfaceHandle<S>,
        onFirstFrame: () -> Unit,
        onError: (Throwable) -> Unit,
    ) -> MirrorOutputSink,
    private val relaySinkFactory: MirrorSinkFactory,
    private val onOverlayRenderModeChanged: (displayId: Int?, mode: MirrorOverlayRenderMode, error: String?) -> Unit = { _, _, _ -> },
    private val onOverlayFirstFrame: (displayId: Int) -> Unit = {},
    private val onRequestPipeKeyFrame: (displayId: Int) -> Unit = {},
) : MirrorSessionBackend {

    private val lock = Any()

    @Volatile
    private var activeDisplayId: Int? = null

    @Volatile
    private var activeConfig: MirrorEncoderConfig? = null

    @Volatile
    private var directOverlayActive: Boolean = false

    @Volatile
    private var pipeRunning: Boolean = false

    @Volatile
    private var compositeSink: CompositeMirrorOutputSink? = null

    @Volatile
    private var currentRenderMode: MirrorOverlayRenderMode = MirrorOverlayRenderMode.NONE

    private val externalStopInProgress = AtomicBoolean(false)

    fun currentRenderMode(): MirrorOverlayRenderMode = currentRenderMode

    fun isDirectOverlayActive(): Boolean = directOverlayActive

    fun isPipeRunning(): Boolean = pipeRunning

    override fun startMirror(
        displayId: Int,
        config: MirrorEncoderConfig,
        outputSink: MirrorOutputSink,
    ): MirrorBackendStartResult {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        config.validate()
        // HybridBackend 按当前通道开关自行管理 RelaySink / LocalDecoderSink，关闭协调器传入的占位 Sink
        runCatching { outputSink.close() }

        val wantOverlay = overlayEnabledProvider()
        val hasPerm = overlayPermissionGrantedProvider()
        val wantRelay = relayPushEnabledProvider()

        if (!wantOverlay && !wantRelay) {
            return MirrorBackendStartResult(
                started = false,
                error = "悬浮窗与远端推流通道均已关闭，请至少开启一项",
            )
        }
        if (wantOverlay && !hasPerm && !wantRelay) {
            onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.NONE, OverlayPermissionGuideSpec.STATUS_SWITCH_ON_WITHOUT_PERMISSION)
            return MirrorBackendStartResult(
                started = false,
                error = OverlayPermissionGuideSpec.STATUS_DENIED_SUMMARY,
            )
        }

        synchronized(lock) {
            if (activeDisplayId != null && activeDisplayId != displayId) {
                stopAllLocked(activeDisplayId, "switch_display")
            }
            activeDisplayId = displayId
            activeConfig = config
            return reconcileActiveChannelsLocked(displayId, config)
        }
    }

    /**
     * 悬浮窗 Surface 就绪（刚弹出、展开或尺寸变化）时调用：
     * - 若当前有活跃虚拟副屏（displayId > 0），立即挂载直显或本地解码通道；
     * - 绝不接受主屏或未开启状态。
     */
    fun onOverlaySurfaceAvailable(surfaceHandle: OverlaySurfaceHandle<S>): MirrorBackendStartResult? {
        synchronized(lock) {
            val displayId = activeDisplayId ?: return null
            val config = activeConfig ?: return null
            if (!overlayEnabledProvider() || !overlayPermissionGrantedProvider()) return null
            return attachOrUpdateOverlayLocked(displayId, config, surfaceHandle)
        }
    }

    /**
     * 悬浮窗 Surface 销毁（最小化或窗口关闭）时调用：
     * - 立即卸载直显 Surface 或关闭本地解码器；
     * - 若远端推流未开，同步停掉本地管道释放编码器与 GL Tee（最小化省电零渲染开销）；
     * - 若远端推流仍开，仅摘除本地解码子 Sink，保持远端推流不断流。
     */
    fun onOverlaySurfaceDestroyed(reason: String = "overlay_surface_destroyed") {
        synchronized(lock) {
            val displayId = activeDisplayId
            if (directOverlayActive && displayId != null) {
                runCatching { directOverlayBridge.detachOverlaySurface(displayId) }
                directOverlayActive = false
            }
            val composite = compositeSink
            if (composite != null) {
                composite.removeSink(SINK_KEY_OVERLAY, closeRemoved = true)
                if (composite.activeSinkCount() == 0 && pipeRunning) {
                    runCatching { pipeBackend.stopMirror(displayId, reason) }
                    runCatching { composite.close() }
                    compositeSink = null
                    pipeRunning = false
                }
            }
            currentRenderMode = MirrorOverlayRenderMode.NONE
            onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.NONE, null)
        }
    }

    /**
     * 动态同步通道配置变更（如用户保持总开关开启，实时勾选/取消「主屏悬浮窗」或「远端 H.264 推流」）。
     */
    fun reconcileChannels(): MirrorBackendStartResult? = synchronized(lock) {
        val displayId = activeDisplayId ?: return@synchronized null
        val config = activeConfig ?: return@synchronized null
        reconcileActiveChannelsLocked(displayId, config)
    }

    override fun stopMirror(displayId: Int?, reason: String) {
        if (!externalStopInProgress.compareAndSet(false, true)) return
        try {
            synchronized(lock) {
                val targetId = displayId ?: activeDisplayId
                stopAllLocked(targetId, reason)
                activeDisplayId = null
                activeConfig = null
            }
        } finally {
            externalStopInProgress.set(false)
        }
    }

    private fun reconcileActiveChannelsLocked(
        displayId: Int,
        config: MirrorEncoderConfig,
    ): MirrorBackendStartResult {
        val wantOverlay = overlayEnabledProvider() && overlayPermissionGrantedProvider()
        val wantRelay = relayPushEnabledProvider()

        if (!wantOverlay) {
            if (directOverlayActive) {
                runCatching { directOverlayBridge.detachOverlaySurface(displayId) }
                directOverlayActive = false
            }
            compositeSink?.removeSink(SINK_KEY_OVERLAY, closeRemoved = true)
            currentRenderMode = MirrorOverlayRenderMode.NONE
            onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.NONE, null)
        }

        if (!wantRelay) {
            compositeSink?.removeSink(SINK_KEY_RELAY, closeRemoved = true)
            if (pipeRunning && (compositeSink?.activeSinkCount() ?: 0) == 0) {
                runCatching { pipeBackend.stopMirror(displayId, "relay_channel_disabled") }
                runCatching { compositeSink?.close() }
                compositeSink = null
                pipeRunning = false
            }
        }

        var overlayOk = false
        var overlayErr: String? = null
        if (wantOverlay) {
            val surfaceHandle = overlaySurfaceProvider()
            if (surfaceHandle != null) {
                val res = attachOrUpdateOverlayLocked(displayId, config, surfaceHandle)
                overlayOk = res.started
                overlayErr = res.error
            } else {
                // 悬浮窗已创建但 TextureView 尚未完成首次布局回调，标记就绪等待 onOverlaySurfaceAvailable
                overlayOk = true
                currentRenderMode = MirrorOverlayRenderMode.NONE
            }
        }

        var relayOk = false
        var relayErr: String? = null
        if (wantRelay) {
            val res = ensureRelaySinkAttachedLocked(displayId, config)
            relayOk = res.started
            relayErr = res.error
        }

        return when {
            (wantOverlay && overlayOk) || (wantRelay && relayOk) -> MirrorBackendStartResult(started = true)
            else -> MirrorBackendStartResult(
                started = false,
                error = overlayErr ?: relayErr ?: "镜像通道未就绪",
            )
        }
    }

    private fun attachOrUpdateOverlayLocked(
        displayId: Int,
        config: MirrorEncoderConfig,
        surfaceHandle: OverlaySurfaceHandle<S>,
    ): MirrorBackendStartResult {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        // 1) 主选路径：Direct GL Tee 3-way Surface（零编解码、零拷贝、最低延迟）
        val directRes = runCatching {
            directOverlayBridge.attachOverlaySurface(
                displayId = displayId,
                surface = surfaceHandle.surface,
                width = surfaceHandle.width,
                height = surfaceHandle.height,
            )
        }.getOrNull()

        if (directRes is ShizukuOperationResult.Success && directRes.value) {
            directOverlayActive = true
            // 若此前跑着本地管道解码器则卸载，避免重复消费
            compositeSink?.removeSink(SINK_KEY_OVERLAY, closeRemoved = true)
            if (pipeRunning && (compositeSink?.activeSinkCount() ?: 0) == 0) {
                runCatching { pipeBackend.stopMirror(displayId, "upgraded_to_direct_gl_tee") }
                runCatching { compositeSink?.close() }
                compositeSink = null
                pipeRunning = false
            }
            currentRenderMode = MirrorOverlayRenderMode.DIRECT_GL_TEE
            onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.DIRECT_GL_TEE, null)
            return MirrorBackendStartResult(started = true)
        }

        // 2) 自动无缝降级：本地 PFD 管道 + 本地硬件 H.264 解码直出悬浮窗（零中继、零加密、零流量）
        if (directOverlayActive) {
            runCatching { directOverlayBridge.detachOverlaySurface(displayId) }
            directOverlayActive = false
        }

        val decoderSink = try {
            localDecoderSinkFactory(
                displayId,
                config,
                surfaceHandle,
                {
                    currentRenderMode = MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE
                    onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE, null)
                    onOverlayFirstFrame(displayId)
                },
                { err ->
                    onOverlayRenderModeChanged(
                        displayId,
                        MirrorOverlayRenderMode.NONE,
                        "本地解码异常: ${err.message ?: err.javaClass.simpleName}",
                    )
                },
            )
        } catch (t: Throwable) {
            val err = "初始化本地 H.264 解码器失败: ${t.message ?: t.javaClass.simpleName}"
            currentRenderMode = MirrorOverlayRenderMode.NONE
            onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.NONE, err)
            return MirrorBackendStartResult(started = false, error = err)
        }

        val pipeRes = ensurePipeWithChildSinkLocked(displayId, config, SINK_KEY_OVERLAY, decoderSink)
        if (pipeRes.started) {
            currentRenderMode = MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE
            onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE, null)
            // 请求一帧立即 IDR 加速首帧出图
            runCatching { onRequestPipeKeyFrame(displayId) }
        } else {
            runCatching { decoderSink.close() }
            currentRenderMode = MirrorOverlayRenderMode.NONE
            onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.NONE, pipeRes.error)
        }
        return pipeRes
    }

    private fun ensureRelaySinkAttachedLocked(
        displayId: Int,
        config: MirrorEncoderConfig,
    ): MirrorBackendStartResult {
        val existingComposite = compositeSink
        if (pipeRunning && existingComposite != null && existingComposite.hasSink(SINK_KEY_RELAY)) {
            return MirrorBackendStartResult(started = true)
        }
        val relaySink = relaySinkFactory.createSink(displayId, config)
        val res = ensurePipeWithChildSinkLocked(displayId, config, SINK_KEY_RELAY, relaySink)
        if (!res.started) {
            runCatching { relaySink.close() }
        }
        return res
    }

    private fun ensurePipeWithChildSinkLocked(
        displayId: Int,
        config: MirrorEncoderConfig,
        sinkKey: String,
        childSink: MirrorOutputSink,
    ): MirrorBackendStartResult {
        if (pipeRunning && compositeSink != null) {
            compositeSink!!.putSink(sinkKey, childSink)
            return MirrorBackendStartResult(started = true)
        }
        val composite = CompositeMirrorOutputSink()
        composite.putSink(sinkKey, childSink)
        val res = pipeBackend.startMirror(displayId, config, composite)
        if (res.started) {
            compositeSink = composite
            pipeRunning = true
        } else {
            runCatching { composite.close() }
            compositeSink = null
            pipeRunning = false
        }
        return res
    }

    private fun stopAllLocked(displayId: Int?, reason: String) {
        if (directOverlayActive && displayId != null) {
            runCatching { directOverlayBridge.detachOverlaySurface(displayId) }
            directOverlayActive = false
        }
        if (pipeRunning) {
            runCatching { pipeBackend.stopMirror(displayId, reason) }
            pipeRunning = false
        }
        runCatching { compositeSink?.close() }
        compositeSink = null
        currentRenderMode = MirrorOverlayRenderMode.NONE
        onOverlayRenderModeChanged(displayId, MirrorOverlayRenderMode.NONE, null)
    }

    companion object {
        internal const val SINK_KEY_OVERLAY = "local_overlay"
        internal const val SINK_KEY_RELAY = "relay_push"
    }
}
