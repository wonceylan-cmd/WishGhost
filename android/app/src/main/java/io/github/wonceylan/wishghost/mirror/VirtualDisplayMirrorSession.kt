package io.github.wonceylan.wishghost.mirror

import android.util.Log
import android.view.Surface
import java.io.File

internal interface MirrorEncoderHandle<S> {
    val encodedFrameCount: Long
    val encodedBytes: Long
    val keyFrameCount: Long
    val lastKeyFrameTimestampUs: Long?
    fun start(): S
    fun requestKeyFrame(): Boolean
    fun release()
}

internal interface MirrorSurfaceTeeHandle<S> {
    fun start(): S
    fun attachPrimarySurface()
    fun detachPrimarySurface()
    fun attachEncoderSurface(surface: S, width: Int, height: Int, frameGate: H264FrameGate) {}
    fun detachEncoderSurface() {}
    fun attachOverlaySurface(surface: S, width: Int, height: Int) {}
    fun detachOverlaySurface() {}
    fun release()
}

/**
 * 单个虚拟副屏的镜像会话编排器（实现 [MirrorController] 接口，供包二/包三接入）。
 *
 * 生命周期与安全保证：
 * - 默认状态 [MirrorSessionState.OFF]，未调用 [start] 前不创建编码器、GL Tee 或后台线程；
 * - 硬拒绝 displayId <= 0（主屏画面永不进入镜像通道）；
 * - start() 避免 BufferQueue 单生产者冲突：先建编码器路 EGLSurface 与 Tee 输入 Surface，
 *   再先 attachDisplaySurface(teeInputSurface) 切走 VirtualDisplay，最后 attachPrimarySurface()
 *   对 primarySurface 创建 eglPrimarySurface（失败回滚切回 primary）；
 * - stop() 幂等且反序：先 detachPrimarySurface() 销毁 eglPrimarySurface 释放占用，
 *   再 attachDisplaySurface(primaryImageReaderSurface) 恢复截图直连，最后释放 Tee/编码器/Sink。
 */
class VirtualDisplayMirrorSession(
    boundDisplayId: Int,
    sourceWidth: Int,
    sourceHeight: Int,
    primaryImageReaderSurface: Surface,
    attachDisplaySurface: (Surface) -> Unit,
) : MirrorController {

    private val core = VirtualDisplayMirrorSessionCore<Surface>(
        boundDisplayId = boundDisplayId,
        sourceWidth = sourceWidth,
        sourceHeight = sourceHeight,
        primaryImageReaderSurface = primaryImageReaderSurface,
        attachDisplaySurface = attachDisplaySurface,
        encoderFactory = { config, sink -> MirrorH264Encoder(config = config, outputSink = sink) },
        teeFactory = { srcW, srcH, primary, encoderSurf, cfg, gate, onErr ->
            VirtualDisplaySurfaceTee(
                sourceWidth = srcW,
                sourceHeight = srcH,
                primarySurface = primary,
                primaryWidth = srcW,
                primaryHeight = srcH,
                initialEncoderSurface = encoderSurf,
                initialEncoderWidth = cfg.width,
                initialEncoderHeight = cfg.height,
                initialFrameGate = gate,
                onError = onErr,
            )
        },
        overlayTeeFactory = { srcW, srcH, primary, overlaySurf, ovW, ovH, onErr ->
            VirtualDisplaySurfaceTee(
                sourceWidth = srcW,
                sourceHeight = srcH,
                primarySurface = primary,
                primaryWidth = srcW,
                primaryHeight = srcH,
                initialOverlaySurface = overlaySurf,
                initialOverlayWidth = ovW,
                initialOverlayHeight = ovH,
                onError = onErr,
            )
        },
    )

    override fun isRunning(): Boolean = core.isRunning()

    fun isOverlayAttached(): Boolean = core.isOverlayAttached()

    fun attachOverlaySurface(displayId: Int, overlaySurface: Surface, width: Int, height: Int): Boolean =
        core.attachOverlaySurface(displayId, overlaySurface, width, height)

    fun detachOverlaySurface(reason: String = "overlay_detached") =
        core.detachOverlaySurface(reason)

    fun stopAll(reason: String = "virtual_display_release") =
        core.stopAll(reason)

    override fun start(
        displayId: Int,
        config: MirrorEncoderConfig,
        outputSink: MirrorOutputSink,
    ): Boolean = core.start(displayId, config, outputSink)

    override fun startToLocalFile(
        displayId: Int,
        outputFile: File,
        config: MirrorEncoderConfig,
    ): Boolean = core.startToLocalFile(displayId, outputFile, config)

    override fun stop(reason: String) = core.stop(reason)

    override fun requestKeyFrame(): Boolean = core.requestKeyFrame()

    override fun snapshot(): MirrorSessionSnapshot = core.snapshot()
}

internal class VirtualDisplayMirrorSessionCore<S>(
    private val boundDisplayId: Int,
    private val sourceWidth: Int,
    private val sourceHeight: Int,
    private val primaryImageReaderSurface: S,
    private val attachDisplaySurface: (S) -> Unit,
    private val encoderFactory: (MirrorEncoderConfig, MirrorOutputSink) -> MirrorEncoderHandle<S>,
    private val teeFactory: (
        sourceWidth: Int,
        sourceHeight: Int,
        primarySurface: S,
        encoderSurface: S,
        config: MirrorEncoderConfig,
        frameGate: H264FrameGate,
        onError: (Throwable) -> Unit,
    ) -> MirrorSurfaceTeeHandle<S>,
    private val overlayTeeFactory: ((
        sourceWidth: Int,
        sourceHeight: Int,
        primarySurface: S,
        overlaySurface: S,
        overlayWidth: Int,
        overlayHeight: Int,
        onError: (Throwable) -> Unit,
    ) -> MirrorSurfaceTeeHandle<S>)? = null,
) : MirrorController {

    private val lock = Any()

    @Volatile
    private var state: MirrorSessionState = MirrorSessionState.OFF

    @Volatile
    private var overlayAttached: Boolean = false

    @Volatile
    private var activeConfig: MirrorEncoderConfig? = null

    @Volatile
    private var activeEncoder: MirrorEncoderHandle<S>? = null

    @Volatile
    private var activeTee: MirrorSurfaceTeeHandle<S>? = null

    @Volatile
    private var activeSink: MirrorOutputSink? = null

    @Volatile
    private var activeFrameGate: H264FrameGate? = null

    @Volatile
    private var outputPath: String? = null

    @Volatile
    private var lastStopReason: String? = null

    @Volatile
    private var lastError: String? = null

    @Volatile
    private var lastEncodedFrameCount: Long = 0L

    @Volatile
    private var lastEncodedBytes: Long = 0L

    @Volatile
    private var lastKeyFrameCount: Long = 0L

    @Volatile
    private var lastSkippedByPacingCount: Long = 0L

    @Volatile
    private var lastKeyFrameTimestampUs: Long? = null

    override fun isRunning(): Boolean = state == MirrorSessionState.RUNNING

    fun isOverlayAttached(): Boolean = overlayAttached

    /**
     * 本地主屏悬浮窗 Surface 挂载：
     * - 硬拒绝 displayId <= 0 与不匹配的 displayId；
     * - 若 GL Tee 已由编码路启动，直接在 GL 线程追加 overlaySurface，不触碰 VirtualDisplay 与 primarySurface；
     * - 若 GL Tee 尚未启动，走完整两阶段安全启停顺序（start -> attachDisplaySurface(teeInput) -> attachPrimarySurface），
     *   无需创建 MediaCodec 编码器，实现最低延迟直显。
     */
    fun attachOverlaySurface(
        displayId: Int,
        overlaySurface: S,
        width: Int,
        height: Int,
    ): Boolean {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        require(displayId == boundDisplayId) {
            "悬浮窗绑定 displayId=$boundDisplayId 与请求 displayId=$displayId 不一致"
        }
        require(width > 0 && height > 0) {
            "悬浮窗 Surface 宽高非法: ${width}x$height"
        }
        require(sourceWidth > 0 && sourceHeight > 0) {
            "虚拟屏源分辨率未知或非法: ${sourceWidth}x$sourceHeight"
        }

        synchronized(lock) {
            lastError = null
            val existingTee = activeTee
            if (existingTee != null) {
                return try {
                    existingTee.attachOverlaySurface(overlaySurface, width, height)
                    overlayAttached = true
                    true
                } catch (t: Throwable) {
                    runCatching { Log.e(TAG, "Attach overlay on existing Tee failed: displayId=$boundDisplayId", t) }
                    lastError = "${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
                    false
                }
            }

            val factory = overlayTeeFactory ?: run {
                lastError = "overlay_tee_factory_not_configured"
                return false
            }

            var tee: MirrorSurfaceTeeHandle<S>? = null
            var surfaceSwapped = false
            return try {
                tee = factory(
                    sourceWidth,
                    sourceHeight,
                    primaryImageReaderSurface,
                    overlaySurface,
                    width,
                    height,
                ) { err ->
                    lastError = "${err.javaClass.simpleName}: ${err.message ?: "unknown"}"
                }
                val teeInputSurface = tee.start()
                activeTee = tee

                attachDisplaySurface(teeInputSurface)
                surfaceSwapped = true

                tee.attachPrimarySurface()
                overlayAttached = true
                runCatching {
                    Log.i(TAG, "Direct GL Tee overlay started: displayId=$boundDisplayId, ${width}x$height")
                }
                true
            } catch (t: Throwable) {
                runCatching { Log.e(TAG, "Direct GL Tee overlay start failed: displayId=$boundDisplayId", t) }
                lastError = "${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
                runCatching { tee?.detachPrimarySurface() }
                if (surfaceSwapped) {
                    runCatching { attachDisplaySurface(primaryImageReaderSurface) }
                }
                runCatching { tee?.release() }
                activeTee = null
                overlayAttached = false
                false
            }
        }
    }

    /**
     * 解绑本地悬浮窗 Surface：
     * - 若 H.264 编码路仍在运行，仅移除 overlay EGLSurface，保持 GL Tee 与编码推流不断流；
     * - 若编码路未运行，走严格反序停止（detachPrimarySurface -> 切回 primary -> release），恢复零开销直连。
     */
    fun detachOverlaySurface(reason: String = "overlay_detached") {
        val teeToRelease: MirrorSurfaceTeeHandle<S>?
        synchronized(lock) {
            if (!overlayAttached) return
            overlayAttached = false
            val currentTee = activeTee ?: return
            if (state == MirrorSessionState.RUNNING || state == MirrorSessionState.STARTING || activeEncoder != null) {
                runCatching { currentTee.detachOverlaySurface() }
                return
            }
            activeTee = null
            teeToRelease = currentTee
        }
        runCatching { teeToRelease?.detachPrimarySurface() }
        runCatching { attachDisplaySurface(primaryImageReaderSurface) }
        runCatching { teeToRelease?.release() }
        runCatching { Log.i(TAG, "Direct GL Tee overlay stopped: displayId=$boundDisplayId, reason=$reason") }
    }

    fun stopAll(reason: String = "virtual_display_release") {
        stop(reason)
        detachOverlaySurface(reason)
    }

    override fun start(
        displayId: Int,
        config: MirrorEncoderConfig,
        outputSink: MirrorOutputSink,
    ): Boolean {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        require(displayId == boundDisplayId) {
            "镜像会话绑定 displayId=$boundDisplayId 与请求 displayId=$displayId 不一致"
        }
        config.validate()
        require(sourceWidth > 0 && sourceHeight > 0) {
            "虚拟屏源分辨率未知或非法: ${sourceWidth}x$sourceHeight"
        }

        synchronized(lock) {
            if (state == MirrorSessionState.RUNNING || state == MirrorSessionState.STARTING) {
                runCatching { Log.w(TAG, "Mirror already active for displayId=$boundDisplayId") }
                return false
            }
            state = MirrorSessionState.STARTING
            lastError = null
            lastStopReason = null
            lastEncodedFrameCount = 0L
            lastEncodedBytes = 0L
            lastKeyFrameCount = 0L
            lastSkippedByPacingCount = 0L
            lastKeyFrameTimestampUs = null
            activeConfig = config
            activeSink = outputSink
            outputPath = (outputSink as? LocalFileMirrorSink)?.outputFile?.absolutePath

            val gate = H264FrameGate(config.minFrameIntervalNs)
            activeFrameGate = gate

            var encoder: MirrorEncoderHandle<S>? = null
            var tee: MirrorSurfaceTeeHandle<S>? = null
            var createdNewTee = false
            var surfaceSwapped = false
            try {
                // 1. 启动编码器并获得 encoderInputSurface
                encoder = encoderFactory(config, outputSink)
                val encoderInputSurface = encoder.start()
                activeEncoder = encoder

                val existingTee = activeTee
                if (existingTee != null) {
                    // GL Tee 已由悬浮窗路启动，直接动态追加编码路，不触碰 VirtualDisplay 与 primarySurface
                    existingTee.attachEncoderSurface(encoderInputSurface, config.width, config.height, gate)
                    tee = existingTee
                } else {
                    // 2. 启动 GL Tee 阶段 1：仅建编码器路 EGLSurface 与 Tee 输入 Surface（不碰 primarySurface）
                    tee = teeFactory(
                        sourceWidth,
                        sourceHeight,
                        primaryImageReaderSurface,
                        encoderInputSurface,
                        config,
                        gate,
                    ) { err ->
                        lastError = "${err.javaClass.simpleName}: ${err.message ?: "unknown"}"
                    }
                    createdNewTee = true
                    val teeInputSurface = tee.start()
                    activeTee = tee

                    // 3. 先切走 VirtualDisplay 到 teeInputSurface，释放 SurfaceFlinger 对 primaryImageReaderSurface 的生产者占用
                    attachDisplaySurface(teeInputSurface)
                    surfaceSwapped = true

                    // 4. 再挂载截图路 eglPrimarySurface（内部带短间隔有界重试以兼容 setDisplaySurface 异步生效）
                    tee.attachPrimarySurface()
                }

                state = MirrorSessionState.RUNNING
                runCatching {
                    Log.i(
                        TAG,
                        "Mirror session started: displayId=$boundDisplayId, ${config.width}x${config.height}@${config.fps}fps",
                    )
                }
                return true
            } catch (t: Throwable) {
                runCatching { Log.e(TAG, "Mirror session start failed: displayId=$boundDisplayId", t) }
                lastError = "${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
                if (createdNewTee) {
                    // 回滚顺序：先确保释放 eglPrimarySurface，再将 VirtualDisplay 切回 primaryImageReaderSurface
                    runCatching { tee?.detachPrimarySurface() }
                    if (surfaceSwapped) {
                        runCatching { attachDisplaySurface(primaryImageReaderSurface) }
                    }
                    runCatching { tee?.release() }
                    activeTee = null
                } else {
                    runCatching { tee?.detachEncoderSurface() }
                }
                runCatching { encoder?.release() }
                runCatching { outputSink.close() }
                activeEncoder = null
                activeSink = null
                activeFrameGate = null
                state = MirrorSessionState.ERROR
                return false
            }
        }
    }

    override fun startToLocalFile(
        displayId: Int,
        outputFile: File,
        config: MirrorEncoderConfig,
    ): Boolean {
        val sink = LocalFileMirrorSink(outputFile)
        return start(displayId = displayId, config = config, outputSink = sink)
    }

    override fun stop(reason: String) {
        val encoderToRelease: MirrorEncoderHandle<S>?
        val teeToRelease: MirrorSurfaceTeeHandle<S>?
        val teeToDetachEncoderOnly: MirrorSurfaceTeeHandle<S>?
        val sinkToClose: MirrorOutputSink?
        synchronized(lock) {
            if (state == MirrorSessionState.OFF || state == MirrorSessionState.STOPPING) {
                return
            }
            state = MirrorSessionState.STOPPING
            lastStopReason = reason
            encoderToRelease = activeEncoder
            sinkToClose = activeSink
            activeEncoder = null
            activeSink = null
            if (overlayAttached) {
                teeToDetachEncoderOnly = activeTee
                teeToRelease = null
            } else {
                teeToDetachEncoderOnly = null
                teeToRelease = activeTee
                activeTee = null
            }
        }

        if (teeToDetachEncoderOnly != null) {
            // 悬浮窗路仍在运行：仅卸载编码路 EGLSurface，保持 GL Tee 与悬浮窗不断流
            runCatching { teeToDetachEncoderOnly.detachEncoderSurface() }
        } else if (teeToRelease != null) {
            // 反序停止：先销毁 eglPrimarySurface 释放 BufferQueue 生产者槽位，再切回 VirtualDisplay -> primaryImageReaderSurface
            runCatching { teeToRelease.detachPrimarySurface() }
            runCatching { attachDisplaySurface(primaryImageReaderSurface) }
            runCatching { teeToRelease.release() }
        } else {
            runCatching { attachDisplaySurface(primaryImageReaderSurface) }
        }
        runCatching { encoderToRelease?.release() }
        runCatching { sinkToClose?.close() }

        synchronized(lock) {
            if (encoderToRelease != null) {
                lastEncodedFrameCount = encoderToRelease.encodedFrameCount
                lastEncodedBytes = encoderToRelease.encodedBytes
                lastKeyFrameCount = encoderToRelease.keyFrameCount
                lastKeyFrameTimestampUs = encoderToRelease.lastKeyFrameTimestampUs
            }
            activeFrameGate?.let { gate ->
                lastSkippedByPacingCount = gate.skippedByPacing
            }
            activeFrameGate = null
            state = MirrorSessionState.OFF
        }
        runCatching { Log.i(TAG, "Mirror session stopped: displayId=$boundDisplayId, reason=$reason") }
    }

    override fun requestKeyFrame(): Boolean = activeEncoder?.requestKeyFrame() ?: false

    override fun snapshot(): MirrorSessionSnapshot {
        val encoder = activeEncoder
        val gate = activeFrameGate
        return MirrorSessionSnapshot(
            displayId = boundDisplayId,
            state = state,
            config = activeConfig,
            encodedFrameCount = encoder?.encodedFrameCount ?: lastEncodedFrameCount,
            encodedBytes = encoder?.encodedBytes ?: lastEncodedBytes,
            keyFrameCount = encoder?.keyFrameCount ?: lastKeyFrameCount,
            skippedByPacingCount = gate?.skippedByPacing ?: lastSkippedByPacingCount,
            lastKeyFrameTimestampUs = encoder?.lastKeyFrameTimestampUs ?: lastKeyFrameTimestampUs,
            outputPath = outputPath,
            stopReason = lastStopReason,
            lastError = lastError,
        )
    }

    companion object {
        private const val TAG = "MuseMirrorSession"
    }
}
