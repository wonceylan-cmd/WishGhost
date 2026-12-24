package io.github.wonceylan.wishghost.mirror

import android.graphics.SurfaceTexture
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.EGLContext
import android.opengl.EGLDisplay
import android.opengl.EGLExt
import android.opengl.EGLSurface
import android.opengl.GLES11Ext
import android.opengl.GLES20
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Log
import android.view.Surface
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * 虚拟副屏 Surface 一分多（GL Tee，支持 1 进 3 出）：
 * VirtualDisplay -> SurfaceTexture(OES 纹理) -> 单 EGL 上下文绘制到最多三路输出 Surface：
 * 1. primarySurface：现有 ImageReader.surface（保持原分辨率与截图通道行为不变，主路优先）；
 * 2. overlaySurface（可选）：手机主屏悬浮窗本地直显 Surface（GPU 视口直出，零编解码、零拷贝、最低延迟）；
 * 3. encoderSurface（可选）：MediaCodec H.264 编码输入 Surface（按 fps 限频缩放至 720p 档，零 CPU 拷贝）。
 *
 * 选型理由：
 * - 全公开 API（EGL14/GLES20/SurfaceTexture），兼容 Android 10-16（minSdk 29），无隐藏 API 依赖；
 * - 物理绑定单个虚拟屏的 Surface，主屏 Display 0 画面绝不可能进入通道；
 * - 开关关闭时不创建本对象，零性能与内存开销；
 * - 任一路启动时严守两阶段 BufferQueue 单生产者协议（先建副路 EGLSurface -> 切走 VirtualDisplay -> 再挂载 primarySurface）；
 * - 运行期间动态增删 overlaySurface 或 encoderSurface 仅在 GL 线程内操作对应 EGLSurface，不触碰 primarySurface；
 * - 画面不变时 SurfaceTexture 不触发 onFrameAvailable，各路均不 swapBuffers，静止零开销。
 */
internal class VirtualDisplaySurfaceTee(
    private val sourceWidth: Int,
    private val sourceHeight: Int,
    private val primarySurface: Surface,
    private val primaryWidth: Int,
    private val primaryHeight: Int,
    initialEncoderSurface: Surface? = null,
    initialEncoderWidth: Int = 0,
    initialEncoderHeight: Int = 0,
    initialFrameGate: H264FrameGate? = null,
    initialOverlaySurface: Surface? = null,
    initialOverlayWidth: Int = 0,
    initialOverlayHeight: Int = 0,
    private val onError: (Throwable) -> Unit = {},
) : MirrorSurfaceTeeHandle<Surface> {
    init {
        require(initialEncoderSurface != null || initialOverlaySurface != null) {
            "VirtualDisplaySurfaceTee 启动时至少需要一路输出 Surface（encoderSurface 或 overlaySurface）"
        }
    }

    private val released = AtomicBoolean(false)
    private val texMatrix = FloatArray(16)

    @Volatile
    private var glThread: HandlerThread? = null

    @Volatile
    private var glHandler: Handler? = null

    @Volatile
    var inputSurface: Surface? = null
        private set

    private var encoderSurface: Surface? = initialEncoderSurface
    private var encoderWidth: Int = initialEncoderWidth
    private var encoderHeight: Int = initialEncoderHeight
    private var frameGate: H264FrameGate? = initialFrameGate

    private var overlaySurface: Surface? = initialOverlaySurface
    private var overlayWidth: Int = initialOverlayWidth
    private var overlayHeight: Int = initialOverlayHeight

    private var eglDisplay: EGLDisplay = EGL14.EGL_NO_DISPLAY
    private var eglConfig: EGLConfig? = null
    private var eglContext: EGLContext = EGL14.EGL_NO_CONTEXT
    private var eglPrimarySurface: EGLSurface = EGL14.EGL_NO_SURFACE
    private var eglEncoderSurface: EGLSurface = EGL14.EGL_NO_SURFACE
    private var eglOverlaySurface: EGLSurface = EGL14.EGL_NO_SURFACE
    private var pendingFrameBeforePrimaryAttach: Boolean = false
    private var hasLatchedFrame: Boolean = false
    private var textureId: Int = 0
    private var shaderProgram: Int = 0
    private var aPositionLoc: Int = -1
    private var aTexCoordLoc: Int = -1
    private var uTexMatrixLoc: Int = -1
    private var surfaceTexture: SurfaceTexture? = null

    private val vertexBuffer: FloatBuffer = ByteBuffer.allocateDirect(QUAD_VERTICES.size * 4)
        .order(ByteOrder.nativeOrder())
        .asFloatBuffer()
        .apply {
            put(QUAD_VERTICES)
            position(0)
        }

    private val texCoordBuffer: FloatBuffer = ByteBuffer.allocateDirect(QUAD_TEX_COORDS.size * 4)
        .order(ByteOrder.nativeOrder())
        .asFloatBuffer()
        .apply {
            put(QUAD_TEX_COORDS)
            position(0)
        }

    /**
     * 阶段 1：启动 GL 线程、初始化 EGL 上下文与编码路 EGLSurface，创建并返回供
     * `virtualDisplay.setSurface(...)` 挂载的 Tee 输入 Surface。
     *
     * 注意：此阶段绝不对 primarySurface 调用 eglCreateWindowSurface，避免与当前仍绑定在
     * primarySurface 上的 SurfaceFlinger 发生 BufferQueue 单生产者冲突。
     * 调用方需先将 VirtualDisplay 切到本方法返回的 inputSurface，再调用 [attachPrimarySurface]。
     */
    override fun start(): Surface {
        check(!released.get()) { "VirtualDisplaySurfaceTee 已释放，不可重复启动" }
        val thread = HandlerThread("muse-vd-mirror-tee").apply { start() }
        val handler = Handler(thread.looper)
        glThread = thread
        glHandler = handler

        val initLatch = CountDownLatch(1)
        val initError = AtomicReference<Throwable?>(null)
        handler.post {
            try {
                initEglStage1()
            } catch (t: Throwable) {
                initError.set(t)
                releaseGlResources()
            } finally {
                initLatch.countDown()
            }
        }
        val finished = initLatch.await(INIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        if (!finished) {
            release()
            throw IllegalStateException("VirtualDisplaySurfaceTee 初始化超时 (${INIT_TIMEOUT_MS}ms)")
        }
        initError.get()?.let { err ->
            release()
            throw err
        }
        return inputSurface ?: run {
            release()
            throw IllegalStateException("VirtualDisplaySurfaceTee 未创建输入 Surface")
        }
    }

    /**
     * 阶段 2：在 VirtualDisplay 已切离 primarySurface 后，为 primarySurface 创建 EGLSurface。
     * 因 SurfaceFlinger 侧 setDisplaySurface 异步生效，带短间隔有界重试（约 500ms）。
     */
    override fun attachPrimarySurface() {
        check(!released.get()) { "VirtualDisplaySurfaceTee 已释放，无法挂载截图路 EGLSurface" }
        val handler = glHandler ?: throw IllegalStateException("VirtualDisplaySurfaceTee 尚未启动")
        val thread = glThread
        check(thread != null && thread.isAlive) { "VirtualDisplaySurfaceTee GL 线程未运行" }

        val latch = CountDownLatch(1)
        val attachError = AtomicReference<Throwable?>(null)
        val posted = handler.post {
            try {
                attachPrimarySurfaceOnGlThread()
            } catch (t: Throwable) {
                attachError.set(t)
            } finally {
                latch.countDown()
            }
        }
        if (!posted) {
            throw IllegalStateException("向 GL 线程投递 attachPrimarySurface 失败")
        }
        val finished = latch.await(INIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        if (!finished) {
            throw IllegalStateException("attachPrimarySurface 超时 (${INIT_TIMEOUT_MS}ms)")
        }
        attachError.get()?.let { throw it }
    }

    override fun attachEncoderSurface(
        surface: Surface,
        width: Int,
        height: Int,
        frameGate: H264FrameGate,
    ) {
        runOnGlThreadSync("attachEncoderSurface") {
            destroyEncoderSurfaceOnGlThread()
            val display = eglDisplay
            val config = eglConfig
            check(display != EGL14.EGL_NO_DISPLAY && config != null) { "EGL 尚未初始化，无法挂载编码路 EGLSurface" }
            val surfaceAttribs = intArrayOf(EGL14.EGL_NONE)
            EGL14.eglGetError()
            val egl = EGL14.eglCreateWindowSurface(display, config, surface, surfaceAttribs, 0)
            check(egl != EGL14.EGL_NO_SURFACE) { "创建编码路 EGLSurface 失败: ${eglErrorHex()}" }
            encoderSurface = surface
            encoderWidth = width
            encoderHeight = height
            this.frameGate = frameGate
            eglEncoderSurface = egl
            Log.i(TAG, "GL Tee dynamic encoder surface attached: ${width}x$height")
        }
    }

    override fun detachEncoderSurface() {
        if (released.get()) return
        runCatching {
            runOnGlThreadSync("detachEncoderSurface") {
                destroyEncoderSurfaceOnGlThread()
            }
        }
    }

    override fun attachOverlaySurface(surface: Surface, width: Int, height: Int) {
        require(width > 0 && height > 0) { "悬浮窗 Surface 尺寸非法: ${width}x$height" }
        runOnGlThreadSync("attachOverlaySurface") {
            destroyOverlaySurfaceOnGlThread()
            val display = eglDisplay
            val config = eglConfig
            check(display != EGL14.EGL_NO_DISPLAY && config != null) { "EGL 尚未初始化，无法挂载悬浮窗 EGLSurface" }
            val surfaceAttribs = intArrayOf(EGL14.EGL_NONE)
            EGL14.eglGetError()
            val egl = EGL14.eglCreateWindowSurface(display, config, surface, surfaceAttribs, 0)
            check(egl != EGL14.EGL_NO_SURFACE) { "创建悬浮窗 EGLSurface 失败: ${eglErrorHex()}" }
            overlaySurface = surface
            overlayWidth = width
            overlayHeight = height
            eglOverlaySurface = egl
            Log.i(TAG, "GL Tee overlay surface attached: ${width}x$height")
            // 若 GL Tee 已锁存过一帧，立即补绘一次到新挂载的悬浮窗 Surface，避免静止画面久等首帧
            if (hasLatchedFrame && eglOverlaySurface != EGL14.EGL_NO_SURFACE) {
                if (EGL14.eglMakeCurrent(display, eglOverlaySurface, eglOverlaySurface, eglContext)) {
                    drawToCurrentSurface(overlayWidth, overlayHeight)
                    EGL14.eglSwapBuffers(display, eglOverlaySurface)
                }
            }
        }
    }

    override fun detachOverlaySurface() {
        if (released.get()) return
        runCatching {
            runOnGlThreadSync("detachOverlaySurface") {
                destroyOverlaySurfaceOnGlThread()
            }
        }
    }

    private fun runOnGlThreadSync(opName: String, block: () -> Unit) {
        check(!released.get()) { "VirtualDisplaySurfaceTee 已释放，无法执行 $opName" }
        val handler = glHandler ?: throw IllegalStateException("VirtualDisplaySurfaceTee 尚未启动($opName)")
        val thread = glThread
        check(thread != null && thread.isAlive) { "VirtualDisplaySurfaceTee GL 线程未运行($opName)" }
        if (Thread.currentThread() === thread) {
            block()
            return
        }
        val latch = CountDownLatch(1)
        val err = AtomicReference<Throwable?>(null)
        val posted = handler.post {
            try {
                block()
            } catch (t: Throwable) {
                err.set(t)
            } finally {
                latch.countDown()
            }
        }
        if (!posted) {
            throw IllegalStateException("向 GL 线程投递 $opName 失败")
        }
        val finished = latch.await(INIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        if (!finished) {
            throw IllegalStateException("$opName 超时 (${INIT_TIMEOUT_MS}ms)")
        }
        err.get()?.let { throw it }
    }

    private fun destroyEncoderSurfaceOnGlThread() {
        if (eglDisplay != EGL14.EGL_NO_DISPLAY && eglEncoderSurface != EGL14.EGL_NO_SURFACE) {
            val fallback = if (eglPrimarySurface != EGL14.EGL_NO_SURFACE) eglPrimarySurface else EGL14.EGL_NO_SURFACE
            val fallbackCtx = if (fallback != EGL14.EGL_NO_SURFACE) eglContext else EGL14.EGL_NO_CONTEXT
            runCatching { EGL14.eglMakeCurrent(eglDisplay, fallback, fallback, fallbackCtx) }
            runCatching { EGL14.eglDestroySurface(eglDisplay, eglEncoderSurface) }
        }
        eglEncoderSurface = EGL14.EGL_NO_SURFACE
        encoderSurface = null
        frameGate = null
        encoderWidth = 0
        encoderHeight = 0
    }

    private fun destroyOverlaySurfaceOnGlThread() {
        if (eglDisplay != EGL14.EGL_NO_DISPLAY && eglOverlaySurface != EGL14.EGL_NO_SURFACE) {
            val fallback = if (eglPrimarySurface != EGL14.EGL_NO_SURFACE) eglPrimarySurface else EGL14.EGL_NO_SURFACE
            val fallbackCtx = if (fallback != EGL14.EGL_NO_SURFACE) eglContext else EGL14.EGL_NO_CONTEXT
            runCatching { EGL14.eglMakeCurrent(eglDisplay, fallback, fallback, fallbackCtx) }
            runCatching { EGL14.eglDestroySurface(eglDisplay, eglOverlaySurface) }
        }
        eglOverlaySurface = EGL14.EGL_NO_SURFACE
        overlaySurface = null
        overlayWidth = 0
        overlayHeight = 0
    }

    /**
     * 停止阶段 1：先解绑并销毁 eglPrimarySurface，立即释放对 primarySurface 的 BufferQueue 生产者占用，
     * 供调用方安全地将 VirtualDisplay 切回 primaryImageReaderSurface。
     */
    override fun detachPrimarySurface() {
        runCatching { surfaceTexture?.setOnFrameAvailableListener(null) }
        val handler = glHandler
        val thread = glThread
        if (handler != null && thread != null && thread.isAlive) {
            val done = CountDownLatch(1)
            val posted = handler.post {
                detachPrimarySurfaceOnGlThread()
                done.countDown()
            }
            if (posted) {
                runCatching { done.await(RELEASE_TIMEOUT_MS, TimeUnit.MILLISECONDS) }
            }
        } else {
            detachPrimarySurfaceOnGlThread()
        }
    }

    /**
     * 释放 EGL 上下文、双路 EGLSurface、SurfaceTexture 及 GL 线程（幂等）。
     */
    override fun release() {
        if (!released.compareAndSet(false, true)) return
        val handler = glHandler
        val thread = glThread
        runCatching { surfaceTexture?.setOnFrameAvailableListener(null) }

        if (handler != null && thread != null && thread.isAlive) {
            val done = CountDownLatch(1)
            val posted = handler.post {
                releaseGlResources()
                done.countDown()
            }
            if (posted) {
                runCatching { done.await(RELEASE_TIMEOUT_MS, TimeUnit.MILLISECONDS) }
            }
        } else {
            releaseGlResources()
        }
        glHandler = null
        runCatching { thread?.quitSafely() }
        runCatching { thread?.join(500L) }
        glThread = null
    }

    private fun eglErrorHex(): String = "0x${Integer.toHexString(EGL14.eglGetError())}"

    private fun chooseEglConfig(display: EGLDisplay): EGLConfig {
        val configs = arrayOfNulls<EGLConfig>(1)
        val numConfigs = IntArray(1)

        val recordableAttribs = intArrayOf(
            EGL14.EGL_RED_SIZE, 8,
            EGL14.EGL_GREEN_SIZE, 8,
            EGL14.EGL_BLUE_SIZE, 8,
            EGL14.EGL_ALPHA_SIZE, 8,
            EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
            EGL_RECORDABLE_ANDROID, 1,
            EGL14.EGL_NONE,
        )
        EGL14.eglGetError()
        val okRecordable = EGL14.eglChooseConfig(
            display,
            recordableAttribs,
            0,
            configs,
            0,
            configs.size,
            numConfigs,
            0,
        )
        if (okRecordable && numConfigs[0] > 0 && configs[0] != null) {
            return configs[0]!!
        }
        val firstErr = eglErrorHex()
        Log.w(TAG, "eglChooseConfig(EGL_RECORDABLE_ANDROID) failed: $firstErr, retrying without EGL_RECORDABLE_ANDROID")

        val fallbackAttribs = intArrayOf(
            EGL14.EGL_RED_SIZE, 8,
            EGL14.EGL_GREEN_SIZE, 8,
            EGL14.EGL_BLUE_SIZE, 8,
            EGL14.EGL_ALPHA_SIZE, 8,
            EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
            EGL14.EGL_NONE,
        )
        configs[0] = null
        numConfigs[0] = 0
        EGL14.eglGetError()
        val okFallback = EGL14.eglChooseConfig(
            display,
            fallbackAttribs,
            0,
            configs,
            0,
            configs.size,
            numConfigs,
            0,
        )
        if (okFallback && numConfigs[0] > 0 && configs[0] != null) {
            return configs[0]!!
        }
        val fallbackErr = eglErrorHex()
        throw IllegalStateException(
            "eglChooseConfig 失败（含降级无 EGL_RECORDABLE_ANDROID）: primary=$firstErr, fallback=$fallbackErr",
        )
    }

    private fun initEglStage1() {
        EGL14.eglGetError()
        val display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
        check(display != EGL14.EGL_NO_DISPLAY) { "eglGetDisplay 失败: ${eglErrorHex()}" }
        val version = IntArray(2)
        check(EGL14.eglInitialize(display, version, 0, version, 1)) { "eglInitialize 失败: ${eglErrorHex()}" }
        eglDisplay = display

        val chosenConfig = chooseEglConfig(display)
        eglConfig = chosenConfig

        val contextAttribs = intArrayOf(
            EGL14.EGL_CONTEXT_CLIENT_VERSION, 2,
            EGL14.EGL_NONE,
        )
        EGL14.eglGetError()
        val context = EGL14.eglCreateContext(display, chosenConfig, EGL14.EGL_NO_CONTEXT, contextAttribs, 0)
        check(context != EGL14.EGL_NO_CONTEXT) { "eglCreateContext 失败: ${eglErrorHex()}" }
        eglContext = context

        val surfaceAttribs = intArrayOf(EGL14.EGL_NONE)
        var initialCurrentSurface: EGLSurface = EGL14.EGL_NO_SURFACE

        val encSurf = encoderSurface
        if (encSurf != null) {
            EGL14.eglGetError()
            val encoderEgl = EGL14.eglCreateWindowSurface(display, chosenConfig, encSurf, surfaceAttribs, 0)
            check(encoderEgl != EGL14.EGL_NO_SURFACE) { "创建编码路 EGLSurface 失败: ${eglErrorHex()}" }
            eglEncoderSurface = encoderEgl
            initialCurrentSurface = encoderEgl
        }

        val ovSurf = overlaySurface
        if (ovSurf != null) {
            EGL14.eglGetError()
            val overlayEgl = EGL14.eglCreateWindowSurface(display, chosenConfig, ovSurf, surfaceAttribs, 0)
            check(overlayEgl != EGL14.EGL_NO_SURFACE) { "创建悬浮窗 EGLSurface 失败: ${eglErrorHex()}" }
            eglOverlaySurface = overlayEgl
            if (initialCurrentSurface == EGL14.EGL_NO_SURFACE) {
                initialCurrentSurface = overlayEgl
            }
        }

        check(initialCurrentSurface != EGL14.EGL_NO_SURFACE) { "GL Tee 阶段 1 缺少可用副路 EGLSurface" }

        EGL14.eglGetError()
        check(EGL14.eglMakeCurrent(display, initialCurrentSurface, initialCurrentSurface, context)) {
            "eglMakeCurrent(stage1) 失败: ${eglErrorHex()}"
        }

        shaderProgram = createProgram(VERTEX_SHADER, FRAGMENT_SHADER)
        aPositionLoc = GLES20.glGetAttribLocation(shaderProgram, "aPosition")
        aTexCoordLoc = GLES20.glGetAttribLocation(shaderProgram, "aTexCoord")
        uTexMatrixLoc = GLES20.glGetUniformLocation(shaderProgram, "uTexMatrix")

        val textures = IntArray(1)
        GLES20.glGenTextures(1, textures, 0)
        textureId = textures[0]
        GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MIN_FILTER, GLES20.GL_LINEAR)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_MAG_FILTER, GLES20.GL_LINEAR)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_S, GLES20.GL_CLAMP_TO_EDGE)
        GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, GLES20.GL_TEXTURE_WRAP_T, GLES20.GL_CLAMP_TO_EDGE)

        val st = SurfaceTexture(textureId).apply {
            setDefaultBufferSize(sourceWidth, sourceHeight)
        }
        val surface = Surface(st)
        surfaceTexture = st
        inputSurface = surface
        pendingFrameBeforePrimaryAttach = false
        st.setOnFrameAvailableListener({ onFrameAvailable() }, glHandler)
        Log.i(
            TAG,
            "GL Tee stage 1 ready: src=${sourceWidth}x${sourceHeight}, " +
                "encoder=${if (eglEncoderSurface != EGL14.EGL_NO_SURFACE) "${encoderWidth}x$encoderHeight" else "off"}, " +
                "overlay=${if (eglOverlaySurface != EGL14.EGL_NO_SURFACE) "${overlayWidth}x$overlayHeight" else "off"}",
        )
    }

    private fun attachPrimarySurfaceOnGlThread() {
        check(!released.get()) { "VirtualDisplaySurfaceTee 已释放" }
        val display = eglDisplay
        val config = eglConfig
        val context = eglContext
        check(display != EGL14.EGL_NO_DISPLAY && config != null && context != EGL14.EGL_NO_CONTEXT) {
            "EGL 尚未初始化，无法挂载截图路 EGLSurface"
        }
        if (eglPrimarySurface != EGL14.EGL_NO_SURFACE) {
            return
        }

        val surfaceAttribs = intArrayOf(EGL14.EGL_NONE)
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PRIMARY_ATTACH_RETRY_TIMEOUT_MS)
        var attempts = 0
        var lastEglError = EGL14.EGL_SUCCESS
        var primaryEgl: EGLSurface = EGL14.EGL_NO_SURFACE
        while (true) {
            attempts++
            EGL14.eglGetError()
            primaryEgl = EGL14.eglCreateWindowSurface(display, config, primarySurface, surfaceAttribs, 0)
            if (primaryEgl != EGL14.EGL_NO_SURFACE) {
                break
            }
            lastEglError = EGL14.eglGetError()
            if (released.get() || System.nanoTime() >= deadlineNs) {
                break
            }
            try {
                Thread.sleep(PRIMARY_ATTACH_RETRY_INTERVAL_MS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        check(primaryEgl != EGL14.EGL_NO_SURFACE) {
            "创建截图路 EGLSurface 失败: 0x${Integer.toHexString(lastEglError)} (attempts=$attempts)"
        }

        EGL14.eglGetError()
        if (!EGL14.eglMakeCurrent(display, primaryEgl, primaryEgl, context)) {
            val makeCurrentErr = eglErrorHex()
            runCatching { EGL14.eglDestroySurface(display, primaryEgl) }
            throw IllegalStateException("eglMakeCurrent(primary) 失败: $makeCurrentErr")
        }
        eglPrimarySurface = primaryEgl
        Log.i(
            TAG,
            "GL Tee primary EGLSurface attached: primary=${primaryWidth}x${primaryHeight}, attempts=$attempts",
        )
        if (pendingFrameBeforePrimaryAttach) {
            pendingFrameBeforePrimaryAttach = false
            onFrameAvailable()
        }
    }

    private fun detachPrimarySurfaceOnGlThread() {
        runCatching { surfaceTexture?.setOnFrameAvailableListener(null) }
        if (eglDisplay != EGL14.EGL_NO_DISPLAY) {
            runCatching {
                EGL14.eglMakeCurrent(
                    eglDisplay,
                    EGL14.EGL_NO_SURFACE,
                    EGL14.EGL_NO_SURFACE,
                    EGL14.EGL_NO_CONTEXT,
                )
            }
            if (eglPrimarySurface != EGL14.EGL_NO_SURFACE) {
                runCatching { EGL14.eglDestroySurface(eglDisplay, eglPrimarySurface) }
                eglPrimarySurface = EGL14.EGL_NO_SURFACE
            }
        }
    }

    private fun onFrameAvailable() {
        if (released.get()) return
        val st = surfaceTexture ?: return
        val primaryEgl = eglPrimarySurface
        if (primaryEgl == EGL14.EGL_NO_SURFACE) {
            // VirtualDisplay 已切到 Tee 但截图路 EGLSurface 仍在等待挂载，暂存标记待挂载完成后立即消费
            pendingFrameBeforePrimaryAttach = true
            return
        }
        try {
            if (!EGL14.eglMakeCurrent(eglDisplay, primaryEgl, primaryEgl, eglContext)) {
                Log.w(TAG, "onFrameAvailable eglMakeCurrent(primary) failed: ${eglErrorHex()}")
                return
            }
            st.updateTexImage()
            st.getTransformMatrix(texMatrix)
            hasLatchedFrame = true
            val timestampNs = st.timestamp

            // 1) 主路：原样绘至 ImageReader.surface，保证截图通道持续有最新帧
            drawToCurrentSurface(primaryWidth, primaryHeight)
            if (!EGL14.eglSwapBuffers(eglDisplay, primaryEgl)) {
                Log.w(TAG, "onFrameAvailable eglSwapBuffers(primary) failed: ${eglErrorHex()}")
            }

            // 2) 本地悬浮窗路：GPU 直渲染至 App 悬浮窗 Surface（零编解码、零拷贝、最低延迟）
            val overlayEgl = eglOverlaySurface
            if (overlayEgl != EGL14.EGL_NO_SURFACE && overlayWidth > 0 && overlayHeight > 0) {
                if (EGL14.eglMakeCurrent(eglDisplay, overlayEgl, overlayEgl, eglContext)) {
                    drawToCurrentSurface(overlayWidth, overlayHeight)
                    if (!EGL14.eglSwapBuffers(eglDisplay, overlayEgl)) {
                        Log.w(TAG, "onFrameAvailable eglSwapBuffers(overlay) failed: ${eglErrorHex()}")
                    }
                } else {
                    Log.w(TAG, "onFrameAvailable eglMakeCurrent(overlay) failed: ${eglErrorHex()}")
                }
            }

            // 3) 编码路（可选）：按 fps 限频绘至 MediaCodec 输入 Surface（无新帧绝不进入此回调）
            val gate = frameGate
            val encoderEgl = eglEncoderSurface
            if (gate != null && encoderEgl != EGL14.EGL_NO_SURFACE) {
                val nowNs = if (timestampNs > 0L) timestampNs else SystemClock.elapsedRealtimeNanos()
                if (gate.shouldSubmitFrame(nowNs)) {
                    if (EGL14.eglMakeCurrent(eglDisplay, encoderEgl, encoderEgl, eglContext)) {
                        drawToCurrentSurface(encoderWidth, encoderHeight)
                        if (timestampNs > 0L) {
                            EGLExt.eglPresentationTimeANDROID(eglDisplay, encoderEgl, timestampNs)
                        }
                        if (!EGL14.eglSwapBuffers(eglDisplay, encoderEgl)) {
                            Log.w(TAG, "onFrameAvailable eglSwapBuffers(encoder) failed: ${eglErrorHex()}")
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            if (!released.get()) {
                Log.e(TAG, "GL Tee frame dispatch error", t)
                runCatching { onError(t) }
            }
        }
    }

    private fun drawToCurrentSurface(viewportWidth: Int, viewportHeight: Int) {
        GLES20.glViewport(0, 0, viewportWidth, viewportHeight)
        GLES20.glClearColor(0f, 0f, 0f, 1f)
        GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT)

        GLES20.glUseProgram(shaderProgram)
        GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
        GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId)

        GLES20.glUniformMatrix4fv(uTexMatrixLoc, 1, false, texMatrix, 0)

        vertexBuffer.position(0)
        GLES20.glEnableVertexAttribArray(aPositionLoc)
        GLES20.glVertexAttribPointer(aPositionLoc, 2, GLES20.GL_FLOAT, false, 0, vertexBuffer)

        texCoordBuffer.position(0)
        GLES20.glEnableVertexAttribArray(aTexCoordLoc)
        GLES20.glVertexAttribPointer(aTexCoordLoc, 2, GLES20.GL_FLOAT, false, 0, texCoordBuffer)

        GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4)

        GLES20.glDisableVertexAttribArray(aPositionLoc)
        GLES20.glDisableVertexAttribArray(aTexCoordLoc)
    }

    private fun releaseGlResources() {
        runCatching { surfaceTexture?.setOnFrameAvailableListener(null) }
        runCatching { inputSurface?.release() }
        inputSurface = null
        runCatching { surfaceTexture?.release() }
        surfaceTexture = null

        if (eglDisplay != EGL14.EGL_NO_DISPLAY) {
            runCatching {
                EGL14.eglMakeCurrent(
                    eglDisplay,
                    EGL14.EGL_NO_SURFACE,
                    EGL14.EGL_NO_SURFACE,
                    EGL14.EGL_NO_CONTEXT,
                )
            }
            if (textureId != 0) {
                runCatching { GLES20.glDeleteTextures(1, intArrayOf(textureId), 0) }
                textureId = 0
            }
            if (shaderProgram != 0) {
                runCatching { GLES20.glDeleteProgram(shaderProgram) }
                shaderProgram = 0
            }
            if (eglOverlaySurface != EGL14.EGL_NO_SURFACE) {
                runCatching { EGL14.eglDestroySurface(eglDisplay, eglOverlaySurface) }
                eglOverlaySurface = EGL14.EGL_NO_SURFACE
            }
            overlaySurface = null
            if (eglEncoderSurface != EGL14.EGL_NO_SURFACE) {
                runCatching { EGL14.eglDestroySurface(eglDisplay, eglEncoderSurface) }
                eglEncoderSurface = EGL14.EGL_NO_SURFACE
            }
            encoderSurface = null
            frameGate = null
            if (eglPrimarySurface != EGL14.EGL_NO_SURFACE) {
                runCatching { EGL14.eglDestroySurface(eglDisplay, eglPrimarySurface) }
                eglPrimarySurface = EGL14.EGL_NO_SURFACE
            }
            if (eglContext != EGL14.EGL_NO_CONTEXT) {
                runCatching { EGL14.eglDestroyContext(eglDisplay, eglContext) }
                eglContext = EGL14.EGL_NO_CONTEXT
            }
            runCatching { EGL14.eglTerminate(eglDisplay) }
            eglDisplay = EGL14.EGL_NO_DISPLAY
            eglConfig = null
        }
    }

    private fun createProgram(vertexSource: String, fragmentSource: String): Int {
        val vs = compileShader(GLES20.GL_VERTEX_SHADER, vertexSource)
        val fs = compileShader(GLES20.GL_FRAGMENT_SHADER, fragmentSource)
        val program = GLES20.glCreateProgram()
        check(program != 0) { "glCreateProgram 失败" }
        GLES20.glAttachShader(program, vs)
        GLES20.glAttachShader(program, fs)
        GLES20.glLinkProgram(program)
        val linkStatus = IntArray(1)
        GLES20.glGetProgramiv(program, GLES20.GL_LINK_STATUS, linkStatus, 0)
        GLES20.glDeleteShader(vs)
        GLES20.glDeleteShader(fs)
        if (linkStatus[0] != GLES20.GL_TRUE) {
            val info = GLES20.glGetProgramInfoLog(program)
            GLES20.glDeleteProgram(program)
            throw IllegalStateException("GL program 链接失败: $info")
        }
        return program
    }

    private fun compileShader(type: Int, source: String): Int {
        val shader = GLES20.glCreateShader(type)
        check(shader != 0) { "glCreateShader 失败: type=$type" }
        GLES20.glShaderSource(shader, source)
        GLES20.glCompileShader(shader)
        val compiled = IntArray(1)
        GLES20.glGetShaderiv(shader, GLES20.GL_COMPILE_STATUS, compiled, 0)
        if (compiled[0] != GLES20.GL_TRUE) {
            val info = GLES20.glGetShaderInfoLog(shader)
            GLES20.glDeleteShader(shader)
            throw IllegalStateException("GL shader 编译失败: $info")
        }
        return shader
    }

    companion object {
        private const val TAG = "MuseMirrorGlTee"
        private const val EGL_RECORDABLE_ANDROID = 0x3142
        private const val INIT_TIMEOUT_MS = 3_000L
        private const val RELEASE_TIMEOUT_MS = 2_000L
        private const val PRIMARY_ATTACH_RETRY_TIMEOUT_MS = 500L
        private const val PRIMARY_ATTACH_RETRY_INTERVAL_MS = 20L

        private val QUAD_VERTICES = floatArrayOf(
            -1f, -1f,
            1f, -1f,
            -1f, 1f,
            1f, 1f,
        )

        private val QUAD_TEX_COORDS = floatArrayOf(
            0f, 0f,
            1f, 0f,
            0f, 1f,
            1f, 1f,
        )

        private const val VERTEX_SHADER = """
            attribute vec4 aPosition;
            attribute vec2 aTexCoord;
            uniform mat4 uTexMatrix;
            varying vec2 vTexCoord;
            void main() {
                gl_Position = aPosition;
                vTexCoord = (uTexMatrix * vec4(aTexCoord, 0.0, 1.0)).xy;
            }
        """

        private const val FRAGMENT_SHADER = """
            #extension GL_OES_EGL_image_external : require
            precision mediump float;
            varying vec2 vTexCoord;
            uniform samplerExternalOES sTexture;
            void main() {
                gl_FragColor = texture2D(sTexture, vTexCoord);
            }
        """
    }
}
