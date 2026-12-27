package io.github.wonceylan.wishghost.shizuku

import android.app.ActivityOptions
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.os.SystemClock
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.mirror.MirrorEncoderConfig
import io.github.wonceylan.wishghost.mirror.MirrorOutputSink
import io.github.wonceylan.wishghost.mirror.MirrorSessionSnapshot
import io.github.wonceylan.wishghost.mirror.VirtualDisplayMirrorSession
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer

interface VirtualDisplayHandle {
    val displayId: Int
    val imePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome?
        get() = null
    fun captureFrame(maxWidth: Int, quality: Int): ByteArray? = null
    fun startMirror(config: MirrorEncoderConfig, outputSink: MirrorOutputSink): Boolean = false
    fun startMirrorWithPipe(outputStream: java.io.OutputStream, config: MirrorEncoderConfig, onBrokenPipe: (Throwable) -> Unit = {}): Boolean = false
    fun startMirrorToFile(outputFile: File, config: MirrorEncoderConfig = MirrorEncoderConfig()): Boolean = false
    fun stopMirror(reason: String = "manual") {}
    fun requestMirrorKeyFrame(): Boolean = false
    fun mirrorSnapshot(): MirrorSessionSnapshot? = null
    fun attachMirrorOverlaySurface(overlaySurface: android.view.Surface, width: Int, height: Int): Boolean = false
    fun detachMirrorOverlaySurface(reason: String = "overlay_detached") {}
    fun release()
}

interface VirtualDisplayBackend {
    fun processUid(): Int
    fun fakePackageName(): String
    fun uptimeMillis(): Long = SystemClock.uptimeMillis()
    fun sleepMs(durationMs: Long) {
        if (durationMs > 0L) {
            Thread.sleep(durationMs)
        }
    }

    fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
    ): VirtualDisplayHandle

    fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
        imePolicy: Int,
    ): VirtualDisplayHandle = createVirtualDisplay(name, width, height, densityDpi, flags)

    fun displayExists(displayId: Int): Boolean
    fun getDisplay0ForegroundPackage(): String?
    fun getDisplay0ForegroundTask(): HiddenApiSupport.DisplayTaskRecord? = null
    fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow?
    fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord>
    fun moveTaskToFront(taskId: Int, displayId: Int): Boolean
    fun moveTaskToFrontWithDiagnostics(
        taskId: Int,
        displayId: Int,
        launchBehind: Boolean = false,
    ): HiddenApiSupport.MoveTaskToFrontOutcome =
        HiddenApiSupport.MoveTaskToFrontOutcome(
            moved = moveTaskToFront(taskId, displayId),
            api = "moveTaskToFront",
            launchBehindRequested = launchBehind,
            launchBehindApplied = false,
        )

    fun getDisplayPowerState(displayId: Int): HiddenApiSupport.DisplayPowerState =
        HiddenApiSupport.DisplayPowerState(
            deviceInteractive = true,
            displayState = HiddenApiSupport.DISPLAY_STATE_ON,
        )

    fun wakeVirtualDisplay(displayId: Int, uptimeMs: Long): HiddenApiSupport.PerDisplayWakeOutcome =
        HiddenApiSupport.PerDisplayWakeOutcome(
            woken = false,
            degraded = true,
            api = null,
            reason = "not_implemented",
        )

    fun moveTaskToDisplayBackground(
        taskId: Int,
        targetDisplayId: Int = HiddenApiSupport.DEFAULT_DISPLAY_ID,
    ): HiddenApiSupport.MoveTaskToDisplayOutcome =
        HiddenApiSupport.MoveTaskToDisplayOutcome(
            moved = false,
            placedInBackground = false,
            error = "not_implemented",
        )

    fun restoreDisplay0ForegroundTask(taskId: Int): Boolean = false
    fun restoreMainDisplayFocus(
        display0TaskId: Int?,
        display0Package: String?,
    ): HiddenApiSupport.FocusRestoreOutcome =
        HiddenApiSupport.FocusRestoreOutcome(
            attempted = true,
            restored = false,
            degraded = true,
            error = "not_implemented",
            display0TaskIdBefore = display0TaskId,
            display0PackageBefore = display0Package,
        )

    fun restoreMainDisplayFocusWithBaseline(
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
    ): HiddenApiSupport.FocusRestoreOutcome = restoreMainDisplayFocus(display0TaskId, display0Package)

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
        allowFocusBounce: Boolean = true,
    ): HiddenApiSupport.ImeBindingRecoveryOutcome =
        recoverMainDisplayImeBinding(
            virtualDisplayId = virtualDisplayId,
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            baselineState = baselineState,
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = false,
        )

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean,
    ): HiddenApiSupport.ImeBindingRecoveryOutcome {
        val stateBefore = getMainDisplayFocusAndImeState()
        val regular = restoreMainDisplayFocusWithBaseline(display0TaskId, display0Package, baselineState)
        val stateAfter = getMainDisplayFocusAndImeState()
        return HiddenApiSupport.ImeBindingRecoveryOutcome(
            virtualDisplayId = virtualDisplayId,
            attempted = regular.attempted,
            recovered = regular.restored && regular.imeConnectionHealthyAfter != false,
            degraded = !regular.restored,
            regularRestoreAttempted = regular.attempted,
            regularRestoreSucceeded = regular.restored,
            regularRestoreOutcome = regular,
            bounceTriggered = false,
            stateBefore = stateBefore,
            stateAfter = stateAfter,
        )
    }

    fun getFocusedDisplayId(): Int? = null
    fun getMainDisplayFocusAndImeState(): HiddenApiSupport.MainDisplayFocusAndImeState? =
        getFocusedDisplayId()?.let { HiddenApiSupport.MainDisplayFocusAndImeState(focusedDisplayId = it) }
    fun removeTask(taskId: Int): HiddenApiSupport.RemoveTaskOutcome =
        HiddenApiSupport.RemoveTaskOutcome(
            removed = false,
            error = "not_implemented",
        )
    fun launchApp(packageName: String, activityName: String?, displayId: Int): Int
    fun launchAppWithDiagnostics(
        packageName: String,
        activityName: String?,
        displayId: Int,
        launchBehind: Boolean = false,
    ): HiddenApiSupport.LaunchAppOutcome =
        HiddenApiSupport.LaunchAppOutcome(
            startResult = launchApp(packageName, activityName, displayId),
            launchApi = "launchApp",
            intentFlags = Intent.FLAG_ACTIVITY_NEW_TASK,
            launchBehindRequested = launchBehind,
            launchBehindApplied = false,
        )
    fun injectMotionEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        x: Float,
        y: Float,
    ): Boolean

    fun injectKeyEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        keyCode: Int,
    ): Boolean

    fun queryAppOps(packageName: String?, hours: Int): String

    fun queryBatteryStats(packageName: String?, topN: Int): String =
        BatteryStatsDumpParser.parseToJson(
            dumpOutput = "",
            packageFilter = packageName,
            topN = topN,
            source = "unavailable",
        )

    fun dumpDisplayTreeViaUiAutomation(
        displayId: Int,
        maxNodes: Int,
        timeoutMs: Int,
    ): UiAutomationTreeFallbackResult =
        UiAutomationTreeFallbackResult(
            displayId = displayId,
            ok = false,
            errorCode = ErrorCodes.ERR_ACTION_FAILED,
            errorMessage = "当前后端未实现 UiAutomation 虚拟屏读树兜底",
            diagnostic = "not_implemented",
        )

    fun wakeUpDevice(
        reason: String = DeviceWakeResult.DEFAULT_REASON,
        method: String = DeviceWakeResult.METHOD_AUTO,
        force: Boolean = false,
    ): DeviceWakeResult =
        DeviceWakeResult(
            ok = false,
            woken = false,
            errorCode = ErrorCodes.ERR_ACTION_FAILED,
            errorMessage = "当前后端未实现主屏息屏唤醒",
            diagnostic = "not_implemented",
        )

    fun forceStopPackage(packageName: String): String =
        ShizukuAppLifecycleExecutorCore().forceStopPackageJson(packageName)

    fun installApkFromPath(apkPath: String, expectedPackageName: String): String =
        ShizukuAppLifecycleExecutorCore().installApkFromPathJson(apkPath, expectedPackageName)

    fun uninstallPackage(packageName: String): String =
        ShizukuAppLifecycleExecutorCore().uninstallPackageJson(packageName)

    fun clearPackageCache(packageName: String): String =
        ShizukuAppLifecycleExecutorCore().clearPackageCacheJson(packageName)

    fun executeWhitelistedFileOp(requestJson: String): String =
        ShizukuAppLifecycleExecutorCore().executeWhitelistedFileOpJson(requestJson)

    fun executeSystemSettingOp(requestJson: String): String =
        ShizukuSystemControlExecutorCore().executeSystemSettingOpJson(requestJson)

    fun executePermissionOp(requestJson: String): String =
        ShizukuSystemControlExecutorCore().executePermissionOpJson(requestJson)

    fun executeDiagnosticQuery(requestJson: String): String =
        ShizukuSystemControlExecutorCore().executeDiagnosticQueryJson(requestJson)

    fun executeReadonlyShellTemplate(requestJson: String): String =
        ShizukuSystemControlExecutorCore().executeReadonlyShellTemplateJson(requestJson)

    fun executeShellCommand(requestJson: String): String =
        ShizukuShellExecExecutorCore().executeShellCommandJson(requestJson)

    fun shutdown()
}

/**
 * 纯 JVM 可测试的像素缓冲区 rowStride 裁剪与等比缩放计算工具。
 */
internal object FrameBufferProcessor {
    fun stripRowStridePadding(
        buffer: ByteBuffer,
        width: Int,
        height: Int,
        pixelStride: Int,
        rowStride: Int,
    ): ByteArray {
        require(width > 0 && height > 0) { "图像宽高必须大于 0: ${width}x$height" }
        require(pixelStride > 0) { "pixelStride 必须大于 0: $pixelStride" }
        val tightRowBytes = width * pixelStride
        require(rowStride >= tightRowBytes) {
            "rowStride ($rowStride) 小于行有效字节数 ($tightRowBytes)"
        }

        val dup = buffer.duplicate()
        dup.position(0)
        val requiredBytes = (height - 1) * rowStride + tightRowBytes
        require(dup.remaining() >= requiredBytes) {
            "图像缓冲区字节不足: remaining=${dup.remaining()}, required=$requiredBytes"
        }

        val output = ByteArray(height * tightRowBytes)
        if (rowStride == tightRowBytes) {
            dup.get(output, 0, output.size)
            return output
        }

        val rowScratch = ByteArray(tightRowBytes)
        for (row in 0 until height) {
            dup.position(row * rowStride)
            dup.get(rowScratch, 0, tightRowBytes)
            System.arraycopy(rowScratch, 0, output, row * tightRowBytes, tightRowBytes)
        }
        return output
    }

    fun computeScaledSize(width: Int, height: Int, maxWidth: Int): Pair<Int, Int> {
        if (maxWidth <= 0 || width <= maxWidth) {
            return width to height
        }
        val targetWidth = maxWidth
        val targetHeight = maxOf(1, ((height.toLong() * targetWidth) / width).toInt())
        return targetWidth to targetHeight
    }
}

internal class AndroidVirtualDisplayHandle(
    override val displayId: Int,
    private val virtualDisplay: VirtualDisplay,
    private val imageReader: ImageReader,
    override val imePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome? = null,
    private val sourceWidth: Int = imageReader.width,
    private val sourceHeight: Int = imageReader.height,
) : VirtualDisplayHandle {

    private val released = java.util.concurrent.atomic.AtomicBoolean(false)
    private val imageLock = Any()
    private var retainedImage: Image? = null
    private val mirrorLock = Any()

    // 默认 null：开关关闭时不创建编码器、GL Tee 或后台线程（零开销）
    @Volatile
    private var mirrorSession: VirtualDisplayMirrorSession? = null

    fun onImageAvailable(reader: ImageReader) {
        synchronized(imageLock) {
            if (released.get()) return
            val fresh = runCatching { reader.acquireLatestImage() }.getOrNull() ?: return
            runCatching { retainedImage?.close() }
            retainedImage = fresh
        }
    }

    override fun captureFrame(maxWidth: Int, quality: Int): ByteArray? {
        val rawWidth: Int
        val rawHeight: Int
        val tightBytes: ByteArray
        synchronized(imageLock) {
            if (released.get()) return null
            val fresh = runCatching { imageReader.acquireLatestImage() }.getOrNull()
            if (fresh != null) {
                runCatching { retainedImage?.close() }
                retainedImage = fresh
            }
            val image = retainedImage ?: return null
            rawWidth = image.width
            rawHeight = image.height
            val plane = image.planes.firstOrNull() ?: return null
            tightBytes = FrameBufferProcessor.stripRowStridePadding(
                buffer = plane.buffer,
                width = rawWidth,
                height = rawHeight,
                pixelStride = plane.pixelStride,
                rowStride = plane.rowStride,
            )
        }

        val rawBitmap = Bitmap.createBitmap(rawWidth, rawHeight, Bitmap.Config.ARGB_8888)
        var finalBitmap: Bitmap = rawBitmap
        try {
            rawBitmap.copyPixelsFromBuffer(ByteBuffer.wrap(tightBytes))
            val (targetWidth, targetHeight) = FrameBufferProcessor.computeScaledSize(rawWidth, rawHeight, maxWidth)
            if (targetWidth != rawWidth || targetHeight != rawHeight) {
                finalBitmap = Bitmap.createScaledBitmap(rawBitmap, targetWidth, targetHeight, true)
            }
            val out = ByteArrayOutputStream()
            val ok = finalBitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)
            return if (ok) out.toByteArray() else null
        } finally {
            if (finalBitmap !== rawBitmap) {
                runCatching { finalBitmap.recycle() }
            }
            runCatching { rawBitmap.recycle() }
        }
    }

    private fun getOrCreateMirrorSession(): VirtualDisplayMirrorSession {
        mirrorSession?.let { return it }
        return synchronized(mirrorLock) {
            mirrorSession ?: VirtualDisplayMirrorSession(
                boundDisplayId = displayId,
                sourceWidth = sourceWidth,
                sourceHeight = sourceHeight,
                primaryImageReaderSurface = imageReader.surface,
                attachDisplaySurface = { surface ->
                    if (!released.get()) {
                        virtualDisplay.surface = surface
                    }
                },
            ).also { mirrorSession = it }
        }
    }

    override fun startMirror(config: MirrorEncoderConfig, outputSink: MirrorOutputSink): Boolean {
        if (released.get()) return false
        return getOrCreateMirrorSession().start(displayId, config, outputSink)
    }

    override fun startMirrorWithPipe(
        outputStream: java.io.OutputStream,
        config: MirrorEncoderConfig,
        onBrokenPipe: (Throwable) -> Unit,
    ): Boolean {
        if (released.get()) {
            runCatching { outputStream.close() }
            return false
        }
        val sink = io.github.wonceylan.wishghost.mirror.PipeWriterMirrorSink(
            displayId = displayId,
            outputStream = outputStream,
            onBrokenPipe = { err ->
                // 避免在 MediaCodec drainThread 内同步调用 stopMirror/release 造成线程自 join 与并发释放编码器
                Thread({
                    runCatching { stopMirror("pipe_broken") }
                    runCatching { onBrokenPipe(err) }
                }, "wg-mirror-broken-pipe-$displayId").apply {
                    isDaemon = true
                    start()
                }
            },
        )
        return startMirror(config, sink)
    }

    override fun startMirrorToFile(outputFile: File, config: MirrorEncoderConfig): Boolean {
        if (released.get()) return false
        return getOrCreateMirrorSession().startToLocalFile(displayId, outputFile, config)
    }

    override fun stopMirror(reason: String) {
        mirrorSession?.stop(reason)
    }

    override fun requestMirrorKeyFrame(): Boolean = mirrorSession?.requestKeyFrame() ?: false

    override fun mirrorSnapshot(): MirrorSessionSnapshot? = mirrorSession?.snapshot()

    override fun attachMirrorOverlaySurface(
        overlaySurface: android.view.Surface,
        width: Int,
        height: Int,
    ): Boolean {
        if (released.get()) return false
        return getOrCreateMirrorSession().attachOverlaySurface(displayId, overlaySurface, width, height)
    }

    override fun detachMirrorOverlaySurface(reason: String) {
        mirrorSession?.detachOverlaySurface(reason)
    }

    override fun release() {
        if (!released.compareAndSet(false, true)) return
        runCatching { mirrorSession?.stopAll("virtual_display_release") }
        mirrorSession = null
        runCatching { imageReader.setOnImageAvailableListener(null, null) }
        synchronized(imageLock) {
            runCatching { retainedImage?.close() }
            retainedImage = null
        }
        runCatching { virtualDisplay.surface = null }
        runCatching { virtualDisplay.release() }
        runCatching { imageReader.close() }
    }
}

internal class AndroidVirtualDisplayBackend(
    private val rawBaseContext: Context?,
) : VirtualDisplayBackend {

    private val fakeContext = FakeContext(rawBaseContext)
    private val appOpsReader = AndroidAppOpsReader(fakeContext)
    private val batteryStatsReader = AndroidBatteryStatsReader(fakeContext)
    private val handlerLock = Any()

    @Volatile
    private var readerThread: HandlerThread? = null

    @Volatile
    private var readerHandler: Handler? = null

    override fun processUid(): Int = Process.myUid()

    override fun fakePackageName(): String = fakeContext.packageName

    override fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
    ): VirtualDisplayHandle = createVirtualDisplay(
        name = name,
        width = width,
        height = height,
        densityDpi = densityDpi,
        flags = flags,
        imePolicy = HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY,
    )

    override fun createVirtualDisplay(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
        imePolicy: Int,
    ): VirtualDisplayHandle {
        HiddenApiSupport.ensureExempted()
        val myUid = FakeContext.resolveProcessUid { Process.myUid() }
        var downgradeError: String? = null

        // Issue #1: root(uid=0) 模式下借鉴 Droidance (Apache-2.0) 在独立 app_process 中主动降级为
        // uid/gid=2000 (com.android.shell) 仅负责建屏/读帧/释放；主特权进程保持 root 不变。
        // 已是 uid=2000 时跳过此分支，完全走原有直连路径。
        if (ShellDisplayHelperProtocol.shouldUseShellDowngradeHelper(myUid)) {
            val apkPath = ShellDisplayHelperLauncher.resolveOwnApkPath(rawBaseContext)
            if (apkPath.isNullOrBlank()) {
                downgradeError = "apk_path_unavailable"
                runCatching {
                    android.util.Log.w("MuseShizukuVD", "ShellDisplayHelper skipped: $downgradeError")
                }
            } else {
                when (
                    val launchResult = ShellDisplayHelperLauncher.launch(
                        apkPath = apkPath,
                        name = name,
                        width = width,
                        height = height,
                        densityDpi = densityDpi,
                        flags = flags,
                        imePolicy = imePolicy,
                    )
                ) {
                    is ShellDisplayHelperLauncher.LaunchResult.Success -> return launchResult.handle
                    is ShellDisplayHelperLauncher.LaunchResult.Failure -> {
                        downgradeError = launchResult.reason
                        runCatching {
                            android.util.Log.w(
                                "MuseShizukuVD",
                                "ShellDisplayHelper downgrade failed, falling back to direct createVirtualDisplay: $downgradeError",
                            )
                        }
                    }
                }
            }
        }

        return createVirtualDisplayDirect(
            name = name,
            width = width,
            height = height,
            densityDpi = densityDpi,
            flags = flags,
            imePolicy = imePolicy,
            myUid = myUid,
            downgradeError = downgradeError,
        )
    }

    private fun buildCreateDiagnostics(
        myUid: Int,
        downgradeError: String?,
    ): String {
        val shizukuUid = runCatching { rikka.shizuku.Shizuku.getUid() }.getOrNull()
        val pm = runCatching {
            rawBaseContext?.packageManager
                ?: HiddenApiSupport.resolveSystemContext()?.packageManager
        }.getOrNull()
        var pkgErr: String? = null
        val pkgsForUid0 = if (pm == null) {
            pkgErr = "pm_null"
            null
        } else {
            try {
                pm.getPackagesForUid(0)?.toList()
            } catch (t: Throwable) {
                pkgErr = "${t.javaClass.simpleName}:${t.message ?: "unknown"}"
                null
            }
        }
        return ShellIdentityDiagnostics.formatDiagnosticSuffix(
            processUid = myUid,
            shizukuUid = shizukuUid,
            packageName = fakeContext.packageName,
            packagesForUid0 = pkgsForUid0,
            packagesForUid0Error = pkgErr,
            downgradeError = downgradeError,
        )
    }

    private fun createVirtualDisplayDirect(
        name: String,
        width: Int,
        height: Int,
        densityDpi: Int,
        flags: Int,
        imePolicy: Int,
        myUid: Int,
        downgradeError: String?,
    ): VirtualDisplayHandle {
        val handler = getOrCreateReaderHandler()
        val imageReader = ImageReader.newInstance(
            width,
            height,
            PixelFormat.RGBA_8888,
            IMAGE_READER_MAX_IMAGES,
        )

        val displayManager = fakeContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
        if (displayManager == null) {
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 无法通过 FakeContext 获取 DisplayManager $diag")
        }

        val virtualDisplay = try {
            displayManager.createVirtualDisplay(
                name,
                width,
                height,
                densityDpi,
                imageReader.surface,
                flags,
            )
        } catch (t: Throwable) {
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            if (t is SecurityException) {
                throw SecurityException("${t.message ?: "SecurityException"} $diag", t)
            }
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: ${t.javaClass.simpleName}: ${t.message ?: "unknown"} $diag",
                t,
            )
        }

        if (virtualDisplay == null) {
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: DisplayManager.createVirtualDisplay 返回 null $diag")
        }

        val displayId = virtualDisplay.display?.displayId ?: -1
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { virtualDisplay.surface = null }
            runCatching { virtualDisplay.release() }
            runCatching { imageReader.close() }
            val diag = buildCreateDiagnostics(myUid, downgradeError)
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 创建虚拟屏返回无效 displayId=$displayId $diag")
        }

        // 按可配置策略设置虚拟屏 IME policy（v0.4.24 起默认 DISPLAY_IME_POLICY_LOCAL(0) 隔离主屏 IME 上下文，可回退 HIDE(2)）；
        // 仅在 ROM 明确拒绝首选策略时降级尝试备选策略，并将结果/失败/异常写入诊断结构与 logcat（不静默吞掉）。
        val imeOutcome = HiddenApiSupport.setDisplayImePolicyForVirtualDisplay(
            displayId = displayId,
            preferredPolicy = imePolicy,
        )
        runCatching {
            val tag = "MuseShizukuVD"
            if (imeOutcome.applied && !imeOutcome.degraded) {
                android.util.Log.i(tag, "setDisplayImePolicy ok: displayId=$displayId, policy=${imeOutcome.policy}(${imeOutcome.policyName}), api=${imeOutcome.api}")
            } else {
                android.util.Log.w(tag, "setDisplayImePolicy degraded/failed: displayId=$displayId, applied=${imeOutcome.applied}, policy=${imeOutcome.policy}, error=${imeOutcome.error}")
            }
        }

        val handle = AndroidVirtualDisplayHandle(
            displayId = displayId,
            virtualDisplay = virtualDisplay,
            imageReader = imageReader,
            imePolicyOutcome = imeOutcome,
            sourceWidth = width,
            sourceHeight = height,
        )
        // 持续消费并仅保留最新 1 帧，避免缓冲区阻塞的同时确保静态屏幕也可截图
        imageReader.setOnImageAvailableListener({ reader ->
            handle.onImageAvailable(reader)
        }, handler)
        return handle
    }

    override fun displayExists(displayId: Int): Boolean {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) return false
        return runCatching {
            val dm = fakeContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            dm?.getDisplay(displayId) != null
        }.getOrDefault(false)
    }

    override fun getDisplay0ForegroundPackage(): String? {
        return HiddenApiSupport.getDisplay0ForegroundPackage()
    }

    override fun getDisplay0ForegroundTask(): HiddenApiSupport.DisplayTaskRecord? {
        return HiddenApiSupport.getDisplay0ForegroundTask()
    }

    override fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow? {
        return HiddenApiSupport.getDisplayForegroundWindow(displayId)
    }

    override fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord> {
        return HiddenApiSupport.listTasksForDisplay(displayId)
    }

    override fun moveTaskToFront(taskId: Int, displayId: Int): Boolean {
        return HiddenApiSupport.moveTaskToFront(taskId, displayId)
    }

    override fun moveTaskToFrontWithDiagnostics(
        taskId: Int,
        displayId: Int,
        launchBehind: Boolean,
    ): HiddenApiSupport.MoveTaskToFrontOutcome {
        return HiddenApiSupport.moveTaskToFrontWithOptions(taskId, displayId, launchBehind = launchBehind)
    }

    override fun getDisplayPowerState(displayId: Int): HiddenApiSupport.DisplayPowerState {
        return HiddenApiSupport.getDisplayPowerState(fakeContext, displayId)
    }

    override fun wakeVirtualDisplay(displayId: Int, uptimeMs: Long): HiddenApiSupport.PerDisplayWakeOutcome {
        return HiddenApiSupport.wakeUpVirtualDisplay(fakeContext, displayId, uptimeMs)
    }

    override fun moveTaskToDisplayBackground(
        taskId: Int,
        targetDisplayId: Int,
    ): HiddenApiSupport.MoveTaskToDisplayOutcome {
        return HiddenApiSupport.moveTaskToDisplayBackground(taskId, targetDisplayId)
    }

    override fun restoreDisplay0ForegroundTask(taskId: Int): Boolean {
        return HiddenApiSupport.restoreDisplay0ForegroundTask(taskId)
    }

    override fun restoreMainDisplayFocus(
        display0TaskId: Int?,
        display0Package: String?,
    ): HiddenApiSupport.FocusRestoreOutcome {
        return HiddenApiSupport.restoreMainDisplayFocus(display0TaskId, display0Package)
    }

    override fun restoreMainDisplayFocusWithBaseline(
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState?,
    ): HiddenApiSupport.FocusRestoreOutcome {
        return HiddenApiSupport.restoreMainDisplayFocus(
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            baselineState = baselineState,
        )
    }

    override fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: HiddenApiSupport.MainDisplayFocusAndImeState?,
        allowFocusBounce: Boolean,
        bounceOnImeInputHidden: Boolean,
    ): HiddenApiSupport.ImeBindingRecoveryOutcome {
        return HiddenApiSupport.recoverMainDisplayImeBinding(
            virtualDisplayId = virtualDisplayId,
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            baselineState = baselineState,
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = bounceOnImeInputHidden,
        )
    }

    override fun getFocusedDisplayId(): Int? {
        return HiddenApiSupport.getFocusedDisplayId()
    }

    override fun getMainDisplayFocusAndImeState(): HiddenApiSupport.MainDisplayFocusAndImeState {
        return HiddenApiSupport.getMainDisplayFocusAndImeState()
    }

    override fun removeTask(taskId: Int): HiddenApiSupport.RemoveTaskOutcome {
        return HiddenApiSupport.removeTask(taskId)
    }

    override fun injectMotionEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        x: Float,
        y: Float,
    ): Boolean {
        return HiddenApiSupport.injectMotionEvent(displayId, action, downTimeMs, eventTimeMs, x, y)
    }

    override fun injectKeyEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        keyCode: Int,
    ): Boolean {
        return HiddenApiSupport.injectKeyEvent(displayId, action, downTimeMs, eventTimeMs, keyCode)
    }

    override fun queryAppOps(packageName: String?, hours: Int): String {
        return appOpsReader.queryAppOps(packageName, hours)
    }

    override fun queryBatteryStats(packageName: String?, topN: Int): String {
        return batteryStatsReader.queryBatteryStats(packageName, topN)
    }

    override fun dumpDisplayTreeViaUiAutomation(
        displayId: Int,
        maxNodes: Int,
        timeoutMs: Int,
    ): UiAutomationTreeFallbackResult {
        val fg = runCatching { getDisplayForegroundWindow(displayId) }.getOrNull()
        return UiAutomationTreeFallback.dumpVirtualDisplayTree(
            context = fakeContext,
            displayId = displayId,
            maxNodes = maxNodes,
            timeoutMs = timeoutMs,
            foregroundWindow = fg,
        )
    }

    override fun wakeUpDevice(
        reason: String,
        method: String,
        force: Boolean,
    ): DeviceWakeResult {
        return HiddenApiSupport.wakeUpDevice(
            context = fakeContext,
            uptimeMs = android.os.SystemClock.uptimeMillis(),
            reason = reason,
            method = method,
            force = force,
        )
    }

    override fun launchApp(packageName: String, activityName: String?, displayId: Int): Int {
        return launchAppWithDiagnostics(packageName, activityName, displayId, launchBehind = false).startResult
    }

    override fun launchAppWithDiagnostics(
        packageName: String,
        activityName: String?,
        displayId: Int,
        launchBehind: Boolean,
    ): HiddenApiSupport.LaunchAppOutcome {
        val intent = if (!activityName.isNullOrBlank()) {
            val resolvedClass = if (activityName.startsWith(".")) {
                packageName + activityName
            } else {
                activityName
            }
            Intent(Intent.ACTION_MAIN).apply {
                addCategory(Intent.CATEGORY_LAUNCHER)
                component = ComponentName(packageName, resolvedClass)
            }
        } else {
            val pm = fakeContext.packageManager
            pm.getLaunchIntentForPackage(packageName)
                ?: throw IllegalStateException("${ErrorCodes.ERR_APP_NOT_FOUND}: 未找到应用启动入口: $packageName")
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (launchBehind) {
            // FLAG_ACTIVITY_NO_USER_ACTION 防止主屏前台 Activity 收到伪造的 onUserLeaveHint()；
            // FLAG_ACTIVITY_NO_ANIMATION 减少虚拟屏启动过渡动画对窗口状态切换的扰动。
            intent.addFlags(Intent.FLAG_ACTIVITY_NO_USER_ACTION or Intent.FLAG_ACTIVITY_NO_ANIMATION)
        }
        val intentFlags = intent.flags

        var behindApplied = false
        var behindApi: String? = null
        var behindFallback = false
        var behindError: String? = null

        val primaryOptions = if (launchBehind) {
            try {
                @Suppress("DEPRECATION")
                val opts = ActivityOptions.makeTaskLaunchBehind().apply {
                    setLaunchDisplayId(displayId)
                }
                behindApplied = true
                behindApi = "ActivityOptions.makeTaskLaunchBehind+setLaunchDisplayId"
                opts
            } catch (t: Throwable) {
                behindFallback = true
                behindError = "makeTaskLaunchBehind_failed:${t.javaClass.simpleName}:${t.message ?: "unknown"}"
                ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }
            }
        } else {
            ActivityOptions.makeBasic().apply {
                setLaunchDisplayId(displayId)
            }
        }

        return try {
            val (startRes, api) = HiddenApiSupport.startActivityAsShellWithApi(
                intent = intent,
                optionsBundle = primaryOptions.toBundle(),
                callingPackageName = fakeContext.packageName,
            )
            if (launchBehind && behindApplied && startRes < 0) {
                val fallbackOpts = ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }
                val (fbRes, fbApi) = HiddenApiSupport.startActivityAsShellWithApi(
                    intent = intent,
                    optionsBundle = fallbackOpts.toBundle(),
                    callingPackageName = fakeContext.packageName,
                )
                HiddenApiSupport.LaunchAppOutcome(
                    startResult = fbRes,
                    launchApi = fbApi,
                    intentFlags = intentFlags,
                    launchBehindRequested = true,
                    launchBehindApplied = false,
                    launchBehindApi = behindApi,
                    launchBehindFallback = true,
                    launchBehindError = "startResult_negative($startRes)_fallback_basic",
                )
            } else {
                HiddenApiSupport.LaunchAppOutcome(
                    startResult = startRes,
                    launchApi = api,
                    intentFlags = intentFlags,
                    launchBehindRequested = launchBehind,
                    launchBehindApplied = behindApplied,
                    launchBehindApi = behindApi,
                    launchBehindFallback = behindFallback,
                    launchBehindError = behindError,
                )
            }
        } catch (t: Throwable) {
            if (launchBehind && behindApplied) {
                val fallbackOpts = ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }
                val (fbRes, fbApi) = HiddenApiSupport.startActivityAsShellWithApi(
                    intent = intent,
                    optionsBundle = fallbackOpts.toBundle(),
                    callingPackageName = fakeContext.packageName,
                )
                HiddenApiSupport.LaunchAppOutcome(
                    startResult = fbRes,
                    launchApi = fbApi,
                    intentFlags = intentFlags,
                    launchBehindRequested = true,
                    launchBehindApplied = false,
                    launchBehindApi = behindApi,
                    launchBehindFallback = true,
                    launchBehindError = "launch_behind_exception(${t.javaClass.simpleName}:${t.message ?: "unknown"})_fallback_basic",
                )
            } else {
                throw t
            }
        }
    }

    override fun shutdown() {
        synchronized(handlerLock) {
            readerHandler = null
            readerThread?.quitSafely()
            readerThread = null
        }
    }

    private fun getOrCreateReaderHandler(): Handler {
        readerHandler?.let { return it }
        return synchronized(handlerLock) {
            readerHandler ?: run {
                val thread = HandlerThread("muse-vd-image-reader").apply { start() }
                val handler = Handler(thread.looper)
                readerThread = thread
                readerHandler = handler
                handler
            }
        }
    }

    companion object {
        private const val IMAGE_READER_MAX_IMAGES = 4
    }
}

