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
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import kotlin.system.exitProcess

@Serializable
data class VirtualDisplayTaskInfo(
    @SerialName("task_id") val taskId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    @SerialName("is_foreground") val isForeground: Boolean,
    val redacted: Boolean = false,
)

@Serializable
data class VirtualDisplayTasksPayload(
    @SerialName("display_id") val displayId: Int,
    @SerialName("task_count") val taskCount: Int,
    @SerialName("redacted_count") val redactedCount: Int = 0,
    val tasks: List<VirtualDisplayTaskInfo>,
)

@Serializable
data class VirtualDisplaySwitchResult(
    @SerialName("display_id") val displayId: Int,
    @SerialName("task_id") val taskId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    val switched: Boolean = true,
)

@Serializable
data class VirtualDisplayPowerSnapshot(
    @SerialName("display_id") val displayId: Int,
    @SerialName("device_interactive") val deviceInteractive: Boolean? = null,
    @SerialName("main_display_interactive") val mainDisplayInteractive: Boolean? = null,
    @SerialName("main_display_state") val mainDisplayState: Int? = null,
    @SerialName("virtual_display_state") val virtualDisplayState: Int? = null,
    @SerialName("virtual_display_interactive") val virtualDisplayInteractive: Boolean? = null,
    @SerialName("virtual_display_awake") val virtualDisplayAwake: Boolean = false,
)

@Serializable
data class VirtualDisplayWakeResult(
    @SerialName("display_id") val displayId: Int,
    val triggered: Boolean = false,
    val woken: Boolean = false,
    val degraded: Boolean = false,
    @SerialName("device_interactive") val deviceInteractive: Boolean? = null,
    @SerialName("display_state") val displayState: Int? = null,
    @SerialName("main_display_interactive_before") val mainDisplayInteractiveBefore: Boolean? = null,
    @SerialName("main_display_interactive_after") val mainDisplayInteractiveAfter: Boolean? = null,
    @SerialName("main_display_state_before") val mainDisplayStateBefore: Int? = null,
    @SerialName("main_display_state_after") val mainDisplayStateAfter: Int? = null,
    @SerialName("virtual_display_state_before") val virtualDisplayStateBefore: Int? = null,
    @SerialName("virtual_display_state_after") val virtualDisplayStateAfter: Int? = null,
    @SerialName("virtual_display_interactive_before") val virtualDisplayInteractiveBefore: Boolean? = null,
    @SerialName("virtual_display_interactive_after") val virtualDisplayInteractiveAfter: Boolean? = null,
    @SerialName("device_interactive_before") val deviceInteractiveBefore: Boolean? = null,
    @SerialName("device_interactive_after") val deviceInteractiveAfter: Boolean? = null,
    val api: String? = null,
    val reason: String? = null,
)

@Serializable
data class VirtualDisplayDestroyResult(
    @SerialName("display_id") val displayId: Int,
    val destroyed: Boolean,
    @SerialName("migration_attempted") val migrationAttempted: Boolean = false,
    @SerialName("migrated_task_ids") val migratedTaskIds: List<Int> = emptyList(),
    @SerialName("failed_task_ids") val failedTaskIds: List<Int> = emptyList(),
    @SerialName("migration_degraded") val migrationDegraded: Boolean = false,
    @SerialName("migration_api") val migrationApi: String? = null,
    @SerialName("migration_error") val migrationError: String? = null,
    @SerialName("display0_foreground_restored") val display0ForegroundRestored: Boolean = false,
)

interface VirtualDisplayHandle {
    val displayId: Int
    fun captureFrame(maxWidth: Int, quality: Int): ByteArray? = null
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

    fun displayExists(displayId: Int): Boolean
    fun getDisplay0ForegroundPackage(): String?
    fun getDisplay0ForegroundTask(): HiddenApiSupport.DisplayTaskRecord? = null
    fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow?
    fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord>
    fun moveTaskToFront(taskId: Int, displayId: Int): Boolean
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
    fun launchApp(packageName: String, activityName: String?, displayId: Int): Int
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
) : VirtualDisplayHandle {

    private val released = java.util.concurrent.atomic.AtomicBoolean(false)
    private val imageLock = Any()
    private var retainedImage: Image? = null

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

    override fun release() {
        if (!released.compareAndSet(false, true)) return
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
    baseContext: Context?,
) : VirtualDisplayBackend {

    private val fakeContext = FakeContext(baseContext)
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
    ): VirtualDisplayHandle {
        HiddenApiSupport.ensureExempted()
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
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 无法通过 FakeContext 获取 DisplayManager")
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
            throw t
        }

        if (virtualDisplay == null) {
            runCatching { imageReader.close() }
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: DisplayManager.createVirtualDisplay 返回 null")
        }

        val displayId = virtualDisplay.display?.displayId ?: -1
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { virtualDisplay.surface = null }
            runCatching { virtualDisplay.release() }
            runCatching { imageReader.close() }
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 创建虚拟屏返回无效 displayId=$displayId")
        }

        // Best-effort 锁定虚拟屏 IME 策略为 LOCAL，防止虚拟屏输入法弹到主屏（Display 0）
        HiddenApiSupport.setDisplayImePolicyLocal(displayId)

        val handle = AndroidVirtualDisplayHandle(
            displayId = displayId,
            virtualDisplay = virtualDisplay,
            imageReader = imageReader,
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

    override fun launchApp(packageName: String, activityName: String?, displayId: Int): Int {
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

        val options = ActivityOptions.makeBasic().apply {
            setLaunchDisplayId(displayId)
        }
        return HiddenApiSupport.startActivityAsShell(intent, options.toBundle())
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

/**
 * 与 Binder Stub 解耦的核心服务逻辑层，便于在纯 JVM 单元测试中直接验证虚拟屏生命周期、
 * 黑名单拦截、Display0 前台冲突检查与资源释放逻辑。
 */
internal class MuseShizukuServiceCore(
    private val backend: VirtualDisplayBackend,
    private val virtualDisplayFlagsProvider: () -> Int = { HiddenApiSupport.computeVirtualDisplayFlags() },
) {

    private val sessionLock = Any()
    private val sessions = LinkedHashMap<Int, VirtualDisplayHandle>()
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun releaseAllResources() {
        val toRelease = synchronized(sessionLock) {
            val copy = sessions.values.toList()
            sessions.clear()
            copy
        }
        for (handle in toRelease) {
            runCatching { handle.release() }
        }
        runCatching { backend.shutdown() }
    }

    fun activeDisplayIds(): Set<Int> {
        return synchronized(sessionLock) {
            sessions.keys.toSet()
        }
    }

    fun ping(): String {
        HiddenApiSupport.ensureExempted()
        val count = synchronized(sessionLock) { sessions.size }
        return "pong:uid=${backend.processUid()},pkg=${backend.fakePackageName()},displays=$count"
    }

    fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int {
        if (width < 0 || height < 0 || densityDpi < 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: createVirtualDisplay 尺寸与 DPI 不可为负数")
        }
        val safeName = name?.trim()?.takeIf { it.isNotEmpty() } ?: MuseShizukuUserService.DEFAULT_VIRTUAL_DISPLAY_NAME
        val targetWidth = if (width == 0) HiddenApiSupport.DEFAULT_VD_WIDTH else width
        val targetHeight = if (height == 0) HiddenApiSupport.DEFAULT_VD_HEIGHT else height
        val targetDpi = if (densityDpi == 0) HiddenApiSupport.DEFAULT_VD_DPI else densityDpi
        val flags = virtualDisplayFlagsProvider()

        val handle = backend.createVirtualDisplay(
            name = safeName,
            width = targetWidth,
            height = targetHeight,
            densityDpi = targetDpi,
            flags = flags,
        )
        if (handle.displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { handle.release() }
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 创建虚拟屏返回无效 displayId=${handle.displayId}")
        }

        synchronized(sessionLock) {
            sessions[handle.displayId] = handle
        }
        return handle.displayId
    }

    fun destroyVirtualDisplay(displayId: Int): Boolean {
        return destroyVirtualDisplayWithMigrationInternal(displayId).destroyed
    }

    fun destroyVirtualDisplayWithMigration(displayId: Int): String {
        return json.encodeToString(destroyVirtualDisplayWithMigrationInternal(displayId))
    }

    internal fun destroyVirtualDisplayWithMigrationInternal(displayId: Int): VirtualDisplayDestroyResult {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止销毁主屏或无效 displayId=$displayId")
        }
        val handle = synchronized(sessionLock) {
            sessions[displayId]
        } ?: return VirtualDisplayDestroyResult(
            displayId = displayId,
            destroyed = false,
        )

        var migrationAttempted = false
        val migratedTaskIds = mutableListOf<Int>()
        val failedTaskIds = mutableListOf<Int>()
        var migrationDegraded = false
        var migrationApi: String? = null
        val migrationErrors = mutableListOf<String>()
        var display0ForegroundRestored = false

        try {
            val display0FgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
            val tasksOnDisplay = try {
                backend.listDisplayTasks(displayId)
            } catch (t: Throwable) {
                migrationAttempted = true
                migrationDegraded = true
                migrationErrors += "list_tasks_failed:${t.message ?: t.javaClass.simpleName}"
                emptyList()
            }

            if (tasksOnDisplay.isNotEmpty()) {
                migrationAttempted = true
                var needsDisplay0ForegroundRestore = false
                // 按 Z-order 逆序（后台任务先回迁，前台任务后回迁）迁回主屏，
                // 恢复主屏原前台后可保持虚拟屏内任务栈的相对顺序。
                for (task in tasksOnDisplay.asReversed()) {
                    val outcome = try {
                        backend.moveTaskToDisplayBackground(task.taskId, HiddenApiSupport.DEFAULT_DISPLAY_ID)
                    } catch (t: Throwable) {
                        HiddenApiSupport.MoveTaskToDisplayOutcome(
                            moved = false,
                            placedInBackground = false,
                            error = "exception:${t.message ?: t.javaClass.simpleName}",
                        )
                    }
                    if (outcome.moved) {
                        migratedTaskIds += task.taskId
                        if (migrationApi == null && !outcome.api.isNullOrBlank()) {
                            migrationApi = outcome.api
                        }
                        if (!outcome.placedInBackground) {
                            needsDisplay0ForegroundRestore = true
                        }
                    } else {
                        failedTaskIds += task.taskId
                        migrationDegraded = true
                        val errMsg = outcome.error?.takeIf { it.isNotBlank() } ?: "move_failed"
                        migrationErrors += "task_${task.taskId}:$errMsg"
                    }
                }

                if (needsDisplay0ForegroundRestore && display0FgTask != null) {
                    val restored = runCatching {
                        backend.restoreDisplay0ForegroundTask(display0FgTask.taskId)
                    }.getOrDefault(false)
                    display0ForegroundRestored = restored
                    if (!restored) {
                        migrationErrors += "restore_d0_fg_failed:task_${display0FgTask.taskId}"
                    }
                }
            }
        } finally {
            synchronized(sessionLock) {
                sessions.remove(displayId)
            }
            handle.release()
        }

        return VirtualDisplayDestroyResult(
            displayId = displayId,
            destroyed = true,
            migrationAttempted = migrationAttempted,
            migratedTaskIds = migratedTaskIds,
            failedTaskIds = failedTaskIds,
            migrationDegraded = migrationDegraded,
            migrationApi = migrationApi,
            migrationError = migrationErrors.takeIf { it.isNotEmpty() }?.joinToString("; "),
            display0ForegroundRestored = display0ForegroundRestored,
        )
    }

    fun getDisplayPowerState(displayId: Int): String {
        return json.encodeToString(getDisplayPowerStateInternal(displayId))
    }

    internal fun getDisplayPowerStateInternal(displayId: Int): VirtualDisplayPowerSnapshot {
        requireVirtualDisplayExists(displayId, "getDisplayPowerState")
        val state = runCatching { backend.getDisplayPowerState(displayId) }
            .getOrElse { HiddenApiSupport.DisplayPowerState(deviceInteractive = null, displayState = null) }
        return VirtualDisplayPowerSnapshot(
            displayId = displayId,
            deviceInteractive = state.deviceInteractive,
            mainDisplayInteractive = state.mainDisplayInteractive,
            mainDisplayState = state.mainDisplayState,
            virtualDisplayState = state.displayState,
            virtualDisplayInteractive = state.virtualDisplayInteractive,
            virtualDisplayAwake = state.isVirtualDisplayAwake,
        )
    }

    fun wakeVirtualDisplayIfNeeded(displayId: Int): String {
        return json.encodeToString(wakeVirtualDisplayIfNeededInternal(displayId))
    }

    internal fun wakeVirtualDisplayIfNeededInternal(displayId: Int): VirtualDisplayWakeResult {
        requireVirtualDisplayExists(displayId, "wakeVirtualDisplayIfNeeded")
        val beforeState = runCatching {
            backend.getDisplayPowerState(displayId)
        }.getOrElse { err ->
            return VirtualDisplayWakeResult(
                displayId = displayId,
                triggered = true,
                woken = false,
                degraded = true,
                reason = "query_power_state_failed:${err.message ?: err.javaClass.simpleName}",
            )
        }

        if (!beforeState.shouldWakeVirtualDisplay) {
            return VirtualDisplayWakeResult(
                displayId = displayId,
                triggered = false,
                woken = false,
                degraded = false,
                deviceInteractive = beforeState.deviceInteractive,
                displayState = beforeState.displayState,
                mainDisplayInteractiveBefore = beforeState.mainDisplayInteractive,
                mainDisplayInteractiveAfter = beforeState.mainDisplayInteractive,
                mainDisplayStateBefore = beforeState.mainDisplayState,
                mainDisplayStateAfter = beforeState.mainDisplayState,
                virtualDisplayStateBefore = beforeState.displayState,
                virtualDisplayStateAfter = beforeState.displayState,
                virtualDisplayInteractiveBefore = beforeState.virtualDisplayInteractive,
                virtualDisplayInteractiveAfter = beforeState.virtualDisplayInteractive,
                deviceInteractiveBefore = beforeState.deviceInteractive,
                deviceInteractiveAfter = beforeState.deviceInteractive,
                api = null,
                reason = "already_awake",
            )
        }

        val outcome = runCatching {
            backend.wakeVirtualDisplay(displayId, backend.uptimeMillis())
        }.getOrElse { err ->
            HiddenApiSupport.PerDisplayWakeOutcome(
                woken = false,
                degraded = true,
                api = null,
                reason = "exception:${err.message ?: err.javaClass.simpleName}",
            )
        }
        val afterState = runCatching {
            backend.getDisplayPowerState(displayId)
        }.getOrNull() ?: beforeState

        return VirtualDisplayWakeResult(
            displayId = displayId,
            triggered = true,
            woken = outcome.woken,
            degraded = outcome.degraded,
            deviceInteractive = afterState.deviceInteractive,
            displayState = afterState.displayState,
            mainDisplayInteractiveBefore = beforeState.mainDisplayInteractive,
            mainDisplayInteractiveAfter = afterState.mainDisplayInteractive,
            mainDisplayStateBefore = beforeState.mainDisplayState,
            mainDisplayStateAfter = afterState.mainDisplayState,
            virtualDisplayStateBefore = beforeState.displayState,
            virtualDisplayStateAfter = afterState.displayState,
            virtualDisplayInteractiveBefore = beforeState.virtualDisplayInteractive,
            virtualDisplayInteractiveAfter = afterState.virtualDisplayInteractive,
            deviceInteractiveBefore = beforeState.deviceInteractive,
            deviceInteractiveAfter = afterState.deviceInteractive,
            api = outcome.api,
            reason = outcome.reason,
        )
    }

    fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: launchAppOnDisplay 缺少有效 packageName")
        }
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止向主屏或无效 displayId=$displayId 启动应用")
        }

        if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标应用命中本地安全黑名单，拒绝在虚拟屏启动: $pkg",
            )
        }
        val act = activityName?.trim()?.takeIf { it.isNotEmpty() }
        if (act != null && SecurityBlacklist.isSensitiveActivity(pkg, act)) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标 Activity 命中敏感页面熔断规则，拒绝启动: $pkg/$act",
            )
        }

        val displayExists = synchronized(sessionLock) { sessions.containsKey(displayId) } ||
            backend.displayExists(displayId)
        if (!displayExists) {
            throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")
        }

        // 主屏前台冲突检查：若目标包名正位于 Display 0 前台，拒绝在虚拟屏重复启动
        val display0ForegroundPkg = backend.getDisplay0ForegroundPackage()?.trim()
        if (!display0ForegroundPkg.isNullOrEmpty() && display0ForegroundPkg.equals(pkg, ignoreCase = true)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 $pkg 正位于主屏 Display0 前台，拒绝在虚拟屏启动以避免窗口栈冲突",
            )
        }

        // 优先将虚拟屏上已存在的匹配任务切至前台，避免冷启或破坏多应用栈状态
        val existingTasks = backend.listDisplayTasks(displayId)
        val resolvedAct = act?.let { if (it.startsWith(".")) pkg + it else it }
        val matchingTask = existingTasks.firstOrNull { task ->
            if (!task.packageName.equals(pkg, ignoreCase = true)) {
                false
            } else if (act == null) {
                true
            } else {
                val taskAct = task.activityClassName
                taskAct != null &&
                    (taskAct.equals(resolvedAct, ignoreCase = true) || taskAct.equals(act, ignoreCase = true))
            }
        }
        if (matchingTask != null) {
            if (SecurityBlacklist.isSensitiveActivity(matchingTask.packageName, matchingTask.activityClassName)) {
                throw IllegalStateException(
                    "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标已有任务正位于敏感 Activity，拒绝切换至虚拟屏前台: $pkg",
                )
            }
            if (backend.moveTaskToFront(matchingTask.taskId, displayId)) {
                return true
            }
        }

        val startResult = backend.launchApp(pkg, act, displayId)
        if (startResult < 0) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: 启动应用失败 (startResult=$startResult, package=$pkg, displayId=$displayId)",
            )
        }
        return true
    }

    fun listDisplayTasks(displayId: Int): String {
        requireVirtualDisplayExists(displayId, "listDisplayTasks")
        val rawTasks = backend.listDisplayTasks(displayId)
        var redactedCount = 0
        val sanitized = ArrayList<VirtualDisplayTaskInfo>(rawTasks.size)

        for (task in rawTasks) {
            if (SecurityBlacklist.isSelfPackage(task.packageName) ||
                SecurityBlacklist.isPackageBlacklisted(task.packageName)
            ) {
                redactedCount++
                continue
            }
            if (SecurityBlacklist.isSensitiveActivity(task.packageName, task.activityClassName)) {
                redactedCount++
                sanitized += VirtualDisplayTaskInfo(
                    taskId = task.taskId,
                    packageName = task.packageName,
                    activityName = "[REDACTED]",
                    isForeground = task.isForeground,
                    redacted = true,
                )
                continue
            }
            sanitized += VirtualDisplayTaskInfo(
                taskId = task.taskId,
                packageName = task.packageName,
                activityName = task.activityClassName,
                isForeground = task.isForeground,
                redacted = false,
            )
        }

        return json.encodeToString(
            VirtualDisplayTasksPayload(
                displayId = displayId,
                taskCount = sanitized.size,
                redactedCount = redactedCount,
                tasks = sanitized,
            ),
        )
    }

    fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String {
        requireVirtualDisplayExists(displayId, "switchTaskOnDisplay")
        if (taskId != UNSPECIFIED_TASK_ID && taskId <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay task_id 必须为正整数")
        }
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() }
        if (packageName != null && pkg == null) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay package_name 不可为空白字符串")
        }
        val hasTaskId = taskId > 0
        if (!hasTaskId && pkg == null) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay 需要提供有效 task_id 或 package_name")
        }

        if (pkg != null) {
            if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
                throw IllegalArgumentException(
                    "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标应用命中本地安全黑名单，拒绝切换至虚拟屏前台: $pkg",
                )
            }
            val display0Fg = backend.getDisplay0ForegroundPackage()?.trim()
            if (!display0Fg.isNullOrEmpty() && display0Fg.equals(pkg, ignoreCase = true)) {
                throw IllegalStateException(
                    "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 $pkg 正位于主屏 Display0 前台，拒绝在虚拟屏切换前台以避免窗口栈冲突",
                )
            }
        }

        val tasks = backend.listDisplayTasks(displayId)
        val target = if (hasTaskId) {
            val byId = tasks.firstOrNull { it.taskId == taskId }
                ?: throw IllegalStateException(
                    "${ErrorCodes.ERR_APP_NOT_FOUND}: 虚拟屏 displayId=$displayId 中未找到任务 task_id=$taskId",
                )
            if (pkg != null && !byId.packageName.equals(pkg, ignoreCase = true)) {
                throw IllegalArgumentException(
                    "${ErrorCodes.ERR_INVALID_PARAMS}: task_id=$taskId 所属包名 (${byId.packageName}) 与 package_name=$pkg 不一致",
                )
            }
            byId
        } else {
            tasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) }
                ?: throw IllegalStateException(
                    "${ErrorCodes.ERR_APP_NOT_FOUND}: 虚拟屏 displayId=$displayId 中未找到应用 $pkg 的任务",
                )
        }

        if (SecurityBlacklist.isSelfPackage(target.packageName) ||
            SecurityBlacklist.isPackageBlacklisted(target.packageName)
        ) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标任务命中本地安全黑名单，拒绝切换至虚拟屏前台: ${target.packageName}",
            )
        }
        if (SecurityBlacklist.isSensitiveActivity(target.packageName, target.activityClassName)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标任务正位于敏感 Activity，拒绝切换至虚拟屏前台: ${target.packageName}/${target.activityClassName}",
            )
        }
        val display0Fg = backend.getDisplay0ForegroundPackage()?.trim()
        if (!display0Fg.isNullOrEmpty() && display0Fg.equals(target.packageName, ignoreCase = true)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 ${target.packageName} 正位于主屏 Display0 前台，拒绝在虚拟屏切换前台以避免窗口栈冲突",
            )
        }

        if (!backend.moveTaskToFront(target.taskId, displayId)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: 切换任务至虚拟屏前台失败 (task_id=${target.taskId}, display_id=$displayId)",
            )
        }

        return json.encodeToString(
            VirtualDisplaySwitchResult(
                displayId = displayId,
                taskId = target.taskId,
                packageName = target.packageName,
                activityName = target.activityClassName,
                switched = true,
            ),
        )
    }

    fun injectTap(displayId: Int, x: Float, y: Float): Boolean {
        requireVirtualDisplayExists(displayId, "injectTap")
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectTap 坐标 (x, y) 必须为非负有限数值")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x, y)) {
            return false
        }
        backend.sleepMs(TAP_HOLD_MS)
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x, y)
    }

    fun injectLongPress(
        displayId: Int,
        x: Float,
        y: Float,
        durationMs: Long = DEFAULT_LONG_PRESS_DURATION_MS,
    ): Boolean {
        requireVirtualDisplayExists(displayId, "injectLongPress")
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f ||
            durationMs !in 1L..MAX_SWIPE_DURATION_MS
        ) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectLongPress 坐标与 durationMs 参数非法")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x, y)) {
            return false
        }
        backend.sleepMs(durationMs)
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x, y)
    }

    fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): Boolean {
        requireVirtualDisplayExists(displayId, "injectSwipe")
        if (!x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite() ||
            x1 < 0f || y1 < 0f || x2 < 0f || y2 < 0f || durationMs <= 0L
        ) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectSwipe 坐标与 durationMs 参数非法")
        }
        val steps = buildSwipeSteps(x1, y1, x2, y2, durationMs)
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x1, y1)) {
            return false
        }
        for (step in steps) {
            if (step.delayMs > 0L) {
                backend.sleepMs(step.delayMs)
            }
            val moveTime = backend.uptimeMillis().coerceAtLeast(downTime)
            if (!backend.injectMotionEvent(displayId, MOTION_ACTION_MOVE, downTime, moveTime, step.x, step.y)) {
                runCatching {
                    backend.injectMotionEvent(displayId, MOTION_ACTION_CANCEL, downTime, moveTime, step.x, step.y)
                }
                return false
            }
        }
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x2, y2)
    }

    fun injectKey(displayId: Int, keyCode: Int): Boolean {
        requireVirtualDisplayExists(displayId, "injectKey")
        if (keyCode <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectKey 需要提供有效 keyCode（> 0）")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectKeyEvent(displayId, KEY_ACTION_DOWN, downTime, downTime, keyCode)) {
            return false
        }
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectKeyEvent(displayId, KEY_ACTION_UP, downTime, upTime, keyCode)
    }

    fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 执行 captureFrame")
        }
        if (maxWidth < 0 || quality < 0 || quality > 100) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: captureFrame 参数非法: maxWidth=$maxWidth, quality=$quality")
        }
        val handle = synchronized(sessionLock) { sessions[displayId] }
            ?: throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")

        // 截图前强制校验虚拟屏前台包名与 Activity：命中黑名单或敏感页立即熔断拒绝
        val fg = backend.getDisplayForegroundWindow(displayId)
        when (val guard = SecurityBlacklist.evaluateWindow(fg?.packageName, fg?.activityClassName)) {
            is WindowGuardResult.Blocked -> {
                throw IllegalStateException("${guard.code}: ${guard.reason} (displayId=$displayId)")
            }
            WindowGuardResult.Allowed -> Unit
        }

        val targetQuality = if (quality == 0) DEFAULT_CAPTURE_QUALITY else quality
        return handle.captureFrame(maxWidth, targetQuality)
    }

    fun queryAppOps(packageName: String?, hours: Int): String {
        if (hours <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: queryAppOps hours 必须大于 0: hours=$hours")
        }
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        return backend.queryAppOps(pkgFilter, hours)
    }

    fun queryBatteryStats(packageName: String?, topN: Int): String {
        if (topN !in BatteryStatsDumpParser.MIN_TOP_N..BatteryStatsDumpParser.MAX_TOP_N) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_INVALID_PARAMS}: queryBatteryStats topN 必须在 ${BatteryStatsDumpParser.MIN_TOP_N}..${BatteryStatsDumpParser.MAX_TOP_N} 之间: topN=$topN",
            )
        }
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        return backend.queryBatteryStats(pkgFilter, topN)
    }

    private fun requireVirtualDisplayExists(displayId: Int, actionName: String) {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 执行 $actionName")
        }
        val exists = synchronized(sessionLock) { sessions.containsKey(displayId) } ||
            backend.displayExists(displayId)
        if (!exists) {
            throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")
        }
    }

    internal data class SwipeStep(
        val x: Float,
        val y: Float,
        val delayMs: Long,
    )

    companion object {
        internal const val MOTION_ACTION_DOWN = 0
        internal const val MOTION_ACTION_UP = 1
        internal const val MOTION_ACTION_MOVE = 2
        internal const val MOTION_ACTION_CANCEL = 3
        internal const val KEY_ACTION_DOWN = 0
        internal const val KEY_ACTION_UP = 1

        internal const val TAP_HOLD_MS = 16L
        internal const val DEFAULT_LONG_PRESS_DURATION_MS = 650L
        internal const val TARGET_SWIPE_STEP_MS = 12L
        internal const val MAX_SWIPE_STEP_MS = 16L
        internal const val MAX_SWIPE_DURATION_MS = 60_000L
        internal const val DEFAULT_CAPTURE_QUALITY = 80
        internal const val UNSPECIFIED_TASK_ID = -1

        internal fun buildSwipeSteps(
            x1: Float,
            y1: Float,
            x2: Float,
            y2: Float,
            durationMs: Long,
        ): List<SwipeStep> {
            val safeDuration = durationMs.coerceIn(1L, MAX_SWIPE_DURATION_MS)
            val steps = if (safeDuration <= MAX_SWIPE_STEP_MS) {
                1
            } else {
                ((safeDuration + TARGET_SWIPE_STEP_MS - 1L) / TARGET_SWIPE_STEP_MS).toInt()
            }
            var prevElapsed = 0L
            return (1..steps).map { i ->
                val elapsed = (safeDuration * i) / steps
                val delay = (elapsed - prevElapsed).coerceAtLeast(0L)
                prevElapsed = elapsed
                val fraction = i.toFloat() / steps.toFloat()
                SwipeStep(
                    x = x1 + (x2 - x1) * fraction,
                    y = y1 + (y2 - y1) * fraction,
                    delayMs = delay,
                )
            }
        }
    }
}

/**
 * 运行在 Shizuku 高权限独立进程中的 UserService（第三阶段小包 2 + 小包 3）。
 *
 * 已实现能力：
 * - ping：返回服务进程健康状态；
 * - createVirtualDisplay：基于 FakeContext(com.android.shell) 创建虚拟屏并持续挂载 RGBA_8888 ImageReader；
 * - destroyVirtualDisplay / destroy：释放 VirtualDisplay 与 ImageReader；
 * - launchAppOnDisplay：校验黑名单与 Display0 前台冲突后，通过 ActivityOptions.setLaunchDisplayId + NEW_TASK 启动应用；
 * - injectTap / injectSwipe / injectKey：反射 InputManagerGlobal.injectInputEvent + setDisplayId 定向注入虚拟屏；
 * - captureFrame：校验虚拟屏前台非黑名单/非敏感 Activity 后，读取 ImageReader 最新帧裁剪 rowStride 并压缩 JPEG。
 */
class MuseShizukuUserService private constructor(
    backend: VirtualDisplayBackend,
) : IMuseShizukuService.Stub() {

    constructor() : this(AndroidVirtualDisplayBackend(null))

    constructor(context: Context) : this(AndroidVirtualDisplayBackend(context))

    private val core = MuseShizukuServiceCore(backend)

    override fun destroy() {
        core.releaseAllResources()
        exitProcess(0)
    }

    override fun ping(): String = core.ping()

    override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int =
        core.createVirtualDisplay(name, width, height, densityDpi)

    override fun destroyVirtualDisplay(displayId: Int): Boolean =
        core.destroyVirtualDisplay(displayId)

    override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean =
        core.launchAppOnDisplay(packageName, activityName, displayId)

    override fun injectTap(displayId: Int, x: Float, y: Float): Boolean =
        core.injectTap(displayId, x, y)

    override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long): Boolean =
        core.injectLongPress(displayId, x, y, durationMs)

    override fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): Boolean = core.injectSwipe(displayId, x1, y1, x2, y2, durationMs)

    override fun injectKey(displayId: Int, keyCode: Int): Boolean =
        core.injectKey(displayId, keyCode)

    override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? =
        core.captureFrame(displayId, maxWidth, quality)

    override fun queryAppOps(packageName: String?, hours: Int): String =
        core.queryAppOps(packageName, hours)

    override fun listDisplayTasks(displayId: Int): String =
        core.listDisplayTasks(displayId)

    override fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String =
        core.switchTaskOnDisplay(displayId, taskId, packageName)

    override fun wakeVirtualDisplayIfNeeded(displayId: Int): String =
        core.wakeVirtualDisplayIfNeeded(displayId)

    override fun destroyVirtualDisplayWithMigration(displayId: Int): String =
        core.destroyVirtualDisplayWithMigration(displayId)

    override fun getDisplayPowerState(displayId: Int): String =
        core.getDisplayPowerState(displayId)

    override fun queryBatteryStats(packageName: String?, topN: Int): String =
        core.queryBatteryStats(packageName, topN)

    companion object {
        const val DEFAULT_VIRTUAL_DISPLAY_NAME = "muse-vd"
    }
}
