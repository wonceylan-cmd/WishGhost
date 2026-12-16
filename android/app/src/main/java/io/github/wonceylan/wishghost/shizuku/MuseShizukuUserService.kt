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
data class VirtualDisplayCreateResult(
    @SerialName("display_id") val displayId: Int,
    @SerialName("own_focus") val ownFocus: Boolean = true,
    val flags: Int = 0,
    @SerialName("flags_hex") val flagsHex: String? = null,
    @SerialName("ime_policy_applied") val imePolicyApplied: Boolean = false,
    @SerialName("ime_policy") val imePolicy: Int? = null,
    @SerialName("ime_policy_name") val imePolicyName: String? = null,
    @SerialName("ime_policy_degraded") val imePolicyDegraded: Boolean = false,
    @SerialName("ime_policy_fallback_applied") val imePolicyFallbackApplied: Boolean = false,
    @SerialName("ime_policy_api") val imePolicyApi: String? = null,
    @SerialName("ime_policy_error") val imePolicyError: String? = null,
)

@Serializable
data class VirtualDisplayLaunchResult(
    val launched: Boolean = true,
    @SerialName("display_id") val displayId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    @SerialName("keep_task_on_destroy") val keepTaskOnDestroy: Boolean = false,
    @SerialName("focus_mode") val focusMode: String = MuseShizukuServiceCore.DEFAULT_FOCUS_MODE,
    @SerialName("task_reused") val taskReused: Boolean = false,
    @SerialName("task_id") val taskId: Int? = null,
    @SerialName("launch_api") val launchApi: String? = null,
    @SerialName("intent_flags") val intentFlags: Int? = null,
    @SerialName("intent_flags_hex") val intentFlagsHex: String? = null,
    @SerialName("launch_behind_requested") val launchBehindRequested: Boolean = false,
    @SerialName("launch_behind_applied") val launchBehindApplied: Boolean = false,
    @SerialName("launch_behind_api") val launchBehindApi: String? = null,
    @SerialName("launch_behind_fallback") val launchBehindFallback: Boolean = false,
    @SerialName("launch_behind_error") val launchBehindError: String? = null,
    @SerialName("restore_attempted") val restoreAttempted: Boolean = false,
    @SerialName("restore_succeeded") val restoreSucceeded: Boolean = false,
    @SerialName("restore_degraded") val restoreDegraded: Boolean = false,
    @SerialName("restore_api") val restoreApi: String? = null,
    @SerialName("restore_error") val restoreError: String? = null,
    @SerialName("task_appearance_confirmed") val taskAppearanceConfirmed: Boolean? = null,
    @SerialName("task_appearance_wait_ms") val taskAppearanceWaitMs: Long? = null,
    @SerialName("display0_task_id_before") val display0TaskIdBefore: Int? = null,
    @SerialName("display0_package_before") val display0PackageBefore: String? = null,
    @SerialName("focused_display_id_before") val focusedDisplayIdBefore: Int? = null,
    @SerialName("focused_display_id_after") val focusedDisplayIdAfter: Int? = null,
    @SerialName("restore_attempts") val restoreAttempts: List<HiddenApiSupport.FocusRestoreAttempt> = emptyList(),
)

@Serializable
data class VirtualDisplayDestroyTaskReport(
    @SerialName("task_id") val taskId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("activity_name") val activityName: String? = null,
    val action: String,
    val reason: String,
    @SerialName("kept_on_destroy") val keptOnDestroy: Boolean = false,
    @SerialName("remove_attempted") val removeAttempted: Boolean = false,
    @SerialName("remove_succeeded") val removeSucceeded: Boolean? = null,
    @SerialName("remove_api") val removeApi: String? = null,
    @SerialName("remove_error") val removeError: String? = null,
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
    @SerialName("migrate_policy") val migratePolicy: String = MuseShizukuServiceCore.MIGRATE_POLICY_AUTO,
    @SerialName("migrated_tasks") val migratedTasks: List<VirtualDisplayDestroyTaskReport> = emptyList(),
    @SerialName("destroyed_tasks") val destroyedTasks: List<VirtualDisplayDestroyTaskReport> = emptyList(),
    @SerialName("skipped_tasks") val skippedTasks: List<VirtualDisplayDestroyTaskReport> = emptyList(),
    @SerialName("display0_foreground_verified") val display0ForegroundVerified: Boolean? = null,
    @SerialName("display0_foreground_target_task_id") val display0ForegroundTargetTaskId: Int? = null,
    @SerialName("display0_foreground_actual_task_id") val display0ForegroundActualTaskId: Int? = null,
)

interface VirtualDisplayHandle {
    val displayId: Int
    val imePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome?
        get() = null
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

    fun getFocusedDisplayId(): Int? = null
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

        // 强制将虚拟屏 IME 策略设为 DISPLAY_IME_POLICY_HIDE(2)，防止虚拟屏聚焦时触发主屏或虚拟屏软键盘；
        // 仅在 ROM 明确拒绝 HIDE(2) 时降级尝试 LOCAL(0)，并将结果/失败/异常写入诊断结构与 logcat（不静默吞掉）。
        val imeOutcome = HiddenApiSupport.setDisplayImePolicyForVirtualDisplay(displayId)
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

    override fun getFocusedDisplayId(): Int? {
        return HiddenApiSupport.getFocusedDisplayId()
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
            val (startRes, api) = HiddenApiSupport.startActivityAsShellWithApi(intent, primaryOptions.toBundle())
            if (launchBehind && behindApplied && startRes < 0) {
                val fallbackOpts = ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }
                val (fbRes, fbApi) = HiddenApiSupport.startActivityAsShellWithApi(intent, fallbackOpts.toBundle())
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
                val (fbRes, fbApi) = HiddenApiSupport.startActivityAsShellWithApi(intent, fallbackOpts.toBundle())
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

/**
 * 与 Binder Stub 解耦的核心服务逻辑层，便于在纯 JVM 单元测试中直接验证虚拟屏生命周期、
 * 黑名单拦截、Display0 前台冲突检查与资源释放逻辑。
 */
internal class MuseShizukuServiceCore(
    private val backend: VirtualDisplayBackend,
    private val virtualDisplayFlagsProvider: () -> Int = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
    private val virtualDisplayFlagsForOwnFocusProvider: ((Boolean) -> Int)? = null,
) {

    private class DisplayTaskRetentionState {
        val keptTaskIds = LinkedHashSet<Int>()
        val tempTaskIds = LinkedHashSet<Int>()
        val packagePolicies = LinkedHashMap<String, Boolean>()

        fun snapshot(): DisplayTaskRetentionSnapshot = DisplayTaskRetentionSnapshot(
            keptTaskIds = keptTaskIds.toSet(),
            tempTaskIds = tempTaskIds.toSet(),
            packagePolicies = packagePolicies.toMap(),
        )
    }

    private data class DisplayTaskRetentionSnapshot(
        val keptTaskIds: Set<Int> = emptySet(),
        val tempTaskIds: Set<Int> = emptySet(),
        val packagePolicies: Map<String, Boolean> = emptyMap(),
    )

    private data class TaskDestroyDecision(
        val shouldMigrate: Boolean,
        val keptOnDestroy: Boolean,
        val reason: String,
    )

    private val sessionLock = Any()
    private val sessions = LinkedHashMap<Int, VirtualDisplayHandle>()
    private val retentionStates = LinkedHashMap<Int, DisplayTaskRetentionState>()
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun releaseAllResources() {
        val toRelease = synchronized(sessionLock) {
            val copy = sessions.values.toList()
            sessions.clear()
            retentionStates.clear()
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
        return createVirtualDisplayWithReportInternal(name, width, height, densityDpi).displayId
    }

    fun createVirtualDisplayWithReport(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean = true,
    ): String {
        return json.encodeToString(createVirtualDisplayWithReportInternal(name, width, height, densityDpi, ownFocus))
    }

    internal fun createVirtualDisplayWithReportInternal(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean = true,
    ): VirtualDisplayCreateResult {
        if (width < 0 || height < 0 || densityDpi < 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: createVirtualDisplay 尺寸与 DPI 不可为负数")
        }
        val safeName = name?.trim()?.takeIf { it.isNotEmpty() } ?: MuseShizukuUserService.DEFAULT_VIRTUAL_DISPLAY_NAME
        val targetWidth = if (width == 0) HiddenApiSupport.DEFAULT_VD_WIDTH else width
        val targetHeight = if (height == 0) HiddenApiSupport.DEFAULT_VD_HEIGHT else height
        val targetDpi = if (densityDpi == 0) HiddenApiSupport.DEFAULT_VD_DPI else densityDpi
        val flags = virtualDisplayFlagsForOwnFocusProvider?.invoke(ownFocus) ?: run {
            val baseFlags = virtualDisplayFlagsProvider()
            if (ownFocus) baseFlags else (baseFlags and HiddenApiSupport.FLAG_OWN_FOCUS.inv())
        }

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
            retentionStates[handle.displayId] = DisplayTaskRetentionState()
        }
        val imeOutcome = handle.imePolicyOutcome
        return VirtualDisplayCreateResult(
            displayId = handle.displayId,
            ownFocus = ownFocus,
            flags = flags,
            flagsHex = "0x${flags.toUInt().toString(16)}",
            imePolicyApplied = imeOutcome?.applied ?: false,
            imePolicy = imeOutcome?.policy,
            imePolicyName = imeOutcome?.policyName,
            imePolicyDegraded = imeOutcome?.degraded ?: false,
            imePolicyFallbackApplied = imeOutcome?.fallbackApplied ?: false,
            imePolicyApi = imeOutcome?.api,
            imePolicyError = imeOutcome?.error,
        )
    }

    fun destroyVirtualDisplay(displayId: Int): Boolean {
        return destroyVirtualDisplayWithMigrationInternal(displayId, migrateTasks = null).destroyed
    }

    fun destroyVirtualDisplayWithMigration(displayId: Int, migrateTasks: Boolean? = null): String {
        return json.encodeToString(destroyVirtualDisplayWithMigrationInternal(displayId, migrateTasks))
    }

    /**
     * 销毁虚拟屏并根据任务保留策略处理任务：
     * - 默认（migrateTasks=null）：仅回迁显式标记 keep_task_on_destroy=true 的保留长任务（如 Gemini 深度研究），
     *   临时任务与未标记任务不回迁主屏（保护主屏体验与输入法/焦点不被未知任务打扰），尝试 removeTask 清理后随 release 销毁；
     * - migrateTasks=true：回迁虚拟屏上全部任务；
     * - migrateTasks=false：全部不回迁，尝试 removeTask 清理后随 release 销毁；
     * - 时序：若迁移导致 Display0 前台被临时顶起，必须在 handle.release() 完成之后再恢复并校验 Display0 原前台，避免 release 二次破坏焦点。
     */
    internal fun destroyVirtualDisplayWithMigrationInternal(
        displayId: Int,
        migrateTasks: Boolean? = null,
    ): VirtualDisplayDestroyResult {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止销毁主屏或无效 displayId=$displayId")
        }
        val handleAndRetention = synchronized(sessionLock) {
            val h = sessions[displayId] ?: return@synchronized null
            val r = retentionStates[displayId]?.snapshot() ?: DisplayTaskRetentionSnapshot()
            h to r
        } ?: return VirtualDisplayDestroyResult(
            displayId = displayId,
            destroyed = false,
            migratePolicy = resolveMigratePolicyName(migrateTasks),
        )
        val (handle, retentionSnapshot) = handleAndRetention
        val migratePolicy = resolveMigratePolicyName(migrateTasks)

        var migrationAttempted = false
        val migratedTaskIds = mutableListOf<Int>()
        val failedTaskIds = mutableListOf<Int>()
        val migratedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
        val destroyedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
        val skippedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
        var migrationDegraded = false
        var migrationApi: String? = null
        val migrationErrors = mutableListOf<String>()
        var display0ForegroundRestored = false
        var display0ForegroundVerified: Boolean? = null
        var display0ForegroundTargetTaskId: Int? = null
        var display0ForegroundActualTaskId: Int? = null

        var display0FgTask: HiddenApiSupport.DisplayTaskRecord? = null
        var needsDisplay0ForegroundRestore = false

        try {
            display0FgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
            val tasksOnDisplay = try {
                backend.listDisplayTasks(displayId)
            } catch (t: Throwable) {
                migrationAttempted = true
                migrationDegraded = true
                migrationErrors += "list_tasks_failed:${t.message ?: t.javaClass.simpleName}"
                emptyList()
            }

            if (tasksOnDisplay.isNotEmpty()) {
                val decisions = tasksOnDisplay.map { task ->
                    task to classifyTaskForDestroy(task, migrateTasks, retentionSnapshot)
                }
                val tasksToMigrate = decisions.filter { it.second.shouldMigrate }
                val tasksToDrop = decisions.filter { !it.second.shouldMigrate }

                if (tasksToMigrate.isNotEmpty()) {
                    migrationAttempted = true
                    // 按 Z-order 逆序（后台任务先回迁，前台任务后回迁）迁回主屏，
                    // 恢复主屏原前台后可保持虚拟屏内任务栈的相对顺序。
                    for ((task, decision) in tasksToMigrate.asReversed()) {
                        val outcome = try {
                            backend.moveTaskToDisplayBackground(task.taskId, HiddenApiSupport.DEFAULT_DISPLAY_ID)
                        } catch (t: Throwable) {
                            HiddenApiSupport.MoveTaskToDisplayOutcome(
                                moved = false,
                                placedInBackground = false,
                                error = "exception:${t.message ?: t.javaClass.simpleName}",
                            )
                        }
                        val sanitizedAct = sanitizeTaskActivity(task.packageName, task.activityClassName)
                        if (outcome.moved) {
                            migratedTaskIds += task.taskId
                            migratedTasks += VirtualDisplayDestroyTaskReport(
                                taskId = task.taskId,
                                packageName = task.packageName,
                                activityName = sanitizedAct,
                                action = "migrated",
                                reason = decision.reason,
                                keptOnDestroy = decision.keptOnDestroy,
                            )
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
                            skippedTasks += VirtualDisplayDestroyTaskReport(
                                taskId = task.taskId,
                                packageName = task.packageName,
                                activityName = sanitizedAct,
                                action = "migration_failed",
                                reason = "${decision.reason}; $errMsg",
                                keptOnDestroy = decision.keptOnDestroy,
                            )
                        }
                    }
                }

                // 临时任务与未标记保留任务：不回迁主屏，release 前先尝试 removeTask 主动清理（失败不阻断 destroy）
                for ((task, decision) in tasksToDrop) {
                    val sanitizedAct = sanitizeTaskActivity(task.packageName, task.activityClassName)
                    val removeOutcome = try {
                        backend.removeTask(task.taskId)
                    } catch (t: Throwable) {
                        HiddenApiSupport.RemoveTaskOutcome(
                            removed = false,
                            error = "exception:${t.message ?: t.javaClass.simpleName}",
                        )
                    }
                    if (removeOutcome.removed) {
                        destroyedTasks += VirtualDisplayDestroyTaskReport(
                            taskId = task.taskId,
                            packageName = task.packageName,
                            activityName = sanitizedAct,
                            action = "destroyed",
                            reason = decision.reason,
                            keptOnDestroy = decision.keptOnDestroy,
                            removeAttempted = true,
                            removeSucceeded = true,
                            removeApi = removeOutcome.api,
                        )
                    } else {
                        skippedTasks += VirtualDisplayDestroyTaskReport(
                            taskId = task.taskId,
                            packageName = task.packageName,
                            activityName = sanitizedAct,
                            action = "skipped",
                            reason = decision.reason,
                            keptOnDestroy = decision.keptOnDestroy,
                            removeAttempted = true,
                            removeSucceeded = false,
                            removeApi = removeOutcome.api,
                            removeError = removeOutcome.error,
                        )
                    }
                }
            }
        } finally {
            synchronized(sessionLock) {
                sessions.remove(displayId)
                retentionStates.remove(displayId)
            }
            runCatching { handle.release() }.onFailure { err ->
                migrationErrors += "release_failed:${err.message ?: err.javaClass.simpleName}"
            }
        }

        // 关键时序修复（包1）：必须在虚拟屏 handle.release() 完成后再恢复 Display 0 原前台并校验，
        // 避免 virtualDisplay.release() 引发的窗口焦点重算二次破坏主屏焦点与输入法。
        if (needsDisplay0ForegroundRestore && display0FgTask != null) {
            display0ForegroundTargetTaskId = display0FgTask.taskId
            val restoreAttempt = runCatching {
                backend.restoreDisplay0ForegroundTask(display0FgTask.taskId)
            }
            val restoreCallOk = restoreAttempt.getOrDefault(false)
            val restoreErr = restoreAttempt.exceptionOrNull()
            if (restoreErr != null) {
                migrationErrors += "restore_d0_fg_exception:${restoreErr.message ?: restoreErr.javaClass.simpleName}"
            } else if (!restoreCallOk) {
                migrationErrors += "restore_d0_fg_failed:task_${display0FgTask.taskId}"
            }

            val afterFgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
            display0ForegroundActualTaskId = afterFgTask?.taskId
            val verified = when {
                !restoreCallOk -> false
                afterFgTask != null -> afterFgTask.taskId == display0FgTask.taskId
                else -> {
                    val afterPkg = runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()
                    if (!afterPkg.isNullOrEmpty()) {
                        afterPkg.equals(display0FgTask.packageName, ignoreCase = true)
                    } else {
                        null
                    }
                }
            }
            display0ForegroundVerified = verified
            display0ForegroundRestored = restoreCallOk && verified != false
            if (restoreCallOk && verified == false) {
                migrationErrors += "restore_d0_fg_verify_mismatch:expected=${display0FgTask.taskId},actual=${afterFgTask?.taskId}"
            }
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
            migratePolicy = migratePolicy,
            migratedTasks = migratedTasks,
            destroyedTasks = destroyedTasks,
            skippedTasks = skippedTasks,
            display0ForegroundVerified = display0ForegroundVerified,
            display0ForegroundTargetTaskId = display0ForegroundTargetTaskId,
            display0ForegroundActualTaskId = display0ForegroundActualTaskId,
        )
    }

    private fun resolveMigratePolicyName(migrateTasks: Boolean?): String = when (migrateTasks) {
        true -> MIGRATE_POLICY_ALL
        false -> MIGRATE_POLICY_NONE
        null -> MIGRATE_POLICY_AUTO
    }

    private fun classifyTaskForDestroy(
        task: HiddenApiSupport.DisplayTaskRecord,
        migrateTasks: Boolean?,
        retention: DisplayTaskRetentionSnapshot,
    ): TaskDestroyDecision {
        return when (migrateTasks) {
            true -> TaskDestroyDecision(
                shouldMigrate = true,
                keptOnDestroy = task.taskId in retention.keptTaskIds ||
                    retention.packagePolicies[task.packageName.lowercase()] == true,
                reason = "explicit_migrate_all",
            )
            false -> TaskDestroyDecision(
                shouldMigrate = false,
                keptOnDestroy = false,
                reason = "explicit_migrate_none",
            )
            null -> {
                val pkgKey = task.packageName.lowercase()
                when {
                    task.taskId in retention.keptTaskIds -> TaskDestroyDecision(
                        shouldMigrate = true,
                        keptOnDestroy = true,
                        reason = "keep_task_on_destroy",
                    )
                    task.taskId in retention.tempTaskIds -> TaskDestroyDecision(
                        shouldMigrate = false,
                        keptOnDestroy = false,
                        reason = "temporary_task",
                    )
                    retention.packagePolicies[pkgKey] == true -> TaskDestroyDecision(
                        shouldMigrate = true,
                        keptOnDestroy = true,
                        reason = "keep_package_policy",
                    )
                    retention.packagePolicies[pkgKey] == false -> TaskDestroyDecision(
                        shouldMigrate = false,
                        keptOnDestroy = false,
                        reason = "temporary_package_policy",
                    )
                    else -> {
                        // 判定不了归属的未标记任务（例如应用内跨包跳出的弹窗/浏览器任务）：
                        // 默认不回迁以保护主屏体验，避免未知任务在 destroy 时意外顶起抢占主屏焦点与输入法。
                        TaskDestroyDecision(
                            shouldMigrate = false,
                            keptOnDestroy = false,
                            reason = "untracked_default_no_migrate",
                        )
                    }
                }
            }
        }
    }

    private fun sanitizeTaskActivity(packageName: String, activityName: String?): String? {
        if (activityName == null) return null
        return if (SecurityBlacklist.isSensitiveActivity(packageName, activityName)) {
            "[REDACTED]"
        } else {
            activityName
        }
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

    fun launchAppOnDisplay(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean = false,
    ): Boolean {
        return launchAppOnDisplayWithReportInternal(
            packageName = packageName,
            activityName = activityName,
            displayId = displayId,
            keepTaskOnDestroy = keepTaskOnDestroy,
            focusMode = DEFAULT_FOCUS_MODE,
        ).launched
    }

    fun launchAppOnDisplayWithFocusMode(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean = false,
        focusMode: String? = DEFAULT_FOCUS_MODE,
    ): String {
        return json.encodeToString(
            launchAppOnDisplayWithReportInternal(
                packageName = packageName,
                activityName = activityName,
                displayId = displayId,
                keepTaskOnDestroy = keepTaskOnDestroy,
                focusMode = focusMode,
            ),
        )
    }

    internal fun launchAppOnDisplayWithReportInternal(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean = false,
        focusMode: String? = DEFAULT_FOCUS_MODE,
    ): VirtualDisplayLaunchResult {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: launchAppOnDisplay 缺少有效 packageName")
        }
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止向主屏或无效 displayId=$displayId 启动应用")
        }
        val normalizedFocusMode = normalizeFocusMode(focusMode)
            ?: throw IllegalArgumentException(
                "${ErrorCodes.ERR_INVALID_PARAMS}: focus_mode 非法: $focusMode（允许值: ${SUPPORTED_FOCUS_MODES.joinToString("/")}）",
            )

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

        val launchBehind = isLaunchBehindMode(normalizedFocusMode)
        val restoreFocus = isRestoreMainFocusMode(normalizedFocusMode)
        val d0FgTask = if (restoreFocus) {
            runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        } else {
            null
        }
        val focusedDisplayBefore = if (restoreFocus) {
            runCatching { backend.getFocusedDisplayId() }.getOrNull()
        } else {
            null
        }

        // 优先将虚拟屏上已存在的匹配任务切至前台，避免冷启或破坏多应用栈状态；
        // 复用路径（moveTaskToFront）同样受 focus_mode 控制（launch_behind 透传 options，restore 恢复主屏焦点）。
        val existingTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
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
            val moveOutcome = backend.moveTaskToFrontWithDiagnostics(
                taskId = matchingTask.taskId,
                displayId = displayId,
                launchBehind = launchBehind,
            )
            if (moveOutcome.moved) {
                recordReusedTaskRetention(displayId, matchingTask.taskId, pkg, keepTaskOnDestroy)
                val restoreOutcome = if (restoreFocus) {
                    runCatching { backend.sleepMs(FOCUS_RESTORE_REUSE_SETTLE_MS) }
                    safeRestoreMainDisplayFocus(d0FgTask, focusedDisplayBefore)
                } else {
                    null
                }
                return VirtualDisplayLaunchResult(
                    launched = true,
                    displayId = displayId,
                    packageName = pkg,
                    activityName = act,
                    keepTaskOnDestroy = keepTaskOnDestroy,
                    focusMode = normalizedFocusMode,
                    taskReused = true,
                    taskId = matchingTask.taskId,
                    launchApi = moveOutcome.api,
                    launchBehindRequested = moveOutcome.launchBehindRequested,
                    launchBehindApplied = moveOutcome.launchBehindApplied,
                    launchBehindApi = moveOutcome.launchBehindApi,
                    launchBehindFallback = moveOutcome.launchBehindFallback,
                    launchBehindError = moveOutcome.launchBehindError,
                    restoreAttempted = restoreOutcome?.attempted ?: false,
                    restoreSucceeded = restoreOutcome?.restored ?: false,
                    restoreDegraded = restoreOutcome?.degraded ?: false,
                    restoreApi = restoreOutcome?.api,
                    restoreError = restoreOutcome?.error,
                    taskAppearanceConfirmed = true,
                    taskAppearanceWaitMs = 0L,
                    display0TaskIdBefore = restoreOutcome?.display0TaskIdBefore,
                    display0PackageBefore = restoreOutcome?.display0PackageBefore,
                    focusedDisplayIdBefore = restoreOutcome?.focusedDisplayIdBefore ?: focusedDisplayBefore,
                    focusedDisplayIdAfter = restoreOutcome?.focusedDisplayIdAfter,
                    restoreAttempts = restoreOutcome?.attempts.orEmpty(),
                )
            }
        }

        val beforeTaskIds = existingTasks.map { it.taskId }.toSet()
        val launchOutcome = backend.launchAppWithDiagnostics(pkg, act, displayId, launchBehind = launchBehind)
        if (launchOutcome.startResult < 0) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: 启动应用失败 (startResult=${launchOutcome.startResult}, package=$pkg, displayId=$displayId)",
            )
        }

        var waitedMs = 0L
        var taskAppeared = false
        var afterTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
        if (restoreFocus) {
            taskAppeared = hasLaunchedTaskAppeared(afterTasks, beforeTaskIds, pkg)
            while (!taskAppeared && waitedMs < FOCUS_RESTORE_POLL_MAX_MS) {
                runCatching { backend.sleepMs(FOCUS_RESTORE_POLL_STEP_MS) }
                waitedMs += FOCUS_RESTORE_POLL_STEP_MS
                afterTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
                taskAppeared = hasLaunchedTaskAppeared(afterTasks, beforeTaskIds, pkg)
            }
            val settleMs = if (waitedMs == 0L) FOCUS_RESTORE_INITIAL_SETTLE_MS else FOCUS_RESTORE_POST_APPEAR_SETTLE_MS
            runCatching { backend.sleepMs(settleMs) }
            waitedMs += settleMs
        }

        recordLaunchedTasksRetention(
            displayId = displayId,
            packageName = pkg,
            beforeTaskIds = beforeTaskIds,
            existingTasks = existingTasks,
            afterTasks = afterTasks,
            keepTaskOnDestroy = keepTaskOnDestroy,
        )

        val launchedTaskId = afterTasks.firstOrNull {
            it.taskId !in beforeTaskIds && it.packageName.equals(pkg, ignoreCase = true)
        }?.taskId
            ?: afterTasks.firstOrNull { it.taskId !in beforeTaskIds }?.taskId
            ?: afterTasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) }?.taskId

        val restoreOutcome = if (restoreFocus) {
            safeRestoreMainDisplayFocus(d0FgTask, focusedDisplayBefore)
        } else {
            null
        }

        return VirtualDisplayLaunchResult(
            launched = true,
            displayId = displayId,
            packageName = pkg,
            activityName = act,
            keepTaskOnDestroy = keepTaskOnDestroy,
            focusMode = normalizedFocusMode,
            taskReused = false,
            taskId = launchedTaskId,
            launchApi = launchOutcome.launchApi,
            intentFlags = launchOutcome.intentFlags,
            intentFlagsHex = "0x${launchOutcome.intentFlags.toUInt().toString(16)}",
            launchBehindRequested = launchOutcome.launchBehindRequested,
            launchBehindApplied = launchOutcome.launchBehindApplied,
            launchBehindApi = launchOutcome.launchBehindApi,
            launchBehindFallback = launchOutcome.launchBehindFallback,
            launchBehindError = launchOutcome.launchBehindError,
            restoreAttempted = restoreOutcome?.attempted ?: false,
            restoreSucceeded = restoreOutcome?.restored ?: false,
            restoreDegraded = restoreOutcome?.degraded ?: false,
            restoreApi = restoreOutcome?.api,
            restoreError = restoreOutcome?.error,
            taskAppearanceConfirmed = if (restoreFocus) taskAppeared else null,
            taskAppearanceWaitMs = if (restoreFocus) waitedMs else null,
            display0TaskIdBefore = restoreOutcome?.display0TaskIdBefore,
            display0PackageBefore = restoreOutcome?.display0PackageBefore,
            focusedDisplayIdBefore = restoreOutcome?.focusedDisplayIdBefore ?: focusedDisplayBefore,
            focusedDisplayIdAfter = restoreOutcome?.focusedDisplayIdAfter,
            restoreAttempts = restoreOutcome?.attempts.orEmpty(),
        )
    }

    private fun hasLaunchedTaskAppeared(
        afterTasks: List<HiddenApiSupport.DisplayTaskRecord>,
        beforeTaskIds: Set<Int>,
        pkg: String,
    ): Boolean {
        return afterTasks.any { it.taskId !in beforeTaskIds } ||
            afterTasks.any { it.packageName.equals(pkg, ignoreCase = true) }
    }

    private fun safeRestoreMainDisplayFocus(
        d0FgTask: HiddenApiSupport.DisplayTaskRecord?,
        focusedDisplayBefore: Int?,
    ): HiddenApiSupport.FocusRestoreOutcome {
        return try {
            backend.restoreMainDisplayFocus(d0FgTask?.taskId, d0FgTask?.packageName)
        } catch (t: Throwable) {
            HiddenApiSupport.FocusRestoreOutcome(
                attempted = true,
                restored = false,
                degraded = true,
                error = "exception:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
                display0TaskIdBefore = d0FgTask?.taskId,
                display0PackageBefore = d0FgTask?.packageName,
                focusedDisplayIdBefore = focusedDisplayBefore,
            )
        }
    }

    private fun recordReusedTaskRetention(
        displayId: Int,
        taskId: Int,
        packageName: String,
        keepTaskOnDestroy: Boolean,
    ) {
        val pkgKey = packageName.lowercase()
        synchronized(sessionLock) {
            val state = retentionStates.getOrPut(displayId) { DisplayTaskRetentionState() }
            if (keepTaskOnDestroy) {
                state.keptTaskIds.add(taskId)
                state.tempTaskIds.remove(taskId)
                state.packagePolicies[pkgKey] = true
            } else {
                // 若任务已被显式标记为长任务（例如 Gemini 深度研究），后续默认 launch(keep=false) 复用唤醒时不降级丢失保留标记；
                // 调用方仍可通过 display.destroy(migrate_tasks=false) 强制不回迁。
                if (taskId !in state.keptTaskIds) {
                    state.tempTaskIds.add(taskId)
                    if (!state.packagePolicies.containsKey(pkgKey)) {
                        state.packagePolicies[pkgKey] = false
                    }
                }
            }
        }
    }

    private fun recordLaunchedTasksRetention(
        displayId: Int,
        packageName: String,
        beforeTaskIds: Set<Int>,
        existingTasks: List<HiddenApiSupport.DisplayTaskRecord>,
        afterTasks: List<HiddenApiSupport.DisplayTaskRecord>,
        keepTaskOnDestroy: Boolean,
    ) {
        val pkgKey = packageName.lowercase()
        val diffTasks = afterTasks.filter { it.taskId !in beforeTaskIds }
        synchronized(sessionLock) {
            val state = retentionStates.getOrPut(displayId) { DisplayTaskRetentionState() }
            val hasActiveKeptTaskForPkg = existingTasks.any {
                it.packageName.equals(packageName, ignoreCase = true) && it.taskId in state.keptTaskIds
            }
            if (keepTaskOnDestroy) {
                state.packagePolicies[pkgKey] = true
                for (t in diffTasks) {
                    if (t.packageName.equals(packageName, ignoreCase = true) || diffTasks.size == 1) {
                        state.keptTaskIds.add(t.taskId)
                        state.tempTaskIds.remove(t.taskId)
                    }
                }
            } else {
                if (!hasActiveKeptTaskForPkg) {
                    state.packagePolicies[pkgKey] = false
                }
                for (t in diffTasks) {
                    if (t.taskId !in state.keptTaskIds) {
                        state.tempTaskIds.add(t.taskId)
                    }
                }
            }
        }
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
        internal const val MIGRATE_POLICY_AUTO = "auto"
        internal const val MIGRATE_POLICY_ALL = "all"
        internal const val MIGRATE_POLICY_NONE = "none"

        internal const val FOCUS_MODE_DEFAULT = "default"
        internal const val FOCUS_MODE_LAUNCH_BEHIND = "launch_behind"
        internal const val FOCUS_MODE_RESTORE_MAIN_FOCUS = "restore_main_focus"
        internal const val FOCUS_MODE_LAUNCH_BEHIND_RESTORE = "launch_behind_restore"
        internal const val DEFAULT_FOCUS_MODE = FOCUS_MODE_LAUNCH_BEHIND_RESTORE
        internal val SUPPORTED_FOCUS_MODES = setOf(
            FOCUS_MODE_DEFAULT,
            FOCUS_MODE_LAUNCH_BEHIND,
            FOCUS_MODE_RESTORE_MAIN_FOCUS,
            FOCUS_MODE_LAUNCH_BEHIND_RESTORE,
        )

        internal const val FOCUS_RESTORE_POLL_MAX_MS = 400L
        internal const val FOCUS_RESTORE_POLL_STEP_MS = 50L
        internal const val FOCUS_RESTORE_INITIAL_SETTLE_MS = 80L
        internal const val FOCUS_RESTORE_POST_APPEAR_SETTLE_MS = 50L
        internal const val FOCUS_RESTORE_REUSE_SETTLE_MS = 80L

        internal fun normalizeFocusMode(raw: String?): String? {
            if (raw == null) return DEFAULT_FOCUS_MODE
            val cleaned = raw.trim().lowercase()
            if (cleaned.isEmpty()) return DEFAULT_FOCUS_MODE
            return cleaned.takeIf { it in SUPPORTED_FOCUS_MODES }
        }

        internal fun isLaunchBehindMode(mode: String): Boolean =
            mode == FOCUS_MODE_LAUNCH_BEHIND || mode == FOCUS_MODE_LAUNCH_BEHIND_RESTORE

        internal fun isRestoreMainFocusMode(mode: String): Boolean =
            mode == FOCUS_MODE_RESTORE_MAIN_FOCUS || mode == FOCUS_MODE_LAUNCH_BEHIND_RESTORE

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

    private val core = MuseShizukuServiceCore(
        backend = backend,
        virtualDisplayFlagsProvider = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
        virtualDisplayFlagsForOwnFocusProvider = { ownFocus ->
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = ownFocus)
        },
    )

    override fun destroy() {
        core.releaseAllResources()
        exitProcess(0)
    }

    override fun ping(): String = core.ping()

    override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int =
        core.createVirtualDisplay(name, width, height, densityDpi)

    override fun createVirtualDisplayWithReport(name: String?, width: Int, height: Int, densityDpi: Int): String =
        core.createVirtualDisplayWithReport(name, width, height, densityDpi)

    override fun createVirtualDisplayWithOptions(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean,
    ): String = core.createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus = ownFocus)

    override fun destroyVirtualDisplay(displayId: Int): Boolean =
        core.destroyVirtualDisplay(displayId)

    override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean =
        core.launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = false)

    override fun launchAppOnDisplayWithOptions(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
    ): Boolean = core.launchAppOnDisplay(packageName, activityName, displayId, keepTaskOnDestroy = keepTaskOnDestroy)

    override fun launchAppOnDisplayWithFocusMode(
        packageName: String?,
        activityName: String?,
        displayId: Int,
        keepTaskOnDestroy: Boolean,
        focusMode: String?,
    ): String = core.launchAppOnDisplayWithFocusMode(
        packageName = packageName,
        activityName = activityName,
        displayId = displayId,
        keepTaskOnDestroy = keepTaskOnDestroy,
        focusMode = focusMode,
    )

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
        core.destroyVirtualDisplayWithMigration(displayId, migrateTasks = null)

    override fun destroyVirtualDisplayWithPolicy(displayId: Int, migratePolicy: String?): String {
        val migrateTasks = when (migratePolicy?.trim()?.lowercase()) {
            "all", "true" -> true
            "none", "false" -> false
            else -> null
        }
        return core.destroyVirtualDisplayWithMigration(displayId, migrateTasks = migrateTasks)
    }

    override fun getDisplayPowerState(displayId: Int): String =
        core.getDisplayPowerState(displayId)

    override fun queryBatteryStats(packageName: String?, topN: Int): String =
        core.queryBatteryStats(packageName, topN)

    companion object {
        const val DEFAULT_VIRTUAL_DISPLAY_NAME = "muse-vd"
    }
}
