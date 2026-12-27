package io.github.wonceylan.wishghost.executor

import android.accessibilityservice.AccessibilityService
import android.content.ComponentName
import android.content.Context
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.media.session.MediaController
import android.media.session.MediaSessionManager
import android.media.session.PlaybackState
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.speech.tts.TextToSpeech
import android.speech.tts.UtteranceProgressListener
import android.view.KeyEvent
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.service.MuseAccessibilityService
import io.github.wonceylan.wishghost.service.MuseNotificationListenerService
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

// ---------------------------------------------------------------------------
// 1. ui.global_action
// ---------------------------------------------------------------------------

enum class SupportedGlobalAction(
    val wireName: String,
    val globalActionId: Int,
    val minSdk: Int,
) {
    NOTIFICATIONS("notifications", AccessibilityService.GLOBAL_ACTION_NOTIFICATIONS, 16),
    QUICK_SETTINGS("quick_settings", AccessibilityService.GLOBAL_ACTION_QUICK_SETTINGS, 17),
    RECENTS("recents", AccessibilityService.GLOBAL_ACTION_RECENTS, 16),
    SPLIT_SCREEN("split_screen", AccessibilityService.GLOBAL_ACTION_TOGGLE_SPLIT_SCREEN, 24),
    LOCK_SCREEN("lock_screen", AccessibilityService.GLOBAL_ACTION_LOCK_SCREEN, 28),
    POWER_DIALOG("power_dialog", AccessibilityService.GLOBAL_ACTION_POWER_DIALOG, 21),
    ;

    companion object {
        val ALLOWED_WIRE_NAMES: Set<String> = entries.map { it.wireName }.toSet()

        fun fromWireName(raw: String?): SupportedGlobalAction? {
            val normalized = raw?.trim()?.lowercase().orEmpty()
            if (normalized.isEmpty()) return null
            return entries.firstOrNull { it.wireName == normalized }
        }
    }
}

sealed class GlobalActionExecutionResult {
    data object Success : GlobalActionExecutionResult()
    data class Unsupported(val message: String) : GlobalActionExecutionResult()
    data class Failed(val code: String, val message: String) : GlobalActionExecutionResult()
}

fun interface GlobalActionBackend {
    fun perform(spec: SupportedGlobalAction): GlobalActionExecutionResult
}

object UiGlobalActionHandler {

    const val ACTION = "ui.global_action"

    fun parseAction(params: JsonObject): Result<SupportedGlobalAction> {
        val rawElem = params["action"]
        if (rawElem == null || rawElem is JsonNull) {
            return Result.failure(
                IllegalArgumentException(
                    "缺少必填参数 action（支持：${SupportedGlobalAction.ALLOWED_WIRE_NAMES.sorted().joinToString(", ")}）",
                ),
            )
        }
        val prim = rawElem as? JsonPrimitive
        if (prim == null || !prim.isString) {
            return Result.failure(IllegalArgumentException("参数 action 必须为字符串"))
        }
        val spec = SupportedGlobalAction.fromWireName(prim.content)
            ?: return Result.failure(
                IllegalArgumentException(
                    "不支持的全局动作 '${prim.content.trim()}'（仅支持：${SupportedGlobalAction.ALLOWED_WIRE_NAMES.sorted().joinToString(", ")}）",
                ),
            )
        return Result.success(spec)
    }

    fun execute(
        params: JsonObject,
        backend: GlobalActionBackend,
        sdkInt: Int = Build.VERSION.SDK_INT,
        foregroundPackage: String? = null,
        foregroundClassName: String? = null,
        sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    ): ActionExecutionOutcome {
        val spec = parseAction(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$ACTION 参数非法：${err.message}",
                auditSummary = "$ACTION 参数非法：${err.message}",
            )
        }

        if (sensitiveConfirmGate != null) {
            when (
                val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                    action = ACTION,
                    displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                    packageName = foregroundPackage,
                    activityClassName = foregroundClassName,
                    textCandidates = emptyList(),
                )
            ) {
                is ConfirmationGateDecision.Rejected -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = confirm.errorCode,
                        message = confirm.message,
                        localRequiresApproval = confirm.errorCode == ErrorCodes.ERR_USER_DENIED ||
                            confirm.errorCode == ErrorCodes.ERR_CONFIRM_TIMEOUT ||
                            confirm.errorCode == ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                        auditSummary = confirm.auditSummary,
                    )
                }
                else -> Unit
            }
        }

        if (sdkInt < spec.minSdk) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "当前系统版本 (API $sdkInt) 不支持全局动作 ${spec.wireName}（最低要求 API ${spec.minSdk}）",
                data = buildJsonObject {
                    put("global_action", spec.wireName)
                    put("supported", false)
                    put("sdk_int", sdkInt)
                    put("min_sdk", spec.minSdk)
                },
                auditSummary = "$ACTION 不支持：${spec.wireName} (api=$sdkInt<${spec.minSdk})",
            )
        }

        return when (val result = backend.perform(spec)) {
            GlobalActionExecutionResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("global_action", spec.wireName)
                    put("supported", true)
                },
                auditSummary = "$ACTION 成功：action=${spec.wireName}",
            )
            is GlobalActionExecutionResult.Unsupported -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = result.message,
                data = buildJsonObject {
                    put("global_action", spec.wireName)
                    put("supported", false)
                },
                auditSummary = "$ACTION 机型/版本不支持：action=${spec.wireName}",
            )
            is GlobalActionExecutionResult.Failed -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                data = buildJsonObject {
                    put("global_action", spec.wireName)
                },
                auditSummary = "$ACTION 失败：action=${spec.wireName}, code=${result.code}",
            )
        }
    }
}

internal fun MuseAccessibilityService.asGlobalActionBackend(): GlobalActionBackend =
    GlobalActionBackend { spec -> performSupportedGlobalAction(spec) }

// ---------------------------------------------------------------------------
// 2. media.control
// ---------------------------------------------------------------------------

enum class MediaCommand(val wireName: String) {
    PLAY_PAUSE("play_pause"),
    NEXT("next"),
    PREVIOUS("previous"),
    STOP("stop"),
    ;

    companion object {
        val ALLOWED_WIRE_NAMES: Set<String> = entries.map { it.wireName }.toSet()

        fun fromWireName(raw: String?): MediaCommand? {
            val normalized = raw?.trim()?.lowercase().orEmpty()
            if (normalized.isEmpty()) return null
            return entries.firstOrNull { it.wireName == normalized }
        }
    }
}

sealed class MediaControlResult {
    data class Dispatched(
        val dispatchedAction: String,
        val activeSessionCount: Int,
        val packageName: String?,
        val previousState: String,
    ) : MediaControlResult()

    data class NoActiveSession(
        val totalActiveSessions: Int = 0,
        val targetPackage: String? = null,
    ) : MediaControlResult()

    data class Failure(
        val code: String,
        val message: String,
        val notificationListenerActive: Boolean? = null,
    ) : MediaControlResult()
}

fun interface MediaControlBackend {
    fun control(command: MediaCommand, targetPackage: String?): MediaControlResult
}

object MediaControlHandler {

    const val ACTION = "media.control"
    const val MAX_PACKAGE_NAME_LENGTH = 256

    data class MediaControlParams(
        val command: MediaCommand,
        val packageName: String?,
    )

    fun parseParams(params: JsonObject): Result<MediaControlParams> {
        val cmdRaw = extractOptionalString(params, "command").getOrElse { return Result.failure(it) }
        val actAlias = extractOptionalString(params, "action").getOrElse { return Result.failure(it) }
        if (cmdRaw != null && actAlias != null && !cmdRaw.equals(actAlias, ignoreCase = true)) {
            return Result.failure(IllegalArgumentException("参数 command 与 action 别名不一致"))
        }
        val resolvedRaw = cmdRaw ?: actAlias
            ?: return Result.failure(
                IllegalArgumentException(
                    "缺少必填参数 command（支持：${MediaCommand.ALLOWED_WIRE_NAMES.sorted().joinToString(", ")}）",
                ),
            )
        val command = MediaCommand.fromWireName(resolvedRaw)
            ?: return Result.failure(
                IllegalArgumentException(
                    "不支持的媒体控制命令 '$resolvedRaw'（仅支持：${MediaCommand.ALLOWED_WIRE_NAMES.sorted().joinToString(", ")}）",
                ),
            )

        val packageName = extractOptionalString(params, "package_name").getOrElse { return Result.failure(it) }
        if (packageName != null) {
            if (packageName.length > MAX_PACKAGE_NAME_LENGTH || packageName.any { it.isWhitespace() }) {
                return Result.failure(IllegalArgumentException("package_name 格式非法"))
            }
        }
        return Result.success(MediaControlParams(command = command, packageName = packageName))
    }

    fun execute(
        params: JsonObject,
        backend: MediaControlBackend,
    ): ActionExecutionOutcome {
        val parsed = parseParams(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$ACTION 参数非法：${err.message}",
                auditSummary = "$ACTION 参数非法：${err.message}",
            )
        }

        return when (val result = backend.control(parsed.command, parsed.packageName)) {
            is MediaControlResult.Dispatched -> {
                val safePkg = result.packageName?.takeIf {
                    it.isNotBlank() &&
                        !SecurityBlacklist.isPackageBlacklisted(it) &&
                        !SecurityBlacklist.isSelfPackage(it)
                }
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = buildJsonObject {
                        put("command", parsed.command.wireName)
                        put("dispatched", result.dispatchedAction)
                        put("has_active_session", true)
                        put("active_session_count", result.activeSessionCount)
                        put("previous_state", result.previousState)
                        safePkg?.let { put("package_name", it) }
                    },
                    auditSummary = "$ACTION 成功：cmd=${parsed.command.wireName}, dispatched=${result.dispatchedAction}, sessions=${result.activeSessionCount}",
                )
            }
            is MediaControlResult.NoActiveSession -> {
                val msg = if (result.targetPackage != null) {
                    "未找到应用 ${result.targetPackage} 的活跃媒体会话（当前活跃会话总数=${result.totalActiveSessions}）"
                } else {
                    "当前无活跃媒体会话"
                }
                ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_NO_ACTIVE_MEDIA_SESSION,
                    message = msg,
                    data = buildJsonObject {
                        put("command", parsed.command.wireName)
                        put("has_active_session", false)
                        put("active_session_count", result.totalActiveSessions)
                    },
                    auditSummary = "$ACTION 无活跃会话：cmd=${parsed.command.wireName}, sessions=${result.totalActiveSessions}",
                )
            }
            is MediaControlResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                data = buildJsonObject {
                    put("command", parsed.command.wireName)
                    put("has_active_session", false)
                    result.notificationListenerActive?.let { put("notification_listener_active", it) }
                },
                auditSummary = "$ACTION 失败：cmd=${parsed.command.wireName}, code=${result.code}",
            )
        }
    }

    internal fun playbackStateName(state: Int?): String = when (state) {
        PlaybackState.STATE_PLAYING -> "playing"
        PlaybackState.STATE_PAUSED -> "paused"
        PlaybackState.STATE_STOPPED -> "stopped"
        PlaybackState.STATE_BUFFERING -> "buffering"
        PlaybackState.STATE_FAST_FORWARDING -> "fast_forwarding"
        PlaybackState.STATE_REWINDING -> "rewinding"
        PlaybackState.STATE_CONNECTING -> "connecting"
        PlaybackState.STATE_ERROR -> "error"
        PlaybackState.STATE_NONE -> "none"
        else -> "unknown"
    }

    internal fun isActivelyPlayingState(state: Int?): Boolean = state == PlaybackState.STATE_PLAYING ||
        state == PlaybackState.STATE_BUFFERING ||
        state == PlaybackState.STATE_FAST_FORWARDING ||
        state == PlaybackState.STATE_REWINDING
}

class AndroidMediaControlBackend(
    private val contextProvider: () -> Context?,
) : MediaControlBackend {

    override fun control(command: MediaCommand, targetPackage: String?): MediaControlResult {
        val ctx = contextProvider()
            ?: return MediaControlResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "系统上下文不可用，无法执行媒体控制",
            )
        val manager = ctx.getSystemService(Context.MEDIA_SESSION_SERVICE) as? MediaSessionManager
            ?: return MediaControlResult.Failure(
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "当前设备不支持 MediaSessionManager",
            )

        val listenerComponent = ComponentName(ctx, MuseNotificationListenerService::class.java)
        val controllers: List<MediaController> = try {
            manager.getActiveSessions(listenerComponent)
        } catch (_: SecurityException) {
            return MediaControlResult.Failure(
                code = ErrorCodes.ERR_NOTIFICATION_LISTENER_INACTIVE,
                message = "通知使用权未授权，无法访问活跃媒体会话；请在系统设置中启用 WishGhost 通知监听权限",
                notificationListenerActive = false,
            )
        } catch (e: Exception) {
            return MediaControlResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "获取活跃媒体会话失败：${e.javaClass.simpleName}",
            )
        }

        if (controllers.isEmpty()) {
            return MediaControlResult.NoActiveSession(totalActiveSessions = 0, targetPackage = targetPackage)
        }

        val candidates = if (targetPackage != null) {
            controllers.filter { it.packageName.equals(targetPackage, ignoreCase = true) }
        } else {
            controllers
        }
        if (candidates.isEmpty()) {
            return MediaControlResult.NoActiveSession(
                totalActiveSessions = controllers.size,
                targetPackage = targetPackage,
            )
        }

        val selected = candidates.firstOrNull { MediaControlHandler.isActivelyPlayingState(it.playbackState?.state) }
            ?: candidates.firstOrNull { it.playbackState?.state == PlaybackState.STATE_PAUSED }
            ?: candidates.first()

        val stateCode = selected.playbackState?.state
        val prevStateName = MediaControlHandler.playbackStateName(stateCode)
        val controls = selected.transportControls

        return try {
            val dispatched = when (command) {
                MediaCommand.PLAY_PAUSE -> {
                    when {
                        MediaControlHandler.isActivelyPlayingState(stateCode) -> {
                            controls.pause()
                            "pause"
                        }
                        stateCode != null -> {
                            controls.play()
                            "play"
                        }
                        else -> {
                            selected.dispatchMediaButtonEvent(
                                KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE),
                            )
                            selected.dispatchMediaButtonEvent(
                                KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE),
                            )
                            "play_pause"
                        }
                    }
                }
                MediaCommand.NEXT -> {
                    controls.skipToNext()
                    "next"
                }
                MediaCommand.PREVIOUS -> {
                    controls.skipToPrevious()
                    "previous"
                }
                MediaCommand.STOP -> {
                    controls.stop()
                    "stop"
                }
            }
            MediaControlResult.Dispatched(
                dispatchedAction = dispatched,
                activeSessionCount = controllers.size,
                packageName = selected.packageName,
                previousState = prevStateName,
            )
        } catch (e: Exception) {
            MediaControlResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "发送媒体控制指令失败：${e.javaClass.simpleName}",
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 3. device.torch
// ---------------------------------------------------------------------------

sealed class DeviceTorchResult {
    data class Success(val enabled: Boolean, val cameraId: String) : DeviceTorchResult()
    data class Failure(val code: String, val message: String) : DeviceTorchResult()
}

fun interface DeviceTorchBackend {
    fun setTorch(enabled: Boolean): DeviceTorchResult
}

object DeviceTorchHandler {

    const val ACTION = "device.torch"

    fun parseEnabled(params: JsonObject): Result<Boolean> {
        val elem = params["enabled"]
        if (elem == null || elem is JsonNull) {
            return Result.failure(IllegalArgumentException("缺少必填布尔参数 enabled"))
        }
        val prim = elem as? JsonPrimitive
        if (prim == null || prim.isString || prim.booleanOrNull == null) {
            return Result.failure(IllegalArgumentException("参数 enabled 必须为布尔值"))
        }
        return Result.success(prim.booleanOrNull!!)
    }

    fun execute(
        params: JsonObject,
        backend: DeviceTorchBackend,
    ): ActionExecutionOutcome {
        val enabled = parseEnabled(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$ACTION 参数非法：${err.message}",
                auditSummary = "$ACTION 参数非法：${err.message}",
            )
        }

        return when (val result = backend.setTorch(enabled)) {
            is DeviceTorchResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("enabled", result.enabled)
                    put("camera_id", result.cameraId)
                },
                auditSummary = "$ACTION 成功：enabled=${result.enabled}, camera_id=${result.cameraId}",
            )
            is DeviceTorchResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                data = buildJsonObject {
                    put("enabled", enabled)
                },
                auditSummary = "$ACTION 失败：enabled=$enabled, code=${result.code}",
            )
        }
    }
}

class AndroidDeviceTorchBackend(
    private val contextProvider: () -> Context?,
) : DeviceTorchBackend {

    override fun setTorch(enabled: Boolean): DeviceTorchResult {
        val ctx = contextProvider()
            ?: return DeviceTorchResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "系统上下文不可用，无法控制手电筒",
            )
        val cameraManager = ctx.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            ?: return DeviceTorchResult.Failure(
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "当前设备不支持 CameraManager 闪光灯控制",
            )

        val torchCameraId = findTorchCameraId(cameraManager)
            ?: return DeviceTorchResult.Failure(
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "当前设备未检测到支持手电筒的闪光灯硬件",
            )

        return try {
            cameraManager.setTorchMode(torchCameraId, enabled)
            DeviceTorchResult.Success(enabled = enabled, cameraId = torchCameraId)
        } catch (e: CameraAccessException) {
            val (code, msg) = when (e.reason) {
                CameraAccessException.CAMERA_IN_USE,
                CameraAccessException.MAX_CAMERAS_IN_USE,
                -> ErrorCodes.ERR_DEVICE_BUSY to "相机或闪光灯正被其他应用占用，无法切换手电筒"
                CameraAccessException.CAMERA_DISABLED ->
                    ErrorCodes.ERR_ACTION_FAILED to "相机/闪光灯已被系统策略禁用"
                else ->
                    ErrorCodes.ERR_ACTION_FAILED to "切换手电筒失败（CameraAccessException:${e.reason}）"
            }
            DeviceTorchResult.Failure(code = code, message = msg)
        } catch (e: IllegalArgumentException) {
            DeviceTorchResult.Failure(
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "当前摄像头不支持手电筒模式：${e.message ?: "illegal_argument"}",
            )
        } catch (e: Exception) {
            DeviceTorchResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "切换手电筒失败：${e.javaClass.simpleName}",
            )
        }
    }

    private fun findTorchCameraId(cameraManager: CameraManager): String? {
        val ids = runCatching { cameraManager.cameraIdList }.getOrNull() ?: return null
        var fallbackId: String? = null
        for (id in ids) {
            val chars = runCatching { cameraManager.getCameraCharacteristics(id) }.getOrNull() ?: continue
            val hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            if (!hasFlash) continue
            val facing = chars.get(CameraCharacteristics.LENS_FACING)
            if (facing == CameraCharacteristics.LENS_FACING_BACK) {
                return id
            }
            if (fallbackId == null) {
                fallbackId = id
            }
        }
        return fallbackId
    }
}

// ---------------------------------------------------------------------------
// 4. device.vibrate
// ---------------------------------------------------------------------------

sealed class DeviceVibrateResult {
    data class Success(
        val durationMs: Long,
        val amplitude: Int?,
        val amplitudeControl: Boolean,
    ) : DeviceVibrateResult()

    data class Failure(val code: String, val message: String) : DeviceVibrateResult()
}

fun interface DeviceVibrateBackend {
    fun vibrate(durationMs: Long, amplitude: Int?): DeviceVibrateResult
}

object DeviceVibrateHandler {

    const val ACTION = "device.vibrate"
    const val DEFAULT_DURATION_MS = 200L
    const val MIN_DURATION_MS = 1L
    const val MAX_DURATION_MS = 5_000L
    const val MIN_AMPLITUDE = 1
    const val MAX_AMPLITUDE = 255

    data class VibrateParams(
        val durationMs: Long,
        val amplitude: Int?,
    )

    fun parseParams(params: JsonObject): Result<VibrateParams> {
        val durationElem = params["duration_ms"]
        val durationMs = if (durationElem == null || durationElem is JsonNull) {
            DEFAULT_DURATION_MS
        } else {
            val prim = durationElem as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
            if (parsed == null || parsed !in MIN_DURATION_MS..MAX_DURATION_MS) {
                return Result.failure(
                    IllegalArgumentException("duration_ms 必须为 $MIN_DURATION_MS..$MAX_DURATION_MS 之间的整数"),
                )
            }
            parsed
        }

        val ampElem = params["amplitude"]
        val amplitude = if (ampElem == null || ampElem is JsonNull) {
            null
        } else {
            val prim = ampElem as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in MIN_AMPLITUDE..MAX_AMPLITUDE) {
                return Result.failure(
                    IllegalArgumentException("amplitude 必须为 $MIN_AMPLITUDE..$MAX_AMPLITUDE 之间的整数"),
                )
            }
            parsed
        }

        return Result.success(VibrateParams(durationMs = durationMs, amplitude = amplitude))
    }

    fun execute(
        params: JsonObject,
        backend: DeviceVibrateBackend,
    ): ActionExecutionOutcome {
        val parsed = parseParams(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$ACTION 参数非法：${err.message}",
                auditSummary = "$ACTION 参数非法：${err.message}",
            )
        }

        return when (val result = backend.vibrate(parsed.durationMs, parsed.amplitude)) {
            is DeviceVibrateResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("vibrated", true)
                    put("duration_ms", result.durationMs)
                    result.amplitude?.let { put("amplitude", it) }
                    put("amplitude_control", result.amplitudeControl)
                },
                auditSummary = "$ACTION 成功：duration_ms=${result.durationMs}",
            )
            is DeviceVibrateResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                data = buildJsonObject {
                    put("vibrated", false)
                    put("duration_ms", parsed.durationMs)
                },
                auditSummary = "$ACTION 失败：duration_ms=${parsed.durationMs}, code=${result.code}",
            )
        }
    }
}

class AndroidDeviceVibrateBackend(
    private val contextProvider: () -> Context?,
) : DeviceVibrateBackend {

    override fun vibrate(durationMs: Long, amplitude: Int?): DeviceVibrateResult {
        val ctx = contextProvider()
            ?: return DeviceVibrateResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "系统上下文不可用，无法执行震动",
            )
        val vibrator: Vibrator? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            (ctx.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            ctx.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }

        if (vibrator == null || !vibrator.hasVibrator()) {
            return DeviceVibrateResult.Failure(
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "当前设备无可用震动马达",
            )
        }

        return try {
            val hasAmp = vibrator.hasAmplitudeControl()
            val effectiveAmp = if (amplitude != null && hasAmp) {
                amplitude
            } else {
                VibrationEffect.DEFAULT_AMPLITUDE
            }
            val effect = VibrationEffect.createOneShot(durationMs, effectiveAmp)
            vibrator.vibrate(effect)
            DeviceVibrateResult.Success(
                durationMs = durationMs,
                amplitude = if (effectiveAmp == VibrationEffect.DEFAULT_AMPLITUDE) null else effectiveAmp,
                amplitudeControl = hasAmp,
            )
        } catch (e: SecurityException) {
            DeviceVibrateResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "缺少 VIBRATE 权限，无法执行震动",
            )
        } catch (e: Exception) {
            DeviceVibrateResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "触发震动失败：${e.javaClass.simpleName}",
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 5. device.tts (懒初始化，待机零开销，用完即释放)
// ---------------------------------------------------------------------------

sealed class DeviceTtsResult {
    data class Success(
        val elapsedMs: Long,
        val language: String?,
        val released: Boolean = true,
    ) : DeviceTtsResult()

    data class Failure(
        val code: String,
        val message: String,
        val released: Boolean = true,
    ) : DeviceTtsResult()
}

fun interface DeviceTtsBackend {
    fun speakAndRelease(
        text: String,
        language: String?,
        speechRate: Float,
        pitch: Float,
    ): DeviceTtsResult
}

object DeviceTtsHandler {

    const val ACTION = "device.tts"
    const val MAX_TEXT_LENGTH = 500
    const val MAX_LANGUAGE_LENGTH = 32
    const val MIN_RATE_OR_PITCH = 0.25f
    const val MAX_RATE_OR_PITCH = 4.0f
    const val DEFAULT_SPEECH_RATE = 1.0f
    const val DEFAULT_PITCH = 1.0f
    const val INIT_TIMEOUT_MS = 5_000L
    const val SPEAK_TIMEOUT_MS = 20_000L

    private val languageTagRegex = Regex("^[A-Za-z]{2,8}(?:[-_][A-Za-z0-9]{1,8})*$")

    data class TtsParams(
        val text: String,
        val language: String?,
        val speechRate: Float,
        val pitch: Float,
    )

    fun parseParams(params: JsonObject): Result<TtsParams> {
        val textElem = params["text"]
        if (textElem == null || textElem is JsonNull) {
            return Result.failure(IllegalArgumentException("缺少必填字符串参数 text"))
        }
        val textPrim = textElem as? JsonPrimitive
        if (textPrim == null || !textPrim.isString) {
            return Result.failure(IllegalArgumentException("参数 text 必须为字符串"))
        }
        val text = textPrim.content.trim()
        if (text.isEmpty()) {
            return Result.failure(IllegalArgumentException("参数 text 不能为空"))
        }
        if (text.length > MAX_TEXT_LENGTH) {
            return Result.failure(IllegalArgumentException("参数 text 长度不能超过 $MAX_TEXT_LENGTH 字符"))
        }

        val language = extractOptionalString(params, "language").getOrElse { return Result.failure(it) }
        if (language != null) {
            if (language.length > MAX_LANGUAGE_LENGTH || !languageTagRegex.matches(language)) {
                return Result.failure(IllegalArgumentException("参数 language 必须为合法语言标签（如 zh-CN / en-US）"))
            }
        }

        val speechRate = parseOptionalFloatInRange(
            params = params,
            key = "speech_rate",
            defaultValue = DEFAULT_SPEECH_RATE,
            min = MIN_RATE_OR_PITCH,
            max = MAX_RATE_OR_PITCH,
        ).getOrElse { return Result.failure(it) }

        val pitch = parseOptionalFloatInRange(
            params = params,
            key = "pitch",
            defaultValue = DEFAULT_PITCH,
            min = MIN_RATE_OR_PITCH,
            max = MAX_RATE_OR_PITCH,
        ).getOrElse { return Result.failure(it) }

        return Result.success(
            TtsParams(
                text = text,
                language = language,
                speechRate = speechRate,
                pitch = pitch,
            ),
        )
    }

    fun execute(
        params: JsonObject,
        backend: DeviceTtsBackend,
    ): ActionExecutionOutcome {
        val parsed = parseParams(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$ACTION 参数非法：${err.message}",
                auditSummary = "$ACTION 参数非法：${err.message}",
            )
        }

        return when (
            val result = backend.speakAndRelease(
                text = parsed.text,
                language = parsed.language,
                speechRate = parsed.speechRate,
                pitch = parsed.pitch,
            )
        ) {
            is DeviceTtsResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("spoken", true)
                    put("text_length", parsed.text.length)
                    put("elapsed_ms", result.elapsedMs)
                    put("released", result.released)
                    result.language?.let { put("language", it) }
                },
                // 隐私脱敏：审计日志仅记录字符数与耗时，绝不记录朗读正文
                auditSummary = "$ACTION 成功：text_len=${parsed.text.length}, lang=${result.language ?: "default"}, elapsed_ms=${result.elapsedMs}, released=${result.released}",
            )
            is DeviceTtsResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                data = buildJsonObject {
                    put("spoken", false)
                    put("text_length", parsed.text.length)
                    put("released", result.released)
                },
                auditSummary = "$ACTION 失败：text_len=${parsed.text.length}, code=${result.code}, released=${result.released}",
            )
        }
    }

    private fun parseOptionalFloatInRange(
        params: JsonObject,
        key: String,
        defaultValue: Float,
        min: Float,
        max: Float,
    ): Result<Float> {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return Result.success(defaultValue)
        val prim = elem as? JsonPrimitive
        if (prim == null || prim.isString) {
            return Result.failure(IllegalArgumentException("参数 $key 必须为 $min..$max 之间的数值"))
        }
        val parsed = prim.doubleOrNull?.toFloat()
        if (parsed == null || !parsed.isFinite() || parsed < min || parsed > max) {
            return Result.failure(IllegalArgumentException("参数 $key 必须为 $min..$max 之间的有限数值"))
        }
        return Result.success(parsed)
    }
}

/**
 * Android 本地 TTS 后端：严格按需懒初始化，朗读完成/异常/超时后在 finally 中立即 stop() + shutdown()，
 * 不持有任何长生命周期 TextToSpeech 实例，保证待机零内存/Binder 开销。
 */
class AndroidDeviceTtsBackend(
    private val contextProvider: () -> Context?,
    private val initTimeoutMs: Long = DeviceTtsHandler.INIT_TIMEOUT_MS,
    private val speakTimeoutMs: Long = DeviceTtsHandler.SPEAK_TIMEOUT_MS,
) : DeviceTtsBackend {

    override fun speakAndRelease(
        text: String,
        language: String?,
        speechRate: Float,
        pitch: Float,
    ): DeviceTtsResult {
        val ctx = contextProvider()?.applicationContext
            ?: return DeviceTtsResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "系统上下文不可用，无法初始化本地 TTS",
            )

        val startMs = System.currentTimeMillis()
        val initLatch = CountDownLatch(1)
        val initStatus = AtomicInteger(TextToSpeech.ERROR)
        var tts: TextToSpeech? = null
        try {
            tts = TextToSpeech(ctx) { status ->
                initStatus.set(status)
                initLatch.countDown()
            }
            val initialized = initLatch.await(initTimeoutMs, TimeUnit.MILLISECONDS)
            if (!initialized || initStatus.get() != TextToSpeech.SUCCESS) {
                return DeviceTtsResult.Failure(
                    code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                    message = if (!initialized) {
                        "本地 TTS 引擎初始化超时（>${initTimeoutMs}ms）"
                    } else {
                        "当前设备无可用本地 TTS 引擎（status=${initStatus.get()}）"
                    },
                    released = true,
                )
            }

            val resolvedLang: String? = if (language != null) {
                val normalizedTag = language.replace('_', '-')
                val locale = Locale.forLanguageTag(normalizedTag)
                val langResult = tts.setLanguage(locale)
                if (langResult == TextToSpeech.LANG_MISSING_DATA ||
                    langResult == TextToSpeech.LANG_NOT_SUPPORTED
                ) {
                    return DeviceTtsResult.Failure(
                        code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                        message = "本地 TTS 引擎不支持或缺少语言数据：$language",
                        released = true,
                    )
                }
                locale.toLanguageTag()
            } else {
                Locale.getDefault().toLanguageTag()
            }

            tts.setSpeechRate(speechRate)
            tts.setPitch(pitch)

            val doneLatch = CountDownLatch(1)
            val speakOk = AtomicBoolean(false)
            val speakErrCode = AtomicInteger(0)
            val utteranceId = "wg_tts_${UUID.randomUUID()}"

            tts.setOnUtteranceProgressListener(
                object : UtteranceProgressListener() {
                    override fun onStart(id: String?) = Unit

                    override fun onDone(id: String?) {
                        if (id == utteranceId) {
                            speakOk.set(true)
                            doneLatch.countDown()
                        }
                    }

                    @Deprecated("Deprecated in Java")
                    override fun onError(id: String?) {
                        if (id == utteranceId) {
                            speakOk.set(false)
                            speakErrCode.set(TextToSpeech.ERROR)
                            doneLatch.countDown()
                        }
                    }

                    override fun onError(id: String?, errorCode: Int) {
                        if (id == utteranceId) {
                            speakOk.set(false)
                            speakErrCode.set(errorCode)
                            doneLatch.countDown()
                        }
                    }

                    override fun onStop(id: String?, interrupted: Boolean) {
                        if (id == utteranceId) {
                            doneLatch.countDown()
                        }
                    }
                },
            )

            val queued = tts.speak(text, TextToSpeech.QUEUE_FLUSH, null, utteranceId)
            if (queued != TextToSpeech.SUCCESS) {
                return DeviceTtsResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "本地 TTS 提交朗读任务失败（code=$queued）",
                    released = true,
                )
            }

            val finished = doneLatch.await(speakTimeoutMs, TimeUnit.MILLISECONDS)
            val elapsedMs = (System.currentTimeMillis() - startMs).coerceAtLeast(0L)
            if (!finished) {
                return DeviceTtsResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "本地 TTS 朗读超过 ${speakTimeoutMs / 1000L}s 上限，已停止并释放引擎",
                    released = true,
                )
            }
            if (!speakOk.get()) {
                return DeviceTtsResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "本地 TTS 朗读失败（errorCode=${speakErrCode.get()}）",
                    released = true,
                )
            }

            return DeviceTtsResult.Success(
                elapsedMs = elapsedMs,
                language = resolvedLang,
                released = true,
            )
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return DeviceTtsResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "本地 TTS 朗读被中断，已释放引擎",
                released = true,
            )
        } catch (e: Exception) {
            return DeviceTtsResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "本地 TTS 执行异常：${e.javaClass.simpleName}",
                released = true,
            )
        } finally {
            if (tts != null) {
                runCatching { tts.stop() }
                runCatching { tts.shutdown() }
            }
        }
    }
}

private fun extractOptionalString(params: JsonObject, key: String): Result<String?> {
    val elem = params[key]
    if (elem == null || elem is JsonNull) return Result.success(null)
    val prim = elem as? JsonPrimitive
    if (prim == null || !prim.isString) {
        return Result.failure(IllegalArgumentException("参数 $key 必须为字符串"))
    }
    val trimmed = prim.content.trim()
    if (trimmed.isEmpty()) {
        return Result.failure(IllegalArgumentException("参数 $key 不能为空字符串"))
    }
    return Result.success(trimmed)
}
