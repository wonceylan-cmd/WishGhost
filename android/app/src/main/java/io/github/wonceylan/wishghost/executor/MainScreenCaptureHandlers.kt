package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.guard.DangerousPermissionCategory
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.BlackFrameDetector
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put

/**
 * 主屏截图前置前台状态快照（供纯 Kotlin 安全守卫判定与单测复用）。
 */
data class MainScreenForegroundState(
    val packageName: String?,
    val activityClassName: String?,
    val pageTitle: String? = null,
    val hasSensitivePasswordField: Boolean = false,
)

/**
 * 主屏 JPEG 截图结果模型。
 */
sealed class MainScreenJpegResult {
    data class Success(
        val bytes: ByteArray,
        val width: Int,
        val height: Int,
        val actualMaxWidth: Int,
        val actualQuality: Int,
        val steppedDown: Boolean = false,
        val attempts: Int = 1,
    ) : MainScreenJpegResult()

    data class SecureWindowBlocked(
        val message: String,
        val byteCount: Int = 0,
        val sampleCount: Int = 0,
        val meanLuminance: Double = 0.0,
        val luminanceVariance: Double = 0.0,
    ) : MainScreenJpegResult()

    data class Failure(
        val code: String,
        val message: String,
    ) : MainScreenJpegResult()
}

/**
 * 主屏截图能力后端接口（与 Android AccessibilityService 解耦，便于 JVM 单测）。
 */
interface MainScreenCaptureBackend {
    fun isAccessibilityActive(): Boolean
    fun inspectForegroundForCapture(): MainScreenForegroundState
    fun captureMainScreenJpeg(maxWidth: Int, quality: Int): MainScreenJpegResult
}

/**
 * 主屏截图前景安全守卫（与 ui.tree 的融合拦截口径严格一致）：
 * 1. 一键停用开关开启时最高优先级拒绝（ERR_EXECUTOR_PAUSED）；
 * 2. 银行/支付/钱包/验证器/密码管理器/执行器自身/敏感 Activity/敏感设置页复用 SecurityBlacklist.evaluateWindow 融合拦截；
 * 3. 若当前前台页面包含密码或敏感凭证输入框（且 PAYMENT_CREDENTIALS 开关未开启），硬拒绝主屏截图（ERR_SENSITIVE_ACTIVITY_FUSED），
 *    避免像素级截图泄露密码页内容。
 */
object MainScreenCaptureGuard {

    fun evaluateForeground(
        isPaused: Boolean,
        state: MainScreenForegroundState,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): WindowGuardResult {
        if (isPaused) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                reason = "执行器已处于一键停用状态，拒绝主屏截图",
            )
        }
        val windowGuard = SecurityBlacklist.evaluateWindow(
            packageName = state.packageName,
            activityClassName = state.activityClassName,
            pageTitle = state.pageTitle,
            isCategoryEnabled = isCategoryEnabled,
        )
        if (windowGuard is WindowGuardResult.Blocked) {
            return windowGuard
        }
        if (state.hasSensitivePasswordField &&
            !isCategoryEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS)
        ) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                reason = "当前前台页面包含密码或敏感凭证输入框，拒绝主屏截图",
            )
        }
        return WindowGuardResult.Allowed
    }
}

/**
 * `ui.capture` 主屏截图动作处理器（纯 Kotlin 参数校验、融合安全拦截、响应与审计构造）。
 */
object MainScreenCaptureHandler {

    const val ACTION = "ui.capture"
    const val DEFAULT_MAX_WIDTH = VirtualDisplayActionHandlers.DEFAULT_CAPTURE_MAX_WIDTH
    const val DEFAULT_QUALITY = VirtualDisplayActionHandlers.DEFAULT_CAPTURE_QUALITY
    const val MAX_DIMENSION = VirtualDisplayActionHandlers.MAX_DISPLAY_DIMENSION
    const val MIME_TYPE = VirtualDisplayActionHandlers.CAPTURE_MIME_TYPE

    data class CaptureParams(
        val maxWidth: Int,
        val quality: Int,
    )

    fun parseParams(params: JsonObject): Result<CaptureParams> {
        val maxWidth = parseOptionalIntInRange(
            params = params,
            key = "max_width",
            defaultValue = DEFAULT_MAX_WIDTH,
            min = 1,
            max = MAX_DIMENSION,
        ) ?: return Result.failure(
            IllegalArgumentException("max_width 必须为 1..$MAX_DIMENSION 之间的整数"),
        )

        val quality = parseOptionalIntInRange(
            params = params,
            key = "quality",
            defaultValue = DEFAULT_QUALITY,
            min = 1,
            max = 100,
        ) ?: return Result.failure(
            IllegalArgumentException("quality 必须为 1..100 之间的整数"),
        )

        return Result.success(CaptureParams(maxWidth = maxWidth, quality = quality))
    }

    fun execute(
        params: JsonObject,
        backend: MainScreenCaptureBackend,
        isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝主屏截图",
                auditSummary = "$ACTION 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        val parsed = parseParams(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$ACTION 参数非法：${err.message}",
                auditSummary = "$ACTION 参数非法：${err.message}",
            )
        }

        if (!backend.isAccessibilityActive()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法执行主屏截图",
                auditSummary = "$ACTION 失败：无障碍服务未绑定",
            )
        }

        val foreground = backend.inspectForegroundForCapture()
        when (
            val guard = MainScreenCaptureGuard.evaluateForeground(
                isPaused = isPausedProvider(),
                state = foreground,
                isCategoryEnabled = isCategoryEnabled,
            )
        ) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    data = buildJsonObject {
                        put("display_id", UiSnapshotRegistry.DEFAULT_DISPLAY_ID)
                        put("blocked", true)
                        put("fused", guard.code == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                    },
                    auditSummary = "$ACTION 拦截：${guard.code}",
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        return when (val capture = backend.captureMainScreenJpeg(parsed.maxWidth, parsed.quality)) {
            is MainScreenJpegResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = capture.code,
                message = capture.message,
                data = buildJsonObject {
                    put("display_id", UiSnapshotRegistry.DEFAULT_DISPLAY_ID)
                },
                auditSummary = "$ACTION 失败：${capture.code}",
            )
            is MainScreenJpegResult.SecureWindowBlocked -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED,
                message = capture.message,
                data = buildJsonObject {
                    put("display_id", UiSnapshotRegistry.DEFAULT_DISPLAY_ID)
                    put("blocked", true)
                    put("suspected_secure_window", true)
                    put("black_frame", capture.sampleCount > 0)
                    if (capture.byteCount > 0) put("byte_count", capture.byteCount)
                    if (capture.sampleCount > 0) {
                        put("sample_count", capture.sampleCount)
                        put("mean_luminance", BlackFrameDetector.round2(capture.meanLuminance))
                        put("luminance_variance", BlackFrameDetector.round2(capture.luminanceVariance))
                    }
                },
                auditSummary = "$ACTION 拦截：${ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED} (bytes=${capture.byteCount}, samples=${capture.sampleCount})",
            )
            is MainScreenJpegResult.Success -> {
                val bytes = capture.bytes
                if (bytes.isEmpty()) {
                    ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "主屏截图返回空字节数组",
                        auditSummary = "$ACTION 失败：bytes=0",
                    )
                } else {
                    val encoded = Base64Strict.encode(bytes)
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = buildJsonObject {
                            put("display_id", UiSnapshotRegistry.DEFAULT_DISPLAY_ID)
                            put("mime_type", MIME_TYPE)
                            put("encoding", "base64")
                            put("width", capture.width)
                            put("height", capture.height)
                            put("byte_count", bytes.size)
                            put("max_width", capture.actualMaxWidth)
                            put("quality", capture.actualQuality)
                            if (capture.steppedDown) {
                                put("requested_max_width", parsed.maxWidth)
                                put("requested_quality", parsed.quality)
                                put("compressed_to_fit_envelope", true)
                            }
                            put("image_base64", encoded)
                        },
                        // 截图审计摘要严格只记录尺寸与字节数，绝不写入图像内容或 Base64
                        auditSummary = "$ACTION 成功：${capture.width}x${capture.height}, bytes=${bytes.size}${if (capture.steppedDown) ", adjusted=${capture.actualMaxWidth}px/q${capture.actualQuality}" else ""}",
                    )
                }
            }
        }
    }

    private fun parseOptionalIntInRange(
        params: JsonObject,
        key: String,
        defaultValue: Int,
        min: Int,
        max: Int,
    ): Int? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return defaultValue
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) return null
        val parsed = prim.intOrNull ?: return null
        if (parsed !in min..max) return null
        return parsed
    }
}

/**
 * Android 主屏截图后端：经当前绑定的 MuseAccessibilityService 调用无障碍 takeScreenshot。
 */
internal class AndroidMainScreenCaptureBackend : MainScreenCaptureBackend {
    override fun isAccessibilityActive(): Boolean =
        ExecutorRuntimeState.currentAccessibilityService() != null

    override fun inspectForegroundForCapture(): MainScreenForegroundState {
        val service = ExecutorRuntimeState.currentAccessibilityService()
            ?: return MainScreenForegroundState(
                packageName = ExecutorRuntimeState.foregroundPackage,
                activityClassName = ExecutorRuntimeState.foregroundClassName,
            )
        return service.inspectForegroundForCapture()
    }

    override fun captureMainScreenJpeg(maxWidth: Int, quality: Int): MainScreenJpegResult {
        val service = ExecutorRuntimeState.currentAccessibilityService()
            ?: return MainScreenJpegResult.Failure(
                code = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法执行主屏截图",
            )
        return service.captureMainScreenJpeg(maxWidth = maxWidth, quality = quality)
    }
}
