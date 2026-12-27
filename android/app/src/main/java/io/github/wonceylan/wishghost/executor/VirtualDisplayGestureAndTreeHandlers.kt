package io.github.wonceylan.wishghost.executor

import android.graphics.BitmapFactory
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HandoffTriggerDecision
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPolicy
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.BlackFrameDetector
import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import io.github.wonceylan.wishghost.ocr.OcrTextBlock
import io.github.wonceylan.wishghost.ocr.OnDeviceOcrEngine
import java.util.concurrent.ConcurrentHashMap
import io.github.wonceylan.wishghost.service.DisplayInputResult
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.FocusedInputMetadata
import io.github.wonceylan.wishghost.service.MainDisplayOverlayBounceOutcome
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.TreeStageTimings
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import io.github.wonceylan.wishghost.shizuku.ImeBindingRecoveryReport
import io.github.wonceylan.wishghost.shizuku.MainDisplayFocusAndImeReport
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.UiAutomationTreeFallbackCore
import io.github.wonceylan.wishghost.shizuku.UiAutomationTreeFallbackResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayDestroyTaskReport
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayLaunchResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.MAX_DISPLAY_DIMENSION
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.DEFAULT_SWIPE_DURATION_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.MAX_GESTURE_DURATION_MS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.DEFAULT_CAPTURE_MAX_WIDTH
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.DEFAULT_CAPTURE_QUALITY
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.CAPTURE_MIME_TYPE

internal fun VirtualDisplayActionHandlers.handleSwipe(params: JsonObject): ActionExecutionOutcome {
    val action = "display.swipe"
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val x1 = params.strictFloatParam("x1")
    val y1 = params.strictFloatParam("y1")
    val x2 = params.strictFloatParam("x2")
    val y2 = params.strictFloatParam("y2")
    if (x1 == null || y1 == null || x2 == null || y2 == null ||
        !x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite() ||
        x1 < 0f || y1 < 0f || x2 < 0f || y2 < 0f
    ) {
        return invalidParams(action, "display.swipe 需要提供非负有限坐标 x1, y1, x2, y2")
    }

    val durationMs = if (params.hasNonNull("duration_ms")) {
        val parsed = params.strictLongParam("duration_ms")
        if (parsed == null || parsed !in 1L..MAX_GESTURE_DURATION_MS) {
            return invalidParams(action, "duration_ms 必须为 1..${MAX_GESTURE_DURATION_MS} 之间的整数")
        }
        parsed
    } else {
        DEFAULT_SWIPE_DURATION_MS
    }

    checkDisplayWindowGuard(action, displayId)?.let { return it }

    val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
        shizukuOps.injectSwipe(displayId, x1, y1, x2, y2, durationMs)
    }
    return when (result) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
        is ShizukuOperationResult.Success -> ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("display_id", displayId)
                put("x1", x1.toDouble())
                put("y1", y1.toDouble())
                put("x2", x2.toDouble())
                put("y2", y2.toDouble())
                put("duration_ms", durationMs)
                put("wake", wakeAudit.toJsonObject())
            },
            auditSummary = "display.swipe 成功：display_id=$displayId, (${x1.toInt()},${y1.toInt()})->(${x2.toInt()},${y2.toInt()}), ${durationMs}ms${wakeAudit.auditSuffix}",
        )
    }
}

internal fun VirtualDisplayActionHandlers.handleKey(params: JsonObject): ActionExecutionOutcome {
    val action = "display.key"
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val keyCode = when {
        params.containsKey("key_code") -> params.strictIntParam("key_code")
        params.containsKey("keycode") -> params.strictIntParam("keycode")
        else -> null
    }
    if (keyCode == null || keyCode <= 0) {
        return invalidParams(action, "display.key 需要提供有效正整数 key_code")
    }

    checkDisplayWindowGuard(action, displayId)?.let { return it }

    val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
        shizukuOps.injectKey(displayId, keyCode)
    }
    return when (result) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
        is ShizukuOperationResult.Success -> ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("display_id", displayId)
                put("key_code", keyCode)
                put("wake", wakeAudit.toJsonObject())
            },
            auditSummary = "display.key 成功：display_id=$displayId, key_code=$keyCode${wakeAudit.auditSuffix}",
        )
    }
}

/**
 * 默认质量截图信封体积预算与自适应降级策略（纯 JVM 可测）。
 *
 * 膨胀计算：
 * - 内层 `image_base64` 对原始 JPEG 做 Base64 编码（4/3）；
 * - 外层信封对 AES-256-GCM 密文再次 Base64 编码（4/3）；
 * - 叠加内外层 JSON 元数据与 GCM Tag 后，单张截图原始 JPEG 安全上限约 140 KiB
 *   （留足余量低于 [io.github.wonceylan.wishghost.crypto.CryptoConstants.MAX_ENVELOPE_BYTES] = 262_144 B）。
 *
 * 选型理由（自适应降质量/缩小宽度 vs 分片）：
 * - 不破坏现有 MCP / brain-client 单包 `data.image_base64` 契约；
 * - 简单画面保持高清（默认 720px / q70），复杂高熵画面自动逐步降质量/分辨率保证一次装进单信封。
 */
internal object CaptureEnvelopeBudget {
    // 基于 H264Chunker 统一双重 Base64 公式计算，并额外预留 4 KiB 头部/字段余量
    val MAX_SAFE_RAW_JPEG_BYTES: Int =
        (io.github.wonceylan.wishghost.mirror.H264Chunker.computeSafeMaxRawChunkBytes() - 4096)
            .coerceAtLeast(64 * 1024)

    data class CaptureAttemptSpec(
        val maxWidth: Int,
        val quality: Int,
    )

    data class AdaptiveCaptureResult(
        val bytes: ByteArray,
        val actualMaxWidth: Int,
        val actualQuality: Int,
        val steppedDown: Boolean,
        val attempts: Int,
    )

    fun buildAttemptPlan(initialMaxWidth: Int, initialQuality: Int): List<CaptureAttemptSpec> {
        val candidates = ArrayList<CaptureAttemptSpec>(6)
        candidates += CaptureAttemptSpec(initialMaxWidth, initialQuality)
        val fallbackSteps = listOf(
            CaptureAttemptSpec(initialMaxWidth, 55),
            CaptureAttemptSpec(initialMaxWidth, 40),
            CaptureAttemptSpec(minOf(initialMaxWidth, 640), 35),
            CaptureAttemptSpec(minOf(initialMaxWidth, 540), 30),
            CaptureAttemptSpec(minOf(initialMaxWidth, 480), 25),
        )
        for (step in fallbackSteps) {
            if (step.maxWidth <= 0 || step.quality <= 0) continue
            val isRedundant = candidates.any {
                it.maxWidth == step.maxWidth && it.quality <= step.quality
            }
            if (!isRedundant) {
                candidates += step
            }
        }
        return candidates
    }

    fun captureWithinEnvelopeBudget(
        initialMaxWidth: Int,
        initialQuality: Int,
        fetcher: (maxWidth: Int, quality: Int) -> ShizukuOperationResult<ByteArray>,
    ): ShizukuOperationResult<AdaptiveCaptureResult> {
        val plan = buildAttemptPlan(initialMaxWidth, initialQuality)
        var lastOversizedBytes = 0
        var lastSpec = plan.first()
        for ((idx, spec) in plan.withIndex()) {
            lastSpec = spec
            when (val res = fetcher(spec.maxWidth, spec.quality)) {
                is ShizukuOperationResult.Failure -> return res
                is ShizukuOperationResult.Success -> {
                    val bytes = res.value
                    if (bytes.isEmpty() || bytes.size <= MAX_SAFE_RAW_JPEG_BYTES) {
                        return ShizukuOperationResult.Success(
                            AdaptiveCaptureResult(
                                bytes = bytes,
                                actualMaxWidth = spec.maxWidth,
                                actualQuality = spec.quality,
                                steppedDown = idx > 0,
                                attempts = idx + 1,
                            ),
                        )
                    }
                    lastOversizedBytes = bytes.size
                }
            }
        }
        val estimatedEnv = io.github.wonceylan.wishghost.mirror.H264Chunker.estimateEnvelopeBytes(lastOversizedBytes)
        return ShizukuOperationResult.Failure(
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = "截图经自适应压缩仍超出信封上限（raw=${lastOversizedBytes}B, est_env=${estimatedEnv}B, max_raw=${MAX_SAFE_RAW_JPEG_BYTES}B, last=${lastSpec.maxWidth}px/q${lastSpec.quality}）",
            status = io.github.wonceylan.wishghost.shizuku.ShizukuStatus.READY,
        )
    }
}

internal fun VirtualDisplayActionHandlers.handleCapture(params: JsonObject): ActionExecutionOutcome {
    val action = "display.capture"
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val maxWidth = parseOptionalIntInRange(
        params = params,
        key = "max_width",
        defaultValue = DEFAULT_CAPTURE_MAX_WIDTH,
        min = 1,
        max = MAX_DISPLAY_DIMENSION,
    ) ?: return invalidParams(action, "max_width 必须为 1..${MAX_DISPLAY_DIMENSION} 之间的整数")

    val quality = parseOptionalIntInRange(
        params = params,
        key = "quality",
        defaultValue = DEFAULT_CAPTURE_QUALITY,
        min = 1,
        max = 100,
    ) ?: return invalidParams(action, "quality 必须为 1..100 之间的整数")

    checkDisplayWindowGuard(action, displayId)?.let { return it }

    return when (
        val result = CaptureEnvelopeBudget.captureWithinEnvelopeBudget(
            initialMaxWidth = maxWidth,
            initialQuality = quality,
            fetcher = { w, q -> shizukuOps.captureFrame(displayId, w, q) },
        )
    ) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result)
        is ShizukuOperationResult.Success -> {
            val adaptive = result.value
            val bytes = adaptive.bytes
            if (bytes.isEmpty()) {
                ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 截图返回空字节数组",
                    auditSummary = "display.capture 失败：display_id=$displayId, bytes=0",
                )
            } else {
                val analysis = runCatching { blackFrameAnalyzer(bytes) }
                    .getOrElse { BlackFrameDetector.degraded(BlackFrameDetector.REASON_DECODE_UNAVAILABLE) }
                if (analysis.isBlackFrame) {
                    ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED,
                        message = "${BlackFrameDetector.MESSAGE_SUSPECTED_SECURE_WINDOW}：虚拟屏 displayId=$displayId 截图已拦截",
                        data = buildJsonObject {
                            put("display_id", displayId)
                            put("suspected_secure_window", true)
                            put("black_frame", true)
                            put("byte_count", bytes.size)
                            put("sample_count", analysis.sampleCount)
                            put("mean_luminance", BlackFrameDetector.round2(analysis.meanLuminance))
                            put("luminance_variance", BlackFrameDetector.round2(analysis.luminanceVariance))
                        },
                        auditSummary = "display.capture 拦截：${ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED} (display_id=$displayId, bytes=${bytes.size}, samples=${analysis.sampleCount}, mean=${BlackFrameDetector.round2(analysis.meanLuminance)}, var=${BlackFrameDetector.round2(analysis.luminanceVariance)})",
                    )
                } else {
                    val encoded = Base64Strict.encode(bytes)
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = buildJsonObject {
                            put("display_id", displayId)
                            put("mime_type", CAPTURE_MIME_TYPE)
                            put("encoding", "base64")
                            put("byte_count", bytes.size)
                            put("max_width", adaptive.actualMaxWidth)
                            put("quality", adaptive.actualQuality)
                            if (adaptive.steppedDown) {
                                put("requested_max_width", maxWidth)
                                put("requested_quality", quality)
                                put("compressed_to_fit_envelope", true)
                            }
                            put("image_base64", encoded)
                        },
                        // 截图审计摘要严格只记录字节数，绝不写入图像内容或 Base64
                        auditSummary = "display.capture 成功：display_id=$displayId, bytes=${bytes.size}${if (adaptive.steppedDown) ", adjusted=${adaptive.actualMaxWidth}px/q${adaptive.actualQuality}" else ""}",
                    )
                }
            }
        }
    }
}

internal fun VirtualDisplayActionHandlers.handleTree(params: JsonObject): ActionExecutionOutcome {
    val action = "display.tree"
    val treeStartedNs = System.nanoTime()
    fun elapsedSinceStartMs(): Long = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
        (System.nanoTime() - treeStartedNs).coerceAtLeast(0L),
    )

    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val safeMax = if (params.hasNonNull("max_nodes")) {
        val requested = params.strictIntParam("max_nodes")
        if (requested == null || requested <= 0) {
            return invalidParams(action, "max_nodes 必须为正整数")
        }
        requested.coerceIn(1, UiTreeExtractor.DEFAULT_MAX_NODES)
    } else {
        UiTreeExtractor.DEFAULT_MAX_NODES
    }

    val diffParams = UiTreeResponseBuilder.parseDiffParams(params).getOrElse { err ->
        return invalidParams(action, "display.tree 参数非法：${err.message}")
    }

    val forceOcr = OcrCoordinator.parseForceOcrParam(params).getOrElse { err ->
        return invalidParams(action, "display.tree 参数非法：${err.message}")
    }

    val acceptGzip = UiTreeResponseBuilder.parseAcceptEncoding(params).getOrElse { err ->
        return invalidParams(action, "display.tree 参数非法：${err.message}")
    }

    val trackedWindow = ExecutorRuntimeState.getDisplayWindow(displayId)
    val reusedExpectTree = if (safeMax == UiTreeExtractor.DEFAULT_MAX_NODES) {
        ExpectTreeReuseContext.getFreshTree(
            displayId = displayId,
            expectedPackageName = trackedWindow?.first,
            expectedActivityClassName = trackedWindow?.second,
        )
    } else {
        null
    }
    val captureStartNs = System.nanoTime()
    val captureResult = if (reusedExpectTree != null) {
        UiTreeCaptureResult.Success(
            payload = reusedExpectTree,
            stageTimings = TreeStageTimings(reusedExpectTree = true),
        )
    } else {
        displayTreeProvider(displayId, safeMax)
    }
    val captureWallMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
        (System.nanoTime() - captureStartNs).coerceAtLeast(0L),
    )

    val baseTimings = when (captureResult) {
        is UiTreeCaptureResult.Success -> captureResult.stageTimings
            ?: TreeStageTimings(nodeTraverseMs = captureWallMs, reusedExpectTree = reusedExpectTree != null)
        is UiTreeCaptureResult.Blocked -> captureResult.stageTimings
            ?: TreeStageTimings(nodeTraverseMs = captureWallMs)
    }

    var effectiveCaptureResult = captureResult
    var fallbackFailureInfo: UiAutomationTreeFallbackResult? = null
    var fallbackFailureReason: String? = null
    var fallbackFailureCode: String? = null
    var fallbackAttemptedFlag = false
    var fallbackMs = 0L

    if (effectiveCaptureResult is UiTreeCaptureResult.Blocked &&
        isNoAccessibilityWindowBlocked(effectiveCaptureResult)
    ) {
        val elapsedBeforeFallbackMs = elapsedSinceStartMs()
        val remainingForFallbackMs = (DISPLAY_TREE_FALLBACK_BUDGET_MS - elapsedBeforeFallbackMs)
        if (remainingForFallbackMs >= DISPLAY_TREE_MIN_FALLBACK_BUDGET_MS) {
            fallbackAttemptedFlag = true
            val fallbackTimeoutMs = if (elapsedBeforeFallbackMs < 250L) {
                UiAutomationTreeFallbackCore.DEFAULT_TIMEOUT_MS
            } else {
                remainingForFallbackMs
                    .coerceIn(
                        UiAutomationTreeFallbackCore.MIN_TIMEOUT_MS.toLong(),
                        DISPLAY_TREE_FALLBACK_MAX_MS,
                    )
                    .toInt()
            }
            val fbStartNs = System.nanoTime()
            when (
                val fbRes = runCatching {
                    shizukuOps.dumpDisplayTreeViaUiAutomation(
                        displayId = displayId,
                        maxNodes = safeMax,
                        timeoutMs = fallbackTimeoutMs,
                    )
                }.getOrElse { err ->
                    ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "UiAutomation 兜底异常：${err.javaClass.simpleName}",
                        status = io.github.wonceylan.wishghost.shizuku.ShizukuStatus.READY,
                    )
                }
            ) {
                is ShizukuOperationResult.Success -> {
                    val fb = fbRes.value
                    val fbPayload = fb.payload
                    if (fb.ok && fbPayload != null &&
                        (fb.displayId != displayId || fb.displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID)
                    ) {
                        val mismatchMsg = "UiAutomation 兜底返回的 displayId=${fb.displayId} 与目标 displayId=$displayId 不一致，已拒绝"
                        fallbackFailureInfo = fb.copy(
                            ok = false,
                            errorCode = ErrorCodes.ERR_ACTION_FAILED,
                            errorMessage = mismatchMsg,
                            diagnostic = "display_id_mismatch(expected=$displayId,actual=${fb.displayId})",
                        )
                        fallbackFailureCode = ErrorCodes.ERR_ACTION_FAILED
                        fallbackFailureReason = mismatchMsg
                    } else if (fb.ok && fbPayload != null) {
                        val sanitized = UiTreeExtractor.validateAndSanitizeFallbackPayload(
                            payload = fbPayload,
                            isPaused = isPausedProvider(),
                            maxNodes = safeMax,
                            source = UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK,
                        )
                        effectiveCaptureResult = sanitized
                        if (sanitized is UiTreeCaptureResult.Blocked) {
                            fallbackFailureInfo = fb.copy(
                                ok = false,
                                errorCode = sanitized.errorCode,
                                errorMessage = sanitized.message,
                            )
                        }
                    } else {
                        fallbackFailureInfo = fb
                        val fbCode = fb.errorCode
                        if (fbCode != null && isSecurityBlockedErrorCode(fbCode)) {
                            effectiveCaptureResult = UiTreeCaptureResult.Blocked(
                                errorCode = fbCode,
                                message = fb.errorMessage ?: "UiAutomation 兜底命中安全边界限制",
                            )
                        } else {
                            fallbackFailureCode = fbCode ?: ErrorCodes.ERR_ACTION_FAILED
                            fallbackFailureReason = fb.errorMessage ?: fb.diagnostic ?: "uiautomation_fallback_failed"
                        }
                    }
                }
                is ShizukuOperationResult.Failure -> {
                    if (isSecurityBlockedErrorCode(fbRes.code)) {
                        effectiveCaptureResult = UiTreeCaptureResult.Blocked(
                            errorCode = fbRes.code,
                            message = fbRes.message,
                        )
                    } else {
                        fallbackFailureCode = fbRes.code
                        fallbackFailureReason = fbRes.message
                    }
                }
            }
            fallbackMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                (System.nanoTime() - fbStartNs).coerceAtLeast(0L),
            )
        } else {
            fallbackFailureCode = ErrorCodes.ERR_RELAY_TIMEOUT
            fallbackFailureReason = "budget_exhausted_before_fallback(${elapsedBeforeFallbackMs}ms)"
        }
    }

    return when (val finalCapture = effectiveCaptureResult) {
        is UiTreeCaptureResult.Blocked -> {
            val isSecurityBlocked = isSecurityBlockedErrorCode(finalCapture.errorCode)
            val fallbackAttempted = fallbackAttemptedFlag || fallbackFailureInfo != null || fallbackFailureReason != null
            val finalTimings = baseTimings.copy(
                fallbackMs = fallbackMs,
                fallbackAttempted = fallbackAttempted,
                totalExecMs = elapsedSinceStartMs(),
            )
            logTreeStageTimings(
                displayId = displayId,
                ok = false,
                pkg = trackedWindow?.first,
                nodes = 0,
                degraded = false,
                timings = finalTimings,
                extra = "code=${finalCapture.errorCode}",
            )
            val data = buildJsonObject {
                put("display_id", displayId)
                put("timing_ms", json.encodeToJsonElement(finalTimings))
                if (isSecurityBlocked) {
                    put("blocked", true)
                    put("fused", finalCapture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                }
                if (fallbackAttempted) {
                    put("fallback_attempted", true)
                    put("fallback_source", UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK)
                    (fallbackFailureCode ?: fallbackFailureInfo?.errorCode)?.let { put("fallback_error_code", it) }
                    (fallbackFailureReason ?: fallbackFailureInfo?.errorMessage)?.let { put("fallback_error", it) }
                    fallbackFailureInfo?.let { fb ->
                        put("fallback_timed_out", fb.timedOut)
                        put("fallback_elapsed_ms", fb.elapsedMs)
                        fb.api?.let { put("fallback_api", it) }
                        fb.diagnostic?.let { put("fallback_diagnostic", it) }
                    }
                }
            }
            val finalMessage = if (!isSecurityBlocked && fallbackAttempted && !fallbackFailureReason.isNullOrBlank()) {
                "${finalCapture.message}（UiAutomation 兜底失败：$fallbackFailureReason）"
            } else {
                finalCapture.message
            }
            val fallbackAuditSuffix = if (fallbackAttempted) {
                val diagTag = fallbackFailureInfo?.diagnostic ?: fallbackFailureCode ?: "failed"
                ", fallback=uiautomation_fallback($diagTag)"
            } else {
                ""
            }
            ActionExecutionOutcome(
                ok = false,
                code = finalCapture.errorCode,
                message = finalMessage,
                data = data,
                auditSummary = "display.tree 拦截：${finalCapture.errorCode} (display_id=$displayId$fallbackAuditSuffix, ${finalTimings.toCompactAuditString()})",
            )
        }
        is UiTreeCaptureResult.Success -> {
            val queryResult = snapshotRegistry.recordAndBuildTreeResult(
                displayId = displayId,
                rawPayload = finalCapture.payload,
                sinceFingerprint = diffParams.sinceFingerprint,
                diffRequested = diffParams.diffRequested,
            )
            val payload = queryResult.payload
            val elapsedBeforeOcrMs = elapsedSinceStartMs()
            val ocrStartNs = System.nanoTime()
            var ocrStatus: String? = null
            var ocrTimedOut = false
            val ocrAugment = if (!forceOcr &&
                (payload.degraded == true || elapsedBeforeOcrMs >= DISPLAY_TREE_OCR_SKIP_BUDGET_MS)
            ) {
                ocrStatus = if (payload.degraded == true) "skipped_degraded" else "skipped_budget"
                OcrCoordinator.TreeOcrAugmentResult(triggered = false)
            } else {
                val remainingOcrMs = (DISPLAY_TREE_TOTAL_BUDGET_MS - elapsedBeforeOcrMs)
                    .coerceIn(0L, if (forceOcr) DISPLAY_TREE_FORCE_OCR_MAX_MS else DISPLAY_TREE_AUTO_OCR_MAX_MS)
                if (remainingOcrMs < DISPLAY_TREE_MIN_OCR_BUDGET_MS && !forceOcr) {
                    ocrStatus = "skipped_budget"
                    OcrCoordinator.TreeOcrAugmentResult(triggered = false)
                } else {
                    val effectiveOcrBudgetMs = remainingOcrMs.coerceAtLeast(DISPLAY_TREE_MIN_OCR_BUDGET_MS)
                    val boundedRes = runOcrBounded(effectiveOcrBudgetMs) {
                        OcrCoordinator.runTreeFallbackIfNeeded(
                            nodes = payload.nodes,
                            forceOcr = forceOcr,
                            ocrEngine = ocrEngine,
                            frameProvider = { acquireVirtualDisplayFrameForOcr(displayId) },
                        )
                    }
                    if (boundedRes == null) {
                        ocrTimedOut = true
                        ocrStatus = "timeout"
                        OcrCoordinator.TreeOcrAugmentResult(
                            triggered = true,
                            triggerReason = if (forceOcr) "force_ocr" else "sparse_tree",
                            engineName = ocrEngine?.engineName,
                            errorMessage = "端侧 OCR 超出预算（${effectiveOcrBudgetMs}ms），已降级返回界面树",
                        )
                    } else {
                        ocrStatus = if (boundedRes.triggered) {
                            if (boundedRes.errorMessage != null) "failed" else "ok"
                        } else {
                            "not_needed"
                        }
                        boundedRes
                    }
                }
            }
            val ocrMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                (System.nanoTime() - ocrStartNs).coerceAtLeast(0L),
            )

            val effectiveQueryResult = if (ocrTimedOut && payload.degraded != true) {
                queryResult.copy(
                    payload = payload.copy(
                        degraded = true,
                        degradeReason = payload.degradeReason ?: "ocr_timeout",
                    ),
                )
            } else {
                queryResult
            }
            val effectivePayload = effectiveQueryResult.payload

            val serStartNs = System.nanoTime()
            val provisionalTimings = baseTimings.copy(
                fallbackMs = fallbackMs,
                fallbackAttempted = fallbackAttemptedFlag,
                ocrMs = ocrMs,
                ocrStatus = ocrStatus,
                totalExecMs = elapsedSinceStartMs(),
            )
            val data = UiTreeResponseBuilder.buildNegotiatedResponseData(
                result = effectiveQueryResult,
                ocrAugment = ocrAugment,
                acceptGzip = acceptGzip,
                displayId = displayId,
                stageTimings = provisionalTimings,
            )
            val serializeMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                (System.nanoTime() - serStartNs).coerceAtLeast(0L),
            )
            val rawBytes = (data["raw_bytes"] as? JsonPrimitive)?.intOrNull
            val gzBytes = (data["compressed_bytes"] as? JsonPrimitive)?.intOrNull
            val finalTimings = provisionalTimings.copy(
                serializeMs = serializeMs,
                totalExecMs = elapsedSinceStartMs(),
                rawBytes = rawBytes,
                compressedBytes = gzBytes,
            )
            val finalData = buildJsonObject {
                data.forEach { (k, v) ->
                    if (k != "timing_ms") put(k, v)
                }
                put("timing_ms", json.encodeToJsonElement(finalTimings))
            }

            logTreeStageTimings(
                displayId = displayId,
                ok = true,
                pkg = effectivePayload.packageName,
                nodes = effectivePayload.nodeCount,
                degraded = effectivePayload.degraded == true,
                timings = finalTimings,
                extra = "mode=${effectiveQueryResult.diffMode},gzip=$acceptGzip",
            )

            val totalRedacted = effectivePayload.redactedCount + ocrAugment.redactedCount
            val sourceSuffix = effectivePayload.source?.takeIf { it.isNotBlank() }?.let { ", source=$it" } ?: ""
            val degradedSuffix = if (effectivePayload.degraded == true) {
                ", degraded=true(${effectivePayload.degradeReason ?: "partial"})"
            } else {
                ""
            }
            val encodingSuffix = if (acceptGzip) {
                val rawB = rawBytes ?: 0
                val gzB = gzBytes ?: 0
                ", encoding=gzip(raw=$rawB,gz=$gzB)"
            } else {
                ""
            }
            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = if (effectivePayload.degraded == true) "degraded_partial" else "success",
                redactedCount = totalRedacted,
                data = finalData,
                auditSummary = "display.tree 成功：display_id=$displayId, pkg=${effectivePayload.packageName ?: "unknown"}, nodes=${effectivePayload.nodeCount}, refs=${effectivePayload.refCount}, mode=${effectiveQueryResult.diffMode}, redacted=$totalRedacted$sourceSuffix$degradedSuffix${ocrAugment.auditSuffix()}$encodingSuffix, ${finalTimings.toCompactAuditString()}",
            )
        }
    }
}

private const val DISPLAY_TREE_TOTAL_BUDGET_MS = 4_300L
private const val DISPLAY_TREE_FALLBACK_BUDGET_MS = 3_900L
private const val DISPLAY_TREE_FALLBACK_MAX_MS = 1_500L
private const val DISPLAY_TREE_MIN_FALLBACK_BUDGET_MS = 400L
private const val DISPLAY_TREE_OCR_SKIP_BUDGET_MS = 2_200L
private const val DISPLAY_TREE_AUTO_OCR_MAX_MS = 1_600L
private const val DISPLAY_TREE_FORCE_OCR_MAX_MS = 3_500L
private const val DISPLAY_TREE_MIN_OCR_BUDGET_MS = 400L

private val displayTreeOcrExecutor = java.util.concurrent.Executors.newCachedThreadPool { r ->
    Thread(r, "MuseDisplayTreeOcr").apply { isDaemon = true }
}

private fun runOcrBounded(
    timeoutMs: Long,
    block: () -> OcrCoordinator.TreeOcrAugmentResult,
): OcrCoordinator.TreeOcrAugmentResult? {
    val future = displayTreeOcrExecutor.submit<OcrCoordinator.TreeOcrAugmentResult>(block)
    return try {
        future.get(timeoutMs.coerceAtLeast(200L), java.util.concurrent.TimeUnit.MILLISECONDS)
    } catch (_: java.util.concurrent.TimeoutException) {
        future.cancel(true)
        null
    } catch (_: InterruptedException) {
        future.cancel(true)
        Thread.currentThread().interrupt()
        null
    } catch (_: Throwable) {
        null
    }
}

private fun logTreeStageTimings(
    displayId: Int,
    ok: Boolean,
    pkg: String?,
    nodes: Int,
    degraded: Boolean,
    timings: TreeStageTimings,
    extra: String,
) {
    runCatching {
        android.util.Log.i(
            "MuseTreeTiming",
            "display.tree ok=$ok display_id=$displayId pkg=${pkg ?: "unknown"} nodes=$nodes degraded=$degraded $extra ${timings.toCompactAuditString()}",
        )
    }
}

internal fun isNoAccessibilityWindowBlocked(blocked: UiTreeCaptureResult.Blocked): Boolean {
    return blocked.noAccessibilityWindow && blocked.errorCode == ErrorCodes.ERR_ACTION_FAILED
}

internal fun isSecurityBlockedErrorCode(errorCode: String): Boolean {
    return errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
        errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED ||
        errorCode == ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED ||
        errorCode == ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED ||
        errorCode == ErrorCodes.ERR_EXECUTOR_PAUSED
}

internal fun VirtualDisplayActionHandlers.findTargetNodeInTree(
    nodes: List<UiNodeSnapshot>,
    lookupMode: String,
    query: String,
): UiNodeSnapshot? {
    if (nodes.isEmpty()) return null
    return when (lookupMode) {
        "view_id" -> {
            val matches = nodes.filter { it.viewId == query }
            matches.firstOrNull { hasValidBounds(it.bounds) } ?: matches.firstOrNull()
        }
        "text" -> {
            val exactMatches = nodes.filter { node ->
                node.text == query || node.contentDescription == query
            }
            val exactSelected = exactMatches.firstOrNull { hasValidBounds(it.bounds) }
                ?: exactMatches.firstOrNull()
            if (exactSelected != null) {
                return exactSelected
            }
            val partialMatches = nodes.filter { node ->
                node.text?.contains(query, ignoreCase = true) == true ||
                    node.contentDescription?.contains(query, ignoreCase = true) == true
            }
            partialMatches.firstOrNull { hasValidBounds(it.bounds) } ?: partialMatches.firstOrNull()
        }
        else -> null
    }
}

internal fun VirtualDisplayActionHandlers.hasValidBounds(bounds: UiBounds): Boolean {
    return bounds.left < bounds.right && bounds.top < bounds.bottom
}

internal fun VirtualDisplayActionHandlers.blockedSensitiveNodeOutcome(
    action: String,
    displayId: Int,
    reason: String,
): ActionExecutionOutcome {
    return ActionExecutionOutcome(
        ok = false,
        code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
        message = reason,
        data = buildJsonObject {
            put("display_id", displayId)
            put("blocked", true)
        },
        auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED} (display_id=$displayId)",
    )
}
