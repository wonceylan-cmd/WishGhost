package io.github.wonceylan.wishghost.ocr

import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put

/**
 * 端侧 OCR 兜底与按文字点按协调器（纯 Kotlin，可 JVM 单元测试）：
 * - 统一处理 ui.tree / display.tree 稀疏树自动 OCR 兜底及 force_ocr=true 显式触发；
 * - 统一处理 ui.tap_text_ocr / display.tap_text_ocr 以及 ui.tap / display.tap (source=ocr)；
 * - 完整保留敏感词硬拒绝、脱敏文本块硬拒绝与 Tier 2 本地弹窗确认闸门；
 * - 图像仅在内存中临时流转并在 finally 释放，绝不落盘、绝不上传；
 * - 审计摘要仅记录触发原因、块数量、匹配类型与脱敏计数，绝不泄漏敏感原文。
 */
object OcrCoordinator {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    data class TreeOcrAugmentResult(
        val triggered: Boolean,
        val triggerReason: String? = null,
        val engineName: String? = null,
        val blocks: List<OcrTextBlock> = emptyList(),
        val redactedCount: Int = 0,
        val errorMessage: String? = null,
        val errorCode: String? = null,
        val suspectedSecureWindow: Boolean = false,
    ) {
        fun applyToTreeData(baseData: JsonObject, baseRedactedCount: Int): JsonObject {
            return buildJsonObject {
                baseData.forEach { (k, v) ->
                    if (k != "redacted_count") {
                        put(k, v)
                    }
                }
                put("redacted_count", baseRedactedCount + redactedCount)
                put("ocr_triggered", triggered)
                if (triggered) {
                    triggerReason?.let { put("ocr_trigger_reason", it) }
                    engineName?.let { put("ocr_engine", it) }
                    put("ocr_block_count", blocks.size)
                    put("ocr_blocks", json.encodeToJsonElement(blocks))
                    errorCode?.let { put("ocr_error_code", it) }
                    if (suspectedSecureWindow) {
                        put("suspected_secure_window", true)
                        put("black_frame", true)
                    }
                    errorMessage?.let { put("ocr_error", it) }
                }
            }
        }

        fun auditSuffix(): String {
            if (!triggered) return ""
            return when {
                suspectedSecureWindow -> ", ocr=secure_window_suspected(reason=${triggerReason ?: "unknown"})"
                errorMessage != null -> ", ocr=failed(reason=${triggerReason ?: "unknown"})"
                else -> ", ocr=triggered(reason=${triggerReason ?: "unknown"}, blocks=${blocks.size}, redacted=$redactedCount)"
            }
        }
    }

    fun parseForceOcrParam(params: JsonObject): Result<Boolean> {
        if (!params.containsKey("force_ocr") || params["force_ocr"] is JsonNull) {
            return Result.success(false)
        }
        val prim = params["force_ocr"] as? JsonPrimitive
        val parsed = if (prim != null && !prim.isString) prim.booleanOrNull else null
        if (parsed == null) {
            return Result.failure(IllegalArgumentException("force_ocr 必须为布尔值"))
        }
        return Result.success(parsed)
    }

    fun runTreeFallbackIfNeeded(
        nodes: List<io.github.wonceylan.wishghost.service.UiNodeSnapshot>,
        forceOcr: Boolean,
        ocrEngine: OnDeviceOcrEngine?,
        frameProvider: () -> OcrImageFrame?,
        sparseThreshold: Int = OcrFallbackPolicy.DEFAULT_SPARSE_NODE_THRESHOLD,
        blackFrameDetector: (OcrImageFrame) -> BlackFrameAnalysis = BlackFrameDetector::analyzeFrame,
    ): TreeOcrAugmentResult {
        val decision = OcrFallbackPolicy.evaluateTrigger(
            nodes = nodes,
            forceOcr = forceOcr,
            sparseThreshold = sparseThreshold,
        )
        if (decision !is OcrTriggerDecision.Triggered) {
            return TreeOcrAugmentResult(triggered = false)
        }

        if (ocrEngine == null || !ocrEngine.isAvailable) {
            return TreeOcrAugmentResult(
                triggered = true,
                triggerReason = decision.reason,
                errorMessage = "端侧 OCR 引擎不可用",
            )
        }

        val frame = runCatching { frameProvider() }.getOrNull()
            ?: return TreeOcrAugmentResult(
                triggered = true,
                triggerReason = decision.reason,
                engineName = ocrEngine.engineName,
                errorMessage = "无法获取当前屏幕帧执行本地 OCR",
            )

        return try {
            val analysis = runCatching { blackFrameDetector(frame) }
                .getOrElse { BlackFrameDetector.degraded(BlackFrameDetector.REASON_DECODE_UNAVAILABLE) }
            if (analysis.isBlackFrame) {
                return TreeOcrAugmentResult(
                    triggered = true,
                    triggerReason = decision.reason,
                    engineName = ocrEngine.engineName,
                    errorCode = ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED,
                    suspectedSecureWindow = true,
                    errorMessage = "${BlackFrameDetector.MESSAGE_SUSPECTED_SECURE_WINDOW}，已跳过 OCR",
                )
            }
            when (val rec = ocrEngine.recognize(frame)) {
                is OcrRecognitionResult.Failure -> TreeOcrAugmentResult(
                    triggered = true,
                    triggerReason = decision.reason,
                    engineName = ocrEngine.engineName,
                    errorMessage = rec.message,
                )
                is OcrRecognitionResult.Success -> {
                    val processed = OcrCoordinateMapper.processRawBlocks(
                        engineName = rec.engineName,
                        rawBlocks = rec.rawBlocks,
                        frameWidth = frame.frameWidth,
                        frameHeight = frame.frameHeight,
                        displayWidth = frame.displayWidth,
                        displayHeight = frame.displayHeight,
                    )
                    TreeOcrAugmentResult(
                        triggered = true,
                        triggerReason = decision.reason,
                        engineName = processed.engineName,
                        blocks = processed.blocks,
                        redactedCount = processed.redactedCount,
                    )
                }
            }
        } finally {
            frame.recycle()
        }
    }

    fun executeTapByOcrText(
        action: String,
        displayId: Int,
        queryText: String,
        packageName: String?,
        ocrEngine: OnDeviceOcrEngine?,
        frameProvider: () -> OcrImageFrame?,
        dispatchTap: (x: Float, y: Float) -> ActionExecutionOutcome?,
        extraSuccessData: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit = {},
        extraAuditSuffix: () -> String = { "" },
        sensitiveConfirmGate: SensitiveConfirmationGate? = null,
        includeDisplayIdInData: Boolean = (displayId > UiSnapshotRegistry.DEFAULT_DISPLAY_ID),
        blackFrameDetector: (OcrImageFrame) -> BlackFrameAnalysis = BlackFrameDetector::analyzeFrame,
    ): ActionExecutionOutcome {
        val normalizedQuery = queryText.trim()
        if (normalizedQuery.isEmpty()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$action 参数 text 必须为非空字符串",
                auditSummary = "$action 参数非法：text 为空",
            )
        }

        // Tier 3 硬拒绝：查询词命中敏感操作关键词（付款/转账/密码/验证码/银行/钱包/账号安全等，开关开时交由 Gate 判定与审计）
        if (OperationSafetyGuard.isSensitiveNodeKeywordBlocked(normalizedQuery)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标文本命中敏感操作关键词，拒绝执行 $action",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("source", OcrTextBlock.SOURCE_OCR)
                    put("blocked", true)
                },
                auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED} (display_id=$displayId, source=ocr)",
            )
        }

        if (ocrEngine == null || !ocrEngine.isAvailable) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_OCR_UNAVAILABLE,
                message = "端侧 OCR 引擎不可用，无法执行 $action",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("source", OcrTextBlock.SOURCE_OCR)
                },
                auditSummary = "$action 失败：${ErrorCodes.ERR_OCR_UNAVAILABLE} (display_id=$displayId)",
            )
        }

        val frame = runCatching { frameProvider() }.getOrNull()
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_OCR_UNAVAILABLE,
                message = "无法获取当前屏幕帧执行端侧 OCR",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("source", OcrTextBlock.SOURCE_OCR)
                },
                auditSummary = "$action 失败：${ErrorCodes.ERR_OCR_UNAVAILABLE} (display_id=$displayId, no_frame)",
            )

        val processed = try {
            val analysis = runCatching { blackFrameDetector(frame) }
                .getOrElse { BlackFrameDetector.degraded(BlackFrameDetector.REASON_DECODE_UNAVAILABLE) }
            if (analysis.isBlackFrame) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED,
                    message = "${BlackFrameDetector.MESSAGE_SUSPECTED_SECURE_WINDOW}，无法执行 $action",
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("source", OcrTextBlock.SOURCE_OCR)
                        put("suspected_secure_window", true)
                        put("black_frame", true)
                        put("sample_count", analysis.sampleCount)
                        put("mean_luminance", BlackFrameDetector.round2(analysis.meanLuminance))
                        put("luminance_variance", BlackFrameDetector.round2(analysis.luminanceVariance))
                    },
                    auditSummary = "$action 拦截：${ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED} (display_id=$displayId, source=ocr, samples=${analysis.sampleCount}, mean=${BlackFrameDetector.round2(analysis.meanLuminance)}, var=${BlackFrameDetector.round2(analysis.luminanceVariance)})",
                )
            }
            when (val rec = ocrEngine.recognize(frame)) {
                is OcrRecognitionResult.Failure -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = rec.code,
                        message = rec.message,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            put("source", OcrTextBlock.SOURCE_OCR)
                        },
                        auditSummary = "$action 失败：${rec.code} (display_id=$displayId)",
                    )
                }
                is OcrRecognitionResult.Success -> {
                    OcrCoordinateMapper.processRawBlocks(
                        engineName = rec.engineName,
                        rawBlocks = rec.rawBlocks,
                        frameWidth = frame.frameWidth,
                        frameHeight = frame.frameHeight,
                        displayWidth = frame.displayWidth,
                        displayHeight = frame.displayHeight,
                    )
                }
            }
        } finally {
            frame.recycle()
        }

        when (val match = OcrTextMatcher.match(processed.blocks, normalizedQuery)) {
            OcrMatchResult.NoMatch -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_NODE_NOT_FOUND,
                    message = "端侧 OCR 未找到匹配目标文字",
                    redactedCount = processed.redactedCount,
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("mode", "text_ocr")
                        put("source", OcrTextBlock.SOURCE_OCR)
                        put("ocr_engine", processed.engineName)
                        put("ocr_block_count", processed.blocks.size)
                        put("redacted_count", processed.redactedCount)
                    },
                    auditSummary = "$action 失败：${ErrorCodes.ERR_NODE_NOT_FOUND} (display_id=$displayId, ocr_blocks=${processed.blocks.size}, matches=0, redacted=${processed.redactedCount})",
                )
            }
            is OcrMatchResult.AmbiguousMatches -> {
                // 红线：多匹配绝不盲点，返回已脱敏候选列表
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_OCR_AMBIGUOUS_MATCH,
                    message = "OCR 匹配到 ${match.candidates.size} 个候选文本，拒绝盲点，请缩小匹配词或改用坐标点按",
                    redactedCount = processed.redactedCount,
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("mode", "text_ocr")
                        put("source", OcrTextBlock.SOURCE_OCR)
                        put("ocr_engine", processed.engineName)
                        put("match_type", match.matchType)
                        put("candidate_count", match.candidates.size)
                        put("candidates", json.encodeToJsonElement(match.candidates))
                        put("redacted_count", processed.redactedCount)
                    },
                    auditSummary = "$action 拒绝盲点：${ErrorCodes.ERR_OCR_AMBIGUOUS_MATCH} (display_id=$displayId, match=${match.matchType}, candidates=${match.candidates.size}, redacted=${processed.redactedCount})",
                )
            }
            is OcrMatchResult.SingleMatch -> {
                val targetBlock = match.block
                val rawTargetText = processed.rawTexts.getOrNull(match.blockIndex)

                // Tier 3 硬拒绝：命中脱敏块或敏感支付/密码/验证码/账号安全关键词（开关开时交由 Gate 判定与审计）
                val hardBlocked = targetBlock.redacted ||
                    OperationSafetyGuard.isSensitiveTargetNodeBlocked(text = targetBlock.text) ||
                    OperationSafetyGuard.isSensitiveNodeKeywordBlocked(rawTargetText)
                if (hardBlocked) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                        message = "OCR 命中文本触发敏感支付/密码/验证码保护规则，拒绝执行 $action",
                        redactedCount = processed.redactedCount,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            put("mode", "text_ocr")
                            put("source", OcrTextBlock.SOURCE_OCR)
                            put("blocked", true)
                            put("redacted_count", processed.redactedCount)
                        },
                        auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED} (display_id=$displayId, source=ocr, match=${match.matchType})",
                    )
                }

                // Tier 2 本地敏感词弹窗确认闸门（发送/删除/购买/下单/授权等）
                var confirmedByUser = false
                var confirmAuditSuffix = ""
                if (sensitiveConfirmGate != null) {
                    when (
                        val confirm = sensitiveConfirmGate.checkAndConfirm(
                            action = action,
                            displayId = displayId,
                            packageName = packageName,
                            normalizedQuery,
                            targetBlock.text,
                        )
                    ) {
                        is ConfirmationGateDecision.Rejected -> {
                            return ActionExecutionOutcome(
                                ok = false,
                                code = confirm.errorCode,
                                message = confirm.message,
                                redactedCount = processed.redactedCount,
                                data = buildJsonObject {
                                    if (includeDisplayIdInData) put("display_id", displayId)
                                    put("mode", "text_ocr")
                                    put("source", OcrTextBlock.SOURCE_OCR)
                                    put("confirmation_required", true)
                                    put("confirmed", false)
                                    put("redacted_count", processed.redactedCount)
                                },
                                auditSummary = confirm.auditSummary,
                                localRequiresApproval = true,
                            )
                        }
                        is ConfirmationGateDecision.Approved -> {
                            confirmedByUser = true
                            confirmAuditSuffix = ", ${confirm.auditTag}"
                        }
                        is ConfirmationGateDecision.BypassedByWhitelist -> {
                            confirmAuditSuffix = ", whitelist_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                        }
                        is ConfirmationGateDecision.BypassedBySessionGrant -> {
                            confirmAuditSuffix = ", session_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                        }
                        ConfirmationGateDecision.NotSensitive,
                        ConfirmationGateDecision.BypassedByLocalSetting,
                        -> Unit
                    }
                }

                val bounds = targetBlock.bounds
                val centerX = (bounds.left + bounds.right) / 2f
                val centerY = (bounds.top + bounds.bottom) / 2f
                val failure = dispatchTap(centerX, centerY)
                if (failure != null) {
                    return failure
                }

                val data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("mode", "text_ocr")
                    put("source", OcrTextBlock.SOURCE_OCR)
                    put("ocr_engine", processed.engineName)
                    put("match_type", match.matchType)
                    put("matched_text", targetBlock.text)
                    put("x", centerX.toDouble())
                    put("y", centerY.toDouble())
                    put("bounds", json.encodeToJsonElement(bounds))
                    put("normalized_bounds", json.encodeToJsonElement(targetBlock.normalizedBounds))
                    put("ocr_block_count", processed.blocks.size)
                    put("redacted_count", processed.redactedCount)
                    if (confirmedByUser) {
                        put("confirmation_required", true)
                        put("confirmed", true)
                    }
                    extraSuccessData()
                }
                return ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    redactedCount = processed.redactedCount,
                    data = data,
                    auditSummary = "$action 成功：display_id=$displayId, source=ocr, match=${match.matchType}, blocks=${processed.blocks.size}, redacted=${processed.redactedCount} @(${centerX.toInt()},${centerY.toInt()})$confirmAuditSuffix${extraAuditSuffix()}",
                    localRequiresApproval = confirmedByUser,
                )
            }
        }
    }
}
