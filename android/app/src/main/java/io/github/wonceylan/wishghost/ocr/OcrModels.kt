package io.github.wonceylan.wishghost.ocr

import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.math.roundToInt

/**
 * 归一化坐标 [0.0, 1.0]（保留 4 位小数），便于跨分辨率/虚拟屏对齐。
 */
@Serializable
data class OcrNormalizedBounds(
    val left: Double,
    val top: Double,
    val right: Double,
    val bottom: Double,
)

/**
 * 端侧 OCR 引擎输出的原始文本块（基于截图帧坐标系，未脱敏）。
 */
data class OcrRawBlock(
    val text: String,
    val bounds: UiBounds,
    val confidence: Float? = null,
)

/**
 * 经过坐标映射、归一化与敏感信息脱敏后的 OCR 文本块（对外上报与匹配用）。
 */
@Serializable
data class OcrTextBlock(
    val text: String,
    val bounds: UiBounds,
    @SerialName("normalized_bounds") val normalizedBounds: OcrNormalizedBounds,
    val source: String = SOURCE_OCR,
    val redacted: Boolean = false,
    val confidence: Float? = null,
) {
    companion object {
        const val SOURCE_OCR = "ocr"
    }
}

/**
 * 内存中的单帧图像载体（严禁落盘、严禁上传；识别完成后立即通过 recycle() 释放）。
 */
data class OcrImageFrame(
    val frameWidth: Int,
    val frameHeight: Int,
    val displayWidth: Int,
    val displayHeight: Int,
    val jpegBytes: ByteArray? = null,
    val androidBitmap: Any? = null,
    val onRecycle: (() -> Unit)? = null,
    val blackFrameAnalysis: BlackFrameAnalysis? = null,
) {
    fun recycle() {
        runCatching { onRecycle?.invoke() }
    }
}

sealed class OcrRecognitionResult {
    data class Success(
        val engineName: String,
        val rawBlocks: List<OcrRawBlock>,
    ) : OcrRecognitionResult()

    data class Failure(
        val code: String,
        val message: String,
    ) : OcrRecognitionResult()
}

/**
 * 端侧离线 OCR 引擎接口（纯接口，与 Android/ML Kit 解耦，便于 JVM 单测注入 Mock）。
 * 红线：绝不调用云端 OCR，绝不上传或落盘任何图片。
 */
interface OnDeviceOcrEngine {
    val engineName: String
    val isAvailable: Boolean
    fun recognize(frame: OcrImageFrame): OcrRecognitionResult
}

data class ProcessedOcrResult(
    val engineName: String,
    val blocks: List<OcrTextBlock>,
    val rawTexts: List<String>,
    val redactedCount: Int,
)

/**
 * OCR 坐标映射与脱敏处理器（纯 Kotlin，可 JVM 单测）：
 * - 将截图帧坐标线性映射到目标屏幕（主屏或虚拟屏）逻辑像素坐标；
 * - 计算 [0.0, 1.0] 归一化坐标；
 * - 对全部 OCR 文本强制执行 SensitiveDataRedactor 脱敏（验证码/银行卡号/身份证号/Token 打码）。
 */
object OcrCoordinateMapper {

    const val DEFAULT_MAX_INPUT_WIDTH_PX = 1080

    fun computeScaledDimensions(
        srcWidth: Int,
        srcHeight: Int,
        maxWidth: Int = DEFAULT_MAX_INPUT_WIDTH_PX,
    ): Pair<Int, Int> {
        val safeW = srcWidth.coerceAtLeast(1)
        val safeH = srcHeight.coerceAtLeast(1)
        val safeMaxW = maxWidth.coerceAtLeast(1)
        if (safeW <= safeMaxW) {
            return safeW to safeH
        }
        val targetW = safeMaxW
        val targetH = ((safeH.toLong() * safeMaxW.toLong()).toDouble() / safeW.toDouble())
            .roundToInt()
            .coerceAtLeast(1)
        return targetW to targetH
    }

    fun mapBounds(
        raw: UiBounds,
        frameWidth: Int,
        frameHeight: Int,
        displayWidth: Int,
        displayHeight: Int,
    ): UiBounds {
        val safeFrameW = frameWidth.coerceAtLeast(1)
        val safeFrameH = frameHeight.coerceAtLeast(1)
        val safeDispW = displayWidth.coerceAtLeast(1)
        val safeDispH = displayHeight.coerceAtLeast(1)

        val scaleX = safeDispW.toDouble() / safeFrameW.toDouble()
        val scaleY = safeDispH.toDouble() / safeFrameH.toDouble()

        val left = (raw.left * scaleX).roundToInt().coerceIn(0, safeDispW)
        val top = (raw.top * scaleY).roundToInt().coerceIn(0, safeDispH)
        val right = (raw.right * scaleX).roundToInt().coerceIn(left, safeDispW)
        val bottom = (raw.bottom * scaleY).roundToInt().coerceIn(top, safeDispH)
        return UiBounds(left = left, top = top, right = right, bottom = bottom)
    }

    fun normalizeBounds(
        mapped: UiBounds,
        displayWidth: Int,
        displayHeight: Int,
    ): OcrNormalizedBounds {
        val safeDispW = displayWidth.coerceAtLeast(1).toDouble()
        val safeDispH = displayHeight.coerceAtLeast(1).toDouble()
        return OcrNormalizedBounds(
            left = round4((mapped.left / safeDispW).coerceIn(0.0, 1.0)),
            top = round4((mapped.top / safeDispH).coerceIn(0.0, 1.0)),
            right = round4((mapped.right / safeDispW).coerceIn(0.0, 1.0)),
            bottom = round4((mapped.bottom / safeDispH).coerceIn(0.0, 1.0)),
        )
    }

    fun processRawBlocks(
        engineName: String,
        rawBlocks: List<OcrRawBlock>,
        frameWidth: Int,
        frameHeight: Int,
        displayWidth: Int,
        displayHeight: Int,
    ): ProcessedOcrResult {
        val outBlocks = ArrayList<OcrTextBlock>(rawBlocks.size)
        val outRawTexts = ArrayList<String>(rawBlocks.size)
        var totalRedacted = 0

        for (raw in rawBlocks) {
            val trimmed = raw.text.trim()
            if (trimmed.isEmpty()) continue
            if (raw.bounds.left >= raw.bounds.right || raw.bounds.top >= raw.bounds.bottom) continue

            val mapped = mapBounds(
                raw = raw.bounds,
                frameWidth = frameWidth,
                frameHeight = frameHeight,
                displayWidth = displayWidth,
                displayHeight = displayHeight,
            )
            if (mapped.left >= mapped.right || mapped.top >= mapped.bottom) continue

            val normalized = normalizeBounds(
                mapped = mapped,
                displayWidth = displayWidth,
                displayHeight = displayHeight,
            )
            val redaction = SensitiveDataRedactor.redactText(trimmed)
            totalRedacted += redaction.redactedCount

            outRawTexts.add(trimmed)
            outBlocks.add(
                OcrTextBlock(
                    text = redaction.text.orEmpty(),
                    bounds = mapped,
                    normalizedBounds = normalized,
                    source = OcrTextBlock.SOURCE_OCR,
                    redacted = redaction.redactedCount > 0,
                    confidence = raw.confidence?.let { (it * 1000f).roundToInt() / 1000f },
                ),
            )
        }

        return ProcessedOcrResult(
            engineName = engineName,
            blocks = outBlocks,
            rawTexts = outRawTexts,
            redactedCount = totalRedacted,
        )
    }

    private fun round4(value: Double): Double = (value * 10_000.0).roundToInt() / 10_000.0
}

sealed class OcrTriggerDecision {
    data class NotTriggered(val meaningfulNodeCount: Int) : OcrTriggerDecision()
    data class Triggered(
        val reason: String,
        val meaningfulNodeCount: Int,
    ) : OcrTriggerDecision()
}

/**
 * 借鉴 Agent-VScreen 端侧 OCR 融合思路的稀疏界面树兜底策略：
 * 当无障碍树中有效节点（具备合法 bounds 且含文本/描述或可点击/可编辑）数量低于阈值，
 * 或调用方显式传入 force_ocr=true 时触发端侧 OCR。
 */
object OcrFallbackPolicy {
    const val DEFAULT_SPARSE_NODE_THRESHOLD = 3
    const val REASON_SPARSE_TREE = "sparse_tree"
    const val REASON_FORCE_OCR = "force_ocr"

    fun countMeaningfulNodes(nodes: List<UiNodeSnapshot>): Int {
        var count = 0
        for (node in nodes) {
            val b = node.bounds
            if (b.left >= b.right || b.top >= b.bottom) continue
            val hasMeaning = !node.text.isNullOrBlank() ||
                !node.contentDescription.isNullOrBlank() ||
                node.clickable ||
                node.editable
            if (hasMeaning) {
                count++
            }
        }
        return count
    }

    fun evaluateTrigger(
        nodes: List<UiNodeSnapshot>,
        forceOcr: Boolean = false,
        sparseThreshold: Int = DEFAULT_SPARSE_NODE_THRESHOLD,
    ): OcrTriggerDecision {
        val meaningful = countMeaningfulNodes(nodes)
        if (forceOcr) {
            return OcrTriggerDecision.Triggered(
                reason = REASON_FORCE_OCR,
                meaningfulNodeCount = meaningful,
            )
        }
        val safeThreshold = sparseThreshold.coerceAtLeast(1)
        if (meaningful < safeThreshold) {
            return OcrTriggerDecision.Triggered(
                reason = REASON_SPARSE_TREE,
                meaningfulNodeCount = meaningful,
            )
        }
        return OcrTriggerDecision.NotTriggered(meaningfulNodeCount = meaningful)
    }
}

sealed class OcrMatchResult {
    data object NoMatch : OcrMatchResult()

    data class SingleMatch(
        val block: OcrTextBlock,
        val blockIndex: Int,
        val matchType: String,
    ) : OcrMatchResult()

    data class AmbiguousMatches(
        val candidates: List<OcrTextBlock>,
        val matchType: String,
    ) : OcrMatchResult()
}

/**
 * OCR 文字匹配器（精确优先、包含兜底、多匹配返回候选绝不盲点）。
 */
object OcrTextMatcher {
    const val MATCH_EXACT = "exact"
    const val MATCH_CONTAINS = "contains"

    fun match(
        blocks: List<OcrTextBlock>,
        query: String,
    ): OcrMatchResult {
        val normalizedQuery = query.trim()
        if (normalizedQuery.isEmpty() || blocks.isEmpty()) {
            return OcrMatchResult.NoMatch
        }

        val validIndexed = blocks.withIndex().filter { (_, b) ->
            b.bounds.left < b.bounds.right && b.bounds.top < b.bounds.bottom && b.text.isNotBlank()
        }
        if (validIndexed.isEmpty()) {
            return OcrMatchResult.NoMatch
        }

        val exactMatches = validIndexed.filter { (_, b) ->
            b.text.trim().equals(normalizedQuery, ignoreCase = true)
        }
        if (exactMatches.size == 1) {
            val hit = exactMatches.first()
            return OcrMatchResult.SingleMatch(
                block = hit.value,
                blockIndex = hit.index,
                matchType = MATCH_EXACT,
            )
        }
        if (exactMatches.size > 1) {
            return OcrMatchResult.AmbiguousMatches(
                candidates = exactMatches.map { it.value },
                matchType = MATCH_EXACT,
            )
        }

        val containsMatches = validIndexed.filter { (_, b) ->
            b.text.contains(normalizedQuery, ignoreCase = true)
        }
        if (containsMatches.size == 1) {
            val hit = containsMatches.first()
            return OcrMatchResult.SingleMatch(
                block = hit.value,
                blockIndex = hit.index,
                matchType = MATCH_CONTAINS,
            )
        }
        if (containsMatches.size > 1) {
            return OcrMatchResult.AmbiguousMatches(
                candidates = containsMatches.map { it.value },
                matchType = MATCH_CONTAINS,
            )
        }

        return OcrMatchResult.NoMatch
    }
}
