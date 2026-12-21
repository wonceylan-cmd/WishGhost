package io.github.wonceylan.wishghost.ocr

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * 黑帧 / 疑似安全窗口（FLAG_SECURE）低成本稀疏采样判定结果。
 */
data class BlackFrameAnalysis(
    val isBlackFrame: Boolean,
    val sampleCount: Int,
    val meanLuminance: Double,
    val luminanceVariance: Double,
    val reason: String,
    val degraded: Boolean = false,
)

/**
 * 低成本黑帧 / FLAG_SECURE 判定器：
 * - 仅用于截图回包（display.capture）与 OCR 兜底/取帧路径，绝不进入读树热路径；
 * - 使用均匀稀疏网格采样（最多 24x24 = 576 点），Welford 在线算法零数组分配计算 Rec.601 亮度均值与方差；
 * - JPEG 输入先用 inJustDecodeBounds + inSampleSize（长边目标 <= 256px）降采样解码，避免全图解码开销；
 * - 正常暗色界面（低亮度但有文字/图标产生方差，或深色主题背景 #121212 均值 >= 18）不会误判；
 * - 空帧、异常像素、硬件位图或解码失败一律安全降级（degraded = true, isBlackFrame = false），绝不误报。
 */
object BlackFrameDetector {

    /** 单轴最大采样数（实际网格 <= 24x24 = 576 点）。 */
    const val MAX_GRID_AXIS = 24

    /** 最大采样点数上限。 */
    const val MAX_SAMPLE_COUNT = MAX_GRID_AXIS * MAX_GRID_AXIS

    /** 最小有效采样点数；低于该值视为异常/过小输入并降级不误报。 */
    const val MIN_SAMPLE_COUNT = 16

    /** JPEG 预检解码的目标长边上限（px），控制瞬时内存与耗时。 */
    const val DECODE_MAX_DIMENSION = 256

    /**
     * 黑帧均值阈值（0..255）：
     * - FLAG_SECURE 纯黑帧均值 ~0，含压缩/抖动噪声的近黑帧一般 <= 5..8；
     * - Android 深色主题标准背景 #121212 亮度约 18.0，显著高于本阈值。
     */
    const val MAX_BLACK_MEAN_LUMINANCE = 10.0

    /**
     * 黑帧方差阈值（stddev <= sqrt(12) ≈ 3.46）：
     * - 纯黑/近黑平坦帧方差接近 0..4；
     * - 即使 OLED #000000 背景上仅有 ~1% 灰白文字（Y=180），方差也高达 ~320，远高于本阈值。
     */
    const val MAX_BLACK_VARIANCE = 12.0

    const val REASON_SUSPECTED_SECURE_WINDOW = "suspected_secure_window"
    const val REASON_NORMAL_FRAME = "normal_frame"
    const val REASON_EMPTY_INPUT = "empty_input"
    const val REASON_INVALID_INPUT = "invalid_input"
    const val REASON_INSUFFICIENT_SAMPLES = "insufficient_samples"
    const val REASON_BITMAP_UNAVAILABLE = "bitmap_unavailable"
    const val REASON_DECODE_UNAVAILABLE = "decode_unavailable"

    const val MESSAGE_SUSPECTED_SECURE_WINDOW = "疑似安全窗口（FLAG_SECURE）：检测到黑帧"

    fun computeLuminance(r: Int, g: Int, b: Int): Double {
        return 0.299 * r + 0.587 * g + 0.114 * b
    }

    fun computeLuminanceFromArgb(argb: Int): Double {
        val r = (argb ushr 16) and 0xFF
        val g = (argb ushr 8) and 0xFF
        val b = argb and 0xFF
        return computeLuminance(r, g, b)
    }

    fun computeInSampleSize(
        width: Int,
        height: Int,
        maxDimension: Int = DECODE_MAX_DIMENSION,
        minAxisAfterScale: Int = MAX_GRID_AXIS,
    ): Int {
        if (width <= 0 || height <= 0 || maxDimension <= 0) return 1
        val safeMinAxis = minAxisAfterScale.coerceAtLeast(1)
        var sampleSize = 1
        while (
            (width / (sampleSize * 2) >= safeMinAxis && height / (sampleSize * 2) >= safeMinAxis) &&
            (width / sampleSize > maxDimension || height / sampleSize > maxDimension)
        ) {
            sampleSize *= 2
        }
        return sampleSize
    }

    fun degraded(reason: String, sampleCount: Int = 0): BlackFrameAnalysis {
        return BlackFrameAnalysis(
            isBlackFrame = false,
            sampleCount = sampleCount,
            meanLuminance = 0.0,
            luminanceVariance = 0.0,
            reason = reason,
            degraded = true,
        )
    }

    /**
     * 纯函数：根据已汇总的采样统计判定是否为黑帧。
     */
    fun evaluateLuminanceStats(
        sampleCount: Int,
        meanLuminance: Double,
        luminanceVariance: Double,
        maxMeanLuminance: Double = MAX_BLACK_MEAN_LUMINANCE,
        maxVariance: Double = MAX_BLACK_VARIANCE,
        minSampleCount: Int = MIN_SAMPLE_COUNT,
    ): BlackFrameAnalysis {
        if (sampleCount <= 0) {
            return degraded(REASON_EMPTY_INPUT, sampleCount = 0)
        }
        if (sampleCount < minSampleCount.coerceAtLeast(1)) {
            return degraded(REASON_INSUFFICIENT_SAMPLES, sampleCount = sampleCount)
        }
        if (!meanLuminance.isFinite() || !luminanceVariance.isFinite() || meanLuminance < 0.0) {
            return degraded(REASON_INVALID_INPUT, sampleCount = sampleCount)
        }
        val safeVariance = if (luminanceVariance < 0.0) 0.0 else luminanceVariance
        val isBlack = meanLuminance <= maxMeanLuminance && safeVariance <= maxVariance
        return BlackFrameAnalysis(
            isBlackFrame = isBlack,
            sampleCount = sampleCount,
            meanLuminance = meanLuminance,
            luminanceVariance = safeVariance,
            reason = if (isBlack) REASON_SUSPECTED_SECURE_WINDOW else REASON_NORMAL_FRAME,
            degraded = false,
        )
    }

    /**
     * 纯函数：对一维亮度样本数组（0..255）做 Welford 在线均值与总体方差计算并判定。
     */
    fun evaluateLuminanceSamples(
        samples: DoubleArray?,
        maxMeanLuminance: Double = MAX_BLACK_MEAN_LUMINANCE,
        maxVariance: Double = MAX_BLACK_VARIANCE,
        minSampleCount: Int = MIN_SAMPLE_COUNT,
    ): BlackFrameAnalysis {
        if (samples == null || samples.isEmpty()) {
            return degraded(REASON_EMPTY_INPUT)
        }
        var count = 0
        var mean = 0.0
        var m2 = 0.0
        for (value in samples) {
            if (!value.isFinite() || value < 0.0 || value > 255.0) {
                return degraded(REASON_INVALID_INPUT, sampleCount = count)
            }
            count++
            val delta = value - mean
            mean += delta / count
            val delta2 = value - mean
            m2 += delta * delta2
        }
        val variance = if (count > 0) m2 / count else 0.0
        return evaluateLuminanceStats(
            sampleCount = count,
            meanLuminance = mean,
            luminanceVariance = variance,
            maxMeanLuminance = maxMeanLuminance,
            maxVariance = maxVariance,
            minSampleCount = minSampleCount,
        )
    }

    /**
     * 纯函数：对 ARGB 像素数组做均匀稀疏网格采样（最多 maxAxis x maxAxis 点）并判定。
     */
    fun evaluateArgbGrid(
        width: Int,
        height: Int,
        pixels: IntArray?,
        maxAxis: Int = MAX_GRID_AXIS,
        maxMeanLuminance: Double = MAX_BLACK_MEAN_LUMINANCE,
        maxVariance: Double = MAX_BLACK_VARIANCE,
        minSampleCount: Int = MIN_SAMPLE_COUNT,
    ): BlackFrameAnalysis {
        if (pixels == null || pixels.isEmpty() || width <= 0 || height <= 0) {
            return degraded(REASON_EMPTY_INPUT)
        }
        val required = width.toLong() * height.toLong()
        if (required <= 0L || pixels.size.toLong() < required) {
            return degraded(REASON_INVALID_INPUT)
        }
        val safeAxis = maxAxis.coerceIn(1, MAX_GRID_AXIS)
        val cols = min(width, safeAxis)
        val rows = min(height, safeAxis)
        var count = 0
        var mean = 0.0
        var m2 = 0.0
        for (row in 0 until rows) {
            val y = (((row + 0.5) * height) / rows).toInt().coerceIn(0, height - 1)
            val rowOffset = y * width
            for (col in 0 until cols) {
                val x = (((col + 0.5) * width) / cols).toInt().coerceIn(0, width - 1)
                val lum = computeLuminanceFromArgb(pixels[rowOffset + x])
                count++
                val delta = lum - mean
                mean += delta / count
                val delta2 = lum - mean
                m2 += delta * delta2
            }
        }
        val variance = if (count > 0) m2 / count else 0.0
        return evaluateLuminanceStats(
            sampleCount = count,
            meanLuminance = mean,
            luminanceVariance = variance,
            maxMeanLuminance = maxMeanLuminance,
            maxVariance = maxVariance,
            minSampleCount = minSampleCount,
        )
    }

    /**
     * 对软件 Bitmap 执行稀疏网格采样判定；硬件位图、已回收或异常输入一律降级不误报。
     */
    fun analyzeBitmap(
        bitmap: Bitmap?,
        maxAxis: Int = MAX_GRID_AXIS,
    ): BlackFrameAnalysis {
        if (bitmap == null) {
            return degraded(REASON_EMPTY_INPUT)
        }
        return try {
            if (bitmap.isRecycled) {
                return degraded(REASON_BITMAP_UNAVAILABLE)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && bitmap.config == Bitmap.Config.HARDWARE) {
                return degraded(REASON_BITMAP_UNAVAILABLE)
            }
            val width = bitmap.width
            val height = bitmap.height
            if (width <= 0 || height <= 0) {
                return degraded(REASON_EMPTY_INPUT)
            }
            val safeAxis = maxAxis.coerceIn(1, MAX_GRID_AXIS)
            val cols = min(width, safeAxis)
            val rows = min(height, safeAxis)
            var count = 0
            var mean = 0.0
            var m2 = 0.0
            for (row in 0 until rows) {
                val y = (((row + 0.5) * height) / rows).toInt().coerceIn(0, height - 1)
                for (col in 0 until cols) {
                    val x = (((col + 0.5) * width) / cols).toInt().coerceIn(0, width - 1)
                    val lum = computeLuminanceFromArgb(bitmap.getPixel(x, y))
                    count++
                    val delta = lum - mean
                    mean += delta / count
                    val delta2 = lum - mean
                    m2 += delta * delta2
                }
            }
            val variance = if (count > 0) m2 / count else 0.0
            evaluateLuminanceStats(
                sampleCount = count,
                meanLuminance = mean,
                luminanceVariance = variance,
            )
        } catch (_: Throwable) {
            degraded(REASON_BITMAP_UNAVAILABLE)
        }
    }

    /**
     * 对 JPEG 字节流做低分辨率降采样解码（inSampleSize）后再稀疏网格采样判定。
     * 在 JVM 单元测试或解码失败环境下安全降级为 degraded=true, isBlackFrame=false。
     */
    fun analyzeJpegBytes(
        jpegBytes: ByteArray?,
        maxAxis: Int = MAX_GRID_AXIS,
        maxDecodeDimension: Int = DECODE_MAX_DIMENSION,
    ): BlackFrameAnalysis {
        if (jpegBytes == null || jpegBytes.isEmpty()) {
            return degraded(REASON_EMPTY_INPUT)
        }
        var decoded: Bitmap? = null
        return try {
            val boundsOpts = BitmapFactory.Options().apply {
                inJustDecodeBounds = true
            }
            BitmapFactory.decodeByteArray(jpegBytes, 0, jpegBytes.size, boundsOpts)
            val outW = boundsOpts.outWidth
            val outH = boundsOpts.outHeight
            if (outW <= 0 || outH <= 0) {
                return degraded(REASON_DECODE_UNAVAILABLE)
            }
            val decodeOpts = BitmapFactory.Options().apply {
                inSampleSize = computeInSampleSize(outW, outH, maxDimension = maxDecodeDimension)
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            decoded = BitmapFactory.decodeByteArray(jpegBytes, 0, jpegBytes.size, decodeOpts)
                ?: return degraded(REASON_DECODE_UNAVAILABLE)
            analyzeBitmap(decoded, maxAxis = maxAxis)
        } catch (_: Throwable) {
            degraded(REASON_DECODE_UNAVAILABLE)
        } finally {
            if (decoded != null && !decoded.isRecycled) {
                runCatching { decoded.recycle() }
            }
        }
    }

    /**
     * 对 OCR 帧执行黑帧判定；若上游采集已附带分析结果则直接复用，避免重复采样。
     */
    fun analyzeFrame(frame: OcrImageFrame?): BlackFrameAnalysis {
        if (frame == null) {
            return degraded(REASON_EMPTY_INPUT)
        }
        frame.blackFrameAnalysis?.let { return it }
        return when {
            frame.androidBitmap != null -> {
                val bmp = runCatching { frame.androidBitmap as? Bitmap }.getOrNull()
                if (bmp != null) analyzeBitmap(bmp) else degraded(REASON_BITMAP_UNAVAILABLE)
            }
            frame.jpegBytes != null && frame.jpegBytes.isNotEmpty() -> analyzeJpegBytes(frame.jpegBytes)
            else -> degraded(REASON_EMPTY_INPUT)
        }
    }

    fun round2(value: Double): Double {
        if (!value.isFinite()) return 0.0
        return (value * 100.0).roundToInt() / 100.0
    }
}
