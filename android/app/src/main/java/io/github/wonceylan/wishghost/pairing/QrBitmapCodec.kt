package io.github.wonceylan.wishghost.pairing

import android.graphics.Bitmap
import android.graphics.Color
import android.media.Image
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/**
 * 基于 ZXing core（纯 Java，零 native .so、无 Google Play Services 依赖）的二维码编解码器：
 * - 编码：将 WG1P 等 Base45 Alphanumeric 文本渲染为逐像素对齐的锐利黑白 Bitmap；
 * - 解码：支持 Camera2 YUV_420_888 实时帧（仅读取 Y 亮度平面）与相册 Bitmap 静态图片解码。
 */
object QrBitmapCodec {

    private val decodeHints: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    /**
     * 将二维码文本渲染为锐利整数倍缩放的黑白 Bitmap（默认 ECC M，安静区 marginModules）。
     */
    fun encodeToBitmap(
        content: String,
        targetSizePx: Int = 720,
        marginModules: Int = 2,
    ): Bitmap {
        require(content.isNotEmpty()) { "二维码内容不能为空" }
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to marginModules.coerceAtLeast(1),
            EncodeHintType.CHARACTER_SET to "UTF-8",
        )
        // 传入 0x0 获取原始精确模块矩阵，再按整数倍放大避免半像素模糊
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0, hints)
        val matrixW = matrix.width
        val matrixH = matrix.height
        val scale = (targetSizePx / maxOf(matrixW, matrixH)).coerceAtLeast(1)
        val outW = matrixW * scale
        val outH = matrixH * scale
        val pixels = IntArray(outW * outH)

        for (my in 0 until matrixH) {
            val yBase = my * scale
            for (mx in 0 until matrixW) {
                val color = if (matrix.get(mx, my)) Color.BLACK else Color.WHITE
                val xBase = mx * scale
                for (dy in 0 until scale) {
                    val rowOffset = (yBase + dy) * outW + xBase
                    for (dx in 0 until scale) {
                        pixels[rowOffset + dx] = color
                    }
                }
            }
        }
        return Bitmap.createBitmap(outW, outH, Bitmap.Config.ARGB_8888).apply {
            setPixels(pixels, 0, outW, 0, 0, outW, outH)
        }
    }

    /**
     * 从 Camera2 YUV_420_888 Image 中提取紧密排列的 Y 亮度平面（正确处理 rowStride 与 pixelStride）。
     */
    fun extractLumaPlane(image: Image): ByteArray? {
        val planes = image.planes
        if (planes.isEmpty()) return null
        val yPlane = planes[0]
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0) return null

        val buffer = yPlane.buffer
        val rowStride = yPlane.rowStride
        val pixelStride = yPlane.pixelStride
        val out = ByteArray(width * height)

        if (pixelStride == 1 && rowStride == width) {
            buffer.rewind()
            buffer.get(out, 0, out.size)
            return out
        }

        val rowBytes = ByteArray(rowStride)
        buffer.rewind()
        for (row in 0 until height) {
            val remaining = buffer.remaining()
            if (remaining <= 0) break
            val toRead = minOf(rowStride, remaining)
            buffer.get(rowBytes, 0, toRead)
            val dstOffset = row * width
            if (pixelStride == 1) {
                val copyLen = minOf(width, toRead)
                System.arraycopy(rowBytes, 0, out, dstOffset, copyLen)
            } else {
                var srcIdx = 0
                for (col in 0 until width) {
                    if (srcIdx >= toRead) break
                    out[dstOffset + col] = rowBytes[srcIdx]
                    srcIdx += pixelStride
                }
            }
        }
        return out
    }

    /**
     * 从相机 Y 亮度平面解码 QR 码（优先中心取景区域，失败回退整帧与全局直方图二值化以兼容屏幕反光）。
     */
    fun decodeFromLuma(luma: ByteArray, width: Int, height: Int): String? {
        if (width < 32 || height < 32 || luma.size < width * height) return null
        val minDim = minOf(width, height)
        val cropSize = (minDim * 0.78f).toInt().coerceAtLeast(minOf(240, minDim))
        val cropLeft = ((width - cropSize) / 2).coerceAtLeast(0)
        val cropTop = ((height - cropSize) / 2).coerceAtLeast(0)

        val centerSource = PlanarYUVLuminanceSource(
            luma,
            width,
            height,
            cropLeft,
            cropTop,
            cropSize,
            cropSize,
            false,
        )
        decodeWithSource(centerSource, tryInvert = false)?.let { return it }

        val fullSource = PlanarYUVLuminanceSource(
            luma,
            width,
            height,
            0,
            0,
            width,
            height,
            false,
        )
        return decodeWithSource(fullSource, tryInvert = false)
    }

    /**
     * 从相册或截图 Bitmap 解码 QR 码（自动限制最大尺寸防止 OOM，兼容深色模式反色图）。
     */
    fun decodeFromBitmap(bitmap: Bitmap): String? {
        val maxEdge = maxOf(bitmap.width, bitmap.height)
        val scaled = if (maxEdge > 1600) {
            val ratio = 1600f / maxEdge.toFloat()
            val w = (bitmap.width * ratio).toInt().coerceAtLeast(64)
            val h = (bitmap.height * ratio).toInt().coerceAtLeast(64)
            Bitmap.createScaledBitmap(bitmap, w, h, true)
        } else {
            bitmap
        }
        try {
            val w = scaled.width
            val h = scaled.height
            val pixels = IntArray(w * h)
            scaled.getPixels(pixels, 0, w, 0, 0, w, h)
            val source = RGBLuminanceSource(w, h, pixels)
            return decodeWithSource(source, tryInvert = true)
        } finally {
            if (scaled !== bitmap && !scaled.isRecycled) {
                scaled.recycle()
            }
        }
    }

    private fun decodeWithSource(source: LuminanceSource, tryInvert: Boolean): String? {
        val reader = QRCodeReader()
        try {
            runCatching {
                reader.decode(BinaryBitmap(HybridBinarizer(source)), decodeHints).text
            }.getOrNull()?.takeIf { it.isNotBlank() }?.let { return it }
            reader.reset()

            runCatching {
                reader.decode(BinaryBitmap(GlobalHistogramBinarizer(source)), decodeHints).text
            }.getOrNull()?.takeIf { it.isNotBlank() }?.let { return it }
            reader.reset()

            if (tryInvert && source.isRotateSupported || tryInvert) {
                val inverted = source.invert()
                runCatching {
                    reader.decode(BinaryBitmap(HybridBinarizer(inverted)), decodeHints).text
                }.getOrNull()?.takeIf { it.isNotBlank() }?.let { return it }
            }
            return null
        } catch (_: NotFoundException) {
            return null
        } finally {
            reader.reset()
        }
    }
}
