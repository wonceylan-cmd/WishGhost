package io.github.wonceylan.wishghost.ocr

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.UiBounds
import com.google.android.gms.tasks.Tasks
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.TextRecognizer
import com.google.mlkit.vision.text.chinese.ChineseTextRecognizerOptions
import java.util.concurrent.TimeUnit

/**
 * 基于 ML Kit Text Recognition 端侧中文模型（com.google.mlkit:text-recognition-chinese）的离线 OCR 引擎。
 *
 * 安全红线：
 * - 100% 端侧本地推理，绝不调用云端 OCR，绝不上传或落盘任何图片；
 * - 识别结束后在 finally 中立即回收临时解码的 Bitmap，不留图像缓存。
 */
class MlKitChineseOcrEngine(
    private val timeoutMs: Long = DEFAULT_RECOGNIZE_TIMEOUT_MS,
) : OnDeviceOcrEngine {

    override val engineName: String = ENGINE_NAME

    override val isAvailable: Boolean = true

    @Volatile
    private var cachedRecognizer: TextRecognizer? = null

    private fun getOrCreateRecognizer(): TextRecognizer {
        return cachedRecognizer ?: synchronized(this) {
            cachedRecognizer ?: TextRecognition.getClient(
                ChineseTextRecognizerOptions.Builder().build(),
            ).also { cachedRecognizer = it }
        }
    }

    override fun recognize(frame: OcrImageFrame): OcrRecognitionResult {
        var decodedBitmap: Bitmap? = null
        val targetBitmap: Bitmap? = when {
            frame.androidBitmap is Bitmap -> frame.androidBitmap
            frame.jpegBytes != null && frame.jpegBytes.isNotEmpty() -> {
                decodedBitmap = BitmapFactory.decodeByteArray(frame.jpegBytes, 0, frame.jpegBytes.size)
                decodedBitmap
            }
            else -> null
        }

        if (targetBitmap == null) {
            return OcrRecognitionResult.Failure(
                code = ErrorCodes.ERR_OCR_UNAVAILABLE,
                message = "端侧 OCR 无法解码截图帧",
            )
        }

        return try {
            val inputImage = InputImage.fromBitmap(targetBitmap, 0)
            val recognizer = getOrCreateRecognizer()
            val visionText = Tasks.await(
                recognizer.process(inputImage),
                timeoutMs.coerceIn(1_000L, MAX_RECOGNIZE_TIMEOUT_MS),
                TimeUnit.MILLISECONDS,
            )

            val rawBlocks = ArrayList<OcrRawBlock>()
            for (block in visionText.textBlocks) {
                val lines = block.lines
                if (lines.isNotEmpty()) {
                    for (line in lines) {
                        val rect = line.boundingBox ?: continue
                        val text = line.text.trim()
                        if (text.isEmpty()) continue
                        rawBlocks.add(
                            OcrRawBlock(
                                text = text,
                                bounds = UiBounds(
                                    left = rect.left,
                                    top = rect.top,
                                    right = rect.right,
                                    bottom = rect.bottom,
                                ),
                                confidence = line.confidence,
                            ),
                        )
                    }
                } else {
                    val rect = block.boundingBox ?: continue
                    val text = block.text.trim()
                    if (text.isEmpty()) continue
                    rawBlocks.add(
                        OcrRawBlock(
                            text = text,
                            bounds = UiBounds(
                                left = rect.left,
                                top = rect.top,
                                right = rect.right,
                                bottom = rect.bottom,
                            ),
                        ),
                    )
                }
            }

            OcrRecognitionResult.Success(
                engineName = engineName,
                rawBlocks = rawBlocks,
            )
        } catch (e: Exception) {
            OcrRecognitionResult.Failure(
                code = ErrorCodes.ERR_OCR_UNAVAILABLE,
                message = "端侧 ML Kit OCR 识别失败：${e.javaClass.simpleName}",
            )
        } finally {
            if (decodedBitmap != null && !decodedBitmap.isRecycled) {
                runCatching { decodedBitmap.recycle() }
            }
        }
    }

    fun close() {
        synchronized(this) {
            runCatching { cachedRecognizer?.close() }
            cachedRecognizer = null
        }
    }

    companion object {
        const val ENGINE_NAME = "mlkit-chinese-ondevice"
        const val DEFAULT_RECOGNIZE_TIMEOUT_MS = 8_000L
        const val MAX_RECOGNIZE_TIMEOUT_MS = 30_000L
    }
}
