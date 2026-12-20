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
    private val idleTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS,
    private val maxInputWidthPx: Int = OcrCoordinateMapper.DEFAULT_MAX_INPUT_WIDTH_PX,
    nowMsProvider: () -> Long = { System.currentTimeMillis() },
    recognizerFactory: () -> TextRecognizer = {
        TextRecognition.getClient(
            ChineseTextRecognizerOptions.Builder().build(),
        )
    },
) : OnDeviceOcrEngine {

    override val engineName: String = ENGINE_NAME

    override val isAvailable: Boolean = true

    private val recognizerLease = IdleResourceLease(
        idleTimeoutMs = idleTimeoutMs,
        factory = recognizerFactory,
        closer = { recognizer -> runCatching { recognizer.close() } },
        nowMsProvider = nowMsProvider,
    )

    override fun recognize(frame: OcrImageFrame): OcrRecognitionResult {
        var decodedBitmap: Bitmap? = null
        var scaledBitmap: Bitmap? = null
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

        var acquired = false
        return try {
            val origW = targetBitmap.width.coerceAtLeast(1)
            val origH = targetBitmap.height.coerceAtLeast(1)
            val (scaledW, scaledH) = OcrCoordinateMapper.computeScaledDimensions(
                srcWidth = origW,
                srcHeight = origH,
                maxWidth = maxInputWidthPx,
            )
            val recognitionBitmap = if (scaledW < origW) {
                val created = runCatching {
                    Bitmap.createScaledBitmap(targetBitmap, scaledW, scaledH, true)
                }.getOrNull()
                if (created != null && created !== targetBitmap) {
                    scaledBitmap = created
                    created
                } else {
                    targetBitmap
                }
            } else {
                targetBitmap
            }
            val recW = recognitionBitmap.width.coerceAtLeast(1)
            val recH = recognitionBitmap.height.coerceAtLeast(1)

            val inputImage = InputImage.fromBitmap(recognitionBitmap, 0)
            val recognizer = recognizerLease.acquire()
            acquired = true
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
                        val rawBounds = UiBounds(
                            left = rect.left,
                            top = rect.top,
                            right = rect.right,
                            bottom = rect.bottom,
                        )
                        val mappedBack = if (recW != origW || recH != origH) {
                            OcrCoordinateMapper.mapBounds(
                                raw = rawBounds,
                                frameWidth = recW,
                                frameHeight = recH,
                                displayWidth = origW,
                                displayHeight = origH,
                            )
                        } else {
                            rawBounds
                        }
                        rawBlocks.add(
                            OcrRawBlock(
                                text = text,
                                bounds = mappedBack,
                                confidence = line.confidence,
                            ),
                        )
                    }
                } else {
                    val rect = block.boundingBox ?: continue
                    val text = block.text.trim()
                    if (text.isEmpty()) continue
                    val rawBounds = UiBounds(
                        left = rect.left,
                        top = rect.top,
                        right = rect.right,
                        bottom = rect.bottom,
                    )
                    val mappedBack = if (recW != origW || recH != origH) {
                        OcrCoordinateMapper.mapBounds(
                            raw = rawBounds,
                            frameWidth = recW,
                            frameHeight = recH,
                            displayWidth = origW,
                            displayHeight = origH,
                        )
                    } else {
                        rawBounds
                    }
                    rawBlocks.add(
                        OcrRawBlock(
                            text = text,
                            bounds = mappedBack,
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
            if (acquired) {
                recognizerLease.release()
            }
            if (scaledBitmap != null && !scaledBitmap.isRecycled) {
                runCatching { scaledBitmap.recycle() }
            }
            if (decodedBitmap != null && !decodedBitmap.isRecycled) {
                runCatching { decodedBitmap.recycle() }
            }
        }
    }

    fun close() {
        recognizerLease.close(shutdownScheduler = true)
    }

    companion object {
        const val ENGINE_NAME = "mlkit-chinese-ondevice"
        const val DEFAULT_RECOGNIZE_TIMEOUT_MS = 8_000L
        const val MAX_RECOGNIZE_TIMEOUT_MS = 30_000L
        const val DEFAULT_IDLE_TIMEOUT_MS = IdleResourceLease.DEFAULT_IDLE_TIMEOUT_MS
    }
}
