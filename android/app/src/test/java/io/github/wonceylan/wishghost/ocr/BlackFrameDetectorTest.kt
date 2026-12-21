package io.github.wonceylan.wishghost.ocr

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreePayload
import io.github.wonceylan.wishghost.service.UiTreePruner
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BlackFrameDetectorTest {

    private fun argb(r: Int, g: Int, b: Int, a: Int = 0xFF): Int {
        return (a shl 24) or ((r and 0xFF) shl 16) or ((g and 0xFF) shl 8) or (b and 0xFF)
    }

    private fun makeNode(index: Int, text: String? = "按钮$index"): UiNodeSnapshot {
        return UiNodeSnapshot(
            index = index,
            parentIndex = if (index == 0) -1 else 0,
            ref = "n$index",
            className = "android.widget.TextView",
            text = text,
            contentDescription = null,
            viewId = null,
            bounds = UiBounds(10, index * 60 + 10, 200, index * 60 + 50),
            clickable = true,
            editable = false,
            password = false,
            redacted = false,
        )
    }

    private class CountingOcrEngine(
        private val result: OcrRecognitionResult = OcrRecognitionResult.Success(
            engineName = "counting-mock",
            rawBlocks = listOf(OcrRawBlock("确认", UiBounds(100, 100, 300, 200))),
        ),
    ) : OnDeviceOcrEngine {
        override val engineName: String = "counting-mock"
        override val isAvailable: Boolean = true
        var recognizeCalls: Int = 0

        override fun recognize(frame: OcrImageFrame): OcrRecognitionResult {
            recognizeCalls++
            return result
        }
    }

    @Test
    fun `pure black frame is detected as black frame`() {
        val w = 108
        val h = 192
        val pixels = IntArray(w * h) { argb(0, 0, 0) }
        val result = BlackFrameDetector.evaluateArgbGrid(w, h, pixels)

        assertTrue(result.isBlackFrame)
        assertFalse(result.degraded)
        assertEquals(BlackFrameDetector.REASON_SUSPECTED_SECURE_WINDOW, result.reason)
        assertEquals(BlackFrameDetector.MAX_SAMPLE_COUNT, result.sampleCount)
        assertEquals(0.0, result.meanLuminance, 1e-6)
        assertEquals(0.0, result.luminanceVariance, 1e-6)
    }

    @Test
    fun `near black low variance frame is detected as black frame`() {
        val w = 64
        val h = 64
        val pixels = IntArray(w * h) { idx ->
            val v = idx % 5 // 0..4 模拟 JPEG 压缩抖动
            argb(v, v, v)
        }
        val result = BlackFrameDetector.evaluateArgbGrid(w, h, pixels)

        assertTrue(result.isBlackFrame)
        assertFalse(result.degraded)
        assertEquals(BlackFrameDetector.REASON_SUSPECTED_SECURE_WINDOW, result.reason)
        assertTrue(result.meanLuminance <= BlackFrameDetector.MAX_BLACK_MEAN_LUMINANCE)
        assertTrue(result.luminanceVariance <= BlackFrameDetector.MAX_BLACK_VARIANCE)
    }

    @Test
    fun `dark ui with low mean and high variance is not misclassified as black frame`() {
        val w = 48
        val h = 48
        val pixels = IntArray(w * h) { argb(0, 0, 0) } // OLED 纯黑底
        // 写入 2px 高的浅灰文字带（命中稀疏网格采样），模拟 OLED 暗色模式文本界面
        for (y in 9..10) {
            for (x in 4 until 20) {
                pixels[y * w + x] = argb(180, 180, 180)
            }
        }
        val result = BlackFrameDetector.evaluateArgbGrid(w, h, pixels)

        assertFalse(result.isBlackFrame)
        assertFalse(result.degraded)
        assertEquals(BlackFrameDetector.REASON_NORMAL_FRAME, result.reason)
        assertTrue(result.meanLuminance < BlackFrameDetector.MAX_BLACK_MEAN_LUMINANCE)
        assertTrue(result.luminanceVariance > BlackFrameDetector.MAX_BLACK_VARIANCE)

        // 纯统计维度验证：极低均值（2.5）但高方差（~444）同样不判黑
        val lowMeanHighVar = DoubleArray(BlackFrameDetector.MAX_SAMPLE_COUNT) { idx ->
            if (idx < 8) 180.0 else 0.0
        }
        val statsRes = BlackFrameDetector.evaluateLuminanceSamples(lowMeanHighVar)
        assertFalse(statsRes.isBlackFrame)
        assertTrue(statsRes.meanLuminance < BlackFrameDetector.MAX_BLACK_MEAN_LUMINANCE)
        assertTrue(statsRes.luminanceVariance > BlackFrameDetector.MAX_BLACK_VARIANCE)
    }

    @Test
    fun `dark mode flat background 0x121212 is not misclassified`() {
        val samples = DoubleArray(BlackFrameDetector.MAX_SAMPLE_COUNT) { 18.0 }
        val result = BlackFrameDetector.evaluateLuminanceSamples(samples)

        assertFalse(result.isBlackFrame)
        assertFalse(result.degraded)
        assertEquals(BlackFrameDetector.REASON_NORMAL_FRAME, result.reason)
    }

    @Test
    fun `normal bright frame is not detected as black frame`() {
        val w = 64
        val h = 64
        val pixels = IntArray(w * h) { argb(235, 238, 242) }
        val result = BlackFrameDetector.evaluateArgbGrid(w, h, pixels)

        assertFalse(result.isBlackFrame)
        assertFalse(result.degraded)
        assertEquals(BlackFrameDetector.REASON_NORMAL_FRAME, result.reason)
        assertTrue(result.meanLuminance > 200.0)
    }

    @Test
    fun `empty and abnormal inputs degrade safely without false positive`() {
        val cases = listOf(
            BlackFrameDetector.evaluateLuminanceSamples(null),
            BlackFrameDetector.evaluateLuminanceSamples(doubleArrayOf()),
            BlackFrameDetector.evaluateLuminanceSamples(DoubleArray(BlackFrameDetector.MIN_SAMPLE_COUNT - 1) { 0.0 }),
            BlackFrameDetector.evaluateLuminanceSamples(DoubleArray(32) { Double.NaN }),
            BlackFrameDetector.evaluateLuminanceSamples(DoubleArray(32) { Double.POSITIVE_INFINITY }),
            BlackFrameDetector.evaluateLuminanceSamples(DoubleArray(32) { -1.0 }),
            BlackFrameDetector.evaluateLuminanceSamples(DoubleArray(32) { 300.0 }),
            BlackFrameDetector.evaluateArgbGrid(0, 100, IntArray(0)),
            BlackFrameDetector.evaluateArgbGrid(100, 100, IntArray(50)),
            BlackFrameDetector.evaluateArgbGrid(100, 100, null),
            BlackFrameDetector.evaluateLuminanceStats(sampleCount = 0, meanLuminance = 0.0, luminanceVariance = 0.0),
            BlackFrameDetector.evaluateLuminanceStats(sampleCount = 100, meanLuminance = Double.NaN, luminanceVariance = 0.0),
            BlackFrameDetector.analyzeBitmap(null),
            BlackFrameDetector.analyzeJpegBytes(null),
            BlackFrameDetector.analyzeJpegBytes(ByteArray(0)),
            BlackFrameDetector.analyzeJpegBytes(byteArrayOf(1, 2, 3, 4)),
            BlackFrameDetector.analyzeFrame(null),
            BlackFrameDetector.analyzeFrame(OcrImageFrame(1080, 1920, 1080, 1920)),
        )
        cases.forEach { res ->
            assertFalse("Abnormal input must not false-positive: $res", res.isBlackFrame)
            assertTrue("Abnormal input must mark degraded=true: $res", res.degraded)
        }
    }

    @Test
    fun `sampling count is strictly bounded for large frames and jpeg inSampleSize downscales`() {
        val w = 1080
        val h = 1920
        val pixels = IntArray(w * h) { argb(0, 0, 0) }
        val result = BlackFrameDetector.evaluateArgbGrid(w, h, pixels, maxAxis = 999)

        assertTrue(result.isBlackFrame)
        assertEquals(BlackFrameDetector.MAX_SAMPLE_COUNT, result.sampleCount)
        assertTrue(result.sampleCount <= 576)

        val sampleSize = BlackFrameDetector.computeInSampleSize(1080, 1920)
        assertEquals(8, sampleSize)
        assertTrue(1080 / sampleSize >= BlackFrameDetector.MAX_GRID_AXIS)
        assertTrue(1920 / sampleSize <= BlackFrameDetector.DECODE_MAX_DIMENSION)
    }

    @Test
    fun `analyzeFrame reuses precomputed blackFrameAnalysis without re-decoding`() {
        val precomputed = BlackFrameAnalysis(
            isBlackFrame = true,
            sampleCount = 576,
            meanLuminance = 0.0,
            luminanceVariance = 0.0,
            reason = BlackFrameDetector.REASON_SUSPECTED_SECURE_WINDOW,
        )
        val frame = OcrImageFrame(
            frameWidth = 1080,
            frameHeight = 1920,
            displayWidth = 1080,
            displayHeight = 1920,
            blackFrameAnalysis = precomputed,
        )
        assertEquals(precomputed, BlackFrameDetector.analyzeFrame(frame))
    }

    @Test
    fun `tree OCR fallback skips engine on black frame and propagates secure window markers`() {
        val engine = CountingOcrEngine()
        var recycled = false
        val blackAnalysis = BlackFrameAnalysis(
            isBlackFrame = true,
            sampleCount = 576,
            meanLuminance = 0.2,
            luminanceVariance = 0.1,
            reason = BlackFrameDetector.REASON_SUSPECTED_SECURE_WINDOW,
        )
        val result = OcrCoordinator.runTreeFallbackIfNeeded(
            nodes = emptyList(),
            forceOcr = false,
            ocrEngine = engine,
            frameProvider = {
                OcrImageFrame(
                    frameWidth = 1080,
                    frameHeight = 1920,
                    displayWidth = 1080,
                    displayHeight = 1920,
                    onRecycle = { recycled = true },
                    blackFrameAnalysis = blackAnalysis,
                )
            },
        )

        assertEquals(0, engine.recognizeCalls)
        assertTrue(recycled)
        assertTrue(result.triggered)
        assertTrue(result.suspectedSecureWindow)
        assertEquals(ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED, result.errorCode)
        assertTrue(result.errorMessage.orEmpty().contains("FLAG_SECURE"))
        assertTrue(result.auditSuffix().contains("secure_window_suspected"))

        val applied = result.applyToTreeData(buildJsonObject { put("node_count", 0) }, baseRedactedCount = 0)
        assertEquals(true, (applied["suspected_secure_window"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (applied["black_frame"] as JsonPrimitive).booleanOrNull)
        assertEquals(ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED, (applied["ocr_error_code"] as JsonPrimitive).contentOrNull)

        // gzip 路径同步保留疑似安全窗口标记
        val registry = UiSnapshotRegistry()
        val queryResult = registry.recordAndBuildTreeResult(
            displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
            rawPayload = UiTreePayload(
                packageName = "com.example.secure",
                activityClassName = ".SecureActivity",
                nodeCount = 0,
                truncated = false,
                redactedCount = 0,
                nodes = emptyList(),
            ),
            sinceFingerprint = null,
            diffRequested = false,
        )
        val pruned = UiTreePruner.buildPrunedTreeJson(queryResult, result)
        assertEquals(true, (pruned["suspected_secure_window"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (pruned["black_frame"] as JsonPrimitive).booleanOrNull)
        assertEquals(ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED, (pruned["ocr_error_code"] as JsonPrimitive).contentOrNull)
    }

    @Test
    fun `dense read tree hot path never captures frame or runs black frame detection`() {
        val engine = CountingOcrEngine()
        var frameCalls = 0
        var detectorCalls = 0
        val denseNodes = listOf(makeNode(0), makeNode(1), makeNode(2), makeNode(3))
        val result = OcrCoordinator.runTreeFallbackIfNeeded(
            nodes = denseNodes,
            forceOcr = false,
            ocrEngine = engine,
            frameProvider = {
                frameCalls++
                OcrImageFrame(1080, 1920, 1080, 1920)
            },
            blackFrameDetector = {
                detectorCalls++
                BlackFrameDetector.degraded("should_not_run")
            },
        )

        assertFalse(result.triggered)
        assertEquals(0, frameCalls)
        assertEquals(0, detectorCalls)
        assertEquals(0, engine.recognizeCalls)
    }

    @Test
    fun `tap by OCR text returns ERR_SECURE_WINDOW_SUSPECTED without calling engine or tap`() {
        val engine = CountingOcrEngine()
        var recycled = false
        var tapped = false
        val blackAnalysis = BlackFrameAnalysis(
            isBlackFrame = true,
            sampleCount = 576,
            meanLuminance = 0.0,
            luminanceVariance = 0.0,
            reason = BlackFrameDetector.REASON_SUSPECTED_SECURE_WINDOW,
        )
        val outcome = OcrCoordinator.executeTapByOcrText(
            action = "display.tap_text_ocr",
            displayId = 2,
            queryText = "确认",
            packageName = "com.example.secure",
            ocrEngine = engine,
            frameProvider = {
                OcrImageFrame(
                    frameWidth = 1080,
                    frameHeight = 1920,
                    displayWidth = 1080,
                    displayHeight = 1920,
                    onRecycle = { recycled = true },
                    blackFrameAnalysis = blackAnalysis,
                )
            },
            dispatchTap = { _, _ ->
                tapped = true
                null
            },
        )

        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED, outcome.code)
        assertTrue(outcome.message.contains("FLAG_SECURE"))
        assertEquals(0, engine.recognizeCalls)
        assertFalse(tapped)
        assertTrue(recycled)
        assertEquals(true, (outcome.data["suspected_secure_window"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (outcome.data["black_frame"] as JsonPrimitive).booleanOrNull)
        assertEquals(576, (outcome.data["sample_count"] as JsonPrimitive).intOrNull)
        assertNull(outcome.data["image_base64"])
    }
}
