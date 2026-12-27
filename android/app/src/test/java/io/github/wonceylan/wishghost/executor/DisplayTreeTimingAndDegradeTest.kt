package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import io.github.wonceylan.wishghost.ocr.OcrRawBlock
import io.github.wonceylan.wishghost.ocr.OcrRecognitionResult
import io.github.wonceylan.wishghost.ocr.OnDeviceOcrEngine
import io.github.wonceylan.wishghost.service.AccessibleNodeLike
import io.github.wonceylan.wishghost.service.GzipTreeCodec
import io.github.wonceylan.wishghost.service.TreeStageTimings
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.service.UiTreePayload
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.UiAutomationTreeFallbackResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64
import java.util.concurrent.TimeUnit

class DisplayTreeTimingAndDegradeTest {

    private class StubNode(
        override val packageName: String? = "com.coloros.calculator",
        override val className: String? = "android.widget.Button",
        override val viewIdResourceName: String? = null,
        override val text: String? = null,
        override val contentDescription: String? = null,
        override val hintText: String? = null,
        override val bounds: UiBounds = UiBounds(0, 0, 100, 100),
        override val isClickable: Boolean = true,
        override val isEditable: Boolean = false,
        override val isPassword: Boolean = false,
        private val children: List<StubNode> = emptyList(),
        private val childDelayMs: Long = 0L,
    ) : AccessibleNodeLike {
        override val childCount: Int get() = children.size
        override fun childAt(index: Int): AccessibleNodeLike? {
            if (childDelayMs > 0L) Thread.sleep(childDelayMs)
            return children.getOrNull(index)
        }
    }

    private fun stubShizuku(): ShizukuVirtualDisplayOperations = object : ShizukuVirtualDisplayOperations {
        override fun ping() =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun createVirtualDisplay(name: String, width: Int, height: Int, densityDpi: Int) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun destroyVirtualDisplay(displayId: Int) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun launchAppOnDisplay(packageName: String, activityName: String?, displayId: Int) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun listDisplayTasks(displayId: Int) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun switchTaskOnDisplay(displayId: Int, taskId: Int?, packageName: String?) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun injectTap(displayId: Int, x: Float, y: Float) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun injectSwipe(displayId: Int, x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun injectKey(displayId: Int, keyCode: Int) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", ShizukuStatus.NOT_RUNNING)
        override fun dumpDisplayTreeViaUiAutomation(displayId: Int, maxNodes: Int, timeoutMs: Int) =
            ShizukuOperationResult.Success(
                UiAutomationTreeFallbackResult(displayId = displayId, ok = false, errorCode = ErrorCodes.ERR_ACTION_FAILED),
            )
    }

    @Test
    fun `UiTreeExtractor returns degraded partial tree when deadline hits mid-traversal with meaningful nodes`() {
        val children = (1..12).map { idx ->
            StubNode(text = "btn_$idx", bounds = UiBounds(idx * 10, 0, idx * 10 + 40, 40), childDelayMs = 8L)
        }
        val root = StubNode(
            className = "android.widget.LinearLayout",
            text = "Calculator",
            children = children,
            childDelayMs = 15L,
        )
        val collectedViaHook = mutableListOf<UiNodeSnapshot>()
        var ipcCount = 0
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(45L)
        val result = UiTreeExtractor.extract(
            root = root,
            packageName = "com.coloros.calculator",
            activityClassName = ".Calculator",
            isPaused = false,
            deadlineNs = deadlineNs,
            onNodeCollected = { collectedViaHook.add(it) },
            onChildIpc = { ipcCount++ },
        )
        assertTrue(result is UiTreeCaptureResult.Success)
        val payload = (result as UiTreeCaptureResult.Success).payload
        assertTrue("Expected truncated=true", payload.truncated)
        assertEquals(true, payload.degraded)
        assertEquals(true, payload.partial)
        assertEquals("traverse_deadline_exceeded", payload.degradeReason)
        assertTrue("Partial nodes should be collected via hook", collectedViaHook.size == payload.nodeCount)
        assertTrue("Child IPC calls should be counted", ipcCount > 0)
    }

    @Test
    fun `buildDegradedPartialResult harvests partial nodes and enforces blacklist`() {
        val nodes = listOf(
            UiNodeSnapshot(0, -1, "FrameLayout", null, null, null, UiBounds(0, 0, 720, 1280), false, false, false, false),
            UiNodeSnapshot(1, 0, "Button", "com.coloros.calculator:id/digit_7", "7", null, UiBounds(10, 10, 100, 100), true, false, false, false),
            UiNodeSnapshot(2, 0, "Button", "com.coloros.calculator:id/digit_8", "8", null, UiBounds(110, 10, 200, 100), true, false, false, false),
        )
        val okRes = UiTreeExtractor.buildDegradedPartialResult(
            collectedNodes = nodes,
            packageName = "com.coloros.calculator",
            activityClassName = null,
            degradeReason = "traverse_ipc_timeout",
        )
        assertTrue(okRes is UiTreeCaptureResult.Success)
        val payload = (okRes as UiTreeCaptureResult.Success).payload
        assertEquals(3, payload.nodeCount)
        assertEquals(true, payload.degraded)
        assertEquals(true, payload.partial)
        assertEquals("traverse_ipc_timeout", payload.degradeReason)
        assertTrue(payload.truncated)
        assertTrue(payload.fingerprint.startsWith("fp_"))

        val blockedRes = UiTreeExtractor.buildDegradedPartialResult(
            collectedNodes = nodes,
            packageName = "com.eg.android.AlipayGphone",
            activityClassName = null,
        )
        assertTrue(blockedRes is UiTreeCaptureResult.Blocked)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (blockedRes as UiTreeCaptureResult.Blocked).errorCode)
    }

    @Test
    fun `display_tree emits stage timings in gzip and plaintext responses, propagates degraded markers, and bounds hanging OCR`() {
        val partialNodes = listOf(
            UiNodeSnapshot(0, -1, "FrameLayout", null, null, null, UiBounds(0, 0, 720, 1280), false, false, false, false),
            UiNodeSnapshot(1, 0, "Button", "com.coloros.calculator:id/digit_1", "1", null, UiBounds(10, 10, 100, 100), true, false, false, false),
            UiNodeSnapshot(2, 0, "Button", "com.coloros.calculator:id/digit_2", "2", null, UiBounds(110, 10, 200, 100), true, false, false, false),
        )
        val degradedCapture = UiTreeExtractor.buildDegradedPartialResult(
            collectedNodes = partialNodes,
            packageName = "com.coloros.calculator",
            activityClassName = ".Calculator",
            degradeReason = "traverse_ipc_timeout",
            stageTimings = TreeStageTimings(
                upgradeWaitMs = 12L,
                windowsFetchMs = 45L,
                rootFetchMs = 60L,
                nodeTraverseMs = 1805L,
                windowCount = 2,
                windowsChecked = 1,
                childIpcCalls = 27,
                hitDeadline = true,
                cacheEnabledBefore = false,
                cacheEnabledAfter = true,
            ),
        )

        var ocrCalls = 0
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = stubShizuku(),
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> degradedCapture },
            snapshotRegistry = UiSnapshotRegistry(),
            ocrEngine = object : OnDeviceOcrEngine {
                override val engineName: String = "mock-ocr"
                override val isAvailable: Boolean = true
                override fun recognize(frame: OcrImageFrame): OcrRecognitionResult {
                    ocrCalls++
                    return OcrRecognitionResult.Success("mock-ocr", emptyList())
                }
            },
        )

        val gzipOutcome = handlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject {
                put("display_id", 91)
                put("accept_encoding", "gzip")
            },
        )
        assertTrue(gzipOutcome.ok)
        assertEquals("degraded_partial", gzipOutcome.message)
        assertEquals(0, ocrCalls) // degraded tree must skip auto OCR!
        assertEquals(true, (gzipOutcome.data["degraded"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (gzipOutcome.data["partial"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("traverse_ipc_timeout", (gzipOutcome.data["degrade_reason"] as? JsonPrimitive)?.contentOrNull)
        val outerTiming = gzipOutcome.data["timing_ms"]?.jsonObject
        assertNotNull(outerTiming)
        assertEquals(12L, (outerTiming!!["upgrade_wait_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(45L, (outerTiming["windows_fetch_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(60L, (outerTiming["root_fetch_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(1805L, (outerTiming["node_traverse_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals("skipped_degraded", (outerTiming["ocr_status"] as? JsonPrimitive)?.contentOrNull)
        assertTrue(gzipOutcome.auditSummary.contains("t=[up=12,win=45,root=60,trav=1805"))
        assertTrue(gzipOutcome.auditSummary.contains("degraded=true(traverse_ipc_timeout)"))

        // Verify decompressed gzip payload also carries degraded/partial/degrade_reason
        val payloadB64 = (gzipOutcome.data["payload_base64"] as JsonPrimitive).content
        val decompressed = String(GzipTreeCodec.decompressGzip(Base64.getDecoder().decode(payloadB64)), Charsets.UTF_8)
        val innerJson = Json.parseToJsonElement(decompressed).jsonObject
        assertEquals(true, (innerJson["degraded"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (innerJson["partial"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("traverse_ipc_timeout", (innerJson["degrade_reason"] as? JsonPrimitive)?.contentOrNull)
        assertNotNull(innerJson["timing_ms"]?.jsonObject)

        // Verify TaskExecutionEngine hard cap is <= 5000ms
        assertTrue(
            "DISPLAY_TREE_TIMEOUT_CAP_MS must be <= 5000ms",
            TaskExecutionEngine.DISPLAY_TREE_TIMEOUT_CAP_MS <= 5_000L,
        )
    }

    @Test
    fun `display_tree bounds slow auto OCR and returns degraded tree within 5s budget`() {
        // Sparse tree (1 node) triggers auto OCR; hanging OCR engine must be bounded!
        val sparseCapture = UiTreeCaptureResult.Success(
            payload = UiTreePayload(
                packageName = "com.example.sparse",
                activityClassName = null,
                nodeCount = 1,
                truncated = false,
                redactedCount = 0,
                nodes = listOf(
                    UiNodeSnapshot(0, -1, "FrameLayout", null, null, null, UiBounds(0, 0, 720, 1280), false, false, false, false),
                ),
            ),
            stageTimings = TreeStageTimings(upgradeWaitMs = 5L, windowsFetchMs = 10L, rootFetchMs = 15L, nodeTraverseMs = 20L),
        )
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = stubShizuku(),
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> sparseCapture },
            snapshotRegistry = UiSnapshotRegistry(),
            ocrEngine = object : OnDeviceOcrEngine {
                override val engineName: String = "slow-ocr"
                override val isAvailable: Boolean = true
                override fun recognize(frame: OcrImageFrame): OcrRecognitionResult {
                    try {
                        Thread.sleep(6_000L)
                    } catch (_: InterruptedException) {
                        // expected
                    }
                    return OcrRecognitionResult.Success("slow-ocr", listOf(OcrRawBlock("late", UiBounds(0, 0, 10, 10))))
                }
            },
            displayFrameProvider = { _, w, h ->
                OcrImageFrame(frameWidth = w, frameHeight = h, displayWidth = w, displayHeight = h)
            },
        )
        val t0 = System.nanoTime()
        val outcome = handlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject { put("display_id", 91) },
        )
        val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0)
        assertTrue(outcome.ok)
        assertTrue("Bounded auto OCR must finish well under 5s, elapsed=${elapsedMs}ms", elapsedMs < 3_500L)
        assertEquals(true, (outcome.data["degraded"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("ocr_timeout", (outcome.data["degrade_reason"] as? JsonPrimitive)?.contentOrNull)
        val timingObj = outcome.data["timing_ms"]?.jsonObject
        assertEquals("timeout", (timingObj?.get("ocr_status") as? JsonPrimitive)?.contentOrNull)
    }

    @Test
    fun `plaintext buildNegotiatedResponseData truncates oversized tree instead of overflowing envelope`() {
        val bigNodes = (0 until 50).map { idx ->
            UiNodeSnapshot(
                index = idx,
                parentIndex = if (idx == 0) -1 else 0,
                className = "android.widget.TextView",
                viewId = "com.example:id/item_$idx",
                text = "A".repeat(400),
                contentDescription = null,
                bounds = UiBounds(0, idx * 10, 720, idx * 10 + 10),
                clickable = true,
                editable = false,
                password = false,
                redacted = false,
                ref = "e_000000$idx",
            )
        }
        val registry = UiSnapshotRegistry()
        val queryRes = registry.recordAndBuildTreeResult(
            displayId = 91,
            rawPayload = UiTreePayload(
                packageName = "com.example.big",
                activityClassName = null,
                nodeCount = bigNodes.size,
                truncated = false,
                redactedCount = 0,
                nodes = bigNodes,
            ),
            sinceFingerprint = null,
            diffRequested = false,
        )
        val capped = UiTreeResponseBuilder.buildNegotiatedResponseData(
            result = queryRes,
            ocrAugment = io.github.wonceylan.wishghost.ocr.OcrCoordinator.TreeOcrAugmentResult(triggered = false),
            acceptGzip = false,
            displayId = 91,
            maxDataJsonBytes = 4_000,
        )
        val encodedBytes = capped.toString().toByteArray(Charsets.UTF_8).size
        assertTrue("Plaintext tree must fit within budget, got $encodedBytes", encodedBytes <= 4_000)
        assertEquals(true, (capped["truncated"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (capped["degraded"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("envelope_size_budget", (capped["degrade_reason"] as? JsonPrimitive)?.contentOrNull)
        val keptCount = (capped["node_count"] as? JsonPrimitive)?.intOrNull ?: -1
        assertTrue("Kept nodes should be smaller than original 50, got $keptCount", keptCount in 0 until 50)
    }
}
