package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.executor.UiTreeResponseBuilder
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class UiTreeGzipAndPruningTest {

    private val compactJson = Json {
        encodeDefaults = false
        explicitNulls = false
    }

    private class FakeNode(
        override val packageName: String? = "com.example.feed",
        override val className: String? = "android.widget.FrameLayout",
        override val viewIdResourceName: String? = null,
        override val text: String? = null,
        override val contentDescription: String? = null,
        override val hintText: String? = null,
        override val bounds: UiBounds = UiBounds(0, 0, 1080, 2400),
        override val isClickable: Boolean = false,
        override val isEditable: Boolean = false,
        override val isPassword: Boolean = false,
        override val isFocused: Boolean = false,
        override val isScrollable: Boolean = false,
        private val children: List<FakeNode> = emptyList(),
    ) : AccessibleNodeLike {
        override val childCount: Int get() = children.size
        override fun childAt(index: Int): AccessibleNodeLike? = children.getOrNull(index)
    }

    private fun extractPayload(
        root: FakeNode,
        pkg: String = "com.example.feed",
        activity: String = "FeedActivity",
    ): UiTreePayload {
        val result = UiTreeExtractor.extract(
            root = root,
            packageName = pkg,
            activityClassName = activity,
        )
        assertTrue("Expected Success, got $result", result is UiTreeCaptureResult.Success)
        return (result as UiTreeCaptureResult.Success).payload
    }

    @Test
    fun `gzip level 1 reuses ThreadLocal Deflater and produces valid RFC 1952 stream`() {
        val state = GzipTreeCodec.currentThreadState()
        val deflaterBefore = state.deflater
        val countBefore = state.compressCount

        val sample1 = """{"hello":"world","repeat":"${"abc123".repeat(40)}"}""".toByteArray(Charsets.UTF_8)
        val sample2 = """{"nodes":[{"index":0,"text":"确定"},{"index":1,"text":"取消"}]}""".toByteArray(Charsets.UTF_8)

        val gz1 = GzipTreeCodec.compressLevel1(sample1)
        val gz2 = GzipTreeCodec.compressLevel1(sample2)

        assertSame("Deflater instance must be reused on same thread", deflaterBefore, state.deflater)
        assertEquals(countBefore + 2L, state.compressCount)

        // Check RFC 1952 GZIP magic (1f 8b 08) and XFL=4 (fastest / level 1)
        assertEquals(0x1f.toByte(), gz1[0])
        assertEquals(0x8b.toByte(), gz1[1])
        assertEquals(0x08.toByte(), gz1[2])
        assertEquals(0x04.toByte(), gz1[8])

        assertEquals(sample1.decodeToString(), GzipTreeCodec.decompressGzip(gz1).decodeToString())
        assertEquals(sample2.decodeToString(), GzipTreeCodec.decompressGzip(gz2).decodeToString())
        assertTrue(gz1.size < sample1.size)
    }

    @Test
    fun `accept_encoding parser handles string array quality values and rejects invalid types`() {
        assertFalse(UiTreeResponseBuilder.parseAcceptEncoding(buildJsonObject { }).getOrThrow())
        assertFalse(UiTreeResponseBuilder.parseAcceptEncoding(buildJsonObject { put("accept_encoding", "identity") }).getOrThrow())
        assertFalse(UiTreeResponseBuilder.parseAcceptEncoding(buildJsonObject { put("accept_encoding", "gzip;q=0") }).getOrThrow())
        assertTrue(UiTreeResponseBuilder.parseAcceptEncoding(buildJsonObject { put("accept_encoding", "gzip") }).getOrThrow())
        assertTrue(UiTreeResponseBuilder.parseAcceptEncoding(buildJsonObject { put("accept_encoding", "deflate, GZIP;q=0.8") }).getOrThrow())
        assertTrue(
            UiTreeResponseBuilder.parseAcceptEncoding(
                buildJsonObject {
                    put("accept_encoding", buildJsonArray { add(JsonPrimitive("identity")); add(JsonPrimitive("gzip")) })
                },
            ).getOrThrow(),
        )

        assertTrue(UiTreeResponseBuilder.parseAcceptEncoding(buildJsonObject { put("accept_encoding", 123) }).isFailure)
        assertTrue(UiTreeResponseBuilder.parseAcceptEncoding(buildJsonObject { put("accept_encoding", true) }).isFailure)
    }

    @Test
    fun `legacy caller without accept_encoding gets exact original plaintext JSON with zero changes`() {
        val root = FakeNode(
            className = "android.widget.FrameLayout",
            bounds = UiBounds(0, 0, 1080, 2400),
            children = listOf(
                FakeNode(
                    className = "androidx.recyclerview.widget.RecyclerView",
                    isScrollable = true,
                    bounds = UiBounds(0, 100, 1080, 2200),
                    children = listOf(
                        FakeNode(
                            className = "android.widget.EditText",
                            viewIdResourceName = "com.example.feed:id/search_input",
                            text = "",
                            contentDescription = null,
                            isEditable = true,
                            isFocused = true,
                            isClickable = true,
                            bounds = UiBounds(32, 120, 900, 200),
                        ),
                    ),
                ),
            ),
        )
        val payload = extractPayload(root)
        val registry = UiSnapshotRegistry()
        val queryResult = registry.recordAndBuildTreeResult(displayId = 0, rawPayload = payload)
        val noOcr = OcrCoordinator.TreeOcrAugmentResult(triggered = false)

        val expectedLegacy = noOcr.applyToTreeData(
            baseData = UiTreeResponseBuilder.buildResponseData(queryResult),
            baseRedactedCount = payload.redactedCount,
        )
        val actualLegacy = UiTreeResponseBuilder.buildNegotiatedResponseData(
            result = queryResult,
            ocrAugment = noOcr,
            acceptGzip = false,
        )

        assertEquals(expectedLegacy, actualLegacy)
        assertNull(actualLegacy["encoding"])
        assertNull(actualLegacy["payload_base64"])
        val nodes = actualLegacy["nodes"]!!.jsonArray
        assertEquals(3, nodes.size)
        // Legacy format retains full class_name prefix and explicit false booleans, and does not inject scrollable/focused
        assertEquals("android.widget.FrameLayout", (nodes[0].jsonObject["class_name"] as JsonPrimitive).content)
        assertEquals(false, (nodes[0].jsonObject["clickable"] as JsonPrimitive).booleanOrNull)
        assertNull(nodes[1].jsonObject["scrollable"])
        assertNull(nodes[2].jsonObject["focused"])
        assertEquals("", (nodes[2].jsonObject["text"] as JsonPrimitive).content)
    }

    @Test
    fun `safe pruning removes defaults null empty strings className prefixes and keeps all whitelist fields`() {
        val root = FakeNode(
            className = "android.widget.FrameLayout",
            bounds = UiBounds(0, 0, 1080, 2400),
            children = listOf(
                FakeNode(
                    className = "androidx.recyclerview.widget.RecyclerView",
                    viewIdResourceName = "com.example.feed:id/list",
                    text = "",
                    contentDescription = "",
                    isScrollable = true,
                    bounds = UiBounds(0, 120, 1080, 2300),
                    children = listOf(
                        FakeNode(
                            className = "android.widget.EditText",
                            viewIdResourceName = "com.example.feed:id/input_box",
                            text = "搜索商品",
                            contentDescription = "搜索输入框",
                            isEditable = true,
                            isFocused = true,
                            isClickable = true,
                            bounds = UiBounds(40, 150, 960, 240),
                        ),
                    ),
                ),
            ),
        )
        val payload = extractPayload(root)
        val registry = UiSnapshotRegistry()
        val queryResult = registry.recordAndBuildTreeResult(displayId = 0, rawPayload = payload)
        val noOcr = OcrCoordinator.TreeOcrAugmentResult(triggered = false)

        val wrapped = UiTreeResponseBuilder.buildNegotiatedResponseData(
            result = queryResult,
            ocrAugment = noOcr,
            acceptGzip = true,
        )
        assertEquals("gzip", (wrapped["encoding"] as JsonPrimitive).content)
        assertEquals(1, (wrapped["compression_level"] as JsonPrimitive).intOrNull)
        assertEquals(true, (wrapped["pruned"] as JsonPrimitive).booleanOrNull)

        val gzBytes = Base64Strict.decode((wrapped["payload_base64"] as JsonPrimitive).content, "payload_base64")
        val decompressed = compactJson.parseToJsonElement(GzipTreeCodec.decompressGzip(gzBytes).decodeToString()).jsonObject
        val nodes = decompressed["nodes"]!!.jsonArray
        assertEquals(3, nodes.size)

        val n0 = nodes[0].jsonObject
        assertEquals("FrameLayout", (n0["class_name"] as JsonPrimitive).content)
        assertNull(n0["clickable"])
        assertNull(n0["editable"])
        assertNull(n0["scrollable"])
        assertNull(n0["focused"])
        assertNull(n0["text"])
        assertNull(n0["content_description"])
        assertNull(n0["view_id"])

        val n1 = nodes[1].jsonObject
        assertEquals("RecyclerView", (n1["class_name"] as JsonPrimitive).content)
        assertEquals("com.example.feed:id/list", (n1["view_id"] as JsonPrimitive).content)
        assertEquals(true, (n1["scrollable"] as JsonPrimitive).booleanOrNull)
        assertNull(n1["text"]) // empty string pruned
        assertNull(n1["content_description"]) // empty string pruned
        assertNull(n1["clickable"])

        val n2 = nodes[2].jsonObject
        assertEquals("EditText", (n2["class_name"] as JsonPrimitive).content)
        assertEquals("com.example.feed:id/input_box", (n2["view_id"] as JsonPrimitive).content)
        assertEquals("搜索商品", (n2["text"] as JsonPrimitive).content)
        assertEquals("搜索输入框", (n2["content_description"] as JsonPrimitive).content)
        assertEquals(true, (n2["editable"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (n2["focused"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (n2["clickable"] as JsonPrimitive).booleanOrNull)
        assertNotNull(n2["bounds"])
        assertNotNull(n2["ref"])
    }

    @Test
    fun `container path compression collapses redundant wrappers without dropping distinct parent bounds`() {
        // Root (0..1080, 0..2400)
        //   -> WrapperA (0..1080, 0..2400, pure container, same bounds as Root -> collapse)
        //     -> WrapperB (0..1080, 0..2400, pure container, same bounds as Root -> collapse)
        //       -> CardContainer (16..1064, 200..600, pure container, DISTINCT bounds -> MUST KEEP!)
        //         -> InnerWrapper (16..1064, 200..600, pure container, same bounds as Card -> collapse)
        //           -> MultiChildRow (16..1064, 200..600, 2 children -> MUST KEEP!)
        //             -> TextView("标题", 32..300, 220..270)
        //             -> Button("打开", 800..1020, 220..280, clickable=true)
        val root = FakeNode(
            className = "android.widget.FrameLayout",
            bounds = UiBounds(0, 0, 1080, 2400),
            children = listOf(
                FakeNode(
                    className = "android.widget.LinearLayout",
                    bounds = UiBounds(0, 0, 1080, 2400),
                    children = listOf(
                        FakeNode(
                            className = "android.widget.FrameLayout",
                            bounds = UiBounds(0, 0, 1080, 2400),
                            children = listOf(
                                FakeNode(
                                    className = "android.view.ViewGroup",
                                    bounds = UiBounds(16, 200, 1064, 600),
                                    children = listOf(
                                        FakeNode(
                                            className = "android.widget.FrameLayout",
                                            bounds = UiBounds(16, 200, 1064, 600),
                                            children = listOf(
                                                FakeNode(
                                                    className = "android.widget.LinearLayout",
                                                    bounds = UiBounds(16, 200, 1064, 600),
                                                    children = listOf(
                                                        FakeNode(
                                                            className = "android.widget.TextView",
                                                            text = "标题",
                                                            bounds = UiBounds(32, 220, 300, 270),
                                                        ),
                                                        FakeNode(
                                                            className = "android.widget.Button",
                                                            text = "打开",
                                                            isClickable = true,
                                                            bounds = UiBounds(800, 220, 1020, 280),
                                                        ),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        )

        val payload = extractPayload(root)
        assertEquals(8, payload.nodes.size)

        val compressed = UiTreePruner.compressContainerPaths(payload.nodes)
        assertTrue("Expected wrappers to be collapsed", compressed.size < payload.nodes.size)

        // All distinct container bounds must remain present!
        val origBoundsSet = payload.nodes.map { it.bounds }.toSet()
        val compressedBoundsSet = compressed.map { it.bounds }.toSet()
        assertEquals(origBoundsSet, compressedBoundsSet)

        // Verify valid parent_index links (no dangling references)
        val validIndices = compressed.map { it.index }.toSet()
        compressed.forEachIndexed { idx, n ->
            assertEquals(idx, n.index)
            if (idx == 0) {
                assertEquals(-1, n.parentIndex)
            } else {
                assertTrue("parentIndex ${n.parentIndex} must exist and precede $idx", n.parentIndex in validIndices && n.parentIndex < idx)
            }
        }
        assertTrue(compressed.any { it.text == "标题" })
        assertTrue(compressed.any { it.text == "打开" && it.clickable })
    }

    @Test
    fun `oversized tree exceeding 256 KiB after gzip degrades via truncation without hitting frame limit`() {
        // Generate 800 nodes with pseudo-random uncompressible alphanumeric payloads (~450 chars each)
        // so raw ~380KB and gzip level 1 still exceeds 256 KiB envelope limit.
        fun deterministicNoise(seed: Int, length: Int): String {
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            val sb = StringBuilder(length)
            var x = seed * 1103515245 + 12345
            for (i in 0 until length) {
                x = x * 1664525 + 1013904223
                val idx = ((x ushr 16) and 0x7FFFFFFF) % alphabet.length
                sb.append(alphabet[idx])
            }
            return sb.toString()
        }

        val children = (1..799).map { idx ->
            FakeNode(
                className = "android.widget.TextView",
                viewIdResourceName = "com.example.feed:id/row_$idx",
                text = deterministicNoise(idx, 420),
                isClickable = true,
                bounds = UiBounds(10, idx * 2, 1000, idx * 2 + 2),
            )
        }
        val root = FakeNode(
            className = "android.widget.FrameLayout",
            bounds = UiBounds(0, 0, 1080, 2400),
            children = children,
        )
        val payload = extractPayload(root)
        val registry = UiSnapshotRegistry()
        val queryResult = registry.recordAndBuildTreeResult(displayId = 0, rawPayload = payload)
        val noOcr = OcrCoordinator.TreeOcrAugmentResult(triggered = false)

        // 1. Test against full 256 KiB real EnvelopeCodec sealing
        val wrappedData = UiTreeResponseBuilder.buildNegotiatedResponseData(
            result = queryResult,
            ocrAugment = noOcr,
            acceptGzip = true,
        )
        assertEquals("gzip", (wrappedData["encoding"] as JsonPrimitive).content)
        assertEquals(true, (wrappedData["truncated"] as JsonPrimitive).booleanOrNull)
        assertEquals(true, (wrappedData["compression_truncated"] as? JsonPrimitive)?.booleanOrNull)
        val keptCount = (wrappedData["node_count"] as JsonPrimitive).intOrNull!!
        assertTrue("Expected truncated node_count < 800, got $keptCount", keptCount in 1 until 800)

        // Seal inside real E2EE OuterEnvelope -> MUST NOT throw ProtocolCryptoException and MUST be <= 262,144 bytes!
        val senderKeys = SoftwarePhoneKeyProvider()
        val recipientKeys = SoftwarePhoneKeyProvider()
        val innerPayload = buildJsonObject {
            put("ok", true)
            put("code", ErrorCodes.OK)
            put("message", "success")
            put("policy", buildJsonObject { put("local_requires_approval", false); put("redacted_count", 0) })
            put("data", wrappedData)
        }
        val env = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_RESPONSE,
            taskId = "task-giant-tree-0001",
            seq = 1L,
            senderId = "phone-01",
            recipientId = "brain-main",
            innerPayloadJson = compactJson.encodeToString(innerPayload),
            senderKeys = senderKeys,
            recipientEcdhPubKey = recipientKeys.ecdhKeyPair.public,
        )
        val wireSize = EnvelopeCodec.encodeEnvelopeJson(env).toByteArray(Charsets.UTF_8).size
        assertTrue("Envelope size $wireSize must stay <= 262144", wireSize <= CryptoConstants.MAX_ENVELOPE_BYTES)

        // Decompress wrappedData and verify valid prefix tree
        val gzBytes = Base64Strict.decode((wrappedData["payload_base64"] as JsonPrimitive).content, "payload_base64")
        val restored = compactJson.parseToJsonElement(GzipTreeCodec.decompressGzip(gzBytes).decodeToString()).jsonObject
        val restoredNodes = restored["nodes"]!!.jsonArray
        assertEquals(keptCount, restoredNodes.size)
        assertEquals(true, (restored["compression_truncated"] as JsonPrimitive).booleanOrNull)
    }

    @Test
    fun `shadow comparison on high-frequency page sample confirms 100 percent positioning field retention`() {
        // High-frequency feed/search page sample with wrappers, list items, inputs, buttons, and redacted fields
        val listItems = (1..30).map { i ->
            FakeNode(
                className = "android.widget.FrameLayout",
                bounds = UiBounds(16, 260 + i * 160, 1064, 410 + i * 160), // distinct item bounds -> kept
                children = listOf(
                    FakeNode(
                        className = "android.widget.LinearLayout",
                        bounds = UiBounds(16, 260 + i * 160, 1064, 410 + i * 160), // same as parent -> collapsed
                        children = listOf(
                            FakeNode(
                                className = "android.widget.RelativeLayout",
                                bounds = UiBounds(16, 260 + i * 160, 1064, 410 + i * 160), // multi-child -> kept
                                children = listOf(
                                    FakeNode(
                                        className = "android.widget.TextView",
                                        viewIdResourceName = "com.example.feed:id/item_title_$i",
                                        text = "热门商品第${i}条：无线降噪耳机",
                                        bounds = UiBounds(32, 276 + i * 160, 720, 330 + i * 160),
                                    ),
                                    FakeNode(
                                        className = "android.widget.Button",
                                        viewIdResourceName = "com.example.feed:id/item_action_$i",
                                        text = "查看详情",
                                        contentDescription = "查看商品${i}详情",
                                        isClickable = true,
                                        bounds = UiBounds(760, 280 + i * 160, 1030, 360 + i * 160),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            )
        }
        val root = FakeNode(
            className = "android.widget.FrameLayout",
            bounds = UiBounds(0, 0, 1080, 2400),
            children = listOf(
                FakeNode(
                    className = "android.widget.LinearLayout",
                    bounds = UiBounds(0, 0, 1080, 2400),
                    children = listOf(
                        FakeNode(
                            className = "android.widget.EditText",
                            viewIdResourceName = "com.example.feed:id/search_bar",
                            text = "耳机",
                            contentDescription = "搜索框",
                            isEditable = true,
                            isFocused = true,
                            isClickable = true,
                            bounds = UiBounds(24, 96, 920, 192),
                        ),
                        FakeNode(
                            className = "android.widget.ImageButton",
                            viewIdResourceName = "com.example.feed:id/btn_clear",
                            text = "",
                            contentDescription = "清空搜索",
                            isClickable = true,
                            bounds = UiBounds(930, 96, 1040, 192),
                        ),
                        FakeNode(
                            className = "android.widget.EditText",
                            viewIdResourceName = "com.example.feed:id/pin_hidden",
                            text = "secret123",
                            isPassword = true,
                            isEditable = true,
                            bounds = UiBounds(24, 200, 500, 248),
                        ),
                        FakeNode(
                            className = "androidx.recyclerview.widget.RecyclerView",
                            viewIdResourceName = "com.example.feed:id/recycler",
                            isScrollable = true,
                            bounds = UiBounds(0, 250, 1080, 2350),
                            children = listItems,
                        ),
                    ),
                ),
            ),
        )

        val payload = extractPayload(root)
        val registry = UiSnapshotRegistry()
        val queryResult = registry.recordAndBuildTreeResult(displayId = 0, rawPayload = payload)
        val noOcr = OcrCoordinator.TreeOcrAugmentResult(triggered = false)

        val legacyData = UiTreeResponseBuilder.buildNegotiatedResponseData(queryResult, noOcr, acceptGzip = false)
        val gzipWrapper = UiTreeResponseBuilder.buildNegotiatedResponseData(queryResult, noOcr, acceptGzip = true)

        val legacyBytes = compactJson.encodeToString(legacyData).toByteArray(Charsets.UTF_8).size
        val rawPrunedBytes = (gzipWrapper["raw_bytes"] as JsonPrimitive).intOrNull!!
        val gzipBytes = (gzipWrapper["compressed_bytes"] as JsonPrimitive).intOrNull!!
        val wrapperBytes = compactJson.encodeToString(gzipWrapper).toByteArray(Charsets.UTF_8).size

        println(
            "SHADOW_COMPARE: nodes=${payload.nodeCount}, legacyBytes=$legacyBytes, " +
                "prunedRawBytes=$rawPrunedBytes, gzipBytes=$gzipBytes, wrapperBytes=$wrapperBytes",
        )
        assertTrue(rawPrunedBytes < legacyBytes)
        assertTrue(gzipBytes < rawPrunedBytes)
        assertTrue(wrapperBytes < legacyBytes)

        val gzRaw = Base64Strict.decode((gzipWrapper["payload_base64"] as JsonPrimitive).content, "payload_base64")
        val prunedTree = compactJson.parseToJsonElement(GzipTreeCodec.decompressGzip(gzRaw).decodeToString()).jsonObject
        val prunedNodes = prunedTree["nodes"]!!.jsonArray.map { it.jsonObject }

        // Shadow comparison against ALL original nodes: 100% positioning & container bounds retention
        for (orig in payload.nodes) {
            val isPositioningNode = UiTreePruner.hasPositioningOrSemanticAttr(orig)
            if (isPositioningNode) {
                val matched = prunedNodes.firstOrNull { p ->
                    val b = p["bounds"]!!.jsonObject
                    val sameBounds =
                        (b["left"] as JsonPrimitive).intOrNull == orig.bounds.left &&
                            (b["top"] as JsonPrimitive).intOrNull == orig.bounds.top &&
                            (b["right"] as JsonPrimitive).intOrNull == orig.bounds.right &&
                            (b["bottom"] as JsonPrimitive).intOrNull == orig.bounds.bottom
                    val sameRef = (p["ref"] as? JsonPrimitive)?.contentOrNull == orig.ref
                    val sameViewId = (p["view_id"] as? JsonPrimitive)?.contentOrNull == orig.viewId?.takeIf { it.isNotBlank() }
                    sameBounds && sameRef && sameViewId
                }
                assertNotNull("Missing positioning node in pruned tree: $orig", matched)
                val m = matched!!
                assertEquals(orig.text?.takeIf { it.isNotEmpty() }, (m["text"] as? JsonPrimitive)?.contentOrNull)
                assertEquals(
                    orig.contentDescription?.takeIf { it.isNotEmpty() },
                    (m["content_description"] as? JsonPrimitive)?.contentOrNull,
                )
                assertEquals(orig.clickable, (m["clickable"] as? JsonPrimitive)?.booleanOrNull ?: false)
                assertEquals(orig.editable, (m["editable"] as? JsonPrimitive)?.booleanOrNull ?: false)
                assertEquals(orig.scrollable, (m["scrollable"] as? JsonPrimitive)?.booleanOrNull ?: false)
                assertEquals(orig.focused, (m["focused"] as? JsonPrimitive)?.booleanOrNull ?: false)
                assertEquals(orig.password, (m["password"] as? JsonPrimitive)?.booleanOrNull ?: false)
                assertEquals(orig.redacted, (m["redacted"] as? JsonPrimitive)?.booleanOrNull ?: false)
                assertEquals(
                    UiTreePruner.shortenClassName(orig.className),
                    (m["class_name"] as? JsonPrimitive)?.contentOrNull,
                )
            }
            // Every unique container bounds must also be preserved
            val boundsMatched = prunedNodes.any { p ->
                val b = p["bounds"]!!.jsonObject
                (b["left"] as JsonPrimitive).intOrNull == orig.bounds.left &&
                    (b["top"] as JsonPrimitive).intOrNull == orig.bounds.top &&
                    (b["right"] as JsonPrimitive).intOrNull == orig.bounds.right &&
                    (b["bottom"] as JsonPrimitive).intOrNull == orig.bounds.bottom
            }
            assertTrue("Container bounds ${orig.bounds} dropped!", boundsMatched)
        }
    }

    @Test
    fun `display tree supports gzip negotiation and preserves plaintext for legacy callers`() {
        val payload = extractPayload(
            FakeNode(
                className = "android.widget.FrameLayout",
                children = listOf(
                    FakeNode(
                        className = "android.widget.Button",
                        text = "虚拟屏按钮",
                        isClickable = true,
                        bounds = UiBounds(100, 200, 300, 280),
                    ),
                ),
            ),
        )
        val fakeShizuku = object : ShizukuVirtualDisplayOperations {
            override fun ping() = ShizukuOperationResult.Success("pong")
            override fun createVirtualDisplay(name: String, width: Int, height: Int, densityDpi: Int) =
                ShizukuOperationResult.Success(2)
            override fun destroyVirtualDisplay(displayId: Int) = ShizukuOperationResult.Success(Unit)
            override fun launchAppOnDisplay(packageName: String, activityName: String?, displayId: Int) =
                ShizukuOperationResult.Success(Unit)
            override fun listDisplayTasks(displayId: Int) =
                ShizukuOperationResult.Success(VirtualDisplayTasksPayload(displayId, 0, 0, emptyList()))
            override fun switchTaskOnDisplay(displayId: Int, taskId: Int?, packageName: String?) =
                ShizukuOperationResult.Success(VirtualDisplaySwitchResult(displayId, 1, "com.example", null, true))
            override fun injectTap(displayId: Int, x: Float, y: Float) = ShizukuOperationResult.Success(Unit)
            override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long) = ShizukuOperationResult.Success(Unit)
            override fun injectSwipe(displayId: Int, x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) =
                ShizukuOperationResult.Success(Unit)
            override fun injectKey(displayId: Int, keyCode: Int) = ShizukuOperationResult.Success(Unit)
            override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int) =
                ShizukuOperationResult.Success(byteArrayOf(1, 2, 3))
        }
        val handler = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> UiTreeCaptureResult.Success(payload) },
            displayWindowGuardProvider = { WindowGuardResult.Allowed },
        )

        val legacyOut = handler.executeVirtualDisplayAction("display.tree", buildJsonObject { put("display_id", 2) })
        assertTrue(legacyOut.ok)
        assertNull(legacyOut.data["encoding"])
        assertTrue(legacyOut.data["nodes"] is JsonArray)

        val gzOut = handler.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject {
                put("display_id", 2)
                put("accept_encoding", "gzip")
            },
        )
        assertTrue(gzOut.ok)
        assertEquals("gzip", (gzOut.data["encoding"] as JsonPrimitive).content)
        assertTrue(gzOut.auditSummary.contains("encoding=gzip"))
    }
}
