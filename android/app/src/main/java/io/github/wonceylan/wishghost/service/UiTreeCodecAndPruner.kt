package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.ocr.OcrTextBlock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.GZIPInputStream

/**
 * 线程安全的 GZIP (level 1, 复用 Deflater) 编解码器。
 * 遵循 RFC 1952 GZIP 规范：10 字节头 + raw DEFLATE (BEST_SPEED) + 4 字节小端 CRC32 + 4 字节小端 ISIZE。
 */
object GzipTreeCodec {

    const val GZIP_LEVEL = Deflater.BEST_SPEED // level 1

    private val GZIP_HEADER = byteArrayOf(
        0x1f.toByte(),
        0x8b.toByte(),
        0x08.toByte(), // CM = deflate
        0x00.toByte(), // FLG = 0
        0x00.toByte(),
        0x00.toByte(),
        0x00.toByte(),
        0x00.toByte(), // MTIME = 0
        0x04.toByte(), // XFL = 4 (fastest / level 1)
        0x03.toByte(), // OS = Unix
    )

    internal class EncoderState {
        val deflater = Deflater(GZIP_LEVEL, true)
        val crc32 = CRC32()
        val buffer = ByteArray(8192)
        var compressCount: Long = 0L
    }

    private val threadLocalState = object : ThreadLocal<EncoderState>() {
        override fun initialValue(): EncoderState = EncoderState()
    }

    internal fun currentThreadState(): EncoderState = threadLocalState.get()!!

    fun compressLevel1(input: ByteArray): ByteArray {
        val state = threadLocalState.get()!!
        state.compressCount += 1L
        return compressWithDeflater(state.deflater, state.crc32, input, state.buffer)
    }

    internal fun compressWithDeflater(
        deflater: Deflater,
        crc32: CRC32,
        input: ByteArray,
        buffer: ByteArray = ByteArray(8192),
    ): ByteArray {
        deflater.reset()
        deflater.setLevel(GZIP_LEVEL)
        crc32.reset()
        crc32.update(input, 0, input.size)
        val crcValue = crc32.value.toInt()
        val isize = input.size

        val estimatedCap = (input.size / 2).coerceAtLeast(64) + 32
        val out = ByteArrayOutputStream(estimatedCap)
        out.write(GZIP_HEADER)

        try {
            deflater.setInput(input)
            deflater.finish()
            while (!deflater.finished()) {
                val count = deflater.deflate(buffer)
                if (count > 0) {
                    out.write(buffer, 0, count)
                } else if (deflater.needsInput()) {
                    break
                }
            }
        } finally {
            deflater.reset()
        }

        // Little-endian CRC32
        out.write(crcValue and 0xFF)
        out.write((crcValue ushr 8) and 0xFF)
        out.write((crcValue ushr 16) and 0xFF)
        out.write((crcValue ushr 24) and 0xFF)

        // Little-endian ISIZE (mod 2^32)
        out.write(isize and 0xFF)
        out.write((isize ushr 8) and 0xFF)
        out.write((isize ushr 16) and 0xFF)
        out.write((isize ushr 24) and 0xFF)

        return out.toByteArray()
    }

    internal fun decompressGzip(gzipBytes: ByteArray): ByteArray {
        GZIPInputStream(ByteArrayInputStream(gzipBytes)).use { gis ->
            return gis.readBytes()
        }
    }
}

/**
 * 界面树安全裁剪器（仅在新协商 accept_encoding=gzip 分支使用）：
 * 1. 只裁默认值 false / null / 空串、以及 className 包名前缀；
 * 2. 关键定位属性白名单 100% 保留（bounds / content_description / view_id / editable /
 *    scrollable / clickable / focused / text / password / redacted / ref / index / parent_index / class_name）；
 * 3. 容器路径压缩仅折叠冗余单子纯容器且不直接丢父容器 bounds（仅当 bounds 与父或子完全一致时才折叠）。
 */
object UiTreePruner {

    private val json = Json {
        encodeDefaults = false
        explicitNulls = false
    }

    fun shortenClassName(className: String?): String? {
        val trimmed = className?.trim().orEmpty()
        if (trimmed.isEmpty()) return null
        return trimmed.substringAfterLast('.').trim().takeIf { it.isNotEmpty() }
    }

    fun hasPositioningOrSemanticAttr(node: UiNodeSnapshot): Boolean {
        if (!node.text.isNullOrEmpty()) return true
        if (!node.contentDescription.isNullOrEmpty()) return true
        if (!node.viewId.isNullOrBlank()) return true
        if (!node.ref.isNullOrBlank()) return true
        return node.clickable ||
            node.editable ||
            node.scrollable ||
            node.focused ||
            node.password ||
            node.redacted
    }

    /**
     * 安全容器路径压缩：
     * 仅折叠同时满足以下条件的中间容器节点 M：
     * - 非根节点（parentIndex >= 0）；
     * - 仅有一个子节点 C；
     * - 不含任何定位/语义/交互属性；
     * - bounds 与当前有效父节点或唯一子节点完全相同（保证任何独特父容器 bounds 绝不丢失）。
     */
    fun compressContainerPaths(nodes: List<UiNodeSnapshot>): List<UiNodeSnapshot> {
        if (nodes.size <= 2) return nodes

        val idxToNode = HashMap<Int, UiNodeSnapshot>(nodes.size * 2)
        val parentOf = HashMap<Int, Int>(nodes.size * 2)
        val childrenOf = HashMap<Int, MutableList<Int>>(nodes.size * 2)
        val active = HashSet<Int>(nodes.size * 2)

        for (node in nodes) {
            idxToNode[node.index] = node
            parentOf[node.index] = node.parentIndex
            active.add(node.index)
            if (node.parentIndex >= 0) {
                childrenOf.getOrPut(node.parentIndex) { ArrayList(2) }.add(node.index)
            }
        }

        for (node in nodes) {
            if (node.index !in active) continue
            val pIdx = parentOf[node.index] ?: -1
            if (pIdx < 0) continue // 根节点绝不折叠
            val pNode = idxToNode[pIdx] ?: continue
            val kids = childrenOf[node.index] ?: continue
            if (kids.size != 1) continue // 多子节点父容器绝不折叠
            val cIdx = kids[0]
            val cNode = idxToNode[cIdx] ?: continue
            if (hasPositioningOrSemanticAttr(node)) continue

            // 容器路径压缩不直接丢父容器 bounds：仅当 bounds 与父或子完全一致时才安全折叠
            if (node.bounds != cNode.bounds && node.bounds != pNode.bounds) continue

            active.remove(node.index)
            parentOf[cIdx] = pIdx
            val parentKids = childrenOf[pIdx]
            if (parentKids != null) {
                val pos = parentKids.indexOf(node.index)
                if (pos >= 0) {
                    parentKids[pos] = cIdx
                }
            }
        }

        if (active.size == nodes.size) return nodes

        val kept = ArrayList<UiNodeSnapshot>(active.size)
        val oldToNewIndex = HashMap<Int, Int>(active.size * 2)
        for (node in nodes) {
            if (node.index in active) {
                val newIdx = kept.size
                oldToNewIndex[node.index] = newIdx
                kept.add(node)
            }
        }

        return kept.mapIndexed { newIdx, node ->
            val origParent = parentOf[node.index] ?: -1
            val newParent = if (origParent < 0) -1 else (oldToNewIndex[origParent] ?: -1)
            node.copy(index = newIdx, parentIndex = newParent)
        }
    }

    fun pruneNodeToJson(
        node: UiNodeSnapshot,
        textMaxLen: Int? = null,
    ): JsonObject = buildJsonObject {
        put("index", node.index)
        put("parent_index", node.parentIndex)
        shortenClassName(node.className)?.let { put("class_name", it) }
        node.viewId?.takeIf { it.isNotBlank() }?.let { put("view_id", it) }
        node.text?.takeIf { it.isNotEmpty() }?.let { raw ->
            put("text", if (textMaxLen != null && raw.length > textMaxLen) raw.take(textMaxLen) else raw)
        }
        node.contentDescription?.takeIf { it.isNotEmpty() }?.let { raw ->
            put(
                "content_description",
                if (textMaxLen != null && raw.length > textMaxLen) raw.take(textMaxLen) else raw,
            )
        }
        put(
            "bounds",
            buildJsonObject {
                put("left", node.bounds.left)
                put("top", node.bounds.top)
                put("right", node.bounds.right)
                put("bottom", node.bounds.bottom)
            },
        )
        if (node.clickable) put("clickable", true)
        if (node.editable) put("editable", true)
        if (node.scrollable) put("scrollable", true)
        if (node.focused) put("focused", true)
        if (node.password) put("password", true)
        if (node.redacted) put("redacted", true)
        node.ref?.takeIf { it.isNotBlank() }?.let { put("ref", it) }
    }

    private fun pruneRemovedElementToJson(
        elem: RemovedUiElement,
        textMaxLen: Int? = null,
    ): JsonObject = buildJsonObject {
        put("ref", elem.ref)
        elem.viewId?.takeIf { it.isNotBlank() }?.let { put("view_id", it) }
        elem.text?.takeIf { it.isNotEmpty() }?.let { raw ->
            put("text", if (textMaxLen != null && raw.length > textMaxLen) raw.take(textMaxLen) else raw)
        }
        elem.contentDescription?.takeIf { it.isNotEmpty() }?.let { raw ->
            put(
                "content_description",
                if (textMaxLen != null && raw.length > textMaxLen) raw.take(textMaxLen) else raw,
            )
        }
        shortenClassName(elem.className)?.let { put("class_name", it) }
        put(
            "bounds",
            buildJsonObject {
                put("left", elem.bounds.left)
                put("top", elem.bounds.top)
                put("right", elem.bounds.right)
                put("bottom", elem.bounds.bottom)
            },
        )
    }

    private fun pruneOcrBlockToJson(
        block: OcrTextBlock,
        textMaxLen: Int? = null,
    ): JsonObject = buildJsonObject {
        val t = if (textMaxLen != null && block.text.length > textMaxLen) block.text.take(textMaxLen) else block.text
        if (t.isNotEmpty()) put("text", t)
        put("bounds", json.encodeToJsonElement(block.bounds))
        put("normalized_bounds", json.encodeToJsonElement(block.normalizedBounds))
        put("source", block.source)
        if (block.redacted) put("redacted", true)
        block.confidence?.let { put("confidence", it) }
    }

    fun buildPrunedTreeJson(
        result: UiTreeQueryResult,
        ocrAugment: OcrCoordinator.TreeOcrAugmentResult,
        displayId: Int? = null,
        compressedNodes: List<UiNodeSnapshot>? = null,
        nodeLimit: Int? = null,
        ocrBlockLimit: Int? = null,
        diffItemLimit: Int? = null,
        textMaxLen: Int? = null,
        compressionTruncated: Boolean = false,
        stageTimings: TreeStageTimings? = null,
    ): JsonObject {
        val payload = result.payload
        val totalRedacted = payload.redactedCount + ocrAugment.redactedCount

        return buildJsonObject {
            if (displayId != null) put("display_id", displayId)
            put("diff_mode", result.diffMode)
            if (result.unchanged) put("unchanged", true)
            put("fingerprint", payload.fingerprint)
            result.previousFingerprint?.takeIf { it.isNotBlank() }?.let { put("previous_fingerprint", it) }
            payload.packageName?.takeIf { it.isNotBlank() }?.let { put("package_name", it) }
            payload.activityClassName?.takeIf { it.isNotBlank() }?.let { put("activity_class", it) }
            payload.source?.takeIf { it.isNotBlank() }?.let { put("source", it) }
            if (payload.degraded == true) put("degraded", true)
            if (payload.partial == true) put("partial", true)
            payload.degradeReason?.takeIf { it.isNotBlank() }?.let { put("degrade_reason", it) }
            if (stageTimings != null) {
                put("timing_ms", json.encodeToJsonElement(stageTimings))
            }

            val effectiveNodes: List<UiNodeSnapshot>? = when (result.diffMode) {
                UiSnapshotRegistry.DIFF_MODE_FULL -> {
                    val base = compressedNodes ?: compressContainerPaths(payload.nodes)
                    if (nodeLimit != null && nodeLimit < base.size) {
                        base.take(nodeLimit.coerceAtLeast(0))
                    } else {
                        base
                    }
                }
                else -> null
            }

            val isTruncated = payload.truncated ||
                compressionTruncated ||
                (effectiveNodes != null && nodeLimit != null && nodeLimit < (compressedNodes?.size ?: payload.nodes.size))

            put("node_count", effectiveNodes?.size ?: payload.nodeCount)
            if (effectiveNodes != null && effectiveNodes.size != payload.nodeCount) {
                put("raw_node_count", payload.nodeCount)
            }
            put("ref_count", payload.refCount)
            if (isTruncated) put("truncated", true)
            if (compressionTruncated) put("compression_truncated", true)
            if (totalRedacted > 0) put("redacted_count", totalRedacted)
            put("snapshot_ts_ms", payload.snapshotTsMs)

            if (effectiveNodes != null) {
                val nodesArr: JsonArray = buildJsonArray {
                    for (n in effectiveNodes) {
                        add(pruneNodeToJson(n, textMaxLen = textMaxLen))
                    }
                }
                put("nodes", nodesArr)
            } else if (result.diffMode == UiSnapshotRegistry.DIFF_MODE_DELTA && result.diff != null) {
                val d = result.diff
                val addedList = if (diffItemLimit != null) d.added.take(diffItemLimit.coerceAtLeast(0)) else d.added
                val removedList = if (diffItemLimit != null) d.removed.take(diffItemLimit.coerceAtLeast(0)) else d.removed
                val changedList = if (diffItemLimit != null) d.changed.take(diffItemLimit.coerceAtLeast(0)) else d.changed
                put(
                    "diff",
                    buildJsonObject {
                        put("added_count", d.addedCount)
                        put("removed_count", d.removedCount)
                        put("changed_count", d.changedCount)
                        put(
                            "added",
                            buildJsonArray {
                                addedList.forEach { add(pruneNodeToJson(it, textMaxLen = textMaxLen)) }
                            },
                        )
                        put(
                            "removed",
                            buildJsonArray {
                                removedList.forEach { add(pruneRemovedElementToJson(it, textMaxLen = textMaxLen)) }
                            },
                        )
                        put(
                            "changed",
                            buildJsonArray {
                                changedList.forEach { ch ->
                                    add(
                                        buildJsonObject {
                                            put("ref", ch.ref)
                                            put("node", pruneNodeToJson(ch.node, textMaxLen = textMaxLen))
                                            put(
                                                "changed_fields",
                                                buildJsonArray {
                                                    ch.changedFields.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) }
                                                },
                                            )
                                        },
                                    )
                                }
                            },
                        )
                    },
                )
            }

            if (ocrAugment.triggered) {
                put("ocr_triggered", true)
                ocrAugment.triggerReason?.takeIf { it.isNotBlank() }?.let { put("ocr_trigger_reason", it) }
                ocrAugment.engineName?.takeIf { it.isNotBlank() }?.let { put("ocr_engine", it) }
                val blocks = if (ocrBlockLimit != null) {
                    ocrAugment.blocks.take(ocrBlockLimit.coerceAtLeast(0))
                } else {
                    ocrAugment.blocks
                }
                put("ocr_block_count", blocks.size)
                put(
                    "ocr_blocks",
                    buildJsonArray {
                        blocks.forEach { add(pruneOcrBlockToJson(it, textMaxLen = textMaxLen)) }
                    },
                )
                ocrAugment.errorCode?.takeIf { it.isNotBlank() }?.let { put("ocr_error_code", it) }
                if (ocrAugment.suspectedSecureWindow) {
                    put("suspected_secure_window", true)
                    put("black_frame", true)
                }
                ocrAugment.errorMessage?.takeIf { it.isNotBlank() }?.let { put("ocr_error", it) }
            }
        }
    }
}
