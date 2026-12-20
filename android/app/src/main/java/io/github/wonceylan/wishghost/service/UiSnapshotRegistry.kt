package io.github.wonceylan.wishghost.service

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.security.MessageDigest

@Serializable
data class RemovedUiElement(
    val ref: String,
    @SerialName("view_id") val viewId: String? = null,
    val text: String? = null,
    @SerialName("content_description") val contentDescription: String? = null,
    @SerialName("class_name") val className: String? = null,
    val bounds: UiBounds,
)

@Serializable
data class ChangedUiElement(
    val ref: String,
    val node: UiNodeSnapshot,
    @SerialName("changed_fields") val changedFields: List<String>,
)

@Serializable
data class UiTreeDiffPayload(
    @SerialName("added_count") val addedCount: Int,
    @SerialName("removed_count") val removedCount: Int,
    @SerialName("changed_count") val changedCount: Int,
    val added: List<UiNodeSnapshot>,
    val removed: List<RemovedUiElement>,
    val changed: List<ChangedUiElement>,
)

data class DisplayUiSnapshot(
    val displayId: Int,
    val fingerprint: String,
    val capturedAtMs: Long,
    val payload: UiTreePayload,
    val nodesByRef: Map<String, UiNodeSnapshot>,
)

data class UiTreeQueryResult(
    val unchanged: Boolean,
    val diffMode: String,
    val payload: UiTreePayload,
    val previousFingerprint: String?,
    val diff: UiTreeDiffPayload?,
)

sealed class CoordSnapshotLookupResult {
    data class Fresh(val snapshot: DisplayUiSnapshot) : CoordSnapshotLookupResult()
    data class FallbackRequired(val reason: String) : CoordSnapshotLookupResult()
}

sealed class RefLookupResult {
    data class Resolved(
        val snapshot: DisplayUiSnapshot,
        val cachedNode: UiNodeSnapshot,
        val expectedFingerprint: String,
    ) : RefLookupResult()

    data class Expired(
        val message: String,
        val ageMs: Long? = null,
    ) : RefLookupResult()

    data class NotFound(
        val message: String,
    ) : RefLookupResult()
}

/**
 * 纯 Kotlin 元素稳定编号（ref）、屏幕结构指纹（fingerprint）与增量 Diff 计算器。
 *
 * 设计要点：
 * - 为可交互或有可见语义内容的节点分配稳定 ref（e_<8位SHA256>），位置按 16px 网格量化以提升跨次稳定性；
 * - 同屏出现完全相同特征的兄弟元素时，自动追加 #2/#3 消歧；
 * - 屏幕 fingerprint 对包名、Activity、截断状态与全量节点结构做 SHA-256（fp_<16位>），任何可见/交互变化均可检出；
 * - 所有输入均基于已脱敏的 UiNodeSnapshot，绝不接触明文密码或验证码。
 */
object UiSnapshotProcessor {

    const val REF_PREFIX = "e_"
    const val FINGERPRINT_PREFIX = "fp_"
    const val POSITION_GRID_PX = 16
    private const val FIELD_SEP = "\u001F"
    private const val RECORD_SEP = "\u001E"

    fun hasValidBounds(bounds: UiBounds): Boolean {
        return bounds.left < bounds.right && bounds.top < bounds.bottom
    }

    fun isEligibleForRef(node: UiNodeSnapshot): Boolean {
        if (node.clickable || node.editable) return true
        if (!hasValidBounds(node.bounds)) return false
        return !node.text.isNullOrBlank() ||
            !node.contentDescription.isNullOrBlank() ||
            !node.viewId.isNullOrBlank()
    }

    fun computeBaseRef(packageName: String?, node: UiNodeSnapshot): String {
        val shortClass = node.className?.substringAfterLast('.').orEmpty()
        val width = (node.bounds.right - node.bounds.left).coerceAtLeast(0)
        val height = (node.bounds.bottom - node.bounds.top).coerceAtLeast(0)
        val posBucket = "${node.bounds.left / POSITION_GRID_PX},${node.bounds.top / POSITION_GRID_PX},${width / POSITION_GRID_PX}x${height / POSITION_GRID_PX}"
        val flags = "${if (node.clickable) 1 else 0}${if (node.editable) 1 else 0}"

        val canonical = buildString(128) {
            append(packageName.orEmpty()).append(FIELD_SEP)
            append(node.viewId.orEmpty()).append(FIELD_SEP)
            append(node.text.orEmpty()).append(FIELD_SEP)
            append(node.contentDescription.orEmpty()).append(FIELD_SEP)
            append(shortClass).append(FIELD_SEP)
            append(posBucket).append(FIELD_SEP)
            append(flags)
        }
        return REF_PREFIX + sha256Hex(canonical).substring(0, 8)
    }

    fun computeFingerprint(
        packageName: String?,
        activityClassName: String?,
        truncated: Boolean,
        nodes: List<UiNodeSnapshot>,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val header = buildString(128) {
            append("v1").append(FIELD_SEP)
            append(packageName.orEmpty()).append(FIELD_SEP)
            append(activityClassName.orEmpty()).append(FIELD_SEP)
            append(if (truncated) "1" else "0").append(FIELD_SEP)
            append(nodes.size).append(RECORD_SEP)
        }
        digest.update(header.toByteArray(Charsets.UTF_8))

        for (node in nodes) {
            val row = buildString(160) {
                append(node.index).append(FIELD_SEP)
                append(node.parentIndex).append(FIELD_SEP)
                append(node.ref.orEmpty()).append(FIELD_SEP)
                append(node.className.orEmpty()).append(FIELD_SEP)
                append(node.viewId.orEmpty()).append(FIELD_SEP)
                append(node.text.orEmpty()).append(FIELD_SEP)
                append(node.contentDescription.orEmpty()).append(FIELD_SEP)
                append(node.bounds.left).append(',')
                append(node.bounds.top).append(',')
                append(node.bounds.right).append(',')
                append(node.bounds.bottom).append(FIELD_SEP)
                append(if (node.clickable) '1' else '0')
                append(if (node.editable) '1' else '0')
                append(if (node.password) '1' else '0')
                append(if (node.redacted) '1' else '0')
                append(RECORD_SEP)
            }
            digest.update(row.toByteArray(Charsets.UTF_8))
        }
        return FINGERPRINT_PREFIX + bytesToHex(digest.digest()).substring(0, 16)
    }

    fun annotateTree(
        payload: UiTreePayload,
        capturedAtMs: Long = System.currentTimeMillis(),
    ): UiTreePayload {
        val seenCounts = HashMap<String, Int>(payload.nodes.size)
        var refCount = 0
        val annotatedNodes = payload.nodes.map { node ->
            if (!isEligibleForRef(node)) {
                if (node.ref == null) node else node.copy(ref = null)
            } else {
                val baseRef = computeBaseRef(payload.packageName, node)
                val occurrence = (seenCounts[baseRef] ?: 0) + 1
                seenCounts[baseRef] = occurrence
                val finalRef = if (occurrence == 1) baseRef else "$baseRef#$occurrence"
                refCount++
                node.copy(ref = finalRef)
            }
        }
        val fingerprint = computeFingerprint(
            packageName = payload.packageName,
            activityClassName = payload.activityClassName,
            truncated = payload.truncated,
            nodes = annotatedNodes,
        )
        return payload.copy(
            nodes = annotatedNodes,
            fingerprint = fingerprint,
            refCount = refCount,
            snapshotTsMs = capturedAtMs,
        )
    }

    fun computeDiff(
        baseline: UiTreePayload,
        current: UiTreePayload,
    ): UiTreeDiffPayload {
        val baselineByRef = LinkedHashMap<String, UiNodeSnapshot>()
        for (node in baseline.nodes) {
            val r = node.ref ?: continue
            baselineByRef[r] = node
        }
        val currentByRef = LinkedHashMap<String, UiNodeSnapshot>()
        for (node in current.nodes) {
            val r = node.ref ?: continue
            currentByRef[r] = node
        }

        val added = ArrayList<UiNodeSnapshot>()
        val changed = ArrayList<ChangedUiElement>()
        val removed = ArrayList<RemovedUiElement>()

        for ((ref, curNode) in currentByRef) {
            val oldNode = baselineByRef[ref]
            if (oldNode == null) {
                added.add(curNode)
            } else {
                val diffs = diffNodeFields(oldNode, curNode)
                if (diffs.isNotEmpty()) {
                    changed.add(
                        ChangedUiElement(
                            ref = ref,
                            node = curNode,
                            changedFields = diffs,
                        ),
                    )
                }
            }
        }

        for ((ref, oldNode) in baselineByRef) {
            if (!currentByRef.containsKey(ref)) {
                removed.add(
                    RemovedUiElement(
                        ref = ref,
                        viewId = oldNode.viewId,
                        text = oldNode.text,
                        contentDescription = oldNode.contentDescription,
                        className = oldNode.className,
                        bounds = oldNode.bounds,
                    ),
                )
            }
        }

        return UiTreeDiffPayload(
            addedCount = added.size,
            removedCount = removed.size,
            changedCount = changed.size,
            added = added,
            removed = removed,
            changed = changed,
        )
    }

    private fun diffNodeFields(oldNode: UiNodeSnapshot, newNode: UiNodeSnapshot): List<String> {
        val fields = ArrayList<String>(4)
        if (oldNode.text != newNode.text) fields.add("text")
        if (oldNode.contentDescription != newNode.contentDescription) fields.add("content_description")
        if (oldNode.bounds != newNode.bounds) fields.add("bounds")
        if (oldNode.clickable != newNode.clickable) fields.add("clickable")
        if (oldNode.editable != newNode.editable) fields.add("editable")
        if (oldNode.viewId != newNode.viewId) fields.add("view_id")
        if (oldNode.className != newNode.className) fields.add("class_name")
        if (oldNode.password != newNode.password) fields.add("password")
        if (oldNode.redacted != newNode.redacted) fields.add("redacted")
        return fields
    }

    private fun sha256Hex(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return bytesToHex(bytes)
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }
}

/**
 * 按 displayId 隔离的界面树快照注册表（主屏 displayId=0，虚拟屏 displayId>0）：
 * - 缓存每个屏幕最新快照及有限历史快照，用于增量 diff 与 tap by ref 的 TTL/指纹校验；
 * - 线程安全，支持测试注入时钟。
 */
class UiSnapshotRegistry(
    private val refTtlMs: Long = DEFAULT_REF_TTL_MS,
    private val maxHistoryPerDisplay: Int = DEFAULT_MAX_HISTORY_PER_DISPLAY,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val coordTapSnapshotTtlMs: Long = DEFAULT_COORD_TAP_SNAPSHOT_TTL_MS,
) {
    private class DisplayBucket(maxHistory: Int) {
        var latest: DisplayUiSnapshot? = null
        var lastUiChangedAtMs: Long = 0L
        var invalidatedSinceLastCapture: Boolean = false
        var lastUiChangePackage: String? = null
        val history: LinkedHashMap<String, DisplayUiSnapshot> =
            object : LinkedHashMap<String, DisplayUiSnapshot>(maxHistory + 2, 0.75f, true) {
                override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, DisplayUiSnapshot>?): Boolean {
                    return size > maxHistory
                }
            }
    }

    private val lock = Any()
    private val buckets = HashMap<Int, DisplayBucket>()

    fun recordSnapshot(
        displayId: Int,
        payload: UiTreePayload,
        capturedAtMs: Long = nowMsProvider(),
    ): DisplayUiSnapshot {
        val annotated = if (payload.fingerprint.isBlank()) {
            UiSnapshotProcessor.annotateTree(payload, capturedAtMs)
        } else {
            payload.copy(snapshotTsMs = capturedAtMs)
        }
        val nodesByRef = LinkedHashMap<String, UiNodeSnapshot>(annotated.refCount.coerceAtLeast(8))
        for (node in annotated.nodes) {
            val r = node.ref ?: continue
            nodesByRef[r] = node
        }
        val snapshot = DisplayUiSnapshot(
            displayId = displayId,
            fingerprint = annotated.fingerprint,
            capturedAtMs = annotated.snapshotTsMs,
            payload = annotated,
            nodesByRef = nodesByRef,
        )
        synchronized(lock) {
            val bucket = buckets.getOrPut(displayId) { DisplayBucket(maxHistoryPerDisplay) }
            bucket.latest = snapshot
            bucket.history[snapshot.fingerprint] = snapshot
            if (capturedAtMs >= bucket.lastUiChangedAtMs) {
                bucket.invalidatedSinceLastCapture = false
                bucket.lastUiChangePackage = annotated.packageName?.trim()?.takeIf { it.isNotEmpty() }
            }
        }
        return snapshot
    }

    /**
     * 接收无障碍界面变化事件（TYPE_WINDOW_STATE_CHANGED / TYPE_WINDOW_CONTENT_CHANGED），
     * 立即使对应 displayId 的坐标点按/expect 复用快照失效。
     */
    fun notifyUiChanged(
        displayId: Int,
        eventType: Int? = null,
        packageName: String? = null,
        timestampMs: Long = nowMsProvider(),
    ) {
        if (displayId < 0) return
        synchronized(lock) {
            val bucket = buckets.getOrPut(displayId) { DisplayBucket(maxHistoryPerDisplay) }
            bucket.invalidatedSinceLastCapture = true
            if (timestampMs > bucket.lastUiChangedAtMs) {
                bucket.lastUiChangedAtMs = timestampMs
            }
            val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() }
            if (pkg != null) {
                bucket.lastUiChangePackage = pkg
            }
        }
    }

    fun isSnapshotInvalidated(displayId: Int, capturedAtMs: Long): Boolean = synchronized(lock) {
        val bucket = buckets[displayId] ?: return@synchronized false
        bucket.invalidatedSinceLastCapture || bucket.lastUiChangedAtMs > capturedAtMs
    }

    fun resolveFreshSnapshotForCoords(
        displayId: Int,
        expectedPackageName: String? = null,
        expectedActivityClassName: String? = null,
        nowMs: Long = nowMsProvider(),
        maxAgeMs: Long = coordTapSnapshotTtlMs,
    ): CoordSnapshotLookupResult {
        val normExpectedPkg = expectedPackageName?.trim()?.takeIf { it.isNotEmpty() }
        val normExpectedCls = expectedActivityClassName?.trim()?.takeIf { it.isNotEmpty() }
        synchronized(lock) {
            val bucket = buckets[displayId]
                ?: return CoordSnapshotLookupResult.FallbackRequired("missing_snapshot")
            val latest = bucket.latest
                ?: return CoordSnapshotLookupResult.FallbackRequired("missing_snapshot")
            if (bucket.invalidatedSinceLastCapture || bucket.lastUiChangedAtMs > latest.capturedAtMs) {
                return CoordSnapshotLookupResult.FallbackRequired("ui_changed_since_snapshot")
            }
            val ageMs = nowMs - latest.capturedAtMs
            if (ageMs < 0L || ageMs > maxAgeMs) {
                return CoordSnapshotLookupResult.FallbackRequired("snapshot_expired")
            }
            if (latest.payload.truncated) {
                return CoordSnapshotLookupResult.FallbackRequired("snapshot_truncated")
            }
            val snapPkg = latest.payload.packageName?.trim()?.takeIf { it.isNotEmpty() }
            if (normExpectedPkg != null && snapPkg != normExpectedPkg) {
                return CoordSnapshotLookupResult.FallbackRequired("package_mismatch")
            }
            val lastEventPkg = bucket.lastUiChangePackage
            if (lastEventPkg != null && snapPkg != null && lastEventPkg != snapPkg) {
                return CoordSnapshotLookupResult.FallbackRequired("event_package_mismatch")
            }
            val snapCls = latest.payload.activityClassName?.trim()?.takeIf { it.isNotEmpty() }
            if (normExpectedCls != null && snapCls != null && normExpectedCls != snapCls) {
                return CoordSnapshotLookupResult.FallbackRequired("activity_mismatch")
            }
            return CoordSnapshotLookupResult.Fresh(latest)
        }
    }

    fun recordAndBuildTreeResult(
        displayId: Int,
        rawPayload: UiTreePayload,
        sinceFingerprint: String? = null,
        diffRequested: Boolean = false,
        capturedAtMs: Long = nowMsProvider(),
    ): UiTreeQueryResult {
        val normalizedSince = sinceFingerprint?.trim()?.takeIf { it.isNotEmpty() }
        val wantDiff = normalizedSince != null || diffRequested

        val baselinePair: Pair<String?, DisplayUiSnapshot?> = synchronized(lock) {
            if (!wantDiff) {
                null to null
            } else {
                val bucket = buckets[displayId]
                if (normalizedSince != null) {
                    normalizedSince to bucket?.history?.get(normalizedSince)
                } else {
                    val latest = bucket?.latest
                    latest?.fingerprint to latest
                }
            }
        }

        val currentSnapshot = recordSnapshot(
            displayId = displayId,
            payload = rawPayload,
            capturedAtMs = capturedAtMs,
        )

        val (baselineFp, baselineSnapshot) = baselinePair
        if (!wantDiff || baselineFp == null) {
            return UiTreeQueryResult(
                unchanged = false,
                diffMode = DIFF_MODE_FULL,
                payload = currentSnapshot.payload,
                previousFingerprint = null,
                diff = null,
            )
        }

        if (currentSnapshot.fingerprint == baselineFp) {
            return UiTreeQueryResult(
                unchanged = true,
                diffMode = DIFF_MODE_UNCHANGED,
                payload = currentSnapshot.payload,
                previousFingerprint = baselineFp,
                diff = null,
            )
        }

        if (baselineSnapshot != null) {
            val diff = UiSnapshotProcessor.computeDiff(
                baseline = baselineSnapshot.payload,
                current = currentSnapshot.payload,
            )
            return UiTreeQueryResult(
                unchanged = false,
                diffMode = DIFF_MODE_DELTA,
                payload = currentSnapshot.payload,
                previousFingerprint = baselineFp,
                diff = diff,
            )
        }

        return UiTreeQueryResult(
            unchanged = false,
            diffMode = DIFF_MODE_FULL,
            payload = currentSnapshot.payload,
            previousFingerprint = baselineFp,
            diff = null,
        )
    }

    fun resolveRefForTap(
        displayId: Int,
        ref: String,
        callerFingerprint: String? = null,
        nowMs: Long = nowMsProvider(),
    ): RefLookupResult {
        val normalizedRef = ref.trim()
        val normalizedFp = callerFingerprint?.trim()?.takeIf { it.isNotEmpty() }
        val treeAction = if (displayId == DEFAULT_DISPLAY_ID) "ui.tree" else "display.tree"

        synchronized(lock) {
            val bucket = buckets[displayId]
            val latest = bucket?.latest
                ?: return RefLookupResult.Expired(
                    message = "displayId=$displayId 尚无可用界面快照或 ref 已过期，请重新调用 $treeAction",
                )

            if (normalizedFp != null) {
                val matchedSnap = bucket.history[normalizedFp]
                if (matchedSnap != null) {
                    val ageMs = nowMs - matchedSnap.capturedAtMs
                    if (ageMs > refTtlMs) {
                        return RefLookupResult.Expired(
                            message = "元素 ref($normalizedRef) 对应快照已过期（${ageMs / 1000L}s > ${refTtlMs / 1000L}s），请重新调用 $treeAction",
                            ageMs = ageMs,
                        )
                    }
                    val node = matchedSnap.nodesByRef[normalizedRef]
                        ?: return RefLookupResult.NotFound(
                            message = "快照 $normalizedFp 中未找到元素 ref=$normalizedRef",
                        )
                    return RefLookupResult.Resolved(
                        snapshot = matchedSnap,
                        cachedNode = node,
                        expectedFingerprint = normalizedFp,
                    )
                }

                // 未在历史缓存中找到 callerFingerprint：若最新快照也已过期则返回过期，否则若最新快照存在该 ref，交由后续实时指纹比对返回 ERR_SCREEN_CHANGED
                val latestAgeMs = nowMs - latest.capturedAtMs
                if (latestAgeMs > refTtlMs) {
                    return RefLookupResult.Expired(
                        message = "元素 ref($normalizedRef) 对应快照已过期，请重新调用 $treeAction",
                        ageMs = latestAgeMs,
                    )
                }
                val fallbackNode = latest.nodesByRef[normalizedRef]
                if (fallbackNode != null) {
                    return RefLookupResult.Resolved(
                        snapshot = latest,
                        cachedNode = fallbackNode,
                        expectedFingerprint = normalizedFp,
                    )
                }
                return RefLookupResult.Expired(
                    message = "指定指纹 $normalizedFp 不存在或已过期，请重新调用 $treeAction",
                )
            }

            val ageMs = nowMs - latest.capturedAtMs
            if (ageMs > refTtlMs) {
                return RefLookupResult.Expired(
                    message = "元素 ref($normalizedRef) 已超过 ${refTtlMs / 1000L}s 有效期（已过 ${ageMs / 1000L}s），请重新调用 $treeAction",
                    ageMs = ageMs,
                )
            }
            val node = latest.nodesByRef[normalizedRef]
                ?: return RefLookupResult.NotFound(
                    message = "displayId=$displayId 当前快照中未找到元素 ref=$normalizedRef，请重新调用 $treeAction",
                )
            return RefLookupResult.Resolved(
                snapshot = latest,
                cachedNode = node,
                expectedFingerprint = latest.fingerprint,
            )
        }
    }

    fun getLatestSnapshot(displayId: Int): DisplayUiSnapshot? = synchronized(lock) {
        buckets[displayId]?.latest
    }

    fun clearDisplay(displayId: Int) {
        synchronized(lock) {
            buckets.remove(displayId)
        }
    }

    fun clearVirtualDisplays(): Int {
        synchronized(lock) {
            val before = buckets.size
            buckets.keys.removeIf { it > DEFAULT_DISPLAY_ID }
            return before - buckets.size
        }
    }

    fun clearAll() {
        synchronized(lock) {
            buckets.clear()
        }
    }

    companion object {
        const val DEFAULT_DISPLAY_ID = 0
        const val DEFAULT_REF_TTL_MS = 120_000L
        const val DEFAULT_COORD_TAP_SNAPSHOT_TTL_MS = 3_000L
        const val DEFAULT_MAX_HISTORY_PER_DISPLAY = 8
        const val DIFF_MODE_FULL = "full"
        const val DIFF_MODE_UNCHANGED = "unchanged"
        const val DIFF_MODE_DELTA = "delta"
    }
}
