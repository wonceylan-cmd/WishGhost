package io.github.wonceylan.wishghost.service

/**
 * 线程级短生命周期上下文：用于 program.run 在 expect 轮询校验通过后，
 * 让紧接着的单个 step action 复用刚校验过的界面树，避免重复采集。
 *
 * 保守回退条件（任一满足即视为不可复用，回退到实时重采）：
 * - displayId 不匹配；
 * - 树超过短有效期（默认 3_000ms）；
 * - 期间收到界面变化事件（UiSnapshotRegistry 标记已失效）；
 * - 前台包名 / Activity 类名变化；
 * - 树被截断（truncated=true）导致节点可能不完整。
 */
object ExpectTreeReuseContext {

    const val DEFAULT_REUSE_TTL_MS = UiSnapshotRegistry.DEFAULT_COORD_TAP_SNAPSHOT_TTL_MS

    data class VerifiedTreeEntry(
        val displayId: Int,
        val payload: UiTreePayload,
        val capturedAtMs: Long,
        val ttlMs: Long,
        val snapshotRegistry: UiSnapshotRegistry?,
        val nowMsProvider: () -> Long,
        val expectedPackageName: String?,
        val expectedActivityClassName: String?,
    )

    private val currentEntry = ThreadLocal<VerifiedTreeEntry?>()

    fun <T> withVerifiedTree(
        displayId: Int,
        payload: UiTreePayload,
        capturedAtMs: Long,
        snapshotRegistry: UiSnapshotRegistry? = ExecutorRuntimeState.uiSnapshotRegistry,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
        ttlMs: Long = DEFAULT_REUSE_TTL_MS,
        block: () -> T,
    ): T {
        val annotated = if (payload.fingerprint.isBlank()) {
            UiSnapshotProcessor.annotateTree(payload, capturedAtMs)
        } else {
            payload.copy(snapshotTsMs = capturedAtMs)
        }
        snapshotRegistry?.recordSnapshot(
            displayId = displayId,
            payload = annotated,
            capturedAtMs = capturedAtMs,
        )
        val entry = VerifiedTreeEntry(
            displayId = displayId,
            payload = annotated,
            capturedAtMs = capturedAtMs,
            ttlMs = ttlMs,
            snapshotRegistry = snapshotRegistry,
            nowMsProvider = nowMsProvider,
            expectedPackageName = annotated.packageName?.trim()?.takeIf { it.isNotEmpty() },
            expectedActivityClassName = annotated.activityClassName?.trim()?.takeIf { it.isNotEmpty() },
        )
        val previous = currentEntry.get()
        currentEntry.set(entry)
        return try {
            block()
        } finally {
            if (previous != null) {
                currentEntry.set(previous)
            } else {
                currentEntry.remove()
            }
        }
    }

    fun getFreshTree(
        displayId: Int,
        expectedPackageName: String? = null,
        expectedActivityClassName: String? = null,
    ): UiTreePayload? {
        val entry = currentEntry.get() ?: return null
        if (entry.displayId != displayId) return null
        if (entry.payload.truncated) return null
        val nowMs = entry.nowMsProvider()
        val ageMs = nowMs - entry.capturedAtMs
        if (ageMs < 0L || ageMs > entry.ttlMs) return null
        if (entry.snapshotRegistry?.isSnapshotInvalidated(displayId, entry.capturedAtMs) == true) {
            return null
        }
        val normPkg = expectedPackageName?.trim()?.takeIf { it.isNotEmpty() }
        if (normPkg != null && normPkg != entry.expectedPackageName) {
            return null
        }
        val normCls = expectedActivityClassName?.trim()?.takeIf { it.isNotEmpty() }
        if (normCls != null && entry.expectedActivityClassName != null && normCls != entry.expectedActivityClassName) {
            return null
        }
        return entry.payload
    }
}
