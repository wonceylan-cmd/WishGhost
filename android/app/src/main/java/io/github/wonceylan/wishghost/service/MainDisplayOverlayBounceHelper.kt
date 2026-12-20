package io.github.wonceylan.wishghost.service

/**
 * 主屏 Display 0 1x1 透明可聚焦悬浮窗 Focus Bounce 诊断结果（v0.4.24）。
 */
data class MainDisplayOverlayBounceOutcome(
    val overlayType: String = OVERLAY_TYPE_ACCESSIBILITY,
    val triggered: Boolean = true,
    val added: Boolean = false,
    val windowFocused: Boolean? = null,
    val removed: Boolean = false,
    val dwellMs: Long? = null,
    val forceRemoved: Boolean = false,
    val forceRemoveReason: String? = null,
    val error: String? = null,
) {
    val succeeded: Boolean
        get() = triggered && added && removed && error == null

    companion object {
        const val OVERLAY_TYPE_ACCESSIBILITY = "TYPE_ACCESSIBILITY_OVERLAY"
        const val OVERLAY_TYPE_APPLICATION = "TYPE_APPLICATION_OVERLAY"
        const val STRATEGY_MAIN_DISPLAY_OVERLAY_BOUNCE = "main_display_overlay_focus_bounce"
        const val DEFAULT_DWELL_MS = 120L
        const val MIN_DWELL_MS = 100L
        const val MAX_DWELL_MS = 150L
        const val MAX_POST_FOCUS_DWELL_MS = 100L
        const val DEFAULT_MAX_TOTAL_DWELL_MS = 250L
        const val FOCUS_POLL_INTERVAL_MS = 20L
    }
}

data class OverlayAddResult(
    val added: Boolean,
    val session: OverlayWindowSession? = null,
    val error: String? = null,
)

data class OverlayRemoveResult(
    val removed: Boolean,
    val error: String? = null,
)

interface OverlayWindowSession {
    fun hasGainedWindowFocus(): Boolean
    fun remove(): OverlayRemoveResult
}

/**
 * 主屏 Display 0 1x1 透明可聚焦悬浮窗闪现协调器（纯 JVM 可测）：
 * 1. 先检查执行器停用状态；
 * 2. 将停留时长钳位在 100..150ms（默认 120ms）；
 * 3. 添加窗口后无论停留期间发生异常还是线程中断，finally 必然执行移除，绝不留残留窗口。
 */
object MainDisplayOverlayBounceHelper {

    fun clampDwellMs(requestedMs: Long): Long =
        requestedMs.coerceIn(
            MainDisplayOverlayBounceOutcome.MIN_DWELL_MS,
            MainDisplayOverlayBounceOutcome.MAX_DWELL_MS,
        )

    fun flashOverlay(
        overlayType: String = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
        requestedDwellMs: Long = MainDisplayOverlayBounceOutcome.DEFAULT_DWELL_MS,
        isPaused: () -> Boolean,
        addOverlay: () -> OverlayAddResult,
        sleepMs: (Long) -> Unit = { durationMs ->
            if (durationMs > 0L) {
                Thread.sleep(durationMs)
            }
        },
        nowMs: () -> Long = { System.currentTimeMillis() },
        maxPostFocusDwellMs: Long? = null,
        maxTotalDwellMs: Long? = null,
    ): MainDisplayOverlayBounceOutcome {
        if (isPaused()) {
            return MainDisplayOverlayBounceOutcome(
                overlayType = overlayType,
                triggered = false,
                added = false,
                removed = false,
                error = "executor_paused",
            )
        }

        val addResult = try {
            addOverlay()
        } catch (t: Throwable) {
            return MainDisplayOverlayBounceOutcome(
                overlayType = overlayType,
                triggered = true,
                added = false,
                removed = false,
                error = "overlay_add_exception:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
            )
        }

        if (!addResult.added || addResult.session == null) {
            return MainDisplayOverlayBounceOutcome(
                overlayType = overlayType,
                triggered = true,
                added = false,
                removed = false,
                error = addResult.error ?: "overlay_add_failed",
            )
        }

        val session = addResult.session
        val addedAtMs = nowMs()
        val targetDwellMs = clampDwellMs(requestedDwellMs)
        val effectiveMaxTotalDwellMs = maxTotalDwellMs?.coerceAtLeast(1L)
        val effectiveMaxPostFocusDwellMs = maxPostFocusDwellMs?.coerceAtLeast(1L)
        var dwellError: String? = null
        var wasInterrupted = false
        var removeResult = OverlayRemoveResult(removed = false, error = "not_attempted")
        var windowFocused: Boolean? = null
        var forceRemoved = false
        var forceRemoveReason: String? = null

        try {
            if (effectiveMaxPostFocusDwellMs == null && effectiveMaxTotalDwellMs == null) {
                sleepMs(targetDwellMs)
            } else {
                var loopElapsedMs = 0L
                var focusGainedAtMs: Long? = null
                val hardLimitMs = effectiveMaxTotalDwellMs?.let { minOf(targetDwellMs, it) } ?: targetDwellMs
                while (true) {
                    val elapsedFromClock = (nowMs() - addedAtMs).coerceAtLeast(0L)
                    val elapsedMs = maxOf(elapsedFromClock, loopElapsedMs)
                    if (effectiveMaxTotalDwellMs != null && elapsedMs >= effectiveMaxTotalDwellMs) {
                        forceRemoved = true
                        forceRemoveReason = "dwell_timeout_fuse"
                        break
                    }
                    if (effectiveMaxPostFocusDwellMs != null) {
                        val gainedFocus = runCatching { session.hasGainedWindowFocus() }.getOrDefault(false)
                        if (gainedFocus) {
                            windowFocused = true
                            val gainedAt = focusGainedAtMs ?: nowMs().also { focusGainedAtMs = it }
                            val postFocusElapsed = (nowMs() - gainedAt).coerceAtLeast(0L)
                            if (postFocusElapsed >= effectiveMaxPostFocusDwellMs) {
                                forceRemoved = true
                                forceRemoveReason = "post_focus_cap"
                                break
                            }
                        }
                    }
                    if (elapsedMs >= hardLimitMs) {
                        if (effectiveMaxTotalDwellMs != null && hardLimitMs == effectiveMaxTotalDwellMs && effectiveMaxTotalDwellMs < targetDwellMs) {
                            forceRemoved = true
                            forceRemoveReason = "dwell_timeout_fuse"
                        }
                        break
                    }
                    val remainingToHardLimit = (hardLimitMs - elapsedMs).coerceAtLeast(1L)
                    val remainingToPostFocus = if (effectiveMaxPostFocusDwellMs != null && focusGainedAtMs != null) {
                        val postFocusElapsed = (nowMs() - focusGainedAtMs!!).coerceAtLeast(0L)
                        (effectiveMaxPostFocusDwellMs - postFocusElapsed).coerceAtLeast(1L)
                    } else {
                        Long.MAX_VALUE
                    }
                    val stepMs = minOf(
                        MainDisplayOverlayBounceOutcome.FOCUS_POLL_INTERVAL_MS,
                        remainingToHardLimit,
                        remainingToPostFocus,
                    ).coerceAtLeast(1L)
                    sleepMs(stepMs)
                    loopElapsedMs += stepMs
                }
            }
        } catch (ie: InterruptedException) {
            wasInterrupted = true
            dwellError = "overlay_dwell_interrupted"
        } catch (t: Throwable) {
            dwellError = "overlay_dwell_exception:${t.javaClass.simpleName}:${t.message ?: "unknown"}"
        } finally {
            windowFocused = runCatching { session.hasGainedWindowFocus() }.getOrNull() ?: windowFocused
            removeResult = try {
                session.remove()
            } catch (t: Throwable) {
                OverlayRemoveResult(
                    removed = false,
                    error = "overlay_remove_exception:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
                )
            }
            if (wasInterrupted) {
                Thread.currentThread().interrupt()
            }
        }

        val actualDwellMs = (nowMs() - addedAtMs).coerceAtLeast(0L)
        val combinedError = listOfNotNull(
            dwellError,
            if (!removeResult.removed) (removeResult.error ?: "overlay_remove_failed") else removeResult.error,
        ).takeIf { it.isNotEmpty() }?.joinToString("; ")

        return MainDisplayOverlayBounceOutcome(
            overlayType = overlayType,
            triggered = true,
            added = true,
            windowFocused = windowFocused,
            removed = removeResult.removed,
            dwellMs = actualDwellMs,
            forceRemoved = forceRemoved,
            forceRemoveReason = forceRemoveReason,
            error = combinedError,
        )
    }
}
