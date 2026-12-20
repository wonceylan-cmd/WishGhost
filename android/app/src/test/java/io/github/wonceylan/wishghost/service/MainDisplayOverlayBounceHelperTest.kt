package io.github.wonceylan.wishghost.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MainDisplayOverlayBounceHelperTest {

    @Test
    fun `clampDwellMs restricts dwell duration to 100-150ms`() {
        assertEquals(100L, MainDisplayOverlayBounceHelper.clampDwellMs(0L))
        assertEquals(100L, MainDisplayOverlayBounceHelper.clampDwellMs(80L))
        assertEquals(120L, MainDisplayOverlayBounceHelper.clampDwellMs(120L))
        assertEquals(150L, MainDisplayOverlayBounceHelper.clampDwellMs(150L))
        assertEquals(150L, MainDisplayOverlayBounceHelper.clampDwellMs(500L))
    }

    @Test
    fun `flashOverlay adds, dwells 120ms, tracks window focus, and removes reliably`() {
        var now = 10_000L
        var removedCount = 0
        val sleepCalls = mutableListOf<Long>()

        val outcome = MainDisplayOverlayBounceHelper.flashOverlay(
            isPaused = { false },
            addOverlay = {
                OverlayAddResult(
                    added = true,
                    session = object : OverlayWindowSession {
                        override fun hasGainedWindowFocus(): Boolean = true
                        override fun remove(): OverlayRemoveResult {
                            removedCount++
                            return OverlayRemoveResult(removed = true)
                        }
                    },
                )
            },
            sleepMs = { dt ->
                sleepCalls += dt
                now += dt
            },
            nowMs = { now },
        )

        assertTrue(outcome.triggered)
        assertTrue(outcome.added)
        assertEquals(true, outcome.windowFocused)
        assertTrue(outcome.removed)
        assertTrue(outcome.succeeded)
        assertEquals(120L, outcome.dwellMs)
        assertEquals(listOf(120L), sleepCalls)
        assertEquals(1, removedCount)
        assertNull(outcome.error)
    }

    @Test
    fun `flashOverlay refuses when paused without adding window`() {
        var addCalled = false
        val outcome = MainDisplayOverlayBounceHelper.flashOverlay(
            isPaused = { true },
            addOverlay = {
                addCalled = true
                OverlayAddResult(added = true)
            },
        )
        assertFalse(addCalled)
        assertFalse(outcome.triggered)
        assertFalse(outcome.added)
        assertFalse(outcome.removed)
        assertFalse(outcome.succeeded)
        assertEquals("executor_paused", outcome.error)
    }

    @Test
    fun `flashOverlay always removes window in finally when dwell throws or is interrupted`() {
        var now = 20_000L
        var removedCount = 0
        val runtimeExOutcome = MainDisplayOverlayBounceHelper.flashOverlay(
            requestedDwellMs = 130L,
            isPaused = { false },
            addOverlay = {
                OverlayAddResult(
                    added = true,
                    session = object : OverlayWindowSession {
                        override fun hasGainedWindowFocus(): Boolean = false
                        override fun remove(): OverlayRemoveResult {
                            removedCount++
                            return OverlayRemoveResult(removed = true)
                        }
                    },
                )
            },
            sleepMs = {
                now += 35L
                throw IllegalStateException("dwell_boom")
            },
            nowMs = { now },
        )
        assertEquals(1, removedCount)
        assertTrue(runtimeExOutcome.added)
        assertTrue(runtimeExOutcome.removed)
        assertFalse(runtimeExOutcome.succeeded)
        assertEquals(35L, runtimeExOutcome.dwellMs)
        assertTrue(runtimeExOutcome.error.orEmpty().contains("dwell_boom"))

        var removedOnInterrupt = 0
        try {
            val interruptOutcome = MainDisplayOverlayBounceHelper.flashOverlay(
                isPaused = { false },
                addOverlay = {
                    OverlayAddResult(
                        added = true,
                        session = object : OverlayWindowSession {
                            override fun hasGainedWindowFocus(): Boolean = true
                            override fun remove(): OverlayRemoveResult {
                                removedOnInterrupt++
                                return OverlayRemoveResult(removed = true)
                            }
                        },
                    )
                },
                sleepMs = { throw InterruptedException("stop") },
                nowMs = { now },
            )
            assertEquals(1, removedOnInterrupt)
            assertTrue(interruptOutcome.removed)
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals("overlay_dwell_interrupted", interruptOutcome.error)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `flashOverlay reports add or remove failures explicitly`() {
        val addFail = MainDisplayOverlayBounceHelper.flashOverlay(
            isPaused = { false },
            addOverlay = { throw SecurityException("denied") },
        )
        assertFalse(addFail.added)
        assertFalse(addFail.removed)
        assertTrue(addFail.error.orEmpty().contains("SecurityException"))

        val removeFail = MainDisplayOverlayBounceHelper.flashOverlay(
            isPaused = { false },
            addOverlay = {
                OverlayAddResult(
                    added = true,
                    session = object : OverlayWindowSession {
                        override fun hasGainedWindowFocus(): Boolean = true
                        override fun remove(): OverlayRemoveResult =
                            OverlayRemoveResult(removed = false, error = "remove_timeout")
                    },
                )
            },
            sleepMs = {},
        )
        assertTrue(removeFail.added)
        assertFalse(removeFail.removed)
        assertFalse(removeFail.succeeded)
        assertEquals("remove_timeout", removeFail.error)
    }

    @Test
    fun `flashOverlay enforces maxPostFocusDwellMs 100ms forced removal and timeout fuse in finally`() {
        var now = 30_000L
        var removedCount = 0
        val sleepSteps = mutableListOf<Long>()

        // 1. 拿焦点后 100ms 内强制移除：requestedDwellMs=150，但 20ms 时拿到焦点，120ms 时（拿焦点后 100ms）必须立即强制移除
        val postFocusOutcome = MainDisplayOverlayBounceHelper.flashOverlay(
            requestedDwellMs = 150L,
            maxPostFocusDwellMs = 100L,
            isPaused = { false },
            addOverlay = {
                OverlayAddResult(
                    added = true,
                    session = object : OverlayWindowSession {
                        override fun hasGainedWindowFocus(): Boolean = (now - 30_000L) >= 20L
                        override fun remove(): OverlayRemoveResult {
                            removedCount++
                            return OverlayRemoveResult(removed = true)
                        }
                    },
                )
            },
            sleepMs = { dt ->
                sleepSteps += dt
                now += dt
            },
            nowMs = { now },
        )

        assertTrue(postFocusOutcome.succeeded)
        assertTrue(postFocusOutcome.removed)
        assertEquals(true, postFocusOutcome.windowFocused)
        assertTrue(postFocusOutcome.forceRemoved)
        assertEquals("post_focus_cap", postFocusOutcome.forceRemoveReason)
        assertEquals(120L, postFocusOutcome.dwellMs)
        assertEquals(1, removedCount)
        assertTrue(sleepSteps.sum() <= 120L)

        // 2. 超时熔断：maxTotalDwellMs=100 截断 requestedDwellMs=150 并确保移除
        var fuseNow = 40_000L
        var fuseRemoved = 0
        val fuseOutcome = MainDisplayOverlayBounceHelper.flashOverlay(
            requestedDwellMs = 150L,
            maxTotalDwellMs = 100L,
            isPaused = { false },
            addOverlay = {
                OverlayAddResult(
                    added = true,
                    session = object : OverlayWindowSession {
                        override fun hasGainedWindowFocus(): Boolean = false
                        override fun remove(): OverlayRemoveResult {
                            fuseRemoved++
                            return OverlayRemoveResult(removed = true)
                        }
                    },
                )
            },
            sleepMs = { dt -> fuseNow += dt },
            nowMs = { fuseNow },
        )

        assertTrue(fuseOutcome.succeeded)
        assertTrue(fuseOutcome.removed)
        assertTrue(fuseOutcome.forceRemoved)
        assertEquals("dwell_timeout_fuse", fuseOutcome.forceRemoveReason)
        assertEquals(100L, fuseOutcome.dwellMs)
        assertEquals(1, fuseRemoved)
    }
}
