package io.github.wonceylan.wishghost.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FollowModePolicyTest {

    @Test
    fun `follow mode targets com_facebook_aura with 30m timeout and 1m check interval`() {
        assertEquals("com.facebook.aura", FollowModePolicy.MUSE_PACKAGE_NAME)
        assertEquals(1_800_000L, FollowModePolicy.FOLLOW_SLEEP_TIMEOUT_MS)
        assertEquals(60_000L, FollowModePolicy.FOLLOW_CHECK_INTERVAL_MS)
        assertTrue(FollowModePolicy.isMusePackage("com.facebook.aura"))
        assertFalse(FollowModePolicy.isMusePackage("io.github.wonceylan.wishghost"))
        assertFalse(FollowModePolicy.isMusePackage(null))
    }

    @Test
    fun `wake on muse foreground respects user pause priority`() {
        assertFalse(
            FollowModePolicy.shouldWakeOnMuseForeground(
                isPaused = true,
                isServiceRunning = false,
                followModeState = FollowModeState.PAUSED,
            ),
        )
        assertTrue(
            FollowModePolicy.shouldWakeOnMuseForeground(
                isPaused = false,
                isServiceRunning = false,
                followModeState = FollowModeState.SLEEPING,
            ),
        )
        assertTrue(
            FollowModePolicy.shouldWakeOnMuseForeground(
                isPaused = false,
                isServiceRunning = true,
                followModeState = FollowModeState.SLEEPING,
            ),
        )
        assertFalse(
            FollowModePolicy.shouldWakeOnMuseForeground(
                isPaused = false,
                isServiceRunning = true,
                followModeState = FollowModeState.STANDBY,
            ),
        )
    }

    @Test
    fun `follow sleep triggers only after 30 minutes idle without active task or pause`() {
        val base = 1_700_000_000_000L
        // Exactly 30 minutes -> not yet exceeded
        assertFalse(
            FollowModePolicy.shouldEnterFollowSleep(
                nowMs = base + FollowModePolicy.FOLLOW_SLEEP_TIMEOUT_MS,
                lastMuseSeenMs = base,
                standbyStartedAtMs = base,
                isPaused = false,
                isTaskExecuting = false,
            ),
        )
        // Over 30 minutes and idle -> enters sleep
        assertTrue(
            FollowModePolicy.shouldEnterFollowSleep(
                nowMs = base + FollowModePolicy.FOLLOW_SLEEP_TIMEOUT_MS + 1L,
                lastMuseSeenMs = base,
                standbyStartedAtMs = base,
                isPaused = false,
                isTaskExecuting = false,
            ),
        )
        // Task executing -> must not sleep
        assertFalse(
            FollowModePolicy.shouldEnterFollowSleep(
                nowMs = base + FollowModePolicy.FOLLOW_SLEEP_TIMEOUT_MS + 60_000L,
                lastMuseSeenMs = base,
                standbyStartedAtMs = base,
                isPaused = false,
                isTaskExecuting = true,
            ),
        )
        // Active virtual display -> must not sleep
        assertFalse(
            FollowModePolicy.shouldEnterFollowSleep(
                nowMs = base + FollowModePolicy.FOLLOW_SLEEP_TIMEOUT_MS + 60_000L,
                lastMuseSeenMs = base,
                standbyStartedAtMs = base,
                isPaused = false,
                isTaskExecuting = false,
                hasActiveVirtualDisplay = true,
            ),
        )
        // User paused -> must not transition into sleep
        assertFalse(
            FollowModePolicy.shouldEnterFollowSleep(
                nowMs = base + FollowModePolicy.FOLLOW_SLEEP_TIMEOUT_MS + 60_000L,
                lastMuseSeenMs = base,
                standbyStartedAtMs = base,
                isPaused = true,
                isTaskExecuting = false,
            ),
        )
    }

    @Test
    fun `screen on reconnect is allowed only in standby state`() {
        assertTrue(FollowModePolicy.canReconnectOnScreenOn(FollowModeState.STANDBY, isPaused = false))
        assertFalse(FollowModePolicy.canReconnectOnScreenOn(FollowModeState.SLEEPING, isPaused = false))
        assertFalse(FollowModePolicy.canReconnectOnScreenOn(FollowModeState.PAUSED, isPaused = false))
        assertFalse(FollowModePolicy.canReconnectOnScreenOn(FollowModeState.STANDBY, isPaused = true))
    }

    @Test
    fun `package replaced resets follow sleep and starts service when paired and not paused`() {
        val pairedActive = FollowModePolicy.evaluateStartupBroadcast(
            action = FollowModePolicy.ACTION_MY_PACKAGE_REPLACED,
            hasPairingConfig = true,
            isPaused = false,
        )
        assertTrue(pairedActive.shouldHandle)
        assertTrue(pairedActive.shouldResetFollowSleep)
        assertTrue(pairedActive.shouldRestoreStandby)
        assertTrue(pairedActive.shouldStartForegroundService)

        val pairedPaused = FollowModePolicy.evaluateStartupBroadcast(
            action = FollowModePolicy.ACTION_MY_PACKAGE_REPLACED,
            hasPairingConfig = true,
            isPaused = true,
        )
        assertTrue(pairedPaused.shouldHandle)
        assertTrue(pairedPaused.shouldResetFollowSleep)
        assertFalse(pairedPaused.shouldRestoreStandby)
        assertFalse(pairedPaused.shouldStartForegroundService)

        val unpairedActive = FollowModePolicy.evaluateStartupBroadcast(
            action = FollowModePolicy.ACTION_MY_PACKAGE_REPLACED,
            hasPairingConfig = false,
            isPaused = false,
        )
        assertTrue(unpairedActive.shouldHandle)
        assertTrue(unpairedActive.shouldResetFollowSleep)
        assertFalse(unpairedActive.shouldRestoreStandby)
        assertFalse(unpairedActive.shouldStartForegroundService)
    }

    @Test
    fun `boot completed starts service only when paired and not paused`() {
        val pairedActive = FollowModePolicy.evaluateStartupBroadcast(
            action = FollowModePolicy.ACTION_BOOT_COMPLETED,
            hasPairingConfig = true,
            isPaused = false,
        )
        assertTrue(pairedActive.shouldHandle)
        assertTrue(pairedActive.shouldResetFollowSleep)
        assertTrue(pairedActive.shouldRestoreStandby)
        assertTrue(pairedActive.shouldStartForegroundService)

        val pairedPaused = FollowModePolicy.evaluateStartupBroadcast(
            action = FollowModePolicy.ACTION_BOOT_COMPLETED,
            hasPairingConfig = true,
            isPaused = true,
        )
        assertTrue(pairedPaused.shouldHandle)
        assertFalse(pairedPaused.shouldResetFollowSleep)
        assertFalse(pairedPaused.shouldRestoreStandby)
        assertFalse(pairedPaused.shouldStartForegroundService)

        val ignored = FollowModePolicy.evaluateStartupBroadcast(
            action = "android.intent.action.SCREEN_ON",
            hasPairingConfig = true,
            isPaused = false,
        )
        assertFalse(ignored.shouldHandle)
        assertFalse(ignored.shouldStartForegroundService)
    }

    @Test
    fun `app launch starts connection service only when paired not paused and not already active standby`() {
        assertTrue(
            FollowModePolicy.shouldStartServiceOnAppLaunch(
                hasPairingConfig = true,
                isPaused = false,
                isServiceRunning = false,
                followModeState = FollowModeState.SLEEPING,
            ),
        )
        assertTrue(
            FollowModePolicy.shouldStartServiceOnAppLaunch(
                hasPairingConfig = true,
                isPaused = false,
                isServiceRunning = false,
                followModeState = FollowModeState.STANDBY,
            ),
        )
        assertFalse(
            FollowModePolicy.shouldStartServiceOnAppLaunch(
                hasPairingConfig = true,
                isPaused = false,
                isServiceRunning = true,
                followModeState = FollowModeState.STANDBY,
            ),
        )
        assertFalse(
            FollowModePolicy.shouldStartServiceOnAppLaunch(
                hasPairingConfig = true,
                isPaused = true,
                isServiceRunning = false,
                followModeState = FollowModeState.PAUSED,
            ),
        )
        assertFalse(
            FollowModePolicy.shouldStartServiceOnAppLaunch(
                hasPairingConfig = false,
                isPaused = false,
                isServiceRunning = false,
                followModeState = FollowModeState.STANDBY,
            ),
        )
    }

    @Test
    fun `hydrateFromStorage resets sleeping to standby after update while preserving pause`() {
        ExecutorRuntimeState.setForegroundServiceRunning(false)
        ExecutorRuntimeState.hydrateFromStorage(
            paused = false,
            followSleeping = true,
            lastMuseSeenMs = 1_000L,
        )
        assertEquals(FollowModeState.SLEEPING, ExecutorRuntimeState.followModeState.value)

        ExecutorRuntimeState.hydrateFromStorage(
            paused = false,
            followSleeping = false,
            lastMuseSeenMs = 1_000L,
        )
        assertEquals(FollowModeState.STANDBY, ExecutorRuntimeState.followModeState.value)

        ExecutorRuntimeState.hydrateFromStorage(
            paused = true,
            followSleeping = false,
            lastMuseSeenMs = 1_000L,
        )
        assertTrue(ExecutorRuntimeState.isPaused.value)
        assertEquals(FollowModeState.PAUSED, ExecutorRuntimeState.followModeState.value)

        // Restore clean runtime state
        ExecutorRuntimeState.setPaused(false)
        ExecutorRuntimeState.markFollowStandby(0L)
    }
}
