package io.github.wonceylan.wishghost.service

import android.view.accessibility.AccessibilityEvent
import io.github.wonceylan.wishghost.guard.ErrorCodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MuseAccessibilityServicePolicyTest {

    private class FakeNode(
        val pkg: String?,
        val throwOnRead: Boolean = false,
    ) {
        var recycleCount: Int = 0
            private set

        fun readPackage(): String? {
            check(recycleCount == 0) { "Accessed node after recycle!" }
            if (throwOnRead) throw IllegalStateException("simulated binder read failure")
            return pkg
        }

        fun recycle() {
            recycleCount++
        }
    }

    @Test
    fun `inspectForegroundWindow recycles node on allowed blocked exception paused and null paths`() {
        // 1. Allowed path
        val allowedNode = FakeNode("com.example.reader")
        val allowedRes = AccessibilityForegroundInspector.inspect(
            isPaused = false,
            rootNode = allowedNode,
            packageNameExtractor = { it.readPackage() },
            recycleNode = { it?.recycle() },
            fallbackPackage = "com.example.fallback",
            fallbackClassName = "ReaderActivity",
        )
        assertFalse(allowedRes.blocked)
        assertEquals(ErrorCodes.OK, allowedRes.guardCode)
        assertEquals("com.example.reader", allowedRes.packageName)
        assertEquals("ReaderActivity", allowedRes.activityClassName)
        assertEquals(1, allowedNode.recycleCount)

        // 2. Blocked path (blacklisted package)
        val blockedNode = FakeNode("com.eg.android.AlipayGphone")
        val blockedRes = AccessibilityForegroundInspector.inspect(
            isPaused = false,
            rootNode = blockedNode,
            packageNameExtractor = { it.readPackage() },
            recycleNode = { it?.recycle() },
            fallbackPackage = null,
            fallbackClassName = "PayActivity",
        )
        assertTrue(blockedRes.blocked)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blockedRes.guardCode)
        assertEquals("com.eg.android.AlipayGphone", blockedRes.packageName)
        assertNull(blockedRes.activityClassName)
        assertEquals(1, blockedNode.recycleCount)

        // 3. Exception during read still recycles node in finally
        val throwingNode = FakeNode("com.example.app", throwOnRead = true)
        var caught = false
        try {
            AccessibilityForegroundInspector.inspect(
                isPaused = false,
                rootNode = throwingNode,
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
                fallbackPackage = null,
                fallbackClassName = null,
            )
        } catch (_: IllegalStateException) {
            caught = true
        }
        assertTrue(caught)
        assertEquals(1, throwingNode.recycleCount)

        // 4. Paused path recycles if non-null and blocks without reading
        val pausedNode = FakeNode("com.example.app", throwOnRead = true)
        val pausedRes = AccessibilityForegroundInspector.inspect(
            isPaused = true,
            rootNode = pausedNode,
            packageNameExtractor = { it.readPackage() },
            recycleNode = { it?.recycle() },
            fallbackPackage = null,
            fallbackClassName = null,
        )
        assertTrue(pausedRes.blocked)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, pausedRes.guardCode)
        assertEquals(1, pausedNode.recycleCount)

        // 5. Null root falls back safely
        val nullRootRes = AccessibilityForegroundInspector.inspect<FakeNode>(
            isPaused = false,
            rootNode = null,
            packageNameExtractor = { it.readPackage() },
            recycleNode = { it?.recycle() },
            fallbackPackage = "com.example.fallback",
            fallbackClassName = "MainActivity",
        )
        assertFalse(nullRootRes.blocked)
        assertEquals("com.example.fallback", nullRootRes.packageName)
    }

    @Test
    fun `accessibility event entry policy short-circuits when paused sleeping hibernating or relay disconnected`() {
        // 1. Paused -> always short-circuit even for Muse window state change
        assertEquals(
            AccessibilityEventEntryAction.SHORT_CIRCUIT,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = true,
                followModeState = FollowModeState.PAUSED,
                connectionState = ConnectionState.USER_PAUSED,
                isRelayConnected = false,
                eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                eventPackageName = FollowModePolicy.MUSE_PACKAGE_NAME,
            ),
        )
        assertEquals(
            AccessibilityEventEntryAction.SHORT_CIRCUIT,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = true,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.CONNECTED,
                isRelayConnected = true,
                eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                eventPackageName = "com.example.app",
            ),
        )

        // 2. Follow sleeping -> short-circuit regular events, wake only on Muse window state change
        assertEquals(
            AccessibilityEventEntryAction.SHORT_CIRCUIT,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.SLEEPING,
                connectionState = ConnectionState.DISCONNECTED,
                isRelayConnected = false,
                eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                eventPackageName = FollowModePolicy.MUSE_PACKAGE_NAME,
            ),
        )
        assertEquals(
            AccessibilityEventEntryAction.SHORT_CIRCUIT,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.SLEEPING,
                connectionState = ConnectionState.DISCONNECTED,
                isRelayConnected = false,
                eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                eventPackageName = "com.tencent.mm",
            ),
        )
        assertEquals(
            AccessibilityEventEntryAction.WAKE_MUSE_ONLY,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.SLEEPING,
                connectionState = ConnectionState.DISCONNECTED,
                isRelayConnected = false,
                eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                eventPackageName = FollowModePolicy.MUSE_PACKAGE_NAME,
            ),
        )

        // 3. Screen-off hibernation -> short-circuit
        assertEquals(
            AccessibilityEventEntryAction.SHORT_CIRCUIT,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.HIBERNATING_SCREEN_OFF,
                isRelayConnected = false,
                eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                eventPackageName = "com.example.app",
            ),
        )

        // 4. Relay disconnected / backoff / connecting -> short-circuit
        listOf(
            ConnectionState.DISCONNECTED,
            ConnectionState.CONNECTING,
            ConnectionState.BACKOFF_RETRY,
        ).forEach { connState ->
            assertEquals(
                AccessibilityEventEntryAction.SHORT_CIRCUIT,
                AccessibilityEventEntryPolicy.evaluate(
                    isPaused = false,
                    followModeState = FollowModeState.STANDBY,
                    connectionState = connState,
                    isRelayConnected = false,
                    eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                    eventPackageName = "com.example.app",
                ),
            )
        }

        // 5. Normal connected state -> full processing preserved for ui_changed & state changes
        assertEquals(
            AccessibilityEventEntryAction.PROCESS_FULL,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.CONNECTED,
                isRelayConnected = true,
                eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                eventPackageName = "com.example.app",
            ),
        )
        assertEquals(
            AccessibilityEventEntryAction.PROCESS_FULL,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.CONNECTED,
                isRelayConnected = true,
                eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                eventPackageName = "com.example.app",
            ),
        )
    }
}
