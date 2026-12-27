package io.github.wonceylan.wishghost.service

import android.view.accessibility.AccessibilityEvent
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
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
        // 1. Allowed path (same package preserves cached className; synced live package callback invoked)
        val allowedNode = FakeNode("com.example.reader")
        var syncedLivePkg: String? = null
        val allowedRes = AccessibilityForegroundInspector.inspect(
            isPaused = false,
            rootNode = allowedNode,
            packageNameExtractor = { it.readPackage() },
            recycleNode = { it?.recycle() },
            fallbackPackage = "com.example.reader",
            fallbackClassName = "ReaderActivity",
            onLivePackageResolved = { syncedLivePkg = it },
        )
        assertFalse(allowedRes.blocked)
        assertEquals(ErrorCodes.OK, allowedRes.guardCode)
        assertEquals("com.example.reader", allowedRes.packageName)
        assertEquals("ReaderActivity", allowedRes.activityClassName)
        assertEquals("com.example.reader", syncedLivePkg)
        assertEquals(1, allowedNode.recycleCount)

        // 1b. Zero-subscription standby app switch: live package differs from stale cached package ->
        //     stale sensitive className from old app MUST NOT falsely block the new allowed app
        val switchedNode = FakeNode("com.ss.android.ugc.aweme")
        var switchedSyncedPkg: String? = null
        val switchedRes = AccessibilityForegroundInspector.inspect(
            isPaused = false,
            rootNode = switchedNode,
            packageNameExtractor = { it.readPackage() },
            recycleNode = { it?.recycle() },
            fallbackPackage = "com.tencent.mm",
            fallbackClassName = "com.tencent.mm.plugin.wallet.pay.ui.WalletPayUI",
            onLivePackageResolved = { switchedSyncedPkg = it },
        )
        assertFalse(switchedRes.blocked)
        assertEquals(ErrorCodes.OK, switchedRes.guardCode)
        assertEquals("com.ss.android.ugc.aweme", switchedRes.packageName)
        assertNull(switchedRes.activityClassName)
        assertEquals("com.ss.android.ugc.aweme", switchedSyncedPkg)
        assertEquals(1, switchedNode.recycleCount)

        // 2. Blocked path (live blacklisted package detected even when cached fallback was allowed or null)
        val blockedNode = FakeNode("com.eg.android.AlipayGphone")
        val blockedRes = AccessibilityForegroundInspector.inspect(
            isPaused = false,
            rootNode = blockedNode,
            packageNameExtractor = { it.readPackage() },
            recycleNode = { it?.recycle() },
            fallbackPackage = "com.example.reader",
            fallbackClassName = "ReaderActivity",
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

        // 5. Connected IDLE_LIGHT (no active task or virtual display):
        //    WINDOW_STATE_CHANGED -> TRACK_WINDOW_STATE_ONLY, WINDOW_CONTENT_CHANGED -> SHORT_CIRCUIT
        assertEquals(
            AccessibilityEventEntryAction.TRACK_WINDOW_STATE_ONLY,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.CONNECTED,
                isRelayConnected = true,
                hasActiveTaskOrVirtualDisplay = false,
                eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                eventPackageName = "com.example.app",
            ),
        )
        assertEquals(
            AccessibilityEventEntryAction.SHORT_CIRCUIT,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.CONNECTED,
                isRelayConnected = true,
                hasActiveTaskOrVirtualDisplay = false,
                eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                eventPackageName = "com.example.app",
            ),
        )

        // 6. Connected ACTIVE_FULL (active task or virtual display) -> PROCESS_FULL preserved
        assertEquals(
            AccessibilityEventEntryAction.PROCESS_FULL,
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = false,
                followModeState = FollowModeState.STANDBY,
                connectionState = ConnectionState.CONNECTED,
                isRelayConnected = true,
                hasActiveTaskOrVirtualDisplay = true,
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
                hasActiveTaskOrVirtualDisplay = true,
                eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                eventPackageName = "com.example.app",
            ),
        )
    }

    @Test
    fun `idle light keeps blacklist foreground fields fresh and wakes Muse without IPC or ui_changed reporting`() {
        var fgPkg: String? = null
        var fgCls: String? = null
        var ipcCalls = 0
        var uiChangedReports = 0
        var museWakeCalls = 0
        var snapshotNotifies = 0

        // 1. Switch to blacklisted Alipay window in IDLE_LIGHT -> updates foreground fields, 0 IPC, 0 ui_changed
        val action1 = AccessibilityEventEntryPolicy.dispatch(
            isPaused = false,
            followModeState = FollowModeState.STANDBY,
            connectionState = ConnectionState.CONNECTED,
            isRelayConnected = true,
            hasActiveTaskOrVirtualDisplay = false,
            hasActiveVirtualDisplay = false,
            eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            rawEventPackageName = "com.eg.android.AlipayGphone",
            eventClassName = "com.alipay.android.msp.ui.views.MspContainerActivity",
            resolveDisplayAndPackageWithIpc = {
                ipcCalls++
                0 to "should_not_be_called"
            },
            updateForegroundWindow = { pkg, cls ->
                if (!pkg.isNullOrBlank()) fgPkg = pkg
                if (!cls.isNullOrBlank()) fgCls = cls
            },
            updateDisplayWindow = { _, _, _ -> },
            onMuseForegroundDetected = { museWakeCalls++ },
            resolveFallbackPackage = { fgPkg },
            onNotifyUiSnapshot = { _, _, _, _ -> snapshotNotifies++ },
            onReportUiEvent = { _, _, _, _ -> uiChangedReports++ },
        )
        assertEquals(AccessibilityEventEntryAction.TRACK_WINDOW_STATE_ONLY, action1)
        assertEquals("com.eg.android.AlipayGphone", fgPkg)
        assertEquals("com.alipay.android.msp.ui.views.MspContainerActivity", fgCls)
        val blacklistGuard = SecurityBlacklist.evaluateWindow(fgPkg, fgCls)
        assertTrue(blacklistGuard is WindowGuardResult.Blocked)
        assertEquals(0, ipcCalls)
        assertEquals(0, uiChangedReports)
        assertEquals(0, snapshotNotifies)
        assertEquals(0, museWakeCalls)

        // 2. High-frequency WINDOW_CONTENT_CHANGED in IDLE_LIGHT -> short-circuited, 0 IPC, 0 ui_changed
        val action2 = AccessibilityEventEntryPolicy.dispatch(
            isPaused = false,
            followModeState = FollowModeState.STANDBY,
            connectionState = ConnectionState.CONNECTED,
            isRelayConnected = true,
            hasActiveTaskOrVirtualDisplay = false,
            hasActiveVirtualDisplay = false,
            eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            rawEventPackageName = "com.tencent.mm",
            eventClassName = "android.widget.FrameLayout",
            resolveDisplayAndPackageWithIpc = {
                ipcCalls++
                0 to "should_not_be_called"
            },
            updateForegroundWindow = { pkg, cls ->
                if (!pkg.isNullOrBlank()) fgPkg = pkg
                if (!cls.isNullOrBlank()) fgCls = cls
            },
            updateDisplayWindow = { _, _, _ -> },
            onMuseForegroundDetected = { museWakeCalls++ },
            resolveFallbackPackage = { fgPkg },
            onNotifyUiSnapshot = { _, _, _, _ -> snapshotNotifies++ },
            onReportUiEvent = { _, _, _, _ -> uiChangedReports++ },
        )
        assertEquals(AccessibilityEventEntryAction.SHORT_CIRCUIT, action2)
        assertEquals("com.eg.android.AlipayGphone", fgPkg)
        assertEquals(0, ipcCalls)
        assertEquals(0, uiChangedReports)

        // 3. Switch to WeChat sensitive payment page in IDLE_LIGHT -> className kept fresh for blacklist guard
        val action3 = AccessibilityEventEntryPolicy.dispatch(
            isPaused = false,
            followModeState = FollowModeState.STANDBY,
            connectionState = ConnectionState.CONNECTED,
            isRelayConnected = true,
            hasActiveTaskOrVirtualDisplay = false,
            hasActiveVirtualDisplay = false,
            eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            rawEventPackageName = "com.tencent.mm",
            eventClassName = "com.tencent.mm.plugin.wallet.pay.ui.WalletPayUI",
            resolveDisplayAndPackageWithIpc = {
                ipcCalls++
                0 to "should_not_be_called"
            },
            updateForegroundWindow = { pkg, cls ->
                if (!pkg.isNullOrBlank()) fgPkg = pkg
                if (!cls.isNullOrBlank()) fgCls = cls
            },
            updateDisplayWindow = { _, _, _ -> },
            onMuseForegroundDetected = { museWakeCalls++ },
            resolveFallbackPackage = { fgPkg },
            onNotifyUiSnapshot = { _, _, _, _ -> snapshotNotifies++ },
            onReportUiEvent = { _, _, _, _ -> uiChangedReports++ },
        )
        assertEquals(AccessibilityEventEntryAction.TRACK_WINDOW_STATE_ONLY, action3)
        assertEquals("com.tencent.mm", fgPkg)
        assertEquals("com.tencent.mm.plugin.wallet.pay.ui.WalletPayUI", fgCls)
        assertTrue(SecurityBlacklist.evaluateWindow(fgPkg, fgCls) is WindowGuardResult.Blocked)
        assertEquals(0, ipcCalls)
        assertEquals(0, uiChangedReports)

        // 4. Switch to Muse in IDLE_LIGHT -> triggers Muse foreground tracking without IPC or ui_changed
        val action4 = AccessibilityEventEntryPolicy.dispatch(
            isPaused = false,
            followModeState = FollowModeState.STANDBY,
            connectionState = ConnectionState.CONNECTED,
            isRelayConnected = true,
            hasActiveTaskOrVirtualDisplay = false,
            hasActiveVirtualDisplay = false,
            eventType = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            rawEventPackageName = FollowModePolicy.MUSE_PACKAGE_NAME,
            eventClassName = "MuseMainActivity",
            resolveDisplayAndPackageWithIpc = {
                ipcCalls++
                0 to "should_not_be_called"
            },
            updateForegroundWindow = { pkg, cls ->
                if (!pkg.isNullOrBlank()) fgPkg = pkg
                if (!cls.isNullOrBlank()) fgCls = cls
            },
            updateDisplayWindow = { _, _, _ -> },
            onMuseForegroundDetected = { museWakeCalls++ },
            resolveFallbackPackage = { fgPkg },
            onNotifyUiSnapshot = { _, _, _, _ -> snapshotNotifies++ },
            onReportUiEvent = { _, _, _, _ -> uiChangedReports++ },
        )
        assertEquals(AccessibilityEventEntryAction.TRACK_WINDOW_STATE_ONLY, action4)
        assertEquals(FollowModePolicy.MUSE_PACKAGE_NAME, fgPkg)
        assertEquals(1, museWakeCalls)
        assertEquals(0, ipcCalls)
        assertEquals(0, uiChangedReports)
    }

    @Test
    fun `process full skips display IPC when no virtual display is active and invokes IPC when virtual display exists`() {
        var ipcCalls = 0
        var reportedDisplayId = -1
        var reportedPkg: String? = null

        // Main-screen task without virtual display -> 0 IPC, directly routes to display 0 + eventPkg
        val actionNoVd = AccessibilityEventEntryPolicy.dispatch(
            isPaused = false,
            followModeState = FollowModeState.STANDBY,
            connectionState = ConnectionState.CONNECTED,
            isRelayConnected = true,
            hasActiveTaskOrVirtualDisplay = true,
            hasActiveVirtualDisplay = false,
            eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            rawEventPackageName = "com.example.reader",
            eventClassName = null,
            resolveDisplayAndPackageWithIpc = {
                ipcCalls++
                2 to "com.example.vd"
            },
            updateForegroundWindow = { _, _ -> },
            updateDisplayWindow = { _, _, _ -> },
            onMuseForegroundDetected = {},
            resolveFallbackPackage = { null },
            onNotifyUiSnapshot = { _, _, _, _ -> },
            onReportUiEvent = { displayId, pkg, _, _ ->
                reportedDisplayId = displayId
                reportedPkg = pkg
            },
        )
        assertEquals(AccessibilityEventEntryAction.PROCESS_FULL, actionNoVd)
        assertEquals(0, ipcCalls)
        assertEquals(0, reportedDisplayId)
        assertEquals("com.example.reader", reportedPkg)

        // With active virtual display -> invokes IPC resolver to map virtual displayId
        val actionWithVd = AccessibilityEventEntryPolicy.dispatch(
            isPaused = false,
            followModeState = FollowModeState.STANDBY,
            connectionState = ConnectionState.CONNECTED,
            isRelayConnected = true,
            hasActiveTaskOrVirtualDisplay = true,
            hasActiveVirtualDisplay = true,
            eventType = AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            rawEventPackageName = "com.example.vd",
            eventClassName = null,
            resolveDisplayAndPackageWithIpc = {
                ipcCalls++
                2 to "com.example.vd"
            },
            updateForegroundWindow = { _, _ -> },
            updateDisplayWindow = { _, _, _ -> },
            onMuseForegroundDetected = {},
            resolveFallbackPackage = { null },
            onNotifyUiSnapshot = { _, _, _, _ -> },
            onReportUiEvent = { displayId, pkg, _, _ ->
                reportedDisplayId = displayId
                reportedPkg = pkg
            },
        )
        assertEquals(AccessibilityEventEntryAction.PROCESS_FULL, actionWithVd)
        assertEquals(1, ipcCalls)
        assertEquals(2, reportedDisplayId)
        assertEquals("com.example.vd", reportedPkg)
    }

    @Test
    fun `isMuseInForeground reads cached memory package first without calling rootInActiveWindow IPC`() {
        var rootCalls = 0
        assertTrue(
            AccessibilityForegroundInspector.isMuseInForeground<FakeNode>(
                cachedForegroundPackage = FollowModePolicy.MUSE_PACKAGE_NAME,
                rootNodeProvider = {
                    rootCalls++
                    FakeNode("com.tencent.mm")
                },
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
            ),
        )
        assertEquals(0, rootCalls)

        assertFalse(
            AccessibilityForegroundInspector.isMuseInForeground<FakeNode>(
                cachedForegroundPackage = "com.tencent.mm",
                rootNodeProvider = {
                    rootCalls++
                    FakeNode(FollowModePolicy.MUSE_PACKAGE_NAME)
                },
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
            ),
        )
        assertEquals(0, rootCalls)

        // Zero-subscription standby (default allowRootFallback=false): MUST NOT fall back to rootInActiveWindow IPC even when cached is null!
        assertFalse(
            AccessibilityForegroundInspector.isMuseInForeground(
                cachedForegroundPackage = null,
                rootNodeProvider = {
                    rootCalls++
                    FakeNode(FollowModePolicy.MUSE_PACKAGE_NAME)
                },
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
            ),
        )
        assertEquals(0, rootCalls)

        // ACTIVE_FULL (allowRootFallback=true): falls back to root node only when cached foregroundPackage is null/blank, and recycles node
        val fallbackNode = FakeNode(FollowModePolicy.MUSE_PACKAGE_NAME)
        var resolvedFallbackPkg: String? = null
        assertTrue(
            AccessibilityForegroundInspector.isMuseInForeground(
                cachedForegroundPackage = null,
                rootNodeProvider = {
                    rootCalls++
                    fallbackNode
                },
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
                onFallbackPackageResolved = { resolvedFallbackPkg = it },
                allowRootFallback = true,
            ),
        )
        assertEquals(1, rootCalls)
        assertEquals(1, fallbackNode.recycleCount)
        assertEquals(FollowModePolicy.MUSE_PACKAGE_NAME, resolvedFallbackPkg)
    }

    @Test
    fun `inspectWithStandbyCacheReset resets cache in finally on allowed, blocked, null, and exception paths in standby, and skips in ACTIVE_FULL`() {
        // 1. Standby allowed path -> resets cache once after inspect
        var resetCalls = 0
        val allowedNode = FakeNode("com.example.reader")
        val allowedRes = AccessibilityForegroundInspector.inspectWithStandbyCacheReset(
            shouldResetCache = {
                AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                    AccessibilityServiceProfile.IDLE_LIGHT,
                    AccessibilityServiceProfile.IDLE_LIGHT,
                )
            },
            resetCache = { resetCalls++ },
        ) {
            AccessibilityForegroundInspector.inspect(
                isPaused = false,
                rootNode = allowedNode,
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
                fallbackPackage = null,
                fallbackClassName = null,
            )
        }
        assertFalse(allowedRes.blocked)
        assertEquals("com.example.reader", allowedRes.packageName)
        assertEquals(1, allowedNode.recycleCount)
        assertEquals(1, resetCalls)

        // 2. Standby blacklisted path -> still resets cache in finally
        val blockedNode = FakeNode("com.eg.android.AlipayGphone")
        val blockedRes = AccessibilityForegroundInspector.inspectWithStandbyCacheReset(
            shouldResetCache = { true },
            resetCache = { resetCalls++ },
        ) {
            AccessibilityForegroundInspector.inspect(
                isPaused = false,
                rootNode = blockedNode,
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
                fallbackPackage = null,
                fallbackClassName = null,
            )
        }
        assertTrue(blockedRes.blocked)
        assertEquals(1, blockedNode.recycleCount)
        assertEquals(2, resetCalls)

        // 3. Standby exception path -> resets cache in finally and propagates exception
        var caught = false
        try {
            AccessibilityForegroundInspector.inspectWithStandbyCacheReset(
                shouldResetCache = { true },
                resetCache = { resetCalls++ },
            ) {
                throw IllegalStateException("rootInActiveWindow binder failure")
            }
        } catch (_: IllegalStateException) {
            caught = true
        }
        assertTrue(caught)
        assertEquals(3, resetCalls)

        // 4. ACTIVE_FULL path -> does NOT reset cache
        val activeNode = FakeNode("com.example.reader")
        val activeRes = AccessibilityForegroundInspector.inspectWithStandbyCacheReset(
            shouldResetCache = {
                AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                    AccessibilityServiceProfile.ACTIVE_FULL,
                    AccessibilityServiceProfile.ACTIVE_FULL,
                )
            },
            resetCache = { resetCalls++ },
        ) {
            AccessibilityForegroundInspector.inspect(
                isPaused = false,
                rootNode = activeNode,
                packageNameExtractor = { it.readPackage() },
                recycleNode = { it?.recycle() },
                fallbackPackage = null,
                fallbackClassName = null,
            )
        }
        assertFalse(activeRes.blocked)
        assertEquals(1, activeNode.recycleCount)
        assertEquals(3, resetCalls)

        // 5. Exception inside resetCache itself does not swallow normal return value
        val safeReturn = AccessibilityForegroundInspector.inspectWithStandbyCacheReset(
            shouldResetCache = { true },
            resetCache = { throw RuntimeException("simulated setCacheEnabled failure") },
        ) {
            "ok"
        }
        assertEquals("ok", safeReturn)
    }
}
