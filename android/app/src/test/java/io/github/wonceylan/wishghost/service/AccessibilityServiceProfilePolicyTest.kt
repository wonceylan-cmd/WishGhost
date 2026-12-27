package io.github.wonceylan.wishghost.service

import android.accessibilityservice.AccessibilityServiceInfo
import android.view.accessibility.AccessibilityEvent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

class AccessibilityServiceProfilePolicyTest {

    private fun baseInput(
        isPaused: Boolean = false,
        followModeState: FollowModeState = FollowModeState.STANDBY,
        connectionState: ConnectionState = ConnectionState.CONNECTED,
        isTaskExecuting: Boolean = false,
        isUiTaskExecuting: Boolean = false,
        hasActiveVirtualDisplay: Boolean = false,
        isKeepAliveActive: Boolean = false,
        hasActiveHandoff: Boolean = false,
    ) = AccessibilityServiceProfileInput(
        isPaused = isPaused,
        followModeState = followModeState,
        connectionState = connectionState,
        isTaskExecuting = isTaskExecuting,
        isUiTaskExecuting = isUiTaskExecuting,
        hasActiveVirtualDisplay = hasActiveVirtualDisplay,
        isKeepAliveActive = isKeepAliveActive,
        hasActiveHandoff = hasActiveHandoff,
    )

    private fun sampleTreePayload(pkg: String = "com.tencent.mm"): UiTreePayload = UiTreePayload(
        packageName = pkg,
        activityClassName = "MainActivity",
        nodeCount = 1,
        truncated = false,
        redactedCount = 0,
        nodes = listOf(
            UiNodeSnapshot(
                index = 0,
                parentIndex = -1,
                className = "android.widget.TextView",
                viewId = "com.tencent.mm:id/title",
                text = "首页",
                contentDescription = null,
                bounds = UiBounds(0, 0, 200, 80),
                clickable = true,
                editable = false,
                password = false,
                redacted = false,
            ),
        ),
    )

    @Test
    fun `resolveDesiredProfile covers all four tiers and conservative specs`() {
        // 1. SUSPENDED: paused / follow PAUSED / USER_PAUSED / HIBERNATING_SCREEN_OFF / disconnected
        assertEquals(
            AccessibilityServiceProfile.SUSPENDED,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(isPaused = true)),
        )
        assertEquals(
            AccessibilityServiceProfile.SUSPENDED,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(followModeState = FollowModeState.PAUSED)),
        )
        assertEquals(
            AccessibilityServiceProfile.SUSPENDED,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(connectionState = ConnectionState.USER_PAUSED)),
        )
        assertEquals(
            AccessibilityServiceProfile.SUSPENDED,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(connectionState = ConnectionState.HIBERNATING_SCREEN_OFF)),
        )
        listOf(
            ConnectionState.DISCONNECTED,
            ConnectionState.CONNECTING,
            ConnectionState.BACKOFF_RETRY,
        ).forEach { conn ->
            assertEquals(
                AccessibilityServiceProfile.SUSPENDED,
                AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(connectionState = conn)),
            )
        }

        // 2. WAKE_ONLY: follow SLEEPING
        assertEquals(
            AccessibilityServiceProfile.WAKE_ONLY,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(
                baseInput(
                    followModeState = FollowModeState.SLEEPING,
                    connectionState = ConnectionState.DISCONNECTED,
                ),
            ),
        )

        // 3. IDLE_LIGHT: connected with no active UI task / virtual display / handoff
        //    Non-UI query task (isTaskExecuting=true, isKeepAliveActive=true, isUiTaskExecuting=false) MUST stay IDLE_LIGHT!
        assertEquals(
            AccessibilityServiceProfile.IDLE_LIGHT,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput()),
        )
        assertEquals(
            AccessibilityServiceProfile.IDLE_LIGHT,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(
                baseInput(
                    isTaskExecuting = true,
                    isKeepAliveActive = true,
                    isUiTaskExecuting = false,
                ),
            ),
        )

        // 4. ACTIVE_FULL: connected with UI task, active virtual display, or active handoff
        assertEquals(
            AccessibilityServiceProfile.ACTIVE_FULL,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(isUiTaskExecuting = true)),
        )
        assertEquals(
            AccessibilityServiceProfile.ACTIVE_FULL,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(hasActiveVirtualDisplay = true)),
        )
        assertEquals(
            AccessibilityServiceProfile.ACTIVE_FULL,
            AccessibilityServiceProfilePolicy.resolveDesiredProfile(baseInput(hasActiveHandoff = true)),
        )

        // Zero-subscription standby specs (0.6.9): SUSPENDED/WAKE_ONLY/IDLE_LIGHT clear eventTypes to 0 and drop FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
        listOf(
            AccessibilityServiceProfile.SUSPENDED,
            AccessibilityServiceProfile.WAKE_ONLY,
            AccessibilityServiceProfile.IDLE_LIGHT,
        ).forEach { profile ->
            val spec = AccessibilityServiceProfilePolicy.specFor(profile)
            assertEquals(AccessibilityServiceProfilePolicy.EVENT_TYPES_NONE, spec.eventTypes)
            assertEquals(0, spec.eventTypes)
            assertFalse(spec.includeNotImportantViews)
            assertTrue(spec.notificationTimeoutMs >= 500L)

            val updatedFlags = AccessibilityServiceProfilePolicy.applyFlags(
                currentFlags = AccessibilityServiceInfo.DEFAULT or
                    AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
                    AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or
                    AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS,
                spec = spec,
            )
            assertEquals(0, updatedFlags and AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS)
            assertTrue((updatedFlags and AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS) != 0)
            assertTrue((updatedFlags and AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS) != 0)
        }

        // ACTIVE_FULL enables content changed + includeNotImportantViews + 150ms timeout
        val activeSpec = AccessibilityServiceProfilePolicy.specFor(AccessibilityServiceProfile.ACTIVE_FULL)
        assertEquals(
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            activeSpec.eventTypes,
        )
        assertTrue(activeSpec.includeNotImportantViews)
        assertEquals(150L, activeSpec.notificationTimeoutMs)
        val activeFlags = AccessibilityServiceProfilePolicy.applyFlags(
            currentFlags = AccessibilityServiceInfo.DEFAULT,
            spec = activeSpec,
        )
        assertTrue((activeFlags and AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS) != 0)
        assertTrue((activeFlags and AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS) != 0)
        assertEquals(15_000L, AccessibilityServiceProfilePolicy.DEFAULT_DOWNGRADE_COOLDOWN_MS)
    }

    @Test
    fun `four-tier transitions upgrade at 0ms and downgrade with 15s hysteresis without jitter across consecutive tasks`() {
        var state = ProfileHysteresisState()
        val applied = mutableListOf<AccessibilityServiceProfile>()

        // Initial: SUSPENDED -> immediate
        val (s1, d1) = AccessibilityServiceProfilePolicy.onDesiredProfile(state, AccessibilityServiceProfile.SUSPENDED, nowMs = 0L)
        state = s1
        assertTrue(d1.changed)
        assertEquals(AccessibilityServiceProfile.SUSPENDED, d1.activeProfile)
        assertFalse(d1.upgradedToActiveFull)
        applied.add(d1.activeProfile)

        // Upgrade SUSPENDED -> WAKE_ONLY -> 0ms immediate
        val (s2, d2) = AccessibilityServiceProfilePolicy.onDesiredProfile(state, AccessibilityServiceProfile.WAKE_ONLY, nowMs = 1_000L)
        state = s2
        assertTrue(d2.changed)
        assertEquals(AccessibilityServiceProfile.WAKE_ONLY, d2.activeProfile)
        applied.add(d2.activeProfile)

        // Upgrade WAKE_ONLY -> IDLE_LIGHT -> 0ms immediate
        val (s3, d3) = AccessibilityServiceProfilePolicy.onDesiredProfile(state, AccessibilityServiceProfile.IDLE_LIGHT, nowMs = 2_000L)
        state = s3
        assertTrue(d3.changed)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, d3.activeProfile)
        applied.add(d3.activeProfile)

        // Task 1 starts: upgrade IDLE_LIGHT -> ACTIVE_FULL -> 0ms immediate + upgradedToActiveFull=true
        val (s4, d4) = AccessibilityServiceProfilePolicy.onDesiredProfile(state, AccessibilityServiceProfile.ACTIVE_FULL, nowMs = 3_000L)
        state = s4
        assertTrue(d4.changed)
        assertTrue(d4.upgradedToActiveFull)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d4.activeProfile)
        applied.add(d4.activeProfile)

        // Task 1 ends at T=4_000: desired drops to IDLE_LIGHT -> must stay ACTIVE_FULL for 15s
        val (s5, d5) = AccessibilityServiceProfilePolicy.onDesiredProfile(state, AccessibilityServiceProfile.IDLE_LIGHT, nowMs = 4_000L)
        state = s5
        assertFalse(d5.changed)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d5.activeProfile)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, d5.pendingDowngradeTarget)
        assertEquals(15_000L, d5.pendingDowngradeDelayMs)

        // At T=12_000 (8s elapsed < 15s): cooldown check does not downgrade yet
        val (s6, d6) = AccessibilityServiceProfilePolicy.onCooldownElapsed(state, nowMs = 12_000L)
        state = s6
        assertFalse(d6.changed)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d6.activeProfile)

        // Task 2 starts at T=13_000 (within 15s window): pending downgrade cancelled, zero jitter, NO duplicate ACTIVE_FULL transition
        val (s7, d7) = AccessibilityServiceProfilePolicy.onDesiredProfile(state, AccessibilityServiceProfile.ACTIVE_FULL, nowMs = 13_000L)
        state = s7
        assertFalse(d7.changed)
        assertFalse(d7.upgradedToActiveFull)
        assertNull(state.pendingDowngradeTarget)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d7.activeProfile)

        // Task 2 ends at T=14_000: new 15s cooldown starts (deadline = 29_000)
        val (s8, d8) = AccessibilityServiceProfilePolicy.onDesiredProfile(state, AccessibilityServiceProfile.IDLE_LIGHT, nowMs = 14_000L)
        state = s8
        assertFalse(d8.changed)
        assertEquals(29_000L, state.pendingDowngradeDeadlineMs)

        // At T=28_999 (1ms before deadline): still ACTIVE_FULL
        val (s9, d9) = AccessibilityServiceProfilePolicy.onCooldownElapsed(state, nowMs = 28_999L)
        state = s9
        assertFalse(d9.changed)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d9.activeProfile)

        // At T=29_000 (full 15s elapsed): downgrades cleanly to IDLE_LIGHT
        val (s10, d10) = AccessibilityServiceProfilePolicy.onCooldownElapsed(state, nowMs = 29_000L)
        state = s10
        assertTrue(d10.changed)
        assertFalse(d10.upgradedToActiveFull)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, d10.activeProfile)
        applied.add(d10.activeProfile)

        assertEquals(
            listOf(
                AccessibilityServiceProfile.SUSPENDED,
                AccessibilityServiceProfile.WAKE_ONLY,
                AccessibilityServiceProfile.IDLE_LIGHT,
                AccessibilityServiceProfile.ACTIVE_FULL,
                AccessibilityServiceProfile.IDLE_LIGHT,
            ),
            applied,
        )
    }

    @Test
    fun `upgrading to ACTIVE_FULL clears UiSnapshotRegistry while consecutive tasks inside cooldown keep snapshots intact`() {
        val registry = UiSnapshotRegistry()
        registry.recordSnapshot(displayId = 0, payload = sampleTreePayload("com.tencent.mm"), capturedAtMs = 1_000L)
        registry.recordSnapshot(displayId = 2, payload = sampleTreePayload("com.example.notes"), capturedAtMs = 1_050L)
        assertNotNull(registry.getLatestSnapshot(0))
        assertNotNull(registry.getLatestSnapshot(2))

        // IDLE_LIGHT -> ACTIVE_FULL must clear all cached snapshots
        var state = ProfileHysteresisState(activeProfile = AccessibilityServiceProfile.IDLE_LIGHT)
        val (s1, d1) = AccessibilityServiceProfilePolicy.onDesiredProfile(
            state = state,
            desired = AccessibilityServiceProfile.ACTIVE_FULL,
            nowMs = 20_000L,
        )
        state = s1
        assertTrue(
            AccessibilityServiceProfilePolicy.applyTransitionToSnapshotRegistry(
                previousProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                decision = d1,
                snapshotRegistry = registry,
            ),
        )
        assertNull(registry.getLatestSnapshot(0))
        assertNull(registry.getLatestSnapshot(2))

        // Record fresh snapshot during Task 1; Task 1 ends and Task 2 begins within 15s cooldown -> NOT cleared
        registry.recordSnapshot(displayId = 0, payload = sampleTreePayload("com.tencent.mm"), capturedAtMs = 21_000L)
        val (s2, d2) = AccessibilityServiceProfilePolicy.onDesiredProfile(
            state = state,
            desired = AccessibilityServiceProfile.IDLE_LIGHT,
            nowMs = 22_000L,
        )
        state = s2
        assertFalse(
            AccessibilityServiceProfilePolicy.applyTransitionToSnapshotRegistry(
                previousProfile = AccessibilityServiceProfile.ACTIVE_FULL,
                decision = d2,
                snapshotRegistry = registry,
            ),
        )
        val (s3, d3) = AccessibilityServiceProfilePolicy.onDesiredProfile(
            state = state,
            desired = AccessibilityServiceProfile.ACTIVE_FULL,
            nowMs = 25_000L,
        )
        state = s3
        assertFalse(
            AccessibilityServiceProfilePolicy.applyTransitionToSnapshotRegistry(
                previousProfile = AccessibilityServiceProfile.ACTIVE_FULL,
                decision = d3,
                snapshotRegistry = registry,
            ),
        )
        assertNotNull(registry.getLatestSnapshot(0))
    }

    @Test
    fun `observeProfileInputs and observeEffectiveProfiles coalesce consecutive UI tasks via existing StateFlows`() = runBlocking {
        val isPaused = MutableStateFlow(false)
        val followMode = MutableStateFlow(FollowModeState.STANDBY)
        val connState = MutableStateFlow(ConnectionState.CONNECTED)
        val isUiTaskExecuting = MutableStateFlow(false)
        val virtualDisplays = MutableStateFlow<Set<Int>>(emptySet())
        val activeHandoff = MutableStateFlow<ActiveHandoffState?>(null)

        val transitions = CopyOnWriteArrayList<ProfileTransitionDecision>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        val job = scope.launch {
            val desired = AccessibilityServiceProfilePolicy.observeDesiredProfiles(
                isPaused = isPaused,
                followModeState = followMode,
                connectionState = connState,
                isUiTaskExecuting = isUiTaskExecuting,
                activeVirtualDisplayIds = virtualDisplays,
                activeHandoff = activeHandoff,
            )

            AccessibilityServiceProfilePolicy.observeEffectiveProfiles(
                desiredProfiles = desired,
                downgradeCooldownMs = 150L,
            ).collect { decision ->
                transitions.add(decision)
            }
        }

        try {
            // Wait for initial IDLE_LIGHT
            delay(50L)
            assertEquals(listOf(AccessibilityServiceProfile.IDLE_LIGHT), transitions.map { it.activeProfile })

            // UI Task 1 starts -> immediate upgrade to ACTIVE_FULL
            isUiTaskExecuting.value = true
            delay(40L)
            assertEquals(
                listOf(AccessibilityServiceProfile.IDLE_LIGHT, AccessibilityServiceProfile.ACTIVE_FULL),
                transitions.map { it.activeProfile },
            )
            assertTrue(transitions.last().upgradedToActiveFull)

            // UI Task 1 ends, then UI Task 2 starts 60ms later (< 150ms cooldown) -> zero jitter!
            isUiTaskExecuting.value = false
            delay(60L)
            isUiTaskExecuting.value = true
            delay(130L)
            assertEquals(
                listOf(AccessibilityServiceProfile.IDLE_LIGHT, AccessibilityServiceProfile.ACTIVE_FULL),
                transitions.map { it.activeProfile },
            )

            // UI Task 2 ends -> stays ACTIVE_FULL before cooldown, downgrades to IDLE_LIGHT after cooldown
            isUiTaskExecuting.value = false
            delay(60L)
            assertEquals(2, transitions.size)
            delay(160L)
            assertEquals(
                listOf(
                    AccessibilityServiceProfile.IDLE_LIGHT,
                    AccessibilityServiceProfile.ACTIVE_FULL,
                    AccessibilityServiceProfile.IDLE_LIGHT,
                ),
                transitions.map { it.activeProfile },
            )
        } finally {
            job.cancel()
            scope.cancel()
        }
    }

    @Test
    fun `applyProfileToServiceInfo logs and verifies readback on write, noop, mismatch, and null serviceInfo`() {
        val baseFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS

        // 1. Upgrade IDLE_LIGHT (eventTypes=0) -> ACTIVE_FULL writes and reads back verified fields
        var backingFields: AccessibilityServiceInfoFields? = AccessibilityServiceInfoFields(
            eventTypes = AccessibilityServiceProfilePolicy.EVENT_TYPES_NONE,
            flags = baseFlags,
            notificationTimeoutMs = 500L,
        )
        var writeCount = 0
        var readCount = 0
        val infoLogs = mutableListOf<String>()
        val warnLogs = mutableListOf<String>()

        val upgraded = AccessibilityServiceProfilePolicy.applyProfileToServiceInfo(
            previousProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            targetProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            readServiceInfo = {
                readCount++
                backingFields
            },
            writeServiceInfo = { expected ->
                writeCount++
                backingFields = expected
            },
            logInfo = { infoLogs.add(it) },
            logWarn = { warnLogs.add(it) },
            nowMsProvider = { 1234L },
        )
        assertEquals(1, writeCount)
        assertEquals(2, readCount) // initial read + post-setServiceInfo readback
        assertTrue(upgraded.verified)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, upgraded.profile)
        assertEquals(
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            upgraded.effectiveEventTypes,
        )
        assertEquals(baseFlags or AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS, upgraded.effectiveFlags)
        assertEquals(150L, upgraded.effectiveNotificationTimeoutMs)
        assertEquals(1234L, upgraded.updatedAtMs)
        assertEquals(1, infoLogs.size)
        assertTrue(infoLogs.first().contains("IDLE_LIGHT->ACTIVE_FULL"))
        assertTrue(warnLogs.isEmpty())

        // 2. Re-applying ACTIVE_FULL when already matching skips write but still returns verified snapshot + info log
        val noop = AccessibilityServiceProfilePolicy.applyProfileToServiceInfo(
            previousProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            targetProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            readServiceInfo = {
                readCount++
                backingFields
            },
            writeServiceInfo = { expected ->
                writeCount++
                backingFields = expected
            },
            logInfo = { infoLogs.add(it) },
            logWarn = { warnLogs.add(it) },
            nowMsProvider = { 2345L },
        )
        assertEquals(1, writeCount)
        assertTrue(noop.verified)
        assertEquals(upgraded.effectiveEventTypes, noop.effectiveEventTypes)
        assertEquals(2, infoLogs.size)
        assertTrue(infoLogs.last().contains("wrote=false"))

        // 2b. Downgrade ACTIVE_FULL -> IDLE_LIGHT clears eventTypes back to 0 and verifies readback
        val downgraded = AccessibilityServiceProfilePolicy.applyProfileToServiceInfo(
            previousProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            targetProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = {
                readCount++
                backingFields
            },
            writeServiceInfo = { expected ->
                writeCount++
                backingFields = expected
            },
            logInfo = { infoLogs.add(it) },
            logWarn = { warnLogs.add(it) },
            nowMsProvider = { 2500L },
        )
        assertEquals(2, writeCount)
        assertTrue(downgraded.verified)
        assertEquals(0, downgraded.expectedEventTypes)
        assertEquals(0, downgraded.effectiveEventTypes)
        assertEquals(baseFlags, downgraded.effectiveFlags)
        assertEquals(500L, downgraded.effectiveNotificationTimeoutMs)

        // 3. System ignores setServiceInfo (readback mismatch) -> verified=false + warn log
        val staleInfo = AccessibilityServiceInfoFields(
            eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            flags = baseFlags or AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS,
            notificationTimeoutMs = 150L,
        )
        val mismatch = AccessibilityServiceProfilePolicy.applyProfileToServiceInfo(
            previousProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            targetProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = { staleInfo },
            writeServiceInfo = { /* simulate OEM/system dropping update */ },
            logInfo = { infoLogs.add(it) },
            logWarn = { warnLogs.add(it) },
        )
        assertFalse(mismatch.verified)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, mismatch.profile)
        assertEquals(staleInfo.eventTypes, mismatch.effectiveEventTypes)
        assertEquals(staleInfo.flags, mismatch.effectiveFlags)
        assertEquals(1, warnLogs.size)
        assertTrue(warnLogs.first().contains("verify mismatch"))

        // 4. Null serviceInfo -> verified=false + warn log
        val missing = AccessibilityServiceProfilePolicy.applyProfileToServiceInfo(
            previousProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            targetProfile = AccessibilityServiceProfile.SUSPENDED,
            readServiceInfo = { null },
            writeServiceInfo = { error("should not write") },
            logInfo = { infoLogs.add(it) },
            logWarn = { warnLogs.add(it) },
        )
        assertFalse(missing.verified)
        assertNull(missing.effectiveEventTypes)
        assertNull(missing.effectiveFlags)
        assertEquals(2, warnLogs.size)
        assertTrue(warnLogs.last().contains("serviceInfo=null"))
    }

    @Test
    fun `ACTIVE_FULL lease watchdog forces downgrade after 3m without renewal, writes audit log, and re-upgrades on new UI task`() = runBlocking {
        assertEquals(180_000L, AccessibilityServiceProfilePolicy.DEFAULT_ACTIVE_FULL_LEASE_TIMEOUT_MS)

        // Part A: Pure state machine deterministic verification at exact 3-minute boundary
        var state = ActiveFullWatchdogState()
        val (s0, d0) = AccessibilityServiceProfilePolicy.onProfileInput(
            state = state,
            leaseInput = AccessibilityProfileLeaseInput(
                input = baseInput(isUiTaskExecuting = false),
                uiTaskLeaseEpoch = 0L,
            ),
            nowMs = 0L,
        )
        state = s0
        assertTrue(d0.changed)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, d0.activeProfile)

        // UI task 1 starts at T=1_000 -> upgrades immediately to ACTIVE_FULL with 3-minute lease (deadline = 181_000)
        val (s1, d1) = AccessibilityServiceProfilePolicy.onProfileInput(
            state = state,
            leaseInput = AccessibilityProfileLeaseInput(
                input = baseInput(isUiTaskExecuting = true),
                uiTaskLeaseEpoch = 1L,
            ),
            nowMs = 1_000L,
        )
        state = s1
        assertTrue(d1.changed)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d1.activeProfile)
        assertEquals(181_000L, state.activeFullLeaseDeadlineMs)

        // 1ms before 3-minute deadline: still ACTIVE_FULL, watchdog has not fired
        val (s2, d2) = AccessibilityServiceProfilePolicy.onWatchdogOrCooldownElapsed(state, nowMs = 180_999L)
        state = s2
        assertFalse(d2.changed)
        assertFalse(d2.forcedByWatchdog)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d2.activeProfile)

        // At exact 3-minute deadline (T=181_000): watchdog forces downgrade to IDLE_LIGHT
        val (s3, d3) = AccessibilityServiceProfilePolicy.onWatchdogOrCooldownElapsed(state, nowMs = 181_000L)
        state = s3
        assertTrue(d3.changed)
        assertTrue(d3.forcedByWatchdog)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, d3.activeProfile)
        assertEquals(AccessibilityServiceProfilePolicy.WATCHDOG_REASON_LEASE_EXPIRED, d3.watchdogReason)
        assertEquals(180_000L, d3.watchdogElapsedMs)
        assertEquals(1L, d3.expiredLeaseEpoch)

        // Stuck isUiTaskExecuting=true with same epoch does NOT bounce back to ACTIVE_FULL
        val (s4, d4) = AccessibilityServiceProfilePolicy.onProfileInput(
            state = state,
            leaseInput = AccessibilityProfileLeaseInput(
                input = baseInput(isUiTaskExecuting = true),
                uiTaskLeaseEpoch = 1L,
            ),
            nowMs = 185_000L,
        )
        state = s4
        assertFalse(d4.changed)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, d4.activeProfile)

        // New UI task renews lease (epoch=2) -> immediately upgrades back to ACTIVE_FULL with fresh 3m lease
        val (s5, d5) = AccessibilityServiceProfilePolicy.onProfileInput(
            state = state,
            leaseInput = AccessibilityProfileLeaseInput(
                input = baseInput(isUiTaskExecuting = true),
                uiTaskLeaseEpoch = 2L,
            ),
            nowMs = 190_000L,
        )
        state = s5
        assertTrue(d5.changed)
        assertTrue(d5.upgradedToActiveFull)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, d5.activeProfile)
        assertEquals(370_000L, state.activeFullLeaseDeadlineMs)

        // Part B: End-to-end coroutine flow + controller + audit callback verification
        val isPaused = MutableStateFlow(false)
        val followMode = MutableStateFlow(FollowModeState.STANDBY)
        val connState = MutableStateFlow(ConnectionState.CONNECTED)
        val isUiTaskExecuting = MutableStateFlow(false)
        val virtualDisplays = MutableStateFlow<Set<Int>>(emptySet())
        val activeHandoff = MutableStateFlow<ActiveHandoffState?>(null)
        val leaseEpoch = MutableStateFlow(0L)

        val baseFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        var backingInfo = AccessibilityServiceInfoFields(
            eventTypes = AccessibilityServiceProfilePolicy.EVENT_TYPES_NONE,
            flags = baseFlags,
            notificationTimeoutMs = 500L,
        )
        val watchdogAudits = CopyOnWriteArrayList<ProfileTransitionDecision>()
        val controller = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            initialDesiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = { backingInfo },
            writeServiceInfo = { expected -> backingInfo = expected },
            onWatchdogForceDowngrade = { decision -> watchdogAudits.add(decision) },
            retryDelaysMs = listOf(10L, 10L, 10L),
        )

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val job = scope.launch {
            val inputs = AccessibilityServiceProfilePolicy.observeProfileInputs(
                isPaused = isPaused,
                followModeState = followMode,
                connectionState = connState,
                isUiTaskExecuting = isUiTaskExecuting,
                activeVirtualDisplayIds = virtualDisplays,
                activeHandoff = activeHandoff,
                uiTaskLeaseEpoch = leaseEpoch,
            )
            val transitions = AccessibilityServiceProfilePolicy.observeEffectiveProfilesWithWatchdog(
                profileInputs = inputs,
                downgradeCooldownMs = 100L,
                activeFullLeaseTimeoutMs = 120L,
            )
            controller.collectTransitions(transitions)
        }

        try {
            delay(40L)
            assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, controller.currentProfile)

            // Stuck UI task starts and never completes
            leaseEpoch.value = 1L
            isUiTaskExecuting.value = true
            delay(40L)
            assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, controller.currentProfile)
            assertTrue(watchdogAudits.isEmpty())

            // Wait past 120ms watchdog lease timeout -> forced downgrade + audit recorded
            delay(160L)
            assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, controller.currentProfile)
            assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, controller.desiredProfile)
            assertEquals(1, watchdogAudits.size)
            assertTrue(watchdogAudits.single().forcedByWatchdog)
            assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, watchdogAudits.single().activeProfile)
            assertEquals(0, backingInfo.eventTypes)
            assertEquals(0, controller.readLiveSnapshot().effectiveEventTypes)
            assertTrue(controller.readLiveSnapshot().verified)
        } finally {
            job.cancel()
            scope.cancel()
        }
    }

    @Test
    fun `ACTIVE_FULL lease watchdog does not falsely downgrade during active virtual display, active handoff, or renewed UI tasks`() = runBlocking {
        // 1. Virtual display active -> exempt from watchdog well beyond 3 minutes
        var vdState = ActiveFullWatchdogState()
        val (vs1, vd1) = AccessibilityServiceProfilePolicy.onProfileInput(
            state = vdState,
            leaseInput = AccessibilityProfileLeaseInput(
                input = baseInput(isUiTaskExecuting = false, hasActiveVirtualDisplay = true),
                uiTaskLeaseEpoch = 0L,
            ),
            nowMs = 1_000L,
        )
        vdState = vs1
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, vd1.activeProfile)
        assertNull(vdState.activeFullLeaseDeadlineMs)

        val (vs2, vd2) = AccessibilityServiceProfilePolicy.onWatchdogOrCooldownElapsed(vdState, nowMs = 600_000L)
        vdState = vs2
        assertFalse(vd2.changed)
        assertFalse(vd2.forcedByWatchdog)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, vd2.activeProfile)

        // 2. Password handoff active -> exempt from watchdog well beyond 3 minutes
        var handoffState = ActiveFullWatchdogState()
        val (hs1, hd1) = AccessibilityServiceProfilePolicy.onProfileInput(
            state = handoffState,
            leaseInput = AccessibilityProfileLeaseInput(
                input = baseInput(isUiTaskExecuting = true, hasActiveHandoff = true),
                uiTaskLeaseEpoch = 1L,
            ),
            nowMs = 1_000L,
        )
        handoffState = hs1
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, hd1.activeProfile)
        assertNull(handoffState.activeFullLeaseDeadlineMs)

        val (hs2, hd2) = AccessibilityServiceProfilePolicy.onWatchdogOrCooldownElapsed(handoffState, nowMs = 600_000L)
        handoffState = hs2
        assertFalse(hd2.changed)
        assertFalse(hd2.forcedByWatchdog)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, hd2.activeProfile)

        // 3. Coroutine flow check: virtual display active beyond watchdog timeout stays ACTIVE_FULL with zero watchdog triggers
        val isPaused = MutableStateFlow(false)
        val followMode = MutableStateFlow(FollowModeState.STANDBY)
        val connState = MutableStateFlow(ConnectionState.CONNECTED)
        val isUiTaskExecuting = MutableStateFlow(false)
        val virtualDisplays = MutableStateFlow<Set<Int>>(emptySet())
        val activeHandoff = MutableStateFlow<ActiveHandoffState?>(null)
        val leaseEpoch = MutableStateFlow(0L)

        val transitions = CopyOnWriteArrayList<ProfileTransitionDecision>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val job = scope.launch {
            val inputs = AccessibilityServiceProfilePolicy.observeProfileInputs(
                isPaused = isPaused,
                followModeState = followMode,
                connectionState = connState,
                isUiTaskExecuting = isUiTaskExecuting,
                activeVirtualDisplayIds = virtualDisplays,
                activeHandoff = activeHandoff,
                uiTaskLeaseEpoch = leaseEpoch,
            )
            AccessibilityServiceProfilePolicy.observeEffectiveProfilesWithWatchdog(
                profileInputs = inputs,
                downgradeCooldownMs = 80L,
                activeFullLeaseTimeoutMs = 90L,
            ).collect { transitions.add(it) }
        }

        try {
            delay(30L)
            virtualDisplays.value = setOf(2)
            delay(200L) // > 2x watchdog timeout
            assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, transitions.last().activeProfile)
            assertTrue(transitions.none { it.forcedByWatchdog })

            // Switch to handoff exemption before closing virtual display -> still no false downgrade
            activeHandoff.value = ActiveHandoffState(
                handoffId = "hf-1",
                taskId = "task-1",
                action = "ui.input",
                packageName = "com.example.app",
                reason = "password_input",
                displayId = 0,
                fromVirtualDisplay = false,
                broughtToMainDisplay = true,
                timeoutSec = 60L,
                startedAtMs = 1_000L,
                deadlineAtMs = 61_000L,
            )
            virtualDisplays.value = emptySet()
            delay(200L) // > 2x watchdog timeout
            assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, transitions.last().activeProfile)
            assertTrue(transitions.none { it.forcedByWatchdog })

            // Handoff ends -> normal cooldown downgrade to IDLE_LIGHT (not watchdog)
            activeHandoff.value = null
            delay(150L)
            assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, transitions.last().activeProfile)
            assertFalse(transitions.last().forcedByWatchdog)

            // Renewed UI tasks every 50ms (< 90ms lease) stay ACTIVE_FULL without watchdog fire
            leaseEpoch.value = 1L
            isUiTaskExecuting.value = true
            delay(50L)
            leaseEpoch.value = 2L
            delay(50L)
            leaseEpoch.value = 3L
            delay(50L)
            assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, transitions.last().activeProfile)
            assertTrue(transitions.none { it.forcedByWatchdog })
        } finally {
            job.cancel()
            scope.cancel()
        }
    }

    @Test
    fun `profileObserver collect survives unexpected exceptions, logs errors, and keeps processing subsequent transitions`() = runBlocking {
        val decisions = MutableSharedFlow<ProfileTransitionDecision>(extraBufferCapacity = 8)
        val processed = CopyOnWriteArrayList<AccessibilityServiceProfile>()
        val errorLogs = CopyOnWriteArrayList<String>()
        val callIndex = AtomicInteger(0)

        val controller = AccessibilityProfileRuntimeController(
            readServiceInfo = { null },
            writeServiceInfo = {},
            logError = { msg, _ -> errorLogs.add(msg) },
        )

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val observerJob = scope.launch {
            controller.collectTransitions(decisions) { decision ->
                val idx = callIndex.incrementAndGet()
                if (idx == 1) {
                    throw IllegalStateException("simulated binder crash during profile apply")
                }
                processed.add(decision.activeProfile)
            }
        }

        try {
            delay(30L)
            assertTrue(observerJob.isActive)

            // First emission throws -> caught & logged, observer must NOT die
            decisions.emit(
                ProfileTransitionDecision(
                    activeProfile = AccessibilityServiceProfile.ACTIVE_FULL,
                    changed = true,
                    upgradedToActiveFull = true,
                ),
            )
            delay(40L)
            assertTrue("profileObserver job must remain active after exception", observerJob.isActive)
            assertEquals(1, errorLogs.size)
            assertTrue(errorLogs.single().contains("IllegalStateException"))
            assertTrue(processed.isEmpty())

            // Second & third emissions must still be collected normally
            decisions.emit(
                ProfileTransitionDecision(
                    activeProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                    changed = true,
                    upgradedToActiveFull = false,
                ),
            )
            decisions.emit(
                ProfileTransitionDecision(
                    activeProfile = AccessibilityServiceProfile.SUSPENDED,
                    changed = true,
                    upgradedToActiveFull = false,
                ),
            )
            delay(40L)
            assertTrue(observerJob.isActive)
            assertEquals(
                listOf(AccessibilityServiceProfile.IDLE_LIGHT, AccessibilityServiceProfile.SUSPENDED),
                processed,
            )
        } finally {
            observerJob.cancel()
            scope.cancel()
        }
    }

    @Test
    fun `applyAccessibilityProfile retries up to 3 times with delay, separates current vs desired, and verifies against desired`() = runBlocking {
        val baseFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        val activeFields = AccessibilityServiceInfoFields(
            eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            flags = baseFlags or AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS,
            notificationTimeoutMs = 150L,
        )

        // Case 1: Fails initial + retry #1, succeeds on retry #2 -> currentProfile updates to IDLE_LIGHT & verified=true
        var backing1: AccessibilityServiceInfoFields = activeFields
        var writeAttempts1 = 0
        val recordedDelays1 = mutableListOf<Long>()
        val controller1 = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            initialDesiredProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            readServiceInfo = { backing1 },
            writeServiceInfo = { expected ->
                writeAttempts1++
                if (writeAttempts1 >= 3) {
                    backing1 = expected
                }
            },
            retryDelaysMs = listOf(100L, 200L, 400L),
            delayFn = { ms -> recordedDelays1.add(ms) },
            nowMsProvider = { 5_000L },
        )

        val res1 = controller1.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                changed = true,
                upgradedToActiveFull = false,
            ),
        )
        assertEquals(3, writeAttempts1) // initial attempt + 2 retries
        assertEquals(listOf(100L, 200L), recordedDelays1)
        assertTrue(res1.verified)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, controller1.currentProfile)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, controller1.desiredProfile)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, res1.profile)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, res1.desiredProfile)
        assertTrue(controller1.readLiveSnapshot().verified)

        // Case 2: Fails initial + all 3 retries -> stops at max 3 retries (4 total attempts),
        // currentProfile stays ACTIVE_FULL while desiredProfile is IDLE_LIGHT, and live verified compares against desired -> false!
        var writeAttempts2 = 0
        val recordedDelays2 = mutableListOf<Long>()
        val controller2 = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            initialDesiredProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            readServiceInfo = { activeFields }, // OEM keeps ACTIVE_FULL, ignoring setServiceInfo
            writeServiceInfo = { writeAttempts2++ },
            retryDelaysMs = listOf(100L, 200L, 400L, 800L), // extra entry must be capped at MAX_APPLY_RETRIES=3
            delayFn = { ms -> recordedDelays2.add(ms) },
            nowMsProvider = { 6_000L },
        )

        val res2 = controller2.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                changed = true,
                upgradedToActiveFull = false,
            ),
        )
        assertEquals(4, writeAttempts2) // 1 initial + 3 retries max
        assertEquals(listOf(100L, 200L, 400L), recordedDelays2)
        assertFalse(res2.verified)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, controller2.currentProfile)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, controller2.desiredProfile)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, res2.profile)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, res2.desiredProfile)

        // Live readback compares against desiredProfile (IDLE_LIGHT), NOT currentProfile (ACTIVE_FULL) -> verified MUST be false!
        val liveSnap = controller2.readLiveSnapshot()
        assertFalse(liveSnap.verified)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, liveSnap.profile)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, liveSnap.desiredProfile)
        assertEquals(0, liveSnap.expectedEventTypes)
        assertEquals(500L, liveSnap.expectedNotificationTimeoutMs)
        assertEquals(activeFields.eventTypes, liveSnap.effectiveEventTypes)
        assertEquals(150L, liveSnap.effectiveNotificationTimeoutMs)

        // Even when liveInfo externally matches WAKE_ONLY's 0 eventTypes and 500ms timeout, if currentProfile != desiredProfile, verified MUST be false
        val sameSpecMismatch = AccessibilityServiceProfilePolicy.buildLiveProfileSnapshot(
            currentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            desiredProfile = AccessibilityServiceProfile.WAKE_ONLY,
            liveInfo = AccessibilityServiceInfoFields(
                eventTypes = AccessibilityServiceProfilePolicy.EVENT_TYPES_NONE,
                flags = baseFlags,
                notificationTimeoutMs = 500L,
            ),
            cachedSnapshot = null,
            nowMs = 7_000L,
        )
        assertFalse(sameSpecMismatch.verified)
        assertEquals(AccessibilityServiceProfile.IDLE_LIGHT, sameSpecMismatch.profile)
        assertEquals(AccessibilityServiceProfile.WAKE_ONLY, sameSpecMismatch.desiredProfile)

        // If OEM retains TYPE_WINDOW_STATE_CHANGED instead of 0 while in IDLE_LIGHT, verified MUST be false
        val nonZeroDrift = AccessibilityServiceProfilePolicy.buildLiveProfileSnapshot(
            currentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            desiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            liveInfo = AccessibilityServiceInfoFields(
                eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
                flags = baseFlags,
                notificationTimeoutMs = 500L,
            ),
            cachedSnapshot = null,
            nowMs = 7_500L,
        )
        assertFalse(nonZeroDrift.verified)
        assertEquals(0, nonZeroDrift.expectedEventTypes)
        assertEquals(AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED, nonZeroDrift.effectiveEventTypes)
    }

    @Test
    fun `cache policy disables cache on non-ACTIVE_FULL, enables on ACTIVE_FULL on API 33+, and skips on API below 33`() {
        assertEquals(33, AccessibilityServiceProfilePolicy.MIN_CACHE_CONTROL_API_LEVEL)
        assertFalse(AccessibilityServiceProfilePolicy.shouldEnableCache(AccessibilityServiceProfile.SUSPENDED))
        assertFalse(AccessibilityServiceProfilePolicy.shouldEnableCache(AccessibilityServiceProfile.WAKE_ONLY))
        assertFalse(AccessibilityServiceProfilePolicy.shouldEnableCache(AccessibilityServiceProfile.IDLE_LIGHT))
        assertTrue(AccessibilityServiceProfilePolicy.shouldEnableCache(AccessibilityServiceProfile.ACTIVE_FULL))

        assertFalse(AccessibilityServiceProfilePolicy.specFor(AccessibilityServiceProfile.SUSPENDED).cacheEnabled)
        assertFalse(AccessibilityServiceProfilePolicy.specFor(AccessibilityServiceProfile.WAKE_ONLY).cacheEnabled)
        assertFalse(AccessibilityServiceProfilePolicy.specFor(AccessibilityServiceProfile.IDLE_LIGHT).cacheEnabled)
        assertTrue(AccessibilityServiceProfilePolicy.specFor(AccessibilityServiceProfile.ACTIVE_FULL).cacheEnabled)

        // API 33+ applies exact boolean for each tier
        val api33Calls = mutableListOf<Pair<AccessibilityServiceProfile, Boolean>>()
        val warnLogs = mutableListOf<String>()
        listOf(
            AccessibilityServiceProfile.SUSPENDED to false,
            AccessibilityServiceProfile.WAKE_ONLY to false,
            AccessibilityServiceProfile.IDLE_LIGHT to false,
            AccessibilityServiceProfile.ACTIVE_FULL to true,
        ).forEach { (profile, expectedEnabled) ->
            val applied = AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
                profile = profile,
                sdkInt = 33,
                setCacheEnabled = { enabled ->
                    api33Calls.add(profile to enabled)
                    true
                },
                logWarn = { warnLogs.add(it) },
            )
            assertEquals(true, applied)
            assertEquals(profile to expectedEnabled, api33Calls.last())
        }
        assertEquals(4, api33Calls.size)
        assertTrue(warnLogs.isEmpty())

        // API < 33 (e.g. API 29 / 32) skips completely without calling setCacheEnabled
        var lowApiCalls = 0
        listOf(29, 31, 32).forEach { lowSdk ->
            AccessibilityServiceProfile.values().forEach { profile ->
                val res = AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
                    profile = profile,
                    sdkInt = lowSdk,
                    setCacheEnabled = {
                        lowApiCalls++
                        true
                    },
                )
                assertNull(res)
            }
        }
        assertEquals(0, lowApiCalls)

        // Exception from setCacheEnabled on API 35 is caught safely and logged
        val failed = AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
            profile = AccessibilityServiceProfile.IDLE_LIGHT,
            sdkInt = 35,
            setCacheEnabled = { throw IllegalStateException("binder dead") },
            logWarn = { warnLogs.add(it) },
        )
        assertEquals(false, failed)
        assertEquals(1, warnLogs.size)
        assertTrue(warnLogs.single().contains("IllegalStateException"))

        // shouldResetCacheAfterStandbyInspection only returns false when both current & desired are ACTIVE_FULL
        assertTrue(
            AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                AccessibilityServiceProfile.IDLE_LIGHT,
                AccessibilityServiceProfile.IDLE_LIGHT,
            ),
        )
        assertTrue(
            AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                AccessibilityServiceProfile.WAKE_ONLY,
                AccessibilityServiceProfile.WAKE_ONLY,
            ),
        )
        assertTrue(
            AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                AccessibilityServiceProfile.SUSPENDED,
                AccessibilityServiceProfile.SUSPENDED,
            ),
        )
        assertTrue(
            AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                AccessibilityServiceProfile.ACTIVE_FULL,
                AccessibilityServiceProfile.IDLE_LIGHT,
            ),
        )
        assertTrue(
            AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                AccessibilityServiceProfile.IDLE_LIGHT,
                AccessibilityServiceProfile.ACTIVE_FULL,
            ),
        )
        assertFalse(
            AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                AccessibilityServiceProfile.ACTIVE_FULL,
                AccessibilityServiceProfile.ACTIVE_FULL,
            ),
        )
    }

    @Test
    fun `runtime controller toggles cache across initial IDLE_LIGHT, ACTIVE_FULL, downgrade, retry failure, and skips on API 32`() = runBlocking {
        val baseFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS

        // 1. API 35: initial IDLE_LIGHT (even with needsWrite=false matching XML) still disables cache;
        //    ACTIVE_FULL enables cache; downgrade & watchdog disable cache.
        var backingInfo = AccessibilityServiceInfoFields(
            eventTypes = 0,
            flags = baseFlags,
            notificationTimeoutMs = 500L,
        )
        var currentCacheFlag = true // simulate framework default or prior rootInActiveWindow side effect
        val cacheCalls = mutableListOf<Boolean>()
        val controllerApi35 = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            initialDesiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = { backingInfo },
            writeServiceInfo = { backingInfo = it },
            sdkIntProvider = { 35 },
            setCacheEnabled = { enabled ->
                cacheCalls.add(enabled)
                currentCacheFlag = enabled
                true
            },
            readCacheEnabled = { currentCacheFlag },
            retryDelaysMs = listOf(1L, 1L, 1L),
            delayFn = {},
        )

        val initSnap = controllerApi35.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                changed = true,
                upgradedToActiveFull = false,
            ),
        )
        assertTrue(initSnap.verified)
        assertEquals(false, initSnap.cacheEnabled)
        assertEquals(listOf(false), cacheCalls)

        val activeSnap = controllerApi35.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.ACTIVE_FULL,
                changed = true,
                upgradedToActiveFull = true,
            ),
        )
        assertTrue(activeSnap.verified)
        assertEquals(true, activeSnap.cacheEnabled)
        assertEquals(listOf(false, true), cacheCalls)

        val watchdogDowngradeSnap = controllerApi35.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                changed = true,
                upgradedToActiveFull = false,
                forcedByWatchdog = true,
                watchdogReason = AccessibilityServiceProfilePolicy.WATCHDOG_REASON_LEASE_EXPIRED,
            ),
        )
        assertTrue(watchdogDowngradeSnap.verified)
        assertEquals(false, watchdogDowngradeSnap.cacheEnabled)
        assertEquals(listOf(false, true, false), cacheCalls)

        // 2. API 35 retry-exhausted downgrade still forces setCacheEnabled(false) as defense-in-depth
        val stuckActiveInfo = AccessibilityServiceInfoFields(
            eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            flags = baseFlags or AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS,
            notificationTimeoutMs = 150L,
        )
        val safetyDisableCalls = mutableListOf<Boolean>()
        val failingDowngradeController = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            initialDesiredProfile = AccessibilityServiceProfile.ACTIVE_FULL,
            readServiceInfo = { stuckActiveInfo },
            writeServiceInfo = { /* OEM drops setServiceInfo */ },
            sdkIntProvider = { 35 },
            setCacheEnabled = { enabled ->
                safetyDisableCalls.add(enabled)
                true
            },
            retryDelaysMs = listOf(1L, 1L, 1L),
            delayFn = {},
        )
        val failedSnap = failingDowngradeController.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.SUSPENDED,
                changed = true,
                upgradedToActiveFull = false,
            ),
        )
        assertFalse(failedSnap.verified)
        assertEquals(listOf(false), safetyDisableCalls)

        // 3. API 32 skips setCacheEnabled across all transitions and reports cacheEnabled=null
        var api32Backing = AccessibilityServiceInfoFields(
            eventTypes = 0,
            flags = baseFlags,
            notificationTimeoutMs = 500L,
        )
        var api32CacheCalls = 0
        val controllerApi32 = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            initialDesiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = { api32Backing },
            writeServiceInfo = { api32Backing = it },
            sdkIntProvider = { 32 },
            setCacheEnabled = {
                api32CacheCalls++
                true
            },
            readCacheEnabled = { null },
            retryDelaysMs = listOf(1L),
            delayFn = {},
        )
        val lowSnapActive = controllerApi32.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.ACTIVE_FULL,
                changed = true,
                upgradedToActiveFull = true,
            ),
        )
        val lowSnapIdle = controllerApi32.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                changed = true,
                upgradedToActiveFull = false,
            ),
        )
        assertTrue(lowSnapActive.verified)
        assertTrue(lowSnapIdle.verified)
        assertNull(lowSnapActive.cacheEnabled)
        assertNull(lowSnapIdle.cacheEnabled)
        assertEquals(0, api32CacheCalls)
    }

    @Test
    fun `ensureActiveFullNow upgrades immediately from IDLE_LIGHT and UiTreeExtractor honors deadlineNs`() = runBlocking {
        val baseFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        var backing = AccessibilityServiceInfoFields(
            eventTypes = 0,
            flags = baseFlags,
            notificationTimeoutMs = 500L,
        )
        var writes = 0
        var cacheEnabledState = false
        val controller = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            initialDesiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = { backing },
            writeServiceInfo = {
                writes++
                backing = it
            },
            sdkIntProvider = { 35 },
            setCacheEnabled = { enabled ->
                cacheEnabledState = enabled
                true
            },
            readCacheEnabled = { cacheEnabledState },
            retryDelaysMs = listOf(1L),
            delayFn = {},
        )

        val snap1 = controller.ensureActiveFullNow()
        assertTrue(snap1.verified)
        assertEquals(AccessibilityServiceProfile.ACTIVE_FULL, controller.currentProfile)
        assertEquals(true, cacheEnabledState)
        assertEquals(1, writes)

        // Second call when already verified ACTIVE_FULL is a 0-write fast no-op
        val snap2 = controller.ensureActiveFullNow()
        assertTrue(snap2.verified)
        assertEquals(1, writes)

        // UiTreeExtractor with an already-expired deadline returns Blocked(noAccessibilityWindow=true) immediately
        val dummyNode = object : AccessibleNodeLike {
            override val packageName: String = "com.coloros.calculator"
            override val className: String = "android.widget.FrameLayout"
            override val viewIdResourceName: String? = null
            override val text: String = "123"
            override val contentDescription: String? = null
            override val hintText: String? = null
            override val bounds: UiBounds = UiBounds(0, 0, 100, 100)
            override val isClickable: Boolean = false
            override val isEditable: Boolean = false
            override val isPassword: Boolean = false
            override val childCount: Int = 0
            override fun childAt(index: Int): AccessibleNodeLike? = null
        }
        val expiredResult = UiTreeExtractor.extract(
            root = dummyNode,
            packageName = "com.coloros.calculator",
            activityClassName = null,
            isPaused = false,
            deadlineNs = System.nanoTime() - 1_000_000L,
        )
        assertTrue(expiredResult is UiTreeCaptureResult.Blocked)
        assertTrue((expiredResult as UiTreeCaptureResult.Blocked).noAccessibilityWindow)
    }

    @Test
    fun `ensureActiveFullNow re-enables cache when ACTIVE_FULL has cache=false and early-enables on unverified upgrade`() = runBlocking {
        val baseFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        var backing = AccessibilityServiceInfoFields(
            eventTypes = 0,
            flags = baseFlags,
            notificationTimeoutMs = 500L,
        )
        var cacheEnabledState = false
        val cacheCalls = mutableListOf<Boolean>()
        val controller = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            initialDesiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = { backing },
            writeServiceInfo = { backing = it },
            sdkIntProvider = { 35 },
            setCacheEnabled = { enabled ->
                cacheCalls.add(enabled)
                cacheEnabledState = enabled
                true
            },
            readCacheEnabled = { cacheEnabledState },
            retryDelaysMs = listOf(1L),
            delayFn = {},
        )

        // 1. First upgrade succeeds and turns cache on
        val snap1 = controller.ensureActiveFullNow()
        assertTrue(snap1.verified)
        assertEquals(true, cacheEnabledState)

        // 2. Simulate external/ColorOS cache reset while currentProfile is still ACTIVE_FULL
        cacheEnabledState = false
        val snap2 = controller.ensureActiveFullNow()
        assertTrue(snap2.verified)
        assertEquals(true, cacheEnabledState)
        assertEquals(true, snap2.cacheEnabled)
        assertEquals(listOf(true, true), cacheCalls)

        // 3. Unverified upgrade (OEM strips flags) still enables cache on attempt 0 instead of stalling with cache=false
        val unverifiedCacheCalls = mutableListOf<Boolean>()
        var unverifiedCacheState = false
        val stuckIdleInfo = AccessibilityServiceInfoFields(
            eventTypes = 0,
            flags = baseFlags,
            notificationTimeoutMs = 500L,
        )
        val unverifiedController = AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            initialDesiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            readServiceInfo = { stuckIdleInfo },
            writeServiceInfo = { /* OEM ignores */ },
            sdkIntProvider = { 35 },
            setCacheEnabled = { enabled ->
                unverifiedCacheCalls.add(enabled)
                unverifiedCacheState = enabled
                true
            },
            readCacheEnabled = { unverifiedCacheState },
            retryDelaysMs = listOf(1L, 1L),
            delayFn = {},
        )
        val failedUpgrade = unverifiedController.applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.ACTIVE_FULL,
                changed = true,
                upgradedToActiveFull = true,
            ),
        )
        assertFalse(failedUpgrade.verified)
        assertEquals(true, unverifiedCacheState)
        assertEquals(listOf(true), unverifiedCacheCalls)
    }

    @Test
    fun `UiTreeExtractor returns Blocked noAccessibilityWindow when deadline hits after empty root container`() {
        val emptyRootWithSlowChild = object : AccessibleNodeLike {
            override val packageName: String = "com.coloros.calculator"
            override val className: String = "android.widget.FrameLayout"
            override val viewIdResourceName: String? = null
            override val text: String? = null
            override val contentDescription: String? = null
            override val hintText: String? = null
            override val bounds: UiBounds = UiBounds(0, 0, 1080, 2400)
            override val isClickable: Boolean = false
            override val isEditable: Boolean = false
            override val isPassword: Boolean = false
            override val childCount: Int = 5
            override fun childAt(index: Int): AccessibleNodeLike? {
                Thread.sleep(25L)
                return null
            }
        }
        val res = UiTreeExtractor.extract(
            root = emptyRootWithSlowChild,
            packageName = "com.coloros.calculator",
            activityClassName = null,
            isPaused = false,
            deadlineNs = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(10L),
        )
        assertTrue("Empty root hitting deadline must return Blocked to trigger UiAutomation fallback", res is UiTreeCaptureResult.Blocked)
        assertTrue((res as UiTreeCaptureResult.Blocked).noAccessibilityWindow)
    }
}
