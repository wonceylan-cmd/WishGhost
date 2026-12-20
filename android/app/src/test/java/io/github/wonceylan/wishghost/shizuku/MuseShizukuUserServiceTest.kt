package io.github.wonceylan.wishghost.shizuku

import android.view.KeyEvent
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import kotlinx.serialization.json.Json
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer

class MuseShizukuUserServiceTest {

    private class FakeVirtualDisplayHandle(
        override val displayId: Int,
        override val imePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome? = null,
        private val onRelease: (Int) -> Unit = {},
    ) : VirtualDisplayHandle {
        var releaseCount = 0
            private set
        var nextFrameBytes: ByteArray? = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte())
        val captureCalls = mutableListOf<Pair<Int, Int>>()

        override fun captureFrame(maxWidth: Int, quality: Int): ByteArray? {
            captureCalls += maxWidth to quality
            return nextFrameBytes
        }

        override fun release() {
            releaseCount++
            onRelease(displayId)
        }
    }

    private class FakeVirtualDisplayBackend : VirtualDisplayBackend {
        var uid = 2000
        var pkg = FakeContext.PACKAGE_NAME
        var nextDisplayId = 2
        var currentDisplay0Foreground: String? = "com.android.launcher3"
        var currentDisplay0ForegroundTask: HiddenApiSupport.DisplayTaskRecord? = null
        val displayForegrounds = linkedMapOf<Int, HiddenApiSupport.DisplayForegroundWindow?>()
        val displayTasks = linkedMapOf<Int, MutableList<HiddenApiSupport.DisplayTaskRecord>>()
        var listDisplayTasksOverride: ((Int) -> List<HiddenApiSupport.DisplayTaskRecord>)? = null
        var moveTaskToFrontResult: (taskId: Int, displayId: Int) -> Boolean = { _, _ -> true }
        val movedTasks = mutableListOf<Pair<Int, Int>>()
        var powerStateProvider: (Int) -> HiddenApiSupport.DisplayPowerState = {
            HiddenApiSupport.DisplayPowerState(
                deviceInteractive = true,
                displayState = HiddenApiSupport.DISPLAY_STATE_ON,
            )
        }
        var wakeProvider: (Int, Long) -> HiddenApiSupport.PerDisplayWakeOutcome = { _, _ ->
            HiddenApiSupport.PerDisplayWakeOutcome(
                woken = true,
                degraded = false,
                api = "IPowerManager.wakeUpWithDisplayId(5)",
                reason = "ok",
            )
        }
        var moveTaskToDisplayProvider: (Int, Int) -> HiddenApiSupport.MoveTaskToDisplayOutcome = { _, _ ->
            HiddenApiSupport.MoveTaskToDisplayOutcome(
                moved = true,
                placedInBackground = false,
                api = "IActivityTaskManager.moveRootTaskToDisplay(2)",
            )
        }
        var restoreDisplay0FgProvider: (Int) -> Boolean = { true }
        var restoreMainDisplayFocusProvider: ((Int?, String?) -> HiddenApiSupport.FocusRestoreOutcome)? = null
        var restoreMainDisplayFocusWithBaselineProvider: ((Int?, String?, HiddenApiSupport.MainDisplayFocusAndImeState?) -> HiddenApiSupport.FocusRestoreOutcome)? = null
        var focusedDisplayIdValue: Int? = null
        var mainDisplayStateProvider: (() -> HiddenApiSupport.MainDisplayFocusAndImeState?)? = null
        var moveTaskToFrontOutcomeProvider: ((taskId: Int, displayId: Int, launchBehind: Boolean) -> HiddenApiSupport.MoveTaskToFrontOutcome)? = null
        var launchAppOutcomeProvider: ((packageName: String, activityName: String?, displayId: Int, launchBehind: Boolean) -> HiddenApiSupport.LaunchAppOutcome)? = null
        val restoreMainFocusCalls = mutableListOf<Pair<Int?, String?>>()
        val restoreMainFocusBaselineCalls = mutableListOf<HiddenApiSupport.MainDisplayFocusAndImeState?>()
        var onMoveTaskToFrontEffect: ((taskId: Int, displayId: Int, launchBehind: Boolean) -> Unit)? = null
        var removeTaskProvider: (Int) -> HiddenApiSupport.RemoveTaskOutcome = {
            HiddenApiSupport.RemoveTaskOutcome(
                removed = true,
                api = "IActivityTaskManager.removeTask",
            )
        }
        var nextImePolicyOutcome: HiddenApiSupport.DisplayImePolicyOutcome? =
            HiddenApiSupport.DisplayImePolicyOutcome(
                applied = true,
                policy = HiddenApiSupport.DISPLAY_IME_POLICY_HIDE,
                policyName = "HIDE",
                degraded = false,
                api = "IWindowManager.setDisplayImePolicy(HIDE)",
            )
        var onLaunchAppEffect: ((packageName: String, activityName: String?, displayId: Int) -> Unit)? = null
        var onSleepEffect: ((Long) -> Unit)? = null
        val removedTasks = mutableListOf<Int>()
        val wakeCalls = mutableListOf<Pair<Int, Long>>()
        val eventLog = mutableListOf<String>()
        var launchResultCode = 0
        var shutdownCalled = false
        var nowMs = 1_000L
        var injectMotionResult: (action: Int, stepIndex: Int) -> Boolean = { _, _ -> true }
        var injectKeyResult: (action: Int) -> Boolean = { _ -> true }

        val createdSpecs = mutableListOf<CreatedSpec>()
        val handlesById = linkedMapOf<Int, FakeVirtualDisplayHandle>()
        val launchedApps = mutableListOf<Triple<String, String?, Int>>()
        val motionEvents = mutableListOf<RecordedMotionEvent>()
        val keyEvents = mutableListOf<RecordedKeyEvent>()
        val sleepDurations = mutableListOf<Long>()
        val appOpsQueries = mutableListOf<Pair<String?, Int>>()
        var nextAppOpsJson = """{"hours":24,"source":"hidden_api","app_count":0,"total_background_count":0,"apps":[]}"""

        data class CreatedSpec(
            val name: String,
            val width: Int,
            val height: Int,
            val densityDpi: Int,
            val flags: Int,
        )

        data class RecordedMotionEvent(
            val displayId: Int,
            val action: Int,
            val downTimeMs: Long,
            val eventTimeMs: Long,
            val x: Float,
            val y: Float,
        )

        data class RecordedKeyEvent(
            val displayId: Int,
            val action: Int,
            val downTimeMs: Long,
            val eventTimeMs: Long,
            val keyCode: Int,
        )

        override fun processUid(): Int = uid

        override fun fakePackageName(): String = pkg

        override fun uptimeMillis(): Long = nowMs

        override fun sleepMs(durationMs: Long) {
            sleepDurations += durationMs
            nowMs += durationMs
            onSleepEffect?.invoke(durationMs)
        }

        override fun createVirtualDisplay(
            name: String,
            width: Int,
            height: Int,
            densityDpi: Int,
            flags: Int,
        ): VirtualDisplayHandle {
            createdSpecs += CreatedSpec(name, width, height, densityDpi, flags)
            val id = nextDisplayId++
            val handle = FakeVirtualDisplayHandle(id, nextImePolicyOutcome) { releasedId ->
                eventLog += "release:$releasedId"
            }
            handlesById[id] = handle
            return handle
        }

        override fun displayExists(displayId: Int): Boolean {
            val handle = handlesById[displayId] ?: return false
            return handle.releaseCount == 0
        }

        override fun getDisplay0ForegroundPackage(): String? = currentDisplay0Foreground

        override fun getDisplay0ForegroundTask(): HiddenApiSupport.DisplayTaskRecord? =
            currentDisplay0ForegroundTask

        override fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow? {
            return displayForegrounds[displayId]
        }

        override fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord> {
            listDisplayTasksOverride?.let { return it(displayId) }
            return displayTasks[displayId]?.toList().orEmpty()
        }

        override fun getDisplayPowerState(displayId: Int): HiddenApiSupport.DisplayPowerState {
            return powerStateProvider(displayId)
        }

        override fun wakeVirtualDisplay(displayId: Int, uptimeMs: Long): HiddenApiSupport.PerDisplayWakeOutcome {
            wakeCalls += displayId to uptimeMs
            eventLog += "wake:$displayId"
            return wakeProvider(displayId, uptimeMs)
        }

        override fun moveTaskToDisplayBackground(
            taskId: Int,
            targetDisplayId: Int,
        ): HiddenApiSupport.MoveTaskToDisplayOutcome {
            eventLog += "move:$taskId->$targetDisplayId"
            return moveTaskToDisplayProvider(taskId, targetDisplayId)
        }

        override fun restoreDisplay0ForegroundTask(taskId: Int): Boolean {
            eventLog += "restore_d0_fg:$taskId"
            return restoreDisplay0FgProvider(taskId)
        }

        override fun restoreMainDisplayFocus(
            display0TaskId: Int?,
            display0Package: String?,
        ): HiddenApiSupport.FocusRestoreOutcome {
            restoreMainFocusCalls += display0TaskId to display0Package
            eventLog += "restore_main_focus:${display0TaskId ?: "null"}"
            restoreMainDisplayFocusProvider?.let { return it(display0TaskId, display0Package) }
            return HiddenApiSupport.FocusRestoreOutcome(
                attempted = true,
                restored = true,
                degraded = false,
                api = "IWindowManager.setFocusedDisplay(0)",
                display0TaskIdBefore = display0TaskId,
                display0PackageBefore = display0Package,
                focusedDisplayIdBefore = 2,
                focusedDisplayIdAfter = 0,
                attempts = listOf(
                    HiddenApiSupport.FocusRestoreAttempt(
                        api = "IWindowManager.setFocusedDisplay(0)",
                        ok = true,
                        focusedDisplayIdAfter = 0,
                    ),
                ),
            )
        }

        override fun restoreMainDisplayFocusWithBaseline(
            display0TaskId: Int?,
            display0Package: String?,
            baselineState: HiddenApiSupport.MainDisplayFocusAndImeState?,
        ): HiddenApiSupport.FocusRestoreOutcome {
            restoreMainFocusBaselineCalls += baselineState
            restoreMainDisplayFocusWithBaselineProvider?.let { custom ->
                restoreMainFocusCalls += display0TaskId to display0Package
                eventLog += "restore_main_focus:${display0TaskId ?: "null"}"
                return custom(display0TaskId, display0Package, baselineState)
            }
            return restoreMainDisplayFocus(display0TaskId, display0Package)
        }

        override fun getFocusedDisplayId(): Int? = focusedDisplayIdValue

        override fun getMainDisplayFocusAndImeState(): HiddenApiSupport.MainDisplayFocusAndImeState? {
            mainDisplayStateProvider?.let { return it() }
            return focusedDisplayIdValue?.let { HiddenApiSupport.MainDisplayFocusAndImeState(focusedDisplayId = it) }
        }

        override fun removeTask(taskId: Int): HiddenApiSupport.RemoveTaskOutcome {
            eventLog += "remove_task:$taskId"
            removedTasks += taskId
            val outcome = removeTaskProvider(taskId)
            if (outcome.removed) {
                displayTasks.values.forEach { list ->
                    list.removeAll { it.taskId == taskId }
                }
            }
            return outcome
        }

        override fun moveTaskToFront(taskId: Int, displayId: Int): Boolean {
            movedTasks += taskId to displayId
            if (!moveTaskToFrontResult(taskId, displayId)) {
                return false
            }
            val list = displayTasks[displayId] ?: return true
            val idx = list.indexOfFirst { it.taskId == taskId }
            if (idx >= 0) {
                val target = list.removeAt(idx)
                val updated = mutableListOf(target.copy(isForeground = true))
                list.forEach { updated += it.copy(isForeground = false) }
                list.clear()
                list.addAll(updated)
            }
            return true
        }

        override fun moveTaskToFrontWithDiagnostics(
            taskId: Int,
            displayId: Int,
            launchBehind: Boolean,
        ): HiddenApiSupport.MoveTaskToFrontOutcome {
            moveTaskToFrontOutcomeProvider?.let { custom ->
                movedTasks += taskId to displayId
                val out = custom(taskId, displayId, launchBehind)
                if (out.moved) {
                    onMoveTaskToFrontEffect?.invoke(taskId, displayId, launchBehind)
                }
                return out
            }
            val ok = moveTaskToFront(taskId, displayId)
            if (ok) {
                onMoveTaskToFrontEffect?.invoke(taskId, displayId, launchBehind)
            }
            return HiddenApiSupport.MoveTaskToFrontOutcome(
                moved = ok,
                api = "IActivityTaskManager.moveTaskToFront(5)",
                launchBehindRequested = launchBehind,
                launchBehindApplied = launchBehind,
                launchBehindApi = if (launchBehind) "ActivityOptions.makeTaskLaunchBehind+setLaunchDisplayId+NO_USER_ACTION" else null,
            )
        }

        override fun launchApp(packageName: String, activityName: String?, displayId: Int): Int {
            launchedApps += Triple(packageName, activityName, displayId)
            if (launchResultCode >= 0) {
                onLaunchAppEffect?.invoke(packageName, activityName, displayId)
            }
            return launchResultCode
        }

        override fun launchAppWithDiagnostics(
            packageName: String,
            activityName: String?,
            displayId: Int,
            launchBehind: Boolean,
        ): HiddenApiSupport.LaunchAppOutcome {
            launchAppOutcomeProvider?.let { custom ->
                launchedApps += Triple(packageName, activityName, displayId)
                val out = custom(packageName, activityName, displayId, launchBehind)
                if (out.startResult >= 0) {
                    onLaunchAppEffect?.invoke(packageName, activityName, displayId)
                }
                return out
            }
            val code = launchApp(packageName, activityName, displayId)
            val intentFlags = if (launchBehind) 0x10050000 else 0x10000000
            return HiddenApiSupport.LaunchAppOutcome(
                startResult = code,
                launchApi = "IActivityTaskManager.startActivityAsUser",
                intentFlags = intentFlags,
                launchBehindRequested = launchBehind,
                launchBehindApplied = launchBehind,
                launchBehindApi = if (launchBehind) "ActivityOptions.makeTaskLaunchBehind+setLaunchDisplayId" else null,
            )
        }

        override fun injectMotionEvent(
            displayId: Int,
            action: Int,
            downTimeMs: Long,
            eventTimeMs: Long,
            x: Float,
            y: Float,
        ): Boolean {
            val idx = motionEvents.size
            motionEvents += RecordedMotionEvent(displayId, action, downTimeMs, eventTimeMs, x, y)
            return injectMotionResult(action, idx)
        }

        override fun injectKeyEvent(
            displayId: Int,
            action: Int,
            downTimeMs: Long,
            eventTimeMs: Long,
            keyCode: Int,
        ): Boolean {
            keyEvents += RecordedKeyEvent(displayId, action, downTimeMs, eventTimeMs, keyCode)
            return injectKeyResult(action)
        }

        override fun queryAppOps(packageName: String?, hours: Int): String {
            appOpsQueries += packageName to hours
            return nextAppOpsJson
        }

        override fun shutdown() {
            shutdownCalled = true
        }
    }

    @Test
    fun `computeVirtualDisplayFlags includes all required scrcpy virtual display flags`() {
        val flags = HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        val expectedFlags = listOf(
            HiddenApiSupport.FLAG_PUBLIC,
            HiddenApiSupport.FLAG_OWN_CONTENT_ONLY,
            HiddenApiSupport.FLAG_TRUSTED,
            HiddenApiSupport.FLAG_OWN_DISPLAY_GROUP,
            HiddenApiSupport.FLAG_OWN_FOCUS,
            HiddenApiSupport.FLAG_ALWAYS_UNLOCKED,
            HiddenApiSupport.FLAG_SUPPORTS_TOUCH,
            HiddenApiSupport.FLAG_DESTROY_CONTENT_ON_REMOVAL,
        )
        expectedFlags.forEach { flag ->
            assertTrue("Expected flag $flag to be set in $flags", (flags and flag) == flag)
        }
        assertEquals(FakeContext.PACKAGE_NAME, "com.android.shell")
    }

    @Test
    fun `ping createVirtualDisplay and destroyVirtualDisplay manage lifecycle cleanly`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = {
        HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
    })

        val pingBefore = service.ping()
        assertTrue(pingBefore.startsWith("pong:"))
        assertTrue(pingBefore.contains("uid=2000"))
        assertTrue(pingBefore.contains("pkg=com.android.shell"))
        assertTrue(pingBefore.contains("displays=0"))

        val displayId = service.createVirtualDisplay(null, 0, 0, 0)
        assertEquals(2, displayId)
        assertEquals(1, backend.createdSpecs.size)
        val spec = backend.createdSpecs.single()
        assertEquals(MuseShizukuUserService.DEFAULT_VIRTUAL_DISPLAY_NAME, spec.name)
        assertEquals(720, spec.width)
        assertEquals(1600, spec.height)
        assertEquals(320, spec.densityDpi)
        assertEquals(HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }, spec.flags)
        assertEquals(setOf(2), service.activeDisplayIds())

        val pingAfterCreate = service.ping()
        assertTrue(pingAfterCreate.contains("displays=1"))

        assertTrue(service.destroyVirtualDisplay(displayId))
        assertEquals(1, backend.handlesById[displayId]?.releaseCount)
        assertTrue(service.activeDisplayIds().isEmpty())
        assertFalse(service.destroyVirtualDisplay(displayId))
    }

    @Test
    fun `createVirtualDisplay and destroyVirtualDisplay reject invalid params and display 0`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = {
        HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
    })

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.createVirtualDisplay("vd", -720, 1600, 320)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.destroyVirtualDisplay(0)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.destroyVirtualDisplay(-1)
        }
    }

    @Test
    fun `releaseAllResources releases all virtual displays and shuts down backend`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = {
        HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
    })

        val d1 = service.createVirtualDisplay("vd1", 720, 1600, 320)
        val d2 = service.createVirtualDisplay("vd2", 720, 1600, 320)
        assertEquals(setOf(d1, d2), service.activeDisplayIds())

        service.releaseAllResources()

        assertTrue(service.activeDisplayIds().isEmpty())
        assertEquals(1, backend.handlesById[d1]?.releaseCount)
        assertEquals(1, backend.handlesById[d2]?.releaseCount)
        assertTrue(backend.shutdownCalled)
    }

    @Test
    fun `launchAppOnDisplay succeeds on active virtual display when no conflict`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.android.launcher3"
        }
        val service = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = {
        HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
    })
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        val launched = service.launchAppOnDisplay("com.ss.android.ugc.aweme", null, displayId)
        assertTrue(launched)
        assertEquals(
            listOf(Triple("com.ss.android.ugc.aweme", null, displayId)),
            backend.launchedApps,
        )
    }

    @Test
    fun `launchAppOnDisplay rejects blacklisted packages and sensitive activities`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = {
        HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
    })
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        listOf(
            SecurityBlacklist.SELF_PACKAGE,
            "com.eg.android.AlipayGphone",
            "com.coloros.safecenter",
            "com.icbc",
        ).forEach { blockedPkg ->
            assertThrowsWithPrefix(ErrorCodes.ERR_BLACKLISTED_PACKAGE) {
                service.launchAppOnDisplay(blockedPkg, null, displayId)
            }
        }

        assertThrowsWithPrefix(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED) {
            service.launchAppOnDisplay(
                SecurityBlacklist.WECHAT_PACKAGE,
                "com.tencent.mm.plugin.wallet.ui.WalletBalanceManagerUI",
                displayId,
            )
        }
        assertTrue(backend.launchedApps.isEmpty())
    }

    @Test
    fun `launchAppOnDisplay rejects when target package is currently in Display0 foreground`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.ss.android.ugc.aweme"
        }
        val service = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = {
        HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
    })
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        assertThrowsWithPrefix(ErrorCodes.ERR_FOREGROUND_CONFLICT) {
            service.launchAppOnDisplay("com.ss.android.ugc.aweme", null, displayId)
        }
        // 大小写不敏感匹配主屏前台包名
        assertThrowsWithPrefix(ErrorCodes.ERR_FOREGROUND_CONFLICT) {
            service.launchAppOnDisplay("COM.SS.ANDROID.UGC.AWEME", null, displayId)
        }
        assertTrue(backend.launchedApps.isEmpty())
    }

    @Test
    fun `launchAppOnDisplay rejects main display nonexistent display and negative start result`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = {
        HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
    })

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.launchAppOnDisplay("com.example.app", null, 0)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.launchAppOnDisplay("com.example.app", null, 99)
        }

        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)
        backend.launchResultCode = -91
        assertThrowsWithPrefix(ErrorCodes.ERR_ACTION_FAILED) {
            service.launchAppOnDisplay("com.example.app", null, displayId)
        }
    }

    @Test
    fun `injectTap sends DOWN and UP on target virtual display and rejects displayId lt= 0`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        assertTrue(service.injectTap(displayId, 120f, 340f))
        assertEquals(2, backend.motionEvents.size)
        val down = backend.motionEvents[0]
        val up = backend.motionEvents[1]
        assertEquals(displayId, down.displayId)
        assertEquals(MuseShizukuServiceCore.MOTION_ACTION_DOWN, down.action)
        assertEquals(120f, down.x)
        assertEquals(340f, down.y)
        assertEquals(displayId, up.displayId)
        assertEquals(MuseShizukuServiceCore.MOTION_ACTION_UP, up.action)
        assertEquals(down.downTimeMs, up.downTimeMs)
        assertTrue(up.eventTimeMs >= down.eventTimeMs)

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectTap(0, 10f, 20f) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectTap(-2, 10f, 20f) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectTap(99, 10f, 20f) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectTap(displayId, -1f, 20f) }
    }

    @Test
    fun `injectLongPress holds DOWN for durationMs then sends UP on virtual display`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        assertTrue(service.injectLongPress(displayId, 240f, 520f))
        assertEquals(2, backend.motionEvents.size)
        val down = backend.motionEvents[0]
        val up = backend.motionEvents[1]
        assertEquals(displayId, down.displayId)
        assertEquals(MuseShizukuServiceCore.MOTION_ACTION_DOWN, down.action)
        assertEquals(240f, down.x)
        assertEquals(520f, down.y)
        assertEquals(displayId, up.displayId)
        assertEquals(MuseShizukuServiceCore.MOTION_ACTION_UP, up.action)
        assertEquals(down.downTimeMs, up.downTimeMs)
        assertEquals(650L, up.eventTimeMs - down.eventTimeMs)
        assertEquals(listOf(650L), backend.sleepDurations)

        backend.motionEvents.clear()
        backend.sleepDurations.clear()
        assertTrue(service.injectLongPress(displayId, 100f, 200f, 900L))
        assertEquals(listOf(900L), backend.sleepDurations)
        assertEquals(900L, backend.motionEvents[1].eventTimeMs - backend.motionEvents[0].eventTimeMs)

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectLongPress(0, 10f, 20f, 650L) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectLongPress(displayId, -1f, 20f, 650L) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectLongPress(displayId, 10f, 20f, 0L) }
    }

    @Test
    fun `injectSwipe sends DOWN interpolated MOVE with 8-16ms steps and UP`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        assertTrue(service.injectSwipe(displayId, 100f, 1200f, 100f, 400f, 300L))
        assertTrue(backend.motionEvents.size >= 4)
        assertEquals(MuseShizukuServiceCore.MOTION_ACTION_DOWN, backend.motionEvents.first().action)
        assertEquals(1200f, backend.motionEvents.first().y)
        assertEquals(MuseShizukuServiceCore.MOTION_ACTION_UP, backend.motionEvents.last().action)
        assertEquals(400f, backend.motionEvents.last().y)
        assertTrue(backend.motionEvents.all { it.displayId == displayId })

        val moves = backend.motionEvents.subList(1, backend.motionEvents.size - 1)
        assertTrue(moves.isNotEmpty())
        assertTrue(moves.all { it.action == MuseShizukuServiceCore.MOTION_ACTION_MOVE })
        assertTrue(backend.sleepDurations.all { it in 8L..16L })
        assertEquals(300L, backend.sleepDurations.sum())

        // 验证 MOVE 失败时触发 ACTION_CANCEL 并返回 false
        backend.motionEvents.clear()
        backend.injectMotionResult = { action, _ -> action != MuseShizukuServiceCore.MOTION_ACTION_MOVE }
        assertFalse(service.injectSwipe(displayId, 10f, 10f, 100f, 100f, 100L))
        assertEquals(MuseShizukuServiceCore.MOTION_ACTION_CANCEL, backend.motionEvents.last().action)

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.injectSwipe(0, 10f, 20f, 30f, 40f, 200L)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.injectSwipe(displayId, 10f, 20f, 30f, 40f, 0L)
        }
    }

    @Test
    fun `injectKey supports BACK HOME and other keycodes on virtual display`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        assertTrue(service.injectKey(displayId, KeyEvent.KEYCODE_BACK))
        assertTrue(service.injectKey(displayId, KeyEvent.KEYCODE_HOME))
        assertEquals(4, backend.keyEvents.size)
        assertEquals(KeyEvent.KEYCODE_BACK, backend.keyEvents[0].keyCode)
        assertEquals(MuseShizukuServiceCore.KEY_ACTION_DOWN, backend.keyEvents[0].action)
        assertEquals(MuseShizukuServiceCore.KEY_ACTION_UP, backend.keyEvents[1].action)
        assertEquals(KeyEvent.KEYCODE_HOME, backend.keyEvents[2].keyCode)
        assertTrue(backend.keyEvents.all { it.displayId == displayId })

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectKey(0, KeyEvent.KEYCODE_BACK) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.injectKey(displayId, 0) }
    }

    @Test
    fun `captureFrame enforces blacklist and sensitive activity guard before reading ImageReader`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)
        val handle = backend.handlesById[displayId]!!

        // 正常前台允许截图，且 quality=0 默认按 80 压缩
        backend.displayForegrounds[displayId] = HiddenApiSupport.DisplayForegroundWindow(
            packageName = "com.ss.android.ugc.aweme",
            activityClassName = "com.ss.android.ugc.aweme.main.MainActivity",
        )
        val bytes = service.captureFrame(displayId, 720, 0)
        assertArrayEquals(handle.nextFrameBytes, bytes)
        assertEquals(listOf(720 to 80), handle.captureCalls)

        // 命中黑名单包名拒绝截图且不读取帧
        backend.displayForegrounds[displayId] = HiddenApiSupport.DisplayForegroundWindow(
            packageName = "com.eg.android.AlipayGphone",
            activityClassName = "com.alipay.mobile.quinox.LauncherActivity",
        )
        assertThrowsWithPrefix(ErrorCodes.ERR_BLACKLISTED_PACKAGE) {
            service.captureFrame(displayId, 720, 80)
        }

        // 命中微信敏感 Activity 熔断拒绝截图且不读取帧
        backend.displayForegrounds[displayId] = HiddenApiSupport.DisplayForegroundWindow(
            packageName = SecurityBlacklist.WECHAT_PACKAGE,
            activityClassName = "com.tencent.mm.plugin.wallet.ui.WalletBalanceManagerUI",
        )
        assertThrowsWithPrefix(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED) {
            service.captureFrame(displayId, 720, 80)
        }
        assertEquals(1, handle.captureCalls.size)

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.captureFrame(0, 720, 80) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.captureFrame(displayId, 720, 101) }
    }

    @Test
    fun `queryAppOps normalizes blank packageName and validates positive hours`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }

        val resAll = service.queryAppOps("   ", 24)
        assertEquals(backend.nextAppOpsJson, resAll)
        assertEquals(listOf(null to 24), backend.appOpsQueries)

        service.queryAppOps(" com.example.app ", 12)
        assertEquals(null to 24, backend.appOpsQueries[0])
        assertEquals("com.example.app" to 12, backend.appOpsQueries[1])

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.queryAppOps(null, 0) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.queryAppOps(null, -3) }
    }

    @Test
    fun `FrameBufferProcessor crops rowStride padding and computes scaled dimensions`() {
        val width = 3
        val height = 2
        val pixelStride = 4
        val rowStride = 16 // 12 字节有效像素 + 4 字节对齐填充
        // 模拟部分 Android 设备最后一行不含尾部 padding 的缓冲区布局
        val raw = ByteArray((height - 1) * rowStride + width * pixelStride)
        for (i in 0 until 12) raw[i] = (i + 1).toByte()
        for (i in 12 until 16) raw[i] = 0x7F.toByte() // 行尾 padding 噪声
        for (i in 0 until 12) raw[rowStride + i] = (i + 21).toByte()

        val tight = FrameBufferProcessor.stripRowStridePadding(
            buffer = ByteBuffer.wrap(raw),
            width = width,
            height = height,
            pixelStride = pixelStride,
            rowStride = rowStride,
        )
        assertEquals(24, tight.size)
        assertEquals(1.toByte(), tight[0])
        assertEquals(12.toByte(), tight[11])
        assertEquals(21.toByte(), tight[12])
        assertEquals(32.toByte(), tight[23])

        assertEquals(720 to 1600, FrameBufferProcessor.computeScaledSize(1080, 2400, 720))
        assertEquals(720 to 1600, FrameBufferProcessor.computeScaledSize(720, 1600, 1080))
    }

    @Test
    fun `listDisplayTasks returns tasks and redacts blacklisted or sensitive entries`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 101,
                packageName = "com.ss.android.ugc.aweme",
                activityClassName = "com.ss.android.ugc.aweme.main.MainActivity",
                isForeground = true,
            ),
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 102,
                packageName = SecurityBlacklist.WECHAT_PACKAGE,
                activityClassName = "com.tencent.mm.plugin.wallet.ui.WalletBalanceManagerUI",
                isForeground = false,
            ),
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 103,
                packageName = "com.eg.android.AlipayGphone",
                activityClassName = "com.alipay.mobile.quinox.LauncherActivity",
                isForeground = false,
            ),
        )

        val rawJson = service.listDisplayTasks(displayId)
        val payload = Json.decodeFromString<VirtualDisplayTasksPayload>(rawJson)
        assertEquals(displayId, payload.displayId)
        assertEquals(2, payload.taskCount)
        assertEquals(2, payload.redactedCount)
        assertEquals(2, payload.tasks.size)

        assertEquals(101, payload.tasks[0].taskId)
        assertEquals("com.ss.android.ugc.aweme", payload.tasks[0].packageName)
        assertEquals("com.ss.android.ugc.aweme.main.MainActivity", payload.tasks[0].activityName)
        assertTrue(payload.tasks[0].isForeground)
        assertFalse(payload.tasks[0].redacted)

        assertEquals(102, payload.tasks[1].taskId)
        assertEquals(SecurityBlacklist.WECHAT_PACKAGE, payload.tasks[1].packageName)
        assertEquals("[REDACTED]", payload.tasks[1].activityName)
        assertFalse(payload.tasks[1].isForeground)
        assertTrue(payload.tasks[1].redacted)

        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.listDisplayTasks(0) }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) { service.listDisplayTasks(99) }
    }

    @Test
    fun `switchTaskOnDisplay brings matching task to front and enforces blacklist and display0 conflict`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.android.launcher3"
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 201,
                packageName = "com.ss.android.ugc.aweme",
                activityClassName = "com.ss.android.ugc.aweme.main.MainActivity",
                isForeground = true,
            ),
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 202,
                packageName = "com.xingin.xhs",
                activityClassName = "com.xingin.xhs.index.v2.IndexActivityV2",
                isForeground = false,
            ),
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 203,
                packageName = SecurityBlacklist.WECHAT_PACKAGE,
                activityClassName = "com.tencent.mm.plugin.wallet.ui.WalletBalanceManagerUI",
                isForeground = false,
            ),
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 204,
                packageName = "com.eg.android.AlipayGphone",
                activityClassName = "com.alipay.mobile.quinox.LauncherActivity",
                isForeground = false,
            ),
        )

        // 1. 按 package_name 切到前台
        val resByPkg = Json.decodeFromString<VirtualDisplaySwitchResult>(
            service.switchTaskOnDisplay(displayId, MuseShizukuServiceCore.UNSPECIFIED_TASK_ID, "COM.XINGIN.XHS"),
        )
        assertEquals(202, resByPkg.taskId)
        assertEquals("com.xingin.xhs", resByPkg.packageName)
        assertTrue(resByPkg.switched)
        assertEquals(listOf(202 to displayId), backend.movedTasks)
        assertTrue(backend.displayTasks[displayId]!!.first { it.taskId == 202 }.isForeground)

        // 2. 按 task_id 切回前台
        val resById = Json.decodeFromString<VirtualDisplaySwitchResult>(
            service.switchTaskOnDisplay(displayId, 201, null),
        )
        assertEquals(201, resById.taskId)
        assertEquals("com.ss.android.ugc.aweme", resById.packageName)

        // 3. Display0 前台冲突拦截（即使只传 task_id）
        backend.currentDisplay0Foreground = "com.xingin.xhs"
        assertThrowsWithPrefix(ErrorCodes.ERR_FOREGROUND_CONFLICT) {
            service.switchTaskOnDisplay(displayId, 202, null)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_FOREGROUND_CONFLICT) {
            service.switchTaskOnDisplay(displayId, MuseShizukuServiceCore.UNSPECIFIED_TASK_ID, "com.xingin.xhs")
        }

        // 4. 黑名单与敏感 Activity 拦截（即使只传 task_id）
        backend.currentDisplay0Foreground = "com.android.launcher3"
        assertThrowsWithPrefix(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED) {
            service.switchTaskOnDisplay(displayId, 203, null)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_BLACKLISTED_PACKAGE) {
            service.switchTaskOnDisplay(displayId, 204, null)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_BLACKLISTED_PACKAGE) {
            service.switchTaskOnDisplay(displayId, MuseShizukuServiceCore.UNSPECIFIED_TASK_ID, "com.coloros.safecenter")
        }

        // 5. 未找到任务、参数不一致与 moveTaskToFront 失败
        assertThrowsWithPrefix(ErrorCodes.ERR_APP_NOT_FOUND) {
            service.switchTaskOnDisplay(displayId, 999, null)
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_APP_NOT_FOUND) {
            service.switchTaskOnDisplay(displayId, MuseShizukuServiceCore.UNSPECIFIED_TASK_ID, "com.nonexistent.app")
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.switchTaskOnDisplay(displayId, 201, "com.xingin.xhs")
        }
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.switchTaskOnDisplay(displayId, MuseShizukuServiceCore.UNSPECIFIED_TASK_ID, null)
        }

        backend.moveTaskToFrontResult = { _, _ -> false }
        assertThrowsWithPrefix(ErrorCodes.ERR_ACTION_FAILED) {
            service.switchTaskOnDisplay(displayId, 202, null)
        }
    }

    @Test
    fun `launchAppOnDisplay prioritizes switching existing task on display to foreground`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.android.launcher3"
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 301,
                packageName = "com.xingin.xhs",
                activityClassName = "com.xingin.xhs.index.v2.IndexActivityV2",
                isForeground = true,
            ),
            HiddenApiSupport.DisplayTaskRecord(
                taskId = 302,
                packageName = "com.ss.android.ugc.aweme",
                activityClassName = "com.ss.android.ugc.aweme.main.MainActivity",
                isForeground = false,
            ),
        )

        // 已有任务存在时优先切前台，不触发 launchApp 冷启
        assertTrue(service.launchAppOnDisplay("com.ss.android.ugc.aweme", null, displayId))
        assertEquals(listOf(302 to displayId), backend.movedTasks)
        assertTrue(backend.launchedApps.isEmpty())

        // 指定匹配 activity_name 也优先切前台
        assertTrue(service.launchAppOnDisplay("com.xingin.xhs", ".index.v2.IndexActivityV2", displayId))
        assertEquals(listOf(302 to displayId, 301 to displayId), backend.movedTasks)
        assertTrue(backend.launchedApps.isEmpty())

        // 指定不同 activity_name 时走 launchApp 启动目标 Activity
        assertTrue(service.launchAppOnDisplay("com.xingin.xhs", "com.xingin.xhs.search.SearchActivity", displayId))
        assertEquals(listOf(Triple("com.xingin.xhs", "com.xingin.xhs.search.SearchActivity", displayId)), backend.launchedApps)

        // moveTaskToFront 失败时回退到 launchApp
        backend.launchedApps.clear()
        backend.moveTaskToFrontResult = { _, _ -> false }
        assertTrue(service.launchAppOnDisplay("com.ss.android.ugc.aweme", null, displayId))
        assertEquals(listOf(Triple("com.ss.android.ugc.aweme", null, displayId)), backend.launchedApps)
    }

    @Test
    fun `wakeVirtualDisplayIfNeeded skips when virtual display is already awake even if main screen is off, wakes only when virtual display is asleep, and degrades on API failure`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd", 720, 1600, 320)

        // 1. 主屏亮屏且虚拟屏 STATE_ON -> 不触发唤醒
        backend.powerStateProvider = {
            HiddenApiSupport.DisplayPowerState(
                deviceInteractive = true,
                displayState = HiddenApiSupport.DISPLAY_STATE_ON,
                mainDisplayInteractive = true,
                mainDisplayState = HiddenApiSupport.DISPLAY_STATE_ON,
                virtualDisplayInteractive = true,
            )
        }
        val skipped = service.wakeVirtualDisplayIfNeededInternal(displayId)
        assertFalse(skipped.triggered)
        assertFalse(skipped.woken)
        assertFalse(skipped.degraded)
        assertEquals("already_awake", skipped.reason)
        assertTrue(backend.wakeCalls.isEmpty())

        // 2. 0.4.13 关键修复：主屏息屏 (deviceInteractive=false, mainDisplayInteractive=false) 但虚拟屏已 STATE_ON -> 已醒不唤醒，绝不漏光到主屏
        backend.powerStateProvider = {
            HiddenApiSupport.DisplayPowerState(
                deviceInteractive = false,
                displayState = HiddenApiSupport.DISPLAY_STATE_ON,
                mainDisplayInteractive = false,
                mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                virtualDisplayInteractive = true,
            )
        }
        val skippedOnMainScreenOff = service.wakeVirtualDisplayIfNeededInternal(displayId)
        assertFalse(skippedOnMainScreenOff.triggered)
        assertFalse(skippedOnMainScreenOff.woken)
        assertFalse(skippedOnMainScreenOff.degraded)
        assertEquals("already_awake", skippedOnMainScreenOff.reason)
        assertEquals(false, skippedOnMainScreenOff.mainDisplayInteractiveBefore)
        assertEquals(false, skippedOnMainScreenOff.mainDisplayInteractiveAfter)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_ON, skippedOnMainScreenOff.virtualDisplayStateBefore)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_ON, skippedOnMainScreenOff.virtualDisplayStateAfter)
        assertTrue(backend.wakeCalls.isEmpty())

        // 3. 主屏息屏且虚拟屏休眠 (STATE_OFF=1) -> 触发定向唤醒，并记录唤醒前后状态（主屏保持黑屏）
        var powerQueryCount = 0
        backend.powerStateProvider = {
            powerQueryCount++
            if (powerQueryCount == 1) {
                HiddenApiSupport.DisplayPowerState(
                    deviceInteractive = false,
                    displayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    mainDisplayInteractive = false,
                    mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayInteractive = false,
                )
            } else {
                HiddenApiSupport.DisplayPowerState(
                    deviceInteractive = false,
                    displayState = HiddenApiSupport.DISPLAY_STATE_ON,
                    mainDisplayInteractive = false,
                    mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                    virtualDisplayInteractive = true,
                )
            }
        }
        val wokenOnDisplayAsleep = service.wakeVirtualDisplayIfNeededInternal(displayId)
        assertTrue(wokenOnDisplayAsleep.triggered)
        assertTrue(wokenOnDisplayAsleep.woken)
        assertFalse(wokenOnDisplayAsleep.degraded)
        assertEquals("IPowerManager.wakeUpWithDisplayId(5)", wokenOnDisplayAsleep.api)
        assertEquals(false, wokenOnDisplayAsleep.mainDisplayInteractiveBefore)
        assertEquals(false, wokenOnDisplayAsleep.mainDisplayInteractiveAfter)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_OFF, wokenOnDisplayAsleep.virtualDisplayStateBefore)
        assertEquals(HiddenApiSupport.DISPLAY_STATE_ON, wokenOnDisplayAsleep.virtualDisplayStateAfter)
        assertEquals(1, backend.wakeCalls.size)
        assertEquals(displayId, backend.wakeCalls[0].first)

        // 4. 定向唤醒 API 不可用 -> 降级不抛异常并记录原因
        backend.powerStateProvider = {
            HiddenApiSupport.DisplayPowerState(
                deviceInteractive = false,
                displayState = HiddenApiSupport.DISPLAY_STATE_DOZE,
                mainDisplayInteractive = false,
                mainDisplayState = HiddenApiSupport.DISPLAY_STATE_OFF,
                virtualDisplayInteractive = false,
            )
        }
        backend.wakeProvider = { _, _ ->
            HiddenApiSupport.PerDisplayWakeOutcome(
                woken = false,
                degraded = true,
                api = null,
                reason = "per_display_wake_api_unavailable",
            )
        }
        val degraded = service.wakeVirtualDisplayIfNeededInternal(displayId)
        assertTrue(degraded.triggered)
        assertFalse(degraded.woken)
        assertTrue(degraded.degraded)
        assertEquals("per_display_wake_api_unavailable", degraded.reason)

        // 5. 唤醒调用抛 SecurityException -> 捕获降级
        backend.wakeProvider = { _, _ -> throw SecurityException("missing DEVICE_POWER") }
        val degradedByException = service.wakeVirtualDisplayIfNeededInternal(displayId)
        assertTrue(degradedByException.triggered)
        assertFalse(degradedByException.woken)
        assertTrue(degradedByException.degraded)
        assertTrue(degradedByException.reason.orEmpty().contains("missing DEVICE_POWER"))
    }

    @Test
    fun `wakeUpVirtualDisplayWithServices passes virtual displayId strictly, rejects global wakeUp, and uses NO_CHANGE_LIGHTS on userActivity`() {
        // 1. displayId <= 0 必须直接拒绝
        val invalidZero = HiddenApiSupport.wakeUpVirtualDisplayWithServices(
            ipm = Any(),
            pm = null,
            displayId = 0,
            uptimeMs = 1234L,
        )
        assertFalse(invalidZero.woken)
        assertTrue(invalidZero.degraded)
        assertEquals("invalid_display_id:0", invalidZero.reason)

        // 2. 标准 AOSP Android 14/15 5 参 IPowerManager.wakeUpWithDisplayId：校验参数与目标虚拟屏 displayId
        val captured5 = mutableListOf<Any?>()
        val fakeIpm5 = object {
            @Suppress("unused")
            fun wakeUpWithDisplayId(time: Long, reason: Int, details: String, opPackageName: String, displayId: Int) {
                captured5.addAll(listOf(time, reason, details, opPackageName, displayId))
            }
        }
        val res5 = HiddenApiSupport.wakeUpVirtualDisplayWithServices(
            ipm = fakeIpm5,
            pm = null,
            displayId = 7,
            uptimeMs = 5555L,
        )
        assertTrue(res5.woken)
        assertFalse(res5.degraded)
        assertEquals("IPowerManager.wakeUpWithDisplayId(5)", res5.api)
        assertEquals(
            listOf(
                5555L,
                HiddenApiSupport.WAKE_REASON_APPLICATION,
                HiddenApiSupport.WAKE_DETAILS_TAG,
                FakeContext.PACKAGE_NAME,
                7,
            ),
            captured5,
        )

        // 3. 仅有危险的 IPowerManager.wakeUp(5)（无 WithDisplayId 后缀）时绝不调用，必须降级
        var globalWakeCalled = false
        val fakeIpmOnlyGlobalWake = object {
            @Suppress("unused")
            fun wakeUp(time: Long, reason: Int, details: String, opPackageName: String, maybeFlagsOrDisplay: Int) {
                globalWakeCalled = true
            }
        }
        val resNoGlobal = HiddenApiSupport.wakeUpVirtualDisplayWithServices(
            ipm = fakeIpmOnlyGlobalWake,
            pm = null,
            displayId = 7,
            uptimeMs = 6666L,
        )
        assertFalse(globalWakeCalled)
        assertFalse(resNoGlobal.woken)
        assertTrue(resNoGlobal.degraded)

        // 4. userActivity 兜底携带虚拟 displayId 与 USER_ACTIVITY_FLAG_NO_CHANGE_LIGHTS (1)
        val capturedUa = mutableListOf<Any?>()
        val fakeIpmUa = object {
            @Suppress("unused")
            fun userActivity(displayId: Int, time: Long, event: Int, flags: Int) {
                capturedUa.addAll(listOf(displayId, time, event, flags))
            }
        }
        val resUa = HiddenApiSupport.wakeUpVirtualDisplayWithServices(
            ipm = fakeIpmUa,
            pm = null,
            displayId = 9,
            uptimeMs = 7777L,
        )
        assertTrue(resUa.woken)
        assertFalse(resUa.degraded)
        assertEquals("IPowerManager.userActivity(displayId,no_change_lights)", resUa.api)
        assertEquals(
            listOf(
                9,
                7777L,
                HiddenApiSupport.USER_ACTIVITY_EVENT_TOUCH,
                HiddenApiSupport.USER_ACTIVITY_FLAG_NO_CHANGE_LIGHTS,
            ),
            capturedUa,
        )
    }

    @Test
    fun `destroyVirtualDisplay with migrateTasks true migrates tasks in reverse Z-order, releases display, and then restores and verifies Display0 foreground`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(
                taskId = 50,
                packageName = "com.android.launcher3",
                activityClassName = "com.android.launcher3.Launcher",
                isForeground = true,
            )
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val d1 = service.createVirtualDisplay("vd1", 720, 1600, 320)
        backend.displayTasks[d1] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(101, "com.ss.android.ugc.aweme", "MainActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(102, "com.xingin.xhs", "IndexActivity", isForeground = false),
            HiddenApiSupport.DisplayTaskRecord(103, "com.example.notes", "NotesActivity", isForeground = false),
        )

        // 场景 A：2 参 moveRootTaskToDisplay（placedInBackground=false），先迁移任务、再 release 虚拟屏，最后在 release 完成后恢复并校验 Display0 原前台
        val res1 = service.destroyVirtualDisplayWithMigrationInternal(d1, migrateTasks = true)
        assertTrue(res1.destroyed)
        assertEquals(MuseShizukuServiceCore.MIGRATE_POLICY_ALL, res1.migratePolicy)
        assertTrue(res1.migrationAttempted)
        assertFalse(res1.migrationDegraded)
        assertEquals(listOf(103, 102, 101), res1.migratedTaskIds)
        assertEquals(listOf(103, 102, 101), res1.migratedTasks.map { it.taskId })
        assertTrue(res1.migratedTasks.all { it.action == "migrated" && it.reason == "explicit_migrate_all" })
        assertTrue(res1.failedTaskIds.isEmpty())
        assertTrue(res1.display0ForegroundRestored)
        assertEquals(true, res1.display0ForegroundVerified)
        assertEquals(50, res1.display0ForegroundTargetTaskId)
        assertEquals(50, res1.display0ForegroundActualTaskId)
        assertEquals(
            listOf("move:103->0", "move:102->0", "move:101->0", "release:$d1", "restore_d0_fg:50", "restore_main_focus:50"),
            backend.eventLog,
        )
        assertTrue(backend.sleepDurations.contains(MuseShizukuServiceCore.DESTROY_FOCUS_RECHECK_DELAY_MS))

        // 场景 B：3 参 moveTaskToDisplay(onTop=false) 直接落后台，release 后仍执行主屏焦点恢复与 100ms 复查
        backend.eventLog.clear()
        backend.sleepDurations.clear()
        backend.moveTaskToDisplayProvider = { _, _ ->
            HiddenApiSupport.MoveTaskToDisplayOutcome(
                moved = true,
                placedInBackground = true,
                api = "IActivityTaskManager.moveTaskToDisplay(onTop=false)",
            )
        }
        val d2 = service.createVirtualDisplay("vd2", 720, 1600, 320)
        backend.displayTasks[d2] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(201, "com.example.a", "A", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(202, "com.example.b", "B", isForeground = false),
        )
        val res2 = service.destroyVirtualDisplayWithMigrationInternal(d2, migrateTasks = true)
        assertTrue(res2.destroyed)
        assertTrue(res2.migrationAttempted)
        assertFalse(res2.migrationDegraded)
        assertTrue(res2.display0ForegroundRestored)
        assertTrue(res2.display0FocusRestored)
        assertFalse(res2.display0FocusRecheckDrifted)
        assertEquals(true, res2.display0ForegroundVerified)
        assertEquals(listOf(202, 201), res2.migratedTaskIds)
        assertEquals(
            listOf("move:202->0", "move:201->0", "release:$d2", "restore_main_focus:50"),
            backend.eventLog,
        )
        assertEquals(listOf(MuseShizukuServiceCore.DESTROY_FOCUS_RECHECK_DELAY_MS), backend.sleepDurations)
    }

    @Test
    fun `destroyVirtualDisplay degrades and still destroys display when migration fails or listDisplayTasks throws`() {
        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }

        // 场景 A：部分任务迁移失败 -> 降级销毁并报告失败任务
        val d1 = service.createVirtualDisplay("vd1", 720, 1600, 320)
        backend.displayTasks[d1] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(201, "com.example.ok", "Ok", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(202, "com.example.fail", "Fail", isForeground = false),
        )
        backend.moveTaskToDisplayProvider = { taskId, _ ->
            if (taskId == 202) {
                HiddenApiSupport.MoveTaskToDisplayOutcome(
                    moved = false,
                    placedInBackground = false,
                    error = "SecurityException",
                )
            } else {
                HiddenApiSupport.MoveTaskToDisplayOutcome(
                    moved = true,
                    placedInBackground = true,
                    api = "IActivityTaskManager.moveTaskToDisplay(onTop=false)",
                )
            }
        }
        val partial = service.destroyVirtualDisplayWithMigrationInternal(d1, migrateTasks = true)
        assertTrue(partial.destroyed)
        assertEquals(1, backend.handlesById[d1]?.releaseCount)
        assertTrue(partial.migrationAttempted)
        assertTrue(partial.migrationDegraded)
        assertEquals(listOf(201), partial.migratedTaskIds)
        assertEquals(listOf(202), partial.failedTaskIds)
        assertEquals(listOf(202), partial.skippedTasks.map { it.taskId })
        assertEquals("migration_failed", partial.skippedTasks.single().action)
        assertTrue(partial.migrationError.orEmpty().contains("task_202"))

        // 场景 B：listDisplayTasks 抛异常 -> 降级销毁并报告
        val d2 = service.createVirtualDisplay("vd2", 720, 1600, 320)
        backend.listDisplayTasksOverride = { throw IllegalStateException("atm dead") }
        val listFailed = service.destroyVirtualDisplayWithMigrationInternal(d2)
        assertTrue(listFailed.destroyed)
        assertEquals(1, backend.handlesById[d2]?.releaseCount)
        assertTrue(listFailed.migrationAttempted)
        assertTrue(listFailed.migrationDegraded)
        assertTrue(listFailed.migrationError.orEmpty().contains("list_tasks_failed"))
    }

    @Test
    fun `setDisplayImePolicyWithService defaults to LOCAL(0), supports configurable HIDE(2), falls back on IllegalArgumentException, and records failures without swallowing`() {
        assertEquals(2, HiddenApiSupport.DISPLAY_IME_POLICY_HIDE)
        assertEquals(0, HiddenApiSupport.DISPLAY_IME_POLICY_LOCAL)
        assertEquals(HiddenApiSupport.DISPLAY_IME_POLICY_LOCAL, HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY)
        assertEquals("local", HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE)

        // 1. 默认设置 DISPLAY_IME_POLICY_LOCAL(0)
        val recordedCalls = mutableListOf<Pair<Int, Int>>()
        val okWm = object {
            @Suppress("unused")
            fun setDisplayImePolicy(displayId: Int, policy: Int) {
                recordedCalls += displayId to policy
            }
        }
        val okOutcome = HiddenApiSupport.setDisplayImePolicyWithService(displayId = 3, wm = okWm)
        assertTrue(okOutcome.applied)
        assertEquals(HiddenApiSupport.DISPLAY_IME_POLICY_LOCAL, okOutcome.policy)
        assertEquals("LOCAL", okOutcome.policyName)
        assertEquals("LOCAL", okOutcome.requestedPolicyName)
        assertFalse(okOutcome.degraded)
        assertFalse(okOutcome.fallbackApplied)
        assertEquals(listOf(3 to 0), recordedCalls)

        // 2. 支持显式切换为 HIDE(2)，若 ROM 拒绝 HIDE(2) 则降级到 LOCAL(0) 并保留原因
        val hideOkCalls = mutableListOf<Pair<Int, Int>>()
        val hideOkWm = object {
            @Suppress("unused")
            fun setDisplayImePolicy(displayId: Int, policy: Int) {
                hideOkCalls += displayId to policy
            }
        }
        val hideOutcome = HiddenApiSupport.setDisplayImePolicyWithService(
            displayId = 3,
            wm = hideOkWm,
            preferredPolicy = HiddenApiSupport.DISPLAY_IME_POLICY_HIDE,
        )
        assertTrue(hideOutcome.applied)
        assertEquals(HiddenApiSupport.DISPLAY_IME_POLICY_HIDE, hideOutcome.policy)
        assertEquals("HIDE", hideOutcome.policyName)
        assertFalse(hideOutcome.degraded)
        assertEquals(listOf(3 to 2), hideOkCalls)

        val fallbackCalls = mutableListOf<Pair<Int, Int>>()
        val rejectHideWm = object {
            @Suppress("unused")
            fun setDisplayImePolicy(displayId: Int, policy: Int) {
                fallbackCalls += displayId to policy
                if (policy == HiddenApiSupport.DISPLAY_IME_POLICY_HIDE) {
                    throw IllegalArgumentException("HIDE not supported on legacy ROM")
                }
            }
        }
        val fbOutcome = HiddenApiSupport.setDisplayImePolicyWithService(
            displayId = 4,
            wm = rejectHideWm,
            preferredPolicy = HiddenApiSupport.DISPLAY_IME_POLICY_HIDE,
        )
        assertTrue(fbOutcome.applied)
        assertEquals(HiddenApiSupport.DISPLAY_IME_POLICY_LOCAL, fbOutcome.policy)
        assertEquals("LOCAL", fbOutcome.policyName)
        assertEquals("HIDE", fbOutcome.requestedPolicyName)
        assertTrue(fbOutcome.degraded)
        assertTrue(fbOutcome.fallbackApplied)
        assertTrue(fbOutcome.error.orEmpty().contains("HIDE not supported"))
        assertEquals(listOf(4 to 2, 4 to 0), fallbackCalls)

        // 2b. 默认 LOCAL(0) 被 ROM 拒绝（IllegalArgumentException）时降级到 HIDE(2) 并保留原因
        val localRejectedCalls = mutableListOf<Pair<Int, Int>>()
        val rejectLocalWm = object {
            @Suppress("unused")
            fun setDisplayImePolicy(displayId: Int, policy: Int) {
                localRejectedCalls += displayId to policy
                if (policy == HiddenApiSupport.DISPLAY_IME_POLICY_LOCAL) {
                    throw IllegalArgumentException("LOCAL rejected")
                }
            }
        }
        val localFbOutcome = HiddenApiSupport.setDisplayImePolicyWithService(displayId = 4, wm = rejectLocalWm)
        assertTrue(localFbOutcome.applied)
        assertEquals(HiddenApiSupport.DISPLAY_IME_POLICY_HIDE, localFbOutcome.policy)
        assertEquals("HIDE", localFbOutcome.policyName)
        assertEquals("LOCAL", localFbOutcome.requestedPolicyName)
        assertTrue(localFbOutcome.degraded)
        assertTrue(localFbOutcome.fallbackApplied)
        assertTrue(localFbOutcome.error.orEmpty().contains("LOCAL rejected"))
        assertEquals(listOf(4 to 0, 4 to 2), localRejectedCalls)

        // 3. SecurityException / null WMS / 方法缺失 / SDK < 30 均显式记录错误，不静默吞掉
        val secWm = object {
            @Suppress("unused")
            fun setDisplayImePolicy(displayId: Int, policy: Int) {
                throw SecurityException("missing INTERNAL_SYSTEM_WINDOW")
            }
        }
        val secOutcome = HiddenApiSupport.setDisplayImePolicyWithService(displayId = 5, wm = secWm)
        assertFalse(secOutcome.applied)
        assertTrue(secOutcome.degraded)
        assertTrue(secOutcome.error.orEmpty().contains("SecurityException"))

        val missingMethodOutcome = HiddenApiSupport.setDisplayImePolicyWithService(displayId = 5, wm = Any())
        assertFalse(missingMethodOutcome.applied)
        assertTrue(missingMethodOutcome.degraded)
        assertTrue(missingMethodOutcome.error.orEmpty().contains("setDisplayImePolicy_method_unavailable"))

        val nullWmOutcome = HiddenApiSupport.setDisplayImePolicyWithService(displayId = 5, wm = null)
        assertFalse(nullWmOutcome.applied)
        assertTrue(nullWmOutcome.degraded)
        assertEquals("window_manager_service_null", nullWmOutcome.error)

        val oldSdkOutcome = HiddenApiSupport.setDisplayImePolicyWithService(displayId = 5, wm = okWm, sdkInt = 29)
        assertFalse(oldSdkOutcome.applied)
        assertTrue(oldSdkOutcome.degraded)
        assertEquals("sdk_below_r:29", oldSdkOutcome.error)

        // 4. createVirtualDisplayWithReportInternal 透出 IME policy 诊断字段
        val backend = FakeVirtualDisplayBackend().apply {
            nextImePolicyOutcome = secOutcome
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val createReport = service.createVirtualDisplayWithReportInternal("vd-ime", 720, 1600, 320)
        assertEquals(2, createReport.displayId)
        assertFalse(createReport.imePolicyApplied)
        assertTrue(createReport.imePolicyDegraded)
        assertTrue(createReport.imePolicyError.orEmpty().contains("SecurityException"))
    }

    @Test
    fun `destroyVirtualDisplay verifies Display0 foreground after release and reports mismatch`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(
                taskId = 50,
                packageName = "com.tencent.mm",
                activityClassName = "com.tencent.mm.ui.LauncherUI",
                isForeground = true,
            )
            // 模拟 2 参迁移后 Display0 前台被迁回任务 901 抢占，而 restoreDisplay0ForegroundTask 未能拉回原任务 50
            moveTaskToDisplayProvider = { taskId, _ ->
                currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(
                    taskId = taskId,
                    packageName = "com.google.android.apps.bard",
                    activityClassName = "MainActivity",
                    isForeground = true,
                )
                HiddenApiSupport.MoveTaskToDisplayOutcome(
                    moved = true,
                    placedInBackground = false,
                    api = "IActivityTaskManager.moveRootTaskToDisplay(2)",
                )
            }
            restoreDisplay0FgProvider = { true }
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }
        val d1 = service.createVirtualDisplay("vd", 720, 1600, 320)
        backend.displayTasks[d1] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(901, "com.google.android.apps.bard", "MainActivity", isForeground = true),
        )

        val res = service.destroyVirtualDisplayWithMigrationInternal(d1, migrateTasks = true)
        assertTrue(res.destroyed)
        assertEquals(
            listOf(
                "move:901->0",
                "release:$d1",
                "restore_d0_fg:50",
                "restore_main_focus:50",
                "restore_d0_fg:50",
                "restore_main_focus:50",
            ),
            backend.eventLog,
        )
        assertTrue(res.display0FocusRecheckDrifted)
        assertFalse(res.display0ForegroundRestored)
        assertEquals(false, res.display0ForegroundVerified)
        assertEquals(50, res.display0ForegroundTargetTaskId)
        assertEquals(901, res.display0ForegroundActualTaskId)
        assertTrue(res.migrationError.orEmpty().contains("restore_d0_fg_verify_mismatch"))
    }

    @Test
    fun `default destroy drops temporary and untracked tasks without migration, migrates only keep_task_on_destroy tasks, and handles async, reuse, in-app jumps, and explicit overrides`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags { _, fallback -> fallback }
        }

        // 1. 默认策略（keepTaskOnDestroy=false）：临时任务（如计算器）不回迁，destroy 时 removeTask + release 销毁
        val d1 = service.createVirtualDisplay("vd-temp", 720, 1600, 320)
        var nextTaskId = 400
        backend.onLaunchAppEffect = { pkg, act, displayId ->
            if (pkg == "com.coloros.calculator") {
                val list = backend.displayTasks.getOrPut(displayId) { mutableListOf() }
                list.add(0, HiddenApiSupport.DisplayTaskRecord(++nextTaskId, pkg, act ?: "CalcActivity", true))
            }
            // 对 com.async.app 故意不立即写入 displayTasks，模拟 launch 后异步生成 taskId
        }
        assertTrue(service.launchAppOnDisplay("com.coloros.calculator", null, d1)) // 默认 keep=false -> taskId=401
        assertTrue(service.launchAppOnDisplay("com.async.kept", null, d1, keepTaskOnDestroy = true)) // 异步生成
        // 模拟异步生成 taskId，以及同包名应用内新开任务和跨包未知弹窗任务
        backend.displayTasks[d1]!!.add(
            HiddenApiSupport.DisplayTaskRecord(402, "com.async.kept", "ResearchDetailActivity", false),
        )
        backend.displayTasks[d1]!!.add(
            HiddenApiSupport.DisplayTaskRecord(403, "com.async.kept", "DeepResearchResultTask", false),
        )
        backend.displayTasks[d1]!!.add(
            HiddenApiSupport.DisplayTaskRecord(404, "com.unknown.popup", "PopupActivity", false),
        )

        assertEquals(listOf("restore_main_focus:50", "restore_main_focus:50"), backend.eventLog)
        backend.eventLog.clear()

        val d1Res = service.destroyVirtualDisplayWithMigrationInternal(d1)
        assertTrue(d1Res.destroyed)
        assertEquals(MuseShizukuServiceCore.MIGRATE_POLICY_AUTO, d1Res.migratePolicy)
        assertEquals(listOf(403, 402), d1Res.migratedTaskIds)
        assertEquals(listOf(403, 402), d1Res.migratedTasks.map { it.taskId })
        assertTrue(d1Res.migratedTasks.all { it.packageName == "com.async.kept" && it.keptOnDestroy })
        assertEquals(listOf(401, 404), d1Res.destroyedTasks.map { it.taskId })
        assertEquals("temporary_task", d1Res.destroyedTasks.first { it.taskId == 401 }.reason)
        assertEquals("untracked_default_no_migrate", d1Res.destroyedTasks.first { it.taskId == 404 }.reason)
        assertTrue(d1Res.skippedTasks.isEmpty())
        assertEquals(listOf(401, 404), backend.removedTasks)
        assertEquals(
            listOf(
                "move:403->0",
                "move:402->0",
                "remove_task:401",
                "remove_task:404",
                "release:$d1",
                "restore_d0_fg:50",
                "restore_main_focus:50",
            ),
            backend.eventLog,
        )

        // 2. 已有任务复用（moveTaskToFront）：先默认启动(false)，再以 keepTaskOnDestroy=true 复用切前台 -> 升级为保留；
        //    之后再次默认 launch(false) 复用唤醒时不丢失保留标记
        backend.eventLog.clear()
        backend.removedTasks.clear()
        val d2 = service.createVirtualDisplay("vd-reuse", 720, 1600, 320)
        backend.displayTasks[d2] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(501, "com.google.android.apps.bard", "BardActivity", true),
        )
        assertTrue(service.launchAppOnDisplay("com.google.android.apps.bard", null, d2, keepTaskOnDestroy = false))
        assertTrue(service.launchAppOnDisplay("com.google.android.apps.bard", null, d2, keepTaskOnDestroy = true))
        assertTrue(service.launchAppOnDisplay("com.google.android.apps.bard", null, d2, keepTaskOnDestroy = false))
        val d2Res = service.destroyVirtualDisplayWithMigrationInternal(d2)
        assertEquals(listOf(501), d2Res.migratedTaskIds)
        assertTrue(d2Res.destroyedTasks.isEmpty())

        // 3. removeTask 失败/抛异常不阻断 destroy，且记录在 skipped_tasks；migrateTasks=false 强制全不回迁
        backend.eventLog.clear()
        backend.removedTasks.clear()
        backend.removeTaskProvider = { throw SecurityException("removeTask denied") }
        val d3 = service.createVirtualDisplay("vd-override-none", 720, 1600, 320)
        backend.displayTasks[d3] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(601, "com.google.android.apps.bard", "BardActivity", true),
        )
        assertTrue(service.launchAppOnDisplay("com.google.android.apps.bard", null, d3, keepTaskOnDestroy = true))
        val d3Res = service.destroyVirtualDisplayWithMigrationInternal(d3, migrateTasks = false)
        assertTrue(d3Res.destroyed)
        assertEquals(1, backend.handlesById[d3]?.releaseCount)
        assertEquals(MuseShizukuServiceCore.MIGRATE_POLICY_NONE, d3Res.migratePolicy)
        assertFalse(d3Res.migrationAttempted)
        assertTrue(d3Res.migratedTaskIds.isEmpty())
        assertTrue(d3Res.destroyedTasks.isEmpty())
        assertEquals(listOf(601), d3Res.skippedTasks.map { it.taskId })
        assertEquals("explicit_migrate_none", d3Res.skippedTasks.single().reason)
        assertEquals(false, d3Res.skippedTasks.single().removeSucceeded)
        assertTrue(d3Res.skippedTasks.single().removeError.orEmpty().contains("removeTask denied"))
    }

    @Test
    fun `removeTaskWithServices tries IActivityTaskManager then IActivityManager and captures failures`() {
        val removedByAtm = mutableListOf<Int>()
        val atmOk = object {
            @Suppress("unused")
            fun removeTask(taskId: Int): Boolean {
                removedByAtm += taskId
                return true
            }
        }
        val okRes = HiddenApiSupport.removeTaskWithServices(701, atmOk, null)
        assertTrue(okRes.removed)
        assertEquals("IActivityTaskManager.removeTask", okRes.api)
        assertEquals(listOf(701), removedByAtm)

        val atmThrows = object {
            @Suppress("unused")
            fun removeTask(taskId: Int): Boolean {
                throw SecurityException("no REMOVE_TASKS")
            }
        }
        val amOk = object {
            @Suppress("unused")
            fun removeTask(taskId: Int): Boolean = true
        }
        val fallbackRes = HiddenApiSupport.removeTaskWithServices(702, atmThrows, amOk)
        assertTrue(fallbackRes.removed)
        assertEquals("IActivityManager.removeTask", fallbackRes.api)

        val bothFail = HiddenApiSupport.removeTaskWithServices(703, atmThrows, null)
        assertFalse(bothFail.removed)
        assertTrue(bothFail.error.orEmpty().contains("SecurityException"))
    }

    @Test
    fun `computeVirtualDisplayFlags respects ownFocus toggle without altering other flags`() {
        val withOwnFocus = HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        val withoutOwnFocus = HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = false) { _, fallback -> fallback }

        assertEquals(HiddenApiSupport.FLAG_OWN_FOCUS, withOwnFocus and HiddenApiSupport.FLAG_OWN_FOCUS)
        assertEquals(0, withoutOwnFocus and HiddenApiSupport.FLAG_OWN_FOCUS)
        assertEquals(withOwnFocus and HiddenApiSupport.FLAG_OWN_FOCUS.inv(), withoutOwnFocus)

        val backend = FakeVirtualDisplayBackend()
        val service = MuseShizukuServiceCore(
            backend = backend,
            virtualDisplayFlagsProvider = {
                HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
            },
        )
        val reportDefault = service.createVirtualDisplayWithReportInternal("vd-1", 720, 1600, 320)
        assertTrue(reportDefault.ownFocus)
        assertEquals(withOwnFocus, reportDefault.flags)
        assertEquals(withOwnFocus, backend.createdSpecs[0].flags)

        val reportNoOwnFocus = service.createVirtualDisplayWithReportInternal("vd-2", 720, 1600, 320, ownFocus = false)
        assertFalse(reportNoOwnFocus.ownFocus)
        assertEquals(withoutOwnFocus, reportNoOwnFocus.flags)
        assertEquals(withoutOwnFocus, backend.createdSpecs[1].flags)
    }

    @Test
    fun `restoreMainDisplayFocusWithServices evaluates all methods sequentially without aborting on error`() {
        // 1. IWindowManager.setFocusedDisplay(0) 成功即返回
        val wmFocusedCalls = mutableListOf<Int>()
        val wmOk = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                wmFocusedCalls += displayId
            }
        }
        val res1 = HiddenApiSupport.restoreMainDisplayFocusWithServices(
            display0TaskId = 55,
            display0Package = "com.tencent.mm",
            wm = wmOk,
            atm = null,
            am = null,
            focusedDisplayProbe = { 0 },
        )
        assertTrue(res1.attempted)
        assertTrue(res1.restored)
        assertFalse(res1.degraded)
        assertEquals("IWindowManager.setFocusedDisplay(0)", res1.api)
        assertEquals(listOf(0), wmFocusedCalls)
        assertEquals(1, res1.attempts.size)

        // 2. setFocusedDisplay 抛异常 + setFocusedRootTask 抛异常 -> 不放弃，继续尝试 setFocusedTask 并成功
        val wmThrows = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                throw SecurityException("missing INTERNAL_SYSTEM_WINDOW for $displayId")
            }
        }
        val atmChainCalls = mutableListOf<String>()
        val atmPartial = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                atmChainCalls += "atm.setFocusedDisplay($displayId)"
                throw SecurityException("denied")
            }

            @Suppress("unused")
            fun setFocusedRootTask(taskId: Int) {
                atmChainCalls += "atm.setFocusedRootTask($taskId)"
                throw IllegalStateException("root task fail")
            }

            @Suppress("unused")
            fun setFocusedTask(taskId: Int) {
                atmChainCalls += "atm.setFocusedTask($taskId)"
            }
        }
        val res2 = HiddenApiSupport.restoreMainDisplayFocusWithServices(
            display0TaskId = 55,
            display0Package = "com.tencent.mm",
            wm = wmThrows,
            atm = atmPartial,
            am = null,
            focusedDisplayProbe = null,
        )
        assertTrue(res2.restored)
        assertEquals("IActivityTaskManager.setFocusedTask(55)", res2.api)
        assertEquals(
            listOf("atm.setFocusedDisplay(0)", "atm.setFocusedRootTask(55)", "atm.setFocusedTask(55)"),
            atmChainCalls,
        )
        assertEquals(4, res2.attempts.size)
        assertFalse(res2.attempts[0].ok)
        assertTrue(res2.attempts[0].error.orEmpty().contains("SecurityException"))
        assertTrue(res2.attempts[3].ok)

        // 3. setFocusedDisplay 未抛异常但 probe 发现焦点仍在 display 2 -> 继续降级至 moveTaskToFront(d0Task, d0)
        var probeDisplay = 2
        val movedToFront = mutableListOf<Pair<Int, Int>>()
        val amFallback = object {
            @Suppress("unused")
            fun moveTaskToFront(taskId: Int, flags: Int, options: android.os.Bundle?) {
                movedToFront += taskId to flags
                probeDisplay = 0
            }
        }
        val res3 = HiddenApiSupport.restoreMainDisplayFocusWithServices(
            display0TaskId = 77,
            display0Package = "com.android.notes",
            wm = wmOk,
            atm = null,
            am = amFallback,
            focusedDisplayProbe = { probeDisplay },
            optionsBundleProvider = { null },
        )
        assertTrue(res3.restored)
        assertEquals("IActivityManager.moveTaskToFront(3,task=77,d0)", res3.api)
        assertEquals(listOf(77 to HiddenApiSupport.MOVE_TASK_NO_USER_ACTION), movedToFront)
        assertTrue(res3.attempts.any { it.api == "IWindowManager.setFocusedDisplay(0)" && !it.ok && it.error == "focused_display_remained_2" })

        // 4. 所有方法都失败且无 d0TaskId -> 返回 degraded=true，记录所有 attempts 且不抛异常
        val res4 = HiddenApiSupport.restoreMainDisplayFocusWithServices(
            display0TaskId = null,
            display0Package = null,
            wm = wmThrows,
            atm = null,
            am = null,
            focusedDisplayProbe = null,
        )
        assertTrue(res4.attempted)
        assertFalse(res4.restored)
        assertTrue(res4.degraded)
        assertTrue(res4.attempts.any { it.skipped && it.error == "display0_foreground_task_unavailable" })
    }

    @Test
    fun `launchAppOnDisplayWithReportInternal dispatches all focus modes, polls task appearance, handles reuse, and never blocks on restore failure`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
        }
        val service = MuseShizukuServiceCore(
            backend = backend,
            virtualDisplayFlagsProvider = {
                HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
            },
        )
        val displayId = service.createVirtualDisplay("vd-focus", 720, 1600, 320)

        // 1. 非法 focus_mode 拒绝
        assertThrowsWithPrefix(ErrorCodes.ERR_INVALID_PARAMS) {
            service.launchAppOnDisplayWithReportInternal("com.coloros.calculator", null, displayId, focusMode = "unknown_mode")
        }

        // 2. 未传/空字符串默认使用 launch_behind_restore；若未发生焦点漂移，跳过不必要的 restoreMainDisplayFocus 避免拉锯
        var nextTaskId = 800
        backend.onLaunchAppEffect = { pkg, act, dId ->
            backend.displayTasks.getOrPut(dId) { mutableListOf() }
                .add(0, HiddenApiSupport.DisplayTaskRecord(++nextTaskId, pkg, act ?: "MainActivity", true))
        }
        val omittedRes = service.launchAppOnDisplayWithReportInternal("com.coloros.calculator", null, displayId)
        assertTrue(omittedRes.launched)
        assertEquals("launch_behind_restore", omittedRes.focusMode)
        assertTrue(omittedRes.launchBehindRequested)
        assertFalse(omittedRes.restoreAttempted)
        assertEquals(MuseShizukuServiceCore.RESTORE_API_SKIPPED_NO_FOCUS_DRIFT, omittedRes.restoreApi)
        assertEquals(false, omittedRes.focusDriftDetected)
        assertTrue(backend.restoreMainFocusCalls.isEmpty())

        // 2b. 同一应用已在虚拟屏前台且未指定新 Activity -> 复用短路，跳过 moveTaskToFront 与焦点恢复
        val blankRes = service.launchAppOnDisplayWithReportInternal("com.coloros.calculator", null, displayId, focusMode = "   ")
        assertTrue(blankRes.launched)
        assertEquals("launch_behind_restore", blankRes.focusMode)
        assertTrue(blankRes.taskReused)
        assertEquals(MuseShizukuServiceCore.LAUNCH_API_ALREADY_FOREGROUND_REUSED, blankRes.launchApi)
        assertFalse(blankRes.launchBehindRequested)
        assertFalse(blankRes.restoreAttempted)
        assertFalse(blankRes.restoreSucceeded)
        assertFalse(blankRes.restoreDegraded)
        assertEquals(MuseShizukuServiceCore.RESTORE_API_SKIPPED_ALREADY_FOREGROUND, blankRes.restoreApi)
        assertTrue(backend.restoreMainFocusCalls.isEmpty())
        assertTrue(backend.movedTasks.isEmpty())

        backend.restoreMainFocusCalls.clear()
        val explicitDefaultRes = service.launchAppOnDisplayWithReportInternal(
            "com.example.defaultapp",
            null,
            displayId,
            focusMode = "default",
        )
        assertTrue(explicitDefaultRes.launched)
        assertEquals("default", explicitDefaultRes.focusMode)
        assertFalse(explicitDefaultRes.launchBehindRequested)
        assertFalse(explicitDefaultRes.restoreAttempted)
        assertTrue(backend.restoreMainFocusCalls.isEmpty())

        // 3. launch_behind 模式：透传 launchBehind=true；将 calculator 置为后台任务以测试后台切前台复用路径（不短路）
        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(899, "com.example.other", "OtherActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(801, "com.coloros.calculator", "MainActivity", isForeground = false),
        )
        val behindReuse = service.launchAppOnDisplayWithReportInternal(
            "com.coloros.calculator",
            null,
            displayId,
            focusMode = "launch_behind",
        )
        assertTrue(behindReuse.launched)
        assertTrue(behindReuse.taskReused)
        assertTrue(behindReuse.launchBehindRequested)
        assertTrue(behindReuse.launchBehindApplied)
        assertFalse(behindReuse.restoreAttempted)
        assertEquals(listOf(801 to displayId), backend.movedTasks)

        // 4. restore_main_focus 模式（冷启异步任务轮询）：延迟到第 3 次轮询任务才出现且发生焦点漂移，立即触发 restoreMainDisplayFocus
        var pollCount = 0
        backend.onLaunchAppEffect = null
        backend.listDisplayTasksOverride = { dId ->
            pollCount++
            val base = backend.displayTasks[dId].orEmpty()
            if (pollCount >= 3) {
                backend.focusedDisplayIdValue = displayId
                base + HiddenApiSupport.DisplayTaskRecord(802, "com.example.async", "AsyncActivity", true)
            } else {
                base
            }
        }
        backend.restoreMainDisplayFocusProvider = { taskId, pkg ->
            backend.focusedDisplayIdValue = 0
            HiddenApiSupport.FocusRestoreOutcome(
                attempted = true,
                restored = true,
                degraded = false,
                api = "IWindowManager.setFocusedDisplay(0)",
                display0TaskIdBefore = taskId,
                display0PackageBefore = pkg,
                focusedDisplayIdBefore = displayId,
                focusedDisplayIdAfter = 0,
            )
        }
        val restoreCold = service.launchAppOnDisplayWithReportInternal(
            "com.example.async",
            null,
            displayId,
            focusMode = "restore_main_focus",
        )
        assertTrue(restoreCold.launched)
        assertFalse(restoreCold.taskReused)
        assertEquals("restore_main_focus", restoreCold.focusMode)
        assertEquals(true, restoreCold.taskAppearanceConfirmed)
        assertTrue((restoreCold.taskAppearanceWaitMs ?: 0L) >= 100L)
        assertTrue(restoreCold.restoreAttempted)
        assertTrue(restoreCold.restoreSucceeded)
        assertFalse(restoreCold.restoreDegraded)
        assertEquals(true, restoreCold.focusDriftDetected)
        assertEquals(50, restoreCold.display0TaskIdBefore)
        assertEquals("com.tencent.mm", restoreCold.display0PackageBefore)
        assertEquals(listOf(50 to "com.tencent.mm"), backend.restoreMainFocusCalls)

        // 5. launch_behind_restore + 发生焦点漂移且恢复焦点抛异常 + launch_behind 降级 -> 不阻断 launch 成功
        backend.listDisplayTasksOverride = null
        backend.focusedDisplayIdValue = 0
        backend.displayTasks[displayId]?.add(
            HiddenApiSupport.DisplayTaskRecord(803, "com.example.combo", "ComboActivity", false),
        )
        backend.moveTaskToFrontOutcomeProvider = { _, _, _ ->
            HiddenApiSupport.MoveTaskToFrontOutcome(
                moved = true,
                api = "IActivityTaskManager.moveTaskToFront(5)",
                launchBehindRequested = true,
                launchBehindApplied = false,
                launchBehindFallback = true,
                launchBehindError = "SecurityException:denied",
            )
        }
        backend.onMoveTaskToFrontEffect = { _, dId, _ ->
            backend.focusedDisplayIdValue = dId
        }
        backend.restoreMainDisplayFocusProvider = { _, _ ->
            throw IllegalStateException("wm binder busy")
        }
        val comboReuse = service.launchAppOnDisplayWithReportInternal(
            "com.example.combo",
            null,
            displayId,
            focusMode = "launch_behind_restore",
        )
        assertTrue(comboReuse.launched)
        assertTrue(comboReuse.taskReused)
        assertTrue(comboReuse.launchBehindFallback)
        assertEquals("SecurityException:denied", comboReuse.launchBehindError)
        assertTrue(comboReuse.restoreAttempted)
        assertFalse(comboReuse.restoreSucceeded)
        assertTrue(comboReuse.restoreDegraded)
        assertTrue(comboReuse.restoreError.orEmpty().contains("wm binder busy"))
    }

    @Test
    fun `launchAppOnDisplayWithReportInternal short-circuits already foreground reuse and keeps moveTaskToFront for background or explicit activity`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd-reuse-shortcircuit", 720, 1600, 320)
        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(901, "com.larus.nova", "MainActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(902, "com.coloros.calculator", "CalculatorActivity", isForeground = false),
        )

        // 1. 已在虚拟屏前台且未指定新 Activity -> 直接复用短路，不调用 moveTaskToFront 与 restoreMainDisplayFocus
        val shortCircuit = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.larus.nova",
            activityName = null,
            displayId = displayId,
            keepTaskOnDestroy = true,
            focusMode = "launch_behind_restore",
        )
        assertTrue(shortCircuit.launched)
        assertTrue(shortCircuit.taskReused)
        assertEquals(901, shortCircuit.taskId)
        assertEquals(MuseShizukuServiceCore.LAUNCH_API_ALREADY_FOREGROUND_REUSED, shortCircuit.launchApi)
        assertFalse(shortCircuit.launchBehindRequested)
        assertFalse(shortCircuit.restoreAttempted)
        assertFalse(shortCircuit.restoreSucceeded)
        assertFalse(shortCircuit.restoreDegraded)
        assertEquals(MuseShizukuServiceCore.RESTORE_API_SKIPPED_ALREADY_FOREGROUND, shortCircuit.restoreApi)
        assertEquals(0L, shortCircuit.taskAppearanceWaitMs)
        assertEquals(true, shortCircuit.taskAppearanceConfirmed)
        assertEquals(0, shortCircuit.focusedDisplayIdBefore)
        assertEquals(0, shortCircuit.focusedDisplayIdAfter)
        assertTrue(backend.movedTasks.isEmpty())
        assertTrue(backend.launchedApps.isEmpty())
        assertTrue(backend.restoreMainFocusCalls.isEmpty())
        assertTrue(backend.sleepDurations.isEmpty())

        // 2. 指定了与当前前台一致的 Activity（含短名/相对名/全限定名）-> 同样命中已前台短路，跳过 moveTaskToFront 与焦点恢复
        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(901, "com.larus.nova", "com.larus.nova.MainActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(902, "com.coloros.calculator", "CalculatorActivity", isForeground = false),
        )
        listOf(".MainActivity", "com.larus.nova.MainActivity").forEach { matchingAct ->
            val explicitAct = service.launchAppOnDisplayWithReportInternal(
                packageName = "com.larus.nova",
                activityName = matchingAct,
                displayId = displayId,
                focusMode = "launch_behind_restore",
            )
            assertTrue(explicitAct.launched)
            assertTrue(explicitAct.taskReused)
            assertEquals(901, explicitAct.taskId)
            assertEquals(matchingAct, explicitAct.activityName)
            assertEquals(MuseShizukuServiceCore.LAUNCH_API_ALREADY_FOREGROUND_REUSED, explicitAct.launchApi)
            assertFalse(explicitAct.launchBehindRequested)
            assertFalse(explicitAct.restoreAttempted)
            assertEquals(MuseShizukuServiceCore.RESTORE_API_SKIPPED_ALREADY_FOREGROUND, explicitAct.restoreApi)
            assertTrue(backend.movedTasks.isEmpty())
            assertTrue(backend.launchedApps.isEmpty())
            assertTrue(backend.restoreMainFocusCalls.isEmpty())
        }

        // 2b. 指定了不同的 Activity -> 不命中短路，走启动路径
        val differentAct = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.larus.nova",
            activityName = ".DetailActivity",
            displayId = displayId,
            focusMode = "launch_behind_restore",
        )
        assertTrue(differentAct.launched)
        assertFalse(differentAct.taskReused)
        assertEquals(1, backend.launchedApps.size)
        assertEquals(".DetailActivity", backend.launchedApps.single().second)
        backend.launchedApps.clear()

        // 3. 任务在虚拟屏后台需切前台 -> 不短路，执行 moveTaskToFront；仅当发生焦点漂移时才触发 restoreMainDisplayFocus
        backend.movedTasks.clear()
        backend.restoreMainFocusCalls.clear()
        backend.onMoveTaskToFrontEffect = { _, dId, _ ->
            backend.focusedDisplayIdValue = dId
        }
        backend.restoreMainDisplayFocusProvider = { taskId, pkg ->
            backend.focusedDisplayIdValue = 0
            HiddenApiSupport.FocusRestoreOutcome(
                attempted = true,
                restored = true,
                degraded = false,
                api = "IWindowManager.setFocusedDisplay(0)",
                display0TaskIdBefore = taskId,
                display0PackageBefore = pkg,
                focusedDisplayIdBefore = displayId,
                focusedDisplayIdAfter = 0,
            )
        }
        val bgToFg = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.coloros.calculator",
            activityName = null,
            displayId = displayId,
            focusMode = "launch_behind_restore",
        )
        assertTrue(bgToFg.launched)
        assertTrue(bgToFg.taskReused)
        assertEquals(902, bgToFg.taskId)
        assertEquals(listOf(902 to displayId), backend.movedTasks)
        assertTrue(bgToFg.restoreAttempted)
        assertTrue(bgToFg.restoreSucceeded)
        assertEquals(1, backend.restoreMainFocusCalls.size)

        // 4. 短路时仍正确记录 keep_task_on_destroy=true（以 902 已在前台验证）
        backend.movedTasks.clear()
        backend.restoreMainFocusCalls.clear()
        val keepUpgrade = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.coloros.calculator",
            activityName = null,
            displayId = displayId,
            keepTaskOnDestroy = true,
            focusMode = "launch_behind_restore",
        )
        assertTrue(keepUpgrade.taskReused)
        assertTrue(backend.movedTasks.isEmpty())
        val destroyRes = service.destroyVirtualDisplayWithMigrationInternal(displayId)
        assertEquals(listOf(901, 902), destroyRes.migratedTaskIds.sorted())
    }

    @Test
    fun `InputMethodDumpParser parses Android 11-16 IMMS dump formats and multi-user sections`() {
        val healthyDump = """
            Input method service state:
              User #0:
                mCurMethodId=com.sohu.inputmethod.sogou/.SogouIME
                mCurClient=ClientState{a1b2c3 mUid=10123 mPid=4567 mSelfReportedDisplayId=0}
                mCurFocusedWindow=Window{4e5f6a7 u0 com.tencent.mm/com.tencent.mm.ui.chatting.ChattingUI}
                mCurFocusedWindowClient=ClientState{a1b2c3 mUid=10123 mPid=4567 mSelfReportedDisplayId=0}
                mCurEditorInfo=EditorInfo{inputType=0x20001 packageName=com.tencent.mm}
                mBoundToMethod=true
                mInputShown=true
                mShowRequested=true
              User #10:
                mCurFocusedWindow=null
                mBoundToMethod=false
                mInputShown=false
        """.trimIndent()
        val parsedHealthy = HiddenApiSupport.InputMethodDumpParser.parse(healthyDump, currentUserId = 0)
        assertEquals(0, parsedHealthy?.imeDisplayId)
        assertEquals("com.tencent.mm", parsedHealthy?.imeFocusedWindowPackage)
        assertEquals(true, parsedHealthy?.imeFocusedWindowPresent)
        assertEquals(true, parsedHealthy?.imeBoundToMethod)
        assertEquals(true, parsedHealthy?.imeInputShown)
        assertEquals(true, parsedHealthy?.imeShowRequested)

        val desyncedDump = """
            Input method service state:
              mCurClient=ClientState{99aa11 uid=10200 pid=8888 displayId=2}
              mCurFocusedWindow=null
              mBoundToMethod=false
              mInputShown=false
        """.trimIndent()
        val parsedDesynced = HiddenApiSupport.InputMethodDumpParser.parse(desyncedDump, currentUserId = 0)
        assertEquals(2, parsedDesynced?.imeDisplayId)
        assertEquals(null, parsedDesynced?.imeFocusedWindowPackage)
        assertEquals(false, parsedDesynced?.imeFocusedWindowPresent)
        assertEquals(false, parsedDesynced?.imeBoundToMethod)
        assertEquals(false, parsedDesynced?.imeInputShown)
    }

    @Test
    fun `restoreMainDisplayFocusWithServices does not short-circuit on focusedDisplayId 0 when IME is desynced and advances to task-level restore`() {
        val baseline = HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = 0,
            focusedRootTaskId = 55,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            ime = HiddenApiSupport.ImeFocusSnapshot(
                imeDisplayId = 0,
                imeFocusedWindowPackage = "com.tencent.mm",
                imeFocusedWindowPresent = true,
                imeBoundToMethod = true,
                imeInputShown = true,
            ),
        )
        // 模拟主屏 focusedDisplayId 仍是 0，但 IMMS 已丢失焦点窗口且软键盘退出（setFocusedDisplay(0) 为空操作）
        var currentState = HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = 0,
            focusedRootTaskId = 55,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            ime = HiddenApiSupport.ImeFocusSnapshot(
                imeDisplayId = 0,
                imeFocusedWindowPackage = null,
                imeFocusedWindowPresent = false,
                imeBoundToMethod = false,
                imeInputShown = false,
            ),
        )
        val callTrace = mutableListOf<String>()
        val wm = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                callTrace += "wm.setFocusedDisplay($displayId)"
                // focusedDisplayId 本就为 0，setFocusedDisplay(0) 不修复 IME 绑定
            }
        }
        val atm = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                callTrace += "atm.setFocusedDisplay($displayId)"
            }

            @Suppress("unused")
            fun setFocusedRootTask(taskId: Int) {
                callTrace += "atm.setFocusedRootTask($taskId)"
                // 任务级重聚焦恢复了窗口焦点与 IMMS 绑定（且不强弹软键盘：imeInputShown 仍为 false）
                currentState = currentState.copy(
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = "com.tencent.mm",
                        imeFocusedWindowPresent = true,
                        imeBoundToMethod = true,
                        imeInputShown = false,
                    ),
                )
            }
        }

        val outcome = HiddenApiSupport.restoreMainDisplayFocusWithServices(
            display0TaskId = 55,
            display0Package = "com.tencent.mm",
            wm = wm,
            atm = atm,
            am = null,
            baselineState = baseline,
            mainDisplayStateProbe = { currentState },
        )
        assertTrue(outcome.attempted)
        assertTrue(outcome.restored)
        assertFalse(outcome.degraded)
        assertTrue(outcome.imeDesyncDetected)
        assertEquals(true, outcome.imeConnectionHealthyAfter)
        assertEquals(false, outcome.imeInputShownPreserved)
        assertEquals(false, outcome.imeHealthyAfter)
        assertEquals("IActivityTaskManager.setFocusedRootTask(55)", outcome.api)
        assertEquals(
            listOf("wm.setFocusedDisplay(0)", "atm.setFocusedDisplay(0)", "atm.setFocusedRootTask(55)"),
            callTrace,
        )
        assertFalse(outcome.attempts[0].ok)
        assertEquals("ime_focused_window_lost", outcome.attempts[0].error)
        assertTrue(outcome.attempts[2].ok)
    }

    @Test
    fun `launchAppOnDisplayWithReportInternal avoids focus tug-of-war when launch_behind preserves IME and recovers immediately when IME desyncs at focusedDisplayId 0`() {
        // 1. 后台任务切前台且 launch_behind 未破坏主屏焦点与 IME -> 零恢复、零拉锯
        val cleanBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
            mainDisplayStateProvider = {
                HiddenApiSupport.MainDisplayFocusAndImeState(
                    focusedDisplayId = 0,
                    focusedRootTaskId = 50,
                    focusedRootTaskDisplayId = 0,
                    focusedRootTaskPackage = "com.tencent.mm",
                    focusedWindowPackage = "com.tencent.mm",
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = "com.tencent.mm",
                        imeFocusedWindowPresent = true,
                        imeBoundToMethod = true,
                        imeInputShown = true,
                    ),
                )
            }
        }
        val cleanService = MuseShizukuServiceCore(cleanBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val cleanVd = cleanService.createVirtualDisplay("vd-clean-switch", 720, 1600, 320)
        cleanBackend.displayTasks[cleanVd] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(901, "com.larus.nova", "MainActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(902, "com.coloros.calculator", "CalcActivity", isForeground = false),
        )
        val cleanSwitch = cleanService.launchAppOnDisplayWithReportInternal(
            packageName = "com.coloros.calculator",
            activityName = null,
            displayId = cleanVd,
            focusMode = "launch_behind_restore",
        )
        assertTrue(cleanSwitch.launched)
        assertTrue(cleanSwitch.taskReused)
        assertEquals(902, cleanSwitch.taskId)
        assertFalse(cleanSwitch.restoreAttempted)
        assertEquals(MuseShizukuServiceCore.RESTORE_API_SKIPPED_NO_FOCUS_DRIFT, cleanSwitch.restoreApi)
        assertEquals(false, cleanSwitch.focusDriftDetected)
        assertEquals(false, cleanSwitch.imeDesyncDetected)
        assertEquals(true, cleanSwitch.imeHealthyAfter)
        assertEquals(true, cleanSwitch.imeInputShownBefore)
        assertEquals(true, cleanSwitch.imeInputShownAfter)
        assertTrue(cleanBackend.restoreMainFocusCalls.isEmpty())

        // 2. 后台任务切前台时 focusedDisplayId 仍是 0 但 IME 失步（mInputShown=false, mCurFocusedWindow=null）：
        //    必须先于 80ms 等待在 0ms 立即恢复，透传基线快照，且复查不重复触发第二次恢复
        var imeHealthy = true
        var imeShown = true
        val desyncBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
            mainDisplayStateProvider = {
                HiddenApiSupport.MainDisplayFocusAndImeState(
                    focusedDisplayId = 0,
                    focusedRootTaskId = 50,
                    focusedRootTaskDisplayId = 0,
                    focusedRootTaskPackage = "com.tencent.mm",
                    focusedWindowPackage = "com.tencent.mm",
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = if (imeHealthy) "com.tencent.mm" else null,
                        imeFocusedWindowPresent = imeHealthy,
                        imeBoundToMethod = imeHealthy,
                        imeInputShown = imeShown,
                    ),
                )
            }
            onMoveTaskToFrontEffect = { _, _, _ ->
                eventLog += "move_vd_task"
                imeHealthy = false
                imeShown = false
            }
            restoreMainDisplayFocusWithBaselineProvider = { taskId, pkg, baseline ->
                assertEquals(true, baseline?.ime?.imeInputShown)
                imeHealthy = true
                HiddenApiSupport.FocusRestoreOutcome(
                    attempted = true,
                    restored = true,
                    degraded = false,
                    api = "IActivityTaskManager.setFocusedRootTask(50)",
                    display0TaskIdBefore = taskId,
                    display0PackageBefore = pkg,
                    focusedDisplayIdBefore = 0,
                    focusedDisplayIdAfter = 0,
                    imeHealthyAfter = true,
                    imeDesyncDetected = true,
                    imeInputShownAfter = false,
                )
            }
        }
        val desyncService = MuseShizukuServiceCore(desyncBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val desyncVd = desyncService.createVirtualDisplay("vd-ime-desync", 720, 1600, 320)
        desyncBackend.displayTasks[desyncVd] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(911, "com.larus.nova", "MainActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(912, "com.coloros.calculator", "CalcActivity", isForeground = false),
        )
        val desyncSwitch = desyncService.launchAppOnDisplayWithReportInternal(
            packageName = "com.coloros.calculator",
            activityName = null,
            displayId = desyncVd,
            focusMode = "launch_behind_restore",
        )
        assertTrue(desyncSwitch.launched)
        assertTrue(desyncSwitch.taskReused)
        assertTrue(desyncSwitch.restoreAttempted)
        assertTrue(desyncSwitch.restoreSucceeded)
        assertEquals(true, desyncSwitch.focusDriftDetected)
        assertEquals(true, desyncSwitch.imeDesyncDetected)
        assertEquals(true, desyncSwitch.imeConnectionHealthyAfter)
        assertEquals(false, desyncSwitch.imeInputShownPreserved)
        assertEquals(false, desyncSwitch.imeHealthyAfter)
        assertEquals("IActivityTaskManager.setFocusedRootTask(50)", desyncSwitch.restoreApi)
        assertEquals(1, desyncBackend.restoreMainFocusCalls.size)
        assertEquals(1, desyncBackend.restoreMainFocusBaselineCalls.size)

        // 3. startActivityAsUser 复用兜底路径（moveTaskToFront 返回 false 走 launchAppWithDiagnostics）同样遵循零拉锯/失步恢复
        val fallbackBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
            moveTaskToFrontResult = { _, _ -> false }
            mainDisplayStateProvider = {
                HiddenApiSupport.MainDisplayFocusAndImeState(
                    focusedDisplayId = 0,
                    focusedRootTaskId = 50,
                    focusedRootTaskDisplayId = 0,
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = "com.tencent.mm",
                        imeFocusedWindowPresent = true,
                        imeBoundToMethod = true,
                        imeInputShown = true,
                    ),
                )
            }
        }
        val fallbackService = MuseShizukuServiceCore(fallbackBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val fallbackVd = fallbackService.createVirtualDisplay("vd-start-reuse", 720, 1600, 320)
        fallbackBackend.displayTasks[fallbackVd] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(921, "com.larus.nova", "MainActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(922, "com.coloros.calculator", "CalcActivity", isForeground = false),
        )
        val fallbackReuse = fallbackService.launchAppOnDisplayWithReportInternal(
            packageName = "com.coloros.calculator",
            activityName = null,
            displayId = fallbackVd,
            focusMode = "launch_behind_restore",
        )
        assertTrue(fallbackReuse.launched)
        assertFalse(fallbackReuse.restoreAttempted)
        assertEquals(MuseShizukuServiceCore.RESTORE_API_SKIPPED_NO_FOCUS_DRIFT, fallbackReuse.restoreApi)
        assertEquals(1, fallbackBackend.launchedApps.size)
        assertTrue(fallbackBackend.restoreMainFocusCalls.isEmpty())
    }

    @Test
    fun `destroyVirtualDisplay restores main display focus on temporary-only path and compensates once after 100ms only when focus or task drifts`() {
        // 1. 全临时任务路径（无任务回迁），release 后无漂移：执行一次主屏焦点恢复 + 100ms 复查后不重复补恢复
        val stableBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
        }
        val stableService = MuseShizukuServiceCore(stableBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val dTemp = stableService.createVirtualDisplay("vd-temp-only", 720, 1600, 320)
        stableBackend.displayTasks[dTemp] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(701, "com.larus.nova", "MainActivity", isForeground = true),
        )
        val stableDestroy = stableService.destroyVirtualDisplayWithMigrationInternal(dTemp)
        assertTrue(stableDestroy.destroyed)
        assertFalse(stableDestroy.migrationAttempted)
        assertEquals(listOf(701), stableDestroy.destroyedTasks.map { it.taskId })
        assertTrue(stableDestroy.display0ForegroundRestored)
        assertTrue(stableDestroy.display0FocusRestored)
        assertFalse(stableDestroy.display0FocusRecheckDrifted)
        assertEquals(true, stableDestroy.display0ForegroundVerified)
        assertEquals(50, stableDestroy.display0ForegroundTargetTaskId)
        assertEquals(50, stableDestroy.display0ForegroundActualTaskId)
        assertEquals(0, stableDestroy.focusedDisplayIdBefore)
        assertEquals(0, stableDestroy.focusedDisplayIdAfter)
        assertEquals(
            listOf("remove_task:701", "release:$dTemp", "restore_main_focus:50"),
            stableBackend.eventLog,
        )
        assertEquals(listOf(MuseShizukuServiceCore.DESTROY_FOCUS_RECHECK_DELAY_MS), stableBackend.sleepDurations)
        assertEquals(1, stableBackend.restoreMainFocusCalls.size)

        // 2. 延迟 100ms 复查检测到焦点显示器漂移到虚拟屏 & 主屏任务被临时任务挤掉 -> 仅补恢复一次
        var driftSleepCount = 0
        val driftBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
            onSleepEffect = { durationMs ->
                driftSleepCount++
                if (durationMs == MuseShizukuServiceCore.DESTROY_FOCUS_RECHECK_DELAY_MS && driftSleepCount == 1) {
                    // 模拟 release 后延迟 100ms 时系统焦点漂移到虚拟屏且主屏任务被其他任务顶掉
                    focusedDisplayIdValue = 3
                    currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(999, "com.other.app", "Other", true)
                }
            }
            restoreDisplay0FgProvider = {
                currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
                true
            }
            restoreMainDisplayFocusProvider = { taskId, pkg ->
                focusedDisplayIdValue = 0
                HiddenApiSupport.FocusRestoreOutcome(
                    attempted = true,
                    restored = true,
                    degraded = false,
                    api = "IWindowManager.setFocusedDisplay(0)",
                    display0TaskIdBefore = taskId,
                    display0PackageBefore = pkg,
                    focusedDisplayIdBefore = 3,
                    focusedDisplayIdAfter = 0,
                )
            }
        }
        val driftService = MuseShizukuServiceCore(driftBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val dDrift = driftService.createVirtualDisplay("vd-drift", 720, 1600, 320)
        driftBackend.displayTasks[dDrift] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(702, "com.coloros.calculator", "Calc", isForeground = true),
        )
        val driftDestroy = driftService.destroyVirtualDisplayWithMigrationInternal(dDrift)
        assertTrue(driftDestroy.destroyed)
        assertTrue(driftDestroy.display0ForegroundRestored)
        assertTrue(driftDestroy.display0FocusRestored)
        assertTrue(driftDestroy.display0FocusRecheckDrifted)
        assertEquals(true, driftDestroy.display0ForegroundVerified)
        assertEquals(50, driftDestroy.display0ForegroundTargetTaskId)
        assertEquals(50, driftDestroy.display0ForegroundActualTaskId)
        assertEquals(0, driftDestroy.focusedDisplayIdAfter)
        assertEquals(
            listOf(
                "remove_task:702",
                "release:$dDrift",
                "restore_main_focus:50",
                "restore_d0_fg:50",
                "restore_main_focus:50",
            ),
            driftBackend.eventLog,
        )
        assertEquals(listOf(MuseShizukuServiceCore.DESTROY_FOCUS_RECHECK_DELAY_MS), driftBackend.sleepDurations)

        // 3. 主屏焦点恢复全部失败时，display0_foreground_restored 必须如实返回 false
        val failedFocusBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 2
            restoreMainDisplayFocusProvider = { taskId, pkg ->
                HiddenApiSupport.FocusRestoreOutcome(
                    attempted = true,
                    restored = false,
                    degraded = true,
                    error = "wm_denied",
                    display0TaskIdBefore = taskId,
                    display0PackageBefore = pkg,
                    focusedDisplayIdBefore = 2,
                    focusedDisplayIdAfter = 2,
                )
            }
        }
        val failedService = MuseShizukuServiceCore(failedFocusBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val dFail = failedService.createVirtualDisplay("vd-fail", 720, 1600, 320)
        failedFocusBackend.displayTasks[dFail] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(703, "com.coloros.calculator", "Calc", isForeground = true),
        )
        val failDestroy = failedService.destroyVirtualDisplayWithMigrationInternal(dFail)
        assertTrue(failDestroy.destroyed)
        assertFalse(failDestroy.display0ForegroundRestored)
        assertFalse(failDestroy.display0FocusRestored)
        assertTrue(failDestroy.display0FocusRecheckDrifted)
        assertEquals(false, failDestroy.display0ForegroundVerified)
        assertEquals(2, failDestroy.focusedDisplayIdBefore)
        assertEquals(2, failDestroy.focusedDisplayIdAfter)
        assertTrue(failDestroy.migrationError.orEmpty().contains("restore_d0_focus_failed:wm_denied"))
    }

    @Test
    fun `evaluateMainDisplayFocusAndIme summarizes focus drift and IME desync together without early return`() {
        val baseline = HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = 0,
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            ime = HiddenApiSupport.ImeFocusSnapshot(
                imeDisplayId = 0,
                imeFocusedWindowPackage = "com.tencent.mm",
                imeFocusedWindowPresent = true,
                imeBoundToMethod = true,
                imeInputShown = true,
            ),
        )
        // 焦点漂移到虚拟屏 2，同时 IME 客户端也漂移到虚拟屏 2 且绑定断开、键盘退出
        val driftedAndDesynced = HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = 2,
            focusedRootTaskId = 900,
            focusedRootTaskDisplayId = 2,
            focusedRootTaskPackage = "com.larus.nova",
            focusedWindowPackage = "com.larus.nova",
            ime = HiddenApiSupport.ImeFocusSnapshot(
                imeDisplayId = 2,
                imeFocusedWindowPackage = "com.larus.nova",
                imeFocusedWindowPresent = false,
                imeBoundToMethod = false,
                imeInputShown = false,
            ),
        )

        val eval = HiddenApiSupport.evaluateMainDisplayFocusAndIme(
            current = driftedAndDesynced,
            baseline = baseline,
            expectedDisplay0TaskId = 50,
            expectedDisplay0Package = "com.tencent.mm",
            strictImeInputShownCheck = true,
        )
        assertFalse(eval.healthy)
        assertTrue(eval.driftDetected)
        assertTrue(eval.focusDrifted)
        assertTrue(eval.imeConnectionDesynced)
        assertTrue(eval.imeInputShownHidden)
        assertTrue(eval.imeDesynced)
        assertTrue(eval.focusReasons.contains("focused_display_remained_2"))
        assertTrue(eval.imeReasons.contains("ime_client_on_display_2"))
        assertTrue(eval.imeReasons.contains("ime_unbound_from_method"))
        assertTrue(eval.imeReasons.contains("ime_input_hidden_after_baseline_shown"))
    }

    @Test
    fun `restoreMainDisplayFocusWithServices splits connection health vs keyboard shown preserved and never hardcodes true`() {
        val baseline = HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = 0,
            focusedRootTaskId = 55,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            ime = HiddenApiSupport.ImeFocusSnapshot(
                imeDisplayId = 0,
                imeFocusedWindowPackage = "com.tencent.mm",
                imeFocusedWindowPresent = true,
                imeBoundToMethod = true,
                imeInputShown = true,
            ),
        )

        // 1. 恢复后连接健康且键盘保持弹出 -> 三个健康字段均为 true
        var shownState = baseline.copy(
            focusedDisplayId = 2,
            ime = baseline.ime!!.copy(imeDisplayId = 2, imeBoundToMethod = false, imeInputShown = false),
        )
        val wmShown = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                if (displayId == 0) shownState = baseline
            }
        }
        val outcomePreserved = HiddenApiSupport.restoreMainDisplayFocusWithServices(
            display0TaskId = 55,
            display0Package = "com.tencent.mm",
            wm = wmShown,
            atm = null,
            am = null,
            baselineState = baseline,
            mainDisplayStateProbe = { shownState },
        )
        assertTrue(outcomePreserved.restored)
        assertEquals(true, outcomePreserved.imeConnectionHealthyAfter)
        assertEquals(true, outcomePreserved.imeInputShownPreserved)
        assertEquals(true, outcomePreserved.imeHealthyAfter)

        // 2. 恢复后连接健康但软键盘收起 (imeInputShown=false) -> imeConnectionHealthyAfter=true, imeInputShownPreserved=false, imeHealthyAfter=false
        var hiddenKeyboardState = baseline.copy(
            focusedDisplayId = 2,
            ime = baseline.ime!!.copy(imeDisplayId = 2, imeBoundToMethod = false, imeInputShown = false),
        )
        val atmRestoresConnectionOnly = object {
            @Suppress("unused")
            fun setFocusedRootTask(taskId: Int) {
                hiddenKeyboardState = baseline.copy(
                    focusedDisplayId = 0,
                    ime = baseline.ime!!.copy(imeInputShown = false),
                )
            }
        }
        val outcomeHidden = HiddenApiSupport.restoreMainDisplayFocusWithServices(
            display0TaskId = 55,
            display0Package = "com.tencent.mm",
            wm = null,
            atm = atmRestoresConnectionOnly,
            am = null,
            baselineState = baseline,
            mainDisplayStateProbe = { hiddenKeyboardState },
        )
        assertTrue(outcomeHidden.restored)
        assertEquals(true, outcomeHidden.imeConnectionHealthyAfter)
        assertEquals(false, outcomeHidden.imeInputShownPreserved)
        assertEquals(false, outcomeHidden.imeHealthyAfter)
        assertEquals(false, outcomeHidden.imeInputShownAfter)
        assertTrue(outcomeHidden.imeDesyncDetected)
    }

    @Test
    fun `launchAppOnDisplayWithReportInternal rechecks do not mask secondary keyboard drop on reuse or cold launch`() {
        // 1. 后台任务切前台复用路径（80ms 复查）：0ms 恢复时键盘仍显示，80ms 后发生二次掉键盘 -> 绝不被旧 restoreOutcome 掩盖
        var reuseStage = 0
        val reuseBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
            mainDisplayStateProvider = {
                val inputShown = when (reuseStage) {
                    0 -> true  // baseline
                    1 -> false // 0ms drift
                    2 -> true  // immediately after 0ms restore
                    else -> false // 80ms secondary drop
                }
                val healthy = reuseStage != 1
                HiddenApiSupport.MainDisplayFocusAndImeState(
                    focusedDisplayId = 0,
                    focusedRootTaskId = 50,
                    focusedRootTaskDisplayId = 0,
                    focusedRootTaskPackage = "com.tencent.mm",
                    focusedWindowPackage = "com.tencent.mm",
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = if (healthy) "com.tencent.mm" else null,
                        imeFocusedWindowPresent = healthy,
                        imeBoundToMethod = healthy,
                        imeInputShown = inputShown,
                    ),
                )
            }
            onMoveTaskToFrontEffect = { _, _, _ -> reuseStage = 1 }
            restoreMainDisplayFocusWithBaselineProvider = { taskId, pkg, _ ->
                if (reuseStage == 1) reuseStage = 2
                HiddenApiSupport.FocusRestoreOutcome(
                    attempted = true,
                    restored = true,
                    degraded = false,
                    api = "IActivityTaskManager.setFocusedRootTask(50)",
                    display0TaskIdBefore = taskId,
                    display0PackageBefore = pkg,
                    focusedDisplayIdBefore = 0,
                    focusedDisplayIdAfter = 0,
                    imeHealthyAfter = true,
                    imeConnectionHealthyAfter = true,
                    imeInputShownPreserved = true,
                    imeDesyncDetected = true,
                    imeInputShownAfter = true,
                )
            }
            onSleepEffect = {
                if (reuseStage == 2) reuseStage = 3
            }
        }
        val reuseService = MuseShizukuServiceCore(reuseBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val vd1 = reuseService.createVirtualDisplay("vd-recheck-reuse", 720, 1600, 320)
        reuseBackend.displayTasks[vd1] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(951, "com.larus.nova", "MainActivity", isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(952, "com.coloros.calculator", "CalcActivity", isForeground = false),
        )
        val reuseRes = reuseService.launchAppOnDisplayWithReportInternal(
            packageName = "com.coloros.calculator",
            activityName = null,
            displayId = vd1,
            focusMode = "launch_behind_restore",
        )
        assertTrue(reuseRes.launched)
        assertEquals(true, reuseRes.imeDesyncDetected)
        assertEquals(true, reuseRes.imeConnectionHealthyAfter)
        assertEquals(false, reuseRes.imeInputShownPreserved)
        assertEquals(false, reuseRes.imeHealthyAfter)
        assertEquals(false, reuseRes.imeInputShownAfter)

        // 2. 冷启任务级路径（50ms 复查）：0ms 恢复后，在 settle 窗口出现二次掉键盘 -> 同样如实暴露 false
        var coldStage = 0
        val coldBackend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
            mainDisplayStateProvider = {
                val inputShown = when (coldStage) {
                    0 -> true  // baseline
                    1 -> false // 0ms drift
                    2 -> true  // after 0ms restore
                    else -> false // settle recheck secondary drop
                }
                val healthy = coldStage != 1
                HiddenApiSupport.MainDisplayFocusAndImeState(
                    focusedDisplayId = 0,
                    focusedRootTaskId = 50,
                    focusedRootTaskDisplayId = 0,
                    focusedRootTaskPackage = "com.tencent.mm",
                    focusedWindowPackage = "com.tencent.mm",
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = if (healthy) "com.tencent.mm" else null,
                        imeFocusedWindowPresent = healthy,
                        imeBoundToMethod = healthy,
                        imeInputShown = inputShown,
                    ),
                )
            }
            onLaunchAppEffect = { pkg, act, dId ->
                coldStage = 1
                displayTasks.getOrPut(dId) { mutableListOf() }
                    .add(0, HiddenApiSupport.DisplayTaskRecord(960, pkg, act ?: "MainActivity", true))
            }
            restoreMainDisplayFocusWithBaselineProvider = { taskId, pkg, _ ->
                if (coldStage == 1) coldStage = 2
                HiddenApiSupport.FocusRestoreOutcome(
                    attempted = true,
                    restored = true,
                    degraded = false,
                    api = "IActivityTaskManager.setFocusedRootTask(50)",
                    display0TaskIdBefore = taskId,
                    display0PackageBefore = pkg,
                    focusedDisplayIdBefore = 0,
                    focusedDisplayIdAfter = 0,
                    imeHealthyAfter = true,
                    imeConnectionHealthyAfter = true,
                    imeInputShownPreserved = true,
                    imeDesyncDetected = true,
                    imeInputShownAfter = true,
                )
            }
            onSleepEffect = {
                if (coldStage == 2) coldStage = 3
            }
        }
        val coldService = MuseShizukuServiceCore(coldBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val vd2 = coldService.createVirtualDisplay("vd-recheck-cold", 720, 1600, 320)
        val coldRes = coldService.launchAppOnDisplayWithReportInternal(
            packageName = "com.coloros.calculator",
            activityName = null,
            displayId = vd2,
            focusMode = "launch_behind_restore",
        )
        assertTrue(coldRes.launched)
        assertEquals(true, coldRes.imeDesyncDetected)
        assertEquals(true, coldRes.imeConnectionHealthyAfter)
        assertEquals(false, coldRes.imeInputShownPreserved)
        assertEquals(false, coldRes.imeHealthyAfter)
        assertEquals(false, coldRes.imeInputShownAfter)
    }

    @Test
    fun `recoverMainDisplayImeBindingWithServices skips when clean, uses regular restore first, and advances to Focus Bounce when focusedDisplayId is 0 but imeDisplayId is virtual display`() {
        val baseline = HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = 0,
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            ime = HiddenApiSupport.ImeFocusSnapshot(
                imeDisplayId = 0,
                imeFocusedWindowPackage = "com.tencent.mm",
                imeFocusedWindowPresent = true,
                imeBoundToMethod = true,
                imeInputShown = true,
            ),
        )

        // 1. 未漂移 -> 跳过恢复与 Bounce
        val noopOutcome = HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = 2,
            virtualDisplayTaskId = 700,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            wm = null,
            atm = null,
            am = null,
            baselineState = baseline,
            mainDisplayStateProbe = { baseline },
            sleepMs = {},
        )
        assertFalse(noopOutcome.attempted)
        assertTrue(noopOutcome.recovered)
        assertFalse(noopOutcome.bounceTriggered)
        assertEquals("no_binding_drift", noopOutcome.skippedReason)

        // 2. 常规恢复有效时不触发 Bounce
        var regFixed = false
        val wmFixesRegular = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                if (displayId == 0) regFixed = true
            }
        }
        val regularFixedOutcome = HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = 2,
            virtualDisplayTaskId = 700,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            wm = wmFixesRegular,
            atm = null,
            am = null,
            baselineState = baseline,
            mainDisplayStateProbe = {
                if (regFixed) {
                    baseline.copy(ime = baseline.ime!!.copy(imeInputShown = false))
                } else {
                    baseline.copy(
                        focusedDisplayId = 2,
                        ime = baseline.ime!!.copy(imeDisplayId = 2, imeFocusedWindowPackage = "com.xiaodou"),
                    )
                }
            },
            sleepMs = {},
        )
        assertTrue(regularFixedOutcome.attempted)
        assertTrue(regularFixedOutcome.recovered)
        assertTrue(regularFixedOutcome.regularRestoreSucceeded)
        assertFalse(regularFixedOutcome.bounceTriggered)

        // 3. focusedDisplayId == 0 但 imeDisplayId == 2（常规 setFocusedDisplay(0)/setFocusedRootTask(50) 被系统短路）：
        //    推进至 Focus Bounce，切离到 display 2 再切回 display 0 后夺回 IME 绑定
        var curFocusedDisplay = 0
        var curImeDisplay = 2
        var curImePkg = "com.xiaodou"
        var bounceSawAwayOnVd = false
        val wmCallTrace = mutableListOf<String>()
        val wmShortCircuit = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                wmCallTrace += "setFocusedDisplay($displayId)"
                if (displayId == 2) {
                    curFocusedDisplay = 2
                    bounceSawAwayOnVd = true
                } else if (displayId == 0) {
                    val wasAway = curFocusedDisplay != 0
                    curFocusedDisplay = 0
                    if (wasAway) {
                        curImeDisplay = 0
                        curImePkg = "com.tencent.mm"
                    }
                }
            }
        }
        val atmShortCircuit = object {
            @Suppress("unused")
            fun setFocusedRootTask(taskId: Int) {
                wmCallTrace += "setFocusedRootTask($taskId)"
                // 主屏已是焦点屏时单独调用 setFocusedRootTask(50) 也被短路，无法夺回 IME 绑定
            }
        }
        val sleepTrace = mutableListOf<Long>()
        val bounceOutcome = HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = 2,
            virtualDisplayTaskId = 700,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            wm = wmShortCircuit,
            atm = atmShortCircuit,
            am = null,
            baselineState = baseline,
            mainDisplayStateProbe = {
                HiddenApiSupport.MainDisplayFocusAndImeState(
                    focusedDisplayId = curFocusedDisplay,
                    focusedRootTaskId = 50,
                    focusedRootTaskDisplayId = 0,
                    focusedRootTaskPackage = "com.tencent.mm",
                    focusedWindowPackage = "com.tencent.mm",
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = curImeDisplay,
                        imeFocusedWindowPackage = curImePkg,
                        imeFocusedWindowPresent = true,
                        imeBoundToMethod = true,
                        imeInputShown = false,
                    ),
                )
            },
            sleepMs = { sleepTrace += it },
        )
        assertTrue(bounceOutcome.attempted)
        assertTrue(bounceOutcome.recovered)
        assertFalse(bounceOutcome.degraded)
        assertTrue(bounceOutcome.regularRestoreAttempted)
        assertFalse(bounceOutcome.regularRestoreSucceeded)
        assertTrue(bounceOutcome.bounceTriggered)
        assertTrue(bounceOutcome.bounceTriggerReason.orEmpty().contains("main_display_already_focused_short_circuit"))
        assertTrue(bounceOutcome.bounceTriggerReason.orEmpty().contains("ime_client_on_display_2"))
        assertTrue(bounceOutcome.bounceSucceeded)
        assertEquals("display_focus_bounce", bounceOutcome.bounceStrategy)
        assertTrue(bounceSawAwayOnVd)
        assertEquals(0, bounceOutcome.stateAfter?.focusedDisplayId)
        assertEquals(0, bounceOutcome.stateAfter?.ime?.imeDisplayId)
        assertEquals("com.tencent.mm", bounceOutcome.stateAfter?.ime?.imeFocusedWindowPackage)
        assertEquals(listOf(HiddenApiSupport.DEFAULT_FOCUS_BOUNCE_SETTLE_MS), sleepTrace)
        assertTrue(wmCallTrace.contains("setFocusedDisplay(2)"))
        assertEquals(2, bounceOutcome.bounceAttempts.single().focusedDisplayDuringBounce)
        assertEquals(0, bounceOutcome.bounceAttempts.single().focusedDisplayIdAfter)
    }

    @Test
    fun `recoverMainDisplayImeBindingWithServices supports bounceOnImeInputHidden, skips invalid regular restore when only hidden, prevents regular short-circuit, and preserves backward compatibility`() {
        val baselineShown = HiddenApiSupport.MainDisplayFocusAndImeState(
            focusedDisplayId = 0,
            focusedRootTaskId = 50,
            focusedRootTaskDisplayId = 0,
            focusedRootTaskPackage = "com.tencent.mm",
            focusedWindowPackage = "com.tencent.mm",
            ime = HiddenApiSupport.ImeFocusSnapshot(
                imeDisplayId = 0,
                imeFocusedWindowPackage = "com.tencent.mm",
                imeFocusedWindowPresent = true,
                imeBoundToMethod = true,
                imeInputShown = true,
            ),
        )

        // 1. 向后兼容：默认 bounceOnImeInputHidden=false，仅 imeInputShown=false 时仍按 no_binding_drift 跳过，绝不 Bounce
        val onlyHiddenState = baselineShown.copy(
            ime = baselineShown.ime!!.copy(imeInputShown = false),
        )
        val legacySkip = HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = 2,
            virtualDisplayTaskId = 700,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            wm = null,
            atm = null,
            am = null,
            baselineState = baselineShown,
            mainDisplayStateProbe = { onlyHiddenState },
            sleepMs = {},
        )
        assertFalse(legacySkip.attempted)
        assertFalse(legacySkip.bounceTriggered)
        assertEquals("no_binding_drift", legacySkip.skippedReason)

        // 2. 启用 bounceOnImeInputHidden=true 且仅显隐未保留：不跳过、跳过无效常规恢复直接 Bounce（40ms），
        //    Bounce 成功以绑定健康判定，且 stateAfter.ime.imeInputShown 如实上报 false（不硬编码 true）
        var curFocusedDisplay = 0
        var sawAwayOnVd = false
        val wmTrace = mutableListOf<String>()
        val sleepTrace = mutableListOf<Long>()
        val wmBounce = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                wmTrace += "setFocusedDisplay($displayId)"
                if (displayId == 2) {
                    curFocusedDisplay = 2
                    sawAwayOnVd = true
                } else if (displayId == 0) {
                    curFocusedDisplay = 0
                }
            }
        }
        val directBounceOutcome = HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = 2,
            virtualDisplayTaskId = 700,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            wm = wmBounce,
            atm = null,
            am = null,
            baselineState = baselineShown,
            mainDisplayStateProbe = {
                onlyHiddenState.copy(focusedDisplayId = curFocusedDisplay)
            },
            allowFocusBounce = true,
            bounceOnImeInputHidden = true,
            sleepMs = { sleepTrace += it },
        )
        assertTrue(directBounceOutcome.attempted)
        assertTrue(directBounceOutcome.recovered)
        assertFalse(directBounceOutcome.degraded)
        assertFalse(directBounceOutcome.regularRestoreAttempted)
        assertFalse(directBounceOutcome.regularRestoreSucceeded)
        assertTrue(directBounceOutcome.bounceTriggered)
        assertTrue(directBounceOutcome.bounceTriggerReason.orEmpty().contains("ime_input_hidden"))
        assertTrue(directBounceOutcome.bounceSucceeded)
        assertEquals("display_focus_bounce", directBounceOutcome.bounceStrategy)
        assertTrue(sawAwayOnVd)
        assertEquals(listOf(HiddenApiSupport.DEFAULT_FOCUS_BOUNCE_SETTLE_MS), sleepTrace)
        assertEquals(listOf("setFocusedDisplay(2)", "setFocusedDisplay(0)"), wmTrace)
        assertEquals(false, directBounceOutcome.stateAfter?.ime?.imeInputShown)
        assertEquals(
            false,
            HiddenApiSupport.computeImeInputShownPreserved(
                before = baselineShown.ime?.imeInputShown,
                after = directBounceOutcome.stateAfter?.ime?.imeInputShown,
            ),
        )

        // 3. 存在绑定漂移 + bounceOnImeInputHidden=true：常规恢复拉回 Display 0 但键盘仍 hidden 时，
        //    常规恢复后复查启用严格显隐检查不被短路，继续推进至 Bounce
        var stage3 = 0
        val wmTrace3 = mutableListOf<String>()
        val wmStrict = object {
            @Suppress("unused")
            fun setFocusedDisplay(displayId: Int) {
                wmTrace3 += "setFocusedDisplay($displayId)"
                if (stage3 == 0 && displayId == 0) {
                    stage3 = 1 // 常规恢复拉回 0 但 imeInputShown 仍为 false
                } else if (displayId == 2) {
                    stage3 = 2 // Bounce 切到虚拟屏
                } else if (stage3 == 2 && displayId == 0) {
                    stage3 = 3 // Bounce 切回主屏，绑定健康且此处如实保持 false
                }
            }
        }
        val strictPostRegularOutcome = HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = 2,
            virtualDisplayTaskId = 700,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            wm = wmStrict,
            atm = null,
            am = null,
            baselineState = baselineShown,
            mainDisplayStateProbe = {
                when (stage3) {
                    0 -> baselineShown.copy(
                        focusedDisplayId = 2,
                        ime = baselineShown.ime!!.copy(imeDisplayId = 2, imeInputShown = false),
                    )
                    2 -> onlyHiddenState.copy(focusedDisplayId = 2)
                    else -> onlyHiddenState.copy(focusedDisplayId = 0)
                }
            },
            allowFocusBounce = true,
            bounceOnImeInputHidden = true,
            sleepMs = {},
        )
        assertTrue(strictPostRegularOutcome.regularRestoreAttempted)
        assertFalse(strictPostRegularOutcome.regularRestoreSucceeded)
        assertTrue(strictPostRegularOutcome.bounceTriggered)
        assertTrue(strictPostRegularOutcome.bounceSucceeded)
        assertTrue(strictPostRegularOutcome.recovered)
        assertEquals(false, strictPostRegularOutcome.stateAfter?.ime?.imeInputShown)
        assertEquals(listOf("setFocusedDisplay(0)", "setFocusedDisplay(2)", "setFocusedDisplay(0)"), wmTrace3)

        // 4. 基线键盘本收起时，即使 bounceOnImeInputHidden=true 也绝不触发 Bounce
        val baselineHidden = baselineShown.copy(ime = baselineShown.ime!!.copy(imeInputShown = false))
        val baselineHiddenSkip = HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = 2,
            virtualDisplayTaskId = 700,
            display0TaskId = 50,
            display0Package = "com.tencent.mm",
            wm = wmBounce,
            atm = null,
            am = null,
            baselineState = baselineHidden,
            mainDisplayStateProbe = { baselineHidden },
            allowFocusBounce = true,
            bounceOnImeInputHidden = true,
            sleepMs = {},
        )
        assertFalse(baselineHiddenSkip.attempted)
        assertFalse(baselineHiddenSkip.bounceTriggered)
        assertEquals("no_binding_drift", baselineHiddenSkip.skippedReason)
    }

    @Test
    fun `MuseShizukuUserService AIDL recoverMainDisplayImeBinding keeps legacy default false and passes bounceOnImeInputHidden via options`() {
        val recordedCalls = mutableListOf<Boolean>()
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            mainDisplayStateProvider = {
                HiddenApiSupport.MainDisplayFocusAndImeState(
                    focusedDisplayId = 0,
                    focusedRootTaskId = 50,
                    focusedRootTaskDisplayId = 0,
                    focusedRootTaskPackage = "com.tencent.mm",
                    focusedWindowPackage = "com.tencent.mm",
                    ime = HiddenApiSupport.ImeFocusSnapshot(
                        imeDisplayId = 0,
                        imeFocusedWindowPackage = "com.tencent.mm",
                        imeFocusedWindowPresent = true,
                        imeBoundToMethod = true,
                        imeInputShown = false,
                    ),
                )
            }
        }
        val recordingBackend = object : VirtualDisplayBackend by backend {
            override fun recoverMainDisplayImeBinding(
                virtualDisplayId: Int,
                display0TaskId: Int?,
                display0Package: String?,
                baselineState: HiddenApiSupport.MainDisplayFocusAndImeState?,
                allowFocusBounce: Boolean,
                bounceOnImeInputHidden: Boolean,
            ): HiddenApiSupport.ImeBindingRecoveryOutcome {
                recordedCalls += bounceOnImeInputHidden
                return HiddenApiSupport.recoverMainDisplayImeBindingWithServices(
                    virtualDisplayId = virtualDisplayId,
                    virtualDisplayTaskId = 700,
                    display0TaskId = display0TaskId,
                    display0Package = display0Package,
                    wm = null,
                    atm = null,
                    am = null,
                    baselineState = baselineState,
                    mainDisplayStateProbe = { backend.getMainDisplayFocusAndImeState() },
                    allowFocusBounce = allowFocusBounce,
                    bounceOnImeInputHidden = bounceOnImeInputHidden,
                    sleepMs = {},
                )
            }
        }
        val core = MuseShizukuServiceCore(recordingBackend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val baselineJson = """{"available":true,"focused_display_id":0,"display0_task_id":50,"display0_package":"com.tencent.mm","ime_display_id":0,"ime_focused_window_package":"com.tencent.mm","ime_focused_window_present":true,"ime_bound_to_method":true,"ime_input_shown":true}"""
        val parser = Json { ignoreUnknownKeys = true }

        val legacyReport = parser.decodeFromString<ImeBindingRecoveryReport>(
            core.recoverMainDisplayImeBinding(2, baselineJson, true),
        )
        assertFalse(legacyReport.attempted)
        assertFalse(legacyReport.bounceTriggered)
        assertEquals("no_binding_drift", legacyReport.skippedReason)

        val optionsReport = parser.decodeFromString<ImeBindingRecoveryReport>(
            core.recoverMainDisplayImeBinding(2, baselineJson, true, bounceOnImeInputHidden = true),
        )
        assertTrue(optionsReport.attempted)
        assertTrue(optionsReport.bounceTriggered)
        assertEquals(false, optionsReport.imeInputShownPreserved)
        assertEquals(listOf(false, true), recordedCalls)
    }

    @Test
    fun `launchAppOnDisplayWithReportInternal reuses Gemini googlequicksearchbox task within same virtual display without cross-display reuse`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
        }
        val service = MuseShizukuServiceCore(backend) {
            HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
        }
        val displayId = service.createVirtualDisplay("vd-gemini-reuse", 720, 1600, 320)
        val otherDisplayId = service.createVirtualDisplay("vd-other", 720, 1600, 320)
        val emptyDisplayId = service.createVirtualDisplay("vd-empty", 720, 1600, 320)

        val geminiActivity = "com.google.android.apps.search.assistant.surfaces.voice.robin.main.MainActivity"
        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(801, "com.google.android.googlequicksearchbox", geminiActivity, isForeground = false),
            HiddenApiSupport.DisplayTaskRecord(802, "com.xingin.xhs", "com.xingin.xhs.index.v2.IndexActivityV2", isForeground = true),
        )
        backend.displayTasks[otherDisplayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(901, "com.google.android.googlequicksearchbox", geminiActivity, isForeground = true),
        )
        backend.displayTasks[emptyDisplayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(951, "com.coloros.calculator", "CalculatorActivity", isForeground = true),
        )

        // 1. 同一虚拟屏后台已有 googlequicksearchbox 任务，launch(bard) 命中别名复用 -> moveTaskToFront
        val reusedFromBg = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.google.android.apps.bard",
            activityName = null,
            displayId = displayId,
            keepTaskOnDestroy = true,
            focusMode = "launch_behind_restore",
        )
        assertTrue(reusedFromBg.launched)
        assertTrue(reusedFromBg.taskReused)
        assertEquals(801, reusedFromBg.taskId)
        assertEquals(true, reusedFromBg.moveTaskToFront)
        assertEquals(listOf(801 to displayId), backend.movedTasks)
        assertTrue(backend.launchedApps.isEmpty())

        // 2. 同一虚拟屏前台已有 googlequicksearchbox 任务，再次 launch(bard)（含指定 Robin MainActivity）-> 已前台复用短路
        backend.movedTasks.clear()
        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(801, "com.google.android.googlequicksearchbox", geminiActivity, isForeground = true),
            HiddenApiSupport.DisplayTaskRecord(802, "com.xingin.xhs", "com.xingin.xhs.index.v2.IndexActivityV2", isForeground = false),
        )
        val fgNoAct = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.google.android.apps.bard",
            activityName = null,
            displayId = displayId,
            focusMode = "launch_behind_restore",
        )
        assertTrue(fgNoAct.taskReused)
        assertEquals(801, fgNoAct.taskId)
        assertEquals(false, fgNoAct.moveTaskToFront)
        assertEquals(MuseShizukuServiceCore.LAUNCH_API_ALREADY_FOREGROUND_REUSED, fgNoAct.launchApi)

        val fgWithAct = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.google.android.apps.bard",
            activityName = geminiActivity,
            displayId = displayId,
            focusMode = "launch_behind_restore",
        )
        assertTrue(fgWithAct.taskReused)
        assertEquals(801, fgWithAct.taskId)
        assertEquals(false, fgWithAct.moveTaskToFront)
        assertEquals(MuseShizukuServiceCore.LAUNCH_API_ALREADY_FOREGROUND_REUSED, fgWithAct.launchApi)
        assertTrue(backend.movedTasks.isEmpty())
        assertTrue(backend.launchedApps.isEmpty())

        // 3. 另一虚拟屏 otherDisplayId 或主屏即使存在 googlequicksearchbox，emptyDisplayId 绝不跨屏误复用
        val emptyLaunch = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.google.android.apps.bard",
            activityName = null,
            displayId = emptyDisplayId,
            focusMode = "launch_behind_restore",
        )
        assertTrue(emptyLaunch.launched)
        assertFalse(emptyLaunch.taskReused)
        assertEquals(false, emptyLaunch.moveTaskToFront)
        assertEquals(1, backend.launchedApps.size)
        assertEquals("com.google.android.apps.bard" to emptyDisplayId, backend.launchedApps.single().first to backend.launchedApps.single().third)

        // 4. keepTaskOnDestroy=true 在别名复用时同样生效，destroy 时正确迁移任务 801
        val destroyRes = service.destroyVirtualDisplayWithMigrationInternal(displayId)
        assertEquals(listOf(801), destroyRes.migratedTaskIds)
    }

    @Test
    fun `MuseShizukuServiceCore package alias table is extensible and supports symmetric switchTaskOnDisplay`() {
        val backend = FakeVirtualDisplayBackend().apply {
            currentDisplay0Foreground = "com.tencent.mm"
            currentDisplay0ForegroundTask = HiddenApiSupport.DisplayTaskRecord(50, "com.tencent.mm", "LauncherUI", true)
            focusedDisplayIdValue = 0
        }
        val service = MuseShizukuServiceCore(
            backend = backend,
            packageAliasGroups = MuseShizukuServiceCore.PACKAGE_ALIAS_GROUPS + listOf(
                setOf("com.example.stub.launcher", "com.example.real.host"),
            ),
            virtualDisplayFlagsProvider = {
                HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) { _, fallback -> fallback }
            },
        )
        val displayId = service.createVirtualDisplay("vd-alias-ext", 720, 1600, 320)
        backend.displayTasks[displayId] = mutableListOf(
            HiddenApiSupport.DisplayTaskRecord(880, "com.example.real.host", "com.example.real.host.HostActivity", isForeground = false),
        )

        assertTrue(service.isSameApplicationPackage("com.google.android.apps.bard", "com.google.android.googlequicksearchbox"))
        assertTrue(service.isSameApplicationPackage("com.google.android.googlequicksearchbox", "com.google.android.apps.bard"))
        assertTrue(service.isSameApplicationPackage("com.example.stub.launcher", "com.example.real.host"))
        assertFalse(service.isSameApplicationPackage("com.example.stub.launcher", "com.google.android.googlequicksearchbox"))

        val launchRes = service.launchAppOnDisplayWithReportInternal(
            packageName = "com.example.stub.launcher",
            activityName = null,
            displayId = displayId,
            focusMode = "launch_behind_restore",
        )
        assertTrue(launchRes.taskReused)
        assertEquals(880, launchRes.taskId)
        assertEquals(true, launchRes.moveTaskToFront)

        val switchRes = Json { ignoreUnknownKeys = true }.decodeFromString<VirtualDisplaySwitchResult>(
            service.switchTaskOnDisplay(
                displayId = displayId,
                taskId = MuseShizukuServiceCore.UNSPECIFIED_TASK_ID,
                packageName = "com.example.stub.launcher",
            ),
        )
        assertEquals(880, switchRes.taskId)
        assertEquals("com.example.real.host", switchRes.packageName)
    }

    private fun assertThrowsWithPrefix(expectedPrefix: String, block: () -> Unit) {
        try {
            block()
            fail("Expected exception starting with $expectedPrefix")
        } catch (t: Throwable) {
            assertTrue(
                "Expected message starting with '$expectedPrefix' but was '${t.message}'",
                t.message.orEmpty().startsWith(expectedPrefix),
            )
        }
    }
}
