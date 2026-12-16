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
            val handle = FakeVirtualDisplayHandle(id) { releasedId ->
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

        override fun launchApp(packageName: String, activityName: String?, displayId: Int): Int {
            launchedApps += Triple(packageName, activityName, displayId)
            return launchResultCode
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
    fun `destroyVirtualDisplay migrates tasks in reverse Z-order before release and preserves Display0 foreground`() {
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

        // 场景 A：2 参 moveRootTaskToDisplay（placedInBackground=false），需在全部迁移后恢复主屏原前台，且全部发生在 release 之前
        val res1 = service.destroyVirtualDisplayWithMigrationInternal(d1)
        assertTrue(res1.destroyed)
        assertTrue(res1.migrationAttempted)
        assertFalse(res1.migrationDegraded)
        assertEquals(listOf(103, 102, 101), res1.migratedTaskIds)
        assertTrue(res1.failedTaskIds.isEmpty())
        assertTrue(res1.display0ForegroundRestored)
        assertEquals(
            listOf("move:103->0", "move:102->0", "move:101->0", "restore_d0_fg:50", "release:$d1"),
            backend.eventLog,
        )

        // 场景 B：3 参 moveTaskToDisplay(onTop=false) 直接落后台，无需恢复主屏前台
        backend.eventLog.clear()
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
        val res2 = service.destroyVirtualDisplayWithMigrationInternal(d2)
        assertTrue(res2.destroyed)
        assertTrue(res2.migrationAttempted)
        assertFalse(res2.migrationDegraded)
        assertFalse(res2.display0ForegroundRestored)
        assertEquals(listOf(202, 201), res2.migratedTaskIds)
        assertEquals(
            listOf("move:202->0", "move:201->0", "release:$d2"),
            backend.eventLog,
        )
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
        val partial = service.destroyVirtualDisplayWithMigrationInternal(d1)
        assertTrue(partial.destroyed)
        assertEquals(1, backend.handlesById[d1]?.releaseCount)
        assertTrue(partial.migrationAttempted)
        assertTrue(partial.migrationDegraded)
        assertEquals(listOf(201), partial.migratedTaskIds)
        assertEquals(listOf(202), partial.failedTaskIds)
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
