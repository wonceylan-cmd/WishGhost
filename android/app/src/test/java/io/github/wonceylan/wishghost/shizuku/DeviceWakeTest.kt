package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.executor.AndroidOperationActionExecutor
import io.github.wonceylan.wishghost.guard.ActionPolicy
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PolicyDecision
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.service.AccessibleNodeLike
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceWakeTest {

    @After
    fun tearDown() {
        ExecutorRuntimeState.setPaused(false)
        listOf("foregroundPackage", "foregroundClassName").forEach { fieldName ->
            ExecutorRuntimeState::class.java.getDeclaredField(fieldName).apply {
                isAccessible = true
                set(ExecutorRuntimeState, null)
            }
        }
    }

    @Suppress("unused")
    private class FakePowerManager4Arg(
        private val onWakeUp: (time: Long, reason: Int, details: String, opPkg: String) -> Unit,
    ) {
        fun wakeUp(time: Long, reason: Int, details: String, opPackageName: String) {
            onWakeUp(time, reason, details, opPackageName)
        }
    }

    @Suppress("unused")
    private class FakePowerManager3Arg(
        private val onWakeUp: (time: Long, details: String, opPkg: String) -> Unit,
    ) {
        fun wakeUp(time: Long, details: String, opPackageName: String) {
            onWakeUp(time, details, opPackageName)
        }
    }

    private class FakeNode(
        override val packageName: String?,
        override val text: String? = "余额 8888",
    ) : AccessibleNodeLike {
        override val className: String = "android.widget.TextView"
        override val viewIdResourceName: String? = null
        override val contentDescription: String? = null
        override val hintText: String? = null
        override val bounds: UiBounds = UiBounds(0, 0, 200, 80)
        override val isClickable: Boolean = true
        override val isEditable: Boolean = false
        override val isPassword: Boolean = false
        override val childCount: Int = 0
        override fun childAt(index: Int): AccessibleNodeLike? = null
        override fun release() = Unit
    }

    @Test
    fun policyAllowsDeviceWakeAndBlocksWhenPaused() {
        val allowed = ActionPolicy.evaluate("device.wake", remoteRequiresApproval = true, isPaused = false)
        assertTrue(allowed is PolicyDecision.AllowOperation)
        assertFalse(allowed.localRequiresApproval)

        val paused = ActionPolicy.evaluate("device.wake", remoteRequiresApproval = false, isPaused = true)
        assertTrue(paused is PolicyDecision.Reject)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, (paused as PolicyDecision.Reject).errorCode)
    }

    @Test
    fun wakeUpDeviceIsIdempotentWhenAlreadyInteractiveUnlessForced() {
        var pmCalls = 0
        var keyCalls = 0
        val ipm = FakePowerManager4Arg { _, _, _, _ -> pmCalls++ }

        val already = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = ipm,
            interactiveProvider = { true },
            wakeupKeyInjector = {
                keyCalls++
                true
            },
            uptimeMs = 12345L,
            sleepMs = {},
        )
        assertTrue(already.ok)
        assertTrue(already.woken)
        assertTrue(already.alreadyAwake)
        assertEquals(DeviceWakeResult.METHOD_ALREADY_INTERACTIVE, already.method)
        assertEquals(0, pmCalls)
        assertEquals(0, keyCalls)

        val forced = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = ipm,
            interactiveProvider = { true },
            wakeupKeyInjector = {
                keyCalls++
                true
            },
            uptimeMs = 12345L,
            force = true,
            sleepMs = {},
        )
        assertTrue(forced.ok)
        assertTrue(forced.woken)
        assertTrue(forced.alreadyAwake)
        assertEquals("IPowerManager.wakeUp(4)", forced.method)
        assertEquals(1, pmCalls)
        assertEquals(0, keyCalls)
    }

    @Test
    fun wakeUpDeviceUsesIPowerManager4ArgAndLegacy3Arg() {
        var interactive = false
        var capturedDetails: String? = null
        var capturedPkg: String? = null
        val ipm4 = FakePowerManager4Arg { _, _, details, pkg ->
            capturedDetails = details
            capturedPkg = pkg
            interactive = true
        }

        val res4 = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = ipm4,
            interactiveProvider = { interactive },
            wakeupKeyInjector = { error("should not fallback when IPowerManager.wakeUp(4) succeeds") },
            uptimeMs = 50_000L,
            reason = "miui_wake_test",
            callingPackageName = "com.android.shell",
            sleepMs = {},
        )
        assertTrue(res4.ok)
        assertTrue(res4.woken)
        assertFalse(res4.alreadyAwake)
        assertEquals(false, res4.interactiveBefore)
        assertEquals(true, res4.interactiveAfter)
        assertEquals("IPowerManager.wakeUp(4)", res4.method)
        assertEquals("miui_wake_test", capturedDetails)
        assertEquals("com.android.shell", capturedPkg)

        // Legacy 3-arg variant
        var interactive3 = false
        val ipm3 = FakePowerManager3Arg { _, _, _ -> interactive3 = true }
        val res3 = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = ipm3,
            interactiveProvider = { interactive3 },
            wakeupKeyInjector = { false },
            uptimeMs = 60_000L,
            sleepMs = {},
        )
        assertTrue(res3.ok)
        assertEquals("IPowerManager.wakeUp(3)", res3.method)
    }

    @Test
    fun wakeUpDeviceFallsBackToKeycodeWakeupWhenPowerManagerFailsOrStaysAsleep() {
        // Case 1: IPowerManager throws SecurityException -> fallback to KEYCODE_WAKEUP
        var interactive1 = false
        var keyInjected1 = 0
        val throwingIpm = FakePowerManager4Arg { _, _, _, _ ->
            throw SecurityException("miui denied wakeUp")
        }
        val res1 = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = throwingIpm,
            interactiveProvider = { interactive1 },
            wakeupKeyInjector = {
                keyInjected1++
                interactive1 = true
                true
            },
            uptimeMs = 70_000L,
            sleepMs = {},
        )
        assertTrue(res1.ok)
        assertTrue(res1.woken)
        assertEquals("InputManager.KEYCODE_WAKEUP", res1.method)
        assertEquals(1, keyInjected1)
        assertEquals(listOf("IPowerManager.wakeUp", "InputManager.KEYCODE_WAKEUP"), res1.attemptedMethods)
        assertTrue(res1.diagnostic.orEmpty().contains("SecurityException"))

        // Case 2: IPowerManager returns silently but MIUI screen stays non-interactive -> fallback to KEYCODE_WAKEUP
        var interactive2 = false
        var keyInjected2 = 0
        val silentNoOpIpm = FakePowerManager4Arg { _, _, _, _ -> /* no-op */ }
        val res2 = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = silentNoOpIpm,
            interactiveProvider = { interactive2 },
            wakeupKeyInjector = {
                keyInjected2++
                interactive2 = true
                true
            },
            uptimeMs = 80_000L,
            sleepMs = {},
        )
        assertTrue(res2.ok)
        assertTrue(res2.woken)
        assertEquals("InputManager.KEYCODE_WAKEUP", res2.method)
        assertEquals(1, keyInjected2)
        assertEquals(listOf("IPowerManager.wakeUp(4)", "InputManager.KEYCODE_WAKEUP"), res2.attemptedMethods)
        assertTrue(res2.diagnostic.orEmpty().contains("still_non_interactive"))
    }

    @Test
    fun wakeUpDeviceRespectsExplicitMethodAndReportsFailureHonestly() {
        var pmCalls = 0
        val ipm = FakePowerManager4Arg { _, _, _, _ -> pmCalls++ }
        var interactive = false

        val keyOnly = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = ipm,
            interactiveProvider = { interactive },
            wakeupKeyInjector = {
                interactive = true
                true
            },
            uptimeMs = 90_000L,
            method = DeviceWakeResult.METHOD_KEYCODE_WAKEUP,
            sleepMs = {},
        )
        assertTrue(keyOnly.ok)
        assertEquals(0, pmCalls)
        assertEquals("InputManager.KEYCODE_WAKEUP", keyOnly.method)

        // Both fail / stay asleep -> honest failure
        val failed = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = null,
            interactiveProvider = { false },
            wakeupKeyInjector = { true },
            uptimeMs = 91_000L,
            sleepMs = {},
        )
        assertFalse(failed.ok)
        assertFalse(failed.woken)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, failed.errorCode)
        assertEquals(false, failed.interactiveAfter)
        assertTrue(failed.diagnostic.orEmpty().contains("still_non_interactive"))

        // Invalid method -> ERR_INVALID_PARAMS
        val invalid = HiddenApiSupport.wakeUpDeviceWithServices(
            ipm = ipm,
            interactiveProvider = { false },
            wakeupKeyInjector = { true },
            uptimeMs = 92_000L,
            method = "keycode_power",
            sleepMs = {},
        )
        assertFalse(invalid.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, invalid.errorCode)
    }

    @Test
    fun deviceWakeAllowedWhenScreenOffWithBlacklistedForegroundWhilePostWakeOpsRemainBlocked() {
        // 模拟息屏 + 黑名单应用（支付宝）或执行器自身位于前台
        for (blacklistedPkg in listOf("com.eg.android.AlipayGphone", SecurityBlacklist.SELF_PACKAGE)) {
            ExecutorRuntimeState.setPaused(false)
            ExecutorRuntimeState.updateForegroundWindow(blacklistedPkg, "$blacklistedPkg.MainActivity")

            var wakeCalls = 0
            val executor = AndroidOperationActionExecutor(
                contextProvider = { null },
                deviceWakeOps = object : ShizukuDeviceWakeOperations {
                    override fun wakeUpDevice(
                        reason: String,
                        method: String,
                        force: Boolean,
                    ): ShizukuOperationResult<DeviceWakeResult> {
                        wakeCalls++
                        return ShizukuOperationResult.Success(
                            DeviceWakeResult(
                                ok = true,
                                woken = true,
                                alreadyAwake = false,
                                interactiveBefore = false,
                                interactiveAfter = true,
                                method = "IPowerManager.wakeUp(4)",
                                attemptedMethods = listOf("IPowerManager.wakeUp(4)"),
                                elapsedMs = 18L,
                                diagnostic = "ok",
                            ),
                        )
                    }
                },
            )

            // 1. 唤醒本身绝不被前台黑名单拦截（也不依赖无障碍服务绑定）
            val wakeOut = executor.executeOperation("device.wake", JsonObject(emptyMap()))
            assertTrue("device.wake must succeed for foreground=$blacklistedPkg", wakeOut.ok)
            assertEquals(ErrorCodes.OK, wakeOut.code)
            assertEquals(1, wakeCalls)
            assertEquals(true, (wakeOut.data["woken"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals(false, (wakeOut.data["interactive_before"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals(true, (wakeOut.data["interactive_after"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals("IPowerManager.wakeUp(4)", (wakeOut.data["method"] as? JsonPrimitive)?.contentOrNull)
            assertEquals(1, wakeOut.data["attempted_methods"]!!.jsonArray.size)

            // 2. 唤醒后的安全边界丝毫不松动：针对同一前台黑名单的读树与操作仍被硬拦截
            val postWakeTapGuard = OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = ExecutorRuntimeState.foregroundPackage,
                foregroundClassName = ExecutorRuntimeState.foregroundClassName,
                textQuery = "确认",
            )
            assertTrue("post-wake tap must remain blocked for $blacklistedPkg", postWakeTapGuard is WindowGuardResult.Blocked)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (postWakeTapGuard as WindowGuardResult.Blocked).code)

            val postWakeTree = UiTreeExtractor.extract(
                root = FakeNode(packageName = ExecutorRuntimeState.foregroundPackage),
                packageName = ExecutorRuntimeState.foregroundPackage,
                activityClassName = ExecutorRuntimeState.foregroundClassName,
                isPaused = false,
            )
            assertTrue("post-wake ui.tree must remain blocked for $blacklistedPkg", postWakeTree is UiTreeCaptureResult.Blocked)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (postWakeTree as UiTreeCaptureResult.Blocked).errorCode)
        }
    }

    @Test
    fun deviceWakeRespectsPauseSwitchAndShizukuInactiveAndParamValidation() {
        var wakeCalls = 0
        val executor = AndroidOperationActionExecutor(
            contextProvider = { null },
            deviceWakeOps = object : ShizukuDeviceWakeOperations {
                override fun wakeUpDevice(
                    reason: String,
                    method: String,
                    force: Boolean,
                ): ShizukuOperationResult<DeviceWakeResult> {
                    wakeCalls++
                    return ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                        message = "Shizuku 服务未运行",
                        status = ShizukuStatus.NOT_RUNNING,
                    )
                }
            },
        )

        // 1. 一键停用仍拦截 device.wake
        ExecutorRuntimeState.setPaused(true)
        val pausedOut = executor.executeOperation("device.wake", JsonObject(emptyMap()))
        assertFalse(pausedOut.ok)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, pausedOut.code)
        assertEquals(0, wakeCalls)
        ExecutorRuntimeState.setPaused(false)

        // 2. 非法参数拦截
        val badMethod = executor.executeOperation("device.wake", buildJsonObject { put("method", "power_toggle") })
        assertFalse(badMethod.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badMethod.code)
        assertEquals(0, wakeCalls)

        val badForce = executor.executeOperation("device.wake", buildJsonObject { put("force", "yes") })
        assertFalse(badForce.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badForce.code)
        assertEquals(0, wakeCalls)

        // 3. Shizuku 不可用时显式返回 ERR_SHIZUKU_INACTIVE
        val inactiveOut = executor.executeOperation("device.wake", JsonObject(emptyMap()))
        assertFalse(inactiveOut.ok)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, inactiveOut.code)
        assertEquals(1, wakeCalls)
        assertEquals("not_running", (inactiveOut.data["shizuku_status"] as? JsonPrimitive)?.contentOrNull)
    }

    @Test
    fun shizukuServiceBridgeWakeUpDeviceHandlesInactiveAndReadyResponses() {
        val inactiveBridge = ShizukuServiceBridge(
            refreshStatusProvider = { ShizukuStatus.UNAUTHORIZED },
            serviceProvider = { null },
            onError = { _, _, _ -> },
        )
        val inactiveRes = inactiveBridge.wakeUpDevice()
        assertTrue(inactiveRes is ShizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, (inactiveRes as ShizukuOperationResult.Failure).code)

        val fakeService = object : IMuseShizukuService.Default() {
            override fun wakeUpDevice(reason: String?, method: String?, force: Boolean): String {
                return """{"ok":true,"woken":true,"already_awake":false,"interactive_before":false,"interactive_after":true,"method":"InputManager.KEYCODE_WAKEUP","attempted_methods":["IPowerManager.wakeUp","InputManager.KEYCODE_WAKEUP"],"elapsed_ms":35,"diagnostic":"ok"}"""
            }
        }
        val readyBridge = ShizukuServiceBridge(
            refreshStatusProvider = { ShizukuStatus.READY },
            serviceProvider = { fakeService },
            onError = { _, _, _ -> },
        )
        val readyRes = readyBridge.wakeUpDevice(reason = "miui_test", method = "auto", force = false)
        assertTrue(readyRes is ShizukuOperationResult.Success)
        val payload = (readyRes as ShizukuOperationResult.Success).value
        assertTrue(payload.ok)
        assertTrue(payload.woken)
        assertEquals("InputManager.KEYCODE_WAKEUP", payload.method)
        assertEquals(35L, payload.elapsedMs)
    }
}
