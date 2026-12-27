package io.github.wonceylan.wishghost.shizuku

import android.os.RemoteException
import android.view.KeyEvent
import io.github.wonceylan.wishghost.guard.ErrorCodes
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class ShizukuManagerTest {

    @Test
    fun `resolveStatus maps all four shizuku states accurately`() {
        assertEquals(
            ShizukuStatus.NOT_INSTALLED,
            ShizukuStatusResolver.resolveStatus(
                binderAlive = false,
                isPreV11 = false,
                permissionGranted = false,
                managerInstalled = false,
            ),
        )
        assertEquals(
            ShizukuStatus.NOT_RUNNING,
            ShizukuStatusResolver.resolveStatus(
                binderAlive = false,
                isPreV11 = false,
                permissionGranted = false,
                managerInstalled = true,
            ),
        )
        assertEquals(
            ShizukuStatus.NOT_RUNNING,
            ShizukuStatusResolver.resolveStatus(
                binderAlive = true,
                isPreV11 = true,
                permissionGranted = true,
                managerInstalled = true,
            ),
        )
        assertEquals(
            ShizukuStatus.UNAUTHORIZED,
            ShizukuStatusResolver.resolveStatus(
                binderAlive = true,
                isPreV11 = false,
                permissionGranted = false,
                managerInstalled = true,
            ),
        )
        assertEquals(
            ShizukuStatus.READY,
            ShizukuStatusResolver.resolveStatus(
                binderAlive = true,
                isPreV11 = false,
                permissionGranted = true,
                managerInstalled = true,
            ),
        )
    }

    @Test
    fun `checkExecutionPrecondition blocks inactive status and rejects main display id`() {
        listOf(
            ShizukuStatus.NOT_INSTALLED,
            ShizukuStatus.NOT_RUNNING,
            ShizukuStatus.UNAUTHORIZED,
        ).forEach { inactive ->
            val failure = ShizukuStatusResolver.checkExecutionPrecondition(
                status = inactive,
                actionName = "injectTap",
                displayId = 2,
            )
            assertNotNull("Expected failure for $inactive", failure)
            assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, failure!!.code)
            assertTrue(failure.message.contains("绝不静默回退主屏"))
        }

        val mainDisplayFailure = ShizukuStatusResolver.checkExecutionPrecondition(
            status = ShizukuStatus.READY,
            actionName = "injectTap",
            displayId = 0,
        )
        assertNotNull(mainDisplayFailure)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, mainDisplayFailure!!.code)

        val valid = ShizukuStatusResolver.checkExecutionPrecondition(
            status = ShizukuStatus.READY,
            actionName = "injectTap",
            displayId = 3,
        )
        assertNull(valid)
    }

    @Test
    fun `all skeleton methods explicitly fail without fallback when shizuku is offline`() {
        val results = listOf(
            ShizukuManager.ping(),
            ShizukuManager.createVirtualDisplay("muse-vd", 1080, 1920, 420),
            ShizukuManager.destroyVirtualDisplay(2),
            ShizukuManager.launchAppOnDisplay("com.example.app", null, 2),
            ShizukuManager.injectTap(2, 100f, 200f),
            ShizukuManager.injectLongPress(2, 100f, 200f, 650L),
            ShizukuManager.injectSwipe(2, 100f, 200f, 300f, 400f, 300L),
            ShizukuManager.injectKey(2, 4),
            ShizukuManager.captureFrame(2, 720, 70),
            ShizukuManager.listDisplayTasks(2),
            ShizukuManager.switchTaskOnDisplay(2, 101, null),
            ShizukuManager.queryAppOps(null, 24),
        )

        results.forEach { res ->
            assertTrue("Expected Failure when Shizuku is offline", res is ShizukuOperationResult.Failure)
            val failure = res as ShizukuOperationResult.Failure
            assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, failure.code)
            assertTrue(failure.message.contains("绝不静默回退主屏"))
        }
    }

    @Test
    fun `mapServiceThrowable preserves business codes and flags binder inactivity accurately`() {
        val (conflictFailure, conflictInactive) = ShizukuStatusResolver.mapServiceThrowable(
            err = IllegalStateException("${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用位于主屏前台"),
            actionName = "launchAppOnDisplay",
            statusBeforeCall = ShizukuStatus.READY,
            statusAfterCall = ShizukuStatus.READY,
        )
        assertEquals(ErrorCodes.ERR_FOREGROUND_CONFLICT, conflictFailure.code)
        assertEquals("目标应用位于主屏前台", conflictFailure.message)
        assertFalse(conflictInactive)

        val (blacklistFailure, blacklistInactive) = ShizukuStatusResolver.mapServiceThrowable(
            err = IllegalArgumentException("${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 命中黑名单"),
            actionName = "launchAppOnDisplay",
            statusBeforeCall = ShizukuStatus.READY,
            statusAfterCall = ShizukuStatus.READY,
        )
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blacklistFailure.code)
        assertFalse(blacklistInactive)

        val (unsupportedFailure, unsupportedInactive) = ShizukuStatusResolver.mapServiceThrowable(
            err = UnsupportedOperationException("ERR_NOT_IMPLEMENTED: injectTap"),
            actionName = "injectTap",
            statusBeforeCall = ShizukuStatus.READY,
            statusAfterCall = ShizukuStatus.READY,
        )
        assertEquals(ShizukuStatusResolver.CODE_NOT_IMPLEMENTED, unsupportedFailure.code)
        assertFalse(unsupportedInactive)

        val (remoteFailure, remoteInactive) = ShizukuStatusResolver.mapServiceThrowable(
            err = RemoteException("binder died"),
            actionName = "createVirtualDisplay",
            statusBeforeCall = ShizukuStatus.READY,
            statusAfterCall = ShizukuStatus.NOT_RUNNING,
        )
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, remoteFailure.code)
        assertEquals(ShizukuStatus.NOT_RUNNING, remoteFailure.status)
        assertTrue(remoteInactive)
    }

    @Test
    fun `ShizukuServiceBridge wires injectTap injectSwipe injectKey captureFrame and maps errors`() {
        var currentStatus = ShizukuStatus.READY
        var tapResult = true
        var swipeResult = true
        var keyResult = true
        var frameResult: ByteArray? = byteArrayOf(1, 2, 3)
        var capturedQuality = -1
        var throwOnCall: Throwable? = null
        val recordedErrors = mutableListOf<Triple<String, String, ShizukuStatus>>()

        var lastLaunchKeepTask: Boolean? = null
        var lastLaunchFocusMode: String? = null
        var lastCreateOwnFocus: Boolean? = null
        var lastCreateImePolicyMode: String? = null
        var lastDestroyPolicy: String? = null
        var nextCreateImeApplied = true
        var nextCreateImePolicy: Int? = 0
        var nextCreateImePolicyName: String? = "LOCAL"
        var nextCreateImeDegraded = false
        var nextCreateImeError: String? = null
        var lastRecoverCall: String? = null
        var lastRecoverBounceOnHidden: Boolean? = null

        val fakeService = object : IMuseShizukuService {
            override fun asBinder(): android.os.IBinder? = null
            override fun destroy() {}
            override fun ping(): String = "pong"
            override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int = 2
            override fun createVirtualDisplayWithReport(name: String?, width: Int, height: Int, densityDpi: Int): String {
                throwOnCall?.let { throw it }
                lastCreateOwnFocus = true
                return """{"display_id":2,"own_focus":true,"flags":22281,"flags_hex":"0x5709","ime_policy_applied":$nextCreateImeApplied,"ime_policy":$nextCreateImePolicy,"ime_policy_name":${nextCreateImePolicyName?.let { "\"$it\"" }},"ime_policy_degraded":$nextCreateImeDegraded,"ime_policy_error":${nextCreateImeError?.let { "\"$it\"" }}}"""
            }
            override fun createVirtualDisplayWithOptions(
                name: String?,
                width: Int,
                height: Int,
                densityDpi: Int,
                ownFocus: Boolean,
            ): String {
                throwOnCall?.let { throw it }
                lastCreateOwnFocus = ownFocus
                lastCreateImePolicyMode = "local"
                val flags = if (ownFocus) 22281 else 5897
                return """{"display_id":2,"own_focus":$ownFocus,"flags":$flags,"flags_hex":"0x${flags.toString(16)}","ime_policy_applied":$nextCreateImeApplied,"ime_policy":$nextCreateImePolicy,"ime_policy_name":${nextCreateImePolicyName?.let { "\"$it\"" }},"ime_policy_degraded":$nextCreateImeDegraded,"ime_policy_error":${nextCreateImeError?.let { "\"$it\"" }}}"""
            }
            override fun createVirtualDisplayWithImePolicy(
                name: String?,
                width: Int,
                height: Int,
                densityDpi: Int,
                ownFocus: Boolean,
                imePolicyMode: String?,
            ): String {
                throwOnCall?.let { throw it }
                lastCreateOwnFocus = ownFocus
                lastCreateImePolicyMode = imePolicyMode
                val flags = if (ownFocus) 22281 else 5897
                val policy = if (imePolicyMode == "hide") 2 else 0
                val policyName = if (imePolicyMode == "hide") "HIDE" else "LOCAL"
                return """{"display_id":2,"own_focus":$ownFocus,"flags":$flags,"flags_hex":"0x${flags.toString(16)}","ime_policy_applied":true,"ime_policy":$policy,"ime_policy_name":"$policyName","ime_policy_requested":"$policyName","ime_policy_degraded":false}"""
            }
            override fun destroyVirtualDisplay(displayId: Int): Boolean = true
            override fun dumpDisplayTreeViaUiAutomation(displayId: Int, maxNodes: Int, timeoutMs: Int): String =
                """{"display_id":$displayId,"ok":false,"error_code":"ERR_ACTION_FAILED","diagnostic":"stub"}"""
            override fun wakeUpDevice(reason: String?, method: String?, force: Boolean): String =
                """{"ok":true,"woken":true,"method":"stub"}"""
            override fun startMirrorWithPipe(
                displayId: Int,
                writeFd: android.os.ParcelFileDescriptor?,
                width: Int,
                height: Int,
                fps: Int,
                bitrateBps: Int,
                autoOffTimeoutMs: Long,
            ): Boolean = false
            override fun stopMirror(displayId: Int, reason: String?): Boolean = false
            override fun requestMirrorKeyFrame(displayId: Int): Boolean = false
            override fun getMirrorSnapshot(displayId: Int): String = "{}"
            override fun attachMirrorOverlaySurface(
                displayId: Int,
                overlaySurface: android.view.Surface?,
                width: Int,
                height: Int,
            ): Boolean = false
            override fun detachMirrorOverlaySurface(displayId: Int): Boolean = false
            override fun getServiceVersion(): Int = ShizukuServiceContract.USER_SERVICE_VERSION
            override fun getCapabilities(): Array<String> = ShizukuServiceContract.SUPPORTED_CAPABILITIES.toTypedArray()
            override fun forceStopPackage(packageName: String?): String = """{"ok":true,"code":"OK","verifiedStopped":true,"remainingPids":[]}"""
            override fun installApkFromPath(apkPath: String?, expectedPackageName: String?): String = """{"ok":true,"code":"OK"}"""
            override fun uninstallPackage(packageName: String?): String = """{"ok":true,"code":"OK"}"""
            override fun clearPackageCache(packageName: String?): String = """{"ok":true,"code":"OK","dataPreserved":true}"""
            override fun executeWhitelistedFileOp(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeSystemSettingOp(requestJson: String?): String = """{"ok":false,"code":"ERR_UNSUPPORTED_ON_DEVICE"}"""
            override fun executePermissionOp(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeDiagnosticQuery(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeReadonlyShellTemplate(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeShellCommand(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean = true
            override fun launchAppOnDisplayWithOptions(
                packageName: String?,
                activityName: String?,
                displayId: Int,
                keepTaskOnDestroy: Boolean,
            ): Boolean {
                throwOnCall?.let { throw it }
                lastLaunchKeepTask = keepTaskOnDestroy
                return true
            }
            override fun launchAppOnDisplayWithFocusMode(
                packageName: String?,
                activityName: String?,
                displayId: Int,
                keepTaskOnDestroy: Boolean,
                focusMode: String?,
            ): String {
                throwOnCall?.let { throw it }
                lastLaunchKeepTask = keepTaskOnDestroy
                lastLaunchFocusMode = focusMode
                return """{"launched":true,"display_id":$displayId,"package_name":"${packageName ?: ""}","keep_task_on_destroy":$keepTaskOnDestroy,"focus_mode":"${focusMode ?: "launch_behind_restore"}","restore_attempted":${focusMode == "restore_main_focus" || focusMode == "launch_behind_restore"},"restore_succeeded":${focusMode == "restore_main_focus" || focusMode == "launch_behind_restore"},"restore_api":"IWindowManager.setFocusedDisplay(0)"}"""
            }
            override fun injectTap(displayId: Int, x: Float, y: Float): Boolean {
                throwOnCall?.let { throw it }
                return tapResult
            }

            override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long): Boolean {
                throwOnCall?.let { throw it }
                return tapResult
            }

            override fun injectSwipe(
                displayId: Int,
                x1: Float,
                y1: Float,
                x2: Float,
                y2: Float,
                durationMs: Long,
            ): Boolean {
                throwOnCall?.let { throw it }
                return swipeResult
            }

            override fun injectKey(displayId: Int, keyCode: Int): Boolean {
                throwOnCall?.let { throw it }
                return keyResult
            }

            override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? {
                throwOnCall?.let { throw it }
                capturedQuality = quality
                return frameResult
            }

            override fun queryAppOps(packageName: String?, hours: Int): String {
                throwOnCall?.let { throw it }
                return """{"hours":$hours,"package_filter":${packageName?.let { "\"$it\"" }},"source":"hidden_api","app_count":0,"total_background_count":0,"apps":[]}"""
            }

            override fun queryBatteryStats(packageName: String?, topN: Int): String {
                throwOnCall?.let { throw it }
                return """{"source":"dumpsys_batterystats","top_n":$topN,"app_count":0,"total_matched_apps":0,"truncated":false,"unavailable_fields":[],"apps":[]}"""
            }

            override fun listDisplayTasks(displayId: Int): String {
                throwOnCall?.let { throw it }
                return """{"display_id":$displayId,"task_count":1,"redacted_count":0,"tasks":[{"task_id":101,"package_name":"com.example.app","activity_name":"com.example.app.MainActivity","is_foreground":true}]}"""
            }

            override fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String {
                throwOnCall?.let { throw it }
                val resolvedId = if (taskId > 0) taskId else 101
                val resolvedPkg = packageName ?: "com.example.app"
                return """{"display_id":$displayId,"task_id":$resolvedId,"package_name":"$resolvedPkg","activity_name":"$resolvedPkg.MainActivity","switched":true}"""
            }

            override fun wakeVirtualDisplayIfNeeded(displayId: Int): String {
                throwOnCall?.let { throw it }
                return """{"display_id":$displayId,"triggered":true,"woken":true,"degraded":false,"device_interactive":false,"display_state":1,"api":"IPowerManager.wakeUpWithDisplayId(5)","reason":"ok"}"""
            }

            override fun destroyVirtualDisplayWithMigration(displayId: Int): String {
                throwOnCall?.let { throw it }
                return """{"display_id":$displayId,"destroyed":true,"migration_attempted":true,"migrated_task_ids":[101],"failed_task_ids":[],"migration_degraded":false,"migration_api":"IActivityTaskManager.moveRootTaskToDisplay(2)","display0_foreground_restored":true}"""
            }

            override fun getDisplayPowerState(displayId: Int): String {
                throwOnCall?.let { throw it }
                return """{"display_id":$displayId,"device_interactive":false,"main_display_interactive":false,"main_display_state":1,"virtual_display_state":2,"virtual_display_interactive":true,"virtual_display_awake":true}"""
            }

            override fun destroyVirtualDisplayWithPolicy(displayId: Int, migratePolicy: String?): String {
                throwOnCall?.let { throw it }
                lastDestroyPolicy = migratePolicy
                return """{"display_id":$displayId,"destroyed":true,"migrate_policy":"${migratePolicy ?: "auto"}","migration_attempted":false,"migrated_task_ids":[],"failed_task_ids":[],"migration_degraded":false,"display0_foreground_restored":false}"""
            }

            override fun probeMainDisplayFocusAndIme(): String {
                throwOnCall?.let { throw it }
                return """{"available":true,"focused_display_id":0,"display0_task_id":50,"display0_package":"com.tencent.mm","ime_display_id":0,"ime_focused_window_package":"com.tencent.mm","ime_focused_window_present":true,"ime_bound_to_method":true,"ime_input_shown":true}"""
            }

            override fun recoverMainDisplayImeBinding(
                virtualDisplayId: Int,
                baselineJson: String?,
                allowFocusBounce: Boolean,
            ): String {
                throwOnCall?.let { throw it }
                lastRecoverCall = "legacy"
                lastRecoverBounceOnHidden = false
                return """{"virtual_display_id":$virtualDisplayId,"attempted":true,"recovered":true,"degraded":false,"regular_restore_attempted":true,"regular_restore_succeeded":false,"bounce_triggered":true,"bounce_trigger_reason":"main_display_already_focused_short_circuit:ime_client_on_display_$virtualDisplayId","bounce_succeeded":$allowFocusBounce,"bounce_strategy":"display_focus_bounce"}"""
            }

            override fun recoverMainDisplayImeBindingWithOptions(
                virtualDisplayId: Int,
                baselineJson: String?,
                allowFocusBounce: Boolean,
                bounceOnImeInputHidden: Boolean,
            ): String {
                throwOnCall?.let { throw it }
                lastRecoverCall = "options"
                lastRecoverBounceOnHidden = bounceOnImeInputHidden
                return """{"virtual_display_id":$virtualDisplayId,"attempted":true,"recovered":true,"degraded":false,"regular_restore_attempted":false,"regular_restore_succeeded":false,"bounce_triggered":$bounceOnImeInputHidden,"bounce_trigger_reason":"ime_input_hidden_rebuild_connection:ime_input_hidden_after_baseline_shown","bounce_succeeded":${allowFocusBounce && bounceOnImeInputHidden},"bounce_strategy":"display_focus_bounce","ime_input_shown_preserved":false}"""
            }

            override fun getActiveDisplayIds(): IntArray {
                throwOnCall?.let { throw it }
                return intArrayOf(4, 0, 2, -1)
            }
        }

        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { currentStatus },
            serviceProvider = { fakeService },
            onError = { code, msg, status -> recordedErrors += Triple(code, msg, status) },
        )

        assertTrue(bridge.injectTap(2, 100f, 200f) is ShizukuOperationResult.Success)
        assertTrue(bridge.injectLongPress(2, 100f, 200f, 650L) is ShizukuOperationResult.Success)
        assertTrue(bridge.injectSwipe(2, 10f, 20f, 30f, 40f, 200L) is ShizukuOperationResult.Success)
        assertTrue(bridge.injectKey(2, KeyEvent.KEYCODE_BACK) is ShizukuOperationResult.Success)
        val capOk = bridge.captureFrame(2, 720)
        assertTrue(capOk is ShizukuOperationResult.Success)
        assertEquals(80, capturedQuality)
        assertArrayEquals(byteArrayOf(1, 2, 3), (capOk as ShizukuOperationResult.Success).value)

        // maxWidth=0 表示原尺寸不缩放（与 MuseShizukuServiceCore 一致）；负数仍应拒绝
        val capNative = bridge.captureFrame(2, 0, 90)
        assertTrue(capNative is ShizukuOperationResult.Success)
        assertEquals(90, capturedQuality)
        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            (bridge.captureFrame(2, -1, 90) as ShizukuOperationResult.Failure).code,
        )

        // 返回 false / null 时映射为 ERR_GESTURE_FAILED / ERR_ACTION_FAILED
        tapResult = false
        assertEquals(ErrorCodes.ERR_GESTURE_FAILED, (bridge.injectTap(2, 1f, 2f) as ShizukuOperationResult.Failure).code)
        assertEquals(
            ErrorCodes.ERR_GESTURE_FAILED,
            (bridge.injectLongPress(2, 1f, 2f, 650L) as ShizukuOperationResult.Failure).code,
        )
        swipeResult = false
        assertEquals(
            ErrorCodes.ERR_GESTURE_FAILED,
            (bridge.injectSwipe(2, 1f, 2f, 3f, 4f, 100L) as ShizukuOperationResult.Failure).code,
        )
        keyResult = false
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, (bridge.injectKey(2, 4) as ShizukuOperationResult.Failure).code)
        frameResult = null
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, (bridge.captureFrame(2, 720, 80) as ShizukuOperationResult.Failure).code)

        // 业务异常错误码透传（黑名单 / 敏感页熔断）
        throwOnCall = IllegalStateException("${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 敏感支付页禁止截图")
        val fused = bridge.captureFrame(2, 720, 80) as ShizukuOperationResult.Failure
        assertEquals(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, fused.code)

        throwOnCall = IllegalStateException("${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 命中黑名单")
        val blocked = bridge.captureFrame(2, 720, 80) as ShizukuOperationResult.Failure
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blocked.code)

        // RemoteException 且状态掉线映射为 ERR_SHIZUKU_INACTIVE 并上报错误状态
        currentStatus = ShizukuStatus.NOT_RUNNING
        throwOnCall = null
        val offlineRes = bridge.injectTap(2, 1f, 2f) as ShizukuOperationResult.Failure
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, offlineRes.code)
        assertTrue(recordedErrors.isNotEmpty())

        // queryAppOps 参数校验与正常调用
        currentStatus = ShizukuStatus.READY
        val appOpsOk = bridge.queryAppOps("com.example.app", 12)
        assertTrue(appOpsOk is ShizukuOperationResult.Success)
        assertTrue((appOpsOk as ShizukuOperationResult.Success).value.contains("com.example.app"))
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, (bridge.queryAppOps(null, 0) as ShizukuOperationResult.Failure).code)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, (bridge.queryAppOps("  ", 24) as ShizukuOperationResult.Failure).code)

        // listDisplayTasks & switchTaskOnDisplay 参数校验与正常调用
        val tasksOk = bridge.listDisplayTasks(2)
        assertTrue(tasksOk is ShizukuOperationResult.Success)
        assertEquals(1, (tasksOk as ShizukuOperationResult.Success).value.taskCount)
        assertEquals(101, tasksOk.value.tasks.single().taskId)

        val switchOk = bridge.switchTaskOnDisplay(2, taskId = 101, packageName = null)
        assertTrue(switchOk is ShizukuOperationResult.Success)
        assertEquals(101, (switchOk as ShizukuOperationResult.Success).value.taskId)
        assertTrue(switchOk.value.switched)

        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            (bridge.switchTaskOnDisplay(2, taskId = null, packageName = null) as ShizukuOperationResult.Failure).code,
        )
        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            (bridge.switchTaskOnDisplay(2, taskId = 0, packageName = null) as ShizukuOperationResult.Failure).code,
        )
        assertEquals(
            ErrorCodes.ERR_BLACKLISTED_PACKAGE,
            (bridge.switchTaskOnDisplay(2, taskId = null, packageName = "com.eg.android.AlipayGphone") as ShizukuOperationResult.Failure).code,
        )

        val wakeRes = bridge.wakeVirtualDisplayIfNeeded(2) as ShizukuOperationResult.Success
        assertTrue(wakeRes.value.triggered)
        assertTrue(wakeRes.value.woken)
        assertFalse(wakeRes.value.degraded)
        assertEquals("IPowerManager.wakeUpWithDisplayId(5)", wakeRes.value.api)

        val destroyReport = bridge.destroyVirtualDisplayWithReport(2) as ShizukuOperationResult.Success
        assertTrue(destroyReport.value.destroyed)
        assertEquals(listOf(101), destroyReport.value.migratedTaskIds)
        assertTrue(destroyReport.value.display0ForegroundRestored)

        val powerSnap = bridge.getDisplayPowerState(2) as ShizukuOperationResult.Success
        assertEquals(false, powerSnap.value.mainDisplayInteractive)
        assertEquals(1, powerSnap.value.mainDisplayState)
        assertEquals(2, powerSnap.value.virtualDisplayState)
        assertTrue(powerSnap.value.virtualDisplayAwake)

        val createReport = bridge.createVirtualDisplayWithReport("vd", 720, 1600, 320) as ShizukuOperationResult.Success
        assertEquals(2, createReport.value.displayId)
        assertTrue(createReport.value.ownFocus)
        assertTrue(createReport.value.imePolicyApplied)
        assertEquals(0, createReport.value.imePolicy)
        assertEquals("LOCAL", createReport.value.imePolicyName)
        assertFalse(createReport.value.imePolicyDegraded)

        val createHidePolicy = bridge.createVirtualDisplayWithReport("vd", 720, 1600, 320, ownFocus = true, imePolicyMode = "hide") as ShizukuOperationResult.Success
        assertEquals("hide", lastCreateImePolicyMode)
        assertEquals(2, createHidePolicy.value.imePolicy)
        assertEquals("HIDE", createHidePolicy.value.imePolicyName)

        val createNoOwnFocus = bridge.createVirtualDisplayWithReport("vd", 720, 1600, 320, ownFocus = false) as ShizukuOperationResult.Success
        assertEquals(false, lastCreateOwnFocus)
        assertFalse(createNoOwnFocus.value.ownFocus)
        assertEquals(5897, createNoOwnFocus.value.flags)

        assertTrue(bridge.launchAppOnDisplay("com.example.app", null, 2, keepTaskOnDestroy = true) is ShizukuOperationResult.Success)
        assertEquals(true, lastLaunchKeepTask)
        assertTrue(bridge.launchAppOnDisplay("com.example.app", null, 2) is ShizukuOperationResult.Success)
        assertEquals(false, lastLaunchKeepTask)

        val launchWithMode = bridge.launchAppOnDisplayWithReport(
            packageName = "com.example.app",
            activityName = null,
            displayId = 2,
            keepTaskOnDestroy = true,
            focusMode = "restore_main_focus",
        ) as ShizukuOperationResult.Success
        assertEquals("restore_main_focus", lastLaunchFocusMode)
        assertEquals("restore_main_focus", launchWithMode.value.focusMode)
        assertTrue(launchWithMode.value.restoreAttempted)
        assertTrue(launchWithMode.value.restoreSucceeded)
        val launchDefault = bridge.launchAppOnDisplayWithReport("com.example.app", null, 2) as ShizukuOperationResult.Success
        assertEquals("launch_behind_restore", lastLaunchFocusMode)
        assertEquals("launch_behind_restore", launchDefault.value.focusMode)
        assertTrue(launchDefault.value.restoreAttempted)

        val launchBlank = bridge.launchAppOnDisplayWithReport("com.example.app", null, 2, false, "  ") as ShizukuOperationResult.Success
        assertEquals("launch_behind_restore", lastLaunchFocusMode)
        assertEquals("launch_behind_restore", launchBlank.value.focusMode)

        val launchExplicitDefault = bridge.launchAppOnDisplayWithReport("com.example.app", null, 2, false, "default") as ShizukuOperationResult.Success
        assertEquals("default", lastLaunchFocusMode)
        assertEquals("default", launchExplicitDefault.value.focusMode)
        assertFalse(launchExplicitDefault.value.restoreAttempted)

        val probeOk = bridge.probeMainDisplayFocusAndIme() as ShizukuOperationResult.Success
        assertTrue(probeOk.value.available)
        assertEquals(0, probeOk.value.focusedDisplayId)
        assertEquals(0, probeOk.value.imeDisplayId)
        assertEquals("com.tencent.mm", probeOk.value.imeFocusedWindowPackage)
        assertEquals(true, probeOk.value.imeBoundToMethod)
        assertEquals(true, probeOk.value.imeInputShown)

        val recoverOk = bridge.recoverMainDisplayImeBinding(2, probeOk.value, allowFocusBounce = true) as ShizukuOperationResult.Success
        assertEquals("legacy", lastRecoverCall)
        assertEquals(false, lastRecoverBounceOnHidden)
        assertTrue(recoverOk.value.attempted)
        assertTrue(recoverOk.value.recovered)
        assertTrue(recoverOk.value.bounceTriggered)
        assertTrue(recoverOk.value.bounceSucceeded)
        assertEquals("display_focus_bounce", recoverOk.value.bounceStrategy)

        val recoverWithHiddenOption = bridge.recoverMainDisplayImeBinding(
            virtualDisplayId = 2,
            baseline = probeOk.value,
            allowFocusBounce = true,
            bounceOnImeInputHidden = true,
        ) as ShizukuOperationResult.Success
        assertEquals("options", lastRecoverCall)
        assertEquals(true, lastRecoverBounceOnHidden)
        assertTrue(recoverWithHiddenOption.value.bounceTriggered)
        assertTrue(recoverWithHiddenOption.value.bounceSucceeded)
        assertEquals(false, recoverWithHiddenOption.value.imeInputShownPreserved)

        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            (bridge.launchAppOnDisplayWithReport("com.example.app", null, 2, false, "bad_mode") as ShizukuOperationResult.Failure).code,
        )

        val destroyAll = bridge.destroyVirtualDisplayWithReport(2, migrateTasks = true) as ShizukuOperationResult.Success
        assertEquals("all", lastDestroyPolicy)
        assertEquals("all", destroyAll.value.migratePolicy)
        val destroyNone = bridge.destroyVirtualDisplayWithReport(2, migrateTasks = false) as ShizukuOperationResult.Success
        assertEquals("none", lastDestroyPolicy)
        assertEquals("none", destroyNone.value.migratePolicy)

        val activeIds = bridge.getActiveDisplayIds() as ShizukuOperationResult.Success
        assertEquals(listOf(2, 4), activeIds.value)
        val activeIdsNoBind = bridge.getActiveDisplayIdsWithoutAutoBind() as ShizukuOperationResult.Success
        assertEquals(listOf(2, 4), activeIdsNoBind.value)
        val destroyNoBind = bridge.destroyVirtualDisplayWithReportWithoutAutoBind(2, migrateTasks = null) as ShizukuOperationResult.Success
        assertTrue(destroyNoBind.value.destroyed)
        assertEquals(listOf(101), destroyNoBind.value.migratedTaskIds)
    }

    @Test
    fun `ShizukuServiceBridge auto binds UserService and waits when ready but unbound`() {
        assertEquals(10_000L, ShizukuManager.USER_SERVICE_BIND_TIMEOUT_MS)

        val fakeService = object : IMuseShizukuService {
            override fun asBinder(): android.os.IBinder? = null
            override fun destroy() {}
            override fun ping(): String = "pong"
            override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int = 5
            override fun destroyVirtualDisplay(displayId: Int): Boolean = true
            override fun dumpDisplayTreeViaUiAutomation(displayId: Int, maxNodes: Int, timeoutMs: Int): String =
                """{"display_id":$displayId,"ok":false,"error_code":"ERR_ACTION_FAILED","diagnostic":"stub"}"""
            override fun wakeUpDevice(reason: String?, method: String?, force: Boolean): String =
                """{"ok":true,"woken":true,"method":"stub"}"""
            override fun startMirrorWithPipe(
                displayId: Int,
                writeFd: android.os.ParcelFileDescriptor?,
                width: Int,
                height: Int,
                fps: Int,
                bitrateBps: Int,
                autoOffTimeoutMs: Long,
            ): Boolean = false
            override fun stopMirror(displayId: Int, reason: String?): Boolean = false
            override fun requestMirrorKeyFrame(displayId: Int): Boolean = false
            override fun getMirrorSnapshot(displayId: Int): String = "{}"
            override fun attachMirrorOverlaySurface(
                displayId: Int,
                overlaySurface: android.view.Surface?,
                width: Int,
                height: Int,
            ): Boolean = false
            override fun detachMirrorOverlaySurface(displayId: Int): Boolean = false
            override fun getServiceVersion(): Int = ShizukuServiceContract.USER_SERVICE_VERSION
            override fun getCapabilities(): Array<String> = ShizukuServiceContract.SUPPORTED_CAPABILITIES.toTypedArray()
            override fun forceStopPackage(packageName: String?): String = """{"ok":true,"code":"OK","verifiedStopped":true,"remainingPids":[]}"""
            override fun installApkFromPath(apkPath: String?, expectedPackageName: String?): String = """{"ok":true,"code":"OK"}"""
            override fun uninstallPackage(packageName: String?): String = """{"ok":true,"code":"OK"}"""
            override fun clearPackageCache(packageName: String?): String = """{"ok":true,"code":"OK","dataPreserved":true}"""
            override fun executeWhitelistedFileOp(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeSystemSettingOp(requestJson: String?): String = """{"ok":false,"code":"ERR_UNSUPPORTED_ON_DEVICE"}"""
            override fun executePermissionOp(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeDiagnosticQuery(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeReadonlyShellTemplate(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun executeShellCommand(requestJson: String?): String = """{"ok":false,"code":"ERR_ACTION_FAILED"}"""
            override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean = true
            override fun injectTap(displayId: Int, x: Float, y: Float): Boolean = true
            override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long): Boolean = true
            override fun injectSwipe(
                displayId: Int,
                x1: Float,
                y1: Float,
                x2: Float,
                y2: Float,
                durationMs: Long,
            ): Boolean = true

            override fun injectKey(displayId: Int, keyCode: Int): Boolean = true
            override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray = byteArrayOf(7, 8, 9)
            override fun queryAppOps(packageName: String?, hours: Int): String = "{}"
            override fun queryBatteryStats(packageName: String?, topN: Int): String = "{}"
            override fun listDisplayTasks(displayId: Int): String = """{"display_id":$displayId,"task_count":0,"redacted_count":0,"tasks":[]}"""
            override fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String = """{"display_id":$displayId,"task_id":1,"package_name":"com.example.app","switched":true}"""
            override fun wakeVirtualDisplayIfNeeded(displayId: Int): String = """{"display_id":$displayId,"triggered":false,"woken":false,"degraded":false,"reason":"already_awake"}"""
            override fun destroyVirtualDisplayWithMigration(displayId: Int): String = """{"display_id":$displayId,"destroyed":true}"""
            override fun getDisplayPowerState(displayId: Int): String = """{"display_id":$displayId,"device_interactive":true,"main_display_interactive":true,"main_display_state":2,"virtual_display_state":2,"virtual_display_interactive":true,"virtual_display_awake":true}"""
            override fun createVirtualDisplayWithReport(name: String?, width: Int, height: Int, densityDpi: Int): String = """{"display_id":5,"ime_policy_applied":true,"ime_policy":2,"ime_policy_name":"HIDE","ime_policy_degraded":false}"""
            override fun launchAppOnDisplayWithOptions(packageName: String?, activityName: String?, displayId: Int, keepTaskOnDestroy: Boolean): Boolean = true
            override fun destroyVirtualDisplayWithPolicy(displayId: Int, migratePolicy: String?): String = """{"display_id":$displayId,"destroyed":true,"migrate_policy":"${migratePolicy ?: "auto"}"}"""
            override fun createVirtualDisplayWithOptions(name: String?, width: Int, height: Int, densityDpi: Int, ownFocus: Boolean): String = """{"display_id":5,"own_focus":$ownFocus,"flags":0,"ime_policy_applied":true,"ime_policy":0,"ime_policy_name":"LOCAL","ime_policy_degraded":false}"""
            override fun createVirtualDisplayWithImePolicy(name: String?, width: Int, height: Int, densityDpi: Int, ownFocus: Boolean, imePolicyMode: String?): String = """{"display_id":5,"own_focus":$ownFocus,"flags":0,"ime_policy_applied":true,"ime_policy":0,"ime_policy_name":"LOCAL","ime_policy_degraded":false}"""
            override fun launchAppOnDisplayWithFocusMode(packageName: String?, activityName: String?, displayId: Int, keepTaskOnDestroy: Boolean, focusMode: String?): String = """{"launched":true,"display_id":$displayId,"package_name":"${packageName ?: ""}","keep_task_on_destroy":$keepTaskOnDestroy,"focus_mode":"${focusMode ?: "launch_behind_restore"}"}"""
            override fun probeMainDisplayFocusAndIme(): String = """{"available":false}"""
            override fun recoverMainDisplayImeBinding(virtualDisplayId: Int, baselineJson: String?, allowFocusBounce: Boolean): String = """{"virtual_display_id":$virtualDisplayId,"attempted":false,"recovered":false}"""
            override fun recoverMainDisplayImeBindingWithOptions(virtualDisplayId: Int, baselineJson: String?, allowFocusBounce: Boolean, bounceOnImeInputHidden: Boolean): String = """{"virtual_display_id":$virtualDisplayId,"attempted":false,"recovered":false}"""
            override fun getActiveDisplayIds(): IntArray = intArrayOf(5)
        }

        val boundService = AtomicReference<IMuseShizukuService?>(null)
        val snapshot = AtomicReference(
            ShizukuRuntimeSnapshot(
                status = ShizukuStatus.READY,
                userServiceBindState = UserServiceBindState.UNBOUND,
            ),
        )
        val bindCalls = AtomicInteger(0)
        val recordedErrors = mutableListOf<Triple<String, String, ShizukuStatus>>()

        lateinit var coordinator: UserServiceBindCoordinator
        coordinator = UserServiceBindCoordinator(
            serviceProvider = { boundService.get() },
            snapshotProvider = { snapshot.get() },
            triggerBind = {
                bindCalls.incrementAndGet()
                snapshot.set(snapshot.get().copy(userServiceBindState = UserServiceBindState.BINDING))
                thread(start = true) {
                    Thread.sleep(60L)
                    boundService.set(fakeService)
                    snapshot.set(snapshot.get().copy(userServiceBindState = UserServiceBindState.BOUND))
                    coordinator.signalStateChanged()
                }
                ShizukuOperationResult.Success(Unit)
            },
            onBindTimeout = { actionName, timeoutMs, status ->
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = "超时($timeoutMs): $actionName",
                    status = status,
                )
            },
            isMainThreadProvider = { false },
        )

        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { snapshot.get().status },
            serviceProvider = { boundService.get() },
            onError = { code, msg, status -> recordedErrors += Triple(code, msg, status) },
            autoBindServiceProvider = { actionName, timeoutMs -> coordinator.ensureBound(actionName, timeoutMs) },
            bindTimeoutMs = 2_000L,
        )

        val createRes = bridge.createVirtualDisplay("muse-vd", 720, 1600, 320)
        assertTrue(createRes is ShizukuOperationResult.Success)
        assertEquals(5, (createRes as ShizukuOperationResult.Success).value)
        assertEquals(1, bindCalls.get())
        assertTrue(recordedErrors.isEmpty())

        // 已绑定后再次调用不会重复 bindUserService
        assertTrue(bridge.injectTap(5, 10f, 20f) is ShizukuOperationResult.Success)
        assertEquals(1, bindCalls.get())
    }

    @Test
    fun `UserServiceBindCoordinator returns ERR_SHIZUKU_INACTIVE on bind failure or timeout`() {
        val snapshot = AtomicReference(
            ShizukuRuntimeSnapshot(
                status = ShizukuStatus.READY,
                userServiceBindState = UserServiceBindState.UNBOUND,
            ),
        )
        val recordedErrors = mutableListOf<Triple<String, String, ShizukuStatus>>()

        // 1. 同步 triggerBind 失败立即返回错误
        val syncFailCoordinator = UserServiceBindCoordinator(
            serviceProvider = { null },
            snapshotProvider = { snapshot.get() },
            triggerBind = {
                snapshot.set(snapshot.get().copy(userServiceBindState = UserServiceBindState.FAILED))
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = "绑定 UserService 失败",
                    status = ShizukuStatus.READY,
                )
            },
            onBindTimeout = { _, _, _ -> error("should not timeout on sync failure") },
            isMainThreadProvider = { false },
        )
        val syncFailBridge = ShizukuServiceBridge(
            refreshStatusProvider = { snapshot.get().status },
            serviceProvider = { null },
            onError = { code, msg, status -> recordedErrors += Triple(code, msg, status) },
            autoBindServiceProvider = { actionName, timeoutMs -> syncFailCoordinator.ensureBound(actionName, timeoutMs) },
            bindTimeoutMs = 2_000L,
        )
        val syncFailRes = syncFailBridge.injectTap(2, 10f, 20f)
        assertTrue(syncFailRes is ShizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, (syncFailRes as ShizukuOperationResult.Failure).code)
        assertEquals(1, recordedErrors.size)

        // 2. 异步等待超时返回 ERR_SHIZUKU_INACTIVE
        snapshot.set(
            ShizukuRuntimeSnapshot(
                status = ShizukuStatus.READY,
                userServiceBindState = UserServiceBindState.UNBOUND,
            ),
        )
        val timeoutCoordinator = UserServiceBindCoordinator(
            serviceProvider = { null },
            snapshotProvider = { snapshot.get() },
            triggerBind = {
                snapshot.set(snapshot.get().copy(userServiceBindState = UserServiceBindState.BINDING))
                ShizukuOperationResult.Success(Unit)
            },
            onBindTimeout = { actionName, _, status ->
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = "自动绑定 Shizuku UserService 超时，拒绝执行 $actionName（绝不静默回退主屏）",
                    status = status,
                )
            },
            isMainThreadProvider = { false },
        )
        val timeoutBridge = ShizukuServiceBridge(
            refreshStatusProvider = { snapshot.get().status },
            serviceProvider = { null },
            onError = { code, msg, status -> recordedErrors += Triple(code, msg, status) },
            autoBindServiceProvider = { actionName, timeoutMs -> timeoutCoordinator.ensureBound(actionName, timeoutMs) },
            bindTimeoutMs = 80L,
        )
        val timeoutRes = timeoutBridge.captureFrame(2, 720, 80)
        assertTrue(timeoutRes is ShizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, (timeoutRes as ShizukuOperationResult.Failure).code)
        assertTrue(timeoutRes.message.contains("超时"))
        assertEquals(2, recordedErrors.size)

        // 3. 异步绑定过程中变为 FAILED 提前结束等待
        snapshot.set(
            ShizukuRuntimeSnapshot(
                status = ShizukuStatus.READY,
                userServiceBindState = UserServiceBindState.UNBOUND,
            ),
        )
        lateinit var asyncFailCoordinator: UserServiceBindCoordinator
        asyncFailCoordinator = UserServiceBindCoordinator(
            serviceProvider = { null },
            snapshotProvider = { snapshot.get() },
            triggerBind = {
                snapshot.set(snapshot.get().copy(userServiceBindState = UserServiceBindState.BINDING))
                thread(start = true) {
                    Thread.sleep(40L)
                    snapshot.set(
                        snapshot.get().copy(
                            userServiceBindState = UserServiceBindState.FAILED,
                            lastErrorCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                            lastErrorMessage = "UserService 连接返回空 Binder，绝不回退主屏",
                        ),
                    )
                    asyncFailCoordinator.signalStateChanged()
                }
                ShizukuOperationResult.Success(Unit)
            },
            onBindTimeout = { _, _, _ -> error("should fail early instead of timing out") },
            isMainThreadProvider = { false },
        )
        val asyncFailRes = asyncFailCoordinator.ensureBound("injectKey", 5_000L)
        assertTrue(asyncFailRes is ShizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, (asyncFailRes as ShizukuOperationResult.Failure).code)
    }

    @Test
    fun `withoutAutoBind helpers degrade immediately without triggering bind when unbound`() {
        val autoBindCalls = AtomicInteger(0)
        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { ShizukuStatus.READY },
            serviceProvider = { null },
            onError = { _, _, _ -> },
            autoBindServiceProvider = { _, _ ->
                autoBindCalls.incrementAndGet()
                error("must not auto-bind")
            },
        )

        val idsRes = bridge.getActiveDisplayIdsWithoutAutoBind()
        assertTrue(idsRes is ShizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, (idsRes as ShizukuOperationResult.Failure).code)
        assertTrue(idsRes.message.contains("不假装已销毁"))

        val destroyRes = bridge.destroyVirtualDisplayWithReportWithoutAutoBind(2, migrateTasks = null)
        assertTrue(destroyRes is ShizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, (destroyRes as ShizukuOperationResult.Failure).code)
        assertTrue(destroyRes.message.contains("不自动重绑"))

        assertEquals(0, autoBindCalls.get())
    }

    @Test
    fun `ShizukuServiceBridge enforces client-side IPC timeout and returns ERR_RELAY_TIMEOUT on hung queryAppOps`() {
        val unblock = java.util.concurrent.CountDownLatch(1)
        val hangingStub = object : IMuseShizukuService.Default() {
            override fun queryAppOps(packageName: String?, hours: Int): String {
                try {
                    unblock.await(10, java.util.concurrent.TimeUnit.SECONDS)
                } catch (_: InterruptedException) {
                    // interrupted on IPC timeout
                }
                return "{}"
            }
        }

        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { ShizukuStatus.READY },
            serviceProvider = { hangingStub },
            onError = { _, _, _ -> },
            appOpsIpcTimeoutMs = 120L,
        )

        try {
            val t0 = System.nanoTime()
            val res = bridge.queryAppOps("com.tencent.mobileqq", 24)
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
            assertTrue(res is ShizukuOperationResult.Failure)
            assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, (res as ShizukuOperationResult.Failure).code)
            assertTrue("Expected IPC timeout < 2000ms, actual=${elapsedMs}ms", elapsedMs < 2_000L)
        } finally {
            unblock.countDown()
        }
    }
}
