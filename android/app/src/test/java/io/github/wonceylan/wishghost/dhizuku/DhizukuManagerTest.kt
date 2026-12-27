package io.github.wonceylan.wishghost.dhizuku

import android.os.RemoteException
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.UserServiceBindState
import io.github.wonceylan.wishghost.update.SilentInstallResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files

class DhizukuManagerTest {

    @Test
    fun `resolveStatus maps all four dhizuku states accurately`() {
        assertEquals(
            DhizukuStatus.NOT_INSTALLED,
            DhizukuStatusResolver.resolveStatus(
                managerInstalled = false,
                deviceOwnerActive = false,
                binderAlive = false,
                permissionGranted = false,
            ),
        )
        assertEquals(
            DhizukuStatus.NOT_ACTIVE,
            DhizukuStatusResolver.resolveStatus(
                managerInstalled = true,
                deviceOwnerActive = false,
                binderAlive = false,
                permissionGranted = false,
            ),
        )
        assertEquals(
            DhizukuStatus.NOT_ACTIVE,
            DhizukuStatusResolver.resolveStatus(
                managerInstalled = true,
                deviceOwnerActive = true,
                binderAlive = false,
                permissionGranted = false,
            ),
        )
        assertEquals(
            DhizukuStatus.UNAUTHORIZED,
            DhizukuStatusResolver.resolveStatus(
                managerInstalled = true,
                deviceOwnerActive = true,
                binderAlive = true,
                permissionGranted = false,
            ),
        )
        assertEquals(
            DhizukuStatus.AUTHORIZED,
            DhizukuStatusResolver.resolveStatus(
                managerInstalled = true,
                deviceOwnerActive = true,
                binderAlive = true,
                permissionGranted = true,
            ),
        )

        assertEquals("未安装", DhizukuStatus.NOT_INSTALLED.displayNameZh)
        assertEquals("未激活", DhizukuStatus.NOT_ACTIVE.displayNameZh)
        assertEquals("未授权", DhizukuStatus.UNAUTHORIZED.displayNameZh)
        assertEquals("已授权", DhizukuStatus.AUTHORIZED.displayNameZh)
    }

    @Test
    fun `operations degrade cleanly without throwing when dhizuku is unavailable`() {
        val tempDir = Files.createTempDirectory("dhizuku-degrade-test").toFile()
        try {
            val fakeApk = File(tempDir, "test.apk").apply { writeBytes("apk".toByteArray()) }

            listOf(
                DhizukuStatus.NOT_INSTALLED,
                DhizukuStatus.NOT_ACTIVE,
                DhizukuStatus.UNAUTHORIZED,
            ).forEach { inactiveStatus ->
                val bridge = DhizukuServiceBridge(
                    refreshStatusProvider = { inactiveStatus },
                    serviceProvider = { null },
                    ensureBoundProvider = { _, _ ->
                        DhizukuOperationResult.Failure(
                            code = ErrorCodes.ERR_DHIZUKU_INACTIVE,
                            message = "unavailable",
                            status = inactiveStatus,
                        )
                    },
                    onError = { _, _, _ -> },
                    onRemoteDisconnected = {},
                )

                val pre = DhizukuStatusResolver.checkExecutionPrecondition(inactiveStatus, "app.freeze")
                assertNotNull(pre)
                assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, pre!!.code)

                val suspendRes = bridge.setPackageSuspended("com.example.demo", true)
                assertTrue(suspendRes is DhizukuOperationResult.Failure)
                assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, (suspendRes as DhizukuOperationResult.Failure).code)

                val hideRes = bridge.setPackageHidden("com.example.demo", true)
                assertTrue(hideRes is DhizukuOperationResult.Failure)
                assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, (hideRes as DhizukuOperationResult.Failure).code)

                val uninstallRes = bridge.setUninstallBlocked("io.github.wonceylan.wishghost", true)
                assertTrue(uninstallRes is DhizukuOperationResult.Failure)
                assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, (uninstallRes as DhizukuOperationResult.Failure).code)

                val silentRes = bridge.trySilentInstall(fakeApk, "io.github.wonceylan.wishghost", "0.4.32")
                assertTrue(silentRes is SilentInstallResult.UnavailableOrFailed)
                val fail = silentRes as SilentInstallResult.UnavailableOrFailed
                assertFalse("Should not mark attempted when status=$inactiveStatus", fail.attempted)
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `DhizukuServiceBridge executes policy methods and handles RemoteException cleanly`() {
        var status = DhizukuStatus.AUTHORIZED
        var throwOnCall: Throwable? = null
        var disconnectedCount = 0
        var selfUninstallState: Boolean? = null
        var suspendedState = false
        var hiddenState = false
        var uninstallBlockedState = false

        val fakeService = object : IMuseDhizukuService {
            override fun asBinder(): android.os.IBinder? = null
            override fun ping(): String = "pong:dhizuku"
            override fun onDhizukuServiceCreate() {}
            override fun onDhizukuServiceDestroy() {}
            override fun setUninstallBlocked(packageName: String?, blocked: Boolean): Boolean {
                throwOnCall?.let { throw it }
                uninstallBlockedState = blocked
                return true
            }
            override fun isUninstallBlocked(packageName: String?): Boolean = uninstallBlockedState
            override fun setPackagesSuspended(packageNames: Array<out String>?, suspended: Boolean): String {
                throwOnCall?.let { throw it }
                suspendedState = suspended
                return """{"ok":true,"failedPackages":[]}"""
            }
            override fun isPackageSuspended(packageName: String?): Boolean = suspendedState
            override fun setApplicationHidden(packageName: String?, hidden: Boolean): Boolean {
                throwOnCall?.let { throw it }
                hiddenState = hidden
                return true
            }
            override fun isApplicationHidden(packageName: String?): Boolean = hiddenState
            override fun silentInstallApk(
                apkPfd: android.os.ParcelFileDescriptor?,
                apkSizeBytes: Long,
                expectedPackageName: String?,
                requestedVersionName: String?,
            ): String = """{"ok":true,"status":"silent_installed","sessionId":77}"""
            override fun silentUninstallPackage(packageName: String?): String =
                """{"ok":true,"status":"silent_uninstalled"}"""
            override fun lockNow(): String =
                """{"ok":true,"status":"locked"}"""
            override fun wipeData(flags: Int): String =
                """{"ok":true,"status":"wipe_triggered"}"""
        }

        val bridge = DhizukuServiceBridge(
            refreshStatusProvider = { status },
            serviceProvider = { fakeService },
            ensureBoundProvider = { _, _ -> DhizukuOperationResult.Success(fakeService) },
            onError = { _, _, _ -> },
            onRemoteDisconnected = { disconnectedCount++ },
            onSelfUninstallStateUpdated = { selfUninstallState = it },
            selfPackageNameProvider = { "io.github.wonceylan.wishghost" },
        )

        assertTrue(bridge.setPackageSuspended("com.example.demo", true) is DhizukuOperationResult.Success)
        assertTrue(suspendedState)
        assertTrue(bridge.setPackageHidden("com.example.demo", true) is DhizukuOperationResult.Success)
        assertTrue(hiddenState)

        val protectOn = bridge.setUninstallBlocked("io.github.wonceylan.wishghost", true)
        assertTrue(protectOn is DhizukuOperationResult.Success)
        assertEquals(true, (protectOn as DhizukuOperationResult.Success).value)
        assertEquals(true, selfUninstallState)

        val protectOff = bridge.setUninstallBlocked("io.github.wonceylan.wishghost", false)
        assertTrue(protectOff is DhizukuOperationResult.Success)
        assertEquals(false, (protectOff as DhizukuOperationResult.Success).value)
        assertEquals(false, selfUninstallState)

        status = DhizukuStatus.NOT_ACTIVE
        throwOnCall = RemoteException("binder dead")
        // Verify mapThrowable marks connection lost on RemoteException
        val (mappedFailure, lost) = DhizukuStatusResolver.mapThrowable(
            err = RemoteException("binder dead"),
            actionName = "app.freeze",
            statusBeforeCall = DhizukuStatus.AUTHORIZED,
            statusAfterCall = DhizukuStatus.NOT_ACTIVE,
        )
        assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, mappedFailure.code)
        assertTrue(lost)

        // When status is back to AUTHORIZED but RemoteException triggers disconnect callback:
        status = DhizukuStatus.AUTHORIZED
        val remoteErr = bridge.setPackageSuspended("com.example.demo", false)
        assertTrue(remoteErr is DhizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, (remoteErr as DhizukuOperationResult.Failure).code)
        assertEquals(1, disconnectedCount)
    }

    @Test
    fun `MuseDhizukuServiceCore handles suspend, hide, uninstall block, and silent install JSON`() {
        val backend = object : DhizukuPrivilegedBackend {
            var blocked = false
            var hidden = false
            override fun setUninstallBlocked(packageName: String, blocked: Boolean): Boolean {
                this.blocked = blocked
                return true
            }
            override fun isUninstallBlocked(packageName: String): Boolean = blocked
            override fun setPackagesSuspended(packageNames: Array<String>, suspended: Boolean): List<String> =
                if (packageNames.contains("com.fail.pkg")) listOf("com.fail.pkg") else emptyList()
            override fun isPackageSuspended(packageName: String): Boolean = false
            override fun setApplicationHidden(packageName: String, hidden: Boolean): Boolean {
                this.hidden = hidden
                return true
            }
            override fun isApplicationHidden(packageName: String): Boolean = hidden
            override fun silentInstallApk(
                apkStream: java.io.InputStream,
                apkSizeBytes: Long,
                expectedPackageName: String,
                requestedVersionName: String,
            ): DhizukuSilentInstallPayload = DhizukuSilentInstallPayload(
                ok = true,
                status = "silent_installed",
                sessionId = 88,
            )
        }

        val core = MuseDhizukuServiceCore(backend)
        assertTrue(core.setUninstallBlocked("io.github.wonceylan.wishghost", true))
        assertTrue(core.isUninstallBlocked("io.github.wonceylan.wishghost"))
        assertTrue(core.setApplicationHidden("com.example.demo", true))
        assertTrue(core.isApplicationHidden("com.example.demo"))

        val okSuspend = core.setPackagesSuspendedJson(arrayOf("com.example.demo"), true)
        assertTrue(okSuspend.contains("\"ok\":true"))

        val partialFailSuspend = core.setPackagesSuspendedJson(arrayOf("com.fail.pkg"), true)
        assertTrue(partialFailSuspend.contains("\"ok\":false"))
        assertTrue(partialFailSuspend.contains("com.fail.pkg"))

        val silentOk = core.silentInstallApkJson(
            apkStream = ByteArrayInputStream("apk".toByteArray()),
            apkSizeBytes = 3L,
            expectedPackageName = "io.github.wonceylan.wishghost",
            requestedVersionName = "0.4.32",
        )
        assertTrue(silentOk.contains("\"ok\":true"))
        assertTrue(silentOk.contains("\"sessionId\":88"))

        val silentBad = core.silentInstallApkJson(null, 0L, "", "")
        assertTrue(silentBad.contains("\"ok\":false"))
        assertTrue(silentBad.contains("invalid_params"))
    }

    @Test
    fun `DhizukuUserServiceBindCoordinator returns error when unbound and main thread`() {
        val coordinator = DhizukuUserServiceBindCoordinator(
            serviceProvider = { null },
            snapshotProvider = {
                DhizukuRuntimeSnapshot(
                    status = DhizukuStatus.AUTHORIZED,
                    userServiceBindState = UserServiceBindState.BINDING,
                )
            },
            triggerBind = { DhizukuOperationResult.Success(Unit) },
            onBindTimeout = { _, _, st ->
                DhizukuOperationResult.Failure(ErrorCodes.ERR_DHIZUKU_INACTIVE, "timeout", st)
            },
            isMainThreadProvider = { true },
        )
        val res = coordinator.ensureBound("app.freeze", 1000L)
        assertTrue(res is DhizukuOperationResult.Failure)
        assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, (res as DhizukuOperationResult.Failure).code)
        assertNull(DhizukuStatusResolver.checkExecutionPrecondition(DhizukuStatus.AUTHORIZED, "app.freeze"))
    }
}
