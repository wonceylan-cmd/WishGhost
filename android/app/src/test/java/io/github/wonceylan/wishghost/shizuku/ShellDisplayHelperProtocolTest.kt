package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.ErrorCodes
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ShellDisplayHelperProtocolTest {

    @Test
    fun `shouldUseShellDowngradeHelper only activates for root uid 0`() {
        assertTrue(ShellDisplayHelperProtocol.shouldUseShellDowngradeHelper(0))
        assertFalse(ShellDisplayHelperProtocol.shouldUseShellDowngradeHelper(2000))
        assertFalse(ShellDisplayHelperProtocol.shouldUseShellDowngradeHelper(1000))
        assertFalse(ShellDisplayHelperProtocol.shouldUseShellDowngradeHelper(10234))
        assertFalse(ShellDisplayHelperProtocol.shouldUseShellDowngradeHelper(-1))
    }

    @Test
    fun `evaluateHelperPrivilege accepts clean shell uid 2000 gid 2000 with zeroed caps`() {
        val status = """
            Name:   app_process64
            Uid:    2000	2000	2000	2000
            Gid:    2000	2000	2000	2000
            CapInh: 0000000000000000
            CapPrm: 0000000000000000
            CapEff: 0000000000000000
            CapBnd: 0000000000000000
        """.trimIndent()
        val res = ShellDisplayHelperProtocol.evaluateHelperPrivilege(processUid = 2000, procStatusText = status)
        assertTrue(res.ok)
        assertEquals(2000, res.uid)
        assertEquals(2000, res.gid)
        assertEquals(0L, res.capEff)
        assertEquals(0L, res.capPrm)
        assertNull(res.failureReason)
    }

    @Test
    fun `evaluateHelperPrivilege rejects non-shell uid gid or non-zero capabilities`() {
        val cleanStatus = """
            Uid:    2000	2000	2000	2000
            Gid:    2000	2000	2000	2000
            CapPrm: 0000000000000000
            CapEff: 0000000000000000
        """.trimIndent()
        assertFalse(ShellDisplayHelperProtocol.evaluateHelperPrivilege(0, cleanStatus).ok)
        assertTrue(ShellDisplayHelperProtocol.evaluateHelperPrivilege(0, cleanStatus).failureReason!!.contains("uid_not_shell"))

        assertFalse(ShellDisplayHelperProtocol.evaluateHelperPrivilege(2000, null).ok)
        assertEquals("proc_status_unavailable", ShellDisplayHelperProtocol.evaluateHelperPrivilege(2000, null).failureReason)

        val badEuid = cleanStatus.replace("Uid:    2000\t2000", "Uid:    2000\t0")
        assertTrue(ShellDisplayHelperProtocol.evaluateHelperPrivilege(2000, badEuid).failureReason!!.contains("euid_not_shell"))

        val badEgid = cleanStatus.replace("Gid:    2000\t2000", "Gid:    2000\t0")
        assertTrue(ShellDisplayHelperProtocol.evaluateHelperPrivilege(2000, badEgid).failureReason!!.contains("egid_not_shell"))

        val nonzeroCapEff = cleanStatus.replace("CapEff: 0000000000000000", "CapEff: 0000003fffffffff")
        assertTrue(ShellDisplayHelperProtocol.evaluateHelperPrivilege(2000, nonzeroCapEff).failureReason!!.contains("cap_eff_nonzero"))

        val nonzeroCapPrm = cleanStatus.replace("CapPrm: 0000000000000000", "CapPrm: 0000000000000020")
        assertTrue(ShellDisplayHelperProtocol.evaluateHelperPrivilege(2000, nonzeroCapPrm).failureReason!!.contains("cap_prm_nonzero"))

        val missingCapEff = """
            Uid:    2000	2000	2000	2000
            Gid:    2000	2000	2000	2000
        """.trimIndent()
        assertEquals("cap_eff_missing", ShellDisplayHelperProtocol.evaluateHelperPrivilege(2000, missingCapEff).failureReason)
    }

    @Test
    fun `buildShellHelperInnerCommand escapes paths and round-trips parseHelperArgs`() {
        val args = ShellDisplayHelperProtocol.ShellLaunchArgs(
            apkPath = "/data/app/it's a test/base.apk",
            name = "muse vd 'test' 中文",
            width = 720,
            height = 1600,
            densityDpi = 320,
            flags = 1097,
            imePolicy = 0,
            downgradeMethod = "su -g 2000 2000",
        )
        val cmd = ShellDisplayHelperProtocol.buildShellHelperInnerCommand(args)
        assertEquals(
            "io.github.wonceylan.wishghost.shizuku.ShellDisplayHelperMain",
            ShellDisplayHelperProtocol.HELPER_CLASS_NAME,
        )
        assertTrue(cmd.contains("CLASSPATH='/data/app/it'\\''s a test/base.apk'"))
        assertTrue(cmd.contains("/system/bin/app_process /system/bin ${ShellDisplayHelperMain::class.java.name}"))

        val b64Regex = Regex("--name-b64='([^']+)'")
        val match = b64Regex.find(cmd)
        assertNotNull(match)
        val parsed = ShellDisplayHelperProtocol.parseHelperArgs(
            arrayOf(
                "--name-b64=${match!!.groupValues[1]}",
                "--width=720",
                "--height=1600",
                "--dpi=320",
                "--flags=1097",
                "--ime-policy=0",
                "--method=su -g 2000 2000",
            ),
        )
        assertEquals("muse vd 'test' 中文", parsed.name)
        assertEquals(720, parsed.width)
        assertEquals(1600, parsed.height)
        assertEquals(320, parsed.densityDpi)
        assertEquals(1097, parsed.flags)
        assertEquals(0, parsed.imePolicy)
        assertEquals("su -g 2000 2000", parsed.downgradeMethod)
    }

    @Test
    fun `buildDowngradeCommands prioritizes su -g 2000 2000 then su 2000 then setpriv`() {
        val cmds = ShellDisplayHelperProtocol.buildDowngradeCommands(
            innerCommandBuilder = { method -> "RUN:$method" },
            suBinary = "/system/bin/su",
            setprivBinary = "/system/bin/setpriv",
        )
        assertEquals(3, cmds.size)
        assertEquals("su -g 2000 2000", cmds[0].first)
        assertEquals(listOf("/system/bin/su", "-g", "2000", "2000", "-c", "RUN:su -g 2000 2000"), cmds[0].second)
        assertEquals("su 2000", cmds[1].first)
        assertEquals(listOf("/system/bin/su", "2000", "-c", "RUN:su 2000"), cmds[1].second)
        assertEquals("setpriv 2000:2000", cmds[2].first)
        assertEquals(
            listOf("/system/bin/setpriv", "--reuid=2000", "--regid=2000", "--clear-groups", "--", "/system/bin/sh", "-c", "RUN:setpriv 2000:2000"),
            cmds[2].second,
        )
    }

    @Test
    fun `protocol encoding and parsing round-trips messages and ignores noise`() {
        val ready = ShellDisplayHelperProtocol.ShellHelperReadyPayload(
            displayId = 7,
            uid = 2000,
            gid = 2000,
            capEff = 0L,
            capPrm = 0L,
            packageName = "com.android.shell",
            downgradeMethod = "su -g 2000 2000",
            imeApplied = true,
            imePolicy = 0,
            imePolicyName = "LOCAL",
            imeRequestedPolicy = 0,
            imeRequestedPolicyName = "LOCAL",
        )
        val decodedReady = ShellDisplayHelperProtocol.parseProtocolLine(ShellDisplayHelperProtocol.encodeReady(ready))
        assertTrue(decodedReady is ShellDisplayHelperProtocol.ProtocolMessage.Ready)
        assertEquals(7, (decodedReady as ShellDisplayHelperProtocol.ProtocolMessage.Ready).payload.displayId)
        assertEquals(2000, decodedReady.payload.uid)
        assertTrue(decodedReady.payload.toImePolicyOutcome().applied)

        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 1, 2, 3, 0xFF.toByte(), 0xD9.toByte())
        val decodedFrame = ShellDisplayHelperProtocol.parseProtocolLine(ShellDisplayHelperProtocol.encodeFrame(jpeg))
        assertTrue(decodedFrame is ShellDisplayHelperProtocol.ProtocolMessage.Frame)
        assertArrayEquals(jpeg, (decodedFrame as ShellDisplayHelperProtocol.ProtocolMessage.Frame).bytes)

        assertTrue(ShellDisplayHelperProtocol.parseProtocolLine(ShellDisplayHelperProtocol.LINE_EMPTY) is ShellDisplayHelperProtocol.ProtocolMessage.Empty)
        assertTrue(ShellDisplayHelperProtocol.parseProtocolLine(ShellDisplayHelperProtocol.LINE_RELEASED) is ShellDisplayHelperProtocol.ProtocolMessage.Released)

        val decodedErr = ShellDisplayHelperProtocol.parseProtocolLine(ShellDisplayHelperProtocol.encodeError("line1\nline2"))
        assertTrue(decodedErr is ShellDisplayHelperProtocol.ProtocolMessage.Error)
        assertEquals("line1 line2", (decodedErr as ShellDisplayHelperProtocol.ProtocolMessage.Error).message)

        assertNull(ShellDisplayHelperProtocol.parseProtocolLine("random logcat stdout noise"))
        assertNull(ShellDisplayHelperProtocol.parseProtocolLine(null))
    }

    @Test
    fun `diagnostic formatting includes required identity fields without duplicating`() {
        val diag = ShellIdentityDiagnostics.formatDiagnosticSuffix(
            processUid = 0,
            shizukuUid = null,
            packageName = "root",
            packagesForUid0 = listOf("android.uid.root"),
            downgradeError = "su_missing\nexit=127",
        )
        assertTrue(diag.contains("processUid=0"))
        assertTrue(diag.contains("shizukuUid=unavailable"))
        assertTrue(diag.contains("packageName=root"))
        assertTrue(diag.contains("packagesForUid0=[android.uid.root]"))
        assertTrue(diag.contains("downgradeError=su_missing exit=127"))

        val enriched = ShellIdentityDiagnostics.appendAppSideDiagnosticsIfMissing(
            message = "SecurityException: packageName must match the calling uid $diag",
            appProcessUid = 10234,
            shizukuUid = 0,
            fallbackPackageName = "root",
            packagesForUid0 = listOf("android.uid.root"),
        )
        assertTrue(enriched.contains("appProcessUid=10234"))
        assertTrue(enriched.contains("shizukuUid=0"))
        // 已有 packageName= 与 packagesForUid0= 时不重复追加
        assertFalse(enriched.substringAfter("[app-diag:").contains("packageName="))
        assertFalse(enriched.substringAfter("[app-diag:").contains("packagesForUid0="))
    }

    @Test
    fun `ShizukuServiceBridge appends identity diagnostics on createVirtualDisplay failure`() {
        val fakeService = object : IMuseShizukuService {
            override fun asBinder(): android.os.IBinder? = null
            override fun destroy() {}
            override fun ping(): String = "pong"
            override fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int = -1
            override fun destroyVirtualDisplay(displayId: Int): Boolean = false
            override fun launchAppOnDisplay(packageName: String?, activityName: String?, displayId: Int): Boolean = false
            override fun injectTap(displayId: Int, x: Float, y: Float): Boolean = false
            override fun injectSwipe(displayId: Int, x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long): Boolean = false
            override fun injectKey(displayId: Int, keyCode: Int): Boolean = false
            override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? = null
            override fun queryAppOps(packageName: String?, hours: Int): String = ""
            override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long): Boolean = false
            override fun listDisplayTasks(displayId: Int): String = ""
            override fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String = ""
            override fun wakeVirtualDisplayIfNeeded(displayId: Int): String = ""
            override fun destroyVirtualDisplayWithMigration(displayId: Int): String = ""
            override fun getDisplayPowerState(displayId: Int): String = ""
            override fun queryBatteryStats(packageName: String?, topN: Int): String = ""
            override fun createVirtualDisplayWithReport(name: String?, width: Int, height: Int, densityDpi: Int): String {
                throw SecurityException("packageName must match the calling uid")
            }
            override fun launchAppOnDisplayWithOptions(packageName: String?, activityName: String?, displayId: Int, keepTaskOnDestroy: Boolean): Boolean = false
            override fun destroyVirtualDisplayWithPolicy(displayId: Int, migratePolicy: String?): String = ""
            override fun createVirtualDisplayWithOptions(name: String?, width: Int, height: Int, densityDpi: Int, ownFocus: Boolean): String = ""
            override fun launchAppOnDisplayWithFocusMode(packageName: String?, activityName: String?, displayId: Int, keepTaskOnDestroy: Boolean, focusMode: String?): String = ""
            override fun probeMainDisplayFocusAndIme(): String = ""
            override fun recoverMainDisplayImeBinding(virtualDisplayId: Int, baselineJson: String?, allowFocusBounce: Boolean): String = ""
            override fun recoverMainDisplayImeBindingWithOptions(virtualDisplayId: Int, baselineJson: String?, allowFocusBounce: Boolean, bounceOnImeInputHidden: Boolean): String = ""
            override fun createVirtualDisplayWithImePolicy(name: String?, width: Int, height: Int, densityDpi: Int, ownFocus: Boolean, imePolicyMode: String?): String = ""
            override fun getActiveDisplayIds(): IntArray = IntArray(0)
            override fun dumpDisplayTreeViaUiAutomation(displayId: Int, maxNodes: Int, timeoutMs: Int): String = ""
            override fun wakeUpDevice(reason: String?, method: String?, force: Boolean): String = ""
        }

        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { ShizukuStatus.READY },
            serviceProvider = { fakeService },
            onError = { _, _, _ -> },
            processUidProvider = { 10333 },
            shizukuUidProvider = { 0 },
            packagesForUid0Provider = { null to null },
        )

        val result = bridge.createVirtualDisplayWithReport("muse-vd", 720, 1600, 320)
        assertTrue(result is ShizukuOperationResult.Failure)
        val failure = result as ShizukuOperationResult.Failure
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, failure.code)
        assertTrue(failure.message.contains("packageName must match the calling uid"))
        assertTrue(failure.message.contains("processUid=10333"))
        assertTrue(failure.message.contains("shizukuUid=0"))
        assertTrue(failure.message.contains("packageName=root"))
        assertTrue(failure.message.contains("packagesForUid0=null"))
    }
}
