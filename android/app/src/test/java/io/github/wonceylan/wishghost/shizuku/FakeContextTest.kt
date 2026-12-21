package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FakeContextTest {

    @Test
    fun `resolvePackageNameForUid maps shell uid 2000 to com android shell regardless of base package`() {
        assertEquals(
            "com.android.shell",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.SHELL_UID, basePackageName = null),
        )
        assertEquals(
            "com.android.shell",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.SHELL_UID, basePackageName = SecurityBlacklist.SELF_PACKAGE),
        )
        assertEquals("com.android.shell", FakeContext.PACKAGE_NAME)
    }

    @Test
    fun `resolvePackageNameForUid maps root uid 0 to root regardless of base package`() {
        assertEquals(
            "root",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.ROOT_UID, basePackageName = null),
        )
        assertEquals(
            "root",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.ROOT_UID, basePackageName = "com.android.shell"),
        )
        assertEquals(
            "root",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.ROOT_UID, basePackageName = SecurityBlacklist.SELF_PACKAGE),
        )
    }

    @Test
    fun `resolvePackageNameForUid maps system uid 1000 and other uids safely`() {
        assertEquals(
            "android",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.SYSTEM_UID, basePackageName = null),
        )
        assertEquals(
            "android",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.SYSTEM_UID, basePackageName = "   "),
        )
        assertEquals(
            "com.android.systemui",
            FakeContext.resolvePackageNameForUid(uid = FakeContext.SYSTEM_UID, basePackageName = "com.android.systemui"),
        )
        assertEquals(
            SecurityBlacklist.SELF_PACKAGE,
            FakeContext.resolvePackageNameForUid(uid = 10234, basePackageName = SecurityBlacklist.SELF_PACKAGE),
        )
        assertEquals(
            "com.android.shell",
            FakeContext.resolvePackageNameForUid(uid = 10234, basePackageName = null),
        )
        assertEquals(
            "com.android.shell",
            FakeContext.resolvePackageNameForUid(uid = 10234, basePackageName = ""),
        )
    }

    @Test
    fun `FakeContext keeps packageName opPackageName and applicationInfo consistent for injected uids`() {
        val cases = listOf(
            Triple(FakeContext.ROOT_UID, "root", FakeContext.ROOT_UID),
            Triple(FakeContext.SHELL_UID, "com.android.shell", FakeContext.SHELL_UID),
            Triple(FakeContext.SYSTEM_UID, "android", FakeContext.SYSTEM_UID),
            Triple(10456, "com.android.shell", 10456),
        )

        for ((uid, expectedPkg, expectedUid) in cases) {
            val ctx = FakeContext(base = null, uid = uid)
            assertEquals("processUid mismatch for $uid", expectedUid, ctx.processUid)
            assertEquals("resolvedPackageName mismatch for $uid", expectedPkg, ctx.resolvedPackageName)
            assertEquals("getPackageName mismatch for $uid", expectedPkg, ctx.packageName)
            assertEquals("getOpPackageName mismatch for $uid", expectedPkg, ctx.opPackageName)
            val appInfo = FakeContext.createFallbackApplicationInfo(
                baseInfo = null,
                packageName = ctx.resolvedPackageName,
                uid = ctx.processUid,
            )
            assertEquals("applicationInfo.packageName mismatch for $uid", expectedPkg, appInfo.packageName)
            assertEquals("applicationInfo.uid mismatch for $uid", expectedUid, appInfo.uid)
        }
    }

    @Test
    fun `resolveProcessUid returns injected value and falls back to shell on stub exception`() {
        assertEquals(FakeContext.ROOT_UID, FakeContext.resolveProcessUid { 0 })
        assertEquals(FakeContext.SHELL_UID, FakeContext.resolveProcessUid { 2000 })
        assertEquals(10123, FakeContext.resolveProcessUid { 10123 })
        assertEquals(
            FakeContext.SHELL_UID,
            FakeContext.resolveProcessUid { throw RuntimeException("Method myUid not mocked") },
        )
    }

    @Test
    fun `currentPackageName matches resolvePackageNameForUid across uids`() {
        assertEquals("root", FakeContext.currentPackageName(uid = 0))
        assertEquals("com.android.shell", FakeContext.currentPackageName(uid = 2000))
        assertEquals("android", FakeContext.currentPackageName(uid = 1000))
        assertEquals(
            SecurityBlacklist.SELF_PACKAGE,
            FakeContext.currentPackageName(uid = 10200, basePackageName = SecurityBlacklist.SELF_PACKAGE),
        )
    }

    @Test
    fun `wakeUpVirtualDisplayWithServices forwards explicit root callingPackageName`() {
        val captured = mutableListOf<Any>()
        val fakeIpm = object {
            @Suppress("unused")
            fun wakeUpWithDisplayId(time: Long, reason: Int, details: String, opPackageName: String, displayId: Int) {
                captured.addAll(listOf(time, reason, details, opPackageName, displayId))
            }
        }
        val outcome = HiddenApiSupport.wakeUpVirtualDisplayWithServices(
            ipm = fakeIpm,
            pm = null,
            displayId = 5,
            uptimeMs = 1234L,
            callingPackageName = FakeContext.currentPackageName(uid = FakeContext.ROOT_UID),
        )
        assertTrue(outcome.woken)
        assertFalse(outcome.degraded)
        assertEquals("root", captured[3])
    }
}
