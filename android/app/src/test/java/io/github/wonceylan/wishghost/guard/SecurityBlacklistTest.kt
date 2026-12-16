package io.github.wonceylan.wishghost.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityBlacklistTest {

    @Test
    fun `blocks banking payment wallet password manager system settings and self package`() {
        val blockedSamples = listOf(
            "io.github.wonceylan.wishghost",
            "com.icbc",
            "cmb.pb",
            "com.eg.android.AlipayGphone",
            "com.finshell.wallet",
            "com.x8bit.bitwarden",
            "com.onepassword.android",
            "com.coloros.safecenter",
            "com.android.credentialmanager",
        )

        blockedSamples.forEach { pkg ->
            assertTrue("Expected blacklisted: $pkg", SecurityBlacklist.isPackageBlacklisted(pkg))
            val result = SecurityBlacklist.evaluateWindow(pkg, "MainActivity")
            assertTrue(result is WindowGuardResult.Blocked)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (result as WindowGuardResult.Blocked).code)
        }
    }

    @Test
    fun `fuses WeChat sensitive payment activities but allows normal WeChat screens`() {
        val sensitiveClasses = listOf(
            "com.tencent.mm.plugin.wallet.balance.ui.WalletBalanceManagerUI",
            "com.tencent.mm.plugin.remittance.ui.RemittanceUI",
            "com.tencent.mm.plugin.luckymoney.ui.LuckyMoneyReceiveUI",
            "com.tencent.mm.framework.app.UIPageFragmentActivity.PayUI",
        )

        sensitiveClasses.forEach { cls ->
            val result = SecurityBlacklist.evaluateWindow(SecurityBlacklist.WECHAT_PACKAGE, cls)
            assertTrue("Expected fused: $cls", result is WindowGuardResult.Blocked)
            assertEquals(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, (result as WindowGuardResult.Blocked).code)
        }

        val normalWeChat = SecurityBlacklist.evaluateWindow(
            SecurityBlacklist.WECHAT_PACKAGE,
            "com.tencent.mm.ui.LauncherUI",
        )
        assertEquals(WindowGuardResult.Allowed, normalWeChat)
    }

    @Test
    fun `allows normal third-party apps and non-sensitive activities`() {
        assertFalse(SecurityBlacklist.isPackageBlacklisted("com.example.notes"))
        assertEquals(
            WindowGuardResult.Allowed,
            SecurityBlacklist.evaluateWindow("com.example.notes", "com.example.notes.NoteListActivity"),
        )
    }
}
