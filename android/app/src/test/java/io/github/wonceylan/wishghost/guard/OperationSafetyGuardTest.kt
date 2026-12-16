package io.github.wonceylan.wishghost.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OperationSafetyGuardTest {

    @Test
    fun `rejects operations on blacklisted foreground or target packages`() {
        val blacklistedApps = listOf(
            SecurityBlacklist.SELF_PACKAGE,
            "com.eg.android.AlipayGphone",
            "com.icbc",
            "com.icbc.mobile",
            "com.x8bit.bitwarden",
            "com.coloros.safecenter",
        )

        blacklistedApps.forEach { pkg ->
            val fgResult = OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = pkg,
                foregroundClassName = "MainActivity",
                textQuery = "下一步",
            )
            assertTrue("Expected Blocked foreground for $pkg", fgResult is WindowGuardResult.Blocked)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (fgResult as WindowGuardResult.Blocked).code)

            val targetPkgResult = OperationSafetyGuard.evaluateTargetPackage(pkg)
            assertTrue("Expected Blocked target package for $pkg", targetPkgResult is WindowGuardResult.Blocked)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (targetPkgResult as WindowGuardResult.Blocked).code)

            val nodePkgResult = OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.notes",
                foregroundClassName = "MainActivity",
                nodePackageName = pkg,
                nodeText = "打开",
            )
            assertTrue("Expected Blocked node package for $pkg", nodePkgResult is WindowGuardResult.Blocked)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (nodePkgResult as WindowGuardResult.Blocked).code)
        }
    }

    @Test
    fun `rejects operations targeting sensitive keyword queries or sensitive nodes`() {
        val sensitiveQueries = listOf(
            "立即付款",
            "确认转账",
            "打开钱包",
            "输入支付密码",
            "获取验证码",
            "Verify Password",
        )

        sensitiveQueries.forEach { query ->
            val result = OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "OrderActivity",
                textQuery = query,
            )
            assertTrue("Expected Blocked query for $query", result is WindowGuardResult.Blocked)
            assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (result as WindowGuardResult.Blocked).code)
        }

        val sensitiveNodeByText = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = "com.example.shop",
            foregroundClassName = "OrderActivity",
            nodePackageName = "com.example.shop",
            nodeText = "去支付",
        )
        assertTrue(sensitiveNodeByText is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (sensitiveNodeByText as WindowGuardResult.Blocked).code)

        val sensitiveNodeByPasswordFlag = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = "com.example.shop",
            foregroundClassName = "LoginActivity",
            nodePackageName = "com.example.shop",
            nodeText = "输入",
            nodeIsPassword = true,
        )
        assertTrue(sensitiveNodeByPasswordFlag is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (sensitiveNodeByPasswordFlag as WindowGuardResult.Blocked).code)

        val sensitiveNodeByViewId = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = "com.example.shop",
            foregroundClassName = "LoginActivity",
            nodePackageName = "com.example.shop",
            nodeViewIdResourceName = "com.example.shop:id/et_sms_code",
            nodeText = "获取",
        )
        assertTrue(sensitiveNodeByViewId is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (sensitiveNodeByViewId as WindowGuardResult.Blocked).code)
    }

    @Test
    fun `allows normal operations on non-blacklisted apps and non-sensitive nodes`() {
        val decision = ActionPolicy.evaluate(action = "ui.tap", remoteRequiresApproval = false, isPaused = false)
        assertTrue(decision is PolicyDecision.AllowOperation)

        val launchTargetResult = OperationSafetyGuard.evaluateTargetPackage("com.example.notes")
        assertEquals(WindowGuardResult.Allowed, launchTargetResult)

        val tapGuardResult = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = "com.example.notes",
            foregroundClassName = "com.example.notes.NoteEditorActivity",
            textQuery = "保存笔记",
            nodePackageName = "com.example.notes",
            nodeText = "保存笔记",
            nodeContentDescription = "保存当前编辑内容",
            nodeHintText = null,
            nodeViewIdResourceName = "com.example.notes:id/btn_save",
            nodeClassName = "android.widget.Button",
            nodeIsPassword = false,
        )
        assertEquals(WindowGuardResult.Allowed, tapGuardResult)
    }
}
