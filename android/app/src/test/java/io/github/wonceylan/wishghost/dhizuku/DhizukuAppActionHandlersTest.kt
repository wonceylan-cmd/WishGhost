package io.github.wonceylan.wishghost.dhizuku

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DhizukuAppActionHandlersTest {

    private class FakePolicyOps(
        var status: DhizukuStatus = DhizukuStatus.AUTHORIZED,
    ) : DhizukuDevicePolicyOperations {
        val calls = mutableListOf<String>()

        override fun currentStatus(): DhizukuStatus = status

        override fun setPackageSuspended(packageName: String, suspended: Boolean): DhizukuOperationResult<Unit> {
            calls += "suspend:$packageName:$suspended"
            return DhizukuOperationResult.Success(Unit)
        }

        override fun setPackageHidden(packageName: String, hidden: Boolean): DhizukuOperationResult<Unit> {
            calls += "hide:$packageName:$hidden"
            return DhizukuOperationResult.Success(Unit)
        }

        override fun setUninstallBlocked(packageName: String, blocked: Boolean): DhizukuOperationResult<Boolean> =
            DhizukuOperationResult.Success(blocked)

        override fun isUninstallBlocked(packageName: String): DhizukuOperationResult<Boolean> =
            DhizukuOperationResult.Success(false)
    }

    private class FakeInspector(
        private val metadataByPackage: Map<String, AppTargetMetadata>,
    ) : AppTargetInspector {
        override fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata? =
            metadataByPackage[packageName]
    }

    @Test
    fun `guardrails reject self, dhizuku, shizuku, critical system apps, and financial or password apps`() {
        val ops = FakePolicyOps(DhizukuStatus.AUTHORIZED)
        val blockedSamples = mapOf(
            SecurityBlacklist.SELF_PACKAGE to AppTargetMetadata(SecurityBlacklist.SELF_PACKAGE, "WishGhost"),
            DhizukuManager.DHIZUKU_MANAGER_PACKAGE to AppTargetMetadata(DhizukuManager.DHIZUKU_MANAGER_PACKAGE, "Dhizuku"),
            "moe.shizuku.privileged.api" to AppTargetMetadata("moe.shizuku.privileged.api", "Shizuku"),
            "android" to AppTargetMetadata("android", "Android 系统", isSystem = true, isPersistent = true, uid = 1000),
            "com.android.systemui" to AppTargetMetadata("com.android.systemui", "系统界面", isSystem = true, isPersistent = true),
            "com.android.settings" to AppTargetMetadata("com.android.settings", "设置", isSystem = true),
            "com.android.phone" to AppTargetMetadata("com.android.phone", "电话服务", isSystem = true, uid = 1001),
            "com.android.providers.settings" to AppTargetMetadata("com.android.providers.settings", "设置存储", isSystem = true),
            "com.eg.android.AlipayGphone" to AppTargetMetadata("com.eg.android.AlipayGphone", "支付宝"),
            "com.icbc" to AppTargetMetadata("com.icbc", "中国工商银行"),
            "com.coloros.wallet" to AppTargetMetadata("com.coloros.wallet", "钱包"),
            "com.onepassword.android" to AppTargetMetadata("com.onepassword.android", "1Password"),
            "com.google.android.apps.authenticator2" to AppTargetMetadata("com.google.android.apps.authenticator2", "Authenticator"),
            "com.custom.demo" to AppTargetMetadata("com.custom.demo", "某某手机银行"),
            "com.custom.otpapp" to AppTargetMetadata("com.custom.otpapp", "动态验证码助手"),
        )

        val handler = DhizukuAppActionHandlers(
            policyOps = ops,
            targetInspector = FakeInspector(blockedSamples),
            isPausedProvider = { false },
        )

        blockedSamples.keys.forEach { pkg ->
            listOf("app.freeze", "app.hide").forEach { action ->
                val outcome = handler.executeDhizukuAppAction(
                    action = action,
                    params = buildJsonObject { put("package_name", pkg) },
                )
                assertFalse("Expected $action to reject $pkg", outcome.ok)
                assertEquals("Wrong error code for $action on $pkg", ErrorCodes.ERR_BLACKLISTED_PACKAGE, outcome.code)
                assertTrue(outcome.auditSummary.contains("安全护栏拒绝"))
            }
        }
        assertTrue("Policy ops must never be invoked for blocked apps", ops.calls.isEmpty())
    }

    @Test
    fun `returns ERR_DHIZUKU_INACTIVE when dhizuku is not installed, not active, or unauthorized`() {
        val inspector = FakeInspector(
            mapOf("com.example.normal" to AppTargetMetadata("com.example.normal", "普通应用")),
        )

        listOf(
            DhizukuStatus.NOT_INSTALLED,
            DhizukuStatus.NOT_ACTIVE,
            DhizukuStatus.UNAUTHORIZED,
        ).forEach { inactive ->
            val ops = FakePolicyOps(inactive)
            val handler = DhizukuAppActionHandlers(
                policyOps = ops,
                targetInspector = inspector,
                isPausedProvider = { false },
            )
            listOf("app.freeze", "app.unfreeze", "app.hide", "app.unhide").forEach { action ->
                val outcome = handler.executeDhizukuAppAction(
                    action = action,
                    params = buildJsonObject { put("package_name", "com.example.normal") },
                )
                assertFalse(outcome.ok)
                assertEquals(ErrorCodes.ERR_DHIZUKU_INACTIVE, outcome.code)
                assertEquals(inactive.wireValue, (outcome.data["dhizuku_status"] as? JsonPrimitive)?.content)
                assertTrue(ops.calls.isEmpty())
            }
        }
    }

    @Test
    fun `executes freeze, unfreeze, hide, unhide on normal apps when dhizuku is authorized`() {
        val ops = FakePolicyOps(DhizukuStatus.AUTHORIZED)
        val inspector = FakeInspector(
            mapOf("com.example.normal" to AppTargetMetadata("com.example.normal", "普通工具")),
        )
        val handler = DhizukuAppActionHandlers(
            policyOps = ops,
            targetInspector = inspector,
            isPausedProvider = { false },
        )

        val freezeRes = handler.executeDhizukuAppAction("app.freeze", buildJsonObject { put("package_name", "com.example.normal") })
        assertTrue(freezeRes.ok)
        assertEquals(ErrorCodes.OK, freezeRes.code)
        assertEquals(true, (freezeRes.data["suspended"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("dhizuku", (freezeRes.data["channel"] as? JsonPrimitive)?.content)
        assertTrue(freezeRes.auditSummary.contains("app.freeze 成功"))

        val unfreezeRes = handler.executeDhizukuAppAction("app.unfreeze", buildJsonObject { put("package_name", "com.example.normal") })
        assertTrue(unfreezeRes.ok)
        assertEquals(false, (unfreezeRes.data["suspended"] as? JsonPrimitive)?.booleanOrNull)

        val hideRes = handler.executeDhizukuAppAction("app.hide", buildJsonObject { put("package_name", "com.example.normal") })
        assertTrue(hideRes.ok)
        assertEquals(true, (hideRes.data["hidden"] as? JsonPrimitive)?.booleanOrNull)

        val unhideRes = handler.executeDhizukuAppAction("app.unhide", buildJsonObject { put("package_name", "com.example.normal") })
        assertTrue(unhideRes.ok)
        assertEquals(false, (unhideRes.data["hidden"] as? JsonPrimitive)?.booleanOrNull)

        assertEquals(
            listOf(
                "suspend:com.example.normal:true",
                "suspend:com.example.normal:false",
                "hide:com.example.normal:true",
                "hide:com.example.normal:false",
            ),
            ops.calls,
        )
    }

    @Test
    fun `rejects paused state and invalid package_name params`() {
        val ops = FakePolicyOps(DhizukuStatus.AUTHORIZED)
        var paused = true
        val handler = DhizukuAppActionHandlers(
            policyOps = ops,
            targetInspector = FakeInspector(emptyMap()),
            isPausedProvider = { paused },
        )

        val pausedOutcome = handler.executeDhizukuAppAction(
            "app.freeze",
            buildJsonObject { put("package_name", "com.example.normal") },
        )
        assertFalse(pausedOutcome.ok)
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, pausedOutcome.code)

        paused = false
        listOf("", "   ", "singleword", "bad pkg").forEach { badPkg ->
            val badOutcome = handler.executeDhizukuAppAction(
                "app.freeze",
                buildJsonObject { put("package_name", badPkg) },
            )
            assertFalse(badOutcome.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badOutcome.code)
        }
    }
}
