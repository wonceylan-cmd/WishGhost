package io.github.wonceylan.wishghost.ui

import io.github.wonceylan.wishghost.guard.DangerousPermissionCategory
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.InMemoryDangerousPermissionSwitchStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DangerousPermissionSwitchUiSpecTest {

    @After
    fun tearDown() {
        DangerousPermissionSwitches.resetAll()
    }

    @Test
    fun specCoversAllFiveCategoriesWithPlainLanguageCopy() {
        val items = DangerousPermissionSwitchUiSpec.items
        assertEquals(DangerousPermissionCategory.entries.size, items.size)
        assertEquals(
            DangerousPermissionCategory.entries.toSet(),
            items.map { it.category }.toSet(),
        )
        assertEquals("危险权限", DangerousPermissionSwitchUiSpec.SECTION_TITLE)
        assertEquals(
            "默认全关；打开后智能体可操作该类危险页面，关掉即恢复拦截。",
            DangerousPermissionSwitchUiSpec.SECTION_SUMMARY,
        )

        items.forEach { item ->
            assertTrue("标题不能为空: ${item.category}", item.title.isNotBlank())
            assertTrue("说明不能为空: ${item.category}", item.description.isNotBlank())
            assertTrue("说明应直白写清开启后能力: ${item.category}", item.description.startsWith("开了，"))
        }

        val dev = DangerousPermissionSwitchUiSpec.specFor(DangerousPermissionCategory.DEVELOPER)
        assertTrue(dev.description.contains("开发者选项"))
        assertTrue(dev.description.contains("USB/无线调试"))
        assertTrue(dev.description.contains("SIM 卡管理"))

        val priv = DangerousPermissionSwitchUiSpec.specFor(DangerousPermissionCategory.PRIVILEGE)
        assertTrue(priv.description.contains("无障碍"))
        assertTrue(priv.description.contains("通知监听"))
        assertTrue(priv.description.contains("悬浮窗"))
        assertTrue(priv.description.contains("安装未知应用"))
        assertTrue(priv.description.contains("所有文件访问"))
        assertTrue(priv.description.contains("VPN"))
        assertTrue(priv.description.contains("设备管理"))

        val acct = DangerousPermissionSwitchUiSpec.specFor(DangerousPermissionCategory.ACCOUNT_SECURITY)
        assertTrue(acct.description.contains("密码"))
        assertTrue(acct.description.contains("指纹/人脸"))
        assertTrue(acct.description.contains("账号中心"))

        val reset = DangerousPermissionSwitchUiSpec.specFor(DangerousPermissionCategory.FACTORY_RESET)
        assertTrue(reset.description.contains("恢复出厂"))
        assertTrue(reset.description.contains("清除数据"))
        assertTrue(reset.description.contains("重置"))

        val pay = DangerousPermissionSwitchUiSpec.specFor(DangerousPermissionCategory.PAYMENT_CREDENTIALS)
        assertTrue(pay.description.contains("银行"))
        assertTrue(pay.description.contains("钱包"))
        assertTrue(pay.description.contains("支付"))
        assertTrue(pay.description.contains("付款/密码/验证码"))
    }

    @Test
    fun coreStoreToggleUpdatesCacheAndEmitsSingleAuditEvent() {
        val audits = mutableListOf<Triple<String, String, String>>()
        val store = InMemoryDangerousPermissionSwitchStore(
            auditLogger = { action, resultCode, _, summary ->
                audits.add(Triple(action, resultCode, summary))
            },
            bindToGlobalCache = true,
        )

        DangerousPermissionCategory.entries.forEach { cat ->
            assertFalse(store.isEnabled(cat))
            assertFalse(DangerousPermissionSwitches.isEnabled(cat))
        }

        assertTrue(
            store.setEnabled(
                DangerousPermissionCategory.DEVELOPER,
                true,
                source = DangerousPermissionSwitchUiSpec.AUDIT_SOURCE_LOCAL_UI,
            ),
        )
        assertTrue(store.isEnabled(DangerousPermissionCategory.DEVELOPER))
        assertTrue(DangerousPermissionSwitches.isEnabled(DangerousPermissionCategory.DEVELOPER))
        assertEquals(1, audits.size)
        assertEquals(DangerousPermissionSwitches.AUDIT_ACTION_TOGGLE, audits[0].first)
        assertEquals(ErrorCodes.OK, audits[0].second)
        assertTrue(audits[0].third.contains("category=developer"))
        assertTrue(audits[0].third.contains("OFF->ON"))
        assertTrue(audits[0].third.contains("source=local_ui"))

        // 重复设置同一状态不应重复记审计
        assertFalse(
            store.setEnabled(
                DangerousPermissionCategory.DEVELOPER,
                true,
                source = DangerousPermissionSwitchUiSpec.AUDIT_SOURCE_LOCAL_UI,
            ),
        )
        assertEquals(1, audits.size)

        // 关闭立即恢复拦截并仅追加一条审计
        assertTrue(
            store.setEnabled(
                DangerousPermissionCategory.DEVELOPER,
                false,
                source = DangerousPermissionSwitchUiSpec.AUDIT_SOURCE_LOCAL_UI,
            ),
        )
        assertFalse(store.isEnabled(DangerousPermissionCategory.DEVELOPER))
        assertFalse(DangerousPermissionSwitches.isEnabled(DangerousPermissionCategory.DEVELOPER))
        assertEquals(2, audits.size)
        assertTrue(audits[1].third.contains("ON->OFF"))
    }
}
