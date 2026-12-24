package io.github.wonceylan.wishghost.ui

import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.service.InMemoryNotificationWhitelistStore
import io.github.wonceylan.wishghost.service.NotificationFilterPolicy
import io.github.wonceylan.wishghost.service.WhitelistMutationResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationAppPickerPolicyTest {

    private fun sampleApps(whitelist: Set<String> = NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES): List<AppPickerEntry> =
        listOf(
            NotificationAppPickerPolicy.classifyApp("com.tencent.mm", "微信", isSystem = false, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp("org.telegram.messenger", "Telegram", isSystem = false, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp("com.notion.id", "Notion", isSystem = false, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp(
                NotificationFilterPolicy.GEMINI_PACKAGE_NAME,
                "Google",
                isSystem = true,
                currentWhitelist = whitelist,
            ),
            NotificationAppPickerPolicy.classifyApp(
                NotificationFilterPolicy.DOUBAO_PACKAGE_NAME,
                "豆包",
                isSystem = false,
                currentWhitelist = whitelist,
            ),
            NotificationAppPickerPolicy.classifyApp("com.android.settings", "设置", isSystem = true, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp("com.android.deskclock", "时钟", isSystem = true, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp("com.eg.android.AlipayGphone", "支付宝", isSystem = false, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp("com.icbc", "中国工商银行", isSystem = false, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp("com.x8bit.bitwarden", "Bitwarden", isSystem = false, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp("com.google.android.apps.walletnfcrel", "Google Wallet", isSystem = false, currentWhitelist = whitelist),
            NotificationAppPickerPolicy.classifyApp(SecurityBlacklist.SELF_PACKAGE, "WishGhost", isSystem = false, currentWhitelist = whitelist),
        )

    @Test
    fun `classifyApp reuses SecurityBlacklist and prioritizes blacklist over poisoned whitelist`() {
        val poisonedWhitelist = setOf(
            NotificationFilterPolicy.GEMINI_PACKAGE_NAME,
            "com.icbc",
            "com.eg.android.AlipayGphone",
            "com.x8bit.bitwarden",
            "com.unionpay.mobile",
            SecurityBlacklist.SELF_PACKAGE,
        )

        val blacklistedCases = listOf(
            "com.icbc",
            "com.eg.android.AlipayGphone",
            "com.x8bit.bitwarden",
            "com.unionpay.mobile",
            SecurityBlacklist.SELF_PACKAGE,
        )
        for (pkg in blacklistedCases) {
            val entry = NotificationAppPickerPolicy.classifyApp(pkg, pkg, isSystem = false, currentWhitelist = poisonedWhitelist)
            assertTrue("Expected blacklisted for $pkg", entry.isBlacklisted)
            assertFalse("Expected non-selectable for $pkg", entry.isSelectable)
            assertEquals(
                SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg),
                NotificationFilterPolicy.isPermanentlyBlocked(pkg),
            )
        }

        val gemini = NotificationAppPickerPolicy.classifyApp(
            NotificationFilterPolicy.GEMINI_PACKAGE_NAME.uppercase(),
            "Google",
            isSystem = true,
            currentWhitelist = poisonedWhitelist,
        )
        assertFalse(gemini.isBlacklisted)
        assertTrue(gemini.isAlreadyWhitelisted)
        assertFalse(gemini.isSelectable)

        val normal = NotificationAppPickerPolicy.classifyApp("org.telegram.messenger", "Telegram", isSystem = false, currentWhitelist = poisonedWhitelist)
        assertFalse(normal.isBlacklisted)
        assertFalse(normal.isAlreadyWhitelisted)
        assertTrue(normal.isSelectable)
    }

    @Test
    fun `filterAndSort filters by name and package case-insensitively and handles system app toggle`() {
        val apps = sampleApps()

        // 默认不显示系统应用，但保留已在白名单中的系统应用（如 Gemini）
        val defaultList = NotificationAppPickerPolicy.filterAndSort(apps, query = "", showSystemApps = false)
        assertFalse(defaultList.any { it.packageName == "com.android.deskclock" })
        assertTrue(defaultList.any { it.packageName == NotificationFilterPolicy.GEMINI_PACKAGE_NAME })
        assertTrue(defaultList.any { it.packageName == NotificationFilterPolicy.DOUBAO_PACKAGE_NAME })

        // 分组顺序：可选 -> 已添加 -> 黑名单
        val firstAddedIdx = defaultList.indexOfFirst { it.isAlreadyWhitelisted && !it.isBlacklisted }
        val firstBlackIdx = defaultList.indexOfFirst { it.isBlacklisted }
        val lastSelectableIdx = defaultList.indexOfLast { it.isSelectable }
        assertTrue(lastSelectableIdx < firstAddedIdx)
        assertTrue(firstAddedIdx < firstBlackIdx)

        // 开启显示系统应用
        val withSystem = NotificationAppPickerPolicy.filterAndSort(apps, query = "", showSystemApps = true)
        assertTrue(withSystem.any { it.packageName == "com.android.deskclock" })
        assertTrue(withSystem.any { it.packageName == "com.android.settings" })

        // 按应用名搜索（英文大小写不敏感 + 去首尾空格）
        val byLabelEn = NotificationAppPickerPolicy.filterAndSort(apps, query = "  tElEgRaM  ", showSystemApps = false)
        assertEquals(listOf("org.telegram.messenger"), byLabelEn.map { it.packageName })

        // 按中文应用名搜索
        val byLabelZh = NotificationAppPickerPolicy.filterAndSort(apps, query = "支付", showSystemApps = false)
        assertEquals(listOf("com.eg.android.AlipayGphone"), byLabelZh.map { it.packageName })
        assertTrue(byLabelZh.single().isBlacklisted)

        // 按包名子串搜索（大小写不敏感）
        val byPkg = NotificationAppPickerPolicy.filterAndSort(apps, query = "BITWARDEN", showSystemApps = false)
        assertEquals(listOf("com.x8bit.bitwarden"), byPkg.map { it.packageName })
        assertTrue(byPkg.single().isBlacklisted)

        // 系统应用被搜索且 showSystemApps=false 时不出现；showSystemApps=true 时出现
        assertTrue(NotificationAppPickerPolicy.filterAndSort(apps, query = "deskclock", showSystemApps = false).isEmpty())
        assertEquals(
            listOf("com.android.deskclock"),
            NotificationAppPickerPolicy.filterAndSort(apps, query = "DESKCLOCK", showSystemApps = true).map { it.packageName },
        )
    }

    @Test
    fun `toggleSelection supports multi-select and refuses already whitelisted or blacklisted entries`() {
        val apps = sampleApps().associateBy { it.packageName }
        var selected: Set<String> = emptySet()

        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps["org.telegram.messenger"]!!)
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps["com.notion.id"]!!)
        assertEquals(setOf("org.telegram.messenger", "com.notion.id"), selected)

        // 不可勾选：已添加与黑名单
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps[NotificationFilterPolicy.GEMINI_PACKAGE_NAME]!!)
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps[NotificationFilterPolicy.DOUBAO_PACKAGE_NAME]!!)
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps["com.icbc"]!!)
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps["com.eg.android.AlipayGphone"]!!)
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps["com.x8bit.bitwarden"]!!)
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps[SecurityBlacklist.SELF_PACKAGE]!!)
        assertEquals(setOf("org.telegram.messenger", "com.notion.id"), selected)

        // 再次点击取消勾选
        selected = NotificationAppPickerPolicy.toggleSelection(selected, apps["org.telegram.messenger"]!!)
        assertEquals(setOf("com.notion.id"), selected)
    }

    @Test
    fun `commitSelection batch adds valid apps persists them and rejects blacklisted duplicates and invalid`() {
        val store = InMemoryNotificationWhitelistStore()

        val result = NotificationAppPickerPolicy.commitSelection(
            store = store,
            selectedPackages = listOf(
                "org.telegram.messenger",
                "com.notion.id",
                "ORG.TELEGRAM.MESSENGER", // 批次内重复（大小写不同）
                NotificationFilterPolicy.GEMINI_PACKAGE_NAME, // 已在默认白名单
                NotificationFilterPolicy.DOUBAO_PACKAGE_NAME.uppercase(), // 已在默认白名单（大小写不同）
                "com.icbc", // 银行黑名单
                "com.eg.android.AlipayGphone", // 支付黑名单
                "com.x8bit.bitwarden", // 密码管理器黑名单
                "com.finshell.wallet", // 钱包黑名单
                "com.ccb.mobilebank", // 前缀黑名单
                SecurityBlacklist.SELF_PACKAGE, // 自身包名
                "bad-package", // 非法格式
            ),
        )

        assertEquals(listOf("org.telegram.messenger", "com.notion.id"), result.added)
        assertEquals(6, result.skippedBlacklisted.size)
        assertEquals(3, result.skippedDuplicate.size)
        assertEquals(listOf("bad-package"), result.skippedInvalid)

        val persisted = store.getWhitelist()
        assertEquals(
            setOf(
                NotificationFilterPolicy.GEMINI_PACKAGE_NAME,
                NotificationFilterPolicy.DOUBAO_PACKAGE_NAME,
                "org.telegram.messenger",
                "com.notion.id",
            ),
            persisted,
        )
        assertEquals(persisted, result.updatedWhitelist)

        val feedback = NotificationAppPickerPolicy.formatBatchAddFeedback(result)
        assertTrue(feedback.contains("已添加 2 项"))
        assertTrue(feedback.contains("黑名单拒绝 6 项"))
        assertTrue(feedback.contains("跳过重复 3 项"))
        assertTrue(feedback.contains("格式非法 1 项"))
    }

    @Test
    fun `commitSelection with only blocked or duplicate entries leaves whitelist unchanged`() {
        val store = InMemoryNotificationWhitelistStore()
        val before = store.getWhitelist()

        val result = NotificationAppPickerPolicy.commitSelection(
            store = store,
            selectedPackages = listOf(
                "com.icbc",
                NotificationFilterPolicy.DOUBAO_PACKAGE_NAME,
            ),
        )
        assertTrue(result.added.isEmpty())
        assertEquals(listOf("com.icbc"), result.skippedBlacklisted)
        assertEquals(listOf(NotificationFilterPolicy.DOUBAO_PACKAGE_NAME), result.skippedDuplicate)
        assertEquals(before, store.getWhitelist())
    }

    @Test
    fun `addManualPackage enforces empty format blacklist and duplicate rejection`() {
        val store = InMemoryNotificationWhitelistStore()

        // 空值
        assertTrue(NotificationAppPickerPolicy.addManualPackage(store, "   ") is WhitelistMutationResult.Rejected)

        // 格式非法
        assertTrue(NotificationAppPickerPolicy.addManualPackage(store, "invalid_pkg") is WhitelistMutationResult.Rejected)
        assertTrue(NotificationAppPickerPolicy.addManualPackage(store, "com.") is WhitelistMutationResult.Rejected)

        // 黑名单拒绝
        val blacklistSamples = listOf(
            "com.icbc",
            "com.eg.android.AlipayGphone",
            "com.google.android.apps.walletnfcrel",
            "com.onepassword.android",
            "com.unionpay.app",
            SecurityBlacklist.SELF_PACKAGE,
        )
        for (pkg in blacklistSamples) {
            val res = NotificationAppPickerPolicy.addManualPackage(store, pkg)
            assertTrue("Expected Rejected for $pkg", res is WhitelistMutationResult.Rejected)
            assertTrue((res as WhitelistMutationResult.Rejected).reason.contains("黑名单"))
        }

        // 重复拒绝（默认项，含大小写不敏感）
        val dupGemini = NotificationAppPickerPolicy.addManualPackage(
            store,
            NotificationFilterPolicy.GEMINI_PACKAGE_NAME.uppercase(),
        )
        assertTrue(dupGemini is WhitelistMutationResult.Rejected)
        assertEquals(NotificationAppPickerPolicy.DUPLICATE_REASON, (dupGemini as WhitelistMutationResult.Rejected).reason)

        // 合法新增并持久化
        val added = NotificationAppPickerPolicy.addManualPackage(store, "  com.example.reader  ")
        assertTrue(added is WhitelistMutationResult.Updated)
        assertTrue(store.getWhitelist().contains("com.example.reader"))

        // 再次添加同包名拒绝重复
        val dupAdded = NotificationAppPickerPolicy.addManualPackage(store, "com.example.reader")
        assertTrue(dupAdded is WhitelistMutationResult.Rejected)
        assertEquals(NotificationAppPickerPolicy.DUPLICATE_REASON, (dupAdded as WhitelistMutationResult.Rejected).reason)
    }

    @Test
    fun `reclassifyAll marks newly added app as already whitelisted and non-selectable`() {
        val before = sampleApps()
        val notionBefore = before.first { it.packageName == "com.notion.id" }
        assertTrue(notionBefore.isSelectable)
        assertFalse(notionBefore.isAlreadyWhitelisted)

        val updatedWhitelist = NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES + "com.notion.id"
        val after = NotificationAppPickerPolicy.reclassifyAll(before, updatedWhitelist)
        val notionAfter = after.first { it.packageName == "com.notion.id" }
        assertFalse(notionAfter.isSelectable)
        assertTrue(notionAfter.isAlreadyWhitelisted)
    }
}
