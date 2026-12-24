package io.github.wonceylan.wishghost.ui

import io.github.wonceylan.wishghost.guard.InMemoryLowRiskWhitelistStore
import io.github.wonceylan.wishghost.guard.LowRiskConfirmWhitelistPolicy
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistMutationResult
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LowRiskAppPickerPolicyTest {

    private fun sampleApps(
        whitelist: Set<String> = LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES,
    ): List<AppPickerEntry> = listOf(
        LowRiskAppPickerPolicy.classifyApp("com.notion.id", "Notion", isSystem = false, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp("com.zhihu.android", "知乎", isSystem = false, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp("com.example.reader", "极简阅读", isSystem = false, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp(
            LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
            "Google",
            isSystem = true,
            currentWhitelist = whitelist,
        ),
        LowRiskAppPickerPolicy.classifyApp(
            LowRiskConfirmWhitelistPolicy.COLOROS_CALCULATOR_PACKAGE,
            "计算器",
            isSystem = true,
            currentWhitelist = whitelist,
        ),
        LowRiskAppPickerPolicy.classifyApp("com.android.deskclock", "时钟", isSystem = true, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp("com.android.settings", "设置", isSystem = true, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp("com.google.android.packageinstaller", "软件包安装程序", isSystem = true, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp("com.eg.android.AlipayGphone", "支付宝", isSystem = false, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp("com.icbc", "中国工商银行", isSystem = false, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp("com.x8bit.bitwarden", "Bitwarden", isSystem = false, currentWhitelist = whitelist),
        LowRiskAppPickerPolicy.classifyApp(SecurityBlacklist.SELF_PACKAGE, "WishGhost", isSystem = false, currentWhitelist = whitelist),
    )

    @Test
    fun `classifyApp reuses LowRiskConfirmWhitelistPolicy and blocks security blacklist plus system critical apps`() {
        val poisonedWhitelist = setOf(
            LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
            "com.icbc",
            "com.eg.android.AlipayGphone",
            "com.x8bit.bitwarden",
            "com.android.settings",
            "com.google.android.packageinstaller",
            "com.google.android.permissioncontroller",
            "com.android.dialer",
            SecurityBlacklist.SELF_PACKAGE,
        )

        val blockedCases = listOf(
            "com.icbc",
            "com.eg.android.AlipayGphone",
            "com.x8bit.bitwarden",
            "com.android.settings",
            "com.google.android.packageinstaller",
            "com.google.android.permissioncontroller",
            "com.android.dialer",
            SecurityBlacklist.SELF_PACKAGE,
        )
        for (pkg in blockedCases) {
            val entry = LowRiskAppPickerPolicy.classifyApp(pkg, pkg, isSystem = true, currentWhitelist = poisonedWhitelist)
            assertTrue("Expected blocked for $pkg", entry.isBlacklisted)
            assertFalse("Expected non-selectable for $pkg", entry.isSelectable)
            assertTrue(LowRiskConfirmWhitelistPolicy.isPermanentlyBlocked(pkg))
        }

        val gemini = LowRiskAppPickerPolicy.classifyApp(
            LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME.uppercase(),
            "Google",
            isSystem = true,
            currentWhitelist = poisonedWhitelist,
        )
        assertFalse(gemini.isBlacklisted)
        assertTrue(gemini.isAlreadyWhitelisted)
        assertFalse(gemini.isSelectable)

        val normal = LowRiskAppPickerPolicy.classifyApp("com.notion.id", "Notion", isSystem = false, currentWhitelist = poisonedWhitelist)
        assertFalse(normal.isBlacklisted)
        assertFalse(normal.isAlreadyWhitelisted)
        assertTrue(normal.isSelectable)
    }

    @Test
    fun `filterAndSort supports name and package search and system app toggle`() {
        val apps = sampleApps()

        val defaultList = LowRiskAppPickerPolicy.filterAndSort(apps, query = "", showSystemApps = false)
        assertFalse(defaultList.any { it.packageName == "com.android.deskclock" })
        assertTrue(defaultList.any { it.packageName == LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME })
        assertTrue(defaultList.any { it.packageName == LowRiskConfirmWhitelistPolicy.COLOROS_CALCULATOR_PACKAGE })

        // 分组顺序：可选 -> 已添加 -> 禁止免弹
        val lastSelectableIdx = defaultList.indexOfLast { it.isSelectable }
        val firstAddedIdx = defaultList.indexOfFirst { it.isAlreadyWhitelisted && !it.isBlacklisted }
        val firstBlockedIdx = defaultList.indexOfFirst { it.isBlacklisted }
        assertTrue(lastSelectableIdx < firstAddedIdx)
        assertTrue(firstAddedIdx < firstBlockedIdx)

        val withSystem = LowRiskAppPickerPolicy.filterAndSort(apps, query = "", showSystemApps = true)
        assertTrue(withSystem.any { it.packageName == "com.android.deskclock" })
        assertTrue(withSystem.any { it.packageName == "com.android.settings" && it.isBlacklisted })

        val byLabelZh = LowRiskAppPickerPolicy.filterAndSort(apps, query = "知乎", showSystemApps = false)
        assertEquals(listOf("com.zhihu.android"), byLabelZh.map { it.packageName })

        val byPkg = LowRiskAppPickerPolicy.filterAndSort(apps, query = "PACKAGEINSTALLER", showSystemApps = true)
        assertEquals(listOf("com.google.android.packageinstaller"), byPkg.map { it.packageName })
        assertTrue(byPkg.single().isBlacklisted)
    }

    @Test
    fun `toggleSelection supports multi-select and ignores already whitelisted or blocked entries`() {
        val apps = sampleApps().associateBy { it.packageName }
        var selected: Set<String> = emptySet()

        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps["com.notion.id"]!!)
        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps["com.zhihu.android"]!!)
        assertEquals(setOf("com.notion.id", "com.zhihu.android"), selected)

        // 不可勾选：已添加、安全黑名单与系统关键应用
        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps[LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME]!!)
        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps["com.icbc"]!!)
        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps["com.android.settings"]!!)
        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps["com.google.android.packageinstaller"]!!)
        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps[SecurityBlacklist.SELF_PACKAGE]!!)
        assertEquals(setOf("com.notion.id", "com.zhihu.android"), selected)

        // 再次点选取消勾选
        selected = LowRiskAppPickerPolicy.toggleSelection(selected, apps["com.notion.id"]!!)
        assertEquals(setOf("com.zhihu.android"), selected)
    }

    @Test
    fun `commitSelection batch adds valid apps and rejects blocked duplicates and invalid`() {
        val store = InMemoryLowRiskWhitelistStore()

        val result = LowRiskAppPickerPolicy.commitSelection(
            store = store,
            selectedPackages = listOf(
                "com.notion.id",
                "com.zhihu.android",
                "COM.NOTION.ID",
                LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
                LowRiskConfirmWhitelistPolicy.COLOROS_CALCULATOR_PACKAGE.uppercase(),
                "com.icbc",
                "com.eg.android.AlipayGphone",
                "com.android.settings",
                "com.google.android.packageinstaller",
                SecurityBlacklist.SELF_PACKAGE,
                "invalid-pkg",
            ),
        )

        assertEquals(listOf("com.notion.id", "com.zhihu.android"), result.added)
        assertEquals(5, result.skippedBlacklisted.size)
        assertEquals(3, result.skippedDuplicate.size)
        assertEquals(listOf("invalid-pkg"), result.skippedInvalid)
        assertTrue(store.getWhitelist().contains("com.notion.id"))
        assertTrue(store.getWhitelist().contains("com.zhihu.android"))
        assertEquals(store.getWhitelist(), result.updatedWhitelist)

        val feedback = LowRiskAppPickerPolicy.formatBatchAddFeedback(result)
        assertTrue(feedback.contains("已添加 2 项到低风险免弹窗白名单"))
        assertTrue(feedback.contains("黑名单拒绝 5 项"))
        assertTrue(feedback.contains("跳过重复 3 项"))
        assertTrue(feedback.contains("格式非法 1 项"))
    }

    @Test
    fun `addManualPackage and removeManualPackage enforce validation and update store`() {
        val store = InMemoryLowRiskWhitelistStore()

        assertTrue(LowRiskAppPickerPolicy.addManualPackage(store, "   ") is LowRiskWhitelistMutationResult.Rejected)
        assertTrue(LowRiskAppPickerPolicy.addManualPackage(store, "bad_pkg") is LowRiskWhitelistMutationResult.Rejected)

        val blockedSamples = listOf(
            "com.icbc",
            "com.eg.android.AlipayGphone",
            "com.android.settings",
            "com.google.android.packageinstaller",
            SecurityBlacklist.SELF_PACKAGE,
        )
        for (pkg in blockedSamples) {
            val res = LowRiskAppPickerPolicy.addManualPackage(store, pkg)
            assertTrue("Expected Rejected for $pkg", res is LowRiskWhitelistMutationResult.Rejected)
        }

        val dupDefault = LowRiskAppPickerPolicy.addManualPackage(
            store,
            LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME.uppercase(),
        )
        assertTrue(dupDefault is LowRiskWhitelistMutationResult.Rejected)
        assertEquals(LowRiskAppPickerPolicy.DUPLICATE_REASON, (dupDefault as LowRiskWhitelistMutationResult.Rejected).reason)

        val added = LowRiskAppPickerPolicy.addManualPackage(store, "  com.example.reader  ")
        assertTrue(added is LowRiskWhitelistMutationResult.Updated)
        assertTrue(store.getWhitelist().contains("com.example.reader"))

        // 手动移除：不存在的拒绝，存在的成功移除（大小写不敏感）
        assertTrue(LowRiskAppPickerPolicy.removeManualPackage(store, "  ") is LowRiskWhitelistMutationResult.Rejected)
        val missingRemove = LowRiskAppPickerPolicy.removeManualPackage(store, "com.not.exists")
        assertTrue(missingRemove is LowRiskWhitelistMutationResult.Rejected)
        assertEquals(LowRiskAppPickerPolicy.NOT_IN_WHITELIST_REASON, (missingRemove as LowRiskWhitelistMutationResult.Rejected).reason)

        val removed = LowRiskAppPickerPolicy.removeManualPackage(store, "COM.EXAMPLE.READER")
        assertTrue(removed is LowRiskWhitelistMutationResult.Updated)
        assertFalse(store.getWhitelist().contains("com.example.reader"))
    }

    @Test
    fun `toggleRemovalSelection and commitRemoval batch remove selected packages from whitelist`() {
        val store = InMemoryLowRiskWhitelistStore(
            setOf(
                LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
                "com.notion.id",
                "com.zhihu.android",
            ),
        )

        var selected: Set<String> = emptySet()
        selected = LowRiskAppPickerPolicy.toggleRemovalSelection(selected, "com.notion.id")
        selected = LowRiskAppPickerPolicy.toggleRemovalSelection(selected, "com.zhihu.android")
        assertEquals(setOf("com.notion.id", "com.zhihu.android"), selected)
        selected = LowRiskAppPickerPolicy.toggleRemovalSelection(selected, "COM.ZHIHU.ANDROID")
        assertEquals(setOf("com.notion.id"), selected)

        val result = LowRiskAppPickerPolicy.commitRemoval(
            store = store,
            selectedPackages = listOf(
                "COM.NOTION.ID",
                "com.notion.id", // duplicate selection
                "com.not.present",
            ),
        )
        assertEquals(listOf("com.notion.id"), result.removed)
        assertEquals(listOf("com.not.present"), result.skippedNotFound)
        assertEquals(
            setOf(LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME, "com.zhihu.android"),
            store.getWhitelist(),
        )
        assertTrue(LowRiskAppPickerPolicy.formatBatchRemoveFeedback(result).contains("已从低风险免弹窗白名单 移除 1 项"))
    }

    @Test
    fun `buildDisplayLabel prefers resolved installed label then default label then package name`() {
        assertEquals(
            "谷歌搜索",
            LowRiskAppPickerPolicy.buildDisplayLabel(LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME, "谷歌搜索"),
        )
        assertEquals(
            LowRiskConfirmWhitelistPolicy.DEFAULT_PACKAGE_LABELS[LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME],
            LowRiskAppPickerPolicy.buildDisplayLabel(LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME, null),
        )
        assertEquals(
            "com.custom.tool",
            LowRiskAppPickerPolicy.buildDisplayLabel("com.custom.tool", null),
        )

        val items = LowRiskAppPickerPolicy.buildWhitelistItems(
            whitelist = setOf(LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME, "com.custom.tool"),
            resolvedLabels = mapOf("com.custom.tool" to "工具箱"),
        )
        assertEquals(2, items.size)
        assertTrue(items[0].isDefaultPreset)
        assertEquals("工具箱", items[1].displayLabel)
        assertFalse(items[1].isDefaultPreset)
    }

    @Test
    fun `reclassifyAll updates whitelist status after add or remove`() {
        val before = sampleApps()
        assertTrue(before.first { it.packageName == "com.notion.id" }.isSelectable)

        val afterAdd = LowRiskAppPickerPolicy.reclassifyAll(
            before,
            LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES + "com.notion.id",
        )
        val notionAfterAdd = afterAdd.first { it.packageName == "com.notion.id" }
        assertTrue(notionAfterAdd.isAlreadyWhitelisted)
        assertFalse(notionAfterAdd.isSelectable)

        val afterRemove = LowRiskAppPickerPolicy.reclassifyAll(
            afterAdd,
            LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES - LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME,
        )
        val geminiAfterRemove = afterRemove.first { it.packageName == LowRiskConfirmWhitelistPolicy.GEMINI_PACKAGE_NAME }
        assertFalse(geminiAfterRemove.isAlreadyWhitelisted)
        assertTrue(geminiAfterRemove.isSelectable)
    }
}
