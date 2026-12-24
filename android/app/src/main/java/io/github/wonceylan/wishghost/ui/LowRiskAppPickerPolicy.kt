package io.github.wonceylan.wishghost.ui

import io.github.wonceylan.wishghost.guard.LowRiskConfirmWhitelistPolicy
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistMutationResult
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistRepository

/**
 * 低风险免弹窗白名单应用选择器纯业务策略（不依赖 Android Framework，便于 JVM 单测）：
 * - 复用 [WhitelistAppPickerCore] 通用过滤/排序/多选/批处理逻辑；
 * - 黑名单与不可豁免系统应用判定严格复用 [LowRiskConfirmWhitelistPolicy.isPermanentlyBlocked]
 *   （底层涵盖 SecurityBlacklist、执行器自身、系统设置/权限控制器/包安装器/拨号器）；
 * - 支持点选批量添加、手动包名兜底添加/移除、以及在名单中点选单项/批量移除。
 */
internal object LowRiskAppPickerPolicy {

    const val DIALOG_TITLE = "选择低风险免弹窗应用"
    const val REMOVE_DIALOG_TITLE = "移除低风险免弹窗应用"
    const val ALREADY_ADDED_BADGE = "已添加"
    const val BLACKLIST_BADGE = "禁止免弹"
    const val BLACKLIST_REASON = "安全黑名单或系统关键应用，永久禁止免弹窗"
    const val SYSTEM_APP_BADGE = "系统应用"
    const val EMPTY_PACKAGE_REASON = "请输入要添加的低风险应用包名"
    const val EMPTY_REMOVE_PACKAGE_REASON = "请输入要移除的应用包名"
    const val INVALID_PACKAGE_REASON = "包名格式非法，请输入如 com.example.app 格式的包名"
    const val DUPLICATE_REASON = "该应用已在低风险免弹窗白名单中，请勿重复添加"
    const val NOT_IN_WHITELIST_REASON = "该包名不在当前低风险免弹窗白名单中"
    const val BLACKLIST_REJECT_REASON =
        "该包名命中安全黑名单或系统关键应用（银行/钱包/支付/密码/设置/安装器等），禁止加入低风险免弹窗白名单"

    fun classifyApp(
        packageName: String,
        label: String,
        isSystem: Boolean,
        currentWhitelist: Set<String>,
    ): AppPickerEntry = WhitelistAppPickerCore.classifyApp(
        packageName = packageName,
        label = label,
        isSystem = isSystem,
        currentWhitelist = currentWhitelist,
        isPermanentlyBlocked = LowRiskConfirmWhitelistPolicy::isPermanentlyBlocked,
    )

    fun reclassifyAll(
        apps: List<AppPickerEntry>,
        currentWhitelist: Set<String>,
    ): List<AppPickerEntry> = WhitelistAppPickerCore.reclassifyAll(
        apps = apps,
        currentWhitelist = currentWhitelist,
        isPermanentlyBlocked = LowRiskConfirmWhitelistPolicy::isPermanentlyBlocked,
    )

    fun filterAndSort(
        apps: List<AppPickerEntry>,
        query: String,
        showSystemApps: Boolean,
    ): List<AppPickerEntry> = WhitelistAppPickerCore.filterAndSort(apps, query, showSystemApps)

    fun isSelected(selected: Set<String>, packageName: String): Boolean =
        WhitelistAppPickerCore.isSelected(selected, packageName)

    fun toggleSelection(selected: Set<String>, entry: AppPickerEntry): Set<String> =
        WhitelistAppPickerCore.toggleSelection(selected, entry)

    fun toggleRemovalSelection(selected: Set<String>, packageName: String): Set<String> =
        WhitelistAppPickerCore.togglePackage(selected, packageName)

    fun validateManualPackage(
        rawPackageName: String,
        currentWhitelist: Set<String>,
    ): ManualPackageValidation = WhitelistAppPickerCore.validateManualPackage(
        rawPackageName = rawPackageName,
        currentWhitelist = currentWhitelist,
        isValidPackageName = LowRiskConfirmWhitelistPolicy::isValidPackageName,
        isPermanentlyBlocked = LowRiskConfirmWhitelistPolicy::isPermanentlyBlocked,
        emptyReason = EMPTY_PACKAGE_REASON,
        invalidReason = INVALID_PACKAGE_REASON,
        blacklistReason = BLACKLIST_REJECT_REASON,
        duplicateReason = DUPLICATE_REASON,
    )

    fun addManualPackage(
        store: LowRiskWhitelistRepository,
        rawPackageName: String,
    ): LowRiskWhitelistMutationResult {
        return when (val check = validateManualPackage(rawPackageName, store.getWhitelist())) {
            is ManualPackageValidation.Rejected -> LowRiskWhitelistMutationResult.Rejected(check.reason)
            is ManualPackageValidation.Valid -> store.addPackage(check.packageName)
        }
    }

    fun removeManualPackage(
        store: LowRiskWhitelistRepository,
        rawPackageName: String,
    ): LowRiskWhitelistMutationResult {
        val pkg = rawPackageName.trim()
        if (pkg.isEmpty()) {
            return LowRiskWhitelistMutationResult.Rejected(EMPTY_REMOVE_PACKAGE_REASON)
        }
        val current = store.getWhitelist()
        val matched = current.firstOrNull { it.trim().equals(pkg, ignoreCase = true) }
            ?: return LowRiskWhitelistMutationResult.Rejected(NOT_IN_WHITELIST_REASON)
        return store.removePackage(matched)
    }

    fun commitSelection(
        store: LowRiskWhitelistRepository,
        selectedPackages: Collection<String>,
    ): BatchAddResult {
        val current = store.getWhitelist()
        return WhitelistAppPickerCore.commitBatchAdd(
            currentWhitelist = current,
            selectedPackages = selectedPackages,
            isValidPackageName = LowRiskConfirmWhitelistPolicy::isValidPackageName,
            isPermanentlyBlocked = LowRiskConfirmWhitelistPolicy::isPermanentlyBlocked,
            persistWhitelist = { nextWhitelist ->
                when (val res = store.setWhitelist(nextWhitelist)) {
                    is LowRiskWhitelistMutationResult.Updated -> res.whitelist
                    is LowRiskWhitelistMutationResult.Rejected -> current
                }
            },
        )
    }

    fun commitRemoval(
        store: LowRiskWhitelistRepository,
        selectedPackages: Collection<String>,
    ): BatchRemoveResult {
        val current = store.getWhitelist()
        return WhitelistAppPickerCore.commitBatchRemove(
            currentWhitelist = current,
            selectedPackages = selectedPackages,
            persistWhitelist = { nextWhitelist ->
                when (val res = store.setWhitelist(nextWhitelist)) {
                    is LowRiskWhitelistMutationResult.Updated -> res.whitelist
                    is LowRiskWhitelistMutationResult.Rejected -> current
                }
            },
        )
    }

    fun buildDisplayLabel(packageName: String, resolvedAppLabel: String? = null): String {
        val pkg = packageName.trim()
        val resolved = resolvedAppLabel?.trim().orEmpty()
        if (resolved.isNotEmpty() && !resolved.equals(pkg, ignoreCase = true)) {
            return resolved
        }
        return LowRiskConfirmWhitelistPolicy.DEFAULT_PACKAGE_LABELS[pkg] ?: pkg
    }

    fun buildWhitelistItems(
        whitelist: Set<String>,
        resolvedLabels: Map<String, String> = emptyMap(),
    ): List<WhitelistDisplayItem> = whitelist.map { pkg ->
        val clean = pkg.trim()
        WhitelistDisplayItem(
            packageName = clean,
            displayLabel = buildDisplayLabel(clean, resolvedLabels[clean]),
            isDefaultPreset = LowRiskConfirmWhitelistPolicy.DEFAULT_WHITELIST_PACKAGES.any {
                it.equals(clean, ignoreCase = true)
            },
        )
    }

    fun formatBatchAddFeedback(result: BatchAddResult): String =
        WhitelistAppPickerCore.formatBatchAddFeedback(result, whitelistNameZh = "低风险免弹窗白名单")

    fun formatBatchRemoveFeedback(result: BatchRemoveResult): String =
        WhitelistAppPickerCore.formatBatchRemoveFeedback(result, whitelistNameZh = "低风险免弹窗白名单")
}
