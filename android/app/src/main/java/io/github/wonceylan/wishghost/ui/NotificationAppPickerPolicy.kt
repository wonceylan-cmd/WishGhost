package io.github.wonceylan.wishghost.ui

import io.github.wonceylan.wishghost.service.NotificationFilterPolicy
import io.github.wonceylan.wishghost.service.NotificationWhitelistRepository
import io.github.wonceylan.wishghost.service.WhitelistMutationResult

/**
 * 通知监听白名单应用选择器中的单条应用条目（纯 Kotlin 数据模型，便于 JVM 单测）。
 */
internal data class AppPickerEntry(
    val packageName: String,
    val label: String,
    val isSystem: Boolean = false,
    val isBlacklisted: Boolean = false,
    val isAlreadyWhitelisted: Boolean = false,
) {
    val isSelectable: Boolean
        get() = !isBlacklisted && !isAlreadyWhitelisted
}

internal sealed class ManualPackageValidation {
    data class Valid(val packageName: String) : ManualPackageValidation()
    data class Rejected(val reason: String) : ManualPackageValidation()
}

internal data class BatchAddResult(
    val added: List<String>,
    val skippedBlacklisted: List<String>,
    val skippedDuplicate: List<String>,
    val skippedInvalid: List<String>,
    val updatedWhitelist: Set<String>,
)

internal data class BatchRemoveResult(
    val removed: List<String>,
    val skippedNotFound: List<String>,
    val updatedWhitelist: Set<String>,
)

internal data class WhitelistDisplayItem(
    val packageName: String,
    val displayLabel: String,
    val isDefaultPreset: Boolean,
)

/**
 * 白名单应用选择器通用纯业务引擎（供通知白名单与低风险免弹窗白名单共同复用）。
 */
internal object WhitelistAppPickerCore {

    fun classifyApp(
        packageName: String,
        label: String,
        isSystem: Boolean,
        currentWhitelist: Set<String>,
        isPermanentlyBlocked: (String) -> Boolean,
    ): AppPickerEntry {
        val cleanPkg = packageName.trim()
        val displayLabel = label.trim().ifEmpty { cleanPkg }
        val blacklisted = isPermanentlyBlocked(cleanPkg)
        val alreadyWhitelisted = currentWhitelist.any { it.trim().equals(cleanPkg, ignoreCase = true) }
        return AppPickerEntry(
            packageName = cleanPkg,
            label = displayLabel,
            isSystem = isSystem,
            isBlacklisted = blacklisted,
            isAlreadyWhitelisted = alreadyWhitelisted,
        )
    }

    fun reclassifyAll(
        apps: List<AppPickerEntry>,
        currentWhitelist: Set<String>,
        isPermanentlyBlocked: (String) -> Boolean,
    ): List<AppPickerEntry> = apps.map { app ->
        classifyApp(
            packageName = app.packageName,
            label = app.label,
            isSystem = app.isSystem,
            currentWhitelist = currentWhitelist,
            isPermanentlyBlocked = isPermanentlyBlocked,
        )
    }

    fun filterAndSort(
        apps: List<AppPickerEntry>,
        query: String,
        showSystemApps: Boolean,
    ): List<AppPickerEntry> {
        val q = query.trim().lowercase()
        return apps
            .asSequence()
            .filter { app ->
                showSystemApps || !app.isSystem || app.isAlreadyWhitelisted
            }
            .filter { app ->
                if (q.isEmpty()) {
                    true
                } else {
                    app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q)
                }
            }
            .sortedWith(
                compareBy<AppPickerEntry> { sortGroup(it) }
                    .thenBy { it.label.lowercase() }
                    .thenBy { it.packageName.lowercase() },
            )
            .toList()
    }

    private fun sortGroup(entry: AppPickerEntry): Int = when {
        entry.isBlacklisted -> 2
        entry.isAlreadyWhitelisted -> 1
        else -> 0
    }

    fun isSelected(selected: Set<String>, packageName: String): Boolean {
        val pkg = packageName.trim()
        return selected.any { it.equals(pkg, ignoreCase = true) }
    }

    fun toggleSelection(selected: Set<String>, entry: AppPickerEntry): Set<String> {
        if (!entry.isSelectable) return selected
        return togglePackage(selected, entry.packageName)
    }

    fun togglePackage(selected: Set<String>, packageName: String): Set<String> {
        val pkg = packageName.trim()
        if (pkg.isEmpty()) return selected
        val next = LinkedHashSet(selected)
        val removed = next.removeIf { it.equals(pkg, ignoreCase = true) }
        if (!removed) {
            next.add(pkg)
        }
        return next
    }

    fun validateManualPackage(
        rawPackageName: String,
        currentWhitelist: Set<String>,
        isValidPackageName: (String) -> Boolean,
        isPermanentlyBlocked: (String) -> Boolean,
        emptyReason: String,
        invalidReason: String,
        blacklistReason: String,
        duplicateReason: String,
    ): ManualPackageValidation {
        val pkg = rawPackageName.trim()
        if (pkg.isEmpty()) {
            return ManualPackageValidation.Rejected(emptyReason)
        }
        if (!isValidPackageName(pkg)) {
            return ManualPackageValidation.Rejected(invalidReason)
        }
        if (isPermanentlyBlocked(pkg)) {
            return ManualPackageValidation.Rejected(blacklistReason)
        }
        val alreadyExists = currentWhitelist.any { it.trim().equals(pkg, ignoreCase = true) }
        if (alreadyExists) {
            return ManualPackageValidation.Rejected(duplicateReason)
        }
        return ManualPackageValidation.Valid(pkg)
    }

    fun commitBatchAdd(
        currentWhitelist: Set<String>,
        selectedPackages: Collection<String>,
        isValidPackageName: (String) -> Boolean,
        isPermanentlyBlocked: (String) -> Boolean,
        persistWhitelist: (Set<String>) -> Set<String>,
    ): BatchAddResult {
        val seenLower = currentWhitelist.mapTo(HashSet()) { it.trim().lowercase() }
        val added = mutableListOf<String>()
        val skippedBlacklisted = mutableListOf<String>()
        val skippedDuplicate = mutableListOf<String>()
        val skippedInvalid = mutableListOf<String>()

        for (raw in selectedPackages) {
            val pkg = raw.trim()
            if (!isValidPackageName(pkg)) {
                skippedInvalid.add(pkg)
                continue
            }
            if (isPermanentlyBlocked(pkg)) {
                skippedBlacklisted.add(pkg)
                continue
            }
            if (!seenLower.add(pkg.lowercase())) {
                skippedDuplicate.add(pkg)
                continue
            }
            added.add(pkg)
        }

        if (added.isEmpty()) {
            return BatchAddResult(
                added = emptyList(),
                skippedBlacklisted = skippedBlacklisted,
                skippedDuplicate = skippedDuplicate,
                skippedInvalid = skippedInvalid,
                updatedWhitelist = currentWhitelist,
            )
        }

        val nextWhitelist = LinkedHashSet(currentWhitelist)
        nextWhitelist.addAll(added)
        val updated = persistWhitelist(nextWhitelist)
        return BatchAddResult(
            added = added,
            skippedBlacklisted = skippedBlacklisted,
            skippedDuplicate = skippedDuplicate,
            skippedInvalid = skippedInvalid,
            updatedWhitelist = updated,
        )
    }

    fun commitBatchRemove(
        currentWhitelist: Set<String>,
        selectedPackages: Collection<String>,
        persistWhitelist: (Set<String>) -> Set<String>,
    ): BatchRemoveResult {
        val seenTargets = HashSet<String>()
        val removed = mutableListOf<String>()
        val skippedNotFound = mutableListOf<String>()
        val remaining = LinkedHashSet(currentWhitelist)

        for (raw in selectedPackages) {
            val pkg = raw.trim()
            if (pkg.isEmpty() || !seenTargets.add(pkg.lowercase())) continue
            val matched = remaining.firstOrNull { it.trim().equals(pkg, ignoreCase = true) }
            if (matched != null) {
                remaining.remove(matched)
                removed.add(matched)
            } else {
                skippedNotFound.add(pkg)
            }
        }

        if (removed.isEmpty()) {
            return BatchRemoveResult(
                removed = emptyList(),
                skippedNotFound = skippedNotFound,
                updatedWhitelist = currentWhitelist,
            )
        }

        val updated = persistWhitelist(remaining)
        return BatchRemoveResult(
            removed = removed,
            skippedNotFound = skippedNotFound,
            updatedWhitelist = updated,
        )
    }

    fun formatBatchAddFeedback(result: BatchAddResult, whitelistNameZh: String): String {
        val parts = mutableListOf<String>()
        if (result.added.isNotEmpty()) {
            parts.add("已添加 ${result.added.size} 项到$whitelistNameZh（当前共 ${result.updatedWhitelist.size} 项）")
        } else {
            parts.add("未添加新应用")
        }
        if (result.skippedBlacklisted.isNotEmpty()) {
            parts.add("黑名单拒绝 ${result.skippedBlacklisted.size} 项")
        }
        if (result.skippedDuplicate.isNotEmpty()) {
            parts.add("跳过重复 ${result.skippedDuplicate.size} 项")
        }
        if (result.skippedInvalid.isNotEmpty()) {
            parts.add("格式非法 ${result.skippedInvalid.size} 项")
        }
        return parts.joinToString("，")
    }

    fun formatBatchRemoveFeedback(result: BatchRemoveResult, whitelistNameZh: String): String {
        return if (result.removed.isNotEmpty()) {
            "已从$whitelistNameZh 移除 ${result.removed.size} 项（剩余 ${result.updatedWhitelist.size} 项）"
        } else {
            "未移除任何应用"
        }
    }
}

/**
 * 通知监听白名单应用选择器纯业务策略（不依赖 Android Framework，复用既有黑名单与白名单校验）：
 * - 黑名单判定严格复用 [NotificationFilterPolicy.isPermanentlyBlocked]（底层调用 SecurityBlacklist），绝不另起名单；
 * - 重复判定按大小写不敏感匹配现有白名单与本批勾选项；
 * - 搜索过滤支持按应用名与包名大小写不敏感子串匹配。
 */
internal object NotificationAppPickerPolicy {

    const val DIALOG_TITLE = "选择通知监听应用"
    const val ALREADY_ADDED_BADGE = "已添加"
    const val BLACKLIST_BADGE = "黑名单"
    const val BLACKLIST_REASON = "安全黑名单，不可添加"
    const val SYSTEM_APP_BADGE = "系统应用"
    const val EMPTY_PACKAGE_REASON = "请输入要添加的应用包名"
    const val INVALID_PACKAGE_REASON = "包名格式非法，请输入如 com.example.app 格式的包名"
    const val DUPLICATE_REASON = "该应用已在通知白名单中，请勿重复添加"
    const val BLACKLIST_REJECT_REASON =
        "该包名命中安全黑名单（银行/钱包/支付/密码管理器/系统安全），禁止加入通知白名单"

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
        isPermanentlyBlocked = NotificationFilterPolicy::isPermanentlyBlocked,
    )

    fun reclassifyAll(
        apps: List<AppPickerEntry>,
        currentWhitelist: Set<String>,
    ): List<AppPickerEntry> = WhitelistAppPickerCore.reclassifyAll(
        apps = apps,
        currentWhitelist = currentWhitelist,
        isPermanentlyBlocked = NotificationFilterPolicy::isPermanentlyBlocked,
    )

    /**
     * 按搜索词（应用名/包名，大小写不敏感）与系统应用开关过滤，并按：
     * 1. 可选应用
     * 2. 已在白名单应用（非黑名单）
     * 3. 黑名单应用
     * 分组，组内按名称与包名排序。
     */
    fun filterAndSort(
        apps: List<AppPickerEntry>,
        query: String,
        showSystemApps: Boolean,
    ): List<AppPickerEntry> = WhitelistAppPickerCore.filterAndSort(apps, query, showSystemApps)

    fun isSelected(selected: Set<String>, packageName: String): Boolean =
        WhitelistAppPickerCore.isSelected(selected, packageName)

    /**
     * 切换某条应用的勾选状态：黑名单或已添加应用一律忽略，不可勾选。
     */
    fun toggleSelection(selected: Set<String>, entry: AppPickerEntry): Set<String> =
        WhitelistAppPickerCore.toggleSelection(selected, entry)

    fun validateManualPackage(
        rawPackageName: String,
        currentWhitelist: Set<String>,
    ): ManualPackageValidation = WhitelistAppPickerCore.validateManualPackage(
        rawPackageName = rawPackageName,
        currentWhitelist = currentWhitelist,
        isValidPackageName = NotificationFilterPolicy::isValidPackageName,
        isPermanentlyBlocked = NotificationFilterPolicy::isPermanentlyBlocked,
        emptyReason = EMPTY_PACKAGE_REASON,
        invalidReason = INVALID_PACKAGE_REASON,
        blacklistReason = BLACKLIST_REJECT_REASON,
        duplicateReason = DUPLICATE_REASON,
    )

    /**
     * 手动输入包名入口：依次执行空值、格式、既有黑名单、重复校验后写入仓储。
     */
    fun addManualPackage(
        store: NotificationWhitelistRepository,
        rawPackageName: String,
    ): WhitelistMutationResult {
        return when (val check = validateManualPackage(rawPackageName, store.getWhitelist())) {
            is ManualPackageValidation.Rejected -> WhitelistMutationResult.Rejected(check.reason)
            is ManualPackageValidation.Valid -> store.addPackage(check.packageName)
        }
    }

    /**
     * 批量提交勾选结果：再次逐项校验格式、既有黑名单与重复（含批次内去重），一次持久化写入。
     */
    fun commitSelection(
        store: NotificationWhitelistRepository,
        selectedPackages: Collection<String>,
    ): BatchAddResult {
        val current = store.getWhitelist()
        return WhitelistAppPickerCore.commitBatchAdd(
            currentWhitelist = current,
            selectedPackages = selectedPackages,
            isValidPackageName = NotificationFilterPolicy::isValidPackageName,
            isPermanentlyBlocked = NotificationFilterPolicy::isPermanentlyBlocked,
            persistWhitelist = { nextWhitelist ->
                when (val res = store.setWhitelist(nextWhitelist)) {
                    is WhitelistMutationResult.Updated -> res.whitelist
                    is WhitelistMutationResult.Rejected -> current
                }
            },
        )
    }

    fun formatBatchAddFeedback(result: BatchAddResult): String =
        WhitelistAppPickerCore.formatBatchAddFeedback(result, whitelistNameZh = "通知白名单")
}
