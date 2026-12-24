package io.github.wonceylan.wishghost.ui

import android.app.AlertDialog
import android.app.Dialog
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.text.Editable
import android.text.TextUtils
import android.text.TextWatcher
import android.util.LruCache
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.TextView
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.LowRiskConfirmWhitelistPolicy
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistMutationResult
import io.github.wonceylan.wishghost.service.WhitelistMutationResult
import io.github.wonceylan.wishghost.ui.MainActivity.Palette
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.lang.ref.WeakReference

internal class WhitelistAppPickerDialogConfig(
    val dialogTitle: String,
    val defaultSubtitle: String,
    val selectedSubtitle: (count: Int) -> String,
    val blacklistBadge: String,
    val blacklistReason: String,
    val alreadyAddedBadge: String,
    val duplicateReason: String,
    val systemAppBadge: String,
    val getCurrentWhitelist: () -> Set<String>,
    val classifyApp: (packageName: String, label: String, isSystem: Boolean, currentWhitelist: Set<String>) -> AppPickerEntry,
    val reclassifyAll: (apps: List<AppPickerEntry>, currentWhitelist: Set<String>) -> List<AppPickerEntry>,
    val filterAndSort: (apps: List<AppPickerEntry>, query: String, showSystemApps: Boolean) -> List<AppPickerEntry>,
    val isSelected: (selected: Set<String>, packageName: String) -> Boolean,
    val toggleSelection: (selected: Set<String>, entry: AppPickerEntry) -> Set<String>,
    val onCommitSelection: (selectedPackages: Set<String>) -> Unit,
    val onOpenManualFallback: (onWhitelistUpdated: (Set<String>) -> Unit) -> Unit,
)

/**
 * 通知监听白名单应用选择弹窗（复用统一白名单应用选择器）。
 */
internal fun MainActivity.showNotificationAppPickerDialog() {
    showWhitelistAppPickerDialog(
        WhitelistAppPickerDialogConfig(
            dialogTitle = NotificationAppPickerPolicy.DIALOG_TITLE,
            defaultSubtitle = "勾选要加入白名单的应用 · 黑名单应用永久禁止添加",
            selectedSubtitle = { count -> "已勾选 $count 项 · 黑名单应用永久禁止添加" },
            blacklistBadge = NotificationAppPickerPolicy.BLACKLIST_BADGE,
            blacklistReason = NotificationAppPickerPolicy.BLACKLIST_REASON,
            alreadyAddedBadge = NotificationAppPickerPolicy.ALREADY_ADDED_BADGE,
            duplicateReason = NotificationAppPickerPolicy.DUPLICATE_REASON,
            systemAppBadge = NotificationAppPickerPolicy.SYSTEM_APP_BADGE,
            getCurrentWhitelist = { notificationWhitelistStore.getWhitelist() },
            classifyApp = NotificationAppPickerPolicy::classifyApp,
            reclassifyAll = NotificationAppPickerPolicy::reclassifyAll,
            filterAndSort = NotificationAppPickerPolicy::filterAndSort,
            isSelected = NotificationAppPickerPolicy::isSelected,
            toggleSelection = NotificationAppPickerPolicy::toggleSelection,
            onCommitSelection = { selectedPackages ->
                val result = NotificationAppPickerPolicy.commitSelection(
                    store = notificationWhitelistStore,
                    selectedPackages = selectedPackages,
                )
                showToast(NotificationAppPickerPolicy.formatBatchAddFeedback(result))
                refreshNotificationWhitelistSection()
                refreshStatusViewsOnly()
            },
            onOpenManualFallback = { onUpdated ->
                showManualNotificationPackageDialog { updatedWhitelist ->
                    refreshNotificationWhitelistSection()
                    refreshStatusViewsOnly()
                    onUpdated(updatedWhitelist)
                }
            },
        ),
    )
}

/**
 * 低风险免弹窗白名单应用选择弹窗（复用与通知白名单同一应用选择器组件）。
 */
internal fun MainActivity.showLowRiskAppPickerDialog() {
    showWhitelistAppPickerDialog(
        WhitelistAppPickerDialogConfig(
            dialogTitle = LowRiskAppPickerPolicy.DIALOG_TITLE,
            defaultSubtitle = "勾选要加入低风险免弹窗白名单的应用 · 黑名单与系统关键应用永久禁止",
            selectedSubtitle = { count -> "已勾选 $count 项 · 黑名单与系统关键应用永久禁止" },
            blacklistBadge = LowRiskAppPickerPolicy.BLACKLIST_BADGE,
            blacklistReason = LowRiskAppPickerPolicy.BLACKLIST_REASON,
            alreadyAddedBadge = LowRiskAppPickerPolicy.ALREADY_ADDED_BADGE,
            duplicateReason = LowRiskAppPickerPolicy.DUPLICATE_REASON,
            systemAppBadge = LowRiskAppPickerPolicy.SYSTEM_APP_BADGE,
            getCurrentWhitelist = { lowRiskWhitelistStore.getWhitelist() },
            classifyApp = LowRiskAppPickerPolicy::classifyApp,
            reclassifyAll = LowRiskAppPickerPolicy::reclassifyAll,
            filterAndSort = LowRiskAppPickerPolicy::filterAndSort,
            isSelected = LowRiskAppPickerPolicy::isSelected,
            toggleSelection = LowRiskAppPickerPolicy::toggleSelection,
            onCommitSelection = { selectedPackages ->
                val result = LowRiskAppPickerPolicy.commitSelection(
                    store = lowRiskWhitelistStore,
                    selectedPackages = selectedPackages,
                )
                if (result.added.isNotEmpty()) {
                    auditStore.append(
                        taskId = "local-ui",
                        action = "confirm.whitelist.add",
                        resultCode = ErrorCodes.OK,
                        localRequiresApproval = false,
                        summary = "用户在应用选择器添加低风险免弹窗白名单：${result.added.joinToString(", ")}（共 ${result.updatedWhitelist.size} 项）",
                    )
                }
                if (result.skippedBlacklisted.isNotEmpty()) {
                    auditStore.append(
                        taskId = "local-ui",
                        action = "confirm.whitelist.add",
                        resultCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                        localRequiresApproval = false,
                        summary = "应用选择器拒绝黑名单/系统关键包加入低风险白名单：${result.skippedBlacklisted.joinToString(", ")}",
                    )
                }
                showToast(LowRiskAppPickerPolicy.formatBatchAddFeedback(result))
                refreshLowRiskWhitelistSection()
                refreshStatusViewsOnly()
                refreshAuditSection()
            },
            onOpenManualFallback = { onUpdated ->
                showManualLowRiskPackageDialog(allowRemove = false) { updatedWhitelist ->
                    onUpdated(updatedWhitelist)
                }
            },
        ),
    )
}

/**
 * 通用白名单应用选择弹窗（纯 Kotlin View 构建，与 MainActivity Palette 风格一致）：
 * - 复用现有 Manifest 已声明的 QUERY_ALL_PACKAGES，不新增权限；
 * - 使用 ACTION_MAIN + CATEGORY_LAUNCHER 查询可启动应用，默认隐藏系统应用并提供开关，
 *   已在白名单中的应用即使属于系统应用也始终展示为「已添加」并置灰；
 * - 图标在 Dispatchers.IO 异步加载并通过 LruCache 缓存，配合 ViewHolder 与 tag 校验防止串图卡顿；
 * - 底部保留「手动输入包名 ›」作为高级兜底入口。
 */
internal fun MainActivity.showWhitelistAppPickerDialog(config: WhitelistAppPickerDialogConfig) {
    val dialogScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    val iconCache = LruCache<String, Drawable>(160)
    val inFlightIcons = HashMap<String, MutableList<WeakReference<ImageView>>>()
    val placeholderIcon = createAppIconPlaceholderDrawable()

    var allApps: List<AppPickerEntry> = emptyList()
    var filteredApps: List<AppPickerEntry> = emptyList()
    var selectedPackages: Set<String> = emptySet()
    var searchQuery = ""
    var showSystemApps = false
    var isLoading = true

    val dialog = Dialog(this)
    dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
    dialog.setCanceledOnTouchOutside(true)

    val root = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply {
            setColor(Palette.BG_SURFACE)
            cornerRadius = dp(18).toFloat()
            setStroke(dp(1), Palette.BORDER_HAIRLINE)
        }
        setPadding(dp(16), dp(16), dp(16), dp(14))
    }

    // Header
    val headerRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    val headerCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    val titleView = TextView(this).apply {
        text = config.dialogTitle
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
    }
    val subtitleView = TextView(this).apply {
        text = config.defaultSubtitle
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, dp(2), 0, 0)
    }
    headerCol.addView(titleView)
    headerCol.addView(subtitleView)

    val closeBtn = TextView(this).apply {
        text = "✕"
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
        setTextColor(Palette.TEXT_MUTED)
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 16)
        layoutParams = LinearLayout.LayoutParams(dp(32), dp(32))
        isClickable = true
        isFocusable = true
        setOnClickListener { dialog.dismiss() }
    }
    headerRow.addView(headerCol)
    headerRow.addView(closeBtn)
    root.addView(headerRow)

    // Search row
    val searchRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(10)
        }
    }
    val searchInput = createStyledInput(
        hintText = "搜索应用名或包名",
        singleLine = true,
    ).apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    val clearSearchBtn = TextView(this).apply {
        text = "清空"
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 8)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        visibility = View.GONE
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            marginStart = dp(6)
        }
        isClickable = true
        isFocusable = true
        setOnClickListener { searchInput.setText("") }
    }
    searchRow.addView(searchInput)
    searchRow.addView(clearSearchBtn)
    root.addView(searchRow)

    // System app toggle + count bar
    val filterMetaRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(2), dp(6), dp(2), dp(6))
    }
    val showSystemCheck = CheckBox(this).apply {
        text = "显示系统应用"
        isChecked = false
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTextColor(Palette.TEXT_BODY)
        buttonTintList = ColorStateList.valueOf(Palette.BRAND)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )
    }
    val countView = TextView(this).apply {
        text = ""
        gravity = Gravity.END
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.TEXT_MUTED)
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    filterMetaRow.addView(showSystemCheck)
    filterMetaRow.addView(countView)
    root.addView(filterMetaRow)

    // Divider
    root.addView(
        View(this).apply {
            setBackgroundColor(Palette.BORDER_HAIRLINE)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1),
            )
        },
    )

    // Body container (ListView / Loading / Empty)
    val bodyFrame = FrameLayout(this).apply {
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            0,
            1f,
        )
    }

    val listView = ListView(this).apply {
        divider = ColorDrawable(Palette.BORDER_HAIRLINE)
        dividerHeight = dp(1)
        isFastScrollEnabled = true
        overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        visibility = View.GONE
    }

    val loadingContainer = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        layoutParams = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
        )
    }
    loadingContainer.addView(ProgressBar(this))
    loadingContainer.addView(
        TextView(this).apply {
            text = "正在读取已安装应用…"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(10), 0, 0)
        },
    )

    val emptyView = TextView(this).apply {
        text = "没有匹配的应用"
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
        setTextColor(Palette.TEXT_MUTED)
        visibility = View.GONE
        layoutParams = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
        )
    }

    bodyFrame.addView(listView)
    bodyFrame.addView(loadingContainer)
    bodyFrame.addView(emptyView)
    root.addView(bodyFrame)

    // Divider
    root.addView(
        View(this).apply {
            setBackgroundColor(Palette.BORDER_HAIRLINE)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1),
            )
        },
    )

    lateinit var confirmBtn: Button

    fun updateSubtitleAndConfirm() {
        val count = selectedPackages.size
        confirmBtn.isEnabled = count > 0
        confirmBtn.alpha = if (count > 0) 1f else 0.5f
        confirmBtn.text = if (count > 0) "确认添加 ($count)" else "确认添加"
        subtitleView.text = if (count > 0) {
            config.selectedSubtitle(count)
        } else {
            config.defaultSubtitle
        }
    }

    fun requestAppIcon(pkg: String, imageView: ImageView) {
        bindAsyncAppIcon(
            scope = dialogScope,
            pm = packageManager,
            pkg = pkg,
            imageView = imageView,
            iconCache = iconCache,
            inFlightIcons = inFlightIcons,
            placeholderIcon = placeholderIcon,
        )
    }

    class RowHolder(
        val row: LinearLayout,
        val icon: ImageView,
        val name: TextView,
        val badge: TextView,
        val systemTag: TextView,
        val pkg: TextView,
        val reason: TextView,
        val check: CheckBox,
    )

    val adapter = object : BaseAdapter() {
        override fun getCount(): Int = filteredApps.size
        override fun getItem(position: Int): AppPickerEntry = filteredApps[position]
        override fun getItemId(position: Int): Long = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val holder: RowHolder
            val rowView: LinearLayout
            if (convertView == null) {
                val row = LinearLayout(this@showWhitelistAppPickerDialog).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(4), dp(10), dp(4), dp(10))
                }
                val icon = ImageView(this@showWhitelistAppPickerDialog).apply {
                    scaleType = ImageView.ScaleType.FIT_CENTER
                    layoutParams = LinearLayout.LayoutParams(dp(38), dp(38)).apply {
                        marginEnd = dp(10)
                    }
                }
                val textCol = LinearLayout(this@showWhitelistAppPickerDialog).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = dp(8)
                    }
                }
                val titleRow = LinearLayout(this@showWhitelistAppPickerDialog).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
                val name = TextView(this@showWhitelistAppPickerDialog).apply {
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    setTypeface(null, Typeface.BOLD)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    layoutParams = LinearLayout.LayoutParams(
                        0,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        1f,
                    )
                }
                val systemTag = TextView(this@showWhitelistAppPickerDialog).apply {
                    text = config.systemAppBadge
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                    setTextColor(Palette.NEUTRAL_TEXT)
                    background = createPillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 6)
                    setPadding(dp(5), dp(1), dp(5), dp(1))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        marginStart = dp(5)
                    }
                }
                val badge = TextView(this@showWhitelistAppPickerDialog).apply {
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
                    setTypeface(null, Typeface.BOLD)
                    setPadding(dp(6), dp(1), dp(6), dp(1))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        marginStart = dp(5)
                    }
                }
                titleRow.addView(name)
                titleRow.addView(systemTag)
                titleRow.addView(badge)

                val pkg = TextView(this@showWhitelistAppPickerDialog).apply {
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = Typeface.MONOSPACE
                    setTextColor(Palette.TEXT_MUTED)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    setPadding(0, dp(2), 0, 0)
                }
                val reason = TextView(this@showWhitelistAppPickerDialog).apply {
                    text = config.blacklistReason
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    setTextColor(Palette.ERR_TEXT)
                    setPadding(0, dp(2), 0, 0)
                }
                textCol.addView(titleRow)
                textCol.addView(pkg)
                textCol.addView(reason)

                val check = CheckBox(this@showWhitelistAppPickerDialog).apply {
                    isClickable = false
                    isFocusable = false
                    buttonTintList = ColorStateList.valueOf(Palette.BRAND)
                }

                row.addView(icon)
                row.addView(textCol)
                row.addView(check)

                holder = RowHolder(row, icon, name, badge, systemTag, pkg, reason, check)
                row.tag = holder
                rowView = row
            } else {
                rowView = convertView as LinearLayout
                holder = rowView.tag as RowHolder
            }

            val entry = filteredApps[position]
            holder.name.text = entry.label
            holder.pkg.text = entry.packageName
            holder.systemTag.visibility = if (entry.isSystem) View.VISIBLE else View.GONE
            requestAppIcon(entry.packageName, holder.icon)

            when {
                entry.isBlacklisted -> {
                    holder.row.setBackgroundColor(Palette.NEUTRAL_BG)
                    holder.row.alpha = 0.58f
                    holder.name.setTextColor(Palette.TEXT_MUTED)
                    holder.badge.visibility = View.VISIBLE
                    holder.badge.text = config.blacklistBadge
                    holder.badge.background = createPillDrawable(Palette.ERR_BG, Palette.ERR_BORDER, 6)
                    holder.badge.setTextColor(Palette.ERR_TEXT)
                    holder.reason.visibility = View.VISIBLE
                    holder.check.isEnabled = false
                    holder.check.isChecked = false
                    holder.check.buttonTintList = ColorStateList.valueOf(Palette.TEXT_MUTED)
                }
                entry.isAlreadyWhitelisted -> {
                    holder.row.setBackgroundColor(Palette.BG_SUBTLE)
                    holder.row.alpha = 0.72f
                    holder.name.setTextColor(Palette.TEXT_BODY)
                    holder.badge.visibility = View.VISIBLE
                    holder.badge.text = config.alreadyAddedBadge
                    holder.badge.background = createPillDrawable(Palette.OK_BG, Palette.OK_BORDER, 6)
                    holder.badge.setTextColor(Palette.OK_TEXT)
                    holder.reason.visibility = View.GONE
                    holder.check.isEnabled = false
                    holder.check.isChecked = true
                    holder.check.buttonTintList = ColorStateList.valueOf(Palette.OK_DOT)
                }
                else -> {
                    val selected = config.isSelected(selectedPackages, entry.packageName)
                    holder.row.setBackgroundColor(if (selected) Palette.BRAND_SOFT else Color.TRANSPARENT)
                    holder.row.alpha = 1f
                    holder.name.setTextColor(Palette.TEXT_PRIMARY)
                    holder.badge.visibility = View.GONE
                    holder.reason.visibility = View.GONE
                    holder.check.isEnabled = true
                    holder.check.isChecked = selected
                    holder.check.buttonTintList = ColorStateList.valueOf(Palette.BRAND)
                }
            }

            return rowView
        }
    }
    listView.adapter = adapter

    fun applyFilterAndRefresh() {
        filteredApps = config.filterAndSort(allApps, searchQuery, showSystemApps)
        adapter.notifyDataSetChanged()
        countView.text = if (isLoading) "" else "共 ${filteredApps.size} 项"
        loadingContainer.visibility = if (isLoading) View.VISIBLE else View.GONE
        listView.visibility = if (!isLoading && filteredApps.isNotEmpty()) View.VISIBLE else View.GONE
        emptyView.visibility = if (!isLoading && filteredApps.isEmpty()) View.VISIBLE else View.GONE
        updateSubtitleAndConfirm()
    }

    listView.setOnItemClickListener { _, _, position, _ ->
        val entry = filteredApps.getOrNull(position) ?: return@setOnItemClickListener
        when {
            entry.isBlacklisted -> showToast(config.blacklistReason)
            entry.isAlreadyWhitelisted -> showToast(config.duplicateReason)
            else -> {
                selectedPackages = config.toggleSelection(selectedPackages, entry)
                adapter.notifyDataSetChanged()
                updateSubtitleAndConfirm()
            }
        }
    }

    searchInput.addTextChangedListener(object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
        override fun afterTextChanged(s: Editable?) {
            searchQuery = s?.toString().orEmpty()
            clearSearchBtn.visibility = if (searchQuery.isEmpty()) View.GONE else View.VISIBLE
            if (!isLoading) {
                applyFilterAndRefresh()
            }
        }
    })

    showSystemCheck.setOnCheckedChangeListener { _, isChecked ->
        showSystemApps = isChecked
        if (!isLoading) {
            applyFilterAndRefresh()
        }
    }

    // Footer: manual entry advanced link + Cancel / Confirm buttons
    val manualEntryBtn = TextView(this).apply {
        text = "手动输入包名 ›"
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.BRAND)
        setPadding(dp(8), dp(10), dp(8), dp(4))
        isClickable = true
        isFocusable = true
        setOnClickListener {
            config.onOpenManualFallback { updatedWhitelist ->
                allApps = config.reclassifyAll(allApps, updatedWhitelist)
                selectedPackages = selectedPackages.filterNot { sel ->
                    updatedWhitelist.any { it.equals(sel, ignoreCase = true) }
                }.toSet()
                applyFilterAndRefresh()
            }
        }
    }
    root.addView(manualEntryBtn)

    val actionRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(4), 0, 0)
    }
    val cancelBtn = createSecondaryButton("取消") {
        dialog.dismiss()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    confirmBtn = createPrimaryButton("确认添加") {
        config.onCommitSelection(selectedPackages)
        dialog.dismiss()
    }.apply {
        isEnabled = false
        alpha = 0.5f
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.4f)
    }
    actionRow.addView(cancelBtn)
    actionRow.addView(confirmBtn)
    root.addView(actionRow)

    dialog.setContentView(root)
    dialog.setOnDismissListener {
        dialogScope.cancel()
        iconCache.evictAll()
        inFlightIcons.clear()
    }
    dialog.window?.apply {
        setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        val dm = resources.displayMetrics
        setLayout((dm.widthPixels * 0.94f).toInt(), (dm.heightPixels * 0.85f).toInt())
    }
    dialog.show()

    // Async load launchable installed apps
    dialogScope.launch {
        val loaded = withContext(Dispatchers.IO) {
            loadInstalledLaunchableApps(
                context = this@showWhitelistAppPickerDialog,
                currentWhitelist = config.getCurrentWhitelist(),
                classifyApp = config.classifyApp,
            )
        }
        allApps = loaded
        isLoading = false
        applyFilterAndRefresh()
    }
}

/**
 * 低风险免弹窗白名单点选移除弹窗：列出当前白名单应用（图标 + 应用名 + 包名），点选即可批量移除。
 */
internal fun MainActivity.showLowRiskRemovePickerDialog() {
    val initialWhitelist = lowRiskWhitelistStore.getWhitelist()
    if (initialWhitelist.isEmpty()) {
        showToast("当前低风险免弹窗白名单为空")
        return
    }

    val dialogScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    val iconCache = LruCache<String, Drawable>(64)
    val inFlightIcons = HashMap<String, MutableList<WeakReference<ImageView>>>()
    val placeholderIcon = createAppIconPlaceholderDrawable()

    var items: List<WhitelistDisplayItem> = LowRiskAppPickerPolicy.buildWhitelistItems(initialWhitelist)
    var selectedPackages: Set<String> = emptySet()

    val dialog = Dialog(this)
    dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
    dialog.setCanceledOnTouchOutside(true)

    val root = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply {
            setColor(Palette.BG_SURFACE)
            cornerRadius = dp(18).toFloat()
            setStroke(dp(1), Palette.BORDER_HAIRLINE)
        }
        setPadding(dp(16), dp(16), dp(16), dp(14))
    }

    val headerRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    val headerCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    val titleView = TextView(this).apply {
        text = LowRiskAppPickerPolicy.REMOVE_DIALOG_TITLE
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
    }
    val subtitleView = TextView(this).apply {
        text = "点选要从低风险免弹窗白名单移除的应用（共 ${items.size} 项）"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, dp(2), 0, 0)
    }
    headerCol.addView(titleView)
    headerCol.addView(subtitleView)

    val closeBtn = TextView(this).apply {
        text = "✕"
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
        setTextColor(Palette.TEXT_MUTED)
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 16)
        layoutParams = LinearLayout.LayoutParams(dp(32), dp(32))
        isClickable = true
        isFocusable = true
        setOnClickListener { dialog.dismiss() }
    }
    headerRow.addView(headerCol)
    headerRow.addView(closeBtn)
    root.addView(headerRow)

    root.addView(
        View(this).apply {
            setBackgroundColor(Palette.BORDER_HAIRLINE)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1),
            ).apply {
                topMargin = dp(10)
            }
        },
    )

    val listView = ListView(this).apply {
        divider = ColorDrawable(Palette.BORDER_HAIRLINE)
        dividerHeight = dp(1)
        overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            0,
            1f,
        )
    }
    root.addView(listView)

    root.addView(
        View(this).apply {
            setBackgroundColor(Palette.BORDER_HAIRLINE)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1),
            )
        },
    )

    lateinit var confirmRemoveBtn: Button

    fun updateConfirmState() {
        val count = selectedPackages.size
        confirmRemoveBtn.isEnabled = count > 0
        confirmRemoveBtn.alpha = if (count > 0) 1f else 0.5f
        confirmRemoveBtn.text = if (count > 0) "确认移除 ($count)" else "确认移除"
        subtitleView.text = if (count > 0) {
            "已选择 $count 项待移除（共 ${items.size} 项）"
        } else {
            "点选要从低风险免弹窗白名单移除的应用（共 ${items.size} 项）"
        }
    }

    class RemoveRowHolder(
        val row: LinearLayout,
        val icon: ImageView,
        val name: TextView,
        val pkg: TextView,
        val check: CheckBox,
    )

    val adapter = object : BaseAdapter() {
        override fun getCount(): Int = items.size
        override fun getItem(position: Int): WhitelistDisplayItem = items[position]
        override fun getItemId(position: Int): Long = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val holder: RemoveRowHolder
            val rowView: LinearLayout
            if (convertView == null) {
                val row = LinearLayout(this@showLowRiskRemovePickerDialog).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(4), dp(10), dp(4), dp(10))
                }
                val icon = ImageView(this@showLowRiskRemovePickerDialog).apply {
                    scaleType = ImageView.ScaleType.FIT_CENTER
                    layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply {
                        marginEnd = dp(10)
                    }
                }
                val textCol = LinearLayout(this@showLowRiskRemovePickerDialog).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = dp(8)
                    }
                }
                val name = TextView(this@showLowRiskRemovePickerDialog).apply {
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(Palette.TEXT_PRIMARY)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                }
                val pkg = TextView(this@showLowRiskRemovePickerDialog).apply {
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = Typeface.MONOSPACE
                    setTextColor(Palette.TEXT_MUTED)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    setPadding(0, dp(2), 0, 0)
                }
                textCol.addView(name)
                textCol.addView(pkg)

                val check = CheckBox(this@showLowRiskRemovePickerDialog).apply {
                    isClickable = false
                    isFocusable = false
                    buttonTintList = ColorStateList.valueOf(Palette.ERR_TEXT)
                }

                row.addView(icon)
                row.addView(textCol)
                row.addView(check)

                holder = RemoveRowHolder(row, icon, name, pkg, check)
                row.tag = holder
                rowView = row
            } else {
                rowView = convertView as LinearLayout
                holder = rowView.tag as RemoveRowHolder
            }

            val item = items[position]
            val selected = LowRiskAppPickerPolicy.isSelected(selectedPackages, item.packageName)
            holder.name.text = item.displayLabel
            holder.pkg.text = item.packageName
            holder.check.isChecked = selected
            holder.row.setBackgroundColor(if (selected) Palette.ERR_BG else Color.TRANSPARENT)
            bindAsyncAppIcon(
                scope = dialogScope,
                pm = packageManager,
                pkg = item.packageName,
                imageView = holder.icon,
                iconCache = iconCache,
                inFlightIcons = inFlightIcons,
                placeholderIcon = placeholderIcon,
            )
            return rowView
        }
    }
    listView.adapter = adapter

    listView.setOnItemClickListener { _, _, position, _ ->
        val item = items.getOrNull(position) ?: return@setOnItemClickListener
        selectedPackages = LowRiskAppPickerPolicy.toggleRemovalSelection(selectedPackages, item.packageName)
        adapter.notifyDataSetChanged()
        updateConfirmState()
    }

    val actionRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(8), 0, 0)
    }
    val cancelBtn = createSecondaryButton("取消") {
        dialog.dismiss()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    confirmRemoveBtn = createPrimaryButton("确认移除", fillColor = Palette.ERR_TEXT) {
        val result = LowRiskAppPickerPolicy.commitRemoval(
            store = lowRiskWhitelistStore,
            selectedPackages = selectedPackages,
        )
        if (result.removed.isNotEmpty()) {
            auditStore.append(
                taskId = "local-ui",
                action = "confirm.whitelist.remove",
                resultCode = ErrorCodes.OK,
                localRequiresApproval = false,
                summary = "用户在名单中点选移除低风险免弹窗白名单：${result.removed.joinToString(", ")}（剩余 ${result.updatedWhitelist.size} 项）",
            )
        }
        showToast(LowRiskAppPickerPolicy.formatBatchRemoveFeedback(result))
        refreshLowRiskWhitelistSection()
        refreshStatusViewsOnly()
        refreshAuditSection()
        dialog.dismiss()
    }.apply {
        isEnabled = false
        alpha = 0.5f
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.4f)
    }
    actionRow.addView(cancelBtn)
    actionRow.addView(confirmRemoveBtn)
    root.addView(actionRow)

    dialog.setContentView(root)
    dialog.setOnDismissListener {
        dialogScope.cancel()
        iconCache.evictAll()
        inFlightIcons.clear()
    }
    dialog.window?.apply {
        setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        val dm = resources.displayMetrics
        setLayout((dm.widthPixels * 0.92f).toInt(), (dm.heightPixels * 0.72f).toInt())
    }
    dialog.show()

    // Async enrich installed labels
    dialogScope.launch {
        val resolvedLabels = withContext(Dispatchers.IO) {
            initialWhitelist.mapNotNull { pkg ->
                resolveInstalledAppLabel(packageManager, pkg)?.let { label -> pkg to label }
            }.toMap()
        }
        items = LowRiskAppPickerPolicy.buildWhitelistItems(initialWhitelist, resolvedLabels)
        adapter.notifyDataSetChanged()
    }
}

/**
 * 低风险免弹窗白名单手动输入包名高级兜底弹窗（同时供应用选择器底部与卡片小字链接复用）。
 */
internal fun MainActivity.showManualLowRiskPackageDialog(
    allowRemove: Boolean = true,
    onWhitelistUpdated: (Set<String>) -> Unit = {},
) {
    val container = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(12), dp(20), dp(4))
    }
    val hint = TextView(this).apply {
        text = "适用于未出现在桌面启动器列表中的后台或预置应用。仍会严格执行格式、安全黑名单与系统关键应用校验。"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, 0, 0, dp(6))
    }
    val input = createStyledInput(
        hintText = "输入应用包名（如 com.example.app）",
        singleLine = true,
    )
    val errorView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.ERR_TEXT)
        setPadding(dp(2), dp(6), dp(2), 0)
        visibility = View.GONE
    }
    container.addView(hint)
    container.addView(input)
    container.addView(errorView)

    val builder = AlertDialog.Builder(this)
        .setTitle("手动输入包名（高级）")
        .setView(container)
        .setPositiveButton("添加", null)
        .setNegativeButton("取消", null)
    if (allowRemove) {
        builder.setNeutralButton("移除", null)
    }
    val alert = builder.create()

    alert.setOnShowListener {
        val addBtn = alert.getButton(AlertDialog.BUTTON_POSITIVE)
        addBtn.setOnClickListener {
            val raw = input.text?.toString().orEmpty()
            val pkg = raw.trim()
            when (val res = LowRiskAppPickerPolicy.addManualPackage(lowRiskWhitelistStore, raw)) {
                is LowRiskWhitelistMutationResult.Updated -> {
                    auditStore.append(
                        taskId = "local-ui",
                        action = "confirm.whitelist.add",
                        resultCode = ErrorCodes.OK,
                        localRequiresApproval = false,
                        summary = "用户在高级入口手动添加低风险免弹窗白名单包：$pkg（共 ${res.whitelist.size} 项）",
                    )
                    showToast("已加入低风险免弹窗白名单（当前共 ${res.whitelist.size} 项）")
                    refreshLowRiskWhitelistSection()
                    refreshStatusViewsOnly()
                    refreshAuditSection()
                    onWhitelistUpdated(res.whitelist)
                    alert.dismiss()
                }
                is LowRiskWhitelistMutationResult.Rejected -> {
                    val resultCode = if (pkg.isNotEmpty() && LowRiskConfirmWhitelistPolicy.isPermanentlyBlocked(pkg)) {
                        ErrorCodes.ERR_BLACKLISTED_PACKAGE
                    } else {
                        ErrorCodes.ERR_INVALID_PARAMS
                    }
                    auditStore.append(
                        taskId = "local-ui",
                        action = "confirm.whitelist.add",
                        resultCode = resultCode,
                        localRequiresApproval = false,
                        summary = "拒绝手动添加低风险白名单包（$pkg）：${res.reason}",
                    )
                    errorView.text = res.reason
                    errorView.visibility = View.VISIBLE
                    refreshAuditSection()
                }
            }
        }

        if (allowRemove) {
            val removeBtn = alert.getButton(AlertDialog.BUTTON_NEUTRAL)
            removeBtn?.setOnClickListener {
                val raw = input.text?.toString().orEmpty()
                val pkg = raw.trim()
                when (val res = LowRiskAppPickerPolicy.removeManualPackage(lowRiskWhitelistStore, raw)) {
                    is LowRiskWhitelistMutationResult.Updated -> {
                        auditStore.append(
                            taskId = "local-ui",
                            action = "confirm.whitelist.remove",
                            resultCode = ErrorCodes.OK,
                            localRequiresApproval = false,
                            summary = "用户在高级入口手动移除低风险免弹窗白名单包：$pkg（剩余 ${res.whitelist.size} 项）",
                        )
                        showToast("已从低风险免弹窗白名单移除 $pkg（剩余 ${res.whitelist.size} 项）")
                        refreshLowRiskWhitelistSection()
                        refreshStatusViewsOnly()
                        refreshAuditSection()
                        onWhitelistUpdated(res.whitelist)
                        alert.dismiss()
                    }
                    is LowRiskWhitelistMutationResult.Rejected -> {
                        errorView.text = res.reason
                        errorView.visibility = View.VISIBLE
                    }
                }
            }
        }
    }
    alert.show()
}

private fun MainActivity.showManualNotificationPackageDialog(
    onAdded: (Set<String>) -> Unit,
) {
    val container = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(12), dp(20), dp(4))
    }
    val hint = TextView(this).apply {
        text = "适用于未出现在桌面启动器列表中的后台应用。仍会执行格式、安全黑名单与重复校验。"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, 0, 0, dp(6))
    }
    val input = createStyledInput(
        hintText = "输入应用包名（如 com.example.app）",
        singleLine = true,
    )
    val errorView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.ERR_TEXT)
        setPadding(dp(2), dp(6), dp(2), 0)
        visibility = View.GONE
    }
    container.addView(hint)
    container.addView(input)
    container.addView(errorView)

    val alert = AlertDialog.Builder(this)
        .setTitle("手动输入包名")
        .setView(container)
        .setPositiveButton("添加", null)
        .setNegativeButton("取消", null)
        .create()

    alert.setOnShowListener {
        val addBtn = alert.getButton(AlertDialog.BUTTON_POSITIVE)
        addBtn.setOnClickListener {
            val raw = input.text?.toString().orEmpty()
            when (val res = NotificationAppPickerPolicy.addManualPackage(notificationWhitelistStore, raw)) {
                is WhitelistMutationResult.Updated -> {
                    showToast("已加入通知白名单（当前共 ${res.whitelist.size} 项）")
                    onAdded(res.whitelist)
                    alert.dismiss()
                }
                is WhitelistMutationResult.Rejected -> {
                    errorView.text = res.reason
                    errorView.visibility = View.VISIBLE
                }
            }
        }
    }
    alert.show()
}

internal fun MainActivity.createAppIconPlaceholderDrawable(): GradientDrawable = GradientDrawable().apply {
    setColor(Palette.BG_SUBTLE)
    cornerRadius = dp(8).toFloat()
    setStroke(dp(1), Palette.BORDER_HAIRLINE)
}

internal fun resolveInstalledAppLabel(pm: PackageManager, packageName: String): String? = runCatching {
    val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
    } else {
        @Suppress("DEPRECATION")
        pm.getApplicationInfo(packageName, 0)
    }
    pm.getApplicationLabel(info)?.toString()?.trim()?.takeIf { it.isNotEmpty() }
}.getOrNull()

private fun bindAsyncAppIcon(
    scope: CoroutineScope,
    pm: PackageManager,
    pkg: String,
    imageView: ImageView,
    iconCache: LruCache<String, Drawable>,
    inFlightIcons: HashMap<String, MutableList<WeakReference<ImageView>>>,
    placeholderIcon: Drawable,
) {
    imageView.tag = pkg
    val cached = iconCache.get(pkg)
    if (cached != null) {
        imageView.setImageDrawable(cached)
        return
    }
    imageView.setImageDrawable(placeholderIcon)
    val existingWaiters = inFlightIcons[pkg]
    if (existingWaiters != null) {
        existingWaiters.add(WeakReference(imageView))
        return
    }
    inFlightIcons[pkg] = mutableListOf(WeakReference(imageView))
    scope.launch {
        val loaded = withContext(Dispatchers.IO) {
            runCatching { pm.getApplicationIcon(pkg) }.getOrNull()
        }
        val waiters = inFlightIcons.remove(pkg).orEmpty()
        if (loaded != null) {
            iconCache.put(pkg, loaded)
            for (ref in waiters) {
                val target = ref.get() ?: continue
                if (target.tag == pkg) {
                    target.setImageDrawable(loaded)
                }
            }
        }
    }
}

private fun loadInstalledLaunchableApps(
    context: Context,
    currentWhitelist: Set<String>,
    classifyApp: (packageName: String, label: String, isSystem: Boolean, currentWhitelist: Set<String>) -> AppPickerEntry,
): List<AppPickerEntry> {
    val pm = context.packageManager
    val launcherIntent = Intent(Intent.ACTION_MAIN).apply {
        addCategory(Intent.CATEGORY_LAUNCHER)
    }
    val resolved = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(launcherIntent, 0)
        }
    }.getOrDefault(emptyList())

    val seen = HashSet<String>()
    val entries = mutableListOf<AppPickerEntry>()
    for (ri in resolved) {
        val pkg = ri.activityInfo?.packageName?.trim().orEmpty()
        if (pkg.isEmpty() || !seen.add(pkg.lowercase())) continue
        val appInfo = ri.activityInfo?.applicationInfo
        val isSystem = appInfo != null &&
            ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0)
        val label = runCatching { ri.loadLabel(pm)?.toString() }.getOrNull().orEmpty().ifBlank { pkg }
        entries.add(classifyApp(pkg, label, isSystem, currentWhitelist))
    }
    return entries
}
