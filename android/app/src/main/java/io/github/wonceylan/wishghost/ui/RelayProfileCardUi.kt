package io.github.wonceylan.wishghost.ui

import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import io.github.wonceylan.wishghost.config.RelayFailoverConfig
import io.github.wonceylan.wishghost.config.RelayProfile
import io.github.wonceylan.wishghost.config.RelayProfileBundle
import io.github.wonceylan.wishghost.config.RelayProfileSwitchResult
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.ExecutorForegroundService
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.RelayFailoverCoordinator
import io.github.wonceylan.wishghost.ui.MainActivity.Palette

internal enum class AddBackupStartTarget {
    PHONE_QR_OFFER,
    QR_SCAN,
}

/**
 * 中继配置卡片纯文案与状态展示规范（无 Android 依赖，便于 JVM 单测校验与脱敏约束验证）。
 */
internal object RelayProfileCardUiSpec {
    const val SECTION_TITLE = "中继配置"
    const val AUTO_FAILOVER_TITLE = "自动故障切换"
    const val ADD_BACKUP_TITLE = "未添加备用中继"
    const val ADD_BACKUP_DESC = "先展示本机二维码给大脑端生成备用中继回程码，再扫码追加第二档，原有配置不会被覆盖。"
    const val ADD_BACKUP_BUTTON = "扫码添加备用中继"
    val ADD_BACKUP_START_TARGET: AddBackupStartTarget = AddBackupStartTarget.PHONE_QR_OFFER
    const val EMPTY_HINT = "尚未导入中继配置，请使用下方「一键扫码配对」完成首次配对。"
    const val ACTIVE_TAG = "当前"
    const val SWITCH_ACTION_TAG = "点选切换"

    fun countBadgeText(profileCount: Int): String = when {
        profileCount <= 0 -> "未配对"
        profileCount == 1 -> "单中继 1/2"
        else -> "双中继 ${profileCount}/${RelayProfileBundle.MAX_PROFILES}"
    }

    fun formatSlotSubtitle(profile: RelayProfile): String {
        val tlsLabel = if (!profile.tlsCaPem.isNullOrBlank()) "自签CA钉扎" else "系统TLS"
        return "${profile.hostSummary()} · $tlsLabel"
    }

    fun formatAutoFailoverSubtitle(enabled: Boolean, profileCount: Int): String {
        val thresholdSec = RelayFailoverConfig.DEFAULT_DISCONNECT_DURATION_MS / 1000L
        return when {
            !enabled ->
                "默认关闭（零开销）；开启后连续失败 ${RelayFailoverConfig.DEFAULT_CONSECUTIVE_FAILURES} 次或断连满 ${thresholdSec}s 自动切至备用并通知"
            profileCount >= RelayProfileBundle.MAX_PROFILES ->
                "已开启 · 主用异常达阈值后自动切至备用并推送本地通知（含冷却防抖）"
            else ->
                "已开启 · 添加备用中继后自动生效"
        }
    }

    fun shouldShowAddBackupHint(profileCount: Int): Boolean = profileCount == 1

    fun formatOverviewPairingSummary(bundle: RelayProfileBundle?): String {
        if (bundle == null) {
            return "当前配对：尚未导入配对配置（点击前往扫码配对 / 旧 JSON 导入）  ›"
        }
        val active = bundle.activeProfile()
        val backup = bundle.backupProfile()
        val backupPart = if (backup != null) {
            "备用：${backup.name}"
        } else {
            "备用：未配置"
        }
        return "当前中继 [#${bundle.activeIndex + 1}] ${active.name} (${active.hostSummary()}) · $backupPart  ›"
    }
}

internal data class RelayProfileCardViews(
    val countBadgeView: TextView,
    val profilesContainer: LinearLayout,
    val singleBackupHintContainer: LinearLayout,
    val autoFailoverRow: LinearLayout,
    val autoFailoverDescView: TextView,
    val autoFailoverSwitch: Switch,
    var lastRenderedSignature: String? = null,
)

internal fun MainActivity.buildRelayProfileCard(): LinearLayout {
    val card = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply {
            setColor(Palette.BG_SURFACE)
            cornerRadius = dp(16).toFloat()
            setStroke(dp(1), Palette.BORDER_HAIRLINE)
        }
        elevation = dp(1).toFloat()
        val p = dp(16)
        setPadding(p, p, p, p)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            bottomMargin = dp(12)
        }
    }

    // 卡片顶栏：标题 + 档位计数胶囊
    val headerRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, 0, 0, dp(10))
    }
    val titleView = TextView(this).apply {
        text = RelayProfileCardUiSpec.SECTION_TITLE
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    val countBadgeView = TextView(this).apply {
        text = RelayProfileCardUiSpec.countBadgeText(0)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
        setTypeface(null, Typeface.BOLD)
        setPadding(dp(9), dp(3), dp(9), dp(3))
        background = createPillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 20)
        setTextColor(Palette.NEUTRAL_TEXT)
    }
    headerRow.addView(titleView)
    headerRow.addView(countBadgeView)
    card.addView(headerRow)

    // 中继档位列表容器（动态渲染 0 / 1 / 2 档）
    val profilesContainer = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
    }
    card.addView(profilesContainer)

    // 单档时扫码添加备用中继引导区
    val singleBackupHintContainer = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(8)
        }
        visibility = View.GONE
    }
    singleBackupHintContainer.addView(
        TextView(this).apply {
            text = RelayProfileCardUiSpec.ADD_BACKUP_TITLE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
        },
    )
    singleBackupHintContainer.addView(
        TextView(this).apply {
            text = RelayProfileCardUiSpec.ADD_BACKUP_DESC
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(2), 0, dp(2))
        },
    )
    val addBackupBtn: Button = createSecondaryButton(RelayProfileCardUiSpec.ADD_BACKUP_BUTTON) {
        when (RelayProfileCardUiSpec.ADD_BACKUP_START_TARGET) {
            AddBackupStartTarget.PHONE_QR_OFFER -> openPhoneQrOfferPage()
            AddBackupStartTarget.QR_SCAN -> openQrScanPage()
        }
    }
    singleBackupHintContainer.addView(addBackupBtn)
    card.addView(singleBackupHintContainer)

    // 自动故障切换开关行（默认关）
    val autoFailoverRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(10)
        }
    }
    val failoverTextCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(10)
        }
    }
    failoverTextCol.addView(
        TextView(this).apply {
            text = RelayProfileCardUiSpec.AUTO_FAILOVER_TITLE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
        },
    )
    val autoFailoverDescView = TextView(this).apply {
        text = RelayProfileCardUiSpec.formatAutoFailoverSubtitle(enabled = false, profileCount = 0)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, dp(2), 0, 0)
    }
    failoverTextCol.addView(autoFailoverDescView)

    val autoFailoverSwitch = createStyledSwitch(Palette.BRAND).apply {
        contentDescription = RelayProfileCardUiSpec.AUTO_FAILOVER_TITLE
        isChecked = configStore.isAutoFailoverEnabled()
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressAutoFailoverListener) return@setOnCheckedChangeListener
            onAutoFailoverToggled(isChecked)
        }
    }
    autoFailoverRow.addView(failoverTextCol)
    autoFailoverRow.addView(autoFailoverSwitch)
    card.addView(autoFailoverRow)

    relayProfileCardViews = RelayProfileCardViews(
        countBadgeView = countBadgeView,
        profilesContainer = profilesContainer,
        singleBackupHintContainer = singleBackupHintContainer,
        autoFailoverRow = autoFailoverRow,
        autoFailoverDescView = autoFailoverDescView,
        autoFailoverSwitch = autoFailoverSwitch,
    )
    refreshRelayProfileCard()
    return card
}

private fun MainActivity.buildRelayProfileOptionRow(
    index: Int,
    profile: RelayProfile,
    isActive: Boolean,
    hasBottomMargin: Boolean,
): View {
    val bgDrawable = if (isActive) {
        createPillDrawable(Palette.BRAND_SOFT, Palette.BRAND_BORDER, 12)
    } else {
        createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
    }
    val rowBg = RippleDrawable(
        ColorStateList.valueOf(Color.parseColor("#182563EB")),
        bgDrawable,
        bgDrawable,
    )

    val row = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = rowBg
        setPadding(dp(12), dp(11), dp(12), dp(11))
        isClickable = true
        isFocusable = true
        setOnClickListener { onRelayProfileSelected(index) }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            if (hasBottomMargin) bottomMargin = dp(8)
        }
    }

    // 左侧极简选中圆点
    val radioOuter = LinearLayout(this).apply {
        gravity = Gravity.CENTER
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(if (isActive) Palette.BRAND else Color.TRANSPARENT)
            setStroke(dp(1), if (isActive) Palette.BRAND else Palette.BORDER_INPUT)
        }
        layoutParams = LinearLayout.LayoutParams(dp(16), dp(16)).apply {
            marginEnd = dp(10)
        }
    }
    if (isActive) {
        radioOuter.addView(
            View(this).apply {
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.WHITE)
                }
                layoutParams = LinearLayout.LayoutParams(dp(6), dp(6))
            },
        )
    }

    val textCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    textCol.addView(
        TextView(this).apply {
            text = profile.name
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(if (isActive) Palette.BRAND_DARK else Palette.TEXT_PRIMARY)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        },
    )
    textCol.addView(
        TextView(this).apply {
            text = RelayProfileCardUiSpec.formatSlotSubtitle(profile)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTextColor(Palette.TEXT_MUTED)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setPadding(0, dp(2), 0, 0)
        },
    )

    val trailingTag = TextView(this).apply {
        text = if (isActive) RelayProfileCardUiSpec.ACTIVE_TAG else RelayProfileCardUiSpec.SWITCH_ACTION_TAG
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
        setTypeface(null, if (isActive) Typeface.BOLD else Typeface.NORMAL)
        setPadding(dp(8), dp(3), dp(8), dp(3))
        if (isActive) {
            background = createPillDrawable(Palette.BG_SURFACE, Palette.BRAND_BORDER, 10)
            setTextColor(Palette.BRAND_DARK)
        } else {
            background = createPillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 10)
            setTextColor(Palette.TEXT_MUTED)
        }
    }

    row.addView(radioOuter)
    row.addView(textCol)
    row.addView(trailingTag)
    return row
}

internal fun MainActivity.onRelayProfileSelected(index: Int) {
    val bundle = configStore.loadBundle()
    if (bundle == null || index !in bundle.profiles.indices) {
        showToast("未找到目标中继配置档")
        refreshRelayProfileCard()
        return
    }
    if (bundle.activeIndex == index) {
        showToast("当前已使用「${bundle.activeProfile().name}」")
        return
    }

    val targetName = bundle.profiles[index].name
    val serviceRunning = ExecutorRuntimeState.isForegroundServiceRunning.value
    if (serviceRunning) {
        runCatching {
            ExecutorForegroundService.switchRelayProfile(this, index)
            showToast("正在切换至「$targetName」并重连...")
        }.onFailure { err ->
            showToast("触发中继切换失败：${err.message ?: err.javaClass.simpleName}")
        }
        return
    }

    // 前台服务未运行时，本地直接落盘并更新运行态；若未停用则顺带启动连接服务
    when (val res = configStore.switchToProfile(index)) {
        is RelayProfileSwitchResult.Switched -> {
            val autoEnabled = configStore.isAutoFailoverEnabled()
            ExecutorRuntimeState.syncRelayProfilesFromBundle(res.bundle, autoEnabled)
            auditStore.append(
                taskId = "local-ui",
                action = RelayFailoverCoordinator.AUDIT_ACTION_MANUAL_SWITCH,
                resultCode = ErrorCodes.OK,
                localRequiresApproval = false,
                summary = "手动切换中继（source=local_ui）：" +
                    "[#${res.fromIndex + 1}] ${res.fromProfile.name}(${res.fromProfile.hostSummary()}) -> " +
                    "[#${res.toIndex + 1}] ${res.toProfile.name}(${res.toProfile.hostSummary()})",
            )
            if (!configStore.isPaused()) {
                runCatching { ExecutorForegroundService.startOrRefresh(this) }
                showToast("已切换至「${res.toProfile.name}」并启动连接")
            } else {
                showToast("已切换至「${res.toProfile.name}」（当前处于一键停用，恢复后生效）")
            }
        }
        is RelayProfileSwitchResult.AlreadyActive -> {
            showToast("当前已使用「${res.profile.name}」")
        }
        is RelayProfileSwitchResult.Rejected -> {
            showToast(res.detailZh)
        }
    }
    refreshAllUi()
}

internal fun MainActivity.onAutoFailoverToggled(enabled: Boolean) {
    configStore.setAutoFailoverEnabled(enabled)
    ExecutorRuntimeState.setAutoFailoverEnabled(enabled)
    auditStore.append(
        taskId = "local-ui",
        action = RelayFailoverCoordinator.AUDIT_ACTION_FAILOVER_TOGGLE,
        resultCode = ErrorCodes.OK,
        localRequiresApproval = false,
        summary = if (enabled) {
            "用户在控制台开启中继自动故障切换（OFF->ON）"
        } else {
            "用户在控制台关闭中继自动故障切换（ON->OFF，零开销跳过）"
        },
    )
    if (ExecutorRuntimeState.isForegroundServiceRunning.value) {
        runCatching { ExecutorForegroundService.syncRelayFailoverSetting(this) }
    }
    val profileCount = configStore.listProfiles().size
    showToast(
        when {
            !enabled -> "已关闭自动故障切换"
            profileCount >= RelayProfileBundle.MAX_PROFILES -> "已开启自动故障切换"
            else -> "已开启自动故障切换（添加备用中继后自动生效）"
        },
    )
    refreshRelayProfileCard()
    refreshAuditSection()
}

internal fun MainActivity.refreshRelayProfileCard() {
    val views = relayProfileCardViews ?: return
    val bundle = configStore.loadBundle()
    val autoEnabled = configStore.isAutoFailoverEnabled()
    val profileCount = bundle?.profiles?.size ?: 0

    // 同步状态胶囊
    views.countBadgeView.text = RelayProfileCardUiSpec.countBadgeText(profileCount)
    when {
        profileCount >= RelayProfileBundle.MAX_PROFILES -> {
            views.countBadgeView.background = createPillDrawable(Palette.OK_BG, Palette.OK_BORDER, 20)
            views.countBadgeView.setTextColor(Palette.OK_TEXT)
        }
        profileCount == 1 -> {
            views.countBadgeView.background = createPillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 20)
            views.countBadgeView.setTextColor(Palette.WARN_TEXT)
        }
        else -> {
            views.countBadgeView.background = createPillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 20)
            views.countBadgeView.setTextColor(Palette.NEUTRAL_TEXT)
        }
    }

    // 仅在档位列表或当前选中索引变化时重建子项，避免状态刷新时抖动点击态
    val signature = buildString {
        append(bundle?.activeIndex ?: -1)
        append('|')
        bundle?.profiles?.forEachIndexed { idx, p ->
            append(idx).append(':').append(p.name).append('@').append(p.hostSummary())
                .append('#').append(!p.tlsCaPem.isNullOrBlank()).append(';')
        }
    }
    if (views.lastRenderedSignature != signature) {
        views.lastRenderedSignature = signature
        views.profilesContainer.removeAllViews()
        if (bundle == null || bundle.profiles.isEmpty()) {
            views.profilesContainer.addView(
                TextView(this).apply {
                    text = RelayProfileCardUiSpec.EMPTY_HINT
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    setTextColor(Palette.TEXT_MUTED)
                    background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                },
            )
        } else {
            bundle.profiles.forEachIndexed { idx, profile ->
                views.profilesContainer.addView(
                    buildRelayProfileOptionRow(
                        index = idx,
                        profile = profile,
                        isActive = idx == bundle.activeIndex,
                        hasBottomMargin = idx < bundle.profiles.lastIndex,
                    ),
                )
            }
        }
    }

    // 单档提示扫码添加备用中继
    views.singleBackupHintContainer.visibility =
        if (RelayProfileCardUiSpec.shouldShowAddBackupHint(profileCount)) View.VISIBLE else View.GONE

    // 自动故障切换开关与说明
    suppressAutoFailoverListener = true
    try {
        if (views.autoFailoverSwitch.isChecked != autoEnabled) {
            views.autoFailoverSwitch.isChecked = autoEnabled
        }
    } finally {
        suppressAutoFailoverListener = false
    }
    views.autoFailoverDescView.text =
        RelayProfileCardUiSpec.formatAutoFailoverSubtitle(autoEnabled, profileCount)
    views.autoFailoverRow.background = if (autoEnabled && profileCount >= RelayProfileBundle.MAX_PROFILES) {
        createPillDrawable(Palette.BRAND_SOFT, Palette.BRAND_BORDER, 12)
    } else {
        createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
    }
}
