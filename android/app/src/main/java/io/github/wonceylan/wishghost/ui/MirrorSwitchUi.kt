package io.github.wonceylan.wishghost.ui

import android.app.AlertDialog
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.net.Uri
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import io.github.wonceylan.wishghost.mirror.MirrorFloatingWindowManager
import io.github.wonceylan.wishghost.mirror.MirrorOverlayRenderMode
import io.github.wonceylan.wishghost.mirror.MirrorRuntimePhase
import io.github.wonceylan.wishghost.mirror.MirrorSwitchPolicy
import io.github.wonceylan.wishghost.mirror.MirrorSwitchState
import io.github.wonceylan.wishghost.mirror.OverlayPermissionGuideSpec
import io.github.wonceylan.wishghost.mirror.OverlayPermissionStatus
import io.github.wonceylan.wishghost.service.ExecutorForegroundService
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.ui.MainActivity.Palette

/**
 * 围观镜像开关卡片纯文案与状态展示规范（便于 JVM 单测校验）。
 */
internal object MirrorSwitchUiSpec {
    const val SECTION_TITLE = "围观镜像"
    const val SWITCH_TITLE = "围观镜像（仅虚拟副屏）"
    const val SWITCH_DESCRIPTION =
        "开启后在手机主屏以悬浮窗本机直显虚拟副屏画面（可选同时加密推流），主屏永不镜像，默认 30 分钟自动关；仅限本人在此手动拨动，智能体与远程指令无法开启。"
    const val OVERLAY_CHANNEL_TITLE = "手机主屏悬浮窗（本机直显，默认开）"
    const val OVERLAY_CHANNEL_DESC = "不走中继、零流量、可拖动/缩放/最小化/关闭，只看不转发触摸"
    const val RELAY_CHANNEL_TITLE = "远端 H.264 加密推流（经盲中继，默认关）"
    const val RELAY_CHANNEL_DESC = "按需勾开供远端观看，与悬浮窗可独立或同时运行"
    const val AUTO_OFF_LABEL = "自动关闭时长"
    const val NEVER_AUTO_OFF_WARNING_TITLE = "「永不自动关」风险提示"
    const val NEVER_AUTO_OFF_WARNING_MESSAGE =
        "选择「永不」后，围观镜像将持续运行直到您手动关闭：\n" +
            "• 持续渲染/推流会耗电（若开启远端推流还会耗流量）；\n" +
            "• 通知栏常驻标识和关闭按钮仍在，可随时手动关；\n" +
            "• 远程/智能体仍硬拒绝，开不了也改不了这个设置。"
    const val NEVER_AUTO_OFF_CONFIRM_BUTTON = "确认设为永不"
    const val NEVER_AUTO_OFF_CANCEL_BUTTON = "取消"

    val autoOffPresetsMinutes: List<Int> = MirrorSwitchPolicy.ALLOWED_AUTO_OFF_MINUTES

    fun presetButtonLabel(minutes: Int): String = MirrorSwitchPolicy.formatAutoOffPresetZh(minutes)

    fun formatOverlayPermissionLine(
        permissionStatus: OverlayPermissionStatus,
        switchEnabled: Boolean,
    ): String = OverlayPermissionGuideSpec.statusLine(permissionStatus, switchEnabled)

    fun formatStatusLine(state: MirrorSwitchState, nowMs: Long): String {
        if (!state.enabled) {
            return "当前状态：已关闭（零开销，不创建悬浮窗、编码器、EGL 或后台线程）"
        }
        val remain = if (MirrorSwitchPolicy.isNeverAutoOff(state.autoOffMinutes)) {
            MirrorSwitchPolicy.AUTO_OFF_NEVER_LABEL_ZH
        } else {
            MirrorSwitchPolicy.formatRemainingTimeZh(
                MirrorSwitchPolicy.remainingMs(nowMs, state.autoOffDeadlineMs),
            )
        }
        val elapsed = MirrorSwitchPolicy.formatElapsedTimeZh(
            MirrorSwitchPolicy.elapsedMs(nowMs, state.enabledAtMs),
        )
        val phaseDetail = when (state.runtimePhase) {
            MirrorRuntimePhase.RUNNING -> {
                val id = state.activeDisplayId
                val modeTag = when {
                    state.overlayEnabled && state.relayPushEnabled -> "悬浮窗+远端推流"
                    state.overlayEnabled -> when (state.overlayRenderMode) {
                        MirrorOverlayRenderMode.DIRECT_GL_TEE -> "主屏悬浮窗直显"
                        MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE -> "主屏悬浮窗本地解码"
                        MirrorOverlayRenderMode.NONE -> "主屏悬浮窗"
                    }
                    else -> "远端推流"
                }
                if (id != null && id > 0) "正在镜像虚拟副屏 #$id（$modeTag）" else "正在镜像虚拟副屏（$modeTag）"
            }
            MirrorRuntimePhase.PAUSED -> {
                val id = state.activeDisplayId
                if (id != null && id > 0) "虚拟副屏 #$id 已暂停镜像（虚拟屏仍在运行）" else "已暂停镜像（虚拟副屏仍在运行）"
            }
            MirrorRuntimePhase.WAITING_FOR_DISPLAY -> {
                if (state.overlayEnabled && state.overlayPermissionGranted == false && !state.relayPushEnabled) {
                    "未授予悬浮窗权限，主屏悬浮窗暂不可显示"
                } else {
                    "等待虚拟副屏创建后自动生效"
                }
            }
            MirrorRuntimePhase.ERROR -> {
                val err = state.lastError?.takeIf { it.isNotBlank() } ?: "后端暂未接线"
                "暂未启动（$err）"
            }
            MirrorRuntimePhase.OFF -> "准备中"
        }
        return "围观镜像已开启 · $phaseDetail · $elapsed · $remain"
    }
}

internal data class MirrorSwitchCardViews(
    val rowView: LinearLayout,
    val toggle: Switch,
    val statusView: TextView,
    val overlayPermBox: LinearLayout,
    val overlayPermStatusView: TextView,
    val overlayPermButton: Button,
    val overlayChannelToggle: Switch,
    val relayChannelToggle: Switch,
    val presetButtons: Map<Int, TextView>,
    val neverWarningView: TextView,
)

internal fun MainActivity.buildMirrorSwitchCard(): LinearLayout {
    val card = createCard(MirrorSwitchUiSpec.SECTION_TITLE)

    val row = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        )
    }

    val textCol = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(10)
        }
    }
    textCol.addView(
        TextView(this).apply {
            text = MirrorSwitchUiSpec.SWITCH_TITLE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
        },
    )
    textCol.addView(
        TextView(this).apply {
            text = MirrorSwitchUiSpec.SWITCH_DESCRIPTION
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(2), 0, 0)
        },
    )

    val toggle = createStyledSwitch(Palette.BRAND).apply {
        contentDescription = MirrorSwitchUiSpec.SWITCH_TITLE
        isChecked = mirrorSwitchStore.isEnabled()
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressMirrorSwitchListener) return@setOnCheckedChangeListener
            onMirrorSwitchToggled(isChecked)
        }
    }
    row.addView(textCol)
    row.addView(toggle)
    card.addView(row)

    val statusView = createInfoLine().apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(dp(2), dp(8), dp(2), dp(6))
    }
    card.addView(statusView)

    // 悬浮窗权限状态与显式引导入口（绝不偷偷申请、未授权时状态明确）
    val overlayPermBox = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            bottomMargin = dp(8)
        }
    }
    val overlayPermStatusView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.TEXT_MUTED)
    }
    val overlayPermButton = createSecondaryButton(OverlayPermissionGuideSpec.BUTTON_GRANT_PERMISSION) {
        showOverlayPermissionGuideDialog()
    }
    overlayPermBox.addView(overlayPermStatusView)
    overlayPermBox.addView(overlayPermButton)
    card.addView(overlayPermBox)

    // 通道选择：主屏悬浮窗（默认开） / 远端 H.264 加密推流（默认关），可独立或同时开启
    val currentSnap = mirrorSwitchStore.loadSnapshot()
    val overlayChannelToggle = createStyledSwitch(Palette.BRAND).apply {
        contentDescription = MirrorSwitchUiSpec.OVERLAY_CHANNEL_TITLE
        isChecked = currentSnap.overlayEnabled
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressMirrorSwitchListener) return@setOnCheckedChangeListener
            onMirrorChannelToggled(overlayEnabled = isChecked, relayPushEnabled = null)
        }
    }
    val relayChannelToggle = createStyledSwitch(Palette.BRAND).apply {
        contentDescription = MirrorSwitchUiSpec.RELAY_CHANNEL_TITLE
        isChecked = currentSnap.relayPushEnabled
        setOnCheckedChangeListener { _, isChecked ->
            if (suppressMirrorSwitchListener) return@setOnCheckedChangeListener
            onMirrorChannelToggled(overlayEnabled = null, relayPushEnabled = isChecked)
        }
    }
    card.addView(
        buildChannelRow(
            title = MirrorSwitchUiSpec.OVERLAY_CHANNEL_TITLE,
            desc = MirrorSwitchUiSpec.OVERLAY_CHANNEL_DESC,
            toggle = overlayChannelToggle,
        ),
    )
    card.addView(
        buildChannelRow(
            title = MirrorSwitchUiSpec.RELAY_CHANNEL_TITLE,
            desc = MirrorSwitchUiSpec.RELAY_CHANNEL_DESC,
            toggle = relayChannelToggle,
        ),
    )

    card.addView(
        TextView(this).apply {
            text = "${MirrorSwitchUiSpec.AUTO_OFF_LABEL}："
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Palette.TEXT_BODY)
            setPadding(dp(2), dp(2), dp(2), dp(6))
        },
    )

    val presetRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, 0, 0, 0)
    }

    val presetButtons = linkedMapOf<Int, TextView>()
    MirrorSwitchUiSpec.autoOffPresetsMinutes.forEachIndexed { idx, minutes ->
        val btn = TextView(this).apply {
            text = MirrorSwitchUiSpec.presetButtonLabel(minutes)
            gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(11), dp(6), dp(11), dp(6))
            isClickable = true
            isFocusable = true
            setOnClickListener {
                if (MirrorSwitchPolicy.isNeverAutoOff(minutes) &&
                    !MirrorSwitchPolicy.isNeverAutoOff(mirrorSwitchStore.getAutoOffMinutes())
                ) {
                    AlertDialog.Builder(this@buildMirrorSwitchCard)
                        .setTitle(MirrorSwitchUiSpec.NEVER_AUTO_OFF_WARNING_TITLE)
                        .setMessage(MirrorSwitchUiSpec.NEVER_AUTO_OFF_WARNING_MESSAGE)
                        .setPositiveButton(MirrorSwitchUiSpec.NEVER_AUTO_OFF_CONFIRM_BUTTON) { _, _ ->
                            onMirrorAutoOffPresetSelected(minutes)
                        }
                        .setNegativeButton(MirrorSwitchUiSpec.NEVER_AUTO_OFF_CANCEL_BUTTON, null)
                        .show()
                } else {
                    onMirrorAutoOffPresetSelected(minutes)
                }
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                if (idx < MirrorSwitchUiSpec.autoOffPresetsMinutes.lastIndex) {
                    marginEnd = dp(6)
                }
            }
        }
        presetButtons[minutes] = btn
        presetRow.addView(btn)
    }
    card.addView(presetRow)

    val neverWarningView = TextView(this).apply {
        text = "${MirrorSwitchUiSpec.NEVER_AUTO_OFF_WARNING_TITLE}\n${MirrorSwitchUiSpec.NEVER_AUTO_OFF_WARNING_MESSAGE}"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.WARN_TEXT)
        background = createPillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 10)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(8)
        }
        visibility = View.GONE
    }
    card.addView(neverWarningView)

    mirrorSwitchCardViews = MirrorSwitchCardViews(
        rowView = row,
        toggle = toggle,
        statusView = statusView,
        overlayPermBox = overlayPermBox,
        overlayPermStatusView = overlayPermStatusView,
        overlayPermButton = overlayPermButton,
        overlayChannelToggle = overlayChannelToggle,
        relayChannelToggle = relayChannelToggle,
        presetButtons = presetButtons,
        neverWarningView = neverWarningView,
    )
    refreshMirrorSwitchCard()
    return card
}

private fun MainActivity.buildChannelRow(
    title: String,
    desc: String,
    toggle: Switch,
): LinearLayout {
    val row = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            bottomMargin = dp(6)
        }
    }
    val col = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(8)
        }
    }
    col.addView(
        TextView(this).apply {
            text = title
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
        },
    )
    col.addView(
        TextView(this).apply {
            text = desc
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, dp(2), 0, 0)
        },
    )
    row.addView(col)
    row.addView(toggle)
    return row
}

internal fun MainActivity.showOverlayPermissionGuideDialog() {
    val granted = MirrorFloatingWindowManager.hasOverlayPermission(this)
    val message = buildString {
        appendLine(OverlayPermissionGuideSpec.WHY_NEEDED_TITLE)
        appendLine(OverlayPermissionGuideSpec.WHY_NEEDED_BODY)
        appendLine()
        appendLine(OverlayPermissionGuideSpec.HOW_TO_ENABLE_TITLE)
        append(OverlayPermissionGuideSpec.HOW_TO_ENABLE_BODY)
        if (granted) {
            append("\n\n当前状态：已授予悬浮窗权限，无需重复开启。")
        }
    }
    AlertDialog.Builder(this)
        .setTitle(OverlayPermissionGuideSpec.PERMISSION_TITLE)
        .setMessage(message)
        .setPositiveButton(OverlayPermissionGuideSpec.ACTION_OPEN_SETTINGS) { _, _ ->
            openOverlayPermissionSettingsSafely()
        }
        .setNegativeButton(OverlayPermissionGuideSpec.ACTION_CANCEL, null)
        .show()
}

internal fun MainActivity.openOverlayPermissionSettingsSafely() {
    val packageUri = Uri.parse("package:$packageName")
    val candidates = listOf(
        Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, packageUri),
        Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION),
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri),
    )
    for (intent in candidates) {
        val launched = runCatching {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(intent)
            true
        }.getOrDefault(false)
        if (launched) return
    }
    showToast("无法自动打开系统悬浮窗设置，请在系统设置 -> 应用权限 -> WishGhost 中手动开启「显示在其他应用上层」")
}

internal fun MainActivity.onMirrorChannelToggled(
    overlayEnabled: Boolean?,
    relayPushEnabled: Boolean?,
) {
    val current = mirrorSwitchStore.loadSnapshot()
    val nextOverlay = overlayEnabled ?: current.overlayEnabled
    val nextRelay = relayPushEnabled ?: current.relayPushEnabled
    if (!nextOverlay && !nextRelay) {
        showToast("至少需保留「主屏悬浮窗」或「远端推流」中的一项")
        refreshMirrorSwitchCard()
        return
    }
    val next = mirrorSwitchStore.saveChannelPreferences(
        overlayEnabled = nextOverlay,
        relayPushEnabled = nextRelay,
        source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    )
    ExecutorRuntimeState.setMirrorState(
        MirrorSwitchPolicy.mergePersistedIntoRuntime(
            ExecutorRuntimeState.mirrorState.value,
            next,
        ),
    )
    runCatching {
        if (ExecutorRuntimeState.isForegroundServiceRunning.value) {
            ExecutorForegroundService.sendMirrorSync(this)
        }
    }
    refreshMirrorSwitchCard()
}

internal fun MainActivity.onMirrorSwitchToggled(enabled: Boolean) {
    val nowMs = System.currentTimeMillis()
    val current = mirrorSwitchStore.loadSnapshot()
    val next = if (enabled) {
        val deadlineMs = MirrorSwitchPolicy.computeDeadlineMs(nowMs, current.autoOffMinutes)
        mirrorSwitchStore.saveEnabled(
            enabled = true,
            enabledAtMs = nowMs,
            autoOffDeadlineMs = deadlineMs,
            autoOffMinutes = current.autoOffMinutes,
            source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
        )
    } else {
        mirrorSwitchStore.saveEnabled(
            enabled = false,
            enabledAtMs = null,
            autoOffDeadlineMs = null,
            autoOffMinutes = current.autoOffMinutes,
            source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
        )
    }
    ExecutorRuntimeState.setMirrorState(next)
    runCatching {
        if (enabled) {
            ExecutorForegroundService.sendMirrorEnable(this)
        } else {
            ExecutorForegroundService.sendMirrorDisable(this, MirrorSwitchPolicy.STOP_REASON_MANUAL)
        }
    }
    showToast(
        if (enabled) {
            val permMissing = next.overlayEnabled && !MirrorFloatingWindowManager.hasOverlayPermission(this)
            if (permMissing && !next.relayPushEnabled) {
                "围观镜像已开启，但尚未授予悬浮窗权限：请点击「前往开启悬浮窗权限」授权后显示小窗"
            } else if (MirrorSwitchPolicy.isNeverAutoOff(next.autoOffMinutes)) {
                "围观镜像已开启（永不自动关，仅限虚拟副屏，请留意耗电）"
            } else {
                "围观镜像已开启（${next.autoOffMinutes} 分钟自动关，仅限虚拟副屏）"
            }
        } else {
            "围观镜像已关闭"
        },
    )
    refreshMirrorSwitchCard()
}

internal fun MainActivity.onMirrorAutoOffPresetSelected(minutes: Int) {
    val nowMs = System.currentTimeMillis()
    val current = mirrorSwitchStore.loadSnapshot()
    val newDeadlineMs = if (current.enabled) {
        val baseMs = if (MirrorSwitchPolicy.isNeverAutoOff(current.autoOffMinutes)) {
            nowMs
        } else {
            current.enabledAtMs ?: nowMs
        }
        MirrorSwitchPolicy.computeDeadlineMs(baseMs, minutes)
    } else {
        null
    }
    val next = mirrorSwitchStore.saveAutoOffMinutes(
        minutes = minutes,
        newDeadlineMs = newDeadlineMs,
        source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    )
    ExecutorRuntimeState.setMirrorState(
        MirrorSwitchPolicy.mergePersistedIntoRuntime(
            ExecutorRuntimeState.mirrorState.value,
            next,
        ),
    )
    runCatching {
        if (ExecutorRuntimeState.isForegroundServiceRunning.value) {
            ExecutorForegroundService.sendMirrorSync(this)
        }
    }
    showToast(
        if (MirrorSwitchPolicy.isNeverAutoOff(minutes)) {
            "自动关闭时长已设为永不（请留意耗电与流量）"
        } else {
            "自动关闭时长已设为 ${minutes} 分钟"
        },
    )
    refreshMirrorSwitchCard()
}

internal fun MainActivity.refreshMirrorSwitchCard() {
    val views = mirrorSwitchCardViews ?: return
    val hasOverlayPerm = MirrorFloatingWindowManager.hasOverlayPermission(this)
    val permStatus = if (hasOverlayPerm) OverlayPermissionStatus.GRANTED else OverlayPermissionStatus.DENIED
    val runtime = ExecutorRuntimeState.mirrorState.value
    val persisted = mirrorSwitchStore.loadSnapshot()
    val state = (
        if (runtime.enabled == persisted.enabled &&
            runtime.autoOffMinutes == persisted.autoOffMinutes &&
            runtime.overlayEnabled == persisted.overlayEnabled &&
            runtime.relayPushEnabled == persisted.relayPushEnabled
        ) {
            runtime
        } else {
            MirrorSwitchPolicy.mergePersistedIntoRuntime(runtime, persisted)
        }
        ).copy(overlayPermissionGranted = hasOverlayPerm)

    suppressMirrorSwitchListener = true
    try {
        if (views.toggle.isChecked != state.enabled) {
            views.toggle.isChecked = state.enabled
        }
        if (views.overlayChannelToggle.isChecked != state.overlayEnabled) {
            views.overlayChannelToggle.isChecked = state.overlayEnabled
        }
        if (views.relayChannelToggle.isChecked != state.relayPushEnabled) {
            views.relayChannelToggle.isChecked = state.relayPushEnabled
        }
    } finally {
        suppressMirrorSwitchListener = false
    }

    views.rowView.background = if (state.enabled) {
        createPillDrawable(Palette.BRAND_SOFT, Palette.BRAND_BORDER, 12)
    } else {
        createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
    }

    views.statusView.text = MirrorSwitchUiSpec.formatStatusLine(state, System.currentTimeMillis())
    views.statusView.setTextColor(
        when {
            !state.enabled -> Palette.TEXT_MUTED
            state.runtimePhase == MirrorRuntimePhase.ERROR -> Palette.WARN_TEXT
            state.overlayEnabled && !hasOverlayPerm && !state.relayPushEnabled -> Palette.WARN_TEXT
            else -> Palette.BRAND_DARK
        },
    )

    views.overlayPermStatusView.text = MirrorSwitchUiSpec.formatOverlayPermissionLine(permStatus, state.enabled)
    views.overlayPermStatusView.setTextColor(
        if (hasOverlayPerm) Palette.OK_TEXT else Palette.WARN_TEXT,
    )
    views.overlayPermBox.background = if (hasOverlayPerm) {
        createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
    } else {
        createPillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 10)
    }
    views.overlayPermButton.text = if (hasOverlayPerm) {
        OverlayPermissionGuideSpec.BUTTON_PERMISSION_GRANTED
    } else {
        OverlayPermissionGuideSpec.BUTTON_GRANT_PERMISSION
    }

    views.presetButtons.forEach { (minutes, btn) ->
        val selected = state.autoOffMinutes == minutes
        if (selected) {
            btn.background = createPillDrawable(Palette.BRAND, Palette.BRAND, 16)
            btn.setTextColor(ColorStateList.valueOf(android.graphics.Color.WHITE))
        } else {
            btn.background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_INPUT, 16)
            btn.setTextColor(ColorStateList.valueOf(Palette.TEXT_BODY))
        }
    }

    views.neverWarningView.visibility = if (MirrorSwitchPolicy.isNeverAutoOff(state.autoOffMinutes)) {
        View.VISIBLE
    } else {
        View.GONE
    }
}
