package io.github.wonceylan.wishghost.ui

import android.app.AlertDialog
import android.graphics.Color
import android.graphics.Typeface
import android.util.TypedValue
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch
import io.github.wonceylan.wishghost.guard.WipeArmStateManager
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.ui.MainActivity.Palette

internal object HighRiskSwitchUiSpec {
    const val SECTION_TITLE = "高风险能力独立开关（本地手动 · 默认全关）"
    const val SECTION_SUMMARY =
        "与既有五类危险权限开关完全独立；仅限本人在本页手动拨动，无任何远端控制面。开启后每次调用仍强制弹出手机主屏逐次确认。"
}

internal data class HighRiskSwitchRowViews(
    val rowView: LinearLayout,
    val toggle: Switch,
)

internal fun MainActivity.buildHighRiskSwitchesCard(): LinearLayout {
    val card = createCard(HighRiskSwitchUiSpec.SECTION_TITLE)
    card.addView(
        createInfoLine().apply {
            text = HighRiskSwitchUiSpec.SECTION_SUMMARY
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, 0, 0, dp(10))
        },
    )

    highRiskSwitchRows.clear()
    val entries = HighRiskCapabilitySwitch.entries
    entries.forEachIndexed { index, category ->
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = if (index < entries.lastIndex) dp(8) else dp(10)
            }
        }

        val textCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(10)
            }
        }
        textCol.addView(
            TextView(this).apply {
                text = category.titleZh
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Palette.TEXT_PRIMARY)
            },
        )
        textCol.addView(
            TextView(this).apply {
                text = category.descriptionZh
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(0, dp(2), 0, 0)
            },
        )

        val toggle = createStyledSwitch(Palette.BRAND).apply {
            contentDescription = category.titleZh
            isChecked = configStore.isHighRiskSwitchEnabled(category)
            setOnCheckedChangeListener { _, isChecked ->
                if (suppressHighRiskSwitchListeners) return@setOnCheckedChangeListener
                onHighRiskSwitchToggled(category, isChecked)
            }
        }

        row.addView(textCol)
        row.addView(toggle)
        highRiskSwitchRows[category] = HighRiskSwitchRowViews(rowView = row, toggle = toggle)
        card.addView(row)
    }

    // 设备擦除（device.wipe）本地 UI 预先武装面板（默认关闭，仅限本地手动武装且限时 5 分钟）
    val wipePanel = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = createPillDrawable(Color.parseColor("#FEF2F2"), Color.parseColor("#FECACA"), 12)
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }
    wipePanel.addView(
        TextView(this).apply {
            text = "设备擦除预武装（device.wipe · 双重默认关闭）"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.ERR_TEXT)
        },
    )
    wipeArmStatusView = TextView(this).apply {
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.TEXT_BODY)
        setPadding(0, dp(4), 0, dp(8))
    }
    wipePanel.addView(wipeArmStatusView)

    val wipeBtnRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    wipeArmBtn = createDangerOutlineButton("本地预先武装擦除（5 分钟）") {
        onWipeArmClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.3f).apply {
            marginEnd = dp(8)
        }
    }
    wipeDisarmBtn = createSecondaryButton("立即撤防") {
        onWipeDisarmClicked()
    }.apply {
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.7f)
    }
    wipeBtnRow.addView(wipeArmBtn)
    wipeBtnRow.addView(wipeDisarmBtn)
    wipePanel.addView(wipeBtnRow)
    card.addView(wipePanel)

    refreshHighRiskSwitchesUi()
    return card
}

internal fun MainActivity.onHighRiskSwitchToggled(
    category: HighRiskCapabilitySwitch,
    enabled: Boolean,
) {
    configStore.setHighRiskSwitchEnabled(category, enabled)
    ExecutorRuntimeState.setHighRiskSwitchEnabled(category, enabled)
    auditStore.append(
        taskId = "local-ui",
        action = "control.high_risk_switch",
        resultCode = ErrorCodes.OK,
        localRequiresApproval = false,
        summary = "用户在手机控制台手动${if (enabled) "开启" else "关闭"}高风险开关(category=${category.wireName}；开启后每次调用仍须逐次主屏确认)",
    )
    showToast(
        if (enabled) {
            "已开启「${category.titleZh}」（仍须逐次主屏确认）"
        } else {
            "已关闭「${category.titleZh}」"
        },
    )
    refreshHighRiskSwitchesUi()
    refreshAuditSection()
}

internal fun MainActivity.onWipeArmClicked() {
    if (!configStore.isHighRiskSwitchEnabled(HighRiskCapabilitySwitch.DEVICE_ADMIN)) {
        showToast("请先手动开启上方「设备管理（锁屏 / 擦除链路）」开关")
        return
    }
    AlertDialog.Builder(this)
        .setTitle("高危：预先武装设备擦除（限时 5 分钟）")
        .setMessage(
            "预先武装不会立即擦除手机，仅允许未来 5 分钟内远端发起的 device.wipe 到达二次口令确认弹窗。\n\n" +
                "• 到期自动失效，重启应用自动归零；\n" +
                "• 远端调用到达时仍须你在本机手工输入本次生成的 6 位二次确认口令；\n" +
                "• 随时可点击「立即撤防」取消。",
        )
        .setNegativeButton("取消", null)
        .setPositiveButton("确认预先武装") { _, _ ->
            val armed = ExecutorRuntimeState.wipeArmStateManager.armFromLocalUi(
                ttlMs = WipeArmStateManager.DEFAULT_ARM_TTL_MS,
            )
            auditStore.append(
                taskId = "local-ui",
                action = "control.wipe_arm",
                resultCode = ErrorCodes.OK,
                localRequiresApproval = true,
                summary = "用户在手机本地 UI 手动预先武装 device.wipe（有效期 ${WipeArmStateManager.DEFAULT_ARM_TTL_MS / 1000L}s，口令仅本地展示不落盘）",
            )
            showToast("已预先武装擦除（5 分钟内有效，二次确认口令：${armed.passphrase}）")
            refreshHighRiskSwitchesUi()
            refreshAuditSection()
        }
        .show()
}

internal fun MainActivity.onWipeDisarmClicked() {
    val existed = ExecutorRuntimeState.wipeArmStateManager.disarm()
    if (existed) {
        auditStore.append(
            taskId = "local-ui",
            action = "control.wipe_disarm",
            resultCode = ErrorCodes.OK,
            localRequiresApproval = false,
            summary = "用户在手机本地 UI 手动解除 device.wipe 预先武装",
        )
        showToast("已立即解除设备擦除武装")
    } else {
        showToast("当前未处于擦除武装状态")
    }
    refreshHighRiskSwitchesUi()
    refreshAuditSection()
}

internal fun MainActivity.refreshHighRiskSwitchesUi() {
    if (highRiskSwitchRows.isEmpty()) return
    suppressHighRiskSwitchListeners = true
    try {
        highRiskSwitchRows.forEach { (category, views) ->
            val enabled = configStore.isHighRiskSwitchEnabled(category)
            ExecutorRuntimeState.setHighRiskSwitchEnabled(category, enabled)
            if (views.toggle.isChecked != enabled) {
                views.toggle.isChecked = enabled
            }
            views.rowView.background = if (enabled) {
                createPillDrawable(Palette.BG_SURFACE, Palette.BRAND, 12)
            } else {
                createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
            }
        }
    } finally {
        suppressHighRiskSwitchListeners = false
    }

    if (isWipeArmViewsInitialized()) {
        val deviceAdminEnabled = configStore.isHighRiskSwitchEnabled(HighRiskCapabilitySwitch.DEVICE_ADMIN)
        val activeArm = ExecutorRuntimeState.wipeArmStateManager.currentActiveArm()
        if (!deviceAdminEnabled) {
            wipeArmStatusView.text = "当前状态：未启用（上方「设备管理」开关关闭，任何远程擦除调用均硬拒绝）"
            wipeArmBtn.isEnabled = false
            wipeDisarmBtn.isEnabled = false
        } else if (activeArm == null) {
            wipeArmStatusView.text = "当前状态：已开开关但未预先武装（远程单方调用 device.wipe 仍将被硬拒绝）"
            wipeArmBtn.isEnabled = true
            wipeDisarmBtn.isEnabled = false
        } else {
            val remainSec = (activeArm.remainingMs(System.currentTimeMillis()) / 1_000L).coerceAtLeast(1L)
            wipeArmStatusView.text =
                "当前状态：已本地武装（剩余约 ${remainSec} 秒）· 本次二次确认口令：${activeArm.passphrase}\n" +
                    "（一次性生效，拒绝/超时/到期自动撤防）"
            wipeArmBtn.isEnabled = true
            wipeDisarmBtn.isEnabled = true
        }
    }
}
