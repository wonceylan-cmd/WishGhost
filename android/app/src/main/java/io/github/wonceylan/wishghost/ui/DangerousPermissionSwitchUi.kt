package io.github.wonceylan.wishghost.ui

import android.content.res.ColorStateList
import android.graphics.Typeface
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import io.github.wonceylan.wishghost.R
import io.github.wonceylan.wishghost.guard.DangerousPermissionCategory
import io.github.wonceylan.wishghost.ui.MainActivity.Palette

/**
 * 危险权限开关区 UI 文案与图标配置（纯数据规范，便于 JVM 单测校验完整性）。
 */
internal data class DangerousPermissionSwitchItemSpec(
    val category: DangerousPermissionCategory,
    val title: String,
    val description: String,
)

internal object DangerousPermissionSwitchUiSpec {
    const val SECTION_TITLE = "危险权限"
    const val SECTION_SUMMARY = "默认全关；打开后智能体可操作该类危险页面，关掉即恢复拦截。"
    const val AUDIT_SOURCE_LOCAL_UI = "local_ui"

    val items: List<DangerousPermissionSwitchItemSpec> = DangerousPermissionCategory.entries.map { specFor(it) }

    fun specFor(category: DangerousPermissionCategory): DangerousPermissionSwitchItemSpec =
        when (category) {
            DangerousPermissionCategory.DEVELOPER -> DangerousPermissionSwitchItemSpec(
                category = category,
                title = "开发者选项与 SIM 卡管理",
                description = "开了，智能体能进开发者选项、USB/无线调试和 SIM 卡管理",
            )
            DangerousPermissionCategory.PRIVILEGE -> DangerousPermissionSwitchItemSpec(
                category = category,
                title = "提权入口",
                description = "开了，智能体能进无障碍、通知监听、悬浮窗、安装未知应用、所有文件访问、VPN、设备管理等系统授权页",
            )
            DangerousPermissionCategory.ACCOUNT_SECURITY -> DangerousPermissionSwitchItemSpec(
                category = category,
                title = "账号与安全",
                description = "开了，智能体能进密码、指纹/人脸、账号中心等页面",
            )
            DangerousPermissionCategory.FACTORY_RESET -> DangerousPermissionSwitchItemSpec(
                category = category,
                title = "恢复出厂与清数据",
                description = "开了，智能体能进恢复出厂、清除数据、重置页面",
            )
            DangerousPermissionCategory.PAYMENT_CREDENTIALS -> DangerousPermissionSwitchItemSpec(
                category = category,
                title = "付款与密码验证码",
                description = "开了，智能体能进银行、钱包、支付页面并操作付款/密码/验证码相关节点",
            )
        }
}

internal data class DangerousPermissionSwitchRowViews(
    val rowView: LinearLayout,
    val iconView: ImageView,
    val toggle: Switch,
)

private fun iconResFor(category: DangerousPermissionCategory): Int =
    when (category) {
        DangerousPermissionCategory.DEVELOPER -> R.drawable.ic_perm_developer
        DangerousPermissionCategory.PRIVILEGE -> R.drawable.ic_perm_privilege
        DangerousPermissionCategory.ACCOUNT_SECURITY -> R.drawable.ic_perm_account
        DangerousPermissionCategory.FACTORY_RESET -> R.drawable.ic_perm_reset
        DangerousPermissionCategory.PAYMENT_CREDENTIALS -> R.drawable.ic_perm_payment
    }

internal fun MainActivity.buildDangerousPermissionSwitchesCard(): LinearLayout {
    val card = createCard(DangerousPermissionSwitchUiSpec.SECTION_TITLE)
    card.addView(
        createInfoLine().apply {
            text = DangerousPermissionSwitchUiSpec.SECTION_SUMMARY
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(0, 0, 0, dp(10))
        },
    )

    dangerousPermissionSwitchRows.clear()
    val items = DangerousPermissionSwitchUiSpec.items
    items.forEachIndexed { index, spec ->
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                if (index < items.lastIndex) {
                    bottomMargin = dp(8)
                }
            }
        }

        val icon = ImageView(this).apply {
            setImageResource(iconResFor(spec.category))
            imageTintList = ColorStateList.valueOf(Palette.TEXT_MUTED)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            layoutParams = LinearLayout.LayoutParams(dp(20), dp(20)).apply {
                marginEnd = dp(10)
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
                text = spec.title
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Palette.TEXT_PRIMARY)
            },
        )
        textCol.addView(
            TextView(this).apply {
                text = spec.description
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(0, dp(2), 0, 0)
            },
        )

        val toggle = createStyledSwitch(Palette.TEXT_PRIMARY).apply {
            contentDescription = spec.title
            isChecked = dangerousPermissionSwitchStore.isEnabled(spec.category)
            setOnCheckedChangeListener { _, isChecked ->
                if (suppressDangerousSwitchListeners) return@setOnCheckedChangeListener
                onDangerousPermissionSwitchToggled(spec.category, isChecked)
            }
        }

        row.addView(icon)
        row.addView(textCol)
        row.addView(toggle)

        dangerousPermissionSwitchRows[spec.category] = DangerousPermissionSwitchRowViews(
            rowView = row,
            iconView = icon,
            toggle = toggle,
        )
        card.addView(row)
    }

    refreshDangerousPermissionSwitches()
    return card
}

internal fun MainActivity.onDangerousPermissionSwitchToggled(
    category: DangerousPermissionCategory,
    enabled: Boolean,
) {
    val changed = dangerousPermissionSwitchStore.setEnabled(
        category = category,
        enabled = enabled,
        source = DangerousPermissionSwitchUiSpec.AUDIT_SOURCE_LOCAL_UI,
    )
    if (!changed) return
    refreshDangerousPermissionSwitches()
    refreshAuditSection()
}

internal fun MainActivity.refreshDangerousPermissionSwitches() {
    if (dangerousPermissionSwitchRows.isEmpty()) return
    val snapshot = dangerousPermissionSwitchStore.snapshot()
    suppressDangerousSwitchListeners = true
    try {
        dangerousPermissionSwitchRows.forEach { (category, views) ->
            val enabled = snapshot[category] == true
            if (views.toggle.isChecked != enabled) {
                views.toggle.isChecked = enabled
            }
            views.rowView.background = if (enabled) {
                createPillDrawable(Palette.BG_SURFACE, Palette.TEXT_PRIMARY, 12)
            } else {
                createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
            }
            views.iconView.imageTintList = ColorStateList.valueOf(
                if (enabled) Palette.TEXT_PRIMARY else Palette.TEXT_MUTED,
            )
        }
    } finally {
        suppressDangerousSwitchListeners = false
    }
}
