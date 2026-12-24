package io.github.wonceylan.wishghost.pairing

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.util.TypedValue
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

/**
 * 扫码配对 Activity 间结果契约常量。
 */
object PairingFlowContract {
    const val RESULT_PAIRED = Activity.RESULT_FIRST_USER + 1
    const val RESULT_OPEN_LEGACY_JSON = Activity.RESULT_FIRST_USER + 2

    const val EXTRA_BRAIN_SIGN_FP = "extra_brain_sign_fp"
    const val EXTRA_BRAIN_ECDH_FP = "extra_brain_ecdh_fp"
    const val EXTRA_SESSION_PREFIX = "extra_session_prefix"
    const val EXTRA_DEVICE_ID = "extra_device_id"
}

/**
 * 扫码配对页面共享轻量化 UI 样式工具（与 MainActivity.Palette 保持视觉一致，零额外 UI 库）。
 */
internal object PairingUiStyle {
    val BG_CANVAS = Color.parseColor("#F5F7FA")
    val BG_SURFACE = Color.parseColor("#FFFFFF")
    val BG_SUBTLE = Color.parseColor("#F8FAFC")
    val BORDER_HAIRLINE = Color.parseColor("#E5E9F0")
    val BORDER_INPUT = Color.parseColor("#CBD5E1")

    val TEXT_PRIMARY = Color.parseColor("#0F172A")
    val TEXT_BODY = Color.parseColor("#334155")
    val TEXT_MUTED = Color.parseColor("#64748B")

    val BRAND = Color.parseColor("#2563EB")
    val BRAND_DARK = Color.parseColor("#1D4ED8")
    val BRAND_SOFT = Color.parseColor("#EFF6FF")
    val BRAND_BORDER = Color.parseColor("#BFDBFE")

    val OK_TEXT = Color.parseColor("#047857")
    val OK_BG = Color.parseColor("#ECFDF5")
    val OK_BORDER = Color.parseColor("#A7F3D0")

    val WARN_TEXT = Color.parseColor("#B45309")
    val WARN_BG = Color.parseColor("#FFFBEB")
    val WARN_BORDER = Color.parseColor("#FDE68A")

    val ERR_TEXT = Color.parseColor("#B91C1C")
    val ERR_BG = Color.parseColor("#FEF2F2")
    val ERR_BORDER = Color.parseColor("#FECACA")

    fun dp(context: Context, value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        context.resources.displayMetrics,
    ).toInt()

    fun pillDrawable(context: Context, fillColor: Int, strokeColor: Int, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fillColor)
            cornerRadius = dp(context, radiusDp).toFloat()
            setStroke(dp(context, 1), strokeColor)
        }

    fun createCard(
        context: Context,
        title: String? = null,
        bgColor: Int = BG_SURFACE,
        strokeColor: Int = BORDER_HAIRLINE,
    ): LinearLayout {
        val card = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(bgColor)
                cornerRadius = dp(context, 16).toFloat()
                setStroke(dp(context, 1), strokeColor)
            }
            elevation = dp(context, 1).toFloat()
            val p = dp(context, 16)
            setPadding(p, p, p, p)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(context, 12)
            }
        }
        if (!title.isNullOrBlank()) {
            card.addView(
                TextView(context).apply {
                    text = title
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_PRIMARY)
                    setPadding(0, 0, 0, dp(context, 8))
                },
            )
        }
        return card
    }

    fun createPrimaryButton(
        context: Context,
        label: String,
        fillColor: Int = BRAND,
        onClick: () -> Unit,
    ): Button = createButton(
        context = context,
        label = label,
        bgColor = fillColor,
        strokeColor = fillColor,
        textColor = Color.WHITE,
        rippleColor = Color.parseColor("#33FFFFFF"),
        onClick = onClick,
    )

    fun createSecondaryButton(
        context: Context,
        label: String,
        onClick: () -> Unit,
    ): Button = createButton(
        context = context,
        label = label,
        bgColor = BG_SUBTLE,
        strokeColor = BORDER_INPUT,
        textColor = TEXT_PRIMARY,
        rippleColor = Color.parseColor("#182563EB"),
        onClick = onClick,
    )

    fun createDangerOutlineButton(
        context: Context,
        label: String,
        onClick: () -> Unit,
    ): Button = createButton(
        context = context,
        label = label,
        bgColor = ERR_BG,
        strokeColor = ERR_BORDER,
        textColor = ERR_TEXT,
        rippleColor = Color.parseColor("#18DC2626"),
        onClick = onClick,
    )

    private fun createButton(
        context: Context,
        label: String,
        bgColor: Int,
        strokeColor: Int,
        textColor: Int,
        rippleColor: Int,
        onClick: () -> Unit,
    ): Button = Button(context).apply {
        text = label
        isAllCaps = false
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(textColor)
        stateListAnimator = null
        elevation = 0f
        minHeight = dp(context, 44)
        minimumHeight = dp(context, 44)
        setPadding(dp(context, 12), dp(context, 10), dp(context, 12), dp(context, 10))
        val shape = pillDrawable(context, bgColor, strokeColor, 10)
        background = RippleDrawable(ColorStateList.valueOf(rippleColor), shape, shape)
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(context, 8)
        }
    }

    fun getAppVersionName(context: Context): String = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
    }.getOrDefault("unknown").ifBlank { "unknown" }

    fun copyToClipboard(context: Context, label: String, text: String, toastMsg: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(context, toastMsg, Toast.LENGTH_SHORT).show()
    }

    fun isNotificationPermissionGranted(context: Context): Boolean {
        val managerEnabled = runCatching {
            NotificationManagerCompat.from(context).areNotificationsEnabled()
        }.getOrDefault(true)
        if (!managerEnabled) return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }
}
