package io.github.wonceylan.wishghost.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import io.github.wonceylan.wishghost.R
import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.config.PairingConfigParser
import io.github.wonceylan.wishghost.config.PairingParseResult
import io.github.wonceylan.wishghost.crypto.AndroidKeystorePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.dhizuku.DhizukuManager
import io.github.wonceylan.wishghost.dhizuku.DhizukuOperationResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuPermissionRequestResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuStatus
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.LowRiskConfirmWhitelistPolicy
import io.github.wonceylan.wishghost.guard.LowRiskWhitelistMutationResult
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SharedPrefsLowRiskWhitelistStore
import io.github.wonceylan.wishghost.service.ConnectionState
import io.github.wonceylan.wishghost.service.ExecutorForegroundService
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.FollowModePolicy
import io.github.wonceylan.wishghost.service.FollowModeState
import io.github.wonceylan.wishghost.service.MuseAccessibilityService
import io.github.wonceylan.wishghost.service.NotificationFilterPolicy
import io.github.wonceylan.wishghost.service.NotificationListenerStatus
import io.github.wonceylan.wishghost.service.NotificationListenerStatusHelper
import io.github.wonceylan.wishghost.service.SharedPrefsNotificationWhitelistStore
import io.github.wonceylan.wishghost.service.WhitelistMutationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuPermissionRequestResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuStatusResolver
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

import io.github.wonceylan.wishghost.ui.MainActivity.ConsoleTab
import io.github.wonceylan.wishghost.ui.MainActivity.Palette

internal data class QuadTone(
    val bg: Int,
    val border: Int,
    val text: Int,
    val dot: Int,
)

internal data class StatusTileViews(
    val rootView: LinearLayout,
    val dotView: View,
    val statusView: TextView,
)

internal fun MainActivity.createStatusTile(title: String, onClick: () -> Unit): StatusTileViews {
    val tileBg = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
    val ripple = RippleDrawable(
        ColorStateList.valueOf(Color.parseColor("#182563EB")),
        tileBg,
        tileBg,
    )
    val tile = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = ripple
        setPadding(dp(12), dp(10), dp(12), dp(10))
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        isClickable = true
        isFocusable = true
        setOnClickListener { onClick() }
    }

    val headerRow = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }
    val dot = View(this).apply {
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Palette.TEXT_MUTED)
        }
        layoutParams = LinearLayout.LayoutParams(dp(7), dp(7)).apply {
            marginEnd = dp(6)
        }
    }
    val titleView = TextView(this).apply {
        text = title
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(Palette.TEXT_PRIMARY)
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    }
    val chevron = TextView(this).apply {
        text = "›"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        setTextColor(Palette.TEXT_MUTED)
    }
    headerRow.addView(dot)
    headerRow.addView(titleView)
    headerRow.addView(chevron)

    val statusView = TextView(this).apply {
        text = "检测中..."
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
        setTextColor(Palette.TEXT_MUTED)
        setPadding(0, dp(4), 0, 0)
    }

    tile.addView(headerRow)
    tile.addView(statusView)
    return StatusTileViews(tile, dot, statusView)
}

internal fun MainActivity.createCard(title: String, accentStroke: Int = Palette.BORDER_HAIRLINE): LinearLayout {
    val card = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply {
            setColor(Palette.BG_SURFACE)
            cornerRadius = dp(16).toFloat()
            setStroke(dp(1), accentStroke)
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
    card.addView(
        TextView(this).apply {
            text = title
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
            setPadding(0, 0, 0, dp(10))
        },
    )
    return card
}

internal fun MainActivity.createInfoLine(): TextView = TextView(this).apply {
    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
    setTextColor(Palette.TEXT_BODY)
    setPadding(0, dp(2), 0, dp(2))
}

internal fun MainActivity.createMonospaceInfoLine(): TextView = TextView(this).apply {
    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
    typeface = Typeface.MONOSPACE
    setTextColor(Palette.TEXT_PRIMARY)
    background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
    setTextIsSelectable(true)
    val p = dp(10)
    setPadding(p, p, p, p)
    layoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT,
    ).apply {
        topMargin = dp(6)
        bottomMargin = dp(4)
    }
}

internal fun MainActivity.createStyledInput(hintText: String, singleLine: Boolean): EditText = EditText(this).apply {
    hint = hintText
    setHintTextColor(Color.parseColor("#94A3B8"))
    setTextColor(Palette.TEXT_PRIMARY)
    setSingleLine(singleLine)
    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
    inputType = if (singleLine) {
        InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    } else {
        InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    }
    background = createPillDrawable(Palette.BG_SUBTLE, Palette.BORDER_INPUT, 10)
    val p = dp(11)
    setPadding(p, p, p, p)
    setOnFocusChangeListener { v, hasFocus ->
        v.background = createPillDrawable(
            if (hasFocus) Palette.BG_SURFACE else Palette.BG_SUBTLE,
            if (hasFocus) Palette.BRAND else Palette.BORDER_INPUT,
            10,
        )
    }
    layoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT,
    ).apply {
        topMargin = dp(6)
    }
}

internal fun MainActivity.createPrimaryButton(
    label: String,
    fillColor: Int = Palette.BRAND,
    onClick: () -> Unit,
): Button = createPillButton(
    label = label,
    bgColor = fillColor,
    strokeColor = fillColor,
    textColor = Color.WHITE,
    rippleColor = Color.parseColor("#33FFFFFF"),
    onClick = onClick,
)

internal fun MainActivity.createSecondaryButton(label: String, onClick: () -> Unit): Button = createPillButton(
    label = label,
    bgColor = Palette.BG_SUBTLE,
    strokeColor = Palette.BORDER_INPUT,
    textColor = Palette.TEXT_PRIMARY,
    rippleColor = Color.parseColor("#182563EB"),
    onClick = onClick,
)

internal fun MainActivity.createDangerOutlineButton(label: String, onClick: () -> Unit): Button = createPillButton(
    label = label,
    bgColor = Palette.ERR_BG,
    strokeColor = Palette.ERR_BORDER,
    textColor = Palette.ERR_TEXT,
    rippleColor = Color.parseColor("#18DC2626"),
    onClick = onClick,
)

internal fun MainActivity.createPillButton(
    label: String,
    bgColor: Int,
    strokeColor: Int,
    textColor: Int,
    rippleColor: Int,
    onClick: () -> Unit,
): Button = Button(this).apply {
    text = label
    isAllCaps = false
    gravity = Gravity.CENTER
    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
    setTypeface(null, Typeface.BOLD)
    setTextColor(textColor)
    stateListAnimator = null
    elevation = 0f
    minHeight = dp(44)
    minimumHeight = dp(44)
    setPadding(dp(12), dp(10), dp(12), dp(10))
    val shape = createPillDrawable(bgColor, strokeColor, 10)
    background = RippleDrawable(ColorStateList.valueOf(rippleColor), shape, shape)
    setOnClickListener { onClick() }
    layoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT,
    ).apply {
        topMargin = dp(8)
    }
}

internal fun MainActivity.shortConnectionLabel(paused: Boolean, connState: ConnectionState): String {
    if (paused) return "已停用"
    return when (connState) {
        ConnectionState.USER_PAUSED -> "已停用"
        ConnectionState.DISCONNECTED -> "未连接"
        ConnectionState.CONNECTING -> "连接中"
        ConnectionState.CONNECTED -> "已连接"
        ConnectionState.BACKOFF_RETRY -> "重连中"
        ConnectionState.HIBERNATING_SCREEN_OFF -> "休眠中"
    }
}

internal fun MainActivity.createStyledSwitch(checkedTrackColor: Int): Switch = Switch(this).apply {
    thumbTintList = ColorStateList.valueOf(Color.WHITE)
    trackTintList = ColorStateList(
        arrayOf(
            intArrayOf(android.R.attr.state_checked),
            intArrayOf(),
        ),
        intArrayOf(
            checkedTrackColor,
            Color.parseColor("#CBD5E1"),
        ),
    )
}

internal fun MainActivity.createPillDrawable(fillColor: Int, strokeColor: Int, radiusDp: Int): GradientDrawable =
    GradientDrawable().apply {
        setColor(fillColor)
        cornerRadius = dp(radiusDp).toFloat()
        setStroke(dp(1), strokeColor)
    }

internal fun MainActivity.setDotColor(dot: View, color: Int) {
    (dot.background as? GradientDrawable)?.setColor(color)
}

internal fun MainActivity.formatLastMuseSeen(lastSeenMs: Long): String {
    if (lastSeenMs <= 0L) return "尚未检测到"
    val formatter = SimpleDateFormat("MM-dd HH:mm:ss", Locale.CHINA)
    val formattedTime = formatter.format(Date(lastSeenMs))
    val elapsedSec = ((System.currentTimeMillis() - lastSeenMs) / 1000L).coerceAtLeast(0L)
    val elapsedLabel = when {
        elapsedSec < 60L -> "刚刚"
        elapsedSec < 3600L -> "${elapsedSec / 60L} 分钟前"
        elapsedSec < 86400L -> "${elapsedSec / 3600L} 小时前"
        else -> "${elapsedSec / 86400L} 天前"
    }
    return "$formattedTime（$elapsedLabel）"
}

internal fun MainActivity.showToast(message: String) {
    Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
}

internal fun MainActivity.dp(value: Int): Int = TypedValue.applyDimension(
    TypedValue.COMPLEX_UNIT_DIP,
    value.toFloat(),
    resources.displayMetrics,
).toInt()
