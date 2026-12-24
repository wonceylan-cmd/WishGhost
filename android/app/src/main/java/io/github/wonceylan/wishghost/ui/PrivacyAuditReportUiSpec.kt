package io.github.wonceylan.wishghost.ui

import io.github.wonceylan.wishghost.privacy.PrivacyAppAuditSummary
import io.github.wonceylan.wishghost.privacy.PrivacyAppOpDetail
import io.github.wonceylan.wishghost.privacy.PrivacyCategoryRankingItem
import io.github.wonceylan.wishghost.privacy.PrivacyRiskLevel
import io.github.wonceylan.wishghost.privacy.PrivacyTimelineEvent
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

internal enum class PrivacyAppFilter(val labelZh: String) {
    ALL("全部"),
    HIGH_OR_MEDIUM("中高风险"),
    BACKGROUND_ONLY("含后台访问"),
}

internal enum class RiskVisualTone {
    HIGH,
    MEDIUM,
    LOW,
    NORMAL,
}

internal data class ShizukuGuidance(
    val titleZh: String,
    val bodyZh: String,
    val primaryButtonZh: String,
    val canRequestPermission: Boolean,
    val shouldOpenShizukuApp: Boolean,
)

/**
 * 隐私审计报告页纯文案、过滤、格式化与引导规范（零 Android 依赖，便于 JVM 单测校验）。
 */
internal object PrivacyAuditReportUiSpec {
    const val PAGE_TITLE = "隐私审计报告"
    const val ENTRY_CARD_TITLE = "AppOps 隐私审计报告"
    const val ENTRY_CARD_DESC = "按规则识别应用后台剪贴板、定位、相机、麦克风、通讯录与通知监听等敏感权限访问，输出风险依据与最近时间线。"
    const val ENTRY_BUTTON_LABEL = "查看隐私审计报告 ›"
    const val DEFAULT_HOURS = 24
    const val INITIAL_TIMELINE_LIMIT = 30

    val TIME_WINDOW_OPTIONS: List<Pair<Int, String>> = listOf(
        6 to "6 小时",
        24 to "24 小时",
        72 to "72 小时",
        168 to "7 天",
    )

    fun riskTone(riskLevel: String?): RiskVisualTone = when (PrivacyRiskLevel.fromWireValue(riskLevel)) {
        PrivacyRiskLevel.HIGH -> RiskVisualTone.HIGH
        PrivacyRiskLevel.MEDIUM -> RiskVisualTone.MEDIUM
        PrivacyRiskLevel.LOW -> RiskVisualTone.LOW
        PrivacyRiskLevel.NORMAL -> RiskVisualTone.NORMAL
    }

    fun filterApps(
        apps: List<PrivacyAppAuditSummary>,
        filter: PrivacyAppFilter,
    ): List<PrivacyAppAuditSummary> = when (filter) {
        PrivacyAppFilter.ALL -> apps
        PrivacyAppFilter.HIGH_OR_MEDIUM -> apps.filter {
            val lvl = PrivacyRiskLevel.fromWireValue(it.riskLevel)
            lvl == PrivacyRiskLevel.HIGH || lvl == PrivacyRiskLevel.MEDIUM
        }
        PrivacyAppFilter.BACKGROUND_ONLY -> apps.filter { it.backgroundOpsCount > 0 }
    }

    fun buildShizukuGuidance(
        status: ShizukuStatus,
        errorMessage: String? = null,
    ): ShizukuGuidance {
        val extraDetail = errorMessage?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { "\n\n当前诊断：$it" }
            .orEmpty()
        return when (status) {
            ShizukuStatus.NOT_INSTALLED -> ShizukuGuidance(
                titleZh = "需要 Shizuku 支持（未安装）",
                bodyZh = "隐私审计通过 Shizuku 读取系统 AppOps 敏感权限历史，无需 Root、不额外申请敏感权限。\n\n" +
                    "请先安装 Shizuku 并通过无线调试或电脑 ADB 启动，完成后返回此页点击刷新。$extraDetail",
                primaryButtonZh = "重新检测 Shizuku",
                canRequestPermission = false,
                shouldOpenShizukuApp = false,
            )
            ShizukuStatus.NOT_RUNNING -> ShizukuGuidance(
                titleZh = "Shizuku 未运行或已掉线",
                bodyZh = "检测到已安装 Shizuku，但服务当前未启动（重启手机后需重新激活无线调试）。\n\n" +
                    "请打开 Shizuku 启动服务后返回此页刷新，即可自动生成隐私审计报告。$extraDetail",
                primaryButtonZh = "打开 Shizuku",
                canRequestPermission = false,
                shouldOpenShizukuApp = true,
            )
            ShizukuStatus.UNAUTHORIZED -> ShizukuGuidance(
                titleZh = "尚未授予 Shizuku 权限",
                bodyZh = "Shizuku 服务正在运行，但 WishGhost 尚未获得授权。\n\n" +
                    "点击下方按钮发起系统授权弹窗，允许后即可读取敏感权限审计报告。$extraDetail",
                primaryButtonZh = "立即授权 Shizuku",
                canRequestPermission = true,
                shouldOpenShizukuApp = false,
            )
            ShizukuStatus.READY -> ShizukuGuidance(
                titleZh = "Shizuku 通道暂不可用",
                bodyZh = "Shizuku 已授权，但本次读取系统 AppOps 失败。请尝试重新绑定或检查 Shizuku 服务状态后重试。$extraDetail",
                primaryButtonZh = "重试读取",
                canRequestPermission = false,
                shouldOpenShizukuApp = false,
            )
        }
    }

    fun formatSourceLabel(source: String?): String = when (source?.trim()?.lowercase(Locale.ROOT)) {
        "hidden_api" -> "Shizuku AppOps"
        "cmd_appops" -> "Shizuku Shell"
        "unknown", null, "" -> "本地聚合"
        else -> source.trim()
    }

    fun formatTimestamp(
        timestampMs: Long,
        nowMs: Long = System.currentTimeMillis(),
        timeZone: TimeZone = TimeZone.getDefault(),
    ): String {
        if (timestampMs <= 0L) return "未知时间"
        val elapsedSec = ((nowMs - timestampMs) / 1000L)
        if (elapsedSec in 0L..59L) return "刚刚"
        if (elapsedSec in 60L..3599L) return "${elapsedSec / 60L} 分钟前"
        val pattern = if (elapsedSec in 0L..86_399L) "HH:mm:ss" else "MM-dd HH:mm"
        val fmt = SimpleDateFormat(pattern, Locale.CHINA).apply {
            this.timeZone = timeZone
        }
        return fmt.format(Date(timestampMs))
    }

    fun formatAbsoluteTime(
        timestampMs: Long,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): String {
        if (timestampMs <= 0L) return "—"
        val fmt = SimpleDateFormat("MM-dd HH:mm:ss", Locale.CHINA).apply {
            this.timeZone = timeZone
        }
        return fmt.format(Date(timestampMs))
    }

    fun formatAppCompactMetrics(
        app: PrivacyAppAuditSummary,
        nowMs: Long = System.currentTimeMillis(),
        timeZone: TimeZone = TimeZone.getDefault(),
    ): String {
        val parts = mutableListOf<String>()
        parts += "后台 ${app.backgroundAccessCount} 次"
        parts += "敏感项 ${app.totalOpsCount}"
        if (app.totalRejectCount > 0) {
            parts += "被拒 ${app.totalRejectCount} 次"
        }
        val latestMs = maxOf(app.lastAccessMs, app.lastRejectMs)
        if (latestMs > 0L) {
            parts += "最近 ${formatTimestamp(latestMs, nowMs, timeZone)}"
        }
        return parts.joinToString(" · ")
    }

    fun formatOpDetailMeta(
        op: PrivacyAppOpDetail,
        nowMs: Long = System.currentTimeMillis(),
        timeZone: TimeZone = TimeZone.getDefault(),
    ): String {
        val parts = mutableListOf<String>()
        parts += "状态：${op.modeLabel}"
        if (op.accessedInBackground) {
            parts += "后台 ${op.backgroundAccessCount.coerceAtLeast(1)} 次"
        } else if (op.accessedInForeground) {
            parts += "仅前台"
        }
        if (op.accessCount > 0) {
            parts += "总访问 ${op.accessCount} 次"
        }
        if (op.rejectCount > 0) {
            parts += "被拒 ${op.rejectCount} 次"
        }
        val latestMs = maxOf(op.lastAccessMs, op.lastRejectMs)
        if (latestMs > 0L) {
            parts += formatTimestamp(latestMs, nowMs, timeZone)
        }
        return parts.joinToString(" · ")
    }

    fun formatCategoryStats(item: PrivacyCategoryRankingItem): String {
        val parts = mutableListOf<String>()
        parts += "${item.appCount} 个应用"
        parts += "后台 ${item.backgroundAccessCount} 次"
        if (item.totalAccessCount > item.backgroundAccessCount) {
            parts += "总计 ${item.totalAccessCount} 次"
        }
        if (item.totalRejectCount > 0) {
            parts += "被拒 ${item.totalRejectCount} 次"
        }
        return parts.joinToString(" · ")
    }

    fun formatCategoryTopApps(
        item: PrivacyCategoryRankingItem,
        labelByPackage: Map<String, String>,
    ): String {
        if (item.topPackages.isEmpty()) return ""
        val names = item.topPackages.map { pkg -> labelByPackage[pkg]?.takeIf { it.isNotBlank() } ?: pkg }
        return "主要应用：${names.joinToString("、")}"
    }

    fun formatTimelineHeadline(event: PrivacyTimelineEvent): String {
        return "${event.appLabel} · ${event.categoryLabel}"
    }

    fun formatTimelineSubline(event: PrivacyTimelineEvent): String {
        val state = when {
            event.isRejected -> "访问被拦截(${event.rejectCount}次)"
            event.isBackground -> "后台访问"
            else -> "前台访问"
        }
        return "${event.opName} · $state · 权限${event.modeLabel}"
    }
}
