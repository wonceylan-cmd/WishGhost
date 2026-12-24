package io.github.wonceylan.wishghost.privacy

import io.github.wonceylan.wishghost.shizuku.SensitiveAppOpsCatalog
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import java.util.Locale

/**
 * 归一化后的 AppOps 权限模式（允许 / 仅前台 / 忽略 / 拒绝 / 默认 / 未知）。
 */
enum class PrivacyOpMode(
    val wireValue: String,
    val labelZh: String,
) {
    ALLOW("allow", "允许"),
    FOREGROUND("foreground", "仅前台"),
    IGNORE("ignore", "忽略"),
    DENY("deny", "拒绝"),
    DEFAULT("default", "默认"),
    UNKNOWN("unknown", "未知");

    val isRestricted: Boolean
        get() = this == IGNORE || this == DENY

    companion object {
        fun fromRaw(raw: String?): PrivacyOpMode {
            val token = raw?.trim()?.lowercase(Locale.ROOT).orEmpty()
            if (token.isEmpty()) return UNKNOWN
            return when {
                token == "allow" || token == "allowed" || token == "mode_allowed" -> ALLOW
                token == "foreground" || token == "fg" || token == "mode_foreground" -> FOREGROUND
                token == "ignore" || token == "ignored" || token == "mode_ignored" -> IGNORE
                token == "deny" || token == "denied" || token == "errored" || token == "error" || token == "mode_errored" -> DENY
                token == "default" || token == "mode_default" -> DEFAULT
                else -> UNKNOWN
            }
        }
    }
}

/**
 * 隐私审计敏感权限类别（将通话记录、通知监听等单列，便于人类理解与排行统计）。
 */
enum class PrivacySensitiveCategory(
    val wireValue: String,
    val labelZh: String,
    val highSensitivity: Boolean,
) {
    CLIPBOARD("clipboard", "剪贴板读取", highSensitivity = true),
    LOCATION("location", "定位", highSensitivity = true),
    DEVICE_ID("device_id", "设备标识", highSensitivity = true),
    CAMERA("camera", "相机", highSensitivity = true),
    MICROPHONE("microphone", "麦克风", highSensitivity = true),
    CONTACTS("contacts", "通讯录", highSensitivity = true),
    CALL_LOG("call_log", "通话记录", highSensitivity = true),
    SMS("sms", "短信", highSensitivity = true),
    NOTIFICATION_LISTENER("notification_listener", "通知监听", highSensitivity = true),
    APP_LIST("app_list", "应用列表与使用统计", highSensitivity = false),
    CALENDAR("calendar", "日历", highSensitivity = false),
    STORAGE_MEDIA("storage_media", "媒体与存储", highSensitivity = false),
    SENSORS("sensors", "传感器", highSensitivity = false),
    OTHER("other", "其他敏感权限", highSensitivity = false);

    companion object {
        private val byWireValue: Map<String, PrivacySensitiveCategory> =
            entries.associateBy { it.wireValue }

        fun fromWireValue(wireValue: String?): PrivacySensitiveCategory? {
            val normalized = wireValue?.trim()?.lowercase(Locale.ROOT).orEmpty()
            return byWireValue[normalized]
        }

        /**
         * 结合 opName 与原始 category 映射到审计类别。
         * 优先按具体 opName 细分（例如将 READ_CALL_LOG/WRITE_CALL_LOG 独立归类为 CALL_LOG，
         * 将 ACCESS_NOTIFICATIONS 归类为 NOTIFICATION_LISTENER）。
         */
        fun classify(opName: String?, rawCategory: String? = null): PrivacySensitiveCategory {
            val normalizedOp = SensitiveAppOpsCatalog.normalizeOpName(opName.orEmpty())
            if (normalizedOp.isNotEmpty()) {
                when {
                    normalizedOp.contains("CALL_LOG") -> return CALL_LOG
                    normalizedOp == "ACCESS_NOTIFICATIONS" ||
                        normalizedOp.contains("NOTIFICATION_LISTENER") ||
                        normalizedOp.contains("SENSITIVE_NOTIFICATIONS") -> return NOTIFICATION_LISTENER
                    normalizedOp.contains("CLIPBOARD") -> return CLIPBOARD
                    normalizedOp.contains("LOCATION") || normalizedOp == "GPS" || normalizedOp.contains("WIFI_SCAN") -> return LOCATION
                    normalizedOp.contains("DEVICE_IDENTIFIERS") ||
                        normalizedOp.contains("PHONE_STATE") ||
                        normalizedOp.contains("PHONE_NUMBERS") ||
                        normalizedOp.contains("IMEI") ||
                        normalizedOp.contains("OAID") -> return DEVICE_ID
                    normalizedOp.contains("CAMERA") -> return CAMERA
                    normalizedOp.contains("RECORD_AUDIO") || normalizedOp.contains("MICROPHONE") -> return MICROPHONE
                    normalizedOp.contains("CONTACTS") -> return CONTACTS
                    normalizedOp.contains("SMS") || normalizedOp.contains("MMS") || normalizedOp.contains("WAP_PUSH") -> return SMS
                    normalizedOp.contains("INSTALLED_APPS") ||
                        normalizedOp.contains("QUERY_ALL_PACKAGES") ||
                        normalizedOp.contains("USAGE_STATS") -> return APP_LIST
                    normalizedOp.contains("CALENDAR") -> return CALENDAR
                    normalizedOp.contains("READ_EXTERNAL_STORAGE") || normalizedOp.contains("READ_MEDIA_") -> return STORAGE_MEDIA
                    normalizedOp.contains("BODY_SENSORS") || normalizedOp.contains("ACTIVITY_RECOGNITION") -> return SENSORS
                }
            }

            fromWireValue(rawCategory)?.let { return it }

            val catalogCategory = SensitiveAppOpsCatalog.classifyByName(opName)?.second
            fromWireValue(catalogCategory)?.let { return it }

            return OTHER
        }
    }
}

/**
 * 审计风险分级（严格由可解释规则最高等级决定，不做黑盒打分）。
 */
enum class PrivacyRiskLevel(
    val wireValue: String,
    val labelZh: String,
    val severityRank: Int,
) {
    HIGH("high", "高风险", 3),
    MEDIUM("medium", "中风险", 2),
    LOW("low", "低风险", 1),
    NORMAL("normal", "正常", 0);

    companion object {
        fun fromWireValue(value: String?): PrivacyRiskLevel =
            entries.firstOrNull { it.wireValue.equals(value?.trim(), ignoreCase = true) } ?: NORMAL
    }
}

/**
 * 可解释的风险规则标识。
 */
enum class PrivacyRiskRuleId(val wireValue: String) {
    SILENT_BACKGROUND_CLIPBOARD("silent_background_clipboard"),
    SILENT_BACKGROUND_LOCATION("silent_background_location"),
    SILENT_BACKGROUND_CAPTURE("silent_background_capture"),
    SILENT_BACKGROUND_PERSONAL_DATA("silent_background_personal_data"),
    HIGH_FREQ_BACKGROUND_ACCESS("high_freq_background_access"),
    MULTI_CATEGORY_BACKGROUND("multi_category_background"),
    BACKGROUND_DEVICE_ID("background_device_id"),
    BACKGROUND_HIGH_SENSITIVITY_ACCESS("background_high_sensitivity_access"),
    REPEATED_REJECTED_ACCESS("repeated_rejected_access"),
    OCCASIONAL_REJECTED_ACCESS("occasional_rejected_access"),
    BACKGROUND_STANDARD_SENSITIVE_ACCESS("background_standard_sensitive_access"),
}

/**
 * 规则化风险评估阈值配置（全部透明可配，无黑盒权重）。
 */
data class PrivacyRiskPolicy(
    val highFreqBackgroundAccessThreshold: Int = 5,
    val highFreqBackgroundOpsThreshold: Int = 3,
    val multiCategoryBackgroundThreshold: Int = 2,
    val highRiskMultiCategoryThreshold: Int = 3,
    val repeatedRejectThreshold: Int = 3,
)

/**
 * 报告生成选项（纯函数参数；包2 UI 可注入 appLabelResolver / foregroundPackages）。
 */
data class PrivacyAuditOptions(
    val packageFilter: String? = null,
    val maxTimelineEvents: Int = DEFAULT_MAX_TIMELINE_EVENTS,
    val maxTopPackagesPerCategory: Int = DEFAULT_MAX_TOP_PACKAGES,
    val riskPolicy: PrivacyRiskPolicy = PrivacyRiskPolicy(),
    val knownForegroundPackages: Set<String> = emptySet(),
    val appLabelResolver: ((String) -> String?)? = null,
    val generatedAtMs: Long? = null,
) {
    companion object {
        const val DEFAULT_MAX_TIMELINE_EVENTS = 100
        const val MAX_TIMELINE_EVENTS_LIMIT = 500
        const val DEFAULT_MAX_TOP_PACKAGES = 5
    }
}

/**
 * 单条敏感 AppOp 输入记录（可由 appops.query JSON 解析，或由上层直接构造）。
 */
@Serializable
data class PrivacyAppOpInput(
    @SerialName("package_name")
    val packageName: String,
    val uid: Int = -1,
    @SerialName("op_name")
    val opName: String,
    @SerialName("raw_category")
    val rawCategory: String? = null,
    val mode: String? = null,
    @SerialName("last_access_ms")
    val lastAccessMs: Long = 0L,
    @SerialName("last_foreground_ms")
    val lastForegroundMs: Long = 0L,
    @SerialName("last_background_ms")
    val lastBackgroundMs: Long = 0L,
    @SerialName("last_reject_ms")
    val lastRejectMs: Long = 0L,
    @SerialName("reject_count")
    val rejectCount: Int = 0,
    @SerialName("access_count")
    val accessCount: Int = 0,
    @SerialName("background_access_count")
    val backgroundAccessCount: Int = 0,
    @SerialName("background_flag")
    val backgroundFlag: Boolean? = null,
)

/**
 * 解析后的 appops.query 原始查询批次封包。
 */
data class PrivacyAuditQueryEnvelope(
    val hours: Int,
    val queryTimeMs: Long,
    val windowStartMs: Long,
    val source: String,
    val packageFilter: String? = null,
    val truncated: Boolean = false,
    val records: List<PrivacyAppOpInput> = emptyList(),
    val parseWarnings: List<String> = emptyList(),
)

/**
 * 可解释的风险命中依据。
 */
@Serializable
data class PrivacyRiskEvidence(
    @SerialName("rule_id")
    val ruleId: String,
    val level: String,
    val tag: String,
    val reason: String,
    @SerialName("related_ops")
    val relatedOps: List<String> = emptyList(),
    @SerialName("related_categories")
    val relatedCategories: List<String> = emptyList(),
)

/**
 * 应用内单项敏感操作的聚合明细。
 */
@Serializable
data class PrivacyAppOpDetail(
    @SerialName("op_name")
    val opName: String,
    val category: String,
    @SerialName("category_label")
    val categoryLabel: String,
    val mode: String,
    @SerialName("mode_label")
    val modeLabel: String,
    @SerialName("last_access_ms")
    val lastAccessMs: Long,
    @SerialName("last_foreground_ms")
    val lastForegroundMs: Long = 0L,
    @SerialName("last_background_ms")
    val lastBackgroundMs: Long = 0L,
    @SerialName("last_reject_ms")
    val lastRejectMs: Long = 0L,
    @SerialName("access_count")
    val accessCount: Int = 0,
    @SerialName("background_access_count")
    val backgroundAccessCount: Int = 0,
    @SerialName("reject_count")
    val rejectCount: Int = 0,
    @SerialName("accessed_in_background")
    val accessedInBackground: Boolean = false,
    @SerialName("accessed_in_foreground")
    val accessedInForeground: Boolean = false,
)

/**
 * 按应用聚合的隐私审计明细。
 */
@Serializable
data class PrivacyAppAuditSummary(
    @SerialName("package_name")
    val packageName: String,
    @SerialName("app_label")
    val appLabel: String,
    val uid: Int = -1,
    @SerialName("risk_level")
    val riskLevel: String,
    @SerialName("risk_label")
    val riskLabel: String,
    @SerialName("risk_tags")
    val riskTags: List<String>,
    @SerialName("risk_evidences")
    val riskEvidences: List<PrivacyRiskEvidence>,
    @SerialName("total_ops_count")
    val totalOpsCount: Int,
    @SerialName("total_access_count")
    val totalAccessCount: Int,
    @SerialName("background_ops_count")
    val backgroundOpsCount: Int,
    @SerialName("background_access_count")
    val backgroundAccessCount: Int,
    @SerialName("total_reject_count")
    val totalRejectCount: Int,
    @SerialName("has_foreground_usage")
    val hasForegroundUsage: Boolean,
    @SerialName("last_access_ms")
    val lastAccessMs: Long,
    @SerialName("last_foreground_ms")
    val lastForegroundMs: Long = 0L,
    @SerialName("last_background_ms")
    val lastBackgroundMs: Long = 0L,
    @SerialName("last_reject_ms")
    val lastRejectMs: Long = 0L,
    val categories: List<String>,
    @SerialName("category_labels")
    val categoryLabels: List<String>,
    @SerialName("mode_counts")
    val modeCounts: Map<String, Int>,
    val ops: List<PrivacyAppOpDetail>,
)

/**
 * 按敏感权限类别汇总的排行条目。
 */
@Serializable
data class PrivacyCategoryRankingItem(
    val category: String,
    @SerialName("category_label")
    val categoryLabel: String,
    @SerialName("app_count")
    val appCount: Int,
    @SerialName("ops_count")
    val opsCount: Int,
    @SerialName("total_access_count")
    val totalAccessCount: Int,
    @SerialName("background_app_count")
    val backgroundAppCount: Int,
    @SerialName("background_access_count")
    val backgroundAccessCount: Int,
    @SerialName("total_reject_count")
    val totalRejectCount: Int,
    @SerialName("last_access_ms")
    val lastAccessMs: Long,
    @SerialName("top_packages")
    val topPackages: List<String>,
)

/**
 * 最近访问时间线条目。
 */
@Serializable
data class PrivacyTimelineEvent(
    @SerialName("timestamp_ms")
    val timestampMs: Long,
    @SerialName("package_name")
    val packageName: String,
    @SerialName("app_label")
    val appLabel: String,
    @SerialName("op_name")
    val opName: String,
    val category: String,
    @SerialName("category_label")
    val categoryLabel: String,
    val mode: String,
    @SerialName("mode_label")
    val modeLabel: String,
    @SerialName("is_background")
    val isBackground: Boolean,
    @SerialName("is_rejected")
    val isRejected: Boolean = false,
    @SerialName("reject_count")
    val rejectCount: Int = 0,
    @SerialName("risk_level")
    val riskLevel: String,
)

/**
 * 审计报告总览。
 */
@Serializable
data class PrivacyAuditOverview(
    @SerialName("total_apps")
    val totalApps: Int,
    @SerialName("high_risk_apps")
    val highRiskApps: Int,
    @SerialName("medium_risk_apps")
    val mediumRiskApps: Int,
    @SerialName("low_risk_apps")
    val lowRiskApps: Int,
    @SerialName("normal_apps")
    val normalApps: Int,
    @SerialName("apps_with_background_access")
    val appsWithBackgroundAccess: Int,
    @SerialName("total_sensitive_ops")
    val totalSensitiveOps: Int,
    @SerialName("total_access_count")
    val totalAccessCount: Int,
    @SerialName("total_background_ops")
    val totalBackgroundOps: Int,
    @SerialName("total_background_access_count")
    val totalBackgroundAccessCount: Int,
    @SerialName("total_reject_count")
    val totalRejectCount: Int,
    @SerialName("top_risk_packages")
    val topRiskPackages: List<String>,
    @SerialName("top_category")
    val topCategory: String? = null,
    @SerialName("top_category_label")
    val topCategoryLabel: String? = null,
    val headline: String,
)

/**
 * WishGhost AppOps 隐私审计结构化报告（供包2 UI 与大脑端查询共用）。
 */
@Serializable
data class PrivacyAuditReport(
    @SerialName("schema_version")
    val schemaVersion: Int = SCHEMA_VERSION,
    @SerialName("generated_at_ms")
    val generatedAtMs: Long,
    @SerialName("query_time_ms")
    val queryTimeMs: Long,
    @SerialName("window_start_ms")
    val windowStartMs: Long,
    val hours: Int,
    val source: String,
    @SerialName("package_filter")
    val packageFilter: String? = null,
    val truncated: Boolean = false,
    val overview: PrivacyAuditOverview,
    val apps: List<PrivacyAppAuditSummary>,
    @SerialName("category_ranking")
    val categoryRanking: List<PrivacyCategoryRankingItem>,
    @SerialName("recent_timeline")
    val recentTimeline: List<PrivacyTimelineEvent>,
    val warnings: List<String> = emptyList(),
) {
    fun toJsonObject(): JsonObject = wireJson.encodeToJsonElement(this).jsonObject

    fun toJsonString(): String = wireJson.encodeToString(this)

    companion object {
        const val SCHEMA_VERSION = 1

        internal val wireJson: Json = Json {
            encodeDefaults = true
            explicitNulls = false
            ignoreUnknownKeys = true
        }
    }
}
