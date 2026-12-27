package io.github.wonceylan.wishghost.program

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.util.Calendar
import java.util.TimeZone

@Serializable
data class ProgramTriggerConfig(
    // schedule 字段
    val mode: String? = null,
    @SerialName("trigger_at_ms") val triggerAtMs: Long? = null,
    val hour: Int? = null,
    val minute: Int? = null,
    // notification / app_open 字段
    @SerialName("package_name") val packageName: String? = null,
    val keywords: List<String> = emptyList(),
    @SerialName("match_mode") val matchMode: String = ProgramTriggerParser.MATCH_MODE_ANY,
    @SerialName("ignore_case") val ignoreCase: Boolean = true,
    @SerialName("ignore_ongoing") val ignoreOngoing: Boolean = true,
    // 通用防抖冷却（秒）
    @SerialName("cooldown_sec") val cooldownSec: Int = ProgramTriggerParser.DEFAULT_COOLDOWN_SEC,
)

@Serializable
data class StoredProgramTrigger(
    @SerialName("trigger_id") val triggerId: String,
    @SerialName("program_name") val programName: String,
    val type: String,
    val enabled: Boolean = false,
    val config: ProgramTriggerConfig,
    val args: JsonObject = JsonObject(emptyMap()),
    @SerialName("created_at_sec") val createdAtSec: Long,
    @SerialName("updated_at_sec") val updatedAtSec: Long,
    @SerialName("last_triggered_at_ms") val lastTriggeredAtMs: Long? = null,
    @SerialName("trigger_count") val triggerCount: Long = 0L,
    @SerialName("last_result_code") val lastResultCode: String? = null,
)

/**
 * 触发执行主动上报脑端的事件载荷。
 * 外层沿用既有 `event.notification` 信封通道（兼容未改动的盲中继 `/v1/events` 白名单），
 * 内层 `event = "program_triggered"` 严格区分来源，绝不包含敏感参数值或通知原文。
 */
@Serializable
data class ProgramTriggerEventPayload(
    val event: String = "program_triggered",
    @SerialName("trigger_id") val triggerId: String,
    @SerialName("trigger_type") val triggerType: String,
    @SerialName("program_name") val programName: String,
    @SerialName("task_id") val taskId: String,
    val phase: String,
    val ok: Boolean,
    val code: String,
    @SerialName("duration_ms") val durationMs: Long = 0L,
    @SerialName("triggered_at_ms") val triggeredAtMs: Long,
    @SerialName("matched_package") val matchedPackage: String? = null,
    val summary: String,
)

sealed class TriggerValidationResult<out T> {
    data class Valid<T>(val value: T) : TriggerValidationResult<T>()
    data class Invalid(
        val errorCode: String,
        val message: String,
    ) : TriggerValidationResult<Nothing>()
}

data class ParsedTriggerBindSpec(
    val triggerId: String?,
    val programName: String,
    val type: String,
    val enabled: Boolean,
    val config: ProgramTriggerConfig,
    val args: JsonObject,
)

/**
 * Guarded Program 触发器解析、安全校验、定时推算与匹配逻辑（纯 Kotlin，便于 JVM 单测）。
 */
object ProgramTriggerParser {

    const val TYPE_SCHEDULE = "schedule"
    const val TYPE_NOTIFICATION = "notification"
    const val TYPE_APP_OPEN = "app_open"

    const val SCHEDULE_MODE_ONCE = "once"
    const val SCHEDULE_MODE_DAILY = "daily"

    const val MATCH_MODE_ANY = "any"
    const val MATCH_MODE_ALL = "all"

    const val OP_BIND = "bind"
    const val OP_LIST = "list"
    const val OP_DELETE = "delete"
    const val OP_ENABLE = "enable"
    const val OP_DISABLE = "disable"

    const val MAX_TRIGGERS_TOTAL = 20
    const val MAX_TRIGGERS_PER_PROGRAM = 8
    const val MAX_KEYWORDS = 10
    const val MAX_KEYWORD_LENGTH = 64
    const val MIN_COOLDOWN_SEC = 10
    const val MAX_COOLDOWN_SEC = 86_400
    const val DEFAULT_COOLDOWN_SEC = 60
    const val MAX_ONCE_HORIZON_MS = 365L * 24L * 60L * 60L * 1000L

    val allowedTypes: Set<String> = setOf(
        TYPE_SCHEDULE,
        TYPE_NOTIFICATION,
        TYPE_APP_OPEN,
    )

    private val triggerIdRegex = Regex("^[a-zA-Z0-9._-]{1,64}$")
    private val packageNameRegex = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    fun isValidTriggerId(id: String?): Boolean {
        val trimmed = id?.trim().orEmpty()
        return trimmed.isNotEmpty() && triggerIdRegex.matches(trimmed)
    }

    fun isValidPackageName(pkg: String?): Boolean {
        val trimmed = pkg?.trim().orEmpty()
        return trimmed.isNotEmpty() && trimmed.length <= 256 && packageNameRegex.matches(trimmed)
    }

    fun normalizeOp(raw: String?): String? = when (raw?.trim()?.lowercase()) {
        "bind", "add", "create", "upsert", "save" -> OP_BIND
        "list", "get" -> OP_LIST
        "delete", "remove", "unbind" -> OP_DELETE
        "enable", "start" -> OP_ENABLE
        "disable", "stop" -> OP_DISABLE
        else -> null
    }

    fun parseBindParams(
        params: JsonObject,
        nowMs: Long,
    ): TriggerValidationResult<ParsedTriggerBindSpec> {
        val triggerIdElem = params["trigger_id"]
        val triggerId = when (triggerIdElem) {
            null, is JsonNull -> null
            is JsonPrimitive -> {
                if (!triggerIdElem.isString) {
                    return TriggerValidationResult.Invalid(
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "trigger_id 必须为字符串",
                    )
                }
                val id = triggerIdElem.content.trim()
                if (!isValidTriggerId(id)) {
                    return TriggerValidationResult.Invalid(
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "trigger_id 必须为 1..64 位字母/数字/._- 字符",
                    )
                }
                id
            }
            else -> return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "trigger_id 必须为字符串",
            )
        }

        val programName = (params.stringField("program_name") ?: params.stringField("name"))?.trim().orEmpty()
        if (!GuardedProgramParser.isValidProgramName(programName)) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "program_name 必须为合法程序名",
            )
        }

        val type = params.stringField("type")?.trim()?.lowercase().orEmpty()
        if (type !in allowedTypes) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "type 仅支持 schedule / notification / app_open",
            )
        }

        // 默认关：未传 enabled 时强制 false
        val enabled = when (val enElem = params["enabled"]) {
            null, is JsonNull -> false
            is JsonPrimitive -> enElem.booleanOrNull
                ?: return TriggerValidationResult.Invalid(
                    ErrorCodes.ERR_INVALID_PARAMS,
                    "enabled 必须为布尔值",
                )
            else -> return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "enabled 必须为布尔值",
            )
        }

        val configObj = (params["config"] as? JsonObject) ?: params
        val cooldownSec = when (val cdElem = configObj["cooldown_sec"] ?: params["cooldown_sec"]) {
            null, is JsonNull -> DEFAULT_COOLDOWN_SEC
            is JsonPrimitive -> {
                val parsed = if (!cdElem.isString) cdElem.intOrNull else null
                if (parsed == null || parsed !in MIN_COOLDOWN_SEC..MAX_COOLDOWN_SEC) {
                    return TriggerValidationResult.Invalid(
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "cooldown_sec 必须为 $MIN_COOLDOWN_SEC..$MAX_COOLDOWN_SEC 之间的整数",
                    )
                }
                parsed
            }
            else -> return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "cooldown_sec 必须为整数",
            )
        }

        val argsElem = params["args"]
        val argsObj = when (argsElem) {
            null, is JsonNull -> JsonObject(emptyMap())
            is JsonObject -> argsElem
            else -> return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "args 必须为 JSON 对象",
            )
        }

        val config = when (type) {
            TYPE_SCHEDULE -> {
                when (val parsed = parseScheduleConfig(configObj, cooldownSec, nowMs)) {
                    is TriggerValidationResult.Invalid -> return parsed
                    is TriggerValidationResult.Valid -> parsed.value
                }
            }
            TYPE_NOTIFICATION -> {
                when (val parsed = parseNotificationConfig(configObj, cooldownSec)) {
                    is TriggerValidationResult.Invalid -> return parsed
                    is TriggerValidationResult.Valid -> parsed.value
                }
            }
            TYPE_APP_OPEN -> {
                when (val parsed = parseAppOpenConfig(configObj, cooldownSec)) {
                    is TriggerValidationResult.Invalid -> return parsed
                    is TriggerValidationResult.Valid -> parsed.value
                }
            }
            else -> return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "不支持的触发器类型: $type",
            )
        }

        return TriggerValidationResult.Valid(
            ParsedTriggerBindSpec(
                triggerId = triggerId,
                programName = programName,
                type = type,
                enabled = enabled,
                config = config,
                args = argsObj,
            ),
        )
    }

    private fun parseScheduleConfig(
        obj: JsonObject,
        cooldownSec: Int,
        nowMs: Long,
    ): TriggerValidationResult<ProgramTriggerConfig> {
        val mode = obj.stringField("mode")?.trim()?.lowercase().orEmpty()
        return when (mode) {
            SCHEDULE_MODE_ONCE -> {
                val atPrim = obj["trigger_at_ms"] as? JsonPrimitive
                val triggerAtMs = if (atPrim != null && !atPrim.isString) atPrim.longOrNull else null
                if (triggerAtMs == null || triggerAtMs <= 0L) {
                    return TriggerValidationResult.Invalid(
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "schedule(once) 必须指定合法的毫秒时间戳 trigger_at_ms",
                    )
                }
                if (triggerAtMs > nowMs + MAX_ONCE_HORIZON_MS) {
                    return TriggerValidationResult.Invalid(
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "schedule(once).trigger_at_ms 不能超过未来 365 天",
                    )
                }
                TriggerValidationResult.Valid(
                    ProgramTriggerConfig(
                        mode = SCHEDULE_MODE_ONCE,
                        triggerAtMs = triggerAtMs,
                        cooldownSec = cooldownSec,
                    ),
                )
            }
            SCHEDULE_MODE_DAILY -> {
                val hourPrim = obj["hour"] as? JsonPrimitive
                val minPrim = obj["minute"] as? JsonPrimitive
                val hour = if (hourPrim != null && !hourPrim.isString) hourPrim.intOrNull else null
                val minute = if (minPrim != null && !minPrim.isString) minPrim.intOrNull else null
                if (hour == null || hour !in 0..23) {
                    return TriggerValidationResult.Invalid(
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "schedule(daily).hour 必须为 0..23 之间的整数",
                    )
                }
                if (minute == null || minute !in 0..59) {
                    return TriggerValidationResult.Invalid(
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "schedule(daily).minute 必须为 0..59 之间的整数",
                    )
                }
                TriggerValidationResult.Valid(
                    ProgramTriggerConfig(
                        mode = SCHEDULE_MODE_DAILY,
                        hour = hour,
                        minute = minute,
                        cooldownSec = cooldownSec,
                    ),
                )
            }
            else -> TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "schedule.mode 仅支持 once 或 daily",
            )
        }
    }

    private fun parseNotificationConfig(
        obj: JsonObject,
        cooldownSec: Int,
    ): TriggerValidationResult<ProgramTriggerConfig> {
        val pkg = (obj.stringField("package_name") ?: obj.stringField("package"))?.trim().orEmpty()
        if (!isValidPackageName(pkg)) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "notification.package_name 必须为合法 Android 包名",
            )
        }
        if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                "禁止为安全黑名单或执行器自身包名绑定通知触发器: $pkg",
            )
        }

        val keywordsElem = obj["keywords"] as? JsonArray
            ?: return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "notification.keywords 必须为非空字符串数组（1..$MAX_KEYWORDS 项）",
            )
        if (keywordsElem.isEmpty() || keywordsElem.size > MAX_KEYWORDS) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "notification.keywords 数量必须为 1..$MAX_KEYWORDS",
            )
        }
        val keywords = ArrayList<String>(keywordsElem.size)
        for ((idx, item) in keywordsElem.withIndex()) {
            val kw = (item as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
            if (kw.isEmpty() || kw.length > MAX_KEYWORD_LENGTH) {
                return TriggerValidationResult.Invalid(
                    ErrorCodes.ERR_INVALID_PARAMS,
                    "notification.keywords[$idx] 必须为 1..$MAX_KEYWORD_LENGTH 位非空字符串",
                )
            }
            keywords.add(kw)
        }

        val matchMode = obj.stringField("match_mode")?.trim()?.lowercase() ?: MATCH_MODE_ANY
        if (matchMode != MATCH_MODE_ANY && matchMode != MATCH_MODE_ALL) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "notification.match_mode 仅支持 any 或 all",
            )
        }

        val ignoreCase = when (val ic = obj["ignore_case"]) {
            null, is JsonNull -> true
            is JsonPrimitive -> ic.booleanOrNull
                ?: return TriggerValidationResult.Invalid(ErrorCodes.ERR_INVALID_PARAMS, "notification.ignore_case 必须为布尔值")
            else -> return TriggerValidationResult.Invalid(ErrorCodes.ERR_INVALID_PARAMS, "notification.ignore_case 必须为布尔值")
        }

        val ignoreOngoing = when (val io = obj["ignore_ongoing"]) {
            null, is JsonNull -> true
            is JsonPrimitive -> io.booleanOrNull
                ?: return TriggerValidationResult.Invalid(ErrorCodes.ERR_INVALID_PARAMS, "notification.ignore_ongoing 必须为布尔值")
            else -> return TriggerValidationResult.Invalid(ErrorCodes.ERR_INVALID_PARAMS, "notification.ignore_ongoing 必须为布尔值")
        }

        return TriggerValidationResult.Valid(
            ProgramTriggerConfig(
                packageName = pkg,
                keywords = keywords.distinct(),
                matchMode = matchMode,
                ignoreCase = ignoreCase,
                ignoreOngoing = ignoreOngoing,
                cooldownSec = cooldownSec,
            ),
        )
    }

    private fun parseAppOpenConfig(
        obj: JsonObject,
        cooldownSec: Int,
    ): TriggerValidationResult<ProgramTriggerConfig> {
        val pkg = (obj.stringField("package_name") ?: obj.stringField("package"))?.trim().orEmpty()
        if (!isValidPackageName(pkg)) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_INVALID_PARAMS,
                "app_open.package_name 必须为合法 Android 包名",
            )
        }
        if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            return TriggerValidationResult.Invalid(
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                "禁止为安全黑名单或执行器自身包名绑定应用打开触发器: $pkg",
            )
        }
        return TriggerValidationResult.Valid(
            ProgramTriggerConfig(
                packageName = pkg,
                cooldownSec = cooldownSec,
            ),
        )
    }

    /**
     * 计算 schedule 触发器下一次触发时间戳（毫秒）。
     * - once：若 triggerAtMs > nowMs 返回 triggerAtMs，否则返回 null（已过期）；
     * - daily：计算本地时区严格晚于 nowMs 的最近一次 (hour, minute, 0s, 0ms)。
     */
    fun computeNextScheduleFireAtMs(
        config: ProgramTriggerConfig,
        nowMs: Long,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Long? {
        return when (config.mode) {
            SCHEDULE_MODE_ONCE -> {
                val target = config.triggerAtMs ?: return null
                if (target > nowMs) target else null
            }
            SCHEDULE_MODE_DAILY -> {
                val hour = config.hour ?: return null
                val minute = config.minute ?: return null
                if (hour !in 0..23 || minute !in 0..59) return null
                val cal = Calendar.getInstance(timeZone).apply {
                    timeInMillis = nowMs
                    set(Calendar.HOUR_OF_DAY, hour)
                    set(Calendar.MINUTE, minute)
                    set(Calendar.SECOND, 0)
                    set(Calendar.MILLISECOND, 0)
                }
                if (cal.timeInMillis <= nowMs) {
                    cal.add(Calendar.DAY_OF_YEAR, 1)
                }
                cal.timeInMillis
            }
            else -> null
        }
    }

    fun matchesNotification(
        trigger: StoredProgramTrigger,
        packageName: String?,
        sanitizedTitle: String,
        sanitizedText: String,
        isOngoing: Boolean,
    ): Boolean {
        if (!trigger.enabled || trigger.type != TYPE_NOTIFICATION) return false
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            return false
        }
        val expectedPkg = trigger.config.packageName?.trim().orEmpty()
        if (!pkg.equals(expectedPkg, ignoreCase = true)) return false
        if (trigger.config.ignoreOngoing && isOngoing) return false
        val keywords = trigger.config.keywords
        if (keywords.isEmpty()) return false
        val haystack = buildString {
            if (sanitizedTitle.isNotBlank()) append(sanitizedTitle)
            if (sanitizedText.isNotBlank()) {
                if (isNotEmpty()) append('\n')
                append(sanitizedText)
            }
        }
        if (haystack.isEmpty()) return false
        return if (trigger.config.matchMode == MATCH_MODE_ALL) {
            keywords.all { kw -> haystack.contains(kw, ignoreCase = trigger.config.ignoreCase) }
        } else {
            keywords.any { kw -> haystack.contains(kw, ignoreCase = trigger.config.ignoreCase) }
        }
    }

    fun matchesAppOpen(
        trigger: StoredProgramTrigger,
        packageName: String?,
    ): Boolean {
        if (!trigger.enabled || trigger.type != TYPE_APP_OPEN) return false
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            return false
        }
        val expectedPkg = trigger.config.packageName?.trim().orEmpty()
        return expectedPkg.isNotEmpty() && pkg.equals(expectedPkg, ignoreCase = true)
    }

    fun formatCompactSummary(trigger: StoredProgramTrigger): String = when (trigger.type) {
        TYPE_SCHEDULE -> when (trigger.config.mode) {
            SCHEDULE_MODE_DAILY -> {
                val hh = (trigger.config.hour ?: 0).toString().padStart(2, '0')
                val mm = (trigger.config.minute ?: 0).toString().padStart(2, '0')
                "daily $hh:$mm"
            }
            SCHEDULE_MODE_ONCE -> "once@${trigger.config.triggerAtMs ?: 0L}"
            else -> "schedule"
        }
        TYPE_NOTIFICATION -> "pkg=${trigger.config.packageName ?: "?"}, keywords=${trigger.config.keywords.size}(${trigger.config.matchMode})"
        TYPE_APP_OPEN -> "pkg=${trigger.config.packageName ?: "?"}"
        else -> trigger.type
    }

    fun toMetadataJson(
        trigger: StoredProgramTrigger,
        nowMs: Long,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): JsonObject = buildJsonObject {
        put("trigger_id", trigger.triggerId)
        put("program_name", trigger.programName)
        put("type", trigger.type)
        put("enabled", trigger.enabled)
        put("summary", formatCompactSummary(trigger))
        put(
            "config",
            buildJsonObject {
                trigger.config.mode?.let { put("mode", it) }
                trigger.config.triggerAtMs?.let { put("trigger_at_ms", it) }
                trigger.config.hour?.let { put("hour", it) }
                trigger.config.minute?.let { put("minute", it) }
                trigger.config.packageName?.let { put("package_name", it) }
                if (trigger.type == TYPE_NOTIFICATION) {
                    put("keyword_count", trigger.config.keywords.size)
                    put("match_mode", trigger.config.matchMode)
                    put("ignore_case", trigger.config.ignoreCase)
                    put("ignore_ongoing", trigger.config.ignoreOngoing)
                }
                put("cooldown_sec", trigger.config.cooldownSec)
            },
        )
        // 绝不回传 args 明文值，仅返回参数名列表
        put("has_args", trigger.args.isNotEmpty())
        put(
            "arg_keys",
            buildJsonArray {
                trigger.args.keys.sorted().forEach { add(JsonPrimitive(it)) }
            },
        )
        put("created_at_sec", trigger.createdAtSec)
        put("updated_at_sec", trigger.updatedAtSec)
        trigger.lastTriggeredAtMs?.let { put("last_triggered_at_ms", it) }
        put("trigger_count", trigger.triggerCount)
        trigger.lastResultCode?.let { put("last_result_code", it) }
        if (trigger.enabled && trigger.type == TYPE_SCHEDULE) {
            computeNextScheduleFireAtMs(trigger.config, nowMs, timeZone)?.let {
                put("next_fire_at_ms", it)
            }
        }
    }

    private fun JsonObject.stringField(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.content else null
    }
}
