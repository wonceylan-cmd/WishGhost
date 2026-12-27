package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.dhizuku.AppManagementGuard
import io.github.wonceylan.wishghost.dhizuku.AppTargetMetadata
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * 第三批上半 Shizuku 扩展通道接口：系统开关、权限改写、诊断查询、只读 shell 白名单模板。
 */
interface ShizukuSystemControlOperations {
    fun currentStatus(): ShizukuStatus
    fun executeSystemSettingOp(requestJson: String): ShizukuOperationResult<String>
    fun executePermissionOp(requestJson: String): ShizukuOperationResult<String>
    fun executeDiagnosticQuery(requestJson: String): ShizukuOperationResult<String>
    fun executeReadonlyShellTemplate(requestJson: String): ShizukuOperationResult<String>
}

// ---------------------------------------------------------------------------
// Shared validation catalogs (used by both app handlers & Shizuku UserService)
// ---------------------------------------------------------------------------

/**
 * 权限改写白名单与提权拦截目录（appops.set / app.permission_set 共享）。
 */
object RuntimePermissionCatalog {
    val ALLOWED_APPOPS_MODES: Set<String> = setOf(
        "allow",
        "ignore",
        "deny",
        "default",
        "foreground",
    )

    val PRIVILEGED_ESCALATION_OPS: Set<String> = setOf(
        "REQUEST_INSTALL_PACKAGES",
        "BIND_ACCESSIBILITY_SERVICE",
        "ACCESS_NOTIFICATIONS",
        "WRITE_SETTINGS",
        "MANAGE_EXTERNAL_STORAGE",
        "SYSTEM_ALERT_WINDOW",
        "GET_USAGE_STATS",
        "LOADER_USAGE_STATS",
        "ACTIVATE_VPN",
        "ACTIVATE_PLATFORM_VPN",
    )

    val ALLOWED_RUNTIME_PERMISSIONS: Set<String> = setOf(
        // Location
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        // Camera & Microphone
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        // Contacts & Calendar
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
        // Storage & Media
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
        // Phone & Call log
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.CALL_PHONE",
        "android.permission.ANSWER_PHONE_CALLS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        // SMS
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_MMS",
        "android.permission.RECEIVE_WAP_PUSH",
        // Sensors & Activity
        "android.permission.BODY_SENSORS",
        "android.permission.BODY_SENSORS_BACKGROUND",
        "android.permission.ACTIVITY_RECOGNITION",
        // Nearby & Notifications (Android 12/13+)
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.BLUETOOTH_ADVERTISE",
        "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.UWB_RANGING",
    )

    val PRIVILEGED_DENIED_PERMISSIONS: Set<String> = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
        "android.permission.BIND_VPN_SERVICE",
        "android.permission.INSTALL_PACKAGES",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.DELETE_PACKAGES",
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.WRITE_SETTINGS",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.READ_LOGS",
        "android.permission.DUMP",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.INTERACT_ACROSS_USERS",
        "android.permission.INTERACT_ACROSS_USERS_FULL",
    )

    private val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")
    private val APPOP_NAME_REGEX = Regex("^[A-Za-z][A-Za-z0-9_:]{1,95}$")
    private val PERMISSION_NAME_REGEX = Regex("^android\\.permission\\.[A-Z0-9_]{2,96}$")

    fun normalizePackageName(raw: String?): String? {
        val cleaned = raw?.trim().orEmpty()
        if (cleaned.isEmpty() || cleaned.length > 256 || !PACKAGE_NAME_REGEX.matches(cleaned)) {
            return null
        }
        return cleaned
    }

    fun normalizeAppOp(raw: String?): String? {
        val cleaned = raw?.trim().orEmpty()
        if (cleaned.isEmpty() || !APPOP_NAME_REGEX.matches(cleaned)) return null
        val shortName = cleaned.substringAfter(':').uppercase(Locale.US)
        if (shortName.isEmpty() || !Regex("^[A-Z][A-Z0-9_]{1,80}$").matches(shortName)) return null
        return shortName
    }

    fun normalizeAppOpMode(raw: String?): String? {
        val cleaned = raw?.trim()?.lowercase(Locale.US).orEmpty()
        return if (cleaned in ALLOWED_APPOPS_MODES) cleaned else null
    }

    fun isEscalationAppOpGrant(opName: String, mode: String): Boolean {
        val upper = opName.uppercase(Locale.US)
        val lowerMode = mode.lowercase(Locale.US)
        return upper in PRIVILEGED_ESCALATION_OPS && (lowerMode == "allow" || lowerMode == "foreground")
    }

    sealed class PermissionValidationResult {
        data class Allowed(val permission: String) : PermissionValidationResult()
        data class Denied(val code: String, val message: String) : PermissionValidationResult()
    }

    fun validateRuntimePermission(raw: String?): PermissionValidationResult {
        val cleaned = raw?.trim().orEmpty()
        if (cleaned.isEmpty() || !PERMISSION_NAME_REGEX.matches(cleaned)) {
            return PermissionValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "permission 必须为标准 android.permission.* 运行时权限名",
            )
        }
        if (cleaned in PRIVILEGED_DENIED_PERMISSIONS) {
            return PermissionValidationResult.Denied(
                code = ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                message = "禁止通过 app.permission_set 改写高危/系统特权权限：$cleaned",
            )
        }
        if (cleaned !in ALLOWED_RUNTIME_PERMISSIONS) {
            return PermissionValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "permission '$cleaned' 不在允许的运行时权限白名单内",
            )
        }
        return PermissionValidationResult.Allowed(cleaned)
    }
}

/**
 * 只读 shell 白名单模板目录与防注入校验器（绝不接受任意命令字符串拼接）。
 */
object ReadonlyShellTemplateCatalog {
    const val TEMPLATE_DUMPSYS_SERVICE = "dumpsys_service"
    const val TEMPLATE_SETTINGS_GET = "settings_get"
    const val TEMPLATE_PM_LIST = "pm_list"
    const val TEMPLATE_GETPROP = "getprop"
    const val TEMPLATE_PING = "ping"

    const val DEFAULT_TIMEOUT_MS = 5_000L
    const val MIN_TIMEOUT_MS = 1_000L
    const val MAX_TIMEOUT_MS = 10_000L

    const val DEFAULT_MAX_OUTPUT_BYTES = 32_768
    const val MIN_MAX_OUTPUT_BYTES = 256
    const val MAX_MAX_OUTPUT_BYTES = 65_536

    const val DEFAULT_PING_COUNT = 3
    const val MIN_PING_COUNT = 1
    const val MAX_PING_COUNT = 5
    const val DEFAULT_PING_TIMEOUT_SEC = 2
    const val MIN_PING_TIMEOUT_SEC = 1
    const val MAX_PING_TIMEOUT_SEC = 5

    val ALLOWED_TEMPLATES: Set<String> = setOf(
        TEMPLATE_DUMPSYS_SERVICE,
        TEMPLATE_SETTINGS_GET,
        TEMPLATE_PM_LIST,
        TEMPLATE_GETPROP,
        TEMPLATE_PING,
    )

    val FORBIDDEN_RAW_COMMAND_KEYS: Set<String> = setOf(
        "command",
        "cmd",
        "raw_command",
        "shell",
        "script",
        "argv",
        "args",
        "raw",
    )

    val ALLOWED_DUMPSYS_SERVICES: Set<String> = setOf(
        "battery",
        "power",
        "display",
        "window",
        "activity",
        "connectivity",
        "wifi",
        "bluetooth_manager",
        "audio",
        "meminfo",
        "cpuinfo",
        "diskstats",
        "thermalservice",
        "netstats",
        "usagestats",
        "package",
        "notification",
        "alarm",
        "jobscheduler",
    )

    val ALLOWED_ACTIVITY_SUBARGS: Set<String> = setOf(
        "top",
        "activities",
        "processes",
        "services",
    )

    val ALLOWED_WINDOW_SUBARGS: Set<String> = setOf(
        "displays",
        "windows",
        "policy",
    )

    val ALLOWED_SETTINGS_NAMESPACES: Set<String> = setOf("system", "global", "secure")

    // 严格只读白名单键：排除 android_id、adb_*、lockscreen*、enabled_notification_listeners、vpn* 等敏感键
    val ALLOWED_SETTINGS_KEYS: Set<String> = setOf(
        "screen_brightness",
        "screen_brightness_mode",
        "screen_off_timeout",
        "accelerometer_rotation",
        "user_rotation",
        "font_scale",
        "time_12_24",
        "haptic_feedback_enabled",
        "sound_effects_enabled",
        "volume_music_speaker",
        "volume_ring_speaker",
        "volume_alarm_speaker",
        "volume_notification_speaker",
        "zen_mode",
        "wifi_on",
        "bluetooth_on",
        "airplane_mode_on",
        "location_mode",
        "auto_time",
        "auto_time_zone",
        "low_power",
        "stay_on_while_plugged_in",
        "window_animation_scale",
        "transition_animation_scale",
        "animator_duration_scale",
        "device_name",
        "ui_night_mode",
        "night_display_activated",
        "mobile_data",
        "data_roaming",
        "adaptive_battery_management_enabled",
        "battery_saver_constants",
    )

    val ALLOWED_PM_LIST_TARGETS: Set<String> = setOf(
        "packages",
        "features",
        "libraries",
        "users",
        "instrumentation",
    )

    val ALLOWED_PM_PACKAGE_FILTERS: Map<String, String> = mapOf(
        "third_party" to "-3",
        "system" to "-s",
        "enabled" to "-e",
        "disabled" to "-d",
    )

    // 严格非敏感只读系统属性键（排除 serialno / IMEI / MAC / 基带识别码）
    val ALLOWED_GETPROP_KEYS: Set<String> = setOf(
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.build.version.security_patch",
        "ro.build.display.id",
        "ro.build.fingerprint",
        "ro.build.type",
        "ro.product.model",
        "ro.product.manufacturer",
        "ro.product.brand",
        "ro.product.device",
        "ro.product.name",
        "ro.product.cpu.abi",
        "ro.product.cpu.abilist",
        "ro.hardware",
        "ro.board.platform",
        "ro.soc.model",
        "persist.sys.timezone",
        "persist.sys.locale",
        "sys.boot_completed",
        "gsm.sim.state",
        "ro.miui.ui.version.name",
        "ro.build.version.oplusrom",
        "ro.vendor.build.fingerprint",
    )

    private val SHELL_META_CHARS = charArrayOf(
        ';', '|', '&', '$', '`', '(', ')', '<', '>', '\\', '\'', '"',
        '*', '?', '[', ']', '{', '}', '~', '!', '#', '\n', '\r', '\u0000',
    )

    private val SAFE_PM_QUERY_REGEX = Regex("^[A-Za-z0-9._]{1,64}$")
    private val IPV4_REGEX = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")
    private val HOSTNAME_REGEX = Regex("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")

    data class ValidatedShellCommand(
        val template: String,
        val argv: List<String>,
        val timeoutMs: Long,
        val maxOutputBytes: Int,
        val auditSummaryTag: String,
    )

    sealed class ValidationResult {
        data class Allowed(val command: ValidatedShellCommand) : ValidationResult()
        data class Denied(val code: String, val message: String) : ValidationResult()
    }

    fun containsShellMetachar(value: String): Boolean {
        return value.any { ch -> ch.isWhitespace() || ch.isISOControl() || ch in SHELL_META_CHARS }
    }

    fun isValidPingHost(host: String): Boolean {
        if (host.isEmpty() || host.length > 253 || host.startsWith("-") || containsShellMetachar(host)) {
            return false
        }
        val ipMatch = IPV4_REGEX.matchEntire(host)
        if (ipMatch != null) {
            return (1..4).all { idx ->
                val octet = ipMatch.groupValues[idx].toIntOrNull()
                octet != null && octet in 0..255
            }
        }
        return HOSTNAME_REGEX.matches(host)
    }

    fun validateAndBuild(params: JsonObject): ValidationResult {
        val rawCmdKey = FORBIDDEN_RAW_COMMAND_KEYS.firstOrNull { key ->
            params.containsKey(key) && params[key] !is JsonNull
        }
        if (rawCmdKey != null) {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                message = "shell.readonly 严禁传入任意命令字符串参数 '$rawCmdKey'，仅允许预置只读模板",
            )
        }

        val templateRaw = extractSafeString(params, "template")
            ?: return ValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "缺少必填字符串参数 template（支持：${ALLOWED_TEMPLATES.sorted().joinToString(", ")}）",
            )
        val template = templateRaw.lowercase(Locale.US)
        if (template !in ALLOWED_TEMPLATES) {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                message = "不支持的 shell.readonly 模板 '$templateRaw'（仅允许：${ALLOWED_TEMPLATES.sorted().joinToString(", ")}）",
            )
        }

        val timeoutMs = parseBoundedLong(params, "timeout_ms", MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, DEFAULT_TIMEOUT_MS)
            ?: return ValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "timeout_ms 必须为 $MIN_TIMEOUT_MS..$MAX_TIMEOUT_MS 之间的整数",
            )
        val maxOutputBytes = parseBoundedInt(
            params,
            "max_output_bytes",
            MIN_MAX_OUTPUT_BYTES,
            MAX_MAX_OUTPUT_BYTES,
            DEFAULT_MAX_OUTPUT_BYTES,
        ) ?: return ValidationResult.Denied(
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "max_output_bytes 必须为 $MIN_MAX_OUTPUT_BYTES..$MAX_MAX_OUTPUT_BYTES 之间的整数",
        )

        return when (template) {
            TEMPLATE_DUMPSYS_SERVICE -> buildDumpsys(params, timeoutMs, maxOutputBytes)
            TEMPLATE_SETTINGS_GET -> buildSettingsGet(params, timeoutMs, maxOutputBytes)
            TEMPLATE_PM_LIST -> buildPmList(params, timeoutMs, maxOutputBytes)
            TEMPLATE_GETPROP -> buildGetprop(params, timeoutMs, maxOutputBytes)
            TEMPLATE_PING -> buildPing(params, timeoutMs, maxOutputBytes)
            else -> ValidationResult.Denied(
                code = ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                message = "不支持的只读模板：$template",
            )
        }
    }

    private fun buildDumpsys(
        params: JsonObject,
        timeoutMs: Long,
        maxOutputBytes: Int,
    ): ValidationResult {
        val service = extractSafeString(params, "service")?.lowercase(Locale.US)
            ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "dumpsys_service 缺少合法的 service 参数")
        if (containsShellMetachar(service) || service.startsWith("-") || service !in ALLOWED_DUMPSYS_SERVICES) {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                message = "dumpsys 服务 '$service' 不在只读白名单内",
            )
        }

        val hasSubArg = params.containsKey("sub_arg") && params["sub_arg"] !is JsonNull
        val argv = mutableListOf("dumpsys", service)
        var tag = "$TEMPLATE_DUMPSYS_SERVICE:$service"
        if (hasSubArg) {
            val subArg = extractSafeString(params, "sub_arg")
                ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "sub_arg 必须为合法非空字符串")
            if (containsShellMetachar(subArg) || subArg.startsWith("-")) {
                return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "sub_arg 包含非法字符或选项前缀")
            }
            when (service) {
                "activity" -> {
                    val norm = subArg.lowercase(Locale.US)
                    if (norm !in ALLOWED_ACTIVITY_SUBARGS) {
                        return ValidationResult.Denied(
                            ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                            "dumpsys activity 仅允许 sub_arg: ${ALLOWED_ACTIVITY_SUBARGS.sorted().joinToString(", ")}",
                        )
                    }
                    argv += norm
                    tag = "$tag/$norm"
                }
                "window" -> {
                    val norm = subArg.lowercase(Locale.US)
                    if (norm !in ALLOWED_WINDOW_SUBARGS) {
                        return ValidationResult.Denied(
                            ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                            "dumpsys window 仅允许 sub_arg: ${ALLOWED_WINDOW_SUBARGS.sorted().joinToString(", ")}",
                        )
                    }
                    argv += norm
                    tag = "$tag/$norm"
                }
                "package", "meminfo" -> {
                    val pkg = RuntimePermissionCatalog.normalizePackageName(subArg)
                        ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "dumpsys $service 的 sub_arg 必须为合法包名")
                    if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
                        return ValidationResult.Denied(
                            ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                            "禁止对黑名单或自身应用执行 dumpsys $service：$pkg",
                        )
                    }
                    argv += pkg
                    tag = "$tag/$pkg"
                }
                else -> return ValidationResult.Denied(
                    ErrorCodes.ERR_INVALID_PARAMS,
                    "dumpsys $service 不支持 sub_arg 参数",
                )
            }
        }
        return ValidationResult.Allowed(
            ValidatedShellCommand(
                template = TEMPLATE_DUMPSYS_SERVICE,
                argv = argv,
                timeoutMs = timeoutMs,
                maxOutputBytes = maxOutputBytes,
                auditSummaryTag = tag,
            ),
        )
    }

    private fun buildSettingsGet(
        params: JsonObject,
        timeoutMs: Long,
        maxOutputBytes: Int,
    ): ValidationResult {
        val ns = extractSafeString(params, "namespace")?.lowercase(Locale.US)
            ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "settings_get 缺少合法的 namespace（system/global/secure）")
        if (ns !in ALLOWED_SETTINGS_NAMESPACES) {
            return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "namespace 仅支持 system / global / secure")
        }
        val key = extractSafeString(params, "key")?.lowercase(Locale.US)
            ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "settings_get 缺少合法的 key 参数")
        if (containsShellMetachar(key) || key.startsWith("-") || key !in ALLOWED_SETTINGS_KEYS) {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                message = "settings_get 键 '$key' 不在只读安全白名单内",
            )
        }
        return ValidationResult.Allowed(
            ValidatedShellCommand(
                template = TEMPLATE_SETTINGS_GET,
                argv = listOf("settings", "get", ns, key),
                timeoutMs = timeoutMs,
                maxOutputBytes = maxOutputBytes,
                auditSummaryTag = "$TEMPLATE_SETTINGS_GET:$ns/$key",
            ),
        )
    }

    private fun buildPmList(
        params: JsonObject,
        timeoutMs: Long,
        maxOutputBytes: Int,
    ): ValidationResult {
        val target = (extractSafeString(params, "target") ?: "packages").lowercase(Locale.US)
        if (target !in ALLOWED_PM_LIST_TARGETS) {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                message = "pm_list 仅支持 target: ${ALLOWED_PM_LIST_TARGETS.sorted().joinToString(", ")}",
            )
        }
        val argv = mutableListOf("pm", "list", target)
        val hasFilter = params.containsKey("filter") && params["filter"] !is JsonNull
        val hasQuery = params.containsKey("query") && params["query"] !is JsonNull
        if ((hasFilter || hasQuery) && target != "packages") {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "pm_list 的 filter / query 参数仅支持 target=packages",
            )
        }
        if (hasFilter) {
            val filter = extractSafeString(params, "filter")?.lowercase(Locale.US)
                ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "filter 必须为字符串")
            val flag = ALLOWED_PM_PACKAGE_FILTERS[filter]
                ?: return ValidationResult.Denied(
                    ErrorCodes.ERR_INVALID_PARAMS,
                    "filter 仅支持: ${ALLOWED_PM_PACKAGE_FILTERS.keys.sorted().joinToString(", ")}",
                )
            argv += flag
        }
        if (hasQuery) {
            val query = extractSafeString(params, "query")
                ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "query 必须为非空字符串")
            if (query.startsWith("-") || containsShellMetachar(query) || !SAFE_PM_QUERY_REGEX.matches(query)) {
                return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "query 仅允许 1..64 位字母/数字/点/下划线且不可 '-' 开头")
            }
            argv += query
        }
        return ValidationResult.Allowed(
            ValidatedShellCommand(
                template = TEMPLATE_PM_LIST,
                argv = argv,
                timeoutMs = timeoutMs,
                maxOutputBytes = maxOutputBytes,
                auditSummaryTag = "$TEMPLATE_PM_LIST:$target",
            ),
        )
    }

    private fun buildGetprop(
        params: JsonObject,
        timeoutMs: Long,
        maxOutputBytes: Int,
    ): ValidationResult {
        val key = extractSafeString(params, "key")
            ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "getprop 缺少合法的 key 参数")
        if (containsShellMetachar(key) || key.startsWith("-") || key !in ALLOWED_GETPROP_KEYS) {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_TEMPLATE_NOT_ALLOWED,
                message = "getprop 键 '$key' 不在只读白名单内",
            )
        }
        return ValidationResult.Allowed(
            ValidatedShellCommand(
                template = TEMPLATE_GETPROP,
                argv = listOf("getprop", key),
                timeoutMs = timeoutMs,
                maxOutputBytes = maxOutputBytes,
                auditSummaryTag = "$TEMPLATE_GETPROP:$key",
            ),
        )
    }

    private fun buildPing(
        params: JsonObject,
        timeoutMs: Long,
        maxOutputBytes: Int,
    ): ValidationResult {
        val host = extractSafeString(params, "host")
            ?: return ValidationResult.Denied(ErrorCodes.ERR_INVALID_PARAMS, "ping 缺少合法的 host 参数")
        if (!isValidPingHost(host)) {
            return ValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "ping 参数 host 格式非法（仅允许标准 IPv4 或域名，严禁特殊字符或选项注入）",
            )
        }
        val count = parseBoundedInt(params, "count", MIN_PING_COUNT, MAX_PING_COUNT, DEFAULT_PING_COUNT)
            ?: return ValidationResult.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "ping 参数 count 必须为 $MIN_PING_COUNT..$MAX_PING_COUNT 之间的整数",
            )
        val waitSec = parseBoundedInt(
            params,
            "timeout_sec",
            MIN_PING_TIMEOUT_SEC,
            MAX_PING_TIMEOUT_SEC,
            DEFAULT_PING_TIMEOUT_SEC,
        ) ?: return ValidationResult.Denied(
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "ping 参数 timeout_sec 必须为 $MIN_PING_TIMEOUT_SEC..$MAX_PING_TIMEOUT_SEC 之间的整数",
        )
        return ValidationResult.Allowed(
            ValidatedShellCommand(
                template = TEMPLATE_PING,
                argv = listOf("ping", "-c", count.toString(), "-W", waitSec.toString(), host),
                timeoutMs = timeoutMs,
                maxOutputBytes = maxOutputBytes,
                auditSummaryTag = "$TEMPLATE_PING:count=$count",
            ),
        )
    }

    private fun extractSafeString(params: JsonObject, key: String): String? {
        val elem = params[key] ?: return null
        if (elem is JsonNull) return null
        val prim = elem as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        val cleaned = prim.content.trim()
        return cleaned.takeIf { it.isNotEmpty() && it.length <= 256 }
    }

    private fun parseBoundedInt(
        params: JsonObject,
        key: String,
        min: Int,
        max: Int,
        defaultValue: Int,
    ): Int? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return defaultValue
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) return null
        val parsed = prim.intOrNull ?: return null
        return parsed.takeIf { it in min..max }
    }

    private fun parseBoundedLong(
        params: JsonObject,
        key: String,
        min: Long,
        max: Long,
        defaultValue: Long,
    ): Long? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return defaultValue
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) return null
        val parsed = prim.content.toLongOrNull() ?: return null
        return parsed.takeIf { it in min..max }
    }
}

// ---------------------------------------------------------------------------
// WiFi SSID/BSSID redaction & diagnostic parsers (pure Kotlin, JVM-testable)
// ---------------------------------------------------------------------------

/**
 * WiFi SSID 与 BSSID 脱敏工具：
 * - 复用 SensitiveDataRedactor 检测敏感字符串；
 * - 对普通 SSID 做长度保留的中间打码（如 MyHomeWiFi -> My***i），绝不回传明文 SSID；
 * - 对 BSSID (MAC) 隐藏中间或后半段字节（aa:bb:**:**:ee:ff），避免精确定位隐私泄露。
 */
object WifiRedactor {
    private val MAC_REGEX = Regex("^([0-9a-fA-F]{2}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})$")
    private val UNKNOWN_SSIDS = setOf("<unknown ssid>", "unknown ssid", "0x", "null", "none")

    data class MaskedValue(
        val masked: String?,
        val redacted: Boolean,
    )

    fun maskSsid(raw: String?): MaskedValue {
        val trimmed = raw?.trim()?.removeSurrounding("\"")?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.lowercase(Locale.US) in UNKNOWN_SSIDS) {
            return MaskedValue(masked = null, redacted = false)
        }
        val sensitiveCheck = SensitiveDataRedactor.redactText(trimmed)
        if (sensitiveCheck.redactedCount > 0) {
            return MaskedValue(masked = SensitiveDataRedactor.REDACTED_PLACEHOLDER, redacted = true)
        }
        val masked = when {
            trimmed.length <= 2 -> "***"
            trimmed.length <= 4 -> "${trimmed.first()}***"
            else -> "${trimmed.take(2)}***${trimmed.last()}"
        }
        return MaskedValue(masked = masked, redacted = true)
    }

    fun maskBssid(raw: String?): MaskedValue {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed == "00:00:00:00:00:00" || trimmed == "02:00:00:00:00:00") {
            return MaskedValue(masked = null, redacted = false)
        }
        val m = MAC_REGEX.matchEntire(trimmed)
            ?: return MaskedValue(masked = SensitiveDataRedactor.REDACTED_PLACEHOLDER, redacted = true)
        val masked = "${m.groupValues[1].lowercase(Locale.US)}:${m.groupValues[2].lowercase(Locale.US)}:**:**:${m.groupValues[5].lowercase(Locale.US)}:${m.groupValues[6].lowercase(Locale.US)}"
        return MaskedValue(masked = masked, redacted = true)
    }

    fun frequencyToBand(freqMhz: Int?): String? = when {
        freqMhz == null || freqMhz <= 0 -> null
        freqMhz in 2400..2500 -> "2.4GHz"
        freqMhz in 4900..5900 -> "5GHz"
        freqMhz in 5925..7125 -> "6GHz"
        else -> "other"
    }
}

@Serializable
data class ProcessInfoEntry(
    val pid: Int,
    val ppid: Int = -1,
    val user: String = "",
    val rssKb: Long = 0L,
    val state: String = "",
    val name: String,
)

object ProcessListParser {
    private val WS_REGEX = Regex("\\s+")

    fun parsePsOutput(output: String): List<ProcessInfoEntry> {
        if (output.isBlank()) return emptyList()
        val entries = mutableListOf<ProcessInfoEntry>()
        for (rawLine in output.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val parts = line.split(WS_REGEX)
            if (parts.isEmpty()) continue
            val pid = parts[0].toIntOrNull() ?: continue
            if (pid <= 0) continue
            if (parts.size >= 6) {
                val ppid = parts[1].toIntOrNull() ?: -1
                val user = parts[2].take(32)
                val rss = parts[3].toLongOrNull() ?: 0L
                val state = parts[4].take(8)
                val name = parts[5].take(128)
                entries += ProcessInfoEntry(
                    pid = pid,
                    ppid = ppid,
                    user = user,
                    rssKb = rss.coerceAtLeast(0L),
                    state = state,
                    name = name,
                )
            } else if (parts.size >= 2) {
                entries += ProcessInfoEntry(
                    pid = pid,
                    name = parts[1].take(128),
                )
            }
        }
        return entries
    }
}

object PermissionReadbackParser {
    fun parseAppOpsGetMode(output: String, opName: String): String? {
        if (output.isBlank()) return null
        val targetUpper = opName.uppercase(Locale.US)
        for (rawLine in output.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            if (line.equals("No operations.", ignoreCase = true)) {
                return "default"
            }
            val colonIdx = line.indexOf(':')
            if (colonIdx <= 0) continue
            val left = line.substring(0, colonIdx).trim().substringAfter(':').uppercase(Locale.US)
            if (left == targetUpper) {
                val right = line.substring(colonIdx + 1).trim()
                val modeToken = right.substringBefore(';').substringBefore(' ').trim().lowercase(Locale.US)
                if (modeToken.isNotEmpty()) return modeToken
            }
        }
        return null
    }

    fun parseDumpsysRuntimePermissionGranted(output: String, permission: String): Boolean? {
        if (output.isBlank()) return null
        val targetPrefix = "$permission:"
        for (rawLine in output.lineSequence()) {
            val line = rawLine.trim()
            if (line.startsWith(targetPrefix)) {
                val lower = line.lowercase(Locale.US)
                if (lower.contains("granted=true")) return true
                if (lower.contains("granted=false")) return false
            }
        }
        return null
    }
}

object WifiDumpParser {
    private val SSID_REGEX = Regex("""SSID:\s*"?([^",\r\n]+)"?""")
    private val BSSID_REGEX = Regex("""BSSID:\s*([0-9a-fA-F:]{17})""")
    private val RSSI_REGEX = Regex("""RSSI:\s*(-?\d+)""")
    private val LINK_SPEED_REGEX = Regex("""Link speed:\s*(\d+)""")
    private val FREQ_REGEX = Regex("""Frequency:\s*(\d+)""")
    // dumpsys wifi scan line: BSSID  freq  rssi  flags  SSID
    private val SCAN_LINE_REGEX = Regex("""^\s*([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(\d{4})\s+(-?\d+)\s+(\[[^\]]*\])\s*(.*)$""")

    data class ParsedWifiScanItem(
        val ssidMasked: String?,
        val bssidMasked: String?,
        val frequencyMhz: Int,
        val band: String?,
        val rssiDbm: Int,
        val security: String,
        val redactedCount: Int,
    )

    data class ParsedWifiStatus(
        val wifiEnabled: Boolean,
        val connected: Boolean,
        val ssidMasked: String?,
        val bssidMasked: String?,
        val rssiDbm: Int?,
        val frequencyMhz: Int?,
        val band: String?,
        val linkSpeedMbps: Int?,
        val redactedCount: Int,
    )

    fun parseCmdWifiStatus(output: String): ParsedWifiStatus {
        val lower = output.lowercase(Locale.US)
        val wifiEnabled = lower.contains("wifi is enabled") || lower.contains("wifi is connected")
        val connected = lower.contains("wifi is connected to") ||
            (wifiEnabled && lower.contains("bssid:") && !lower.contains("not connected"))
        val rawSsid = SSID_REGEX.find(output)?.groupValues?.getOrNull(1)
        val rawBssid = BSSID_REGEX.find(output)?.groupValues?.getOrNull(1)
        val rssi = RSSI_REGEX.find(output)?.groupValues?.getOrNull(1)?.toIntOrNull()
        val freq = FREQ_REGEX.find(output)?.groupValues?.getOrNull(1)?.toIntOrNull()
        val linkSpeed = LINK_SPEED_REGEX.find(output)?.groupValues?.getOrNull(1)?.toIntOrNull()

        val maskedSsid = WifiRedactor.maskSsid(rawSsid)
        val maskedBssid = WifiRedactor.maskBssid(rawBssid)
        val redactedCount = (if (maskedSsid.redacted) 1 else 0) + (if (maskedBssid.redacted) 1 else 0)
        return ParsedWifiStatus(
            wifiEnabled = wifiEnabled,
            connected = connected,
            ssidMasked = maskedSsid.masked,
            bssidMasked = maskedBssid.masked,
            rssiDbm = rssi,
            frequencyMhz = freq,
            band = WifiRedactor.frequencyToBand(freq),
            linkSpeedMbps = linkSpeed,
            redactedCount = redactedCount,
        )
    }

    fun parseDumpsysWifiScanResults(output: String, limit: Int): List<ParsedWifiScanItem> {
        if (output.isBlank() || limit <= 0) return emptyList()
        val results = mutableListOf<ParsedWifiScanItem>()
        val seenBssids = HashSet<String>()
        for (rawLine in output.lineSequence()) {
            val m = SCAN_LINE_REGEX.matchEntire(rawLine) ?: continue
            val rawBssid = m.groupValues[1].lowercase(Locale.US)
            if (!seenBssids.add(rawBssid)) continue
            val freq = m.groupValues[2].toIntOrNull() ?: 0
            val rssi = m.groupValues[3].toIntOrNull() ?: 0
            val flags = m.groupValues[4]
            val rawSsid = m.groupValues[5].trim()

            val maskedSsid = WifiRedactor.maskSsid(rawSsid)
            val maskedBssid = WifiRedactor.maskBssid(rawBssid)
            val rc = (if (maskedSsid.redacted) 1 else 0) + (if (maskedBssid.redacted) 1 else 0)
            results += ParsedWifiScanItem(
                ssidMasked = maskedSsid.masked,
                bssidMasked = maskedBssid.masked,
                frequencyMhz = freq,
                band = WifiRedactor.frequencyToBand(freq),
                rssiDbm = rssi,
                security = classifySecurity(flags),
                redactedCount = rc,
            )
            if (results.size >= limit) break
        }
        return results
    }

    fun classifySecurity(capabilities: String?): String {
        val upper = capabilities?.uppercase(Locale.US).orEmpty()
        return when {
            upper.contains("SAE") || upper.contains("WPA3") -> "WPA3"
            upper.contains("WPA2") || upper.contains("RSN") -> "WPA2"
            upper.contains("WPA") -> "WPA"
            upper.contains("WEP") -> "WEP"
            upper.contains("OWE") -> "OWE"
            upper.isNotEmpty() -> "OPEN"
            else -> "UNKNOWN"
        }
    }
}

object UsageStatsDumpParser {
    // package=com.example.app totalTimeUsed="01:23" / totalTime="12345" / totalTimeInForeground=12345
    private val PKG_REGEX = Regex("""package=([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)""")
    private val TIME_MS_REGEX = Regex("""totalTime(?:InForeground|Used)?="?(\d+)"?""")
    private val TIME_HMS_REGEX = Regex("""totalTime(?:InForeground|Used)?="(\d+):(\d{2})(?::(\d{2}))?" """)

    data class UsageEntry(
        val packageName: String,
        val foregroundMs: Long,
        val lastTimeUsedMs: Long = 0L,
        val wifiRxBytes: Long? = null,
        val wifiTxBytes: Long? = null,
        val mobileRxBytes: Long? = null,
        val mobileTxBytes: Long? = null,
    )

    fun parseDumpsysUsageStats(output: String, packageFilter: String? = null): List<UsageEntry> {
        if (output.isBlank()) return emptyList()
        val totals = LinkedHashMap<String, Long>()
        for (rawLine in output.lineSequence()) {
            val line = rawLine.trim()
            if (!line.contains("package=")) continue
            val pkg = PKG_REGEX.find(line)?.groupValues?.getOrNull(1) ?: continue
            if (packageFilter != null && !pkg.equals(packageFilter, ignoreCase = true)) continue
            val ms = parseForegroundMs(line) ?: continue
            if (ms <= 0L) continue
            val prev = totals[pkg] ?: 0L
            if (ms > prev) {
                totals[pkg] = ms
            }
        }
        return totals.entries.map { (pkg, ms) ->
            UsageEntry(packageName = pkg, foregroundMs = ms)
        }.sortedByDescending { it.foregroundMs }
    }

    private fun parseForegroundMs(line: String): Long? {
        val hmsMatch = Regex("""totalTime(?:InForeground|Used)?="(\d+):(\d{2})(?::(\d{2}))?"""").find(line)
        if (hmsMatch != null) {
            val a = hmsMatch.groupValues[1].toLongOrNull() ?: 0L
            val b = hmsMatch.groupValues[2].toLongOrNull() ?: 0L
            val cStr = hmsMatch.groupValues.getOrNull(3).orEmpty()
            return if (cStr.isNotEmpty()) {
                val c = cStr.toLongOrNull() ?: 0L
                ((a * 3600L) + (b * 60L) + c) * 1000L
            } else {
                ((a * 60L) + b) * 1000L
            }
        }
        val msMatch = TIME_MS_REGEX.find(line) ?: return null
        return msMatch.groupValues[1].toLongOrNull()
    }
}

// ---------------------------------------------------------------------------
// UserService execution core (runs in Shizuku process; injectable for JVM tests)
// ---------------------------------------------------------------------------

internal data class BoundedShellResult(
    val exitCode: Int,
    val output: String,
    val outputBytes: Int,
    val truncated: Boolean,
    val timedOut: Boolean,
)

internal class ShizukuSystemControlExecutorCore(
    private val uidProvider: () -> Int = { runCatching { android.os.Process.myUid() }.getOrDefault(2000) },
    private val shellRunner: (command: List<String>, timeoutMs: Long, maxOutputBytes: Int) -> BoundedShellResult = ::defaultRunBoundedShell,
    private val sleepMs: (Long) -> Unit = { ms -> Thread.sleep(ms) },
) {
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    // -----------------------------------------------------------------------
    // 1. System settings (get / set via whitelisted Shizuku shell channel)
    // -----------------------------------------------------------------------

    fun executeSystemSettingOpJson(requestJson: String?): String {
        val req = runCatching { json.parseToJsonElement(requestJson.orEmpty()) as? JsonObject }.getOrNull()
            ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "settings 请求 JSON 非法")
        val op = (req["op"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US)
        val key = (req["key"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US)
            ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "缺少 settings key")

        return when (op) {
            "get" -> handleSettingGet(key)
            "set" -> handleSettingSet(key, req)
            else -> errorJson(ErrorCodes.ERR_INVALID_PARAMS, "不支持的 settings op：$op")
        }
    }

    private fun handleSettingGet(key: String): String {
        return when (key) {
            "brightness" -> {
                val v = readSettingValue("system", "screen_brightness")?.toIntOrNull()
                val mode = readSettingValue("system", "screen_brightness_mode")?.toIntOrNull()
                settingReadResult(key, v != null, buildJsonObject {
                    v?.let { put("value", it) }
                    mode?.let { put("brightness_mode", if (it == 1) "auto" else "manual") }
                    put("channel", "shizuku_settings")
                })
            }
            "brightness_mode" -> {
                val mode = readSettingValue("system", "screen_brightness_mode")?.toIntOrNull()
                settingReadResult(key, mode != null, buildJsonObject {
                    mode?.let { put("value", if (it == 1) "auto" else "manual") }
                    put("channel", "shizuku_settings")
                })
            }
            "auto_rotate" -> {
                val v = readSettingValue("system", "accelerometer_rotation")?.toIntOrNull()
                settingReadResult(key, v != null, buildJsonObject {
                    v?.let { put("value", it == 1) }
                    put("channel", "shizuku_settings")
                })
            }
            "dnd" -> {
                val zen = readSettingValue("global", "zen_mode")?.toIntOrNull()
                settingReadResult(key, zen != null, buildJsonObject {
                    zen?.let {
                        put("value", zenModeIntToWire(it))
                        put("zen_mode_raw", it)
                    }
                    put("channel", "shizuku_settings")
                })
            }
            "wifi" -> {
                val w = readSettingValue("global", "wifi_on")?.toIntOrNull()
                settingReadResult(key, w != null, buildJsonObject {
                    w?.let { put("value", it != 0) }
                    put("channel", "shizuku_settings")
                })
            }
            "bluetooth" -> {
                val b = readSettingValue("global", "bluetooth_on")?.toIntOrNull()
                settingReadResult(key, b != null, buildJsonObject {
                    b?.let { put("value", it != 0) }
                    put("channel", "shizuku_settings")
                })
            }
            "location" -> {
                val loc = readSettingValue("secure", "location_mode")?.toIntOrNull()
                settingReadResult(key, loc != null, buildJsonObject {
                    loc?.let {
                        put("value", it != 0)
                        put("location_mode_raw", it)
                    }
                    put("channel", "shizuku_settings")
                })
            }
            "airplane_mode" -> {
                val air = readSettingValue("global", "airplane_mode_on")?.toIntOrNull()
                settingReadResult(key, air != null, buildJsonObject {
                    air?.let { put("value", it != 0) }
                    put("channel", "shizuku_settings")
                })
            }
            else -> errorJson(ErrorCodes.ERR_INVALID_PARAMS, "不支持通过 Shizuku 读取设置键：$key")
        }
    }

    private fun handleSettingSet(key: String, req: JsonObject): String {
        val uid = uidProvider()
        return when (key) {
            "brightness" -> {
                val value = (req["value"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "brightness 必须为 0..255 整数")
                if (value !in 0..255) return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "brightness 必须在 0..255 之间")
                val setManual = (req["disable_auto"] as? JsonPrimitive)?.booleanOrNull ?: true
                if (setManual) {
                    shellRunner(listOf("settings", "put", "system", "screen_brightness_mode", "0"), SETTINGS_TIMEOUT_MS, 4096)
                }
                val res = shellRunner(listOf("settings", "put", "system", "screen_brightness", value.toString()), SETTINGS_TIMEOUT_MS, 4096)
                if (res.timedOut || res.exitCode != 0 || containsShellError(res.output)) {
                    return settingWriteUnsupported(key, "settings put screen_brightness 失败：${res.output.trim().take(160)}", "shizuku_settings", uid)
                }
                val readback = readSettingValue("system", "screen_brightness")?.toIntOrNull()
                val verified = readback == value
                settingWriteResult(key, verified, "shizuku_settings", uid, buildJsonObject {
                    put("requested_value", value)
                    readback?.let { put("actual_value", it) }
                })
            }
            "brightness_mode" -> {
                val modeStr = (req["value"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US)
                val targetInt = when (modeStr) {
                    "auto" -> 1
                    "manual" -> 0
                    else -> return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "brightness_mode 仅支持 auto / manual")
                }
                val res = shellRunner(listOf("settings", "put", "system", "screen_brightness_mode", targetInt.toString()), SETTINGS_TIMEOUT_MS, 4096)
                if (res.timedOut || res.exitCode != 0 || containsShellError(res.output)) {
                    return settingWriteUnsupported(key, "settings put screen_brightness_mode 失败", "shizuku_settings", uid)
                }
                val readback = readSettingValue("system", "screen_brightness_mode")?.toIntOrNull()
                val verified = readback == targetInt
                settingWriteResult(key, verified, "shizuku_settings", uid, buildJsonObject {
                    put("requested_value", modeStr)
                    readback?.let { put("actual_value", if (it == 1) "auto" else "manual") }
                })
            }
            "volume_media", "volume_ring", "volume_alarm", "volume_notification" -> {
                val value = (req["value"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "$key 必须为非负整数")
                if (value < 0 || value > 100) return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "$key 超出合理范围")
                val streamId = when (key) {
                    "volume_media" -> 3
                    "volume_ring" -> 2
                    "volume_alarm" -> 4
                    "volume_notification" -> 5
                    else -> 3
                }
                val res = shellRunner(
                    listOf("cmd", "media_session", "volume", "--stream", streamId.toString(), "--set", value.toString()),
                    SETTINGS_TIMEOUT_MS,
                    4096,
                )
                if (res.timedOut || res.exitCode != 0 || containsShellError(res.output)) {
                    return settingWriteUnsupported(key, "cmd media_session volume 失败：${res.output.trim().take(160)}", "shizuku_media_session", uid)
                }
                val getRes = shellRunner(
                    listOf("cmd", "media_session", "volume", "--stream", streamId.toString(), "--get"),
                    SETTINGS_TIMEOUT_MS,
                    4096,
                )
                val parsedVol = Regex("""volume is (\d+)""").find(getRes.output)?.groupValues?.getOrNull(1)?.toIntOrNull()
                val verified = parsedVol == value
                settingWriteResult(key, verified, "shizuku_media_session", uid, buildJsonObject {
                    put("requested_value", value)
                    parsedVol?.let { put("actual_value", it) }
                })
            }
            "auto_rotate" -> {
                val enabled = (req["value"] as? JsonPrimitive)?.booleanOrNull
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "auto_rotate 必须为布尔值")
                val targetInt = if (enabled) 1 else 0
                val res = shellRunner(listOf("settings", "put", "system", "accelerometer_rotation", targetInt.toString()), SETTINGS_TIMEOUT_MS, 4096)
                if (res.timedOut || res.exitCode != 0 || containsShellError(res.output)) {
                    return settingWriteUnsupported(key, "settings put accelerometer_rotation 失败", "shizuku_settings", uid)
                }
                val readback = readSettingValue("system", "accelerometer_rotation")?.toIntOrNull()
                val verified = readback == targetInt
                settingWriteResult(key, verified, "shizuku_settings", uid, buildJsonObject {
                    put("requested_value", enabled)
                    readback?.let { put("actual_value", it == 1) }
                })
            }
            "dnd" -> {
                val targetWire = (req["value"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US)
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "dnd 仅支持 off / priority / alarms / none")
                val cmdArg = when (targetWire) {
                    "off" -> "off"
                    "priority" -> "priority"
                    "alarms" -> "alarms"
                    "none" -> "none"
                    else -> return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "dnd 仅支持 off / priority / alarms / none")
                }
                val res = shellRunner(listOf("cmd", "notification", "set_dnd", cmdArg), SETTINGS_TIMEOUT_MS, 4096)
                if (res.timedOut || res.exitCode != 0 || containsShellError(res.output)) {
                    return settingWriteUnsupported(key, "cmd notification set_dnd 失败：${res.output.trim().take(160)}", "shizuku_cmd_notification", uid)
                }
                runCatching { sleepMs(150L) }
                val readback = readSettingValue("global", "zen_mode")?.toIntOrNull()?.let(::zenModeIntToWire)
                val verified = readback == targetWire
                settingWriteResult(key, verified, "shizuku_cmd_notification", uid, buildJsonObject {
                    put("requested_value", targetWire)
                    readback?.let { put("actual_value", it) }
                })
            }
            "wifi" -> {
                val enabled = (req["value"] as? JsonPrimitive)?.booleanOrNull
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "wifi 必须为布尔值")
                val res = shellRunner(listOf("svc", "wifi", if (enabled) "enable" else "disable"), SETTINGS_TIMEOUT_MS, 4096)
                if (res.timedOut || res.exitCode != 0 || containsShellError(res.output)) {
                    val alt = shellRunner(
                        listOf("cmd", "wifi", "set-wifi-enabled", if (enabled) "enabled" else "disabled"),
                        SETTINGS_TIMEOUT_MS,
                        4096,
                    )
                    if (alt.timedOut || alt.exitCode != 0 || containsShellError(alt.output)) {
                        return settingWriteUnsupported(key, "svc/cmd wifi 切换失败：${alt.output.trim().take(160)}", "shizuku_svc_wifi", uid)
                    }
                }
                var actual: Boolean? = null
                for (attempt in 0 until 4) {
                    runCatching { sleepMs(200L) }
                    actual = readSettingValue("global", "wifi_on")?.toIntOrNull()?.let { it != 0 }
                    if (actual == enabled) break
                }
                settingWriteResult(key, actual == enabled, "shizuku_svc_wifi", uid, buildJsonObject {
                    put("requested_value", enabled)
                    actual?.let { put("actual_value", it) }
                })
            }
            "bluetooth" -> {
                val enabled = (req["value"] as? JsonPrimitive)?.booleanOrNull
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "bluetooth 必须为布尔值")
                val res = shellRunner(
                    listOf("cmd", "bluetooth_manager", if (enabled) "enable" else "disable"),
                    SETTINGS_TIMEOUT_MS,
                    4096,
                )
                if (res.timedOut || res.exitCode != 0 || containsShellError(res.output)) {
                    val alt = shellRunner(listOf("svc", "bluetooth", if (enabled) "enable" else "disable"), SETTINGS_TIMEOUT_MS, 4096)
                    if (alt.timedOut || alt.exitCode != 0 || containsShellError(alt.output)) {
                        return settingWriteUnsupported(key, "cmd bluetooth_manager/svc bluetooth 切换失败：${alt.output.trim().take(160)}", "shizuku_bluetooth", uid)
                    }
                }
                var actual: Boolean? = null
                for (attempt in 0 until 4) {
                    runCatching { sleepMs(200L) }
                    actual = readSettingValue("global", "bluetooth_on")?.toIntOrNull()?.let { it != 0 }
                    if (actual == enabled) break
                }
                settingWriteResult(key, actual == enabled, "shizuku_bluetooth", uid, buildJsonObject {
                    put("requested_value", enabled)
                    actual?.let { put("actual_value", it) }
                })
            }
            "location" -> {
                val enabled = (req["value"] as? JsonPrimitive)?.booleanOrNull
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "location 必须为布尔值")
                val cmdRes = shellRunner(
                    listOf("cmd", "location", "set-location-enabled", enabled.toString()),
                    SETTINGS_TIMEOUT_MS,
                    4096,
                )
                var channel = "shizuku_cmd_location"
                if (cmdRes.timedOut || cmdRes.exitCode != 0 || containsShellError(cmdRes.output)) {
                    val fallbackRes = shellRunner(
                        listOf("settings", "put", "secure", "location_mode", if (enabled) "3" else "0"),
                        SETTINGS_TIMEOUT_MS,
                        4096,
                    )
                    channel = "shizuku_settings_location_mode"
                    if (fallbackRes.timedOut || fallbackRes.exitCode != 0 || containsShellError(fallbackRes.output)) {
                        return settingWriteUnsupported(
                            key,
                            "当前系统/ROM 禁止 shell 通道切换定位开关（不假成功）：${fallbackRes.output.trim().take(160)}",
                            channel,
                            uid,
                        )
                    }
                }
                runCatching { sleepMs(200L) }
                val actual = readSettingValue("secure", "location_mode")?.toIntOrNull()?.let { it != 0 }
                settingWriteResult(key, actual == enabled, channel, uid, buildJsonObject {
                    put("requested_value", enabled)
                    actual?.let { put("actual_value", it) }
                })
            }
            "airplane_mode" -> {
                val enabled = (req["value"] as? JsonPrimitive)?.booleanOrNull
                    ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "airplane_mode 必须为布尔值")
                val cmdRes = shellRunner(
                    listOf("cmd", "connectivity", "airplane-mode", if (enabled) "enable" else "disable"),
                    SETTINGS_TIMEOUT_MS,
                    4096,
                )
                if (cmdRes.timedOut || cmdRes.exitCode != 0 || containsShellError(cmdRes.output)) {
                    return settingWriteUnsupported(
                        key,
                        "当前系统/ROM 不支持通过 cmd connectivity airplane-mode 切换飞行模式（不假成功）：${cmdRes.output.trim().take(160)}",
                        "shizuku_cmd_connectivity",
                        uid,
                    )
                }
                var actual: Boolean? = null
                for (attempt in 0 until 4) {
                    runCatching { sleepMs(200L) }
                    actual = readSettingValue("global", "airplane_mode_on")?.toIntOrNull()?.let { it != 0 }
                    if (actual == enabled) break
                }
                settingWriteResult(key, actual == enabled, "shizuku_cmd_connectivity", uid, buildJsonObject {
                    put("requested_value", enabled)
                    actual?.let { put("actual_value", it) }
                })
            }
            else -> settingWriteUnsupported(key, "不支持写入的系统设置项：$key", "none", uid)
        }
    }

    // -----------------------------------------------------------------------
    // 2. Permission modification (appops.set / app.permission_set + readback)
    // -----------------------------------------------------------------------

    fun executePermissionOpJson(requestJson: String?): String {
        val req = runCatching { json.parseToJsonElement(requestJson.orEmpty()) as? JsonObject }.getOrNull()
            ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "permission 请求 JSON 非法")
        val op = (req["op"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US)
        return when (op) {
            "appops_set" -> handleAppOpsSet(req)
            "permission_set" -> handleRuntimePermissionSet(req)
            else -> errorJson(ErrorCodes.ERR_INVALID_PARAMS, "不支持的 permission op：$op")
        }
    }

    private fun handleAppOpsSet(req: JsonObject): String {
        val uid = uidProvider()
        val pkg = RuntimePermissionCatalog.normalizePackageName(
            (req["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "package_name 非法")

        when (val guard = AppManagementGuard.evaluateTarget("appops.set", AppTargetMetadata(packageName = pkg))) {
            is WindowGuardResult.Blocked -> return errorJson(guard.code, guard.reason)
            WindowGuardResult.Allowed -> Unit
        }

        val opName = RuntimePermissionCatalog.normalizeAppOp(
            (req["appop"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "op 名称非法")

        val mode = RuntimePermissionCatalog.normalizeAppOpMode(
            (req["mode"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "mode 仅支持 allow / ignore / deny / default / foreground")

        if (RuntimePermissionCatalog.isEscalationAppOpGrant(opName, mode)) {
            return errorJson(
                ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                "禁止通过 appops.set 放行特权操作 $opName ($mode)",
            )
        }

        val setRes = shellRunner(listOf("cmd", "appops", "set", "--user", "0", pkg, opName, mode), PERMISSION_TIMEOUT_MS, 8192)
        if (setRes.timedOut || setRes.exitCode != 0 || containsShellError(setRes.output)) {
            return json.encodeToString(
                buildJsonObject {
                    put("ok", false)
                    put("code", ErrorCodes.ERR_ACTION_FAILED)
                    put("message", "cmd appops set 执行失败：${setRes.output.trim().take(200).ifEmpty { "exit=${setRes.exitCode}" }}")
                    put("package_name", pkg)
                    put("op", opName)
                    put("requested_mode", mode)
                    put("verified", false)
                    put("executor_uid", uid)
                },
            )
        }

        val getRes = shellRunner(listOf("cmd", "appops", "get", "--user", "0", pkg, opName), PERMISSION_TIMEOUT_MS, 8192)
        val readbackMode = if (!getRes.timedOut && getRes.exitCode == 0) {
            PermissionReadbackParser.parseAppOpsGetMode(getRes.output, opName)
        } else {
            null
        }
        val verified = when {
            readbackMode == null -> false
            mode == "default" -> readbackMode == "default" || readbackMode.isNotEmpty()
            else -> readbackMode.equals(mode, ignoreCase = true)
        }

        return json.encodeToString(
            buildJsonObject {
                put("ok", verified)
                put("code", if (verified) ErrorCodes.OK else ErrorCodes.ERR_ACTION_FAILED)
                put(
                    "message",
                    if (verified) {
                        "success"
                    } else {
                        "cmd appops set 已执行但回读模式不匹配（expected=$mode, readback=${readbackMode ?: "unknown"}，不返回假成功）"
                    },
                )
                put("package_name", pkg)
                put("op", opName)
                put("requested_mode", mode)
                readbackMode?.let { put("readback_mode", it) }
                put("verified", verified)
                put("channel", "shizuku_cmd_appops")
                put("executor_uid", uid)
            },
        )
    }

    private fun handleRuntimePermissionSet(req: JsonObject): String {
        val uid = uidProvider()
        val pkg = RuntimePermissionCatalog.normalizePackageName(
            (req["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "package_name 非法")

        when (val guard = AppManagementGuard.evaluateTarget("app.permission_set", AppTargetMetadata(packageName = pkg))) {
            is WindowGuardResult.Blocked -> return errorJson(guard.code, guard.reason)
            WindowGuardResult.Allowed -> Unit
        }

        val perm = when (
            val v = RuntimePermissionCatalog.validateRuntimePermission(
                (req["permission"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
            )
        ) {
            is RuntimePermissionCatalog.PermissionValidationResult.Denied -> return errorJson(v.code, v.message)
            is RuntimePermissionCatalog.PermissionValidationResult.Allowed -> v.permission
        }

        val state = (req["state"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US)
        if (state != "grant" && state != "revoke") {
            return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "state 仅支持 grant / revoke")
        }
        val expectedGranted = state == "grant"

        val pmRes = shellRunner(listOf("pm", state, "--user", "0", pkg, perm), PERMISSION_TIMEOUT_MS, 8192)
        if (pmRes.timedOut || pmRes.exitCode != 0 || containsShellError(pmRes.output)) {
            return json.encodeToString(
                buildJsonObject {
                    put("ok", false)
                    put("code", ErrorCodes.ERR_ACTION_FAILED)
                    put("message", "pm $state 执行失败：${pmRes.output.trim().take(200).ifEmpty { "exit=${pmRes.exitCode}" }}")
                    put("package_name", pkg)
                    put("permission", perm)
                    put("requested_state", state)
                    put("verified", false)
                    put("executor_uid", uid)
                },
            )
        }

        val dumpRes = shellRunner(listOf("dumpsys", "package", pkg), PERMISSION_TIMEOUT_MS, 256 * 1024)
        val readbackGranted = if (!dumpRes.timedOut && dumpRes.exitCode == 0) {
            PermissionReadbackParser.parseDumpsysRuntimePermissionGranted(dumpRes.output, perm)
        } else {
            null
        }
        val verified = readbackGranted == expectedGranted

        return json.encodeToString(
            buildJsonObject {
                put("ok", verified)
                put("code", if (verified) ErrorCodes.OK else ErrorCodes.ERR_ACTION_FAILED)
                put(
                    "message",
                    if (verified) {
                        "success"
                    } else {
                        "pm $state 已执行但回读权限状态不匹配（expected_granted=$expectedGranted, actual_granted=$readbackGranted，不返回假成功）"
                    },
                )
                put("package_name", pkg)
                put("permission", perm)
                put("requested_state", state)
                readbackGranted?.let { put("actual_granted", it) }
                put("verified", verified)
                put("channel", "shizuku_pm")
                put("executor_uid", uid)
            },
        )
    }

    // -----------------------------------------------------------------------
    // 3. Diagnostic queries (processes / wifi / apps_usage)
    // -----------------------------------------------------------------------

    fun executeDiagnosticQueryJson(requestJson: String?): String {
        val req = runCatching { json.parseToJsonElement(requestJson.orEmpty()) as? JsonObject }.getOrNull()
            ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "diagnostic 请求 JSON 非法")
        val op = (req["op"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US)
        return when (op) {
            "processes" -> handleProcessesQuery(req)
            "wifi" -> handleWifiQuery(req)
            "apps_usage" -> handleAppsUsageQuery(req)
            else -> errorJson(ErrorCodes.ERR_INVALID_PARAMS, "不支持的 diagnostic op：$op")
        }
    }

    private fun handleProcessesQuery(req: JsonObject): String {
        val packageFilter = (req["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            ?.takeIf { it.isNotEmpty() }
        val limit = ((req["limit"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull ?: 100).coerceIn(1, 300)
        val sortBy = (req["sort_by"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.lowercase(Locale.US) ?: "rss"

        var source = "ps_extended"
        var res = shellRunner(listOf("ps", "-A", "-o", "PID,PPID,USER,RSS,STAT,NAME"), DIAGNOSTIC_TIMEOUT_MS, 256 * 1024)
        if (res.timedOut || res.exitCode != 0 || res.output.isBlank()) {
            source = "ps_minimal"
            res = shellRunner(listOf("ps", "-A", "-o", "PID,NAME"), DIAGNOSTIC_TIMEOUT_MS, 256 * 1024)
        }
        if (res.timedOut || res.exitCode != 0) {
            return errorJson(ErrorCodes.ERR_ACTION_FAILED, "读取进程列表失败（exit=${res.exitCode}, timed_out=${res.timedOut}）")
        }

        var list = ProcessListParser.parsePsOutput(res.output)
        if (packageFilter != null) {
            list = list.filter { it.name == packageFilter || it.name.startsWith("$packageFilter:") || it.name.contains(packageFilter, ignoreCase = true) }
        }
        val sorted = when (sortBy) {
            "pid" -> list.sortedBy { it.pid }
            "name" -> list.sortedBy { it.name }
            else -> list.sortedWith(compareByDescending<ProcessInfoEntry> { it.rssKb }.thenBy { it.pid })
        }
        val truncated = sorted.size > limit
        val limited = if (truncated) sorted.take(limit) else sorted

        return json.encodeToString(
            buildJsonObject {
                put("ok", true)
                put("code", ErrorCodes.OK)
                put("source", source)
                put("executor_uid", uidProvider())
                put("total_matched", sorted.size)
                put("count", limited.size)
                put("truncated", truncated)
                put(
                    "processes",
                    buildJsonArray {
                        for (p in limited) {
                            add(
                                buildJsonObject {
                                    put("pid", p.pid)
                                    if (p.ppid >= 0) put("ppid", p.ppid)
                                    if (p.user.isNotEmpty()) put("user", p.user)
                                    put("rss_kb", p.rssKb)
                                    if (p.state.isNotEmpty()) put("state", p.state)
                                    put("name", p.name)
                                },
                            )
                        }
                    },
                )
            },
        )
    }

    private fun handleWifiQuery(req: JsonObject): String {
        val includeScan = (req["include_scan"] as? JsonPrimitive)?.booleanOrNull ?: true
        val limit = ((req["limit"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull ?: 30).coerceIn(1, 100)

        val statusRes = shellRunner(listOf("cmd", "wifi", "status"), DIAGNOSTIC_TIMEOUT_MS, 32 * 1024)
        val status = if (!statusRes.timedOut && statusRes.exitCode == 0) {
            WifiDumpParser.parseCmdWifiStatus(statusRes.output)
        } else {
            val wifiOn = readSettingValue("global", "wifi_on")?.toIntOrNull()
            WifiDumpParser.ParsedWifiStatus(
                wifiEnabled = wifiOn != null && wifiOn != 0,
                connected = false,
                ssidMasked = null,
                bssidMasked = null,
                rssiDbm = null,
                frequencyMhz = null,
                band = null,
                linkSpeedMbps = null,
                redactedCount = 0,
            )
        }

        val scanItems = if (includeScan) {
            val dumpRes = shellRunner(listOf("dumpsys", "wifi"), DIAGNOSTIC_TIMEOUT_MS, 256 * 1024)
            if (!dumpRes.timedOut && dumpRes.exitCode == 0) {
                WifiDumpParser.parseDumpsysWifiScanResults(dumpRes.output, limit)
            } else {
                emptyList()
            }
        } else {
            emptyList()
        }

        val totalRedacted = status.redactedCount + scanItems.sumOf { it.redactedCount }
        return json.encodeToString(
            buildJsonObject {
                put("ok", true)
                put("code", ErrorCodes.OK)
                put("source", "shizuku_wifi")
                put("wifi_enabled", status.wifiEnabled)
                put("connected", status.connected)
                put("redacted_count", totalRedacted)
                put(
                    "current",
                    buildJsonObject {
                        put("connected", status.connected)
                        status.ssidMasked?.let { put("ssid_masked", it) }
                        status.bssidMasked?.let { put("bssid_masked", it) }
                        status.rssiDbm?.let { put("rssi_dbm", it) }
                        status.frequencyMhz?.let { put("frequency_mhz", it) }
                        status.band?.let { put("band", it) }
                        status.linkSpeedMbps?.let { put("link_speed_mbps", it) }
                    },
                )
                put("scan_count", scanItems.size)
                put(
                    "scan_results",
                    buildJsonArray {
                        for (item in scanItems) {
                            add(
                                buildJsonObject {
                                    item.ssidMasked?.let { put("ssid_masked", it) }
                                    item.bssidMasked?.let { put("bssid_masked", it) }
                                    put("frequency_mhz", item.frequencyMhz)
                                    item.band?.let { put("band", it) }
                                    put("rssi_dbm", item.rssiDbm)
                                    put("security", item.security)
                                },
                            )
                        }
                    },
                )
            },
        )
    }

    private fun handleAppsUsageQuery(req: JsonObject): String {
        val packageFilter = (req["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            ?.takeIf { it.isNotEmpty() }
        val topN = ((req["top_n"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull ?: 20).coerceIn(1, 100)

        val dumpRes = shellRunner(listOf("dumpsys", "usagestats"), DIAGNOSTIC_TIMEOUT_MS, 256 * 1024)
        if (dumpRes.timedOut || dumpRes.exitCode != 0) {
            return errorJson(ErrorCodes.ERR_ACTION_FAILED, "Shizuku dumpsys usagestats 执行失败（exit=${dumpRes.exitCode}）")
        }

        val parsed = UsageStatsDumpParser.parseDumpsysUsageStats(dumpRes.output, packageFilter = packageFilter)
        val limited = parsed.take(topN)
        return json.encodeToString(
            buildJsonObject {
                put("ok", true)
                put("code", ErrorCodes.OK)
                put("source", "shizuku_dumpsys_usagestats")
                put("usage_stats_available", true)
                put("network_stats_available", false)
                put("app_count", limited.size)
                put("total_matched", parsed.size)
                put("truncated", parsed.size > topN)
                put(
                    "apps",
                    buildJsonArray {
                        for (entry in limited) {
                            add(
                                buildJsonObject {
                                    put("package_name", entry.packageName)
                                    put("foreground_ms", entry.foregroundMs)
                                },
                            )
                        }
                    },
                )
            },
        )
    }

    // -----------------------------------------------------------------------
    // 4. Whitelisted read-only shell template execution
    // -----------------------------------------------------------------------

    fun executeReadonlyShellTemplateJson(requestJson: String?): String {
        val req = runCatching { json.parseToJsonElement(requestJson.orEmpty()) as? JsonObject }.getOrNull()
            ?: return errorJson(ErrorCodes.ERR_INVALID_PARAMS, "shell.readonly 请求 JSON 非法")

        val validated = when (val v = ReadonlyShellTemplateCatalog.validateAndBuild(req)) {
            is ReadonlyShellTemplateCatalog.ValidationResult.Denied -> return errorJson(v.code, v.message)
            is ReadonlyShellTemplateCatalog.ValidationResult.Allowed -> v.command
        }

        val res = shellRunner(validated.argv, validated.timeoutMs, validated.maxOutputBytes)
        val redacted = SensitiveDataRedactor.redactText(res.output)
        val safeOutput = redacted.text.orEmpty()
        val ok = !res.timedOut && res.exitCode == 0
        return json.encodeToString(
            buildJsonObject {
                put("ok", ok)
                put(
                    "code",
                    when {
                        res.timedOut -> ErrorCodes.ERR_RELAY_TIMEOUT
                        res.exitCode == 0 -> ErrorCodes.OK
                        else -> ErrorCodes.ERR_ACTION_FAILED
                    },
                )
                put(
                    "message",
                    when {
                        res.timedOut -> "只读模板 ${validated.template} 执行超时（>${validated.timeoutMs}ms）"
                        res.exitCode == 0 -> "success"
                        else -> "只读模板 ${validated.template} 返回非零退出码（exit=${res.exitCode}）"
                    },
                )
                put("template", validated.template)
                put("audit_tag", validated.auditSummaryTag)
                put("exit_code", res.exitCode)
                put("timed_out", res.timedOut)
                put("truncated", res.truncated)
                put("output_bytes", res.outputBytes)
                put("max_output_bytes", validated.maxOutputBytes)
                put("redacted_count", redacted.redactedCount)
                put("output", safeOutput)
                put("executor_uid", uidProvider())
            },
        )
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private fun readSettingValue(namespace: String, key: String): String? {
        val res = shellRunner(listOf("settings", "get", namespace, key), SETTINGS_TIMEOUT_MS, 2048)
        if (res.timedOut || res.exitCode != 0) return null
        val trimmed = res.output.trim()
        if (trimmed.isEmpty() || trimmed.equals("null", ignoreCase = true)) return null
        return trimmed.lineSequence().firstOrNull()?.trim()
    }

    private fun zenModeIntToWire(zen: Int): String = when (zen) {
        0 -> "off"
        1 -> "priority"
        2 -> "none"
        3 -> "alarms"
        else -> "unknown($zen)"
    }

    private fun settingReadResult(key: String, available: Boolean, extra: JsonObject): String {
        return json.encodeToString(
            buildJsonObject {
                put("ok", available)
                put("code", if (available) ErrorCodes.OK else ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE)
                put("key", key)
                put("available", available)
                extra.forEach { (k, v) -> put(k, v) }
            },
        )
    }

    private fun settingWriteResult(
        key: String,
        verified: Boolean,
        channel: String,
        uid: Int,
        extra: JsonObject,
    ): String {
        return json.encodeToString(
            buildJsonObject {
                put("ok", verified)
                put("code", if (verified) ErrorCodes.OK else ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE)
                put(
                    "message",
                    if (verified) "success" else "写入 $key 后回读校验未生效（当前机型/ROM 不支持或被拦截，不假成功）",
                )
                put("key", key)
                put("verified", verified)
                put("channel", channel)
                put("executor_uid", uid)
                extra.forEach { (k, v) -> put(k, v) }
            },
        )
    }

    private fun settingWriteUnsupported(key: String, message: String, channel: String, uid: Int): String {
        return json.encodeToString(
            buildJsonObject {
                put("ok", false)
                put("code", ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE)
                put("message", message)
                put("key", key)
                put("verified", false)
                put("channel", channel)
                put("executor_uid", uid)
            },
        )
    }

    private fun containsShellError(output: String): Boolean {
        val lower = output.lowercase(Locale.US)
        return lower.contains("securityexception") ||
            lower.contains("permission denied") ||
            lower.contains("unknown command") ||
            lower.contains("can't find service") ||
            lower.contains("exception occurred")
    }

    private fun errorJson(code: String, message: String): String = json.encodeToString(
        buildJsonObject {
            put("ok", false)
            put("code", code)
            put("message", message)
        },
    )

    companion object {
        private const val SETTINGS_TIMEOUT_MS = 5_000L
        private const val PERMISSION_TIMEOUT_MS = 8_000L
        private const val DIAGNOSTIC_TIMEOUT_MS = 8_000L

        internal fun defaultRunBoundedShell(
            command: List<String>,
            timeoutMs: Long,
            maxOutputBytes: Int,
        ): BoundedShellResult {
            val safeMax = maxOutputBytes.coerceIn(256, 512 * 1024)
            val process = ProcessBuilder(command)
                .redirectErrorStream(true)
                .start()
            runCatching { process.outputStream.close() }

            val buffer = ByteArrayOutputStream()
            var truncated = false
            val readerThread = Thread {
                runCatching {
                    process.inputStream.use { input ->
                        val chunk = ByteArray(4096)
                        while (true) {
                            val r = input.read(chunk)
                            if (r < 0) break
                            if (buffer.size() < safeMax) {
                                val allowed = minOf(r, safeMax - buffer.size())
                                buffer.write(chunk, 0, allowed)
                                if (allowed < r) {
                                    truncated = true
                                }
                            } else if (r > 0) {
                                truncated = true
                            }
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            val finished = process.waitFor(timeoutMs.coerceAtLeast(100L), TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                readerThread.join(500L)
                val bytes = buffer.toByteArray()
                return BoundedShellResult(
                    exitCode = -1,
                    output = String(bytes, Charsets.UTF_8),
                    outputBytes = bytes.size,
                    truncated = truncated,
                    timedOut = true,
                )
            }
            readerThread.join(1_000L)
            val bytes = buffer.toByteArray()
            return BoundedShellResult(
                exitCode = process.exitValue(),
                output = String(bytes, Charsets.UTF_8),
                outputBytes = bytes.size,
                truncated = truncated,
                timedOut = false,
            )
        }
    }
}
