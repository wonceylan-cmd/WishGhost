package io.github.wonceylan.wishghost.shizuku

import android.app.AppOpsManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.lang.reflect.Method
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

internal data class SensitiveOpSpec(
    val canonicalName: String,
    val category: String,
    val opStr: String?,
    val fieldName: String,
    val fallbackCode: Int? = null,
)

internal data class RawAppOpRecord(
    val packageName: String,
    val uid: Int,
    val opName: String,
    val category: String,
    val mode: String,
    val lastAccessMs: Long,
    val lastForegroundMs: Long,
    val lastBackgroundMs: Long,
    val lastRejectMs: Long = 0L,
    val rejectCount: Int = 0,
    val accessCount: Int = 0,
    val backgroundAccessCount: Int = 0,
)

internal object SensitiveAppOpsCatalog {

    const val CATEGORY_LOCATION = "location"
    const val CATEGORY_CLIPBOARD = "clipboard"
    const val CATEGORY_DEVICE_ID = "device_id"
    const val CATEGORY_CONTACTS = "contacts"
    const val CATEGORY_SMS = "sms"
    const val CATEGORY_CAMERA = "camera"
    const val CATEGORY_MICROPHONE = "microphone"
    const val CATEGORY_APP_LIST = "app_list"
    const val CATEGORY_CALENDAR = "calendar"
    const val CATEGORY_STORAGE_MEDIA = "storage_media"
    const val CATEGORY_SENSORS = "sensors"
    const val CATEGORY_NOTIFICATION_LISTENER = "notification_listener"

    val KNOWN_SPECS: List<SensitiveOpSpec> = listOf(
        // 位置
        SensitiveOpSpec("COARSE_LOCATION", CATEGORY_LOCATION, "android:coarse_location", "OP_COARSE_LOCATION", 0),
        SensitiveOpSpec("FINE_LOCATION", CATEGORY_LOCATION, "android:fine_location", "OP_FINE_LOCATION", 1),
        SensitiveOpSpec("GPS", CATEGORY_LOCATION, "android:gps", "OP_GPS", 2),
        SensitiveOpSpec("WIFI_SCAN", CATEGORY_LOCATION, "android:wifi_scan", "OP_WIFI_SCAN", 10),
        SensitiveOpSpec("MONITOR_LOCATION", CATEGORY_LOCATION, "android:monitor_location", "OP_MONITOR_LOCATION", 41),
        SensitiveOpSpec(
            "MONITOR_HIGH_POWER_LOCATION",
            CATEGORY_LOCATION,
            "android:monitor_location_high_power",
            "OP_MONITOR_HIGH_POWER_LOCATION",
            42,
        ),
        SensitiveOpSpec("MOCK_LOCATION", CATEGORY_LOCATION, "android:mock_location", "OP_MOCK_LOCATION", 58),
        SensitiveOpSpec("FINE_LOCATION_SOURCE", CATEGORY_LOCATION, "android:fine_location_source", "OP_FINE_LOCATION_SOURCE"),
        SensitiveOpSpec("COARSE_LOCATION_SOURCE", CATEGORY_LOCATION, "android:coarse_location_source", "OP_COARSE_LOCATION_SOURCE"),

        // 剪贴板
        SensitiveOpSpec("READ_CLIPBOARD", CATEGORY_CLIPBOARD, "android:read_clipboard", "OP_READ_CLIPBOARD", 29),
        SensitiveOpSpec("WRITE_CLIPBOARD", CATEGORY_CLIPBOARD, "android:write_clipboard", "OP_WRITE_CLIPBOARD", 30),

        // 设备标识
        SensitiveOpSpec("READ_PHONE_STATE", CATEGORY_DEVICE_ID, "android:read_phone_state", "OP_READ_PHONE_STATE", 51),
        SensitiveOpSpec("READ_PHONE_NUMBERS", CATEGORY_DEVICE_ID, "android:read_phone_numbers", "OP_READ_PHONE_NUMBERS", 65),
        SensitiveOpSpec(
            "READ_DEVICE_IDENTIFIERS",
            CATEGORY_DEVICE_ID,
            "android:read_device_identifiers",
            "OP_READ_DEVICE_IDENTIFIERS",
            89,
        ),

        // 通讯录与通话记录
        SensitiveOpSpec("READ_CONTACTS", CATEGORY_CONTACTS, "android:read_contacts", "OP_READ_CONTACTS", 4),
        SensitiveOpSpec("WRITE_CONTACTS", CATEGORY_CONTACTS, "android:write_contacts", "OP_WRITE_CONTACTS", 5),
        SensitiveOpSpec("READ_CALL_LOG", CATEGORY_CONTACTS, "android:read_call_log", "OP_READ_CALL_LOG", 6),
        SensitiveOpSpec("WRITE_CALL_LOG", CATEGORY_CONTACTS, "android:write_call_log", "OP_WRITE_CALL_LOG", 7),

        // 短信与彩信
        SensitiveOpSpec("READ_SMS", CATEGORY_SMS, "android:read_sms", "OP_READ_SMS", 14),
        SensitiveOpSpec("WRITE_SMS", CATEGORY_SMS, "android:write_sms", "OP_WRITE_SMS", 15),
        SensitiveOpSpec("RECEIVE_SMS", CATEGORY_SMS, "android:receive_sms", "OP_RECEIVE_SMS", 16),
        SensitiveOpSpec("RECEIVE_EMERGECY_SMS", CATEGORY_SMS, "android:receive_emergency_broadcast", "OP_RECEIVE_EMERGECY_SMS", 17),
        SensitiveOpSpec("RECEIVE_MMS", CATEGORY_SMS, "android:receive_mms", "OP_RECEIVE_MMS", 18),
        SensitiveOpSpec("RECEIVE_WAP_PUSH", CATEGORY_SMS, "android:receive_wap_push", "OP_RECEIVE_WAP_PUSH", 19),
        SensitiveOpSpec("SEND_SMS", CATEGORY_SMS, "android:send_sms", "OP_SEND_SMS", 20),
        SensitiveOpSpec("READ_ICC_SMS", CATEGORY_SMS, "android:read_icc_sms", "OP_READ_ICC_SMS", 21),
        SensitiveOpSpec("WRITE_ICC_SMS", CATEGORY_SMS, "android:write_icc_sms", "OP_WRITE_ICC_SMS", 22),

        // 相机
        SensitiveOpSpec("CAMERA", CATEGORY_CAMERA, "android:camera", "OP_CAMERA", 26),
        SensitiveOpSpec("PHONE_CALL_CAMERA", CATEGORY_CAMERA, "android:phone_call_camera", "OP_PHONE_CALL_CAMERA"),

        // 麦克风
        SensitiveOpSpec("RECORD_AUDIO", CATEGORY_MICROPHONE, "android:record_audio", "OP_RECORD_AUDIO", 27),
        SensitiveOpSpec("RECORD_AUDIO_HOTWORD", CATEGORY_MICROPHONE, "android:record_audio_hotword", "OP_RECORD_AUDIO_HOTWORD"),
        SensitiveOpSpec("RECORD_AUDIO_SANDBOXED", CATEGORY_MICROPHONE, "android:record_audio_sandboxed", "OP_RECORD_AUDIO_SANDBOXED"),
        SensitiveOpSpec("PHONE_CALL_MICROPHONE", CATEGORY_MICROPHONE, "android:phone_call_microphone", "OP_PHONE_CALL_MICROPHONE"),

        // 应用列表与使用情况
        SensitiveOpSpec("GET_USAGE_STATS", CATEGORY_APP_LIST, "android:get_usage_stats", "OP_GET_USAGE_STATS", 43),
        SensitiveOpSpec("LOADER_USAGE_STATS", CATEGORY_APP_LIST, "android:loader_usage_stats", "OP_LOADER_USAGE_STATS"),
        SensitiveOpSpec("GET_INSTALLED_APPS", CATEGORY_APP_LIST, "android:get_installed_apps", "OP_GET_INSTALLED_APPS"),
        SensitiveOpSpec("QUERY_ALL_PACKAGES", CATEGORY_APP_LIST, "android:query_all_packages", "OP_QUERY_ALL_PACKAGES"),

        // 日历、媒体存储、传感器
        SensitiveOpSpec("READ_CALENDAR", CATEGORY_CALENDAR, "android:read_calendar", "OP_READ_CALENDAR", 8),
        SensitiveOpSpec("WRITE_CALENDAR", CATEGORY_CALENDAR, "android:write_calendar", "OP_WRITE_CALENDAR", 9),
        SensitiveOpSpec("READ_EXTERNAL_STORAGE", CATEGORY_STORAGE_MEDIA, "android:read_external_storage", "OP_READ_EXTERNAL_STORAGE", 59),
        SensitiveOpSpec("READ_MEDIA_IMAGES", CATEGORY_STORAGE_MEDIA, "android:read_media_images", "OP_READ_MEDIA_IMAGES"),
        SensitiveOpSpec("READ_MEDIA_VIDEO", CATEGORY_STORAGE_MEDIA, "android:read_media_video", "OP_READ_MEDIA_VIDEO"),
        SensitiveOpSpec("READ_MEDIA_AUDIO", CATEGORY_STORAGE_MEDIA, "android:read_media_audio", "OP_READ_MEDIA_AUDIO"),
        SensitiveOpSpec("BODY_SENSORS", CATEGORY_SENSORS, "android:body_sensors", "OP_BODY_SENSORS", 56),
        SensitiveOpSpec("ACTIVITY_RECOGNITION", CATEGORY_SENSORS, "android:activity_recognition", "OP_ACTIVITY_RECOGNITION", 79),

        // 通知监听
        SensitiveOpSpec(
            "ACCESS_NOTIFICATIONS",
            CATEGORY_NOTIFICATION_LISTENER,
            "android:access_notifications",
            "OP_ACCESS_NOTIFICATIONS",
            25,
        ),
        SensitiveOpSpec(
            "RECEIVE_SENSITIVE_NOTIFICATIONS",
            CATEGORY_NOTIFICATION_LISTENER,
            "android:receive_sensitive_notifications",
            "OP_RECEIVE_SENSITIVE_NOTIFICATIONS",
        ),
    )

    private val specsByUpperName: Map<String, SensitiveOpSpec> = buildMap {
        for (spec in KNOWN_SPECS) {
            put(spec.canonicalName.uppercase(Locale.ROOT), spec)
            spec.opStr?.let { put(it.uppercase(Locale.ROOT), spec) }
            val shortFromStr = spec.opStr?.substringAfter(':')?.uppercase(Locale.ROOT)
            if (shortFromStr != null) {
                put(shortFromStr, spec)
            }
        }
    }

    private val specsByFallbackCode: Map<Int, SensitiveOpSpec> = buildMap {
        for (spec in KNOWN_SPECS) {
            spec.fallbackCode?.let { put(it, spec) }
        }
    }

    val CMD_QUERY_OP_CANDIDATES: List<String> = listOf(
        "COARSE_LOCATION",
        "FINE_LOCATION",
        "READ_CLIPBOARD",
        "READ_PHONE_STATE",
        "READ_DEVICE_IDENTIFIERS",
        "READ_CONTACTS",
        "READ_CALL_LOG",
        "READ_SMS",
        "RECEIVE_SMS",
        "CAMERA",
        "RECORD_AUDIO",
        "GET_USAGE_STATS",
    )

    fun normalizeOpName(rawName: String): String {
        val trimmed = rawName.trim()
        if (trimmed.isEmpty()) return ""
        val withoutNs = trimmed.substringAfter(':')
        return withoutNs.uppercase(Locale.ROOT)
    }

    fun classifyByName(rawName: String?): Pair<String, String>? {
        val raw = rawName?.trim().orEmpty()
        if (raw.isEmpty()) return null
        val upperRaw = raw.uppercase(Locale.ROOT)
        val normalized = normalizeOpName(raw)

        specsByUpperName[upperRaw]?.let { return it.canonicalName to it.category }
        specsByUpperName[normalized]?.let { return it.canonicalName to it.category }

        val category = when {
            normalized.contains("CLIPBOARD") -> CATEGORY_CLIPBOARD
            normalized.contains("LOCATION") || normalized == "GPS" || normalized.contains("WIFI_SCAN") -> CATEGORY_LOCATION
            normalized.contains("DEVICE_IDENTIFIERS") ||
                normalized.contains("PHONE_STATE") ||
                normalized.contains("PHONE_NUMBERS") ||
                normalized.contains("IMEI") ||
                normalized.contains("OAID") -> CATEGORY_DEVICE_ID
            normalized.contains("CONTACTS") || normalized.contains("CALL_LOG") -> CATEGORY_CONTACTS
            normalized.contains("SMS") || normalized.contains("MMS") || normalized.contains("WAP_PUSH") -> CATEGORY_SMS
            normalized.contains("CAMERA") -> CATEGORY_CAMERA
            normalized.contains("RECORD_AUDIO") || normalized.contains("MICROPHONE") -> CATEGORY_MICROPHONE
            normalized.contains("INSTALLED_APPS") ||
                normalized.contains("QUERY_ALL_PACKAGES") ||
                normalized.contains("USAGE_STATS") -> CATEGORY_APP_LIST
            normalized.contains("CALENDAR") -> CATEGORY_CALENDAR
            normalized.contains("READ_EXTERNAL_STORAGE") || normalized.contains("READ_MEDIA_") -> CATEGORY_STORAGE_MEDIA
            normalized.contains("BODY_SENSORS") || normalized.contains("ACTIVITY_RECOGNITION") -> CATEGORY_SENSORS
            normalized == "ACCESS_NOTIFICATIONS" ||
                normalized.contains("NOTIFICATION_LISTENER") ||
                normalized.contains("SENSITIVE_NOTIFICATIONS") -> CATEGORY_NOTIFICATION_LISTENER
            else -> null
        } ?: return null

        return normalized to category
    }

    fun classifyByCodeFallback(opCode: Int): Pair<String, String>? {
        val spec = specsByFallbackCode[opCode] ?: return null
        return spec.canonicalName to spec.category
    }
}

/**
 * 纯 JVM 可测试的 AppOps 聚合与 JSON 报文生成器。
 */
internal object AppOpsReportBuilder {

    const val MAX_APPS_RETURNED = 200
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun buildJsonReport(
        records: List<RawAppOpRecord>,
        packageFilter: String?,
        hours: Int,
        nowMs: Long,
        source: String,
    ): String {
        val windowStartMs = nowMs - hours.toLong() * 3_600_000L
        val filtered = records.filter { rec ->
            rec.lastAccessMs >= windowStartMs &&
                (packageFilter == null || rec.packageName.equals(packageFilter, ignoreCase = true))
        }

        val byPkg = LinkedHashMap<String, MutableList<RawAppOpRecord>>()
        for (rec in filtered) {
            byPkg.getOrPut(rec.packageName) { mutableListOf() }.add(rec)
        }

        data class AppSummary(
            val packageName: String,
            val uid: Int,
            val backgroundCount: Int,
            val totalOpsCount: Int,
            val lastAccessMs: Long,
            val lastBackgroundMs: Long,
            val categories: List<String>,
            val ops: List<RawAppOpRecord>,
        )

        val summaries = byPkg.entries.map { (pkg, rawOps) ->
            // 同一包名内按 opName 去重，保留最近访问时间与后台时间最大值
            val dedupedByOp = LinkedHashMap<String, RawAppOpRecord>()
            var resolvedUid = -1
            for (op in rawOps) {
                if (op.uid >= 0) resolvedUid = op.uid
                val prev = dedupedByOp[op.opName]
                if (prev == null) {
                    dedupedByOp[op.opName] = op
                } else {
                    dedupedByOp[op.opName] = RawAppOpRecord(
                        packageName = pkg,
                        uid = maxOf(prev.uid, op.uid),
                        opName = op.opName,
                        category = op.category,
                        mode = if (op.lastAccessMs >= prev.lastAccessMs) op.mode else prev.mode,
                        lastAccessMs = maxOf(prev.lastAccessMs, op.lastAccessMs),
                        lastForegroundMs = maxOf(prev.lastForegroundMs, op.lastForegroundMs),
                        lastBackgroundMs = maxOf(prev.lastBackgroundMs, op.lastBackgroundMs),
                        lastRejectMs = maxOf(prev.lastRejectMs, op.lastRejectMs),
                        rejectCount = prev.rejectCount + op.rejectCount,
                        accessCount = prev.accessCount + op.accessCount,
                        backgroundAccessCount = prev.backgroundAccessCount + op.backgroundAccessCount,
                    )
                }
            }
            val ops = dedupedByOp.values.sortedByDescending { it.lastAccessMs }
            val bgOps = ops.filter { it.lastBackgroundMs >= windowStartMs && it.lastBackgroundMs > 0L }
            val lastAccessMs = ops.maxOfOrNull { it.lastAccessMs } ?: 0L
            val lastBgMs = bgOps.maxOfOrNull { it.lastBackgroundMs } ?: 0L
            val categories = ops.map { it.category }.distinct().sorted()
            AppSummary(
                packageName = pkg,
                uid = resolvedUid,
                backgroundCount = bgOps.size,
                totalOpsCount = ops.size,
                lastAccessMs = lastAccessMs,
                lastBackgroundMs = lastBgMs,
                categories = categories,
                ops = ops,
            )
        }.sortedWith(
            compareByDescending<AppSummary> { it.backgroundCount }
                .thenByDescending { it.lastAccessMs }
                .thenBy { it.packageName },
        )

        val totalBackgroundCount = summaries.sumOf { it.backgroundCount }
        val truncated = summaries.size > MAX_APPS_RETURNED
        val limited = if (truncated) summaries.take(MAX_APPS_RETURNED) else summaries

        val root: JsonObject = buildJsonObject {
            put("hours", hours)
            if (packageFilter != null) {
                put("package_filter", packageFilter)
            }
            put("query_time_ms", nowMs)
            put("window_start_ms", windowStartMs)
            put("source", source)
            put("app_count", limited.size)
            put("total_matched_apps", summaries.size)
            put("truncated", truncated)
            put("total_background_count", totalBackgroundCount)
            put(
                "apps",
                buildJsonArray {
                    for (app in limited) {
                        add(
                            buildJsonObject {
                                put("package_name", app.packageName)
                                if (app.uid >= 0) {
                                    put("uid", app.uid)
                                }
                                put("background_count", app.backgroundCount)
                                put("total_ops_count", app.totalOpsCount)
                                put("last_access_ms", app.lastAccessMs)
                                if (app.lastBackgroundMs > 0L) {
                                    put("last_background_ms", app.lastBackgroundMs)
                                }
                                put(
                                    "categories",
                                    buildJsonArray {
                                        app.categories.forEach { cat -> add(kotlinx.serialization.json.JsonPrimitive(cat)) }
                                    },
                                )
                                put(
                                    "ops",
                                    buildJsonArray {
                                        for (op in app.ops) {
                                            val isBg = op.lastBackgroundMs >= windowStartMs && op.lastBackgroundMs > 0L
                                            add(
                                                buildJsonObject {
                                                    put("op", op.opName)
                                                    put("category", op.category)
                                                    put("mode", op.mode)
                                                    put("last_access_ms", op.lastAccessMs)
                                                    if (op.lastForegroundMs > 0L) {
                                                        put("last_foreground_ms", op.lastForegroundMs)
                                                    }
                                                    if (op.lastBackgroundMs > 0L) {
                                                        put("last_background_ms", op.lastBackgroundMs)
                                                    }
                                                    if (op.lastRejectMs > 0L) {
                                                        put("last_reject_ms", op.lastRejectMs)
                                                    }
                                                    if (op.rejectCount > 0) {
                                                        put("reject_count", op.rejectCount)
                                                    }
                                                    if (op.accessCount > 0) {
                                                        put("access_count", op.accessCount)
                                                    }
                                                    if (op.backgroundAccessCount > 0) {
                                                        put("background_access_count", op.backgroundAccessCount)
                                                    }
                                                    put("background", isBg)
                                                },
                                            )
                                        }
                                    },
                                )
                            },
                        )
                    }
                },
            )
        }
        return json.encodeToString(root)
    }
}

/**
 * 纯 JVM 可测试的 dumpsys appops / cmd appops get 输出解析器。
 */
internal object AppOpsDumpParser {

    private val UID_LINE_REGEX = Regex("""^Uid\s+([A-Za-z0-9_]+):""")
    private val PACKAGE_LINE_REGEX = Regex("""^Package\s+([A-Za-z0-9._-]+):""")
    private val MODERN_OP_REGEX = Regex("""^([A-Za-z0-9_:.-]+)\s+\(([^)]+)\):""")
    private val LEGACY_OP_REGEX = Regex("""^([A-Za-z0-9_:.-]+):\s+([a-zA-Z0-9_-]+)(?:;\s*(.*))?$""")
    private val ACCESS_BLOCK_REGEX = Regex("""access=\[([^\]]+)]""")
    private val REJECT_BLOCK_REGEX = Regex("""reject=\[([^\]]+)]""")
    private val DURATION_TOKEN_REGEX = Regex("""(\d+)(ms|d|h|m|s)""")
    private val RELATIVE_PAREN_REGEX = Regex("""\(([+-]?[0-9dhms.\s]+)\)""")
    private val LEGACY_TIME_REGEX = Regex("""\btime=([+-]?[0-9dhms]+)\s*(?:ago)?""")
    private val LEGACY_BG_TIME_REGEX = Regex("""\bbgTime=([+-]?[0-9dhms]+)\s*(?:ago)?""")
    private val LEGACY_REJECT_TIME_REGEX = Regex("""\brejectTime=([+-]?[0-9dhms]+)\s*(?:ago)?""")
    private val WALL_CLOCK_REGEX = Regex("""(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)""")
    // Android 11-15 dumpsys appops 归因块格式：
    //   null=[
    //     Access: [top-s] 2026-12-08 21:48:36.758 (-7d1h49m42s144ms)
    //     Reject: [bg-s]2026-12-15 22:50:00.000 (-10m0s)
    //   ]
    private val ATTRIBUTION_ACCESS_REGEX = Regex("""^Access:\s*\[([^\]]+)\]\s*(.+)$""")
    private val ATTRIBUTION_REJECT_REGEX = Regex("""^Reject:\s*\[([^\]]+)\]\s*(.+)$""")

    fun parseDumpsysAppOps(
        output: String,
        nowMs: Long,
        hours: Int,
        packageFilter: String? = null,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): List<RawAppOpRecord> {
        if (output.isBlank()) return emptyList()
        val windowStartMs = nowMs - hours.toLong() * 3_600_000L
        val results = mutableListOf<RawAppOpRecord>()

        var inUidSection = false
        var currentUid = -1
        var currentPkg: String? = null
        var currentOpName: String? = null
        var currentOpCategory: String? = null
        var currentOpMode: String = "default"
        var currentFgMs = 0L
        var currentBgMs = 0L
        var currentMaxMs = 0L
        var currentRejectMs = 0L
        var currentRejectCount = 0
        var currentAccessCount = 0
        var currentBgAccessCount = 0

        fun flushCurrentOp() {
            val pkg = currentPkg ?: return
            val opName = currentOpName ?: return
            val category = currentOpCategory ?: return
            val maxMs = maxOf(currentMaxMs, currentFgMs, currentBgMs)
            if (maxMs >= windowStartMs) {
                results += RawAppOpRecord(
                    packageName = pkg,
                    uid = currentUid,
                    opName = opName,
                    category = category,
                    mode = currentOpMode,
                    lastAccessMs = maxMs,
                    lastForegroundMs = currentFgMs,
                    lastBackgroundMs = currentBgMs,
                    lastRejectMs = if (currentRejectMs >= windowStartMs) currentRejectMs else 0L,
                    rejectCount = currentRejectCount,
                    accessCount = currentAccessCount,
                    backgroundAccessCount = currentBgAccessCount,
                )
            }
            currentOpName = null
            currentOpCategory = null
            currentOpMode = "default"
            currentFgMs = 0L
            currentBgMs = 0L
            currentMaxMs = 0L
            currentRejectMs = 0L
            currentRejectCount = 0
            currentAccessCount = 0
            currentBgAccessCount = 0
        }

        val lines = output.lineSequence()
        for (rawLine in lines) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue

            // 顶层段落切换时结束当前 Package 上下文，避免误解析 Clients/Historical 等段落
            if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t") &&
                !trimmed.startsWith("Current AppOps")
            ) {
                flushCurrentOp()
                inUidSection = false
                currentPkg = null
                currentUid = -1
                continue
            }

            val uidMatch = UID_LINE_REGEX.find(trimmed)
            if (uidMatch != null) {
                flushCurrentOp()
                inUidSection = true
                currentPkg = null
                currentUid = parseUidToken(uidMatch.groupValues[1])
                continue
            }

            val pkgMatch = PACKAGE_LINE_REGEX.find(trimmed)
            if (pkgMatch != null) {
                flushCurrentOp()
                if (!inUidSection) {
                    currentPkg = null
                    continue
                }
                val pkg = pkgMatch.groupValues[1]
                currentPkg = if (packageFilter == null || pkg.equals(packageFilter, ignoreCase = true)) {
                    pkg
                } else {
                    null
                }
                continue
            }

            val pkg = currentPkg ?: continue

            val modernOp = MODERN_OP_REGEX.find(trimmed)
            if (modernOp != null) {
                flushCurrentOp()
                val rawOp = modernOp.groupValues[1]
                val modeRaw = modernOp.groupValues[2].substringBefore('/').trim().lowercase(Locale.ROOT)
                val classified = SensitiveAppOpsCatalog.classifyByName(rawOp)
                if (classified != null) {
                    currentOpName = classified.first
                    currentOpCategory = classified.second
                    currentOpMode = modeRaw.ifEmpty { "default" }
                }
                continue
            }

            val legacyOp = LEGACY_OP_REGEX.find(trimmed)
            if (legacyOp != null && !trimmed.startsWith("access=") && !trimmed.startsWith("reject=")) {
                flushCurrentOp()
                val rawOp = legacyOp.groupValues[1]
                val modeRaw = legacyOp.groupValues[2].trim().lowercase(Locale.ROOT)
                val rest = legacyOp.groupValues.getOrNull(3).orEmpty()
                val classified = SensitiveAppOpsCatalog.classifyByName(rawOp)
                if (classified != null) {
                    val (fgMs, bgMs, maxMs) = parseLegacyTimeFields(rest, nowMs)
                    val rejectMs = parseLegacyRejectTime(rest, nowMs)
                    if (maxMs >= windowStartMs) {
                        val inWindowReject = rejectMs >= windowStartMs && rejectMs > 0L
                        val inWindowBg = bgMs >= windowStartMs && bgMs > 0L
                        results += RawAppOpRecord(
                            packageName = pkg,
                            uid = currentUid,
                            opName = classified.first,
                            category = classified.second,
                            mode = modeRaw.ifEmpty { "default" },
                            lastAccessMs = maxMs,
                            lastForegroundMs = fgMs,
                            lastBackgroundMs = bgMs,
                            lastRejectMs = if (inWindowReject) rejectMs else 0L,
                            rejectCount = if (inWindowReject) 1 else 0,
                            accessCount = 1,
                            backgroundAccessCount = if (inWindowBg) 1 else 0,
                        )
                    }
                }
                continue
            }

            if (currentOpName != null) {
                val attrAccessMatch = ATTRIBUTION_ACCESS_REGEX.find(trimmed)
                if (attrAccessMatch != null) {
                    val stateToken = attrAccessMatch.groupValues[1].trim().lowercase(Locale.ROOT)
                    val body = attrAccessMatch.groupValues[2].trim()
                    val ts = parseEntryTimestamp(body, nowMs, timeZone)
                    if (ts > 0L) {
                        currentMaxMs = maxOf(currentMaxMs, ts)
                        val isBg = isBackgroundUidStateToken(stateToken)
                        if (isBg) {
                            currentBgMs = maxOf(currentBgMs, ts)
                        } else {
                            currentFgMs = maxOf(currentFgMs, ts)
                        }
                        if (ts >= windowStartMs) {
                            currentAccessCount++
                            if (isBg) currentBgAccessCount++
                        }
                    }
                    continue
                }
                val attrRejectMatch = ATTRIBUTION_REJECT_REGEX.find(trimmed)
                if (attrRejectMatch != null) {
                    val body = attrRejectMatch.groupValues[2].trim()
                    val ts = parseEntryTimestamp(body, nowMs, timeZone)
                    if (ts >= windowStartMs && ts > 0L) {
                        currentRejectMs = maxOf(currentRejectMs, ts)
                        currentRejectCount++
                    }
                    continue
                }
                val accessMatch = ACCESS_BLOCK_REGEX.find(trimmed)
                if (accessMatch != null) {
                    val entriesStr = accessMatch.groupValues[1]
                    for (entry in entriesStr.split(',')) {
                        val item = entry.trim()
                        if (item.isEmpty()) continue
                        val stateToken = item.substringBefore(':').trim().lowercase(Locale.ROOT)
                        val body = item.substringAfter(':', "").trim()
                        val ts = parseEntryTimestamp(body, nowMs, timeZone)
                        if (ts <= 0L) continue
                        currentMaxMs = maxOf(currentMaxMs, ts)
                        val isBg = isBackgroundUidStateToken(stateToken)
                        if (isBg) {
                            currentBgMs = maxOf(currentBgMs, ts)
                        } else {
                            currentFgMs = maxOf(currentFgMs, ts)
                        }
                        if (ts >= windowStartMs) {
                            currentAccessCount++
                            if (isBg) currentBgAccessCount++
                        }
                    }
                }
                val rejectMatch = REJECT_BLOCK_REGEX.find(trimmed)
                if (rejectMatch != null) {
                    val entriesStr = rejectMatch.groupValues[1]
                    for (entry in entriesStr.split(',')) {
                        val item = entry.trim()
                        if (item.isEmpty()) continue
                        val body = item.substringAfter(':', item).trim()
                        val ts = parseEntryTimestamp(body, nowMs, timeZone)
                        if (ts >= windowStartMs && ts > 0L) {
                            currentRejectMs = maxOf(currentRejectMs, ts)
                            currentRejectCount++
                        }
                    }
                }
                if (accessMatch == null && rejectMatch == null &&
                    (trimmed.contains("time=") || trimmed.contains("bgTime=") || trimmed.contains("rejectTime="))
                ) {
                    val (fgMs, bgMs, maxMs) = parseLegacyTimeFields(trimmed, nowMs)
                    val rejectMs = parseLegacyRejectTime(trimmed, nowMs)
                    currentFgMs = maxOf(currentFgMs, fgMs)
                    currentBgMs = maxOf(currentBgMs, bgMs)
                    currentMaxMs = maxOf(currentMaxMs, maxMs)
                    if (maxMs >= windowStartMs && maxMs > 0L) {
                        currentAccessCount++
                        if (bgMs >= windowStartMs && bgMs > 0L) currentBgAccessCount++
                    }
                    if (rejectMs >= windowStartMs && rejectMs > 0L) {
                        currentRejectMs = maxOf(currentRejectMs, rejectMs)
                        currentRejectCount++
                    }
                }
            }
        }

        flushCurrentOp()
        return results
    }

    fun parseCmdAppOpsGet(
        packageName: String,
        output: String,
        nowMs: Long,
        hours: Int,
        uid: Int = -1,
    ): List<RawAppOpRecord> {
        if (output.isBlank()) return emptyList()
        val windowStartMs = nowMs - hours.toLong() * 3_600_000L
        val results = mutableListOf<RawAppOpRecord>()

        for (rawLine in output.lineSequence()) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue
            val legacyOp = LEGACY_OP_REGEX.find(trimmed) ?: continue
            val rawOp = legacyOp.groupValues[1]
            val mode = legacyOp.groupValues[2].trim().lowercase(Locale.ROOT).ifEmpty { "default" }
            val rest = legacyOp.groupValues.getOrNull(3).orEmpty()
            val classified = SensitiveAppOpsCatalog.classifyByName(rawOp) ?: continue
            val (fgMs, bgMs, maxMs) = parseLegacyTimeFields(rest, nowMs)
            val rejectMs = parseLegacyRejectTime(rest, nowMs)
            if (maxMs >= windowStartMs) {
                val inWindowReject = rejectMs >= windowStartMs && rejectMs > 0L
                val inWindowBg = bgMs >= windowStartMs && bgMs > 0L
                results += RawAppOpRecord(
                    packageName = packageName,
                    uid = uid,
                    opName = classified.first,
                    category = classified.second,
                    mode = mode,
                    lastAccessMs = maxMs,
                    lastForegroundMs = fgMs,
                    lastBackgroundMs = bgMs,
                    lastRejectMs = if (inWindowReject) rejectMs else 0L,
                    rejectCount = if (inWindowReject) 1 else 0,
                    accessCount = 1,
                    backgroundAccessCount = if (inWindowBg) 1 else 0,
                )
            }
        }
        return results
    }

    fun parseCmdQueryOpPackages(output: String): List<String> {
        if (output.isBlank()) return emptyList()
        val pkgRegex = Regex("""^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$""")
        val packages = LinkedHashSet<String>()
        for (line in output.lineSequence()) {
            val candidate = line.trim()
            if (pkgRegex.matches(candidate)) {
                packages += candidate
            }
        }
        return packages.toList()
    }

    internal fun parseDurationMillis(token: String): Long? {
        val matches = DURATION_TOKEN_REGEX.findAll(token.trim()).toList()
        if (matches.isEmpty()) return null
        var total = 0L
        for (m in matches) {
            val value = m.groupValues[1].toLongOrNull() ?: continue
            val unit = m.groupValues[2]
            total += when (unit) {
                "d" -> value * 86_400_000L
                "h" -> value * 3_600_000L
                "m" -> value * 60_000L
                "s" -> value * 1_000L
                "ms" -> value
                else -> 0L
            }
        }
        return total
    }

    internal fun parseUidToken(token: String): Int {
        token.toIntOrNull()?.let { return it }
        val userAppMatch = Regex("""^u(\d+)a(\d+)$""").find(token)
        if (userAppMatch != null) {
            val userId = userAppMatch.groupValues[1].toIntOrNull() ?: 0
            val appId = userAppMatch.groupValues[2].toIntOrNull() ?: 0
            return userId * 100_000 + 10_000 + appId
        }
        return -1
    }

    internal fun isBackgroundUidStateToken(stateToken: String): Boolean {
        val base = stateToken.substringBefore('-').trim().lowercase(Locale.ROOT)
        return base == "bg" || base == "c" || base == "cch" || base == "cached" || base == "background"
    }

    private fun parseLegacyTimeFields(text: String, nowMs: Long): Triple<Long, Long, Long> {
        var fgMs = 0L
        var bgMs = 0L
        LEGACY_TIME_REGEX.find(text)?.let { match ->
            parseDurationMillis(match.groupValues[1])?.let { delta ->
                fgMs = (nowMs - delta).coerceAtLeast(1L)
            }
        }
        LEGACY_BG_TIME_REGEX.find(text)?.let { match ->
            parseDurationMillis(match.groupValues[1])?.let { delta ->
                bgMs = (nowMs - delta).coerceAtLeast(1L)
            }
        }
        val maxMs = maxOf(fgMs, bgMs)
        return Triple(fgMs, bgMs, maxMs)
    }

    private fun parseLegacyRejectTime(text: String, nowMs: Long): Long {
        val match = LEGACY_REJECT_TIME_REGEX.find(text) ?: return 0L
        val delta = parseDurationMillis(match.groupValues[1]) ?: return 0L
        return (nowMs - delta).coerceAtLeast(1L)
    }

    private fun parseEntryTimestamp(body: String, nowMs: Long, timeZone: TimeZone): Long {
        val relMatch = RELATIVE_PAREN_REGEX.find(body)
        if (relMatch != null) {
            val relToken = relMatch.groupValues[1].trim()
            if (relToken == "0" || relToken == "+0" || relToken == "-0") {
                return nowMs
            }
            val delta = parseDurationMillis(relToken)
            if (delta != null) {
                return (nowMs - delta).coerceAtLeast(1L)
            }
        }
        val wallMatch = WALL_CLOCK_REGEX.find(body)
        if (wallMatch != null) {
            val dateStr = wallMatch.groupValues[1]
            val pattern = if (dateStr.contains('.')) "yyyy-MM-dd HH:mm:ss.SSS" else "yyyy-MM-dd HH:mm:ss"
            val sdf = SimpleDateFormat(pattern, Locale.US).apply {
                this.timeZone = timeZone
            }
            val parsed = runCatching { sdf.parse(dateStr)?.time }.getOrNull()
            if (parsed != null && parsed > 0L) {
                return parsed
            }
        }
        return 0L
    }
}

internal interface HiddenApiAppOpsClient {
    fun getService(): Any?
    fun resolveSensitiveOpCodes(): Map<Int, Pair<String, String>>
    fun resolveOpFlagsAll(): Int
    fun resolveUidStateBackground(): Int
    fun resolveUidStateCached(): Int
    fun resolvePackageUid(packageName: String): Int
    fun getPackagesForOps(service: Any, ops: IntArray?): List<Any>
    fun getOpsForPackage(service: Any, uid: Int, packageName: String, ops: IntArray?): List<Any>?
    fun readPackageOpsName(pkgOps: Any): String?
    fun readPackageOpsUid(pkgOps: Any): Int
    fun readPackageOpsEntries(pkgOps: Any): List<Any>
    fun parseOpEntry(
        pkgName: String,
        uid: Int,
        entry: Any,
        opCodeMap: Map<Int, Pair<String, String>>,
        opFlagsAll: Int,
        uidStateBackground: Int,
        uidStateCached: Int,
    ): RawAppOpRecord?
}

internal data class ShellCommandOutput(
    val exitCode: Int,
    val stdout: String,
    val timedOut: Boolean = false,
)

private class AppOpsFallbackDeadlineExceededException(
    message: String,
) : RuntimeException(message)

/**
 * 在 Shizuku UserService (shell uid=2000) 进程内运行的 AppOps 直读实现：
 * 1. 首选通过 HiddenApiBypass + IAppOpsService 隐藏 API 反射 getPackagesForOps / getOpsForPackage；
 * 2. 若隐藏 API 路径不可用或异常，自动回退执行 dumpsys appops / cmd appops query-op + get 并解析输出，
 *    回退全链路共享 20 秒总 deadline，超时立即中止并释放调用线程。
 */
internal class AndroidAppOpsReader(
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val hiddenApiClient: HiddenApiAppOpsClient,
    private val monotonicNowMsProvider: () -> Long = { System.nanoTime() / 1_000_000L },
    private val fallbackDeadlineMs: Long = FALLBACK_TOTAL_DEADLINE_MS,
    private val shellCommandRunner: (command: List<String>, timeoutMs: Long) -> ShellCommandOutput = ::defaultRunShellCommand,
) {
    constructor(
        context: Context,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ) : this(
        nowMsProvider = nowMsProvider,
        hiddenApiClient = DefaultHiddenApiAppOpsClient(context),
    )

    fun queryAppOps(packageName: String?, hours: Int): String {
        if (hours <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: queryAppOps 参数 hours 必须为正整数")
        }
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        val nowMs = nowMsProvider()
        val effectiveTotalDeadlineMs = fallbackDeadlineMs.coerceAtLeast(1L)
        val totalDeadlineAtMs = monotonicNowMsProvider() + effectiveTotalDeadlineMs

        val hiddenResult = try {
            Result.success(queryViaHiddenApi(pkgFilter, hours, nowMs, totalDeadlineAtMs))
        } catch (e: AppOpsFallbackDeadlineExceededException) {
            throw IllegalStateException(e.message, e)
        } catch (t: Throwable) {
            Result.failure(t)
        }
        if (hiddenResult.isSuccess) {
            return AppOpsReportBuilder.buildJsonReport(
                records = hiddenResult.getOrThrow(),
                packageFilter = pkgFilter,
                hours = hours,
                nowMs = nowMs,
                source = "hidden_api",
            )
        }

        if (remainingFallbackBudgetMs(totalDeadlineAtMs) <= 0L) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_RELAY_TIMEOUT}: AppOps 查询超过 ${effectiveTotalDeadlineMs / 1000L}s 总 deadline",
            )
        }

        // 回退 1：dumpsys appops（与隐藏 API 和 cmd appops 共享同一总 deadline）
        val dumpsysResult = try {
            queryViaDumpsys(pkgFilter, hours, nowMs, totalDeadlineAtMs)
        } catch (e: AppOpsFallbackDeadlineExceededException) {
            throw IllegalStateException(e.message, e)
        } catch (_: Throwable) {
            null
        }
        if (dumpsysResult != null) {
            return AppOpsReportBuilder.buildJsonReport(
                records = dumpsysResult,
                packageFilter = pkgFilter,
                hours = hours,
                nowMs = nowMs,
                source = "dumpsys_appops",
            )
        }

        if (remainingFallbackBudgetMs(totalDeadlineAtMs) <= 0L) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_RELAY_TIMEOUT}: AppOps 回退路径超过 ${effectiveTotalDeadlineMs / 1000L}s 总 deadline",
            )
        }

        // 回退 2：cmd appops query-op / cmd appops get（继续受同一总 deadline 约束）
        val cmdRecords = try {
            queryViaCmdAppOps(pkgFilter, hours, nowMs, totalDeadlineAtMs)
        } catch (e: AppOpsFallbackDeadlineExceededException) {
            throw IllegalStateException(e.message, e)
        }
        return AppOpsReportBuilder.buildJsonReport(
            records = cmdRecords,
            packageFilter = pkgFilter,
            hours = hours,
            nowMs = nowMs,
            source = "cmd_appops",
        )
    }

    private fun checkTotalDeadlineOrThrow(deadlineAtMs: Long, phase: String) {
        if (Thread.currentThread().isInterrupted) {
            throw AppOpsFallbackDeadlineExceededException(
                "${ErrorCodes.ERR_RELAY_TIMEOUT}: AppOps 查询在 $phase 阶段被中断",
            )
        }
        if (remainingFallbackBudgetMs(deadlineAtMs) <= 0L) {
            throw AppOpsFallbackDeadlineExceededException(
                "${ErrorCodes.ERR_RELAY_TIMEOUT}: AppOps 查询在 $phase 阶段超过 ${fallbackDeadlineMs.coerceAtLeast(1L) / 1000L}s 总 deadline",
            )
        }
    }

    private fun queryViaHiddenApi(
        packageFilter: String?,
        hours: Int,
        nowMs: Long,
        deadlineAtMs: Long,
    ): List<RawAppOpRecord> {
        checkTotalDeadlineOrThrow(deadlineAtMs, "hidden_api_init")
        val service = hiddenApiClient.getService()
            ?: throw IllegalStateException("无法获取 IAppOpsService 系统服务")

        val opCodeMap = hiddenApiClient.resolveSensitiveOpCodes()
        val opsArray = opCodeMap.keys.toIntArray()
        val opFlagsAll = hiddenApiClient.resolveOpFlagsAll()
        val uidStateBg = hiddenApiClient.resolveUidStateBackground()
        val uidStateCached = hiddenApiClient.resolveUidStateCached()
        val windowStartMs = nowMs - hours.toLong() * 3_600_000L

        if (packageFilter != null) {
            val resolvedUid = hiddenApiClient.resolvePackageUid(packageFilter)
            if (resolvedUid >= 0) {
                val singlePkgOps = queryOpsForPackageSafely(
                    service = service,
                    uid = resolvedUid,
                    packageName = packageFilter,
                    opsArray = opsArray,
                    deadlineAtMs = deadlineAtMs,
                )
                if (!singlePkgOps.isNullOrEmpty()) {
                    // 单包 getOpsForPackage 已命中该包（即使时间窗内记录为 0 条），直接返回，禁止回退全机扫描！
                    return extractRecords(
                        packageOpsList = singlePkgOps,
                        packageFilter = packageFilter,
                        fallbackPackageName = packageFilter,
                        fallbackUid = resolvedUid,
                        windowStartMs = windowStartMs,
                        opCodeMap = opCodeMap,
                        opFlagsAll = opFlagsAll,
                        uidStateBg = uidStateBg,
                        uidStateCached = uidStateCached,
                        deadlineAtMs = deadlineAtMs,
                    )
                }
            }
        }

        // 全量查询路径（或单包 getOpsForPackage 未命中/跨用户时的兜底全量扫描，受统一总 deadline 约束）
        checkTotalDeadlineOrThrow(deadlineAtMs, "hidden_api_full_scan")
        val allPackageOps = queryPackagesForOpsSafely(service, opsArray, deadlineAtMs)
        return extractRecords(
            packageOpsList = allPackageOps,
            packageFilter = packageFilter,
            fallbackPackageName = null,
            fallbackUid = -1,
            windowStartMs = windowStartMs,
            opCodeMap = opCodeMap,
            opFlagsAll = opFlagsAll,
            uidStateBg = uidStateBg,
            uidStateCached = uidStateCached,
            deadlineAtMs = deadlineAtMs,
        )
    }

    private fun extractRecords(
        packageOpsList: List<Any>,
        packageFilter: String?,
        fallbackPackageName: String?,
        fallbackUid: Int,
        windowStartMs: Long,
        opCodeMap: Map<Int, Pair<String, String>>,
        opFlagsAll: Int,
        uidStateBg: Int,
        uidStateCached: Int,
        deadlineAtMs: Long,
    ): List<RawAppOpRecord> {
        val records = mutableListOf<RawAppOpRecord>()
        for (pkgOps in packageOpsList) {
            checkTotalDeadlineOrThrow(deadlineAtMs, "hidden_api_extract")
            val pkgName = hiddenApiClient.readPackageOpsName(pkgOps) ?: fallbackPackageName ?: continue
            if (packageFilter != null && !pkgName.equals(packageFilter, ignoreCase = true)) {
                continue
            }
            val uid = hiddenApiClient.readPackageOpsUid(pkgOps).let { if (it >= 0) it else fallbackUid }
            val opEntries = hiddenApiClient.readPackageOpsEntries(pkgOps)
            for (entry in opEntries) {
                if (Thread.currentThread().isInterrupted || remainingFallbackBudgetMs(deadlineAtMs) <= 0L) {
                    checkTotalDeadlineOrThrow(deadlineAtMs, "hidden_api_extract_entry")
                }
                val parsed = hiddenApiClient.parseOpEntry(
                    pkgName = pkgName,
                    uid = uid,
                    entry = entry,
                    opCodeMap = opCodeMap,
                    opFlagsAll = opFlagsAll,
                    uidStateBackground = uidStateBg,
                    uidStateCached = uidStateCached,
                ) ?: continue
                if (parsed.lastAccessMs >= windowStartMs) {
                    records += parsed
                }
            }
        }
        return records
    }

    private fun queryOpsForPackageSafely(
        service: Any,
        uid: Int,
        packageName: String,
        opsArray: IntArray,
        deadlineAtMs: Long,
    ): List<Any>? {
        if (opsArray.isNotEmpty()) {
            checkTotalDeadlineOrThrow(deadlineAtMs, "getOpsForPackage")
            val direct = runCatching {
                hiddenApiClient.getOpsForPackage(service, uid, packageName, opsArray)
            }
            if (direct.isSuccess) {
                val list = direct.getOrThrow()
                if (!list.isNullOrEmpty()) return list
            }
            if (opsArray.size > 1) {
                val merged = mutableListOf<Any>()
                var anyChunkSucceeded = false
                for (chunk in opsArray.toList().chunked(8)) {
                    checkTotalDeadlineOrThrow(deadlineAtMs, "getOpsForPackage_chunk")
                    val res = runCatching {
                        hiddenApiClient.getOpsForPackage(service, uid, packageName, chunk.toIntArray())
                    }
                    if (res.isSuccess) {
                        val list = res.getOrThrow()
                        if (list != null) {
                            anyChunkSucceeded = true
                            merged.addAll(list)
                        }
                    }
                }
                if (anyChunkSucceeded && merged.isNotEmpty()) {
                    return merged
                }
            }
        }
        checkTotalDeadlineOrThrow(deadlineAtMs, "getOpsForPackage_all")
        return runCatching {
            hiddenApiClient.getOpsForPackage(service, uid, packageName, null)
        }.getOrNull()
    }

    private fun queryPackagesForOpsSafely(
        service: Any,
        opsArray: IntArray,
        deadlineAtMs: Long,
    ): List<Any> {
        if (opsArray.isNotEmpty()) {
            checkTotalDeadlineOrThrow(deadlineAtMs, "getPackagesForOps")
            val direct = runCatching { hiddenApiClient.getPackagesForOps(service, opsArray) }
            if (direct.isSuccess) {
                return direct.getOrThrow()
            }
            // 部分 OEM ROM 对批量 ops 数组中的个别 opCode 校验报错或触发 TransactionTooLargeException 时分片查询
            if (opsArray.size > 1) {
                val merged = mutableListOf<Any>()
                var anyChunkSucceeded = false
                for (chunk in opsArray.toList().chunked(8)) {
                    checkTotalDeadlineOrThrow(deadlineAtMs, "getPackagesForOps_chunk")
                    val res = runCatching { hiddenApiClient.getPackagesForOps(service, chunk.toIntArray()) }
                    if (res.isSuccess) {
                        anyChunkSucceeded = true
                        merged.addAll(res.getOrThrow())
                    }
                }
                if (anyChunkSucceeded) {
                    return merged
                }
            }
        }
        checkTotalDeadlineOrThrow(deadlineAtMs, "getPackagesForOps_all")
        return hiddenApiClient.getPackagesForOps(service, null)
    }

    private fun resolvePackageUid(packageName: String): Int = hiddenApiClient.resolvePackageUid(packageName)

    private fun remainingFallbackBudgetMs(deadlineAtMs: Long): Long =
        (deadlineAtMs - monotonicNowMsProvider()).coerceAtLeast(0L)

    private fun runShellCommandWithDeadline(
        command: List<String>,
        deadlineAtMs: Long,
    ): ShellCommandOutput {
        val remainingMs = remainingFallbackBudgetMs(deadlineAtMs)
        if (remainingMs <= 0L) {
            throw AppOpsFallbackDeadlineExceededException(
                "${ErrorCodes.ERR_RELAY_TIMEOUT}: AppOps 回退路径超过 ${fallbackDeadlineMs.coerceAtLeast(1L) / 1000L}s 总 deadline",
            )
        }
        val cmdTimeoutMs = minOf(SHELL_TIMEOUT_MS, remainingMs)
        val output = shellCommandRunner(command, cmdTimeoutMs)
        if (output.timedOut && remainingFallbackBudgetMs(deadlineAtMs) <= 0L) {
            throw AppOpsFallbackDeadlineExceededException(
                "${ErrorCodes.ERR_RELAY_TIMEOUT}: AppOps 回退路径超过 ${fallbackDeadlineMs.coerceAtLeast(1L) / 1000L}s 总 deadline",
            )
        }
        return output
    }

    private fun queryViaDumpsys(
        packageFilter: String?,
        hours: Int,
        nowMs: Long,
        deadlineAtMs: Long,
    ): List<RawAppOpRecord>? {
        if (packageFilter != null) {
            for (cmd in listOf(
                listOf("dumpsys", "appops", "--package", packageFilter),
                listOf("dumpsys", "appops", packageFilter),
            )) {
                val singleRes = runShellCommandWithDeadline(cmd, deadlineAtMs)
                if (singleRes.exitCode == 0 && singleRes.stdout.isNotBlank() &&
                    !singleRes.stdout.contains("Unknown package", ignoreCase = true) &&
                    !singleRes.stdout.contains("Unknown command", ignoreCase = true) &&
                    !singleRes.stdout.contains("Bad argument", ignoreCase = true)
                ) {
                    return AppOpsDumpParser.parseDumpsysAppOps(singleRes.stdout, nowMs, hours, packageFilter)
                }
            }
        }
        val fullRes = runShellCommandWithDeadline(listOf("dumpsys", "appops"), deadlineAtMs)
        if (fullRes.exitCode != 0 || fullRes.stdout.isBlank()) {
            return null
        }
        return AppOpsDumpParser.parseDumpsysAppOps(fullRes.stdout, nowMs, hours, packageFilter)
    }

    private fun queryViaCmdAppOps(
        packageFilter: String?,
        hours: Int,
        nowMs: Long,
        deadlineAtMs: Long,
    ): List<RawAppOpRecord> {
        if (packageFilter != null) {
            val res = runShellCommandWithDeadline(listOf("cmd", "appops", "get", packageFilter), deadlineAtMs)
            if (res.exitCode != 0) {
                throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: cmd appops get 失败 (exit=${res.exitCode})")
            }
            return AppOpsDumpParser.parseCmdAppOpsGet(
                packageName = packageFilter,
                output = res.stdout,
                nowMs = nowMs,
                hours = hours,
                uid = resolvePackageUid(packageFilter),
            )
        }

        val candidatePackages = LinkedHashSet<String>()
        var anyQuerySucceeded = false
        for (op in SensitiveAppOpsCatalog.CMD_QUERY_OP_CANDIDATES) {
            val qRes = runShellCommandWithDeadline(listOf("cmd", "appops", "query-op", op), deadlineAtMs)
            if (qRes.exitCode == 0) {
                anyQuerySucceeded = true
                candidatePackages.addAll(AppOpsDumpParser.parseCmdQueryOpPackages(qRes.stdout))
            }
        }
        if (!anyQuerySucceeded) {
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: dumpsys appops 与 cmd appops query-op 均执行失败")
        }

        val allRecords = mutableListOf<RawAppOpRecord>()
        for (pkg in candidatePackages.take(MAX_CMD_PACKAGES)) {
            val getRes = runShellCommandWithDeadline(listOf("cmd", "appops", "get", pkg), deadlineAtMs)
            if (getRes.exitCode == 0 && getRes.stdout.isNotBlank()) {
                allRecords += AppOpsDumpParser.parseCmdAppOpsGet(
                    packageName = pkg,
                    output = getRes.stdout,
                    nowMs = nowMs,
                    hours = hours,
                    uid = resolvePackageUid(pkg),
                )
            }
        }
        return allRecords
    }

    companion object {
        const val FALLBACK_TOTAL_DEADLINE_MS = 20_000L
        const val SHELL_TIMEOUT_MS = 10_000L
        private const val MAX_SHELL_OUTPUT_BYTES = 2 * 1024 * 1024
        private const val MAX_CMD_PACKAGES = 60

        private fun defaultRunShellCommand(command: List<String>, timeoutMs: Long): ShellCommandOutput {
            val process = ProcessBuilder(command)
                .redirectErrorStream(true)
                .start()
            val buffer = ByteArrayOutputStream()
            val readerThread = Thread {
                runCatching {
                    process.inputStream.use { input ->
                        val chunk = ByteArray(8192)
                        while (true) {
                            val read = input.read(chunk)
                            if (read < 0) break
                            if (buffer.size() < MAX_SHELL_OUTPUT_BYTES) {
                                val allowed = minOf(read, MAX_SHELL_OUTPUT_BYTES - buffer.size())
                                buffer.write(chunk, 0, allowed)
                            }
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            val finished = process.waitFor(timeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                readerThread.join(500L)
                return ShellCommandOutput(-1, buffer.toString(Charsets.UTF_8.name()), timedOut = true)
            }
            readerThread.join(1_000L)
            return ShellCommandOutput(process.exitValue(), buffer.toString(Charsets.UTF_8.name()), timedOut = false)
        }
    }
}

private class DefaultHiddenApiAppOpsClient(
    private val context: Context,
) : HiddenApiAppOpsClient {

    private val methodCache = ConcurrentHashMap<String, Any>()
    private val opNameCache = ConcurrentHashMap<Int, Any>()
    private val modeNameCache = ConcurrentHashMap<Int, String>()

    override fun getService(): Any? = HiddenApiSupport.getAppOpsService()

    @Suppress("UNCHECKED_CAST")
    override fun getPackagesForOps(service: Any, ops: IntArray?): List<Any> {
        val method = service.javaClass.getMethod("getPackagesForOps", IntArray::class.java)
        val raw = HiddenApiSupport.invokeUnwrappedPublic(method, service, arrayOf(ops))
        return (raw as? List<Any>) ?: emptyList()
    }

    @Suppress("UNCHECKED_CAST")
    override fun getOpsForPackage(service: Any, uid: Int, packageName: String, ops: IntArray?): List<Any>? {
        val method = runCatching {
            service.javaClass.getMethod(
                "getOpsForPackage",
                Int::class.javaPrimitiveType,
                String::class.java,
                IntArray::class.java,
            )
        }.getOrNull() ?: return null
        val raw = HiddenApiSupport.invokeUnwrappedPublic(method, service, arrayOf(uid, packageName, ops))
        return (raw as? List<Any>) ?: emptyList()
    }

    override fun resolveSensitiveOpCodes(): Map<Int, Pair<String, String>> {
        val map = LinkedHashMap<Int, Pair<String, String>>()
        val strOpToOpMethod = runCatching {
            AppOpsManager::class.java.getMethod("strOpToOp", String::class.java)
        }.getOrNull()

        for (spec in SensitiveAppOpsCatalog.KNOWN_SPECS) {
            var code: Int? = null
            if (spec.opStr != null && strOpToOpMethod != null) {
                code = runCatching {
                    strOpToOpMethod.invoke(null, spec.opStr) as? Int
                }.getOrNull()
            }
            if (code == null) {
                code = runCatching {
                    AppOpsManager::class.java.getDeclaredField(spec.fieldName).apply { isAccessible = true }.getInt(null)
                }.getOrNull()
            }
            if (code == null) {
                code = spec.fallbackCode
            }
            if (code != null && code >= 0) {
                map.putIfAbsent(code, spec.canonicalName to spec.category)
            }
        }

        // 动态扫描设备上 AppOpsManager 所有 OP_* 整型常量（捕获 Android 新版本或 OEM 扩展敏感权限）
        runCatching {
            for (field in AppOpsManager::class.java.declaredFields) {
                if (!field.name.startsWith("OP_") || field.type != Int::class.javaPrimitiveType) continue
                val classified = SensitiveAppOpsCatalog.classifyByName(field.name.removePrefix("OP_")) ?: continue
                field.isAccessible = true
                val code = runCatching { field.getInt(null) }.getOrNull() ?: continue
                if (code >= 0) {
                    map.putIfAbsent(code, classified)
                }
            }
        }

        return map
    }

    override fun resolveOpFlagsAll(): Int {
        return runCatching {
            AppOpsManager::class.java.getDeclaredField("OP_FLAGS_ALL").apply { isAccessible = true }.getInt(null)
        }.getOrDefault(DEFAULT_OP_FLAGS_ALL)
    }

    override fun resolveUidStateBackground(): Int {
        val defaultBg = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            API30_UID_STATE_BACKGROUND
        } else {
            API29_UID_STATE_BACKGROUND
        }
        return runCatching {
            AppOpsManager::class.java.getDeclaredField("UID_STATE_BACKGROUND").apply { isAccessible = true }.getInt(null)
        }.getOrDefault(defaultBg)
    }

    override fun resolveUidStateCached(): Int {
        val defaultCached = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            API30_UID_STATE_CACHED
        } else {
            API29_UID_STATE_CACHED
        }
        return runCatching {
            AppOpsManager::class.java.getDeclaredField("UID_STATE_CACHED").apply { isAccessible = true }.getInt(null)
        }.getOrDefault(defaultCached)
    }

    override fun resolvePackageUid(packageName: String): Int {
        val pm = runCatching { context.packageManager }.getOrNull() ?: return -1
        val direct = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageUid(packageName, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageUid(packageName, 0)
            }
        }.getOrNull()
        if (direct != null && direct >= 0) return direct

        val matchAnyUser = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageUid(packageName, PackageManager.PackageInfoFlags.of(MATCH_ANY_USER_FLAG.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageUid(packageName, MATCH_ANY_USER_FLAG)
            }
        }.getOrNull()
        if (matchAnyUser != null && matchAnyUser >= 0) return matchAnyUser

        return runCatching {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(packageName, MATCH_ANY_USER_FLAG).uid
        }.getOrElse {
            runCatching {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0).uid
            }.getOrDefault(-1)
        }
    }

    override fun readPackageOpsName(pkgOps: Any): String? {
        return runCatching {
            pkgOps.javaClass.getMethod("getPackageName").invoke(pkgOps) as? String
        }.getOrNull() ?: runCatching {
            pkgOps.javaClass.getDeclaredField("mPackageName").apply { isAccessible = true }.get(pkgOps) as? String
        }.getOrNull()
    }

    override fun readPackageOpsUid(pkgOps: Any): Int {
        return runCatching {
            pkgOps.javaClass.getMethod("getUid").invoke(pkgOps) as? Int
        }.getOrNull() ?: runCatching {
            pkgOps.javaClass.getDeclaredField("mUid").apply { isAccessible = true }.get(pkgOps) as? Int
        }.getOrNull() ?: -1
    }

    @Suppress("UNCHECKED_CAST")
    override fun readPackageOpsEntries(pkgOps: Any): List<Any> {
        return runCatching {
            pkgOps.javaClass.getMethod("getOps").invoke(pkgOps) as? List<Any>
        }.getOrNull() ?: runCatching {
            pkgOps.javaClass.getDeclaredField("mOps").apply { isAccessible = true }.get(pkgOps) as? List<Any>
        }.getOrNull() ?: emptyList()
    }

    override fun parseOpEntry(
        pkgName: String,
        uid: Int,
        entry: Any,
        opCodeMap: Map<Int, Pair<String, String>>,
        opFlagsAll: Int,
        uidStateBackground: Int,
        uidStateCached: Int,
    ): RawAppOpRecord? {
        val opStr = runCatching {
            entry.javaClass.getMethod("getOpStr").invoke(entry) as? String
        }.getOrNull()
        val opCode = runCatching {
            entry.javaClass.getMethod("getOp").invoke(entry) as? Int
        }.getOrNull() ?: runCatching {
            entry.javaClass.getDeclaredField("mOp").apply { isAccessible = true }.get(entry) as? Int
        }.getOrNull() ?: -1

        val resolvedOpNameFromCode = if (opCode >= 0) resolveOpName(opCode) else null
        val classified = SensitiveAppOpsCatalog.classifyByName(opStr)
            ?: opCodeMap[opCode]
            ?: SensitiveAppOpsCatalog.classifyByName(resolvedOpNameFromCode)
            ?: SensitiveAppOpsCatalog.classifyByCodeFallback(opCode)
            ?: return null

        val modeInt = runCatching {
            entry.javaClass.getMethod("getMode").invoke(entry) as? Int
        }.getOrNull() ?: runCatching {
            entry.javaClass.getDeclaredField("mMode").apply { isAccessible = true }.get(entry) as? Int
        }.getOrNull() ?: MODE_DEFAULT
        val modeName = modeToName(modeInt)

        var lastAccessMs = readTimeMetric(
            target = entry,
            flags = opFlagsAll,
            methodNamesWithFlags = listOf("getLastAccessTime"),
            methodNamesNoArg = listOf("getLastAccessTime", "getTime"),
        )
        var lastFgMs = readTimeMetric(
            target = entry,
            flags = opFlagsAll,
            methodNamesWithFlags = listOf("getLastAccessForegroundTime", "getLastForegroundTime"),
            methodNamesNoArg = listOf("getLastAccessForegroundTime", "getLastForegroundTime"),
        )
        var lastBgMs = readTimeMetric(
            target = entry,
            flags = opFlagsAll,
            methodNamesWithFlags = listOf("getLastAccessBackgroundTime", "getLastBackgroundTime"),
            methodNamesNoArg = listOf("getLastAccessBackgroundTime", "getLastBackgroundTime"),
        )
        var lastRejectMs = readTimeMetric(
            target = entry,
            flags = opFlagsAll,
            methodNamesWithFlags = listOf("getLastRejectTime"),
            methodNamesNoArg = listOf("getLastRejectTime", "getRejectTime"),
        )
        var attrAccessHits = 0
        var attrBgAccessHits = 0
        var attrRejectHits = 0

        // Android 11+ (API 30+): 补充读取 AttributedOpEntry 映射，取各归因标签中的最大时间戳
        val attributedMap = runCatching {
            entry.javaClass.getMethod("getAttributedOpEntries").invoke(entry) as? Map<*, *>
        }.getOrNull() ?: runCatching {
            entry.javaClass.getDeclaredField("mAttributedOpEntries").apply { isAccessible = true }.get(entry) as? Map<*, *>
        }.getOrNull()
        if (attributedMap != null) {
            for (attrEntry in attributedMap.values) {
                if (attrEntry == null) continue
                val aAccess = readTimeMetric(
                    target = attrEntry,
                    flags = opFlagsAll,
                    methodNamesWithFlags = listOf("getLastAccessTime"),
                    methodNamesNoArg = listOf("getLastAccessTime"),
                )
                val aFg = readTimeMetric(
                    target = attrEntry,
                    flags = opFlagsAll,
                    methodNamesWithFlags = listOf("getLastAccessForegroundTime", "getLastForegroundTime"),
                    methodNamesNoArg = listOf("getLastAccessForegroundTime", "getLastForegroundTime"),
                )
                val aBg = readTimeMetric(
                    target = attrEntry,
                    flags = opFlagsAll,
                    methodNamesWithFlags = listOf("getLastAccessBackgroundTime", "getLastBackgroundTime"),
                    methodNamesNoArg = listOf("getLastAccessBackgroundTime", "getLastBackgroundTime"),
                )
                val aRej = readTimeMetric(
                    target = attrEntry,
                    flags = opFlagsAll,
                    methodNamesWithFlags = listOf("getLastRejectTime"),
                    methodNamesNoArg = listOf("getLastRejectTime"),
                )
                lastAccessMs = maxOf(lastAccessMs, aAccess)
                lastFgMs = maxOf(lastFgMs, aFg)
                lastBgMs = maxOf(lastBgMs, aBg)
                lastRejectMs = maxOf(lastRejectMs, aRej)
                if (maxOf(aAccess, aFg, aBg) > 0L) attrAccessHits++
                if (aBg > 0L) attrBgAccessHits++
                if (aRej > 0L) attrRejectHits++
            }
        }

        // API 29 兼容兜底：按设备真实的 UID_STATE_BACKGROUND / UID_STATE_CACHED 读取 getLastTimeFor(int)
        if (lastBgMs <= 0L) {
            val bgBucket = readLastTimeForUidState(entry, uidStateBackground)
            val cachedBucket = readLastTimeForUidState(entry, uidStateCached)
            lastBgMs = maxOf(lastBgMs, bgBucket, cachedBucket)
        }

        lastAccessMs = maxOf(lastAccessMs, lastFgMs, lastBgMs)
        if (lastAccessMs <= 0L) return null

        val effectiveAccessCount = if (attrAccessHits > 0) attrAccessHits else 1
        val effectiveBgCount = when {
            attrBgAccessHits > 0 -> attrBgAccessHits
            lastBgMs > 0L -> 1
            else -> 0
        }
        val effectiveRejectCount = when {
            attrRejectHits > 0 -> attrRejectHits
            lastRejectMs > 0L -> 1
            else -> 0
        }

        return RawAppOpRecord(
            packageName = pkgName,
            uid = uid,
            opName = classified.first,
            category = classified.second,
            mode = modeName,
            lastAccessMs = lastAccessMs,
            lastForegroundMs = lastFgMs,
            lastBackgroundMs = lastBgMs,
            lastRejectMs = lastRejectMs,
            rejectCount = effectiveRejectCount,
            accessCount = effectiveAccessCount,
            backgroundAccessCount = effectiveBgCount,
        )
    }

    private fun readTimeMetric(
        target: Any,
        flags: Int,
        methodNamesWithFlags: List<String>,
        methodNamesNoArg: List<String>,
    ): Long {
        val cls = target.javaClass
        for (name in methodNamesWithFlags) {
            val m = findMethod(cls, name, Int::class.javaPrimitiveType) ?: continue
            val value = runCatching { m.invoke(target, flags) as? Long }.getOrNull()
            if (value != null && value > 0L) return value
        }
        for (name in methodNamesNoArg) {
            val m = findMethod(cls, name) ?: continue
            val value = runCatching { m.invoke(target) as? Long }.getOrNull()
            if (value != null && value > 0L) return value
        }
        return 0L
    }

    private fun readLastTimeForUidState(entry: Any, uidState: Int): Long {
        val m = findMethod(entry.javaClass, "getLastTimeFor", Int::class.javaPrimitiveType) ?: return 0L
        val value = runCatching { m.invoke(entry, uidState) as? Long }.getOrNull() ?: 0L
        return if (value > 0L) value else 0L
    }

    private fun findMethod(cls: Class<*>, name: String, vararg paramTypes: Class<*>?): Method? {
        val validTypes = paramTypes.filterNotNull().toTypedArray()
        val cacheKey = buildString {
            append(cls.name).append('#').append(name)
            for (t in validTypes) {
                append(':').append(t.name)
            }
        }
        val cached = methodCache[cacheKey]
        if (cached != null) {
            return cached as? Method
        }
        val resolved = runCatching {
            cls.getMethod(name, *validTypes)
        }.getOrNull()
        methodCache[cacheKey] = resolved ?: MISSING_REFLECTION_SENTINEL
        return resolved
    }

    private fun resolveOpName(opCode: Int): String? {
        val cached = opNameCache[opCode]
        if (cached != null) {
            return cached as? String
        }
        val resolved = runCatching {
            findMethod(AppOpsManager::class.java, "opToPublicName", Int::class.javaPrimitiveType)
                ?.invoke(null, opCode) as? String
        }.getOrNull() ?: runCatching {
            findMethod(AppOpsManager::class.java, "opToName", Int::class.javaPrimitiveType)
                ?.invoke(null, opCode) as? String
        }.getOrNull()
        opNameCache[opCode] = resolved ?: MISSING_REFLECTION_SENTINEL
        return resolved
    }

    private fun modeToName(mode: Int): String {
        return modeNameCache.getOrPut(mode) {
            runCatching {
                findMethod(AppOpsManager::class.java, "modeToName", Int::class.javaPrimitiveType)
                    ?.invoke(null, mode) as? String
            }.getOrNull()?.lowercase(Locale.ROOT) ?: when (mode) {
                AppOpsManager.MODE_ALLOWED -> "allow"
                AppOpsManager.MODE_IGNORED -> "ignore"
                AppOpsManager.MODE_ERRORED -> "deny"
                AppOpsManager.MODE_DEFAULT -> "default"
                AppOpsManager.MODE_FOREGROUND -> "foreground"
                else -> "mode_$mode"
            }
        }
    }

    companion object {
        private val MISSING_REFLECTION_SENTINEL = Any()
        private const val DEFAULT_OP_FLAGS_ALL = 31
        private const val MODE_DEFAULT = 3
        private const val API29_UID_STATE_BACKGROUND = 500
        private const val API29_UID_STATE_CACHED = 600
        private const val API30_UID_STATE_BACKGROUND = 600
        private const val API30_UID_STATE_CACHED = 700
        private const val MATCH_ANY_USER_FLAG = 0x00400000
    }
}
