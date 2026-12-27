package io.github.wonceylan.wishghost.executor

import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import io.github.wonceylan.wishghost.dhizuku.DhizukuManager
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import io.github.wonceylan.wishghost.ocr.OnDeviceOcrEngine
import io.github.wonceylan.wishghost.privacy.AppOpsPrivacyAuditRepository
import io.github.wonceylan.wishghost.privacy.PrivacyAuditLoadResult
import io.github.wonceylan.wishghost.privacy.PrivacyAuditOptions
import io.github.wonceylan.wishghost.privacy.PrivacyAuditReportGenerator
import io.github.wonceylan.wishghost.service.AccessibilityProfileRuntimeSnapshot
import io.github.wonceylan.wishghost.service.AccessibilityServiceProfilePolicy
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.NotificationListenerStatusHelper
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.shizuku.BatteryStatsDumpParser
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import io.github.wonceylan.wishghost.shizuku.ShizukuAppOpsOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuBatteryStatsOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuSystemControlOperations
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

data class ActionExecutionOutcome(
    val ok: Boolean,
    val code: String,
    val message: String,
    val redactedCount: Int = 0,
    val data: JsonObject = JsonObject(emptyMap()),
    val auditSummary: String = message,
    val localRequiresApproval: Boolean = false,
)

/**
 * 第一阶段只读动作执行器接口（与 Android 系统服务解耦，便于 JVM 单元测试）。
 */
interface ReadOnlyActionExecutor {
    fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome

    suspend fun executeReadOnlySuspend(action: String, params: JsonObject): ActionExecutionOutcome =
        executeReadOnly(action, params)
}

internal data class AppsListEntry(
    val packageName: String,
    val label: String,
    val versionName: String,
    val isSystem: Boolean,
    val blacklisted: Boolean = SecurityBlacklist.isPackageBlacklisted(packageName),
)

/**
 * 纯 JVM 可测试的 apps.list 参数校验、单包精确查询快速路径与全量枚举取消检查处理器。
 * - 传入 package_name 时：直接走单包查询，跳过全量启动器枚举与 loadLabel 慢路径；
 * - 未传 package_name 时：全量枚举循环内高频检查协程取消，避免超时后继续阻塞。
 */
internal object AppsListActionHandler {
    const val MAX_APPS_RETURNED = 400
    private const val MAX_PACKAGE_NAME_LENGTH = 256

    fun execute(
        params: JsonObject,
        lookupSinglePackage: (packageName: String) -> AppsListEntry?,
        enumerateLauncherApps: (includeSystem: Boolean, checkCancelled: () -> Unit) -> List<AppsListEntry>,
        checkCancelled: () -> Unit = {},
    ): ActionExecutionOutcome {
        val includeSystem = (params["include_system"] as? JsonPrimitive)?.booleanOrNull ?: false
        val hasPackageNameKey = params.containsKey("package_name") && params["package_name"] !is JsonNull
        val hasPackageAliasKey = params.containsKey("package") && params["package"] !is JsonNull

        fun parsePackageParam(key: String): String? {
            val prim = params[key] as? JsonPrimitive
            val raw = if (prim != null && prim.isString) prim.content.trim() else null
            if (raw.isNullOrEmpty() || raw.length > MAX_PACKAGE_NAME_LENGTH || raw.any { it.isWhitespace() }) {
                return null
            }
            return raw
        }

        val parsedPackageName = if (hasPackageNameKey) {
            parsePackageParam("package_name") ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "apps.list 参数 package_name 必须为合法非空包名字符串",
                auditSummary = "apps.list 参数非法：package_name",
            )
        } else {
            null
        }
        val parsedPackageAlias = if (hasPackageAliasKey) {
            parsePackageParam("package") ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "apps.list 参数 package 必须为合法非空包名字符串",
                auditSummary = "apps.list 参数非法：package",
            )
        } else {
            null
        }
        if (parsedPackageName != null && parsedPackageAlias != null && parsedPackageName != parsedPackageAlias) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "apps.list 参数 package_name 与 package 不一致",
                auditSummary = "apps.list 参数冲突：package_name != package",
            )
        }
        val packageName = parsedPackageName ?: parsedPackageAlias

        if (packageName != null) {
            checkCancelled()
            val matched = lookupSinglePackage(packageName)
            val normalizedItems = if (matched != null) {
                listOf(
                    matched.copy(
                        label = matched.label.ifBlank { matched.packageName }.take(64),
                        versionName = matched.versionName.take(32),
                        blacklisted = SecurityBlacklist.isPackageBlacklisted(matched.packageName),
                    ),
                )
            } else {
                emptyList()
            }
            val appsArray = buildAppsJsonArray(normalizedItems)
            val data = buildJsonObject {
                put("count", normalizedItems.size)
                put("total_matched", normalizedItems.size)
                put("truncated", false)
                put("include_system", includeSystem)
                put("package_name", packageName)
                put("exact_match", true)
                put("installed", matched != null)
                put("apps", appsArray)
            }
            return ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = data,
                auditSummary = "apps.list 成功：单包精确查询 pkg=$packageName, installed=${matched != null}",
            )
        }

        checkCancelled()
        val enumerated = enumerateLauncherApps(includeSystem, checkCancelled)
        checkCancelled()

        val seenPackages = LinkedHashSet<String>()
        val items = ArrayList<AppsListEntry>(enumerated.size)
        for (entry in enumerated) {
            checkCancelled()
            val pkg = entry.packageName.trim()
            if (pkg.isEmpty() || !seenPackages.add(pkg)) continue
            if (entry.isSystem && !includeSystem) continue
            items.add(
                AppsListEntry(
                    packageName = pkg,
                    label = entry.label.ifBlank { pkg }.take(64),
                    versionName = entry.versionName.take(32),
                    isSystem = entry.isSystem,
                    blacklisted = SecurityBlacklist.isPackageBlacklisted(pkg),
                ),
            )
        }

        val sorted = items.sortedBy { it.packageName }
        val truncated = sorted.size > MAX_APPS_RETURNED
        val limited = if (truncated) sorted.take(MAX_APPS_RETURNED) else sorted
        val appsArray = buildAppsJsonArray(limited)

        val data = buildJsonObject {
            put("count", limited.size)
            put("total_matched", sorted.size)
            put("truncated", truncated)
            put("include_system", includeSystem)
            put("apps", appsArray)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "apps.list 成功：返回 ${limited.size} 个应用（含系统=$includeSystem）",
        )
    }

    private fun buildAppsJsonArray(items: List<AppsListEntry>): JsonArray = buildJsonArray {
        items.forEach { app ->
            add(
                buildJsonObject {
                    put("package_name", app.packageName)
                    put("label", app.label)
                    put("version_name", app.versionName)
                    put("is_system", app.isSystem)
                    put("blacklisted", app.blacklisted)
                },
            )
        }
    }
}

internal object StandbyBucketFormatter {
    const val BUCKET_EXEMPTED = 5
    const val BUCKET_ACTIVE = 10
    const val BUCKET_WORKING_SET = 20
    const val BUCKET_FREQUENT = 30
    const val BUCKET_RARE = 40
    const val BUCKET_RESTRICTED = 45
    const val BUCKET_NEVER = 50

    fun formatBucketName(bucket: Int?): String? = when (bucket) {
        null -> null
        BUCKET_EXEMPTED -> "EXEMPTED"
        BUCKET_ACTIVE -> "ACTIVE"
        BUCKET_WORKING_SET -> "WORKING_SET"
        BUCKET_FREQUENT -> "FREQUENT"
        BUCKET_RARE -> "RARE"
        BUCKET_RESTRICTED -> "RESTRICTED"
        BUCKET_NEVER -> "NEVER"
        else -> "UNKNOWN($bucket)"
    }
}

internal data class DeviceStatusSnapshot(
    val batteryPercent: Int,
    val charging: Boolean,
    val chargePlug: String,
    val networkType: String,
    val internetValidated: Boolean,
    val vpnActive: Boolean,
    val screenInteractive: Boolean,
    val mainDisplayInteractive: Boolean?,
    val mainDisplayState: Int?,
    val mainDisplayStateName: String,
    val displays: List<JsonObject>,
    val batteryOptimizationIgnored: Boolean,
    val accessibilityActive: Boolean,
    val accessibilityProfileSnapshot: AccessibilityProfileRuntimeSnapshot?,
    val notificationListenerJson: JsonObject,
    val notificationListenerWireValue: String,
    val shizukuStatus: ShizukuStatus,
    val shizukuUserServiceBound: Boolean,
    val shizukuExpectedVersion: Int,
    val shizukuHandshakeStatus: String?,
    val shizukuServiceVersion: Int?,
    val shizukuCapabilities: List<String>,
    val shizukuError: String?,
    val dhizukuStatusWireValue: String,
    val dhizukuUserServiceBound: Boolean,
    val dhizukuUninstallBlocked: Boolean?,
    val paused: Boolean,
    val connectionStateName: String,
    val sdkInt: Int,
    val deviceModel: String,
    val appVersionName: String,
    val appVersionCode: Long,
    val currentTaskAction: String? = null,
    val queueDepth: Int = 0,
    val virtualDisplays: List<Int> = emptyList(),
    val desiredProfile: String? = null,
    val profileObserverAlive: Boolean = false,
    val lastDisconnectAtMs: Long? = null,
    val lastDisconnectReason: String? = null,
    val reconnectCount: Int = 0,
    val oldestTaskAgeMs: Long? = null,
    val appStandbyBucket: Int? = null,
    val appStandbyBucketName: String? = StandbyBucketFormatter.formatBucketName(appStandbyBucket),
)

/**
 * 纯 JVM 可测试的 device.status 载荷构建器：统一输出版本信息、无障碍档位与生效配置。
 */
internal object DeviceStatusPayloadBuilder {
    fun buildOutcome(snapshot: DeviceStatusSnapshot): ActionExecutionOutcome {
        val profileSnap = snapshot.accessibilityProfileSnapshot
        val data = buildJsonObject {
            put("app_version_name", snapshot.appVersionName)
            put("app_version_code", snapshot.appVersionCode)
            put("battery_percent", snapshot.batteryPercent)
            put("charging", snapshot.charging)
            put("charge_plug", snapshot.chargePlug)
            put("network_type", snapshot.networkType)
            put("internet_validated", snapshot.internetValidated)
            put("vpn_active", snapshot.vpnActive)
            put("screen_interactive", snapshot.screenInteractive)
            put("main_display_interactive", snapshot.mainDisplayInteractive)
            put("main_display_state", snapshot.mainDisplayState)
            put("main_display_state_name", snapshot.mainDisplayStateName)
            put("displays", JsonArray(snapshot.displays))
            put("battery_optimization_ignored", snapshot.batteryOptimizationIgnored)
            put("accessibility_active", snapshot.accessibilityActive)
            put("accessibility_profile", profileSnap?.profile?.name)
            put("accessibility_event_types", profileSnap?.effectiveEventTypes)
            put("accessibility_flags", profileSnap?.effectiveFlags)
            put("accessibility_notification_timeout_ms", profileSnap?.effectiveNotificationTimeoutMs)
            put("accessibility_profile_verified", profileSnap?.verified)
            put("accessibility_cache_enabled", profileSnap?.cacheEnabled)
            put("desired_profile", snapshot.desiredProfile)
            put("profile_observer_alive", snapshot.profileObserverAlive)
            put("current_task_action", snapshot.currentTaskAction)
            put("queue_depth", snapshot.queueDepth)
            put("oldest_task_age_ms", snapshot.oldestTaskAgeMs)
            put("last_disconnect_at_ms", snapshot.lastDisconnectAtMs)
            put("last_disconnect_reason", snapshot.lastDisconnectReason)
            put("reconnect_count", snapshot.reconnectCount)
            put("app_standby_bucket", snapshot.appStandbyBucket)
            put("app_standby_bucket_name", snapshot.appStandbyBucketName)
            put(
                "virtual_displays",
                JsonArray(snapshot.virtualDisplays.sorted().map { JsonPrimitive(it) }),
            )
            put("notificationListener", snapshot.notificationListenerJson)
            put("shizuku_status", snapshot.shizukuStatus.wireValue)
            put("shizuku_user_service_bound", snapshot.shizukuUserServiceBound)
            put("shizuku_expected_version", snapshot.shizukuExpectedVersion)
            snapshot.shizukuHandshakeStatus?.let { put("shizuku_handshake_status", it) }
            snapshot.shizukuServiceVersion?.let { put("shizuku_service_version", it) }
            if (snapshot.shizukuCapabilities.isNotEmpty()) {
                put(
                    "shizuku_capabilities",
                    JsonArray(snapshot.shizukuCapabilities.sorted().map { JsonPrimitive(it) }),
                )
            }
            snapshot.shizukuError?.let { put("shizuku_error", it) }
            put("dhizuku_status", snapshot.dhizukuStatusWireValue)
            put("dhizuku_user_service_bound", snapshot.dhizukuUserServiceBound)
            snapshot.dhizukuUninstallBlocked?.let { put("dhizuku_uninstall_blocked", it) }
            put("paused", snapshot.paused)
            put("connection_state", snapshot.connectionStateName)
            put("sdk_int", snapshot.sdkInt)
            put("device_model", snapshot.deviceModel)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "device.status 成功：ver=${snapshot.appVersionName}(${snapshot.appVersionCode}), " +
                "profile=${profileSnap?.profile?.name ?: "none"}, desired=${snapshot.desiredProfile ?: "none"}, " +
                "observer=${snapshot.profileObserverAlive}, task=${snapshot.currentTaskAction ?: "idle"}, " +
                "queue=${snapshot.queueDepth}, oldest_age_ms=${snapshot.oldestTaskAgeMs ?: 0}, " +
                "reconnects=${snapshot.reconnectCount}, bucket=${snapshot.appStandbyBucketName ?: "unknown"}, " +
                "vds=${snapshot.virtualDisplays.size}, " +
                "电量=${snapshot.batteryPercent}%, " +
                "网络=${snapshot.networkType}, VPN=${snapshot.vpnActive}, " +
                "Shizuku=${snapshot.shizukuStatus.wireValue}, Dhizuku=${snapshot.dhizukuStatusWireValue}, " +
                "Notif=${snapshot.notificationListenerWireValue}",
        )
    }
}

/**
 * 纯 JVM 可测试的 appops.query 协议参数校验、Shizuku 调用与审计摘要组装处理器。
 */
internal object AppOpsActionHandler {
    const val DEFAULT_HOURS = 24
    const val MIN_HOURS = 1
    const val MAX_HOURS = 720
    private const val MAX_PACKAGE_NAME_LENGTH = 256

    private val json = Json {
        ignoreUnknownKeys = true
    }

    fun execute(
        params: JsonObject,
        appOpsOps: ShizukuAppOpsOperations,
    ): ActionExecutionOutcome {
        val hours = if (params.containsKey("hours") && params["hours"] !is JsonNull) {
            val prim = params["hours"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in MIN_HOURS..MAX_HOURS) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "appops.query 参数 hours 必须为 $MIN_HOURS..$MAX_HOURS 之间的整数",
                    auditSummary = "appops.query 参数非法：hours",
                )
            }
            parsed
        } else {
            DEFAULT_HOURS
        }

        val packageName = if (params.containsKey("package_name") && params["package_name"] !is JsonNull) {
            val prim = params["package_name"] as? JsonPrimitive
            val raw = if (prim != null && prim.isString) prim.content.trim() else null
            if (raw.isNullOrEmpty() || raw.length > MAX_PACKAGE_NAME_LENGTH || raw.any { it.isWhitespace() }) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "appops.query 参数 package_name 必须为合法非空包名字符串",
                    auditSummary = "appops.query 参数非法：package_name",
                )
            }
            raw
        } else {
            null
        }

        return when (val result = appOpsOps.queryAppOps(packageName = packageName, hours = hours)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                auditSummary = "appops.query 失败：${result.code} (${result.status.wireValue})",
            )
            is ShizukuOperationResult.Success -> {
                val parsedObj = runCatching {
                    json.parseToJsonElement(result.value) as? JsonObject
                }.getOrNull() ?: return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "appops.query 返回的 JSON 解析失败",
                    auditSummary = "appops.query 失败：JSON 解析异常",
                )

                val appCount = (parsedObj["app_count"] as? JsonPrimitive)?.intOrNull ?: 0
                val totalBg = (parsedObj["total_background_count"] as? JsonPrimitive)?.intOrNull ?: 0
                val source = (parsedObj["source"] as? JsonPrimitive)?.contentOrNull ?: "unknown"
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = parsedObj,
                    auditSummary = "appops.query 成功：hours=$hours, pkg=${packageName ?: "all"}, apps=$appCount, bg_total=$totalBg, source=$source",
                )
            }
        }
    }
}

/**
 * 纯 JVM 可测试的 battery.stats 协议参数校验、Shizuku 调用与审计摘要组装处理器。
 */
internal object BatteryStatsActionHandler {
    private const val MAX_PACKAGE_NAME_LENGTH = 256

    private val json = Json {
        ignoreUnknownKeys = true
    }

    fun execute(
        params: JsonObject,
        batteryStatsOps: ShizukuBatteryStatsOperations,
    ): ActionExecutionOutcome {
        val topN = if (params.containsKey("top_n") && params["top_n"] !is JsonNull) {
            val prim = params["top_n"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in BatteryStatsDumpParser.MIN_TOP_N..BatteryStatsDumpParser.MAX_TOP_N) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "battery.stats 参数 top_n 必须为 ${BatteryStatsDumpParser.MIN_TOP_N}..${BatteryStatsDumpParser.MAX_TOP_N} 之间的整数",
                    auditSummary = "battery.stats 参数非法：top_n",
                )
            }
            parsed
        } else {
            BatteryStatsDumpParser.DEFAULT_TOP_N
        }

        val packageName = if (params.containsKey("package_name") && params["package_name"] !is JsonNull) {
            val prim = params["package_name"] as? JsonPrimitive
            val raw = if (prim != null && prim.isString) prim.content.trim() else null
            if (raw.isNullOrEmpty() || raw.length > MAX_PACKAGE_NAME_LENGTH || raw.any { it.isWhitespace() }) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "battery.stats 参数 package_name 必须为合法非空包名字符串",
                    auditSummary = "battery.stats 参数非法：package_name",
                )
            }
            raw
        } else {
            null
        }

        return when (val result = batteryStatsOps.queryBatteryStats(packageName = packageName, topN = topN)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                auditSummary = "battery.stats 失败：${result.code} (${result.status.wireValue})",
            )
            is ShizukuOperationResult.Success -> {
                val parsedObj = runCatching {
                    json.parseToJsonElement(result.value) as? JsonObject
                }.getOrNull() ?: return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "battery.stats 返回的 JSON 解析失败",
                    auditSummary = "battery.stats 失败：JSON 解析异常",
                )
                val appCount = (parsedObj["app_count"] as? JsonPrimitive)?.intOrNull ?: 0
                val source = (parsedObj["source"] as? JsonPrimitive)?.contentOrNull ?: "unknown"
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = parsedObj,
                    auditSummary = "battery.stats 成功：top_n=$topN, pkg=${packageName ?: "all"}, apps=$appCount, source=$source",
                )
            }
        }
    }
}

/**
 * 纯 JVM 可测试的 privacy.audit_report 协议参数校验、报告生成与审计摘要组装处理器。
 * 复用现有 Shizuku appops.query 全量拉取通路与 PrivacyAuditReportGenerator，输出 schema_version=1 报告 JSON。
 */
internal object PrivacyAuditReportActionHandler {
    private const val MAX_PACKAGE_NAME_LENGTH = 256

    fun execute(
        params: JsonObject,
        appOpsOps: ShizukuAppOpsOperations,
        knownForegroundPackages: Set<String> = emptySet(),
        appLabelResolver: ((String) -> String?)? = null,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): ActionExecutionOutcome {
        val hours = if (params.containsKey("hours") && params["hours"] !is JsonNull) {
            val prim = params["hours"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in AppOpsPrivacyAuditRepository.MIN_HOURS..AppOpsPrivacyAuditRepository.MAX_HOURS) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "privacy.audit_report 参数 hours 必须为 ${AppOpsPrivacyAuditRepository.MIN_HOURS}..${AppOpsPrivacyAuditRepository.MAX_HOURS} 之间的整数",
                    auditSummary = "privacy.audit_report 参数非法：hours",
                )
            }
            parsed
        } else {
            PrivacyAuditReportGenerator.DEFAULT_HOURS
        }

        val packageName = if (params.containsKey("package_name") && params["package_name"] !is JsonNull) {
            val prim = params["package_name"] as? JsonPrimitive
            val raw = if (prim != null && prim.isString) prim.content.trim() else null
            if (raw.isNullOrEmpty() || raw.length > MAX_PACKAGE_NAME_LENGTH || raw.any { it.isWhitespace() }) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "privacy.audit_report 参数 package_name 必须为合法非空包名字符串",
                    auditSummary = "privacy.audit_report 参数非法：package_name",
                )
            }
            raw
        } else {
            null
        }

        val maxTimelineEvents = if (params.containsKey("max_timeline_events") && params["max_timeline_events"] !is JsonNull) {
            val prim = params["max_timeline_events"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in 1..PrivacyAuditOptions.MAX_TIMELINE_EVENTS_LIMIT) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "privacy.audit_report 参数 max_timeline_events 必须为 1..${PrivacyAuditOptions.MAX_TIMELINE_EVENTS_LIMIT} 之间的整数",
                    auditSummary = "privacy.audit_report 参数非法：max_timeline_events",
                )
            }
            parsed
        } else {
            PrivacyAuditOptions.DEFAULT_MAX_TIMELINE_EVENTS
        }

        val repo = AppOpsPrivacyAuditRepository(
            appOpsOps = appOpsOps,
            nowMsProvider = nowMsProvider,
        )
        val options = PrivacyAuditOptions(
            packageFilter = packageName,
            maxTimelineEvents = maxTimelineEvents,
            knownForegroundPackages = knownForegroundPackages,
            appLabelResolver = appLabelResolver,
        )
        return when (val result = repo.loadAuditReport(hours = hours, options = options)) {
            is PrivacyAuditLoadResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                auditSummary = "privacy.audit_report 失败：${result.code}${result.shizukuStatus?.let { " (${it.wireValue})" }.orEmpty()}",
            )
            is PrivacyAuditLoadResult.Success -> {
                val report = result.report
                val ov = report.overview
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = report.toJsonObject(),
                    auditSummary = "privacy.audit_report 成功：schema=v${report.schemaVersion}, hours=$hours, pkg=${packageName ?: "all"}, apps=${ov.totalApps}, high=${ov.highRiskApps}, medium=${ov.mediumRiskApps}, bg=${ov.totalBackgroundAccessCount}, source=${report.source}",
                )
            }
        }
    }
}

/**
 * Android 端只读动作实现：
 * - ui.tree：调用无障碍服务只读界面树提取（内置黑名单/敏感页熔断与脱敏）
 * - apps.list：通过 PackageManager 枚举启动器可见应用及本地黑名单标记
 * - device.status：读取电量、充电状态、网络类型、VPN 标志、亮屏与无障碍/Shizuku 状态
 * - app.foreground：查询当前前台窗口（命中禁区返回熔断标记且隐藏敏感类名）
 * - appops.query：经 Shizuku UserService (shell 身份) 直读敏感权限 AppOps 使用记录
 */
class AndroidReadOnlyActionExecutor(
    context: Context,
    private val appOpsOps: ShizukuAppOpsOperations = ShizukuManager,
    private val batteryStatsOps: ShizukuBatteryStatsOperations = ShizukuManager,
    private val snapshotRegistry: UiSnapshotRegistry = ExecutorRuntimeState.uiSnapshotRegistry,
    private val ocrEngine: OnDeviceOcrEngine? = null,
    private val mainScreenFrameProvider: (() -> OcrImageFrame?)? = null,
    private val mainScreenCaptureBackend: MainScreenCaptureBackend = AndroidMainScreenCaptureBackend(),
    private val systemControlOps: ShizukuSystemControlOperations = ShizukuManager,
    private val notificationBackend: ActiveNotificationBackend? = null,
    private val settingsBackend: SystemSettingsBackend? = null,
    private val storageBackend: DeviceStorageBackend? = null,
    private val appsUsageBackend: AppsUsageBackend? = null,
    private val wifiBackend: DeviceWifiBackend? = null,
    private val locationBackend: DeviceLocationBackend? = null,
) : ReadOnlyActionExecutor {

    private val appContext = context.applicationContext
    private val effectiveNotificationBackend: ActiveNotificationBackend by lazy {
        notificationBackend ?: AndroidActiveNotificationBackend(appContext)
    }
    private val effectiveSettingsBackend: SystemSettingsBackend by lazy {
        settingsBackend ?: AndroidSystemSettingsBackend(appContext, systemControlOps)
    }
    private val effectiveStorageBackend: DeviceStorageBackend by lazy {
        storageBackend ?: AndroidDeviceStorageBackend()
    }
    private val effectiveAppsUsageBackend: AppsUsageBackend by lazy {
        appsUsageBackend ?: AndroidAppsUsageBackend(appContext, systemControlOps)
    }
    private val effectiveWifiBackend: DeviceWifiBackend by lazy {
        wifiBackend ?: AndroidDeviceWifiBackend(appContext, systemControlOps)
    }
    private val effectiveLocationBackend: DeviceLocationBackend by lazy {
        locationBackend ?: AndroidDeviceLocationBackend(appContext)
    }
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
        return when (action) {
            "ui.tree" -> handleUiTree(params)
            "ui.capture" -> MainScreenCaptureHandler.execute(
                params = params,
                backend = mainScreenCaptureBackend,
            )
            "apps.list" -> handleAppsList(params) {
                if (Thread.currentThread().isInterrupted) {
                    throw CancellationException("apps.list interrupted")
                }
            }
            "device.status" -> handleDeviceStatus()
            "app.foreground" -> handleAppForeground()
            "appops.query" -> AppOpsActionHandler.execute(params, appOpsOps)
            "battery.stats" -> BatteryStatsActionHandler.execute(params, batteryStatsOps)
            "privacy.audit_report" -> handlePrivacyAuditReport(params)
            "notifications.list" -> NotificationActionHandler.handleList(params, effectiveNotificationBackend)
            "settings.get" -> SettingsGetHandler.execute(params, effectiveSettingsBackend)
            "device.storage" -> DeviceStorageHandler.execute(effectiveStorageBackend)
            "apps.usage" -> AppsUsageHandler.execute(params, effectiveAppsUsageBackend)
            "device.processes" -> DeviceProcessesHandler.execute(params, systemControlOps)
            "device.wifi" -> DeviceWifiHandler.execute(params, effectiveWifiBackend)
            "device.location" -> DeviceLocationHandler.execute(params, effectiveLocationBackend)
            "shell.readonly" -> ReadonlyShellHandler.execute(params, systemControlOps)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_NOT_IMPLEMENTED_PHASE1,
                message = "未实现的动作: $action",
            )
        }
    }

    override suspend fun executeReadOnlySuspend(action: String, params: JsonObject): ActionExecutionOutcome {
        return if (action == "apps.list") {
            val ctx = currentCoroutineContext()
            handleAppsList(params) { ctx.ensureActive() }
        } else {
            executeReadOnly(action, params)
        }
    }

    private fun handleUiTree(params: JsonObject): ActionExecutionOutcome {
        val service = ExecutorRuntimeState.currentAccessibilityService()
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法提取界面树",
                auditSummary = "ui.tree 失败：无障碍服务未绑定",
            )

        val requestedMax = (params["max_nodes"] as? JsonPrimitive)?.intOrNull
            ?: UiTreeExtractor.DEFAULT_MAX_NODES
        val safeMax = requestedMax.coerceIn(1, UiTreeExtractor.DEFAULT_MAX_NODES)

        val diffParams = UiTreeResponseBuilder.parseDiffParams(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "ui.tree 参数非法：${err.message}",
                auditSummary = "ui.tree 参数非法：${err.message}",
            )
        }

        val forceOcr = OcrCoordinator.parseForceOcrParam(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "ui.tree 参数非法：${err.message}",
                auditSummary = "ui.tree 参数非法：${err.message}",
            )
        }

        val acceptGzip = UiTreeResponseBuilder.parseAcceptEncoding(params).getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "ui.tree 参数非法：${err.message}",
                auditSummary = "ui.tree 参数非法：${err.message}",
            )
        }

        val reusedExpectTree = if (safeMax == UiTreeExtractor.DEFAULT_MAX_NODES) {
            ExpectTreeReuseContext.getFreshTree(
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                expectedPackageName = ExecutorRuntimeState.foregroundPackage,
                expectedActivityClassName = ExecutorRuntimeState.foregroundClassName,
            )
        } else {
            null
        }
        val captureResult = if (reusedExpectTree != null) {
            UiTreeCaptureResult.Success(reusedExpectTree)
        } else {
            service.captureActiveWindowTree(maxNodes = safeMax)
        }
        return when (captureResult) {
            is UiTreeCaptureResult.Blocked -> ActionExecutionOutcome(
                ok = false,
                code = captureResult.errorCode,
                message = captureResult.message,
                auditSummary = "ui.tree 拦截：${captureResult.errorCode}",
            )
            is UiTreeCaptureResult.Success -> {
                val queryResult = snapshotRegistry.recordAndBuildTreeResult(
                    displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                    rawPayload = captureResult.payload,
                    sinceFingerprint = diffParams.sinceFingerprint,
                    diffRequested = diffParams.diffRequested,
                )
                val payload = queryResult.payload
                val ocrAugment = OcrCoordinator.runTreeFallbackIfNeeded(
                    nodes = payload.nodes,
                    forceOcr = forceOcr,
                    ocrEngine = ocrEngine,
                    frameProvider = {
                        mainScreenFrameProvider?.invoke() ?: service.captureLocalScreenshotForOcr()
                    },
                )
                val dataObj = UiTreeResponseBuilder.buildNegotiatedResponseData(
                    result = queryResult,
                    ocrAugment = ocrAugment,
                    acceptGzip = acceptGzip,
                )
                val totalRedacted = payload.redactedCount + ocrAugment.redactedCount
                val encodingSuffix = if (acceptGzip) {
                    val rawB = (dataObj["raw_bytes"] as? JsonPrimitive)?.intOrNull ?: 0
                    val gzB = (dataObj["compressed_bytes"] as? JsonPrimitive)?.intOrNull ?: 0
                    ", encoding=gzip(raw=$rawB,gz=$gzB)"
                } else {
                    ""
                }
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    redactedCount = totalRedacted,
                    data = dataObj,
                    auditSummary = "ui.tree 成功：pkg=${payload.packageName ?: "unknown"}, nodes=${payload.nodeCount}, refs=${payload.refCount}, mode=${queryResult.diffMode}, redacted=$totalRedacted${ocrAugment.auditSuffix()}$encodingSuffix",
                )
            }
        }
    }

    private fun handleAppsList(
        params: JsonObject,
        checkCancelled: () -> Unit = {},
    ): ActionExecutionOutcome {
        val pm = appContext.packageManager
        return AppsListActionHandler.execute(
            params = params,
            lookupSinglePackage = { pkg ->
                val pkgInfo = try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getPackageInfo(pkg, 0)
                    }
                } catch (_: PackageManager.NameNotFoundException) {
                    null
                }
                pkgInfo?.let { info ->
                    val appInfo = info.applicationInfo
                    val isSystem = appInfo != null &&
                        ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0)
                    // 单包精确查询跳过 loadLabel 慢路径（避免 APK 资源解析与 Binder IPC）
                    val fastLabel = appInfo?.nonLocalizedLabel?.toString()?.trim()?.takeIf { it.isNotEmpty() } ?: pkg
                    AppsListEntry(
                        packageName = pkg,
                        label = fastLabel.take(64),
                        versionName = info.versionName.orEmpty().take(32),
                        isSystem = isSystem,
                    )
                }
            },
            enumerateLauncherApps = { includeSystem, onCheckCancelled ->
                val enumDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(APPS_LIST_ENUM_BUDGET_MS)
                val loadLabelDeadlineNs = enumDeadlineNs - TimeUnit.MILLISECONDS.toNanos(APPS_LIST_LABEL_RESERVE_MS)
                val launcherIntent = Intent(Intent.ACTION_MAIN).apply {
                    addCategory(Intent.CATEGORY_LAUNCHER)
                }
                onCheckCancelled()
                val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.queryIntentActivities(launcherIntent, 0)
                }
                onCheckCancelled()

                val seenPackages = LinkedHashSet<String>()
                val items = ArrayList<AppsListEntry>(resolved.size)
                for (ri in resolved) {
                    onCheckCancelled()
                    if (Thread.currentThread().isInterrupted || System.nanoTime() >= enumDeadlineNs) {
                        break
                    }
                    val pkg = ri.activityInfo?.packageName ?: continue
                    if (!seenPackages.add(pkg)) continue
                    val appInfo = ri.activityInfo?.applicationInfo
                    val isSystem = appInfo != null &&
                        ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0)
                    if (isSystem && !includeSystem) continue

                    onCheckCancelled()
                    val fastNonLocalized = appInfo?.nonLocalizedLabel?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                    val label = if (fastNonLocalized != null) {
                        fastNonLocalized
                    } else if (System.nanoTime() < loadLabelDeadlineNs) {
                        runCatching { ri.loadLabel(pm)?.toString() }.getOrNull().orEmpty().ifBlank { pkg }
                    } else {
                        pkg
                    }
                    onCheckCancelled()
                    val versionName = if (System.nanoTime() < enumDeadlineNs) {
                        runCatching {
                            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                            } else {
                                @Suppress("DEPRECATION")
                                pm.getPackageInfo(pkg, 0)
                            }
                            pkgInfo.versionName.orEmpty()
                        }.getOrDefault("")
                    } else {
                        ""
                    }

                    items.add(
                        AppsListEntry(
                            packageName = pkg,
                            label = label.take(64),
                            versionName = versionName.take(32),
                            isSystem = isSystem,
                        ),
                    )
                }
                items
            },
            checkCancelled = checkCancelled,
        )
    }

    private fun handleDeviceStatus(): ActionExecutionOutcome {
        val batteryIntent = appContext.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        val batteryPercent = if (level >= 0 && scale > 0) {
            (level * 100) / scale
        } else {
            val bm = appContext.getSystemService(Context.BATTERY_SERVICE) as BatteryManager
            bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        }
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val plugCode = batteryIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val chargePlug = when (plugCode) {
            BatteryManager.BATTERY_PLUGGED_AC -> "ac"
            BatteryManager.BATTERY_PLUGGED_USB -> "usb"
            BatteryManager.BATTERY_PLUGGED_WIRELESS -> "wireless"
            else -> "none"
        }

        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNetwork = cm.activeNetwork
        val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val networkType = when {
            caps == null -> "none"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val vpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val internetValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true

        val pm = appContext.getSystemService(Context.POWER_SERVICE) as PowerManager
        val interactive = pm.isInteractive
        val ignoringBatteryOpt = pm.isIgnoringBatteryOptimizations(appContext.packageName)
        val a11yActive = ExecutorRuntimeState.accessibilityConnected.value
        val accessibilityService = ExecutorRuntimeState.currentAccessibilityService()
        val profileObserverAlive = accessibilityService?.isProfileObserverAlive() == true
        val desiredProfileEnum = if (accessibilityService != null && profileObserverAlive) {
            accessibilityService.currentDesiredProfile()
        } else {
            AccessibilityServiceProfilePolicy.resolveCurrentDesiredProfile()
        }
        val desiredProfile = desiredProfileEnum.name
        val currentTaskAction = ExecutorRuntimeState.currentTaskAction.value
        val queueDepth = ExecutorRuntimeState.taskQueueDepth.value
        val oldestTaskAgeMs = ExecutorRuntimeState.computeOldestTaskAgeMs()
        val lastDisconnectAtMs = ExecutorRuntimeState.lastDisconnectAtMs.value
        val lastDisconnectReason = ExecutorRuntimeState.lastDisconnectReason.value
        val reconnectCount = ExecutorRuntimeState.reconnectCount.value
        val virtualDisplays = ExecutorRuntimeState.activeVirtualDisplayIds.value.sorted()
        val notifListenerSnapshot = NotificationListenerStatusHelper.buildStatusSnapshot(appContext)

        // 并行有界采集外部 Binder 探针（共享 800ms 截止预算），防止任意系统服务抖动/卡顿将 device.status 拖慢至 >2s
        data class SystemDisplayAndStandbyProbe(
            val mainDisplayState: Int?,
            val mainDisplayInteractive: Boolean?,
            val displays: List<JsonObject>,
            val appStandbyBucket: Int?,
        )
        val probes = StatusProbeParallelRunner.runFourBounded(
            executor = statusProbeExecutor,
            timeoutMs = STATUS_PROBE_TIMEOUT_MS,
            fallback1 = SystemDisplayAndStandbyProbe(
                mainDisplayState = null,
                mainDisplayInteractive = interactive,
                displays = emptyList(),
                appStandbyBucket = null,
            ),
            probe1 = {
                val dm = runCatching {
                    appContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
                }.getOrNull()
                val mainState = runCatching {
                    dm?.getDisplay(HiddenApiSupport.DEFAULT_DISPLAY_ID)?.state
                }.getOrNull()
                val mainInteractive = runCatching {
                    HiddenApiSupport.isDisplayInteractive(appContext, HiddenApiSupport.DEFAULT_DISPLAY_ID)
                }.getOrNull() ?: mainState?.let { it == HiddenApiSupport.DISPLAY_STATE_ON }
                val displaySnapshots = runCatching {
                    dm?.displays?.map { display ->
                        val dId = display.displayId
                        val dState = display.state
                        val dInteractive = runCatching {
                            HiddenApiSupport.isDisplayInteractive(appContext, dId)
                        }.getOrNull() ?: (dState == HiddenApiSupport.DISPLAY_STATE_ON)
                        buildJsonObject {
                            put("display_id", dId)
                            put("name", display.name ?: "")
                            put("state", dState)
                            put("state_name", HiddenApiSupport.displayStateName(dState))
                            put("is_default", dId == HiddenApiSupport.DEFAULT_DISPLAY_ID)
                            put("interactive", dInteractive)
                        }
                    }.orEmpty()
                }.getOrDefault(emptyList())
                val standbyBucket = runCatching {
                    val usm = appContext.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
                    usm?.appStandbyBucket
                }.getOrNull()
                SystemDisplayAndStandbyProbe(
                    mainDisplayState = mainState,
                    mainDisplayInteractive = mainInteractive,
                    displays = displaySnapshots,
                    appStandbyBucket = standbyBucket,
                )
            },
            fallback2 = ExecutorRuntimeState.accessibilityProfileSnapshot.value,
            probe2 = {
                if (accessibilityService != null) {
                    accessibilityService.readCurrentProfileSnapshot(desiredProfileEnum)
                } else {
                    ExecutorRuntimeState.accessibilityProfileSnapshot.value
                }
            },
            fallback3 = ShizukuManager.state.value.status,
            probe3 = { ShizukuManager.refreshStatus(appContext) },
            fallback4 = DhizukuManager.state.value.status,
            probe4 = { DhizukuManager.refreshStatus(appContext) },
        )
        val mainDisplayState = probes.first.mainDisplayState
        val mainDisplayInteractive = probes.first.mainDisplayInteractive
        val displaySnapshots = probes.first.displays
        val appStandbyBucket = probes.first.appStandbyBucket
        val profileSnapshot = probes.second
        val shizukuStatus = probes.third
        val shizukuSnapshot = ShizukuManager.state.value
        val dhizukuStatus = probes.fourth
        val dhizukuSnapshot = DhizukuManager.state.value

        val selfPkgInfo = runCatching {
            val pkgMgr = appContext.packageManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pkgMgr.getPackageInfo(appContext.packageName, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pkgMgr.getPackageInfo(appContext.packageName, 0)
            }
        }.getOrNull()
        val appVersionName = selfPkgInfo?.versionName.orEmpty()
        val appVersionCode = selfPkgInfo?.longVersionCode ?: 0L

        val shizukuError = if (!shizukuSnapshot.lastErrorMessage.isNullOrBlank() &&
            (shizukuStatus != ShizukuStatus.READY || shizukuSnapshot.handshake?.isMatched == false)
        ) {
            shizukuSnapshot.lastErrorMessage
        } else {
            null
        }

        return DeviceStatusPayloadBuilder.buildOutcome(
            DeviceStatusSnapshot(
                batteryPercent = batteryPercent,
                charging = isCharging,
                chargePlug = chargePlug,
                networkType = networkType,
                internetValidated = internetValidated,
                vpnActive = vpnActive,
                screenInteractive = interactive,
                mainDisplayInteractive = mainDisplayInteractive,
                mainDisplayState = mainDisplayState,
                mainDisplayStateName = HiddenApiSupport.displayStateName(mainDisplayState),
                displays = displaySnapshots,
                batteryOptimizationIgnored = ignoringBatteryOpt,
                accessibilityActive = a11yActive,
                accessibilityProfileSnapshot = profileSnapshot,
                notificationListenerJson = notifListenerSnapshot.toJsonObject(),
                notificationListenerWireValue = notifListenerSnapshot.status.wireValue,
                shizukuStatus = shizukuStatus,
                shizukuUserServiceBound = shizukuSnapshot.isUserServiceBound,
                shizukuExpectedVersion = io.github.wonceylan.wishghost.shizuku.ShizukuServiceContract.USER_SERVICE_VERSION,
                shizukuHandshakeStatus = shizukuSnapshot.handshake?.status?.wireValue,
                shizukuServiceVersion = shizukuSnapshot.handshake?.serviceVersion,
                shizukuCapabilities = shizukuSnapshot.handshake?.capabilities?.toList().orEmpty(),
                shizukuError = shizukuError,
                dhizukuStatusWireValue = dhizukuStatus.wireValue,
                dhizukuUserServiceBound = dhizukuSnapshot.isUserServiceBound,
                dhizukuUninstallBlocked = dhizukuSnapshot.selfUninstallBlocked,
                paused = ExecutorRuntimeState.isPaused.value,
                connectionStateName = ExecutorRuntimeState.connectionState.value.name,
                sdkInt = Build.VERSION.SDK_INT,
                deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
                appVersionName = appVersionName,
                appVersionCode = appVersionCode,
                currentTaskAction = currentTaskAction,
                queueDepth = queueDepth,
                virtualDisplays = virtualDisplays,
                desiredProfile = desiredProfile,
                profileObserverAlive = profileObserverAlive,
                lastDisconnectAtMs = lastDisconnectAtMs,
                lastDisconnectReason = lastDisconnectReason,
                reconnectCount = reconnectCount,
                oldestTaskAgeMs = oldestTaskAgeMs,
                appStandbyBucket = appStandbyBucket,
                appStandbyBucketName = StandbyBucketFormatter.formatBucketName(appStandbyBucket),
            ),
        )
    }

    private fun <T> runStatusProbeBounded(
        timeoutMs: Long = STATUS_PROBE_TIMEOUT_MS,
        fallback: T,
        probe: () -> T,
    ): T {
        val future = statusProbeExecutor.submit<T> { probe() }
        return try {
            future.get(timeoutMs.coerceAtLeast(200L), TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            future.cancel(true)
            fallback
        } catch (_: InterruptedException) {
            future.cancel(true)
            Thread.currentThread().interrupt()
            fallback
        } catch (_: Throwable) {
            fallback
        }
    }

    private fun handlePrivacyAuditReport(params: JsonObject): ActionExecutionOutcome {
        val pm = appContext.packageManager
        val labelCache = HashMap<String, String>()
        val labelResolver: (String) -> String? = { pkg ->
            labelCache.getOrPut(pkg) {
                runCatching {
                    val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getApplicationInfo(pkg, 0)
                    }
                    pm.getApplicationLabel(info)?.toString()?.trim().orEmpty()
                }.getOrDefault("")
            }.ifBlank { null }
        }
        val knownFg = setOfNotNull(
            ExecutorRuntimeState.foregroundPackage?.trim()?.takeIf { it.isNotEmpty() },
        )
        return PrivacyAuditReportActionHandler.execute(
            params = params,
            appOpsOps = appOpsOps,
            knownForegroundPackages = knownFg,
            appLabelResolver = labelResolver,
        )
    }

    private fun handleAppForeground(): ActionExecutionOutcome {
        val service = ExecutorRuntimeState.currentAccessibilityService()
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法读取前台窗口",
                auditSummary = "app.foreground 失败：无障碍服务未绑定",
            )

        val info = service.inspectForegroundWindow()
        if (info.blocked) {
            val data = buildJsonObject {
                put("blocked", true)
                put("fused", info.guardCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                if (info.guardCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED && !info.packageName.isNullOrBlank()) {
                    put("package_name", info.packageName)
                }
            }
            return ActionExecutionOutcome(
                ok = false,
                code = info.guardCode,
                message = info.message,
                data = data,
                auditSummary = "app.foreground 拦截：${info.guardCode}",
            )
        }

        val data = buildJsonObject {
            put("package_name", info.packageName.orEmpty())
            put("activity_class", info.activityClassName.orEmpty())
            put("blocked", false)
            put("fused", false)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "app.foreground 成功：pkg=${info.packageName ?: "unknown"}",
        )
    }

    companion object {
        private const val MAX_APPS_RETURNED = AppsListActionHandler.MAX_APPS_RETURNED
        private const val APPS_LIST_ENUM_BUDGET_MS = 15_000L
        private const val APPS_LIST_LABEL_RESERVE_MS = 5_000L
        private const val STATUS_PROBE_TIMEOUT_MS = 800L
        private val probeThreadSeq = AtomicInteger(0)
        private val statusProbeExecutor = Executors.newCachedThreadPool { runnable ->
            Thread(runnable, "MuseStatusProbe-${probeThreadSeq.incrementAndGet()}").apply { isDaemon = true }
        }
    }
}

internal data class FourProbeResult<A, B, C, D>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D,
)

/**
 * 纯 JVM 可测的并行有界探针调度器：
 * 多个独立系统 Binder 探针共享同一截止时间（默认 800ms），避免串行累加耗时。
 */
internal object StatusProbeParallelRunner {
    fun <A, B, C, D> runFourBounded(
        executor: java.util.concurrent.ExecutorService,
        timeoutMs: Long,
        fallback1: A,
        probe1: () -> A,
        fallback2: B,
        probe2: () -> B,
        fallback3: C,
        probe3: () -> C,
        fallback4: D,
        probe4: () -> D,
    ): FourProbeResult<A, B, C, D> {
        val safeTimeoutMs = timeoutMs.coerceAtLeast(100L)
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(safeTimeoutMs)
        val f1 = executor.submit<A> { probe1() }
        val f2 = executor.submit<B> { probe2() }
        val f3 = executor.submit<C> { probe3() }
        val f4 = executor.submit<D> { probe4() }

        fun <T> awaitWithSharedDeadline(future: java.util.concurrent.Future<T>, fallback: T): T {
            val remainingNs = (deadlineNs - System.nanoTime()).coerceAtLeast(1L)
            return try {
                future.get(remainingNs, TimeUnit.NANOSECONDS)
            } catch (_: TimeoutException) {
                future.cancel(true)
                fallback
            } catch (_: InterruptedException) {
                future.cancel(true)
                Thread.currentThread().interrupt()
                fallback
            } catch (_: Throwable) {
                fallback
            }
        }

        return FourProbeResult(
            first = awaitWithSharedDeadline(f1, fallback1),
            second = awaitWithSharedDeadline(f2, fallback2),
            third = awaitWithSharedDeadline(f3, fallback3),
            fourth = awaitWithSharedDeadline(f4, fallback4),
        )
    }
}
