package io.github.wonceylan.wishghost.executor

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
) : ReadOnlyActionExecutor {

    private val appContext = context.applicationContext
    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
        return when (action) {
            "ui.tree" -> handleUiTree(params)
            "apps.list" -> handleAppsList(params)
            "device.status" -> handleDeviceStatus()
            "app.foreground" -> handleAppForeground()
            "appops.query" -> AppOpsActionHandler.execute(params, appOpsOps)
            "battery.stats" -> BatteryStatsActionHandler.execute(params, batteryStatsOps)
            "privacy.audit_report" -> handlePrivacyAuditReport(params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_NOT_IMPLEMENTED_PHASE1,
                message = "未实现的动作: $action",
            )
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

    private fun handleAppsList(params: JsonObject): ActionExecutionOutcome {
        val includeSystem = (params["include_system"] as? JsonPrimitive)?.booleanOrNull ?: false
        val pm = appContext.packageManager
        val launcherIntent = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }

        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(launcherIntent, 0)
        }

        val seenPackages = LinkedHashSet<String>()
        data class AppItem(
            val packageName: String,
            val label: String,
            val versionName: String,
            val isSystem: Boolean,
            val blacklisted: Boolean,
        )

        val items = mutableListOf<AppItem>()
        for (ri in resolved) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (!seenPackages.add(pkg)) continue
            val appInfo = ri.activityInfo?.applicationInfo
            val isSystem = appInfo != null &&
                ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0)
            if (isSystem && !includeSystem) continue

            val label = runCatching { ri.loadLabel(pm)?.toString() }.getOrNull().orEmpty().ifBlank { pkg }
            val versionName = runCatching {
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                pkgInfo.versionName.orEmpty()
            }.getOrDefault("")

            items.add(
                AppItem(
                    packageName = pkg,
                    label = label.take(64),
                    versionName = versionName.take(32),
                    isSystem = isSystem,
                    blacklisted = SecurityBlacklist.isPackageBlacklisted(pkg),
                ),
            )
        }

        val sorted = items.sortedBy { it.packageName }
        val truncated = sorted.size > MAX_APPS_RETURNED
        val limited = if (truncated) sorted.take(MAX_APPS_RETURNED) else sorted

        val appsArray: JsonArray = buildJsonArray {
            limited.forEach { app ->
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
        val dm = runCatching {
            appContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
        }.getOrNull()
        val mainDisplayState = runCatching {
            dm?.getDisplay(HiddenApiSupport.DEFAULT_DISPLAY_ID)?.state
        }.getOrNull()
        val mainDisplayInteractive = runCatching {
            HiddenApiSupport.isDisplayInteractive(appContext, HiddenApiSupport.DEFAULT_DISPLAY_ID)
        }.getOrNull() ?: mainDisplayState?.let { it == HiddenApiSupport.DISPLAY_STATE_ON }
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
        val ignoringBatteryOpt = pm.isIgnoringBatteryOptimizations(appContext.packageName)
        val a11yActive = ExecutorRuntimeState.accessibilityConnected.value
        val notifListenerSnapshot = NotificationListenerStatusHelper.buildStatusSnapshot(appContext)
        val shizukuStatus = ShizukuManager.refreshStatus(appContext)
        val shizukuSnapshot = ShizukuManager.state.value
        val dhizukuStatus = DhizukuManager.refreshStatus(appContext)
        val dhizukuSnapshot = DhizukuManager.state.value

        val data = buildJsonObject {
            put("battery_percent", batteryPercent)
            put("charging", isCharging)
            put("charge_plug", chargePlug)
            put("network_type", networkType)
            put("internet_validated", internetValidated)
            put("vpn_active", vpnActive)
            put("screen_interactive", interactive)
            put("main_display_interactive", mainDisplayInteractive)
            put("main_display_state", mainDisplayState)
            put("main_display_state_name", HiddenApiSupport.displayStateName(mainDisplayState))
            put("displays", JsonArray(displaySnapshots))
            put("battery_optimization_ignored", ignoringBatteryOpt)
            put("accessibility_active", a11yActive)
            put("notificationListener", notifListenerSnapshot.toJsonObject())
            put("shizuku_status", shizukuStatus.wireValue)
            put("shizuku_user_service_bound", shizukuSnapshot.isUserServiceBound)
            put("shizuku_expected_version", io.github.wonceylan.wishghost.shizuku.ShizukuServiceContract.USER_SERVICE_VERSION)
            shizukuSnapshot.handshake?.let { hs ->
                put("shizuku_handshake_status", hs.status.wireValue)
                hs.serviceVersion?.let { put("shizuku_service_version", it) }
                if (hs.capabilities.isNotEmpty()) {
                    put("shizuku_capabilities", JsonArray(hs.capabilities.sorted().map { kotlinx.serialization.json.JsonPrimitive(it) }))
                }
            }
            if (!shizukuSnapshot.lastErrorMessage.isNullOrBlank() &&
                (shizukuStatus != ShizukuStatus.READY || shizukuSnapshot.handshake?.isMatched == false)
            ) {
                put("shizuku_error", shizukuSnapshot.lastErrorMessage)
            }
            put("dhizuku_status", dhizukuStatus.wireValue)
            put("dhizuku_user_service_bound", dhizukuSnapshot.isUserServiceBound)
            dhizukuSnapshot.selfUninstallBlocked?.let { put("dhizuku_uninstall_blocked", it) }
            put("paused", ExecutorRuntimeState.isPaused.value)
            put("connection_state", ExecutorRuntimeState.connectionState.value.name)
            put("sdk_int", Build.VERSION.SDK_INT)
            put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "device.status 成功：电量=${batteryPercent}%, 网络=$networkType, VPN=$vpnActive, Shizuku=${shizukuStatus.wireValue}, Dhizuku=${dhizukuStatus.wireValue}, Notif=${notifListenerSnapshot.status.wireValue}",
        )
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
        private const val MAX_APPS_RETURNED = 400
    }
}
