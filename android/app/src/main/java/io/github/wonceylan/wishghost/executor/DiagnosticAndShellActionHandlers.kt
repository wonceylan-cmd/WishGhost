package io.github.wonceylan.wishghost.executor

import android.Manifest
import android.annotation.SuppressLint
import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import android.os.Process
import android.os.StatFs
import androidx.core.content.ContextCompat
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.ReadonlyShellTemplateCatalog
import io.github.wonceylan.wishghost.shizuku.RuntimePermissionCatalog
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuSystemControlOperations
import io.github.wonceylan.wishghost.shizuku.WifiDumpParser
import io.github.wonceylan.wishghost.shizuku.WifiRedactor
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.io.File
import java.util.Locale

// ---------------------------------------------------------------------------
// 1. device.storage (partition capacity via StatFs, zero special permissions)
// ---------------------------------------------------------------------------

data class StoragePartitionSnapshot(
    val mount: String,
    val path: String,
    val totalBytes: Long,
    val availableBytes: Long,
    val blockSizeBytes: Long,
)

fun interface DeviceStorageBackend {
    fun listPartitions(): List<StoragePartitionSnapshot>
}

object DeviceStorageHandler {
    const val ACTION = "device.storage"

    fun execute(backend: DeviceStorageBackend): ActionExecutionOutcome {
        val partitions = runCatching { backend.listPartitions() }.getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "读取分区容量失败：${err.javaClass.simpleName}",
                auditSummary = "$ACTION 失败：${err.javaClass.simpleName}",
            )
        }
        val primary = partitions.firstOrNull { it.mount == "data" } ?: partitions.firstOrNull()
        val data = buildJsonObject {
            put("partition_count", partitions.size)
            if (primary != null) {
                val used = (primary.totalBytes - primary.availableBytes).coerceAtLeast(0L)
                val pct = if (primary.totalBytes > 0L) (used * 100.0 / primary.totalBytes) else 0.0
                put("primary_total_bytes", primary.totalBytes)
                put("primary_available_bytes", primary.availableBytes)
                put("primary_used_bytes", used)
                put("primary_used_percent", Math.round(pct * 10.0) / 10.0)
            }
            put(
                "partitions",
                buildJsonArray {
                    for (p in partitions) {
                        val used = (p.totalBytes - p.availableBytes).coerceAtLeast(0L)
                        val pct = if (p.totalBytes > 0L) (used * 100.0 / p.totalBytes) else 0.0
                        add(
                            buildJsonObject {
                                put("mount", p.mount)
                                put("path", p.path)
                                put("total_bytes", p.totalBytes)
                                put("available_bytes", p.availableBytes)
                                put("used_bytes", used)
                                put("used_percent", Math.round(pct * 10.0) / 10.0)
                                put("block_size_bytes", p.blockSizeBytes)
                            },
                        )
                    }
                },
            )
        }
        val freeMb = (primary?.availableBytes ?: 0L) / (1024L * 1024L)
        val totalMb = (primary?.totalBytes ?: 0L) / (1024L * 1024L)
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "$ACTION 成功：partitions=${partitions.size}, primary_free=${freeMb}MiB/${totalMb}MiB",
        )
    }
}

class AndroidDeviceStorageBackend : DeviceStorageBackend {
    override fun listPartitions(): List<StoragePartitionSnapshot> {
        val candidates = listOf(
            "data" to Environment.getDataDirectory(),
            "external" to runCatching { Environment.getExternalStorageDirectory() }.getOrNull(),
            "system" to Environment.getRootDirectory(),
        )
        val seenRealPaths = HashSet<String>()
        val out = mutableListOf<StoragePartitionSnapshot>()
        for ((mount, file) in candidates) {
            if (file == null || !file.exists()) continue
            val canonical = runCatching { file.canonicalPath }.getOrDefault(file.absolutePath)
            if (!seenRealPaths.add(canonical)) continue
            runCatching {
                val stat = StatFs(canonical)
                out += StoragePartitionSnapshot(
                    mount = mount,
                    path = canonical,
                    totalBytes = stat.totalBytes,
                    availableBytes = stat.availableBytes,
                    blockSizeBytes = stat.blockSizeLong,
                )
            }
        }
        return out
    }
}

// ---------------------------------------------------------------------------
// 2. apps.usage (foreground duration + network traffic where available)
// ---------------------------------------------------------------------------

data class AppUsageEntrySnapshot(
    val packageName: String,
    val foregroundMs: Long,
    val lastTimeUsedMs: Long = 0L,
    val wifiRxBytes: Long? = null,
    val wifiTxBytes: Long? = null,
    val mobileRxBytes: Long? = null,
    val mobileTxBytes: Long? = null,
)

sealed class AppsUsageBackendResult {
    data class Success(
        val source: String,
        val usageStatsAvailable: Boolean,
        val networkStatsAvailable: Boolean,
        val entries: List<AppUsageEntrySnapshot>,
    ) : AppsUsageBackendResult()

    data class Failure(
        val code: String,
        val message: String,
        val usageStatsGranted: Boolean = false,
        val shizukuStatus: String? = null,
    ) : AppsUsageBackendResult()
}

interface AppsUsageBackend {
    fun queryUsage(hours: Int, topN: Int, packageFilter: String?): AppsUsageBackendResult
}

object AppsUsageHandler {
    const val ACTION = "apps.usage"
    const val DEFAULT_HOURS = 24
    const val MIN_HOURS = 1
    const val MAX_HOURS = 720
    const val DEFAULT_TOP_N = 20
    const val MAX_TOP_N = 100

    fun execute(
        params: JsonObject,
        backend: AppsUsageBackend,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): ActionExecutionOutcome {
        val hours = if (params.containsKey("hours") && params["hours"] !is JsonNull) {
            val prim = params["hours"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in MIN_HOURS..MAX_HOURS) {
                return invalidParams("hours 必须为 $MIN_HOURS..$MAX_HOURS 之间的整数")
            }
            parsed
        } else {
            DEFAULT_HOURS
        }

        val topN = if (params.containsKey("top_n") && params["top_n"] !is JsonNull) {
            val prim = params["top_n"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in 1..MAX_TOP_N) {
                return invalidParams("top_n 必须为 1..$MAX_TOP_N 之间的整数")
            }
            parsed
        } else {
            DEFAULT_TOP_N
        }

        val packageFilter = if (params.containsKey("package_name") && params["package_name"] !is JsonNull) {
            val raw = (params["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            RuntimePermissionCatalog.normalizePackageName(raw)
                ?: return invalidParams("package_name 必须为合法包名字符串")
        } else {
            null
        }

        return when (val res = backend.queryUsage(hours = hours, topN = topN, packageFilter = packageFilter)) {
            is AppsUsageBackendResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                data = buildJsonObject {
                    put("usage_stats_granted", res.usageStatsGranted)
                    res.shizukuStatus?.let { put("shizuku_status", it) }
                },
                auditSummary = "$ACTION 失败：${res.code}",
            )
            is AppsUsageBackendResult.Success -> {
                val nowMs = nowMsProvider()
                val filtered = res.entries
                    .filter { packageFilter == null || it.packageName.equals(packageFilter, ignoreCase = true) }
                    .sortedWith(
                        compareByDescending<AppUsageEntrySnapshot> { it.foregroundMs }
                            .thenByDescending { (it.wifiRxBytes ?: 0L) + (it.wifiTxBytes ?: 0L) + (it.mobileRxBytes ?: 0L) + (it.mobileTxBytes ?: 0L) }
                            .thenBy { it.packageName },
                    )
                val limited = filtered.take(topN)
                val data = buildJsonObject {
                    put("hours", hours)
                    put("window_start_ms", nowMs - hours.toLong() * 3_600_000L)
                    put("query_time_ms", nowMs)
                    put("source", res.source)
                    put("usage_stats_available", res.usageStatsAvailable)
                    put("network_stats_available", res.networkStatsAvailable)
                    put("app_count", limited.size)
                    put("total_matched", filtered.size)
                    put("truncated", filtered.size > topN)
                    put(
                        "apps",
                        buildJsonArray {
                            for (e in limited) {
                                val totalNet = if (e.wifiRxBytes != null || e.wifiTxBytes != null || e.mobileRxBytes != null || e.mobileTxBytes != null) {
                                    (e.wifiRxBytes ?: 0L) + (e.wifiTxBytes ?: 0L) + (e.mobileRxBytes ?: 0L) + (e.mobileTxBytes ?: 0L)
                                } else {
                                    null
                                }
                                add(
                                    buildJsonObject {
                                        put("package_name", e.packageName)
                                        put("foreground_ms", e.foregroundMs)
                                        if (e.lastTimeUsedMs > 0L) put("last_time_used_ms", e.lastTimeUsedMs)
                                        e.wifiRxBytes?.let { put("wifi_rx_bytes", it) }
                                        e.wifiTxBytes?.let { put("wifi_tx_bytes", it) }
                                        e.mobileRxBytes?.let { put("mobile_rx_bytes", it) }
                                        e.mobileTxBytes?.let { put("mobile_tx_bytes", it) }
                                        totalNet?.let { put("total_network_bytes", it) }
                                    },
                                )
                            }
                        },
                    )
                }
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = data,
                    auditSummary = "$ACTION 成功：hours=$hours, apps=${limited.size}, usage=${res.usageStatsAvailable}, net=${res.networkStatsAvailable}, source=${res.source}",
                )
            }
        }
    }

    private fun invalidParams(message: String): ActionExecutionOutcome =
        ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "$ACTION 参数非法：$message",
            auditSummary = "$ACTION 参数非法：$message",
        )
}

class AndroidAppsUsageBackend(
    context: Context,
    private val shizukuOps: ShizukuSystemControlOperations = ShizukuManager,
) : AppsUsageBackend {
    private val appContext = context.applicationContext
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

    private fun hasUsageStatsPermission(): Boolean {
        val appOps = appContext.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), appContext.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), appContext.packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    override fun queryUsage(hours: Int, topN: Int, packageFilter: String?): AppsUsageBackendResult {
        val granted = hasUsageStatsPermission()
        if (granted) {
            val endMs = System.currentTimeMillis()
            val startMs = endMs - hours.toLong() * 3_600_000L
            val usm = appContext.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
            val fgByPkg = LinkedHashMap<String, Pair<Long, Long>>()
            var usageOk = false
            if (usm != null) {
                runCatching {
                    val stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_BEST, startMs, endMs).orEmpty()
                    usageOk = true
                    for (s in stats) {
                        val pkg = s.packageName?.takeIf { it.isNotBlank() } ?: continue
                        if (packageFilter != null && !pkg.equals(packageFilter, ignoreCase = true)) continue
                        val fg = s.totalTimeInForeground.coerceAtLeast(0L)
                        val last = s.lastTimeUsed.coerceAtLeast(0L)
                        val prev = fgByPkg[pkg]
                        fgByPkg[pkg] = if (prev == null) {
                            fg to last
                        } else {
                            (prev.first + fg) to maxOf(prev.second, last)
                        }
                    }
                }
            }

            // NetworkStatsManager（按 UID 汇总 WiFi / Mobile 流量，按可得范围上报）
            val netByPkg = LinkedHashMap<String, LongArray>() // [wifiRx, wifiTx, mobileRx, mobileTx]
            var netOk = false
            val nsm = appContext.getSystemService(Context.NETWORK_STATS_SERVICE) as? NetworkStatsManager
            if (nsm != null) {
                val pm = appContext.packageManager
                fun collectNetwork(networkType: Int, rxIdx: Int, txIdx: Int) {
                    runCatching {
                        @Suppress("DEPRECATION")
                        val stats = nsm.querySummary(networkType, null, startMs, endMs)
                        stats.use {
                            netOk = true
                            val bucket = NetworkStats.Bucket()
                            while (it.hasNextBucket()) {
                                it.getNextBucket(bucket)
                                val uid = bucket.uid
                                if (uid < Process.FIRST_APPLICATION_UID) continue
                                val pkgs = pm.getPackagesForUid(uid) ?: continue
                                val primaryPkg = pkgs.firstOrNull() ?: continue
                                if (packageFilter != null && !primaryPkg.equals(packageFilter, ignoreCase = true)) continue
                                val arr = netByPkg.getOrPut(primaryPkg) { LongArray(4) }
                                arr[rxIdx] += bucket.rxBytes.coerceAtLeast(0L)
                                arr[txIdx] += bucket.txBytes.coerceAtLeast(0L)
                            }
                        }
                    }
                }
                @Suppress("DEPRECATION")
                collectNetwork(ConnectivityManager.TYPE_WIFI, 0, 1)
                @Suppress("DEPRECATION")
                collectNetwork(ConnectivityManager.TYPE_MOBILE, 2, 3)
            }

            val allPkgs = LinkedHashSet<String>().apply {
                addAll(fgByPkg.keys)
                addAll(netByPkg.keys)
            }
            val entries = allPkgs.mapNotNull { pkg ->
                val fgPair = fgByPkg[pkg]
                val net = netByPkg[pkg]
                val fgMs = fgPair?.first ?: 0L
                val totalNet = net?.sum() ?: 0L
                if (fgMs <= 0L && totalNet <= 0L) return@mapNotNull null
                AppUsageEntrySnapshot(
                    packageName = pkg,
                    foregroundMs = fgMs,
                    lastTimeUsedMs = fgPair?.second ?: 0L,
                    wifiRxBytes = net?.get(0),
                    wifiTxBytes = net?.get(1),
                    mobileRxBytes = net?.get(2),
                    mobileTxBytes = net?.get(3),
                )
            }
            return AppsUsageBackendResult.Success(
                source = "android_usage_and_network_stats",
                usageStatsAvailable = usageOk,
                networkStatsAvailable = netOk,
                entries = entries,
            )
        }

        // 未授 PACKAGE_USAGE_STATS 时仅尝试 Shizuku 只读兜底（绝不偷开权限）
        val shizukuStatus = shizukuOps.currentStatus()
        if (shizukuStatus != ShizukuStatus.READY) {
            return AppsUsageBackendResult.Failure(
                code = ErrorCodes.ERR_PERMISSION_DENIED,
                message = "未授予「使用情况访问权限」(PACKAGE_USAGE_STATS) 且 Shizuku 不可用（${shizukuStatus.wireValue}），无法读取应用时长与流量统计（不会自动开启权限）",
                usageStatsGranted = false,
                shizukuStatus = shizukuStatus.wireValue,
            )
        }

        val reqJson = json.encodeToString(
            buildJsonObject {
                put("op", "apps_usage")
                put("top_n", topN)
                packageFilter?.let { put("package_name", it) }
            },
        )
        return when (val res = shizukuOps.executeDiagnosticQuery(reqJson)) {
            is ShizukuOperationResult.Failure -> AppsUsageBackendResult.Failure(
                code = res.code,
                message = res.message,
                usageStatsGranted = false,
                shizukuStatus = res.status.wireValue,
            )
            is ShizukuOperationResult.Success -> {
                val obj = runCatching { json.parseToJsonElement(res.value) as? JsonObject }.getOrNull()
                    ?: return AppsUsageBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "解析 Shizuku apps.usage 失败", false, shizukuStatus.wireValue)
                if ((obj["ok"] as? JsonPrimitive)?.booleanOrNull != true) {
                    val code = (obj["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: ErrorCodes.ERR_ACTION_FAILED
                    val msg = (obj["message"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "Shizuku apps.usage 失败"
                    return AppsUsageBackendResult.Failure(code, msg, false, shizukuStatus.wireValue)
                }
                val appsArr = obj["apps"] as? kotlinx.serialization.json.JsonArray
                val entries = appsArr?.mapNotNull { elem ->
                    val item = elem as? JsonObject ?: return@mapNotNull null
                    val pkg = (item["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return@mapNotNull null
                    val fg = (item["foreground_ms"] as? JsonPrimitive)?.content?.toLongOrNull() ?: 0L
                    AppUsageEntrySnapshot(packageName = pkg, foregroundMs = fg)
                }.orEmpty()
                AppsUsageBackendResult.Success(
                    source = "shizuku_dumpsys_usagestats",
                    usageStatsAvailable = true,
                    networkStatsAvailable = false,
                    entries = entries,
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. device.processes (running processes via Shizuku)
// ---------------------------------------------------------------------------

object DeviceProcessesHandler {
    const val ACTION = "device.processes"
    const val DEFAULT_LIMIT = 100
    const val MAX_LIMIT = 300
    val ALLOWED_SORT_BY: Set<String> = setOf("rss", "pid", "name")

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

    fun execute(
        params: JsonObject,
        shizukuOps: ShizukuSystemControlOperations,
    ): ActionExecutionOutcome {
        val packageFilter = if (params.containsKey("package_name") && params["package_name"] !is JsonNull) {
            val raw = (params["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            if (raw.isNullOrEmpty() || raw.length > 128 || raw.any { it.isWhitespace() || it.isISOControl() }) {
                return invalidParams("package_name 格式非法")
            }
            raw
        } else {
            null
        }

        val limit = if (params.containsKey("limit") && params["limit"] !is JsonNull) {
            val prim = params["limit"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in 1..MAX_LIMIT) {
                return invalidParams("limit 必须为 1..$MAX_LIMIT 之间的整数")
            }
            parsed
        } else {
            DEFAULT_LIMIT
        }

        val sortBy = if (params.containsKey("sort_by") && params["sort_by"] !is JsonNull) {
            val raw = (params["sort_by"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase(Locale.US)
            if (raw == null || raw !in ALLOWED_SORT_BY) {
                return invalidParams("sort_by 仅支持 rss / pid / name")
            }
            raw
        } else {
            "rss"
        }

        val status = shizukuOps.currentStatus()
        if (status != ShizukuStatus.READY) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 通道不可用（${status.wireValue}），无法读取运行进程列表",
                data = buildJsonObject { put("shizuku_status", status.wireValue) },
                auditSummary = "$ACTION 不可用：shizuku_status=${status.wireValue}",
            )
        }

        val reqJson = json.encodeToString(
            buildJsonObject {
                put("op", "processes")
                packageFilter?.let { put("package_name", it) }
                put("limit", limit)
                put("sort_by", sortBy)
            },
        )
        return when (val res = shizukuOps.executeDiagnosticQuery(reqJson)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                auditSummary = "$ACTION 失败：${res.code}",
            )
            is ShizukuOperationResult.Success -> {
                val obj = runCatching { json.parseToJsonElement(res.value) as? JsonObject }.getOrNull()
                    ?: return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "解析 device.processes 响应失败",
                        auditSummary = "$ACTION 响应解析失败",
                    )
                val ok = (obj["ok"] as? JsonPrimitive)?.booleanOrNull == true
                if (!ok) {
                    val code = (obj["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: ErrorCodes.ERR_ACTION_FAILED
                    val msg = (obj["message"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "读取进程列表失败"
                    return ActionExecutionOutcome(false, code, msg, data = obj, auditSummary = "$ACTION 失败：$code")
                }
                val count = (obj["count"] as? JsonPrimitive)?.intOrNull ?: 0
                val src = (obj["source"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "ps"
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = obj,
                    auditSummary = "$ACTION 成功：count=$count, sort=$sortBy, source=$src",
                )
            }
        }
    }

    private fun invalidParams(message: String): ActionExecutionOutcome =
        ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "$ACTION 参数非法：$message",
            auditSummary = "$ACTION 参数非法：$message",
        )
}

// ---------------------------------------------------------------------------
// 4. device.wifi (current connection + cached scan results with strict SSID/BSSID redaction)
// ---------------------------------------------------------------------------

data class RawWifiScanEntry(
    val ssid: String?,
    val bssid: String?,
    val frequencyMhz: Int,
    val rssiDbm: Int,
    val capabilities: String?,
)

data class RawWifiSnapshot(
    val source: String,
    val wifiEnabled: Boolean,
    val connected: Boolean,
    val currentSsid: String?,
    val currentBssid: String?,
    val rssiDbm: Int?,
    val frequencyMhz: Int?,
    val linkSpeedMbps: Int?,
    val scanResults: List<RawWifiScanEntry> = emptyList(),
    val alreadyMasked: Boolean = false,
    val preMaskedRedactedCount: Int = 0,
)

fun interface DeviceWifiBackend {
    fun queryWifi(includeScan: Boolean, limit: Int): RawWifiSnapshot
}

object DeviceWifiHandler {
    const val ACTION = "device.wifi"
    const val DEFAULT_LIMIT = 30
    const val MAX_LIMIT = 100

    fun execute(
        params: JsonObject,
        backend: DeviceWifiBackend,
    ): ActionExecutionOutcome {
        val includeScan = if (params.containsKey("include_scan") && params["include_scan"] !is JsonNull) {
            val prim = params["include_scan"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.booleanOrNull else null
            parsed ?: return invalidParams("include_scan 必须为布尔值")
        } else {
            true
        }

        val limit = if (params.containsKey("limit") && params["limit"] !is JsonNull) {
            val prim = params["limit"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in 1..MAX_LIMIT) {
                return invalidParams("limit 必须为 1..$MAX_LIMIT 之间的整数")
            }
            parsed
        } else {
            DEFAULT_LIMIT
        }

        val snap = runCatching { backend.queryWifi(includeScan, limit) }.getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "读取 WiFi 状态失败：${err.javaClass.simpleName}",
                auditSummary = "$ACTION 失败：${err.javaClass.simpleName}",
            )
        }

        var redactedCount = if (snap.alreadyMasked) snap.preMaskedRedactedCount else 0
        val currentSsidMasked = if (snap.alreadyMasked) {
            snap.currentSsid
        } else {
            WifiRedactor.maskSsid(snap.currentSsid).also { if (it.redacted) redactedCount++ }.masked
        }
        val currentBssidMasked = if (snap.alreadyMasked) {
            snap.currentBssid
        } else {
            WifiRedactor.maskBssid(snap.currentBssid).also { if (it.redacted) redactedCount++ }.masked
        }

        val scanArray = buildJsonArray {
            if (includeScan) {
                for (item in snap.scanResults.take(limit)) {
                    val mSsid = if (snap.alreadyMasked) {
                        item.ssid
                    } else {
                        WifiRedactor.maskSsid(item.ssid).also { if (it.redacted) redactedCount++ }.masked
                    }
                    val mBssid = if (snap.alreadyMasked) {
                        item.bssid
                    } else {
                        WifiRedactor.maskBssid(item.bssid).also { if (it.redacted) redactedCount++ }.masked
                    }
                    add(
                        buildJsonObject {
                            mSsid?.let { put("ssid_masked", it) }
                            mBssid?.let { put("bssid_masked", it) }
                            put("frequency_mhz", item.frequencyMhz)
                            WifiRedactor.frequencyToBand(item.frequencyMhz)?.let { put("band", it) }
                            put("rssi_dbm", item.rssiDbm)
                            put("security", WifiDumpParser.classifySecurity(item.capabilities))
                        },
                    )
                }
            }
        }

        val data = buildJsonObject {
            put("source", snap.source)
            put("wifi_enabled", snap.wifiEnabled)
            put("connected", snap.connected)
            put("ssid_redacted", true)
            put("bssid_redacted", true)
            put(
                "current",
                buildJsonObject {
                    put("connected", snap.connected)
                    currentSsidMasked?.let { put("ssid_masked", it) }
                    currentBssidMasked?.let { put("bssid_masked", it) }
                    snap.rssiDbm?.let { put("rssi_dbm", it) }
                    snap.frequencyMhz?.let { put("frequency_mhz", it) }
                    WifiRedactor.frequencyToBand(snap.frequencyMhz)?.let { put("band", it) }
                    snap.linkSpeedMbps?.let { put("link_speed_mbps", it) }
                },
            )
            put("scan_count", scanArray.size)
            put("scan_results", scanArray)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            redactedCount = redactedCount,
            data = data,
            auditSummary = "$ACTION 成功：enabled=${snap.wifiEnabled}, connected=${snap.connected}, scans=${scanArray.size}, redacted=$redactedCount, source=${snap.source}",
        )
    }

    private fun invalidParams(message: String): ActionExecutionOutcome =
        ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "$ACTION 参数非法：$message",
            auditSummary = "$ACTION 参数非法：$message",
        )
}

class AndroidDeviceWifiBackend(
    context: Context,
    private val shizukuOps: ShizukuSystemControlOperations = ShizukuManager,
) : DeviceWifiBackend {
    private val appContext = context.applicationContext
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

    @SuppressLint("MissingPermission")
    override fun queryWifi(includeScan: Boolean, limit: Int): RawWifiSnapshot {
        // 优先尝试 Shizuku 通道（已做脱敏，且在无定位权限时可获取扫描缓存与链路信息）
        if (shizukuOps.currentStatus() == ShizukuStatus.READY) {
            val reqJson = json.encodeToString(
                buildJsonObject {
                    put("op", "wifi")
                    put("include_scan", includeScan)
                    put("limit", limit)
                },
            )
            val shizukuRes = shizukuOps.executeDiagnosticQuery(reqJson)
            if (shizukuRes is ShizukuOperationResult.Success) {
                val obj = runCatching { json.parseToJsonElement(shizukuRes.value) as? JsonObject }.getOrNull()
                if (obj != null && (obj["ok"] as? JsonPrimitive)?.booleanOrNull == true) {
                    val cur = obj["current"] as? JsonObject
                    val scans = (obj["scan_results"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { el ->
                        val s = el as? JsonObject ?: return@mapNotNull null
                        RawWifiScanEntry(
                            ssid = (s["ssid_masked"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
                            bssid = (s["bssid_masked"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
                            frequencyMhz = (s["frequency_mhz"] as? JsonPrimitive)?.intOrNull ?: 0,
                            rssiDbm = (s["rssi_dbm"] as? JsonPrimitive)?.intOrNull ?: 0,
                            capabilities = (s["security"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
                        )
                    }.orEmpty()
                    return RawWifiSnapshot(
                        source = "shizuku_wifi",
                        wifiEnabled = (obj["wifi_enabled"] as? JsonPrimitive)?.booleanOrNull == true,
                        connected = (obj["connected"] as? JsonPrimitive)?.booleanOrNull == true,
                        currentSsid = (cur?.get("ssid_masked") as? JsonPrimitive)?.takeIf { it.isString }?.content,
                        currentBssid = (cur?.get("bssid_masked") as? JsonPrimitive)?.takeIf { it.isString }?.content,
                        rssiDbm = (cur?.get("rssi_dbm") as? JsonPrimitive)?.intOrNull,
                        frequencyMhz = (cur?.get("frequency_mhz") as? JsonPrimitive)?.intOrNull,
                        linkSpeedMbps = (cur?.get("link_speed_mbps") as? JsonPrimitive)?.intOrNull,
                        scanResults = scans,
                        alreadyMasked = true,
                        preMaskedRedactedCount = (obj["redacted_count"] as? JsonPrimitive)?.intOrNull ?: 0,
                    )
                }
            }
        }

        // 本地只读 Android API 兜底（绝不调用 startScan 或开启 WiFi）
        val wm = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val wifiEnabled = runCatching { wm?.isWifiEnabled == true }.getOrDefault(false)
        val caps = runCatching { cm?.getNetworkCapabilities(cm.activeNetwork) }.getOrNull()
        val connected = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val wifiInfo: WifiInfo? = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                caps?.transportInfo as? WifiInfo
            } else {
                null
            }
        }.getOrNull() ?: runCatching {
            @Suppress("DEPRECATION")
            wm?.connectionInfo
        }.getOrNull()

        val scanEntries = if (includeScan) {
            runCatching {
                @Suppress("DEPRECATION")
                wm?.scanResults.orEmpty().take(limit).map { sr ->
                    val rawSsid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        sr.wifiSsid?.toString()
                    } else {
                        @Suppress("DEPRECATION")
                        sr.SSID
                    }
                    RawWifiScanEntry(
                        ssid = rawSsid,
                        bssid = sr.BSSID,
                        frequencyMhz = sr.frequency,
                        rssiDbm = sr.level,
                        capabilities = sr.capabilities,
                    )
                }
            }.getOrDefault(emptyList())
        } else {
            emptyList()
        }

        return RawWifiSnapshot(
            source = "android_wifi_manager",
            wifiEnabled = wifiEnabled,
            connected = connected,
            currentSsid = if (connected) runCatching { wifiInfo?.ssid }.getOrNull() else null,
            currentBssid = if (connected) runCatching { wifiInfo?.bssid }.getOrNull() else null,
            rssiDbm = if (connected) runCatching { wifiInfo?.rssi }.getOrNull()?.takeIf { it != -127 } else null,
            frequencyMhz = if (connected) runCatching { wifiInfo?.frequency }.getOrNull()?.takeIf { it > 0 } else null,
            linkSpeedMbps = if (connected) runCatching { wifiInfo?.linkSpeed }.getOrNull()?.takeIf { it > 0 } else null,
            scanResults = scanEntries,
            alreadyMasked = false,
        )
    }
}

// ---------------------------------------------------------------------------
// 5. device.location (last known location ONLY; strict permission check, never stealth-enable)
// ---------------------------------------------------------------------------

data class LocationPermissionState(
    val fineGranted: Boolean,
    val coarseGranted: Boolean,
    val locationEnabled: Boolean,
) {
    val anyGranted: Boolean get() = fineGranted || coarseGranted
}

data class LastKnownLocationSnapshot(
    val provider: String,
    val latitude: Double,
    val longitude: Double,
    val accuracyMeters: Float,
    val timeMs: Long,
    val altitudeMeters: Double? = null,
)

interface DeviceLocationBackend {
    fun checkPermissionAndSwitch(): LocationPermissionState
    fun getLastKnownLocation(requestedProvider: String): LastKnownLocationSnapshot?
}

object DeviceLocationHandler {
    const val ACTION = "device.location"
    val ALLOWED_PROVIDERS: Set<String> = setOf("auto", "fused", "gps", "network", "passive")

    fun execute(
        params: JsonObject,
        backend: DeviceLocationBackend,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): ActionExecutionOutcome {
        val provider = if (params.containsKey("provider") && params["provider"] !is JsonNull) {
            val raw = (params["provider"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase(Locale.US)
            if (raw == null || raw !in ALLOWED_PROVIDERS) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "$ACTION 参数 provider 仅支持 auto / fused / gps / network / passive",
                    auditSummary = "$ACTION 参数非法：provider",
                )
            }
            raw
        } else {
            "auto"
        }

        val state = backend.checkPermissionAndSwitch()
        if (!state.anyGranted) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_PERMISSION_DENIED,
                message = "定位权限未授予，拒绝读取位置（WishGhost 绝不自动申请权限或偷开定位）",
                data = buildJsonObject {
                    put("permission_granted", false)
                    put("fine_granted", false)
                    put("coarse_granted", false)
                    put("location_enabled", state.locationEnabled)
                    put("available", false)
                },
                auditSummary = "$ACTION 拒绝：定位权限未授予 (${ErrorCodes.ERR_PERMISSION_DENIED})",
            )
        }

        if (!state.locationEnabled) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "系统定位开关当前已关闭，拒绝读取位置且不会自动开启定位",
                data = buildJsonObject {
                    put("permission_granted", true)
                    put("fine_granted", state.fineGranted)
                    put("coarse_granted", state.coarseGranted)
                    put("location_enabled", false)
                    put("available", false)
                },
                auditSummary = "$ACTION 拒绝：系统定位开关已关闭",
            )
        }

        val loc = runCatching { backend.getLastKnownLocation(provider) }.getOrElse { err ->
            return ActionExecutionOutcome(
                ok = false,
                code = if (err is SecurityException) ErrorCodes.ERR_PERMISSION_DENIED else ErrorCodes.ERR_ACTION_FAILED,
                message = "读取最后已知位置失败：${err.javaClass.simpleName}",
                auditSummary = "$ACTION 失败：${err.javaClass.simpleName}",
            )
        }

        val precision = if (state.fineGranted) "fine" else "coarse"
        if (loc == null) {
            return ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("permission_granted", true)
                    put("precision", precision)
                    put("location_enabled", true)
                    put("available", false)
                    put("reason", "no_last_known_location")
                },
                auditSummary = "$ACTION 成功：available=false, precision=$precision",
            )
        }

        val ageMs = (nowMsProvider() - loc.timeMs).coerceAtLeast(0L)
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("permission_granted", true)
                put("precision", precision)
                put("location_enabled", true)
                put("available", true)
                put("provider", loc.provider)
                put("latitude", loc.latitude)
                put("longitude", loc.longitude)
                put("accuracy_meters", loc.accuracyMeters)
                put("time_ms", loc.timeMs)
                put("age_ms", ageMs)
                loc.altitudeMeters?.let { put("altitude_meters", it) }
            },
            // 审计日志严禁记录具体经纬度坐标
            auditSummary = "$ACTION 成功：available=true, provider=${loc.provider}, precision=$precision, age_ms=$ageMs",
        )
    }
}

class AndroidDeviceLocationBackend(
    context: Context,
) : DeviceLocationBackend {
    private val appContext = context.applicationContext

    override fun checkPermissionAndSwitch(): LocationPermissionState {
        val fine = ContextCompat.checkSelfPermission(appContext, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val coarse = ContextCompat.checkSelfPermission(appContext, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val lm = appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
        val enabled = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) lm?.isLocationEnabled == true else true
        }.getOrDefault(false)
        return LocationPermissionState(fineGranted = fine, coarseGranted = coarse, locationEnabled = enabled)
    }

    @SuppressLint("MissingPermission")
    override fun getLastKnownLocation(requestedProvider: String): LastKnownLocationSnapshot? {
        val state = checkPermissionAndSwitch()
        if (!state.anyGranted || !state.locationEnabled) return null
        val lm = appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return null
        val candidates: List<String> = when (requestedProvider) {
            "auto" -> buildList {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) add(LocationManager.FUSED_PROVIDER)
                if (state.fineGranted) add(LocationManager.GPS_PROVIDER)
                add(LocationManager.NETWORK_PROVIDER)
                add(LocationManager.PASSIVE_PROVIDER)
            }
            "fused" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) listOf(LocationManager.FUSED_PROVIDER) else emptyList()
            "gps" -> if (state.fineGranted) listOf(LocationManager.GPS_PROVIDER) else emptyList()
            "network" -> listOf(LocationManager.NETWORK_PROVIDER)
            "passive" -> listOf(LocationManager.PASSIVE_PROVIDER)
            else -> emptyList()
        }

        var best: Location? = null
        for (p in candidates) {
            val loc = runCatching { lm.getLastKnownLocation(p) }.getOrNull() ?: continue
            if (best == null || loc.time > best.time) {
                best = loc
            }
        }
        return best?.let { loc ->
            LastKnownLocationSnapshot(
                provider = loc.provider ?: requestedProvider,
                latitude = loc.latitude,
                longitude = loc.longitude,
                accuracyMeters = loc.accuracy,
                timeMs = loc.time,
                altitudeMeters = if (loc.hasAltitude()) loc.altitude else null,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 6. shell.readonly (preset read-only command templates ONLY; zero arbitrary shell concat)
// ---------------------------------------------------------------------------

object ReadonlyShellHandler {
    const val ACTION = "shell.readonly"
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

    fun execute(
        params: JsonObject,
        shizukuOps: ShizukuSystemControlOperations,
    ): ActionExecutionOutcome {
        val validated = when (val v = ReadonlyShellTemplateCatalog.validateAndBuild(params)) {
            is ReadonlyShellTemplateCatalog.ValidationResult.Denied -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = v.code,
                    message = v.message,
                    auditSummary = "$ACTION 模板校验拦截：${v.code}",
                )
            }
            is ReadonlyShellTemplateCatalog.ValidationResult.Allowed -> v.command
        }

        val status = shizukuOps.currentStatus()
        if (status != ShizukuStatus.READY) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 通道不可用（${status.wireValue}），无法执行只读命令模板 ${validated.template}",
                data = buildJsonObject {
                    put("template", validated.template)
                    put("shizuku_status", status.wireValue)
                },
                auditSummary = "$ACTION 不可用：template=${validated.auditSummaryTag}, shizuku_status=${status.wireValue}",
            )
        }

        val reqJson = json.encodeToString(params)
        return when (val res = shizukuOps.executeReadonlyShellTemplate(reqJson)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                data = buildJsonObject { put("template", validated.template) },
                auditSummary = "$ACTION 失败：template=${validated.auditSummaryTag}, code=${res.code}",
            )
            is ShizukuOperationResult.Success -> {
                val obj = runCatching { json.parseToJsonElement(res.value) as? JsonObject }.getOrNull()
                    ?: return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "解析 shell.readonly 响应失败",
                        auditSummary = "$ACTION 解析失败：template=${validated.auditSummaryTag}",
                    )
                val ok = (obj["ok"] as? JsonPrimitive)?.booleanOrNull == true
                val code = (obj["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: ErrorCodes.ERR_ACTION_FAILED
                val message = (obj["message"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "failed"
                val exitCode = (obj["exit_code"] as? JsonPrimitive)?.intOrNull ?: -1
                val bytes = (obj["output_bytes"] as? JsonPrimitive)?.intOrNull ?: 0
                val truncated = (obj["truncated"] as? JsonPrimitive)?.booleanOrNull == true
                val timedOut = (obj["timed_out"] as? JsonPrimitive)?.booleanOrNull == true
                val redactedCount = (obj["redacted_count"] as? JsonPrimitive)?.intOrNull ?: 0
                // 审计严格只记模板名、退出码、字节数与脱敏计数，绝不记录命令输出内容
                ActionExecutionOutcome(
                    ok = ok,
                    code = if (ok) ErrorCodes.OK else code,
                    message = if (ok) "success" else message,
                    redactedCount = redactedCount,
                    data = obj,
                    auditSummary = "$ACTION ${if (ok) "成功" else "失败($code)"}：template=${validated.auditSummaryTag}, exit=$exitCode, bytes=$bytes, truncated=$truncated, timed_out=$timedOut, redacted=$redactedCount",
                )
            }
        }
    }
}
