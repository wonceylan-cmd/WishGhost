package io.github.wonceylan.wishghost.shizuku

import android.content.Context
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.Locale
import java.util.concurrent.TimeUnit
import kotlin.math.roundToLong

/**
 * Shizuku battery.stats 只读接口（仅返回结构化应用耗电统计，绝不回传原始全量 dump）。
 *
 * 设计原则（Design Principle — 供后续新动作参考）：
 * - 未来新增系统信息/诊断类只读动作时，**优先使用结构化 Android 系统 API**
 *   （如 Binder/SystemService API、UsageStatsManager、BatteryManager、--checkin / proto 输出），
 *   **尽量避免解析面向人类阅读的 `dumpsys` 文本日志**。
 * - 文本 dump 在不同 AOSP 版本（如 Android 12+ `BatteryUsageStats` 将 `Uid` 改为 `UID`、
 *   `Proc state:` 去除了 `for` 后缀）及各 OEM ROM（如 ColorOS / HyperOS / OneUI 的段落标题、
 *   单位后缀与分身用户 `u999a*`）间存在大量非契约差异，维护成本高且易静默失效。
 * - 本模块因受限于 Shizuku shell 权限路径仍需兼容 `dumpsys batterystats`，因此采用
 *   `--charged`（跳过冗长 Battery History）-> `--checkin`（结构化 CSV）-> 全量流式跳过历史的
 *   多路兜底策略，并对 AOSP 10–15 与 ColorOS 文本/Checkin 变体提供统一解析与回归单测覆盖。
 */
interface ShizukuBatteryStatsOperations {
    fun queryBatteryStats(
        packageName: String? = null,
        topN: Int = BatteryStatsDumpParser.DEFAULT_TOP_N,
    ): ShizukuOperationResult<String>
}

internal data class ParsedBatteryAppStat(
    val uid: Int,
    val uidLabel: String,
    val packageName: String,
    val packages: List<String>,
    val powerMah: Double?,
    val powerPercent: Double?,
    val foregroundMs: Long?,
    val backgroundMs: Long?,
    val unavailableFields: List<String>,
)

/**
 * 纯 JVM 可测试的 `dumpsys batterystats` 解析与结构化 JSON 组装器。
 *
 * 支持格式：
 * 1. AOSP 10–11 人类可读 dump（`Uid u0a201: 100.0`、`Top for:`、`Background for:`）
 * 2. AOSP 12–15 `BatteryUsageStats` 人类可读 dump（`UID u0a201: 45.2`、`All applications:`、
 *    `Proc state:` 下的 `Top:` / `Foreground:` / `Background:` / `Foreground service:`）
 * 3. ColorOS / Oplus 变体（自定义段落标题如 `Power use (mAh):` / `Oplus power use`、
 *    内联包名 `UID u0a201 (com.pkg): 45.2 mAh`、科学计数法 / `<0.01`、应用分身 `u999a*`）
 * 4. `dumpsys batterystats --checkin` 结构化 CSV 格式（`pws` / `pwi` / `st` / `fg` / `fgs` / `apk` / `pr`）
 *
 * 设计约束：
 * 1. 只输出各应用耗电 mAh / 百分比 / 前后台时长及顶层电量摘要，绝不返回原始全量 dump；
 * 2. 能拿到多少字段回多少，拿不到的字段返回 null 并在 unavailable_fields 中明确列出。
 */
internal object BatteryStatsDumpParser {

    const val DEFAULT_TOP_N = 20
    const val MIN_TOP_N = 1
    const val MAX_TOP_N = 100

    private val json = Json {
        encodeDefaults = true
        explicitNulls = true
    }

    // Checkin CSV 行特征：<version>,<uid>,<agg: l|c|u>,<section>,...
    private val CHECKIN_LINE_REGEX = Regex("""^\d+,\d+,[lcu],(?:pws|pwi|st|apk|fg|fgs|pr|bt|gn),""")

    // 顶层容量与总耗电（兼容 AOSP 与 ColorOS 单位后缀/别名）
    private val CAPACITY_REGEX = Regex(
        """(?:(?:Battery|Estimated)\s+)?Capacity:\s*([0-9]+(?:\.[0-9]+)?)\s*(?:mAh)?""",
        RegexOption.IGNORE_CASE,
    )
    private val COMPUTED_DRAIN_REGEX = Regex(
        """(?:Computed\s+drain|Total\s+drain|Total\s+power):\s*([0-9]+(?:\.[0-9]+)?)\s*(?:mAh)?""",
        RegexOption.IGNORE_CASE,
    )
    private val ACTUAL_DRAIN_RANGE_REGEX = Regex(
        """actual\s+drain:\s*([0-9]+(?:\.[0-9]+)?)(?:\s*-\s*([0-9]+(?:\.[0-9]+)?))?\s*(?:mAh)?""",
        RegexOption.IGNORE_CASE,
    )

    // 耗电估算段落标题（AOSP & ColorOS 变体）
    private val ESTIMATED_POWER_HEADER_REGEX = Regex(
        """^(?:Estimated\s+power\s+use|(?:Oplus\s+|ColorOS\s+|App\s+)?Power\s+use(?:\s+by\s+UID)?)(?:\s*\([^)]*\))?\s*:?$""",
        RegexOption.IGNORE_CASE,
    )

    // 耗电估算段落内逐 UID 耗电行：
    // 兼容 "Uid u0a201: 100.0 (...)", "UID u0a201: 45.2", "UID 1000: 32.1",
    // "UID u0a201 (com.tencent.mm): 45.2 mAh", "UID u0a201: <0.01", "UID u0a201: 4.2e-2"
    private val UID_POWER_REGEX = Regex(
        """^(?:uid\s+)?(u\d+[ais]\d+|\d+|root|system|shell)(?:\s*[(\[]([^)\]]+)[)\]])?\s*:\s*(<?\s*[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)\s*(?:mAh)?(?:\s|$|\(|\[)""",
        RegexOption.IGNORE_CASE,
    )

    // UID 详情段落标题：
    // 兼容 "u0a201:", "1000:", "u999a201:", "u0a201 (com.tencent.mm):", "UID u0a201:", "u0a201: (com.tencent.mm)"
    private val UID_SECTION_HEADER_REGEX = Regex(
        """^(?:uid\s+)?(u\d+[ais]\d+|\d+)(?:\s*[(\[]([^)\]]+)[)\]])?\s*:\s*(?:[(\[]([^)\]]+)[)\]])?$""",
        RegexOption.IGNORE_CASE,
    )

    private val PACKAGE_LINE_REGEX = Regex("""^(?:Package|Apk)\s+([A-Za-z0-9._-]+)\s*:""", RegexOption.IGNORE_CASE)
    private val PROCESS_LINE_REGEX = Regex("""^Process\s+([A-Za-z0-9._:-]+)\s*:""", RegexOption.IGNORE_CASE)
    private val PROC_STATE_HEADER_REGEX = Regex("""^(?:Proc|Process)\s+state\s*:$""", RegexOption.IGNORE_CASE)

    // Proc state 块内各状态行（Android 10–15 AOSP / ColorOS）
    private val PROC_STATE_FG_REGEX = Regex("""^(?:Top|Foreground)\s*:\s*(.+)$""", RegexOption.IGNORE_CASE)
    private val PROC_STATE_BG_REGEX = Regex(
        """^(?:Background|Foreground\s+service|Bound\s+foreground\s+service)\s*:\s*(.+)$""",
        RegexOption.IGNORE_CASE,
    )

    // UID 顶层汇总时长行
    private val SUMMARY_FG_EXPLICIT_REGEX = Regex(
        """^(?:Top|Foreground)(?:\s+for)?\s*:\s*(.+)$""",
        RegexOption.IGNORE_CASE,
    )
    private val SUMMARY_FG_ACTIVITIES_REGEX = Regex(
        """^Foreground\s+activities\s*:\s*(.+)$""",
        RegexOption.IGNORE_CASE,
    )
    private val SUMMARY_BG_EXPLICIT_REGEX = Regex(
        """^(?:Background\s+for|Background|Bg\s+for|Bg)\s*:\s*(.+)$""",
        RegexOption.IGNORE_CASE,
    )
    private val SUMMARY_BG_FG_SERVICE_REGEX = Regex(
        """^(?:Foreground\s+service\s+for|Foreground\s+service|Bound\s+foreground\s+service(?:\s+for)?)\s*:\s*(.+)$""",
        RegexOption.IGNORE_CASE,
    )
    private val SUMMARY_ACTIVE_OR_TOTAL_REGEX = Regex(
        """^(?:Active\s+for|Total\s+running)\s*:\s*(.+)$""",
        RegexOption.IGNORE_CASE,
    )
    private val PROCESS_FG_FALLBACK_REGEX = Regex("""^Foreground\s*:\s*(.+)$""", RegexOption.IGNORE_CASE)

    // 时长 token：同时支持 "1h 30m 0s 0ms" 与紧凑格式 "1h30m0s0ms"
    private val DURATION_TOKEN_REGEX = Regex("""(\d+)\s*(ms|d|h|m|s)(?![a-z])""")

    // UID token 解析：u0a201 / u999a201 / u0i12 / u0s100 / 数字 / 常见命名系统 UID
    private val USER_APP_UID_REGEX = Regex("""^u(\d+)a(\d+)$""", RegexOption.IGNORE_CASE)
    private val USER_ISOLATED_UID_REGEX = Regex("""^u(\d+)i(\d+)$""", RegexOption.IGNORE_CASE)
    private val USER_SDK_SANDBOX_UID_REGEX = Regex("""^u(\d+)s(\d+)$""", RegexOption.IGNORE_CASE)
    private val PACKAGE_NAME_CANDIDATE_REGEX = Regex("""^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$""")

    private class MutableUidAccumulator(
        val uid: Int,
        var uidLabel: String,
    ) {
        val packages: LinkedHashSet<String> = linkedSetOf()
        val fallbackProcessPackages: LinkedHashSet<String> = linkedSetOf()

        var powerMah: Double? = null

        // Proc state 权威分项（互不重叠）
        var procStateFgMs: Long = 0L
        var hasProcStateFg: Boolean = false
        var procStateBgMs: Long = 0L
        var hasProcStateBg: Boolean = false

        // UID 顶层汇总行
        var summaryFgExplicitMs: Long = 0L
        var hasSummaryFgExplicit: Boolean = false
        var summaryFgActivitiesMs: Long = 0L
        var hasSummaryFgActivities: Boolean = false

        var summaryBgExplicitMs: Long = 0L
        var hasSummaryBgExplicit: Boolean = false
        var summaryBgFgServiceMs: Long = 0L
        var hasSummaryBgFgService: Boolean = false

        var activeOrTotalMs: Long? = null

        // Process 子块回退前台时长
        var processFgMs: Long = 0L
        var hasProcessFg: Boolean = false

        fun resolveForegroundMs(): Long? = when {
            hasProcStateFg -> procStateFgMs
            hasSummaryFgExplicit -> summaryFgExplicitMs
            hasSummaryFgActivities -> summaryFgActivitiesMs
            hasProcessFg -> processFgMs
            else -> null
        }

        fun resolveBackgroundMs(resolvedFgMs: Long?): Long? = when {
            hasProcStateBg -> procStateBgMs
            hasSummaryBgExplicit || hasSummaryBgFgService -> summaryBgExplicitMs + summaryBgFgServiceMs
            activeOrTotalMs != null && resolvedFgMs != null -> (activeOrTotalMs!! - resolvedFgMs).coerceAtLeast(0L)
            else -> null
        }
    }

    private data class ParsedDumpState(
        var capacityMah: Double? = null,
        var computedDrainMah: Double? = null,
        var actualDrainMin: Double? = null,
        var actualDrainMax: Double? = null,
        val byUid: LinkedHashMap<Int, MutableUidAccumulator> = LinkedHashMap(),
    ) {
        fun getOrCreateUid(uid: Int, label: String): MutableUidAccumulator {
            return byUid.getOrPut(uid) {
                MutableUidAccumulator(uid = uid, uidLabel = label.ifBlank { formatUidLabel(uid) })
            }.also {
                if (it.uidLabel.isBlank() && label.isNotBlank()) {
                    it.uidLabel = label
                }
            }
        }
    }

    fun parseToJson(
        dumpOutput: String,
        packageFilter: String? = null,
        topN: Int = DEFAULT_TOP_N,
        nowMs: Long = System.currentTimeMillis(),
        source: String = "dumpsys_batterystats",
        uidPackageResolver: (Int) -> List<String> = { emptyList() },
    ): String {
        val safeTopN = topN.coerceIn(MIN_TOP_N, MAX_TOP_N)
        val normalizedFilter = packageFilter?.trim()?.takeIf { it.isNotEmpty() }

        val state = if (isCheckinFormat(dumpOutput)) {
            parseCheckinDump(dumpOutput)
        } else {
            parseHumanReadableDump(dumpOutput)
        }

        val totalUidPowerMah = state.byUid.values
            .mapNotNull { it.powerMah }
            .filter { it > 0.0 }
            .sum()

        val actualDrainMid = if (state.actualDrainMin != null) {
            val minV = state.actualDrainMin!!
            val maxV = state.actualDrainMax ?: minV
            (minV + maxV) / 2.0
        } else {
            null
        }

        // power_percent 分母优先级：computed_drain -> actual_drain 中值 -> 全量 UID 耗电之和（仅非过滤模式）-> battery_capacity
        val denominatorMah = when {
            state.computedDrainMah != null && state.computedDrainMah!! > 0.0 -> state.computedDrainMah
            actualDrainMid != null && actualDrainMid > 0.0 -> actualDrainMid
            normalizedFilter == null && totalUidPowerMah > 0.0 -> totalUidPowerMah
            state.capacityMah != null && state.capacityMah!! > 0.0 -> state.capacityMah
            else -> null
        }

        val allApps = mutableListOf<ParsedBatteryAppStat>()
        for (acc in state.byUid.values) {
            // 始终合并 PackageManager 映射，确保共享 UID 的所有包名都能被解析与过滤命中
            val pmPackages = runCatching { uidPackageResolver(acc.uid) }.getOrDefault(emptyList())
                .map { it.trim() }
                .filter { it.isNotEmpty() }
            pmPackages.forEach { acc.packages.add(it) }

            if (acc.packages.isEmpty() && acc.fallbackProcessPackages.isNotEmpty()) {
                acc.packages.addAll(acc.fallbackProcessPackages)
            }

            val allPackages = acc.packages.toList()
            val resolvedPkg = when {
                normalizedFilter != null && allPackages.any { it.equals(normalizedFilter, ignoreCase = true) } -> {
                    allPackages.first { it.equals(normalizedFilter, ignoreCase = true) }
                }
                allPackages.isNotEmpty() -> allPackages.first()
                else -> "uid:${acc.uidLabel.ifBlank { acc.uid.toString() }}"
            }

            if (normalizedFilter != null && !resolvedPkg.equals(normalizedFilter, ignoreCase = true)) {
                continue
            }

            val powerMah = acc.powerMah?.let { round2(it) }
            val powerPercent = if (powerMah != null && denominatorMah != null && denominatorMah > 0.0) {
                round2((powerMah / denominatorMah) * 100.0)
            } else {
                null
            }
            val fgMs = acc.resolveForegroundMs()
            val bgMs = acc.resolveBackgroundMs(fgMs)

            val unavailable = mutableListOf<String>()
            if (powerMah == null) unavailable += "power_mah"
            if (powerPercent == null) unavailable += "power_percent"
            if (fgMs == null) unavailable += "foreground_ms"
            if (bgMs == null) unavailable += "background_ms"

            // 至少具备一项有效指标才纳入结果
            if (powerMah != null || fgMs != null || bgMs != null) {
                allApps += ParsedBatteryAppStat(
                    uid = acc.uid,
                    uidLabel = acc.uidLabel,
                    packageName = resolvedPkg,
                    packages = if (allPackages.isNotEmpty()) allPackages else listOf(resolvedPkg),
                    powerMah = powerMah,
                    powerPercent = powerPercent,
                    foregroundMs = fgMs,
                    backgroundMs = bgMs,
                    unavailableFields = unavailable,
                )
            }
        }

        val sorted = allApps.sortedWith(
            compareByDescending<ParsedBatteryAppStat> { it.powerMah ?: -1.0 }
                .thenByDescending { (it.foregroundMs ?: 0L) + (it.backgroundMs ?: 0L) }
                .thenBy { it.packageName },
        )

        val truncated = sorted.size > safeTopN
        val limited = if (truncated) sorted.take(safeTopN) else sorted

        val topUnavailable = mutableListOf<String>()
        if (state.capacityMah == null) topUnavailable += "battery_capacity_mah"
        if (state.computedDrainMah == null) topUnavailable += "computed_drain_mah"
        if (state.actualDrainMin == null) topUnavailable += "actual_drain_mah_min"
        if (state.actualDrainMax == null) topUnavailable += "actual_drain_mah_max"

        val root = buildJsonObject {
            put("source", source)
            put("query_time_ms", nowMs)
            if (normalizedFilter != null) {
                put("package_filter", normalizedFilter)
            } else {
                put("package_filter", JsonNull)
            }
            put("top_n", safeTopN)
            if (state.capacityMah != null) put("battery_capacity_mah", round2(state.capacityMah!!)) else put("battery_capacity_mah", JsonNull)
            if (state.computedDrainMah != null) put("computed_drain_mah", round2(state.computedDrainMah!!)) else put("computed_drain_mah", JsonNull)
            if (state.actualDrainMin != null) put("actual_drain_mah_min", round2(state.actualDrainMin!!)) else put("actual_drain_mah_min", JsonNull)
            if (state.actualDrainMax != null) put("actual_drain_mah_max", round2(state.actualDrainMax!!)) else put("actual_drain_mah_max", JsonNull)
            put("app_count", limited.size)
            put("total_matched_apps", sorted.size)
            put("truncated", truncated)
            put(
                "unavailable_fields",
                buildJsonArray { topUnavailable.forEach { add(JsonPrimitive(it)) } },
            )
            put(
                "notes",
                "仅返回结构化应用耗电汇总，不回传原始全量 batterystats dump；缺失字段为 null 并在 unavailable_fields 中说明",
            )
            put(
                "apps",
                buildJsonArray {
                    for (app in limited) {
                        add(
                            buildJsonObject {
                                put("package_name", app.packageName)
                                put("uid", app.uid)
                                put("uid_label", app.uidLabel)
                                put(
                                    "packages",
                                    buildJsonArray { app.packages.forEach { add(JsonPrimitive(it)) } },
                                )
                                if (app.powerMah != null) put("power_mah", app.powerMah) else put("power_mah", JsonNull)
                                if (app.powerPercent != null) put("power_percent", app.powerPercent) else put("power_percent", JsonNull)
                                if (app.foregroundMs != null) put("foreground_ms", app.foregroundMs) else put("foreground_ms", JsonNull)
                                if (app.backgroundMs != null) put("background_ms", app.backgroundMs) else put("background_ms", JsonNull)
                                put(
                                    "unavailable_fields",
                                    buildJsonArray { app.unavailableFields.forEach { add(JsonPrimitive(it)) } },
                                )
                            },
                        )
                    }
                },
            )
        }
        return json.encodeToString(root)
    }

    internal fun isCheckinFormat(dumpOutput: String): Boolean {
        var checked = 0
        var matched = 0
        for (rawLine in dumpOutput.lineSequence()) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue
            checked++
            if (CHECKIN_LINE_REGEX.containsMatchIn(trimmed)) {
                matched++
                if (matched >= 2) return true
            }
            if (checked >= 40) break
        }
        return matched >= 1 && checked <= 5
    }

    private fun parseCheckinDump(dumpOutput: String): ParsedDumpState {
        val state = ParsedDumpState()
        // 优先采集 aggregation == "l"（since last charge）；若完全没有 "l" 行则回退采集 "c"/"u"
        val hasLastCharge = dumpOutput.lineSequence().any { line ->
            val t = line.trim()
            t.contains(",l,pws,") || t.contains(",l,pwi,") || t.contains(",l,st,") || t.contains(",l,fg,")
        }

        for (rawLine in dumpOutput.lineSequence()) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue
            val parts = trimmed.split(',')
            if (parts.size < 5) continue

            val uid = parts[1].toIntOrNull() ?: continue
            val agg = parts[2]
            if (hasLastCharge && agg != "l") continue
            val section = parts[3]

            when (section) {
                "pws" -> {
                    // 9,0,l,pws,<capacity>,<computed>,<minActual>,<maxActual>
                    if (state.capacityMah == null) {
                        parts.getOrNull(4)?.toDoubleOrNull()?.let { state.capacityMah = it }
                    }
                    if (state.computedDrainMah == null) {
                        parts.getOrNull(5)?.toDoubleOrNull()?.let { state.computedDrainMah = it }
                    }
                    if (state.actualDrainMin == null) {
                        val minV = parts.getOrNull(6)?.toDoubleOrNull()
                        val maxV = parts.getOrNull(7)?.toDoubleOrNull() ?: minV
                        if (minV != null) {
                            state.actualDrainMin = minV
                            state.actualDrainMax = maxV
                        }
                    }
                }
                "pwi" -> {
                    // 9,<uid>,l,pwi,uid,<powerMah>[,...]
                    val consumerType = parts.getOrNull(4)
                    if (consumerType.equals("uid", ignoreCase = true)) {
                        val mah = parts.getOrNull(5)?.toDoubleOrNull()
                        if (mah != null) {
                            val acc = state.getOrCreateUid(uid, formatUidLabel(uid))
                            acc.powerMah = (acc.powerMah ?: 0.0) + mah
                        }
                    }
                }
                "st" -> {
                    // 9,<uid>,l,st,<top>,<fgSvc>,<topSleeping>,<fg>,<bg>[,<heavyWeight>,<cached>]
                    val values = parts.drop(4).mapNotNull { it.toLongOrNull() }
                    if (values.isNotEmpty()) {
                        val acc = state.getOrCreateUid(uid, formatUidLabel(uid))
                        val topMs = values.getOrElse(0) { 0L }
                        val fgSvcMs = values.getOrElse(1) { 0L }
                        val fgMs = if (values.size >= 4) values[3] else 0L
                        val bgMs = if (values.size >= 5) values[4] else 0L
                        acc.procStateFgMs = topMs + fgMs
                        acc.hasProcStateFg = true
                        acc.procStateBgMs = fgSvcMs + bgMs
                        acc.hasProcStateBg = true
                    }
                }
                "fg" -> {
                    // 9,<uid>,l,fg,<totalTimeMs>,<count>
                    val fgMs = parts.getOrNull(4)?.toLongOrNull()
                    if (fgMs != null) {
                        val acc = state.getOrCreateUid(uid, formatUidLabel(uid))
                        acc.summaryFgActivitiesMs = fgMs
                        acc.hasSummaryFgActivities = true
                    }
                }
                "fgs" -> {
                    // 9,<uid>,l,fgs,<totalTimeMs>,<count>
                    val fgsMs = parts.getOrNull(4)?.toLongOrNull()
                    if (fgsMs != null) {
                        val acc = state.getOrCreateUid(uid, formatUidLabel(uid))
                        acc.summaryBgFgServiceMs = fgsMs
                        acc.hasSummaryBgFgService = true
                    }
                }
                "apk" -> {
                    // 9,<uid>,l,apk,<wakeups>,<packageName>,...
                    val pkg = parts.getOrNull(5)?.trim().orEmpty()
                    if (pkg.isNotEmpty() && isLikelyPackageName(pkg)) {
                        val acc = state.getOrCreateUid(uid, formatUidLabel(uid))
                        acc.packages.add(pkg)
                    }
                }
                "pr" -> {
                    // 9,<uid>,l,pr,<processName>,<userMs>,<sysMs>,<fgMs>,...
                    val procName = parts.getOrNull(4)?.trim().orEmpty()
                    val candidatePkg = procName.substringBefore(':').trim()
                    if (candidatePkg.isNotEmpty() && isLikelyPackageName(candidatePkg)) {
                        val acc = state.getOrCreateUid(uid, formatUidLabel(uid))
                        acc.fallbackProcessPackages.add(candidatePkg)
                    }
                    val procFgMs = parts.getOrNull(7)?.toLongOrNull()
                    if (procFgMs != null && procFgMs > 0L) {
                        val acc = state.getOrCreateUid(uid, formatUidLabel(uid))
                        acc.processFgMs += procFgMs
                        acc.hasProcessFg = true
                    }
                }
            }
        }
        return state
    }

    private fun parseHumanReadableDump(dumpOutput: String): ParsedDumpState {
        val state = ParsedDumpState()

        var inEstimatedPowerSection = false
        var estimatedPowerIndent = -1
        var estimatedPowerSeenCount = 0

        var currentUidSection: MutableUidAccumulator? = null
        var currentUidIndent = -1

        var inProcStateBlock = false
        var procStateIndent = -1

        var inProcessBlock = false
        var processBlockIndent = -1

        for (rawLine in dumpOutput.lineSequence()) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue
            val indent = countLeadingIndent(rawLine)

            // 顶层容量与总耗电行
            if (state.capacityMah == null) {
                CAPACITY_REGEX.find(trimmed)?.groupValues?.getOrNull(1)?.toDoubleOrNull()?.let {
                    state.capacityMah = it
                }
            }
            if (state.computedDrainMah == null) {
                COMPUTED_DRAIN_REGEX.find(trimmed)?.groupValues?.getOrNull(1)?.toDoubleOrNull()?.let {
                    state.computedDrainMah = it
                }
            }
            if (state.actualDrainMin == null) {
                ACTUAL_DRAIN_RANGE_REGEX.find(trimmed)?.let { m ->
                    val minVal = m.groupValues.getOrNull(1)?.toDoubleOrNull()
                    val maxVal = m.groupValues.getOrNull(2)?.toDoubleOrNull() ?: minVal
                    if (minVal != null) {
                        state.actualDrainMin = minVal
                        state.actualDrainMax = maxVal
                    }
                }
            }

            // 进入 Estimated power use / Power use 段落
            if (ESTIMATED_POWER_HEADER_REGEX.matches(trimmed)) {
                estimatedPowerSeenCount++
                inEstimatedPowerSection = true
                estimatedPowerIndent = indent
                currentUidSection = null
                inProcStateBlock = false
                inProcessBlock = false
                continue
            }

            if (inEstimatedPowerSection) {
                val uidPowerMatch = UID_POWER_REGEX.find(trimmed)
                if (uidPowerMatch != null && indent >= estimatedPowerIndent) {
                    // 若同一个 dump 中出现第二个 Estimated power use（如 last unplugged），避免重复累加
                    if (estimatedPowerSeenCount <= 1) {
                        val label = uidPowerMatch.groupValues[1]
                        val inlineHint = uidPowerMatch.groupValues[2]
                        val mah = parsePowerNumber(uidPowerMatch.groupValues[3])
                        val uid = parseUidToken(label)
                        if (uid >= 0 && mah != null) {
                            val acc = state.getOrCreateUid(uid, label)
                            acc.powerMah = (acc.powerMah ?: 0.0) + mah
                            extractPackagesFromHint(inlineHint).forEach { acc.packages.add(it) }
                        }
                    }
                    continue
                }
                // 缩进回退到等于或小于段落标题且非 UID 耗电行时离开 Estimated power use
                if (indent <= estimatedPowerIndent) {
                    inEstimatedPowerSection = false
                } else {
                    // 段落内其他子标题/非 UID 行（如 Global / All applications / Screen: 120）继续停留
                    continue
                }
            }

            // UID 详情段落（如 "  u0a234:", "  1000:", "  u0a234 (com.foo):"）
            val uidSectionMatch = UID_SECTION_HEADER_REGEX.find(trimmed)
            if (uidSectionMatch != null && (currentUidSection == null || indent <= currentUidIndent)) {
                val label = uidSectionMatch.groupValues[1]
                val uid = parseUidToken(label)
                if (uid >= 0) {
                    val acc = state.getOrCreateUid(uid, label)
                    extractPackagesFromHint(uidSectionMatch.groupValues[2]).forEach { acc.packages.add(it) }
                    extractPackagesFromHint(uidSectionMatch.groupValues[3]).forEach { acc.packages.add(it) }
                    currentUidSection = acc
                    currentUidIndent = indent
                    inProcStateBlock = false
                    inProcessBlock = false
                    continue
                }
            }

            // 缩进回退到当前 UID 段落外时结束 UID 上下文
            if (currentUidSection != null && indent <= currentUidIndent) {
                currentUidSection = null
                currentUidIndent = -1
                inProcStateBlock = false
                inProcessBlock = false
            }

            val activeUid = currentUidSection ?: continue

            // 维护 Proc state / Process 子块上下文
            if (inProcStateBlock && indent <= procStateIndent) {
                inProcStateBlock = false
            }
            if (inProcessBlock && indent <= processBlockIndent) {
                inProcessBlock = false
            }

            if (PROC_STATE_HEADER_REGEX.matches(trimmed)) {
                inProcStateBlock = true
                procStateIndent = indent
                inProcessBlock = false
                continue
            }

            val procMatch = PROCESS_LINE_REGEX.find(trimmed)
            if (procMatch != null) {
                inProcessBlock = true
                processBlockIndent = indent
                inProcStateBlock = false
                val procName = procMatch.groupValues[1].trim()
                val candidatePkg = procName.substringBefore(':').trim()
                if (isLikelyPackageName(candidatePkg)) {
                    activeUid.fallbackProcessPackages.add(candidatePkg)
                }
                continue
            }

            val pkgMatch = PACKAGE_LINE_REGEX.find(trimmed)
            if (pkgMatch != null) {
                inProcStateBlock = false
                inProcessBlock = false
                val pkg = pkgMatch.groupValues[1].trim()
                if (pkg.isNotEmpty()) {
                    activeUid.packages.add(pkg)
                }
                continue
            }

            if (inProcStateBlock) {
                val fgMatch = PROC_STATE_FG_REGEX.find(trimmed)
                if (fgMatch != null) {
                    parseDurationMillis(fgMatch.groupValues[1])?.let { ms ->
                        activeUid.procStateFgMs += ms
                        activeUid.hasProcStateFg = true
                    }
                    continue
                }
                val bgMatch = PROC_STATE_BG_REGEX.find(trimmed)
                if (bgMatch != null) {
                    parseDurationMillis(bgMatch.groupValues[1])?.let { ms ->
                        activeUid.procStateBgMs += ms
                        activeUid.hasProcStateBg = true
                    }
                    continue
                }
                continue
            }

            if (inProcessBlock) {
                PROCESS_FG_FALLBACK_REGEX.find(trimmed)?.let { m ->
                    parseDurationMillis(m.groupValues[1])?.let { ms ->
                        activeUid.processFgMs += ms
                        activeUid.hasProcessFg = true
                    }
                }
                continue
            }

            // UID 顶层汇总时长行
            val summaryFgExplicit = SUMMARY_FG_EXPLICIT_REGEX.find(trimmed)
            if (summaryFgExplicit != null) {
                parseDurationMillis(summaryFgExplicit.groupValues[1])?.let { ms ->
                    activeUid.summaryFgExplicitMs += ms
                    activeUid.hasSummaryFgExplicit = true
                }
                continue
            }
            val summaryFgActivities = SUMMARY_FG_ACTIVITIES_REGEX.find(trimmed)
            if (summaryFgActivities != null) {
                parseDurationMillis(summaryFgActivities.groupValues[1])?.let { ms ->
                    activeUid.summaryFgActivitiesMs += ms
                    activeUid.hasSummaryFgActivities = true
                }
                continue
            }
            val summaryBgFgService = SUMMARY_BG_FG_SERVICE_REGEX.find(trimmed)
            if (summaryBgFgService != null) {
                parseDurationMillis(summaryBgFgService.groupValues[1])?.let { ms ->
                    activeUid.summaryBgFgServiceMs += ms
                    activeUid.hasSummaryBgFgService = true
                }
                continue
            }
            val summaryBgExplicit = SUMMARY_BG_EXPLICIT_REGEX.find(trimmed)
            if (summaryBgExplicit != null) {
                parseDurationMillis(summaryBgExplicit.groupValues[1])?.let { ms ->
                    activeUid.summaryBgExplicitMs += ms
                    activeUid.hasSummaryBgExplicit = true
                }
                continue
            }
            val summaryActiveOrTotal = SUMMARY_ACTIVE_OR_TOTAL_REGEX.find(trimmed)
            if (summaryActiveOrTotal != null) {
                parseDurationMillis(summaryActiveOrTotal.groupValues[1])?.let { ms ->
                    if (activeUid.activeOrTotalMs == null || ms > activeUid.activeOrTotalMs!!) {
                        activeUid.activeOrTotalMs = ms
                    }
                }
                continue
            }
        }

        return state
    }

    internal fun parseUidToken(token: String): Int {
        val trimmed = token.trim()
        if (trimmed.isEmpty()) return -1
        trimmed.toIntOrNull()?.let { return it }
        when (trimmed.lowercase(Locale.ROOT)) {
            "root" -> return 0
            "system" -> return 1000
            "shell" -> return 2000
        }
        USER_APP_UID_REGEX.find(trimmed)?.let { m ->
            val userId = m.groupValues[1].toIntOrNull() ?: return -1
            val appId = m.groupValues[2].toIntOrNull() ?: return -1
            return userId * 100_000 + 10_000 + appId
        }
        USER_ISOLATED_UID_REGEX.find(trimmed)?.let { m ->
            val userId = m.groupValues[1].toIntOrNull() ?: return -1
            val isolatedId = m.groupValues[2].toIntOrNull() ?: return -1
            return userId * 100_000 + 99_000 + isolatedId
        }
        USER_SDK_SANDBOX_UID_REGEX.find(trimmed)?.let { m ->
            val userId = m.groupValues[1].toIntOrNull() ?: return -1
            val sdkId = m.groupValues[2].toIntOrNull() ?: return -1
            return userId * 100_000 + 20_000 + sdkId
        }
        return AppOpsDumpParser.parseUidToken(trimmed)
    }

    internal fun formatUidLabel(uid: Int): String {
        if (uid < 0) return uid.toString()
        val userId = uid / 100_000
        val appId = uid % 100_000
        return when {
            appId in 10_000..19_999 -> "u${userId}a${appId - 10_000}"
            appId in 20_000..29_999 -> "u${userId}s${appId - 20_000}"
            appId >= 99_000 -> "u${userId}i${appId - 99_000}"
            else -> uid.toString()
        }
    }

    internal fun parseDurationMillis(raw: String): Long? {
        val text = raw.trim().lowercase(Locale.ROOT)
        if (text.isEmpty() || text.startsWith("0ms")) return 0L
        val matches = DURATION_TOKEN_REGEX.findAll(text).toList()
        if (matches.isEmpty()) return null
        var total = 0L
        for (m in matches) {
            val value = m.groupValues[1].toLongOrNull() ?: continue
            total += when (m.groupValues[2]) {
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

    private fun parsePowerNumber(raw: String): Double? {
        val cleaned = raw.trim()
        if (cleaned.startsWith("<")) {
            return 0.0
        }
        return cleaned.toDoubleOrNull()
    }

    private fun extractPackagesFromHint(hint: String): List<String> {
        if (hint.isBlank()) return emptyList()
        return hint.split(',', ';', ' ')
            .map { it.trim() }
            .filter { isLikelyPackageName(it) }
    }

    private fun isLikelyPackageName(candidate: String): Boolean {
        return candidate.length <= 256 && PACKAGE_NAME_CANDIDATE_REGEX.matches(candidate)
    }

    private fun countLeadingIndent(line: String): Int {
        var count = 0
        for (ch in line) {
            when (ch) {
                ' ' -> count++
                '\t' -> count += 4
                else -> break
            }
        }
        return count
    }

    private fun round2(value: Double): Double = (value * 100.0).roundToLong() / 100.0
}

/**
 * 在 Shizuku UserService (shell uid=2000) 进程内运行的 batterystats 只读解析器。
 *
 * 多路采集策略（避免全量 dump 中数 MB 的 Battery History 导致截断或超时）：
 * 1. 优先执行 `dumpsys batterystats --charged [pkg]`（跳过冗长历史，直出 Statistics since last charge）；
 * 2. 若失败或未解析到任何应用，回退到结构化 `dumpsys batterystats --checkin`；
 * 3. 若仍无结果，回退到全量 `dumpsys batterystats [pkg]` 并在流式读取阶段跳过 `Battery History` 段落。
 */
internal class AndroidBatteryStatsReader(
    private val context: Context,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
) {
    private val inspectJson = Json { ignoreUnknownKeys = true }

    fun queryBatteryStats(packageName: String?, topN: Int): String {
        val safeTopN = topN.coerceIn(BatteryStatsDumpParser.MIN_TOP_N, BatteryStatsDumpParser.MAX_TOP_N)
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        val pm = runCatching { context.packageManager }.getOrNull()
        val resolver: (Int) -> List<String> = { uid ->
            runCatching { pm?.getPackagesForUid(uid)?.toList().orEmpty() }.getOrDefault(emptyList())
        }

        val attempts = listOf(
            AttemptSpec(
                command = if (pkgFilter != null) {
                    listOf("dumpsys", "batterystats", "--charged", pkgFilter)
                } else {
                    listOf("dumpsys", "batterystats", "--charged")
                },
                source = "dumpsys_batterystats",
                skipHistory = false,
            ),
            AttemptSpec(
                command = listOf("dumpsys", "batterystats", "--checkin"),
                source = "dumpsys_batterystats_checkin",
                skipHistory = false,
            ),
            AttemptSpec(
                command = if (pkgFilter != null) {
                    listOf("dumpsys", "batterystats", pkgFilter)
                } else {
                    listOf("dumpsys", "batterystats")
                },
                source = "dumpsys_batterystats",
                skipHistory = true,
            ),
        )

        var lastValidJson: String? = null
        var lastExitCode = -1

        for (attempt in attempts) {
            val output = runShellCommand(attempt.command, skipHistory = attempt.skipHistory)
            lastExitCode = output.exitCode
            if (output.exitCode != 0 || output.stdout.isBlank()) {
                continue
            }
            val parsedJson = BatteryStatsDumpParser.parseToJson(
                dumpOutput = output.stdout,
                packageFilter = pkgFilter,
                topN = safeTopN,
                nowMs = nowMsProvider(),
                source = attempt.source,
                uidPackageResolver = resolver,
            )
            lastValidJson = parsedJson
            val appCount = extractAppCount(parsedJson)
            if (appCount > 0) {
                return parsedJson
            }
        }

        if (lastValidJson != null) {
            return lastValidJson
        }

        throw IllegalStateException(
            "${ErrorCodes.ERR_ACTION_FAILED}: dumpsys batterystats 执行失败 (exit=$lastExitCode)",
        )
    }

    private data class AttemptSpec(
        val command: List<String>,
        val source: String,
        val skipHistory: Boolean,
    )

    private data class ShellCommandOutput(
        val exitCode: Int,
        val stdout: String,
    )

    private fun extractAppCount(parsedJson: String): Int {
        return runCatching {
            inspectJson.parseToJsonElement(parsedJson).jsonObject["app_count"]?.jsonPrimitive?.intOrNull ?: 0
        }.getOrDefault(0)
    }

    private fun runShellCommand(
        command: List<String>,
        timeoutSec: Long = SHELL_TIMEOUT_SEC,
        skipHistory: Boolean = false,
    ): ShellCommandOutput {
        val process = ProcessBuilder(command)
            .redirectErrorStream(true)
            .start()
        val sb = StringBuilder(64 * 1024)
        val readerThread = Thread {
            runCatching {
                BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8)).use { reader ->
                    var skippingHistory = false
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (skipHistory) {
                            val trimmed = line.trim()
                            if (trimmed.startsWith("Battery History", ignoreCase = true) ||
                                trimmed.startsWith("Per-PID Stats", ignoreCase = true)
                            ) {
                                skippingHistory = true
                                continue
                            }
                            if (skippingHistory) {
                                if (!line.startsWith(" ") && !line.startsWith("\t") && trimmed.isNotEmpty()) {
                                    skippingHistory = false
                                } else {
                                    continue
                                }
                            }
                        }
                        if (sb.length < MAX_SHELL_OUTPUT_CHARS) {
                            sb.append(line).append('\n')
                        }
                    }
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
            readerThread.join(500L)
            return ShellCommandOutput(-1, sb.toString())
        }
        readerThread.join(1_000L)
        return ShellCommandOutput(process.exitValue(), sb.toString())
    }

    companion object {
        private const val SHELL_TIMEOUT_SEC = 12L
        private const val MAX_SHELL_OUTPUT_CHARS = 8 * 1024 * 1024
    }
}
