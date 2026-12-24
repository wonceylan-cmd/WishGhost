package io.github.wonceylan.wishghost.privacy

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.SensitiveAppOpsCatalog
import io.github.wonceylan.wishghost.shizuku.ShizukuAppOpsOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import java.util.Locale

/**
 * 纯 JVM 可测试的 AppOps 隐私审计报告生成器：
 * 1) 解析现有 appops.query 的 JSON 报文（兼容旧字段与新增的拒绝/次数扩展字段）；
 * 2) 按应用聚合敏感操作（含最后访问时间、前后台时间戳、拒绝次数、权限模式）；
 * 3) 调用纯规则引擎 PrivacyRiskClassifier 输出可解释风险分级与依据；
 * 4) 产出包含总览、按应用明细、按敏感类型排行、最近访问时间线的结构化报告，供包2 UI 与大脑端查询共用。
 */
object PrivacyAuditReportGenerator {

    const val DEFAULT_HOURS = 24
    private const val HOUR_MS = 3_600_000L

    private val tolerantJson = Json {
        ignoreUnknownKeys = true
        isLenient = true
    }

    /**
     * 直接消费 appops.query 返回的 JSON 字符串并生成隐私审计报告。
     * 对空串、非法 JSON、字段缺失或类型异常均有容错降级，不抛出未捕获异常。
     */
    fun generateFromAppOpsJson(
        rawJson: String?,
        options: PrivacyAuditOptions = PrivacyAuditOptions(),
        fallbackNowMs: Long = 0L,
    ): PrivacyAuditReport {
        val envelope = parseAppOpsQueryJson(rawJson = rawJson, fallbackNowMs = fallbackNowMs)
        return generate(envelope = envelope, options = options)
    }

    /**
     * 直接消费 appops.query 已解析的 JsonObject（如 ActionExecutionOutcome.data）并生成报告。
     */
    fun generateFromAppOpsJsonObject(
        root: JsonObject,
        options: PrivacyAuditOptions = PrivacyAuditOptions(),
        fallbackNowMs: Long = 0L,
    ): PrivacyAuditReport {
        val envelope = parseAppOpsQueryJsonObject(root = root, fallbackNowMs = fallbackNowMs)
        return generate(envelope = envelope, options = options)
    }

    /**
     * 解析 appops.query JSON 字符串为标准化查询批次。
     */
    fun parseAppOpsQueryJson(
        rawJson: String?,
        fallbackNowMs: Long = 0L,
    ): PrivacyAuditQueryEnvelope {
        val trimmed = rawJson?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return emptyEnvelope(
                fallbackNowMs = fallbackNowMs,
                warning = "appops.query 返回内容为空",
            )
        }
        val element = runCatching { tolerantJson.parseToJsonElement(trimmed) }.getOrNull()
        val obj = element as? JsonObject
            ?: return emptyEnvelope(
                fallbackNowMs = fallbackNowMs,
                warning = "appops.query 返回内容不是合法 JSON 对象",
            )
        return parseAppOpsQueryJsonObject(obj, fallbackNowMs = fallbackNowMs)
    }

    /**
     * 解析 appops.query JsonObject 为标准化查询批次。
     */
    fun parseAppOpsQueryJsonObject(
        root: JsonObject,
        fallbackNowMs: Long = 0L,
    ): PrivacyAuditQueryEnvelope {
        val warnings = mutableListOf<String>()

        val rawHours = root.intField("hours")
        val hours = when {
            rawHours == null -> {
                warnings += "缺少 hours 字段，已回退默认值 $DEFAULT_HOURS"
                DEFAULT_HOURS
            }
            rawHours <= 0 -> {
                warnings += "hours 字段异常($rawHours)，已回退默认值 $DEFAULT_HOURS"
                DEFAULT_HOURS
            }
            else -> rawHours
        }

        val queryTimeMs = (root.longField("query_time_ms") ?: fallbackNowMs).coerceAtLeast(0L)
        val rawWindowStartMs = root.longField("window_start_ms")
        val windowStartMs = when {
            rawWindowStartMs != null && rawWindowStartMs >= 0L -> rawWindowStartMs
            queryTimeMs > 0L -> (queryTimeMs - hours.toLong() * HOUR_MS).coerceAtLeast(0L)
            else -> 0L
        }
        val source = root.stringField("source")?.takeIf { it.isNotBlank() } ?: "unknown"
        val packageFilter = root.stringField("package_filter")?.trim()?.takeIf { it.isNotEmpty() }
        val truncated = root.booleanField("truncated") ?: false

        val appsElement = root["apps"]
        val records = mutableListOf<PrivacyAppOpInput>()
        when {
            appsElement == null -> {
                warnings += "缺少 apps 数组字段，按空记录处理"
            }
            appsElement !is JsonArray -> {
                warnings += "apps 字段类型异常（期望数组），按空记录处理"
            }
            else -> {
                var skippedApps = 0
                var skippedOps = 0
                for (appElem in appsElement) {
                    val appObj = appElem as? JsonObject
                    if (appObj == null) {
                        skippedApps++
                        continue
                    }
                    val pkg = appObj.stringField("package_name")?.trim().orEmpty()
                    if (pkg.isEmpty()) {
                        skippedApps++
                        continue
                    }
                    val uid = appObj.intField("uid") ?: -1
                    val opsElem = appObj["ops"]
                    if (opsElem !is JsonArray) {
                        if (opsElem != null) skippedApps++
                        continue
                    }
                    for (opElem in opsElem) {
                        val opObj = opElem as? JsonObject
                        if (opObj == null) {
                            skippedOps++
                            continue
                        }
                        val opName = (opObj.stringField("op") ?: opObj.stringField("op_name"))?.trim().orEmpty()
                        if (opName.isEmpty()) {
                            skippedOps++
                            continue
                        }
                        val rawCategory = opObj.stringField("category")
                        val mode = opObj.stringField("mode")
                        val lastAccessMs = (opObj.longField("last_access_ms") ?: 0L).coerceAtLeast(0L)
                        val lastFgMs = (opObj.longField("last_foreground_ms") ?: 0L).coerceAtLeast(0L)
                        val lastBgMs = (opObj.longField("last_background_ms") ?: 0L).coerceAtLeast(0L)
                        val lastRejectMs = (opObj.longField("last_reject_ms") ?: 0L).coerceAtLeast(0L)
                        val rejectCount = (opObj.intField("reject_count") ?: 0).coerceAtLeast(0)
                        val accessCount = (opObj.intField("access_count") ?: 0).coerceAtLeast(0)
                        val bgAccessCount = (opObj.intField("background_access_count") ?: 0).coerceAtLeast(0)
                        val bgFlag = opObj.booleanField("background")

                        records += PrivacyAppOpInput(
                            packageName = pkg,
                            uid = uid,
                            opName = opName,
                            rawCategory = rawCategory,
                            mode = mode,
                            lastAccessMs = lastAccessMs,
                            lastForegroundMs = lastFgMs,
                            lastBackgroundMs = lastBgMs,
                            lastRejectMs = lastRejectMs,
                            rejectCount = rejectCount,
                            accessCount = accessCount,
                            backgroundAccessCount = bgAccessCount,
                            backgroundFlag = bgFlag,
                        )
                    }
                }
                if (skippedApps > 0) {
                    warnings += "已跳过 $skippedApps 条格式异常的应用节点"
                }
                if (skippedOps > 0) {
                    warnings += "已跳过 $skippedOps 条格式异常的操作记录"
                }
            }
        }

        return PrivacyAuditQueryEnvelope(
            hours = hours,
            queryTimeMs = queryTimeMs,
            windowStartMs = windowStartMs,
            source = source,
            packageFilter = packageFilter,
            truncated = truncated,
            records = records,
            parseWarnings = warnings,
        )
    }

    /**
     * 纯函数核心：基于标准化批次与配置生成完整结构化隐私审计报告。
     */
    fun generate(
        envelope: PrivacyAuditQueryEnvelope,
        options: PrivacyAuditOptions = PrivacyAuditOptions(),
    ): PrivacyAuditReport {
        val warnings = envelope.parseWarnings.toMutableList()
        val safeHours = if (envelope.hours > 0) envelope.hours else DEFAULT_HOURS
        val safeQueryTimeMs = envelope.queryTimeMs.coerceAtLeast(0L)
        val safeWindowStartMs = when {
            envelope.windowStartMs > 0L -> envelope.windowStartMs
            safeQueryTimeMs > 0L -> (safeQueryTimeMs - safeHours.toLong() * HOUR_MS).coerceAtLeast(0L)
            else -> 0L
        }
        val effectiveFilter = options.packageFilter?.trim()?.takeIf { it.isNotEmpty() } ?: envelope.packageFilter
        val normalizedKnownFg = options.knownForegroundPackages
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() }
            .toSet()

        // 1. 清洗并按包名分组
        val groupedByPkg = LinkedHashMap<String, MutableList<PrivacyAppOpInput>>()
        var droppedInvalidRecords = 0
        for (raw in envelope.records) {
            val pkg = raw.packageName.trim()
            val normalizedOpName = SensitiveAppOpsCatalog.normalizeOpName(raw.opName)
            if (pkg.isEmpty() || normalizedOpName.isEmpty()) {
                droppedInvalidRecords++
                continue
            }
            if (effectiveFilter != null && !pkg.equals(effectiveFilter, ignoreCase = true)) {
                continue
            }

            val fgMs = raw.lastForegroundMs.coerceAtLeast(0L)
            val bgMs = raw.lastBackgroundMs.coerceAtLeast(0L)
            val accessMs = maxOf(raw.lastAccessMs.coerceAtLeast(0L), fgMs, bgMs)
            val rejectMs = raw.lastRejectMs.coerceAtLeast(0L)
            val rejectCnt = raw.rejectCount.coerceAtLeast(0)
            val accessCnt = raw.accessCount.coerceAtLeast(0)
            val bgAccessCnt = raw.backgroundAccessCount.coerceAtLeast(0)

            // 时间窗过滤（若 windowStartMs > 0 且既无窗内访问也无窗内拒绝，则跳过；若存在显式 rejectCount>0 且无时间戳则保留）
            val inAccessWindow = accessMs > 0L && (safeWindowStartMs == 0L || accessMs >= safeWindowStartMs)
            val inRejectWindow = rejectMs > 0L && (safeWindowStartMs == 0L || rejectMs >= safeWindowStartMs)
            val hasCountOnlySignal = accessMs == 0L && rejectMs == 0L && (accessCnt > 0 || bgAccessCnt > 0 || rejectCnt > 0)
            if (!inAccessWindow && !inRejectWindow && !hasCountOnlySignal) {
                continue
            }

            groupedByPkg.getOrPut(pkg) { mutableListOf() }.add(
                raw.copy(
                    packageName = pkg,
                    opName = normalizedOpName,
                    lastAccessMs = if (inAccessWindow) accessMs else 0L,
                    lastForegroundMs = if (fgMs > 0L && (safeWindowStartMs == 0L || fgMs >= safeWindowStartMs)) fgMs else 0L,
                    lastBackgroundMs = if (bgMs > 0L && (safeWindowStartMs == 0L || bgMs >= safeWindowStartMs)) bgMs else 0L,
                    lastRejectMs = if (inRejectWindow) rejectMs else 0L,
                    rejectCount = rejectCnt,
                    accessCount = accessCnt,
                    backgroundAccessCount = bgAccessCnt,
                ),
            )
        }
        if (droppedInvalidRecords > 0) {
            warnings += "聚合阶段已忽略 $droppedInvalidRecords 条无效敏感操作记录"
        }

        // 2. 按应用聚合并进行规则化风险分级
        val appSummaries = groupedByPkg.entries.map { (pkg, pkgRecords) ->
            aggregateApp(
                packageName = pkg,
                records = pkgRecords,
                knownForegroundPackages = normalizedKnownFg,
                options = options,
            )
        }.sortedWith(
            compareByDescending<PrivacyAppAuditSummary> { PrivacyRiskLevel.fromWireValue(it.riskLevel).severityRank }
                .thenByDescending { it.backgroundAccessCount }
                .thenByDescending { it.backgroundOpsCount }
                .thenByDescending { it.totalRejectCount }
                .thenByDescending { it.lastAccessMs }
                .thenBy { it.packageName },
        )

        // 3. 按敏感类型汇总排行
        val categoryRanking = buildCategoryRanking(
            apps = appSummaries,
            maxTopPackages = options.maxTopPackagesPerCategory.coerceIn(1, 20),
        )

        // 4. 最近访问时间线
        val recentTimeline = buildRecentTimeline(
            apps = appSummaries,
            maxEvents = options.maxTimelineEvents.coerceIn(1, PrivacyAuditOptions.MAX_TIMELINE_EVENTS_LIMIT),
        )

        // 5. 总览
        val overview = buildOverview(
            hours = safeHours,
            apps = appSummaries,
            categoryRanking = categoryRanking,
        )

        val generatedAtMs = options.generatedAtMs ?: safeQueryTimeMs
        return PrivacyAuditReport(
            schemaVersion = PrivacyAuditReport.SCHEMA_VERSION,
            generatedAtMs = generatedAtMs,
            queryTimeMs = safeQueryTimeMs,
            windowStartMs = safeWindowStartMs,
            hours = safeHours,
            source = envelope.source,
            packageFilter = effectiveFilter,
            truncated = envelope.truncated,
            overview = overview,
            apps = appSummaries,
            categoryRanking = categoryRanking,
            recentTimeline = recentTimeline,
            warnings = warnings.distinct(),
        )
    }

    private fun aggregateApp(
        packageName: String,
        records: List<PrivacyAppOpInput>,
        knownForegroundPackages: Set<String>,
        options: PrivacyAuditOptions,
    ): PrivacyAppAuditSummary {
        var resolvedUid = -1
        data class OpAccumulator(
            val opName: String,
            val category: PrivacySensitiveCategory,
            var mode: PrivacyOpMode,
            var modeAnchorMs: Long,
            var lastAccessMs: Long,
            var lastForegroundMs: Long,
            var lastBackgroundMs: Long,
            var lastRejectMs: Long,
            var accessCount: Int,
            var backgroundAccessCount: Int,
            var rejectCount: Int,
            var bgFlagSeen: Boolean,
        )

        val accByOp = LinkedHashMap<String, OpAccumulator>()
        for (rec in records) {
            if (rec.uid >= 0) resolvedUid = rec.uid
            val category = PrivacySensitiveCategory.classify(rec.opName, rec.rawCategory)
            val mode = PrivacyOpMode.fromRaw(rec.mode)
            val isBgRecord = rec.lastBackgroundMs > 0L || rec.backgroundAccessCount > 0 || rec.backgroundFlag == true
            val effectiveAccessCount = when {
                rec.accessCount > 0 -> rec.accessCount
                rec.lastAccessMs > 0L -> 1
                else -> 0
            }
            val effectiveBgCount = when {
                rec.backgroundAccessCount > 0 -> rec.backgroundAccessCount
                isBgRecord -> 1
                else -> 0
            }
            val effectiveRejectCount = when {
                rec.rejectCount > 0 -> rec.rejectCount
                rec.lastRejectMs > 0L -> 1
                else -> 0
            }
            val anchorMs = maxOf(rec.lastAccessMs, rec.lastRejectMs)

            val prev = accByOp[rec.opName]
            if (prev == null) {
                accByOp[rec.opName] = OpAccumulator(
                    opName = rec.opName,
                    category = category,
                    mode = mode,
                    modeAnchorMs = anchorMs,
                    lastAccessMs = rec.lastAccessMs,
                    lastForegroundMs = rec.lastForegroundMs,
                    lastBackgroundMs = rec.lastBackgroundMs,
                    lastRejectMs = rec.lastRejectMs,
                    accessCount = effectiveAccessCount,
                    backgroundAccessCount = effectiveBgCount,
                    rejectCount = effectiveRejectCount,
                    bgFlagSeen = isBgRecord,
                )
            } else {
                if (mode != PrivacyOpMode.UNKNOWN && (anchorMs >= prev.modeAnchorMs || prev.mode == PrivacyOpMode.UNKNOWN)) {
                    prev.mode = mode
                    prev.modeAnchorMs = anchorMs
                }
                prev.lastAccessMs = maxOf(prev.lastAccessMs, rec.lastAccessMs)
                prev.lastForegroundMs = maxOf(prev.lastForegroundMs, rec.lastForegroundMs)
                prev.lastBackgroundMs = maxOf(prev.lastBackgroundMs, rec.lastBackgroundMs)
                prev.lastRejectMs = maxOf(prev.lastRejectMs, rec.lastRejectMs)
                prev.accessCount += effectiveAccessCount
                prev.backgroundAccessCount += effectiveBgCount
                prev.rejectCount += effectiveRejectCount
                prev.bgFlagSeen = prev.bgFlagSeen || isBgRecord
            }
        }

        val opDetails = accByOp.values.map { acc ->
            val accessedInBg = acc.lastBackgroundMs > 0L || acc.backgroundAccessCount > 0 || acc.bgFlagSeen
            val accessedInFg = acc.lastForegroundMs > 0L
            val normalizedAccessCount = maxOf(acc.accessCount, acc.backgroundAccessCount)
            PrivacyAppOpDetail(
                opName = acc.opName,
                category = acc.category.wireValue,
                categoryLabel = acc.category.labelZh,
                mode = acc.mode.wireValue,
                modeLabel = acc.mode.labelZh,
                lastAccessMs = acc.lastAccessMs,
                lastForegroundMs = acc.lastForegroundMs,
                lastBackgroundMs = acc.lastBackgroundMs,
                lastRejectMs = acc.lastRejectMs,
                accessCount = normalizedAccessCount,
                backgroundAccessCount = acc.backgroundAccessCount,
                rejectCount = acc.rejectCount,
                accessedInBackground = accessedInBg,
                accessedInForeground = accessedInFg,
            )
        }.sortedWith(
            compareByDescending<PrivacyAppOpDetail> { it.accessedInBackground }
                .thenByDescending { it.backgroundAccessCount }
                .thenByDescending { it.lastAccessMs }
                .thenByDescending { it.rejectCount }
                .thenBy { it.opName },
        )

        val hasForegroundUsage = opDetails.any { it.accessedInForeground } ||
            packageName.lowercase(Locale.ROOT) in knownForegroundPackages

        val risk = PrivacyRiskClassifier.evaluate(
            ops = opDetails,
            hasForegroundUsage = hasForegroundUsage,
            policy = options.riskPolicy,
        )

        val resolvedLabel = runCatching {
            options.appLabelResolver?.invoke(packageName)?.trim()
        }.getOrNull().orEmpty().ifEmpty { packageName }

        val distinctCategories = opDetails
            .map { PrivacySensitiveCategory.classify(it.opName, it.category) }
            .distinct()
            .sortedBy { it.ordinal }

        val modeCounts = LinkedHashMap<String, Int>()
        for (op in opDetails) {
            modeCounts[op.mode] = (modeCounts[op.mode] ?: 0) + 1
        }

        return PrivacyAppAuditSummary(
            packageName = packageName,
            appLabel = resolvedLabel,
            uid = resolvedUid,
            riskLevel = risk.level.wireValue,
            riskLabel = risk.level.labelZh,
            riskTags = risk.tags,
            riskEvidences = risk.evidences,
            totalOpsCount = opDetails.size,
            totalAccessCount = opDetails.sumOf { it.accessCount },
            backgroundOpsCount = opDetails.count { it.accessedInBackground },
            backgroundAccessCount = opDetails.sumOf { it.backgroundAccessCount },
            totalRejectCount = opDetails.sumOf { it.rejectCount },
            hasForegroundUsage = hasForegroundUsage,
            lastAccessMs = opDetails.maxOfOrNull { it.lastAccessMs } ?: 0L,
            lastForegroundMs = opDetails.maxOfOrNull { it.lastForegroundMs } ?: 0L,
            lastBackgroundMs = opDetails.maxOfOrNull { it.lastBackgroundMs } ?: 0L,
            lastRejectMs = opDetails.maxOfOrNull { it.lastRejectMs } ?: 0L,
            categories = distinctCategories.map { it.wireValue },
            categoryLabels = distinctCategories.map { it.labelZh },
            modeCounts = modeCounts,
            ops = opDetails,
        )
    }

    private fun buildCategoryRanking(
        apps: List<PrivacyAppAuditSummary>,
        maxTopPackages: Int,
    ): List<PrivacyCategoryRankingItem> {
        data class CategoryAcc(
            val category: PrivacySensitiveCategory,
            val appPackages: LinkedHashSet<String> = LinkedHashSet(),
            val bgAppPackages: LinkedHashSet<String> = LinkedHashSet(),
            var opsCount: Int = 0,
            var totalAccessCount: Int = 0,
            var backgroundAccessCount: Int = 0,
            var totalRejectCount: Int = 0,
            var lastAccessMs: Long = 0L,
        )

        val accByCat = LinkedHashMap<PrivacySensitiveCategory, CategoryAcc>()
        // apps 已按风险和后台访问降序排列，因此 appPackages 插入顺序天然优先高风险应用
        for (app in apps) {
            for (op in app.ops) {
                val cat = PrivacySensitiveCategory.classify(op.opName, op.category)
                val acc = accByCat.getOrPut(cat) { CategoryAcc(cat) }
                acc.appPackages += app.packageName
                if (op.accessedInBackground) {
                    acc.bgAppPackages += app.packageName
                }
                acc.opsCount += 1
                acc.totalAccessCount += op.accessCount
                acc.backgroundAccessCount += op.backgroundAccessCount
                acc.totalRejectCount += op.rejectCount
                acc.lastAccessMs = maxOf(acc.lastAccessMs, op.lastAccessMs)
            }
        }

        return accByCat.values.map { acc ->
            PrivacyCategoryRankingItem(
                category = acc.category.wireValue,
                categoryLabel = acc.category.labelZh,
                appCount = acc.appPackages.size,
                opsCount = acc.opsCount,
                totalAccessCount = acc.totalAccessCount,
                backgroundAppCount = acc.bgAppPackages.size,
                backgroundAccessCount = acc.backgroundAccessCount,
                totalRejectCount = acc.totalRejectCount,
                lastAccessMs = acc.lastAccessMs,
                topPackages = acc.appPackages.take(maxTopPackages),
            )
        }.sortedWith(
            compareByDescending<PrivacyCategoryRankingItem> { it.backgroundAccessCount }
                .thenByDescending { it.appCount }
                .thenByDescending { it.totalAccessCount }
                .thenByDescending { it.totalRejectCount }
                .thenByDescending { it.lastAccessMs }
                .thenBy { it.category },
        )
    }

    private fun buildRecentTimeline(
        apps: List<PrivacyAppAuditSummary>,
        maxEvents: Int,
    ): List<PrivacyTimelineEvent> {
        val events = mutableListOf<PrivacyTimelineEvent>()
        for (app in apps) {
            for (op in app.ops) {
                if (op.lastAccessMs > 0L) {
                    val isBgLatest = op.accessedInBackground &&
                        (op.lastBackgroundMs >= op.lastForegroundMs || op.lastForegroundMs == 0L)
                    events += PrivacyTimelineEvent(
                        timestampMs = op.lastAccessMs,
                        packageName = app.packageName,
                        appLabel = app.appLabel,
                        opName = op.opName,
                        category = op.category,
                        categoryLabel = op.categoryLabel,
                        mode = op.mode,
                        modeLabel = op.modeLabel,
                        isBackground = isBgLatest,
                        isRejected = false,
                        rejectCount = op.rejectCount,
                        riskLevel = app.riskLevel,
                    )
                }
                if (op.lastRejectMs > 0L && op.lastRejectMs != op.lastAccessMs) {
                    events += PrivacyTimelineEvent(
                        timestampMs = op.lastRejectMs,
                        packageName = app.packageName,
                        appLabel = app.appLabel,
                        opName = op.opName,
                        category = op.category,
                        categoryLabel = op.categoryLabel,
                        mode = op.mode,
                        modeLabel = op.modeLabel,
                        isBackground = op.accessedInBackground,
                        isRejected = true,
                        rejectCount = op.rejectCount.coerceAtLeast(1),
                        riskLevel = app.riskLevel,
                    )
                }
            }
        }

        return events
            .sortedWith(
                compareByDescending<PrivacyTimelineEvent> { it.timestampMs }
                    .thenByDescending { it.isBackground }
                    .thenBy { it.packageName }
                    .thenBy { it.opName },
            )
            .take(maxEvents)
    }

    private fun buildOverview(
        hours: Int,
        apps: List<PrivacyAppAuditSummary>,
        categoryRanking: List<PrivacyCategoryRankingItem>,
    ): PrivacyAuditOverview {
        var high = 0
        var medium = 0
        var low = 0
        var normal = 0
        for (app in apps) {
            when (PrivacyRiskLevel.fromWireValue(app.riskLevel)) {
                PrivacyRiskLevel.HIGH -> high++
                PrivacyRiskLevel.MEDIUM -> medium++
                PrivacyRiskLevel.LOW -> low++
                PrivacyRiskLevel.NORMAL -> normal++
            }
        }
        val appsWithBg = apps.count { it.backgroundOpsCount > 0 }
        val totalOps = apps.sumOf { it.totalOpsCount }
        val totalAccess = apps.sumOf { it.totalAccessCount }
        val totalBgOps = apps.sumOf { it.backgroundOpsCount }
        val totalBgAccess = apps.sumOf { it.backgroundAccessCount }
        val totalReject = apps.sumOf { it.totalRejectCount }
        val topRiskPackages = apps
            .filter {
                val lvl = PrivacyRiskLevel.fromWireValue(it.riskLevel)
                lvl == PrivacyRiskLevel.HIGH || lvl == PrivacyRiskLevel.MEDIUM
            }
            .take(5)
            .map { it.packageName }
        val topCat = categoryRanking.firstOrNull()

        val headline = if (apps.isEmpty()) {
            "近 ${hours} 小时未发现敏感权限访问记录"
        } else {
            val parts = mutableListOf<String>()
            if (high > 0) parts += "$high 个高风险"
            if (medium > 0) parts += "$medium 个中风险"
            if (low > 0) parts += "$low 个低风险"
            if (parts.isEmpty()) parts += "均为正常前台访问"
            val rejectPart = if (totalReject > 0) "，拦截/拒绝 $totalReject 次" else ""
            "近 ${hours} 小时监测到 ${apps.size} 个应用触发敏感权限（${parts.joinToString("、")}），后台访问 $totalBgAccess 次$rejectPart"
        }

        return PrivacyAuditOverview(
            totalApps = apps.size,
            highRiskApps = high,
            mediumRiskApps = medium,
            lowRiskApps = low,
            normalApps = normal,
            appsWithBackgroundAccess = appsWithBg,
            totalSensitiveOps = totalOps,
            totalAccessCount = totalAccess,
            totalBackgroundOps = totalBgOps,
            totalBackgroundAccessCount = totalBgAccess,
            totalRejectCount = totalReject,
            topRiskPackages = topRiskPackages,
            topCategory = topCat?.category,
            topCategoryLabel = topCat?.categoryLabel,
            headline = headline,
        )
    }

    private fun emptyEnvelope(fallbackNowMs: Long, warning: String): PrivacyAuditQueryEnvelope {
        val now = fallbackNowMs.coerceAtLeast(0L)
        val start = if (now > 0L) (now - DEFAULT_HOURS.toLong() * HOUR_MS).coerceAtLeast(0L) else 0L
        return PrivacyAuditQueryEnvelope(
            hours = DEFAULT_HOURS,
            queryTimeMs = now,
            windowStartMs = start,
            source = "unknown",
            records = emptyList(),
            parseWarnings = listOf(warning),
        )
    }

    private fun JsonObject.stringField(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.contentOrNull else prim.contentOrNull
    }

    private fun JsonObject.intField(key: String): Int? {
        val elem: JsonElement = this[key] ?: return null
        val prim = elem as? JsonPrimitive ?: return null
        return prim.intOrNull ?: prim.contentOrNull?.trim()?.toIntOrNull()
    }

    private fun JsonObject.longField(key: String): Long? {
        val elem: JsonElement = this[key] ?: return null
        val prim = elem as? JsonPrimitive ?: return null
        return prim.longOrNull ?: prim.contentOrNull?.trim()?.toLongOrNull()
    }

    private fun JsonObject.booleanField(key: String): Boolean? {
        val elem: JsonElement = this[key] ?: return null
        val prim = elem as? JsonPrimitive ?: return null
        return prim.booleanOrNull
    }
}

/**
 * 复用现有 ShizukuAppOpsOperations（appops.query 全量通路）的审计数据加载结果。
 */
sealed class PrivacyAuditLoadResult {
    data class Success(val report: PrivacyAuditReport) : PrivacyAuditLoadResult()
    data class Failure(
        val code: String,
        val message: String,
        val shizukuStatus: ShizukuStatus? = null,
    ) : PrivacyAuditLoadResult()
}

/**
 * 包2 UI / 大脑端共用的隐私审计仓库：
 * 始终通过现有 appops.query 全量通道（packageName = null）经 Shizuku 拉取数据，
 * 不新增权限、不修改单包过滤、不引入三方依赖。
 */
class AppOpsPrivacyAuditRepository(
    private val appOpsOps: ShizukuAppOpsOperations,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
) {
    fun loadAuditReport(
        hours: Int = PrivacyAuditReportGenerator.DEFAULT_HOURS,
        options: PrivacyAuditOptions = PrivacyAuditOptions(),
    ): PrivacyAuditLoadResult {
        if (hours !in MIN_HOURS..MAX_HOURS) {
            return PrivacyAuditLoadResult.Failure(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "隐私审计时间窗口 hours 必须为 $MIN_HOURS..$MAX_HOURS 之间的整数",
            )
        }
        // 复用现有 appops.query 全量拉取通路（packageName 固定传 null；若 options 指定 packageFilter 则在本地纯函数层筛选）
        return when (val result = appOpsOps.queryAppOps(packageName = null, hours = hours)) {
            is ShizukuOperationResult.Failure -> PrivacyAuditLoadResult.Failure(
                code = result.code,
                message = result.message,
                shizukuStatus = result.status,
            )
            is ShizukuOperationResult.Success -> {
                val nowMs = nowMsProvider()
                val report = PrivacyAuditReportGenerator.generateFromAppOpsJson(
                    rawJson = result.value,
                    options = options.copy(generatedAtMs = options.generatedAtMs ?: nowMs),
                    fallbackNowMs = nowMs,
                )
                PrivacyAuditLoadResult.Success(report)
            }
        }
    }

    companion object {
        const val MIN_HOURS = 1
        const val MAX_HOURS = 720
    }
}
