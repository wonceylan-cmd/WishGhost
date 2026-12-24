package io.github.wonceylan.wishghost.privacy

/**
 * 应用级隐私风险评估结果（纯规则产出，无黑盒打分）。
 */
data class PrivacyRiskAssessment(
    val level: PrivacyRiskLevel,
    val tags: List<String>,
    val evidences: List<PrivacyRiskEvidence>,
)

/**
 * 纯函数风险分级器：
 * 基于明确、可审计的规则对单应用的敏感 AppOps 聚合明细进行风险分级，
 * 输出风险等级、可读标签与逐条触发依据（严禁黑盒数值打分）。
 */
object PrivacyRiskClassifier {

    private val PERSONAL_DATA_CATEGORIES = setOf(
        PrivacySensitiveCategory.CONTACTS,
        PrivacySensitiveCategory.CALL_LOG,
        PrivacySensitiveCategory.SMS,
        PrivacySensitiveCategory.NOTIFICATION_LISTENER,
    )

    private val HIGH_RISK_PERSONAL_DATA_CATEGORIES = setOf(
        PrivacySensitiveCategory.CALL_LOG,
        PrivacySensitiveCategory.SMS,
        PrivacySensitiveCategory.NOTIFICATION_LISTENER,
    )

    private val CAPTURE_CATEGORIES = setOf(
        PrivacySensitiveCategory.CAMERA,
        PrivacySensitiveCategory.MICROPHONE,
    )

    fun evaluate(
        ops: List<PrivacyAppOpDetail>,
        hasForegroundUsage: Boolean,
        policy: PrivacyRiskPolicy = PrivacyRiskPolicy(),
    ): PrivacyRiskAssessment {
        if (ops.isEmpty()) {
            return PrivacyRiskAssessment(
                level = PrivacyRiskLevel.NORMAL,
                tags = emptyList(),
                evidences = emptyList(),
            )
        }

        val evidences = mutableListOf<PrivacyRiskEvidence>()
        val coveredSilentCategories = LinkedHashSet<PrivacySensitiveCategory>()

        val backgroundOps = ops.filter { it.accessedInBackground }
        val totalBgAccessCount = backgroundOps.sumOf { it.backgroundAccessCount.coerceAtLeast(1) }
        val bgOpsByCategory = LinkedHashMap<PrivacySensitiveCategory, MutableList<PrivacyAppOpDetail>>()
        for (op in backgroundOps) {
            val cat = PrivacySensitiveCategory.classify(op.opName, op.category)
            bgOpsByCategory.getOrPut(cat) { mutableListOf() }.add(op)
        }

        // 规则 1：无前台使用却在后台读取剪贴板
        val bgClipboardReadOps = bgOpsByCategory[PrivacySensitiveCategory.CLIPBOARD]
            .orEmpty()
            .filterNot { it.opName.equals("WRITE_CLIPBOARD", ignoreCase = true) }
        if (!hasForegroundUsage && bgClipboardReadOps.isNotEmpty()) {
            val bgHits = bgClipboardReadOps.sumOf { it.backgroundAccessCount.coerceAtLeast(1) }
            coveredSilentCategories += PrivacySensitiveCategory.CLIPBOARD
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.SILENT_BACKGROUND_CLIPBOARD.wireValue,
                level = PrivacyRiskLevel.HIGH.wireValue,
                tag = "无前台读剪贴板",
                reason = "统计窗口内无前台使用记录，却在后台读取剪贴板（${bgClipboardReadOps.joinToString("、") { it.opName }}，后台访问 $bgHits 次）",
                relatedOps = bgClipboardReadOps.map { it.opName }.distinct(),
                relatedCategories = listOf(PrivacySensitiveCategory.CLIPBOARD.wireValue),
            )
        }

        // 规则 2：无前台使用却在后台获取定位
        val bgLocationOps = bgOpsByCategory[PrivacySensitiveCategory.LOCATION].orEmpty()
        if (!hasForegroundUsage && bgLocationOps.isNotEmpty()) {
            val bgHits = bgLocationOps.sumOf { it.backgroundAccessCount.coerceAtLeast(1) }
            coveredSilentCategories += PrivacySensitiveCategory.LOCATION
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.SILENT_BACKGROUND_LOCATION.wireValue,
                level = PrivacyRiskLevel.HIGH.wireValue,
                tag = "无前台后台定位",
                reason = "统计窗口内无前台使用记录，却在后台获取定位（${bgLocationOps.joinToString("、") { it.opName }}，后台访问 $bgHits 次）",
                relatedOps = bgLocationOps.map { it.opName }.distinct(),
                relatedCategories = listOf(PrivacySensitiveCategory.LOCATION.wireValue),
            )
        }

        // 规则 3：无前台使用却在后台调用相机/麦克风
        val bgCaptureOps = CAPTURE_CATEGORIES.flatMap { bgOpsByCategory[it].orEmpty() }
        if (!hasForegroundUsage && bgCaptureOps.isNotEmpty()) {
            val captureCats = bgCaptureOps.map { PrivacySensitiveCategory.classify(it.opName, it.category) }.distinct()
            coveredSilentCategories.addAll(captureCats)
            val catNames = captureCats.joinToString("/") { it.labelZh }
            val bgHits = bgCaptureOps.sumOf { it.backgroundAccessCount.coerceAtLeast(1) }
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.SILENT_BACKGROUND_CAPTURE.wireValue,
                level = PrivacyRiskLevel.HIGH.wireValue,
                tag = "无前台后台调用$catNames",
                reason = "统计窗口内无前台使用记录，却在后台调用$catNames（${bgCaptureOps.joinToString("、") { it.opName }}，后台访问 $bgHits 次）",
                relatedOps = bgCaptureOps.map { it.opName }.distinct(),
                relatedCategories = captureCats.map { it.wireValue },
            )
        }

        // 规则 4：无前台使用却在后台读取通信/通知类隐私（短信、通话记录、通知监听、通讯录）
        val bgPersonalOps = PERSONAL_DATA_CATEGORIES.flatMap { bgOpsByCategory[it].orEmpty() }
        if (!hasForegroundUsage && bgPersonalOps.isNotEmpty()) {
            val personalCats = bgPersonalOps.map { PrivacySensitiveCategory.classify(it.opName, it.category) }.distinct()
            coveredSilentCategories.addAll(personalCats)
            val hasHighRiskPersonal = personalCats.any { it in HIGH_RISK_PERSONAL_DATA_CATEGORIES }
            val level = if (hasHighRiskPersonal || personalCats.size >= 2) {
                PrivacyRiskLevel.HIGH
            } else {
                PrivacyRiskLevel.MEDIUM
            }
            val catNames = personalCats.joinToString("、") { it.labelZh }
            val bgHits = bgPersonalOps.sumOf { it.backgroundAccessCount.coerceAtLeast(1) }
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.SILENT_BACKGROUND_PERSONAL_DATA.wireValue,
                level = level.wireValue,
                tag = "无前台后台读$catNames",
                reason = "统计窗口内无前台使用记录，却在后台读取$catNames（${bgPersonalOps.joinToString("、") { it.opName }}，后台访问 $bgHits 次）",
                relatedOps = bgPersonalOps.map { it.opName }.distinct(),
                relatedCategories = personalCats.map { it.wireValue },
            )
        }

        // 规则 5：高频后台敏感访问
        val bgOpsThreshold = policy.highFreqBackgroundOpsThreshold.coerceAtLeast(1)
        val bgAccessThreshold = policy.highFreqBackgroundAccessThreshold.coerceAtLeast(1)
        if (backgroundOps.isNotEmpty() &&
            (totalBgAccessCount >= bgAccessThreshold || backgroundOps.size >= bgOpsThreshold)
        ) {
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.HIGH_FREQ_BACKGROUND_ACCESS.wireValue,
                level = PrivacyRiskLevel.HIGH.wireValue,
                tag = "高频后台敏感访问",
                reason = "在后台频繁触发敏感权限（涉及 ${backgroundOps.size} 项敏感操作、累计后台访问 $totalBgAccessCount 次，触发阈值：≥$bgOpsThreshold 项或 ≥$bgAccessThreshold 次）",
                relatedOps = backgroundOps.map { it.opName }.distinct(),
                relatedCategories = bgOpsByCategory.keys.map { it.wireValue },
            )
        }

        // 规则 6：后台跨多类敏感权限采集
        val multiCatThreshold = policy.multiCategoryBackgroundThreshold.coerceAtLeast(2)
        val highRiskMultiCatThreshold = policy.highRiskMultiCategoryThreshold.coerceAtLeast(multiCatThreshold)
        if (bgOpsByCategory.size >= multiCatThreshold) {
            val highSensitiveBgCats = bgOpsByCategory.keys.filter { it.highSensitivity }
            val level = if (highSensitiveBgCats.size >= highRiskMultiCatThreshold) {
                PrivacyRiskLevel.HIGH
            } else {
                PrivacyRiskLevel.MEDIUM
            }
            val catLabels = bgOpsByCategory.keys.joinToString("、") { it.labelZh }
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.MULTI_CATEGORY_BACKGROUND.wireValue,
                level = level.wireValue,
                tag = "后台跨类敏感采集",
                reason = "在后台同时访问 ${bgOpsByCategory.size} 类敏感权限（$catLabels）",
                relatedOps = backgroundOps.map { it.opName }.distinct(),
                relatedCategories = bgOpsByCategory.keys.map { it.wireValue },
            )
        }

        // 规则 7：后台读取设备标识
        val bgDeviceIdOps = bgOpsByCategory[PrivacySensitiveCategory.DEVICE_ID].orEmpty()
        if (bgDeviceIdOps.isNotEmpty()) {
            val bgHits = bgDeviceIdOps.sumOf { it.backgroundAccessCount.coerceAtLeast(1) }
            coveredSilentCategories += PrivacySensitiveCategory.DEVICE_ID
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.BACKGROUND_DEVICE_ID.wireValue,
                level = PrivacyRiskLevel.MEDIUM.wireValue,
                tag = "后台读设备标识",
                reason = "在后台读取设备标识（${bgDeviceIdOps.joinToString("、") { it.opName }}，后台访问 $bgHits 次）",
                relatedOps = bgDeviceIdOps.map { it.opName }.distinct(),
                relatedCategories = listOf(PrivacySensitiveCategory.DEVICE_ID.wireValue),
            )
        }

        // 规则 8：有前台使用记录但仍存在高敏类别后台访问（排除已被无前台专项规则覆盖的类别）
        val remainingHighSensBgCats = bgOpsByCategory.keys
            .filter { it.highSensitivity && it !in coveredSilentCategories }
        if (remainingHighSensBgCats.isNotEmpty()) {
            val remainingOps = remainingHighSensBgCats.flatMap { bgOpsByCategory[it].orEmpty() }
            val bgHits = remainingOps.sumOf { it.backgroundAccessCount.coerceAtLeast(1) }
            val catLabels = remainingHighSensBgCats.joinToString("、") { it.labelZh }
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.BACKGROUND_HIGH_SENSITIVITY_ACCESS.wireValue,
                level = PrivacyRiskLevel.MEDIUM.wireValue,
                tag = "后台访问高敏权限",
                reason = "存在后台高敏感权限访问（$catLabels，共 ${remainingOps.size} 项、后台访问 $bgHits 次）",
                relatedOps = remainingOps.map { it.opName }.distinct(),
                relatedCategories = remainingHighSensBgCats.map { it.wireValue },
            )
        }

        // 规则 9：被系统拒绝/忽略的敏感访问尝试
        val rejectedOps = ops.filter { it.rejectCount > 0 || it.lastRejectMs > 0L }
        val totalRejectCount = rejectedOps.sumOf { it.rejectCount.coerceAtLeast(if (it.lastRejectMs > 0L) 1 else 0) }
        val repeatedRejectThreshold = policy.repeatedRejectThreshold.coerceAtLeast(2)
        if (totalRejectCount >= repeatedRejectThreshold) {
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.REPEATED_REJECTED_ACCESS.wireValue,
                level = PrivacyRiskLevel.MEDIUM.wireValue,
                tag = "多次访问被拦截",
                reason = "敏感权限访问被系统忽略或拒绝 $totalRejectCount 次仍持续尝试（涉及 ${rejectedOps.joinToString("、") { it.opName }}）",
                relatedOps = rejectedOps.map { it.opName }.distinct(),
                relatedCategories = rejectedOps.map { it.category }.distinct(),
            )
        } else if (totalRejectCount > 0) {
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.OCCASIONAL_REJECTED_ACCESS.wireValue,
                level = PrivacyRiskLevel.LOW.wireValue,
                tag = "存在被拒访问",
                reason = "存在 $totalRejectCount 次敏感权限访问被系统忽略或拒绝（涉及 ${rejectedOps.joinToString("、") { it.opName }}）",
                relatedOps = rejectedOps.map { it.opName }.distinct(),
                relatedCategories = rejectedOps.map { it.category }.distinct(),
            )
        }

        // 规则 10：仅存在常规敏感类别的后台访问（例如应用列表、日历、媒体存储、传感器）
        val standardBgCats = bgOpsByCategory.keys.filterNot { it.highSensitivity }
        if (standardBgCats.isNotEmpty() && evidences.none { PrivacyRiskLevel.fromWireValue(it.level).severityRank >= PrivacyRiskLevel.MEDIUM.severityRank }) {
            val standardOps = standardBgCats.flatMap { bgOpsByCategory[it].orEmpty() }
            val catLabels = standardBgCats.joinToString("、") { it.labelZh }
            evidences += PrivacyRiskEvidence(
                ruleId = PrivacyRiskRuleId.BACKGROUND_STANDARD_SENSITIVE_ACCESS.wireValue,
                level = PrivacyRiskLevel.LOW.wireValue,
                tag = "后台常规敏感访问",
                reason = "在后台访问常规敏感权限（$catLabels，共 ${standardOps.size} 项）",
                relatedOps = standardOps.map { it.opName }.distinct(),
                relatedCategories = standardBgCats.map { it.wireValue },
            )
        }

        // 按严重程度降序排列依据，取最高风险等级
        val sortedEvidences = evidences.sortedByDescending { PrivacyRiskLevel.fromWireValue(it.level).severityRank }
        val finalLevel = sortedEvidences
            .maxOfOrNull { PrivacyRiskLevel.fromWireValue(it.level).severityRank }
            ?.let { rank -> PrivacyRiskLevel.entries.first { it.severityRank == rank } }
            ?: PrivacyRiskLevel.NORMAL

        return PrivacyRiskAssessment(
            level = finalLevel,
            tags = sortedEvidences.map { it.tag }.distinct(),
            evidences = sortedEvidences,
        )
    }
}
