package io.github.wonceylan.wishghost.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.os.Bundle
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.privacy.AppOpsPrivacyAuditRepository
import io.github.wonceylan.wishghost.privacy.PrivacyAppAuditSummary
import io.github.wonceylan.wishghost.privacy.PrivacyAuditLoadResult
import io.github.wonceylan.wishghost.privacy.PrivacyAuditOptions
import io.github.wonceylan.wishghost.privacy.PrivacyAuditReport
import io.github.wonceylan.wishghost.privacy.PrivacyCategoryRankingItem
import io.github.wonceylan.wishghost.privacy.PrivacyTimelineEvent
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuPermissionRequestResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.ui.MainActivity.Palette
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * WishGhost AppOps 隐私审计报告页（纯 Kotlin 轻量化视图，风格与 MainActivity 一致）。
 * 展示：总览卡片（headline + 核心指标）、按风险排序应用列表（风险标签 + 规则依据 + 明细展开）、
 * 敏感权限类型排行、最近访问时间线，并在 Shizuku 未就绪时提供明确引导。
 */
class PrivacyAuditReportActivity : ComponentActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var loadJob: Job? = null

    private var selectedHours: Int = PrivacyAuditReportUiSpec.DEFAULT_HOURS
    private var selectedFilter: PrivacyAppFilter = PrivacyAppFilter.ALL
    private var currentReport: PrivacyAuditReport? = null
    private var showAllTimeline: Boolean = false
    private val expandedPackages = LinkedHashSet<String>()
    private var awaitingShizukuReadyOnResume: Boolean = false

    private val windowChips = LinkedHashMap<Int, TextView>()
    private lateinit var refreshTopBtn: TextView
    private lateinit var contentScroll: ScrollView
    private lateinit var bodyContainer: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ShizukuManager.initialize(this)
        setContentView(buildRootView())
        loadReport()
    }

    override fun onResume() {
        super.onResume()
        val status = ShizukuManager.refreshStatus(this)
        if (awaitingShizukuReadyOnResume && status == ShizukuStatus.READY) {
            awaitingShizukuReadyOnResume = false
            loadReport()
        }
    }

    override fun onDestroy() {
        loadJob?.cancel()
        uiScope.cancel()
        super.onDestroy()
    }

    private fun buildRootView(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Palette.BG_CANVAS)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT,
            )
        }

        // 顶部导航栏
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Palette.BG_SURFACE)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        val backBtn = TextView(this).apply {
            text = "‹ 返回"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.BRAND_DARK)
            setPadding(dp(6), dp(6), dp(12), dp(6))
            setOnClickListener { finish() }
        }
        val titleView = TextView(this).apply {
            text = PrivacyAuditReportUiSpec.PAGE_TITLE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        refreshTopBtn = TextView(this).apply {
            text = "刷新"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.BRAND_DARK)
            background = pillDrawable(Palette.BRAND_SOFT, Palette.BRAND_BORDER, 16)
            setPadding(dp(12), dp(5), dp(12), dp(5))
            setOnClickListener { loadReport() }
        }
        topBar.addView(backBtn)
        topBar.addView(titleView)
        topBar.addView(refreshTopBtn)

        val topDivider = View(this).apply {
            setBackgroundColor(Palette.BORDER_HAIRLINE)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        }

        // 时间窗口切换栏（与主控制台分段栏风格一致）
        val windowBarHost = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Palette.BG_CANVAS)
            setPadding(dp(16), dp(10), dp(16), dp(6))
        }
        val windowBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = GradientDrawable().apply {
                setColor(Palette.BG_SEGMENT)
                cornerRadius = dp(12).toFloat()
            }
            val pad = dp(4)
            setPadding(pad, pad, pad, pad)
        }
        PrivacyAuditReportUiSpec.TIME_WINDOW_OPTIONS.forEach { (hours, label) ->
            val chip = TextView(this).apply {
                text = label
                gravity = Gravity.CENTER
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setPadding(dp(4), dp(7), dp(4), dp(7))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener {
                    if (selectedHours != hours) {
                        selectedHours = hours
                        updateWindowChipsStyle()
                        loadReport()
                    }
                }
            }
            windowChips[hours] = chip
            windowBar.addView(chip)
        }
        windowBarHost.addView(windowBar)
        updateWindowChipsStyle()

        contentScroll = ScrollView(this).apply {
            setBackgroundColor(Palette.BG_CANVAS)
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }
        bodyContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(28))
        }
        contentScroll.addView(bodyContainer)

        root.addView(topBar)
        root.addView(topDivider)
        root.addView(windowBarHost)
        root.addView(contentScroll)

        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val sysBars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(sysBars.left, sysBars.top, sysBars.right, sysBars.bottom)
            insets
        }
        return root
    }

    private fun updateWindowChipsStyle() {
        windowChips.forEach { (hours, chip) ->
            val selected = hours == selectedHours
            chip.setTextColor(if (selected) Palette.BRAND_DARK else Palette.TEXT_MUTED)
            chip.setTypeface(null, if (selected) Typeface.BOLD else Typeface.NORMAL)
            chip.background = if (selected) {
                GradientDrawable().apply {
                    setColor(Palette.BG_SURFACE)
                    cornerRadius = dp(9).toFloat()
                }
            } else {
                null
            }
            chip.elevation = if (selected) dp(1).toFloat() else 0f
        }
    }

    private fun loadReport() {
        loadJob?.cancel()
        val status = ShizukuManager.refreshStatus(this)
        if (status != ShizukuStatus.READY) {
            awaitingShizukuReadyOnResume = true
            currentReport = null
            renderShizukuGuidance(status, errorMessage = ShizukuManager.state.value.lastErrorMessage)
            return
        }

        awaitingShizukuReadyOnResume = false
        showAllTimeline = false
        expandedPackages.clear()
        renderLoading()
        refreshTopBtn.isEnabled = false
        refreshTopBtn.alpha = 0.5f

        val targetHours = selectedHours
        loadJob = uiScope.launch {
            val result = withContext(Dispatchers.IO) {
                val repo = AppOpsPrivacyAuditRepository(appOpsOps = ShizukuManager)
                val pm = applicationContext.packageManager
                val labelCache = HashMap<String, String>()
                val resolver: (String) -> String? = { pkg ->
                    labelCache.getOrPut(pkg) {
                        runCatching {
                            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
                            } else {
                                @Suppress("DEPRECATION")
                                pm.getApplicationInfo(pkg, 0)
                            }
                            pm.getApplicationLabel(appInfo)?.toString()?.trim().orEmpty()
                        }.getOrDefault("")
                    }.ifBlank { null }
                }
                val knownFg = setOfNotNull(
                    ExecutorRuntimeState.foregroundPackage?.trim()?.takeIf { it.isNotEmpty() },
                )
                repo.loadAuditReport(
                    hours = targetHours,
                    options = PrivacyAuditOptions(
                        knownForegroundPackages = knownFg,
                        appLabelResolver = resolver,
                    ),
                )
            }

            refreshTopBtn.isEnabled = true
            refreshTopBtn.alpha = 1f

            when (result) {
                is PrivacyAuditLoadResult.Success -> {
                    currentReport = result.report
                    renderReport(result.report)
                }
                is PrivacyAuditLoadResult.Failure -> {
                    currentReport = null
                    val latestStatus = result.shizukuStatus ?: ShizukuManager.refreshStatus(this@PrivacyAuditReportActivity)
                    if (result.code == ErrorCodes.ERR_SHIZUKU_INACTIVE || latestStatus != ShizukuStatus.READY) {
                        awaitingShizukuReadyOnResume = true
                        renderShizukuGuidance(latestStatus, errorMessage = result.message)
                    } else {
                        renderGenericError(result.code, result.message)
                    }
                }
            }
        }
    }

    private fun renderLoading() {
        bodyContainer.removeAllViews()
        val card = createCard(title = null)
        card.addView(
            TextView(this).apply {
                text = "正在分析近 $selectedHours 小时敏感权限记录..."
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Palette.TEXT_PRIMARY)
            },
        )
        card.addView(
            TextView(this).apply {
                text = "正通过 Shizuku 读取系统 AppOps 历史并按规则评估风险，请稍候。"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(0, dp(6), 0, 0)
            },
        )
        bodyContainer.addView(card)
    }

    private fun renderShizukuGuidance(status: ShizukuStatus, errorMessage: String?) {
        bodyContainer.removeAllViews()
        val guidance = PrivacyAuditReportUiSpec.buildShizukuGuidance(status, errorMessage)
        val isWarn = status == ShizukuStatus.UNAUTHORIZED
        val card = createCard(
            title = null,
            accentStroke = if (isWarn) Palette.WARN_BORDER else Palette.ERR_BORDER,
        )

        val badge = TextView(this).apply {
            text = "Shizuku · ${status.wireValue}"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(if (isWarn) Palette.WARN_TEXT else Palette.ERR_TEXT)
            background = pillDrawable(
                if (isWarn) Palette.WARN_BG else Palette.ERR_BG,
                if (isWarn) Palette.WARN_BORDER else Palette.ERR_BORDER,
                20,
            )
            setPadding(dp(10), dp(4), dp(10), dp(4))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
        }
        val titleView = TextView(this).apply {
            text = guidance.titleZh
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
            setPadding(0, dp(10), 0, dp(6))
        }
        val bodyView = TextView(this).apply {
            text = guidance.bodyZh
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Palette.TEXT_BODY)
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        val primaryBtn = createPrimaryButton(guidance.primaryButtonZh) {
            when {
                guidance.canRequestPermission -> requestShizukuAuthorization()
                guidance.shouldOpenShizukuApp -> openShizukuApp()
                else -> loadReport()
            }
        }.apply {
            (layoutParams as LinearLayout.LayoutParams).topMargin = dp(14)
        }
        val retryBtn = createSecondaryButton("重新检测并加载") {
            loadReport()
        }

        card.addView(badge)
        card.addView(titleView)
        card.addView(bodyView)
        card.addView(primaryBtn)
        card.addView(retryBtn)
        bodyContainer.addView(card)
    }

    private fun renderGenericError(code: String, message: String) {
        bodyContainer.removeAllViews()
        val card = createCard(title = "加载隐私审计报告失败", accentStroke = Palette.ERR_BORDER)
        card.addView(
            TextView(this).apply {
                text = "[$code] $message"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setTextColor(Palette.ERR_TEXT)
            },
        )
        card.addView(
            createPrimaryButton("重试") { loadReport() }.apply {
                (layoutParams as LinearLayout.LayoutParams).topMargin = dp(12)
            },
        )
        bodyContainer.addView(card)
    }

    private fun renderReport(report: PrivacyAuditReport) {
        bodyContainer.removeAllViews()
        val nowMs = System.currentTimeMillis()
        val labelByPackage = report.apps.associate { it.packageName to it.appLabel }

        // 1. 总览卡片（headline + 核心指标）
        bodyContainer.addView(buildOverviewCard(report))

        // 2. 按风险排序应用列表（风险标签 + 规则依据 + 明细展开）
        bodyContainer.addView(buildAppsSectionCard(report, nowMs))

        // 3. 敏感类型排行
        bodyContainer.addView(buildCategoryRankingCard(report, labelByPackage))

        // 4. 最近访问时间线
        bodyContainer.addView(buildTimelineCard(report, nowMs))
    }

    private fun buildOverviewCard(report: PrivacyAuditReport): LinearLayout {
        val ov = report.overview
        val accent = when {
            ov.highRiskApps > 0 -> Palette.ERR_BORDER
            ov.mediumRiskApps > 0 -> Palette.WARN_BORDER
            else -> Palette.BORDER_HAIRLINE
        }
        val card = createCard(title = "审计总览", accentStroke = accent)

        val headlineBg = when {
            ov.highRiskApps > 0 -> Palette.ERR_BG to Palette.ERR_BORDER
            ov.mediumRiskApps > 0 -> Palette.WARN_BG to Palette.WARN_BORDER
            else -> Palette.OK_BG to Palette.OK_BORDER
        }
        val headlineTextColor = when {
            ov.highRiskApps > 0 -> Palette.ERR_TEXT
            ov.mediumRiskApps > 0 -> Palette.WARN_TEXT
            else -> Palette.OK_TEXT
        }
        val headlineBox = TextView(this).apply {
            text = ov.headline
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(headlineTextColor)
            setLineSpacing(dp(3).toFloat(), 1f)
            background = pillDrawable(headlineBg.first, headlineBg.second, 12)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        card.addView(headlineBox)

        // 4 列核心数字概览
        val metricsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = dp(10)
            }
        }
        metricsRow.addView(
            createKpiTile(
                value = ov.highRiskApps.toString(),
                label = "高风险",
                valueColor = if (ov.highRiskApps > 0) Palette.ERR_TEXT else Palette.TEXT_PRIMARY,
                addEndMargin = true,
            ),
        )
        metricsRow.addView(
            createKpiTile(
                value = ov.mediumRiskApps.toString(),
                label = "中风险",
                valueColor = if (ov.mediumRiskApps > 0) Palette.WARN_TEXT else Palette.TEXT_PRIMARY,
                addEndMargin = true,
            ),
        )
        metricsRow.addView(
            createKpiTile(
                value = ov.totalBackgroundAccessCount.toString(),
                label = "后台访问",
                valueColor = if (ov.totalBackgroundAccessCount > 0) Palette.BRAND_DARK else Palette.TEXT_PRIMARY,
                addEndMargin = true,
            ),
        )
        metricsRow.addView(
            createKpiTile(
                value = ov.totalApps.toString(),
                label = "涉及应用",
                valueColor = Palette.TEXT_PRIMARY,
                addEndMargin = false,
            ),
        )
        card.addView(metricsRow)

        val metaText = buildString {
            append("窗口：近 ${report.hours} 小时")
            append(" · 来源：${PrivacyAuditReportUiSpec.formatSourceLabel(report.source)}")
            append(" · 更新：${PrivacyAuditReportUiSpec.formatAbsoluteTime(report.generatedAtMs)}")
            if (ov.totalRejectCount > 0) {
                append(" · 拦截/拒绝 ${ov.totalRejectCount} 次")
            }
        }
        card.addView(
            TextView(this).apply {
                text = metaText
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(dp(2), dp(10), dp(2), 0)
            },
        )

        if (report.truncated || report.warnings.isNotEmpty()) {
            val warnLines = buildList {
                if (report.truncated) add("系统返回记录较多，结果已按上限截断。")
                addAll(report.warnings)
            }
            card.addView(
                TextView(this).apply {
                    text = "提示：${warnLines.joinToString("；")}"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                    setTextColor(Palette.WARN_TEXT)
                    background = pillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 10)
                    setPadding(dp(10), dp(7), dp(10), dp(7))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        topMargin = dp(8)
                    }
                },
            )
        }

        val copyJsonBtn = createSecondaryButton("复制报告 JSON (v${report.schemaVersion})") {
            copyTextToClipboard(
                label = "wishghost_privacy_audit_report",
                content = report.toJsonString(),
                toastMsg = "已复制隐私审计报告 JSON 到剪贴板",
            )
        }.apply {
            (layoutParams as LinearLayout.LayoutParams).topMargin = dp(10)
        }
        card.addView(copyJsonBtn)
        return card
    }

    private fun buildAppsSectionCard(report: PrivacyAuditReport, nowMs: Long): LinearLayout {
        val card = createCard(title = "应用风险排序（共 ${report.apps.size} 个）")

        // 极简筛选条（全部 / 中高风险 / 含后台访问）
        val filterRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(10)
            }
        }
        PrivacyAppFilter.entries.forEachIndexed { idx, filter ->
            val selected = filter == selectedFilter
            val count = PrivacyAuditReportUiSpec.filterApps(report.apps, filter).size
            val chip = TextView(this).apply {
                text = "${filter.labelZh} ($count)"
                gravity = Gravity.CENTER
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setTypeface(null, if (selected) Typeface.BOLD else Typeface.NORMAL)
                setTextColor(if (selected) Palette.BRAND_DARK else Palette.TEXT_MUTED)
                background = if (selected) {
                    pillDrawable(Palette.BRAND_SOFT, Palette.BRAND_BORDER, 16)
                } else {
                    pillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 16)
                }
                setPadding(dp(10), dp(5), dp(10), dp(5))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    if (idx < PrivacyAppFilter.entries.lastIndex) marginEnd = dp(6)
                }
                setOnClickListener {
                    if (selectedFilter != filter) {
                        selectedFilter = filter
                        renderReport(report)
                    }
                }
            }
            filterRow.addView(chip)
        }
        card.addView(filterRow)

        val filtered = PrivacyAuditReportUiSpec.filterApps(report.apps, selectedFilter)
        if (filtered.isEmpty()) {
            card.addView(
                TextView(this).apply {
                    text = if (report.apps.isEmpty()) {
                        "近 ${report.hours} 小时未检测到敏感权限访问记录。"
                    } else {
                        "当前筛选条件下暂无匹配应用，可切换「全部」查看。"
                    }
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    setTextColor(Palette.TEXT_MUTED)
                    background = pillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                },
            )
            return card
        }

        filtered.forEachIndexed { idx, app ->
            card.addView(
                buildAppAuditRow(
                    app = app,
                    nowMs = nowMs,
                    hasBottomMargin = idx < filtered.lastIndex,
                ),
            )
        }
        return card
    }

    private fun buildAppAuditRow(
        app: PrivacyAppAuditSummary,
        nowMs: Long,
        hasBottomMargin: Boolean,
    ): View {
        val tone = riskToneColors(app.riskLevel)
        val isExpanded = app.packageName in expandedPackages

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = pillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 12)
            setPadding(dp(12), dp(11), dp(12), dp(11))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                if (hasBottomMargin) bottomMargin = dp(8)
            }
        }

        // 顶行：应用名 + 包名 + 风险标签 + 展开箭头
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val nameCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        nameCol.addView(
            TextView(this).apply {
                text = app.appLabel
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Palette.TEXT_PRIMARY)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            },
        )
        if (!app.appLabel.equals(app.packageName, ignoreCase = false)) {
            nameCol.addView(
                TextView(this).apply {
                    text = app.packageName
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    setTextColor(Palette.TEXT_MUTED)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                },
            )
        }

        val riskBadge = TextView(this).apply {
            text = app.riskLabel
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(tone.text)
            background = pillDrawable(tone.bg, tone.border, 14)
            setPadding(dp(8), dp(3), dp(8), dp(3))
        }
        val chevron = TextView(this).apply {
            text = if (isExpanded) "▴" else "▾"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTextColor(Palette.TEXT_MUTED)
            setPadding(dp(8), 0, 0, 0)
        }
        headerRow.addView(nameCol)
        headerRow.addView(riskBadge)
        headerRow.addView(chevron)
        container.addView(headerRow)

        // 风险标签行
        if (app.riskTags.isNotEmpty()) {
            container.addView(
                TextView(this).apply {
                    text = app.riskTags.joinToString(" · ")
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(tone.text)
                    setPadding(0, dp(5), 0, 0)
                },
            )
        }

        // 简要指标行
        container.addView(
            TextView(this).apply {
                text = PrivacyAuditReportUiSpec.formatAppCompactMetrics(app, nowMs)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(0, dp(4), 0, 0)
            },
        )

        // 可展开的依据与权限明细区
        val detailContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = if (isExpanded) View.VISIBLE else View.GONE
            setPadding(0, dp(10), 0, 0)
        }
        if (isExpanded) {
            populateAppDetailViews(detailContainer, app, nowMs)
        }
        container.addView(detailContainer)

        container.isClickable = true
        container.isFocusable = true
        container.setOnClickListener {
            val nowExpanded = if (app.packageName in expandedPackages) {
                expandedPackages.remove(app.packageName)
                false
            } else {
                expandedPackages.add(app.packageName)
                true
            }
            chevron.text = if (nowExpanded) "▴" else "▾"
            if (nowExpanded) {
                if (detailContainer.childCount == 0) {
                    populateAppDetailViews(detailContainer, app, nowMs)
                }
                detailContainer.visibility = View.VISIBLE
            } else {
                detailContainer.visibility = View.GONE
            }
        }
        return container
    }

    private fun populateAppDetailViews(
        detailContainer: LinearLayout,
        app: PrivacyAppAuditSummary,
        nowMs: Long,
    ) {
        detailContainer.removeAllViews()
        val divider = View(this).apply {
            setBackgroundColor(Palette.BORDER_HAIRLINE)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1),
            ).apply {
                bottomMargin = dp(8)
            }
        }
        detailContainer.addView(divider)

        // 1. 判定依据
        detailContainer.addView(
            TextView(this).apply {
                text = "风险判定依据"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Palette.TEXT_PRIMARY)
                setPadding(0, 0, 0, dp(4))
            },
        )
        if (app.riskEvidences.isEmpty()) {
            detailContainer.addView(
                TextView(this).apply {
                    text = "• 未触发异常后台风险规则，窗口内均为常规前台敏感访问。"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setTextColor(Palette.TEXT_MUTED)
                    setPadding(0, 0, 0, dp(6))
                },
            )
        } else {
            app.riskEvidences.forEach { ev ->
                val evTone = riskToneColors(ev.level)
                detailContainer.addView(
                    TextView(this).apply {
                        text = "• [${ev.tag}] ${ev.reason}"
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                        setTextColor(Palette.TEXT_BODY)
                        setLineSpacing(dp(2).toFloat(), 1f)
                        background = pillDrawable(evTone.bg, evTone.border, 8)
                        setPadding(dp(8), dp(6), dp(8), dp(6))
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                        ).apply {
                            bottomMargin = dp(5)
                        }
                    },
                )
            }
        }

        // 2. 敏感权限明细
        detailContainer.addView(
            TextView(this).apply {
                text = "敏感操作明细（${app.ops.size} 项）"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Palette.TEXT_PRIMARY)
                setPadding(0, dp(4), 0, dp(4))
            },
        )
        app.ops.forEachIndexed { idx, op ->
            val opRow = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = pillDrawable(Palette.BG_SURFACE, Palette.BORDER_HAIRLINE, 8)
                setPadding(dp(9), dp(7), dp(9), dp(7))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    if (idx < app.ops.lastIndex) bottomMargin = dp(5)
                }
            }
            val opTop = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            opTop.addView(
                TextView(this).apply {
                    text = "${op.categoryLabel}  (${op.opName})"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(Palette.TEXT_PRIMARY)
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                },
            )
            if (op.accessedInBackground) {
                opTop.addView(
                    TextView(this).apply {
                        text = "后台"
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(Palette.WARN_TEXT)
                        background = pillDrawable(Palette.WARN_BG, Palette.WARN_BORDER, 8)
                        setPadding(dp(6), dp(2), dp(6), dp(2))
                    },
                )
            }
            opRow.addView(opTop)
            opRow.addView(
                TextView(this).apply {
                    text = PrivacyAuditReportUiSpec.formatOpDetailMeta(op, nowMs)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                    setTextColor(Palette.TEXT_MUTED)
                    setPadding(0, dp(3), 0, 0)
                },
            )
            detailContainer.addView(opRow)
        }
    }

    private fun buildCategoryRankingCard(
        report: PrivacyAuditReport,
        labelByPackage: Map<String, String>,
    ): LinearLayout {
        val card = createCard(title = "敏感权限类型排行")
        val ranking = report.categoryRanking
        if (ranking.isEmpty()) {
            card.addView(
                TextView(this).apply {
                    text = "暂无敏感权限类型统计数据。"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    setTextColor(Palette.TEXT_MUTED)
                },
            )
            return card
        }

        val maxMetric = ranking.maxOf { maxOf(it.backgroundAccessCount, it.totalAccessCount, 1) }
        ranking.forEachIndexed { idx, item ->
            card.addView(
                buildCategoryRankRow(
                    rank = idx + 1,
                    item = item,
                    maxMetric = maxMetric,
                    labelByPackage = labelByPackage,
                    hasBottomMargin = idx < ranking.lastIndex,
                ),
            )
        }
        return card
    }

    private fun buildCategoryRankRow(
        rank: Int,
        item: PrivacyCategoryRankingItem,
        maxMetric: Int,
        labelByPackage: Map<String, String>,
        hasBottomMargin: Boolean,
    ): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = pillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
            setPadding(dp(11), dp(9), dp(11), dp(9))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                if (hasBottomMargin) bottomMargin = dp(7)
            }
        }

        val top = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val rankBadge = TextView(this).apply {
            text = "#$rank"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(if (rank <= 3) Palette.BRAND_DARK else Palette.TEXT_MUTED)
            background = if (rank <= 3) {
                pillDrawable(Palette.BRAND_SOFT, Palette.BRAND_BORDER, 8)
            } else {
                pillDrawable(Palette.NEUTRAL_BG, Palette.NEUTRAL_BORDER, 8)
            }
            setPadding(dp(6), dp(2), dp(6), dp(2))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                marginEnd = dp(8)
            }
        }
        val title = TextView(this).apply {
            text = item.categoryLabel
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(Palette.TEXT_PRIMARY)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        top.addView(rankBadge)
        top.addView(title)
        row.addView(top)

        row.addView(
            TextView(this).apply {
                text = PrivacyAuditReportUiSpec.formatCategoryStats(item)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setTextColor(Palette.TEXT_BODY)
                setPadding(0, dp(4), 0, dp(5))
            },
        )

        // 简约占比条
        val ratio = (maxOf(item.backgroundAccessCount, item.totalAccessCount).toFloat() / maxMetric.toFloat())
            .coerceIn(0.06f, 1f)
        val barTrack = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = GradientDrawable().apply {
                setColor(Palette.NEUTRAL_BORDER)
                cornerRadius = dp(4).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(5))
        }
        val barFill = View(this).apply {
            background = GradientDrawable().apply {
                setColor(if (item.backgroundAccessCount > 0) Palette.BRAND else Palette.OK_DOT)
                cornerRadius = dp(4).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, ratio)
        }
        val barRemain = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, (1f - ratio).coerceAtLeast(0f))
        }
        barTrack.addView(barFill)
        barTrack.addView(barRemain)
        row.addView(barTrack)

        val topAppsText = PrivacyAuditReportUiSpec.formatCategoryTopApps(item, labelByPackage)
        if (topAppsText.isNotEmpty()) {
            row.addView(
                TextView(this).apply {
                    text = topAppsText
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    setTextColor(Palette.TEXT_MUTED)
                    maxLines = 2
                    ellipsize = TextUtils.TruncateAt.END
                    setPadding(0, dp(5), 0, 0)
                },
            )
        }
        return row
    }

    private fun buildTimelineCard(report: PrivacyAuditReport, nowMs: Long): LinearLayout {
        val total = report.recentTimeline.size
        val card = createCard(title = "最近访问时间线（共 $total 条）")
        if (total == 0) {
            card.addView(
                TextView(this).apply {
                    text = "统计窗口内暂无时间线记录。"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                    setTextColor(Palette.TEXT_MUTED)
                },
            )
            return card
        }

        val visibleEvents = if (showAllTimeline || total <= PrivacyAuditReportUiSpec.INITIAL_TIMELINE_LIMIT) {
            report.recentTimeline
        } else {
            report.recentTimeline.take(PrivacyAuditReportUiSpec.INITIAL_TIMELINE_LIMIT)
        }

        visibleEvents.forEachIndexed { idx, ev ->
            card.addView(buildTimelineEventRow(ev, nowMs, hasBottomMargin = idx < visibleEvents.lastIndex))
        }

        if (total > PrivacyAuditReportUiSpec.INITIAL_TIMELINE_LIMIT) {
            val toggleBtn = createSecondaryButton(
                if (showAllTimeline) {
                    "收起至最近 ${PrivacyAuditReportUiSpec.INITIAL_TIMELINE_LIMIT} 条"
                } else {
                    "展开全部时间线（共 $total 条）"
                },
            ) {
                showAllTimeline = !showAllTimeline
                renderReport(report)
            }.apply {
                (layoutParams as LinearLayout.LayoutParams).topMargin = dp(8)
            }
            card.addView(toggleBtn)
        }
        return card
    }

    private fun buildTimelineEventRow(
        event: PrivacyTimelineEvent,
        nowMs: Long,
        hasBottomMargin: Boolean,
    ): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.TOP
            background = pillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                if (hasBottomMargin) bottomMargin = dp(6)
            }
        }

        val dotColor = when {
            event.isRejected -> Palette.ERR_DOT
            event.isBackground -> Palette.WARN_DOT
            else -> Palette.OK_DOT
        }
        val dot = View(this).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(dotColor)
            }
            layoutParams = LinearLayout.LayoutParams(dp(8), dp(8)).apply {
                topMargin = dp(5)
                marginEnd = dp(9)
            }
        }

        val textCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val topLine = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        topLine.addView(
            TextView(this).apply {
                text = PrivacyAuditReportUiSpec.formatTimelineHeadline(event)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Palette.TEXT_PRIMARY)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(6)
                }
            },
        )
        topLine.addView(
            TextView(this).apply {
                text = PrivacyAuditReportUiSpec.formatTimestamp(event.timestampMs, nowMs)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                setTextColor(Palette.TEXT_MUTED)
            },
        )
        textCol.addView(topLine)
        textCol.addView(
            TextView(this).apply {
                text = PrivacyAuditReportUiSpec.formatTimelineSubline(event)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                setTextColor(if (event.isRejected) Palette.ERR_TEXT else if (event.isBackground) Palette.WARN_TEXT else Palette.TEXT_MUTED)
                setPadding(0, dp(2), 0, 0)
            },
        )

        row.addView(dot)
        row.addView(textCol)
        return row
    }

    private fun requestShizukuAuthorization() {
        awaitingShizukuReadyOnResume = true
        when (val res = ShizukuManager.requestPermission(this)) {
            ShizukuPermissionRequestResult.AlreadyGranted -> {
                awaitingShizukuReadyOnResume = false
                loadReport()
            }
            ShizukuPermissionRequestResult.Requested -> {
                showToast("已发起 Shizuku 授权弹窗，允许后将自动刷新")
            }
            is ShizukuPermissionRequestResult.ShouldOpenManager -> {
                showToast(res.message)
                openShizukuApp()
            }
            is ShizukuPermissionRequestResult.NotInstalled -> {
                showToast(res.message)
            }
            is ShizukuPermissionRequestResult.NotRunning -> {
                showToast(res.message)
            }
            is ShizukuPermissionRequestResult.Error -> {
                showToast(res.message)
            }
        }
    }

    private fun openShizukuApp() {
        awaitingShizukuReadyOnResume = true
        val launchIntent = packageManager.getLaunchIntentForPackage(ShizukuManager.SHIZUKU_MANAGER_PACKAGE)
        if (launchIntent != null) {
            runCatching { startActivity(launchIntent) }
                .onFailure { showToast("无法打开 Shizuku：${it.message}") }
        } else {
            showToast("未检测到 Shizuku 应用，请先安装并启动 Shizuku")
        }
    }

    private fun createKpiTile(
        value: String,
        label: String,
        valueColor: Int,
        addEndMargin: Boolean,
    ): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        background = pillDrawable(Palette.BG_SUBTLE, Palette.BORDER_HAIRLINE, 10)
        setPadding(dp(6), dp(9), dp(6), dp(9))
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            if (addEndMargin) marginEnd = dp(6)
        }
        addView(
            TextView(this@PrivacyAuditReportActivity).apply {
                text = value
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(valueColor)
            },
        )
        addView(
            TextView(this@PrivacyAuditReportActivity).apply {
                text = label
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                setTextColor(Palette.TEXT_MUTED)
                setPadding(0, dp(2), 0, 0)
            },
        )
    }

    private fun riskToneColors(riskLevel: String?): QuadTone = when (PrivacyAuditReportUiSpec.riskTone(riskLevel)) {
        RiskVisualTone.HIGH -> QuadTone(Palette.ERR_BG, Palette.ERR_BORDER, Palette.ERR_TEXT, Palette.ERR_DOT)
        RiskVisualTone.MEDIUM -> QuadTone(Palette.WARN_BG, Palette.WARN_BORDER, Palette.WARN_TEXT, Palette.WARN_DOT)
        RiskVisualTone.LOW -> QuadTone(Palette.BRAND_SOFT, Palette.BRAND_BORDER, Palette.BRAND_DARK, Palette.BRAND)
        RiskVisualTone.NORMAL -> QuadTone(Palette.OK_BG, Palette.OK_BORDER, Palette.OK_TEXT, Palette.OK_DOT)
    }

    private fun createCard(title: String?, accentStroke: Int = Palette.BORDER_HAIRLINE): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                setColor(Palette.BG_SURFACE)
                cornerRadius = dp(16).toFloat()
                setStroke(dp(1), accentStroke)
            }
            elevation = dp(1).toFloat()
            val p = dp(16)
            setPadding(p, p, p, p)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(12)
            }
        }
        if (!title.isNullOrBlank()) {
            card.addView(
                TextView(this).apply {
                    text = title
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(Palette.TEXT_PRIMARY)
                    setPadding(0, 0, 0, dp(10))
                },
            )
        }
        return card
    }

    private fun createPrimaryButton(label: String, onClick: () -> Unit): Button =
        createButton(label, Palette.BRAND, Palette.BRAND, Color.WHITE, Color.parseColor("#33FFFFFF"), onClick)

    private fun createSecondaryButton(label: String, onClick: () -> Unit): Button =
        createButton(label, Palette.BG_SUBTLE, Palette.BORDER_INPUT, Palette.TEXT_PRIMARY, Color.parseColor("#182563EB"), onClick)

    private fun createButton(
        label: String,
        bgColor: Int,
        strokeColor: Int,
        textColor: Int,
        rippleColor: Int,
        onClick: () -> Unit,
    ): Button = Button(this).apply {
        text = label
        isAllCaps = false
        gravity = Gravity.CENTER
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        setTypeface(null, Typeface.BOLD)
        setTextColor(textColor)
        stateListAnimator = null
        elevation = 0f
        minHeight = dp(42)
        minimumHeight = dp(42)
        setPadding(dp(12), dp(9), dp(12), dp(9))
        val shape = pillDrawable(bgColor, strokeColor, 10)
        background = RippleDrawable(ColorStateList.valueOf(rippleColor), shape, shape)
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(8)
        }
    }

    private fun pillDrawable(fillColor: Int, strokeColor: Int, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fillColor)
            cornerRadius = dp(radiusDp).toFloat()
            setStroke(dp(1), strokeColor)
        }

    private fun copyTextToClipboard(label: String, content: String, toastMsg: String) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText(label, content))
        showToast(toastMsg)
    }

    private fun showToast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics,
    ).toInt()
}
