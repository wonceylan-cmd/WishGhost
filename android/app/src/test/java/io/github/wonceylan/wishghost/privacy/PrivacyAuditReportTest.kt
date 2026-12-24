package io.github.wonceylan.wishghost.privacy

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.AppOpsDumpParser
import io.github.wonceylan.wishghost.shizuku.AppOpsReportBuilder
import io.github.wonceylan.wishghost.shizuku.SensitiveAppOpsCatalog
import io.github.wonceylan.wishghost.shizuku.ShizukuAppOpsOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.TimeZone

class PrivacyAuditReportTest {

    private val nowMs = 1_800_000_000_000L
    private val windowStartMs = nowMs - 24L * 3_600_000L

    @Test
    fun `category and mode classification covers all required sensitive ops including call log and notification listener`() {
        val cases = listOf(
            Triple("READ_CLIPBOARD", "clipboard", PrivacySensitiveCategory.CLIPBOARD),
            Triple("FINE_LOCATION", "location", PrivacySensitiveCategory.LOCATION),
            Triple("READ_DEVICE_IDENTIFIERS", "device_id", PrivacySensitiveCategory.DEVICE_ID),
            Triple("CAMERA", "camera", PrivacySensitiveCategory.CAMERA),
            Triple("RECORD_AUDIO", "microphone", PrivacySensitiveCategory.MICROPHONE),
            Triple("READ_CONTACTS", "contacts", PrivacySensitiveCategory.CONTACTS),
            // 通话记录在底层 AppOpsCatalog 中归入 contacts，隐私审计层需独立拆分为 CALL_LOG
            Triple("READ_CALL_LOG", "contacts", PrivacySensitiveCategory.CALL_LOG),
            Triple("WRITE_CALL_LOG", null, PrivacySensitiveCategory.CALL_LOG),
            Triple("READ_SMS", "sms", PrivacySensitiveCategory.SMS),
            Triple("ACCESS_NOTIFICATIONS", "notification_listener", PrivacySensitiveCategory.NOTIFICATION_LISTENER),
            Triple("android:access_notifications", null, PrivacySensitiveCategory.NOTIFICATION_LISTENER),
            Triple("RECEIVE_SENSITIVE_NOTIFICATIONS", null, PrivacySensitiveCategory.NOTIFICATION_LISTENER),
        )
        for ((op, rawCat, expected) in cases) {
            assertEquals("Failed for $op", expected, PrivacySensitiveCategory.classify(op, rawCat))
        }

        // SensitiveAppOpsCatalog 也应识别通知监听且继续忽略 POST_NOTIFICATION
        assertEquals(
            "ACCESS_NOTIFICATIONS" to SensitiveAppOpsCatalog.CATEGORY_NOTIFICATION_LISTENER,
            SensitiveAppOpsCatalog.classifyByName("android:access_notifications"),
        )
        assertNull(SensitiveAppOpsCatalog.classifyByName("POST_NOTIFICATION"))

        // 模式归一化
        assertEquals(PrivacyOpMode.ALLOW, PrivacyOpMode.fromRaw("allow"))
        assertEquals(PrivacyOpMode.ALLOW, PrivacyOpMode.fromRaw("ALLOWED"))
        assertEquals(PrivacyOpMode.FOREGROUND, PrivacyOpMode.fromRaw("foreground"))
        assertEquals(PrivacyOpMode.IGNORE, PrivacyOpMode.fromRaw("ignore"))
        assertEquals(PrivacyOpMode.DENY, PrivacyOpMode.fromRaw("errored"))
        assertEquals(PrivacyOpMode.DENY, PrivacyOpMode.fromRaw("deny"))
        assertEquals(PrivacyOpMode.DEFAULT, PrivacyOpMode.fromRaw("default"))
        assertEquals(PrivacyOpMode.UNKNOWN, PrivacyOpMode.fromRaw("weird_mode"))
        assertEquals(PrivacyOpMode.UNKNOWN, PrivacyOpMode.fromRaw(null))
    }

    @Test
    fun `aggregation merges duplicate ops, preserves reject counts, ranks categories, and orders timeline`() {
        val envelope = PrivacyAuditQueryEnvelope(
            hours = 24,
            queryTimeMs = nowMs,
            windowStartMs = windowStartMs,
            source = "hidden_api",
            records = listOf(
                // 同一包同一操作重复上报：应合并最大时间与累加次数，模式取最新时间戳记录
                PrivacyAppOpInput(
                    packageName = "com.tracker.silent",
                    uid = 10201,
                    opName = "READ_CLIPBOARD",
                    rawCategory = "clipboard",
                    mode = "allow",
                    lastAccessMs = nowMs - 120_000L,
                    lastBackgroundMs = nowMs - 120_000L,
                    accessCount = 2,
                    backgroundAccessCount = 2,
                ),
                PrivacyAppOpInput(
                    packageName = "com.tracker.silent",
                    uid = 10201,
                    opName = "READ_CLIPBOARD",
                    rawCategory = "clipboard",
                    mode = "ignore",
                    lastAccessMs = nowMs - 30_000L,
                    lastBackgroundMs = nowMs - 30_000L,
                    lastRejectMs = nowMs - 10_000L,
                    rejectCount = 3,
                    accessCount = 4,
                    backgroundAccessCount = 4,
                ),
                PrivacyAppOpInput(
                    packageName = "com.tracker.silent",
                    uid = 10201,
                    opName = "FINE_LOCATION",
                    rawCategory = "location",
                    mode = "allow",
                    lastAccessMs = nowMs - 60_000L,
                    lastBackgroundMs = nowMs - 60_000L,
                    accessCount = 1,
                    backgroundAccessCount = 1,
                ),
                // 正常前台应用：只在前台使用相机和通话记录
                PrivacyAppOpInput(
                    packageName = "com.dialer.normal",
                    uid = 10202,
                    opName = "READ_CALL_LOG",
                    rawCategory = "contacts",
                    mode = "allow",
                    lastAccessMs = nowMs - 45_000L,
                    lastForegroundMs = nowMs - 45_000L,
                ),
                PrivacyAppOpInput(
                    packageName = "com.dialer.normal",
                    uid = 10202,
                    opName = "CAMERA",
                    rawCategory = "camera",
                    mode = "foreground",
                    lastAccessMs = nowMs - 20_000L,
                    lastForegroundMs = nowMs - 20_000L,
                ),
                // 超窗旧记录：应被过滤
                PrivacyAppOpInput(
                    packageName = "com.stale.app",
                    uid = 10203,
                    opName = "READ_SMS",
                    rawCategory = "sms",
                    mode = "allow",
                    lastAccessMs = windowStartMs - 1_000L,
                    lastBackgroundMs = windowStartMs - 1_000L,
                ),
            ),
        )

        val report = PrivacyAuditReportGenerator.generate(
            envelope = envelope,
            options = PrivacyAuditOptions(
                appLabelResolver = { pkg ->
                    when (pkg) {
                        "com.tracker.silent" -> "静默追踪器"
                        "com.dialer.normal" -> "电话助手"
                        else -> null
                    }
                },
            ),
        )

        // 总览校验
        assertEquals(2, report.overview.totalApps)
        assertEquals(1, report.overview.highRiskApps)
        assertEquals(0, report.overview.mediumRiskApps)
        assertEquals(0, report.overview.lowRiskApps)
        assertEquals(1, report.overview.normalApps)
        assertEquals(1, report.overview.appsWithBackgroundAccess)
        assertEquals(4, report.overview.totalSensitiveOps)
        assertEquals(7, report.overview.totalBackgroundAccessCount)
        assertEquals(3, report.overview.totalRejectCount)
        assertEquals(listOf("com.tracker.silent"), report.overview.topRiskPackages)
        assertEquals("clipboard", report.overview.topCategory)
        assertTrue(report.overview.headline.contains("2 个应用"))
        assertTrue(report.overview.headline.contains("1 个高风险"))

        // 应用明细排序：高风险应用排第一
        assertEquals(2, report.apps.size)
        val tracker = report.apps[0]
        assertEquals("com.tracker.silent", tracker.packageName)
        assertEquals("静默追踪器", tracker.appLabel)
        assertEquals("high", tracker.riskLevel)
        assertFalse(tracker.hasForegroundUsage)
        assertEquals(2, tracker.totalOpsCount)
        assertEquals(7, tracker.backgroundAccessCount)
        assertEquals(3, tracker.totalRejectCount)
        assertEquals(nowMs - 30_000L, tracker.lastAccessMs)
        assertEquals(nowMs - 10_000L, tracker.lastRejectMs)
        assertEquals(mapOf("ignore" to 1, "allow" to 1), tracker.modeCounts)

        val mergedClip = tracker.ops.first { it.opName == "READ_CLIPBOARD" }
        assertEquals("ignore", mergedClip.mode)
        assertEquals("忽略", mergedClip.modeLabel)
        assertEquals(6, mergedClip.accessCount)
        assertEquals(6, mergedClip.backgroundAccessCount)
        assertEquals(3, mergedClip.rejectCount)
        assertEquals(nowMs - 30_000L, mergedClip.lastAccessMs)

        val dialer = report.apps[1]
        assertEquals("com.dialer.normal", dialer.packageName)
        assertEquals("normal", dialer.riskLevel)
        assertTrue(dialer.hasForegroundUsage)
        assertTrue(dialer.categories.contains("call_log"))
        assertFalse(dialer.categories.contains("contacts"))

        // 敏感类型排行：clipboard 后台 6 次排第一，location 后台 1 次排第二
        assertEquals("clipboard", report.categoryRanking[0].category)
        assertEquals(6, report.categoryRanking[0].backgroundAccessCount)
        assertEquals(3, report.categoryRanking[0].totalRejectCount)
        assertEquals("location", report.categoryRanking[1].category)

        // 最近访问时间线按时间戳降序（最新的是 -10s 的被拒事件，其次 -20s CAMERA，其次 -30s READ_CLIPBOARD）
        assertTrue(report.recentTimeline.size >= 5)
        assertEquals(nowMs - 10_000L, report.recentTimeline[0].timestampMs)
        assertTrue(report.recentTimeline[0].isRejected)
        assertEquals(nowMs - 20_000L, report.recentTimeline[1].timestampMs)
        assertEquals("CAMERA", report.recentTimeline[1].opName)
        assertEquals(nowMs - 30_000L, report.recentTimeline[2].timestampMs)
        assertEquals("READ_CLIPBOARD", report.recentTimeline[2].opName)

        // JSON 序列化可供包2 UI 与大脑端共用
        val jsonObj = report.toJsonObject()
        assertEquals(1, (jsonObj["schema_version"] as JsonPrimitive).intOrNull)
        assertEquals(2, jsonObj["apps"]!!.jsonArray.size)
        assertEquals(4, jsonObj["category_ranking"]!!.jsonArray.size)
        val decoded = Json.decodeFromString<PrivacyAuditReport>(report.toJsonString())
        assertEquals(report, decoded)
    }

    @Test
    fun `risk classifier rules produce explainable levels, tags, and evidences without black-box scoring`() {
        // 1. 无前台读剪贴板 -> HIGH
        val silentClipboard = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "READ_CLIPBOARD",
                    category = PrivacySensitiveCategory.CLIPBOARD,
                    bgCount = 1,
                    accessedInBg = true,
                ),
            ),
            hasForegroundUsage = false,
        )
        assertEquals(PrivacyRiskLevel.HIGH, silentClipboard.level)
        assertTrue(silentClipboard.tags.contains("无前台读剪贴板"))
        assertTrue(silentClipboard.evidences.any { it.ruleId == PrivacyRiskRuleId.SILENT_BACKGROUND_CLIPBOARD.wireValue })

        // 2. 无前台后台定位 -> HIGH
        val silentLocation = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "FINE_LOCATION",
                    category = PrivacySensitiveCategory.LOCATION,
                    bgCount = 1,
                    accessedInBg = true,
                ),
            ),
            hasForegroundUsage = false,
        )
        assertEquals(PrivacyRiskLevel.HIGH, silentLocation.level)
        assertTrue(silentLocation.tags.contains("无前台后台定位"))
        assertTrue(silentLocation.evidences.any { it.ruleId == PrivacyRiskRuleId.SILENT_BACKGROUND_LOCATION.wireValue })

        // 3. 无前台后台录音 -> HIGH
        val silentMic = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "RECORD_AUDIO",
                    category = PrivacySensitiveCategory.MICROPHONE,
                    bgCount = 1,
                    accessedInBg = true,
                ),
            ),
            hasForegroundUsage = false,
        )
        assertEquals(PrivacyRiskLevel.HIGH, silentMic.level)
        assertTrue(silentMic.evidences.any { it.ruleId == PrivacyRiskRuleId.SILENT_BACKGROUND_CAPTURE.wireValue })

        // 4. 无前台通知监听 -> HIGH
        val silentNotif = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "ACCESS_NOTIFICATIONS",
                    category = PrivacySensitiveCategory.NOTIFICATION_LISTENER,
                    bgCount = 1,
                    accessedInBg = true,
                ),
            ),
            hasForegroundUsage = false,
        )
        assertEquals(PrivacyRiskLevel.HIGH, silentNotif.level)
        assertTrue(silentNotif.evidences.any { it.ruleId == PrivacyRiskRuleId.SILENT_BACKGROUND_PERSONAL_DATA.wireValue })

        // 5. 有前台使用记录但后台读剪贴板（低频 1 次）-> MEDIUM（不误报“无前台读剪贴板”）
        val fgWithSingleBgClipboard = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "READ_CLIPBOARD",
                    category = PrivacySensitiveCategory.CLIPBOARD,
                    bgCount = 1,
                    accessedInBg = true,
                    accessedInFg = true,
                ),
            ),
            hasForegroundUsage = true,
        )
        assertEquals(PrivacyRiskLevel.MEDIUM, fgWithSingleBgClipboard.level)
        assertFalse(fgWithSingleBgClipboard.evidences.any { it.ruleId == PrivacyRiskRuleId.SILENT_BACKGROUND_CLIPBOARD.wireValue })
        assertTrue(fgWithSingleBgClipboard.evidences.any { it.ruleId == PrivacyRiskRuleId.BACKGROUND_HIGH_SENSITIVITY_ACCESS.wireValue })

        // 6. 有前台使用记录但高频后台访问（>=5次）-> HIGH
        val highFreqBg = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "COARSE_LOCATION",
                    category = PrivacySensitiveCategory.LOCATION,
                    bgCount = 6,
                    accessedInBg = true,
                    accessedInFg = true,
                ),
            ),
            hasForegroundUsage = true,
        )
        assertEquals(PrivacyRiskLevel.HIGH, highFreqBg.level)
        assertTrue(highFreqBg.tags.contains("高频后台敏感访问"))
        assertTrue(highFreqBg.evidences.any { it.ruleId == PrivacyRiskRuleId.HIGH_FREQ_BACKGROUND_ACCESS.wireValue })

        // 7. 后台读取设备标识 -> MEDIUM
        val bgDeviceId = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "READ_DEVICE_IDENTIFIERS",
                    category = PrivacySensitiveCategory.DEVICE_ID,
                    bgCount = 1,
                    accessedInBg = true,
                    accessedInFg = true,
                ),
            ),
            hasForegroundUsage = true,
        )
        assertEquals(PrivacyRiskLevel.MEDIUM, bgDeviceId.level)
        assertTrue(bgDeviceId.tags.contains("后台读设备标识"))

        // 8. 多次访问被系统拒绝（>=3次）-> MEDIUM；偶发 1 次 -> LOW
        val repeatedReject = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "READ_CONTACTS",
                    category = PrivacySensitiveCategory.CONTACTS,
                    mode = PrivacyOpMode.DENY,
                    rejectCount = 4,
                    lastRejectMs = nowMs - 5_000L,
                    accessedInFg = true,
                ),
            ),
            hasForegroundUsage = true,
        )
        assertEquals(PrivacyRiskLevel.MEDIUM, repeatedReject.level)
        assertTrue(repeatedReject.tags.contains("多次访问被拦截"))

        val singleReject = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "READ_CONTACTS",
                    category = PrivacySensitiveCategory.CONTACTS,
                    mode = PrivacyOpMode.IGNORE,
                    rejectCount = 1,
                    lastRejectMs = nowMs - 5_000L,
                    accessedInFg = true,
                ),
            ),
            hasForegroundUsage = true,
        )
        assertEquals(PrivacyRiskLevel.LOW, singleReject.level)
        assertTrue(singleReject.tags.contains("存在被拒访问"))

        // 9. 仅后台常规敏感访问（应用列表）-> LOW
        val standardBg = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "GET_USAGE_STATS",
                    category = PrivacySensitiveCategory.APP_LIST,
                    bgCount = 1,
                    accessedInBg = true,
                    accessedInFg = false,
                ),
            ),
            hasForegroundUsage = false,
        )
        assertEquals(PrivacyRiskLevel.LOW, standardBg.level)
        assertTrue(standardBg.tags.contains("后台常规敏感访问"))

        // 10. 仅前台正常使用，无后台无拒绝 -> NORMAL
        val normalFg = PrivacyRiskClassifier.evaluate(
            ops = listOf(
                makeOp(
                    opName = "CAMERA",
                    category = PrivacySensitiveCategory.CAMERA,
                    accessedInFg = true,
                    accessedInBg = false,
                ),
            ),
            hasForegroundUsage = true,
        )
        assertEquals(PrivacyRiskLevel.NORMAL, normalFg.level)
        assertTrue(normalFg.tags.isEmpty())
        assertTrue(normalFg.evidences.isEmpty())
    }

    @Test
    fun `empty data produces valid report with zero counts and readable headline`() {
        val emptyJson = """{"hours":24,"query_time_ms":$nowMs,"window_start_ms":$windowStartMs,"source":"hidden_api","app_count":0,"apps":[]}"""
        val report = PrivacyAuditReportGenerator.generateFromAppOpsJson(emptyJson)

        assertEquals(0, report.overview.totalApps)
        assertEquals(0, report.overview.highRiskApps)
        assertEquals(0, report.overview.totalSensitiveOps)
        assertNull(report.overview.topCategory)
        assertTrue(report.apps.isEmpty())
        assertTrue(report.categoryRanking.isEmpty())
        assertTrue(report.recentTimeline.isEmpty())
        assertTrue(report.warnings.isEmpty())
        assertTrue(report.overview.headline.contains("未发现敏感权限访问记录"))

        // null 与空字符串输入也应安全降级并附带 warning
        val blankReport = PrivacyAuditReportGenerator.generateFromAppOpsJson("   ", fallbackNowMs = nowMs)
        assertEquals(0, blankReport.overview.totalApps)
        assertTrue(blankReport.warnings.isNotEmpty())
        assertEquals(nowMs, blankReport.queryTimeMs)
    }

    @Test
    fun `malformed and adversarial inputs degrade safely with warnings and never throw`() {
        // 1. 截断非法 JSON
        val broken = PrivacyAuditReportGenerator.generateFromAppOpsJson("{not-valid-json", fallbackNowMs = nowMs)
        assertEquals(0, broken.overview.totalApps)
        assertTrue(broken.warnings.any { it.contains("JSON") })

        // 2. 非对象 JSON（数组）
        val arrayRoot = PrivacyAuditReportGenerator.generateFromAppOpsJson("[1,2,3]", fallbackNowMs = nowMs)
        assertEquals(0, arrayRoot.overview.totalApps)
        assertTrue(arrayRoot.warnings.isNotEmpty())

        // 3. 混合脏数据：负数 hours、脏节点、空包名、空 op、负时间戳与负次数、正常记录夹杂其中
        val dirtyJson = """
            {
              "hours": -10,
              "query_time_ms": $nowMs,
              "source": "",
              "apps": [
                "not_an_object",
                {"package_name": "   ", "ops": [{"op": "CAMERA", "last_access_ms": ${nowMs - 1000}}]},
                {
                  "package_name": "com.valid.app",
                  "uid": 10999,
                  "ops": [
                    "bad_op_elem",
                    {"op": "  ", "last_access_ms": ${nowMs - 1000}},
                    {
                      "op": "android:read_clipboard",
                      "mode": "errored",
                      "last_access_ms": ${nowMs - 5000},
                      "last_background_ms": ${nowMs - 5000},
                      "last_reject_ms": -999,
                      "reject_count": -5,
                      "background": true
                    }
                  ]
                }
              ]
            }
        """.trimIndent()

        val dirtyReport = PrivacyAuditReportGenerator.generateFromAppOpsJson(
            rawJson = dirtyJson,
            options = PrivacyAuditOptions(
                appLabelResolver = { throw IllegalStateException("PackageManager crashed") },
            ),
        )
        assertEquals(24, dirtyReport.hours)
        assertEquals("unknown", dirtyReport.source)
        assertEquals(1, dirtyReport.apps.size)
        val app = dirtyReport.apps[0]
        assertEquals("com.valid.app", app.packageName)
        // appLabelResolver 抛异常时安全回退为包名
        assertEquals("com.valid.app", app.appLabel)
        assertEquals("high", app.riskLevel)
        assertEquals("deny", app.ops[0].mode)
        assertEquals(0, app.ops[0].rejectCount)
        assertEquals(0L, app.ops[0].lastRejectMs)
        assertTrue(dirtyReport.warnings.size >= 3)

        // 4. apps 字段类型错误（非数组）
        val badAppsType = PrivacyAuditReportGenerator.generateFromAppOpsJson("""{"hours":12,"apps":"oops"}""")
        assertEquals(12, badAppsType.hours)
        assertEquals(0, badAppsType.apps.size)
        assertTrue(badAppsType.warnings.any { it.contains("apps") })
    }

    @Test
    fun `end-to-end pipeline from dumpsys appops with Reject and ACCESS_NOTIFICATIONS to structured audit report`() {
        val dump = """
            Current AppOps Service state:
              Uid u0a401:
                Package com.spy.listener:
                  ACCESS_NOTIFICATIONS (allow):
                    null=[
                      Access: [bg-s] 2026-12-24 14:40:00.000 (-15m0s)
                      Access: [cch-s] 2026-12-24 14:50:00.000 (-5m0s)
                    ]
                  READ_CLIPBOARD (ignore):
                    null=[
                      Access: [bg-s] 2026-12-24 14:30:00.000 (-25m0s)
                      Reject: [bg-s] 2026-12-24 14:52:00.000 (-3m0s)
                      Reject: [cch-s] 2026-12-24 14:53:00.000 (-2m0s)
                      Reject: [bg-s] 2026-12-24 14:54:00.000 (-1m0s)
                    ]
              Uid u0a402:
                Package com.camera.good:
                  CAMERA (allow):
                    null=[
                      Access: [top-s] 2026-12-24 14:45:00.000 (-10m0s)
                    ]
        """.trimIndent()

        val rawRecords = AppOpsDumpParser.parseDumpsysAppOps(
            output = dump,
            nowMs = nowMs,
            hours = 24,
            packageFilter = null,
            timeZone = TimeZone.getTimeZone("UTC"),
        )
        assertEquals(3, rawRecords.size)
        val clipRaw = rawRecords.first { it.opName == "READ_CLIPBOARD" }
        assertEquals(3, clipRaw.rejectCount)
        assertEquals(nowMs - 60_000L, clipRaw.lastRejectMs)

        val appOpsJson = AppOpsReportBuilder.buildJsonReport(
            records = rawRecords,
            packageFilter = null,
            hours = 24,
            nowMs = nowMs,
            source = "dumpsys_appops",
        )

        val report = PrivacyAuditReportGenerator.generateFromAppOpsJson(appOpsJson)
        assertEquals("dumpsys_appops", report.source)
        assertEquals(2, report.overview.totalApps)
        assertEquals(1, report.overview.highRiskApps)
        assertEquals(1, report.overview.normalApps)
        assertEquals(3, report.overview.totalRejectCount)

        val spy = report.apps[0]
        assertEquals("com.spy.listener", spy.packageName)
        assertEquals("high", spy.riskLevel)
        assertTrue(spy.categories.contains("notification_listener"))
        assertTrue(spy.categories.contains("clipboard"))
        assertTrue(spy.riskEvidences.any { it.ruleId == PrivacyRiskRuleId.SILENT_BACKGROUND_CLIPBOARD.wireValue })
        assertTrue(spy.riskEvidences.any { it.ruleId == PrivacyRiskRuleId.SILENT_BACKGROUND_PERSONAL_DATA.wireValue })
        assertTrue(spy.riskEvidences.any { it.ruleId == PrivacyRiskRuleId.REPEATED_REJECTED_ACCESS.wireValue })
    }

    @Test
    fun `AppOpsPrivacyAuditRepository reuses full appops query channel and propagates failures`() {
        var capturedPkg: String? = "unset"
        var capturedHours = -1
        val fakeOps = object : ShizukuAppOpsOperations {
            override fun queryAppOps(packageName: String?, hours: Int): ShizukuOperationResult<String> {
                capturedPkg = packageName
                capturedHours = hours
                return ShizukuOperationResult.Success(
                    """
                    {
                      "hours": $hours,
                      "query_time_ms": $nowMs,
                      "window_start_ms": $windowStartMs,
                      "source": "hidden_api",
                      "app_count": 2,
                      "apps": [
                        {
                          "package_name": "com.alpha.app",
                          "uid": 10001,
                          "ops": [
                            {"op": "READ_CLIPBOARD", "category": "clipboard", "mode": "allow", "last_access_ms": ${nowMs - 10_000L}, "last_background_ms": ${nowMs - 10_000L}, "background": true}
                          ]
                        },
                        {
                          "package_name": "com.beta.app",
                          "uid": 10002,
                          "ops": [
                            {"op": "CAMERA", "category": "camera", "mode": "allow", "last_access_ms": ${nowMs - 20_000L}, "last_foreground_ms": ${nowMs - 20_000L}, "background": false}
                          ]
                        }
                      ]
                    }
                    """.trimIndent(),
                )
            }
        }

        val repo = AppOpsPrivacyAuditRepository(appOpsOps = fakeOps, nowMsProvider = { nowMs })

        // 全量拉取（packageName 必须为 null），即使客户端指定 packageFilter 也在纯函数层过滤
        val filteredRes = repo.loadAuditReport(
            hours = 48,
            options = PrivacyAuditOptions(packageFilter = "com.alpha.app"),
        )
        assertTrue(filteredRes is PrivacyAuditLoadResult.Success)
        assertNull(capturedPkg)
        assertEquals(48, capturedHours)
        val report = (filteredRes as PrivacyAuditLoadResult.Success).report
        assertEquals(1, report.apps.size)
        assertEquals("com.alpha.app", report.apps[0].packageName)

        // 非法 hours 参数拦截
        val badHours = repo.loadAuditReport(hours = 0)
        assertTrue(badHours is PrivacyAuditLoadResult.Failure)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, (badHours as PrivacyAuditLoadResult.Failure).code)

        // Shizuku 未就绪透传失败
        val failingOps = object : ShizukuAppOpsOperations {
            override fun queryAppOps(packageName: String?, hours: Int): ShizukuOperationResult<String> =
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = "Shizuku 未运行",
                    status = ShizukuStatus.NOT_RUNNING,
                )
        }
        val failedRes = AppOpsPrivacyAuditRepository(failingOps).loadAuditReport(hours = 24)
        assertTrue(failedRes is PrivacyAuditLoadResult.Failure)
        val fail = failedRes as PrivacyAuditLoadResult.Failure
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, fail.code)
        assertEquals(ShizukuStatus.NOT_RUNNING, fail.shizukuStatus)
    }

    private fun makeOp(
        opName: String,
        category: PrivacySensitiveCategory,
        mode: PrivacyOpMode = PrivacyOpMode.ALLOW,
        bgCount: Int = 0,
        rejectCount: Int = 0,
        lastRejectMs: Long = 0L,
        accessedInBg: Boolean = false,
        accessedInFg: Boolean = false,
    ): PrivacyAppOpDetail {
        val lastAccess = if (accessedInBg || accessedInFg) nowMs - 10_000L else 0L
        return PrivacyAppOpDetail(
            opName = opName,
            category = category.wireValue,
            categoryLabel = category.labelZh,
            mode = mode.wireValue,
            modeLabel = mode.labelZh,
            lastAccessMs = lastAccess,
            lastForegroundMs = if (accessedInFg) lastAccess else 0L,
            lastBackgroundMs = if (accessedInBg) lastAccess else 0L,
            lastRejectMs = lastRejectMs,
            accessCount = maxOf(bgCount, if (lastAccess > 0L) 1 else 0),
            backgroundAccessCount = bgCount,
            rejectCount = rejectCount,
            accessedInBackground = accessedInBg,
            accessedInForeground = accessedInFg,
        )
    }
}
