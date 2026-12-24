package io.github.wonceylan.wishghost.privacy

import io.github.wonceylan.wishghost.executor.PrivacyAuditReportActionHandler
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.ShizukuAppOpsOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.ui.PrivacyAppFilter
import io.github.wonceylan.wishghost.ui.PrivacyAuditReportUiSpec
import io.github.wonceylan.wishghost.ui.RiskVisualTone
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.TimeZone

class PrivacyAuditActionAndUiSpecTest {

    private val nowMs = 1_800_000_000_000L

    private fun sampleAppOpsJson(): String = """
        {
          "hours": 24,
          "query_time_ms": $nowMs,
          "window_start_ms": ${nowMs - 24L * 3_600_000L},
          "source": "hidden_api",
          "truncated": false,
          "apps": [
            {
              "package_name": "com.stealth.reader",
              "uid": 10301,
              "ops": [
                {
                  "op": "READ_CLIPBOARD",
                  "category": "clipboard",
                  "mode": "allow",
                  "last_access_ms": ${nowMs - 30_000L},
                  "last_background_ms": ${nowMs - 30_000L},
                  "access_count": 3,
                  "background_access_count": 3
                }
              ]
            },
            {
              "package_name": "com.camera.clean",
              "uid": 10302,
              "ops": [
                {
                  "op": "CAMERA",
                  "category": "camera",
                  "mode": "foreground",
                  "last_access_ms": ${nowMs - 120_000L},
                  "last_foreground_ms": ${nowMs - 120_000L},
                  "access_count": 1
                }
              ]
            }
          ]
        }
    """.trimIndent()

    @Test
    fun `PrivacyAuditReportActionHandler returns schema_version 1 report JSON and resolves labels`() {
        var capturedPkg: String? = "not-called"
        var capturedHours = -1
        val fakeOps = object : ShizukuAppOpsOperations {
            override fun queryAppOps(packageName: String?, hours: Int): ShizukuOperationResult<String> {
                capturedPkg = packageName
                capturedHours = hours
                return ShizukuOperationResult.Success(sampleAppOpsJson())
            }
        }

        val outcome = PrivacyAuditReportActionHandler.execute(
            params = JsonObject(emptyMap()),
            appOpsOps = fakeOps,
            appLabelResolver = { pkg -> if (pkg == "com.stealth.reader") "隐匿剪贴板" else null },
            nowMsProvider = { nowMs },
        )

        assertTrue(outcome.ok)
        assertEquals(ErrorCodes.OK, outcome.code)
        assertEquals(null, capturedPkg)
        assertEquals(24, capturedHours)
        assertEquals(1, (outcome.data["schema_version"] as? JsonPrimitive)?.intOrNull)
        assertEquals(24, (outcome.data["hours"] as? JsonPrimitive)?.intOrNull)

        val overview = outcome.data["overview"]!!.jsonObject
        assertEquals(2, (overview["total_apps"] as? JsonPrimitive)?.intOrNull)
        assertEquals(1, (overview["high_risk_apps"] as? JsonPrimitive)?.intOrNull)
        assertTrue((overview["headline"] as? JsonPrimitive)?.contentOrNull.orEmpty().contains("1 个高风险"))

        val apps = outcome.data["apps"]!!.jsonArray
        assertEquals(2, apps.size)
        val topApp = apps[0].jsonObject
        assertEquals("com.stealth.reader", (topApp["package_name"] as? JsonPrimitive)?.contentOrNull)
        assertEquals("隐匿剪贴板", (topApp["app_label"] as? JsonPrimitive)?.contentOrNull)
        assertEquals("high", (topApp["risk_level"] as? JsonPrimitive)?.contentOrNull)

        assertTrue(outcome.auditSummary.contains("schema=v1"))
        assertTrue(outcome.auditSummary.contains("high=1"))
    }

    @Test
    fun `PrivacyAuditReportActionHandler supports package_name, hours, max_timeline_events and rejects invalid params`() {
        val fakeOps = object : ShizukuAppOpsOperations {
            override fun queryAppOps(packageName: String?, hours: Int): ShizukuOperationResult<String> {
                return ShizukuOperationResult.Success(sampleAppOpsJson())
            }
        }

        val filtered = PrivacyAuditReportActionHandler.execute(
            params = buildJsonObject {
                put("hours", 12)
                put("package_name", "com.camera.clean")
                put("max_timeline_events", 1)
            },
            appOpsOps = fakeOps,
            nowMsProvider = { nowMs },
        )
        assertTrue(filtered.ok)
        assertEquals(1, filtered.data["apps"]!!.jsonArray.size)
        assertEquals(1, filtered.data["recent_timeline"]!!.jsonArray.size)

        val invalidCases = listOf(
            buildJsonObject { put("hours", 0) },
            buildJsonObject { put("hours", 721) },
            buildJsonObject { put("hours", "24") },
            buildJsonObject { put("package_name", "   ") },
            buildJsonObject { put("package_name", "com.bad pkg") },
            buildJsonObject { put("max_timeline_events", 0) },
            buildJsonObject { put("max_timeline_events", 501) },
            buildJsonObject { put("max_timeline_events", "10") },
        )
        invalidCases.forEach { bad ->
            val out = PrivacyAuditReportActionHandler.execute(bad, fakeOps)
            assertFalse("Expected failure for $bad", out.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, out.code)
        }
    }

    @Test
    fun `PrivacyAuditReportActionHandler propagates Shizuku inactive failure`() {
        val fakeOps = object : ShizukuAppOpsOperations {
            override fun queryAppOps(packageName: String?, hours: Int): ShizukuOperationResult<String> {
                return ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = "Shizuku 未运行",
                    status = ShizukuStatus.NOT_RUNNING,
                )
            }
        }

        val outcome = PrivacyAuditReportActionHandler.execute(JsonObject(emptyMap()), fakeOps)
        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, outcome.code)
        assertTrue(outcome.auditSummary.contains("not_running"))
    }

    @Test
    fun `PrivacyAuditReportUiSpec covers filters, tones, Shizuku guidance, and formatting`() {
        val report = PrivacyAuditReportGenerator.generateFromAppOpsJson(
            rawJson = sampleAppOpsJson(),
            options = PrivacyAuditOptions(
                appLabelResolver = { pkg -> if (pkg == "com.stealth.reader") "隐匿剪贴板" else "系统相机" },
                generatedAtMs = nowMs,
            ),
            fallbackNowMs = nowMs,
        )

        assertEquals(2, PrivacyAuditReportUiSpec.filterApps(report.apps, PrivacyAppFilter.ALL).size)
        assertEquals(1, PrivacyAuditReportUiSpec.filterApps(report.apps, PrivacyAppFilter.HIGH_OR_MEDIUM).size)
        assertEquals(1, PrivacyAuditReportUiSpec.filterApps(report.apps, PrivacyAppFilter.BACKGROUND_ONLY).size)

        assertEquals(RiskVisualTone.HIGH, PrivacyAuditReportUiSpec.riskTone("high"))
        assertEquals(RiskVisualTone.MEDIUM, PrivacyAuditReportUiSpec.riskTone("medium"))
        assertEquals(RiskVisualTone.LOW, PrivacyAuditReportUiSpec.riskTone("low"))
        assertEquals(RiskVisualTone.NORMAL, PrivacyAuditReportUiSpec.riskTone("normal"))

        val notInstalled = PrivacyAuditReportUiSpec.buildShizukuGuidance(ShizukuStatus.NOT_INSTALLED)
        assertFalse(notInstalled.canRequestPermission)
        assertFalse(notInstalled.shouldOpenShizukuApp)
        assertTrue(notInstalled.bodyZh.contains("安装 Shizuku"))

        val notRunning = PrivacyAuditReportUiSpec.buildShizukuGuidance(ShizukuStatus.NOT_RUNNING)
        assertFalse(notRunning.canRequestPermission)
        assertTrue(notRunning.shouldOpenShizukuApp)

        val unauth = PrivacyAuditReportUiSpec.buildShizukuGuidance(ShizukuStatus.UNAUTHORIZED)
        assertTrue(unauth.canRequestPermission)
        assertEquals("立即授权 Shizuku", unauth.primaryButtonZh)

        val readyFail = PrivacyAuditReportUiSpec.buildShizukuGuidance(ShizukuStatus.READY, "timeout")
        assertTrue(readyFail.bodyZh.contains("timeout"))

        assertEquals("Shizuku AppOps", PrivacyAuditReportUiSpec.formatSourceLabel("hidden_api"))
        assertEquals("刚刚", PrivacyAuditReportUiSpec.formatTimestamp(nowMs - 20_000L, nowMs, TimeZone.getTimeZone("UTC")))
        assertEquals("5 分钟前", PrivacyAuditReportUiSpec.formatTimestamp(nowMs - 300_000L, nowMs, TimeZone.getTimeZone("UTC")))

        val highApp = report.apps.first()
        val compact = PrivacyAuditReportUiSpec.formatAppCompactMetrics(highApp, nowMs, TimeZone.getTimeZone("UTC"))
        assertTrue(compact.contains("后台 3 次"))
        assertTrue(compact.contains("敏感项 1"))

        val opMeta = PrivacyAuditReportUiSpec.formatOpDetailMeta(highApp.ops.first(), nowMs, TimeZone.getTimeZone("UTC"))
        assertTrue(opMeta.contains("状态：允许"))
        assertTrue(opMeta.contains("后台 3 次"))

        val labelMap = report.apps.associate { it.packageName to it.appLabel }
        val topApps = PrivacyAuditReportUiSpec.formatCategoryTopApps(report.categoryRanking.first(), labelMap)
        assertTrue(topApps.contains("隐匿剪贴板"))

        val ev = report.recentTimeline.first()
        assertTrue(PrivacyAuditReportUiSpec.formatTimelineHeadline(ev).contains("隐匿剪贴板"))
        assertTrue(PrivacyAuditReportUiSpec.formatTimelineSubline(ev).contains("后台访问"))
    }
}
