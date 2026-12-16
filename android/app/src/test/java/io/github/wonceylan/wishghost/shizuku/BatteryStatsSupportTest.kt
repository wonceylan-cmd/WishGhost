package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.executor.BatteryStatsActionHandler
import io.github.wonceylan.wishghost.guard.ActionPolicy
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.PolicyDecision
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BatteryStatsSupportTest {

    private val sampleDump = """
        Battery History (0% used, 1024 used of 256KB):
          0 (9) RESET:TIME: 2026-12-16-08-00-00
          +1m00s000ms (2) 095 status=discharging

        Statistics since last charge:
          System starts: 0, currently on battery: true
          Estimated power use (mAh):
            Capacity: 5000, Computed drain: 400.0, actual drain: 380-420
            Screen: 120.0
            Uid u0a201: 100.0 ( cpu=60.0 wifi=40.0 )
            Uid u0a202: 40.0 ( cpu=30.0 radio=10.0 )
            Uid u0a203: 10.0 ( cpu=10.0 )

          u0a201:
            Package com.tencent.mm:
            Top for: 1h 30m 0s 0ms
            Background for: 20m 15s 500ms

          u0a202:
            Package com.xingin.xhs:
            Foreground for: 15m 0s 0ms

          u0a203:
            Package com.example.partial:
    """.trimIndent()

    private fun readFixture(resourcePath: String): String {
        val stream = requireNotNull(javaClass.classLoader?.getResourceAsStream(resourcePath)) {
            "Missing test fixture: $resourcePath"
        }
        return stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
    }

    @Test
    fun `parses batterystats dump into structured per-app summary without raw dump`() {
        val rawJson = BatteryStatsDumpParser.parseToJson(
            dumpOutput = sampleDump,
            packageFilter = null,
            topN = 10,
            nowMs = 1_700_000_000_000L,
        )

        // 绝不回传原始 dump 内容
        assertFalse(rawJson.contains("Battery History"))
        assertFalse(rawJson.contains("RESET:TIME"))

        val root = Json.parseToJsonElement(rawJson).jsonObject
        assertEquals("dumpsys_batterystats", root["source"]?.jsonPrimitive?.content)
        assertEquals(5000.0, root["battery_capacity_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(400.0, root["computed_drain_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(380.0, root["actual_drain_mah_min"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(420.0, root["actual_drain_mah_max"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(3, root["app_count"]?.jsonPrimitive?.intOrNull)

        val apps = root["apps"]!!.jsonArray
        assertEquals(3, apps.size)

        // 第一名：com.tencent.mm (100 mAh / 400 = 25.0%, fg=90m, bg=20m15.5s)
        val first = apps[0].jsonObject
        assertEquals("com.tencent.mm", first["package_name"]?.jsonPrimitive?.content)
        assertEquals(100.0, first["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(25.0, first["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(5_400_000L, first["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(1_215_500L, first["background_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(0, first["unavailable_fields"]!!.jsonArray.size)

        // 第二名：com.xingin.xhs (background_ms 缺失应明确为 null 并列入 unavailable_fields)
        val second = apps[1].jsonObject
        assertEquals("com.xingin.xhs", second["package_name"]?.jsonPrimitive?.content)
        assertEquals(40.0, second["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(10.0, second["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(900_000L, second["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertTrue(second["background_ms"] is JsonNull)
        val secondMissing = second["unavailable_fields"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(listOf("background_ms"), secondMissing)

        // 第三名：com.example.partial (前后台时长均缺失)
        val third = apps[2].jsonObject
        assertEquals("com.example.partial", third["package_name"]?.jsonPrimitive?.content)
        val thirdMissing = third["unavailable_fields"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(thirdMissing.containsAll(listOf("foreground_ms", "background_ms")))
    }

    @Test
    fun `parses AOSP 14 and ColorOS human-readable fixture with uppercase UID, Proc state, clone UID, and shared UIDs`() {
        val fixture = readFixture("fixtures/batterystats_aosp14_coloros_desensitized.txt")
        val uidPackages = mapOf(
            10210 to listOf("com.example.suite.core", "com.example.suite.plugin"),
            1000 to listOf("android", "com.android.settings", "com.oplus.battery"),
        )

        val rawJson = BatteryStatsDumpParser.parseToJson(
            dumpOutput = fixture,
            packageFilter = null,
            topN = 10,
            nowMs = 1_700_000_000_000L,
            uidPackageResolver = { uid -> uidPackages[uid].orEmpty() },
        )

        val root = Json.parseToJsonElement(rawJson).jsonObject
        assertEquals(5000.0, root["battery_capacity_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(620.5, root["computed_drain_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(590.0, root["actual_drain_mah_min"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(650.0, root["actual_drain_mah_max"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(7, root["app_count"]?.jsonPrimitive?.intOrNull)

        val apps = root["apps"]!!.jsonArray
        assertEquals(7, apps.size)

        // #1: u0a201 (com.tencent.mm) — Proc state Top(1h20m) + Foreground(5m) = 85m (5_100_000ms),
        // NO double-counting with Foreground activities or Process Foreground;
        // Background(35m15s500ms) + Foreground service(10m) = 45m15s500ms (2_715_500ms), Cached excluded
        val mm = apps[0].jsonObject
        assertEquals("com.tencent.mm", mm["package_name"]?.jsonPrimitive?.content)
        assertEquals(10201, mm["uid"]?.jsonPrimitive?.intOrNull)
        assertEquals(124.5, mm["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(20.06, mm["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(5_100_000L, mm["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(2_715_500L, mm["background_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(0, mm["unavailable_fields"]!!.jsonArray.size)

        // #2: u0a202 (com.example.reader) — inline package hint + compact duration 12m30s500ms + Foreground service 2m
        val reader = apps[1].jsonObject
        assertEquals("com.example.reader", reader["package_name"]?.jsonPrimitive?.content)
        assertEquals(86.25, reader["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(13.9, reader["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(2_700_000L, reader["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(870_500L, reader["background_ms"]?.jsonPrimitive?.longOrNull)

        // #3: u0a210 (shared UID) — Active for 40m - Foreground for 25m = 15m (900_000ms)
        val suite = apps[2].jsonObject
        assertEquals("com.example.suite.core", suite["package_name"]?.jsonPrimitive?.content)
        assertEquals(54.0, suite["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(1_500_000L, suite["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(900_000L, suite["background_ms"]?.jsonPrimitive?.longOrNull)
        val suitePkgs = suite["packages"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(suitePkgs.containsAll(listOf("com.example.suite.core", "com.example.suite.plugin")))

        // #4: UID 1000 (system shared UID)
        val sys = apps[3].jsonObject
        assertEquals(1000, sys["uid"]?.jsonPrimitive?.intOrNull)
        assertEquals(31.2, sys["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(12_600_000L, sys["background_ms"]?.jsonPrimitive?.longOrNull)
        val sysPkgs = sys["packages"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(sysPkgs.containsAll(listOf("android", "com.android.settings", "com.oplus.battery")))

        // #5: u999a201 (ColorOS App Cloner user 999)
        val clone = apps[4].jsonObject
        assertEquals(99_910_201, clone["uid"]?.jsonPrimitive?.intOrNull)
        assertEquals("u999a201", clone["uid_label"]?.jsonPrimitive?.content)
        assertEquals(18.75, clone["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(900_000L, clone["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(480_000L, clone["background_ms"]?.jsonPrimitive?.longOrNull)

        // #6: u0a206 (scientific notation 4.5e-1 = 0.45 mAh)
        val sci = apps[5].jsonObject
        assertEquals("com.example.sci", sci["package_name"]?.jsonPrimitive?.content)
        assertEquals(0.45, sci["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(60_000L, sci["background_ms"]?.jsonPrimitive?.longOrNull)

        // #7: u0a205 (<0.01 -> 0.0 mAh, Process fallback Foreground: 30s)
        val tiny = apps[6].jsonObject
        assertEquals("com.example.tiny", tiny["package_name"]?.jsonPrimitive?.content)
        assertEquals(0.0, tiny["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(30_000L, tiny["foreground_ms"]?.jsonPrimitive?.longOrNull)

        // Shared UID filtering by secondary package name must match u0a210
        val filteredJson = BatteryStatsDumpParser.parseToJson(
            dumpOutput = fixture,
            packageFilter = "com.example.suite.plugin",
            topN = 10,
            nowMs = 1_700_000_000_000L,
            uidPackageResolver = { uid -> uidPackages[uid].orEmpty() },
        )
        val filteredRoot = Json.parseToJsonElement(filteredJson).jsonObject
        assertEquals(1, filteredRoot["app_count"]?.jsonPrimitive?.intOrNull)
        val filteredApp = filteredRoot["apps"]!!.jsonArray[0].jsonObject
        assertEquals("com.example.suite.plugin", filteredApp["package_name"]?.jsonPrimitive?.content)
        assertEquals(54.0, filteredApp["power_mah"]?.jsonPrimitive?.doubleOrNull)
    }

    @Test
    fun `parses checkin CSV fixture preferring last-charge aggregation and resolving shared UIDs`() {
        val fixture = readFixture("fixtures/batterystats_checkin_desensitized.csv")
        assertTrue(BatteryStatsDumpParser.isCheckinFormat(fixture))

        val rawJson = BatteryStatsDumpParser.parseToJson(
            dumpOutput = fixture,
            packageFilter = null,
            topN = 10,
            nowMs = 1_700_000_000_000L,
            source = "dumpsys_batterystats_checkin",
            uidPackageResolver = { uid ->
                if (uid == 10210) listOf("com.example.shared.a", "com.example.shared.b") else emptyList()
            },
        )

        val root = Json.parseToJsonElement(rawJson).jsonObject
        assertEquals("dumpsys_batterystats_checkin", root["source"]?.jsonPrimitive?.content)
        assertEquals(5000.0, root["battery_capacity_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(500.0, root["computed_drain_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(480.0, root["actual_drain_mah_min"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(520.0, root["actual_drain_mah_max"]?.jsonPrimitive?.doubleOrNull)

        val apps = root["apps"]!!.jsonArray
        assertEquals(3, apps.size)

        // 10201: power=125.0 (ignores "c" row 999.0), percent=25.0%, fg=top(3600000)+fg(60000)=3660000, bg=fgSvc(300000)+bg(900000)=1200000
        val app1 = apps[0].jsonObject
        assertEquals("com.tencent.mm", app1["package_name"]?.jsonPrimitive?.content)
        assertEquals(125.0, app1["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(25.0, app1["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(3_660_000L, app1["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(1_200_000L, app1["background_ms"]?.jsonPrimitive?.longOrNull)

        // 10202: package inferred from pr "com.example.video:remote" -> "com.example.video", fg=1800000, bg(fgs)=600000
        val app2 = apps[1].jsonObject
        assertEquals("com.example.video", app2["package_name"]?.jsonPrimitive?.content)
        assertEquals(50.0, app2["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(10.0, app2["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(1_800_000L, app2["foreground_ms"]?.jsonPrimitive?.longOrNull)
        assertEquals(600_000L, app2["background_ms"]?.jsonPrimitive?.longOrNull)

        // 10210: shared UID with PM packages
        val app3 = apps[2].jsonObject
        assertEquals("com.example.shared.a", app3["package_name"]?.jsonPrimitive?.content)
        val app3Pkgs = app3["packages"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(listOf("com.example.shared.a", "com.example.shared.b"), app3Pkgs)
    }

    @Test
    fun `handles ColorOS custom section header, missing computed drain fallback, and zero-indent dump`() {
        val colorOsVariant = """
            Battery capacity: 5000 mAh
            Oplus power use (mAh):
            UID u0a301 (com.example.alpha): 60.0 mAh
            UID u0a302 (com.example.beta): 40.0 mAh
            u0a301:
              Background: 10m 0s 0ms
            u0a302:
              Foreground: 5m 0s 0ms
            Estimated power use (mAh):
              UID u0a301: 60.0
        """.trimIndent()

        val rawJson = BatteryStatsDumpParser.parseToJson(
            dumpOutput = colorOsVariant,
            packageFilter = null,
            topN = 5,
            nowMs = 1_700_000_000_000L,
        )

        val root = Json.parseToJsonElement(rawJson).jsonObject
        assertEquals(5000.0, root["battery_capacity_mah"]?.jsonPrimitive?.doubleOrNull)
        assertTrue(root["computed_drain_mah"] is JsonNull)

        val apps = root["apps"]!!.jsonArray
        assertEquals(2, apps.size)

        // Computed/actual drain 缺失时，非过滤模式按全部 UID 耗电之和 (60 + 40 = 100) 计算 power_percent；
        // 且第二个 Estimated power use 段落不重复累加 u0a301
        val alpha = apps[0].jsonObject
        assertEquals("com.example.alpha", alpha["package_name"]?.jsonPrimitive?.content)
        assertEquals(60.0, alpha["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(60.0, alpha["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(600_000L, alpha["background_ms"]?.jsonPrimitive?.longOrNull)

        val beta = apps[1].jsonObject
        assertEquals("com.example.beta", beta["package_name"]?.jsonPrimitive?.content)
        assertEquals(40.0, beta["power_mah"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(40.0, beta["power_percent"]?.jsonPrimitive?.doubleOrNull)
        assertEquals(300_000L, beta["foreground_ms"]?.jsonPrimitive?.longOrNull)
    }

    @Test
    fun `supports package filter and top_n truncation`() {
        val filteredJson = BatteryStatsDumpParser.parseToJson(
            dumpOutput = sampleDump,
            packageFilter = "com.xingin.xhs",
            topN = 10,
            nowMs = 1_700_000_000_000L,
        )
        val filteredRoot = Json.parseToJsonElement(filteredJson).jsonObject
        assertEquals(1, filteredRoot["app_count"]?.jsonPrimitive?.intOrNull)
        assertEquals("com.xingin.xhs", filteredRoot["apps"]!!.jsonArray[0].jsonObject["package_name"]?.jsonPrimitive?.content)

        val top1Json = BatteryStatsDumpParser.parseToJson(
            dumpOutput = sampleDump,
            packageFilter = null,
            topN = 1,
            nowMs = 1_700_000_000_000L,
        )
        val top1Root = Json.parseToJsonElement(top1Json).jsonObject
        assertEquals(1, top1Root["app_count"]?.jsonPrimitive?.intOrNull)
        assertEquals(3, top1Root["total_matched_apps"]?.jsonPrimitive?.intOrNull)
        assertEquals(true, top1Root["truncated"]?.jsonPrimitive?.content?.toBooleanStrictOrNull())
    }

    @Test
    fun `action policy allows battery_stats and handler validates params and shizuku status`() {
        val policy = ActionPolicy.evaluate(action = "battery.stats", remoteRequiresApproval = true, isPaused = false)
        assertTrue(policy is PolicyDecision.AllowReadOnly)
        assertFalse(policy.localRequiresApproval)

        val fakeOps = object : ShizukuBatteryStatsOperations {
            override fun queryBatteryStats(packageName: String?, topN: Int): ShizukuOperationResult<String> {
                return ShizukuOperationResult.Success(
                    BatteryStatsDumpParser.parseToJson(
                        dumpOutput = sampleDump,
                        packageFilter = packageName,
                        topN = topN,
                        nowMs = 1_700_000_000_000L,
                    ),
                )
            }
        }

        val okOutcome = BatteryStatsActionHandler.execute(
            params = buildJsonObject { put("top_n", 2) },
            batteryStatsOps = fakeOps,
        )
        assertTrue(okOutcome.ok)
        assertEquals(ErrorCodes.OK, okOutcome.code)
        assertEquals(2, (okOutcome.data["app_count"] as? JsonPrimitive)?.intOrNull)

        // 非法 top_n 拒绝
        val badTopN = BatteryStatsActionHandler.execute(
            params = buildJsonObject { put("top_n", 500) },
            batteryStatsOps = fakeOps,
        )
        assertFalse(badTopN.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badTopN.code)

        // Shizuku 未就绪时显式降级
        val inactiveOps = object : ShizukuBatteryStatsOperations {
            override fun queryBatteryStats(packageName: String?, topN: Int): ShizukuOperationResult<String> {
                return ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = "Shizuku 未运行",
                    status = ShizukuStatus.NOT_RUNNING,
                )
            }
        }
        val degraded = BatteryStatsActionHandler.execute(JsonObject(emptyMap()), inactiveOps)
        assertFalse(degraded.ok)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, degraded.code)
        assertNotNull(degraded.auditSummary)
    }
}
