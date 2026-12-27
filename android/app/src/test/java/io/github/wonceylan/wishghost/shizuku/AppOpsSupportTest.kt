package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.executor.AppOpsActionHandler
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.TimeZone

class AppOpsSupportTest {

    @Test
    fun `SensitiveAppOpsCatalog classifies all required sensitive categories and ignores benign ops`() {
        val cases = listOf(
            "android:fine_location" to SensitiveAppOpsCatalog.CATEGORY_LOCATION,
            "COARSE_LOCATION" to SensitiveAppOpsCatalog.CATEGORY_LOCATION,
            "READ_CLIPBOARD" to SensitiveAppOpsCatalog.CATEGORY_CLIPBOARD,
            "android:read_device_identifiers" to SensitiveAppOpsCatalog.CATEGORY_DEVICE_ID,
            "READ_PHONE_STATE" to SensitiveAppOpsCatalog.CATEGORY_DEVICE_ID,
            "READ_CONTACTS" to SensitiveAppOpsCatalog.CATEGORY_CONTACTS,
            "READ_CALL_LOG" to SensitiveAppOpsCatalog.CATEGORY_CONTACTS,
            "READ_SMS" to SensitiveAppOpsCatalog.CATEGORY_SMS,
            "RECEIVE_SMS" to SensitiveAppOpsCatalog.CATEGORY_SMS,
            "CAMERA" to SensitiveAppOpsCatalog.CATEGORY_CAMERA,
            "RECORD_AUDIO" to SensitiveAppOpsCatalog.CATEGORY_MICROPHONE,
            "GET_USAGE_STATS" to SensitiveAppOpsCatalog.CATEGORY_APP_LIST,
            "GET_INSTALLED_APPS" to SensitiveAppOpsCatalog.CATEGORY_APP_LIST,
        )
        for ((op, expectedCategory) in cases) {
            val classified = SensitiveAppOpsCatalog.classifyByName(op)
            assertNotNull("Expected classification for $op", classified)
            assertEquals("Unexpected category for $op", expectedCategory, classified!!.second)
        }

        listOf("VIBRATE", "WAKE_LOCK", "TOAST_WINDOW", "POST_NOTIFICATION", "RUN_IN_BACKGROUND").forEach { benign ->
            assertNull("Expected null for benign op $benign", SensitiveAppOpsCatalog.classifyByName(benign))
        }
    }

    @Test
    fun `AppOpsDumpParser parses modern and legacy dumpsys appops output within time window`() {
        val nowMs = 1_800_000_000_000L
        val dump = """
            Current AppOps Service state:
              Uid 10234:
                Package com.example.tracker:
                  FINE_LOCATION (allow):
                    access=[top-s:2026-12-15 22:00:00.000 (-10m0s), bg-s:2026-12-15 21:00:00.000 (-1h0m0s)]
                  READ_CLIPBOARD (allow):
                    access=[c-s:2026-12-15 20:00:00.000 (-2h0m0s)]
                  CAMERA (allow):
                    access=[top-s:2026-12-10 10:00:00.000 (-5d0h0m0s)]
                  VIBRATE (allow):
                    access=[bg-s:2026-12-15 22:05:00.000 (-5m0s)]
              Uid u0a301:
                Package com.example.chat:
                  RECORD_AUDIO: allow; time=+30m0s ago; duration=+5s
                  READ_CONTACTS: allow; bgTime=+3h0m0s ago
            Clients:
              Package com.ignored.section:
                FINE_LOCATION (allow):
                  access=[bg-s:2026-12-15 22:05:00.000 (-1m0s)]
        """.trimIndent()

        val records = AppOpsDumpParser.parseDumpsysAppOps(
            output = dump,
            nowMs = nowMs,
            hours = 24,
            packageFilter = null,
            timeZone = TimeZone.getTimeZone("UTC"),
        )

        // 应包含 tracker(FINE_LOCATION, READ_CLIPBOARD) 与 chat(RECORD_AUDIO, READ_CONTACTS)
        // 排除超窗的 CAMERA (-5d)、非敏感 VIBRATE、以及 Clients: 段落之后的内容
        assertEquals(4, records.size)
        val fineLoc = records.first { it.packageName == "com.example.tracker" && it.opName == "FINE_LOCATION" }
        assertEquals(10234, fineLoc.uid)
        assertEquals(nowMs - 600_000L, fineLoc.lastForegroundMs)
        assertEquals(nowMs - 3_600_000L, fineLoc.lastBackgroundMs)
        assertEquals(nowMs - 600_000L, fineLoc.lastAccessMs)

        val clip = records.first { it.packageName == "com.example.tracker" && it.opName == "READ_CLIPBOARD" }
        assertEquals(nowMs - 7_200_000L, clip.lastBackgroundMs)

        val chatContacts = records.first { it.packageName == "com.example.chat" && it.opName == "READ_CONTACTS" }
        assertEquals(10301, chatContacts.uid)
        assertEquals(nowMs - 10_800_000L, chatContacts.lastBackgroundMs)

        // 按 packageFilter 过滤
        val filtered = AppOpsDumpParser.parseDumpsysAppOps(
            output = dump,
            nowMs = nowMs,
            hours = 24,
            packageFilter = "com.example.chat",
        )
        assertEquals(2, filtered.size)
        assertTrue(filtered.all { it.packageName == "com.example.chat" })
    }

    @Test
    fun `AppOpsDumpParser parses cmd appops query-op and get output`() {
        val nowMs = 1_800_000_000_000L
        val queryOpOut = """
            com.example.alpha
            com.example.beta
            com.example.alpha
        """.trimIndent()
        assertEquals(
            listOf("com.example.alpha", "com.example.beta"),
            AppOpsDumpParser.parseCmdQueryOpPackages(queryOpOut),
        )

        val getOut = """
            READ_CLIPBOARD: allow; time=+20m0s ago; bgTime=+1h15m0s ago
            READ_DEVICE_IDENTIFIERS: allow; time=+48h0m0s ago
            WAKE_LOCK: allow; time=+1m0s ago
        """.trimIndent()
        val parsed = AppOpsDumpParser.parseCmdAppOpsGet(
            packageName = "com.example.alpha",
            output = getOut,
            nowMs = nowMs,
            hours = 24,
            uid = 10555,
        )
        assertEquals(1, parsed.size)
        assertEquals("READ_CLIPBOARD", parsed[0].opName)
        assertEquals(10555, parsed[0].uid)
        assertEquals(nowMs - 4_500_000L, parsed[0].lastBackgroundMs)
    }

    @Test
    fun `AppOpsReportBuilder aggregates per-app background count and latest timestamps`() {
        val nowMs = 1_800_000_000_000L
        val records = listOf(
            RawAppOpRecord(
                packageName = "com.example.fgonly",
                uid = 10101,
                opName = "CAMERA",
                category = SensitiveAppOpsCatalog.CATEGORY_CAMERA,
                mode = "allow",
                lastAccessMs = nowMs - 10_000L,
                lastForegroundMs = nowMs - 10_000L,
                lastBackgroundMs = 0L,
            ),
            RawAppOpRecord(
                packageName = "com.example.bgheavy",
                uid = 10102,
                opName = "FINE_LOCATION",
                category = SensitiveAppOpsCatalog.CATEGORY_LOCATION,
                mode = "allow",
                lastAccessMs = nowMs - 60_000L,
                lastForegroundMs = 0L,
                lastBackgroundMs = nowMs - 60_000L,
            ),
            RawAppOpRecord(
                packageName = "com.example.bgheavy",
                uid = 10102,
                opName = "READ_CLIPBOARD",
                category = SensitiveAppOpsCatalog.CATEGORY_CLIPBOARD,
                mode = "allow",
                lastAccessMs = nowMs - 30_000L,
                lastForegroundMs = 0L,
                lastBackgroundMs = nowMs - 30_000L,
            ),
            // 超过 24 小时窗口的记录应被剔除
            RawAppOpRecord(
                packageName = "com.example.old",
                uid = 10103,
                opName = "READ_SMS",
                category = SensitiveAppOpsCatalog.CATEGORY_SMS,
                mode = "allow",
                lastAccessMs = nowMs - 30L * 3_600_000L,
                lastForegroundMs = 0L,
                lastBackgroundMs = nowMs - 30L * 3_600_000L,
            ),
        )

        val reportJson = AppOpsReportBuilder.buildJsonReport(
            records = records,
            packageFilter = null,
            hours = 24,
            nowMs = nowMs,
            source = "hidden_api",
        )
        val root = Json.parseToJsonElement(reportJson) as JsonObject
        assertEquals(24, (root["hours"] as JsonPrimitive).intOrNull)
        assertEquals("hidden_api", (root["source"] as JsonPrimitive).content)
        assertEquals(2, (root["app_count"] as JsonPrimitive).intOrNull)
        assertEquals(2, (root["total_background_count"] as JsonPrimitive).intOrNull)

        val apps = root["apps"]!!.jsonArray
        val firstApp = apps[0].jsonObject
        assertEquals("com.example.bgheavy", (firstApp["package_name"] as JsonPrimitive).content)
        assertEquals(2, (firstApp["background_count"] as JsonPrimitive).intOrNull)
        assertEquals(nowMs - 30_000L, (firstApp["last_access_ms"] as JsonPrimitive).longOrNull)
        assertEquals(nowMs - 30_000L, (firstApp["last_background_ms"] as JsonPrimitive).longOrNull)

        val secondApp = apps[1].jsonObject
        assertEquals("com.example.fgonly", (secondApp["package_name"] as JsonPrimitive).content)
        assertEquals(0, (secondApp["background_count"] as JsonPrimitive).intOrNull)
        assertEquals(false, (secondApp["ops"]!!.jsonArray[0].jsonObject["background"] as JsonPrimitive).booleanOrNull)
    }

    @Test
    fun `AppOpsActionHandler applies default hours 24, validates params, and produces audit summary`() {
        var lastPkg: String? = "unset"
        var lastHours = -1
        val fakeOps = object : ShizukuAppOpsOperations {
            override fun queryAppOps(packageName: String?, hours: Int): ShizukuOperationResult<String> {
                lastPkg = packageName
                lastHours = hours
                return ShizukuOperationResult.Success(
                    """{"hours":$hours,"source":"hidden_api","app_count":1,"total_background_count":3,"apps":[]}""",
                )
            }
        }

        // 默认参数：hours=24, package_name=null
        val defaultRes = AppOpsActionHandler.execute(JsonObject(emptyMap()), fakeOps)
        assertTrue(defaultRes.ok)
        assertEquals(ErrorCodes.OK, defaultRes.code)
        assertNull(lastPkg)
        assertEquals(24, lastHours)
        assertTrue(defaultRes.auditSummary.contains("hours=24"))
        assertTrue(defaultRes.auditSummary.contains("pkg=all"))
        assertTrue(defaultRes.auditSummary.contains("bg_total=3"))

        // 指定 package_name 与 hours
        val customRes = AppOpsActionHandler.execute(
            buildJsonObject {
                put("package_name", "com.ss.android.ugc.aweme")
                put("hours", 12)
            },
            fakeOps,
        )
        assertTrue(customRes.ok)
        assertEquals("com.ss.android.ugc.aweme", lastPkg)
        assertEquals(12, lastHours)
        assertTrue(customRes.auditSummary.contains("pkg=com.ss.android.ugc.aweme"))

        // 非法参数校验
        val invalidCases = listOf(
            buildJsonObject { put("hours", 0) },
            buildJsonObject { put("hours", -5) },
            buildJsonObject { put("hours", "24") },
            buildJsonObject { put("package_name", "   ") },
            buildJsonObject { put("package_name", "com.bad package") },
            buildJsonObject { put("package_name", 123) },
        )
        for (bad in invalidCases) {
            val out = AppOpsActionHandler.execute(bad, fakeOps)
            assertFalse(out.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, out.code)
        }
    }

    @Test
    fun `AppOpsDumpParser parses Android 11-15 attribution Access lines and ignores Reject lines`() {
        val nowMs = 1_800_000_000_000L
        val dump = """
            Current AppOps Service state:
              Uid u0a307:
                state=cch
                  COARSE_LOCATION: mode=ignore
                  FINE_LOCATION: mode=ignore
                Package com.tencent.mobileqq:
                  COARSE_LOCATION (allow): 
                    null=[
                      Access: [top-s] 2026-12-15 21:00:00.000 (-2h0m0s)
                    ]
                  FINE_LOCATION (allow): 
                    null=[
                      Access: [top-s] 2026-12-05 04:59:55.584 (-10d18h38m23s318ms)
                      Reject: [bg-s]2026-12-15 22:50:00.000 (-10m0s)
                    ]
                  READ_CLIPBOARD (allow): 
                    null=[
                      Access: [cch-s] 2026-12-15 22:30:00.000 (-30m0s)
                    ]
                  WAKE_LOCK (ignore): 
                    null=[
                      Access: [bg-s] 2026-12-15 22:55:00.000 (-5m0s)
                    ]
        """.trimIndent()

        val records = AppOpsDumpParser.parseDumpsysAppOps(
            output = dump,
            nowMs = nowMs,
            hours = 24,
            packageFilter = "com.tencent.mobileqq",
            timeZone = TimeZone.getTimeZone("UTC"),
        )

        assertEquals(2, records.size)
        val coarse = records.first { it.opName == "COARSE_LOCATION" }
        assertEquals(10307, coarse.uid)
        assertEquals(nowMs - 7_200_000L, coarse.lastForegroundMs)
        assertEquals(0L, coarse.lastBackgroundMs)

        val clip = records.first { it.opName == "READ_CLIPBOARD" }
        assertEquals(nowMs - 1_800_000L, clip.lastBackgroundMs)
        assertEquals(nowMs - 1_800_000L, clip.lastAccessMs)
    }

    @Test
    fun `AndroidAppOpsReader single-package uses getOpsForPackage, filters time window, and falls back safely`() {
        val nowMs = 1_800_000_000_000L
        data class FakeEntry(
            val opName: String,
            val category: String,
            val mode: String,
            val lastAccessMs: Long,
            val lastFgMs: Long,
            val lastBgMs: Long,
        )
        data class FakePkgOps(
            val pkg: String?,
            val uid: Int,
            val entries: List<FakeEntry>,
        )

        val qqOps = FakePkgOps(
            pkg = "com.tencent.mobileqq",
            uid = 10307,
            entries = listOf(
                FakeEntry("COARSE_LOCATION", SensitiveAppOpsCatalog.CATEGORY_LOCATION, "allow", nowMs - 60_000L, nowMs - 60_000L, 0L),
                FakeEntry("READ_CLIPBOARD", SensitiveAppOpsCatalog.CATEGORY_CLIPBOARD, "allow", nowMs - 120_000L, 0L, nowMs - 120_000L),
                // 超出 24h 时间窗
                FakeEntry("CAMERA", SensitiveAppOpsCatalog.CATEGORY_CAMERA, "allow", nowMs - 48L * 3_600_000L, nowMs - 48L * 3_600_000L, 0L),
            ),
        )
        val otherOps = FakePkgOps(
            pkg = "com.example.other",
            uid = 10400,
            entries = listOf(
                FakeEntry("RECORD_AUDIO", SensitiveAppOpsCatalog.CATEGORY_MICROPHONE, "allow", nowMs - 30_000L, 0L, nowMs - 30_000L),
            ),
        )

        var getOpsForPackageCalls = 0
        var getPackagesForOpsCalls = 0
        var throwOnBatchGetOps = false
        var returnEmptyFromGetOpsForPkg = false
        var resolvedUidOverride = 10307

        val fakeClient = object : HiddenApiAppOpsClient {
            override fun getService(): Any = Any()
            override fun resolveSensitiveOpCodes(): Map<Int, Pair<String, String>> = mapOf(
                0 to ("COARSE_LOCATION" to SensitiveAppOpsCatalog.CATEGORY_LOCATION),
                29 to ("READ_CLIPBOARD" to SensitiveAppOpsCatalog.CATEGORY_CLIPBOARD),
                26 to ("CAMERA" to SensitiveAppOpsCatalog.CATEGORY_CAMERA),
                27 to ("RECORD_AUDIO" to SensitiveAppOpsCatalog.CATEGORY_MICROPHONE),
                51 to ("READ_PHONE_STATE" to SensitiveAppOpsCatalog.CATEGORY_DEVICE_ID),
                56 to ("BODY_SENSORS" to SensitiveAppOpsCatalog.CATEGORY_SENSORS),
                4 to ("READ_CONTACTS" to SensitiveAppOpsCatalog.CATEGORY_CONTACTS),
                14 to ("READ_SMS" to SensitiveAppOpsCatalog.CATEGORY_SMS),
                43 to ("GET_USAGE_STATS" to SensitiveAppOpsCatalog.CATEGORY_APP_LIST),
            )
            override fun resolveOpFlagsAll(): Int = 31
            override fun resolveUidStateBackground(): Int = 600
            override fun resolveUidStateCached(): Int = 700
            override fun resolvePackageUid(packageName: String): Int = resolvedUidOverride
            override fun getPackagesForOps(service: Any, ops: IntArray?): List<Any> {
                getPackagesForOpsCalls++
                return listOf(qqOps, otherOps)
            }
            override fun getOpsForPackage(service: Any, uid: Int, packageName: String, ops: IntArray?): List<Any>? {
                getOpsForPackageCalls++
                if (throwOnBatchGetOps && ops != null && ops.size > 8) {
                    throw IllegalArgumentException("unsupported op in batch")
                }
                if (returnEmptyFromGetOpsForPkg) return emptyList()
                return if (uid == 10307 && packageName == "com.tencent.mobileqq") listOf(qqOps) else emptyList()
            }
            override fun readPackageOpsName(pkgOps: Any): String? = (pkgOps as FakePkgOps).pkg
            override fun readPackageOpsUid(pkgOps: Any): Int = (pkgOps as FakePkgOps).uid
            override fun readPackageOpsEntries(pkgOps: Any): List<Any> = (pkgOps as FakePkgOps).entries
            override fun parseOpEntry(
                pkgName: String,
                uid: Int,
                entry: Any,
                opCodeMap: Map<Int, Pair<String, String>>,
                opFlagsAll: Int,
                uidStateBackground: Int,
                uidStateCached: Int,
            ): RawAppOpRecord {
                val e = entry as FakeEntry
                return RawAppOpRecord(pkgName, uid, e.opName, e.category, e.mode, e.lastAccessMs, e.lastFgMs, e.lastBgMs)
            }
        }

        val reader = AndroidAppOpsReader(nowMsProvider = { nowMs }, hiddenApiClient = fakeClient)

        // 1. 单包查询正常命中 getOpsForPackage，返回窗口内 2 条敏感 op（过滤超窗 CAMERA），不走 getPackagesForOps
        val singleJson = reader.queryAppOps("com.tencent.mobileqq", 24)
        val singleRoot = Json.parseToJsonElement(singleJson) as JsonObject
        assertEquals(1, (singleRoot["app_count"] as JsonPrimitive).intOrNull)
        assertEquals(1, (singleRoot["total_background_count"] as JsonPrimitive).intOrNull)
        assertEquals("hidden_api", (singleRoot["source"] as JsonPrimitive).content)
        val qqApp = singleRoot["apps"]!!.jsonArray[0].jsonObject
        assertEquals("com.tencent.mobileqq", (qqApp["package_name"] as JsonPrimitive).content)
        assertEquals(2, qqApp["ops"]!!.jsonArray.size)
        assertTrue(getOpsForPackageCalls >= 1)
        assertEquals(0, getPackagesForOpsCalls)

        // 2. getOpsForPackage 批量 ops 抛异常时自动分片重试成功
        throwOnBatchGetOps = true
        val chunkedJson = reader.queryAppOps("com.tencent.mobileqq", 24)
        val chunkedRoot = Json.parseToJsonElement(chunkedJson) as JsonObject
        assertEquals(1, (chunkedRoot["app_count"] as JsonPrimitive).intOrNull)
        assertEquals(0, getPackagesForOpsCalls)
        throwOnBatchGetOps = false

        // 3. getOpsForPackage 返回空列表（或 uid=-1）时兜底回退到 getPackagesForOps 并过滤目标包
        returnEmptyFromGetOpsForPkg = true
        val fallbackJson = reader.queryAppOps("com.tencent.mobileqq", 24)
        val fallbackRoot = Json.parseToJsonElement(fallbackJson) as JsonObject
        assertEquals(1, (fallbackRoot["app_count"] as JsonPrimitive).intOrNull)
        assertEquals(1, getPackagesForOpsCalls)
        returnEmptyFromGetOpsForPkg = false

        // 4. 全量路径不回归：返回全部 2 个应用
        val allJson = reader.queryAppOps(null, 24)
        val allRoot = Json.parseToJsonElement(allJson) as JsonObject
        assertEquals(2, (allRoot["app_count"] as JsonPrimitive).intOrNull)
        assertEquals(2, (allRoot["total_background_count"] as JsonPrimitive).intOrNull)
    }

    @Test
    fun `AndroidAppOpsReader fallback path enforces 20s total deadline across dumpsys and cmd appops`() {
        val nowMs = 1_800_000_000_000L
        var monoMs = 100_000L
        val invokedCommands = mutableListOf<Pair<List<String>, Long>>()

        val failingHiddenClient = object : HiddenApiAppOpsClient {
            override fun getService(): Any? = null
            override fun resolveSensitiveOpCodes(): Map<Int, Pair<String, String>> = emptyMap()
            override fun resolveOpFlagsAll(): Int = 31
            override fun resolveUidStateBackground(): Int = 600
            override fun resolveUidStateCached(): Int = 700
            override fun resolvePackageUid(packageName: String): Int = -1
            override fun getPackagesForOps(service: Any, ops: IntArray?): List<Any> = emptyList()
            override fun getOpsForPackage(service: Any, uid: Int, packageName: String, ops: IntArray?): List<Any>? = null
            override fun readPackageOpsName(pkgOps: Any): String? = null
            override fun readPackageOpsUid(pkgOps: Any): Int = -1
            override fun readPackageOpsEntries(pkgOps: Any): List<Any> = emptyList()
            override fun parseOpEntry(
                pkgName: String,
                uid: Int,
                entry: Any,
                opCodeMap: Map<Int, Pair<String, String>>,
                opFlagsAll: Int,
                uidStateBackground: Int,
                uidStateCached: Int,
            ): RawAppOpRecord? = null
        }

        assertEquals(20_000L, AndroidAppOpsReader.FALLBACK_TOTAL_DEADLINE_MS)

        // 1. dumpsys 消耗 15s 失败，cmd appops query-op 共享剩余 5s 预算并在 20s 到达时立即中止，绝不跑完 12+60 个命令
        val reader = AndroidAppOpsReader(
            nowMsProvider = { nowMs },
            hiddenApiClient = failingHiddenClient,
            monotonicNowMsProvider = { monoMs },
            shellCommandRunner = { cmd, timeoutMs ->
                invokedCommands.add(cmd to timeoutMs)
                when {
                    cmd == listOf("dumpsys", "appops") -> {
                        monoMs += 15_000L
                        ShellCommandOutput(exitCode = -1, stdout = "", timedOut = true)
                    }
                    cmd.take(3) == listOf("cmd", "appops", "query-op") -> {
                        monoMs += 3_000L
                        ShellCommandOutput(exitCode = 0, stdout = "com.example.tracker\n", timedOut = false)
                    }
                    else -> {
                        monoMs += 3_000L
                        ShellCommandOutput(exitCode = 0, stdout = "", timedOut = false)
                    }
                }
            },
        )

        var thrown: Throwable? = null
        try {
            reader.queryAppOps(packageName = null, hours = 24)
        } catch (t: Throwable) {
            thrown = t
        }
        assertNotNull("Expected fallback timeout exception after 20s total deadline", thrown)
        assertTrue(
            "Expected ERR_RELAY_TIMEOUT in message, actual=${thrown?.message}",
            thrown?.message?.startsWith("${ErrorCodes.ERR_RELAY_TIMEOUT}:") == true,
        )
        // 验证：1) dumpsys 拿到 10s 单次上限；2) 第 1 次 query-op 被裁剪到剩余 5s；3) 第 2 次 query-op 被裁剪到剩余 2s；4) 第 3 次不再执行
        assertEquals(3, invokedCommands.size)
        assertEquals(listOf("dumpsys", "appops"), invokedCommands[0].first)
        assertEquals(10_000L, invokedCommands[0].second)
        assertEquals(5_000L, invokedCommands[1].second)
        assertEquals(2_000L, invokedCommands[2].second)

        // 2. ShizukuStatusResolver 将该超时异常映射为 ERR_RELAY_TIMEOUT
        val (mappedFailure, isInactive) = ShizukuStatusResolver.mapServiceThrowable(
            err = thrown!!,
            actionName = "queryAppOps",
            statusBeforeCall = ShizukuStatus.READY,
            statusAfterCall = ShizukuStatus.READY,
        )
        assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, mappedFailure.code)
        assertFalse(isInactive)

        // 3. dumpsys 单独耗尽全部 20s 预算时，绝不进入 cmd appops 回退阶段
        invokedCommands.clear()
        val dumpsysOnlyTimeoutReader = AndroidAppOpsReader(
            nowMsProvider = { nowMs },
            hiddenApiClient = failingHiddenClient,
            monotonicNowMsProvider = { monoMs },
            shellCommandRunner = { cmd, timeoutMs ->
                invokedCommands.add(cmd to timeoutMs)
                monoMs += 20_000L
                ShellCommandOutput(exitCode = -1, stdout = "", timedOut = true)
            },
        )
        var thrownDumpsys: Throwable? = null
        try {
            dumpsysOnlyTimeoutReader.queryAppOps(packageName = null, hours = 24)
        } catch (t: Throwable) {
            thrownDumpsys = t
        }
        assertNotNull(thrownDumpsys)
        assertTrue(thrownDumpsys?.message?.startsWith("${ErrorCodes.ERR_RELAY_TIMEOUT}:") == true)
        assertEquals(1, invokedCommands.size)
    }

    @Test
    fun `AndroidAppOpsReader single-package with zero in-window records does not fall back to full scan and enforces hidden API deadline`() {
        val nowMs = 1_800_000_000_000L
        var monoMs = 50_000L
        var getPackagesForOpsCalls = 0

        data class StubPkgOps(val pkg: String, val uid: Int, val lastAccessMs: Long)

        // Case 1: Single package found by getOpsForPackage, but its only record is older than 24h -> must return 0 apps without calling getPackagesForOps!
        val staleClient = object : HiddenApiAppOpsClient {
            override fun getService(): Any = Any()
            override fun resolveSensitiveOpCodes(): Map<Int, Pair<String, String>> =
                mapOf(0 to ("COARSE_LOCATION" to SensitiveAppOpsCatalog.CATEGORY_LOCATION))
            override fun resolveOpFlagsAll(): Int = 31
            override fun resolveUidStateBackground(): Int = 600
            override fun resolveUidStateCached(): Int = 700
            override fun resolvePackageUid(packageName: String): Int = 10307
            override fun getPackagesForOps(service: Any, ops: IntArray?): List<Any> {
                getPackagesForOpsCalls++
                return emptyList()
            }
            override fun getOpsForPackage(service: Any, uid: Int, packageName: String, ops: IntArray?): List<Any> =
                listOf(StubPkgOps(packageName, uid, nowMs - 72L * 3_600_000L))
            override fun readPackageOpsName(pkgOps: Any): String = (pkgOps as StubPkgOps).pkg
            override fun readPackageOpsUid(pkgOps: Any): Int = (pkgOps as StubPkgOps).uid
            override fun readPackageOpsEntries(pkgOps: Any): List<Any> = listOf(pkgOps)
            override fun parseOpEntry(
                pkgName: String,
                uid: Int,
                entry: Any,
                opCodeMap: Map<Int, Pair<String, String>>,
                opFlagsAll: Int,
                uidStateBackground: Int,
                uidStateCached: Int,
            ): RawAppOpRecord {
                val s = entry as StubPkgOps
                return RawAppOpRecord(pkgName, uid, "COARSE_LOCATION", SensitiveAppOpsCatalog.CATEGORY_LOCATION, "allow", s.lastAccessMs, s.lastAccessMs, 0L)
            }
        }

        val reader1 = AndroidAppOpsReader(
            nowMsProvider = { nowMs },
            hiddenApiClient = staleClient,
            monotonicNowMsProvider = { monoMs },
        )
        val outJson = reader1.queryAppOps("com.tencent.mobileqq", 24)
        val outRoot = Json.parseToJsonElement(outJson) as JsonObject
        assertEquals(0, (outRoot["app_count"] as JsonPrimitive).intOrNull)
        assertEquals("hidden_api", (outRoot["source"] as JsonPrimitive).content)
        assertEquals(0, getPackagesForOpsCalls)

        // Case 2: Slow hidden API exceeding unified 20s deadline aborts immediately with ERR_RELAY_TIMEOUT without falling back to dumpsys
        var shellCalls = 0
        val slowHiddenClient = object : HiddenApiAppOpsClient by staleClient {
            override fun getPackagesForOps(service: Any, ops: IntArray?): List<Any> {
                monoMs += 25_000L
                return listOf(StubPkgOps("com.a", 10001, nowMs - 1_000L))
            }
        }
        val reader2 = AndroidAppOpsReader(
            nowMsProvider = { nowMs },
            hiddenApiClient = slowHiddenClient,
            monotonicNowMsProvider = { monoMs },
            shellCommandRunner = { _, _ ->
                shellCalls++
                ShellCommandOutput(0, "")
            },
        )
        var deadlineErr: Throwable? = null
        try {
            reader2.queryAppOps(null, 24)
        } catch (t: Throwable) {
            deadlineErr = t
        }
        assertNotNull(deadlineErr)
        assertTrue(deadlineErr?.message?.startsWith("${ErrorCodes.ERR_RELAY_TIMEOUT}:") == true)
        assertEquals(0, shellCalls)
    }
}
