package io.github.wonceylan.wishghost.executor

import android.accessibilityservice.AccessibilityServiceInfo
import android.view.accessibility.AccessibilityEvent
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.AccessibilityProfileRuntimeSnapshot
import io.github.wonceylan.wishghost.service.AccessibilityServiceProfile
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReadOnlyActionHandlersTest {

    @Test
    fun `device_status includes app version, active accessibility profile, effective eventTypes=0 and flags`() {
        val effectiveEventTypes = 0
        val effectiveFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS

        val profileSnap = AccessibilityProfileRuntimeSnapshot(
            profile = AccessibilityServiceProfile.IDLE_LIGHT,
            expectedEventTypes = effectiveEventTypes,
            expectedFlags = effectiveFlags,
            expectedNotificationTimeoutMs = 500L,
            effectiveEventTypes = effectiveEventTypes,
            effectiveFlags = effectiveFlags,
            effectiveNotificationTimeoutMs = 500L,
            verified = true,
            updatedAtMs = 1_700_000_000_000L,
            cacheEnabled = false,
        )

        val outcome = DeviceStatusPayloadBuilder.buildOutcome(
            DeviceStatusSnapshot(
                batteryPercent = 82,
                charging = false,
                chargePlug = "none",
                networkType = "wifi",
                internetValidated = true,
                vpnActive = false,
                screenInteractive = true,
                mainDisplayInteractive = true,
                mainDisplayState = 2,
                mainDisplayStateName = "ON",
                displays = emptyList(),
                batteryOptimizationIgnored = true,
                accessibilityActive = true,
                accessibilityProfileSnapshot = profileSnap,
                notificationListenerJson = buildJsonObject { put("status", "ready") },
                notificationListenerWireValue = "ready",
                shizukuStatus = ShizukuStatus.READY,
                shizukuUserServiceBound = true,
                shizukuExpectedVersion = 1,
                shizukuHandshakeStatus = "matched",
                shizukuServiceVersion = 1,
                shizukuCapabilities = listOf("display"),
                shizukuError = null,
                dhizukuStatusWireValue = "inactive",
                dhizukuUserServiceBound = false,
                dhizukuUninstallBlocked = null,
                paused = false,
                connectionStateName = "CONNECTED",
                sdkInt = 35,
                deviceModel = "Xiaomi 14",
                appVersionName = "0.6.7",
                appVersionCode = 65L,
                currentTaskAction = "program.run",
                queueDepth = 2,
                virtualDisplays = listOf(5, 2),
                desiredProfile = AccessibilityServiceProfile.ACTIVE_FULL.name,
                profileObserverAlive = true,
            ),
        )

        assertTrue(outcome.ok)
        assertEquals(ErrorCodes.OK, outcome.code)
        assertEquals("0.6.7", (outcome.data["app_version_name"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(65L, (outcome.data["app_version_code"] as? JsonPrimitive)?.longOrNull)
        assertEquals("IDLE_LIGHT", (outcome.data["accessibility_profile"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(0, (outcome.data["accessibility_event_types"] as? JsonPrimitive)?.intOrNull)
        assertEquals(effectiveFlags, (outcome.data["accessibility_flags"] as? JsonPrimitive)?.intOrNull)
        assertEquals(500L, (outcome.data["accessibility_notification_timeout_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(true, (outcome.data["accessibility_profile_verified"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(false, (outcome.data["accessibility_cache_enabled"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("ACTIVE_FULL", (outcome.data["desired_profile"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(true, (outcome.data["profile_observer_alive"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("program.run", (outcome.data["current_task_action"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(2, (outcome.data["queue_depth"] as? JsonPrimitive)?.intOrNull)
        assertEquals(
            listOf(2, 5),
            outcome.data["virtual_displays"]!!.jsonArray.map { (it as JsonPrimitive).intOrNull },
        )
        assertTrue(outcome.auditSummary.contains("0.6.7"))
        assertTrue(outcome.auditSummary.contains("IDLE_LIGHT"))
        assertTrue(outcome.auditSummary.contains("desired=ACTIVE_FULL"))
        assertTrue(outcome.auditSummary.contains("observer=true"))
    }

    @Test
    fun `device_status reports verified=false and preserves desired_profile when current profile drifts from desired`() {
        val activeFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or
            AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
        val idleFlags = AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS

        val driftedSnap = AccessibilityProfileRuntimeSnapshot(
            profile = AccessibilityServiceProfile.ACTIVE_FULL,
            expectedEventTypes = 0,
            expectedFlags = idleFlags,
            expectedNotificationTimeoutMs = 500L,
            effectiveEventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or
                AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            effectiveFlags = activeFlags,
            effectiveNotificationTimeoutMs = 150L,
            verified = false,
            updatedAtMs = 1_700_000_001_000L,
            desiredProfile = AccessibilityServiceProfile.IDLE_LIGHT,
        )

        val outcome = DeviceStatusPayloadBuilder.buildOutcome(
            DeviceStatusSnapshot(
                batteryPercent = 80,
                charging = false,
                chargePlug = "none",
                networkType = "wifi",
                internetValidated = true,
                vpnActive = false,
                screenInteractive = true,
                mainDisplayInteractive = true,
                mainDisplayState = 2,
                mainDisplayStateName = "ON",
                displays = emptyList(),
                batteryOptimizationIgnored = true,
                accessibilityActive = true,
                accessibilityProfileSnapshot = driftedSnap,
                notificationListenerJson = buildJsonObject { put("status", "ready") },
                notificationListenerWireValue = "ready",
                shizukuStatus = ShizukuStatus.READY,
                shizukuUserServiceBound = true,
                shizukuExpectedVersion = 1,
                shizukuHandshakeStatus = "matched",
                shizukuServiceVersion = 1,
                shizukuCapabilities = listOf("display"),
                shizukuError = null,
                dhizukuStatusWireValue = "inactive",
                dhizukuUserServiceBound = false,
                dhizukuUninstallBlocked = null,
                paused = false,
                connectionStateName = "CONNECTED",
                sdkInt = 35,
                deviceModel = "Xiaomi 14",
                appVersionName = "0.6.8",
                appVersionCode = 66L,
                desiredProfile = driftedSnap.desiredProfile.name,
                profileObserverAlive = true,
            ),
        )

        assertTrue(outcome.ok)
        assertEquals("ACTIVE_FULL", (outcome.data["accessibility_profile"] as? JsonPrimitive)?.contentOrNull)
        assertEquals("IDLE_LIGHT", (outcome.data["desired_profile"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(false, (outcome.data["accessibility_profile_verified"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(150L, (outcome.data["accessibility_notification_timeout_ms"] as? JsonPrimitive)?.longOrNull)
        assertTrue(outcome.auditSummary.contains("profile=ACTIVE_FULL"))
        assertTrue(outcome.auditSummary.contains("desired=IDLE_LIGHT"))
    }

    @Test
    fun `apps_list single package lookup skips full enumeration, preserves blacklist, and handles missing or invalid package`() {
        var enumerateCalls = 0
        var singleLookupCalls = 0
        val installedPackages = mapOf(
            "com.example.reader" to AppsListEntry(
                packageName = "com.example.reader",
                label = "com.example.reader",
                versionName = "2.1.0",
                isSystem = false,
            ),
            "com.eg.android.AlipayGphone" to AppsListEntry(
                packageName = "com.eg.android.AlipayGphone",
                label = "com.eg.android.AlipayGphone",
                versionName = "10.6.0",
                isSystem = false,
            ),
            "com.android.settings" to AppsListEntry(
                packageName = "com.android.settings",
                label = "com.android.settings",
                versionName = "15",
                isSystem = true,
            ),
        )

        // 1. Exact single-package query for normal app -> skips full enumeration completely
        val resNormal = AppsListActionHandler.execute(
            params = buildJsonObject { put("package_name", "com.example.reader") },
            lookupSinglePackage = { pkg ->
                singleLookupCalls++
                installedPackages[pkg]
            },
            enumerateLauncherApps = { _, _ ->
                enumerateCalls++
                error("Full enumeration must not be called for exact package_name query")
            },
        )
        assertTrue(resNormal.ok)
        assertEquals(ErrorCodes.OK, resNormal.code)
        assertEquals(1, singleLookupCalls)
        assertEquals(0, enumerateCalls)
        assertEquals(1, (resNormal.data["count"] as? JsonPrimitive)?.intOrNull)
        assertEquals(true, (resNormal.data["exact_match"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (resNormal.data["installed"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("com.example.reader", (resNormal.data["package_name"] as? JsonPrimitive)?.contentOrNull)
        val normalApp = resNormal.data["apps"]!!.jsonArray.single().jsonObject
        assertEquals("com.example.reader", (normalApp["package_name"] as? JsonPrimitive)?.contentOrNull)
        assertEquals("2.1.0", (normalApp["version_name"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(false, (normalApp["blacklisted"] as? JsonPrimitive)?.booleanOrNull)

        // 2. Exact single-package query for blacklisted package still enforces SecurityBlacklist flag
        val resBlacklisted = AppsListActionHandler.execute(
            params = buildJsonObject { put("package_name", "com.eg.android.AlipayGphone") },
            lookupSinglePackage = { pkg -> installedPackages[pkg] },
            enumerateLauncherApps = { _, _ ->
                enumerateCalls++
                emptyList()
            },
        )
        assertTrue(resBlacklisted.ok)
        assertEquals(0, enumerateCalls)
        val payApp = resBlacklisted.data["apps"]!!.jsonArray.single().jsonObject
        assertEquals(true, (payApp["blacklisted"] as? JsonPrimitive)?.booleanOrNull)

        // 3. Exact single-package query for system app succeeds even when include_system=false
        val resSystem = AppsListActionHandler.execute(
            params = buildJsonObject { put("package_name", "com.android.settings") },
            lookupSinglePackage = { pkg -> installedPackages[pkg] },
            enumerateLauncherApps = { _, _ ->
                enumerateCalls++
                emptyList()
            },
        )
        assertTrue(resSystem.ok)
        assertEquals(1, (resSystem.data["count"] as? JsonPrimitive)?.intOrNull)
        val sysApp = resSystem.data["apps"]!!.jsonArray.single().jsonObject
        assertEquals(true, (sysApp["is_system"] as? JsonPrimitive)?.booleanOrNull)

        // 4. Not installed package -> ok=true, count=0, installed=false, apps=[]
        val resMissing = AppsListActionHandler.execute(
            params = buildJsonObject { put("package_name", "com.not.installed.pkg") },
            lookupSinglePackage = { pkg -> installedPackages[pkg] },
            enumerateLauncherApps = { _, _ ->
                enumerateCalls++
                emptyList()
            },
        )
        assertTrue(resMissing.ok)
        assertEquals(0, (resMissing.data["count"] as? JsonPrimitive)?.intOrNull)
        assertEquals(false, (resMissing.data["installed"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(JsonArray(emptyList()), resMissing.data["apps"])
        assertEquals(0, enumerateCalls)

        // 5. Invalid package_name values -> ERR_INVALID_PARAMS
        listOf(
            buildJsonObject { put("package_name", "") },
            buildJsonObject { put("package_name", "com.bad pkg") },
            buildJsonObject { put("package_name", 12345) },
        ).forEach { badParams ->
            val badRes = AppsListActionHandler.execute(
                params = badParams,
                lookupSinglePackage = { error("Should not lookup invalid package_name") },
                enumerateLauncherApps = { _, _ -> error("Should not enumerate on invalid package_name") },
            )
            assertFalse(badRes.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badRes.code)
        }
    }

    @Test
    fun `apps_list full enumeration checks cooperative cancellation inside loop`() {
        var checkCalls = 0
        var cancelled = false
        try {
            AppsListActionHandler.execute(
                params = JsonObject(emptyMap()),
                lookupSinglePackage = { error("Should not call single lookup in full mode") },
                enumerateLauncherApps = { _, _ ->
                    List(20) { idx ->
                        AppsListEntry(
                            packageName = "com.example.pkg$idx",
                            label = "Pkg $idx",
                            versionName = "1.0",
                            isSystem = false,
                        )
                    }
                },
                checkCancelled = {
                    checkCalls++
                    if (checkCalls >= 5) {
                        throw CancellationException("simulated timeout cancellation")
                    }
                },
            )
        } catch (_: CancellationException) {
            cancelled = true
        }
        assertTrue("Expected CancellationException to abort full enumeration loop", cancelled)
        assertEquals(5, checkCalls)
    }

    @Test
    fun `apps_list supports package alias for fast single-package lookup and rejects conflicting keys`() {
        var enumerateCalls = 0
        val installed = mapOf(
            "com.tencent.mobileqq" to AppsListEntry(
                packageName = "com.tencent.mobileqq",
                label = "QQ",
                versionName = "9.1.0",
                isSystem = false,
            ),
        )

        // 1. package alias skips full enumeration and returns exact single package
        val aliasRes = AppsListActionHandler.execute(
            params = buildJsonObject { put("package", "com.tencent.mobileqq") },
            lookupSinglePackage = { pkg -> installed[pkg] },
            enumerateLauncherApps = { _, _ ->
                enumerateCalls++
                error("Full enumeration must not be called when package alias is provided")
            },
        )
        assertTrue(aliasRes.ok)
        assertEquals(ErrorCodes.OK, aliasRes.code)
        assertEquals(0, enumerateCalls)
        assertEquals(1, (aliasRes.data["count"] as? JsonPrimitive)?.intOrNull)
        assertEquals(true, (aliasRes.data["exact_match"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (aliasRes.data["installed"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("com.tencent.mobileqq", (aliasRes.data["package_name"] as? JsonPrimitive)?.contentOrNull)

        // 2. Same value in both package and package_name succeeds
        val bothSame = AppsListActionHandler.execute(
            params = buildJsonObject {
                put("package", "com.tencent.mobileqq")
                put("package_name", "com.tencent.mobileqq")
            },
            lookupSinglePackage = { pkg -> installed[pkg] },
            enumerateLauncherApps = { _, _ -> error("must not enumerate") },
        )
        assertTrue(bothSame.ok)

        // 3. Conflicting package vs package_name fails fast with ERR_INVALID_PARAMS
        val conflict = AppsListActionHandler.execute(
            params = buildJsonObject {
                put("package", "com.tencent.mobileqq")
                put("package_name", "com.tencent.mm")
            },
            lookupSinglePackage = { error("must not lookup") },
            enumerateLauncherApps = { _, _ -> error("must not enumerate") },
        )
        assertFalse(conflict.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, conflict.code)
    }

    @Test
    fun `device_status includes disconnect diagnostics, reconnect count, oldest task age, and standby bucket`() {
        assertEquals("EXEMPTED", StandbyBucketFormatter.formatBucketName(5))
        assertEquals("ACTIVE", StandbyBucketFormatter.formatBucketName(10))
        assertEquals("WORKING_SET", StandbyBucketFormatter.formatBucketName(20))
        assertEquals("FREQUENT", StandbyBucketFormatter.formatBucketName(30))
        assertEquals("RARE", StandbyBucketFormatter.formatBucketName(40))
        assertEquals("RESTRICTED", StandbyBucketFormatter.formatBucketName(45))
        assertEquals("NEVER", StandbyBucketFormatter.formatBucketName(50))
        assertEquals("UNKNOWN(99)", StandbyBucketFormatter.formatBucketName(99))
        assertEquals(null, StandbyBucketFormatter.formatBucketName(null))

        val outcome = DeviceStatusPayloadBuilder.buildOutcome(
            DeviceStatusSnapshot(
                batteryPercent = 90,
                charging = true,
                chargePlug = "ac",
                networkType = "wifi",
                internetValidated = true,
                vpnActive = false,
                screenInteractive = false,
                mainDisplayInteractive = false,
                mainDisplayState = 1,
                mainDisplayStateName = "OFF",
                displays = emptyList(),
                batteryOptimizationIgnored = true,
                accessibilityActive = true,
                accessibilityProfileSnapshot = null,
                notificationListenerJson = buildJsonObject { put("status", "ready") },
                notificationListenerWireValue = "ready",
                shizukuStatus = ShizukuStatus.READY,
                shizukuUserServiceBound = true,
                shizukuExpectedVersion = 16,
                shizukuHandshakeStatus = "matched",
                shizukuServiceVersion = 16,
                shizukuCapabilities = listOf("display"),
                shizukuError = null,
                dhizukuStatusWireValue = "authorized",
                dhizukuUserServiceBound = true,
                dhizukuUninstallBlocked = true,
                paused = false,
                connectionStateName = "CONNECTED",
                sdkInt = 35,
                deviceModel = "OPPO Find",
                appVersionName = "0.6.10",
                appVersionCode = 68L,
                currentTaskAction = "display.tree",
                queueDepth = 1,
                lastDisconnectAtMs = 1_700_000_123_000L,
                lastDisconnectReason = "network_lost",
                reconnectCount = 3,
                oldestTaskAgeMs = 4_250L,
                appStandbyBucket = 10,
            ),
        )

        assertTrue(outcome.ok)
        assertEquals(1_700_000_123_000L, (outcome.data["last_disconnect_at_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals("network_lost", (outcome.data["last_disconnect_reason"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(3, (outcome.data["reconnect_count"] as? JsonPrimitive)?.intOrNull)
        assertEquals(4_250L, (outcome.data["oldest_task_age_ms"] as? JsonPrimitive)?.longOrNull)
        assertEquals(10, (outcome.data["app_standby_bucket"] as? JsonPrimitive)?.intOrNull)
        assertEquals("ACTIVE", (outcome.data["app_standby_bucket_name"] as? JsonPrimitive)?.contentOrNull)
        assertTrue(outcome.auditSummary.contains("reconnects=3"))
        assertTrue(outcome.auditSummary.contains("bucket=ACTIVE"))
        assertTrue(outcome.auditSummary.contains("oldest_age_ms=4250"))
    }
}
