package io.github.wonceylan.wishghost.service

import android.content.SharedPreferences
import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryEventSeqStore
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.NotificationEventPayload
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class NotificationEventReporterTest {

    private class InMemoryAuditLog : AuditLogRepository {
        val entries = CopyOnWriteArrayList<AuditEntry>()

        @Synchronized
        override fun append(
            taskId: String,
            action: String,
            resultCode: String,
            localRequiresApproval: Boolean,
            redactedCount: Int,
            summary: String,
            timestampSec: Long,
        ): AuditEntry {
            val prev = entries.lastOrNull()?.entryHash ?: AuditHashChain.GENESIS_HASH
            val entry = AuditHashChain.createChainedEntry(
                prevHash = prev,
                timestampSec = timestampSec,
                taskId = taskId,
                action = action,
                resultCode = resultCode,
                localRequiresApproval = localRequiresApproval,
                redactedCount = redactedCount,
                summary = summary,
                id = (entries.size + 1).toLong(),
            )
            entries.add(entry)
            return entry
        }

        @Synchronized
        override fun recent(limit: Int): List<AuditEntry> = entries.takeLast(limit).asReversed()

        @Synchronized
        override fun exportJsonl(limit: Int?): String = AuditHashChain.toJsonl(entries)

        @Synchronized
        override fun verifyIntegrity(): ChainVerificationResult = AuditHashChain.verifyChain(entries)
    }

    private fun testConfig(brainKeys: SoftwarePhoneKeyProvider) = PairingConfig(
        relayUrl = "wss://relay.example.invalid:8443/v1/ws",
        deviceToken = "placeholder_device_token_123456",
        brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
        brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
        deviceId = "phone-01",
        brainId = "brain-main",
    )

    @Test
    fun `default whitelist contains Gemini and Doubao packages and drops non-whitelisted without logging or uploading`() = runBlocking {
        assertTrue(NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES.contains("com.google.android.googlequicksearchbox"))
        assertTrue(NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES.contains("com.larus.doubaom"))

        val whitelistStore = InMemoryNotificationWhitelistStore()
        assertEquals(
            setOf("com.google.android.googlequicksearchbox", "com.larus.doubaom"),
            whitelistStore.getWhitelist(),
        )

        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = testConfig(brainKeys)
        val eventSeqStore = InMemoryEventSeqStore()
        val auditLog = InMemoryAuditLog()
        val sentEnvelopes = CopyOnWriteArrayList<String>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        val reporter = NotificationEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditLog,
            whitelistProvider = { whitelistStore.getWhitelist() },
            isPausedProvider = { false },
            envelopeSender = { raw ->
                sentEnvelopes.add(raw)
                true
            },
            scope = scope,
            debounceMs = 80L,
            nowSecProvider = { 1_800_001_000L },
        )

        try {
            // Non-whitelisted packages must be dropped silently (not recorded in audit log, not uploaded)
            reporter.onNotificationPosted(
                packageName = "com.tencent.mm",
                title = "好友消息",
                text = "今晚吃什么",
                postTime = 1_800_001_000_000L,
                isOngoing = false,
            )
            reporter.onNotificationPosted(
                packageName = "com.example.unrelated",
                title = "Promo",
                text = "Sale now",
                postTime = 1_800_001_000_100L,
                isOngoing = false,
            )

            delay(150L)

            assertEquals(0, sentEnvelopes.size)
            assertEquals(0L, eventSeqStore.currentSeq())
            assertEquals(0, auditLog.entries.size)
            assertEquals(2L, reporter.statsSnapshot().totalDroppedNonWhitelistedCount)

            // Whitelisted Gemini package passes and reports exact schema fields
            reporter.onNotificationPosted(
                packageName = "com.google.android.googlequicksearchbox",
                title = "Gemini",
                text = "Your research summary is ready.",
                postTime = 1_800_001_000_500L,
                isOngoing = false,
            )
            delay(150L)

            assertEquals(1, sentEnvelopes.size)
            assertEquals(1L, eventSeqStore.currentSeq())
            assertEquals(1, auditLog.entries.size)

            val opened = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = sentEnvelopes[0],
                expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                nowSec = 1_800_001_001L,
            )

            // Verify exact required JSON field names: package, title, text, postTime, isOngoing
            assertEquals("com.google.android.googlequicksearchbox", (opened.innerJson["package"] as? JsonPrimitive)?.contentOrNull)
            assertEquals("Gemini", (opened.innerJson["title"] as? JsonPrimitive)?.contentOrNull)
            assertEquals("Your research summary is ready.", (opened.innerJson["text"] as? JsonPrimitive)?.contentOrNull)
            assertEquals(1_800_001_000_500L, (opened.innerJson["postTime"] as? JsonPrimitive)?.longOrNull)
            assertEquals(false, (opened.innerJson["isOngoing"] as? JsonPrimitive)?.booleanOrNull)

            // Audit entry must never contain package name, title, or notification text
            val auditSummary = auditLog.entries[0].summary
            assertFalse(auditSummary.contains("googlequicksearchbox"))
            assertFalse(auditSummary.contains("Gemini"))
            assertFalse(auditSummary.contains("research summary"))
            assertTrue(auditLog.verifyIntegrity().valid)

            // Whitelisted Doubao package also passes by default
            reporter.onNotificationPosted(
                packageName = "com.larus.doubaom",
                title = "豆包",
                text = "任务已完成",
                postTime = 1_800_001_001_000L,
                isOngoing = false,
            )
            delay(150L)

            assertEquals(2, sentEnvelopes.size)
            assertEquals(2L, eventSeqStore.currentSeq())
            val openedDoubao = EnvelopeCodec.openEnvelope(
                rawEnvelopeJson = sentEnvelopes[1],
                expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneKeys.signKeyPair.public,
                recipientKeys = brainKeys,
                replayStore = InMemoryReplayStore(),
                nowSec = 1_800_001_002L,
            )
            assertEquals("com.larus.doubaom", (openedDoubao.innerJson["package"] as? JsonPrimitive)?.contentOrNull)
        } finally {
            reporter.shutdown()
            scope.cancel()
        }
    }

    @Test
    fun `blacklist packages are permanently rejected even if mistakenly inserted into whitelist`() = runBlocking {
        val blacklistedSamples = listOf(
            "com.icbc",
            "cmb.pb",
            "com.eg.android.AlipayGphone",
            "com.unionpay",
            "com.finshell.wallet",
            "com.google.android.apps.walletnfcrel",
            "com.x8bit.bitwarden",
            "com.onepassword.android",
            "proton.android.pass",
            "io.github.wonceylan.wishghost",
            "com.coloros.safecenter",
        )

        // Store API rejects blacklisted packages on add
        val store = InMemoryNotificationWhitelistStore()
        blacklistedSamples.forEach { pkg ->
            val res = store.addPackage(pkg)
            assertTrue("Expected Rejected for $pkg", res is WhitelistMutationResult.Rejected)
            assertFalse(store.getWhitelist().contains(pkg))
        }

        // Policy evaluation rejects blacklisted packages EVEN IF forcefully present in raw whitelist
        val poisonedWhitelist = blacklistedSamples.toSet() + NotificationFilterPolicy.GEMINI_PACKAGE_NAME
        blacklistedSamples.forEach { pkg ->
            assertEquals(
                "Expected DropBlacklisted for $pkg even when poisoned in whitelist",
                NotificationFilterDecision.DropBlacklisted,
                NotificationFilterPolicy.evaluatePackage(pkg, poisonedWhitelist),
            )
        }

        // Reporter itself rejects poisoned whitelist entries end-to-end
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = testConfig(brainKeys)
        val eventSeqStore = InMemoryEventSeqStore()
        val auditLog = InMemoryAuditLog()
        val sentEnvelopes = CopyOnWriteArrayList<String>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        val reporter = NotificationEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditLog,
            whitelistProvider = { poisonedWhitelist },
            isPausedProvider = { false },
            envelopeSender = { raw ->
                sentEnvelopes.add(raw)
                true
            },
            scope = scope,
            debounceMs = 60L,
            nowSecProvider = { 1_800_002_000L },
        )

        try {
            blacklistedSamples.forEach { pkg ->
                reporter.onNotificationPosted(
                    packageName = pkg,
                    title = "交易提醒",
                    text = "您的账户余额变动",
                    postTime = 1_800_002_000_000L,
                    isOngoing = false,
                )
            }
            delay(140L)

            assertEquals(0, sentEnvelopes.size)
            assertEquals(0L, eventSeqStore.currentSeq())
            assertEquals(0, auditLog.entries.size)
            assertEquals(blacklistedSamples.size.toLong(), reporter.statsSnapshot().totalDroppedBlacklistCount)
        } finally {
            reporter.shutdown()
            scope.cancel()
        }
    }

    @Test
    fun `redacts verification codes passwords bank card numbers tokens and standalone digits`() {
        val otpZh = NotificationSanitizer.sanitizeField("【平台】您的登录验证码：482910，请勿泄露", 200)
        assertFalse(otpZh.text.contains("482910"))
        assertTrue(otpZh.text.contains("[REDACTED]"))
        assertTrue(otpZh.redactedCount >= 1)

        val otpGoogle = NotificationSanitizer.sanitizeField("G-391042 is your Google verification code", 200)
        assertFalse(otpGoogle.text.contains("391042"))
        assertTrue(otpGoogle.text.contains("[REDACTED]"))

        val standaloneOtp = NotificationSanitizer.sanitizeField("884422", 200)
        assertEquals("[REDACTED]", standaloneOtp.text)
        assertEquals(1, standaloneOtp.redactedCount)

        val pwdZh = NotificationSanitizer.sanitizeField("您的临时密码：Abc12345 请尽快修改", 200)
        assertFalse(pwdZh.text.contains("Abc12345"))
        assertTrue(pwdZh.text.contains("[REDACTED]"))

        val pwdEn = NotificationSanitizer.sanitizeField("Account password: MySecret99! PIN=4321", 200)
        assertFalse(pwdEn.text.contains("MySecret99!"))
        assertFalse(pwdEn.text.contains("4321"))
        assertTrue(pwdEn.redactedCount >= 2)

        val cardSpaced = NotificationSanitizer.sanitizeField("消费卡号 6222 0210 0112 3456 789 已扣款", 200)
        assertFalse(cardSpaced.text.contains("6222"))
        assertFalse(cardSpaced.text.contains("3456"))
        assertTrue(cardSpaced.text.contains("[REDACTED]"))

        val cardDashed = NotificationSanitizer.sanitizeField("Card 4111-2222-3333-4444 charged", 200)
        assertFalse(cardDashed.text.contains("4111"))
        assertFalse(cardDashed.text.contains("4444"))
        assertTrue(cardDashed.text.contains("[REDACTED]"))

        val amexCard = NotificationSanitizer.sanitizeField("Card 3782 822463 10005 approved", 200)
        assertFalse(amexCard.text.contains("3782"))
        assertTrue(amexCard.text.contains("[REDACTED]"))

        // Normal non-sensitive Gemini completion notification remains intact
        val normal = NotificationSanitizer.sanitizeField("Gemini Deep Research: 2026 report completed", 200)
        assertEquals("Gemini Deep Research: 2026 report completed", normal.text)
        assertEquals(0, normal.redactedCount)
        assertFalse(normal.truncated)
    }

    @Test
    fun `truncates long title and text after redaction without leaking partial digits or broken placeholder`() {
        val longTitle = "A".repeat(200)
        val titleRes = NotificationSanitizer.sanitizeField(longTitle, maxLength = 40)
        assertTrue(titleRes.truncated)
        assertTrue(titleRes.text.length <= 40)
        assertTrue(titleRes.text.endsWith("..."))

        // Bank card placed right across the truncation boundary (chars 25..44)
        val prefix = "Payment notice for card: "
        val rawWithBoundaryCard = prefix + "6222 0210 0112 3456" + " extra trailing details"
        val res = NotificationSanitizer.sanitizeField(rawWithBoundaryCard, maxLength = 35)
        assertTrue(res.truncated)
        assertTrue(res.text.length <= 35)
        assertFalse("Must never leak partial bank card digits: ${res.text}", res.text.contains("6222"))
        assertFalse("Must never leak partial bank card digits: ${res.text}", res.text.contains("0210"))
        assertFalse("Must never slice [REDACTED] placeholder in half: ${res.text}", res.text.contains("[REDACT") && !res.text.contains("[REDACTED]"))
        assertEquals(1, res.redactedCount)
    }

    @Test
    fun `debounces repeated notifications per package independently and keeps latest fields`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = testConfig(brainKeys)
        val eventSeqStore = InMemoryEventSeqStore()
        val brainReplay = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val sentEnvelopes = CopyOnWriteArrayList<String>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val idCounter = AtomicInteger(0)

        val whitelistStore = InMemoryNotificationWhitelistStore()
        whitelistStore.addPackage("com.example.assistant")

        val nowSec = 1_800_003_000L
        val reporter = NotificationEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditLog,
            whitelistProvider = { whitelistStore.getWhitelist() },
            isPausedProvider = { false },
            envelopeSender = { raw ->
                sentEnvelopes.add(raw)
                true
            },
            scope = scope,
            debounceMs = 150L,
            nowSecProvider = { nowSec },
            taskIdFactory = { "evt-notif-test-${idCounter.incrementAndGet()}" },
        )

        try {
            // Burst of 3 Gemini notifications within debounce window -> coalesced into 1 latest notification
            reporter.onNotificationPosted(
                packageName = "com.google.android.googlequicksearchbox",
                title = "Gemini",
                text = "Thinking...",
                postTime = 1_800_003_000_000L,
                isOngoing = true,
            )
            delay(50L)
            reporter.onNotificationPosted(
                packageName = "com.google.android.googlequicksearchbox",
                title = "Gemini",
                text = "Generating report... 验证码：123456",
                postTime = 1_800_003_000_050L,
                isOngoing = true,
            )
            delay(50L)
            reporter.onNotificationPosted(
                packageName = "com.google.android.googlequicksearchbox",
                title = "Gemini",
                text = "Report finished! Verification code: 654321",
                postTime = 1_800_003_000_100L,
                isOngoing = false,
            )

            // Independent second whitelisted package
            reporter.onNotificationPosted(
                packageName = "com.example.assistant",
                title = "Assistant",
                text = "Task done",
                postTime = 1_800_003_000_110L,
                isOngoing = false,
            )

            // Before debounce fires -> 0 sent
            delay(70L)
            assertEquals(0, sentEnvelopes.size)

            // After debounce fires -> 2 sent (1 per package)
            delay(180L)
            assertEquals(2, sentEnvelopes.size)

            val json = Json { ignoreUnknownKeys = true }
            val payloads = sentEnvelopes.map { raw ->
                val opened = EnvelopeCodec.openEnvelope(
                    rawEnvelopeJson = raw,
                    expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
                    expectedSenderId = config.deviceId,
                    expectedRecipientId = config.brainId,
                    senderSignPubKey = phoneKeys.signKeyPair.public,
                    recipientKeys = brainKeys,
                    replayStore = brainReplay,
                    nowSec = nowSec + 1L,
                )
                json.decodeFromJsonElement<NotificationEventPayload>(opened.innerJson)
            }.associateBy { it.packageName }

            val gemini = payloads["com.google.android.googlequicksearchbox"]!!
            assertEquals("Gemini", gemini.title)
            assertEquals("Report finished! Verification code: [REDACTED]", gemini.text)
            assertEquals(1_800_003_000_100L, gemini.postTime)
            assertFalse(gemini.isOngoing)
            assertEquals(3, gemini.mergedCount)

            val other = payloads["com.example.assistant"]!!
            assertEquals("Assistant", other.title)
            assertEquals("Task done", other.text)
            assertEquals(1, other.mergedCount)

            assertEquals(2L, eventSeqStore.currentSeq())
            val stats = reporter.statsSnapshot()
            assertEquals(2L, stats.totalReportedCount)
            assertEquals(4L, stats.totalMergedRawCount)
            assertEquals(2L, stats.totalRedactedCount)
        } finally {
            reporter.shutdown()
            scope.cancel()
        }
    }

    @Test
    fun `paused state cancels pending debounced notifications and drops new ones`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = testConfig(brainKeys)
        val eventSeqStore = InMemoryEventSeqStore()
        val auditLog = InMemoryAuditLog()
        val sentCount = AtomicInteger(0)
        var paused = false
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        val reporter = NotificationEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditLog,
            whitelistProvider = { NotificationFilterPolicy.DEFAULT_WHITELIST_PACKAGES },
            isPausedProvider = { paused },
            envelopeSender = {
                sentCount.incrementAndGet()
                true
            },
            scope = scope,
            debounceMs = 150L,
        )

        try {
            reporter.onNotificationPosted(
                packageName = "com.google.android.googlequicksearchbox",
                title = "Gemini",
                text = "Done",
                postTime = 1_800_004_000_000L,
                isOngoing = false,
            )
            paused = true
            reporter.onPaused()
            delay(220L)

            assertEquals(0, sentCount.get())
            assertEquals(0L, eventSeqStore.currentSeq())
            assertEquals(0, auditLog.entries.size)
        } finally {
            reporter.shutdown()
            scope.cancel()
        }
    }

    @Test
    fun `notificationListener status helper resolves permission setting and serializes device status json`() {
        val full = "io.github.wonceylan.wishghost/io.github.wonceylan.wishghost.service.MuseNotificationListenerService"
        val short = "io.github.wonceylan.wishghost/.service.MuseNotificationListenerService"

        assertTrue(
            NotificationListenerStatusHelper.isComponentEnabledInSetting(
                "com.other/.Listener:$short",
                full,
                short,
            ),
        )
        assertTrue(
            NotificationListenerStatusHelper.isComponentEnabledInSetting(
                full,
                full,
                short,
            ),
        )
        assertFalse(
            NotificationListenerStatusHelper.isComponentEnabledInSetting(
                "com.other/.Listener",
                full,
                short,
            ),
        )

        assertEquals(
            NotificationListenerStatus.CONNECTED,
            NotificationListenerStatusHelper.resolveStatus(authorized = true, connected = true),
        )
        assertEquals(
            NotificationListenerStatus.AUTHORIZED_UNBOUND,
            NotificationListenerStatusHelper.resolveStatus(authorized = true, connected = false),
        )
        assertEquals(
            NotificationListenerStatus.UNAUTHORIZED,
            NotificationListenerStatusHelper.resolveStatus(authorized = false, connected = false),
        )

        val snapshot = NotificationListenerStatusSnapshot(
            authorized = true,
            connected = true,
            status = NotificationListenerStatus.CONNECTED,
            whitelistCount = 1,
        )
        val obj = snapshot.toJsonObject()
        assertEquals(true, (obj["authorized"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (obj["connected"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("connected", (obj["status"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(1, (obj["whitelistCount"] as? JsonPrimitive)?.intOrNull)
    }

    private class FakeSharedPreferences : SharedPreferences {
        private val data = LinkedHashMap<String, Any?>()

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(data)
        override fun getString(key: String?, defValue: String?): String? = data[key] as? String ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? {
            val existing = data[key] as? Set<String> ?: return defValues
            return LinkedHashSet(existing)
        }
        override fun getInt(key: String?, defValue: Int): Int = (data[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (data[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (data[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (data[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)
        override fun edit(): SharedPreferences.Editor = EditorImpl()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

        private inner class EditorImpl : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, Any?>()
            private var clearAll = false

            override fun putString(key: String?, value: String?): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }
            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = values?.let { LinkedHashSet(it) }
            }
            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }
            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }
            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }
            override fun remove(key: String?): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = null
            }
            override fun clear(): SharedPreferences.Editor = apply {
                clearAll = true
                pending.clear()
            }
            override fun commit(): Boolean {
                apply()
                return true
            }
            override fun apply() {
                if (clearAll) data.clear()
                for ((k, v) in pending) {
                    if (v == null) data.remove(k) else data[k] = v
                }
            }
        }
    }

    @Test
    fun `SharedPrefsNotificationWhitelistStore merges new defaults on version upgrade without losing customizations`() {
        // 1. 全新安装（无历史键）：直接返回包含 Gemini 与豆包的默认白名单
        val freshPrefs = FakeSharedPreferences()
        val freshStore = SharedPrefsNotificationWhitelistStore(freshPrefs)
        assertEquals(
            setOf(
                NotificationFilterPolicy.GEMINI_PACKAGE_NAME,
                NotificationFilterPolicy.DOUBAO_PACKAGE_NAME,
            ),
            freshStore.getWhitelist(),
        )

        // 2. 老用户升级（已有自定义列表且无版本号键）：自动合并 com.larus.doubaom 并保留已有自定义
        val legacyPrefs = FakeSharedPreferences().apply {
            edit()
                .putStringSet(
                    "notification_whitelist_v1",
                    linkedSetOf(
                        NotificationFilterPolicy.GEMINI_PACKAGE_NAME,
                        "com.example.customapp",
                    ),
                )
                .apply()
        }
        val upgradedStore = SharedPrefsNotificationWhitelistStore(legacyPrefs)
        assertEquals(
            setOf(
                NotificationFilterPolicy.GEMINI_PACKAGE_NAME,
                "com.example.customapp",
                NotificationFilterPolicy.DOUBAO_PACKAGE_NAME,
            ),
            upgradedStore.getWhitelist(),
        )
        assertEquals(
            SharedPrefsNotificationWhitelistStore.CURRENT_DEFAULTS_VERSION,
            legacyPrefs.getInt(SharedPrefsNotificationWhitelistStore.KEY_WHITELIST_DEFAULTS_VERSION, -1),
        )

        // 3. 升级后用户主动移除 com.larus.doubaom，再次读取绝不复活已移除默认项
        val afterRemove = upgradedStore.removePackage(NotificationFilterPolicy.DOUBAO_PACKAGE_NAME)
        assertTrue(afterRemove is WhitelistMutationResult.Updated)
        assertEquals(
            setOf(NotificationFilterPolicy.GEMINI_PACKAGE_NAME, "com.example.customapp"),
            upgradedStore.getWhitelist(),
        )
        assertEquals(
            setOf(NotificationFilterPolicy.GEMINI_PACKAGE_NAME, "com.example.customapp"),
            SharedPrefsNotificationWhitelistStore(legacyPrefs).getWhitelist(),
        )

        // 4. 老用户曾主动移除旧默认 Gemini（仅保留自定义包），升级后合并新增的豆包且不复活旧默认 Gemini
        val removedGeminiLegacyPrefs = FakeSharedPreferences().apply {
            edit()
                .putStringSet("notification_whitelist_v1", linkedSetOf("com.example.onlycustom"))
                .apply()
        }
        val mergedStore = SharedPrefsNotificationWhitelistStore(removedGeminiLegacyPrefs)
        assertEquals(
            setOf("com.example.onlycustom", NotificationFilterPolicy.DOUBAO_PACKAGE_NAME),
            mergedStore.getWhitelist(),
        )
    }
}
