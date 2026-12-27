package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryEventSeqStore
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.UiChangedEventPayload
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromJsonElement
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class UiChangeEventReporterTest {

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
    fun `default debounce constant is 2 seconds`() {
        assertEquals(2_000L, UiChangeEventReporter.DEFAULT_DEBOUNCE_MS)
    }

    @Test
    fun `debounces same display events, separates different displays, encrypts with independent seq, drops blacklist, and audits counts only`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = testConfig(brainKeys)
        val eventSeqStore = InMemoryEventSeqStore()
        val taskReplayStore = InMemoryReplayStore()
        val brainEventReplayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val sentRawEnvelopes = CopyOnWriteArrayList<String>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val seqIdCounter = AtomicInteger(0)

        // Simulate existing task.request traffic on brain-main at seq=42; event seq must remain independent (1, 2, ...)
        taskReplayStore.record(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-existing-042",
            senderId = "brain-main",
            seq = 42L,
            expiresAtSec = 1_800_005_000L,
            nowSec = 1_800_001_000L,
        )

        val nowSec = 1_800_001_000L
        val reporter = UiChangeEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditLog,
            isPausedProvider = { false },
            envelopeSender = { raw ->
                sentRawEnvelopes.add(raw)
                true
            },
            scope = scope,
            canSendProvider = { true },
            debounceMs = 150L,
            nowMsProvider = { nowSec * 1000L },
            nowSecProvider = { nowSec },
            taskIdFactory = { "evt-ui-test-${seqIdCounter.incrementAndGet()}" },
        )

        try {
            // Blacklisted events must be dropped immediately and never reach relay
            reporter.onUiEvent(0, "com.eg.android.AlipayGphone", UiChangeEventReporter.EVENT_TYPE_WINDOW_STATE_CHANGED, 1000L)
            reporter.onUiEvent(0, "com.coloros.safecenter", UiChangeEventReporter.EVENT_TYPE_WINDOW_CONTENT_CHANGED, 1010L)
            reporter.onUiEvent(2, "io.github.wonceylan.wishghost", UiChangeEventReporter.EVENT_TYPE_WINDOW_STATE_CHANGED, 1020L)

            // Same display (0): 3 events within debounce window should coalesce into 1
            reporter.onUiEvent(0, "com.tencent.mm", UiChangeEventReporter.EVENT_TYPE_WINDOW_STATE_CHANGED, 2000L)
            delay(60L)
            reporter.onUiEvent(0, "com.tencent.mm", UiChangeEventReporter.EVENT_TYPE_WINDOW_CONTENT_CHANGED, 2060L)
            delay(60L)
            reporter.onUiEvent(0, "com.tencent.mm", UiChangeEventReporter.EVENT_TYPE_WINDOW_CONTENT_CHANGED, 2120L)

            // Different display (2): should debounce independently from display 0
            reporter.onUiEvent(2, "com.example.notes", UiChangeEventReporter.EVENT_TYPE_WINDOW_STATE_CHANGED, 2130L)

            // Wait less than 150ms after last event -> nothing sent yet (timer was reset on debounce!)
            delay(80L)
            assertEquals(0, sentRawEnvelopes.size)

            // Wait past debounce window
            delay(200L)
            assertEquals(2, sentRawEnvelopes.size)

            val json = Json { ignoreUnknownKeys = true }
            val openedPayloads = sentRawEnvelopes.map { raw ->
                val opened = EnvelopeCodec.openEnvelope(
                    rawEnvelopeJson = raw,
                    expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED,
                    expectedSenderId = config.deviceId,
                    expectedRecipientId = config.brainId,
                    senderSignPubKey = phoneKeys.signKeyPair.public,
                    recipientKeys = brainKeys,
                    replayStore = brainEventReplayStore,
                    nowSec = nowSec + 1L,
                )
                assertEquals(CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED, opened.envelope.msgType)
                opened.envelope.seq to json.decodeFromJsonElement<UiChangedEventPayload>(opened.innerJson)
            }.sortedBy { it.second.displayId }

            // Independent seq starts at 1, 2 (taskReplayStore still at 42)
            assertEquals(listOf(1L, 2L), openedPayloads.map { it.first }.sorted())
            assertEquals(42L, taskReplayStore.lastSeqFor("brain-main"))
            assertEquals(2L, eventSeqStore.currentSeq())

            val display0 = openedPayloads[0].second
            assertEquals(0, display0.displayId)
            assertEquals("com.tencent.mm", display0.packageName)
            assertEquals(listOf("window_state_changed", "window_content_changed"), display0.eventTypes)
            assertEquals(3, display0.mergedCount)
            assertEquals(2000L, display0.firstEventMs)
            assertEquals(2120L, display0.lastEventMs)

            val display2 = openedPayloads[1].second
            assertEquals(2, display2.displayId)
            assertEquals("com.example.notes", display2.packageName)
            assertEquals(listOf("window_state_changed"), display2.eventTypes)
            assertEquals(1, display2.mergedCount)

            val stats = reporter.statsSnapshot()
            assertEquals(2L, stats.totalReportedCount)
            assertEquals(4L, stats.totalMergedRawCount)
            assertEquals(3L, stats.totalDroppedBlacklistCount)

            // Audit log must record ONLY counts (no package names, no Alipay/WeChat/notes strings)
            assertEquals(2, auditLog.entries.size)
            assertTrue(auditLog.verifyIntegrity().valid)
            auditLog.entries.forEach { entry ->
                assertEquals(CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED, entry.action)
                assertFalse(entry.summary.contains("com.tencent.mm"))
                assertFalse(entry.summary.contains("com.example.notes"))
                assertFalse(entry.summary.contains("Alipay"))
                assertTrue(entry.summary.contains("sent="))
                assertTrue(entry.summary.contains("merged="))
                assertTrue(entry.summary.contains("dropped_blacklist="))
            }
        } finally {
            reporter.shutdown()
            scope.cancel()
        }
    }

    @Test
    fun `paused state cancels pending events and drops new events while preserving dropped blacklist audit counts`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = testConfig(brainKeys)
        val eventSeqStore = InMemoryEventSeqStore()
        val auditLog = InMemoryAuditLog()
        val sentCount = AtomicInteger(0)
        var paused = false
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        val reporter = UiChangeEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditLog,
            isPausedProvider = { paused },
            envelopeSender = {
                sentCount.incrementAndGet()
                true
            },
            scope = scope,
            debounceMs = 150L,
        )

        try {
            reporter.onUiEvent(0, "com.icbc", UiChangeEventReporter.EVENT_TYPE_WINDOW_STATE_CHANGED, 1000L)
            reporter.onUiEvent(0, "com.example.reader", UiChangeEventReporter.EVENT_TYPE_WINDOW_CONTENT_CHANGED, 1010L)

            // Pause before debounce fires
            paused = true
            reporter.onPaused()
            delay(220L)

            // Nothing sent, seq stays 0, and dropped blacklist count was flushed as count-only audit
            assertEquals(0, sentCount.get())
            assertEquals(0L, eventSeqStore.currentSeq())
            assertEquals(1, auditLog.entries.size)
            assertTrue(auditLog.entries[0].summary.contains("dropped_blacklist=1"))
            assertFalse(auditLog.entries[0].summary.contains("com.icbc"))
            assertFalse(auditLog.entries[0].summary.contains("com.example.reader"))
        } finally {
            reporter.shutdown()
            scope.cancel()
        }
    }

    @Test
    fun `high-frequency burst coalesces under single timer coroutine without cancel-launch storm`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = testConfig(brainKeys)
        val eventSeqStore = InMemoryEventSeqStore()
        val brainEventReplayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val sentRawEnvelopes = CopyOnWriteArrayList<String>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val nowSec = 1_800_002_000L

        val reporter = UiChangeEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = eventSeqStore,
            auditLog = auditLog,
            isPausedProvider = { false },
            envelopeSender = { raw ->
                sentRawEnvelopes.add(raw)
                true
            },
            scope = scope,
            canSendProvider = { true },
            debounceMs = 120L,
            nowMsProvider = { nowSec * 1000L },
            nowSecProvider = { nowSec },
        )

        try {
            // Burst 200 high-frequency content events on display 0 + 20 on display 2 across sliding intervals
            repeat(200) { idx ->
                reporter.onUiEvent(
                    displayId = 0,
                    packageName = "com.tencent.mm",
                    eventType = UiChangeEventReporter.EVENT_TYPE_WINDOW_CONTENT_CHANGED,
                    timestampMs = 5_000L + idx,
                )
                if (idx % 10 == 0) {
                    reporter.onUiEvent(
                        displayId = 2,
                        packageName = "com.example.notes",
                        eventType = UiChangeEventReporter.EVENT_TYPE_WINDOW_CONTENT_CHANGED,
                        timestampMs = 5_000L + idx,
                    )
                }
                if (idx == 100) {
                    // Push deadline forward while the single timer coroutine is already active
                    delay(50L)
                }
            }

            // Entire 220-event burst must reuse a SINGLE timer coroutine (no cancel/launch storm)
            assertEquals(1L, reporter.debugTimerLaunchCount())
            assertEquals(0, sentRawEnvelopes.size)

            // Wait past debounce window from last event
            delay(220L)
            assertEquals(1L, reporter.debugTimerLaunchCount())
            assertEquals(2, sentRawEnvelopes.size)

            val json = Json { ignoreUnknownKeys = true }
            val payloads = sentRawEnvelopes.map { raw ->
                val opened = EnvelopeCodec.openEnvelope(
                    rawEnvelopeJson = raw,
                    expectedMsgType = CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED,
                    expectedSenderId = config.deviceId,
                    expectedRecipientId = config.brainId,
                    senderSignPubKey = phoneKeys.signKeyPair.public,
                    recipientKeys = brainKeys,
                    replayStore = brainEventReplayStore,
                    nowSec = nowSec + 1L,
                )
                json.decodeFromJsonElement<UiChangedEventPayload>(opened.innerJson)
            }.associateBy { it.displayId }

            assertEquals(200, payloads[0]?.mergedCount)
            assertEquals(20, payloads[2]?.mergedCount)
            assertEquals(220L, reporter.statsSnapshot().totalMergedRawCount)
            assertEquals(2L, reporter.statsSnapshot().totalReportedCount)
            assertEquals(0, reporter.statsSnapshot().pendingDisplayCount)
        } finally {
            reporter.shutdown()
            scope.cancel()
        }
    }
}
