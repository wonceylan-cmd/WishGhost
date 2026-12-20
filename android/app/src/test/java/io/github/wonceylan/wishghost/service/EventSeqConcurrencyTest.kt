package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.HandoffEventPayload
import io.github.wonceylan.wishghost.crypto.InMemoryEventSeqStore
import io.github.wonceylan.wishghost.crypto.OuterEnvelope
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class EventSeqConcurrencyTest {

    private class NoOpAuditLog : AuditLogRepository {
        override fun append(
            taskId: String,
            action: String,
            resultCode: String,
            localRequiresApproval: Boolean,
            redactedCount: Int,
            summary: String,
            timestampSec: Long,
        ): AuditEntry = AuditHashChain.createChainedEntry(
            prevHash = AuditHashChain.GENESIS_HASH,
            timestampSec = timestampSec,
            taskId = taskId,
            action = action,
            resultCode = resultCode,
            localRequiresApproval = localRequiresApproval,
            redactedCount = redactedCount,
            summary = summary,
        )

        override fun recent(limit: Int): List<AuditEntry> = emptyList()
        override fun exportJsonl(limit: Int?): String = ""
        override fun verifyIntegrity(): ChainVerificationResult = ChainVerificationResult(true, 0)
    }

    @Test
    fun `ui notification and handoff reporters sharing EventSeqStore emit strictly monotonic seq order under concurrency`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )
        val sharedSeqStore = InMemoryEventSeqStore()
        val auditLog = NoOpAuditLog()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val nowSec = 1_800_010_000L

        val observedSeqsInArrivalOrder = CopyOnWriteArrayList<Long>()
        val counter = AtomicInteger(0)
        val senderLock = Any()
        val phoneSignPub = PublicKeyCodec.fromSpkiBase64(phoneKeys.getSignPublicKeySpkiBase64(), "phone_sign_pubkey")
        val jsonCodec = Json { ignoreUnknownKeys = true }

        val envelopeSender: (String) -> Boolean = { raw ->
            // Small sleep amplifies any missing outer lock between nextSeq() and send()
            Thread.sleep(2L)
            val env = jsonCodec.decodeFromString<OuterEnvelope>(raw)
            synchronized(senderLock) {
                observedSeqsInArrivalOrder.add(env.seq)
            }
            // Verify signature & decryptability
            EnvelopeCodec.openEnvelope(
                env = env,
                expectedMsgType = env.msgType,
                expectedSenderId = config.deviceId,
                expectedRecipientId = config.brainId,
                senderSignPubKey = phoneSignPub,
                recipientKeys = brainKeys,
                nowSec = nowSec + 1L,
            )
            true
        }

        val uiReporter = UiChangeEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = sharedSeqStore,
            auditLog = auditLog,
            isPausedProvider = { false },
            envelopeSender = envelopeSender,
            scope = scope,
            debounceMs = 5L,
            nowMsProvider = { nowSec * 1000L },
            nowSecProvider = { nowSec },
            taskIdFactory = { "evt-ui-${counter.incrementAndGet()}" },
        )
        val notifReporter = NotificationEventReporter(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = sharedSeqStore,
            auditLog = auditLog,
            whitelistProvider = { setOf("com.example.a", "com.example.b") },
            isPausedProvider = { false },
            envelopeSender = envelopeSender,
            scope = scope,
            debounceMs = 5L,
            nowMsProvider = { nowSec * 1000L },
            nowSecProvider = { nowSec },
            taskIdFactory = { "evt-notif-${counter.incrementAndGet()}" },
        )
        val handoffSender = EncryptedHandoffEventSender(
            configProvider = { config },
            phoneKeys = phoneKeys,
            eventSeqStore = sharedSeqStore,
            isPausedProvider = { false },
            envelopeSender = envelopeSender,
            nowSecProvider = { nowSec },
            taskIdFactory = { "evt-ho-${counter.incrementAndGet()}" },
        )

        try {
            val rounds = 8
            val startLatch = CountDownLatch(1)
            val doneLatch = CountDownLatch(3)

            val t1 = thread {
                startLatch.await()
                repeat(rounds) { idx ->
                    uiReporter.onUiEvent(idx + 1, "com.example.ui", UiChangeEventReporter.EVENT_TYPE_WINDOW_STATE_CHANGED, 1000L + idx)
                    Thread.sleep(8L)
                }
                doneLatch.countDown()
            }
            val t2 = thread {
                startLatch.await()
                repeat(rounds) { idx ->
                    val pkg = if (idx % 2 == 0) "com.example.a" else "com.example.b"
                    notifReporter.onNotificationPosted(pkg, "Title $idx", "Body $idx", 2000L + idx, false)
                    Thread.sleep(8L)
                }
                doneLatch.countDown()
            }
            val t3 = thread {
                startLatch.await()
                repeat(rounds) { idx ->
                    handoffSender.sendHandoffEvent(
                        HandoffEventPayload(
                            handoffId = "ho-$idx",
                            taskId = "task-$idx",
                            packageName = "com.example.login",
                            reason = PasswordHandoffPolicy.REASON_PASSWORD_INPUT,
                            timeoutSec = 180L,
                        ),
                    )
                    Thread.sleep(8L)
                }
                doneLatch.countDown()
            }

            startLatch.countDown()
            doneLatch.await(10, TimeUnit.SECONDS)
            t1.join(2_000L)
            t2.join(2_000L)
            t3.join(2_000L)

            // Wait for any remaining debounced UI / notification jobs
            delay(250L)

            val total = observedSeqsInArrivalOrder.size
            assertEquals(sharedSeqStore.currentSeq().toInt(), total)
            assertEquals((1L..total.toLong()).toList(), observedSeqsInArrivalOrder.toList())
        } finally {
            uiReporter.shutdown()
            notifReporter.shutdown()
            scope.cancel()
        }
    }
}
