package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.executor.ReadOnlyActionExecutor
import io.github.wonceylan.wishghost.executor.TaskExecutionEngine
import io.github.wonceylan.wishghost.executor.TaskWakeLockManager
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplaySwitchResult
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayTasksPayload
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TaskKeepAliveControllerTest {

    private class FakeWakeLockBackend : WakeLockLeaseBackend {
        var held: Boolean = false
            private set
        var acquireCount: Int = 0
            private set
        var releaseCount: Int = 0
            private set
        var failReleaseRemaining: Int = 0
        val acquiredTimeoutsMs = mutableListOf<Long>()

        override fun acquire(timeoutMs: Long) {
            held = true
            acquireCount++
            acquiredTimeoutsMs.add(timeoutMs)
        }

        override fun release() {
            if (held) {
                if (failReleaseRemaining > 0) {
                    failReleaseRemaining--
                    return
                }
                held = false
                releaseCount++
            }
        }

        override fun isHeld(): Boolean = held
    }

    private class InMemoryAuditLog : AuditLogRepository {
        val entries = mutableListOf<AuditEntry>()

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

        override fun recent(limit: Int): List<AuditEntry> = entries.takeLast(limit).asReversed()
        override fun exportJsonl(limit: Int?): String = AuditHashChain.toJsonl(entries)
        override fun verifyIntegrity(): ChainVerificationResult = AuditHashChain.verifyChain(entries)
    }

    @Test
    fun `task execution holds PARTIAL_WAKE_LOCK capped at 10m, releases on finish, and audits start and end`() = runBlocking {
        val backend = FakeWakeLockBackend()
        val auditLog = InMemoryAuditLog()
        var nowMs = 1_000_000L
        val snapshots = mutableListOf<KeepAliveSnapshot>()

        val controller = TaskKeepAliveController(
            wakeLockBackend = backend,
            auditLogger = { action, code, summary ->
                auditLog.append(
                    taskId = "keepalive",
                    action = action,
                    resultCode = code,
                    localRequiresApproval = false,
                    summary = summary,
                    timestampSec = nowMs / 1000L,
                )
            },
            onStateChanged = { snapshots.add(it) },
            nowMsProvider = { nowMs },
        )

        assertEquals(600_000L, TaskWakeLockManager.MAX_WAKELOCK_MS)
        assertFalse(controller.isKeepAliveActive())
        assertFalse(backend.isHeld())

        val result = controller.withTaskWakeLockSuspend(900_000L) {
            assertTrue(controller.isKeepAliveActive())
            assertTrue(controller.hasActiveTaskOrVirtualDisplay())
            assertTrue(backend.isHeld())
            assertEquals(listOf(600_000L), backend.acquiredTimeoutsMs)
            nowMs += 4_000L
            "done"
        }

        assertEquals("done", result)
        assertFalse(controller.isKeepAliveActive())
        assertFalse(controller.hasActiveTaskOrVirtualDisplay())
        assertFalse(backend.isHeld())
        assertEquals(1, backend.acquireCount)
        assertEquals(1, backend.releaseCount)

        assertEquals(2, auditLog.entries.size)
        assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_START, auditLog.entries[0].action)
        assertEquals(ErrorCodes.OK, auditLog.entries[0].resultCode)
        assertTrue(auditLog.entries[0].summary.contains("PARTIAL_WAKE_LOCK"))
        assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_END, auditLog.entries[1].action)
        assertEquals(ErrorCodes.OK, auditLog.entries[1].resultCode)
        assertTrue(auditLog.entries[1].summary.contains("4s"))
        assertTrue(auditLog.verifyIntegrity().valid)
        assertTrue(snapshots.last().activeTaskCount == 0)
        assertFalse(snapshots.last().isActive)
    }

    @Test
    fun `virtual display keeps wake lock alive across tasks until all virtual displays are destroyed`() {
        val backend = FakeWakeLockBackend()
        val auditLog = InMemoryAuditLog()
        var nowMs = 2_000_000L

        val controller = TaskKeepAliveController(
            wakeLockBackend = backend,
            auditLogger = { action, code, summary ->
                auditLog.append(
                    taskId = "keepalive",
                    action = action,
                    resultCode = code,
                    localRequiresApproval = false,
                    summary = summary,
                    timestampSec = nowMs / 1000L,
                )
            },
            nowMsProvider = { nowMs },
        )

        // Create display 2 inside task 1
        controller.withTaskWakeLock {
            controller.onVirtualDisplayCreated(2)
        }
        assertTrue(backend.isHeld())
        assertTrue(controller.isKeepAliveActive())
        assertTrue(controller.snapshot().hasActiveVirtualDisplay)
        assertEquals(setOf(2), controller.snapshot().activeVirtualDisplayIds)
        assertEquals(1, auditLog.entries.size)
        assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_START, auditLog.entries[0].action)

        // Create display 3 and destroy display 2 -> still alive because display 3 remains
        nowMs += 10_000L
        controller.onVirtualDisplayCreated(3)
        controller.onVirtualDisplayDestroyed(2)
        assertTrue(backend.isHeld())
        assertEquals(setOf(3), controller.snapshot().activeVirtualDisplayIds)
        assertEquals(1, auditLog.entries.size)

        // Destroy display 3 inside task -> stays held until task finishes, then releases once
        nowMs += 5_000L
        controller.withTaskWakeLock {
            controller.onVirtualDisplayDestroyed(3)
            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())
        }

        assertFalse(backend.isHeld())
        assertFalse(controller.isKeepAliveActive())
        assertTrue(controller.snapshot().activeVirtualDisplayIds.isEmpty())
        assertEquals(1, backend.releaseCount)
        assertEquals(2, auditLog.entries.size)
        assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_END, auditLog.entries[1].action)
        assertTrue(auditLog.entries[1].summary.contains("15s"))
        assertTrue(auditLog.verifyIntegrity().valid)
    }

    @Test
    fun `active task and virtual display auto-renew via heartbeat past maxWakeLockMs without interruption until finished`() = runBlocking {
        val backend = FakeWakeLockBackend()
        val auditLog = InMemoryAuditLog()
        val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        var nowMs = 3_000_000L

        val controller = TaskKeepAliveController(
            wakeLockBackend = backend,
            auditLogger = { action, code, summary ->
                auditLog.append(
                    taskId = "keepalive",
                    action = action,
                    resultCode = code,
                    localRequiresApproval = false,
                    summary = summary,
                    timestampSec = nowMs / 1000L,
                )
            },
            maxWakeLockMs = 150L,
            renewIntervalMs = 50L,
            nowMsProvider = { nowMs },
            scope = testScope,
        )

        try {
            controller.onVirtualDisplayCreated(7)
            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())

            // Wait well past 2x maxWakeLockMs (150ms) -> heartbeat renewals keep lock and virtual display alive
            delay(340L)
            nowMs += 340L

            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())
            assertEquals(setOf(7), controller.snapshot().activeVirtualDisplayIds)
            assertTrue(controller.renewalCount() >= 3)
            assertTrue(backend.acquireCount >= 4)
            assertEquals(0, backend.releaseCount)
            assertEquals(1, auditLog.entries.size)
            assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_START, auditLog.entries[0].action)

            // Even if leak guard callback fires while active, it must renew instead of interrupting
            val genBeforeGuard = controller.currentLeaseGeneration()
            controller.onLeakGuardTimeout(genBeforeGuard)
            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())
            assertTrue(controller.currentLeaseGeneration() > genBeforeGuard)
            assertEquals(1, auditLog.entries.size)

            // Ending active state releases cleanly
            controller.onVirtualDisplayDestroyed(7)
            assertFalse(backend.isHeld())
            assertFalse(controller.isKeepAliveActive())
            assertTrue(controller.snapshot().activeVirtualDisplayIds.isEmpty())
            assertEquals(1, backend.releaseCount)
            assertEquals(2, auditLog.entries.size)
            assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_END, auditLog.entries[1].action)
            assertEquals(ErrorCodes.OK, auditLog.entries[1].resultCode)
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun `virtual display keepalive runs 20 minutes continuously with 5-minute heartbeat renewals unchanged`() {
        val backend = FakeWakeLockBackend()
        val auditLog = InMemoryAuditLog()
        var nowMs = 10_000_000L

        val controller = TaskKeepAliveController(
            wakeLockBackend = backend,
            auditLogger = { action, code, summary ->
                auditLog.append(
                    taskId = "keepalive",
                    action = action,
                    resultCode = code,
                    localRequiresApproval = false,
                    summary = summary,
                    timestampSec = nowMs / 1000L,
                )
            },
            nowMsProvider = { nowMs },
        )

        assertEquals(300_000L, TaskKeepAliveController.DEFAULT_RENEW_INTERVAL_MS)
        controller.onVirtualDisplayCreated(9)
        assertTrue(backend.isHeld())
        assertTrue(controller.isKeepAliveActive())
        assertEquals(listOf(600_000L), backend.acquiredTimeoutsMs)

        // Simulate 5m, 10m, 15m heartbeats across a 20-minute (1,200,000 ms) virtual display session
        repeat(3) {
            nowMs += TaskKeepAliveController.DEFAULT_RENEW_INTERVAL_MS
            controller.onHeartbeatTick(controller.currentLeaseGeneration())
            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())
            assertEquals(0, backend.releaseCount)
        }

        // At 15m..20m even a leak-guard callback while virtual display is active must renew instead of releasing
        nowMs += TaskKeepAliveController.DEFAULT_RENEW_INTERVAL_MS
        controller.onLeakGuardTimeout(controller.currentLeaseGeneration())
        assertTrue(backend.isHeld())
        assertTrue(controller.isKeepAliveActive())
        assertEquals(5, backend.acquireCount)
        assertEquals(listOf(600_000L, 600_000L, 600_000L, 600_000L, 600_000L), backend.acquiredTimeoutsMs)
        assertEquals(1, auditLog.entries.size)

        // Virtual display destroyed at 20 minutes -> releases once and logs 1200s
        controller.onVirtualDisplayDestroyed(9)
        assertFalse(backend.isHeld())
        assertFalse(controller.isKeepAliveActive())
        assertEquals(1, backend.releaseCount)
        assertEquals(2, auditLog.entries.size)
        assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_START, auditLog.entries[0].action)
        assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_END, auditLog.entries[1].action)
        assertEquals(ErrorCodes.OK, auditLog.entries[1].resultCode)
        assertTrue(auditLog.entries[1].summary.contains("1200s"))
        assertTrue(auditLog.verifyIntegrity().valid)
    }

    @Test
    fun `task-only keepalive enforces 10-minute absolute ceiling and force-releases without affecting virtual displays`() = runBlocking {
        // 1. 虚拟时钟校验默认 10 分钟绝对上限
        val backend = FakeWakeLockBackend()
        val auditLog = InMemoryAuditLog()
        var nowMs = 20_000_000L
        val snapshots = mutableListOf<KeepAliveSnapshot>()

        val controller = TaskKeepAliveController(
            wakeLockBackend = backend,
            auditLogger = { action, code, summary ->
                auditLog.append(
                    taskId = "keepalive",
                    action = action,
                    resultCode = code,
                    localRequiresApproval = false,
                    summary = summary,
                    timestampSec = nowMs / 1000L,
                )
            },
            onStateChanged = { snapshots.add(it) },
            nowMsProvider = { nowMs },
        )

        assertEquals(600_000L, TaskKeepAliveController.TASK_ONLY_ABSOLUTE_MAX_MS)
        controller.onTaskStarted(TaskWakeLockManager.MAX_WAKELOCK_MS)
        assertTrue(backend.isHeld())
        assertTrue(controller.isKeepAliveActive())
        assertEquals(listOf(600_000L), backend.acquiredTimeoutsMs)

        // 5 分钟时仍在 10 分钟上限内，允许保持，但剩余租约不超过 5 分钟
        nowMs += TaskKeepAliveController.DEFAULT_RENEW_INTERVAL_MS
        controller.onHeartbeatTick(controller.currentLeaseGeneration())
        assertTrue(backend.isHeld())
        assertTrue(controller.isKeepAliveActive())
        assertEquals(300_000L, backend.acquiredTimeoutsMs.last())

        // 到达 10 分钟绝对上限：强制释放 WakeLock，不继续续期
        nowMs += TaskKeepAliveController.DEFAULT_RENEW_INTERVAL_MS
        controller.onHeartbeatTick(controller.currentLeaseGeneration())
        assertFalse(backend.isHeld())
        assertFalse(controller.isKeepAliveActive())
        assertFalse(controller.hasActiveTaskOrVirtualDisplay())
        assertEquals(1, backend.releaseCount)
        assertEquals(2, auditLog.entries.size)
        assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_END, auditLog.entries[1].action)
        assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, auditLog.entries[1].resultCode)
        assertTrue(auditLog.entries[1].summary.contains("600s"))
        assertFalse(snapshots.last().isActive)

        // 后续阻塞任务最终退出调用 onTaskFinished 时应幂等无副作用
        controller.onTaskFinished()
        assertEquals(1, backend.releaseCount)
        assertEquals(2, auditLog.entries.size)
        assertTrue(auditLog.verifyIntegrity().valid)

        // 2. 协程定时器实时校验：仅任务保活到期自动强制释放，不再无限续期
        val rtBackend = FakeWakeLockBackend()
        val rtAuditLog = InMemoryAuditLog()
        val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val rtController = TaskKeepAliveController(
                wakeLockBackend = rtBackend,
                auditLogger = { action, code, summary ->
                    rtAuditLog.append(
                        taskId = "keepalive",
                        action = action,
                        resultCode = code,
                        localRequiresApproval = false,
                        summary = summary,
                        timestampSec = 1_800_000_000L,
                    )
                },
                maxWakeLockMs = 120L,
                renewIntervalMs = 40L,
                maxTaskOnlyKeepAliveMs = 120L,
                nowMsProvider = { System.currentTimeMillis() },
                scope = testScope,
            )
            rtController.onTaskStarted(120L)
            assertTrue(rtBackend.isHeld())
            delay(260L)
            assertFalse("Task-only keepalive must force-release once absolute cap elapses", rtBackend.isHeld())
            assertFalse(rtController.isKeepAliveActive())
            assertEquals(1, rtBackend.releaseCount)
            assertEquals(2, rtAuditLog.entries.size)
            assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, rtAuditLog.entries[1].resultCode)
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun `leak guard triggers only when active markers disappear while wake lock remains unreleased`() = runBlocking {
        val backend = FakeWakeLockBackend()
        val auditLog = InMemoryAuditLog()
        val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        var nowMs = 3_000_000L

        val controller = TaskKeepAliveController(
            wakeLockBackend = backend,
            auditLogger = { action, code, summary ->
                auditLog.append(
                    taskId = "keepalive",
                    action = action,
                    resultCode = code,
                    localRequiresApproval = false,
                    summary = summary,
                    timestampSec = nowMs / 1000L,
                )
            },
            maxWakeLockMs = 150L,
            renewIntervalMs = 50L,
            nowMsProvider = { nowMs },
            scope = testScope,
        )

        try {
            controller.onVirtualDisplayCreated(7)
            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())

            // Simulate active marker disappearing while WakeLock fails to release on first attempt
            backend.failReleaseRemaining = 1
            controller.onVirtualDisplayDestroyed(7)
            assertFalse(controller.hasActiveTaskOrVirtualDisplay())
            assertTrue(controller.snapshot().activeVirtualDisplayIds.isEmpty())
            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())
            val acquiresBeforeWait = backend.acquireCount

            // Wait past renew interval (50ms) and leak guard timeout (150ms)
            delay(260L)

            // Heartbeat must NOT have renewed without active markers; leak guard forced release instead
            assertEquals(acquiresBeforeWait, backend.acquireCount)
            assertFalse(backend.isHeld())
            assertFalse(controller.isKeepAliveActive())
            assertEquals(2, auditLog.entries.size)
            assertEquals(TaskKeepAliveController.ACTION_KEEPALIVE_END, auditLog.entries[1].action)
            assertEquals(ErrorCodes.ERR_RELAY_TIMEOUT, auditLog.entries[1].resultCode)

            // Stale generation calls must be ignored when a fresh lease is active
            controller.onTaskStarted(150L)
            val activeGen = controller.currentLeaseGeneration()
            controller.onLeakGuardTimeout(expectedGeneration = activeGen - 1L)
            controller.onHeartbeatTick(expectedGeneration = activeGen - 1L)
            assertTrue(backend.isHeld())
            assertTrue(controller.isKeepAliveActive())
            controller.onTaskFinished()
            assertFalse(backend.isHeld())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun `end to end TaskExecutionEngine and VirtualDisplayActionHandlers lifecycle keeps wake lock until display destroy`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val replayStore = InMemoryReplayStore()
        val auditLog = InMemoryAuditLog()
        val backend = FakeWakeLockBackend()
        val nowSec = 1_800_004_000L

        val config = PairingConfig(
            relayUrl = "wss://relay.example.invalid:8443/v1/ws",
            deviceToken = "placeholder_device_token_123456",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
            deviceId = "phone-01",
            brainId = "brain-main",
        )

        val keepAlive = TaskKeepAliveController(
            wakeLockBackend = backend,
            auditLogger = { action, code, summary ->
                auditLog.append(
                    taskId = "keepalive",
                    action = action,
                    resultCode = code,
                    localRequiresApproval = false,
                    summary = summary,
                    timestampSec = nowSec,
                )
            },
            nowMsProvider = { nowSec * 1000L },
        )

        val fakeShizuku = object : ShizukuVirtualDisplayOperations {
            override fun ping() = ShizukuOperationResult.Success("pong")
            override fun createVirtualDisplay(name: String, width: Int, height: Int, densityDpi: Int) =
                ShizukuOperationResult.Success(5)
            override fun destroyVirtualDisplay(displayId: Int) = ShizukuOperationResult.Success(Unit)
            override fun launchAppOnDisplay(packageName: String, activityName: String?, displayId: Int) =
                ShizukuOperationResult.Success(Unit)
            override fun injectTap(displayId: Int, x: Float, y: Float) = ShizukuOperationResult.Success(Unit)
            override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long) =
                ShizukuOperationResult.Success(Unit)
            override fun injectSwipe(displayId: Int, x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) =
                ShizukuOperationResult.Success(Unit)
            override fun injectKey(displayId: Int, keyCode: Int) = ShizukuOperationResult.Success(Unit)
            override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int) =
                ShizukuOperationResult.Success(byteArrayOf(1, 2, 3))
            override fun listDisplayTasks(displayId: Int) =
                ShizukuOperationResult.Success(VirtualDisplayTasksPayload(displayId, 0, 0, emptyList()))
            override fun switchTaskOnDisplay(displayId: Int, taskId: Int?, packageName: String?) =
                ShizukuOperationResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "unused", ShizukuStatus.READY)
        }

        val vdHandlers = VirtualDisplayActionHandlers(
            shizukuOps = fakeShizuku,
            isPausedProvider = { false },
            onVirtualDisplayCreated = { keepAlive.onVirtualDisplayCreated(it) },
            onVirtualDisplayDestroyed = { keepAlive.onVirtualDisplayDestroyed(it) },
        )

        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = replayStore,
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject) =
                    ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "success")
            },
            isPausedProvider = { false },
            wakeLockManager = keepAlive,
            nowSecProvider = { nowSec },
            virtualDisplayExecutor = vdHandlers,
        )

        fun sendFromBrain(taskId: String, seq: Long, innerJson: String): String {
            val env = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_REQUEST,
                taskId = taskId,
                seq = seq,
                senderId = "brain-main",
                recipientId = "phone-01",
                innerPayloadJson = innerJson,
                senderKeys = brainKeys,
                recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
                issuedAtSec = nowSec,
            )
            return EnvelopeCodec.encodeEnvelopeJson(env)
        }

        // 1. display.create -> keepalive.start + display.create; WakeLock stays held
        val createResp = engine.onEncryptedEnvelopeReceived(
            sendFromBrain("task-vd-001", 1L, """{"action":"display.create","params":{}}"""),
        )!!
        val openedCreate = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = createResp,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = "phone-01",
            expectedRecipientId = "brain-main",
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-vd-001",
            expectedSeq = 1L,
            nowSec = nowSec,
        )
        assertEquals(true, (openedCreate.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertTrue(backend.isHeld())
        assertTrue(keepAlive.isKeepAliveActive())
        assertEquals(setOf(5), keepAlive.snapshot().activeVirtualDisplayIds)

        // 2. display.tap on display 5 -> WakeLock stays held throughout and after
        engine.onEncryptedEnvelopeReceived(
            sendFromBrain("task-vd-002", 2L, """{"action":"display.tap","params":{"display_id":5,"x":10,"y":20}}"""),
        )!!
        assertTrue(backend.isHeld())
        assertTrue(keepAlive.isKeepAliveActive())

        // 3. display.destroy on display 5 -> WakeLock released + keepalive.end logged
        engine.onEncryptedEnvelopeReceived(
            sendFromBrain("task-vd-003", 3L, """{"action":"display.destroy","params":{"display_id":5}}"""),
        )!!
        assertFalse(backend.isHeld())
        assertFalse(keepAlive.isKeepAliveActive())
        assertTrue(keepAlive.snapshot().activeVirtualDisplayIds.isEmpty())

        val actions = auditLog.entries.map { it.action }
        assertEquals(
            listOf(
                TaskKeepAliveController.ACTION_KEEPALIVE_START,
                "display.create",
                "display.tap",
                "display.destroy",
                TaskKeepAliveController.ACTION_KEEPALIVE_END,
            ),
            actions,
        )
        assertTrue(auditLog.verifyIntegrity().valid)
    }
}
