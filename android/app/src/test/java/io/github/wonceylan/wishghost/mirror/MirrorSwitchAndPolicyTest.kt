package io.github.wonceylan.wishghost.mirror

import android.content.SharedPreferences
import io.github.wonceylan.wishghost.audit.AuditEntry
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
import io.github.wonceylan.wishghost.guard.ActionPolicy
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.PolicyDecision
import io.github.wonceylan.wishghost.shizuku.ShellDisplayHelperProtocol
import io.github.wonceylan.wishghost.ui.MirrorSwitchUiSpec
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MirrorSwitchAndPolicyTest {

    private class FakeMirrorBackend(
        var startResult: MirrorBackendStartResult = MirrorBackendStartResult(started = true),
    ) : MirrorSessionBackend {
        val startCalls = mutableListOf<Triple<Int, MirrorEncoderConfig, MirrorOutputSink>>()
        val stopCalls = mutableListOf<Pair<Int?, String>>()

        override fun startMirror(
            displayId: Int,
            config: MirrorEncoderConfig,
            outputSink: MirrorOutputSink,
        ): MirrorBackendStartResult {
            MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
            startCalls.add(Triple(displayId, config, outputSink))
            return startResult
        }

        override fun stopMirror(displayId: Int?, reason: String) {
            stopCalls.add(displayId to reason)
        }
    }

    private class FakeSharedPreferences : SharedPreferences {
        private val data = LinkedHashMap<String, Any?>()
        private val listeners = LinkedHashSet<SharedPreferences.OnSharedPreferenceChangeListener>()

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(data)
        override fun getString(key: String?, defValue: String?): String? = data[key] as? String ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            data[key] as? MutableSet<String> ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = data[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = data[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = data[key] as? Float ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = data[key] as? Boolean ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)
        override fun edit(): SharedPreferences.Editor = FakeEditor()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
            if (listener != null) listeners.add(listener)
        }
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
            if (listener != null) listeners.remove(listener)
        }

        private inner class FakeEditor : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, Any?>()
            private var clearAll = false

            override fun putString(key: String?, value: String?): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = apply { if (key != null) pending[key] = values }
            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?): SharedPreferences.Editor = apply { if (key != null) pending[key] = null }
            override fun clear(): SharedPreferences.Editor = apply { clearAll = true }
            override fun commit(): Boolean { apply(); return true }
            override fun apply() {
                if (clearAll) data.clear()
                val changedKeys = pending.keys.toList()
                pending.forEach { (k, v) -> if (v == null) data.remove(k) else data[k] = v }
                val snapshotListeners = listeners.toList()
                changedKeys.forEach { key ->
                    snapshotListeners.forEach { it.onSharedPreferenceChanged(this@FakeSharedPreferences, key) }
                }
            }
        }
    }

    private class FakeAuditLog : AuditLogRepository {
        val entries = mutableListOf<Triple<String, String, String>>()
        override fun append(
            taskId: String,
            action: String,
            resultCode: String,
            localRequiresApproval: Boolean,
            redactedCount: Int,
            summary: String,
            timestampSec: Long,
        ): AuditEntry {
            entries.add(Triple(action, resultCode, summary))
            return AuditEntry(
                id = entries.size.toLong(),
                timestampSec = timestampSec,
                taskId = taskId,
                action = action,
                resultCode = resultCode,
                localRequiresApproval = localRequiresApproval,
                redactedCount = redactedCount,
                summary = summary,
                prevHash = "0",
                entryHash = "h${entries.size}",
            )
        }

        override fun recent(limit: Int): List<AuditEntry> = emptyList()
        override fun verifyIntegrity(): ChainVerificationResult = ChainVerificationResult(true, entries.size, null)
        override fun exportJsonl(limit: Int?): String = ""
    }

    @Test
    fun defaultStateIsOffWith30MinuteAutoOffAndZeroBackendCalls() {
        val store = InMemoryMirrorSwitchStore()
        val backend = FakeMirrorBackend()
        val coordinator = MirrorSwitchCoordinator(
            store = store,
            backend = backend,
            activeVirtualDisplayProvider = { 2 },
        )

        val state = coordinator.currentState()
        assertFalse(state.enabled)
        assertEquals(MirrorRuntimePhase.OFF, state.runtimePhase)
        assertEquals(30, state.autoOffMinutes)
        assertEquals(
            listOf(15, 30, 60, MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES),
            MirrorSwitchPolicy.ALLOWED_AUTO_OFF_MINUTES,
        )
        assertTrue(backend.startCalls.isEmpty())
        assertTrue(backend.stopCalls.isEmpty())
        assertNull(MirrorSwitchPolicy.buildNotificationSpec(state, 1_000L))
    }

    @Test
    fun sharedPrefsStorePersistsStateAndSyncsAcrossInstances() {
        val prefs = FakeSharedPreferences()
        val storeA = SharedPrefsMirrorSwitchStore(prefs)
        var externalSeen: MirrorSwitchState? = null
        val storeB = SharedPrefsMirrorSwitchStore(prefs) { externalSeen = it }

        // Default cold start
        assertFalse(storeA.isEnabled())
        assertEquals(30, storeA.getAutoOffMinutes())

        // Write from A, B listener syncs immediately
        val enabled = storeA.saveEnabled(
            enabled = true,
            enabledAtMs = 1_000L,
            autoOffDeadlineMs = 1_000L + 15L * 60L * 1000L,
            autoOffMinutes = 15,
            source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
        )
        assertTrue(enabled.enabled)
        assertEquals(15, enabled.autoOffMinutes)
        assertTrue(storeB.isEnabled())
        assertEquals(15, storeB.getAutoOffMinutes())
        assertNotNull(externalSeen)
        assertTrue(externalSeen!!.enabled)

        // Fresh instance simulates process restart
        val storeC = SharedPrefsMirrorSwitchStore(prefs)
        val reloaded = storeC.loadSnapshot()
        assertTrue(reloaded.enabled)
        assertEquals(15, reloaded.autoOffMinutes)
        assertEquals(1_000L, reloaded.enabledAtMs)
        assertEquals(1_000L + 15L * 60L * 1000L, reloaded.autoOffDeadlineMs)

        storeA.dispose()
        storeB.dispose()
        storeC.dispose()
    }

    @Test
    fun enableWithoutVirtualDisplayWaitsThenStartsWhenCreatedAndStopsWhenDestroyed() {
        var currentNow = 10_000L
        var activeDisplay: Int? = null
        val backend = FakeMirrorBackend()
        val coordinator = MirrorSwitchCoordinator(
            store = InMemoryMirrorSwitchStore(),
            backend = backend,
            sinkFactory = NoOpMirrorSinkFactory,
            activeVirtualDisplayProvider = { activeDisplay },
            nowMsProvider = { currentNow },
        )

        val waiting = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertTrue(waiting.enabled)
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, waiting.runtimePhase)
        assertNull(waiting.activeDisplayId)
        assertTrue(backend.startCalls.isEmpty())

        // Main display id=0 or negative must be ignored
        coordinator.onVirtualDisplayCreated(0)
        coordinator.onVirtualDisplayCreated(-1)
        assertTrue(backend.startCalls.isEmpty())
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, coordinator.currentState().runtimePhase)

        // Virtual display created -> starts automatically
        activeDisplay = 5
        val running = coordinator.onVirtualDisplayCreated(5)
        assertEquals(MirrorRuntimePhase.RUNNING, running.runtimePhase)
        assertEquals(5, running.activeDisplayId)
        assertEquals(1, backend.startCalls.size)
        assertEquals(5, backend.startCalls[0].first)
        val sink = backend.startCalls[0].third as NoOpMirrorSink
        assertFalse(sink.isClosed)

        // Virtual display destroyed -> stops mirror & waits for next display
        activeDisplay = null
        val pausedForDisplay = coordinator.onVirtualDisplayDestroyed(5)
        assertTrue(pausedForDisplay.enabled)
        assertEquals(MirrorRuntimePhase.WAITING_FOR_DISPLAY, pausedForDisplay.runtimePhase)
        assertNull(pausedForDisplay.activeDisplayId)
        assertEquals(1, backend.stopCalls.size)
        assertEquals(5 to MirrorSwitchPolicy.STOP_REASON_DISPLAY_DESTROYED, backend.stopCalls[0])
        assertTrue(sink.isClosed)

        // Manual disable clears everything
        val off = coordinator.disable(MirrorSwitchPolicy.STOP_REASON_MANUAL, MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertFalse(off.enabled)
        assertEquals(MirrorRuntimePhase.OFF, off.runtimePhase)
        assertEquals(MirrorSwitchPolicy.STOP_REASON_MANUAL, off.lastReason)
    }

    @Test
    fun autoOffTimerTriggersStopMirrorAndResetsSwitch() {
        var nowMs = 1_000_000L
        val backend = FakeMirrorBackend()
        val store = InMemoryMirrorSwitchStore()
        val audits = mutableListOf<String>()
        val coordinator = MirrorSwitchCoordinator(
            store = store,
            backend = backend,
            activeVirtualDisplayProvider = { 3 },
            nowMsProvider = { nowMs },
            auditLogger = { action, _, _, _ -> audits.add(action) },
        )

        coordinator.setAutoOffMinutes(15, MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        val started = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(MirrorRuntimePhase.RUNNING, started.runtimePhase)
        assertEquals(nowMs + 15L * 60L * 1000L, started.autoOffDeadlineMs)

        // 14m59s later: still running
        nowMs += 15L * 60L * 1000L - 1_000L
        assertFalse(coordinator.checkAutoOff())
        assertTrue(coordinator.currentState().enabled)
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.currentState().runtimePhase)
        assertTrue(backend.stopCalls.isEmpty())

        // Exact deadline: auto-off fires
        nowMs += 1_000L
        assertTrue(coordinator.checkAutoOff())
        val after = coordinator.currentState()
        assertFalse(after.enabled)
        assertEquals(MirrorRuntimePhase.OFF, after.runtimePhase)
        assertEquals(MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT, after.lastReason)
        assertFalse(store.isEnabled())
        assertEquals(1, backend.stopCalls.size)
        assertEquals(3 to MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT, backend.stopCalls[0])
        assertTrue(audits.contains(MirrorSwitchPolicy.AUDIT_ACTION_AUTO_OFF))
    }

    @Test
    fun coldStartWithExpiredPersistedDeadlineImmediatelyTurnsOff() {
        val expiredStore = InMemoryMirrorSwitchStore(
            initialEnabled = true,
            initialAutoOffMinutes = 30,
            initialEnabledAtMs = 1_000L,
            initialAutoOffDeadlineMs = 2_000L,
        )
        val backend = FakeMirrorBackend()
        val coordinator = MirrorSwitchCoordinator(
            store = expiredStore,
            backend = backend,
            activeVirtualDisplayProvider = { 4 },
            nowMsProvider = { 5_000L },
        )

        assertFalse(coordinator.currentState().enabled)
        assertFalse(expiredStore.isEnabled())
        assertEquals(MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT, coordinator.currentState().lastReason)
        assertTrue(backend.startCalls.isEmpty())
    }

    @Test
    fun notificationSpecShowsTitleAndCloseActionOnlyWhenEnabled() {
        val off = MirrorSwitchState(enabled = false, runtimePhase = MirrorRuntimePhase.OFF)
        assertNull(MirrorSwitchPolicy.buildNotificationSpec(off, 10_000L))

        val waiting = MirrorSwitchState(
            enabled = true,
            autoOffMinutes = 30,
            enabledAtMs = 10_000L,
            autoOffDeadlineMs = 10_000L + 30L * 60L * 1000L,
            runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
        )
        val waitingSpec = MirrorSwitchPolicy.buildNotificationSpec(waiting, 70_000L)
        assertNotNull(waitingSpec)
        assertEquals("围观镜像已开启", waitingSpec!!.title)
        assertEquals("关闭", waitingSpec.actionLabel)
        assertTrue(waitingSpec.isOngoing)
        assertTrue(waitingSpec.contentText.contains("等待虚拟副屏创建"))
        assertTrue(waitingSpec.contentText.contains("29 分"))

        val running = waiting.copy(runtimePhase = MirrorRuntimePhase.RUNNING, activeDisplayId = 7)
        val runningSpec = MirrorSwitchPolicy.buildNotificationSpec(running, 70_000L)!!
        assertTrue(runningSpec.contentText.contains("虚拟副屏 #7"))
        assertTrue(runningSpec.bigText.contains("主屏永不进入镜像通道"))

        val err = waiting.copy(
            runtimePhase = MirrorRuntimePhase.ERROR,
            lastError = PendingIpcMirrorSessionBackend.REASON_IPC_NOT_WIRED,
        )
        val errSpec = MirrorSwitchPolicy.buildNotificationSpec(err, 70_000L)!!
        assertTrue(errSpec.contentText.contains("暂未启动"))
    }

    @Test
    fun uiSpecDocumentsVirtualDisplayOnlyMainDisplayNeverAndDefault30Minutes() {
        assertEquals("围观镜像", MirrorSwitchUiSpec.SECTION_TITLE)
        assertTrue(MirrorSwitchUiSpec.SWITCH_DESCRIPTION.contains("虚拟副屏"))
        assertTrue(MirrorSwitchUiSpec.SWITCH_DESCRIPTION.contains("主屏永不镜像"))
        assertTrue(MirrorSwitchUiSpec.SWITCH_DESCRIPTION.contains("30 分钟"))
        assertTrue(MirrorSwitchUiSpec.SWITCH_DESCRIPTION.contains("智能体与远程指令无法开启"))
        assertEquals(
            listOf(15, 30, 60, MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES),
            MirrorSwitchUiSpec.autoOffPresetsMinutes,
        )
        assertEquals("15 分钟", MirrorSwitchUiSpec.presetButtonLabel(15))
        assertEquals("30 分钟", MirrorSwitchUiSpec.presetButtonLabel(30))
        assertEquals("60 分钟", MirrorSwitchUiSpec.presetButtonLabel(60))
        assertEquals("永不", MirrorSwitchUiSpec.presetButtonLabel(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES))
        assertTrue(MirrorSwitchUiSpec.formatStatusLine(MirrorSwitchState(), 0L).contains("零开销"))
    }

    @Test
    fun remoteMirrorActionsAreHardRejectedByActionPolicy() {
        val attemptedActions = listOf(
            "mirror.start",
            "mirror.enable",
            "mirror.on",
            "mirror.toggle",
            "mirror.set",
            "mirror.config",
            "mirror.stop",
            "mirror.status",
            "display.mirror",
            "display.mirror_start",
            "display.mirror_enable",
            "shizuku.mirror_start",
        )
        attemptedActions.forEach { action ->
            val decision = ActionPolicy.evaluate(
                action = action,
                remoteRequiresApproval = false,
                isPaused = false,
            )
            assertTrue("Expected Reject for $action", decision is PolicyDecision.Reject)
            val reject = decision as PolicyDecision.Reject
            assertEquals("Expected ERR_UNSUPPORTED_ACTION for $action", ErrorCodes.ERR_UNSUPPORTED_ACTION, reject.errorCode)
            assertTrue("Must force local approval flag for $action", reject.localRequiresApproval)
        }
    }

    @Test
    fun nonLocalSourcesCannotModifyMirrorSwitchOrStore() {
        val store = InMemoryMirrorSwitchStore()
        val coordinator = MirrorSwitchCoordinator(store = store)
        listOf("remote", "mcp", "agent", "brain").forEach { badSource ->
            assertThrowsIllegalArgument { coordinator.enable(source = badSource) }
            assertThrowsIllegalArgument { coordinator.disable(source = badSource) }
            assertThrowsIllegalArgument { coordinator.setAutoOffMinutes(15, source = badSource) }
            assertThrowsIllegalArgument {
                store.saveEnabled(true, 1L, 2L, 30, source = badSource)
            }
        }
    }

    @Test
    fun taskExecutionEngineHardRejectsSignedRemoteMirrorStartEnvelope() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = PairingConfig(
            relayUrl = "wss://relay.example.com/v1/ws",
            deviceId = "phone-1",
            deviceToken = "tok-1",
            brainId = "brain-1",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
        )
        val audit = FakeAuditLog()
        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = InMemoryReplayStore(),
            auditLog = audit,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    throw AssertionError("Read-only executor must never be invoked for $action")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { 1_700_000_000L },
        )
        val innerJson = buildJsonObject {
            put("action", "mirror.start")
            put("requires_approval", false)
            put("params", buildJsonObject { put("display_id", 2) })
        }.toString()
        val reqEnv = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-mirror-reject",
            senderId = config.brainId,
            recipientId = config.deviceId,
            seq = 1L,
            innerPayloadJson = innerJson,
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = 1_700_000_000L,
        )
        val rawResp = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(reqEnv))
        assertNotNull(rawResp)
        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = rawResp!!,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = config.deviceId,
            expectedRecipientId = config.brainId,
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            replayStore = InMemoryReplayStore(),
            nowSec = 1_700_000_000L,
        )
        assertEquals("false", opened.innerJson["ok"].toString())
        assertEquals("\"${ErrorCodes.ERR_UNSUPPORTED_ACTION}\"", opened.innerJson["code"].toString())
        assertTrue(audit.entries.any { it.first == "mirror.start" && it.second == ErrorCodes.ERR_UNSUPPORTED_ACTION })
    }

    @Test
    fun pendingIpcBackendHardRejectsMainDisplayAndDoesNotPretendStarted() {
        assertThrowsIllegalArgument {
            PendingIpcMirrorSessionBackend.startMirror(0, MirrorEncoderConfig(), NoOpMirrorSink())
        }
        val sink = NoOpMirrorSink()
        val res = PendingIpcMirrorSessionBackend.startMirror(2, MirrorEncoderConfig(), sink)
        assertFalse(res.started)
        assertTrue(sink.isClosed)
        assertEquals(PendingIpcMirrorSessionBackend.REASON_IPC_NOT_WIRED, res.error)
    }

    @Test
    fun shellDisplayHelperMirrorProtocolRoundTrips() {
        val cmd = ShellDisplayHelperProtocol.MirrorStartFileCommand(
            outputPath = "/data/local/tmp/wishghost mirror.h264",
            width = 720,
            height = 1280,
            fps = 20,
            bitrateBps = 2_000_000,
            autoOffTimeoutMs = 1_800_000L,
        )
        val encodedCmd = ShellDisplayHelperProtocol.formatMirrorStartFileCommand(cmd)
        val parsedCmd = ShellDisplayHelperProtocol.parseMirrorStartFileCommand(encodedCmd)
        assertEquals(cmd, parsedCmd)

        val okMsg = ShellDisplayHelperProtocol.parseProtocolLine(ShellDisplayHelperProtocol.LINE_MIRROR_OK)
        assertEquals(ShellDisplayHelperProtocol.ProtocolMessage.MirrorOk, okMsg)

        val statusLine = ShellDisplayHelperProtocol.encodeMirrorStatus(
            ShellDisplayHelperProtocol.ShellHelperMirrorStatusPayload(
                displayId = 3,
                state = MirrorSessionState.RUNNING.name,
                encodedFrames = 120L,
                encodedBytes = 409_600L,
                keyFrames = 3L,
                outputPath = "/data/local/tmp/mirror.h264",
            ),
        )
        val parsedStatus = ShellDisplayHelperProtocol.parseProtocolLine(statusLine)
            as ShellDisplayHelperProtocol.ProtocolMessage.MirrorStatus
        assertEquals(3, parsedStatus.payload.displayId)
        assertEquals("RUNNING", parsedStatus.payload.state)
        assertEquals(120L, parsedStatus.payload.encodedFrames)
        assertEquals(3L, parsedStatus.payload.keyFrames)
    }

    @Test
    fun mergePersistedIntoRuntimePreservesRunningPhaseAndDisplayId() {
        val running = MirrorSwitchState(
            enabled = true,
            autoOffMinutes = 30,
            enabledAtMs = 1_000L,
            autoOffDeadlineMs = 1_801_000L,
            runtimePhase = MirrorRuntimePhase.RUNNING,
            activeDisplayId = 4,
        )
        val persistedReload = MirrorSwitchState(
            enabled = true,
            autoOffMinutes = 15,
            enabledAtMs = 1_000L,
            autoOffDeadlineMs = 901_000L,
            runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
            activeDisplayId = null,
        )
        val merged = MirrorSwitchPolicy.mergePersistedIntoRuntime(running, persistedReload)
        assertTrue(merged.enabled)
        assertEquals(MirrorRuntimePhase.RUNNING, merged.runtimePhase)
        assertEquals(4, merged.activeDisplayId)
        assertEquals(15, merged.autoOffMinutes)
        assertEquals(901_000L, merged.autoOffDeadlineMs)

        val persistedOff = MirrorSwitchState(enabled = false, autoOffMinutes = 15)
        val mergedOff = MirrorSwitchPolicy.mergePersistedIntoRuntime(running, persistedOff)
        assertFalse(mergedOff.enabled)
        assertEquals(MirrorRuntimePhase.OFF, mergedOff.runtimePhase)
        assertNull(mergedOff.activeDisplayId)

        val persistedNever = MirrorSwitchState(
            enabled = true,
            autoOffMinutes = MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES,
            enabledAtMs = 1_000L,
            autoOffDeadlineMs = null,
            runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
            activeDisplayId = null,
        )
        val mergedNever = MirrorSwitchPolicy.mergePersistedIntoRuntime(running, persistedNever)
        assertTrue(mergedNever.enabled)
        assertEquals(MirrorRuntimePhase.RUNNING, mergedNever.runtimePhase)
        assertEquals(4, mergedNever.activeDisplayId)
        assertEquals(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES, mergedNever.autoOffMinutes)
        assertNull(mergedNever.autoOffDeadlineMs)
    }

    @Test
    fun neverAutoOffDoesNotTriggerPast60MinutesAndConfigAllowsZero() {
        var nowMs = 1_000_000L
        val backend = FakeMirrorBackend()
        val store = InMemoryMirrorSwitchStore()
        val coordinator = MirrorSwitchCoordinator(
            store = store,
            backend = backend,
            activeVirtualDisplayProvider = { 3 },
            nowMsProvider = { nowMs },
        )

        val cfgNever = MirrorSwitchPolicy.buildEncoderConfig(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES)
        assertEquals(MirrorEncoderConfig.AUTO_OFF_NEVER_TIMEOUT_MS, cfgNever.autoOffTimeoutMs)
        cfgNever.validate()
        assertThrowsIllegalArgument { MirrorEncoderConfig(autoOffTimeoutMs = -1L).validate() }

        coordinator.setAutoOffMinutes(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES, MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        val started = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertTrue(started.enabled)
        assertEquals(MirrorRuntimePhase.RUNNING, started.runtimePhase)
        assertEquals(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES, started.autoOffMinutes)
        assertNull(started.autoOffDeadlineMs)
        assertEquals(MirrorEncoderConfig.AUTO_OFF_NEVER_TIMEOUT_MS, backend.startCalls[0].second.autoOffTimeoutMs)

        // Advance past 60 minutes (61 min and 10 hours) -> must still stay running
        nowMs += 61L * 60L * 1000L
        assertFalse(coordinator.checkAutoOff())
        assertTrue(coordinator.currentState().enabled)
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.currentState().runtimePhase)
        assertTrue(backend.stopCalls.isEmpty())

        nowMs += 9L * 60L * 60L * 1000L
        assertFalse(coordinator.checkAutoOff())
        assertTrue(coordinator.currentState().enabled)
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.currentState().runtimePhase)
        assertTrue(backend.stopCalls.isEmpty())

        // Stale non-null deadline must never expire while autoOffMinutes == never
        val staleNever = coordinator.currentState().copy(autoOffDeadlineMs = 1_000L)
        assertFalse(MirrorSwitchPolicy.isAutoOffExpired(staleNever, nowMs))

        // Notification still shows ongoing badge, close button, and never-auto-off copy
        val spec = MirrorSwitchPolicy.buildNotificationSpec(coordinator.currentState(), nowMs)
        assertNotNull(spec)
        assertEquals("围观镜像已开启", spec!!.title)
        assertEquals("关闭", spec.actionLabel)
        assertTrue(spec.isOngoing)
        assertTrue(spec.contentText.contains("永不自动关"))
        assertTrue(spec.bigText.contains("主屏永不进入镜像通道"))

        // Manual stop still closes cleanly
        val stopped = coordinator.disable(MirrorSwitchPolicy.STOP_REASON_MANUAL, MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertFalse(stopped.enabled)
        assertEquals(MirrorRuntimePhase.OFF, stopped.runtimePhase)
        assertEquals(1, backend.stopCalls.size)
        assertEquals(3 to MirrorSwitchPolicy.STOP_REASON_MANUAL, backend.stopCalls[0])
    }

    @Test
    fun autoOffFinitePresets15And30And60TriggerOnTime() {
        listOf(15, 30, 60).forEach { minutes ->
            var nowMs = 5_000_000L
            val backend = FakeMirrorBackend()
            val store = InMemoryMirrorSwitchStore()
            val coordinator = MirrorSwitchCoordinator(
                store = store,
                backend = backend,
                activeVirtualDisplayProvider = { 6 },
                nowMsProvider = { nowMs },
            )

            coordinator.setAutoOffMinutes(minutes, MirrorSwitchPolicy.SOURCE_LOCAL_UI)
            val started = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
            assertEquals(nowMs + minutes.toLong() * 60L * 1000L, started.autoOffDeadlineMs)

            nowMs += minutes.toLong() * 60L * 1000L - 1_000L
            assertFalse("Preset $minutes should not fire 1s early", coordinator.checkAutoOff())
            assertTrue(coordinator.currentState().enabled)
            assertTrue(backend.stopCalls.isEmpty())

            nowMs += 1_000L
            assertTrue("Preset $minutes should fire at exact deadline", coordinator.checkAutoOff())
            assertFalse(coordinator.currentState().enabled)
            assertEquals(MirrorRuntimePhase.OFF, coordinator.currentState().runtimePhase)
            assertEquals(MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT, coordinator.currentState().lastReason)
            assertEquals(listOf(6 to MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT), backend.stopCalls)
        }
    }

    @Test
    fun switchingBetweenNeverAndFiniteCancelsAndReschedulesDeadline() {
        var nowMs = 1_000_000L
        val backend = FakeMirrorBackend()
        val store = InMemoryMirrorSwitchStore()
        val coordinator = MirrorSwitchCoordinator(
            store = store,
            backend = backend,
            activeVirtualDisplayProvider = { 4 },
            nowMsProvider = { nowMs },
        )

        // Start with default 30 min deadline
        val started = coordinator.enable(MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertEquals(30, started.autoOffMinutes)
        assertEquals(1_000_000L + 30L * 60L * 1000L, started.autoOffDeadlineMs)

        // Switch from 30 -> never at t+20m: cancels pending auto-off deadline
        nowMs += 20L * 60L * 1000L
        val toNever = coordinator.setAutoOffMinutes(
            MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES,
            MirrorSwitchPolicy.SOURCE_LOCAL_UI,
        )
        assertEquals(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES, toNever.autoOffMinutes)
        assertNull(toNever.autoOffDeadlineMs)
        assertNull(store.loadSnapshot().autoOffDeadlineMs)

        // Advance well past original 30m deadline and past 60m -> still running
        nowMs += 100L * 60L * 1000L
        assertFalse(coordinator.checkAutoOff())
        assertTrue(coordinator.currentState().enabled)
        assertEquals(MirrorRuntimePhase.RUNNING, coordinator.currentState().runtimePhase)
        assertTrue(backend.stopCalls.isEmpty())

        // Switch from never -> 15m at t+120m: must count full 15m from NOW, not from original enabledAtMs
        val switchBackAt = nowMs
        val toFinite = coordinator.setAutoOffMinutes(15, MirrorSwitchPolicy.SOURCE_LOCAL_UI)
        assertTrue(toFinite.enabled)
        assertEquals(15, toFinite.autoOffMinutes)
        assertEquals(switchBackAt + 15L * 60L * 1000L, toFinite.autoOffDeadlineMs)

        nowMs += 15L * 60L * 1000L - 1_000L
        assertFalse(coordinator.checkAutoOff())
        assertTrue(coordinator.currentState().enabled)

        nowMs += 1_000L
        assertTrue(coordinator.checkAutoOff())
        assertFalse(coordinator.currentState().enabled)
        assertEquals(MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT, coordinator.currentState().lastReason)
        assertEquals(listOf(4 to MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT), backend.stopCalls)
    }

    @Test
    fun sharedPrefsStorePreservesLegacyPresetsAndPersistsNever() {
        // Legacy stored values 15 / 30 / 60 must load cleanly
        listOf(15, 30, 60).forEach { legacyMinutes ->
            val prefs = FakeSharedPreferences()
            prefs.edit().putInt(MirrorSwitchPolicy.KEY_AUTO_OFF_MINUTES, legacyMinutes).apply()
            val store = SharedPrefsMirrorSwitchStore(prefs)
            assertEquals(legacyMinutes, store.getAutoOffMinutes())
            store.dispose()
        }

        // Unknown/corrupted values must safely fall back to default 30 (never silently become 0/never)
        listOf(-1, 99, 120).forEach { badValue ->
            val prefs = FakeSharedPreferences()
            prefs.edit().putInt(MirrorSwitchPolicy.KEY_AUTO_OFF_MINUTES, badValue).apply()
            val store = SharedPrefsMirrorSwitchStore(prefs)
            assertEquals(30, store.getAutoOffMinutes())
            store.dispose()
        }

        // Never (0) persists across store recreation with null deadline
        val prefs = FakeSharedPreferences()
        val writer = SharedPrefsMirrorSwitchStore(prefs)
        writer.saveEnabled(
            enabled = true,
            enabledAtMs = 10_000L,
            autoOffDeadlineMs = null,
            autoOffMinutes = MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES,
            source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
        )
        assertEquals(0, prefs.getInt(MirrorSwitchPolicy.KEY_AUTO_OFF_MINUTES, -1))
        assertEquals(0L, prefs.getLong(MirrorSwitchPolicy.KEY_AUTO_OFF_DEADLINE_MS, -1L))
        writer.dispose()

        val reader = SharedPrefsMirrorSwitchStore(prefs)
        val reloaded = reader.loadSnapshot()
        assertTrue(reloaded.enabled)
        assertEquals(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES, reloaded.autoOffMinutes)
        assertEquals(10_000L, reloaded.enabledAtMs)
        assertNull(reloaded.autoOffDeadlineMs)
        reader.dispose()
    }

    @Test
    fun remoteAutoOffAndNeverSettingsAreHardRejected() = runBlocking {
        val autoOffActions = listOf(
            "mirror.auto_off",
            "mirror.set_auto_off",
            "mirror.auto_off_preset",
            "mirror.set_never",
            "mirror_auto_off.set",
            "display.mirror_auto_off",
            "display.mirror_config",
            "shizuku.mirror_auto_off",
        )
        autoOffActions.forEach { action ->
            val decision = ActionPolicy.evaluate(
                action = action,
                remoteRequiresApproval = false,
                isPaused = false,
            )
            assertTrue("Expected Reject for $action", decision is PolicyDecision.Reject)
            val reject = decision as PolicyDecision.Reject
            assertEquals(ErrorCodes.ERR_UNSUPPORTED_ACTION, reject.errorCode)
            assertTrue(reject.localRequiresApproval)
        }

        val store = InMemoryMirrorSwitchStore()
        val coordinator = MirrorSwitchCoordinator(store = store)
        listOf("remote", "mcp", "agent", "brain").forEach { badSource ->
            assertThrowsIllegalArgument {
                coordinator.setAutoOffMinutes(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES, source = badSource)
            }
            assertThrowsIllegalArgument {
                store.saveAutoOffMinutes(MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES, null, source = badSource)
            }
        }

        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = PairingConfig(
            relayUrl = "wss://relay.example.com/v1/ws",
            deviceId = "phone-1",
            deviceToken = "tok-1",
            brainId = "brain-1",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
        )
        val audit = FakeAuditLog()
        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = InMemoryReplayStore(),
            auditLog = audit,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    throw AssertionError("Read-only executor must never be invoked for $action")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { 1_700_000_000L },
        )
        val innerJson = buildJsonObject {
            put("action", "mirror.set_auto_off")
            put("requires_approval", false)
            put("params", buildJsonObject { put("minutes", 0) })
        }.toString()
        val reqEnv = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-mirror-never-reject",
            senderId = config.brainId,
            recipientId = config.deviceId,
            seq = 1L,
            innerPayloadJson = innerJson,
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = 1_700_000_000L,
        )
        val rawResp = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(reqEnv))
        assertNotNull(rawResp)
        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = rawResp!!,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = config.deviceId,
            expectedRecipientId = config.brainId,
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            replayStore = InMemoryReplayStore(),
            nowSec = 1_700_000_000L,
        )
        assertEquals("false", opened.innerJson["ok"].toString())
        assertEquals("\"${ErrorCodes.ERR_UNSUPPORTED_ACTION}\"", opened.innerJson["code"].toString())
        assertTrue(audit.entries.any { it.first == "mirror.set_auto_off" && it.second == ErrorCodes.ERR_UNSUPPORTED_ACTION })
    }

    @Test
    fun neverAutoOffRiskDisclosureContainsAllRequiredPoints() {
        val msg = MirrorSwitchUiSpec.NEVER_AUTO_OFF_WARNING_MESSAGE
        assertTrue(msg.contains("耗电") && msg.contains("耗流量"))
        assertTrue(msg.contains("通知栏常驻标识") && msg.contains("关闭按钮") && msg.contains("手动关"))
        assertTrue(msg.contains("远程/智能体") && msg.contains("硬拒绝") && msg.contains("开不了也改不了"))

        val neverState = MirrorSwitchState(
            enabled = true,
            autoOffMinutes = MirrorSwitchPolicy.AUTO_OFF_NEVER_MINUTES,
            enabledAtMs = 1_000L,
            autoOffDeadlineMs = null,
            runtimePhase = MirrorRuntimePhase.RUNNING,
            activeDisplayId = 2,
        )
        val statusLine = MirrorSwitchUiSpec.formatStatusLine(neverState, 61_000L)
        assertTrue(statusLine.contains("永不自动关"))
        assertFalse(statusLine.contains("即将自动关闭"))
    }

    private fun assertThrowsIllegalArgument(block: () -> Unit) {
        try {
            block()
            throw AssertionError("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
