package io.github.wonceylan.wishghost.executor

import android.accessibilityservice.AccessibilityService
import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationAuditTracker
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveSessionGrantManager
import io.github.wonceylan.wishghost.service.ForegroundWindowInfo
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class Batch1FeatureActionsTest {

    @Before
    fun setUp() {
        DangerousPermissionSwitches.resetAll()
    }

    // -----------------------------------------------------------------------
    // 1. ui.capture tests
    // -----------------------------------------------------------------------

    @Test
    fun `ui_capture validates max_width and quality parameters strictly`() {
        val fakeBackend = FakeCaptureBackend(
            foreground = MainScreenForegroundState("com.example.reader", "MainActivity"),
        )

        val invalidCases = listOf(
            buildJsonObject { put("max_width", 0) },
            buildJsonObject { put("max_width", 9000) },
            buildJsonObject { put("max_width", "720") },
            buildJsonObject { put("max_width", true) },
            buildJsonObject { put("quality", 0) },
            buildJsonObject { put("quality", 101) },
            buildJsonObject { put("quality", "70") },
            buildJsonObject { put("quality", false) },
        )

        invalidCases.forEach { params ->
            val outcome = MainScreenCaptureHandler.execute(
                params = params,
                backend = fakeBackend,
                isPausedProvider = { false },
            )
            assertFalse("Expected invalid params rejection for $params", outcome.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, outcome.code)
        }
        assertEquals(0, fakeBackend.captureCalls)
    }

    @Test
    fun `ui_capture hard refuses blacklisted banks, wallets, authenticators, self, sensitive activities, settings security, and password pages`() {
        val sensitiveCases = listOf(
            Triple(
                MainScreenForegroundState("com.icbc", "com.icbc.MainActivity"),
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                false,
            ),
            Triple(
                MainScreenForegroundState("com.eg.android.AlipayGphone", "com.eg.android.AlipayGphone.AlipayLogin"),
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                false,
            ),
            Triple(
                MainScreenForegroundState("com.mipay.wallet", "com.mipay.wallet.WalletHome"),
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                false,
            ),
            Triple(
                MainScreenForegroundState("com.google.android.apps.authenticator2", "AuthenticatorActivity"),
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                false,
            ),
            Triple(
                MainScreenForegroundState("com.x8bit.bitwarden", "MainActivity"),
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                false,
            ),
            Triple(
                MainScreenForegroundState("io.github.wonceylan.wishghost", "io.github.wonceylan.wishghost.ui.MainActivity"),
                ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                false,
            ),
            Triple(
                MainScreenForegroundState("com.tencent.mm", "com.tencent.mm.plugin.wallet.pay.ui.WalletPayUI"),
                ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                true,
            ),
            Triple(
                MainScreenForegroundState("com.android.settings", "com.android.settings.SubSettings", pageTitle = "密码与安全"),
                ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                false,
            ),
            Triple(
                MainScreenForegroundState(
                    packageName = "com.example.shop",
                    activityClassName = "com.example.shop.LoginActivity",
                    hasSensitivePasswordField = true,
                ),
                ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                true,
            ),
        )

        for ((fgState, expectedCode, expectedFused) in sensitiveCases) {
            val backend = FakeCaptureBackend(foreground = fgState)
            val outcome = MainScreenCaptureHandler.execute(
                params = buildJsonObject {},
                backend = backend,
                isPausedProvider = { false },
            )
            assertFalse("Expected hard refuse for $fgState", outcome.ok)
            assertEquals("Unexpected error code for $fgState", expectedCode, outcome.code)
            assertEquals(true, (outcome.data["blocked"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals(expectedFused, (outcome.data["fused"] as? JsonPrimitive)?.booleanOrNull)
            assertNull("Must never return image_base64 on blocked window", outcome.data["image_base64"])
            assertEquals("Backend screenshot must never be invoked on sensitive foreground", 0, backend.captureCalls)
        }
    }

    @Test
    fun `ui_capture blocks FLAG_SECURE or black frame responses with ERR_SECURE_WINDOW_SUSPECTED`() {
        val backend = FakeCaptureBackend(
            foreground = MainScreenForegroundState("com.example.reader", "MainActivity"),
            nextResult = MainScreenJpegResult.SecureWindowBlocked(
                message = "疑似受保护安全窗口（FLAG_SECURE）：检测到纯黑帧",
                sampleCount = 64,
                meanLuminance = 0.0,
                luminanceVariance = 0.0,
            ),
        )

        val outcome = MainScreenCaptureHandler.execute(
            params = buildJsonObject {},
            backend = backend,
            isPausedProvider = { false },
        )
        assertFalse(outcome.ok)
        assertEquals(ErrorCodes.ERR_SECURE_WINDOW_SUSPECTED, outcome.code)
        assertEquals(true, (outcome.data["suspected_secure_window"] as? JsonPrimitive)?.booleanOrNull)
        assertNull(outcome.data["image_base64"])
    }

    @Test
    fun `ui_capture succeeds on normal window, records adaptive compression metadata, and keeps audit free of image data`() {
        val fakeJpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x11, 0x22, 0x33, 0xFF.toByte(), 0xD9.toByte())
        val backend = FakeCaptureBackend(
            foreground = MainScreenForegroundState("com.example.reader", "ArticleActivity"),
            nextResult = MainScreenJpegResult.Success(
                bytes = fakeJpeg,
                width = 640,
                height = 1422,
                actualMaxWidth = 640,
                actualQuality = 35,
                steppedDown = true,
                attempts = 4,
            ),
        )

        val outcome = MainScreenCaptureHandler.execute(
            params = buildJsonObject {
                put("max_width", 1080)
                put("quality", 85)
            },
            backend = backend,
            isPausedProvider = { false },
        )

        assertTrue(outcome.ok)
        assertEquals(ErrorCodes.OK, outcome.code)
        assertEquals(1, backend.captureCalls)
        assertEquals(1080, backend.lastMaxWidth)
        assertEquals(85, backend.lastQuality)
        assertEquals("image/jpeg", (outcome.data["mime_type"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(640, (outcome.data["width"] as? JsonPrimitive)?.intOrNull)
        assertEquals(1422, (outcome.data["height"] as? JsonPrimitive)?.intOrNull)
        assertEquals(fakeJpeg.size, (outcome.data["byte_count"] as? JsonPrimitive)?.intOrNull)
        assertEquals(true, (outcome.data["compressed_to_fit_envelope"] as? JsonPrimitive)?.booleanOrNull)
        val b64 = (outcome.data["image_base64"] as? JsonPrimitive)?.contentOrNull
        assertNotNull(b64)
        assertFalse("Audit summary must never include base64 image payload", outcome.auditSummary.contains(b64!!))
    }

    @Test
    fun `ui_capture rejects when paused or accessibility inactive`() {
        val activeBackend = FakeCaptureBackend(
            foreground = MainScreenForegroundState("com.example.reader", "MainActivity"),
        )
        val pausedRes = MainScreenCaptureHandler.execute(
            params = buildJsonObject {},
            backend = activeBackend,
            isPausedProvider = { true },
        )
        assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, pausedRes.code)
        assertEquals(0, activeBackend.captureCalls)

        val inactiveBackend = FakeCaptureBackend(
            accessibilityActive = false,
            foreground = MainScreenForegroundState("com.example.reader", "MainActivity"),
        )
        val inactiveRes = MainScreenCaptureHandler.execute(
            params = buildJsonObject {},
            backend = inactiveBackend,
            isPausedProvider = { false },
        )
        assertEquals(ErrorCodes.ERR_ACCESSIBILITY_INACTIVE, inactiveRes.code)
    }

    // -----------------------------------------------------------------------
    // 2. ui.global_action tests
    // -----------------------------------------------------------------------

    @Test
    fun `ui_global_action supports all six specified actions and rejects invalid values`() {
        val expectedIds = mapOf(
            "notifications" to AccessibilityService.GLOBAL_ACTION_NOTIFICATIONS,
            "quick_settings" to AccessibilityService.GLOBAL_ACTION_QUICK_SETTINGS,
            "recents" to AccessibilityService.GLOBAL_ACTION_RECENTS,
            "split_screen" to AccessibilityService.GLOBAL_ACTION_TOGGLE_SPLIT_SCREEN,
            "lock_screen" to AccessibilityService.GLOBAL_ACTION_LOCK_SCREEN,
            "power_dialog" to AccessibilityService.GLOBAL_ACTION_POWER_DIALOG,
        )

        val invoked = mutableListOf<SupportedGlobalAction>()
        for ((name, expectedId) in expectedIds) {
            val res = UiGlobalActionHandler.execute(
                params = buildJsonObject { put("action", name) },
                backend = GlobalActionBackend { spec ->
                    invoked += spec
                    GlobalActionExecutionResult.Success
                },
                sdkInt = 35,
            )
            assertTrue("Expected success for $name", res.ok)
            assertEquals(ErrorCodes.OK, res.code)
            assertEquals(name, (res.data["global_action"] as? JsonPrimitive)?.contentOrNull)
            assertEquals(expectedId, invoked.last().globalActionId)
        }

        val invalidParams = listOf(
            buildJsonObject {},
            buildJsonObject { put("action", "") },
            buildJsonObject { put("action", "screenshot") },
            buildJsonObject { put("action", 123) },
        )
        invalidParams.forEach { p ->
            val res = UiGlobalActionHandler.execute(
                params = p,
                backend = GlobalActionBackend { GlobalActionExecutionResult.Success },
                sdkInt = 35,
            )
            assertFalse(res.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, res.code)
        }
    }

    @Test
    fun `ui_global_action returns ERR_UNSUPPORTED_ON_DEVICE for old SDK or unsupported ROM`() {
        val oldSdk = UiGlobalActionHandler.execute(
            params = buildJsonObject { put("action", "lock_screen") },
            backend = GlobalActionBackend { GlobalActionExecutionResult.Success },
            sdkInt = 27,
        )
        assertFalse(oldSdk.ok)
        assertEquals(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, oldSdk.code)
        assertEquals(false, (oldSdk.data["supported"] as? JsonPrimitive)?.booleanOrNull)

        val unsupportedRom = UiGlobalActionHandler.execute(
            params = buildJsonObject { put("action", "split_screen") },
            backend = GlobalActionBackend {
                GlobalActionExecutionResult.Unsupported("当前机型不支持分屏")
            },
            sdkInt = 35,
        )
        assertFalse(unsupportedRom.ok)
        assertEquals(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, unsupportedRom.code)
        assertEquals(false, (unsupportedRom.data["supported"] as? JsonPrimitive)?.booleanOrNull)
    }

    @Test
    fun `ui_global_action enforces SensitiveConfirmationGate on blacklisted and confirm-tier foreground windows`() {
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.DENIED },
            auditTracker = SensitiveConfirmationAuditTracker(),
            sessionGrantManager = SensitiveSessionGrantManager(),
        )

        val blacklisted = UiGlobalActionHandler.execute(
            params = buildJsonObject { put("action", "recents") },
            backend = GlobalActionBackend { GlobalActionExecutionResult.Success },
            sdkInt = 35,
            foregroundPackage = "com.icbc",
            foregroundClassName = "MainActivity",
            sensitiveConfirmGate = gate,
        )
        assertFalse(blacklisted.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blacklisted.code)

        val confirmDenied = UiGlobalActionHandler.execute(
            params = buildJsonObject { put("action", "power_dialog") },
            backend = GlobalActionBackend { GlobalActionExecutionResult.Success },
            sdkInt = 35,
            foregroundPackage = "com.android.settings",
            foregroundClassName = "com.android.settings.wifi.WifiSettings",
            sensitiveConfirmGate = gate,
        )
        assertFalse(confirmDenied.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, confirmDenied.code)
        assertTrue(confirmDenied.localRequiresApproval)

        val normalAllowed = UiGlobalActionHandler.execute(
            params = buildJsonObject { put("action", "notifications") },
            backend = GlobalActionBackend { GlobalActionExecutionResult.Success },
            sdkInt = 35,
            foregroundPackage = "com.example.reader",
            foregroundClassName = "MainActivity",
            sensitiveConfirmGate = gate,
        )
        assertTrue(normalAllowed.ok)
        assertEquals(ErrorCodes.OK, normalAllowed.code)
    }

    // -----------------------------------------------------------------------
    // 3. media.control tests
    // -----------------------------------------------------------------------

    @Test
    fun `media_control returns explicit ERR_NO_ACTIVE_MEDIA_SESSION when no active session exists`() {
        val outcome = MediaControlHandler.execute(
            params = buildJsonObject { put("command", "play_pause") },
            backend = MediaControlBackend { _, _ -> MediaControlResult.NoActiveSession(totalActiveSessions = 0) },
        )
        assertFalse("Must never fake success without active session", outcome.ok)
        assertEquals(ErrorCodes.ERR_NO_ACTIVE_MEDIA_SESSION, outcome.code)
        assertEquals(false, (outcome.data["has_active_session"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(0, (outcome.data["active_session_count"] as? JsonPrimitive)?.intOrNull)
    }

    @Test
    fun `media_control validates commands, dispatches active sessions, and redacts blacklisted package names`() {
        for (cmd in listOf("play_pause", "next", "previous", "stop")) {
            val res = MediaControlHandler.execute(
                params = buildJsonObject { put("command", cmd) },
                backend = MediaControlBackend { c, _ ->
                    MediaControlResult.Dispatched(
                        dispatchedAction = if (c == MediaCommand.PLAY_PAUSE) "pause" else c.wireName,
                        activeSessionCount = 2,
                        packageName = "com.netease.cloudmusic",
                        previousState = "playing",
                    )
                },
            )
            assertTrue("Expected success for $cmd", res.ok)
            assertEquals(true, (res.data["has_active_session"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals("com.netease.cloudmusic", (res.data["package_name"] as? JsonPrimitive)?.contentOrNull)
        }

        // Blacklisted package name should not be leaked in output
        val redactedPkgRes = MediaControlHandler.execute(
            params = buildJsonObject { put("command", "stop") },
            backend = MediaControlBackend { _, _ ->
                MediaControlResult.Dispatched(
                    dispatchedAction = "stop",
                    activeSessionCount = 1,
                    packageName = "com.icbc",
                    previousState = "playing",
                )
            },
        )
        assertTrue(redactedPkgRes.ok)
        assertNull(redactedPkgRes.data["package_name"])

        // Invalid commands & conflicting alias
        listOf(
            buildJsonObject {},
            buildJsonObject { put("command", "rewind") },
            buildJsonObject {
                put("command", "next")
                put("action", "stop")
            },
            buildJsonObject {
                put("command", "next")
                put("package_name", "bad pkg name")
            },
        ).forEach { invalid ->
            val res = MediaControlHandler.execute(
                params = invalid,
                backend = MediaControlBackend { _, _ -> MediaControlResult.NoActiveSession() },
            )
            assertFalse(res.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, res.code)
        }
    }

    // -----------------------------------------------------------------------
    // 4. device.torch / device.vibrate / device.tts tests
    // -----------------------------------------------------------------------

    @Test
    fun `device_torch validates enabled boolean and propagates hardware errors`() {
        val onRes = DeviceTorchHandler.execute(
            params = buildJsonObject { put("enabled", true) },
            backend = DeviceTorchBackend { enabled -> DeviceTorchResult.Success(enabled, "0") },
        )
        assertTrue(onRes.ok)
        assertEquals(true, (onRes.data["enabled"] as? JsonPrimitive)?.booleanOrNull)

        listOf(
            buildJsonObject {},
            buildJsonObject { put("enabled", "true") },
            buildJsonObject { put("enabled", 1) },
        ).forEach { invalid ->
            val res = DeviceTorchHandler.execute(
                params = invalid,
                backend = DeviceTorchBackend { DeviceTorchResult.Success(it, "0") },
            )
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, res.code)
        }

        val unsupported = DeviceTorchHandler.execute(
            params = buildJsonObject { put("enabled", true) },
            backend = DeviceTorchBackend {
                DeviceTorchResult.Failure(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, "无闪光灯")
            },
        )
        assertFalse(unsupported.ok)
        assertEquals(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, unsupported.code)
    }

    @Test
    fun `device_vibrate enforces duration_ms upper cap and amplitude bounds`() {
        var capturedDuration = -1L
        var capturedAmp: Int? = null
        val okDefault = DeviceVibrateHandler.execute(
            params = buildJsonObject {},
            backend = DeviceVibrateBackend { d, a ->
                capturedDuration = d
                capturedAmp = a
                DeviceVibrateResult.Success(d, a, amplitudeControl = true)
            },
        )
        assertTrue(okDefault.ok)
        assertEquals(DeviceVibrateHandler.DEFAULT_DURATION_MS, capturedDuration)
        assertNull(capturedAmp)

        val okMax = DeviceVibrateHandler.execute(
            params = buildJsonObject {
                put("duration_ms", DeviceVibrateHandler.MAX_DURATION_MS)
                put("amplitude", 200)
            },
            backend = DeviceVibrateBackend { d, a ->
                DeviceVibrateResult.Success(d, a, amplitudeControl = true)
            },
        )
        assertTrue(okMax.ok)
        assertEquals(5000L, (okMax.data["duration_ms"] as? JsonPrimitive)?.longOrNull)

        val invalidCases = listOf(
            buildJsonObject { put("duration_ms", 0) },
            buildJsonObject { put("duration_ms", -10) },
            buildJsonObject { put("duration_ms", DeviceVibrateHandler.MAX_DURATION_MS + 1) },
            buildJsonObject { put("duration_ms", "300") },
            buildJsonObject { put("duration_ms", true) },
            buildJsonObject { put("amplitude", 0) },
            buildJsonObject { put("amplitude", 256) },
            buildJsonObject { put("amplitude", "high") },
        )
        invalidCases.forEach { invalid ->
            val res = DeviceVibrateHandler.execute(
                params = invalid,
                backend = DeviceVibrateBackend { d, a -> DeviceVibrateResult.Success(d, a, true) },
            )
            assertFalse("Expected invalid params for $invalid", res.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, res.code)
        }
    }

    @Test
    fun `device_tts validates params, confirms release, and never logs spoken plaintext in audit`() {
        val secretPhrase = "提醒你验证码不是重点但不要记入日志"
        val res = DeviceTtsHandler.execute(
            params = buildJsonObject {
                put("text", secretPhrase)
                put("language", "zh-CN")
                put("speech_rate", 1.2)
                put("pitch", 0.9)
            },
            backend = DeviceTtsBackend { _, lang, _, _ ->
                DeviceTtsResult.Success(elapsedMs = 420L, language = lang, released = true)
            },
        )
        assertTrue(res.ok)
        assertEquals(true, (res.data["spoken"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (res.data["released"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(secretPhrase.length, (res.data["text_length"] as? JsonPrimitive)?.intOrNull)
        assertFalse("Audit summary must never leak spoken plaintext", res.auditSummary.contains(secretPhrase))

        val invalidCases = listOf(
            buildJsonObject {},
            buildJsonObject { put("text", "   ") },
            buildJsonObject { put("text", "a".repeat(DeviceTtsHandler.MAX_TEXT_LENGTH + 1)) },
            buildJsonObject {
                put("text", "hello")
                put("language", "invalid lang!")
            },
            buildJsonObject {
                put("text", "hello")
                put("speech_rate", 0.1)
            },
            buildJsonObject {
                put("text", "hello")
                put("pitch", 5.0)
            },
        )
        invalidCases.forEach { invalid ->
            val bad = DeviceTtsHandler.execute(
                params = invalid,
                backend = DeviceTtsBackend { _, lang, _, _ -> DeviceTtsResult.Success(10L, lang, true) },
            )
            assertFalse("Expected invalid params for $invalid", bad.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, bad.code)
        }
    }

    // -----------------------------------------------------------------------
    // 5. TaskExecutionEngine end-to-end policy + foreground guard + audit test
    // -----------------------------------------------------------------------

    @Test
    fun `TaskExecutionEngine blocks ui_capture on sensitive foreground before execution and audits it`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = PairingConfig(
            relayUrl = "wss://relay.example.com/v1/ws",
            deviceId = "phone-batch1",
            deviceToken = "token-batch1-1234567890",
            brainId = "brain-main",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
        )
        val auditEntries = mutableListOf<AuditEntry>()
        val auditLog = object : AuditLogRepository {
            override fun append(
                taskId: String,
                action: String,
                resultCode: String,
                localRequiresApproval: Boolean,
                redactedCount: Int,
                summary: String,
                timestampSec: Long,
            ): AuditEntry {
                val prev = auditEntries.lastOrNull()?.entryHash ?: AuditHashChain.GENESIS_HASH
                val entry = AuditHashChain.createChainedEntry(
                    prevHash = prev,
                    timestampSec = timestampSec,
                    taskId = taskId,
                    action = action,
                    resultCode = resultCode,
                    localRequiresApproval = localRequiresApproval,
                    redactedCount = redactedCount,
                    summary = summary,
                    id = (auditEntries.size + 1).toLong(),
                )
                auditEntries += entry
                return entry
            }

            override fun recent(limit: Int): List<AuditEntry> = auditEntries.takeLast(limit).asReversed()
            override fun exportJsonl(limit: Int?): String = AuditHashChain.toJsonl(auditEntries)
            override fun verifyIntegrity(): ChainVerificationResult = AuditHashChain.verifyChain(auditEntries)
        }

        var readOnlyInvoked = false
        val nowSec = 1_800_000_000L
        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = InMemoryReplayStore(),
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome {
                    readOnlyInvoked = true
                    return ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "ok")
                }
            },
            isPausedProvider = { false },
            nowSecProvider = { nowSec },
            foregroundWindowInspector = {
                ForegroundWindowInfo(
                    packageName = "com.eg.android.AlipayGphone",
                    activityClassName = null,
                    guardCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    blocked = true,
                    message = "当前应用命中本地安全黑名单，拒绝采集或执行操作",
                )
            },
        )

        val requestPayload = buildJsonObject {
            put("action", "ui.capture")
            put("params", buildJsonObject {})
            put("requires_approval", false)
        }
        val reqEnvelope = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-capture-blocked-1",
            seq = 1L,
            senderId = config.brainId,
            recipientId = config.deviceId,
            innerPayloadJson = requestPayload.toString(),
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = nowSec,
        )

        val respRaw = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(reqEnvelope))
        assertNotNull(respRaw)
        assertFalse("ReadOnlyActionExecutor must not run when foreground is blacklisted", readOnlyInvoked)

        val opened = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = respRaw!!,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = config.deviceId,
            expectedRecipientId = config.brainId,
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-capture-blocked-1",
            expectedSeq = 1L,
            nowSec = nowSec,
        )
        val inner = opened.innerJson
        assertEquals(false, (inner["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (inner["code"] as? JsonPrimitive)?.contentOrNull)
        assertTrue(auditEntries.any { it.action == "ui.capture" && it.resultCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE })
        assertTrue(auditLog.verifyIntegrity().valid)
        engine.shutdown()
    }

    private class FakeCaptureBackend(
        private val accessibilityActive: Boolean = true,
        private val foreground: MainScreenForegroundState,
        private val nextResult: MainScreenJpegResult = MainScreenJpegResult.Success(
            bytes = byteArrayOf(1, 2, 3),
            width = 720,
            height = 1600,
            actualMaxWidth = 720,
            actualQuality = 70,
        ),
    ) : MainScreenCaptureBackend {
        var captureCalls = 0
        var lastMaxWidth: Int? = null
        var lastQuality: Int? = null

        override fun isAccessibilityActive(): Boolean = accessibilityActive
        override fun inspectForegroundForCapture(): MainScreenForegroundState = foreground
        override fun captureMainScreenJpeg(maxWidth: Int, quality: Int): MainScreenJpegResult {
            captureCalls++
            lastMaxWidth = maxWidth
            lastQuality = quality
            return nextResult
        }
    }
}
