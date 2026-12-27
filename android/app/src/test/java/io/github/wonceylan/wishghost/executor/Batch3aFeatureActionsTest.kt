package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.dhizuku.AppTargetInspector
import io.github.wonceylan.wishghost.dhizuku.AppTargetMetadata
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationAuditTracker
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationRequest
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.shizuku.BoundedShellResult
import io.github.wonceylan.wishghost.shizuku.PermissionReadbackParser
import io.github.wonceylan.wishghost.shizuku.ProcessListParser
import io.github.wonceylan.wishghost.shizuku.ReadonlyShellTemplateCatalog
import io.github.wonceylan.wishghost.shizuku.RuntimePermissionCatalog
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuSystemControlExecutorCore
import io.github.wonceylan.wishghost.shizuku.ShizukuSystemControlOperations
import io.github.wonceylan.wishghost.shizuku.UsageStatsDumpParser
import io.github.wonceylan.wishghost.shizuku.WifiDumpParser
import io.github.wonceylan.wishghost.shizuku.WifiRedactor
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Batch3aFeatureActionsTest {

    private fun buildGate(
        outcome: SensitiveConfirmationOutcome = SensitiveConfirmationOutcome.APPROVED,
        screenCanPrompt: Boolean = true,
        requests: MutableList<SensitiveConfirmationRequest> = mutableListOf(),
    ): SensitiveConfirmationGate {
        return SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { screenCanPrompt },
            prompter = { req ->
                requests += req
                outcome
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            lowRiskWhitelistProvider = { emptySet() },
            sessionGrantManager = null,
        )
    }

    private class FakeNotificationBackend(
        var listResult: NotificationListBackendResult = NotificationListBackendResult.Success(emptyList()),
    ) : ActiveNotificationBackend {
        val dismissedKeys = mutableListOf<String>()
        val openedKeys = mutableListOf<String>()
        val buttonCalls = mutableListOf<Pair<String, Int>>()
        val replyCalls = mutableListOf<Triple<String, Int, String>>()

        override fun listActiveNotifications(): NotificationListBackendResult = listResult
        override fun findNotification(key: String): NotificationListBackendResult = listResult

        override fun dismissNotification(key: String): NotificationActBackendResult {
            dismissedKeys += key
            return NotificationActBackendResult.Success("com.example.chat", "dismissed")
        }

        override fun openNotification(key: String): NotificationActBackendResult {
            openedKeys += key
            return NotificationActBackendResult.Success("com.example.chat", "opened")
        }

        override fun triggerActionButton(key: String, actionIndex: Int): NotificationActBackendResult {
            buttonCalls += (key to actionIndex)
            return NotificationActBackendResult.Success("com.example.chat", "button", actionIndex = actionIndex)
        }

        override fun sendQuickReply(key: String, actionIndex: Int, replyText: String): NotificationActBackendResult {
            replyCalls += Triple(key, actionIndex, replyText)
            return NotificationActBackendResult.Success("com.example.chat", "reply", actionIndex = actionIndex)
        }
    }

    private class FakeSettingsBackend : SystemSettingsBackend {
        val values = LinkedHashMap<SystemSettingKey, JsonPrimitive>()
        val writeCalls = mutableListOf<Pair<SystemSettingKey, JsonPrimitive>>()
        var forceWriteResult: SettingWriteOutcome? = null

        override fun readSetting(key: SystemSettingKey): SettingReadEntry {
            val v = values[key]
            return if (v != null) {
                SettingReadEntry(key, true, v, "fake_backend")
            } else {
                SettingReadEntry(key, false, kotlinx.serialization.json.JsonNull, "fake_backend")
            }
        }

        override fun writeSetting(
            key: SystemSettingKey,
            value: JsonPrimitive,
            disableAutoBrightness: Boolean,
        ): SettingWriteOutcome {
            writeCalls += (key to value)
            forceWriteResult?.let { return it }
            values[key] = value
            return SettingWriteOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                verified = true,
                channel = "fake_backend",
                requestedValue = value,
                actualValue = value,
            )
        }
    }

    private class FakeShizukuSystemOps(
        var status: ShizukuStatus = ShizukuStatus.READY,
        val core: ShizukuSystemControlExecutorCore = ShizukuSystemControlExecutorCore(
            shellRunner = { _, _, _ -> BoundedShellResult(0, "", 0, false, false) },
            sleepMs = {},
        ),
    ) : ShizukuSystemControlOperations {
        override fun currentStatus(): ShizukuStatus = status
        override fun executeSystemSettingOp(requestJson: String): ShizukuOperationResult<String> =
            ShizukuOperationResult.Success(core.executeSystemSettingOpJson(requestJson))

        override fun executePermissionOp(requestJson: String): ShizukuOperationResult<String> =
            ShizukuOperationResult.Success(core.executePermissionOpJson(requestJson))

        override fun executeDiagnosticQuery(requestJson: String): ShizukuOperationResult<String> =
            ShizukuOperationResult.Success(core.executeDiagnosticQueryJson(requestJson))

        override fun executeReadonlyShellTemplate(requestJson: String): ShizukuOperationResult<String> =
            ShizukuOperationResult.Success(core.executeReadonlyShellTemplateJson(requestJson))
    }

    // -----------------------------------------------------------------------
    // 1. Notifications (notifications.list / notifications.act)
    // -----------------------------------------------------------------------

    @Test
    fun `notifications list returns ERR_NOTIFICATION_LISTENER_INACTIVE when unauthorized`() {
        val backend = FakeNotificationBackend(
            listResult = NotificationListBackendResult.Failure(
                ErrorCodes.ERR_NOTIFICATION_LISTENER_INACTIVE,
                "未授权",
            ),
        )
        val out = NotificationActionHandler.handleList(JsonObject(emptyMap()), backend)
        assertFalse(out.ok)
        assertEquals(ErrorCodes.ERR_NOTIFICATION_LISTENER_INACTIVE, out.code)
    }

    @Test
    fun `notifications list drops blacklisted apps, redacts secrets, and suppresses OTP body completely`() {
        val backend = FakeNotificationBackend(
            listResult = NotificationListBackendResult.Success(
                listOf(
                    RawActiveNotification(
                        key = "k_bank",
                        id = 1,
                        packageName = "com.eg.android.AlipayGphone",
                        title = "支付宝",
                        text = "扣款 100 元",
                        postTime = 3000L,
                        isOngoing = false,
                        isClearable = true,
                        hasContentIntent = true,
                    ),
                    RawActiveNotification(
                        key = "k_otp",
                        id = 2,
                        packageName = "com.android.mms",
                        title = "短信验证码",
                        text = "您的登录验证码是 482910，5分钟内有效",
                        postTime = 2000L,
                        isOngoing = false,
                        isClearable = true,
                        hasContentIntent = true,
                    ),
                    RawActiveNotification(
                        key = "k_chat",
                        id = 3,
                        packageName = "com.example.chat",
                        title = "Alice",
                        text = "卡号 6222021234567890123 请查收",
                        postTime = 1000L,
                        isOngoing = false,
                        isClearable = true,
                        hasContentIntent = true,
                        actions = listOf(
                            RawNotificationActionInfo(0, "回复", supportsReply = true, replyLabel = "输入消息"),
                            RawNotificationActionInfo(1, "标为已读", supportsReply = false),
                        ),
                    ),
                ),
            ),
        )

        val out = NotificationActionHandler.handleList(JsonObject(emptyMap()), backend)
        assertTrue(out.ok)
        assertEquals(1, (out.data["blacklisted_omitted_count"] as JsonPrimitive).intOrNull)
        assertEquals(1, (out.data["otp_suppressed_count"] as JsonPrimitive).intOrNull)
        val notifs = out.data["notifications"]!!.jsonArray
        assertEquals(2, notifs.size)

        // OTP notification: body completely suppressed, code never leaked
        val otpItem = notifs[0].jsonObject
        assertEquals("k_otp", (otpItem["key"] as JsonPrimitive).content)
        assertEquals(true, (otpItem["otp_suppressed"] as JsonPrimitive).booleanOrNull)
        assertEquals("", (otpItem["text"] as JsonPrimitive).content)
        assertFalse(otpItem.toString().contains("482910"))

        // Chat notification: bank card redacted
        val chatItem = notifs[1].jsonObject
        assertEquals("k_chat", (chatItem["key"] as JsonPrimitive).content)
        assertEquals(false, (chatItem["otp_suppressed"] as JsonPrimitive).booleanOrNull)
        assertFalse((chatItem["text"] as JsonPrimitive).content.contains("6222021234567890123"))
        assertTrue((chatItem["text"] as JsonPrimitive).content.contains("[REDACTED]"))

        // Audit summary never contains titles/bodies/codes
        assertFalse(out.auditSummary.contains("Alice"))
        assertFalse(out.auditSummary.contains("482910"))
        assertFalse(out.auditSummary.contains("6222021234567890123"))
    }

    @Test
    fun `notifications list rejects blacklisted package_name filter`() {
        val backend = FakeNotificationBackend()
        val out = NotificationActionHandler.handleList(
            buildJsonObject { put("package_name", "com.icbc") },
            backend,
        )
        assertFalse(out.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, out.code)
    }

    @Test
    fun `notifications act enforces confirmation on reply, blocks blacklisted, and refuses non-clearable dismiss`() {
        val chatNotif = RawActiveNotification(
            key = "k_chat",
            id = 10,
            packageName = "com.example.chat",
            title = "Bob",
            text = "你好",
            postTime = 1000L,
            isOngoing = false,
            isClearable = true,
            hasContentIntent = true,
            actions = listOf(
                RawNotificationActionInfo(0, "回复", supportsReply = true, replyLabel = "输入回复"),
                RawNotificationActionInfo(1, "删除对话", supportsReply = false),
                RawNotificationActionInfo(2, "标为已读", supportsReply = false),
            ),
        )
        val ongoingNotif = chatNotif.copy(key = "k_ongoing", isOngoing = true, isClearable = false)
        val bankNotif = chatNotif.copy(key = "k_bank", packageName = "com.eg.android.AlipayGphone")
        val backend = FakeNotificationBackend(
            listResult = NotificationListBackendResult.Success(listOf(chatNotif, ongoingNotif, bankNotif)),
        )

        // 1. Blacklisted notification hard-blocked
        val bankOut = NotificationActionHandler.handleAct(
            buildJsonObject {
                put("key", "k_bank")
                put("action", "open")
            },
            backend,
            buildGate(),
        )
        assertFalse(bankOut.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, bankOut.code)

        // 2. Non-clearable dismiss fails explicitly (no fake success)
        val ongoingOut = NotificationActionHandler.handleAct(
            buildJsonObject {
                put("key", "k_ongoing")
                put("action", "dismiss")
            },
            backend,
            buildGate(),
        )
        assertFalse(ongoingOut.ok)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, ongoingOut.code)
        assertTrue(backend.dismissedKeys.isEmpty())

        // 3. Reply denied by user confirmation -> ERR_USER_DENIED, never sent
        val denyReqs = mutableListOf<SensitiveConfirmationRequest>()
        val denyReplyOut = NotificationActionHandler.handleAct(
            buildJsonObject {
                put("key", "k_chat")
                put("action", "reply")
                put("reply_text", "私密回复正文XYZ")
            },
            backend,
            buildGate(outcome = SensitiveConfirmationOutcome.DENIED, requests = denyReqs),
        )
        assertFalse(denyReplyOut.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, denyReplyOut.code)
        assertEquals(1, denyReqs.size)
        assertTrue(backend.replyCalls.isEmpty())
        assertFalse(denyReplyOut.auditSummary.contains("私密回复正文XYZ"))

        // 4. Reply approved -> sent, audit logs length only (never body text)
        val approveReqs = mutableListOf<SensitiveConfirmationRequest>()
        val okReplyOut = NotificationActionHandler.handleAct(
            buildJsonObject {
                put("key", "k_chat")
                put("action", "reply")
                put("reply_text", "好的马上到")
            },
            backend,
            buildGate(outcome = SensitiveConfirmationOutcome.APPROVED, requests = approveReqs),
        )
        assertTrue(okReplyOut.ok)
        assertEquals(1, approveReqs.size)
        assertEquals(1, backend.replyCalls.size)
        assertEquals("好的马上到", backend.replyCalls[0].third)
        assertFalse(okReplyOut.auditSummary.contains("好的马上到"))

        // 5. Sensitive action_button ("删除对话") also triggers confirmation
        val btnDenyReqs = mutableListOf<SensitiveConfirmationRequest>()
        val btnDenyOut = NotificationActionHandler.handleAct(
            buildJsonObject {
                put("key", "k_chat")
                put("action", "action_button")
                put("action_title", "删除对话")
            },
            backend,
            buildGate(outcome = SensitiveConfirmationOutcome.DENIED, requests = btnDenyReqs),
        )
        assertFalse(btnDenyOut.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, btnDenyOut.code)
        assertEquals(1, btnDenyReqs.size)

        // 6. Non-sensitive action_button ("标为已读") runs directly
        val btnOkOut = NotificationActionHandler.handleAct(
            buildJsonObject {
                put("key", "k_chat")
                put("action", "action_button")
                put("action_index", 2)
            },
            backend,
            buildGate(),
        )
        assertTrue(btnOkOut.ok)
        assertEquals(listOf("k_chat" to 2), backend.buttonCalls)

        // 7. Missing key -> ERR_NOTIFICATION_NOT_FOUND
        val missingOut = NotificationActionHandler.handleAct(
            buildJsonObject {
                put("key", "k_missing")
                put("action", "dismiss")
            },
            backend,
            buildGate(),
        )
        assertFalse(missingOut.ok)
        assertEquals(ErrorCodes.ERR_NOTIFICATION_NOT_FOUND, missingOut.code)
    }

    // -----------------------------------------------------------------------
    // 2. Deep-link launch validation (app.launch extended)
    // -----------------------------------------------------------------------

    @Test
    fun `deep link validator allows valid VIEW URI, explicit Activity, and safe extras`() {
        val validDeepLink = DeepLinkLaunchValidator.validate(
            buildJsonObject {
                put("uri", "https://example.com/item/42")
                put("package_name", "com.example.reader")
                put("activity_name", ".ui.ArticleActivity")
                put(
                    "extras",
                    buildJsonObject {
                        put("source", "wishghost")
                        put("article_id", "42")
                    },
                )
            },
        )
        assertTrue(validDeepLink is LaunchValidationResult.Valid)
        val req = (validDeepLink as LaunchValidationResult.Valid).request
        assertEquals("com.example.reader.ui.ArticleActivity", req.activityName)
        assertEquals("https", req.uriScheme)
        assertEquals("example.com", req.uriHost)
        assertEquals(mapOf("source" to "wishghost", "article_id" to "42"), req.extras)
    }

    @Test
    fun `deep link validator blocks dangerous schemes, blacklisted apps, sensitive activities, arbitrary actions, and credential extras`() {
        // Dangerous / payment schemes
        for (uri in listOf(
            "file:///etc/hosts",
            "content://sms/inbox",
            "javascript:alert(1)",
            "intent:#Intent;action=android.intent.action.DELETE;end",
            "tel:110",
            "sms:10086",
            "alipays://platformapi/startapp",
            "weixin://wxpay/bizpayurl?pr=abc",
        )) {
            val res = DeepLinkLaunchValidator.validate(buildJsonObject { put("uri", uri) })
            assertTrue("Expected rejected for URI $uri", res is LaunchValidationResult.Rejected)
        }

        // Arbitrary intent_action rejected
        val badAction = DeepLinkLaunchValidator.validate(
            buildJsonObject {
                put("package_name", "com.example.app")
                put("intent_action", "android.intent.action.DELETE")
            },
        )
        assertTrue(badAction is LaunchValidationResult.Rejected)

        // Blacklisted package & WeChat sensitive activity rejected
        val blacklisted = DeepLinkLaunchValidator.validate(
            buildJsonObject { put("package_name", SecurityBlacklist.SELF_PACKAGE) },
        )
        assertTrue(blacklisted is LaunchValidationResult.Rejected)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (blacklisted as LaunchValidationResult.Rejected).code)

        val sensitiveAct = DeepLinkLaunchValidator.validate(
            buildJsonObject {
                put("package_name", SecurityBlacklist.WECHAT_PACKAGE)
                put("activity_name", "com.tencent.mm.plugin.wallet.WalletPayUI")
            },
        )
        assertTrue(sensitiveAct is LaunchValidationResult.Rejected)
        assertEquals(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, (sensitiveAct as LaunchValidationResult.Rejected).code)

        // Password / OTP / token / Chinese credential extra keys hard-rejected
        for (badKey in listOf(
            "password",
            "user_passwd",
            "login_pwd",
            "otp",
            "sms_code",
            "verify_code",
            "auth_token",
            "pin",
            "cvv",
            "登录密码",
            "短信验证码",
        )) {
            val res = DeepLinkLaunchValidator.validate(
                buildJsonObject {
                    put("package_name", "com.example.app")
                    put("extras", buildJsonObject { put(badKey, "123456") })
                },
            )
            assertTrue("Expected rejected extra key $badKey", res is LaunchValidationResult.Rejected)
            assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (res as LaunchValidationResult.Rejected).code)
        }

        // Resolved target check catches deep link landing on blacklisted app
        val resolvedBlocked = DeepLinkLaunchValidator.evaluateResolvedTarget(
            resolvedPackage = "com.eg.android.AlipayGphone",
            resolvedActivity = "com.eg.android.AlipayGphone.AlipayLogin",
        )
        assertTrue(resolvedBlocked is WindowGuardResult.Blocked)
    }

    // -----------------------------------------------------------------------
    // 3. System settings (settings.get / settings.set)
    // -----------------------------------------------------------------------

    @Test
    fun `settings get and set enforce whitelist, confirmation on high-impact keys, and no fake success`() {
        val settingsBackend = FakeSettingsBackend().apply {
            values[SystemSettingKey.BRIGHTNESS] = JsonPrimitive(120)
            values[SystemSettingKey.AUTO_ROTATE] = JsonPrimitive(true)
            values[SystemSettingKey.AIRPLANE_MODE] = JsonPrimitive(false)
            values[SystemSettingKey.WIFI] = JsonPrimitive(true)
        }

        // settings.get single key & all keys
        val getOne = SettingsGetHandler.execute(buildJsonObject { put("key", "brightness") }, settingsBackend)
        assertTrue(getOne.ok)
        assertEquals(120, (getOne.data["value"] as JsonPrimitive).intOrNull)

        val getAll = SettingsGetHandler.execute(JsonObject(emptyMap()), settingsBackend)
        assertTrue(getAll.ok)
        assertEquals(SystemSettingKey.entries.size, (getAll.data["count"] as JsonPrimitive).intOrNull)

        // settings.set low-impact (brightness) requires no confirm
        val confirmReqs = mutableListOf<SensitiveConfirmationRequest>()
        val handlers = SystemControlActionHandlers(
            notificationBackend = FakeNotificationBackend(),
            settingsBackend = settingsBackend,
            shizukuOps = FakeShizukuSystemOps(),
            sensitiveConfirmGate = buildGate(outcome = SensitiveConfirmationOutcome.APPROVED, requests = confirmReqs),
            isPausedProvider = { false },
        )
        val setBrightness = handlers.executeSystemControlAction(
            "settings.set",
            buildJsonObject {
                put("key", "brightness")
                put("value", 200)
            },
        )
        assertTrue(setBrightness.ok)
        assertTrue(confirmReqs.isEmpty())
        assertEquals(200, (settingsBackend.values[SystemSettingKey.BRIGHTNESS] as JsonPrimitive).intOrNull)

        // settings.set high-impact (airplane_mode) requires confirmation; denied blocks write
        val denyReqs = mutableListOf<SensitiveConfirmationRequest>()
        val denyHandlers = SystemControlActionHandlers(
            notificationBackend = FakeNotificationBackend(),
            settingsBackend = settingsBackend,
            shizukuOps = FakeShizukuSystemOps(),
            sensitiveConfirmGate = buildGate(outcome = SensitiveConfirmationOutcome.DENIED, requests = denyReqs),
            isPausedProvider = { false },
        )
        val denyAirplane = denyHandlers.executeSystemControlAction(
            "settings.set",
            buildJsonObject {
                put("key", "airplane_mode")
                put("value", true)
            },
        )
        assertFalse(denyAirplane.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, denyAirplane.code)
        assertEquals(1, denyReqs.size)
        assertEquals(false, (settingsBackend.values[SystemSettingKey.AIRPLANE_MODE] as JsonPrimitive).booleanOrNull)

        // Write failure / unsupported never fakes success
        settingsBackend.forceWriteResult = SettingWriteOutcome(
            ok = false,
            code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
            message = "ROM 禁止写入",
            verified = false,
            channel = "shizuku_cmd_connectivity",
            requestedValue = JsonPrimitive(true),
            actualValue = JsonPrimitive(false),
        )
        val failAirplane = handlers.executeSystemControlAction(
            "settings.set",
            buildJsonObject {
                put("key", "airplane_mode")
                put("value", true)
            },
        )
        assertFalse(failAirplane.ok)
        assertEquals(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, failAirplane.code)
        assertEquals(1, confirmReqs.size)
    }

    // -----------------------------------------------------------------------
    // 4. Permission modification (appops.set / app.permission_set)
    // -----------------------------------------------------------------------

    @Test
    fun `appops set and permission set enforce guardrails, confirmation, and readback verification`() {
        var currentAppOpMode = "allow"
        var currentPermGranted = false
        var simulateSilentFailure = false

        val core = ShizukuSystemControlExecutorCore(
            shellRunner = { cmd, _, _ ->
                when {
                    cmd.take(3) == listOf("cmd", "appops", "set") -> {
                        if (!simulateSilentFailure) currentAppOpMode = cmd.last()
                        BoundedShellResult(0, "", 0, false, false)
                    }
                    cmd.take(3) == listOf("cmd", "appops", "get") -> {
                        val out = "${cmd.last()}: $currentAppOpMode"
                        BoundedShellResult(0, out, out.length, false, false)
                    }
                    cmd.firstOrNull() == "pm" && (cmd.getOrNull(1) == "grant" || cmd.getOrNull(1) == "revoke") -> {
                        if (!simulateSilentFailure) currentPermGranted = (cmd[1] == "grant")
                        BoundedShellResult(0, "", 0, false, false)
                    }
                    cmd.take(2) == listOf("dumpsys", "package") -> {
                        val out = "      android.permission.CAMERA: granted=$currentPermGranted, flags=[ USER_SET ]"
                        BoundedShellResult(0, out, out.length, false, false)
                    }
                    else -> BoundedShellResult(1, "unknown", 7, false, false)
                }
            },
            sleepMs = {},
        )

        val fakeInspector = object : AppTargetInspector {
            override fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata? = when (packageName) {
                "com.example.userapp" -> AppTargetMetadata(packageName, "Demo App", isSystem = false, isPersistent = false, uid = 10200)
                "com.android.systemui" -> AppTargetMetadata(packageName, "SystemUI", isSystem = true, isPersistent = true, uid = 1000)
                "com.eg.android.AlipayGphone" -> AppTargetMetadata(packageName, "支付宝", isSystem = false, isPersistent = false, uid = 10201)
                SecurityBlacklist.SELF_PACKAGE -> AppTargetMetadata(packageName, "WishGhost", isSystem = false, isPersistent = false, uid = 10202)
                else -> null
            }
        }

        val confirmReqs = mutableListOf<SensitiveConfirmationRequest>()
        val handlers = SystemControlActionHandlers(
            notificationBackend = FakeNotificationBackend(),
            settingsBackend = FakeSettingsBackend(),
            shizukuOps = FakeShizukuSystemOps(core = core),
            targetInspector = fakeInspector,
            localPermissionReadbackChecker = { _, _ -> currentPermGranted },
            sensitiveConfirmGate = buildGate(outcome = SensitiveConfirmationOutcome.APPROVED, requests = confirmReqs),
            isPausedProvider = { false },
        )

        // 1. Protected packages (self, critical system, sensitive/Alipay) hard-refused BEFORE confirmation
        for (blockedPkg in listOf(SecurityBlacklist.SELF_PACKAGE, "com.android.systemui", "com.eg.android.AlipayGphone")) {
            val opRes = handlers.executeSystemControlAction(
                "appops.set",
                buildJsonObject {
                    put("package_name", blockedPkg)
                    put("op", "READ_CLIPBOARD")
                    put("mode", "ignore")
                },
            )
            assertFalse("Expected blocked appops.set for $blockedPkg", opRes.ok)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, opRes.code)

            val permRes = handlers.executeSystemControlAction(
                "app.permission_set",
                buildJsonObject {
                    put("package_name", blockedPkg)
                    put("permission", "android.permission.CAMERA")
                    put("state", "revoke")
                },
            )
            assertFalse("Expected blocked app.permission_set for $blockedPkg", permRes.ok)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, permRes.code)
        }
        assertTrue("No confirm dialog should show for hard-blocked packages", confirmReqs.isEmpty())

        // 2. Privilege escalation ops/permissions hard-refused
        val escOp = handlers.executeSystemControlAction(
            "appops.set",
            buildJsonObject {
                put("package_name", "com.example.userapp")
                put("op", "REQUEST_INSTALL_PACKAGES")
                put("mode", "allow")
            },
        )
        assertFalse(escOp.ok)
        assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, escOp.code)

        val escPerm = handlers.executeSystemControlAction(
            "app.permission_set",
            buildJsonObject {
                put("package_name", "com.example.userapp")
                put("permission", "android.permission.WRITE_SECURE_SETTINGS")
                put("state", "grant")
            },
        )
        assertFalse(escPerm.ok)
        assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, escPerm.code)

        // 3. Valid appops.set + confirmation + readback verify -> OK
        val okOp = handlers.executeSystemControlAction(
            "appops.set",
            buildJsonObject {
                put("package_name", "com.example.userapp")
                put("op", "READ_CLIPBOARD")
                put("mode", "ignore")
            },
        )
        assertTrue(okOp.ok)
        assertEquals(true, (okOp.data["verified"] as JsonPrimitive).booleanOrNull)
        assertEquals("ignore", (okOp.data["readback_mode"] as JsonPrimitive).contentOrNull)
        assertEquals(1, confirmReqs.size)

        // 4. Valid app.permission_set grant + confirmation + readback verify -> OK
        val okPerm = handlers.executeSystemControlAction(
            "app.permission_set",
            buildJsonObject {
                put("package_name", "com.example.userapp")
                put("permission", "android.permission.CAMERA")
                put("state", "grant")
            },
        )
        assertTrue(okPerm.ok)
        assertEquals(true, (okPerm.data["verified"] as JsonPrimitive).booleanOrNull)
        assertEquals(2, confirmReqs.size)

        // 5. Silent failure where readback does NOT change -> fails explicitly (never fake success!)
        simulateSilentFailure = true
        val mismatchOp = handlers.executeSystemControlAction(
            "appops.set",
            buildJsonObject {
                put("package_name", "com.example.userapp")
                put("op", "READ_CLIPBOARD")
                put("mode", "allow")
            },
        )
        assertFalse(mismatchOp.ok)
        assertEquals(false, (mismatchOp.data["verified"] as JsonPrimitive).booleanOrNull)

        val mismatchPerm = handlers.executeSystemControlAction(
            "app.permission_set",
            buildJsonObject {
                put("package_name", "com.example.userapp")
                put("permission", "android.permission.CAMERA")
                put("state", "revoke")
            },
        )
        assertFalse(mismatchPerm.ok)
        assertEquals(false, (mismatchPerm.data["verified"] as JsonPrimitive).booleanOrNull)
    }

    // -----------------------------------------------------------------------
    // 5. Read-only diagnostics (storage, usage, processes, wifi, location)
    // -----------------------------------------------------------------------

    @Test
    fun `diagnostic handlers compute storage, usage, processes, redacted wifi, and permission-gated location`() {
        // device.storage
        val storageOut = DeviceStorageHandler.execute {
            listOf(
                StoragePartitionSnapshot("data", "/data", 128_000_000_000L, 32_000_000_000L, 4096L),
                StoragePartitionSnapshot("system", "/system", 8_000_000_000L, 500_000_000L, 4096L),
            )
        }
        assertTrue(storageOut.ok)
        assertEquals(2, (storageOut.data["partition_count"] as JsonPrimitive).intOrNull)
        assertEquals(75.0, (storageOut.data["primary_used_percent"] as JsonPrimitive).doubleOrNull)

        // apps.usage: unauthorized without Shizuku -> ERR_PERMISSION_DENIED
        val usageDenied = AppsUsageHandler.execute(
            JsonObject(emptyMap()),
            object : AppsUsageBackend {
                override fun queryUsage(hours: Int, topN: Int, packageFilter: String?): AppsUsageBackendResult =
                    AppsUsageBackendResult.Failure(ErrorCodes.ERR_PERMISSION_DENIED, "no permission", usageStatsGranted = false)
            },
        )
        assertFalse(usageDenied.ok)
        assertEquals(ErrorCodes.ERR_PERMISSION_DENIED, usageDenied.code)

        // device.processes: parser + Shizuku inactive degradation
        val inactiveOps = FakeShizukuSystemOps(status = ShizukuStatus.NOT_RUNNING)
        val procInactive = DeviceProcessesHandler.execute(JsonObject(emptyMap()), inactiveOps)
        assertFalse(procInactive.ok)
        assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, procInactive.code)

        val parsedProcs = ProcessListParser.parsePsOutput(
            """
            PID PPID USER RSS STAT NAME
            1234 500 u0_a200 120450 S com.example.demo
            5678 500 u0_a201 250000 R com.example.heavy
            """.trimIndent(),
        )
        assertEquals(2, parsedProcs.size)
        assertEquals(250000L, parsedProcs[1].rssKb)

        // device.wifi: strict SSID & BSSID masking, zero raw SSID/BSSID leakage
        val wifiOut = DeviceWifiHandler.execute(
            buildJsonObject { put("include_scan", true) },
        ) { _, _ ->
            RawWifiSnapshot(
                source = "android_wifi_manager",
                wifiEnabled = true,
                connected = true,
                currentSsid = "\"MySecretHomeWiFi\"",
                currentBssid = "AA:BB:CC:DD:EE:FF",
                rssiDbm = -52,
                frequencyMhz = 5180,
                linkSpeedMbps = 866,
                scanResults = listOf(
                    RawWifiScanEntry("Office-OTP-123456", "11:22:33:44:55:66", 2437, -65, "[WPA2-PSK-CCMP]"),
                ),
            )
        }
        assertTrue(wifiOut.ok)
        val wifiJson = wifiOut.data.toString()
        assertFalse("Raw SSID must never appear in response", wifiJson.contains("MySecretHomeWiFi"))
        assertFalse("Raw BSSID must never appear in response", wifiJson.contains("AA:BB:CC:DD:EE:FF"))
        assertFalse("Raw scan BSSID must never appear", wifiJson.contains("11:22:33:44:55:66"))
        assertFalse("Audit summary must never contain SSID", wifiOut.auditSummary.contains("MySecretHomeWiFi"))
        assertTrue(wifiOut.redactedCount >= 4)

        // device.location: ungranted -> ERR_PERMISSION_DENIED, never calls getLastKnownLocation
        var locationQueried = false
        val locDenied = DeviceLocationHandler.execute(
            JsonObject(emptyMap()),
            object : DeviceLocationBackend {
                override fun checkPermissionAndSwitch() = LocationPermissionState(false, false, true)
                override fun getLastKnownLocation(requestedProvider: String): LastKnownLocationSnapshot? {
                    locationQueried = true
                    return null
                }
            },
        )
        assertFalse(locDenied.ok)
        assertEquals(ErrorCodes.ERR_PERMISSION_DENIED, locDenied.code)
        assertFalse("Must never query location when permission denied", locationQueried)

        // device.location: granted + switch OFF -> refused without stealth-enabling
        val locOff = DeviceLocationHandler.execute(
            JsonObject(emptyMap()),
            object : DeviceLocationBackend {
                override fun checkPermissionAndSwitch() = LocationPermissionState(true, true, false)
                override fun getLastKnownLocation(requestedProvider: String): LastKnownLocationSnapshot? {
                    locationQueried = true
                    return null
                }
            },
        )
        assertFalse(locOff.ok)
        assertEquals(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, locOff.code)
        assertFalse(locationQueried)

        // device.location: granted + switch ON -> returns coordinates, audit NEVER logs coordinates
        val locOk = DeviceLocationHandler.execute(
            JsonObject(emptyMap()),
            object : DeviceLocationBackend {
                override fun checkPermissionAndSwitch() = LocationPermissionState(true, true, true)
                override fun getLastKnownLocation(requestedProvider: String) =
                    LastKnownLocationSnapshot("fused", 31.230416, 121.473701, 12.5f, 1_700_000_000_000L)
            },
            nowMsProvider = { 1_700_000_005_000L },
        )
        assertTrue(locOk.ok)
        assertEquals(true, (locOk.data["available"] as JsonPrimitive).booleanOrNull)
        assertFalse("Audit must never log latitude", locOk.auditSummary.contains("31.23"))
        assertFalse("Audit must never log longitude", locOk.auditSummary.contains("121.47"))
    }

    // -----------------------------------------------------------------------
    // 6. Read-only shell whitelist & injection protection (shell.readonly)
    // -----------------------------------------------------------------------

    @Test
    fun `shell readonly blocks raw commands, injection metacharacters, flag injection, and sensitive services or keys`() {
        val blockedPayloads = listOf(
            // Arbitrary raw command string attempts
            buildJsonObject {
                put("template", "getprop")
                put("command", "id")
            },
            buildJsonObject {
                put("template", "ping")
                put("cmd", "ping -c 1 1.1.1.1; id")
            },
            // Unknown template
            buildJsonObject { put("template", "cat_file") },
            // Sensitive dumpsys services blocked
            buildJsonObject {
                put("template", "dumpsys_service")
                put("service", "clipboard")
            },
            buildJsonObject {
                put("template", "dumpsys_service")
                put("service", "account")
            },
            buildJsonObject {
                put("template", "dumpsys_service")
                put("service", "battery;id")
            },
            // Blacklisted package in dumpsys package
            buildJsonObject {
                put("template", "dumpsys_service")
                put("service", "package")
                put("sub_arg", "com.eg.android.AlipayGphone")
            },
            // Sensitive settings_get key blocked
            buildJsonObject {
                put("template", "settings_get")
                put("namespace", "secure")
                put("key", "android_id")
            },
            buildJsonObject {
                put("template", "settings_get")
                put("namespace", "global")
                put("key", "adb_enabled")
            },
            // Sensitive getprop key blocked
            buildJsonObject {
                put("template", "getprop")
                put("key", "ro.serialno")
            },
            // Ping injection attempts (shell metachars, option prefix, invalid IP, count > 5)
            buildJsonObject {
                put("template", "ping")
                put("host", "1.1.1.1;cat /etc/passwd")
            },
            buildJsonObject {
                put("template", "ping")
                put("host", "$(whoami).example.com")
            },
            buildJsonObject {
                put("template", "ping")
                put("host", "-f")
            },
            buildJsonObject {
                put("template", "ping")
                put("host", "999.1.1.1")
            },
            buildJsonObject {
                put("template", "ping")
                put("host", "1.1.1.1")
                put("count", 10)
            },
            // pm_list flag injection
            buildJsonObject {
                put("template", "pm_list")
                put("target", "packages")
                put("query", "-f")
            },
        )

        for (payload in blockedPayloads) {
            val res = ReadonlyShellTemplateCatalog.validateAndBuild(payload)
            assertTrue("Expected Denied for $payload", res is ReadonlyShellTemplateCatalog.ValidationResult.Denied)
        }
    }

    @Test
    fun `shell readonly builds exact argv, redacts output, caps size, and audits template name only`() {
        val capturedArgv = mutableListOf<List<String>>()
        val core = ShizukuSystemControlExecutorCore(
            shellRunner = { argv, _, maxBytes ->
                capturedArgv += argv
                val raw = "ro.product.model=DemoPhone Bearer secret_token_1234567890abcdef"
                val truncated = raw.length > maxBytes
                val slice = raw.take(maxBytes)
                BoundedShellResult(0, slice, slice.toByteArray().size, truncated, false)
            },
        )

        val out = ReadonlyShellHandler.execute(
            buildJsonObject {
                put("template", "getprop")
                put("key", "ro.product.model")
                put("timeout_ms", 3000)
                put("max_output_bytes", 1024)
            },
            FakeShizukuSystemOps(core = core),
        )
        assertTrue(out.ok)
        assertEquals(listOf(listOf("getprop", "ro.product.model")), capturedArgv)
        val outputStr = (out.data["output"] as JsonPrimitive).content
        assertFalse("Secret token in shell output must be redacted", outputStr.contains("secret_token_1234567890abcdef"))
        assertTrue(outputStr.contains("[REDACTED]"))
        assertTrue(out.redactedCount >= 1)
        // Audit logs template name only, never output text
        assertTrue(out.auditSummary.contains("getprop:ro.product.model"))
        assertFalse(out.auditSummary.contains("DemoPhone"))
        assertFalse(out.auditSummary.contains("secret_token"))

        // Ping valid argv check
        val pingValid = ReadonlyShellTemplateCatalog.validateAndBuild(
            buildJsonObject {
                put("template", "ping")
                put("host", "1.1.1.1")
                put("count", 2)
                put("timeout_sec", 3)
            },
        )
        assertTrue(pingValid is ReadonlyShellTemplateCatalog.ValidationResult.Allowed)
        assertEquals(
            listOf("ping", "-c", "2", "-W", "3", "1.1.1.1"),
            (pingValid as ReadonlyShellTemplateCatalog.ValidationResult.Allowed).command.argv,
        )
    }

    @Test
    fun `parsers handle appops readback, dumpsys permission, wifi dump, and usage dump`() {
        assertEquals("ignore", PermissionReadbackParser.parseAppOpsGetMode("READ_CLIPBOARD: ignore; time=-5m", "READ_CLIPBOARD"))
        assertEquals("default", PermissionReadbackParser.parseAppOpsGetMode("No operations.", "READ_CLIPBOARD"))
        assertEquals(
            true,
            PermissionReadbackParser.parseDumpsysRuntimePermissionGranted(
                "      android.permission.CAMERA: granted=true, flags=[ USER_SET ]",
                "android.permission.CAMERA",
            ),
        )

        val wifiStatus = WifiDumpParser.parseCmdWifiStatus(
            """
            Wifi is enabled
            Wifi is connected to "CorpWiFi-5G"
            SSID: "CorpWiFi-5G", BSSID: aa:bb:cc:dd:ee:ff, RSSI: -58, Link speed: 433Mbps, Frequency: 5220MHz
            """.trimIndent(),
        )
        assertTrue(wifiStatus.wifiEnabled)
        assertTrue(wifiStatus.connected)
        assertNotNull(wifiStatus.ssidMasked)
        assertFalse(wifiStatus.ssidMasked!!.contains("CorpWiFi"))
        assertEquals("aa:bb:**:**:ee:ff", wifiStatus.bssidMasked)
        assertEquals("5GHz", wifiStatus.band)

        val usageEntries = UsageStatsDumpParser.parseDumpsysUsageStats(
            """
            package=com.example.a totalTimeUsed="01:10:05"
            package=com.example.b totalTimeInForeground=90000
            """.trimIndent(),
        )
        assertEquals(2, usageEntries.size)
        assertEquals("com.example.a", usageEntries[0].packageName)
        assertEquals(4_205_000L, usageEntries[0].foregroundMs)
        assertEquals(90_000L, usageEntries[1].foregroundMs)

        // WifiRedactor edge cases
        assertNull(WifiRedactor.maskSsid("<unknown ssid>").masked)
        assertEquals("[REDACTED]", WifiRedactor.maskSsid("验证码123456").masked)
        assertEquals("ab***f", WifiRedactor.maskSsid("abcdef").masked)
    }
}
