package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.guard.ActionPolicy
import io.github.wonceylan.wishghost.guard.DangerousPermissionCategory
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch
import io.github.wonceylan.wishghost.guard.PolicyDecision
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationRequest
import io.github.wonceylan.wishghost.guard.WipeArmStateManager
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.shizuku.ShellExecGuard
import io.github.wonceylan.wishghost.shizuku.ShellExecRunOutput
import io.github.wonceylan.wishghost.shizuku.ShellExecValidationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuServiceContract
import io.github.wonceylan.wishghost.shizuku.ShizukuShellExecExecutorCore
import io.github.wonceylan.wishghost.shizuku.ShizukuShellExecOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class Batch4HighRiskActionsTest {

    private var nowMs: Long = 1_700_000_000_000L
    private lateinit var switches: MutableMap<HighRiskCapabilitySwitch, Boolean>
    private lateinit var wipeArmManager: WipeArmStateManager
    private lateinit var promptRequests: MutableList<SensitiveConfirmationRequest>
    private var promptOutcome: SensitiveConfirmationOutcome = SensitiveConfirmationOutcome.APPROVED

    private lateinit var fakeShellOps: FakeShizukuShellOps
    private lateinit var fakePersonalData: FakePersonalDataBackend
    private lateinit var fakeTelephony: FakeTelephonyBackend
    private lateinit var fakeCamera: FakeCameraBackend
    private lateinit var fakeMic: FakeMicBackend
    private lateinit var fakeClipboard: FakeClipboardBackend
    private lateinit var fakeDeviceAdmin: FakeDeviceAdminBackend
    private lateinit var handlers: HighRiskActionHandlers

    @Before
    fun setUp() {
        DangerousPermissionSwitches.resetAll()
        switches = HighRiskCapabilitySwitch.entries.associateWith { false }.toMutableMap()
        wipeArmManager = WipeArmStateManager(nowMsProvider = { nowMs }, passphraseGenerator = { "K7M9P2" })
        promptRequests = mutableListOf()
        promptOutcome = SensitiveConfirmationOutcome.APPROVED

        fakeShellOps = FakeShizukuShellOps()
        fakePersonalData = FakePersonalDataBackend()
        fakeTelephony = FakeTelephonyBackend()
        fakeCamera = FakeCameraBackend()
        fakeMic = FakeMicBackend()
        fakeClipboard = FakeClipboardBackend()
        fakeDeviceAdmin = FakeDeviceAdminBackend()

        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { false }, // 即使普通敏感词开关关闭，第四批显式确认档仍强制弹窗！
            screenCanPromptProvider = { true },
            prompter = { req ->
                promptRequests.add(req)
                promptOutcome
            },
        )

        handlers = HighRiskActionHandlers(
            switchEnabledProvider = { switches[it] == true },
            wipeArmManager = wipeArmManager,
            sensitiveConfirmGate = gate,
            shizukuShellOps = fakeShellOps,
            personalDataBackend = fakePersonalData,
            telephonyBackend = fakeTelephony,
            cameraBackend = fakeCamera,
            micBackend = fakeMic,
            clipboardBackend = fakeClipboard,
            deviceAdminBackend = fakeDeviceAdmin,
            isPausedProvider = { false },
            nowMsProvider = { nowMs },
        )
    }

    @After
    fun tearDown() {
        DangerousPermissionSwitches.resetAll()
        ExecutorRuntimeState.setPaused(false)
        ExecutorRuntimeState.wipeArmStateManager.disarm()
    }

    // -----------------------------------------------------------------------
    // 0. Switches default OFF, independent of 5 dangerous switches, zero remote control
    // -----------------------------------------------------------------------

    @Test
    fun `all batch 4 high-risk actions hard-rejected when their independent switch is off`() {
        // 开启全部既有 5 个危险权限开关，第四批开关关闭时仍必须全部硬拒绝
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)

        val cases = listOf(
            "shell.exec" to buildJsonObject { put("command", "echo hi") },
            "data.sms_list" to JsonObject(emptyMap()),
            "data.contacts" to JsonObject(emptyMap()),
            "data.calendar" to JsonObject(emptyMap()),
            "telephony.call" to buildJsonObject { put("phone_number", "13800138000") },
            "telephony.sms_send" to buildJsonObject {
                put("phone_number", "13800138000")
                put("message", "hello")
            },
            "device.camera_capture" to JsonObject(emptyMap()),
            "device.mic_record" to buildJsonObject { put("duration_sec", 5) },
            "clipboard.get" to JsonObject(emptyMap()),
            "clipboard.set" to buildJsonObject { put("text", "abc") },
            "device.lock" to JsonObject(emptyMap()),
            "device.wipe" to JsonObject(emptyMap()),
        )

        for ((action, params) in cases) {
            val out = handlers.executeHighRiskAction(action, params)
            assertFalse("Expected $action rejected when switch OFF", out.ok)
            assertEquals("Expected ERR_HIGH_RISK_SWITCH_DISABLED for $action", ErrorCodes.ERR_HIGH_RISK_SWITCH_DISABLED, out.code)
        }
        assertTrue("No confirmation prompt should appear when switches are OFF", promptRequests.isEmpty())
    }

    @Test
    fun `remote control actions for switches and wipe arming are permanently rejected by ActionPolicy`() {
        val forbidden = listOf(
            "high_risk.set_switch",
            "high_risk.enable",
            "switch.shell_exec",
            "permission_switch.toggle",
            "device.wipe_arm",
            "device.arm_wipe",
            "wipe.arm",
            "control.high_risk_switch",
        )
        for (action in forbidden) {
            val dec = ActionPolicy.evaluate(action, remoteRequiresApproval = false, isPaused = false)
            assertTrue("Expected Reject for $action", dec is PolicyDecision.Reject)
            assertEquals(ErrorCodes.ERR_UNSUPPORTED_ACTION, (dec as PolicyDecision.Reject).errorCode)
        }
        assertEquals(19, ShizukuServiceContract.USER_SERVICE_VERSION)
        assertTrue(ShizukuServiceContract.CAP_SHELL_EXEC in ShizukuServiceContract.SUPPORTED_CAPABILITIES)
    }

    // -----------------------------------------------------------------------
    // 1. shell.exec
    // -----------------------------------------------------------------------

    @Test
    fun `shell exec blocks background, interactive, overlength, and never-relax commands`() {
        switches[HighRiskCapabilitySwitch.SHELL_EXEC] = true

        val blockedCommandCases = listOf(
            "sleep 10 &",
            "echo a & echo b",
            "nohup ping 1.1.1.1",
            "setsid id",
            "screen -S test",
            "tmux new",
            "crontab -l",
            "sh -i",
            "bash -c 'id'",
            "su -c id",
            "vi /sdcard/a.txt",
            "top",
            "less /proc/cpuinfo",
            "tail -f /sdcard/a.log",
            "logcat",
            "nc -l -p 8080",
            "rm -rf /",
            "am broadcast -a android.intent.action.MASTER_CLEAR",
            "a".repeat(ShellExecGuard.MAX_COMMAND_LENGTH + 1),
        )
        for (cmd in blockedCommandCases) {
            val out = handlers.executeHighRiskAction("shell.exec", buildJsonObject { put("command", cmd) })
            assertFalse("Expected blocked: $cmd", out.ok)
            assertEquals("Expected ERR_COMMAND_NOT_ALLOWED for: $cmd", ErrorCodes.ERR_COMMAND_NOT_ALLOWED, out.code)
        }

        // 永不放宽项：pm install / 卸载自身 / 篡改自身 / 紧急号码
        val installRes = handlers.executeHighRiskAction("shell.exec", buildJsonObject { put("command", "pm install /sdcard/Download/x.apk") })
        assertEquals(ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED, installRes.code)

        val selfUninstallRes = handlers.executeHighRiskAction("shell.exec", buildJsonObject { put("command", "pm uninstall io.github.wonceylan.wishghost") })
        assertEquals(ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED, selfUninstallRes.code)

        val selfClearRes = handlers.executeHighRiskAction("shell.exec", buildJsonObject { put("command", "pm clear io.github.wonceylan.wishghost") })
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, selfClearRes.code)

        val emergencyRes = handlers.executeHighRiskAction("shell.exec", buildJsonObject { put("command", "am start -a android.intent.action.CALL -d tel:110") })
        assertEquals(ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED, emergencyRes.code)

        // 超时与输出字节上限校验
        val badTimeout = handlers.executeHighRiskAction("shell.exec", buildJsonObject {
            put("command", "id")
            put("timeout_ms", 60_000)
        })
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badTimeout.code)

        val badOutput = handlers.executeHighRiskAction("shell.exec", buildJsonObject {
            put("command", "id")
            put("max_output_bytes", 1_000_000)
        })
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badOutput.code)

        assertTrue("Blocked shell commands must not trigger confirmation", promptRequests.isEmpty())
    }

    @Test
    fun `shell exec allows bounded chained command, redacts output, audits hash and length only`() {
        switches[HighRiskCapabilitySwitch.SHELL_EXEC] = true
        fakeShellOps.nextOutput = ShellExecRunOutput(
            exitCode = 0,
            output = "ok token=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 验证码：482910",
            timedOut = false,
            truncated = false,
            outputBytes = 66,
        )

        val secretCmd = "echo 'secret-api-key-998877' && logcat -d -t 5 2>&1"
        val out = handlers.executeHighRiskAction(
            "shell.exec",
            buildJsonObject {
                put("command", secretCmd)
                put("timeout_ms", 5_000)
                put("max_output_bytes", 4_096)
            },
        )
        assertTrue(out.ok)
        assertEquals(ErrorCodes.OK, out.code)
        assertEquals(1, promptRequests.size)

        // 输出必须脱敏
        val outputText = (out.data["output"] as JsonPrimitive).content
        assertFalse(outputText.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"))
        assertFalse(outputText.contains("482910"))
        assertTrue(outputText.contains("[REDACTED]"))
        assertEquals(0, (out.data["exit_code"] as JsonPrimitive).intOrNull)

        // 审计记录命令哈希与长度，严禁记录原文敏感段
        val expectedHashPrefix = ShellExecGuard.sha256Hex(secretCmd).take(16)
        assertTrue(out.auditSummary.contains("cmd_sha256=$expectedHashPrefix"))
        assertTrue(out.auditSummary.contains("cmd_len=${secretCmd.length}"))
        assertFalse(out.auditSummary.contains("secret-api-key-998877"))
        assertFalse(out.auditSummary.contains("482910"))

        // 每次调用必须逐次确认（不走会话免弹）
        val out2 = handlers.executeHighRiskAction("shell.exec", buildJsonObject { put("command", "id") })
        assertTrue(out2.ok)
        assertEquals(2, promptRequests.size)
    }

    @Test
    fun `shell exec user denial blocks execution`() {
        switches[HighRiskCapabilitySwitch.SHELL_EXEC] = true
        promptOutcome = SensitiveConfirmationOutcome.DENIED

        val out = handlers.executeHighRiskAction("shell.exec", buildJsonObject { put("command", "id") })
        assertFalse(out.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, out.code)
        assertEquals(0, fakeShellOps.callCount)
    }

    // -----------------------------------------------------------------------
    // 2. Personal data read-only (data.sms_list / data.contacts / data.calendar)
    // -----------------------------------------------------------------------

    @Test
    fun `personal data rejects ungranted runtime permissions without stealth granting`() {
        switches[HighRiskCapabilitySwitch.PERSONAL_DATA] = true
        fakePersonalData.smsGranted = false
        fakePersonalData.contactsGranted = false
        fakePersonalData.calendarGranted = false

        val smsRes = handlers.executeHighRiskAction("data.sms_list", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_PERMISSION_DENIED, smsRes.code)
        assertEquals(false, (smsRes.data["permission_granted"] as JsonPrimitive).booleanOrNull)

        val contactsRes = handlers.executeHighRiskAction("data.contacts", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_PERMISSION_DENIED, contactsRes.code)

        val calRes = handlers.executeHighRiskAction("data.calendar", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_PERMISSION_DENIED, calRes.code)

        assertTrue("Ungranted permissions must fail fast before confirmation", promptRequests.isEmpty())
    }

    @Test
    fun `personal data enforces pagination caps, redacts OTP and PII, and audits counts only`() {
        switches[HighRiskCapabilitySwitch.PERSONAL_DATA] = true
        fakePersonalData.smsGranted = true
        fakePersonalData.contactsGranted = true
        fakePersonalData.calendarGranted = true

        // 分页上限
        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            handlers.executeHighRiskAction("data.sms_list", buildJsonObject { put("limit", 51) }).code,
        )
        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            handlers.executeHighRiskAction("data.contacts", buildJsonObject { put("offset", 10_001) }).code,
        )

        // SMS 脱敏与验证码屏蔽
        fakePersonalData.smsEntries = listOf(
            RawSmsEntry(1L, "13800138000", "您的登录验证码是 739201，5分钟内有效", nowMs - 1000L, "inbox", false),
            RawSmsEntry(2L, "13912345678", "快递已到，银行卡 6222021234567890123", nowMs - 2000L, "inbox", true),
        )
        val smsRes = handlers.executeHighRiskAction("data.sms_list", buildJsonObject { put("limit", 10) })
        assertTrue(smsRes.ok)
        val msgs = smsRes.data["messages"] as JsonArray
        assertEquals(2, msgs.size)
        val m0 = msgs[0] as JsonObject
        assertEquals(true, (m0["otp_suppressed"] as JsonPrimitive).booleanOrNull)
        assertEquals(PersonalDataRedactor.OTP_REDACTED_PLACEHOLDER, (m0["body"] as JsonPrimitive).content)
        assertEquals("138****8000", (m0["address_masked"] as JsonPrimitive).content)
        val m1 = msgs[1] as JsonObject
        assertFalse((m1["body"] as JsonPrimitive).content.contains("6222021234567890123"))
        assertTrue((m1["body"] as JsonPrimitive).content.contains("[REDACTED]"))
        // 审计仅记计数
        assertFalse(smsRes.auditSummary.contains("13800138000"))
        assertFalse(smsRes.auditSummary.contains("739201"))
        assertFalse(smsRes.auditSummary.contains("快递"))
        assertTrue(smsRes.auditSummary.contains("count=2"))

        // Contacts 脱敏
        fakePersonalData.contactEntries = listOf(
            RawContactEntry(10L, "张三", listOf("13800138000"), listOf("alice@example.com")),
        )
        val cRes = handlers.executeHighRiskAction("data.contacts", buildJsonObject { put("limit", 10) })
        assertTrue(cRes.ok)
        val c0 = (cRes.data["contacts"] as JsonArray)[0] as JsonObject
        assertEquals("138****8000", ((c0["phones_masked"] as JsonArray)[0] as JsonPrimitive).content)
        assertEquals("a***e@example.com", ((c0["emails_masked"] as JsonArray)[0] as JsonPrimitive).content)
        assertFalse(cRes.auditSummary.contains("张三"))
        assertFalse(cRes.auditSummary.contains("13800138000"))
        assertTrue(cRes.auditSummary.contains("count=1"))

        // Calendar 脱敏
        fakePersonalData.calendarEntries = listOf(
            RawCalendarEventEntry(20L, "面试会议", "身份证 110101199001011234", "会议室A", nowMs, nowMs + 3600_000L, false),
        )
        val calRes = handlers.executeHighRiskAction("data.calendar", JsonObject(emptyMap()))
        assertTrue(calRes.ok)
        val e0 = (calRes.data["events"] as JsonArray)[0] as JsonObject
        assertFalse((e0["description"] as JsonPrimitive).content.contains("110101199001011234"))
        assertFalse(calRes.auditSummary.contains("面试会议"))
        assertTrue(calRes.auditSummary.contains("count=1"))
    }

    // -----------------------------------------------------------------------
    // 3. Telephony (telephony.call & telephony.sms_send)
    // -----------------------------------------------------------------------

    @Test
    fun `telephony hard-blocks emergency numbers regardless of switch state and redacts audit`() {
        // 即使开关关，紧急号码依然明确返回 ERR_EMERGENCY_CALL_BLOCKED
        for (em in listOf("110", "119", "120", "122", "911", "112", "+86 110", "999")) {
            val callRes = handlers.executeHighRiskAction("telephony.call", buildJsonObject { put("phone_number", em) })
            assertEquals("Expected emergency block for $em", ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED, callRes.code)

            val smsRes = handlers.executeHighRiskAction("telephony.sms_send", buildJsonObject {
                put("phone_number", em)
                put("message", "test")
            })
            assertEquals("Expected emergency SMS block for $em", ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED, smsRes.code)
        }

        // 开开关后 USSD 码拒绝、权限未授拒绝、正常号码走确认并脱敏审计
        switches[HighRiskCapabilitySwitch.TELEPHONY] = true
        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            handlers.executeHighRiskAction("telephony.call", buildJsonObject { put("phone_number", "*#06#") }).code,
        )
        fakeTelephony.callGranted = false
        assertEquals(
            ErrorCodes.ERR_PERMISSION_DENIED,
            handlers.executeHighRiskAction("telephony.call", buildJsonObject { put("phone_number", "13800138000") }).code,
        )

        fakeTelephony.callGranted = true
        val callOk = handlers.executeHighRiskAction("telephony.call", buildJsonObject { put("phone_number", "138-0013-8000") })
        assertTrue(callOk.ok)
        assertEquals("138****8000", (callOk.data["number_masked"] as JsonPrimitive).content)
        assertFalse(callOk.auditSummary.contains("13800138000"))
        assertTrue(callOk.auditSummary.contains("138****8000"))

        // SMS 长度上限 & 脱敏审计
        fakeTelephony.smsGranted = true
        val tooLongSms = handlers.executeHighRiskAction("telephony.sms_send", buildJsonObject {
            put("phone_number", "13800138000")
            put("message", "x".repeat(TelephonyActionHandler.MAX_SMS_SEND_LENGTH + 1))
        })
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, tooLongSms.code)

        val secretBody = "这是私密短信内容SECRET_XYZ"
        val smsOk = handlers.executeHighRiskAction("telephony.sms_send", buildJsonObject {
            put("phone_number", "13800138000")
            put("message", secretBody)
        })
        assertTrue(smsOk.ok)
        assertFalse(smsOk.auditSummary.contains("13800138000"))
        assertFalse(smsOk.auditSummary.contains("SECRET_XYZ"))
        assertTrue(smsOk.auditSummary.contains("number_masked=138****8000"))
        assertTrue(smsOk.auditSummary.contains("msg_len=${secretBody.length}"))
    }

    // -----------------------------------------------------------------------
    // 4. Sensor capture (device.camera_capture & device.mic_record)
    // -----------------------------------------------------------------------

    @Test
    fun `camera capture refuses locked or screen-off state and enforces envelope budget`() {
        switches[HighRiskCapabilitySwitch.SENSOR_CAPTURE] = true
        fakeCamera.screenReady = false
        fakeCamera.permissionGranted = true

        val lockedRes = handlers.executeHighRiskAction("device.camera_capture", JsonObject(emptyMap()))
        assertFalse(lockedRes.ok)
        assertEquals(ErrorCodes.ERR_SCREEN_LOCKED_OR_OFF, lockedRes.code)
        assertTrue(promptRequests.isEmpty())

        fakeCamera.screenReady = true
        fakeCamera.permissionGranted = false
        assertEquals(ErrorCodes.ERR_PERMISSION_DENIED, handlers.executeHighRiskAction("device.camera_capture", JsonObject(emptyMap())).code)

        fakeCamera.permissionGranted = true
        fakeCamera.nextBytes = ByteArray(CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES + 100) { 1 }
        assertEquals(ErrorCodes.ERR_FILE_TOO_LARGE, handlers.executeHighRiskAction("device.camera_capture", JsonObject(emptyMap())).code)

        fakeCamera.nextBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte())
        val okRes = handlers.executeHighRiskAction("device.camera_capture", buildJsonObject {
            put("facing", "front")
            put("max_width", 720)
            put("quality", 70)
        })
        assertTrue(okRes.ok)
        assertEquals("image/jpeg", (okRes.data["mime_type"] as JsonPrimitive).content)
        assertEquals(true, (okRes.data["system_indicator_unbypassed"] as JsonPrimitive).booleanOrNull)
        assertNotNull((okRes.data["image_base64"] as JsonPrimitive).contentOrNull)
        assertFalse(okRes.auditSummary.contains("/9j/"))
    }

    @Test
    fun `mic record enforces 60s hard cap, permission check, and file read handoff`() {
        switches[HighRiskCapabilitySwitch.SENSOR_CAPTURE] = true
        fakeMic.permissionGranted = true

        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            handlers.executeHighRiskAction("device.mic_record", buildJsonObject { put("duration_sec", 61) }).code,
        )
        assertEquals(
            ErrorCodes.ERR_INVALID_PARAMS,
            handlers.executeHighRiskAction("device.mic_record", buildJsonObject { put("duration_sec", 0) }).code,
        )

        fakeMic.permissionGranted = false
        assertEquals(
            ErrorCodes.ERR_PERMISSION_DENIED,
            handlers.executeHighRiskAction("device.mic_record", buildJsonObject { put("duration_sec", 10) }).code,
        )

        fakeMic.permissionGranted = true
        val okRes = handlers.executeHighRiskAction("device.mic_record", buildJsonObject {
            put("duration_sec", 15)
            put("format", "m4a")
        })
        assertTrue(okRes.ok)
        assertEquals("file.read", (okRes.data["fetch_via"] as JsonPrimitive).content)
        assertEquals(true, (okRes.data["system_indicator_unbypassed"] as JsonPrimitive).booleanOrNull)
        assertTrue((okRes.data["file_path"] as JsonPrimitive).content.endsWith(".m4a"))
    }

    // -----------------------------------------------------------------------
    // 5. Clipboard (clipboard.get / clipboard.set)
    // -----------------------------------------------------------------------

    @Test
    fun `clipboard get refuses background read explicitly and redacts foreground OTP, set enforces cap`() {
        switches[HighRiskCapabilitySwitch.CLIPBOARD] = true
        fakeClipboard.inForeground = false

        val bgRes = handlers.executeHighRiskAction("clipboard.get", JsonObject(emptyMap()))
        assertFalse(bgRes.ok)
        assertEquals(ErrorCodes.ERR_CLIPBOARD_BACKGROUND_RESTRICTED, bgRes.code)
        assertTrue(promptRequests.isEmpty())

        fakeClipboard.inForeground = true
        fakeClipboard.clipText = "您的验证码为 558812"
        val fgRes = handlers.executeHighRiskAction("clipboard.get", JsonObject(emptyMap()))
        assertTrue(fgRes.ok)
        assertEquals(true, (fgRes.data["otp_suppressed"] as JsonPrimitive).booleanOrNull)
        assertEquals(PersonalDataRedactor.OTP_REDACTED_PLACEHOLDER, (fgRes.data["text"] as JsonPrimitive).content)
        assertFalse(fgRes.auditSummary.contains("558812"))

        // clipboard.set 长度上限
        val tooLong = handlers.executeHighRiskAction("clipboard.set", buildJsonObject {
            put("text", "a".repeat(ClipboardActionHandler.MAX_SET_LENGTH + 1))
        })
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, tooLong.code)

        val setOk = handlers.executeHighRiskAction("clipboard.set", buildJsonObject {
            put("text", "secret-clip-payload")
            put("sensitive", true)
        })
        assertTrue(setOk.ok)
        assertEquals("secret-clip-payload", fakeClipboard.writtenText)
        assertFalse(setOk.auditSummary.contains("secret-clip-payload"))
    }

    // -----------------------------------------------------------------------
    // 6. Device management (device.lock & device.wipe double-off + arm TTL + passphrase)
    // -----------------------------------------------------------------------

    @Test
    fun `device lock requires switch and per-call confirmation`() {
        switches[HighRiskCapabilitySwitch.DEVICE_ADMIN] = true
        val okRes = handlers.executeHighRiskAction("device.lock", JsonObject(emptyMap()))
        assertTrue(okRes.ok)
        assertEquals(1, fakeDeviceAdmin.lockCount)
        assertEquals(1, promptRequests.size)
    }

    @Test
    fun `device wipe enforces double default-off, local UI arm TTL, passphrase prompt, and single-use disarm`() {
        // 1. 即使先武装，只要开关关闭，硬拒绝 ERR_HIGH_RISK_SWITCH_DISABLED
        wipeArmManager.armFromLocalUi()
        val switchOffRes = handlers.executeHighRiskAction("device.wipe", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_HIGH_RISK_SWITCH_DISABLED, switchOffRes.code)
        assertEquals(0, fakeDeviceAdmin.wipeCount)

        // 2. 开关开启但未武装 -> 远程单方永不能触发擦除 (ERR_WIPE_NOT_ARMED)
        wipeArmManager.disarm()
        switches[HighRiskCapabilitySwitch.DEVICE_ADMIN] = true
        val unarmedRes = handlers.executeHighRiskAction("device.wipe", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_WIPE_NOT_ARMED, unarmedRes.code)
        assertEquals(0, fakeDeviceAdmin.wipeCount)
        assertTrue(promptRequests.isEmpty())

        // 3. 禁止远端旁路参数
        val bypassRes = handlers.executeHighRiskAction("device.wipe", buildJsonObject { put("auto_arm", true) })
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, bypassRes.code)

        // 4. 本地武装过期后硬拒绝 ERR_WIPE_NOT_ARMED
        wipeArmManager.armFromLocalUi(ttlMs = 60_000L)
        nowMs += 60_001L
        val expiredRes = handlers.executeHighRiskAction("device.wipe", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_WIPE_NOT_ARMED, expiredRes.code)

        // 5. 本地武装有效但用户拒绝二次口令确认 -> 拒绝且立即自动撤防
        val armed1 = wipeArmManager.armFromLocalUi(ttlMs = 120_000L)
        promptOutcome = SensitiveConfirmationOutcome.DENIED
        val deniedRes = handlers.executeHighRiskAction("device.wipe", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_USER_DENIED, deniedRes.code)
        assertEquals(armed1.passphrase, promptRequests.last().requiredPassphrase)
        assertFalse("Wipe arm must auto-disarm on rejection", wipeArmManager.isArmed())
        assertEquals(0, fakeDeviceAdmin.wipeCount)

        // 6. 完整三闸通过：开关开 + 本地预武装有效 + 二次口令本地确认通过 -> 执行且单次消费撤防，审计不记口令
        val armed2 = wipeArmManager.armFromLocalUi(ttlMs = 120_000L)
        promptOutcome = SensitiveConfirmationOutcome.APPROVED
        val wipedRes = handlers.executeHighRiskAction("device.wipe", buildJsonObject {
            put("reason", "lost_device_test")
            put("wipe_external_storage", false)
        })
        assertTrue(wipedRes.ok)
        assertEquals(1, fakeDeviceAdmin.wipeCount)
        assertEquals(armed2.passphrase, promptRequests.last().requiredPassphrase)
        assertFalse("Wipe arm must be single-use", wipeArmManager.isArmed())
        assertFalse("Audit must never contain wipe passphrase", wipedRes.auditSummary.contains(armed2.passphrase))
        assertTrue(wipedRes.auditSummary.contains("passphrase_verified=true"))

        // 7. 紧接着二次重放调用 -> 立即 ERR_WIPE_NOT_ARMED
        val replayRes = handlers.executeHighRiskAction("device.wipe", JsonObject(emptyMap()))
        assertEquals(ErrorCodes.ERR_WIPE_NOT_ARMED, replayRes.code)
        assertEquals(1, fakeDeviceAdmin.wipeCount)

        // 8. 关闭 DEVICE_ADMIN 开关或开启一键停用自动撤防
        ExecutorRuntimeState.wipeArmStateManager.armFromLocalUi()
        assertTrue(ExecutorRuntimeState.wipeArmStateManager.isArmed())
        ExecutorRuntimeState.setHighRiskSwitchEnabled(HighRiskCapabilitySwitch.DEVICE_ADMIN, false)
        assertNull(ExecutorRuntimeState.wipeArmStateManager.currentActiveArm())
    }

    // -----------------------------------------------------------------------
    // Fakes
    // -----------------------------------------------------------------------

    private class FakeShizukuShellOps : ShizukuShellExecOperations {
        var status: ShizukuStatus = ShizukuStatus.READY
        var callCount: Int = 0
        var nextOutput = ShellExecRunOutput(
            exitCode = 0,
            output = "uid=2000(shell)",
            timedOut = false,
            truncated = false,
            outputBytes = 15,
        )

        override fun currentStatus(): ShizukuStatus = status

        override fun executeShellCommand(requestJson: String): ShizukuOperationResult<String> {
            callCount++
            val core = ShizukuShellExecExecutorCore(
                commandRunner = { _, _, _ -> nextOutput },
                uidProvider = { 2000 },
            )
            return ShizukuOperationResult.Success(core.executeShellCommandJson(requestJson))
        }
    }

    private class FakePersonalDataBackend : PersonalDataBackend {
        var smsGranted = true
        var contactsGranted = true
        var calendarGranted = true
        var smsEntries: List<RawSmsEntry> = emptyList()
        var contactEntries: List<RawContactEntry> = emptyList()
        var calendarEntries: List<RawCalendarEventEntry> = emptyList()

        override fun isReadSmsGranted(): Boolean = smsGranted
        override fun isReadContactsGranted(): Boolean = contactsGranted
        override fun isReadCalendarGranted(): Boolean = calendarGranted
        override fun querySms(box: String, sinceMs: Long?, limit: Int, offset: Int): PagedDataResult<RawSmsEntry> =
            PagedDataResult(smsEntries.drop(offset).take(limit), smsEntries.size > offset + limit)
        override fun queryContacts(query: String?, limit: Int, offset: Int): PagedDataResult<RawContactEntry> =
            PagedDataResult(contactEntries.drop(offset).take(limit), contactEntries.size > offset + limit)
        override fun queryCalendar(startMs: Long, endMs: Long, limit: Int, offset: Int): PagedDataResult<RawCalendarEventEntry> =
            PagedDataResult(calendarEntries.drop(offset).take(limit), calendarEntries.size > offset + limit)
    }

    private class FakeTelephonyBackend : TelephonyBackend {
        var callGranted = true
        var smsGranted = true
        override fun isCallPhoneGranted(): Boolean = callGranted
        override fun isSendSmsGranted(): Boolean = smsGranted
        override fun placeCall(normalizedNumber: String): TelephonyCallResult = TelephonyCallResult.Placed("telecom_manager")
        override fun sendSms(normalizedNumber: String, message: String): TelephonySmsResult = TelephonySmsResult.Sent(1)
    }

    private class FakeCameraBackend : CameraCaptureBackend {
        var permissionGranted = true
        var screenReady = true
        var nextBytes: ByteArray = byteArrayOf(1, 2, 3)
        override fun isCameraPermissionGranted(): Boolean = permissionGranted
        override fun isScreenUnlockedAndInteractive(): Boolean = screenReady
        override fun capturePhotoJpeg(facing: String, maxWidth: Int, quality: Int): CameraCaptureBackendResult =
            CameraCaptureBackendResult.Success(nextBytes, 640, 480, maxWidth, quality, false)
    }

    private class FakeMicBackend : MicRecordBackend {
        var permissionGranted = true
        override fun isRecordAudioPermissionGranted(): Boolean = permissionGranted
        override fun recordAudio(durationSec: Int, format: String, isCancelled: () -> Boolean): MicRecordBackendResult =
            MicRecordBackendResult.Success(
                filePath = "/sdcard/Android/data/io.github.wonceylan.wishghost/files/recordings/rec_test.$format",
                fileSizeBytes = 12_345L,
                sha256 = "a".repeat(64),
                actualDurationMs = durationSec * 1_000L,
                mimeType = if (format == "3gp") "audio/3gpp" else "audio/mp4",
            )
    }

    private class FakeClipboardBackend : ClipboardBackend {
        var inForeground = true
        var clipText: String? = null
        var writtenText: String? = null
        override fun isAppInForeground(): Boolean = inForeground
        override fun readPrimaryText(): ClipboardReadResult = ClipboardReadResult.Content(clipText)
        override fun writePrimaryText(text: String, label: String, sensitive: Boolean): ClipboardWriteResult {
            writtenText = text
            return ClipboardWriteResult.Written
        }
    }

    private class FakeDeviceAdminBackend : DeviceAdminBackend {
        var lockCount = 0
        var wipeCount = 0
        override fun lockScreen(): DeviceAdminBackendResult {
            lockCount++
            return DeviceAdminBackendResult.Success("dhizuku")
        }
        override fun wipeDeviceData(wipeExternalStorage: Boolean): DeviceAdminBackendResult {
            wipeCount++
            return DeviceAdminBackendResult.Success("dhizuku")
        }
    }
}
