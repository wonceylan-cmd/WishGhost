package io.github.wonceylan.wishghost.guard

import android.content.SharedPreferences
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class DangerousPermissionSwitchesTest {

    @Before
    fun setUp() {
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.auditLogger = null
    }

    @After
    fun tearDown() {
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.auditLogger = null
    }

    @Test
    fun `default all off preserves original handoff and hard deny decisions`() {
        assertFalse(DangerousPermissionSwitches.isAnyEnabled())
        DangerousPermissionCategory.entries.forEach { cat ->
            assertFalse(DangerousPermissionSwitches.isEnabled(cat))
        }

        // 1. DEVELOPER
        val dev = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.Settings\$DevelopmentSettingsDashboardActivity",
            "开发者选项",
        )
        assertTrue(dev is BoundaryDecision.Handoff)
        assertEquals(ErrorCodes.ERR_HANDOFF_REQUIRED, (dev as BoundaryDecision.Handoff).code)

        // 2. PRIVILEGE
        val priv = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.accessibility.AccessibilitySettings",
            "无障碍",
        )
        assertTrue(priv is BoundaryDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, (priv as BoundaryDecision.HardDeny).code)

        // 3. ACCOUNT_SECURITY
        val acc = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.Settings\$SecurityDashboardActivity",
            "密码与安全",
        )
        assertTrue(acc is BoundaryDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, (acc as BoundaryDecision.HardDeny).code)

        // 4. FACTORY_RESET
        val reset = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.MasterClear",
            "恢复出厂设置",
        )
        assertTrue(reset is BoundaryDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, (reset as BoundaryDecision.HardDeny).code)

        // 5. PAYMENT_CREDENTIALS
        val payWin = SecurityBlacklist.evaluateWindow("com.eg.android.AlipayGphone", "MainActivity")
        assertTrue(payWin is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (payWin as WindowGuardResult.Blocked).code)

        val payNode = OperationSafetyGuard.evaluateTapOrLongPress(
            foregroundPackage = "com.example.shop",
            foregroundClassName = "OrderActivity",
            textQuery = "立即付款",
        )
        assertTrue(payNode is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (payNode as WindowGuardResult.Blocked).code)
    }

    @Test
    fun `DEVELOPER switch toggles handoff entries without affecting other categories`() {
        val devCls = "com.android.settings.Settings\$DevelopmentSettingsDashboardActivity"
        val simCls = "com.android.settings.Settings\$SimSettingsActivity"
        val privCls = "com.android.settings.accessibility.AccessibilitySettings"

        // OFF
        assertTrue(BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, devCls, "开发者选项") is BoundaryDecision.Handoff)
        assertTrue(
            BoundaryPolicy.evaluateAction(
                foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
                activityClassName = "com.android.settings.homepage.SettingsHomepageActivity",
                pageTitle = "设置",
                textCandidates = listOf("USB 调试"),
            ) is BoundaryDecision.Handoff,
        )

        // ON
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.DEVELOPER, true)
        val devAllowed = BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, devCls, "开发者选项")
        assertTrue(devAllowed is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.DEVELOPER, (devAllowed as BoundaryDecision.Allow).bypassedCategory)
        assertTrue(devAllowed.reason.contains("developer"))

        val simAllowed = BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, simCls, "SIM卡管理")
        assertTrue(simAllowed is BoundaryDecision.Allow)
        assertTrue((simAllowed as BoundaryDecision.Allow).reason.contains("developer"))

        val usbClick = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.homepage.SettingsHomepageActivity",
            pageTitle = "设置",
            textCandidates = listOf("无线调试"),
        )
        assertTrue(usbClick is BoundaryDecision.Allow)
        assertTrue((usbClick as BoundaryDecision.Allow).reason.contains("developer"))

        // Other categories remain blocked
        assertTrue(BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, privCls, "无障碍") is BoundaryDecision.HardDeny)
        assertTrue(SecurityBlacklist.evaluateWindow("com.eg.android.AlipayGphone", "MainActivity") is WindowGuardResult.Blocked)
    }

    @Test
    fun `PRIVILEGE switch toggles privilege escalation entries and vpndialogs`() {
        val privCases = listOf(
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.accessibility.AccessibilitySettings", "无障碍"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.notification.NotificationAccessSettings", "通知使用权"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.applications.specialaccess.deviceadmin.DeviceAdminAdd", "设备管理应用"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.Settings\$OverlaySettingsActivity", "悬浮窗"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.Settings\$ManageExternalSourcesActivity", "安装未知应用"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.Settings\$ManageAllFilesAccessActivity", "所有文件访问权限"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.vpn2.VpnSettings", "VPN"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.Settings\$WriteSettingsActivity", "修改系统设置"),
        )

        // OFF
        for ((pkg, cls, title) in privCases) {
            assertTrue(BoundaryPolicy.evaluateWindow(pkg, cls, title) is BoundaryDecision.HardDeny)
        }
        assertTrue(SecurityBlacklist.evaluateWindow("com.android.vpndialogs", "ConfirmDialog") is WindowGuardResult.Blocked)

        // ON
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PRIVILEGE, true)
        for ((pkg, cls, title) in privCases) {
            val d = BoundaryPolicy.evaluateWindow(pkg, cls, title)
            assertTrue("Expected Allow for $cls ($title), got $d", d is BoundaryDecision.Allow)
            assertEquals(DangerousPermissionCategory.PRIVILEGE, (d as BoundaryDecision.Allow).bypassedCategory)
            assertTrue(d.reason.contains("privilege"))
        }
        assertEquals(WindowGuardResult.Allowed, SecurityBlacklist.evaluateWindow("com.android.vpndialogs", "ConfirmDialog"))

        // Unrelated category still blocked
        assertTrue(
            BoundaryPolicy.evaluateWindow(
                BoundaryPolicy.SETTINGS_PACKAGE,
                "com.android.settings.MasterClear",
                "恢复出厂设置",
            ) is BoundaryDecision.HardDeny,
        )
    }

    @Test
    fun `ACCOUNT_SECURITY switch toggles security, lock, biometric, account center and node keyword`() {
        val accountPages = listOf(
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.Settings\$SecurityDashboardActivity", "密码与安全"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.Settings\$AccountDashboardActivity", "账号中心"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.biometrics.fingerprint.FingerprintSettings", "指纹"),
        )

        // OFF
        for ((pkg, cls, title) in accountPages) {
            assertTrue(BoundaryPolicy.evaluateWindow(pkg, cls, title) is BoundaryDecision.HardDeny)
        }
        assertTrue(SecurityBlacklist.evaluateWindow("com.oplus.account", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(
            OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.app",
                foregroundClassName = "MainActivity",
                textQuery = "账号安全",
            ) is WindowGuardResult.Blocked,
        )

        // ON
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.ACCOUNT_SECURITY, true)
        for ((pkg, cls, title) in accountPages) {
            val d = BoundaryPolicy.evaluateWindow(pkg, cls, title)
            assertTrue("Expected Allow for $cls ($title), got $d", d is BoundaryDecision.Allow)
            assertEquals(DangerousPermissionCategory.ACCOUNT_SECURITY, (d as BoundaryDecision.Allow).bypassedCategory)
            assertTrue(d.reason.contains("account_security"))
        }
        assertEquals(WindowGuardResult.Allowed, SecurityBlacklist.evaluateWindow("com.oplus.account", "MainActivity"))
        assertEquals(
            WindowGuardResult.Allowed,
            OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.app",
                foregroundClassName = "MainActivity",
                textQuery = "账号安全",
            ),
        )
        assertEquals(
            WindowGuardResult.Allowed,
            SecurityBlacklist.evaluateWindow(SecurityBlacklist.WECHAT_PACKAGE, "com.tencent.mm.plugin.safedevice.ui.SafeDeviceUI"),
        )

        // Payment remains blocked
        assertTrue(SecurityBlacklist.evaluateWindow("com.eg.android.AlipayGphone", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(
            SecurityBlacklist.evaluateWindow(
                SecurityBlacklist.WECHAT_PACKAGE,
                "com.tencent.mm.plugin.wallet.balance.ui.WalletBalanceManagerUI",
            ) is WindowGuardResult.Blocked,
        )
    }

    @Test
    fun `FACTORY_RESET switch toggles reset and erase data entries`() {
        val resetCases = listOf(
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.MasterClear", "恢复出厂设置"),
            Triple(BoundaryPolicy.SETTINGS_PACKAGE, "com.android.settings.Settings\$ResetDashboardActivity", "备份与重置"),
            Triple("com.unknown.oem", "com.unknown.oem.ResetActivity", "清除所有数据并恢复出厂"),
        )

        // OFF
        for ((pkg, cls, title) in resetCases) {
            assertTrue(BoundaryPolicy.evaluateWindow(pkg, cls, title) is BoundaryDecision.HardDeny)
        }

        // ON
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.FACTORY_RESET, true)
        for ((pkg, cls, title) in resetCases) {
            val d = BoundaryPolicy.evaluateWindow(pkg, cls, title)
            assertTrue("Expected Allow for $cls ($title), got $d", d is BoundaryDecision.Allow)
            assertEquals(DangerousPermissionCategory.FACTORY_RESET, (d as BoundaryDecision.Allow).bypassedCategory)
            assertTrue(d.reason.contains("factory_reset"))
        }

        // Other categories remain blocked
        assertTrue(
            BoundaryPolicy.evaluateWindow(
                BoundaryPolicy.SETTINGS_PACKAGE,
                "com.android.settings.Settings\$DevelopmentSettingsDashboardActivity",
                "开发者选项",
            ) is BoundaryDecision.Handoff,
        )
    }

    @Test
    fun `PAYMENT_CREDENTIALS switch toggles bank, wallet, password manager, wechat pay and otp node`() {
        val auditEvents = mutableListOf<Pair<String, String>>()
        DangerousPermissionSwitches.auditLogger = { action, code, _, summary ->
            auditEvents += action to "$code|$summary"
        }

        // OFF
        assertTrue(SecurityBlacklist.evaluateWindow("com.eg.android.AlipayGphone", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(SecurityBlacklist.evaluateWindow("com.icbc", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(SecurityBlacklist.evaluateWindow("com.x8bit.bitwarden", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(
            SecurityBlacklist.evaluateWindow(
                SecurityBlacklist.WECHAT_PACKAGE,
                "com.tencent.mm.plugin.wallet.balance.ui.WalletBalanceManagerUI",
            ) is WindowGuardResult.Blocked,
        )
        assertTrue(
            OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "OrderActivity",
                textQuery = "立即付款",
            ) is WindowGuardResult.Blocked,
        )
        assertTrue(
            OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "LoginActivity",
                nodePackageName = "com.example.shop",
                nodeText = "输入",
                nodeIsPassword = true,
            ) is WindowGuardResult.Blocked,
        )

        // ON
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS, true)
        assertEquals(WindowGuardResult.Allowed, SecurityBlacklist.evaluateWindow("com.eg.android.AlipayGphone", "MainActivity"))
        assertEquals(WindowGuardResult.Allowed, SecurityBlacklist.evaluateWindow("com.icbc", "MainActivity"))
        assertEquals(WindowGuardResult.Allowed, SecurityBlacklist.evaluateWindow("com.x8bit.bitwarden", "MainActivity"))
        assertEquals(
            WindowGuardResult.Allowed,
            SecurityBlacklist.evaluateWindow(
                SecurityBlacklist.WECHAT_PACKAGE,
                "com.tencent.mm.plugin.wallet.balance.ui.WalletBalanceManagerUI",
            ),
        )
        assertEquals(
            WindowGuardResult.Allowed,
            OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "OrderActivity",
                textQuery = "立即付款",
            ),
        )
        assertEquals(
            WindowGuardResult.Allowed,
            OperationSafetyGuard.evaluateTapOrLongPress(
                foregroundPackage = "com.example.shop",
                foregroundClassName = "LoginActivity",
                nodePackageName = "com.example.shop",
                nodeText = "输入",
                nodeIsPassword = true,
            ),
        )
        // SensitiveConfirmationGate honors PAYMENT_CREDENTIALS switch, audits bypass,
        // and skips Tier 2 CONFIRM popup once the target action is bypassed ("开了就是开了").
        val gateAudit = mutableListOf<Pair<String, String>>()
        var promptCount = 0
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCount += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            auditLogger = { action, code, _, summary -> gateAudit += action to "$code|$summary" },
            sessionGrantManager = null,
        )
        val nonConfirmRes = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.eg.android.AlipayGphone",
            activityClassName = "MainActivity",
            textCandidates = listOf("查看余额"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, nonConfirmRes)
        assertEquals(0, promptCount)

        val confirmRes = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.eg.android.AlipayGphone",
            activityClassName = "MainActivity",
            textCandidates = listOf("确认付款"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, confirmRes)
        assertEquals(0, promptCount)
        assertTrue(gateAudit.any { it.first == DangerousPermissionSwitches.AUDIT_ACTION_BYPASS && it.second.contains("payment_credentials") })
        assertTrue(auditEvents.any { it.first == DangerousPermissionSwitches.AUDIT_ACTION_BYPASS && it.second.contains("payment_credentials") })

        // Low-risk whitelist MUST still refuse blacklisted payment packages even when switch is ON
        assertTrue(LowRiskConfirmWhitelistPolicy.isPermanentlyBlocked("com.eg.android.AlipayGphone"))
        assertTrue(SecurityBlacklist.isPackageBlacklisted("com.eg.android.AlipayGphone"))
    }

    @Test
    fun `dual-signal page requires both categories enabled and unmapped or self rules stay permanently blocked`() {
        // Turn on ALL 5 switches
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)

        // 1. Self package is ALWAYS blocked
        val selfWin = SecurityBlacklist.evaluateWindow(SecurityBlacklist.SELF_PACKAGE, "MainActivity")
        assertTrue(selfWin is WindowGuardResult.Blocked)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (selfWin as WindowGuardResult.Blocked).code)
        assertTrue(OperationSafetyGuard.evaluateTargetPackage(SecurityBlacklist.SELF_PACKAGE) is WindowGuardResult.Blocked)

        // 2. Emergency call is ALWAYS blocked
        val emergency = BoundaryPolicy.evaluateAction(
            foregroundPackage = "com.android.dialer",
            activityClassName = "com.android.dialer.DialtactsActivity",
            pageTitle = "110",
            textCandidates = listOf("呼叫 110"),
        )
        assertTrue(emergency is BoundaryDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED, (emergency as BoundaryDecision.HardDeny).code)

        // 3. Protected uninstall is ALWAYS blocked
        val uninstallSelf = BoundaryPolicy.evaluateWindow(
            "com.android.packageinstaller",
            "com.android.packageinstaller.UninstallerActivity",
            "要卸载“WishGhost”吗？",
        )
        assertTrue(uninstallSelf is BoundaryDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED, (uninstallSelf as BoundaryDecision.HardDeny).code)

        // 4. Unknown source APK direct install stays blocked
        val apkInstall = BoundaryPolicy.evaluateWindow(
            "com.android.packageinstaller",
            "com.android.packageinstaller.PackageInstallerActivity",
            "安装 unknown_app.apk",
        )
        assertTrue(apkInstall is BoundaryDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED, (apkInstall as BoundaryDecision.HardDeny).code)

        // 5. Borderline unmapped items stay blocked
        assertTrue(SecurityBlacklist.evaluateWindow("com.coloros.safecenter", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(SecurityBlacklist.evaluateWindow("com.oplus.securitypermission", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(SecurityBlacklist.evaluateWindow("com.oplus.encrypt", "MainActivity") is WindowGuardResult.Blocked)
        assertTrue(
            BoundaryPolicy.evaluateWindow(
                BoundaryPolicy.SETTINGS_PACKAGE,
                "com.android.settings.Settings\$BackupSettingsActivity",
                "备份",
            ) is BoundaryDecision.HardDeny,
        )
        assertTrue(
            BoundaryPolicy.evaluateWindow(
                BoundaryPolicy.SETTINGS_PACKAGE,
                "com.android.settings.Settings\$EncryptionSettingsActivity",
                "加密",
            ) is BoundaryDecision.HardDeny,
        )

        // 6. CONFIRM tier is untouched even when all 5 switches are ON
        val wifiConfirm = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.Settings\$WifiSettingsActivity",
            "WLAN",
        )
        assertTrue(wifiConfirm is BoundaryDecision.Confirm)

        // 7. Dual-signal isolation: ACCOUNT_SECURITY alone must NOT allow FACTORY_RESET on the same page
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.ACCOUNT_SECURITY, true)
        val dualBlocked = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.Settings\$SecurityDashboardActivity",
            "恢复出厂设置",
        )
        assertTrue(dualBlocked is BoundaryDecision.HardDeny)

        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.FACTORY_RESET, true)
        val dualAllowed = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.Settings\$SecurityDashboardActivity",
            "恢复出厂设置",
        )
        assertTrue(dualAllowed is BoundaryDecision.Allow)
        assertTrue((dualAllowed as BoundaryDecision.Allow).bypassedCategories.containsAll(
            listOf(DangerousPermissionCategory.ACCOUNT_SECURITY, DangerousPermissionCategory.FACTORY_RESET),
        ))
    }

    @Test
    fun `SharedPrefsDangerousPermissionSwitchStore caches reads in memory, persists writes, refreshes on listener, and logs audits`() {
        val prefs = FakeSharedPreferences()
        val audits = mutableListOf<Pair<String, String>>()
        val store = SharedPrefsDangerousPermissionSwitchStore(
            prefs = prefs,
            auditLogger = { action, code, _, summary -> audits += action to "$code|$summary" },
            bindToGlobalCache = true,
        )

        // Cold load reads each key once
        assertEquals(DangerousPermissionCategory.entries.size, prefs.getBooleanCallCount)
        prefs.getBooleanCallCount = 0

        // Defaults all false
        assertFalse(store.isEnabled(DangerousPermissionCategory.DEVELOPER))
        assertFalse(DangerousPermissionSwitches.isEnabled(DangerousPermissionCategory.DEVELOPER))
        // Hot-path read MUST NOT touch SharedPreferences
        assertEquals(0, prefs.getBooleanCallCount)

        // Toggle ON -> persists, updates cache & global cache, emits audit log
        val changed = store.setEnabled(DangerousPermissionCategory.DEVELOPER, true, source = "local_ui")
        assertTrue(changed)
        assertTrue(store.isEnabled(DangerousPermissionCategory.DEVELOPER))
        assertTrue(DangerousPermissionSwitches.isEnabled(DangerousPermissionCategory.DEVELOPER))
        assertTrue(prefs.stored[DangerousPermissionCategory.DEVELOPER.prefsKey] == true)
        assertEquals(1, audits.size)
        assertEquals(DangerousPermissionSwitches.AUDIT_ACTION_TOGGLE, audits.first().first)
        assertTrue(audits.first().second.contains("developer"))
        assertTrue(audits.first().second.contains("OFF->ON"))

        // Idempotent toggle does not emit duplicate audit
        assertFalse(store.setEnabled(DangerousPermissionCategory.DEVELOPER, true, source = "local_ui"))
        assertEquals(1, audits.size)

        // External write to prefs triggers listener refresh
        prefs.edit().putBoolean(DangerousPermissionCategory.FACTORY_RESET.prefsKey, true).apply()
        assertTrue(store.isEnabled(DangerousPermissionCategory.FACTORY_RESET))
        assertTrue(DangerousPermissionSwitches.isEnabled(DangerousPermissionCategory.FACTORY_RESET))

        // Hot-path reads after listener refresh still zero disk reads
        prefs.getBooleanCallCount = 0
        repeat(100) {
            assertTrue(store.isEnabled(DangerousPermissionCategory.FACTORY_RESET))
            assertFalse(store.isEnabled(DangerousPermissionCategory.PRIVILEGE))
        }
        assertEquals(0, prefs.getBooleanCallCount)

        // Reset all
        store.resetAll(source = "local_ui")
        DangerousPermissionCategory.entries.forEach { cat ->
            assertFalse(store.isEnabled(cat))
            assertFalse(DangerousPermissionSwitches.isEnabled(cat))
        }
        assertNotNull(audits.lastOrNull { it.second.contains("全部复位") })

        store.dispose()
    }

    @Test
    fun `DEVELOPER switch ON on unknown SubSettings and OCR empty context allows developer options without Confirm`() {
        val gateAudit = mutableListOf<Pair<String, String>>()
        var promptCount = 0
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCount += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            auditLogger = { action, code, _, summary -> gateAudit += action to "$code|$summary" },
            sessionGrantManager = null,
        )

        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.DEVELOPER, true)

        // 1. SubSettings 未知设置页点击「开发者选项」 -> 直接 Allow，不被 7d 窗口级 Confirm 降格
        val subSettingsDecision = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "特色实验功能",
            textCandidates = listOf("开发者选项"),
        )
        assertTrue("Expected Allow on SubSettings, got $subSettingsDecision", subSettingsDecision is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.DEVELOPER, (subSettingsDecision as BoundaryDecision.Allow).bypassedCategory)

        val subSettingsGate = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "特色实验功能",
            textCandidates = listOf("开发者选项"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, subSettingsGate)
        assertEquals(0, promptCount)

        // 2. OCR 空类名空标题上下文点击「开发者选项」 -> 直接 Allow，不弹 Confirm
        val ocrDecision = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = null,
            pageTitle = null,
            textCandidates = listOf("开发者选项"),
        )
        assertTrue("Expected Allow on OCR empty context, got $ocrDecision", ocrDecision is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.DEVELOPER, (ocrDecision as BoundaryDecision.Allow).bypassedCategory)

        val ocrGate = gate.checkAndConfirm(
            action = "ui.tap_text_ocr",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            "开发者选项",
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, ocrGate)
        assertEquals(0, promptCount)

        // 3. 7c 关键词重叠（SIM 卡 + 移动网络 / 开发者选项页内模拟位置信息）-> 直接 Allow，不被 7c 降格
        val simMobileDecision = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "更多设置",
            textCandidates = listOf("SIM 卡与移动网络"),
        )
        assertTrue("Expected Allow for SIM+mobile network, got $simMobileDecision", simMobileDecision is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.DEVELOPER, (simMobileDecision as BoundaryDecision.Allow).bypassedCategory)

        val mockLocationDecision = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.Settings\$DevelopmentSettingsDashboardActivity",
            pageTitle = "开发者选项",
            textCandidates = listOf("模拟位置信息应用"),
        )
        assertTrue("Expected Allow for mock location in developer options, got $mockLocationDecision", mockLocationDecision is BoundaryDecision.Allow)

        // 4. 含「允许」敏感词但已由 DEVELOPER 放行的动作（如「允许 USB 调试」）不弹 Confirm
        val allowUsbGate = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "开发者选项",
            textCandidates = listOf("允许 USB 调试"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, allowUsbGate)
        assertEquals(0, promptCount)

        // 审计日志均已正常记录 permission_switch.bypass
        val bypassAudits = gateAudit.filter { it.first == DangerousPermissionSwitches.AUDIT_ACTION_BYPASS }
        assertEquals(3, bypassAudits.size)
        assertTrue(bypassAudits.all { it.second.contains("developer") })

        // 5. 同一未知设置页点击普通无关项仍保持 Confirm 不变
        val benignUnknown = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "特色实验功能",
            textCandidates = listOf("实验室选项"),
        )
        assertTrue("Expected Confirm for unrelated unknown item, got $benignUnknown", benignUnknown is BoundaryDecision.Confirm)
    }

    @Test
    fun `PAYMENT_CREDENTIALS and other three categories skip confirm when ON and record bypass audit`() {
        val gateAudit = mutableListOf<Pair<String, String>>()
        var promptCount = 0
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCount += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            auditLogger = { action, code, _, summary -> gateAudit += action to "$code|$summary" },
            sessionGrantManager = null,
        )

        // PAYMENT_CREDENTIALS ON：普通购物 App 点「确认付款」不弹窗且记录 permission_switch.bypass
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PAYMENT_CREDENTIALS, true)
        val shopPay = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.example.shop",
            activityClassName = "OrderActivity",
            textCandidates = listOf("确认付款"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, shopPay)
        assertEquals(0, promptCount)
        assertTrue(gateAudit.any { it.first == DangerousPermissionSwitches.AUDIT_ACTION_BYPASS && it.second.contains("payment_credentials") })

        // PRIVILEGE ON：SubSettings/OCR 空上下文「无障碍」、PermissionController 特殊权限页及日常设置页均不降格
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.PRIVILEGE, true)
        val privUnknown = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "更多设置",
            textCandidates = listOf("无障碍"),
        )
        assertTrue(privUnknown is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.PRIVILEGE, (privUnknown as BoundaryDecision.Allow).bypassedCategory)

        val privPermControllerWin = BoundaryPolicy.evaluateWindow(
            packageName = "com.google.android.permissioncontroller",
            activityClassName = "com.android.permissioncontroller.specialaccess.AllFilesAccessActivity",
            pageTitle = "所有文件访问",
        )
        assertTrue(privPermControllerWin is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.PRIVILEGE, (privPermControllerWin as BoundaryDecision.Allow).bypassedCategory)

        val privPermControllerAct = BoundaryPolicy.evaluateAction(
            foregroundPackage = "com.google.android.permissioncontroller",
            activityClassName = "com.android.permissioncontroller.specialaccess.AllFilesAccessActivity",
            pageTitle = "所有文件访问",
            textCandidates = listOf("允许"),
        )
        assertTrue(privPermControllerAct is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.PRIVILEGE, (privPermControllerAct as BoundaryDecision.Allow).bypassedCategory)

        val privDailyWin = BoundaryPolicy.evaluateWindow(
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.Settings\$DisplaySettingsActivity",
            pageTitle = "显示与亮度 - 悬浮窗",
        )
        assertTrue(privDailyWin is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.PRIVILEGE, (privDailyWin as BoundaryDecision.Allow).bypassedCategory)

        val privGate = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = null,
            pageTitle = "无障碍",
            textCandidates = listOf("允许"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, privGate)
        assertEquals(0, promptCount)

        // ACCOUNT_SECURITY ON：未知设置页点「密码与安全」/「账号安全」授权不 Confirm
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.ACCOUNT_SECURITY, true)
        val accUnknown = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "",
            textCandidates = listOf("密码与安全"),
        )
        assertTrue(accUnknown is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.ACCOUNT_SECURITY, (accUnknown as BoundaryDecision.Allow).bypassedCategory)

        val accGate = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "密码与安全",
            textCandidates = listOf("确认授权"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, accGate)
        assertEquals(0, promptCount)

        val accKeywordGate = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.example.app",
            activityClassName = "MainActivity",
            textCandidates = listOf("账号安全授权"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, accKeywordGate)
        assertEquals(0, promptCount)

        // FACTORY_RESET ON：未知设置页点「删除所有数据并恢复出厂」不 Confirm
        DangerousPermissionSwitches.resetAll()
        DangerousPermissionSwitches.setEnabled(DangerousPermissionCategory.FACTORY_RESET, true)
        val resetUnknown = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "",
            textCandidates = listOf("恢复出厂设置"),
        )
        assertTrue(resetUnknown is BoundaryDecision.Allow)
        assertEquals(DangerousPermissionCategory.FACTORY_RESET, (resetUnknown as BoundaryDecision.Allow).bypassedCategory)

        val resetGate = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "",
            textCandidates = listOf("删除所有数据并恢复出厂"),
        )
        assertEquals(ConfirmationGateDecision.NotSensitive, resetGate)
        assertEquals(0, promptCount)

        // 普通运行时权限（相机）不在五类开关范围内，仍保持 Confirm
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)
        val normalCameraPerm = BoundaryPolicy.evaluateAction(
            foregroundPackage = "com.google.android.permissioncontroller",
            activityClassName = "com.android.permissioncontroller.permission.ui.GrantPermissionsActivity",
            pageTitle = "要允许“微信”使用相机吗？",
            textCandidates = listOf("仅在使用中允许"),
        )
        assertTrue("Expected Confirm for normal camera permission, got $normalCameraPerm", normalCameraPerm is BoundaryDecision.Confirm)
    }

    @Test
    fun `switches OFF keep intercept and ordinary send or delete confirmation remains unchanged even when all switches ON`() {
        var promptCount = 0
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCount += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            sessionGrantManager = null,
        )

        // 1. 开关全关：SubSettings/OCR 下「开发者选项」仍 Handoff；「确认付款」仍 HardDeny；其他三类仍 HardDeny
        val devOff = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "特色实验功能",
            textCandidates = listOf("开发者选项"),
        )
        assertTrue(devOff is ConfirmationGateDecision.Rejected)
        assertEquals(ErrorCodes.ERR_HANDOFF_REQUIRED, (devOff as ConfirmationGateDecision.Rejected).errorCode)

        val devOcrOff = gate.checkAndConfirm(
            action = "ui.tap_text_ocr",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            "开发者选项",
        )
        assertTrue(devOcrOff is ConfirmationGateDecision.Rejected)
        assertEquals(ErrorCodes.ERR_HANDOFF_REQUIRED, (devOcrOff as ConfirmationGateDecision.Rejected).errorCode)

        val payOff = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.example.shop",
            activityClassName = "OrderActivity",
            textCandidates = listOf("确认付款"),
        )
        assertTrue(payOff is ConfirmationGateDecision.Rejected)
        assertEquals(ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED, (payOff as ConfirmationGateDecision.Rejected).errorCode)

        val privOff = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.SubSettings",
            pageTitle = "",
            textCandidates = listOf("无障碍"),
        )
        assertTrue(privOff is ConfirmationGateDecision.Rejected)
        assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, (privOff as ConfirmationGateDecision.Rejected).errorCode)
        assertEquals(0, promptCount)

        // 2. 五类开关全开：普通应用的「发送」/「删除」敏感词弹窗与设置页 WLAN 确认维持不变
        DangerousPermissionSwitches.replaceAll(DangerousPermissionCategory.entries)

        val sendConfirm = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.example.chat",
            activityClassName = "ChatActivity",
            textCandidates = listOf("发送"),
        )
        assertTrue("Expected Approved prompt for ordinary send, got $sendConfirm", sendConfirm is ConfirmationGateDecision.Approved)
        assertEquals(1, promptCount)

        val deleteConfirm = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = SecurityBlacklist.WECHAT_PACKAGE,
            activityClassName = "com.tencent.mm.ui.LauncherUI",
            textCandidates = listOf("删除聊天记录"),
        )
        assertTrue("Expected Approved prompt for ordinary delete, got $deleteConfirm", deleteConfirm is ConfirmationGateDecision.Approved)
        assertEquals(2, promptCount)

        val wifiConfirm = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.homepage.SettingsHomepageActivity",
            pageTitle = "设置",
            textCandidates = listOf("WLAN"),
        )
        assertTrue("Expected Approved prompt for WLAN setting, got $wifiConfirm", wifiConfirm is ConfirmationGateDecision.Approved)
        assertEquals(3, promptCount)
    }

    private class FakeSharedPreferences : SharedPreferences {
        val stored = LinkedHashMap<String, Any?>()
        private val listeners = LinkedHashSet<SharedPreferences.OnSharedPreferenceChangeListener>()
        var getBooleanCallCount: Int = 0

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(stored)

        override fun getString(key: String?, defValue: String?): String? =
            stored[key] as? String ?: defValue

        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (stored[key] as? Set<String>)?.toMutableSet() ?: defValues

        override fun getInt(key: String?, defValue: Int): Int =
            stored[key] as? Int ?: defValue

        override fun getLong(key: String?, defValue: Long): Long =
            stored[key] as? Long ?: defValue

        override fun getFloat(key: String?, defValue: Float): Float =
            stored[key] as? Float ?: defValue

        override fun getBoolean(key: String?, defValue: Boolean): Boolean {
            getBooleanCallCount += 1
            return stored[key] as? Boolean ?: defValue
        }

        override fun contains(key: String?): Boolean = stored.containsKey(key)

        override fun edit(): SharedPreferences.Editor = EditorImpl()

        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
            if (listener != null) listeners.add(listener)
        }

        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {
            if (listener != null) listeners.remove(listener)
        }

        private inner class EditorImpl : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, Any?>()
            private var clearAll = false

            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { if (key != null) pending[key] = values?.toSet() }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) pending[key] = null }
            override fun clear() = apply { clearAll = true }

            override fun commit(): Boolean {
                apply()
                return true
            }

            override fun apply() {
                val changedKeys = mutableListOf<String?>()
                if (clearAll) {
                    stored.clear()
                    changedKeys.add(null)
                }
                for ((k, v) in pending) {
                    if (v == null) stored.remove(k) else stored[k] = v
                    changedKeys.add(k)
                }
                for (key in changedKeys) {
                    for (listener in listeners.toList()) {
                        listener.onSharedPreferenceChanged(this@FakeSharedPreferences, key)
                    }
                }
            }
        }
    }
}
