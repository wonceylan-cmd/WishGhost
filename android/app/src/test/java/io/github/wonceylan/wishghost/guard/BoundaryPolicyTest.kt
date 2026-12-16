package io.github.wonceylan.wishghost.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BoundaryPolicyTest {

    @Test
    fun `hard denies privilege escalation pages and security weakening and session grant never bypasses`() {
        val escalationCases = listOf(
            Triple("com.android.settings", "com.android.settings.accessibility.AccessibilitySettings", "无障碍"),
            Triple("com.android.settings", "com.android.settings.notification.NotificationAccessSettings", "通知使用权"),
            Triple("com.android.settings", "com.android.settings.applications.specialaccess.deviceadmin.DeviceAdminAdd", "设备管理应用"),
            Triple("com.android.settings", "com.android.settings.vpn2.VpnSettings", "VPN"),
            Triple("com.android.settings", "com.android.settings.Settings\$OverlaySettingsActivity", "悬浮窗"),
            Triple("com.android.settings", "com.android.settings.Settings\$ManageExternalSourcesActivity", "安装未知应用"),
            Triple("com.android.settings", "com.android.settings.Settings\$ManageAllFilesAccessActivity", "所有文件访问权限"),
            Triple("com.android.settings", "com.android.settings.Settings\$WriteSettingsActivity", "修改系统设置"),
            Triple("com.android.settings", "com.android.settings.MasterClear", "恢复出厂设置"),
            // 未知 Activity 但含权限/安全关键词默认硬拒绝
            Triple("com.unknown.oem", "com.unknown.oem.SomeGenericActivity", "授予无障碍服务权限"),
            Triple("com.unknown.oem", "com.unknown.oem.SomeGenericActivity", "清除所有数据并恢复出厂"),
        )

        val sessionManager = SensitiveSessionGrantManager(ttlMs = 30L * 60_000L, nowMsProvider = { 1_000L })
        // 预先写入各类会话授权，验证会话授权永不免硬拒绝
        SensitiveActionCategory.entries.forEach { cat ->
            sessionManager.grant(0, "com.android.settings", cat)
            sessionManager.grant(0, "com.unknown.oem", cat)
        }

        var promptCalls = 0
        val auditLogs = mutableListOf<Pair<String, String>>()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = {
                promptCalls += 1
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            auditLogger = { action, code, _, _ -> auditLogs += action to code },
            sessionGrantManager = sessionManager,
        )

        for ((pkg, cls, title) in escalationCases) {
            val win = BoundaryPolicy.evaluateWindow(pkg, cls, title)
            assertTrue("Expected HardDeny window for $pkg/$cls/$title, got $win", win is BoundaryDecision.HardDeny)
            assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, (win as BoundaryDecision.HardDeny).code)

            val gateDecision = gate.checkAndConfirmWithContext(
                action = "ui.tap",
                displayId = 0,
                packageName = pkg,
                activityClassName = cls,
                pageTitle = title,
                textCandidates = listOf("允许"),
            )
            assertTrue("Expected Rejected for $pkg/$cls/$title", gateDecision is ConfirmationGateDecision.Rejected)
            assertEquals(
                ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                (gateDecision as ConfirmationGateDecision.Rejected).errorCode,
            )
        }

        assertEquals("HardDeny must never prompt user", 0, promptCalls)
        assertEquals(escalationCases.size, auditLogs.size)
        assertTrue(auditLogs.all { it.second == ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED })
    }

    @Test
    fun `settings page grading allows daily pages, confirms network and unknown pages, hands off dev and sim, denies security`() {
        // com.android.settings 已移出整包黑名单
        assertFalse(SecurityBlacklist.isPackageBlacklisted(BoundaryPolicy.SETTINGS_PACKAGE))

        // 日常页白名单放行
        val dailyPages = listOf(
            "com.android.settings.Settings\$PowerUsageSummaryActivity" to "电池",
            "com.android.settings.Settings\$StorageDashboardActivity" to "存储",
            "com.android.settings.Settings\$DisplaySettingsActivity" to "显示与亮度",
            "com.android.settings.Settings\$SoundSettingsActivity" to "声音与振动",
            "com.android.settings.wallpaper.WallpaperTypeSettings" to "壁纸",
            "com.android.settings.Settings\$MyDeviceInfoActivity" to "关于手机",
            "com.android.settings.system.SystemUpdateActivity" to "软件更新",
            "com.android.settings.Settings\$ConfigureNotificationSettingsActivity" to "通知与状态栏",
        )
        for ((cls, title) in dailyPages) {
            val d = BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, cls, title)
            assertTrue("Expected Allow for $cls ($title), got $d", d is BoundaryDecision.Allow)
            assertEquals(WindowGuardResult.Allowed, SecurityBlacklist.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, cls, title))
        }

        // 设置首页可打开展示，但点击敏感入口仍拦截
        assertTrue(
            BoundaryPolicy.evaluateWindow(
                BoundaryPolicy.SETTINGS_PACKAGE,
                "com.android.settings.homepage.SettingsHomepageActivity",
                "设置",
            ) is BoundaryDecision.Allow,
        )
        val clickSecurityOnHome = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.homepage.SettingsHomepageActivity",
            pageTitle = "设置",
            textCandidates = listOf("密码与安全"),
        )
        assertTrue(clickSecurityOnHome is BoundaryDecision.HardDeny)
        assertEquals(ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED, (clickSecurityOnHome as BoundaryDecision.HardDeny).code)

        val clickDevOnHome = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.homepage.SettingsHomepageActivity",
            pageTitle = "设置",
            textCandidates = listOf("开发者选项"),
        )
        assertTrue(clickDevOnHome is BoundaryDecision.Handoff)
        assertEquals(ErrorCodes.ERR_HANDOFF_REQUIRED, (clickDevOnHome as BoundaryDecision.Handoff).code)

        val clickBatteryOnHome = BoundaryPolicy.evaluateAction(
            foregroundPackage = BoundaryPolicy.SETTINGS_PACKAGE,
            activityClassName = "com.android.settings.homepage.SettingsHomepageActivity",
            pageTitle = "设置",
            textCandidates = listOf("电池"),
        )
        assertTrue(clickBatteryOnHome is BoundaryDecision.Allow)

        // 未知设置页默认弹窗确认
        val unknownSettings = BoundaryPolicy.evaluateWindow(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.settings.SubSettings",
            "特色实验功能",
        )
        assertTrue("Expected Confirm for unknown settings page, got $unknownSettings", unknownSettings is BoundaryDecision.Confirm)

        // WLAN / 蓝牙 / 应用管理 / 默认应用 / 输入法 -> 弹窗确认
        val confirmPages = listOf(
            "com.android.settings.Settings\$WifiSettingsActivity" to "WLAN",
            "com.android.settings.Settings\$BluetoothSettingsActivity" to "蓝牙",
            "com.android.settings.Settings\$ManageApplicationsActivity" to "应用管理",
            "com.android.settings.Settings\$ManageDefaultAppsActivity" to "默认应用",
            "com.android.settings.Settings\$InputMethodAndLanguageSettingsActivity" to "输入法",
        )
        for ((cls, title) in confirmPages) {
            val d = BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, cls, title)
            assertTrue("Expected Confirm for $cls ($title), got $d", d is BoundaryDecision.Confirm)
        }

        // 安全/账号/无障碍/重置页 -> 硬拒绝
        val denyPages = listOf(
            "com.android.settings.Settings\$SecurityDashboardActivity" to "密码与安全",
            "com.android.settings.Settings\$AccountDashboardActivity" to "账号中心",
            "com.android.settings.Settings\$AccessibilitySettingsActivity" to "无障碍",
            "com.android.settings.Settings\$ResetDashboardActivity" to "备份与重置",
        )
        for ((cls, title) in denyPages) {
            val d = BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, cls, title)
            assertTrue("Expected HardDeny for $cls ($title), got $d", d is BoundaryDecision.HardDeny)
        }

        // 开发者选项与 SIM 管理 -> 交接本人（返回 ERR_HANDOFF_REQUIRED，会话授权不免）
        val handoffPages = listOf(
            "com.android.settings.Settings\$DevelopmentSettingsDashboardActivity" to "开发者选项",
            "com.android.settings.Settings\$SimSettingsActivity" to "SIM卡管理",
        )
        val sessionMgr = SensitiveSessionGrantManager(ttlMs = 30L * 60_000L, nowMsProvider = { 1_000L })
        sessionMgr.grant(0, BoundaryPolicy.SETTINGS_PACKAGE, SensitiveActionCategory.SETTINGS_CHANGE)
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.APPROVED },
            auditTracker = SensitiveConfirmationAuditTracker(),
            sessionGrantManager = sessionMgr,
        )
        for ((cls, title) in handoffPages) {
            val d = BoundaryPolicy.evaluateWindow(BoundaryPolicy.SETTINGS_PACKAGE, cls, title)
            assertTrue("Expected Handoff for $cls ($title), got $d", d is BoundaryDecision.Handoff)
            assertEquals(ErrorCodes.ERR_HANDOFF_REQUIRED, (d as BoundaryDecision.Handoff).code)

            val gateDecision = gate.checkAndConfirmWithContext(
                action = "ui.tap",
                displayId = 0,
                packageName = BoundaryPolicy.SETTINGS_PACKAGE,
                activityClassName = cls,
                pageTitle = title,
                textCandidates = listOf("开启"),
            )
            assertTrue(gateDecision is ConfirmationGateDecision.Rejected)
            assertEquals(ErrorCodes.ERR_HANDOFF_REQUIRED, (gateDecision as ConfirmationGateDecision.Rejected).errorCode)
        }
    }

    @Test
    fun `handles store install, normal uninstall, runtime permissions confirm, protected uninstall and unknown apk hard deny`() {
        val capturedRequests = mutableListOf<SensitiveConfirmationRequest>()
        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { true },
            screenCanPromptProvider = { true },
            prompter = { req ->
                capturedRequests += req
                SensitiveConfirmationOutcome.APPROVED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            sessionGrantManager = null,
        )

        // 1. 应用商店内安装 -> 弹窗确认，包含商店来源
        val storeInstall = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.heytap.market",
            activityClassName = "com.heytap.market.AppDetailActivity",
            pageTitle = "哔哩哔哩",
            textCandidates = listOf("安装"),
        )
        assertTrue(storeInstall is ConfirmationGateDecision.Approved)
        assertEquals(SensitiveActionCategory.APP_INSTALL, capturedRequests.last().category)
        assertTrue(capturedRequests.last().detail.orEmpty().contains("com.heytap.market"))

        // 2. 卸载普通应用 -> 弹窗确认
        val normalUninstall = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.android.packageinstaller",
            activityClassName = "com.android.packageinstaller.UninstallerActivity",
            pageTitle = "要卸载“示例记事本”吗？",
            textCandidates = listOf("确定"),
        )
        assertTrue(normalUninstall is ConfirmationGateDecision.Approved)
        assertEquals(SensitiveActionCategory.APP_INSTALL, capturedRequests.last().category)

        // 3. 普通运行时权限（相机/麦克风/位置/通知）-> 弹窗确认，展示权限项
        val runtimePerm = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.google.android.permissioncontroller",
            activityClassName = "com.android.permissioncontroller.permission.ui.GrantPermissionsActivity",
            pageTitle = "要允许“微信”拍摄照片和录制视频（相机）吗？",
            textCandidates = listOf("仅在使用中允许"),
        )
        assertTrue(runtimePerm is ConfirmationGateDecision.Approved)
        assertEquals(SensitiveActionCategory.PERMISSION_AUTH, capturedRequests.last().category)
        assertTrue(capturedRequests.last().detail.orEmpty().contains("相机"))

        // 4. 卸载执行器自身 / Shizuku / 安全类 -> 硬拒绝
        val protectedTargets = listOf(
            "要卸载“WishGhost”吗？",
            "卸载 io.github.wonceylan.wishghost",
            "要卸载“Shizuku”吗？",
            "要卸载“手机管家”吗？",
        )
        for (title in protectedTargets) {
            val res = gate.checkAndConfirmWithContext(
                action = "ui.tap",
                displayId = 0,
                packageName = "com.android.packageinstaller",
                activityClassName = "com.android.packageinstaller.UninstallerActivity",
                pageTitle = title,
                textCandidates = listOf("卸载"),
            )
            assertTrue("Expected Rejected for $title", res is ConfirmationGateDecision.Rejected)
            assertEquals(ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED, (res as ConfirmationGateDecision.Rejected).errorCode)
        }

        // 5. 未知来源 APK 安装 -> 硬拒绝
        val unknownApk = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.android.packageinstaller",
            activityClassName = "com.android.packageinstaller.PackageInstallerActivity",
            pageTitle = "安装 unknown_app.apk",
            textCandidates = listOf("安装"),
        )
        assertTrue(unknownApk is ConfirmationGateDecision.Rejected)
        assertEquals(
            ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
            (unknownApk as ConfirmationGateDecision.Rejected).errorCode,
        )

        // 6. 拨号弹窗确认 + 紧急号码硬拒绝
        val normalCall = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.android.dialer",
            activityClassName = "com.android.dialer.DialtactsActivity",
            pageTitle = "13800138000",
            textCandidates = listOf("呼叫"),
        )
        assertTrue(normalCall is ConfirmationGateDecision.Approved)
        assertEquals(SensitiveActionCategory.PHONE_CALL, capturedRequests.last().category)

        val emergencyCall = gate.checkAndConfirmWithContext(
            action = "ui.tap",
            displayId = 0,
            packageName = "com.android.dialer",
            activityClassName = "com.android.dialer.DialtactsActivity",
            pageTitle = "110",
            textCandidates = listOf("呼叫 110"),
        )
        assertTrue(emergencyCall is ConfirmationGateDecision.Rejected)
        assertEquals(ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED, (emergencyCall as ConfirmationGateDecision.Rejected).errorCode)
    }

    @Test
    fun `policy self-modification is blocked remotely and system packages cannot be whitelisted`() {
        // 远端不可修改白名单/黑名单/敏感开关
        val remotePolicyActions = listOf(
            "policy.set",
            "policy.update",
            "whitelist.add",
            "whitelist.set",
            "blacklist.remove",
            "guard.disable",
            "confirm.disable",
            "settings.modify",
        )
        for (action in remotePolicyActions) {
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
            assertTrue("Expected Reject for $action", decision is PolicyDecision.Reject)
            assertEquals(ErrorCodes.ERR_UNSUPPORTED_ACTION, (decision as PolicyDecision.Reject).errorCode)
        }

        // 低风险白名单拒绝加入系统设置、权限控制器、包安装器、拨号器及自身/黑名单
        val store = InMemoryLowRiskWhitelistStore()
        val forbidden = listOf(
            BoundaryPolicy.SETTINGS_PACKAGE,
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.packageinstaller",
            "com.android.dialer",
            SecurityBlacklist.SELF_PACKAGE,
            "com.eg.android.AlipayGphone",
        )
        for (pkg in forbidden) {
            assertTrue(LowRiskConfirmWhitelistPolicy.isPermanentlyBlocked(pkg))
            assertTrue(store.addPackage(pkg) is LowRiskWhitelistMutationResult.Rejected)
            assertFalse(LowRiskConfirmWhitelistPolicy.isWhitelisted(pkg, forbidden))
        }
    }
}
