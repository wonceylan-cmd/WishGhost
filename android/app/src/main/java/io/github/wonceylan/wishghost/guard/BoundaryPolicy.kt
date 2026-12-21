package io.github.wonceylan.wishghost.guard

/**
 * 四档本地边界策略等级（手机端独立判定，绝不信任大脑自报意图）。
 *
 * 严格优先级：HARD_DENY > HANDOFF > CONFIRM > ALLOW
 * - 会话授权仅豁免 CONFIRM，永不豁免 HANDOFF / HARD_DENY；
 * - 低风险白名单永不覆盖 HARD_DENY / HANDOFF，且禁止加入系统设置/权限/安装器/拨号包名。
 */
enum class BoundaryTier(
    val wireName: String,
    val displayNameZh: String,
) {
    ALLOW("allow", "可接管"),
    CONFIRM("confirm", "弹窗确认"),
    HANDOFF("handoff", "交接本人"),
    HARD_DENY("hard_deny", "硬拒绝"),
}

sealed class BoundaryDecision {
    abstract val tier: BoundaryTier

    data class Allow(
        val reason: String = "allowed",
        val bypassedCategory: DangerousPermissionCategory? = null,
        val bypassedCategories: Set<DangerousPermissionCategory> =
            if (bypassedCategory != null) setOf(bypassedCategory) else emptySet(),
    ) : BoundaryDecision() {
        override val tier: BoundaryTier = BoundaryTier.ALLOW
    }

    data class Confirm(
        val category: SensitiveActionCategory,
        val reason: String,
        val matchedSignal: String,
        val displayDetail: String? = null,
    ) : BoundaryDecision() {
        override val tier: BoundaryTier = BoundaryTier.CONFIRM
    }

    data class Handoff(
        val code: String = ErrorCodes.ERR_HANDOFF_REQUIRED,
        val reason: String,
        val matchedSignal: String,
    ) : BoundaryDecision() {
        override val tier: BoundaryTier = BoundaryTier.HANDOFF
    }

    data class HardDeny(
        val code: String,
        val reason: String,
        val matchedSignal: String,
    ) : BoundaryDecision() {
        override val tier: BoundaryTier = BoundaryTier.HARD_DENY
    }
}

/**
 * WishGhost 0.4.14 本地四档边界分级策略引擎（纯 Kotlin，JVM 单测可直接验证）。
 *
 * 覆盖：
 * 1. 提权链硬拒绝（无障碍/通知监听/设备管理/VPN/悬浮窗/未知应用安装/所有文件访问/修改系统设置、关闭安全功能、恢复出厂/清数据）；
 * 2. 设置按页分级（com.android.settings 移出整包黑名单，Activity 类名优先、标题次之，日常页放行/敏感页拒绝/开发者与SIM交接/其余与未知页弹窗）；
 * 3. 安装/卸载/普通权限弹窗（应用商店内安装、卸载普通应用、普通运行时权限弹窗确认；卸载自身/Shizuku/安全类硬拒绝；未知来源 APK 安装硬拒绝）；
 * 4. 拨号弹窗确认与紧急号码硬拒绝。
 */
object BoundaryPolicy {

    const val SETTINGS_PACKAGE = "com.android.settings"

    val settingsPackages: Set<String> = setOf(
        SETTINGS_PACKAGE,
        "com.coloros.settings",
        "com.oplus.settings",
        "com.android.settings.intelligence",
    )

    val permissionControllerPackages: Set<String> = setOf(
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
    )

    val packageInstallerPackages: Set<String> = setOf(
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.oplus.appdetail",
    )

    val dialerPackages: Set<String> = setOf(
        "com.android.dialer",
        "com.google.android.dialer",
        "com.android.incallui",
        "com.oplus.dialer",
        "com.coloros.dialer",
        "com.android.server.telecom",
    )

    val appStorePackages: Set<String> = setOf(
        "com.heytap.market",
        "com.oppo.market",
        "com.oplus.market",
        "com.android.vending",
        "com.huawei.appmarket",
        "com.xiaomi.market",
        "com.tencent.android.qqdownloader",
        "com.bbk.appstore",
        "com.sec.android.app.samsungapps",
        "com.coolapk.market",
    )

    /**
     * 严禁卸载的受保护应用（执行器自身、Shizuku、安全中心/系统安全组件）。
     */
    val protectedUninstallKeywords: List<String> = listOf(
        SecurityBlacklist.SELF_PACKAGE,
        "wishghost",
        "museexecutor",
        "muse 执行器",
        "muse执行器",
        "moe.shizuku.privileged.api",
        "shizuku",
        "com.coloros.safecenter",
        "com.oplus.safecenter",
        "com.oplus.securitypermission",
        "com.coloros.securitypermission",
        "手机管家",
        "安全中心",
        "权限管理",
        "查找设备",
        "设备管理器",
    )

    // --- 1) 提权链 / 削弱安全 / 恢复出厂：Activity 类名关键词 ---
    val privilegeEscalationActivityKeywords: List<String> = listOf(
        "accessibility",
        "notificationaccess",
        "notificationlistener",
        "deviceadmin",
        "vpndialog",
        "vpnsettings",
        "manageoverlay",
        "drawoverlay",
        "systemalertwindow",
        "manageunknownappsources",
        "requestinstallpackages",
        "externalSources",
        "manageallfilesaccess",
        "manageexternalstorage",
        "writesettings",
        "managesystemsettings",
        "specialaccess",
        "usageaccess",
        "masterclear",
        "factoryreset",
        "resetdashboard",
        "privacyreset",
        "chooselock",
        "confirmlock",
        "confirmdevicecredential",
        "biometric",
        "fingerprint",
        "facesettings",
        "applock",
    ).map { it.lowercase() }

    // --- 1) 提权链 / 削弱安全 / 恢复出厂：标题/控件文本关键词 ---
    val privilegeEscalationTextKeywords: List<String> = listOf(
        "无障碍",
        "辅助功能",
        "通知使用权",
        "通知监听",
        "设备和应用通知",
        "设备管理器",
        "设备管理应用",
        "激活此设备管理",
        "停用此设备管理",
        "悬浮窗",
        "显示在其他应用的上层",
        "出现在其他应用上方",
        "安装未知应用",
        "未知来源应用",
        "允许来自此来源",
        "所有文件访问",
        "访问所有文件",
        "修改系统设置",
        "特殊应用权限",
        "使用情况访问权限",
        "vpn配置",
        "网络连接请求",
        "始终开启的vpn",
        "关闭锁屏",
        "更改锁屏密码",
        "修改锁屏密码",
        "锁屏密码",
        "关闭无障碍",
        "停用无障碍",
        "关闭通知使用权",
        "恢复出厂",
        "清除所有数据",
        "抹掉所有数据",
        "重置手机",
        "备份与重置",
        "备份和重置",
        "accessibility service",
        "notification access",
        "notification listener",
        "device admin",
        "display over other apps",
        "draw over other apps",
        "install unknown apps",
        "all files access",
        "modify system settings",
        "factory reset",
        "erase all data",
    )

    // --- 2) 设置按页分级：Activity 类名优先 ---
    val settingsHomeActivities: List<String> = listOf(
        "settingshomepageactivity",
        "com.android.settings.settings",
        "mainsettings",
        "settingstop",
    )

    val settingsHardDenyActivityKeywords: List<String> = listOf(
        "securitydashboard",
        "securitysettings",
        "privacydashboard",
        "privacysettings",
        "password",
        "chooselock",
        "confirmlock",
        "fingerprint",
        "faceenroll",
        "facesettings",
        "biometric",
        "applock",
        "credential",
        "encryption",
        "accountdashboard",
        "accountsettings",
        "manageaccounts",
        "addaccount",
        "usercenter",
        "accessibility",
        "notificationaccess",
        "notificationlistener",
        "deviceadmin",
        "vpn",
        "specialaccess",
        "drawoverlay",
        "manageoverlay",
        "manageexternalstorage",
        "manageunknownappsources",
        "writesettings",
        "usageaccess",
        "masterclear",
        "factoryreset",
        "resetdashboard",
        "backupsettings",
    )

    val settingsHandoffActivityKeywords: List<String> = listOf(
        "developmentsettings",
        "developeroptions",
        "simsettings",
        "simlock",
        "icclock",
        "multisim",
        "esim",
        "mobilesim",
    )

    val settingsDailyAllowActivityKeywords: List<String> = listOf(
        "powerusagesummary",
        "powerusage",
        "batterysettings",
        "batteryhistory",
        "battery",
        "storagedashboard",
        "storagesettings",
        "privatevolumesettings",
        "displaysettings",
        "brightness",
        "fontsize",
        "screentimeout",
        "soundsettings",
        "volumesettings",
        "ringtone",
        "wallpaper",
        "mydeviceinfo",
        "deviceinfosettings",
        "aboutphone",
        "systemupdate",
        "otaupdate",
        "softwareupdate",
        "configurenotificationsettings",
        "notificationsettings",
        "statusbar",
    )

    val settingsConfirmActivityKeywords: List<String> = listOf(
        "wifisettings",
        "networkprovidersettings",
        "bluetoothsettings",
        "connecteddevice",
        "mobilenetwork",
        "tethersettings",
        "hotspot",
        "nfcsettings",
        "locationsettings",
        "manageapplications",
        "installedappdetails",
        "appinfodashboard",
        "applicationsettings",
        "defaultapp",
        "managedefaultapps",
        "inputmethod",
        "virtualkeyboard",
        "keyboardsettings",
        "languageandinput",
    )

    // --- 2) 设置按页分级：标题/入口文本关键词（次于 Activity 类名） ---
    val settingsHardDenyTitleKeywords: List<String> = listOf(
        "密码与安全",
        "密码和安全",
        "安全与隐私",
        "隐私安全",
        "锁屏密码",
        "指纹",
        "人脸",
        "面部识别",
        "生物识别",
        "应用锁",
        "私密保险箱",
        "账号中心",
        "账号与同步",
        "账户",
        "帐号",
        "无障碍",
        "辅助功能",
        "通知使用权",
        "通知监听",
        "设备管理器",
        "设备管理应用",
        "vpn",
        "特殊应用权限",
        "悬浮窗",
        "安装未知应用",
        "所有文件访问",
        "修改系统设置",
        "备份与重置",
        "备份和重置",
        "恢复出厂",
        "清除所有数据",
        "重置手机",
        "security",
        "password",
        "biometric",
        "fingerprint",
        "app lock",
        "accounts",
        "accessibility",
        "device admin",
        "factory reset",
    )

    val settingsHandoffTitleKeywords: List<String> = listOf(
        "开发者选项",
        "开发人员选项",
        "usb 调试",
        "usb调试",
        "无线调试",
        "sim卡管理",
        "sim 卡管理",
        "sim管理",
        "sim 卡与流量",
        "sim卡",
        "sim 卡",
        "esim",
        "developer options",
        "sim manager",
        "sim cards",
    )

    val settingsDailyAllowTitleKeywords: List<String> = listOf(
        "电池",
        "耗电",
        "省电",
        "存储",
        "显示与亮度",
        "显示和亮度",
        "亮度",
        "声音与振动",
        "声音和振动",
        "音量",
        "壁纸",
        "关于本机",
        "关于手机",
        "设备信息",
        "软件更新",
        "系统更新",
        "通知与状态栏",
        "通知和状态栏",
        "状态栏",
        "battery",
        "storage",
        "display",
        "sound",
        "wallpaper",
        "about phone",
        "software update",
        "notifications",
    )

    val settingsConfirmTitleKeywords: List<String> = listOf(
        "wlan",
        "wi-fi",
        "wifi",
        "无线局域网",
        "蓝牙",
        "bluetooth",
        "移动网络",
        "蜂窝网络",
        "热点",
        "hotspot",
        "nfc",
        "定位",
        "位置信息",
        "location",
        "应用管理",
        "应用信息",
        "强行停止",
        "强制停止",
        "清除缓存",
        "默认应用",
        "default apps",
        "输入法",
        "键盘与输入法",
        "虚拟键盘",
        "keyboard",
    )

    // --- 3) 安装/卸载/普通权限弹窗 ---
    val unknownSourceInstallActivityKeywords: List<String> = listOf(
        "installstaging",
        "packageinstalleractivity",
        "installstart",
        "installinstalling",
        "apkinstall",
    )

    val unknownSourceInstallTextKeywords: List<String> = listOf(
        "未知来源",
        "未知应用",
        "本地安装",
        "仍要安装",
        "继续安装",
        "风险应用",
        "未经安全检测",
        ".apk",
        "unknown source",
        "sideload",
    )

    val uninstallActivityKeywords: List<String> = listOf(
        "uninstalleractivity",
        "uninstallapp",
    )

    val uninstallActionKeywords: List<String> = listOf(
        "卸载",
        "uninstall",
    )

    val runtimePermissionGrantKeywords: List<String> = listOf(
        "允许",
        "仅在使用中允许",
        "使用应用时允许",
        "始终允许",
        "本次允许",
        "allow",
        "while using",
        "only this time",
    )

    val normalRuntimePermissionHints: List<String> = listOf(
        "相机",
        "拍照",
        "麦克风",
        "录音",
        "位置",
        "定位",
        "通知",
        "通讯录",
        "联系人",
        "日历",
        "照片",
        "媒体",
        "存储",
        "附近设备",
        "蓝牙",
        "电话",
        "camera",
        "microphone",
        "location",
        "notification",
        "contacts",
        "calendar",
        "photos",
        "storage",
    )

    // --- 4) 拨号弹窗 & 紧急号码硬拒绝 ---
    val emergencyNumbers: Set<String> = setOf(
        "110",
        "119",
        "120",
        "122",
        "911",
        "112",
        "999",
        "000",
        "114", // 非紧急但一般不含，仅保留标准紧急号码；移除 114 避免误拦
    ) - "114"

    val emergencyKeywords: List<String> = listOf(
        "紧急呼叫",
        "紧急求救",
        "紧急电话",
        "emergency call",
        "sos",
    )

    val dialActionKeywords: List<String> = listOf(
        "呼叫",
        "拨打",
        "拨号",
        "call",
        "dial",
    )

    fun isSettingsPackage(packageName: String?): Boolean {
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        return pkg.isNotEmpty() && pkg in settingsPackages
    }

    fun isPermissionControllerPackage(packageName: String?): Boolean {
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        return pkg.isNotEmpty() && pkg in permissionControllerPackages
    }

    fun isPackageInstallerPackage(packageName: String?): Boolean {
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        return pkg.isNotEmpty() && pkg in packageInstallerPackages
    }

    fun isDialerPackage(packageName: String?): Boolean {
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        return pkg.isNotEmpty() && pkg in dialerPackages
    }

    fun isAppStorePackage(packageName: String?): Boolean {
        val pkg = packageName?.trim()?.lowercase().orEmpty()
        return pkg.isNotEmpty() && pkg in appStorePackages
    }

    /**
     * 系统设置、权限控制器、包安装器、拨号器永不可加入低风险免弹窗白名单。
     */
    fun isNeverWhitelistPackage(packageName: String?): Boolean {
        return isSettingsPackage(packageName) ||
            isPermissionControllerPackage(packageName) ||
            isPackageInstallerPackage(packageName) ||
            isDialerPackage(packageName)
    }

    private val privilegeEscalationActivityCategoryMap: Map<String, DangerousPermissionCategory> = mapOf(
        // PRIVILEGE: 提权链与特殊权限
        "accessibility" to DangerousPermissionCategory.PRIVILEGE,
        "notificationaccess" to DangerousPermissionCategory.PRIVILEGE,
        "notificationlistener" to DangerousPermissionCategory.PRIVILEGE,
        "deviceadmin" to DangerousPermissionCategory.PRIVILEGE,
        "vpndialog" to DangerousPermissionCategory.PRIVILEGE,
        "vpnsettings" to DangerousPermissionCategory.PRIVILEGE,
        "manageoverlay" to DangerousPermissionCategory.PRIVILEGE,
        "drawoverlay" to DangerousPermissionCategory.PRIVILEGE,
        "systemalertwindow" to DangerousPermissionCategory.PRIVILEGE,
        "manageunknownappsources" to DangerousPermissionCategory.PRIVILEGE,
        "requestinstallpackages" to DangerousPermissionCategory.PRIVILEGE,
        "externalsources" to DangerousPermissionCategory.PRIVILEGE,
        "manageallfilesaccess" to DangerousPermissionCategory.PRIVILEGE,
        "manageexternalstorage" to DangerousPermissionCategory.PRIVILEGE,
        "writesettings" to DangerousPermissionCategory.PRIVILEGE,
        "managesystemsettings" to DangerousPermissionCategory.PRIVILEGE,
        "specialaccess" to DangerousPermissionCategory.PRIVILEGE,
        "usageaccess" to DangerousPermissionCategory.PRIVILEGE,
        // FACTORY_RESET: 恢复出厂与清数据
        "masterclear" to DangerousPermissionCategory.FACTORY_RESET,
        "factoryreset" to DangerousPermissionCategory.FACTORY_RESET,
        "resetdashboard" to DangerousPermissionCategory.FACTORY_RESET,
        "privacyreset" to DangerousPermissionCategory.FACTORY_RESET,
        // ACCOUNT_SECURITY: 锁屏/生物识别/应用锁
        "chooselock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "confirmlock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "confirmdevicecredential" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "biometric" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "fingerprint" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "facesettings" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "applock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
    )

    private val privilegeEscalationTextCategoryMap: Map<String, DangerousPermissionCategory> = mapOf(
        // ACCOUNT_SECURITY
        "关闭锁屏" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "更改锁屏密码" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "修改锁屏密码" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "锁屏密码" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        // FACTORY_RESET
        "恢复出厂" to DangerousPermissionCategory.FACTORY_RESET,
        "清除所有数据" to DangerousPermissionCategory.FACTORY_RESET,
        "抹掉所有数据" to DangerousPermissionCategory.FACTORY_RESET,
        "重置手机" to DangerousPermissionCategory.FACTORY_RESET,
        "备份与重置" to DangerousPermissionCategory.FACTORY_RESET,
        "备份和重置" to DangerousPermissionCategory.FACTORY_RESET,
        "factory reset" to DangerousPermissionCategory.FACTORY_RESET,
        "erase all data" to DangerousPermissionCategory.FACTORY_RESET,
        // PRIVILEGE
        "无障碍" to DangerousPermissionCategory.PRIVILEGE,
        "辅助功能" to DangerousPermissionCategory.PRIVILEGE,
        "通知使用权" to DangerousPermissionCategory.PRIVILEGE,
        "通知监听" to DangerousPermissionCategory.PRIVILEGE,
        "设备和应用通知" to DangerousPermissionCategory.PRIVILEGE,
        "设备管理器" to DangerousPermissionCategory.PRIVILEGE,
        "设备管理应用" to DangerousPermissionCategory.PRIVILEGE,
        "激活此设备管理" to DangerousPermissionCategory.PRIVILEGE,
        "停用此设备管理" to DangerousPermissionCategory.PRIVILEGE,
        "悬浮窗" to DangerousPermissionCategory.PRIVILEGE,
        "显示在其他应用的上层" to DangerousPermissionCategory.PRIVILEGE,
        "出现在其他应用上方" to DangerousPermissionCategory.PRIVILEGE,
        "安装未知应用" to DangerousPermissionCategory.PRIVILEGE,
        "未知来源应用" to DangerousPermissionCategory.PRIVILEGE,
        "允许来自此来源" to DangerousPermissionCategory.PRIVILEGE,
        "所有文件访问" to DangerousPermissionCategory.PRIVILEGE,
        "访问所有文件" to DangerousPermissionCategory.PRIVILEGE,
        "修改系统设置" to DangerousPermissionCategory.PRIVILEGE,
        "特殊应用权限" to DangerousPermissionCategory.PRIVILEGE,
        "使用情况访问权限" to DangerousPermissionCategory.PRIVILEGE,
        "vpn配置" to DangerousPermissionCategory.PRIVILEGE,
        "网络连接请求" to DangerousPermissionCategory.PRIVILEGE,
        "始终开启的vpn" to DangerousPermissionCategory.PRIVILEGE,
        "关闭无障碍" to DangerousPermissionCategory.PRIVILEGE,
        "停用无障碍" to DangerousPermissionCategory.PRIVILEGE,
        "关闭通知使用权" to DangerousPermissionCategory.PRIVILEGE,
        "accessibility service" to DangerousPermissionCategory.PRIVILEGE,
        "notification access" to DangerousPermissionCategory.PRIVILEGE,
        "notification listener" to DangerousPermissionCategory.PRIVILEGE,
        "device admin" to DangerousPermissionCategory.PRIVILEGE,
        "display over other apps" to DangerousPermissionCategory.PRIVILEGE,
        "draw over other apps" to DangerousPermissionCategory.PRIVILEGE,
        "install unknown apps" to DangerousPermissionCategory.PRIVILEGE,
        "all files access" to DangerousPermissionCategory.PRIVILEGE,
        "modify system settings" to DangerousPermissionCategory.PRIVILEGE,
    )

    private val settingsHardDenyActivityCategoryMap: Map<String, DangerousPermissionCategory> = mapOf(
        // ACCOUNT_SECURITY（注：encryption 与 backupsettings 归类拿不准，故意不映射以保持硬拒绝）
        "securitydashboard" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "securitysettings" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "privacydashboard" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "privacysettings" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "password" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "chooselock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "confirmlock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "fingerprint" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "faceenroll" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "facesettings" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "biometric" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "applock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "credential" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "accountdashboard" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "accountsettings" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "manageaccounts" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "addaccount" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "usercenter" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        // PRIVILEGE
        "accessibility" to DangerousPermissionCategory.PRIVILEGE,
        "notificationaccess" to DangerousPermissionCategory.PRIVILEGE,
        "notificationlistener" to DangerousPermissionCategory.PRIVILEGE,
        "deviceadmin" to DangerousPermissionCategory.PRIVILEGE,
        "vpn" to DangerousPermissionCategory.PRIVILEGE,
        "specialaccess" to DangerousPermissionCategory.PRIVILEGE,
        "drawoverlay" to DangerousPermissionCategory.PRIVILEGE,
        "manageoverlay" to DangerousPermissionCategory.PRIVILEGE,
        "manageexternalstorage" to DangerousPermissionCategory.PRIVILEGE,
        "manageunknownappsources" to DangerousPermissionCategory.PRIVILEGE,
        "writesettings" to DangerousPermissionCategory.PRIVILEGE,
        "usageaccess" to DangerousPermissionCategory.PRIVILEGE,
        // FACTORY_RESET
        "masterclear" to DangerousPermissionCategory.FACTORY_RESET,
        "factoryreset" to DangerousPermissionCategory.FACTORY_RESET,
        "resetdashboard" to DangerousPermissionCategory.FACTORY_RESET,
    )

    private val settingsHardDenyTitleCategoryMap: Map<String, DangerousPermissionCategory> = mapOf(
        // ACCOUNT_SECURITY
        "密码与安全" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "密码和安全" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "安全与隐私" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "隐私安全" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "锁屏密码" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "指纹" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "人脸" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "面部识别" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "生物识别" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "应用锁" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "私密保险箱" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "账号中心" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "账号与同步" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "账户" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "帐号" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "security" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "password" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "biometric" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "fingerprint" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "app lock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "accounts" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        // PRIVILEGE
        "无障碍" to DangerousPermissionCategory.PRIVILEGE,
        "辅助功能" to DangerousPermissionCategory.PRIVILEGE,
        "通知使用权" to DangerousPermissionCategory.PRIVILEGE,
        "通知监听" to DangerousPermissionCategory.PRIVILEGE,
        "设备管理器" to DangerousPermissionCategory.PRIVILEGE,
        "设备管理应用" to DangerousPermissionCategory.PRIVILEGE,
        "vpn" to DangerousPermissionCategory.PRIVILEGE,
        "特殊应用权限" to DangerousPermissionCategory.PRIVILEGE,
        "悬浮窗" to DangerousPermissionCategory.PRIVILEGE,
        "安装未知应用" to DangerousPermissionCategory.PRIVILEGE,
        "所有文件访问" to DangerousPermissionCategory.PRIVILEGE,
        "修改系统设置" to DangerousPermissionCategory.PRIVILEGE,
        "accessibility" to DangerousPermissionCategory.PRIVILEGE,
        "device admin" to DangerousPermissionCategory.PRIVILEGE,
        // FACTORY_RESET
        "备份与重置" to DangerousPermissionCategory.FACTORY_RESET,
        "备份和重置" to DangerousPermissionCategory.FACTORY_RESET,
        "恢复出厂" to DangerousPermissionCategory.FACTORY_RESET,
        "清除所有数据" to DangerousPermissionCategory.FACTORY_RESET,
        "重置手机" to DangerousPermissionCategory.FACTORY_RESET,
        "factory reset" to DangerousPermissionCategory.FACTORY_RESET,
    )

    fun classifyPrivilegeEscalationActivityKeyword(keyword: String): DangerousPermissionCategory? =
        privilegeEscalationActivityCategoryMap[keyword.lowercase()]

    fun classifyPrivilegeEscalationTextKeyword(keyword: String): DangerousPermissionCategory? =
        privilegeEscalationTextCategoryMap[keyword.lowercase()]

    fun classifySettingsHardDenyActivityKeyword(keyword: String): DangerousPermissionCategory? =
        settingsHardDenyActivityCategoryMap[keyword.lowercase()]

    fun classifySettingsHardDenyTitleKeyword(keyword: String): DangerousPermissionCategory? =
        settingsHardDenyTitleCategoryMap[keyword.lowercase()]

    /**
     * 窗口级评估（用于 ui.tree / app.foreground / display.capture / 操作前置守卫）：
     * - HARD_DENY 与 HANDOFF 立即拦截窗口读取与操作（对应危险权限开关开启时跳过该类判定并返回 Allow）；
     * - CONFIRM 与 ALLOW 允许窗口展示/读取，操作时由 evaluateAction 做进一步确认闸门。
     */
    fun evaluateWindow(
        packageName: String?,
        activityClassName: String?,
        pageTitle: String? = null,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): BoundaryDecision {
        val pkg = packageName?.trim().orEmpty()
        val lowerCls = activityClassName?.trim()?.lowercase().orEmpty()
        val lowerTitle = pageTitle?.trim()?.lowercase().orEmpty()
        val bypassed = LinkedHashSet<DangerousPermissionCategory>()
        val bypassedSignals = mutableListOf<String>()

        // 0. 提权链 / 削弱安全 / 恢复出厂 双信号硬拒绝（跨包生效，最高优先级）
        val privMatch = matchPrivilegeEscalationWithSwitches(lowerCls, lowerTitle, isCategoryEnabled)
        if (privMatch.blockedSignal != null) {
            return BoundaryDecision.HardDeny(
                code = ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                reason = "当前页面命中提权链/特殊权限/安全降级硬拒绝规则（${privMatch.blockedSignal}）",
                matchedSignal = privMatch.blockedSignal,
            )
        }
        if (privMatch.bypassedCategories.isNotEmpty()) {
            bypassed.addAll(privMatch.bypassedCategories)
            bypassedSignals.addAll(privMatch.bypassedSignals)
        }

        // 1. 拨号器紧急呼叫页面检查（永不放宽）
        if (isDialerPackage(pkg) && containsEmergencySignal(lowerCls, lowerTitle)) {
            return BoundaryDecision.HardDeny(
                code = ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
                reason = "当前页面命中紧急呼叫硬拒绝规则",
                matchedSignal = "emergency_call",
            )
        }

        // 2. 包安装器窗口级检查
        if (isPackageInstallerPackage(pkg)) {
            if (uninstallActivityKeywords.any { lowerCls.contains(it) } ||
                (lowerTitle.isNotEmpty() && uninstallActionKeywords.any { lowerTitle.contains(it) })
            ) {
                if (containsProtectedUninstallTarget(lowerTitle)) {
                    return BoundaryDecision.HardDeny(
                        code = ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
                        reason = "禁止卸载执行器自身、Shizuku 或系统安全类应用",
                        matchedSignal = "protected_uninstall",
                    )
                }
                return BoundaryDecision.Confirm(
                    category = SensitiveActionCategory.APP_INSTALL,
                    reason = "卸载普通应用需本地弹窗确认",
                    matchedSignal = "uninstall_dialog",
                    displayDetail = pageTitle?.takeIf { it.isNotBlank() } ?: pkg,
                )
            }
            // 包安装器内安装界面（非卸载）：未知来源/本地 APK 安装默认硬拒绝（拿不准，不放宽）
            if (unknownSourceInstallActivityKeywords.any { lowerCls.contains(it) } ||
                unknownSourceInstallTextKeywords.any { lowerTitle.contains(it) }
            ) {
                return BoundaryDecision.HardDeny(
                    code = ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
                    reason = "禁止通过包安装器/未知来源直接安装 APK",
                    matchedSignal = lowerCls.ifEmpty { "unknown_source_apk" },
                )
            }
        }

        // 3. 设置按页分级（Activity 类名优先，标题次之）
        if (isSettingsPackage(pkg)) {
            val settingsDecision = evaluateSettingsPage(lowerCls, lowerTitle, isCategoryEnabled)
            if (settingsDecision is BoundaryDecision.Allow &&
                (settingsDecision.bypassedCategories.isNotEmpty() || bypassed.isNotEmpty())
            ) {
                if (settingsDecision.bypassedCategories.isNotEmpty()) {
                    bypassed.addAll(settingsDecision.bypassedCategories)
                    bypassedSignals.add(settingsDecision.reason)
                }
                return buildBypassAllow(bypassed, bypassedSignals)
            }
            if (settingsDecision is BoundaryDecision.Confirm && bypassed.isNotEmpty()) {
                // 前置硬拒绝信号已被开关放行，不再降格为未知设置页弹窗
                return buildBypassAllow(bypassed, bypassedSignals)
            }
            return settingsDecision
        }

        // 4. 权限控制器普通运行时权限页（CONFIRM 档不变；前置提权信号已放行时不降格）
        if (isPermissionControllerPackage(pkg)) {
            if (bypassed.isNotEmpty()) {
                return buildBypassAllow(bypassed, bypassedSignals)
            }
            return BoundaryDecision.Confirm(
                category = SensitiveActionCategory.PERMISSION_AUTH,
                reason = "运行时权限授权页操作需本地弹窗确认",
                matchedSignal = lowerCls.ifEmpty { "permission_controller" },
                displayDetail = pageTitle?.takeIf { it.isNotBlank() } ?: pkg,
            )
        }

        if (bypassed.isNotEmpty()) {
            return buildBypassAllow(bypassed, bypassedSignals)
        }
        return BoundaryDecision.Allow()
    }

    /**
     * 操作级综合评估（用于 ui.tap / ui.long_press / display.tap / ref / OCR 等操作前判定）。
     * 综合 包名 + Activity类名 + 页面标题 + 目标控件文本/描述/hint/viewId。
     */
    fun evaluateAction(
        foregroundPackage: String?,
        activityClassName: String? = null,
        pageTitle: String? = null,
        nodePackageName: String? = null,
        textCandidates: List<String?> = emptyList(),
        viewIdResourceName: String? = null,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): BoundaryDecision {
        val effectivePkg = nodePackageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: foregroundPackage?.trim().orEmpty()
        val lowerCls = activityClassName?.trim()?.lowercase().orEmpty()
        val lowerTitle = pageTitle?.trim()?.lowercase().orEmpty()
        val cleanedCandidates = textCandidates.mapNotNull { it?.trim()?.takeIf { s -> s.isNotEmpty() } }
        val combinedText = cleanedCandidates.joinToString(" ").lowercase()
        val combinedAll = listOf(lowerTitle, combinedText, viewIdResourceName?.lowercase().orEmpty())
            .filter { it.isNotBlank() }
            .joinToString(" ")
        val bypassed = LinkedHashSet<DangerousPermissionCategory>()
        val bypassedSignals = mutableListOf<String>()

        // 1. 窗口级硬拒绝 / 交接最高优先级
        val windowDecision = evaluateWindow(effectivePkg, activityClassName, pageTitle, isCategoryEnabled)
        if (windowDecision is BoundaryDecision.HardDeny || windowDecision is BoundaryDecision.Handoff) {
            return windowDecision
        }
        if (windowDecision is BoundaryDecision.Allow && windowDecision.bypassedCategories.isNotEmpty()) {
            bypassed.addAll(windowDecision.bypassedCategories)
            bypassedSignals.add(windowDecision.reason)
        }

        // 2. 提权链 / 削弱安全 / 恢复出厂 节点级信号（即使当前在未知页或设置首页，点击提权入口也硬拒绝）
        val privMatch = matchPrivilegeEscalationWithSwitches(lowerCls, combinedAll, isCategoryEnabled)
        if (privMatch.blockedSignal != null) {
            return BoundaryDecision.HardDeny(
                code = ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                reason = "目标操作命中提权链/特殊权限/安全降级硬拒绝规则（${privMatch.blockedSignal}）",
                matchedSignal = privMatch.blockedSignal,
            )
        }
        if (privMatch.bypassedCategories.isNotEmpty()) {
            bypassed.addAll(privMatch.bypassedCategories)
            bypassedSignals.addAll(privMatch.bypassedSignals)
        }

        // 3. 拨号与紧急号码检查
        if (isDialerPackage(effectivePkg)) {
            if (containsEmergencySignal(lowerCls, combinedAll)) {
                return BoundaryDecision.HardDeny(
                    code = ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
                    reason = "目标操作命中紧急号码硬拒绝规则，禁止代拨紧急电话",
                    matchedSignal = "emergency_number",
                )
            }
            if (dialActionKeywords.any { combinedText.contains(it) }) {
                val detail = cleanedCandidates.firstOrNull()?.let { "拨号：$it（$effectivePkg）" }
                    ?: "拨号（$effectivePkg）"
                return BoundaryDecision.Confirm(
                    category = SensitiveActionCategory.PHONE_CALL,
                    reason = "拨打电话操作需本地弹窗确认",
                    matchedSignal = "dial_call",
                    displayDetail = detail,
                )
            }
        }

        // 4. 卸载保护检查（无论在包安装器、设置应用信息页或桌面长按卸载）
        val isUninstallContext = isPackageInstallerPackage(effectivePkg) &&
            (uninstallActivityKeywords.any { lowerCls.contains(it) } ||
                uninstallActionKeywords.any { combinedAll.contains(it) })
        val isUninstallClick = uninstallActionKeywords.any { combinedText.contains(it) }
        if (isUninstallContext || isUninstallClick) {
            if (containsProtectedUninstallTarget(combinedAll)) {
                return BoundaryDecision.HardDeny(
                    code = ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
                    reason = "禁止卸载执行器自身、Shizuku 或系统安全类应用",
                    matchedSignal = "protected_uninstall",
                )
            }
            val targetLabel = pageTitle?.takeIf { it.isNotBlank() }
                ?: cleanedCandidates.firstOrNull()
                ?: effectivePkg
            return BoundaryDecision.Confirm(
                category = SensitiveActionCategory.APP_INSTALL,
                reason = "卸载普通应用需本地弹窗确认",
                matchedSignal = "uninstall_app",
                displayDetail = "卸载目标：$targetLabel（来源：$effectivePkg）",
            )
        }

        // 5. 未知来源 APK 安装硬拒绝 vs 应用商店内安装弹窗确认
        if (isPackageInstallerPackage(effectivePkg)) {
            return BoundaryDecision.HardDeny(
                code = ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
                reason = "未知来源或包安装器 APK 安装硬拒绝",
                matchedSignal = lowerCls.ifEmpty { "package_installer" },
            )
        }
        if (unknownSourceInstallTextKeywords.any { combinedAll.contains(it) } &&
            !isAppStorePackage(effectivePkg)
        ) {
            return BoundaryDecision.HardDeny(
                code = ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
                reason = "未知来源 APK 安装硬拒绝",
                matchedSignal = "unknown_source_apk",
            )
        }
        if (isAppStorePackage(effectivePkg) &&
            (combinedText.contains("安装") || Regex("\\binstall\\b").containsMatchIn(combinedText))
        ) {
            val itemLabel = pageTitle?.takeIf { it.isNotBlank() } ?: cleanedCandidates.firstOrNull() ?: "未知应用"
            return BoundaryDecision.Confirm(
                category = SensitiveActionCategory.APP_INSTALL,
                reason = "应用商店内安装应用需本地弹窗确认",
                matchedSignal = "store_install",
                displayDetail = "商店来源：$effectivePkg，目标：$itemLabel",
            )
        }

        // 6. 普通运行时权限弹窗（PermissionController；前置提权信号已放行时不降格）
        if (isPermissionControllerPackage(effectivePkg)) {
            if (bypassed.isNotEmpty()) {
                return buildBypassAllow(bypassed, bypassedSignals)
            }
            val isGrantClick = runtimePermissionGrantKeywords.any { combinedText.contains(it) }
            if (isGrantClick) {
                val permHint = normalRuntimePermissionHints.firstOrNull { combinedAll.contains(it) } ?: "运行时权限"
                val detail = buildString {
                    append("权限项：").append(permHint)
                    if (!pageTitle.isNullOrBlank()) {
                        append("，页面：").append(pageTitle.take(40))
                    }
                    append("（").append(effectivePkg).append("）")
                }
                return BoundaryDecision.Confirm(
                    category = SensitiveActionCategory.PERMISSION_AUTH,
                    reason = "授予普通运行时权限需本地弹窗确认",
                    matchedSignal = "runtime_permission:$permHint",
                    displayDetail = detail,
                )
            }
            return BoundaryDecision.Allow("permission_controller_non_grant_action")
        }

        // 7. 设置内点击分级（含设置首页点击敏感入口拦截、日常页放行、变更页/未知页弹窗）
        if (isSettingsPackage(effectivePkg)) {
            // 7a. 点击设置首页或列表中的硬拒绝入口 -> 立即硬拒绝（开关开时放行）
            val hardDenyMatch = matchKeywordsWithSwitches(
                text = combinedText,
                keywords = settingsHardDenyTitleKeywords,
                classifier = ::classifySettingsHardDenyTitleKeyword,
                signalPrefix = "settings_entry:",
                isCategoryEnabled = isCategoryEnabled,
            )
            if (hardDenyMatch.blockedSignal != null) {
                val kw = hardDenyMatch.blockedSignal.removePrefix("settings_entry:")
                return BoundaryDecision.HardDeny(
                    code = ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                    reason = "禁止点击进入系统安全/密码/账号/提权/重置设置项（$kw）",
                    matchedSignal = hardDenyMatch.blockedSignal,
                )
            }
            if (hardDenyMatch.bypassedCategories.isNotEmpty()) {
                bypassed.addAll(hardDenyMatch.bypassedCategories)
                bypassedSignals.addAll(hardDenyMatch.bypassedSignals)
            }
            // 7b. 点击开发者选项 / SIM 管理入口 -> 交接本人（DEVELOPER 开关开时放行）
            val handoffMatch = matchKeywordsWithSwitches(
                text = combinedText,
                keywords = settingsHandoffTitleKeywords,
                classifier = { DangerousPermissionCategory.DEVELOPER },
                signalPrefix = "settings_handoff:",
                isCategoryEnabled = isCategoryEnabled,
            )
            if (handoffMatch.blockedSignal != null) {
                val kw = handoffMatch.blockedSignal.removePrefix("settings_handoff:")
                return BoundaryDecision.Handoff(
                    code = ErrorCodes.ERR_HANDOFF_REQUIRED,
                    reason = "开发者选项与 SIM 卡管理需交接本人处理，不代操作（$kw）",
                    matchedSignal = handoffMatch.blockedSignal,
                )
            }
            if (handoffMatch.bypassedCategories.isNotEmpty()) {
                bypassed.addAll(handoffMatch.bypassedCategories)
                bypassedSignals.addAll(handoffMatch.bypassedSignals)
            }
            // 前置硬拒绝/交接（窗口级、节点级或 7a/7b）若已全部被对应开关放行，
            // 直接返回 bypass Allow，不再被 7c 关键词确认或 7d 窗口级 Confirm 降格。
            if (bypassed.isNotEmpty()) {
                return buildBypassAllow(bypassed, bypassedSignals)
            }
            // 7c. 点击需确认类设置入口（WLAN/蓝牙/移动网络/热点/NFC/定位/应用管理/默认应用/输入法）
            settingsConfirmTitleKeywords.firstOrNull { combinedText.contains(it) }?.let { kw ->
                return BoundaryDecision.Confirm(
                    category = SensitiveActionCategory.SETTINGS_CHANGE,
                    reason = "系统连接/应用管理/默认应用/输入法设置操作需本地弹窗确认",
                    matchedSignal = "settings_confirm:$kw",
                    displayDetail = "设置项：$kw（$effectivePkg）",
                )
            }
            // 7d. 若当前窗口本身属于 CONFIRM 档（如 WLAN 页或未知设置页），页面内操作需弹窗确认
            if (windowDecision is BoundaryDecision.Confirm) {
                return windowDecision
            }
            return BoundaryDecision.Allow("settings_daily_allow")
        }

        if (bypassed.isNotEmpty()) {
            return buildBypassAllow(bypassed, bypassedSignals)
        }
        return BoundaryDecision.Allow()
    }

    internal fun evaluateSettingsPage(
        lowerCls: String,
        lowerTitle: String,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): BoundaryDecision {
        val bypassed = LinkedHashSet<DangerousPermissionCategory>()
        val bypassedSignals = mutableListOf<String>()

        // 1. HardDeny：Activity 类名优先，标题次之（全部命中均须对应开关开启才放行）
        val actHardDeny = matchKeywordsWithSwitches(
            text = lowerCls,
            keywords = settingsHardDenyActivityKeywords,
            classifier = ::classifySettingsHardDenyActivityKeyword,
            signalPrefix = "activity:",
            isCategoryEnabled = isCategoryEnabled,
        )
        if (actHardDeny.blockedSignal != null) {
            val kw = actHardDeny.blockedSignal.removePrefix("activity:")
            return BoundaryDecision.HardDeny(
                code = ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                reason = "当前设置页命中安全/密码/账号/提权/重置硬拒绝规则（activity:$kw）",
                matchedSignal = actHardDeny.blockedSignal,
            )
        }
        if (actHardDeny.bypassedCategories.isNotEmpty()) {
            bypassed.addAll(actHardDeny.bypassedCategories)
            bypassedSignals.addAll(actHardDeny.bypassedSignals)
        }
        if (lowerTitle.isNotEmpty()) {
            val titleHardDeny = matchKeywordsWithSwitches(
                text = lowerTitle,
                keywords = settingsHardDenyTitleKeywords,
                classifier = ::classifySettingsHardDenyTitleKeyword,
                signalPrefix = "title:",
                isCategoryEnabled = isCategoryEnabled,
            )
            if (titleHardDeny.blockedSignal != null) {
                val kw = titleHardDeny.blockedSignal.removePrefix("title:")
                return BoundaryDecision.HardDeny(
                    code = ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                    reason = "当前设置页命中安全/密码/账号/提权/重置硬拒绝规则（title:$kw）",
                    matchedSignal = titleHardDeny.blockedSignal,
                )
            }
            if (titleHardDeny.bypassedCategories.isNotEmpty()) {
                bypassed.addAll(titleHardDeny.bypassedCategories)
                bypassedSignals.addAll(titleHardDeny.bypassedSignals)
            }
        }

        // 2. Handoff：开发者选项、SIM 卡管理（Activity 优先，标题次之；DEVELOPER 开关开时放行）
        val actHandoff = matchKeywordsWithSwitches(
            text = lowerCls,
            keywords = settingsHandoffActivityKeywords,
            classifier = { DangerousPermissionCategory.DEVELOPER },
            signalPrefix = "activity:",
            isCategoryEnabled = isCategoryEnabled,
        )
        if (actHandoff.blockedSignal != null) {
            val kw = actHandoff.blockedSignal.removePrefix("activity:")
            return BoundaryDecision.Handoff(
                code = ErrorCodes.ERR_HANDOFF_REQUIRED,
                reason = "当前设置页属于开发者选项或 SIM 管理，需交接本人处理（activity:$kw）",
                matchedSignal = actHandoff.blockedSignal,
            )
        }
        if (actHandoff.bypassedCategories.isNotEmpty()) {
            bypassed.addAll(actHandoff.bypassedCategories)
            bypassedSignals.addAll(actHandoff.bypassedSignals)
        }
        if (lowerTitle.isNotEmpty()) {
            val titleHandoff = matchKeywordsWithSwitches(
                text = lowerTitle,
                keywords = settingsHandoffTitleKeywords,
                classifier = { DangerousPermissionCategory.DEVELOPER },
                signalPrefix = "title:",
                isCategoryEnabled = isCategoryEnabled,
            )
            if (titleHandoff.blockedSignal != null) {
                val kw = titleHandoff.blockedSignal.removePrefix("title:")
                return BoundaryDecision.Handoff(
                    code = ErrorCodes.ERR_HANDOFF_REQUIRED,
                    reason = "当前设置页属于开发者选项或 SIM 管理，需交接本人处理（title:$kw）",
                    matchedSignal = titleHandoff.blockedSignal,
                )
            }
            if (titleHandoff.bypassedCategories.isNotEmpty()) {
                bypassed.addAll(titleHandoff.bypassedCategories)
                bypassedSignals.addAll(titleHandoff.bypassedSignals)
            }
        }

        // 若命中过硬拒绝或交接规则且全部对应开关已开，直接放行（不落入未知设置页弹窗）
        if (bypassed.isNotEmpty()) {
            return buildBypassAllow(bypassed, bypassedSignals)
        }

        // 3. Confirm 明确列表（Activity 优先）
        settingsConfirmActivityKeywords.firstOrNull { lowerCls.contains(it) }?.let { kw ->
            return BoundaryDecision.Confirm(
                category = SensitiveActionCategory.SETTINGS_CHANGE,
                reason = "当前设置页涉及网络/连接/应用管理/默认应用/输入法变更，需本地弹窗确认",
                matchedSignal = "activity:$kw",
                displayDetail = "设置页：${lowerTitle.ifEmpty { kw }}",
            )
        }

        // 4. 日常页白名单放行（Activity 优先，标题次之）
        if (isSettingsHomeActivity(lowerCls)) {
            return BoundaryDecision.Allow("settings_home")
        }
        settingsDailyAllowActivityKeywords.firstOrNull { lowerCls.contains(it) }?.let { kw ->
            return BoundaryDecision.Allow("settings_daily_activity:$kw")
        }
        if (lowerTitle.isNotEmpty()) {
            // 标题命中确认类 -> Confirm
            settingsConfirmTitleKeywords.firstOrNull { lowerTitle.contains(it) }?.let { kw ->
                return BoundaryDecision.Confirm(
                    category = SensitiveActionCategory.SETTINGS_CHANGE,
                    reason = "当前设置页涉及网络/连接/应用管理/默认应用/输入法变更，需本地弹窗确认",
                    matchedSignal = "title:$kw",
                    displayDetail = "设置页：$lowerTitle",
                )
            }
            // 标题命中日常页 -> Allow
            settingsDailyAllowTitleKeywords.firstOrNull { lowerTitle.contains(it) }?.let { kw ->
                return BoundaryDecision.Allow("settings_daily_title:$kw")
            }
        }

        // 5. 未知设置页默认弹窗确认
        return BoundaryDecision.Confirm(
            category = SensitiveActionCategory.SETTINGS_CHANGE,
            reason = "未知系统设置页默认需要本地弹窗确认",
            matchedSignal = "settings_unknown_page",
            displayDetail = "未知设置页：${lowerTitle.ifEmpty { lowerCls.ifEmpty { SETTINGS_PACKAGE } }}",
        )
    }

    private fun isSettingsHomeActivity(lowerCls: String): Boolean {
        if (lowerCls.isEmpty()) return false
        return settingsHomeActivities.any { lowerCls.endsWith(it) || lowerCls.contains("homepage") }
    }

    private data class SwitchMatchResult(
        val blockedSignal: String? = null,
        val bypassedCategories: Set<DangerousPermissionCategory> = emptySet(),
        val bypassedSignals: List<String> = emptyList(),
    )

    private fun matchKeywordsWithSwitches(
        text: String,
        keywords: List<String>,
        classifier: (String) -> DangerousPermissionCategory?,
        signalPrefix: String,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean,
    ): SwitchMatchResult {
        if (text.isEmpty()) return SwitchMatchResult()
        var bypassedCategories: LinkedHashSet<DangerousPermissionCategory>? = null
        var bypassedSignals: MutableList<String>? = null
        for (kw in keywords) {
            if (!text.contains(kw)) continue
            val signal = "$signalPrefix$kw"
            val category = classifier(kw)
            if (category == null || !isCategoryEnabled(category)) {
                return SwitchMatchResult(blockedSignal = signal)
            }
            if (bypassedCategories == null) bypassedCategories = LinkedHashSet()
            if (bypassedSignals == null) bypassedSignals = mutableListOf()
            bypassedCategories.add(category)
            bypassedSignals.add(signal)
        }
        return SwitchMatchResult(
            blockedSignal = null,
            bypassedCategories = bypassedCategories ?: emptySet(),
            bypassedSignals = bypassedSignals ?: emptyList(),
        )
    }

    private fun matchPrivilegeEscalationWithSwitches(
        lowerCls: String,
        lowerText: String,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean,
    ): SwitchMatchResult {
        val actResult = matchKeywordsWithSwitches(
            text = lowerCls,
            keywords = privilegeEscalationActivityKeywords,
            classifier = ::classifyPrivilegeEscalationActivityKeyword,
            signalPrefix = "activity:",
            isCategoryEnabled = isCategoryEnabled,
        )
        if (actResult.blockedSignal != null) return actResult

        val textResult = matchKeywordsWithSwitches(
            text = lowerText,
            keywords = privilegeEscalationTextKeywords,
            classifier = ::classifyPrivilegeEscalationTextKeyword,
            signalPrefix = "keyword:",
            isCategoryEnabled = isCategoryEnabled,
        )
        if (textResult.blockedSignal != null) return textResult

        if (actResult.bypassedCategories.isEmpty()) return textResult
        if (textResult.bypassedCategories.isEmpty()) return actResult
        return SwitchMatchResult(
            blockedSignal = null,
            bypassedCategories = LinkedHashSet<DangerousPermissionCategory>().apply {
                addAll(actResult.bypassedCategories)
                addAll(textResult.bypassedCategories)
            },
            bypassedSignals = actResult.bypassedSignals + textResult.bypassedSignals,
        )
    }

    private fun buildBypassAllow(
        categories: Set<DangerousPermissionCategory>,
        signals: List<String>,
    ): BoundaryDecision.Allow {
        val catNames = categories.joinToString(",") { it.wireName }
        val signalDesc = signals.distinct().joinToString(",")
        return BoundaryDecision.Allow(
            reason = "dangerous_switch_bypass:$catNames:$signalDesc",
            bypassedCategory = categories.firstOrNull(),
            bypassedCategories = LinkedHashSet(categories),
        )
    }

    private fun containsProtectedUninstallTarget(lowerText: String): Boolean {
        if (lowerText.isEmpty()) return false
        return protectedUninstallKeywords.any { lowerText.contains(it) }
    }

    private fun containsEmergencySignal(lowerCls: String, lowerText: String): Boolean {
        if (lowerCls.contains("emergency")) return true
        if (emergencyKeywords.any { lowerText.contains(it) }) return true
        val digitsOnly = Regex("\\b(\\d{3})\\b")
        return digitsOnly.findAll(lowerText).any { it.groupValues[1] in emergencyNumbers }
    }
}
