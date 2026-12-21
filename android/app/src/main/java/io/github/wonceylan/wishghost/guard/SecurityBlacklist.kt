package io.github.wonceylan.wishghost.guard

sealed class WindowGuardResult {
    data object Allowed : WindowGuardResult()
    data class Blocked(
        val code: String,
        val reason: String,
    ) : WindowGuardResult()
}

/**
 * 本地禁区黑名单与敏感 Activity 熔断规则。
 * 所有判定均在手机本地执行，且在界面树提取层前置拦截，绝不将禁区内容发往中继。
 */
object SecurityBlacklist {

    const val SELF_PACKAGE = "io.github.wonceylan.wishghost"
    const val WECHAT_PACKAGE = "com.tencent.mm"

    /**
     * 严格精确匹配的黑名单包名集合：
     * - 执行器自身（防止递归读取配对/审计信息）
     * - 主流银行客户端
     * - 支付与手机钱包
     * - 密码管理器与 MFA 验证器
     * - 加密资产钱包
     * - 系统安全设置、权限管理、凭证与安装器
     */
    val blacklistedPackages: Set<String> = setOf(
        // 自身包名
        SELF_PACKAGE,

        // 国内主要银行与银联
        "com.icbc",
        "com.icbc.im",
        "cmb.pb",
        "com.cmbchina.ccd.pluto.cmbActivity",
        "com.chinamworld.main",
        "com.chinamworld.bocmbci",
        "com.android.bankabc",
        "com.bankcomm.Bankcomm",
        "com.yitong.mbank.psbc",
        "com.ecitic.bank.mobile",
        "com.pingan.paces.ccms",
        "com.spdbccc.app",
        "cn.com.spdb.mobilebank.per",
        "com.cib.cibmb",
        "com.cebbank.mobile.cemb",
        "com.cmbc.cc.mbank",
        "cn.com.cmbc.newmbank",
        "com.hxb.mobile.client",
        "com.unionpay",
        "com.webank.wemoney",
        "com.mybank.android.phone",

        // 国际银行与支付钱包 / 金融客户端
        "com.eg.android.AlipayGphone",
        "com.eg.android.AlipayGphoneRC",
        "com.jd.jrapp",
        "com.paypal.android.p2pmobile",
        "com.venmo",
        "com.squareup.cash",
        "com.chase.sig.android",
        "com.wf.wellsfargomobile",
        "com.infonow.bofa",
        "com.google.android.apps.walletnfcrel",
        "com.samsung.android.spay",
        "com.huawei.wallet",
        "com.mipay.wallet",
        "com.finshell.wallet",
        "com.heytap.wallet",
        "com.coloros.wallet",
        "com.oplus.wallet",
        "com.nearme.wallet",

        // 密码库与两步验证器
        "com.onepassword.android",
        "com.agilebits.onepassword",
        "com.x8bit.bitwarden",
        "com.kunzisoft.keepass.free",
        "com.kunzisoft.keepass.libre",
        "keepass2android.keepass2android",
        "keepass2android.keepass2android_nonet",
        "com.lastpass.lpandroid",
        "com.dashlane",
        "com.nordpass.android.app.password.manager",
        "com.enpass.android",
        "proton.android.pass",
        "com.keepersecurity.android",
        "com.roboform.android",
        "com.google.android.apps.authenticator2",
        "com.azure.authenticator",
        "com.authy.authy",
        "com.beemdevelopment.aegis",
        "org.fedorahosted.freeotp",
        "com.yubico.yubioath",

        // 加密资产钱包与交易所
        "io.metamask",
        "com.wallet.crypto.trustapp",
        "im.token.app",
        "com.okinc.okex.gp",
        "com.binance.dev",
        "org.toshi",

        // 系统安全设置、账号中心、凭证与 VPN 弹窗（含 OPPO/realme ColorOS）
        // 注：com.android.settings、permissioncontroller、packageinstaller 已移出整包黑名单，
        // 改由 BoundaryPolicy 执行四档按页/按控件分级（提权链与安全页仍硬拒绝）。
        "com.coloros.safecenter",
        "com.oplus.safecenter",
        "com.oplus.securitypermission",
        "com.coloros.securitypermission",
        "com.oplus.encrypt",
        "com.coloros.encrypt",
        "com.heytap.usercenter",
        "com.oppo.usercenter",
        "com.oplus.account",
        "com.coloros.account",
        "com.xiaomi.account",
        "com.huawei.hwid",
        "com.samsung.osp.app.signin",
        "com.android.keychain",
        "com.android.credentialmanager",
        "com.android.vpndialogs",
        "com.android.systemui.biometrics",
    )

    /**
     * 黑名单包名前缀（覆盖同家族变体包名）。
     */
    val blacklistedPackagePrefixes: List<String> = listOf(
        "com.icbc.",
        "com.ccb.",
        "com.bankcomm.",
        "com.unionpay.",
        "com.onepassword.",
        "com.x8bit.bitwarden.",
        "com.bitwarden.",
        "com.protonpass.",
        "com.keepersecurity.",
        "com.citibank.",
        "com.hsbc.",
        "com.kunzisoft.keepass.",
        "com.coloros.safecenter.",
        "com.oplus.safecenter.",
    )

    /**
     * 微信敏感 Activity 关键词（不区分大小写匹配），命中即熔断返回 ERR_SENSITIVE_ACTIVITY_FUSED。
     */
    val wechatSensitiveActivityKeywords: List<String> = listOf(
        "wallet",
        "remittance",
        "luckymoney",
        "payui",
        "walletpay",
        "wxpay",
        "tenpay",
        "mall",
        "collect",
        "offline",
        "honey_pay",
        "aa.ui",
        "bankcard",
        "balance",
        "lqt",
        "fingerprint",
        "facepay",
        "passwd",
        "password",
        "pwd",
        "safedevice",
        "accountsecurity",
        "bindmobile",
    )

    /**
     * 通用系统/金融/账号安全敏感 Activity 关键词（跨应用防御凭证验证、账号安全与支付收银台）。
     */
    val genericSensitiveActivityKeywords: List<String> = listOf(
        "confirmdevicecredential",
        "biometricprompt",
        "chooselock",
        "paypassword",
        "cashierui",
        "cashieractivity",
        "payactivity",
        "accountsecurity",
        "securitycenter",
        "deleteaccount",
        "freezeaccount",
    )

    // 黑名单包名 -> 危险权限分类映射（未映射项含 SELF_PACKAGE、safecenter/securitypermission/encrypt 永不放宽）
    private val accountSecurityPackages: Set<String> = setOf(
        "com.heytap.usercenter",
        "com.oppo.usercenter",
        "com.oplus.account",
        "com.coloros.account",
        "com.xiaomi.account",
        "com.huawei.hwid",
        "com.samsung.osp.app.signin",
        "com.android.systemui.biometrics",
    )

    private val privilegePackages: Set<String> = setOf(
        "com.android.vpndialogs",
    )

    // 拿不准、保持硬拒绝不放宽的安全组件包名与前缀
    private val unmappedBorderlinePackages: Set<String> = setOf(
        "com.coloros.safecenter",
        "com.oplus.safecenter",
        "com.oplus.securitypermission",
        "com.coloros.securitypermission",
        "com.oplus.encrypt",
        "com.coloros.encrypt",
    )

    private val unmappedBorderlinePrefixes: List<String> = listOf(
        "com.coloros.safecenter.",
        "com.oplus.safecenter.",
    )

    private val wechatActivityCategoryMap: Map<String, DangerousPermissionCategory> = mapOf(
        "wallet" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "remittance" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "luckymoney" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "payui" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "walletpay" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "wxpay" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "tenpay" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "mall" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "collect" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "offline" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "honey_pay" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "aa.ui" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "bankcard" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "balance" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "lqt" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "facepay" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "passwd" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "password" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "pwd" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "fingerprint" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "safedevice" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "accountsecurity" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "bindmobile" to DangerousPermissionCategory.ACCOUNT_SECURITY,
    )

    private val genericActivityCategoryMap: Map<String, DangerousPermissionCategory> = mapOf(
        "paypassword" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "cashierui" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "cashieractivity" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "payactivity" to DangerousPermissionCategory.PAYMENT_CREDENTIALS,
        "confirmdevicecredential" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "biometricprompt" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "chooselock" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "accountsecurity" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "securitycenter" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "deleteaccount" to DangerousPermissionCategory.ACCOUNT_SECURITY,
        "freezeaccount" to DangerousPermissionCategory.ACCOUNT_SECURITY,
    )

    /**
     * 将黑名单包名归入五类危险权限开关之一。
     * 返回 null 表示：非黑名单包、执行器自身、或归类拿不准保持硬拒绝的包名。
     */
    fun classifyBlacklistedPackage(packageName: String?): DangerousPermissionCategory? {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || isSelfPackage(pkg)) return null
        val normalized = pkg.lowercase()
        if (unmappedBorderlinePackages.any { it.equals(normalized, ignoreCase = true) } ||
            unmappedBorderlinePrefixes.any { normalized.startsWith(it.lowercase()) }
        ) {
            return null
        }
        if (accountSecurityPackages.any { it.equals(normalized, ignoreCase = true) }) {
            return DangerousPermissionCategory.ACCOUNT_SECURITY
        }
        if (privilegePackages.any { it.equals(normalized, ignoreCase = true) }) {
            return DangerousPermissionCategory.PRIVILEGE
        }
        if (isPackageBlacklisted(pkg)) {
            return DangerousPermissionCategory.PAYMENT_CREDENTIALS
        }
        return null
    }

    fun isSelfPackage(packageName: String?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        return pkg.isNotEmpty() && pkg.equals(SELF_PACKAGE, ignoreCase = true)
    }

    fun isPackageBlacklisted(packageName: String?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) return false
        val normalized = pkg.lowercase()
        if (blacklistedPackages.any { it.equals(normalized, ignoreCase = true) }) {
            return true
        }
        return blacklistedPackagePrefixes.any { normalized.startsWith(it.lowercase()) }
    }

    fun isSensitiveActivity(packageName: String?, activityClassName: String?): Boolean {
        val cls = activityClassName?.trim().orEmpty()
        if (cls.isEmpty()) return false
        val lowerCls = cls.lowercase()
        val lowerPkg = packageName?.trim().orEmpty().lowercase()

        if (lowerPkg == WECHAT_PACKAGE) {
            if (wechatSensitiveActivityKeywords.any { lowerCls.contains(it) }) {
                return true
            }
        }
        return genericSensitiveActivityKeywords.any { lowerCls.contains(it) }
    }

    fun evaluateWindow(
        packageName: String?,
        activityClassName: String?,
        pageTitle: String? = null,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean = DangerousPermissionSwitches::isEnabled,
    ): WindowGuardResult {
        if (isSelfPackage(packageName)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "当前前台为执行器自身，拒绝采集或执行操作",
            )
        }
        if (isPackageBlacklisted(packageName)) {
            val category = classifyBlacklistedPackage(packageName)
            if (category != null && isCategoryEnabled(category)) {
                DangerousPermissionSwitches.recordBypass(
                    source = "security_blacklist.window_package",
                    category = category,
                    reason = "blacklisted_package:${packageName.orEmpty().trim()}",
                    target = packageName,
                )
            } else {
                return WindowGuardResult.Blocked(
                    code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    reason = "当前应用命中本地安全黑名单，拒绝采集或执行操作",
                )
            }
        }
        val sensitiveActivityCheck = evaluateSensitiveActivityWithSwitches(
            packageName = packageName,
            activityClassName = activityClassName,
            isCategoryEnabled = isCategoryEnabled,
        )
        if (!sensitiveActivityCheck.allowed) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                reason = "当前页面命中敏感支付/凭证/账号安全 Activity 熔断规则",
            )
        }
        if (sensitiveActivityCheck.bypassedCategories.isNotEmpty()) {
            DangerousPermissionSwitches.recordBypass(
                source = "security_blacklist.window_activity",
                categories = sensitiveActivityCheck.bypassedCategories,
                reason = "sensitive_activity:${activityClassName.orEmpty().trim()}",
                target = packageName,
            )
        }
        return when (
            val boundary = BoundaryPolicy.evaluateWindow(
                packageName = packageName,
                activityClassName = activityClassName,
                pageTitle = pageTitle,
                isCategoryEnabled = isCategoryEnabled,
            )
        ) {
            is BoundaryDecision.HardDeny -> WindowGuardResult.Blocked(
                code = boundary.code,
                reason = boundary.reason,
            )
            is BoundaryDecision.Handoff -> WindowGuardResult.Blocked(
                code = boundary.code,
                reason = boundary.reason,
            )
            is BoundaryDecision.Allow -> {
                if (boundary.bypassedCategories.isNotEmpty()) {
                    DangerousPermissionSwitches.recordBypass(
                        source = "boundary_policy.window",
                        categories = boundary.bypassedCategories,
                        reason = boundary.reason,
                        target = packageName,
                    )
                }
                WindowGuardResult.Allowed
            }
            is BoundaryDecision.Confirm -> WindowGuardResult.Allowed
        }
    }

    internal data class SensitiveActivitySwitchResult(
        val allowed: Boolean,
        val bypassedCategories: Set<DangerousPermissionCategory> = emptySet(),
    )

    internal fun evaluateSensitiveActivityWithSwitches(
        packageName: String?,
        activityClassName: String?,
        isCategoryEnabled: (DangerousPermissionCategory) -> Boolean,
    ): SensitiveActivitySwitchResult {
        val cls = activityClassName?.trim().orEmpty()
        if (cls.isEmpty()) return SensitiveActivitySwitchResult(allowed = true)
        val lowerCls = cls.lowercase()
        val lowerPkg = packageName?.trim().orEmpty().lowercase()
        val bypassed = LinkedHashSet<DangerousPermissionCategory>()

        if (lowerPkg == WECHAT_PACKAGE) {
            for (kw in wechatSensitiveActivityKeywords) {
                if (!lowerCls.contains(kw)) continue
                val cat = wechatActivityCategoryMap[kw]
                if (cat == null || !isCategoryEnabled(cat)) {
                    return SensitiveActivitySwitchResult(allowed = false)
                }
                bypassed.add(cat)
            }
        }
        for (kw in genericSensitiveActivityKeywords) {
            if (!lowerCls.contains(kw)) continue
            val cat = genericActivityCategoryMap[kw]
            if (cat == null || !isCategoryEnabled(cat)) {
                return SensitiveActivitySwitchResult(allowed = false)
            }
            bypassed.add(cat)
        }
        return SensitiveActivitySwitchResult(allowed = true, bypassedCategories = bypassed)
    }
}
