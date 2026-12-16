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
    ): WindowGuardResult {
        if (isSelfPackage(packageName)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "当前前台为执行器自身，拒绝采集或执行操作",
            )
        }
        if (isPackageBlacklisted(packageName)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                reason = "当前应用命中本地安全黑名单，拒绝采集或执行操作",
            )
        }
        if (isSensitiveActivity(packageName, activityClassName)) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
                reason = "当前页面命中敏感支付/凭证/账号安全 Activity 熔断规则",
            )
        }
        return when (val boundary = BoundaryPolicy.evaluateWindow(packageName, activityClassName, pageTitle)) {
            is BoundaryDecision.HardDeny -> WindowGuardResult.Blocked(
                code = boundary.code,
                reason = boundary.reason,
            )
            is BoundaryDecision.Handoff -> WindowGuardResult.Blocked(
                code = boundary.code,
                reason = boundary.reason,
            )
            is BoundaryDecision.Confirm,
            is BoundaryDecision.Allow,
            -> WindowGuardResult.Allowed
        }
    }
}
