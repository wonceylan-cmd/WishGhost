package io.github.wonceylan.wishghost.guard

import java.security.SecureRandom
import java.util.Locale

/**
 * 第四批（高风险类）独立本地手动开关分类（默认全关，仅限手机主屏 UI 手动拨动，无远端控制面）。
 *
 * 与既有五类危险权限开关（[DangerousPermissionCategory]）完全隔离：
 * - 不改变既有五开关语义与黑名单口径；
 * - 与第二批 `app_package_ops` 保持相同本地手动开关风格；
 * - 任一开关开启后，对应动作每次调用仍强制走主屏逐次确认档（不走低风险白名单、不走会话免弹）；
 * - 自身包、紧急呼叫、受保护卸载、未知来源 APK 直装等永不放宽项永不受开关放宽。
 */
enum class HighRiskCapabilitySwitch(
    val wireName: String,
    val prefsKey: String,
    val titleZh: String,
    val descriptionZh: String,
    val actions: Set<String>,
) {
    SHELL_EXEC(
        wireName = "shell_exec",
        prefsKey = "high_risk_shell_exec_enabled_v1",
        titleZh = "完整 Shell 执行（shell.exec）",
        descriptionZh = "默认关闭。开启后允许经 Shizuku 执行受限 Shell 命令（禁交互式/后台常驻，有长度/超时/输出上限），每次调用仍须手机主屏确认；审计仅记哈希与长度。",
        actions = setOf("shell.exec"),
    ),
    PERSONAL_DATA(
        wireName = "personal_data",
        prefsKey = "high_risk_personal_data_enabled_v1",
        titleZh = "个人数据只读（短信/联系人/日历）",
        descriptionZh = "默认关闭。开启后允许只读查询短信/联系人/日历（须系统权限已手动授予，绝不偷开），每次调用仍须手机主屏确认；正文脱敏、审计仅记计数。",
        actions = setOf("data.sms_list", "data.contacts", "data.calendar"),
    ),
    TELEPHONY(
        wireName = "telephony",
        prefsKey = "high_risk_telephony_enabled_v1",
        titleZh = "通信控制（拨号/发短信）",
        descriptionZh = "默认关闭。开启后允许发起拨号或发送短信（须系统权限已手动授予），每次调用仍须手机主屏确认；紧急号码永远硬拒绝，审计仅记脱敏号码。",
        actions = setOf("telephony.call", "telephony.sms_send"),
    ),
    SENSOR_CAPTURE(
        wireName = "sensor_capture",
        prefsKey = "high_risk_sensor_capture_enabled_v1",
        titleZh = "传感器采集（拍照/限时录音）",
        descriptionZh = "默认关闭。开启后允许拍照（息屏/锁屏拒绝）与限时录音（上限 60 秒，经 file.read 分片取回），不绕过系统隐私指示灯，每次调用仍须主屏确认。",
        actions = setOf("device.camera_capture", "device.mic_record"),
    ),
    CLIPBOARD(
        wireName = "clipboard",
        prefsKey = "high_risk_clipboard_enabled_v1",
        titleZh = "剪贴板读写（clipboard.get/set）",
        descriptionZh = "默认关闭。开启后允许读写剪贴板（后台读受 Android 限制时明确报错，不做绕过钩子；写入有长度上限），每次调用仍须主屏确认。",
        actions = setOf("clipboard.get", "clipboard.set"),
    ),
    DEVICE_ADMIN(
        wireName = "device_admin",
        prefsKey = "high_risk_device_admin_enabled_v1",
        titleZh = "设备管理（锁屏 / 擦除链路）",
        descriptionZh = "默认关闭。开启后允许锁屏（逐次确认）；设备擦除（device.wipe）还须额外在下方手动预先武装（限时 5 分钟）并在调用时输入本地二次确认口令，远程单方永不能触发擦除。",
        actions = setOf("device.lock", "device.wipe"),
    ),
    ;

    companion object {
        fun forAction(action: String?): HighRiskCapabilitySwitch? {
            val normalized = action?.trim()?.lowercase(Locale.US).orEmpty()
            if (normalized.isEmpty()) return null
            return entries.firstOrNull { normalized in it.actions }
        }
    }
}

/**
 * 远程控制面隔离策略：严禁任何远端/MCP 动作拨动高风险开关或预先武装设备擦除。
 */
object HighRiskSwitchPolicy {
    private val forbiddenPrefixes = listOf(
        "high_risk.",
        "permission_switch.",
        "switch.",
        "wipe.",
        "control.",
    )

    private val forbiddenExactActions = setOf(
        "device.wipe_arm",
        "device.wipe_disarm",
        "device.arm_wipe",
        "device.disarm_wipe",
        "app.package_ops_toggle",
    )

    fun isRemoteControlAction(action: String?): Boolean {
        val normalized = action?.trim()?.lowercase(Locale.US).orEmpty()
        if (normalized.isEmpty()) return false
        if (normalized in forbiddenExactActions) return true
        return forbiddenPrefixes.any { normalized.startsWith(it) }
    }
}

/**
 * 设备擦除（device.wipe）本地 UI 预先武装状态（仅驻留进程内存，重启自动归零，默认关闭）。
 *
 * 硬约束：
 * 1. 仅可由手机主屏 UI 人工操作触发 [armFromLocalUi]，严禁暴露任何远端/MCP 武装接口；
 * 2. 带有严格有效期（默认 5 分钟，最大 10 分钟），过期自动失效；
 * 3. 生成本地随机二次确认口令，供远端请求到达时在手机本地弹窗中由本人手工输入核验；
 * 4. 一次性消费（[consumeActiveArm]），无论执行成功、失败或被拒绝，立即解除武装。
 */
data class WipeArmState(
    val passphrase: String,
    val armedAtMs: Long,
    val expiresAtMs: Long,
) {
    fun remainingMs(nowMs: Long): Long = (expiresAtMs - nowMs).coerceAtLeast(0L)
    fun isActive(nowMs: Long): Boolean = nowMs < expiresAtMs
}

class WipeArmStateManager(
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val passphraseGenerator: () -> String = ::generateRandomPassphrase,
) {
    private val lock = Any()
    private var currentState: WipeArmState? = null

    fun armFromLocalUi(
        ttlMs: Long = DEFAULT_ARM_TTL_MS,
        customPassphrase: String? = null,
    ): WipeArmState = synchronized(lock) {
        val safeTtl = ttlMs.coerceIn(MIN_ARM_TTL_MS, MAX_ARM_TTL_MS)
        val now = nowMsProvider()
        val phrase = customPassphrase?.trim()?.takeIf { it.length in 4..16 }
            ?: passphraseGenerator()
        val state = WipeArmState(
            passphrase = phrase,
            armedAtMs = now,
            expiresAtMs = now + safeTtl,
        )
        currentState = state
        state
    }

    fun currentActiveArm(): WipeArmState? = synchronized(lock) {
        val state = currentState ?: return null
        val now = nowMsProvider()
        if (!state.isActive(now)) {
            currentState = null
            return null
        }
        state
    }

    fun consumeActiveArm(): WipeArmState? = synchronized(lock) {
        val state = currentState ?: return null
        currentState = null
        val now = nowMsProvider()
        if (!state.isActive(now)) {
            return null
        }
        state
    }

    fun disarm(): Boolean = synchronized(lock) {
        val existed = currentState != null
        currentState = null
        existed
    }

    fun isArmed(): Boolean = currentActiveArm() != null

    companion object {
        const val MIN_ARM_TTL_MS: Long = 30_000L
        const val DEFAULT_ARM_TTL_MS: Long = 5L * 60L * 1000L
        const val MAX_ARM_TTL_MS: Long = 10L * 60L * 1000L

        private const val PASSPHRASE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        private const val PASSPHRASE_LENGTH = 6
        private val secureRandom = SecureRandom()

        fun generateRandomPassphrase(): String {
            val sb = StringBuilder(PASSPHRASE_LENGTH)
            repeat(PASSPHRASE_LENGTH) {
                sb.append(PASSPHRASE_ALPHABET[secureRandom.nextInt(PASSPHRASE_ALPHABET.length)])
            }
            return sb.toString()
        }
    }
}
