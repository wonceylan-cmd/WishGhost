package io.github.wonceylan.wishghost.config

/**
 * 自动故障切换策略配置（默认关闭，实现“开关关零开销”）。
 *
 * 触发条件（满足其一即达到切换门槛）：
 * - 连续连接失败次数 >= [consecutiveFailureThreshold]；
 * - 持续断连时长 >= [disconnectDurationThresholdMs]（且至少失败 1 次）。
 *
 * 防抖动/防震荡保护：
 * - [cooldownMs]：两次自动/手动切换后的最小冷却间隔；
 * - [flapWindowMs] + [maxSwitchesPerWindow]：滑动窗口内最大自动切换次数，避免双中继同时不可用时无限乒乓切换。
 */
data class RelayFailoverConfig(
    val enabled: Boolean = false,
    val consecutiveFailureThreshold: Int = DEFAULT_CONSECUTIVE_FAILURES,
    val disconnectDurationThresholdMs: Long = DEFAULT_DISCONNECT_DURATION_MS,
    val cooldownMs: Long = DEFAULT_COOLDOWN_MS,
    val flapWindowMs: Long = DEFAULT_FLAP_WINDOW_MS,
    val maxSwitchesPerWindow: Int = DEFAULT_MAX_SWITCHES_PER_WINDOW,
) {
    init {
        require(consecutiveFailureThreshold >= 0) { "consecutiveFailureThreshold 不能为负" }
        require(disconnectDurationThresholdMs >= 0L) { "disconnectDurationThresholdMs 不能为负" }
        require(cooldownMs >= 0L) { "cooldownMs 不能为负" }
        require(flapWindowMs >= 0L) { "flapWindowMs 不能为负" }
        require(maxSwitchesPerWindow >= 0) { "maxSwitchesPerWindow 不能为负" }
    }

    companion object {
        const val DEFAULT_CONSECUTIVE_FAILURES = 3
        const val DEFAULT_DISCONNECT_DURATION_MS = 45_000L
        const val DEFAULT_COOLDOWN_MS = 120_000L
        const val DEFAULT_FLAP_WINDOW_MS = 600_000L
        const val DEFAULT_MAX_SWITCHES_PER_WINDOW = 3
    }
}

/**
 * 纯不可变故障切换判定状态（供包 2 传输层/前台服务持有并在回调中流转）。
 */
data class RelayFailoverState(
    val consecutiveFailures: Int = 0,
    val firstFailureAtMs: Long? = null,
    val lastSwitchAtMs: Long? = null,
    val recentSwitchTimestampsMs: List<Long> = emptyList(),
)

enum class RelayFailoverNoOpReason {
    DISABLED,
    NO_BACKUP_PROFILE,
    PAUSED,
    HIBERNATING,
    NO_NETWORK,
    THRESHOLD_NOT_MET,
}

enum class RelayFailoverTrigger {
    CONSECUTIVE_FAILURES,
    DISCONNECT_DURATION,
    BOTH,
}

/**
 * 故障切换本地通知规格（与 Android NotificationCompat 解耦，便于 JVM 单测验证脱敏与文案）。
 */
data class RelaySwitchNotificationSpec(
    val channelId: String = CHANNEL_ID_RELAY_SWITCH,
    val notificationId: Int = NOTIFICATION_ID_RELAY_SWITCH,
    val title: String,
    val contentText: String,
    val bigText: String,
    val fromProfileName: String,
    val toProfileName: String,
) {
    companion object {
        const val CHANNEL_ID_RELAY_SWITCH = "muse_executor_relay_switch_channel"
        const val NOTIFICATION_ID_RELAY_SWITCH = 1004
    }
}

sealed class RelayFailoverDecision {
    abstract val nextState: RelayFailoverState

    data class NoOp(
        val reason: RelayFailoverNoOpReason,
        override val nextState: RelayFailoverState,
    ) : RelayFailoverDecision()

    data class HoldCooldown(
        val remainingCooldownMs: Long,
        val trigger: RelayFailoverTrigger,
        override val nextState: RelayFailoverState,
    ) : RelayFailoverDecision()

    data class HoldFlapLimit(
        val retryAfterMs: Long,
        val trigger: RelayFailoverTrigger,
        override val nextState: RelayFailoverState,
    ) : RelayFailoverDecision()

    data class SwitchToBackup(
        val fromIndex: Int,
        val targetIndex: Int,
        val trigger: RelayFailoverTrigger,
        val failureCount: Int,
        val outageDurationMs: Long,
        val notification: RelaySwitchNotificationSpec,
        val auditSummary: String,
        override val nextState: RelayFailoverState,
    ) : RelayFailoverDecision()
}

/**
 * 双中继自动故障切换纯函数判定器（无 Android 依赖、无副作用、全路径可单测）。
 *
 * 性能契约（开关关零开销）：
 * - 当 [RelayFailoverConfig.enabled] == false 时，所有判定函数首行短路，直接返回原 [state] 引用，
 *   不构造通知、不裁剪列表、不计算时间差。
 */
object RelayFailoverPolicy {

    private val bearerRegex = Regex("(?i)Bearer\\s+\\S+")
    private val secretParamRegex = Regex("(?i)(device_token|token|authorization|secret|password)\\s*[:=]\\s*\\S+")

    /**
     * 连接成功建立后调用：清零连续失败计数与断连起始时间，保留冷却与窗口切换历史以防瞬间抖动。
     */
    fun onConnected(
        state: RelayFailoverState,
        config: RelayFailoverConfig,
    ): RelayFailoverState {
        if (!config.enabled) return state
        if (state.consecutiveFailures == 0 && state.firstFailureAtMs == null) return state
        return state.copy(
            consecutiveFailures = 0,
            firstFailureAtMs = null,
        )
    }

    /**
     * 手动切换档位后调用：清零失败状态，并可选启动冷却期避免自动策略立刻与用户手动意图对抗。
     */
    fun onManualSwitch(
        state: RelayFailoverState,
        config: RelayFailoverConfig,
        nowMs: Long,
        startCooldown: Boolean = true,
    ): RelayFailoverState {
        if (!config.enabled) return state
        return state.copy(
            consecutiveFailures = 0,
            firstFailureAtMs = null,
            lastSwitchAtMs = if (startCooldown) nowMs else state.lastSwitchAtMs,
        )
    }

    /**
     * 连接失败事件判定（纯函数）：
     * - 开关关闭 -> 零开销直接返回 [RelayFailoverDecision.NoOp]；
     * - 无备用档 / 一键停用 / 息屏休眠 / 设备无网络 -> 拒绝切换；
     * - 累计连续失败次数与持续断连时长，满足门槛后校验冷却与防震荡窗口；
     * - 允许切换时返回 [RelayFailoverDecision.SwitchToBackup]，内含脱敏通知规格与审计摘要。
     */
    fun evaluateFailure(
        state: RelayFailoverState,
        config: RelayFailoverConfig,
        bundle: RelayProfileBundle?,
        nowMs: Long,
        isPaused: Boolean = false,
        isHibernating: Boolean = false,
        hasNetwork: Boolean = true,
        failureReason: String? = null,
    ): RelayFailoverDecision {
        // 开关关零开销首行短路：不分配新状态、不做任何计算
        if (!config.enabled) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.DISABLED, state)
        }
        if (isPaused) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.PAUSED, state)
        }
        if (isHibernating) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.HIBERNATING, state)
        }
        if (!hasNetwork) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.NO_NETWORK, state)
        }
        if (bundle == null || !bundle.hasBackupProfile()) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.NO_BACKUP_PROFILE, state)
        }

        val nextFailures = state.consecutiveFailures + 1
        val firstFailureAt = state.firstFailureAtMs ?: nowMs
        val outageDurationMs = (nowMs - firstFailureAt).coerceAtLeast(0L)
        val progressedState = state.copy(
            consecutiveFailures = nextFailures,
            firstFailureAtMs = firstFailureAt,
        )

        return evaluateThresholdAndCooldown(
            progressedState = progressedState,
            config = config,
            bundle = bundle,
            nowMs = nowMs,
            outageDurationMs = outageDurationMs,
            failureReason = failureReason,
        )
    }

    /**
     * 持续断连期间的定时巡检判定（纯函数，可选供包 2 定时器使用）：
     * 当已经发生过至少 1 次失败且仍在退避等待中，若持续断连时长已达阈值也可触发切换。
     */
    fun evaluateDisconnectedTick(
        state: RelayFailoverState,
        config: RelayFailoverConfig,
        bundle: RelayProfileBundle?,
        nowMs: Long,
        isPaused: Boolean = false,
        isHibernating: Boolean = false,
        hasNetwork: Boolean = true,
        failureReason: String? = null,
    ): RelayFailoverDecision {
        if (!config.enabled) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.DISABLED, state)
        }
        if (isPaused) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.PAUSED, state)
        }
        if (isHibernating) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.HIBERNATING, state)
        }
        if (!hasNetwork) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.NO_NETWORK, state)
        }
        if (bundle == null || !bundle.hasBackupProfile()) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.NO_BACKUP_PROFILE, state)
        }
        val firstFailureAt = state.firstFailureAtMs
            ?: return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.THRESHOLD_NOT_MET, state)
        if (state.consecutiveFailures <= 0) {
            return RelayFailoverDecision.NoOp(RelayFailoverNoOpReason.THRESHOLD_NOT_MET, state)
        }

        val outageDurationMs = (nowMs - firstFailureAt).coerceAtLeast(0L)
        return evaluateThresholdAndCooldown(
            progressedState = state,
            config = config,
            bundle = bundle,
            nowMs = nowMs,
            outageDurationMs = outageDurationMs,
            failureReason = failureReason,
        )
    }

    private fun evaluateThresholdAndCooldown(
        progressedState: RelayFailoverState,
        config: RelayFailoverConfig,
        bundle: RelayProfileBundle,
        nowMs: Long,
        outageDurationMs: Long,
        failureReason: String?,
    ): RelayFailoverDecision {
        val countMet = config.consecutiveFailureThreshold > 0 &&
            progressedState.consecutiveFailures >= config.consecutiveFailureThreshold
        val durationMet = config.disconnectDurationThresholdMs > 0L &&
            outageDurationMs >= config.disconnectDurationThresholdMs

        val trigger = when {
            countMet && durationMet -> RelayFailoverTrigger.BOTH
            countMet -> RelayFailoverTrigger.CONSECUTIVE_FAILURES
            durationMet -> RelayFailoverTrigger.DISCONNECT_DURATION
            else -> return RelayFailoverDecision.NoOp(
                reason = RelayFailoverNoOpReason.THRESHOLD_NOT_MET,
                nextState = progressedState,
            )
        }

        val lastSwitch = progressedState.lastSwitchAtMs
        if (lastSwitch != null && config.cooldownMs > 0L) {
            val elapsedSinceSwitch = (nowMs - lastSwitch).coerceAtLeast(0L)
            if (elapsedSinceSwitch < config.cooldownMs) {
                return RelayFailoverDecision.HoldCooldown(
                    remainingCooldownMs = config.cooldownMs - elapsedSinceSwitch,
                    trigger = trigger,
                    nextState = progressedState,
                )
            }
        }

        val prunedHistory = if (config.flapWindowMs > 0L) {
            progressedState.recentSwitchTimestampsMs.filter { ts ->
                ts <= nowMs && (nowMs - ts) < config.flapWindowMs
            }
        } else {
            emptyList()
        }

        if (config.maxSwitchesPerWindow > 0 &&
            config.flapWindowMs > 0L &&
            prunedHistory.size >= config.maxSwitchesPerWindow
        ) {
            val oldest = prunedHistory.minOrNull() ?: nowMs
            val retryAfter = (config.flapWindowMs - (nowMs - oldest)).coerceAtLeast(1L)
            return RelayFailoverDecision.HoldFlapLimit(
                retryAfterMs = retryAfter,
                trigger = trigger,
                nextState = progressedState.copy(recentSwitchTimestampsMs = prunedHistory),
            )
        }

        val fromIndex = bundle.activeIndex
        val targetIndex = bundle.backupIndex()!!
        val fromProfile = bundle.activeProfile()
        val toProfile = bundle.profiles[targetIndex]
        val secretTokens = bundle.profiles.map { it.deviceToken }
        val safeReason = sanitizeReasonForLog(failureReason, secretTokens)

        val notification = buildFailoverNotification(
            fromProfile = fromProfile,
            toProfile = toProfile,
            trigger = trigger,
            failureCount = progressedState.consecutiveFailures,
            outageDurationMs = outageDurationMs,
            sanitizedReason = safeReason,
        )
        val triggerSummary = formatTriggerZh(trigger, progressedState.consecutiveFailures, outageDurationMs)
        val reasonSuffix = safeReason?.let { "（原因: $it）" }.orEmpty()
        val auditSummary = "自动故障切换中继：${fromProfile.name}(${fromProfile.hostSummary()}) -> " +
            "${toProfile.name}(${toProfile.hostSummary()})，$triggerSummary$reasonSuffix"

        val switchedState = RelayFailoverState(
            consecutiveFailures = 0,
            firstFailureAtMs = null,
            lastSwitchAtMs = nowMs,
            recentSwitchTimestampsMs = prunedHistory + nowMs,
        )

        return RelayFailoverDecision.SwitchToBackup(
            fromIndex = fromIndex,
            targetIndex = targetIndex,
            trigger = trigger,
            failureCount = progressedState.consecutiveFailures,
            outageDurationMs = outageDurationMs,
            notification = notification,
            auditSummary = auditSummary,
            nextState = switchedState,
        )
    }

    fun buildFailoverNotification(
        fromProfile: RelayProfile,
        toProfile: RelayProfile,
        trigger: RelayFailoverTrigger,
        failureCount: Int,
        outageDurationMs: Long,
        sanitizedReason: String? = null,
    ): RelaySwitchNotificationSpec {
        val triggerText = formatTriggerZh(trigger, failureCount, outageDurationMs)
        val contentText = "已从 ${fromProfile.name} 切至 ${toProfile.name}（$triggerText）"
        val reasonPart = sanitizedReason?.let { "；最近错误：$it" }.orEmpty()
        val bigText = "主用中继 ${fromProfile.name} (${fromProfile.hostSummary()}) $triggerText，" +
            "已自动切换至备用中继 ${toProfile.name} (${toProfile.hostSummary()})$reasonPart。"
        return RelaySwitchNotificationSpec(
            title = "WishGhost 已自动切换备用中继",
            contentText = contentText,
            bigText = bigText,
            fromProfileName = fromProfile.name,
            toProfileName = toProfile.name,
        )
    }

    /**
     * 对错误原因做强制令牌脱敏，确保任何 device_token / Bearer 凭据绝不进入日志、审计或本地通知。
     */
    fun sanitizeReasonForLog(
        rawReason: String?,
        secretTokens: Collection<String> = emptyList(),
    ): String? {
        var text = rawReason?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        for (token in secretTokens) {
            if (token.isNotEmpty() && text.contains(token)) {
                text = text.replace(token, "***REDACTED***")
            }
        }
        text = bearerRegex.replace(text, "Bearer ***REDACTED***")
        text = secretParamRegex.replace(text) { mr -> "${mr.groupValues[1]}=***REDACTED***" }
        text = text.replace('\r', ' ').replace('\n', ' ').trim()
        return text.take(120).ifEmpty { null }
    }

    private fun formatTriggerZh(
        trigger: RelayFailoverTrigger,
        failureCount: Int,
        outageDurationMs: Long,
    ): String {
        val sec = (outageDurationMs / 1000L).coerceAtLeast(0L)
        return when (trigger) {
            RelayFailoverTrigger.CONSECUTIVE_FAILURES -> "连续失败 $failureCount 次"
            RelayFailoverTrigger.DISCONNECT_DURATION -> "断连持续 ${sec}s"
            RelayFailoverTrigger.BOTH -> "连续失败 $failureCount 次且断连 ${sec}s"
        }
    }
}
