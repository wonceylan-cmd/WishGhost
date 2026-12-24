package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.RelayFailoverConfig
import io.github.wonceylan.wishghost.config.RelayFailoverDecision
import io.github.wonceylan.wishghost.config.RelayFailoverPolicy
import io.github.wonceylan.wishghost.config.RelayFailoverState
import io.github.wonceylan.wishghost.config.RelayProfileBundle
import io.github.wonceylan.wishghost.config.RelayProfileStorage
import io.github.wonceylan.wishghost.config.RelayProfileSwitchResult
import io.github.wonceylan.wishghost.config.RelaySwitchNotificationSpec
import io.github.wonceylan.wishghost.guard.ErrorCodes

/**
 * 双中继故障切换与手动切档协调器（纯 Kotlin、线程安全、无 Android 依赖，便于 JVM 全路径单测）。
 *
 * 职责：
 * 1. 持有并串行流转 [RelayFailoverState]；
 * 2. 连接建立时按 [RelayFailoverPolicy.onConnected] 清零失败计数（自动切换关闭时零开销短路）；
 * 3. 连接失败时评估 [RelayFailoverPolicy.evaluateFailure]：命中 [RelayFailoverDecision.SwitchToBackup] 时
 *    执行 switchToProfile 落盘 -> 更新运行态 -> 发送本地通知 -> 写入脱敏审计 -> 触发立即重连；
 * 4. 执行手动切档（指定索引或切换备用档），落盘并启动防震荡冷却，写脱敏审计并触发重连。
 */
class RelayFailoverCoordinator(
    private val storage: RelayProfileStorage,
    private val isPausedProvider: () -> Boolean,
    private val isHibernatingProvider: () -> Boolean,
    private val onSwitchNotification: (RelaySwitchNotificationSpec) -> Unit,
    private val auditLogger: (action: String, resultCode: String, summary: String) -> Unit,
    private val onReconnectWithConfig: (PairingConfig) -> Unit,
    private val onRuntimeProfileUpdated: (bundle: RelayProfileBundle?, autoFailoverEnabled: Boolean) -> Unit = { bundle, enabled ->
        ExecutorRuntimeState.syncRelayProfilesFromBundle(bundle, enabled)
    },
    private val autoFailoverFastCheckProvider: (() -> Boolean)? = null,
    private val baseConfigProvider: () -> RelayFailoverConfig = { RelayFailoverConfig() },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private val lock = Any()
    private var failoverState: RelayFailoverState = RelayFailoverState()

    fun currentFailoverState(): RelayFailoverState = synchronized(lock) { failoverState }

    fun isAutoFailoverEnabledFast(): Boolean =
        autoFailoverFastCheckProvider?.invoke() ?: storage.isAutoFailoverEnabled()

    fun syncRuntimeStateFromStorage(): RelayProfileBundle? {
        val bundle = storage.loadBundle()
        val autoEnabled = storage.isAutoFailoverEnabled()
        onRuntimeProfileUpdated(bundle, autoEnabled)
        return bundle
    }

    fun onAutoFailoverPreferenceChanged(enabled: Boolean) {
        synchronized(lock) {
            if (!enabled) {
                failoverState = failoverState.copy(
                    consecutiveFailures = 0,
                    firstFailureAtMs = null,
                )
            }
        }
        onRuntimeProfileUpdated(storage.loadBundle(), enabled)
    }

    /**
     * 传输层 onOpen 回调入口：支持传入 [RelayFailoverPolicy::onConnected] 变换函数。
     * 自动切换关闭时首行零开销跳过，不读持久化存储、不加锁。
     */
    fun onConnected(
        transform: (RelayFailoverState, RelayFailoverConfig) -> RelayFailoverState = RelayFailoverPolicy::onConnected,
    ) {
        if (!isAutoFailoverEnabledFast()) return
        val cfg = currentConfig(enabled = true)
        synchronized(lock) {
            failoverState = transform(failoverState, cfg)
        }
    }

    /**
     * 传输层连接断开/失败回调入口：
     * - 自动切换关闭时首行零开销返回 false；
     * - 触发 SwitchToBackup 时：switchToProfile 落盘 -> 同步运行态 -> 发本地通知 -> 写脱敏审计 -> 立即用新档重连并返回 true。
     */
    fun onConnectionFailure(reason: String, hasNetwork: Boolean): Boolean {
        if (!isAutoFailoverEnabledFast()) return false

        val enabledInStorage = storage.isAutoFailoverEnabled()
        if (!enabledInStorage) {
            onRuntimeProfileUpdated(storage.loadBundle(), false)
            return false
        }

        val bundle = storage.loadBundle()
        val paused = isPausedProvider()
        val hibernating = isHibernatingProvider()
        val cfg = currentConfig(enabled = true)
        val nowMs = clockMs()

        val decision = synchronized(lock) {
            val evaluated = RelayFailoverPolicy.evaluateFailure(
                state = failoverState,
                config = cfg,
                bundle = bundle,
                nowMs = nowMs,
                isPaused = paused,
                isHibernating = hibernating,
                hasNetwork = hasNetwork,
                failureReason = reason,
            )
            failoverState = evaluated.nextState
            evaluated
        }

        if (decision !is RelayFailoverDecision.SwitchToBackup) {
            return false
        }

        return when (val switched = storage.switchToProfile(decision.targetIndex)) {
            is RelayProfileSwitchResult.Switched -> {
                onRuntimeProfileUpdated(switched.bundle, true)
                runCatching { onSwitchNotification(decision.notification) }
                runCatching {
                    auditLogger(
                        AUDIT_ACTION_AUTO_FAILOVER,
                        ErrorCodes.OK,
                        decision.auditSummary,
                    )
                }
                if (!isPausedProvider()) {
                    onReconnectWithConfig(switched.bundle.activePairingConfig())
                }
                true
            }
            is RelayProfileSwitchResult.AlreadyActive -> {
                onRuntimeProfileUpdated(switched.bundle, true)
                false
            }
            is RelayProfileSwitchResult.Rejected -> {
                runCatching {
                    auditLogger(
                        AUDIT_ACTION_AUTO_FAILOVER,
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "自动故障切换落盘被拒绝：${switched.detailZh}",
                    )
                }
                false
            }
        }
    }

    /**
     * 手动切换到指定档位（0 或 1），落盘、启动冷却、记录脱敏审计并在未停用时立即重连。
     */
    fun switchToProfile(index: Int, source: String = SOURCE_LOCAL_UI): RelayProfileSwitchResult {
        val result = storage.switchToProfile(index)
        handleManualSwitchResult(result, source)
        return result
    }

    /**
     * 手动切换到另一套备用档位，落盘、启动冷却、记录脱敏审计并在未停用时立即重连。
     */
    fun switchToBackupProfile(source: String = SOURCE_LOCAL_UI): RelayProfileSwitchResult {
        val result = storage.switchToBackupProfile()
        handleManualSwitchResult(result, source)
        return result
    }

    private fun handleManualSwitchResult(
        result: RelayProfileSwitchResult,
        source: String,
    ) {
        val autoEnabled = storage.isAutoFailoverEnabled()
        when (result) {
            is RelayProfileSwitchResult.Switched -> {
                val cfg = currentConfig(enabled = autoEnabled)
                synchronized(lock) {
                    failoverState = RelayFailoverPolicy.onManualSwitch(
                        state = failoverState,
                        config = cfg,
                        nowMs = clockMs(),
                        startCooldown = true,
                    )
                }
                onRuntimeProfileUpdated(result.bundle, autoEnabled)
                val summary = "手动切换中继（source=$source）：" +
                    "[#${result.fromIndex + 1}] ${result.fromProfile.name}(${result.fromProfile.hostSummary()}) -> " +
                    "[#${result.toIndex + 1}] ${result.toProfile.name}(${result.toProfile.hostSummary()})"
                runCatching {
                    auditLogger(AUDIT_ACTION_MANUAL_SWITCH, ErrorCodes.OK, summary)
                }
                if (!isPausedProvider()) {
                    onReconnectWithConfig(result.bundle.activePairingConfig())
                }
            }
            is RelayProfileSwitchResult.AlreadyActive -> {
                onRuntimeProfileUpdated(result.bundle, autoEnabled)
            }
            is RelayProfileSwitchResult.Rejected -> {
                runCatching {
                    auditLogger(
                        AUDIT_ACTION_MANUAL_SWITCH,
                        ErrorCodes.ERR_INVALID_PARAMS,
                        "手动切换中继失败（source=$source）：${result.detailZh}",
                    )
                }
            }
        }
    }

    private fun currentConfig(enabled: Boolean): RelayFailoverConfig =
        baseConfigProvider().copy(enabled = enabled)

    companion object {
        const val AUDIT_ACTION_AUTO_FAILOVER = "relay.failover.auto_switch"
        const val AUDIT_ACTION_MANUAL_SWITCH = "relay.profile.switch"
        const val AUDIT_ACTION_FAILOVER_TOGGLE = "relay.failover.toggle"
        const val SOURCE_LOCAL_UI = "local_ui"
        const val SOURCE_SERVICE_ACTION = "service_action"
    }
}
