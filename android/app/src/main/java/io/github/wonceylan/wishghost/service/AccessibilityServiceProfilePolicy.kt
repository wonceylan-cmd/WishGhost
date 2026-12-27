package io.github.wonceylan.wishghost.service

import android.accessibilityservice.AccessibilityServiceInfo
import android.os.Build
import android.view.accessibility.AccessibilityEvent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.transformLatest
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * 无障碍服务四档运行配置（0.6.9 待机零订阅）：
 * - SUSPENDED：一键停用、息屏休眠或未连接待机，eventTypes=0（零事件投递）
 * - WAKE_ONLY：跟随休眠态，eventTypes=0（零事件投递，避免待机触发其他应用无障碍事件统计）
 * - IDLE_LIGHT：已连接但无活跃任务、无虚拟屏、无交接，eventTypes=0（零事件投递）；任务到达时由中继指令立即升档至 ACTIVE_FULL，安全黑名单在任务开始时现查前台应用拦截
 * - ACTIVE_FULL：存在活跃 UI 任务/虚拟屏/密码交接，开启完整窗口状态与内容监听与低延迟超时
 */
enum class AccessibilityServiceProfile(val level: Int) {
    SUSPENDED(0),
    WAKE_ONLY(1),
    IDLE_LIGHT(2),
    ACTIVE_FULL(3),
}

data class AccessibilityServiceProfileInput(
    val isPaused: Boolean,
    val followModeState: FollowModeState,
    val connectionState: ConnectionState,
    val isTaskExecuting: Boolean = false,
    val isUiTaskExecuting: Boolean = false,
    val hasActiveVirtualDisplay: Boolean = false,
    val isKeepAliveActive: Boolean = false,
    val hasActiveHandoff: Boolean = false,
) {
    val hasActiveUiWork: Boolean
        get() = isUiTaskExecuting || hasActiveVirtualDisplay || hasActiveHandoff

    val hasActiveTaskOrVirtualDisplay: Boolean
        get() = hasActiveUiWork
}

data class AccessibilityProfileLeaseInput(
    val input: AccessibilityServiceProfileInput,
    val uiTaskLeaseEpoch: Long = 0L,
) {
    val isExemptFromActiveFullLeaseWatchdog: Boolean
        get() = input.hasActiveVirtualDisplay || input.hasActiveHandoff
}

data class AccessibilityServiceInfoFields(
    val eventTypes: Int,
    val flags: Int,
    val notificationTimeoutMs: Long,
)

data class AccessibilityProfileRuntimeSnapshot(
    val profile: AccessibilityServiceProfile,
    val expectedEventTypes: Int,
    val expectedFlags: Int,
    val expectedNotificationTimeoutMs: Long,
    val effectiveEventTypes: Int?,
    val effectiveFlags: Int?,
    val effectiveNotificationTimeoutMs: Long?,
    val verified: Boolean,
    val updatedAtMs: Long,
    val desiredProfile: AccessibilityServiceProfile = profile,
    val cacheEnabled: Boolean? = null,
)

class AccessibilityServiceProfileSpec(
    val profile: AccessibilityServiceProfile,
    val eventTypes: Int,
    val includeNotImportantViews: Boolean,
    val notificationTimeoutMs: Long,
    val cacheEnabled: Boolean = (profile == AccessibilityServiceProfile.ACTIVE_FULL),
)

class ProfileHysteresisState(
    val activeProfile: AccessibilityServiceProfile? = null,
    val pendingDowngradeTarget: AccessibilityServiceProfile? = null,
    val pendingDowngradeDeadlineMs: Long? = null,
)

data class ActiveFullWatchdogState(
    val hysteresis: ProfileHysteresisState = ProfileHysteresisState(),
    val activeFullLeaseStartedAtMs: Long? = null,
    val activeFullLeaseDeadlineMs: Long? = null,
    val lastLeaseEpoch: Long = 0L,
    val lastUiTaskExecuting: Boolean = false,
    val leaseExpired: Boolean = false,
    val expiredLeaseEpoch: Long? = null,
    val lastInput: AccessibilityProfileLeaseInput? = null,
) {
    val activeProfile: AccessibilityServiceProfile?
        get() = hysteresis.activeProfile

    val pendingDowngradeDeadlineMs: Long?
        get() = hysteresis.pendingDowngradeDeadlineMs

    fun nextDeadlineMs(): Long? {
        val d1 = hysteresis.pendingDowngradeDeadlineMs
        val d2 = activeFullLeaseDeadlineMs
        return when {
            d1 != null && d2 != null -> minOf(d1, d2)
            d1 != null -> d1
            else -> d2
        }
    }
}

class ProfileTransitionDecision(
    val activeProfile: AccessibilityServiceProfile,
    val changed: Boolean,
    val upgradedToActiveFull: Boolean,
    val pendingDowngradeTarget: AccessibilityServiceProfile? = null,
    val pendingDowngradeDelayMs: Long? = null,
    val forcedByWatchdog: Boolean = false,
    val watchdogReason: String? = null,
    val watchdogElapsedMs: Long? = null,
    val expiredLeaseEpoch: Long? = null,
)

/**
 * 无障碍服务四档状态机与迟滞策略（纯逻辑，零新增全局可变状态）：
 * - 升档 0ms 立即生效（任务到达靠中继指令驱动，不依赖无障碍事件）；
 * - 降档默认 15s 冷却迟滞，防止连续任务间频繁 setServiceInfo 抖动；
 * - 输入完全由 ExecutorRuntimeState 现有 StateFlow 组合派生；
 * - SUSPENDED / WAKE_ONLY / IDLE_LIGHT 将 eventTypes 清零（0），实现待机零事件投递；
 *   安全黑名单在任务开始时现查前台应用拦截，虚拟屏/handoff 期间保持 ACTIVE_FULL 全量档不变。
 */
object AccessibilityServiceProfilePolicy {

    const val EVENT_TYPES_NONE = 0
    const val MIN_CACHE_CONTROL_API_LEVEL = Build.VERSION_CODES.TIRAMISU
    const val DEFAULT_DOWNGRADE_COOLDOWN_MS = 15_000L
    const val DEFAULT_ACTIVE_FULL_LEASE_TIMEOUT_MS = 3L * 60L * 1000L
    const val MAX_APPLY_RETRIES = 3
    val DEFAULT_APPLY_RETRY_DELAYS_MS: List<Long> = listOf(250L, 500L, 1_000L)
    const val AUDIT_ACTION_WATCHDOG_FORCE_DOWNGRADE = "accessibility.profile.watchdog_downgrade"
    const val WATCHDOG_REASON_LEASE_EXPIRED = "active_full_lease_expired"
    const val ACTIVE_NOTIFICATION_TIMEOUT_MS = 150L
    const val IDLE_NOTIFICATION_TIMEOUT_MS = 500L
    const val SUSPENDED_NOTIFICATION_TIMEOUT_MS = 1_000L

    private const val BASE_REQUIRED_FLAGS =
        AccessibilityServiceInfo.DEFAULT or
            AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
            AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS

    fun resolveDesiredProfile(
        isPaused: Boolean,
        followModeState: FollowModeState,
        connectionState: ConnectionState,
        hasActiveTaskOrVirtualDisplay: Boolean,
    ): AccessibilityServiceProfile {
        if (isPaused ||
            followModeState == FollowModeState.PAUSED ||
            connectionState == ConnectionState.USER_PAUSED
        ) {
            return AccessibilityServiceProfile.SUSPENDED
        }
        if (connectionState == ConnectionState.HIBERNATING_SCREEN_OFF) {
            return AccessibilityServiceProfile.SUSPENDED
        }
        if (followModeState == FollowModeState.SLEEPING) {
            return AccessibilityServiceProfile.WAKE_ONLY
        }
        if (connectionState != ConnectionState.CONNECTED) {
            return AccessibilityServiceProfile.SUSPENDED
        }
        return if (hasActiveTaskOrVirtualDisplay) {
            AccessibilityServiceProfile.ACTIVE_FULL
        } else {
            AccessibilityServiceProfile.IDLE_LIGHT
        }
    }

    fun resolveDesiredProfile(input: AccessibilityServiceProfileInput): AccessibilityServiceProfile =
        resolveDesiredProfile(
            isPaused = input.isPaused,
            followModeState = input.followModeState,
            connectionState = input.connectionState,
            hasActiveTaskOrVirtualDisplay = input.hasActiveUiWork,
        )

    fun resolveCurrentDesiredProfile(): AccessibilityServiceProfile =
        resolveDesiredProfile(
            isPaused = ExecutorRuntimeState.isPaused.value,
            followModeState = ExecutorRuntimeState.followModeState.value,
            connectionState = ExecutorRuntimeState.connectionState.value,
            hasActiveTaskOrVirtualDisplay = ExecutorRuntimeState.hasActiveUiWork(),
        )

    fun specFor(profile: AccessibilityServiceProfile): AccessibilityServiceProfileSpec = when (profile) {
        AccessibilityServiceProfile.SUSPENDED -> AccessibilityServiceProfileSpec(
            profile = profile,
            eventTypes = EVENT_TYPES_NONE,
            includeNotImportantViews = false,
            notificationTimeoutMs = SUSPENDED_NOTIFICATION_TIMEOUT_MS,
            cacheEnabled = false,
        )
        AccessibilityServiceProfile.WAKE_ONLY -> AccessibilityServiceProfileSpec(
            profile = profile,
            eventTypes = EVENT_TYPES_NONE,
            includeNotImportantViews = false,
            notificationTimeoutMs = IDLE_NOTIFICATION_TIMEOUT_MS,
            cacheEnabled = false,
        )
        AccessibilityServiceProfile.IDLE_LIGHT -> AccessibilityServiceProfileSpec(
            profile = profile,
            eventTypes = EVENT_TYPES_NONE,
            includeNotImportantViews = false,
            notificationTimeoutMs = IDLE_NOTIFICATION_TIMEOUT_MS,
            cacheEnabled = false,
        )
        AccessibilityServiceProfile.ACTIVE_FULL -> AccessibilityServiceProfileSpec(
            profile = profile,
            eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or
                AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            includeNotImportantViews = true,
            notificationTimeoutMs = ACTIVE_NOTIFICATION_TIMEOUT_MS,
            cacheEnabled = true,
        )
    }

    fun shouldEnableCache(profile: AccessibilityServiceProfile): Boolean =
        specFor(profile).cacheEnabled

    fun isCacheControlSupported(sdkInt: Int): Boolean =
        sdkInt >= MIN_CACHE_CONTROL_API_LEVEL

    fun shouldResetCacheAfterStandbyInspection(
        currentProfile: AccessibilityServiceProfile,
        desiredProfile: AccessibilityServiceProfile,
    ): Boolean = !shouldEnableCache(currentProfile) || !shouldEnableCache(desiredProfile)

    /**
     * 按档位同步无障碍节点缓存开关（API 33+ 生效，低版本直接跳过返回 null）：
     * - 非 ACTIVE_FULL 档强制 setCacheEnabled(false)，清除 system_server mUsesAccessibilityCache 防止绕过 eventTypes=0；
     * - ACTIVE_FULL 档按需开启 setCacheEnabled(true)。
     */
    fun applyCacheEnabledForProfile(
        profile: AccessibilityServiceProfile,
        sdkInt: Int,
        setCacheEnabled: (Boolean) -> Boolean,
        logInfo: (String) -> Unit = {},
        logWarn: (String) -> Unit = {},
        reason: String = "profile_apply",
    ): Boolean? {
        if (!isCacheControlSupported(sdkInt)) {
            return null
        }
        val desiredEnabled = shouldEnableCache(profile)
        return try {
            val applied = setCacheEnabled(desiredEnabled)
            if (applied) {
                logInfo(
                    "applyAccessibilityCache ok: profile=$profile enabled=$desiredEnabled reason=$reason",
                )
            } else {
                logWarn(
                    "applyAccessibilityCache returned false: profile=$profile enabled=$desiredEnabled reason=$reason",
                )
            }
            applied
        } catch (t: Throwable) {
            logWarn(
                "applyAccessibilityCache failed: profile=$profile enabled=$desiredEnabled reason=$reason " +
                    "error=${t.javaClass.simpleName}:${t.message ?: "unknown"}",
            )
            false
        }
    }

    fun applyFlags(currentFlags: Int, spec: AccessibilityServiceProfileSpec): Int {
        val cleared = (currentFlags and AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS.inv()) or
            BASE_REQUIRED_FLAGS
        return if (spec.includeNotImportantViews) {
            cleared or AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
        } else {
            cleared
        }
    }

    fun onDesiredProfile(
        state: ProfileHysteresisState,
        desired: AccessibilityServiceProfile,
        nowMs: Long,
        downgradeCooldownMs: Long = DEFAULT_DOWNGRADE_COOLDOWN_MS,
    ): Pair<ProfileHysteresisState, ProfileTransitionDecision> {
        val current = state.activeProfile
        if (current == null) {
            val next = ProfileHysteresisState(activeProfile = desired)
            return next to ProfileTransitionDecision(
                activeProfile = desired,
                changed = true,
                upgradedToActiveFull = desired == AccessibilityServiceProfile.ACTIVE_FULL,
            )
        }

        if (desired.level > current.level) {
            val next = ProfileHysteresisState(activeProfile = desired)
            return next to ProfileTransitionDecision(
                activeProfile = desired,
                changed = true,
                upgradedToActiveFull = desired == AccessibilityServiceProfile.ACTIVE_FULL,
            )
        }

        if (desired.level == current.level) {
            val next = ProfileHysteresisState(activeProfile = current)
            return next to ProfileTransitionDecision(
                activeProfile = current,
                changed = false,
                upgradedToActiveFull = false,
            )
        }

        // desired.level < current.level -> 降档迟滞
        val safeCooldownMs = downgradeCooldownMs.coerceAtLeast(0L)
        if (safeCooldownMs == 0L) {
            val next = ProfileHysteresisState(activeProfile = desired)
            return next to ProfileTransitionDecision(
                activeProfile = desired,
                changed = true,
                upgradedToActiveFull = false,
            )
        }

        val deadlineMs = state.pendingDowngradeDeadlineMs ?: (nowMs + safeCooldownMs)
        val remainingMs = deadlineMs - nowMs
        if (remainingMs <= 0L) {
            val next = ProfileHysteresisState(activeProfile = desired)
            return next to ProfileTransitionDecision(
                activeProfile = desired,
                changed = true,
                upgradedToActiveFull = false,
            )
        }

        val next = ProfileHysteresisState(
            activeProfile = current,
            pendingDowngradeTarget = desired,
            pendingDowngradeDeadlineMs = deadlineMs,
        )
        return next to ProfileTransitionDecision(
            activeProfile = current,
            changed = false,
            upgradedToActiveFull = false,
            pendingDowngradeTarget = desired,
            pendingDowngradeDelayMs = remainingMs,
        )
    }

    fun onCooldownElapsed(
        state: ProfileHysteresisState,
        nowMs: Long,
    ): Pair<ProfileHysteresisState, ProfileTransitionDecision> {
        val current = state.activeProfile
        val target = state.pendingDowngradeTarget
        val deadlineMs = state.pendingDowngradeDeadlineMs
        if (current == null || target == null || deadlineMs == null) {
            return state to ProfileTransitionDecision(
                activeProfile = current ?: AccessibilityServiceProfile.IDLE_LIGHT,
                changed = false,
                upgradedToActiveFull = false,
            )
        }

        val remainingMs = deadlineMs - nowMs
        if (remainingMs > 0L) {
            return state to ProfileTransitionDecision(
                activeProfile = current,
                changed = false,
                upgradedToActiveFull = false,
                pendingDowngradeTarget = target,
                pendingDowngradeDelayMs = remainingMs,
            )
        }

        val next = ProfileHysteresisState(activeProfile = target)
        return next to ProfileTransitionDecision(
            activeProfile = target,
            changed = target != current,
            upgradedToActiveFull = false,
        )
    }

    fun onProfileInput(
        state: ActiveFullWatchdogState,
        leaseInput: AccessibilityProfileLeaseInput,
        nowMs: Long,
        downgradeCooldownMs: Long = DEFAULT_DOWNGRADE_COOLDOWN_MS,
        activeFullLeaseTimeoutMs: Long = DEFAULT_ACTIVE_FULL_LEASE_TIMEOUT_MS,
    ): Pair<ActiveFullWatchdogState, ProfileTransitionDecision> {
        val input = leaseInput.input
        val isRenewedByEpoch = input.isUiTaskExecuting &&
            leaseInput.uiTaskLeaseEpoch != state.lastLeaseEpoch &&
            leaseInput.uiTaskLeaseEpoch > 0L
        val isRenewedByRisingEdge = input.isUiTaskExecuting && !state.lastUiTaskExecuting
        val isUiLeaseRenewed = isRenewedByEpoch || isRenewedByRisingEdge

        val stillExpired = when {
            !state.leaseExpired -> false
            !input.isUiTaskExecuting -> false
            isUiLeaseRenewed -> false
            state.expiredLeaseEpoch != null && leaseInput.uiTaskLeaseEpoch != state.expiredLeaseEpoch -> false
            else -> true
        }

        val effectiveUiWork = (input.isUiTaskExecuting && !stillExpired) ||
            input.hasActiveVirtualDisplay ||
            input.hasActiveHandoff

        val desired = resolveDesiredProfile(
            isPaused = input.isPaused,
            followModeState = input.followModeState,
            connectionState = input.connectionState,
            hasActiveTaskOrVirtualDisplay = effectiveUiWork,
        )

        val (nextHysteresis, decision) = onDesiredProfile(
            state = state.hysteresis,
            desired = desired,
            nowMs = nowMs,
            downgradeCooldownMs = downgradeCooldownMs,
        )

        val safeLeaseTimeoutMs = activeFullLeaseTimeoutMs.coerceAtLeast(1L)
        val inActiveFull = nextHysteresis.activeProfile == AccessibilityServiceProfile.ACTIVE_FULL
        val exempt = leaseInput.isExemptFromActiveFullLeaseWatchdog

        val (nextLeaseStartedAtMs, nextLeaseDeadlineMs) = when {
            !inActiveFull -> null to null
            exempt -> null to null
            state.activeFullLeaseDeadlineMs == null || isUiLeaseRenewed -> {
                nowMs to (nowMs + safeLeaseTimeoutMs)
            }
            else -> {
                state.activeFullLeaseStartedAtMs to state.activeFullLeaseDeadlineMs
            }
        }

        val nextState = ActiveFullWatchdogState(
            hysteresis = nextHysteresis,
            activeFullLeaseStartedAtMs = nextLeaseStartedAtMs,
            activeFullLeaseDeadlineMs = nextLeaseDeadlineMs,
            lastLeaseEpoch = leaseInput.uiTaskLeaseEpoch,
            lastUiTaskExecuting = input.isUiTaskExecuting,
            leaseExpired = stillExpired,
            expiredLeaseEpoch = if (stillExpired) state.expiredLeaseEpoch else null,
            lastInput = leaseInput,
        )
        return nextState to decision
    }

    fun onWatchdogOrCooldownElapsed(
        state: ActiveFullWatchdogState,
        nowMs: Long,
    ): Pair<ActiveFullWatchdogState, ProfileTransitionDecision> {
        val current = state.activeProfile
        if (current == null) {
            return state to ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.IDLE_LIGHT,
                changed = false,
                upgradedToActiveFull = false,
            )
        }

        val cooldownDeadline = state.pendingDowngradeDeadlineMs
        val leaseDeadline = state.activeFullLeaseDeadlineMs
        val watchdogDue = current == AccessibilityServiceProfile.ACTIVE_FULL &&
            leaseDeadline != null &&
            nowMs >= leaseDeadline &&
            state.lastInput?.isExemptFromActiveFullLeaseWatchdog != true
        val cooldownDue = cooldownDeadline != null && nowMs >= cooldownDeadline

        if (cooldownDue && (!watchdogDue || cooldownDeadline <= leaseDeadline)) {
            val (nextHysteresis, decision) = onCooldownElapsed(state.hysteresis, nowMs)
            val stillActiveFull = nextHysteresis.activeProfile == AccessibilityServiceProfile.ACTIVE_FULL
            val nextState = state.copy(
                hysteresis = nextHysteresis,
                activeFullLeaseStartedAtMs = if (stillActiveFull) state.activeFullLeaseStartedAtMs else null,
                activeFullLeaseDeadlineMs = if (stillActiveFull) state.activeFullLeaseDeadlineMs else null,
            )
            return nextState to decision
        }

        if (watchdogDue) {
            val lastLeaseInput = state.lastInput
            val targetProfile = if (lastLeaseInput != null) {
                resolveDesiredProfile(
                    isPaused = lastLeaseInput.input.isPaused,
                    followModeState = lastLeaseInput.input.followModeState,
                    connectionState = lastLeaseInput.input.connectionState,
                    hasActiveTaskOrVirtualDisplay = false,
                )
            } else {
                AccessibilityServiceProfile.IDLE_LIGHT
            }
            val elapsedMs = state.activeFullLeaseStartedAtMs?.let { (nowMs - it).coerceAtLeast(0L) }
            val expiredEpoch = lastLeaseInput?.uiTaskLeaseEpoch ?: state.lastLeaseEpoch
            val nextState = state.copy(
                hysteresis = ProfileHysteresisState(activeProfile = targetProfile),
                activeFullLeaseStartedAtMs = null,
                activeFullLeaseDeadlineMs = null,
                leaseExpired = true,
                expiredLeaseEpoch = expiredEpoch,
            )
            val decision = ProfileTransitionDecision(
                activeProfile = targetProfile,
                changed = targetProfile != current,
                upgradedToActiveFull = false,
                forcedByWatchdog = true,
                watchdogReason = WATCHDOG_REASON_LEASE_EXPIRED,
                watchdogElapsedMs = elapsedMs,
                expiredLeaseEpoch = expiredEpoch,
            )
            return nextState to decision
        }

        return state to ProfileTransitionDecision(
            activeProfile = current,
            changed = false,
            upgradedToActiveFull = false,
            pendingDowngradeTarget = state.hysteresis.pendingDowngradeTarget,
            pendingDowngradeDelayMs = cooldownDeadline?.let { (it - nowMs).coerceAtLeast(0L) },
        )
    }

    fun buildLiveProfileSnapshot(
        currentProfile: AccessibilityServiceProfile,
        desiredProfile: AccessibilityServiceProfile,
        liveInfo: AccessibilityServiceInfoFields?,
        cachedSnapshot: AccessibilityProfileRuntimeSnapshot?,
        nowMs: Long = System.currentTimeMillis(),
        cacheEnabled: Boolean? = cachedSnapshot?.cacheEnabled,
    ): AccessibilityProfileRuntimeSnapshot {
        val desiredSpec = specFor(desiredProfile)
        if (liveInfo != null) {
            val expectedFlags = applyFlags(liveInfo.flags, desiredSpec)
            val verified = currentProfile == desiredProfile &&
                liveInfo.eventTypes == desiredSpec.eventTypes &&
                liveInfo.flags == expectedFlags &&
                liveInfo.notificationTimeoutMs == desiredSpec.notificationTimeoutMs
            return AccessibilityProfileRuntimeSnapshot(
                profile = currentProfile,
                expectedEventTypes = desiredSpec.eventTypes,
                expectedFlags = expectedFlags,
                expectedNotificationTimeoutMs = desiredSpec.notificationTimeoutMs,
                effectiveEventTypes = liveInfo.eventTypes,
                effectiveFlags = liveInfo.flags,
                effectiveNotificationTimeoutMs = liveInfo.notificationTimeoutMs,
                verified = verified,
                updatedAtMs = cachedSnapshot?.updatedAtMs ?: nowMs,
                desiredProfile = desiredProfile,
                cacheEnabled = cacheEnabled,
            )
        }
        return AccessibilityProfileRuntimeSnapshot(
            profile = currentProfile,
            expectedEventTypes = desiredSpec.eventTypes,
            expectedFlags = applyFlags(0, desiredSpec),
            expectedNotificationTimeoutMs = desiredSpec.notificationTimeoutMs,
            effectiveEventTypes = cachedSnapshot?.effectiveEventTypes,
            effectiveFlags = cachedSnapshot?.effectiveFlags,
            effectiveNotificationTimeoutMs = cachedSnapshot?.effectiveNotificationTimeoutMs,
            verified = false,
            updatedAtMs = cachedSnapshot?.updatedAtMs ?: nowMs,
            desiredProfile = desiredProfile,
            cacheEnabled = cacheEnabled,
        )
    }

    fun applyTransitionToSnapshotRegistry(
        previousProfile: AccessibilityServiceProfile?,
        decision: ProfileTransitionDecision,
        snapshotRegistry: UiSnapshotRegistry,
    ): Boolean {
        val shouldClear = decision.upgradedToActiveFull ||
            (previousProfile != AccessibilityServiceProfile.ACTIVE_FULL &&
                decision.activeProfile == AccessibilityServiceProfile.ACTIVE_FULL)
        if (shouldClear) {
            snapshotRegistry.clearAll()
        }
        return shouldClear
    }

    fun applyProfileToServiceInfo(
        previousProfile: AccessibilityServiceProfile?,
        targetProfile: AccessibilityServiceProfile,
        readServiceInfo: () -> AccessibilityServiceInfoFields?,
        writeServiceInfo: (AccessibilityServiceInfoFields) -> Unit,
        logInfo: (String) -> Unit = {},
        logWarn: (String) -> Unit = {},
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): AccessibilityProfileRuntimeSnapshot {
        val spec = specFor(targetProfile)
        val nowMs = nowMsProvider()
        val current = try {
            readServiceInfo()
        } catch (t: Throwable) {
            logWarn(
                "applyAccessibilityProfile read failed: $previousProfile->$targetProfile " +
                    "error=${t.javaClass.simpleName}:${t.message ?: "unknown"}",
            )
            return AccessibilityProfileRuntimeSnapshot(
                profile = targetProfile,
                expectedEventTypes = spec.eventTypes,
                expectedFlags = applyFlags(0, spec),
                expectedNotificationTimeoutMs = spec.notificationTimeoutMs,
                effectiveEventTypes = null,
                effectiveFlags = null,
                effectiveNotificationTimeoutMs = null,
                verified = false,
                updatedAtMs = nowMs,
            )
        }

        if (current == null) {
            logWarn("applyAccessibilityProfile skipped: $previousProfile->$targetProfile serviceInfo=null")
            return AccessibilityProfileRuntimeSnapshot(
                profile = targetProfile,
                expectedEventTypes = spec.eventTypes,
                expectedFlags = applyFlags(0, spec),
                expectedNotificationTimeoutMs = spec.notificationTimeoutMs,
                effectiveEventTypes = null,
                effectiveFlags = null,
                effectiveNotificationTimeoutMs = null,
                verified = false,
                updatedAtMs = nowMs,
            )
        }

        val expectedFlags = applyFlags(current.flags, spec)
        val expectedFields = AccessibilityServiceInfoFields(
            eventTypes = spec.eventTypes,
            flags = expectedFlags,
            notificationTimeoutMs = spec.notificationTimeoutMs,
        )
        val needsWrite = current != expectedFields
        val appliedFields = if (needsWrite) {
            try {
                writeServiceInfo(expectedFields)
                readServiceInfo()
            } catch (t: Throwable) {
                logWarn(
                    "applyAccessibilityProfile write/readback failed: $previousProfile->$targetProfile " +
                        "error=${t.javaClass.simpleName}:${t.message ?: "unknown"}",
                )
                return AccessibilityProfileRuntimeSnapshot(
                    profile = targetProfile,
                    expectedEventTypes = expectedFields.eventTypes,
                    expectedFlags = expectedFields.flags,
                    expectedNotificationTimeoutMs = expectedFields.notificationTimeoutMs,
                    effectiveEventTypes = null,
                    effectiveFlags = null,
                    effectiveNotificationTimeoutMs = null,
                    verified = false,
                    updatedAtMs = nowMs,
                )
            }
        } else {
            current
        }

        val verified = appliedFields == expectedFields
        val effectiveEventTypes = appliedFields?.eventTypes
        val effectiveFlags = appliedFields?.flags
        val effectiveTimeoutMs = appliedFields?.notificationTimeoutMs
        if (verified) {
            logInfo(
                "applyAccessibilityProfile ok: $previousProfile->$targetProfile " +
                    "wrote=$needsWrite eventTypes=${formatHex(effectiveEventTypes)} " +
                    "flags=${formatHex(effectiveFlags)} timeoutMs=$effectiveTimeoutMs",
            )
        } else {
            logWarn(
                "applyAccessibilityProfile verify mismatch: $previousProfile->$targetProfile " +
                    "wrote=$needsWrite expected(eventTypes=${formatHex(expectedFields.eventTypes)}," +
                    "flags=${formatHex(expectedFields.flags)},timeoutMs=${expectedFields.notificationTimeoutMs}) " +
                    "actual(eventTypes=${formatHex(effectiveEventTypes)},flags=${formatHex(effectiveFlags)}," +
                    "timeoutMs=$effectiveTimeoutMs)",
            )
        }

        return AccessibilityProfileRuntimeSnapshot(
            profile = targetProfile,
            expectedEventTypes = expectedFields.eventTypes,
            expectedFlags = expectedFields.flags,
            expectedNotificationTimeoutMs = expectedFields.notificationTimeoutMs,
            effectiveEventTypes = effectiveEventTypes,
            effectiveFlags = effectiveFlags,
            effectiveNotificationTimeoutMs = effectiveTimeoutMs,
            verified = verified,
            updatedAtMs = nowMs,
        )
    }

    private fun formatHex(value: Int?): String =
        value?.let { "0x${Integer.toHexString(it)}" } ?: "null"

    fun observeDesiredProfiles(
        isPaused: StateFlow<Boolean> = ExecutorRuntimeState.isPaused,
        followModeState: StateFlow<FollowModeState> = ExecutorRuntimeState.followModeState,
        connectionState: StateFlow<ConnectionState> = ExecutorRuntimeState.connectionState,
        isUiTaskExecuting: StateFlow<Boolean> = ExecutorRuntimeState.isUiTaskExecuting,
        activeVirtualDisplayIds: StateFlow<Set<Int>> = ExecutorRuntimeState.activeVirtualDisplayIds,
        activeHandoff: StateFlow<ActiveHandoffState?> = ExecutorRuntimeState.activeHandoff,
    ): Flow<AccessibilityServiceProfile> {
        val activeUiWorkFlow = combine(
            isUiTaskExecuting,
            activeVirtualDisplayIds,
            activeHandoff,
        ) { uiTaskExecuting, virtualDisplays, handoff ->
            uiTaskExecuting || virtualDisplays.isNotEmpty() || handoff != null
        }
        return combine(
            isPaused,
            followModeState,
            connectionState,
            activeUiWorkFlow,
        ) { paused, follow, conn, hasActiveUiWork ->
            resolveDesiredProfile(
                isPaused = paused,
                followModeState = follow,
                connectionState = conn,
                hasActiveTaskOrVirtualDisplay = hasActiveUiWork,
            )
        }.distinctUntilChanged()
    }

    private data class WorkSignals(
        val isUiTaskExecuting: Boolean,
        val hasActiveVirtualDisplay: Boolean,
        val hasActiveHandoff: Boolean,
        val uiTaskLeaseEpoch: Long,
    )

    fun observeProfileInputs(
        isPaused: StateFlow<Boolean> = ExecutorRuntimeState.isPaused,
        followModeState: StateFlow<FollowModeState> = ExecutorRuntimeState.followModeState,
        connectionState: StateFlow<ConnectionState> = ExecutorRuntimeState.connectionState,
        isUiTaskExecuting: StateFlow<Boolean> = ExecutorRuntimeState.isUiTaskExecuting,
        activeVirtualDisplayIds: StateFlow<Set<Int>> = ExecutorRuntimeState.activeVirtualDisplayIds,
        activeHandoff: StateFlow<ActiveHandoffState?> = ExecutorRuntimeState.activeHandoff,
        uiTaskLeaseEpoch: StateFlow<Long> = ExecutorRuntimeState.uiTaskLeaseEpoch,
    ): Flow<AccessibilityProfileLeaseInput> {
        val workFlow = combine(
            isUiTaskExecuting,
            activeVirtualDisplayIds,
            activeHandoff,
            uiTaskLeaseEpoch,
        ) { uiTaskExecuting, virtualDisplays, handoff, leaseEpoch ->
            WorkSignals(
                isUiTaskExecuting = uiTaskExecuting,
                hasActiveVirtualDisplay = virtualDisplays.isNotEmpty(),
                hasActiveHandoff = handoff != null,
                uiTaskLeaseEpoch = leaseEpoch,
            )
        }
        return combine(
            isPaused,
            followModeState,
            connectionState,
            workFlow,
        ) { paused, follow, conn, work ->
            AccessibilityProfileLeaseInput(
                input = AccessibilityServiceProfileInput(
                    isPaused = paused,
                    followModeState = follow,
                    connectionState = conn,
                    isUiTaskExecuting = work.isUiTaskExecuting,
                    hasActiveVirtualDisplay = work.hasActiveVirtualDisplay,
                    hasActiveHandoff = work.hasActiveHandoff,
                ),
                uiTaskLeaseEpoch = work.uiTaskLeaseEpoch,
            )
        }.distinctUntilChanged()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeEffectiveProfilesWithWatchdog(
        profileInputs: Flow<AccessibilityProfileLeaseInput>,
        downgradeCooldownMs: Long = DEFAULT_DOWNGRADE_COOLDOWN_MS,
        activeFullLeaseTimeoutMs: Long = DEFAULT_ACTIVE_FULL_LEASE_TIMEOUT_MS,
        monotonicNowMsProvider: () -> Long = { System.nanoTime() / 1_000_000L },
    ): Flow<ProfileTransitionDecision> = flow {
        var state = ActiveFullWatchdogState()
        emitAll(
            profileInputs.distinctUntilChanged().transformLatest { leaseInput ->
                val (nextState, decision) = onProfileInput(
                    state = state,
                    leaseInput = leaseInput,
                    nowMs = monotonicNowMsProvider(),
                    downgradeCooldownMs = downgradeCooldownMs,
                    activeFullLeaseTimeoutMs = activeFullLeaseTimeoutMs,
                )
                state = nextState
                if (decision.changed) {
                    emit(decision)
                }
                while (true) {
                    val nextDeadline = state.nextDeadlineMs() ?: break
                    val remaining = nextDeadline - monotonicNowMsProvider()
                    if (remaining > 0L) {
                        delay(remaining)
                    }
                    val now = monotonicNowMsProvider()
                    val (appliedState, appliedDecision) = onWatchdogOrCooldownElapsed(
                        state = state,
                        nowMs = now,
                    )
                    val stalled = appliedState == state && !appliedDecision.changed && now >= nextDeadline
                    state = appliedState
                    if (appliedDecision.changed) {
                        emit(appliedDecision)
                    }
                    if (stalled) {
                        break
                    }
                }
            },
        )
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeEffectiveProfiles(
        desiredProfiles: Flow<AccessibilityServiceProfile>,
        downgradeCooldownMs: Long = DEFAULT_DOWNGRADE_COOLDOWN_MS,
        monotonicNowMsProvider: () -> Long = { System.nanoTime() / 1_000_000L },
    ): Flow<ProfileTransitionDecision> = flow {
        var state = ProfileHysteresisState()
        emitAll(
            desiredProfiles.distinctUntilChanged().transformLatest { desired ->
                val (nextState, decision) = onDesiredProfile(
                    state = state,
                    desired = desired,
                    nowMs = monotonicNowMsProvider(),
                    downgradeCooldownMs = downgradeCooldownMs,
                )
                state = nextState
                if (decision.changed) {
                    emit(decision)
                }
                while (state.pendingDowngradeDeadlineMs != null) {
                    val remaining = (state.pendingDowngradeDeadlineMs ?: break) - monotonicNowMsProvider()
                    if (remaining > 0L) {
                        delay(remaining)
                    }
                    val (appliedState, appliedDecision) = onCooldownElapsed(
                        state = state,
                        nowMs = monotonicNowMsProvider(),
                    )
                    state = appliedState
                    if (appliedDecision.changed) {
                        emit(appliedDecision)
                    }
                }
            },
        )
    }
}

/**
 * 纯 JVM 可测试的无障碍档位运行控制器：
 * - 分离记录 currentProfile（已确认生效档位）与 desiredProfile（目标档位）；
 * - applyAccessibilityProfile 失败时延迟重试最多 3 次；
 * - profileObserver collect 逐条 try/catch 容错，异常仅记录日志不终止监听；
 * - verified 严格以 desiredProfile 为基准校验实时 serviceInfo。
 */
class AccessibilityProfileRuntimeController(
    initialCurrentProfile: AccessibilityServiceProfile = AccessibilityServiceProfile.IDLE_LIGHT,
    initialDesiredProfile: AccessibilityServiceProfile = initialCurrentProfile,
    private val readServiceInfo: () -> AccessibilityServiceInfoFields?,
    private val writeServiceInfo: (AccessibilityServiceInfoFields) -> Unit,
    private val onTransitionToSnapshotRegistry: (AccessibilityServiceProfile?, ProfileTransitionDecision) -> Unit = { _, _ -> },
    private val onSnapshotUpdated: (AccessibilityProfileRuntimeSnapshot) -> Unit = {},
    private val onWatchdogForceDowngrade: (ProfileTransitionDecision) -> Unit = {},
    private val logInfo: (String) -> Unit = {},
    private val logWarn: (String) -> Unit = {},
    private val logError: (String, Throwable?) -> Unit = { _, _ -> },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val retryDelaysMs: List<Long> = AccessibilityServiceProfilePolicy.DEFAULT_APPLY_RETRY_DELAYS_MS,
    private val delayFn: suspend (Long) -> Unit = { ms -> delay(ms) },
    private val sdkIntProvider: () -> Int = { Build.VERSION.SDK_INT },
    private val setCacheEnabled: ((Boolean) -> Boolean)? = null,
    private val readCacheEnabled: (() -> Boolean?)? = null,
) {
    @Volatile
    var currentProfile: AccessibilityServiceProfile = initialCurrentProfile
        private set

    @Volatile
    var desiredProfile: AccessibilityServiceProfile = initialDesiredProfile
        private set

    @Volatile
    var lastSnapshot: AccessibilityProfileRuntimeSnapshot? = null
        private set

    private val applyMutex = Mutex()

    suspend fun ensureActiveFullNow(): AccessibilityProfileRuntimeSnapshot {
        val current = lastSnapshot
        val liveCacheEnabled = readCacheEnabled?.let { reader -> runCatching(reader).getOrNull() }
        if (currentProfile == AccessibilityServiceProfile.ACTIVE_FULL &&
            current?.verified == true &&
            liveCacheEnabled != false
        ) {
            return current
        }
        return applyDecision(
            ProfileTransitionDecision(
                activeProfile = AccessibilityServiceProfile.ACTIVE_FULL,
                changed = currentProfile != AccessibilityServiceProfile.ACTIVE_FULL,
                upgradedToActiveFull = currentProfile != AccessibilityServiceProfile.ACTIVE_FULL,
            ),
        )
    }

    suspend fun collectTransitions(
        transitions: Flow<ProfileTransitionDecision>,
        onDecision: suspend (ProfileTransitionDecision) -> Unit = { decision -> applyDecision(decision) },
    ) {
        transitions.collect { decision ->
            try {
                onDecision(decision)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                logError(
                    "profileObserver collect error on target=${decision.activeProfile}: " +
                        "${t.javaClass.simpleName}:${t.message ?: "unknown"}",
                    t,
                )
            }
        }
    }

    suspend fun applyDecision(decision: ProfileTransitionDecision): AccessibilityProfileRuntimeSnapshot =
        applyMutex.withLock {
            applyDecisionLocked(decision)
        }

    private suspend fun applyDecisionLocked(decision: ProfileTransitionDecision): AccessibilityProfileRuntimeSnapshot {
        val previousProfile = currentProfile
        val targetProfile = decision.activeProfile
        desiredProfile = targetProfile

        if (decision.forcedByWatchdog) {
            try {
                onWatchdogForceDowngrade(decision)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                logError(
                    "onWatchdogForceDowngrade hook failed for target=$targetProfile: " +
                        "${t.javaClass.simpleName}:${t.message ?: "unknown"}",
                    t,
                )
            }
        }

        onTransitionToSnapshotRegistry(previousProfile, decision)

        val maxRetries = retryDelaysMs.size.coerceAtMost(AccessibilityServiceProfilePolicy.MAX_APPLY_RETRIES)
        var lastAttempt: AccessibilityProfileRuntimeSnapshot? = null
        var earlyCacheEnabled = false
        for (attempt in 0..maxRetries) {
            if (attempt > 0) {
                val backoffMs = retryDelaysMs[attempt - 1].coerceAtLeast(0L)
                logWarn(
                    "applyAccessibilityProfile retry $attempt/$maxRetries after ${backoffMs}ms: " +
                        "$previousProfile->$targetProfile",
                )
                if (backoffMs > 0L) {
                    delayFn(backoffMs)
                }
            }
            val attemptSnapshot = AccessibilityServiceProfilePolicy.applyProfileToServiceInfo(
                previousProfile = previousProfile,
                targetProfile = targetProfile,
                readServiceInfo = readServiceInfo,
                writeServiceInfo = writeServiceInfo,
                logInfo = logInfo,
                logWarn = logWarn,
                nowMsProvider = nowMsProvider,
            )
            lastAttempt = attemptSnapshot
            if (attemptSnapshot.verified) {
                currentProfile = targetProfile
                val cacheApplied = setCacheEnabled?.let { setter ->
                    AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
                        profile = targetProfile,
                        sdkInt = sdkIntProvider(),
                        setCacheEnabled = setter,
                        logInfo = logInfo,
                        logWarn = logWarn,
                        reason = "profile_transition:$previousProfile->$targetProfile",
                    )
                }
                val effectiveCacheEnabled = readCacheEnabled?.let { reader ->
                    runCatching(reader).getOrNull()
                } ?: if (cacheApplied == true) {
                    AccessibilityServiceProfilePolicy.shouldEnableCache(targetProfile)
                } else {
                    null
                }
                val confirmed = attemptSnapshot.copy(
                    profile = targetProfile,
                    desiredProfile = targetProfile,
                    verified = true,
                    cacheEnabled = effectiveCacheEnabled,
                )
                lastSnapshot = confirmed
                onSnapshotUpdated(confirmed)
                return confirmed
            }
            if (attempt == 0 &&
                setCacheEnabled != null &&
                AccessibilityServiceProfilePolicy.shouldEnableCache(targetProfile)
            ) {
                // 升档至 ACTIVE_FULL 时即使 OEM 回读标志位暂未完全一致，也立即开启缓存，防止读树在重试期间以 cache=false 退化
                AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
                    profile = targetProfile,
                    sdkInt = sdkIntProvider(),
                    setCacheEnabled = setCacheEnabled,
                    logInfo = logInfo,
                    logWarn = logWarn,
                    reason = "profile_upgrade_early_enable:$previousProfile->$targetProfile",
                )
                earlyCacheEnabled = true
            }
        }

        if (setCacheEnabled != null &&
            (!earlyCacheEnabled || readCacheEnabled?.let { reader -> runCatching(reader).getOrNull() } == false)
        ) {
            val cacheReason = if (AccessibilityServiceProfilePolicy.shouldEnableCache(targetProfile)) {
                "profile_retry_exhausted_enable:$previousProfile->$targetProfile"
            } else {
                "profile_retry_exhausted_disable:$previousProfile->$targetProfile"
            }
            AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
                profile = targetProfile,
                sdkInt = sdkIntProvider(),
                setCacheEnabled = setCacheEnabled,
                logInfo = logInfo,
                logWarn = logWarn,
                reason = cacheReason,
            )
        }
        val liveCacheEnabled = readCacheEnabled?.let { reader -> runCatching(reader).getOrNull() }
        val failedBase = lastAttempt ?: AccessibilityServiceProfilePolicy.buildLiveProfileSnapshot(
            currentProfile = previousProfile,
            desiredProfile = targetProfile,
            liveInfo = null,
            cachedSnapshot = lastSnapshot,
            nowMs = nowMsProvider(),
            cacheEnabled = liveCacheEnabled,
        )
        val failedSnapshot = failedBase.copy(
            profile = currentProfile,
            desiredProfile = targetProfile,
            verified = false,
            cacheEnabled = liveCacheEnabled ?: failedBase.cacheEnabled,
        )
        lastSnapshot = failedSnapshot
        onSnapshotUpdated(failedSnapshot)
        logWarn(
            "applyAccessibilityProfile exhausted retries ($maxRetries): " +
                "current=$currentProfile desired=$desiredProfile verified=false",
        )
        return failedSnapshot
    }

    fun readLiveSnapshot(
        desiredOverride: AccessibilityServiceProfile? = null,
    ): AccessibilityProfileRuntimeSnapshot {
        val effectiveDesired = desiredOverride ?: desiredProfile
        val liveInfo = runCatching { readServiceInfo() }.getOrNull()
        val liveCacheEnabled = readCacheEnabled?.let { reader -> runCatching(reader).getOrNull() }
        return AccessibilityServiceProfilePolicy.buildLiveProfileSnapshot(
            currentProfile = currentProfile,
            desiredProfile = effectiveDesired,
            liveInfo = liveInfo,
            cachedSnapshot = lastSnapshot,
            nowMs = nowMsProvider(),
            cacheEnabled = liveCacheEnabled ?: lastSnapshot?.cacheEnabled,
        )
    }
}
