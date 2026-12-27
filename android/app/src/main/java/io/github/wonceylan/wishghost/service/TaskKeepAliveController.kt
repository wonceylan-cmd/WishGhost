package io.github.wonceylan.wishghost.service

import android.content.Context
import android.os.PowerManager
import io.github.wonceylan.wishghost.executor.TaskWakeLockManager
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * 底层 WakeLock 租约操作抽象，便于 JVM 单元测试验证持有/释放/超时防泄漏。
 */
interface WakeLockLeaseBackend {
    fun acquire(timeoutMs: Long)
    fun release()
    fun isHeld(): Boolean
}

/**
 * Android PowerManager.PARTIAL_WAKE_LOCK 实现。
 */
class AndroidWakeLockLeaseBackend(
    context: Context,
    tag: String = WAKELOCK_TAG,
) : WakeLockLeaseBackend {

    private val powerManager =
        context.applicationContext.getSystemService(Context.POWER_SERVICE) as PowerManager
    private val wakeLock: PowerManager.WakeLock =
        powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, tag).apply {
            setReferenceCounted(false)
        }

    override fun acquire(timeoutMs: Long) {
        wakeLock.acquire(timeoutMs)
    }

    override fun release() {
        if (wakeLock.isHeld) {
            runCatching { wakeLock.release() }
        }
    }

    override fun isHeld(): Boolean = wakeLock.isHeld

    companion object {
        const val WAKELOCK_TAG = "MuseExecutor:KeepAliveWakeLock"
    }
}

data class KeepAliveSnapshot(
    val isActive: Boolean = false,
    val activeTaskCount: Int = 0,
    val activeVirtualDisplayIds: Set<Int> = emptySet(),
) {
    val hasActiveVirtualDisplay: Boolean
        get() = activeVirtualDisplayIds.isNotEmpty()
}

/**
 * 统一任务与虚拟屏保活控制器：
 * 1. 虚拟屏活跃期间持有 PARTIAL_WAKE_LOCK（单次租约上限 10 分钟），每 5 分钟心跳自动续期直到全部虚拟屏销毁（虚拟屏保活语义不变）；
 * 2. 仅任务保活（无活跃虚拟屏）施加 10 分钟绝对上限，到期强制释放 PARTIAL_WAKE_LOCK 并写入超时审计，防止阻塞任务永久锁住保活；
 * 3. 活跃状态全部结束时立即释放，并在保活由无到有 / 由有到无时写入审计日志（keepalive.start / keepalive.end）；
 * 4. 活跃标记已消失但保活锁仍未释放时，防泄漏定时器兜底强制释放。
 */
class TaskKeepAliveController(
    private val wakeLockBackend: WakeLockLeaseBackend,
    private val auditLogger: (action: String, resultCode: String, summary: String) -> Unit = { _, _, _ -> },
    private val onStateChanged: (KeepAliveSnapshot) -> Unit = {},
    private val maxWakeLockMs: Long = TaskWakeLockManager.MAX_WAKELOCK_MS,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val scope: CoroutineScope? = null,
    private val renewIntervalMs: Long = DEFAULT_RENEW_INTERVAL_MS,
    private val maxTaskOnlyKeepAliveMs: Long = maxWakeLockMs.coerceAtMost(TASK_ONLY_ABSOLUTE_MAX_MS),
) : TaskWakeLockManager {

    private val lock = Any()
    private val effectiveMaxTaskOnlyKeepAliveMs: Long =
        maxTaskOnlyKeepAliveMs.coerceIn(1L, TASK_ONLY_ABSOLUTE_MAX_MS)
    private var activeTaskCount: Int = 0
    private val activeVirtualDisplayIds = linkedSetOf<Int>()
    private var keepAliveActive: Boolean = false
    private var keepAliveStartedAtMs: Long = 0L
    private var taskOnlyStartedAtMs: Long = 0L
    private var leakGuardEnforcesTaskOnlyCap: Boolean = false
    private var currentLeaseTimeoutMs: Long = 0L
    private var renewalCount: Int = 0
    private var leaseGeneration: Long = 0L
    private var leakGuardJob: Job? = null
    private var heartbeatJob: Job? = null

    override fun <T> withTaskWakeLock(maxDurationMs: Long, block: () -> T): T {
        onTaskStarted(maxDurationMs)
        return try {
            block()
        } finally {
            onTaskFinished()
        }
    }

    override suspend fun <T> withTaskWakeLockSuspend(
        maxDurationMs: Long,
        block: suspend () -> T,
    ): T {
        onTaskStarted(maxDurationMs)
        return try {
            block()
        } finally {
            onTaskFinished()
        }
    }

    fun onTaskStarted(maxDurationMs: Long = maxWakeLockMs) {
        val safeMinMs = minOf(MIN_WAKELOCK_MS, maxWakeLockMs).coerceAtLeast(1L)
        val safeTimeoutMs = maxDurationMs.coerceIn(safeMinMs, maxWakeLockMs.coerceAtLeast(1L))
        val transition: TransitionResult
        synchronized(lock) {
            activeTaskCount++
            val wasActive = keepAliveActive
            keepAliveActive = true
            val nowMs = nowMsProvider()
            if (!wasActive) {
                keepAliveStartedAtMs = nowMs
                renewalCount = 0
                currentLeaseTimeoutMs = safeTimeoutMs
            } else {
                currentLeaseTimeoutMs = maxOf(currentLeaseTimeoutMs, safeTimeoutMs)
            }
            if (activeVirtualDisplayIds.isEmpty() && taskOnlyStartedAtMs == 0L) {
                taskOnlyStartedAtMs = nowMs
            }
            val effectiveLeaseMs = acquireAndScheduleLocked(currentLeaseTimeoutMs.coerceAtLeast(1L))
            transition = TransitionResult(
                snapshot = currentSnapshotLocked(),
                auditAction = if (!wasActive) ACTION_KEEPALIVE_START else null,
                auditCode = ErrorCodes.OK,
                auditSummary = if (!wasActive) {
                    "开启任务保活：持有 PARTIAL_WAKE_LOCK（原因：任务执行，单次租约 ${effectiveLeaseMs / 1000L}s，仅任务绝对上限 ${effectiveMaxTaskOnlyKeepAliveMs / 1000L}s）"
                } else {
                    null
                },
            )
        }
        dispatchTransition(transition)
    }

    fun onTaskFinished() {
        val transition: TransitionResult
        synchronized(lock) {
            if (activeTaskCount > 0) {
                activeTaskCount--
            }
            if (activeTaskCount == 0) {
                taskOnlyStartedAtMs = 0L
                leakGuardEnforcesTaskOnlyCap = false
            }
            transition = evaluateReleaseWhenIdleLocked { durationSec ->
                "结束任务保活：已释放 PARTIAL_WAKE_LOCK（原因：任务执行结束且无活跃虚拟屏，保活时长 ${durationSec}s）"
            }
        }
        dispatchTransition(transition)
    }

    fun onVirtualDisplayCreated(displayId: Int) {
        if (displayId <= 0) return
        val safeTimeoutMs = maxWakeLockMs.coerceAtLeast(1L)
        val transition: TransitionResult
        synchronized(lock) {
            activeVirtualDisplayIds.add(displayId)
            taskOnlyStartedAtMs = 0L
            leakGuardEnforcesTaskOnlyCap = false
            val wasActive = keepAliveActive
            keepAliveActive = true
            if (!wasActive) {
                keepAliveStartedAtMs = nowMsProvider()
                renewalCount = 0
                currentLeaseTimeoutMs = safeTimeoutMs
            } else {
                currentLeaseTimeoutMs = maxOf(currentLeaseTimeoutMs, safeTimeoutMs)
            }
            val leaseTimeoutMs = acquireAndScheduleLocked(currentLeaseTimeoutMs.coerceAtLeast(1L))
            transition = TransitionResult(
                snapshot = currentSnapshotLocked(),
                auditAction = if (!wasActive) ACTION_KEEPALIVE_START else null,
                auditCode = ErrorCodes.OK,
                auditSummary = if (!wasActive) {
                    "开启任务保活：持有 PARTIAL_WAKE_LOCK（原因：虚拟屏创建 display_id=$displayId，单次租约 ${leaseTimeoutMs / 1000L}s，心跳续期 ${effectiveRenewIntervalLocked(leaseTimeoutMs) / 1000L}s）"
                } else {
                    null
                },
            )
        }
        dispatchTransition(transition)
    }

    fun onVirtualDisplayDestroyed(displayId: Int) {
        if (displayId <= 0) return
        val transition: TransitionResult?
        synchronized(lock) {
            val removed = activeVirtualDisplayIds.remove(displayId)
            val shouldAttemptRelease = keepAliveActive && !hasActiveMarkersLocked()
            if (removed && keepAliveActive && activeVirtualDisplayIds.isEmpty() && activeTaskCount > 0) {
                // 虚拟屏全部销毁但仍有任务在执行：切换为仅任务保活模式，开始 10 分钟绝对上限倒计时
                taskOnlyStartedAtMs = nowMsProvider()
                acquireAndScheduleLocked(resolveLeaseTimeoutMsLocked())
                transition = TransitionResult(
                    snapshot = currentSnapshotLocked(),
                    auditAction = null,
                    auditCode = ErrorCodes.OK,
                    auditSummary = null,
                )
            } else {
                transition = if (!removed && !shouldAttemptRelease) {
                    null
                } else {
                    evaluateReleaseWhenIdleLocked { durationSec ->
                        "结束任务保活：已释放 PARTIAL_WAKE_LOCK（原因：虚拟屏销毁 display_id=$displayId 且无任务执行，保活时长 ${durationSec}s）"
                    }
                }
            }
        }
        if (transition != null) {
            dispatchTransition(transition)
        }
    }

    fun clearVirtualDisplays(reason: String) {
        val transition: TransitionResult?
        synchronized(lock) {
            if (activeVirtualDisplayIds.isEmpty()) {
                transition = null
            } else {
                val cleared = activeVirtualDisplayIds.toList()
                activeVirtualDisplayIds.clear()
                if (keepAliveActive && activeTaskCount > 0) {
                    taskOnlyStartedAtMs = nowMsProvider()
                    acquireAndScheduleLocked(resolveLeaseTimeoutMsLocked())
                    transition = TransitionResult(
                        snapshot = currentSnapshotLocked(),
                        auditAction = null,
                        auditCode = ErrorCodes.OK,
                        auditSummary = null,
                    )
                } else {
                    transition = evaluateReleaseWhenIdleLocked { durationSec ->
                        "结束任务保活：已释放 PARTIAL_WAKE_LOCK（原因：$reason, displays=$cleared，保活时长 ${durationSec}s）"
                    }
                }
            }
        }
        if (transition != null) {
            dispatchTransition(transition)
        }
    }

    fun forceReleaseAll(reason: String) {
        val transition: TransitionResult?
        synchronized(lock) {
            val wasActive = keepAliveActive
            val hadDisplays = activeVirtualDisplayIds.isNotEmpty()
            val held = wakeLockBackend.isHeld()
            if (!wasActive && !hadDisplays && activeTaskCount == 0 && !held) {
                transition = null
            } else {
                val durationSec = if (wasActive) computeDurationSecLocked() else 0L
                activeTaskCount = 0
                activeVirtualDisplayIds.clear()
                resetKeepAliveStateLocked()
                wakeLockBackend.release()
                transition = TransitionResult(
                    snapshot = currentSnapshotLocked(),
                    auditAction = if (wasActive) ACTION_KEEPALIVE_END else null,
                    auditCode = ErrorCodes.OK,
                    auditSummary = if (wasActive) {
                        "结束任务保活：已释放 PARTIAL_WAKE_LOCK（原因：$reason，保活时长 ${durationSec}s）"
                    } else {
                        null
                    },
                )
            }
        }
        if (transition != null) {
            dispatchTransition(transition)
        }
    }

    fun onHeartbeatTick(expectedGeneration: Long) {
        val transition: TransitionResult?
        synchronized(lock) {
            if (leaseGeneration != expectedGeneration) {
                transition = null
            } else if (!keepAliveActive && !wakeLockBackend.isHeld()) {
                transition = null
            } else if (activeVirtualDisplayIds.isNotEmpty()) {
                // 虚拟屏活跃：保持无限心跳续期语义不变
                renewLeaseLocked()
                transition = null
            } else if (activeTaskCount > 0) {
                // 仅任务保活：严守 10 分钟绝对上限，超时立即强制释放
                val remainingBudget = remainingTaskOnlyBudgetMsLocked()
                if (remainingBudget <= 0L) {
                    transition = forceReleaseTaskOnlyCapLocked()
                } else {
                    renewTaskOnlyLeaseLocked(remainingBudget)
                    transition = null
                }
            } else {
                // 活跃标记已消失但锁尚未释放：停止续期，交由防泄漏定时器兜底释放
                heartbeatJob = null
                transition = null
            }
        }
        if (transition != null) {
            dispatchTransition(transition)
        }
    }

    fun onLeakGuardTimeout(expectedGeneration: Long) {
        val transition: TransitionResult?
        synchronized(lock) {
            if (leaseGeneration != expectedGeneration) {
                transition = null
            } else if (!keepAliveActive && !wakeLockBackend.isHeld()) {
                transition = null
            } else if (activeVirtualDisplayIds.isNotEmpty()) {
                // 虚拟屏仍活跃，禁止误释放；续期保活锁与防泄漏定时器（语义不变）
                renewLeaseLocked()
                transition = null
            } else if (activeTaskCount > 0) {
                // 仅任务保活达到 10 分钟绝对上限：强制释放，防止阻塞任务永久持有保活锁
                val remainingBudget = remainingTaskOnlyBudgetMsLocked()
                if (leakGuardEnforcesTaskOnlyCap || remainingBudget <= 0L) {
                    transition = forceReleaseTaskOnlyCapLocked()
                } else {
                    renewTaskOnlyLeaseLocked(remainingBudget)
                    transition = null
                }
            } else {
                val durationSec = if (keepAliveActive) computeDurationSecLocked() else 0L
                val leaseSec = resolveLeaseTimeoutMsLocked() / 1000L
                val prevTasks = activeTaskCount
                val prevDisplays = activeVirtualDisplayIds.toList()
                activeTaskCount = 0
                activeVirtualDisplayIds.clear()
                resetKeepAliveStateLocked()
                wakeLockBackend.release()
                transition = TransitionResult(
                    snapshot = currentSnapshotLocked(),
                    auditAction = ACTION_KEEPALIVE_END,
                    auditCode = ErrorCodes.ERR_RELAY_TIMEOUT,
                    auditSummary = "结束任务保活：活跃标记消失且未释放，触发 ${leaseSec}s 防泄漏强制释放 PARTIAL_WAKE_LOCK（tasks=$prevTasks, displays=$prevDisplays, 保活时长 ${durationSec}s）",
                )
            }
        }
        if (transition != null) {
            dispatchTransition(transition)
        }
    }

    fun snapshot(): KeepAliveSnapshot = synchronized(lock) { currentSnapshotLocked() }

    fun isKeepAliveActive(): Boolean = synchronized(lock) { keepAliveActive }

    fun hasActiveTaskOrVirtualDisplay(): Boolean = synchronized(lock) {
        hasActiveMarkersLocked()
    }

    fun renewalCount(): Int = synchronized(lock) { renewalCount }

    fun currentLeaseGeneration(): Long = synchronized(lock) { leaseGeneration }

    private fun hasActiveMarkersLocked(): Boolean =
        activeTaskCount > 0 || activeVirtualDisplayIds.isNotEmpty()

    private fun resolveLeaseTimeoutMsLocked(): Long =
        (if (currentLeaseTimeoutMs > 0L) currentLeaseTimeoutMs else maxWakeLockMs).coerceAtLeast(1L)

    private fun effectiveRenewIntervalLocked(leaseTimeoutMs: Long): Long {
        val safeLeaseMs = leaseTimeoutMs.coerceAtLeast(1L)
        val safeRenewMs = renewIntervalMs.coerceAtLeast(1L)
        return minOf(safeRenewMs, (safeLeaseMs / 2L).coerceAtLeast(1L))
    }

    private fun evaluateReleaseWhenIdleLocked(
        auditSummaryBuilder: (durationSec: Long) -> String,
    ): TransitionResult {
        val shouldRelease = keepAliveActive && !hasActiveMarkersLocked()
        if (!shouldRelease) {
            return TransitionResult(
                snapshot = currentSnapshotLocked(),
                auditAction = null,
                auditCode = ErrorCodes.OK,
                auditSummary = null,
            )
        }
        val durationSec = computeDurationSecLocked()
        wakeLockBackend.release()
        if (!wakeLockBackend.isHeld()) {
            resetKeepAliveStateLocked()
            return TransitionResult(
                snapshot = currentSnapshotLocked(),
                auditAction = ACTION_KEEPALIVE_END,
                auditCode = ErrorCodes.OK,
                auditSummary = auditSummaryBuilder(durationSec),
            )
        }
        // 活跃标记已消失但底层锁仍未释放：停止心跳续期，保留防泄漏定时器兜底
        heartbeatJob?.cancel()
        heartbeatJob = null
        if (leakGuardJob?.isActive != true) {
            val generation = ++leaseGeneration
            scheduleLeakGuardLocked(generation, resolveLeaseTimeoutMsLocked())
        }
        return TransitionResult(
            snapshot = currentSnapshotLocked(),
            auditAction = null,
            auditCode = ErrorCodes.OK,
            auditSummary = null,
        )
    }

    private fun isTaskOnlyModeLocked(): Boolean =
        activeTaskCount > 0 && activeVirtualDisplayIds.isEmpty()

    private fun remainingTaskOnlyBudgetMsLocked(): Long {
        val started = taskOnlyStartedAtMs
        if (started <= 0L) return effectiveMaxTaskOnlyKeepAliveMs
        val elapsed = (nowMsProvider() - started).coerceAtLeast(0L)
        return (effectiveMaxTaskOnlyKeepAliveMs - elapsed).coerceAtLeast(0L)
    }

    private fun acquireAndScheduleLocked(requestedLeaseMs: Long): Long {
        val generation = ++leaseGeneration
        return if (isTaskOnlyModeLocked()) {
            val remainingBudget = remainingTaskOnlyBudgetMsLocked().coerceAtLeast(1L)
            val effectiveLease = minOf(requestedLeaseMs.coerceAtLeast(1L), remainingBudget)
            val coversAbsoluteCap = effectiveLease >= remainingBudget
            leakGuardEnforcesTaskOnlyCap = coversAbsoluteCap
            wakeLockBackend.acquire(effectiveLease)
            scheduleLeakGuardLocked(generation, effectiveLease)
            if (coversAbsoluteCap) {
                heartbeatJob?.cancel()
                heartbeatJob = null
            } else {
                scheduleHeartbeatLocked(generation, effectiveRenewIntervalLocked(effectiveLease))
            }
            effectiveLease
        } else {
            leakGuardEnforcesTaskOnlyCap = false
            val effectiveLease = requestedLeaseMs.coerceAtLeast(1L)
            wakeLockBackend.acquire(effectiveLease)
            scheduleLeaseTimersLocked(generation, effectiveLease)
            effectiveLease
        }
    }

    private fun renewLeaseLocked() {
        val leaseTimeoutMs = resolveLeaseTimeoutMsLocked()
        val generation = ++leaseGeneration
        renewalCount++
        leakGuardEnforcesTaskOnlyCap = false
        wakeLockBackend.acquire(leaseTimeoutMs)
        scheduleLeaseTimersLocked(generation, leaseTimeoutMs)
    }

    private fun renewTaskOnlyLeaseLocked(remainingBudgetMs: Long) {
        val leaseTimeoutMs = minOf(resolveLeaseTimeoutMsLocked(), remainingBudgetMs.coerceAtLeast(1L))
        val generation = ++leaseGeneration
        renewalCount++
        val coversAbsoluteCap = leaseTimeoutMs >= remainingBudgetMs
        leakGuardEnforcesTaskOnlyCap = coversAbsoluteCap
        wakeLockBackend.acquire(leaseTimeoutMs)
        scheduleLeakGuardLocked(generation, leaseTimeoutMs)
        if (coversAbsoluteCap) {
            heartbeatJob?.cancel()
            heartbeatJob = null
        } else {
            scheduleHeartbeatLocked(generation, effectiveRenewIntervalLocked(leaseTimeoutMs))
        }
    }

    private fun forceReleaseTaskOnlyCapLocked(): TransitionResult {
        val durationSec = if (keepAliveActive) computeDurationSecLocked() else 0L
        val capSec = effectiveMaxTaskOnlyKeepAliveMs / 1000L
        val prevTasks = activeTaskCount
        activeTaskCount = 0
        resetKeepAliveStateLocked()
        wakeLockBackend.release()
        return TransitionResult(
            snapshot = currentSnapshotLocked(),
            auditAction = ACTION_KEEPALIVE_END,
            auditCode = ErrorCodes.ERR_RELAY_TIMEOUT,
            auditSummary = "结束任务保活：仅任务保活达到 ${capSec}s 绝对上限，强制释放 PARTIAL_WAKE_LOCK（tasks=$prevTasks, 保活时长 ${durationSec}s）",
        )
    }

    private fun currentSnapshotLocked(): KeepAliveSnapshot = KeepAliveSnapshot(
        isActive = keepAliveActive,
        activeTaskCount = activeTaskCount,
        activeVirtualDisplayIds = activeVirtualDisplayIds.toSet(),
    )

    private fun computeDurationSecLocked(): Long {
        if (keepAliveStartedAtMs <= 0L) return 0L
        return ((nowMsProvider() - keepAliveStartedAtMs).coerceAtLeast(0L) + 500L) / 1000L
    }

    private fun resetKeepAliveStateLocked() {
        keepAliveActive = false
        keepAliveStartedAtMs = 0L
        taskOnlyStartedAtMs = 0L
        leakGuardEnforcesTaskOnlyCap = false
        currentLeaseTimeoutMs = 0L
        leaseGeneration++
        heartbeatJob?.cancel()
        heartbeatJob = null
        leakGuardJob?.cancel()
        leakGuardJob = null
    }

    private fun scheduleLeaseTimersLocked(generation: Long, timeoutMs: Long) {
        scheduleLeakGuardLocked(generation, timeoutMs)
        scheduleHeartbeatLocked(generation, effectiveRenewIntervalLocked(timeoutMs))
    }

    private fun scheduleLeakGuardLocked(generation: Long, timeoutMs: Long) {
        val previous = leakGuardJob
        val targetScope = scope ?: run {
            previous?.cancel()
            leakGuardJob = null
            return
        }
        leakGuardJob = targetScope.launch {
            delay(timeoutMs)
            onLeakGuardTimeout(generation)
        }
        previous?.cancel()
    }

    private fun scheduleHeartbeatLocked(generation: Long, intervalMs: Long) {
        val previous = heartbeatJob
        val targetScope = scope ?: run {
            previous?.cancel()
            heartbeatJob = null
            return
        }
        heartbeatJob = targetScope.launch {
            delay(intervalMs)
            onHeartbeatTick(generation)
        }
        previous?.cancel()
    }

    private fun dispatchTransition(transition: TransitionResult) {
        onStateChanged(transition.snapshot)
        val action = transition.auditAction
        val summary = transition.auditSummary
        if (action != null && summary != null) {
            auditLogger(action, transition.auditCode, summary)
        }
    }

    private data class TransitionResult(
        val snapshot: KeepAliveSnapshot,
        val auditAction: String?,
        val auditCode: String,
        val auditSummary: String?,
    )

    companion object {
        const val MIN_WAKELOCK_MS = 1_000L
        const val DEFAULT_RENEW_INTERVAL_MS = 5L * 60L * 1000L
        const val TASK_ONLY_ABSOLUTE_MAX_MS = TaskWakeLockManager.MAX_WAKELOCK_MS
        const val ACTION_KEEPALIVE_START = "keepalive.start"
        const val ACTION_KEEPALIVE_END = "keepalive.end"
    }
}
