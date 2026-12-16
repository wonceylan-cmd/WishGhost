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
 * 1. 任务或虚拟屏活跃期间持有 PARTIAL_WAKE_LOCK（单次租约上限 10 分钟），每 5 分钟心跳自动续期保活锁与防泄漏定时器；
 * 2. 活跃状态全部结束时立即释放，并在保活由无到有 / 由有到无时写入审计日志（keepalive.start / keepalive.end）；
 * 3. 仅当活跃标记已消失且保活锁仍未释放时，10 分钟防泄漏定时器才触发强制释放兜底。
 */
class TaskKeepAliveController(
    private val wakeLockBackend: WakeLockLeaseBackend,
    private val auditLogger: (action: String, resultCode: String, summary: String) -> Unit = { _, _, _ -> },
    private val onStateChanged: (KeepAliveSnapshot) -> Unit = {},
    private val maxWakeLockMs: Long = TaskWakeLockManager.MAX_WAKELOCK_MS,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val scope: CoroutineScope? = null,
    private val renewIntervalMs: Long = DEFAULT_RENEW_INTERVAL_MS,
) : TaskWakeLockManager {

    private val lock = Any()
    private var activeTaskCount: Int = 0
    private val activeVirtualDisplayIds = linkedSetOf<Int>()
    private var keepAliveActive: Boolean = false
    private var keepAliveStartedAtMs: Long = 0L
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
            if (!wasActive) {
                keepAliveStartedAtMs = nowMsProvider()
                renewalCount = 0
                currentLeaseTimeoutMs = safeTimeoutMs
            } else {
                currentLeaseTimeoutMs = maxOf(currentLeaseTimeoutMs, safeTimeoutMs)
            }
            val leaseTimeoutMs = currentLeaseTimeoutMs.coerceAtLeast(1L)
            val generation = ++leaseGeneration
            wakeLockBackend.acquire(leaseTimeoutMs)
            scheduleLeaseTimersLocked(generation, leaseTimeoutMs)
            transition = TransitionResult(
                snapshot = currentSnapshotLocked(),
                auditAction = if (!wasActive) ACTION_KEEPALIVE_START else null,
                auditCode = ErrorCodes.OK,
                auditSummary = if (!wasActive) {
                    "开启任务保活：持有 PARTIAL_WAKE_LOCK（原因：任务执行，单次租约 ${leaseTimeoutMs / 1000L}s，心跳续期 ${effectiveRenewIntervalLocked(leaseTimeoutMs) / 1000L}s）"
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
            val wasActive = keepAliveActive
            keepAliveActive = true
            if (!wasActive) {
                keepAliveStartedAtMs = nowMsProvider()
                renewalCount = 0
                currentLeaseTimeoutMs = safeTimeoutMs
            } else {
                currentLeaseTimeoutMs = maxOf(currentLeaseTimeoutMs, safeTimeoutMs)
            }
            val leaseTimeoutMs = currentLeaseTimeoutMs.coerceAtLeast(1L)
            val generation = ++leaseGeneration
            wakeLockBackend.acquire(leaseTimeoutMs)
            scheduleLeaseTimersLocked(generation, leaseTimeoutMs)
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
            transition = if (!removed && !shouldAttemptRelease) {
                null
            } else {
                evaluateReleaseWhenIdleLocked { durationSec ->
                    "结束任务保活：已释放 PARTIAL_WAKE_LOCK（原因：虚拟屏销毁 display_id=$displayId 且无任务执行，保活时长 ${durationSec}s）"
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
                transition = evaluateReleaseWhenIdleLocked { durationSec ->
                    "结束任务保活：已释放 PARTIAL_WAKE_LOCK（原因：$reason, displays=$cleared，保活时长 ${durationSec}s）"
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
        synchronized(lock) {
            if (leaseGeneration != expectedGeneration) return
            if (!keepAliveActive && !wakeLockBackend.isHeld()) return
            if (hasActiveMarkersLocked()) {
                renewLeaseLocked()
            } else {
                // 活跃标记已消失但锁尚未释放：停止续期，交由防泄漏定时器兜底释放
                heartbeatJob = null
            }
        }
    }

    fun onLeakGuardTimeout(expectedGeneration: Long) {
        val transition: TransitionResult?
        synchronized(lock) {
            if (leaseGeneration != expectedGeneration) {
                transition = null
            } else if (!keepAliveActive && !wakeLockBackend.isHeld()) {
                transition = null
            } else if (hasActiveMarkersLocked()) {
                // 任务或虚拟屏仍活跃，禁止误释放；续期保活锁与防泄漏定时器
                renewLeaseLocked()
                transition = null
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

    private fun renewLeaseLocked() {
        val leaseTimeoutMs = resolveLeaseTimeoutMsLocked()
        val generation = ++leaseGeneration
        renewalCount++
        wakeLockBackend.acquire(leaseTimeoutMs)
        scheduleLeaseTimersLocked(generation, leaseTimeoutMs)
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
        const val ACTION_KEEPALIVE_START = "keepalive.start"
        const val ACTION_KEEPALIVE_END = "keepalive.end"
    }
}
