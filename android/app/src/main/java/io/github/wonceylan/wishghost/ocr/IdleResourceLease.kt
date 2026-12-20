package io.github.wonceylan.wishghost.ocr

import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * 线程安全的懒加载与空闲释放租约管理器：
 * - 首次 acquire() 才初始化底层资源（如 ML Kit TextRecognizer）；
 * - 维护并发使用引用计数（activeCount），只要仍有并发调用处于执行中，绝不关闭或释放；
 * - 全部使用结束且连续空闲超过 idleTimeoutMs（默认 4 分钟）后自动调用 closer 释放内存；
 * - 释放后下一次 acquire() 自动懒加载重建，实现冷启动可接受与长期内存低驻留的平衡。
 */
class IdleResourceLease<T : Any>(
    private val idleTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS,
    private val factory: () -> T,
    private val closer: (T) -> Unit,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "MuseOcrIdleReleaser").apply { isDaemon = true }
    },
    private val ownsScheduler: Boolean = true,
) {
    private val lock = Any()
    private var resource: T? = null
    private var activeCount: Int = 0
    private var lastActivityAtMs: Long = 0L
    private var pendingClose: Boolean = false
    private var pendingFuture: ScheduledFuture<*>? = null

    fun acquire(): T {
        synchronized(lock) {
            pendingFuture?.cancel(false)
            pendingFuture = null
            pendingClose = false
            activeCount++
            lastActivityAtMs = nowMsProvider()
            return resource ?: factory().also { resource = it }
        }
    }

    fun release() {
        synchronized(lock) {
            if (activeCount > 0) {
                activeCount--
            }
            lastActivityAtMs = nowMsProvider()
            if (activeCount == 0) {
                if (pendingClose) {
                    closeResourceLocked()
                } else if (resource != null && idleTimeoutMs > 0L && !scheduler.isShutdown) {
                    scheduleIdleReleaseLocked(idleTimeoutMs)
                }
            }
        }
    }

    fun tryIdleClose(): Boolean {
        val toClose: T?
        synchronized(lock) {
            if (activeCount > 0 || resource == null) {
                return false
            }
            val elapsed = nowMsProvider() - lastActivityAtMs
            if (elapsed < idleTimeoutMs) {
                if (idleTimeoutMs > 0L && !scheduler.isShutdown) {
                    scheduleIdleReleaseLocked(idleTimeoutMs - elapsed)
                }
                return false
            }
            pendingFuture = null
            toClose = resource
            resource = null
            pendingClose = false
        }
        if (toClose != null) {
            runCatching { closer(toClose) }
            return true
        }
        return false
    }

    fun close(shutdownScheduler: Boolean = true) {
        val toClose: T?
        synchronized(lock) {
            pendingFuture?.cancel(false)
            pendingFuture = null
            if (activeCount > 0) {
                pendingClose = true
                return
            }
            toClose = resource
            resource = null
            pendingClose = false
        }
        if (toClose != null) {
            runCatching { closer(toClose) }
        }
        if (shutdownScheduler && ownsScheduler) {
            runCatching { scheduler.shutdownNow() }
        }
    }

    fun isLoaded(): Boolean = synchronized(lock) { resource != null }

    fun activeCount(): Int = synchronized(lock) { activeCount }

    private fun closeResourceLocked() {
        val toClose = resource
        resource = null
        pendingClose = false
        if (toClose != null) {
            runCatching { closer(toClose) }
        }
    }

    private fun scheduleIdleReleaseLocked(delayMs: Long) {
        pendingFuture?.cancel(false)
        val safeDelay = delayMs.coerceAtLeast(1L)
        pendingFuture = runCatching {
            scheduler.schedule({ tryIdleClose() }, safeDelay, TimeUnit.MILLISECONDS)
        }.getOrNull()
    }

    companion object {
        const val DEFAULT_IDLE_TIMEOUT_MS = 4L * 60L * 1000L
    }
}
