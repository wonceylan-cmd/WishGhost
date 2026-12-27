package io.github.wonceylan.wishghost.shizuku

import android.accessibilityservice.AccessibilityServiceInfo
import android.annotation.SuppressLint
import android.app.UiAutomation
import android.content.Context
import android.graphics.Rect
import android.os.Build
import android.os.HandlerThread
import android.os.Looper
import android.text.InputType
import android.util.SparseArray
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.service.AccessibleNodeLike
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import java.lang.reflect.InvocationTargetException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

/**
 * 虚拟屏无障碍窗口为空时的 Shizuku UiAutomation 兜底采集器（纯 JVM 可测核心 + AOSP 反射实现）。
 *
 * AOSP 依据：
 * - `android.app.UiAutomationConnection`（`IUiAutomationConnection.Stub`）与
 *   `android.app.UiAutomation` 在 `AccessibilityManagerService.registerUiTestAutomationService`
 *   中允许 `SHELL_UID (2000)` / `ROOT_UID (0)`（持有 `RETRIEVE_WINDOW_CONTENT` 权限）注册；
 * - 必须使用 `FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES (0x00000001)` 调用
 *   `connectWithTimeout(int, long)`（API 34+）或 `connect(int)`（API 24+），避免压制本应用
 *   已绑定的 `MuseAccessibilityService`；
 * - 连接后设置 `AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS | FLAG_REPORT_VIEW_IDS |
 *   FLAG_INCLUDE_NOT_IMPORTANT_VIEWS`，再通过 `UiAutomation.getWindowsOnAllDisplays()`（API 30+）
 *   严格按目标虚拟屏 `displayId > 0` 过滤窗口，绝不回退读取主屏 Display 0；
 * - 不使用 `uiautomator dump`：AOSP 原生 `uiautomator dump` 仅面向默认主屏（`Display.DEFAULT_DISPLAY`）
 *   且不支持指定虚拟屏 `displayId`。
 */
internal object UiAutomationTreeFallbackCore {

    const val DEFAULT_TIMEOUT_MS = 5_000
    const val MIN_TIMEOUT_MS = 500
    const val MAX_TIMEOUT_MS = 10_000
    const val FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES = 0x00000001
    const val WINDOW_POLL_ATTEMPTS = 2
    const val WINDOW_POLL_INTERVAL_MS = 100L

    data class FallbackWindowCandidate(
        val displayId: Int,
        val isApplicationWindow: Boolean,
        val isFocused: Boolean,
        val isActive: Boolean,
        val layer: Int,
        val root: AccessibleNodeLike?,
    )

    sealed class WindowFetchOutcome {
        data class Windows(
            val candidates: List<FallbackWindowCandidate>,
            val api: String,
            val seenDisplayIds: List<Int> = emptyList(),
        ) : WindowFetchOutcome()

        data class Failure(
            val errorCode: String = ErrorCodes.ERR_ACTION_FAILED,
            val message: String,
            val api: String? = null,
            val diagnostic: String? = null,
            val timedOut: Boolean = false,
        ) : WindowFetchOutcome()
    }

    fun clampTimeoutMs(timeoutMs: Int): Int =
        if (timeoutMs <= 0) DEFAULT_TIMEOUT_MS else timeoutMs.coerceIn(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)

    fun extractFromCandidates(
        displayId: Int,
        maxNodes: Int,
        foregroundWindow: HiddenApiSupport.DisplayForegroundWindow?,
        fetchOutcome: WindowFetchOutcome,
        elapsedMs: Long,
        deadlineNs: Long? = null,
    ): UiAutomationTreeFallbackResult {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            return UiAutomationTreeFallbackResult(
                displayId = displayId,
                ok = false,
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                errorMessage = "禁止对主屏或无效 displayId=$displayId 执行 UiAutomation 兜底读树",
                elapsedMs = elapsedMs,
                diagnostic = "invalid_display_id",
            )
        }

        // 前置安全检查：若已知虚拟屏前台为黑名单/自身/敏感 Activity，立即阻断
        if (foregroundWindow != null) {
            when (val guard = SecurityBlacklist.evaluateWindow(foregroundWindow.packageName, foregroundWindow.activityClassName)) {
                is WindowGuardResult.Blocked -> {
                    releaseCandidates(fetchOutcome)
                    return UiAutomationTreeFallbackResult(
                        displayId = displayId,
                        ok = false,
                        errorCode = guard.code,
                        errorMessage = guard.reason,
                        elapsedMs = elapsedMs,
                        diagnostic = "precheck_foreground_blocked",
                    )
                }
                WindowGuardResult.Allowed -> Unit
            }
        }

        val windowsOutcome = when (fetchOutcome) {
            is WindowFetchOutcome.Failure -> {
                return UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = false,
                    errorCode = fetchOutcome.errorCode,
                    errorMessage = fetchOutcome.message,
                    timedOut = fetchOutcome.timedOut,
                    elapsedMs = elapsedMs,
                    api = fetchOutcome.api,
                    diagnostic = fetchOutcome.diagnostic,
                )
            }
            is WindowFetchOutcome.Windows -> fetchOutcome
        }

        // 严格只保留目标 displayId 的窗口，绝不泄漏主屏 Display 0 或其他屏幕窗口
        val matching = ArrayList<FallbackWindowCandidate>()
        for (candidate in windowsOutcome.candidates) {
            if (candidate.displayId == displayId) {
                matching.add(candidate)
            } else {
                runCatching { candidate.root?.release() }
            }
        }

        if (matching.isEmpty()) {
            val seenStr = windowsOutcome.seenDisplayIds.joinToString(",")
            return UiAutomationTreeFallbackResult(
                displayId = displayId,
                ok = false,
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                errorMessage = "UiAutomation 兜底未在虚拟屏 displayId=$displayId 找到可用窗口",
                elapsedMs = elapsedMs,
                api = windowsOutcome.api,
                diagnostic = "no_windows_on_display(displayId=$displayId,seen=[$seenStr])",
            )
        }

        val sorted = matching.sortedWith(
            compareByDescending<FallbackWindowCandidate> { it.isApplicationWindow }
                .thenByDescending { it.isFocused }
                .thenByDescending { it.isActive }
                .thenByDescending { it.layer },
        )

        var selectedRoot: AccessibleNodeLike? = null
        var selectedPkg: String? = null
        var selectedCls: String? = null
        var blockedGuard: WindowGuardResult.Blocked? = null

        try {
            for (window in sorted) {
                val root = window.root ?: continue
                if (blockedGuard != null) {
                    runCatching { root.release() }
                    continue
                }
                val pkg = root.packageName
                val cls = if (!pkg.isNullOrBlank() &&
                    foregroundWindow != null &&
                    foregroundWindow.packageName.equals(pkg, ignoreCase = true)
                ) {
                    foregroundWindow.activityClassName
                } else {
                    null
                }

                val guard = SecurityBlacklist.evaluateWindow(pkg, cls)
                if (guard is WindowGuardResult.Blocked) {
                    runCatching { root.release() }
                    blockedGuard = guard
                    // 释放剩余未处理的根节点
                    continue
                }

                if (selectedRoot == null) {
                    selectedRoot = root
                    selectedPkg = pkg
                    selectedCls = cls
                } else {
                    runCatching { root.release() }
                }
            }

            blockedGuard?.let { blocked ->
                return UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = false,
                    errorCode = blocked.code,
                    errorMessage = blocked.reason,
                    elapsedMs = elapsedMs,
                    api = windowsOutcome.api,
                    diagnostic = "window_guard_blocked",
                )
            }

            val rootToExtract = selectedRoot
                ?: return UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = false,
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    errorMessage = "UiAutomation 兜底在虚拟屏 displayId=$displayId 窗口根节点不可用",
                    elapsedMs = elapsedMs,
                    api = windowsOutcome.api,
                    diagnostic = "window_root_unavailable",
                )

            val safeMax = maxNodes.coerceIn(1, UiTreeExtractor.DEFAULT_MAX_NODES)
            return when (
                val extracted = UiTreeExtractor.extract(
                    root = rootToExtract,
                    packageName = selectedPkg,
                    activityClassName = selectedCls,
                    isPaused = false,
                    maxNodes = safeMax,
                    deadlineNs = deadlineNs,
                )
            ) {
                is UiTreeCaptureResult.Blocked -> UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = false,
                    errorCode = extracted.errorCode,
                    errorMessage = extracted.message,
                    elapsedMs = elapsedMs,
                    api = windowsOutcome.api,
                    diagnostic = "extractor_blocked",
                )
                is UiTreeCaptureResult.Success -> UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = true,
                    source = UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK,
                    elapsedMs = elapsedMs,
                    api = windowsOutcome.api,
                    diagnostic = "ok",
                    payload = extracted.payload.copy(
                        source = UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK,
                    ),
                )
            }
        } finally {
            runCatching { selectedRoot?.release() }
        }
    }

    private fun releaseCandidates(fetchOutcome: WindowFetchOutcome) {
        if (fetchOutcome is WindowFetchOutcome.Windows) {
            for (c in fetchOutcome.candidates) {
                runCatching { c.root?.release() }
            }
        }
    }
}

/**
 * Shizuku UserService 进程内运行的 Android UiAutomation 反射兜底执行器。
 */
internal object UiAutomationTreeFallback {

    private val sessionLock = ReentrantLock(true)

    fun dumpVirtualDisplayTree(
        context: Context?,
        displayId: Int,
        maxNodes: Int,
        timeoutMs: Int,
        foregroundWindow: HiddenApiSupport.DisplayForegroundWindow?,
    ): UiAutomationTreeFallbackResult {
        val startedNs = System.nanoTime()
        fun elapsedMs(): Long = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - startedNs).coerceAtLeast(0L))

        val clampedTimeoutMs = UiAutomationTreeFallbackCore.clampTimeoutMs(timeoutMs)
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            return UiAutomationTreeFallbackResult(
                displayId = displayId,
                ok = false,
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                errorMessage = "禁止对主屏或无效 displayId=$displayId 执行 UiAutomation 兜底读树",
                elapsedMs = elapsedMs(),
                diagnostic = "invalid_display_id",
            )
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return UiAutomationTreeFallbackResult(
                displayId = displayId,
                ok = false,
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                errorMessage = "当前系统版本低于 Android 11 (API 30)，UiAutomation 不支持 getWindowsOnAllDisplays 虚拟屏隔离读取",
                elapsedMs = elapsedMs(),
                diagnostic = "sdk_below_30(${Build.VERSION.SDK_INT})",
            )
        }

        // 前置安全检查：在获取锁或连接 UiAutomation 之前先拦截黑名单/自身/敏感 Activity
        if (foregroundWindow != null) {
            when (val guard = SecurityBlacklist.evaluateWindow(foregroundWindow.packageName, foregroundWindow.activityClassName)) {
                is WindowGuardResult.Blocked -> {
                    return UiAutomationTreeFallbackResult(
                        displayId = displayId,
                        ok = false,
                        errorCode = guard.code,
                        errorMessage = guard.reason,
                        elapsedMs = elapsedMs(),
                        diagnostic = "precheck_foreground_blocked",
                    )
                }
                WindowGuardResult.Allowed -> Unit
            }
        }

        val locked = try {
            sessionLock.tryLock(clampedTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!locked) {
            return UiAutomationTreeFallbackResult(
                displayId = displayId,
                ok = false,
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                errorMessage = "UiAutomation 兜底等待并发锁超时（${clampedTimeoutMs}ms）",
                timedOut = true,
                elapsedMs = elapsedMs(),
                diagnostic = "lock_timeout",
            )
        }

        val remainingMs = clampedTimeoutMs - elapsedMs()
        if (remainingMs <= 0L) {
            sessionLock.unlock()
            return UiAutomationTreeFallbackResult(
                displayId = displayId,
                ok = false,
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                errorMessage = "UiAutomation 兜底等待并发锁后超时（${clampedTimeoutMs}ms）",
                timedOut = true,
                elapsedMs = elapsedMs(),
                diagnostic = "lock_budget_exhausted",
            )
        }
        val uiAutomationRef = AtomicReference<UiAutomation?>(null)
        val threadRef = AtomicReference<HandlerThread?>(null)
        val cancelled = AtomicBoolean(false)

        fun cleanupSessionResources() {
            val ua = uiAutomationRef.getAndSet(null)
            if (ua != null) {
                runCatching { disconnectUiAutomation(ua) }
            }
            val ht = threadRef.getAndSet(null)
            if (ht != null) {
                runCatching { ht.quitSafely() }
            }
        }

        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "MuseUiAutomationDump").apply { isDaemon = true }
        }
        try {
            val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(remainingMs)
            val future = executor.submit<UiAutomationTreeFallbackResult> {
                try {
                    runCatching {
                        HiddenApiSupport.ensureExempted()
                        val fetchOutcome = fetchWindowsForDisplay(
                            context = context,
                            displayId = displayId,
                            deadlineNs = deadlineNs,
                            cancelled = cancelled,
                            uiAutomationRef = uiAutomationRef,
                            threadRef = threadRef,
                        )
                        UiAutomationTreeFallbackCore.extractFromCandidates(
                            displayId = displayId,
                            maxNodes = maxNodes,
                            foregroundWindow = foregroundWindow,
                            fetchOutcome = fetchOutcome,
                            elapsedMs = elapsedMs(),
                            deadlineNs = deadlineNs,
                        )
                    }.getOrElse { err ->
                        val unwrapped = unwrapReflectionThrowable(err)
                        UiAutomationTreeFallbackResult(
                            displayId = displayId,
                            ok = false,
                            errorCode = ErrorCodes.ERR_ACTION_FAILED,
                            errorMessage = "UiAutomation 兜底执行异常：${unwrapped.javaClass.simpleName}: ${unwrapped.message ?: "unknown"}",
                            elapsedMs = elapsedMs(),
                            diagnostic = "exception:${unwrapped.javaClass.simpleName}",
                        )
                    }
                } finally {
                    cleanupSessionResources()
                }
            }

            return try {
                future.get(remainingMs, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                cancelled.set(true)
                future.cancel(true)
                // 异步尽力断开 UiAutomation，防止残留注册阻塞后续调用
                Thread({
                    cleanupSessionResources()
                }, "MuseUiAutomationCleanup").apply { isDaemon = true }.start()
                UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = false,
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    errorMessage = "UiAutomation 兜底读取虚拟屏 displayId=$displayId 超时（${clampedTimeoutMs}ms）",
                    timedOut = true,
                    elapsedMs = elapsedMs(),
                    diagnostic = "timeout(${clampedTimeoutMs}ms)",
                )
            } catch (e: Exception) {
                cancelled.set(true)
                val unwrapped = unwrapReflectionThrowable(e)
                cleanupSessionResources()
                UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = false,
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    errorMessage = "UiAutomation 兜底调用失败：${unwrapped.javaClass.simpleName}: ${unwrapped.message ?: "unknown"}",
                    elapsedMs = elapsedMs(),
                    diagnostic = "future_error:${unwrapped.javaClass.simpleName}",
                )
            }
        } finally {
            executor.shutdownNow()
            sessionLock.unlock()
        }
    }

    private fun fetchWindowsForDisplay(
        context: Context?,
        displayId: Int,
        deadlineNs: Long,
        cancelled: AtomicBoolean,
        uiAutomationRef: AtomicReference<UiAutomation?>,
        threadRef: AtomicReference<HandlerThread?>,
    ): UiAutomationTreeFallbackCore.WindowFetchOutcome {
        if (cancelled.get() || Thread.currentThread().isInterrupted) {
            return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                message = "UiAutomation 兜底已取消",
                diagnostic = "cancelled",
                timedOut = true,
            )
        }
        val handlerThread = HandlerThread("MuseUiAutomationLooper").apply {
            isDaemon = true
            start()
        }
        threadRef.set(handlerThread)
        val looper = handlerThread.looper
            ?: return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                message = "UiAutomation 兜底无法创建 Looper",
                diagnostic = "looper_null",
            )

        val connection = try {
            val connClass = Class.forName("android.app.UiAutomationConnection")
            connClass.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
        } catch (t: Throwable) {
            val unwrapped = unwrapReflectionThrowable(t)
            return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                message = "反射创建 UiAutomationConnection 失败：${unwrapped.javaClass.simpleName}: ${unwrapped.message ?: "unknown"}",
                diagnostic = "connection_ctor_failed:${unwrapped.javaClass.simpleName}",
            )
        }

        val (uiAutomation, ctorApi) = instantiateUiAutomation(
            context = context,
            displayId = displayId,
            looper = looper,
            connection = connection,
        ) ?: return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
            message = "反射创建 UiAutomation 实例失败（未找到兼容构造函数）",
            diagnostic = "uiautomation_ctor_unavailable",
        )
        uiAutomationRef.set(uiAutomation)

        val remainingBeforeConnectNs = deadlineNs - System.nanoTime()
        if (cancelled.get() || Thread.currentThread().isInterrupted || remainingBeforeConnectNs <= 0L) {
            return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                message = "UiAutomation 兜底连接前已超时或取消",
                api = ctorApi,
                diagnostic = "cancelled_before_connect",
                timedOut = true,
            )
        }

        val connectBudgetMs = TimeUnit.NANOSECONDS.toMillis(remainingBeforeConnectNs).coerceAtLeast(200L)
        val connectApi = try {
            connectUiAutomation(uiAutomation, connectBudgetMs)
        } catch (t: Throwable) {
            val unwrapped = unwrapReflectionThrowable(t)
            val isTimeout = unwrapped is TimeoutException
            return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                message = "UiAutomation 连接失败：${unwrapped.javaClass.simpleName}: ${unwrapped.message ?: "unknown"}",
                api = ctorApi,
                diagnostic = "connect_failed:${unwrapped.javaClass.simpleName}",
                timedOut = isTimeout,
            )
        }

        if (cancelled.get() || Thread.currentThread().isInterrupted) {
            return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                message = "UiAutomation 兜底连接后已取消",
                api = "$ctorApi+$connectApi",
                diagnostic = "cancelled_after_connect",
                timedOut = true,
            )
        }

        // 确保开启交互窗口检索、ViewId 上报与非重要节点，与 MuseAccessibilityService 配置保持一致
        runCatching {
            val info = uiAutomation.serviceInfo
            if (info != null) {
                info.flags = info.flags or
                    AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS or
                    AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS or
                    AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
                uiAutomation.serviceInfo = info
            }
        }

        var lastSeenDisplays: List<Int> = emptyList()
        var matchedWindows: List<AccessibilityWindowInfo> = emptyList()
        for (attempt in 0 until UiAutomationTreeFallbackCore.WINDOW_POLL_ATTEMPTS) {
            if (cancelled.get() || Thread.currentThread().isInterrupted) {
                return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                    message = "UiAutomation 兜底线程已中断",
                    api = "$ctorApi+$connectApi",
                    diagnostic = "interrupted",
                    timedOut = true,
                )
            }
            val allDisplays: SparseArray<List<AccessibilityWindowInfo>> = try {
                uiAutomation.windowsOnAllDisplays
            } catch (t: Throwable) {
                val unwrapped = unwrapReflectionThrowable(t)
                return UiAutomationTreeFallbackCore.WindowFetchOutcome.Failure(
                    message = "UiAutomation.getWindowsOnAllDisplays 调用失败：${unwrapped.javaClass.simpleName}: ${unwrapped.message ?: "unknown"}",
                    api = "$ctorApi+$connectApi",
                    diagnostic = "getWindowsOnAllDisplays_failed:${unwrapped.javaClass.simpleName}",
                )
            }

            val seen = ArrayList<Int>(allDisplays.size())
            for (i in 0 until allDisplays.size()) {
                seen.add(allDisplays.keyAt(i))
            }
            lastSeenDisplays = seen

            val forTarget = allDisplays.get(displayId).orEmpty()
                .filter { w -> runCatching { w.displayId }.getOrDefault(HiddenApiSupport.DEFAULT_DISPLAY_ID) == displayId }
            if (forTarget.isNotEmpty()) {
                matchedWindows = forTarget
                break
            }

            if (attempt + 1 < UiAutomationTreeFallbackCore.WINDOW_POLL_ATTEMPTS) {
                val remainMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
                if (remainMs <= UiAutomationTreeFallbackCore.WINDOW_POLL_INTERVAL_MS) break
                try {
                    Thread.sleep(UiAutomationTreeFallbackCore.WINDOW_POLL_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        }

        val candidates = ArrayList<UiAutomationTreeFallbackCore.FallbackWindowCandidate>(matchedWindows.size)
        for (w in matchedWindows) {
            if (cancelled.get() || Thread.currentThread().isInterrupted || System.nanoTime() >= deadlineNs) {
                break
            }
            val root = runCatching { w.root }.getOrNull()
            candidates.add(
                UiAutomationTreeFallbackCore.FallbackWindowCandidate(
                    displayId = runCatching { w.displayId }.getOrDefault(HiddenApiSupport.DEFAULT_DISPLAY_ID),
                    isApplicationWindow = w.type == AccessibilityWindowInfo.TYPE_APPLICATION,
                    isFocused = w.isFocused,
                    isActive = w.isActive,
                    layer = w.layer,
                    root = root?.let { ShizukuAccessibilityNodeAdapter(it) },
                ),
            )
        }

        return UiAutomationTreeFallbackCore.WindowFetchOutcome.Windows(
            candidates = candidates,
            api = "$ctorApi+$connectApi+getWindowsOnAllDisplays",
            seenDisplayIds = lastSeenDisplays,
        )
    }

    private fun instantiateUiAutomation(
        context: Context?,
        displayId: Int,
        looper: Looper,
        connection: Any,
    ): Pair<UiAutomation, String>? {
        val iConnClass = runCatching { Class.forName("android.app.IUiAutomationConnection") }.getOrNull()
            ?: return null
        val uaClass = UiAutomation::class.java

        // 1. AOSP 通用签名 (API 18..36): UiAutomation(Looper, IUiAutomationConnection)
        runCatching {
            val ctor = uaClass.getDeclaredConstructor(Looper::class.java, iConnClass).apply {
                isAccessible = true
            }
            val instance = ctor.newInstance(looper, connection) as UiAutomation
            return instance to "UiAutomation(Looper,IConn)"
        }

        // 2. AOSP API 34+ 内部签名: UiAutomation(int displayId, Looper, IUiAutomationConnection)
        runCatching {
            val ctor = uaClass.getDeclaredConstructor(
                Int::class.javaPrimitiveType,
                Looper::class.java,
                iConnClass,
            ).apply {
                isAccessible = true
            }
            val instance = ctor.newInstance(displayId, looper, connection) as UiAutomation
            return instance to "UiAutomation(int,Looper,IConn)"
        }

        // 3. AOSP API 34+ Context 签名: UiAutomation(Context, IUiAutomationConnection)
        if (context != null) {
            runCatching {
                val ctor = uaClass.getDeclaredConstructor(Context::class.java, iConnClass).apply {
                    isAccessible = true
                }
                val instance = ctor.newInstance(context, connection) as UiAutomation
                return instance to "UiAutomation(Context,IConn)"
            }
        }

        return null
    }

    /**
     * 仅在 Shizuku UserService 特权进程（uid=2000/0，已先执行 HiddenApiSupport.ensureExempted()）中调用，
     * 不会在普通应用进程内执行；API 34+ 优先尝试 connectWithTimeout(flags, timeoutMs) 以避免无限阻塞，
     * 反射不可用时平滑回退至 API 24+ connect(flags)。局部抑制 BlockedPrivateApi 以保持其余源码的 lint 严格检查。
     */
    @SuppressLint("BlockedPrivateApi")
    private fun connectUiAutomation(uiAutomation: UiAutomation, timeoutMs: Long): String {
        val flags = UiAutomationTreeFallbackCore.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES
        val uaClass = uiAutomation.javaClass

        // 优先使用 API 34+ connectWithTimeout(int flags, long timeoutMillis)
        val connectWithTimeout = runCatching {
            uaClass.getDeclaredMethod(
                "connectWithTimeout",
                Int::class.javaPrimitiveType,
                Long::class.javaPrimitiveType,
            ).apply { isAccessible = true }
        }.getOrNull()
        if (connectWithTimeout != null) {
            connectWithTimeout.invoke(uiAutomation, flags, timeoutMs.coerceAtLeast(500L))
            return "connectWithTimeout(flags=$flags)"
        }

        // 回退至 API 24+ connect(int flags)，严禁调用无参 connect() 以免压制 MuseAccessibilityService
        val connectWithFlags = uaClass.getDeclaredMethod(
            "connect",
            Int::class.javaPrimitiveType,
        ).apply { isAccessible = true }
        connectWithFlags.invoke(uiAutomation, flags)
        return "connect(flags=$flags)"
    }

    private fun disconnectUiAutomation(uiAutomation: UiAutomation) {
        val m = runCatching {
            uiAutomation.javaClass.getDeclaredMethod("disconnect").apply { isAccessible = true }
        }.getOrNull()
        if (m != null) {
            m.invoke(uiAutomation)
        }
    }

    private fun unwrapReflectionThrowable(t: Throwable): Throwable {
        var cur = t
        while (cur is InvocationTargetException && cur.targetException != null) {
            cur = cur.targetException
        }
        return cur
    }

    /**
     * 专供 Shizuku UserService 使用的 AccessibilityNodeInfo -> AccessibleNodeLike 适配器，
     * 复用与 MuseAccessibilityService 一致的字段读取、密码输入类型检测与节点回收语义。
     */
    private class ShizukuAccessibilityNodeAdapter(
        private val node: AccessibilityNodeInfo,
    ) : AccessibleNodeLike {
        override val packageName: String?
            get() = node.packageName?.toString()
        override val className: String?
            get() = node.className?.toString()
        override val viewIdResourceName: String?
            get() = node.viewIdResourceName
        override val text: String?
            get() = if (isPassword) {
                node.text?.takeIf { it.isNotEmpty() }?.let { SensitiveDataRedactor.REDACTED_PLACEHOLDER }
            } else {
                node.text?.toString()
            }
        override val contentDescription: String?
            get() = node.contentDescription?.toString()
        override val hintText: String?
            get() = node.hintText?.toString()
        override val bounds: UiBounds
            get() {
                val rect = Rect()
                node.getBoundsInScreen(rect)
                return UiBounds(rect.left, rect.top, rect.right, rect.bottom)
            }
        override val isClickable: Boolean
            get() = node.isClickable
        override val isEditable: Boolean
            get() = node.isEditable
        override val isPassword: Boolean
            get() = node.isPassword || isPasswordInputTypeValue(node.inputType)
        override val isEnabled: Boolean
            get() = node.isEnabled
        override val isFocused: Boolean
            get() = node.isFocused
        override val isScrollable: Boolean
            get() = node.isScrollable
        override val isVisibleToUser: Boolean
            get() = node.isVisibleToUser
        override val isPasswordInputType: Boolean
            get() = isPasswordInputTypeValue(node.inputType)
        override val childCount: Int
            get() = node.childCount

        override fun childAt(index: Int): AccessibleNodeLike? {
            val child = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val flags = AccessibilityNodeInfo.FLAG_PREFETCH_DESCENDANTS_BREADTH_FIRST or
                    AccessibilityNodeInfo.FLAG_PREFETCH_UNINTERRUPTIBLE
                runCatching { node.getChild(index, flags) }.getOrNull()
                    ?: runCatching { node.getChild(index) }.getOrNull()
            } else {
                runCatching { node.getChild(index) }.getOrNull()
            } ?: return null
            return ShizukuAccessibilityNodeAdapter(child)
        }

        @Suppress("DEPRECATION")
        override fun release() {
            runCatching { node.recycle() }
        }

        companion object {
            private fun isPasswordInputTypeValue(inputType: Int): Boolean {
                val inputClass = inputType and InputType.TYPE_MASK_CLASS
                val inputVariation = inputType and InputType.TYPE_MASK_VARIATION
                return when (inputClass) {
                    InputType.TYPE_CLASS_TEXT -> {
                        inputVariation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                            inputVariation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                            inputVariation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                    }
                    InputType.TYPE_CLASS_NUMBER -> {
                        inputVariation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                    }
                    else -> false
                }
            }
        }
    }
}
