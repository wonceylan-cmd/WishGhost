package io.github.wonceylan.wishghost.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.ActivityManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Rect
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.text.InputType
import android.util.Log
import android.view.Display
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.executor.CaptureEnvelopeBudget
import io.github.wonceylan.wishghost.executor.GlobalActionExecutionResult
import io.github.wonceylan.wishghost.executor.MainScreenCaptureGuard
import io.github.wonceylan.wishghost.executor.MainScreenForegroundState
import io.github.wonceylan.wishghost.executor.MainScreenJpegResult
import io.github.wonceylan.wishghost.executor.SupportedGlobalAction
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.BlackFrameDetector
import io.github.wonceylan.wishghost.ocr.OcrCoordinateMapper
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

data class ForegroundWindowInfo(
    val packageName: String?,
    val activityClassName: String?,
    val guardCode: String,
    val blocked: Boolean,
    val message: String,
)

/**
 * 无障碍服务（保留只读能力并扩展受控交互能力）：
 * - 只读提取界面树（节点文本/类名/bounds/可点击标记），上限 800 节点；
 * - 黑名单、微信敏感页熔断与密码/验证码脱敏在本地强制执行；
 * - 提供受控手势派发、节点查找、聚焦文本输入（密码框拒绝）与全局导航能力；
 * - 仍严禁无障碍截屏调用。
 */
class MuseAccessibilityService : AccessibilityService() {

    private val gestureHandlerLock = Any()
    private val cacheControlLock = Any()

    @Volatile
    private var gestureCallbackThread: HandlerThread? = null

    @Volatile
    private var gestureCallbackHandler: Handler? = null

    @Volatile
    private var configStore: EncryptedPairingConfigStore? = null

    @Volatile
    private var auditStore: SqliteAuditLogStore? = null

    private val activeBounceOverlays = CopyOnWriteArraySet<View>()

    private val treeIpcWorkerSeq = AtomicInteger(0)
    private val treeIpcExecutor = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "MuseA11yTreeIpc-${treeIpcWorkerSeq.incrementAndGet()}").apply { isDaemon = true }
    }

    private var profileObserverScope: CoroutineScope? = null
    @Volatile
    private var profileObserverJob: Job? = null

    private val profileController: AccessibilityProfileRuntimeController by lazy {
        AccessibilityProfileRuntimeController(
            initialCurrentProfile = AccessibilityServiceProfile.IDLE_LIGHT,
            initialDesiredProfile = AccessibilityServiceProfilePolicy.resolveCurrentDesiredProfile(),
            readServiceInfo = {
                getServiceInfo()?.let { info ->
                    AccessibilityServiceInfoFields(
                        eventTypes = info.eventTypes,
                        flags = info.flags,
                        notificationTimeoutMs = info.notificationTimeout,
                    )
                }
            },
            writeServiceInfo = { expected ->
                val info = getServiceInfo() ?: return@AccessibilityProfileRuntimeController
                info.eventTypes = expected.eventTypes
                info.flags = expected.flags
                info.notificationTimeout = expected.notificationTimeoutMs
                setServiceInfo(info)
            },
            onTransitionToSnapshotRegistry = { previousProfile, decision ->
                AccessibilityServiceProfilePolicy.applyTransitionToSnapshotRegistry(
                    previousProfile = previousProfile,
                    decision = decision,
                    snapshotRegistry = ExecutorRuntimeState.uiSnapshotRegistry,
                )
            },
            onSnapshotUpdated = { snapshot ->
                ExecutorRuntimeState.updateAccessibilityProfileSnapshot(snapshot)
            },
            onWatchdogForceDowngrade = { decision ->
                handleWatchdogForceDowngrade(decision)
            },
            logInfo = { msg -> Log.i(TAG, msg) },
            logWarn = { msg -> Log.w(TAG, msg) },
            logError = { msg, t -> Log.e(TAG, msg, t) },
            sdkIntProvider = { Build.VERSION.SDK_INT },
            setCacheEnabled = { enabled -> setCacheEnabledCompat(enabled) },
            readCacheEnabled = { readCacheEnabledCompat() },
        )
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        val store = getOrCreateConfigStore()
        val isPaused = store.isPaused()
        val hasConfig = runCatching { store.load() != null }.getOrDefault(false)
        ExecutorRuntimeState.hydrateFromStorage(
            paused = isPaused,
            followSleeping = if (hasConfig && !isPaused) false else store.isFollowSleeping(),
            lastMuseSeenMs = store.getLastMuseSeenMs(),
            sensitiveConfirmEnabled = store.isSensitiveConfirmEnabled(),
        )
        ExecutorRuntimeState.registerAccessibilityService(this)
        if (ServiceSelfRecoveryPolicy.shouldAutoRecoverForegroundService(
                hasPairingConfig = hasConfig,
                isPaused = isPaused,
                isServiceRunning = ExecutorRuntimeState.isForegroundServiceRunning.value,
            )
        ) {
            store.setFollowSleeping(false)
            ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
            runCatching { ExecutorForegroundService.startOrRefresh(this) }
        }
        val initialDesired = AccessibilityServiceProfilePolicy.resolveCurrentDesiredProfile()
        if (!AccessibilityServiceProfilePolicy.shouldEnableCache(initialDesired)) {
            AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
                profile = initialDesired,
                sdkInt = Build.VERSION.SDK_INT,
                setCacheEnabled = ::setCacheEnabledCompat,
                logInfo = { msg -> Log.i(TAG, msg) },
                logWarn = { msg -> Log.w(TAG, msg) },
                reason = "on_service_connected",
            )
        }
        startProfileObserver()
    }

    private fun startProfileObserver() {
        stopProfileObserver()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        profileObserverScope = scope
        profileObserverJob = scope.launch {
            val transitions = AccessibilityServiceProfilePolicy.observeEffectiveProfilesWithWatchdog(
                profileInputs = AccessibilityServiceProfilePolicy.observeProfileInputs(),
            )
            profileController.collectTransitions(transitions)
        }
    }

    private fun stopProfileObserver() {
        profileObserverJob?.cancel()
        profileObserverJob = null
        profileObserverScope?.cancel()
        profileObserverScope = null
    }

    fun isProfileObserverAlive(): Boolean = profileObserverJob?.isActive == true

    fun currentActiveProfile(): AccessibilityServiceProfile = profileController.currentProfile

    fun currentDesiredProfile(): AccessibilityServiceProfile = profileController.desiredProfile

    /**
     * 在读树（ui.tree / display.tree）前确保已从待机零订阅（IDLE_LIGHT + 关缓存）可靠升档至 ACTIVE_FULL：
     * - 若已处于 ACTIVE_FULL 且缓存未禁用，0ms 立即返回；
     * - 若仍处于低档（与异步 profileObserver 存在竞态），先立即开启缓存再同步等待主线程完成 setServiceInfo，
     *   超时上限 250ms，绝不因 OEM 标志位回读不一致反复阻塞读树；
     * - 仅在活跃读树任务内触发，不改变待机零订阅与关缓存红线。
     */
    fun ensureActiveFullForTreeRead(timeoutMs: Long = TREE_UPGRADE_WAIT_TIMEOUT_MS): Boolean {
        if (ExecutorRuntimeState.isPaused.value) return false
        if (profileController.currentProfile == AccessibilityServiceProfile.ACTIVE_FULL &&
            readCacheEnabledCompat() != false
        ) {
            return true
        }
        // 立刻开启节点缓存，确保紧随其后的 window.root / getChild 预取命中缓存而非逐个 IPC
        if (readCacheEnabledCompat() == false) {
            runCatching { setCacheEnabledCompat(true) }
        }
        val safeTimeoutMs = timeoutMs.coerceIn(50L, 1_500L)
        val latch = CountDownLatch(1)
        val upgraded = AtomicBoolean(false)
        val observerScope = profileObserverScope
        if (observerScope != null) {
            observerScope.launch {
                try {
                    val snap = profileController.ensureActiveFullNow()
                    upgraded.set(
                        snap.verified ||
                            profileController.currentProfile == AccessibilityServiceProfile.ACTIVE_FULL ||
                            readCacheEnabledCompat() == true,
                    )
                } catch (t: Throwable) {
                    Log.w(TAG, "ensureActiveFullForTreeRead failed: ${t.javaClass.simpleName}:${t.message}")
                } finally {
                    latch.countDown()
                }
            }
        } else {
            Handler(Looper.getMainLooper()).post {
                try {
                    val spec = AccessibilityServiceProfilePolicy.specFor(AccessibilityServiceProfile.ACTIVE_FULL)
                    getServiceInfo()?.let { info ->
                        info.eventTypes = spec.eventTypes
                        info.flags = AccessibilityServiceProfilePolicy.applyFlags(info.flags, spec)
                        info.notificationTimeout = spec.notificationTimeoutMs
                        setServiceInfo(info)
                    }
                    setCacheEnabledCompat(true)
                    upgraded.set(true)
                } catch (t: Throwable) {
                    Log.w(TAG, "ensureActiveFullForTreeRead direct fallback failed: ${t.javaClass.simpleName}:${t.message}")
                } finally {
                    latch.countDown()
                }
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            if (readCacheEnabledCompat() == false) {
                runCatching { setCacheEnabledCompat(true) }
            }
            return upgraded.get() || profileController.currentProfile == AccessibilityServiceProfile.ACTIVE_FULL
        }
        return try {
            val finished = latch.await(safeTimeoutMs, TimeUnit.MILLISECONDS)
            if (!finished || readCacheEnabledCompat() == false) {
                // 等待主线程升档超时或缓存仍为 false 时，直接强制开启缓存，防止读树走未缓存慢路径
                runCatching { setCacheEnabledCompat(true) }
            }
            upgraded.get() || profileController.currentProfile == AccessibilityServiceProfile.ACTIVE_FULL
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }

    private fun readWindowRootWithPrefetch(window: AccessibilityWindowInfo): AccessibilityNodeInfo? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val prefetched = runCatching {
                window.getRoot(A11Y_PREFETCH_FLAGS)
            }.getOrNull()
            if (prefetched != null) return prefetched
        }
        return runCatching { window.root }.getOrNull()
    }

    private fun fetchDisplayWindowsBounded(
        displayId: Int,
        timeoutMs: Long = DISPLAY_WINDOWS_FETCH_TIMEOUT_MS,
    ): List<AccessibilityWindowInfo> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return emptyList()
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return runCatching { windowsOnAllDisplays.get(displayId) }.getOrNull().orEmpty()
        }
        val future = treeIpcExecutor.submit<List<AccessibilityWindowInfo>> {
            runCatching { windowsOnAllDisplays.get(displayId) }.getOrNull().orEmpty()
        }
        return try {
            future.get(timeoutMs.coerceAtLeast(250L), TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            future.cancel(true)
            Log.w(TAG, "windowsOnAllDisplays($displayId) timed out after ${timeoutMs}ms")
            emptyList()
        } catch (_: InterruptedException) {
            future.cancel(true)
            Thread.currentThread().interrupt()
            emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun fetchWindowRootBounded(
        window: AccessibilityWindowInfo,
        timeoutMs: Long = WINDOW_ROOT_FETCH_TIMEOUT_MS,
    ): AccessibilityNodeInfo? {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return readWindowRootWithPrefetch(window)
        }
        val safeTimeoutMs = timeoutMs.coerceAtLeast(150L)
        val future = treeIpcExecutor.submit<AccessibilityNodeInfo?> {
            readWindowRootWithPrefetch(window)
        }
        return try {
            future.get(safeTimeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            future.cancel(true)
            Log.w(TAG, "window.root timed out after ${safeTimeoutMs}ms")
            null
        } catch (_: InterruptedException) {
            future.cancel(true)
            Thread.currentThread().interrupt()
            null
        } catch (_: Throwable) {
            null
        }
    }

    private fun fetchActiveRootBounded(
        timeoutMs: Long = WINDOWS_FETCH_TIMEOUT_MS,
    ): AccessibilityNodeInfo? {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return runCatching { rootInActiveWindow }.getOrNull()
        }
        val future = treeIpcExecutor.submit<AccessibilityNodeInfo?> {
            runCatching { rootInActiveWindow }.getOrNull()
        }
        return try {
            future.get(timeoutMs.coerceAtLeast(500L), TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            future.cancel(true)
            Log.w(TAG, "rootInActiveWindow timed out after ${timeoutMs}ms")
            null
        } catch (_: InterruptedException) {
            future.cancel(true)
            Thread.currentThread().interrupt()
            null
        } catch (_: Throwable) {
            null
        }
    }

    private fun setCacheEnabledCompat(enabled: Boolean): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        return synchronized(cacheControlLock) {
            setCacheEnabledLocked(enabled)
        }
    }

    private fun setCacheEnabledLocked(enabled: Boolean): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        return setCacheEnabled(enabled)
    }

    private fun readCacheEnabledCompat(): Boolean? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return null
        return runCatching { isCacheEnabled() }.getOrNull()
    }

    private fun resetAccessibilityCacheIfStandby(reason: String) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        synchronized(cacheControlLock) {
            if (!AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                    currentProfile = profileController.currentProfile,
                    desiredProfile = profileController.desiredProfile,
                )
            ) {
                return
            }
            AccessibilityServiceProfilePolicy.applyCacheEnabledForProfile(
                profile = AccessibilityServiceProfile.IDLE_LIGHT,
                sdkInt = Build.VERSION.SDK_INT,
                setCacheEnabled = ::setCacheEnabledLocked,
                logInfo = { msg -> Log.i(TAG, msg) },
                logWarn = { msg -> Log.w(TAG, msg) },
                reason = reason,
            )
        }
    }

    private fun handleWatchdogForceDowngrade(decision: ProfileTransitionDecision) {
        ExecutorRuntimeState.markUiTaskLeaseExpired(decision.expiredLeaseEpoch)
        val summary = "ACTIVE_FULL 租约看门狗强制降档：ACTIVE_FULL->${decision.activeProfile.name}, " +
            "elapsed_ms=${decision.watchdogElapsedMs ?: 0L}, " +
            "reason=${decision.watchdogReason ?: AccessibilityServiceProfilePolicy.WATCHDOG_REASON_LEASE_EXPIRED}"
        Log.w(TAG, summary)
        val hook = ExecutorRuntimeState.auditLogHook
        if (hook != null) {
            runCatching {
                hook(
                    "a11y-watchdog",
                    AccessibilityServiceProfilePolicy.AUDIT_ACTION_WATCHDOG_FORCE_DOWNGRADE,
                    ErrorCodes.OK,
                    summary,
                )
            }
        } else {
            runCatching {
                getOrCreateAuditStore().append(
                    taskId = "a11y-watchdog",
                    action = AccessibilityServiceProfilePolicy.AUDIT_ACTION_WATCHDOG_FORCE_DOWNGRADE,
                    resultCode = ErrorCodes.OK,
                    localRequiresApproval = false,
                    summary = summary,
                )
            }
        }
    }

    private fun getOrCreateAuditStore(): SqliteAuditLogStore {
        return auditStore ?: SqliteAuditLogStore(this).also { auditStore = it }
    }

    fun readCurrentProfileSnapshot(
        desiredOverride: AccessibilityServiceProfile? = null,
    ): AccessibilityProfileRuntimeSnapshot = profileController.readLiveSnapshot(desiredOverride)

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val eventType = event.eventType
        if (eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
            eventType != AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED
        ) {
            return
        }

        val rawEventPkg = event.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        val hasActiveWork = ExecutorRuntimeState.hasActiveUiWork() ||
            profileController.currentProfile == AccessibilityServiceProfile.ACTIVE_FULL
        val hasActiveVirtualDisplay = ExecutorRuntimeState.hasActiveVirtualDisplay()
        AccessibilityEventEntryPolicy.dispatch(
            isPaused = ExecutorRuntimeState.isPaused.value,
            followModeState = ExecutorRuntimeState.followModeState.value,
            connectionState = ExecutorRuntimeState.connectionState.value,
            isRelayConnected = ExecutorRuntimeState.relayTransportHook?.isConnected() == true,
            hasActiveTaskOrVirtualDisplay = hasActiveWork,
            hasActiveVirtualDisplay = hasActiveVirtualDisplay,
            eventType = eventType,
            rawEventPackageName = rawEventPkg,
            eventClassName = event.className?.toString(),
            resolveDisplayAndPackageWithIpc = {
                val resolved = extractEventDisplayAndPackage(
                    event = event,
                    hasActiveVirtualDisplay = hasActiveVirtualDisplay,
                )
                resolved.displayId to resolved.packageName
            },
            updateForegroundWindow = { pkg, cls -> ExecutorRuntimeState.updateForegroundWindow(pkg, cls) },
            updateDisplayWindow = { displayId, pkg, cls -> ExecutorRuntimeState.updateDisplayWindow(displayId, pkg, cls) },
            onMuseForegroundDetected = { handleMuseForegroundDetected() },
            resolveFallbackPackage = { effectiveDisplayId ->
                ExecutorRuntimeState.getDisplayWindow(effectiveDisplayId)?.first?.trim()?.takeIf { it.isNotEmpty() }
                    ?: if (effectiveDisplayId == Display.DEFAULT_DISPLAY) {
                        ExecutorRuntimeState.foregroundPackage?.trim()?.takeIf { it.isNotEmpty() }
                    } else {
                        null
                    }
            },
            onNotifyUiSnapshot = { effectiveDisplayId, type, effectivePkg, nowMs ->
                ExecutorRuntimeState.uiSnapshotRegistry.notifyUiChanged(
                    displayId = effectiveDisplayId,
                    eventType = type,
                    packageName = effectivePkg,
                    timestampMs = nowMs,
                )
            },
            onReportUiEvent = { effectiveDisplayId, effectivePkg, type, nowMs ->
                ExecutorRuntimeState.uiEventReporterHook?.onUiEvent(
                    displayId = effectiveDisplayId,
                    packageName = effectivePkg,
                    eventType = type,
                    timestampMs = nowMs,
                )
                // 应用打开触发器：严格仅在已有活跃任务/无障碍监听活跃（PROCESS_FULL）且发生窗口状态切换时判定，待机零轮询
                if (type == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED && hasActiveWork) {
                    ExecutorRuntimeState.programTriggerRuntimeHook?.onForegroundAppChanged(
                        packageName = effectivePkg,
                        className = event.className?.toString(),
                        isListenerActive = true,
                        nowMs = nowMs,
                    )
                }
            },
        )
    }

    fun isMuseCurrentlyInForeground(): Boolean {
        val allowRootFallback = !AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
            currentProfile = profileController.currentProfile,
            desiredProfile = profileController.desiredProfile,
        )
        return AccessibilityForegroundInspector.isMuseInForeground(
            cachedForegroundPackage = ExecutorRuntimeState.foregroundPackage,
            rootNodeProvider = { rootInActiveWindow },
            packageNameExtractor = { node -> node.packageName?.toString() },
            recycleNode = ::recycleNodeSafely,
            onFallbackPackageResolved = { pkg -> ExecutorRuntimeState.updateForegroundWindow(pkg, null) },
            allowRootFallback = allowRootFallback,
        )
    }

    private fun handleMuseForegroundDetected() {
        val nowMs = System.currentTimeMillis()
        val store = getOrCreateConfigStore()
        ExecutorRuntimeState.recordMuseSeen(nowMs)
        store.setLastMuseSeenMs(nowMs)

        val paused = ExecutorRuntimeState.isPaused.value || store.isPaused()
        if (paused) {
            ExecutorRuntimeState.setPaused(true)
            return
        }

        val shouldWake = FollowModePolicy.shouldWakeOnMuseForeground(
            isPaused = false,
            isServiceRunning = ExecutorRuntimeState.isForegroundServiceRunning.value,
            followModeState = ExecutorRuntimeState.followModeState.value,
        )
        if (shouldWake) {
            store.setFollowSleeping(false)
            ExecutorRuntimeState.markFollowStandby(nowMs)
            runCatching { ExecutorForegroundService.wakeFromMuse(this) }
        }
    }

    private fun getOrCreateConfigStore(): EncryptedPairingConfigStore {
        return configStore ?: EncryptedPairingConfigStore(this).also { configStore = it }
    }

    override fun onInterrupt() {
        // 只读采集服务，无需持有长期阻塞资源
    }

    override fun onUnbind(intent: Intent?): Boolean {
        stopProfileObserver()
        cleanupBounceOverlays()
        ExecutorRuntimeState.unregisterAccessibilityService(this)
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        stopProfileObserver()
        cleanupBounceOverlays()
        releaseGestureCallbackThread()
        runCatching { treeIpcExecutor.shutdownNow() }
        runCatching { auditStore?.close() }
        auditStore = null
        ExecutorRuntimeState.unregisterAccessibilityService(this)
        super.onDestroy()
    }

    /**
     * 提供给任务入口与 app.foreground 动作的实时只读查询接口（零订阅待机下直接现查活动窗口并执行黑名单/敏感页熔断；
     * 待机态查询结束后在 finally 中强制复位无障碍节点缓存，避免 rootInActiveWindow 触发 mUsesAccessibilityCache 永久旁路）。
     */
    fun inspectForegroundWindow(): ForegroundWindowInfo {
        if (ExecutorRuntimeState.isPaused.value) {
            return AccessibilityForegroundInspector.inspect(
                isPaused = true,
                rootNode = null,
                packageNameExtractor = { _: AccessibilityNodeInfo -> null },
                recycleNode = ::recycleNodeSafely,
                fallbackPackage = null,
                fallbackClassName = null,
            )
        }
        return AccessibilityForegroundInspector.inspectWithStandbyCacheReset(
            shouldResetCache = {
                AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                    currentProfile = profileController.currentProfile,
                    desiredProfile = profileController.desiredProfile,
                )
            },
            resetCache = { resetAccessibilityCacheIfStandby("standby_foreground_inspect") },
        ) {
            val root = rootInActiveWindow ?: findMainDisplayActiveWindowRoot()
            AccessibilityForegroundInspector.inspect(
                isPaused = false,
                rootNode = root,
                packageNameExtractor = { node -> node.packageName?.toString() },
                recycleNode = ::recycleNodeSafely,
                fallbackPackage = ExecutorRuntimeState.foregroundPackage,
                fallbackClassName = ExecutorRuntimeState.foregroundClassName,
                onLivePackageResolved = { pkg -> ExecutorRuntimeState.syncLiveForegroundPackage(pkg) },
            )
        }
    }

    private fun findMainDisplayActiveWindowRoot(): AccessibilityNodeInfo? {
        val mainWindows = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { windowsOnAllDisplays.get(Display.DEFAULT_DISPLAY) }.getOrNull().orEmpty()
        } else {
            runCatching { windows }.getOrNull().orEmpty()
        }
        if (mainWindows.isEmpty()) return null
        val sorted = mainWindows.sortedWith(
            compareByDescending<AccessibilityWindowInfo> { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }
                .thenByDescending { it.isFocused }
                .thenByDescending { it.isActive }
                .thenByDescending { it.layer },
        )
        for (window in sorted) {
            if (window.type == AccessibilityWindowInfo.TYPE_INPUT_METHOD) continue
            val candidate = runCatching { window.root }.getOrNull() ?: continue
            val pkg = candidate.packageName?.toString()?.trim()
            if (!pkg.isNullOrEmpty()) {
                return candidate
            }
            recycleNodeSafely(candidate)
        }
        return null
    }

    /**
     * 提供给下一包 ui.tree 动作的只读界面树提取入口。
     */
    fun captureActiveWindowTree(maxNodes: Int = UiTreeExtractor.DEFAULT_MAX_NODES): UiTreeCaptureResult {
        ensureActiveFullForTreeRead()
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TREE_CAPTURE_DEADLINE_MS)
        val root = fetchActiveRootBounded()
        val livePkg = root?.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        val cachedPkg = ExecutorRuntimeState.foregroundPackage
        val cachedCls = ExecutorRuntimeState.foregroundClassName
        val pkg = livePkg ?: cachedPkg
        val cls = AccessibilityForegroundInspector.resolveMatchingClassName(
            livePackageName = livePkg,
            cachedPackageName = cachedPkg,
            cachedClassName = cachedCls,
        )
        if (livePkg != null) {
            ExecutorRuntimeState.syncLiveForegroundPackage(livePkg)
        }
        val adapter = root?.let { AccessibilityNodeInfoAdapter(it) }
        return try {
            UiTreeExtractor.extract(
                root = adapter,
                packageName = pkg,
                activityClassName = cls,
                isPaused = ExecutorRuntimeState.isPaused.value,
                maxNodes = maxNodes,
                deadlineNs = deadlineNs,
            )
        } finally {
            recycleNodeSafely(root)
        }
    }

    /**
     * 按 displayId 读取独立虚拟屏的无障碍界面树（通过 getWindowsOnAllDisplays，复用统一脱敏与黑名单熔断）。
     */
    fun captureDisplayWindowTree(
        displayId: Int,
        maxNodes: Int = UiTreeExtractor.DEFAULT_MAX_NODES,
    ): UiTreeCaptureResult {
        if (ExecutorRuntimeState.isPaused.value) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝读取虚拟屏界面树",
            )
        }
        if (displayId <= Display.DEFAULT_DISPLAY) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                message = "禁止对主屏或无效 displayId=$displayId 执行 display.tree，必须指定独立虚拟屏（displayId > 0）",
            )
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                message = "当前系统版本低于 Android 11 (API 30)，不支持 getWindowsOnAllDisplays",
            )
        }

        val dm = getSystemService(DISPLAY_SERVICE) as? DisplayManager
        if (dm != null && dm.getDisplay(displayId) == null) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                message = "目标虚拟屏不存在或已释放：displayId=$displayId",
            )
        }

        val totalStartNs = System.nanoTime()
        val cacheBefore = readCacheEnabledCompat()
        ensureActiveFullForTreeRead()
        val afterUpgradeNs = System.nanoTime()
        val upgradeWaitMs = TimeUnit.NANOSECONDS.toMillis((afterUpgradeNs - totalStartNs).coerceAtLeast(0L))
        val cacheAfter = readCacheEnabledCompat()

        val deadlineNs = totalStartNs + TimeUnit.MILLISECONDS.toNanos(DISPLAY_TREE_CAPTURE_DEADLINE_MS)
        val windowsStartNs = System.nanoTime()
        val windows = fetchDisplayWindowsBounded(displayId, timeoutMs = DISPLAY_WINDOWS_FETCH_TIMEOUT_MS)
        val windowsFetchMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - windowsStartNs).coerceAtLeast(0L))
        if (windows.isEmpty()) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                message = "虚拟屏 displayId=$displayId 当前无可用无障碍窗口",
                noAccessibilityWindow = true,
                stageTimings = TreeStageTimings(
                    upgradeWaitMs = upgradeWaitMs,
                    windowsFetchMs = windowsFetchMs,
                    windowCount = 0,
                    cacheEnabledBefore = cacheBefore,
                    cacheEnabledAfter = cacheAfter,
                ),
            )
        }

        val candidateWindows = windows
            .filter { it.type != AccessibilityWindowInfo.TYPE_INPUT_METHOD }
            .ifEmpty { windows }
        val sortedWindows = candidateWindows.sortedWith(
            compareByDescending<AccessibilityWindowInfo> { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }
                .thenByDescending { it.isFocused }
                .thenByDescending { it.isActive }
                .thenByDescending { it.layer },
        )

        var selectedRoot: AccessibilityNodeInfo? = null
        var selectedPkg: String? = null
        var selectedCls: String? = null
        var blockedGuard: WindowGuardResult.Blocked? = null
        var windowsChecked = 0
        val rootStartNs = System.nanoTime()
        var workerOwnsSelectedRoot = false

        try {
            for (window in sortedWindows) {
                val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
                if (remainingMs <= 150L || Thread.currentThread().isInterrupted) {
                    break
                }
                // 已命中主应用窗口根节点后，跳过非应用叠加窗，其余应用窗仅用极短预算做安全检查
                if (selectedRoot != null && window.type != AccessibilityWindowInfo.TYPE_APPLICATION) {
                    continue
                }
                val perWindowTimeoutMs = if (selectedRoot == null) {
                    minOf(WINDOW_ROOT_FETCH_TIMEOUT_MS, remainingMs)
                } else {
                    minOf(EXTRA_WINDOW_ROOT_CHECK_TIMEOUT_MS, remainingMs)
                }
                windowsChecked++
                val root = fetchWindowRootBounded(
                    window = window,
                    timeoutMs = perWindowTimeoutMs,
                ) ?: continue
                val pkg = root.packageName?.toString()
                val cls = resolveTrackedDisplayClass(displayId, pkg)
                val guard = SecurityBlacklist.evaluateWindow(pkg, cls)
                if (guard is WindowGuardResult.Blocked) {
                    recycleNodeSafely(root)
                    blockedGuard = guard
                    break
                }
                if (selectedRoot == null) {
                    selectedRoot = root
                    selectedPkg = pkg
                    selectedCls = cls
                } else {
                    recycleNodeSafely(root)
                }
            }
            val rootFetchMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - rootStartNs).coerceAtLeast(0L))

            blockedGuard?.let { blocked ->
                return UiTreeCaptureResult.Blocked(
                    errorCode = blocked.code,
                    message = blocked.reason,
                    stageTimings = TreeStageTimings(
                        upgradeWaitMs = upgradeWaitMs,
                        windowsFetchMs = windowsFetchMs,
                        rootFetchMs = rootFetchMs,
                        windowCount = windows.size,
                        windowsChecked = windowsChecked,
                        cacheEnabledBefore = cacheBefore,
                        cacheEnabledAfter = cacheAfter,
                    ),
                )
            }

            val targetRoot = selectedRoot
            if (targetRoot == null) {
                return UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 窗口根节点不可用",
                    noAccessibilityWindow = true,
                    stageTimings = TreeStageTimings(
                        upgradeWaitMs = upgradeWaitMs,
                        windowsFetchMs = windowsFetchMs,
                        rootFetchMs = rootFetchMs,
                        windowCount = windows.size,
                        windowsChecked = windowsChecked,
                        cacheEnabledBefore = cacheBefore,
                        cacheEnabledAfter = cacheAfter,
                    ),
                )
            }

            // 硬有界节点遍历：单次 getChild(i) Binder IPC 若卡顿，外层到期立刻收割已采集部分节点降级返回，绝不拖死
            val traverseStartNs = System.nanoTime()
            val remainingForTraverseMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - traverseStartNs)
                .coerceIn(MIN_TRAVERSE_BUDGET_MS, DISPLAY_TREE_TRAVERSE_BUDGET_MS)
            val traverseDeadlineNs = traverseStartNs + TimeUnit.MILLISECONDS.toNanos(remainingForTraverseMs)
            val partialNodes = java.util.Collections.synchronizedList(ArrayList<UiNodeSnapshot>(64))
            val childIpcCount = AtomicInteger(0)

            val rawExtractResult: UiTreeCaptureResult = if (Looper.myLooper() == Looper.getMainLooper()) {
                UiTreeExtractor.extract(
                    root = AccessibilityNodeInfoAdapter(targetRoot),
                    packageName = selectedPkg,
                    activityClassName = selectedCls,
                    isPaused = ExecutorRuntimeState.isPaused.value,
                    maxNodes = maxNodes,
                    deadlineNs = traverseDeadlineNs,
                    onNodeCollected = { partialNodes.add(it) },
                    onChildIpc = { childIpcCount.incrementAndGet() },
                )
            } else {
                workerOwnsSelectedRoot = true
                val extractFuture = treeIpcExecutor.submit<UiTreeCaptureResult> {
                    try {
                        UiTreeExtractor.extract(
                            root = AccessibilityNodeInfoAdapter(targetRoot),
                            packageName = selectedPkg,
                            activityClassName = selectedCls,
                            isPaused = ExecutorRuntimeState.isPaused.value,
                            maxNodes = maxNodes,
                            deadlineNs = traverseDeadlineNs,
                            onNodeCollected = { partialNodes.add(it) },
                            onChildIpc = { childIpcCount.incrementAndGet() },
                        )
                    } finally {
                        recycleNodeSafely(targetRoot)
                    }
                }
                try {
                    extractFuture.get(remainingForTraverseMs + TRAVERSE_FUTURE_GRACE_MS, TimeUnit.MILLISECONDS)
                } catch (_: TimeoutException) {
                    extractFuture.cancel(true)
                    val harvested = synchronized(partialNodes) { partialNodes.toList() }
                    val travMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - traverseStartNs).coerceAtLeast(0L))
                    Log.w(
                        TAG,
                        "display.tree traverse hard-timed out after ${travMs}ms (displayId=$displayId, partial=${harvested.size}, ipc=${childIpcCount.get()})",
                    )
                    return UiTreeExtractor.buildDegradedPartialResult(
                        collectedNodes = harvested,
                        packageName = selectedPkg,
                        activityClassName = selectedCls,
                        isPaused = ExecutorRuntimeState.isPaused.value,
                        degradeReason = "traverse_ipc_timeout",
                        stageTimings = TreeStageTimings(
                            upgradeWaitMs = upgradeWaitMs,
                            windowsFetchMs = windowsFetchMs,
                            rootFetchMs = rootFetchMs,
                            nodeTraverseMs = travMs,
                            windowCount = windows.size,
                            windowsChecked = windowsChecked,
                            childIpcCalls = childIpcCount.get(),
                            hitDeadline = true,
                            cacheEnabledBefore = cacheBefore,
                            cacheEnabledAfter = cacheAfter,
                        ),
                    )
                } catch (_: InterruptedException) {
                    extractFuture.cancel(true)
                    Thread.currentThread().interrupt()
                    val harvested = synchronized(partialNodes) { partialNodes.toList() }
                    val travMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - traverseStartNs).coerceAtLeast(0L))
                    return UiTreeExtractor.buildDegradedPartialResult(
                        collectedNodes = harvested,
                        packageName = selectedPkg,
                        activityClassName = selectedCls,
                        isPaused = ExecutorRuntimeState.isPaused.value,
                        degradeReason = "traverse_interrupted",
                        stageTimings = TreeStageTimings(
                            upgradeWaitMs = upgradeWaitMs,
                            windowsFetchMs = windowsFetchMs,
                            rootFetchMs = rootFetchMs,
                            nodeTraverseMs = travMs,
                            windowCount = windows.size,
                            windowsChecked = windowsChecked,
                            childIpcCalls = childIpcCount.get(),
                            hitDeadline = true,
                            cacheEnabledBefore = cacheBefore,
                            cacheEnabledAfter = cacheAfter,
                        ),
                    )
                } catch (t: Throwable) {
                    val travMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - traverseStartNs).coerceAtLeast(0L))
                    return UiTreeCaptureResult.Blocked(
                        errorCode = ErrorCodes.ERR_ACTION_FAILED,
                        message = "虚拟屏 displayId=$displayId 遍历界面树异常：${t.javaClass.simpleName}",
                        noAccessibilityWindow = true,
                        stageTimings = TreeStageTimings(
                            upgradeWaitMs = upgradeWaitMs,
                            windowsFetchMs = windowsFetchMs,
                            rootFetchMs = rootFetchMs,
                            nodeTraverseMs = travMs,
                            windowCount = windows.size,
                            windowsChecked = windowsChecked,
                            childIpcCalls = childIpcCount.get(),
                            cacheEnabledBefore = cacheBefore,
                            cacheEnabledAfter = cacheAfter,
                        ),
                    )
                }
            }

            val nodeTraverseMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - traverseStartNs).coerceAtLeast(0L))
            val timings = TreeStageTimings(
                upgradeWaitMs = upgradeWaitMs,
                windowsFetchMs = windowsFetchMs,
                rootFetchMs = rootFetchMs,
                nodeTraverseMs = nodeTraverseMs,
                windowCount = windows.size,
                windowsChecked = windowsChecked,
                childIpcCalls = childIpcCount.get(),
                hitDeadline = (rawExtractResult as? UiTreeCaptureResult.Success)?.payload?.degraded == true ||
                    (rawExtractResult is UiTreeCaptureResult.Blocked && rawExtractResult.noAccessibilityWindow),
                cacheEnabledBefore = cacheBefore,
                cacheEnabledAfter = cacheAfter,
            )
            return when (rawExtractResult) {
                is UiTreeCaptureResult.Success -> rawExtractResult.copy(stageTimings = timings)
                is UiTreeCaptureResult.Blocked -> rawExtractResult.copy(stageTimings = timings)
            }
        } finally {
            if (!workerOwnsSelectedRoot) {
                recycleNodeSafely(selectedRoot)
            }
        }
    }

    /**
     * 检查指定虚拟屏上的当前无障碍窗口是否命中黑名单或敏感 Activity 熔断规则。
     */
    fun inspectDisplayWindow(displayId: Int): WindowGuardResult {
        if (ExecutorRuntimeState.isPaused.value) {
            return WindowGuardResult.Blocked(
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                reason = "执行器已处于一键停用状态",
            )
        }
        if (displayId <= Display.DEFAULT_DISPLAY || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return WindowGuardResult.Allowed
        }
        val windows = runCatching { windowsOnAllDisplays.get(displayId) }.getOrNull().orEmpty()
        for (window in windows) {
            val root = runCatching { window.root }.getOrNull() ?: continue
            val pkg = try {
                root.packageName?.toString()
            } finally {
                recycleNodeSafely(root)
            }
            val cls = resolveTrackedDisplayClass(displayId, pkg)
            val guard = SecurityBlacklist.evaluateWindow(pkg, cls)
            if (guard is WindowGuardResult.Blocked) {
                return guard
            }
        }
        return WindowGuardResult.Allowed
    }

    /**
     * 在指定虚拟屏上查找聚焦或可编辑节点并执行 ACTION_SET_TEXT 填字。
     * 严禁回退至主屏 rootInActiveWindow 或全局 findFocus，并跳过 IME 窗口，防止输入法窜主屏；密码框硬拒绝。
     */
    fun performDisplayInput(
        displayId: Int,
        text: String,
        allowFocusFallback: Boolean = true,
    ): DisplayInputResult {
        if (ExecutorRuntimeState.isPaused.value) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行虚拟屏文本输入",
            )
        }
        if (displayId <= Display.DEFAULT_DISPLAY) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                message = "禁止对主屏或无效 displayId=$displayId 执行 display.input，必须指定独立虚拟屏（displayId > 0）",
            )
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                message = "当前系统版本低于 Android 11 (API 30)，不支持按虚拟屏查找无障碍节点",
            )
        }

        val dm = getSystemService(DISPLAY_SERVICE) as? DisplayManager
        if (dm != null && dm.getDisplay(displayId) == null) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                message = "目标虚拟屏不存在或已释放：displayId=$displayId",
            )
        }

        val windows = runCatching { windowsOnAllDisplays.get(displayId) }.getOrNull().orEmpty()
            .filter { w -> runCatching { w.displayId }.getOrDefault(displayId) == displayId }
        if (windows.isEmpty()) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                message = "虚拟屏 displayId=$displayId 当前无可用无障碍窗口",
            )
        }

        val sortedWindows = windows.sortedWith(
            compareByDescending<AccessibilityWindowInfo> { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }
                .thenByDescending { it.isFocused }
                .thenByDescending { it.isActive }
                .thenByDescending { it.layer },
        )

        val candidateRoots = ArrayList<AccessibilityNodeInfo>(sortedWindows.size)
        try {
            for (window in sortedWindows) {
                val root = runCatching { window.root }.getOrNull() ?: continue
                val pkg = root.packageName?.toString()
                val cls = resolveTrackedDisplayClass(displayId, pkg)
                val guard = SecurityBlacklist.evaluateWindow(pkg, cls)
                if (guard is WindowGuardResult.Blocked) {
                    recycleNodeSafely(root)
                    return DisplayInputResult.Failure(
                        errorCode = guard.code,
                        message = guard.reason,
                    )
                }
                if (window.type == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                    recycleNodeSafely(root)
                    continue
                }
                candidateRoots.add(root)
            }

            if (candidateRoots.isEmpty()) {
                return DisplayInputResult.Failure(
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 窗口根节点不可用",
                )
            }

            val clipboardBridge = createClipboardBridge()
            // 1. 优先在虚拟屏所有窗口中查找 FOCUS_INPUT 聚焦且可编辑的节点
            for (root in candidateRoots) {
                val focused = runCatching {
                    root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                }.getOrNull() ?: continue
                try {
                    val focusedDisplayId = runCatching { focused.window?.displayId }.getOrNull()
                    if (focusedDisplayId == null || focusedDisplayId == displayId) {
                        val focusedPkg = focused.packageName?.toString()
                        if (SecurityBlacklist.isSelfPackage(focusedPkg) ||
                            SecurityBlacklist.isPackageBlacklisted(focusedPkg)
                        ) {
                            return DisplayInputResult.Failure(
                                errorCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                                message = "目标聚焦节点所属应用命中安全黑名单，拒绝在虚拟屏填入文本",
                                targetWasFocused = focused.isFocused,
                                selectionPath = VirtualDisplayInputHelper.SELECTION_PATH_FOCUS_INPUT,
                            )
                        }
                        if (focused.isEditable) {
                            return VirtualDisplayInputHelper.inputIntoNode(
                                displayId = displayId,
                                target = AccessibilityNodeInfoAdapter(focused),
                                text = text,
                                clipboardBridge = clipboardBridge,
                                alreadyFocused = true,
                                allowFocusFallback = allowFocusFallback,
                                selectionPath = VirtualDisplayInputHelper.SELECTION_PATH_FOCUS_INPUT,
                            )
                        }
                    }
                } finally {
                    if (focused !== root) {
                        recycleNodeSafely(focused)
                    }
                }
            }

            // 2. 无聚焦可编辑节点时，扫描虚拟屏所有窗口找 editable 节点（优先已聚焦，其次面积最大者）
            val adapters = candidateRoots.map { AccessibilityNodeInfoAdapter(it) }
            return VirtualDisplayInputHelper.findAndInputAcrossWindows(
                displayId = displayId,
                roots = adapters,
                text = text,
                clipboardBridge = clipboardBridge,
                allowFocusFallback = allowFocusFallback,
            )
        } finally {
            candidateRoots.forEach { recycleNodeSafely(it) }
        }
    }

    private fun resolveTrackedDisplayClass(displayId: Int, packageName: String?): String? {
        val tracked = ExecutorRuntimeState.getDisplayWindow(displayId) ?: return null
        val trackedPkg = tracked.first
        return if (!packageName.isNullOrBlank() && trackedPkg.equals(packageName, ignoreCase = true)) {
            tracked.second
        } else {
            null
        }
    }

    private data class EventDisplayAndPackage(
        val displayId: Int?,
        val packageName: String?,
    )

    @Suppress("DEPRECATION")
    private fun extractEventDisplayAndPackage(
        event: AccessibilityEvent,
        hasActiveVirtualDisplay: Boolean = ExecutorRuntimeState.hasActiveVirtualDisplay(),
    ): EventDisplayAndPackage {
        val eventPkg = event.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        if (AccessibilityEventEntryPolicy.shouldSkipDisplayIpc(hasActiveVirtualDisplay)) {
            return EventDisplayAndPackage(
                displayId = Display.DEFAULT_DISPLAY,
                packageName = eventPkg,
            )
        }
        // TYPE_WINDOW_CONTENT_CHANGED 触发极高频，严禁在主线程做 event.source / windowsOnAllDisplays 同步 Binder IPC，
        // 避免阻塞主线程的 profileObserver 升档与并发 display.tree 读树。
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED) {
            val trackedVd = ExecutorRuntimeState.findTrackedVirtualDisplayForPackage(eventPkg)
            return EventDisplayAndPackage(
                displayId = trackedVd ?: Display.DEFAULT_DISPLAY,
                packageName = eventPkg,
            )
        }
        // 若已能从活跃虚拟屏包名表 O(1) 命中，直接返回，避免主线程对 TYPE_WINDOW_STATE_CHANGED 做同步 event.source IPC
        if (eventPkg != null) {
            val fastTrackedVd = ExecutorRuntimeState.findTrackedVirtualDisplayForPackage(eventPkg)
            if (fastTrackedVd != null) {
                return EventDisplayAndPackage(
                    displayId = fastTrackedVd,
                    packageName = eventPkg,
                )
            }
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            val sourcePkg = if (eventPkg == null) {
                runCatching {
                    val source = event.source ?: return@runCatching null
                    try {
                        source.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                    } finally {
                        recycleNodeSafely(source)
                    }
                }.getOrNull()
            } else {
                null
            }
            return EventDisplayAndPackage(
                displayId = null,
                packageName = eventPkg ?: sourcePkg,
            )
        }

        var resolvedDisplayId: Int? = null
        var sourcePkg: String? = null
        runCatching {
            val source = event.source
            if (source != null) {
                try {
                    resolvedDisplayId = source.window?.displayId
                    if (eventPkg == null) {
                        sourcePkg = source.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                    }
                } finally {
                    recycleNodeSafely(source)
                }
            }
        }

        if (resolvedDisplayId == null) {
            resolvedDisplayId = ExecutorRuntimeState.findTrackedVirtualDisplayForPackage(eventPkg ?: sourcePkg)
        }

        return EventDisplayAndPackage(
            displayId = resolvedDisplayId,
            packageName = eventPkg ?: sourcePkg,
        )
    }

    private fun findDisplayIdByWindowId(windowId: Int): Int? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || windowId < 0) return null
        return runCatching {
            val allDisplays = windowsOnAllDisplays
            for (i in 0 until allDisplays.size()) {
                val dId = allDisplays.keyAt(i)
                val windows = allDisplays.valueAt(i) ?: continue
                if (windows.any { it.id == windowId }) {
                    return@runCatching dId
                }
            }
            null
        }.getOrNull()
    }

    /**
     * 在屏幕指定坐标派发短按点击手势（同步等待手势回调返回结果）。
     */
    fun dispatchTap(x: Float, y: Float): Boolean {
        if (!areValidCoordinates(x, y)) return false
        val path = Path().apply {
            moveTo(x, y)
        }
        return dispatchGestureSync(path, DEFAULT_TAP_DURATION_MS)
    }

    fun dispatchTap(x: Int, y: Int): Boolean = dispatchTap(x.toFloat(), y.toFloat())

    /**
     * 在屏幕指定坐标派发长按手势（同步等待手势回调返回结果）。
     */
    fun dispatchLongPress(
        x: Float,
        y: Float,
        durationMs: Long = DEFAULT_LONG_PRESS_DURATION_MS,
    ): Boolean {
        if (!areValidCoordinates(x, y)) return false
        val path = Path().apply {
            moveTo(x, y)
        }
        return dispatchGestureSync(path, durationMs)
    }

    fun dispatchLongPress(
        x: Int,
        y: Int,
        durationMs: Long = DEFAULT_LONG_PRESS_DURATION_MS,
    ): Boolean = dispatchLongPress(x.toFloat(), y.toFloat(), durationMs)

    /**
     * 从 (x1, y1) 到 (x2, y2) 派发滑动手势（同步等待手势回调返回结果）。
     */
    fun dispatchSwipe(
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long = DEFAULT_SWIPE_DURATION_MS,
    ): Boolean {
        if (!areValidCoordinates(x1, y1, x2, y2)) return false
        val path = Path().apply {
            moveTo(x1, y1)
            lineTo(x2, y2)
        }
        return dispatchGestureSync(path, durationMs)
    }

    fun dispatchSwipe(
        x1: Int,
        y1: Int,
        x2: Int,
        y2: Int,
        durationMs: Long = DEFAULT_SWIPE_DURATION_MS,
    ): Boolean = dispatchSwipe(x1.toFloat(), y1.toFloat(), x2.toFloat(), y2.toFloat(), durationMs)

    /**
     * 按文本或内容描述查找当前活动窗口中的节点（优先精确匹配，自动过滤黑名单与密码节点）。
     */
    fun findNodeByText(text: String): AccessibilityNodeInfo? {
        if (text.isBlank()) return null
        val root = rootInActiveWindow ?: return null
        if (!isWindowAllowedForRoot(root)) {
            recycleNodeSafely(root)
            return null
        }

        val matches = runCatching { root.findAccessibilityNodeInfosByText(text) }.getOrNull().orEmpty()
        val eligible = matches.filter { node ->
            !SecurityBlacklist.isPackageBlacklisted(node.packageName?.toString()) &&
                !isPasswordInputNode(node)
        }
        val selected = eligible.firstOrNull { node ->
            node.text?.toString() == text || node.contentDescription?.toString() == text
        } ?: eligible.firstOrNull()

        matches.forEach { node ->
            if (node !== selected) {
                recycleNodeSafely(node)
            }
        }
        if (root !== selected) {
            recycleNodeSafely(root)
        }
        return selected
    }

    /**
     * 按资源 ID 查找当前活动窗口中的节点（自动过滤黑名单包名节点）。
     */
    fun findNodeByViewId(viewId: String): AccessibilityNodeInfo? {
        if (viewId.isBlank()) return null
        val root = rootInActiveWindow ?: return null
        if (!isWindowAllowedForRoot(root)) {
            recycleNodeSafely(root)
            return null
        }

        val matches = runCatching { root.findAccessibilityNodeInfosByViewId(viewId) }.getOrNull().orEmpty()
        val selected = matches.firstOrNull { node ->
            !SecurityBlacklist.isPackageBlacklisted(node.packageName?.toString())
        }

        matches.forEach { node ->
            if (node !== selected) {
                recycleNodeSafely(node)
            }
        }
        if (root !== selected) {
            recycleNodeSafely(root)
        }
        return selected
    }

    /**
     * 只读检查当前主屏聚焦输入框的元数据（绝不读取用户输入文本 text，仅用于密码/OTP 主屏交接判定）。
     */
    fun inspectFocusedInputNode(): FocusedInputMetadata? {
        if (ExecutorRuntimeState.isPaused.value) return null
        val root = rootInActiveWindow
        var focusedFromService: AccessibilityNodeInfo? = null
        var focusedFromRoot: AccessibilityNodeInfo? = null
        return try {
            focusedFromService = runCatching {
                findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
            }.getOrNull()
            val target = focusedFromService ?: run {
                focusedFromRoot = runCatching {
                    root?.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                }.getOrNull()
                focusedFromRoot
            } ?: return null

            FocusedInputMetadata(
                packageName = target.packageName?.toString() ?: root?.packageName?.toString() ?: ExecutorRuntimeState.foregroundPackage,
                className = target.className?.toString(),
                viewIdResourceName = target.viewIdResourceName,
                hintText = target.hintText?.toString(),
                contentDescription = target.contentDescription?.toString(),
                isEditable = target.isEditable,
                isPassword = target.isPassword,
                isPasswordInputType = isPasswordInputTypeValue(target.inputType),
                inputType = target.inputType,
            )
        } finally {
            if (focusedFromService != null && focusedFromService !== root) {
                recycleNodeSafely(focusedFromService)
            }
            if (focusedFromRoot != null && focusedFromRoot !== root) {
                recycleNodeSafely(focusedFromRoot)
            }
            recycleNodeSafely(root)
        }
    }

    /**
     * 只读检查指定虚拟屏上当前聚焦或目标可编辑节点的元数据（绝不读取用户输入文本 text）。
     */
    fun inspectDisplayTargetInputNode(displayId: Int): FocusedInputMetadata? {
        if (ExecutorRuntimeState.isPaused.value) return null
        if (displayId <= Display.DEFAULT_DISPLAY || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return null
        }
        val windows = runCatching { windowsOnAllDisplays.get(displayId) }.getOrNull().orEmpty()
            .filter { w -> runCatching { w.displayId }.getOrDefault(displayId) == displayId }
        if (windows.isEmpty()) return null

        val sortedWindows = windows.sortedWith(
            compareByDescending<AccessibilityWindowInfo> { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }
                .thenByDescending { it.isFocused }
                .thenByDescending { it.isActive }
                .thenByDescending { it.layer },
        )

        val candidateRoots = ArrayList<AccessibilityNodeInfo>(sortedWindows.size)
        try {
            for (window in sortedWindows) {
                if (window.type == AccessibilityWindowInfo.TYPE_INPUT_METHOD) continue
                val root = runCatching { window.root }.getOrNull() ?: continue
                candidateRoots.add(root)
            }
            for (root in candidateRoots) {
                val focused = runCatching { root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) }.getOrNull()
                if (focused != null) {
                    try {
                        val focusedDisplayId = runCatching { focused.window?.displayId }.getOrNull()
                        if ((focusedDisplayId == null || focusedDisplayId == displayId) && focused.isEditable) {
                            return FocusedInputMetadata(
                                packageName = focused.packageName?.toString() ?: root.packageName?.toString(),
                                className = focused.className?.toString(),
                                viewIdResourceName = focused.viewIdResourceName,
                                hintText = focused.hintText?.toString(),
                                contentDescription = focused.contentDescription?.toString(),
                                isEditable = focused.isEditable,
                                isPassword = focused.isPassword,
                                isPasswordInputType = isPasswordInputTypeValue(focused.inputType),
                                inputType = focused.inputType,
                            )
                        }
                    } finally {
                        if (focused !== root) recycleNodeSafely(focused)
                    }
                }
            }
            // 回退：BFS 扫描第一个可编辑密码/OTP 输入框或面积最大的可编辑节点
            var fallbackMeta: FocusedInputMetadata? = null
            var fallbackArea = -1L
            for (root in candidateRoots) {
                val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Boolean>>()
                queue.addLast(root to false)
                var visited = 0
                while (queue.isNotEmpty() && visited < 500) {
                    val (node, shouldRecycle) = queue.removeFirst()
                    try {
                        visited++
                        if (node.isEditable) {
                            val meta = FocusedInputMetadata(
                                packageName = node.packageName?.toString() ?: root.packageName?.toString(),
                                className = node.className?.toString(),
                                viewIdResourceName = node.viewIdResourceName,
                                hintText = node.hintText?.toString(),
                                contentDescription = node.contentDescription?.toString(),
                                isEditable = node.isEditable,
                                isPassword = node.isPassword,
                                isPasswordInputType = isPasswordInputTypeValue(node.inputType),
                                inputType = node.inputType,
                            )
                            if (meta.isPassword || meta.isPasswordInputType) {
                                return meta
                            }
                            val rect = Rect()
                            node.getBoundsInScreen(rect)
                            val area = (rect.right - rect.left).toLong().coerceAtLeast(0L) *
                                (rect.bottom - rect.top).toLong().coerceAtLeast(0L)
                            if (area > fallbackArea) {
                                fallbackArea = area
                                fallbackMeta = meta
                            }
                        }
                        val childCount = node.childCount
                        for (i in 0 until childCount) {
                            if (visited + queue.size >= 500) break
                            val child = node.getChild(i) ?: continue
                            queue.addLast(child to true)
                        }
                    } finally {
                        if (shouldRecycle) recycleNodeSafely(node)
                    }
                }
                while (queue.isNotEmpty()) {
                    val (rem, rec) = queue.removeFirst()
                    if (rec) recycleNodeSafely(rem)
                }
            }
            return fallbackMeta
        } finally {
            candidateRoots.forEach { recycleNodeSafely(it) }
        }
    }

    /**
     * 向当前持有输入焦点的可编辑节点设置文本；命中停用、黑名单/敏感页或密码框时拒绝执行。
     */
    fun setFocusedText(text: String): Boolean {
        if (ExecutorRuntimeState.isPaused.value) return false
        val root = rootInActiveWindow
        if (!isWindowAllowedForRoot(root)) {
            recycleNodeSafely(root)
            return false
        }

        var focusedFromService: AccessibilityNodeInfo? = null
        var focusedFromRoot: AccessibilityNodeInfo? = null
        try {
            focusedFromService = runCatching {
                findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
            }.getOrNull()
            val target = focusedFromService ?: run {
                focusedFromRoot = runCatching {
                    root?.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                }.getOrNull()
                focusedFromRoot
            } ?: return false

            if (SecurityBlacklist.isPackageBlacklisted(target.packageName?.toString())) {
                return false
            }
            if (!target.isEditable) {
                return false
            }
            if (isPasswordInputNode(target)) {
                return false
            }

            val args = Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
            }
            return target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        } finally {
            if (focusedFromService != null && focusedFromService !== root) {
                recycleNodeSafely(focusedFromService)
            }
            if (focusedFromRoot != null && focusedFromRoot !== root) {
                recycleNodeSafely(focusedFromRoot)
            }
            recycleNodeSafely(root)
        }
    }

    /**
     * 执行系统全局返回动作。
     */
    fun globalBack(): Boolean {
        if (ExecutorRuntimeState.isPaused.value) return false
        return performGlobalAction(GLOBAL_ACTION_BACK)
    }

    /**
     * 执行系统全局回到桌面动作。
     */
    fun globalHome(): Boolean {
        if (ExecutorRuntimeState.isPaused.value) return false
        return performGlobalAction(GLOBAL_ACTION_HOME)
    }

    /**
     * 执行扩展系统全局动作（notifications/quick_settings/recents/split_screen/lock_screen/power_dialog），
     * 并对机型/版本不支持的情况返回明确 Unsupported 结果。
     */
    fun performSupportedGlobalAction(spec: SupportedGlobalAction): GlobalActionExecutionResult {
        if (ExecutorRuntimeState.isPaused.value) {
            return GlobalActionExecutionResult.Failed(
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行全局动作",
            )
        }
        if (Build.VERSION.SDK_INT < spec.minSdk) {
            return GlobalActionExecutionResult.Unsupported(
                "当前系统版本 (API ${Build.VERSION.SDK_INT}) 不支持全局动作 ${spec.wireName}（最低要求 API ${spec.minSdk}）",
            )
        }
        val ok = runCatching { performGlobalAction(spec.globalActionId) }.getOrDefault(false)
        if (ok) {
            return GlobalActionExecutionResult.Success
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val supportedIds = runCatching { systemActions.map { it.id }.toSet() }.getOrNull()
            if (!supportedIds.isNullOrEmpty() && spec.globalActionId !in supportedIds) {
                return GlobalActionExecutionResult.Unsupported(
                    "当前机型/系统不支持全局动作 ${spec.wireName}（systemActions 未声明 actionId=${spec.globalActionId}）",
                )
            }
        }
        if (spec == SupportedGlobalAction.SPLIT_SCREEN) {
            val isLowRam = runCatching {
                (getSystemService(ACTIVITY_SERVICE) as? ActivityManager)?.isLowRamDevice == true
            }.getOrDefault(false)
            if (isLowRam) {
                return GlobalActionExecutionResult.Unsupported(
                    "当前设备为低内存模式，不支持分屏全局动作 split_screen",
                )
            }
        }
        return GlobalActionExecutionResult.Failed(
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = "系统全局动作 ${spec.wireName} 执行失败（当前页面或机型可能不支持）",
        )
    }

    private fun dispatchGestureSync(path: Path, durationMs: Long): Boolean {
        if (!isCurrentWindowAllowed()) return false
        if (durationMs <= 0L) return false

        val maxDuration = runCatching { GestureDescription.getMaxGestureDuration() }
            .getOrDefault(DEFAULT_MAX_GESTURE_DURATION_MS)
            .coerceAtLeast(1L)
        val safeDuration = durationMs.coerceIn(1L, maxDuration)

        val gesture = try {
            val stroke = GestureDescription.StrokeDescription(path, 0L, safeDuration)
            GestureDescription.Builder().addStroke(stroke).build()
        } catch (_: Exception) {
            return false
        }

        val completed = AtomicBoolean(false)
        val latch = CountDownLatch(1)
        val callback = object : GestureResultCallback() {
            override fun onCompleted(gestureDescription: GestureDescription?) {
                completed.set(true)
                latch.countDown()
            }

            override fun onCancelled(gestureDescription: GestureDescription?) {
                completed.set(false)
                latch.countDown()
            }
        }

        val handler = getOrCreateGestureCallbackHandler()
        val dispatched = try {
            dispatchGesture(gesture, callback, handler)
        } catch (_: Exception) {
            false
        }
        if (!dispatched) return false

        val waitTimeoutMs = (safeDuration + GESTURE_CALLBACK_TIMEOUT_BUFFER_MS)
            .coerceAtLeast(MIN_GESTURE_WAIT_TIMEOUT_MS)
        return try {
            val finished = latch.await(waitTimeoutMs, TimeUnit.MILLISECONDS)
            finished && completed.get()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }

    private fun isCurrentWindowAllowed(): Boolean {
        if (ExecutorRuntimeState.isPaused.value) return false
        val root = rootInActiveWindow
        return try {
            isWindowAllowedForRoot(root)
        } finally {
            recycleNodeSafely(root)
        }
    }

    private fun isWindowAllowedForRoot(root: AccessibilityNodeInfo?): Boolean {
        if (ExecutorRuntimeState.isPaused.value) return false
        val livePkg = root?.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        val cachedPkg = ExecutorRuntimeState.foregroundPackage
        val cachedCls = ExecutorRuntimeState.foregroundClassName
        val pkg = livePkg ?: cachedPkg
        val cls = AccessibilityForegroundInspector.resolveMatchingClassName(
            livePackageName = livePkg,
            cachedPackageName = cachedPkg,
            cachedClassName = cachedCls,
        )
        if (livePkg != null) {
            ExecutorRuntimeState.syncLiveForegroundPackage(livePkg)
        }
        return SecurityBlacklist.evaluateWindow(pkg, cls) == WindowGuardResult.Allowed
    }

    private fun isPasswordInputNode(node: AccessibilityNodeInfo): Boolean {
        if (node.isPassword || isPasswordInputTypeValue(node.inputType)) return true

        val combinedMeta = listOfNotNull(
            node.viewIdResourceName,
            node.hintText?.toString(),
        ).joinToString(" ").lowercase()
        if (combinedMeta.isBlank()) return false
        return PASSWORD_FIELD_KEYWORDS.any { combinedMeta.contains(it) }
    }

    private fun areValidCoordinates(vararg coords: Float): Boolean {
        return coords.all { it.isFinite() && it >= 0f }
    }

    private fun getOrCreateGestureCallbackHandler(): Handler {
        gestureCallbackHandler?.let { existing ->
            if (existing.looper.thread.isAlive) return existing
        }
        return synchronized(gestureHandlerLock) {
            val existing = gestureCallbackHandler
            if (existing != null && existing.looper.thread.isAlive) {
                existing
            } else {
                val thread = HandlerThread("MuseGestureCallback").apply { start() }
                val handler = Handler(thread.looper)
                gestureCallbackThread = thread
                gestureCallbackHandler = handler
                handler
            }
        }
    }

    private fun releaseGestureCallbackThread() {
        synchronized(gestureHandlerLock) {
            gestureCallbackThread?.quitSafely()
            gestureCallbackThread = null
            gestureCallbackHandler = null
        }
    }

    private fun createClipboardBridge(): ClipboardBridge {
        return object : ClipboardBridge {
            override fun setText(text: String): Boolean {
                return runCatching {
                    runOnMainThreadSync {
                        val clipboard = getSystemService(CLIPBOARD_SERVICE) as? ClipboardManager
                            ?: return@runOnMainThreadSync false
                        clipboard.setPrimaryClip(ClipData.newPlainText("muse_input", text))
                        true
                    }
                }.getOrDefault(false)
            }

            override fun clear() {
                runCatching {
                    runOnMainThreadSync {
                        val clipboard = getSystemService(CLIPBOARD_SERVICE) as? ClipboardManager
                            ?: return@runOnMainThreadSync
                        runCatching {
                            clipboard.clearPrimaryClip()
                        }.onFailure {
                            runCatching {
                                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                            }
                        }
                    }
                }
            }
        }
    }

    private fun <T> runOnMainThreadSync(block: () -> T): T {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return block()
        }
        val latch = CountDownLatch(1)
        var result: Result<T>? = null
        Handler(Looper.getMainLooper()).post {
            result = runCatching(block)
            latch.countDown()
        }
        if (!latch.await(CLIPBOARD_OP_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
            throw IllegalStateException("Main thread clipboard operation timed out")
        }
        return result!!.getOrThrow()
    }

    @Suppress("DEPRECATION")
    private fun recycleNodeSafely(node: AccessibilityNodeInfo?) {
        if (node != null) {
            runCatching { node.recycle() }
        }
    }

    private class AccessibilityNodeInfoAdapter(
        private val info: AccessibilityNodeInfo,
    ) : AccessibleNodeLike {
        override val packageName: String?
            get() = info.packageName?.toString()

        override val className: String?
            get() = info.className?.toString()

        override val viewIdResourceName: String?
            get() = info.viewIdResourceName

        override val text: String?
            get() = info.text?.toString()

        override val contentDescription: String?
            get() = info.contentDescription?.toString()

        override val hintText: String?
            get() = info.hintText?.toString()

        override val bounds: UiBounds
            get() {
                val rect = Rect()
                info.getBoundsInScreen(rect)
                return UiBounds(rect.left, rect.top, rect.right, rect.bottom)
            }

        override val isClickable: Boolean
            get() = info.isClickable

        override val isEditable: Boolean
            get() = info.isEditable

        override val isPassword: Boolean
            get() = info.isPassword

        override val isEnabled: Boolean
            get() = info.isEnabled

        override val isFocused: Boolean
            get() = info.isFocused

        override val isScrollable: Boolean
            get() = info.isScrollable

        override val isVisibleToUser: Boolean
            get() = info.isVisibleToUser

        override val isPasswordInputType: Boolean
            get() = isPasswordInputTypeValue(info.inputType)

        override val childCount: Int
            get() = info.childCount

        override fun childAt(index: Int): AccessibleNodeLike? {
            val child = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                runCatching { info.getChild(index, A11Y_PREFETCH_FLAGS) }.getOrNull()
                    ?: runCatching { info.getChild(index) }.getOrNull()
            } else {
                runCatching { info.getChild(index) }.getOrNull()
            } ?: return null
            return AccessibilityNodeInfoAdapter(child)
        }

        override fun performClick(): Boolean = info.performAction(AccessibilityNodeInfo.ACTION_CLICK)

        override fun performFocus(): Boolean = info.performAction(AccessibilityNodeInfo.ACTION_FOCUS)

        override fun performSetText(text: String): Boolean {
            val args = Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
            }
            return info.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        }

        override fun performPaste(): Boolean = info.performAction(AccessibilityNodeInfo.ACTION_PASTE)

        override fun refresh(): Boolean = info.refresh()

        @Suppress("DEPRECATION")
        override fun release() {
            runCatching { info.recycle() }
        }
    }

    /**
     * 为 ui.capture 主屏截图现查前台包名、类名、页面标题与是否存在可见密码输入框（零落盘、待机缓存复位）。
     */
    fun inspectForegroundForCapture(): MainScreenForegroundState {
        return AccessibilityForegroundInspector.inspectWithStandbyCacheReset(
            shouldResetCache = {
                AccessibilityServiceProfilePolicy.shouldResetCacheAfterStandbyInspection(
                    currentProfile = profileController.currentProfile,
                    desiredProfile = profileController.desiredProfile,
                )
            },
            resetCache = { resetAccessibilityCacheIfStandby("standby_capture_inspect") },
        ) {
            val root = rootInActiveWindow ?: findMainDisplayActiveWindowRoot()
            var livePkg: String? = null
            var pageTitle: String? = null
            var hasPasswordField = false
            try {
                if (root != null) {
                    livePkg = root.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                    val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Boolean>>()
                    queue.addLast(root to false)
                    var visited = 0
                    val titleHints = listOf(
                        "action_bar",
                        "toolbar",
                        "collapsing_toolbar",
                        "alerttitle",
                        "permission_message",
                        "install_confirm",
                        "app_name",
                        "header_title",
                    )
                    while (queue.isNotEmpty() && visited < 120) {
                        val (node, shouldRecycle) = queue.removeFirst()
                        try {
                            visited++
                            val visible = runCatching { node.isVisibleToUser }.getOrDefault(true)
                            if (visible) {
                                val vid = node.viewIdResourceName?.lowercase().orEmpty()
                                if (pageTitle == null && vid.isNotEmpty() && titleHints.any { vid.contains(it) }) {
                                    pageTitle = node.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
                                }
                                if (!hasPasswordField) {
                                    val isPwd = node.isPassword || isPasswordInputTypeValue(node.inputType)
                                    val hint = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                        node.hintText?.toString()
                                    } else {
                                        null
                                    }
                                    if (SensitiveDataRedactor.isPasswordOrSensitiveNode(
                                            isPassword = isPwd,
                                            viewIdResourceName = node.viewIdResourceName,
                                            hintText = hint,
                                            className = node.className?.toString(),
                                        )
                                    ) {
                                        hasPasswordField = true
                                    }
                                }
                            }
                            if (visited < 120) {
                                val count = node.childCount
                                for (i in 0 until count) {
                                    if (visited + queue.size >= 120) break
                                    val child = runCatching { node.getChild(i) }.getOrNull() ?: continue
                                    queue.addLast(child to true)
                                }
                            }
                        } finally {
                            if (shouldRecycle) {
                                recycleNodeSafely(node)
                            }
                        }
                    }
                    while (queue.isNotEmpty()) {
                        val (remaining, shouldRecycle) = queue.removeFirst()
                        if (shouldRecycle) {
                            recycleNodeSafely(remaining)
                        }
                    }
                }
            } finally {
                recycleNodeSafely(root)
            }
            val cachedPkg = ExecutorRuntimeState.foregroundPackage
            val cachedCls = ExecutorRuntimeState.foregroundClassName
            val effectivePkg = livePkg ?: cachedPkg?.trim()?.takeIf { it.isNotEmpty() }
            val effectiveCls = AccessibilityForegroundInspector.resolveMatchingClassName(
                livePackageName = livePkg,
                cachedPackageName = cachedPkg,
                cachedClassName = cachedCls,
            )
            if (livePkg != null) {
                ExecutorRuntimeState.syncLiveForegroundPackage(livePkg)
            }
            MainScreenForegroundState(
                packageName = effectivePkg,
                activityClassName = effectiveCls,
                pageTitle = pageTitle,
                hasSensitivePasswordField = hasPasswordField,
            )
        }
    }

    /**
     * 主屏截图（ui.capture）：经无障碍 takeScreenshot 采集单帧，复查黑名单/敏感页/密码页与 FLAG_SECURE 黑帧，
     * 并按 CaptureEnvelopeBudget 自适应压缩为 JPEG 字节数组（全程内存处理，绝不落盘）。
     */
    fun captureMainScreenJpeg(
        maxWidth: Int,
        quality: Int,
        timeoutMs: Long = OCR_SCREENSHOT_TIMEOUT_MS,
    ): MainScreenJpegResult {
        if (ExecutorRuntimeState.isPaused.value) {
            return MainScreenJpegResult.Failure(
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝主屏截图",
            )
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return MainScreenJpegResult.Failure(
                code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
                message = "当前系统版本低于 Android 11 (API 30)，无障碍不支持主屏截图",
            )
        }
        val fgState = inspectForegroundForCapture()
        when (val guard = MainScreenCaptureGuard.evaluateForeground(isPaused = false, state = fgState)) {
            is WindowGuardResult.Blocked -> return MainScreenJpegResult.Failure(
                code = guard.code,
                message = guard.reason,
            )
            WindowGuardResult.Allowed -> Unit
        }

        val latch = CountDownLatch(1)
        val bitmapRef = AtomicReference<Bitmap?>(null)
        val errorCodeRef = AtomicInteger(0)
        try {
            takeScreenshot(
                Display.DEFAULT_DISPLAY,
                mainExecutor,
                object : TakeScreenshotCallback {
                    override fun onSuccess(screenshot: ScreenshotResult) {
                        val hwBuffer = screenshot.hardwareBuffer
                        try {
                            val hwBitmap = Bitmap.wrapHardwareBuffer(hwBuffer, screenshot.colorSpace)
                            val swBitmap = hwBitmap?.copy(Bitmap.Config.ARGB_8888, false)
                            if (hwBitmap != null && hwBitmap !== swBitmap) {
                                runCatching { hwBitmap.recycle() }
                            }
                            bitmapRef.set(swBitmap)
                        } catch (_: Throwable) {
                            bitmapRef.set(null)
                        } finally {
                            runCatching { hwBuffer.close() }
                            latch.countDown()
                        }
                    }

                    override fun onFailure(errorCode: Int) {
                        errorCodeRef.set(errorCode)
                        bitmapRef.set(null)
                        latch.countDown()
                    }
                },
            )
            if (!latch.await(timeoutMs.coerceIn(1_000L, 10_000L), TimeUnit.MILLISECONDS)) {
                return MainScreenJpegResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "无障碍主屏截图超时",
                )
            }
        } catch (e: Throwable) {
            return MainScreenJpegResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "调用无障碍主屏截图异常：${e.javaClass.simpleName}",
            )
        }

        val rawBitmap = bitmapRef.get()
        if (rawBitmap == null) {
            val errCode = errorCodeRef.get()
            // AccessibilityService.ERROR_TAKE_SCREENSHOT_SECURE_WINDOW == 5 (API 33+)
            if (errCode == 5) {
                return MainScreenJpegResult.SecureWindowBlocked(
                    message = "${BlackFrameDetector.MESSAGE_SUSPECTED_SECURE_WINDOW}：系统拒绝截取安全窗口（errorCode=$errCode）",
                )
            }
            if (errCode == ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT) {
                return MainScreenJpegResult.Failure(
                    code = ErrorCodes.ERR_DEVICE_BUSY,
                    message = "主屏截图调用过于频繁，请稍后重试（errorCode=$errCode）",
                )
            }
            if (errCode == ERROR_TAKE_SCREENSHOT_NO_ACCESSIBILITY_ACCESS) {
                return MainScreenJpegResult.Failure(
                    code = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                    message = "无障碍服务缺少截图权限（errorCode=$errCode）",
                )
            }
            return MainScreenJpegResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "无障碍主屏截图失败（errorCode=$errCode）",
            )
        }

        try {
            val blackFrame = BlackFrameDetector.analyzeBitmap(rawBitmap)
            if (blackFrame.isBlackFrame) {
                return MainScreenJpegResult.SecureWindowBlocked(
                    message = "${BlackFrameDetector.MESSAGE_SUSPECTED_SECURE_WINDOW}：主屏截图检测到纯黑安全帧已拦截",
                    sampleCount = blackFrame.sampleCount,
                    meanLuminance = blackFrame.meanLuminance,
                    luminanceVariance = blackFrame.luminanceVariance,
                )
            }

            val origWidth = rawBitmap.width.coerceAtLeast(1)
            val origHeight = rawBitmap.height.coerceAtLeast(1)
            val plan = CaptureEnvelopeBudget.buildAttemptPlan(maxWidth, quality)
            var lastBytes = 0
            var lastSpec = plan.first()

            for ((idx, spec) in plan.withIndex()) {
                lastSpec = spec
                val (targetW, targetH) = OcrCoordinateMapper.computeScaledDimensions(
                    srcWidth = origWidth,
                    srcHeight = origHeight,
                    maxWidth = spec.maxWidth,
                )
                val scaled = if (targetW < origWidth) {
                    runCatching { Bitmap.createScaledBitmap(rawBitmap, targetW, targetH, true) }.getOrNull()
                        ?: rawBitmap
                } else {
                    rawBitmap
                }
                val encodedBytes = try {
                    val out = ByteArrayOutputStream()
                    val ok = scaled.compress(Bitmap.CompressFormat.JPEG, spec.quality.coerceIn(1, 100), out)
                    if (!ok) ByteArray(0) else out.toByteArray()
                } finally {
                    if (scaled !== rawBitmap && !scaled.isRecycled) {
                        runCatching { scaled.recycle() }
                    }
                }

                if (encodedBytes.isEmpty()) {
                    return MainScreenJpegResult.Failure(
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "主屏截图 JPEG 编码失败",
                    )
                }
                if (encodedBytes.size <= CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES) {
                    return MainScreenJpegResult.Success(
                        bytes = encodedBytes,
                        width = targetW,
                        height = targetH,
                        actualMaxWidth = spec.maxWidth,
                        actualQuality = spec.quality,
                        steppedDown = idx > 0,
                        attempts = idx + 1,
                    )
                }
                lastBytes = encodedBytes.size
            }

            val estEnv = io.github.wonceylan.wishghost.mirror.H264Chunker.estimateEnvelopeBytes(lastBytes)
            return MainScreenJpegResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "主屏截图经自适应压缩仍超出信封上限（raw=${lastBytes}B, est_env=${estEnv}B, max_raw=${CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES}B, last=${lastSpec.maxWidth}px/q${lastSpec.quality}）",
            )
        } finally {
            if (!rawBitmap.isRecycled) {
                runCatching { rawBitmap.recycle() }
            }
        }
    }

    /**
     * 仅用于本地端侧 ML Kit OCR 兜底的内存单帧采集（Android 11+ / API 30+）：
     * - 采集前强制复查一键停用与黑名单/敏感 Activity 熔断；
     * - 图像仅在内存中临时转换软件 Bitmap，绝不落盘、绝不上传，由调用方在 finally 中立即 recycle()。
     */
    fun captureLocalScreenshotForOcr(timeoutMs: Long = OCR_SCREENSHOT_TIMEOUT_MS): OcrImageFrame? {
        if (ExecutorRuntimeState.isPaused.value) return null
        val fg = inspectForegroundWindow()
        if (fg.blocked) return null
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null

        val latch = CountDownLatch(1)
        val resultRef = AtomicReference<Bitmap?>(null)
        try {
            takeScreenshot(
                Display.DEFAULT_DISPLAY,
                mainExecutor,
                object : TakeScreenshotCallback {
                    override fun onSuccess(screenshot: ScreenshotResult) {
                        val hwBuffer = screenshot.hardwareBuffer
                        try {
                            val hwBitmap = Bitmap.wrapHardwareBuffer(hwBuffer, screenshot.colorSpace)
                            val swBitmap = hwBitmap?.copy(Bitmap.Config.ARGB_8888, false)
                            if (hwBitmap != null && hwBitmap !== swBitmap) {
                                runCatching { hwBitmap.recycle() }
                            }
                            resultRef.set(swBitmap)
                        } catch (_: Throwable) {
                            resultRef.set(null)
                        } finally {
                            runCatching { hwBuffer.close() }
                            latch.countDown()
                        }
                    }

                    override fun onFailure(errorCode: Int) {
                        resultRef.set(null)
                        latch.countDown()
                    }
                },
            )
            if (!latch.await(timeoutMs.coerceIn(1_000L, 10_000L), TimeUnit.MILLISECONDS)) {
                return null
            }
        } catch (_: Throwable) {
            return null
        }

        val rawBitmap = resultRef.get() ?: return null
        val origWidth = rawBitmap.width.coerceAtLeast(1)
        val origHeight = rawBitmap.height.coerceAtLeast(1)
        val displayWidth = resources.displayMetrics.widthPixels.takeIf { it > 0 } ?: origWidth
        val displayHeight = resources.displayMetrics.heightPixels.takeIf { it > 0 } ?: origHeight
        val blackFrameAnalysis = BlackFrameDetector.analyzeBitmap(rawBitmap)
        if (blackFrameAnalysis.isBlackFrame) {
            if (!rawBitmap.isRecycled) {
                runCatching { rawBitmap.recycle() }
            }
            return OcrImageFrame(
                frameWidth = origWidth,
                frameHeight = origHeight,
                displayWidth = displayWidth,
                displayHeight = displayHeight,
                blackFrameAnalysis = blackFrameAnalysis,
            )
        }
        val (targetW, targetH) = OcrCoordinateMapper.computeScaledDimensions(
            srcWidth = origWidth,
            srcHeight = origHeight,
            maxWidth = OcrCoordinateMapper.DEFAULT_MAX_INPUT_WIDTH_PX,
        )
        val frameBitmap = if (targetW < origWidth) {
            val scaled = runCatching {
                Bitmap.createScaledBitmap(rawBitmap, targetW, targetH, true)
            }.getOrNull()
            if (scaled != null) {
                if (scaled !== rawBitmap && !rawBitmap.isRecycled) {
                    runCatching { rawBitmap.recycle() }
                }
                scaled
            } else {
                rawBitmap
            }
        } else {
            rawBitmap
        }
        return OcrImageFrame(
            frameWidth = frameBitmap.width,
            frameHeight = frameBitmap.height,
            displayWidth = displayWidth,
            displayHeight = displayHeight,
            androidBitmap = frameBitmap,
            onRecycle = {
                if (!frameBitmap.isRecycled) {
                    runCatching { frameBitmap.recycle() }
                }
            },
            blackFrameAnalysis = blackFrameAnalysis,
        )
    }

    /**
     * 在主屏 Display 0 上闪现 1x1 透明可聚焦悬浮窗（TYPE_ACCESSIBILITY_OVERLAY，不带 FLAG_NOT_FOCUSABLE）
     * 停留 100-150ms 后立即移除，强迫主屏当前应用触发完整 onWindowFocusChanged(false->true) 以重建 InputConnection。
     * 无论正常结束、超时还是异常中断，均确保不留残留窗口。
     */
    fun flashFocusBounceOverlay(
        durationMs: Long = MainDisplayOverlayBounceOutcome.DEFAULT_DWELL_MS,
        maxPostFocusDwellMs: Long? = MainDisplayOverlayBounceOutcome.MAX_POST_FOCUS_DWELL_MS,
    ): MainDisplayOverlayBounceOutcome {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return MainDisplayOverlayBounceOutcome(
                overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                triggered = true,
                added = false,
                removed = false,
                error = "cannot_block_main_thread",
            )
        }
        val windowManager = getSystemService(WINDOW_SERVICE) as? WindowManager
            ?: return MainDisplayOverlayBounceOutcome(
                overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
                triggered = true,
                added = false,
                removed = false,
                error = "window_manager_unavailable",
            )
        val mainHandler = Handler(Looper.getMainLooper())
        val totalFuseMs = MainDisplayOverlayBounceHelper.clampDwellMs(durationMs) + OVERLAY_FORCE_REMOVE_BUFFER_MS
        val forceRemovedByFuse = AtomicBoolean(false)
        val fuseReasonRef = AtomicReference<String?>(null)

        val outcome = MainDisplayOverlayBounceHelper.flashOverlay(
            overlayType = MainDisplayOverlayBounceOutcome.OVERLAY_TYPE_ACCESSIBILITY,
            requestedDwellMs = durationMs,
            isPaused = { ExecutorRuntimeState.isPaused.value },
            maxPostFocusDwellMs = maxPostFocusDwellMs,
            maxTotalDwellMs = totalFuseMs,
            addOverlay = {
                val addLatch = CountDownLatch(1)
                val cancelledBeforeAdd = AtomicBoolean(false)
                val added = AtomicBoolean(false)
                val windowFocused = AtomicBoolean(false)
                val removedOnce = AtomicBoolean(false)
                val postFocusFusePosted = AtomicBoolean(false)
                val addError = AtomicReference<String?>(null)
                val viewRef = AtomicReference<View?>(null)
                val timeoutFuseRunnableRef = AtomicReference<Runnable?>(null)
                val postFocusFuseRunnableRef = AtomicReference<Runnable?>(null)

                fun removeViewOnMainThreadIfPending(reason: String) {
                    if (!removedOnce.compareAndSet(false, true)) return
                    forceRemovedByFuse.set(true)
                    fuseReasonRef.compareAndSet(null, reason)
                    timeoutFuseRunnableRef.get()?.let { mainHandler.removeCallbacks(it) }
                    postFocusFuseRunnableRef.get()?.let { mainHandler.removeCallbacks(it) }
                    viewRef.getAndSet(null)?.let { targetView ->
                        activeBounceOverlays.remove(targetView)
                        runCatching { windowManager.removeViewImmediate(targetView) }
                            .onFailure { runCatching { windowManager.removeView(targetView) } }
                    }
                }

                val posted = mainHandler.post {
                    if (cancelledBeforeAdd.get()) {
                        addLatch.countDown()
                        return@post
                    }
                    try {
                        val view = View(this).apply {
                            isFocusable = true
                            isFocusableInTouchMode = true
                            setBackgroundColor(Color.TRANSPARENT)
                            alpha = 0f
                            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                        }
                        val postFocusFuseRunnable = Runnable {
                            removeViewOnMainThreadIfPending("post_focus_timeout_fuse")
                        }
                        val timeoutFuseRunnable = Runnable {
                            removeViewOnMainThreadIfPending("overlay_timeout_fuse")
                        }
                        postFocusFuseRunnableRef.set(postFocusFuseRunnable)
                        timeoutFuseRunnableRef.set(timeoutFuseRunnable)

                        view.viewTreeObserver.addOnWindowFocusChangeListener { hasFocus ->
                            if (hasFocus) {
                                windowFocused.set(true)
                                val postFocusLimit = maxPostFocusDwellMs
                                if (postFocusLimit != null && postFocusFusePosted.compareAndSet(false, true)) {
                                    mainHandler.postDelayed(postFocusFuseRunnable, postFocusLimit.coerceAtLeast(0L))
                                }
                            }
                        }
                        val params = WindowManager.LayoutParams(
                            1,
                            1,
                            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                            WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                            PixelFormat.TRANSLUCENT,
                        ).apply {
                            gravity = Gravity.TOP or Gravity.START
                            x = 0
                            y = 0
                            title = OVERLAY_BOUNCE_WINDOW_TITLE
                        }
                        windowManager.addView(view, params)
                        activeBounceOverlays.add(view)
                        viewRef.set(view)
                        added.set(true)
                        mainHandler.postDelayed(timeoutFuseRunnable, totalFuseMs)
                        view.requestFocus()
                    } catch (t: Throwable) {
                        addError.set("${t.javaClass.simpleName}:${t.message ?: "unknown"}")
                        viewRef.getAndSet(null)?.let { leftover ->
                            activeBounceOverlays.remove(leftover)
                            runCatching { windowManager.removeViewImmediate(leftover) }
                        }
                    } finally {
                        addLatch.countDown()
                    }
                }

                if (!posted) {
                    OverlayAddResult(added = false, error = "main_handler_post_add_failed")
                } else {
                    var addInterrupted = false
                    val addFinished = try {
                        addLatch.await(OVERLAY_OP_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        addInterrupted = true
                        false
                    }
                    if (!addFinished || !added.get()) {
                        cancelledBeforeAdd.set(true)
                        timeoutFuseRunnableRef.get()?.let { mainHandler.removeCallbacks(it) }
                        postFocusFuseRunnableRef.get()?.let { mainHandler.removeCallbacks(it) }
                        viewRef.getAndSet(null)?.let { leftover ->
                            removeOverlayViewSync(windowManager, mainHandler, leftover)
                        }
                        if (!addFinished) {
                            mainHandler.post {
                                viewRef.getAndSet(null)?.let { lateView ->
                                    activeBounceOverlays.remove(lateView)
                                    runCatching { windowManager.removeViewImmediate(lateView) }
                                }
                            }
                        }
                        if (addInterrupted) {
                            Thread.currentThread().interrupt()
                        }
                        val errMsg = when {
                            addInterrupted -> "overlay_add_interrupted"
                            !addFinished -> "overlay_add_timeout"
                            else -> addError.get() ?: "overlay_add_failed"
                        }
                        OverlayAddResult(added = false, error = errMsg)
                    } else {
                        val addedView = viewRef.get()!!
                        val session = object : OverlayWindowSession {
                            override fun hasGainedWindowFocus(): Boolean = windowFocused.get()

                            override fun remove(): OverlayRemoveResult {
                                timeoutFuseRunnableRef.get()?.let { mainHandler.removeCallbacks(it) }
                                postFocusFuseRunnableRef.get()?.let { mainHandler.removeCallbacks(it) }
                                if (!removedOnce.compareAndSet(false, true)) {
                                    return OverlayRemoveResult(removed = true)
                                }
                                viewRef.set(null)
                                return removeOverlayViewSync(windowManager, mainHandler, addedView)
                            }
                        }
                        OverlayAddResult(added = true, session = session)
                    }
                }
            },
        )
        return if (forceRemovedByFuse.get()) {
            outcome.copy(
                forceRemoved = true,
                forceRemoveReason = outcome.forceRemoveReason ?: fuseReasonRef.get(),
            )
        } else {
            outcome
        }
    }

    private fun removeOverlayViewSync(
        windowManager: WindowManager,
        mainHandler: Handler,
        view: View,
    ): OverlayRemoveResult {
        val removeLatch = CountDownLatch(1)
        val removed = AtomicBoolean(false)
        val removeError = AtomicReference<String?>(null)
        val posted = mainHandler.post {
            try {
                activeBounceOverlays.remove(view)
                try {
                    windowManager.removeViewImmediate(view)
                    removed.set(true)
                } catch (t1: Throwable) {
                    try {
                        windowManager.removeView(view)
                        removed.set(true)
                    } catch (t2: Throwable) {
                        removeError.set(
                            "removeViewImmediate=${t1.javaClass.simpleName}:${t1.message}; removeView=${t2.javaClass.simpleName}:${t2.message}",
                        )
                    }
                }
            } finally {
                removeLatch.countDown()
            }
        }
        if (!posted) {
            activeBounceOverlays.remove(view)
            return OverlayRemoveResult(removed = false, error = "main_handler_post_remove_failed")
        }

        // 即使当前工作线程被中断，也用短暂不可中断等待确认主线程完成移除，再恢复中断标记
        var interrupted = false
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(OVERLAY_OP_TIMEOUT_MS)
        while (true) {
            val remainingNanos = deadlineNanos - System.nanoTime()
            if (remainingNanos <= 0L) break
            try {
                if (removeLatch.await(remainingNanos, TimeUnit.NANOSECONDS)) break
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt()
        }

        return if (removed.get()) {
            OverlayRemoveResult(removed = true)
        } else {
            OverlayRemoveResult(
                removed = false,
                error = removeError.get() ?: "overlay_remove_timeout",
            )
        }
    }

    private fun cleanupBounceOverlays() {
        if (activeBounceOverlays.isEmpty()) return
        val wm = getSystemService(WINDOW_SERVICE) as? WindowManager ?: return
        val snapshot = activeBounceOverlays.toList()
        activeBounceOverlays.clear()
        val mainHandler = Handler(Looper.getMainLooper())
        val removeAll = Runnable {
            for (view in snapshot) {
                runCatching { wm.removeViewImmediate(view) }
                    .onFailure { runCatching { wm.removeView(view) } }
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            removeAll.run()
        } else {
            mainHandler.post(removeAll)
        }
    }

    companion object {
        private const val TAG = "MuseAccessibility"
        private const val A11Y_PREFETCH_FLAGS =
            AccessibilityNodeInfo.FLAG_PREFETCH_DESCENDANTS_BREADTH_FIRST or
                AccessibilityNodeInfo.FLAG_PREFETCH_UNINTERRUPTIBLE
        private const val TREE_UPGRADE_WAIT_TIMEOUT_MS = 250L
        private const val WINDOWS_FETCH_TIMEOUT_MS = 2_000L
        private const val DISPLAY_WINDOWS_FETCH_TIMEOUT_MS = 800L
        private const val WINDOW_ROOT_FETCH_TIMEOUT_MS = 800L
        private const val EXTRA_WINDOW_ROOT_CHECK_TIMEOUT_MS = 250L
        private const val DISPLAY_TREE_CAPTURE_DEADLINE_MS = 2_800L
        private const val DISPLAY_TREE_TRAVERSE_BUDGET_MS = 1_800L
        private const val MIN_TRAVERSE_BUDGET_MS = 350L
        private const val TRAVERSE_FUTURE_GRACE_MS = 120L
        private const val TREE_CAPTURE_DEADLINE_MS = 4_500L
        private const val OCR_SCREENSHOT_TIMEOUT_MS = 5_000L
        private const val OVERLAY_OP_TIMEOUT_MS = 1_000L
        private const val OVERLAY_FORCE_REMOVE_BUFFER_MS = 100L
        private const val OVERLAY_BOUNCE_WINDOW_TITLE = "MuseImeFocusBounce"
        private const val DEFAULT_TAP_DURATION_MS = 50L
        private const val DEFAULT_LONG_PRESS_DURATION_MS = 650L
        private const val DEFAULT_SWIPE_DURATION_MS = 300L
        private const val DEFAULT_MAX_GESTURE_DURATION_MS = 60_000L
        private const val GESTURE_CALLBACK_TIMEOUT_BUFFER_MS = 3_000L
        private const val MIN_GESTURE_WAIT_TIMEOUT_MS = 3_000L
        private const val CLIPBOARD_OP_TIMEOUT_MS = 2_000L

        private val PASSWORD_FIELD_KEYWORDS = listOf(
            "password",
            "passwd",
            "pwd",
            "passcode",
            "pin_code",
            "pincode",
            "密码",
            "口令",
        )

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

internal enum class AccessibilityEventEntryAction {
    SHORT_CIRCUIT,
    WAKE_MUSE_ONLY,
    TRACK_WINDOW_STATE_ONLY,
    PROCESS_FULL,
}

internal object AccessibilityEventEntryPolicy {
    fun evaluate(
        isPaused: Boolean,
        followModeState: FollowModeState,
        connectionState: ConnectionState,
        isRelayConnected: Boolean,
        hasActiveTaskOrVirtualDisplay: Boolean = false,
        eventType: Int,
        eventPackageName: String?,
    ): AccessibilityEventEntryAction {
        if (isPaused ||
            followModeState == FollowModeState.PAUSED ||
            connectionState == ConnectionState.USER_PAUSED
        ) {
            return AccessibilityEventEntryAction.SHORT_CIRCUIT
        }
        if (followModeState == FollowModeState.SLEEPING ||
            connectionState == ConnectionState.HIBERNATING_SCREEN_OFF ||
            !isRelayConnected
        ) {
            if (followModeState == FollowModeState.SLEEPING &&
                eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
                FollowModePolicy.isMusePackage(eventPackageName?.trim())
            ) {
                return AccessibilityEventEntryAction.WAKE_MUSE_ONLY
            }
            return AccessibilityEventEntryAction.SHORT_CIRCUIT
        }
        if (!hasActiveTaskOrVirtualDisplay) {
            return if (eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                AccessibilityEventEntryAction.TRACK_WINDOW_STATE_ONLY
            } else {
                AccessibilityEventEntryAction.SHORT_CIRCUIT
            }
        }
        return AccessibilityEventEntryAction.PROCESS_FULL
    }

    fun shouldSkipDisplayIpc(hasActiveVirtualDisplay: Boolean): Boolean = !hasActiveVirtualDisplay

    fun dispatch(
        isPaused: Boolean,
        followModeState: FollowModeState,
        connectionState: ConnectionState,
        isRelayConnected: Boolean,
        hasActiveTaskOrVirtualDisplay: Boolean,
        hasActiveVirtualDisplay: Boolean,
        eventType: Int,
        rawEventPackageName: String?,
        eventClassName: String?,
        nowMs: Long = System.currentTimeMillis(),
        resolveDisplayAndPackageWithIpc: () -> Pair<Int?, String?>,
        updateForegroundWindow: (String?, String?) -> Unit,
        updateDisplayWindow: (Int, String?, String?) -> Unit,
        onMuseForegroundDetected: () -> Unit,
        resolveFallbackPackage: (Int) -> String?,
        onNotifyUiSnapshot: (displayId: Int, eventType: Int, packageName: String?, timestampMs: Long) -> Unit,
        onReportUiEvent: (displayId: Int, packageName: String, eventType: Int, timestampMs: Long) -> Unit,
    ): AccessibilityEventEntryAction {
        val normalizedRawPkg = rawEventPackageName?.trim()?.takeIf { it.isNotEmpty() }
        val action = evaluate(
            isPaused = isPaused,
            followModeState = followModeState,
            connectionState = connectionState,
            isRelayConnected = isRelayConnected,
            hasActiveTaskOrVirtualDisplay = hasActiveTaskOrVirtualDisplay,
            eventType = eventType,
            eventPackageName = normalizedRawPkg,
        )
        when (action) {
            AccessibilityEventEntryAction.SHORT_CIRCUIT -> return action
            AccessibilityEventEntryAction.WAKE_MUSE_ONLY -> {
                updateForegroundWindow(normalizedRawPkg, eventClassName)
                onMuseForegroundDetected()
                return action
            }
            AccessibilityEventEntryAction.TRACK_WINDOW_STATE_ONLY -> {
                updateForegroundWindow(normalizedRawPkg, eventClassName)
                updateDisplayWindow(Display.DEFAULT_DISPLAY, normalizedRawPkg, eventClassName)
                if (FollowModePolicy.isMusePackage(normalizedRawPkg)) {
                    onMuseForegroundDetected()
                }
                return action
            }
            AccessibilityEventEntryAction.PROCESS_FULL -> Unit
        }

        val (displayId, pkg) = if (shouldSkipDisplayIpc(hasActiveVirtualDisplay)) {
            Display.DEFAULT_DISPLAY to normalizedRawPkg
        } else {
            resolveDisplayAndPackageWithIpc()
        }

        if (eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            if (displayId == null || displayId == Display.DEFAULT_DISPLAY) {
                updateForegroundWindow(pkg, eventClassName)
            }
            if (displayId != null && displayId >= Display.DEFAULT_DISPLAY) {
                updateDisplayWindow(displayId, pkg, eventClassName)
            }
            if ((displayId == null || displayId == Display.DEFAULT_DISPLAY) &&
                FollowModePolicy.isMusePackage(pkg)
            ) {
                onMuseForegroundDetected()
            }
        }

        val effectiveDisplayId = (displayId ?: Display.DEFAULT_DISPLAY).coerceAtLeast(Display.DEFAULT_DISPLAY)
        val effectivePkg = pkg?.trim()?.takeIf { it.isNotEmpty() }
            ?: resolveFallbackPackage(effectiveDisplayId)
        onNotifyUiSnapshot(effectiveDisplayId, eventType, effectivePkg, nowMs)
        if (!effectivePkg.isNullOrEmpty()) {
            onReportUiEvent(effectiveDisplayId, effectivePkg, eventType, nowMs)
        }
        return action
    }
}

internal object AccessibilityForegroundInspector {
    inline fun <R> inspectWithStandbyCacheReset(
        shouldResetCache: () -> Boolean,
        resetCache: () -> Unit,
        block: () -> R,
    ): R {
        return try {
            block()
        } finally {
            if (shouldResetCache()) {
                runCatching { resetCache() }
            }
        }
    }

    fun <T> isMuseInForeground(
        cachedForegroundPackage: String?,
        rootNodeProvider: () -> T?,
        packageNameExtractor: (T) -> String?,
        recycleNode: (T?) -> Unit,
        onFallbackPackageResolved: (String) -> Unit = {},
        allowRootFallback: Boolean = false,
    ): Boolean {
        val cached = cachedForegroundPackage?.trim()?.takeIf { it.isNotEmpty() }
        if (cached != null) {
            return FollowModePolicy.isMusePackage(cached)
        }
        if (!allowRootFallback) {
            return false
        }
        val root = rootNodeProvider()
        return try {
            val activePkg = root?.let(packageNameExtractor)?.trim()?.takeIf { it.isNotEmpty() }
            if (activePkg != null) {
                onFallbackPackageResolved(activePkg)
                FollowModePolicy.isMusePackage(activePkg)
            } else {
                false
            }
        } finally {
            recycleNode(root)
        }
    }

    fun resolveMatchingClassName(
        livePackageName: String?,
        cachedPackageName: String?,
        cachedClassName: String?,
    ): String? {
        val cls = cachedClassName?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val live = livePackageName?.trim()?.takeIf { it.isNotEmpty() } ?: return cls
        val cached = cachedPackageName?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return if (live.equals(cached, ignoreCase = true)) cls else null
    }

    fun <T> inspect(
        isPaused: Boolean,
        rootNode: T?,
        packageNameExtractor: (T) -> String?,
        recycleNode: (T?) -> Unit,
        fallbackPackage: String?,
        fallbackClassName: String?,
        onLivePackageResolved: (String) -> Unit = {},
    ): ForegroundWindowInfo {
        if (isPaused) {
            recycleNode(rootNode)
            return ForegroundWindowInfo(
                packageName = null,
                activityClassName = null,
                guardCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                blocked = true,
                message = "执行器已处于一键停用状态",
            )
        }
        val livePkg = try {
            rootNode?.let(packageNameExtractor)?.trim()?.takeIf { it.isNotEmpty() }
        } finally {
            recycleNode(rootNode)
        }
        val pkg = livePkg ?: fallbackPackage?.trim()?.takeIf { it.isNotEmpty() }
        val effectiveClassName = resolveMatchingClassName(
            livePackageName = livePkg,
            cachedPackageName = fallbackPackage,
            cachedClassName = fallbackClassName,
        )
        if (livePkg != null) {
            onLivePackageResolved(livePkg)
        }
        return when (val guard = SecurityBlacklist.evaluateWindow(pkg, effectiveClassName)) {
            is WindowGuardResult.Blocked -> ForegroundWindowInfo(
                packageName = pkg,
                activityClassName = null,
                guardCode = guard.code,
                blocked = true,
                message = guard.reason,
            )
            WindowGuardResult.Allowed -> ForegroundWindowInfo(
                packageName = pkg,
                activityClassName = effectiveClassName,
                guardCode = ErrorCodes.OK,
                blocked = false,
                message = "ok",
            )
        }
    }
}
