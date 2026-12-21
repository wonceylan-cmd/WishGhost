package io.github.wonceylan.wishghost.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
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
import android.view.Display
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.BlackFrameDetector
import io.github.wonceylan.wishghost.ocr.OcrCoordinateMapper
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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

    @Volatile
    private var gestureCallbackThread: HandlerThread? = null

    @Volatile
    private var gestureCallbackHandler: Handler? = null

    @Volatile
    private var configStore: EncryptedPairingConfigStore? = null

    private val activeBounceOverlays = CopyOnWriteArraySet<View>()

    override fun onServiceConnected() {
        super.onServiceConnected()
        val store = getOrCreateConfigStore()
        ExecutorRuntimeState.hydrateFromStorage(
            paused = store.isPaused(),
            followSleeping = store.isFollowSleeping(),
            lastMuseSeenMs = store.getLastMuseSeenMs(),
            sensitiveConfirmEnabled = store.isSensitiveConfirmEnabled(),
        )
        ExecutorRuntimeState.registerAccessibilityService(this)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val eventType = event.eventType
        if (eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
            eventType != AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED
        ) {
            return
        }

        val rawEventPkg = event.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        when (
            AccessibilityEventEntryPolicy.evaluate(
                isPaused = ExecutorRuntimeState.isPaused.value,
                followModeState = ExecutorRuntimeState.followModeState.value,
                connectionState = ExecutorRuntimeState.connectionState.value,
                isRelayConnected = ExecutorRuntimeState.relayTransportHook?.isConnected() == true,
                eventType = eventType,
                eventPackageName = rawEventPkg,
            )
        ) {
            AccessibilityEventEntryAction.SHORT_CIRCUIT -> return
            AccessibilityEventEntryAction.WAKE_MUSE_ONLY -> {
                ExecutorRuntimeState.updateForegroundWindow(rawEventPkg, event.className?.toString())
                handleMuseForegroundDetected()
                return
            }
            AccessibilityEventEntryAction.PROCESS_FULL -> Unit
        }

        val resolved = extractEventDisplayAndPackage(event)
        val displayId = resolved.displayId
        val pkg = resolved.packageName
        val cls = event.className?.toString()

        if (eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            if (displayId == null || displayId == Display.DEFAULT_DISPLAY) {
                ExecutorRuntimeState.updateForegroundWindow(pkg, cls)
            }
            if (displayId != null && displayId >= Display.DEFAULT_DISPLAY) {
                ExecutorRuntimeState.updateDisplayWindow(displayId, pkg, cls)
            }
            if ((displayId == null || displayId == Display.DEFAULT_DISPLAY) &&
                FollowModePolicy.isMusePackage(pkg)
            ) {
                handleMuseForegroundDetected()
            }
        }

        val effectiveDisplayId = (displayId ?: Display.DEFAULT_DISPLAY).coerceAtLeast(Display.DEFAULT_DISPLAY)
        val effectivePkg = pkg?.trim()?.takeIf { it.isNotEmpty() }
            ?: ExecutorRuntimeState.getDisplayWindow(effectiveDisplayId)?.first?.trim()?.takeIf { it.isNotEmpty() }
            ?: if (effectiveDisplayId == Display.DEFAULT_DISPLAY) {
                ExecutorRuntimeState.foregroundPackage?.trim()?.takeIf { it.isNotEmpty() }
            } else {
                null
            }
        val nowMs = System.currentTimeMillis()
        ExecutorRuntimeState.uiSnapshotRegistry.notifyUiChanged(
            displayId = effectiveDisplayId,
            eventType = eventType,
            packageName = effectivePkg,
            timestampMs = nowMs,
        )
        if (!effectivePkg.isNullOrEmpty()) {
            ExecutorRuntimeState.uiEventReporterHook?.onUiEvent(
                displayId = effectiveDisplayId,
                packageName = effectivePkg,
                eventType = eventType,
                timestampMs = nowMs,
            )
        }
    }

    fun isMuseCurrentlyInForeground(): Boolean {
        val root = rootInActiveWindow
        return try {
            val activePkg = root?.packageName?.toString()
            if (!activePkg.isNullOrBlank()) {
                FollowModePolicy.isMusePackage(activePkg)
            } else {
                FollowModePolicy.isMusePackage(ExecutorRuntimeState.foregroundPackage)
            }
        } finally {
            recycleNodeSafely(root)
        }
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
        cleanupBounceOverlays()
        ExecutorRuntimeState.unregisterAccessibilityService(this)
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        cleanupBounceOverlays()
        releaseGestureCallbackThread()
        ExecutorRuntimeState.unregisterAccessibilityService(this)
        super.onDestroy()
    }

    /**
     * 提供给下一包 app.foreground 动作的只读查询接口（含本地黑名单/敏感页熔断）。
     */
    fun inspectForegroundWindow(): ForegroundWindowInfo {
        val root = if (ExecutorRuntimeState.isPaused.value) null else rootInActiveWindow
        return AccessibilityForegroundInspector.inspect(
            isPaused = ExecutorRuntimeState.isPaused.value,
            rootNode = root,
            packageNameExtractor = { node -> node.packageName?.toString() },
            recycleNode = ::recycleNodeSafely,
            fallbackPackage = ExecutorRuntimeState.foregroundPackage,
            fallbackClassName = ExecutorRuntimeState.foregroundClassName,
        )
    }

    /**
     * 提供给下一包 ui.tree 动作的只读界面树提取入口。
     */
    fun captureActiveWindowTree(maxNodes: Int = UiTreeExtractor.DEFAULT_MAX_NODES): UiTreeCaptureResult {
        val root = rootInActiveWindow
        val pkg = root?.packageName?.toString() ?: ExecutorRuntimeState.foregroundPackage
        val cls = ExecutorRuntimeState.foregroundClassName
        val adapter = root?.let { AccessibilityNodeInfoAdapter(it) }
        return try {
            UiTreeExtractor.extract(
                root = adapter,
                packageName = pkg,
                activityClassName = cls,
                isPaused = ExecutorRuntimeState.isPaused.value,
                maxNodes = maxNodes,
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

        val windows = runCatching { windowsOnAllDisplays.get(displayId) }.getOrNull().orEmpty()
        if (windows.isEmpty()) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                message = "虚拟屏 displayId=$displayId 当前无可用无障碍窗口",
                noAccessibilityWindow = true,
            )
        }

        val sortedWindows = windows.sortedWith(
            compareByDescending<AccessibilityWindowInfo> { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }
                .thenByDescending { it.isFocused }
                .thenByDescending { it.isActive }
                .thenByDescending { it.layer },
        )

        var selectedRoot: AccessibilityNodeInfo? = null
        var selectedPkg: String? = null
        var selectedCls: String? = null
        var blockedGuard: WindowGuardResult.Blocked? = null

        try {
            for (window in sortedWindows) {
                val root = runCatching { window.root }.getOrNull() ?: continue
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

            blockedGuard?.let { blocked ->
                return UiTreeCaptureResult.Blocked(
                    errorCode = blocked.code,
                    message = blocked.reason,
                )
            }

            if (selectedRoot == null) {
                return UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 窗口根节点不可用",
                    noAccessibilityWindow = true,
                )
            }

            return UiTreeExtractor.extract(
                root = AccessibilityNodeInfoAdapter(selectedRoot),
                packageName = selectedPkg,
                activityClassName = selectedCls,
                isPaused = ExecutorRuntimeState.isPaused.value,
                maxNodes = maxNodes,
            )
        } finally {
            recycleNodeSafely(selectedRoot)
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
    private fun extractEventDisplayAndPackage(event: AccessibilityEvent): EventDisplayAndPackage {
        val eventPkg = event.packageName?.toString()?.trim()?.takeIf { it.isNotEmpty() }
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

        if (resolvedDisplayId == null && event.windowId >= 0) {
            resolvedDisplayId = findDisplayIdByWindowId(event.windowId)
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
        val pkg = root?.packageName?.toString() ?: ExecutorRuntimeState.foregroundPackage
        val cls = ExecutorRuntimeState.foregroundClassName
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
            val child = info.getChild(index) ?: return null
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
    PROCESS_FULL,
}

internal object AccessibilityEventEntryPolicy {
    fun evaluate(
        isPaused: Boolean,
        followModeState: FollowModeState,
        connectionState: ConnectionState,
        isRelayConnected: Boolean,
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
        return AccessibilityEventEntryAction.PROCESS_FULL
    }
}

internal object AccessibilityForegroundInspector {
    fun <T> inspect(
        isPaused: Boolean,
        rootNode: T?,
        packageNameExtractor: (T) -> String?,
        recycleNode: (T?) -> Unit,
        fallbackPackage: String?,
        fallbackClassName: String?,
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
        val pkg = try {
            rootNode?.let(packageNameExtractor)?.takeIf { it.isNotBlank() } ?: fallbackPackage
        } finally {
            recycleNode(rootNode)
        }
        return when (val guard = SecurityBlacklist.evaluateWindow(pkg, fallbackClassName)) {
            is WindowGuardResult.Blocked -> ForegroundWindowInfo(
                packageName = pkg,
                activityClassName = null,
                guardCode = guard.code,
                blocked = true,
                message = guard.reason,
            )
            WindowGuardResult.Allowed -> ForegroundWindowInfo(
                packageName = pkg,
                activityClassName = fallbackClassName,
                guardCode = ErrorCodes.OK,
                blocked = false,
                message = "ok",
            )
        }
    }
}
