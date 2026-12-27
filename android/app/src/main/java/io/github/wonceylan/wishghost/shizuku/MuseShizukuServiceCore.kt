package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * 与 Binder Stub 解耦的核心服务逻辑层，便于在纯 JVM 单元测试中直接验证虚拟屏生命周期、
 * 黑名单拦截、Display0 前台冲突检查与资源释放逻辑。
 */
internal class MuseShizukuServiceCore(
    internal val backend: VirtualDisplayBackend,
    private val virtualDisplayFlagsProvider: () -> Int = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
    private val virtualDisplayFlagsForOwnFocusProvider: ((Boolean) -> Int)? = null,
) {
    private var packageAliasesByPackage: Map<String, Set<String>> = DEFAULT_PACKAGE_ALIAS_LOOKUP

    constructor(
        backend: VirtualDisplayBackend,
        packageAliasGroups: List<Set<String>>,
        virtualDisplayFlagsProvider: () -> Int = { HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true) },
        virtualDisplayFlagsForOwnFocusProvider: ((Boolean) -> Int)? = null,
    ) : this(backend, virtualDisplayFlagsProvider, virtualDisplayFlagsForOwnFocusProvider) {
        packageAliasesByPackage = buildPackageAliasLookup(packageAliasGroups)
    }

    internal fun isSameApplicationPackage(
        requestedPackage: String?,
        candidatePackage: String?,
    ): Boolean = isSameApplicationPackage(
        requestedPackage = requestedPackage,
        candidatePackage = candidatePackage,
        aliasLookup = packageAliasesByPackage,
    )

    internal class DisplayTaskRetentionState {
        val keptTaskIds = LinkedHashSet<Int>()
        val tempTaskIds = LinkedHashSet<Int>()
        val packagePolicies = LinkedHashMap<String, Boolean>()

        fun snapshot(): DisplayTaskRetentionSnapshot = DisplayTaskRetentionSnapshot(
            keptTaskIds = keptTaskIds.toSet(),
            tempTaskIds = tempTaskIds.toSet(),
            packagePolicies = packagePolicies.toMap(),
        )
    }

    internal data class DisplayTaskRetentionSnapshot(
        val keptTaskIds: Set<Int> = emptySet(),
        val tempTaskIds: Set<Int> = emptySet(),
        val packagePolicies: Map<String, Boolean> = emptyMap(),
    )

    internal data class TaskDestroyDecision(
        val shouldMigrate: Boolean,
        val keptOnDestroy: Boolean,
        val reason: String,
    )

    internal val sessionLock = Any()
    internal val sessions = LinkedHashMap<Int, VirtualDisplayHandle>()
    internal val retentionStates = LinkedHashMap<Int, DisplayTaskRetentionState>()
    internal val lastMirrorStartErrors = LinkedHashMap<Int, String>()
    internal val unknownTransactions = ArrayList<UnknownTransactionRecord>()
    internal var unknownTransactionCount: Int = 0
    internal val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    fun releaseAllResources() {
        val toRelease = synchronized(sessionLock) {
            val copy = sessions.values.toList()
            sessions.clear()
            retentionStates.clear()
            lastMirrorStartErrors.clear()
            copy
        }
        for (handle in toRelease) {
            runCatching { handle.release() }
        }
        runCatching { backend.shutdown() }
    }

    fun activeDisplayIds(): Set<Int> {
        return synchronized(sessionLock) {
            sessions.keys.toSet()
        }
    }

    fun ping(): String {
        HiddenApiSupport.ensureExempted()
        val count = synchronized(sessionLock) { sessions.size }
        return "pong:ver=${ShizukuServiceContract.USER_SERVICE_VERSION},uid=${backend.processUid()},pkg=${backend.fakePackageName()},displays=$count"
    }

    fun getServiceVersion(): Int = ShizukuServiceContract.USER_SERVICE_VERSION

    fun getCapabilities(): List<String> = ShizukuServiceContract.SUPPORTED_CAPABILITIES

    fun recordUnknownTransaction(
        code: Int,
        message: String,
        recordedAtMs: Long = System.currentTimeMillis(),
    ) {
        synchronized(sessionLock) {
            unknownTransactionCount++
            unknownTransactions.add(UnknownTransactionRecord(code = code, message = message, recordedAtMs = recordedAtMs))
            while (unknownTransactions.size > MAX_UNKNOWN_TRANSACTION_RECORDS) {
                unknownTransactions.removeAt(0)
            }
        }
    }

    fun lastUnknownTransactionRecord(): UnknownTransactionRecord? =
        synchronized(sessionLock) { unknownTransactions.lastOrNull() }

    fun getUnknownTransactionCount(): Int =
        synchronized(sessionLock) { unknownTransactionCount }

    fun createVirtualDisplay(name: String?, width: Int, height: Int, densityDpi: Int): Int {
        return createVirtualDisplayWithReportInternal(name, width, height, densityDpi).displayId
    }

    fun createVirtualDisplayWithReport(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean = true,
        imePolicyMode: String? = DEFAULT_IME_POLICY_MODE,
    ): String {
        return json.encodeToString(
            createVirtualDisplayWithReportInternal(
                name = name,
                width = width,
                height = height,
                densityDpi = densityDpi,
                ownFocus = ownFocus,
                imePolicyMode = imePolicyMode,
            ),
        )
    }

    internal fun createVirtualDisplayWithReportInternal(
        name: String?,
        width: Int,
        height: Int,
        densityDpi: Int,
        ownFocus: Boolean = true,
        imePolicyMode: String? = DEFAULT_IME_POLICY_MODE,
    ): VirtualDisplayCreateResult {
        if (width < 0 || height < 0 || densityDpi < 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: createVirtualDisplay 尺寸与 DPI 不可为负数")
        }
        val normalizedImePolicyMode = HiddenApiSupport.normalizeImePolicyMode(imePolicyMode)
            ?: throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: ime_policy 非法: $imePolicyMode")
        val requestedImePolicy = HiddenApiSupport.imePolicyValueForMode(normalizedImePolicyMode)
        val safeName = name?.trim()?.takeIf { it.isNotEmpty() } ?: MuseShizukuUserService.DEFAULT_VIRTUAL_DISPLAY_NAME
        val targetWidth = if (width == 0) HiddenApiSupport.DEFAULT_VD_WIDTH else width
        val targetHeight = if (height == 0) HiddenApiSupport.DEFAULT_VD_HEIGHT else height
        val targetDpi = if (densityDpi == 0) HiddenApiSupport.DEFAULT_VD_DPI else densityDpi
        val flags = virtualDisplayFlagsForOwnFocusProvider?.invoke(ownFocus) ?: run {
            val baseFlags = virtualDisplayFlagsProvider()
            if (ownFocus) {
                baseFlags
            } else {
                // AOSP DisplayManager.java: VIRTUAL_DISPLAY_FLAG_STEAL_TOP_FOCUS_DISABLED 依赖 OWN_FOCUS
                baseFlags and (HiddenApiSupport.FLAG_OWN_FOCUS or HiddenApiSupport.FLAG_STEAL_TOP_FOCUS_DISABLED).inv()
            }
        }

        val handle = backend.createVirtualDisplay(
            name = safeName,
            width = targetWidth,
            height = targetHeight,
            densityDpi = targetDpi,
            flags = flags,
            imePolicy = requestedImePolicy,
        )
        if (handle.displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { handle.release() }
            throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 创建虚拟屏返回无效 displayId=${handle.displayId}")
        }

        synchronized(sessionLock) {
            sessions[handle.displayId] = handle
            retentionStates[handle.displayId] = DisplayTaskRetentionState()
            lastMirrorStartErrors.remove(handle.displayId)
        }
        val imeOutcome = handle.imePolicyOutcome
        return VirtualDisplayCreateResult(
            displayId = handle.displayId,
            ownFocus = ownFocus,
            flags = flags,
            flagsHex = "0x${flags.toUInt().toString(16)}",
            imePolicyApplied = imeOutcome?.applied ?: false,
            imePolicy = imeOutcome?.policy,
            imePolicyName = imeOutcome?.policyName,
            imePolicyRequested = imeOutcome?.requestedPolicyName ?: HiddenApiSupport.imePolicyNameForValue(requestedImePolicy),
            imePolicyDegraded = imeOutcome?.degraded ?: false,
            imePolicyFallbackApplied = imeOutcome?.fallbackApplied ?: false,
            imePolicyApi = imeOutcome?.api,
            imePolicyError = imeOutcome?.error,
        )
    }


    fun getDisplayPowerState(displayId: Int): String {
        return json.encodeToString(getDisplayPowerStateInternal(displayId))
    }

    internal fun getDisplayPowerStateInternal(displayId: Int): VirtualDisplayPowerSnapshot {
        requireVirtualDisplayExists(displayId, "getDisplayPowerState")
        val state = runCatching { backend.getDisplayPowerState(displayId) }
            .getOrElse { HiddenApiSupport.DisplayPowerState(deviceInteractive = null, displayState = null) }
        return VirtualDisplayPowerSnapshot(
            displayId = displayId,
            deviceInteractive = state.deviceInteractive,
            mainDisplayInteractive = state.mainDisplayInteractive,
            mainDisplayState = state.mainDisplayState,
            virtualDisplayState = state.displayState,
            virtualDisplayInteractive = state.virtualDisplayInteractive,
            virtualDisplayAwake = state.isVirtualDisplayAwake,
        )
    }

    fun wakeVirtualDisplayIfNeeded(displayId: Int): String {
        return json.encodeToString(wakeVirtualDisplayIfNeededInternal(displayId))
    }

    internal fun wakeVirtualDisplayIfNeededInternal(displayId: Int): VirtualDisplayWakeResult {
        requireVirtualDisplayExists(displayId, "wakeVirtualDisplayIfNeeded")
        val beforeState = runCatching {
            backend.getDisplayPowerState(displayId)
        }.getOrElse { err ->
            return VirtualDisplayWakeResult(
                displayId = displayId,
                triggered = true,
                woken = false,
                degraded = true,
                reason = "query_power_state_failed:${err.message ?: err.javaClass.simpleName}",
            )
        }

        if (!beforeState.shouldWakeVirtualDisplay) {
            return VirtualDisplayWakeResult(
                displayId = displayId,
                triggered = false,
                woken = false,
                degraded = false,
                deviceInteractive = beforeState.deviceInteractive,
                displayState = beforeState.displayState,
                mainDisplayInteractiveBefore = beforeState.mainDisplayInteractive,
                mainDisplayInteractiveAfter = beforeState.mainDisplayInteractive,
                mainDisplayStateBefore = beforeState.mainDisplayState,
                mainDisplayStateAfter = beforeState.mainDisplayState,
                virtualDisplayStateBefore = beforeState.displayState,
                virtualDisplayStateAfter = beforeState.displayState,
                virtualDisplayInteractiveBefore = beforeState.virtualDisplayInteractive,
                virtualDisplayInteractiveAfter = beforeState.virtualDisplayInteractive,
                deviceInteractiveBefore = beforeState.deviceInteractive,
                deviceInteractiveAfter = beforeState.deviceInteractive,
                api = null,
                reason = "already_awake",
            )
        }

        val outcome = runCatching {
            backend.wakeVirtualDisplay(displayId, backend.uptimeMillis())
        }.getOrElse { err ->
            HiddenApiSupport.PerDisplayWakeOutcome(
                woken = false,
                degraded = true,
                api = null,
                reason = "exception:${err.message ?: err.javaClass.simpleName}",
            )
        }
        val afterState = runCatching {
            backend.getDisplayPowerState(displayId)
        }.getOrNull() ?: beforeState

        return VirtualDisplayWakeResult(
            displayId = displayId,
            triggered = true,
            woken = outcome.woken,
            degraded = outcome.degraded,
            deviceInteractive = afterState.deviceInteractive,
            displayState = afterState.displayState,
            mainDisplayInteractiveBefore = beforeState.mainDisplayInteractive,
            mainDisplayInteractiveAfter = afterState.mainDisplayInteractive,
            mainDisplayStateBefore = beforeState.mainDisplayState,
            mainDisplayStateAfter = afterState.mainDisplayState,
            virtualDisplayStateBefore = beforeState.displayState,
            virtualDisplayStateAfter = afterState.displayState,
            virtualDisplayInteractiveBefore = beforeState.virtualDisplayInteractive,
            virtualDisplayInteractiveAfter = afterState.virtualDisplayInteractive,
            deviceInteractiveBefore = beforeState.deviceInteractive,
            deviceInteractiveAfter = afterState.deviceInteractive,
            api = outcome.api,
            reason = outcome.reason,
        )
    }


    fun listDisplayTasks(displayId: Int): String {
        requireVirtualDisplayExists(displayId, "listDisplayTasks")
        val rawTasks = backend.listDisplayTasks(displayId)
        var redactedCount = 0
        val sanitized = ArrayList<VirtualDisplayTaskInfo>(rawTasks.size)

        for (task in rawTasks) {
            if (SecurityBlacklist.isSelfPackage(task.packageName) ||
                SecurityBlacklist.isPackageBlacklisted(task.packageName)
            ) {
                redactedCount++
                continue
            }
            if (SecurityBlacklist.isSensitiveActivity(task.packageName, task.activityClassName)) {
                redactedCount++
                sanitized += VirtualDisplayTaskInfo(
                    taskId = task.taskId,
                    packageName = task.packageName,
                    activityName = "[REDACTED]",
                    isForeground = task.isForeground,
                    redacted = true,
                )
                continue
            }
            sanitized += VirtualDisplayTaskInfo(
                taskId = task.taskId,
                packageName = task.packageName,
                activityName = task.activityClassName,
                isForeground = task.isForeground,
                redacted = false,
            )
        }

        return json.encodeToString(
            VirtualDisplayTasksPayload(
                displayId = displayId,
                taskCount = sanitized.size,
                redactedCount = redactedCount,
                tasks = sanitized,
            ),
        )
    }

    fun switchTaskOnDisplay(displayId: Int, taskId: Int, packageName: String?): String {
        requireVirtualDisplayExists(displayId, "switchTaskOnDisplay")
        if (taskId != UNSPECIFIED_TASK_ID && taskId <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay task_id 必须为正整数")
        }
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() }
        if (packageName != null && pkg == null) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay package_name 不可为空白字符串")
        }
        val hasTaskId = taskId > 0
        if (!hasTaskId && pkg == null) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: switchTaskOnDisplay 需要提供有效 task_id 或 package_name")
        }

        if (pkg != null) {
            if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
                throw IllegalArgumentException(
                    "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标应用命中本地安全黑名单，拒绝切换至虚拟屏前台: $pkg",
                )
            }
            val display0Fg = backend.getDisplay0ForegroundPackage()?.trim()
            if (!display0Fg.isNullOrEmpty() && display0Fg.equals(pkg, ignoreCase = true)) {
                throw IllegalStateException(
                    "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 $pkg 正位于主屏 Display0 前台，拒绝在虚拟屏切换前台以避免窗口栈冲突",
                )
            }
        }

        val tasks = backend.listDisplayTasks(displayId)
        val target = if (hasTaskId) {
            val byId = tasks.firstOrNull { it.taskId == taskId }
                ?: throw IllegalStateException(
                    "${ErrorCodes.ERR_APP_NOT_FOUND}: 虚拟屏 displayId=$displayId 中未找到任务 task_id=$taskId",
                )
            if (pkg != null && !isSameApplicationPackage(pkg, byId.packageName)) {
                throw IllegalArgumentException(
                    "${ErrorCodes.ERR_INVALID_PARAMS}: task_id=$taskId 所属包名 (${byId.packageName}) 与 package_name=$pkg 不一致",
                )
            }
            byId
        } else {
            tasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) }
                ?: tasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) }
                ?: throw IllegalStateException(
                    "${ErrorCodes.ERR_APP_NOT_FOUND}: 虚拟屏 displayId=$displayId 中未找到应用 $pkg 的任务",
                )
        }

        if (SecurityBlacklist.isSelfPackage(target.packageName) ||
            SecurityBlacklist.isPackageBlacklisted(target.packageName)
        ) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标任务命中本地安全黑名单，拒绝切换至虚拟屏前台: ${target.packageName}",
            )
        }
        if (SecurityBlacklist.isSensitiveActivity(target.packageName, target.activityClassName)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标任务正位于敏感 Activity，拒绝切换至虚拟屏前台: ${target.packageName}/${target.activityClassName}",
            )
        }
        val display0Fg = backend.getDisplay0ForegroundPackage()?.trim()
        if (!display0Fg.isNullOrEmpty() && display0Fg.equals(target.packageName, ignoreCase = true)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 ${target.packageName} 正位于主屏 Display0 前台，拒绝在虚拟屏切换前台以避免窗口栈冲突",
            )
        }

        if (!backend.moveTaskToFront(target.taskId, displayId)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_ACTION_FAILED}: 切换任务至虚拟屏前台失败 (task_id=${target.taskId}, display_id=$displayId)",
            )
        }

        return json.encodeToString(
            VirtualDisplaySwitchResult(
                displayId = displayId,
                taskId = target.taskId,
                packageName = target.packageName,
                activityName = target.activityClassName,
                switched = true,
            ),
        )
    }

    fun injectTap(displayId: Int, x: Float, y: Float): Boolean {
        requireVirtualDisplayExists(displayId, "injectTap")
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectTap 坐标 (x, y) 必须为非负有限数值")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x, y)) {
            return false
        }
        backend.sleepMs(TAP_HOLD_MS)
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x, y)
    }

    fun injectLongPress(
        displayId: Int,
        x: Float,
        y: Float,
        durationMs: Long = DEFAULT_LONG_PRESS_DURATION_MS,
    ): Boolean {
        requireVirtualDisplayExists(displayId, "injectLongPress")
        if (!x.isFinite() || !y.isFinite() || x < 0f || y < 0f ||
            durationMs !in 1L..MAX_SWIPE_DURATION_MS
        ) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectLongPress 坐标与 durationMs 参数非法")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x, y)) {
            return false
        }
        backend.sleepMs(durationMs)
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x, y)
    }

    fun injectSwipe(
        displayId: Int,
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        durationMs: Long,
    ): Boolean {
        requireVirtualDisplayExists(displayId, "injectSwipe")
        if (!x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite() ||
            x1 < 0f || y1 < 0f || x2 < 0f || y2 < 0f || durationMs <= 0L
        ) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectSwipe 坐标与 durationMs 参数非法")
        }
        val steps = buildSwipeSteps(x1, y1, x2, y2, durationMs)
        val downTime = backend.uptimeMillis()
        if (!backend.injectMotionEvent(displayId, MOTION_ACTION_DOWN, downTime, downTime, x1, y1)) {
            return false
        }
        for (step in steps) {
            if (step.delayMs > 0L) {
                backend.sleepMs(step.delayMs)
            }
            val moveTime = backend.uptimeMillis().coerceAtLeast(downTime)
            if (!backend.injectMotionEvent(displayId, MOTION_ACTION_MOVE, downTime, moveTime, step.x, step.y)) {
                runCatching {
                    backend.injectMotionEvent(displayId, MOTION_ACTION_CANCEL, downTime, moveTime, step.x, step.y)
                }
                return false
            }
        }
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectMotionEvent(displayId, MOTION_ACTION_UP, downTime, upTime, x2, y2)
    }

    fun injectKey(displayId: Int, keyCode: Int): Boolean {
        requireVirtualDisplayExists(displayId, "injectKey")
        if (keyCode <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: injectKey 需要提供有效 keyCode（> 0）")
        }
        val downTime = backend.uptimeMillis()
        if (!backend.injectKeyEvent(displayId, KEY_ACTION_DOWN, downTime, downTime, keyCode)) {
            return false
        }
        val upTime = backend.uptimeMillis().coerceAtLeast(downTime)
        return backend.injectKeyEvent(displayId, KEY_ACTION_UP, downTime, upTime, keyCode)
    }

    fun captureFrame(displayId: Int, maxWidth: Int, quality: Int): ByteArray? {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 执行 captureFrame")
        }
        if (maxWidth < 0 || quality < 0 || quality > 100) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: captureFrame 参数非法: maxWidth=$maxWidth, quality=$quality")
        }
        val handle = synchronized(sessionLock) { sessions[displayId] }
            ?: throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")

        // 截图前强制校验虚拟屏前台包名与 Activity：命中黑名单或敏感页立即熔断拒绝
        val fg = backend.getDisplayForegroundWindow(displayId)
        when (val guard = SecurityBlacklist.evaluateWindow(fg?.packageName, fg?.activityClassName)) {
            is WindowGuardResult.Blocked -> {
                throw IllegalStateException("${guard.code}: ${guard.reason} (displayId=$displayId)")
            }
            WindowGuardResult.Allowed -> Unit
        }

        val targetQuality = if (quality == 0) DEFAULT_CAPTURE_QUALITY else quality
        return handle.captureFrame(maxWidth, targetQuality)
    }

    fun dumpDisplayTreeViaUiAutomation(displayId: Int, maxNodes: Int, timeoutMs: Int): String {
        return json.encodeToString(
            dumpDisplayTreeViaUiAutomationInternal(
                displayId = displayId,
                maxNodes = maxNodes,
                timeoutMs = timeoutMs,
            ),
        )
    }

    internal fun dumpDisplayTreeViaUiAutomationInternal(
        displayId: Int,
        maxNodes: Int,
        timeoutMs: Int,
    ): UiAutomationTreeFallbackResult {
        requireVirtualDisplayExists(displayId, "dumpDisplayTreeViaUiAutomation")
        val safeMax = maxNodes.coerceIn(1, io.github.wonceylan.wishghost.service.UiTreeExtractor.DEFAULT_MAX_NODES)
        val safeTimeout = UiAutomationTreeFallbackCore.clampTimeoutMs(timeoutMs)

        val fg = runCatching { backend.getDisplayForegroundWindow(displayId) }.getOrNull()
        if (fg != null) {
            when (val guard = SecurityBlacklist.evaluateWindow(fg.packageName, fg.activityClassName)) {
                is WindowGuardResult.Blocked -> {
                    return UiAutomationTreeFallbackResult(
                        displayId = displayId,
                        ok = false,
                        errorCode = guard.code,
                        errorMessage = guard.reason,
                        diagnostic = "precheck_foreground_blocked",
                    )
                }
                WindowGuardResult.Allowed -> Unit
            }
        }

        return runCatching {
            backend.dumpDisplayTreeViaUiAutomation(displayId, safeMax, safeTimeout)
        }.getOrElse { err ->
            UiAutomationTreeFallbackResult(
                displayId = displayId,
                ok = false,
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                errorMessage = "UiAutomation 兜底异常：${err.javaClass.simpleName}: ${err.message ?: "unknown"}",
                diagnostic = "backend_exception:${err.javaClass.simpleName}",
            )
        }
    }

    internal fun recordMirrorStartFailure(displayId: Int, reason: String) {
        synchronized(sessionLock) {
            lastMirrorStartErrors[displayId] = reason
        }
    }

    fun startMirrorWithPipe(
        displayId: Int,
        outputStream: java.io.OutputStream?,
        config: io.github.wonceylan.wishghost.mirror.MirrorEncoderConfig,
    ): Boolean {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { outputStream?.close() }
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 开启镜像")
        }
        if (outputStream == null) {
            val reason = "writeFd_null: 管道写端为空(displayId=$displayId)"
            runCatching { android.util.Log.e(LOG_TAG, "startMirrorWithPipe rejected: $reason") }
            recordMirrorStartFailure(displayId, reason)
            return false
        }
        config.validate()
        val (handle, activeIds) = synchronized(sessionLock) {
            sessions[displayId] to sessions.keys.sorted()
        }
        if (handle == null) {
            val reason = "virtual_display_session_missing: displayId=$displayId 不在活跃会话中(active=$activeIds)"
            runCatching { android.util.Log.e(LOG_TAG, "startMirrorWithPipe rejected: $reason") }
            recordMirrorStartFailure(displayId, reason)
            runCatching { outputStream.close() }
            return false
        }
        val ok = handle.startMirrorWithPipe(outputStream, config)
        if (ok) {
            synchronized(sessionLock) {
                lastMirrorStartErrors.remove(displayId)
            }
        } else {
            val handleErr = runCatching { handle.mirrorSnapshot()?.lastError }
                .getOrNull()
                ?.takeIf { it.isNotBlank() }
                ?: "mirror_handle_start_returned_false"
            runCatching {
                android.util.Log.e(LOG_TAG, "startMirrorWithPipe failed on handle (displayId=$displayId): $handleErr")
            }
            recordMirrorStartFailure(displayId, handleErr)
        }
        return ok
    }

    fun stopMirror(displayId: Int, reason: String = "manual"): Boolean {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) return false
        val handle = synchronized(sessionLock) { sessions[displayId] } ?: return false
        handle.stopMirror(reason)
        return true
    }

    fun requestMirrorKeyFrame(displayId: Int): Boolean {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) return false
        val handle = synchronized(sessionLock) { sessions[displayId] } ?: return false
        return handle.requestMirrorKeyFrame()
    }

    fun attachMirrorOverlaySurface(
        displayId: Int,
        overlaySurface: android.view.Surface?,
        width: Int,
        height: Int,
    ): Boolean {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            runCatching { overlaySurface?.release() }
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 挂载悬浮窗直显")
        }
        if (overlaySurface == null || width <= 0 || height <= 0) {
            runCatching { overlaySurface?.release() }
            val reason = "overlay_surface_invalid(displayId=$displayId, size=${width}x$height)"
            recordMirrorStartFailure(displayId, reason)
            return false
        }
        val (handle, activeIds) = synchronized(sessionLock) {
            sessions[displayId] to sessions.keys.sorted()
        }
        if (handle == null) {
            runCatching { overlaySurface.release() }
            val reason = "virtual_display_session_missing: displayId=$displayId 不在活跃会话中(active=$activeIds)"
            recordMirrorStartFailure(displayId, reason)
            return false
        }
        val ok = runCatching {
            handle.attachMirrorOverlaySurface(overlaySurface, width, height)
        }.getOrElse { err ->
            runCatching { overlaySurface.release() }
            recordMirrorStartFailure(displayId, "${err.javaClass.simpleName}: ${err.message ?: "unknown"}")
            false
        }
        if (ok) {
            synchronized(sessionLock) { lastMirrorStartErrors.remove(displayId) }
        } else {
            val handleErr = runCatching { handle.mirrorSnapshot()?.lastError }
                .getOrNull()
                ?.takeIf { it.isNotBlank() }
                ?: "overlay_surface_attach_failed"
            recordMirrorStartFailure(displayId, handleErr)
        }
        return ok
    }

    fun detachMirrorOverlaySurface(displayId: Int, reason: String = "overlay_detached"): Boolean {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) return false
        val handle = synchronized(sessionLock) { sessions[displayId] } ?: return false
        handle.detachMirrorOverlaySurface(reason)
        return true
    }

    fun getMirrorSnapshotJson(displayId: Int): String {
        val (handle, recordedError) = synchronized(sessionLock) {
            sessions[displayId] to lastMirrorStartErrors[displayId]
        }
        val snap = handle?.mirrorSnapshot()
        val effectiveError = snap?.lastError?.takeIf { it.isNotBlank() } ?: recordedError
        val effectiveState = when {
            snap != null && (snap.state != io.github.wonceylan.wishghost.mirror.MirrorSessionState.OFF || effectiveError.isNullOrBlank()) -> snap.state
            !effectiveError.isNullOrBlank() -> io.github.wonceylan.wishghost.mirror.MirrorSessionState.ERROR
            else -> io.github.wonceylan.wishghost.mirror.MirrorSessionState.OFF
        }
        val payload = ShellDisplayHelperProtocol.ShellHelperMirrorStatusPayload(
            displayId = snap?.displayId ?: displayId,
            state = effectiveState.name,
            encodedFrames = snap?.encodedFrameCount ?: 0L,
            encodedBytes = snap?.encodedBytes ?: 0L,
            keyFrames = snap?.keyFrameCount ?: 0L,
            outputPath = snap?.outputPath,
            stopReason = snap?.stopReason,
            lastError = effectiveError,
        )
        return json.encodeToString(payload)
    }

    fun wakeUpDevice(reason: String?, method: String?, force: Boolean): String {
        return json.encodeToString(
            wakeUpDeviceInternal(
                reason = reason,
                method = method,
                force = force,
            ),
        )
    }

    fun forceStopPackage(packageName: String?): String =
        backend.forceStopPackage(packageName.orEmpty())

    fun installApkFromPath(apkPath: String?, expectedPackageName: String?): String =
        backend.installApkFromPath(apkPath.orEmpty(), expectedPackageName.orEmpty())

    fun uninstallPackage(packageName: String?): String =
        backend.uninstallPackage(packageName.orEmpty())

    fun clearPackageCache(packageName: String?): String =
        backend.clearPackageCache(packageName.orEmpty())

    fun executeWhitelistedFileOp(requestJson: String?): String =
        backend.executeWhitelistedFileOp(requestJson.orEmpty())

    fun executeSystemSettingOp(requestJson: String?): String =
        backend.executeSystemSettingOp(requestJson.orEmpty())

    fun executePermissionOp(requestJson: String?): String =
        backend.executePermissionOp(requestJson.orEmpty())

    fun executeDiagnosticQuery(requestJson: String?): String =
        backend.executeDiagnosticQuery(requestJson.orEmpty())

    fun executeReadonlyShellTemplate(requestJson: String?): String =
        backend.executeReadonlyShellTemplate(requestJson.orEmpty())

    fun executeShellCommand(requestJson: String?): String =
        backend.executeShellCommand(requestJson.orEmpty())

    internal fun wakeUpDeviceInternal(
        reason: String?,
        method: String?,
        force: Boolean,
    ): DeviceWakeResult {
        val normalizedMethod = method?.trim()?.lowercase()?.ifEmpty { DeviceWakeResult.METHOD_AUTO }
            ?: DeviceWakeResult.METHOD_AUTO
        if (normalizedMethod !in DeviceWakeResult.ALLOWED_METHODS) {
            return DeviceWakeResult(
                ok = false,
                woken = false,
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                errorMessage = "wakeUpDevice 参数 method 非法：$normalizedMethod",
                diagnostic = "invalid_method:$normalizedMethod",
            )
        }
        val safeReason = reason?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.take(DeviceWakeResult.MAX_REASON_LENGTH)
            ?: DeviceWakeResult.DEFAULT_REASON
        return runCatching {
            backend.wakeUpDevice(
                reason = safeReason,
                method = normalizedMethod,
                force = force,
            )
        }.getOrElse { err ->
            DeviceWakeResult(
                ok = false,
                woken = false,
                errorCode = ErrorCodes.ERR_ACTION_FAILED,
                errorMessage = "息屏唤醒异常：${err.javaClass.simpleName}: ${err.message ?: "unknown"}",
                diagnostic = "backend_exception:${err.javaClass.simpleName}",
            )
        }
    }

    fun queryAppOps(packageName: String?, hours: Int): String {
        if (hours <= 0) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: queryAppOps hours 必须大于 0: hours=$hours")
        }
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        return backend.queryAppOps(pkgFilter, hours)
    }

    fun queryBatteryStats(packageName: String?, topN: Int): String {
        if (topN !in BatteryStatsDumpParser.MIN_TOP_N..BatteryStatsDumpParser.MAX_TOP_N) {
            throw IllegalArgumentException(
                "${ErrorCodes.ERR_INVALID_PARAMS}: queryBatteryStats topN 必须在 ${BatteryStatsDumpParser.MIN_TOP_N}..${BatteryStatsDumpParser.MAX_TOP_N} 之间: topN=$topN",
            )
        }
        val pkgFilter = packageName?.trim()?.takeIf { it.isNotEmpty() }
        return backend.queryBatteryStats(pkgFilter, topN)
    }

    fun probeMainDisplayFocusAndIme(): String {
        return json.encodeToString(probeMainDisplayFocusAndImeInternal())
    }

    internal fun probeMainDisplayFocusAndImeInternal(): MainDisplayFocusAndImeReport {
        val d0Task = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        val d0Pkg = d0Task?.packageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val state = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
            ?: runCatching { backend.getFocusedDisplayId() }
                .getOrNull()
                ?.let { HiddenApiSupport.MainDisplayFocusAndImeState(focusedDisplayId = it) }
        return MainDisplayFocusAndImeReport.fromState(
            state = state,
            display0TaskId = d0Task?.taskId,
            display0Package = d0Pkg,
        )
    }

    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        baselineJson: String?,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean = false,
    ): String {
        val baselineReport = baselineJson?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            runCatching { decodeJson.decodeFromString<MainDisplayFocusAndImeReport>(raw) }.getOrNull()
        }
        return json.encodeToString(
            recoverMainDisplayImeBindingInternal(
                virtualDisplayId = virtualDisplayId,
                baselineReport = baselineReport,
                allowFocusBounce = allowFocusBounce,
                bounceOnImeInputHidden = bounceOnImeInputHidden,
            ),
        )
    }

    internal fun recoverMainDisplayImeBindingInternal(
        virtualDisplayId: Int,
        baselineReport: MainDisplayFocusAndImeReport? = null,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean = false,
    ): ImeBindingRecoveryReport {
        if (virtualDisplayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$virtualDisplayId 执行 IME 绑定恢复")
        }
        val d0Task = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        val resolvedD0TaskId = baselineReport?.display0TaskId?.takeIf { it > 0 } ?: d0Task?.taskId
        val resolvedD0Pkg = baselineReport?.display0Package?.trim()?.takeIf { it.isNotEmpty() }
            ?: d0Task?.packageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val baselineState = baselineReport?.toState()
        val outcome = backend.recoverMainDisplayImeBinding(
            virtualDisplayId = virtualDisplayId,
            display0TaskId = resolvedD0TaskId,
            display0Package = resolvedD0Pkg,
            baselineState = baselineState,
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = bounceOnImeInputHidden,
        )
        val imeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
            before = baselineReport?.imeInputShown ?: outcome.stateBefore?.ime?.imeInputShown,
            after = outcome.stateAfter?.ime?.imeInputShown,
        )
        return ImeBindingRecoveryReport(
            virtualDisplayId = virtualDisplayId,
            attempted = outcome.attempted,
            recovered = outcome.recovered,
            degraded = outcome.degraded,
            triggerReason = outcome.triggerReason,
            regularRestoreAttempted = outcome.regularRestoreAttempted,
            regularRestoreSucceeded = outcome.regularRestoreSucceeded,
            regularRestoreApi = outcome.regularRestoreOutcome?.api,
            regularRestoreError = outcome.regularRestoreOutcome?.error,
            regularRestoreAttempts = outcome.regularRestoreOutcome?.attempts.orEmpty(),
            bounceTriggered = outcome.bounceTriggered,
            bounceTriggerReason = outcome.bounceTriggerReason,
            bounceSucceeded = outcome.bounceSucceeded,
            bounceStrategy = outcome.bounceStrategy,
            bounceError = outcome.bounceError,
            bounceAttempts = outcome.bounceAttempts,
            skippedReason = outcome.skippedReason,
            imeInputShownPreserved = imeInputShownPreserved,
            imeInputShownAfter = outcome.stateAfter?.ime?.imeInputShown,
            stateBefore = MainDisplayFocusAndImeReport.fromState(
                state = outcome.stateBefore,
                display0TaskId = resolvedD0TaskId,
                display0Package = resolvedD0Pkg,
            ),
            stateAfter = MainDisplayFocusAndImeReport.fromState(
                state = outcome.stateAfter,
                display0TaskId = resolvedD0TaskId,
                display0Package = resolvedD0Pkg,
            ),
        )
    }

    private val decodeJson = Json {
        ignoreUnknownKeys = true
    }

    internal fun requireVirtualDisplayExists(displayId: Int, actionName: String) {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止对主屏或无效 displayId=$displayId 执行 $actionName")
        }
        val exists = synchronized(sessionLock) { sessions.containsKey(displayId) } ||
            backend.displayExists(displayId)
        if (!exists) {
            throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")
        }
    }

    internal data class SwipeStep(
        val x: Float,
        val y: Float,
        val delayMs: Long,
    )

    companion object {
        private const val LOG_TAG = "MuseShizukuCore"
        internal const val MOTION_ACTION_DOWN = 0
        internal const val MOTION_ACTION_UP = 1
        internal const val MOTION_ACTION_MOVE = 2
        internal const val MOTION_ACTION_CANCEL = 3
        internal const val KEY_ACTION_DOWN = 0
        internal const val KEY_ACTION_UP = 1

        internal const val TAP_HOLD_MS = 16L
        internal const val DEFAULT_LONG_PRESS_DURATION_MS = 650L
        internal const val TARGET_SWIPE_STEP_MS = 12L
        internal const val MAX_SWIPE_STEP_MS = 16L
        internal const val MAX_SWIPE_DURATION_MS = 60_000L
        internal const val MAX_UNKNOWN_TRANSACTION_RECORDS = 20
        internal const val DEFAULT_CAPTURE_QUALITY = 80
        internal const val UNSPECIFIED_TASK_ID = -1
        internal const val MIGRATE_POLICY_AUTO = "auto"
        internal const val MIGRATE_POLICY_ALL = "all"
        internal const val MIGRATE_POLICY_NONE = "none"

        internal const val FOCUS_MODE_DEFAULT = "default"
        internal const val FOCUS_MODE_LAUNCH_BEHIND = "launch_behind"
        internal const val FOCUS_MODE_RESTORE_MAIN_FOCUS = "restore_main_focus"
        internal const val FOCUS_MODE_LAUNCH_BEHIND_RESTORE = "launch_behind_restore"
        internal const val DEFAULT_FOCUS_MODE = FOCUS_MODE_LAUNCH_BEHIND_RESTORE
        internal const val DEFAULT_IME_POLICY_MODE = HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE
        internal val SUPPORTED_FOCUS_MODES = setOf(
            FOCUS_MODE_DEFAULT,
            FOCUS_MODE_LAUNCH_BEHIND,
            FOCUS_MODE_RESTORE_MAIN_FOCUS,
            FOCUS_MODE_LAUNCH_BEHIND_RESTORE,
        )

        internal const val FOCUS_RESTORE_POLL_MAX_MS = 400L
        internal const val FOCUS_RESTORE_POLL_STEP_MS = 50L
        internal const val FOCUS_RESTORE_INITIAL_SETTLE_MS = 80L
        internal const val FOCUS_RESTORE_POST_APPEAR_SETTLE_MS = 50L
        internal const val FOCUS_RESTORE_REUSE_SETTLE_MS = 80L
        internal const val DESTROY_FOCUS_RECHECK_DELAY_MS = 100L
        internal const val LAUNCH_API_ALREADY_FOREGROUND_REUSED = "already_foreground_reused"
        internal const val RESTORE_API_SKIPPED_ALREADY_FOREGROUND = "skipped_already_foreground"
        internal const val RESTORE_API_SKIPPED_NO_FOCUS_DRIFT = "skipped_no_focus_drift"

        /**
         * 可扩展的应用包名别名等价表：同一集合内的包名在「同一虚拟屏内任务复用判定」中视为同一应用。
         * - Gemini 独立启动器包 com.google.android.apps.bard 实际运行在 com.google.android.googlequicksearchbox 任务内。
         */
        internal val PACKAGE_ALIAS_GROUPS: List<Set<String>> = listOf(
            setOf(
                "com.google.android.apps.bard",
                "com.google.android.googlequicksearchbox",
            ),
        )

        private val DEFAULT_PACKAGE_ALIAS_LOOKUP: Map<String, Set<String>> =
            buildPackageAliasLookup(PACKAGE_ALIAS_GROUPS)

        internal fun buildPackageAliasLookup(groups: List<Set<String>>): Map<String, Set<String>> {
            val lookup = LinkedHashMap<String, MutableSet<String>>()
            for (group in groups) {
                val normalized = group.mapNotNull { it.trim().lowercase().takeIf(String::isNotEmpty) }.toSet()
                if (normalized.size < 2) continue
                for (pkg in normalized) {
                    lookup.getOrPut(pkg) { LinkedHashSet() }.addAll(normalized)
                }
            }
            return lookup.mapValues { it.value.toSet() }
        }

        internal fun isSameApplicationPackage(
            requestedPackage: String?,
            candidatePackage: String?,
            aliasLookup: Map<String, Set<String>> = DEFAULT_PACKAGE_ALIAS_LOOKUP,
        ): Boolean {
            val req = requestedPackage?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
            val cand = candidatePackage?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
            if (req == cand) return true
            return aliasLookup[req]?.contains(cand) == true
        }

        internal fun normalizeFocusMode(raw: String?): String? {
            if (raw == null) return DEFAULT_FOCUS_MODE
            val cleaned = raw.trim().lowercase()
            if (cleaned.isEmpty()) return DEFAULT_FOCUS_MODE
            return cleaned.takeIf { it in SUPPORTED_FOCUS_MODES }
        }

        internal fun isLaunchBehindMode(mode: String): Boolean =
            mode == FOCUS_MODE_LAUNCH_BEHIND || mode == FOCUS_MODE_LAUNCH_BEHIND_RESTORE

        internal fun isRestoreMainFocusMode(mode: String): Boolean =
            mode == FOCUS_MODE_RESTORE_MAIN_FOCUS || mode == FOCUS_MODE_LAUNCH_BEHIND_RESTORE

        internal fun buildSwipeSteps(
            x1: Float,
            y1: Float,
            x2: Float,
            y2: Float,
            durationMs: Long,
        ): List<SwipeStep> {
            val safeDuration = durationMs.coerceIn(1L, MAX_SWIPE_DURATION_MS)
            val steps = if (safeDuration <= MAX_SWIPE_STEP_MS) {
                1
            } else {
                ((safeDuration + TARGET_SWIPE_STEP_MS - 1L) / TARGET_SWIPE_STEP_MS).toInt()
            }
            var prevElapsed = 0L
            return (1..steps).map { i ->
                val elapsed = (safeDuration * i) / steps
                val delay = (elapsed - prevElapsed).coerceAtLeast(0L)
                prevElapsed = elapsed
                val fraction = i.toFloat() / steps.toFloat()
                SwipeStep(
                    x = x1 + (x2 - x1) * fraction,
                    y = y1 + (y2 - y1) * fraction,
                    delayMs = delay,
                )
            }
        }
    }
}
