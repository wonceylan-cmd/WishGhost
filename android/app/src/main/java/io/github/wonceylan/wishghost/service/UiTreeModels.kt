package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

@Serializable
data class UiBounds(
    val left: Int,
    val top: Int,
    val right: Int,
    val bottom: Int,
)

@Serializable
data class UiNodeSnapshot(
    val index: Int,
    @SerialName("parent_index") val parentIndex: Int,
    @SerialName("class_name") val className: String?,
    @SerialName("view_id") val viewId: String?,
    val text: String?,
    @SerialName("content_description") val contentDescription: String?,
    val bounds: UiBounds,
    val clickable: Boolean,
    val editable: Boolean,
    val password: Boolean,
    val redacted: Boolean,
    val ref: String? = null,
    @Transient val scrollable: Boolean = false,
    @Transient val focused: Boolean = false,
)

@Serializable
data class UiTreePayload(
    @SerialName("package_name") val packageName: String?,
    @SerialName("activity_class") val activityClassName: String?,
    @SerialName("node_count") val nodeCount: Int,
    val truncated: Boolean,
    @SerialName("redacted_count") val redactedCount: Int,
    val nodes: List<UiNodeSnapshot>,
    val fingerprint: String = "",
    @SerialName("ref_count") val refCount: Int = 0,
    @SerialName("snapshot_ts_ms") val snapshotTsMs: Long = 0L,
    val source: String? = null,
)

sealed class UiTreeCaptureResult {
    data class Success(val payload: UiTreePayload) : UiTreeCaptureResult()
    data class Blocked(
        val errorCode: String,
        val message: String,
        val noAccessibilityWindow: Boolean = false,
    ) : UiTreeCaptureResult()
}

sealed class DisplayInputResult {
    data class Success(
        val displayId: Int,
        val textLength: Int,
        val inputPath: String? = null,
        val targetWasFocused: Boolean? = null,
        val selectionPath: String? = null,
    ) : DisplayInputResult()

    data class Failure(
        val errorCode: String,
        val message: String,
        val inputPath: String? = null,
        val targetWasFocused: Boolean? = null,
        val selectionPath: String? = null,
    ) : DisplayInputResult()
}

/**
 * 抽象无障碍节点适配器，便于提取层纯逻辑单元测试并与 Android AccessibilityNodeInfo 解耦。
 */
interface AccessibleNodeLike {
    val packageName: String?
    val className: String?
    val viewIdResourceName: String?
    val text: String?
    val contentDescription: String?
    val hintText: String?
    val bounds: UiBounds
    val isClickable: Boolean
    val isEditable: Boolean
    val isPassword: Boolean
    val isEnabled: Boolean get() = true
    val isFocused: Boolean get() = false
    val isScrollable: Boolean get() = false
    val isVisibleToUser: Boolean get() = true
    val isPasswordInputType: Boolean get() = false
    val childCount: Int
    fun childAt(index: Int): AccessibleNodeLike?
    fun performClick(): Boolean = false
    fun performFocus(): Boolean = false
    fun performSetText(text: String): Boolean = false
    fun performPaste(): Boolean = false
    fun refresh(): Boolean = true
    fun release() {}
}

/**
 * 剪贴板桥接接口，用于在 ACTION_SET_TEXT 失败时执行 ACTION_PASTE 并在用后清空剪贴板。
 */
interface ClipboardBridge {
    fun setText(text: String): Boolean
    fun clear()
}

/**
 * 虚拟屏无障碍填字辅助器（纯 Kotlin 逻辑，与 Android Framework 解耦，便于 JVM 单元测试）：
 * - 在虚拟屏所有窗口根节点下扫描可编辑节点，优先已聚焦，其次面积最大者；
 * - 优先直接执行 ACTION_SET_TEXT，成功即返回（避免无条件 ACTION_CLICK/ACTION_FOCUS 抢走主屏输入法焦点）；
 * - 直接 ACTION_SET_TEXT 失败时，才降级执行聚焦（非已聚焦节点执行 ACTION_CLICK/ACTION_FOCUS 后重试 ACTION_SET_TEXT）
 *   与剪贴板粘贴 ACTION_PASTE（用后清空剪贴板）；
 * - 密码框与黑名单节点始终硬拒绝。
 */
object VirtualDisplayInputHelper {

    const val DEFAULT_FOCUS_WAIT_MS = 300L
    const val DEFAULT_PASTE_SETTLE_WAIT_MS = 100L
    const val DEFAULT_INPUT_MAX_NODES_PER_WINDOW = 2000
    const val INPUT_PATH_DIRECT_SET_TEXT = "direct_set_text"
    const val INPUT_PATH_CLICK_FOCUS_FALLBACK = "click_focus_fallback"
    const val INPUT_PATH_PASTE_FALLBACK = "paste_fallback"
    const val SELECTION_PATH_FOCUS_INPUT = "FOCUS_INPUT"
    const val SELECTION_PATH_WINDOW_SCAN = "WINDOW_SCAN"
    private const val MAX_SCAN_NODES_CAP = 5000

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

    fun isPasswordNode(node: AccessibleNodeLike): Boolean {
        if (node.isPassword || node.isPasswordInputType) return true
        val combinedMeta = listOfNotNull(
            node.viewIdResourceName,
            node.hintText,
        ).joinToString(" ").lowercase()
        if (combinedMeta.isBlank()) return false
        return PASSWORD_FIELD_KEYWORDS.any { combinedMeta.contains(it) }
    }

    fun findAndInput(
        displayId: Int,
        root: AccessibleNodeLike,
        text: String,
        maxNodes: Int = DEFAULT_INPUT_MAX_NODES_PER_WINDOW,
        focusWaitMs: Long = DEFAULT_FOCUS_WAIT_MS,
        pasteSettleWaitMs: Long = DEFAULT_PASTE_SETTLE_WAIT_MS,
        sleepMs: (Long) -> Unit = ::defaultSleepMs,
        clipboardBridge: ClipboardBridge? = null,
        allowFocusFallback: Boolean = true,
    ): DisplayInputResult {
        return findAndInputAcrossWindows(
            displayId = displayId,
            roots = listOf(root),
            text = text,
            maxNodesPerWindow = maxNodes,
            focusWaitMs = focusWaitMs,
            pasteSettleWaitMs = pasteSettleWaitMs,
            sleepMs = sleepMs,
            clipboardBridge = clipboardBridge,
            allowFocusFallback = allowFocusFallback,
        )
    }

    fun findAndInputAcrossWindows(
        displayId: Int,
        roots: List<AccessibleNodeLike>,
        text: String,
        maxNodesPerWindow: Int = DEFAULT_INPUT_MAX_NODES_PER_WINDOW,
        focusWaitMs: Long = DEFAULT_FOCUS_WAIT_MS,
        pasteSettleWaitMs: Long = DEFAULT_PASTE_SETTLE_WAIT_MS,
        sleepMs: (Long) -> Unit = ::defaultSleepMs,
        clipboardBridge: ClipboardBridge? = null,
        allowFocusFallback: Boolean = true,
    ): DisplayInputResult {
        data class QueueItem(
            val node: AccessibleNodeLike,
            val shouldRelease: Boolean,
        )

        val safeMax = maxNodesPerWindow.coerceIn(1, MAX_SCAN_NODES_CAP)
        val queue = ArrayDeque<QueueItem>()
        var bestCandidate: AccessibleNodeLike? = null
        var bestShouldRelease = false

        try {
            for (root in roots) {
                queue.clear()
                queue.addLast(QueueItem(node = root, shouldRelease = false))
                var visited = 0

                while (queue.isNotEmpty() && visited < safeMax) {
                    val current = queue.removeFirst()
                    var retained = false
                    try {
                        visited++
                        val node = current.node
                        if (SecurityBlacklist.isPackageBlacklisted(node.packageName) ||
                            SecurityBlacklist.isSelfPackage(node.packageName)
                        ) {
                            continue
                        }

                        if (node.isEditable && isBetterCandidate(node, bestCandidate)) {
                            if (bestCandidate != null && bestShouldRelease) {
                                bestCandidate.release()
                            }
                            bestCandidate = node
                            bestShouldRelease = current.shouldRelease
                            retained = true
                        }

                        val childTotal = node.childCount
                        for (i in 0 until childTotal) {
                            if (visited + queue.size >= safeMax) break
                            val child = node.childAt(i) ?: continue
                            queue.addLast(QueueItem(node = child, shouldRelease = true))
                        }
                    } finally {
                        if (current.shouldRelease && !retained) {
                            current.node.release()
                        }
                    }
                }

                while (queue.isNotEmpty()) {
                    val remaining = queue.removeFirst()
                    if (remaining.shouldRelease) {
                        remaining.node.release()
                    }
                }
            }

            val selected = bestCandidate
                ?: return DisplayInputResult.Failure(
                    errorCode = ErrorCodes.ERR_FOCUS_NOT_EDITABLE,
                    message = "虚拟屏 displayId=$displayId 当前无聚焦或可编辑的输入节点",
                    selectionPath = SELECTION_PATH_WINDOW_SCAN,
                )

            return inputIntoNode(
                displayId = displayId,
                target = selected,
                text = text,
                focusWaitMs = focusWaitMs,
                pasteSettleWaitMs = pasteSettleWaitMs,
                sleepMs = sleepMs,
                clipboardBridge = clipboardBridge,
                alreadyFocused = selected.isFocused,
                allowFocusFallback = allowFocusFallback,
                selectionPath = SELECTION_PATH_WINDOW_SCAN,
            )
        } finally {
            while (queue.isNotEmpty()) {
                val remaining = queue.removeFirst()
                if (remaining.shouldRelease) {
                    remaining.node.release()
                }
            }
            if (bestShouldRelease) {
                bestCandidate?.release()
            }
        }
    }

    fun inputIntoNode(
        displayId: Int,
        target: AccessibleNodeLike,
        text: String,
        focusWaitMs: Long = DEFAULT_FOCUS_WAIT_MS,
        pasteSettleWaitMs: Long = DEFAULT_PASTE_SETTLE_WAIT_MS,
        sleepMs: (Long) -> Unit = ::defaultSleepMs,
        clipboardBridge: ClipboardBridge? = null,
        alreadyFocused: Boolean = target.isFocused,
        allowFocusFallback: Boolean = true,
        selectionPath: String? = null,
    ): DisplayInputResult {
        val targetWasFocused = target.isFocused
        if (SecurityBlacklist.isPackageBlacklisted(target.packageName) ||
            SecurityBlacklist.isSelfPackage(target.packageName)
        ) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标输入框所属应用命中安全黑名单，拒绝在虚拟屏填入文本",
                targetWasFocused = targetWasFocused,
                selectionPath = selectionPath,
            )
        }
        if (isPasswordNode(target)) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标输入框为密码框，拒绝在虚拟屏填入文本",
                targetWasFocused = targetWasFocused,
                selectionPath = selectionPath,
            )
        }

        // 先刷新并再次硬校验黑名单与密码框，防止节点动态切换成密码输入类型
        runCatching { target.refresh() }
        if (SecurityBlacklist.isPackageBlacklisted(target.packageName) ||
            SecurityBlacklist.isSelfPackage(target.packageName)
        ) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标输入框所属应用命中安全黑名单，拒绝在虚拟屏填入文本",
                targetWasFocused = targetWasFocused,
                selectionPath = selectionPath,
            )
        }
        if (isPasswordNode(target)) {
            return DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标输入框为密码框，拒绝在虚拟屏填入文本",
                targetWasFocused = targetWasFocused,
                selectionPath = selectionPath,
            )
        }

        // 优先直接执行 ACTION_SET_TEXT，避免无条件 ACTION_CLICK/ACTION_FOCUS 顶掉主屏输入法焦点
        if (target.performSetText(text)) {
            return DisplayInputResult.Success(
                displayId = displayId,
                textLength = text.length,
                inputPath = INPUT_PATH_DIRECT_SET_TEXT,
                targetWasFocused = targetWasFocused,
                selectionPath = selectionPath,
            )
        }

        // 直接填字失败时，仅在允许点击聚焦降级且节点尚未聚焦时，尝试点击聚焦并等待后重试 ACTION_SET_TEXT
        if (!alreadyFocused && allowFocusFallback) {
            target.performClick()
            target.performFocus()
            if (focusWaitMs > 0L) {
                sleepMs(focusWaitMs)
            }
            runCatching { target.refresh() }

            // 聚焦后再次硬校验黑名单与密码框，防止动态切换成密码输入类型
            if (SecurityBlacklist.isPackageBlacklisted(target.packageName) ||
                SecurityBlacklist.isSelfPackage(target.packageName)
            ) {
                return DisplayInputResult.Failure(
                    errorCode = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    message = "目标输入框所属应用命中安全黑名单，拒绝在虚拟屏填入文本",
                    targetWasFocused = targetWasFocused,
                    selectionPath = selectionPath,
                )
            }
            if (isPasswordNode(target)) {
                return DisplayInputResult.Failure(
                    errorCode = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                    message = "目标输入框为密码框，拒绝在虚拟屏填入文本",
                    targetWasFocused = targetWasFocused,
                    selectionPath = selectionPath,
                )
            }

            if (target.performSetText(text)) {
                return DisplayInputResult.Success(
                    displayId = displayId,
                    textLength = text.length,
                    inputPath = INPUT_PATH_CLICK_FOCUS_FALLBACK,
                    targetWasFocused = targetWasFocused,
                    selectionPath = selectionPath,
                )
            }
        }

        // ACTION_SET_TEXT 仍失败时回退剪贴板粘贴 ACTION_PASTE（用后强制清空剪贴板）
        if (clipboardBridge != null) {
            val clipPrepared = runCatching { clipboardBridge.setText(text) }.getOrDefault(false)
            if (clipPrepared) {
                try {
                    if (target.performPaste()) {
                        if (pasteSettleWaitMs > 0L) {
                            sleepMs(pasteSettleWaitMs)
                        }
                        return DisplayInputResult.Success(
                            displayId = displayId,
                            textLength = text.length,
                            inputPath = INPUT_PATH_PASTE_FALLBACK,
                            targetWasFocused = targetWasFocused,
                            selectionPath = selectionPath,
                        )
                    }
                } finally {
                    runCatching { clipboardBridge.clear() }
                }
            }
        }

        val failSuffix = if (!alreadyFocused && !allowFocusFallback) "（已禁用点击聚焦降级）" else ""
        return DisplayInputResult.Failure(
            errorCode = ErrorCodes.ERR_ACTION_FAILED,
            message = "虚拟屏 displayId=$displayId ACTION_SET_TEXT 与剪贴板粘贴均失败$failSuffix",
            targetWasFocused = targetWasFocused,
            selectionPath = selectionPath,
        )
    }

    private fun isBetterCandidate(
        candidate: AccessibleNodeLike,
        currentBest: AccessibleNodeLike?,
    ): Boolean {
        if (currentBest == null) return true
        if (candidate.isFocused != currentBest.isFocused) {
            return candidate.isFocused
        }
        if (candidate.isEnabled != currentBest.isEnabled) {
            return candidate.isEnabled
        }
        if (candidate.isVisibleToUser != currentBest.isVisibleToUser) {
            return candidate.isVisibleToUser
        }
        return nodeArea(candidate.bounds) > nodeArea(currentBest.bounds)
    }

    private fun nodeArea(bounds: UiBounds): Long {
        val width = (bounds.right - bounds.left).toLong().coerceAtLeast(0L)
        val height = (bounds.bottom - bounds.top).toLong().coerceAtLeast(0L)
        return width * height
    }

    private fun defaultSleepMs(durationMs: Long) {
        if (durationMs <= 0L) return
        try {
            Thread.sleep(durationMs)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}

/**
 * 只读界面树提取器（提取层强制执行停用检查、黑名单/敏感页熔断、800 节点上限与脱敏）。
 */
object UiTreeExtractor {

    const val DEFAULT_MAX_NODES = 800

    fun extract(
        root: AccessibleNodeLike?,
        packageName: String?,
        activityClassName: String?,
        isPaused: Boolean = false,
        maxNodes: Int = DEFAULT_MAX_NODES,
    ): UiTreeCaptureResult {
        if (isPaused) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝读取界面树",
            )
        }

        val effectivePackage = packageName?.takeIf { it.isNotBlank() } ?: root?.packageName
        when (val guard = SecurityBlacklist.evaluateWindow(effectivePackage, activityClassName)) {
            is WindowGuardResult.Blocked -> {
                return UiTreeCaptureResult.Blocked(
                    errorCode = guard.code,
                    message = guard.reason,
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        if (root == null) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "当前无法获取活动窗口根节点（无障碍服务未就绪或无活动窗口）",
            )
        }

        val safeMax = maxNodes.coerceIn(1, DEFAULT_MAX_NODES)
        val collected = ArrayList<UiNodeSnapshot>(minOf(safeMax, 128))
        var truncated = false
        var totalRedactions = 0

        data class QueueItem(
            val node: AccessibleNodeLike,
            val parentIndex: Int,
            val shouldRelease: Boolean,
        )

        val queue = ArrayDeque<QueueItem>()
        queue.addLast(QueueItem(node = root, parentIndex = -1, shouldRelease = false))

        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            try {
                if (collected.size >= safeMax) {
                    truncated = true
                    continue
                }

                // 防御跨窗口嵌入：若子节点本身属于黑名单包名或执行器自身包名，整棵子树跳过并记脱敏
                if (SecurityBlacklist.isPackageBlacklisted(current.node.packageName) ||
                    SecurityBlacklist.isSelfPackage(current.node.packageName)
                ) {
                    totalRedactions++
                    continue
                }

                val textResult = SensitiveDataRedactor.redactNodeText(
                    value = current.node.text,
                    isPassword = current.node.isPassword,
                    viewIdResourceName = current.node.viewIdResourceName,
                    hintText = current.node.hintText,
                    className = current.node.className,
                    isEditable = current.node.isEditable,
                )
                val descResult = SensitiveDataRedactor.redactNodeText(
                    value = current.node.contentDescription,
                    isPassword = current.node.isPassword,
                    viewIdResourceName = current.node.viewIdResourceName,
                    hintText = current.node.hintText,
                    className = current.node.className,
                    isEditable = current.node.isEditable,
                )

                val nodeRedactions = textResult.redactedCount + descResult.redactedCount
                totalRedactions += nodeRedactions

                val myIndex = collected.size
                collected.add(
                    UiNodeSnapshot(
                        index = myIndex,
                        parentIndex = current.parentIndex,
                        className = current.node.className,
                        viewId = current.node.viewIdResourceName,
                        text = textResult.text,
                        contentDescription = descResult.text,
                        bounds = current.node.bounds,
                        clickable = current.node.isClickable,
                        editable = current.node.isEditable,
                        password = current.node.isPassword,
                        redacted = nodeRedactions > 0,
                        scrollable = current.node.isScrollable,
                        focused = current.node.isFocused,
                    ),
                )

                val childTotal = current.node.childCount
                for (i in 0 until childTotal) {
                    if (collected.size + queue.size >= safeMax) {
                        truncated = true
                        break
                    }
                    val child = current.node.childAt(i) ?: continue
                    queue.addLast(QueueItem(node = child, parentIndex = myIndex, shouldRelease = true))
                }
            } finally {
                if (current.shouldRelease) {
                    current.node.release()
                }
            }
        }

        val pageTitle = extractPageTitle(collected)
        if (!pageTitle.isNullOrBlank()) {
            when (val titleGuard = SecurityBlacklist.evaluateWindow(effectivePackage, activityClassName, pageTitle)) {
                is WindowGuardResult.Blocked -> {
                    return UiTreeCaptureResult.Blocked(
                        errorCode = titleGuard.code,
                        message = titleGuard.reason,
                    )
                }
                WindowGuardResult.Allowed -> Unit
            }
        }

        val rawPayload = UiTreePayload(
            packageName = effectivePackage,
            activityClassName = activityClassName,
            nodeCount = collected.size,
            truncated = truncated,
            redactedCount = totalRedactions,
            nodes = collected,
        )
        return UiTreeCaptureResult.Success(
            UiSnapshotProcessor.annotateTree(rawPayload),
        )
    }

    private val titleViewIdHints = listOf(
        "action_bar",
        "toolbar",
        "collapsing_toolbar",
        "alerttitle",
        "permission_message",
        "install_confirm",
        "app_name",
        "header_title",
    )

    /**
     * 从界面树提取页面标题/弹窗主文案（仅检查标题栏/弹窗头节点，不扫描设置首页列表项以避免误判）。
     */
    fun extractPageTitle(nodes: List<UiNodeSnapshot>): String? {
        for (node in nodes.take(40)) {
            val vid = node.viewId?.lowercase().orEmpty()
            val text = node.text?.trim()?.takeIf { it.isNotEmpty() } ?: continue
            if (vid.isNotEmpty() && titleViewIdHints.any { vid.contains(it) }) {
                return text
            }
        }
        return null
    }

    /**
     * 对经 IPC 兜底渠道（如 Shizuku UiAutomation）返回的 UiTreePayload 做进程内二次安全复核与脱敏，
     * 确保停用开关、黑名单应用、自身包、敏感 Activity/标题、敏感节点脱敏与主无障碍路径保持完全一致，
     * 兜底渠道绝不能绕过任何安全边界。
     */
    fun validateAndSanitizeFallbackPayload(
        payload: UiTreePayload,
        isPaused: Boolean = false,
        maxNodes: Int = DEFAULT_MAX_NODES,
        source: String = "uiautomation_fallback",
    ): UiTreeCaptureResult {
        if (isPaused) {
            return UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝读取界面树",
            )
        }

        val effectivePackage = payload.packageName?.trim()?.takeIf { it.isNotEmpty() }
        val effectiveActivity = payload.activityClassName?.trim()?.takeIf { it.isNotEmpty() }
        when (val guard = SecurityBlacklist.evaluateWindow(effectivePackage, effectiveActivity)) {
            is WindowGuardResult.Blocked -> {
                return UiTreeCaptureResult.Blocked(
                    errorCode = guard.code,
                    message = guard.reason,
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        val safeMax = maxNodes.coerceIn(1, DEFAULT_MAX_NODES)
        var truncated = payload.truncated || payload.nodes.size > safeMax
        val limitedNodes = if (payload.nodes.size > safeMax) {
            payload.nodes.take(safeMax)
        } else {
            payload.nodes
        }

        var extraRedactions = 0
        val sanitizedNodes = ArrayList<UiNodeSnapshot>(limitedNodes.size)
        for ((idx, node) in limitedNodes.withIndex()) {
            val viewIdPkg = node.viewId
                ?.takeIf { it.contains(":id/") }
                ?.substringBefore(":id/")
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
            if (viewIdPkg != null &&
                (SecurityBlacklist.isSelfPackage(viewIdPkg) || SecurityBlacklist.isPackageBlacklisted(viewIdPkg))
            ) {
                if (effectivePackage == null) {
                    val pkgGuard = SecurityBlacklist.evaluateWindow(viewIdPkg, effectiveActivity)
                    if (pkgGuard is WindowGuardResult.Blocked) {
                        return UiTreeCaptureResult.Blocked(
                            errorCode = pkgGuard.code,
                            message = pkgGuard.reason,
                        )
                    }
                }
                val hadUnredactedText = !node.text.isNullOrEmpty() && node.text != SensitiveDataRedactor.REDACTED_PLACEHOLDER
                val hadUnredactedDesc = !node.contentDescription.isNullOrEmpty() && node.contentDescription != SensitiveDataRedactor.REDACTED_PLACEHOLDER
                if (hadUnredactedText) extraRedactions++
                if (hadUnredactedDesc) extraRedactions++
                sanitizedNodes.add(
                    node.copy(
                        index = idx,
                        text = if (node.text.isNullOrEmpty()) node.text else SensitiveDataRedactor.REDACTED_PLACEHOLDER,
                        contentDescription = if (node.contentDescription.isNullOrEmpty()) node.contentDescription else SensitiveDataRedactor.REDACTED_PLACEHOLDER,
                        redacted = true,
                    ),
                )
                continue
            }

            val textAlreadyPlaceholder = node.redacted && node.text == SensitiveDataRedactor.REDACTED_PLACEHOLDER
            val textRes = if (textAlreadyPlaceholder) {
                io.github.wonceylan.wishghost.guard.RedactionResult(node.text, 0)
            } else {
                SensitiveDataRedactor.redactNodeText(
                    value = node.text,
                    isPassword = node.password,
                    viewIdResourceName = node.viewId,
                    hintText = null,
                    className = node.className,
                    isEditable = node.editable,
                )
            }
            val descAlreadyPlaceholder = node.redacted && node.contentDescription == SensitiveDataRedactor.REDACTED_PLACEHOLDER
            val descRes = if (descAlreadyPlaceholder) {
                io.github.wonceylan.wishghost.guard.RedactionResult(node.contentDescription, 0)
            } else {
                SensitiveDataRedactor.redactNodeText(
                    value = node.contentDescription,
                    isPassword = node.password,
                    viewIdResourceName = node.viewId,
                    hintText = null,
                    className = node.className,
                    isEditable = node.editable,
                )
            }
            val nodeExtra = textRes.redactedCount + descRes.redactedCount
            extraRedactions += nodeExtra
            sanitizedNodes.add(
                node.copy(
                    index = idx,
                    text = textRes.text,
                    contentDescription = descRes.text,
                    redacted = node.redacted || nodeExtra > 0,
                ),
            )
        }

        val pageTitle = extractPageTitle(sanitizedNodes)
        if (!pageTitle.isNullOrBlank()) {
            when (val titleGuard = SecurityBlacklist.evaluateWindow(effectivePackage, effectiveActivity, pageTitle)) {
                is WindowGuardResult.Blocked -> {
                    return UiTreeCaptureResult.Blocked(
                        errorCode = titleGuard.code,
                        message = titleGuard.reason,
                    )
                }
                WindowGuardResult.Allowed -> Unit
            }
        }

        val totalRedacted = maxOf(payload.redactedCount, 0) + extraRedactions
        val normalized = UiTreePayload(
            packageName = effectivePackage,
            activityClassName = effectiveActivity,
            nodeCount = sanitizedNodes.size,
            truncated = truncated,
            redactedCount = totalRedacted,
            nodes = sanitizedNodes,
            source = source,
        )
        return UiTreeCaptureResult.Success(
            UiSnapshotProcessor.annotateTree(normalized),
        )
    }
}
