package io.github.wonceylan.wishghost.mirror

import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import kotlin.math.roundToInt

/**
 * 悬浮窗权限状态（纯 JVM 模型，避免单测依赖 Android Settings.canDrawOverlays）。
 */
enum class OverlayPermissionStatus(val displayNameZh: String) {
    GRANTED("已授权"),
    DENIED("未授权"),
}

/**
 * 悬浮窗权限引导与状态文案规范（透明告知、绝不偷偷申请、未授权时明确提示且不崩溃）。
 */
object OverlayPermissionGuideSpec {
    const val PERMISSION_TITLE = "手机主屏悬浮窗权限（显示在其他应用上层）"
    const val WHY_NEEDED_TITLE = "为什么需要悬浮窗权限？"
    const val WHY_NEEDED_BODY =
        "• 仅用于在手机主屏以可拖动/缩放的小窗实时查看虚拟副屏画面；\n" +
            "• 画面纯本机直显，不走中继服务器、不消耗流量；\n" +
            "• 悬浮窗只看不可操控，点按只控制窗口本身，绝不把触摸转发到副屏应用；\n" +
            "• 主屏画面永不进入镜像通道（硬约束 displayId > 0）。"
    const val HOW_TO_ENABLE_TITLE = "如何开启？"
    const val HOW_TO_ENABLE_BODY =
        "1. 点击下方「前往系统设置开启」按钮，系统会打开 WishGhost 的悬浮窗权限页；\n" +
            "2. 打开「允许显示在其他应用的上层 / 显示悬浮窗」开关；\n" +
            "3. 返回 WishGhost 后权限自动生效，手动拨开「围观镜像」开关即可看到小窗。"
    const val ACTION_OPEN_SETTINGS = "前往系统设置开启"
    const val ACTION_CANCEL = "暂不开启"
    const val BUTTON_GRANT_PERMISSION = "前往开启悬浮窗权限"
    const val BUTTON_PERMISSION_GRANTED = "悬浮窗权限已授权"

    const val STATUS_DENIED_SUMMARY =
        "未授予悬浮窗权限，主屏悬浮窗暂不可显示（请点击「前往开启悬浮窗权限」手动授权，不会自动弹窗或偷偷申请）"
    const val STATUS_GRANTED_SUMMARY =
        "悬浮窗权限已授予，开启围观镜像并在虚拟副屏启动后将自动弹出主屏运行岛与可展开画面窗"
    const val STATUS_SWITCH_ON_WITHOUT_PERMISSION =
        "围观镜像已开启，但尚未授予悬浮窗权限：主屏悬浮窗未创建（请先在下方授权，或开启远端推流通道）"

    fun statusLine(status: OverlayPermissionStatus, switchEnabled: Boolean): String = when {
        status == OverlayPermissionStatus.GRANTED -> STATUS_GRANTED_SUMMARY
        switchEnabled -> STATUS_SWITCH_ON_WITHOUT_PERMISSION
        else -> STATUS_DENIED_SUMMARY
    }
}

/**
 * 本地悬浮窗渲染通路类型。
 */
enum class MirrorOverlayRenderMode(val badgeZh: String) {
    NONE("未渲染"),
    DIRECT_GL_TEE("直显"),
    LOCAL_PIPE_HW_DECODE("本地解码"),
}

/**
 * 主屏悬浮窗运行阶段（纯 JVM 状态机核心）。
 */
enum class MirrorOverlayDisplayPhase(val statusLabelZh: String) {
    CLOSED("已关闭"),
    PERMISSION_REQUIRED("未授权悬浮窗权限"),
    WAITING_FOR_DISPLAY("等待副屏创建…"),
    CONNECTING("正在连接副屏…"),
    RENDERING("实时显示中"),
    PAUSED("已暂停"),
    DISPLAY_STOPPED("副屏已停止"),
    ERROR("显示异常"),
}

/**
 * 主屏悬浮窗呈现形态：
 * - HIDDEN：完全隐藏（无虚拟副屏 / 开关关 / 权限未授 / 位于 WishGhost 前台 / 敏感确认进行中）；
 * - ISLAND：默认折叠为深色小胶囊运行岛（参考 ybblab/Droidance）；
 * - EXPANDED_VIEWER：用户点击胶囊后展开的副屏实时画面窗。
 */
enum class MirrorOverlayPresentationMode {
    HIDDEN,
    ISLAND,
    EXPANDED_VIEWER,
}

/**
 * 悬浮窗快捷尺寸档位（宽占屏幕宽度比例）。
 */
enum class MirrorOverlaySizePreset(
    val widthFraction: Float,
    val labelZh: String,
) {
    SMALL(0.30f, "小"),
    MEDIUM(0.42f, "中"),
    LARGE(0.58f, "大"),
    ;

    fun next(): MirrorOverlaySizePreset = when (this) {
        SMALL -> MEDIUM
        MEDIUM -> LARGE
        LARGE -> SMALL
    }
}

/**
 * 悬浮窗窗口几何参数（全部以像素计，便于纯 JVM 边界计算与单测）。
 */
data class MirrorOverlayBounds(
    val x: Int,
    val y: Int,
    val width: Int,
    val height: Int,
    val expandedWidth: Int = width,
    val expandedHeight: Int = height,
    val expandedX: Int = x,
    val expandedY: Int = y,
    val islandX: Int = x,
    val islandY: Int = y,
    val minimized: Boolean = false,
    val edgeFolded: Boolean = false,
    val dockedEdge: RuntimeIslandDocking.Edge? = null,
    val aspectRatio: Float = DEFAULT_ASPECT_RATIO,
    val sizePreset: MirrorOverlaySizePreset = MirrorOverlaySizePreset.MEDIUM,
) {
    companion object {
        // 默认 9:16 竖屏副屏比例
        const val DEFAULT_ASPECT_RATIO = 9f / 16f
    }
}

/**
 * 屏幕可用区规格（供拖动/缩放/胶囊贴边折叠边界裁剪使用）。
 */
data class OverlayViewportSpec(
    val screenWidthPx: Int,
    val screenHeightPx: Int,
    val safeMarginPx: Int = 16,
    val topInsetPx: Int = 72,
    val bottomInsetPx: Int = 96,
    val headerBarHeightPx: Int = 72,
    val minWidthPx: Int = 240,
    val maxWidthFraction: Float = 0.78f,
    val maxHeightFraction: Float = 0.72f,
    val pillWidthPx: Int = 590,
    val pillHeightPx: Int = 110,
    val dockThresholdPx: Int = 64,
    val foldedEdgeThicknessPx: Int = 76,
    val foldedEdgeLengthPx: Int = 132,
) {
    init {
        require(screenWidthPx > 0 && screenHeightPx > 0) {
            "屏幕尺寸非法: ${screenWidthPx}x$screenHeightPx"
        }
    }

    val minX: Int get() = safeMarginPx.coerceAtLeast(0)
    val minY: Int get() = topInsetPx.coerceAtLeast(0)
    val usableWidth: Int get() = (screenWidthPx - safeMarginPx * 2).coerceAtLeast(1)
    val usableHeight: Int get() = (screenHeightPx - topInsetPx - bottomInsetPx).coerceAtLeast(1)
    val maxAllowedWidthPx: Int
        get() = minOf((screenWidthPx * maxWidthFraction).roundToInt(), usableWidth).coerceAtLeast(minWidthPx)
    val maxAllowedHeightPx: Int
        get() = minOf((screenHeightPx * maxHeightFraction).roundToInt(), usableHeight).coerceAtLeast(headerBarHeightPx + 120)
}

/**
 * 纯 JVM 悬浮窗几何计算器：拖动边界约束、等比缩放约束、快捷档位切换、胶囊展开/收起、贴边折叠。
 */
object MirrorOverlayGeometry {

    fun createDefaultBounds(
        viewport: OverlayViewportSpec,
        aspectRatio: Float = MirrorOverlayBounds.DEFAULT_ASPECT_RATIO,
        preset: MirrorOverlaySizePreset = MirrorOverlaySizePreset.MEDIUM,
    ): MirrorOverlayBounds {
        val safeRatio = sanitizeAspectRatio(aspectRatio)
        val (w, h) = computeConstrainedSize(
            requestedWidthPx = (viewport.screenWidthPx * preset.widthFraction).roundToInt(),
            aspectRatio = safeRatio,
            viewport = viewport,
        )
        val defaultX = viewport.screenWidthPx - viewport.safeMarginPx - w
        val defaultY = viewport.minY + 24
        val (clampedX, clampedY) = clampPosition(defaultX, defaultY, w, h, viewport)
        val (pillW, pillH) = constrainedPillSize(viewport)
        val defaultIslandX = RuntimeIslandPosition.defaultLeftPx(viewport.screenWidthPx, pillW)
        val defaultIslandY = RuntimeIslandPosition.defaultTopPx(viewport.screenHeightPx, pillH)
            .coerceIn(viewport.minY, (viewport.screenHeightPx - viewport.bottomInsetPx - pillH).coerceAtLeast(viewport.minY))
        return MirrorOverlayBounds(
            x = clampedX,
            y = clampedY,
            width = w,
            height = h,
            expandedWidth = w,
            expandedHeight = h,
            expandedX = clampedX,
            expandedY = clampedY,
            islandX = defaultIslandX,
            islandY = defaultIslandY,
            minimized = false,
            edgeFolded = false,
            dockedEdge = null,
            aspectRatio = safeRatio,
            sizePreset = preset,
        )
    }

    /**
     * 创建默认运行岛胶囊边界（参考 ybblab/Droidance：约 215×40dp，默认屏幕下方五分之一居中）。
     */
    fun createDefaultIslandBounds(
        viewport: OverlayViewportSpec,
        aspectRatio: Float = MirrorOverlayBounds.DEFAULT_ASPECT_RATIO,
        preset: MirrorOverlaySizePreset = MirrorOverlaySizePreset.MEDIUM,
        savedIslandPos: Pair<Int, Int>? = null,
    ): MirrorOverlayBounds {
        val expanded = createDefaultBounds(viewport, aspectRatio, preset)
        val (pillW, pillH) = constrainedPillSize(viewport)
        val rawX = savedIslandPos?.first ?: RuntimeIslandPosition.defaultLeftPx(viewport.screenWidthPx, pillW)
        val rawY = savedIslandPos?.second ?: RuntimeIslandPosition.defaultTopPx(viewport.screenHeightPx, pillH)
        val (islandX, islandY) = clampIslandPosition(rawX, rawY, pillW, pillH, viewport)
        return expanded.copy(
            x = islandX,
            y = islandY,
            width = pillW,
            height = pillH,
            islandX = islandX,
            islandY = islandY,
            minimized = true,
            edgeFolded = false,
            dockedEdge = null,
        )
    }

    fun constrainedPillSize(viewport: OverlayViewportSpec): Pair<Int, Int> {
        val pillW = viewport.pillWidthPx.coerceAtMost(viewport.usableWidth).coerceAtLeast(1)
        val pillH = viewport.pillHeightPx.coerceAtMost(viewport.usableHeight).coerceAtLeast(1)
        return pillW to pillH
    }

    fun clampPosition(
        x: Int,
        y: Int,
        width: Int,
        height: Int,
        viewport: OverlayViewportSpec,
    ): Pair<Int, Int> {
        val maxX = (viewport.screenWidthPx - viewport.safeMarginPx - width).coerceAtLeast(viewport.minX)
        val maxY = (viewport.screenHeightPx - viewport.bottomInsetPx - height).coerceAtLeast(viewport.minY)
        return x.coerceIn(viewport.minX, maxX) to y.coerceIn(viewport.minY, maxY)
    }

    /**
     * 胶囊拖动允许触达屏幕四边以触发贴边吸附折叠。
     */
    fun clampIslandPosition(
        x: Int,
        y: Int,
        width: Int,
        height: Int,
        viewport: OverlayViewportSpec,
    ): Pair<Int, Int> {
        val maxX = (viewport.screenWidthPx - width).coerceAtLeast(0)
        val maxY = (viewport.screenHeightPx - height).coerceAtLeast(0)
        return x.coerceIn(0, maxX) to y.coerceIn(0, maxY)
    }

    fun computeConstrainedSize(
        requestedWidthPx: Int,
        aspectRatio: Float,
        viewport: OverlayViewportSpec,
    ): Pair<Int, Int> {
        val safeRatio = sanitizeAspectRatio(aspectRatio)
        val maxVideoHeight = (viewport.maxAllowedHeightPx - viewport.headerBarHeightPx).coerceAtLeast(120)
        val maxWidthByHeight = (maxVideoHeight * safeRatio).roundToInt()
        val effectiveMaxW = minOf(viewport.maxAllowedWidthPx, maxWidthByHeight).coerceAtLeast(viewport.minWidthPx)
        val effectiveMinW = minOf(viewport.minWidthPx, effectiveMaxW)
        val w = requestedWidthPx.coerceIn(effectiveMinW, effectiveMaxW)
        val videoH = (w / safeRatio).roundToInt().coerceAtLeast(120)
        val totalH = (videoH + viewport.headerBarHeightPx).coerceAtMost(viewport.usableHeight)
        return w to totalH
    }

    fun applyDrag(
        current: MirrorOverlayBounds,
        deltaX: Int,
        deltaY: Int,
        viewport: OverlayViewportSpec,
    ): MirrorOverlayBounds {
        if (current.minimized) {
            val (pillW, pillH) = constrainedPillSize(viewport)
            val baseX = if (current.edgeFolded) {
                current.x + (current.width - pillW) / 2
            } else {
                current.x
            }
            val baseY = if (current.edgeFolded) {
                current.y + (current.height - pillH) / 2
            } else {
                current.y
            }
            val (clampedX, clampedY) = clampIslandPosition(
                x = baseX + deltaX,
                y = baseY + deltaY,
                width = pillW,
                height = pillH,
                viewport = viewport,
            )
            return current.copy(
                x = clampedX,
                y = clampedY,
                width = pillW,
                height = pillH,
                islandX = clampedX,
                islandY = clampedY,
                edgeFolded = false,
                dockedEdge = null,
            )
        }
        val (clampedX, clampedY) = clampPosition(
            x = current.x + deltaX,
            y = current.y + deltaY,
            width = current.width,
            height = current.height,
            viewport = viewport,
        )
        return current.copy(
            x = clampedX,
            y = clampedY,
            expandedX = clampedX,
            expandedY = clampedY,
        )
    }

    /**
     * 胶囊松手贴边检测与折叠（参考 ybblab/Droidance RuntimeIslandDocking）。
     */
    fun finishIslandDrag(
        current: MirrorOverlayBounds,
        viewport: OverlayViewportSpec,
    ): MirrorOverlayBounds {
        if (!current.minimized) return current
        val edge = RuntimeIslandDocking.nearbyEdge(
            left = current.x,
            top = current.y,
            width = current.width,
            height = current.height,
            screenWidth = viewport.screenWidthPx,
            screenHeight = viewport.screenHeightPx,
            threshold = viewport.dockThresholdPx,
        ) ?: return current.copy(
            edgeFolded = false,
            dockedEdge = null,
            islandX = current.x,
            islandY = current.y,
        )

        val (foldedW, foldedH) = when (edge) {
            RuntimeIslandDocking.Edge.LEFT,
            RuntimeIslandDocking.Edge.RIGHT,
            -> viewport.foldedEdgeThicknessPx.coerceAtMost(viewport.screenWidthPx) to
                viewport.foldedEdgeLengthPx.coerceAtMost(viewport.screenHeightPx)
            RuntimeIslandDocking.Edge.TOP,
            RuntimeIslandDocking.Edge.BOTTOM,
            -> viewport.foldedEdgeLengthPx.coerceAtMost(viewport.screenWidthPx) to
                viewport.foldedEdgeThicknessPx.coerceAtMost(viewport.screenHeightPx)
        }
        val centerX = current.x + current.width / 2f
        val centerY = current.y + current.height / 2f
        val placed = RuntimeIslandDocking.place(
            edge = edge,
            centerX = centerX,
            centerY = centerY,
            width = foldedW,
            height = foldedH,
            screenWidth = viewport.screenWidthPx,
            screenHeight = viewport.screenHeightPx,
        )
        return current.copy(
            x = placed.left,
            y = placed.top,
            width = foldedW,
            height = foldedH,
            edgeFolded = true,
            dockedEdge = edge,
        )
    }

    /**
     * 点击已贴边折叠的运行岛把手，将其还原为完整胶囊（保留安全边距避免立刻再次吸附）。
     */
    fun unfoldIslandFromEdge(
        current: MirrorOverlayBounds,
        viewport: OverlayViewportSpec,
    ): MirrorOverlayBounds {
        if (!current.minimized || !current.edgeFolded) return current
        val (pillW, pillH) = constrainedPillSize(viewport)
        val centerX = current.x + current.width / 2f
        val centerY = current.y + current.height / 2f
        val safeMargin = viewport.safeMarginPx.coerceAtLeast(0)
        val targetX = when (current.dockedEdge) {
            RuntimeIslandDocking.Edge.LEFT -> safeMargin
            RuntimeIslandDocking.Edge.RIGHT -> (viewport.screenWidthPx - safeMargin - pillW).coerceAtLeast(safeMargin)
            else -> (centerX - pillW / 2f).roundToInt()
        }
        val targetY = when (current.dockedEdge) {
            RuntimeIslandDocking.Edge.TOP -> viewport.minY
            RuntimeIslandDocking.Edge.BOTTOM -> (viewport.screenHeightPx - viewport.bottomInsetPx - pillH).coerceAtLeast(viewport.minY)
            else -> (centerY - pillH / 2f).roundToInt()
        }
        val (clampedX, clampedY) = clampPosition(targetX, targetY, pillW, pillH, viewport)
        return current.copy(
            x = clampedX,
            y = clampedY,
            width = pillW,
            height = pillH,
            islandX = clampedX,
            islandY = clampedY,
            edgeFolded = false,
            dockedEdge = null,
        )
    }

    fun applyResize(
        current: MirrorOverlayBounds,
        deltaWidthPx: Int,
        viewport: OverlayViewportSpec,
    ): MirrorOverlayBounds {
        if (current.minimized) return current
        val (newW, newH) = computeConstrainedSize(
            requestedWidthPx = current.width + deltaWidthPx,
            aspectRatio = current.aspectRatio,
            viewport = viewport,
        )
        val (clampedX, clampedY) = clampPosition(current.x, current.y, newW, newH, viewport)
        return current.copy(
            x = clampedX,
            y = clampedY,
            width = newW,
            height = newH,
            expandedWidth = newW,
            expandedHeight = newH,
            expandedX = clampedX,
            expandedY = clampedY,
        )
    }

    fun applySizePreset(
        current: MirrorOverlayBounds,
        preset: MirrorOverlaySizePreset,
        viewport: OverlayViewportSpec,
    ): MirrorOverlayBounds {
        val targetW = (viewport.screenWidthPx * preset.widthFraction).roundToInt()
        val (newW, newH) = computeConstrainedSize(targetW, current.aspectRatio, viewport)
        if (current.minimized) {
            return current.copy(
                expandedWidth = newW,
                expandedHeight = newH,
                sizePreset = preset,
            )
        }
        val (clampedX, clampedY) = clampPosition(current.x, current.y, newW, newH, viewport)
        return current.copy(
            x = clampedX,
            y = clampedY,
            width = newW,
            height = newH,
            expandedWidth = newW,
            expandedHeight = newH,
            expandedX = clampedX,
            expandedY = clampedY,
            sizePreset = preset,
        )
    }

    fun setMinimized(
        current: MirrorOverlayBounds,
        minimized: Boolean,
        viewport: OverlayViewportSpec,
    ): MirrorOverlayBounds {
        if (current.minimized == minimized && !current.edgeFolded) return current
        return if (minimized) {
            val (pillW, pillH) = constrainedPillSize(viewport)
            val (clampedX, clampedY) = clampIslandPosition(current.islandX, current.islandY, pillW, pillH, viewport)
            current.copy(
                x = clampedX,
                y = clampedY,
                width = pillW,
                height = pillH,
                expandedWidth = if (!current.minimized) current.width else current.expandedWidth,
                expandedHeight = if (!current.minimized) current.height else current.expandedHeight,
                expandedX = if (!current.minimized) current.x else current.expandedX,
                expandedY = if (!current.minimized) current.y else current.expandedY,
                islandX = clampedX,
                islandY = clampedY,
                minimized = true,
                edgeFolded = false,
                dockedEdge = null,
            )
        } else {
            val (restoreW, restoreH) = computeConstrainedSize(
                requestedWidthPx = current.expandedWidth,
                aspectRatio = current.aspectRatio,
                viewport = viewport,
            )
            val (clampedX, clampedY) = clampPosition(current.expandedX, current.expandedY, restoreW, restoreH, viewport)
            current.copy(
                x = clampedX,
                y = clampedY,
                width = restoreW,
                height = restoreH,
                expandedWidth = restoreW,
                expandedHeight = restoreH,
                expandedX = clampedX,
                expandedY = clampedY,
                islandX = if (current.minimized && !current.edgeFolded) current.x else current.islandX,
                islandY = if (current.minimized && !current.edgeFolded) current.y else current.islandY,
                minimized = false,
                edgeFolded = false,
                dockedEdge = null,
            )
        }
    }

    fun updateAspectRatio(
        current: MirrorOverlayBounds,
        sourceWidth: Int,
        sourceHeight: Int,
        viewport: OverlayViewportSpec,
    ): MirrorOverlayBounds {
        if (sourceWidth <= 0 || sourceHeight <= 0) return current
        val ratio = sanitizeAspectRatio(sourceWidth.toFloat() / sourceHeight.toFloat())
        val (newW, newH) = computeConstrainedSize(current.expandedWidth, ratio, viewport)
        if (current.minimized) {
            return current.copy(
                expandedWidth = newW,
                expandedHeight = newH,
                aspectRatio = ratio,
            )
        }
        val (clampedX, clampedY) = clampPosition(current.x, current.y, newW, newH, viewport)
        return current.copy(
            x = clampedX,
            y = clampedY,
            width = newW,
            height = newH,
            expandedWidth = newW,
            expandedHeight = newH,
            expandedX = clampedX,
            expandedY = clampedY,
            aspectRatio = ratio,
        )
    }

    fun sanitizeAspectRatio(rawRatio: Float): Float {
        if (!rawRatio.isFinite() || rawRatio <= 0f) return MirrorOverlayBounds.DEFAULT_ASPECT_RATIO
        return rawRatio.coerceIn(0.35f, 2.2f)
    }
}

/**
 * 悬浮窗本地触摸区域分类（严格只作用于窗口本身，绝不转发副屏）。
 */
enum class OverlayTouchTarget {
    VIDEO_CANVAS,
    HEADER_BAR,
    RESIZE_HANDLE,
    SIZE_BUTTON,
    MINIMIZE_BUTTON,
    CLOSE_BUTTON,
    MINIMIZED_PILL,
    ISLAND_PAUSE_BUTTON,
    ISLAND_STOP_BUTTON,
}

enum class OverlayTouchAction {
    TAP,
    DRAG,
    DRAG_END,
    LONG_PRESS,
    RESIZE_DRAG,
}

/**
 * 悬浮窗触摸路由结果（硬契约：forwardToVirtualDisplay 恒为 false）。
 */
data class OverlayTouchOutcome(
    val handledLocally: Boolean,
    val localAction: String,
    val forwardToVirtualDisplay: Boolean = false,
) {
    init {
        require(!forwardToVirtualDisplay) {
            "安全硬约束违反：悬浮窗只显示不注入触摸，禁止将触摸转发至虚拟副屏"
        }
    }
}

/**
 * 悬浮窗防误触守卫：所有点按/滑动/长按仅作用于悬浮窗自身控制，绝不转发到副屏应用。
 */
object MirrorOverlayTouchGuard {
    fun routeTouch(
        target: OverlayTouchTarget,
        action: OverlayTouchAction,
    ): OverlayTouchOutcome = when (target) {
        OverlayTouchTarget.VIDEO_CANVAS -> when (action) {
            OverlayTouchAction.DRAG -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "drag_window",
                forwardToVirtualDisplay = false,
            )
            // 点击/长按画面区不转发到副屏，防误触接管
            OverlayTouchAction.TAP,
            OverlayTouchAction.DRAG_END,
            OverlayTouchAction.LONG_PRESS,
            OverlayTouchAction.RESIZE_DRAG,
            -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "consume_no_forward",
                forwardToVirtualDisplay = false,
            )
        }
        OverlayTouchTarget.HEADER_BAR -> when (action) {
            OverlayTouchAction.DRAG -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "drag_window",
                forwardToVirtualDisplay = false,
            )
            OverlayTouchAction.TAP -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "minimize_window",
                forwardToVirtualDisplay = false,
            )
            else -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "consume_header",
                forwardToVirtualDisplay = false,
            )
        }
        OverlayTouchTarget.RESIZE_HANDLE -> OverlayTouchOutcome(
            handledLocally = true,
            localAction = "resize_window",
            forwardToVirtualDisplay = false,
        )
        OverlayTouchTarget.SIZE_BUTTON -> OverlayTouchOutcome(
            handledLocally = true,
            localAction = "cycle_size_preset",
            forwardToVirtualDisplay = false,
        )
        OverlayTouchTarget.MINIMIZE_BUTTON -> OverlayTouchOutcome(
            handledLocally = true,
            localAction = "minimize_window",
            forwardToVirtualDisplay = false,
        )
        OverlayTouchTarget.CLOSE_BUTTON,
        OverlayTouchTarget.ISLAND_STOP_BUTTON,
        -> OverlayTouchOutcome(
            handledLocally = true,
            localAction = "close_window",
            forwardToVirtualDisplay = false,
        )
        OverlayTouchTarget.ISLAND_PAUSE_BUTTON -> OverlayTouchOutcome(
            handledLocally = true,
            localAction = "toggle_pause",
            forwardToVirtualDisplay = false,
        )
        OverlayTouchTarget.MINIMIZED_PILL -> when (action) {
            OverlayTouchAction.DRAG -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "drag_pill",
                forwardToVirtualDisplay = false,
            )
            OverlayTouchAction.DRAG_END -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "finish_drag_pill",
                forwardToVirtualDisplay = false,
            )
            OverlayTouchAction.TAP -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "expand_window",
                forwardToVirtualDisplay = false,
            )
            else -> OverlayTouchOutcome(
                handledLocally = true,
                localAction = "consume_pill",
                forwardToVirtualDisplay = false,
            )
        }
    }
}

/**
 * 悬浮窗整体运行态快照（纯 JVM 模型，驱动 Android 悬浮窗 UI 与单测校验）。
 */
data class MirrorOverlayWindowState(
    val switchEnabled: Boolean = false,
    val overlayChannelEnabled: Boolean = true,
    val permissionStatus: OverlayPermissionStatus = OverlayPermissionStatus.DENIED,
    val hostInForeground: Boolean = false,
    val sensitiveConfirmationActive: Boolean = false,
    val isPaused: Boolean = false,
    val windowExists: Boolean = false,
    val presentationMode: MirrorOverlayPresentationMode = MirrorOverlayPresentationMode.HIDDEN,
    val phase: MirrorOverlayDisplayPhase = MirrorOverlayDisplayPhase.CLOSED,
    val renderMode: MirrorOverlayRenderMode = MirrorOverlayRenderMode.NONE,
    val activeDisplayId: Int? = null,
    val bounds: MirrorOverlayBounds? = null,
    val surfaceReady: Boolean = false,
    val rendererAttached: Boolean = false,
    val firstFrameRendered: Boolean = false,
    val connectingSinceMs: Long? = null,
    val connectingTimedOut: Boolean = false,
    val statusText: String = "围观镜像已关闭",
    val islandStatusText: String = "",
    val lastError: String? = null,
    val forwardedTouchCount: Int = 0,
) {
    /** 仅当窗口存在、已展开画面窗、未暂停、无敏感确认且有合法虚拟副屏（displayId > 0）时才挂载底层渲染 Surface。 */
    val shouldAttachRenderer: Boolean
        get() = windowExists &&
            presentationMode == MirrorOverlayPresentationMode.EXPANDED_VIEWER &&
            bounds?.minimized != true &&
            !isPaused &&
            !sensitiveConfirmationActive &&
            activeDisplayId != null &&
            activeDisplayId > HiddenApiSupport.DEFAULT_DISPLAY_ID &&
            (phase == MirrorOverlayDisplayPhase.CONNECTING || phase == MirrorOverlayDisplayPhase.RENDERING)

    val isMinimized: Boolean
        get() = windowExists && bounds?.minimized == true

    val isEdgeFolded: Boolean
        get() = isMinimized && bounds?.edgeFolded == true

    /** 展开画面窗时，未进入 RENDERING 前显示遮罩；首帧到达切 RENDERING 后立即撤遮罩（GONE）。 */
    val shouldShowPlaceholder: Boolean
        get() = windowExists &&
            presentationMode == MirrorOverlayPresentationMode.EXPANDED_VIEWER &&
            phase != MirrorOverlayDisplayPhase.RENDERING
}

/**
 * 悬浮窗生命周期状态机（纯 Kotlin 线程安全核心，可直接 JVM 全覆盖测试）。
 *
 * 铁律：
 * 1. 开关关闭时窗口绝对不存在（windowExists = false），零开销；
 * 2. 开关开着但无虚拟副屏时悬浮窗完全隐藏（连最小化胶囊也不显示），虚拟屏创建自动弹出，销毁自动收起；
 * 3. 参考 ybblab/Droidance 显隐规则：默认收成小胶囊运行岛，仅在虚拟副屏运行且用户不在 WishGhost 应用前台且未处于敏感确认时出现；
 * 4. 展开画面窗收到首帧回调 onFirstFrameRendered() 立即切 RENDERING 撤遮罩并更新标题「已连接·副屏#id」；
 * 5. CONNECTING 超过 8s 未出首帧输出真实诊断原因（Surface未就绪 / last_error / 已挂载未产帧），超时后首帧到达自动恢复；
 * 6. 敏感确认进行中隐藏运行岛且禁止岛上任何交互绕过；
 * 7. 触摸永不转发到虚拟副屏（forwardedTouchCount 恒为 0）。
 */
class MirrorOverlayWindowStateMachine(
    private val viewport: OverlayViewportSpec = OverlayViewportSpec(screenWidthPx = 1080, screenHeightPx = 2400),
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val connectingTimeoutMs: Long = DEFAULT_CONNECTING_TIMEOUT_MS,
    private val initialIslandPositionProvider: () -> Pair<Int, Int>? = { null },
) {
    private val lock = Any()

    @Volatile
    private var state: MirrorOverlayWindowState = MirrorOverlayWindowState()

    fun currentState(): MirrorOverlayWindowState = state

    fun sync(
        switchEnabled: Boolean,
        overlayChannelEnabled: Boolean,
        permissionStatus: OverlayPermissionStatus,
        activeDisplayId: Int?,
        lastError: String? = null,
        isPaused: Boolean = state.isPaused,
        hostInForeground: Boolean = state.hostInForeground,
        sensitiveConfirmationActive: Boolean = state.sensitiveConfirmationActive,
    ): MirrorOverlayWindowState = synchronized(lock) {
        recomputeLocked(
            switchEnabled = switchEnabled,
            overlayChannelEnabled = overlayChannelEnabled,
            permissionStatus = permissionStatus,
            activeDisplayId = activeDisplayId,
            lastError = lastError,
            isPaused = isPaused,
            hostInForeground = hostInForeground,
            sensitiveConfirmationActive = sensitiveConfirmationActive,
        )
    }

    fun onHostForegroundChanged(hostInForeground: Boolean): MirrorOverlayWindowState = synchronized(lock) {
        if (state.hostInForeground == hostInForeground) return@synchronized state
        recomputeLocked(
            switchEnabled = state.switchEnabled,
            overlayChannelEnabled = state.overlayChannelEnabled,
            permissionStatus = state.permissionStatus,
            activeDisplayId = state.activeDisplayId,
            lastError = state.lastError,
            isPaused = state.isPaused,
            hostInForeground = hostInForeground,
            sensitiveConfirmationActive = state.sensitiveConfirmationActive,
        )
    }

    fun onSensitiveConfirmationChanged(active: Boolean): MirrorOverlayWindowState = synchronized(lock) {
        if (state.sensitiveConfirmationActive == active) return@synchronized state
        recomputeLocked(
            switchEnabled = state.switchEnabled,
            overlayChannelEnabled = state.overlayChannelEnabled,
            permissionStatus = state.permissionStatus,
            activeDisplayId = state.activeDisplayId,
            lastError = state.lastError,
            isPaused = state.isPaused,
            hostInForeground = state.hostInForeground,
            sensitiveConfirmationActive = active,
        )
    }

    fun onVirtualDisplayCreated(displayId: Int): MirrorOverlayWindowState {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        return synchronized(lock) {
            if (!state.switchEnabled || !state.overlayChannelEnabled) return@synchronized state
            if (state.permissionStatus != OverlayPermissionStatus.GRANTED) {
                state = state.copy(activeDisplayId = displayId)
                return@synchronized state
            }
            val sameDisplayAlreadyActive = state.activeDisplayId == displayId && state.bounds != null
            val targetBounds = if (sameDisplayAlreadyActive) {
                state.bounds!!
            } else {
                // 新虚拟屏启动时默认以小胶囊运行岛形态弹出
                MirrorOverlayGeometry.createDefaultIslandBounds(
                    viewport = viewport,
                    savedIslandPos = initialIslandPositionProvider(),
                )
            }
            recomputeLocked(
                switchEnabled = true,
                overlayChannelEnabled = true,
                permissionStatus = OverlayPermissionStatus.GRANTED,
                activeDisplayId = displayId,
                lastError = null,
                isPaused = if (sameDisplayAlreadyActive) state.isPaused else false,
                hostInForeground = state.hostInForeground,
                sensitiveConfirmationActive = state.sensitiveConfirmationActive,
                overrideBounds = targetBounds,
                resetConnectionProgress = !sameDisplayAlreadyActive,
            )
        }
    }

    fun onVirtualDisplayDestroyed(displayId: Int): MirrorOverlayWindowState = synchronized(lock) {
        if (state.activeDisplayId != null && state.activeDisplayId != displayId) {
            return@synchronized state
        }
        // 虚拟屏销毁：悬浮窗（含最小化胶囊）立即完全收起隐藏
        state = state.copy(
            windowExists = false,
            presentationMode = MirrorOverlayPresentationMode.HIDDEN,
            activeDisplayId = null,
            bounds = null,
            phase = if (state.switchEnabled && state.overlayChannelEnabled) {
                MirrorOverlayDisplayPhase.DISPLAY_STOPPED
            } else {
                MirrorOverlayDisplayPhase.CLOSED
            },
            renderMode = MirrorOverlayRenderMode.NONE,
            surfaceReady = false,
            rendererAttached = false,
            firstFrameRendered = false,
            connectingSinceMs = null,
            connectingTimedOut = false,
            isPaused = false,
            lastError = null,
            statusText = "副屏已停止",
            islandStatusText = "",
        )
        state
    }

    fun onSurfaceReady(): MirrorOverlayWindowState = synchronized(lock) {
        if (!state.windowExists || state.surfaceReady) return@synchronized state
        state = state.copy(surfaceReady = true)
        state
    }

    fun onSurfaceDestroyed(): MirrorOverlayWindowState = synchronized(lock) {
        if (!state.surfaceReady && !state.rendererAttached && !state.firstFrameRendered) {
            return@synchronized state
        }
        state = state.copy(
            surfaceReady = false,
            rendererAttached = false,
            firstFrameRendered = false,
            renderMode = MirrorOverlayRenderMode.NONE,
            connectingSinceMs = if (state.presentationMode == MirrorOverlayPresentationMode.EXPANDED_VIEWER &&
                !state.isPaused &&
                state.activeDisplayId != null
            ) {
                nowMsProvider()
            } else {
                null
            },
        )
        state
    }

    fun onRendererAttached(displayId: Int, mode: MirrorOverlayRenderMode): MirrorOverlayWindowState {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        require(mode != MirrorOverlayRenderMode.NONE) { "已挂载渲染模式不可为 NONE" }
        return synchronized(lock) {
            if (!state.windowExists || !state.switchEnabled || state.isPaused || state.sensitiveConfirmationActive) {
                return@synchronized state
            }
            if (state.presentationMode != MirrorOverlayPresentationMode.EXPANDED_VIEWER) {
                return@synchronized state
            }
            val nowMs = nowMsProvider()
            val nextPhase = if (state.firstFrameRendered) {
                MirrorOverlayDisplayPhase.RENDERING
            } else {
                MirrorOverlayDisplayPhase.CONNECTING
            }
            val nextConnectingSince = when {
                state.firstFrameRendered -> null
                state.connectingTimedOut -> nowMs
                else -> state.connectingSinceMs ?: nowMs
            }
            state = state.copy(
                activeDisplayId = displayId,
                phase = nextPhase,
                renderMode = mode,
                rendererAttached = true,
                connectingSinceMs = nextConnectingSince,
                connectingTimedOut = false,
                lastError = null,
                statusText = formatOverlayStatusText(
                    phase = nextPhase,
                    displayId = displayId,
                    renderMode = mode,
                    minimized = false,
                    lastError = null,
                ),
                islandStatusText = formatIslandStatusText(isPaused = false),
            )
            state
        }
    }

    /**
     * 首帧到达回调（TextureView.onSurfaceTextureUpdated 或 LocalH264OverlayDecoder 首帧回调）：
     * - 立即切换至 RENDERING、撤除遮罩（shouldShowPlaceholder=false）、标题收敛为「已连接·副屏#id」；
     * - 若此前已触发 8s CONNECTING 超时，首帧到达后自动恢复，清掉超时告警。
     */
    fun onFirstFrameRendered(
        displayId: Int? = null,
        mode: MirrorOverlayRenderMode? = null,
    ): MirrorOverlayWindowState = synchronized(lock) {
        if (!state.windowExists || !state.switchEnabled || !state.overlayChannelEnabled) {
            return@synchronized state
        }
        if (state.presentationMode != MirrorOverlayPresentationMode.EXPANDED_VIEWER ||
            state.isPaused ||
            state.sensitiveConfirmationActive
        ) {
            return@synchronized state
        }
        val resolvedDisplayId = displayId?.takeIf { it > HiddenApiSupport.DEFAULT_DISPLAY_ID }
            ?: state.activeDisplayId
            ?: return@synchronized state
        val resolvedMode = when {
            mode != null && mode != MirrorOverlayRenderMode.NONE -> mode
            state.renderMode != MirrorOverlayRenderMode.NONE -> state.renderMode
            else -> MirrorOverlayRenderMode.DIRECT_GL_TEE
        }
        state = state.copy(
            activeDisplayId = resolvedDisplayId,
            phase = MirrorOverlayDisplayPhase.RENDERING,
            renderMode = resolvedMode,
            surfaceReady = true,
            rendererAttached = true,
            firstFrameRendered = true,
            connectingSinceMs = null,
            connectingTimedOut = false,
            lastError = null,
            statusText = formatOverlayStatusText(
                phase = MirrorOverlayDisplayPhase.RENDERING,
                displayId = resolvedDisplayId,
                renderMode = resolvedMode,
                minimized = false,
                lastError = null,
            ),
            islandStatusText = formatIslandStatusText(isPaused = false),
        )
        state
    }

    fun onRendererError(displayId: Int?, error: String): MirrorOverlayWindowState = synchronized(lock) {
        if (!state.windowExists) return@synchronized state
        val minimized = state.bounds?.minimized == true
        state = state.copy(
            phase = if (minimized) state.phase else MirrorOverlayDisplayPhase.ERROR,
            renderMode = MirrorOverlayRenderMode.NONE,
            rendererAttached = false,
            firstFrameRendered = false,
            lastError = error,
            statusText = formatOverlayStatusText(
                phase = MirrorOverlayDisplayPhase.ERROR,
                displayId = displayId ?: state.activeDisplayId,
                renderMode = MirrorOverlayRenderMode.NONE,
                minimized = minimized,
                lastError = error,
            ),
            islandStatusText = formatIslandStatusText(isPaused = state.isPaused),
        )
        state
    }

    /**
     * CONNECTING 8 秒未出首帧超时诊断：
     * 给出真实根因（Surface未就绪 / last_error / 已挂载未产帧 / 渲染通道尚未挂载）；
     * 超时后若首帧随后到达，[onFirstFrameRendered] 会自动恢复为 RENDERING。
     */
    fun checkConnectingTimeout(
        nowMs: Long = nowMsProvider(),
        backendLastError: String? = null,
    ): MirrorOverlayWindowState = synchronized(lock) {
        if (!state.windowExists ||
            state.presentationMode != MirrorOverlayPresentationMode.EXPANDED_VIEWER ||
            state.isPaused ||
            state.sensitiveConfirmationActive ||
            state.firstFrameRendered ||
            state.activeDisplayId == null
        ) {
            return@synchronized state
        }
        val sinceMs = state.connectingSinceMs ?: return@synchronized state
        if (nowMs - sinceMs < connectingTimeoutMs) {
            return@synchronized state
        }
        val effectiveError = backendLastError?.takeIf { it.isNotBlank() }
            ?: state.lastError?.takeIf { it.isNotBlank() }
        val timeoutSec = (connectingTimeoutMs / 1000L).coerceAtLeast(1L)
        val reason = when {
            !state.surfaceReady -> "连接超时（${timeoutSec}s）：Surface未就绪"
            effectiveError != null -> "连接超时（${timeoutSec}s）：$effectiveError"
            state.rendererAttached || state.renderMode != MirrorOverlayRenderMode.NONE ->
                "连接超时（${timeoutSec}s）：已挂载未产帧（${state.renderMode.badgeZh}）"
            else -> "连接超时（${timeoutSec}s）：渲染通道尚未挂载"
        }
        state = state.copy(
            phase = MirrorOverlayDisplayPhase.ERROR,
            connectingTimedOut = true,
            lastError = reason,
            statusText = reason,
        )
        state
    }

    fun handleTouch(
        target: OverlayTouchTarget,
        action: OverlayTouchAction,
        deltaX: Int = 0,
        deltaY: Int = 0,
        deltaWidthPx: Int = 0,
        currentViewport: OverlayViewportSpec = viewport,
    ): Pair<MirrorOverlayWindowState, OverlayTouchOutcome> = synchronized(lock) {
        val outcome = MirrorOverlayTouchGuard.routeTouch(target, action)
        // 敏感确认进行中严禁通过运行岛/悬浮窗交互绕过
        if (state.sensitiveConfirmationActive) {
            return@synchronized state to OverlayTouchOutcome(
                handledLocally = true,
                localAction = "blocked_sensitive_confirmation",
                forwardToVirtualDisplay = false,
            )
        }
        if (!state.windowExists || state.bounds == null) {
            return@synchronized state to outcome
        }
        val b = state.bounds!!
        when (outcome.localAction) {
            "close_window" -> {
                state = closeLocked("overlay_close_button")
                return@synchronized state to outcome
            }
            "toggle_pause" -> {
                val nextPaused = !state.isPaused
                val nextState = recomputeLocked(
                    switchEnabled = state.switchEnabled,
                    overlayChannelEnabled = state.overlayChannelEnabled,
                    permissionStatus = state.permissionStatus,
                    activeDisplayId = state.activeDisplayId,
                    lastError = null,
                    isPaused = nextPaused,
                    hostInForeground = state.hostInForeground,
                    sensitiveConfirmationActive = false,
                    overrideBounds = b,
                    resetConnectionProgress = !nextPaused,
                )
                return@synchronized nextState to outcome
            }
            "expand_window" -> {
                if (b.minimized && b.edgeFolded) {
                    val unfolded = MirrorOverlayGeometry.unfoldIslandFromEdge(b, currentViewport)
                    state = state.copy(
                        bounds = unfolded,
                        forwardedTouchCount = 0,
                    )
                    return@synchronized state to OverlayTouchOutcome(
                        handledLocally = true,
                        localAction = "unfold_pill",
                        forwardToVirtualDisplay = false,
                    )
                }
                val expandedBounds = MirrorOverlayGeometry.setMinimized(b, false, currentViewport)
                val nextState = recomputeLocked(
                    switchEnabled = state.switchEnabled,
                    overlayChannelEnabled = state.overlayChannelEnabled,
                    permissionStatus = state.permissionStatus,
                    activeDisplayId = state.activeDisplayId,
                    lastError = null,
                    isPaused = state.isPaused,
                    hostInForeground = state.hostInForeground,
                    sensitiveConfirmationActive = false,
                    overrideBounds = expandedBounds,
                    resetConnectionProgress = true,
                )
                return@synchronized nextState to outcome
            }
            "minimize_window" -> {
                val pillBounds = MirrorOverlayGeometry.setMinimized(b, true, currentViewport)
                val nextState = recomputeLocked(
                    switchEnabled = state.switchEnabled,
                    overlayChannelEnabled = state.overlayChannelEnabled,
                    permissionStatus = state.permissionStatus,
                    activeDisplayId = state.activeDisplayId,
                    lastError = null,
                    isPaused = state.isPaused,
                    hostInForeground = state.hostInForeground,
                    sensitiveConfirmationActive = false,
                    overrideBounds = pillBounds,
                    resetConnectionProgress = true,
                )
                return@synchronized nextState to outcome
            }
            "drag_window", "drag_pill" -> {
                val dragged = MirrorOverlayGeometry.applyDrag(b, deltaX, deltaY, currentViewport)
                state = state.copy(bounds = dragged, forwardedTouchCount = 0)
                return@synchronized state to outcome
            }
            "finish_drag_pill" -> {
                val docked = MirrorOverlayGeometry.finishIslandDrag(b, currentViewport)
                state = state.copy(bounds = docked, forwardedTouchCount = 0)
                return@synchronized state to outcome
            }
            "resize_window" -> {
                val resized = MirrorOverlayGeometry.applyResize(b, deltaWidthPx, currentViewport)
                state = state.copy(bounds = resized, forwardedTouchCount = 0)
                return@synchronized state to outcome
            }
            "cycle_size_preset" -> {
                val nextPreset = MirrorOverlayGeometry.applySizePreset(b, b.sizePreset.next(), currentViewport)
                state = state.copy(bounds = nextPreset, forwardedTouchCount = 0)
                return@synchronized state to outcome
            }
            else -> return@synchronized state to outcome
        }
    }

    fun close(reason: String = "manual"): MirrorOverlayWindowState = synchronized(lock) {
        closeLocked(reason)
    }

    private fun recomputeLocked(
        switchEnabled: Boolean,
        overlayChannelEnabled: Boolean,
        permissionStatus: OverlayPermissionStatus,
        activeDisplayId: Int?,
        lastError: String?,
        isPaused: Boolean,
        hostInForeground: Boolean,
        sensitiveConfirmationActive: Boolean,
        overrideBounds: MirrorOverlayBounds? = null,
        resetConnectionProgress: Boolean = false,
    ): MirrorOverlayWindowState {
        val validDisplayId = activeDisplayId?.takeIf { it > HiddenApiSupport.DEFAULT_DISPLAY_ID }
        if (!switchEnabled || !overlayChannelEnabled) {
            state = MirrorOverlayWindowState(
                switchEnabled = switchEnabled,
                overlayChannelEnabled = overlayChannelEnabled,
                permissionStatus = permissionStatus,
                hostInForeground = hostInForeground,
                sensitiveConfirmationActive = sensitiveConfirmationActive,
                isPaused = false,
                windowExists = false,
                presentationMode = MirrorOverlayPresentationMode.HIDDEN,
                phase = MirrorOverlayDisplayPhase.CLOSED,
                renderMode = MirrorOverlayRenderMode.NONE,
                activeDisplayId = null,
                bounds = null,
                statusText = if (!switchEnabled) "围观镜像已关闭（悬浮窗零开销）" else "主屏悬浮窗通道已关闭",
                islandStatusText = "",
                lastError = null,
                forwardedTouchCount = 0,
            )
            return state
        }

        if (permissionStatus != OverlayPermissionStatus.GRANTED) {
            state = MirrorOverlayWindowState(
                switchEnabled = true,
                overlayChannelEnabled = true,
                permissionStatus = OverlayPermissionStatus.DENIED,
                hostInForeground = hostInForeground,
                sensitiveConfirmationActive = sensitiveConfirmationActive,
                isPaused = false,
                windowExists = false,
                presentationMode = MirrorOverlayPresentationMode.HIDDEN,
                phase = MirrorOverlayDisplayPhase.PERMISSION_REQUIRED,
                renderMode = MirrorOverlayRenderMode.NONE,
                activeDisplayId = validDisplayId,
                bounds = null,
                statusText = OverlayPermissionGuideSpec.STATUS_SWITCH_ON_WITHOUT_PERMISSION,
                islandStatusText = "",
                lastError = lastError,
                forwardedTouchCount = 0,
            )
            return state
        }

        val prevDisplayId = state.activeDisplayId
        if (validDisplayId == null) {
            // 规则【二】：开关开着但无虚拟副屏时悬浮窗完全隐藏（连最小化胶囊也不显示）
            val idlePhase = if (prevDisplayId != null || state.phase == MirrorOverlayDisplayPhase.DISPLAY_STOPPED) {
                MirrorOverlayDisplayPhase.DISPLAY_STOPPED
            } else {
                MirrorOverlayDisplayPhase.WAITING_FOR_DISPLAY
            }
            state = MirrorOverlayWindowState(
                switchEnabled = true,
                overlayChannelEnabled = true,
                permissionStatus = OverlayPermissionStatus.GRANTED,
                hostInForeground = hostInForeground,
                sensitiveConfirmationActive = sensitiveConfirmationActive,
                isPaused = false,
                windowExists = false,
                presentationMode = MirrorOverlayPresentationMode.HIDDEN,
                phase = idlePhase,
                renderMode = MirrorOverlayRenderMode.NONE,
                activeDisplayId = null,
                bounds = null,
                statusText = formatOverlayStatusText(idlePhase, null, MirrorOverlayRenderMode.NONE, minimized = false, lastError = null),
                islandStatusText = "",
                lastError = null,
                forwardedTouchCount = 0,
            )
            return state
        }

        val baseBounds = overrideBounds
            ?: state.bounds
            ?: MirrorOverlayGeometry.createDefaultIslandBounds(
                viewport = viewport,
                savedIslandPos = initialIslandPositionProvider(),
            )

        // 进入 WishGhost 应用前台或敏感确认进行中时，展开态画面窗收起并整体隐藏
        val desiredExpanded = !baseBounds.minimized && !hostInForeground && !sensitiveConfirmationActive
        val effectiveBounds = if (!desiredExpanded && !baseBounds.minimized) {
            MirrorOverlayGeometry.setMinimized(baseBounds, true, viewport)
        } else {
            baseBounds
        }

        val showIsland = RuntimeOverlayVisibility.shouldShow(
            active = true,
            virtualDisplayRunning = true,
            hostForeground = hostInForeground,
            viewerExpanded = desiredExpanded,
            sensitiveConfirmationActive = sensitiveConfirmationActive,
        )
        val showViewer = RuntimeOverlayVisibility.shouldShowExpandedViewer(
            active = true,
            virtualDisplayRunning = true,
            hostForeground = hostInForeground,
            viewerExpanded = desiredExpanded,
            sensitiveConfirmationActive = sensitiveConfirmationActive,
        )
        val presentationMode = when {
            showViewer -> MirrorOverlayPresentationMode.EXPANDED_VIEWER
            showIsland -> MirrorOverlayPresentationMode.ISLAND
            else -> MirrorOverlayPresentationMode.HIDDEN
        }
        val windowExists = presentationMode != MirrorOverlayPresentationMode.HIDDEN
        val sameDisplay = !resetConnectionProgress && prevDisplayId == validDisplayId

        val nextPhase: MirrorOverlayDisplayPhase
        val nextRenderMode: MirrorOverlayRenderMode
        val nextSurfaceReady: Boolean
        val nextRendererAttached: Boolean
        val nextFirstFrameRendered: Boolean
        val nextConnectingSinceMs: Long?
        val nextTimedOut: Boolean

        when {
            isPaused -> {
                nextPhase = MirrorOverlayDisplayPhase.PAUSED
                nextRenderMode = MirrorOverlayRenderMode.NONE
                nextSurfaceReady = if (presentationMode == MirrorOverlayPresentationMode.EXPANDED_VIEWER) state.surfaceReady else false
                nextRendererAttached = false
                nextFirstFrameRendered = false
                nextConnectingSinceMs = null
                nextTimedOut = false
            }
            presentationMode != MirrorOverlayPresentationMode.EXPANDED_VIEWER -> {
                nextPhase = MirrorOverlayDisplayPhase.CONNECTING
                nextRenderMode = MirrorOverlayRenderMode.NONE
                nextSurfaceReady = false
                nextRendererAttached = false
                nextFirstFrameRendered = false
                nextConnectingSinceMs = null
                nextTimedOut = false
            }
            !lastError.isNullOrBlank() -> {
                nextPhase = MirrorOverlayDisplayPhase.ERROR
                nextRenderMode = MirrorOverlayRenderMode.NONE
                nextSurfaceReady = state.surfaceReady
                nextRendererAttached = false
                nextFirstFrameRendered = false
                nextConnectingSinceMs = if (state.connectingTimedOut) state.connectingSinceMs else null
                nextTimedOut = state.connectingTimedOut
            }
            sameDisplay && (state.phase == MirrorOverlayDisplayPhase.RENDERING || state.firstFrameRendered) -> {
                nextPhase = MirrorOverlayDisplayPhase.RENDERING
                nextRenderMode = state.renderMode
                nextSurfaceReady = state.surfaceReady
                nextRendererAttached = state.rendererAttached || state.renderMode != MirrorOverlayRenderMode.NONE
                nextFirstFrameRendered = state.firstFrameRendered
                nextConnectingSinceMs = if (state.firstFrameRendered) null else (state.connectingSinceMs ?: nowMsProvider())
                nextTimedOut = false
            }
            sameDisplay && state.connectingTimedOut && !state.firstFrameRendered -> {
                nextPhase = MirrorOverlayDisplayPhase.ERROR
                nextRenderMode = state.renderMode
                nextSurfaceReady = state.surfaceReady
                nextRendererAttached = state.rendererAttached
                nextFirstFrameRendered = false
                nextConnectingSinceMs = state.connectingSinceMs
                nextTimedOut = true
            }
            else -> {
                nextPhase = MirrorOverlayDisplayPhase.CONNECTING
                nextRenderMode = if (sameDisplay) state.renderMode else MirrorOverlayRenderMode.NONE
                nextSurfaceReady = if (sameDisplay) state.surfaceReady else false
                nextRendererAttached = if (sameDisplay) state.rendererAttached else false
                nextFirstFrameRendered = false
                nextConnectingSinceMs = if (sameDisplay && state.connectingSinceMs != null) state.connectingSinceMs else nowMsProvider()
                nextTimedOut = false
            }
        }

        val effectiveLastError = if (nextTimedOut && lastError.isNullOrBlank()) state.lastError else lastError
        val islandText = if (windowExists) formatIslandStatusText(isPaused) else ""
        val expandedText = formatOverlayStatusText(
            phase = nextPhase,
            displayId = validDisplayId,
            renderMode = nextRenderMode,
            minimized = effectiveBounds.minimized,
            lastError = effectiveLastError,
            isPaused = isPaused,
        )

        state = MirrorOverlayWindowState(
            switchEnabled = true,
            overlayChannelEnabled = true,
            permissionStatus = OverlayPermissionStatus.GRANTED,
            hostInForeground = hostInForeground,
            sensitiveConfirmationActive = sensitiveConfirmationActive,
            isPaused = isPaused,
            windowExists = windowExists,
            presentationMode = presentationMode,
            phase = nextPhase,
            renderMode = nextRenderMode,
            activeDisplayId = validDisplayId,
            bounds = effectiveBounds,
            surfaceReady = nextSurfaceReady,
            rendererAttached = nextRendererAttached,
            firstFrameRendered = nextFirstFrameRendered,
            connectingSinceMs = nextConnectingSinceMs,
            connectingTimedOut = nextTimedOut,
            statusText = if (presentationMode == MirrorOverlayPresentationMode.ISLAND) islandText else expandedText,
            islandStatusText = islandText,
            lastError = effectiveLastError,
            forwardedTouchCount = 0,
        )
        return state
    }

    private fun closeLocked(reason: String): MirrorOverlayWindowState {
        state = MirrorOverlayWindowState(
            switchEnabled = false,
            overlayChannelEnabled = state.overlayChannelEnabled,
            permissionStatus = state.permissionStatus,
            hostInForeground = state.hostInForeground,
            sensitiveConfirmationActive = state.sensitiveConfirmationActive,
            isPaused = false,
            windowExists = false,
            presentationMode = MirrorOverlayPresentationMode.HIDDEN,
            phase = MirrorOverlayDisplayPhase.CLOSED,
            renderMode = MirrorOverlayRenderMode.NONE,
            activeDisplayId = null,
            bounds = null,
            statusText = "围观悬浮窗已关闭（$reason）",
            islandStatusText = "",
            lastError = null,
            forwardedTouchCount = 0,
        )
        return state
    }

    companion object {
        const val DEFAULT_CONNECTING_TIMEOUT_MS: Long = 8_000L

        /** 运行岛极简状态文案（无中间态）。 */
        fun formatIslandStatusText(isPaused: Boolean): String =
            if (isPaused) "已暂停" else "副屏运行中"

        fun formatOverlayStatusText(
            phase: MirrorOverlayDisplayPhase,
            displayId: Int?,
            renderMode: MirrorOverlayRenderMode,
            minimized: Boolean,
            lastError: String?,
            isPaused: Boolean = phase == MirrorOverlayDisplayPhase.PAUSED,
        ): String {
            if (minimized) {
                return formatIslandStatusText(isPaused)
            }
            return when (phase) {
                MirrorOverlayDisplayPhase.CLOSED -> "围观镜像已关闭"
                MirrorOverlayDisplayPhase.PERMISSION_REQUIRED -> OverlayPermissionGuideSpec.STATUS_SWITCH_ON_WITHOUT_PERMISSION
                MirrorOverlayDisplayPhase.WAITING_FOR_DISPLAY -> "等待虚拟副屏创建…"
                MirrorOverlayDisplayPhase.CONNECTING -> {
                    if (displayId != null && displayId > 0) "正在连接·副屏#$displayId" else "正在连接副屏…"
                }
                MirrorOverlayDisplayPhase.RENDERING -> {
                    if (displayId != null && displayId > 0) "已连接·副屏#$displayId" else "已连接·虚拟副屏"
                }
                MirrorOverlayDisplayPhase.PAUSED -> {
                    if (displayId != null && displayId > 0) "已暂停·副屏#$displayId" else "镜像已暂停"
                }
                MirrorOverlayDisplayPhase.DISPLAY_STOPPED -> "副屏已停止"
                MirrorOverlayDisplayPhase.ERROR -> {
                    val detail = lastError?.takeIf { it.isNotBlank() } ?: "连接中断"
                    if (detail.startsWith("连接超时")) detail else "画面暂不可用（$detail）"
                }
            }
        }
    }
}
