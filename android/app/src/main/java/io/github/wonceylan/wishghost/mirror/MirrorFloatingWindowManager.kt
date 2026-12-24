/*
 * Runtime island capsule styling and edge-docking interactions adapted from ybblab/Droidance
 * (RuntimeIslandStyle.kt, RuntimeIslandDocking.kt, RuntimeOverlayVisibility.kt,
 *  Copyright 2026 YBBLab, Apache License 2.0).
 */
package io.github.wonceylan.wishghost.mirror

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.SurfaceTexture
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.TextUtils
import android.util.DisplayMetrics
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.ViewConfiguration
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * 手机主屏围观镜像悬浮窗管理器（TYPE_APPLICATION_OVERLAY，运行在 App 主进程主线程）。
 *
 * 硬约束与呈现设计：
 * 1. 开关关闭、无虚拟副屏、未授权、在 WishGhost 应用内或敏感确认进行中时完全隐藏（零开销、不建窗）；
 * 2. 虚拟副屏启动后默认收成深色小胶囊运行岛（约 215×40dp，屏幕下方五分之一居中，可拖贴边折叠），
 *    仅显示极简状态文字（副屏运行中 / 已暂停）+ 暂停/停止圆形按钮；
 * 3. 点胶囊展开副屏画面窗，再点标题栏/最小化按钮收回胶囊并立即释放渲染 Surface；
 * 4. TextureView.onSurfaceTextureUpdated 首帧到达即切 RENDERING 撤遮罩（placeholderOverlay GONE）并更新标题「已连接·副屏#id」；
 * 5. CONNECTING 8s 未首帧展示真实诊断原因，超时后首帧到达自动恢复；
 * 6. 只显示不注入触摸：所有触摸经 [MirrorOverlayTouchGuard] 路由为窗口本地控制，绝不转发副屏；
 * 7. 主线程统一读取 [MirrorOverlayWindowStateMachine.currentState] 防乱序旧快照覆盖。
 */
internal class MirrorFloatingWindowManager(
    context: Context,
    private val onSurfaceReady: (OverlaySurfaceHandle<Surface>) -> Unit,
    private val onSurfaceDestroyed: () -> Unit,
    private val onCloseRequested: () -> Unit,
    private val onPauseToggleRequested: () -> Unit = {},
    private val backendLastErrorProvider: () -> String? = { null },
) {
    private val appContext: Context = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val windowManager: WindowManager by lazy {
        appContext.getSystemService(Context.WINDOW_SERVICE) as WindowManager
    }

    private val stateMachine: MirrorOverlayWindowStateMachine = MirrorOverlayWindowStateMachine(
        viewport = readCurrentViewport(),
        initialIslandPositionProvider = { RuntimeIslandPosition.readSavedPosition(appContext) },
    )

    private var rootContainer: FrameLayout? = null
    private var expandedCard: LinearLayout? = null
    private var minimizedPill: LinearLayout? = null
    private var edgeFoldView: FrameLayout? = null
    private var edgeFoldGlyphView: TextView? = null
    private var titleStatusView: TextView? = null
    private var sizePresetBtn: TextView? = null
    private var pillDotView: View? = null
    private var pillLabelView: TextView? = null
    private var pillPauseBtn: TextView? = null
    private var textureView: TextureView? = null
    private var placeholderOverlay: LinearLayout? = null
    private var placeholderTitleView: TextView? = null
    private var placeholderSubtitleView: TextView? = null
    private var layoutParams: WindowManager.LayoutParams? = null

    @Volatile
    private var activeSurface: Surface? = null

    @Volatile
    private var activeSurfaceHandle: OverlaySurfaceHandle<Surface>? = null

    private var attachedToWindowManager: Boolean = false
    private var connectingTimeoutScheduled: Boolean = false

    private val connectingTimeoutRunnable = Runnable {
        connectingTimeoutScheduled = false
        val next = stateMachine.checkConnectingTimeout(
            nowMs = System.currentTimeMillis(),
            backendLastError = runCatching { backendLastErrorProvider() }.getOrNull(),
        )
        applyWindowStateOnMain(next)
    }

    fun hasOverlayPermission(): Boolean = hasOverlayPermission(appContext)

    fun currentState(): MirrorOverlayWindowState = stateMachine.currentState()

    fun currentSurfaceHandle(): OverlaySurfaceHandle<Surface>? = activeSurfaceHandle

    fun syncState(
        switchEnabled: Boolean,
        overlayChannelEnabled: Boolean,
        activeDisplayId: Int?,
        lastError: String? = null,
        isPaused: Boolean = stateMachine.currentState().isPaused,
    ) {
        val perm = if (hasOverlayPermission()) OverlayPermissionStatus.GRANTED else OverlayPermissionStatus.DENIED
        stateMachine.sync(
            switchEnabled = switchEnabled,
            overlayChannelEnabled = overlayChannelEnabled,
            permissionStatus = perm,
            activeDisplayId = activeDisplayId,
            lastError = lastError,
            isPaused = isPaused,
        )
        postApplyLatestStateOnMain()
    }

    fun onHostForegroundChanged(hostInForeground: Boolean) {
        stateMachine.onHostForegroundChanged(hostInForeground)
        postApplyLatestStateOnMain()
    }

    fun onSensitiveConfirmationChanged(active: Boolean) {
        stateMachine.onSensitiveConfirmationChanged(active)
        postApplyLatestStateOnMain()
    }

    fun onVirtualDisplayCreated(displayId: Int) {
        if (displayId <= 0) return
        stateMachine.onVirtualDisplayCreated(displayId)
        postApplyLatestStateOnMain()
    }

    fun onVirtualDisplayDestroyed(displayId: Int) {
        stateMachine.onVirtualDisplayDestroyed(displayId)
        postApplyLatestStateOnMain()
    }

    fun onRenderModeChanged(displayId: Int?, mode: MirrorOverlayRenderMode, error: String?) {
        when {
            mode != MirrorOverlayRenderMode.NONE && displayId != null && displayId > 0 ->
                stateMachine.onRendererAttached(displayId, mode)
            !error.isNullOrBlank() ->
                stateMachine.onRendererError(displayId, error)
            else -> Unit
        }
        postApplyLatestStateOnMain()
    }

    fun onFirstFrameRendered(displayId: Int? = null, mode: MirrorOverlayRenderMode? = null) {
        stateMachine.onFirstFrameRendered(displayId = displayId, mode = mode)
        postApplyLatestStateOnMain()
    }

    fun close(reason: String = "manual") {
        stateMachine.close(reason)
        postApplyLatestStateOnMain()
    }

    /** 始终在主线程读取最新 currentState，防止多线程回调乱序把旧快照刷回 UI。 */
    private fun postApplyLatestStateOnMain() {
        runOnMain { applyWindowStateOnMain(stateMachine.currentState()) }
    }

    private fun runOnMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            block()
        } else {
            mainHandler.post(block)
        }
    }

    private fun applyWindowStateOnMain(state: MirrorOverlayWindowState) {
        if (!state.windowExists || !hasOverlayPermission()) {
            cancelConnectingTimeoutOnMain()
            destroyWindowOnMain()
            return
        }
        val bounds = state.bounds ?: return
        if (!attachedToWindowManager) {
            if (!createAndAttachWindowOnMain(bounds)) {
                return
            }
        }
        if (state.isMinimized || state.isPaused || state.sensitiveConfirmationActive) {
            releaseSurfaceAndNotify()
        }
        updateWindowLayoutOnMain(bounds)
        updateWindowContentOnMain(state)
        syncConnectingTimeoutOnMain(state)
    }

    private fun syncConnectingTimeoutOnMain(state: MirrorOverlayWindowState) {
        val shouldMonitorFirstFrame = state.windowExists &&
            state.presentationMode == MirrorOverlayPresentationMode.EXPANDED_VIEWER &&
            !state.isPaused &&
            !state.sensitiveConfirmationActive &&
            !state.firstFrameRendered &&
            state.activeDisplayId != null &&
            !state.connectingTimedOut &&
            state.phase != MirrorOverlayDisplayPhase.ERROR &&
            state.connectingSinceMs != null

        if (!shouldMonitorFirstFrame) {
            cancelConnectingTimeoutOnMain()
            return
        }
        if (connectingTimeoutScheduled) return
        val sinceMs = state.connectingSinceMs ?: return
        val remainingMs = (sinceMs + MirrorOverlayWindowStateMachine.DEFAULT_CONNECTING_TIMEOUT_MS - System.currentTimeMillis())
            .coerceIn(100L, MirrorOverlayWindowStateMachine.DEFAULT_CONNECTING_TIMEOUT_MS)
        connectingTimeoutScheduled = true
        mainHandler.postDelayed(connectingTimeoutRunnable, remainingMs)
    }

    private fun cancelConnectingTimeoutOnMain() {
        if (connectingTimeoutScheduled) {
            mainHandler.removeCallbacks(connectingTimeoutRunnable)
            connectingTimeoutScheduled = false
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun createAndAttachWindowOnMain(bounds: MirrorOverlayBounds): Boolean {
        if (!hasOverlayPermission()) return false
        val density = appContext.resources.displayMetrics.density
        val root = FrameLayout(appContext).apply {
            clipToOutline = true
        }

        // 1. 展开态副屏画面窗
        val card = LinearLayout(appContext).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(14).toFloat()
                setColor(Color.parseColor("#EE141821"))
                setStroke(dp(1), Color.parseColor("#447AA2F7"))
            }
            clipToOutline = true
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }

        // 顶部控制栏（拖动 + 点击标题收回胶囊 + ellipsize 状态标题 + 缩放档位 + 收起胶囊 + 关闭开关）
        val header = LinearLayout(appContext).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor("#FF1C2230"))
            setPadding(dp(8), dp(4), dp(6), dp(4))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(34),
            )
        }

        val statusTv = TextView(appContext).apply {
            text = "正在连接副屏…"
            setTextColor(Color.parseColor("#E6EDF7"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
            isSingleLine = true
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        val sizeBtn = createHeaderButton(bounds.sizePreset.labelZh, Color.parseColor("#2A3346")) {
            val (next, _) = stateMachine.handleTouch(
                target = OverlayTouchTarget.SIZE_BUTTON,
                action = OverlayTouchAction.TAP,
                currentViewport = readCurrentViewport(),
            )
            applyWindowStateOnMain(next)
        }
        val minBtn = createHeaderButton("—", Color.parseColor("#2A3346")) {
            collapseToIslandOnMain()
        }
        val closeBtn = createHeaderButton("×", Color.parseColor("#7A2B36")) {
            handleStopSwitchOnMain(OverlayTouchTarget.CLOSE_BUTTON)
        }

        header.addView(statusTv)
        header.addView(sizeBtn)
        header.addView(minBtn)
        header.addView(closeBtn)
        attachDragTouchListener(
            view = header,
            target = OverlayTouchTarget.HEADER_BAR,
            onTap = { collapseToIslandOnMain() },
            onDragEnd = null,
        )

        // 视频画面区（TextureView + 状态遮罩 + 右下角缩放手柄；严格不转发触摸）
        val videoContainer = FrameLayout(appContext).apply {
            setBackgroundColor(Color.parseColor("#FF0B0E14"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }

        val tv = TextureView(appContext).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(st: SurfaceTexture, width: Int, height: Int) {
                    handleTextureSurfaceChanged(st, width, height)
                }

                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, width: Int, height: Int) {
                    handleTextureSurfaceChanged(st, width, height)
                }

                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                    releaseSurfaceAndNotify()
                    return true
                }

                override fun onSurfaceTextureUpdated(st: SurfaceTexture) {
                    handleFirstFrameRenderedOnMain()
                }
            }
        }
        attachDragTouchListener(tv, OverlayTouchTarget.VIDEO_CANVAS, onTap = null, onDragEnd = null)

        val placeholder = LinearLayout(appContext).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(Color.parseColor("#EE101520"))
            setPadding(dp(12), dp(12), dp(12), dp(12))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }
        val placeholderTitle = TextView(appContext).apply {
            text = "正在连接副屏…"
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#F1F5FB"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTypeface(null, Typeface.BOLD)
        }
        val placeholderSub = TextView(appContext).apply {
            text = "仅显示副屏画面 · 只看不触控"
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#9BA8BD"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
            setPadding(0, dp(4), 0, 0)
        }
        placeholder.addView(placeholderTitle)
        placeholder.addView(placeholderSub)
        attachDragTouchListener(placeholder, OverlayTouchTarget.VIDEO_CANVAS, onTap = null, onDragEnd = null)

        val resizeHandle = TextView(appContext).apply {
            text = "◢"
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#B0C4DE"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(6).toFloat()
                setColor(Color.parseColor("#991C2230"))
            }
            layoutParams = FrameLayout.LayoutParams(dp(26), dp(26), Gravity.BOTTOM or Gravity.END).apply {
                setMargins(0, 0, dp(4), dp(4))
            }
        }
        attachResizeTouchListener(resizeHandle)

        videoContainer.addView(tv)
        videoContainer.addView(placeholder)
        videoContainer.addView(resizeHandle)

        card.addView(header)
        card.addView(videoContainer)

        // 2. 深色小胶囊运行岛（约 215×40dp，参考 ybblab/Droidance RuntimeIslandStyle.kt）
        val pill = LinearLayout(appContext).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dpF(RuntimeIslandStyle.HEIGHT_DP / 2f)
                setColor(RuntimeIslandStyle.fillColor())
                setStroke(dp(1), RuntimeIslandStyle.hairlineColor())
            }
            val padH = dpF(RuntimeIslandStyle.EDGE_PADDING_DP).roundToInt()
            setPadding(dp(12), dp(4), padH, dp(4))
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }
        val statusDot = View(appContext).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.parseColor(RuntimeIslandStyle.RUNNING_DOT_FILL))
            }
            layoutParams = LinearLayout.LayoutParams(dp(7), dp(7)).apply {
                marginEnd = dp(7)
            }
        }
        val pillLabel = TextView(appContext).apply {
            text = MirrorOverlayWindowStateMachine.formatIslandStatusText(isPaused = false)
            setTextColor(RuntimeIslandStyle.labelColor())
            setTextSize(TypedValue.COMPLEX_UNIT_SP, RuntimeIslandStyle.LABEL_TEXT_SP)
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
            isSingleLine = true
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val chipSizePx = dpF(RuntimeIslandStyle.CHIP_SIZE_DP).roundToInt()
        val chipGapPx = dpF(RuntimeIslandStyle.CHIP_GAP_DP).roundToInt()
        val pauseBtn = TextView(appContext).apply {
            text = "⏸"
            gravity = Gravity.CENTER
            contentDescription = "暂停/继续围观镜像"
            setTextColor(RuntimeIslandStyle.chipTint(paused = false))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(null, Typeface.BOLD)
            background = RuntimeIslandStyle.chip(density, RuntimeIslandStyle.NEUTRAL_CHIP_FILL)
            layoutParams = LinearLayout.LayoutParams(chipSizePx, chipSizePx).apply {
                marginEnd = chipGapPx
            }
            setOnClickListener { handlePauseToggleOnMain() }
        }
        val stopBtn = FrameLayout(appContext).apply {
            contentDescription = "停止围观镜像"
            background = RuntimeIslandStyle.chip(density, RuntimeIslandStyle.NEUTRAL_CHIP_FILL)
            layoutParams = LinearLayout.LayoutParams(chipSizePx, chipSizePx)
            val stopGlyphSize = dpF(RuntimeIslandStyle.STOP_GLYPH_SIZE_DP).roundToInt()
            addView(
                View(appContext).apply {
                    background = RuntimeIslandStyle.stopIcon(density)
                    layoutParams = FrameLayout.LayoutParams(stopGlyphSize, stopGlyphSize, Gravity.CENTER)
                },
            )
            setOnClickListener { handleStopSwitchOnMain(OverlayTouchTarget.ISLAND_STOP_BUTTON) }
        }

        pill.addView(statusDot)
        pill.addView(pillLabel)
        pill.addView(pauseBtn)
        pill.addView(stopBtn)
        attachDragTouchListener(
            view = pill,
            target = OverlayTouchTarget.MINIMIZED_PILL,
            onTap = { handlePillTapOnMain() },
            onDragEnd = { handlePillDragEndOnMain() },
        )

        // 3. 贴边折叠态把手（拖至屏幕边缘松手折叠，轻点展开回完整胶囊，拖动移出）
        val foldView = FrameLayout(appContext).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(14).toFloat()
                setColor(RuntimeIslandStyle.fillColor())
                setStroke(dp(1), RuntimeIslandStyle.hairlineColor())
            }
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }
        val foldGlyph = TextView(appContext).apply {
            text = "‹"
            gravity = Gravity.CENTER
            setTextColor(RuntimeIslandStyle.labelColor())
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(null, Typeface.BOLD)
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }
        foldView.addView(foldGlyph)
        attachDragTouchListener(
            view = foldView,
            target = OverlayTouchTarget.MINIMIZED_PILL,
            onTap = { handlePillTapOnMain() },
            onDragEnd = { handlePillDragEndOnMain() },
        )

        root.addView(card)
        root.addView(pill)
        root.addView(foldView)

        val params = WindowManager.LayoutParams(
            bounds.width,
            bounds.height,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_HARDWARE_ACCELERATED,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = bounds.x
            y = bounds.y
        }

        return try {
            windowManager.addView(root, params)
            rootContainer = root
            expandedCard = card
            minimizedPill = pill
            edgeFoldView = foldView
            edgeFoldGlyphView = foldGlyph
            titleStatusView = statusTv
            sizePresetBtn = sizeBtn
            pillDotView = statusDot
            pillLabelView = pillLabel
            pillPauseBtn = pauseBtn
            textureView = tv
            placeholderOverlay = placeholder
            placeholderTitleView = placeholderTitle
            placeholderSubtitleView = placeholderSub
            layoutParams = params
            attachedToWindowManager = true
            true
        } catch (t: Throwable) {
            Log.w(TAG, "Failed to attach floating mirror window: ${t.javaClass.simpleName}: ${t.message}")
            destroyWindowOnMain()
            false
        }
    }

    private fun handleFirstFrameRenderedOnMain() {
        val current = stateMachine.currentState()
        if (!current.windowExists || current.isMinimized || current.isPaused || current.sensitiveConfirmationActive) {
            return
        }
        if (current.firstFrameRendered && current.phase == MirrorOverlayDisplayPhase.RENDERING) {
            return
        }
        cancelConnectingTimeoutOnMain()
        val next = stateMachine.onFirstFrameRendered()
        applyWindowStateOnMain(next)
    }

    private fun handlePillTapOnMain() {
        val (next, outcome) = stateMachine.handleTouch(
            target = OverlayTouchTarget.MINIMIZED_PILL,
            action = OverlayTouchAction.TAP,
            currentViewport = readCurrentViewport(),
        )
        check(!outcome.forwardToVirtualDisplay)
        if (outcome.localAction == "blocked_sensitive_confirmation") return
        applyWindowStateOnMain(next)
        if (outcome.localAction == "expand_window" && !next.isPaused) {
            val st = textureView?.surfaceTexture
            val w = textureView?.width ?: 0
            val h = textureView?.height ?: 0
            if (st != null && w > 0 && h > 0) {
                handleTextureSurfaceChanged(st, w, h)
            }
        }
    }

    private fun handlePillDragEndOnMain() {
        val (next, outcome) = stateMachine.handleTouch(
            target = OverlayTouchTarget.MINIMIZED_PILL,
            action = OverlayTouchAction.DRAG_END,
            currentViewport = readCurrentViewport(),
        )
        check(!outcome.forwardToVirtualDisplay)
        if (outcome.localAction == "blocked_sensitive_confirmation") return
        val b = next.bounds
        if (b != null && b.minimized && !b.edgeFolded) {
            RuntimeIslandPosition.writeSavedPosition(appContext, b.islandX, b.islandY)
        }
        applyWindowStateOnMain(next)
    }

    private fun collapseToIslandOnMain() {
        val (next, outcome) = stateMachine.handleTouch(
            target = OverlayTouchTarget.MINIMIZE_BUTTON,
            action = OverlayTouchAction.TAP,
            currentViewport = readCurrentViewport(),
        )
        check(!outcome.forwardToVirtualDisplay)
        if (outcome.localAction == "blocked_sensitive_confirmation") return
        cancelConnectingTimeoutOnMain()
        releaseSurfaceAndNotify()
        applyWindowStateOnMain(next)
    }

    private fun handlePauseToggleOnMain() {
        if (stateMachine.currentState().sensitiveConfirmationActive) return
        val (next, outcome) = stateMachine.handleTouch(
            target = OverlayTouchTarget.ISLAND_PAUSE_BUTTON,
            action = OverlayTouchAction.TAP,
            currentViewport = readCurrentViewport(),
        )
        check(!outcome.forwardToVirtualDisplay)
        if (outcome.localAction == "blocked_sensitive_confirmation") return
        applyWindowStateOnMain(next)
        onPauseToggleRequested()
    }

    private fun handleStopSwitchOnMain(target: OverlayTouchTarget) {
        if (stateMachine.currentState().sensitiveConfirmationActive) return
        val (next, outcome) = stateMachine.handleTouch(
            target = target,
            action = OverlayTouchAction.TAP,
            currentViewport = readCurrentViewport(),
        )
        check(!outcome.forwardToVirtualDisplay)
        if (outcome.localAction == "blocked_sensitive_confirmation") return
        applyWindowStateOnMain(next)
        onCloseRequested()
    }

    private fun handleTextureSurfaceChanged(st: SurfaceTexture, width: Int, height: Int) {
        if (width <= 0 || height <= 0) return
        val cur = stateMachine.currentState()
        if (cur.isMinimized || cur.isPaused || cur.sensitiveConfirmationActive) return
        val prevSurface = activeSurface
        val newSurface = Surface(st)
        val handle = OverlaySurfaceHandle(
            surface = newSurface,
            width = width,
            height = height,
        )
        activeSurface = newSurface
        activeSurfaceHandle = handle
        stateMachine.onSurfaceReady()
        onSurfaceReady(handle)
        if (prevSurface != null && prevSurface !== newSurface) {
            runCatching { prevSurface.release() }
        }
    }

    private fun releaseSurfaceAndNotify() {
        val hadSurface = activeSurface != null || activeSurfaceHandle != null
        val prev = activeSurface
        activeSurface = null
        activeSurfaceHandle = null
        stateMachine.onSurfaceDestroyed()
        if (hadSurface) {
            runCatching { onSurfaceDestroyed() }
        }
        if (prev != null) {
            runCatching { prev.release() }
        }
    }

    private fun updateWindowLayoutOnMain(bounds: MirrorOverlayBounds) {
        val root = rootContainer ?: return
        val params = layoutParams ?: return
        if (!attachedToWindowManager) return
        if (params.x != bounds.x || params.y != bounds.y || params.width != bounds.width || params.height != bounds.height) {
            params.x = bounds.x
            params.y = bounds.y
            params.width = bounds.width
            params.height = bounds.height
            runCatching { windowManager.updateViewLayout(root, params) }
        }
    }

    private fun updateWindowContentOnMain(state: MirrorOverlayWindowState) {
        val bounds = state.bounds ?: return
        val minimized = bounds.minimized
        val edgeFolded = minimized && bounds.edgeFolded

        expandedCard?.visibility = if (!minimized) View.VISIBLE else View.GONE
        minimizedPill?.visibility = if (minimized && !edgeFolded) View.VISIBLE else View.GONE
        edgeFoldView?.visibility = if (edgeFolded) View.VISIBLE else View.GONE
        sizePresetBtn?.text = bounds.sizePreset.labelZh

        if (edgeFolded) {
            edgeFoldGlyphView?.text = when (bounds.dockedEdge) {
                RuntimeIslandDocking.Edge.LEFT -> "›"
                RuntimeIslandDocking.Edge.RIGHT -> "‹"
                RuntimeIslandDocking.Edge.TOP -> "⌄"
                RuntimeIslandDocking.Edge.BOTTOM -> "⌃"
                null -> "•"
            }
            return
        }

        if (minimized) {
            pillLabelView?.text = state.islandStatusText.ifBlank {
                MirrorOverlayWindowStateMachine.formatIslandStatusText(state.isPaused)
            }
            pillPauseBtn?.text = if (state.isPaused) "▶" else "⏸"
            (pillDotView?.background as? GradientDrawable)?.setColor(
                Color.parseColor(
                    if (state.isPaused) RuntimeIslandStyle.PAUSED_DOT_FILL else RuntimeIslandStyle.RUNNING_DOT_FILL,
                ),
            )
            return
        }

        titleStatusView?.text = state.statusText
        val showVideo = !state.shouldShowPlaceholder
        placeholderOverlay?.visibility = if (showVideo) View.GONE else View.VISIBLE
        if (!showVideo) {
            placeholderTitleView?.text = state.statusText
            placeholderSubtitleView?.text = when (state.phase) {
                MirrorOverlayDisplayPhase.PAUSED -> "镜像已暂停（虚拟副屏仍在运行，可切回胶囊恢复）"
                MirrorOverlayDisplayPhase.CONNECTING -> "本机直渲染 · 8s 内未出首帧将显示诊断原因"
                MirrorOverlayDisplayPhase.ERROR -> if (state.connectingTimedOut) {
                    "首帧到达后将自动恢复画面 · 点标题栏可收回胶囊"
                } else {
                    "可等待自动重连或点右上角 × 关闭围观"
                }
                else -> "仅显示虚拟副屏 · 只看不触控"
            }
        }
    }

    private fun destroyWindowOnMain() {
        cancelConnectingTimeoutOnMain()
        releaseSurfaceAndNotify()
        val root = rootContainer
        if (root != null && attachedToWindowManager) {
            runCatching { windowManager.removeViewImmediate(root) }
        }
        attachedToWindowManager = false
        rootContainer = null
        expandedCard = null
        minimizedPill = null
        edgeFoldView = null
        edgeFoldGlyphView = null
        titleStatusView = null
        sizePresetBtn = null
        pillDotView = null
        pillLabelView = null
        pillPauseBtn = null
        textureView = null
        placeholderOverlay = null
        placeholderTitleView = null
        placeholderSubtitleView = null
        layoutParams = null
    }

    private fun createHeaderButton(label: String, bgColor: Int, onClick: () -> Unit): TextView {
        return TextView(appContext).apply {
            text = label
            gravity = Gravity.CENTER
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
            setTypeface(null, Typeface.BOLD)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(6).toFloat()
                setColor(bgColor)
            }
            layoutParams = LinearLayout.LayoutParams(dp(24), dp(22)).apply {
                marginStart = dp(4)
            }
            setOnClickListener { onClick() }
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun attachDragTouchListener(
        view: View,
        target: OverlayTouchTarget,
        onTap: (() -> Unit)?,
        onDragEnd: (() -> Unit)?,
    ) {
        val touchSlop = ViewConfiguration.get(appContext).scaledTouchSlop
        var lastRawX = 0f
        var lastRawY = 0f
        var downRawX = 0f
        var downRawY = 0f
        var dragging = false

        view.setOnTouchListener { _, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    downRawX = event.rawX
                    downRawY = event.rawY
                    lastRawX = event.rawX
                    lastRawY = event.rawY
                    dragging = false
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (event.rawX - lastRawX).roundToInt()
                    val dy = (event.rawY - lastRawY).roundToInt()
                    if (!dragging && (abs(event.rawX - downRawX) > touchSlop || abs(event.rawY - downRawY) > touchSlop)) {
                        dragging = true
                    }
                    if (dragging && (dx != 0 || dy != 0)) {
                        lastRawX = event.rawX
                        lastRawY = event.rawY
                        val (next, outcome) = stateMachine.handleTouch(
                            target = target,
                            action = OverlayTouchAction.DRAG,
                            deltaX = dx,
                            deltaY = dy,
                            currentViewport = readCurrentViewport(),
                        )
                        check(!outcome.forwardToVirtualDisplay)
                        if (outcome.localAction != "blocked_sensitive_confirmation") {
                            applyWindowStateOnMain(next)
                        }
                    }
                    true
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    if (dragging) {
                        onDragEnd?.invoke()
                    } else if (event.actionMasked == MotionEvent.ACTION_UP) {
                        if (onTap != null) {
                            onTap.invoke()
                        } else {
                            val (_, outcome) = stateMachine.handleTouch(
                                target = target,
                                action = OverlayTouchAction.TAP,
                                currentViewport = readCurrentViewport(),
                            )
                            check(!outcome.forwardToVirtualDisplay)
                        }
                    }
                    dragging = false
                    true
                }
                else -> true
            }
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun attachResizeTouchListener(handleView: View) {
        var lastRawX = 0f
        handleView.setOnTouchListener { _, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    lastRawX = event.rawX
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (event.rawX - lastRawX).roundToInt()
                    if (dx != 0) {
                        lastRawX = event.rawX
                        val (next, outcome) = stateMachine.handleTouch(
                            target = OverlayTouchTarget.RESIZE_HANDLE,
                            action = OverlayTouchAction.RESIZE_DRAG,
                            deltaWidthPx = dx,
                            currentViewport = readCurrentViewport(),
                        )
                        check(!outcome.forwardToVirtualDisplay)
                        next.bounds?.let { updateWindowLayoutOnMain(it) }
                    }
                    true
                }
                else -> true
            }
        }
    }

    private fun readCurrentViewport(): OverlayViewportSpec {
        val (w, h) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bounds = windowManager.currentWindowMetrics.bounds
            bounds.width() to bounds.height()
        } else {
            val dm = DisplayMetrics()
            @Suppress("DEPRECATION")
            windowManager.defaultDisplay.getRealMetrics(dm)
            dm.widthPixels to dm.heightPixels
        }
        return OverlayViewportSpec(
            screenWidthPx = w.coerceAtLeast(320),
            screenHeightPx = h.coerceAtLeast(480),
            safeMarginPx = dpF(RuntimeIslandStyle.SIDE_MIN_MARGIN_DP).roundToInt(),
            topInsetPx = dp(32),
            bottomInsetPx = dp(48),
            headerBarHeightPx = dp(34),
            minWidthPx = dp(140),
            pillWidthPx = dpF(RuntimeIslandStyle.WIDTH_DP).roundToInt(),
            pillHeightPx = dpF(RuntimeIslandStyle.HEIGHT_DP).roundToInt(),
            dockThresholdPx = dpF(RuntimeIslandStyle.DOCK_THRESHOLD_DP).roundToInt(),
            foldedEdgeThicknessPx = dpF(RuntimeIslandStyle.FOLDED_EDGE_THICKNESS_DP).roundToInt(),
            foldedEdgeLengthPx = dpF(RuntimeIslandStyle.FOLDED_EDGE_LENGTH_DP).roundToInt(),
        )
    }

    private fun dp(value: Int): Int = dpF(value.toFloat()).roundToInt()

    private fun dpF(value: Float): Float =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value,
            appContext.resources.displayMetrics,
        )

    companion object {
        private const val TAG = "MuseMirrorOverlay"

        fun hasOverlayPermission(context: Context): Boolean =
            runCatching { Settings.canDrawOverlays(context.applicationContext) }.getOrDefault(false)
    }
}
