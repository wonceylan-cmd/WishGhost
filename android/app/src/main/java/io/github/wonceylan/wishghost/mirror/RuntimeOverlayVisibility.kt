/*
 * Adapted from ybblab/Droidance:
 *   - RuntimeOverlayVisibility.kt
 * Original Copyright 2026 YBBLab
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Modifications for WishGhost:
 *   - Added explicit virtual-display presence gating and sensitive-confirmation lock
 *     so the runtime island only shows while a virtual display is running outside WishGhost
 *     and never obscures or bypasses sensitive local confirmation.
 */
package io.github.wonceylan.wishghost.mirror

/**
 * 运行岛显隐纯逻辑（参考 ybblab/Droidance RuntimeOverlayVisibility.kt，Apache-2.0）。
 *
 * 规则：
 * - 岛仅在「围观开关+悬浮窗通道已开且已授权（active）」、
 *   「虚拟副屏正在运行（virtualDisplayRunning）」、
 *   「用户不在 WishGhost 应用前台（!hostForeground）」、
 *   「未展开围观画面窗（!viewerExpanded）」、
 *   「未处于敏感操作确认中（!sensitiveConfirmationActive）」时显示；
 * - 任一条件不满足则立即隐藏/收起。
 */
object RuntimeOverlayVisibility {
    fun shouldShow(
        active: Boolean,
        virtualDisplayRunning: Boolean,
        hostForeground: Boolean,
        viewerExpanded: Boolean,
        sensitiveConfirmationActive: Boolean,
    ): Boolean =
        active &&
            virtualDisplayRunning &&
            !hostForeground &&
            !viewerExpanded &&
            !sensitiveConfirmationActive

    /**
     * 展开围观画面窗显隐判定：
     * - 必须总开关+悬浮窗通道已开且已授权、虚拟副屏正在运行、用户已手动展开、
     *   未处于 WishGhost 应用前台且未处于敏感操作确认中。
     */
    fun shouldShowExpandedViewer(
        active: Boolean,
        virtualDisplayRunning: Boolean,
        hostForeground: Boolean,
        viewerExpanded: Boolean,
        sensitiveConfirmationActive: Boolean,
    ): Boolean =
        active &&
            virtualDisplayRunning &&
            !hostForeground &&
            viewerExpanded &&
            !sensitiveConfirmationActive
}

/**
 * 主屏宿主 Activity 前台追踪器（参考 ybblab/Droidance RuntimeForegroundActivities，Apache-2.0）。
 * 通过 Activity 实例标识集合避免旧 Activity 的 onPause/onStop 误清掉新 resumed 的宿主 Activity。
 */
class RuntimeForegroundActivities<T> {
    private val lock = Any()
    private val resumedOnMainDisplay = LinkedHashSet<T>()

    fun resume(activity: T, onMainDisplay: Boolean): Boolean = synchronized(lock) {
        if (onMainDisplay) {
            resumedOnMainDisplay.add(activity)
        } else {
            resumedOnMainDisplay.remove(activity)
        }
        resumedOnMainDisplay.isNotEmpty()
    }

    fun remove(activity: T): Boolean = synchronized(lock) {
        resumedOnMainDisplay.remove(activity)
        resumedOnMainDisplay.isNotEmpty()
    }

    fun isInForeground(): Boolean = synchronized(lock) {
        resumedOnMainDisplay.isNotEmpty()
    }

    fun clear() = synchronized(lock) {
        resumedOnMainDisplay.clear()
    }
}
