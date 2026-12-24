/*
 * Adapted from ybblab/Droidance:
 *   - RuntimeIslandStyle.kt
 *   - RuntimeIslandDocking.kt
 *   - RuntimeIslandPosition.kt
 * Original Copyright 2026 YBBLab
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Modifications for WishGhost:
 *   - Adapted capsule tokens, edge-docking geometry, and default bottom-fifth placement
 *     for WishGhost virtual-display mirror runtime island.
 */
package io.github.wonceylan.wishghost.mirror

import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import kotlin.math.roundToInt

/**
 * 运行岛视觉令牌（参考 ybblab/Droidance RuntimeIslandStyle.kt，Apache-2.0）。
 *
 * 语汇：深色一体胶囊（约 215×40dp）+ 极简白字状态 + 等尺寸中性半透明圆形暂停/停止按钮。
 */
object RuntimeIslandStyle {
    const val PILL_FILL = "#0D0E10"
    const val HAIRLINE = "#343840"
    const val LABEL = "#FFFFFF"
    const val LABEL_SECONDARY = "#8E8E93"
    const val PAUSED_TINT = "#FFFFFF"
    const val STOP_TINT = "#FFFFFF"
    const val NEUTRAL_CHIP_FILL = "#1FFFFFFF"
    const val PAUSED_CHIP_FILL = "#1FFFFFFF"
    const val RUNNING_DOT_FILL = "#34D399"
    const val PAUSED_DOT_FILL = "#9CA3AF"

    const val SCALE = 1.25f
    const val WIDTH_DP = 172f * SCALE // 215dp
    const val HEIGHT_DP = 32f * SCALE // 40dp
    const val CHIP_SIZE_DP = 20f * SCALE // 25dp
    const val STOP_GLYPH_SIZE_DP = 8f * SCALE // 10dp
    const val STOP_GLYPH_RADIUS_DP = 2f * SCALE // 2.5dp
    const val CHIP_GAP_DP = 4f * SCALE // 5dp
    const val EDGE_PADDING_DP = 6f * SCALE // 7.5dp
    const val LABEL_TEXT_SP = 10.5f * SCALE // ~13.1sp
    const val SIDE_MIN_MARGIN_DP = 16f

    /** 默认落点中心位于屏幕底部起算的五分之一高度处。 */
    const val BOTTOM_POSITION_FRACTION = 0.2f

    /** 拖动松手贴边折叠阈值与折叠后贴边把手尺寸。 */
    const val DOCK_THRESHOLD_DP = 24f
    const val FOLDED_EDGE_THICKNESS_DP = 28f
    const val FOLDED_EDGE_LENGTH_DP = 48f

    fun fillColor(): Int = Color.parseColor(PILL_FILL)

    fun hairlineColor(): Int = Color.parseColor(HAIRLINE)

    fun labelColor(): Int = Color.parseColor(LABEL)

    fun secondaryLabelColor(): Int = Color.parseColor(LABEL_SECONDARY)

    fun chip(density: Float, fill: String = NEUTRAL_CHIP_FILL, radiusDp: Float = CHIP_SIZE_DP / 2f): GradientDrawable =
        GradientDrawable().apply {
            setColor(Color.parseColor(fill))
            cornerRadius = density * radiusDp
        }

    fun stopIcon(density: Float): GradientDrawable = GradientDrawable().apply {
        setColor(Color.parseColor(STOP_TINT))
        cornerRadius = STOP_GLYPH_RADIUS_DP * density
        val size = (STOP_GLYPH_SIZE_DP * density).roundToInt().coerceAtLeast(1)
        setSize(size, size)
    }

    fun chipFill(paused: Boolean): String = if (paused) PAUSED_CHIP_FILL else NEUTRAL_CHIP_FILL

    fun chipTint(paused: Boolean): Int = Color.parseColor(if (paused) PAUSED_TINT else LABEL)
}

/**
 * 运行岛贴边吸附与折叠几何（参考 ybblab/Droidance RuntimeIslandDocking.kt，Apache-2.0）。
 * 仅处理几何定位；折叠仅改变呈现形态，不改变镜像或虚拟屏执行状态。
 */
object RuntimeIslandDocking {
    enum class Edge { LEFT, TOP, RIGHT, BOTTOM }

    data class Placement(val left: Int, val top: Int)

    fun nearbyEdge(
        left: Int,
        top: Int,
        width: Int,
        height: Int,
        screenWidth: Int,
        screenHeight: Int,
        threshold: Int,
    ): Edge? {
        val distances = listOf(
            Edge.LEFT to left,
            Edge.TOP to top,
            Edge.RIGHT to (screenWidth - left - width),
            Edge.BOTTOM to (screenHeight - top - height),
        )
        return distances.minByOrNull { it.second }?.takeIf { it.second <= threshold }?.first
    }

    fun place(
        edge: Edge?,
        centerX: Float,
        centerY: Float,
        width: Int,
        height: Int,
        screenWidth: Int,
        screenHeight: Int,
    ): Placement {
        val maxLeft = (screenWidth - width).coerceAtLeast(0)
        val maxTop = (screenHeight - height).coerceAtLeast(0)
        val left = when (edge) {
            Edge.LEFT -> 0
            Edge.RIGHT -> maxLeft
            else -> (centerX - width / 2f).toInt().coerceIn(0, maxLeft)
        }
        val top = when (edge) {
            Edge.TOP -> 0
            Edge.BOTTOM -> maxTop
            else -> (centerY - height / 2f).toInt().coerceIn(0, maxTop)
        }
        return Placement(left, top)
    }
}

/**
 * 运行岛默认落点计算与位置持久化（参考 ybblab/Droidance RuntimeIslandPosition.kt，Apache-2.0）。
 */
object RuntimeIslandPosition {
    private const val PREFS = "muse_executor_runtime_island_pos"
    private const val KEY_OFFSET_X = "island_offset_x_px"
    private const val KEY_OFFSET_Y = "island_offset_y_px"
    private const val KEY_HAS_CUSTOM_POS = "island_has_custom_pos"

    fun defaultLeftPx(screenWidthPx: Int, islandWidthPx: Int): Int =
        ((screenWidthPx - islandWidthPx) / 2f)
            .roundToInt()
            .coerceIn(0, (screenWidthPx - islandWidthPx).coerceAtLeast(0))

    fun defaultTopPx(screenHeightPx: Int, islandHeightPx: Int): Int =
        (screenHeightPx * (1f - RuntimeIslandStyle.BOTTOM_POSITION_FRACTION) - islandHeightPx / 2f)
            .roundToInt()
            .coerceIn(0, (screenHeightPx - islandHeightPx).coerceAtLeast(0))

    fun readSavedPosition(context: Context): Pair<Int, Int>? {
        val p = prefs(context)
        if (!p.getBoolean(KEY_HAS_CUSTOM_POS, false)) return null
        return p.getInt(KEY_OFFSET_X, 0) to p.getInt(KEY_OFFSET_Y, 0)
    }

    fun writeSavedPosition(context: Context, x: Int, y: Int) {
        prefs(context).edit()
            .putBoolean(KEY_HAS_CUSTOM_POS, true)
            .putInt(KEY_OFFSET_X, x)
            .putInt(KEY_OFFSET_Y, y)
            .apply()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
