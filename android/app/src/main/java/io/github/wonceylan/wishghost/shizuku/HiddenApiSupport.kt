package io.github.wonceylan.wishghost.shizuku

import android.app.ActivityManager
import android.app.ActivityOptions
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.view.InputDevice
import android.view.InputEvent
import android.view.KeyCharacterMap
import android.view.KeyEvent
import android.view.MotionEvent
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.lsposed.hiddenapibypass.HiddenApiBypass
import java.lang.reflect.Field
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 隐藏 API 反射与 HiddenApiBypass 适配层（参考 scrcpy 服务端方案）。
 */
object HiddenApiSupport {

    const val DEFAULT_DISPLAY_ID = 0
    const val DEFAULT_VD_WIDTH = 720
    const val DEFAULT_VD_HEIGHT = 1600
    const val DEFAULT_VD_DPI = 320
    const val INJECT_INPUT_EVENT_MODE_ASYNC = 0
    const val DISPLAY_IME_POLICY_LOCAL = 0
    const val DISPLAY_IME_POLICY_FALLBACK_DISPLAY = 1
    const val DISPLAY_IME_POLICY_HIDE = 2
    const val IME_POLICY_MODE_LOCAL = "local"
    const val IME_POLICY_MODE_HIDE = "hide"
    const val DEFAULT_VIRTUAL_DISPLAY_IME_POLICY = DISPLAY_IME_POLICY_LOCAL
    const val DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE = IME_POLICY_MODE_LOCAL
    // android.app.ActivityManager.MOVE_TASK_NO_USER_ACTION (0x00000002)：
    // 切换虚拟屏任务栈顶时不向当前焦点屏（Display 0）派发 onUserLeaveHint 等用户离开事件。
    internal const val MOVE_TASK_NO_USER_ACTION = 0x00000002
    internal const val DEFAULT_FOCUS_BOUNCE_SETTLE_MS = 40L
    private const val DEFAULT_TASK_QUERY_LIMIT = 50
    private const val BINDER_DUMP_MAX_BYTES = 64 * 1024
    private const val BINDER_DUMP_TIMEOUT_MS = 250L

    data class DisplayForegroundWindow(
        val packageName: String?,
        val activityClassName: String?,
    )

    data class DisplayTaskRecord(
        val taskId: Int,
        val packageName: String,
        val activityClassName: String?,
        val isForeground: Boolean,
    )

    data class DisplayPowerState(
        val deviceInteractive: Boolean?,
        val displayState: Int?,
        val mainDisplayInteractive: Boolean? = null,
        val mainDisplayState: Int? = null,
        val virtualDisplayInteractive: Boolean? = null,
    ) {
        val isDisplayAsleep: Boolean
            get() = displayState != null && displayState != DISPLAY_STATE_ON

        /**
         * 仅依据目标虚拟屏自身的电源/交互状态判断是否已醒：
         * 只要 virtualDisplayInteractive == true 或 Display.state == STATE_ON，即视为已醒，
         * 绝不再因为主屏息屏 (deviceInteractive == false) 而盲目触发唤醒导致主屏漏光。
         */
        val isVirtualDisplayAwake: Boolean
            get() = virtualDisplayInteractive == true || displayState == DISPLAY_STATE_ON

        val shouldWakeVirtualDisplay: Boolean
            get() = !isVirtualDisplayAwake
    }

    data class PerDisplayWakeOutcome(
        val woken: Boolean,
        val degraded: Boolean,
        val api: String? = null,
        val reason: String? = null,
    )

    data class MoveTaskToDisplayOutcome(
        val moved: Boolean,
        val placedInBackground: Boolean,
        val api: String? = null,
        val error: String? = null,
    )

    data class DisplayImePolicyOutcome(
        val applied: Boolean,
        val policy: Int? = null,
        val policyName: String? = null,
        val requestedPolicy: Int? = null,
        val requestedPolicyName: String? = null,
        val degraded: Boolean = false,
        val fallbackApplied: Boolean = false,
        val api: String? = null,
        val error: String? = null,
    )

    data class RemoveTaskOutcome(
        val removed: Boolean,
        val api: String? = null,
        val error: String? = null,
    )

    data class LaunchAppOutcome(
        val startResult: Int,
        val launchApi: String? = null,
        val intentFlags: Int = 0,
        val launchBehindRequested: Boolean = false,
        val launchBehindApplied: Boolean = false,
        val launchBehindApi: String? = null,
        val launchBehindFallback: Boolean = false,
        val launchBehindError: String? = null,
    )

    data class MoveTaskToFrontOutcome(
        val moved: Boolean,
        val api: String? = null,
        val launchBehindRequested: Boolean = false,
        val launchBehindApplied: Boolean = false,
        val launchBehindApi: String? = null,
        val launchBehindFallback: Boolean = false,
        val launchBehindError: String? = null,
    )

    @Serializable
    data class FocusRestoreAttempt(
        val api: String,
        val ok: Boolean,
        val skipped: Boolean = false,
        val error: String? = null,
        @SerialName("focused_display_id_after") val focusedDisplayIdAfter: Int? = null,
    )

    data class FocusRestoreOutcome(
        val attempted: Boolean,
        val restored: Boolean,
        val degraded: Boolean,
        val api: String? = null,
        val error: String? = null,
        val display0TaskIdBefore: Int? = null,
        val display0PackageBefore: String? = null,
        val focusedDisplayIdBefore: Int? = null,
        val focusedDisplayIdAfter: Int? = null,
        val attempts: List<FocusRestoreAttempt> = emptyList(),
        val imeHealthyAfter: Boolean? = null,
        val imeConnectionHealthyAfter: Boolean? = null,
        val imeInputShownPreserved: Boolean? = null,
        val imeDesyncDetected: Boolean = false,
        val imeInputShownAfter: Boolean? = null,
    )

    @Serializable
    data class FocusBounceAttempt(
        val strategy: String,
        @SerialName("away_ok") val awayOk: Boolean,
        @SerialName("back_ok") val backOk: Boolean,
        @SerialName("away_api") val awayApi: String? = null,
        @SerialName("back_api") val backApi: String? = null,
        @SerialName("away_error") val awayError: String? = null,
        @SerialName("back_error") val backError: String? = null,
        @SerialName("focused_display_during_bounce") val focusedDisplayDuringBounce: Int? = null,
        @SerialName("focused_display_id_after") val focusedDisplayIdAfter: Int? = null,
        @SerialName("ime_display_id_after") val imeDisplayIdAfter: Int? = null,
    )

    data class ImeBindingRecoveryOutcome(
        val virtualDisplayId: Int,
        val attempted: Boolean,
        val recovered: Boolean,
        val degraded: Boolean,
        val triggerReason: String? = null,
        val regularRestoreAttempted: Boolean = false,
        val regularRestoreSucceeded: Boolean = false,
        val regularRestoreOutcome: FocusRestoreOutcome? = null,
        val bounceTriggered: Boolean = false,
        val bounceTriggerReason: String? = null,
        val bounceSucceeded: Boolean = false,
        val bounceStrategy: String? = null,
        val bounceError: String? = null,
        val bounceAttempts: List<FocusBounceAttempt> = emptyList(),
        val skippedReason: String? = null,
        val stateBefore: MainDisplayFocusAndImeState? = null,
        val stateAfter: MainDisplayFocusAndImeState? = null,
    )

    data class FocusedRootTaskRecord(
        val taskId: Int,
        val displayId: Int?,
        val packageName: String?,
    )

    data class ImeFocusSnapshot(
        val imeDisplayId: Int? = null,
        val imeFocusedWindowPackage: String? = null,
        val imeFocusedWindowPresent: Boolean? = null,
        val imeBoundToMethod: Boolean? = null,
        val imeInputShown: Boolean? = null,
        val imeShowRequested: Boolean? = null,
    ) {
        val hasAnySignal: Boolean
            get() = imeDisplayId != null ||
                imeFocusedWindowPackage != null ||
                imeFocusedWindowPresent != null ||
                imeBoundToMethod != null ||
                imeInputShown != null ||
                imeShowRequested != null
    }

    data class MainDisplayFocusAndImeState(
        val focusedDisplayId: Int? = null,
        val focusedRootTaskId: Int? = null,
        val focusedRootTaskDisplayId: Int? = null,
        val focusedRootTaskPackage: String? = null,
        val focusedWindowPackage: String? = null,
        val ime: ImeFocusSnapshot? = null,
    ) {
        val hasAnySignal: Boolean
            get() = focusedDisplayId != null ||
                focusedRootTaskId != null ||
                focusedRootTaskDisplayId != null ||
                focusedWindowPackage != null ||
                ime?.hasAnySignal == true
    }

    data class MainDisplayFocusEvaluation(
        val healthy: Boolean,
        val driftDetected: Boolean,
        val imeDesynced: Boolean,
        val reason: String? = null,
        val focusDrifted: Boolean = false,
        val imeConnectionDesynced: Boolean = false,
        val imeInputShownHidden: Boolean = false,
        val focusReasons: List<String> = emptyList(),
        val imeReasons: List<String> = emptyList(),
    )

    /**
     * 纯 JVM 可测试的 InputMethodManagerService dump 解析器：
     * 提取 IMMS 当前绑定的客户端 displayId、mCurFocusedWindow 包名/存在性、mBoundToMethod、mInputShown。
     * 用于在 focusedDisplayId == 0 时识别「显示焦点仍在主屏但 IME 连接/窗口焦点已失步」的隐蔽场景。
     */
    internal object InputMethodDumpParser {
        private val USER_HEADER_REGEX = Regex("""^\s*User\s+#(\d+):""")
        private val DISPLAY_ID_REGEX = Regex("""(?:mSelfReportedDisplayId|displayId)=(\d+)""")
        private val WINDOW_PKG_USER_REGEX = Regex("""Window\{[^}]*\bu\d+\s+([^\s/}]+)""")
        private val WINDOW_PKG_FALLBACK_REGEX = Regex("""Window\{[^}]*\s([^\s/{}]+)/""")
        private val EDITOR_PKG_REGEX = Regex("""packageName=([^\s,}]+)""")

        fun parse(dumpOutput: String, currentUserId: Int = 0): ImeFocusSnapshot? {
            if (dumpOutput.isBlank()) return null

            var imeDisplayIdFromFocusedClient: Int? = null
            var imeDisplayIdFromCurClient: Int? = null
            var imeFocusedWindowPackage: String? = null
            var imeFocusedWindowPresent: Boolean? = null
            var editorInfoPackage: String? = null
            var imeBoundToMethod: Boolean? = null
            var imeInputShown: Boolean? = null
            var imeShowRequested: Boolean? = null

            var activeUserSection: Int? = null
            var seenTargetUser = false

            for (rawLine in dumpOutput.lineSequence()) {
                val userMatch = USER_HEADER_REGEX.find(rawLine)
                if (userMatch != null) {
                    val userId = userMatch.groupValues[1].toIntOrNull()
                    if (seenTargetUser && userId != currentUserId) {
                        break
                    }
                    activeUserSection = userId
                    if (userId == currentUserId) {
                        seenTargetUser = true
                    }
                    continue
                }
                if (activeUserSection != null && activeUserSection != currentUserId) {
                    continue
                }

                val line = rawLine.trim()
                if (line.isEmpty()) continue

                if (line.contains("mCurFocusedWindowClient=") || line.contains("curFocusedWindowClient=")) {
                    val after = line.substringAfter("FocusedWindowClient=").trim()
                    if (after.startsWith("null")) {
                        if (imeDisplayIdFromFocusedClient == null) {
                            // null client means no focused client
                        }
                    } else {
                        DISPLAY_ID_REGEX.find(after)?.groupValues?.getOrNull(1)?.toIntOrNull()?.let {
                            imeDisplayIdFromFocusedClient = it
                        }
                    }
                }
                if (line.contains("mCurClient=") || line.contains("curClient=")) {
                    val after = if (line.contains("mCurClient=")) {
                        line.substringAfter("mCurClient=")
                    } else {
                        line.substringAfter("curClient=")
                    }.trim()
                    DISPLAY_ID_REGEX.find(after)?.groupValues?.getOrNull(1)?.toIntOrNull()?.let {
                        imeDisplayIdFromCurClient = it
                    }
                }
                if (line.contains("mCurFocusedWindow=") || line.contains("curFocusedWindow=")) {
                    val after = if (line.contains("mCurFocusedWindow=")) {
                        line.substringAfter("mCurFocusedWindow=")
                    } else {
                        line.substringAfter("curFocusedWindow=")
                    }.trim()
                    if (after.startsWith("null")) {
                        imeFocusedWindowPresent = false
                        imeFocusedWindowPackage = null
                    } else if (after.contains("Window{")) {
                        imeFocusedWindowPresent = true
                        imeFocusedWindowPackage = extractWindowPackage(after)
                    }
                }
                if (line.contains("mCurAttribute=") || line.contains("mCurEditorInfo=") || line.contains("curEditorInfo=")) {
                    EDITOR_PKG_REGEX.find(line)?.groupValues?.getOrNull(1)?.let { pkg ->
                        if (pkg != "null") {
                            editorInfoPackage = pkg
                        }
                    }
                }
                extractBooleanFlag(line, "mBoundToMethod=", "boundToMethod=")?.let {
                    imeBoundToMethod = it
                }
                extractBooleanFlag(line, "mInputShown=", "inputShown=")?.let {
                    imeInputShown = it
                }
                extractBooleanFlag(line, "mShowRequested=", "showRequested=")?.let {
                    imeShowRequested = it
                }
            }

            val resolvedDisplayId = imeDisplayIdFromFocusedClient ?: imeDisplayIdFromCurClient
            val resolvedWindowPkg = imeFocusedWindowPackage
                ?: if (imeFocusedWindowPresent == true) editorInfoPackage else null

            val snapshot = ImeFocusSnapshot(
                imeDisplayId = resolvedDisplayId,
                imeFocusedWindowPackage = resolvedWindowPkg,
                imeFocusedWindowPresent = imeFocusedWindowPresent,
                imeBoundToMethod = imeBoundToMethod,
                imeInputShown = imeInputShown,
                imeShowRequested = imeShowRequested,
            )
            return snapshot.takeIf { it.hasAnySignal }
        }

        private fun extractWindowPackage(windowDesc: String): String? {
            val fromUserToken = WINDOW_PKG_USER_REGEX.find(windowDesc)?.groupValues?.getOrNull(1)
            if (!fromUserToken.isNullOrBlank()) return fromUserToken
            return WINDOW_PKG_FALLBACK_REGEX.find(windowDesc)?.groupValues?.getOrNull(1)
        }

        private fun extractBooleanFlag(line: String, vararg prefixes: String): Boolean? {
            for (prefix in prefixes) {
                val idx = line.indexOf(prefix)
                if (idx >= 0) {
                    val valuePart = line.substring(idx + prefix.length).trimStart()
                    return when {
                        valuePart.startsWith("true") -> true
                        valuePart.startsWith("false") -> false
                        else -> null
                    }
                }
            }
            return null
        }
    }

    fun computeImeInputShownPreserved(before: Boolean?, after: Boolean?): Boolean? {
        if (before == null || after == null) return null
        return if (before) after else true
    }

    /**
     * 综合评估主屏 Display 0 焦点与 IME 连接/窗口焦点健康度（纯 JVM 可测）：
     * - 不仅检查 focusedDisplayId == 0，还校验：
     *   1. ATMS focusedRootTask 是否仍在 Display 0 / 预期 d0TaskId；
     *   2. WM focusedWindowPackage 是否仍在预期主屏应用；
     *   3. IMMS 客户端 displayId 是否仍在 Display 0、mCurFocusedWindow 是否丢失或漂移、mBoundToMethod 是否断开；
     *   4. 焦点异常与 IME 异常分别汇总，不因焦点已漂移而提前 return 跳过 IME 检查；
     *   5. 当 strictImeInputShownCheck=true 时，若基线原本处于软键盘弹出状态 (imeInputShown==true) 而当前变为 false，
     *      判定为 IME 失步，防止 focusedDisplayId==0 时提前返回跳过任务级焦点修复，也不掩盖键盘收起。
     */
    fun evaluateMainDisplayFocusAndIme(
        current: MainDisplayFocusAndImeState,
        baseline: MainDisplayFocusAndImeState? = null,
        expectedDisplay0TaskId: Int? = null,
        expectedDisplay0Package: String? = null,
        strictImeInputShownCheck: Boolean = false,
    ): MainDisplayFocusEvaluation {
        val focusReasons = mutableListOf<String>()
        if (current.focusedDisplayId != null && current.focusedDisplayId != DEFAULT_DISPLAY_ID) {
            focusReasons += "focused_display_remained_${current.focusedDisplayId}"
        }
        if (current.focusedRootTaskDisplayId != null && current.focusedRootTaskDisplayId != DEFAULT_DISPLAY_ID) {
            focusReasons += "focused_root_task_display_${current.focusedRootTaskDisplayId}"
        }
        val validExpectedTaskId = expectedDisplay0TaskId?.takeIf { it > 0 }
        if (validExpectedTaskId != null &&
            current.focusedRootTaskId != null &&
            current.focusedRootTaskId != validExpectedTaskId
        ) {
            focusReasons += "focused_root_task_mismatch(expected=$validExpectedTaskId,actual=${current.focusedRootTaskId})"
        }
        val cleanExpectedPkg = expectedDisplay0Package?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanExpectedPkg != null &&
            !current.focusedWindowPackage.isNullOrBlank() &&
            !current.focusedWindowPackage.equals(cleanExpectedPkg, ignoreCase = true)
        ) {
            focusReasons += "focused_window_mismatch(expected=$cleanExpectedPkg,actual=${current.focusedWindowPackage})"
        }

        val imeConnectionReasons = mutableListOf<String>()
        var imeInputShownHidden = false
        val curIme = current.ime
        val baseIme = baseline?.ime
        val resolvedExpectedPkg = cleanExpectedPkg
            ?: baseIme?.imeFocusedWindowPackage?.trim()?.takeIf { it.isNotEmpty() }
        if (curIme != null) {
            if (curIme.imeDisplayId != null && curIme.imeDisplayId != DEFAULT_DISPLAY_ID) {
                imeConnectionReasons += "ime_client_on_display_${curIme.imeDisplayId}"
            }
            if (baseIme?.imeFocusedWindowPresent == true && curIme.imeFocusedWindowPresent == false) {
                imeConnectionReasons += "ime_focused_window_lost"
            }
            if (resolvedExpectedPkg != null &&
                !curIme.imeFocusedWindowPackage.isNullOrBlank() &&
                !curIme.imeFocusedWindowPackage.equals(resolvedExpectedPkg, ignoreCase = true)
            ) {
                imeConnectionReasons += "ime_focused_window_mismatch(expected=$resolvedExpectedPkg,actual=${curIme.imeFocusedWindowPackage})"
            }
            if ((baseIme?.imeBoundToMethod == true || baseIme?.imeFocusedWindowPresent == true) &&
                curIme.imeBoundToMethod == false
            ) {
                imeConnectionReasons += "ime_unbound_from_method"
            }
            if (baseIme?.imeInputShown == true && curIme.imeInputShown == false) {
                imeInputShownHidden = true
            }
        }

        val imeReasons = ArrayList<String>(imeConnectionReasons.size + 1).apply {
            addAll(imeConnectionReasons)
            if (strictImeInputShownCheck && imeInputShownHidden) {
                add("ime_input_hidden_after_baseline_shown")
            }
        }

        val focusDrifted = focusReasons.isNotEmpty()
        val imeConnectionDesynced = imeConnectionReasons.isNotEmpty()
        val imeDesynced = imeReasons.isNotEmpty()
        val driftDetected = focusDrifted || imeDesynced
        val reason = when {
            focusReasons.isNotEmpty() && imeReasons.isNotEmpty() ->
                "${focusReasons.first()}; ${imeReasons.first()}"
            focusReasons.isNotEmpty() -> focusReasons.first()
            imeReasons.isNotEmpty() -> imeReasons.first()
            else -> null
        }

        return MainDisplayFocusEvaluation(
            healthy = !driftDetected,
            driftDetected = driftDetected,
            imeDesynced = imeDesynced,
            reason = reason,
            focusDrifted = focusDrifted,
            imeConnectionDesynced = imeConnectionDesynced,
            imeInputShownHidden = imeInputShownHidden,
            focusReasons = focusReasons,
            imeReasons = imeReasons,
        )
    }

    // android.view.Display.STATE_* 常量值，避免纯 JVM 单测直接触发 Android stub
    internal const val DISPLAY_STATE_UNKNOWN = 0
    internal const val DISPLAY_STATE_OFF = 1
    internal const val DISPLAY_STATE_ON = 2
    internal const val DISPLAY_STATE_DOZE = 3
    internal const val DISPLAY_STATE_DOZE_SUSPEND = 4
    internal const val DISPLAY_STATE_VR = 5
    internal const val DISPLAY_STATE_ON_SUSPEND = 6

    // android.os.PowerManager.WAKE_REASON_APPLICATION = 2
    internal const val WAKE_REASON_APPLICATION = 2
    // android.os.PowerManager.USER_ACTIVITY_EVENT_TOUCH = 2
    internal const val USER_ACTIVITY_EVENT_TOUCH = 2
    // android.os.PowerManager.USER_ACTIVITY_FLAG_NO_CHANGE_LIGHTS = 1 << 0
    internal const val USER_ACTIVITY_FLAG_NO_CHANGE_LIGHTS = 1
    internal const val WAKE_DETAILS_TAG = "muse-vd:wake"

    fun displayStateName(state: Int?): String = when (state) {
        DISPLAY_STATE_OFF -> "OFF"
        DISPLAY_STATE_ON -> "ON"
        DISPLAY_STATE_DOZE -> "DOZE"
        DISPLAY_STATE_DOZE_SUSPEND -> "DOZE_SUSPEND"
        DISPLAY_STATE_VR -> "VR"
        DISPLAY_STATE_ON_SUSPEND -> "ON_SUSPEND"
        else -> "UNKNOWN"
    }

    // AOSP frameworks/base/core/java/android/hardware/display/DisplayManager.java 中的公开与 @hide 标志位常量值
    // 已核对本地 AOSP sources/android-36.1/android/hardware/display/DisplayManager.java（lines 255-523）:
    // - PUBLIC = 1 << 0 (line 255)
    // - OWN_CONTENT_ONLY = 1 << 3 (line 334)
    // - SUPPORTS_TOUCH = 1 << 6 (line 402)
    // - DESTROY_CONTENT_ON_REMOVAL = 1 << 8 (line 433)
    // - TRUSTED = 1 << 10 (line 457, @SystemApi @hide)
    // - OWN_DISPLAY_GROUP = 1 << 11 (line 466, @hide)
    // - ALWAYS_UNLOCKED = 1 << 12 (line 477, @hide, @see OWN_DISPLAY_GROUP)
    // - OWN_FOCUS = 1 << 14 (line 501, @TestApi @hide, 依赖 TRUSTED)
    // - STEAL_TOP_FOCUS_DISABLED = 1 << 16 (line 523, @SystemApi @hide, @see OWN_FOCUS)
    internal const val FLAG_PUBLIC = 1
    internal const val FLAG_OWN_CONTENT_ONLY = 1 shl 3
    internal const val FLAG_SUPPORTS_TOUCH = 1 shl 6
    internal const val FLAG_DESTROY_CONTENT_ON_REMOVAL = 1 shl 8
    internal const val FLAG_TRUSTED = 1 shl 10
    internal const val FLAG_OWN_DISPLAY_GROUP = 1 shl 11
    internal const val FLAG_ALWAYS_UNLOCKED = 1 shl 12
    internal const val FLAG_OWN_FOCUS = 1 shl 14
    internal const val FLAG_STEAL_TOP_FOCUS_DISABLED = 1 shl 16

    // TRUSTED 组标志：OWN_FOCUS 依赖 TRUSTED，ALWAYS_UNLOCKED 仅在非默认 DisplayGroup (OWN_DISPLAY_GROUP) 下有效。
    private val TRUSTED_GROUP_FLAG_NAMES = setOf(
        "VIRTUAL_DISPLAY_FLAG_TRUSTED",
        "VIRTUAL_DISPLAY_FLAG_OWN_DISPLAY_GROUP",
        "VIRTUAL_DISPLAY_FLAG_ALWAYS_UNLOCKED",
        "VIRTUAL_DISPLAY_FLAG_OWN_FOCUS",
    )

    private val FLAG_SPECS = listOf(
        "VIRTUAL_DISPLAY_FLAG_PUBLIC" to FLAG_PUBLIC,
        "VIRTUAL_DISPLAY_FLAG_OWN_CONTENT_ONLY" to FLAG_OWN_CONTENT_ONLY,
        "VIRTUAL_DISPLAY_FLAG_TRUSTED" to FLAG_TRUSTED,
        "VIRTUAL_DISPLAY_FLAG_OWN_DISPLAY_GROUP" to FLAG_OWN_DISPLAY_GROUP,
        "VIRTUAL_DISPLAY_FLAG_OWN_FOCUS" to FLAG_OWN_FOCUS,
        "VIRTUAL_DISPLAY_FLAG_ALWAYS_UNLOCKED" to FLAG_ALWAYS_UNLOCKED,
        "VIRTUAL_DISPLAY_FLAG_SUPPORTS_TOUCH" to FLAG_SUPPORTS_TOUCH,
        "VIRTUAL_DISPLAY_FLAG_DESTROY_CONTENT_ON_REMOVAL" to FLAG_DESTROY_CONTENT_ON_REMOVAL,
    )

    private val exempted = AtomicBoolean(false)

    fun ensureExempted() {
        if (exempted.get()) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching {
                HiddenApiBypass.addHiddenApiExemptions("L")
                exempted.set(true)
            }
        } else {
            exempted.set(true)
        }
    }

    /**
     * 纯函数：按 SDK 版本分级计算虚拟屏标志位（无 HiddenApiBypass/Build.VERSION.SDK_INT 副作用，便于纯 JVM 单测）。
     *
     * 分级策略借鉴 Droidance SidecarPlatformCompat（Apache-2.0）：
     * - Android 12/12L（API 31/32）：剔除 TRUSTED 组标志（TRUSTED / OWN_DISPLAY_GROUP / ALWAYS_UNLOCKED / OWN_FOCUS）；
     * - Android 14+（API 34+）：在保留 OWN_FOCUS（需 TRUSTED）前提下追加 STEAL_TOP_FOCUS_DISABLED（1 << 16），防止抢占主屏 top focus；
     * - 其余版本（如 API 33 及更早/默认 JVM stub 0）：保持现有标志组合行为不变。
     *
     * 与 DISPLAY_IME_POLICY_LOCAL 键盘隔离完全正交：此处仅计算 DisplayManager.createVirtualDisplay 的 flags，
     * 建屏后的 IWindowManager.setDisplayImePolicy 逻辑保持原样。
     */
    internal fun computeVirtualDisplayFlagsForSdk(
        sdkInt: Int,
        ownFocus: Boolean = true,
        flagResolver: (fieldName: String, fallbackValue: Int) -> Int = { _, fallback -> fallback },
    ): Int {
        val includeTrustedGroup = sdkInt !in Build.VERSION_CODES.S..Build.VERSION_CODES.S_V2
        val includeStealTopFocusDisabled =
            ownFocus && includeTrustedGroup && sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
        var flags = 0
        for ((fieldName, fallback) in FLAG_SPECS) {
            if (!includeTrustedGroup && fieldName in TRUSTED_GROUP_FLAG_NAMES) {
                continue
            }
            if (!ownFocus && fieldName == "VIRTUAL_DISPLAY_FLAG_OWN_FOCUS") {
                continue
            }
            flags = flags or flagResolver(fieldName, fallback)
        }
        if (includeStealTopFocusDisabled) {
            flags = flags or flagResolver(
                "VIRTUAL_DISPLAY_FLAG_STEAL_TOP_FOCUS_DISABLED",
                FLAG_STEAL_TOP_FOCUS_DISABLED,
            )
        }
        return flags
    }

    /**
     * 组合虚拟屏标志位（建屏入口调用，会先执行 ensureExempted 并按 sdkInt 分级）：
     * - 基础标志：PUBLIC | OWN_CONTENT_ONLY | SUPPORTS_TOUCH | DESTROY_CONTENT_ON_REMOVAL
     * - TRUSTED 组（API 31/32 剔除）：TRUSTED | OWN_DISPLAY_GROUP | ALWAYS_UNLOCKED | [可选 OWN_FOCUS]
     * - API 34+ 且 ownFocus=true 时追加：STEAL_TOP_FOCUS_DISABLED
     */
    fun computeVirtualDisplayFlags(
        ownFocus: Boolean = true,
        sdkInt: Int = Build.VERSION.SDK_INT,
        flagResolver: (fieldName: String, fallbackValue: Int) -> Int = ::resolveDisplayManagerFlag,
    ): Int {
        ensureExempted()
        return computeVirtualDisplayFlagsForSdk(
            sdkInt = sdkInt,
            ownFocus = ownFocus,
            flagResolver = flagResolver,
        )
    }

    internal fun resolveDisplayManagerFlag(fieldName: String, fallbackValue: Int): Int {
        return runCatching {
            DisplayManager::class.java.getField(fieldName).getInt(null)
        }.getOrDefault(fallbackValue)
    }

    fun normalizeImePolicyMode(raw: String?): String? {
        if (raw == null) return DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE
        val cleaned = raw.trim().lowercase()
        if (cleaned.isEmpty()) return DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE
        return when (cleaned) {
            IME_POLICY_MODE_LOCAL, IME_POLICY_MODE_HIDE -> cleaned
            else -> null
        }
    }

    fun imePolicyValueForMode(mode: String): Int = when (mode) {
        IME_POLICY_MODE_HIDE -> DISPLAY_IME_POLICY_HIDE
        else -> DISPLAY_IME_POLICY_LOCAL
    }

    fun imePolicyNameForValue(policy: Int): String = when (policy) {
        DISPLAY_IME_POLICY_LOCAL -> "LOCAL"
        DISPLAY_IME_POLICY_FALLBACK_DISPLAY -> "FALLBACK_DISPLAY"
        DISPLAY_IME_POLICY_HIDE -> "HIDE"
        else -> "UNKNOWN($policy)"
    }

    /**
     * 将虚拟屏 IME 策略设为可配置的默认策略（v0.4.24 起默认 DISPLAY_IME_POLICY_LOCAL (0)，
     * 为虚拟屏建立独立 IME 上下文以从源头隔离虚拟屏填字对主屏 InputConnection 的污染；保留 HIDE (2) 可切换回退）。
     * 仅当目标 ROM 明确拒绝首选策略（IllegalArgumentException）时，才尝试降级到备选策略；
     * 成功、降级、失败与异常详情均结构化返回并进入日志/诊断字段，绝不静默吞掉。
     */
    fun setDisplayImePolicyForVirtualDisplay(
        displayId: Int,
        preferredPolicy: Int = DEFAULT_VIRTUAL_DISPLAY_IME_POLICY,
    ): DisplayImePolicyOutcome {
        val requestedName = imePolicyNameForValue(preferredPolicy)
        if (displayId <= DEFAULT_DISPLAY_ID) {
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = preferredPolicy,
                requestedPolicyName = requestedName,
                degraded = true,
                error = "invalid_display_id:$displayId",
            )
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = preferredPolicy,
                requestedPolicyName = requestedName,
                degraded = true,
                error = "sdk_below_r:${Build.VERSION.SDK_INT}",
            )
        }
        ensureExempted()
        val wm = try {
            val wmGlobalClass = Class.forName("android.view.WindowManagerGlobal")
            wmGlobalClass.getMethod("getWindowManagerService").invoke(null)
        } catch (t: Throwable) {
            val unwrapped = (t as? InvocationTargetException)?.targetException ?: t
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = preferredPolicy,
                requestedPolicyName = requestedName,
                degraded = true,
                error = "getWindowManagerService_failed:${unwrapped.javaClass.simpleName}:${unwrapped.message ?: "unknown"}",
            )
        }
        return setDisplayImePolicyWithService(
            displayId = displayId,
            wm = wm,
            sdkInt = Build.VERSION.SDK_INT,
            preferredPolicy = preferredPolicy,
            policyFieldResolver = ::resolveWindowManagerImePolicy,
        )
    }

    internal fun resolveWindowManagerImePolicy(fieldName: String, fallbackValue: Int): Int {
        return runCatching {
            android.view.WindowManager::class.java.getField(fieldName).getInt(null)
        }.getOrDefault(fallbackValue)
    }

    internal fun setDisplayImePolicyWithService(
        displayId: Int,
        wm: Any?,
        sdkInt: Int = Build.VERSION_CODES.R,
        preferredPolicy: Int = DEFAULT_VIRTUAL_DISPLAY_IME_POLICY,
        policyFieldResolver: (fieldName: String, fallbackValue: Int) -> Int = { _, fallback -> fallback },
    ): DisplayImePolicyOutcome {
        val useHidePrimary = preferredPolicy == DISPLAY_IME_POLICY_HIDE
        val primaryFieldName = if (useHidePrimary) "DISPLAY_IME_POLICY_HIDE" else "DISPLAY_IME_POLICY_LOCAL"
        val primaryDefault = if (useHidePrimary) DISPLAY_IME_POLICY_HIDE else DISPLAY_IME_POLICY_LOCAL
        val primaryName = if (useHidePrimary) "HIDE" else "LOCAL"
        val fallbackFieldName = if (useHidePrimary) "DISPLAY_IME_POLICY_LOCAL" else "DISPLAY_IME_POLICY_HIDE"
        val fallbackDefault = if (useHidePrimary) DISPLAY_IME_POLICY_LOCAL else DISPLAY_IME_POLICY_HIDE
        val fallbackName = if (useHidePrimary) "LOCAL" else "HIDE"
        val primaryTag = primaryName.lowercase()
        val fallbackTag = fallbackName.lowercase()
        val requestedPolicyVal = policyFieldResolver(primaryFieldName, primaryDefault)

        if (displayId <= DEFAULT_DISPLAY_ID) {
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = requestedPolicyVal,
                requestedPolicyName = primaryName,
                degraded = true,
                error = "invalid_display_id:$displayId",
            )
        }
        if (sdkInt < Build.VERSION_CODES.R) {
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = requestedPolicyVal,
                requestedPolicyName = primaryName,
                degraded = true,
                error = "sdk_below_r:$sdkInt",
            )
        }
        if (wm == null) {
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = requestedPolicyVal,
                requestedPolicyName = primaryName,
                degraded = true,
                error = "window_manager_service_null",
            )
        }

        val method = try {
            wm.javaClass.getMethod(
                "setDisplayImePolicy",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
            )
        } catch (t: Throwable) {
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = requestedPolicyVal,
                requestedPolicyName = primaryName,
                degraded = true,
                error = "setDisplayImePolicy_method_unavailable:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
            )
        }

        val primaryErr = try {
            invokeUnwrapped(method, wm, arrayOf(displayId, requestedPolicyVal))
            null
        } catch (t: Throwable) {
            t
        }
        if (primaryErr == null) {
            return DisplayImePolicyOutcome(
                applied = true,
                policy = requestedPolicyVal,
                policyName = primaryName,
                requestedPolicy = requestedPolicyVal,
                requestedPolicyName = primaryName,
                degraded = false,
                fallbackApplied = false,
                api = "IWindowManager.setDisplayImePolicy($primaryName)",
            )
        }

        val primaryReason = "${primaryErr.javaClass.simpleName}:${primaryErr.message ?: "unknown"}"
        if (primaryErr is IllegalArgumentException) {
            val fallbackPolicyVal = policyFieldResolver(fallbackFieldName, fallbackDefault)
            val fallbackErr = try {
                invokeUnwrapped(method, wm, arrayOf(displayId, fallbackPolicyVal))
                null
            } catch (t: Throwable) {
                t
            }
            if (fallbackErr == null) {
                return DisplayImePolicyOutcome(
                    applied = true,
                    policy = fallbackPolicyVal,
                    policyName = fallbackName,
                    requestedPolicy = requestedPolicyVal,
                    requestedPolicyName = primaryName,
                    degraded = true,
                    fallbackApplied = true,
                    api = "IWindowManager.setDisplayImePolicy($fallbackName)",
                    error = "${primaryTag}_rejected($primaryReason); fallback_to_${fallbackTag}_ok",
                )
            }
            val fallbackReason = "${fallbackErr.javaClass.simpleName}:${fallbackErr.message ?: "unknown"}"
            return DisplayImePolicyOutcome(
                applied = false,
                requestedPolicy = requestedPolicyVal,
                requestedPolicyName = primaryName,
                degraded = true,
                fallbackApplied = false,
                api = "IWindowManager.setDisplayImePolicy",
                error = "${primaryTag}_failed($primaryReason); ${fallbackTag}_fallback_failed($fallbackReason)",
            )
        }

        return DisplayImePolicyOutcome(
            applied = false,
            requestedPolicy = requestedPolicyVal,
            requestedPolicyName = primaryName,
            degraded = true,
            fallbackApplied = false,
            api = "IWindowManager.setDisplayImePolicy",
            error = "${primaryTag}_failed($primaryReason)",
        )
    }

    fun createDisplayManager(context: Context): DisplayManager {
        ensureExempted()
        val ctor = DisplayManager::class.java.getDeclaredConstructor(Context::class.java)
        ctor.isAccessible = true
        return ctor.newInstance(context)
    }

    fun resolveSystemContext(): Context? {
        ensureExempted()
        return runCatching {
            val atClass = Class.forName("android.app.ActivityThread")
            val currentThread = runCatching {
                atClass.getMethod("currentActivityThread").invoke(null)
            }.getOrNull() ?: runCatching {
                atClass.getMethod("systemMain").invoke(null)
            }.getOrNull()
            currentThread?.let {
                atClass.getMethod("getSystemContext").invoke(it) as? Context
            }
        }.getOrNull()
    }

    /**
     * 查询 Display 0 当前处于前台的包名，用于在虚拟屏拉起前进行前台冲突拦截。
     */
    fun getDisplay0ForegroundPackage(): String? {
        return getDisplayForegroundWindow(DEFAULT_DISPLAY_ID)?.packageName
    }

    /**
     * 查询 Display 0 当前处于前台的任务（用于关屏回迁后保护/恢复主屏前台不被抢占）。
     */
    fun getDisplay0ForegroundTask(): DisplayTaskRecord? {
        return listTasksForDisplayInternal(DEFAULT_DISPLAY_ID, allowDefaultDisplay = true)
            .firstOrNull { it.isForeground }
            ?: listTasksForDisplayInternal(DEFAULT_DISPLAY_ID, allowDefaultDisplay = true).firstOrNull()
    }

    /**
     * 查询设备全局交互态、主屏 Display 0 状态以及指定虚拟屏的 Display 状态与交互态（STATE_ON=2）。
     */
    fun getDisplayPowerState(context: Context?, displayId: Int): DisplayPowerState {
        if (displayId <= DEFAULT_DISPLAY_ID) {
            return DisplayPowerState(deviceInteractive = null, displayState = null)
        }
        ensureExempted()
        val deviceInteractive = queryDeviceInteractive(context)
        val mainDisplayState = queryDisplayState(context, DEFAULT_DISPLAY_ID)
        val mainDisplayInteractive = queryDisplayInteractive(context, DEFAULT_DISPLAY_ID, mainDisplayState)
        val virtualDisplayState = queryDisplayState(context, displayId)
        val virtualDisplayInteractive = queryDisplayInteractive(context, displayId, virtualDisplayState)
        return DisplayPowerState(
            deviceInteractive = deviceInteractive,
            displayState = virtualDisplayState,
            mainDisplayInteractive = mainDisplayInteractive,
            mainDisplayState = mainDisplayState,
            virtualDisplayInteractive = virtualDisplayInteractive,
        )
    }

    /**
     * 查询指定 displayId 的单屏交互态（优先反射 IPowerManager.isDisplayInteractive(displayId) /
     * PowerManager.isInteractive(displayId)，不可用时回退至 Display.state == STATE_ON）。
     */
    fun isDisplayInteractive(context: Context?, displayId: Int): Boolean? {
        if (displayId < DEFAULT_DISPLAY_ID) return null
        ensureExempted()
        val state = queryDisplayState(context, displayId)
        return queryDisplayInteractive(context, displayId, state)
    }

    private fun queryDeviceInteractive(context: Context?): Boolean? {
        val fromPm = runCatching {
            val pm = context?.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager
            pm?.isInteractive
        }.getOrNull()
        if (fromPm != null) return fromPm

        val ipm = getPowerManagerService() ?: return null
        return runCatching {
            ipm.javaClass.getMethod("isInteractive").invoke(ipm) as? Boolean
        }.getOrNull()
    }

    private fun queryDisplayInteractive(
        context: Context?,
        displayId: Int,
        cachedDisplayState: Int? = null,
    ): Boolean? {
        val ipm = getPowerManagerService()
        if (ipm != null) {
            val fromIpm = runCatching {
                val m = ipm.javaClass.getMethod("isDisplayInteractive", Int::class.javaPrimitiveType)
                invokeUnwrapped(m, ipm, arrayOf(displayId)) as? Boolean
            }.getOrNull()
            if (fromIpm != null) return fromIpm
        }

        val fromPm = runCatching {
            val pm = context?.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager ?: return@runCatching null
            val m = pm.javaClass.getMethod("isInteractive", Int::class.javaPrimitiveType)
            invokeUnwrapped(m, pm, arrayOf(displayId)) as? Boolean
        }.getOrNull()
        if (fromPm != null) return fromPm

        val state = cachedDisplayState ?: queryDisplayState(context, displayId)
        return state?.let { it == DISPLAY_STATE_ON }
    }

    private fun queryDisplayState(context: Context?, displayId: Int): Int? {
        return runCatching {
            val dm = context?.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            dm?.getDisplay(displayId)?.state
        }.getOrNull()
    }

    /**
     * 息屏定向唤醒虚拟屏（绝不调用全局 PowerManager.wakeUp / IPowerManager.wakeUp，确保主屏 Display 0 保持黑屏）。
     *
     * 按优先级尝试严格带 displayId 作用域的隐藏 API：
     * 1. IPowerManager.wakeUpWithDisplayId(time, WAKE_REASON_APPLICATION, details, opPackageName, displayId)（AOSP Android 14/15 标准 5 参签名）
     * 2. IPowerManager.wakeUpWithDisplayId(time, WAKE_REASON_APPLICATION, details, displayId)（4 参变体）
     * 3. PowerManager.wakeUpWithDisplayId(time, WAKE_REASON_APPLICATION, details, displayId)（4 参变体）
     * 4. IPowerManager.userActivity(displayId, time, USER_ACTIVITY_EVENT_TOUCH, USER_ACTIVITY_FLAG_NO_CHANGE_LIGHTS)
     *
     * 已移除无 WithDisplayId 后缀的 IPowerManager.wakeUp(5) 重载（避免 OEM ROM 将其退化为全局唤醒点亮主屏）。
     * 若以上定向 API 均不可用或调用失败，则显式返回 degraded=true，不抛异常、不唤醒主屏。
     */
    fun wakeUpVirtualDisplay(
        context: Context?,
        displayId: Int,
        uptimeMs: Long,
    ): PerDisplayWakeOutcome {
        if (displayId <= DEFAULT_DISPLAY_ID) {
            return PerDisplayWakeOutcome(
                woken = false,
                degraded = true,
                api = null,
                reason = "invalid_display_id:$displayId",
            )
        }
        ensureExempted()
        val ipm = getPowerManagerService()
        val pm = runCatching {
            context?.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager
        }.getOrNull()
        val callingPackageName = runCatching { context?.packageName }
            .getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?: FakeContext.currentPackageName()
        return wakeUpVirtualDisplayWithServices(
            ipm = ipm,
            pm = pm,
            displayId = displayId,
            uptimeMs = uptimeMs,
            callingPackageName = callingPackageName,
        )
    }

    internal fun wakeUpVirtualDisplayWithServices(
        ipm: Any?,
        pm: Any?,
        displayId: Int,
        uptimeMs: Long,
        callingPackageName: String = FakeContext.currentPackageName(),
    ): PerDisplayWakeOutcome {
        if (displayId <= DEFAULT_DISPLAY_ID) {
            return PerDisplayWakeOutcome(
                woken = false,
                degraded = true,
                api = null,
                reason = "invalid_display_id:$displayId",
            )
        }
        val errors = mutableListOf<String>()

        if (ipm != null) {
            invokeIPowerManagerWakeUpWithDisplayId(
                ipm = ipm,
                uptimeMs = uptimeMs,
                displayId = displayId,
                callingPackageName = callingPackageName,
                errors = errors,
            )?.let { return it }
        } else {
            errors += "IPowerManager=null"
        }

        if (pm != null) {
            invokePowerManagerWakeUpWithDisplayId(pm, uptimeMs, displayId, errors)?.let { return it }
        }

        if (ipm != null) {
            invokeIPowerManagerUserActivity(ipm, displayId, uptimeMs, errors)?.let { return it }
        }

        val reason = if (errors.isEmpty()) {
            "per_display_wake_api_unavailable"
        } else {
            "per_display_wake_api_unavailable: ${errors.joinToString("; ")}"
        }
        return PerDisplayWakeOutcome(
            woken = false,
            degraded = true,
            api = null,
            reason = reason,
        )
    }

    private fun invokeIPowerManagerWakeUpWithDisplayId(
        ipm: Any,
        uptimeMs: Long,
        displayId: Int,
        callingPackageName: String,
        errors: MutableList<String>,
    ): PerDisplayWakeOutcome? {
        val cls = ipm.javaClass
        // 5-arg: wakeUpWithDisplayId(long time, int reason, String details, String opPackageName, int displayId)
        val m5 = runCatching {
            cls.getMethod(
                "wakeUpWithDisplayId",
                Long::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                String::class.java,
                String::class.java,
                Int::class.javaPrimitiveType,
            )
        }.getOrNull()
        if (m5 != null) {
            val err = runCatching {
                invokeUnwrapped(
                    m5,
                    ipm,
                    arrayOf(uptimeMs, WAKE_REASON_APPLICATION, WAKE_DETAILS_TAG, callingPackageName, displayId),
                )
            }.exceptionOrNull()
            if (err == null) {
                return PerDisplayWakeOutcome(
                    woken = true,
                    degraded = false,
                    api = "IPowerManager.wakeUpWithDisplayId(5)",
                    reason = "ok",
                )
            }
            errors += "IPowerManager.wakeUpWithDisplayId(5):${err.javaClass.simpleName}"
        }

        // 4-arg: wakeUpWithDisplayId(long time, int reason, String details, int displayId)
        val m4 = runCatching {
            cls.getMethod(
                "wakeUpWithDisplayId",
                Long::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                String::class.java,
                Int::class.javaPrimitiveType,
            )
        }.getOrNull()
        if (m4 != null) {
            val err = runCatching {
                invokeUnwrapped(m4, ipm, arrayOf(uptimeMs, WAKE_REASON_APPLICATION, WAKE_DETAILS_TAG, displayId))
            }.exceptionOrNull()
            if (err == null) {
                return PerDisplayWakeOutcome(
                    woken = true,
                    degraded = false,
                    api = "IPowerManager.wakeUpWithDisplayId(4)",
                    reason = "ok",
                )
            }
            errors += "IPowerManager.wakeUpWithDisplayId(4):${err.javaClass.simpleName}"
        }

        return null
    }

    private fun invokePowerManagerWakeUpWithDisplayId(
        pm: Any,
        uptimeMs: Long,
        displayId: Int,
        errors: MutableList<String>,
    ): PerDisplayWakeOutcome? {
        val cls = pm.javaClass
        val m4 = runCatching {
            cls.getMethod(
                "wakeUpWithDisplayId",
                Long::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                String::class.java,
                Int::class.javaPrimitiveType,
            )
        }.getOrNull()
        if (m4 != null) {
            val err = runCatching {
                invokeUnwrapped(m4, pm, arrayOf(uptimeMs, WAKE_REASON_APPLICATION, WAKE_DETAILS_TAG, displayId))
            }.exceptionOrNull()
            if (err == null) {
                return PerDisplayWakeOutcome(
                    woken = true,
                    degraded = false,
                    api = "PowerManager.wakeUpWithDisplayId(4)",
                    reason = "ok",
                )
            }
            errors += "PowerManager.wakeUpWithDisplayId(4):${err.javaClass.simpleName}"
        }

        return null
    }

    private fun invokeIPowerManagerUserActivity(
        ipm: Any,
        displayId: Int,
        uptimeMs: Long,
        errors: MutableList<String>,
    ): PerDisplayWakeOutcome? {
        val m = runCatching {
            ipm.javaClass.getMethod(
                "userActivity",
                Int::class.javaPrimitiveType,
                Long::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
            )
        }.getOrNull() ?: return null

        val err = runCatching {
            invokeUnwrapped(
                m,
                ipm,
                arrayOf(displayId, uptimeMs, USER_ACTIVITY_EVENT_TOUCH, USER_ACTIVITY_FLAG_NO_CHANGE_LIGHTS),
            )
        }.exceptionOrNull()
        return if (err == null) {
            PerDisplayWakeOutcome(
                woken = true,
                degraded = false,
                api = "IPowerManager.userActivity(displayId,no_change_lights)",
                reason = "ok",
            )
        } else {
            errors += "IPowerManager.userActivity:${err.javaClass.simpleName}"
            null
        }
    }

    /**
     * 显式点亮主屏（供 `device.wake` 动作解决 MIUI/HyperOS 息屏挂起状态）：
     * - 与 `wakeUpVirtualDisplay` 完全隔离，仅在显式调用 `device.wake` 时触发；
     * - 默认 `method="auto"` 优先调用 `IPowerManager.wakeUp(time, reason, details, opPackageName)`
     *   （兼容 4 参 Android 10-15 与 3 参旧版），并在调用失败或短轮询后仍未进入交互态时兜底注入
     *   `KeyEvent.KEYCODE_WAKEUP` (224，严格幂等、绝不注入 `KEYCODE_POWER`)。
     */
    fun wakeUpDevice(
        context: Context?,
        uptimeMs: Long,
        reason: String = DeviceWakeResult.DEFAULT_REASON,
        method: String = DeviceWakeResult.METHOD_AUTO,
        force: Boolean = false,
    ): DeviceWakeResult {
        ensureExempted()
        val ipm = getPowerManagerService()
        val callingPackageName = runCatching { context?.packageName }
            .getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?: FakeContext.currentPackageName()
        return wakeUpDeviceWithServices(
            ipm = ipm,
            interactiveProvider = { queryDeviceInteractive(context) },
            wakeupKeyInjector = {
                val now = android.os.SystemClock.uptimeMillis()
                injectWakeupKeyEvent(downTimeMs = now, eventTimeMs = now)
            },
            uptimeMs = uptimeMs,
            reason = reason,
            method = method,
            force = force,
            callingPackageName = callingPackageName,
        )
    }

    internal fun wakeUpDeviceWithServices(
        ipm: Any?,
        interactiveProvider: () -> Boolean?,
        wakeupKeyInjector: () -> Boolean,
        uptimeMs: Long,
        reason: String = DeviceWakeResult.DEFAULT_REASON,
        method: String = DeviceWakeResult.METHOD_AUTO,
        force: Boolean = false,
        callingPackageName: String = FakeContext.currentPackageName(),
        sleepMs: (Long) -> Unit = { duration ->
            try {
                Thread.sleep(duration)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        },
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): DeviceWakeResult {
        val startedMs = nowMsProvider()
        fun elapsedMs(): Long = (nowMsProvider() - startedMs).coerceAtLeast(0L)

        val normalizedMethod = method.trim().lowercase().ifEmpty { DeviceWakeResult.METHOD_AUTO }
        if (normalizedMethod !in DeviceWakeResult.ALLOWED_METHODS) {
            return DeviceWakeResult(
                ok = false,
                woken = false,
                elapsedMs = elapsedMs(),
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                errorMessage = "device.wake 参数 method 非法：仅支持 auto / power_manager / keycode_wakeup",
                diagnostic = "invalid_method:$normalizedMethod",
            )
        }

        val safeReason = reason.trim()
            .ifEmpty { DeviceWakeResult.DEFAULT_REASON }
            .take(DeviceWakeResult.MAX_REASON_LENGTH)
        val interactiveBefore = runCatching { interactiveProvider() }.getOrNull()
        if (interactiveBefore == true && !force) {
            return DeviceWakeResult(
                ok = true,
                woken = true,
                alreadyAwake = true,
                interactiveBefore = true,
                interactiveAfter = true,
                method = DeviceWakeResult.METHOD_ALREADY_INTERACTIVE,
                attemptedMethods = emptyList(),
                elapsedMs = elapsedMs(),
                diagnostic = "already_interactive",
            )
        }

        val attempted = mutableListOf<String>()
        val diagnostics = mutableListOf<String>()
        var latestInteractive = interactiveBefore

        fun pollInteractiveAfterWake(): Boolean? {
            repeat(4) { attempt ->
                val state = runCatching { interactiveProvider() }.getOrNull()
                if (state != null) {
                    latestInteractive = state
                }
                if (state == true || state == null) {
                    return state
                }
                if (attempt < 3) {
                    sleepMs(60L)
                }
            }
            return latestInteractive
        }

        if (normalizedMethod == DeviceWakeResult.METHOD_AUTO ||
            normalizedMethod == DeviceWakeResult.METHOD_POWER_MANAGER
        ) {
            if (ipm != null) {
                val (usedApi, pmErr) = invokeIPowerManagerGlobalWakeUp(
                    ipm = ipm,
                    uptimeMs = uptimeMs,
                    details = safeReason,
                    callingPackageName = callingPackageName,
                )
                if (usedApi != null) {
                    attempted += usedApi
                    val after = pollInteractiveAfterWake()
                    if (after == true || after == null) {
                        return DeviceWakeResult(
                            ok = true,
                            woken = true,
                            alreadyAwake = interactiveBefore == true,
                            interactiveBefore = interactiveBefore,
                            interactiveAfter = after,
                            method = usedApi,
                            attemptedMethods = attempted.toList(),
                            elapsedMs = elapsedMs(),
                            diagnostic = if (after == null) "ok_interactive_unreadable" else "ok",
                        )
                    }
                    diagnostics += "$usedApi:still_non_interactive"
                } else {
                    attempted += "IPowerManager.wakeUp"
                    diagnostics += pmErr ?: "IPowerManager.wakeUp:unavailable"
                }
            } else {
                attempted += "IPowerManager.wakeUp"
                diagnostics += "IPowerManager=null"
            }
        }

        if (normalizedMethod == DeviceWakeResult.METHOD_AUTO ||
            normalizedMethod == DeviceWakeResult.METHOD_KEYCODE_WAKEUP
        ) {
            attempted += "InputManager.KEYCODE_WAKEUP"
            val injectedResult = runCatching { wakeupKeyInjector() }
            val injected = injectedResult.getOrDefault(false)
            if (injected) {
                val after = pollInteractiveAfterWake()
                if (after == true || after == null) {
                    return DeviceWakeResult(
                        ok = true,
                        woken = true,
                        alreadyAwake = interactiveBefore == true,
                        interactiveBefore = interactiveBefore,
                        interactiveAfter = after,
                        method = "InputManager.KEYCODE_WAKEUP",
                        attemptedMethods = attempted.toList(),
                        elapsedMs = elapsedMs(),
                        diagnostic = if (diagnostics.isEmpty()) {
                            if (after == null) "ok_interactive_unreadable" else "ok"
                        } else {
                            diagnostics.joinToString("; ")
                        },
                    )
                }
                diagnostics += "InputManager.KEYCODE_WAKEUP:still_non_interactive"
            } else {
                val err = injectedResult.exceptionOrNull()
                diagnostics += if (err != null) {
                    "InputManager.KEYCODE_WAKEUP:${err.javaClass.simpleName}:${err.message ?: "error"}"
                } else {
                    "InputManager.KEYCODE_WAKEUP:inject_returned_false"
                }
            }
        }

        val diagText = diagnostics.joinToString("; ").ifBlank { "wake_failed" }
        return DeviceWakeResult(
            ok = false,
            woken = false,
            alreadyAwake = interactiveBefore == true,
            interactiveBefore = interactiveBefore,
            interactiveAfter = latestInteractive,
            method = "failed",
            attemptedMethods = attempted.toList(),
            elapsedMs = elapsedMs(),
            errorCode = ErrorCodes.ERR_ACTION_FAILED,
            errorMessage = "息屏唤醒失败：$diagText",
            diagnostic = diagText,
        )
    }

    private fun invokeIPowerManagerGlobalWakeUp(
        ipm: Any,
        uptimeMs: Long,
        details: String,
        callingPackageName: String,
    ): Pair<String?, String?> {
        val cls = ipm.javaClass
        val errors = mutableListOf<String>()

        // AOSP Android 10..15 标准 4 参：wakeUp(long time, int reason, String details, String opPackageName)
        val m4 = runCatching {
            cls.getMethod(
                "wakeUp",
                Long::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                String::class.java,
                String::class.java,
            )
        }.getOrNull()
        if (m4 != null) {
            val err = runCatching {
                invokeUnwrapped(m4, ipm, arrayOf(uptimeMs, WAKE_REASON_APPLICATION, details, callingPackageName))
            }.exceptionOrNull()
            if (err == null) {
                return "IPowerManager.wakeUp(4)" to null
            }
            errors += "IPowerManager.wakeUp(4):${err.javaClass.simpleName}"
        }

        // 旧版 3 参：wakeUp(long time, String details, String opPackageName)
        val m3 = runCatching {
            cls.getMethod(
                "wakeUp",
                Long::class.javaPrimitiveType,
                String::class.java,
                String::class.java,
            )
        }.getOrNull()
        if (m3 != null) {
            val err = runCatching {
                invokeUnwrapped(m3, ipm, arrayOf(uptimeMs, details, callingPackageName))
            }.exceptionOrNull()
            if (err == null) {
                return "IPowerManager.wakeUp(3)" to null
            }
            errors += "IPowerManager.wakeUp(3):${err.javaClass.simpleName}"
        }

        return null to errors.joinToString("; ").ifBlank { "IPowerManager.wakeUp:method_not_found" }
    }

    /**
     * 查询指定虚拟屏上当前存在的任务列表（按 Z-order 从前台到后台排列）。
     */
    fun listTasksForDisplay(displayId: Int): List<DisplayTaskRecord> {
        return listTasksForDisplayInternal(displayId, allowDefaultDisplay = false)
    }

    private fun listTasksForDisplayInternal(
        displayId: Int,
        allowDefaultDisplay: Boolean,
    ): List<DisplayTaskRecord> {
        if (!allowDefaultDisplay && displayId <= DEFAULT_DISPLAY_ID) return emptyList()
        if (displayId < DEFAULT_DISPLAY_ID) return emptyList()
        ensureExempted()
        val tasksResult = queryRunningTasksForDisplay(displayId, DEFAULT_TASK_QUERY_LIMIT)
        val tasks = tasksResult.tasks
        if (tasks.isEmpty()) return emptyList()

        val displayTasks = tasks.filter { task ->
            val taskDisplayId = readTaskDisplayIdOrNull(task)
            if (taskDisplayId != null) {
                taskDisplayId == displayId
            } else {
                tasksResult.filteredByDisplayId
            }
        }
        if (displayTasks.isEmpty()) return emptyList()

        data class RawTaskEntry(
            val taskId: Int,
            val packageName: String,
            val activityClassName: String?,
            val visible: Boolean?,
        )

        val seenTaskIds = HashSet<Int>()
        val rawEntries = ArrayList<RawTaskEntry>(displayTasks.size)
        for (task in displayTasks) {
            val taskId = readTaskId(task)
            if (taskId <= 0 || !seenTaskIds.add(taskId)) continue
            val component = task.topActivity
                ?: task.baseActivity
                ?: readRealActivity(task)
                ?: task.baseIntent?.component
            val pkg = component?.packageName?.trim()?.takeIf { it.isNotEmpty() } ?: continue
            val act = component.className?.trim()?.takeIf { it.isNotEmpty() }
            rawEntries += RawTaskEntry(
                taskId = taskId,
                packageName = pkg,
                activityClassName = act,
                visible = readTaskVisibleOrNull(task),
            )
        }
        if (rawEntries.isEmpty()) return emptyList()

        val hasExplicitVisibility = rawEntries.any { it.visible != null }
        val foregroundIndex = if (hasExplicitVisibility) {
            rawEntries.indexOfFirst { it.visible == true }
        } else {
            0
        }

        return rawEntries.mapIndexed { index, entry ->
            DisplayTaskRecord(
                taskId = entry.taskId,
                packageName = entry.packageName,
                activityClassName = entry.activityClassName,
                isForeground = index == foregroundIndex,
            )
        }
    }

    /**
     * 将虚拟屏上的任务迁回指定目标屏（通常为主屏 Display 0）后台，不杀应用。
     *
     * 优先尝试显式支持 onTop=false 的 3 参 API，直接落入后台；
     * 若系统仅提供 2 参 moveRootTaskToDisplay / moveStackToDisplay（AOSP 默认 onTop=true），
     * 返回 placedInBackground=false，由调用方在全部任务迁移完成后恢复 Display 0 原前台任务。
     */
    fun moveTaskToDisplayBackground(taskId: Int, targetDisplayId: Int = DEFAULT_DISPLAY_ID): MoveTaskToDisplayOutcome {
        if (taskId <= 0 || targetDisplayId < DEFAULT_DISPLAY_ID) {
            return MoveTaskToDisplayOutcome(
                moved = false,
                placedInBackground = false,
                error = "invalid_params:taskId=$taskId,targetDisplayId=$targetDisplayId",
            )
        }
        ensureExempted()
        val errors = mutableListOf<String>()
        val services = listOfNotNull(
            getActivityTaskManagerService()?.let { "IActivityTaskManager" to it },
            getActivityManagerService()?.let { "IActivityManager" to it },
        )
        if (services.isEmpty()) {
            return MoveTaskToDisplayOutcome(
                moved = false,
                placedInBackground = false,
                error = "activity_task_manager_unavailable",
            )
        }

        // 1. 优先尝试带 onTop=false 的 3 参方法：moveTaskToDisplay / moveRootTaskToDisplay
        for ((svcName, service) in services) {
            for (methodName in listOf("moveTaskToDisplay", "moveRootTaskToDisplay")) {
                val m3 = runCatching {
                    service.javaClass.getMethod(
                        methodName,
                        Int::class.javaPrimitiveType,
                        Int::class.javaPrimitiveType,
                        Boolean::class.javaPrimitiveType,
                    )
                }.getOrNull() ?: continue
                val err = runCatching {
                    invokeUnwrapped(m3, service, arrayOf(taskId, targetDisplayId, false))
                }.exceptionOrNull()
                if (err == null) {
                    return MoveTaskToDisplayOutcome(
                        moved = true,
                        placedInBackground = true,
                        api = "$svcName.$methodName(onTop=false)",
                    )
                }
                errors += "$svcName.$methodName(3):${err.javaClass.simpleName}"
            }
        }

        // 2. 标准 AOSP Android 11-16：moveRootTaskToDisplay(taskId, displayId) / Android 10：moveStackToDisplay(stackId, displayId)
        for ((svcName, service) in services) {
            for (methodName in listOf("moveRootTaskToDisplay", "moveTaskToDisplay", "moveStackToDisplay")) {
                val m2 = runCatching {
                    service.javaClass.getMethod(
                        methodName,
                        Int::class.javaPrimitiveType,
                        Int::class.javaPrimitiveType,
                    )
                }.getOrNull() ?: continue
                val err = runCatching {
                    invokeUnwrapped(m2, service, arrayOf(taskId, targetDisplayId))
                }.exceptionOrNull()
                if (err == null) {
                    return MoveTaskToDisplayOutcome(
                        moved = true,
                        placedInBackground = false,
                        api = "$svcName.$methodName(2)",
                    )
                }
                errors += "$svcName.$methodName(2):${err.javaClass.simpleName}"
            }
        }

        return MoveTaskToDisplayOutcome(
            moved = false,
            placedInBackground = false,
            error = if (errors.isEmpty()) "move_task_to_display_api_unavailable" else errors.joinToString("; "),
        )
    }

    /**
     * 清理虚拟屏上的临时任务（destroy 时非保留任务随 DESTROY_CONTENT_ON_REMOVAL/release 销毁，
     * 必要时主动调用 removeTask 防止 OEM ROM 将任务遗留回主屏）。调用失败不阻断 destroy。
     */
    fun removeTask(taskId: Int): RemoveTaskOutcome {
        if (taskId <= 0) {
            return RemoveTaskOutcome(
                removed = false,
                error = "invalid_task_id:$taskId",
            )
        }
        ensureExempted()
        return removeTaskWithServices(
            taskId = taskId,
            atm = getActivityTaskManagerService(),
            am = getActivityManagerService(),
        )
    }

    internal fun removeTaskWithServices(
        taskId: Int,
        atm: Any?,
        am: Any?,
    ): RemoveTaskOutcome {
        if (taskId <= 0) {
            return RemoveTaskOutcome(
                removed = false,
                error = "invalid_task_id:$taskId",
            )
        }
        val errors = mutableListOf<String>()
        val services = listOfNotNull(
            atm?.let { "IActivityTaskManager" to it },
            am?.let { "IActivityManager" to it },
        )
        if (services.isEmpty()) {
            return RemoveTaskOutcome(
                removed = false,
                error = "activity_task_manager_unavailable",
            )
        }
        for ((svcName, service) in services) {
            val method = runCatching {
                service.javaClass.getMethod("removeTask", Int::class.javaPrimitiveType)
            }.getOrNull() ?: continue
            val outcome = try {
                val res = invokeUnwrapped(method, service, arrayOf(taskId)) as? Boolean
                if (res == true) {
                    return RemoveTaskOutcome(
                        removed = true,
                        api = "$svcName.removeTask",
                    )
                }
                "$svcName.removeTask:returned_$res"
            } catch (t: Throwable) {
                "$svcName.removeTask:${t.javaClass.simpleName}:${t.message ?: "unknown"}"
            }
            errors += outcome
        }
        return RemoveTaskOutcome(
            removed = false,
            error = if (errors.isEmpty()) "remove_task_api_unavailable" else errors.joinToString("; "),
        )
    }

    /**
     * 仅用于在关屏任务回迁后，将迁移前原本位于主屏 Display 0 前台的任务重新拉回主屏前台，
     * 防止 2 参 moveRootTaskToDisplay(onTop=true) 抢占主屏前台。
     */
    fun restoreDisplay0ForegroundTask(taskId: Int): Boolean {
        if (taskId <= 0) return false
        ensureExempted()
        val optionsBundle = ActivityOptions.makeBasic().apply {
            setLaunchDisplayId(DEFAULT_DISPLAY_ID)
        }.toBundle()

        val atm = getActivityTaskManagerService()
        if (atm != null) {
            if (invokeMoveTaskToFront5Arg(atm, taskId, optionsBundle)) return true
            if (invokeStartActivityFromRecents(atm, taskId, optionsBundle)) return true
        }
        val am = getActivityManagerService()
        if (am != null) {
            if (invokeMoveTaskToFront5Arg(am, taskId, optionsBundle)) return true
            if (invokeMoveTaskToFront3Arg(am, taskId, optionsBundle)) return true
            if (invokeStartActivityFromRecents(am, taskId, optionsBundle)) return true
        }
        return false
    }

    /**
     * 尝试恢复主屏 Display 0 焦点与 IME 窗口连接（供 display.launch / display.destroy 调用）。
     *
     * 关键改进（避免 focusedDisplayId==0 假阳性提前返回）：
     * - 仅检查 focusedDisplayId==0 会把「Display 0 仍为焦点屏，但任务焦点/IMMS 绑定已失步」误判为成功，
     *   导致 IWindowManager.setFocusedDisplay(0)（在 mTopFocusedDisplayId 本就为 0 时是空操作）后直接返回，
     *   永远走不到后方的任务级窗口重聚焦（setFocusedRootTask / setFocusedTask / moveTaskToFront）。
     * - 因此恢复评估同时校验：focusedDisplayId、ATMS focusedRootTask、WM focusedWindowPackage、
     *   以及 IMMS 客户端 displayId / mCurFocusedWindow / mBoundToMethod /（对 setFocusedDisplay 空操作候选额外校验 mInputShown）。
     * - 整个过程仅调整 WindowManager/ATMS 焦点，绝不对主屏输入框执行 ACTION_FOCUS，绝不强行弹软键盘，绝不弹窗。
     */
    fun restoreMainDisplayFocus(
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: MainDisplayFocusAndImeState? = null,
    ): FocusRestoreOutcome {
        ensureExempted()
        val wm = getWindowManagerService()
        val atm = getActivityTaskManagerService()
        val am = getActivityManagerService()
        return restoreMainDisplayFocusWithServices(
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            wm = wm,
            atm = atm,
            am = am,
            focusedDisplayProbe = { getFocusedDisplayIdWithService(wm) },
            optionsBundleProvider = {
                ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(DEFAULT_DISPLAY_ID)
                }.toBundle()
            },
            baselineState = baselineState,
            mainDisplayStateProbe = {
                getMainDisplayFocusAndImeStateWithServices(
                    wm = wm,
                    atm = atm,
                    am = am,
                    imeSnapshotProvider = ::queryImeFocusSnapshot,
                )
            },
        )
    }

    internal fun restoreMainDisplayFocusWithServices(
        display0TaskId: Int?,
        display0Package: String?,
        wm: Any?,
        atm: Any?,
        am: Any?,
        focusedDisplayProbe: (() -> Int?)? = null,
        optionsBundleProvider: () -> Bundle? = { null },
        baselineState: MainDisplayFocusAndImeState? = null,
        mainDisplayStateProbe: (() -> MainDisplayFocusAndImeState?)? = null,
    ): FocusRestoreOutcome {
        val stateBefore = runCatching { mainDisplayStateProbe?.invoke() }.getOrNull()
        val focusedBefore = stateBefore?.focusedDisplayId ?: runCatching { focusedDisplayProbe?.invoke() }.getOrNull()
        val attempts = mutableListOf<FocusRestoreAttempt>()
        val validTaskId = display0TaskId?.takeIf { it > 0 }
        var lastEvaluatedState: MainDisplayFocusAndImeState? = stateBefore
        var anyImeDesyncDetected = false

        fun probeCurrentState(): MainDisplayFocusAndImeState {
            val fullState = runCatching { mainDisplayStateProbe?.invoke() }.getOrNull()
            if (fullState != null) {
                lastEvaluatedState = fullState
                return fullState
            }
            val displayId = runCatching { focusedDisplayProbe?.invoke() }.getOrNull()
            val fallbackState = MainDisplayFocusAndImeState(focusedDisplayId = displayId)
            lastEvaluatedState = fallbackState
            return fallbackState
        }

        fun evaluateAttemptResult(
            apiName: String,
            callErr: Throwable?,
            requireStrictImeInputShown: Boolean = false,
        ): Boolean {
            if (callErr != null) {
                attempts += FocusRestoreAttempt(
                    api = apiName,
                    ok = false,
                    error = "${callErr.javaClass.simpleName}:${callErr.message ?: "unknown"}",
                )
                return false
            }
            val currentState = probeCurrentState()
            val eval = evaluateMainDisplayFocusAndIme(
                current = currentState,
                baseline = baselineState,
                expectedDisplay0TaskId = validTaskId,
                expectedDisplay0Package = display0Package,
                strictImeInputShownCheck = true,
            )
            if (eval.imeDesynced) {
                anyImeDesyncDetected = true
            }
            val attemptHealthy = if (requireStrictImeInputShown) {
                eval.healthy
            } else {
                !eval.focusDrifted && !eval.imeConnectionDesynced
            }
            if (!attemptHealthy) {
                attempts += FocusRestoreAttempt(
                    api = apiName,
                    ok = false,
                    error = eval.reason ?: "focus_restore_unhealthy",
                    focusedDisplayIdAfter = currentState.focusedDisplayId,
                )
                return false
            }
            attempts += FocusRestoreAttempt(
                api = apiName,
                ok = true,
                focusedDisplayIdAfter = currentState.focusedDisplayId,
            )
            return true
        }

        fun trySetFocusedDisplay(svcName: String, service: Any?): Boolean {
            val apiName = "$svcName.setFocusedDisplay(0)"
            if (service == null) {
                attempts += FocusRestoreAttempt(
                    api = apiName,
                    ok = false,
                    skipped = true,
                    error = "${svcName}_unavailable",
                )
                return false
            }
            val m1 = runCatching {
                service.javaClass.getMethod("setFocusedDisplay", Int::class.javaPrimitiveType)
            }.getOrNull()
            if (m1 != null) {
                val err = runCatching {
                    invokeUnwrapped(m1, service, arrayOf(DEFAULT_DISPLAY_ID))
                }.exceptionOrNull()
                // setFocusedDisplay(0) 在主屏本就为 topFocusedDisplay 时为空操作；
                // 若存在 IME 失步（包括软键盘在基线弹出后异常退出），必须继续走任务级聚焦重同步。
                return evaluateAttemptResult(apiName, err, requireStrictImeInputShown = true)
            }
            val m2 = runCatching {
                service.javaClass.getMethod(
                    "setFocusedDisplay",
                    Int::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                )
            }.getOrNull()
            if (m2 != null) {
                val err = runCatching {
                    invokeUnwrapped(m2, service, arrayOf(DEFAULT_DISPLAY_ID, true))
                }.exceptionOrNull()
                return evaluateAttemptResult("$svcName.setFocusedDisplay(0,true)", err, requireStrictImeInputShown = true)
            }
            attempts += FocusRestoreAttempt(
                api = apiName,
                ok = false,
                error = "method_unavailable",
            )
            return false
        }

        fun trySetFocusedTaskMethod(svcName: String, service: Any?, methodName: String): Boolean {
            val apiName = "$svcName.$methodName($validTaskId)"
            if (validTaskId == null) {
                attempts += FocusRestoreAttempt(
                    api = "$svcName.$methodName",
                    ok = false,
                    skipped = true,
                    error = "display0_foreground_task_unavailable",
                )
                return false
            }
            if (service == null) {
                attempts += FocusRestoreAttempt(
                    api = apiName,
                    ok = false,
                    skipped = true,
                    error = "${svcName}_unavailable",
                )
                return false
            }
            val method = runCatching {
                service.javaClass.getMethod(methodName, Int::class.javaPrimitiveType)
            }.getOrNull()
            if (method == null) {
                attempts += FocusRestoreAttempt(
                    api = apiName,
                    ok = false,
                    error = "method_unavailable",
                )
                return false
            }
            val err = runCatching {
                invokeUnwrapped(method, service, arrayOf(validTaskId))
            }.exceptionOrNull()
            return evaluateAttemptResult(apiName, err, requireStrictImeInputShown = false)
        }

        fun tryMoveTaskToFrontDisplay0(svcName: String, service: Any?, bundle: Bundle?): Boolean {
            val baseApi = "$svcName.moveTaskToFront"
            if (validTaskId == null) {
                attempts += FocusRestoreAttempt(
                    api = baseApi,
                    ok = false,
                    skipped = true,
                    error = "display0_foreground_task_unavailable",
                )
                return false
            }
            if (service == null) {
                attempts += FocusRestoreAttempt(
                    api = "$baseApi($validTaskId,d0)",
                    ok = false,
                    skipped = true,
                    error = "${svcName}_unavailable",
                )
                return false
            }
            val m5 = runCatching {
                val iAppThreadClass = Class.forName("android.app.IApplicationThread")
                service.javaClass.getMethod(
                    "moveTaskToFront",
                    iAppThreadClass,
                    String::class.java,
                    Int::class.javaPrimitiveType,
                    Int::class.javaPrimitiveType,
                    Bundle::class.java,
                )
            }.getOrNull()
            if (m5 != null) {
                val err = runCatching {
                    invokeUnwrapped(
                        m5,
                        service,
                        arrayOf(null, FakeContext.currentPackageName(), validTaskId, MOVE_TASK_NO_USER_ACTION, bundle),
                    )
                }.exceptionOrNull()
                if (evaluateAttemptResult("$baseApi(5,task=$validTaskId,d0)", err, requireStrictImeInputShown = false)) {
                    return true
                }
            }
            val m3 = runCatching {
                service.javaClass.getMethod(
                    "moveTaskToFront",
                    Int::class.javaPrimitiveType,
                    Int::class.javaPrimitiveType,
                    Bundle::class.java,
                )
            }.getOrNull()
            if (m3 != null) {
                val err = runCatching {
                    invokeUnwrapped(m3, service, arrayOf(validTaskId, MOVE_TASK_NO_USER_ACTION, bundle))
                }.exceptionOrNull()
                return evaluateAttemptResult("$baseApi(3,task=$validTaskId,d0)", err, requireStrictImeInputShown = false)
            }
            if (m5 == null) {
                attempts += FocusRestoreAttempt(
                    api = "$baseApi($validTaskId,d0)",
                    ok = false,
                    error = "method_unavailable",
                )
            }
            return false
        }

        var succeededApi: String? = null
        var focusedAfter: Int? = focusedBefore

        if (trySetFocusedDisplay("IWindowManager", wm)) {
            succeededApi = attempts.last().api
            focusedAfter = attempts.last().focusedDisplayIdAfter
        } else if (trySetFocusedDisplay("IActivityTaskManager", atm)) {
            succeededApi = attempts.last().api
            focusedAfter = attempts.last().focusedDisplayIdAfter
        } else if (trySetFocusedTaskMethod("IActivityTaskManager", atm, "setFocusedRootTask")) {
            succeededApi = attempts.last().api
            focusedAfter = attempts.last().focusedDisplayIdAfter
        } else if (trySetFocusedTaskMethod("IActivityTaskManager", atm, "setFocusedTask")) {
            succeededApi = attempts.last().api
            focusedAfter = attempts.last().focusedDisplayIdAfter
        } else if (trySetFocusedTaskMethod("IActivityManager", am, "setFocusedTask")) {
            succeededApi = attempts.last().api
            focusedAfter = attempts.last().focusedDisplayIdAfter
        } else {
            val bundle = runCatching { optionsBundleProvider() }.getOrNull()
            if (tryMoveTaskToFrontDisplay0("IActivityTaskManager", atm, bundle)) {
                succeededApi = attempts.last().api
                focusedAfter = attempts.last().focusedDisplayIdAfter
            } else if (tryMoveTaskToFrontDisplay0("IActivityManager", am, bundle)) {
                succeededApi = attempts.last().api
                focusedAfter = attempts.last().focusedDisplayIdAfter
            }
        }

        if (succeededApi != null) {
            val finalState = lastEvaluatedState ?: probeCurrentState()
            val finalEval = evaluateMainDisplayFocusAndIme(
                current = finalState,
                baseline = baselineState,
                expectedDisplay0TaskId = validTaskId,
                expectedDisplay0Package = display0Package,
                strictImeInputShownCheck = true,
            )
            val imePresent = finalState.ime != null
            val connectionHealthyAfter = if (imePresent) {
                !finalEval.focusDrifted && !finalEval.imeConnectionDesynced
            } else {
                null
            }
            val inputShownPreserved = computeImeInputShownPreserved(
                before = baselineState?.ime?.imeInputShown,
                after = finalState.ime?.imeInputShown,
            )
            val imeHealthyAfter = if (imePresent) finalEval.healthy else null
            return FocusRestoreOutcome(
                attempted = true,
                restored = true,
                degraded = false,
                api = succeededApi,
                display0TaskIdBefore = display0TaskId,
                display0PackageBefore = display0Package,
                focusedDisplayIdBefore = focusedBefore,
                focusedDisplayIdAfter = focusedAfter,
                attempts = attempts,
                imeHealthyAfter = imeHealthyAfter,
                imeConnectionHealthyAfter = connectionHealthyAfter,
                imeInputShownPreserved = inputShownPreserved,
                imeDesyncDetected = anyImeDesyncDetected || finalEval.imeDesynced,
                imeInputShownAfter = finalState.ime?.imeInputShown,
            )
        }

        val finalState = probeCurrentState()
        val finalEval = evaluateMainDisplayFocusAndIme(
            current = finalState,
            baseline = baselineState,
            expectedDisplay0TaskId = validTaskId,
            expectedDisplay0Package = display0Package,
            strictImeInputShownCheck = true,
        )
        val imePresent = finalState.ime != null
        val connectionHealthyAfter = if (imePresent) {
            !finalEval.focusDrifted && !finalEval.imeConnectionDesynced
        } else {
            null
        }
        val inputShownPreserved = computeImeInputShownPreserved(
            before = baselineState?.ime?.imeInputShown,
            after = finalState.ime?.imeInputShown,
        )
        val errSummary = attempts.joinToString("; ") { "${it.api}:${it.error ?: "failed"}" }
            .ifEmpty { "no_restore_method_succeeded" }
        return FocusRestoreOutcome(
            attempted = true,
            restored = false,
            degraded = true,
            api = null,
            error = errSummary,
            display0TaskIdBefore = display0TaskId,
            display0PackageBefore = display0Package,
            focusedDisplayIdBefore = focusedBefore,
            focusedDisplayIdAfter = finalState.focusedDisplayId,
            attempts = attempts,
            imeHealthyAfter = if (imePresent) finalEval.healthy else null,
            imeConnectionHealthyAfter = connectionHealthyAfter,
            imeInputShownPreserved = inputShownPreserved,
            imeDesyncDetected = anyImeDesyncDetected || finalEval.imeDesynced,
            imeInputShownAfter = finalState.ime?.imeInputShown,
        )
    }

    /**
     * 恢复主屏 IME 绑定（供 display.input 填后发现绑定漂移时调用）：
     * 1. 先常规重聚焦主屏任务（restoreMainDisplayFocusWithServices）；
     * 2. 仅当常规恢复无效且绑定仍漂移（例如主屏本已是焦点屏被系统短路、绑定仍在虚拟屏）时，
     *    触发受控 Focus Bounce（短暂将焦点切到虚拟屏再切回主屏，强迫主屏应用收到窗口焦点变化合法夺回绑定）；
     * 3. 无论 Bounce 成功与否，finally 中始终兜底把焦点切回 Display 0，绝不把焦点留在虚拟屏，
     *    绝不对主屏输入框执行 ACTION_FOCUS，绝不强弹软键盘，绝不弹窗。
     */
    fun recoverMainDisplayImeBinding(
        virtualDisplayId: Int,
        display0TaskId: Int?,
        display0Package: String?,
        baselineState: MainDisplayFocusAndImeState? = null,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean = false,
    ): ImeBindingRecoveryOutcome {
        ensureExempted()
        val wm = getWindowManagerService()
        val atm = getActivityTaskManagerService()
        val am = getActivityManagerService()
        val vdTaskId = if (virtualDisplayId > DEFAULT_DISPLAY_ID) {
            listTasksForDisplay(virtualDisplayId).firstOrNull { it.isForeground }?.taskId
                ?: listTasksForDisplay(virtualDisplayId).firstOrNull()?.taskId
        } else {
            null
        }
        return recoverMainDisplayImeBindingWithServices(
            virtualDisplayId = virtualDisplayId,
            virtualDisplayTaskId = vdTaskId,
            display0TaskId = display0TaskId,
            display0Package = display0Package,
            wm = wm,
            atm = atm,
            am = am,
            focusedDisplayProbe = { getFocusedDisplayIdWithService(wm) },
            optionsBundleProvider = {
                ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(DEFAULT_DISPLAY_ID)
                }.toBundle()
            },
            vdOptionsBundleProvider = {
                ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(virtualDisplayId)
                }.toBundle()
            },
            baselineState = baselineState,
            mainDisplayStateProbe = {
                getMainDisplayFocusAndImeStateWithServices(
                    wm = wm,
                    atm = atm,
                    am = am,
                    imeSnapshotProvider = ::queryImeFocusSnapshot,
                )
            },
            allowFocusBounce = allowFocusBounce,
            bounceOnImeInputHidden = bounceOnImeInputHidden,
        )
    }

    internal fun recoverMainDisplayImeBindingWithServices(
        virtualDisplayId: Int,
        virtualDisplayTaskId: Int?,
        display0TaskId: Int?,
        display0Package: String?,
        wm: Any?,
        atm: Any?,
        am: Any?,
        focusedDisplayProbe: (() -> Int?)? = null,
        optionsBundleProvider: () -> Bundle? = { null },
        vdOptionsBundleProvider: () -> Bundle? = { null },
        baselineState: MainDisplayFocusAndImeState? = null,
        mainDisplayStateProbe: (() -> MainDisplayFocusAndImeState?)? = null,
        allowFocusBounce: Boolean = true,
        bounceOnImeInputHidden: Boolean = false,
        sleepMs: (Long) -> Unit = { durationMs ->
            if (durationMs > 0L) {
                try {
                    Thread.sleep(durationMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        },
        bounceSettleMs: Long = DEFAULT_FOCUS_BOUNCE_SETTLE_MS,
    ): ImeBindingRecoveryOutcome {
        fun probeState(): MainDisplayFocusAndImeState {
            return runCatching { mainDisplayStateProbe?.invoke() }.getOrNull()
                ?: MainDisplayFocusAndImeState(
                    focusedDisplayId = runCatching { focusedDisplayProbe?.invoke() }.getOrNull(),
                )
        }

        val validD0TaskId = display0TaskId?.takeIf { it > 0 }
        val stateBefore = probeState()
        val evalBefore = evaluateMainDisplayFocusAndIme(
            current = stateBefore,
            baseline = baselineState,
            expectedDisplay0TaskId = validD0TaskId,
            expectedDisplay0Package = display0Package,
            strictImeInputShownCheck = true,
        )
        val hasBindingDriftBefore = evalBefore.focusDrifted || evalBefore.imeConnectionDesynced
        val imeInputHiddenTriggeredBefore = bounceOnImeInputHidden && evalBefore.imeInputShownHidden
        if (!hasBindingDriftBefore && !imeInputHiddenTriggeredBefore) {
            return ImeBindingRecoveryOutcome(
                virtualDisplayId = virtualDisplayId,
                attempted = false,
                recovered = true,
                degraded = false,
                skippedReason = "no_binding_drift",
                stateBefore = stateBefore,
                stateAfter = stateBefore,
            )
        }

        val triggerReason = if (hasBindingDriftBefore) {
            evalBefore.reason ?: "ime_binding_drift"
        } else {
            "ime_input_hidden_after_baseline_shown"
        }

        // 1. 存在焦点/IME连接漂移时，先执行常规重聚焦主屏任务；
        //    若仅存在软键盘显隐未保留（焦点与连接均已在主屏），跳过无效常规恢复直接进入 Focus Bounce。
        val regularOutcome: FocusRestoreOutcome?
        val stateAfterRegular: MainDisplayFocusAndImeState
        val evalAfterRegular: MainDisplayFocusEvaluation
        val strictPostRegularCheck = bounceOnImeInputHidden && allowFocusBounce
        if (hasBindingDriftBefore) {
            regularOutcome = restoreMainDisplayFocusWithServices(
                display0TaskId = validD0TaskId,
                display0Package = display0Package,
                wm = wm,
                atm = atm,
                am = am,
                focusedDisplayProbe = focusedDisplayProbe,
                optionsBundleProvider = optionsBundleProvider,
                baselineState = baselineState,
                mainDisplayStateProbe = mainDisplayStateProbe,
            )
            stateAfterRegular = probeState()
            evalAfterRegular = evaluateMainDisplayFocusAndIme(
                current = stateAfterRegular,
                baseline = baselineState,
                expectedDisplay0TaskId = validD0TaskId,
                expectedDisplay0Package = display0Package,
                strictImeInputShownCheck = strictPostRegularCheck,
            )
            val regularRecovered = if (strictPostRegularCheck) {
                evalAfterRegular.healthy
            } else {
                !evalAfterRegular.focusDrifted && !evalAfterRegular.imeConnectionDesynced
            }
            if (regularRecovered) {
                return ImeBindingRecoveryOutcome(
                    virtualDisplayId = virtualDisplayId,
                    attempted = true,
                    recovered = true,
                    degraded = false,
                    triggerReason = triggerReason,
                    regularRestoreAttempted = true,
                    regularRestoreSucceeded = true,
                    regularRestoreOutcome = regularOutcome,
                    bounceTriggered = false,
                    stateBefore = stateBefore,
                    stateAfter = stateAfterRegular,
                )
            }
        } else {
            regularOutcome = null
            stateAfterRegular = stateBefore
            evalAfterRegular = evalBefore
        }

        // 2. 常规恢复无效或仅显隐未保留时，按需触发受控 Focus Bounce
        val bounceTriggerReason = when {
            !hasBindingDriftBefore && imeInputHiddenTriggeredBefore ->
                "ime_input_hidden_rebuild_connection:ime_input_hidden_after_baseline_shown"
            stateAfterRegular.focusedDisplayId == DEFAULT_DISPLAY_ID && evalAfterRegular.imeConnectionDesynced ->
                "main_display_already_focused_short_circuit:${evalAfterRegular.imeReasons.joinToString(",")}"
            strictPostRegularCheck && !evalAfterRegular.focusDrifted && !evalAfterRegular.imeConnectionDesynced && evalAfterRegular.imeInputShownHidden ->
                "regular_restore_ime_input_still_hidden:ime_input_hidden_after_baseline_shown"
            else ->
                "regular_restore_ineffective:${evalAfterRegular.reason ?: "binding_still_drifted"}"
        }

        if (!allowFocusBounce) {
            return ImeBindingRecoveryOutcome(
                virtualDisplayId = virtualDisplayId,
                attempted = true,
                recovered = false,
                degraded = true,
                triggerReason = triggerReason,
                regularRestoreAttempted = hasBindingDriftBefore,
                regularRestoreSucceeded = false,
                regularRestoreOutcome = regularOutcome,
                bounceTriggered = false,
                bounceTriggerReason = bounceTriggerReason,
                bounceError = "focus_bounce_disabled",
                stateBefore = stateBefore,
                stateAfter = stateAfterRegular,
            )
        }

        val bounceAttempts = mutableListOf<FocusBounceAttempt>()
        var latestState = stateAfterRegular
        var bounceSucceeded = false
        var succeededStrategy: String? = null
        val bounceErrors = mutableListOf<String>()

        fun invokeSetFocusedDisplay(svcName: String, service: Any?, targetDisplayId: Int): Pair<String, Throwable?>? {
            if (service == null) return null
            val m1 = runCatching {
                service.javaClass.getMethod("setFocusedDisplay", Int::class.javaPrimitiveType)
            }.getOrNull()
            if (m1 != null) {
                val err = runCatching { invokeUnwrapped(m1, service, arrayOf(targetDisplayId)) }.exceptionOrNull()
                return "$svcName.setFocusedDisplay($targetDisplayId)" to err
            }
            val m2 = runCatching {
                service.javaClass.getMethod(
                    "setFocusedDisplay",
                    Int::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                )
            }.getOrNull()
            if (m2 != null) {
                val err = runCatching { invokeUnwrapped(m2, service, arrayOf(targetDisplayId, true)) }.exceptionOrNull()
                return "$svcName.setFocusedDisplay($targetDisplayId,true)" to err
            }
            return null
        }

        fun invokeFocusTaskAway(taskId: Int): Pair<String, Throwable?>? {
            val taskCandidates = listOfNotNull(
                atm?.let { "IActivityTaskManager" to it },
                am?.let { "IActivityManager" to it },
            )
            for ((svcName, service) in taskCandidates) {
                for (methodName in listOf("setFocusedRootTask", "setFocusedTask")) {
                    val m = runCatching {
                        service.javaClass.getMethod(methodName, Int::class.javaPrimitiveType)
                    }.getOrNull() ?: continue
                    val err = runCatching { invokeUnwrapped(m, service, arrayOf(taskId)) }.exceptionOrNull()
                    return "$svcName.$methodName($taskId)" to err
                }
            }
            val vdBundle = runCatching { vdOptionsBundleProvider() }.getOrNull()
            for ((svcName, service) in taskCandidates) {
                val m5 = runCatching {
                    val iAppThreadClass = Class.forName("android.app.IApplicationThread")
                    service.javaClass.getMethod(
                        "moveTaskToFront",
                        iAppThreadClass,
                        String::class.java,
                        Int::class.javaPrimitiveType,
                        Int::class.javaPrimitiveType,
                        Bundle::class.java,
                    )
                }.getOrNull()
                if (m5 != null) {
                    val err = runCatching {
                        invokeUnwrapped(
                            m5,
                            service,
                            arrayOf(null, FakeContext.currentPackageName(), taskId, MOVE_TASK_NO_USER_ACTION, vdBundle),
                        )
                    }.exceptionOrNull()
                    return "$svcName.moveTaskToFront(5,task=$taskId,d$virtualDisplayId)" to err
                }
                val m3 = runCatching {
                    service.javaClass.getMethod(
                        "moveTaskToFront",
                        Int::class.javaPrimitiveType,
                        Int::class.javaPrimitiveType,
                        Bundle::class.java,
                    )
                }.getOrNull()
                if (m3 != null) {
                    val err = runCatching {
                        invokeUnwrapped(m3, service, arrayOf(taskId, MOVE_TASK_NO_USER_ACTION, vdBundle))
                    }.exceptionOrNull()
                    return "$svcName.moveTaskToFront(3,task=$taskId,d$virtualDisplayId)" to err
                }
            }
            return null
        }

        fun runBounceStrategy(
            strategyName: String,
            awayInvoker: () -> Pair<String, Throwable?>?,
            unavailableReason: String,
        ): Boolean {
            val awayCall = awayInvoker()
            if (awayCall == null) {
                bounceAttempts += FocusBounceAttempt(
                    strategy = strategyName,
                    awayOk = false,
                    backOk = false,
                    awayError = unavailableReason,
                )
                bounceErrors += "$strategyName:$unavailableReason"
                return false
            }

            val (awayApi, awayErr) = awayCall
            var duringDisplayId: Int? = null
            var backRestoreOutcome: FocusRestoreOutcome? = null
            var backErrMessage: String? = null
            try {
                if (awayErr != null) {
                    bounceAttempts += FocusBounceAttempt(
                        strategy = strategyName,
                        awayOk = false,
                        backOk = false,
                        awayApi = awayApi,
                        awayError = "${awayErr.javaClass.simpleName}:${awayErr.message ?: "unknown"}",
                    )
                    bounceErrors += "$awayApi:${awayErr.javaClass.simpleName}"
                    return false
                }
                if (bounceSettleMs > 0L) {
                    sleepMs(bounceSettleMs)
                }
                duringDisplayId = probeState().focusedDisplayId
            } finally {
                if (awayErr == null) {
                    backRestoreOutcome = runCatching {
                        restoreMainDisplayFocusWithServices(
                            display0TaskId = validD0TaskId,
                            display0Package = display0Package,
                            wm = wm,
                            atm = atm,
                            am = am,
                            focusedDisplayProbe = focusedDisplayProbe,
                            optionsBundleProvider = optionsBundleProvider,
                            baselineState = baselineState,
                            mainDisplayStateProbe = mainDisplayStateProbe,
                        )
                    }.getOrElse { err ->
                        backErrMessage = "${err.javaClass.simpleName}:${err.message ?: "unknown"}"
                        null
                    }
                }
            }

            latestState = probeState()
            val afterBounceEval = evaluateMainDisplayFocusAndIme(
                current = latestState,
                baseline = baselineState,
                expectedDisplay0TaskId = validD0TaskId,
                expectedDisplay0Package = display0Package,
                strictImeInputShownCheck = false,
            )
            val backOk = (backRestoreOutcome?.restored == true ||
                (!afterBounceEval.focusDrifted && !afterBounceEval.imeConnectionDesynced)) &&
                backErrMessage == null
            val resolvedBackError = backErrMessage
                ?: if (!backOk) (afterBounceEval.reason ?: backRestoreOutcome?.error ?: "back_restore_failed") else null

            bounceAttempts += FocusBounceAttempt(
                strategy = strategyName,
                awayOk = true,
                backOk = backOk,
                awayApi = awayApi,
                backApi = backRestoreOutcome?.api,
                backError = resolvedBackError,
                focusedDisplayDuringBounce = duringDisplayId,
                focusedDisplayIdAfter = latestState.focusedDisplayId,
                imeDisplayIdAfter = latestState.ime?.imeDisplayId,
            )

            if (!afterBounceEval.focusDrifted && !afterBounceEval.imeConnectionDesynced) {
                succeededStrategy = strategyName
                return true
            }
            bounceErrors += "$strategyName:${afterBounceEval.reason ?: resolvedBackError ?: "binding_still_drifted"}"
            return false
        }

        // Strategy 1: Display-level focus bounce (focus virtualDisplayId -> settle -> restore Display 0)
        if (virtualDisplayId > DEFAULT_DISPLAY_ID) {
            bounceSucceeded = runBounceStrategy(
                strategyName = "display_focus_bounce",
                awayInvoker = {
                    invokeSetFocusedDisplay("IWindowManager", wm, virtualDisplayId)
                        ?: invokeSetFocusedDisplay("IActivityTaskManager", atm, virtualDisplayId)
                },
                unavailableReason = "setFocusedDisplay_unavailable",
            )
        }

        // Strategy 2: Task-level focus bounce (focus VD foreground task -> settle -> restore Display 0)
        if (!bounceSucceeded && virtualDisplayTaskId != null && virtualDisplayTaskId > 0) {
            bounceSucceeded = runBounceStrategy(
                strategyName = "task_focus_bounce",
                awayInvoker = { invokeFocusTaskAway(virtualDisplayTaskId) },
                unavailableReason = "task_focus_api_unavailable",
            )
        }

        return ImeBindingRecoveryOutcome(
            virtualDisplayId = virtualDisplayId,
            attempted = true,
            recovered = bounceSucceeded,
            degraded = !bounceSucceeded,
            triggerReason = triggerReason,
            regularRestoreAttempted = hasBindingDriftBefore,
            regularRestoreSucceeded = false,
            regularRestoreOutcome = regularOutcome,
            bounceTriggered = true,
            bounceTriggerReason = bounceTriggerReason,
            bounceSucceeded = bounceSucceeded,
            bounceStrategy = succeededStrategy,
            bounceError = if (bounceSucceeded) null else bounceErrors.joinToString("; ").ifEmpty { "bounce_failed" },
            bounceAttempts = bounceAttempts,
            stateBefore = stateBefore,
            stateAfter = latestState,
        )
    }

    fun getMainDisplayFocusAndImeState(): MainDisplayFocusAndImeState {
        ensureExempted()
        val wm = getWindowManagerService()
        val atm = getActivityTaskManagerService()
        val am = getActivityManagerService()
        return getMainDisplayFocusAndImeStateWithServices(
            wm = wm,
            atm = atm,
            am = am,
            imeSnapshotProvider = ::queryImeFocusSnapshot,
        )
    }

    internal fun getMainDisplayFocusAndImeStateWithServices(
        wm: Any?,
        atm: Any?,
        am: Any?,
        imeSnapshotProvider: () -> ImeFocusSnapshot? = { null },
    ): MainDisplayFocusAndImeState {
        val focusedDisplayId = getFocusedDisplayIdWithService(wm)
        val focusedRootTask = getFocusedRootTaskInfoWithServices(atm, am)
        val focusedWindowPkg = getFocusedWindowPackageWithService(wm)
        val imeSnapshot = runCatching { imeSnapshotProvider() }.getOrNull()
        return MainDisplayFocusAndImeState(
            focusedDisplayId = focusedDisplayId,
            focusedRootTaskId = focusedRootTask?.taskId,
            focusedRootTaskDisplayId = focusedRootTask?.displayId,
            focusedRootTaskPackage = focusedRootTask?.packageName,
            focusedWindowPackage = focusedWindowPkg,
            ime = imeSnapshot,
        )
    }

    internal fun getFocusedRootTaskInfoWithServices(atm: Any?, am: Any?): FocusedRootTaskRecord? {
        val services = listOfNotNull(atm, am)
        for (service in services) {
            for (methodName in listOf("getFocusedRootTaskInfo", "getFocusedStackInfo")) {
                val m = runCatching { service.javaClass.getMethod(methodName) }.getOrNull() ?: continue
                val info = runCatching { invokeUnwrapped(m, service, emptyArray()) }.getOrNull() ?: continue
                val record = extractFocusedRootTaskRecord(info)
                if (record != null) return record
            }
        }
        return null
    }

    private fun extractFocusedRootTaskRecord(info: Any): FocusedRootTaskRecord? {
        val taskId = runCatching {
            val f = info.javaClass.getField("taskId")
            f.getInt(info)
        }.getOrNull() ?: runCatching {
            val f = info.javaClass.getField("stackId")
            f.getInt(info)
        }.getOrNull() ?: return null

        val displayId = runCatching {
            val f = info.javaClass.getField("displayId")
            f.getInt(info)
        }.getOrNull() ?: runCatching {
            info.javaClass.getMethod("getDisplayId").invoke(info) as? Int
        }.getOrNull()

        val topActivity = runCatching {
            info.javaClass.getField("topActivity").get(info) as? ComponentName
        }.getOrNull()

        return FocusedRootTaskRecord(
            taskId = taskId,
            displayId = displayId,
            packageName = topActivity?.packageName,
        )
    }

    internal fun getFocusedWindowPackageWithService(wm: Any?): String? {
        if (wm == null) return null
        val m = runCatching { wm.javaClass.getMethod("getFocusedWindowPkg") }.getOrNull() ?: return null
        return runCatching { invokeUnwrapped(m, wm, emptyArray()) as? String }
            .getOrNull()
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
    }

    internal fun queryImeFocusSnapshot(): ImeFocusSnapshot? {
        val dumpText = dumpBinderService(Context.INPUT_METHOD_SERVICE) ?: return null
        return InputMethodDumpParser.parse(dumpText, currentUserId = resolveCurrentUserId())
    }

    internal fun dumpBinderService(
        serviceName: String,
        args: Array<String> = emptyArray(),
        timeoutMs: Long = BINDER_DUMP_TIMEOUT_MS,
    ): String? {
        val binder = getRawServiceBinder(serviceName) ?: return null
        val pipe = runCatching { ParcelFileDescriptor.createPipe() }.getOrNull() ?: return null
        val readFd = pipe[0]
        val writeFd = pipe[1]
        val out = java.io.ByteArrayOutputStream()
        val readerThread = Thread({
            runCatching {
                ParcelFileDescriptor.AutoCloseInputStream(readFd).use { input ->
                    val buf = ByteArray(4096)
                    var total = 0
                    while (total < BINDER_DUMP_MAX_BYTES) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        val toWrite = minOf(read, BINDER_DUMP_MAX_BYTES - total)
                        out.write(buf, 0, toWrite)
                        total += toWrite
                    }
                }
            }
        }, "muse-binder-dump-$serviceName").apply {
            isDaemon = true
            start()
        }

        try {
            binder.dump(writeFd.fileDescriptor, args)
        } catch (_: Throwable) {
            return null
        } finally {
            runCatching { writeFd.close() }
        }

        runCatching { readerThread.join(timeoutMs) }
        if (readerThread.isAlive) {
            runCatching { readFd.close() }
        }
        return runCatching { out.toString(Charsets.UTF_8.name()) }
            .getOrNull()
            ?.takeIf { it.isNotBlank() }
    }

    fun getFocusedDisplayId(): Int? {
        ensureExempted()
        return getFocusedDisplayIdWithService(getWindowManagerService())
    }

    internal fun getFocusedDisplayIdWithService(wm: Any?): Int? {
        if (wm == null) return null
        val m = runCatching { wm.javaClass.getMethod("getFocusedDisplayId") }.getOrNull() ?: return null
        return runCatching { invokeUnwrapped(m, wm, emptyArray()) as? Int }.getOrNull()
    }

    /**
     * 通过 IActivityTaskManager / IActivityManager 将目标任务切换至指定虚拟屏前台。
     */
    fun moveTaskToFront(taskId: Int, displayId: Int): Boolean {
        return moveTaskToFrontWithOptions(taskId, displayId, launchBehind = false).moved
    }

    fun moveTaskToFrontWithOptions(
        taskId: Int,
        displayId: Int,
        launchBehind: Boolean = false,
    ): MoveTaskToFrontOutcome {
        if (displayId <= DEFAULT_DISPLAY_ID || taskId <= 0) {
            return MoveTaskToFrontOutcome(moved = false, launchBehindRequested = launchBehind)
        }
        ensureExempted()

        var behindApplied = false
        var behindApi: String? = null
        var behindFallback = false
        var behindError: String? = null
        // launch_behind 模式下携带 MOVE_TASK_NO_USER_ACTION，防止主屏当前活动收到伪造的 onUserLeaveHint()
        val moveFlags = if (launchBehind) MOVE_TASK_NO_USER_ACTION else 0

        val primaryBundle = if (launchBehind) {
            try {
                @Suppress("DEPRECATION")
                val opts = ActivityOptions.makeTaskLaunchBehind().apply {
                    setLaunchDisplayId(displayId)
                }
                behindApplied = true
                behindApi = "ActivityOptions.makeTaskLaunchBehind+setLaunchDisplayId+NO_USER_ACTION"
                opts.toBundle()
            } catch (t: Throwable) {
                behindFallback = true
                behindError = "makeTaskLaunchBehind_failed:${t.javaClass.simpleName}:${t.message ?: "unknown"}"
                ActivityOptions.makeBasic().apply {
                    setLaunchDisplayId(displayId)
                }.toBundle()
            }
        } else {
            ActivityOptions.makeBasic().apply {
                setLaunchDisplayId(displayId)
            }.toBundle()
        }

        val primaryAttempt = invokeMoveTaskToFrontServices(taskId, primaryBundle, moveFlags)
        if (primaryAttempt != null) {
            return MoveTaskToFrontOutcome(
                moved = true,
                api = primaryAttempt,
                launchBehindRequested = launchBehind,
                launchBehindApplied = behindApplied,
                launchBehindApi = behindApi,
                launchBehindFallback = behindFallback,
                launchBehindError = behindError,
            )
        }

        if (launchBehind && behindApplied) {
            val fallbackBundle = ActivityOptions.makeBasic().apply {
                setLaunchDisplayId(displayId)
            }.toBundle()
            val fallbackAttempt = invokeMoveTaskToFrontServices(taskId, fallbackBundle, moveFlags)
            if (fallbackAttempt != null) {
                return MoveTaskToFrontOutcome(
                    moved = true,
                    api = fallbackAttempt,
                    launchBehindRequested = true,
                    launchBehindApplied = false,
                    launchBehindApi = behindApi,
                    launchBehindFallback = true,
                    launchBehindError = "moveTaskToFront_with_launch_behind_failed_fallback_basic",
                )
            }
        }

        return MoveTaskToFrontOutcome(
            moved = false,
            launchBehindRequested = launchBehind,
            launchBehindApplied = behindApplied,
            launchBehindApi = behindApi,
            launchBehindFallback = behindFallback,
            launchBehindError = behindError,
        )
    }

    private fun invokeMoveTaskToFrontServices(
        taskId: Int,
        optionsBundle: Bundle?,
        flags: Int = 0,
    ): String? {
        val atm = getActivityTaskManagerService()
        if (atm != null) {
            if (invokeMoveTaskToFront5Arg(atm, taskId, optionsBundle, flags)) return "IActivityTaskManager.moveTaskToFront(5)"
            if (invokeStartActivityFromRecents(atm, taskId, optionsBundle)) return "IActivityTaskManager.startActivityFromRecents"
        }

        val am = getActivityManagerService()
        if (am != null) {
            if (invokeMoveTaskToFront5Arg(am, taskId, optionsBundle, flags)) return "IActivityManager.moveTaskToFront(5)"
            if (invokeMoveTaskToFront3Arg(am, taskId, optionsBundle, flags)) return "IActivityManager.moveTaskToFront(3)"
            if (invokeStartActivityFromRecents(am, taskId, optionsBundle)) return "IActivityManager.startActivityFromRecents"
        }
        return null
    }

    private fun invokeMoveTaskToFront5Arg(
        service: Any,
        taskId: Int,
        optionsBundle: Bundle?,
        flags: Int = 0,
    ): Boolean {
        return runCatching {
            val iAppThreadClass = Class.forName("android.app.IApplicationThread")
            val method = service.javaClass.getMethod(
                "moveTaskToFront",
                iAppThreadClass,
                String::class.java,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                Bundle::class.java,
            )
            invokeUnwrapped(method, service, arrayOf(null, FakeContext.currentPackageName(), taskId, flags, optionsBundle))
            true
        }.getOrDefault(false)
    }

    private fun invokeMoveTaskToFront3Arg(
        service: Any,
        taskId: Int,
        optionsBundle: Bundle?,
        flags: Int = 0,
    ): Boolean {
        return runCatching {
            val method = service.javaClass.getMethod(
                "moveTaskToFront",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                Bundle::class.java,
            )
            invokeUnwrapped(method, service, arrayOf(taskId, flags, optionsBundle))
            true
        }.getOrDefault(false)
    }

    private fun invokeStartActivityFromRecents(
        service: Any,
        taskId: Int,
        optionsBundle: Bundle?,
    ): Boolean {
        return runCatching {
            val method = service.javaClass.getMethod(
                "startActivityFromRecents",
                Int::class.javaPrimitiveType,
                Bundle::class.java,
            )
            val result = invokeUnwrapped(method, service, arrayOf(taskId, optionsBundle)) as? Int
            result != null && result >= 0
        }.getOrDefault(false)
    }

    /**
     * 查询指定屏幕当前前台窗口的包名与 Activity 类名，用于虚拟屏截图前安全校验。
     */
    fun getDisplayForegroundWindow(displayId: Int): DisplayForegroundWindow? {
        ensureExempted()
        val tasksResult = queryRunningTasksForDisplay(displayId)
        val tasks = tasksResult.tasks
        if (tasks.isEmpty()) return null

        val displayTasks = if (tasksResult.filteredByDisplayId) {
            tasks
        } else {
            tasks.filter { task -> readTaskDisplayId(task) == displayId }
        }
        if (displayTasks.isEmpty()) return null

        val selected = displayTasks.firstOrNull { isTaskVisibleSafely(it) }
            ?: displayTasks.first()

        val component = selected.topActivity ?: selected.baseActivity
        return DisplayForegroundWindow(
            packageName = component?.packageName,
            activityClassName = component?.className,
        )
    }

    /**
     * 向指定虚拟屏注入触摸事件（MotionEvent.setDisplayId + InputManagerGlobal.injectInputEvent）。
     */
    fun injectMotionEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        x: Float,
        y: Float,
    ): Boolean {
        ensureExempted()
        val isUpOrCancel = action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL
        val pointerProps = arrayOf(
            MotionEvent.PointerProperties().apply {
                id = 0
                toolType = MotionEvent.TOOL_TYPE_FINGER
            },
        )
        val pointerCoords = arrayOf(
            MotionEvent.PointerCoords().apply {
                this.x = x
                this.y = y
                pressure = if (isUpOrCancel) 0f else 1.0f
                size = 1.0f
            },
        )
        val event = MotionEvent.obtain(
            downTimeMs,
            eventTimeMs,
            action,
            1,
            pointerProps,
            pointerCoords,
            0,
            0,
            1.0f,
            1.0f,
            0,
            0,
            InputDevice.SOURCE_TOUCHSCREEN,
            0,
        )
        return try {
            setInputEventDisplayId(event, displayId)
            injectInputEvent(event)
        } finally {
            event.recycle()
        }
    }

    /**
     * 向指定虚拟屏注入按键事件（KeyEvent.setDisplayId + InputManagerGlobal.injectInputEvent）。
     */
    fun injectKeyEvent(
        displayId: Int,
        action: Int,
        downTimeMs: Long,
        eventTimeMs: Long,
        keyCode: Int,
    ): Boolean {
        ensureExempted()
        val event = KeyEvent(
            downTimeMs,
            eventTimeMs,
            action,
            keyCode,
            0,
            0,
            KeyCharacterMap.VIRTUAL_KEYBOARD,
            0,
            KeyEvent.FLAG_FROM_SYSTEM,
            InputDevice.SOURCE_KEYBOARD,
        )
        setInputEventDisplayId(event, displayId)
        return injectInputEvent(event)
    }

    /**
     * 专供 `device.wake` 动作使用的幂等息屏唤醒按键注入：
     * 硬编码仅允许注入 `KeyEvent.KEYCODE_WAKEUP` (224)，绝不接受任意 keyCode 或 `KEYCODE_POWER`，
     * 且不放宽 `setInputEventDisplayId` 的虚拟屏隔离约束。
     */
    fun injectWakeupKeyEvent(
        downTimeMs: Long,
        eventTimeMs: Long = downTimeMs,
    ): Boolean {
        ensureExempted()
        val downEvent = KeyEvent(
            downTimeMs,
            downTimeMs,
            KeyEvent.ACTION_DOWN,
            KeyEvent.KEYCODE_WAKEUP,
            0,
            0,
            KeyCharacterMap.VIRTUAL_KEYBOARD,
            0,
            KeyEvent.FLAG_FROM_SYSTEM,
            InputDevice.SOURCE_KEYBOARD,
        )
        if (!injectInputEvent(downEvent)) {
            return false
        }
        val upTimeMs = maxOf(eventTimeMs, downTimeMs + 10L)
        val upEvent = KeyEvent(
            downTimeMs,
            upTimeMs,
            KeyEvent.ACTION_UP,
            KeyEvent.KEYCODE_WAKEUP,
            0,
            0,
            KeyCharacterMap.VIRTUAL_KEYBOARD,
            0,
            KeyEvent.FLAG_FROM_SYSTEM,
            InputDevice.SOURCE_KEYBOARD,
        )
        return injectInputEvent(upEvent)
    }

    internal fun setInputEventDisplayId(event: InputEvent, displayId: Int) {
        if (displayId <= DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止向主屏或无效 displayId=$displayId 注入输入事件")
        }
        val method = gestureReflectionCache.getOrResolveMethod(InputEvent::class.java, "setDisplayId") {
            runCatching {
                InputEvent::class.java.getMethod("setDisplayId", Int::class.javaPrimitiveType)
            }.getOrElse {
                event.javaClass.getMethod("setDisplayId", Int::class.javaPrimitiveType)
            }
        }
        invokeUnwrapped(method, event, arrayOf(displayId))
    }

    private fun injectInputEvent(event: InputEvent, mode: Int = INJECT_INPUT_EVENT_MODE_ASYNC): Boolean {
        val manager = getInputManagerInstance()
            ?: throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 无法获取 InputManagerGlobal/InputManager 实例")
        val method = gestureReflectionCache.getOrResolveMethod(manager.javaClass, "injectInputEvent") {
            runCatching {
                manager.javaClass.getMethod("injectInputEvent", InputEvent::class.java, Int::class.javaPrimitiveType)
            }.getOrElse {
                manager.javaClass.getDeclaredMethod("injectInputEvent", InputEvent::class.java, Int::class.javaPrimitiveType)
                    .apply { isAccessible = true }
            }
        }
        return (invokeUnwrapped(method, manager, arrayOf(event, mode)) as? Boolean) ?: false
    }

    private fun getInputManagerInstance(): Any? {
        cachedInputManagerInstance?.let { return it }
        return synchronized(inputManagerCacheLock) {
            cachedInputManagerInstance?.let { return@synchronized it }
            val instance = resolveInputManagerInstanceUncached()
            if (instance != null) {
                cachedInputManagerInstance = instance
            }
            instance
        }
    }

    private fun resolveInputManagerInstanceUncached(): Any? {
        val global = runCatching {
            val cls = Class.forName("android.hardware.input.InputManagerGlobal")
            val m = gestureReflectionCache.getOrResolveMethod(cls, "getInstance") {
                cls.getMethod("getInstance")
            }
            m.invoke(null)
        }.getOrNull()
        if (global != null) return global

        return runCatching {
            val cls = Class.forName("android.hardware.input.InputManager")
            val m = gestureReflectionCache.getOrResolveMethod(cls, "getInstance") {
                cls.getMethod("getInstance")
            }
            m.invoke(null)
        }.getOrNull()
    }

    /**
     * 通过 IActivityTaskManager / IActivityManager 的 startActivityAsUser 以 uid 感知身份启动应用，
     * 携带 ActivityOptions.setLaunchDisplayId 与 FLAG_ACTIVITY_NEW_TASK。
     */
    fun startActivityAsShell(
        intent: Intent,
        optionsBundle: Bundle,
        userId: Int = resolveCurrentUserId(),
        callingPackageName: String = FakeContext.currentPackageName(),
    ): Int {
        return startActivityAsShellWithApi(intent, optionsBundle, userId, callingPackageName).first
    }

    fun startActivityAsShellWithApi(
        intent: Intent,
        optionsBundle: Bundle,
        userId: Int = resolveCurrentUserId(),
        callingPackageName: String = FakeContext.currentPackageName(),
    ): Pair<Int, String> {
        ensureExempted()
        val atm = getActivityTaskManagerService()
        if (atm != null) {
            invokeStartActivityAsUser(atm, intent, optionsBundle, userId, callingPackageName)?.let {
                return it to "IActivityTaskManager.startActivityAsUser"
            }
        }
        val am = getActivityManagerService()
            ?: throw IllegalStateException("无法获取 IActivityTaskManager 或 IActivityManager 系统服务")
        val res = invokeStartActivityAsUser(am, intent, optionsBundle, userId, callingPackageName)
            ?: throw IllegalStateException("无法匹配 startActivityAsUser 隐藏 API 签名")
        return res to "IActivityManager.startActivityAsUser"
    }

    private fun invokeStartActivityAsUser(
        service: Any,
        intent: Intent,
        optionsBundle: Bundle,
        userId: Int,
        callingPackageName: String,
    ): Int? {
        val iAppThreadClass = Class.forName("android.app.IApplicationThread")
        val profilerInfoClass = Class.forName("android.app.ProfilerInfo")
        val serviceClass = service.javaClass

        // Android 11+ (API 30+): 含 callingFeatureId 参数（12 个参数）
        val methodWithFeature = runCatching {
            serviceClass.getMethod(
                "startActivityAsUser",
                iAppThreadClass,
                String::class.java,
                String::class.java,
                Intent::class.java,
                String::class.java,
                IBinder::class.java,
                String::class.java,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                profilerInfoClass,
                Bundle::class.java,
                Int::class.javaPrimitiveType,
            )
        }.getOrNull()

        if (methodWithFeature != null) {
            return invokeUnwrapped(methodWithFeature, service, arrayOf(
                null,
                callingPackageName,
                null,
                intent,
                intent.type,
                null,
                null,
                0,
                0,
                null,
                optionsBundle,
                userId,
            )) as Int
        }

        // Android 10 (API 29): 无 callingFeatureId 参数（11 个参数）
        val methodLegacy = runCatching {
            serviceClass.getMethod(
                "startActivityAsUser",
                iAppThreadClass,
                String::class.java,
                Intent::class.java,
                String::class.java,
                IBinder::class.java,
                String::class.java,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                profilerInfoClass,
                Bundle::class.java,
                Int::class.javaPrimitiveType,
            )
        }.getOrNull()

        if (methodLegacy != null) {
            return invokeUnwrapped(methodLegacy, service, arrayOf(
                null,
                callingPackageName,
                intent,
                intent.type,
                null,
                null,
                0,
                0,
                null,
                optionsBundle,
                userId,
            )) as Int
        }

        return null
    }

    private data class TaskQueryResult(
        val tasks: List<ActivityManager.RunningTaskInfo>,
        val filteredByDisplayId: Boolean,
    )

    @Suppress("UNCHECKED_CAST")
    private fun queryRunningTasksForDisplay(
        displayId: Int,
        maxNum: Int = DEFAULT_TASK_QUERY_LIMIT,
    ): TaskQueryResult {
        val atm = getActivityTaskManagerService()
        if (atm != null) {
            // Android 13+ (API 33+): getTasks(maxNum, filterOnlyVisibleRecents, keepIntentExtra, displayId)
            val m4 = runCatching {
                atm.javaClass.getMethod(
                    "getTasks",
                    Int::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                    Int::class.javaPrimitiveType,
                )
            }.getOrNull()
            if (m4 != null) {
                val res = runCatching {
                    m4.invoke(atm, maxNum, false, false, displayId) as? List<ActivityManager.RunningTaskInfo>
                }.getOrNull()
                if (res != null) {
                    return TaskQueryResult(res, filteredByDisplayId = true)
                }
            }

            // Android 12 (API 31-32): getTasks(maxNum, filterOnlyVisibleRecents, keepIntentExtra)
            val m3 = runCatching {
                atm.javaClass.getMethod(
                    "getTasks",
                    Int::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                    Boolean::class.javaPrimitiveType,
                )
            }.getOrNull()
            if (m3 != null) {
                val res = runCatching {
                    m3.invoke(atm, maxNum, false, false) as? List<ActivityManager.RunningTaskInfo>
                }.getOrNull()
                if (res != null) {
                    return TaskQueryResult(res, filteredByDisplayId = false)
                }
            }

            // Android 10-11 (API 29-30): getTasks(maxNum)
            val m1 = runCatching {
                atm.javaClass.getMethod("getTasks", Int::class.javaPrimitiveType)
            }.getOrNull()
            if (m1 != null) {
                val res = runCatching {
                    m1.invoke(atm, maxNum) as? List<ActivityManager.RunningTaskInfo>
                }.getOrNull()
                if (res != null) {
                    return TaskQueryResult(res, filteredByDisplayId = false)
                }
            }
        }

        val am = getActivityManagerService()
        if (am != null) {
            val res = runCatching {
                val m = am.javaClass.getMethod("getTasks", Int::class.javaPrimitiveType)
                m.invoke(am, maxNum) as? List<ActivityManager.RunningTaskInfo>
            }.getOrNull()
            if (res != null) {
                return TaskQueryResult(res, filteredByDisplayId = false)
            }
        }

        return TaskQueryResult(emptyList(), filteredByDisplayId = false)
    }

    private fun readTaskId(task: ActivityManager.RunningTaskInfo): Int {
        if (task.taskId > 0) return task.taskId
        @Suppress("DEPRECATION")
        return task.id
    }

    private fun readRealActivity(task: ActivityManager.RunningTaskInfo): ComponentName? {
        return runCatching {
            val field = task.javaClass.getField("realActivity")
            field.get(task) as? ComponentName
        }.getOrNull()
    }

    private fun readTaskDisplayId(task: ActivityManager.RunningTaskInfo): Int {
        return readTaskDisplayIdOrNull(task) ?: DEFAULT_DISPLAY_ID
    }

    private fun readTaskDisplayIdOrNull(task: ActivityManager.RunningTaskInfo): Int? {
        val fromMethod = runCatching {
            val m = task.javaClass.getMethod("getDisplayId")
            m.invoke(task) as? Int
        }.getOrNull()
        if (fromMethod != null) return fromMethod

        val fromField = runCatching {
            val field = task.javaClass.getField("displayId")
            field.isAccessible = true
            field.getInt(task)
        }.getOrNull()
        if (fromField != null) return fromField

        return runCatching {
            var cls: Class<*>? = task.javaClass
            while (cls != null) {
                val f = runCatching { cls!!.getDeclaredField("displayId") }.getOrNull()
                if (f != null) {
                    f.isAccessible = true
                    return@runCatching f.getInt(task)
                }
                cls = cls.superclass
            }
            null
        }.getOrNull()
    }

    private fun readTaskVisibleOrNull(task: ActivityManager.RunningTaskInfo): Boolean? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        val fromMethod = runCatching {
            val m = task.javaClass.getMethod("isVisible")
            m.invoke(task) as? Boolean
        }.getOrNull()
        if (fromMethod != null) return fromMethod

        return runCatching {
            var cls: Class<*>? = task.javaClass
            while (cls != null) {
                val f = runCatching { cls!!.getDeclaredField("isVisible") }.getOrNull()
                if (f != null) {
                    f.isAccessible = true
                    return@runCatching f.getBoolean(task)
                }
                cls = cls.superclass
            }
            null
        }.getOrNull()
    }

    private fun isTaskVisibleSafely(task: ActivityManager.RunningTaskInfo): Boolean {
        return readTaskVisibleOrNull(task) ?: true
    }

    private fun getWindowManagerService(): Any? {
        return runCatching {
            val wmGlobalClass = Class.forName("android.view.WindowManagerGlobal")
            wmGlobalClass.getMethod("getWindowManagerService").invoke(null)
        }.getOrNull() ?: getSystemServiceStub(Context.WINDOW_SERVICE, "android.view.IWindowManager")
    }

    private fun getActivityTaskManagerService(): Any? {
        return runCatching {
            val atmClass = Class.forName("android.app.ActivityTaskManager")
            atmClass.getMethod("getService").invoke(null)
        }.getOrNull() ?: getSystemServiceStub("activity_task", "android.app.IActivityTaskManager")
    }

    private fun getActivityManagerService(): Any? {
        return runCatching {
            ActivityManager::class.java.getMethod("getService").invoke(null)
        }.getOrNull() ?: getSystemServiceStub("activity", "android.app.IActivityManager")
    }

    private fun getPowerManagerService(): Any? {
        return getSystemServiceStub(Context.POWER_SERVICE, "android.os.IPowerManager")
    }

    internal fun getAppOpsService(): Any? {
        ensureExempted()
        return getSystemServiceStub(Context.APP_OPS_SERVICE, "com.android.internal.app.IAppOpsService")
    }

    private fun getRawServiceBinder(serviceName: String): IBinder? {
        return runCatching {
            val smClass = Class.forName("android.os.ServiceManager")
            smClass.getMethod("getService", String::class.java)
                .invoke(null, serviceName) as? IBinder
        }.getOrNull()
    }

    private fun getSystemServiceStub(serviceName: String, interfaceName: String): Any? {
        return runCatching {
            val binder = getRawServiceBinder(serviceName) ?: return null
            val stubClass = Class.forName("$interfaceName\$Stub")
            stubClass.getMethod("asInterface", IBinder::class.java).invoke(null, binder)
        }.getOrNull()
    }

    private fun resolveCurrentUserId(): Int {
        return runCatching {
            ActivityManager::class.java.getMethod("getCurrentUser").invoke(null) as? Int
        }.getOrNull() ?: 0
    }

    private val gestureReflectionCache = ReflectionMemberCache()
    private val inputManagerCacheLock = Any()

    @Volatile
    private var cachedInputManagerInstance: Any? = null

    internal fun invokeUnwrappedPublic(
        method: java.lang.reflect.Method,
        target: Any,
        args: Array<Any?>,
    ): Any? = invokeUnwrapped(method, target, args)

    private fun invokeUnwrapped(
        method: java.lang.reflect.Method,
        target: Any,
        args: Array<Any?>,
    ): Any? {
        return try {
            method.invoke(target, *args)
        } catch (e: InvocationTargetException) {
            throw (e.targetException ?: e)
        }
    }
}

/**
 * 线程安全的反射 Method / Field 缓存，避免高频手势注入路径重复执行反射查找。
 */
internal class ReflectionMemberCache {
    private data class CacheKey(
        val ownerClass: Class<*>,
        val memberKey: String,
    )

    private val methodCache = ConcurrentHashMap<CacheKey, Method>()
    private val fieldCache = ConcurrentHashMap<CacheKey, Field>()
    private val resolveLock = Any()

    fun getOrResolveMethod(
        ownerClass: Class<*>,
        memberKey: String,
        resolver: () -> Method,
    ): Method {
        val key = CacheKey(ownerClass, memberKey)
        methodCache[key]?.let { return it }
        return synchronized(resolveLock) {
            methodCache[key]?.let { return@synchronized it }
            resolver().also { resolved ->
                methodCache[key] = resolved
            }
        }
    }

    fun getOrResolveField(
        ownerClass: Class<*>,
        memberKey: String,
        resolver: () -> Field,
    ): Field {
        val key = CacheKey(ownerClass, memberKey)
        fieldCache[key]?.let { return it }
        return synchronized(resolveLock) {
            fieldCache[key]?.let { return@synchronized it }
            resolver().also { resolved ->
                fieldCache[key] = resolved
            }
        }
    }

    fun methodCacheSize(): Int = methodCache.size
    fun fieldCacheSize(): Int = fieldCache.size
}
