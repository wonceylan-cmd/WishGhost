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
import android.view.InputDevice
import android.view.InputEvent
import android.view.KeyCharacterMap
import android.view.KeyEvent
import android.view.MotionEvent
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.lsposed.hiddenapibypass.HiddenApiBypass
import java.lang.reflect.InvocationTargetException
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
    private const val DEFAULT_TASK_QUERY_LIMIT = 50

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
    )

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

    // AOSP android.hardware.display.DisplayManager 中的公开与 @hide 标志位常量值
    internal const val FLAG_PUBLIC = 1
    internal const val FLAG_OWN_CONTENT_ONLY = 1 shl 3
    internal const val FLAG_SUPPORTS_TOUCH = 1 shl 6
    internal const val FLAG_DESTROY_CONTENT_ON_REMOVAL = 1 shl 8
    internal const val FLAG_TRUSTED = 1 shl 10
    internal const val FLAG_OWN_DISPLAY_GROUP = 1 shl 11
    internal const val FLAG_ALWAYS_UNLOCKED = 1 shl 12
    internal const val FLAG_OWN_FOCUS = 1 shl 14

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
     * 组合虚拟屏标志位：
     * PUBLIC | OWN_CONTENT_ONLY | TRUSTED | OWN_DISPLAY_GROUP | [可选 OWN_FOCUS] |
     * ALWAYS_UNLOCKED | SUPPORTS_TOUCH | DESTROY_CONTENT_ON_REMOVAL
     */
    fun computeVirtualDisplayFlags(
        ownFocus: Boolean = true,
        flagResolver: (fieldName: String, fallbackValue: Int) -> Int = ::resolveDisplayManagerFlag,
    ): Int {
        ensureExempted()
        var flags = 0
        for ((fieldName, fallback) in FLAG_SPECS) {
            if (!ownFocus && fieldName == "VIRTUAL_DISPLAY_FLAG_OWN_FOCUS") {
                continue
            }
            flags = flags or flagResolver(fieldName, fallback)
        }
        return flags
    }

    internal fun resolveDisplayManagerFlag(fieldName: String, fallbackValue: Int): Int {
        return runCatching {
            DisplayManager::class.java.getField(fieldName).getInt(null)
        }.getOrDefault(fallbackValue)
    }

    /**
     * 将虚拟屏 IME 策略设为 DISPLAY_IME_POLICY_HIDE (2)，彻底禁止虚拟屏聚焦时输入法在主屏或虚拟屏弹出；
     * 仅当目标 ROM 明确拒绝 HIDE(2)（例如 IllegalArgumentException）时，才尝试降级到 DISPLAY_IME_POLICY_LOCAL (0)。
     * 成功、降级、失败与异常详情均结构化返回并进入日志/诊断字段，绝不静默吞掉。
     * 注：display.input 走无障碍 ACTION_SET_TEXT（失败回退剪贴板粘贴），不依赖软键盘。
     */
    fun setDisplayImePolicyForVirtualDisplay(displayId: Int): DisplayImePolicyOutcome {
        if (displayId <= DEFAULT_DISPLAY_ID) {
            return DisplayImePolicyOutcome(
                applied = false,
                degraded = true,
                error = "invalid_display_id:$displayId",
            )
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return DisplayImePolicyOutcome(
                applied = false,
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
                degraded = true,
                error = "getWindowManagerService_failed:${unwrapped.javaClass.simpleName}:${unwrapped.message ?: "unknown"}",
            )
        }
        return setDisplayImePolicyWithService(
            displayId = displayId,
            wm = wm,
            sdkInt = Build.VERSION.SDK_INT,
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
        policyFieldResolver: (fieldName: String, fallbackValue: Int) -> Int = { _, fallback -> fallback },
    ): DisplayImePolicyOutcome {
        if (displayId <= DEFAULT_DISPLAY_ID) {
            return DisplayImePolicyOutcome(
                applied = false,
                degraded = true,
                error = "invalid_display_id:$displayId",
            )
        }
        if (sdkInt < Build.VERSION_CODES.R) {
            return DisplayImePolicyOutcome(
                applied = false,
                degraded = true,
                error = "sdk_below_r:$sdkInt",
            )
        }
        if (wm == null) {
            return DisplayImePolicyOutcome(
                applied = false,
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
                degraded = true,
                error = "setDisplayImePolicy_method_unavailable:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
            )
        }

        val hidePolicy = policyFieldResolver("DISPLAY_IME_POLICY_HIDE", DISPLAY_IME_POLICY_HIDE)
        val primaryErr = try {
            invokeUnwrapped(method, wm, arrayOf(displayId, hidePolicy))
            null
        } catch (t: Throwable) {
            t
        }
        if (primaryErr == null) {
            return DisplayImePolicyOutcome(
                applied = true,
                policy = hidePolicy,
                policyName = "HIDE",
                degraded = false,
                fallbackApplied = false,
                api = "IWindowManager.setDisplayImePolicy(HIDE)",
            )
        }

        val primaryReason = "${primaryErr.javaClass.simpleName}:${primaryErr.message ?: "unknown"}"
        if (primaryErr is IllegalArgumentException) {
            val localPolicy = policyFieldResolver("DISPLAY_IME_POLICY_LOCAL", DISPLAY_IME_POLICY_LOCAL)
            val fallbackErr = try {
                invokeUnwrapped(method, wm, arrayOf(displayId, localPolicy))
                null
            } catch (t: Throwable) {
                t
            }
            if (fallbackErr == null) {
                return DisplayImePolicyOutcome(
                    applied = true,
                    policy = localPolicy,
                    policyName = "LOCAL",
                    degraded = true,
                    fallbackApplied = true,
                    api = "IWindowManager.setDisplayImePolicy(LOCAL)",
                    error = "hide_rejected($primaryReason); fallback_to_local_ok",
                )
            }
            val fallbackReason = "${fallbackErr.javaClass.simpleName}:${fallbackErr.message ?: "unknown"}"
            return DisplayImePolicyOutcome(
                applied = false,
                degraded = true,
                fallbackApplied = false,
                api = "IWindowManager.setDisplayImePolicy",
                error = "hide_failed($primaryReason); local_fallback_failed($fallbackReason)",
            )
        }

        return DisplayImePolicyOutcome(
            applied = false,
            degraded = true,
            fallbackApplied = false,
            api = "IWindowManager.setDisplayImePolicy",
            error = "hide_failed($primaryReason)",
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
        return wakeUpVirtualDisplayWithServices(
            ipm = ipm,
            pm = pm,
            displayId = displayId,
            uptimeMs = uptimeMs,
        )
    }

    internal fun wakeUpVirtualDisplayWithServices(
        ipm: Any?,
        pm: Any?,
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
        val errors = mutableListOf<String>()

        if (ipm != null) {
            invokeIPowerManagerWakeUpWithDisplayId(ipm, uptimeMs, displayId, errors)?.let { return it }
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
                    arrayOf(uptimeMs, WAKE_REASON_APPLICATION, WAKE_DETAILS_TAG, FakeContext.PACKAGE_NAME, displayId),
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
     * 尝试恢复主屏 Display 0 焦点（供 display.launch focus_mode="restore_main_focus"/"launch_behind_restore" 调用）。
     *
     * 依次评估：
     * 1. IWindowManager.setFocusedDisplay(0)
     * 2. IActivityTaskManager.setFocusedDisplay(0)
     * 3. IActivityTaskManager.setFocusedRootTask(d0TaskId)
     * 4. IActivityTaskManager.setFocusedTask(d0TaskId)
     * 5. IActivityManager.setFocusedTask(d0TaskId)
     * 6. IActivityTaskManager.moveTaskToFront(d0TaskId, displayId=0)（仅操作已有 taskId，不触发 startActivityFromRecents，避免误拉新任务）
     * 7. IActivityManager.moveTaskToFront(d0TaskId, displayId=0)
     *
     * 任一方法抛出异常或不可用均记录至 attempts 后继续尝试后续方法，绝不因为前一个失败就放弃后面的；
     * 若全部失败则显式返回 restored=false, degraded=true，不抛异常、不阻断 launch。
     */
    fun restoreMainDisplayFocus(
        display0TaskId: Int?,
        display0Package: String?,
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
    ): FocusRestoreOutcome {
        val focusedBefore = runCatching { focusedDisplayProbe?.invoke() }.getOrNull()
        val attempts = mutableListOf<FocusRestoreAttempt>()
        val validTaskId = display0TaskId?.takeIf { it > 0 }

        fun probeAfter(): Int? = runCatching { focusedDisplayProbe?.invoke() }.getOrNull()

        fun evaluateAttemptResult(
            apiName: String,
            callErr: Throwable?,
        ): Boolean {
            if (callErr != null) {
                attempts += FocusRestoreAttempt(
                    api = apiName,
                    ok = false,
                    error = "${callErr.javaClass.simpleName}:${callErr.message ?: "unknown"}",
                )
                return false
            }
            val after = probeAfter()
            if (after != null && after != DEFAULT_DISPLAY_ID) {
                attempts += FocusRestoreAttempt(
                    api = apiName,
                    ok = false,
                    error = "focused_display_remained_$after",
                    focusedDisplayIdAfter = after,
                )
                return false
            }
            attempts += FocusRestoreAttempt(
                api = apiName,
                ok = true,
                focusedDisplayIdAfter = after,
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
                return evaluateAttemptResult(apiName, err)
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
                return evaluateAttemptResult("$svcName.setFocusedDisplay(0,true)", err)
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
            return evaluateAttemptResult(apiName, err)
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
                    invokeUnwrapped(m5, service, arrayOf(null, FakeContext.PACKAGE_NAME, validTaskId, 0, bundle))
                }.exceptionOrNull()
                if (evaluateAttemptResult("$baseApi(5,task=$validTaskId,d0)", err)) {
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
                    invokeUnwrapped(m3, service, arrayOf(validTaskId, 0, bundle))
                }.exceptionOrNull()
                return evaluateAttemptResult("$baseApi(3,task=$validTaskId,d0)", err)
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
            )
        }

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
            focusedDisplayIdAfter = probeAfter(),
            attempts = attempts,
        )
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

        val primaryBundle = if (launchBehind) {
            try {
                @Suppress("DEPRECATION")
                val opts = ActivityOptions.makeTaskLaunchBehind().apply {
                    setLaunchDisplayId(displayId)
                }
                behindApplied = true
                behindApi = "ActivityOptions.makeTaskLaunchBehind+setLaunchDisplayId"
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

        val primaryAttempt = invokeMoveTaskToFrontServices(taskId, primaryBundle)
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
            val fallbackAttempt = invokeMoveTaskToFrontServices(taskId, fallbackBundle)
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
    ): String? {
        val atm = getActivityTaskManagerService()
        if (atm != null) {
            if (invokeMoveTaskToFront5Arg(atm, taskId, optionsBundle)) return "IActivityTaskManager.moveTaskToFront(5)"
            if (invokeStartActivityFromRecents(atm, taskId, optionsBundle)) return "IActivityTaskManager.startActivityFromRecents"
        }

        val am = getActivityManagerService()
        if (am != null) {
            if (invokeMoveTaskToFront5Arg(am, taskId, optionsBundle)) return "IActivityManager.moveTaskToFront(5)"
            if (invokeMoveTaskToFront3Arg(am, taskId, optionsBundle)) return "IActivityManager.moveTaskToFront(3)"
            if (invokeStartActivityFromRecents(am, taskId, optionsBundle)) return "IActivityManager.startActivityFromRecents"
        }
        return null
    }

    private fun invokeMoveTaskToFront5Arg(
        service: Any,
        taskId: Int,
        optionsBundle: Bundle?,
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
            invokeUnwrapped(method, service, arrayOf(null, FakeContext.PACKAGE_NAME, taskId, 0, optionsBundle))
            true
        }.getOrDefault(false)
    }

    private fun invokeMoveTaskToFront3Arg(
        service: Any,
        taskId: Int,
        optionsBundle: Bundle?,
    ): Boolean {
        return runCatching {
            val method = service.javaClass.getMethod(
                "moveTaskToFront",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                Bundle::class.java,
            )
            invokeUnwrapped(method, service, arrayOf(taskId, 0, optionsBundle))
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

    internal fun setInputEventDisplayId(event: InputEvent, displayId: Int) {
        if (displayId <= DEFAULT_DISPLAY_ID) {
            throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止向主屏或无效 displayId=$displayId 注入输入事件")
        }
        val method = runCatching {
            InputEvent::class.java.getMethod("setDisplayId", Int::class.javaPrimitiveType)
        }.getOrElse {
            event.javaClass.getMethod("setDisplayId", Int::class.javaPrimitiveType)
        }
        invokeUnwrapped(method, event, arrayOf(displayId))
    }

    private fun injectInputEvent(event: InputEvent, mode: Int = INJECT_INPUT_EVENT_MODE_ASYNC): Boolean {
        val manager = getInputManagerInstance()
            ?: throw IllegalStateException("${ErrorCodes.ERR_ACTION_FAILED}: 无法获取 InputManagerGlobal/InputManager 实例")
        val method = runCatching {
            manager.javaClass.getMethod("injectInputEvent", InputEvent::class.java, Int::class.javaPrimitiveType)
        }.getOrElse {
            manager.javaClass.getDeclaredMethod("injectInputEvent", InputEvent::class.java, Int::class.javaPrimitiveType)
                .apply { isAccessible = true }
        }
        return (invokeUnwrapped(method, manager, arrayOf(event, mode)) as? Boolean) ?: false
    }

    private fun getInputManagerInstance(): Any? {
        val global = runCatching {
            val cls = Class.forName("android.hardware.input.InputManagerGlobal")
            cls.getMethod("getInstance").invoke(null)
        }.getOrNull()
        if (global != null) return global

        return runCatching {
            val cls = Class.forName("android.hardware.input.InputManager")
            cls.getMethod("getInstance").invoke(null)
        }.getOrNull()
    }

    /**
     * 通过 IActivityTaskManager / IActivityManager 的 startActivityAsUser 以 com.android.shell 身份启动应用，
     * 携带 ActivityOptions.setLaunchDisplayId 与 FLAG_ACTIVITY_NEW_TASK。
     */
    fun startActivityAsShell(
        intent: Intent,
        optionsBundle: Bundle,
        userId: Int = resolveCurrentUserId(),
    ): Int {
        return startActivityAsShellWithApi(intent, optionsBundle, userId).first
    }

    fun startActivityAsShellWithApi(
        intent: Intent,
        optionsBundle: Bundle,
        userId: Int = resolveCurrentUserId(),
    ): Pair<Int, String> {
        ensureExempted()
        val atm = getActivityTaskManagerService()
        if (atm != null) {
            invokeStartActivityAsUser(atm, intent, optionsBundle, userId)?.let {
                return it to "IActivityTaskManager.startActivityAsUser"
            }
        }
        val am = getActivityManagerService()
            ?: throw IllegalStateException("无法获取 IActivityTaskManager 或 IActivityManager 系统服务")
        val res = invokeStartActivityAsUser(am, intent, optionsBundle, userId)
            ?: throw IllegalStateException("无法匹配 startActivityAsUser 隐藏 API 签名")
        return res to "IActivityManager.startActivityAsUser"
    }

    private fun invokeStartActivityAsUser(
        service: Any,
        intent: Intent,
        optionsBundle: Bundle,
        userId: Int,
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
                FakeContext.PACKAGE_NAME,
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
                FakeContext.PACKAGE_NAME,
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

    private fun getSystemServiceStub(serviceName: String, interfaceName: String): Any? {
        return runCatching {
            val smClass = Class.forName("android.os.ServiceManager")
            val binder = smClass.getMethod("getService", String::class.java)
                .invoke(null, serviceName) as? IBinder ?: return null
            val stubClass = Class.forName("$interfaceName\$Stub")
            stubClass.getMethod("asInterface", IBinder::class.java).invoke(null, binder)
        }.getOrNull()
    }

    private fun resolveCurrentUserId(): Int {
        return runCatching {
            ActivityManager::class.java.getMethod("getCurrentUser").invoke(null) as? Int
        }.getOrNull() ?: 0
    }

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
