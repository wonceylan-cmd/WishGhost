package io.github.wonceylan.wishghost.mirror

import android.content.Context
import android.content.SharedPreferences
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * 围观镜像开关运行阶段（纯 JVM 模型）。
 */
enum class MirrorRuntimePhase(val displayNameZh: String) {
    OFF("已关闭"),
    WAITING_FOR_DISPLAY("等待虚拟副屏创建"),
    RUNNING("正在镜像"),
    PAUSED("已暂停"),
    ERROR("启动异常"),
}

/**
 * 围观镜像开关与运行态快照（UI、通知栏、持久化共用）。
 */
data class MirrorSwitchState(
    val enabled: Boolean = false,
    val autoOffMinutes: Int = MirrorSwitchPolicy.DEFAULT_AUTO_OFF_MINUTES,
    val enabledAtMs: Long? = null,
    val autoOffDeadlineMs: Long? = null,
    val runtimePhase: MirrorRuntimePhase = MirrorRuntimePhase.OFF,
    val activeDisplayId: Int? = null,
    val lastReason: String? = null,
    val lastError: String? = null,
    val overlayEnabled: Boolean = MirrorSwitchPolicy.DEFAULT_OVERLAY_ENABLED,
    val relayPushEnabled: Boolean = MirrorSwitchPolicy.DEFAULT_RELAY_PUSH_ENABLED,
    val overlayPermissionGranted: Boolean? = null,
    val overlayRenderMode: MirrorOverlayRenderMode = MirrorOverlayRenderMode.NONE,
) {
    val isActive: Boolean
        get() = enabled && runtimePhase != MirrorRuntimePhase.OFF
}

/**
 * 围观镜像常驻通知展示模型（与 Android NotificationCompat 解耦，便于 JVM 单测）。
 */
data class MirrorNotificationSpec(
    val title: String,
    val contentText: String,
    val bigText: String,
    val actionLabel: String,
    val isOngoing: Boolean = true,
    val isOnlyAlertOnce: Boolean = true,
)

/**
 * 围观镜像审计回调（与 SqliteAuditLogStore 解耦，便于 JVM 单测）。
 */
typealias MirrorAuditLogger = (
    action: String,
    resultCode: String,
    localRequiresApproval: Boolean,
    summary: String,
) -> Unit

/**
 * 围观镜像策略与纯逻辑工具（默认关、仅本地拨动、默认 30 分钟自动关、15/30/60/永不 预设）。
 */
object MirrorSwitchPolicy {
    const val DEFAULT_AUTO_OFF_MINUTES = 30
    const val DEFAULT_OVERLAY_ENABLED = true
    const val DEFAULT_RELAY_PUSH_ENABLED = false
    const val AUTO_OFF_NEVER_MINUTES = MirrorEncoderConfig.AUTO_OFF_NEVER_MINUTES
    const val AUTO_OFF_NEVER_LABEL_ZH = "永不自动关（需手动关闭）"
    val ALLOWED_AUTO_OFF_MINUTES: List<Int> = MirrorEncoderConfig.AUTO_OFF_TIMEOUT_PRESETS_MINUTES

    const val STOP_REASON_MANUAL = "manual"
    const val STOP_REASON_NOTIFICATION = "notification_manual"
    const val STOP_REASON_OVERLAY_CLOSE = "overlay_manual_close"
    const val STOP_REASON_MIRROR_PAUSED = "mirror_paused"
    const val STOP_REASON_AUTO_TIMEOUT = "auto_timeout"
    const val STOP_REASON_USER_PAUSED = "user_paused"
    const val STOP_REASON_SERVICE_STOPPED = "service_stopped"
    const val STOP_REASON_SERVICE_DESTROY = "service_destroy"
    const val STOP_REASON_DISPLAY_DESTROYED = "virtual_display_destroyed"

    const val SOURCE_LOCAL_UI = "local_ui"
    const val SOURCE_LOCAL_NOTIFICATION = "local_notification"
    const val SOURCE_LOCAL_OVERLAY = "local_overlay"
    const val SOURCE_AUTO_TIMEOUT = "auto_timeout"
    const val SOURCE_LIFECYCLE = "lifecycle"

    const val AUDIT_ACTION_ENABLE = "mirror.local_enable"
    const val AUDIT_ACTION_DISABLE = "mirror.local_disable"
    const val AUDIT_ACTION_AUTO_OFF = "mirror.auto_off"
    const val AUDIT_ACTION_PRESET = "mirror.auto_off_preset"
    const val AUDIT_ACTION_CHANNEL = "mirror.channel_update"
    const val AUDIT_ACTION_SESSION_START = "mirror.session_start"
    const val AUDIT_ACTION_SESSION_STOP = "mirror.session_stop"
    const val AUDIT_ACTION_PAUSE = "mirror.local_pause"
    const val AUDIT_ACTION_RESUME = "mirror.local_resume"

    const val NOTIFICATION_TITLE = "围观镜像已开启"
    const val NOTIFICATION_ACTION_CLOSE = "关闭"
    const val NOTIFICATION_TICK_INTERVAL_MS = 15_000L

    const val PREFS_NAME = "muse_executor_mirror_switch_prefs"
    const val KEY_ENABLED = "mirror_enabled_v1"
    const val KEY_AUTO_OFF_MINUTES = "mirror_auto_off_minutes_v1"
    const val KEY_ENABLED_AT_MS = "mirror_enabled_at_ms_v1"
    const val KEY_AUTO_OFF_DEADLINE_MS = "mirror_auto_off_deadline_ms_v1"
    const val KEY_OVERLAY_ENABLED = "mirror_overlay_enabled_v1"
    const val KEY_RELAY_PUSH_ENABLED = "mirror_relay_push_enabled_v1"

    private val REMOTE_FORBIDDEN_EXACT_ACTIONS: Set<String> = setOf(
        "display.mirror",
        "display.mirror_start",
        "display.mirror_enable",
        "display.mirror_stop",
        "display.mirror_toggle",
        "display.mirror_status",
        "display.mirror_auto_off",
        "display.mirror_config",
        "display.overlay",
        "display.overlay_start",
        "display.overlay_stop",
        "shizuku.mirror",
        "shizuku.mirror_start",
        "shizuku.mirror_stop",
        "shizuku.mirror_auto_off",
        "shizuku.overlay_start",
        "shizuku.overlay_stop",
        "mirror.auto_off",
        "mirror.set_auto_off",
        "mirror.auto_off_preset",
        "mirror.overlay_start",
        "mirror.overlay_stop",
        "mirror.overlay_enable",
        "mirror.overlay_toggle",
    )

    fun isNeverAutoOff(minutes: Int): Boolean = minutes == AUTO_OFF_NEVER_MINUTES

    fun isValidAutoOffMinutes(minutes: Int): Boolean = minutes in ALLOWED_AUTO_OFF_MINUTES

    fun normalizeAutoOffMinutes(minutes: Int): Int =
        if (minutes in ALLOWED_AUTO_OFF_MINUTES) minutes else DEFAULT_AUTO_OFF_MINUTES

    fun formatAutoOffPresetZh(minutes: Int): String =
        if (isNeverAutoOff(minutes)) "永不" else "${minutes} 分钟"

    fun computeDeadlineMs(enabledAtMs: Long, autoOffMinutes: Int): Long? {
        val validMinutes = normalizeAutoOffMinutes(autoOffMinutes)
        if (isNeverAutoOff(validMinutes)) return null
        return enabledAtMs + validMinutes.toLong() * 60L * 1000L
    }

    fun isAutoOffExpired(nowMs: Long, enabled: Boolean, deadlineMs: Long?): Boolean {
        if (!enabled) return false
        if (deadlineMs == null || deadlineMs <= 0L) return false
        return nowMs >= deadlineMs
    }

    fun isAutoOffExpired(state: MirrorSwitchState, nowMs: Long): Boolean {
        if (!state.enabled || isNeverAutoOff(state.autoOffMinutes)) return false
        return isAutoOffExpired(nowMs, state.enabled, state.autoOffDeadlineMs)
    }

    fun remainingMs(nowMs: Long, deadlineMs: Long?): Long {
        if (deadlineMs == null || deadlineMs <= 0L) return 0L
        return (deadlineMs - nowMs).coerceAtLeast(0L)
    }

    fun elapsedMs(nowMs: Long, enabledAtMs: Long?): Long {
        if (enabledAtMs == null || enabledAtMs <= 0L) return 0L
        return (nowMs - enabledAtMs).coerceAtLeast(0L)
    }

    fun formatDurationZh(durationMs: Long): String {
        val totalSec = ((durationMs.coerceAtLeast(0L) + 999L) / 1000L)
        val hours = totalSec / 3600L
        val minutes = (totalSec % 3600L) / 60L
        val seconds = totalSec % 60L
        return when {
            hours > 0L -> "${hours} 小时 ${minutes} 分"
            minutes > 0L -> "${minutes} 分 ${seconds.toString().padStart(2, '0')} 秒"
            else -> "${seconds} 秒"
        }
    }

    fun formatRemainingTimeZh(remainingMs: Long): String {
        if (remainingMs <= 0L) return "即将自动关闭"
        return "剩余 ${formatDurationZh(remainingMs)}"
    }

    fun formatElapsedTimeZh(elapsedMs: Long): String = "已开 ${formatDurationZh(elapsedMs)}"

    /**
     * 判断远端/MCP action 是否试图控制围观镜像（硬拒绝）。
     * 只允许用户本人在设备本地 UI / 通知栏开关，任何远程开启/切换/控制动作一律拒绝。
     */
    fun isRemoteMirrorControlAction(action: String?): Boolean {
        val normalized = action?.trim()?.lowercase().orEmpty()
        if (normalized.isEmpty()) return false
        if (normalized.startsWith("mirror.") || normalized.startsWith("mirror_")) return true
        if (normalized.startsWith("overlay.") || normalized.startsWith("overlay_")) return true
        if (normalized.startsWith("floating.") || normalized.startsWith("floating_")) return true
        if (normalized in REMOTE_FORBIDDEN_EXACT_ACTIONS) return true
        return normalized.contains(".mirror") ||
            normalized.contains("_mirror") ||
            normalized.contains(".overlay") ||
            normalized.contains("_overlay")
    }

    /**
     * 校验远端传入的开关来源是否为合法本地来源。
     */
    fun isLocalSource(source: String): Boolean =
        source == SOURCE_LOCAL_UI ||
            source == SOURCE_LOCAL_NOTIFICATION ||
            source == SOURCE_LOCAL_OVERLAY ||
            source == SOURCE_AUTO_TIMEOUT ||
            source == SOURCE_LIFECYCLE

    /**
     * 构建常驻通知内容；开关关闭时返回 null（调用方应取消通知）。
     */
    fun buildNotificationSpec(state: MirrorSwitchState, nowMs: Long): MirrorNotificationSpec? {
        if (!state.enabled) return null
        val remainText = if (isNeverAutoOff(state.autoOffMinutes)) {
            AUTO_OFF_NEVER_LABEL_ZH
        } else {
            formatRemainingTimeZh(remainingMs(nowMs, state.autoOffDeadlineMs))
        }
        val elapsedText = formatElapsedTimeZh(elapsedMs(nowMs, state.enabledAtMs))
        val phaseText = when (state.runtimePhase) {
            MirrorRuntimePhase.RUNNING -> {
                val id = state.activeDisplayId
                val channelTag = when {
                    state.overlayEnabled && state.relayPushEnabled -> "悬浮窗+推流中"
                    state.overlayEnabled -> when (state.overlayRenderMode) {
                        MirrorOverlayRenderMode.DIRECT_GL_TEE -> "主屏悬浮窗直显中"
                        MirrorOverlayRenderMode.LOCAL_PIPE_HW_DECODE -> "主屏悬浮窗本地解码中"
                        MirrorOverlayRenderMode.NONE -> "主屏悬浮窗显示中"
                    }
                    else -> "推流中"
                }
                if (id != null && id > HiddenApiSupport.DEFAULT_DISPLAY_ID) {
                    "虚拟副屏 #$id $channelTag"
                } else {
                    "虚拟副屏镜像中"
                }
            }
            MirrorRuntimePhase.PAUSED -> {
                val id = state.activeDisplayId
                if (id != null && id > HiddenApiSupport.DEFAULT_DISPLAY_ID) {
                    "虚拟副屏 #$id 已暂停镜像（虚拟屏仍在运行）"
                } else {
                    "镜像已暂停（虚拟副屏仍在运行）"
                }
            }
            MirrorRuntimePhase.WAITING_FOR_DISPLAY -> {
                if (state.overlayEnabled && state.overlayPermissionGranted == false && !state.relayPushEnabled) {
                    "未授予悬浮窗权限，主屏悬浮窗暂不可显示"
                } else {
                    "等待虚拟副屏创建后生效"
                }
            }
            MirrorRuntimePhase.ERROR -> {
                val err = state.lastError?.takeIf { it.isNotBlank() } ?: "后端未接线"
                "暂未启动（$err）"
            }
            MirrorRuntimePhase.OFF -> "准备中"
        }
        val contentText = "$phaseText · $remainText"
        val bigText = "$phaseText；$elapsedText，$remainText（默认仅镜像虚拟副屏，主屏永不进入镜像通道）。点击「关闭」可立即停止。"
        return MirrorNotificationSpec(
            title = NOTIFICATION_TITLE,
            contentText = contentText,
            bigText = bigText,
            actionLabel = NOTIFICATION_ACTION_CLOSE,
            isOngoing = true,
            isOnlyAlertOnce = true,
        )
    }

    fun buildEncoderConfig(autoOffMinutes: Int): MirrorEncoderConfig {
        val validMinutes = normalizeAutoOffMinutes(autoOffMinutes)
        val timeoutMs = if (isNeverAutoOff(validMinutes)) {
            MirrorEncoderConfig.AUTO_OFF_NEVER_TIMEOUT_MS
        } else {
            validMinutes.toLong() * 60L * 1000L
        }
        return MirrorEncoderConfig(
            autoOffTimeoutMs = timeoutMs,
        )
    }

    /**
     * 将持久化快照合并到进程内运行态：
     * - 当开关同为开启时保留运行期 [MirrorSwitchState.runtimePhase] / [MirrorSwitchState.activeDisplayId]，
     *   避免 Activity onResume / SharedPrefs 回调把 RUNNING 覆盖退化为 WAITING_FOR_DISPLAY；
     * - 当持久化已关闭时立即收敛为 OFF。
     */
    fun mergePersistedIntoRuntime(
        runtime: MirrorSwitchState,
        persisted: MirrorSwitchState,
    ): MirrorSwitchState {
        if (!persisted.enabled) {
            return persisted.copy(
                runtimePhase = MirrorRuntimePhase.OFF,
                activeDisplayId = null,
                lastReason = if (!runtime.enabled) runtime.lastReason else persisted.lastReason,
                lastError = null,
                overlayPermissionGranted = runtime.overlayPermissionGranted,
                overlayRenderMode = MirrorOverlayRenderMode.NONE,
            )
        }
        if (runtime.enabled) {
            val mergedDeadline = if (isNeverAutoOff(persisted.autoOffMinutes)) {
                null
            } else {
                persisted.autoOffDeadlineMs ?: runtime.autoOffDeadlineMs
            }
            return runtime.copy(
                autoOffMinutes = persisted.autoOffMinutes,
                enabledAtMs = persisted.enabledAtMs ?: runtime.enabledAtMs,
                autoOffDeadlineMs = mergedDeadline,
                overlayEnabled = persisted.overlayEnabled,
                relayPushEnabled = persisted.relayPushEnabled,
            )
        }
        return persisted.copy(
            overlayPermissionGranted = runtime.overlayPermissionGranted,
        )
    }
}

/**
 * 占位 Sink（包二本地验证用，零网络/零磁盘开销，仅记录统计供诊断）；
 * 包三只需提供新的 [MirrorSinkFactory] 返回加密分片推流 Sink，即可无改动切换。
 */
class NoOpMirrorSink : MirrorOutputSink {
    private val closed = AtomicBoolean(false)
    private val frameCounter = AtomicLong(0L)
    private val keyFrameCounter = AtomicLong(0L)
    private val bytesCounter = AtomicLong(0L)

    val frameCount: Long get() = frameCounter.get()
    val keyFrameCount: Long get() = keyFrameCounter.get()
    val bytesSeen: Long get() = bytesCounter.get()
    val isClosed: Boolean get() = closed.get()

    override fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {
        if (closed.get() || spsPpsAnnexB.isEmpty()) return
        bytesCounter.addAndGet(spsPpsAnnexB.size.toLong())
    }

    override fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean) {
        if (closed.get() || annexBData.isEmpty()) return
        frameCounter.incrementAndGet()
        if (isKeyFrame) keyFrameCounter.incrementAndGet()
        bytesCounter.addAndGet(annexBData.size.toLong())
    }

    override fun close() {
        closed.set(true)
    }
}

/**
 * 面向包三的输出 Sink 工厂接口：
 * - 包二默认使用 [NoOpMirrorSinkFactory]（或 [LocalFileMirrorSinkFactory] 本地调试）；
 * - 包三注入加密分片推流 Sink 工厂（通过 H264Chunker 走现有盲中继 WSS 通道）。
 */
fun interface MirrorSinkFactory {
    fun createSink(displayId: Int, config: MirrorEncoderConfig): MirrorOutputSink
}

object NoOpMirrorSinkFactory : MirrorSinkFactory {
    override fun createSink(displayId: Int, config: MirrorEncoderConfig): MirrorOutputSink = NoOpMirrorSink()
}

class LocalFileMirrorSinkFactory(
    private val outputDir: File,
) : MirrorSinkFactory {
    override fun createSink(displayId: Int, config: MirrorEncoderConfig): MirrorOutputSink {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        return LocalFileMirrorSink(File(outputDir, "mirror_display_${displayId}.h264"))
    }
}

/**
 * 镜像会话后端抽象（连接应用进程开关与底层 [VirtualDisplayHandle] 镜像接口）。
 *
 * 包二说明：
 * - 应用进程与 Shizuku UserService 进程隔离，AIDL 暂未新增跨进程镜像接口（留包三随中继 Sink 一并打通）；
 * - 默认 [PendingIpcMirrorSessionBackend] 会严格校验 displayId > 0，在未接线时显式返回失败原因而不假装推流；
 * - 单元测试及包三可直接注入真实实现。
 */
data class MirrorBackendStartResult(
    val started: Boolean,
    val error: String? = null,
)

interface MirrorSessionBackend {
    fun startMirror(
        displayId: Int,
        config: MirrorEncoderConfig,
        outputSink: MirrorOutputSink,
    ): MirrorBackendStartResult

    fun stopMirror(displayId: Int?, reason: String)
}

object PendingIpcMirrorSessionBackend : MirrorSessionBackend {
    const val REASON_IPC_NOT_WIRED = "跨进程推流通道将在包三接入"

    override fun startMirror(
        displayId: Int,
        config: MirrorEncoderConfig,
        outputSink: MirrorOutputSink,
    ): MirrorBackendStartResult {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        config.validate()
        runCatching { outputSink.close() }
        return MirrorBackendStartResult(
            started = false,
            error = REASON_IPC_NOT_WIRED,
        )
    }

    override fun stopMirror(displayId: Int?, reason: String) {
        // 无活跃编码器，零开销空操作
    }
}

/**
 * 本地持久化仓储接口（默认关，仅允许本地来源修改，便于 JVM 单测）。
 */
interface MirrorSwitchStore {
    fun loadSnapshot(): MirrorSwitchState
    fun isEnabled(): Boolean = loadSnapshot().enabled
    fun getAutoOffMinutes(): Int = loadSnapshot().autoOffMinutes
    fun saveEnabled(
        enabled: Boolean,
        enabledAtMs: Long?,
        autoOffDeadlineMs: Long?,
        autoOffMinutes: Int,
        source: String = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    ): MirrorSwitchState

    fun saveAutoOffMinutes(
        minutes: Int,
        newDeadlineMs: Long?,
        source: String = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    ): MirrorSwitchState

    fun saveChannelPreferences(
        overlayEnabled: Boolean,
        relayPushEnabled: Boolean,
        source: String = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    ): MirrorSwitchState = loadSnapshot()

    fun reloadFromStorage() {}
}

/**
 * 纯内存实现（供 JVM 单测使用）。
 */
class InMemoryMirrorSwitchStore(
    initialEnabled: Boolean = false,
    initialAutoOffMinutes: Int = MirrorSwitchPolicy.DEFAULT_AUTO_OFF_MINUTES,
    initialEnabledAtMs: Long? = null,
    initialAutoOffDeadlineMs: Long? = null,
    initialOverlayEnabled: Boolean = MirrorSwitchPolicy.DEFAULT_OVERLAY_ENABLED,
    initialRelayPushEnabled: Boolean = MirrorSwitchPolicy.DEFAULT_RELAY_PUSH_ENABLED,
) : MirrorSwitchStore {
    private val lock = Any()
    private var enabled: Boolean = initialEnabled
    private var autoOffMinutes: Int = MirrorSwitchPolicy.normalizeAutoOffMinutes(initialAutoOffMinutes)
    private var enabledAtMs: Long? = initialEnabledAtMs
    private var autoOffDeadlineMs: Long? = initialAutoOffDeadlineMs
    private var overlayEnabled: Boolean = initialOverlayEnabled
    private var relayPushEnabled: Boolean = initialRelayPushEnabled

    override fun loadSnapshot(): MirrorSwitchState = synchronized(lock) {
        MirrorSwitchState(
            enabled = enabled,
            autoOffMinutes = autoOffMinutes,
            enabledAtMs = enabledAtMs,
            autoOffDeadlineMs = autoOffDeadlineMs,
            runtimePhase = if (enabled) MirrorRuntimePhase.WAITING_FOR_DISPLAY else MirrorRuntimePhase.OFF,
            overlayEnabled = overlayEnabled,
            relayPushEnabled = relayPushEnabled,
        )
    }

    override fun saveEnabled(
        enabled: Boolean,
        enabledAtMs: Long?,
        autoOffDeadlineMs: Long?,
        autoOffMinutes: Int,
        source: String,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像开关: source=$source"
        }
        return synchronized(lock) {
            this.enabled = enabled
            this.autoOffMinutes = MirrorSwitchPolicy.normalizeAutoOffMinutes(autoOffMinutes)
            this.enabledAtMs = if (enabled) enabledAtMs else null
            this.autoOffDeadlineMs = if (enabled) autoOffDeadlineMs else null
            MirrorSwitchState(
                enabled = this.enabled,
                autoOffMinutes = this.autoOffMinutes,
                enabledAtMs = this.enabledAtMs,
                autoOffDeadlineMs = this.autoOffDeadlineMs,
                runtimePhase = if (this.enabled) MirrorRuntimePhase.WAITING_FOR_DISPLAY else MirrorRuntimePhase.OFF,
                overlayEnabled = this.overlayEnabled,
                relayPushEnabled = this.relayPushEnabled,
            )
        }
    }

    override fun saveAutoOffMinutes(
        minutes: Int,
        newDeadlineMs: Long?,
        source: String,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像自动关时长: source=$source"
        }
        val normalized = MirrorSwitchPolicy.normalizeAutoOffMinutes(minutes)
        return synchronized(lock) {
            this.autoOffMinutes = normalized
            if (this.enabled) {
                this.autoOffDeadlineMs = newDeadlineMs
            }
            MirrorSwitchState(
                enabled = this.enabled,
                autoOffMinutes = this.autoOffMinutes,
                enabledAtMs = this.enabledAtMs,
                autoOffDeadlineMs = this.autoOffDeadlineMs,
                runtimePhase = if (this.enabled) MirrorRuntimePhase.WAITING_FOR_DISPLAY else MirrorRuntimePhase.OFF,
                overlayEnabled = this.overlayEnabled,
                relayPushEnabled = this.relayPushEnabled,
            )
        }
    }

    override fun saveChannelPreferences(
        overlayEnabled: Boolean,
        relayPushEnabled: Boolean,
        source: String,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像通道配置: source=$source"
        }
        require(overlayEnabled || relayPushEnabled) {
            "主屏悬浮窗与远端推流至少需保留一个启用通道"
        }
        return synchronized(lock) {
            this.overlayEnabled = overlayEnabled
            this.relayPushEnabled = relayPushEnabled
            MirrorSwitchState(
                enabled = this.enabled,
                autoOffMinutes = this.autoOffMinutes,
                enabledAtMs = this.enabledAtMs,
                autoOffDeadlineMs = this.autoOffDeadlineMs,
                runtimePhase = if (this.enabled) MirrorRuntimePhase.WAITING_FOR_DISPLAY else MirrorRuntimePhase.OFF,
                overlayEnabled = this.overlayEnabled,
                relayPushEnabled = this.relayPushEnabled,
            )
        }
    }
}

/**
 * SharedPreferences 持久化实现（参照 SharedPrefsDangerousPermissionSwitchStore 规范）。
 *
 * - 默认 enabled=false、autoOffMinutes=30；
 * - 持有强引用 OnSharedPreferenceChangeListener，确保 UI 与前台服务跨实例同步；
 * - 仅接受本地来源（local_ui / local_notification / auto_timeout / lifecycle）写入。
 */
class SharedPrefsMirrorSwitchStore(
    private val prefs: SharedPreferences,
    private val onExternalChange: ((MirrorSwitchState) -> Unit)? = null,
) : MirrorSwitchStore {

    constructor(
        context: Context,
        onExternalChange: ((MirrorSwitchState) -> Unit)? = null,
    ) : this(
        prefs = context.applicationContext.getSharedPreferences(MirrorSwitchPolicy.PREFS_NAME, Context.MODE_PRIVATE),
        onExternalChange = onExternalChange,
    )

    private val lock = Any()

    @Volatile
    private var cachedState: MirrorSwitchState = readFromPrefs()

    // 强引用监听器，避免 SharedPreferences WeakHashMap 回收
    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        if (key == null || key in ALL_KEYS) {
            val next = readFromPrefs()
            synchronized(lock) {
                cachedState = next
            }
            onExternalChange?.invoke(next)
        }
    }

    init {
        prefs.registerOnSharedPreferenceChangeListener(listener)
    }

    private fun readFromPrefs(): MirrorSwitchState {
        val enabled = prefs.getBoolean(MirrorSwitchPolicy.KEY_ENABLED, false)
        val minutes = MirrorSwitchPolicy.normalizeAutoOffMinutes(
            prefs.getInt(MirrorSwitchPolicy.KEY_AUTO_OFF_MINUTES, MirrorSwitchPolicy.DEFAULT_AUTO_OFF_MINUTES),
        )
        val rawEnabledAt = prefs.getLong(MirrorSwitchPolicy.KEY_ENABLED_AT_MS, 0L)
        val rawDeadline = prefs.getLong(MirrorSwitchPolicy.KEY_AUTO_OFF_DEADLINE_MS, 0L)
        val rawOverlay = prefs.getBoolean(
            MirrorSwitchPolicy.KEY_OVERLAY_ENABLED,
            MirrorSwitchPolicy.DEFAULT_OVERLAY_ENABLED,
        )
        val rawRelay = prefs.getBoolean(
            MirrorSwitchPolicy.KEY_RELAY_PUSH_ENABLED,
            MirrorSwitchPolicy.DEFAULT_RELAY_PUSH_ENABLED,
        )
        // 防呆：持久化损坏导致两者皆关时回退为仅开启主屏悬浮窗
        val overlayEnabled = if (!rawOverlay && !rawRelay) true else rawOverlay
        return MirrorSwitchState(
            enabled = enabled,
            autoOffMinutes = minutes,
            enabledAtMs = if (enabled && rawEnabledAt > 0L) rawEnabledAt else null,
            autoOffDeadlineMs = if (enabled && rawDeadline > 0L) rawDeadline else null,
            runtimePhase = if (enabled) MirrorRuntimePhase.WAITING_FOR_DISPLAY else MirrorRuntimePhase.OFF,
            overlayEnabled = overlayEnabled,
            relayPushEnabled = rawRelay,
        )
    }

    override fun loadSnapshot(): MirrorSwitchState = cachedState

    override fun saveEnabled(
        enabled: Boolean,
        enabledAtMs: Long?,
        autoOffDeadlineMs: Long?,
        autoOffMinutes: Int,
        source: String,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像开关: source=$source"
        }
        val normalizedMinutes = MirrorSwitchPolicy.normalizeAutoOffMinutes(autoOffMinutes)
        val storedEnabledAt = if (enabled) (enabledAtMs ?: 0L) else 0L
        val storedDeadline = if (enabled) (autoOffDeadlineMs ?: 0L) else 0L
        return synchronized(lock) {
            val prev = cachedState
            val next = MirrorSwitchState(
                enabled = enabled,
                autoOffMinutes = normalizedMinutes,
                enabledAtMs = if (enabled && storedEnabledAt > 0L) storedEnabledAt else null,
                autoOffDeadlineMs = if (enabled && storedDeadline > 0L) storedDeadline else null,
                runtimePhase = if (enabled) MirrorRuntimePhase.WAITING_FOR_DISPLAY else MirrorRuntimePhase.OFF,
                overlayEnabled = prev.overlayEnabled,
                relayPushEnabled = prev.relayPushEnabled,
            )
            cachedState = next
            prefs.edit()
                .putBoolean(MirrorSwitchPolicy.KEY_ENABLED, enabled)
                .putInt(MirrorSwitchPolicy.KEY_AUTO_OFF_MINUTES, normalizedMinutes)
                .putLong(MirrorSwitchPolicy.KEY_ENABLED_AT_MS, storedEnabledAt)
                .putLong(MirrorSwitchPolicy.KEY_AUTO_OFF_DEADLINE_MS, storedDeadline)
                .apply()
            next
        }
    }

    override fun saveAutoOffMinutes(
        minutes: Int,
        newDeadlineMs: Long?,
        source: String,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像自动关时长: source=$source"
        }
        val normalized = MirrorSwitchPolicy.normalizeAutoOffMinutes(minutes)
        return synchronized(lock) {
            val current = cachedState
            val storedDeadline = if (current.enabled) (newDeadlineMs ?: 0L) else 0L
            val next = current.copy(
                autoOffMinutes = normalized,
                autoOffDeadlineMs = if (current.enabled && storedDeadline > 0L) storedDeadline else null,
            )
            cachedState = next
            prefs.edit()
                .putInt(MirrorSwitchPolicy.KEY_AUTO_OFF_MINUTES, normalized)
                .putLong(MirrorSwitchPolicy.KEY_AUTO_OFF_DEADLINE_MS, storedDeadline)
                .apply()
            next
        }
    }

    override fun saveChannelPreferences(
        overlayEnabled: Boolean,
        relayPushEnabled: Boolean,
        source: String,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像通道配置: source=$source"
        }
        require(overlayEnabled || relayPushEnabled) {
            "主屏悬浮窗与远端推流至少需保留一个启用通道"
        }
        return synchronized(lock) {
            val next = cachedState.copy(
                overlayEnabled = overlayEnabled,
                relayPushEnabled = relayPushEnabled,
            )
            cachedState = next
            prefs.edit()
                .putBoolean(MirrorSwitchPolicy.KEY_OVERLAY_ENABLED, overlayEnabled)
                .putBoolean(MirrorSwitchPolicy.KEY_RELAY_PUSH_ENABLED, relayPushEnabled)
                .apply()
            next
        }
    }

    override fun reloadFromStorage() {
        val next = readFromPrefs()
        synchronized(lock) {
            cachedState = next
        }
    }

    fun dispose() {
        prefs.unregisterOnSharedPreferenceChangeListener(listener)
    }

    companion object {
        private val ALL_KEYS = setOf(
            MirrorSwitchPolicy.KEY_ENABLED,
            MirrorSwitchPolicy.KEY_AUTO_OFF_MINUTES,
            MirrorSwitchPolicy.KEY_ENABLED_AT_MS,
            MirrorSwitchPolicy.KEY_AUTO_OFF_DEADLINE_MS,
            MirrorSwitchPolicy.KEY_OVERLAY_ENABLED,
            MirrorSwitchPolicy.KEY_RELAY_PUSH_ENABLED,
        )
    }
}

/**
 * 围观镜像开关状态协调器（纯 Kotlin 线程安全核心，驱动包一接口 + 自动关 + 虚拟屏事件联动）。
 *
 * 行为契约：
 * - 默认关状态零开销：不创建 Sink、不调用后端、不启动编码器；
 * - 开启时若已存在虚拟副屏（displayId > 0），立即尝试 startMirror；
 *   若虚拟副屏不存在，状态进入 WAITING_FOR_DISPLAY，待 onVirtualDisplayCreated(displayId) 时自动生效；
 * - 严格拒绝 displayId <= 0（主屏永不进入镜像通道）；
 * - 定时检查 checkAutoOff() 到时自动 stopMirror("auto_timeout")、回关开关并通知回调。
 */
class MirrorSwitchCoordinator(
    private val store: MirrorSwitchStore,
    private val backend: MirrorSessionBackend = PendingIpcMirrorSessionBackend,
    private val sinkFactory: MirrorSinkFactory = NoOpMirrorSinkFactory,
    private val activeVirtualDisplayProvider: () -> Int? = { null },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val auditLogger: MirrorAuditLogger? = null,
    private val onStateChanged: (MirrorSwitchState) -> Unit = {},
    private val sensitiveConfirmationActiveProvider: () -> Boolean = { false },
) {
    private val lock = Any()

    @Volatile
    private var state: MirrorSwitchState = store.loadSnapshot()

    @Volatile
    private var activeSink: MirrorOutputSink? = null

    private var retryAttemptCount: Int = 0
    private var nextRetryAtMs: Long? = null
    private var suppressStateEmitDepth: Int = 0

    init {
        val initial = state
        if (initial.enabled) {
            val nowMs = nowMsProvider()
            if (MirrorSwitchPolicy.isAutoOffExpired(initial, nowMs)) {
                disableInternal(
                    reason = MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT,
                    source = MirrorSwitchPolicy.SOURCE_AUTO_TIMEOUT,
                    auditAction = MirrorSwitchPolicy.AUDIT_ACTION_AUTO_OFF,
                )
            } else {
                // 冷启动恢复时尝试挂载当前活跃虚拟副屏（如有），否则等待创建
                val existingDisplayId = validVirtualDisplayId(activeVirtualDisplayProvider())
                if (existingDisplayId != null) {
                    startSessionLocked(existingDisplayId, initial.autoOffMinutes, initial)
                }
            }
        }
        onStateChanged(state)
    }

    fun currentState(): MirrorSwitchState = state

    fun syncFromStore(): MirrorSwitchState {
        val persisted = store.loadSnapshot()
        val nowMs = nowMsProvider()
        val updated = synchronized(lock) {
            when {
                !persisted.enabled && state.enabled -> {
                    disableLocked(
                        reason = MirrorSwitchPolicy.STOP_REASON_MANUAL,
                        source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
                        auditAction = MirrorSwitchPolicy.AUDIT_ACTION_DISABLE,
                    )
                }
                persisted.enabled && !state.enabled -> {
                    enableLocked(
                        autoOffMinutes = persisted.autoOffMinutes,
                        source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
                        enabledAtMs = persisted.enabledAtMs ?: nowMs,
                    )
                }
                persisted.enabled && persisted.autoOffMinutes != state.autoOffMinutes -> {
                    state = state.copy(
                        overlayEnabled = persisted.overlayEnabled,
                        relayPushEnabled = persisted.relayPushEnabled,
                    )
                    setAutoOffMinutesLocked(
                        minutes = persisted.autoOffMinutes,
                        source = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
                    )
                }
                persisted.overlayEnabled != state.overlayEnabled ||
                    persisted.relayPushEnabled != state.relayPushEnabled -> {
                    state = state.copy(
                        overlayEnabled = persisted.overlayEnabled,
                        relayPushEnabled = persisted.relayPushEnabled,
                    )
                    state
                }
                !persisted.enabled && persisted.autoOffMinutes != state.autoOffMinutes -> {
                    state = state.copy(autoOffMinutes = persisted.autoOffMinutes)
                    state
                }
                else -> state
            }
        }
        onStateChanged(updated)
        return updated
    }

    fun setChannelPreferences(
        overlayEnabled: Boolean,
        relayPushEnabled: Boolean,
        source: String = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像通道配置: source=$source"
        }
        require(overlayEnabled || relayPushEnabled) {
            "主屏悬浮窗与远端推流至少需保留一个启用通道"
        }
        val next = synchronized(lock) {
            val persisted = store.saveChannelPreferences(overlayEnabled, relayPushEnabled, source)
            state = state.copy(
                overlayEnabled = persisted.overlayEnabled,
                relayPushEnabled = persisted.relayPushEnabled,
            )
            auditLogger?.invoke(
                MirrorSwitchPolicy.AUDIT_ACTION_CHANNEL,
                ErrorCodes.OK,
                false,
                "围观镜像通道更新(overlay=$overlayEnabled, relayPush=$relayPushEnabled, source=$source)",
            )
            state
        }
        onStateChanged(next)
        return next
    }

    fun updateOverlayStatus(
        permissionGranted: Boolean,
        renderMode: MirrorOverlayRenderMode = state.overlayRenderMode,
        error: String? = null,
        displayId: Int? = null,
    ): MirrorSwitchState {
        val (next, shouldEmit) = synchronized(lock) {
            val nextError = if (error != null) error else if (permissionGranted) null else state.lastError
            // 保留已有 activeDisplayId，绝不以 null 冲刷；若当前尚未写入则采纳合法正数 displayId
            val preservedDisplayId = if (state.enabled) {
                state.activeDisplayId ?: validVirtualDisplayId(displayId)
            } else {
                null
            }
            state = state.copy(
                activeDisplayId = preservedDisplayId,
                overlayPermissionGranted = permissionGranted,
                overlayRenderMode = if (state.enabled) renderMode else MirrorOverlayRenderMode.NONE,
                lastError = if (state.enabled) nextError else null,
            )
            state to (suppressStateEmitDepth == 0)
        }
        if (shouldEmit) {
            onStateChanged(next)
        }
        return next
    }

    /**
     * 暂停镜像显示与推流（不销毁虚拟副屏，不关闭围观总开关）。
     * 敏感确认进行中禁止从运行岛触发，防止绕过。
     */
    fun pauseMirror(source: String = MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源暂停围观镜像: source=$source"
        }
        if (source == MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY && sensitiveConfirmationActiveProvider()) {
            return state
        }
        val (next, changed) = synchronized(lock) {
            if (!state.enabled || state.runtimePhase == MirrorRuntimePhase.PAUSED) {
                return@synchronized state to false
            }
            val displayId = validVirtualDisplayId(state.activeDisplayId)
                ?: validVirtualDisplayId(activeVirtualDisplayProvider())
                ?: return@synchronized state to false
            stopActiveBackendLocked(displayId, MirrorSwitchPolicy.STOP_REASON_MIRROR_PAUSED)
            resetRetryLocked()
            state = state.copy(
                runtimePhase = MirrorRuntimePhase.PAUSED,
                activeDisplayId = displayId,
                overlayRenderMode = MirrorOverlayRenderMode.NONE,
                lastReason = MirrorSwitchPolicy.STOP_REASON_MIRROR_PAUSED,
                lastError = null,
            )
            auditLogger?.invoke(
                MirrorSwitchPolicy.AUDIT_ACTION_PAUSE,
                ErrorCodes.OK,
                false,
                "围观镜像已暂停显示/推流(displayId=$displayId, source=$source, virtualDisplayKept=true)",
            )
            state to true
        }
        if (changed) {
            onStateChanged(next)
        }
        return next
    }

    /**
     * 恢复已暂停的镜像显示与推流（仍仅限本地来源；敏感确认进行中禁止从运行岛触发）。
     */
    fun resumeMirror(source: String = MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源恢复围观镜像: source=$source"
        }
        if (source == MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY && sensitiveConfirmationActiveProvider()) {
            return state
        }
        val (next, changed) = synchronized(lock) {
            if (!state.enabled || state.runtimePhase != MirrorRuntimePhase.PAUSED) {
                return@synchronized state to false
            }
            if (MirrorSwitchPolicy.isAutoOffExpired(state, nowMsProvider())) {
                return@synchronized disableLocked(
                    reason = MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT,
                    source = MirrorSwitchPolicy.SOURCE_AUTO_TIMEOUT,
                    auditAction = MirrorSwitchPolicy.AUDIT_ACTION_AUTO_OFF,
                ) to true
            }
            val targetDisplayId = validVirtualDisplayId(activeVirtualDisplayProvider())
                ?: validVirtualDisplayId(state.activeDisplayId)
            if (targetDisplayId == null) {
                resetRetryLocked()
                state = state.copy(
                    runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
                    activeDisplayId = null,
                    overlayRenderMode = MirrorOverlayRenderMode.NONE,
                    lastError = null,
                )
                return@synchronized state to true
            }
            resetRetryLocked()
            auditLogger?.invoke(
                MirrorSwitchPolicy.AUDIT_ACTION_RESUME,
                ErrorCodes.OK,
                false,
                "围观镜像恢复显示/推流(displayId=$targetDisplayId, source=$source)",
            )
            startSessionLocked(targetDisplayId, state.autoOffMinutes, state) to true
        }
        if (changed) {
            onStateChanged(next)
        }
        return next
    }

    fun togglePause(source: String = MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源切换围观镜像暂停态: source=$source"
        }
        if (source == MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY && sensitiveConfirmationActiveProvider()) {
            return state
        }
        return if (state.runtimePhase == MirrorRuntimePhase.PAUSED) {
            resumeMirror(source)
        } else {
            pauseMirror(source)
        }
    }

    fun enable(source: String = MirrorSwitchPolicy.SOURCE_LOCAL_UI): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源开启围观镜像: source=$source"
        }
        val next = synchronized(lock) {
            if (state.enabled) return@synchronized state
            enableLocked(
                autoOffMinutes = state.autoOffMinutes,
                source = source,
                enabledAtMs = nowMsProvider(),
            )
        }
        onStateChanged(next)
        return next
    }

    fun disable(
        reason: String = MirrorSwitchPolicy.STOP_REASON_MANUAL,
        source: String = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源关闭围观镜像: source=$source"
        }
        if (source == MirrorSwitchPolicy.SOURCE_LOCAL_OVERLAY && sensitiveConfirmationActiveProvider()) {
            return state
        }
        val next = disableInternal(
            reason = reason,
            source = source,
            auditAction = MirrorSwitchPolicy.AUDIT_ACTION_DISABLE,
        )
        onStateChanged(next)
        return next
    }

    fun setAutoOffMinutes(
        minutes: Int,
        source: String = MirrorSwitchPolicy.SOURCE_LOCAL_UI,
    ): MirrorSwitchState {
        require(MirrorSwitchPolicy.isLocalSource(source)) {
            "禁止非本地来源修改围观镜像自动关时长: source=$source"
        }
        require(MirrorSwitchPolicy.isValidAutoOffMinutes(minutes)) {
            "自动关闭时长仅支持 ${MirrorSwitchPolicy.ALLOWED_AUTO_OFF_MINUTES}（0 表示永不），收到: $minutes"
        }
        val next = synchronized(lock) {
            setAutoOffMinutesLocked(minutes = minutes, source = source)
        }
        onStateChanged(next)
        return next
    }

    /**
     * 虚拟副屏创建回调：若开关已开且尚未运行在虚拟屏上，则自动启动镜像。
     * 硬拒绝 displayId <= 0（主屏永不进入镜像通道）。
     */
    fun onVirtualDisplayCreated(displayId: Int): MirrorSwitchState {
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            return state
        }
        val next = synchronized(lock) {
            if (!state.enabled) return@synchronized state
            if ((state.runtimePhase == MirrorRuntimePhase.RUNNING || state.runtimePhase == MirrorRuntimePhase.PAUSED) &&
                state.activeDisplayId == displayId
            ) {
                return@synchronized state
            }
            if (state.runtimePhase == MirrorRuntimePhase.RUNNING && state.activeDisplayId != null) {
                return@synchronized state
            }
            if (MirrorSwitchPolicy.isAutoOffExpired(state, nowMsProvider())) {
                return@synchronized disableLocked(
                    reason = MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT,
                    source = MirrorSwitchPolicy.SOURCE_AUTO_TIMEOUT,
                    auditAction = MirrorSwitchPolicy.AUDIT_ACTION_AUTO_OFF,
                )
            }
            resetRetryLocked()
            startSessionLocked(displayId, state.autoOffMinutes, state)
        }
        onStateChanged(next)
        return next
    }

    /**
     * 虚拟副屏销毁回调：停掉当前镜像会话并释放 Sink；
     * 若开关仍处于开启且未超时，则回到 WAITING_FOR_DISPLAY 等下一块虚拟屏创建。
     */
    fun onVirtualDisplayDestroyed(displayId: Int): MirrorSwitchState {
        val next = synchronized(lock) {
            if (!state.enabled) return@synchronized state
            if (state.activeDisplayId != displayId) return@synchronized state
            stopActiveBackendLocked(displayId, MirrorSwitchPolicy.STOP_REASON_DISPLAY_DESTROYED)
            resetRetryLocked()
            state = state.copy(
                runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
                activeDisplayId = null,
                lastReason = MirrorSwitchPolicy.STOP_REASON_DISPLAY_DESTROYED,
                lastError = null,
            )
            auditLogger?.invoke(
                MirrorSwitchPolicy.AUDIT_ACTION_SESSION_STOP,
                ErrorCodes.OK,
                false,
                "围观镜像因虚拟副屏 #$displayId 销毁暂停，等待新虚拟副屏创建",
            )
            state
        }
        onStateChanged(next)
        return next
    }

    /**
     * Shizuku UserService 失联回调：停止本地残留管道、重置重试状态，
     * 若开关仍开启则回到 WAITING_FOR_DISPLAY，待后续重建虚拟副屏后自动挂载。
     */
    fun onShizukuUserServiceLost(reason: String = "shizuku_user_service_lost"): MirrorSwitchState {
        val next = synchronized(lock) {
            if (!state.enabled) return@synchronized state
            val prevDisplayId = state.activeDisplayId
            if (state.runtimePhase == MirrorRuntimePhase.RUNNING || activeSink != null || prevDisplayId != null) {
                stopActiveBackendLocked(prevDisplayId, reason)
            }
            resetRetryLocked()
            state = state.copy(
                runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
                activeDisplayId = null,
                lastReason = reason,
                lastError = null,
            )
            auditLogger?.invoke(
                MirrorSwitchPolicy.AUDIT_ACTION_SESSION_STOP,
                ErrorCodes.OK,
                false,
                "围观镜像因 Shizuku UserService 失联暂停($reason)，等待新虚拟副屏创建",
            )
            state
        }
        onStateChanged(next)
        return next
    }

    /**
     * 返回下一次自动重试的剩余等待毫秒数（仅在 enabled && ERROR 且未达上限时非 null）。
     */
    fun nextRetryDelayMs(): Long? = synchronized(lock) {
        if (!state.enabled || state.runtimePhase != MirrorRuntimePhase.ERROR) return@synchronized null
        val dueAt = nextRetryAtMs ?: return@synchronized null
        (dueAt - nowMsProvider()).coerceAtLeast(0L)
    }

    /**
     * 指数退避自动重试（3s / 6s / 12s / 30s，有上限）：
     * - 处于 ERROR 状态且退避时间已到时，重新尝试启动当前虚拟副屏镜像；
     * - 处于 WAITING_FOR_DISPLAY 且此时检测到活跃虚拟副屏时，自动挂载启动；
     * - 新虚拟屏创建会重置重试计数。
     * @return true 表示本次实际执行了重试或状态变更
     */
    fun retryIfNeeded(): Boolean = retryInternal(ignoreBackoff = false)

    /**
     * 忽略退避间隔与次数上限立即重试（用于用户在系统设置授予悬浮窗权限后返回应用时立刻恢复）。
     */
    fun retryNowIfNeeded(): Boolean = retryInternal(ignoreBackoff = true)

    private fun retryInternal(ignoreBackoff: Boolean): Boolean {
        val updated = synchronized(lock) {
            if (!state.enabled) return false
            val nowMs = nowMsProvider()
            if (MirrorSwitchPolicy.isAutoOffExpired(state, nowMs)) {
                return@synchronized disableLocked(
                    reason = MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT,
                    source = MirrorSwitchPolicy.SOURCE_AUTO_TIMEOUT,
                    auditAction = MirrorSwitchPolicy.AUDIT_ACTION_AUTO_OFF,
                )
            }
            when (state.runtimePhase) {
                MirrorRuntimePhase.RUNNING,
                MirrorRuntimePhase.PAUSED,
                MirrorRuntimePhase.OFF,
                -> return false

                MirrorRuntimePhase.WAITING_FOR_DISPLAY -> {
                    val displayId = validVirtualDisplayId(activeVirtualDisplayProvider()) ?: return false
                    resetRetryLocked()
                    startSessionLocked(displayId, state.autoOffMinutes, state)
                }

                MirrorRuntimePhase.ERROR -> {
                    if (!ignoreBackoff) {
                        val dueAt = nextRetryAtMs ?: return false
                        if (nowMs < dueAt) return false
                    }
                    val targetDisplayId = validVirtualDisplayId(activeVirtualDisplayProvider())
                        ?: validVirtualDisplayId(state.activeDisplayId)
                    if (targetDisplayId == null) {
                        resetRetryLocked()
                        state = state.copy(
                            runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
                            activeDisplayId = null,
                            lastError = null,
                        )
                        state
                    } else {
                        if (ignoreBackoff) {
                            resetRetryLocked()
                        } else {
                            retryAttemptCount += 1
                        }
                        startSessionLocked(targetDisplayId, state.autoOffMinutes, state)
                    }
                }
            }
        }
        onStateChanged(updated)
        return true
    }

    /**
     * 定时检查是否已达自动关时长；若到期则 stopMirror("auto_timeout") 并关闭开关。
     * @return true 表示本次触发了自动关闭
     */
    fun checkAutoOff(): Boolean {
        val expiredNext = synchronized(lock) {
            if (!MirrorSwitchPolicy.isAutoOffExpired(state, nowMsProvider())) {
                return false
            }
            disableLocked(
                reason = MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT,
                source = MirrorSwitchPolicy.SOURCE_AUTO_TIMEOUT,
                auditAction = MirrorSwitchPolicy.AUDIT_ACTION_AUTO_OFF,
            )
        }
        onStateChanged(expiredNext)
        return true
    }

    private fun enableLocked(
        autoOffMinutes: Int,
        source: String,
        enabledAtMs: Long,
    ): MirrorSwitchState {
        val validMinutes = MirrorSwitchPolicy.normalizeAutoOffMinutes(autoOffMinutes)
        val deadlineMs = MirrorSwitchPolicy.computeDeadlineMs(enabledAtMs, validMinutes)
        val persisted = store.saveEnabled(
            enabled = true,
            enabledAtMs = enabledAtMs,
            autoOffDeadlineMs = deadlineMs,
            autoOffMinutes = validMinutes,
            source = source,
        )
        resetRetryLocked()
        state = persisted.copy(
            runtimePhase = MirrorRuntimePhase.WAITING_FOR_DISPLAY,
            activeDisplayId = null,
            lastReason = null,
            lastError = null,
        )
        auditLogger?.invoke(
            MirrorSwitchPolicy.AUDIT_ACTION_ENABLE,
            ErrorCodes.OK,
            false,
            "围观镜像开关开启(autoOff=${if (MirrorSwitchPolicy.isNeverAutoOff(validMinutes)) "never" else "${validMinutes}m"}, source=$source)",
        )
        val displayId = validVirtualDisplayId(activeVirtualDisplayProvider())
        if (displayId != null) {
            return startSessionLocked(displayId, validMinutes, state)
        }
        return state
    }

    private fun disableInternal(
        reason: String,
        source: String,
        auditAction: String,
    ): MirrorSwitchState = synchronized(lock) {
        if (!state.enabled && state.runtimePhase == MirrorRuntimePhase.OFF) {
            return@synchronized state
        }
        disableLocked(reason = reason, source = source, auditAction = auditAction)
    }

    private fun disableLocked(
        reason: String,
        source: String,
        auditAction: String,
    ): MirrorSwitchState {
        val prevDisplayId = state.activeDisplayId
        val wasRunning = state.runtimePhase == MirrorRuntimePhase.RUNNING || activeSink != null
        if (wasRunning || prevDisplayId != null) {
            stopActiveBackendLocked(prevDisplayId, reason)
        }
        val persisted = store.saveEnabled(
            enabled = false,
            enabledAtMs = null,
            autoOffDeadlineMs = null,
            autoOffMinutes = state.autoOffMinutes,
            source = source,
        )
        resetRetryLocked()
        state = persisted.copy(
            runtimePhase = MirrorRuntimePhase.OFF,
            activeDisplayId = null,
            lastReason = reason,
            lastError = null,
            overlayPermissionGranted = state.overlayPermissionGranted,
            overlayRenderMode = MirrorOverlayRenderMode.NONE,
        )
        auditLogger?.invoke(
            auditAction,
            ErrorCodes.OK,
            false,
            "围观镜像关闭(reason=$reason, source=$source, displayId=${prevDisplayId ?: "none"})",
        )
        return state
    }

    private fun setAutoOffMinutesLocked(
        minutes: Int,
        source: String,
    ): MirrorSwitchState {
        val validMinutes = MirrorSwitchPolicy.normalizeAutoOffMinutes(minutes)
        val nowMs = nowMsProvider()
        val newDeadlineMs = if (state.enabled) {
            val baseMs = if (MirrorSwitchPolicy.isNeverAutoOff(state.autoOffMinutes)) {
                nowMs
            } else {
                state.enabledAtMs ?: nowMs
            }
            MirrorSwitchPolicy.computeDeadlineMs(baseMs, validMinutes)
        } else {
            null
        }
        val persisted = store.saveAutoOffMinutes(
            minutes = validMinutes,
            newDeadlineMs = newDeadlineMs,
            source = source,
        )
        state = state.copy(
            autoOffMinutes = persisted.autoOffMinutes,
            autoOffDeadlineMs = persisted.autoOffDeadlineMs,
        )
        val labelZh = if (MirrorSwitchPolicy.isNeverAutoOff(validMinutes)) {
            "永不"
        } else {
            "${validMinutes} 分钟"
        }
        auditLogger?.invoke(
            MirrorSwitchPolicy.AUDIT_ACTION_PRESET,
            ErrorCodes.OK,
            false,
            "围观镜像自动关时长设置为 $labelZh(source=$source)",
        )
        if (MirrorSwitchPolicy.isAutoOffExpired(state, nowMs)) {
            return disableLocked(
                reason = MirrorSwitchPolicy.STOP_REASON_AUTO_TIMEOUT,
                source = MirrorSwitchPolicy.SOURCE_AUTO_TIMEOUT,
                auditAction = MirrorSwitchPolicy.AUDIT_ACTION_AUTO_OFF,
            )
        }
        return state
    }

    private fun startSessionLocked(
        displayId: Int,
        autoOffMinutes: Int,
        baseState: MirrorSwitchState,
    ): MirrorSwitchState {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        val config = MirrorSwitchPolicy.buildEncoderConfig(autoOffMinutes)
        val sink = sinkFactory.createSink(displayId, config)
        // 先写入过渡态 activeDisplayId 并暂缓同步重入发射，避免 backend.startMirror 内同步回调
        // 带着 activeDisplayId=null 冲回 DISPLAY_STOPPED，且最终 next 必须基于最新 state.copy 合并。
        state = baseState.copy(
            activeDisplayId = displayId,
            lastError = null,
        )
        suppressStateEmitDepth += 1
        val result = try {
            backend.startMirror(displayId, config, sink)
        } catch (t: Throwable) {
            runCatching { sink.close() }
            MirrorBackendStartResult(
                started = false,
                error = "${t.javaClass.simpleName}: ${t.message ?: "unknown"}",
            )
        } finally {
            suppressStateEmitDepth = (suppressStateEmitDepth - 1).coerceAtLeast(0)
        }
        val latest = state
        val next = if (result.started) {
            activeSink = sink
            resetRetryLocked()
            auditLogger?.invoke(
                MirrorSwitchPolicy.AUDIT_ACTION_SESSION_START,
                ErrorCodes.OK,
                false,
                "围观镜像会话启动(displayId=$displayId, ${config.width}x${config.height}@${config.fps}fps)",
            )
            latest.copy(
                runtimePhase = MirrorRuntimePhase.RUNNING,
                activeDisplayId = displayId,
                lastError = null,
            )
        } else {
            runCatching { sink.close() }
            activeSink = null
            nextRetryAtMs = if (retryAttemptCount < RETRY_BACKOFF_MS.size) {
                nowMsProvider() + RETRY_BACKOFF_MS[retryAttemptCount]
            } else {
                null
            }
            val err = result.error ?: "mirror_start_failed"
            auditLogger?.invoke(
                MirrorSwitchPolicy.AUDIT_ACTION_SESSION_START,
                ErrorCodes.ERR_ACTION_FAILED,
                false,
                "围观镜像会话未启动(displayId=$displayId, reason=$err)",
            )
            latest.copy(
                runtimePhase = MirrorRuntimePhase.ERROR,
                activeDisplayId = displayId,
                lastError = err,
                overlayRenderMode = MirrorOverlayRenderMode.NONE,
            )
        }
        state = next
        return next
    }

    private fun resetRetryLocked() {
        retryAttemptCount = 0
        nextRetryAtMs = null
    }

    private fun stopActiveBackendLocked(displayId: Int?, reason: String) {
        suppressStateEmitDepth += 1
        try {
            runCatching { backend.stopMirror(displayId, reason) }
        } finally {
            suppressStateEmitDepth = (suppressStateEmitDepth - 1).coerceAtLeast(0)
        }
        runCatching { activeSink?.close() }
        activeSink = null
    }

    private fun validVirtualDisplayId(displayId: Int?): Int? =
        displayId?.takeIf { it > HiddenApiSupport.DEFAULT_DISPLAY_ID }

    companion object {
        val RETRY_BACKOFF_MS: List<Long> = listOf(3_000L, 6_000L, 12_000L, 30_000L)
        const val MAX_AUTO_RETRY_ATTEMPTS: Int = 4
    }
}
