package io.github.wonceylan.wishghost.executor

import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.media.AudioManager
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import io.github.wonceylan.wishghost.dhizuku.AndroidAppTargetInspector
import io.github.wonceylan.wishghost.dhizuku.AppManagementGuard
import io.github.wonceylan.wishghost.dhizuku.AppTargetInspector
import io.github.wonceylan.wishghost.dhizuku.AppTargetMetadata
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SensitiveActionCategory
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.shizuku.RuntimePermissionCatalog
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.shizuku.ShizukuSystemControlOperations
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.util.Locale

interface SystemControlActionExecutor {
    fun executeSystemControlAction(action: String, params: JsonObject): ActionExecutionOutcome
}

// ---------------------------------------------------------------------------
// System Settings Whitelist & Backends (settings.get / settings.set)
// ---------------------------------------------------------------------------

enum class SystemSettingKey(
    val wireName: String,
    val requiresConfirm: Boolean,
    val displayZh: String,
) {
    BRIGHTNESS("brightness", false, "屏幕亮度"),
    BRIGHTNESS_MODE("brightness_mode", false, "自动亮度开关"),
    VOLUME_MEDIA("volume_media", false, "媒体音量"),
    VOLUME_RING("volume_ring", false, "铃声音量"),
    VOLUME_ALARM("volume_alarm", false, "闹钟音量"),
    VOLUME_NOTIFICATION("volume_notification", false, "通知音量"),
    AUTO_ROTATE("auto_rotate", false, "自动旋转"),
    DND("dnd", true, "勿扰模式"),
    WIFI("wifi", true, "WiFi 开关"),
    BLUETOOTH("bluetooth", true, "蓝牙开关"),
    LOCATION("location", true, "定位开关"),
    AIRPLANE_MODE("airplane_mode", true, "飞行模式"),
    ;

    companion object {
        val ALL_WIRE_NAMES: Set<String> = entries.map { it.wireName }.toSet()

        fun resolve(rawKey: String?, stream: String? = null): SystemSettingKey? {
            val k = rawKey?.trim()?.lowercase(Locale.US).orEmpty()
            if (k == "volume") {
                return when (stream?.trim()?.lowercase(Locale.US).orEmpty().ifEmpty { "media" }) {
                    "media", "music" -> VOLUME_MEDIA
                    "ring", "ringtone" -> VOLUME_RING
                    "alarm" -> VOLUME_ALARM
                    "notification", "notif" -> VOLUME_NOTIFICATION
                    else -> null
                }
            }
            return entries.firstOrNull { it.wireName == k }
        }
    }
}

data class SettingReadEntry(
    val key: SystemSettingKey,
    val available: Boolean,
    val value: JsonElement,
    val channel: String,
    val extra: Map<String, JsonElement> = emptyMap(),
)

data class SettingWriteOutcome(
    val ok: Boolean,
    val code: String,
    val message: String,
    val verified: Boolean,
    val channel: String,
    val requestedValue: JsonElement,
    val actualValue: JsonElement? = null,
    val extra: Map<String, JsonElement> = emptyMap(),
)

interface SystemSettingsBackend {
    fun readSetting(key: SystemSettingKey): SettingReadEntry
    fun writeSetting(key: SystemSettingKey, value: JsonPrimitive, disableAutoBrightness: Boolean = true): SettingWriteOutcome
}

object SettingsGetHandler {
    const val ACTION = "settings.get"

    fun execute(
        params: JsonObject,
        backend: SystemSettingsBackend,
    ): ActionExecutionOutcome {
        val stream = (params["stream"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val hasKey = params.containsKey("key") && params["key"] !is JsonNull
        val hasKeys = params.containsKey("keys") && params["keys"] !is JsonNull

        if (hasKey && hasKeys) {
            return invalidParams("key 与 keys 不能同时传入")
        }

        val targetKeys: List<SystemSettingKey> = when {
            hasKey -> {
                val raw = (params["key"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: return invalidParams("key 必须为非空字符串")
                val resolved = SystemSettingKey.resolve(raw, stream)
                    ?: return invalidParams("不支持的设置项 '$raw'（支持：${SystemSettingKey.ALL_WIRE_NAMES.sorted().joinToString(", ")} 及 volume）")
                listOf(resolved)
            }
            hasKeys -> {
                val arr = params["keys"] as? JsonArray
                    ?: return invalidParams("keys 必须为字符串数组")
                if (arr.isEmpty() || arr.size > SystemSettingKey.entries.size + 4) {
                    return invalidParams("keys 数量非法")
                }
                val list = LinkedHashSet<SystemSettingKey>()
                for (elem in arr) {
                    val raw = (elem as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?: return invalidParams("keys 元素必须为字符串")
                    val resolved = SystemSettingKey.resolve(raw, stream)
                        ?: return invalidParams("keys 中包含不支持的设置项 '$raw'")
                    list += resolved
                }
                list.toList()
            }
            else -> SystemSettingKey.entries
        }

        val entries = targetKeys.map { backend.readSetting(it) }
        val availableCount = entries.count { it.available }
        val settingsObj = buildJsonObject {
            for (e in entries) {
                put(
                    e.key.wireName,
                    buildJsonObject {
                        put("available", e.available)
                        put("value", e.value)
                        put("channel", e.channel)
                        e.extra.forEach { (k, v) -> put(k, v) }
                    },
                )
            }
        }
        val data = buildJsonObject {
            put("count", entries.size)
            put("available_count", availableCount)
            if (entries.size == 1) {
                val single = entries.first()
                put("key", single.key.wireName)
                put("available", single.available)
                put("value", single.value)
                put("channel", single.channel)
                single.extra.forEach { (k, v) -> put(k, v) }
            }
            put("settings", settingsObj)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "$ACTION 成功：keys=${entries.joinToString(",") { it.key.wireName }}, available=$availableCount/${entries.size}",
        )
    }

    private fun invalidParams(message: String): ActionExecutionOutcome =
        ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "$ACTION 参数非法：$message",
            auditSummary = "$ACTION 参数非法：$message",
        )
}

/**
 * Android 端系统开关后端：
 * - 读取优先使用结构化 Android API，缺失权限时按需兜底 Shizuku `settings get`；
 * - 写入逐项评估可行通道（AudioManager / NotificationManager / Settings.System / Shizuku shell），
 *   写入后强制回读验证；写不了或回读不符明确返回 ERR_UNSUPPORTED_ON_DEVICE / ERR_SHIZUKU_INACTIVE，绝不假成功。
 */
class AndroidSystemSettingsBackend(
    context: Context,
    private val shizukuOps: ShizukuSystemControlOperations = ShizukuManager,
) : SystemSettingsBackend {
    private val appContext = context.applicationContext
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

    override fun readSetting(key: SystemSettingKey): SettingReadEntry {
        return when (key) {
            SystemSettingKey.BRIGHTNESS -> {
                val localVal = runCatching {
                    Settings.System.getInt(appContext.contentResolver, Settings.System.SCREEN_BRIGHTNESS)
                }.getOrNull()
                val localMode = runCatching {
                    Settings.System.getInt(appContext.contentResolver, Settings.System.SCREEN_BRIGHTNESS_MODE)
                }.getOrNull()
                if (localVal != null) {
                    SettingReadEntry(
                        key = key,
                        available = true,
                        value = JsonPrimitive(localVal),
                        channel = "android_settings_system",
                        extra = buildMap {
                            put("min", JsonPrimitive(0))
                            put("max", JsonPrimitive(255))
                            localMode?.let {
                                put("brightness_mode", JsonPrimitive(if (it == Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC) "auto" else "manual"))
                            }
                        },
                    )
                } else {
                    readViaShizukuFallback(key)
                }
            }
            SystemSettingKey.BRIGHTNESS_MODE -> {
                val localMode = runCatching {
                    Settings.System.getInt(appContext.contentResolver, Settings.System.SCREEN_BRIGHTNESS_MODE)
                }.getOrNull()
                if (localMode != null) {
                    SettingReadEntry(
                        key = key,
                        available = true,
                        value = JsonPrimitive(if (localMode == Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC) "auto" else "manual"),
                        channel = "android_settings_system",
                    )
                } else {
                    readViaShizukuFallback(key)
                }
            }
            SystemSettingKey.VOLUME_MEDIA,
            SystemSettingKey.VOLUME_RING,
            SystemSettingKey.VOLUME_ALARM,
            SystemSettingKey.VOLUME_NOTIFICATION,
            -> readVolume(key)
            SystemSettingKey.AUTO_ROTATE -> {
                val localVal = runCatching {
                    Settings.System.getInt(appContext.contentResolver, Settings.System.ACCELEROMETER_ROTATION)
                }.getOrNull()
                if (localVal != null) {
                    SettingReadEntry(key, true, JsonPrimitive(localVal == 1), "android_settings_system")
                } else {
                    readViaShizukuFallback(key)
                }
            }
            SystemSettingKey.DND -> {
                val nm = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                val filter = runCatching { nm?.currentInterruptionFilter }.getOrNull()
                val mapped = when (filter) {
                    NotificationManager.INTERRUPTION_FILTER_ALL -> "off"
                    NotificationManager.INTERRUPTION_FILTER_PRIORITY -> "priority"
                    NotificationManager.INTERRUPTION_FILTER_NONE -> "none"
                    NotificationManager.INTERRUPTION_FILTER_ALARMS -> "alarms"
                    else -> null
                }
                if (mapped != null) {
                    SettingReadEntry(
                        key = key,
                        available = true,
                        value = JsonPrimitive(mapped),
                        channel = "android_notification_manager",
                        extra = mapOf(
                            "policy_access_granted" to JsonPrimitive(runCatching { nm?.isNotificationPolicyAccessGranted == true }.getOrDefault(false)),
                        ),
                    )
                } else {
                    readViaShizukuFallback(key)
                }
            }
            SystemSettingKey.WIFI -> {
                val wm = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                val enabled = runCatching { wm?.isWifiEnabled }.getOrNull()
                    ?: runCatching { Settings.Global.getInt(appContext.contentResolver, Settings.Global.WIFI_ON) != 0 }.getOrNull()
                if (enabled != null) {
                    SettingReadEntry(key, true, JsonPrimitive(enabled), "android_wifi_manager")
                } else {
                    readViaShizukuFallback(key)
                }
            }
            SystemSettingKey.BLUETOOTH -> {
                val btOn = runCatching {
                    Settings.Global.getInt(appContext.contentResolver, Settings.Global.BLUETOOTH_ON) != 0
                }.getOrNull()
                if (btOn != null) {
                    SettingReadEntry(key, true, JsonPrimitive(btOn), "android_settings_global")
                } else {
                    readViaShizukuFallback(key)
                }
            }
            SystemSettingKey.LOCATION -> {
                val lm = appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
                val enabled = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) lm?.isLocationEnabled else null
                }.getOrNull()
                if (enabled != null) {
                    SettingReadEntry(key, true, JsonPrimitive(enabled), "android_location_manager")
                } else {
                    readViaShizukuFallback(key)
                }
            }
            SystemSettingKey.AIRPLANE_MODE -> {
                val on = runCatching {
                    Settings.Global.getInt(appContext.contentResolver, Settings.Global.AIRPLANE_MODE_ON) != 0
                }.getOrNull()
                if (on != null) {
                    SettingReadEntry(key, true, JsonPrimitive(on), "android_settings_global")
                } else {
                    readViaShizukuFallback(key)
                }
            }
        }
    }

    override fun writeSetting(
        key: SystemSettingKey,
        value: JsonPrimitive,
        disableAutoBrightness: Boolean,
    ): SettingWriteOutcome {
        return when (key) {
            SystemSettingKey.VOLUME_MEDIA,
            SystemSettingKey.VOLUME_RING,
            SystemSettingKey.VOLUME_ALARM,
            SystemSettingKey.VOLUME_NOTIFICATION,
            -> writeVolume(key, value)

            SystemSettingKey.BRIGHTNESS -> {
                val intVal = value.intOrNull
                    ?: return SettingWriteOutcome(false, ErrorCodes.ERR_INVALID_PARAMS, "brightness 必须为整数", false, "none", value)
                if (runCatching { Settings.System.canWrite(appContext) }.getOrDefault(false)) {
                    val ok = runCatching {
                        if (disableAutoBrightness) {
                            Settings.System.putInt(
                                appContext.contentResolver,
                                Settings.System.SCREEN_BRIGHTNESS_MODE,
                                Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL,
                            )
                        }
                        Settings.System.putInt(appContext.contentResolver, Settings.System.SCREEN_BRIGHTNESS, intVal)
                    }.getOrDefault(false)
                    val readback = runCatching {
                        Settings.System.getInt(appContext.contentResolver, Settings.System.SCREEN_BRIGHTNESS)
                    }.getOrNull()
                    if (ok && readback == intVal) {
                        return SettingWriteOutcome(true, ErrorCodes.OK, "success", true, "android_settings_system", value, JsonPrimitive(readback))
                    }
                }
                writeViaShizuku(key, value, mapOf("disable_auto" to JsonPrimitive(disableAutoBrightness)))
            }

            SystemSettingKey.BRIGHTNESS_MODE -> {
                val modeStr = value.content.lowercase(Locale.US)
                val targetInt = if (modeStr == "auto") Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC else Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL
                if (runCatching { Settings.System.canWrite(appContext) }.getOrDefault(false)) {
                    val ok = runCatching {
                        Settings.System.putInt(appContext.contentResolver, Settings.System.SCREEN_BRIGHTNESS_MODE, targetInt)
                    }.getOrDefault(false)
                    val readback = runCatching {
                        Settings.System.getInt(appContext.contentResolver, Settings.System.SCREEN_BRIGHTNESS_MODE)
                    }.getOrNull()
                    if (ok && readback == targetInt) {
                        return SettingWriteOutcome(true, ErrorCodes.OK, "success", true, "android_settings_system", value, JsonPrimitive(modeStr))
                    }
                }
                writeViaShizuku(key, value)
            }

            SystemSettingKey.AUTO_ROTATE -> {
                val boolVal = value.booleanOrNull
                    ?: return SettingWriteOutcome(false, ErrorCodes.ERR_INVALID_PARAMS, "auto_rotate 必须为布尔值", false, "none", value)
                val targetInt = if (boolVal) 1 else 0
                if (runCatching { Settings.System.canWrite(appContext) }.getOrDefault(false)) {
                    val ok = runCatching {
                        Settings.System.putInt(appContext.contentResolver, Settings.System.ACCELEROMETER_ROTATION, targetInt)
                    }.getOrDefault(false)
                    val readback = runCatching {
                        Settings.System.getInt(appContext.contentResolver, Settings.System.ACCELEROMETER_ROTATION)
                    }.getOrNull()
                    if (ok && readback == targetInt) {
                        return SettingWriteOutcome(true, ErrorCodes.OK, "success", true, "android_settings_system", value, JsonPrimitive(readback == 1))
                    }
                }
                writeViaShizuku(key, value)
            }

            SystemSettingKey.DND -> {
                val modeStr = value.content.lowercase(Locale.US)
                val nm = appContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                if (nm != null && runCatching { nm.isNotificationPolicyAccessGranted }.getOrDefault(false)) {
                    val targetFilter = when (modeStr) {
                        "off" -> NotificationManager.INTERRUPTION_FILTER_ALL
                        "priority" -> NotificationManager.INTERRUPTION_FILTER_PRIORITY
                        "none" -> NotificationManager.INTERRUPTION_FILTER_NONE
                        "alarms" -> NotificationManager.INTERRUPTION_FILTER_ALARMS
                        else -> null
                    }
                    if (targetFilter != null) {
                        val setOk = runCatching {
                            nm.setInterruptionFilter(targetFilter)
                            true
                        }.getOrDefault(false)
                        if (setOk) {
                            val actualFilter = runCatching { nm.currentInterruptionFilter }.getOrNull()
                            if (actualFilter == targetFilter) {
                                return SettingWriteOutcome(true, ErrorCodes.OK, "success", true, "android_notification_manager", value, JsonPrimitive(modeStr))
                            }
                        }
                    }
                }
                writeViaShizuku(key, value)
            }

            SystemSettingKey.WIFI,
            SystemSettingKey.BLUETOOTH,
            SystemSettingKey.LOCATION,
            SystemSettingKey.AIRPLANE_MODE,
            -> writeViaShizuku(key, value)
        }
    }

    private fun readVolume(key: SystemSettingKey): SettingReadEntry {
        val am = appContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            ?: return SettingReadEntry(key, false, JsonNull, "android_audio_manager")
        val stream = keyToAudioStream(key)
        return try {
            val cur = am.getStreamVolume(stream)
            val max = am.getStreamMaxVolume(stream)
            val min = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) am.getStreamMinVolume(stream) else 0
            val pct = if (max > min) ((cur - min) * 100 / (max - min)) else 0
            SettingReadEntry(
                key = key,
                available = true,
                value = JsonPrimitive(cur),
                channel = "android_audio_manager",
                extra = mapOf(
                    "min" to JsonPrimitive(min),
                    "max" to JsonPrimitive(max),
                    "percent" to JsonPrimitive(pct),
                ),
            )
        } catch (_: Exception) {
            SettingReadEntry(key, false, JsonNull, "android_audio_manager")
        }
    }

    private fun writeVolume(key: SystemSettingKey, value: JsonPrimitive): SettingWriteOutcome {
        val target = value.intOrNull
            ?: return SettingWriteOutcome(false, ErrorCodes.ERR_INVALID_PARAMS, "${key.wireName} 必须为整数", false, "none", value)
        val am = appContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            ?: return SettingWriteOutcome(false, ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, "AudioManager 不可用", false, "android_audio_manager", value)
        val stream = keyToAudioStream(key)
        val min = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) runCatching { am.getStreamMinVolume(stream) }.getOrDefault(0) else 0
        val max = runCatching { am.getStreamMaxVolume(stream) }.getOrDefault(15)
        if (target !in min..max) {
            return SettingWriteOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "${key.wireName} 必须在 $min..$max 之间（当前设备范围）",
                verified = false,
                channel = "android_audio_manager",
                requestedValue = value,
                extra = mapOf("min" to JsonPrimitive(min), "max" to JsonPrimitive(max)),
            )
        }
        try {
            am.setStreamVolume(stream, target, 0)
            val readback = am.getStreamVolume(stream)
            if (readback == target) {
                return SettingWriteOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    verified = true,
                    channel = "android_audio_manager",
                    requestedValue = value,
                    actualValue = JsonPrimitive(readback),
                    extra = mapOf("min" to JsonPrimitive(min), "max" to JsonPrimitive(max)),
                )
            }
        } catch (_: SecurityException) {
            // DND 期间改铃声/通知音量可能抛 SecurityException，尝试 Shizuku 兜底；不行则明确报错
        } catch (_: Exception) {
            // 尝试 Shizuku 兜底
        }
        val shizukuFallback = writeViaShizuku(key, value)
        return if (shizukuFallback.ok) {
            shizukuFallback
        } else {
            SettingWriteOutcome(
                ok = false,
                code = if (shizukuOps.currentStatus() != ShizukuStatus.READY) ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE else shizukuFallback.code,
                message = "设置 ${key.wireName} 未生效（可能受勿扰策略或系统音量锁定限制，不假成功）",
                verified = false,
                channel = "android_audio_manager",
                requestedValue = value,
                actualValue = runCatching { JsonPrimitive(am.getStreamVolume(stream)) }.getOrNull(),
                extra = mapOf("min" to JsonPrimitive(min), "max" to JsonPrimitive(max)),
            )
        }
    }

    private fun readViaShizukuFallback(key: SystemSettingKey): SettingReadEntry {
        if (shizukuOps.currentStatus() != ShizukuStatus.READY) {
            return SettingReadEntry(key, false, JsonNull, "unavailable")
        }
        val reqJson = json.encodeToString(
            buildJsonObject {
                put("op", "get")
                put("key", key.wireName)
            },
        )
        val res = shizukuOps.executeSystemSettingOp(reqJson)
        if (res !is ShizukuOperationResult.Success) {
            return SettingReadEntry(key, false, JsonNull, "shizuku_failed")
        }
        val obj = runCatching { json.parseToJsonElement(res.value) as? JsonObject }.getOrNull()
            ?: return SettingReadEntry(key, false, JsonNull, "shizuku_parse_error")
        val available = (obj["available"] as? JsonPrimitive)?.booleanOrNull == true
        val v = obj["value"] ?: JsonNull
        return SettingReadEntry(key, available, v, "shizuku_settings")
    }

    private fun writeViaShizuku(
        key: SystemSettingKey,
        value: JsonPrimitive,
        extraParams: Map<String, JsonElement> = emptyMap(),
    ): SettingWriteOutcome {
        val status = shizukuOps.currentStatus()
        if (status != ShizukuStatus.READY) {
            return SettingWriteOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "修改 ${key.wireName} 需要 Shizuku 特权通道，当前状态不可用（${status.wireValue}），不假成功",
                verified = false,
                channel = "shizuku_unavailable",
                requestedValue = value,
                extra = mapOf("shizuku_status" to JsonPrimitive(status.wireValue)),
            )
        }
        val reqJson = json.encodeToString(
            buildJsonObject {
                put("op", "set")
                put("key", key.wireName)
                put("value", value)
                extraParams.forEach { (k, v) -> put(k, v) }
            },
        )
        return when (val res = shizukuOps.executeSystemSettingOp(reqJson)) {
            is ShizukuOperationResult.Failure -> SettingWriteOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                verified = false,
                channel = "shizuku_error",
                requestedValue = value,
            )
            is ShizukuOperationResult.Success -> {
                val obj = runCatching { json.parseToJsonElement(res.value) as? JsonObject }.getOrNull()
                    ?: return SettingWriteOutcome(false, ErrorCodes.ERR_ACTION_FAILED, "解析 settings.set 响应失败", false, "shizuku", value)
                val ok = (obj["ok"] as? JsonPrimitive)?.booleanOrNull == true
                val verified = (obj["verified"] as? JsonPrimitive)?.booleanOrNull == true
                val code = (obj["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: if (ok && verified) ErrorCodes.OK else ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE
                val message = (obj["message"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "failed"
                val channel = (obj["channel"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "shizuku"
                SettingWriteOutcome(
                    ok = ok && verified,
                    code = code,
                    message = message,
                    verified = verified,
                    channel = channel,
                    requestedValue = value,
                    actualValue = obj["actual_value"],
                )
            }
        }
    }

    private fun keyToAudioStream(key: SystemSettingKey): Int = when (key) {
        SystemSettingKey.VOLUME_MEDIA -> AudioManager.STREAM_MUSIC
        SystemSettingKey.VOLUME_RING -> AudioManager.STREAM_RING
        SystemSettingKey.VOLUME_ALARM -> AudioManager.STREAM_ALARM
        SystemSettingKey.VOLUME_NOTIFICATION -> AudioManager.STREAM_NOTIFICATION
        else -> AudioManager.STREAM_MUSIC
    }
}

// ---------------------------------------------------------------------------
// Unified SystemControlActionHandlers (notifications.act / settings.set / appops.set / app.permission_set)
// ---------------------------------------------------------------------------

class SystemControlActionHandlers(
    private val notificationBackend: ActiveNotificationBackend,
    private val settingsBackend: SystemSettingsBackend,
    private val shizukuOps: ShizukuSystemControlOperations = ShizukuManager,
    private val targetInspector: AppTargetInspector? = null,
    private val localPermissionReadbackChecker: ((packageName: String, permission: String) -> Boolean?)? = null,
    private val sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
) : SystemControlActionExecutor {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
        ignoreUnknownKeys = true
    }

    override fun executeSystemControlAction(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }
        return when (action) {
            NotificationActionHandler.ACTION_ACT ->
                NotificationActionHandler.handleAct(params, notificationBackend, sensitiveConfirmGate)
            ACTION_SETTINGS_SET -> handleSettingsSet(params)
            ACTION_APPOPS_SET -> handleAppOpsSet(params)
            ACTION_APP_PERMISSION_SET -> handleAppPermissionSet(params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的系统控制动作：$action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    // -----------------------------------------------------------------------
    // settings.set
    // -----------------------------------------------------------------------

    private fun handleSettingsSet(params: JsonObject): ActionExecutionOutcome {
        val rawKey = (params["key"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: return invalidParams(ACTION_SETTINGS_SET, "缺少必填字符串参数 key")
        val stream = (params["stream"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val key = SystemSettingKey.resolve(rawKey, stream)
            ?: return invalidParams(
                ACTION_SETTINGS_SET,
                "不支持修改的设置项 '$rawKey'（白名单：${SystemSettingKey.ALL_WIRE_NAMES.sorted().joinToString(", ")} 及 volume）",
            )

        val valueElem = params["value"]
        if (valueElem == null || valueElem is JsonNull || valueElem !is JsonPrimitive) {
            return invalidParams(ACTION_SETTINGS_SET, "缺少合法的基础类型参数 value")
        }

        val normalizedValue = validateSettingValue(key, valueElem)
            ?: return invalidParams(ACTION_SETTINGS_SET, "设置项 ${key.wireName} 的 value 格式或范围非法")

        val disableAuto = (params["disable_auto"] as? JsonPrimitive)?.booleanOrNull ?: true

        var requiredApproval = false
        if (key.requiresConfirm) {
            requiredApproval = true
            val gate = sensitiveConfirmGate
                ?: return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                    message = "本地确认闸门未就绪，拒绝修改高影响系统开关 ${key.wireName}",
                    localRequiresApproval = true,
                    auditSummary = "$ACTION_SETTINGS_SET 拒绝：确认闸门不可用 key=${key.wireName}",
                )
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_SETTINGS_SET,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = null,
                category = SensitiveActionCategory.SETTINGS_CHANGE,
                targetLabel = "${key.displayZh} -> ${normalizedValue.content}",
                detail = "将修改高影响系统开关：${key.displayZh}（${key.wireName}）\n目标值：${normalizedValue.content}",
                matchedKeyword = "系统设置",
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
            if (decision is ConfirmationGateDecision.Rejected) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("key", key.wireName)
                        put("verified", false)
                    },
                    auditSummary = "$ACTION_SETTINGS_SET 确认拦截：key=${key.wireName}, code=${decision.errorCode}",
                )
            }
        }

        val writeRes = settingsBackend.writeSetting(key, normalizedValue, disableAutoBrightness = disableAuto)
        val data = buildJsonObject {
            put("key", key.wireName)
            put("channel", writeRes.channel)
            put("verified", writeRes.verified)
            put("requested_value", writeRes.requestedValue)
            writeRes.actualValue?.let { put("actual_value", it) }
            writeRes.extra.forEach { (k, v) -> put(k, v) }
        }
        return ActionExecutionOutcome(
            ok = writeRes.ok && writeRes.verified,
            code = if (writeRes.ok && writeRes.verified) ErrorCodes.OK else writeRes.code,
            message = if (writeRes.ok && writeRes.verified) "success" else writeRes.message,
            localRequiresApproval = requiredApproval,
            data = data,
            auditSummary = "$ACTION_SETTINGS_SET ${if (writeRes.ok && writeRes.verified) "成功" else "失败(${writeRes.code})"}：key=${key.wireName}, val=${normalizedValue.content}, channel=${writeRes.channel}, verified=${writeRes.verified}",
        )
    }

    private fun validateSettingValue(key: SystemSettingKey, raw: JsonPrimitive): JsonPrimitive? {
        return when (key) {
            SystemSettingKey.BRIGHTNESS -> {
                val v = if (!raw.isString) raw.intOrNull else null
                if (v != null && v in 0..255) JsonPrimitive(v) else null
            }
            SystemSettingKey.BRIGHTNESS_MODE -> {
                val s = if (raw.isString) raw.content.trim().lowercase(Locale.US) else null
                if (s == "auto" || s == "manual") JsonPrimitive(s) else null
            }
            SystemSettingKey.VOLUME_MEDIA,
            SystemSettingKey.VOLUME_RING,
            SystemSettingKey.VOLUME_ALARM,
            SystemSettingKey.VOLUME_NOTIFICATION,
            -> {
                val v = if (!raw.isString) raw.intOrNull else null
                if (v != null && v in 0..100) JsonPrimitive(v) else null
            }
            SystemSettingKey.AUTO_ROTATE,
            SystemSettingKey.WIFI,
            SystemSettingKey.BLUETOOTH,
            SystemSettingKey.LOCATION,
            SystemSettingKey.AIRPLANE_MODE,
            -> {
                val b = if (!raw.isString) raw.booleanOrNull else null
                if (b != null) JsonPrimitive(b) else null
            }
            SystemSettingKey.DND -> {
                if (!raw.isString && raw.booleanOrNull != null) {
                    JsonPrimitive(if (raw.booleanOrNull == true) "priority" else "off")
                } else if (raw.isString) {
                    val s = raw.content.trim().lowercase(Locale.US)
                    if (s in setOf("off", "priority", "alarms", "none")) JsonPrimitive(s) else null
                } else {
                    null
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // appops.set
    // -----------------------------------------------------------------------

    private fun handleAppOpsSet(params: JsonObject): ActionExecutionOutcome {
        val packageName = RuntimePermissionCatalog.normalizePackageName(
            (params["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return invalidParams(ACTION_APPOPS_SET, "缺少合法的 package_name 参数")

        val opName = RuntimePermissionCatalog.normalizeAppOp(
            (params["op"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return invalidParams(ACTION_APPOPS_SET, "缺少合法的 op 参数（例如 READ_CLIPBOARD / CAMERA）")

        val mode = RuntimePermissionCatalog.normalizeAppOpMode(
            (params["mode"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return invalidParams(ACTION_APPOPS_SET, "mode 仅支持 allow / ignore / deny / default / foreground")

        if (RuntimePermissionCatalog.isEscalationAppOpGrant(opName, mode)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
                message = "禁止通过 appops.set 放行高危特权操作 $opName ($mode)",
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("op", opName)
                    put("requested_mode", mode)
                    put("verified", false)
                },
                auditSummary = "$ACTION_APPOPS_SET 提权拦截：pkg=$packageName, op=$opName, mode=$mode",
            )
        }

        val inspectedMeta = targetInspector?.inspect(packageName, includeUninstalled = false)
        if (targetInspector != null && inspectedMeta == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                message = "未找到已安装的目标应用：$packageName",
                data = buildJsonObject { put("package_name", packageName) },
                auditSummary = "$ACTION_APPOPS_SET 失败：未找到应用 $packageName",
            )
        }

        val effectiveMeta = inspectedMeta ?: AppTargetMetadata(packageName = packageName)
        when (val guard = AppManagementGuard.evaluateTarget(ACTION_APPOPS_SET, effectiveMeta)) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("op", opName)
                        put("verified", false)
                    },
                    auditSummary = "$ACTION_APPOPS_SET 安全护栏拒绝：pkg=$packageName (${guard.code})",
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "本地确认闸门未就绪，拒绝执行 $ACTION_APPOPS_SET",
                localRequiresApproval = true,
                auditSummary = "$ACTION_APPOPS_SET 拒绝：确认闸门不可用 pkg=$packageName",
            )

        val displayLabel = effectiveMeta.appLabel?.takeIf { it.isNotBlank() } ?: packageName
        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_APPOPS_SET,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = packageName,
                category = SensitiveActionCategory.PERMISSION_AUTH,
                targetLabel = "修改 AppOps: $displayLabel",
                detail = "将修改应用 AppOps 策略：\n应用：$displayLabel ($packageName)\n操作：$opName\n目标模式：$mode",
                matchedKeyword = "授权",
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
        ) {
            is ConfirmationGateDecision.Rejected -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("op", opName)
                        put("requested_mode", mode)
                        put("verified", false)
                    },
                    auditSummary = "$ACTION_APPOPS_SET 确认拦截：pkg=$packageName, op=$opName, code=${decision.errorCode}",
                )
            }
            else -> Unit
        }

        val shizukuStatus = shizukuOps.currentStatus()
        if (shizukuStatus != ShizukuStatus.READY) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 通道不可用（${shizukuStatus.wireValue}），无法执行 $ACTION_APPOPS_SET",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("op", opName)
                    put("requested_mode", mode)
                    put("shizuku_status", shizukuStatus.wireValue)
                    put("verified", false)
                },
                auditSummary = "$ACTION_APPOPS_SET 不可用：pkg=$packageName, shizuku_status=${shizukuStatus.wireValue}",
            )
        }

        val reqJson = json.encodeToString(
            buildJsonObject {
                put("op", "appops_set")
                put("package_name", packageName)
                put("appop", opName)
                put("mode", mode)
            },
        )
        return when (val res = shizukuOps.executePermissionOp(reqJson)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("op", opName)
                    put("requested_mode", mode)
                    put("verified", false)
                },
                auditSummary = "$ACTION_APPOPS_SET 失败：pkg=$packageName, op=$opName, code=${res.code}",
            )
            is ShizukuOperationResult.Success -> {
                val obj = runCatching { json.parseToJsonElement(res.value) as? JsonObject }.getOrNull()
                    ?: return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "解析 appops.set 响应失败",
                        localRequiresApproval = true,
                        auditSummary = "$ACTION_APPOPS_SET 响应解析失败：pkg=$packageName",
                    )
                val ok = (obj["ok"] as? JsonPrimitive)?.booleanOrNull == true
                val verified = (obj["verified"] as? JsonPrimitive)?.booleanOrNull == true
                val code = (obj["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: ErrorCodes.ERR_ACTION_FAILED
                val message = (obj["message"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "failed"
                val readback = (obj["readback_mode"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ActionExecutionOutcome(
                    ok = ok && verified,
                    code = if (ok && verified) ErrorCodes.OK else code,
                    message = if (ok && verified) "success" else message,
                    localRequiresApproval = true,
                    data = obj,
                    auditSummary = "$ACTION_APPOPS_SET ${if (ok && verified) "成功" else "失败($code)"}：pkg=$packageName, op=$opName, req=$mode, readback=${readback ?: "unknown"}, verified=$verified",
                )
            }
        }
    }

    // -----------------------------------------------------------------------
    // app.permission_set
    // -----------------------------------------------------------------------

    private fun handleAppPermissionSet(params: JsonObject): ActionExecutionOutcome {
        val packageName = RuntimePermissionCatalog.normalizePackageName(
            (params["package_name"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
        ) ?: return invalidParams(ACTION_APP_PERMISSION_SET, "缺少合法的 package_name 参数")

        val permission = when (
            val v = RuntimePermissionCatalog.validateRuntimePermission(
                (params["permission"] as? JsonPrimitive)?.takeIf { it.isString }?.content,
            )
        ) {
            is RuntimePermissionCatalog.PermissionValidationResult.Denied -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = v.code,
                    message = v.message,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("verified", false)
                    },
                    auditSummary = "$ACTION_APP_PERMISSION_SET 权限拒绝：pkg=$packageName (${v.code})",
                )
            }
            is RuntimePermissionCatalog.PermissionValidationResult.Allowed -> v.permission
        }

        val state = (params["state"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase(Locale.US)
        if (state != "grant" && state != "revoke") {
            return invalidParams(ACTION_APP_PERMISSION_SET, "state 仅支持 grant / revoke")
        }
        val expectedGranted = state == "grant"

        val inspectedMeta = targetInspector?.inspect(packageName, includeUninstalled = false)
        if (targetInspector != null && inspectedMeta == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_APP_NOT_FOUND,
                message = "未找到已安装的目标应用：$packageName",
                data = buildJsonObject { put("package_name", packageName) },
                auditSummary = "$ACTION_APP_PERMISSION_SET 失败：未找到应用 $packageName",
            )
        }

        val effectiveMeta = inspectedMeta ?: AppTargetMetadata(packageName = packageName)
        when (val guard = AppManagementGuard.evaluateTarget(ACTION_APP_PERMISSION_SET, effectiveMeta)) {
            is WindowGuardResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = guard.code,
                    message = guard.reason,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("permission", permission)
                        put("verified", false)
                    },
                    auditSummary = "$ACTION_APP_PERMISSION_SET 安全护栏拒绝：pkg=$packageName (${guard.code})",
                )
            }
            WindowGuardResult.Allowed -> Unit
        }

        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "本地确认闸门未就绪，拒绝执行 $ACTION_APP_PERMISSION_SET",
                localRequiresApproval = true,
                auditSummary = "$ACTION_APP_PERMISSION_SET 拒绝：确认闸门不可用 pkg=$packageName",
            )

        val displayLabel = effectiveMeta.appLabel?.takeIf { it.isNotBlank() } ?: packageName
        val verbZh = if (expectedGranted) "授予" else "撤销"
        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_APP_PERMISSION_SET,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = packageName,
                category = SensitiveActionCategory.PERMISSION_AUTH,
                targetLabel = "${verbZh}权限: $displayLabel",
                detail = "将${verbZh}应用运行时权限：\n应用：$displayLabel ($packageName)\n权限：$permission\n动作：$state",
                matchedKeyword = "授权",
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
        ) {
            is ConfirmationGateDecision.Rejected -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("package_name", packageName)
                        put("permission", permission)
                        put("requested_state", state)
                        put("verified", false)
                    },
                    auditSummary = "$ACTION_APP_PERMISSION_SET 确认拦截：pkg=$packageName, perm=$permission, code=${decision.errorCode}",
                )
            }
            else -> Unit
        }

        val shizukuStatus = shizukuOps.currentStatus()
        if (shizukuStatus != ShizukuStatus.READY) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 通道不可用（${shizukuStatus.wireValue}），无法执行 $ACTION_APP_PERMISSION_SET",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("permission", permission)
                    put("requested_state", state)
                    put("shizuku_status", shizukuStatus.wireValue)
                    put("verified", false)
                },
                auditSummary = "$ACTION_APP_PERMISSION_SET 不可用：pkg=$packageName, shizuku_status=${shizukuStatus.wireValue}",
            )
        }

        val reqJson = json.encodeToString(
            buildJsonObject {
                put("op", "permission_set")
                put("package_name", packageName)
                put("permission", permission)
                put("state", state)
            },
        )
        return when (val res = shizukuOps.executePermissionOp(reqJson)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("package_name", packageName)
                    put("permission", permission)
                    put("requested_state", state)
                    put("verified", false)
                },
                auditSummary = "$ACTION_APP_PERMISSION_SET 失败：pkg=$packageName, perm=$permission, code=${res.code}",
            )
            is ShizukuOperationResult.Success -> {
                val obj = runCatching { json.parseToJsonElement(res.value) as? JsonObject }.getOrNull()
                    ?: return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "解析 app.permission_set 响应失败",
                        localRequiresApproval = true,
                        auditSummary = "$ACTION_APP_PERMISSION_SET 响应解析失败：pkg=$packageName",
                    )
                val shizukuOk = (obj["ok"] as? JsonPrimitive)?.booleanOrNull == true
                val shizukuVerified = (obj["verified"] as? JsonPrimitive)?.booleanOrNull == true
                val localGranted = localPermissionReadbackChecker?.invoke(packageName, permission)
                val finalVerified = if (localGranted != null) {
                    shizukuOk && localGranted == expectedGranted
                } else {
                    shizukuOk && shizukuVerified
                }
                val code = if (finalVerified) {
                    ErrorCodes.OK
                } else {
                    (obj["code"] as? JsonPrimitive)?.takeIf { it.isString && it.content != ErrorCodes.OK }?.content
                        ?: ErrorCodes.ERR_ACTION_FAILED
                }
                val msg = if (finalVerified) {
                    "success"
                } else {
                    (obj["message"] as? JsonPrimitive)?.takeIf { it.isString && it.content != "success" }?.content
                        ?: "权限改写后本地回读校验未通过（expected_granted=$expectedGranted, local_granted=$localGranted，不返回假成功）"
                }
                val enriched = buildJsonObject {
                    obj.forEach { (k, v) -> put(k, v) }
                    put("verified", finalVerified)
                    localGranted?.let { put("local_readback_granted", it) }
                }
                ActionExecutionOutcome(
                    ok = finalVerified,
                    code = code,
                    message = msg,
                    localRequiresApproval = true,
                    data = enriched,
                    auditSummary = "$ACTION_APP_PERMISSION_SET ${if (finalVerified) "成功" else "失败($code)"}：pkg=$packageName, perm=$permission, state=$state, verified=$finalVerified",
                )
            }
        }
    }

    private fun invalidParams(action: String, message: String): ActionExecutionOutcome =
        ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "$action 参数非法：$message",
            auditSummary = "$action 参数非法：$message",
        )

    companion object {
        const val ACTION_SETTINGS_SET = "settings.set"
        const val ACTION_APPOPS_SET = "appops.set"
        const val ACTION_APP_PERMISSION_SET = "app.permission_set"

        fun createAndroid(
            context: Context,
            sensitiveConfirmGate: SensitiveConfirmationGate?,
            isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
        ): SystemControlActionHandlers {
            val appCtx = context.applicationContext
            return SystemControlActionHandlers(
                notificationBackend = AndroidActiveNotificationBackend(appCtx),
                settingsBackend = AndroidSystemSettingsBackend(appCtx, ShizukuManager),
                shizukuOps = ShizukuManager,
                targetInspector = AndroidAppTargetInspector(appCtx),
                localPermissionReadbackChecker = { pkg, perm ->
                    runCatching {
                        appCtx.packageManager.checkPermission(perm, pkg) == PackageManager.PERMISSION_GRANTED
                    }.getOrNull()
                },
                sensitiveConfirmGate = sensitiveConfirmGate,
                isPausedProvider = isPausedProvider,
            )
        }
    }
}
