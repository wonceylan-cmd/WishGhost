package io.github.wonceylan.wishghost.program

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.EventSeqStore
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.service.NotificationSanitizer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Collections
import java.util.TimeZone
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * 定时触发器系统调度后端（AlarmManager 抽象，便于 JVM 单测）。
 */
interface ProgramTriggerAlarmBackend {
    fun schedule(triggerId: String, triggerAtMs: Long): Boolean
    fun cancel(triggerId: String)
}

object NoOpProgramTriggerAlarmBackend : ProgramTriggerAlarmBackend {
    override fun schedule(triggerId: String, triggerAtMs: Long): Boolean = true
    override fun cancel(triggerId: String) = Unit
}

/**
 * 触发执行事件上报接口。
 */
fun interface ProgramTriggerEventSender {
    fun sendTriggerEvent(payload: ProgramTriggerEventPayload): Boolean
}

/**
 * 运行态触发器输入钩子（挂在 ExecutorRuntimeState，供通知监听、无障碍前台变化与 AlarmReceiver 调用）。
 * 无启用的触发器时均为 O(1) 快速返回，零轮询开销。
 */
interface ProgramTriggerRuntimeHook {
    fun hasEnabledNotificationTriggerForPackage(packageName: String?): Boolean
    fun hasEnabledAppOpenTriggers(): Boolean
    fun onNotificationPosted(
        packageName: String,
        title: String?,
        text: String?,
        isOngoing: Boolean,
        nowMs: Long = System.currentTimeMillis(),
    )
    fun onForegroundAppChanged(
        packageName: String?,
        className: String?,
        isListenerActive: Boolean,
        nowMs: Long = System.currentTimeMillis(),
    )
    fun onAlarmFired(triggerId: String, nowMs: Long = System.currentTimeMillis())
}

data class TriggerDispatchResult(
    val triggerId: String,
    val programName: String,
    val executed: Boolean,
    val ok: Boolean,
    val code: String,
    val skippedReason: String? = null,
    val eventSent: Boolean = false,
)

/**
 * 经现有加密事件通道向脑端上报程序触发执行事件。
 * 外层使用 `event.notification`（兼容现有未改动的盲中继 `/v1/events` 白名单），
 * 内层载荷为 `ProgramTriggerEventPayload`（`event = "program_triggered"`），绝不含敏感参数值或通知原文。
 */
class EncryptedProgramTriggerEventSender(
    private val configProvider: () -> PairingConfig?,
    private val phoneKeys: PhoneKeyProvider,
    private val eventSeqStore: EventSeqStore,
    private val isPausedProvider: () -> Boolean,
    private val envelopeSender: (String) -> Boolean,
    private val canSendProvider: () -> Boolean = { true },
    private val nowSecProvider: () -> Long = { System.currentTimeMillis() / 1000L },
    private val taskIdFactory: () -> String = { "evt-ptrg-${UUID.randomUUID().toString().take(16)}" },
    private val sendLock: Any = eventSeqStore.sendLock,
) : ProgramTriggerEventSender {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    override fun sendTriggerEvent(payload: ProgramTriggerEventPayload): Boolean {
        if (isPausedProvider()) return false
        val matchedPkg = payload.matchedPackage
        if (!matchedPkg.isNullOrBlank() &&
            (SecurityBlacklist.isSelfPackage(matchedPkg) || SecurityBlacklist.isPackageBlacklisted(matchedPkg))
        ) {
            return false
        }
        val config = configProvider() ?: return false
        if (!canSendProvider()) return false

        val brainEcdhPubKey = runCatching {
            PublicKeyCodec.fromSpkiBase64(config.effectiveBrainEcdhPubKey(), "brain_ecdh_pubkey")
        }.getOrNull() ?: return false

        synchronized(sendLock) {
            if (isPausedProvider() || !canSendProvider()) return false
            val seq = eventSeqStore.nextSeq()
            val rawEnvelopeJson = runCatching {
                val env = EnvelopeCodec.sealEnvelope(
                    msgType = CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION,
                    taskId = taskIdFactory(),
                    seq = seq,
                    senderId = config.deviceId,
                    recipientId = config.brainId,
                    innerPayloadJson = json.encodeToString(payload),
                    senderKeys = phoneKeys,
                    recipientEcdhPubKey = brainEcdhPubKey,
                    issuedAtSec = nowSecProvider(),
                    ttlSeconds = CryptoConstants.DEFAULT_TTL_SECONDS,
                )
                EnvelopeCodec.encodeEnvelopeJson(env)
            }.getOrNull() ?: return false

            return runCatching { envelopeSender(rawEnvelopeJson) }.getOrDefault(false)
        }
    }
}

/**
 * Guarded Program 触发器协调器（纯 Kotlin 线程安全，支持 JVM 单测）：
 * - 统一管理 bind / list / delete / enable / disable（默认关，本地持久化）；
 * - 定时（AlarmManager 一次性/每日）、通知关键词（复用现有通知监听与脱敏/OTP 屏蔽）、
 *   应用打开（仅在无障碍监听活跃时按前台切换边沿判定，待机零轮询）；
 * - 触发执行复用统一 programRunner（过全部安全策略、确认档、硬封顶与审计），并经 events 上报脑端。
 */
class ProgramTriggerCoordinator(
    private val programStore: GuardedProgramStore,
    private val triggerStore: ProgramTriggerStore,
    private val alarmBackend: ProgramTriggerAlarmBackend = NoOpProgramTriggerAlarmBackend,
    private val eventSender: ProgramTriggerEventSender = ProgramTriggerEventSender { false },
    private val isPausedProvider: () -> Boolean = { false },
    private val auditLogger: (
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        redactedCount: Int,
        summary: String,
    ) -> Unit = { _, _, _, _, _, _ -> },
    private val programRunner: (
        taskId: String,
        programName: String,
        args: JsonObject,
        triggerContextVars: Map<String, JsonPrimitive>,
    ) -> ActionExecutionOutcome = { _, _, _, _ ->
        ActionExecutionOutcome(false, ErrorCodes.ERR_ACTION_FAILED, "未配置触发程序执行器")
    },
    private val asyncDispatcher: ((() -> Unit) -> Unit)? = null,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val nowSecProvider: () -> Long = { nowMsProvider() / 1000L },
    private val timeZoneProvider: () -> TimeZone = { TimeZone.getDefault() },
    private val triggerIdFactory: () -> String = { "trg-${UUID.randomUUID().toString().replace("-", "").take(12)}" },
    private val taskIdFactory: () -> String = { "trg-run-${UUID.randomUUID().toString().replace("-", "").take(16)}" },
) : ProgramTriggerRuntimeHook {

    private val lock = Any()
    private val inFlightTriggers = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())

    // 快速无锁索引缓存（用于通知监听与无障碍热路径 O(1) 判定）
    @Volatile
    private var enabledNotificationPackagesLower: Set<String> = emptySet()

    @Volatile
    private var hasEnabledAppOpenFlag: Boolean = false

    @Volatile
    private var lastObservedForegroundPackage: String? = null

    init {
        refreshFastIndexes()
    }

    fun refreshFastIndexes() {
        val all = triggerStore.list()
        val notifPkgs = HashSet<String>()
        var anyAppOpen = false
        for (t in all) {
            if (!t.enabled) continue
            when (t.type) {
                ProgramTriggerParser.TYPE_NOTIFICATION -> {
                    t.config.packageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let { notifPkgs.add(it) }
                }
                ProgramTriggerParser.TYPE_APP_OPEN -> {
                    anyAppOpen = true
                }
            }
        }
        enabledNotificationPackagesLower = notifPkgs
        hasEnabledAppOpenFlag = anyAppOpen
    }

    override fun hasEnabledNotificationTriggerForPackage(packageName: String?): Boolean {
        val pkgs = enabledNotificationPackagesLower
        if (pkgs.isEmpty()) return false
        val normalized = packageName?.trim()?.lowercase() ?: return false
        return normalized in pkgs
    }

    override fun hasEnabledAppOpenTriggers(): Boolean = hasEnabledAppOpenFlag

    fun handleTriggerAction(params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行 program.trigger",
                auditSummary = "program.trigger 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }
        val opRaw = (params["op"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val op = ProgramTriggerParser.normalizeOp(opRaw)
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "program.trigger 参数 op 仅支持 bind / list / delete / enable / disable",
                auditSummary = "program.trigger 参数非法：op",
            )
        return when (op) {
            ProgramTriggerParser.OP_BIND -> handleBind(params)
            ProgramTriggerParser.OP_LIST -> handleList(params)
            ProgramTriggerParser.OP_DELETE -> handleDelete(params)
            ProgramTriggerParser.OP_ENABLE -> handleSetEnabled(params, true)
            ProgramTriggerParser.OP_DISABLE -> handleSetEnabled(params, false)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "不支持的 program.trigger 操作: $opRaw",
                auditSummary = "program.trigger 参数非法：op=$opRaw",
            )
        }
    }

    private fun handleBind(params: JsonObject): ActionExecutionOutcome {
        val nowMs = nowMsProvider()
        val spec = when (val parsed = ProgramTriggerParser.parseBindParams(params, nowMs)) {
            is TriggerValidationResult.Invalid -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = parsed.errorCode,
                    message = "program.trigger(bind) 参数非法：${parsed.message}",
                    auditSummary = "program.trigger.bind 拒绝：${parsed.errorCode} (${parsed.message})",
                    localRequiresApproval = parsed.errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                )
            }
            is TriggerValidationResult.Valid -> parsed.value
        }

        if (programStore.get(spec.programName) == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_PROGRAM_NOT_FOUND,
                message = "未找到已保存的程序: ${spec.programName}",
                auditSummary = "program.trigger.bind 失败：${ErrorCodes.ERR_PROGRAM_NOT_FOUND} (${spec.programName})",
            )
        }

        val saved = synchronized(lock) {
            val all = triggerStore.list()
            val effectiveId = spec.triggerId ?: triggerIdFactory()
            val existing = all.firstOrNull { it.triggerId == effectiveId }
            if (existing == null) {
                if (all.size >= ProgramTriggerParser.MAX_TRIGGERS_TOTAL) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_TRIGGER_LIMIT_EXCEEDED,
                        message = "触发器总数已达上限（${ProgramTriggerParser.MAX_TRIGGERS_TOTAL}）",
                        auditSummary = "program.trigger.bind 拒绝：${ErrorCodes.ERR_TRIGGER_LIMIT_EXCEEDED} (total=${all.size})",
                    )
                }
                val perProgCount = all.count { it.programName == spec.programName }
                if (perProgCount >= ProgramTriggerParser.MAX_TRIGGERS_PER_PROGRAM) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_TRIGGER_LIMIT_EXCEEDED,
                        message = "程序 ${spec.programName} 绑定触发器数量已达上限（${ProgramTriggerParser.MAX_TRIGGERS_PER_PROGRAM}）",
                        auditSummary = "program.trigger.bind 拒绝：${ErrorCodes.ERR_TRIGGER_LIMIT_EXCEEDED} (program=${spec.programName})",
                    )
                }
            }

            val nowSec = nowSecProvider()
            val trigger = StoredProgramTrigger(
                triggerId = effectiveId,
                programName = spec.programName,
                type = spec.type,
                enabled = spec.enabled,
                config = spec.config,
                args = spec.args,
                createdAtSec = existing?.createdAtSec ?: nowSec,
                updatedAtSec = nowSec,
                lastTriggeredAtMs = existing?.lastTriggeredAtMs,
                triggerCount = existing?.triggerCount ?: 0L,
                lastResultCode = existing?.lastResultCode,
            )
            // 先取消旧定时闹钟（如覆盖更新）
            if (existing != null && existing.type == ProgramTriggerParser.TYPE_SCHEDULE) {
                alarmBackend.cancel(existing.triggerId)
            }
            val persisted = triggerStore.save(trigger)
            syncScheduleAlarmLocked(persisted, nowMs)
            refreshFastIndexes()
            persisted
        }

        val tz = timeZoneProvider()
        val data = buildJsonObject {
            put("trigger", ProgramTriggerParser.toMetadataJson(saved, nowMs, tz))
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "program.trigger.bind 成功：id=${saved.triggerId}, program=${saved.programName}, type=${saved.type}, enabled=${saved.enabled}",
        )
    }

    private fun handleList(params: JsonObject): ActionExecutionOutcome {
        val filterProgram = (params["program_name"] ?: params["name"])
            ?.let { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.trim()?.takeIf { s -> s.isNotEmpty() } }
        val filterType = (params["type"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val filterEnabled = (params["enabled"] as? JsonPrimitive)?.booleanOrNull

        val nowMs = nowMsProvider()
        val tz = timeZoneProvider()
        val items = triggerStore.list().filter { item ->
            (filterProgram == null || item.programName == filterProgram) &&
                (filterType == null || item.type == filterType) &&
                (filterEnabled == null || item.enabled == filterEnabled)
        }

        val data = buildJsonObject {
            put("count", items.size)
            put("enabled_count", items.count { it.enabled })
            put(
                "triggers",
                buildJsonArray {
                    items.forEach { add(ProgramTriggerParser.toMetadataJson(it, nowMs, tz)) }
                },
            )
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "program.trigger.list 成功：count=${items.size}, enabled=${items.count { it.enabled }}",
        )
    }

    private fun handleDelete(params: JsonObject): ActionExecutionOutcome {
        val triggerId = (params["trigger_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
        if (!ProgramTriggerParser.isValidTriggerId(triggerId)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "program.trigger(delete) 参数 trigger_id 非法",
                auditSummary = "program.trigger.delete 参数非法：trigger_id",
            )
        }
        val deleted = synchronized(lock) {
            val existing = triggerStore.get(triggerId) ?: return@synchronized null
            if (existing.type == ProgramTriggerParser.TYPE_SCHEDULE) {
                alarmBackend.cancel(existing.triggerId)
            }
            triggerStore.delete(triggerId)
            refreshFastIndexes()
            existing
        } ?: return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_TRIGGER_NOT_FOUND,
            message = "未找到触发器: $triggerId",
            auditSummary = "program.trigger.delete 失败：${ErrorCodes.ERR_TRIGGER_NOT_FOUND} ($triggerId)",
        )

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("trigger_id", deleted.triggerId)
                put("program_name", deleted.programName)
                put("deleted", true)
            },
            auditSummary = "program.trigger.delete 成功：id=${deleted.triggerId}, program=${deleted.programName}",
        )
    }

    private fun handleSetEnabled(params: JsonObject, enabled: Boolean): ActionExecutionOutcome {
        val opName = if (enabled) "enable" else "disable"
        val triggerId = (params["trigger_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
        if (!ProgramTriggerParser.isValidTriggerId(triggerId)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "program.trigger($opName) 参数 trigger_id 非法",
                auditSummary = "program.trigger.$opName 参数非法：trigger_id",
            )
        }

        val nowMs = nowMsProvider()
        val updated = synchronized(lock) {
            val existing = triggerStore.get(triggerId) ?: return@synchronized null
            if (enabled && programStore.get(existing.programName) == null) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_PROGRAM_NOT_FOUND,
                    message = "绑定程序不存在，无法启用触发器: ${existing.programName}",
                    auditSummary = "program.trigger.enable 失败：${ErrorCodes.ERR_PROGRAM_NOT_FOUND} (${existing.programName})",
                )
            }
            if (enabled && existing.type == ProgramTriggerParser.TYPE_SCHEDULE &&
                existing.config.mode == ProgramTriggerParser.SCHEDULE_MODE_ONCE
            ) {
                val nextMs = ProgramTriggerParser.computeNextScheduleFireAtMs(existing.config, nowMs, timeZoneProvider())
                if (nextMs == null) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "一次性定时触发器的 trigger_at_ms 已过期，请重新绑定未来时间",
                        auditSummary = "program.trigger.enable 拒绝：once 时间已过期 ($triggerId)",
                    )
                }
            }
            val next = existing.copy(
                enabled = enabled,
                updatedAtSec = nowSecProvider(),
            )
            triggerStore.save(next)
            syncScheduleAlarmLocked(next, nowMs)
            refreshFastIndexes()
            next
        } ?: return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_TRIGGER_NOT_FOUND,
            message = "未找到触发器: $triggerId",
            auditSummary = "program.trigger.$opName 失败：${ErrorCodes.ERR_TRIGGER_NOT_FOUND} ($triggerId)",
        )

        val tz = timeZoneProvider()
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("trigger", ProgramTriggerParser.toMetadataJson(updated, nowMs, tz))
            },
            auditSummary = "program.trigger.$opName 成功：id=${updated.triggerId}, program=${updated.programName}, enabled=${updated.enabled}",
        )
    }

    /**
     * 供 program.list 使用的程序触发器摘要（绝不泄露 args 值）。
     */
    fun summarizeForProgram(programName: String): JsonObject {
        val list = triggerStore.listByProgram(programName)
        return buildJsonObject {
            put("total", list.size)
            put("enabled", list.count { it.enabled })
            put(
                "items",
                buildJsonArray {
                    for (t in list) {
                        add(
                            buildJsonObject {
                                put("trigger_id", t.triggerId)
                                put("type", t.type)
                                put("enabled", t.enabled)
                                put("summary", ProgramTriggerParser.formatCompactSummary(t))
                            },
                        )
                    }
                },
            )
        }
    }

    /**
     * 当程序被删除时联动清理并取消所有绑定触发器与 AlarmManager 定时任务。
     */
    fun deleteTriggersForProgram(programName: String): Int = synchronized(lock) {
        val removed = triggerStore.deleteByProgram(programName)
        for (t in removed) {
            if (t.type == ProgramTriggerParser.TYPE_SCHEDULE) {
                alarmBackend.cancel(t.triggerId)
            }
        }
        if (removed.isNotEmpty()) {
            refreshFastIndexes()
        }
        removed.size
    }

    /**
     * 开机/覆盖安装/服务启动后恢复全部已启用的定时触发器（一次性已过期的自动置关）。
     */
    fun restoreScheduledAlarms(nowMs: Long = nowMsProvider()): Int = synchronized(lock) {
        if (isPausedProvider()) return@synchronized 0
        val tz = timeZoneProvider()
        var restored = 0
        for (trigger in triggerStore.list()) {
            if (trigger.type != ProgramTriggerParser.TYPE_SCHEDULE) continue
            if (!trigger.enabled) {
                alarmBackend.cancel(trigger.triggerId)
                continue
            }
            if (programStore.get(trigger.programName) == null) {
                alarmBackend.cancel(trigger.triggerId)
                continue
            }
            val nextAt = ProgramTriggerParser.computeNextScheduleFireAtMs(trigger.config, nowMs, tz)
            if (nextAt != null) {
                if (alarmBackend.schedule(trigger.triggerId, nextAt)) {
                    restored++
                }
            } else if (trigger.config.mode == ProgramTriggerParser.SCHEDULE_MODE_ONCE) {
                // 一次性触发已错过则自动关闭，避免反复处理
                triggerStore.save(trigger.copy(enabled = false, updatedAtSec = nowSecProvider()))
                alarmBackend.cancel(trigger.triggerId)
            }
        }
        refreshFastIndexes()
        restored
    }

    override fun onAlarmFired(triggerId: String, nowMs: Long) {
        val dispatcher = asyncDispatcher
        if (dispatcher != null) {
            dispatcher { dispatchAlarmTrigger(triggerId, nowMs) }
        } else {
            dispatchAlarmTrigger(triggerId, nowMs)
        }
    }

    fun dispatchAlarmTrigger(triggerId: String, nowMs: Long = nowMsProvider()): TriggerDispatchResult {
        val trigger = synchronized(lock) {
            triggerStore.get(triggerId)
        } ?: return TriggerDispatchResult(
            triggerId = triggerId,
            programName = "",
            executed = false,
            ok = false,
            code = ErrorCodes.ERR_TRIGGER_NOT_FOUND,
            skippedReason = "trigger_not_found",
        )

        if (!trigger.enabled || trigger.type != ProgramTriggerParser.TYPE_SCHEDULE) {
            return TriggerDispatchResult(
                triggerId = trigger.triggerId,
                programName = trigger.programName,
                executed = false,
                ok = false,
                code = ErrorCodes.OK,
                skippedReason = "trigger_disabled",
            )
        }

        // 先按模式更新下一次闹钟或关闭一次性触发器，避免重入或漏排
        synchronized(lock) {
            val latest = triggerStore.get(triggerId)
            if (latest != null && latest.enabled && latest.type == ProgramTriggerParser.TYPE_SCHEDULE) {
                when (latest.config.mode) {
                    ProgramTriggerParser.SCHEDULE_MODE_ONCE -> {
                        triggerStore.save(latest.copy(enabled = false, updatedAtSec = nowSecProvider()))
                        alarmBackend.cancel(latest.triggerId)
                        refreshFastIndexes()
                    }
                    ProgramTriggerParser.SCHEDULE_MODE_DAILY -> {
                        val nextAt = ProgramTriggerParser.computeNextScheduleFireAtMs(
                            latest.config,
                            nowMs + 1_000L,
                            timeZoneProvider(),
                        )
                        if (nextAt != null) {
                            alarmBackend.schedule(latest.triggerId, nextAt)
                        }
                    }
                }
            }
        }

        return executeMatchedTrigger(trigger, matchedPackage = null, nowMs = nowMs)
    }

    override fun onNotificationPosted(
        packageName: String,
        title: String?,
        text: String?,
        isOngoing: Boolean,
        nowMs: Long,
    ) {
        if (!hasEnabledNotificationTriggerForPackage(packageName)) return
        val dispatcher = asyncDispatcher
        if (dispatcher != null) {
            dispatcher { evaluateNotificationAndTrigger(packageName, title, text, isOngoing, nowMs) }
        } else {
            evaluateNotificationAndTrigger(packageName, title, text, isOngoing, nowMs)
        }
    }

    fun evaluateNotificationAndTrigger(
        packageName: String,
        title: String?,
        text: String?,
        isOngoing: Boolean,
        nowMs: Long = nowMsProvider(),
    ): List<TriggerDispatchResult> {
        val pkg = packageName.trim()
        if (pkg.isEmpty() || SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            return emptyList()
        }
        if (isPausedProvider()) return emptyList()

        // 与通知监听/通知查询保持同一安全口径：先脱敏截断并屏蔽 OTP/验证码通知，绝不对验证码原文做触发匹配
        val sanitizedTitle = NotificationSanitizer.sanitizeField(title, NotificationSanitizer.DEFAULT_MAX_TITLE_LENGTH).text
        val sanitizedText = NotificationSanitizer.sanitizeField(text, NotificationSanitizer.DEFAULT_MAX_TEXT_LENGTH).text
        if (isOtpLikeNotification(title, text, sanitizedTitle, sanitizedText)) {
            return emptyList()
        }

        val candidates = triggerStore.list().filter { trigger ->
            ProgramTriggerParser.matchesNotification(
                trigger = trigger,
                packageName = pkg,
                sanitizedTitle = sanitizedTitle,
                sanitizedText = sanitizedText,
                isOngoing = isOngoing,
            )
        }
        if (candidates.isEmpty()) return emptyList()

        return candidates.map { trigger ->
            executeMatchedTrigger(trigger, matchedPackage = pkg, nowMs = nowMs)
        }
    }

    override fun onForegroundAppChanged(
        packageName: String?,
        className: String?,
        isListenerActive: Boolean,
        nowMs: Long,
    ) {
        if (!isListenerActive || !hasEnabledAppOpenTriggers()) return
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return
        val prev = lastObservedForegroundPackage
        lastObservedForegroundPackage = pkg
        if (prev != null && prev.equals(pkg, ignoreCase = true)) {
            return
        }
        val dispatcher = asyncDispatcher
        if (dispatcher != null) {
            dispatcher { evaluateAppOpenAndTrigger(pkg, isListenerActive = true, nowMs = nowMs) }
        } else {
            evaluateAppOpenAndTrigger(pkg, isListenerActive = true, nowMs = nowMs)
        }
    }

    fun evaluateAppOpenAndTrigger(
        packageName: String?,
        isListenerActive: Boolean,
        nowMs: Long = nowMsProvider(),
    ): List<TriggerDispatchResult> {
        // 硬约束：仅在已有任务/无障碍监听活跃时判定，待机零轮询
        if (!isListenerActive) return emptyList()
        if (isPausedProvider()) return emptyList()
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
            return emptyList()
        }
        val candidates = triggerStore.list().filter { trigger ->
            ProgramTriggerParser.matchesAppOpen(trigger, pkg)
        }
        if (candidates.isEmpty()) return emptyList()
        return candidates.map { trigger ->
            executeMatchedTrigger(trigger, matchedPackage = pkg, nowMs = nowMs)
        }
    }

    private fun executeMatchedTrigger(
        trigger: StoredProgramTrigger,
        matchedPackage: String?,
        nowMs: Long,
    ): TriggerDispatchResult {
        val taskId = taskIdFactory()
        if (isPausedProvider()) {
            auditLogger(
                taskId,
                "program.trigger.blocked",
                ErrorCodes.ERR_EXECUTOR_PAUSED,
                true,
                0,
                "触发器拦截（一键停用）：id=${trigger.triggerId}, type=${trigger.type}, program=${trigger.programName}",
            )
            return TriggerDispatchResult(
                triggerId = trigger.triggerId,
                programName = trigger.programName,
                executed = false,
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                skippedReason = "paused",
            )
        }

        // 冷却防抖检查
        val lastAt = trigger.lastTriggeredAtMs
        val cooldownMs = trigger.config.cooldownSec.toLong() * 1000L
        if (lastAt != null && (nowMs - lastAt) in 0L until cooldownMs) {
            return TriggerDispatchResult(
                triggerId = trigger.triggerId,
                programName = trigger.programName,
                executed = false,
                ok = false,
                code = ErrorCodes.OK,
                skippedReason = "cooldown",
            )
        }

        if (!inFlightTriggers.add(trigger.triggerId)) {
            return TriggerDispatchResult(
                triggerId = trigger.triggerId,
                programName = trigger.programName,
                executed = false,
                ok = false,
                code = ErrorCodes.OK,
                skippedReason = "in_flight",
            )
        }

        return try {
            auditLogger(
                taskId,
                "program.trigger.fired",
                ErrorCodes.OK,
                false,
                0,
                "触发器命中：id=${trigger.triggerId}, type=${trigger.type}, program=${trigger.programName}, pkg=${matchedPackage ?: "-"}",
            )

            val triggerContextVars = LinkedHashMap<String, JsonPrimitive>().apply {
                put("_trigger_id", JsonPrimitive(trigger.triggerId))
                put("_trigger_type", JsonPrimitive(trigger.type))
                if (!matchedPackage.isNullOrBlank()) {
                    put("_trigger_package", JsonPrimitive(matchedPackage))
                }
            }

            val startMs = nowMsProvider()
            val outcome = runCatching {
                programRunner(taskId, trigger.programName, trigger.args, triggerContextVars)
            }.getOrElse { err ->
                ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "触发程序执行异常：${err.javaClass.simpleName}",
                    auditSummary = "触发程序执行异常：${err.javaClass.simpleName}",
                )
            }
            val durationMs = (nowMsProvider() - startMs).coerceAtLeast(0L)

            // 更新触发统计
            synchronized(lock) {
                val current = triggerStore.get(trigger.triggerId)
                if (current != null) {
                    triggerStore.save(
                        current.copy(
                            lastTriggeredAtMs = nowMs,
                            triggerCount = current.triggerCount + 1L,
                            lastResultCode = outcome.code,
                            updatedAtSec = nowSecProvider(),
                        ),
                    )
                }
            }

            val phase = if (outcome.ok) "completed" else "failed"
            val summary = "trigger=${trigger.triggerId}(${trigger.type}) -> program=${trigger.programName} $phase(${outcome.code}) in ${durationMs}ms"
            auditLogger(
                taskId,
                "program.trigger.$phase",
                outcome.code,
                outcome.localRequiresApproval,
                outcome.redactedCount,
                summary,
            )

            val eventPayload = ProgramTriggerEventPayload(
                event = "program_triggered",
                triggerId = trigger.triggerId,
                triggerType = trigger.type,
                programName = trigger.programName,
                taskId = taskId,
                phase = phase,
                ok = outcome.ok,
                code = outcome.code,
                durationMs = durationMs,
                triggeredAtMs = nowMs,
                matchedPackage = matchedPackage,
                summary = summary,
            )
            val eventSent = runCatching { eventSender.sendTriggerEvent(eventPayload) }.getOrDefault(false)

            TriggerDispatchResult(
                triggerId = trigger.triggerId,
                programName = trigger.programName,
                executed = true,
                ok = outcome.ok,
                code = outcome.code,
                eventSent = eventSent,
            )
        } finally {
            inFlightTriggers.remove(trigger.triggerId)
        }
    }

    private fun syncScheduleAlarmLocked(trigger: StoredProgramTrigger, nowMs: Long) {
        if (trigger.type != ProgramTriggerParser.TYPE_SCHEDULE) return
        if (!trigger.enabled) {
            alarmBackend.cancel(trigger.triggerId)
            return
        }
        val nextAt = ProgramTriggerParser.computeNextScheduleFireAtMs(
            trigger.config,
            nowMs,
            timeZoneProvider(),
        )
        if (nextAt != null) {
            alarmBackend.schedule(trigger.triggerId, nextAt)
        } else {
            alarmBackend.cancel(trigger.triggerId)
        }
    }

    private fun isOtpLikeNotification(
        rawTitle: String?,
        rawText: String?,
        sanitizedTitle: String,
        sanitizedText: String,
    ): Boolean {
        val combined = listOfNotNull(rawTitle, rawText, sanitizedTitle, sanitizedText).joinToString(" ")
        if (combined.isBlank()) return false
        val lower = combined.lowercase()
        return OTP_KEYWORDS.any { lower.contains(it) }
    }

    companion object {
        private val OTP_KEYWORDS = listOf(
            "验证码",
            "校验码",
            "动态码",
            "动态密码",
            "安全码",
            "verification code",
            "one-time",
            "otp",
            "passcode",
            "security code",
        )
    }
}
