package io.github.wonceylan.wishghost.executor

import android.app.Notification
import android.app.RemoteInput
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.service.notification.StatusBarNotification
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SensitiveActionCategory
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPolicy
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.NotificationFilterPolicy
import io.github.wonceylan.wishghost.service.NotificationListenerStatusHelper
import io.github.wonceylan.wishghost.service.NotificationSanitizer
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.util.Locale

data class RawNotificationActionInfo(
    val index: Int,
    val title: String,
    val supportsReply: Boolean,
    val replyLabel: String? = null,
)

data class RawActiveNotification(
    val key: String,
    val id: Int,
    val packageName: String,
    val title: String?,
    val text: String?,
    val postTime: Long,
    val isOngoing: Boolean,
    val isClearable: Boolean,
    val hasContentIntent: Boolean,
    val actions: List<RawNotificationActionInfo> = emptyList(),
)

sealed class NotificationListBackendResult {
    data class Success(val notifications: List<RawActiveNotification>) : NotificationListBackendResult()
    data class Failure(val code: String, val message: String) : NotificationListBackendResult()
}

sealed class NotificationActBackendResult {
    data class Success(
        val packageName: String,
        val detail: String,
        val actionTitle: String? = null,
        val actionIndex: Int? = null,
    ) : NotificationActBackendResult()

    data class Failure(val code: String, val message: String) : NotificationActBackendResult()
}

interface ActiveNotificationBackend {
    fun listActiveNotifications(): NotificationListBackendResult
    fun findNotification(key: String): NotificationListBackendResult
    fun dismissNotification(key: String): NotificationActBackendResult
    fun openNotification(key: String): NotificationActBackendResult
    fun triggerActionButton(key: String, actionIndex: Int): NotificationActBackendResult
    fun sendQuickReply(key: String, actionIndex: Int, replyText: String): NotificationActBackendResult
}

/**
 * 验证码类通知检测器（独立规则 + 复用现有脱敏口径）：
 * 命中后在 notifications.list 中直接隐藏正文（不回传 text），杜绝验证码明文外泄。
 */
object NotificationOtpDetector {
    private val otpKeywordsRegex = Regex(
        pattern = """(?i)(?:短信|动态|登录|安全|交易|支付|一次性)?(?:验证码|校验码|动态码|动态密码|确认码|安全码)|(?:verification|verify|security|auth|login|one[- ]?time|sms)\s*code|\botp\b|\bpasscode\b|(?<![A-Za-z0-9])G-\d{6}(?!\d)""",
    )
    private val standaloneDigitsRegex = Regex("""^\s*\d{4,8}\s*$""")

    fun isOtpNotification(title: String?, text: String?): Boolean {
        val rawTitle = title.orEmpty()
        val rawText = text.orEmpty()
        if (rawText.isNotBlank() && standaloneDigitsRegex.matches(rawText)) return true
        if (otpKeywordsRegex.containsMatchIn(rawTitle)) return true
        if (otpKeywordsRegex.containsMatchIn(rawText)) return true
        return false
    }
}

/**
 * 纯 JVM 可测试的通知查询（notifications.list）与交互（notifications.act）处理器。
 */
object NotificationActionHandler {
    const val ACTION_LIST = "notifications.list"
    const val ACTION_ACT = "notifications.act"
    const val DEFAULT_LIMIT = 50
    const val MAX_LIMIT = 100
    const val MAX_REPLY_LENGTH = 500
    const val MAX_KEY_LENGTH = 512

    val ALLOWED_ACT_OPS: Set<String> = setOf("dismiss", "open", "action_button", "reply")

    fun handleList(
        params: JsonObject,
        backend: ActiveNotificationBackend,
    ): ActionExecutionOutcome {
        val packageFilter = if (params.containsKey("package_name") && params["package_name"] !is JsonNull) {
            val prim = params["package_name"] as? JsonPrimitive
            val raw = if (prim != null && prim.isString) prim.content.trim() else null
            if (raw.isNullOrEmpty() || !NotificationFilterPolicy.isValidPackageName(raw)) {
                return invalidParams(ACTION_LIST, "package_name 必须为合法包名字符串")
            }
            if (NotificationFilterPolicy.isPermanentlyBlocked(raw)) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                    message = "目标应用命中本地安全黑名单，禁止查询其通知：$raw",
                    auditSummary = "$ACTION_LIST 黑名单拦截：${ErrorCodes.ERR_BLACKLISTED_PACKAGE}",
                )
            }
            raw
        } else {
            null
        }

        val limit = if (params.containsKey("limit") && params["limit"] !is JsonNull) {
            val prim = params["limit"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in 1..MAX_LIMIT) {
                return invalidParams(ACTION_LIST, "limit 必须为 1..$MAX_LIMIT 之间的整数")
            }
            parsed
        } else {
            DEFAULT_LIMIT
        }

        val includeOngoing = if (params.containsKey("include_ongoing") && params["include_ongoing"] !is JsonNull) {
            val prim = params["include_ongoing"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.booleanOrNull else null
            parsed ?: return invalidParams(ACTION_LIST, "include_ongoing 必须为布尔值")
        } else {
            true
        }

        val rawList = when (val res = backend.listActiveNotifications()) {
            is NotificationListBackendResult.Failure -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = res.code,
                    message = res.message,
                    auditSummary = "$ACTION_LIST 失败：${res.code}",
                )
            }
            is NotificationListBackendResult.Success -> res.notifications
        }

        var blacklistedOmitted = 0
        var otpSuppressedCount = 0
        var totalRedacted = 0
        val matched = mutableListOf<JsonObject>()

        for (item in rawList.sortedByDescending { it.postTime }) {
            val pkg = item.packageName.trim()
            // 硬拒绝黑名单应用（银行/支付/钱包/密码管理器/安全设置/自身），与通知队列口径完全一致
            if (!NotificationFilterPolicy.isValidPackageName(pkg) ||
                NotificationFilterPolicy.isPermanentlyBlocked(pkg)
            ) {
                blacklistedOmitted++
                continue
            }
            if (packageFilter != null && !pkg.equals(packageFilter, ignoreCase = true)) {
                continue
            }
            if (!includeOngoing && item.isOngoing) {
                continue
            }

            val isOtp = NotificationOtpDetector.isOtpNotification(item.title, item.text)
            val sanitizedTitle = NotificationSanitizer.sanitizeField(
                item.title,
                NotificationSanitizer.DEFAULT_MAX_TITLE_LENGTH,
            )
            val sanitizedText = if (isOtp) {
                otpSuppressedCount++
                null
            } else {
                NotificationSanitizer.sanitizeField(
                    item.text,
                    NotificationSanitizer.DEFAULT_MAX_TEXT_LENGTH,
                )
            }

            val itemRedacted = sanitizedTitle.redactedCount +
                (sanitizedText?.redactedCount ?: if (!item.text.isNullOrBlank()) 1 else 0)
            totalRedacted += itemRedacted

            val safeActions = buildJsonArray {
                for (act in item.actions) {
                    val safeActTitle = NotificationSanitizer.sanitizeField(act.title, 48)
                    val safeReplyLabel = act.replyLabel?.let { NotificationSanitizer.sanitizeField(it, 48).text }
                    totalRedacted += safeActTitle.redactedCount
                    add(
                        buildJsonObject {
                            put("index", act.index)
                            put("title", safeActTitle.text)
                            put("supports_reply", act.supportsReply)
                            if (!safeReplyLabel.isNullOrEmpty()) {
                                put("reply_label", safeReplyLabel)
                            }
                        },
                    )
                }
            }

            matched += buildJsonObject {
                put("key", item.key)
                put("id", item.id)
                put("package_name", pkg)
                put("title", sanitizedTitle.text)
                put("text", sanitizedText?.text ?: "")
                put("post_time", item.postTime)
                put("is_ongoing", item.isOngoing)
                put("is_clearable", item.isClearable)
                put("has_content_intent", item.hasContentIntent)
                put("otp_suppressed", isOtp)
                if (isOtp) {
                    put("body_suppressed_reason", "otp_verification_code")
                }
                put("redacted", itemRedacted > 0)
                put("actions", safeActions)
            }
        }

        val truncated = matched.size > limit
        val limited = if (truncated) matched.take(limit) else matched
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            redactedCount = totalRedacted,
            data = buildJsonObject {
                put("count", limited.size)
                put("total_matched", matched.size)
                put("truncated", truncated)
                put("blacklisted_omitted_count", blacklistedOmitted)
                put("otp_suppressed_count", otpSuppressedCount)
                put("notifications", buildJsonArray { limited.forEach { add(it) } })
            },
            auditSummary = "$ACTION_LIST 成功：count=${limited.size}, otp_suppressed=$otpSuppressedCount, blacklisted_omitted=$blacklistedOmitted, redacted=$totalRedacted",
        )
    }

    fun handleAct(
        params: JsonObject,
        backend: ActiveNotificationBackend,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
    ): ActionExecutionOutcome {
        val key = extractString(params, "key")
            ?.takeIf { it.length <= MAX_KEY_LENGTH && !it.any(Char::isISOControl) }
            ?: return invalidParams(ACTION_ACT, "缺少合法的字符串参数 key（请从 notifications.list 获取）")

        val opRaw = extractString(params, "action") ?: extractString(params, "operation")
            ?: return invalidParams(ACTION_ACT, "缺少必填参数 action（支持：dismiss / open / action_button / reply）")
        val op = opRaw.lowercase(Locale.US)
        if (op !in ALLOWED_ACT_OPS) {
            return invalidParams(ACTION_ACT, "不支持的通知动作 '$opRaw'（仅支持：dismiss / open / action_button / reply）")
        }

        val targetNotif = when (val findRes = backend.findNotification(key)) {
            is NotificationListBackendResult.Failure -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = findRes.code,
                    message = findRes.message,
                    auditSummary = "$ACTION_ACT 失败：${findRes.code}",
                )
            }
            is NotificationListBackendResult.Success -> {
                findRes.notifications.firstOrNull { it.key == key }
                    ?: return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_NOTIFICATION_NOT_FOUND,
                        message = "未找到对应的活跃通知（可能已被清除或过期）",
                        data = buildJsonObject { put("key", key) },
                        auditSummary = "$ACTION_ACT 失败：${ErrorCodes.ERR_NOTIFICATION_NOT_FOUND}",
                    )
            }
        }

        val targetPkg = targetNotif.packageName.trim()
        if (NotificationFilterPolicy.isPermanentlyBlocked(targetPkg)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标通知所属应用命中本地安全黑名单，拒绝执行 $ACTION_ACT",
                auditSummary = "$ACTION_ACT 黑名单硬拒绝：${ErrorCodes.ERR_BLACKLISTED_PACKAGE}",
            )
        }

        return when (op) {
            "dismiss" -> {
                if (!targetNotif.isClearable) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "目标通知为常驻/不可清除通知，无法执行 dismiss（不返回假成功）",
                        data = buildJsonObject {
                            put("key", key)
                            put("package_name", targetPkg)
                            put("action", op)
                            put("is_clearable", false)
                        },
                        auditSummary = "$ACTION_ACT dismiss 拒绝：常驻不可清除通知 pkg=$targetPkg",
                    )
                }
                mapActResult(op, key, targetPkg, backend.dismissNotification(key), localRequiresApproval = false)
            }
            "open" -> {
                if (!targetNotif.hasContentIntent) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "目标通知没有可点击的主动作（contentIntent 为空）",
                        data = buildJsonObject {
                            put("key", key)
                            put("package_name", targetPkg)
                            put("action", op)
                        },
                        auditSummary = "$ACTION_ACT open 失败：无 contentIntent pkg=$targetPkg",
                    )
                }
                mapActResult(op, key, targetPkg, backend.openNotification(key), localRequiresApproval = false)
            }
            "action_button" -> handleActionButton(params, targetNotif, targetPkg, backend, sensitiveConfirmGate)
            "reply" -> handleQuickReply(params, targetNotif, targetPkg, backend, sensitiveConfirmGate)
            else -> invalidParams(ACTION_ACT, "不支持的通知动作：$op")
        }
    }

    private fun handleActionButton(
        params: JsonObject,
        target: RawActiveNotification,
        targetPkg: String,
        backend: ActiveNotificationBackend,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
    ): ActionExecutionOutcome {
        val actionIndexParam = if (params.containsKey("action_index") && params["action_index"] !is JsonNull) {
            val prim = params["action_index"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed < 0) {
                return invalidParams(ACTION_ACT, "action_index 必须为非负整数")
            }
            parsed
        } else {
            null
        }
        val actionTitleParam = extractString(params, "action_title")
        if (actionIndexParam == null && actionTitleParam == null) {
            return invalidParams(ACTION_ACT, "action_button 模式必须提供 action_index 或 action_title")
        }

        val resolvedAction = when {
            actionIndexParam != null -> target.actions.firstOrNull { it.index == actionIndexParam }
            else -> target.actions.firstOrNull { it.title.equals(actionTitleParam, ignoreCase = true) }
                ?: target.actions.firstOrNull { it.title.contains(actionTitleParam!!, ignoreCase = true) }
        } ?: return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_NODE_NOT_FOUND,
            message = "目标通知中未找到匹配的动作按钮",
            data = buildJsonObject {
                put("key", target.key)
                put("package_name", targetPkg)
                put("action", "action_button")
                put("available_action_count", target.actions.size)
            },
            auditSummary = "$ACTION_ACT action_button 未找到按钮：pkg=$targetPkg",
        )

        if (resolvedAction.supportsReply) {
            return invalidParams(
                ACTION_ACT,
                "按钮 '${resolvedAction.title}' 为快捷回复按钮，请改用 action='reply' 并提供 reply_text 参数（走敏感确认档）",
            )
        }

        // 若按钮文案命中敏感操作词（如发送/删除/支付/允许等），强制走本地确认档
        var requiredApproval = false
        val matchedKeyword = SensitiveConfirmationPolicy.matchSensitiveKeyword(resolvedAction.title)
        if (matchedKeyword != null) {
            requiredApproval = true
            val gate = sensitiveConfirmGate
                ?: return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                    message = "本地确认闸门未就绪，拒绝点击敏感通知按钮",
                    localRequiresApproval = true,
                    auditSummary = "$ACTION_ACT action_button 拒绝：确认闸门不可用 pkg=$targetPkg",
                )
            val safeLabel = NotificationSanitizer.sanitizeField(resolvedAction.title, 48).text
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_ACT,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = targetPkg,
                category = SensitiveConfirmationPolicy.classifyKeyword(matchedKeyword),
                targetLabel = "通知按钮: $safeLabel",
                detail = "将点击应用 $targetPkg 通知上的敏感按钮「$safeLabel」",
                matchedKeyword = matchedKeyword,
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
            if (decision is ConfirmationGateDecision.Rejected) {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    auditSummary = "$ACTION_ACT action_button 确认拦截：pkg=$targetPkg, code=${decision.errorCode}",
                )
            }
        }

        return mapActResult(
            op = "action_button",
            key = target.key,
            targetPkg = targetPkg,
            result = backend.triggerActionButton(target.key, resolvedAction.index),
            localRequiresApproval = requiredApproval,
        )
    }

    private fun handleQuickReply(
        params: JsonObject,
        target: RawActiveNotification,
        targetPkg: String,
        backend: ActiveNotificationBackend,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
    ): ActionExecutionOutcome {
        val replyText = extractString(params, "reply_text") ?: extractString(params, "reply")
            ?: return invalidParams(ACTION_ACT, "reply 模式必须提供非空字符串参数 reply_text（或 reply）")
        if (replyText.length > MAX_REPLY_LENGTH) {
            return invalidParams(ACTION_ACT, "reply_text 长度不能超过 $MAX_REPLY_LENGTH 字符")
        }

        val actionIndexParam = if (params.containsKey("action_index") && params["action_index"] !is JsonNull) {
            val prim = params["action_index"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed < 0) {
                return invalidParams(ACTION_ACT, "action_index 必须为非负整数")
            }
            parsed
        } else {
            null
        }

        val replyAction = if (actionIndexParam != null) {
            target.actions.firstOrNull { it.index == actionIndexParam && it.supportsReply }
        } else {
            target.actions.firstOrNull { it.supportsReply }
        } ?: return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
            message = "目标通知不支持快捷回复（未找到带 RemoteInput 的回复动作）",
            data = buildJsonObject {
                put("key", target.key)
                put("package_name", targetPkg)
                put("action", "reply")
            },
            auditSummary = "$ACTION_ACT reply 失败：通知不支持快捷回复 pkg=$targetPkg",
        )

        // 发送类回复强制走本地敏感确认档（绝不绕过、审计绝不记录回复正文）
        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "本地确认闸门未就绪，拒绝执行通知快捷回复",
                localRequiresApproval = true,
                auditSummary = "$ACTION_ACT reply 拒绝：确认闸门不可用 pkg=$targetPkg",
            )

        val safeTitle = NotificationSanitizer.sanitizeField(target.title, 48).text.ifBlank { targetPkg }
        val preview = SensitiveDataRedactor.redactText(replyText).text.orEmpty().take(48)
        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_ACT,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = targetPkg,
                category = SensitiveActionCategory.SEND,
                targetLabel = "通知快捷回复: $safeTitle",
                detail = "将向应用 $targetPkg 的通知发送快捷回复（${replyText.length} 字）：\n$preview",
                matchedKeyword = "发送",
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
                        put("key", target.key)
                        put("package_name", targetPkg)
                        put("action", "reply")
                        put("sent", false)
                    },
                    auditSummary = "$ACTION_ACT reply 确认拦截：pkg=$targetPkg, code=${decision.errorCode}, reply_len=${replyText.length}",
                )
            }
            else -> Unit
        }

        val res = backend.sendQuickReply(target.key, replyAction.index, replyText)
        return when (res) {
            is NotificationActBackendResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("key", target.key)
                    put("package_name", targetPkg)
                    put("action", "reply")
                    put("sent", false)
                },
                auditSummary = "$ACTION_ACT reply 失败：pkg=$targetPkg, code=${res.code}, reply_len=${replyText.length}",
            )
            is NotificationActBackendResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("key", target.key)
                    put("package_name", targetPkg)
                    put("action", "reply")
                    put("action_index", replyAction.index)
                    put("sent", true)
                    put("reply_length", replyText.length)
                },
                auditSummary = "$ACTION_ACT reply 成功：pkg=$targetPkg, action_index=${replyAction.index}, reply_len=${replyText.length}",
            )
        }
    }

    private fun mapActResult(
        op: String,
        key: String,
        targetPkg: String,
        result: NotificationActBackendResult,
        localRequiresApproval: Boolean,
    ): ActionExecutionOutcome {
        return when (result) {
            is NotificationActBackendResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.code,
                message = result.message,
                localRequiresApproval = localRequiresApproval,
                data = buildJsonObject {
                    put("key", key)
                    put("package_name", targetPkg)
                    put("action", op)
                    put("executed", false)
                },
                auditSummary = "$ACTION_ACT $op 失败：pkg=$targetPkg, code=${result.code}",
            )
            is NotificationActBackendResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = localRequiresApproval,
                data = buildJsonObject {
                    put("key", key)
                    put("package_name", targetPkg)
                    put("action", op)
                    put("executed", true)
                    result.actionIndex?.let { put("action_index", it) }
                },
                auditSummary = "$ACTION_ACT $op 成功：pkg=$targetPkg",
            )
        }
    }

    private fun extractString(params: JsonObject, key: String): String? {
        val elem = params[key] ?: return null
        if (elem is JsonNull) return null
        val prim = elem as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content.trim().takeIf { it.isNotEmpty() }
    }

    private fun invalidParams(action: String, message: String): ActionExecutionOutcome =
        ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = "$action 参数非法：$message",
            auditSummary = "$action 参数非法：$message",
        )
}

/**
 * Android 端活跃通知后端（绑定 MuseNotificationListenerService，未授权/未绑定明确返回 ERR_NOTIFICATION_LISTENER_INACTIVE）。
 */
class AndroidActiveNotificationBackend(
    context: Context,
) : ActiveNotificationBackend {
    private val appContext = context.applicationContext

    private fun resolveService(): Pair<io.github.wonceylan.wishghost.service.MuseNotificationListenerService?, NotificationListBackendResult.Failure?> {
        if (!NotificationListenerStatusHelper.isPermissionGranted(appContext)) {
            return null to NotificationListBackendResult.Failure(
                code = ErrorCodes.ERR_NOTIFICATION_LISTENER_INACTIVE,
                message = "系统「通知使用权」未授权，请在手机系统设置中为 WishGhost 手动开启通知访问权限",
            )
        }
        val service = ExecutorRuntimeState.currentNotificationListenerService()
            ?: return null to NotificationListBackendResult.Failure(
                code = ErrorCodes.ERR_NOTIFICATION_LISTENER_INACTIVE,
                message = "通知监听服务已授权但尚未完成系统绑定，请稍候或在系统设置中重新开关通知使用权",
            )
        return service to null
    }

    override fun listActiveNotifications(): NotificationListBackendResult {
        val (service, failure) = resolveService()
        if (failure != null || service == null) return failure!!
        return try {
            val sbns = service.activeNotifications ?: emptyArray()
            NotificationListBackendResult.Success(sbns.map { toRawNotification(it) })
        } catch (se: SecurityException) {
            NotificationListBackendResult.Failure(
                code = ErrorCodes.ERR_NOTIFICATION_LISTENER_INACTIVE,
                message = "系统拒绝读取活跃通知（通知使用权异常）：${se.message ?: "SecurityException"}",
            )
        } catch (e: Exception) {
            NotificationListBackendResult.Failure(
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "读取活跃通知失败：${e.javaClass.simpleName}",
            )
        }
    }

    override fun findNotification(key: String): NotificationListBackendResult = listActiveNotifications()

    override fun dismissNotification(key: String): NotificationActBackendResult {
        val (service, failure) = resolveService()
        if (failure != null || service == null) {
            return NotificationActBackendResult.Failure(failure!!.code, failure.message)
        }
        val sbn = runCatching { service.activeNotifications?.firstOrNull { it.key == key } }.getOrNull()
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_NOTIFICATION_NOT_FOUND, "未找到目标活跃通知")
        if (!sbn.isClearable) {
            return NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "目标通知不可清除")
        }
        return try {
            service.cancelNotification(key)
            NotificationActBackendResult.Success(packageName = sbn.packageName.orEmpty(), detail = "dismissed")
        } catch (e: Exception) {
            NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "清除通知失败：${e.javaClass.simpleName}")
        }
    }

    override fun openNotification(key: String): NotificationActBackendResult {
        val (service, failure) = resolveService()
        if (failure != null || service == null) {
            return NotificationActBackendResult.Failure(failure!!.code, failure.message)
        }
        val sbn = runCatching { service.activeNotifications?.firstOrNull { it.key == key } }.getOrNull()
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_NOTIFICATION_NOT_FOUND, "未找到目标活跃通知")
        val contentIntent = sbn.notification?.contentIntent
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "通知无主动作 contentIntent")
        return try {
            contentIntent.send()
            NotificationActBackendResult.Success(packageName = sbn.packageName.orEmpty(), detail = "opened")
        } catch (e: Exception) {
            NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "触发通知主动作失败：${e.javaClass.simpleName}")
        }
    }

    override fun triggerActionButton(key: String, actionIndex: Int): NotificationActBackendResult {
        val (service, failure) = resolveService()
        if (failure != null || service == null) {
            return NotificationActBackendResult.Failure(failure!!.code, failure.message)
        }
        val sbn = runCatching { service.activeNotifications?.firstOrNull { it.key == key } }.getOrNull()
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_NOTIFICATION_NOT_FOUND, "未找到目标活跃通知")
        val actions = sbn.notification?.actions ?: emptyArray()
        val targetAction = actions.getOrNull(actionIndex)
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_NODE_NOT_FOUND, "通知按钮索引越界：$actionIndex")
        val pi = targetAction.actionIntent
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "目标按钮无可执行 PendingIntent")
        return try {
            pi.send()
            NotificationActBackendResult.Success(
                packageName = sbn.packageName.orEmpty(),
                detail = "action_button_triggered",
                actionTitle = targetAction.title?.toString(),
                actionIndex = actionIndex,
            )
        } catch (e: Exception) {
            NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "触发通知按钮失败：${e.javaClass.simpleName}")
        }
    }

    override fun sendQuickReply(key: String, actionIndex: Int, replyText: String): NotificationActBackendResult {
        val (service, failure) = resolveService()
        if (failure != null || service == null) {
            return NotificationActBackendResult.Failure(failure!!.code, failure.message)
        }
        val sbn = runCatching { service.activeNotifications?.firstOrNull { it.key == key } }.getOrNull()
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_NOTIFICATION_NOT_FOUND, "未找到目标活跃通知")
        val actions = sbn.notification?.actions ?: emptyArray()
        val targetAction = actions.getOrNull(actionIndex)
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_NODE_NOT_FOUND, "通知回复按钮索引越界：$actionIndex")
        val remoteInputs = targetAction.remoteInputs
        if (remoteInputs.isNullOrEmpty()) {
            return NotificationActBackendResult.Failure(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, "该通知动作不包含 RemoteInput")
        }
        val pi = targetAction.actionIntent
            ?: return NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "目标回复动作无 PendingIntent")
        return try {
            val fillInIntent = Intent()
            val resultsBundle = Bundle()
            for (ri in remoteInputs) {
                resultsBundle.putCharSequence(ri.resultKey, replyText)
            }
            RemoteInput.addResultsToIntent(remoteInputs, fillInIntent, resultsBundle)
            pi.send(appContext, 0, fillInIntent)
            NotificationActBackendResult.Success(
                packageName = sbn.packageName.orEmpty(),
                detail = "reply_sent",
                actionTitle = targetAction.title?.toString(),
                actionIndex = actionIndex,
            )
        } catch (e: Exception) {
            NotificationActBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "通知快捷回复发送失败：${e.javaClass.simpleName}")
        }
    }

    private fun toRawNotification(sbn: StatusBarNotification): RawActiveNotification {
        val pkg = sbn.packageName?.trim().orEmpty()
        // 绝不在黑名单应用上读取任何 extras/title/text/actions
        if (NotificationFilterPolicy.isPermanentlyBlocked(pkg)) {
            return RawActiveNotification(
                key = sbn.key.orEmpty(),
                id = sbn.id,
                packageName = pkg,
                title = null,
                text = null,
                postTime = sbn.postTime,
                isOngoing = sbn.isOngoing,
                isClearable = sbn.isClearable,
                hasContentIntent = false,
                actions = emptyList(),
            )
        }
        val notif = sbn.notification
        val extras = notif?.extras
        val title = extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()
            ?.takeIf { it.isNotBlank() }
            ?: extras?.getCharSequence(Notification.EXTRA_TITLE_BIG)?.toString()
        val bigText = extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.takeIf { it.isNotBlank() }
        val plainText = extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.takeIf { it.isNotBlank() }
        val subText = extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()?.takeIf { it.isNotBlank() }
        val tickerText = notif?.tickerText?.toString()?.takeIf { it.isNotBlank() }
        val text = bigText ?: plainText ?: subText ?: tickerText

        val rawActions = notif?.actions?.mapIndexed { idx, act ->
            val ris = act.remoteInputs
            val supportsReply = !ris.isNullOrEmpty()
            RawNotificationActionInfo(
                index = idx,
                title = act.title?.toString().orEmpty(),
                supportsReply = supportsReply,
                replyLabel = ris?.firstOrNull()?.label?.toString(),
            )
        }.orEmpty()

        return RawActiveNotification(
            key = sbn.key.orEmpty(),
            id = sbn.id,
            packageName = pkg,
            title = title,
            text = text,
            postTime = sbn.postTime,
            isOngoing = sbn.isOngoing,
            isClearable = sbn.isClearable,
            hasContentIntent = notif?.contentIntent != null,
            actions = rawActions,
        )
    }
}
