package io.github.wonceylan.wishghost.executor

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.CalendarContract
import android.provider.ContactsContract
import android.provider.Telephony
import android.telecom.TelecomManager
import android.telephony.SmsManager
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import io.github.wonceylan.wishghost.guard.BoundaryPolicy
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch
import io.github.wonceylan.wishghost.guard.SensitiveActionCategory
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.shizuku.ShellExecGuard
import io.github.wonceylan.wishghost.shizuku.ShellExecValidationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuShellExecOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

// ---------------------------------------------------------------------------
// Shared phone/email redaction & emergency number policy
// ---------------------------------------------------------------------------

object PhoneNumberPolicy {

    private val extendedEmergencyNumbers: Set<String> = BoundaryPolicy.emergencyNumbers + setOf(
        "118",
        "08",
        "100",
        "101",
        "102",
        "108",
        "111",
        "117",
        "995",
        "997",
        "998",
        "12395",
    )

    private val validPhoneRegex = Regex("""^\+?[0-9]{3,20}$""")

    /**
     * 规范化电话号码（移除空格、连字符、括号、点号）。
     * 严禁包含 `*` / `#`（拦截 USSD / MMI 隐藏指令）或任意字母/控制符。
     */
    fun normalizePhoneNumber(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > 32) return null
        if (trimmed.any { it == '*' || it == '#' || it.isISOControl() }) return null
        val cleaned = trimmed.replace(Regex("""[\s\-().]+"""), "")
        return if (validPhoneRegex.matches(cleaned)) cleaned else null
    }

    /**
     * 紧急号码硬判定（永不放宽）：同时覆盖中国/国际紧急号码、带 `+86`/`0086` 前缀变体与系统 TelephonyManager 判定。
     */
    fun isEmergencyNumber(
        rawOrNormalized: String?,
        systemEmergencyCheck: ((String) -> Boolean)? = null,
    ): Boolean {
        val raw = rawOrNormalized?.trim().orEmpty()
        if (raw.isEmpty()) return false
        val digitsOnly = raw.filter { it.isDigit() }
        if (digitsOnly.isEmpty()) return false
        if (digitsOnly in extendedEmergencyNumbers) return true
        // 剥离常见国家前缀 +86 / 0086 / 86
        val strippedCn = when {
            digitsOnly.startsWith("0086") && digitsOnly.length > 4 -> digitsOnly.removePrefix("0086")
            digitsOnly.startsWith("86") && digitsOnly.length in 5..7 -> digitsOnly.removePrefix("86")
            else -> null
        }
        if (strippedCn != null && strippedCn in extendedEmergencyNumbers) return true
        if (systemEmergencyCheck != null && runCatching { systemEmergencyCheck(raw) }.getOrDefault(false)) {
            return true
        }
        return false
    }

    /**
     * 电话号码脱敏（供审计与个人数据脱敏输出）：保留前后少量位数，隐藏中间段。
     */
    fun maskPhoneNumber(raw: String?): String {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) return "[EMPTY]"
        if (text.length <= 3) return "*".repeat(text.length)
        if (text.length <= 6) {
            return text.take(1) + "*".repeat(text.length - 2) + text.takeLast(1)
        }
        val prefixLen = if (text.startsWith("+")) 4 else 3
        val suffixLen = if (text.length >= 10) 4 else 2
        val starLen = (text.length - prefixLen - suffixLen).coerceAtLeast(3)
        return text.take(prefixLen) + "*".repeat(starLen) + text.takeLast(suffixLen)
    }

    /**
     * 邮箱脱敏（供联系人只读脱敏输出）。
     */
    fun maskEmail(raw: String?): String {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty()) return "[EMPTY]"
        val at = text.indexOf('@')
        if (at <= 0 || at == text.lastIndex) return SensitiveDataRedactor.REDACTED_PLACEHOLDER
        val local = text.substring(0, at)
        val domain = text.substring(at + 1)
        val maskedLocal = if (local.length <= 2) {
            "${local.first()}*"
        } else {
            "${local.first()}***${local.last()}"
        }
        return "$maskedLocal@$domain"
    }
}

object PersonalDataRedactor {
    const val MAX_SMS_BODY_LENGTH: Int = 200
    const val MAX_CONTACT_NAME_LENGTH: Int = 80
    const val MAX_CALENDAR_TITLE_LENGTH: Int = 120
    const val MAX_CALENDAR_DESC_LENGTH: Int = 200
    const val OTP_REDACTED_PLACEHOLDER: String = "[OTP_REDACTED]"

    data class RedactedSmsBody(
        val body: String,
        val otpSuppressed: Boolean,
        val redactedCount: Int,
        val truncated: Boolean,
    )

    data class RedactedField(
        val text: String,
        val redactedCount: Int,
        val truncated: Boolean,
    )

    fun redactSmsBody(rawBody: String?): RedactedSmsBody {
        val text = rawBody.orEmpty().trim()
        if (text.isEmpty()) {
            return RedactedSmsBody(body = "", otpSuppressed = false, redactedCount = 0, truncated = false)
        }
        if (NotificationOtpDetector.isOtpNotification(title = null, text = text)) {
            return RedactedSmsBody(
                body = OTP_REDACTED_PLACEHOLDER,
                otpSuppressed = true,
                redactedCount = 1,
                truncated = false,
            )
        }
        val red = SensitiveDataRedactor.redactText(text)
        val safe = red.text.orEmpty()
        return if (safe.length > MAX_SMS_BODY_LENGTH) {
            RedactedSmsBody(
                body = safe.take(MAX_SMS_BODY_LENGTH) + "…",
                otpSuppressed = false,
                redactedCount = red.redactedCount,
                truncated = true,
            )
        } else {
            RedactedSmsBody(
                body = safe,
                otpSuppressed = false,
                redactedCount = red.redactedCount,
                truncated = false,
            )
        }
    }

    fun redactField(raw: String?, maxLength: Int): RedactedField {
        val text = raw.orEmpty().trim()
        if (text.isEmpty()) return RedactedField(text = "", redactedCount = 0, truncated = false)
        val red = SensitiveDataRedactor.redactText(text)
        val safe = red.text.orEmpty()
        return if (safe.length > maxLength) {
            RedactedField(
                text = safe.take(maxLength) + "…",
                redactedCount = red.redactedCount,
                truncated = true,
            )
        } else {
            RedactedField(
                text = safe,
                redactedCount = red.redactedCount,
                truncated = false,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 1. shell.exec (Full shell via Shizuku; independent switch + per-call confirm)
// ---------------------------------------------------------------------------

object ShellExecActionHandler {
    const val ACTION = "shell.exec"
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

    fun execute(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        shizukuOps: ShizukuShellExecOperations,
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION, HighRiskCapabilitySwitch.SHELL_EXEC)
        }

        val validated = when (val v = ShellExecGuard.validate(params)) {
            is ShellExecValidationResult.Denied -> {
                val rawLen = (params["command"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.length ?: 0
                return ActionExecutionOutcome(
                    ok = false,
                    code = v.code,
                    message = v.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("command_length", rawLen)
                        put("blocked", true)
                    },
                    auditSummary = "$ACTION 护栏拦截：code=${v.code}, cmd_len=$rawLen",
                )
            }
            is ShellExecValidationResult.Allowed -> v.request
        }

        val hashPrefix = validated.commandSha256.take(16)
        val shizukuStatus = shizukuOps.currentStatus()
        if (shizukuStatus != ShizukuStatus.READY) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "Shizuku 通道不可用（${shizukuStatus.wireValue}），无法执行 $ACTION",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("command_sha256", validated.commandSha256)
                    put("command_length", validated.commandLength)
                    put("shizuku_status", shizukuStatus.wireValue)
                },
                auditSummary = "$ACTION 不可用：cmd_sha256=$hashPrefix, cmd_len=${validated.commandLength}, shizuku_status=${shizukuStatus.wireValue}",
            )
        }

        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "本地确认闸门未就绪，拒绝执行 $ACTION",
                localRequiresApproval = true,
                auditSummary = "$ACTION 拒绝：确认闸门不可用 cmd_sha256=$hashPrefix, cmd_len=${validated.commandLength}",
            )

        val redactedPreview = SensitiveDataRedactor.redactText(validated.command).text.orEmpty()
            .replace("\r", " ")
            .replace("\n", " ; ")
            .let { if (it.length > 160) it.take(159) + "…" else it }

        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = null,
                category = SensitiveActionCategory.SHELL_EXEC,
                targetLabel = "执行 Shell（${validated.commandLength} 字符）",
                detail = "经 Shizuku 执行完整 Shell 命令：\n命令预览：$redactedPreview\n超时上限：${validated.timeoutMs}ms · 输出上限：${validated.maxOutputBytes}B\nSHA-256：${hashPrefix}…",
                matchedKeyword = "shell.exec",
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
                        put("command_sha256", validated.commandSha256)
                        put("command_length", validated.commandLength)
                    },
                    auditSummary = "$ACTION 确认拦截：cmd_sha256=$hashPrefix, cmd_len=${validated.commandLength}, code=${decision.errorCode}",
                )
            }
            else -> Unit
        }

        val reqJson = json.encodeToString(
            buildJsonObject {
                put("command", validated.command)
                put("timeout_ms", validated.timeoutMs.toInt())
                put("max_output_bytes", validated.maxOutputBytes)
            },
        )
        return when (val op = shizukuOps.executeShellCommand(reqJson)) {
            is ShizukuOperationResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = op.code,
                message = op.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("command_sha256", validated.commandSha256)
                    put("command_length", validated.commandLength)
                    put("shizuku_status", op.status.wireValue)
                },
                auditSummary = "$ACTION 失败：cmd_sha256=$hashPrefix, cmd_len=${validated.commandLength}, code=${op.code}",
            )
            is ShizukuOperationResult.Success -> {
                val obj = runCatching { json.parseToJsonElement(op.value) as? JsonObject }.getOrNull()
                    ?: return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "解析 shell.exec 响应失败",
                        localRequiresApproval = true,
                        auditSummary = "$ACTION 解析失败：cmd_sha256=$hashPrefix, cmd_len=${validated.commandLength}",
                    )
                val ok = (obj["ok"] as? JsonPrimitive)?.booleanOrNull == true
                val code = (obj["code"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: ErrorCodes.ERR_ACTION_FAILED
                val message = (obj["message"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "failed"
                val exitCode = (obj["exit_code"] as? JsonPrimitive)?.intOrNull ?: -1
                val bytes = (obj["output_bytes"] as? JsonPrimitive)?.intOrNull ?: 0
                val truncated = (obj["truncated"] as? JsonPrimitive)?.booleanOrNull == true
                val timedOut = (obj["timed_out"] as? JsonPrimitive)?.booleanOrNull == true
                val redactedCount = (obj["redacted_count"] as? JsonPrimitive)?.intOrNull ?: 0

                // 审计严格仅记命令哈希、长度、退出码、字节数与脱敏计数，绝不记录命令原文或输出内容
                ActionExecutionOutcome(
                    ok = ok,
                    code = if (ok) ErrorCodes.OK else code,
                    message = if (ok) "success" else message,
                    localRequiresApproval = true,
                    redactedCount = redactedCount,
                    data = obj,
                    auditSummary = "$ACTION ${if (ok) "成功" else "失败($code)"}：cmd_sha256=$hashPrefix, cmd_len=${validated.commandLength}, exit=$exitCode, bytes=$bytes, truncated=$truncated, timed_out=$timedOut, redacted=$redactedCount",
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Personal data read-only (data.sms_list / data.contacts / data.calendar)
// ---------------------------------------------------------------------------

data class RawSmsEntry(
    val id: Long,
    val address: String?,
    val body: String?,
    val dateMs: Long,
    val box: String,
    val read: Boolean,
)

data class RawContactEntry(
    val contactId: Long,
    val displayName: String?,
    val phones: List<String> = emptyList(),
    val emails: List<String> = emptyList(),
)

data class RawCalendarEventEntry(
    val eventId: Long,
    val title: String?,
    val description: String?,
    val location: String?,
    val startMs: Long,
    val endMs: Long,
    val allDay: Boolean,
)

data class PagedDataResult<T>(
    val items: List<T>,
    val hasMore: Boolean,
)

interface PersonalDataBackend {
    fun isReadSmsGranted(): Boolean
    fun isReadContactsGranted(): Boolean
    fun isReadCalendarGranted(): Boolean
    fun querySms(box: String, sinceMs: Long?, limit: Int, offset: Int): PagedDataResult<RawSmsEntry>
    fun queryContacts(query: String?, limit: Int, offset: Int): PagedDataResult<RawContactEntry>
    fun queryCalendar(startMs: Long, endMs: Long, limit: Int, offset: Int): PagedDataResult<RawCalendarEventEntry>
}

object PersonalDataActionHandler {
    const val ACTION_SMS_LIST = "data.sms_list"
    const val ACTION_CONTACTS = "data.contacts"
    const val ACTION_CALENDAR = "data.calendar"

    const val DEFAULT_LIMIT: Int = 20
    const val MAX_LIMIT: Int = 50
    const val MAX_OFFSET: Int = 10_000
    const val MAX_CONTACT_QUERY_LENGTH: Int = 64
    const val MAX_PHONES_PER_CONTACT: Int = 5
    const val MAX_EMAILS_PER_CONTACT: Int = 5
    const val MAX_CALENDAR_SPAN_MS: Long = 365L * 24L * 3_600L * 1_000L
    val ALLOWED_SMS_BOXES: Set<String> = setOf("all", "inbox", "sent")

    fun executeSmsList(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: PersonalDataBackend,
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_SMS_LIST, HighRiskCapabilitySwitch.PERSONAL_DATA)
        }
        val limit = parseOptionalIntRange(params, "limit", DEFAULT_LIMIT, 1, MAX_LIMIT)
            ?: return invalidHighRiskParams(ACTION_SMS_LIST, "limit 必须为 1..$MAX_LIMIT 之间的整数")
        val offset = parseOptionalIntRange(params, "offset", 0, 0, MAX_OFFSET)
            ?: return invalidHighRiskParams(ACTION_SMS_LIST, "offset 必须为 0..$MAX_OFFSET 之间的整数")
        val box = if (params.containsKey("box") && params["box"] !is JsonNull) {
            val raw = (params["box"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase(Locale.US)
            if (raw == null || raw !in ALLOWED_SMS_BOXES) {
                return invalidHighRiskParams(ACTION_SMS_LIST, "box 仅支持 all / inbox / sent")
            }
            raw
        } else {
            "all"
        }
        val sinceMs = if (params.containsKey("since_ms") && params["since_ms"] !is JsonNull) {
            val prim = params["since_ms"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
            if (parsed == null || parsed < 0L) {
                return invalidHighRiskParams(ACTION_SMS_LIST, "since_ms 必须为非负整数")
            }
            parsed
        } else {
            null
        }

        if (!backend.isReadSmsGranted()) {
            return permissionDeniedOutcome(ACTION_SMS_LIST, Manifest.permission.READ_SMS, "短信读取权限")
        }

        confirmOrReject(
            action = ACTION_SMS_LIST,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.PERSONAL_DATA,
            targetLabel = "只读查询短信（最多 $limit 条）",
            detail = "经系统 ContentProvider 只读读取短信列表：\n箱体：$box · 分页：offset=$offset, limit=$limit\n验证码正文将被自动隐藏，号码与敏感字段脱敏。",
        )?.let { return it }

        val paged = runCatching { backend.querySms(box, sinceMs, limit, offset) }.getOrElse { err ->
            return providerErrorOutcome(ACTION_SMS_LIST, err)
        }

        var totalRedacted = 0
        var otpSuppressedCount = 0
        val itemsArray = buildJsonArray {
            for (sms in paged.items.take(limit)) {
                val bodyRed = PersonalDataRedactor.redactSmsBody(sms.body)
                totalRedacted += bodyRed.redactedCount
                if (bodyRed.otpSuppressed) otpSuppressedCount++
                add(
                    buildJsonObject {
                        put("id", sms.id)
                        put("address_masked", PhoneNumberPolicy.maskPhoneNumber(sms.address))
                        put("body", bodyRed.body)
                        put("otp_suppressed", bodyRed.otpSuppressed)
                        put("truncated", bodyRed.truncated)
                        put("date_ms", sms.dateMs)
                        put("box", sms.box)
                        put("read", sms.read)
                    },
                )
            }
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            localRequiresApproval = true,
            redactedCount = totalRedacted,
            data = buildJsonObject {
                put("permission_granted", true)
                put("box", box)
                put("limit", limit)
                put("offset", offset)
                put("count", itemsArray.size)
                put("has_more", paged.hasMore)
                put("otp_suppressed_count", otpSuppressedCount)
                put("redacted_count", totalRedacted)
                put("messages", itemsArray)
            },
            // 审计仅记计数，绝不记任何号码或短信正文
            auditSummary = "$ACTION_SMS_LIST 成功：count=${itemsArray.size}, offset=$offset, limit=$limit, otp_suppressed=$otpSuppressedCount, redacted=$totalRedacted",
        )
    }

    fun executeContacts(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: PersonalDataBackend,
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_CONTACTS, HighRiskCapabilitySwitch.PERSONAL_DATA)
        }
        val limit = parseOptionalIntRange(params, "limit", DEFAULT_LIMIT, 1, MAX_LIMIT)
            ?: return invalidHighRiskParams(ACTION_CONTACTS, "limit 必须为 1..$MAX_LIMIT 之间的整数")
        val offset = parseOptionalIntRange(params, "offset", 0, 0, MAX_OFFSET)
            ?: return invalidHighRiskParams(ACTION_CONTACTS, "offset 必须为 0..$MAX_OFFSET 之间的整数")
        val query = if (params.containsKey("query") && params["query"] !is JsonNull) {
            val raw = (params["query"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            if (raw == null || raw.length > MAX_CONTACT_QUERY_LENGTH || raw.any { it.isISOControl() }) {
                return invalidHighRiskParams(ACTION_CONTACTS, "query 必须为长度 <=$MAX_CONTACT_QUERY_LENGTH 的合法字符串")
            }
            raw.takeIf { it.isNotEmpty() }
        } else {
            null
        }

        if (!backend.isReadContactsGranted()) {
            return permissionDeniedOutcome(ACTION_CONTACTS, Manifest.permission.READ_CONTACTS, "联系人读取权限")
        }

        confirmOrReject(
            action = ACTION_CONTACTS,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.PERSONAL_DATA,
            targetLabel = "只读查询联系人（最多 $limit 条）",
            detail = "经系统 ContentProvider 只读读取联系人列表：\n分页：offset=$offset, limit=$limit${if (query != null) " · 含姓名过滤" else ""}\n电话与邮箱已脱敏，审计仅记录条数。",
        )?.let { return it }

        val paged = runCatching { backend.queryContacts(query, limit, offset) }.getOrElse { err ->
            return providerErrorOutcome(ACTION_CONTACTS, err)
        }

        var totalRedacted = 0
        val itemsArray = buildJsonArray {
            for (c in paged.items.take(limit)) {
                val nameRed = PersonalDataRedactor.redactField(c.displayName, PersonalDataRedactor.MAX_CONTACT_NAME_LENGTH)
                totalRedacted += nameRed.redactedCount
                val maskedPhones = c.phones.take(MAX_PHONES_PER_CONTACT).map { PhoneNumberPolicy.maskPhoneNumber(it) }
                val maskedEmails = c.emails.take(MAX_EMAILS_PER_CONTACT).map { PhoneNumberPolicy.maskEmail(it) }
                totalRedacted += maskedPhones.size + maskedEmails.size
                add(
                    buildJsonObject {
                        put("contact_id", c.contactId)
                        put("display_name", nameRed.text)
                        put("phones_masked", buildJsonArray { maskedPhones.forEach { add(JsonPrimitive(it)) } })
                        put("emails_masked", buildJsonArray { maskedEmails.forEach { add(JsonPrimitive(it)) } })
                        put("phone_count", c.phones.size)
                        put("email_count", c.emails.size)
                    },
                )
            }
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            localRequiresApproval = true,
            redactedCount = totalRedacted,
            data = buildJsonObject {
                put("permission_granted", true)
                put("limit", limit)
                put("offset", offset)
                put("count", itemsArray.size)
                put("has_more", paged.hasMore)
                put("redacted_count", totalRedacted)
                put("contacts", itemsArray)
            },
            auditSummary = "$ACTION_CONTACTS 成功：count=${itemsArray.size}, offset=$offset, limit=$limit, has_query=${query != null}",
        )
    }

    fun executeCalendar(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: PersonalDataBackend,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_CALENDAR, HighRiskCapabilitySwitch.PERSONAL_DATA)
        }
        val limit = parseOptionalIntRange(params, "limit", DEFAULT_LIMIT, 1, MAX_LIMIT)
            ?: return invalidHighRiskParams(ACTION_CALENDAR, "limit 必须为 1..$MAX_LIMIT 之间的整数")
        val offset = parseOptionalIntRange(params, "offset", 0, 0, MAX_OFFSET)
            ?: return invalidHighRiskParams(ACTION_CALENDAR, "offset 必须为 0..$MAX_OFFSET 之间的整数")

        val now = nowMsProvider()
        val defaultStart = now - 7L * 24L * 3_600L * 1_000L
        val defaultEnd = now + 30L * 24L * 3_600L * 1_000L
        val startMs = parseOptionalNonNegLong(params, "start_ms", defaultStart)
            ?: return invalidHighRiskParams(ACTION_CALENDAR, "start_ms 必须为非负整数时间戳")
        val endMs = parseOptionalNonNegLong(params, "end_ms", defaultEnd)
            ?: return invalidHighRiskParams(ACTION_CALENDAR, "end_ms 必须为非负整数时间戳")
        if (endMs < startMs || (endMs - startMs) > MAX_CALENDAR_SPAN_MS) {
            return invalidHighRiskParams(ACTION_CALENDAR, "时间窗口非法：需满足 end_ms >= start_ms 且跨度 <= 365 天")
        }

        if (!backend.isReadCalendarGranted()) {
            return permissionDeniedOutcome(ACTION_CALENDAR, Manifest.permission.READ_CALENDAR, "日历读取权限")
        }

        confirmOrReject(
            action = ACTION_CALENDAR,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.PERSONAL_DATA,
            targetLabel = "只读查询日历日程（最多 $limit 条）",
            detail = "经系统 ContentProvider 只读读取日历日程：\n分页：offset=$offset, limit=$limit\n敏感正文自动脱敏截断，审计仅记录条数。",
        )?.let { return it }

        val paged = runCatching { backend.queryCalendar(startMs, endMs, limit, offset) }.getOrElse { err ->
            return providerErrorOutcome(ACTION_CALENDAR, err)
        }

        var totalRedacted = 0
        val itemsArray = buildJsonArray {
            for (ev in paged.items.take(limit)) {
                val titleRed = PersonalDataRedactor.redactField(ev.title, PersonalDataRedactor.MAX_CALENDAR_TITLE_LENGTH)
                val descRed = PersonalDataRedactor.redactField(ev.description, PersonalDataRedactor.MAX_CALENDAR_DESC_LENGTH)
                val locRed = PersonalDataRedactor.redactField(ev.location, PersonalDataRedactor.MAX_CALENDAR_TITLE_LENGTH)
                totalRedacted += titleRed.redactedCount + descRed.redactedCount + locRed.redactedCount
                add(
                    buildJsonObject {
                        put("event_id", ev.eventId)
                        put("title", titleRed.text)
                        put("description", descRed.text)
                        put("location", locRed.text)
                        put("start_ms", ev.startMs)
                        put("end_ms", ev.endMs)
                        put("all_day", ev.allDay)
                    },
                )
            }
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            localRequiresApproval = true,
            redactedCount = totalRedacted,
            data = buildJsonObject {
                put("permission_granted", true)
                put("start_ms", startMs)
                put("end_ms", endMs)
                put("limit", limit)
                put("offset", offset)
                put("count", itemsArray.size)
                put("has_more", paged.hasMore)
                put("redacted_count", totalRedacted)
                put("events", itemsArray)
            },
            auditSummary = "$ACTION_CALENDAR 成功：count=${itemsArray.size}, offset=$offset, limit=$limit, redacted=$totalRedacted",
        )
    }

    private fun providerErrorOutcome(action: String, err: Throwable): ActionExecutionOutcome {
        val code = if (err is SecurityException) ErrorCodes.ERR_PERMISSION_DENIED else ErrorCodes.ERR_ACTION_FAILED
        return ActionExecutionOutcome(
            ok = false,
            code = code,
            message = "$action 读取 ContentProvider 失败：${err.javaClass.simpleName}",
            localRequiresApproval = true,
            auditSummary = "$action 失败：$code (${err.javaClass.simpleName})",
        )
    }
}

class AndroidPersonalDataBackend(
    context: Context,
) : PersonalDataBackend {
    private val appContext = context.applicationContext

    override fun isReadSmsGranted(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED

    override fun isReadContactsGranted(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED

    override fun isReadCalendarGranted(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.READ_CALENDAR) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    override fun querySms(box: String, sinceMs: Long?, limit: Int, offset: Int): PagedDataResult<RawSmsEntry> {
        val uri = when (box) {
            "inbox" -> Telephony.Sms.Inbox.CONTENT_URI
            "sent" -> Telephony.Sms.Sent.CONTENT_URI
            else -> Telephony.Sms.CONTENT_URI
        }
        val projection = arrayOf(
            Telephony.Sms._ID,
            Telephony.Sms.ADDRESS,
            Telephony.Sms.BODY,
            Telephony.Sms.DATE,
            Telephony.Sms.TYPE,
            Telephony.Sms.READ,
        )
        val selection = if (sinceMs != null) "${Telephony.Sms.DATE} >= ?" else null
        val selectionArgs = if (sinceMs != null) arrayOf(sinceMs.toString()) else null
        val out = mutableListOf<RawSmsEntry>()
        var hasMore = false
        appContext.contentResolver.query(
            uri,
            projection,
            selection,
            selectionArgs,
            "${Telephony.Sms.DATE} DESC",
        )?.use { cursor ->
            if (cursor.moveToPosition(offset)) {
                val idIdx = cursor.getColumnIndex(Telephony.Sms._ID)
                val addrIdx = cursor.getColumnIndex(Telephony.Sms.ADDRESS)
                val bodyIdx = cursor.getColumnIndex(Telephony.Sms.BODY)
                val dateIdx = cursor.getColumnIndex(Telephony.Sms.DATE)
                val typeIdx = cursor.getColumnIndex(Telephony.Sms.TYPE)
                val readIdx = cursor.getColumnIndex(Telephony.Sms.READ)
                do {
                    if (out.size >= limit) {
                        hasMore = true
                        break
                    }
                    val typeVal = if (typeIdx >= 0) cursor.getInt(typeIdx) else 0
                    val boxName = when (typeVal) {
                        Telephony.Sms.MESSAGE_TYPE_INBOX -> "inbox"
                        Telephony.Sms.MESSAGE_TYPE_SENT -> "sent"
                        Telephony.Sms.MESSAGE_TYPE_DRAFT -> "draft"
                        else -> "other"
                    }
                    out += RawSmsEntry(
                        id = if (idIdx >= 0) cursor.getLong(idIdx) else 0L,
                        address = if (addrIdx >= 0) cursor.getString(addrIdx) else null,
                        body = if (bodyIdx >= 0) cursor.getString(bodyIdx) else null,
                        dateMs = if (dateIdx >= 0) cursor.getLong(dateIdx) else 0L,
                        box = boxName,
                        read = if (readIdx >= 0) cursor.getInt(readIdx) != 0 else true,
                    )
                } while (cursor.moveToNext())
            }
        }
        return PagedDataResult(items = out, hasMore = hasMore)
    }

    @SuppressLint("MissingPermission")
    override fun queryContacts(query: String?, limit: Int, offset: Int): PagedDataResult<RawContactEntry> {
        val cr = appContext.contentResolver
        val projection = arrayOf(
            ContactsContract.Contacts._ID,
            ContactsContract.Contacts.DISPLAY_NAME_PRIMARY,
            ContactsContract.Contacts.HAS_PHONE_NUMBER,
        )
        val selection = if (!query.isNullOrBlank()) "${ContactsContract.Contacts.DISPLAY_NAME_PRIMARY} LIKE ?" else null
        val selectionArgs = if (!query.isNullOrBlank()) arrayOf("%$query%") else null
        val out = mutableListOf<RawContactEntry>()
        var hasMore = false
        cr.query(
            ContactsContract.Contacts.CONTENT_URI,
            projection,
            selection,
            selectionArgs,
            "${ContactsContract.Contacts.DISPLAY_NAME_PRIMARY} ASC",
        )?.use { cursor ->
            if (cursor.moveToPosition(offset)) {
                val idIdx = cursor.getColumnIndex(ContactsContract.Contacts._ID)
                val nameIdx = cursor.getColumnIndex(ContactsContract.Contacts.DISPLAY_NAME_PRIMARY)
                val hasPhoneIdx = cursor.getColumnIndex(ContactsContract.Contacts.HAS_PHONE_NUMBER)
                do {
                    if (out.size >= limit) {
                        hasMore = true
                        break
                    }
                    val cid = if (idIdx >= 0) cursor.getLong(idIdx) else 0L
                    val name = if (nameIdx >= 0) cursor.getString(nameIdx) else null
                    val hasPhone = if (hasPhoneIdx >= 0) cursor.getInt(hasPhoneIdx) > 0 else false
                    val phones = if (hasPhone) queryContactPhones(cid) else emptyList()
                    val emails = queryContactEmails(cid)
                    out += RawContactEntry(contactId = cid, displayName = name, phones = phones, emails = emails)
                } while (cursor.moveToNext())
            }
        }
        return PagedDataResult(items = out, hasMore = hasMore)
    }

    private fun queryContactPhones(contactId: Long): List<String> {
        val phones = LinkedHashSet<String>()
        appContext.contentResolver.query(
            ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
            arrayOf(ContactsContract.CommonDataKinds.Phone.NUMBER),
            "${ContactsContract.CommonDataKinds.Phone.CONTACT_ID} = ?",
            arrayOf(contactId.toString()),
            null,
        )?.use { c ->
            val idx = c.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER)
            while (c.moveToNext() && phones.size < PersonalDataActionHandler.MAX_PHONES_PER_CONTACT) {
                if (idx >= 0) {
                    c.getString(idx)?.trim()?.takeIf { it.isNotEmpty() }?.let { phones.add(it) }
                }
            }
        }
        return phones.toList()
    }

    private fun queryContactEmails(contactId: Long): List<String> {
        val emails = LinkedHashSet<String>()
        appContext.contentResolver.query(
            ContactsContract.CommonDataKinds.Email.CONTENT_URI,
            arrayOf(ContactsContract.CommonDataKinds.Email.ADDRESS),
            "${ContactsContract.CommonDataKinds.Email.CONTACT_ID} = ?",
            arrayOf(contactId.toString()),
            null,
        )?.use { c ->
            val idx = c.getColumnIndex(ContactsContract.CommonDataKinds.Email.ADDRESS)
            while (c.moveToNext() && emails.size < PersonalDataActionHandler.MAX_EMAILS_PER_CONTACT) {
                if (idx >= 0) {
                    c.getString(idx)?.trim()?.takeIf { it.isNotEmpty() }?.let { emails.add(it) }
                }
            }
        }
        return emails.toList()
    }

    @SuppressLint("MissingPermission")
    override fun queryCalendar(startMs: Long, endMs: Long, limit: Int, offset: Int): PagedDataResult<RawCalendarEventEntry> {
        val projection = arrayOf(
            CalendarContract.Events._ID,
            CalendarContract.Events.TITLE,
            CalendarContract.Events.DESCRIPTION,
            CalendarContract.Events.EVENT_LOCATION,
            CalendarContract.Events.DTSTART,
            CalendarContract.Events.DTEND,
            CalendarContract.Events.ALL_DAY,
        )
        val selection = "(${CalendarContract.Events.DTSTART} <= ?) AND ((${CalendarContract.Events.DTEND} >= ?) OR (${CalendarContract.Events.DTEND} IS NULL AND ${CalendarContract.Events.DTSTART} >= ?)) AND (${CalendarContract.Events.DELETED} != 1)"
        val selectionArgs = arrayOf(endMs.toString(), startMs.toString(), startMs.toString())
        val out = mutableListOf<RawCalendarEventEntry>()
        var hasMore = false
        appContext.contentResolver.query(
            CalendarContract.Events.CONTENT_URI,
            projection,
            selection,
            selectionArgs,
            "${CalendarContract.Events.DTSTART} ASC",
        )?.use { cursor ->
            if (cursor.moveToPosition(offset)) {
                val idIdx = cursor.getColumnIndex(CalendarContract.Events._ID)
                val titleIdx = cursor.getColumnIndex(CalendarContract.Events.TITLE)
                val descIdx = cursor.getColumnIndex(CalendarContract.Events.DESCRIPTION)
                val locIdx = cursor.getColumnIndex(CalendarContract.Events.EVENT_LOCATION)
                val startIdx = cursor.getColumnIndex(CalendarContract.Events.DTSTART)
                val endIdx = cursor.getColumnIndex(CalendarContract.Events.DTEND)
                val allDayIdx = cursor.getColumnIndex(CalendarContract.Events.ALL_DAY)
                do {
                    if (out.size >= limit) {
                        hasMore = true
                        break
                    }
                    val s = if (startIdx >= 0) cursor.getLong(startIdx) else 0L
                    val e = if (endIdx >= 0 && !cursor.isNull(endIdx)) cursor.getLong(endIdx) else s
                    out += RawCalendarEventEntry(
                        eventId = if (idIdx >= 0) cursor.getLong(idIdx) else 0L,
                        title = if (titleIdx >= 0) cursor.getString(titleIdx) else null,
                        description = if (descIdx >= 0) cursor.getString(descIdx) else null,
                        location = if (locIdx >= 0) cursor.getString(locIdx) else null,
                        startMs = s,
                        endMs = e,
                        allDay = if (allDayIdx >= 0) cursor.getInt(allDayIdx) != 0 else false,
                    )
                } while (cursor.moveToNext())
            }
        }
        return PagedDataResult(items = out, hasMore = hasMore)
    }
}

// ---------------------------------------------------------------------------
// 3. Telephony (telephony.call & telephony.sms_send)
// ---------------------------------------------------------------------------

sealed class TelephonyCallResult {
    data class Placed(val channel: String) : TelephonyCallResult()
    data class Failure(val code: String, val message: String) : TelephonyCallResult()
}

sealed class TelephonySmsResult {
    data class Sent(val parts: Int) : TelephonySmsResult()
    data class Failure(val code: String, val message: String) : TelephonySmsResult()
}

interface TelephonyBackend {
    fun isCallPhoneGranted(): Boolean
    fun isSendSmsGranted(): Boolean
    fun isSystemEmergencyNumber(number: String): Boolean = false
    fun placeCall(normalizedNumber: String): TelephonyCallResult
    fun sendSms(normalizedNumber: String, message: String): TelephonySmsResult
}

object TelephonyActionHandler {
    const val ACTION_CALL = "telephony.call"
    const val ACTION_SMS_SEND = "telephony.sms_send"
    const val MAX_SMS_SEND_LENGTH: Int = 500

    fun executeCall(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: TelephonyBackend,
    ): ActionExecutionOutcome {
        val rawNumber = (params["phone_number"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
        // 永不放宽红线：无论开关是否打开，紧急号码一律最高优先级硬拒绝
        if (rawNumber != null && PhoneNumberPolicy.isEmergencyNumber(rawNumber, backend::isSystemEmergencyNumber)) {
            val masked = PhoneNumberPolicy.maskPhoneNumber(rawNumber)
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
                message = "禁止拨打紧急呼叫号码（永不放宽硬拒绝）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("emergency_blocked", true)
                    put("number_masked", masked)
                },
                auditSummary = "$ACTION_CALL 硬拒绝紧急号码：number_masked=$masked (${ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED})",
            )
        }

        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_CALL, HighRiskCapabilitySwitch.TELEPHONY)
        }

        val normalized = PhoneNumberPolicy.normalizePhoneNumber(rawNumber)
            ?: return invalidHighRiskParams(ACTION_CALL, "phone_number 格式非法（需 3..20 位数字，可选 + 前缀，禁止 * / # USSD 码）")

        if (PhoneNumberPolicy.isEmergencyNumber(normalized, backend::isSystemEmergencyNumber)) {
            val masked = PhoneNumberPolicy.maskPhoneNumber(normalized)
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
                message = "禁止拨打紧急呼叫号码（永不放宽硬拒绝）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("emergency_blocked", true)
                    put("number_masked", masked)
                },
                auditSummary = "$ACTION_CALL 硬拒绝紧急号码：number_masked=$masked (${ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED})",
            )
        }

        val masked = PhoneNumberPolicy.maskPhoneNumber(normalized)
        if (!backend.isCallPhoneGranted()) {
            return permissionDeniedOutcome(ACTION_CALL, Manifest.permission.CALL_PHONE, "拨打电话权限")
        }

        confirmOrReject(
            action = ACTION_CALL,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.PHONE_CALL,
            targetLabel = "拨打电话：$masked",
            detail = "远端请求发起电话呼叫：\n目标号码：$normalized\n确认后将直接通过系统通话通道外呼，审计仅记脱敏号码。",
        )?.let { return it }

        return when (val res = backend.placeCall(normalized)) {
            is TelephonyCallResult.Placed -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = true,
                redactedCount = 1,
                data = buildJsonObject {
                    put("called", true)
                    put("channel", res.channel)
                    put("number_masked", masked)
                },
                auditSummary = "$ACTION_CALL 成功：number_masked=$masked, channel=${res.channel}",
            )
            is TelephonyCallResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("called", false)
                    put("number_masked", masked)
                },
                auditSummary = "$ACTION_CALL 失败：number_masked=$masked, code=${res.code}",
            )
        }
    }

    fun executeSmsSend(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: TelephonyBackend,
    ): ActionExecutionOutcome {
        val rawNumber = (params["phone_number"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
        if (rawNumber != null && PhoneNumberPolicy.isEmergencyNumber(rawNumber, backend::isSystemEmergencyNumber)) {
            val masked = PhoneNumberPolicy.maskPhoneNumber(rawNumber)
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
                message = "禁止向紧急号码发送短信（永不放宽硬拒绝）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("emergency_blocked", true)
                    put("number_masked", masked)
                },
                auditSummary = "$ACTION_SMS_SEND 硬拒绝紧急号码：number_masked=$masked (${ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED})",
            )
        }

        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_SMS_SEND, HighRiskCapabilitySwitch.TELEPHONY)
        }

        val normalized = PhoneNumberPolicy.normalizePhoneNumber(rawNumber)
            ?: return invalidHighRiskParams(ACTION_SMS_SEND, "phone_number 格式非法（需 3..20 位数字，可选 + 前缀，禁止 * / #）")

        if (PhoneNumberPolicy.isEmergencyNumber(normalized, backend::isSystemEmergencyNumber)) {
            val masked = PhoneNumberPolicy.maskPhoneNumber(normalized)
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
                message = "禁止向紧急号码发送短信（永不放宽硬拒绝）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("emergency_blocked", true)
                    put("number_masked", masked)
                },
                auditSummary = "$ACTION_SMS_SEND 硬拒绝紧急号码：number_masked=$masked (${ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED})",
            )
        }

        val msgElem = params["message"]
        val rawMessage = (msgElem as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (rawMessage.isNullOrBlank() ||
            rawMessage.length > MAX_SMS_SEND_LENGTH ||
            rawMessage.any { it.isISOControl() && it != '\n' && it != '\r' && it != '\t' }
        ) {
            return invalidHighRiskParams(ACTION_SMS_SEND, "message 必须为非空字符串且长度不超过 $MAX_SMS_SEND_LENGTH 字符")
        }

        val masked = PhoneNumberPolicy.maskPhoneNumber(normalized)
        val msgHash = ShellExecGuard.sha256Hex(rawMessage).take(12)
        if (!backend.isSendSmsGranted()) {
            return permissionDeniedOutcome(ACTION_SMS_SEND, Manifest.permission.SEND_SMS, "发送短信权限")
        }

        val preview = SensitiveDataRedactor.redactText(rawMessage).text.orEmpty()
            .replace("\r", " ")
            .replace("\n", " ")
            .let { if (it.length > 100) it.take(99) + "…" else it }

        confirmOrReject(
            action = ACTION_SMS_SEND,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.SMS_SEND,
            targetLabel = "发送短信至 $masked",
            detail = "远端请求发送短信：\n收件人：$normalized\n正文预览（${rawMessage.length} 字）：$preview\n审计日志仅记录脱敏号码与长度/哈希，绝不落盘正文。",
        )?.let { return it }

        return when (val res = backend.sendSms(normalized, rawMessage)) {
            is TelephonySmsResult.Sent -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = true,
                redactedCount = 2,
                data = buildJsonObject {
                    put("sent", true)
                    put("number_masked", masked)
                    put("message_length", rawMessage.length)
                    put("message_sha256", ShellExecGuard.sha256Hex(rawMessage))
                    put("parts", res.parts)
                },
                // 审计严格脱敏号码且不记录正文
                auditSummary = "$ACTION_SMS_SEND 成功：number_masked=$masked, msg_len=${rawMessage.length}, msg_sha256=$msgHash, parts=${res.parts}",
            )
            is TelephonySmsResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("sent", false)
                    put("number_masked", masked)
                    put("message_length", rawMessage.length)
                },
                auditSummary = "$ACTION_SMS_SEND 失败：number_masked=$masked, msg_len=${rawMessage.length}, code=${res.code}",
            )
        }
    }
}

class AndroidTelephonyBackend(
    context: Context,
) : TelephonyBackend {
    private val appContext = context.applicationContext

    override fun isCallPhoneGranted(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.CALL_PHONE) == PackageManager.PERMISSION_GRANTED

    override fun isSendSmsGranted(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED

    override fun isSystemEmergencyNumber(number: String): Boolean {
        val tm = appContext.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager ?: return false
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tm.isEmergencyNumber(number)
            } else {
                false
            }
        }.getOrDefault(false)
    }

    @SuppressLint("MissingPermission")
    override fun placeCall(normalizedNumber: String): TelephonyCallResult {
        val uri = Uri.fromParts("tel", normalizedNumber, null)
        val telecom = appContext.getSystemService(Context.TELECOM_SERVICE) as? TelecomManager
        if (telecom != null) {
            val placed = runCatching {
                telecom.placeCall(uri, Bundle())
                true
            }.getOrDefault(false)
            if (placed) {
                return TelephonyCallResult.Placed(channel = "telecom_manager")
            }
        }
        return runCatching {
            val intent = Intent(Intent.ACTION_CALL, uri).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            appContext.startActivity(intent)
            TelephonyCallResult.Placed(channel = "action_call_intent")
        }.getOrElse { err ->
            val code = if (err is SecurityException) ErrorCodes.ERR_PERMISSION_DENIED else ErrorCodes.ERR_ACTION_FAILED
            TelephonyCallResult.Failure(code, "发起电话呼叫失败：${err.javaClass.simpleName}")
        }
    }

    @SuppressLint("MissingPermission")
    override fun sendSms(normalizedNumber: String, message: String): TelephonySmsResult {
        val smsManager = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            appContext.getSystemService(SmsManager::class.java)
        } else {
            @Suppress("DEPRECATION")
            SmsManager.getDefault()
        } ?: return TelephonySmsResult.Failure(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, "当前设备不支持 SmsManager")

        val parts = runCatching { smsManager.divideMessage(message) }.getOrNull()
        if (parts.isNullOrEmpty()) {
            return TelephonySmsResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "短信分段失败")
        }

        val action = "io.github.wonceylan.wishghost.SMS_SENT.${UUID.randomUUID()}"
        val latch = CountDownLatch(parts.size)
        val failedCount = AtomicInteger(0)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (resultCode != Activity.RESULT_OK) {
                    failedCount.incrementAndGet()
                }
                latch.countDown()
            }
        }

        var registered = false
        return try {
            val filter = IntentFilter(action)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                appContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                appContext.registerReceiver(receiver, filter)
            }
            registered = true

            val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            if (parts.size == 1) {
                val sentPi = PendingIntent.getBroadcast(appContext, 0, Intent(action).setPackage(appContext.packageName), piFlags)
                smsManager.sendTextMessage(normalizedNumber, null, parts[0], sentPi, null)
            } else {
                val sentIntents = ArrayList<PendingIntent>(parts.size)
                for (i in parts.indices) {
                    sentIntents.add(
                        PendingIntent.getBroadcast(appContext, i, Intent(action).setPackage(appContext.packageName), piFlags),
                    )
                }
                smsManager.sendMultipartTextMessage(normalizedNumber, null, parts, sentIntents, null)
            }

            val completed = latch.await(12_000L, TimeUnit.MILLISECONDS)
            if (!completed) {
                TelephonySmsResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "短信发送回执等待超时")
            } else if (failedCount.get() > 0) {
                TelephonySmsResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "系统短信发送失败（失败分段 ${failedCount.get()}/${parts.size}）")
            } else {
                TelephonySmsResult.Sent(parts = parts.size)
            }
        } catch (se: SecurityException) {
            TelephonySmsResult.Failure(ErrorCodes.ERR_PERMISSION_DENIED, "缺少 SEND_SMS 运行时权限")
        } catch (t: Throwable) {
            TelephonySmsResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "发送短信异常：${t.javaClass.simpleName}")
        } finally {
            if (registered) {
                runCatching { appContext.unregisterReceiver(receiver) }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared internal helpers for Batch 4 high-risk handlers
// ---------------------------------------------------------------------------

internal fun highRiskSwitchDisabledOutcome(
    action: String,
    category: HighRiskCapabilitySwitch,
): ActionExecutionOutcome = ActionExecutionOutcome(
    ok = false,
    code = ErrorCodes.ERR_HIGH_RISK_SWITCH_DISABLED,
    message = "本地「${category.titleZh}」开关未开启，硬拒绝执行 $action（仅限本人在手机 UI 手动开启，无远端控制面）",
    localRequiresApproval = true,
    data = buildJsonObject {
        put("switch_category", category.wireName)
        put("switch_enabled", false)
    },
    auditSummary = "$action 拒绝：本地高风险开关 ${category.wireName} 未开启 (${ErrorCodes.ERR_HIGH_RISK_SWITCH_DISABLED})",
)

internal fun permissionDeniedOutcome(
    action: String,
    permission: String,
    labelZh: String,
): ActionExecutionOutcome = ActionExecutionOutcome(
    ok = false,
    code = ErrorCodes.ERR_PERMISSION_DENIED,
    message = "未授予系统「$labelZh」（$permission），拒绝执行 $action（WishGhost 绝不自动申请或偷开运行时权限）",
    localRequiresApproval = true,
    data = buildJsonObject {
        put("permission", permission)
        put("permission_granted", false)
    },
    auditSummary = "$action 拒绝：缺少运行时权限 $permission (${ErrorCodes.ERR_PERMISSION_DENIED})",
)

internal fun invalidHighRiskParams(action: String, message: String): ActionExecutionOutcome =
    ActionExecutionOutcome(
        ok = false,
        code = ErrorCodes.ERR_INVALID_PARAMS,
        message = "$action 参数非法：$message",
        localRequiresApproval = true,
        auditSummary = "$action 参数非法：$message",
    )

internal fun confirmOrReject(
    action: String,
    gate: SensitiveConfirmationGate?,
    category: SensitiveActionCategory,
    targetLabel: String,
    detail: String,
    requiredPassphrase: String? = null,
): ActionExecutionOutcome? {
    if (gate == null) {
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
            message = "本地确认闸门未就绪，拒绝执行 $action",
            localRequiresApproval = true,
            auditSummary = "$action 拒绝：确认闸门不可用",
        )
    }
    return when (
        val decision = gate.confirmExplicitSensitiveAction(
            action = action,
            displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
            packageName = null,
            category = category,
            targetLabel = targetLabel,
            detail = detail,
            matchedKeyword = action,
            allowLowRiskWhitelist = false,
            allowSessionGrant = false,
            requiredPassphrase = requiredPassphrase,
        )
    ) {
        is ConfirmationGateDecision.Rejected -> ActionExecutionOutcome(
            ok = false,
            code = decision.errorCode,
            message = decision.message,
            localRequiresApproval = true,
            auditSummary = "$action 确认拦截：code=${decision.errorCode}",
        )
        else -> null
    }
}

internal fun parseOptionalIntRange(
    params: JsonObject,
    key: String,
    defaultValue: Int,
    min: Int,
    max: Int,
): Int? {
    val elem = params[key]
    if (elem == null || elem is JsonNull) return defaultValue
    val prim = elem as? JsonPrimitive ?: return null
    if (prim.isString) return null
    val parsed = prim.intOrNull ?: return null
    return if (parsed in min..max) parsed else null
}

internal fun parseOptionalNonNegLong(
    params: JsonObject,
    key: String,
    defaultValue: Long,
): Long? {
    val elem = params[key]
    if (elem == null || elem is JsonNull) return defaultValue
    val prim = elem as? JsonPrimitive ?: return null
    if (prim.isString) return null
    val parsed = prim.longOrNull ?: return null
    return if (parsed >= 0L) parsed else null
}
