package io.github.wonceylan.wishghost.crypto

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/**
 * 外层密文信封结构，与 phone-executor/docs/protocol.md 第 3 节及 brain-client/relay 严格一致。
 */
@Serializable
data class OuterEnvelope(
    val v: Int,
    @SerialName("msg_type") val msgType: String,
    @SerialName("task_id") val taskId: String,
    val seq: Long,
    @SerialName("sender_id") val senderId: String,
    @SerialName("recipient_id") val recipientId: String,
    @SerialName("issued_at") val issuedAt: Long,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("ephemeral_pubkey") val ephemeralPubKey: String,
    val nonce: String,
    val ciphertext: String,
    val signature: String,
)

/**
 * 解密后的内层任务请求载荷（protocol.md §5.1）。
 */
@Serializable
data class TaskRequestPayload(
    val action: String,
    val params: JsonObject = JsonObject(emptyMap()),
    @SerialName("requires_approval") val requiresApproval: Boolean = false,
)

/**
 * 响应内层策略信息（protocol.md §5.2）。
 */
@Serializable
data class ResponsePolicyInfo(
    @SerialName("local_requires_approval") val localRequiresApproval: Boolean,
    @SerialName("redacted_count") val redactedCount: Int = 0,
)

/**
 * 解密后的内层任务响应载荷（protocol.md §5.2）。
 */
@Serializable
data class TaskResponsePayload(
    val ok: Boolean,
    val code: String,
    val message: String,
    val policy: ResponsePolicyInfo,
    val data: JsonObject = JsonObject(emptyMap()),
)

/**
 * 主动上报大脑的界面变化事件载荷（msg_type = "event.ui_changed"，经 2 秒同屏防抖合并）。
 */
@Serializable
data class UiChangedEventPayload(
    val event: String = "ui_changed",
    @SerialName("display_id") val displayId: Int,
    @SerialName("package_name") val packageName: String,
    @SerialName("event_types") val eventTypes: List<String>,
    @SerialName("merged_count") val mergedCount: Int,
    @SerialName("first_event_ms") val firstEventMs: Long,
    @SerialName("last_event_ms") val lastEventMs: Long,
)

/**
 * 主动上报大脑的通知监听事件载荷（msg_type = "event.notification"，白名单过滤、脱敏截断与同包防抖合并）。
 */
@Serializable
data class NotificationEventPayload(
    val event: String = "notification",
    @SerialName("package") val packageName: String,
    val title: String,
    val text: String,
    val postTime: Long,
    val isOngoing: Boolean,
    @SerialName("merged_count") val mergedCount: Int = 1,
)

/**
 * 主动上报大脑的密码/验证码主屏交接事件载荷（msg_type = "event.handoff"）。
 * 严禁包含任何密码、验证码、输入内容、节点文本或截图信息。
 */
@Serializable
data class HandoffEventPayload(
    val event: String = "handoff",
    @SerialName("handoff_id") val handoffId: String,
    @SerialName("task_id") val taskId: String,
    @SerialName("package_name") val packageName: String,
    val reason: String,
    @SerialName("timeout_sec") val timeoutSec: Long,
    @SerialName("display_id") val displayId: Int = 0,
    @SerialName("from_virtual_display") val fromVirtualDisplay: Boolean = false,
    @SerialName("brought_to_main_display") val broughtToMainDisplay: Boolean = false,
)
