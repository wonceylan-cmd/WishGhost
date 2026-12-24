package io.github.wonceylan.wishghost.pairing

import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class PairingFailurePresentation(
    val category: PairingFailureCategory,
    val titleZh: String,
    val messageZh: String,
    val nextActionZh: String,
    val canRetryScan: Boolean,
)

data class PairingDiagnosticsSnapshot(
    val appVersion: String,
    val category: PairingFailureCategory?,
    val summaryZh: String,
    val technicalCode: String = "",
    val phoneSignFingerprint: String? = null,
    val phoneEcdhFingerprint: String? = null,
    val brainSignFingerprint: String? = null,
    val activeSessionPrefix: String? = null,
    val relayUrl: String? = null,
    val connectionState: String = "unknown",
    val notificationPermissionGranted: Boolean? = null,
    val timestampMs: Long = System.currentTimeMillis(),
)

/**
 * 扫码配对失败中文分类提示与脱敏诊断构建器。
 * 安全红线：脱敏诊断文本绝对不包含 device_token、私钥、完整公钥（SPKI Base64/PEM）或原始密文。
 */
object PairingFailureDiagnostics {

    private val base64LikeLongToken = Regex("[A-Za-z0-9+/=_-]{40,}")
    private val pemBlockRegex = Regex("-----BEGIN [A-Z ]+-----[\\s\\S]*?-----END [A-Z ]+-----")
    private val bearerRegex = Regex("(?i)Bearer\\s+\\S+")
    private val tokenFieldRegex = Regex("(?i)(device_token|brain_token|private_key|token)\\s*[:=]\\s*\\S+")

    fun present(
        category: PairingFailureCategory,
        detailZh: String? = null,
    ): PairingFailurePresentation {
        val detail = detailZh?.trim().orEmpty()
        return when (category) {
            PairingFailureCategory.CAMERA_PERMISSION_DENIED -> PairingFailurePresentation(
                category = category,
                titleZh = "相机权限被拒绝",
                messageZh = detail.ifBlank { "未授予相机权限，无法打开摄像头扫描大脑回程码。" },
                nextActionZh = "请重新点击「扫描大脑回程码」授权相机，或在扫码页使用「从相册选图识别」，也可在下方展开「旧 JSON 手动导入」兜底。",
                canRetryScan = true,
            )
            PairingFailureCategory.NOT_PAIRING_QR -> PairingFailurePresentation(
                category = category,
                titleZh = "非 WishGhost 配对码",
                messageZh = detail.ifBlank { "扫描到的二维码不是大脑端生成的密文回程码（WG1R）。" },
                nextActionZh = "请确认在大脑端运行 brain-client qr-issue 生成回程二维码后，再点击重试扫描。",
                canRetryScan = true,
            )
            PairingFailureCategory.RETURN_QR_EXPIRED -> PairingFailurePresentation(
                category = category,
                titleZh = "回程码已过期",
                messageZh = detail.ifBlank { "回程二维码超过短有效期已作废。" },
                nextActionZh = "请在大脑端重新生成新的回程二维码（默认有效期 5 分钟），并检查手机与大脑系统时间是否准确。",
                canRetryScan = true,
            )
            PairingFailureCategory.RETURN_QR_ALREADY_USED -> PairingFailurePresentation(
                category = category,
                titleZh = "回程码已使用（禁止重放）",
                messageZh = detail.ifBlank { "该回程二维码已经被导入消费，系统已永久禁止重放。" },
                nextActionZh = "如需重新配对，请先点击「刷新会话码」生成新的手机二维码发给大脑端。",
                canRetryScan = false,
            )
            PairingFailureCategory.SESSION_NONCE_MISMATCH -> PairingFailurePresentation(
                category = category,
                titleZh = "会话随机数不匹配",
                messageZh = detail.ifBlank { "回程码绑定的会话随机数与手机当前会话不一致。" },
                nextActionZh = "请截图手机当前显示的最新二维码发给大脑端，让大脑端基于最新二维码重新生成回程码。",
                canRetryScan = true,
            )
            PairingFailureCategory.CRYPTO_VERIFY_FAILED -> PairingFailurePresentation(
                category = category,
                titleZh = "密文解密或大脑签名校验失败",
                messageZh = detail.ifBlank { "回程码无法通过本机私钥解密或大脑公钥验签，已安全拒绝。" },
                nextActionZh = "请确认大脑端扫码的是本机最新公钥码且未被篡改，然后刷新会话码重试。",
                canRetryScan = true,
            )
            PairingFailureCategory.FINGERPRINT_UNCONFIRMED -> PairingFailurePresentation(
                category = category,
                titleZh = "大脑指纹未确认",
                messageZh = detail.ifBlank { "您未确认大脑公钥指纹一致，本次导入已取消，现有配对未被修改。" },
                nextActionZh = "请与大脑端核对 12 位大脑指纹一致后，重新扫码并点击「确认指纹一致并导入」。",
                canRetryScan = true,
            )
            PairingFailureCategory.RELAY_UNREACHABLE -> PairingFailurePresentation(
                category = category,
                titleZh = "中继连不上",
                messageZh = detail.ifBlank { "配对配置已导入，但自动自检未能连通中继服务器。" },
                nextActionZh = "请检查网络/代理、确认中继服务在线且 device_token 与中继一致，点击「重新自检」重试。",
                canRetryScan = false,
            )
            PairingFailureCategory.NOTIFICATION_PERMISSION_OFF -> PairingFailurePresentation(
                category = category,
                titleZh = "通知权限已关闭",
                messageZh = detail.ifBlank { "系统通知权限未开启，后台常驻连接保活与紧急停用通知可能被系统回收。" },
                nextActionZh = "请点击「开启通知权限」授权后刷新常驻服务。",
                canRetryScan = false,
            )
        }
    }

    /**
     * 生成可安全复制发给排查者的脱敏诊断报告：
     * 严禁包含 device_token、私钥、完整 SPKI 公钥、PEM 或原始 QR 密文。
     */
    fun buildRedactedDiagnosticsText(snapshot: PairingDiagnosticsSnapshot): String {
        val isoTime = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(snapshot.timestampMs))

        val maskedRelay = maskRelayUrl(snapshot.relayUrl)
        val safeSummary = redactPotentialSecrets(snapshot.summaryZh).take(160)
        val safeTech = redactPotentialSecrets(snapshot.technicalCode).take(80)

        return buildString {
            appendLine("=== WishGhost 配对脱敏诊断 ===")
            appendLine("time_utc: $isoTime")
            appendLine("app_version: ${snapshot.appVersion}")
            appendLine("category: ${snapshot.category?.code ?: "NONE"}")
            if (safeTech.isNotBlank()) {
                appendLine("reason_code: $safeTech")
            }
            appendLine("summary: $safeSummary")
            appendLine("phone_sign_fp: ${safeShortFp(snapshot.phoneSignFingerprint)}")
            appendLine("phone_ecdh_fp: ${safeShortFp(snapshot.phoneEcdhFingerprint)}")
            appendLine("brain_sign_fp: ${safeShortFp(snapshot.brainSignFingerprint)}")
            appendLine("session_prefix: ${safeShortPrefix(snapshot.activeSessionPrefix)}")
            appendLine("relay_target: $maskedRelay")
            appendLine("connection_state: ${snapshot.connectionState}")
            appendLine("post_notifications: ${snapshot.notificationPermissionGranted ?: "unknown"}")
            append("note: 已脱敏，不含令牌/私钥/完整公钥")
        }
    }

    fun redactPotentialSecrets(raw: String): String {
        if (raw.isBlank()) return ""
        var out = pemBlockRegex.replace(raw, "[REDACTED_PEM]")
        out = bearerRegex.replace(out, "Bearer [REDACTED]")
        out = tokenFieldRegex.replace(out, "$1=[REDACTED]")
        out = base64LikeLongToken.replace(out, "[REDACTED_SECRET]")
        return out
    }

    private fun maskRelayUrl(url: String?): String {
        if (url.isNullOrBlank()) return "unset"
        val uri = runCatching { URI(url) }.getOrNull() ?: return "invalid_url"
        val scheme = uri.scheme?.lowercase() ?: "unknown"
        val host = uri.host ?: return "$scheme://unknown"
        val portPart = if (uri.port > 0) ":${uri.port}" else ""
        val maskedHost = if (host.length <= 6) {
            host.take(2) + "***"
        } else {
            host.take(3) + "***" + host.takeLast(4)
        }
        return "$scheme://$maskedHost$portPart${uri.path.orEmpty()}"
    }

    private fun safeShortFp(fp: String?): String {
        if (fp.isNullOrBlank()) return "unset"
        return fp.trim().take(12).filter { it.isLetterOrDigit() }
    }

    private fun safeShortPrefix(prefix: String?): String {
        if (prefix.isNullOrBlank()) return "unset"
        return prefix.trim().take(8).filter { it.isLetterOrDigit() }
    }
}
