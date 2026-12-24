package io.github.wonceylan.wishghost.config

import io.github.wonceylan.wishghost.transport.TlsConfigFactory
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.net.URI
import java.security.MessageDigest
import java.util.Base64

@Serializable
data class PairingConfig(
    @SerialName("relay_url") val relayUrl: String,
    @SerialName("device_token") val deviceToken: String,
    @SerialName("brain_sign_pubkey") val brainSignPubKey: String,
    @SerialName("brain_ecdh_pubkey") val brainEcdhPubKey: String? = null,
    @SerialName("device_id") val deviceId: String,
    @SerialName("brain_id") val brainId: String = DEFAULT_BRAIN_ID,
    @SerialName("tls_ca_pem") val tlsCaPem: String? = null,
) {
    /**
     * 协议第 2 节约定：若未单独配置 brain_ecdh_pubkey，可回退复用 brain_sign_pubkey。
     */
    fun effectiveBrainEcdhPubKey(): String = brainEcdhPubKey?.takeIf { it.isNotBlank() } ?: brainSignPubKey

    /**
     * 供 UI 展示的安全摘要（不含 device_token 明文）。
     */
    fun safeDisplaySummary(): String {
        val host = runCatching { URI(relayUrl).host }.getOrNull().orEmpty().ifBlank { "unknown" }
        val keyFp = sha256ShortFingerprint(brainSignPubKey)
        val tlsMode = if (!tlsCaPem.isNullOrBlank()) "自签CA钉扎" else "系统默认TLS"
        return "设备: $deviceId | 对端: $brainId | 中继: $host | 公钥指纹: $keyFp | $tlsMode"
    }

    companion object {
        const val DEFAULT_BRAIN_ID = "brain-main"

        private fun sha256ShortFingerprint(base64Spki: String): String {
            val bytes = runCatching { Base64.getDecoder().decode(base64Spki) }.getOrNull() ?: return "invalid"
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.take(6).joinToString("") { "%02x".format(it) }
        }
    }
}

sealed class PairingParseResult {
    data class Valid(val config: PairingConfig) : PairingParseResult()
    data class Invalid(val errors: List<String>) : PairingParseResult()
}

/**
 * 配对 JSON 解析与严格校验器。
 * 兼容字段：brain_sign_pubkey（推荐）或 brain_pubkey（别名回退）。
 */
object PairingConfigParser {

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    private val nodeIdRegex = Regex("^[A-Za-z0-9._:-]{1,64}$")

    // NIST P-256 (secp256r1) X.509 SubjectPublicKeyInfo DER 固定 27 字节前缀（总长 91 字节）
    private val p256SpkiHeader = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(),
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    )

    fun toJson(config: PairingConfig): String = json.encodeToString(config)

    fun validateConfig(config: PairingConfig): List<String> {
        val errors = mutableListOf<String>()
        validateRelayUrl(config.relayUrl.trim(), errors)
        validateDeviceToken(config.deviceToken.trim(), errors)
        validateNodeId("device_id", config.deviceId.trim(), errors)
        validateNodeId("brain_id", config.brainId.trim(), errors)
        validateP256SpkiBase64("brain_sign_pubkey", config.brainSignPubKey.trim(), errors)
        val ecdh = config.brainEcdhPubKey?.trim()?.takeIf { it.isNotEmpty() }
        if (ecdh != null) {
            validateP256SpkiBase64("brain_ecdh_pubkey", ecdh, errors)
        }
        val caPem = config.tlsCaPem?.trim()?.takeIf { it.isNotEmpty() }
        if (caPem != null) {
            validateTlsCaPem(caPem, errors)
        }
        return errors
    }

    fun parseAndValidate(rawJson: String): PairingParseResult {
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty()) {
            return PairingParseResult.Invalid(listOf("配对 JSON 不能为空"))
        }

        val root = runCatching { json.parseToJsonElement(trimmed) as? JsonObject }.getOrNull()
            ?: return PairingParseResult.Invalid(listOf("配对内容不是合法的 JSON 对象"))

        val relayUrl = root.stringField("relay_url")
        val deviceToken = root.stringField("device_token")
        val brainSignPubKey = root.stringField("brain_sign_pubkey")
            .ifBlank { root.stringField("brain_pubkey") }
        val brainEcdhPubKey = root.stringField("brain_ecdh_pubkey").ifBlank { null }
        val deviceId = root.stringField("device_id")
        val brainId = root.stringField("brain_id")
            .ifBlank { root.stringField("sender_id") }
            .ifBlank { PairingConfig.DEFAULT_BRAIN_ID }
        val tlsCaPem = root.stringField("tls_ca_pem").ifBlank { null }

        val errors = mutableListOf<String>()

        validateRelayUrl(relayUrl, errors)
        validateDeviceToken(deviceToken, errors)
        validateNodeId("device_id", deviceId, errors)
        validateNodeId("brain_id", brainId, errors)
        validateP256SpkiBase64("brain_sign_pubkey", brainSignPubKey, errors)
        if (brainEcdhPubKey != null) {
            validateP256SpkiBase64("brain_ecdh_pubkey", brainEcdhPubKey, errors)
        }
        if (tlsCaPem != null) {
            validateTlsCaPem(tlsCaPem, errors)
        }

        if (errors.isNotEmpty()) {
            return PairingParseResult.Invalid(errors)
        }

        return PairingParseResult.Valid(
            PairingConfig(
                relayUrl = relayUrl,
                deviceToken = deviceToken,
                brainSignPubKey = brainSignPubKey,
                brainEcdhPubKey = brainEcdhPubKey,
                deviceId = deviceId,
                brainId = brainId,
                tlsCaPem = tlsCaPem,
            ),
        )
    }

    private fun JsonObject.stringField(key: String): String =
        (this[key] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()

    private fun validateRelayUrl(url: String, errors: MutableList<String>) {
        if (url.isEmpty()) {
            errors.add("缺少 relay_url")
            return
        }
        val uri = runCatching { URI(url) }.getOrNull()
        if (uri == null || uri.scheme?.lowercase() != "wss" || uri.host.isNullOrBlank()) {
            errors.add("relay_url 必须为合法的 wss:// 加密地址（禁止明文 ws:// 或 http://）")
        }
    }

    fun validateDeviceTokenError(token: String?): String? {
        if (token.isNullOrEmpty() || token.length < 16) {
            return "device_token 长度至少 16 位"
        }
        if (token.any { it.isWhitespace() || it.isISOControl() }) {
            return "device_token 不得包含空白、换行或控制字符"
        }
        if (token.contains("PLACEHOLDER")) {
            return "device_token 不能使用占位符"
        }
        return null
    }

    private fun validateDeviceToken(token: String, errors: MutableList<String>) {
        validateDeviceTokenError(token)?.let { errors.add(it) }
    }

    private fun validateNodeId(fieldName: String, value: String, errors: MutableList<String>) {
        if (!nodeIdRegex.matches(value)) {
            errors.add("$fieldName 必须匹配 ^[A-Za-z0-9._:-]{1,64}$")
        }
    }

    private fun validateP256SpkiBase64(fieldName: String, b64: String, errors: MutableList<String>) {
        if (b64.isEmpty()) {
            errors.add("缺少 $fieldName")
            return
        }
        if (b64.any { it.isWhitespace() }) {
            errors.add("$fieldName 必须为单行 RFC 4648 Base64")
            return
        }
        val decoded = runCatching { Base64.getDecoder().decode(b64) }.getOrNull()
        if (decoded == null) {
            errors.add("$fieldName 不是合法的 Base64 编码")
            return
        }
        if (decoded.size != 91 || !hasP256SpkiPrefix(decoded)) {
            errors.add("$fieldName 必须为 91 字节 NIST P-256 X.509 SPKI DER 公钥")
        }
    }

    private fun hasP256SpkiPrefix(bytes: ByteArray): Boolean {
        if (bytes.size < p256SpkiHeader.size) return false
        for (i in p256SpkiHeader.indices) {
            if (bytes[i] != p256SpkiHeader[i]) return false
        }
        return true
    }

    private fun validateTlsCaPem(pem: String, errors: MutableList<String>) {
        runCatching { TlsConfigFactory.parseX509Certificates(pem) }
            .onFailure { err ->
                errors.add("tls_ca_pem 证书解析失败：${err.message ?: "格式非法"}")
            }
    }
}
