package io.github.wonceylan.wishghost.crypto

import io.github.wonceylan.wishghost.guard.ErrorCodes
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

object CryptoConstants {
    const val PROTOCOL_VERSION = 1
    const val MSG_TYPE_REQUEST = "task.request"
    const val MSG_TYPE_RESPONSE = "task.response"
    const val MSG_TYPE_EVENT_UI_CHANGED = "event.ui_changed"
    const val MSG_TYPE_EVENT_NOTIFICATION = "event.notification"
    const val MSG_TYPE_EVENT_HANDOFF = "event.handoff"
    const val MSG_TYPE_EVENT_MIRROR_CHUNK = "event.mirror_chunk"

    const val MAX_CLOCK_SKEW_SECONDS = 15L
    const val MAX_TTL_SECONDS = 300L
    const val DEFAULT_TTL_SECONDS = 60L
    const val MAX_ENVELOPE_BYTES = 262_144 // 256 KiB

    const val P256_SPKI_DER_LEN = 91
    const val P256_SHARED_SECRET_LEN = 32
    const val GCM_NONCE_LEN = 12
    const val GCM_TAG_LEN = 16
    const val GCM_TAG_BITS = 128

    const val AAD_DOMAIN = "muse-envelope-v1"
    const val HKDF_INFO_PREFIX = "muse-phone-executor-v1|aes-256-gcm|"

    val SAFE_ID_REGEX = Regex("^[A-Za-z0-9._:-]+$")

    fun isValidSafeId(value: String?, minLen: Int, maxLen: Int): Boolean {
        if (value == null) return false
        if (value.length !in minLen..maxLen) return false
        return SAFE_ID_REGEX.matches(value)
    }
}

class ProtocolCryptoException(
    val errorCode: String,
    override val message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * 常量时间比较工具：避免令牌、标识符或摘要比对产生时序侧信道泄露。
 */
object ConstantTime {
    fun equals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) {
            // 仍遍历固定长度哈希，避免提前返回泄露细节
            val digestA = MessageDigest.getInstance("SHA-256").digest(a)
            val digestB = MessageDigest.getInstance("SHA-256").digest(b)
            MessageDigest.isEqual(digestA, digestB)
            return false
        }
        return MessageDigest.isEqual(a, b)
    }

    fun equals(a: String?, b: String?): Boolean {
        if (a == null || b == null) return false
        val digestA = MessageDigest.getInstance("SHA-256").digest(a.toByteArray(Charsets.UTF_8))
        val digestB = MessageDigest.getInstance("SHA-256").digest(b.toByteArray(Charsets.UTF_8))
        return MessageDigest.isEqual(digestA, digestB) && a.length == b.length
    }
}

/**
 * 严格 RFC 4648 单行标准 Base64 编解码（与 Python brain-client decode_b64_strict 对齐）。
 */
object Base64Strict {
    private val encoder: Base64.Encoder = Base64.getEncoder()
    private val decoder: Base64.Decoder = Base64.getDecoder()

    fun encode(data: ByteArray): String = encoder.encodeToString(data)

    fun decode(value: String?, fieldName: String): ByteArray {
        if (value.isNullOrEmpty()) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "字段 $fieldName 必须为非空 Base64 字符串",
            )
        }
        if (value.any { it == '\r' || it == '\n' || it == ' ' || it == '\t' }) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "字段 $fieldName 不允许包含换行或空白字符",
            )
        }
        val decoded = try {
            decoder.decode(value)
        } catch (e: IllegalArgumentException) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "字段 $fieldName Base64 解码失败",
                e,
            )
        }
        if (encode(decoded) != value) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "字段 $fieldName 不是规范 RFC 4648 Base64 编码",
            )
        }
        return decoded
    }
}

/**
 * NIST P-256 (secp256r1) X.509 SPKI DER (91 字节) 与 PEM 编解码器。
 */
object PublicKeyCodec {
    private val p256SpkiHeader = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(),
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    )

    fun toSpkiBase64(publicKey: PublicKey): String {
        val der = publicKey.encoded
            ?: throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "公钥不支持 DER 编码")
        if (!isValidP256SpkiDer(der)) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "公钥不是合法的 91 字节 NIST P-256 SPKI DER（实际 ${der.size} 字节）",
            )
        }
        return Base64Strict.encode(der)
    }

    fun toPem(publicKey: PublicKey): String = spkiBase64ToPem(toSpkiBase64(publicKey))

    fun spkiBase64ToPem(spkiBase64: String): String {
        val wrapped = spkiBase64.chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$wrapped\n-----END PUBLIC KEY-----"
    }

    fun fromSpkiBase64(spkiBase64: String, fieldName: String = "public_key"): ECPublicKey {
        val der = Base64Strict.decode(spkiBase64, fieldName)
        if (!isValidP256SpkiDer(der)) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "字段 $fieldName 不是合法的 91 字节 NIST P-256 SPKI DER",
            )
        }
        return try {
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
            key as? ECPublicKey
                ?: throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "字段 $fieldName 不是 EC 公钥")
        } catch (e: ProtocolCryptoException) {
            throw e
        } catch (e: Exception) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "字段 $fieldName 公钥解析失败",
                e,
            )
        }
    }

    fun isValidP256SpkiDer(der: ByteArray): Boolean {
        if (der.size != CryptoConstants.P256_SPKI_DER_LEN) return false
        for (i in p256SpkiHeader.indices) {
            if (der[i] != p256SpkiHeader[i]) return false
        }
        return true
    }

    fun shortFingerprint(spkiBase64: String): String {
        val bytes = runCatching { Base64.getDecoder().decode(spkiBase64) }.getOrNull() ?: return "invalid"
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.take(6).joinToString("") { "%02x".format(it) }
    }
}
