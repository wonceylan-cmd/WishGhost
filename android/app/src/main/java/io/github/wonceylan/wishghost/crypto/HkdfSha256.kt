package io.github.wonceylan.wishghost.crypto

import io.github.wonceylan.wishghost.guard.ErrorCodes
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 纯 JCA RFC 5869 HKDF-SHA256 实现，零额外第三方密码学依赖。
 * 与 Python cryptography.hazmat.primitives.kdf.hkdf.HKDF(SHA256) 逐字节一致。
 */
object HkdfSha256 {
    private const val HMAC_SHA256 = "HmacSHA256"
    private const val HASH_LEN = 32

    fun extract(salt: ByteArray?, ikm: ByteArray): ByteArray {
        val actualSalt = if (salt == null || salt.isEmpty()) ByteArray(HASH_LEN) else salt
        val mac = Mac.getInstance(HMAC_SHA256)
        mac.init(SecretKeySpec(actualSalt, HMAC_SHA256))
        return mac.doFinal(ikm)
    }

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..(255 * HASH_LEN)) { "HKDF 输出长度非法: $length" }
        val blocks = (length + HASH_LEN - 1) / HASH_LEN
        val result = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0

        for (counter in 1..blocks) {
            val mac = Mac.getInstance(HMAC_SHA256)
            mac.init(SecretKeySpec(prk, HMAC_SHA256))
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()

            val copyLen = minOf(HASH_LEN, length - offset)
            System.arraycopy(previous, 0, result, offset, copyLen)
            offset += copyLen
        }
        return result
    }

    fun derive(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int = 32): ByteArray {
        val prk = extract(salt, ikm)
        return try {
            expand(prk, info, length)
        } finally {
            prk.fill(0)
        }
    }

    /**
     * 按 protocol.md §4.2 派生 32 字节 AES-256-GCM 对称密钥。
     */
    fun deriveEnvelopeAesKey(
        sharedSecret: ByteArray,
        nonceBytes: ByteArray,
        senderId: String,
        recipientId: String,
    ): ByteArray {
        if (sharedSecret.size != CryptoConstants.P256_SHARED_SECRET_LEN) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_DECRYPT_FAILED,
                "ECDH 共享秘密长度异常: ${sharedSecret.size}",
            )
        }
        if (nonceBytes.size != CryptoConstants.GCM_NONCE_LEN) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "GCM nonce 长度必须为 ${CryptoConstants.GCM_NONCE_LEN} 字节",
            )
        }
        val info = "${CryptoConstants.HKDF_INFO_PREFIX}$senderId|$recipientId"
            .toByteArray(Charsets.UTF_8)
        return derive(ikm = sharedSecret, salt = nonceBytes, info = info, length = 32)
    }
}
