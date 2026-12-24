package io.github.wonceylan.wishghost.pairing

import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.interfaces.ECPublicKey

/**
 * NIST P-256 (secp256r1) 压缩公钥点 (33 字节 SEC1) 与 91 字节 X.509 SPKI DER 互转，
 * 以及 ECDSA P-256 ASN.1 DER 签名与固定 64 字节 (r || s) 格式互转。
 * 纯标准 JCA + BigInteger，零第三方依赖。
 */
object P256PointCodec {
    const val COMPRESSED_POINT_LEN = 33
    const val COORD_LEN = 32
    const val RAW_RS_SIG_LEN = 64

    // secp256r1 曲线参数: y^2 = x^3 - 3x + b (mod p)
    private val P = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val A = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
    private val B = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    private val N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val SQRT_EXP = P.add(BigInteger.ONE).shiftRight(2) // (p + 1) / 4 since p ≡ 3 (mod 4)

    private val P256_SPKI_HEADER = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(),
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    )

    fun spkiBase64ToCompressed(spkiBase64: String): ByteArray {
        val der = Base64Strict.decode(spkiBase64, "spki_pubkey")
        require(PublicKeyCodec.isValidP256SpkiDer(der)) { "不是合法的 91 字节 P-256 SPKI DER" }
        val x = der.copyOfRange(27, 59)
        val y = der.copyOfRange(59, 91)
        val prefix: Byte = if ((y[31].toInt() and 1) == 0) 0x02 else 0x03
        val out = ByteArray(COMPRESSED_POINT_LEN)
        out[0] = prefix
        System.arraycopy(x, 0, out, 1, COORD_LEN)
        return out
    }

    fun compressedToSpkiDer(compressed: ByteArray): ByteArray {
        require(compressed.size == COMPRESSED_POINT_LEN) {
            "压缩 P-256 公钥长度必须为 33 字节，实际 ${compressed.size}"
        }
        val prefix = compressed[0].toInt() and 0xFF
        require(prefix == 0x02 || prefix == 0x03) { "压缩 P-256 公钥前缀非法: 0x${prefix.toString(16)}" }

        val x = BigInteger(1, compressed, 1, COORD_LEN)
        require(x < P) { "P-256 X 坐标超出素域范围" }

        // rhs = (x^3 + a*x + b) mod p
        val rhs = x.modPow(BigInteger.valueOf(3), P)
            .add(A.multiply(x))
            .add(B)
            .mod(P)
        var y = rhs.modPow(SQRT_EXP, P)
        require(y.multiply(y).mod(P) == rhs) { "压缩点不在 P-256 曲线上" }

        val wantOdd = (prefix == 0x03)
        if (y.testBit(0) != wantOdd) {
            y = P.subtract(y)
        }
        require(y > BigInteger.ZERO && y < P) { "P-256 Y 坐标非法" }

        val der = ByteArray(91)
        System.arraycopy(P256_SPKI_HEADER, 0, der, 0, P256_SPKI_HEADER.size)
        val xBytes = toFixedUnsigned32(x)
        val yBytes = toFixedUnsigned32(y)
        System.arraycopy(xBytes, 0, der, 27, COORD_LEN)
        System.arraycopy(yBytes, 0, der, 59, COORD_LEN)
        return der
    }

    fun compressedToSpkiBase64(compressed: ByteArray): String =
        Base64Strict.encode(compressedToSpkiDer(compressed))

    fun compressedToPublicKey(compressed: ByteArray, fieldName: String = "ec_pubkey"): ECPublicKey =
        PublicKeyCodec.fromSpkiBase64(compressedToSpkiBase64(compressed), fieldName)

    /**
     * 将 ECDSA P-256 ASN.1 DER 签名转为固定 64 字节 (r || s) 格式。
     */
    fun derSignatureToRaw64(der: ByteArray): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "非法 ECDSA DER 签名头" }
        var idx = 1
        var seqLen = der[idx++].toInt() and 0xFF
        if ((seqLen and 0x80) != 0) {
            val lenBytes = seqLen and 0x7F
            require(lenBytes in 1..2 && idx + lenBytes <= der.size) { "DER 长度字节非法" }
            seqLen = 0
            repeat(lenBytes) {
                seqLen = (seqLen shl 8) or (der[idx++].toInt() and 0xFF)
            }
        }
        require(idx + seqLen == der.size) { "DER 序列长度不匹配" }

        require(der[idx++] == 0x02.toByte()) { "DER 缺少 r INTEGER 标记" }
        val rLen = der[idx++].toInt() and 0xFF
        require(rLen > 0 && idx + rLen <= der.size) { "DER r 长度非法" }
        val r = BigInteger(1, der, idx, rLen)
        idx += rLen

        require(der[idx++] == 0x02.toByte()) { "DER 缺少 s INTEGER 标记" }
        val sLen = der[idx++].toInt() and 0xFF
        require(sLen > 0 && idx + sLen == der.size) { "DER s 长度非法" }
        val s = BigInteger(1, der, idx, sLen)

        require(r > BigInteger.ZERO && r < N && s > BigInteger.ZERO && s < N) {
            "ECDSA (r, s) 超出曲线阶范围"
        }
        val out = ByteArray(RAW_RS_SIG_LEN)
        System.arraycopy(toFixedUnsigned32(r), 0, out, 0, 32)
        System.arraycopy(toFixedUnsigned32(s), 0, out, 32, 32)
        return out
    }

    /**
     * 将固定 64 字节 (r || s) 转为 JCA Signature.verify 所需的 ASN.1 DER 签名。
     */
    fun raw64SignatureToDer(raw64: ByteArray): ByteArray {
        require(raw64.size == RAW_RS_SIG_LEN) { "原始 ECDSA 签名长度必须为 64 字节" }
        val r = BigInteger(1, raw64, 0, 32)
        val s = BigInteger(1, raw64, 32, 32)
        require(r > BigInteger.ZERO && r < N && s > BigInteger.ZERO && s < N) {
            "ECDSA (r, s) 超出曲线阶范围"
        }
        val rDer = encodeDerUnsignedInt(r)
        val sDer = encodeDerUnsignedInt(s)
        val contentLen = rDer.size + sDer.size
        val out = ByteArrayOutputStream(contentLen + 4)
        out.write(0x30)
        out.write(contentLen)
        out.write(rDer)
        out.write(sDer)
        return out.toByteArray()
    }

    private fun encodeDerUnsignedInt(value: BigInteger): ByteArray {
        val raw = value.toByteArray() // BigInteger.toByteArray() already adds leading 0x00 if MSB is 1
        val out = ByteArray(raw.size + 2)
        out[0] = 0x02
        out[1] = raw.size.toByte()
        System.arraycopy(raw, 0, out, 2, raw.size)
        return out
    }

    private fun toFixedUnsigned32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(COORD_LEN)
        if (raw.size == COORD_LEN) {
            System.arraycopy(raw, 0, out, 0, COORD_LEN)
        } else if (raw.size == COORD_LEN + 1 && raw[0] == 0.toByte()) {
            System.arraycopy(raw, 1, out, 0, COORD_LEN)
        } else if (raw.size < COORD_LEN) {
            System.arraycopy(raw, 0, out, COORD_LEN - raw.size, raw.size)
        } else {
            throw IllegalArgumentException("整数超过 32 字节")
        }
        return out
    }
}
