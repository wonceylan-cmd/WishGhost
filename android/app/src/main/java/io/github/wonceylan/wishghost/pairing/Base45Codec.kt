package io.github.wonceylan.wishghost.pairing

/**
 * RFC 9285 Base45 编解码器：
 * 仅使用 QR Code Alphanumeric 字符集（45 个字符，每字符 5.5 bit），
 * 相比 Byte 模式 Base64 可提升约 23% 二维码空间利用率。
 */
object Base45Codec {
    private const val ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    private const val BASE = 45
    private const val BASE_SQ = 45 * 45

    private val decodeTable = IntArray(128) { -1 }.apply {
        for (i in ALPHABET.indices) {
            this[ALPHABET[i].code] = i
        }
    }

    fun encode(data: ByteArray): String {
        val sb = StringBuilder((data.size * 3 + 1) / 2)
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            if (i + 1 < data.size) {
                val b1 = data[i + 1].toInt() and 0xFF
                var x = (b0 shl 8) or b1
                val c = x % BASE
                x /= BASE
                val d = x % BASE
                val e = x / BASE
                sb.append(ALPHABET[c])
                sb.append(ALPHABET[d])
                sb.append(ALPHABET[e])
                i += 2
            } else {
                val c = b0 % BASE
                val d = b0 / BASE
                sb.append(ALPHABET[c])
                sb.append(ALPHABET[d])
                i += 1
            }
        }
        return sb.toString()
    }

    fun decode(encoded: String): ByteArray {
        val len = encoded.length
        if (len == 0) return ByteArray(0)
        val rem = len % 3
        if (rem == 1) {
            throw IllegalArgumentException("Base45 长度非法: $len")
        }
        val outSize = (len / 3) * 2 + if (rem == 2) 1 else 0
        val out = ByteArray(outSize)
        var i = 0
        var outIdx = 0
        while (i < len) {
            if (i + 2 < len) {
                val c = charToVal(encoded[i])
                val d = charToVal(encoded[i + 1])
                val e = charToVal(encoded[i + 2])
                val v = c + d * BASE + e * BASE_SQ
                if (v > 0xFFFF) {
                    throw IllegalArgumentException("Base45 三元组溢出: $v")
                }
                out[outIdx++] = (v ushr 8).toByte()
                out[outIdx++] = (v and 0xFF).toByte()
                i += 3
            } else {
                val c = charToVal(encoded[i])
                val d = charToVal(encoded[i + 1])
                val v = c + d * BASE
                if (v > 0xFF) {
                    throw IllegalArgumentException("Base45 二元组溢出: $v")
                }
                out[outIdx++] = v.toByte()
                i += 2
            }
        }
        return out
    }

    private fun charToVal(ch: Char): Int {
        val code = ch.code
        if (code !in 0..127) {
            throw IllegalArgumentException("Base45 含非法字符")
        }
        val v = decodeTable[code]
        if (v < 0) {
            throw IllegalArgumentException("Base45 含非法字符: '$ch'")
        }
        return v
    }
}
