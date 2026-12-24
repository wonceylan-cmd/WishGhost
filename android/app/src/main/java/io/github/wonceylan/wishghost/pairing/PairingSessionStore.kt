package io.github.wonceylan.wishghost.pairing

import android.content.Context
import android.content.SharedPreferences

/**
 * 手机端扫码配对一次性会话与防重放存储抽象：
 * - 维护当前有效的 16 字节一次性会话随机数（session_nonce）；
 * - 持久化记录已确认消费的回程码摘要（offerDigestHex），防止同一张回程码在重启后被重放；
 * - 确认导入后立即轮换会话随机数，使旧会话无法再接收新的回程码。
 */
interface PairingSessionStorage {
    fun getOrCreateActiveSessionNonce(): ByteArray
    fun getActiveSessionNonce(): ByteArray?
    fun rotateSessionNonce(): ByteArray
    fun isOfferDigestUsed(offerDigestHex: String): Boolean
    fun markOfferConsumedAndRotate(offerDigestHex: String): ByteArray
}

/**
 * 纯内存实现，供 JVM 单元测试使用。
 */
class InMemoryPairingSessionStore(
    private val maxUsedEntries: Int = 256,
) : PairingSessionStorage {
    private val lock = Any()
    private var activeNonce: ByteArray? = null
    private val usedDigests = LinkedHashSet<String>()

    override fun getOrCreateActiveSessionNonce(): ByteArray = synchronized(lock) {
        val current = activeNonce
        if (current != null && current.size == PairingQrProtocol.SESSION_NONCE_LEN) {
            return current.copyOf()
        }
        val created = PairingQrProtocol.generateSessionNonce()
        activeNonce = created
        created.copyOf()
    }

    override fun getActiveSessionNonce(): ByteArray? = synchronized(lock) {
        activeNonce?.copyOf()
    }

    override fun rotateSessionNonce(): ByteArray = synchronized(lock) {
        val next = PairingQrProtocol.generateSessionNonce()
        activeNonce = next
        next.copyOf()
    }

    override fun isOfferDigestUsed(offerDigestHex: String): Boolean = synchronized(lock) {
        usedDigests.contains(offerDigestHex)
    }

    override fun markOfferConsumedAndRotate(offerDigestHex: String): ByteArray = synchronized(lock) {
        usedDigests.add(offerDigestHex)
        while (usedDigests.size > maxUsedEntries) {
            val oldest = usedDigests.iterator().next()
            usedDigests.remove(oldest)
        }
        val next = PairingQrProtocol.generateSessionNonce()
        activeNonce = next
        next.copyOf()
    }
}

/**
 * Android SharedPreferences 持久化实现：
 * 仅存储随机 session_nonce 与已用回程码的 SHA-256 摘要（不含任何密钥、令牌或明文配置）。
 */
class SharedPrefsPairingSessionStore(
    context: Context,
    private val maxUsedEntries: Int = 256,
) : PairingSessionStorage {

    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val lock = Any()

    override fun getOrCreateActiveSessionNonce(): ByteArray = synchronized(lock) {
        getActiveSessionNonce() ?: rotateSessionNonce()
    }

    override fun getActiveSessionNonce(): ByteArray? = synchronized(lock) {
        val hex = prefs.getString(KEY_ACTIVE_NONCE_HEX, null) ?: return null
        hexToBytesOrNull(hex)?.takeIf { it.size == PairingQrProtocol.SESSION_NONCE_LEN }
    }

    override fun rotateSessionNonce(): ByteArray = synchronized(lock) {
        val next = PairingQrProtocol.generateSessionNonce()
        prefs.edit().putString(KEY_ACTIVE_NONCE_HEX, PairingQrProtocol.bytesToHex(next)).apply()
        next.copyOf()
    }

    override fun isOfferDigestUsed(offerDigestHex: String): Boolean = synchronized(lock) {
        loadUsedDigestsLocked().contains(offerDigestHex)
    }

    override fun markOfferConsumedAndRotate(offerDigestHex: String): ByteArray = synchronized(lock) {
        val list = loadUsedDigestsLocked()
        if (!list.contains(offerDigestHex)) {
            list.add(offerDigestHex)
        }
        while (list.size > maxUsedEntries) {
            list.removeAt(0)
        }
        val next = PairingQrProtocol.generateSessionNonce()
        prefs.edit()
            .putString(KEY_USED_OFFERS_CSV, list.joinToString(","))
            .putString(KEY_ACTIVE_NONCE_HEX, PairingQrProtocol.bytesToHex(next))
            .apply()
        next.copyOf()
    }

    private fun loadUsedDigestsLocked(): MutableList<String> {
        val raw = prefs.getString(KEY_USED_OFFERS_CSV, null).orEmpty()
        if (raw.isBlank()) return mutableListOf()
        return raw.split(',').filter { it.length == 64 }.toMutableList()
    }

    private fun hexToBytesOrNull(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    companion object {
        private const val PREFS_NAME = "wishghost_qr_pairing_session_v1"
        private const val KEY_ACTIVE_NONCE_HEX = "active_session_nonce_hex"
        private const val KEY_USED_OFFERS_CSV = "used_return_offer_digests_csv"
    }
}
