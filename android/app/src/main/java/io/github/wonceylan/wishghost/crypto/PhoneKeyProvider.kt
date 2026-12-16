package io.github.wonceylan.wishghost.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.github.wonceylan.wishghost.config.KeystoreAesGcmCipher
import io.github.wonceylan.wishghost.guard.ErrorCodes
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.KeyAgreement

/**
 * 手机端长期密钥提供者抽象：
 * 分离签名密钥对 (ECDSA P-256) 与静态协商密钥对 (ECDH P-256)，
 * 遵循 Android 15 KeyMint 硬件用途隔离规范。
 */
interface PhoneKeyProvider {
    fun signEcdsaSha256Der(data: ByteArray): ByteArray
    fun agreeEcdhSharedSecret(ephemeralPublicKey: PublicKey): ByteArray
    fun getSignPublicKeySpkiBase64(): String
    fun getEcdhPublicKeySpkiBase64(): String
    fun getSignPublicKeyPem(): String = PublicKeyCodec.spkiBase64ToPem(getSignPublicKeySpkiBase64())
    fun getEcdhPublicKeyPem(): String = PublicKeyCodec.spkiBase64ToPem(getEcdhPublicKeySpkiBase64())
    fun keyStorageSummary(): String
}

/**
 * 纯 JVM 软密钥实现，专用于单元测试模拟手机端/大脑端双密钥对。
 */
class SoftwarePhoneKeyProvider(
    val signKeyPair: KeyPair = generateP256KeyPair(),
    val ecdhKeyPair: KeyPair = generateP256KeyPair(),
) : PhoneKeyProvider {

    override fun signEcdsaSha256Der(data: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(signKeyPair.private)
        sig.update(data)
        return sig.sign()
    }

    override fun agreeEcdhSharedSecret(ephemeralPublicKey: PublicKey): ByteArray {
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ecdhKeyPair.private)
        ka.doPhase(ephemeralPublicKey, true)
        return normalizeP256SharedSecret(ka.generateSecret())
    }

    override fun getSignPublicKeySpkiBase64(): String = PublicKeyCodec.toSpkiBase64(signKeyPair.public)

    override fun getEcdhPublicKeySpkiBase64(): String = PublicKeyCodec.toSpkiBase64(ecdhKeyPair.public)

    override fun keyStorageSummary(): String = "JVM Software EC P-256 (Test Only)"

    companion object {
        fun generateP256KeyPair(): KeyPair {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            return kpg.generateKeyPair()
        }
    }
}

/**
 * Android Keystore 托管的手机端长期密钥管理：
 * - 签名密钥固定别名：muse_executor_phone_sign_v1 (PURPOSE_SIGN, EC P-256, SHA-256)
 * - 协商密钥固定别名：muse_executor_phone_ecdh_v1
 *   - API 31+ (Android 12~15 设备)：直接托管于 AndroidKeyStore (PURPOSE_AGREE_KEY)
 *   - API 29~30 兼容降级：生成 P-256 ECDH 密钥对并通过 Keystore AES-256-GCM 密文封装存储
 */
class AndroidKeystorePhoneKeyProvider(
    context: Context,
    private val signAlias: String = SIGN_KEY_ALIAS,
    private val ecdhAlias: String = ECDH_KEY_ALIAS,
) : PhoneKeyProvider {

    private val appContext = context.applicationContext
    private val lock = Any()

    override fun signEcdsaSha256Der(data: ByteArray): ByteArray = synchronized(lock) {
        val entry = ensureSignKeyEntryLocked()
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(data)
        sig.sign()
    }

    override fun agreeEcdhSharedSecret(ephemeralPublicKey: PublicKey): ByteArray = synchronized(lock) {
        val privateKey = ensureEcdhPrivateKeyLocked()
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(privateKey)
        ka.doPhase(ephemeralPublicKey, true)
        normalizeP256SharedSecret(ka.generateSecret())
    }

    override fun getSignPublicKeySpkiBase64(): String = synchronized(lock) {
        val entry = ensureSignKeyEntryLocked()
        PublicKeyCodec.toSpkiBase64(entry.certificate.publicKey)
    }

    override fun getEcdhPublicKeySpkiBase64(): String = synchronized(lock) {
        PublicKeyCodec.toSpkiBase64(ensureEcdhPublicKeyLocked())
    }

    override fun keyStorageSummary(): String {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            "AndroidKeyStore 硬件隔离（签名:$signAlias / 协商:$ecdhAlias）"
        } else {
            "AndroidKeyStore 签名 + Keystore AES-GCM 封装 ECDH（API ${Build.VERSION.SDK_INT} 兼容）"
        }
    }

    private fun loadKeyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun ensureSignKeyEntryLocked(): KeyStore.PrivateKeyEntry {
        val ks = loadKeyStore()
        (ks.getEntry(signAlias, null) as? KeyStore.PrivateKeyEntry)?.let { return it }

        val spec = KeyGenParameterSpec.Builder(signAlias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(spec)
        kpg.generateKeyPair()

        return loadKeyStore().getEntry(signAlias, null) as? KeyStore.PrivateKeyEntry
            ?: throw ProtocolCryptoException(ErrorCodes.ERR_DECRYPT_FAILED, "无法创建 Android Keystore 签名密钥")
    }

    private fun ensureEcdhPrivateKeyLocked(): PrivateKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return ensureHardwareEcdhEntryLocked().privateKey
        }
        return ensureWrappedFallbackEcdhKeyPairLocked().private
    }

    private fun ensureEcdhPublicKeyLocked(): PublicKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return ensureHardwareEcdhEntryLocked().certificate.publicKey
        }
        return ensureWrappedFallbackEcdhKeyPairLocked().public
    }

    private fun ensureHardwareEcdhEntryLocked(): KeyStore.PrivateKeyEntry {
        val ks = loadKeyStore()
        (ks.getEntry(ecdhAlias, null) as? KeyStore.PrivateKeyEntry)?.let { return it }

        val spec = KeyGenParameterSpec.Builder(ecdhAlias, KeyProperties.PURPOSE_AGREE_KEY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            .build()
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(spec)
        kpg.generateKeyPair()

        return loadKeyStore().getEntry(ecdhAlias, null) as? KeyStore.PrivateKeyEntry
            ?: throw ProtocolCryptoException(ErrorCodes.ERR_DECRYPT_FAILED, "无法创建 Android Keystore ECDH 密钥")
    }

    private fun ensureWrappedFallbackEcdhKeyPairLocked(): KeyPair {
        val prefs = appContext.getSharedPreferences(FALLBACK_PREFS, Context.MODE_PRIVATE)
        val cipher = KeystoreAesGcmCipher(FALLBACK_WRAP_ALIAS)
        val encPriv = prefs.getString(KEY_FALLBACK_PRIV, null)
        val pubB64 = prefs.getString(KEY_FALLBACK_PUB, null)
        if (encPriv != null && pubB64 != null) {
            val privB64 = cipher.decrypt(encPriv)
            val kf = KeyFactory.getInstance("EC")
            val priv = kf.generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(privB64)))
            val pub = kf.generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(pubB64)))
            return KeyPair(pub, priv)
        }

        val generated = SoftwarePhoneKeyProvider.generateP256KeyPair()
        val privB64 = Base64.getEncoder().encodeToString(generated.private.encoded)
        val newPubB64 = PublicKeyCodec.toSpkiBase64(generated.public)
        prefs.edit()
            .putString(KEY_FALLBACK_PRIV, cipher.encrypt(privB64))
            .putString(KEY_FALLBACK_PUB, newPubB64)
            .apply()
        return generated
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val SIGN_KEY_ALIAS = "muse_executor_phone_sign_v1"
        const val ECDH_KEY_ALIAS = "muse_executor_phone_ecdh_v1"
        private const val FALLBACK_PREFS = "muse_executor_ecdh_fallback"
        private const val FALLBACK_WRAP_ALIAS = "muse_executor_ecdh_wrap_aes256_v1"
        private const val KEY_FALLBACK_PRIV = "ecdh_priv_enc"
        private const val KEY_FALLBACK_PUB = "ecdh_pub_spki_b64"
    }
}

/**
 * 规范化 P-256 ECDH 共享秘密为严格 32 字节大端无符号 X 坐标（保留前导零）。
 */
internal fun normalizeP256SharedSecret(raw: ByteArray): ByteArray {
    return when {
        raw.size == CryptoConstants.P256_SHARED_SECRET_LEN -> raw
        raw.size in 1 until CryptoConstants.P256_SHARED_SECRET_LEN -> {
            val padded = ByteArray(CryptoConstants.P256_SHARED_SECRET_LEN)
            System.arraycopy(raw, 0, padded, CryptoConstants.P256_SHARED_SECRET_LEN - raw.size, raw.size)
            raw.fill(0)
            padded
        }
        else -> {
            raw.fill(0)
            throw ProtocolCryptoException(
                ErrorCodes.ERR_DECRYPT_FAILED,
                "ECDH 共享秘密长度非法: ${raw.size}",
            )
        }
    }
}
