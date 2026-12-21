package io.github.wonceylan.wishghost.config

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface SecretCipher {
    fun encrypt(plainText: String): String
    fun decrypt(cipherText: String): String
}

interface PairingConfigStorage {
    fun save(config: PairingConfig)
    fun load(): PairingConfig?
    fun clear()
    fun isPaused(): Boolean
    fun setPaused(paused: Boolean)
}

/**
 * 加密存储选型说明：
 * 本项目选择「Android Keystore AES-256-GCM 包装标准 SharedPreferences」方案，而非 EncryptedSharedPreferences：
 * 1. 零额外第三方依赖（无需引入已弃用的 androidx.security:security-crypto）；
 * 2. 对称主密钥托管于系统 AndroidKeyStore（硬件/TEE 背书，不可导出）；
 * 3. 每次写入使用独立 12 字节随机 GCM IV 与 128-bit 认证标签，防止重放与密文篡改；
 * 4. 紧急「一键停用」开关位单独明文布尔落盘，确保在任何异常场景下停用状态都能可靠读取。
 */
class KeystoreAesGcmCipher(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : SecretCipher {

    override fun encrypt(plainText: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val iv = cipher.iv
        val encrypted = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        val encoder = Base64.getEncoder()
        return "$FORMAT_PREFIX:${encoder.encodeToString(iv)}:${encoder.encodeToString(encrypted)}"
    }

    override fun decrypt(cipherText: String): String {
        val parts = cipherText.split(':')
        require(parts.size == 3 && parts[0] == FORMAT_PREFIX) { "密文格式非法" }
        val decoder = Base64.getDecoder()
        val iv = decoder.decode(parts[1])
        val encrypted = decoder.decode(parts[2])
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateSecretKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return String(cipher.doFinal(encrypted), Charsets.UTF_8)
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(keyAlias, null) as? SecretKey
        if (existing != null) return existing

        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()

        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
            init(spec)
            generateKey()
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "muse_executor_pairing_aes256_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val FORMAT_PREFIX = "v1"
    }
}

class EncryptedPairingConfigStore(
    context: Context,
    private val cipher: SecretCipher = KeystoreAesGcmCipher(),
) : PairingConfigStorage {

    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun save(config: PairingConfig) {
        val rawJson = PairingConfigParser.toJson(config)
        val encrypted = cipher.encrypt(rawJson)
        prefs.edit().putString(KEY_ENCRYPTED_PAIRING, encrypted).apply()
    }

    override fun load(): PairingConfig? {
        val encrypted = prefs.getString(KEY_ENCRYPTED_PAIRING, null) ?: return null
        val plainJson = runCatching { cipher.decrypt(encrypted) }.getOrNull() ?: return null
        return when (val parsed = PairingConfigParser.parseAndValidate(plainJson)) {
            is PairingParseResult.Valid -> parsed.config
            is PairingParseResult.Invalid -> null
        }
    }

    override fun clear() {
        prefs.edit().remove(KEY_ENCRYPTED_PAIRING).apply()
    }

    override fun isPaused(): Boolean = prefs.getBoolean(KEY_USER_PAUSED, false)

    override fun setPaused(paused: Boolean) {
        prefs.edit().putBoolean(KEY_USER_PAUSED, paused).apply()
    }

    fun getLastMuseSeenMs(): Long = prefs.getLong(KEY_LAST_MUSE_SEEN_MS, 0L)

    fun setLastMuseSeenMs(timestampMs: Long) {
        prefs.edit().putLong(KEY_LAST_MUSE_SEEN_MS, timestampMs).apply()
    }

    fun isFollowSleeping(): Boolean = prefs.getBoolean(KEY_FOLLOW_SLEEPING, false)

    fun setFollowSleeping(sleeping: Boolean) {
        prefs.edit().putBoolean(KEY_FOLLOW_SLEEPING, sleeping).apply()
    }

    /**
     * 敏感词本地确认弹窗开关（默认开启，仅允许用户在手机端 MainActivity 手动切换，远端任务不可关闭）。
     */
    fun isSensitiveConfirmEnabled(): Boolean = prefs.getBoolean(KEY_SENSITIVE_CONFIRM_ENABLED, true)

    fun setSensitiveConfirmEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SENSITIVE_CONFIRM_ENABLED, enabled).apply()
    }

    /**
     * Dhizuku 禁止卸载自身开关（默认开启；仅允许用户在手机端 MainActivity 手动关闭，避免锁死无法卸载）。
     */
    fun isUninstallProtectionEnabled(): Boolean = prefs.getBoolean(KEY_UNINSTALL_PROTECTION_ENABLED, true)

    fun setUninstallProtectionEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_UNINSTALL_PROTECTION_ENABLED, enabled).apply()
    }

    companion object {
        private const val PREFS_NAME = "muse_executor_secure_prefs"
        private const val KEY_ENCRYPTED_PAIRING = "pairing_config_enc"
        private const val KEY_USER_PAUSED = "user_paused"
        private const val KEY_LAST_MUSE_SEEN_MS = "last_muse_seen_ms"
        private const val KEY_FOLLOW_SLEEPING = "follow_sleeping"
        private const val KEY_SENSITIVE_CONFIRM_ENABLED = "sensitive_confirm_enabled"
        private const val KEY_UNINSTALL_PROTECTION_ENABLED = "dhizuku_uninstall_protection_enabled"
    }
}
