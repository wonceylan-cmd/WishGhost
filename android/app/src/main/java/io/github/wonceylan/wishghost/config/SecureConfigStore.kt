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

interface KeyValueEditor {
    fun putString(key: String, value: String?): KeyValueEditor
    fun putBoolean(key: String, value: Boolean): KeyValueEditor
    fun putInt(key: String, value: Int): KeyValueEditor
    fun putLong(key: String, value: Long): KeyValueEditor
    fun remove(key: String): KeyValueEditor
}

interface KeyValueStore {
    fun getString(key: String, defaultValue: String?): String?
    fun getBoolean(key: String, defaultValue: Boolean): Boolean
    fun getInt(key: String, defaultValue: Int): Int
    fun getLong(key: String, defaultValue: Long): Long
    fun edit(block: KeyValueEditor.() -> Unit)
}

internal class SharedPreferencesKeyValueStore(
    private val prefs: SharedPreferences,
) : KeyValueStore {
    override fun getString(key: String, defaultValue: String?): String? = prefs.getString(key, defaultValue)
    override fun getBoolean(key: String, defaultValue: Boolean): Boolean = prefs.getBoolean(key, defaultValue)
    override fun getInt(key: String, defaultValue: Int): Int = prefs.getInt(key, defaultValue)
    override fun getLong(key: String, defaultValue: Long): Long = prefs.getLong(key, defaultValue)

    override fun edit(block: KeyValueEditor.() -> Unit) {
        val editor = prefs.edit()
        val adapter = object : KeyValueEditor {
            override fun putString(key: String, value: String?): KeyValueEditor = apply { editor.putString(key, value) }
            override fun putBoolean(key: String, value: Boolean): KeyValueEditor = apply { editor.putBoolean(key, value) }
            override fun putInt(key: String, value: Int): KeyValueEditor = apply { editor.putInt(key, value) }
            override fun putLong(key: String, value: Long): KeyValueEditor = apply { editor.putLong(key, value) }
            override fun remove(key: String): KeyValueEditor = apply { editor.remove(key) }
        }
        adapter.block()
        editor.apply()
    }
}

interface PairingConfigStorage {
    fun save(config: PairingConfig)
    fun load(): PairingConfig?
    fun clear()
    fun isPaused(): Boolean
    fun setPaused(paused: Boolean)

    /**
     * 配对导入合并入口（双中继配置档）：
     * - 默认实现回退到 [save]，保持既有单测替身源码与行为兼容；
     * - [EncryptedPairingConfigStore] 实现为按 relay_url 合并入最多 2 档、不覆盖另一档。
     */
    fun importPairing(
        config: PairingConfig,
        profileName: String? = null,
        activateImported: Boolean = false,
    ): RelayProfileImportResult {
        save(config)
        val bundle = RelayProfileBundle.fromLegacyPairingConfig(config, profileName)
        return RelayProfileImportResult(
            bundle = bundle,
            action = RelayProfileImportAction.CREATED_FIRST,
            affectedIndex = 0,
            activeIndex = 0,
        )
    }
}

/**
 * 双中继配置档持久化与手动切换存储接口。
 */
interface RelayProfileStorage : PairingConfigStorage {
    fun loadBundle(): RelayProfileBundle?
    fun saveBundle(bundle: RelayProfileBundle)
    fun getActiveProfileIndex(): Int
    fun getActiveProfile(): RelayProfile?
    fun listProfiles(): List<RelayProfile>
    fun switchToProfile(index: Int): RelayProfileSwitchResult
    fun switchToBackupProfile(): RelayProfileSwitchResult
    fun renameProfile(index: Int, newName: String): RelayProfileBundle?
    fun removeProfile(index: Int): RelayProfileBundle?
    fun isAutoFailoverEnabled(): Boolean
    fun setAutoFailoverEnabled(enabled: Boolean)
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

class EncryptedPairingConfigStore internal constructor(
    private val kv: KeyValueStore,
    private val cipher: SecretCipher,
) : RelayProfileStorage {

    constructor(
        context: Context,
        cipher: SecretCipher = KeystoreAesGcmCipher(),
    ) : this(
        kv = SharedPreferencesKeyValueStore(
            context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        ),
        cipher = cipher,
    )

    private val lock = Any()

    override fun save(config: PairingConfig) {
        importPairing(config = config, profileName = null, activateImported = false)
    }

    override fun load(): PairingConfig? = loadBundle()?.activePairingConfig()

    override fun loadBundle(): RelayProfileBundle? = synchronized(lock) {
        val encryptedBundle = kv.getString(KEY_ENCRYPTED_RELAY_BUNDLE, null)
        if (encryptedBundle != null) {
            val plainBundle = runCatching { cipher.decrypt(encryptedBundle) }.getOrNull()
            if (plainBundle != null) {
                when (val parsed = RelayProfileBundleCodec.parseAndValidate(plainBundle)) {
                    is RelayProfileBundleParseResult.Valid -> return parsed.bundle
                    is RelayProfileBundleParseResult.Invalid -> Unit
                }
            }
        }

        // 自动迁移：将旧版单中继配置迁移为 profile[0]，保留原配对不丢失
        val encryptedLegacy = kv.getString(KEY_ENCRYPTED_PAIRING, null) ?: return null
        val plainLegacy = runCatching { cipher.decrypt(encryptedLegacy) }.getOrNull() ?: return null
        val legacyConfig = when (val parsed = PairingConfigParser.parseAndValidate(plainLegacy)) {
            is PairingParseResult.Valid -> parsed.config
            is PairingParseResult.Invalid -> return null
        }

        val migrated = RelayProfileBundle.fromLegacyPairingConfig(legacyConfig)
        persistBundleLocked(migrated, syncLegacyKey = false)
        migrated
    }

    override fun saveBundle(bundle: RelayProfileBundle) = synchronized(lock) {
        val errors = RelayProfileBundleCodec.validateBundle(bundle)
        require(errors.isEmpty()) {
            "中继配置包校验失败：${errors.joinToString("; ")}"
        }
        persistBundleLocked(bundle, syncLegacyKey = true)
    }

    override fun importPairing(
        config: PairingConfig,
        profileName: String?,
        activateImported: Boolean,
    ): RelayProfileImportResult = synchronized(lock) {
        val errors = PairingConfigParser.validateConfig(config)
        require(errors.isEmpty()) {
            "配对配置校验失败：${errors.joinToString("; ")}"
        }
        val existing = loadBundle()
        val result = RelayProfileMerger.merge(
            existing = existing,
            incoming = config,
            explicitName = profileName,
            activateImported = activateImported,
        )
        persistBundleLocked(result.bundle, syncLegacyKey = true)
        result
    }

    override fun getActiveProfileIndex(): Int = synchronized(lock) {
        loadBundle()?.activeIndex ?: 0
    }

    override fun getActiveProfile(): RelayProfile? = loadBundle()?.activeProfile()

    override fun listProfiles(): List<RelayProfile> = loadBundle()?.profiles.orEmpty()

    override fun switchToProfile(index: Int): RelayProfileSwitchResult = synchronized(lock) {
        val bundle = loadBundle()
            ?: return RelayProfileSwitchResult.Rejected(
                reason = RelaySwitchRejectReason.NO_PROFILES,
                detailZh = "尚未导入任何中继配对配置",
            )
        if (index !in bundle.profiles.indices) {
            return RelayProfileSwitchResult.Rejected(
                reason = RelaySwitchRejectReason.INVALID_INDEX,
                detailZh = "无效的中继配置档索引：$index",
            )
        }
        if (index == bundle.activeIndex) {
            return RelayProfileSwitchResult.AlreadyActive(
                index = index,
                profile = bundle.activeProfile(),
                bundle = bundle,
            )
        }
        val fromIndex = bundle.activeIndex
        val fromProfile = bundle.activeProfile()
        val updated = bundle.switchTo(index)
        persistBundleLocked(updated, syncLegacyKey = true)
        RelayProfileSwitchResult.Switched(
            fromIndex = fromIndex,
            toIndex = index,
            fromProfile = fromProfile,
            toProfile = updated.activeProfile(),
            bundle = updated,
        )
    }

    override fun switchToBackupProfile(): RelayProfileSwitchResult = synchronized(lock) {
        val bundle = loadBundle()
            ?: return RelayProfileSwitchResult.Rejected(
                reason = RelaySwitchRejectReason.NO_PROFILES,
                detailZh = "尚未导入任何中继配对配置",
            )
        val backupIdx = bundle.backupIndex()
            ?: return RelayProfileSwitchResult.Rejected(
                reason = RelaySwitchRejectReason.NO_BACKUP_PROFILE,
                detailZh = "当前仅配置 1 个中继，尚未添加备用中继",
            )
        switchToProfile(backupIdx)
    }

    override fun renameProfile(index: Int, newName: String): RelayProfileBundle? = synchronized(lock) {
        val bundle = loadBundle() ?: return null
        if (index !in bundle.profiles.indices) return null
        val sanitized = RelayProfileNaming.sanitizeName(newName) ?: return null
        val updatedProfiles = bundle.profiles.toMutableList().apply {
            this[index] = this[index].copy(name = sanitized)
        }
        val updated = bundle.copy(profiles = updatedProfiles)
        persistBundleLocked(updated, syncLegacyKey = false)
        updated
    }

    override fun removeProfile(index: Int): RelayProfileBundle? = synchronized(lock) {
        val bundle = loadBundle() ?: return null
        if (index !in bundle.profiles.indices) return null
        if (bundle.profiles.size <= 1) {
            clear()
            return null
        }
        val remaining = bundle.profiles.filterIndexed { i, _ -> i != index }
        val updated = bundle.copy(
            profiles = remaining,
            activeIndex = 0,
        )
        persistBundleLocked(updated, syncLegacyKey = true)
        updated
    }

    override fun clear() = synchronized(lock) {
        kv.edit {
            remove(KEY_ENCRYPTED_RELAY_BUNDLE)
            remove(KEY_ENCRYPTED_PAIRING)
            remove(KEY_ACTIVE_PROFILE_INDEX)
        }
    }

    override fun isAutoFailoverEnabled(): Boolean =
        kv.getBoolean(KEY_AUTO_FAILOVER_ENABLED, false)

    override fun setAutoFailoverEnabled(enabled: Boolean) {
        kv.edit { putBoolean(KEY_AUTO_FAILOVER_ENABLED, enabled) }
    }

    override fun isPaused(): Boolean = kv.getBoolean(KEY_USER_PAUSED, false)

    override fun setPaused(paused: Boolean) {
        kv.edit { putBoolean(KEY_USER_PAUSED, paused) }
    }

    fun getLastMuseSeenMs(): Long = kv.getLong(KEY_LAST_MUSE_SEEN_MS, 0L)

    fun setLastMuseSeenMs(timestampMs: Long) {
        kv.edit { putLong(KEY_LAST_MUSE_SEEN_MS, timestampMs) }
    }

    fun isFollowSleeping(): Boolean = kv.getBoolean(KEY_FOLLOW_SLEEPING, false)

    fun setFollowSleeping(sleeping: Boolean) {
        kv.edit { putBoolean(KEY_FOLLOW_SLEEPING, sleeping) }
    }

    /**
     * 敏感词本地确认弹窗开关（默认开启，仅允许用户在手机端 MainActivity 手动切换，远端任务不可关闭）。
     */
    fun isSensitiveConfirmEnabled(): Boolean = kv.getBoolean(KEY_SENSITIVE_CONFIRM_ENABLED, true)

    fun setSensitiveConfirmEnabled(enabled: Boolean) {
        kv.edit { putBoolean(KEY_SENSITIVE_CONFIRM_ENABLED, enabled) }
    }

    /**
     * Dhizuku 禁止卸载自身开关（默认开启；仅允许用户在手机端 MainActivity 手动关闭，避免锁死无法卸载）。
     */
    fun isUninstallProtectionEnabled(): Boolean = kv.getBoolean(KEY_UNINSTALL_PROTECTION_ENABLED, true)

    fun setUninstallProtectionEnabled(enabled: Boolean) {
        kv.edit { putBoolean(KEY_UNINSTALL_PROTECTION_ENABLED, enabled) }
    }

    /**
     * 应用安装/卸载/清缓存本地手动开关（默认关闭；仅限用户在手机端 MainActivity 手动拨动，
     * 严禁暴露任何远端或 MCP 开关控制动作；开启后仍须逐次经主屏确认档弹窗放行）。
     */
    fun isAppPackageOpsEnabled(): Boolean = kv.getBoolean(KEY_APP_PACKAGE_OPS_ENABLED, false)

    fun setAppPackageOpsEnabled(enabled: Boolean) {
        kv.edit { putBoolean(KEY_APP_PACKAGE_OPS_ENABLED, enabled) }
    }

    /**
     * 第四批高风险能力独立本地手动开关（全部默认关闭，仅限手机端 MainActivity 手动拨动，无远端控制面）。
     */
    fun isHighRiskSwitchEnabled(category: io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch): Boolean =
        kv.getBoolean(category.prefsKey, false)

    fun setHighRiskSwitchEnabled(
        category: io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch,
        enabled: Boolean,
    ) {
        kv.edit { putBoolean(category.prefsKey, enabled) }
    }

    fun highRiskSwitchSnapshot(): Map<io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch, Boolean> =
        io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch.entries.associateWith { isHighRiskSwitchEnabled(it) }

    private fun persistBundleLocked(bundle: RelayProfileBundle, syncLegacyKey: Boolean) {
        val encryptedBundle = cipher.encrypt(RelayProfileBundleCodec.toJson(bundle))
        val encryptedLegacy = if (syncLegacyKey) {
            cipher.encrypt(PairingConfigParser.toJson(bundle.activePairingConfig()))
        } else {
            null
        }
        kv.edit {
            putString(KEY_ENCRYPTED_RELAY_BUNDLE, encryptedBundle)
            putInt(KEY_ACTIVE_PROFILE_INDEX, bundle.activeIndex)
            if (encryptedLegacy != null) {
                putString(KEY_ENCRYPTED_PAIRING, encryptedLegacy)
            }
        }
    }

    companion object {
        private const val PREFS_NAME = "muse_executor_secure_prefs"
        internal const val KEY_ENCRYPTED_PAIRING = "pairing_config_enc"
        internal const val KEY_ENCRYPTED_RELAY_BUNDLE = "relay_profile_bundle_enc_v2"
        internal const val KEY_ACTIVE_PROFILE_INDEX = "relay_active_profile_index_v2"
        internal const val KEY_AUTO_FAILOVER_ENABLED = "relay_auto_failover_enabled_v1"
        private const val KEY_USER_PAUSED = "user_paused"
        private const val KEY_LAST_MUSE_SEEN_MS = "last_muse_seen_ms"
        private const val KEY_FOLLOW_SLEEPING = "follow_sleeping"
        private const val KEY_SENSITIVE_CONFIRM_ENABLED = "sensitive_confirm_enabled"
        private const val KEY_UNINSTALL_PROTECTION_ENABLED = "dhizuku_uninstall_protection_enabled"
        private const val KEY_APP_PACKAGE_OPS_ENABLED = "app_package_ops_enabled_v1"
    }
}
