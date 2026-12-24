package io.github.wonceylan.wishghost.config

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.net.URI
import java.util.Locale

/**
 * 单个中继配置档（仅保存中继专属连接参数，不含大脑公钥/设备标识等共用字段）。
 *
 * 安全约束：
 * - [toString] 与 [safeDisplaySummary] 绝不包含 [deviceToken] 明文或片段。
 */
@Serializable
data class RelayProfile(
    @SerialName("name") val name: String,
    @SerialName("relay_url") val relayUrl: String,
    @SerialName("device_token") val deviceToken: String,
    @SerialName("tls_ca_pem") val tlsCaPem: String? = null,
) {
    fun hostSummary(): String {
        val uri = runCatching { URI(relayUrl.trim()) }.getOrNull()
        val host = uri?.host?.takeIf { it.isNotBlank() } ?: "unknown"
        return if (uri != null && uri.port > 0 && uri.port != 443) "$host:${uri.port}" else host
    }

    fun safeDisplaySummary(): String {
        val tlsMode = if (!tlsCaPem.isNullOrBlank()) "自签CA钉扎" else "系统默认TLS"
        return "$name (${hostSummary()} · $tlsMode)"
    }

    override fun toString(): String =
        "RelayProfile(name='$name', host='${hostSummary()}', caPinned=${!tlsCaPem.isNullOrBlank()})"
}

/**
 * 双中继配对配置包（最多 2 套 [RelayProfile] + 共用大脑公钥/device_id/brain_id）。
 *
 * 安全约束：
 * - [toString] 与 [safeDisplaySummary] 绝不包含任何 [RelayProfile.deviceToken]。
 */
@Serializable
data class RelayProfileBundle(
    @SerialName("schema_version") val schemaVersion: Int = SCHEMA_VERSION,
    @SerialName("brain_sign_pubkey") val brainSignPubKey: String,
    @SerialName("brain_ecdh_pubkey") val brainEcdhPubKey: String? = null,
    @SerialName("device_id") val deviceId: String,
    @SerialName("brain_id") val brainId: String = PairingConfig.DEFAULT_BRAIN_ID,
    @SerialName("profiles") val profiles: List<RelayProfile>,
    @SerialName("active_index") val activeIndex: Int = 0,
) {
    init {
        require(profiles.isNotEmpty() && profiles.size <= MAX_PROFILES) {
            "profiles 数量必须在 1..$MAX_PROFILES 之间"
        }
        require(activeIndex in profiles.indices) {
            "activeIndex=$activeIndex 超出配置档范围(0..${profiles.lastIndex})"
        }
    }

    fun effectiveBrainEcdhPubKey(): String =
        brainEcdhPubKey?.takeIf { it.isNotBlank() } ?: brainSignPubKey

    fun activeProfile(): RelayProfile = profiles[activeIndex]

    fun activePairingConfig(): PairingConfig = pairingConfigAt(activeIndex)!!

    fun pairingConfigAt(index: Int): PairingConfig? {
        val profile = profiles.getOrNull(index) ?: return null
        return PairingConfig(
            relayUrl = profile.relayUrl,
            deviceToken = profile.deviceToken,
            brainSignPubKey = brainSignPubKey,
            brainEcdhPubKey = brainEcdhPubKey,
            deviceId = deviceId,
            brainId = brainId,
            tlsCaPem = profile.tlsCaPem,
        )
    }

    fun hasBackupProfile(): Boolean = profiles.size >= MAX_PROFILES

    fun backupIndex(): Int? = if (profiles.size >= MAX_PROFILES) {
        if (activeIndex == 0) 1 else 0
    } else {
        null
    }

    fun backupProfile(): RelayProfile? = backupIndex()?.let { profiles[it] }

    fun hasSameSharedIdentity(config: PairingConfig): Boolean =
        brainSignPubKey == config.brainSignPubKey &&
            effectiveBrainEcdhPubKey() == config.effectiveBrainEcdhPubKey() &&
            deviceId == config.deviceId &&
            brainId == config.brainId

    fun switchTo(index: Int): RelayProfileBundle {
        require(index in profiles.indices) {
            "目标中继档位索引非法: $index"
        }
        return if (index == activeIndex) this else copy(activeIndex = index)
    }

    fun toggleActive(): RelayProfileBundle? {
        val next = backupIndex() ?: return null
        return copy(activeIndex = next)
    }

    fun safeDisplaySummary(): String {
        val active = activeProfile()
        val backup = backupProfile()
        val backupText = backup?.let { " | 备用: ${it.name}(${it.hostSummary()})" } ?: " | 备用: 未配置"
        return "设备: $deviceId | 对端: $brainId | 当前[#${activeIndex + 1}]: ${active.name}(${active.hostSummary()})$backupText"
    }

    override fun toString(): String =
        "RelayProfileBundle(schemaVersion=$schemaVersion, deviceId='$deviceId', brainId='$brainId', activeIndex=$activeIndex, profiles=$profiles)"

    companion object {
        const val SCHEMA_VERSION = 2
        const val MAX_PROFILES = 2
        const val MAX_PROFILE_NAME_LEN = 32

        fun fromLegacyPairingConfig(
            config: PairingConfig,
            profileName: String? = null,
        ): RelayProfileBundle {
            val resolvedName = RelayProfileNaming.resolveName(
                explicitName = profileName,
                relayUrl = config.relayUrl,
                slotIndex = 0,
            )
            return RelayProfileBundle(
                schemaVersion = SCHEMA_VERSION,
                brainSignPubKey = config.brainSignPubKey,
                brainEcdhPubKey = config.brainEcdhPubKey,
                deviceId = config.deviceId,
                brainId = config.brainId,
                profiles = listOf(
                    RelayProfile(
                        name = resolvedName,
                        relayUrl = config.relayUrl.trim(),
                        deviceToken = config.deviceToken.trim(),
                        tlsCaPem = config.tlsCaPem?.trim()?.takeIf { it.isNotEmpty() },
                    ),
                ),
                activeIndex = 0,
            )
        }
    }
}

sealed class RelayProfileBundleParseResult {
    data class Valid(val bundle: RelayProfileBundle) : RelayProfileBundleParseResult()
    data class Invalid(val errors: List<String>) : RelayProfileBundleParseResult()
}

enum class RelayProfileImportAction {
    /** 首次配对，创建 profile[0]。 */
    CREATED_FIRST,

    /** 同大脑身份下新增第二个中继档（不覆盖原有档）。 */
    ADDED_NEW_SLOT,

    /** 命中同 relay_url，仅就地更新该档，不覆盖另一档。 */
    UPDATED_EXISTING_SLOT,

    /** 已有 2 档且新 relay_url 均未命中，保留当前活跃档，仅替换非活跃档。 */
    REPLACED_INACTIVE_SLOT,

    /** 大脑公钥/device_id/brain_id 变化，替换为新身份单档（避免混用不同大脑凭据）。 */
    REPLACED_IDENTITY,
}

data class RelayProfileImportResult(
    val bundle: RelayProfileBundle,
    val action: RelayProfileImportAction,
    val affectedIndex: Int,
    val activeIndex: Int,
) {
    override fun toString(): String =
        "RelayProfileImportResult(action=$action, affectedIndex=$affectedIndex, activeIndex=$activeIndex, count=${bundle.profiles.size})"
}

enum class RelaySwitchRejectReason {
    NO_PROFILES,
    INVALID_INDEX,
    NO_BACKUP_PROFILE,
}

sealed class RelayProfileSwitchResult {
    data class Switched(
        val fromIndex: Int,
        val toIndex: Int,
        val fromProfile: RelayProfile,
        val toProfile: RelayProfile,
        val bundle: RelayProfileBundle,
    ) : RelayProfileSwitchResult() {
        override fun toString(): String =
            "Switched(from=#$fromIndex(${fromProfile.name}), to=#$toIndex(${toProfile.name}))"
    }

    data class AlreadyActive(
        val index: Int,
        val profile: RelayProfile,
        val bundle: RelayProfileBundle,
    ) : RelayProfileSwitchResult() {
        override fun toString(): String =
            "AlreadyActive(index=#$index(${profile.name}))"
    }

    data class Rejected(
        val reason: RelaySwitchRejectReason,
        val detailZh: String,
    ) : RelayProfileSwitchResult()
}

/**
 * 中继 URL 归一化与默认档名推导（纯函数）。
 */
object RelayProfileNaming {

    fun normalizeRelayUrlKey(relayUrl: String): String {
        val trimmed = relayUrl.trim()
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return trimmed.lowercase(Locale.ROOT)
        val scheme = uri.scheme?.lowercase(Locale.ROOT).orEmpty()
        val host = uri.host?.lowercase(Locale.ROOT).orEmpty()
        if (scheme.isEmpty() || host.isEmpty()) {
            return trimmed.lowercase(Locale.ROOT)
        }
        val portPart = if (uri.port > 0 && !(scheme == "wss" && uri.port == 443)) ":${uri.port}" else ""
        val normalizedPath = when {
            uri.rawPath.isNullOrEmpty() || uri.rawPath == "/" -> "/v1/ws"
            else -> uri.rawPath.trimEnd('/')
        }
        val query = uri.rawQuery?.trim()?.takeIf { it.isNotEmpty() }
        return buildString {
            append(scheme)
            append("://")
            append(host)
            append(portPart)
            append(normalizedPath)
            if (query != null) {
                append('?')
                append(query)
            }
        }
    }

    fun sanitizeName(raw: String?): String? {
        val cleaned = raw
            ?.trim()
            ?.filterNot { it.isISOControl() }
            ?.take(RelayProfileBundle.MAX_PROFILE_NAME_LEN)
            ?.trim()
            .orEmpty()
        return cleaned.ifEmpty { null }
    }

    fun inferDefaultName(relayUrl: String, slotIndex: Int): String {
        val host = runCatching { URI(relayUrl.trim()).host }.getOrNull()?.lowercase(Locale.ROOT).orEmpty()
        return when {
            host.contains("cloudflare") || host.contains("workers.dev") ||
                host.startsWith("cf-") || host.startsWith("cf.") || host.contains(".cf-") -> "Cloudflare"
            host.contains("bage") -> "BageVM"
            host.isNotBlank() -> host.take(RelayProfileBundle.MAX_PROFILE_NAME_LEN)
            else -> "中继 ${slotIndex + 1}"
        }
    }

    fun resolveName(
        explicitName: String?,
        relayUrl: String,
        slotIndex: Int,
        existingName: String? = null,
    ): String {
        return sanitizeName(explicitName)
            ?: sanitizeName(existingName)
            ?: inferDefaultName(relayUrl, slotIndex)
    }
}

/**
 * 扫码配对 / 手动配对导入合并器（纯函数）：
 * - 首次导入 -> profile[0]；
 * - 同大脑身份 + 命中相同归一化 relay_url -> 仅替换该档，不覆盖另一档；
 * - 同大脑身份 + 新 relay_url 且当前仅 1 档 -> 追加为 profile[1]，不覆盖 profile[0]；
 * - 同大脑身份 + 新 relay_url 且已满 2 档 -> 保留当前活跃档，替换非活跃档；
 * - 大脑公钥 / device_id / brain_id 变化 -> 整体替换为新身份单档。
 */
object RelayProfileMerger {

    fun merge(
        existing: RelayProfileBundle?,
        incoming: PairingConfig,
        explicitName: String? = null,
        activateImported: Boolean = false,
    ): RelayProfileImportResult {
        val normalizedIncoming = PairingConfig(
            relayUrl = incoming.relayUrl.trim(),
            deviceToken = incoming.deviceToken.trim(),
            brainSignPubKey = incoming.brainSignPubKey.trim(),
            brainEcdhPubKey = incoming.brainEcdhPubKey?.trim()?.takeIf { it.isNotEmpty() },
            deviceId = incoming.deviceId.trim(),
            brainId = incoming.brainId.trim(),
            tlsCaPem = incoming.tlsCaPem?.trim()?.takeIf { it.isNotEmpty() },
        )

        if (existing == null) {
            val bundle = RelayProfileBundle.fromLegacyPairingConfig(normalizedIncoming, explicitName)
            return RelayProfileImportResult(
                bundle = bundle,
                action = RelayProfileImportAction.CREATED_FIRST,
                affectedIndex = 0,
                activeIndex = 0,
            )
        }

        if (!existing.hasSameSharedIdentity(normalizedIncoming)) {
            val bundle = RelayProfileBundle.fromLegacyPairingConfig(normalizedIncoming, explicitName)
            return RelayProfileImportResult(
                bundle = bundle,
                action = RelayProfileImportAction.REPLACED_IDENTITY,
                affectedIndex = 0,
                activeIndex = 0,
            )
        }

        val incomingKey = RelayProfileNaming.normalizeRelayUrlKey(normalizedIncoming.relayUrl)
        val matchedIndex = existing.profiles.indexOfFirst {
            RelayProfileNaming.normalizeRelayUrlKey(it.relayUrl) == incomingKey
        }

        val mergedEcdh = existing.brainEcdhPubKey ?: normalizedIncoming.brainEcdhPubKey

        if (matchedIndex >= 0) {
            val oldProfile = existing.profiles[matchedIndex]
            val updatedProfile = RelayProfile(
                name = RelayProfileNaming.resolveName(
                    explicitName = explicitName,
                    relayUrl = normalizedIncoming.relayUrl,
                    slotIndex = matchedIndex,
                    existingName = oldProfile.name,
                ),
                relayUrl = normalizedIncoming.relayUrl,
                deviceToken = normalizedIncoming.deviceToken,
                tlsCaPem = normalizedIncoming.tlsCaPem,
            )
            val updatedProfiles = existing.profiles.toMutableList().apply {
                this[matchedIndex] = updatedProfile
            }
            val nextActive = if (activateImported) matchedIndex else existing.activeIndex
            val bundle = existing.copy(
                brainEcdhPubKey = mergedEcdh,
                profiles = updatedProfiles,
                activeIndex = nextActive,
            )
            return RelayProfileImportResult(
                bundle = bundle,
                action = RelayProfileImportAction.UPDATED_EXISTING_SLOT,
                affectedIndex = matchedIndex,
                activeIndex = nextActive,
            )
        }

        if (existing.profiles.size < RelayProfileBundle.MAX_PROFILES) {
            val newIndex = existing.profiles.size
            val newProfile = RelayProfile(
                name = RelayProfileNaming.resolveName(
                    explicitName = explicitName,
                    relayUrl = normalizedIncoming.relayUrl,
                    slotIndex = newIndex,
                ),
                relayUrl = normalizedIncoming.relayUrl,
                deviceToken = normalizedIncoming.deviceToken,
                tlsCaPem = normalizedIncoming.tlsCaPem,
            )
            val nextActive = if (activateImported) newIndex else existing.activeIndex
            val bundle = existing.copy(
                brainEcdhPubKey = mergedEcdh,
                profiles = existing.profiles + newProfile,
                activeIndex = nextActive,
            )
            return RelayProfileImportResult(
                bundle = bundle,
                action = RelayProfileImportAction.ADDED_NEW_SLOT,
                affectedIndex = newIndex,
                activeIndex = nextActive,
            )
        }

        // 已满 2 档且新 URL 不匹配任一档：保留当前活跃档，仅替换非活跃档
        val replaceIndex = existing.backupIndex() ?: 1
        val newProfile = RelayProfile(
            name = RelayProfileNaming.resolveName(
                explicitName = explicitName,
                relayUrl = normalizedIncoming.relayUrl,
                slotIndex = replaceIndex,
            ),
            relayUrl = normalizedIncoming.relayUrl,
            deviceToken = normalizedIncoming.deviceToken,
            tlsCaPem = normalizedIncoming.tlsCaPem,
        )
        val updatedProfiles = existing.profiles.toMutableList().apply {
            this[replaceIndex] = newProfile
        }
        val nextActive = if (activateImported) replaceIndex else existing.activeIndex
        val bundle = existing.copy(
            brainEcdhPubKey = mergedEcdh,
            profiles = updatedProfiles,
            activeIndex = nextActive,
        )
        return RelayProfileImportResult(
            bundle = bundle,
            action = RelayProfileImportAction.REPLACED_INACTIVE_SLOT,
            affectedIndex = replaceIndex,
            activeIndex = nextActive,
        )
    }
}

/**
 * [RelayProfileBundle] 编解码与严格安全校验器。
 */
object RelayProfileBundleCodec {

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    fun toJson(bundle: RelayProfileBundle): String = json.encodeToString(bundle)

    fun validateBundle(bundle: RelayProfileBundle): List<String> {
        val errors = mutableListOf<String>()
        if (bundle.profiles.isEmpty() || bundle.profiles.size > RelayProfileBundle.MAX_PROFILES) {
            errors.add("中继配置档数量必须在 1..${RelayProfileBundle.MAX_PROFILES} 之间")
            return errors
        }
        if (bundle.activeIndex !in bundle.profiles.indices) {
            errors.add("active_index 越界")
        }
        val seenUrlKeys = HashSet<String>(bundle.profiles.size)
        bundle.profiles.forEachIndexed { idx, profile ->
            if (RelayProfileNaming.sanitizeName(profile.name) == null) {
                errors.add("profile[$idx].name 不能为空")
            }
            val urlKey = RelayProfileNaming.normalizeRelayUrlKey(profile.relayUrl)
            if (!seenUrlKeys.add(urlKey)) {
                errors.add("存在重复的 relay_url 配置档")
            }
            val cfg = bundle.pairingConfigAt(idx)
            if (cfg != null) {
                PairingConfigParser.validateConfig(cfg).forEach { err ->
                    errors.add("profile[$idx]: $err")
                }
            }
        }
        return errors
    }

    fun parseAndValidate(rawJson: String): RelayProfileBundleParseResult {
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty()) {
            return RelayProfileBundleParseResult.Invalid(listOf("配置包 JSON 不能为空"))
        }
        val parsed = runCatching { json.decodeFromString<RelayProfileBundle>(trimmed) }.getOrNull()
            ?: return RelayProfileBundleParseResult.Invalid(listOf("配置包 JSON 解析失败或结构非法"))
        val errors = validateBundle(parsed)
        return if (errors.isEmpty()) {
            RelayProfileBundleParseResult.Valid(parsed)
        } else {
            RelayProfileBundleParseResult.Invalid(errors)
        }
    }
}
