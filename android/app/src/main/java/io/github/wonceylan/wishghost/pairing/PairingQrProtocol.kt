package io.github.wonceylan.wishghost.pairing

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.PairingConfigParser
import io.github.wonceylan.wishghost.config.PairingConfigStorage
import io.github.wonceylan.wishghost.config.PairingParseResult
import io.github.wonceylan.wishghost.config.RelayProfileImportResult
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.ConstantTime
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.HkdfSha256
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.crypto.normalizeP256SharedSecret
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 扫码配对失败分类（用于中文提示、重试引导与脱敏诊断）。
 */
enum class PairingFailureCategory(
    val code: String,
    val titleZh: String,
) {
    CAMERA_PERMISSION_DENIED("CAMERA_PERMISSION_DENIED", "相机权限被拒绝"),
    NOT_PAIRING_QR("NOT_PAIRING_QR", "非 WishGhost 配对二维码"),
    RETURN_QR_EXPIRED("RETURN_QR_EXPIRED", "回程二维码已过期"),
    RETURN_QR_ALREADY_USED("RETURN_QR_ALREADY_USED", "回程二维码已使用（防重放拦截）"),
    SESSION_NONCE_MISMATCH("SESSION_NONCE_MISMATCH", "会话随机数不匹配"),
    CRYPTO_VERIFY_FAILED("CRYPTO_VERIFY_FAILED", "密文解密或大脑签名校验失败"),
    FINGERPRINT_UNCONFIRMED("FINGERPRINT_UNCONFIRMED", "大脑指纹未确认"),
    RELAY_UNREACHABLE("RELAY_UNREACHABLE", "中继连接失败"),
    NOTIFICATION_PERMISSION_OFF("NOTIFICATION_PERMISSION_OFF", "通知权限未开启"),
}

data class PhoneQrOffer(
    val sessionNonce: ByteArray,
    val issuedAtSec: Long,
    val phoneSignPubKeySpkiB64: String,
    val phoneEcdhPubKeySpkiB64: String,
    val deviceHint: String = "",
    val qrText: String,
    val binaryBytes: Int,
) {
    val sessionNonceHex: String
        get() = sessionNonce.joinToString("") { "%02x".format(it) }

    val sessionShortId: String
        get() = sessionNonceHex.take(8)

    val phoneSignFingerprint: String
        get() = PublicKeyCodec.shortFingerprint(phoneSignPubKeySpkiB64)

    val phoneEcdhFingerprint: String
        get() = PublicKeyCodec.shortFingerprint(phoneEcdhPubKeySpkiB64)
}

/**
 * 已解密且通过大脑 ECDSA 验签、但尚未经用户在手机端点击确认的待确认配对对象。
 * 在用户显式确认大脑指纹前，绝不写入本地加密配置存储。
 */
data class PendingReturnPairing(
    val config: PairingConfig,
    val offerDigestHex: String,
    val sessionNonceHex: String,
    val issuedAtSec: Long,
    val expiresAtSec: Long,
    val brainSignFingerprint: String,
    val brainEcdhFingerprint: String,
    val binaryBytes: Int,
    val compressed: Boolean,
) {
    fun remainingSeconds(nowSec: Long = System.currentTimeMillis() / 1000L): Long =
        (expiresAtSec - nowSec).coerceAtLeast(0L)
}

sealed class ReturnQrVerifyResult {
    data class VerifiedPendingConfirmation(val pending: PendingReturnPairing) : ReturnQrVerifyResult()
    data class Rejected(
        val category: PairingFailureCategory,
        val detailZh: String,
        val technicalReason: String = "",
    ) : ReturnQrVerifyResult()
}

sealed class ReturnPairingCommitResult {
    data class Committed(
        val config: PairingConfig,
        val importResult: RelayProfileImportResult? = null,
    ) : ReturnPairingCommitResult()
    data class Rejected(
        val category: PairingFailureCategory,
        val detailZh: String,
        val technicalReason: String = "",
    ) : ReturnPairingCommitResult()
}

/**
 * WishGhost 一键配对扫码版 v1 紧凑二进制协议编解码器（与 Python brain_client/qr_pairing.py 逐字节一致）：
 * - 手机公钥码：WG1P:<Base45(binary)>（携带一次性 16 字节会话随机数与压缩 P-256 公钥）
 * - 大脑回程码：WG1R:<Base45(binary)>（ECDH P-256 + HKDF-SHA256 + AES-256-GCM 密文 + 内部 ECDSA P-256 签名）
 * - 私钥永不进二维码；device_token 永不明文进二维码。
 */
object PairingQrProtocol {
    const val PHONE_QR_PREFIX = "WG1P:"
    const val RETURN_QR_PREFIX = "WG1R:"

    private const val MAGIC_0: Byte = 0x57 // 'W'
    private const val MAGIC_1: Byte = 0x47 // 'G'
    private const val FORMAT_VERSION: Byte = 0x01
    private const val MSG_TYPE_PHONE_OFFER: Byte = 0x01
    private const val MSG_TYPE_RETURN_OFFER: Byte = 0x02

    const val FLAG_PHONE_SINGLE_KEY = 0x01

    const val FLAG_RETURN_ZLIB = 0x01
    const val FLAG_RETURN_SEPARATE_ECDH = 0x02
    const val FLAG_RETURN_HAS_TLS_CA = 0x04

    const val SESSION_NONCE_LEN = 16
    const val RETURN_HEADER_LEN = 82
    const val DEFAULT_RETURN_TTL_SECONDS = 300L
    const val MAX_RETURN_TTL_SECONDS = 600L
    const val MAX_CLOCK_SKEW_PAST_SECONDS = 15L
    const val MAX_CLOCK_SKEW_FUTURE_SECONDS = 30L
    private const val MAX_DECOMPRESSED_BYTES = 16 * 1024
    private const val MAX_DEVICE_HINT_BYTES = 32

    private val HKDF_INFO_PREFIX = "wishghost-pair-v1|aes-256-gcm|".toByteArray(Charsets.UTF_8)
    private val RETURN_SIG_DOMAIN = "wishghost-pair-return-v1\n".toByteArray(Charsets.UTF_8)

    private val secureRandom = SecureRandom()

    fun generateSessionNonce(): ByteArray = ByteArray(SESSION_NONCE_LEN).also { secureRandom.nextBytes(it) }

    fun encodePhoneOffer(
        phoneSignPubKeySpkiB64: String,
        phoneEcdhPubKeySpkiB64: String,
        sessionNonce: ByteArray,
        issuedAtSec: Long = System.currentTimeMillis() / 1000L,
        deviceHint: String = "",
    ): PhoneQrOffer {
        require(sessionNonce.size == SESSION_NONCE_LEN) { "session_nonce 必须为 16 字节" }
        require(issuedAtSec > 0L) { "issued_at 必须为正整数" }

        val signComp = P256PointCodec.spkiBase64ToCompressed(phoneSignPubKeySpkiB64)
        val ecdhComp = P256PointCodec.spkiBase64ToCompressed(phoneEcdhPubKeySpkiB64)
        val singleKey = signComp.contentEquals(ecdhComp)
        val flags = if (singleKey) FLAG_PHONE_SINGLE_KEY else 0

        val sanitizedHint = sanitizeHint(deviceHint)
        val hintBytes = sanitizedHint.toByteArray(Charsets.UTF_8)

        val out = ByteArrayOutputStream(128)
        out.write(MAGIC_0.toInt())
        out.write(MAGIC_1.toInt())
        out.write(FORMAT_VERSION.toInt())
        out.write(MSG_TYPE_PHONE_OFFER.toInt())
        out.write(flags)
        out.write(sessionNonce)
        out.write(longToBe8(issuedAtSec))
        out.write(signComp)
        if (!singleKey) {
            out.write(ecdhComp)
        }
        out.write(hintBytes.size)
        if (hintBytes.isNotEmpty()) {
            out.write(hintBytes)
        }

        val binary = out.toByteArray()
        val qrText = PHONE_QR_PREFIX + Base45Codec.encode(binary)
        return PhoneQrOffer(
            sessionNonce = sessionNonce.copyOf(),
            issuedAtSec = issuedAtSec,
            phoneSignPubKeySpkiB64 = phoneSignPubKeySpkiB64,
            phoneEcdhPubKeySpkiB64 = phoneEcdhPubKeySpkiB64,
            deviceHint = sanitizedHint,
            qrText = qrText,
            binaryBytes = binary.size,
        )
    }

    fun decodePhoneOffer(rawQrText: String): PhoneQrOffer {
        val trimmed = rawQrText.trim()
        require(trimmed.startsWith(PHONE_QR_PREFIX)) { "不是手机公钥配对码（缺少 WG1P: 前缀）" }
        val binary = Base45Codec.decode(trimmed.substring(PHONE_QR_PREFIX.length))
        require(binary.size >= 2 + 1 + 1 + 1 + SESSION_NONCE_LEN + 8 + P256PointCodec.COMPRESSED_POINT_LEN + 1) {
            "手机公钥配对码长度不足"
        }
        require(
            binary[0] == MAGIC_0 &&
                binary[1] == MAGIC_1 &&
                binary[2] == FORMAT_VERSION &&
                binary[3] == MSG_TYPE_PHONE_OFFER,
        ) { "手机公钥配对码协议头非法" }

        val flags = binary[4].toInt() and 0xFF
        val singleKey = (flags and FLAG_PHONE_SINGLE_KEY) != 0
        var offset = 5
        val sessionNonce = binary.copyOfRange(offset, offset + SESSION_NONCE_LEN)
        offset += SESSION_NONCE_LEN
        val issuedAtSec = be8ToLong(binary, offset)
        offset += 8
        require(issuedAtSec > 0L) { "手机公钥配对码时间戳非法" }

        val signComp = binary.copyOfRange(offset, offset + P256PointCodec.COMPRESSED_POINT_LEN)
        offset += P256PointCodec.COMPRESSED_POINT_LEN
        val signB64 = P256PointCodec.compressedToSpkiBase64(signComp)

        val ecdhB64 = if (singleKey) {
            signB64
        } else {
            require(offset + P256PointCodec.COMPRESSED_POINT_LEN + 1 <= binary.size) {
                "手机公钥配对码缺少协商公钥"
            }
            val ecdhComp = binary.copyOfRange(offset, offset + P256PointCodec.COMPRESSED_POINT_LEN)
            offset += P256PointCodec.COMPRESSED_POINT_LEN
            P256PointCodec.compressedToSpkiBase64(ecdhComp)
        }

        require(offset < binary.size) { "手机公钥配对码缺少 hint 长度" }
        val hintLen = binary[offset++].toInt() and 0xFF
        require(hintLen <= MAX_DEVICE_HINT_BYTES && offset + hintLen == binary.size) {
            "手机公钥配对码 hint 长度非法"
        }
        val hint = if (hintLen > 0) String(binary, offset, hintLen, Charsets.UTF_8) else ""

        return PhoneQrOffer(
            sessionNonce = sessionNonce,
            issuedAtSec = issuedAtSec,
            phoneSignPubKeySpkiB64 = signB64,
            phoneEcdhPubKeySpkiB64 = ecdhB64,
            deviceHint = hint,
            qrText = trimmed,
            binaryBytes = binary.size,
        )
    }

    /**
     * 手机端校验并解密大脑端密文回程码（WG1R:...）。
     * 严格执行：
     * 1. 格式/协议头校验 -> NOT_PAIRING_QR
     * 2. 已用防重放校验 -> RETURN_QR_ALREADY_USED
     * 3. 会话随机数匹配校验 -> SESSION_NONCE_MISMATCH
     * 4. 短有效期/时间戳校验 -> RETURN_QR_EXPIRED
     * 5. ECDH + HKDF-SHA256 + AES-256-GCM 解密 + 可选 zlib 解压 + 配置严格校验 + 大脑 ECDSA 验签 -> CRYPTO_VERIFY_FAILED
     * 通过后返回 PendingReturnPairing，必须经用户人工确认大脑指纹后才能落盘导入。
     */
    fun decryptAndVerifyReturnOffer(
        rawQrText: String,
        expectedSessionNonce: ByteArray?,
        phoneKeys: PhoneKeyProvider,
        usedOfferChecker: (offerDigestHex: String) -> Boolean,
        nowSec: Long = System.currentTimeMillis() / 1000L,
    ): ReturnQrVerifyResult {
        val trimmed = rawQrText.trim()
        if (!trimmed.startsWith(RETURN_QR_PREFIX)) {
            val detail = if (trimmed.startsWith(PHONE_QR_PREFIX)) {
                "这是手机端公钥二维码，请扫描大脑端生成的密文回程二维码"
            } else {
                "扫描到的内容不是 WishGhost 回程配对码，请确认二维码来源"
            }
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.NOT_PAIRING_QR,
                detailZh = detail,
                technicalReason = "missing_wg1r_prefix",
            )
        }

        val binary = runCatching {
            Base45Codec.decode(trimmed.substring(RETURN_QR_PREFIX.length))
        }.getOrElse { err ->
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.NOT_PAIRING_QR,
                detailZh = "二维码内容无法按配对格式解码，可能不是 WishGhost 回程码或图片过糊",
                technicalReason = "base45_decode_failed:${err.javaClass.simpleName}",
            )
        }

        if (binary.size < RETURN_HEADER_LEN + CryptoConstants.GCM_TAG_LEN + 1) {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.NOT_PAIRING_QR,
                detailZh = "二维码载荷长度不完整，不是有效的 WishGhost 回程码",
                technicalReason = "packet_too_short:${binary.size}",
            )
        }
        if (binary[0] != MAGIC_0 ||
            binary[1] != MAGIC_1 ||
            binary[2] != FORMAT_VERSION ||
            binary[3] != MSG_TYPE_RETURN_OFFER
        ) {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.NOT_PAIRING_QR,
                detailZh = "二维码协议版本或类型不匹配，请使用同版本大脑端重新生成回程码",
                technicalReason = "bad_header_magic_or_version",
            )
        }

        val offerDigestHex = sha256Hex(binary)
        if (usedOfferChecker(offerDigestHex)) {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.RETURN_QR_ALREADY_USED,
                detailZh = "该回程二维码已使用过，为防重放已永久作废；请刷新手机二维码重新配对",
                technicalReason = "offer_digest_already_used:${offerDigestHex.take(12)}",
            )
        }

        val flags = binary[4].toInt() and 0xFF
        val packetSessionNonce = binary.copyOfRange(5, 5 + SESSION_NONCE_LEN)
        val packetSessionHex = bytesToHex(packetSessionNonce)
        if (expectedSessionNonce == null ||
            expectedSessionNonce.size != SESSION_NONCE_LEN ||
            !ConstantTime.equals(packetSessionNonce, expectedSessionNonce)
        ) {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.SESSION_NONCE_MISMATCH,
                detailZh = "回程码会话随机数（${packetSessionHex.take(8)}）与当前手机配对会话不匹配，请截图最新手机二维码给大脑端重新生成",
                technicalReason = "session_nonce_mismatch",
            )
        }

        val issuedAtSec = be8ToLong(binary, 21)
        val expiresAtSec = be8ToLong(binary, 29)
        val ttlSec = expiresAtSec - issuedAtSec
        if (issuedAtSec <= 0L ||
            expiresAtSec <= issuedAtSec ||
            ttlSec > MAX_RETURN_TTL_SECONDS ||
            issuedAtSec > nowSec + MAX_CLOCK_SKEW_FUTURE_SECONDS
        ) {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.RETURN_QR_EXPIRED,
                detailZh = "回程码时间窗口非法（或手机/大脑时钟偏差过大），请校准时间后重新生成回程码",
                technicalReason = "invalid_time_window:ttl=$ttlSec",
            )
        }
        if (nowSec > expiresAtSec + MAX_CLOCK_SKEW_PAST_SECONDS) {
            val overdue = nowSec - expiresAtSec
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.RETURN_QR_EXPIRED,
                detailZh = "回程码已过期（超出有效期 ${overdue} 秒），请在大脑端重新生成新的回程码",
                technicalReason = "expired:overdue=$overdue",
            )
        }

        val header = binary.copyOfRange(0, RETURN_HEADER_LEN)
        val ephPubComp = binary.copyOfRange(37, 70)
        val gcmNonce = binary.copyOfRange(70, 82)
        val ctWithTag = binary.copyOfRange(82, binary.size)

        val ephemeralPubKey = runCatching {
            P256PointCodec.compressedToPublicKey(ephPubComp, "ephemeral_pubkey")
        }.getOrElse { err ->
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                detailZh = "回程码临时协商公钥非法，已拒绝",
                technicalReason = "invalid_ephemeral_pubkey:${err.javaClass.simpleName}",
            )
        }

        val phoneSignComp = runCatching {
            P256PointCodec.spkiBase64ToCompressed(phoneKeys.getSignPublicKeySpkiBase64())
        }.getOrElse {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                detailZh = "读取本机签名公钥失败",
                technicalReason = "phone_sign_pub_unavailable",
            )
        }
        val phoneEcdhComp = runCatching {
            P256PointCodec.spkiBase64ToCompressed(phoneKeys.getEcdhPublicKeySpkiBase64())
        }.getOrElse {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                detailZh = "读取本机协商公钥失败",
                technicalReason = "phone_ecdh_pub_unavailable",
            )
        }

        val decryptedRaw = try {
            val sharedSecret = phoneKeys.agreeEcdhSharedSecret(ephemeralPubKey)
            val aesKey = try {
                derivePairingAesKey(
                    sharedSecret = sharedSecret,
                    gcmNonce = gcmNonce,
                    sessionNonce = packetSessionNonce,
                    phoneSignPubComp = phoneSignComp,
                    phoneEcdhPubComp = phoneEcdhComp,
                )
            } finally {
                sharedSecret.fill(0)
            }
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    SecretKeySpec(aesKey, "AES"),
                    GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, gcmNonce),
                )
                cipher.updateAAD(header)
                cipher.doFinal(ctWithTag)
            } finally {
                aesKey.fill(0)
            }
        } catch (e: AEADBadTagException) {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                detailZh = "回程码密文认证失败：该回程码并非用本机公钥加密，或内容被篡改",
                technicalReason = "aead_bad_tag",
            )
        } catch (e: Exception) {
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                detailZh = "回程码解密失败，请确认使用本机最新公钥码生成回程码",
                technicalReason = "decrypt_failed:${e.javaClass.simpleName}",
            )
        }

        val isCompressed = (flags and FLAG_RETURN_ZLIB) != 0
        val plainBytes = try {
            if (isCompressed) inflateBounded(decryptedRaw, MAX_DECOMPRESSED_BYTES) else decryptedRaw
        } catch (e: Exception) {
            decryptedRaw.fill(0)
            return ReturnQrVerifyResult.Rejected(
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                detailZh = "回程码载荷解压失败，内容可能损坏",
                technicalReason = "zlib_inflate_failed:${e.javaClass.simpleName}",
            )
        }

        try {
            if (plainBytes.size <= P256PointCodec.RAW_RS_SIG_LEN) {
                return ReturnQrVerifyResult.Rejected(
                    category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                    detailZh = "回程码解密内容长度非法",
                    technicalReason = "plaintext_too_short",
                )
            }
            val payloadFieldsLen = plainBytes.size - P256PointCodec.RAW_RS_SIG_LEN
            val payloadFields = plainBytes.copyOfRange(0, payloadFieldsLen)
            val brainSigRaw64 = plainBytes.copyOfRange(payloadFieldsLen, plainBytes.size)

            val parsedBody = runCatching {
                parseReturnPlaintextFields(payloadFields, flags)
            }.getOrElse { err ->
                return ReturnQrVerifyResult.Rejected(
                    category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                    detailZh = "回程码字段解析失败：${err.message ?: "格式非法"}",
                    technicalReason = "body_parse_failed:${err.javaClass.simpleName}",
                )
            }

            // 严格验证大脑端 ECDSA P-256 签名（证明大脑端持有对应签名私钥，且绑定当前手机公钥与会话随机数）
            val brainSignPubKey = runCatching {
                PublicKeyCodec.fromSpkiBase64(parsedBody.brainSignPubKey, "brain_sign_pubkey")
            }.getOrElse {
                return ReturnQrVerifyResult.Rejected(
                    category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                    detailZh = "回程码中的大脑签名公钥格式非法",
                    technicalReason = "invalid_brain_sign_pubkey",
                )
            }

            val sigInput = buildReturnSigningInput(
                header = header,
                payloadFields = payloadFields,
                phoneSignPubComp = phoneSignComp,
                phoneEcdhPubComp = phoneEcdhComp,
            )
            val sigOk = runCatching {
                val derSig = P256PointCodec.raw64SignatureToDer(brainSigRaw64)
                val verifier = Signature.getInstance("SHA256withECDSA")
                verifier.initVerify(brainSignPubKey)
                verifier.update(sigInput)
                verifier.verify(derSig)
            }.getOrDefault(false)
            if (!sigOk) {
                return ReturnQrVerifyResult.Rejected(
                    category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                    detailZh = "大脑签名验签失败：无法确认该回程码由对应大脑私钥签发，已拒绝导入",
                    technicalReason = "brain_ecdsa_verify_failed",
                )
            }

            // 复用现有 PairingConfigParser 的全部严格校验规则（wss://、device_token、nodeId、P-256、tls_ca_pem）
            val validated = PairingConfigParser.parseAndValidate(PairingConfigParser.toJson(parsedBody))
            val validConfig = when (validated) {
                is PairingParseResult.Valid -> validated.config
                is PairingParseResult.Invalid -> {
                    return ReturnQrVerifyResult.Rejected(
                        category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                        detailZh = "回程码配置项未通过安全校验：${validated.errors.firstOrNull().orEmpty()}",
                        technicalReason = "pairing_config_validation_failed",
                    )
                }
            }

            val brainSignFp = PublicKeyCodec.shortFingerprint(validConfig.brainSignPubKey)
            val brainEcdhFp = PublicKeyCodec.shortFingerprint(validConfig.effectiveBrainEcdhPubKey())

            return ReturnQrVerifyResult.VerifiedPendingConfirmation(
                PendingReturnPairing(
                    config = validConfig,
                    offerDigestHex = offerDigestHex,
                    sessionNonceHex = packetSessionHex,
                    issuedAtSec = issuedAtSec,
                    expiresAtSec = expiresAtSec,
                    brainSignFingerprint = brainSignFp,
                    brainEcdhFingerprint = brainEcdhFp,
                    binaryBytes = binary.size,
                    compressed = isCompressed,
                ),
            )
        } finally {
            decryptedRaw.fill(0)
            plainBytes.fill(0)
        }
    }

    /**
     * 强制执行“人工核对大脑指纹后才允许落盘导入”的提交闸门：
     * - 未提供或指纹不匹配 -> 返回 FINGERPRINT_UNCONFIRMED，绝不写入配置存储或消费会话；
     * - 确认阶段过期/已用/会话已轮换 -> 返回对应拒绝分类，绝不写入配置存储；
     * - 全部校验通过后才写入加密配置并立即消费回程码摘要、轮换会话随机数。
     */
    fun commitVerifiedReturnPairing(
        pending: PendingReturnPairing,
        confirmedBrainFingerprint: String?,
        configStore: PairingConfigStorage,
        sessionStore: PairingSessionStorage,
        nowSec: Long = System.currentTimeMillis() / 1000L,
    ): ReturnPairingCommitResult {
        val cleanedFp = confirmedBrainFingerprint?.trim()?.lowercase().orEmpty()
        val expectedSign = pending.brainSignFingerprint.trim().lowercase()
        val expectedBoth = "$expectedSign:${pending.brainEcdhFingerprint.trim().lowercase()}"
        if (cleanedFp.isEmpty() || (cleanedFp != expectedSign && cleanedFp != expectedBoth)) {
            return ReturnPairingCommitResult.Rejected(
                category = PairingFailureCategory.FINGERPRINT_UNCONFIRMED,
                detailZh = "未确认大脑公钥指纹一致，本次配对未导入，原有配对配置未受任何影响。",
                technicalReason = "fingerprint_not_confirmed",
            )
        }
        if (nowSec > pending.expiresAtSec + MAX_CLOCK_SKEW_PAST_SECONDS) {
            return ReturnPairingCommitResult.Rejected(
                category = PairingFailureCategory.RETURN_QR_EXPIRED,
                detailZh = "确认时回程二维码已超过有效期，请在大脑端重新生成新的回程码。",
                technicalReason = "expired_at_confirmation",
            )
        }
        if (sessionStore.isOfferDigestUsed(pending.offerDigestHex)) {
            return ReturnPairingCommitResult.Rejected(
                category = PairingFailureCategory.RETURN_QR_ALREADY_USED,
                detailZh = "该回程二维码已被消费使用，防重放已拒绝重复导入。",
                technicalReason = "already_used_at_confirmation",
            )
        }
        val activeNonceHex = sessionStore.getActiveSessionNonce()?.let { bytesToHex(it) }
        if (activeNonceHex == null || !ConstantTime.equals(activeNonceHex, pending.sessionNonceHex)) {
            return ReturnPairingCommitResult.Rejected(
                category = PairingFailureCategory.SESSION_NONCE_MISMATCH,
                detailZh = "确认前手机会话码已刷新或失效，请使用最新手机二维码重新配对。",
                technicalReason = "session_rotated_before_confirmation",
            )
        }
        val importResult = configStore.importPairing(pending.config)
        sessionStore.markOfferConsumedAndRotate(pending.offerDigestHex)
        return ReturnPairingCommitResult.Committed(pending.config, importResult)
    }

    /**
     * 供 JVM 单测与沙盒联调模拟大脑端签发密文回程码（与 Python brain_client/qr_pairing.py 逐字节兼容）。
     */
    internal fun sealReturnOfferForTest(
        phoneOffer: PhoneQrOffer,
        config: PairingConfig,
        brainSignPrivateKey: PrivateKey,
        issuedAtSec: Long = System.currentTimeMillis() / 1000L,
        ttlSeconds: Long = DEFAULT_RETURN_TTL_SECONDS,
        forceCompression: Boolean? = null,
    ): String {
        require(ttlSeconds in 1L..MAX_RETURN_TTL_SECONDS) { "ttlSeconds 必须在 1..$MAX_RETURN_TTL_SECONDS" }
        val expiresAtSec = issuedAtSec + ttlSeconds

        val phoneSignComp = P256PointCodec.spkiBase64ToCompressed(phoneOffer.phoneSignPubKeySpkiB64)
        val phoneEcdhComp = P256PointCodec.spkiBase64ToCompressed(phoneOffer.phoneEcdhPubKeySpkiB64)
        val phoneEcdhPubKey = P256PointCodec.compressedToPublicKey(phoneEcdhComp, "phone_ecdh_pubkey")

        val brainSignComp = P256PointCodec.spkiBase64ToCompressed(config.brainSignPubKey)
        val brainEcdhComp = P256PointCodec.spkiBase64ToCompressed(config.effectiveBrainEcdhPubKey())
        val separateEcdh = !brainSignComp.contentEquals(brainEcdhComp)
        val caDers = if (!config.tlsCaPem.isNullOrBlank()) pemCertsToDerList(config.tlsCaPem) else emptyList()

        val baseFlags = (if (separateEcdh) FLAG_RETURN_SEPARATE_ECDH else 0) or
            (if (caDers.isNotEmpty()) FLAG_RETURN_HAS_TLS_CA else 0)

        val payloadFields = buildReturnPlaintextFields(
            config = config,
            brainSignComp = brainSignComp,
            brainEcdhComp = if (separateEcdh) brainEcdhComp else null,
            caDers = caDers,
        )

        val ephKpg = KeyPairGenerator.getInstance("EC")
        ephKpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        val ephPair = ephKpg.generateKeyPair()
        val ephComp = P256PointCodec.spkiBase64ToCompressed(PublicKeyCodec.toSpkiBase64(ephPair.public))
        val gcmNonce = ByteArray(CryptoConstants.GCM_NONCE_LEN).also { secureRandom.nextBytes(it) }

        val headerBase = buildReturnHeader(
            flags = baseFlags,
            sessionNonce = phoneOffer.sessionNonce,
            issuedAtSec = issuedAtSec,
            expiresAtSec = expiresAtSec,
            ephPubComp = ephComp,
            gcmNonce = gcmNonce,
        )

        val sigInput = buildReturnSigningInput(
            header = headerBase,
            payloadFields = payloadFields,
            phoneSignPubComp = phoneSignComp,
            phoneEcdhPubComp = phoneEcdhComp,
        )
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(brainSignPrivateKey)
        signer.update(sigInput)
        val rawSig64 = P256PointCodec.derSignatureToRaw64(signer.sign())

        val plainBytes = ByteArray(payloadFields.size + rawSig64.size)
        System.arraycopy(payloadFields, 0, plainBytes, 0, payloadFields.size)
        System.arraycopy(rawSig64, 0, plainBytes, payloadFields.size, rawSig64.size)

        val compressedBytes = deflateZlib(plainBytes)
        val useZlib = forceCompression ?: (compressedBytes.size < plainBytes.size)
        val finalFlags = if (useZlib) (baseFlags or FLAG_RETURN_ZLIB) else baseFlags
        val finalPlain = if (useZlib) compressedBytes else plainBytes
        val finalHeader = headerBase.copyOf().also { it[4] = finalFlags.toByte() }

        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ephPair.private)
        ka.doPhase(phoneEcdhPubKey, true)
        val sharedSecret = normalizeP256SharedSecret(ka.generateSecret())
        val aesKey = try {
            derivePairingAesKey(
                sharedSecret = sharedSecret,
                gcmNonce = gcmNonce,
                sessionNonce = phoneOffer.sessionNonce,
                phoneSignPubComp = phoneSignComp,
                phoneEcdhPubComp = phoneEcdhComp,
            )
        } finally {
            sharedSecret.fill(0)
        }

        val ctWithTag = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(aesKey, "AES"),
                GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, gcmNonce),
            )
            cipher.updateAAD(finalHeader)
            cipher.doFinal(finalPlain)
        } finally {
            aesKey.fill(0)
        }

        val packet = ByteArray(finalHeader.size + ctWithTag.size)
        System.arraycopy(finalHeader, 0, packet, 0, finalHeader.size)
        System.arraycopy(ctWithTag, 0, packet, finalHeader.size, ctWithTag.size)
        return RETURN_QR_PREFIX + Base45Codec.encode(packet)
    }

    private fun buildReturnHeader(
        flags: Int,
        sessionNonce: ByteArray,
        issuedAtSec: Long,
        expiresAtSec: Long,
        ephPubComp: ByteArray,
        gcmNonce: ByteArray,
    ): ByteArray {
        val out = ByteArrayOutputStream(RETURN_HEADER_LEN)
        out.write(MAGIC_0.toInt())
        out.write(MAGIC_1.toInt())
        out.write(FORMAT_VERSION.toInt())
        out.write(MSG_TYPE_RETURN_OFFER.toInt())
        out.write(flags and 0xFF)
        out.write(sessionNonce)
        out.write(longToBe8(issuedAtSec))
        out.write(longToBe8(expiresAtSec))
        out.write(ephPubComp)
        out.write(gcmNonce)
        return out.toByteArray()
    }

    private fun buildReturnPlaintextFields(
        config: PairingConfig,
        brainSignComp: ByteArray,
        brainEcdhComp: ByteArray?,
        caDers: List<ByteArray>,
    ): ByteArray {
        val out = ByteArrayOutputStream(256)
        writeLen16Utf8(out, config.relayUrl)
        writeLen8Utf8(out, config.deviceId)
        writeLen8Utf8(out, config.brainId)
        writeLen16Utf8(out, config.deviceToken)
        out.write(brainSignComp)
        if (brainEcdhComp != null) {
            out.write(brainEcdhComp)
        }
        if (caDers.isNotEmpty()) {
            require(caDers.size <= 8) { "CA 证书数量超过上限" }
            out.write(caDers.size)
            for (der in caDers) {
                writeU16(out, der.size)
                out.write(der)
            }
        }
        return out.toByteArray()
    }

    private fun parseReturnPlaintextFields(fields: ByteArray, flags: Int): PairingConfig {
        val buf = ByteBuffer.wrap(fields).order(ByteOrder.BIG_ENDIAN)
        val relayUrl = readLen16Utf8(buf)
        val deviceId = readLen8Utf8(buf)
        val brainId = readLen8Utf8(buf)
        val deviceToken = readLen16Utf8(buf)

        require(buf.remaining() >= P256PointCodec.COMPRESSED_POINT_LEN) { "缺少大脑签名公钥" }
        val brainSignComp = ByteArray(P256PointCodec.COMPRESSED_POINT_LEN).also { buf.get(it) }
        val brainSignSpkiB64 = P256PointCodec.compressedToSpkiBase64(brainSignComp)

        val separateEcdh = (flags and FLAG_RETURN_SEPARATE_ECDH) != 0
        val brainEcdhSpkiB64 = if (separateEcdh) {
            require(buf.remaining() >= P256PointCodec.COMPRESSED_POINT_LEN) { "缺少大脑协商公钥" }
            val ecdhComp = ByteArray(P256PointCodec.COMPRESSED_POINT_LEN).also { buf.get(it) }
            P256PointCodec.compressedToSpkiBase64(ecdhComp)
        } else {
            null
        }

        val hasTlsCa = (flags and FLAG_RETURN_HAS_TLS_CA) != 0
        val tlsCaPem = if (hasTlsCa) {
            require(buf.remaining() >= 1) { "缺少 CA 证书数量" }
            val count = buf.get().toInt() and 0xFF
            require(count in 1..8) { "CA 证书数量非法: $count" }
            val pems = ArrayList<String>(count)
            repeat(count) {
                require(buf.remaining() >= 2) { "CA 证书长度截断" }
                val certLen = buf.short.toInt() and 0xFFFF
                require(certLen in 64..8192 && buf.remaining() >= certLen) { "CA 证书长度非法" }
                val der = ByteArray(certLen).also { buf.get(it) }
                pems.add(derCertToPem(der))
            }
            pems.joinToString("\n")
        } else {
            null
        }

        require(!buf.hasRemaining()) { "回程码载荷存在未解析尾字节: ${buf.remaining()}" }
        return PairingConfig(
            relayUrl = relayUrl,
            deviceToken = deviceToken,
            brainSignPubKey = brainSignSpkiB64,
            brainEcdhPubKey = brainEcdhSpkiB64,
            deviceId = deviceId,
            brainId = brainId,
            tlsCaPem = tlsCaPem,
        )
    }

    private fun derivePairingAesKey(
        sharedSecret: ByteArray,
        gcmNonce: ByteArray,
        sessionNonce: ByteArray,
        phoneSignPubComp: ByteArray,
        phoneEcdhPubComp: ByteArray,
    ): ByteArray {
        val info = ByteArrayOutputStream(
            HKDF_INFO_PREFIX.size + sessionNonce.size + phoneSignPubComp.size + phoneEcdhPubComp.size,
        ).apply {
            write(HKDF_INFO_PREFIX)
            write(sessionNonce)
            write(phoneSignPubComp)
            write(phoneEcdhPubComp)
        }.toByteArray()
        return HkdfSha256.derive(ikm = sharedSecret, salt = gcmNonce, info = info, length = 32)
    }

    private fun buildReturnSigningInput(
        header: ByteArray,
        payloadFields: ByteArray,
        phoneSignPubComp: ByteArray,
        phoneEcdhPubComp: ByteArray,
    ): ByteArray {
        val headerCanonical = header.copyOf()
        // 屏蔽传输压缩位 (bit 0)，使签名覆盖全部业务/路由/时间/会话字段且与是否 zlib 压缩无关
        headerCanonical[4] = (headerCanonical[4].toInt() and FLAG_RETURN_ZLIB.inv()).toByte()
        return ByteArrayOutputStream(
            RETURN_SIG_DOMAIN.size + headerCanonical.size + payloadFields.size +
                phoneSignPubComp.size + phoneEcdhPubComp.size,
        ).apply {
            write(RETURN_SIG_DOMAIN)
            write(headerCanonical)
            write(payloadFields)
            write(phoneSignPubComp)
            write(phoneEcdhPubComp)
        }.toByteArray()
    }

    private fun deflateZlib(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION)
        try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream(data.size)
            val buf = ByteArray(1024)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n)
            }
            return out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun inflateBounded(data: ByteArray, maxBytes: Int): ByteArray {
        val inflater = Inflater()
        try {
            inflater.setInput(data)
            val out = ByteArrayOutputStream(minOf(maxBytes, maxOf(256, data.size * 2)))
            val buf = ByteArray(1024)
            var total = 0
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n > 0) {
                    total += n
                    require(total <= maxBytes) { "解压后数据超出安全上限 ($maxBytes 字节)" }
                    out.write(buf, 0, n)
                } else if (inflater.needsInput() || inflater.needsDictionary()) {
                    throw IllegalArgumentException("压缩流不完整")
                }
            }
            require(inflater.remaining == 0) { "压缩流存在多余尾字节" }
            return out.toByteArray()
        } finally {
            inflater.end()
        }
    }

    private fun derCertToPem(der: ByteArray): String {
        val b64 = Base64Strict.encode(der).chunked(64).joinToString("\n")
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----"
    }

    private fun pemCertsToDerList(pem: String): List<ByteArray> {
        val regex = Regex("-----BEGIN CERTIFICATE-----([\\s\\S]*?)-----END CERTIFICATE-----")
        val matches = regex.findAll(pem).toList()
        require(matches.isNotEmpty()) { "tls_ca_pem 未找到有效 PEM 证书块" }
        return matches.map { m ->
            val cleaned = m.groupValues[1].replace(Regex("\\s+"), "")
            Base64Strict.decode(cleaned, "tls_ca_pem")
        }
    }

    private fun sanitizeHint(hint: String): String {
        if (hint.isBlank()) return ""
        val clean = hint.trim().filter { ch -> !ch.isISOControl() }
        val bytes = clean.toByteArray(Charsets.UTF_8)
        if (bytes.size <= MAX_DEVICE_HINT_BYTES) return clean
        var end = clean.length
        while (end > 0 && clean.substring(0, end).toByteArray(Charsets.UTF_8).size > MAX_DEVICE_HINT_BYTES) {
            end--
        }
        return clean.substring(0, end)
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        require(value in 0..0xFFFF) { "uint16 越界: $value" }
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeLen8Utf8(out: ByteArrayOutputStream, text: String) {
        val bytes = text.toByteArray(Charsets.UTF_8)
        require(bytes.size <= 0xFF) { "字段超过 255 字节" }
        out.write(bytes.size)
        out.write(bytes)
    }

    private fun writeLen16Utf8(out: ByteArrayOutputStream, text: String) {
        val bytes = text.toByteArray(Charsets.UTF_8)
        writeU16(out, bytes.size)
        out.write(bytes)
    }

    private fun readLen8Utf8(buf: ByteBuffer): String {
        require(buf.remaining() >= 1) { "字段长度截断" }
        val len = buf.get().toInt() and 0xFF
        require(buf.remaining() >= len) { "字段内容截断" }
        val bytes = ByteArray(len).also { buf.get(it) }
        return String(bytes, Charsets.UTF_8)
    }

    private fun readLen16Utf8(buf: ByteBuffer): String {
        require(buf.remaining() >= 2) { "字段长度截断" }
        val len = buf.short.toInt() and 0xFFFF
        require(buf.remaining() >= len) { "字段内容截断" }
        val bytes = ByteArray(len).also { buf.get(it) }
        return String(bytes, Charsets.UTF_8)
    }

    private fun longToBe8(value: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array()

    private fun be8ToLong(bytes: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(bytes, offset, 8).order(ByteOrder.BIG_ENDIAN).long

    internal fun sha256Hex(bytes: ByteArray): String =
        bytesToHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    internal fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }
}
