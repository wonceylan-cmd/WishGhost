package io.github.wonceylan.wishghost.crypto

import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class OpenedEnvelope(
    val envelope: OuterEnvelope,
    val innerJson: JsonObject,
)

/**
 * E2EE 密文信封编解码器，严格遵循 phone-executor/docs/protocol.md 第 3–4 节：
 * - 发送方：临时 ECDH P-256 + HKDF-SHA256 + AES-256-GCM(AAD) -> Encrypt-then-Sign (ECDSA P-256 SHA-256 DER)
 * - 接收方：严格按「结构路由 -> 时间戳/过期 -> ECDSA 验签 -> 防重放 -> ECDH+AES-GCM 解密 -> 记录防重放」顺序执行
 */
object EnvelopeCodec {

    private val secureRandom = SecureRandom()

    val protocolJson = Json {
        ignoreUnknownKeys = false
        encodeDefaults = true
        explicitNulls = false
    }

    val lenientInnerJson = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    /**
     * 规范化 AAD 串（protocol.md §4.1），与 Python brain_client.crypto.build_aad 逐字符对齐。
     */
    fun buildAad(
        v: Int,
        msgType: String,
        taskId: String,
        seq: Long,
        senderId: String,
        recipientId: String,
        issuedAt: Long,
        expiresAt: Long,
        ephemeralPubKey: String,
        nonce: String,
    ): String = listOf(
        CryptoConstants.AAD_DOMAIN,
        v.toString(),
        msgType,
        taskId,
        seq.toString(),
        senderId,
        recipientId,
        issuedAt.toString(),
        expiresAt.toString(),
        ephemeralPubKey,
        nonce,
    ).joinToString(separator = "\n")

    /**
     * 构造、加密并签名外层信封（Encrypt-then-Sign）。
     */
    fun sealEnvelope(
        msgType: String,
        taskId: String,
        seq: Long,
        senderId: String,
        recipientId: String,
        innerPayloadJson: String,
        senderKeys: PhoneKeyProvider,
        recipientEcdhPubKey: PublicKey,
        issuedAtSec: Long = System.currentTimeMillis() / 1000L,
        ttlSeconds: Long = CryptoConstants.DEFAULT_TTL_SECONDS,
    ): OuterEnvelope {
        if (msgType != CryptoConstants.MSG_TYPE_REQUEST &&
            msgType != CryptoConstants.MSG_TYPE_RESPONSE &&
            msgType != CryptoConstants.MSG_TYPE_EVENT_UI_CHANGED &&
            msgType != CryptoConstants.MSG_TYPE_EVENT_NOTIFICATION &&
            msgType != CryptoConstants.MSG_TYPE_EVENT_HANDOFF &&
            msgType != CryptoConstants.MSG_TYPE_EVENT_MIRROR_CHUNK
        ) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "非法 msg_type: $msgType")
        }
        if (!CryptoConstants.isValidSafeId(taskId, 8, 64)) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "非法 task_id: $taskId")
        }
        if (seq < 1L) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "seq 必须为正整数")
        }
        if (!CryptoConstants.isValidSafeId(senderId, 1, 64) || !CryptoConstants.isValidSafeId(recipientId, 1, 64)) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "sender_id 或 recipient_id 非法")
        }
        if (issuedAtSec <= 0L || ttlSeconds !in 0L..CryptoConstants.MAX_TTL_SECONDS) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_TIMESTAMP, "信封时间戳或 TTL 非法")
        }
        val expiresAtSec = issuedAtSec + ttlSeconds

        // 1. 逐包临时 P-256 密钥对（前向保密）
        val ephKpg = KeyPairGenerator.getInstance("EC")
        ephKpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        val ephPair = ephKpg.generateKeyPair()
        val ephPubB64 = PublicKeyCodec.toSpkiBase64(ephPair.public)

        // 2. 原始 ECDH 共享秘密 + HKDF-SHA256 派生 AES-256 密钥
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ephPair.private)
        ka.doPhase(recipientEcdhPubKey, true)
        val sharedSecret = normalizeP256SharedSecret(ka.generateSecret())

        val nonceBytes = ByteArray(CryptoConstants.GCM_NONCE_LEN).also { secureRandom.nextBytes(it) }
        val nonceB64 = Base64Strict.encode(nonceBytes)

        val aadStr = buildAad(
            v = CryptoConstants.PROTOCOL_VERSION,
            msgType = msgType,
            taskId = taskId,
            seq = seq,
            senderId = senderId,
            recipientId = recipientId,
            issuedAt = issuedAtSec,
            expiresAt = expiresAtSec,
            ephemeralPubKey = ephPubB64,
            nonce = nonceB64,
        )
        val aadBytes = aadStr.toByteArray(Charsets.UTF_8)

        val aesKey = try {
            HkdfSha256.deriveEnvelopeAesKey(sharedSecret, nonceBytes, senderId, recipientId)
        } finally {
            sharedSecret.fill(0)
        }

        // 3. AES-256-GCM 加密（输出密文 || 16 字节 Tag）
        val ctWithTag = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(aesKey, "AES"),
                GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, nonceBytes),
            )
            cipher.updateAAD(aadBytes)
            cipher.doFinal(innerPayloadJson.toByteArray(Charsets.UTF_8))
        } finally {
            aesKey.fill(0)
        }
        val ciphertextB64 = Base64Strict.encode(ctWithTag)

        // 4. Encrypt-then-Sign（ECDSA P-256 SHA-256 ASN.1 DER）
        val signingInput = "$aadStr\n$ciphertextB64".toByteArray(Charsets.UTF_8)
        val signatureDer = senderKeys.signEcdsaSha256Der(signingInput)
        val signatureB64 = Base64Strict.encode(signatureDer)

        val envelope = OuterEnvelope(
            v = CryptoConstants.PROTOCOL_VERSION,
            msgType = msgType,
            taskId = taskId,
            seq = seq,
            senderId = senderId,
            recipientId = recipientId,
            issuedAt = issuedAtSec,
            expiresAt = expiresAtSec,
            ephemeralPubKey = ephPubB64,
            nonce = nonceB64,
            ciphertext = ciphertextB64,
            signature = signatureB64,
        )

        val encodedBytes = encodeEnvelopeJson(envelope).toByteArray(Charsets.UTF_8)
        if (encodedBytes.size > CryptoConstants.MAX_ENVELOPE_BYTES) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "响应信封超出 256 KiB 上限（${encodedBytes.size} 字节）",
            )
        }
        return envelope
    }

    fun encodeEnvelopeJson(envelope: OuterEnvelope): String = protocolJson.encodeToString(envelope)

    /**
     * 严格按 protocol.md §4.4 顺序验签、防重放并解密外层信封。
     */
    fun openEnvelope(
        rawEnvelopeJson: String,
        expectedMsgType: String,
        expectedSenderId: String,
        expectedRecipientId: String,
        senderSignPubKey: PublicKey,
        recipientKeys: PhoneKeyProvider,
        replayStore: ReplayProtectionStore? = null,
        expectedTaskId: String? = null,
        expectedSeq: Long? = null,
        nowSec: Long = System.currentTimeMillis() / 1000L,
    ): OpenedEnvelope {
        val rawBytes = rawEnvelopeJson.toByteArray(Charsets.UTF_8)
        if (rawBytes.size > CryptoConstants.MAX_ENVELOPE_BYTES) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "信封大小超过 256 KiB 限制")
        }

        val env = try {
            lenientInnerJson.decodeFromString<OuterEnvelope>(rawEnvelopeJson)
        } catch (e: Exception) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "信封 JSON 解析失败", e)
        }

        return openEnvelope(
            env = env,
            expectedMsgType = expectedMsgType,
            expectedSenderId = expectedSenderId,
            expectedRecipientId = expectedRecipientId,
            senderSignPubKey = senderSignPubKey,
            recipientKeys = recipientKeys,
            replayStore = replayStore,
            expectedTaskId = expectedTaskId,
            expectedSeq = expectedSeq,
            nowSec = nowSec,
        )
    }

    fun openEnvelope(
        env: OuterEnvelope,
        expectedMsgType: String,
        expectedSenderId: String,
        expectedRecipientId: String,
        senderSignPubKey: PublicKey,
        recipientKeys: PhoneKeyProvider,
        replayStore: ReplayProtectionStore? = null,
        expectedTaskId: String? = null,
        expectedSeq: Long? = null,
        nowSec: Long = System.currentTimeMillis() / 1000L,
    ): OpenedEnvelope {
        // Step 1: 结构与路由校验
        if (env.v != CryptoConstants.PROTOCOL_VERSION) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "不支持的协议版本: ${env.v}")
        }
        if (!ConstantTime.equals(env.msgType, expectedMsgType)) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "msg_type 不匹配: ${env.msgType}")
        }
        if (!CryptoConstants.isValidSafeId(env.taskId, 8, 64)) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "非法 task_id")
        }
        if (env.seq < 1L) {
            throw ProtocolCryptoException(ErrorCodes.ERR_REPLAY_DETECTED, "seq 必须为正整数")
        }
        if (!CryptoConstants.isValidSafeId(env.senderId, 1, 64) ||
            !CryptoConstants.isValidSafeId(env.recipientId, 1, 64)
        ) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "sender_id 或 recipient_id 含非法字符")
        }
        if (!ConstantTime.equals(env.recipientId, expectedRecipientId)) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "recipient_id 不匹配本机标识")
        }
        if (!ConstantTime.equals(env.senderId, expectedSenderId)) {
            throw ProtocolCryptoException(ErrorCodes.ERR_INVALID_PARAMS, "sender_id 不匹配已配对对端")
        }

        val ephemeralPubKey = PublicKeyCodec.fromSpkiBase64(env.ephemeralPubKey, "ephemeral_pubkey")
        val nonceBytes = Base64Strict.decode(env.nonce, "nonce")
        if (nonceBytes.size != CryptoConstants.GCM_NONCE_LEN) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_PARAMS,
                "nonce 长度非法: 期望 ${CryptoConstants.GCM_NONCE_LEN} 字节，实际 ${nonceBytes.size} 字节",
            )
        }
        val ctWithTag = Base64Strict.decode(env.ciphertext, "ciphertext")
        if (ctWithTag.size < CryptoConstants.GCM_TAG_LEN) {
            throw ProtocolCryptoException(ErrorCodes.ERR_DECRYPT_FAILED, "ciphertext 长度小于 16 字节认证标签")
        }
        val signatureDer = Base64Strict.decode(env.signature, "signature")

        // Step 2: 时间戳与过期校验（容忍 ±15s 时钟漂移，最大 TTL 300s）
        if (env.issuedAt <= 0L ||
            env.issuedAt > nowSec + CryptoConstants.MAX_CLOCK_SKEW_SECONDS ||
            env.expiresAt < env.issuedAt ||
            (env.expiresAt - env.issuedAt) > CryptoConstants.MAX_TTL_SECONDS
        ) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_INVALID_TIMESTAMP,
                "时间戳非法: issued_at=${env.issuedAt}, expires_at=${env.expiresAt}, now=$nowSec",
            )
        }
        if (nowSec > env.expiresAt + CryptoConstants.MAX_CLOCK_SKEW_SECONDS) {
            throw ProtocolCryptoException(
                ErrorCodes.ERR_ENVELOPE_EXPIRED,
                "信封已过期: expires_at=${env.expiresAt}, now=$nowSec",
            )
        }

        // Step 3: ECDSA P-256 验签（严格先于任何解密操作）
        val aadStr = buildAad(
            v = env.v,
            msgType = env.msgType,
            taskId = env.taskId,
            seq = env.seq,
            senderId = env.senderId,
            recipientId = env.recipientId,
            issuedAt = env.issuedAt,
            expiresAt = env.expiresAt,
            ephemeralPubKey = env.ephemeralPubKey,
            nonce = env.nonce,
        )
        val signingInput = "$aadStr\n${env.ciphertext}".toByteArray(Charsets.UTF_8)
        val signatureValid = try {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(senderSignPubKey)
            verifier.update(signingInput)
            verifier.verify(signatureDer)
        } catch (e: Exception) {
            throw ProtocolCryptoException(ErrorCodes.ERR_BAD_SIGNATURE, "ECDSA 验签异常", e)
        }
        if (!signatureValid) {
            throw ProtocolCryptoException(ErrorCodes.ERR_BAD_SIGNATURE, "ECDSA P-256 签名校验失败")
        }

        // Step 4: 防重放校验
        if (expectedTaskId != null && !ConstantTime.equals(env.taskId, expectedTaskId)) {
            throw ProtocolCryptoException(ErrorCodes.ERR_REPLAY_DETECTED, "task_id 不匹配挂起请求")
        }
        if (expectedSeq != null && env.seq != expectedSeq) {
            throw ProtocolCryptoException(ErrorCodes.ERR_REPLAY_DETECTED, "seq 不匹配挂起请求")
        }
        replayStore?.check(
            msgType = env.msgType,
            taskId = env.taskId,
            senderId = env.senderId,
            seq = env.seq,
            nowSec = nowSec,
        )

        // Step 5: ECDH + HKDF-SHA256 + AES-256-GCM 解密
        val plaintextBytes = try {
            val sharedSecret = recipientKeys.agreeEcdhSharedSecret(ephemeralPubKey)
            val aesKey = try {
                HkdfSha256.deriveEnvelopeAesKey(sharedSecret, nonceBytes, env.senderId, env.recipientId)
            } finally {
                sharedSecret.fill(0)
            }
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    SecretKeySpec(aesKey, "AES"),
                    GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, nonceBytes),
                )
                cipher.updateAAD(aadStr.toByteArray(Charsets.UTF_8))
                cipher.doFinal(ctWithTag)
            } finally {
                aesKey.fill(0)
            }
        } catch (e: ProtocolCryptoException) {
            throw e
        } catch (e: AEADBadTagException) {
            throw ProtocolCryptoException(ErrorCodes.ERR_DECRYPT_FAILED, "AES-256-GCM 解密或 AAD 认证失败", e)
        } catch (e: Exception) {
            throw ProtocolCryptoException(ErrorCodes.ERR_DECRYPT_FAILED, "密钥协商或解密失败", e)
        }

        val innerObj = try {
            lenientInnerJson.parseToJsonElement(String(plaintextBytes, Charsets.UTF_8)) as? JsonObject
                ?: throw ProtocolCryptoException(ErrorCodes.ERR_DECRYPT_FAILED, "解密后内层载荷必须为 JSON 对象")
        } catch (e: ProtocolCryptoException) {
            throw e
        } catch (e: Exception) {
            throw ProtocolCryptoException(ErrorCodes.ERR_DECRYPT_FAILED, "解密后内层 JSON 解析失败", e)
        } finally {
            plaintextBytes.fill(0)
        }

        // Step 6: 验签与解密全部通过后，正式提交防重放记录
        replayStore?.record(
            msgType = env.msgType,
            taskId = env.taskId,
            senderId = env.senderId,
            seq = env.seq,
            expiresAtSec = env.expiresAt,
            nowSec = nowSec,
        )

        return OpenedEnvelope(envelope = env, innerJson = innerObj)
    }
}
