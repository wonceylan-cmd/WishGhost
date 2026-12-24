package io.github.wonceylan.wishghost.pairing

import android.content.Context
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.PhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.ConnectionState
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.transport.RelayUrlBuilder
import io.github.wonceylan.wishghost.transport.TlsConfigFactory
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.security.SecureRandom
import java.security.Signature
import java.util.Base64
import java.util.concurrent.TimeUnit

data class PairingSelfCheckReport(
    val relayPassed: Boolean,
    val relayStatusZh: String,
    val relayReasonCode: String,
    val signPassed: Boolean,
    val signStatusZh: String,
    val signReasonCode: String,
    val notificationGranted: Boolean,
    val notificationStatusZh: String,
    val phoneSignFingerprint: String?,
    val phoneEcdhFingerprint: String?,
    val brainSignFingerprint: String?,
    val relayUrl: String?,
    val paused: Boolean,
    val timestampMs: Long = System.currentTimeMillis(),
) {
    val allCorePassed: Boolean
        get() = relayPassed && signPassed

    val primaryFailureCategory: PairingFailureCategory?
        get() = when {
            !relayPassed -> PairingFailureCategory.RELAY_UNREACHABLE
            !signPassed -> PairingFailureCategory.CRYPTO_VERIFY_FAILED
            !notificationGranted -> PairingFailureCategory.NOTIFICATION_PERMISSION_OFF
            else -> null
        }

    fun summaryZh(): String = buildString {
        append(if (relayPassed) "中继连通：通过" else "中继连通：失败")
        append(" · ")
        append(if (signPassed) "签名验通：通过" else "签名验通：失败")
        if (!notificationGranted) {
            append(" · 通知权限未开启")
        }
    }
}

/**
 * 配对完成后的自动自检器：
 * 1. 签名验通：验证 Android Keystore ECDSA 签名+验签闭环、已导入大脑 P-256 公钥合法性以及 E2EE 信封加密签名闭环；
 * 2. 中继连通：优先复用常驻 WSS 连接结果（避免踢掉同 device_id 在线连接），未连通时执行一次性 WSS 握手探测；
 * 3. 通知权限状态检测：提示后台保活所需的通知权限状态。
 */
object PairingSelfChecker {

    private val secureRandom = SecureRandom()

    suspend fun run(
        context: Context,
        config: PairingConfig,
        phoneKeys: PhoneKeyProvider,
        isPaused: Boolean,
        auditStore: SqliteAuditLogStore? = null,
    ): PairingSelfCheckReport = withContext(Dispatchers.IO) {
        val signResult = verifySignatureAndEnvelopeCrypto(config, phoneKeys)
        val relayResult = verifyRelayConnectivity(config, isPaused)
        val notifGranted = PairingUiStyle.isNotificationPermissionGranted(context)
        val notifStatus = if (notifGranted) {
            "已开启（常驻通知与后台保活就绪）"
        } else {
            "未开启（建议点击「开启通知权限」以防后台连接被回收）"
        }

        val report = PairingSelfCheckReport(
            relayPassed = relayResult.passed,
            relayStatusZh = relayResult.messageZh,
            relayReasonCode = relayResult.reasonCode,
            signPassed = signResult.passed,
            signStatusZh = signResult.messageZh,
            signReasonCode = signResult.reasonCode,
            notificationGranted = notifGranted,
            notificationStatusZh = notifStatus,
            phoneSignFingerprint = signResult.phoneSignFp,
            phoneEcdhFingerprint = signResult.phoneEcdhFp,
            brainSignFingerprint = signResult.brainSignFp,
            relayUrl = config.relayUrl,
            paused = isPaused,
        )

        runCatching {
            auditStore?.append(
                taskId = "local-pairing",
                action = "pairing.self_check",
                resultCode = if (report.allCorePassed) ErrorCodes.OK else ErrorCodes.ERR_RELAY_TIMEOUT,
                localRequiresApproval = false,
                summary = "配对自动自检：${report.summaryZh()}（relay=${relayResult.reasonCode}, sign=${signResult.reasonCode}）",
            )
        }
        report
    }

    private data class SignCheckOutcome(
        val passed: Boolean,
        val messageZh: String,
        val reasonCode: String,
        val phoneSignFp: String?,
        val phoneEcdhFp: String?,
        val brainSignFp: String?,
    )

    private fun verifySignatureAndEnvelopeCrypto(
        config: PairingConfig,
        phoneKeys: PhoneKeyProvider,
    ): SignCheckOutcome {
        var phoneSignFp: String? = null
        var phoneEcdhFp: String? = null
        var brainSignFp: String? = null
        return try {
            val phoneSignB64 = phoneKeys.getSignPublicKeySpkiBase64()
            val phoneEcdhB64 = phoneKeys.getEcdhPublicKeySpkiBase64()
            phoneSignFp = PublicKeyCodec.shortFingerprint(phoneSignB64)
            phoneEcdhFp = PublicKeyCodec.shortFingerprint(phoneEcdhB64)
            brainSignFp = PublicKeyCodec.shortFingerprint(config.brainSignPubKey)

            val phoneSignPub = PublicKeyCodec.fromSpkiBase64(phoneSignB64, "phone_sign_pubkey")
            PublicKeyCodec.fromSpkiBase64(config.brainSignPubKey, "brain_sign_pubkey")
            val brainEcdhPub = PublicKeyCodec.fromSpkiBase64(config.effectiveBrainEcdhPubKey(), "brain_ecdh_pubkey")

            // 1. Keystore ECDSA P-256 签名与本地验签自检
            val challenge = ByteArray(32).also { secureRandom.nextBytes(it) }
            val sigDer = phoneKeys.signEcdsaSha256Der(challenge)
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(phoneSignPub)
            verifier.update(challenge)
            if (!verifier.verify(sigDer)) {
                return SignCheckOutcome(
                    passed = false,
                    messageZh = "本机 Keystore ECDSA 签名自检未通过",
                    reasonCode = "local_ecdsa_verify_failed",
                    phoneSignFp = phoneSignFp,
                    phoneEcdhFp = phoneEcdhFp,
                    brainSignFp = brainSignFp,
                )
            }

            // 2. 面向大脑公钥的完整 E2EE 信封加密 + Encrypt-then-Sign 验签自检（纯本地，不发送伪造帧到中继）
            val probeEnv = EnvelopeCodec.sealEnvelope(
                msgType = CryptoConstants.MSG_TYPE_RESPONSE,
                taskId = "selfcheck-0001",
                seq = 1L,
                senderId = config.deviceId,
                recipientId = config.brainId,
                innerPayloadJson = """{"self_check":true}""",
                senderKeys = phoneKeys,
                recipientEcdhPubKey = brainEcdhPub,
            )
            val aad = EnvelopeCodec.buildAad(
                v = probeEnv.v,
                msgType = probeEnv.msgType,
                taskId = probeEnv.taskId,
                seq = probeEnv.seq,
                senderId = probeEnv.senderId,
                recipientId = probeEnv.recipientId,
                issuedAt = probeEnv.issuedAt,
                expiresAt = probeEnv.expiresAt,
                ephemeralPubKey = probeEnv.ephemeralPubKey,
                nonce = probeEnv.nonce,
            )
            val envSigInput = "$aad\n${probeEnv.ciphertext}".toByteArray(Charsets.UTF_8)
            val envSigBytes = Base64.getDecoder().decode(probeEnv.signature)
            val envVerifier = Signature.getInstance("SHA256withECDSA")
            envVerifier.initVerify(phoneSignPub)
            envVerifier.update(envSigInput)
            if (!envVerifier.verify(envSigBytes)) {
                return SignCheckOutcome(
                    passed = false,
                    messageZh = "E2EE 信封签名自检未通过",
                    reasonCode = "envelope_sig_verify_failed",
                    phoneSignFp = phoneSignFp,
                    phoneEcdhFp = phoneEcdhFp,
                    brainSignFp = brainSignFp,
                )
            }

            SignCheckOutcome(
                passed = true,
                messageZh = "通过（本机 [$phoneSignFp] 签名验通 · 大脑 [$brainSignFp] E2EE 密钥就绪）",
                reasonCode = "sign_and_e2ee_ok",
                phoneSignFp = phoneSignFp,
                phoneEcdhFp = phoneEcdhFp,
                brainSignFp = brainSignFp,
            )
        } catch (e: Exception) {
            SignCheckOutcome(
                passed = false,
                messageZh = "签名/密钥自检失败：${e.message ?: e.javaClass.simpleName}",
                reasonCode = "sign_check_exception:${e.javaClass.simpleName}",
                phoneSignFp = phoneSignFp,
                phoneEcdhFp = phoneEcdhFp,
                brainSignFp = brainSignFp,
            )
        }
    }

    private data class RelayCheckOutcome(
        val passed: Boolean,
        val messageZh: String,
        val reasonCode: String,
    )

    private suspend fun verifyRelayConnectivity(
        config: PairingConfig,
        isPaused: Boolean,
    ): RelayCheckOutcome {
        // 1. 未停用时优先观察常驻服务的真实 WSS 状态，避免重复建立同 device_id 连接把常驻连接踢下线
        if (!isPaused) {
            repeat(18) {
                if (ExecutorRuntimeState.connectionState.value == ConnectionState.CONNECTED) {
                    return RelayCheckOutcome(
                        passed = true,
                        messageZh = "通过（常驻加密 WSS 已连通中继）",
                        reasonCode = "service_wss_connected",
                    )
                }
                delay(250L)
            }
        }

        // 2. 常驻连接未就绪或处于停用态时，执行一次性短时 WSS 握手探测
        val wsUrl = try {
            RelayUrlBuilder.buildWebSocketUrl(config.relayUrl, config.deviceId)
        } catch (e: Exception) {
            return RelayCheckOutcome(
                passed = false,
                messageZh = "中继地址非法：${e.message ?: "无效 URL"}",
                reasonCode = "invalid_relay_url",
            )
        }

        val client = try {
            val builder = OkHttpClient.Builder()
                .connectTimeout(6, TimeUnit.SECONDS)
                .readTimeout(6, TimeUnit.SECONDS)
                .writeTimeout(6, TimeUnit.SECONDS)
                .retryOnConnectionFailure(false)
                .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.RESTRICTED_TLS))
            config.tlsCaPem?.takeIf { it.isNotBlank() }?.let { pem ->
                val tls = TlsConfigFactory.buildCustomCaTls(pem)
                builder.sslSocketFactory(tls.sslSocketFactory, tls.trustManager)
            }
            builder.build()
        } catch (e: Exception) {
            return RelayCheckOutcome(
                passed = false,
                messageZh = "TLS/CA 证书初始化失败：${e.message ?: e.javaClass.simpleName}",
                reasonCode = "tls_init_failed",
            )
        }

        val deferred = CompletableDeferred<RelayCheckOutcome>()
        val request = Request.Builder()
            .url(wsUrl)
            .header("Authorization", "Bearer ${config.deviceToken}")
            .build()

        val ws = client.newWebSocket(
            request,
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    webSocket.close(1000, "self_check_ok")
                    val msg = if (isPaused) {
                        "探测通过（WSS 握手与鉴权成功；当前已一键停用，恢复启用后保持长连）"
                    } else {
                        "通过（中继 WSS 握手与鉴权成功）"
                    }
                    deferred.complete(RelayCheckOutcome(true, msg, "probe_wss_ok"))
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    val code = response?.code
                    val safeMsg = PairingFailureDiagnostics.redactPotentialSecrets(
                        t.message ?: t.javaClass.simpleName,
                    ).take(100)
                    val zh = when (code) {
                        401, 403 -> "中继鉴权被拒绝（HTTP $code），请检查大脑端签发的 device_token 与 device_id 是否与中继一致"
                        else -> listOfNotNull(code?.let { "HTTP $it" }, safeMsg.ifBlank { null })
                            .joinToString(" · ")
                            .ifBlank { "网络不可达或 TLS 握手失败" }
                    }
                    deferred.complete(
                        RelayCheckOutcome(
                            passed = false,
                            messageZh = "连接失败（$zh）",
                            reasonCode = code?.let { "http_$it" } ?: "wss_failure:${t.javaClass.simpleName}",
                        ),
                    )
                }
            },
        )

        return try {
            withTimeoutOrNull(7_000L) { deferred.await() } ?: RelayCheckOutcome(
                passed = false,
                messageZh = "连接中继超时（7 秒无响应），请检查网络或中继地址",
                reasonCode = "probe_timeout",
            )
        } finally {
            runCatching { ws.cancel() }
            runCatching { client.dispatcher.executorService.shutdown() }
            runCatching { client.connectionPool.evictAll() }
        }
    }
}
