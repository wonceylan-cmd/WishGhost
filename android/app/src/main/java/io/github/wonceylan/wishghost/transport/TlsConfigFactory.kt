package io.github.wonceylan.wishghost.transport

import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class CustomTlsMaterial(
    val sslSocketFactory: SSLSocketFactory,
    val trustManager: X509TrustManager,
    val certificateCount: Int,
)

/**
 * TLS 证书信任与自签 CA 钉扎工厂。
 *
 * 选型说明：在「SPKI 钉扎」与「自签 CA 证书导入」之间，选择「自签 CA 证书导入（tls_ca_pem）」：
 * 1. Android 默认 TrustManager 在执行 OkHttp CertificatePinner 之前即会拒绝私有/自签 CA 证书链，
 *    单纯配置 SPKI Pin 无法通过自签 CA 握手；
 * 2. 将配对 JSON 中的自签 CA PEM 导入独立内存 KeyStore 并构造专用 X509TrustManager，
 *    既能验证自签中继证书，又能将该连接的信任锚严格钉扎为所导入的私有 CA（拒绝任意外部公共 CA），
 *    同时保留 OkHttp 默认严格 HostnameVerifier 与 TLS 1.2/1.3 约束。
 */
object TlsConfigFactory {

    fun parseX509Certificates(pem: String): List<X509Certificate> {
        val trimmed = pem.trim()
        require(trimmed.contains("-----BEGIN CERTIFICATE-----") && trimmed.contains("-----END CERTIFICATE-----")) {
            "tls_ca_pem 必须包含合法的 PEM X.509 证书块"
        }
        val factory = CertificateFactory.getInstance("X.509")
        val certs = factory.generateCertificates(ByteArrayInputStream(trimmed.toByteArray(Charsets.UTF_8)))
            .filterIsInstance<X509Certificate>()
        require(certs.isNotEmpty()) { "未从 tls_ca_pem 解析到有效 X.509 证书" }
        return certs
    }

    fun buildCustomCaTls(caPem: String): CustomTlsMaterial {
        val certs = parseX509Certificates(caPem)
        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            certs.forEachIndexed { idx, cert ->
                setCertificateEntry("muse_pinned_ca_$idx", cert)
            }
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore)
        }
        val trustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: throw IllegalStateException("系统未提供 X509TrustManager")

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }
        return CustomTlsMaterial(
            sslSocketFactory = sslContext.socketFactory,
            trustManager = trustManager,
            certificateCount = certs.size,
        )
    }
}
