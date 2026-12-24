package io.github.wonceylan.wishghost.update

import io.github.wonceylan.wishghost.config.RelayProfile
import io.github.wonceylan.wishghost.config.RelayProfileBundle
import io.github.wonceylan.wishghost.guard.ErrorCodes
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class SelfUpdateActionHandlersTest {

    private class FakeApkDownloader(
        private val tempDir: File,
        private val nextResult: ((url: String, expectedSha256: String) -> ApkDownloadResult)? = null,
    ) : ApkDownloader {
        var lastUrl: String? = null
        var lastExpectedSha256: String? = null

        override fun downloadAndVerifySha256(url: String, expectedSha256Hex: String): ApkDownloadResult {
            lastUrl = url
            lastExpectedSha256 = expectedSha256Hex
            if (nextResult != null) {
                return nextResult.invoke(url, expectedSha256Hex)
            }
            val file = File(tempDir, "fake-update.apk").apply {
                writeBytes("fake-apk-bytes".toByteArray())
            }
            return ApkDownloadResult.Success(
                file = file,
                byteCount = file.length(),
                actualSha256Hex = expectedSha256Hex,
            )
        }
    }

    private class FakeApkPackageInspector(
        var currentMeta: ApkMetadata? = ApkMetadata(
            packageName = "io.github.wonceylan.wishghost",
            longVersionCode = 8L,
            versionName = "0.3.5-phase3",
            signerSha256Hexes = setOf("a".repeat(64)),
        ),
        var candidateMeta: ApkMetadata? = ApkMetadata(
            packageName = "io.github.wonceylan.wishghost",
            longVersionCode = 9L,
            versionName = "0.3.6-phase3",
            signerSha256Hexes = setOf("a".repeat(64)),
        ),
    ) : ApkPackageInspector {
        override fun getCurrentAppMetadata(): ApkMetadata? = currentMeta
        override fun inspectApkFile(apkFile: File): ApkMetadata? = candidateMeta
    }

    private class FakePackageInstallerSubmitter(
        var nextResult: InstallSessionResult = InstallSessionResult.Submitted(
            sessionId = 42,
            canRequestPackageInstalls = true,
        ),
    ) : PackageInstallerSubmitter {
        var submitCalled: Boolean = false
        var lastPackageName: String? = null
        var lastVersionName: String? = null

        override fun submitInstallSession(
            apkFile: File,
            expectedPackageName: String,
            requestedVersionName: String,
        ): InstallSessionResult {
            submitCalled = true
            lastPackageName = expectedPackageName
            lastVersionName = requestedVersionName
            return nextResult
        }
    }

    private class FakeSilentPackageInstaller(
        var nextResult: SilentInstallResult = SilentInstallResult.UnavailableOrFailed(
            reason = "dhizuku_not_installed",
            attempted = false,
        ),
    ) : SilentPackageInstaller {
        var called: Boolean = false
        override fun trySilentInstall(
            apkFile: File,
            expectedPackageName: String,
            requestedVersionName: String,
        ): SilentInstallResult {
            called = true
            return nextResult
        }
    }

    private fun validSha256(): String = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    @Test
    fun `url validator only accepts https and exact relay domain`() {
        val allowedHost = "relay.example.com"
        val valid1 = SelfUpdateValidator.validateDownloadUrl(
            "https://relay.example.com/apk/muse-executor-0.3.6.apk",
            allowedHost = allowedHost,
        )
        assertTrue(valid1 is ValidationOutcome.Valid)

        val validWithPort = SelfUpdateValidator.validateDownloadUrl(
            "https://RELAY.EXAMPLE.COM:8443/v1/apk/latest.apk?v=9",
            allowedHost = allowedHost,
        )
        assertTrue(validWithPort is ValidationOutcome.Valid)

        val rejectedUrls = listOf(
            "http://relay.example.com/apk/app.apk",
            "https://evil.com/app.apk",
            "https://sub.relay.example.com/app.apk",
            "https://relay.example.com.evil.com/app.apk",
            "https://user:pass@relay.example.com/app.apk",
            "https://relay.example.com@evil.com/app.apk",
            "file:///data/local/tmp/app.apk",
            "https://relay.example.com/",
            "https://relay.example.com",
            "",
        )
        rejectedUrls.forEach { badUrl ->
            val res = SelfUpdateValidator.validateDownloadUrl(badUrl, allowedHost = allowedHost)
            assertTrue("Expected Invalid for $badUrl", res is ValidationOutcome.Invalid)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, (res as ValidationOutcome.Invalid).code)
        }

        val unconfigured = SelfUpdateValidator.validateDownloadUrl(
            "https://relay.example.com/apk/app.apk",
            allowedHost = null,
        )
        assertTrue(unconfigured is ValidationOutcome.Invalid)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, (unconfigured as ValidationOutcome.Invalid).code)
    }

    @Test
    fun `streamToFileWithSha256 verifies hash and deletes file on mismatch`() {
        val tempDir = Files.createTempDirectory("self-update-sha-test").toFile()
        try {
            val payload = "signed-apk-binary-content-v9".toByteArray()
            val expectedHex = SelfUpdateValidator.bytesToHexLower(
                MessageDigest.getInstance("SHA-256").digest(payload),
            )

            val goodTarget = File(tempDir, "good.apk.tmp")
            val okRes = SelfUpdateValidator.streamToFileWithSha256(
                input = ByteArrayInputStream(payload),
                targetFile = goodTarget,
                expectedSha256Hex = expectedHex,
            )
            assertTrue(okRes is ApkDownloadResult.Success)
            assertTrue(goodTarget.exists())
            assertEquals(payload.size.toLong(), (okRes as ApkDownloadResult.Success).byteCount)
            assertEquals(expectedHex, okRes.actualSha256Hex)

            val badTarget = File(tempDir, "bad.apk.tmp")
            val wrongHex = "f".repeat(64)
            val failRes = SelfUpdateValidator.streamToFileWithSha256(
                input = ByteArrayInputStream(payload),
                targetFile = badTarget,
                expectedSha256Hex = wrongHex,
            )
            assertTrue(failRes is ApkDownloadResult.Failure)
            assertTrue((failRes as ApkDownloadResult.Failure).message.contains("SHA-256"))
            assertFalse("Mismatched APK temp file must be deleted", badTarget.exists())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `rejects invalid params and paused state before downloading`() {
        val tempDir = Files.createTempDirectory("self-update-params-test").toFile()
        try {
            var downloadCalled = false
            val downloader = FakeApkDownloader(tempDir) { _, _ ->
                downloadCalled = true
                ApkDownloadResult.Failure("should not reach")
            }
            val inspector = FakeApkPackageInspector()
            val submitter = FakePackageInstallerSubmitter()

            var paused = false
            val handler = SelfUpdateActionHandlers(
                downloader = downloader,
                packageInspector = inspector,
                installerSubmitter = submitter,
                isPausedProvider = { paused },
                allowedHostProvider = { "relay.example.com" },
            )

            // Disallowed host -> ERR_INVALID_PARAMS
            val badHostOutcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://example.com/update.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.3.6-phase3")
                },
            )
            assertFalse(badHostOutcome.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badHostOutcome.code)
            assertFalse(downloadCalled)

            // Non-https -> ERR_INVALID_PARAMS
            val httpOutcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "http://relay.example.com/update.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.3.6-phase3")
                },
            )
            assertFalse(httpOutcome.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, httpOutcome.code)
            assertFalse(downloadCalled)

            // Invalid sha256 -> ERR_INVALID_PARAMS
            val badShaOutcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/update.apk")
                    put("sha256", "not-a-sha256")
                    put("version_name", "0.3.6-phase3")
                },
            )
            assertFalse(badShaOutcome.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, badShaOutcome.code)
            assertFalse(downloadCalled)

            // Missing version_name -> ERR_INVALID_PARAMS
            val missingVerOutcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/update.apk")
                    put("sha256", validSha256())
                },
            )
            assertFalse(missingVerOutcome.ok)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, missingVerOutcome.code)
            assertFalse(downloadCalled)

            // Paused -> ERR_EXECUTOR_PAUSED
            paused = true
            val pausedOutcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/update.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.3.6-phase3")
                },
            )
            assertFalse(pausedOutcome.ok)
            assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, pausedOutcome.code)
            assertFalse(downloadCalled)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `rejects signature mismatch, package mismatch, and non-increasing versionCode and cleans cache`() {
        val tempDir = Files.createTempDirectory("self-update-verify-test").toFile()
        try {
            val cachedFile = File(tempDir, "candidate.apk")
            val downloader = FakeApkDownloader(tempDir) { _, sha ->
                cachedFile.writeBytes(byteArrayOf(1, 2, 3, 4))
                ApkDownloadResult.Success(cachedFile, 4L, sha)
            }
            val inspector = FakeApkPackageInspector()
            val submitter = FakePackageInstallerSubmitter()
            val handler = SelfUpdateActionHandlers(
                downloader = downloader,
                packageInspector = inspector,
                installerSubmitter = submitter,
                isPausedProvider = { false },
                allowedHostProvider = { "relay.example.com" },
            )
            val validParams = buildJsonObject {
                put("url", "https://relay.example.com/releases/muse-0.3.6.apk")
                put("sha256", validSha256().uppercase())
                put("version_name", "0.3.6-phase3")
            }

            // 1. Signing certificate mismatch
            inspector.candidateMeta = ApkMetadata(
                packageName = "io.github.wonceylan.wishghost",
                longVersionCode = 9L,
                versionName = "0.3.6-phase3",
                signerSha256Hexes = setOf("b".repeat(64)),
            )
            val sigFail = handler.executeSelfUpdate("update.install", validParams)
            assertFalse(sigFail.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, sigFail.code)
            assertTrue(sigFail.message.contains("签名证书"))
            assertFalse(submitter.submitCalled)
            assertFalse(cachedFile.exists())

            // 2. Package name mismatch
            inspector.candidateMeta = ApkMetadata(
                packageName = "com.evil.spoof",
                longVersionCode = 9L,
                versionName = "0.3.6-phase3",
                signerSha256Hexes = setOf("a".repeat(64)),
            )
            val pkgFail = handler.executeSelfUpdate("update.install", validParams)
            assertFalse(pkgFail.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, pkgFail.code)
            assertTrue(pkgFail.message.contains("包名不一致"))
            assertFalse(submitter.submitCalled)
            assertFalse(cachedFile.exists())

            // 3. Equal versionCode (must be strictly greater)
            inspector.candidateMeta = ApkMetadata(
                packageName = "io.github.wonceylan.wishghost",
                longVersionCode = 8L,
                versionName = "0.3.5-phase3",
                signerSha256Hexes = setOf("a".repeat(64)),
            )
            val equalVerFail = handler.executeSelfUpdate("update.install", validParams)
            assertFalse(equalVerFail.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, equalVerFail.code)
            assertTrue(equalVerFail.message.contains("versionCode"))
            assertFalse(submitter.submitCalled)
            assertFalse(cachedFile.exists())

            // 4. Downgrade versionCode
            inspector.candidateMeta = ApkMetadata(
                packageName = "io.github.wonceylan.wishghost",
                longVersionCode = 7L,
                versionName = "0.3.4-phase3",
                signerSha256Hexes = setOf("a".repeat(64)),
            )
            val downgradeFail = handler.executeSelfUpdate("update.install", validParams)
            assertFalse(downgradeFail.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, downgradeFail.code)
            assertFalse(submitter.submitCalled)
            assertFalse(cachedFile.exists())

            // 5. Corrupt/unparseable APK
            inspector.candidateMeta = null
            val parseFail = handler.executeSelfUpdate("update.install", validParams)
            assertFalse(parseFail.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, parseFail.code)
            assertFalse(submitter.submitCalled)
            assertFalse(cachedFile.exists())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `valid apk submits PackageInstaller session and cleans cached file`() {
        val tempDir = Files.createTempDirectory("self-update-success-test").toFile()
        try {
            val cachedFile = File(tempDir, "valid-update.apk")
            val downloader = FakeApkDownloader(tempDir) { _, sha ->
                cachedFile.writeBytes("valid-signed-apk".toByteArray())
                ApkDownloadResult.Success(cachedFile, cachedFile.length(), sha)
            }
            val inspector = FakeApkPackageInspector()
            val submitter = FakePackageInstallerSubmitter(
                InstallSessionResult.Submitted(sessionId = 99, canRequestPackageInstalls = true),
            )
            val handler = SelfUpdateActionHandlers(
                downloader = downloader,
                packageInspector = inspector,
                installerSubmitter = submitter,
                isPausedProvider = { false },
                allowedHostProvider = { "relay.example.com" },
            )

            val shaUpper = validSha256().uppercase()
            val outcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/releases/muse-0.3.6-phase3.apk")
                    put("sha256", shaUpper)
                    put("version_name", "0.3.6-phase3")
                },
            )

            assertTrue(outcome.ok)
            assertEquals(ErrorCodes.OK, outcome.code)
            assertTrue(submitter.submitCalled)
            assertEquals("io.github.wonceylan.wishghost", submitter.lastPackageName)
            assertEquals("0.3.6-phase3", submitter.lastVersionName)
            assertEquals(validSha256(), downloader.lastExpectedSha256)
            assertFalse("Cached APK should be cleaned after session commit", cachedFile.exists())

            assertEquals("pending_user_action", (outcome.data["status"] as? JsonPrimitive)?.content)
            assertEquals(true, (outcome.data["requires_user_confirmation"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals(99, (outcome.data["session_id"] as? JsonPrimitive)?.intOrNull)
            assertEquals(8L, (outcome.data["current_version_code"] as? JsonPrimitive)?.longOrNull)
            assertEquals(9L, (outcome.data["target_version_code"] as? JsonPrimitive)?.longOrNull)
            assertEquals(validSha256(), (outcome.data["sha256"] as? JsonPrimitive)?.content)
            assertTrue(outcome.auditSummary.contains("session_id=99"))
            assertTrue(outcome.auditSummary.contains("0.3.6-phase3"))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `reports explicit error when PackageInstaller submission fails`() {
        val tempDir = Files.createTempDirectory("self-update-submit-fail-test").toFile()
        try {
            val cachedFile = File(tempDir, "valid-update.apk")
            val downloader = FakeApkDownloader(tempDir) { _, sha ->
                cachedFile.writeBytes("valid-signed-apk".toByteArray())
                ApkDownloadResult.Success(cachedFile, cachedFile.length(), sha)
            }
            val inspector = FakeApkPackageInspector()
            val submitter = FakePackageInstallerSubmitter(
                InstallSessionResult.Failure("无安装权限提交 PackageInstaller 会话"),
            )
            val handler = SelfUpdateActionHandlers(
                downloader = downloader,
                packageInspector = inspector,
                installerSubmitter = submitter,
                isPausedProvider = { false },
                allowedHostProvider = { "relay.example.com" },
            )

            val outcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/releases/muse-0.3.6-phase3.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.3.6-phase3")
                },
            )
            assertFalse(outcome.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, outcome.code)
            assertTrue(outcome.message.contains("PackageInstaller"))
            assertFalse(cachedFile.exists())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `buildDownloadRequest attaches device_token Bearer header and rejects missing token`() {
        val okOutcome = OkHttpApkDownloader.buildDownloadRequest(
            url = "https://relay.example.com/updates/app.apk",
            deviceToken = "unit_test_device_token_0123456789",
            allowedHost = "relay.example.com",
        )
        assertTrue(okOutcome is ValidationOutcome.Valid)
        val req = (okOutcome as ValidationOutcome.Valid).value
        assertEquals("https://relay.example.com/updates/app.apk", req.url.toString())
        assertEquals("Bearer unit_test_device_token_0123456789", req.header("Authorization"))

        val missingToken = OkHttpApkDownloader.buildDownloadRequest(
            url = "https://relay.example.com/updates/app.apk",
            deviceToken = "   ",
            allowedHost = "relay.example.com",
        )
        assertTrue(missingToken is ValidationOutcome.Invalid)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, (missingToken as ValidationOutcome.Invalid).code)

        val badHost = OkHttpApkDownloader.buildDownloadRequest(
            url = "https://evil.example.com/updates/app.apk",
            deviceToken = "unit_test_device_token_0123456789",
            allowedHost = "relay.example.com",
        )
        assertTrue(badHost is ValidationOutcome.Invalid)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, (badHost as ValidationOutcome.Invalid).code)
    }

    @Test
    fun `prefers silent install when Dhizuku succeeds and skips prompt submitter`() {
        val tempDir = Files.createTempDirectory("self-update-silent-ok-test").toFile()
        try {
            val cachedFile = File(tempDir, "silent-update.apk")
            val downloader = FakeApkDownloader(tempDir) { _, sha ->
                cachedFile.writeBytes("valid-signed-apk".toByteArray())
                ApkDownloadResult.Success(cachedFile, cachedFile.length(), sha)
            }
            val inspector = FakeApkPackageInspector()
            val submitter = FakePackageInstallerSubmitter()
            val silent = FakeSilentPackageInstaller(
                SilentInstallResult.Installed(sessionId = 321, channel = "dhizuku"),
            )
            val handler = SelfUpdateActionHandlers(
                downloader = downloader,
                packageInspector = inspector,
                installerSubmitter = submitter,
                silentInstaller = silent,
                isPausedProvider = { false },
                allowedHostProvider = { "relay.example.com" },
            )

            val outcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/updates/app.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.4.32")
                },
            )
            assertTrue(outcome.ok)
            assertEquals(ErrorCodes.OK, outcome.code)
            assertTrue(silent.called)
            assertFalse("Prompt submitter must not be called when silent install succeeds", submitter.submitCalled)
            assertFalse("Cached APK must be deleted", cachedFile.exists())
            assertEquals("silent_installed", (outcome.data["status"] as? JsonPrimitive)?.content)
            assertEquals(false, (outcome.data["requires_user_confirmation"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals("dhizuku", (outcome.data["install_channel"] as? JsonPrimitive)?.content)
            assertEquals(321, (outcome.data["session_id"] as? JsonPrimitive)?.intOrNull)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `falls back to system confirmation prompt when silent install is unavailable or fails`() {
        val tempDir = Files.createTempDirectory("self-update-silent-fallback-test").toFile()
        try {
            val cachedFile = File(tempDir, "fallback-update.apk")
            val downloader = FakeApkDownloader(tempDir) { _, sha ->
                cachedFile.writeBytes("valid-signed-apk".toByteArray())
                ApkDownloadResult.Success(cachedFile, cachedFile.length(), sha)
            }
            val inspector = FakeApkPackageInspector()
            val submitter = FakePackageInstallerSubmitter(
                InstallSessionResult.Submitted(sessionId = 555, canRequestPackageInstalls = true),
            )
            val silent = FakeSilentPackageInstaller(
                SilentInstallResult.UnavailableOrFailed(
                    reason = "系统仍要求用户交互确认，回退系统安装弹窗",
                    attempted = true,
                ),
            )
            val handler = SelfUpdateActionHandlers(
                downloader = downloader,
                packageInspector = inspector,
                installerSubmitter = submitter,
                silentInstaller = silent,
                isPausedProvider = { false },
                allowedHostProvider = { "relay.example.com" },
            )

            val outcome = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/updates/app.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.4.32")
                },
            )
            assertTrue(outcome.ok)
            assertEquals(ErrorCodes.OK, outcome.code)
            assertTrue(silent.called)
            assertTrue("Fallback prompt submitter must be called", submitter.submitCalled)
            assertFalse(cachedFile.exists())
            assertEquals("pending_user_action", (outcome.data["status"] as? JsonPrimitive)?.content)
            assertEquals(true, (outcome.data["requires_user_confirmation"] as? JsonPrimitive)?.booleanOrNull)
            assertEquals("system_prompt_fallback", (outcome.data["install_channel"] as? JsonPrimitive)?.content)
            assertTrue(
                (outcome.data["silent_fallback_reason"] as? JsonPrimitive)?.content.orEmpty().contains("用户交互"),
            )
            assertTrue(outcome.auditSummary.contains("fallback_from_silent="))

            // Also verify silent fail + fallback fail reports combined failure and deletes cache
            submitter.nextResult = InstallSessionResult.Failure("用户取消或无权限")
            val bothFail = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://relay.example.com/updates/app.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.4.32")
                },
            )
            assertFalse(bothFail.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, bothFail.code)
            assertTrue(bothFail.message.contains("回退系统安装弹窗失败"))
            assertFalse(cachedFile.exists())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `dual relay profile whitelist allows both primary and backup relay domains and matches credentials`() {
        val cfProfile = RelayProfile(
            name = "Cloudflare",
            relayUrl = "wss://cf-relay.example.com/v1/ws",
            deviceToken = "cf_token_0123456789abcdef",
            tlsCaPem = null,
        )
        val bageProfile = RelayProfile(
            name = "BageVM",
            relayUrl = "wss://bage-relay.example.com:9443/v1/ws",
            deviceToken = "bage_token_fedcba9876543210",
            tlsCaPem = "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----",
        )
        val bundle = RelayProfileBundle(
            brainSignPubKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "A".repeat(80),
            deviceId = "phone-dual",
            profiles = listOf(cfProfile, bageProfile),
            activeIndex = 0,
        )

        val allowedHosts = SelfUpdateValidator.extractAllowedHosts(bundle)
        assertEquals(setOf("cf-relay.example.com", "bage-relay.example.com"), allowedHosts)

        assertTrue(
            SelfUpdateValidator.validateDownloadUrl(
                "https://cf-relay.example.com/updates/wishghost.apk",
                allowedHosts,
            ) is ValidationOutcome.Valid,
        )
        assertTrue(
            SelfUpdateValidator.validateDownloadUrl(
                "https://bage-relay.example.com:9443/updates/wishghost.apk",
                allowedHosts,
            ) is ValidationOutcome.Valid,
        )
        assertTrue(
            SelfUpdateValidator.validateDownloadUrl(
                "https://evil.example.com/updates/wishghost.apk",
                allowedHosts,
            ) is ValidationOutcome.Invalid,
        )

        // 活跃档是 Cloudflare 时，向备用档 BageVM 下载应自动匹配 BageVM 的 token 与 CA
        val bageTarget = OkHttpApkDownloader.resolveDownloadTarget(
            url = "https://bage-relay.example.com:9443/updates/wishghost.apk",
            bundle = bundle,
        )
        assertEquals("bage-relay.example.com", bageTarget?.host)
        assertEquals("bage_token_fedcba9876543210", bageTarget?.deviceToken)
        assertTrue(bageTarget?.tlsCaPem?.contains("BEGIN CERTIFICATE") == true)

        val bageReq = OkHttpApkDownloader.buildDownloadRequest(
            url = "https://bage-relay.example.com:9443/updates/wishghost.apk",
            deviceToken = bageTarget?.deviceToken,
            allowedHosts = allowedHosts,
        )
        assertTrue(bageReq is ValidationOutcome.Valid)
        assertEquals(
            "Bearer bage_token_fedcba9876543210",
            (bageReq as ValidationOutcome.Valid).value.header("Authorization"),
        )

        // SelfUpdateActionHandlers 使用 allowedHostsProvider 时同时放行双中继域名
        val tempDir = Files.createTempDirectory("self-update-dual-relay-test").toFile()
        try {
            val cachedFile = File(tempDir, "dual-update.apk")
            val downloader = FakeApkDownloader(tempDir) { _, sha ->
                cachedFile.writeBytes("valid-signed-apk".toByteArray())
                ApkDownloadResult.Success(cachedFile, cachedFile.length(), sha)
            }
            val handler = SelfUpdateActionHandlers(
                downloader = downloader,
                packageInspector = FakeApkPackageInspector(),
                installerSubmitter = FakePackageInstallerSubmitter(),
                isPausedProvider = { false },
                allowedHostsProvider = { allowedHosts },
            )
            val okBackup = handler.executeSelfUpdate(
                "update.install",
                buildJsonObject {
                    put("url", "https://bage-relay.example.com:9443/updates/wishghost.apk")
                    put("sha256", validSha256())
                    put("version_name", "0.6.4")
                },
            )
            assertTrue("Backup relay host must be accepted", okBackup.ok)
            assertEquals(ErrorCodes.OK, okBackup.code)
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
