package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.audit.AuditEntry
import io.github.wonceylan.wishghost.audit.AuditHashChain
import io.github.wonceylan.wishghost.audit.AuditLogRepository
import io.github.wonceylan.wishghost.audit.ChainVerificationResult
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.crypto.EnvelopeCodec
import io.github.wonceylan.wishghost.crypto.InMemoryReplayStore
import io.github.wonceylan.wishghost.crypto.SoftwarePhoneKeyProvider
import io.github.wonceylan.wishghost.dhizuku.AppTargetInspector
import io.github.wonceylan.wishghost.dhizuku.AppTargetMetadata
import io.github.wonceylan.wishghost.dhizuku.DhizukuOperationResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuStatus
import io.github.wonceylan.wishghost.guard.DangerousPermissionSwitches
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationAuditTracker
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveSessionGrantManager
import io.github.wonceylan.wishghost.shizuku.ProcessStateProbeParser
import io.github.wonceylan.wishghost.shizuku.ShizukuAppLifecycleExecutorCore
import io.github.wonceylan.wishghost.shizuku.ShizukuAppLifecycleOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuForceStopResult
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuPackageOpResult
import io.github.wonceylan.wishghost.shizuku.ShizukuShellResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.update.ApkMetadata
import io.github.wonceylan.wishghost.update.SilentInstallResult
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths

class Batch2FeatureActionsTest {

    private lateinit var tempSandbox: Path
    private lateinit var downloadRoot: Path
    private lateinit var outsideRoot: Path
    private lateinit var testPolicy: FileWhitelistPolicy

    @Before
    fun setUp() {
        DangerousPermissionSwitches.resetAll()
        tempSandbox = Files.createTempDirectory("wishghost_batch2_test_")
        downloadRoot = Files.createDirectories(tempSandbox.resolve("Download"))
        outsideRoot = Files.createDirectories(tempSandbox.resolve("OutsideSecret"))
        testPolicy = FileWhitelistPolicy(
            rawAllowedRoots = listOf(downloadRoot),
            unixStrictMode = false,
        )
    }

    @After
    fun tearDown() {
        tempSandbox.toFile().deleteRecursively()
    }

    // -----------------------------------------------------------------------
    // 1. app.force_stop tests
    // -----------------------------------------------------------------------

    @Test
    fun `app_force_stop enforces same guards as app_freeze and rejects Shizuku inactive`() {
        val shizuku = FakeShizukuLifecycleOps(status = ShizukuStatus.READY)
        val targets = mapOf(
            "io.github.wonceylan.wishghost" to AppTargetMetadata("io.github.wonceylan.wishghost", "WishGhost"),
            "com.rosan.dhizuku" to AppTargetMetadata("com.rosan.dhizuku", "Dhizuku"),
            "moe.shizuku.privileged.api" to AppTargetMetadata("moe.shizuku.privileged.api", "Shizuku"),
            "com.icbc" to AppTargetMetadata("com.icbc", "中国工商银行"),
            "com.eg.android.AlipayGphone" to AppTargetMetadata("com.eg.android.AlipayGphone", "支付宝"),
            "com.x8bit.bitwarden" to AppTargetMetadata("com.x8bit.bitwarden", "Bitwarden"),
            "com.android.systemui" to AppTargetMetadata("com.android.systemui", "System UI", isSystem = true, isPersistent = true),
            "com.example.sys" to AppTargetMetadata("com.example.sys", "SysUid", isSystem = true, uid = 1000),
            "com.example.normal" to AppTargetMetadata("com.example.normal", "Demo App"),
        )
        val handler = AppLifecycleActionHandlers(
            shizukuOps = shizuku,
            targetInspector = object : AppTargetInspector {
                override fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata? = targets[packageName]
            },
            isPausedProvider = { false },
        )

        val blockedPkgs = listOf(
            "io.github.wonceylan.wishghost",
            "com.rosan.dhizuku",
            "moe.shizuku.privileged.api",
            "com.icbc",
            "com.eg.android.AlipayGphone",
            "com.x8bit.bitwarden",
            "com.android.systemui",
            "com.example.sys",
        )
        for (pkg in blockedPkgs) {
            val res = handler.executeAppLifecycleAction(
                "app.force_stop",
                buildJsonObject { put("package_name", pkg) },
            )
            assertFalse("Expected guard reject for $pkg", res.ok)
            assertEquals("Wrong code for $pkg", ErrorCodes.ERR_BLACKLISTED_PACKAGE, res.code)
        }
        assertEquals(0, shizuku.forceStopCalls)

        // Missing package -> ERR_APP_NOT_FOUND
        val missing = handler.executeAppLifecycleAction(
            "app.force_stop",
            buildJsonObject { put("package_name", "com.example.missing") },
        )
        assertFalse(missing.ok)
        assertEquals(ErrorCodes.ERR_APP_NOT_FOUND, missing.code)

        // Shizuku unavailable -> explicit ERR_SHIZUKU_INACTIVE
        for (st in listOf(ShizukuStatus.NOT_INSTALLED, ShizukuStatus.NOT_RUNNING, ShizukuStatus.UNAUTHORIZED)) {
            shizuku.status = st
            val res = handler.executeAppLifecycleAction(
                "app.force_stop",
                buildJsonObject { put("package_name", "com.example.normal") },
            )
            assertFalse(res.ok)
            assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, res.code)
            assertEquals(st.wireValue, (res.data["shizuku_status"] as? JsonPrimitive)?.contentOrNull)
        }
    }

    @Test
    fun `ShizukuAppLifecycleExecutorCore verifies process state after am force-stop and never fakes success`() {
        assertEquals(
            listOf(1024, 2048),
            ProcessStateProbeParser.parsePsOutput(
                """
                PID NAME
                1024 com.example.demo
                2048 com.example.demo:push
                3096 com.example.demo2
                """.trimIndent(),
                "com.example.demo",
            ),
        )

        // Case A: running before -> am force-stop -> gone on readback -> verifiedStopped = true
        var psCallCount = 0
        val coreOk = ShizukuAppLifecycleExecutorCore(
            uidProvider = { 2000 },
            shellRunner = { cmd, _, _ ->
                when (cmd.first()) {
                    "ps" -> {
                        psCallCount++
                        if (psCallCount == 1) {
                            ShizukuShellResult(0, "PID NAME\n4200 com.example.demo\n")
                        } else {
                            ShizukuShellResult(0, "PID NAME\n1001 com.other.app\n")
                        }
                    }
                    "am" -> {
                        assertEquals(listOf("am", "force-stop", "com.example.demo"), cmd)
                        ShizukuShellResult(0, "")
                    }
                    else -> ShizukuShellResult(1, "")
                }
            },
            sleepMs = {},
        )
        val okRes = coreOk.forceStopPackage("com.example.demo")
        assertTrue(okRes.ok)
        assertTrue(okRes.wasRunning)
        assertTrue(okRes.verifiedStopped)
        assertTrue(okRes.remainingPids.isEmpty())

        // Case B: am force-stop returns 0, but process STILL running -> must NOT fake success!
        val coreStillAlive = ShizukuAppLifecycleExecutorCore(
            uidProvider = { 2000 },
            shellRunner = { cmd, _, _ ->
                when (cmd.first()) {
                    "ps" -> ShizukuShellResult(0, "PID NAME\n5555 com.example.demo:service\n")
                    "am" -> ShizukuShellResult(0, "")
                    else -> ShizukuShellResult(1, "")
                }
            },
            sleepMs = {},
        )
        val failRes = coreStillAlive.forceStopPackage("com.example.demo")
        assertFalse("Must never fake success if process still running", failRes.ok)
        assertFalse(failRes.verifiedStopped)
        assertEquals(listOf(5555), failRes.remainingPids)

        // Case C: both ps and pidof fail -> cannot verify -> must NOT fake success!
        val coreNoProbe = ShizukuAppLifecycleExecutorCore(
            uidProvider = { 2000 },
            shellRunner = { cmd, _, _ ->
                when (cmd.first()) {
                    "am" -> ShizukuShellResult(0, "")
                    else -> ShizukuShellResult(127, "not found")
                }
            },
            sleepMs = {},
        )
        val noProbeRes = coreNoProbe.forceStopPackage("com.example.demo")
        assertFalse(noProbeRes.ok)
        assertFalse(noProbeRes.verifiedStopped)
    }

    // -----------------------------------------------------------------------
    // 2. File whitelist, traversal, symlink escape, chunked read/write, confirm delete
    // -----------------------------------------------------------------------

    @Test
    fun `FileWhitelistPolicy blocks outside paths, lexical traversal, and symlink escape`() {
        // Strict Unix policy tests (Android paths)
        val androidLikePolicy = FileWhitelistPolicy(
            rawAllowedRoots = listOf(
                Paths.get("/storage/emulated/0/Download"),
                Paths.get("/storage/emulated/0/Documents"),
                Paths.get("/storage/emulated/0/DCIM"),
                Paths.get("/storage/emulated/0/Pictures"),
                Paths.get("/storage/emulated/0/Android/data/io.github.wonceylan.wishghost/files"),
            ),
            aliasPrefixes = listOf("/sdcard" to Paths.get("/storage/emulated/0")),
            unixStrictMode = true,
        )

        val deniedPaths = listOf(
            "/etc/passwd",
            "/data/data/io.github.wonceylan.wishghost/shared_prefs/secret.xml",
            "/sdcard/WhatsApp/Databases/msgstore.db",
            "/sdcard/Android/data/com.tencent.mm/files/secret.txt",
            "/sdcard/Download/../Android/data/com.tencent.mm/files/x",
            "/sdcard/Download/sub/../../etc/hosts",
            "/sdcard/Download/./a.txt",
            "Download/relative.txt",
            "/sdcard/Download\\evil.txt",
            "/sdcard/Download/null\u0000byte.txt",
            "/system/build.prop",
        )
        for (bad in deniedPaths) {
            val res = androidLikePolicy.resolveForWrite(bad)
            assertTrue("Expected Denied for $bad, got $res", res is WhitelistPathResolution.Denied)
            assertEquals(ErrorCodes.ERR_PATH_NOT_ALLOWED, (res as WhitelistPathResolution.Denied).code)
        }

        // Real filesystem test: outside sibling directory rejected
        val secretFile = Files.write(outsideRoot.resolve("secret.txt"), "top-secret".toByteArray(Charsets.UTF_8))
        val outsideRes = testPolicy.resolveForRead(secretFile.toString())
        assertTrue(outsideRes is WhitelistPathResolution.Denied)
        assertEquals(ErrorCodes.ERR_PATH_NOT_ALLOWED, (outsideRes as WhitelistPathResolution.Denied).code)

        // Real filesystem test: deleting/writing whitelist root dir itself rejected
        val rootDeleteRes = testPolicy.resolveForDelete(downloadRoot.toString())
        assertTrue(rootDeleteRes is WhitelistPathResolution.Denied)
        assertEquals(ErrorCodes.ERR_PATH_NOT_ALLOWED, (rootDeleteRes as WhitelistPathResolution.Denied).code)

        // Real filesystem test: symlink escape (skip cleanly only if Windows lacks symlink privilege)
        val linkPath = downloadRoot.resolve("escape_link.txt")
        val symlinkCreated = runCatching {
            Files.createSymbolicLink(linkPath, secretFile)
            true
        }.getOrDefault(false)
        if (symlinkCreated) {
            val symRead = testPolicy.resolveForRead(linkPath.toString())
            assertTrue("Symlink escape must be blocked", symRead is WhitelistPathResolution.Denied)
            assertEquals(ErrorCodes.ERR_PATH_NOT_ALLOWED, (symRead as WhitelistPathResolution.Denied).code)
        }
    }

    @Test
    fun `file_read and file_write support multi-chunk envelope-safe transfer with SHA-256 verification and content-free audit`() {
        // Verify envelope budget alignment: 120 KiB raw chunk fits safely under 256 KiB E2EE envelope
        val estimatedEnv = FileTransferConstants.estimatedEnvelopeBytesForChunk(FileTransferConstants.MAX_CHUNK_BYTES)
        assertTrue(
            "MAX_CHUNK_BYTES (${FileTransferConstants.MAX_CHUNK_BYTES}) must fit comfortably below 256 KiB envelope (est=$estimatedEnv)",
            estimatedEnv < CryptoConstants.MAX_ENVELOPE_BYTES - 20_000,
        )

        val backend = LocalFileTransferBackend(
            whitelistPolicy = testPolicy,
            maxWriteFileBytes = 512 * 1024L,
        )
        val handlers = FileTransferActionHandlers(
            backend = backend,
            sensitiveConfirmGate = null,
            isPausedProvider = { false },
        )

        // Prepare 260 KiB deterministic payload (> 2 chunks of 120 KiB)
        val payload = ByteArray(260 * 1024) { i -> ((i * 31 + 17) and 0xFF).toByte() }
        val expectedSha = LocalFileTransferBackend.sha256Hex(payload)
        val targetPath = downloadRoot.resolve("nested/report.bin").toString()
        val uploadId = "upload-test-001"
        val chunkSize = FileTransferConstants.MAX_CHUNK_BYTES

        var offset = 0
        while (offset < payload.size) {
            val end = minOf(offset + chunkSize, payload.size)
            val slice = payload.copyOfRange(offset, end)
            val isFinal = end >= payload.size
            val writeRes = handlers.executeFileAction(
                "file.write",
                buildJsonObject {
                    put("path", targetPath)
                    put("data_base64", Base64Strict.encode(slice))
                    put("offset", offset)
                    put("upload_id", uploadId)
                    put("total_size", payload.size)
                    put("chunk_sha256", LocalFileTransferBackend.sha256Hex(slice))
                    if (isFinal) put("sha256", expectedSha)
                    put("final", isFinal)
                },
            )
            assertTrue("Chunk write at offset=$offset failed: ${writeRes.message}", writeRes.ok)
            assertEquals(isFinal, (writeRes.data["committed"] as? JsonPrimitive)?.booleanOrNull)
            assertFalse("Audit must never contain base64 content", writeRes.auditSummary.contains(Base64Strict.encode(slice.take(16).toByteArray())))
            offset = end
        }

        // Verify file.list sees the written file and hides temp files
        val listRes = handlers.executeFileAction(
            "file.list",
            buildJsonObject { put("path", downloadRoot.resolve("nested").toString()) },
        )
        assertTrue(listRes.ok)
        assertEquals(1, (listRes.data["entry_count"] as? JsonPrimitive)?.intOrNull)

        // Reject oversized read length (> MAX_CHUNK_BYTES)
        val oversizedRead = handlers.executeFileAction(
            "file.read",
            buildJsonObject {
                put("path", targetPath)
                put("length", FileTransferConstants.MAX_CHUNK_BYTES + 1)
            },
        )
        assertFalse(oversizedRead.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, oversizedRead.code)

        // Read back across chunks and assemble + verify SHA-256
        val readChunks = mutableListOf<FileReadResultDto>()
        var readOffset = 0L
        while (true) {
            val r = handlers.executeFileAction(
                "file.read",
                buildJsonObject {
                    put("path", targetPath)
                    put("offset", readOffset)
                    put("length", 100_000)
                },
            )
            assertTrue("file.read failed at offset=$readOffset: ${r.message}", r.ok)
            assertTrue(r.auditSummary.contains(expectedSha))
            val dto = FileReadResultDto(
                ok = true,
                path = targetPath,
                canonicalPath = (r.data["canonical_path"] as JsonPrimitive).content,
                offset = (r.data["offset"] as JsonPrimitive).longOrNull!!,
                length = (r.data["length"] as JsonPrimitive).intOrNull!!,
                totalSize = (r.data["total_size"] as JsonPrimitive).longOrNull!!,
                sha256 = (r.data["sha256"] as JsonPrimitive).content,
                chunkSha256 = (r.data["chunk_sha256"] as JsonPrimitive).content,
                eof = (r.data["eof"] as JsonPrimitive).booleanOrNull!!,
                nextOffset = (r.data["next_offset"] as? JsonPrimitive)?.longOrNull,
                dataBase64 = (r.data["data_base64"] as JsonPrimitive).content,
            )
            readChunks += dto
            if (dto.eof) break
            readOffset = dto.nextOffset!!
        }

        assertEquals(3, readChunks.size)
        val assembled = FileChunkAssembler.assembleAndVerify(readChunks).getOrThrow()
        assertArrayEquals(payload, assembled)

        // Bad SHA-256 on file.write -> ERR_HASH_MISMATCH + cleans up temp file + does not create target
        val badTarget = downloadRoot.resolve("corrupted.bin")
        val badWrite = handlers.executeFileAction(
            "file.write",
            buildJsonObject {
                put("path", badTarget.toString())
                put("data_base64", Base64Strict.encode("hello world".toByteArray()))
                put("sha256", "0".repeat(64))
                put("final", true)
            },
        )
        assertFalse(badWrite.ok)
        assertEquals(ErrorCodes.ERR_HASH_MISMATCH, badWrite.code)
        assertFalse("Corrupted target must not exist", Files.exists(badTarget))
        val leftoverTemps = Files.list(downloadRoot).use { s ->
            s.filter { it.fileName.toString().startsWith(FileTransferConstants.TEMP_FILE_PREFIX) }.count()
        }
        assertEquals(0L, leftoverTemps)

        // Exceeding write file size cap -> ERR_FILE_TOO_LARGE
        val tooLarge = handlers.executeFileAction(
            "file.write",
            buildJsonObject {
                put("path", downloadRoot.resolve("huge.bin").toString())
                put("data_base64", Base64Strict.encode(ByteArray(16)))
                put("total_size", 600 * 1024)
                put("upload_id", "upload-huge-001")
                put("final", false)
            },
        )
        assertFalse(tooLarge.ok)
        assertEquals(ErrorCodes.ERR_FILE_TOO_LARGE, tooLarge.code)
    }

    @Test
    fun `file_delete enforces whitelist and mandatory on-device confirmation gate`() {
        val filePath = Files.write(downloadRoot.resolve("to_delete.txt"), "secret-body-never-in-audit".toByteArray(Charsets.UTF_8))
        val backend = LocalFileTransferBackend(whitelistPolicy = testPolicy)

        // 1) Missing confirmation gate -> fail closed
        val noGateHandler = FileTransferActionHandlers(backend = backend, sensitiveConfirmGate = null, isPausedProvider = { false })
        val noGateRes = noGateHandler.executeFileAction("file.delete", buildJsonObject { put("path", filePath.toString()) })
        assertFalse(noGateRes.ok)
        assertEquals(ErrorCodes.ERR_CONFIRM_UNAVAILABLE, noGateRes.code)
        assertTrue(Files.exists(filePath))

        // 2) User denies (even when general sensitiveConfirm toggle is OFF -> still prompts!)
        var promptCount = 0
        val denyGate = SensitiveConfirmationGate(
            isEnabledProvider = { false },
            screenCanPromptProvider = { true },
            prompter = {
                promptCount++
                SensitiveConfirmationOutcome.DENIED
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            sessionGrantManager = SensitiveSessionGrantManager(),
        )
        val denyHandler = FileTransferActionHandlers(backend = backend, sensitiveConfirmGate = denyGate, isPausedProvider = { false })
        val denyRes = denyHandler.executeFileAction("file.delete", buildJsonObject { put("path", filePath.toString()) })
        assertFalse(denyRes.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, denyRes.code)
        assertEquals(1, promptCount)
        assertTrue(Files.exists(filePath))

        // 3) User approves -> file deleted + audit contains size & hash, not body
        val approveGate = SensitiveConfirmationGate(
            isEnabledProvider = { false },
            screenCanPromptProvider = { true },
            prompter = { SensitiveConfirmationOutcome.APPROVED },
            auditTracker = SensitiveConfirmationAuditTracker(),
            sessionGrantManager = SensitiveSessionGrantManager(),
        )
        val okHandler = FileTransferActionHandlers(backend = backend, sensitiveConfirmGate = approveGate, isPausedProvider = { false })
        val okRes = okHandler.executeFileAction("file.delete", buildJsonObject { put("path", filePath.toString()) })
        assertTrue(okRes.ok)
        assertEquals(true, (okRes.data["deleted"] as? JsonPrimitive)?.booleanOrNull)
        assertFalse(Files.exists(filePath))
        assertFalse(okRes.auditSummary.contains("secret-body-never-in-audit"))
        assertTrue(okRes.auditSummary.contains("sha256="))
    }

    // -----------------------------------------------------------------------
    // 3. app.install / app.uninstall / app.clear_cache (manual switch + confirm + guards)
    // -----------------------------------------------------------------------

    @Test
    fun `app_install blocks remote bytes or URL, requires manual switch and confirmation, enforces self and blacklist guards, and verifies readback`() {
        val apkFile = Files.write(downloadRoot.resolve("demo-v2.apk"), "fake-apk-bytes-v2".toByteArray())
        val apkSha = LocalFileTransferBackend.computeFileSha256(apkFile)
        val signer = setOf("a".repeat(64))
        var appOpsEnabled = false
        var confirmOutcome = SensitiveConfirmationOutcome.APPROVED
        var confirmPrompts = 0
        val dhizuku = FakeDhizukuPackageOps(status = DhizukuStatus.AUTHORIZED)
        val shizuku = FakeShizukuLifecycleOps(status = ShizukuStatus.READY)
        var parsedApkMeta = ApkMetadata("com.example.demo", 20L, "2.0.0", signer)
        var installedReadbackMeta: ApkMetadata? = parsedApkMeta

        val gate = SensitiveConfirmationGate(
            isEnabledProvider = { false },
            screenCanPromptProvider = { true },
            prompter = {
                confirmPrompts++
                confirmOutcome
            },
            auditTracker = SensitiveConfirmationAuditTracker(),
            sessionGrantManager = SensitiveSessionGrantManager(),
        )
        val handler = AppLifecycleActionHandlers(
            shizukuOps = shizuku,
            dhizukuOps = dhizuku,
            apkInspector = object : InstalledApkInspector {
                override fun inspectApkFile(apkFile: File): ApkMetadata = parsedApkMeta
                override fun getInstalledPackageMetadata(packageName: String): ApkMetadata? = installedReadbackMeta
            },
            whitelistPolicy = testPolicy,
            sensitiveConfirmGate = gate,
            isAppPackageOpsEnabledProvider = { appOpsEnabled },
            isPausedProvider = { false },
        )

        // A) Remote APK bytes / URL sideloading ALWAYS hard-blocked (even with switch OFF or ON)
        for (badKey in listOf("apk_base64", "data_base64", "url", "download_url")) {
            val res = handler.executeAppLifecycleAction(
                "app.install",
                buildJsonObject {
                    put("apk_path", apkFile.toString())
                    put(badKey, "AAAA")
                },
            )
            assertFalse(res.ok)
            assertEquals(ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED, res.code)
        }

        // B) Manual switch OFF -> ERR_APP_MANAGEMENT_DISABLED
        val disabled = handler.executeAppLifecycleAction(
            "app.install",
            buildJsonObject { put("apk_path", apkFile.toString()) },
        )
        assertFalse(disabled.ok)
        assertEquals(ErrorCodes.ERR_APP_MANAGEMENT_DISABLED, disabled.code)
        assertEquals(0, confirmPrompts)

        // Enable local manual switch
        appOpsEnabled = true

        // C) Outside-whitelist APK -> ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED
        val outsideApk = Files.write(outsideRoot.resolve("evil.apk"), "evil".toByteArray())
        val outsideRes = handler.executeAppLifecycleAction(
            "app.install",
            buildJsonObject { put("apk_path", outsideApk.toString()) },
        )
        assertFalse(outsideRes.ok)
        assertEquals(ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED, outsideRes.code)
        assertEquals(0, confirmPrompts)

        // D) Self package in whitelisted APK -> hard refused (must use update.install!)
        parsedApkMeta = ApkMetadata("io.github.wonceylan.wishghost", 72L, "0.6.14", signer)
        val selfRes = handler.executeAppLifecycleAction(
            "app.install",
            buildJsonObject { put("apk_path", apkFile.toString()) },
        )
        assertFalse(selfRes.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, selfRes.code)
        assertEquals(0, confirmPrompts)

        // E) Blacklisted bank package -> hard refused
        parsedApkMeta = ApkMetadata("com.icbc", 10L, "1.0", signer)
        val bankRes = handler.executeAppLifecycleAction(
            "app.install",
            buildJsonObject { put("apk_path", apkFile.toString()) },
        )
        assertFalse(bankRes.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, bankRes.code)
        assertEquals(0, confirmPrompts)

        // Restore normal demo APK
        parsedApkMeta = ApkMetadata("com.example.demo", 20L, "2.0.0", signer)
        installedReadbackMeta = parsedApkMeta

        // F) Confirmation denied -> ERR_USER_DENIED, installer never invoked
        confirmOutcome = SensitiveConfirmationOutcome.DENIED
        val deniedRes = handler.executeAppLifecycleAction(
            "app.install",
            buildJsonObject { put("apk_path", apkFile.toString()) },
        )
        assertFalse(deniedRes.ok)
        assertEquals(ErrorCodes.ERR_USER_DENIED, deniedRes.code)
        assertEquals(0, dhizuku.installCalls)

        // G) Confirmation approved + readback signer mismatch -> NO fake success
        confirmOutcome = SensitiveConfirmationOutcome.APPROVED
        installedReadbackMeta = ApkMetadata("com.example.demo", 20L, "2.0.0", setOf("b".repeat(64)))
        val mismatchRes = handler.executeAppLifecycleAction(
            "app.install",
            buildJsonObject {
                put("apk_path", apkFile.toString())
                put("expected_package_name", "com.example.demo")
                put("expected_sha256", apkSha)
            },
        )
        assertFalse(mismatchRes.ok)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, mismatchRes.code)
        assertEquals(false, (mismatchRes.data["verified"] as? JsonPrimitive)?.booleanOrNull)

        // H) Confirmation approved + matching readback -> success!
        installedReadbackMeta = parsedApkMeta
        val okRes = handler.executeAppLifecycleAction(
            "app.install",
            buildJsonObject {
                put("apk_path", apkFile.toString())
                put("expected_package_name", "com.example.demo")
                put("expected_sha256", apkSha)
            },
        )
        assertTrue(okRes.ok)
        assertEquals(true, (okRes.data["installed"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (okRes.data["verified"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals("dhizuku", (okRes.data["channel"] as? JsonPrimitive)?.contentOrNull)
        assertEquals("a".repeat(64), (okRes.data["signer_sha256"]?.jsonArray?.first() as? JsonPrimitive)?.contentOrNull)
    }

    @Test
    fun `app_uninstall blocks protected, system, self, and blacklisted apps and requires manual switch plus confirmation`() {
        var appOpsEnabled = true
        var installed = mutableMapOf(
            "io.github.wonceylan.wishghost" to AppTargetMetadata("io.github.wonceylan.wishghost", "WishGhost"),
            "moe.shizuku.privileged.api" to AppTargetMetadata("moe.shizuku.privileged.api", "Shizuku"),
            "com.android.chrome" to AppTargetMetadata("com.android.chrome", "Chrome", isSystem = true),
            "com.eg.android.AlipayGphone" to AppTargetMetadata("com.eg.android.AlipayGphone", "支付宝"),
            "com.example.userapp" to AppTargetMetadata("com.example.userapp", "Demo User App", isSystem = false),
        )
        var confirmPrompts = 0
        var confirmOutcome = SensitiveConfirmationOutcome.APPROVED
        val dhizuku = FakeDhizukuPackageOps(
            status = DhizukuStatus.AUTHORIZED,
            onUninstall = { pkg -> installed.remove(pkg) },
        )
        val handler = AppLifecycleActionHandlers(
            shizukuOps = FakeShizukuLifecycleOps(status = ShizukuStatus.READY),
            dhizukuOps = dhizuku,
            targetInspector = object : AppTargetInspector {
                override fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata? = installed[packageName]
            },
            sensitiveConfirmGate = SensitiveConfirmationGate(
                isEnabledProvider = { false },
                screenCanPromptProvider = { true },
                prompter = {
                    confirmPrompts++
                    confirmOutcome
                },
                auditTracker = SensitiveConfirmationAuditTracker(),
                sessionGrantManager = SensitiveSessionGrantManager(),
            ),
            isAppPackageOpsEnabledProvider = { appOpsEnabled },
            isPausedProvider = { false },
        )

        // Protected / self / system / blacklisted all hard-denied BEFORE prompt
        for (pkg in listOf("io.github.wonceylan.wishghost", "moe.shizuku.privileged.api", "com.android.chrome", "com.eg.android.AlipayGphone")) {
            val res = handler.executeAppLifecycleAction("app.uninstall", buildJsonObject { put("package_name", pkg) })
            assertFalse(res.ok)
            assertEquals("Expected ERR_UNINSTALL_PROTECTED_BLOCKED for $pkg", ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED, res.code)
        }
        assertEquals(0, confirmPrompts)

        // Manual switch OFF -> ERR_APP_MANAGEMENT_DISABLED
        appOpsEnabled = false
        val disabledRes = handler.executeAppLifecycleAction("app.uninstall", buildJsonObject { put("package_name", "com.example.userapp") })
        assertEquals(ErrorCodes.ERR_APP_MANAGEMENT_DISABLED, disabledRes.code)

        // Manual switch ON + user denies -> ERR_USER_DENIED
        appOpsEnabled = true
        confirmOutcome = SensitiveConfirmationOutcome.DENIED
        val denyRes = handler.executeAppLifecycleAction("app.uninstall", buildJsonObject { put("package_name", "com.example.userapp") })
        assertEquals(ErrorCodes.ERR_USER_DENIED, denyRes.code)
        assertTrue(installed.containsKey("com.example.userapp"))

        // Manual switch ON + user approves -> uninstalled + verified readback!
        confirmOutcome = SensitiveConfirmationOutcome.APPROVED
        val okRes = handler.executeAppLifecycleAction("app.uninstall", buildJsonObject { put("package_name", "com.example.userapp") })
        assertTrue(okRes.ok)
        assertEquals(true, (okRes.data["verified_uninstalled"] as? JsonPrimitive)?.booleanOrNull)
        assertFalse(installed.containsKey("com.example.userapp"))
    }

    @Test
    fun `app_clear_cache requires manual switch and confirmation, rejects clear_data, and preserves app data`() {
        var appOpsEnabled = true
        val shizuku = FakeShizukuLifecycleOps(status = ShizukuStatus.READY)
        val targets = mapOf(
            "com.example.demo" to AppTargetMetadata("com.example.demo", "Demo"),
            "com.icbc" to AppTargetMetadata("com.icbc", "工商银行"),
        )
        val handler = AppLifecycleActionHandlers(
            shizukuOps = shizuku,
            targetInspector = object : AppTargetInspector {
                override fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata? = targets[packageName]
            },
            sensitiveConfirmGate = SensitiveConfirmationGate(
                isEnabledProvider = { false },
                screenCanPromptProvider = { true },
                prompter = { SensitiveConfirmationOutcome.APPROVED },
                auditTracker = SensitiveConfirmationAuditTracker(),
                sessionGrantManager = SensitiveSessionGrantManager(),
            ),
            isAppPackageOpsEnabledProvider = { appOpsEnabled },
            isPausedProvider = { false },
        )

        // Reject any attempt to clear data
        val clearDataRes = handler.executeAppLifecycleAction(
            "app.clear_cache",
            buildJsonObject {
                put("package_name", "com.example.demo")
                put("clear_data", true)
            },
        )
        assertFalse(clearDataRes.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, clearDataRes.code)

        // Reject blacklisted package
        val bankRes = handler.executeAppLifecycleAction(
            "app.clear_cache",
            buildJsonObject { put("package_name", "com.icbc") },
        )
        assertFalse(bankRes.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, bankRes.code)

        // Switch OFF -> ERR_APP_MANAGEMENT_DISABLED
        appOpsEnabled = false
        assertEquals(
            ErrorCodes.ERR_APP_MANAGEMENT_DISABLED,
            handler.executeAppLifecycleAction("app.clear_cache", buildJsonObject { put("package_name", "com.example.demo") }).code,
        )

        // Switch ON + approved -> clears cache only (data_preserved=true)
        appOpsEnabled = true
        val okRes = handler.executeAppLifecycleAction(
            "app.clear_cache",
            buildJsonObject { put("package_name", "com.example.demo") },
        )
        assertTrue(okRes.ok)
        assertEquals(true, (okRes.data["cache_cleared"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(true, (okRes.data["data_preserved"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(1, shizuku.clearCacheCalls)

        // Verify ShizukuAppLifecycleExecutorCore.clearPackageCache never calls pm clear
        var pmClearCalled = false
        val core = ShizukuAppLifecycleExecutorCore(
            uidProvider = { 2000 },
            shellRunner = { cmd, _, _ ->
                if (cmd.contains("clear")) pmClearCalled = true
                ShizukuShellResult(0, "")
            },
            platformCacheCleaner = { true to "ipackagemanager_delete_cache_as_user" },
        )
        val cacheRes = core.clearPackageCache("com.example.demo")
        assertTrue(cacheRes.ok)
        assertTrue(cacheRes.dataPreserved)
        assertFalse("Must never invoke pm clear", pmClearCalled)
    }

    // -----------------------------------------------------------------------
    // 4. End-to-end TaskExecutionEngine envelope + audit hash chain test
    // -----------------------------------------------------------------------

    @Test
    fun `TaskExecutionEngine dispatches file_list and app_force_stop through encrypted envelope and audits validly`() = runBlocking {
        val brainKeys = SoftwarePhoneKeyProvider()
        val phoneKeys = SoftwarePhoneKeyProvider()
        val config = PairingConfig(
            relayUrl = "wss://relay.example.com/v1/ws",
            deviceId = "phone-batch2",
            deviceToken = "token-batch2-1234567890",
            brainId = "brain-main",
            brainSignPubKey = brainKeys.getSignPublicKeySpkiBase64(),
            brainEcdhPubKey = brainKeys.getEcdhPublicKeySpkiBase64(),
        )
        val auditEntries = mutableListOf<AuditEntry>()
        val auditLog = object : AuditLogRepository {
            override fun append(
                taskId: String,
                action: String,
                resultCode: String,
                localRequiresApproval: Boolean,
                redactedCount: Int,
                summary: String,
                timestampSec: Long,
            ): AuditEntry {
                val prev = auditEntries.lastOrNull()?.entryHash ?: AuditHashChain.GENESIS_HASH
                val entry = AuditHashChain.createChainedEntry(
                    prevHash = prev,
                    timestampSec = timestampSec,
                    taskId = taskId,
                    action = action,
                    resultCode = resultCode,
                    localRequiresApproval = localRequiresApproval,
                    redactedCount = redactedCount,
                    summary = summary,
                    id = (auditEntries.size + 1).toLong(),
                )
                auditEntries += entry
                return entry
            }

            override fun recent(limit: Int): List<AuditEntry> = auditEntries.takeLast(limit).asReversed()
            override fun exportJsonl(limit: Int?): String = AuditHashChain.toJsonl(auditEntries)
            override fun verifyIntegrity(): ChainVerificationResult = AuditHashChain.verifyChain(auditEntries)
        }

        Files.write(downloadRoot.resolve("sample.txt"), "hello".toByteArray(Charsets.UTF_8))
        val nowSec = 1_800_000_000L
        val engine = TaskExecutionEngine(
            configProvider = { config },
            phoneKeys = phoneKeys,
            replayStore = InMemoryReplayStore(),
            auditLog = auditLog,
            actionExecutor = object : ReadOnlyActionExecutor {
                override fun executeReadOnly(action: String, params: JsonObject): ActionExecutionOutcome =
                    ActionExecutionOutcome(ok = true, code = ErrorCodes.OK, message = "ok")
            },
            isPausedProvider = { false },
            nowSecProvider = { nowSec },
            fileTransferExecutor = FileTransferActionHandlers(
                backend = LocalFileTransferBackend(whitelistPolicy = testPolicy),
                isPausedProvider = { false },
            ),
            appLifecycleExecutor = AppLifecycleActionHandlers(
                shizukuOps = FakeShizukuLifecycleOps(status = ShizukuStatus.READY),
                targetInspector = object : AppTargetInspector {
                    override fun inspect(packageName: String, includeUninstalled: Boolean): AppTargetMetadata = AppTargetMetadata(packageName, "Demo")
                },
                isPausedProvider = { false },
            ),
        )

        val listEnv = EnvelopeCodec.sealEnvelope(
            msgType = CryptoConstants.MSG_TYPE_REQUEST,
            taskId = "task-file-list-1",
            seq = 1L,
            senderId = config.brainId,
            recipientId = config.deviceId,
            innerPayloadJson = buildJsonObject {
                put("action", "file.list")
                put("params", buildJsonObject { put("path", downloadRoot.toString()) })
                put("requires_approval", false)
            }.toString(),
            senderKeys = brainKeys,
            recipientEcdhPubKey = phoneKeys.ecdhKeyPair.public,
            issuedAtSec = nowSec,
        )
        val resp1 = engine.onEncryptedEnvelopeReceived(EnvelopeCodec.encodeEnvelopeJson(listEnv))
        assertNotNull(resp1)
        val opened1 = EnvelopeCodec.openEnvelope(
            rawEnvelopeJson = resp1!!,
            expectedMsgType = CryptoConstants.MSG_TYPE_RESPONSE,
            expectedSenderId = config.deviceId,
            expectedRecipientId = config.brainId,
            senderSignPubKey = phoneKeys.signKeyPair.public,
            recipientKeys = brainKeys,
            expectedTaskId = "task-file-list-1",
            expectedSeq = 1L,
            nowSec = nowSec,
        )
        assertEquals(true, (opened1.innerJson["ok"] as? JsonPrimitive)?.booleanOrNull)
        assertTrue(auditEntries.any { it.action == "file.list" && it.resultCode == ErrorCodes.OK })
        assertTrue(auditLog.verifyIntegrity().valid)
        engine.shutdown()
    }

    // -----------------------------------------------------------------------
    // Fakes
    // -----------------------------------------------------------------------

    private class FakeShizukuLifecycleOps(
        var status: ShizukuStatus,
    ) : ShizukuAppLifecycleOperations {
        var forceStopCalls = 0
        var clearCacheCalls = 0

        override fun currentStatus(): ShizukuStatus = status

        override fun forceStopPackage(packageName: String): ShizukuOperationResult<ShizukuForceStopResult> {
            forceStopCalls++
            return ShizukuOperationResult.Success(
                ShizukuForceStopResult(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    packageName = packageName,
                    commandExitCode = 0,
                    wasRunning = true,
                    verifiedStopped = true,
                    remainingPids = emptyList(),
                    probeSource = "ps",
                    executorUid = 2000,
                ),
            )
        }

        override fun installApkFromPath(apkPath: String, expectedPackageName: String): ShizukuOperationResult<ShizukuPackageOpResult> =
            ShizukuOperationResult.Success(
                ShizukuPackageOpResult(ok = true, packageName = expectedPackageName, commandExitCode = 0, channel = "shizuku"),
            )

        override fun uninstallPackage(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> =
            ShizukuOperationResult.Success(
                ShizukuPackageOpResult(ok = true, packageName = packageName, commandExitCode = 0, channel = "shizuku"),
            )

        override fun clearPackageCache(packageName: String): ShizukuOperationResult<ShizukuPackageOpResult> {
            clearCacheCalls++
            return ShizukuOperationResult.Success(
                ShizukuPackageOpResult(
                    ok = true,
                    packageName = packageName,
                    commandExitCode = 0,
                    channel = "shizuku",
                    method = "ipackagemanager_delete_cache_as_user",
                    dataPreserved = true,
                ),
            )
        }

        override fun executeWhitelistedFileOp(requestJson: String): ShizukuOperationResult<String> =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_SHIZUKU_INACTIVE, "unused", status)
    }

    private class FakeDhizukuPackageOps(
        var status: DhizukuStatus,
        private val onUninstall: (String) -> Unit = {},
    ) : DhizukuPackageLifecycleOperations {
        var installCalls = 0

        override fun currentStatus(): DhizukuStatus = status

        override fun trySilentInstall(
            apkFile: File,
            expectedPackageName: String,
            requestedVersionName: String,
        ): SilentInstallResult {
            installCalls++
            return SilentInstallResult.Installed(sessionId = 99, channel = "dhizuku")
        }

        override fun trySilentUninstall(packageName: String): DhizukuOperationResult<Unit> {
            onUninstall(packageName)
            return DhizukuOperationResult.Success(Unit)
        }
    }
}
