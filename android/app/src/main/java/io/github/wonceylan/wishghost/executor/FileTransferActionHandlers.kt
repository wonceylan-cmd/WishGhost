package io.github.wonceylan.wishghost.executor

import android.content.Context
import android.os.Environment
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.ConstantTime
import io.github.wonceylan.wishghost.crypto.ProtocolCryptoException
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveActionCategory
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.mirror.H264Chunker
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import io.github.wonceylan.wishghost.update.SelfUpdateValidator
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.AccessDeniedException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID

/**
 * 文件导出/导入通道预算与上限常量（单一事实来源）。
 *
 * 分片大小与 256 KiB E2EE 信封预算推导：
 * - 外层信封上限 CryptoConstants.MAX_ENVELOPE_BYTES = 262,144 B (256 KiB)；
 * - 双重 Base64 膨胀系数 = (4/3)^2 = 16/9 ≈ 1.778（内层 data_base64 + 外层 AES-GCM ciphertext）；
 * - 取 MAX_CHUNK_BYTES = 122,880 B (120 KiB，既是 3 的整数倍避免 Base64 padding 浪费，也是 4 KiB 页对齐)：
 *   * 内层 Base64 = 163,840 B；
 *   * 叠加内层 JSON 元数据 (~2 KiB) + 16 B GCM Tag = ~165,904 B；
 *   * 外层 Base64 + 外层信封头 (~1.5 KiB) = ~222,750 B，距 262,144 B 仍有 ~39 KiB (~15%) 安全余量，
 *     可容纳长 UTF-8 中文路径及 JSON 转义开销，绝不触发信封超限。
 */
object FileTransferConstants {
    const val MAX_CHUNK_BYTES: Int = 122_880 // 120 KiB (40,960 * 3, 30 * 4096)
    const val DEFAULT_READ_LENGTH: Int = MAX_CHUNK_BYTES
    const val MAX_READ_FILE_BYTES: Long = 100L * 1024L * 1024L // 100 MiB
    const val MAX_WRITE_FILE_BYTES: Long = 50L * 1024L * 1024L // 50 MiB
    const val MAX_LIST_ENTRIES: Int = 500
    const val DEFAULT_LIST_ENTRIES: Int = 200
    const val MAX_PATH_LENGTH: Int = 1024
    const val TEMP_FILE_PREFIX: String = ".wishghost-tmp-"
    const val TEMP_FILE_SUFFIX: String = ".part"
    const val STALE_TEMP_AGE_MS: Long = 30L * 60L * 1000L

    val SAFE_UPLOAD_ID_REGEX = Regex("^[A-Za-z0-9._-]{8,64}$")
    val SHA256_HEX_REGEX = Regex("^[0-9a-f]{64}$")

    fun estimatedEnvelopeBytesForChunk(rawBytes: Int): Int =
        H264Chunker.estimateEnvelopeBytes(rawBytes)
}

sealed class WhitelistPathResolution {
    data class Allowed(
        val requestedPath: String,
        val resolvedPath: Path,
        val matchedRoot: Path,
        val exists: Boolean,
    ) : WhitelistPathResolution()

    data class Denied(
        val code: String,
        val message: String,
    ) : WhitelistPathResolution()
}

/**
 * 文件路径白名单策略（纯 Kotlin + java.nio.file，JVM 单测与 Android 运行时共用）：
 * 1. 默认白名单目录：/sdcard/Download、/sdcard/Documents、/sdcard/DCIM、/sdcard/Pictures 及 WishGhost 自身外部目录；
 * 2. 词法级硬拒绝：空路径、控制字符/NUL、反斜杠（Unix 模式）、相对路径、任意 `..` 或 `.` 穿越段；
 * 3. 物理级防逃逸：通过 toRealPath() 与逐级 isSymbolicLink() 拦截任何符号链接叶节点及符号链接目录逃逸；
 * 4. 纵深防御：显式拒绝任何系统目录（/system /data /proc /etc 等）与其他应用私有目录（Android/data/<other>）。
 */
class FileWhitelistPolicy(
    private val rawAllowedRoots: List<Path>,
    private val aliasPrefixes: List<Pair<String, Path>> = emptyList(),
    private val unixStrictMode: Boolean = true,
) {
    private val forbiddenUnixPrefixes: List<String> = listOf(
        "/system",
        "/vendor",
        "/product",
        "/data",
        "/proc",
        "/sys",
        "/dev",
        "/etc",
        "/root",
        "/sbin",
        "/oem",
        "/odm",
        "/apex",
        "/mnt/vendor",
    )

    fun allowedRootDisplays(): List<String> = canonicalAllowedRoots().map { it.toString() }

    private fun canonicalAllowedRoots(): List<Path> {
        val out = LinkedHashSet<Path>()
        for (root in rawAllowedRoots) {
            val normalized = root.toAbsolutePath().normalize()
            val canonical = if (Files.exists(normalized)) {
                runCatching { normalized.toRealPath() }.getOrDefault(normalized)
            } else {
                normalized
            }
            out.add(canonical)
        }
        return out.toList()
    }

    fun resolveForRead(rawPath: String): WhitelistPathResolution =
        resolve(rawPath = rawPath, mustExist = true, allowRootDirectory = false, allowSymlinkLeaf = false)

    fun resolveForList(rawPath: String): WhitelistPathResolution =
        resolve(rawPath = rawPath, mustExist = true, allowRootDirectory = true, allowSymlinkLeaf = false)

    fun resolveForWrite(rawPath: String): WhitelistPathResolution =
        resolve(rawPath = rawPath, mustExist = false, allowRootDirectory = false, allowSymlinkLeaf = false)

    fun resolveForDelete(rawPath: String): WhitelistPathResolution =
        resolve(rawPath = rawPath, mustExist = true, allowRootDirectory = false, allowSymlinkLeaf = false)

    fun resolve(
        rawPath: String?,
        mustExist: Boolean,
        allowRootDirectory: Boolean,
        allowSymlinkLeaf: Boolean = false,
    ): WhitelistPathResolution {
        val trimmed = rawPath?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > FileTransferConstants.MAX_PATH_LENGTH) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "文件路径为空或长度超出上限（最大 ${FileTransferConstants.MAX_PATH_LENGTH} 字符）",
            )
        }
        if (trimmed.any { it == '\u0000' || it.isISOControl() }) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "文件路径包含非法控制字符或 NUL 字节，已拒绝",
            )
        }
        if (unixStrictMode && trimmed.contains('\\')) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "文件路径禁止包含反斜杠字符，已拒绝",
            )
        }

        // 词法穿越拦截：无论是否经过规范化，包含 `..` 或 `.` 路径段一律硬拒绝
        val segments = trimmed.split('/', '\\')
        for (seg in segments) {
            if (seg == ".." || seg == ".") {
                return WhitelistPathResolution.Denied(
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "检测到路径穿越段（.. 或 .），已硬拒绝：$trimmed",
                )
            }
        }

        if (unixStrictMode && !trimmed.startsWith("/")) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "文件路径必须为白名单内的绝对路径：$trimmed",
            )
        }

        val expandedPath = expandAlias(trimmed)
            ?: return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "文件路径格式非法：$trimmed",
            )

        if (!expandedPath.isAbsolute) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "文件路径必须为绝对路径：$trimmed",
            )
        }

        val normalizedCandidate = expandedPath.normalize()
        val unixStyleNormalized = normalizedCandidate.toString().replace('\\', '/')

        // 纵深防御：系统目录与其他应用私有目录硬拒绝
        if (isForbiddenSystemOrForeignAppPath(unixStyleNormalized)) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "禁止访问系统目录或非自身应用私有目录：$trimmed",
            )
        }

        val roots = canonicalAllowedRoots()
        if (roots.isEmpty()) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "未配置任何文件白名单根目录，已拒绝访问",
            )
        }

        // 检查符号链接与规范路径是否在白名单内
        val leafIsSymlink = runCatching { Files.isSymbolicLink(normalizedCandidate) }.getOrDefault(false)
        if (leafIsSymlink && !allowSymlinkLeaf) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "禁止对符号链接执行文件操作：$trimmed",
            )
        }

        val existsNoFollow = Files.exists(normalizedCandidate, LinkOption.NOFOLLOW_LINKS)
        if (existsNoFollow) {
            val realPath = try {
                normalizedCandidate.toRealPath()
            } catch (e: AccessDeniedException) {
                // Scoped Storage 无法读取目标元数据，先按词法检查是否在白名单根内再交由调用方决定是否降级 Shizuku
                val lexicalRoot = roots.firstOrNull { normalizedCandidate.startsWith(it) }
                    ?: return WhitelistPathResolution.Denied(
                        code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                        message = "路径不在允许的白名单目录内：$trimmed",
                    )
                if (!allowRootDirectory && normalizedCandidate == lexicalRoot) {
                    return WhitelistPathResolution.Denied(
                        code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                        message = "禁止直接对白名单根目录执行该操作：$trimmed",
                    )
                }
                return WhitelistPathResolution.Allowed(
                    requestedPath = trimmed,
                    resolvedPath = normalizedCandidate,
                    matchedRoot = lexicalRoot,
                    exists = true,
                )
            } catch (e: Exception) {
                return WhitelistPathResolution.Denied(
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "解析真实文件路径失败，已拒绝：${e.javaClass.simpleName}",
                )
            }

            if (isForbiddenSystemOrForeignAppPath(realPath.toString().replace('\\', '/'))) {
                return WhitelistPathResolution.Denied(
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "目标路径解析后指向系统或应用私有目录，已硬拒绝",
                )
            }

            val matchedRoot = roots.firstOrNull { realPath.startsWith(it) }
                ?: return WhitelistPathResolution.Denied(
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "路径不在允许的白名单目录内（可能经过符号链接逃逸）：$trimmed",
                )

            // 沿候选路径自白名单根逐级核查，阻断中间目录符号链接
            if (hasSymlinkSegmentUnderRoot(normalizedCandidate, matchedRoot)) {
                return WhitelistPathResolution.Denied(
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "路径包含符号链接中间目录，已硬拒绝：$trimmed",
                )
            }

            if (!allowRootDirectory && realPath == matchedRoot) {
                return WhitelistPathResolution.Denied(
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "禁止直接对白名单根目录执行该操作：$trimmed",
                )
            }

            return WhitelistPathResolution.Allowed(
                requestedPath = trimmed,
                resolvedPath = realPath,
                matchedRoot = matchedRoot,
                exists = true,
            )
        }

        // 路径尚不存在：沿祖先目录上溯至最近已存在目录做符号链接与白名单校验
        val tailSegments = ArrayDeque<Path>()
        var cursor: Path? = normalizedCandidate
        while (cursor != null && !Files.exists(cursor, LinkOption.NOFOLLOW_LINKS)) {
            val fileName = cursor.fileName
            if (fileName != null) {
                tailSegments.addFirst(fileName)
            }
            cursor = cursor.parent
        }
        val existingAncestor = cursor
            ?: return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "路径不在允许的白名单目录内：$trimmed",
            )

        if (runCatching { Files.isSymbolicLink(existingAncestor) }.getOrDefault(false)) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "目标祖先目录为符号链接，已硬拒绝：$trimmed",
            )
        }

        val realAncestor = runCatching { existingAncestor.toRealPath() }.getOrElse {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "无法解析父目录真实路径，已拒绝：$trimmed",
            )
        }

        var reconstructed = realAncestor
        for (seg in tailSegments) {
            reconstructed = reconstructed.resolve(seg)
        }
        reconstructed = reconstructed.normalize()

        if (isForbiddenSystemOrForeignAppPath(reconstructed.toString().replace('\\', '/'))) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "禁止写入系统目录或非自身应用私有目录：$trimmed",
            )
        }

        val matchedRoot = roots.firstOrNull { reconstructed.startsWith(it) }
            ?: return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "路径不在允许的白名单目录内：$trimmed",
            )

        if (hasSymlinkSegmentUnderRoot(existingAncestor, matchedRoot)) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "目标父路径包含符号链接目录，已硬拒绝：$trimmed",
            )
        }

        if (!allowRootDirectory && reconstructed == matchedRoot) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "禁止直接对白名单根目录执行该操作：$trimmed",
            )
        }

        if (mustExist) {
            return WhitelistPathResolution.Denied(
                code = ErrorCodes.ERR_FILE_NOT_FOUND,
                message = "目标路径不存在：$trimmed",
            )
        }

        return WhitelistPathResolution.Allowed(
            requestedPath = trimmed,
            resolvedPath = reconstructed,
            matchedRoot = matchedRoot,
            exists = false,
        )
    }

    private fun expandAlias(rawPath: String): Path? {
        for ((prefix, target) in aliasPrefixes) {
            val cleanPrefix = prefix.trimEnd('/')
            if (rawPath == cleanPrefix) {
                return target
            }
            if (rawPath.startsWith("$cleanPrefix/")) {
                val rel = rawPath.substring(cleanPrefix.length + 1)
                return runCatching { target.resolve(rel) }.getOrNull()
            }
        }
        return runCatching { Paths.get(rawPath) }.getOrNull()
    }

    private fun hasSymlinkSegmentUnderRoot(candidate: Path, canonicalRoot: Path): Boolean {
        val candidateNorm = candidate.toAbsolutePath().normalize()
        val matchingPrefix = if (candidateNorm.startsWith(canonicalRoot)) {
            canonicalRoot
        } else {
            rawAllowedRoots
                .map { it.toAbsolutePath().normalize() }
                .firstOrNull { candidateNorm.startsWith(it) }
                ?: return false
        }
        val rel = runCatching { matchingPrefix.relativize(candidateNorm) }.getOrNull() ?: return false
        var current = matchingPrefix
        for (part in rel) {
            if (part.toString().isEmpty()) continue
            current = current.resolve(part)
            if (Files.exists(current, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(current)) {
                return true
            }
        }
        return false
    }

    private fun isForbiddenSystemOrForeignAppPath(unixNormalized: String): Boolean {
        val lower = unixNormalized.lowercase(Locale.US)
        for (prefix in forbiddenUnixPrefixes) {
            if (lower == prefix || lower.startsWith("$prefix/")) {
                return true
            }
        }
        val androidObbMarker = "/android/obb"
        if (lower.endsWith(androidObbMarker) || lower.contains("$androidObbMarker/")) {
            return true
        }
        val androidDataMarker = "/android/data/"
        val dataIdx = lower.indexOf(androidDataMarker)
        if (dataIdx >= 0) {
            val after = lower.substring(dataIdx + androidDataMarker.length)
            val pkgSegment = after.substringBefore('/')
            if (pkgSegment.isNotEmpty() && pkgSegment != SecurityBlacklist.SELF_PACKAGE.lowercase(Locale.US)) {
                return true
            }
        }
        return false
    }

    companion object {
        private const val SDCARD_PREFIX = "/sdcard"
        private const val EMULATED_ZERO_PREFIX = "/storage/emulated/0"

        fun createAndroid(context: Context? = null): FileWhitelistPolicy {
            val extStorageRoot: Path = runCatching {
                Environment.getExternalStorageDirectory()?.toPath()
            }.getOrNull() ?: Paths.get(EMULATED_ZERO_PREFIX)

            val selfExternalDir: Path = runCatching {
                context?.applicationContext?.getExternalFilesDir(null)?.toPath()
            }.getOrNull() ?: extStorageRoot.resolve("Android/data/${SecurityBlacklist.SELF_PACKAGE}/files")

            val roots = listOf(
                extStorageRoot.resolve("Download"),
                extStorageRoot.resolve("Documents"),
                extStorageRoot.resolve("DCIM"),
                extStorageRoot.resolve("Pictures"),
                selfExternalDir,
            )

            val aliases = buildList {
                add(SDCARD_PREFIX to extStorageRoot)
                if (extStorageRoot.toString() != EMULATED_ZERO_PREFIX) {
                    add(EMULATED_ZERO_PREFIX to extStorageRoot)
                }
            }
            return FileWhitelistPolicy(
                rawAllowedRoots = roots,
                aliasPrefixes = aliases,
                unixStrictMode = true,
            )
        }
    }
}

@Serializable
data class FileListEntryDto(
    val name: String,
    val path: String,
    val isDir: Boolean,
    val size: Long,
    val modifiedAtMs: Long,
)

@Serializable
data class FileListResultDto(
    val ok: Boolean,
    val code: String = ErrorCodes.OK,
    val message: String = "success",
    val path: String = "",
    val canonicalPath: String = "",
    val entries: List<FileListEntryDto> = emptyList(),
    val totalCount: Int = 0,
    val truncated: Boolean = false,
)

@Serializable
data class FileReadResultDto(
    val ok: Boolean,
    val code: String = ErrorCodes.OK,
    val message: String = "success",
    val path: String = "",
    val canonicalPath: String = "",
    val offset: Long = 0L,
    val length: Int = 0,
    val totalSize: Long = 0L,
    val sha256: String = "",
    val chunkSha256: String = "",
    val eof: Boolean = true,
    val nextOffset: Long? = null,
    val dataBase64: String = "",
)

@Serializable
data class FileWriteResultDto(
    val ok: Boolean,
    val code: String = ErrorCodes.OK,
    val message: String = "success",
    val path: String = "",
    val canonicalPath: String = "",
    val uploadId: String? = null,
    val offset: Long = 0L,
    val chunkBytes: Int = 0,
    val bytesWritten: Long = 0L,
    val totalSize: Long? = null,
    val sha256: String? = null,
    val chunkSha256: String = "",
    val committed: Boolean = false,
    val atomicRename: Boolean = false,
)

@Serializable
data class FileDeletePrecheckDto(
    val ok: Boolean,
    val code: String = ErrorCodes.OK,
    val message: String = "success",
    val path: String = "",
    val canonicalPath: String = "",
    val fileName: String = "",
    val size: Long = 0L,
    val sha256: String? = null,
)

@Serializable
data class FileDeleteResultDto(
    val ok: Boolean,
    val code: String = ErrorCodes.OK,
    val message: String = "success",
    val path: String = "",
    val canonicalPath: String = "",
    val size: Long = 0L,
    val sha256: String? = null,
    val deleted: Boolean = false,
)

@Serializable
data class ShizukuFileOpRequest(
    val op: String,
    val path: String,
    val limit: Int = FileTransferConstants.DEFAULT_LIST_ENTRIES,
    val includeHidden: Boolean = false,
    val offset: Long = 0L,
    val length: Int = FileTransferConstants.DEFAULT_READ_LENGTH,
    val dataBase64: String? = null,
    val uploadId: String? = null,
    val totalSize: Long? = null,
    val expectedSha256: String? = null,
    val expectedChunkSha256: String? = null,
    val finalChunk: Boolean = true,
    val overwrite: Boolean = true,
)

interface FileTransferBackend {
    fun listDirectory(path: String, limit: Int, includeHidden: Boolean): FileListResultDto
    fun readChunk(path: String, offset: Long, length: Int): FileReadResultDto
    fun writeChunk(
        path: String,
        chunkBytes: ByteArray,
        offset: Long,
        uploadId: String?,
        totalSize: Long?,
        expectedSha256: String?,
        expectedChunkSha256: String?,
        finalChunk: Boolean,
        overwrite: Boolean,
    ): FileWriteResultDto
    fun precheckDelete(path: String): FileDeletePrecheckDto
    fun deleteRegularFile(path: String): FileDeleteResultDto
}

/**
 * 纯 Java NIO 本地白名单文件后端（同时用于 JVM 单元测试、WishGhost 自身外部目录与 Shizuku UserService 内执行）。
 */
class LocalFileTransferBackend(
    val whitelistPolicy: FileWhitelistPolicy,
    private val maxChunkBytes: Int = FileTransferConstants.MAX_CHUNK_BYTES,
    private val maxReadFileBytes: Long = FileTransferConstants.MAX_READ_FILE_BYTES,
    private val maxWriteFileBytes: Long = FileTransferConstants.MAX_WRITE_FILE_BYTES,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
) : FileTransferBackend {

    override fun listDirectory(path: String, limit: Int, includeHidden: Boolean): FileListResultDto {
        val resolved = when (val res = whitelistPolicy.resolveForList(path)) {
            is WhitelistPathResolution.Denied -> return FileListResultDto(
                ok = false,
                code = res.code,
                message = res.message,
                path = path,
            )
            is WhitelistPathResolution.Allowed -> res
        }

        val dir = resolved.resolvedPath
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            return FileListResultDto(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "目标路径不是目录：$path",
                path = path,
                canonicalPath = dir.toString(),
            )
        }

        val allEntries = ArrayList<FileListEntryDto>()
        try {
            Files.newDirectoryStream(dir).use { stream ->
                for (child in stream) {
                    val name = child.fileName?.toString().orEmpty()
                    if (name.isEmpty()) continue
                    if (isInternalTempName(name)) continue
                    if (!includeHidden && name.startsWith(".")) continue
                    // 跳过指向白名单外的符号链接
                    if (Files.isSymbolicLink(child)) continue
                    val isDir = Files.isDirectory(child, LinkOption.NOFOLLOW_LINKS)
                    val size = if (isDir) 0L else runCatching { Files.size(child) }.getOrDefault(0L)
                    val mtime = runCatching { Files.getLastModifiedTime(child, LinkOption.NOFOLLOW_LINKS).toMillis() }
                        .getOrDefault(0L)
                    allEntries.add(
                        FileListEntryDto(
                            name = name,
                            path = child.toString(),
                            isDir = isDir,
                            size = size,
                            modifiedAtMs = mtime,
                        ),
                    )
                }
            }
        } catch (e: AccessDeniedException) {
            return FileListResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限读取目录（Android 分区存储受限）：${e.message ?: dir}",
                path = path,
                canonicalPath = dir.toString(),
            )
        } catch (e: SecurityException) {
            return FileListResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限读取目录（安全策略拒绝）：${e.message ?: dir}",
                path = path,
                canonicalPath = dir.toString(),
            )
        } catch (e: Exception) {
            return FileListResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "列举目录失败：${e.message ?: e.javaClass.simpleName}",
                path = path,
                canonicalPath = dir.toString(),
            )
        }

        allEntries.sortWith(compareByDescending<FileListEntryDto> { it.isDir }.thenBy { it.name.lowercase(Locale.US) })
        val safeLimit = limit.coerceIn(1, FileTransferConstants.MAX_LIST_ENTRIES)
        val truncated = allEntries.size > safeLimit
        val sliced = if (truncated) allEntries.subList(0, safeLimit).toList() else allEntries

        return FileListResultDto(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            path = path,
            canonicalPath = dir.toString(),
            entries = sliced,
            totalCount = allEntries.size,
            truncated = truncated,
        )
    }

    override fun readChunk(path: String, offset: Long, length: Int): FileReadResultDto {
        if (offset < 0L) {
            return FileReadResultDto(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "offset 必须 >= 0",
                path = path,
            )
        }
        if (length !in 1..maxChunkBytes) {
            return FileReadResultDto(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "length 必须为 1..$maxChunkBytes 之间的整数（对齐 256 KiB 信封预算）",
                path = path,
            )
        }

        val resolved = when (val res = whitelistPolicy.resolveForRead(path)) {
            is WhitelistPathResolution.Denied -> return FileReadResultDto(
                ok = false,
                code = res.code,
                message = res.message,
                path = path,
            )
            is WhitelistPathResolution.Allowed -> res
        }

        val target = resolved.resolvedPath
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            return FileReadResultDto(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "目标路径不是普通文件：$path",
                path = path,
                canonicalPath = target.toString(),
            )
        }

        return try {
            val totalSize = Files.size(target)
            if (totalSize > maxReadFileBytes) {
                return FileReadResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_FILE_TOO_LARGE,
                    message = "文件大小 (${totalSize} B) 超出读出上限（最大 ${maxReadFileBytes / (1024L * 1024L)} MiB）",
                    path = path,
                    canonicalPath = target.toString(),
                    totalSize = totalSize,
                )
            }
            if (offset > totalSize) {
                return FileReadResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "offset ($offset) 超出文件总大小 ($totalSize)",
                    path = path,
                    canonicalPath = target.toString(),
                    totalSize = totalSize,
                )
            }

            val fullSha256 = computeFileSha256(target)
            val remaining = (totalSize - offset).coerceAtLeast(0L)
            val toRead = minOf(length.toLong(), remaining).toInt()
            val chunk = ByteArray(toRead)
            if (toRead > 0) {
                RandomAccessFile(target.toFile(), "r").use { raf ->
                    raf.seek(offset)
                    var readTotal = 0
                    while (readTotal < toRead) {
                        val r = raf.read(chunk, readTotal, toRead - readTotal)
                        if (r < 0) break
                        readTotal += r
                    }
                    if (readTotal != toRead) {
                        return FileReadResultDto(
                            ok = false,
                            code = ErrorCodes.ERR_ACTION_FAILED,
                            message = "文件读取过程中大小发生变化，请重试",
                            path = path,
                            canonicalPath = target.toString(),
                            totalSize = totalSize,
                        )
                    }
                }
            }

            val chunkSha256 = sha256Hex(chunk)
            val endOffset = offset + toRead
            val eof = endOffset >= totalSize
            val b64 = if (chunk.isEmpty()) "" else Base64Strict.encode(chunk)

            FileReadResultDto(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                path = path,
                canonicalPath = target.toString(),
                offset = offset,
                length = toRead,
                totalSize = totalSize,
                sha256 = fullSha256,
                chunkSha256 = chunkSha256,
                eof = eof,
                nextOffset = if (eof) null else endOffset,
                dataBase64 = b64,
            )
        } catch (e: AccessDeniedException) {
            FileReadResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限读取文件（Android 分区存储受限）：${e.message ?: target}",
                path = path,
                canonicalPath = target.toString(),
            )
        } catch (e: SecurityException) {
            FileReadResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限读取文件（安全策略拒绝）：${e.message ?: target}",
                path = path,
                canonicalPath = target.toString(),
            )
        } catch (e: Exception) {
            FileReadResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "读取文件失败：${e.message ?: e.javaClass.simpleName}",
                path = path,
                canonicalPath = target.toString(),
            )
        }
    }

    override fun writeChunk(
        path: String,
        chunkBytes: ByteArray,
        offset: Long,
        uploadId: String?,
        totalSize: Long?,
        expectedSha256: String?,
        expectedChunkSha256: String?,
        finalChunk: Boolean,
        overwrite: Boolean,
    ): FileWriteResultDto {
        if (offset < 0L) {
            return FileWriteResultDto(ok = false, code = ErrorCodes.ERR_INVALID_PARAMS, message = "offset 必须 >= 0", path = path)
        }
        if (chunkBytes.size > maxChunkBytes) {
            return FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_FILE_TOO_LARGE,
                message = "单片写入字节数 (${chunkBytes.size} B) 超出上限 ($maxChunkBytes B)",
                path = path,
            )
        }
        if (totalSize != null && (totalSize < 0L || totalSize > maxWriteFileBytes)) {
            return FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_FILE_TOO_LARGE,
                message = "目标文件总大小 ($totalSize B) 超出写入上限（最大 ${maxWriteFileBytes / (1024L * 1024L)} MiB）",
                path = path,
            )
        }
        val endOffset = offset + chunkBytes.size.toLong()
        if (endOffset > maxWriteFileBytes) {
            return FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_FILE_TOO_LARGE,
                message = "累计写入字节数 ($endOffset B) 超出写入上限（最大 ${maxWriteFileBytes / (1024L * 1024L)} MiB）",
                path = path,
            )
        }
        if (totalSize != null && endOffset > totalSize) {
            return FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "分片结束偏移 ($endOffset) 超出声明的 total_size ($totalSize)",
                path = path,
            )
        }

        val normalizedSha256 = expectedSha256?.trim()?.lowercase(Locale.US)
        if (finalChunk) {
            if (normalizedSha256 == null || !FileTransferConstants.SHA256_HEX_REGEX.matches(normalizedSha256)) {
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "file.write 在 final=true 时必须提供 64 位十六进制 sha256 校验摘要",
                    path = path,
                )
            }
        }

        val actualChunkSha256 = sha256Hex(chunkBytes)
        if (expectedChunkSha256 != null) {
            val cleanChunkSha = expectedChunkSha256.trim().lowercase(Locale.US)
            if (!FileTransferConstants.SHA256_HEX_REGEX.matches(cleanChunkSha)) {
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "chunk_sha256 必须为 64 位十六进制摘要",
                    path = path,
                )
            }
            if (!ConstantTime.equals(cleanChunkSha, actualChunkSha256)) {
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_HASH_MISMATCH,
                    message = "分片 chunk_sha256 校验失败",
                    path = path,
                )
            }
        }

        val isMultiChunk = offset > 0L || !finalChunk
        val effectiveUploadId = if (isMultiChunk) {
            val uid = uploadId?.trim().orEmpty()
            if (!FileTransferConstants.SAFE_UPLOAD_ID_REGEX.matches(uid)) {
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "多片写入必须提供合法的 upload_id（8..64 字符 [A-Za-z0-9._-]）",
                    path = path,
                )
            }
            uid
        } else {
            uploadId?.trim()?.takeIf { FileTransferConstants.SAFE_UPLOAD_ID_REGEX.matches(it) }
                ?: "single-${UUID.randomUUID().toString().replace("-", "").take(16)}"
        }

        val resolved = when (val res = whitelistPolicy.resolveForWrite(path)) {
            is WhitelistPathResolution.Denied -> return FileWriteResultDto(
                ok = false,
                code = res.code,
                message = res.message,
                path = path,
            )
            is WhitelistPathResolution.Allowed -> res
        }

        val target = resolved.resolvedPath
        val leafName = target.fileName?.toString().orEmpty()
        if (leafName.isEmpty() || isInternalTempName(leafName)) {
            return FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "禁止直接写入内部临时文件名：$path",
                path = path,
                canonicalPath = target.toString(),
            )
        }

        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isSymbolicLink(target) || Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) {
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "目标路径是目录或符号链接，禁止覆盖：$path",
                    path = path,
                    canonicalPath = target.toString(),
                )
            }
            if (!overwrite) {
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "目标文件已存在且 overwrite=false，拒绝覆盖：$path",
                    path = path,
                    canonicalPath = target.toString(),
                )
            }
        }

        val parentDir = target.parent
            ?: return FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                message = "目标文件缺少父目录：$path",
                path = path,
            )

        val tempFile = parentDir.resolve(
            "${FileTransferConstants.TEMP_FILE_PREFIX}${effectiveUploadId}${FileTransferConstants.TEMP_FILE_SUFFIX}",
        )

        return try {
            if (!Files.exists(parentDir)) {
                Files.createDirectories(parentDir)
            }
            // 二次确认父目录真实路径仍在白名单内且非符号链接
            if (Files.isSymbolicLink(parentDir) || !parentDir.toRealPath().startsWith(resolved.matchedRoot)) {
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "目标父目录校验异常，拒绝写入：$path",
                    path = path,
                )
            }

            if (offset == 0L) {
                cleanupStaleTempFiles(parentDir)
                if (Files.exists(tempFile, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(tempFile)) {
                    return FileWriteResultDto(
                        ok = false,
                        code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                        message = "临时文件路径命中符号链接，已拒绝",
                        path = path,
                    )
                }
                Files.newOutputStream(
                    tempFile,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE,
                ).use { out ->
                    if (chunkBytes.isNotEmpty()) {
                        out.write(chunkBytes)
                    }
                    out.flush()
                }
            } else {
                if (!Files.exists(tempFile, LinkOption.NOFOLLOW_LINKS) ||
                    Files.isSymbolicLink(tempFile) ||
                    !Files.isRegularFile(tempFile, LinkOption.NOFOLLOW_LINKS)
                ) {
                    return FileWriteResultDto(
                        ok = false,
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "未找到对应的分片上传会话（upload_id=$effectiveUploadId），请从 offset=0 重新开始",
                        path = path,
                    )
                }
                val currentSize = Files.size(tempFile)
                if (currentSize != offset) {
                    return FileWriteResultDto(
                        ok = false,
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "分片 offset ($offset) 与已写入字节数 ($currentSize) 不连续",
                        path = path,
                    )
                }
                Files.newOutputStream(tempFile, StandardOpenOption.APPEND, StandardOpenOption.WRITE).use { out ->
                    if (chunkBytes.isNotEmpty()) {
                        out.write(chunkBytes)
                    }
                    out.flush()
                }
            }

            val writtenNow = Files.size(tempFile)
            if (!finalChunk) {
                return FileWriteResultDto(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "chunk_written",
                    path = path,
                    canonicalPath = target.toString(),
                    uploadId = effectiveUploadId,
                    offset = offset,
                    chunkBytes = chunkBytes.size,
                    bytesWritten = writtenNow,
                    totalSize = totalSize,
                    chunkSha256 = actualChunkSha256,
                    committed = false,
                    atomicRename = false,
                )
            }

            // finalChunk == true: 校验总大小 + 全文件 SHA-256 -> 原子改名落盘
            if (totalSize != null && writtenNow != totalSize) {
                runCatching { Files.deleteIfExists(tempFile) }
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "最终文件大小 ($writtenNow B) 与声明 total_size ($totalSize B) 不一致，已清理临时文件",
                    path = path,
                    canonicalPath = target.toString(),
                )
            }

            val actualFileSha256 = computeFileSha256(tempFile)
            if (!ConstantTime.equals(normalizedSha256, actualFileSha256)) {
                runCatching { Files.deleteIfExists(tempFile) }
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_HASH_MISMATCH,
                    message = "文件 SHA-256 校验失败：期望 $normalizedSha256，实际 $actualFileSha256（临时文件已删除）",
                    path = path,
                    canonicalPath = target.toString(),
                    bytesWritten = writtenNow,
                    sha256 = actualFileSha256,
                )
            }

            // 落盘前再做一次防 TOCTOU 检查：目标不能变成符号链接或目录
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS) &&
                (Files.isSymbolicLink(target) || Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS))
            ) {
                runCatching { Files.deleteIfExists(tempFile) }
                return FileWriteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_PATH_NOT_ALLOWED,
                    message = "目标路径为目录或符号链接，拒绝提交并已清理临时文件",
                    path = path,
                )
            }

            val atomicUsed = try {
                Files.move(
                    tempFile,
                    target,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
                true
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tempFile,
                    target,
                    StandardCopyOption.REPLACE_EXISTING,
                )
                false
            }

            FileWriteResultDto(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                path = path,
                canonicalPath = target.toRealPath().toString(),
                uploadId = effectiveUploadId,
                offset = offset,
                chunkBytes = chunkBytes.size,
                bytesWritten = writtenNow,
                totalSize = writtenNow,
                sha256 = actualFileSha256,
                chunkSha256 = actualChunkSha256,
                committed = true,
                atomicRename = atomicUsed,
            )
        } catch (e: AccessDeniedException) {
            if (finalChunk) runCatching { Files.deleteIfExists(tempFile) }
            FileWriteResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限写入文件（Android 分区存储受限）：${e.message ?: target}",
                path = path,
                canonicalPath = target.toString(),
            )
        } catch (e: SecurityException) {
            if (finalChunk) runCatching { Files.deleteIfExists(tempFile) }
            FileWriteResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限写入文件（安全策略拒绝）：${e.message ?: target}",
                path = path,
                canonicalPath = target.toString(),
            )
        } catch (e: Exception) {
            if (finalChunk) runCatching { Files.deleteIfExists(tempFile) }
            FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "写入文件失败：${e.message ?: e.javaClass.simpleName}",
                path = path,
                canonicalPath = target.toString(),
            )
        }
    }

    override fun precheckDelete(path: String): FileDeletePrecheckDto {
        val resolved = when (val res = whitelistPolicy.resolveForDelete(path)) {
            is WhitelistPathResolution.Denied -> return FileDeletePrecheckDto(
                ok = false,
                code = res.code,
                message = res.message,
                path = path,
            )
            is WhitelistPathResolution.Allowed -> res
        }

        val target = resolved.resolvedPath
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            return FileDeletePrecheckDto(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "file.delete 仅允许删除普通文件（禁止删除目录或符号链接）：$path",
                path = path,
                canonicalPath = target.toString(),
            )
        }

        return try {
            val size = Files.size(target)
            val hash = if (size <= maxReadFileBytes) computeFileSha256(target) else null
            FileDeletePrecheckDto(
                ok = true,
                code = ErrorCodes.OK,
                message = "ready",
                path = path,
                canonicalPath = target.toString(),
                fileName = target.fileName?.toString().orEmpty(),
                size = size,
                sha256 = hash,
            )
        } catch (e: AccessDeniedException) {
            FileDeletePrecheckDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限访问待删除文件（Android 分区存储受限）：${e.message ?: target}",
                path = path,
                canonicalPath = target.toString(),
            )
        } catch (e: SecurityException) {
            FileDeletePrecheckDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限访问待删除文件（安全策略拒绝）：${e.message ?: target}",
                path = path,
                canonicalPath = target.toString(),
            )
        } catch (e: Exception) {
            FileDeletePrecheckDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "预检待删除文件失败：${e.message ?: e.javaClass.simpleName}",
                path = path,
                canonicalPath = target.toString(),
            )
        }
    }

    override fun deleteRegularFile(path: String): FileDeleteResultDto {
        val pre = precheckDelete(path)
        if (!pre.ok) {
            return FileDeleteResultDto(
                ok = false,
                code = pre.code,
                message = pre.message,
                path = path,
                canonicalPath = pre.canonicalPath,
            )
        }
        val target = Paths.get(pre.canonicalPath)
        return try {
            val deleted = Files.deleteIfExists(target)
            if (!deleted || Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                FileDeleteResultDto(
                    ok = false,
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "删除文件未能生效：$path",
                    path = path,
                    canonicalPath = pre.canonicalPath,
                    size = pre.size,
                    sha256 = pre.sha256,
                    deleted = false,
                )
            } else {
                FileDeleteResultDto(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    path = path,
                    canonicalPath = pre.canonicalPath,
                    size = pre.size,
                    sha256 = pre.sha256,
                    deleted = true,
                )
            }
        } catch (e: AccessDeniedException) {
            FileDeleteResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限删除文件（Android 分区存储受限）：${e.message ?: target}",
                path = path,
                canonicalPath = pre.canonicalPath,
            )
        } catch (e: SecurityException) {
            FileDeleteResultDto(
                ok = false,
                code = CODE_SCOPED_STORAGE_ACCESS_DENIED,
                message = "无权限删除文件（安全策略拒绝）：${e.message ?: target}",
                path = path,
                canonicalPath = pre.canonicalPath,
            )
        } catch (e: Exception) {
            FileDeleteResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "删除文件失败：${e.message ?: e.javaClass.simpleName}",
                path = path,
                canonicalPath = pre.canonicalPath,
            )
        }
    }

    private fun cleanupStaleTempFiles(dir: Path) {
        val cutoff = nowMsProvider() - FileTransferConstants.STALE_TEMP_AGE_MS
        runCatching {
            Files.newDirectoryStream(dir).use { stream ->
                for (child in stream) {
                    val name = child.fileName?.toString().orEmpty()
                    if (!isInternalTempName(name)) continue
                    if (Files.isSymbolicLink(child) || !Files.isRegularFile(child, LinkOption.NOFOLLOW_LINKS)) continue
                    val mtime = runCatching { Files.getLastModifiedTime(child).toMillis() }.getOrDefault(Long.MAX_VALUE)
                    if (mtime < cutoff) {
                        runCatching { Files.deleteIfExists(child) }
                    }
                }
            }
        }
    }

    private fun isInternalTempName(name: String): Boolean =
        name.startsWith(FileTransferConstants.TEMP_FILE_PREFIX) &&
            name.endsWith(FileTransferConstants.TEMP_FILE_SUFFIX)

    companion object {
        internal const val CODE_SCOPED_STORAGE_ACCESS_DENIED = "INTERNAL_SCOPED_STORAGE_DENIED"

        fun computeFileSha256(path: Path): String {
            val md = MessageDigest.getInstance("SHA-256")
            Files.newInputStream(path, StandardOpenOption.READ).use { input ->
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val r = input.read(buf)
                    if (r < 0) break
                    if (r > 0) md.update(buf, 0, r)
                }
            }
            return SelfUpdateValidator.bytesToHexLower(md.digest())
        }

        fun sha256Hex(bytes: ByteArray): String {
            val md = MessageDigest.getInstance("SHA-256")
            return SelfUpdateValidator.bytesToHexLower(md.digest(bytes))
        }
    }
}

/**
 * Android 端带 Shizuku Scoped Storage 兜底的文件后端：
 * - 优先走应用自身进程 LocalFileTransferBackend（WishGhost 自身外部目录与自有文件零 Shizuku 依赖）；
 * - 仅当访问 /sdcard/{Download,Documents,DCIM,Pictures} 遭遇 Android 11+ 分区存储权限拒绝时，
 *   若 Shizuku 已就绪，经 UserService 内同一套 FileWhitelistPolicy 兜底执行；
 * - 若 Shizuku 未就绪，返回明确分区存储权限错误，绝不静默伪造空列表或假成功。
 */
internal class AndroidScopedFallbackFileTransferBackend(
    private val localBackend: LocalFileTransferBackend,
    private val shizukuFileOpExecutor: (ShizukuFileOpRequest) -> ShizukuOperationResult<String> = { req ->
        ShizukuManager.executeWhitelistedFileOp(fallbackJson.encodeToString(req))
    },
) : FileTransferBackend {

    override fun listDirectory(path: String, limit: Int, includeHidden: Boolean): FileListResultDto {
        val local = localBackend.listDirectory(path, limit, includeHidden)
        if (local.code != LocalFileTransferBackend.CODE_SCOPED_STORAGE_ACCESS_DENIED) {
            return local
        }
        return when (
            val shizuku = shizukuFileOpExecutor(
                ShizukuFileOpRequest(op = "list", path = path, limit = limit, includeHidden = includeHidden),
            )
        ) {
            is ShizukuOperationResult.Success -> runCatching {
                fallbackJson.decodeFromString<FileListResultDto>(shizuku.value)
            }.getOrElse {
                FileListResultDto(ok = false, code = ErrorCodes.ERR_ACTION_FAILED, message = "解析 Shizuku 列目录响应失败", path = path)
            }
            is ShizukuOperationResult.Failure -> FileListResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "Android 分区存储限制无法直接访问该公共目录，且 Shizuku 不可用（${shizuku.status.wireValue}）；请启用 Shizuku 或使用 WishGhost 外部目录",
                path = path,
            )
        }
    }

    override fun readChunk(path: String, offset: Long, length: Int): FileReadResultDto {
        val local = localBackend.readChunk(path, offset, length)
        if (local.code != LocalFileTransferBackend.CODE_SCOPED_STORAGE_ACCESS_DENIED) {
            return local
        }
        return when (
            val shizuku = shizukuFileOpExecutor(
                ShizukuFileOpRequest(op = "read", path = path, offset = offset, length = length),
            )
        ) {
            is ShizukuOperationResult.Success -> runCatching {
                fallbackJson.decodeFromString<FileReadResultDto>(shizuku.value)
            }.getOrElse {
                FileReadResultDto(ok = false, code = ErrorCodes.ERR_ACTION_FAILED, message = "解析 Shizuku 读分片响应失败", path = path)
            }
            is ShizukuOperationResult.Failure -> FileReadResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "Android 分区存储限制无法直接读取该文件，且 Shizuku 不可用（${shizuku.status.wireValue}）",
                path = path,
            )
        }
    }

    override fun writeChunk(
        path: String,
        chunkBytes: ByteArray,
        offset: Long,
        uploadId: String?,
        totalSize: Long?,
        expectedSha256: String?,
        expectedChunkSha256: String?,
        finalChunk: Boolean,
        overwrite: Boolean,
    ): FileWriteResultDto {
        val local = localBackend.writeChunk(
            path = path,
            chunkBytes = chunkBytes,
            offset = offset,
            uploadId = uploadId,
            totalSize = totalSize,
            expectedSha256 = expectedSha256,
            expectedChunkSha256 = expectedChunkSha256,
            finalChunk = finalChunk,
            overwrite = overwrite,
        )
        if (local.code != LocalFileTransferBackend.CODE_SCOPED_STORAGE_ACCESS_DENIED) {
            return local
        }
        val b64 = if (chunkBytes.isEmpty()) "" else Base64Strict.encode(chunkBytes)
        return when (
            val shizuku = shizukuFileOpExecutor(
                ShizukuFileOpRequest(
                    op = "write",
                    path = path,
                    offset = offset,
                    dataBase64 = b64,
                    uploadId = uploadId,
                    totalSize = totalSize,
                    expectedSha256 = expectedSha256,
                    expectedChunkSha256 = expectedChunkSha256,
                    finalChunk = finalChunk,
                    overwrite = overwrite,
                ),
            )
        ) {
            is ShizukuOperationResult.Success -> runCatching {
                fallbackJson.decodeFromString<FileWriteResultDto>(shizuku.value)
            }.getOrElse {
                FileWriteResultDto(ok = false, code = ErrorCodes.ERR_ACTION_FAILED, message = "解析 Shizuku 写分片响应失败", path = path)
            }
            is ShizukuOperationResult.Failure -> FileWriteResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "Android 分区存储限制无法直接写入该路径，且 Shizuku 不可用（${shizuku.status.wireValue}）",
                path = path,
            )
        }
    }

    override fun precheckDelete(path: String): FileDeletePrecheckDto {
        val local = localBackend.precheckDelete(path)
        if (local.code != LocalFileTransferBackend.CODE_SCOPED_STORAGE_ACCESS_DENIED) {
            return local
        }
        return when (
            val shizuku = shizukuFileOpExecutor(ShizukuFileOpRequest(op = "precheck_delete", path = path))
        ) {
            is ShizukuOperationResult.Success -> runCatching {
                fallbackJson.decodeFromString<FileDeletePrecheckDto>(shizuku.value)
            }.getOrElse {
                FileDeletePrecheckDto(ok = false, code = ErrorCodes.ERR_ACTION_FAILED, message = "解析 Shizuku 删除预检响应失败", path = path)
            }
            is ShizukuOperationResult.Failure -> FileDeletePrecheckDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "Android 分区存储限制无法访问该文件，且 Shizuku 不可用（${shizuku.status.wireValue}）",
                path = path,
            )
        }
    }

    override fun deleteRegularFile(path: String): FileDeleteResultDto {
        val local = localBackend.deleteRegularFile(path)
        if (local.code != LocalFileTransferBackend.CODE_SCOPED_STORAGE_ACCESS_DENIED) {
            return local
        }
        return when (
            val shizuku = shizukuFileOpExecutor(ShizukuFileOpRequest(op = "delete", path = path))
        ) {
            is ShizukuOperationResult.Success -> runCatching {
                fallbackJson.decodeFromString<FileDeleteResultDto>(shizuku.value)
            }.getOrElse {
                FileDeleteResultDto(ok = false, code = ErrorCodes.ERR_ACTION_FAILED, message = "解析 Shizuku 删除响应失败", path = path)
            }
            is ShizukuOperationResult.Failure -> FileDeleteResultDto(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "Android 分区存储限制无法删除该文件，且 Shizuku 不可用（${shizuku.status.wireValue}）",
                path = path,
            )
        }
    }

    companion object {
        private val fallbackJson = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            explicitNulls = false
        }
    }
}

/**
 * 脑端/单测复用分片拼装与 SHA-256 校验辅助器。
 */
object FileChunkAssembler {
    fun assembleAndVerify(chunks: List<FileReadResultDto>): Result<ByteArray> {
        if (chunks.isEmpty()) {
            return Result.failure(IllegalArgumentException("分片列表为空"))
        }
        val expectedTotal = chunks.first().totalSize
        val expectedSha = chunks.first().sha256
        val out = ByteArrayOutputStream()
        var expectedOffset = 0L
        for (chunk in chunks) {
            if (!chunk.ok) {
                return Result.failure(IllegalStateException("分片读取失败: ${chunk.code}"))
            }
            if (chunk.offset != expectedOffset) {
                return Result.failure(IllegalArgumentException("分片 offset 不连续: expected=$expectedOffset, actual=${chunk.offset}"))
            }
            if (chunk.totalSize != expectedTotal || !ConstantTime.equals(chunk.sha256, expectedSha)) {
                return Result.failure(IllegalStateException("分片读取期间文件总大小或摘要发生变化"))
            }
            val raw = if (chunk.dataBase64.isEmpty()) ByteArray(0) else Base64Strict.decode(chunk.dataBase64, "data_base64")
            if (raw.size != chunk.length) {
                return Result.failure(IllegalStateException("分片解码长度不匹配: expected=${chunk.length}, actual=${raw.size}"))
            }
            val actualChunkHash = LocalFileTransferBackend.sha256Hex(raw)
            if (chunk.chunkSha256.isNotEmpty() && !ConstantTime.equals(chunk.chunkSha256, actualChunkHash)) {
                return Result.failure(IllegalStateException("单片 chunk_sha256 校验失败"))
            }
            out.write(raw)
            expectedOffset += raw.size.toLong()
        }
        if (expectedOffset != expectedTotal) {
            return Result.failure(IllegalStateException("拼装总大小不匹配: expected=$expectedTotal, actual=$expectedOffset"))
        }
        val fullBytes = out.toByteArray()
        val actualSha = LocalFileTransferBackend.sha256Hex(fullBytes)
        if (!ConstantTime.equals(expectedSha, actualSha)) {
            return Result.failure(IllegalStateException("完整文件 SHA-256 校验失败: expected=$expectedSha, actual=$actualSha"))
        }
        return Result.success(fullBytes)
    }
}

interface FileTransferActionExecutor {
    fun executeFileAction(action: String, params: JsonObject): ActionExecutionOutcome
}

/**
 * 文件导出/导入动作处理器：file.list / file.read / file.write / file.delete。
 * 全部审计留痕只记路径/大小/哈希，绝不记录文件内容。
 */
class FileTransferActionHandlers(
    private val backend: FileTransferBackend,
    private val sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
) : FileTransferActionExecutor {

    override fun executeFileAction(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        return when (action) {
            ACTION_FILE_LIST -> handleList(params)
            ACTION_FILE_READ -> handleRead(params)
            ACTION_FILE_WRITE -> handleWrite(params)
            ACTION_FILE_DELETE -> handleDelete(params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的文件动作：$action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    private fun handleList(params: JsonObject): ActionExecutionOutcome {
        val path = params.strictString("path")
            ?: return invalidParams(ACTION_FILE_LIST, "缺少必填字符串参数 path")
        val limit = parseOptionalInt(params, "limit", FileTransferConstants.DEFAULT_LIST_ENTRIES, 1, FileTransferConstants.MAX_LIST_ENTRIES)
            ?: return invalidParams(ACTION_FILE_LIST, "limit 必须为 1..${FileTransferConstants.MAX_LIST_ENTRIES} 之间的整数")
        val includeHidden = parseOptionalBoolean(params, "include_hidden", false)
            ?: return invalidParams(ACTION_FILE_LIST, "include_hidden 必须为布尔值")

        val res = backend.listDirectory(path = path, limit = limit, includeHidden = includeHidden)
        if (!res.ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                data = buildJsonObject {
                    put("path", path)
                },
                auditSummary = "$ACTION_FILE_LIST 失败：path=$path, code=${res.code}",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("path", res.path)
                put("canonical_path", res.canonicalPath)
                put("entry_count", res.entries.size)
                put("total_count", res.totalCount)
                put("truncated", res.truncated)
                put(
                    "entries",
                    buildJsonArray {
                        for (e in res.entries) {
                            add(
                                buildJsonObject {
                                    put("name", e.name)
                                    put("path", e.path)
                                    put("is_dir", e.isDir)
                                    put("size", e.size)
                                    put("modified_at_ms", e.modifiedAtMs)
                                },
                            )
                        }
                    },
                )
            },
            auditSummary = "$ACTION_FILE_LIST 成功：path=${res.canonicalPath}, entries=${res.entries.size}, total=${res.totalCount}, truncated=${res.truncated}",
        )
    }

    private fun handleRead(params: JsonObject): ActionExecutionOutcome {
        val path = params.strictString("path")
            ?: return invalidParams(ACTION_FILE_READ, "缺少必填字符串参数 path")
        val offset = parseOptionalLong(params, "offset", 0L, 0L, Long.MAX_VALUE)
            ?: return invalidParams(ACTION_FILE_READ, "offset 必须为非负整数")
        val length = parseOptionalInt(
            params = params,
            key = "length",
            defaultValue = FileTransferConstants.DEFAULT_READ_LENGTH,
            min = 1,
            max = FileTransferConstants.MAX_CHUNK_BYTES,
        ) ?: return invalidParams(
            ACTION_FILE_READ,
            "length 必须为 1..${FileTransferConstants.MAX_CHUNK_BYTES} 之间的整数（对齐 256 KiB 信封预算）",
        )

        val res = backend.readChunk(path = path, offset = offset, length = length)
        if (!res.ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                data = buildJsonObject {
                    put("path", path)
                    put("offset", offset)
                    if (res.totalSize > 0L) put("total_size", res.totalSize)
                },
                auditSummary = "$ACTION_FILE_READ 失败：path=$path, offset=$offset, code=${res.code}",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("path", res.path)
                put("canonical_path", res.canonicalPath)
                put("offset", res.offset)
                put("length", res.length)
                put("total_size", res.totalSize)
                put("sha256", res.sha256)
                put("chunk_sha256", res.chunkSha256)
                put("eof", res.eof)
                res.nextOffset?.let { put("next_offset", it) }
                put("max_chunk_bytes", FileTransferConstants.MAX_CHUNK_BYTES)
                put("encoding", "base64")
                put("data_base64", res.dataBase64)
            },
            // 严格审计留痕：只记路径、偏移、单片大小、总大小与 SHA-256，绝不记录文件内容
            auditSummary = "$ACTION_FILE_READ 成功：path=${res.canonicalPath}, offset=${res.offset}, chunk=${res.length}, total_size=${res.totalSize}, sha256=${res.sha256}",
        )
    }

    private fun handleWrite(params: JsonObject): ActionExecutionOutcome {
        val path = params.strictString("path")
            ?: return invalidParams(ACTION_FILE_WRITE, "缺少必填字符串参数 path")
        val dataBase64Elem = params["data_base64"]
        if (dataBase64Elem == null || dataBase64Elem is JsonNull) {
            return invalidParams(ACTION_FILE_WRITE, "缺少必填字符串参数 data_base64")
        }
        val dataBase64Prim = dataBase64Elem as? JsonPrimitive
        if (dataBase64Prim == null || !dataBase64Prim.isString) {
            return invalidParams(ACTION_FILE_WRITE, "data_base64 必须为字符串")
        }
        val dataBase64 = dataBase64Prim.content
        val chunkBytes = if (dataBase64.isEmpty()) {
            ByteArray(0)
        } else {
            try {
                Base64Strict.decode(dataBase64, "data_base64")
            } catch (e: ProtocolCryptoException) {
                return invalidParams(ACTION_FILE_WRITE, e.message)
            }
        }

        val offset = parseOptionalLong(params, "offset", 0L, 0L, Long.MAX_VALUE)
            ?: return invalidParams(ACTION_FILE_WRITE, "offset 必须为非负整数")
        val finalChunk = parseOptionalBoolean(params, "final", true)
            ?: return invalidParams(ACTION_FILE_WRITE, "final 必须为布尔值")
        val overwrite = parseOptionalBoolean(params, "overwrite", true)
            ?: return invalidParams(ACTION_FILE_WRITE, "overwrite 必须为布尔值")

        val totalSize: Long? = if (params.containsKey("total_size") && params["total_size"] !is JsonNull) {
            parseOptionalLong(params, "total_size", -1L, 0L, Long.MAX_VALUE)
                ?: return invalidParams(ACTION_FILE_WRITE, "total_size 必须为非负整数")
        } else {
            null
        }

        val uploadId = parseOptionalString(params, "upload_id")
            ?: if (params.containsKey("upload_id") && params["upload_id"] !is JsonNull) {
                return invalidParams(ACTION_FILE_WRITE, "upload_id 必须为字符串")
            } else {
                null
            }
        val expectedSha256 = parseOptionalString(params, "sha256")
            ?: if (params.containsKey("sha256") && params["sha256"] !is JsonNull) {
                return invalidParams(ACTION_FILE_WRITE, "sha256 必须为字符串")
            } else {
                null
            }
        val expectedChunkSha256 = parseOptionalString(params, "chunk_sha256")
            ?: if (params.containsKey("chunk_sha256") && params["chunk_sha256"] !is JsonNull) {
                return invalidParams(ACTION_FILE_WRITE, "chunk_sha256 必须为字符串")
            } else {
                null
            }

        val res = backend.writeChunk(
            path = path,
            chunkBytes = chunkBytes,
            offset = offset,
            uploadId = uploadId,
            totalSize = totalSize,
            expectedSha256 = expectedSha256,
            expectedChunkSha256 = expectedChunkSha256,
            finalChunk = finalChunk,
            overwrite = overwrite,
        )
        if (!res.ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                data = buildJsonObject {
                    put("path", path)
                    put("offset", offset)
                    put("committed", false)
                    res.sha256?.let { put("actual_sha256", it) }
                },
                auditSummary = "$ACTION_FILE_WRITE 失败：path=$path, offset=$offset, chunk=${chunkBytes.size}, code=${res.code}",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = res.message,
            data = buildJsonObject {
                put("path", res.path)
                put("canonical_path", res.canonicalPath)
                res.uploadId?.let { put("upload_id", it) }
                put("offset", res.offset)
                put("chunk_bytes", res.chunkBytes)
                put("bytes_written", res.bytesWritten)
                res.totalSize?.let { put("total_size", it) }
                res.sha256?.let { put("sha256", it) }
                put("chunk_sha256", res.chunkSha256)
                put("committed", res.committed)
                put("atomic_rename", res.atomicRename)
                put("max_chunk_bytes", FileTransferConstants.MAX_CHUNK_BYTES)
                put("max_file_bytes", FileTransferConstants.MAX_WRITE_FILE_BYTES)
            },
            // 严格审计留痕：只记路径、写入字节数与哈希，绝不记录文件内容
            auditSummary = "$ACTION_FILE_WRITE ${if (res.committed) "提交成功" else "分片写入"}：path=${res.canonicalPath}, size=${res.bytesWritten}, sha256=${res.sha256 ?: res.chunkSha256}, atomic=${res.atomicRename}",
        )
    }

    private fun handleDelete(params: JsonObject): ActionExecutionOutcome {
        val path = params.strictString("path")
            ?: return invalidParams(ACTION_FILE_DELETE, "缺少必填字符串参数 path")

        val pre = backend.precheckDelete(path)
        if (!pre.ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = pre.code,
                message = pre.message,
                data = buildJsonObject {
                    put("path", path)
                    put("deleted", false)
                },
                auditSummary = "$ACTION_FILE_DELETE 预检拒绝：path=$path, code=${pre.code}",
            )
        }

        val gate = sensitiveConfirmGate
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CONFIRM_UNAVAILABLE,
                message = "敏感确认闸门未就绪，拒绝执行 $ACTION_FILE_DELETE",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("path", pre.canonicalPath)
                    put("deleted", false)
                },
                auditSummary = "$ACTION_FILE_DELETE 拒绝：确认闸门不可用 path=${pre.canonicalPath}",
            )

        when (
            val decision = gate.confirmExplicitSensitiveAction(
                action = ACTION_FILE_DELETE,
                displayId = UiSnapshotRegistry.DEFAULT_DISPLAY_ID,
                packageName = null,
                category = SensitiveActionCategory.DELETE,
                targetLabel = "删除文件: ${pre.fileName}",
                detail = "将永久删除白名单内的文件：\n${pre.canonicalPath}\n大小：${pre.size} 字节",
                matchedKeyword = "删除",
                allowLowRiskWhitelist = false,
                allowSessionGrant = false,
            )
        ) {
            is ConfirmationGateDecision.Rejected -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = decision.errorCode,
                    message = decision.message,
                    localRequiresApproval = true,
                    data = buildJsonObject {
                        put("path", pre.canonicalPath)
                        put("size", pre.size)
                        pre.sha256?.let { put("sha256", it) }
                        put("deleted", false)
                    },
                    auditSummary = "$ACTION_FILE_DELETE 确认拦截：path=${pre.canonicalPath}, size=${pre.size}, sha256=${pre.sha256 ?: "unknown"}, code=${decision.errorCode}",
                )
            }
            else -> Unit
        }

        val delRes = backend.deleteRegularFile(path)
        if (!delRes.ok) {
            return ActionExecutionOutcome(
                ok = false,
                code = delRes.code,
                message = delRes.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("path", pre.canonicalPath)
                    put("size", pre.size)
                    pre.sha256?.let { put("sha256", it) }
                    put("deleted", false)
                },
                auditSummary = "$ACTION_FILE_DELETE 失败：path=${pre.canonicalPath}, size=${pre.size}, sha256=${pre.sha256 ?: "unknown"}, code=${delRes.code}",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            localRequiresApproval = true,
            data = buildJsonObject {
                put("path", delRes.path)
                put("canonical_path", delRes.canonicalPath)
                put("size", delRes.size)
                delRes.sha256?.let { put("sha256", it) }
                put("deleted", true)
            },
            auditSummary = "$ACTION_FILE_DELETE 成功：path=${delRes.canonicalPath}, size=${delRes.size}, sha256=${delRes.sha256 ?: "unknown"}",
        )
    }

    private fun invalidParams(action: String, detail: String): ActionExecutionOutcome = ActionExecutionOutcome(
        ok = false,
        code = ErrorCodes.ERR_INVALID_PARAMS,
        message = "$action 参数非法：$detail",
        auditSummary = "$action 参数非法：$detail",
    )

    private fun JsonObject.strictString(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content.trim().takeIf { it.isNotEmpty() }
    }

    private fun parseOptionalString(params: JsonObject, key: String): String? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return null
        val prim = elem as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content.trim().takeIf { it.isNotEmpty() }
    }

    private fun parseOptionalInt(params: JsonObject, key: String, defaultValue: Int, min: Int, max: Int): Int? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return defaultValue
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) return null
        val parsed = prim.intOrNull ?: return null
        return parsed.takeIf { it in min..max }
    }

    private fun parseOptionalLong(params: JsonObject, key: String, defaultValue: Long, min: Long, max: Long): Long? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return defaultValue
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) return null
        val parsed = prim.longOrNull ?: return null
        return parsed.takeIf { it in min..max }
    }

    private fun parseOptionalBoolean(params: JsonObject, key: String, defaultValue: Boolean): Boolean? {
        val elem = params[key]
        if (elem == null || elem is JsonNull) return defaultValue
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) return null
        return prim.booleanOrNull
    }

    companion object {
        const val ACTION_FILE_LIST = "file.list"
        const val ACTION_FILE_READ = "file.read"
        const val ACTION_FILE_WRITE = "file.write"
        const val ACTION_FILE_DELETE = "file.delete"

        val SUPPORTED_ACTIONS: Set<String> = setOf(
            ACTION_FILE_LIST,
            ACTION_FILE_READ,
            ACTION_FILE_WRITE,
            ACTION_FILE_DELETE,
        )

        fun createAndroid(
            context: Context,
            sensitiveConfirmGate: SensitiveConfirmationGate? = null,
            isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
        ): FileTransferActionHandlers {
            val policy = FileWhitelistPolicy.createAndroid(context)
            val local = LocalFileTransferBackend(whitelistPolicy = policy)
            val backend = AndroidScopedFallbackFileTransferBackend(localBackend = local)
            return FileTransferActionHandlers(
                backend = backend,
                sensitiveConfirmGate = sensitiveConfirmGate,
                isPausedProvider = isPausedProvider,
            )
        }
    }
}
