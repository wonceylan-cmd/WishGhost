package io.github.wonceylan.wishghost.mirror

import android.os.ParcelFileDescriptor
import io.github.wonceylan.wishghost.shizuku.ShellDisplayHelperProtocol
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 面向单测解耦的镜像跨进程控制面契约（App 主进程 -> Shizuku UserService）。
 */
interface ShizukuMirrorIpcBridge {
    fun startMirrorWithPipe(
        displayId: Int,
        writeFd: ParcelFileDescriptor,
        config: MirrorEncoderConfig,
    ): ShizukuOperationResult<Boolean>

    fun stopMirror(displayId: Int, reason: String): ShizukuOperationResult<Boolean>
    fun requestMirrorKeyFrame(displayId: Int): ShizukuOperationResult<Boolean>
    fun getMirrorSnapshot(displayId: Int): ShizukuOperationResult<String>
    fun attachMirrorOverlaySurface(
        displayId: Int,
        overlaySurface: android.view.Surface,
        width: Int,
        height: Int,
    ): ShizukuOperationResult<Boolean> = ShizukuOperationResult.Success(false)

    fun detachMirrorOverlaySurface(displayId: Int): ShizukuOperationResult<Boolean> =
        ShizukuOperationResult.Success(false)

    fun handshakeSnapshot(): io.github.wonceylan.wishghost.shizuku.UserServiceHandshakeResult? = null
}

object DefaultShizukuMirrorIpcBridge : ShizukuMirrorIpcBridge {
    override fun handshakeSnapshot(): io.github.wonceylan.wishghost.shizuku.UserServiceHandshakeResult? =
        ShizukuManager.state.value.handshake
    override fun startMirrorWithPipe(
        displayId: Int,
        writeFd: ParcelFileDescriptor,
        config: MirrorEncoderConfig,
    ): ShizukuOperationResult<Boolean> =
        ShizukuManager.startMirrorWithPipe(displayId, writeFd, config)

    override fun stopMirror(displayId: Int, reason: String): ShizukuOperationResult<Boolean> =
        ShizukuManager.stopMirror(displayId, reason)

    override fun requestMirrorKeyFrame(displayId: Int): ShizukuOperationResult<Boolean> =
        ShizukuManager.requestMirrorKeyFrame(displayId)

    override fun getMirrorSnapshot(displayId: Int): ShizukuOperationResult<String> =
        ShizukuManager.getMirrorSnapshot(displayId)

    override fun attachMirrorOverlaySurface(
        displayId: Int,
        overlaySurface: android.view.Surface,
        width: Int,
        height: Int,
    ): ShizukuOperationResult<Boolean> =
        ShizukuManager.attachMirrorOverlaySurface(displayId, overlaySurface, width, height)

    override fun detachMirrorOverlaySurface(displayId: Int): ShizukuOperationResult<Boolean> =
        ShizukuManager.detachMirrorOverlaySurface(displayId)
}

internal interface MirrorPipeEndpoint {
    fun startRemote(
        ipcBridge: ShizukuMirrorIpcBridge,
        displayId: Int,
        config: MirrorEncoderConfig,
    ): ShizukuOperationResult<Boolean>

    fun openReadStream(): InputStream
    fun closeRead()
    fun closeWrite()
}

private class AndroidParcelPipeEndpoint(
    private val readFd: ParcelFileDescriptor,
    private val writeFd: ParcelFileDescriptor,
) : MirrorPipeEndpoint {
    override fun startRemote(
        ipcBridge: ShizukuMirrorIpcBridge,
        displayId: Int,
        config: MirrorEncoderConfig,
    ): ShizukuOperationResult<Boolean> {
        return ipcBridge.startMirrorWithPipe(displayId, writeFd, config)
    }

    override fun openReadStream(): InputStream = ParcelFileDescriptor.AutoCloseInputStream(readFd)

    override fun closeRead() {
        runCatching { readFd.close() }
    }

    override fun closeWrite() {
        runCatching { writeFd.close() }
    }

    companion object {
        fun create(): MirrorPipeEndpoint {
            val pipe = ParcelFileDescriptor.createPipe()
            return AndroidParcelPipeEndpoint(readFd = pipe[0], writeFd = pipe[1])
        }
    }
}

/**
 * 真实跨进程镜像后端（包三：AIDL 控制面 + ParcelFileDescriptor 二进制数据面）。
 *
 * - 关着零开销：未调用 startMirror 前不创建管道、不调 Binder、不启线程；
 * - 硬拒绝主屏（displayId <= 0）；
 * - startMirror 创建匿名管道后将写端 FD 经 Binder 一次性移交 UserService，App 立刻关闭本地写端副本，
 *   确保对端退出时读端立刻收到 EOF 并触发清理；
 * - startMirrorWithPipe 返回 false 时立即拉取 getMirrorSnapshot 解析 last_error 拼入错误文案；
 * - stopMirror 幂等：关闭读端 FD、通知 UserService 停止并恢复 VirtualDisplay 直连 ImageReader，再关 Sink。
 */
class ShizukuMirrorSessionBackend internal constructor(
    private val ipcBridge: ShizukuMirrorIpcBridge = DefaultShizukuMirrorIpcBridge,
    private val onUnexpectedStop: (displayId: Int, reason: String) -> Unit = { _, _ -> },
    private val pipeEndpointFactory: () -> MirrorPipeEndpoint,
) : MirrorSessionBackend {

    constructor(
        ipcBridge: ShizukuMirrorIpcBridge = DefaultShizukuMirrorIpcBridge,
        onUnexpectedStop: (displayId: Int, reason: String) -> Unit = { _, _ -> },
    ) : this(
        ipcBridge = ipcBridge,
        onUnexpectedStop = onUnexpectedStop,
        pipeEndpointFactory = { AndroidParcelPipeEndpoint.create() },
    )

    private data class ActivePipeSession(
        val displayId: Int,
        val endpoint: MirrorPipeEndpoint,
        val sink: MirrorOutputSink,
        val stopped: AtomicBoolean = AtomicBoolean(false),
        @Volatile var readerThread: Thread? = null,
    )

    private val lock = Any()
    private val activeSessions = HashMap<Int, ActivePipeSession>()

    override fun startMirror(
        displayId: Int,
        config: MirrorEncoderConfig,
        outputSink: MirrorOutputSink,
    ): MirrorBackendStartResult {
        MirrorEncoderConfig.requireMirrorableDisplayId(displayId)
        config.validate()

        synchronized(lock) {
            if (activeSessions.containsKey(displayId)) {
                stopSessionLocked(displayId, "restart")
            }
        }

        val endpoint = try {
            pipeEndpointFactory()
        } catch (t: Throwable) {
            runCatching { outputSink.close() }
            return MirrorBackendStartResult(
                started = false,
                error = "创建镜像数据管道失败: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}",
            )
        }

        val ipcResult = try {
            endpoint.startRemote(ipcBridge, displayId, config)
        } catch (t: Throwable) {
            endpoint.closeWrite()
            endpoint.closeRead()
            runCatching { outputSink.close() }
            return MirrorBackendStartResult(
                started = false,
                error = "跨进程启动镜像异常: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}",
            )
        } finally {
            // Binder 已复制 FD 给 UserService，App 侧立即关闭写端副本以保证 EOF 传播
            endpoint.closeWrite()
        }

        val started = when (ipcResult) {
            is ShizukuOperationResult.Success -> ipcResult.value
            is ShizukuOperationResult.Failure -> {
                endpoint.closeRead()
                runCatching { outputSink.close() }
                return MirrorBackendStartResult(
                    started = false,
                    error = ipcResult.message,
                )
            }
        }

        if (!started) {
            val detail = resolveSnapshotFailureDetail(displayId)
            val hsFailure = io.github.wonceylan.wishghost.shizuku.ShizukuServiceHandshakeEvaluator
                .checkHandshakeCompatibility(
                    handshake = ipcBridge.handshakeSnapshot(),
                    requiredCapability = io.github.wonceylan.wishghost.shizuku.ShizukuServiceContract.CAP_MIRROR_PIPE,
                )
            endpoint.closeRead()
            runCatching { outputSink.close() }
            val errorMsg = when {
                !detail.isNullOrBlank() -> "镜像启动失败（虚拟屏 #$displayId）：$detail"
                hsFailure != null -> hsFailure.message
                else -> "UserService 拒绝启动镜像（请确认虚拟屏 #$displayId 存活且编码器可用）"
            }
            return MirrorBackendStartResult(
                started = false,
                error = errorMsg,
            )
        }

        val session = ActivePipeSession(
            displayId = displayId,
            endpoint = endpoint,
            sink = outputSink,
        )
        synchronized(lock) {
            activeSessions[displayId] = session
        }

        val inputStream = endpoint.openReadStream()
        val reader = MirrorPipeReader(
            expectedDisplayId = displayId,
            inputStream = inputStream,
            outputSink = outputSink,
            isStopped = { session.stopped.get() },
            onStreamClosed = { err ->
                val wasUnexpected = session.stopped.compareAndSet(false, true)
                synchronized(lock) {
                    if (activeSessions[displayId] === session) {
                        activeSessions.remove(displayId)
                    }
                }
                runCatching { outputSink.close() }
                if (wasUnexpected) {
                    val reason = if (err is IOException) "pipe_eof_or_error" else "remote_stream_closed"
                    runCatching { ipcBridge.stopMirror(displayId, reason) }
                    onUnexpectedStop(displayId, reason)
                }
            },
        )
        val thread = Thread({ reader.runLoop() }, "wg-mirror-pipe-reader-$displayId").apply {
            isDaemon = true
            start()
        }
        session.readerThread = thread
        return MirrorBackendStartResult(started = true)
    }

    private fun resolveSnapshotFailureDetail(displayId: Int): String? {
        val snapResult = runCatching { ipcBridge.getMirrorSnapshot(displayId) }.getOrNull() ?: return null
        return when (snapResult) {
            is ShizukuOperationResult.Success -> parseSnapshotLastError(snapResult.value)
            is ShizukuOperationResult.Failure -> snapResult.message.takeIf { it.isNotBlank() }
        }
    }

    override fun stopMirror(displayId: Int?, reason: String) {
        val targets = synchronized(lock) {
            if (displayId != null) {
                if (activeSessions.containsKey(displayId)) listOf(displayId) else listOf(displayId)
            } else {
                activeSessions.keys.toList()
            }
        }
        for (id in targets) {
            val session = synchronized(lock) { stopSessionLocked(id, reason) }
            runCatching { ipcBridge.stopMirror(id, reason) }
            if (session != null) {
                runCatching { session.readerThread?.join(500L) }
                runCatching { session.sink.close() }
            }
        }
    }

    fun requestKeyFrame(displayId: Int): Boolean {
        if (displayId <= 0) return false
        val isActive = synchronized(lock) { activeSessions.containsKey(displayId) }
        if (!isActive) return false
        return when (val res = ipcBridge.requestMirrorKeyFrame(displayId)) {
            is ShizukuOperationResult.Success -> res.value
            is ShizukuOperationResult.Failure -> false
        }
    }

    private fun stopSessionLocked(displayId: Int, reason: String): ActivePipeSession? {
        val session = activeSessions.remove(displayId) ?: return null
        session.stopped.set(true)
        session.endpoint.closeRead()
        return session
    }

    companion object {
        private val snapshotJson = Json {
            ignoreUnknownKeys = true
        }

        internal fun parseSnapshotLastError(rawJson: String?): String? {
            val text = rawJson?.trim().orEmpty()
            if (text.isEmpty() || text == "{}") return null
            val payload = runCatching {
                snapshotJson.decodeFromString<ShellDisplayHelperProtocol.ShellHelperMirrorStatusPayload>(text)
            }.getOrNull()
            val lastErr = payload?.lastError?.trim()?.takeIf { it.isNotEmpty() }
            if (lastErr != null) return lastErr
            val stopReason = payload?.stopReason?.trim()?.takeIf { it.isNotEmpty() }
            return stopReason?.let { "state=${payload.state}, stop_reason=$it" }
        }
    }
}
