package io.github.wonceylan.wishghost.transport

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PowerManager
import android.util.Log
import androidx.core.content.ContextCompat
import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.RelayFailoverConfig
import io.github.wonceylan.wishghost.config.RelayFailoverPolicy
import io.github.wonceylan.wishghost.config.RelayFailoverState
import io.github.wonceylan.wishghost.service.ConnectionState
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.FollowModePolicy
import io.github.wonceylan.wishghost.service.FollowModeState
import io.github.wonceylan.wishghost.service.RelayTransportHook
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/**
 * 基于 OkHttp 的加密 WSS 长连接传输客户端：
 * - 主动出站 GET /v1/ws?device_id=<id>，Authorization: Bearer <device_token>
 * - 默认系统 TLS 校验（TLS 1.2/1.3），支持配对配置中的自签 CA 证书钉扎（tls_ca_pem）
 * - 自适应心跳（亮屏 Wi-Fi 60s / 移动 120s；息屏 Wi-Fi 120s / 移动 240s）
 * - 指数退避 + 抖动重连、网络切换感知、息屏 5 分钟省电休眠与亮屏即时恢复
 * - 一键停用（USER_PAUSED）最高优先级立即断连且绝不自动重连
 */
class RelayWebSocketClient(
    context: Context,
    private val scope: CoroutineScope,
    private val onStateChanged: (ConnectionState, String) -> Unit = { state, detail ->
        ExecutorRuntimeState.updateConnectionState(state, detail)
    },
    private val hasActiveWorkProvider: () -> Boolean = {
        ExecutorRuntimeState.hasActiveTaskOrVirtualDisplay()
    },
    private val isAutoFailoverEnabledProvider: () -> Boolean = { false },
    private val onConnectedFailoverReset: (((RelayFailoverState, RelayFailoverConfig) -> RelayFailoverState) -> Unit)? = null,
    private val onConnectionFailure: ((reason: String, hasNetwork: Boolean) -> Boolean)? = null,
    private val screenOffHibernationEnabled: Boolean = false,
    private val relayProfileLookupProvider: ((normalizedRelayKey: String) -> PairingConfig?)? = null,
) : RelayTransportHook {

    private val appContext = context.applicationContext
    private val connectivityManager = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val powerManager = appContext.getSystemService(Context.POWER_SERVICE) as PowerManager
    private val secureRandom = SecureRandom()

    private val lock = Any()

    @Volatile
    private var state: ConnectionState = ConnectionState.DISCONNECTED

    private var activeConfig: PairingConfig? = null
    private var activeSocket: WebSocket? = null
    private var activeSocketId: Long = 0L
    private var activeClient: OkHttpClient? = null
    private var activeClientTlsCaPem: String? = null
    private var activePingIntervalSec: Long = HeartbeatPolicy.SCREEN_ON_WIFI_SECONDS

    private var reconnectJob: Job? = null
    private var hibernationJob: Job? = null

    private var reconnectAttempt: Int = 0
    private var connectionGeneration: Long = 0L
    private var socketSeq: Long = 0L
    private val responseOutbox = PendingResponseOutbox()
    private var isStopped: Boolean = true
    @Volatile
    private var isHibernating: Boolean = false
    private var deferredScreenOffHibernation: Boolean = false
    private var inFlightDispatchCount: Int = 0
    private var isScreenInteractive: Boolean = true
    private var lastScreenOffAtMs: Long = 0L
    private var currentNetworkKind: NetworkKind = NetworkKind.NONE

    private var receiversRegistered: Boolean = false

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> onScreenStateChanged(interactive = false)
                Intent.ACTION_SCREEN_ON -> onScreenStateChanged(interactive = true)
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            refreshNetworkAndReact(forceReconnectIfBackoff = true)
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            refreshNetworkAndReact(forceReconnectIfBackoff = false)
        }

        override fun onLost(network: Network) {
            refreshNetworkAndReact(forceReconnectIfBackoff = false)
        }
    }

    override fun start(config: PairingConfig) {
        synchronized(lock) {
            if (!ExecutorRuntimeState.isPaused.value &&
                !isStopped &&
                !isHibernating &&
                activeConfig == config &&
                activeSocket != null &&
                (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING)
            ) {
                isScreenInteractive = powerManager.isInteractive
                currentNetworkKind = queryActiveNetworkKind()
                return
            }
            activeConfig = config
            connectionGeneration++
            if (ExecutorRuntimeState.isPaused.value) {
                isStopped = true
                responseOutbox.clearAll()
                closeActiveSocketLocked("user_paused", forceCancel = true)
                cancelJobsLocked()
                updateStateLocked(ConnectionState.USER_PAUSED, "已一键停用，等待手动恢复")
                return
            }
            isStopped = false
            isHibernating = false
            deferredScreenOffHibernation = false
            reconnectAttempt = 0
            isScreenInteractive = powerManager.isInteractive
            currentNetworkKind = queryActiveNetworkKind()
            registerSystemListenersLocked()
            cancelJobsLocked()
            closeActiveSocketLocked("reconfigure", forceCancel = true)
            connectLocked()
        }
    }

    override fun stop(reason: String) {
        synchronized(lock) {
            val alreadyStopped = isStopped
            connectionGeneration++
            isStopped = true
            isHibernating = false
            deferredScreenOffHibernation = false
            reconnectAttempt = 0
            responseOutbox.clearAll()
            cancelJobsLocked()
            unregisterSystemListenersLocked()
            closeActiveSocketLocked(reason)
            if (alreadyStopped && reason == "service_destroy") {
                return
            }
            val nextState = if (ExecutorRuntimeState.isPaused.value || reason == "user_paused") {
                ConnectionState.USER_PAUSED
            } else {
                ConnectionState.DISCONNECTED
            }
            val detail = when {
                nextState == ConnectionState.USER_PAUSED -> "已一键停用（已立即断开连接，不自动重连）"
                reason == "follow_sleep" -> "跟随休眠中（超过 30 分钟未见目标应用，等待目标应用回到前台）"
                else -> "连接已停止（$reason）"
            }
            updateStateLocked(nextState, detail)
        }
    }

    override fun currentState(): ConnectionState = state

    fun isHibernatingNow(): Boolean = isHibernating

    override fun isConnected(): Boolean = synchronized(lock) {
        !isStopped &&
            !ExecutorRuntimeState.isPaused.value &&
            !isHibernating &&
            state == ConnectionState.CONNECTED &&
            activeSocket != null
    }

    override fun sendEnvelope(rawEnvelopeJson: String): Boolean {
        var failedSocket: WebSocket? = null
        val sent = synchronized(lock) {
            if (isStopped || ExecutorRuntimeState.isPaused.value || isHibernating) {
                return false
            }
            if (state != ConnectionState.CONNECTED) {
                return false
            }
            val socket = activeSocket ?: return false
            val ok = runCatching { socket.send(rawEnvelopeJson) }.getOrDefault(false)
            if (!ok) {
                failedSocket = socket
            }
            ok
        }
        if (failedSocket != null) {
            handleDisconnect(failedSocket!!, "envelope_send_failed")
        }
        return sent
    }

    fun shutdown() {
        stop("service_destroy")
        synchronized(lock) {
            activeClient?.dispatcher?.executorService?.shutdown()
            activeClient?.connectionPool?.evictAll()
            activeClient = null
            activeClientTlsCaPem = null
        }
    }

    private fun connectLocked() {
        val config = activeConfig ?: run {
            updateStateLocked(ConnectionState.DISCONNECTED, "尚未导入配对配置")
            return
        }
        if (isStopped || ExecutorRuntimeState.isPaused.value) {
            updateStateLocked(ConnectionState.USER_PAUSED, "已一键停用")
            return
        }
        if (ExecutorRuntimeState.followModeState.value != FollowModeState.STANDBY) {
            val detail = if (ExecutorRuntimeState.followModeState.value == FollowModeState.SLEEPING) {
                "跟随休眠中，等待目标应用回到前台"
            } else {
                "非跟随待命状态，暂停连接"
            }
            updateStateLocked(ConnectionState.DISCONNECTED, detail)
            return
        }
        if (isHibernating) {
            updateStateLocked(ConnectionState.HIBERNATING_SCREEN_OFF, "息屏满 5 分钟省电休眠中，亮屏后自动重连")
            return
        }

        val targetPingSec = HeartbeatPolicy.intervalSeconds(isScreenInteractive, currentNetworkKind)
        val wsUrl = try {
            RelayUrlBuilder.buildWebSocketUrl(config.relayUrl, config.deviceId)
        } catch (e: Exception) {
            updateStateLocked(ConnectionState.DISCONNECTED, "中继地址非法：${e.message}")
            return
        }

        val prevClient = activeClient
        val client = try {
            RelayOkHttpClientFactory.buildOrReuse(
                previousClient = prevClient,
                previousPingIntervalSec = activePingIntervalSec,
                previousTlsCaPem = activeClientTlsCaPem,
                targetPingIntervalSec = targetPingSec,
                targetTlsCaPem = config.tlsCaPem,
            )
        } catch (e: Exception) {
            updateStateLocked(ConnectionState.DISCONNECTED, "TLS 配置异常：${e.message}")
            return
        }

        RelayOkHttpClientFactory.retireReplacedClient(prevClient, client)
        activeClient = client
        activeClientTlsCaPem = config.tlsCaPem?.takeIf { it.isNotBlank() }
        activePingIntervalSec = targetPingSec

        val request = Request.Builder()
            .url(wsUrl)
            .header("Authorization", "Bearer ${config.deviceToken}")
            .build()

        val caHint = if (config.tlsCaPem != null) "自签CA钉扎" else "系统TLS"
        updateStateLocked(
            ConnectionState.CONNECTING,
            "正在连接中继（$caHint · 心跳 ${targetPingSec}s）",
        )

        val nextSocketId = ++socketSeq
        val socket = try {
            client.newWebSocket(request, SocketListener(targetPingSec, config.relayUrl, nextSocketId))
        } catch (e: Exception) {
            val safeError = sanitizeThrowableMessage(e, config.deviceToken)
            ExecutorRuntimeState.recordDisconnect("connect_init_failed:$safeError")
            scheduleReconnectLocked("connect_init_failed:$safeError")
            return
        }
        activeSocket = socket
        activeSocketId = nextSocketId
    }

    private inner class SocketListener(
        private val socketPingSec: Long,
        private val originRelayUrl: String,
        private val socketId: Long,
    ) : WebSocketListener() {

        override fun onOpen(webSocket: WebSocket, response: Response) {
            var openedActive = false
            synchronized(lock) {
                if (webSocket !== activeSocket || isStopped || ExecutorRuntimeState.isPaused.value) {
                    runCatching { webSocket.close(1000, "stale_or_paused") }
                    runCatching { webSocket.cancel() }
                    return
                }
                openedActive = true
                reconnectAttempt = 0
                reconnectJob?.cancel()
                reconnectJob = null

                val screenLabel = if (isScreenInteractive) "亮屏" else "息屏"
                updateStateLocked(
                    ConnectionState.CONNECTED,
                    "已连接 · 心跳 ${socketPingSec}s（$screenLabel/${currentNetworkKind.displayNameZh}）",
                )
                if (screenOffHibernationEnabled && !isScreenInteractive &&
                    hibernationJob?.isActive != true && !deferredScreenOffHibernation
                ) {
                    scheduleScreenOffHibernationLocked()
                }
            }
            if (openedActive && isAutoFailoverEnabledProvider()) {
                onConnectedFailoverReset?.invoke(RelayFailoverPolicy::onConnected)
            }
            if (openedActive) {
                scope.launch {
                    flushPendingResponsesForConnectedRelay(webSocket, socketId, originRelayUrl)
                }
            }
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            synchronized(lock) {
                if (!RelayResponseRoutingPolicy.shouldAcceptInboundMessage(
                        isSameAsActiveSocket = webSocket === activeSocket,
                        isStopped = isStopped,
                        isPaused = ExecutorRuntimeState.isPaused.value,
                    )
                ) {
                    return
                }
                inFlightDispatchCount++
            }
            scope.launch {
                try {
                    val dispatcher = ExecutorRuntimeState.taskDispatcherHook ?: return@launch
                    val responseJson = runCatching {
                        dispatcher.onEncryptedEnvelopeReceived(text)
                    }.getOrNull()
                    if (responseJson != null && !ExecutorRuntimeState.isPaused.value) {
                        val nowMs = System.currentTimeMillis()
                        val meta = PendingResponseOutbox.extractResponseEnvelopeMeta(responseJson, nowMs)
                        val item = responseOutbox.enqueue(
                            taskId = meta.taskId,
                            originRelayUrl = originRelayUrl,
                            rawEnvelopeJson = responseJson,
                            expiresAtMs = meta.expiresAtMs,
                            nowMs = nowMs,
                        )
                        if (item != null) {
                            deliverPendingResponse(
                                item = item,
                                preferredSocket = webSocket,
                                preferredSocketId = socketId,
                            )
                        }
                    }
                } finally {
                    synchronized(lock) {
                        if (inFlightDispatchCount > 0) {
                            inFlightDispatchCount--
                        }
                        maybeEnterDeferredHibernationLocked()
                    }
                }
            }
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(code, reason)
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
            handleDisconnect(webSocket, "连接关闭($code)", socketId)
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            val httpHint = response?.code?.let { "HTTP $it" }
            val safeError = sanitizeThrowableMessage(t, activeConfig?.deviceToken)
            val summary = listOfNotNull(httpHint, safeError).joinToString(" · ").ifBlank { "网络异常" }
            handleDisconnect(webSocket, summary, socketId)
        }
    }

    private suspend fun deliverPendingResponse(
        item: PendingResponseItem,
        preferredSocket: WebSocket? = null,
        preferredSocketId: Long? = null,
    ) {
        val sendStartNs = System.nanoTime()
        val nowMs = System.currentTimeMillis()
        if (nowMs >= item.expiresAtMs) {
            responseOutbox.markAttemptFailed(item.taskId, nowMs)
            logResponseDelivery(item, ResponseDeliveryRoute.EXPIRED_DROPPED, confirmed = false, sendMs = 0L)
            return
        }

        var targetSocket: WebSocket? = null
        var targetSocketId = 0L
        var route = ResponseDeliveryRoute.QUEUED_PENDING
        var shouldTriggerOneShot = false
        var shouldAccelerateReconnect = false

        synchronized(lock) {
            if (isStopped || ExecutorRuntimeState.isPaused.value) {
                responseOutbox.clearAll()
                return
            }
            val currentActive = activeSocket
            val currentActiveId = activeSocketId
            val sameSocket = preferredSocket != null && currentActive === preferredSocket && currentActiveId == preferredSocketId
            val activeConnected = currentActive != null && state == ConnectionState.CONNECTED
            val activeUrl = activeConfig?.relayUrl
            val canUseActive = RelayResponseRoutingPolicy.shouldDeliverResponseOnActiveSocket(
                isStopped = isStopped,
                isPaused = ExecutorRuntimeState.isPaused.value,
                isSameAsActiveSocket = sameSocket && activeConnected,
                hasConnectedActiveSocket = activeConnected,
                originRelayUrl = item.originRelayUrl,
                activeRelayUrl = activeUrl,
            )
            if (canUseActive && currentActive != null) {
                targetSocket = currentActive
                targetSocketId = currentActiveId
                route = if (sameSocket) {
                    ResponseDeliveryRoute.SAME_SOCKET
                } else {
                    ResponseDeliveryRoute.RECONNECTED_ACTIVE
                }
            } else if (RelayResponseRoutingPolicy.shouldDeliverViaOriginRelayOneShot(
                    isStopped = isStopped,
                    isPaused = ExecutorRuntimeState.isPaused.value,
                    originRelayUrl = item.originRelayUrl,
                    activeRelayUrl = activeUrl,
                    hasOriginProfileConfig = relayProfileLookupProvider != null,
                )
            ) {
                shouldTriggerOneShot = true
                route = ResponseDeliveryRoute.ORIGIN_RELAY_ONESHOT
            } else {
                route = ResponseDeliveryRoute.QUEUED_PENDING
                if (state == ConnectionState.BACKOFF_RETRY &&
                    ExecutorRuntimeState.followModeState.value == FollowModeState.STANDBY &&
                    !isHibernating
                ) {
                    shouldAccelerateReconnect = true
                }
            }
        }

        if (shouldAccelerateReconnect) {
            synchronized(lock) {
                if (!isStopped && !ExecutorRuntimeState.isPaused.value && !isHibernating &&
                    state == ConnectionState.BACKOFF_RETRY && activeSocket == null &&
                    ExecutorRuntimeState.followModeState.value == FollowModeState.STANDBY
                ) {
                    reconnectJob?.cancel()
                    reconnectJob = null
                    reconnectAttempt = 0
                    connectLocked()
                }
            }
            logResponseDelivery(
                item = item,
                route = ResponseDeliveryRoute.QUEUED_PENDING,
                confirmed = false,
                sendMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - sendStartNs).coerceAtLeast(0L)),
            )
            return
        }

        if (shouldTriggerOneShot) {
            deliverViaOriginRelayOneShot(item, sendStartNs)
            return
        }

        val socket = targetSocket
        if (socket == null) {
            logResponseDelivery(
                item = item,
                route = ResponseDeliveryRoute.QUEUED_PENDING,
                confirmed = false,
                sendMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - sendStartNs).coerceAtLeast(0L)),
            )
            return
        }

        val startedItem = responseOutbox.markAttemptStarted(item.taskId, targetSocketId, System.currentTimeMillis())
            ?: return
        val enqueued = runCatching { socket.send(startedItem.rawEnvelopeJson) }.getOrDefault(false)
        if (!enqueued) {
            responseOutbox.markAttemptFailed(startedItem.taskId, System.currentTimeMillis())
            val sendMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - sendStartNs).coerceAtLeast(0L))
            logResponseDelivery(startedItem, route, confirmed = false, sendMs = sendMs, detail = "enqueue_false")
            handleDisconnect(socket, "response_send_failed", targetSocketId)
            return
        }

        // 发送确认：轮询确认 OkHttp 写队列真正刷空且连接未关闭，防止半开/阻塞连接假成功丢包
        val confirmed = awaitSocketQueueDrained(socket, targetSocketId, RESPONSE_SEND_CONFIRM_TIMEOUT_MS)
        val sendMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - sendStartNs).coerceAtLeast(0L))
        if (confirmed) {
            responseOutbox.markConfirmed(startedItem.taskId, targetSocketId, System.currentTimeMillis())
            logResponseDelivery(startedItem, route, confirmed = true, sendMs = sendMs)
            if (startedItem.attempts > 1 || route != ResponseDeliveryRoute.SAME_SOCKET) {
                appendDeliveryAuditSafe(
                    taskId = startedItem.taskId,
                    summary = "响应续传确认成功：route=${route.wireLabel}, attempts=${startedItem.attempts}, bytes=${startedItem.envelopeBytes}, send_ms=$sendMs",
                )
            }
        } else {
            responseOutbox.markAttemptFailed(startedItem.taskId, System.currentTimeMillis())
            logResponseDelivery(startedItem, route, confirmed = false, sendMs = sendMs, detail = "confirm_timeout")
            handleDisconnect(socket, "response_send_unconfirmed", targetSocketId)
        }
    }

    private suspend fun awaitSocketQueueDrained(
        socket: WebSocket,
        expectedSocketId: Long,
        timeoutMs: Long,
    ): Boolean {
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.coerceAtLeast(100L))
        while (true) {
            val stillHealthy = synchronized(lock) {
                !isStopped &&
                    !ExecutorRuntimeState.isPaused.value &&
                    activeSocket === socket &&
                    activeSocketId == expectedSocketId &&
                    state == ConnectionState.CONNECTED
            }
            if (!stillHealthy) return false
            val queuedBytes = runCatching { socket.queueSize() }.getOrDefault(-1L)
            if (queuedBytes == 0L) return true
            if (queuedBytes < 0L) return false
            if (System.nanoTime() >= deadlineNs) return false
            delay(RESPONSE_SEND_CONFIRM_POLL_MS)
        }
    }

    private suspend fun flushPendingResponsesForConnectedRelay(
        webSocket: WebSocket,
        socketId: Long,
        connectedRelayUrl: String,
    ) {
        val nowMs = System.currentTimeMillis()
        val dueSameRelay = responseOutbox.pollDueForRelay(connectedRelayUrl, nowMs)
        for (item in dueSameRelay) {
            if (ExecutorRuntimeState.isPaused.value || isStopped) return
            deliverPendingResponse(
                item = item,
                preferredSocket = webSocket,
                preferredSocketId = socketId,
            )
        }
        val dueCrossRelay = responseOutbox.pollCrossRelayDue(connectedRelayUrl, System.currentTimeMillis())
        for (item in dueCrossRelay) {
            if (ExecutorRuntimeState.isPaused.value || isStopped) return
            deliverViaOriginRelayOneShot(item, System.nanoTime())
        }
    }

    /**
     * 双中继切换续传：若任务执行期间活跃连接已切至备用中继，
     * 使用源中继配置建立短生命周期一次性 WSS 将未过期响应回传至大脑正在等待的源中继，
     * 确认发完后立即优雅关闭，绝不干扰当前活跃备用连接。
     */
    private suspend fun deliverViaOriginRelayOneShot(
        item: PendingResponseItem,
        sendStartNs: Long,
    ) {
        val originConfig = runCatching {
            relayProfileLookupProvider?.invoke(item.originRelayKey)
        }.getOrNull()
        if (originConfig == null) {
            responseOutbox.markAttemptFailed(item.taskId, System.currentTimeMillis())
            logResponseDelivery(
                item = item,
                route = ResponseDeliveryRoute.ORIGIN_RELAY_ONESHOT,
                confirmed = false,
                sendMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - sendStartNs).coerceAtLeast(0L)),
                detail = "origin_profile_not_found",
            )
            return
        }
        val oneShotSocketId = synchronized(lock) { ++socketSeq }
        val startedItem = responseOutbox.markAttemptStarted(item.taskId, oneShotSocketId, System.currentTimeMillis())
            ?: return

        val wsUrl = runCatching {
            RelayUrlBuilder.buildWebSocketUrl(originConfig.relayUrl, originConfig.deviceId)
        }.getOrNull()
        if (wsUrl == null) {
            responseOutbox.markAttemptFailed(startedItem.taskId, System.currentTimeMillis())
            return
        }

        val oneShotClient = runCatching {
            RelayOkHttpClientFactory.buildOrReuse(
                previousClient = null,
                previousPingIntervalSec = HeartbeatPolicy.SCREEN_ON_WIFI_SECONDS,
                previousTlsCaPem = null,
                targetPingIntervalSec = HeartbeatPolicy.SCREEN_ON_WIFI_SECONDS,
                targetTlsCaPem = originConfig.tlsCaPem,
            )
        }.getOrNull()
        if (oneShotClient == null) {
            responseOutbox.markAttemptFailed(startedItem.taskId, System.currentTimeMillis())
            return
        }

        val openedDeferred = CompletableDeferred<WebSocket?>()
        val closedOrFailed = java.util.concurrent.atomic.AtomicBoolean(false)
        val req = Request.Builder()
            .url(wsUrl)
            .header("Authorization", "Bearer ${originConfig.deviceToken}")
            .build()
        var oneShotWs: WebSocket? = null
        var delivered = false
        try {
            oneShotWs = oneShotClient.newWebSocket(
                req,
                object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        openedDeferred.complete(webSocket)
                    }

                    override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                        closedOrFailed.set(true)
                        openedDeferred.complete(null)
                    }

                    override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                        closedOrFailed.set(true)
                        openedDeferred.complete(null)
                    }
                },
            )
            val readyWs = withTimeoutOrNull(ONE_SHOT_CONNECT_TIMEOUT_MS) {
                openedDeferred.await()
            }
            if (readyWs != null && !closedOrFailed.get() && !ExecutorRuntimeState.isPaused.value) {
                val enqueued = runCatching { readyWs.send(startedItem.rawEnvelopeJson) }.getOrDefault(false)
                if (enqueued) {
                    val drainDeadlineNs = System.nanoTime() +
                        TimeUnit.MILLISECONDS.toNanos(RESPONSE_SEND_CONFIRM_TIMEOUT_MS)
                    while (!closedOrFailed.get() && System.nanoTime() < drainDeadlineNs) {
                        val q = runCatching { readyWs.queueSize() }.getOrDefault(-1L)
                        if (q == 0L) {
                            delivered = true
                            break
                        }
                        if (q < 0L) break
                        delay(RESPONSE_SEND_CONFIRM_POLL_MS)
                    }
                }
                runCatching { readyWs.close(1000, "response_delivered") }
            }
        } finally {
            if (!delivered) {
                runCatching { oneShotWs?.cancel() }
            }
            runCatching { oneShotClient.dispatcher.executorService.shutdown() }
            runCatching { oneShotClient.connectionPool.evictAll() }
        }

        val sendMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - sendStartNs).coerceAtLeast(0L))
        if (delivered) {
            responseOutbox.markConfirmed(
                taskId = startedItem.taskId,
                socketId = oneShotSocketId,
                nowMs = System.currentTimeMillis(),
                keepRecentGuard = false,
            )
            logResponseDelivery(startedItem, ResponseDeliveryRoute.ORIGIN_RELAY_ONESHOT, confirmed = true, sendMs = sendMs)
            appendDeliveryAuditSafe(
                taskId = startedItem.taskId,
                summary = "双中继源中继一次性续传成功：attempts=${startedItem.attempts}, bytes=${startedItem.envelopeBytes}, send_ms=$sendMs",
            )
        } else {
            responseOutbox.markAttemptFailed(startedItem.taskId, System.currentTimeMillis())
            logResponseDelivery(
                startedItem,
                ResponseDeliveryRoute.ORIGIN_RELAY_ONESHOT,
                confirmed = false,
                sendMs = sendMs,
                detail = "oneshot_failed",
            )
        }
    }

    private fun logResponseDelivery(
        item: PendingResponseItem,
        route: ResponseDeliveryRoute,
        confirmed: Boolean,
        sendMs: Long,
        detail: String? = null,
    ) {
        runCatching {
            val detailSuffix = detail?.let { " detail=$it" }.orEmpty()
            Log.i(
                "MuseWsSend",
                "task.response task_id=${item.taskId} bytes=${item.envelopeBytes} send_ms=$sendMs attempts=${item.attempts} confirmed=$confirmed route=${route.wireLabel}$detailSuffix",
            )
        }
    }

    private fun appendDeliveryAuditSafe(taskId: String, summary: String) {
        runCatching {
            ExecutorRuntimeState.auditLogHook?.invoke(
                taskId,
                "transport.response_resume",
                io.github.wonceylan.wishghost.guard.ErrorCodes.OK,
                summary,
            )
        }
    }

    private fun handleDisconnect(socket: WebSocket, reason: String, disconnectedSocketId: Long? = null) {
        var shouldEvaluateFailover = false
        var capturedGeneration = 0L
        var hasNetwork = false

        synchronized(lock) {
            if (socket !== activeSocket) {
                if (disconnectedSocketId != null) {
                    responseOutbox.onSocketFailed(disconnectedSocketId, System.currentTimeMillis())
                }
                runCatching { socket.cancel() }
                return
            }
            val effectiveSocketId = disconnectedSocketId ?: activeSocketId
            activeSocket = null
            activeSocketId = 0L
            runCatching { socket.cancel() }
            val nowMs = System.currentTimeMillis()
            val restoredPending = responseOutbox.onSocketFailed(effectiveSocketId, nowMs)
            val hasPending = restoredPending > 0 ||
                responseOutbox.hasPendingForRelay(activeConfig?.relayUrl, nowMs)
            ExecutorRuntimeState.recordDisconnect(reason)

            if (ExecutorRuntimeState.isPaused.value) {
                responseOutbox.clearAll()
                cancelJobsLocked()
                updateStateLocked(ConnectionState.USER_PAUSED, "已一键停用，停止重连")
                return
            }
            if (isStopped) {
                updateStateLocked(ConnectionState.DISCONNECTED, "连接已停止")
                return
            }
            if (isHibernating) {
                updateStateLocked(ConnectionState.HIBERNATING_SCREEN_OFF, "息屏休眠中，亮屏后自动重连")
                return
            }
            if (ExecutorRuntimeState.followModeState.value != FollowModeState.STANDBY) {
                return
            }

            // 自动故障切换开关关闭时零开销跳过：不查询网络状态、不退出锁评估切换，直接进入原重连退避
            val failureCallback = onConnectionFailure
            if (failureCallback != null && isAutoFailoverEnabledProvider()) {
                shouldEvaluateFailover = true
                capturedGeneration = connectionGeneration
                currentNetworkKind = queryActiveNetworkKind()
                hasNetwork = currentNetworkKind != NetworkKind.NONE
            } else {
                scheduleReconnectLocked(reason, fastRetryForPendingResponse = hasPending)
                return
            }
        }

        if (shouldEvaluateFailover) {
            val switchedToBackup = runCatching {
                onConnectionFailure?.invoke(reason, hasNetwork) ?: false
            }.getOrDefault(false)
            if (switchedToBackup) {
                return
            }
            synchronized(lock) {
                if (connectionGeneration != capturedGeneration ||
                    isStopped ||
                    ExecutorRuntimeState.isPaused.value ||
                    isHibernating ||
                    activeSocket != null ||
                    ExecutorRuntimeState.followModeState.value != FollowModeState.STANDBY
                ) {
                    return
                }
                val hasPending = responseOutbox.hasPendingForRelay(activeConfig?.relayUrl, System.currentTimeMillis())
                scheduleReconnectLocked(reason, fastRetryForPendingResponse = hasPending)
            }
        }
    }

    private fun scheduleReconnectLocked(reason: String, fastRetryForPendingResponse: Boolean = false) {
        if (ExecutorRuntimeState.followModeState.value != FollowModeState.STANDBY) return
        reconnectJob?.cancel()
        val delayMs = if (fastRetryForPendingResponse && reconnectAttempt == 0) {
            FAST_RECONNECT_WITH_PENDING_MS
        } else {
            BackoffPolicy.nextDelayMillis(reconnectAttempt, secureRandom.nextDouble())
        }
        reconnectAttempt++
        ExecutorRuntimeState.incrementReconnectCount()
        val delaySec = (delayMs + 500L) / 1000L
        updateStateLocked(
            ConnectionState.BACKOFF_RETRY,
            "断开（$reason），${delaySec}s 后第 $reconnectAttempt 次重连",
        )
        reconnectJob = scope.launch {
            delay(delayMs)
            synchronized(lock) {
                if (!isStopped && !ExecutorRuntimeState.isPaused.value && !isHibernating &&
                    ExecutorRuntimeState.followModeState.value == FollowModeState.STANDBY
                ) {
                    connectLocked()
                }
            }
        }
    }

    private fun onScreenStateChanged(interactive: Boolean) {
        synchronized(lock) {
            if (isStopped || ExecutorRuntimeState.isPaused.value) return
            isScreenInteractive = interactive
            val targetPingSec = HeartbeatPolicy.intervalSeconds(isScreenInteractive, currentNetworkKind)

            if (!interactive) {
                lastScreenOffAtMs = System.currentTimeMillis()
                if (screenOffHibernationEnabled &&
                    !isHibernating && !deferredScreenOffHibernation && hibernationJob?.isActive != true
                ) {
                    scheduleScreenOffHibernationLocked()
                }
                // 息屏保持长连接（低频 RFC 6455 Ping，零应用层轮询），不再主动断连导致息屏定时任务失败
            } else {
                val screenOffDurationMs = if (lastScreenOffAtMs > 0L) {
                    (System.currentTimeMillis() - lastScreenOffAtMs).coerceAtLeast(0L)
                } else {
                    0L
                }
                lastScreenOffAtMs = 0L
                deferredScreenOffHibernation = false
                hibernationJob?.cancel()
                hibernationJob = null

                if (!FollowModePolicy.canReconnectOnScreenOn(
                        followModeState = ExecutorRuntimeState.followModeState.value,
                        isPaused = ExecutorRuntimeState.isPaused.value,
                    )
                ) {
                    return
                }

                if (isHibernating ||
                    state == ConnectionState.BACKOFF_RETRY ||
                    state == ConnectionState.DISCONNECTED ||
                    activeSocket == null
                ) {
                    isHibernating = false
                    reconnectAttempt = 0
                    reconnectJob?.cancel()
                    reconnectJob = null
                    ExecutorRuntimeState.incrementReconnectCount()
                    closeActiveSocketLocked("screen_on_wake", forceCancel = true)
                    connectLocked()
                } else if (state == ConnectionState.CONNECTED &&
                    (targetPingSec != activePingIntervalSec ||
                        screenOffDurationMs >= activePingIntervalSec * 1_000L)
                ) {
                    // 长时间息屏后亮屏，刷新连接避免 ColorOS/NAT 静默回收造成的半开僵尸连接
                    ExecutorRuntimeState.incrementReconnectCount()
                    closeActiveSocketLocked("screen_on_refresh", forceCancel = true)
                    connectLocked()
                }
            }
        }
    }

    override fun onKeepAliveStateChanged() {
        synchronized(lock) {
            maybeEnterDeferredHibernationLocked()
        }
    }

    private fun scheduleScreenOffHibernationLocked() {
        hibernationJob?.cancel()
        hibernationJob = scope.launch {
            delay(HeartbeatPolicy.SCREEN_OFF_HIBERNATION_MS)
            synchronized(lock) {
                hibernationJob = null
                val decision = ScreenOffHibernationPolicy.evaluateTimeout(
                    isStopped = isStopped,
                    isPaused = ExecutorRuntimeState.isPaused.value,
                    isHibernating = isHibernating,
                    isScreenInteractive = isScreenInteractive,
                    hasActiveWork = hasActiveWorkProvider(),
                    inFlightDispatchCount = inFlightDispatchCount,
                )
                when (decision) {
                    ScreenOffHibernationDecision.IGNORE -> Unit
                    ScreenOffHibernationDecision.DEFER -> {
                        deferredScreenOffHibernation = true
                        if (state == ConnectionState.CONNECTED) {
                            updateStateLocked(
                                ConnectionState.CONNECTED,
                                "息屏已满 5 分钟，有任务或虚拟屏运行中，完成后自动休眠（心跳 ${activePingIntervalSec}s）",
                            )
                        }
                    }
                    ScreenOffHibernationDecision.HIBERNATE_NOW -> {
                        enterScreenOffHibernationLocked(
                            "息屏持续满 5 分钟已省电休眠，亮屏后自动恢复连接",
                        )
                    }
                }
            }
        }
    }

    private fun maybeEnterDeferredHibernationLocked() {
        val shouldHibernate = ScreenOffHibernationPolicy.shouldHibernateAfterWorkFinished(
            isStopped = isStopped,
            isPaused = ExecutorRuntimeState.isPaused.value,
            isHibernating = isHibernating,
            isScreenInteractive = isScreenInteractive,
            deferredHibernation = deferredScreenOffHibernation,
            hasActiveWork = hasActiveWorkProvider(),
            inFlightDispatchCount = inFlightDispatchCount,
        )
        if (shouldHibernate) {
            enterScreenOffHibernationLocked(
                "息屏任务及虚拟屏已全部结束，自动省电休眠，亮屏后自动恢复连接",
            )
        }
    }

    private fun enterScreenOffHibernationLocked(detail: String) {
        connectionGeneration++
        deferredScreenOffHibernation = false
        isHibernating = true
        reconnectJob?.cancel()
        reconnectJob = null
        hibernationJob?.cancel()
        hibernationJob = null
        closeActiveSocketLocked("screen_off_hibernation")
        updateStateLocked(ConnectionState.HIBERNATING_SCREEN_OFF, detail)
    }

    private fun refreshNetworkAndReact(forceReconnectIfBackoff: Boolean) {
        synchronized(lock) {
            if (isStopped || ExecutorRuntimeState.isPaused.value || isHibernating ||
                ExecutorRuntimeState.followModeState.value != FollowModeState.STANDBY
            ) {
                return
            }
            val prevKind = currentNetworkKind
            val nextKind = queryActiveNetworkKind()
            currentNetworkKind = nextKind

            if (nextKind == NetworkKind.NONE) {
                // 网络丢失时主动关闭可能已半开的连接并进入退避，网络恢复 onAvailable 时即可秒级重连
                if (activeSocket != null && (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING)) {
                    ExecutorRuntimeState.recordDisconnect("network_lost")
                    closeActiveSocketLocked("network_lost", forceCancel = true)
                    scheduleReconnectLocked("network_lost")
                }
                return
            }

            val transportSwitched = prevKind != nextKind && prevKind != NetworkKind.NONE
            if (transportSwitched) {
                reconnectAttempt = 0
                reconnectJob?.cancel()
                reconnectJob = null
                ExecutorRuntimeState.incrementReconnectCount()
                closeActiveSocketLocked("network_switched", forceCancel = true)
                connectLocked()
            } else if (forceReconnectIfBackoff &&
                (state == ConnectionState.BACKOFF_RETRY || state == ConnectionState.DISCONNECTED || activeSocket == null)
            ) {
                reconnectAttempt = 0
                reconnectJob?.cancel()
                reconnectJob = null
                ExecutorRuntimeState.incrementReconnectCount()
                connectLocked()
            }
        }
    }

    private fun queryActiveNetworkKind(): NetworkKind {
        val activeNetwork = connectivityManager.activeNetwork ?: return NetworkKind.NONE
        val caps = connectivityManager.getNetworkCapabilities(activeNetwork) ?: return NetworkKind.NONE
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            return NetworkKind.NONE
        }
        return if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            NetworkKind.WIFI
        } else {
            NetworkKind.CELLULAR_OR_OTHER
        }
    }

    private fun registerSystemListenersLocked() {
        if (receiversRegistered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.registerReceiver(appContext, screenReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        } else {
            appContext.registerReceiver(screenReceiver, filter)
        }
        runCatching { connectivityManager.registerDefaultNetworkCallback(networkCallback) }
        receiversRegistered = true
    }

    private fun unregisterSystemListenersLocked() {
        if (!receiversRegistered) return
        runCatching { appContext.unregisterReceiver(screenReceiver) }
        runCatching { connectivityManager.unregisterNetworkCallback(networkCallback) }
        receiversRegistered = false
    }

    private fun closeActiveSocketLocked(reason: String, forceCancel: Boolean = false) {
        val sock = activeSocket
        val closingId = activeSocketId
        activeSocket = null
        activeSocketId = 0L
        if (closingId > 0L && reason != "user_paused" && reason != "service_destroy") {
            responseOutbox.onSocketFailed(closingId, System.currentTimeMillis())
        }
        if (sock != null) {
            val closedGracefully = runCatching { sock.close(1000, reason.take(64)) }.getOrDefault(false)
            if (forceCancel || !closedGracefully) {
                runCatching { sock.cancel() }
            }
        }
    }

    private fun cancelJobsLocked() {
        reconnectJob?.cancel()
        reconnectJob = null
        hibernationJob?.cancel()
        hibernationJob = null
    }

    private fun updateStateLocked(newState: ConnectionState, detail: String) {
        state = newState
        onStateChanged(newState, detail)
    }

    private fun sanitizeThrowableMessage(t: Throwable, secretToken: String?): String {
        val raw = t.message ?: t.javaClass.simpleName
        return if (!secretToken.isNullOrEmpty() && raw.contains(secretToken)) {
            raw.replace(secretToken, "***REDACTED***")
        } else {
            raw.take(120)
        }
    }

    companion object {
        private const val RESPONSE_SEND_CONFIRM_TIMEOUT_MS = 1_500L
        private const val RESPONSE_SEND_CONFIRM_POLL_MS = 20L
        private const val ONE_SHOT_CONNECT_TIMEOUT_MS = 3_000L
        private const val FAST_RECONNECT_WITH_PENDING_MS = 350L
    }
}

internal object RelayOkHttpClientFactory {

    fun buildOrReuse(
        previousClient: OkHttpClient?,
        previousPingIntervalSec: Long,
        previousTlsCaPem: String?,
        targetPingIntervalSec: Long,
        targetTlsCaPem: String?,
    ): OkHttpClient {
        val normalizedPrevPem = previousTlsCaPem?.takeIf { it.isNotBlank() }
        val normalizedTargetPem = targetTlsCaPem?.takeIf { it.isNotBlank() }
        if (previousClient != null && normalizedPrevPem == normalizedTargetPem) {
            if (previousPingIntervalSec == targetPingIntervalSec) {
                return previousClient
            }
            return previousClient.newBuilder()
                .pingInterval(targetPingIntervalSec, TimeUnit.SECONDS)
                .build()
        }

        val builder = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .pingInterval(targetPingIntervalSec, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.RESTRICTED_TLS))

        normalizedTargetPem?.let { pem ->
            val tls = TlsConfigFactory.buildCustomCaTls(pem)
            builder.sslSocketFactory(tls.sslSocketFactory, tls.trustManager)
        }
        return builder.build()
    }

    fun retireReplacedClient(oldClient: OkHttpClient?, newClient: OkHttpClient) {
        if (oldClient == null || oldClient === newClient) return
        if (oldClient.connectionPool !== newClient.connectionPool) {
            runCatching { oldClient.connectionPool.evictAll() }
        }
        if (oldClient.dispatcher !== newClient.dispatcher) {
            runCatching { oldClient.dispatcher.executorService.shutdown() }
        }
    }
}
