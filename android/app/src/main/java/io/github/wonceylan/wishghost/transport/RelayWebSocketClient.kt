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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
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
    private var activeClient: OkHttpClient? = null
    private var activeClientTlsCaPem: String? = null
    private var activePingIntervalSec: Long = HeartbeatPolicy.SCREEN_ON_WIFI_SECONDS

    private var reconnectJob: Job? = null
    private var hibernationJob: Job? = null

    private var reconnectAttempt: Int = 0
    private var connectionGeneration: Long = 0L
    private var isStopped: Boolean = true
    @Volatile
    private var isHibernating: Boolean = false
    private var deferredScreenOffHibernation: Boolean = false
    private var inFlightDispatchCount: Int = 0
    private var isScreenInteractive: Boolean = true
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
            activeConfig = config
            connectionGeneration++
            if (ExecutorRuntimeState.isPaused.value) {
                isStopped = true
                closeActiveSocketLocked("user_paused")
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
            closeActiveSocketLocked("reconfigure")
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
        synchronized(lock) {
            if (isStopped || ExecutorRuntimeState.isPaused.value || isHibernating) {
                return false
            }
            if (state != ConnectionState.CONNECTED) {
                return false
            }
            val socket = activeSocket ?: return false
            return runCatching { socket.send(rawEnvelopeJson) }.getOrDefault(false)
        }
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

        val socket = client.newWebSocket(request, SocketListener(targetPingSec))
        activeSocket = socket
    }

    private inner class SocketListener(
        private val socketPingSec: Long,
    ) : WebSocketListener() {

        override fun onOpen(webSocket: WebSocket, response: Response) {
            var openedActive = false
            synchronized(lock) {
                if (webSocket !== activeSocket || isStopped || ExecutorRuntimeState.isPaused.value) {
                    webSocket.close(1000, "stale_or_paused")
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
                if (!isScreenInteractive && hibernationJob?.isActive != true && !deferredScreenOffHibernation) {
                    scheduleScreenOffHibernationLocked()
                }
            }
            if (openedActive && isAutoFailoverEnabledProvider()) {
                onConnectedFailoverReset?.invoke(RelayFailoverPolicy::onConnected)
            }
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            synchronized(lock) {
                if (isStopped || ExecutorRuntimeState.isPaused.value) return
                inFlightDispatchCount++
            }
            scope.launch {
                try {
                    val dispatcher = ExecutorRuntimeState.taskDispatcherHook ?: return@launch
                    val responseJson = runCatching {
                        dispatcher.onEncryptedEnvelopeReceived(text)
                    }.getOrNull()
                    if (responseJson != null && !ExecutorRuntimeState.isPaused.value) {
                        synchronized(lock) {
                            if (activeSocket === webSocket && !isStopped) {
                                webSocket.send(responseJson)
                            }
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
            handleDisconnect(webSocket, "连接关闭($code)")
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            val httpHint = response?.code?.let { "HTTP $it" }
            val safeError = sanitizeThrowableMessage(t, activeConfig?.deviceToken)
            val summary = listOfNotNull(httpHint, safeError).joinToString(" · ").ifBlank { "网络异常" }
            handleDisconnect(webSocket, summary)
        }
    }

    private fun handleDisconnect(socket: WebSocket, reason: String) {
        var shouldEvaluateFailover = false
        var capturedGeneration = 0L
        var hasNetwork = false

        synchronized(lock) {
            if (socket !== activeSocket) return
            activeSocket = null

            if (ExecutorRuntimeState.isPaused.value) {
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
                scheduleReconnectLocked(reason)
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
                scheduleReconnectLocked(reason)
            }
        }
    }

    private fun scheduleReconnectLocked(reason: String) {
        if (ExecutorRuntimeState.followModeState.value != FollowModeState.STANDBY) return
        reconnectJob?.cancel()
        val delayMs = BackoffPolicy.nextDelayMillis(reconnectAttempt, secureRandom.nextDouble())
        reconnectAttempt++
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
                if (!isHibernating && !deferredScreenOffHibernation && hibernationJob?.isActive != true) {
                    scheduleScreenOffHibernationLocked()
                }
                // 息屏满 300s 本就会进入休眠断连，不再在息屏 15s 时仅为了把 Ping 从 60s 改成 120s 而主动断开重连 WSS
            } else {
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

                if (isHibernating || state == ConnectionState.BACKOFF_RETRY || state == ConnectionState.DISCONNECTED) {
                    isHibernating = false
                    reconnectAttempt = 0
                    reconnectJob?.cancel()
                    reconnectJob = null
                    closeActiveSocketLocked("screen_on_wake")
                    connectLocked()
                } else if (state == ConnectionState.CONNECTED && targetPingSec != activePingIntervalSec) {
                    closeActiveSocketLocked("heartbeat_tier_update")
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

            if (nextKind == NetworkKind.NONE) return

            val transportSwitched = prevKind != nextKind && prevKind != NetworkKind.NONE
            if (transportSwitched) {
                reconnectAttempt = 0
                reconnectJob?.cancel()
                reconnectJob = null
                closeActiveSocketLocked("network_switched")
                connectLocked()
            } else if (forceReconnectIfBackoff && state == ConnectionState.BACKOFF_RETRY) {
                reconnectAttempt = 0
                reconnectJob?.cancel()
                reconnectJob = null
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

    private fun closeActiveSocketLocked(reason: String) {
        val sock = activeSocket
        activeSocket = null
        if (sock != null) {
            runCatching { sock.close(1000, reason.take(64)) }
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
