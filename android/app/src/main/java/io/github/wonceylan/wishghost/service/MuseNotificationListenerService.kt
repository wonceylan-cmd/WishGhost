package io.github.wonceylan.wishghost.service

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore

/**
 * 通知监听服务（白名单过滤 + 黑名单硬拒绝）：
 * - 需由用户在系统「通知使用权」设置页手动授权开启，绝不代点；
 * - 仅对白名单内包名（默认含 Gemini: com.google.android.googlequicksearchbox）提取标题/文本；
 * - 非白名单及黑名单通知在前置包名阶段即直接丢弃，不读取 extras、不记录、不上传。
 */
class MuseNotificationListenerService : NotificationListenerService() {

    @Volatile
    private var whitelistStore: SharedPrefsNotificationWhitelistStore? = null

    @Volatile
    private var configStore: EncryptedPairingConfigStore? = null

    override fun onListenerConnected() {
        super.onListenerConnected()
        val store = getOrCreateConfigStore()
        val isPaused = store.isPaused()
        val hasConfig = runCatching { store.load() != null }.getOrDefault(false)
        ExecutorRuntimeState.hydrateFromStorage(
            paused = isPaused,
            followSleeping = if (hasConfig && !isPaused) false else store.isFollowSleeping(),
            lastMuseSeenMs = store.getLastMuseSeenMs(),
        )
        ExecutorRuntimeState.registerNotificationListenerService(this)
        if (ServiceSelfRecoveryPolicy.shouldAutoRecoverForegroundService(
                hasPairingConfig = hasConfig,
                isPaused = isPaused,
                isServiceRunning = ExecutorRuntimeState.isForegroundServiceRunning.value,
            )
        ) {
            store.setFollowSleeping(false)
            ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
            runCatching { ExecutorForegroundService.startOrRefresh(this) }
        }
    }

    override fun onListenerDisconnected() {
        ExecutorRuntimeState.unregisterNotificationListenerService(this)
        super.onListenerDisconnected()
    }

    override fun onDestroy() {
        ExecutorRuntimeState.unregisterNotificationListenerService(this)
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        if (ExecutorRuntimeState.isPaused.value) return

        val pkg = sbn.packageName?.trim()
        if (pkg.isNullOrEmpty() || NotificationFilterPolicy.isPermanentlyBlocked(pkg)) {
            return
        }
        val whitelist = getOrCreateWhitelistStore().getWhitelist()
        val decision = NotificationFilterPolicy.evaluatePackage(pkg, whitelist)
        val allowEventForward = decision is NotificationFilterDecision.Allow
        val triggerHook = ExecutorRuntimeState.programTriggerRuntimeHook
        val allowTriggerMatch = triggerHook?.hasEnabledNotificationTriggerForPackage(pkg) == true
        // 前置拦截：在读取任何通知内容前先核验黑名单、上报白名单与已启用触发器；均不命中则直接丢弃
        if (!allowEventForward && !allowTriggerMatch) {
            return
        }

        val notification = sbn.notification ?: return
        val extras = notification.extras
        val title = extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()
            ?.takeIf { it.isNotBlank() }
            ?: extras?.getCharSequence(Notification.EXTRA_TITLE_BIG)?.toString()
        val bigText = extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            ?.takeIf { it.isNotBlank() }
        val plainText = extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            ?.takeIf { it.isNotBlank() }
        val subText = extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()
            ?.takeIf { it.isNotBlank() }
        val tickerText = notification.tickerText?.toString()?.takeIf { it.isNotBlank() }
        val text = bigText ?: plainText ?: subText ?: tickerText
        val nowMs = System.currentTimeMillis()

        if (allowEventForward) {
            ExecutorRuntimeState.notificationEventReporterHook?.onNotificationPosted(
                packageName = (decision as NotificationFilterDecision.Allow).packageName,
                title = title,
                text = text,
                postTime = sbn.postTime,
                isOngoing = sbn.isOngoing,
                receivedAtMs = nowMs,
            )
        }
        if (allowTriggerMatch) {
            triggerHook?.onNotificationPosted(
                packageName = pkg,
                title = title,
                text = text,
                isOngoing = sbn.isOngoing,
                nowMs = nowMs,
            )
        }
    }

    private fun getOrCreateWhitelistStore(): SharedPrefsNotificationWhitelistStore {
        return whitelistStore ?: SharedPrefsNotificationWhitelistStore(this).also { whitelistStore = it }
    }

    private fun getOrCreateConfigStore(): EncryptedPairingConfigStore {
        return configStore ?: EncryptedPairingConfigStore(this).also { configStore = it }
    }
}
