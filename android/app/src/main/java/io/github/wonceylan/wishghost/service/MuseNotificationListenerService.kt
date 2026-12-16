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
        ExecutorRuntimeState.hydrateFromStorage(
            paused = store.isPaused(),
            followSleeping = store.isFollowSleeping(),
            lastMuseSeenMs = store.getLastMuseSeenMs(),
        )
        ExecutorRuntimeState.registerNotificationListenerService(this)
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
        val whitelist = getOrCreateWhitelistStore().getWhitelist()
        // 前置拦截：在读取任何通知内容前先核验黑名单与白名单；不通过直接丢弃不记录不上传
        val decision = NotificationFilterPolicy.evaluatePackage(pkg, whitelist)
        if (decision !is NotificationFilterDecision.Allow) {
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

        ExecutorRuntimeState.notificationEventReporterHook?.onNotificationPosted(
            packageName = decision.packageName,
            title = title,
            text = text,
            postTime = sbn.postTime,
            isOngoing = sbn.isOngoing,
            receivedAtMs = System.currentTimeMillis(),
        )
    }

    private fun getOrCreateWhitelistStore(): SharedPrefsNotificationWhitelistStore {
        return whitelistStore ?: SharedPrefsNotificationWhitelistStore(this).also { whitelistStore = it }
    }

    private fun getOrCreateConfigStore(): EncryptedPairingConfigStore {
        return configStore ?: EncryptedPairingConfigStore(this).also { configStore = it }
    }
}
