package io.github.wonceylan.wishghost.update

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import androidx.core.app.NotificationCompat
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.guard.ErrorCodes
import java.io.File

/**
 * 接收 PackageInstaller 会话回调：
 * - STATUS_PENDING_USER_ACTION：弹出系统安装确认界面由用户点击确认（附带通知栏兜底入口）；
 * - STATUS_SUCCESS / STATUS_FAILURE*：清理缓存 APK 并写入防篡改哈希链审计日志。
 */
class SelfUpdateInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        val appContext = context.applicationContext
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, Int.MIN_VALUE)
        if (status == Int.MIN_VALUE) return

        val sessionId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        val statusMessage = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        val versionName = intent.getStringExtra(EXTRA_REQUESTED_VERSION_NAME)?.takeIf { it.isNotBlank() } ?: "unknown"
        val apkPath = intent.getStringExtra(EXTRA_APK_PATH)

        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent = extractConfirmIntent(intent)
                if (confirmIntent == null) {
                    appendAuditSafely(
                        context = appContext,
                        action = "update.install.confirm",
                        resultCode = ErrorCodes.ERR_ACTION_FAILED,
                        summary = "PackageInstaller 等待用户确认但缺少 EXTRA_INTENT (session_id=$sessionId, version=$versionName)",
                    )
                    return
                }

                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                val launchResult = runCatching {
                    appContext.startActivity(confirmIntent)
                }

                // 若后台弹窗受系统 BAL 限制，提供高优先级通知栏兜底入口供用户点击弹出系统安装确认
                postConfirmationNotificationFallback(appContext, sessionId, versionName, confirmIntent)

                if (launchResult.isSuccess) {
                    appendAuditSafely(
                        context = appContext,
                        action = "update.install.confirm",
                        resultCode = ErrorCodes.OK,
                        summary = "已唤起系统安装确认界面等待用户点击 (session_id=$sessionId, version=$versionName)",
                    )
                } else {
                    val err = launchResult.exceptionOrNull()
                    appendAuditSafely(
                        context = appContext,
                        action = "update.install.confirm",
                        resultCode = ErrorCodes.ERR_ACTION_FAILED,
                        summary = "直接拉起系统安装确认受限（已发通知栏入口）：${err?.message ?: err?.javaClass?.simpleName}",
                    )
                }
            }

            PackageInstaller.STATUS_SUCCESS -> {
                cancelConfirmationNotification(appContext)
                cleanupApkFile(apkPath)
                appendAuditSafely(
                    context = appContext,
                    action = "update.install.result",
                    resultCode = ErrorCodes.OK,
                    summary = "自更新安装成功 (session_id=$sessionId, version=$versionName)",
                )
            }

            else -> {
                cancelConfirmationNotification(appContext)
                cleanupApkFile(apkPath)
                val reason = statusMessage?.takeIf { it.isNotBlank() } ?: mapStatusName(status)
                appendAuditSafely(
                    context = appContext,
                    action = "update.install.result",
                    resultCode = ErrorCodes.ERR_ACTION_FAILED,
                    summary = "自更新安装未完成或失败(status=$status, session_id=$sessionId, version=$versionName)：$reason",
                )
            }
        }
    }

    private fun extractConfirmIntent(intent: Intent): Intent? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_INTENT)
        }
    }

    private fun postConfirmationNotificationFallback(
        context: Context,
        sessionId: Int,
        versionName: String,
        confirmIntent: Intent,
    ) {
        runCatching {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                UPDATE_CHANNEL_ID,
                "WishGhost 执行器版本更新",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "提示用户确认安装已校验签名的应用更新"
            }
            manager.createNotificationChannel(channel)

            val pendingIntent = PendingIntent.getActivity(
                context,
                sessionId.coerceAtLeast(0) + 5000,
                confirmIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val notification = NotificationCompat.Builder(context, UPDATE_CHANNEL_ID)
                .setSmallIcon(io.github.wonceylan.wishghost.R.drawable.ic_stat_wishghost)
                .setContentTitle("WishGhost 执行器更新已就绪 ($versionName)")
                .setContentText("点击打开系统安装确认弹窗")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(pendingIntent)
                .build()

            manager.notify(UPDATE_NOTIFICATION_ID, notification)
        }
    }

    private fun cancelConfirmationNotification(context: Context) {
        runCatching {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.cancel(UPDATE_NOTIFICATION_ID)
        }
    }

    private fun cleanupApkFile(apkPath: String?) {
        if (apkPath.isNullOrBlank()) return
        runCatching {
            val file = File(apkPath)
            if (file.exists()) {
                file.delete()
            }
        }
    }

    private fun appendAuditSafely(
        context: Context,
        action: String,
        resultCode: String,
        summary: String,
    ) {
        runCatching {
            val auditStore = SqliteAuditLogStore(context)
            try {
                auditStore.append(
                    taskId = "self-update",
                    action = action,
                    resultCode = resultCode,
                    localRequiresApproval = false,
                    summary = summary,
                )
            } finally {
                auditStore.close()
            }
        }
    }

    private fun mapStatusName(status: Int): String = when (status) {
        PackageInstaller.STATUS_FAILURE -> "STATUS_FAILURE"
        PackageInstaller.STATUS_FAILURE_ABORTED -> "STATUS_FAILURE_ABORTED"
        PackageInstaller.STATUS_FAILURE_BLOCKED -> "STATUS_FAILURE_BLOCKED"
        PackageInstaller.STATUS_FAILURE_CONFLICT -> "STATUS_FAILURE_CONFLICT"
        PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "STATUS_FAILURE_INCOMPATIBLE"
        PackageInstaller.STATUS_FAILURE_INVALID -> "STATUS_FAILURE_INVALID"
        PackageInstaller.STATUS_FAILURE_STORAGE -> "STATUS_FAILURE_STORAGE"
        else -> "STATUS_$status"
    }

    companion object {
        const val ACTION_INSTALL_RESULT = "io.github.wonceylan.wishghost.action.SELF_UPDATE_INSTALL_RESULT"
        const val EXTRA_REQUESTED_VERSION_NAME = "extra_requested_version_name"
        const val EXTRA_APK_PATH = "extra_apk_path"
        private const val UPDATE_CHANNEL_ID = "muse_executor_self_update_channel"
        private const val UPDATE_NOTIFICATION_ID = 1002
    }
}
