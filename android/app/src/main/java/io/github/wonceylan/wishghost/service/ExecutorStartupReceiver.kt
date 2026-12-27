package io.github.wonceylan.wishghost.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.program.AndroidProgramTriggerAlarmBackend

/**
 * 应用覆盖安装（MY_PACKAGE_REPLACED）与系统开机完成（BOOT_COMPLETED）广播接收器：
 * - 覆盖安装后将跟随休眠状态重置为待命（严格保留一键停用开关）；
 * - 若已配对且未处于一键停用状态，自动恢复跟随待命并启动前台服务连接中继。
 */
class ExecutorStartupReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        val action = intent.action ?: return
        if (action != Intent.ACTION_MY_PACKAGE_REPLACED &&
            action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_USER_UNLOCKED
        ) {
            return
        }

        val appContext = context.applicationContext
        val configStore = EncryptedPairingConfigStore(appContext)
        val isPaused = configStore.isPaused()
        val hasPairingConfig = runCatching { configStore.load() != null }.getOrDefault(false)
        val lastMuseSeenMs = configStore.getLastMuseSeenMs()

        val decision = FollowModePolicy.evaluateStartupBroadcast(
            action = action,
            hasPairingConfig = hasPairingConfig,
            isPaused = isPaused,
        )
        if (!decision.shouldHandle) return

        if (decision.shouldResetFollowSleep) {
            configStore.setFollowSleeping(false)
        }

        val effectiveFollowSleeping = if (decision.shouldResetFollowSleep) {
            false
        } else {
            configStore.isFollowSleeping()
        }
        ExecutorRuntimeState.hydrateFromStorage(
            paused = isPaused,
            followSleeping = effectiveFollowSleeping,
            lastMuseSeenMs = lastMuseSeenMs,
        )

        if (decision.shouldRestoreStandby) {
            ExecutorRuntimeState.markFollowStandby(System.currentTimeMillis())
        }

        val eventTag = when (action) {
            Intent.ACTION_MY_PACKAGE_REPLACED -> "startup.package_replaced"
            Intent.ACTION_USER_UNLOCKED -> "startup.user_unlocked"
            else -> "startup.boot_completed"
        }

        val restoredAlarms = if (!isPaused) {
            runCatching { AndroidProgramTriggerAlarmBackend.restoreAllFromDisk(appContext) }.getOrDefault(0)
        } else {
            0
        }

        if (!decision.shouldStartForegroundService) {
            appendAuditSafely(
                context = appContext,
                action = eventTag,
                resultCode = if (isPaused) ErrorCodes.ERR_EXECUTOR_PAUSED else ErrorCodes.OK,
                summary = if (isPaused) {
                    "收到 $action，当前处于一键停用状态，保留停用不自动连接"
                } else {
                    "收到 $action，尚未配对，跳过自动启动连接服务（已恢复定时触发器=$restoredAlarms）"
                },
            )
            return
        }

        val startResult = runCatching {
            ExecutorForegroundService.startOrRefresh(appContext)
        }
        startResult.onSuccess {
            appendAuditSafely(
                context = appContext,
                action = eventTag,
                resultCode = ErrorCodes.OK,
                summary = "收到 $action，已恢复跟随待命并启动前台连接服务",
            )
        }.onFailure { err ->
            appendAuditSafely(
                context = appContext,
                action = eventTag,
                resultCode = ErrorCodes.ERR_ACTION_FAILED,
                summary = "收到 $action，启动前台连接服务受限：${err.message ?: err.javaClass.simpleName}",
            )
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
                    taskId = "system-startup",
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
}
