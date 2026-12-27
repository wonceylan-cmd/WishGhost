package io.github.wonceylan.wishghost.program

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.service.ExecutorForegroundService
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import java.io.File
import java.util.TimeZone

/**
 * 基于 Android AlarmManager 的定时触发调度器（零新增依赖、零轮询、重启后可恢复）。
 */
class AndroidProgramTriggerAlarmBackend(
    private val context: Context,
) : ProgramTriggerAlarmBackend {

    private val appContext = context.applicationContext

    override fun schedule(triggerId: String, triggerAtMs: Long): Boolean {
        val alarmManager = appContext.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return false
        val pi = buildPendingIntent(appContext, triggerId)
        val safeTriggerAt = triggerAtMs.coerceAtLeast(System.currentTimeMillis() + 1_000L)
        return runCatching {
            val canExact = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                alarmManager.canScheduleExactAlarms()
            } else {
                true
            }
            if (canExact) {
                alarmManager.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, safeTriggerAt, pi)
            } else {
                alarmManager.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, safeTriggerAt, pi)
            }
            true
        }.getOrDefault(false)
    }

    override fun cancel(triggerId: String) {
        val alarmManager = appContext.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val pi = buildPendingIntent(appContext, triggerId)
        runCatching {
            alarmManager.cancel(pi)
            pi.cancel()
        }
    }

    companion object {
        const val ACTION_PROGRAM_TRIGGER_ALARM = "io.github.wonceylan.wishghost.action.PROGRAM_TRIGGER_ALARM"
        const val EXTRA_TRIGGER_ID = "trigger_id"

        fun triggerStoreDir(context: Context): File =
            File(context.applicationContext.filesDir, "guarded_program_triggers")

        fun programStoreDir(context: Context): File =
            File(context.applicationContext.filesDir, "guarded_programs")

        fun buildPendingIntent(context: Context, triggerId: String): PendingIntent {
            val intent = Intent(context.applicationContext, ProgramTriggerAlarmReceiver::class.java).apply {
                action = ACTION_PROGRAM_TRIGGER_ALARM
                data = Uri.parse("wishghost://program-trigger/$triggerId")
                putExtra(EXTRA_TRIGGER_ID, triggerId)
            }
            val reqCode = 30_000 + (triggerId.hashCode() and 0x7FFF)
            return PendingIntent.getBroadcast(
                context.applicationContext,
                reqCode,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        /**
         * 开机/覆盖安装/解锁广播时直接从本地持久化存储恢复全部已启用的定时触发器（不依赖前台服务先启动）。
         */
        fun restoreAllFromDisk(context: Context, nowMs: Long = System.currentTimeMillis()): Int {
            val appContext = context.applicationContext
            val configStore = EncryptedPairingConfigStore(appContext)
            if (configStore.isPaused()) return 0
            val programStore = FileGuardedProgramStore(programStoreDir(appContext))
            val triggerStore = FileProgramTriggerStore(triggerStoreDir(appContext))
            val backend = AndroidProgramTriggerAlarmBackend(appContext)
            val tz = TimeZone.getDefault()
            var restored = 0
            for (trigger in triggerStore.list()) {
                if (trigger.type != ProgramTriggerParser.TYPE_SCHEDULE) continue
                if (!trigger.enabled) {
                    backend.cancel(trigger.triggerId)
                    continue
                }
                if (programStore.get(trigger.programName) == null) {
                    backend.cancel(trigger.triggerId)
                    continue
                }
                val nextAt = ProgramTriggerParser.computeNextScheduleFireAtMs(trigger.config, nowMs, tz)
                if (nextAt != null) {
                    if (backend.schedule(trigger.triggerId, nextAt)) {
                        restored++
                    }
                } else if (trigger.config.mode == ProgramTriggerParser.SCHEDULE_MODE_ONCE) {
                    triggerStore.save(trigger.copy(enabled = false, updatedAtSec = nowMs / 1000L))
                    backend.cancel(trigger.triggerId)
                }
            }
            return restored
        }
    }
}

/**
 * 定时触发器非导出广播接收器（仅接收本应用 AlarmManager PendingIntent）。
 */
class ProgramTriggerAlarmReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        if (intent.action != AndroidProgramTriggerAlarmBackend.ACTION_PROGRAM_TRIGGER_ALARM) return
        val triggerId = intent.getStringExtra(AndroidProgramTriggerAlarmBackend.EXTRA_TRIGGER_ID)
            ?.trim()
            ?.takeIf { ProgramTriggerParser.isValidTriggerId(it) }
            ?: return

        val appContext = context.applicationContext
        val isPaused = ExecutorRuntimeState.isPaused.value ||
            runCatching { EncryptedPairingConfigStore(appContext).isPaused() }.getOrDefault(false)
        if (isPaused) return

        val hook = ExecutorRuntimeState.programTriggerRuntimeHook
        if (hook != null && ExecutorRuntimeState.isForegroundServiceRunning.value) {
            hook.onAlarmFired(triggerId, System.currentTimeMillis())
        } else {
            runCatching {
                ExecutorForegroundService.fireProgramTriggerAlarm(appContext, triggerId)
            }
        }
    }
}
