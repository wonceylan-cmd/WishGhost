package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.DESTROY_FOCUS_RECHECK_DELAY_MS
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.MIGRATE_POLICY_ALL
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.MIGRATE_POLICY_AUTO
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.MIGRATE_POLICY_NONE
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.DisplayTaskRetentionSnapshot
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.TaskDestroyDecision
import kotlinx.serialization.encodeToString

internal fun MuseShizukuServiceCore.destroyVirtualDisplay(displayId: Int): Boolean {
    return destroyVirtualDisplayWithMigrationInternal(displayId, migrateTasks = null).destroyed
}

internal fun MuseShizukuServiceCore.destroyVirtualDisplayWithMigration(displayId: Int, migrateTasks: Boolean? = null): String {
    return json.encodeToString(destroyVirtualDisplayWithMigrationInternal(displayId, migrateTasks))
}

/**
 * 销毁虚拟屏并根据任务保留策略处理任务：
 * - 默认（migrateTasks=null）：仅回迁显式标记 keep_task_on_destroy=true 的保留长任务（如 Gemini 深度研究），
 *   临时任务与未标记任务不回迁主屏（保护主屏体验与输入法/焦点不被未知任务打扰），尝试 removeTask 清理后随 release 销毁；
 * - migrateTasks=true：回迁虚拟屏上全部任务；
 * - migrateTasks=false：全部不回迁，尝试 removeTask 清理后随 release 销毁；
 * - 时序：若迁移导致 Display0 前台被临时顶起，必须在 handle.release() 完成之后再恢复并校验 Display0 原前台，避免 release 二次破坏焦点。
 */
internal fun MuseShizukuServiceCore.destroyVirtualDisplayWithMigrationInternal(
    displayId: Int,
    migrateTasks: Boolean? = null,
): VirtualDisplayDestroyResult {
    if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
        throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止销毁主屏或无效 displayId=$displayId")
    }
    val handleAndRetention = synchronized(sessionLock) {
        val h = sessions[displayId] ?: return@synchronized null
        val r = retentionStates[displayId]?.snapshot() ?: DisplayTaskRetentionSnapshot()
        h to r
    } ?: return VirtualDisplayDestroyResult(
        displayId = displayId,
        destroyed = false,
        migratePolicy = resolveMigratePolicyName(migrateTasks),
    )
    val (handle, retentionSnapshot) = handleAndRetention
    val migratePolicy = resolveMigratePolicyName(migrateTasks)

    var migrationAttempted = false
    val migratedTaskIds = mutableListOf<Int>()
    val failedTaskIds = mutableListOf<Int>()
    val migratedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
    val destroyedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
    val skippedTasks = mutableListOf<VirtualDisplayDestroyTaskReport>()
    var migrationDegraded = false
    var migrationApi: String? = null
    val migrationErrors = mutableListOf<String>()
    var display0ForegroundRestored = false
    var display0ForegroundVerified: Boolean? = null
    var display0ForegroundTargetTaskId: Int? = null
    var display0ForegroundActualTaskId: Int? = null
    var display0FocusRestored = false
    var display0FocusRecheckDrifted = false
    var focusedDisplayIdAfter: Int? = null

    var display0FgTask: HiddenApiSupport.DisplayTaskRecord? = null
    var display0FgPkg: String? = null
    var focusedDisplayBefore: Int? = null
    var baselineFocusAndIme: HiddenApiSupport.MainDisplayFocusAndImeState? = null
    var needsDisplay0ForegroundRestore = false

    try {
        display0FgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        display0FgPkg = display0FgTask?.packageName?.trim()?.takeIf { it.isNotEmpty() }
            ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        baselineFocusAndIme = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
        focusedDisplayBefore = baselineFocusAndIme?.focusedDisplayId
            ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
        val tasksOnDisplay = try {
            backend.listDisplayTasks(displayId)
        } catch (t: Throwable) {
            migrationAttempted = true
            migrationDegraded = true
            migrationErrors += "list_tasks_failed:${t.message ?: t.javaClass.simpleName}"
            emptyList()
        }

        if (tasksOnDisplay.isNotEmpty()) {
            val decisions = tasksOnDisplay.map { task ->
                task to classifyTaskForDestroy(task, migrateTasks, retentionSnapshot)
            }
            val tasksToMigrate = decisions.filter { it.second.shouldMigrate }
            val tasksToDrop = decisions.filter { !it.second.shouldMigrate }

            if (tasksToMigrate.isNotEmpty()) {
                migrationAttempted = true
                // 按 Z-order 逆序（后台任务先回迁，前台任务后回迁）迁回主屏，
                // 恢复主屏原前台后可保持虚拟屏内任务栈的相对顺序。
                for ((task, decision) in tasksToMigrate.asReversed()) {
                    val outcome = try {
                        backend.moveTaskToDisplayBackground(task.taskId, HiddenApiSupport.DEFAULT_DISPLAY_ID)
                    } catch (t: Throwable) {
                        HiddenApiSupport.MoveTaskToDisplayOutcome(
                            moved = false,
                            placedInBackground = false,
                            error = "exception:${t.message ?: t.javaClass.simpleName}",
                        )
                    }
                    val sanitizedAct = sanitizeTaskActivity(task.packageName, task.activityClassName)
                    if (outcome.moved) {
                        migratedTaskIds += task.taskId
                        migratedTasks += VirtualDisplayDestroyTaskReport(
                            taskId = task.taskId,
                            packageName = task.packageName,
                            activityName = sanitizedAct,
                            action = "migrated",
                            reason = decision.reason,
                            keptOnDestroy = decision.keptOnDestroy,
                        )
                        if (migrationApi == null && !outcome.api.isNullOrBlank()) {
                            migrationApi = outcome.api
                        }
                        if (!outcome.placedInBackground) {
                            needsDisplay0ForegroundRestore = true
                        }
                    } else {
                        failedTaskIds += task.taskId
                        migrationDegraded = true
                        val errMsg = outcome.error?.takeIf { it.isNotBlank() } ?: "move_failed"
                        migrationErrors += "task_${task.taskId}:$errMsg"
                        skippedTasks += VirtualDisplayDestroyTaskReport(
                            taskId = task.taskId,
                            packageName = task.packageName,
                            activityName = sanitizedAct,
                            action = "migration_failed",
                            reason = "${decision.reason}; $errMsg",
                            keptOnDestroy = decision.keptOnDestroy,
                        )
                    }
                }
            }

            // 临时任务与未标记保留任务：不回迁主屏，release 前先尝试 removeTask 主动清理（失败不阻断 destroy）
            for ((task, decision) in tasksToDrop) {
                val sanitizedAct = sanitizeTaskActivity(task.packageName, task.activityClassName)
                val removeOutcome = try {
                    backend.removeTask(task.taskId)
                } catch (t: Throwable) {
                    HiddenApiSupport.RemoveTaskOutcome(
                        removed = false,
                        error = "exception:${t.message ?: t.javaClass.simpleName}",
                    )
                }
                if (removeOutcome.removed) {
                    destroyedTasks += VirtualDisplayDestroyTaskReport(
                        taskId = task.taskId,
                        packageName = task.packageName,
                        activityName = sanitizedAct,
                        action = "destroyed",
                        reason = decision.reason,
                        keptOnDestroy = decision.keptOnDestroy,
                        removeAttempted = true,
                        removeSucceeded = true,
                        removeApi = removeOutcome.api,
                    )
                } else {
                    skippedTasks += VirtualDisplayDestroyTaskReport(
                        taskId = task.taskId,
                        packageName = task.packageName,
                        activityName = sanitizedAct,
                        action = "skipped",
                        reason = decision.reason,
                        keptOnDestroy = decision.keptOnDestroy,
                        removeAttempted = true,
                        removeSucceeded = false,
                        removeApi = removeOutcome.api,
                        removeError = removeOutcome.error,
                    )
                }
            }
        }
    } finally {
        synchronized(sessionLock) {
            sessions.remove(displayId)
            retentionStates.remove(displayId)
        }
        runCatching { handle.release() }.onFailure { err ->
            migrationErrors += "release_failed:${err.message ?: err.javaClass.simpleName}"
        }
    }

    // 关键时序修复（包1 + 0.4.21 全路径恢复）：
    // 无论本次 destroy 是否回迁任务（含全临时任务、无任务或 onTop=false 回迁），
    // 均必须在 handle.release() 完成后恢复主屏 Display 0 / Task 焦点（若主屏前台任务被挤掉则先恢复其前台），
    // 随后延迟 100ms 复查焦点显示器与主屏前台任务，仅在检测到漂移时补恢复一次。
    display0ForegroundTargetTaskId = display0FgTask?.taskId

    var fgRestoreAttempted = false
    var fgRestoreOk = false

    fun isDisplay0ForegroundDisplaced(actualTask: HiddenApiSupport.DisplayTaskRecord?): Boolean {
        val targetTask = display0FgTask ?: return false
        if (actualTask != null) {
            return actualTask.taskId != targetTask.taskId
        }
        val actualPkg = runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()
        return !actualPkg.isNullOrEmpty() && !actualPkg.equals(targetTask.packageName, ignoreCase = true)
    }

    fun isDisplay0FocusDrifted(focusedDisplay: Int?): Boolean {
        return focusedDisplay != null && focusedDisplay != HiddenApiSupport.DEFAULT_DISPLAY_ID
    }

    fun restoreDisplay0ForegroundIfNeeded(
        forceForegroundRestore: Boolean,
        actualTask: HiddenApiSupport.DisplayTaskRecord?,
    ) {
        val targetTask = display0FgTask ?: return
        if (!forceForegroundRestore && !isDisplay0ForegroundDisplaced(actualTask)) {
            return
        }
        fgRestoreAttempted = true
        val restoreAttempt = runCatching {
            backend.restoreDisplay0ForegroundTask(targetTask.taskId)
        }
        val restoreCallOk = restoreAttempt.getOrDefault(false)
        val restoreErr = restoreAttempt.exceptionOrNull()
        if (restoreErr != null) {
            migrationErrors += "restore_d0_fg_exception:${restoreErr.message ?: restoreErr.javaClass.simpleName}"
        } else if (!restoreCallOk) {
            migrationErrors += "restore_d0_fg_failed:task_${targetTask.taskId}"
        }
        fgRestoreOk = restoreCallOk
    }

    val fgAfterRelease = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
    val focusedAfterRelease = runCatching { backend.getFocusedDisplayId() }.getOrNull()
    restoreDisplay0ForegroundIfNeeded(
        forceForegroundRestore = needsDisplay0ForegroundRestore,
        actualTask = fgAfterRelease,
    )
    val initialFocusOutcome = safeRestoreMainDisplayFocus(
        display0TaskId = display0FgTask?.taskId,
        display0Package = display0FgPkg,
        focusedDisplayBefore = focusedAfterRelease ?: focusedDisplayBefore,
        baselineState = baselineFocusAndIme,
    )

    runCatching { backend.sleepMs(DESTROY_FOCUS_RECHECK_DELAY_MS) }

    val recheckFgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
    val recheckFocusAndIme = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
    val recheckFocusedDisplay = recheckFocusAndIme?.focusedDisplayId
        ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
    val fgDrifted = isDisplay0ForegroundDisplaced(recheckFgTask)
    val focusDrifted = isDisplay0FocusDrifted(recheckFocusedDisplay)

    var retryFocusOutcome: HiddenApiSupport.FocusRestoreOutcome? = null
    val finalFgTask: HiddenApiSupport.DisplayTaskRecord?
    val finalFocusAndIme: HiddenApiSupport.MainDisplayFocusAndImeState?
    val finalFocusedDisplay: Int?
    if (fgDrifted || focusDrifted) {
        display0FocusRecheckDrifted = true
        if (fgDrifted || (needsDisplay0ForegroundRestore && !fgRestoreOk)) {
            restoreDisplay0ForegroundIfNeeded(
                forceForegroundRestore = true,
                actualTask = recheckFgTask,
            )
        }
        retryFocusOutcome = safeRestoreMainDisplayFocus(
            display0TaskId = display0FgTask?.taskId,
            display0Package = display0FgPkg,
            focusedDisplayBefore = recheckFocusedDisplay ?: focusedDisplayBefore,
            baselineState = baselineFocusAndIme,
        )
        finalFgTask = runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
        finalFocusAndIme = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
        finalFocusedDisplay = finalFocusAndIme?.focusedDisplayId
            ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
    } else {
        finalFgTask = recheckFgTask
        finalFocusAndIme = recheckFocusAndIme
        finalFocusedDisplay = recheckFocusedDisplay
    }

    val effectiveFocusOutcome = retryFocusOutcome ?: initialFocusOutcome
    display0FocusRestored = effectiveFocusOutcome.restored
    focusedDisplayIdAfter = finalFocusedDisplay ?: effectiveFocusOutcome.focusedDisplayIdAfter
    if (!effectiveFocusOutcome.restored && !effectiveFocusOutcome.error.isNullOrBlank()) {
        migrationErrors += "restore_d0_focus_failed:${effectiveFocusOutcome.error}"
    }

    display0ForegroundActualTaskId = finalFgTask?.taskId
    val fgVerified: Boolean? = if (display0FgTask != null) {
        when {
            fgRestoreAttempted && !fgRestoreOk -> false
            finalFgTask != null -> finalFgTask.taskId == display0FgTask.taskId
            else -> {
                val afterPkg = runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()
                if (!afterPkg.isNullOrEmpty()) {
                    afterPkg.equals(display0FgTask.packageName, ignoreCase = true)
                } else {
                    null
                }
            }
        }
    } else {
        null
    }
    val focusVerified: Boolean? = finalFocusedDisplay?.let { it == HiddenApiSupport.DEFAULT_DISPLAY_ID }
    display0ForegroundVerified = when {
        fgVerified == false || focusVerified == false -> false
        fgVerified == true -> true
        focusVerified == true -> true
        else -> null
    }

    val recoveryExecutedAndSucceeded = (effectiveFocusOutcome.restored || (fgRestoreAttempted && fgRestoreOk)) &&
        (!fgRestoreAttempted || fgRestoreOk)
    display0ForegroundRestored = recoveryExecutedAndSucceeded && display0ForegroundVerified != false

    if (fgRestoreAttempted && fgRestoreOk && fgVerified == false) {
        migrationErrors += "restore_d0_fg_verify_mismatch:expected=${display0FgTask?.taskId},actual=${finalFgTask?.taskId}"
    } else if (focusVerified == false) {
        migrationErrors += "restore_d0_focus_verify_mismatch:expected=0,actual=$finalFocusedDisplay"
    }

    val display0PkgAfter = finalFgTask?.packageName?.trim()?.takeIf { it.isNotEmpty() }
        ?: finalFocusAndIme?.focusedWindowPackage?.trim()?.takeIf { it.isNotEmpty() }
        ?: runCatching { backend.getDisplay0ForegroundPackage() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }

    return VirtualDisplayDestroyResult(
        displayId = displayId,
        destroyed = true,
        migrationAttempted = migrationAttempted,
        migratedTaskIds = migratedTaskIds,
        failedTaskIds = failedTaskIds,
        migrationDegraded = migrationDegraded,
        migrationApi = migrationApi,
        migrationError = migrationErrors.takeIf { it.isNotEmpty() }?.joinToString("; "),
        display0ForegroundRestored = display0ForegroundRestored,
        migratePolicy = migratePolicy,
        migratedTasks = migratedTasks,
        destroyedTasks = destroyedTasks,
        skippedTasks = skippedTasks,
        display0ForegroundVerified = display0ForegroundVerified,
        display0ForegroundTargetTaskId = display0ForegroundTargetTaskId,
        display0ForegroundActualTaskId = display0ForegroundActualTaskId,
        display0FocusRestored = display0FocusRestored,
        display0FocusRecheckDrifted = display0FocusRecheckDrifted,
        focusedDisplayIdBefore = focusedDisplayBefore,
        focusedDisplayIdAfter = focusedDisplayIdAfter,
        display0PackageBefore = display0FgPkg,
        display0PackageAfter = display0PkgAfter,
        imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
        imeDisplayIdAfter = finalFocusAndIme?.ime?.imeDisplayId,
        imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
        imeFocusedWindowPackageAfter = finalFocusAndIme?.ime?.imeFocusedWindowPackage,
        imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
        imeBoundToMethodAfter = finalFocusAndIme?.ime?.imeBoundToMethod,
        imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
        imeInputShownAfter = finalFocusAndIme?.ime?.imeInputShown,
    )
}

internal fun MuseShizukuServiceCore.resolveMigratePolicyName(migrateTasks: Boolean?): String = when (migrateTasks) {
    true -> MIGRATE_POLICY_ALL
    false -> MIGRATE_POLICY_NONE
    null -> MIGRATE_POLICY_AUTO
}

internal fun MuseShizukuServiceCore.classifyTaskForDestroy(
    task: HiddenApiSupport.DisplayTaskRecord,
    migrateTasks: Boolean?,
    retention: DisplayTaskRetentionSnapshot,
): TaskDestroyDecision {
    return when (migrateTasks) {
        true -> TaskDestroyDecision(
            shouldMigrate = true,
            keptOnDestroy = task.taskId in retention.keptTaskIds ||
                retention.packagePolicies[task.packageName.lowercase()] == true,
            reason = "explicit_migrate_all",
        )
        false -> TaskDestroyDecision(
            shouldMigrate = false,
            keptOnDestroy = false,
            reason = "explicit_migrate_none",
        )
        null -> {
            val pkgKey = task.packageName.lowercase()
            when {
                task.taskId in retention.keptTaskIds -> TaskDestroyDecision(
                    shouldMigrate = true,
                    keptOnDestroy = true,
                    reason = "keep_task_on_destroy",
                )
                task.taskId in retention.tempTaskIds -> TaskDestroyDecision(
                    shouldMigrate = false,
                    keptOnDestroy = false,
                    reason = "temporary_task",
                )
                retention.packagePolicies[pkgKey] == true -> TaskDestroyDecision(
                    shouldMigrate = true,
                    keptOnDestroy = true,
                    reason = "keep_package_policy",
                )
                retention.packagePolicies[pkgKey] == false -> TaskDestroyDecision(
                    shouldMigrate = false,
                    keptOnDestroy = false,
                    reason = "temporary_package_policy",
                )
                else -> {
                    // 判定不了归属的未标记任务（例如应用内跨包跳出的弹窗/浏览器任务）：
                    // 默认不回迁以保护主屏体验，避免未知任务在 destroy 时意外顶起抢占主屏焦点与输入法。
                    TaskDestroyDecision(
                        shouldMigrate = false,
                        keptOnDestroy = false,
                        reason = "untracked_default_no_migrate",
                    )
                }
            }
        }
    }
}

internal fun MuseShizukuServiceCore.sanitizeTaskActivity(packageName: String, activityName: String?): String? {
    if (activityName == null) return null
    return if (SecurityBlacklist.isSensitiveActivity(packageName, activityName)) {
        "[REDACTED]"
    } else {
        activityName
    }
}
