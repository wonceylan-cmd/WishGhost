package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.DEFAULT_FOCUS_MODE
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.FOCUS_RESTORE_INITIAL_SETTLE_MS
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.FOCUS_RESTORE_POLL_MAX_MS
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.FOCUS_RESTORE_POLL_STEP_MS
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.FOCUS_RESTORE_POST_APPEAR_SETTLE_MS
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.FOCUS_RESTORE_REUSE_SETTLE_MS
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.LAUNCH_API_ALREADY_FOREGROUND_REUSED
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.RESTORE_API_SKIPPED_ALREADY_FOREGROUND
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.RESTORE_API_SKIPPED_NO_FOCUS_DRIFT
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.SUPPORTED_FOCUS_MODES
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.isLaunchBehindMode
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.isRestoreMainFocusMode
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.Companion.normalizeFocusMode
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore.DisplayTaskRetentionState
import kotlinx.serialization.encodeToString

internal fun MuseShizukuServiceCore.launchAppOnDisplay(
    packageName: String?,
    activityName: String?,
    displayId: Int,
    keepTaskOnDestroy: Boolean = false,
): Boolean {
    return launchAppOnDisplayWithReportInternal(
        packageName = packageName,
        activityName = activityName,
        displayId = displayId,
        keepTaskOnDestroy = keepTaskOnDestroy,
        focusMode = DEFAULT_FOCUS_MODE,
    ).launched
}

internal fun MuseShizukuServiceCore.launchAppOnDisplayWithFocusMode(
    packageName: String?,
    activityName: String?,
    displayId: Int,
    keepTaskOnDestroy: Boolean = false,
    focusMode: String? = DEFAULT_FOCUS_MODE,
): String {
    return json.encodeToString(
        launchAppOnDisplayWithReportInternal(
            packageName = packageName,
            activityName = activityName,
            displayId = displayId,
            keepTaskOnDestroy = keepTaskOnDestroy,
            focusMode = focusMode,
        ),
    )
}

internal fun MuseShizukuServiceCore.launchAppOnDisplayWithReportInternal(
    packageName: String?,
    activityName: String?,
    displayId: Int,
    keepTaskOnDestroy: Boolean = false,
    focusMode: String? = DEFAULT_FOCUS_MODE,
): VirtualDisplayLaunchResult {
    val pkg = packageName?.trim().orEmpty()
    if (pkg.isEmpty()) {
        throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: launchAppOnDisplay 缺少有效 packageName")
    }
    if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
        throw IllegalArgumentException("${ErrorCodes.ERR_INVALID_PARAMS}: 禁止向主屏或无效 displayId=$displayId 启动应用")
    }
    val normalizedFocusMode = normalizeFocusMode(focusMode)
        ?: throw IllegalArgumentException(
            "${ErrorCodes.ERR_INVALID_PARAMS}: focus_mode 非法: $focusMode（允许值: ${SUPPORTED_FOCUS_MODES.joinToString("/")}）",
        )

    if (SecurityBlacklist.isSelfPackage(pkg) || SecurityBlacklist.isPackageBlacklisted(pkg)) {
        throw IllegalArgumentException(
            "${ErrorCodes.ERR_BLACKLISTED_PACKAGE}: 目标应用命中本地安全黑名单，拒绝在虚拟屏启动: $pkg",
        )
    }
    val act = activityName?.trim()?.takeIf { it.isNotEmpty() }
    if (act != null && SecurityBlacklist.isSensitiveActivity(pkg, act)) {
        throw IllegalArgumentException(
            "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标 Activity 命中敏感页面熔断规则，拒绝启动: $pkg/$act",
        )
    }

    val displayExists = synchronized(sessionLock) { sessions.containsKey(displayId) } ||
        backend.displayExists(displayId)
    if (!displayExists) {
        throw IllegalStateException("${ErrorCodes.ERR_INVALID_PARAMS}: 目标虚拟屏不存在或已释放: displayId=$displayId")
    }

    // 主屏前台冲突检查：若目标包名正位于 Display 0 前台，拒绝在虚拟屏重复启动
    val display0ForegroundPkg = backend.getDisplay0ForegroundPackage()?.trim()
    if (!display0ForegroundPkg.isNullOrEmpty() && display0ForegroundPkg.equals(pkg, ignoreCase = true)) {
        throw IllegalStateException(
            "${ErrorCodes.ERR_FOREGROUND_CONFLICT}: 目标应用 $pkg 正位于主屏 Display0 前台，拒绝在虚拟屏启动以避免窗口栈冲突",
        )
    }

    val launchBehind = isLaunchBehindMode(normalizedFocusMode)
    val restoreFocus = isRestoreMainFocusMode(normalizedFocusMode)
    val d0FgTask = if (restoreFocus) {
        runCatching { backend.getDisplay0ForegroundTask() }.getOrNull()
    } else {
        null
    }
    val baselineFocusAndIme = if (restoreFocus) {
        runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
    } else {
        null
    }
    val focusedDisplayBefore = if (restoreFocus) {
        baselineFocusAndIme?.focusedDisplayId
            ?: runCatching { backend.getFocusedDisplayId() }.getOrNull()
    } else {
        null
    }

    // 续改1 核心机制与理由（避免后台切前台及新建任务 launch 触发主屏焦点拉锯顶掉软键盘）：
    // 1. 优先零焦点扰动：虚拟屏创建时已启用 OWN_FOCUS | OWN_DISPLAY_GROUP + DISPLAY_IME_POLICY_HIDE，
    //    moveTaskToFront 携带 MOVE_TASK_NO_USER_ACTION + ActivityOptions.makeTaskLaunchBehind().setLaunchDisplayId(displayId)，
    //    startActivityAsUser 携带 FLAG_ACTIVITY_NO_USER_ACTION | FLAG_ACTIVITY_NO_ANIMATION + makeTaskLaunchBehind。
    // 2. 消除无条件“先等 80ms 再强拉 setFocusedDisplay(0)”的自我拉锯：
    //    此前无论 launch_behind 是否真正抢走焦点，都会先 sleep 80ms 再无条件调用 restoreMainDisplayFocus，
    //    既给了 ViewRootImpl/IMMS 失焦退键盘的时间窗，又会在主屏未失焦时制造不必要的焦点抖动。
    //    现改为：在切应用/启动后立即(0ms)及稳定复查期探测主屏焦点域与 IME 状态；仅当检测到焦点或 IME 失步时
    //    才触发恢复（未漂移则跳过恢复，返回 restore_api=skipped_no_focus_drift）。
    // 3. 恢复校验包含 IME 连接与窗口焦点：若必须恢复，restoreMainDisplayFocusWithBaseline 会透传基线快照，
    //    即使 focusedDisplayId 已是 0 但 IMMS 客户端/焦点窗口/绑定/软键盘已失步，setFocusedDisplay(0) 不会假阳性提前返回，
    //    而是继续推进到 setFocusedRootTask / setFocusedTask / moveTaskToFront(d0TaskId, 0) 重锚定主屏任务焦点。
    //    全程绝不对主屏输入框执行 ACTION_FOCUS，绝不强行弹软键盘，绝不弹窗。
    fun probeDriftEvaluation(strictImeInputShownCheck: Boolean): Pair<HiddenApiSupport.MainDisplayFocusAndImeState?, HiddenApiSupport.MainDisplayFocusEvaluation?> {
        val currentState = runCatching { backend.getMainDisplayFocusAndImeState() }.getOrNull()
            ?: runCatching { backend.getFocusedDisplayId() }
                .getOrNull()
                ?.let { HiddenApiSupport.MainDisplayFocusAndImeState(focusedDisplayId = it) }
        val hasSignal = baselineFocusAndIme?.hasAnySignal == true || currentState?.hasAnySignal == true
        if (!hasSignal) {
            return currentState to null
        }
        val eval = HiddenApiSupport.evaluateMainDisplayFocusAndIme(
            current = currentState ?: HiddenApiSupport.MainDisplayFocusAndImeState(),
            baseline = baselineFocusAndIme,
            expectedDisplay0TaskId = d0FgTask?.taskId,
            expectedDisplay0Package = d0FgTask?.packageName,
            strictImeInputShownCheck = strictImeInputShownCheck,
        )
        return currentState to eval
    }

    // 优先将虚拟屏上已存在的匹配任务切至前台，避免冷启或破坏多应用栈状态；
    // 若命中已有任务、该任务已在虚拟屏前台且未指定新 Activity（或指定的 activity_name 与当前前台一致），
    // 则直接复用短路返回（跳过 moveTaskToFront 与焦点恢复，避免主屏输入法抖动/退出）；
    // 若任务在虚拟屏后台或指定了不同 Activity，则保持非扰动切换 + 漂移按需恢复流程。
    val existingTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
    val resolvedAct = act?.let { if (it.startsWith(".")) pkg + it else it }
    fun isActivityMatch(task: HiddenApiSupport.DisplayTaskRecord): Boolean {
        if (act == null) return true
        val taskAct = task.activityClassName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        val taskPkg = task.packageName.trim()
        val resolvedTaskAct = if (taskAct.startsWith(".") && taskPkg.isNotEmpty()) taskPkg + taskAct else taskAct
        return taskAct.equals(resolvedAct, ignoreCase = true) ||
            taskAct.equals(act, ignoreCase = true) ||
            resolvedTaskAct.equals(resolvedAct, ignoreCase = true)
    }
    val matchingTask = if (act == null) {
        existingTasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) && it.isForeground }
            ?: existingTasks.firstOrNull { it.packageName.equals(pkg, ignoreCase = true) }
            ?: existingTasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) && it.isForeground }
            ?: existingTasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) }
    } else {
        existingTasks.firstOrNull { task ->
            task.packageName.equals(pkg, ignoreCase = true) && isActivityMatch(task)
        } ?: existingTasks.firstOrNull { task ->
            isSameApplicationPackage(pkg, task.packageName) && isActivityMatch(task)
        }
    }
    if (matchingTask != null) {
        if (SecurityBlacklist.isSensitiveActivity(matchingTask.packageName, matchingTask.activityClassName)) {
            throw IllegalStateException(
                "${ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED}: 目标已有任务正位于敏感 Activity，拒绝切换至虚拟屏前台: $pkg",
            )
        }
        if (matchingTask.isForeground && isActivityMatch(matchingTask)) {
            recordReusedTaskRetention(
                displayId = displayId,
                taskId = matchingTask.taskId,
                packageName = pkg,
                keepTaskOnDestroy = keepTaskOnDestroy,
                actualTaskPackageName = matchingTask.packageName,
            )
            val shortCircuitHasIme = baselineFocusAndIme?.ime != null
            return VirtualDisplayLaunchResult(
                launched = true,
                displayId = displayId,
                packageName = pkg,
                activityName = act,
                keepTaskOnDestroy = keepTaskOnDestroy,
                focusMode = normalizedFocusMode,
                taskReused = true,
                taskId = matchingTask.taskId,
                launchApi = LAUNCH_API_ALREADY_FOREGROUND_REUSED,
                launchBehindRequested = false,
                launchBehindApplied = false,
                launchBehindApi = null,
                launchBehindFallback = false,
                launchBehindError = null,
                restoreAttempted = false,
                restoreSucceeded = false,
                restoreDegraded = false,
                restoreApi = RESTORE_API_SKIPPED_ALREADY_FOREGROUND,
                restoreError = null,
                taskAppearanceConfirmed = true,
                taskAppearanceWaitMs = 0L,
                display0TaskIdBefore = d0FgTask?.taskId,
                display0PackageBefore = d0FgTask?.packageName ?: baselineFocusAndIme?.focusedWindowPackage,
                focusedDisplayIdBefore = focusedDisplayBefore,
                focusedDisplayIdAfter = focusedDisplayBefore,
                restoreAttempts = emptyList(),
                focusDriftDetected = if (restoreFocus) false else null,
                imeDesyncDetected = if (restoreFocus && shortCircuitHasIme) false else null,
                imeHealthyAfter = if (restoreFocus && shortCircuitHasIme) true else null,
                imeConnectionHealthyAfter = if (restoreFocus && shortCircuitHasIme) true else null,
                imeInputShownPreserved = if (restoreFocus && baselineFocusAndIme?.ime?.imeInputShown != null) true else null,
                imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
                imeInputShownAfter = baselineFocusAndIme?.ime?.imeInputShown,
                display0PackageAfter = baselineFocusAndIme?.focusedWindowPackage ?: d0FgTask?.packageName,
                imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
                imeDisplayIdAfter = baselineFocusAndIme?.ime?.imeDisplayId,
                imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
                imeFocusedWindowPackageAfter = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
                imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
                imeBoundToMethodAfter = baselineFocusAndIme?.ime?.imeBoundToMethod,
                moveTaskToFront = false,
            )
        }
        val moveOutcome = backend.moveTaskToFrontWithDiagnostics(
            taskId = matchingTask.taskId,
            displayId = displayId,
            launchBehind = launchBehind,
        )
        if (moveOutcome.moved) {
            recordReusedTaskRetention(
                displayId = displayId,
                taskId = matchingTask.taskId,
                packageName = pkg,
                keepTaskOnDestroy = keepTaskOnDestroy,
                actualTaskPackageName = matchingTask.packageName,
            )
            var restoreOutcome: HiddenApiSupport.FocusRestoreOutcome? = null
            var driftDetectedFlag: Boolean? = null
            var imeDesyncDetectedFlag: Boolean? = null
            var latestState: HiddenApiSupport.MainDisplayFocusAndImeState? = null
            if (restoreFocus) {
                // 1) 立即 (0ms) 校验焦点与 IME 状态：若发生同步抢占/失步，不等 80ms 立即恢复
                val (immState, immEval) = probeDriftEvaluation(strictImeInputShownCheck = true)
                latestState = immState
                if (immEval != null) {
                    driftDetectedFlag = immEval.driftDetected
                    imeDesyncDetectedFlag = immEval.imeDesynced
                }
                if (immEval?.driftDetected == true) {
                    restoreOutcome = safeRestoreMainDisplayFocus(
                        d0FgTask?.taskId,
                        d0FgTask?.packageName,
                        focusedDisplayBefore,
                        baselineFocusAndIme,
                    )
                }

                // 2) 80ms 稳定窗口复查：始终启用 strictImeInputShownCheck=true 如实观测键盘显隐与连接状态，
                //    绝不因前面做过一次恢复就屏蔽二次掉键盘或未显示状态；仅在发生新漂移/连接失步时再次触发恢复。
                runCatching { backend.sleepMs(FOCUS_RESTORE_REUSE_SETTLE_MS) }
                val (settleState, settleEval) = probeDriftEvaluation(strictImeInputShownCheck = true)
                if (settleState != null) {
                    latestState = settleState
                }
                if (settleEval != null) {
                    driftDetectedFlag = (driftDetectedFlag == true) || settleEval.driftDetected
                    imeDesyncDetectedFlag = (imeDesyncDetectedFlag == true) || settleEval.imeDesynced
                }
                val shouldRecoverAtSettle = if (settleEval?.driftDetected == true) {
                    if (restoreOutcome == null) {
                        true
                    } else {
                        settleEval.focusDrifted ||
                            settleEval.imeConnectionDesynced ||
                            (settleEval.imeInputShownHidden && restoreOutcome?.imeInputShownAfter == true)
                    }
                } else {
                    false
                }
                if (shouldRecoverAtSettle) {
                    restoreOutcome = safeRestoreMainDisplayFocus(
                        d0FgTask?.taskId,
                        d0FgTask?.packageName,
                        focusedDisplayBefore,
                        baselineFocusAndIme,
                    )
                } else if (restoreOutcome == null && immEval == null && settleEval == null) {
                    // 所有焦点/IME 探针均不可用时的保守兜底
                    restoreOutcome = safeRestoreMainDisplayFocus(
                        d0FgTask?.taskId,
                        d0FgTask?.packageName,
                        focusedDisplayBefore,
                        baselineFocusAndIme,
                    )
                }
            }
            val resolvedRestoreApi = when {
                restoreOutcome != null -> restoreOutcome.api
                restoreFocus -> RESTORE_API_SKIPPED_NO_FOCUS_DRIFT
                else -> null
            }
            val resolvedFocusedAfter = latestState?.focusedDisplayId
                ?: restoreOutcome?.focusedDisplayIdAfter
                ?: focusedDisplayBefore
            val finalEval = latestState?.let { state ->
                if (baselineFocusAndIme?.hasAnySignal == true || state.hasAnySignal) {
                    HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                        current = state,
                        baseline = baselineFocusAndIme,
                        expectedDisplay0TaskId = d0FgTask?.taskId,
                        expectedDisplay0Package = d0FgTask?.packageName,
                        strictImeInputShownCheck = true,
                    )
                } else {
                    null
                }
            }
            val resolvedImeInputShownAfter = latestState?.ime?.imeInputShown
                ?: restoreOutcome?.imeInputShownAfter
            val resolvedImeConnectionHealthyAfter = if (latestState?.ime != null && finalEval != null) {
                !finalEval.focusDrifted && !finalEval.imeConnectionDesynced
            } else {
                restoreOutcome?.imeConnectionHealthyAfter
            }
            val resolvedImeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
                before = baselineFocusAndIme?.ime?.imeInputShown,
                after = resolvedImeInputShownAfter,
            ) ?: restoreOutcome?.imeInputShownPreserved
            val resolvedImeHealthyAfter = if (latestState?.ime != null && finalEval != null) {
                finalEval.healthy
            } else {
                restoreOutcome?.imeHealthyAfter
            }
            return VirtualDisplayLaunchResult(
                launched = true,
                displayId = displayId,
                packageName = pkg,
                activityName = act,
                keepTaskOnDestroy = keepTaskOnDestroy,
                focusMode = normalizedFocusMode,
                taskReused = true,
                taskId = matchingTask.taskId,
                launchApi = moveOutcome.api,
                launchBehindRequested = moveOutcome.launchBehindRequested,
                launchBehindApplied = moveOutcome.launchBehindApplied,
                launchBehindApi = moveOutcome.launchBehindApi,
                launchBehindFallback = moveOutcome.launchBehindFallback,
                launchBehindError = moveOutcome.launchBehindError,
                restoreAttempted = restoreOutcome?.attempted ?: false,
                restoreSucceeded = restoreOutcome?.restored ?: false,
                restoreDegraded = restoreOutcome?.degraded ?: false,
                restoreApi = resolvedRestoreApi,
                restoreError = restoreOutcome?.error,
                taskAppearanceConfirmed = true,
                taskAppearanceWaitMs = 0L,
                display0TaskIdBefore = restoreOutcome?.display0TaskIdBefore ?: d0FgTask?.taskId,
                display0PackageBefore = restoreOutcome?.display0PackageBefore ?: d0FgTask?.packageName,
                focusedDisplayIdBefore = restoreOutcome?.focusedDisplayIdBefore ?: focusedDisplayBefore,
                focusedDisplayIdAfter = resolvedFocusedAfter,
                restoreAttempts = restoreOutcome?.attempts.orEmpty(),
                focusDriftDetected = driftDetectedFlag,
                imeDesyncDetected = imeDesyncDetectedFlag ?: restoreOutcome?.imeDesyncDetected,
                imeHealthyAfter = resolvedImeHealthyAfter,
                imeConnectionHealthyAfter = resolvedImeConnectionHealthyAfter,
                imeInputShownPreserved = resolvedImeInputShownPreserved,
                imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
                imeInputShownAfter = resolvedImeInputShownAfter,
                display0PackageAfter = latestState?.focusedWindowPackage
                    ?: runCatching { backend.getDisplay0ForegroundTask()?.packageName ?: backend.getDisplay0ForegroundPackage() }.getOrNull()
                    ?: d0FgTask?.packageName,
                imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
                imeDisplayIdAfter = latestState?.ime?.imeDisplayId,
                imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
                imeFocusedWindowPackageAfter = latestState?.ime?.imeFocusedWindowPackage,
                imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
                imeBoundToMethodAfter = latestState?.ime?.imeBoundToMethod,
                moveTaskToFront = true,
            )
        }
    }

    val beforeTaskIds = existingTasks.map { it.taskId }.toSet()
    val launchOutcome = backend.launchAppWithDiagnostics(pkg, act, displayId, launchBehind = launchBehind)
    if (launchOutcome.startResult < 0) {
        throw IllegalStateException(
            "${ErrorCodes.ERR_ACTION_FAILED}: 启动应用失败 (startResult=${launchOutcome.startResult}, package=$pkg, displayId=$displayId)",
        )
    }

    var waitedMs = 0L
    var taskAppeared = false
    var afterTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
    var restoreOutcome: HiddenApiSupport.FocusRestoreOutcome? = null
    var driftDetectedFlag: Boolean? = null
    var imeDesyncDetectedFlag: Boolean? = null
    var latestState: HiddenApiSupport.MainDisplayFocusAndImeState? = null
    var sawAnyProbeSignal = false

    fun checkAndRecoverLaunchDriftIfNeeded() {
        val (state, eval) = probeDriftEvaluation(strictImeInputShownCheck = true)
        if (state != null) {
            latestState = state
        }
        if (eval != null) {
            sawAnyProbeSignal = true
            driftDetectedFlag = (driftDetectedFlag == true) || eval.driftDetected
            imeDesyncDetectedFlag = (imeDesyncDetectedFlag == true) || eval.imeDesynced
            val shouldRecover = if (eval.driftDetected) {
                if (restoreOutcome == null) {
                    true
                } else {
                    eval.focusDrifted ||
                        eval.imeConnectionDesynced ||
                        (eval.imeInputShownHidden && restoreOutcome?.imeInputShownAfter == true)
                }
            } else {
                false
            }
            if (shouldRecover) {
                restoreOutcome = safeRestoreMainDisplayFocus(
                    d0FgTask?.taskId,
                    d0FgTask?.packageName,
                    focusedDisplayBefore,
                    baselineFocusAndIme,
                )
            }
        }
    }

    if (restoreFocus) {
        checkAndRecoverLaunchDriftIfNeeded()
        taskAppeared = hasLaunchedTaskAppeared(afterTasks, beforeTaskIds, pkg)
        while (!taskAppeared && waitedMs < FOCUS_RESTORE_POLL_MAX_MS) {
            runCatching { backend.sleepMs(FOCUS_RESTORE_POLL_STEP_MS) }
            waitedMs += FOCUS_RESTORE_POLL_STEP_MS
            afterTasks = runCatching { backend.listDisplayTasks(displayId) }.getOrDefault(emptyList())
            taskAppeared = hasLaunchedTaskAppeared(afterTasks, beforeTaskIds, pkg)
            checkAndRecoverLaunchDriftIfNeeded()
        }
        val settleMs = if (waitedMs == 0L) FOCUS_RESTORE_INITIAL_SETTLE_MS else FOCUS_RESTORE_POST_APPEAR_SETTLE_MS
        runCatching { backend.sleepMs(settleMs) }
        waitedMs += settleMs
        checkAndRecoverLaunchDriftIfNeeded()
        if (restoreOutcome == null && !sawAnyProbeSignal) {
            // 所有焦点/IME 探针均不可用时的保守兜底
            restoreOutcome = safeRestoreMainDisplayFocus(
                d0FgTask?.taskId,
                d0FgTask?.packageName,
                focusedDisplayBefore,
                baselineFocusAndIme,
            )
        }
    }

    recordLaunchedTasksRetention(
        displayId = displayId,
        packageName = pkg,
        beforeTaskIds = beforeTaskIds,
        existingTasks = existingTasks,
        afterTasks = afterTasks,
        keepTaskOnDestroy = keepTaskOnDestroy,
    )

    val launchedTaskId = afterTasks.firstOrNull {
        it.taskId !in beforeTaskIds && isSameApplicationPackage(pkg, it.packageName)
    }?.taskId
        ?: afterTasks.firstOrNull { it.taskId !in beforeTaskIds }?.taskId
        ?: afterTasks.firstOrNull { isSameApplicationPackage(pkg, it.packageName) }?.taskId

    val resolvedRestoreApi = when {
        restoreOutcome != null -> restoreOutcome?.api
        restoreFocus -> RESTORE_API_SKIPPED_NO_FOCUS_DRIFT
        else -> null
    }
    val resolvedFocusedAfter = latestState?.focusedDisplayId
        ?: restoreOutcome?.focusedDisplayIdAfter
        ?: focusedDisplayBefore
    val finalEval = latestState?.let { state ->
        if (baselineFocusAndIme?.hasAnySignal == true || state.hasAnySignal) {
            HiddenApiSupport.evaluateMainDisplayFocusAndIme(
                current = state,
                baseline = baselineFocusAndIme,
                expectedDisplay0TaskId = d0FgTask?.taskId,
                expectedDisplay0Package = d0FgTask?.packageName,
                strictImeInputShownCheck = true,
            )
        } else {
            null
        }
    }
    val resolvedImeInputShownAfter = latestState?.ime?.imeInputShown
        ?: restoreOutcome?.imeInputShownAfter
    val resolvedImeConnectionHealthyAfter = if (latestState?.ime != null && finalEval != null) {
        !finalEval.focusDrifted && !finalEval.imeConnectionDesynced
    } else {
        restoreOutcome?.imeConnectionHealthyAfter
    }
    val resolvedImeInputShownPreserved = HiddenApiSupport.computeImeInputShownPreserved(
        before = baselineFocusAndIme?.ime?.imeInputShown,
        after = resolvedImeInputShownAfter,
    ) ?: restoreOutcome?.imeInputShownPreserved
    val resolvedImeHealthyAfter = if (latestState?.ime != null && finalEval != null) {
        finalEval.healthy
    } else {
        restoreOutcome?.imeHealthyAfter
    }

    return VirtualDisplayLaunchResult(
        launched = true,
        displayId = displayId,
        packageName = pkg,
        activityName = act,
        keepTaskOnDestroy = keepTaskOnDestroy,
        focusMode = normalizedFocusMode,
        taskReused = false,
        taskId = launchedTaskId,
        launchApi = launchOutcome.launchApi,
        intentFlags = launchOutcome.intentFlags,
        intentFlagsHex = "0x${launchOutcome.intentFlags.toUInt().toString(16)}",
        launchBehindRequested = launchOutcome.launchBehindRequested,
        launchBehindApplied = launchOutcome.launchBehindApplied,
        launchBehindApi = launchOutcome.launchBehindApi,
        launchBehindFallback = launchOutcome.launchBehindFallback,
        launchBehindError = launchOutcome.launchBehindError,
        restoreAttempted = restoreOutcome?.attempted ?: false,
        restoreSucceeded = restoreOutcome?.restored ?: false,
        restoreDegraded = restoreOutcome?.degraded ?: false,
        restoreApi = resolvedRestoreApi,
        restoreError = restoreOutcome?.error,
        taskAppearanceConfirmed = if (restoreFocus) taskAppeared else null,
        taskAppearanceWaitMs = if (restoreFocus) waitedMs else null,
        display0TaskIdBefore = restoreOutcome?.display0TaskIdBefore ?: d0FgTask?.taskId,
        display0PackageBefore = restoreOutcome?.display0PackageBefore ?: d0FgTask?.packageName,
        focusedDisplayIdBefore = restoreOutcome?.focusedDisplayIdBefore ?: focusedDisplayBefore,
        focusedDisplayIdAfter = resolvedFocusedAfter,
        restoreAttempts = restoreOutcome?.attempts.orEmpty(),
        focusDriftDetected = driftDetectedFlag,
        imeDesyncDetected = imeDesyncDetectedFlag ?: restoreOutcome?.imeDesyncDetected,
        imeHealthyAfter = resolvedImeHealthyAfter,
        imeConnectionHealthyAfter = resolvedImeConnectionHealthyAfter,
        imeInputShownPreserved = resolvedImeInputShownPreserved,
        imeInputShownBefore = baselineFocusAndIme?.ime?.imeInputShown,
        imeInputShownAfter = resolvedImeInputShownAfter,
        display0PackageAfter = latestState?.focusedWindowPackage
            ?: runCatching { backend.getDisplay0ForegroundTask()?.packageName ?: backend.getDisplay0ForegroundPackage() }.getOrNull()
            ?: d0FgTask?.packageName,
        imeDisplayIdBefore = baselineFocusAndIme?.ime?.imeDisplayId,
        imeDisplayIdAfter = latestState?.ime?.imeDisplayId,
        imeFocusedWindowPackageBefore = baselineFocusAndIme?.ime?.imeFocusedWindowPackage,
        imeFocusedWindowPackageAfter = latestState?.ime?.imeFocusedWindowPackage,
        imeBoundToMethodBefore = baselineFocusAndIme?.ime?.imeBoundToMethod,
        imeBoundToMethodAfter = latestState?.ime?.imeBoundToMethod,
        moveTaskToFront = false,
    )
}

internal fun MuseShizukuServiceCore.hasLaunchedTaskAppeared(
    afterTasks: List<HiddenApiSupport.DisplayTaskRecord>,
    beforeTaskIds: Set<Int>,
    pkg: String,
): Boolean {
    return afterTasks.any { it.taskId !in beforeTaskIds } ||
        afterTasks.any { isSameApplicationPackage(pkg, it.packageName) }
}

internal fun MuseShizukuServiceCore.safeRestoreMainDisplayFocus(
    display0TaskId: Int?,
    display0Package: String?,
    focusedDisplayBefore: Int?,
    baselineState: HiddenApiSupport.MainDisplayFocusAndImeState? = null,
): HiddenApiSupport.FocusRestoreOutcome {
    return try {
        if (baselineState != null) {
            backend.restoreMainDisplayFocusWithBaseline(display0TaskId, display0Package, baselineState)
        } else {
            backend.restoreMainDisplayFocus(display0TaskId, display0Package)
        }
    } catch (t: Throwable) {
        HiddenApiSupport.FocusRestoreOutcome(
            attempted = true,
            restored = false,
            degraded = true,
            error = "exception:${t.javaClass.simpleName}:${t.message ?: "unknown"}",
            display0TaskIdBefore = display0TaskId,
            display0PackageBefore = display0Package,
            focusedDisplayIdBefore = focusedDisplayBefore,
        )
    }
}

internal fun MuseShizukuServiceCore.recordReusedTaskRetention(
    displayId: Int,
    taskId: Int,
    packageName: String,
    keepTaskOnDestroy: Boolean,
    actualTaskPackageName: String? = null,
) {
    val pkgKey = packageName.lowercase()
    val actualPkgKey = actualTaskPackageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() && it != pkgKey }
    synchronized(sessionLock) {
        val state = retentionStates.getOrPut(displayId) { DisplayTaskRetentionState() }
        if (keepTaskOnDestroy) {
            state.keptTaskIds.add(taskId)
            state.tempTaskIds.remove(taskId)
            state.packagePolicies[pkgKey] = true
            if (actualPkgKey != null) {
                state.packagePolicies[actualPkgKey] = true
            }
        } else {
            // 若任务已被显式标记为长任务（例如 Gemini 深度研究），后续默认 launch(keep=false) 复用唤醒时不降级丢失保留标记；
            // 调用方仍可通过 display.destroy(migrate_tasks=false) 强制不回迁。
            if (taskId !in state.keptTaskIds) {
                state.tempTaskIds.add(taskId)
                if (!state.packagePolicies.containsKey(pkgKey)) {
                    state.packagePolicies[pkgKey] = false
                }
                if (actualPkgKey != null && !state.packagePolicies.containsKey(actualPkgKey)) {
                    state.packagePolicies[actualPkgKey] = false
                }
            }
        }
    }
}

internal fun MuseShizukuServiceCore.recordLaunchedTasksRetention(
    displayId: Int,
    packageName: String,
    beforeTaskIds: Set<Int>,
    existingTasks: List<HiddenApiSupport.DisplayTaskRecord>,
    afterTasks: List<HiddenApiSupport.DisplayTaskRecord>,
    keepTaskOnDestroy: Boolean,
) {
    val pkgKey = packageName.lowercase()
    val diffTasks = afterTasks.filter { it.taskId !in beforeTaskIds }
    synchronized(sessionLock) {
        val state = retentionStates.getOrPut(displayId) { DisplayTaskRetentionState() }
        val hasActiveKeptTaskForPkg = existingTasks.any {
            isSameApplicationPackage(packageName, it.packageName) && it.taskId in state.keptTaskIds
        }
        if (keepTaskOnDestroy) {
            state.packagePolicies[pkgKey] = true
            for (t in diffTasks) {
                if (isSameApplicationPackage(packageName, t.packageName) || diffTasks.size == 1) {
                    state.keptTaskIds.add(t.taskId)
                    state.tempTaskIds.remove(t.taskId)
                }
            }
        } else {
            if (!hasActiveKeptTaskForPkg) {
                state.packagePolicies[pkgKey] = false
            }
            for (t in diffTasks) {
                if (t.taskId !in state.keptTaskIds) {
                    state.tempTaskIds.add(t.taskId)
                }
            }
        }
    }
}
