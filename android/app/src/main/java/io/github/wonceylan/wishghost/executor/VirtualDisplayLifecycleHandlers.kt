package io.github.wonceylan.wishghost.executor

import android.graphics.BitmapFactory
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HandoffTriggerDecision
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPolicy
import io.github.wonceylan.wishghost.guard.WindowGuardResult
import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.ocr.OcrImageFrame
import io.github.wonceylan.wishghost.ocr.OcrTextBlock
import io.github.wonceylan.wishghost.ocr.OnDeviceOcrEngine
import java.util.concurrent.ConcurrentHashMap
import io.github.wonceylan.wishghost.service.DisplayInputResult
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.FocusedInputMetadata
import io.github.wonceylan.wishghost.service.MainDisplayOverlayBounceOutcome
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import io.github.wonceylan.wishghost.shizuku.ImeBindingRecoveryReport
import io.github.wonceylan.wishghost.shizuku.MainDisplayFocusAndImeReport
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayDestroyTaskReport
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayLaunchResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.DEFAULT_VIRTUAL_DISPLAY_NAME
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.MAX_DISPLAY_NAME_LENGTH
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.MAX_DISPLAY_DIMENSION
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.MAX_DISPLAY_DPI
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.ACTION_DISPLAY_IME_POLICY
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.ACTION_DISPLAY_MIGRATE_TASKS
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.ACTION_DISPLAY_FOCUS_POLICY
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers.Companion.AUDIT_RESULT_DEGRADED

internal fun VirtualDisplayActionHandlers.handleCreate(params: JsonObject): ActionExecutionOutcome {
    val action = "display.create"
    val name = if (params.hasNonNull("name")) {
        val raw = params.strictStringParam("name")?.trim()
        if (raw.isNullOrEmpty() || raw.length > MAX_DISPLAY_NAME_LENGTH) {
            return invalidParams(action, "name 必须为 1..${MAX_DISPLAY_NAME_LENGTH} 字符的非空字符串")
        }
        raw
    } else {
        DEFAULT_VIRTUAL_DISPLAY_NAME
    }

    val width = parseOptionalIntInRange(
        params = params,
        key = "width",
        defaultValue = HiddenApiSupport.DEFAULT_VD_WIDTH,
        min = 1,
        max = MAX_DISPLAY_DIMENSION,
    ) ?: return invalidParams(action, "width 必须为 1..${MAX_DISPLAY_DIMENSION} 之间的整数")

    val height = parseOptionalIntInRange(
        params = params,
        key = "height",
        defaultValue = HiddenApiSupport.DEFAULT_VD_HEIGHT,
        min = 1,
        max = MAX_DISPLAY_DIMENSION,
    ) ?: return invalidParams(action, "height 必须为 1..${MAX_DISPLAY_DIMENSION} 之间的整数")

    val densityDpi = parseOptionalIntInRange(
        params = params,
        key = "density_dpi",
        defaultValue = HiddenApiSupport.DEFAULT_VD_DPI,
        min = 1,
        max = MAX_DISPLAY_DPI,
    ) ?: return invalidParams(action, "density_dpi 必须为 1..${MAX_DISPLAY_DPI} 之间的整数")

    val ownFocus = if (params.hasNonNull("own_focus")) {
        params.strictBooleanParam("own_focus")
            ?: return invalidParams(action, "own_focus 若提供则必须为布尔值")
    } else {
        true
    }

    val imePolicyMode = if (params.hasNonNull("ime_policy")) {
        val raw = params.strictStringParam("ime_policy")
            ?: return invalidParams(action, "ime_policy 若提供则必须为字符串（local 或 hide）")
        HiddenApiSupport.normalizeImePolicyMode(raw)
            ?: return invalidParams(action, "ime_policy 仅支持 local 或 hide，收到: $raw")
    } else {
        HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY_MODE
    }

    return when (val result = shizukuOps.createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus, imePolicyMode)) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result)
        is ShizukuOperationResult.Success -> {
            val createReport = result.value
            val displayId = createReport.displayId
            displayDimensions[displayId] = width to height
            onVirtualDisplayCreated(displayId)

            val imeCode = if (createReport.imePolicyApplied && !createReport.imePolicyDegraded) {
                ErrorCodes.OK
            } else {
                AUDIT_RESULT_DEGRADED
            }
            val imeAuditSummary = buildString {
                append("display.ime_policy ")
                append(if (imeCode == ErrorCodes.OK) "成功" else "降级/失败")
                append("：display_id=").append(displayId)
                append(", applied=").append(createReport.imePolicyApplied)
                append(", policy=").append(createReport.imePolicy ?: -1)
                if (!createReport.imePolicyName.isNullOrBlank()) {
                    append("(").append(createReport.imePolicyName).append(")")
                }
                if (!createReport.imePolicyRequested.isNullOrBlank()) {
                    append(", requested=").append(createReport.imePolicyRequested)
                }
                append(", degraded=").append(createReport.imePolicyDegraded)
                append(", fallback=").append(createReport.imePolicyFallbackApplied)
                if (!createReport.imePolicyApi.isNullOrBlank()) {
                    append(", api=").append(createReport.imePolicyApi)
                }
                if (!createReport.imePolicyError.isNullOrBlank()) {
                    append(", error=").append(createReport.imePolicyError)
                }
            }
            runCatching { auditLogger(ACTION_DISPLAY_IME_POLICY, imeCode, imeAuditSummary) }

            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("name", name)
                    put("width", width)
                    put("height", height)
                    put("density_dpi", densityDpi)
                    put("own_focus", createReport.ownFocus)
                    put("flags", createReport.flags)
                    if (createReport.flagsHex != null) {
                        put("flags_hex", createReport.flagsHex)
                    }
                    put(
                        "ime_policy",
                        buildJsonObject {
                            put("applied", createReport.imePolicyApplied)
                            if (createReport.imePolicy != null) {
                                put("policy", createReport.imePolicy)
                            }
                            if (createReport.imePolicyName != null) {
                                put("policy_name", createReport.imePolicyName)
                            }
                            if (createReport.imePolicyRequested != null) {
                                put("requested_policy", createReport.imePolicyRequested)
                            }
                            put("degraded", createReport.imePolicyDegraded)
                            put("fallback_applied", createReport.imePolicyFallbackApplied)
                            if (createReport.imePolicyApi != null) {
                                put("api", createReport.imePolicyApi)
                            }
                            if (createReport.imePolicyError != null) {
                                put("error", createReport.imePolicyError)
                            }
                        },
                    )
                },
                auditSummary = "display.create 成功：display_id=$displayId, ${width}x${height}@${densityDpi}, own_focus=${createReport.ownFocus}, flags=${createReport.flagsHex ?: createReport.flags}, ime_policy=${createReport.imePolicyName ?: "none"}(applied=${createReport.imePolicyApplied}, degraded=${createReport.imePolicyDegraded})",
            )
        }
    }
}

internal fun VirtualDisplayActionHandlers.handleDestroy(params: JsonObject): ActionExecutionOutcome {
    val action = "display.destroy"
    val startedAtMs = nowMsProvider()
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val migrateTasks: Boolean? = if (params.hasNonNull("migrate_tasks")) {
        params.strictBooleanParam("migrate_tasks")
            ?: return invalidParams(action, "display.destroy 参数 migrate_tasks 若提供则必须为布尔值")
    } else {
        null
    }

    return when (val result = shizukuOps.destroyVirtualDisplayWithReport(displayId, migrateTasks)) {
        is ShizukuOperationResult.Failure -> {
            if (result.code == ErrorCodes.ERR_INVALID_PARAMS) {
                displayDimensions.remove(displayId)
                snapshotRegistry.clearDisplay(displayId)
                sensitiveConfirmGate?.invalidateDisplaySession(displayId)
                ExecutorRuntimeState.clearDisplayWindow(displayId)
                onVirtualDisplayDestroyed(displayId)
            }
            shizukuFailureOutcome(action, result)
        }
        is ShizukuOperationResult.Success -> {
            val report = result.value
            displayDimensions.remove(displayId)
            snapshotRegistry.clearDisplay(displayId)
            sensitiveConfirmGate?.invalidateDisplaySession(displayId)
            ExecutorRuntimeState.clearDisplayWindow(displayId)
            onVirtualDisplayDestroyed(displayId)

            if (report.migrationAttempted || report.migrationDegraded ||
                report.destroyedTasks.isNotEmpty() || report.skippedTasks.isNotEmpty()
            ) {
                val migrateCode = if (report.migrationDegraded) AUDIT_RESULT_DEGRADED else ErrorCodes.OK
                val migrateSummary = buildString {
                    append("display.migrate_tasks ")
                    append(if (report.migrationDegraded) "降级" else "成功")
                    append("：display_id=").append(displayId)
                    append(", policy=").append(report.migratePolicy)
                    append(", migrated=").append(report.migratedTaskIds.size)
                    append(", destroyed=").append(report.destroyedTasks.size)
                    append(", skipped=").append(report.skippedTasks.size)
                    append(", failed=").append(report.failedTaskIds.size)
                    if (report.migrationApi != null) {
                        append(", api=").append(report.migrationApi)
                    }
                    append(", d0_fg_restored=").append(report.display0ForegroundRestored)
                    if (report.display0ForegroundVerified != null) {
                        append(", d0_fg_verified=").append(report.display0ForegroundVerified)
                    }
                    if (!report.migrationError.isNullOrBlank()) {
                        append(", reason=").append(report.migrationError)
                    }
                }
                runCatching { auditLogger(ACTION_DISPLAY_MIGRATE_TASKS, migrateCode, migrateSummary) }
            }

            val finishedAtMs = nowMsProvider()
            val durationMs = (finishedAtMs - startedAtMs).coerceAtLeast(0L)
            val resolvedDisplay0Pkg = report.display0PackageAfter ?: report.display0PackageBefore
            val resolvedImeDisplayId = report.imeDisplayIdAfter ?: report.imeDisplayIdBefore
            val resolvedImeWindowPkg = report.imeFocusedWindowPackageAfter ?: report.imeFocusedWindowPackageBefore
            val resolvedImeBound = report.imeBoundToMethodAfter ?: report.imeBoundToMethodBefore
            val resolvedImeShown = report.imeInputShownAfter ?: report.imeInputShownBefore
            val obsAuditSuffix = buildFocusImeAuditSuffix(
                durationMs = durationMs,
                startedAtMs = startedAtMs,
                finishedAtMs = finishedAtMs,
                focusedDisplayBefore = report.focusedDisplayIdBefore,
                focusedDisplayAfter = report.focusedDisplayIdAfter,
                display0Package = resolvedDisplay0Pkg,
                imeDisplayId = resolvedImeDisplayId,
                imeFocusedWindowPackage = resolvedImeWindowPkg,
                imeBoundToMethod = resolvedImeBound,
                imeInputShown = resolvedImeShown,
            )

            val destroyAuditSummary = when {
                report.migrationDegraded ->
                    "display.destroy 成功（任务回迁降级）：display_id=$displayId, policy=${report.migratePolicy}, migrated=${report.migratedTaskIds.size}, destroyed=${report.destroyedTasks.size}, skipped=${report.skippedTasks.size}, failed=${report.failedTaskIds.size}, reason=${report.migrationError ?: "unknown"}$obsAuditSuffix"
                report.migrationAttempted ->
                    "display.destroy 成功：display_id=$displayId, policy=${report.migratePolicy}, migrated=${report.migratedTaskIds.size}, destroyed=${report.destroyedTasks.size}, skipped=${report.skippedTasks.size}, failed=0, api=${report.migrationApi ?: "unknown"}, d0_fg_restored=${report.display0ForegroundRestored}$obsAuditSuffix"
                else ->
                    "display.destroy 成功：display_id=$displayId, policy=${report.migratePolicy}, migrated=0, destroyed=${report.destroyedTasks.size}, skipped=${report.skippedTasks.size}, d0_fg_restored=${report.display0ForegroundRestored}$obsAuditSuffix"
            }

            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("destroyed", true)
                    put("started_at_ms", startedAtMs)
                    put("finished_at_ms", finishedAtMs)
                    put("duration_ms", durationMs)
                    put("migrate_policy", report.migratePolicy)
                    put("migration_attempted", report.migrationAttempted)
                    put("migrated_task_count", report.migratedTaskIds.size)
                    put("destroyed_task_count", report.destroyedTasks.size)
                    put("skipped_task_count", report.skippedTasks.size)
                    put("failed_task_count", report.failedTaskIds.size)
                    put(
                        "migrated_task_ids",
                        buildJsonArray { report.migratedTaskIds.forEach { add(JsonPrimitive(it)) } },
                    )
                    if (report.failedTaskIds.isNotEmpty()) {
                        put(
                            "failed_task_ids",
                            buildJsonArray { report.failedTaskIds.forEach { add(JsonPrimitive(it)) } },
                        )
                    }
                    put(
                        "migrated_tasks",
                        buildJsonArray { report.migratedTasks.forEach { add(destroyTaskReportToJson(it)) } },
                    )
                    put(
                        "destroyed_tasks",
                        buildJsonArray { report.destroyedTasks.forEach { add(destroyTaskReportToJson(it)) } },
                    )
                    put(
                        "skipped_tasks",
                        buildJsonArray { report.skippedTasks.forEach { add(destroyTaskReportToJson(it)) } },
                    )
                    put("migration_degraded", report.migrationDegraded)
                    if (report.migrationApi != null) {
                        put("migration_api", report.migrationApi)
                    }
                    if (report.migrationError != null) {
                        put("migration_error", report.migrationError)
                    }
                    put("display0_foreground_restored", report.display0ForegroundRestored)
                    if (report.display0ForegroundVerified != null) {
                        put("display0_foreground_verified", report.display0ForegroundVerified)
                    }
                    if (report.display0ForegroundTargetTaskId != null) {
                        put("display0_foreground_target_task_id", report.display0ForegroundTargetTaskId)
                    }
                    if (report.display0ForegroundActualTaskId != null) {
                        put("display0_foreground_actual_task_id", report.display0ForegroundActualTaskId)
                    }
                    put("display0_focus_restored", report.display0FocusRestored)
                    put("display0_focus_recheck_drifted", report.display0FocusRecheckDrifted)
                    if (report.focusedDisplayIdBefore != null) {
                        put("focused_display_id_before", report.focusedDisplayIdBefore)
                    }
                    if (report.focusedDisplayIdAfter != null) {
                        put("focused_display_id_after", report.focusedDisplayIdAfter)
                    }
                    if (report.display0PackageBefore != null) {
                        put("display0_package_before", report.display0PackageBefore)
                    }
                    if (report.display0PackageAfter != null) {
                        put("display0_package_after", report.display0PackageAfter)
                    }
                    if (resolvedDisplay0Pkg != null) {
                        put("display0_package", resolvedDisplay0Pkg)
                    }
                    if (report.imeDisplayIdBefore != null) {
                        put("ime_display_id_before", report.imeDisplayIdBefore)
                    }
                    if (report.imeDisplayIdAfter != null) {
                        put("ime_display_id_after", report.imeDisplayIdAfter)
                    }
                    if (resolvedImeDisplayId != null) {
                        put("ime_display_id", resolvedImeDisplayId)
                    }
                    if (report.imeFocusedWindowPackageBefore != null) {
                        put("ime_focused_window_package_before", report.imeFocusedWindowPackageBefore)
                    }
                    if (report.imeFocusedWindowPackageAfter != null) {
                        put("ime_focused_window_package_after", report.imeFocusedWindowPackageAfter)
                    }
                    if (resolvedImeWindowPkg != null) {
                        put("ime_focused_window_package", resolvedImeWindowPkg)
                    }
                    if (report.imeBoundToMethodBefore != null) {
                        put("ime_bound_to_method_before", report.imeBoundToMethodBefore)
                    }
                    if (report.imeBoundToMethodAfter != null) {
                        put("ime_bound_to_method_after", report.imeBoundToMethodAfter)
                    }
                    if (resolvedImeBound != null) {
                        put("ime_bound_to_method", resolvedImeBound)
                    }
                    if (report.imeInputShownBefore != null) {
                        put("ime_input_shown_before", report.imeInputShownBefore)
                    }
                    if (report.imeInputShownAfter != null) {
                        put("ime_input_shown_after", report.imeInputShownAfter)
                    }
                    if (resolvedImeShown != null) {
                        put("ime_input_shown", resolvedImeShown)
                    }
                },
                auditSummary = destroyAuditSummary,
            )
        }
    }
}

internal fun VirtualDisplayActionHandlers.destroyTaskReportToJson(item: VirtualDisplayDestroyTaskReport): JsonObject = buildJsonObject {
    put("task_id", item.taskId)
    put("package_name", item.packageName)
    if (item.activityName != null) {
        put("activity_name", item.activityName)
    }
    put("action", item.action)
    put("reason", item.reason)
    put("kept_on_destroy", item.keptOnDestroy)
    if (item.removeAttempted) {
        put("remove_attempted", true)
        if (item.removeSucceeded != null) {
            put("remove_succeeded", item.removeSucceeded)
        }
        if (item.removeApi != null) {
            put("remove_api", item.removeApi)
        }
        if (item.removeError != null) {
            put("remove_error", item.removeError)
        }
    }
}

internal fun VirtualDisplayActionHandlers.handleLaunch(params: JsonObject): ActionExecutionOutcome {
    val action = "display.launch"
    val startedAtMs = nowMsProvider()
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val packageName = params.strictStringParam("package_name")?.trim().orEmpty()
    if (packageName.isEmpty()) {
        return invalidParams(action, "display.launch 缺少有效的 package_name 字符串参数")
    }

    val activityName = if (params.hasNonNull("activity_name")) {
        val raw = params.strictStringParam("activity_name")?.trim()
        if (raw.isNullOrEmpty()) {
            return invalidParams(action, "activity_name 若提供则必须为非空字符串")
        }
        raw
    } else {
        null
    }

    // 默认 false：将新打开的应用任务视为临时任务，display.destroy 时不回迁主屏（随 release/removeTask 销毁）；
    // Gemini 深度研究等长任务调用方应显式传 keep_task_on_destroy=true 以便销毁虚拟屏时保留并回迁主屏后台。
    val keepTaskOnDestroy = if (params.hasNonNull("keep_task_on_destroy")) {
        params.strictBooleanParam("keep_task_on_destroy")
            ?: return invalidParams(action, "keep_task_on_destroy 若提供则必须为布尔值")
    } else {
        false
    }

    val focusMode = if (params.hasNonNull("focus_mode")) {
        val raw = params.strictStringParam("focus_mode")
            ?: return invalidParams(action, "focus_mode 若提供则必须为字符串")
        MuseShizukuServiceCore.normalizeFocusMode(raw)
            ?: return invalidParams(
                action,
                "focus_mode 非法: $raw（允许值: ${MuseShizukuServiceCore.SUPPORTED_FOCUS_MODES.joinToString("/")}）",
            )
    } else {
        MuseShizukuServiceCore.DEFAULT_FOCUS_MODE
    }

    if (OperationSafetyGuard.isPackageBlocked(packageName)) {
        return blockedOutcome(
            action = action,
            code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
            reason = "目标应用命中本地安全黑名单，拒绝在虚拟屏启动: $packageName",
            displayId = displayId,
        )
    }

    if (activityName != null && SecurityBlacklist.isSensitiveActivity(packageName, activityName)) {
        return blockedOutcome(
            action = action,
            code = ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
            reason = "目标启动入口命中敏感 Activity 熔断规则，拒绝在虚拟屏启动",
            displayId = displayId,
        )
    }

    return when (
        val result = shizukuOps.launchAppOnDisplayWithReport(
            packageName = packageName,
            activityName = activityName,
            displayId = displayId,
            keepTaskOnDestroy = keepTaskOnDestroy,
            focusMode = focusMode,
        )
    ) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result)
        is ShizukuOperationResult.Success -> {
            val report = result.value
            if (report.focusMode != MuseShizukuServiceCore.FOCUS_MODE_DEFAULT) {
                val degraded = report.restoreDegraded || report.launchBehindFallback
                val focusAuditCode = if (degraded) AUDIT_RESULT_DEGRADED else ErrorCodes.OK
                val focusAuditSummary = buildString {
                    append("display.focus_policy ")
                    append(if (degraded) "降级" else "成功")
                    append("：display_id=").append(displayId)
                    append(", pkg=").append(packageName)
                    append(", mode=").append(report.focusMode)
                    append(", reused=").append(report.taskReused)
                    if (report.launchBehindRequested) {
                        append(", behind_applied=").append(report.launchBehindApplied)
                        if (report.launchBehindFallback) {
                            append(", behind_fallback=true")
                        }
                    }
                    if (report.restoreAttempted) {
                        append(", restore_ok=").append(report.restoreSucceeded)
                        if (report.restoreApi != null) {
                            append(", restore_api=").append(report.restoreApi)
                        }
                        if (report.restoreError != null) {
                            append(", restore_err=").append(report.restoreError)
                        }
                    }
                }
                runCatching { auditLogger(ACTION_DISPLAY_FOCUS_POLICY, focusAuditCode, focusAuditSummary) }
            }
            val finishedAtMs = nowMsProvider()
            val switchAppBounce = evaluateAndRunSwitchAppBounceAfterLaunch(
                displayId = displayId,
                packageName = packageName,
                report = report,
            )
            val finalFinishedAtMs = nowMsProvider().coerceAtLeast(finishedAtMs)
            val durationMs = (finalFinishedAtMs - startedAtMs).coerceAtLeast(0L)
            val resolvedDisplay0Pkg = report.display0PackageAfter ?: report.display0PackageBefore
            val resolvedImeDisplayId = report.imeDisplayIdAfter ?: report.imeDisplayIdBefore
            val resolvedImeWindowPkg = report.imeFocusedWindowPackageAfter ?: report.imeFocusedWindowPackageBefore
            val resolvedImeBound = report.imeBoundToMethodAfter ?: report.imeBoundToMethodBefore
            val resolvedImeShown = switchAppBounce.imeInputShownAfter
                ?: report.imeInputShownAfter
                ?: report.imeInputShownBefore
            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("package_name", packageName)
                    if (activityName != null) {
                        put("activity_name", activityName)
                    }
                    put("keep_task_on_destroy", keepTaskOnDestroy)
                    put("focus_mode", report.focusMode)
                    put("started_at_ms", startedAtMs)
                    put("finished_at_ms", finalFinishedAtMs)
                    put("duration_ms", durationMs)
                    if (report.launchApi != null) {
                        put("launch_api", report.launchApi)
                    }
                    put("task_reused", report.taskReused)
                    if (report.focusedDisplayIdBefore != null) {
                        put("focused_display_id_before", report.focusedDisplayIdBefore)
                    }
                    if (report.focusedDisplayIdAfter != null) {
                        put("focused_display_id_after", report.focusedDisplayIdAfter)
                    }
                    if (resolvedDisplay0Pkg != null) {
                        put("display0_package", resolvedDisplay0Pkg)
                    }
                    if (resolvedImeDisplayId != null) {
                        put("ime_display_id", resolvedImeDisplayId)
                    }
                    if (resolvedImeWindowPkg != null) {
                        put("ime_focused_window_package", resolvedImeWindowPkg)
                    }
                    if (resolvedImeBound != null) {
                        put("ime_bound_to_method", resolvedImeBound)
                    }
                    if (resolvedImeShown != null) {
                        put("ime_input_shown", resolvedImeShown)
                    }
                    put("switch_app_bounce_triggered", switchAppBounce.triggered)
                    put("switch_app_bounce_reason", switchAppBounce.reason)
                    if (switchAppBounce.skipReason != null) {
                        put("switch_app_bounce_skip_reason", switchAppBounce.skipReason)
                    }
                    put("switch_app_bounce_delay_ms", switchAppBounce.delayMs)
                    if (switchAppBounce.succeeded != null) {
                        put("switch_app_bounce_succeeded", switchAppBounce.succeeded)
                    }
                    put("focus", launchReportToJson(report))
                    put("switch_app_bounce", switchAppBounce.toJsonObject())
                },
                auditSummary = buildLaunchAuditSummary(
                    displayId = displayId,
                    packageName = packageName,
                    keepTaskOnDestroy = keepTaskOnDestroy,
                    report = report,
                    switchAppBounce = switchAppBounce,
                    startedAtMs = startedAtMs,
                    finishedAtMs = finalFinishedAtMs,
                    durationMs = durationMs,
                ),
            )
        }
    }
}

internal fun VirtualDisplayActionHandlers.launchReportToJson(report: VirtualDisplayLaunchResult): JsonObject = buildJsonObject {
    put("mode", report.focusMode)
    put("task_reused", report.taskReused)
    if (report.taskId != null) {
        put("task_id", report.taskId)
    }
    if (report.launchApi != null) {
        put("launch_api", report.launchApi)
    }
    if (report.intentFlags != null) {
        put("intent_flags", report.intentFlags)
    }
    if (report.intentFlagsHex != null) {
        put("intent_flags_hex", report.intentFlagsHex)
    }
    put("launch_behind_requested", report.launchBehindRequested)
    put("launch_behind_applied", report.launchBehindApplied)
    if (report.launchBehindApi != null) {
        put("launch_behind_api", report.launchBehindApi)
    }
    put("launch_behind_fallback", report.launchBehindFallback)
    if (report.launchBehindError != null) {
        put("launch_behind_error", report.launchBehindError)
    }
    put("restore_attempted", report.restoreAttempted)
    put("restore_succeeded", report.restoreSucceeded)
    put("restore_degraded", report.restoreDegraded)
    if (report.restoreApi != null) {
        put("restore_api", report.restoreApi)
    }
    if (report.restoreError != null) {
        put("restore_error", report.restoreError)
    }
    if (report.taskAppearanceConfirmed != null) {
        put("task_appearance_confirmed", report.taskAppearanceConfirmed)
    }
    if (report.taskAppearanceWaitMs != null) {
        put("task_appearance_wait_ms", report.taskAppearanceWaitMs)
    }
    if (report.display0TaskIdBefore != null) {
        put("display0_task_id_before", report.display0TaskIdBefore)
    }
    if (report.display0PackageBefore != null) {
        put("display0_package_before", report.display0PackageBefore)
    }
    if (report.display0PackageAfter != null) {
        put("display0_package_after", report.display0PackageAfter)
    }
    if (report.focusedDisplayIdBefore != null) {
        put("focused_display_id_before", report.focusedDisplayIdBefore)
    }
    if (report.focusedDisplayIdAfter != null) {
        put("focused_display_id_after", report.focusedDisplayIdAfter)
    }
    if (report.imeDisplayIdBefore != null) {
        put("ime_display_id_before", report.imeDisplayIdBefore)
    }
    if (report.imeDisplayIdAfter != null) {
        put("ime_display_id_after", report.imeDisplayIdAfter)
    }
    if (report.imeFocusedWindowPackageBefore != null) {
        put("ime_focused_window_package_before", report.imeFocusedWindowPackageBefore)
    }
    if (report.imeFocusedWindowPackageAfter != null) {
        put("ime_focused_window_package_after", report.imeFocusedWindowPackageAfter)
    }
    if (report.imeBoundToMethodBefore != null) {
        put("ime_bound_to_method_before", report.imeBoundToMethodBefore)
    }
    if (report.imeBoundToMethodAfter != null) {
        put("ime_bound_to_method_after", report.imeBoundToMethodAfter)
    }
    if (report.focusDriftDetected != null) {
        put("focus_drift_detected", report.focusDriftDetected)
    }
    if (report.imeDesyncDetected != null) {
        put("ime_desync_detected", report.imeDesyncDetected)
    }
    if (report.imeHealthyAfter != null) {
        put("ime_healthy_after", report.imeHealthyAfter)
    }
    if (report.imeConnectionHealthyAfter != null) {
        put("ime_connection_healthy_after", report.imeConnectionHealthyAfter)
    }
    if (report.imeInputShownPreserved != null) {
        put("ime_input_shown_preserved", report.imeInputShownPreserved)
    }
    if (report.imeInputShownBefore != null) {
        put("ime_input_shown_before", report.imeInputShownBefore)
    }
    if (report.imeInputShownAfter != null) {
        put("ime_input_shown_after", report.imeInputShownAfter)
    }
    if (report.moveTaskToFront != null) {
        put("move_task_to_front", report.moveTaskToFront)
    }
    put(
        "restore_attempts",
        buildJsonArray {
            report.restoreAttempts.forEach { attempt ->
                add(
                    buildJsonObject {
                        put("api", attempt.api)
                        put("ok", attempt.ok)
                        put("skipped", attempt.skipped)
                        if (attempt.error != null) {
                            put("error", attempt.error)
                        }
                        if (attempt.focusedDisplayIdAfter != null) {
                            put("focused_display_id_after", attempt.focusedDisplayIdAfter)
                        }
                    },
                )
            }
        },
    )
}

internal fun VirtualDisplayActionHandlers.buildLaunchAuditSummary(
    displayId: Int,
    packageName: String,
    keepTaskOnDestroy: Boolean,
    report: VirtualDisplayLaunchResult,
    switchAppBounce: SwitchAppBounceReport? = null,
    startedAtMs: Long? = null,
    finishedAtMs: Long? = null,
    durationMs: Long? = null,
): String = buildString {
    append("display.launch 成功：display_id=").append(displayId)
    append(", pkg=").append(packageName)
    append(", keep_task_on_destroy=").append(keepTaskOnDestroy)
    append(", focus_mode=").append(report.focusMode)
    if (report.launchApi != null) {
        append(", launch_api=").append(report.launchApi)
    }
    if (report.taskReused) {
        append(", reused=true")
    }
    if (report.launchBehindRequested) {
        append(", launch_behind=").append(report.launchBehindApplied)
        if (report.launchBehindFallback) {
            append("(fallback)")
        }
    }
    if (report.restoreAttempted) {
        append(", restore_ok=").append(report.restoreSucceeded)
        if (report.restoreApi != null) {
            append(", restore_api=").append(report.restoreApi)
        }
    } else if (report.restoreApi != null) {
        append(", restore_api=").append(report.restoreApi)
    }
    if (report.focusDriftDetected != null) {
        append(", focus_drift=").append(report.focusDriftDetected)
    }
    if (report.imeDesyncDetected != null) {
        append(", ime_desync=").append(report.imeDesyncDetected)
    }
    if (switchAppBounce != null && switchAppBounce.moveTaskToFront) {
        append(", switch_bounce_triggered=").append(switchAppBounce.triggered)
        append(", switch_bounce_reason=").append(switchAppBounce.reason)
        append(", switch_bounce_delay_ms=").append(switchAppBounce.delayMs)
        if (switchAppBounce.succeeded != null) {
            append(", switch_bounce_succeeded=").append(switchAppBounce.succeeded)
        }
    }
    append(
        buildFocusImeAuditSuffix(
            durationMs = durationMs,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs,
            focusedDisplayBefore = report.focusedDisplayIdBefore,
            focusedDisplayAfter = report.focusedDisplayIdAfter,
            display0Package = report.display0PackageAfter ?: report.display0PackageBefore,
            imeDisplayId = report.imeDisplayIdAfter ?: report.imeDisplayIdBefore,
            imeFocusedWindowPackage = report.imeFocusedWindowPackageAfter ?: report.imeFocusedWindowPackageBefore,
            imeBoundToMethod = report.imeBoundToMethodAfter ?: report.imeBoundToMethodBefore,
            imeInputShown = switchAppBounce?.imeInputShownAfter ?: report.imeInputShownAfter ?: report.imeInputShownBefore,
        ),
    )
}

internal fun VirtualDisplayActionHandlers.handleTasks(params: JsonObject): ActionExecutionOutcome {
    val action = "display.tasks"
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    return when (val result = shizukuOps.listDisplayTasks(displayId)) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result)
        is ShizukuOperationResult.Success -> {
            val payload = result.value
            val data = buildJsonObject {
                put("display_id", payload.displayId)
                put("task_count", payload.taskCount)
                put("redacted_count", payload.redactedCount)
                put(
                    "tasks",
                    buildJsonArray {
                        payload.tasks.forEach { task ->
                            add(
                                buildJsonObject {
                                    put("task_id", task.taskId)
                                    put("package_name", task.packageName)
                                    if (task.activityName != null) {
                                        put("activity_name", task.activityName)
                                    }
                                    put("is_foreground", task.isForeground)
                                    if (task.redacted) {
                                        put("redacted", true)
                                    }
                                },
                            )
                        }
                    },
                )
            }
            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                redactedCount = payload.redactedCount,
                data = data,
                auditSummary = "display.tasks 成功：display_id=${payload.displayId}, count=${payload.taskCount}, redacted=${payload.redactedCount}",
            )
        }
    }
}

internal fun VirtualDisplayActionHandlers.handleSwitch(params: JsonObject): ActionExecutionOutcome {
    val action = "display.switch"
    val displayId = parseRequiredVirtualDisplayId(action, params)
        ?: return invalidDisplayIdOutcome(action, params)

    val taskId = if (params.hasNonNull("task_id")) {
        val parsed = params.strictIntParam("task_id")
        if (parsed == null || parsed <= 0) {
            return invalidParams(action, "display.switch 参数 task_id 必须为正整数")
        }
        parsed
    } else {
        null
    }

    val packageName = if (params.hasNonNull("package_name")) {
        val raw = params.strictStringParam("package_name")?.trim()
        if (raw.isNullOrEmpty()) {
            return invalidParams(action, "display.switch 参数 package_name 若提供则必须为非空字符串")
        }
        raw
    } else {
        null
    }

    if (taskId == null && packageName == null) {
        return invalidParams(action, "display.switch 需要提供有效的 task_id 或 package_name")
    }

    if (packageName != null && OperationSafetyGuard.isPackageBlocked(packageName)) {
        return blockedOutcome(
            action = action,
            code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
            reason = "目标应用命中本地安全黑名单，拒绝切换至虚拟屏前台: $packageName",
            displayId = displayId,
        )
    }

    return when (val result = shizukuOps.switchTaskOnDisplay(displayId, taskId, packageName)) {
        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result)
        is ShizukuOperationResult.Success -> {
            val switched = result.value
            ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", switched.displayId)
                    put("task_id", switched.taskId)
                    put("package_name", switched.packageName)
                    if (switched.activityName != null) {
                        put("activity_name", switched.activityName)
                    }
                    put("switched", switched.switched)
                },
                auditSummary = "display.switch 成功：display_id=${switched.displayId}, task_id=${switched.taskId}, pkg=${switched.packageName}",
            )
        }
    }
}
