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
import io.github.wonceylan.wishghost.service.FocusedInputMetadata
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import io.github.wonceylan.wishghost.shizuku.MuseShizukuServiceCore
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuVirtualDisplayOperations
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayDestroyTaskReport
import io.github.wonceylan.wishghost.shizuku.VirtualDisplayLaunchResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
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

/**
 * 第三阶段虚拟屏动作执行器接口（与 Shizuku / 无障碍框架解耦，便于 JVM 单元测试）。
 */
interface VirtualDisplayActionExecutor {
    fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome
}

/**
 * 第三阶段虚拟屏协议动作处理器：
 * - display.create / display.destroy / display.launch / display.tap / display.long_press /
 *   display.swipe / display.key / display.capture：对接 ShizukuManager；
 * - display.tap 支持坐标 (x, y) 或 text / view_id 在虚拟屏界面树定位中心坐标后注入点按（敏感词拒绝）；
 * - display.input：通过无障碍在指定虚拟屏查找聚焦/可编辑节点执行 ACTION_SET_TEXT 填字（密码框拒绝，审计只记长度）；
 * - display.tree：按 displayId 通过无障碍服务 getWindowsOnAllDisplays 读取界面树，
 *   复用 UiTreeExtractor 脱敏与序列化格式。
 *
 * 强制校验：一键停用检查、严格参数校验、黑名单/敏感 Activity 熔断、审计摘要脱敏（截图仅记字节数、输入仅记长度）。
 */
class VirtualDisplayActionHandlers(
    private val shizukuOps: ShizukuVirtualDisplayOperations = ShizukuManager,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
    private val displayTreeProvider: (displayId: Int, maxNodes: Int) -> UiTreeCaptureResult = { displayId, maxNodes ->
        val service = ExecutorRuntimeState.currentAccessibilityService()
        if (service == null) {
            UiTreeCaptureResult.Blocked(
                errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法读取虚拟屏界面树",
            )
        } else {
            service.captureDisplayWindowTree(displayId = displayId, maxNodes = maxNodes)
        }
    },
    private val displayWindowGuardProvider: (displayId: Int) -> WindowGuardResult = { displayId ->
        ExecutorRuntimeState.currentAccessibilityService()?.inspectDisplayWindow(displayId)
            ?: WindowGuardResult.Allowed
    },
    private val displayInputProvider: (displayId: Int, text: String) -> DisplayInputResult = { displayId, text ->
        val service = ExecutorRuntimeState.currentAccessibilityService()
        if (service == null) {
            DisplayInputResult.Failure(
                errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                message = "无障碍服务未开启或尚未绑定，无法在虚拟屏执行文本输入",
            )
        } else {
            service.performDisplayInput(displayId = displayId, text = text)
        }
    },
    private val onVirtualDisplayCreated: (Int) -> Unit = {},
    private val onVirtualDisplayDestroyed: (Int) -> Unit = {},
    private val snapshotRegistry: UiSnapshotRegistry = ExecutorRuntimeState.uiSnapshotRegistry,
    private val sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    private val passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
    private val displayInputMetaProvider: (displayId: Int) -> FocusedInputMetadata? = { displayId ->
        ExecutorRuntimeState.currentAccessibilityService()?.inspectDisplayTargetInputNode(displayId)
    },
    private val ocrEngine: OnDeviceOcrEngine? = null,
    private val displayFrameProvider: ((displayId: Int, displayWidth: Int, displayHeight: Int) -> OcrImageFrame?)? = null,
    private val auditLogger: (action: String, resultCode: String, summary: String) -> Unit = { _, _, _ -> },
) : VirtualDisplayActionExecutor {

    private val displayDimensions = ConcurrentHashMap<Int, Pair<Int, Int>>()

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    override fun executeVirtualDisplayAction(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行虚拟屏动作",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        return when (action) {
            "display.create" -> handleCreate(params)
            "display.destroy" -> handleDestroy(params)
            "display.launch" -> handleLaunch(params)
            "display.tasks" -> handleTasks(params)
            "display.switch" -> handleSwitch(params)
            "display.tap" -> handleTap(params)
            "display.tap_text_ocr" -> handleTapTextOcr(action = "display.tap_text_ocr", params = params)
            "display.long_press" -> handleLongPress(params)
            "display.swipe" -> handleSwipe(params)
            "display.input" -> handleInput(params)
            "display.key" -> handleKey(params)
            "display.capture" -> handleCapture(params)
            "display.tree" -> handleTree(params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的虚拟屏动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    private fun handleCreate(params: JsonObject): ActionExecutionOutcome {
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

        return when (val result = shizukuOps.createVirtualDisplayWithReport(name, width, height, densityDpi, ownFocus)) {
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

    private fun handleDestroy(params: JsonObject): ActionExecutionOutcome {
        val action = "display.destroy"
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
                    onVirtualDisplayDestroyed(displayId)
                }
                shizukuFailureOutcome(action, result)
            }
            is ShizukuOperationResult.Success -> {
                val report = result.value
                displayDimensions.remove(displayId)
                snapshotRegistry.clearDisplay(displayId)
                sensitiveConfirmGate?.invalidateDisplaySession(displayId)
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

                val destroyAuditSummary = when {
                    report.migrationDegraded ->
                        "display.destroy 成功（任务回迁降级）：display_id=$displayId, policy=${report.migratePolicy}, migrated=${report.migratedTaskIds.size}, destroyed=${report.destroyedTasks.size}, skipped=${report.skippedTasks.size}, failed=${report.failedTaskIds.size}, reason=${report.migrationError ?: "unknown"}"
                    report.migrationAttempted ->
                        "display.destroy 成功：display_id=$displayId, policy=${report.migratePolicy}, migrated=${report.migratedTaskIds.size}, destroyed=${report.destroyedTasks.size}, skipped=${report.skippedTasks.size}, failed=0, api=${report.migrationApi ?: "unknown"}, d0_fg_restored=${report.display0ForegroundRestored}"
                    else ->
                        "display.destroy 成功：display_id=$displayId, policy=${report.migratePolicy}, migrated=0, destroyed=${report.destroyedTasks.size}, skipped=${report.skippedTasks.size}"
                }

                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = buildJsonObject {
                        put("display_id", displayId)
                        put("destroyed", true)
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
                    },
                    auditSummary = destroyAuditSummary,
                )
            }
        }
    }

    private fun destroyTaskReportToJson(item: VirtualDisplayDestroyTaskReport): JsonObject = buildJsonObject {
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

    private fun handleLaunch(params: JsonObject): ActionExecutionOutcome {
        val action = "display.launch"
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
                        put("focus", launchReportToJson(report))
                    },
                    auditSummary = buildLaunchAuditSummary(displayId, packageName, keepTaskOnDestroy, report),
                )
            }
        }
    }

    private fun launchReportToJson(report: VirtualDisplayLaunchResult): JsonObject = buildJsonObject {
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
        if (report.focusedDisplayIdBefore != null) {
            put("focused_display_id_before", report.focusedDisplayIdBefore)
        }
        if (report.focusedDisplayIdAfter != null) {
            put("focused_display_id_after", report.focusedDisplayIdAfter)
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

    private fun buildLaunchAuditSummary(
        displayId: Int,
        packageName: String,
        keepTaskOnDestroy: Boolean,
        report: VirtualDisplayLaunchResult,
    ): String = buildString {
        append("display.launch 成功：display_id=").append(displayId)
        append(", pkg=").append(packageName)
        append(", keep_task_on_destroy=").append(keepTaskOnDestroy)
        append(", focus_mode=").append(report.focusMode)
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
        }
    }

    private fun handleTasks(params: JsonObject): ActionExecutionOutcome {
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

    private fun handleSwitch(params: JsonObject): ActionExecutionOutcome {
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

    private fun handleTap(params: JsonObject): ActionExecutionOutcome {
        val action = "display.tap"
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)

        val hasX = params.hasNonNull("x")
        val hasY = params.hasNonNull("y")
        val x = params.strictFloatParam("x")
        val y = params.strictFloatParam("y")
        if (hasX || hasY) {
            if (x == null || y == null || !x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
                return invalidParams(action, "display.tap 坐标参数 x, y 必须为非负有限数值")
            }
        }

        if (params.hasNonNull("ref") && params.strictStringParam("ref") == null) {
            return invalidParams(action, "display.tap 参数 ref 必须为字符串")
        }
        if (params.hasNonNull("fingerprint") && params.strictStringParam("fingerprint") == null) {
            return invalidParams(action, "display.tap 参数 fingerprint 必须为字符串")
        }
        if (params.hasNonNull("expected_fingerprint") && params.strictStringParam("expected_fingerprint") == null) {
            return invalidParams(action, "display.tap 参数 expected_fingerprint 必须为字符串")
        }
        if (params.hasNonNull("text") && params.strictStringParam("text") == null) {
            return invalidParams(action, "display.tap 参数 text 必须为字符串")
        }
        if (params.hasNonNull("view_id") && params.strictStringParam("view_id") == null) {
            return invalidParams(action, "display.tap 参数 view_id 必须为字符串")
        }

        val refQuery = params.strictStringParam("ref")?.trim()
        val fpQuery = (params.strictStringParam("fingerprint") ?: params.strictStringParam("expected_fingerprint"))?.trim()
        val textQuery = params.strictStringParam("text")?.trim()
        val viewIdQuery = params.strictStringParam("view_id")?.trim()

        if (params.hasNonNull("source")) {
            val sourceRaw = params.strictStringParam("source")?.trim()?.lowercase()
            if (sourceRaw == null || (sourceRaw != OcrTextBlock.SOURCE_OCR && sourceRaw != "a11y")) {
                return invalidParams(action, "display.tap 参数 source 仅支持 'ocr' 或 'a11y'")
            }
            if (sourceRaw == OcrTextBlock.SOURCE_OCR) {
                return handleTapTextOcr(action = action, params = params)
            }
        }

        if (!textQuery.isNullOrEmpty() && OperationSafetyGuard.containsSensitiveNodeKeyword(textQuery)) {
            return blockedSensitiveNodeOutcome(
                action = action,
                displayId = displayId,
                reason = "目标文本命中敏感操作关键词，拒绝执行 display.tap",
            )
        }
        if (!viewIdQuery.isNullOrEmpty() && OperationSafetyGuard.isSensitiveTargetNode(viewIdResourceName = viewIdQuery)) {
            return blockedSensitiveNodeOutcome(
                action = action,
                displayId = displayId,
                reason = "目标 view_id 命中敏感节点保护规则，拒绝执行 display.tap",
            )
        }

        checkDisplayWindowGuard(action, displayId)?.let { return it }

        if (x != null && y != null) {
            // 虚拟屏坐标点按兜底检查：若虚拟屏界面树可用，按坐标命中节点执行硬拒绝与主屏敏感词弹窗确认
            var confirmedByUser = false
            var confirmAuditSuffix = ""
            val treeCapture = runCatching {
                displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES)
            }.getOrNull()
            if (treeCapture is UiTreeCaptureResult.Success) {
                val hitNode = SensitiveConfirmationPolicy.findDeepestNodeAt(treeCapture.payload.nodes, x, y)
                if (hitNode != null) {
                    if (passwordHandoffCoordinator != null) {
                        when (
                            val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                                foregroundPackage = treeCapture.payload.packageName,
                                foregroundClassName = treeCapture.payload.activityClassName,
                                nodePackageName = treeCapture.payload.packageName,
                                isPassword = hitNode.password,
                                isEditable = hitNode.editable,
                                className = hitNode.className,
                                viewIdResourceName = hitNode.viewId,
                                labelText = hitNode.text,
                                contentDescription = hitNode.contentDescription,
                            )
                        ) {
                            is HandoffTriggerDecision.HardDeny -> {
                                return blockedOutcome(
                                    action = action,
                                    code = handoffDecision.code,
                                    reason = handoffDecision.reason,
                                    displayId = displayId,
                                )
                            }
                            is HandoffTriggerDecision.TriggerHandoff -> {
                                val outcome = passwordHandoffCoordinator.performHandoff(
                                    action = action,
                                    packageName = handoffDecision.packageName,
                                    reason = handoffDecision.reason,
                                    displayId = displayId,
                                )
                                return passwordHandoffCoordinator.toActionOutcome(action, outcome)
                            }
                            HandoffTriggerDecision.NotApplicable -> Unit
                        }
                    }

                    val hardBlocked = hitNode.password ||
                        hitNode.redacted ||
                        OperationSafetyGuard.isSensitiveTargetNode(
                            isPassword = hitNode.password,
                            viewIdResourceName = hitNode.viewId,
                            className = hitNode.className,
                            text = hitNode.text,
                            contentDescription = hitNode.contentDescription,
                        )
                    if (hardBlocked) {
                        return blockedSensitiveNodeOutcome(
                            action = action,
                            displayId = displayId,
                            reason = "虚拟屏目标坐标命中敏感支付/密码/验证码保护规则，拒绝执行 display.tap",
                        )
                    }
                    if (sensitiveConfirmGate != null) {
                        val pageTitle = UiTreeExtractor.extractPageTitle(treeCapture.payload.nodes)
                        when (
                            val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                                action = action,
                                displayId = displayId,
                                packageName = treeCapture.payload.packageName,
                                activityClassName = treeCapture.payload.activityClassName,
                                pageTitle = pageTitle,
                                textCandidates = listOf(hitNode.text, hitNode.contentDescription),
                            )
                        ) {
                            is ConfirmationGateDecision.Rejected -> {
                                return ActionExecutionOutcome(
                                    ok = false,
                                    code = confirm.errorCode,
                                    message = confirm.message,
                                    data = buildJsonObject {
                                        put("display_id", displayId)
                                        put("mode", "coords")
                                        put("confirmation_required", true)
                                        put("confirmed", false)
                                    },
                                    auditSummary = confirm.auditSummary,
                                    localRequiresApproval = true,
                                )
                            }
                            is ConfirmationGateDecision.Approved -> {
                                confirmedByUser = true
                                confirmAuditSuffix = ", ${confirm.auditTag}"
                            }
                            is ConfirmationGateDecision.BypassedByWhitelist -> {
                                confirmAuditSuffix = ", whitelist_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                            }
                            is ConfirmationGateDecision.BypassedBySessionGrant -> {
                                confirmAuditSuffix = ", session_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                            }
                            ConfirmationGateDecision.NotSensitive,
                            ConfirmationGateDecision.BypassedByLocalSetting,
                            -> Unit
                        }
                    }
                }
            }

            val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
                shizukuOps.injectTap(displayId, x, y)
            }
            return when (result) {
                is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
                is ShizukuOperationResult.Success -> ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    data = buildJsonObject {
                        put("display_id", displayId)
                        put("mode", "coords")
                        put("x", x.toDouble())
                        put("y", y.toDouble())
                        if (confirmedByUser) {
                            put("confirmation_required", true)
                            put("confirmed", true)
                        }
                        put("wake", wakeAudit.toJsonObject())
                    },
                    auditSummary = "display.tap 成功：display_id=$displayId, (${x.toInt()},${y.toInt()})$confirmAuditSuffix${wakeAudit.auditSuffix}",
                    localRequiresApproval = confirmedByUser,
                )
            }
        }

        if (!refQuery.isNullOrEmpty()) {
            var refWakeAudit: WakeInjectionAudit? = null
            return RefTapCoordinator.executeRefTap(
                action = action,
                displayId = displayId,
                ref = refQuery,
                callerFingerprint = fpQuery,
                registry = snapshotRegistry,
                liveTreeProvider = { displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES) },
                dispatchGesture = { centerX, centerY ->
                    val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
                        shizukuOps.injectTap(displayId, centerX, centerY)
                    }
                    refWakeAudit = wakeAudit
                    when (result) {
                        is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
                        is ShizukuOperationResult.Success -> null
                    }
                },
                extraSuccessData = {
                    refWakeAudit?.let { put("wake", it.toJsonObject()) }
                },
                extraAuditSuffix = { refWakeAudit?.auditSuffix.orEmpty() },
                includeDisplayIdInData = true,
                sensitiveConfirmGate = sensitiveConfirmGate,
                passwordHandoffCoordinator = passwordHandoffCoordinator,
            )
        }

        val lookupMode: String
        val lookupValue: String
        when {
            !viewIdQuery.isNullOrEmpty() -> {
                lookupMode = "view_id"
                lookupValue = viewIdQuery
            }
            !textQuery.isNullOrEmpty() -> {
                lookupMode = "text"
                lookupValue = textQuery
            }
            else -> {
                return invalidParams(action, "display.tap 需要提供有效坐标 (x, y)、ref、text 或 view_id")
            }
        }

        val payload = when (val capture = displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES)) {
            is UiTreeCaptureResult.Blocked -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = capture.errorCode,
                    message = capture.message,
                    data = buildJsonObject {
                        put("display_id", displayId)
                        if (capture.errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
                            capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED
                        ) {
                            put("blocked", true)
                            put("fused", capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                        }
                    },
                    auditSummary = "display.tap 拦截：${capture.errorCode} (display_id=$displayId)",
                )
            }
            is UiTreeCaptureResult.Success -> capture.payload
        }

        val targetNode = findTargetNodeInTree(
            nodes = payload.nodes,
            lookupMode = lookupMode,
            query = lookupValue,
        ) ?: return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_NODE_NOT_FOUND,
            message = "虚拟屏 displayId=$displayId 界面树中未找到匹配目标节点",
            data = buildJsonObject {
                put("display_id", displayId)
                put("mode", lookupMode)
            },
            auditSummary = "display.tap 失败：${ErrorCodes.ERR_NODE_NOT_FOUND} (display_id=$displayId, $lookupMode)",
        )

        if (passwordHandoffCoordinator != null) {
            when (
                val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                    foregroundPackage = payload.packageName,
                    foregroundClassName = payload.activityClassName,
                    nodePackageName = payload.packageName,
                    isPassword = targetNode.password,
                    isEditable = targetNode.editable,
                    className = targetNode.className,
                    viewIdResourceName = targetNode.viewId,
                    labelText = targetNode.text,
                    contentDescription = targetNode.contentDescription,
                )
            ) {
                is HandoffTriggerDecision.HardDeny -> {
                    return blockedOutcome(
                        action = action,
                        code = handoffDecision.code,
                        reason = handoffDecision.reason,
                        displayId = displayId,
                    )
                }
                is HandoffTriggerDecision.TriggerHandoff -> {
                    val outcome = passwordHandoffCoordinator.performHandoff(
                        action = action,
                        packageName = handoffDecision.packageName,
                        reason = handoffDecision.reason,
                        displayId = displayId,
                    )
                    return passwordHandoffCoordinator.toActionOutcome(action, outcome)
                }
                HandoffTriggerDecision.NotApplicable -> Unit
            }
        }

        val sensitiveNode = targetNode.password ||
            targetNode.redacted ||
            OperationSafetyGuard.isSensitiveTargetNode(
                isPassword = targetNode.password,
                viewIdResourceName = targetNode.viewId,
                className = targetNode.className,
                text = targetNode.text,
                contentDescription = targetNode.contentDescription,
            )
        if (sensitiveNode) {
            return blockedSensitiveNodeOutcome(
                action = action,
                displayId = displayId,
                reason = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行 display.tap",
            )
        }

        val bounds = targetNode.bounds
        val centerX = (bounds.left + bounds.right) / 2f
        val centerY = (bounds.top + bounds.bottom) / 2f
        if (!hasValidBounds(bounds) || centerX < 0f || centerY < 0f) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_GESTURE_FAILED,
                message = "目标节点屏幕坐标无效，无法注入点按",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("mode", lookupMode)
                },
                auditSummary = "display.tap 失败：${ErrorCodes.ERR_GESTURE_FAILED} (display_id=$displayId, $lookupMode)",
            )
        }

        // Tier 2：硬拒绝通过后，检查敏感词主屏本地弹窗确认（虚拟屏操作同样在主屏弹窗）
        var confirmedByUser = false
        var confirmAuditSuffix = ""
        if (sensitiveConfirmGate != null) {
            val pageTitle = UiTreeExtractor.extractPageTitle(payload.nodes)
            when (
                val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                    action = action,
                    displayId = displayId,
                    packageName = payload.packageName,
                    activityClassName = payload.activityClassName,
                    pageTitle = pageTitle,
                    textCandidates = listOf(textQuery, targetNode.text, targetNode.contentDescription),
                )
            ) {
                is ConfirmationGateDecision.Rejected -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = confirm.errorCode,
                        message = confirm.message,
                        data = buildJsonObject {
                            put("display_id", displayId)
                            put("mode", lookupMode)
                            put("confirmation_required", true)
                            put("confirmed", false)
                        },
                        auditSummary = confirm.auditSummary,
                        localRequiresApproval = true,
                    )
                }
                is ConfirmationGateDecision.Approved -> {
                    confirmedByUser = true
                    confirmAuditSuffix = ", ${confirm.auditTag}"
                }
                is ConfirmationGateDecision.BypassedByWhitelist -> {
                    confirmAuditSuffix = ", whitelist_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                }
                is ConfirmationGateDecision.BypassedBySessionGrant -> {
                    confirmAuditSuffix = ", session_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                }
                ConfirmationGateDecision.NotSensitive,
                ConfirmationGateDecision.BypassedByLocalSetting,
                -> Unit
            }
        }

        val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
            shizukuOps.injectTap(displayId, centerX, centerY)
        }
        return when (result) {
            is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
            is ShizukuOperationResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("mode", lookupMode)
                    put("x", centerX.toDouble())
                    put("y", centerY.toDouble())
                    if (confirmedByUser) {
                        put("confirmation_required", true)
                        put("confirmed", true)
                    }
                    put(
                        "bounds",
                        buildJsonObject {
                            put("left", bounds.left)
                            put("top", bounds.top)
                            put("right", bounds.right)
                            put("bottom", bounds.bottom)
                        },
                    )
                    put("wake", wakeAudit.toJsonObject())
                },
                auditSummary = "display.tap 成功：display_id=$displayId, $lookupMode @(${centerX.toInt()},${centerY.toInt()})$confirmAuditSuffix${wakeAudit.auditSuffix}",
                localRequiresApproval = confirmedByUser,
            )
        }
    }

    private fun handleTapTextOcr(
        action: String,
        params: JsonObject,
    ): ActionExecutionOutcome {
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)
        val textQuery = params.strictStringParam("text")?.trim().orEmpty()
        if (textQuery.isEmpty()) {
            return invalidParams(action, "$action 缺少有效的 text 字符串参数")
        }

        checkDisplayWindowGuard(action, displayId)?.let { return it }

        val trackedPkg = ExecutorRuntimeState.getDisplayWindow(displayId)?.first
        var ocrWakeAudit: WakeInjectionAudit? = null
        return OcrCoordinator.executeTapByOcrText(
            action = action,
            displayId = displayId,
            queryText = textQuery,
            packageName = trackedPkg,
            ocrEngine = ocrEngine,
            frameProvider = { acquireVirtualDisplayFrameForOcr(displayId) },
            dispatchTap = { targetX, targetY ->
                val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
                    shizukuOps.injectTap(displayId, targetX, targetY)
                }
                ocrWakeAudit = wakeAudit
                when (result) {
                    is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
                    is ShizukuOperationResult.Success -> null
                }
            },
            extraSuccessData = {
                ocrWakeAudit?.let { put("wake", it.toJsonObject()) }
            },
            extraAuditSuffix = { ocrWakeAudit?.auditSuffix.orEmpty() },
            sensitiveConfirmGate = sensitiveConfirmGate,
            includeDisplayIdInData = true,
        )
    }

    private fun acquireVirtualDisplayFrameForOcr(displayId: Int): OcrImageFrame? {
        val (dispW, dispH) = displayDimensions[displayId]
            ?: (HiddenApiSupport.DEFAULT_VD_WIDTH to HiddenApiSupport.DEFAULT_VD_HEIGHT)
        if (displayFrameProvider != null) {
            return displayFrameProvider.invoke(displayId, dispW, dispH)
        }
        val captureMaxWidth = dispW.coerceIn(1, MAX_DISPLAY_DIMENSION)
        val capture = shizukuOps.captureFrame(
            displayId = displayId,
            maxWidth = captureMaxWidth,
            quality = DEFAULT_OCR_CAPTURE_QUALITY,
        )
        if (capture !is ShizukuOperationResult.Success || capture.value.isEmpty()) {
            return null
        }
        val bytes = capture.value
        val (frameW, frameH) = runCatching {
            val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
            if (opts.outWidth > 0 && opts.outHeight > 0) {
                opts.outWidth to opts.outHeight
            } else {
                dispW to dispH
            }
        }.getOrDefault(dispW to dispH)
        return OcrImageFrame(
            frameWidth = frameW,
            frameHeight = frameH,
            displayWidth = dispW,
            displayHeight = dispH,
            jpegBytes = bytes,
        )
    }

    private fun handleLongPress(params: JsonObject): ActionExecutionOutcome {
        val action = "display.long_press"
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)

        val x = params.strictFloatParam("x")
        val y = params.strictFloatParam("y")
        if (x == null || y == null || !x.isFinite() || !y.isFinite() || x < 0f || y < 0f) {
            return invalidParams(action, "display.long_press 需要提供非负有限坐标 x, y")
        }

        val durationMs = if (params.hasNonNull("duration_ms")) {
            val parsed = params.strictLongParam("duration_ms")
            if (parsed == null || parsed !in 1L..MAX_GESTURE_DURATION_MS) {
                return invalidParams(action, "duration_ms 必须为 1..${MAX_GESTURE_DURATION_MS} 之间的整数")
            }
            parsed
        } else {
            DEFAULT_LONG_PRESS_DURATION_MS
        }

        checkDisplayWindowGuard(action, displayId)?.let { return it }

        var confirmedByUser = false
        var confirmAuditSuffix = ""
        val treeCapture = runCatching {
            displayTreeProvider(displayId, UiTreeExtractor.DEFAULT_MAX_NODES)
        }.getOrNull()
        if (treeCapture is UiTreeCaptureResult.Success) {
            val hitNode = SensitiveConfirmationPolicy.findDeepestNodeAt(treeCapture.payload.nodes, x, y)
            if (hitNode != null) {
                val hardBlocked = hitNode.password ||
                    hitNode.redacted ||
                    OperationSafetyGuard.isSensitiveTargetNode(
                        isPassword = hitNode.password,
                        viewIdResourceName = hitNode.viewId,
                        className = hitNode.className,
                        text = hitNode.text,
                        contentDescription = hitNode.contentDescription,
                    )
                if (hardBlocked) {
                    return blockedSensitiveNodeOutcome(
                        action = action,
                        displayId = displayId,
                        reason = "虚拟屏目标坐标命中敏感支付/密码/验证码保护规则，拒绝执行 display.long_press",
                    )
                }
                if (sensitiveConfirmGate != null) {
                    when (
                        val confirm = sensitiveConfirmGate.checkAndConfirm(
                            action = action,
                            displayId = displayId,
                            packageName = treeCapture.payload.packageName,
                            hitNode.text,
                            hitNode.contentDescription,
                        )
                    ) {
                        is ConfirmationGateDecision.Rejected -> {
                            return ActionExecutionOutcome(
                                ok = false,
                                code = confirm.errorCode,
                                message = confirm.message,
                                data = buildJsonObject {
                                    put("display_id", displayId)
                                    put("confirmation_required", true)
                                    put("confirmed", false)
                                },
                                auditSummary = confirm.auditSummary,
                                localRequiresApproval = true,
                            )
                        }
                        is ConfirmationGateDecision.Approved -> {
                            confirmedByUser = true
                            confirmAuditSuffix = ", ${confirm.auditTag}"
                        }
                        is ConfirmationGateDecision.BypassedByWhitelist -> {
                            confirmAuditSuffix = ", whitelist_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                        }
                        is ConfirmationGateDecision.BypassedBySessionGrant -> {
                            confirmAuditSuffix = ", session_bypass(${confirm.category.wireName}), ${confirm.auditTag}"
                        }
                        ConfirmationGateDecision.NotSensitive,
                        ConfirmationGateDecision.BypassedByLocalSetting,
                        -> Unit
                    }
                }
            }
        }

        val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
            shizukuOps.injectLongPress(displayId, x, y, durationMs)
        }
        return when (result) {
            is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
            is ShizukuOperationResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("x", x.toDouble())
                    put("y", y.toDouble())
                    put("duration_ms", durationMs)
                    if (confirmedByUser) {
                        put("confirmation_required", true)
                        put("confirmed", true)
                    }
                    put("wake", wakeAudit.toJsonObject())
                },
                auditSummary = "display.long_press 成功：display_id=$displayId, (${x.toInt()},${y.toInt()}), ${durationMs}ms$confirmAuditSuffix${wakeAudit.auditSuffix}",
                localRequiresApproval = confirmedByUser,
            )
        }
    }

    private fun handleInput(params: JsonObject): ActionExecutionOutcome {
        val action = "display.input"
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)

        val text = params.strictStringParam("text")
            ?: return invalidParams(action, "display.input 缺少有效的 text 字符串参数")

        checkDisplayWindowGuard(action, displayId)?.let { guardOutcome ->
            return guardOutcome.copy(
                auditSummary = "display.input 拦截：${guardOutcome.code} (display_id=$displayId, text_length=${text.length})",
            )
        }

        if (passwordHandoffCoordinator != null) {
            val trackedWindow = ExecutorRuntimeState.getDisplayWindow(displayId)
            val targetMeta = runCatching { displayInputMetaProvider(displayId) }.getOrNull()
            if (targetMeta != null) {
                when (
                    val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                        foregroundPackage = trackedWindow?.first ?: targetMeta.packageName,
                        foregroundClassName = trackedWindow?.second,
                        nodePackageName = targetMeta.packageName,
                        isPassword = targetMeta.isPassword,
                        isPasswordInputType = targetMeta.isPasswordInputType,
                        inputType = targetMeta.inputType,
                        isEditable = targetMeta.isEditable,
                        className = targetMeta.className,
                        viewIdResourceName = targetMeta.viewIdResourceName,
                        hintText = targetMeta.hintText,
                        contentDescription = targetMeta.contentDescription,
                    )
                ) {
                    is HandoffTriggerDecision.HardDeny -> {
                        return blockedOutcome(
                            action = action,
                            code = handoffDecision.code,
                            reason = handoffDecision.reason,
                            displayId = displayId,
                        ).copy(
                            auditSummary = "display.input 拦截：${handoffDecision.code} (display_id=$displayId, text_length=${text.length})",
                        )
                    }
                    is HandoffTriggerDecision.TriggerHandoff -> {
                        // 红线：绝不调用 displayInputProvider 代填，直接交接至主屏等待用户本人填写
                        val outcome = passwordHandoffCoordinator.performHandoff(
                            action = action,
                            packageName = handoffDecision.packageName,
                            reason = handoffDecision.reason,
                            displayId = displayId,
                        )
                        return passwordHandoffCoordinator.toActionOutcome(action, outcome)
                    }
                    HandoffTriggerDecision.NotApplicable -> Unit
                }
            }
        }

        val (result, wakeAudit) = executeInjectionWithLazyWake(
            triggerAction = action,
            displayId = displayId,
            isSuccess = { it is DisplayInputResult.Success },
            isRetryableFailure = { res ->
                res is DisplayInputResult.Failure && res.errorCode in RETRYABLE_INPUT_FAILURE_CODES
            },
            inject = { displayInputProvider(displayId, text) },
        )
        return when (result) {
            is DisplayInputResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("text_length", text.length)
                    put("wake", wakeAudit.toJsonObject())
                },
                // 审计摘要严格只记录长度，绝不记录输入文本明文
                auditSummary = "display.input 成功：display_id=$displayId, text_length=${text.length}${wakeAudit.auditSuffix}",
            )
            is DisplayInputResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = result.errorCode,
                message = result.message,
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("text_length", text.length)
                    put("wake", wakeAudit.toJsonObject())
                },
                // 审计摘要严格只记录长度，绝不记录输入文本明文
                auditSummary = "display.input 失败(${result.errorCode})：display_id=$displayId, text_length=${text.length}${wakeAudit.auditSuffix}",
            )
        }
    }

    private fun handleSwipe(params: JsonObject): ActionExecutionOutcome {
        val action = "display.swipe"
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)

        val x1 = params.strictFloatParam("x1")
        val y1 = params.strictFloatParam("y1")
        val x2 = params.strictFloatParam("x2")
        val y2 = params.strictFloatParam("y2")
        if (x1 == null || y1 == null || x2 == null || y2 == null ||
            !x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite() ||
            x1 < 0f || y1 < 0f || x2 < 0f || y2 < 0f
        ) {
            return invalidParams(action, "display.swipe 需要提供非负有限坐标 x1, y1, x2, y2")
        }

        val durationMs = if (params.hasNonNull("duration_ms")) {
            val parsed = params.strictLongParam("duration_ms")
            if (parsed == null || parsed !in 1L..MAX_GESTURE_DURATION_MS) {
                return invalidParams(action, "duration_ms 必须为 1..${MAX_GESTURE_DURATION_MS} 之间的整数")
            }
            parsed
        } else {
            DEFAULT_SWIPE_DURATION_MS
        }

        checkDisplayWindowGuard(action, displayId)?.let { return it }

        val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
            shizukuOps.injectSwipe(displayId, x1, y1, x2, y2, durationMs)
        }
        return when (result) {
            is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
            is ShizukuOperationResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("x1", x1.toDouble())
                    put("y1", y1.toDouble())
                    put("x2", x2.toDouble())
                    put("y2", y2.toDouble())
                    put("duration_ms", durationMs)
                    put("wake", wakeAudit.toJsonObject())
                },
                auditSummary = "display.swipe 成功：display_id=$displayId, (${x1.toInt()},${y1.toInt()})->(${x2.toInt()},${y2.toInt()}), ${durationMs}ms${wakeAudit.auditSuffix}",
            )
        }
    }

    private fun handleKey(params: JsonObject): ActionExecutionOutcome {
        val action = "display.key"
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)

        val keyCode = when {
            params.containsKey("key_code") -> params.strictIntParam("key_code")
            params.containsKey("keycode") -> params.strictIntParam("keycode")
            else -> null
        }
        if (keyCode == null || keyCode <= 0) {
            return invalidParams(action, "display.key 需要提供有效正整数 key_code")
        }

        checkDisplayWindowGuard(action, displayId)?.let { return it }

        val (result, wakeAudit) = executeShizukuInjectionWithLazyWake(action, displayId) {
            shizukuOps.injectKey(displayId, keyCode)
        }
        return when (result) {
            is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result, wakeAudit)
            is ShizukuOperationResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                data = buildJsonObject {
                    put("display_id", displayId)
                    put("key_code", keyCode)
                    put("wake", wakeAudit.toJsonObject())
                },
                auditSummary = "display.key 成功：display_id=$displayId, key_code=$keyCode${wakeAudit.auditSuffix}",
            )
        }
    }

    private fun handleCapture(params: JsonObject): ActionExecutionOutcome {
        val action = "display.capture"
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)

        val maxWidth = parseOptionalIntInRange(
            params = params,
            key = "max_width",
            defaultValue = DEFAULT_CAPTURE_MAX_WIDTH,
            min = 1,
            max = MAX_DISPLAY_DIMENSION,
        ) ?: return invalidParams(action, "max_width 必须为 1..${MAX_DISPLAY_DIMENSION} 之间的整数")

        val quality = parseOptionalIntInRange(
            params = params,
            key = "quality",
            defaultValue = DEFAULT_CAPTURE_QUALITY,
            min = 1,
            max = 100,
        ) ?: return invalidParams(action, "quality 必须为 1..100 之间的整数")

        checkDisplayWindowGuard(action, displayId)?.let { return it }

        return when (val result = shizukuOps.captureFrame(displayId, maxWidth, quality)) {
            is ShizukuOperationResult.Failure -> shizukuFailureOutcome(action, result)
            is ShizukuOperationResult.Success -> {
                val bytes = result.value
                if (bytes.isEmpty()) {
                    ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "虚拟屏 displayId=$displayId 截图返回空字节数组",
                        auditSummary = "display.capture 失败：display_id=$displayId, bytes=0",
                    )
                } else {
                    val encoded = Base64Strict.encode(bytes)
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        data = buildJsonObject {
                            put("display_id", displayId)
                            put("mime_type", CAPTURE_MIME_TYPE)
                            put("encoding", "base64")
                            put("byte_count", bytes.size)
                            put("max_width", maxWidth)
                            put("quality", quality)
                            put("image_base64", encoded)
                        },
                        // 截图审计摘要严格只记录字节数，绝不写入图像内容或 Base64
                        auditSummary = "display.capture 成功：display_id=$displayId, bytes=${bytes.size}",
                    )
                }
            }
        }
    }

    private fun handleTree(params: JsonObject): ActionExecutionOutcome {
        val action = "display.tree"
        val displayId = parseRequiredVirtualDisplayId(action, params)
            ?: return invalidDisplayIdOutcome(action, params)

        val safeMax = if (params.hasNonNull("max_nodes")) {
            val requested = params.strictIntParam("max_nodes")
            if (requested == null || requested <= 0) {
                return invalidParams(action, "max_nodes 必须为正整数")
            }
            requested.coerceIn(1, UiTreeExtractor.DEFAULT_MAX_NODES)
        } else {
            UiTreeExtractor.DEFAULT_MAX_NODES
        }

        val diffParams = UiTreeResponseBuilder.parseDiffParams(params).getOrElse { err ->
            return invalidParams(action, "display.tree 参数非法：${err.message}")
        }

        val forceOcr = OcrCoordinator.parseForceOcrParam(params).getOrElse { err ->
            return invalidParams(action, "display.tree 参数非法：${err.message}")
        }

        return when (val capture = displayTreeProvider(displayId, safeMax)) {
            is UiTreeCaptureResult.Blocked -> {
                val data = if (capture.errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
                    capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED
                ) {
                    buildJsonObject {
                        put("display_id", displayId)
                        put("blocked", true)
                        put("fused", capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                    }
                } else {
                    buildJsonObject {
                        put("display_id", displayId)
                    }
                }
                ActionExecutionOutcome(
                    ok = false,
                    code = capture.errorCode,
                    message = capture.message,
                    data = data,
                    auditSummary = "display.tree 拦截：${capture.errorCode} (display_id=$displayId)",
                )
            }
            is UiTreeCaptureResult.Success -> {
                val queryResult = snapshotRegistry.recordAndBuildTreeResult(
                    displayId = displayId,
                    rawPayload = capture.payload,
                    sinceFingerprint = diffParams.sinceFingerprint,
                    diffRequested = diffParams.diffRequested,
                )
                val payload = queryResult.payload
                val baseData = UiTreeResponseBuilder.buildResponseData(
                    result = queryResult,
                    displayId = displayId,
                )
                val ocrAugment = OcrCoordinator.runTreeFallbackIfNeeded(
                    nodes = payload.nodes,
                    forceOcr = forceOcr,
                    ocrEngine = ocrEngine,
                    frameProvider = { acquireVirtualDisplayFrameForOcr(displayId) },
                )
                val data = ocrAugment.applyToTreeData(
                    baseData = baseData,
                    baseRedactedCount = payload.redactedCount,
                )
                val totalRedacted = payload.redactedCount + ocrAugment.redactedCount
                ActionExecutionOutcome(
                    ok = true,
                    code = ErrorCodes.OK,
                    message = "success",
                    redactedCount = totalRedacted,
                    data = data,
                    auditSummary = "display.tree 成功：display_id=$displayId, pkg=${payload.packageName ?: "unknown"}, nodes=${payload.nodeCount}, refs=${payload.refCount}, mode=${queryResult.diffMode}, redacted=$totalRedacted${ocrAugment.auditSuffix()}",
                )
            }
        }
    }

    private fun findTargetNodeInTree(
        nodes: List<UiNodeSnapshot>,
        lookupMode: String,
        query: String,
    ): UiNodeSnapshot? {
        if (nodes.isEmpty()) return null
        return when (lookupMode) {
            "view_id" -> {
                val matches = nodes.filter { it.viewId == query }
                matches.firstOrNull { hasValidBounds(it.bounds) } ?: matches.firstOrNull()
            }
            "text" -> {
                val exactMatches = nodes.filter { node ->
                    node.text == query || node.contentDescription == query
                }
                val exactSelected = exactMatches.firstOrNull { hasValidBounds(it.bounds) }
                    ?: exactMatches.firstOrNull()
                if (exactSelected != null) {
                    return exactSelected
                }
                val partialMatches = nodes.filter { node ->
                    node.text?.contains(query, ignoreCase = true) == true ||
                        node.contentDescription?.contains(query, ignoreCase = true) == true
                }
                partialMatches.firstOrNull { hasValidBounds(it.bounds) } ?: partialMatches.firstOrNull()
            }
            else -> null
        }
    }

    private fun hasValidBounds(bounds: UiBounds): Boolean {
        return bounds.left < bounds.right && bounds.top < bounds.bottom
    }

    private fun blockedSensitiveNodeOutcome(
        action: String,
        displayId: Int,
        reason: String,
    ): ActionExecutionOutcome {
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
            message = reason,
            data = buildJsonObject {
                put("display_id", displayId)
                put("blocked", true)
            },
            auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED} (display_id=$displayId)",
        )
    }

    private data class WakeInjectionAudit(
        val targetDisplayId: Int,
        val wakeAttempted: Boolean = false,
        val wakeMethod: String? = null,
        val triggered: Boolean = false,
        val woken: Boolean = false,
        val degraded: Boolean = false,
        val retried: Boolean = false,
        val reason: String? = null,
        val mainDisplayInteractiveBefore: Boolean? = null,
        val mainDisplayInteractiveAfter: Boolean? = null,
        val mainDisplayStateBefore: Int? = null,
        val mainDisplayStateAfter: Int? = null,
        val virtualDisplayStateBefore: Int? = null,
        val virtualDisplayStateAfter: Int? = null,
        val virtualDisplayInteractiveBefore: Boolean? = null,
        val virtualDisplayInteractiveAfter: Boolean? = null,
        val deviceInteractiveBefore: Boolean? = null,
        val deviceInteractiveAfter: Boolean? = null,
        val auditSuffix: String = "",
    ) {
        fun withAfterSnapshot(
            after: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
            retried: Boolean,
        ): WakeInjectionAudit {
            return copy(
                retried = retried,
                mainDisplayInteractiveAfter = after?.mainDisplayInteractive ?: mainDisplayInteractiveAfter,
                mainDisplayStateAfter = after?.mainDisplayState ?: mainDisplayStateAfter,
                virtualDisplayStateAfter = after?.virtualDisplayState ?: virtualDisplayStateAfter,
                virtualDisplayInteractiveAfter = after?.virtualDisplayInteractive ?: virtualDisplayInteractiveAfter,
                deviceInteractiveAfter = after?.deviceInteractive ?: deviceInteractiveAfter,
            )
        }

        fun toJsonObject(): JsonObject = buildJsonObject {
            put("wake_attempted", wakeAttempted)
            put("wake_method", wakeMethod)
            put("target_display_id", targetDisplayId)
            put("triggered", triggered)
            put("woken", woken)
            put("degraded", degraded)
            put("retried", retried)
            if (wakeMethod != null) put("api", wakeMethod)
            if (reason != null) put("reason", reason)
            put("main_display_interactive_before", mainDisplayInteractiveBefore)
            put("main_display_interactive_after", mainDisplayInteractiveAfter)
            put("main_display_state_before", mainDisplayStateBefore)
            put("main_display_state_after", mainDisplayStateAfter)
            put("virtual_display_state_before", virtualDisplayStateBefore)
            put("virtual_display_state_after", virtualDisplayStateAfter)
            put("virtual_display_interactive_before", virtualDisplayInteractiveBefore)
            put("virtual_display_interactive_after", virtualDisplayInteractiveAfter)
            put("device_interactive_before", deviceInteractiveBefore)
            put("device_interactive_after", deviceInteractiveAfter)
        }
    }

    private fun queryPowerSnapshot(displayId: Int): io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot? {
        return when (val res = runCatching { shizukuOps.getDisplayPowerState(displayId) }.getOrNull()) {
            is ShizukuOperationResult.Success -> res.value
            else -> null
        }
    }

    private fun buildNoWakeAudit(
        displayId: Int,
        before: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
        after: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
        reason: String,
    ): WakeInjectionAudit {
        return WakeInjectionAudit(
            targetDisplayId = displayId,
            wakeAttempted = false,
            wakeMethod = null,
            triggered = false,
            woken = false,
            degraded = false,
            retried = false,
            reason = reason,
            mainDisplayInteractiveBefore = before?.mainDisplayInteractive,
            mainDisplayInteractiveAfter = after?.mainDisplayInteractive ?: before?.mainDisplayInteractive,
            mainDisplayStateBefore = before?.mainDisplayState,
            mainDisplayStateAfter = after?.mainDisplayState ?: before?.mainDisplayState,
            virtualDisplayStateBefore = before?.virtualDisplayState,
            virtualDisplayStateAfter = after?.virtualDisplayState ?: before?.virtualDisplayState,
            virtualDisplayInteractiveBefore = before?.virtualDisplayInteractive,
            virtualDisplayInteractiveAfter = after?.virtualDisplayInteractive ?: before?.virtualDisplayInteractive,
            deviceInteractiveBefore = before?.deviceInteractive,
            deviceInteractiveAfter = after?.deviceInteractive ?: before?.deviceInteractive,
            auditSuffix = "",
        )
    }

    private fun <T> executeShizukuInjectionWithLazyWake(
        triggerAction: String,
        displayId: Int,
        inject: () -> ShizukuOperationResult<T>,
    ): Pair<ShizukuOperationResult<T>, WakeInjectionAudit> {
        return executeInjectionWithLazyWake(
            triggerAction = triggerAction,
            displayId = displayId,
            isSuccess = { it is ShizukuOperationResult.Success },
            isRetryableFailure = { res ->
                res is ShizukuOperationResult.Failure && res.code in RETRYABLE_SHIZUKU_FAILURE_CODES
            },
            inject = inject,
        )
    }

    /**
     * 虚拟屏息屏防漏光注入协调器（0.4.13）：
     * 1. 先查虚拟屏电源态快照；
     * 2. 注入先行，不预先调用唤醒 API（成功则零唤醒返回完整诊断）；
     * 3. 若首次注入失败且虚拟屏本身已 awake（STATE_ON / isDisplayInteractive==true），绝不重复唤醒；
     * 4. 仅当首次注入因可重试错误失败且虚拟屏未 awake 时，才调用定向唤醒、写 display.wake 审计并重试一次注入。
     */
    private fun <T> executeInjectionWithLazyWake(
        triggerAction: String,
        displayId: Int,
        isSuccess: (T) -> Boolean,
        isRetryableFailure: (T) -> Boolean,
        inject: () -> T,
    ): Pair<T, WakeInjectionAudit> {
        val before = queryPowerSnapshot(displayId)
        val firstResult = inject()
        if (isSuccess(firstResult)) {
            val after = queryPowerSnapshot(displayId)
            val reason = if (before?.virtualDisplayAwake == true) "already_awake" else "inject_first_succeeded"
            return firstResult to buildNoWakeAudit(displayId, before, after, reason)
        }

        if (!isRetryableFailure(firstResult)) {
            val after = queryPowerSnapshot(displayId)
            return firstResult to buildNoWakeAudit(displayId, before, after, "non_retryable_failure")
        }

        if (before?.virtualDisplayAwake == true) {
            val after = queryPowerSnapshot(displayId)
            return firstResult to buildNoWakeAudit(displayId, before, after, "already_awake_no_retry")
        }

        val wakeAudit = invokePerDisplayWakeForRetry(triggerAction, displayId, before)
        if (wakeAudit.woken) {
            val retryResult = inject()
            val after = queryPowerSnapshot(displayId)
            return retryResult to wakeAudit.withAfterSnapshot(after, retried = true)
        }

        val after = queryPowerSnapshot(displayId)
        return firstResult to wakeAudit.withAfterSnapshot(after, retried = false)
    }

    /**
     * 仅在首次注入失败且虚拟屏未 awake 时触发的定向唤醒与 display.wake 审计。
     */
    private fun invokePerDisplayWakeForRetry(
        triggerAction: String,
        displayId: Int,
        before: io.github.wonceylan.wishghost.shizuku.VirtualDisplayPowerSnapshot?,
    ): WakeInjectionAudit {
        return when (val res = runCatching { shizukuOps.wakeVirtualDisplayIfNeeded(displayId) }.getOrNull()) {
            is ShizukuOperationResult.Success -> {
                val wake = res.value
                val mainBefore = wake.mainDisplayInteractiveBefore ?: before?.mainDisplayInteractive
                val mainAfter = wake.mainDisplayInteractiveAfter ?: mainBefore
                val mainStateBefore = wake.mainDisplayStateBefore ?: before?.mainDisplayState
                val mainStateAfter = wake.mainDisplayStateAfter ?: mainStateBefore
                val vdStateBefore = wake.virtualDisplayStateBefore ?: wake.displayState ?: before?.virtualDisplayState
                val vdStateAfter = wake.virtualDisplayStateAfter ?: wake.displayState ?: vdStateBefore
                val vdInteractiveBefore = wake.virtualDisplayInteractiveBefore ?: before?.virtualDisplayInteractive
                val vdInteractiveAfter = wake.virtualDisplayInteractiveAfter ?: vdInteractiveBefore
                val devBefore = wake.deviceInteractiveBefore ?: before?.deviceInteractive ?: wake.deviceInteractive
                val devAfter = wake.deviceInteractiveAfter ?: wake.deviceInteractive ?: devBefore

                if (!wake.triggered) {
                    WakeInjectionAudit(
                        targetDisplayId = displayId,
                        wakeAttempted = false,
                        wakeMethod = null,
                        triggered = false,
                        woken = false,
                        degraded = false,
                        reason = wake.reason ?: "already_awake",
                        mainDisplayInteractiveBefore = mainBefore,
                        mainDisplayInteractiveAfter = mainAfter,
                        mainDisplayStateBefore = mainStateBefore,
                        mainDisplayStateAfter = mainStateAfter,
                        virtualDisplayStateBefore = vdStateBefore,
                        virtualDisplayStateAfter = vdStateAfter,
                        virtualDisplayInteractiveBefore = vdInteractiveBefore,
                        virtualDisplayInteractiveAfter = vdInteractiveAfter,
                        deviceInteractiveBefore = devBefore,
                        deviceInteractiveAfter = devAfter,
                    )
                } else {
                    val resultCode = if (wake.degraded) AUDIT_RESULT_DEGRADED else ErrorCodes.OK
                    val summary = buildString {
                        append("display.wake ")
                        append(if (wake.degraded) "降级" else "成功")
                        append("：trigger=").append(triggerAction)
                        append(", display_id=").append(displayId)
                        append(", main_interactive=").append(mainBefore).append("->").append(mainAfter)
                        append(", vd_state=").append(vdStateBefore).append("->").append(vdStateAfter)
                        if (wake.api != null) {
                            append(", wake_method=").append(wake.api)
                        }
                        if (!wake.reason.isNullOrBlank()) {
                            append(", reason=").append(wake.reason)
                        }
                    }
                    runCatching { auditLogger(ACTION_DISPLAY_WAKE, resultCode, summary) }
                    val suffix = if (wake.degraded) {
                        ", wake=degraded(${wake.reason ?: "unavailable"})"
                    } else {
                        ", wake=ok(${wake.api ?: "per_display"})"
                    }
                    WakeInjectionAudit(
                        targetDisplayId = displayId,
                        wakeAttempted = true,
                        wakeMethod = wake.api,
                        triggered = true,
                        woken = wake.woken,
                        degraded = wake.degraded,
                        reason = wake.reason,
                        mainDisplayInteractiveBefore = mainBefore,
                        mainDisplayInteractiveAfter = mainAfter,
                        mainDisplayStateBefore = mainStateBefore,
                        mainDisplayStateAfter = mainStateAfter,
                        virtualDisplayStateBefore = vdStateBefore,
                        virtualDisplayStateAfter = vdStateAfter,
                        virtualDisplayInteractiveBefore = vdInteractiveBefore,
                        virtualDisplayInteractiveAfter = vdInteractiveAfter,
                        deviceInteractiveBefore = devBefore,
                        deviceInteractiveAfter = devAfter,
                        auditSuffix = suffix,
                    )
                }
            }
            is ShizukuOperationResult.Failure -> {
                val reason = "${res.code}:${res.message}"
                val summary = "display.wake 降级：trigger=$triggerAction, display_id=$displayId, main_interactive=${before?.mainDisplayInteractive}->${before?.mainDisplayInteractive}, vd_state=${before?.virtualDisplayState}->${before?.virtualDisplayState}, reason=$reason"
                runCatching { auditLogger(ACTION_DISPLAY_WAKE, AUDIT_RESULT_DEGRADED, summary) }
                WakeInjectionAudit(
                    targetDisplayId = displayId,
                    wakeAttempted = true,
                    wakeMethod = null,
                    triggered = true,
                    woken = false,
                    degraded = true,
                    reason = res.code,
                    mainDisplayInteractiveBefore = before?.mainDisplayInteractive,
                    mainDisplayInteractiveAfter = before?.mainDisplayInteractive,
                    mainDisplayStateBefore = before?.mainDisplayState,
                    mainDisplayStateAfter = before?.mainDisplayState,
                    virtualDisplayStateBefore = before?.virtualDisplayState,
                    virtualDisplayStateAfter = before?.virtualDisplayState,
                    virtualDisplayInteractiveBefore = before?.virtualDisplayInteractive,
                    virtualDisplayInteractiveAfter = before?.virtualDisplayInteractive,
                    deviceInteractiveBefore = before?.deviceInteractive,
                    deviceInteractiveAfter = before?.deviceInteractive,
                    auditSuffix = ", wake=degraded(${res.code})",
                )
            }
            null -> {
                val summary = "display.wake 降级：trigger=$triggerAction, display_id=$displayId, main_interactive=${before?.mainDisplayInteractive}->${before?.mainDisplayInteractive}, vd_state=${before?.virtualDisplayState}->${before?.virtualDisplayState}, reason=exception"
                runCatching { auditLogger(ACTION_DISPLAY_WAKE, AUDIT_RESULT_DEGRADED, summary) }
                WakeInjectionAudit(
                    targetDisplayId = displayId,
                    wakeAttempted = true,
                    wakeMethod = null,
                    triggered = true,
                    woken = false,
                    degraded = true,
                    reason = "exception",
                    mainDisplayInteractiveBefore = before?.mainDisplayInteractive,
                    mainDisplayInteractiveAfter = before?.mainDisplayInteractive,
                    mainDisplayStateBefore = before?.mainDisplayState,
                    mainDisplayStateAfter = before?.mainDisplayState,
                    virtualDisplayStateBefore = before?.virtualDisplayState,
                    virtualDisplayStateAfter = before?.virtualDisplayState,
                    virtualDisplayInteractiveBefore = before?.virtualDisplayInteractive,
                    virtualDisplayInteractiveAfter = before?.virtualDisplayInteractive,
                    deviceInteractiveBefore = before?.deviceInteractive,
                    deviceInteractiveAfter = before?.deviceInteractive,
                    auditSuffix = ", wake=degraded(exception)",
                )
            }
        }
    }

    private fun checkDisplayWindowGuard(action: String, displayId: Int): ActionExecutionOutcome? {
        return when (val guard = displayWindowGuardProvider(displayId)) {
            WindowGuardResult.Allowed -> null
            is WindowGuardResult.Blocked -> blockedOutcome(
                action = action,
                code = guard.code,
                reason = guard.reason,
                displayId = displayId,
            )
        }
    }

    private fun parseRequiredVirtualDisplayId(
        @Suppress("UNUSED_PARAMETER") action: String,
        params: JsonObject,
    ): Int? {
        val displayId = params.strictIntParam("display_id") ?: return null
        if (displayId <= HiddenApiSupport.DEFAULT_DISPLAY_ID) return null
        return displayId
    }

    private fun invalidDisplayIdOutcome(action: String, params: JsonObject): ActionExecutionOutcome {
        val raw = params.strictIntParam("display_id")
        val msg = if (raw != null && raw <= HiddenApiSupport.DEFAULT_DISPLAY_ID) {
            "禁止对主屏或无效 display_id=$raw 执行 $action，必须指定独立虚拟屏（display_id > 0）"
        } else {
            "$action 需要提供有效的正整数 display_id（> 0）"
        }
        return invalidParams(action, msg)
    }

    private fun parseOptionalIntInRange(
        params: JsonObject,
        key: String,
        defaultValue: Int,
        min: Int,
        max: Int,
    ): Int? {
        if (!params.hasNonNull(key)) return defaultValue
        val parsed = params.strictIntParam(key) ?: return null
        if (parsed !in min..max) return null
        return parsed
    }

    private fun shizukuFailureOutcome(
        action: String,
        failure: ShizukuOperationResult.Failure,
        wakeAudit: WakeInjectionAudit? = null,
    ): ActionExecutionOutcome {
        val data = buildJsonObject {
            if (failure.code == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
                failure.code == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED
            ) {
                put("blocked", true)
                put("fused", failure.code == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
            }
            wakeAudit?.let { put("wake", it.toJsonObject()) }
        }
        return ActionExecutionOutcome(
            ok = false,
            code = failure.code,
            message = failure.message,
            data = data,
            auditSummary = "$action 失败：${failure.code} (${failure.status.wireValue})${wakeAudit?.auditSuffix.orEmpty()}",
        )
    }

    private fun blockedOutcome(
        action: String,
        code: String,
        reason: String,
        displayId: Int,
    ): ActionExecutionOutcome {
        return ActionExecutionOutcome(
            ok = false,
            code = code,
            message = reason,
            data = buildJsonObject {
                put("display_id", displayId)
                put("blocked", true)
                put("fused", code == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
            },
            auditSummary = "$action 拦截：$code (display_id=$displayId)",
        )
    }

    private fun invalidParams(action: String, message: String): ActionExecutionOutcome {
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_INVALID_PARAMS,
            message = message,
            auditSummary = "$action 参数非法：$message",
        )
    }

    private fun JsonObject.hasNonNull(key: String): Boolean {
        val elem = this[key] ?: return false
        return elem !is JsonNull
    }

    private fun JsonObject.strictStringParam(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content
    }

    private fun JsonObject.strictIntParam(key: String): Int? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (prim.isString) return null
        return prim.intOrNull
    }

    private fun JsonObject.strictLongParam(key: String): Long? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (prim.isString) return null
        return prim.longOrNull
    }

    private fun JsonObject.strictBooleanParam(key: String): Boolean? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (prim.isString) return null
        return prim.booleanOrNull
    }

    private fun JsonObject.strictFloatParam(key: String): Float? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (prim.isString) return null
        return prim.doubleOrNull?.toFloat()
    }

    companion object {
        private const val DEFAULT_VIRTUAL_DISPLAY_NAME = "muse-vd"
        private const val MAX_DISPLAY_NAME_LENGTH = 64
        private const val MAX_DISPLAY_DIMENSION = 8192
        private const val MAX_DISPLAY_DPI = 2400
        private const val DEFAULT_LONG_PRESS_DURATION_MS = 650L
        private const val DEFAULT_SWIPE_DURATION_MS = 300L
        private const val MAX_GESTURE_DURATION_MS = 60_000L
        private const val DEFAULT_CAPTURE_MAX_WIDTH = 720
        private const val DEFAULT_CAPTURE_QUALITY = 80
        private const val DEFAULT_OCR_CAPTURE_QUALITY = 90
        private const val CAPTURE_MIME_TYPE = "image/jpeg"
        internal const val ACTION_DISPLAY_WAKE = "display.wake"
        internal const val ACTION_DISPLAY_IME_POLICY = "display.ime_policy"
        internal const val ACTION_DISPLAY_MIGRATE_TASKS = "display.migrate_tasks"
        internal const val ACTION_DISPLAY_FOCUS_POLICY = "display.focus_policy"
        internal const val AUDIT_RESULT_DEGRADED = "DEGRADED"
        private val RETRYABLE_SHIZUKU_FAILURE_CODES = setOf(
            ErrorCodes.ERR_GESTURE_FAILED,
            ErrorCodes.ERR_ACTION_FAILED,
        )
        private val RETRYABLE_INPUT_FAILURE_CODES = setOf(
            ErrorCodes.ERR_GESTURE_FAILED,
            ErrorCodes.ERR_ACTION_FAILED,
            ErrorCodes.ERR_NODE_NOT_FOUND,
        )
    }
}
