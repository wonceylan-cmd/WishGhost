package io.github.wonceylan.wishghost.program

import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.service.UiTreePayload
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/**
 * 技能回放（Guarded Programs）协议动作执行接口。
 */
interface ProgramActionExecutor {
    fun executeProgramAction(
        taskId: String,
        action: String,
        params: JsonObject,
    ): ActionExecutionOutcome
}

/**
 * Guarded Programs 协议处理器：
 * - program.save：校验并持久化保存带参数与 expect 前置条件的技能程序；
 * - program.list：列出已保存程序元数据（名称、创建时间、步数、参数声明；绝不回传敏感参数值或默认参数值）；
 * - program.delete：按名称删除已保存程序；
 * - program.run：支持按名称回放或一次性下发内联程序（可选 save_on_success），
 *   运行时执行参数替换（缺参立即报错不执行）、逐步校验 expect 前置条件（条件不符在误点前立即停步）、
 *   通过统一 stepActionDispatcher 复用全部安全闸门（硬拒绝、黑名单、敏感词本地确认弹窗、一键停用），
 *   并在回放开始 / 每步 / 结束 / 失败停步均写入本地审计日志。
 */
class ProgramActionHandlers(
    private val store: GuardedProgramStore,
    private val stepActionDispatcher: (action: String, params: JsonObject) -> ActionExecutionOutcome,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
    private val uiTreeProvider: (displayId: Int) -> UiTreeCaptureResult = ::defaultUiTreeProvider,
    private val auditLogger: (
        taskId: String,
        action: String,
        resultCode: String,
        localRequiresApproval: Boolean,
        redactedCount: Int,
        summary: String,
    ) -> Unit = { _, _, _, _, _, _ -> },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
    private val nowSecProvider: () -> Long = { System.currentTimeMillis() / 1000L },
    private val sleepMs: (Long) -> Unit = ::defaultSleepMs,
    private val expectPollIntervalMs: Long = DEFAULT_EXPECT_POLL_INTERVAL_MS,
    private val snapshotRegistry: UiSnapshotRegistry = ExecutorRuntimeState.uiSnapshotRegistry,
) : ProgramActionExecutor {

    override fun executeProgramAction(
        taskId: String,
        action: String,
        params: JsonObject,
    ): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行 $action",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        return when (action) {
            "program.save" -> handleSave(params)
            "program.list" -> handleList()
            "program.delete" -> handleDelete(params)
            "program.run" -> handleRun(taskId, params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的程序动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    private fun handleSave(params: JsonObject): ActionExecutionOutcome {
        val programObj = (params["program"] as? JsonObject) ?: params
        val parsed = when (val result = GuardedProgramParser.parseProgramObject(programObj)) {
            is ProgramValidationResult.Invalid -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "program.save 参数非法：${result.message}",
                    auditSummary = "program.save 参数非法：${result.message}",
                )
            }
            is ProgramValidationResult.Valid -> result.value
        }

        val stored = store.save(parsed, nowSecProvider())
        val data = buildJsonObject {
            put("name", stored.program.name)
            if (!stored.program.description.isNullOrBlank()) {
                put("description", stored.program.description)
            }
            put("step_count", stored.program.steps.size)
            put("created_at_sec", stored.createdAtSec)
            put("updated_at_sec", stored.updatedAtSec)
            put(
                "params",
                buildParamMetadataArray(stored.program.params),
            )
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "program.save 成功：name=${stored.program.name}, steps=${stored.program.steps.size}, params=${stored.program.params.size}",
        )
    }

    private fun handleList(): ActionExecutionOutcome {
        val items = store.list()
        val programsArray = buildJsonArray {
            for (stored in items) {
                add(
                    buildJsonObject {
                        put("name", stored.program.name)
                        if (!stored.program.description.isNullOrBlank()) {
                            put("description", stored.program.description)
                        }
                        put("created_at_sec", stored.createdAtSec)
                        put("updated_at_sec", stored.updatedAtSec)
                        put("step_count", stored.program.steps.size)
                        // 仅返回参数元数据，绝不回传 default_value 或敏感参数值
                        put("params", buildParamMetadataArray(stored.program.params))
                    },
                )
            }
        }
        val data = buildJsonObject {
            put("count", items.size)
            put("programs", programsArray)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "program.list 成功：count=${items.size}",
        )
    }

    private fun handleDelete(params: JsonObject): ActionExecutionOutcome {
        val name = (params["name"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
        if (!GuardedProgramParser.isValidProgramName(name)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "program.delete 参数 name 必须为合法程序名",
                auditSummary = "program.delete 参数非法：name",
            )
        }

        val deleted = store.delete(name)
        if (!deleted) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_PROGRAM_NOT_FOUND,
                message = "未找到已保存的程序: $name",
                auditSummary = "program.delete 失败：${ErrorCodes.ERR_PROGRAM_NOT_FOUND} ($name)",
            )
        }

        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("name", name)
                put("deleted", true)
            },
            auditSummary = "program.delete 成功：name=$name",
        )
    }

    private fun handleRun(taskId: String, params: JsonObject): ActionExecutionOutcome {
        val inlineProgramObj = params["program"] as? JsonObject
        val nameParam = (params["name"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
        val saveOnSuccess = (params["save_on_success"] as? JsonPrimitive)?.booleanOrNull ?: false

        val (program, source) = when {
            inlineProgramObj != null -> {
                when (val parsed = GuardedProgramParser.parseProgramObject(inlineProgramObj)) {
                    is ProgramValidationResult.Invalid -> {
                        return ActionExecutionOutcome(
                            ok = false,
                            code = ErrorCodes.ERR_INVALID_PARAMS,
                            message = "program.run 内联程序非法：${parsed.message}",
                            auditSummary = "program.run 参数非法：${parsed.message}",
                        )
                    }
                    is ProgramValidationResult.Valid -> parsed.value to "inline"
                }
            }
            !nameParam.isNullOrEmpty() -> {
                if (!GuardedProgramParser.isValidProgramName(nameParam)) {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "program.run 参数 name 格式非法",
                        auditSummary = "program.run 参数非法：name",
                    )
                }
                val stored = store.get(nameParam)
                    ?: return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_PROGRAM_NOT_FOUND,
                        message = "未找到已保存的程序: $nameParam",
                        auditSummary = "program.run 失败：${ErrorCodes.ERR_PROGRAM_NOT_FOUND} ($nameParam)",
                    )
                stored.program to "saved"
            }
            else -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "program.run 需要提供已保存程序 name 或内联 program 对象",
                    auditSummary = "program.run 参数非法：缺少 name/program",
                )
            }
        }

        val rawArgsElem = params["args"] ?: params["arguments"] ?: params["values"]
        val runtimeArgs = when (rawArgsElem) {
            null, is JsonNull -> JsonObject(emptyMap())
            is JsonObject -> rawArgsElem
            else -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "program.run 参数 args 必须为 JSON 对象",
                    auditSummary = "program.run 参数非法：args 非对象",
                )
            }
        }

        // 参数替换与缺参校验：缺参立即拒绝，绝不执行任何步骤
        val substituted = when (val sub = GuardedProgramParser.resolveAndSubstitute(program, runtimeArgs)) {
            is ParamSubstitutionResult.MissingParams -> {
                val missingList = sub.missingNames.joinToString(", ")
                val msg = "program.run 缺少必需参数: $missingList"
                auditLogger(
                    taskId,
                    "program.run.failed",
                    ErrorCodes.ERR_MISSING_PARAM,
                    false,
                    0,
                    "program.run 缺参拒绝：name=${program.name}, missing=[$missingList]",
                )
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_MISSING_PARAM,
                    message = msg,
                    data = buildJsonObject {
                        put("program_name", program.name)
                        put(
                            "missing_params",
                            buildJsonArray {
                                sub.missingNames.forEach { add(JsonPrimitive(it)) }
                            },
                        )
                    },
                    auditSummary = "program.run 缺参拒绝：name=${program.name}, missing=[$missingList]",
                )
            }
            is ParamSubstitutionResult.Success -> sub
        }

        val runStepDelayMs = when (val parsedDelay = GuardedProgramParser.parseOptionalDelayMs(params, "program.run")) {
            is ProgramValidationResult.Invalid -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "program.run 参数非法：${parsedDelay.message}",
                    auditSummary = "program.run 参数非法：${parsedDelay.message}",
                )
            }
            is ProgramValidationResult.Valid -> parsedDelay.value
        }

        val totalSteps = substituted.steps.size
        val runStartedAtMs = nowMsProvider()
        auditLogger(
            taskId,
            "program.run.start",
            ErrorCodes.OK,
            false,
            0,
            "program.run 开始：name=${program.name}, source=$source, steps=$totalSteps, started_at_ms=$runStartedAtMs",
        )

        val stepSummaries = ArrayList<JsonObject>(totalSteps)
        var anyStepRequiredApproval = false
        var totalRedactedCount = 0
        val sensitiveLiterals = collectSensitiveLiterals(substituted.sensitiveParamNames, runtimeArgs, program)

        for ((index, step) in substituted.steps.withIndex()) {
            val stepNumber = index + 1
            val stepStartedAtMs = nowMsProvider()

            // 每步执行前检查一键停用开关
            if (isPausedProvider()) {
                val runFinishedAtMs = nowMsProvider()
                val runDurationMs = (runFinishedAtMs - runStartedAtMs).coerceAtLeast(0L)
                auditLogger(
                    taskId,
                    "program.run.failed",
                    ErrorCodes.ERR_EXECUTOR_PAUSED,
                    true,
                    totalRedactedCount,
                    "program.run 中途停步：name=${program.name}, step=$stepNumber/$totalSteps, code=${ErrorCodes.ERR_EXECUTOR_PAUSED}, duration_ms=$runDurationMs",
                )
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                    message = "执行器已停用，在第 $stepNumber 步(${step.action})中止回放",
                    redactedCount = totalRedactedCount,
                    data = buildFailureData(
                        programName = program.name,
                        totalSteps = totalSteps,
                        failedStepIndex = index,
                        failedAction = step.action,
                        completedSummaries = stepSummaries,
                        startedAtMs = runStartedAtMs,
                        finishedAtMs = runFinishedAtMs,
                        durationMs = runDurationMs,
                    ),
                    auditSummary = "program.run 失败：name=${program.name}, step=$stepNumber/$totalSteps, code=${ErrorCodes.ERR_EXECUTOR_PAUSED}, duration_ms=$runDurationMs",
                    localRequiresApproval = true,
                )
            }

            // Step A: 校验 expect 前置条件（条件不符立即停步，绝不盲点）
            var expectMatched: Boolean? = null
            var verifiedExpectDisplayId: Int? = null
            var verifiedExpectPayload: UiTreePayload? = null
            var verifiedExpectAtMs = 0L
            if (step.expect != null) {
                val effectiveDisplayId = step.expect.displayId
                    ?: (step.params["display_id"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
                    ?: UiSnapshotRegistry.DEFAULT_DISPLAY_ID
                when (val check = verifyExpectation(step.expect, effectiveDisplayId)) {
                    is ExpectCheckResult.Matched -> {
                        expectMatched = true
                        totalRedactedCount += check.redactedCount
                        verifiedExpectDisplayId = effectiveDisplayId
                        verifiedExpectPayload = check.payload
                        verifiedExpectAtMs = check.capturedAtMs
                    }
                    is ExpectCheckResult.Blocked -> {
                        val stepFinishedAtMs = nowMsProvider()
                        val stepDurationMs = (stepFinishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
                        val stepSummary = buildJsonObject {
                            put("step_index", index)
                            put("step_number", stepNumber)
                            put("action", step.action)
                            put("ok", false)
                            put("code", check.errorCode)
                            put("message", scrubPlaintext(check.message, sensitiveLiterals))
                            put("expect_matched", false)
                            put("started_at_ms", stepStartedAtMs)
                            put("finished_at_ms", stepFinishedAtMs)
                            put("duration_ms", stepDurationMs)
                        }
                        stepSummaries.add(stepSummary)
                        auditLogger(
                            taskId,
                            "program.run.step",
                            check.errorCode,
                            true,
                            totalRedactedCount,
                            "program.run 第 $stepNumber/$totalSteps 步(${step.action}) expect 拦截：${check.errorCode}, duration_ms=$stepDurationMs",
                        )
                        val runDurationMs = (stepFinishedAtMs - runStartedAtMs).coerceAtLeast(0L)
                        auditLogger(
                            taskId,
                            "program.run.failed",
                            check.errorCode,
                            true,
                            totalRedactedCount,
                            "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${check.errorCode}, duration_ms=$runDurationMs",
                        )
                        return ActionExecutionOutcome(
                            ok = false,
                            code = check.errorCode,
                            message = "第 $stepNumber 步(${step.action})前置检查被安全策略拦截：${check.message}",
                            redactedCount = totalRedactedCount,
                            data = buildFailureData(
                                programName = program.name,
                                totalSteps = totalSteps,
                                failedStepIndex = index,
                                failedAction = step.action,
                                completedSummaries = stepSummaries,
                                expectedSummary = buildExpectedSummary(step.expect, effectiveDisplayId),
                                actualSummary = buildJsonObject {
                                    put("blocked", true)
                                    put("error_code", check.errorCode)
                                    put("message", check.message)
                                },
                                startedAtMs = runStartedAtMs,
                                finishedAtMs = stepFinishedAtMs,
                                durationMs = runDurationMs,
                            ),
                            auditSummary = "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, code=${check.errorCode}, duration_ms=$runDurationMs",
                            localRequiresApproval = true,
                        )
                    }
                    is ExpectCheckResult.Failed -> {
                        val stepFinishedAtMs = nowMsProvider()
                        val stepDurationMs = (stepFinishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
                        val stepSummary = buildJsonObject {
                            put("step_index", index)
                            put("step_number", stepNumber)
                            put("action", step.action)
                            put("ok", false)
                            put("code", ErrorCodes.ERR_EXPECT_FAILED)
                            put("message", scrubPlaintext(check.reason, sensitiveLiterals))
                            put("expect_matched", false)
                            put("started_at_ms", stepStartedAtMs)
                            put("finished_at_ms", stepFinishedAtMs)
                            put("duration_ms", stepDurationMs)
                        }
                        stepSummaries.add(stepSummary)
                        auditLogger(
                            taskId,
                            "program.run.step",
                            ErrorCodes.ERR_EXPECT_FAILED,
                            false,
                            totalRedactedCount,
                            "program.run 第 $stepNumber/$totalSteps 步(${step.action}) expect 不符停步：${check.reason}, duration_ms=$stepDurationMs",
                        )
                        val runDurationMs = (stepFinishedAtMs - runStartedAtMs).coerceAtLeast(0L)
                        auditLogger(
                            taskId,
                            "program.run.failed",
                            ErrorCodes.ERR_EXPECT_FAILED,
                            anyStepRequiredApproval,
                            totalRedactedCount,
                            "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${ErrorCodes.ERR_EXPECT_FAILED}, duration_ms=$runDurationMs",
                        )
                        return ActionExecutionOutcome(
                            ok = false,
                            code = ErrorCodes.ERR_EXPECT_FAILED,
                            message = "第 $stepNumber 步(${step.action})前置条件不符，已停步：${check.reason}",
                            redactedCount = totalRedactedCount,
                            data = buildFailureData(
                                programName = program.name,
                                totalSteps = totalSteps,
                                failedStepIndex = index,
                                failedAction = step.action,
                                completedSummaries = stepSummaries,
                                expectedSummary = buildExpectedSummary(step.expect, effectiveDisplayId),
                                actualSummary = check.actualSummary,
                                startedAtMs = runStartedAtMs,
                                finishedAtMs = stepFinishedAtMs,
                                durationMs = runDurationMs,
                            ),
                            auditSummary = "program.run 前置条件失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, duration_ms=$runDurationMs",
                            localRequiresApproval = anyStepRequiredApproval,
                        )
                    }
                }
            }

            // Step B: 复用统一动作分发器执行（所有安全闸门：硬拒绝/黑名单/敏感词本地确认弹窗同样生效）
            val outcome = if (verifiedExpectDisplayId != null && verifiedExpectPayload != null) {
                ExpectTreeReuseContext.withVerifiedTree(
                    displayId = verifiedExpectDisplayId,
                    payload = verifiedExpectPayload,
                    capturedAtMs = verifiedExpectAtMs,
                    snapshotRegistry = snapshotRegistry,
                    nowMsProvider = nowMsProvider,
                ) {
                    stepActionDispatcher(step.action, step.params)
                }
            } else {
                stepActionDispatcher(step.action, step.params)
            }
            val stepFinishedAtMs = nowMsProvider()
            val stepDurationMs = (stepFinishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
            if (outcome.localRequiresApproval) {
                anyStepRequiredApproval = true
            }
            totalRedactedCount += outcome.redactedCount

            val stepSecrets = collectStepSecrets(step, sensitiveLiterals)
            val interStepDelayMs = if (index < totalSteps - 1) {
                (step.delayMs ?: runStepDelayMs ?: program.stepDelayMs)
                    .coerceIn(0L, GuardedProgramParser.MAX_STEP_DELAY_MS)
            } else {
                0L
            }

            val stepSummary = buildStepSummary(
                index = index,
                stepNumber = stepNumber,
                action = step.action,
                outcome = outcome,
                expectMatched = expectMatched,
                stepStartedAtMs = stepStartedAtMs,
                stepFinishedAtMs = stepFinishedAtMs,
                stepDurationMs = stepDurationMs,
                interStepDelayMs = interStepDelayMs,
                secretsToScrub = stepSecrets,
            )
            stepSummaries.add(stepSummary)

            // 审计单步结果（透传白名单诊断字段，绝不记录敏感参数值或输入明文）
            val stepAuditSummary = sanitizeStepAuditSummary(
                stepNumber = stepNumber,
                totalSteps = totalSteps,
                action = step.action,
                outcome = outcome,
                stepSummary = stepSummary,
                hasSensitiveParams = substituted.sensitiveParamNames.isNotEmpty(),
                secretsToScrub = stepSecrets,
            )
            auditLogger(
                taskId,
                "program.run.step",
                outcome.code,
                outcome.localRequiresApproval,
                outcome.redactedCount,
                stepAuditSummary,
            )

            if (!outcome.ok) {
                val runDurationMs = (stepFinishedAtMs - runStartedAtMs).coerceAtLeast(0L)
                auditLogger(
                    taskId,
                    "program.run.failed",
                    outcome.code,
                    anyStepRequiredApproval,
                    totalRedactedCount,
                    "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${outcome.code}, duration_ms=$runDurationMs",
                )
                return ActionExecutionOutcome(
                    ok = false,
                    code = outcome.code,
                    message = "第 $stepNumber 步(${step.action})执行失败(${outcome.code})：${scrubPlaintext(outcome.message, stepSecrets)}",
                    redactedCount = totalRedactedCount,
                    data = buildFailureData(
                        programName = program.name,
                        totalSteps = totalSteps,
                        failedStepIndex = index,
                        failedAction = step.action,
                        completedSummaries = stepSummaries,
                        stepCode = outcome.code,
                        stepMessage = scrubPlaintext(outcome.message, stepSecrets),
                        startedAtMs = runStartedAtMs,
                        finishedAtMs = stepFinishedAtMs,
                        durationMs = runDurationMs,
                    ),
                    auditSummary = "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${outcome.code}, duration_ms=$runDurationMs",
                    localRequiresApproval = anyStepRequiredApproval,
                )
            }

            if (interStepDelayMs > 0L) {
                val delayCompleted = waitInterStepDelay(interStepDelayMs)
                if (!delayCompleted) {
                    val pausedAtMs = nowMsProvider()
                    val runDurationMs = (pausedAtMs - runStartedAtMs).coerceAtLeast(0L)
                    auditLogger(
                        taskId,
                        "program.run.failed",
                        ErrorCodes.ERR_EXECUTOR_PAUSED,
                        true,
                        totalRedactedCount,
                        "program.run 步间等待被停用中断：name=${program.name}, after_step=$stepNumber/$totalSteps, delay_ms=$interStepDelayMs, duration_ms=$runDurationMs",
                    )
                    return ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                        message = "执行器已停用，在第 $stepNumber 步(${step.action})后步间等待期间中止回放",
                        redactedCount = totalRedactedCount,
                        data = buildFailureData(
                            programName = program.name,
                            totalSteps = totalSteps,
                            failedStepIndex = index,
                            failedAction = step.action,
                            completedSummaries = stepSummaries,
                            startedAtMs = runStartedAtMs,
                            finishedAtMs = pausedAtMs,
                            durationMs = runDurationMs,
                        ),
                        auditSummary = "program.run 步间等待停步：name=${program.name}, step=$stepNumber/$totalSteps, code=${ErrorCodes.ERR_EXECUTOR_PAUSED}, duration_ms=$runDurationMs",
                        localRequiresApproval = true,
                    )
                }
            }
        }

        // 所有步骤执行成功：若内联程序指定 save_on_success=true，自动持久化为可回放技能
        var savedAfterRun = false
        if (saveOnSuccess && source == "inline") {
            store.save(program, nowSecProvider())
            savedAfterRun = true
        }

        val runFinishedAtMs = nowMsProvider()
        val runDurationMs = (runFinishedAtMs - runStartedAtMs).coerceAtLeast(0L)
        auditLogger(
            taskId,
            "program.run.end",
            ErrorCodes.OK,
            anyStepRequiredApproval,
            totalRedactedCount,
            "program.run 完成：name=${program.name}, steps=$totalSteps/$totalSteps, saved=$savedAfterRun, duration_ms=$runDurationMs",
        )

        val data = buildJsonObject {
            put("program_name", program.name)
            put("source", source)
            put("total_steps", totalSteps)
            put("completed_steps", totalSteps)
            put("saved", savedAfterRun)
            put("started_at_ms", runStartedAtMs)
            put("finished_at_ms", runFinishedAtMs)
            put("duration_ms", runDurationMs)
            put("steps", buildJsonArray { stepSummaries.forEach { add(it) } })
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            redactedCount = totalRedactedCount,
            data = data,
            auditSummary = "program.run 完成：name=${program.name}, steps=$totalSteps/$totalSteps, saved=$savedAfterRun, duration_ms=$runDurationMs",
            localRequiresApproval = anyStepRequiredApproval,
        )
    }

    private sealed class ExpectCheckResult {
        data class Matched(
            val redactedCount: Int,
            val payload: UiTreePayload,
            val capturedAtMs: Long,
        ) : ExpectCheckResult()
        data class Blocked(val errorCode: String, val message: String) : ExpectCheckResult()
        data class Failed(val reason: String, val actualSummary: JsonObject) : ExpectCheckResult()
    }

    private fun verifyExpectation(
        expect: StepExpectation,
        displayId: Int,
    ): ExpectCheckResult {
        val deadlineMs = nowMsProvider() + expect.timeoutMs.coerceAtLeast(0L)
        var lastReason = "前置条件未满足"
        var lastActual = buildJsonObject { put("display_id", displayId) }

        while (true) {
            when (val capture = uiTreeProvider(displayId)) {
                is UiTreeCaptureResult.Blocked -> {
                    if (!isTransientWindowNotReady(capture)) {
                        return ExpectCheckResult.Blocked(
                            errorCode = capture.errorCode,
                            message = capture.message,
                        )
                    }
                    lastReason = capture.message
                    lastActual = buildJsonObject {
                        put("display_id", displayId)
                        put("transient_error", true)
                        put("error_code", capture.errorCode)
                        put("message", capture.message)
                    }
                }
                is UiTreeCaptureResult.Success -> {
                    val payload = capture.payload
                    val mismatchReasons = evaluateExpectAgainstTree(expect, payload)
                    if (mismatchReasons.isEmpty()) {
                        return ExpectCheckResult.Matched(
                            redactedCount = payload.redactedCount,
                            payload = payload,
                            capturedAtMs = nowMsProvider(),
                        )
                    }
                    lastReason = mismatchReasons.joinToString("; ")
                    lastActual = buildActualSummary(displayId, payload)
                }
            }

            val remainingMs = deadlineMs - nowMsProvider()
            if (remainingMs <= 0L) {
                return ExpectCheckResult.Failed(reason = lastReason, actualSummary = lastActual)
            }
            if (isPausedProvider()) {
                return ExpectCheckResult.Blocked(
                    errorCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                    message = "执行器已处于一键停用状态",
                )
            }
            val sleepDuration = minOf(expectPollIntervalMs, remainingMs)
            if (sleepDuration > 0L) {
                sleepMs(sleepDuration)
            }
        }
    }

    private fun isTransientWindowNotReady(capture: UiTreeCaptureResult.Blocked): Boolean {
        return when (capture.errorCode) {
            ErrorCodes.ERR_ACTION_FAILED -> {
                !capture.message.contains("Android 11")
            }
            ErrorCodes.ERR_ACCESSIBILITY_INACTIVE -> {
                capture.message.contains("窗口") || capture.message.contains("未就绪")
            }
            else -> false
        }
    }

    private fun evaluateExpectAgainstTree(
        expect: StepExpectation,
        payload: UiTreePayload,
    ): List<String> {
        val mismatches = ArrayList<String>(3)
        if (!expect.fingerprint.isNullOrBlank() && payload.fingerprint != expect.fingerprint) {
            mismatches.add("fingerprint 不匹配(期望=${expect.fingerprint}, 实际=${payload.fingerprint})")
        }
        if (!expect.ref.isNullOrBlank()) {
            val hasRef = payload.nodes.any { it.ref == expect.ref }
            if (!hasRef) {
                mismatches.add("未找到期望元素 ref=${expect.ref}")
            }
        }
        if (!expect.text.isNullOrBlank()) {
            val targetText = expect.text
            val hasText = payload.nodes.any { node ->
                (node.text?.contains(targetText) == true) ||
                    (node.contentDescription?.contains(targetText) == true)
            }
            if (!hasText) {
                mismatches.add("当前界面未找到期望文本 \"$targetText\"")
            }
        }
        return mismatches
    }

    private fun buildExpectedSummary(
        expect: StepExpectation,
        displayId: Int,
    ): JsonObject = buildJsonObject {
        put("display_id", displayId)
        expect.text?.let { put("text", it) }
        expect.ref?.let { put("ref", it) }
        expect.fingerprint?.let { put("fingerprint", it) }
        if (expect.timeoutMs > 0L) {
            put("timeout_ms", expect.timeoutMs)
        }
    }

    private fun buildActualSummary(
        displayId: Int,
        payload: UiTreePayload,
    ): JsonObject {
        val sampleTexts = payload.nodes
            .mapNotNull { it.text?.trim()?.takeIf { t -> t.isNotEmpty() } ?: it.contentDescription?.trim()?.takeIf { d -> d.isNotEmpty() } }
            .distinct()
            .take(8)
        return buildJsonObject {
            put("display_id", displayId)
            put("package_name", payload.packageName.orEmpty())
            put("activity_class", payload.activityClassName.orEmpty())
            put("fingerprint", payload.fingerprint)
            put("node_count", payload.nodeCount)
            put("ref_count", payload.refCount)
            put(
                "sample_texts",
                buildJsonArray {
                    sampleTexts.forEach { add(JsonPrimitive(it.take(48))) }
                },
            )
        }
    }

    private fun buildFailureData(
        programName: String,
        totalSteps: Int,
        failedStepIndex: Int,
        failedAction: String,
        completedSummaries: List<JsonObject>,
        expectedSummary: JsonObject? = null,
        actualSummary: JsonObject? = null,
        stepCode: String? = null,
        stepMessage: String? = null,
        startedAtMs: Long? = null,
        finishedAtMs: Long? = null,
        durationMs: Long? = null,
    ): JsonObject = buildJsonObject {
        put("program_name", programName)
        put("total_steps", totalSteps)
        put("failed_step", failedStepIndex)
        put("failed_step_number", failedStepIndex + 1)
        put("failed_action", failedAction)
        put("completed_steps", failedStepIndex)
        if (startedAtMs != null) put("started_at_ms", startedAtMs)
        if (finishedAtMs != null) put("finished_at_ms", finishedAtMs)
        if (durationMs != null) put("duration_ms", durationMs)
        if (stepCode != null) put("step_code", stepCode)
        if (stepMessage != null) put("step_message", stepMessage)
        if (expectedSummary != null) put("expected", expectedSummary)
        if (actualSummary != null) put("actual", actualSummary)
        put("steps", buildJsonArray { completedSummaries.forEach { add(it) } })
    }

    private fun buildParamMetadataArray(paramDefs: List<ProgramParamDef>): JsonArray = buildJsonArray {
        for (def in paramDefs) {
            add(
                buildJsonObject {
                    put("name", def.name)
                    put("required", def.required)
                    put("sensitive", def.sensitive)
                    put("has_default", def.defaultValue != null && def.defaultValue !is JsonNull)
                    if (!def.description.isNullOrBlank()) {
                        put("description", def.description)
                    }
                },
            )
        }
    }

    private fun waitInterStepDelay(delayMs: Long): Boolean {
        if (delayMs <= 0L) return true
        val deadlineMs = nowMsProvider() + delayMs
        var sleptMs = 0L
        while (true) {
            if (isPausedProvider()) {
                return false
            }
            val remainingByClock = deadlineMs - nowMsProvider()
            val remainingBySlept = delayMs - sleptMs
            val remainingMs = minOf(remainingByClock, remainingBySlept)
            if (remainingMs <= 0L) {
                return true
            }
            val chunk = minOf(expectPollIntervalMs.coerceAtLeast(1L), remainingMs)
            sleepMs(chunk)
            sleptMs += chunk
        }
    }

    private fun collectSensitiveLiterals(
        sensitiveParamNames: Set<String>,
        runtimeArgs: JsonObject,
        program: GuardedProgram,
    ): List<String> {
        if (sensitiveParamNames.isEmpty()) return emptyList()
        val out = LinkedHashSet<String>()
        for (name in sensitiveParamNames) {
            (runtimeArgs[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?.takeIf { it.isNotEmpty() }
                ?.let { out.add(it) }
            val def = program.params.firstOrNull { it.name == name }
            (def?.defaultValue as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?.takeIf { it.isNotEmpty() }
                ?.let { out.add(it) }
        }
        return out.toList()
    }

    private fun collectStepSecrets(
        step: ProgramStep,
        sensitiveLiterals: List<String>,
    ): List<String> {
        val out = LinkedHashSet<String>(sensitiveLiterals)
        if (step.action == "display.input" || step.action == "ui.input") {
            (step.params["text"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?.takeIf { it.isNotEmpty() }
                ?.let { out.add(it) }
        }
        return out.toList()
    }

    private fun scrubPlaintext(raw: String, secrets: List<String>): String {
        if (raw.isEmpty() || secrets.isEmpty()) return raw
        var sanitized = raw
        for (secret in secrets.sortedByDescending { it.length }) {
            if (secret.isEmpty()) continue
            if (secret.length >= 3) {
                sanitized = sanitized.replace(secret, "[REDACTED]")
            } else {
                if (sanitized == secret) {
                    sanitized = "[REDACTED]"
                } else {
                    sanitized = sanitized
                        .replace("text=$secret", "text=[REDACTED]")
                        .replace("text=\"$secret\"", "text=\"[REDACTED]\"")
                }
            }
        }
        return sanitized
    }

    private fun buildStepSummary(
        index: Int,
        stepNumber: Int,
        action: String,
        outcome: ActionExecutionOutcome,
        expectMatched: Boolean?,
        stepStartedAtMs: Long,
        stepFinishedAtMs: Long,
        stepDurationMs: Long,
        interStepDelayMs: Long,
        secretsToScrub: List<String>,
    ): JsonObject {
        val data = outcome.data
        val focusObj = data["focus"] as? JsonObject
        val imeFocusObj = data["ime_focus"] as? JsonObject
        val baselineObj = imeFocusObj?.get("baseline") as? JsonObject
        val finalStateObj = imeFocusObj?.get("final_state") as? JsonObject

        val effectiveStartedAt = data.longField("started_at_ms") ?: stepStartedAtMs
        val effectiveFinishedAt = data.longField("finished_at_ms") ?: stepFinishedAtMs
        val effectiveDuration = data.longField("duration_ms") ?: stepDurationMs

        return buildJsonObject {
            put("step_index", index)
            put("step_number", stepNumber)
            put("action", action)
            put("ok", outcome.ok)
            put("code", outcome.code)
            put("message", scrubPlaintext(outcome.message, secretsToScrub))
            if (expectMatched != null) {
                put("expect_matched", expectMatched)
            }
            put("started_at_ms", effectiveStartedAt)
            put("finished_at_ms", effectiveFinishedAt)
            put("duration_ms", effectiveDuration)
            if (interStepDelayMs > 0L) {
                put("delay_ms", interStepDelayMs)
            }

            copyWhitelistedKeys(data, TOP_LEVEL_DIAGNOSTIC_KEYS)

            val resolvedLaunchApi = data.stringField("launch_api") ?: focusObj?.stringField("launch_api")
            if (resolvedLaunchApi != null && !data.containsKey("launch_api")) {
                put("launch_api", resolvedLaunchApi)
            }
            val resolvedTaskReused = data.booleanField("task_reused") ?: focusObj?.booleanField("task_reused")
            if (resolvedTaskReused != null && !data.containsKey("task_reused")) {
                put("task_reused", resolvedTaskReused)
            }
            val resolvedTaskId = data.intField("task_id") ?: focusObj?.intField("task_id")
            if (resolvedTaskId != null && !data.containsKey("task_id")) {
                put("task_id", resolvedTaskId)
            }

            val focusedBefore = data.intField("focused_display_id_before")
                ?: focusObj?.intField("focused_display_id_before")
                ?: imeFocusObj?.intField("focused_display_id_before")
                ?: baselineObj?.intField("focused_display_id")
            val focusedAfter = data.intField("focused_display_id_after")
                ?: focusObj?.intField("focused_display_id_after")
                ?: imeFocusObj?.intField("focused_display_id_after")
                ?: finalStateObj?.intField("focused_display_id")
            if (focusedBefore != null && !data.containsKey("focused_display_id_before")) {
                put("focused_display_id_before", focusedBefore)
            }
            if (focusedAfter != null && !data.containsKey("focused_display_id_after")) {
                put("focused_display_id_after", focusedAfter)
            }

            val d0PkgBefore = data.stringField("display0_package_before")
                ?: focusObj?.stringField("display0_package_before")
                ?: imeFocusObj?.stringField("display0_package_before")
                ?: baselineObj?.stringField("display0_package")
                ?: baselineObj?.stringField("focused_window_package")
            val d0PkgAfter = data.stringField("display0_package_after")
                ?: focusObj?.stringField("display0_package_after")
                ?: imeFocusObj?.stringField("display0_package_after")
                ?: finalStateObj?.stringField("display0_package")
                ?: finalStateObj?.stringField("focused_window_package")
            val d0Pkg = data.stringField("display0_package") ?: d0PkgAfter ?: d0PkgBefore
            if (d0PkgBefore != null && !data.containsKey("display0_package_before")) put("display0_package_before", d0PkgBefore)
            if (d0PkgAfter != null && !data.containsKey("display0_package_after")) put("display0_package_after", d0PkgAfter)
            if (d0Pkg != null && !data.containsKey("display0_package")) put("display0_package", d0Pkg)

            val imeDispBefore = data.intField("ime_display_id_before")
                ?: focusObj?.intField("ime_display_id_before")
                ?: imeFocusObj?.intField("ime_display_id_before")
                ?: baselineObj?.intField("ime_display_id")
            val imeDispAfter = data.intField("ime_display_id_after")
                ?: focusObj?.intField("ime_display_id_after")
                ?: imeFocusObj?.intField("ime_display_id_after")
                ?: finalStateObj?.intField("ime_display_id")
            val imeDisp = data.intField("ime_display_id") ?: imeDispAfter ?: imeDispBefore
            if (imeDispBefore != null && !data.containsKey("ime_display_id_before")) put("ime_display_id_before", imeDispBefore)
            if (imeDispAfter != null && !data.containsKey("ime_display_id_after")) put("ime_display_id_after", imeDispAfter)
            if (imeDisp != null && !data.containsKey("ime_display_id")) put("ime_display_id", imeDisp)

            val imeWinBefore = data.stringField("ime_focused_window_package_before")
                ?: focusObj?.stringField("ime_focused_window_package_before")
                ?: imeFocusObj?.stringField("ime_focused_window_package_before")
                ?: baselineObj?.stringField("ime_focused_window_package")
            val imeWinAfter = data.stringField("ime_focused_window_package_after")
                ?: focusObj?.stringField("ime_focused_window_package_after")
                ?: imeFocusObj?.stringField("ime_focused_window_package_after")
                ?: finalStateObj?.stringField("ime_focused_window_package")
            val imeWin = data.stringField("ime_focused_window_package") ?: imeWinAfter ?: imeWinBefore
            if (imeWinBefore != null && !data.containsKey("ime_focused_window_package_before")) put("ime_focused_window_package_before", imeWinBefore)
            if (imeWinAfter != null && !data.containsKey("ime_focused_window_package_after")) put("ime_focused_window_package_after", imeWinAfter)
            if (imeWin != null && !data.containsKey("ime_focused_window_package")) put("ime_focused_window_package", imeWin)

            val imeBoundBefore = data.booleanField("ime_bound_to_method_before")
                ?: focusObj?.booleanField("ime_bound_to_method_before")
                ?: imeFocusObj?.booleanField("ime_bound_to_method_before")
                ?: baselineObj?.booleanField("ime_bound_to_method")
            val imeBoundAfter = data.booleanField("ime_bound_to_method_after")
                ?: focusObj?.booleanField("ime_bound_to_method_after")
                ?: imeFocusObj?.booleanField("ime_bound_to_method_after")
                ?: finalStateObj?.booleanField("ime_bound_to_method")
            val imeBound = data.booleanField("ime_bound_to_method") ?: imeBoundAfter ?: imeBoundBefore
            if (imeBoundBefore != null && !data.containsKey("ime_bound_to_method_before")) put("ime_bound_to_method_before", imeBoundBefore)
            if (imeBoundAfter != null && !data.containsKey("ime_bound_to_method_after")) put("ime_bound_to_method_after", imeBoundAfter)
            if (imeBound != null && !data.containsKey("ime_bound_to_method")) put("ime_bound_to_method", imeBound)

            val imeShownBefore = data.booleanField("ime_input_shown_before")
                ?: focusObj?.booleanField("ime_input_shown_before")
                ?: imeFocusObj?.booleanField("ime_input_shown_before")
                ?: baselineObj?.booleanField("ime_input_shown")
            val imeShownAfter = data.booleanField("ime_input_shown_after")
                ?: focusObj?.booleanField("ime_input_shown_after")
                ?: imeFocusObj?.booleanField("ime_input_shown_after")
                ?: finalStateObj?.booleanField("ime_input_shown")
            val imeShown = data.booleanField("ime_input_shown") ?: imeShownAfter ?: imeShownBefore
            if (imeShownBefore != null && !data.containsKey("ime_input_shown_before")) put("ime_input_shown_before", imeShownBefore)
            if (imeShownAfter != null && !data.containsKey("ime_input_shown_after")) put("ime_input_shown_after", imeShownAfter)
            if (imeShown != null && !data.containsKey("ime_input_shown")) put("ime_input_shown", imeShown)

            if (focusObj != null) {
                put("focus", filterFocusObject(focusObj))
            }
            if (imeFocusObj != null) {
                put("ime_focus", filterImeFocusObject(imeFocusObj))
            }
            val wakeObj = data["wake"] as? JsonObject
            if (wakeObj != null) {
                put("wake", filterKeys(wakeObj, WAKE_DIAGNOSTIC_KEYS))
            }
            val switchAppBounceObj = data["switch_app_bounce"] as? JsonObject
            if (switchAppBounceObj != null) {
                put("switch_app_bounce", filterKeys(switchAppBounceObj, SWITCH_APP_BOUNCE_KEYS))
            }
        }
    }

    private fun JsonObjectBuilder.copyWhitelistedKeys(source: JsonObject, keys: Set<String>) {
        for (key in keys) {
            val elem = source[key] ?: continue
            if (elem is JsonPrimitive) {
                put(key, elem)
            }
        }
    }

    private fun filterKeys(source: JsonObject, allowedKeys: Set<String>): JsonObject = buildJsonObject {
        for (key in allowedKeys) {
            val elem = source[key] ?: continue
            if (elem is JsonPrimitive) {
                put(key, elem)
            }
        }
    }

    private fun filterFocusObject(focusObj: JsonObject): JsonObject = buildJsonObject {
        copyWhitelistedKeys(focusObj, FOCUS_DIAGNOSTIC_KEYS)
        val attempts = focusObj["restore_attempts"] as? JsonArray
        if (attempts != null) {
            put(
                "restore_attempts",
                buildJsonArray {
                    for (item in attempts) {
                        val obj = item as? JsonObject ?: continue
                        add(filterKeys(obj, RESTORE_ATTEMPT_KEYS))
                    }
                },
            )
        }
    }

    private fun filterImeFocusObject(imeFocusObj: JsonObject): JsonObject = buildJsonObject {
        copyWhitelistedKeys(imeFocusObj, IME_FOCUS_TOP_KEYS)
        (imeFocusObj["baseline"] as? JsonObject)?.let {
            put("baseline", filterKeys(it, FOCUS_IME_STATE_KEYS))
        }
        (imeFocusObj["final_state"] as? JsonObject)?.let {
            put("final_state", filterKeys(it, FOCUS_IME_STATE_KEYS))
        }
        (imeFocusObj["rechecks"] as? JsonArray)?.let { rechecks ->
            put(
                "rechecks",
                buildJsonArray {
                    for (item in rechecks) {
                        val snapObj = item as? JsonObject ?: continue
                        add(
                            buildJsonObject {
                                copyWhitelistedKeys(snapObj, RECHECK_STAGE_KEYS)
                                (snapObj["drift_reasons"] as? JsonArray)?.let { reasons ->
                                    put(
                                        "drift_reasons",
                                        buildJsonArray {
                                            for (r in reasons) {
                                                val p = r as? JsonPrimitive ?: continue
                                                if (p.isString) add(p)
                                            }
                                        },
                                    )
                                }
                                (snapObj["state"] as? JsonObject)?.let { stateObj ->
                                    put("state", filterKeys(stateObj, FOCUS_IME_STATE_KEYS))
                                }
                                (snapObj["recovery"] as? JsonObject)?.let { recObj ->
                                    put(
                                        "recovery",
                                        buildJsonObject {
                                            copyWhitelistedKeys(recObj, IME_RECOVERY_KEYS)
                                            (recObj["state_after"] as? JsonObject)?.let { afterObj ->
                                                put("state_after", filterKeys(afterObj, FOCUS_IME_STATE_KEYS))
                                            }
                                        },
                                    )
                                }
                            },
                        )
                    }
                },
            )
        }
    }

    private fun sanitizeStepAuditSummary(
        stepNumber: Int,
        totalSteps: Int,
        action: String,
        outcome: ActionExecutionOutcome,
        stepSummary: JsonObject,
        hasSensitiveParams: Boolean,
        secretsToScrub: List<String>,
    ): String {
        val status = if (outcome.ok) "成功" else "失败(${outcome.code})"
        val diagFields = formatWhitelistedStepDiagnostics(stepSummary)
        val rawAudit = outcome.auditSummary.trim()
        return if (hasSensitiveParams || action == "ui.input" || action == "display.input") {
            if (diagFields.isNotEmpty()) {
                scrubPlaintext("program.run 第 $stepNumber/$totalSteps 步 $action $status：$diagFields", secretsToScrub)
            } else {
                "program.run 第 $stepNumber/$totalSteps 步 $action $status"
            }
        } else {
            val cleanedRaw = scrubPlaintext(rawAudit, secretsToScrub)
            val suffix = when {
                cleanedRaw.isNotEmpty() && diagFields.isNotEmpty() -> "$cleanedRaw; $diagFields"
                cleanedRaw.isNotEmpty() -> cleanedRaw
                else -> diagFields
            }
            if (suffix.isNotEmpty()) {
                "program.run 第 $stepNumber/$totalSteps 步 $action $status：$suffix"
            } else {
                "program.run 第 $stepNumber/$totalSteps 步 $action $status"
            }
        }
    }

    private fun formatWhitelistedStepDiagnostics(stepSummary: JsonObject): String {
        val parts = ArrayList<String>(16)
        stepSummary.intField("display_id")?.let { parts.add("display_id=$it") }
        stepSummary.longField("duration_ms")?.let { parts.add("duration_ms=$it") }
        stepSummary.longField("started_at_ms")?.let { parts.add("started_at_ms=$it") }
        stepSummary.longField("finished_at_ms")?.let { parts.add("finished_at_ms=$it") }
        stepSummary.longField("delay_ms")?.let { parts.add("delay_ms=$it") }
        stepSummary.stringField("launch_api")?.let { parts.add("launch_api=$it") }
        stepSummary.booleanField("task_reused")?.let { parts.add("task_reused=$it") }
        stepSummary.intField("text_length")?.let { parts.add("text_length=$it") }
        stepSummary.booleanField("allow_focus_fallback")?.let { parts.add("allow_focus_fallback=$it") }
        stepSummary.stringField("input_path")?.let { parts.add("input_path=$it") }
        stepSummary.booleanField("target_was_focused")?.let { parts.add("target_was_focused=$it") }
        stepSummary.stringField("selection_path")?.let { parts.add("selection_path=$it") }
        val focusedBefore = stepSummary.intField("focused_display_id_before")
        val focusedAfter = stepSummary.intField("focused_display_id_after")
        if (focusedBefore != null || focusedAfter != null) {
            parts.add("focused_display=$focusedBefore->$focusedAfter")
        }
        stepSummary.stringField("display0_package")?.let { parts.add("d0_pkg=$it") }
        stepSummary.intField("ime_display_id")?.let { parts.add("ime_display=$it") }
        stepSummary.stringField("ime_focused_window_package")?.let { parts.add("ime_win=$it") }
        stepSummary.booleanField("ime_bound_to_method")?.let { parts.add("ime_bound=$it") }
        stepSummary.booleanField("ime_input_shown")?.let { parts.add("ime_shown=$it") }
        val imeFocusObj = stepSummary["ime_focus"] as? JsonObject
        val rechecks = imeFocusObj?.get("rechecks") as? JsonArray
        if (rechecks != null && rechecks.isNotEmpty()) {
            val recheckSummary = rechecks.mapNotNull { elem ->
                val obj = elem as? JsonObject ?: return@mapNotNull null
                val d = obj.longField("delay_ms") ?: return@mapNotNull null
                val avail = obj.booleanField("probe_available") ?: false
                val drift = obj.booleanField("drift_detected") ?: false
                val stateLabel = when {
                    !avail -> "unavail"
                    drift -> "drift"
                    else -> "ok"
                }
                val imeDisp = (obj["state"] as? JsonObject)?.intField("ime_display_id")?.let { "@ime=$it" }.orEmpty()
                "${d}ms:$stateLabel$imeDisp"
            }.joinToString(",")
            if (recheckSummary.isNotEmpty()) {
                parts.add("rechecks=[$recheckSummary]")
            }
        }
        return parts.joinToString(", ")
    }

    private fun JsonObject.stringField(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.content else null
    }

    private fun JsonObject.intField(key: String): Int? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (!prim.isString) prim.intOrNull else null
    }

    private fun JsonObject.longField(key: String): Long? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (!prim.isString) prim.longOrNull else null
    }

    private fun JsonObject.booleanField(key: String): Boolean? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (!prim.isString) prim.booleanOrNull else null
    }

    companion object {
        const val DEFAULT_EXPECT_POLL_INTERVAL_MS = 200L

        private val TOP_LEVEL_DIAGNOSTIC_KEYS = setOf(
            "display_id",
            "destroyed",
            "text_length",
            "allow_focus_fallback",
            "input_path",
            "target_was_focused",
            "selection_path",
            "focus_mode",
            "launch_api",
            "task_reused",
            "task_id",
            "restore_api",
            "migrate_policy",
            "migration_attempted",
            "migrated_task_count",
            "destroyed_task_count",
            "skipped_task_count",
            "failed_task_count",
            "migration_degraded",
            "migration_api",
            "display0_foreground_restored",
            "display0_foreground_verified",
            "display0_foreground_target_task_id",
            "display0_foreground_actual_task_id",
            "display0_focus_restored",
            "display0_focus_recheck_drifted",
            "focused_display_id_before",
            "focused_display_id_after",
            "display0_package_before",
            "display0_package_after",
            "display0_package",
            "ime_display_id_before",
            "ime_display_id_after",
            "ime_display_id",
            "ime_focused_window_package_before",
            "ime_focused_window_package_after",
            "ime_focused_window_package",
            "ime_bound_to_method_before",
            "ime_bound_to_method_after",
            "ime_bound_to_method",
            "ime_input_shown_before",
            "ime_input_shown_after",
            "ime_input_shown",
            "ime_input_shown_preserved",
            "ime_healthy_after",
            "ime_connection_healthy_after",
            "focus_drift_detected",
            "ime_desync_detected",
            "switch_app_bounce_triggered",
            "switch_app_bounce_reason",
            "switch_app_bounce_skip_reason",
            "switch_app_bounce_delay_ms",
            "switch_app_bounce_succeeded",
        )

        private val FOCUS_DIAGNOSTIC_KEYS = setOf(
            "mode",
            "task_reused",
            "task_id",
            "launch_api",
            "intent_flags",
            "intent_flags_hex",
            "launch_behind_requested",
            "launch_behind_applied",
            "launch_behind_api",
            "launch_behind_fallback",
            "restore_attempted",
            "restore_succeeded",
            "restore_degraded",
            "restore_api",
            "task_appearance_confirmed",
            "task_appearance_wait_ms",
            "display0_task_id_before",
            "display0_package_before",
            "display0_package_after",
            "focused_display_id_before",
            "focused_display_id_after",
            "focus_drift_detected",
            "ime_desync_detected",
            "ime_healthy_after",
            "ime_connection_healthy_after",
            "ime_input_shown_preserved",
            "ime_input_shown_before",
            "ime_input_shown_after",
            "ime_display_id_before",
            "ime_display_id_after",
            "ime_focused_window_package_before",
            "ime_focused_window_package_after",
            "ime_bound_to_method_before",
            "ime_bound_to_method_after",
            "move_task_to_front",
        )

        private val RESTORE_ATTEMPT_KEYS = setOf(
            "api",
            "ok",
            "skipped",
            "error",
            "focused_display_id_after",
        )

        private val IME_FOCUS_TOP_KEYS = setOf(
            "probe_available",
            "drift_detected",
            "recovery_triggered",
            "recovery_succeeded",
            "bounce_triggered",
            "bounce_succeeded",
            "bounce_trigger_reason",
            "bounce_strategy",
            "overlay_type",
            "overlay_triggered",
            "overlay_added",
            "overlay_window_focused",
            "overlay_removed",
            "overlay_dwell_ms",
            "overlay_error",
            "final_binding_healthy",
            "ime_input_shown_preserved",
            "focused_display_id_before",
            "focused_display_id_after",
            "display0_package_before",
            "display0_package_after",
            "ime_display_id_before",
            "ime_display_id_after",
            "ime_focused_window_package_before",
            "ime_focused_window_package_after",
            "ime_bound_to_method_before",
            "ime_bound_to_method_after",
            "ime_input_shown_before",
            "ime_input_shown_after",
        )

        private val FOCUS_IME_STATE_KEYS = setOf(
            "available",
            "focused_display_id",
            "display0_task_id",
            "display0_package",
            "focused_root_task_id",
            "focused_root_task_display_id",
            "focused_root_task_package",
            "focused_window_package",
            "ime_display_id",
            "ime_focused_window_package",
            "ime_focused_window_present",
            "ime_bound_to_method",
            "ime_input_shown",
            "ime_show_requested",
        )

        private val RECHECK_STAGE_KEYS = setOf(
            "delay_ms",
            "probe_available",
            "drift_detected",
            "focus_drifted",
            "ime_binding_drifted",
            "ime_input_shown_hidden",
            "recovery_triggered",
        )

        private val IME_RECOVERY_KEYS = setOf(
            "virtual_display_id",
            "attempted",
            "recovered",
            "degraded",
            "trigger_reason",
            "regular_restore_attempted",
            "regular_restore_succeeded",
            "regular_restore_api",
            "bounce_triggered",
            "bounce_trigger_reason",
            "bounce_succeeded",
            "bounce_strategy",
            "bounce_error",
            "overlay_type",
            "overlay_triggered",
            "overlay_added",
            "overlay_window_focused",
            "overlay_removed",
            "overlay_dwell_ms",
            "overlay_error",
            "ime_input_shown_after",
            "ime_input_shown_preserved",
            "skipped_reason",
        )

        private val WAKE_DIAGNOSTIC_KEYS = setOf(
            "attempted",
            "woken",
            "degraded",
            "api",
            "reason",
            "display_state_before",
            "display_state_after",
        )

        private val SWITCH_APP_BOUNCE_KEYS = setOf(
            "evaluated",
            "move_task_to_front",
            "triggered",
            "succeeded",
            "reason",
            "skip_reason",
            "delay_ms",
            "cooldown_ms",
            "cooldown_remaining_ms",
            "strategy",
            "overlay_type",
            "overlay_added",
            "overlay_window_focused",
            "overlay_removed",
            "overlay_dwell_ms",
            "overlay_force_removed",
            "overlay_force_remove_reason",
            "overlay_error",
            "ime_input_shown_after",
            "ime_input_shown_preserved_after",
        )

        private fun defaultUiTreeProvider(displayId: Int): UiTreeCaptureResult {
            val service = ExecutorRuntimeState.currentAccessibilityService()
                ?: return UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACCESSIBILITY_INACTIVE,
                    message = "无障碍服务未开启或尚未绑定，无法校验前置条件",
                )
            return if (displayId == UiSnapshotRegistry.DEFAULT_DISPLAY_ID) {
                service.captureActiveWindowTree(maxNodes = UiTreeExtractor.DEFAULT_MAX_NODES)
            } else {
                service.captureDisplayWindowTree(displayId = displayId, maxNodes = UiTreeExtractor.DEFAULT_MAX_NODES)
            }
        }

        private fun defaultSleepMs(durationMs: Long) {
            if (durationMs <= 0L) return
            try {
                Thread.sleep(durationMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }
}
