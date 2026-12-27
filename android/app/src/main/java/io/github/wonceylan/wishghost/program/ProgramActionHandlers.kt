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

    fun executeProgramAction(
        taskId: String,
        action: String,
        params: JsonObject,
        deadlineAtMs: Long?,
    ): ActionExecutionOutcome = executeProgramAction(taskId, action, params)
}

/**
 * Guarded Programs 协议处理器（含第三批下半控制流、变量、硬封顶与触发器管理）：
 * - program.save：校验并持久化保存程序（兼容旧版线性定义，新增 wait_for / if / loop / set_var / variables / on_fail 可选字段）；
 * - program.list：列出已保存程序元数据 + 控制流/条件摘要 + 触发器摘要（绝不回传敏感参数值、默认值或触发器参数值）；
 * - program.delete：按名称删除已保存程序，并联动清理其绑定触发器与 AlarmManager 闹钟；
 * - program.trigger：绑定/列出/删除/启用/停用定时（AlarmManager）、通知关键词、应用打开触发器（默认关）；
 * - program.run：支持按名称回放或一次性下发内联程序（可选 save_on_success），
 *   运行时执行参数与变量解析、wait_for / if / loop / on_fail 控制流、总步数/总时长/循环上限硬封顶，
 *   所有动作步骤仍经统一 stepActionDispatcher 过全部安全闸门（硬拒绝/黑名单/敏感确认弹窗/一键停用）并全链路审计。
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
    private val defaultRunTimeoutMs: Long = DEFAULT_RUN_TIMEOUT_MS,
    private val triggerCoordinator: ProgramTriggerCoordinator? = null,
) : ProgramActionExecutor {

    private val fallbackTriggerCoordinator: ProgramTriggerCoordinator by lazy {
        ProgramTriggerCoordinator(
            programStore = store,
            triggerStore = InMemoryProgramTriggerStore(),
            isPausedProvider = isPausedProvider,
            auditLogger = auditLogger,
            programRunner = { tId, progName, progArgs, trigVars ->
                executeTriggeredProgram(
                    taskId = tId,
                    programName = progName,
                    args = progArgs,
                    triggerContextVars = trigVars,
                )
            },
            nowMsProvider = nowMsProvider,
            nowSecProvider = nowSecProvider,
        )
    }

    private fun effectiveTriggerCoordinator(): ProgramTriggerCoordinator =
        triggerCoordinator ?: fallbackTriggerCoordinator

    override fun executeProgramAction(
        taskId: String,
        action: String,
        params: JsonObject,
    ): ActionExecutionOutcome = executeProgramAction(
        taskId = taskId,
        action = action,
        params = params,
        deadlineAtMs = null,
    )

    override fun executeProgramAction(
        taskId: String,
        action: String,
        params: JsonObject,
        deadlineAtMs: Long?,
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
            "program.run" -> handleRun(taskId, params, deadlineAtMs, emptyMap())
            "program.trigger" -> effectiveTriggerCoordinator().handleTriggerAction(params)
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的程序动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    /**
     * 供触发器协调器回调执行已保存程序（注入受控触发上下文变量，走同一执行与安全审计管线）。
     */
    fun executeTriggeredProgram(
        taskId: String,
        programName: String,
        args: JsonObject = JsonObject(emptyMap()),
        triggerContextVars: Map<String, JsonPrimitive> = emptyMap(),
        deadlineAtMs: Long? = null,
    ): ActionExecutionOutcome {
        val runParams = buildJsonObject {
            put("name", programName)
            if (args.isNotEmpty()) {
                put("args", args)
            }
        }
        return handleRun(
            taskId = taskId,
            params = runParams,
            explicitDeadlineAtMs = deadlineAtMs,
            triggerContextVars = triggerContextVars,
        )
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
            put("params", buildParamMetadataArray(stored.program.params))
            put("control_flow", GuardedProgramParser.summarizeControlFlow(stored.program))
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
        val coordinator = effectiveTriggerCoordinator()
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
                        // 新增条件/控制流摘要与触发器摘要（旧消费端可安全忽略）
                        put("control_flow", GuardedProgramParser.summarizeControlFlow(stored.program))
                        put("triggers", coordinator.summarizeForProgram(stored.program.name))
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

        val deletedTriggers = effectiveTriggerCoordinator().deleteTriggersForProgram(name)
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = buildJsonObject {
                put("name", name)
                put("deleted", true)
                put("deleted_triggers", deletedTriggers)
            },
            auditSummary = "program.delete 成功：name=$name, deleted_triggers=$deletedTriggers",
        )
    }

    private class RunExecutionState(
        val taskId: String,
        val program: GuardedProgram,
        val source: String,
        val totalStaticSteps: Int,
        val runStartedAtMs: Long,
        val effectiveDeadlineAtMs: Long,
        val effectiveMaxTotalSteps: Int,
        val runStepDelayMs: Long?,
        val vars: LinkedHashMap<String, JsonElement>,
        val sensitiveLiterals: List<String>,
        val hasSensitiveParams: Boolean,
    ) {
        val stepSummaries = ArrayList<JsonObject>(totalStaticSteps)
        var anyStepRequiredApproval: Boolean = false
        var totalRedactedCount: Int = 0
        var executedStepCount: Int = 0
        var completedSteps: Int = 0
        var skippedStepCount: Int = 0
    }

    private sealed class BlockExecResult {
        data object Completed : BlockExecResult()
        data object FinishEarly : BlockExecResult()
        data class Aborted(val outcome: ActionExecutionOutcome) : BlockExecResult()
    }

    private sealed class ConditionEvalResult {
        data class Evaluated(
            val matched: Boolean,
            val redactedCount: Int = 0,
            val actualSummary: JsonObject? = null,
        ) : ConditionEvalResult()

        data class Blocked(val errorCode: String, val message: String) : ConditionEvalResult()
    }

    private fun handleRun(
        taskId: String,
        params: JsonObject,
        explicitDeadlineAtMs: Long? = null,
        triggerContextVars: Map<String, JsonPrimitive> = emptyMap(),
    ): ActionExecutionOutcome {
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
        val effectiveMaxTotalSteps = (program.maxTotalSteps ?: GuardedProgramParser.MAX_EXECUTED_STEPS_HARD_CAP)
            .coerceIn(1, GuardedProgramParser.MAX_EXECUTED_STEPS_HARD_CAP)
        val programDurationCapMs = (program.maxDurationMs ?: defaultRunTimeoutMs)
            .coerceIn(1L, GuardedProgramParser.MAX_RUN_DURATION_MS_HARD_CAP)
        val programDeadlineAtMs = runStartedAtMs + programDurationCapMs
        val effectiveDeadlineAtMs = if (explicitDeadlineAtMs != null) {
            minOf(explicitDeadlineAtMs, programDeadlineAtMs)
        } else {
            programDeadlineAtMs
        }

        val runtimeVars = LinkedHashMap<String, JsonElement>(substituted.initialVariables).apply {
            put("_last_ok", JsonPrimitive(true))
            put("_last_code", JsonPrimitive(ErrorCodes.OK))
            put("_step_count", JsonPrimitive(0))
            for ((k, v) in triggerContextVars) {
                put(k, v)
            }
        }

        val sensitiveLiterals = collectSensitiveLiterals(substituted.sensitiveParamNames, runtimeArgs, program)
        val state = RunExecutionState(
            taskId = taskId,
            program = program,
            source = source,
            totalStaticSteps = totalSteps,
            runStartedAtMs = runStartedAtMs,
            effectiveDeadlineAtMs = effectiveDeadlineAtMs,
            effectiveMaxTotalSteps = effectiveMaxTotalSteps,
            runStepDelayMs = runStepDelayMs,
            vars = runtimeVars,
            sensitiveLiterals = sensitiveLiterals,
            hasSensitiveParams = substituted.sensitiveParamNames.isNotEmpty(),
        )

        auditLogger(
            taskId,
            "program.run.start",
            ErrorCodes.OK,
            false,
            0,
            "program.run 开始：name=${program.name}, source=$source, steps=$totalSteps, max_steps=$effectiveMaxTotalSteps, started_at_ms=$runStartedAtMs",
        )

        when (val result = executeStepBlock(substituted.steps, state, isTopLevel = true)) {
            is BlockExecResult.Aborted -> return result.outcome
            is BlockExecResult.Completed, is BlockExecResult.FinishEarly -> Unit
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
            state.anyStepRequiredApproval,
            state.totalRedactedCount,
            "program.run 完成：name=${program.name}, executed=${state.executedStepCount}, completed=${state.completedSteps}, skipped=${state.skippedStepCount}, saved=$savedAfterRun, duration_ms=$runDurationMs",
        )

        val data = buildJsonObject {
            put("program_name", program.name)
            put("source", source)
            put("total_steps", totalSteps)
            put("completed_steps", state.completedSteps)
            put("executed_steps", state.executedStepCount)
            if (state.skippedStepCount > 0) {
                put("skipped_steps", state.skippedStepCount)
            }
            put("saved", savedAfterRun)
            put("started_at_ms", runStartedAtMs)
            put("finished_at_ms", runFinishedAtMs)
            put("duration_ms", runDurationMs)
            put("steps", buildJsonArray { state.stepSummaries.forEach { add(it) } })
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            redactedCount = state.totalRedactedCount,
            data = data,
            auditSummary = "program.run 完成：name=${program.name}, steps=${state.completedSteps}/$totalSteps, executed=${state.executedStepCount}, saved=$savedAfterRun, duration_ms=$runDurationMs",
            localRequiresApproval = state.anyStepRequiredApproval,
        )
    }

    private fun executeStepBlock(
        steps: List<ProgramStep>,
        state: RunExecutionState,
        isTopLevel: Boolean,
    ): BlockExecResult {
        var pc = 0
        val jumpLoopCounters = HashMap<Int, Int>()

        while (pc in steps.indices) {
            val rawStep = steps[pc]
            val stepNumber = pc + 1
            val stepStartedAtMs = nowMsProvider()

            // 硬封顶：总动态执行步数校验（防死循环）
            if (state.executedStepCount >= state.effectiveMaxTotalSteps) {
                return BlockExecResult.Aborted(
                    buildLimitExceededOutcome(
                        state = state,
                        stepIndex = pc,
                        stepNumber = stepNumber,
                        stepAction = rawStep.action,
                        reason = "程序执行总步数达到硬上限（${state.effectiveMaxTotalSteps} 步），已强制终止防死循环",
                    ),
                )
            }

            // 每步执行前检查总 deadline 与线程中断标记
            if (stepStartedAtMs >= state.effectiveDeadlineAtMs || Thread.currentThread().isInterrupted) {
                return BlockExecResult.Aborted(
                    buildDeadlineExceededOutcome(
                        state = state,
                        stepIndex = pc,
                        stepNumber = stepNumber,
                        stepAction = rawStep.action,
                        phaseDetail = "开始前",
                    ),
                )
            }

            // 每步执行前检查一键停用开关
            if (isPausedProvider()) {
                return BlockExecResult.Aborted(
                    buildPausedOutcome(
                        state = state,
                        stepIndex = pc,
                        stepNumber = stepNumber,
                        stepAction = rawStep.action,
                        detail = "执行器已停用，在第 $stepNumber 步(${rawStep.action})中止回放",
                    ),
                )
            }

            // 动态解析当前步骤的 {{var}} / {{param}} 占位符
            val step = GuardedProgramParser.substituteStep(rawStep, state.vars)
            state.executedStepCount++
            state.vars["_step_count"] = JsonPrimitive(state.executedStepCount)

            // Step A: 校验 expect 前置条件（条件不符立即停步或按 on_fail=skip 跳过，安全策略拦截始终硬停）
            var expectMatched: Boolean? = null
            var verifiedExpectDisplayId: Int? = null
            var verifiedExpectPayload: UiTreePayload? = null
            var verifiedExpectAtMs = 0L
            if (step.expect != null) {
                val effectiveDisplayId = step.expect.displayId
                    ?: (step.params["display_id"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
                    ?: UiSnapshotRegistry.DEFAULT_DISPLAY_ID
                when (val check = verifyExpectation(step.expect, effectiveDisplayId, state.effectiveDeadlineAtMs)) {
                    is ExpectCheckResult.TimedOut -> {
                        return BlockExecResult.Aborted(
                            buildDeadlineExceededOutcome(
                                state = state,
                                stepIndex = pc,
                                stepNumber = stepNumber,
                                stepAction = step.action,
                                phaseDetail = "前置等待期间",
                            ),
                        )
                    }
                    is ExpectCheckResult.Matched -> {
                        expectMatched = true
                        state.totalRedactedCount += check.redactedCount
                        verifiedExpectDisplayId = effectiveDisplayId
                        verifiedExpectPayload = check.payload
                        verifiedExpectAtMs = check.capturedAtMs
                    }
                    is ExpectCheckResult.Blocked -> {
                        val stepFinishedAtMs = nowMsProvider()
                        val stepDurationMs = (stepFinishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
                        val stepSummary = buildJsonObject {
                            put("step_index", pc)
                            put("step_number", stepNumber)
                            put("action", step.action)
                            step.label?.let { put("label", it) }
                            put("ok", false)
                            put("code", check.errorCode)
                            put("message", scrubPlaintext(check.message, state.sensitiveLiterals))
                            put("expect_matched", false)
                            put("started_at_ms", stepStartedAtMs)
                            put("finished_at_ms", stepFinishedAtMs)
                            put("duration_ms", stepDurationMs)
                        }
                        state.stepSummaries.add(stepSummary)
                        auditLogger(
                            state.taskId,
                            "program.run.step",
                            check.errorCode,
                            true,
                            state.totalRedactedCount,
                            "program.run 第 $stepNumber/${state.totalStaticSteps} 步(${step.action}) expect 拦截：${check.errorCode}, duration_ms=$stepDurationMs",
                        )
                        val runDurationMs = (stepFinishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
                        auditLogger(
                            state.taskId,
                            "program.run.failed",
                            check.errorCode,
                            true,
                            state.totalRedactedCount,
                            "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=${step.action}, code=${check.errorCode}, duration_ms=$runDurationMs",
                        )
                        return BlockExecResult.Aborted(
                            ActionExecutionOutcome(
                                ok = false,
                                code = check.errorCode,
                                message = "第 $stepNumber 步(${step.action})前置检查被安全策略拦截：${check.message}",
                                redactedCount = state.totalRedactedCount,
                                data = buildFailureData(
                                    programName = state.program.name,
                                    totalSteps = state.totalStaticSteps,
                                    failedStepIndex = pc,
                                    failedAction = step.action,
                                    completedSteps = state.completedSteps,
                                    executedSteps = state.executedStepCount,
                                    completedSummaries = state.stepSummaries,
                                    expectedSummary = buildExpectedSummary(step.expect, effectiveDisplayId),
                                    actualSummary = buildJsonObject {
                                        put("blocked", true)
                                        put("error_code", check.errorCode)
                                        put("message", check.message)
                                    },
                                    startedAtMs = state.runStartedAtMs,
                                    finishedAtMs = stepFinishedAtMs,
                                    durationMs = runDurationMs,
                                ),
                                auditSummary = "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, code=${check.errorCode}, duration_ms=$runDurationMs",
                                localRequiresApproval = true,
                            ),
                        )
                    }
                    is ExpectCheckResult.Failed -> {
                        val stepFinishedAtMs = nowMsProvider()
                        val stepDurationMs = (stepFinishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
                        val canSkip = step.onFail == GuardedProgramParser.ON_FAIL_SKIP
                        val stepSummary = buildJsonObject {
                            put("step_index", pc)
                            put("step_number", stepNumber)
                            put("action", step.action)
                            step.label?.let { put("label", it) }
                            put("ok", false)
                            put("code", ErrorCodes.ERR_EXPECT_FAILED)
                            put("message", scrubPlaintext(check.reason, state.sensitiveLiterals))
                            put("expect_matched", false)
                            if (canSkip) put("skipped_on_fail", true)
                            put("started_at_ms", stepStartedAtMs)
                            put("finished_at_ms", stepFinishedAtMs)
                            put("duration_ms", stepDurationMs)
                        }
                        state.stepSummaries.add(stepSummary)
                        state.vars["_last_ok"] = JsonPrimitive(false)
                        state.vars["_last_code"] = JsonPrimitive(ErrorCodes.ERR_EXPECT_FAILED)
                        auditLogger(
                            state.taskId,
                            "program.run.step",
                            ErrorCodes.ERR_EXPECT_FAILED,
                            false,
                            state.totalRedactedCount,
                            "program.run 第 $stepNumber/${state.totalStaticSteps} 步(${step.action}) expect 不符${if (canSkip) "（已按 on_fail=skip 跳过）" else "停步"}：${check.reason}, duration_ms=$stepDurationMs",
                        )
                        if (canSkip) {
                            state.skippedStepCount++
                            pc++
                            continue
                        }
                        val runDurationMs = (stepFinishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
                        auditLogger(
                            state.taskId,
                            "program.run.failed",
                            ErrorCodes.ERR_EXPECT_FAILED,
                            state.anyStepRequiredApproval,
                            state.totalRedactedCount,
                            "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=${step.action}, code=${ErrorCodes.ERR_EXPECT_FAILED}, duration_ms=$runDurationMs",
                        )
                        return BlockExecResult.Aborted(
                            ActionExecutionOutcome(
                                ok = false,
                                code = ErrorCodes.ERR_EXPECT_FAILED,
                                message = "第 $stepNumber 步(${step.action})前置条件不符，已停步：${check.reason}",
                                redactedCount = state.totalRedactedCount,
                                data = buildFailureData(
                                    programName = state.program.name,
                                    totalSteps = state.totalStaticSteps,
                                    failedStepIndex = pc,
                                    failedAction = step.action,
                                    completedSteps = state.completedSteps,
                                    executedSteps = state.executedStepCount,
                                    completedSummaries = state.stepSummaries,
                                    expectedSummary = buildExpectedSummary(step.expect, effectiveDisplayId),
                                    actualSummary = check.actualSummary,
                                    startedAtMs = state.runStartedAtMs,
                                    finishedAtMs = stepFinishedAtMs,
                                    durationMs = runDurationMs,
                                ),
                                auditSummary = "program.run 前置条件失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=${step.action}, duration_ms=$runDurationMs",
                                localRequiresApproval = state.anyStepRequiredApproval,
                            ),
                        )
                    }
                }
            }

            // expect 校验完成后再次检查 deadline，防止在已超时状态下派发动作
            if (nowMsProvider() >= state.effectiveDeadlineAtMs || Thread.currentThread().isInterrupted) {
                return BlockExecResult.Aborted(
                    buildDeadlineExceededOutcome(
                        state = state,
                        stepIndex = pc,
                        stepNumber = stepNumber,
                        stepAction = step.action,
                        phaseDetail = "派发动作前",
                    ),
                )
            }

            // Step B: 按动作类型分派（控制流步骤 vs 受控普通步骤）
            var nextPc = pc + 1
            var jumped = false

            when (step.action) {
                GuardedProgramParser.ACTION_WAIT_FOR -> {
                    when (val waitOutcome = executeWaitForStep(step, pc, stepNumber, stepStartedAtMs, steps, state)) {
                        is ControlFlowStepResult.Continue -> {
                            nextPc = pc + 1
                        }
                        is ControlFlowStepResult.Jump -> {
                            nextPc = waitOutcome.targetIndex
                            jumped = true
                        }
                        is ControlFlowStepResult.FinishEarly -> return BlockExecResult.FinishEarly
                        is ControlFlowStepResult.Abort -> return BlockExecResult.Aborted(waitOutcome.outcome)
                    }
                }
                GuardedProgramParser.ACTION_IF -> {
                    when (val ifOutcome = executeIfStep(step, pc, stepNumber, stepStartedAtMs, steps, state)) {
                        is ControlFlowStepResult.Continue -> {
                            nextPc = pc + 1
                        }
                        is ControlFlowStepResult.Jump -> {
                            nextPc = ifOutcome.targetIndex
                            jumped = true
                        }
                        is ControlFlowStepResult.FinishEarly -> return BlockExecResult.FinishEarly
                        is ControlFlowStepResult.Abort -> return BlockExecResult.Aborted(ifOutcome.outcome)
                    }
                }
                GuardedProgramParser.ACTION_SET_VAR -> {
                    when (val setRes = executeSetVarStep(step, pc, stepNumber, stepStartedAtMs, state)) {
                        is ControlFlowStepResult.Continue -> nextPc = pc + 1
                        is ControlFlowStepResult.Abort -> return BlockExecResult.Aborted(setRes.outcome)
                        else -> nextPc = pc + 1
                    }
                }
                GuardedProgramParser.ACTION_LOOP -> {
                    when (val loopRes = executeLoopStep(step, pc, stepNumber, stepStartedAtMs, steps, jumpLoopCounters, state)) {
                        is ControlFlowStepResult.Continue -> nextPc = pc + 1
                        is ControlFlowStepResult.Jump -> {
                            nextPc = loopRes.targetIndex
                            jumped = true
                        }
                        is ControlFlowStepResult.FinishEarly -> return BlockExecResult.FinishEarly
                        is ControlFlowStepResult.Abort -> return BlockExecResult.Aborted(loopRes.outcome)
                    }
                }
                else -> {
                    // 普通受控步骤：复用统一 stepActionDispatcher（全部安全闸门同样生效）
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
                        state.anyStepRequiredApproval = true
                    }
                    state.totalRedactedCount += outcome.redactedCount

                    val stepSecrets = collectStepSecrets(step, state.sensitiveLiterals)
                    val hasNextStep = pc < steps.size - 1
                    val interStepDelayMs = if (hasNextStep) {
                        (step.delayMs ?: state.runStepDelayMs ?: state.program.stepDelayMs)
                            .coerceIn(0L, GuardedProgramParser.MAX_STEP_DELAY_MS)
                    } else {
                        0L
                    }

                    val canSkipOnFail = !outcome.ok &&
                        step.onFail == GuardedProgramParser.ON_FAIL_SKIP &&
                        isSkippableFailureCode(outcome.code)

                    val stepSummary = buildStepSummary(
                        index = pc,
                        stepNumber = stepNumber,
                        action = step.action,
                        label = step.label,
                        outcome = outcome,
                        expectMatched = expectMatched,
                        skippedOnFail = canSkipOnFail,
                        stepStartedAtMs = stepStartedAtMs,
                        stepFinishedAtMs = stepFinishedAtMs,
                        stepDurationMs = stepDurationMs,
                        interStepDelayMs = if (outcome.ok || canSkipOnFail) interStepDelayMs else 0L,
                        secretsToScrub = stepSecrets,
                    )
                    state.stepSummaries.add(stepSummary)

                    state.vars["_last_ok"] = JsonPrimitive(outcome.ok)
                    state.vars["_last_code"] = JsonPrimitive(outcome.code)
                    captureStepOutputVariable(step, outcome, state)

                    val stepAuditSummary = sanitizeStepAuditSummary(
                        stepNumber = stepNumber,
                        totalSteps = state.totalStaticSteps,
                        action = step.action,
                        outcome = outcome,
                        stepSummary = stepSummary,
                        hasSensitiveParams = state.hasSensitiveParams,
                        secretsToScrub = stepSecrets,
                        skippedOnFail = canSkipOnFail,
                    )
                    auditLogger(
                        state.taskId,
                        "program.run.step",
                        outcome.code,
                        outcome.localRequiresApproval,
                        outcome.redactedCount,
                        stepAuditSummary,
                    )

                    if (!outcome.ok) {
                        if (canSkipOnFail) {
                            state.skippedStepCount++
                        } else {
                            val runDurationMs = (stepFinishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
                            auditLogger(
                                state.taskId,
                                "program.run.failed",
                                outcome.code,
                                state.anyStepRequiredApproval,
                                state.totalRedactedCount,
                                "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=${step.action}, code=${outcome.code}, duration_ms=$runDurationMs",
                            )
                            return BlockExecResult.Aborted(
                                ActionExecutionOutcome(
                                    ok = false,
                                    code = outcome.code,
                                    message = "第 $stepNumber 步(${step.action})执行失败(${outcome.code})：${scrubPlaintext(outcome.message, stepSecrets)}",
                                    redactedCount = state.totalRedactedCount,
                                    data = buildFailureData(
                                        programName = state.program.name,
                                        totalSteps = state.totalStaticSteps,
                                        failedStepIndex = pc,
                                        failedAction = step.action,
                                        completedSteps = state.completedSteps,
                                        executedSteps = state.executedStepCount,
                                        completedSummaries = state.stepSummaries,
                                        stepCode = outcome.code,
                                        stepMessage = scrubPlaintext(outcome.message, stepSecrets),
                                        startedAtMs = state.runStartedAtMs,
                                        finishedAtMs = stepFinishedAtMs,
                                        durationMs = runDurationMs,
                                    ),
                                    auditSummary = "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=${step.action}, code=${outcome.code}, duration_ms=$runDurationMs",
                                    localRequiresApproval = state.anyStepRequiredApproval,
                                ),
                            )
                        }
                    } else {
                        state.completedSteps++
                    }

                    if (interStepDelayMs > 0L) {
                        when (waitInterStepDelay(interStepDelayMs, state.effectiveDeadlineAtMs)) {
                            InterStepWaitResult.COMPLETED -> Unit
                            InterStepWaitResult.DEADLINE_EXCEEDED -> {
                                return BlockExecResult.Aborted(
                                    buildDeadlineExceededOutcome(
                                        state = state,
                                        stepIndex = pc,
                                        stepNumber = stepNumber,
                                        stepAction = step.action,
                                        phaseDetail = "后步间等待期间",
                                    ),
                                )
                            }
                            InterStepWaitResult.PAUSED -> {
                                return BlockExecResult.Aborted(
                                    buildPausedOutcome(
                                        state = state,
                                        stepIndex = pc,
                                        stepNumber = stepNumber,
                                        stepAction = step.action,
                                        detail = "执行器已停用，在第 $stepNumber 步(${step.action})后步间等待期间中止回放",
                                    ),
                                )
                            }
                        }
                    }
                }
            }

            if (GuardedProgramParser.isControlFlowAction(step.action)) {
                val delayAfterControl = if (!jumped && nextPc in steps.indices && isTopLevel) {
                    (step.delayMs ?: 0L).coerceIn(0L, GuardedProgramParser.MAX_STEP_DELAY_MS)
                } else {
                    0L
                }
                if (delayAfterControl > 0L) {
                    when (waitInterStepDelay(delayAfterControl, state.effectiveDeadlineAtMs)) {
                        InterStepWaitResult.COMPLETED -> Unit
                        InterStepWaitResult.DEADLINE_EXCEEDED -> {
                            return BlockExecResult.Aborted(
                                buildDeadlineExceededOutcome(
                                    state = state,
                                    stepIndex = pc,
                                    stepNumber = stepNumber,
                                    stepAction = step.action,
                                    phaseDetail = "后步间等待期间",
                                ),
                            )
                        }
                        InterStepWaitResult.PAUSED -> {
                            return BlockExecResult.Aborted(
                                buildPausedOutcome(
                                    state = state,
                                    stepIndex = pc,
                                    stepNumber = stepNumber,
                                    stepAction = step.action,
                                    detail = "执行器已停用，在第 $stepNumber 步(${step.action})后步间等待期间中止回放",
                                ),
                            )
                        }
                    }
                }
            }

            pc = nextPc
        }

        return BlockExecResult.Completed
    }

    private sealed class ControlFlowStepResult {
        data object Continue : ControlFlowStepResult()
        data class Jump(val targetIndex: Int) : ControlFlowStepResult()
        data object FinishEarly : ControlFlowStepResult()
        data class Abort(val outcome: ActionExecutionOutcome) : ControlFlowStepResult()
    }

    private fun executeWaitForStep(
        step: ProgramStep,
        stepIndex: Int,
        stepNumber: Int,
        stepStartedAtMs: Long,
        scopeSteps: List<ProgramStep>,
        state: RunExecutionState,
    ): ControlFlowStepResult {
        val params = step.params
        val displayId = params.intField("display_id") ?: UiSnapshotRegistry.DEFAULT_DISPLAY_ID
        val timeoutMs = (params.longField("timeout_ms") ?: params.longField("timeout") ?: GuardedProgramParser.DEFAULT_WAIT_FOR_TIMEOUT_MS)
            .coerceIn(0L, GuardedProgramParser.MAX_WAIT_FOR_TIMEOUT_MS)
        val expectation = StepExpectation(
            text = (params.stringField("text") ?: params.stringField("text_contains"))?.trim()?.takeIf { it.isNotEmpty() },
            ref = params.stringField("ref")?.trim()?.takeIf { it.isNotEmpty() },
            viewId = params.stringField("view_id")?.trim()?.takeIf { it.isNotEmpty() },
            packageName = params.stringField("package_name")?.trim()?.takeIf { it.isNotEmpty() },
            fingerprint = params.stringField("fingerprint")?.trim()?.takeIf { it.isNotEmpty() },
            displayId = displayId,
            timeoutMs = timeoutMs,
        )

        return when (val check = verifyExpectation(expectation, displayId, state.effectiveDeadlineAtMs)) {
            is ExpectCheckResult.TimedOut -> {
                ControlFlowStepResult.Abort(
                    buildDeadlineExceededOutcome(
                        state = state,
                        stepIndex = stepIndex,
                        stepNumber = stepNumber,
                        stepAction = step.action,
                        phaseDetail = "wait_for 等待期间",
                    ),
                )
            }
            is ExpectCheckResult.Blocked -> {
                val finishedAtMs = nowMsProvider()
                val durationMs = (finishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
                state.stepSummaries.add(
                    buildJsonObject {
                        put("step_index", stepIndex)
                        put("step_number", stepNumber)
                        put("action", step.action)
                        step.label?.let { put("label", it) }
                        put("ok", false)
                        put("code", check.errorCode)
                        put("message", scrubPlaintext(check.message, state.sensitiveLiterals))
                        put("wait_matched", false)
                        put("started_at_ms", stepStartedAtMs)
                        put("finished_at_ms", finishedAtMs)
                        put("duration_ms", durationMs)
                    },
                )
                auditLogger(
                    state.taskId,
                    "program.run.step",
                    check.errorCode,
                    true,
                    state.totalRedactedCount,
                    "program.run 第 $stepNumber/${state.totalStaticSteps} 步 wait_for 安全拦截：${check.errorCode}, duration_ms=$durationMs",
                )
                val runDurationMs = (finishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
                auditLogger(
                    state.taskId,
                    "program.run.failed",
                    check.errorCode,
                    true,
                    state.totalRedactedCount,
                    "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=wait_for, code=${check.errorCode}, duration_ms=$runDurationMs",
                )
                ControlFlowStepResult.Abort(
                    ActionExecutionOutcome(
                        ok = false,
                        code = check.errorCode,
                        message = "第 $stepNumber 步(wait_for)被安全策略拦截：${check.message}",
                        redactedCount = state.totalRedactedCount,
                        data = buildFailureData(
                            programName = state.program.name,
                            totalSteps = state.totalStaticSteps,
                            failedStepIndex = stepIndex,
                            failedAction = step.action,
                            completedSteps = state.completedSteps,
                            executedSteps = state.executedStepCount,
                            completedSummaries = state.stepSummaries,
                            expectedSummary = buildExpectedSummary(expectation, displayId),
                            actualSummary = buildJsonObject {
                                put("blocked", true)
                                put("error_code", check.errorCode)
                                put("message", check.message)
                            },
                            startedAtMs = state.runStartedAtMs,
                            finishedAtMs = finishedAtMs,
                            durationMs = runDurationMs,
                        ),
                        auditSummary = "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, code=${check.errorCode}, duration_ms=$runDurationMs",
                        localRequiresApproval = true,
                    ),
                )
            }
            is ExpectCheckResult.Matched -> {
                val finishedAtMs = nowMsProvider()
                val durationMs = (finishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
                state.totalRedactedCount += check.redactedCount
                state.completedSteps++
                state.vars["_last_ok"] = JsonPrimitive(true)
                state.vars["_last_code"] = JsonPrimitive(ErrorCodes.OK)
                step.saveAs?.let { putRuntimeVar(state, it, JsonPrimitive(true)) }
                state.stepSummaries.add(
                    buildJsonObject {
                        put("step_index", stepIndex)
                        put("step_number", stepNumber)
                        put("action", step.action)
                        step.label?.let { put("label", it) }
                        put("ok", true)
                        put("code", ErrorCodes.OK)
                        put("message", "wait_for matched")
                        put("wait_matched", true)
                        put("display_id", displayId)
                        put("started_at_ms", stepStartedAtMs)
                        put("finished_at_ms", finishedAtMs)
                        put("duration_ms", durationMs)
                    },
                )
                auditLogger(
                    state.taskId,
                    "program.run.step",
                    ErrorCodes.OK,
                    false,
                    check.redactedCount,
                    "program.run 第 $stepNumber/${state.totalStaticSteps} 步 wait_for 命中：display_id=$displayId, duration_ms=$durationMs",
                )
                ControlFlowStepResult.Continue
            }
            is ExpectCheckResult.Failed -> {
                val finishedAtMs = nowMsProvider()
                val durationMs = (finishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
                val onTimeoutRaw = params.stringField("on_timeout")?.trim()
                val timeoutGotoElem = params["timeout_goto"]
                val isGotoPolicy = (onTimeoutRaw != null && onTimeoutRaw.startsWith("goto:", ignoreCase = true)) ||
                    (timeoutGotoElem != null && timeoutGotoElem !is JsonNull)
                val isSkipPolicy = !isGotoPolicy && (
                    onTimeoutRaw.equals("skip", ignoreCase = true) ||
                        onTimeoutRaw.equals("continue", ignoreCase = true) ||
                        (onTimeoutRaw == null && step.onFail == GuardedProgramParser.ON_FAIL_SKIP)
                    )

                state.vars["_last_ok"] = JsonPrimitive(false)
                state.vars["_last_code"] = JsonPrimitive(ErrorCodes.ERR_WAIT_TIMEOUT)
                step.saveAs?.let { putRuntimeVar(state, it, JsonPrimitive(false)) }

                state.stepSummaries.add(
                    buildJsonObject {
                        put("step_index", stepIndex)
                        put("step_number", stepNumber)
                        put("action", step.action)
                        step.label?.let { put("label", it) }
                        put("ok", false)
                        put("code", ErrorCodes.ERR_WAIT_TIMEOUT)
                        put("message", scrubPlaintext(check.reason, state.sensitiveLiterals))
                        put("wait_matched", false)
                        if (isSkipPolicy) put("skipped_on_fail", true)
                        put("display_id", displayId)
                        put("started_at_ms", stepStartedAtMs)
                        put("finished_at_ms", finishedAtMs)
                        put("duration_ms", durationMs)
                    },
                )
                auditLogger(
                    state.taskId,
                    "program.run.step",
                    ErrorCodes.ERR_WAIT_TIMEOUT,
                    false,
                    state.totalRedactedCount,
                    "program.run 第 $stepNumber/${state.totalStaticSteps} 步 wait_for 超时(timeout=${timeoutMs}ms, policy=${onTimeoutRaw ?: step.onFail})：duration_ms=$durationMs",
                )

                if (isGotoPolicy) {
                    val targetElem = if (onTimeoutRaw != null && onTimeoutRaw.startsWith("goto:", ignoreCase = true)) {
                        JsonPrimitive(onTimeoutRaw.substring(5).trim())
                    } else {
                        timeoutGotoElem
                    }
                    return when (val target = GuardedProgramParser.resolveJumpTarget(targetElem, scopeSteps)) {
                        ParsedJumpTarget.Next -> {
                            state.skippedStepCount++
                            ControlFlowStepResult.Continue
                        }
                        ParsedJumpTarget.End -> ControlFlowStepResult.FinishEarly
                        is ParsedJumpTarget.StepIndex -> {
                            state.skippedStepCount++
                            ControlFlowStepResult.Jump(target.index)
                        }
                        ParsedJumpTarget.Fail -> buildWaitTimeoutAbort(
                            state, stepIndex, stepNumber, expectation, displayId, check, finishedAtMs,
                        )
                    }
                }

                if (isSkipPolicy) {
                    state.skippedStepCount++
                    return ControlFlowStepResult.Continue
                }

                buildWaitTimeoutAbort(state, stepIndex, stepNumber, expectation, displayId, check, finishedAtMs)
            }
        }
    }

    private fun buildWaitTimeoutAbort(
        state: RunExecutionState,
        stepIndex: Int,
        stepNumber: Int,
        expectation: StepExpectation,
        displayId: Int,
        check: ExpectCheckResult.Failed,
        finishedAtMs: Long,
    ): ControlFlowStepResult.Abort {
        val runDurationMs = (finishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
        auditLogger(
            state.taskId,
            "program.run.failed",
            ErrorCodes.ERR_WAIT_TIMEOUT,
            state.anyStepRequiredApproval,
            state.totalRedactedCount,
            "program.run 失败停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=wait_for, code=${ErrorCodes.ERR_WAIT_TIMEOUT}, duration_ms=$runDurationMs",
        )
        return ControlFlowStepResult.Abort(
            ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_WAIT_TIMEOUT,
                message = "第 $stepNumber 步(wait_for)等待超时未满足条件：${check.reason}",
                redactedCount = state.totalRedactedCount,
                data = buildFailureData(
                    programName = state.program.name,
                    totalSteps = state.totalStaticSteps,
                    failedStepIndex = stepIndex,
                    failedAction = GuardedProgramParser.ACTION_WAIT_FOR,
                    completedSteps = state.completedSteps,
                    executedSteps = state.executedStepCount,
                    completedSummaries = state.stepSummaries,
                    expectedSummary = buildExpectedSummary(expectation, displayId),
                    actualSummary = check.actualSummary,
                    startedAtMs = state.runStartedAtMs,
                    finishedAtMs = finishedAtMs,
                    durationMs = runDurationMs,
                ),
                auditSummary = "program.run wait_for 超时停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, duration_ms=$runDurationMs",
                localRequiresApproval = state.anyStepRequiredApproval,
            ),
        )
    }

    private fun executeIfStep(
        step: ProgramStep,
        stepIndex: Int,
        stepNumber: Int,
        stepStartedAtMs: Long,
        scopeSteps: List<ProgramStep>,
        state: RunExecutionState,
    ): ControlFlowStepResult {
        val condObj = step.params["condition"] as? JsonObject
            ?: return ControlFlowStepResult.Abort(
                ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "第 $stepNumber 步(if)缺少合法 condition 对象",
                ),
            )
        val spec = when (val parsed = GuardedProgramParser.parseConditionSpec(condObj, "if.condition")) {
            is ProgramValidationResult.Invalid -> return ControlFlowStepResult.Abort(
                ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "第 $stepNumber 步(if)条件非法：${parsed.message}",
                ),
            )
            is ProgramValidationResult.Valid -> parsed.value
        }

        val eval = evaluateCondition(spec, state)
        if (eval is ConditionEvalResult.Blocked) {
            val finishedAtMs = nowMsProvider()
            val runDurationMs = (finishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
            auditLogger(
                state.taskId,
                "program.run.failed",
                eval.errorCode,
                true,
                state.totalRedactedCount,
                "program.run 第 $stepNumber/${state.totalStaticSteps} 步(if)安全拦截：${eval.errorCode}, duration_ms=$runDurationMs",
            )
            return ControlFlowStepResult.Abort(
                ActionExecutionOutcome(
                    ok = false,
                    code = eval.errorCode,
                    message = "第 $stepNumber 步(if)条件检查被安全策略拦截：${eval.message}",
                    redactedCount = state.totalRedactedCount,
                    data = buildFailureData(
                        programName = state.program.name,
                        totalSteps = state.totalStaticSteps,
                        failedStepIndex = stepIndex,
                        failedAction = step.action,
                        completedSteps = state.completedSteps,
                        executedSteps = state.executedStepCount,
                        completedSummaries = state.stepSummaries,
                        startedAtMs = state.runStartedAtMs,
                        finishedAtMs = finishedAtMs,
                        durationMs = runDurationMs,
                    ),
                    auditSummary = "program.run if 安全拦截：name=${state.program.name}, step=$stepNumber, code=${eval.errorCode}",
                    localRequiresApproval = true,
                ),
            )
        }

        val evaluated = eval as ConditionEvalResult.Evaluated
        state.totalRedactedCount += evaluated.redactedCount
        val matched = evaluated.matched
        val branch = if (matched) "then" else "else"
        val targetElem = if (matched) step.params["then_goto"] else step.params["else_goto"]
        val target = GuardedProgramParser.resolveJumpTarget(targetElem, scopeSteps)

        val finishedAtMs = nowMsProvider()
        val durationMs = (finishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
        state.completedSteps++
        state.vars["_last_ok"] = JsonPrimitive(true)
        state.vars["_last_code"] = JsonPrimitive(ErrorCodes.OK)
        step.saveAs?.let { putRuntimeVar(state, it, JsonPrimitive(matched)) }

        state.stepSummaries.add(
            buildJsonObject {
                put("step_index", stepIndex)
                put("step_number", stepNumber)
                put("action", step.action)
                step.label?.let { put("label", it) }
                put("ok", true)
                put("code", ErrorCodes.OK)
                put("message", "if($branch)")
                put("condition_matched", matched)
                put("branch", branch)
                when (target) {
                    is ParsedJumpTarget.StepIndex -> put("jumped_to_step", target.index)
                    ParsedJumpTarget.End -> put("jumped_to", "end")
                    ParsedJumpTarget.Fail -> put("jumped_to", "fail")
                    ParsedJumpTarget.Next -> Unit
                }
                put("started_at_ms", stepStartedAtMs)
                put("finished_at_ms", finishedAtMs)
                put("duration_ms", durationMs)
            },
        )
        auditLogger(
            state.taskId,
            "program.run.step",
            ErrorCodes.OK,
            false,
            evaluated.redactedCount,
            "program.run 第 $stepNumber/${state.totalStaticSteps} 步 if 判定：matched=$matched, branch=$branch, duration_ms=$durationMs",
        )

        return when (target) {
            ParsedJumpTarget.Next -> ControlFlowStepResult.Continue
            ParsedJumpTarget.End -> ControlFlowStepResult.FinishEarly
            is ParsedJumpTarget.StepIndex -> ControlFlowStepResult.Jump(target.index)
            ParsedJumpTarget.Fail -> {
                val runDurationMs = (finishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
                auditLogger(
                    state.taskId,
                    "program.run.failed",
                    ErrorCodes.ERR_EXPECT_FAILED,
                    state.anyStepRequiredApproval,
                    state.totalRedactedCount,
                    "program.run 第 $stepNumber/${state.totalStaticSteps} 步 if 分支触发 fail 停步：branch=$branch, duration_ms=$runDurationMs",
                )
                ControlFlowStepResult.Abort(
                    ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_EXPECT_FAILED,
                        message = "第 $stepNumber 步(if)命中 $branch 分支并按配置终止程序",
                        redactedCount = state.totalRedactedCount,
                        data = buildFailureData(
                            programName = state.program.name,
                            totalSteps = state.totalStaticSteps,
                            failedStepIndex = stepIndex,
                            failedAction = step.action,
                            completedSteps = state.completedSteps,
                            executedSteps = state.executedStepCount,
                            completedSummaries = state.stepSummaries,
                            startedAtMs = state.runStartedAtMs,
                            finishedAtMs = finishedAtMs,
                            durationMs = runDurationMs,
                        ),
                        auditSummary = "program.run if 分支终止：name=${state.program.name}, branch=$branch",
                        localRequiresApproval = state.anyStepRequiredApproval,
                    ),
                )
            }
        }
    }

    private fun executeSetVarStep(
        step: ProgramStep,
        stepIndex: Int,
        stepNumber: Int,
        stepStartedAtMs: Long,
        state: RunExecutionState,
    ): ControlFlowStepResult {
        val varName = step.params.stringField("name")?.trim().orEmpty()
        val incDelta = step.params.longField("increment")
        val nextValue: JsonElement = if (incDelta != null) {
            val currentLong = (state.vars[varName] as? JsonPrimitive)?.longOrNull ?: 0L
            JsonPrimitive(currentLong + incDelta)
        } else {
            step.params["value"] ?: JsonNull
        }

        val stored = putRuntimeVar(state, varName, nextValue)
        val finishedAtMs = nowMsProvider()
        val durationMs = (finishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
        if (!stored) {
            return ControlFlowStepResult.Abort(
                buildLimitExceededOutcome(
                    state = state,
                    stepIndex = stepIndex,
                    stepNumber = stepNumber,
                    stepAction = step.action,
                    reason = "运行期变量数量或值长度超出上限（max_vars=${GuardedProgramParser.MAX_RUNTIME_VARIABLES}）",
                ),
            )
        }
        state.completedSteps++
        state.vars["_last_ok"] = JsonPrimitive(true)
        state.vars["_last_code"] = JsonPrimitive(ErrorCodes.OK)
        state.stepSummaries.add(
            buildJsonObject {
                put("step_index", stepIndex)
                put("step_number", stepNumber)
                put("action", step.action)
                step.label?.let { put("label", it) }
                put("ok", true)
                put("code", ErrorCodes.OK)
                put("message", "set_var($varName)")
                put("started_at_ms", stepStartedAtMs)
                put("finished_at_ms", finishedAtMs)
                put("duration_ms", durationMs)
            },
        )
        auditLogger(
            state.taskId,
            "program.run.step",
            ErrorCodes.OK,
            false,
            0,
            "program.run 第 $stepNumber/${state.totalStaticSteps} 步 set_var：$varName 已更新, duration_ms=$durationMs",
        )
        return ControlFlowStepResult.Continue
    }

    private fun executeLoopStep(
        step: ProgramStep,
        stepIndex: Int,
        stepNumber: Int,
        stepStartedAtMs: Long,
        scopeSteps: List<ProgramStep>,
        jumpLoopCounters: MutableMap<Int, Int>,
        state: RunExecutionState,
    ): ControlFlowStepResult {
        val maxIterations = (step.params.intField("max_iterations") ?: step.params.intField("count") ?: 1)
            .coerceIn(1, GuardedProgramParser.MAX_LOOP_ITERATIONS_HARD_CAP)
        val loopVar = step.params.stringField("var")?.trim()?.takeIf { it.isNotEmpty() }
        val onLimit = step.params.stringField("on_limit")?.trim()?.lowercase()
            ?: GuardedProgramParser.ON_LIMIT_CONTINUE

        val whileObj = (step.params["while"] ?: step.params["condition"]) as? JsonObject
        val untilObj = step.params["until"] as? JsonObject

        fun evalOptionalCondition(rawObj: JsonObject?): Pair<Boolean?, ConditionEvalResult.Blocked?> {
            if (rawObj == null) return null to null
            val resolvedObj = GuardedProgramParser.substituteObject(rawObj, state.vars)
            val parsed = GuardedProgramParser.parseConditionSpec(resolvedObj, "loop.condition")
            if (parsed !is ProgramValidationResult.Valid) return false to null
            return when (val r = evaluateCondition(parsed.value, state)) {
                is ConditionEvalResult.Blocked -> null to r
                is ConditionEvalResult.Evaluated -> {
                    state.totalRedactedCount += r.redactedCount
                    r.matched to null
                }
            }
        }

        // 模式 A：内联子步骤块循环
        val nested = step.steps
        if (nested != null) {
            var completedIters = 0
            var exitedByCondition = false

            for (iter in 0 until maxIterations) {
                if (nowMsProvider() >= state.effectiveDeadlineAtMs || Thread.currentThread().isInterrupted) {
                    return ControlFlowStepResult.Abort(
                        buildDeadlineExceededOutcome(state, stepIndex, stepNumber, step.action, "循环第 ${iter + 1} 轮前"),
                    )
                }
                if (isPausedProvider()) {
                    return ControlFlowStepResult.Abort(
                        buildPausedOutcome(state, stepIndex, stepNumber, step.action, "执行器已停用，在循环第 ${iter + 1} 轮中止"),
                    )
                }
                if (state.executedStepCount >= state.effectiveMaxTotalSteps) {
                    return ControlFlowStepResult.Abort(
                        buildLimitExceededOutcome(
                            state,
                            stepIndex,
                            stepNumber,
                            step.action,
                            "程序执行总步数达到硬上限（${state.effectiveMaxTotalSteps} 步），在循环第 ${iter + 1} 轮终止",
                        ),
                    )
                }

                state.vars["_loop_index"] = JsonPrimitive(iter)
                if (loopVar != null) {
                    putRuntimeVar(state, loopVar, JsonPrimitive(iter))
                }

                val (whileMatched, whileBlocked) = evalOptionalCondition(whileObj)
                if (whileBlocked != null) {
                    return ControlFlowStepResult.Abort(
                        buildConditionBlockedOutcome(state, stepIndex, stepNumber, step.action, whileBlocked),
                    )
                }
                if (whileMatched == false) {
                    exitedByCondition = true
                    break
                }

                val (untilBefore, untilBeforeBlocked) = evalOptionalCondition(untilObj)
                if (untilBeforeBlocked != null) {
                    return ControlFlowStepResult.Abort(
                        buildConditionBlockedOutcome(state, stepIndex, stepNumber, step.action, untilBeforeBlocked),
                    )
                }
                if (untilBefore == true) {
                    exitedByCondition = true
                    break
                }

                when (val blockRes = executeStepBlock(nested, state, isTopLevel = false)) {
                    is BlockExecResult.Aborted -> return ControlFlowStepResult.Abort(blockRes.outcome)
                    is BlockExecResult.FinishEarly -> return ControlFlowStepResult.FinishEarly
                    BlockExecResult.Completed -> Unit
                }
                completedIters++

                if (untilObj != null) {
                    val (untilAfter, untilAfterBlocked) = evalOptionalCondition(untilObj)
                    if (untilAfterBlocked != null) {
                        return ControlFlowStepResult.Abort(
                            buildConditionBlockedOutcome(state, stepIndex, stepNumber, step.action, untilAfterBlocked),
                        )
                    }
                    if (untilAfter == true) {
                        exitedByCondition = true
                        break
                    }
                }
            }

            val finishedAtMs = nowMsProvider()
            val durationMs = (finishedAtMs - stepStartedAtMs).coerceAtLeast(0L)
            val hitLimitAndShouldFail = !exitedByCondition && completedIters >= maxIterations &&
                onLimit == GuardedProgramParser.ON_LIMIT_FAIL
            if (hitLimitAndShouldFail) {
                return ControlFlowStepResult.Abort(
                    buildLimitExceededOutcome(
                        state = state,
                        stepIndex = stepIndex,
                        stepNumber = stepNumber,
                        stepAction = step.action,
                        reason = "循环达到最大次数上限（$maxIterations 次）仍未满足退出条件",
                    ),
                )
            }

            state.completedSteps++
            state.vars["_last_ok"] = JsonPrimitive(true)
            state.vars["_last_code"] = JsonPrimitive(ErrorCodes.OK)
            step.saveAs?.let { putRuntimeVar(state, it, JsonPrimitive(completedIters)) }
            state.stepSummaries.add(
                buildJsonObject {
                    put("step_index", stepIndex)
                    put("step_number", stepNumber)
                    put("action", step.action)
                    step.label?.let { put("label", it) }
                    put("ok", true)
                    put("code", ErrorCodes.OK)
                    put("message", "loop completed ($completedIters/$maxIterations)")
                    put("iterations", completedIters)
                    put("max_iterations", maxIterations)
                    put("started_at_ms", stepStartedAtMs)
                    put("finished_at_ms", finishedAtMs)
                    put("duration_ms", durationMs)
                },
            )
            auditLogger(
                state.taskId,
                "program.run.step",
                ErrorCodes.OK,
                false,
                0,
                "program.run 第 $stepNumber/${state.totalStaticSteps} 步 loop 完成：iterations=$completedIters/$maxIterations, duration_ms=$durationMs",
            )
            return ControlFlowStepResult.Continue
        }

        // 模式 B：向指定 label/index 回跳的有上限循环
        val used = jumpLoopCounters.getOrDefault(stepIndex, 0)
        val (whileMatched, whileBlocked) = evalOptionalCondition(whileObj)
        if (whileBlocked != null) {
            return ControlFlowStepResult.Abort(
                buildConditionBlockedOutcome(state, stepIndex, stepNumber, step.action, whileBlocked),
            )
        }
        val (untilMatched, untilBlocked) = evalOptionalCondition(untilObj)
        if (untilBlocked != null) {
            return ControlFlowStepResult.Abort(
                buildConditionBlockedOutcome(state, stepIndex, stepNumber, step.action, untilBlocked),
            )
        }

        val shouldContinue = (whileMatched ?: true) && (untilMatched != true)
        val finishedAtMs = nowMsProvider()
        val durationMs = (finishedAtMs - stepStartedAtMs).coerceAtLeast(0L)

        if (!shouldContinue) {
            state.completedSteps++
            state.stepSummaries.add(
                buildJsonObject {
                    put("step_index", stepIndex)
                    put("step_number", stepNumber)
                    put("action", step.action)
                    step.label?.let { put("label", it) }
                    put("ok", true)
                    put("code", ErrorCodes.OK)
                    put("message", "loop exited by condition ($used/$maxIterations)")
                    put("iterations", used)
                    put("max_iterations", maxIterations)
                    put("loop_jumped", false)
                    put("started_at_ms", stepStartedAtMs)
                    put("finished_at_ms", finishedAtMs)
                    put("duration_ms", durationMs)
                },
            )
            auditLogger(
                state.taskId,
                "program.run.step",
                ErrorCodes.OK,
                false,
                0,
                "program.run 第 $stepNumber/${state.totalStaticSteps} 步 loop 条件退出：iterations=$used/$maxIterations",
            )
            return ControlFlowStepResult.Continue
        }

        if (used >= maxIterations) {
            if (onLimit == GuardedProgramParser.ON_LIMIT_FAIL) {
                return ControlFlowStepResult.Abort(
                    buildLimitExceededOutcome(
                        state = state,
                        stepIndex = stepIndex,
                        stepNumber = stepNumber,
                        stepAction = step.action,
                        reason = "回跳循环达到最大次数上限（$maxIterations 次）",
                    ),
                )
            }
            state.completedSteps++
            state.stepSummaries.add(
                buildJsonObject {
                    put("step_index", stepIndex)
                    put("step_number", stepNumber)
                    put("action", step.action)
                    step.label?.let { put("label", it) }
                    put("ok", true)
                    put("code", ErrorCodes.OK)
                    put("message", "loop reached max_iterations ($used/$maxIterations)")
                    put("iterations", used)
                    put("max_iterations", maxIterations)
                    put("loop_limit_reached", true)
                    put("loop_jumped", false)
                    put("started_at_ms", stepStartedAtMs)
                    put("finished_at_ms", finishedAtMs)
                    put("duration_ms", durationMs)
                },
            )
            auditLogger(
                state.taskId,
                "program.run.step",
                ErrorCodes.OK,
                false,
                0,
                "program.run 第 $stepNumber/${state.totalStaticSteps} 步 loop 达上限继续：iterations=$used/$maxIterations",
            )
            return ControlFlowStepResult.Continue
        }

        val targetElem = step.params["goto"] ?: step.params["target"]
        val target = GuardedProgramParser.resolveJumpTarget(targetElem, scopeSteps)
        if (target !is ParsedJumpTarget.StepIndex) {
            return ControlFlowStepResult.Abort(
                ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_INVALID_PARAMS,
                    message = "第 $stepNumber 步(loop)跳转目标无效",
                ),
            )
        }

        val nextUsed = used + 1
        jumpLoopCounters[stepIndex] = nextUsed
        state.vars["_loop_index"] = JsonPrimitive(used)
        if (loopVar != null) {
            putRuntimeVar(state, loopVar, JsonPrimitive(used))
        }
        state.stepSummaries.add(
            buildJsonObject {
                put("step_index", stepIndex)
                put("step_number", stepNumber)
                put("action", step.action)
                step.label?.let { put("label", it) }
                put("ok", true)
                put("code", ErrorCodes.OK)
                put("message", "loop jump #$nextUsed/$maxIterations -> step ${target.index}")
                put("iterations", nextUsed)
                put("max_iterations", maxIterations)
                put("loop_jumped", true)
                put("jumped_to_step", target.index)
                put("started_at_ms", stepStartedAtMs)
                put("finished_at_ms", finishedAtMs)
                put("duration_ms", durationMs)
            },
        )
        auditLogger(
            state.taskId,
            "program.run.step",
            ErrorCodes.OK,
            false,
            0,
            "program.run 第 $stepNumber/${state.totalStaticSteps} 步 loop 回跳：iter=$nextUsed/$maxIterations -> step=${target.index}",
        )
        return ControlFlowStepResult.Jump(target.index)
    }

    private fun evaluateCondition(
        spec: ProgramConditionSpec,
        state: RunExecutionState,
    ): ConditionEvalResult {
        if (spec.kind == GuardedProgramParser.COND_VAR) {
            val matched = GuardedProgramParser.evaluateVarCondition(spec, state.vars)
            return ConditionEvalResult.Evaluated(matched = matched)
        }

        val displayId = spec.displayId ?: UiSnapshotRegistry.DEFAULT_DISPLAY_ID
        return when (val capture = uiTreeProvider(displayId)) {
            is UiTreeCaptureResult.Blocked -> {
                if (isTransientWindowNotReady(capture)) {
                    val matched = if (spec.negate) true else false
                    ConditionEvalResult.Evaluated(matched = matched)
                } else {
                    ConditionEvalResult.Blocked(capture.errorCode, capture.message)
                }
            }
            is UiTreeCaptureResult.Success -> {
                val payload = capture.payload
                val exp = StepExpectation(
                    text = spec.text,
                    ref = spec.ref,
                    fingerprint = spec.fingerprint,
                    displayId = displayId,
                    viewId = spec.viewId,
                    packageName = spec.packageName,
                )
                val rawMatch = evaluateExpectAgainstTree(exp, payload).isEmpty()
                val finalMatch = if (spec.negate) !rawMatch else rawMatch
                ConditionEvalResult.Evaluated(
                    matched = finalMatch,
                    redactedCount = payload.redactedCount,
                    actualSummary = buildActualSummary(displayId, payload),
                )
            }
        }
    }

    private fun putRuntimeVar(
        state: RunExecutionState,
        name: String,
        value: JsonElement,
    ): Boolean {
        if (name.isBlank() || name.startsWith("_")) return false
        if (!state.vars.containsKey(name) && state.vars.size >= GuardedProgramParser.MAX_RUNTIME_VARIABLES) {
            return false
        }
        val safeVal = if (value is JsonPrimitive && value.isString && value.content.length > GuardedProgramParser.MAX_VARIABLE_STRING_LENGTH) {
            JsonPrimitive(value.content.take(GuardedProgramParser.MAX_VARIABLE_STRING_LENGTH))
        } else {
            value
        }
        state.vars[name] = safeVal
        return true
    }

    private fun captureStepOutputVariable(
        step: ProgramStep,
        outcome: ActionExecutionOutcome,
        state: RunExecutionState,
    ) {
        val targetVar = step.saveAs ?: return
        // 绝不从敏感输入动作回存输入文本
        if (step.action == "ui.input" || step.action == "display.input") {
            putRuntimeVar(state, targetVar, JsonPrimitive(outcome.ok))
            return
        }
        val captured: JsonElement = if (!step.saveField.isNullOrBlank()) {
            outcome.data[step.saveField] ?: JsonNull
        } else {
            JsonPrimitive(outcome.ok)
        }
        putRuntimeVar(state, targetVar, captured)
    }

    private fun isSkippableFailureCode(code: String): Boolean {
        return code !in NON_SKIPPABLE_SECURITY_OR_LIMIT_CODES
    }

    private fun buildDeadlineExceededOutcome(
        state: RunExecutionState,
        stepIndex: Int,
        stepNumber: Int,
        stepAction: String,
        phaseDetail: String,
    ): ActionExecutionOutcome {
        val timedOutAtMs = nowMsProvider()
        val runDurationMs = (timedOutAtMs - state.runStartedAtMs).coerceAtLeast(0L)
        auditLogger(
            state.taskId,
            "program.run.failed",
            ErrorCodes.ERR_RELAY_TIMEOUT,
            state.anyStepRequiredApproval,
            state.totalRedactedCount,
            "program.run 超时停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, action=$stepAction, phase=$phaseDetail, code=${ErrorCodes.ERR_RELAY_TIMEOUT}, duration_ms=$runDurationMs",
        )
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_RELAY_TIMEOUT,
            message = "program.run 超过执行 deadline，在第 $stepNumber 步($stepAction)${phaseDetail}中止回放",
            redactedCount = state.totalRedactedCount,
            data = buildFailureData(
                programName = state.program.name,
                totalSteps = state.totalStaticSteps,
                failedStepIndex = stepIndex,
                failedAction = stepAction,
                completedSteps = state.completedSteps,
                executedSteps = state.executedStepCount,
                completedSummaries = state.stepSummaries,
                startedAtMs = state.runStartedAtMs,
                finishedAtMs = timedOutAtMs,
                durationMs = runDurationMs,
            ),
            auditSummary = "program.run 超时停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, code=${ErrorCodes.ERR_RELAY_TIMEOUT}, duration_ms=$runDurationMs",
            localRequiresApproval = state.anyStepRequiredApproval,
        )
    }

    private fun buildPausedOutcome(
        state: RunExecutionState,
        stepIndex: Int,
        stepNumber: Int,
        stepAction: String,
        detail: String,
    ): ActionExecutionOutcome {
        val runFinishedAtMs = nowMsProvider()
        val runDurationMs = (runFinishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
        auditLogger(
            state.taskId,
            "program.run.failed",
            ErrorCodes.ERR_EXECUTOR_PAUSED,
            true,
            state.totalRedactedCount,
            "program.run 中途停步：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, code=${ErrorCodes.ERR_EXECUTOR_PAUSED}, duration_ms=$runDurationMs",
        )
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_EXECUTOR_PAUSED,
            message = detail,
            redactedCount = state.totalRedactedCount,
            data = buildFailureData(
                programName = state.program.name,
                totalSteps = state.totalStaticSteps,
                failedStepIndex = stepIndex,
                failedAction = stepAction,
                completedSteps = state.completedSteps,
                executedSteps = state.executedStepCount,
                completedSummaries = state.stepSummaries,
                startedAtMs = state.runStartedAtMs,
                finishedAtMs = runFinishedAtMs,
                durationMs = runDurationMs,
            ),
            auditSummary = "program.run 失败：name=${state.program.name}, step=$stepNumber/${state.totalStaticSteps}, code=${ErrorCodes.ERR_EXECUTOR_PAUSED}, duration_ms=$runDurationMs",
            localRequiresApproval = true,
        )
    }

    private fun buildLimitExceededOutcome(
        state: RunExecutionState,
        stepIndex: Int,
        stepNumber: Int,
        stepAction: String,
        reason: String,
    ): ActionExecutionOutcome {
        val finishedAtMs = nowMsProvider()
        val runDurationMs = (finishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
        auditLogger(
            state.taskId,
            "program.run.failed",
            ErrorCodes.ERR_PROGRAM_LIMIT_EXCEEDED,
            state.anyStepRequiredApproval,
            state.totalRedactedCount,
            "program.run 触达硬上限停步：name=${state.program.name}, step=$stepNumber, action=$stepAction, executed=${state.executedStepCount}, reason=$reason, duration_ms=$runDurationMs",
        )
        return ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_PROGRAM_LIMIT_EXCEEDED,
            message = reason,
            redactedCount = state.totalRedactedCount,
            data = buildFailureData(
                programName = state.program.name,
                totalSteps = state.totalStaticSteps,
                failedStepIndex = stepIndex,
                failedAction = stepAction,
                completedSteps = state.completedSteps,
                executedSteps = state.executedStepCount,
                completedSummaries = state.stepSummaries,
                startedAtMs = state.runStartedAtMs,
                finishedAtMs = finishedAtMs,
                durationMs = runDurationMs,
            ),
            auditSummary = "program.run 触达硬上限停步：name=${state.program.name}, code=${ErrorCodes.ERR_PROGRAM_LIMIT_EXCEEDED}, duration_ms=$runDurationMs",
            localRequiresApproval = state.anyStepRequiredApproval,
        )
    }

    private fun buildConditionBlockedOutcome(
        state: RunExecutionState,
        stepIndex: Int,
        stepNumber: Int,
        stepAction: String,
        blocked: ConditionEvalResult.Blocked,
    ): ActionExecutionOutcome {
        val finishedAtMs = nowMsProvider()
        val runDurationMs = (finishedAtMs - state.runStartedAtMs).coerceAtLeast(0L)
        auditLogger(
            state.taskId,
            "program.run.failed",
            blocked.errorCode,
            true,
            state.totalRedactedCount,
            "program.run 第 $stepNumber 步($stepAction)条件检查被安全策略拦截：${blocked.errorCode}, duration_ms=$runDurationMs",
        )
        return ActionExecutionOutcome(
            ok = false,
            code = blocked.errorCode,
            message = "第 $stepNumber 步($stepAction)条件检查被安全策略拦截：${blocked.message}",
            redactedCount = state.totalRedactedCount,
            data = buildFailureData(
                programName = state.program.name,
                totalSteps = state.totalStaticSteps,
                failedStepIndex = stepIndex,
                failedAction = stepAction,
                completedSteps = state.completedSteps,
                executedSteps = state.executedStepCount,
                completedSummaries = state.stepSummaries,
                startedAtMs = state.runStartedAtMs,
                finishedAtMs = finishedAtMs,
                durationMs = runDurationMs,
            ),
            auditSummary = "program.run 安全拦截：name=${state.program.name}, code=${blocked.errorCode}",
            localRequiresApproval = true,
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
        object TimedOut : ExpectCheckResult()
    }

    private enum class InterStepWaitResult {
        COMPLETED,
        PAUSED,
        DEADLINE_EXCEEDED,
    }

    private fun verifyExpectation(
        expect: StepExpectation,
        displayId: Int,
        runDeadlineAtMs: Long,
    ): ExpectCheckResult {
        val expectDeadlineMs = nowMsProvider() + expect.timeoutMs.coerceAtLeast(0L)
        val effectiveDeadlineMs = minOf(expectDeadlineMs, runDeadlineAtMs)
        var lastReason = "前置条件未满足"
        var lastActual = buildJsonObject { put("display_id", displayId) }

        while (true) {
            if (nowMsProvider() >= runDeadlineAtMs || Thread.currentThread().isInterrupted) {
                return ExpectCheckResult.TimedOut
            }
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

            val nowMs = nowMsProvider()
            if (nowMs >= runDeadlineAtMs || Thread.currentThread().isInterrupted) {
                return ExpectCheckResult.TimedOut
            }
            val remainingMs = effectiveDeadlineMs - nowMs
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
        val mismatches = ArrayList<String>(5)
        if (!expect.packageName.isNullOrBlank() &&
            !payload.packageName.equals(expect.packageName, ignoreCase = true)
        ) {
            mismatches.add("package_name 不匹配(期望=${expect.packageName}, 实际=${payload.packageName.orEmpty()})")
        }
        if (!expect.fingerprint.isNullOrBlank() && payload.fingerprint != expect.fingerprint) {
            mismatches.add("fingerprint 不匹配(期望=${expect.fingerprint}, 实际=${payload.fingerprint})")
        }
        if (!expect.ref.isNullOrBlank()) {
            val hasRef = payload.nodes.any { it.ref == expect.ref }
            if (!hasRef) {
                mismatches.add("未找到期望元素 ref=${expect.ref}")
            }
        }
        if (!expect.viewId.isNullOrBlank()) {
            val targetId = expect.viewId
            val hasViewId = payload.nodes.any { node ->
                node.viewId?.equals(targetId, ignoreCase = false) == true ||
                    node.viewId?.endsWith(":id/$targetId") == true
            }
            if (!hasViewId) {
                mismatches.add("未找到期望节点 view_id=$targetId")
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
        expect.viewId?.let { put("view_id", it) }
        expect.packageName?.let { put("package_name", it) }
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
        completedSteps: Int,
        executedSteps: Int,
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
        put("completed_steps", completedSteps)
        put("executed_steps", executedSteps)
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

    private fun waitInterStepDelay(
        delayMs: Long,
        runDeadlineAtMs: Long,
    ): InterStepWaitResult {
        if (delayMs <= 0L) return InterStepWaitResult.COMPLETED
        val deadlineMs = nowMsProvider() + delayMs
        var sleptMs = 0L
        while (true) {
            if (isPausedProvider()) {
                return InterStepWaitResult.PAUSED
            }
            val nowMs = nowMsProvider()
            if (nowMs >= runDeadlineAtMs || Thread.currentThread().isInterrupted) {
                return InterStepWaitResult.DEADLINE_EXCEEDED
            }
            val remainingByClock = deadlineMs - nowMs
            val remainingBySlept = delayMs - sleptMs
            val remainingByRunDeadline = runDeadlineAtMs - nowMs
            val remainingMs = minOf(remainingByClock, remainingBySlept)
            if (remainingMs <= 0L) {
                return InterStepWaitResult.COMPLETED
            }
            val chunk = minOf(expectPollIntervalMs.coerceAtLeast(1L), remainingMs, remainingByRunDeadline.coerceAtLeast(1L))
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
        label: String?,
        outcome: ActionExecutionOutcome,
        expectMatched: Boolean?,
        skippedOnFail: Boolean,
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
            label?.let { put("label", it) }
            put("ok", outcome.ok)
            put("code", outcome.code)
            put("message", scrubPlaintext(outcome.message, secretsToScrub))
            if (expectMatched != null) {
                put("expect_matched", expectMatched)
            }
            if (skippedOnFail) {
                put("skipped_on_fail", true)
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
        skippedOnFail: Boolean = false,
    ): String {
        val status = when {
            outcome.ok -> "成功"
            skippedOnFail -> "失败(${outcome.code}，已跳过)"
            else -> "失败(${outcome.code})"
        }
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
        const val DEFAULT_RUN_TIMEOUT_MS = 120_000L

        /**
         * 严禁被 on_fail=skip 跳过的安全硬拒绝、停用与硬上限错误码。
         */
        private val NON_SKIPPABLE_SECURITY_OR_LIMIT_CODES = setOf(
            ErrorCodes.ERR_EXECUTOR_PAUSED,
            ErrorCodes.ERR_BLACKLISTED_PACKAGE,
            ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED,
            ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
            ErrorCodes.ERR_PRIVILEGE_ESCALATION_BLOCKED,
            ErrorCodes.ERR_UNINSTALL_PROTECTED_BLOCKED,
            ErrorCodes.ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED,
            ErrorCodes.ERR_EMERGENCY_CALL_BLOCKED,
            ErrorCodes.ERR_USER_DENIED,
            ErrorCodes.ERR_RELAY_TIMEOUT,
            ErrorCodes.ERR_PROGRAM_LIMIT_EXCEEDED,
        )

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
                service.captureDisplayWindowTree(
                    displayId = displayId,
                    maxNodes = UiTreeExtractor.DEFAULT_MAX_NODES,
                )
            }
        }

        private fun defaultSleepMs(durationMs: Long) {
            try {
                Thread.sleep(durationMs.coerceAtLeast(1L))
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }
}
