package io.github.wonceylan.wishghost.program

import io.github.wonceylan.wishghost.executor.ActionExecutionOutcome
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreeExtractor
import io.github.wonceylan.wishghost.service.UiTreePayload
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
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

        val totalSteps = substituted.steps.size
        auditLogger(
            taskId,
            "program.run.start",
            ErrorCodes.OK,
            false,
            0,
            "program.run 开始：name=${program.name}, source=$source, steps=$totalSteps",
        )

        val stepSummaries = ArrayList<JsonObject>(totalSteps)
        var anyStepRequiredApproval = false
        var totalRedactedCount = 0

        for ((index, step) in substituted.steps.withIndex()) {
            val stepNumber = index + 1

            // 每步执行前检查一键停用开关
            if (isPausedProvider()) {
                auditLogger(
                    taskId,
                    "program.run.failed",
                    ErrorCodes.ERR_EXECUTOR_PAUSED,
                    true,
                    totalRedactedCount,
                    "program.run 中途停步：name=${program.name}, step=$stepNumber/$totalSteps, code=${ErrorCodes.ERR_EXECUTOR_PAUSED}",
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
                    ),
                    auditSummary = "program.run 失败：name=${program.name}, step=$stepNumber/$totalSteps, code=${ErrorCodes.ERR_EXECUTOR_PAUSED}",
                    localRequiresApproval = true,
                )
            }

            // Step A: 校验 expect 前置条件（条件不符立即停步，绝不盲点）
            var expectMatched: Boolean? = null
            if (step.expect != null) {
                val effectiveDisplayId = step.expect.displayId
                    ?: (step.params["display_id"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
                    ?: UiSnapshotRegistry.DEFAULT_DISPLAY_ID
                when (val check = verifyExpectation(step.expect, effectiveDisplayId)) {
                    is ExpectCheckResult.Matched -> {
                        expectMatched = true
                        totalRedactedCount += check.redactedCount
                    }
                    is ExpectCheckResult.Blocked -> {
                        val stepSummary = buildJsonObject {
                            put("step_index", index)
                            put("step_number", stepNumber)
                            put("action", step.action)
                            put("ok", false)
                            put("code", check.errorCode)
                            put("message", check.message)
                            put("expect_matched", false)
                        }
                        stepSummaries.add(stepSummary)
                        auditLogger(
                            taskId,
                            "program.run.step",
                            check.errorCode,
                            true,
                            totalRedactedCount,
                            "program.run 第 $stepNumber/$totalSteps 步(${step.action}) expect 拦截：${check.errorCode}",
                        )
                        auditLogger(
                            taskId,
                            "program.run.failed",
                            check.errorCode,
                            true,
                            totalRedactedCount,
                            "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${check.errorCode}",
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
                            ),
                            auditSummary = "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, code=${check.errorCode}",
                            localRequiresApproval = true,
                        )
                    }
                    is ExpectCheckResult.Failed -> {
                        val stepSummary = buildJsonObject {
                            put("step_index", index)
                            put("step_number", stepNumber)
                            put("action", step.action)
                            put("ok", false)
                            put("code", ErrorCodes.ERR_EXPECT_FAILED)
                            put("message", check.reason)
                            put("expect_matched", false)
                        }
                        stepSummaries.add(stepSummary)
                        auditLogger(
                            taskId,
                            "program.run.step",
                            ErrorCodes.ERR_EXPECT_FAILED,
                            false,
                            totalRedactedCount,
                            "program.run 第 $stepNumber/$totalSteps 步(${step.action}) expect 不符停步：${check.reason}",
                        )
                        auditLogger(
                            taskId,
                            "program.run.failed",
                            ErrorCodes.ERR_EXPECT_FAILED,
                            anyStepRequiredApproval,
                            totalRedactedCount,
                            "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${ErrorCodes.ERR_EXPECT_FAILED}",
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
                            ),
                            auditSummary = "program.run 前置条件失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}",
                            localRequiresApproval = anyStepRequiredApproval,
                        )
                    }
                }
            }

            // Step B: 复用统一动作分发器执行（所有安全闸门：硬拒绝/黑名单/敏感词本地确认弹窗同样生效）
            val outcome = stepActionDispatcher(step.action, step.params)
            if (outcome.localRequiresApproval) {
                anyStepRequiredApproval = true
            }
            totalRedactedCount += outcome.redactedCount

            val stepSummary = buildJsonObject {
                put("step_index", index)
                put("step_number", stepNumber)
                put("action", step.action)
                put("ok", outcome.ok)
                put("code", outcome.code)
                put("message", outcome.message)
                if (expectMatched != null) {
                    put("expect_matched", expectMatched)
                }
            }
            stepSummaries.add(stepSummary)

            // 审计单步结果（不记录敏感参数值或输入明文）
            val stepAuditSummary = sanitizeStepAuditSummary(
                stepNumber = stepNumber,
                totalSteps = totalSteps,
                action = step.action,
                outcome = outcome,
                hasSensitiveParams = substituted.sensitiveParamNames.isNotEmpty(),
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
                auditLogger(
                    taskId,
                    "program.run.failed",
                    outcome.code,
                    anyStepRequiredApproval,
                    totalRedactedCount,
                    "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${outcome.code}",
                )
                return ActionExecutionOutcome(
                    ok = false,
                    code = outcome.code,
                    message = "第 $stepNumber 步(${step.action})执行失败(${outcome.code})：${outcome.message}",
                    redactedCount = totalRedactedCount,
                    data = buildFailureData(
                        programName = program.name,
                        totalSteps = totalSteps,
                        failedStepIndex = index,
                        failedAction = step.action,
                        completedSummaries = stepSummaries,
                        stepCode = outcome.code,
                        stepMessage = outcome.message,
                    ),
                    auditSummary = "program.run 失败停步：name=${program.name}, step=$stepNumber/$totalSteps, action=${step.action}, code=${outcome.code}",
                    localRequiresApproval = anyStepRequiredApproval,
                )
            }
        }

        // 所有步骤执行成功：若内联程序指定 save_on_success=true，自动持久化为可回放技能
        var savedAfterRun = false
        if (saveOnSuccess && source == "inline") {
            store.save(program, nowSecProvider())
            savedAfterRun = true
        }

        auditLogger(
            taskId,
            "program.run.end",
            ErrorCodes.OK,
            anyStepRequiredApproval,
            totalRedactedCount,
            "program.run 完成：name=${program.name}, steps=$totalSteps/$totalSteps, saved=$savedAfterRun",
        )

        val data = buildJsonObject {
            put("program_name", program.name)
            put("source", source)
            put("total_steps", totalSteps)
            put("completed_steps", totalSteps)
            put("saved", savedAfterRun)
            put("steps", buildJsonArray { stepSummaries.forEach { add(it) } })
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            redactedCount = totalRedactedCount,
            data = data,
            auditSummary = "program.run 完成：name=${program.name}, steps=$totalSteps/$totalSteps, saved=$savedAfterRun",
            localRequiresApproval = anyStepRequiredApproval,
        )
    }

    private sealed class ExpectCheckResult {
        data class Matched(val redactedCount: Int) : ExpectCheckResult()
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
                    return ExpectCheckResult.Blocked(
                        errorCode = capture.errorCode,
                        message = capture.message,
                    )
                }
                is UiTreeCaptureResult.Success -> {
                    val payload = capture.payload
                    val mismatchReasons = evaluateExpectAgainstTree(expect, payload)
                    if (mismatchReasons.isEmpty()) {
                        return ExpectCheckResult.Matched(redactedCount = payload.redactedCount)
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
    ): JsonObject = buildJsonObject {
        put("program_name", programName)
        put("total_steps", totalSteps)
        put("failed_step", failedStepIndex)
        put("failed_step_number", failedStepIndex + 1)
        put("failed_action", failedAction)
        put("completed_steps", failedStepIndex)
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

    private fun sanitizeStepAuditSummary(
        stepNumber: Int,
        totalSteps: Int,
        action: String,
        outcome: ActionExecutionOutcome,
        hasSensitiveParams: Boolean,
    ): String {
        val status = if (outcome.ok) "成功" else "失败(${outcome.code})"
        return if (hasSensitiveParams || action == "ui.input" || action == "display.input") {
            "program.run 第 $stepNumber/$totalSteps 步 $action $status"
        } else {
            "program.run 第 $stepNumber/$totalSteps 步 $action $status：${outcome.auditSummary}"
        }
    }

    companion object {
        const val DEFAULT_EXPECT_POLL_INTERVAL_MS = 200L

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
