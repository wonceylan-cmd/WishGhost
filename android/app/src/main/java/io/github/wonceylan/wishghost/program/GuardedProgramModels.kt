package io.github.wonceylan.wishghost.program

import io.github.wonceylan.wishghost.guard.ActionPolicy
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

@Serializable
data class ProgramParamDef(
    val name: String,
    val required: Boolean = true,
    val sensitive: Boolean = false,
    @SerialName("default_value") val defaultValue: JsonElement? = null,
    val description: String? = null,
)

@Serializable
data class StepExpectation(
    val text: String? = null,
    val ref: String? = null,
    val fingerprint: String? = null,
    @SerialName("display_id") val displayId: Int? = null,
    @SerialName("timeout_ms") val timeoutMs: Long = 0L,
    @SerialName("view_id") val viewId: String? = null,
    @SerialName("package_name") val packageName: String? = null,
) {
    fun hasAnyCondition(): Boolean {
        return !text.isNullOrBlank() ||
            !ref.isNullOrBlank() ||
            !fingerprint.isNullOrBlank() ||
            !viewId.isNullOrBlank() ||
            !packageName.isNullOrBlank()
    }
}

@Serializable
data class ProgramStep(
    val action: String,
    val params: JsonObject = JsonObject(emptyMap()),
    val expect: StepExpectation? = null,
    val label: String? = null,
    @SerialName("delay_ms") val delayMs: Long? = null,
    @SerialName("on_fail") val onFail: String = GuardedProgramParser.ON_FAIL_STOP,
    @SerialName("save_as") val saveAs: String? = null,
    @SerialName("save_field") val saveField: String? = null,
    val steps: List<ProgramStep>? = null,
)

@Serializable
data class GuardedProgram(
    val name: String,
    val description: String? = null,
    val params: List<ProgramParamDef> = emptyList(),
    val steps: List<ProgramStep>,
    @SerialName("step_delay_ms") val stepDelayMs: Long = 0L,
    val variables: Map<String, JsonElement> = emptyMap(),
    @SerialName("max_total_steps") val maxTotalSteps: Int? = null,
    @SerialName("max_duration_ms") val maxDurationMs: Long? = null,
)

@Serializable
data class StoredGuardedProgram(
    val program: GuardedProgram,
    @SerialName("created_at_sec") val createdAtSec: Long,
    @SerialName("updated_at_sec") val updatedAtSec: Long,
)

sealed class ProgramValidationResult<out T> {
    data class Valid<T>(val value: T) : ProgramValidationResult<T>()
    data class Invalid(val message: String) : ProgramValidationResult<Nothing>()
}

sealed class ParamSubstitutionResult {
    data class Success(
        val steps: List<ProgramStep>,
        val sensitiveParamNames: Set<String>,
        val initialVariables: Map<String, JsonElement> = emptyMap(),
    ) : ParamSubstitutionResult()

    data class MissingParams(
        val missingNames: List<String>,
    ) : ParamSubstitutionResult()
}

sealed class ParsedJumpTarget {
    data object Next : ParsedJumpTarget()
    data object End : ParsedJumpTarget()
    data object Fail : ParsedJumpTarget()
    data class StepIndex(val index: Int) : ParsedJumpTarget()
}

data class ProgramConditionSpec(
    val kind: String,
    val text: String? = null,
    val ref: String? = null,
    val viewId: String? = null,
    val packageName: String? = null,
    val fingerprint: String? = null,
    val displayId: Int? = null,
    val varName: String? = null,
    val op: String? = null,
    val expectedValue: JsonElement? = null,
    val negate: Boolean = false,
)

/**
 * Guarded Program 校验、控制流结构检查、参数/变量占位符解析与替换工具（纯 Kotlin，便于 JVM 单测）。
 */
object GuardedProgramParser {

    const val MAX_STEPS = 50
    const val MAX_PARAMS = 32
    const val MAX_INITIAL_VARIABLES = 32
    const val MAX_RUNTIME_VARIABLES = 64
    const val MAX_VARIABLE_STRING_LENGTH = 512
    const val MAX_EXPECT_TIMEOUT_MS = 15_000L
    const val MAX_WAIT_FOR_TIMEOUT_MS = 30_000L
    const val DEFAULT_WAIT_FOR_TIMEOUT_MS = 5_000L
    const val MAX_STEP_DELAY_MS = 15_000L
    const val MAX_DESCRIPTION_LENGTH = 256

    // 防死循环与待机耗电硬封顶
    const val MAX_EXECUTED_STEPS_HARD_CAP = 100
    const val MAX_LOOP_ITERATIONS_HARD_CAP = 20
    const val MAX_LOOP_NESTING_DEPTH = 2
    const val MIN_RUN_DURATION_MS = 1_000L
    const val MAX_RUN_DURATION_MS_HARD_CAP = 180_000L
    const val DEFAULT_RUN_DURATION_MS = 120_000L

    // 控制流步骤动作名
    const val ACTION_WAIT_FOR = "wait_for"
    const val ACTION_IF = "if"
    const val ACTION_LOOP = "loop"
    const val ACTION_SET_VAR = "set_var"

    // 失败策略
    const val ON_FAIL_STOP = "stop"
    const val ON_FAIL_SKIP = "skip"

    // 循环上限策略
    const val ON_LIMIT_CONTINUE = "continue"
    const val ON_LIMIT_FAIL = "fail"

    // 条件类型
    const val COND_UI_EXISTS = "ui_exists"
    const val COND_UI_NOT_EXISTS = "ui_not_exists"
    const val COND_VAR = "var"

    val controlFlowStepActions: Set<String> = setOf(
        ACTION_WAIT_FOR,
        ACTION_IF,
        ACTION_LOOP,
        ACTION_SET_VAR,
    )

    val reservedRuntimeVariableNames: Set<String> = setOf(
        "_last_ok",
        "_last_code",
        "_step_count",
        "_loop_index",
        "_trigger_id",
        "_trigger_type",
        "_trigger_package",
    )

    private val allowedVarOps: Set<String> = setOf(
        "equals", "eq",
        "not_equals", "ne",
        "contains",
        "gt", "gte", "lt", "lte",
        "truthy", "falsy",
        "exists", "not_exists",
    )

    private val programNameRegex = Regex("^[a-zA-Z0-9._-]{1,64}$")
    private val paramNameRegex = Regex("^[a-zA-Z0-9_.-]{1,64}$")
    private val labelRegex = Regex("^[a-zA-Z0-9_.-]{1,64}$")
    private val placeholderRegex = Regex("\\{\\{\\s*([a-zA-Z0-9_.-]+)\\s*\\}\\}")
    private val wholePlaceholderRegex = Regex("^\\{\\{\\s*([a-zA-Z0-9_.-]+)\\s*\\}\\}$")

    /**
     * 程序步骤允许复用的动作集合：仅限只读、受控操作、虚拟屏动作与内置控制流步骤，
     * 严禁嵌套 program.* 或高危管理动作（update.install / token.rotate）。
     */
    val allowedStepActions: Set<String> =
        ActionPolicy.readOnlyWhitelist +
            ActionPolicy.phase2OperationWhitelist +
            ActionPolicy.virtualDisplayWhitelist +
            controlFlowStepActions

    fun isValidProgramName(name: String?): Boolean {
        val trimmed = name?.trim().orEmpty()
        return trimmed.isNotEmpty() && programNameRegex.matches(trimmed)
    }

    fun isControlFlowAction(action: String): Boolean = action in controlFlowStepActions

    fun normalizeOnFail(raw: String?): String? {
        if (raw == null) return ON_FAIL_STOP
        return when (raw.trim().lowercase()) {
            "", "stop", "fail", "abort" -> ON_FAIL_STOP
            "skip", "continue", "ignore" -> ON_FAIL_SKIP
            else -> null
        }
    }

    fun parseProgramObject(obj: JsonObject): ProgramValidationResult<GuardedProgram> {
        val nameRaw = obj.stringField("name")?.trim().orEmpty()
        if (!isValidProgramName(nameRaw)) {
            return ProgramValidationResult.Invalid("program.name 必须为 1..64 位字母/数字/._- 字符")
        }

        val description = if (obj.containsKey("description") && obj["description"] !is JsonNull) {
            val d = obj.stringField("description")
                ?: return ProgramValidationResult.Invalid("program.description 必须为字符串")
            d.trim().take(MAX_DESCRIPTION_LENGTH)
        } else {
            null
        }

        val parsedParams = when (val paramDefs = parseParamDefs(obj["params"])) {
            is ProgramValidationResult.Invalid -> return paramDefs
            is ProgramValidationResult.Valid -> paramDefs.value
        }

        val parsedVariables = when (val varsRes = parseInitialVariables(obj["variables"])) {
            is ProgramValidationResult.Invalid -> return varsRes
            is ProgramValidationResult.Valid -> varsRes.value
        }

        val stepsElem = obj["steps"] as? JsonArray
            ?: return ProgramValidationResult.Invalid("program.steps 必须为非空 JSON 数组")
        if (stepsElem.isEmpty()) {
            return ProgramValidationResult.Invalid("program.steps 不能为空")
        }

        val staticStepBudget = IntArray(1) { 0 }
        val steps = when (val parsedSteps = parseStepList(stepsElem, "steps", depth = 0, staticStepBudget = staticStepBudget)) {
            is ProgramValidationResult.Invalid -> return parsedSteps
            is ProgramValidationResult.Valid -> parsedSteps.value
        }

        val stepDelayMs = when (val parsedDelay = parseOptionalDelayMs(obj, "program")) {
            is ProgramValidationResult.Invalid -> return parsedDelay
            is ProgramValidationResult.Valid -> parsedDelay.value ?: 0L
        }

        val maxTotalSteps = if (obj.containsKey("max_total_steps") && obj["max_total_steps"] !is JsonNull) {
            val prim = obj["max_total_steps"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed !in 1..MAX_EXECUTED_STEPS_HARD_CAP) {
                return ProgramValidationResult.Invalid(
                    "program.max_total_steps 必须为 1..$MAX_EXECUTED_STEPS_HARD_CAP 之间的整数",
                )
            }
            parsed
        } else {
            null
        }

        val maxDurationMs = if (obj.containsKey("max_duration_ms") && obj["max_duration_ms"] !is JsonNull) {
            val prim = obj["max_duration_ms"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
            if (parsed == null || parsed !in MIN_RUN_DURATION_MS..MAX_RUN_DURATION_MS_HARD_CAP) {
                return ProgramValidationResult.Invalid(
                    "program.max_duration_ms 必须为 $MIN_RUN_DURATION_MS..$MAX_RUN_DURATION_MS_HARD_CAP 之间的整数",
                )
            }
            parsed
        } else {
            null
        }

        return ProgramValidationResult.Valid(
            GuardedProgram(
                name = nameRaw,
                description = description,
                params = parsedParams,
                steps = steps,
                stepDelayMs = stepDelayMs,
                variables = parsedVariables,
                maxTotalSteps = maxTotalSteps,
                maxDurationMs = maxDurationMs,
            ),
        )
    }

    private fun parseInitialVariables(elem: JsonElement?): ProgramValidationResult<Map<String, JsonElement>> {
        if (elem == null || elem is JsonNull) {
            return ProgramValidationResult.Valid(emptyMap())
        }
        val obj = elem as? JsonObject
            ?: return ProgramValidationResult.Invalid("program.variables 必须为 JSON 对象")
        if (obj.size > MAX_INITIAL_VARIABLES) {
            return ProgramValidationResult.Invalid("program.variables 数量不能超过 $MAX_INITIAL_VARIABLES")
        }
        val out = LinkedHashMap<String, JsonElement>(obj.size)
        for ((k, v) in obj) {
            val key = k.trim()
            if (!paramNameRegex.matches(key) || key.startsWith("_")) {
                return ProgramValidationResult.Invalid("program.variables 变量名非法或占用保留前缀: $k")
            }
            if (v is JsonPrimitive && v.isString && v.content.length > MAX_VARIABLE_STRING_LENGTH) {
                return ProgramValidationResult.Invalid("program.variables.$key 字符串长度不能超过 $MAX_VARIABLE_STRING_LENGTH")
            }
            out[key] = v
        }
        return ProgramValidationResult.Valid(out)
    }

    private fun parseStepList(
        stepsElem: JsonArray,
        pathPrefix: String,
        depth: Int,
        staticStepBudget: IntArray,
    ): ProgramValidationResult<List<ProgramStep>> {
        if (stepsElem.isEmpty()) {
            return ProgramValidationResult.Invalid("$pathPrefix 不能为空")
        }
        val steps = ArrayList<ProgramStep>(stepsElem.size)
        val labelsInScope = LinkedHashMap<String, Int>()
        for ((idx, elem) in stepsElem.withIndex()) {
            staticStepBudget[0] += 1
            if (staticStepBudget[0] > MAX_STEPS) {
                return ProgramValidationResult.Invalid("program.steps 总步数（含循环子步骤）不能超过 $MAX_STEPS")
            }
            val stepObj = elem as? JsonObject
                ?: return ProgramValidationResult.Invalid("$pathPrefix[$idx] 必须为 JSON 对象")
            val parsedStep = parseStep(stepObj, "$pathPrefix[$idx]", depth, staticStepBudget)
            when (parsedStep) {
                is ProgramValidationResult.Invalid -> return parsedStep
                is ProgramValidationResult.Valid -> {
                    val step = parsedStep.value
                    if (!step.label.isNullOrBlank()) {
                        if (labelsInScope.containsKey(step.label)) {
                            return ProgramValidationResult.Invalid("$pathPrefix 存在重复 label: ${step.label}")
                        }
                        labelsInScope[step.label] = idx
                    }
                    steps.add(step)
                }
            }
        }

        // 二次校验同级作用域内的跳转目标合法性
        for ((idx, step) in steps.withIndex()) {
            val stepPath = "$pathPrefix[$idx]"
            when (step.action) {
                ACTION_IF -> {
                    val thenRes = validateJumpTargetElem(step.params["then_goto"], steps.size, labelsInScope, "$stepPath.params.then_goto")
                    if (thenRes is ProgramValidationResult.Invalid) return thenRes
                    val elseRes = validateJumpTargetElem(step.params["else_goto"], steps.size, labelsInScope, "$stepPath.params.else_goto")
                    if (elseRes is ProgramValidationResult.Invalid) return elseRes
                }
                ACTION_WAIT_FOR -> {
                    val timeoutGoto = step.params["timeout_goto"]
                    if (timeoutGoto != null && timeoutGoto !is JsonNull) {
                        val gotoRes = validateJumpTargetElem(timeoutGoto, steps.size, labelsInScope, "$stepPath.params.timeout_goto")
                        if (gotoRes is ProgramValidationResult.Invalid) return gotoRes
                    }
                    val onTimeoutRaw = step.params.stringField("on_timeout")?.trim()
                    if (onTimeoutRaw != null && onTimeoutRaw.startsWith("goto:", ignoreCase = true)) {
                        val targetLabel = onTimeoutRaw.substring(5).trim()
                        val gotoRes = validateJumpTargetElem(JsonPrimitive(targetLabel), steps.size, labelsInScope, "$stepPath.params.on_timeout")
                        if (gotoRes is ProgramValidationResult.Invalid) return gotoRes
                    }
                }
                ACTION_LOOP -> {
                    if (step.steps == null) {
                        val targetElem = step.params["goto"] ?: step.params["target"]
                        val gotoRes = validateJumpTargetElem(targetElem, steps.size, labelsInScope, "$stepPath.params.goto", allowControlKeywords = false)
                        if (gotoRes is ProgramValidationResult.Invalid) return gotoRes
                    }
                }
            }
        }
        return ProgramValidationResult.Valid(steps)
    }

    private fun parseParamDefs(elem: JsonElement?): ProgramValidationResult<List<ProgramParamDef>> {
        if (elem == null || elem is JsonNull) {
            return ProgramValidationResult.Valid(emptyList())
        }
        val arr = elem as? JsonArray
            ?: return ProgramValidationResult.Invalid("program.params 必须为数组")
        if (arr.size > MAX_PARAMS) {
            return ProgramValidationResult.Invalid("program.params 参数定义数量不能超过 $MAX_PARAMS")
        }
        val seen = LinkedHashSet<String>()
        val result = ArrayList<ProgramParamDef>(arr.size)
        for ((idx, item) in arr.withIndex()) {
            when (item) {
                is JsonPrimitive -> {
                    if (!item.isString) {
                        return ProgramValidationResult.Invalid("program.params[$idx] 字符串简写必须为参数名字符串")
                    }
                    val pName = item.content.trim()
                    if (!paramNameRegex.matches(pName)) {
                        return ProgramValidationResult.Invalid("program.params[$idx] 参数名非法: $pName")
                    }
                    if (!seen.add(pName)) {
                        return ProgramValidationResult.Invalid("program.params 存在重复参数名: $pName")
                    }
                    result.add(ProgramParamDef(name = pName, required = true, sensitive = false))
                }
                is JsonObject -> {
                    val pName = item.stringField("name")?.trim().orEmpty()
                    if (!paramNameRegex.matches(pName)) {
                        return ProgramValidationResult.Invalid("program.params[$idx].name 非法")
                    }
                    if (!seen.add(pName)) {
                        return ProgramValidationResult.Invalid("program.params 存在重复参数名: $pName")
                    }
                    val required = if (item.containsKey("required") && item["required"] !is JsonNull) {
                        (item["required"] as? JsonPrimitive)?.booleanOrNull
                            ?: return ProgramValidationResult.Invalid("program.params[$idx].required 必须为布尔值")
                    } else {
                        true
                    }
                    val sensitive = if (item.containsKey("sensitive") && item["sensitive"] !is JsonNull) {
                        (item["sensitive"] as? JsonPrimitive)?.booleanOrNull
                            ?: return ProgramValidationResult.Invalid("program.params[$idx].sensitive 必须为布尔值")
                    } else {
                        false
                    }
                    val defaultVal = item["default_value"] ?: item["default"]
                    val cleanedDefault = if (defaultVal is JsonNull) null else defaultVal
                    val desc = if (item.containsKey("description") && item["description"] !is JsonNull) {
                        item.stringField("description")?.trim()?.take(128)
                            ?: return ProgramValidationResult.Invalid("program.params[$idx].description 必须为字符串")
                    } else {
                        null
                    }
                    result.add(
                        ProgramParamDef(
                            name = pName,
                            required = required,
                            sensitive = sensitive,
                            defaultValue = cleanedDefault,
                            description = desc,
                        ),
                    )
                }
                else -> return ProgramValidationResult.Invalid("program.params[$idx] 必须为字符串或对象")
            }
        }
        return ProgramValidationResult.Valid(result)
    }

    private fun parseStep(
        obj: JsonObject,
        stepPath: String,
        depth: Int,
        staticStepBudget: IntArray,
    ): ProgramValidationResult<ProgramStep> {
        val action = obj.stringField("action")?.trim().orEmpty()
        if (action.isEmpty()) {
            return ProgramValidationResult.Invalid("$stepPath.action 不能为空")
        }
        if (action.startsWith("program.")) {
            return ProgramValidationResult.Invalid("$stepPath.action 禁止嵌套 program.* 动作")
        }
        if (action !in allowedStepActions) {
            return ProgramValidationResult.Invalid("$stepPath.action 不在允许的程序步骤动作白名单中: $action")
        }

        val stepParamsElem = obj["params"]
        val stepParams = when (stepParamsElem) {
            null, is JsonNull -> JsonObject(emptyMap())
            is JsonObject -> stepParamsElem
            else -> return ProgramValidationResult.Invalid("$stepPath.params 必须为 JSON 对象")
        }

        val expectElem = obj["expect"]
        val expect = when (expectElem) {
            null, is JsonNull -> null
            is JsonObject -> when (val parsed = parseExpect(expectElem, stepPath)) {
                is ProgramValidationResult.Invalid -> return parsed
                is ProgramValidationResult.Valid -> parsed.value
            }
            else -> return ProgramValidationResult.Invalid("$stepPath.expect 必须为 JSON 对象")
        }

        val label = if (obj.containsKey("label") && obj["label"] !is JsonNull) {
            val rawLabel = obj.stringField("label")?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.label 必须为字符串")
            if (rawLabel.isEmpty()) {
                null
            } else if (!labelRegex.matches(rawLabel)) {
                return ProgramValidationResult.Invalid("$stepPath.label 格式非法: $rawLabel")
            } else {
                rawLabel
            }
        } else {
            null
        }

        val delayMs = when (val parsedDelay = parseOptionalDelayMs(obj, stepPath)) {
            is ProgramValidationResult.Invalid -> return parsedDelay
            is ProgramValidationResult.Valid -> parsedDelay.value
        }

        val onFailElem = obj["on_fail"] ?: obj["on_error"]
        val onFail = when (onFailElem) {
            null, is JsonNull -> ON_FAIL_STOP
            is JsonPrimitive -> {
                if (!onFailElem.isString) {
                    return ProgramValidationResult.Invalid("$stepPath.on_fail 必须为字符串 (stop|skip)")
                }
                normalizeOnFail(onFailElem.content)
                    ?: return ProgramValidationResult.Invalid("$stepPath.on_fail 仅支持 stop 或 skip")
            }
            else -> return ProgramValidationResult.Invalid("$stepPath.on_fail 必须为字符串 (stop|skip)")
        }

        val saveAs = if (obj.containsKey("save_as") && obj["save_as"] !is JsonNull) {
            val rawSave = obj.stringField("save_as")?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.save_as 必须为字符串")
            if (!paramNameRegex.matches(rawSave) || rawSave.startsWith("_")) {
                return ProgramValidationResult.Invalid("$stepPath.save_as 变量名非法或占用保留前缀: $rawSave")
            }
            rawSave
        } else {
            null
        }

        val saveField = if (obj.containsKey("save_field") && obj["save_field"] !is JsonNull) {
            obj.stringField("save_field")?.trim()?.takeIf { it.isNotEmpty() }
                ?: return ProgramValidationResult.Invalid("$stepPath.save_field 必须为非空字符串")
        } else {
            null
        }

        var nestedSteps: List<ProgramStep>? = null
        val nestedStepsElem = obj["steps"]
        if (nestedStepsElem != null && nestedStepsElem !is JsonNull) {
            if (action != ACTION_LOOP) {
                return ProgramValidationResult.Invalid("$stepPath.steps 仅允许用于 loop 步骤")
            }
            val nestedArr = nestedStepsElem as? JsonArray
                ?: return ProgramValidationResult.Invalid("$stepPath.steps 必须为 JSON 数组")
            if (depth + 1 > MAX_LOOP_NESTING_DEPTH) {
                return ProgramValidationResult.Invalid("$stepPath loop 嵌套层级不能超过 $MAX_LOOP_NESTING_DEPTH")
            }
            nestedSteps = when (val parsedNested = parseStepList(nestedArr, "$stepPath.steps", depth + 1, staticStepBudget)) {
                is ProgramValidationResult.Invalid -> return parsedNested
                is ProgramValidationResult.Valid -> parsedNested.value
            }
        }

        // 控制流步骤专属校验
        when (action) {
            ACTION_WAIT_FOR -> {
                val res = validateWaitForParams(stepParams, stepPath)
                if (res is ProgramValidationResult.Invalid) return res
            }
            ACTION_IF -> {
                val res = validateIfParams(stepParams, stepPath)
                if (res is ProgramValidationResult.Invalid) return res
            }
            ACTION_LOOP -> {
                val res = validateLoopParams(stepParams, nestedSteps, stepPath)
                if (res is ProgramValidationResult.Invalid) return res
            }
            ACTION_SET_VAR -> {
                val res = validateSetVarParams(stepParams, stepPath)
                if (res is ProgramValidationResult.Invalid) return res
            }
        }

        return ProgramValidationResult.Valid(
            ProgramStep(
                action = action,
                params = stepParams,
                expect = expect,
                label = label,
                delayMs = delayMs,
                onFail = onFail,
                saveAs = saveAs,
                saveField = saveField,
                steps = nestedSteps,
            ),
        )
    }

    private fun validateWaitForParams(params: JsonObject, stepPath: String): ProgramValidationResult<Unit> {
        val text = params.stringField("text")?.trim()?.takeIf { it.isNotEmpty() }
            ?: params.stringField("text_contains")?.trim()?.takeIf { it.isNotEmpty() }
        val ref = params.stringField("ref")?.trim()?.takeIf { it.isNotEmpty() }
        val viewId = params.stringField("view_id")?.trim()?.takeIf { it.isNotEmpty() }
        val pkg = params.stringField("package_name")?.trim()?.takeIf { it.isNotEmpty() }
        val fp = params.stringField("fingerprint")?.trim()?.takeIf { it.isNotEmpty() }
        if (text == null && ref == null && viewId == null && pkg == null && fp == null) {
            return ProgramValidationResult.Invalid(
                "$stepPath.params (wait_for) 至少需要指定 text / ref / view_id / package_name / fingerprint 之一",
            )
        }
        val timeoutElem = params["timeout_ms"] ?: params["timeout"]
        if (timeoutElem != null && timeoutElem !is JsonNull) {
            val prim = timeoutElem as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
            if (parsed == null || parsed !in 0L..MAX_WAIT_FOR_TIMEOUT_MS) {
                return ProgramValidationResult.Invalid(
                    "$stepPath.params.timeout_ms 必须为 0..$MAX_WAIT_FOR_TIMEOUT_MS 之间的整数",
                )
            }
        }
        val displayElem = params["display_id"]
        if (displayElem != null && displayElem !is JsonNull) {
            val prim = displayElem as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed < 0) {
                return ProgramValidationResult.Invalid("$stepPath.params.display_id 必须为非负整数")
            }
        }
        val onTimeoutElem = params["on_timeout"]
        if (onTimeoutElem != null && onTimeoutElem !is JsonNull) {
            val raw = (onTimeoutElem as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.params.on_timeout 必须为字符串")
            val valid = raw.equals("stop", ignoreCase = true) ||
                raw.equals("skip", ignoreCase = true) ||
                raw.equals("continue", ignoreCase = true) ||
                (raw.startsWith("goto:", ignoreCase = true) && raw.substring(5).trim().isNotEmpty())
            if (!valid) {
                return ProgramValidationResult.Invalid(
                    "$stepPath.params.on_timeout 仅支持 stop / skip / goto:<label>",
                )
            }
        }
        return ProgramValidationResult.Valid(Unit)
    }

    private fun validateIfParams(params: JsonObject, stepPath: String): ProgramValidationResult<Unit> {
        val condObj = params["condition"] as? JsonObject
            ?: return ProgramValidationResult.Invalid("$stepPath.params.condition 必须为 JSON 对象")
        when (val parsedCond = parseConditionSpec(condObj, "$stepPath.params.condition")) {
            is ProgramValidationResult.Invalid -> return parsedCond
            is ProgramValidationResult.Valid -> Unit
        }
        return ProgramValidationResult.Valid(Unit)
    }

    private fun validateLoopParams(
        params: JsonObject,
        nestedSteps: List<ProgramStep>?,
        stepPath: String,
    ): ProgramValidationResult<Unit> {
        val maxIterElem = params["max_iterations"] ?: params["count"]
            ?: return ProgramValidationResult.Invalid(
                "$stepPath.params (loop) 必须指定 max_iterations 或 count（1..$MAX_LOOP_ITERATIONS_HARD_CAP）",
            )
        val prim = maxIterElem as? JsonPrimitive
        val maxIter = if (prim != null && !prim.isString) prim.intOrNull else null
        if (maxIter == null || maxIter !in 1..MAX_LOOP_ITERATIONS_HARD_CAP) {
            return ProgramValidationResult.Invalid(
                "$stepPath.params.max_iterations 必须为 1..$MAX_LOOP_ITERATIONS_HARD_CAP 之间的整数（硬封顶）",
            )
        }
        val gotoElem = params["goto"] ?: params["target"]
        if (nestedSteps == null && (gotoElem == null || gotoElem is JsonNull)) {
            return ProgramValidationResult.Invalid(
                "$stepPath (loop) 必须提供内联 steps 数组或 params.goto 跳转目标",
            )
        }
        if (nestedSteps != null && gotoElem != null && gotoElem !is JsonNull) {
            return ProgramValidationResult.Invalid(
                "$stepPath (loop) 不能同时指定内联 steps 与 params.goto",
            )
        }
        val whileElem = params["while"] ?: params["condition"]
        if (whileElem != null && whileElem !is JsonNull) {
            val condObj = whileElem as? JsonObject
                ?: return ProgramValidationResult.Invalid("$stepPath.params.while 必须为 JSON 对象")
            when (val r = parseConditionSpec(condObj, "$stepPath.params.while")) {
                is ProgramValidationResult.Invalid -> return r
                is ProgramValidationResult.Valid -> Unit
            }
        }
        val untilElem = params["until"]
        if (untilElem != null && untilElem !is JsonNull) {
            val condObj = untilElem as? JsonObject
                ?: return ProgramValidationResult.Invalid("$stepPath.params.until 必须为 JSON 对象")
            when (val r = parseConditionSpec(condObj, "$stepPath.params.until")) {
                is ProgramValidationResult.Invalid -> return r
                is ProgramValidationResult.Valid -> Unit
            }
        }
        val varElem = params["var"]
        if (varElem != null && varElem !is JsonNull) {
            val varName = (varElem as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.params.var 必须为字符串")
            if (!paramNameRegex.matches(varName) || varName.startsWith("_")) {
                return ProgramValidationResult.Invalid("$stepPath.params.var 变量名非法或占用保留前缀: $varName")
            }
        }
        val onLimitElem = params["on_limit"]
        if (onLimitElem != null && onLimitElem !is JsonNull) {
            val raw = (onLimitElem as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase()
            if (raw != ON_LIMIT_CONTINUE && raw != ON_LIMIT_FAIL) {
                return ProgramValidationResult.Invalid("$stepPath.params.on_limit 仅支持 continue 或 fail")
            }
        }
        return ProgramValidationResult.Valid(Unit)
    }

    private fun validateSetVarParams(params: JsonObject, stepPath: String): ProgramValidationResult<Unit> {
        val name = params.stringField("name")?.trim().orEmpty()
        if (!paramNameRegex.matches(name) || name.startsWith("_")) {
            return ProgramValidationResult.Invalid("$stepPath.params.name 变量名非法或占用保留前缀")
        }
        val hasValue = params.containsKey("value")
        val hasIncrement = params.containsKey("increment") && params["increment"] !is JsonNull
        if (!hasValue && !hasIncrement) {
            return ProgramValidationResult.Invalid("$stepPath.params (set_var) 必须提供 value 或 increment")
        }
        if (hasIncrement) {
            val prim = params["increment"] as? JsonPrimitive
            if (prim == null || prim.isString || prim.longOrNull == null) {
                return ProgramValidationResult.Invalid("$stepPath.params.increment 必须为整数")
            }
        }
        return ProgramValidationResult.Valid(Unit)
    }

    fun parseConditionSpec(obj: JsonObject, ownerPath: String): ProgramValidationResult<ProgramConditionSpec> {
        val rawType = obj.stringField("type")?.trim()?.lowercase()
        val negate = if (obj.containsKey("negate") && obj["negate"] !is JsonNull) {
            (obj["negate"] as? JsonPrimitive)?.booleanOrNull
                ?: return ProgramValidationResult.Invalid("$ownerPath.negate 必须为布尔值")
        } else {
            false
        }

        val hasVar = obj.containsKey("var") && obj["var"] !is JsonNull
        val text = obj.stringField("text")?.trim()?.takeIf { it.isNotEmpty() }
            ?: obj.stringField("text_contains")?.trim()?.takeIf { it.isNotEmpty() }
        val ref = obj.stringField("ref")?.trim()?.takeIf { it.isNotEmpty() }
        val viewId = obj.stringField("view_id")?.trim()?.takeIf { it.isNotEmpty() }
        val pkg = obj.stringField("package_name")?.trim()?.takeIf { it.isNotEmpty() }
        val fp = obj.stringField("fingerprint")?.trim()?.takeIf { it.isNotEmpty() }
        val hasUiField = text != null || ref != null || viewId != null || pkg != null || fp != null

        val resolvedType = rawType ?: when {
            hasVar -> COND_VAR
            hasUiField -> COND_UI_EXISTS
            else -> return ProgramValidationResult.Invalid("$ownerPath 必须指定有效的 UI 条件或变量条件")
        }

        return when (resolvedType) {
            COND_UI_EXISTS, COND_UI_NOT_EXISTS -> {
                if (!hasUiField) {
                    return ProgramValidationResult.Invalid(
                        "$ownerPath ($resolvedType) 至少需要指定 text / ref / view_id / package_name / fingerprint 之一",
                    )
                }
                val displayId = if (obj.containsKey("display_id") && obj["display_id"] !is JsonNull) {
                    val prim = obj["display_id"] as? JsonPrimitive
                    val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
                    if (parsed == null || parsed < 0) {
                        return ProgramValidationResult.Invalid("$ownerPath.display_id 必须为非负整数")
                    }
                    parsed
                } else {
                    null
                }
                val effectiveNegate = if (resolvedType == COND_UI_NOT_EXISTS) !negate else negate
                ProgramValidationResult.Valid(
                    ProgramConditionSpec(
                        kind = COND_UI_EXISTS,
                        text = text,
                        ref = ref,
                        viewId = viewId,
                        packageName = pkg,
                        fingerprint = fp,
                        displayId = displayId,
                        negate = effectiveNegate,
                    ),
                )
            }
            COND_VAR, "var_equals", "var_not_equals", "var_contains", "var_gt", "var_gte", "var_lt", "var_lte", "var_truthy", "var_exists" -> {
                val varName = obj.stringField("var")?.trim().orEmpty()
                if (!paramNameRegex.matches(varName)) {
                    return ProgramValidationResult.Invalid("$ownerPath.var 变量名非法")
                }
                val op = when (resolvedType) {
                    COND_VAR -> obj.stringField("op")?.trim()?.lowercase() ?: "truthy"
                    "var_equals" -> "equals"
                    "var_not_equals" -> "not_equals"
                    "var_contains" -> "contains"
                    "var_gt" -> "gt"
                    "var_gte" -> "gte"
                    "var_lt" -> "lt"
                    "var_lte" -> "lte"
                    "var_truthy" -> "truthy"
                    "var_exists" -> "exists"
                    else -> "truthy"
                }
                if (op !in allowedVarOps) {
                    return ProgramValidationResult.Invalid("$ownerPath.op 不支持的操作符: $op")
                }
                val expected = obj["value"]
                ProgramValidationResult.Valid(
                    ProgramConditionSpec(
                        kind = COND_VAR,
                        varName = varName,
                        op = op,
                        expectedValue = expected,
                        negate = negate,
                    ),
                )
            }
            else -> ProgramValidationResult.Invalid("$ownerPath.type 不支持的条件类型: $resolvedType")
        }
    }

    private fun validateJumpTargetElem(
        elem: JsonElement?,
        scopeSize: Int,
        labelsInScope: Map<String, Int>,
        ownerPath: String,
        allowControlKeywords: Boolean = true,
    ): ProgramValidationResult<ParsedJumpTarget> {
        if (elem == null || elem is JsonNull) {
            return if (allowControlKeywords) {
                ProgramValidationResult.Valid(ParsedJumpTarget.Next)
            } else {
                ProgramValidationResult.Invalid("$ownerPath 不能为空")
            }
        }
        val prim = elem as? JsonPrimitive
            ?: return ProgramValidationResult.Invalid("$ownerPath 必须为步骤 label 字符串或整数索引")
        if (!prim.isString) {
            val idx = prim.intOrNull
                ?: return ProgramValidationResult.Invalid("$ownerPath 索引必须为整数")
            if (idx !in 0 until scopeSize) {
                return ProgramValidationResult.Invalid("$ownerPath 索引越界: $idx (有效 0..${scopeSize - 1})")
            }
            return ProgramValidationResult.Valid(ParsedJumpTarget.StepIndex(idx))
        }
        val raw = prim.content.trim()
        if (raw.isEmpty()) {
            return if (allowControlKeywords) {
                ProgramValidationResult.Valid(ParsedJumpTarget.Next)
            } else {
                ProgramValidationResult.Invalid("$ownerPath 不能为空字符串")
            }
        }
        if (allowControlKeywords) {
            when (raw.lowercase()) {
                "next" -> return ProgramValidationResult.Valid(ParsedJumpTarget.Next)
                "end", "stop" -> return ProgramValidationResult.Valid(ParsedJumpTarget.End)
                "fail" -> return ProgramValidationResult.Valid(ParsedJumpTarget.Fail)
            }
        }
        val labelIdx = labelsInScope[raw]
            ?: return ProgramValidationResult.Invalid("$ownerPath 引用了不存在的步骤 label: $raw")
        return ProgramValidationResult.Valid(ParsedJumpTarget.StepIndex(labelIdx))
    }

    fun resolveJumpTarget(
        elem: JsonElement?,
        steps: List<ProgramStep>,
    ): ParsedJumpTarget {
        if (elem == null || elem is JsonNull) return ParsedJumpTarget.Next
        val prim = elem as? JsonPrimitive ?: return ParsedJumpTarget.Next
        if (!prim.isString) {
            val idx = prim.intOrNull
            return if (idx != null && idx in steps.indices) ParsedJumpTarget.StepIndex(idx) else ParsedJumpTarget.End
        }
        val raw = prim.content.trim()
        return when (raw.lowercase()) {
            "", "next" -> ParsedJumpTarget.Next
            "end", "stop" -> ParsedJumpTarget.End
            "fail" -> ParsedJumpTarget.Fail
            else -> {
                val idx = steps.indexOfFirst { it.label == raw }
                if (idx >= 0) ParsedJumpTarget.StepIndex(idx) else ParsedJumpTarget.Fail
            }
        }
    }

    fun evaluateVarCondition(
        spec: ProgramConditionSpec,
        variables: Map<String, JsonElement>,
    ): Boolean {
        val key = spec.varName ?: return false
        val actual = variables[key]
        val rawMatch = when (spec.op) {
            "exists" -> actual != null && actual !is JsonNull
            "not_exists" -> actual == null || actual is JsonNull
            "truthy" -> isTruthy(actual)
            "falsy" -> !isTruthy(actual)
            "equals", "eq" -> jsonEquals(actual, spec.expectedValue)
            "not_equals", "ne" -> !jsonEquals(actual, spec.expectedValue)
            "contains" -> {
                val actualStr = elementToString(actual) ?: ""
                val expectedStr = elementToString(spec.expectedValue) ?: ""
                expectedStr.isNotEmpty() && actualStr.contains(expectedStr)
            }
            "gt", "gte", "lt", "lte" -> {
                val a = elementToDouble(actual)
                val b = elementToDouble(spec.expectedValue)
                if (a == null || b == null) {
                    false
                } else {
                    when (spec.op) {
                        "gt" -> a > b
                        "gte" -> a >= b
                        "lt" -> a < b
                        "lte" -> a <= b
                        else -> false
                    }
                }
            }
            else -> false
        }
        return if (spec.negate) !rawMatch else rawMatch
    }

    private fun isTruthy(elem: JsonElement?): Boolean = when (elem) {
        null, is JsonNull -> false
        is JsonPrimitive -> {
            elem.booleanOrNull
                ?: elem.doubleOrNull?.let { it != 0.0 }
                ?: elem.content.trim().let { it.isNotEmpty() && !it.equals("false", ignoreCase = true) && it != "0" }
        }
        is JsonArray -> elem.isNotEmpty()
        is JsonObject -> elem.isNotEmpty()
    }

    private fun jsonEquals(a: JsonElement?, b: JsonElement?): Boolean {
        if (a == null || a is JsonNull) return b == null || b is JsonNull
        if (b == null || b is JsonNull) return false
        if (a == b) return true
        val da = elementToDouble(a)
        val db = elementToDouble(b)
        if (da != null && db != null) return da == db
        val ba = (a as? JsonPrimitive)?.booleanOrNull
        val bb = (b as? JsonPrimitive)?.booleanOrNull
        if (ba != null && bb != null) return ba == bb
        val sa = elementToString(a)
        val sb = elementToString(b)
        return sa != null && sb != null && sa == sb
    }

    private fun elementToString(elem: JsonElement?): String? = when (elem) {
        null, is JsonNull -> null
        is JsonPrimitive -> elem.contentOrNull ?: elem.toString()
        else -> elem.toString()
    }

    private fun elementToDouble(elem: JsonElement?): Double? = when (elem) {
        is JsonPrimitive -> if (!elem.isString) elem.doubleOrNull else elem.content.trim().toDoubleOrNull()
        else -> null
    }

    internal fun parseOptionalDelayMs(
        obj: JsonObject,
        ownerLabel: String,
    ): ProgramValidationResult<Long?> {
        var resolved: Long? = null
        for (key in listOf("step_delay_ms", "delay_ms")) {
            if (obj.containsKey(key) && obj[key] !is JsonNull) {
                val prim = obj[key] as? JsonPrimitive
                val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
                if (parsed == null || parsed !in 0L..MAX_STEP_DELAY_MS) {
                    return ProgramValidationResult.Invalid(
                        "$ownerLabel.$key 必须为 0..$MAX_STEP_DELAY_MS 之间的整数",
                    )
                }
                if (resolved == null) {
                    resolved = parsed
                }
            }
        }
        return ProgramValidationResult.Valid(resolved)
    }

    private fun parseExpect(obj: JsonObject, stepPath: String): ProgramValidationResult<StepExpectation> {
        val text = when {
            obj.containsKey("text") && obj["text"] !is JsonNull -> {
                obj.stringField("text")?.trim()
                    ?: return ProgramValidationResult.Invalid("$stepPath.expect.text 必须为字符串")
            }
            obj.containsKey("text_contains") && obj["text_contains"] !is JsonNull -> {
                obj.stringField("text_contains")?.trim()
                    ?: return ProgramValidationResult.Invalid("$stepPath.expect.text_contains 必须为字符串")
            }
            else -> null
        }

        val ref = if (obj.containsKey("ref") && obj["ref"] !is JsonNull) {
            obj.stringField("ref")?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.expect.ref 必须为字符串")
        } else {
            null
        }

        val viewId = if (obj.containsKey("view_id") && obj["view_id"] !is JsonNull) {
            obj.stringField("view_id")?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.expect.view_id 必须为字符串")
        } else {
            null
        }

        val packageName = if (obj.containsKey("package_name") && obj["package_name"] !is JsonNull) {
            obj.stringField("package_name")?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.expect.package_name 必须为字符串")
        } else {
            null
        }

        val fingerprint = if (obj.containsKey("fingerprint") && obj["fingerprint"] !is JsonNull) {
            obj.stringField("fingerprint")?.trim()
                ?: return ProgramValidationResult.Invalid("$stepPath.expect.fingerprint 必须为字符串")
        } else {
            null
        }

        val displayId = if (obj.containsKey("display_id") && obj["display_id"] !is JsonNull) {
            val prim = obj["display_id"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed < 0) {
                return ProgramValidationResult.Invalid("$stepPath.expect.display_id 必须为非负整数")
            }
            parsed
        } else {
            null
        }

        val timeoutMs = when {
            obj.containsKey("timeout_ms") && obj["timeout_ms"] !is JsonNull -> {
                val prim = obj["timeout_ms"] as? JsonPrimitive
                val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
                if (parsed == null || parsed !in 0L..MAX_EXPECT_TIMEOUT_MS) {
                    return ProgramValidationResult.Invalid("$stepPath.expect.timeout_ms 必须为 0..$MAX_EXPECT_TIMEOUT_MS 之间的整数")
                }
                parsed
            }
            obj.containsKey("timeout") && obj["timeout"] !is JsonNull -> {
                val prim = obj["timeout"] as? JsonPrimitive
                val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
                if (parsed == null || parsed !in 0L..MAX_EXPECT_TIMEOUT_MS) {
                    return ProgramValidationResult.Invalid("$stepPath.expect.timeout 必须为 0..$MAX_EXPECT_TIMEOUT_MS 之间的整数")
                }
                parsed
            }
            else -> 0L
        }

        val expectation = StepExpectation(
            text = text?.takeIf { it.isNotEmpty() },
            ref = ref?.takeIf { it.isNotEmpty() },
            fingerprint = fingerprint?.takeIf { it.isNotEmpty() },
            displayId = displayId,
            timeoutMs = timeoutMs,
            viewId = viewId?.takeIf { it.isNotEmpty() },
            packageName = packageName?.takeIf { it.isNotEmpty() },
        )
        if (!expectation.hasAnyCondition()) {
            return ProgramValidationResult.Invalid("$stepPath.expect 至少需要指定 text / ref / view_id / package_name / fingerprint 之一")
        }
        return ProgramValidationResult.Valid(expectation)
    }

    /**
     * 收集程序 steps（含嵌套 loop.steps）中所有通过 `{{param}}` 引用的占位符名。
     */
    fun collectReferencedParams(steps: List<ProgramStep>): Set<String> {
        val referenced = LinkedHashSet<String>()
        for (step in steps) {
            collectFromElement(step.params, referenced)
            step.expect?.let { exp ->
                exp.text?.let { collectFromString(it, referenced) }
                exp.ref?.let { collectFromString(it, referenced) }
                exp.fingerprint?.let { collectFromString(it, referenced) }
                exp.viewId?.let { collectFromString(it, referenced) }
                exp.packageName?.let { collectFromString(it, referenced) }
            }
            step.steps?.let { nested ->
                referenced.addAll(collectReferencedParams(nested))
            }
        }
        return referenced
    }

    /**
     * 收集程序内会动态产生或初始化的变量名（variables、set_var.name、loop.var、save_as 与内置保留变量）。
     */
    fun collectDeclaredDynamicVariables(program: GuardedProgram): Set<String> {
        val vars = LinkedHashSet<String>(reservedRuntimeVariableNames)
        vars.addAll(program.variables.keys)
        vars.addAll(collectMutableRuntimeVariables(program))
        return vars
    }

    /**
     * 收集程序执行期会被赋值或更新的变量名（set_var.name、loop.var、save_as 与内置保留变量）。
     * 这些变量不可在启动前静态固化，需在每步执行前按实时变量表解析。
     */
    fun collectMutableRuntimeVariables(program: GuardedProgram): Set<String> {
        val vars = LinkedHashSet<String>(reservedRuntimeVariableNames)
        fun walk(list: List<ProgramStep>) {
            for (step in list) {
                step.saveAs?.let { vars.add(it) }
                if (step.action == ACTION_SET_VAR) {
                    step.params.stringField("name")?.trim()?.takeIf { it.isNotEmpty() }?.let { vars.add(it) }
                }
                if (step.action == ACTION_LOOP) {
                    step.params.stringField("var")?.trim()?.takeIf { it.isNotEmpty() }?.let { vars.add(it) }
                }
                step.steps?.let { walk(it) }
            }
        }
        walk(program.steps)
        return vars
    }

    /**
     * 校验必需参数并准备初始变量表及静态占位符替换结果。
     * 任一必需参数或非动态变量占位符缺失且无默认值时，立即返回 MissingParams（不执行任何步骤）。
     */
    fun resolveAndSubstitute(
        program: GuardedProgram,
        runtimeArgs: JsonObject,
    ): ParamSubstitutionResult {
        val effectiveValues = LinkedHashMap<String, JsonElement>()
        val sensitiveNames = LinkedHashSet<String>()
        val missing = LinkedHashSet<String>()

        // 1. 先载入程序声明的初始变量
        for ((k, v) in program.variables) {
            if (v !is JsonNull) {
                effectiveValues[k] = v
            }
        }

        // 2. 再载入参数定义（runtimeArgs 优先于 default_value）
        for (def in program.params) {
            if (def.sensitive) {
                sensitiveNames.add(def.name)
            }
            val provided = runtimeArgs[def.name]?.takeUnless { it is JsonNull }
            val resolved = provided ?: def.defaultValue?.takeUnless { it is JsonNull }
            if (resolved != null) {
                effectiveValues[def.name] = resolved
            } else if (def.required) {
                missing.add(def.name)
            }
        }

        // 3. 未在 params 列表中显式声明但运行时传入的额外参数也允许填充占位符
        for ((key, value) in runtimeArgs) {
            if (value !is JsonNull && !effectiveValues.containsKey(key)) {
                effectiveValues[key] = value
            }
        }

        val dynamicVars = collectDeclaredDynamicVariables(program)
        val mutableVars = collectMutableRuntimeVariables(program)
        val referenced = collectReferencedParams(program.steps)
        for (refName in referenced) {
            val lookupName = normalizeVarLookupName(refName)
            if (!effectiveValues.containsKey(lookupName) && lookupName !in dynamicVars) {
                missing.add(refName)
            }
        }

        if (missing.isNotEmpty()) {
            return ParamSubstitutionResult.MissingParams(missing.toList())
        }

        // 静态参数/不可变初始变量预先替换；运行期会被 set_var / loop / save_as 修改的变量延迟到步前动态解析
        val staticValues = effectiveValues.filterKeys { it !in mutableVars }
        val substitutedSteps = program.steps.map { step ->
            substituteStep(step, staticValues)
        }

        return ParamSubstitutionResult.Success(
            steps = substitutedSteps,
            sensitiveParamNames = sensitiveNames,
            initialVariables = effectiveValues,
        )
    }

    fun substituteStep(
        step: ProgramStep,
        values: Map<String, JsonElement>,
    ): ProgramStep {
        val resolvedParams = substituteObject(step.params, values)
        val resolvedExpect = step.expect?.let { exp ->
            exp.copy(
                text = exp.text?.let { substituteStringOnly(it, values) },
                ref = exp.ref?.let { substituteStringOnly(it, values) },
                fingerprint = exp.fingerprint?.let { substituteStringOnly(it, values) },
                viewId = exp.viewId?.let { substituteStringOnly(it, values) },
                packageName = exp.packageName?.let { substituteStringOnly(it, values) },
            )
        }
        return step.copy(
            params = resolvedParams,
            expect = resolvedExpect,
        )
    }

    fun summarizeControlFlow(program: GuardedProgram): JsonObject {
        var waitForCount = 0
        var ifCount = 0
        var loopCount = 0
        var setVarCount = 0
        var expectCount = 0
        var skipOnFailCount = 0
        var totalStaticSteps = 0

        fun walk(list: List<ProgramStep>) {
            for (step in list) {
                totalStaticSteps++
                when (step.action) {
                    ACTION_WAIT_FOR -> waitForCount++
                    ACTION_IF -> ifCount++
                    ACTION_LOOP -> loopCount++
                    ACTION_SET_VAR -> setVarCount++
                }
                if (step.expect != null) expectCount++
                if (step.onFail == ON_FAIL_SKIP) skipOnFailCount++
                step.steps?.let { walk(it) }
            }
        }
        walk(program.steps)

        val hasConditions = waitForCount > 0 || ifCount > 0 || loopCount > 0 || expectCount > 0
        return buildJsonObject {
            put("has_conditions", hasConditions)
            put("wait_for_count", waitForCount)
            put("if_count", ifCount)
            put("loop_count", loopCount)
            put("set_var_count", setVarCount)
            put("expect_count", expectCount)
            put("skip_on_fail_count", skipOnFailCount)
            put("variable_count", program.variables.size)
            put("total_static_steps", totalStaticSteps)
            put("max_total_steps", program.maxTotalSteps ?: MAX_EXECUTED_STEPS_HARD_CAP)
            put("max_duration_ms", program.maxDurationMs ?: DEFAULT_RUN_DURATION_MS)
        }
    }

    private fun normalizeVarLookupName(rawName: String): String {
        return when {
            rawName.startsWith("vars.") -> rawName.removePrefix("vars.")
            rawName.startsWith("var.") -> rawName.removePrefix("var.")
            rawName.startsWith("params.") -> rawName.removePrefix("params.")
            rawName.startsWith("param.") -> rawName.removePrefix("param.")
            else -> rawName
        }
    }

    private fun lookupVar(rawName: String, values: Map<String, JsonElement>): JsonElement? {
        return values[rawName] ?: values[normalizeVarLookupName(rawName)]
    }

    private fun collectFromElement(element: JsonElement, out: MutableSet<String>) {
        when (element) {
            is JsonPrimitive -> if (element.isString) collectFromString(element.content, out)
            is JsonObject -> element.values.forEach { collectFromElement(it, out) }
            is JsonArray -> element.forEach { collectFromElement(it, out) }
        }
    }

    private fun collectFromString(raw: String, out: MutableSet<String>) {
        placeholderRegex.findAll(raw).forEach { match ->
            out.add(match.groupValues[1])
        }
    }

    fun substituteObject(
        obj: JsonObject,
        values: Map<String, JsonElement>,
    ): JsonObject = buildJsonObject {
        for ((k, v) in obj) {
            put(k, substituteElement(v, values))
        }
    }

    fun substituteElement(
        element: JsonElement,
        values: Map<String, JsonElement>,
    ): JsonElement = when (element) {
        is JsonPrimitive -> {
            if (!element.isString) {
                element
            } else {
                val raw = element.content
                val exact = wholePlaceholderRegex.matchEntire(raw)
                if (exact != null) {
                    val paramName = exact.groupValues[1]
                    lookupVar(paramName, values) ?: element
                } else if (placeholderRegex.containsMatchIn(raw)) {
                    JsonPrimitive(substituteStringOnly(raw, values))
                } else {
                    element
                }
            }
        }
        is JsonObject -> substituteObject(element, values)
        is JsonArray -> buildJsonArray {
            element.forEach { add(substituteElement(it, values)) }
        }
    }

    fun substituteStringOnly(
        raw: String,
        values: Map<String, JsonElement>,
    ): String {
        return placeholderRegex.replace(raw) { match ->
            val name = match.groupValues[1]
            val replacement = lookupVar(name, values)
            when (replacement) {
                is JsonPrimitive -> replacement.contentOrNull ?: replacement.toString()
                null -> match.value
                else -> replacement.toString()
            }
        }
    }

    private fun JsonObject.stringField(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString) return null
        return prim.content
    }
}
