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
) {
    fun hasAnyCondition(): Boolean {
        return !text.isNullOrBlank() || !ref.isNullOrBlank() || !fingerprint.isNullOrBlank()
    }
}

@Serializable
data class ProgramStep(
    val action: String,
    val params: JsonObject = JsonObject(emptyMap()),
    val expect: StepExpectation? = null,
    val label: String? = null,
    @SerialName("delay_ms") val delayMs: Long? = null,
)

@Serializable
data class GuardedProgram(
    val name: String,
    val description: String? = null,
    val params: List<ProgramParamDef> = emptyList(),
    val steps: List<ProgramStep>,
    @SerialName("step_delay_ms") val stepDelayMs: Long = 0L,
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
    ) : ParamSubstitutionResult()

    data class MissingParams(
        val missingNames: List<String>,
    ) : ParamSubstitutionResult()
}

/**
 * Guarded Program 校验、参数占位符解析与替换工具（纯 Kotlin，便于 JVM 单测）。
 */
object GuardedProgramParser {

    const val MAX_STEPS = 50
    const val MAX_PARAMS = 32
    const val MAX_EXPECT_TIMEOUT_MS = 15_000L
    const val MAX_STEP_DELAY_MS = 15_000L
    const val MAX_DESCRIPTION_LENGTH = 256

    private val programNameRegex = Regex("^[a-zA-Z0-9._-]{1,64}$")
    private val paramNameRegex = Regex("^[a-zA-Z0-9_.-]{1,64}$")
    private val placeholderRegex = Regex("\\{\\{\\s*([a-zA-Z0-9_.-]+)\\s*\\}\\}")
    private val wholePlaceholderRegex = Regex("^\\{\\{\\s*([a-zA-Z0-9_.-]+)\\s*\\}\\}$")

    /**
     * 程序步骤允许复用的动作集合：仅限只读、受控操作与虚拟屏动作，
     * 严禁嵌套 program.* 或高危管理动作（update.install / token.rotate）。
     */
    val allowedStepActions: Set<String> =
        ActionPolicy.readOnlyWhitelist +
            ActionPolicy.phase2OperationWhitelist +
            ActionPolicy.virtualDisplayWhitelist

    fun isValidProgramName(name: String?): Boolean {
        val trimmed = name?.trim().orEmpty()
        return trimmed.isNotEmpty() && programNameRegex.matches(trimmed)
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

        val paramDefs = parseParamDefs(obj["params"])
        val parsedParams = when (paramDefs) {
            is ProgramValidationResult.Invalid -> return paramDefs
            is ProgramValidationResult.Valid -> paramDefs.value
        }

        val stepsElem = obj["steps"] as? JsonArray
            ?: return ProgramValidationResult.Invalid("program.steps 必须为非空 JSON 数组")
        if (stepsElem.isEmpty()) {
            return ProgramValidationResult.Invalid("program.steps 不能为空")
        }
        if (stepsElem.size > MAX_STEPS) {
            return ProgramValidationResult.Invalid("program.steps 步数不能超过 $MAX_STEPS")
        }

        val steps = ArrayList<ProgramStep>(stepsElem.size)
        for ((idx, elem) in stepsElem.withIndex()) {
            val stepObj = elem as? JsonObject
                ?: return ProgramValidationResult.Invalid("steps[$idx] 必须为 JSON 对象")
            val parsedStep = parseStep(stepObj, idx)
            when (parsedStep) {
                is ProgramValidationResult.Invalid -> return parsedStep
                is ProgramValidationResult.Valid -> steps.add(parsedStep.value)
            }
        }

        val stepDelayMs = when (val parsedDelay = parseOptionalDelayMs(obj, "program")) {
            is ProgramValidationResult.Invalid -> return parsedDelay
            is ProgramValidationResult.Valid -> parsedDelay.value ?: 0L
        }

        return ProgramValidationResult.Valid(
            GuardedProgram(
                name = nameRaw,
                description = description,
                params = parsedParams,
                steps = steps,
                stepDelayMs = stepDelayMs,
            ),
        )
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

    private fun parseStep(obj: JsonObject, index: Int): ProgramValidationResult<ProgramStep> {
        val action = obj.stringField("action")?.trim().orEmpty()
        if (action.isEmpty()) {
            return ProgramValidationResult.Invalid("steps[$index].action 不能为空")
        }
        if (action.startsWith("program.")) {
            return ProgramValidationResult.Invalid("steps[$index].action 禁止嵌套 program.* 动作")
        }
        if (action !in allowedStepActions) {
            return ProgramValidationResult.Invalid("steps[$index].action 不在允许的程序步骤动作白名单中: $action")
        }

        val stepParamsElem = obj["params"]
        val stepParams = when (stepParamsElem) {
            null, is JsonNull -> JsonObject(emptyMap())
            is JsonObject -> stepParamsElem
            else -> return ProgramValidationResult.Invalid("steps[$index].params 必须为 JSON 对象")
        }

        val expectElem = obj["expect"]
        val expect = when (expectElem) {
            null, is JsonNull -> null
            is JsonObject -> when (val parsed = parseExpect(expectElem, index)) {
                is ProgramValidationResult.Invalid -> return parsed
                is ProgramValidationResult.Valid -> parsed.value
            }
            else -> return ProgramValidationResult.Invalid("steps[$index].expect 必须为 JSON 对象")
        }

        val label = if (obj.containsKey("label") && obj["label"] !is JsonNull) {
            obj.stringField("label")?.trim()?.take(64)
                ?: return ProgramValidationResult.Invalid("steps[$index].label 必须为字符串")
        } else {
            null
        }

        val delayMs = when (val parsedDelay = parseOptionalDelayMs(obj, "steps[$index]")) {
            is ProgramValidationResult.Invalid -> return parsedDelay
            is ProgramValidationResult.Valid -> parsedDelay.value
        }

        return ProgramValidationResult.Valid(
            ProgramStep(
                action = action,
                params = stepParams,
                expect = expect,
                label = label,
                delayMs = delayMs,
            ),
        )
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

    private fun parseExpect(obj: JsonObject, stepIndex: Int): ProgramValidationResult<StepExpectation> {
        val text = when {
            obj.containsKey("text") && obj["text"] !is JsonNull -> {
                obj.stringField("text")?.trim()
                    ?: return ProgramValidationResult.Invalid("steps[$stepIndex].expect.text 必须为字符串")
            }
            obj.containsKey("text_contains") && obj["text_contains"] !is JsonNull -> {
                obj.stringField("text_contains")?.trim()
                    ?: return ProgramValidationResult.Invalid("steps[$stepIndex].expect.text_contains 必须为字符串")
            }
            else -> null
        }

        val ref = if (obj.containsKey("ref") && obj["ref"] !is JsonNull) {
            obj.stringField("ref")?.trim()
                ?: return ProgramValidationResult.Invalid("steps[$stepIndex].expect.ref 必须为字符串")
        } else {
            null
        }

        val fingerprint = if (obj.containsKey("fingerprint") && obj["fingerprint"] !is JsonNull) {
            obj.stringField("fingerprint")?.trim()
                ?: return ProgramValidationResult.Invalid("steps[$stepIndex].expect.fingerprint 必须为字符串")
        } else {
            null
        }

        val displayId = if (obj.containsKey("display_id") && obj["display_id"] !is JsonNull) {
            val prim = obj["display_id"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.intOrNull else null
            if (parsed == null || parsed < 0) {
                return ProgramValidationResult.Invalid("steps[$stepIndex].expect.display_id 必须为非负整数")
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
                    return ProgramValidationResult.Invalid("steps[$stepIndex].expect.timeout_ms 必须为 0..$MAX_EXPECT_TIMEOUT_MS 之间的整数")
                }
                parsed
            }
            obj.containsKey("timeout") && obj["timeout"] !is JsonNull -> {
                val prim = obj["timeout"] as? JsonPrimitive
                val parsed = if (prim != null && !prim.isString) prim.longOrNull else null
                if (parsed == null || parsed !in 0L..MAX_EXPECT_TIMEOUT_MS) {
                    return ProgramValidationResult.Invalid("steps[$stepIndex].expect.timeout 必须为 0..$MAX_EXPECT_TIMEOUT_MS 之间的整数")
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
        )
        if (!expectation.hasAnyCondition()) {
            return ProgramValidationResult.Invalid("steps[$stepIndex].expect 至少需要指定 text / ref / fingerprint 之一")
        }
        return ProgramValidationResult.Valid(expectation)
    }

    /**
     * 收集程序 steps 中所有通过 `{{param}}` 引用的参数名。
     */
    fun collectReferencedParams(steps: List<ProgramStep>): Set<String> {
        val referenced = LinkedHashSet<String>()
        for (step in steps) {
            collectFromElement(step.params, referenced)
            step.expect?.let { exp ->
                exp.text?.let { collectFromString(it, referenced) }
                exp.ref?.let { collectFromString(it, referenced) }
                exp.fingerprint?.let { collectFromString(it, referenced) }
            }
        }
        return referenced
    }

    /**
     * 校验必需参数并执行 `{{param}}` 占位符替换。
     * 任一必需参数或被引用参数缺失且无默认值时，立即返回 MissingParams（不执行任何步骤）。
     */
    fun resolveAndSubstitute(
        program: GuardedProgram,
        runtimeArgs: JsonObject,
    ): ParamSubstitutionResult {
        val effectiveValues = LinkedHashMap<String, JsonElement>()
        val sensitiveNames = LinkedHashSet<String>()
        val missing = LinkedHashSet<String>()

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

        // 未在 params 列表中显式声明但运行时传入的额外参数也允许填充占位符
        for ((key, value) in runtimeArgs) {
            if (value !is JsonNull && !effectiveValues.containsKey(key)) {
                effectiveValues[key] = value
            }
        }

        val referenced = collectReferencedParams(program.steps)
        for (refName in referenced) {
            if (!effectiveValues.containsKey(refName)) {
                missing.add(refName)
            }
        }

        if (missing.isNotEmpty()) {
            return ParamSubstitutionResult.MissingParams(missing.toList())
        }

        val substitutedSteps = program.steps.map { step ->
            val resolvedParams = substituteObject(step.params, effectiveValues)
            val resolvedExpect = step.expect?.let { exp ->
                exp.copy(
                    text = exp.text?.let { substituteStringOnly(it, effectiveValues) },
                    ref = exp.ref?.let { substituteStringOnly(it, effectiveValues) },
                    fingerprint = exp.fingerprint?.let { substituteStringOnly(it, effectiveValues) },
                )
            }
            step.copy(params = resolvedParams, expect = resolvedExpect)
        }

        return ParamSubstitutionResult.Success(
            steps = substitutedSteps,
            sensitiveParamNames = sensitiveNames,
        )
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

    private fun substituteObject(
        obj: JsonObject,
        values: Map<String, JsonElement>,
    ): JsonObject = buildJsonObject {
        for ((k, v) in obj) {
            put(k, substituteElement(v, values))
        }
    }

    private fun substituteElement(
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
                    values[paramName] ?: element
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

    private fun substituteStringOnly(
        raw: String,
        values: Map<String, JsonElement>,
    ): String {
        return placeholderRegex.replace(raw) { match ->
            val name = match.groupValues[1]
            val replacement = values[name]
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
