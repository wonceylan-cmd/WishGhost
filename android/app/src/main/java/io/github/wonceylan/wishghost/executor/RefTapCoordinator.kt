package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.guard.ConfirmationGateDecision
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HandoffTriggerDecision
import io.github.wonceylan.wishghost.guard.OperationSafetyGuard
import io.github.wonceylan.wishghost.guard.PasswordHandoffPolicy
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.ocr.OcrCoordinator
import io.github.wonceylan.wishghost.service.ExpectTreeReuseContext
import io.github.wonceylan.wishghost.service.GzipTreeCodec
import io.github.wonceylan.wishghost.service.PasswordHandoffCoordinator
import io.github.wonceylan.wishghost.service.RefLookupResult
import io.github.wonceylan.wishghost.service.TreeStageTimings
import io.github.wonceylan.wishghost.service.UiSnapshotProcessor
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreePruner
import io.github.wonceylan.wishghost.service.UiTreeQueryResult
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.util.Locale

/**
 * 纯 JVM 可测试的 ui.tree / display.tree 增量 diff 参数解析与响应组装器。
 */
internal object UiTreeResponseBuilder {

    private val json = Json {
        encodeDefaults = true
        explicitNulls = false
    }

    private val compactJson = Json {
        encodeDefaults = false
        explicitNulls = false
    }

    /**
     * 外层信封上限 256 KiB (262,144B)；预留外层信封头 + GCM Tag + TaskResponsePayload 包装后，
     * data 字段 UTF-8 JSON 安全上限设为 190,000 字节（Base64 膨胀后约 254 KiB < 256 KiB）。
     */
    internal const val MAX_ENVELOPE_DATA_JSON_BYTES = 190_000

    data class DiffRequestParams(
        val sinceFingerprint: String?,
        val diffRequested: Boolean,
    )

    fun parseAcceptEncoding(params: JsonObject): Result<Boolean> {
        if (!params.containsKey("accept_encoding") || params["accept_encoding"] is JsonNull) {
            return Result.success(false)
        }
        val elem = params["accept_encoding"]
        val tokens: List<String> = when (elem) {
            is JsonPrimitive -> {
                if (!elem.isString) {
                    return Result.failure(IllegalArgumentException("accept_encoding 必须为字符串或字符串数组"))
                }
                elem.content.split(',')
            }
            is JsonArray -> {
                val out = ArrayList<String>(elem.size)
                for (item in elem) {
                    val prim = item as? JsonPrimitive
                    if (prim == null || !prim.isString) {
                        return Result.failure(IllegalArgumentException("accept_encoding 数组元素必须为字符串"))
                    }
                    out.add(prim.content)
                }
                out
            }
            else -> return Result.failure(IllegalArgumentException("accept_encoding 必须为字符串或字符串数组"))
        }

        val acceptsGzip = tokens.any { rawToken ->
            val parts = rawToken.trim().lowercase(Locale.US).split(';')
            val name = parts.firstOrNull()?.trim().orEmpty()
            if (name != "gzip") return@any false
            val qZero = parts.drop(1).any { param ->
                val kv = param.trim().split('=')
                kv.size == 2 && kv[0].trim() == "q" && kv[1].trim().toDoubleOrNull() == 0.0
            }
            !qZero
        }
        return Result.success(acceptsGzip)
    }

    fun parseDiffParams(params: JsonObject): Result<DiffRequestParams> {
        val sinceKey = when {
            params.containsKey("since_fingerprint") && params["since_fingerprint"] !is JsonNull -> "since_fingerprint"
            params.containsKey("last_fingerprint") && params["last_fingerprint"] !is JsonNull -> "last_fingerprint"
            params.containsKey("fingerprint") && params["fingerprint"] !is JsonNull -> "fingerprint"
            else -> null
        }

        val sinceFp = if (sinceKey != null) {
            val prim = params[sinceKey] as? JsonPrimitive
            if (prim == null || !prim.isString || prim.content.trim().isEmpty()) {
                return Result.failure(IllegalArgumentException("$sinceKey 必须为非空字符串"))
            }
            prim.content.trim()
        } else {
            null
        }

        val diffFlag = if (params.containsKey("diff") && params["diff"] !is JsonNull) {
            val prim = params["diff"] as? JsonPrimitive
            val parsed = if (prim != null && !prim.isString) prim.booleanOrNull else null
            if (parsed == null) {
                return Result.failure(IllegalArgumentException("diff 必须为布尔值"))
            }
            parsed
        } else {
            false
        }

        return Result.success(
            DiffRequestParams(
                sinceFingerprint = sinceFp,
                diffRequested = diffFlag,
            ),
        )
    }

    fun buildResponseData(
        result: UiTreeQueryResult,
        displayId: Int? = null,
        stageTimings: TreeStageTimings? = null,
    ): JsonObject {
        val payload = result.payload
        return when (result.diffMode) {
            UiSnapshotRegistry.DIFF_MODE_UNCHANGED -> buildJsonObject {
                if (displayId != null) put("display_id", displayId)
                put("unchanged", true)
                put("diff_mode", UiSnapshotRegistry.DIFF_MODE_UNCHANGED)
                put("fingerprint", payload.fingerprint)
                result.previousFingerprint?.let { put("previous_fingerprint", it) }
                payload.packageName?.let { put("package_name", it) }
                payload.activityClassName?.let { put("activity_class", it) }
                payload.source?.takeIf { it.isNotBlank() }?.let { put("source", it) }
                if (payload.degraded == true) put("degraded", true)
                if (payload.partial == true) put("partial", true)
                payload.degradeReason?.takeIf { it.isNotBlank() }?.let { put("degrade_reason", it) }
                if (stageTimings != null) put("timing_ms", json.encodeToJsonElement(stageTimings))
                put("node_count", payload.nodeCount)
                put("ref_count", payload.refCount)
                put("truncated", payload.truncated)
                put("redacted_count", payload.redactedCount)
                put("snapshot_ts_ms", payload.snapshotTsMs)
            }
            UiSnapshotRegistry.DIFF_MODE_DELTA -> buildJsonObject {
                if (displayId != null) put("display_id", displayId)
                put("unchanged", false)
                put("diff_mode", UiSnapshotRegistry.DIFF_MODE_DELTA)
                put("fingerprint", payload.fingerprint)
                result.previousFingerprint?.let { put("previous_fingerprint", it) }
                payload.packageName?.let { put("package_name", it) }
                payload.activityClassName?.let { put("activity_class", it) }
                payload.source?.takeIf { it.isNotBlank() }?.let { put("source", it) }
                if (payload.degraded == true) put("degraded", true)
                if (payload.partial == true) put("partial", true)
                payload.degradeReason?.takeIf { it.isNotBlank() }?.let { put("degrade_reason", it) }
                if (stageTimings != null) put("timing_ms", json.encodeToJsonElement(stageTimings))
                put("node_count", payload.nodeCount)
                put("ref_count", payload.refCount)
                put("truncated", payload.truncated)
                put("redacted_count", payload.redactedCount)
                put("snapshot_ts_ms", payload.snapshotTsMs)
                result.diff?.let { diffPayload ->
                    put("diff", json.encodeToJsonElement(diffPayload))
                }
            }
            else -> {
                val serialized = json.encodeToJsonElement(payload).jsonObject
                buildJsonObject {
                    if (displayId != null) put("display_id", displayId)
                    put("unchanged", false)
                    put("diff_mode", UiSnapshotRegistry.DIFF_MODE_FULL)
                    result.previousFingerprint?.let { put("previous_fingerprint", it) }
                    serialized.forEach { (key, value) ->
                        put(key, value)
                    }
                    if (stageTimings != null) put("timing_ms", json.encodeToJsonElement(stageTimings))
                }
            }
        }
    }

    fun buildNegotiatedResponseData(
        result: UiTreeQueryResult,
        ocrAugment: OcrCoordinator.TreeOcrAugmentResult,
        acceptGzip: Boolean,
        displayId: Int? = null,
        maxDataJsonBytes: Int = MAX_ENVELOPE_DATA_JSON_BYTES,
        stageTimings: TreeStageTimings? = null,
    ): JsonObject {
        if (!acceptGzip) {
            val baseData = buildResponseData(
                result = result,
                displayId = displayId,
                stageTimings = stageTimings,
            )
            val fullPlain = ocrAugment.applyToTreeData(
                baseData = baseData,
                baseRedactedCount = result.payload.redactedCount,
            )
            val plainSize = json.encodeToString(fullPlain).toByteArray(Charsets.UTF_8).size
            if (plainSize <= maxDataJsonBytes || result.diffMode != UiSnapshotRegistry.DIFF_MODE_FULL) {
                return fullPlain
            }
            // 明文树超过 256 KiB 信封安全上限时自动降级裁剪节点，避免在 sealResponseSafely 失败
            var limit = ((result.payload.nodes.size.toLong() * maxDataJsonBytes.toLong()) / plainSize.coerceAtLeast(1) * 80L / 100L)
                .toInt()
                .coerceIn(0, result.payload.nodes.size)
            while (true) {
                val sliced = result.payload.nodes.take(limit)
                val degradedPayload = result.payload.copy(
                    nodeCount = sliced.size,
                    truncated = true,
                    nodes = sliced,
                    degraded = true,
                    partial = true,
                    degradeReason = result.payload.degradeReason ?: "envelope_size_budget",
                )
                val degradedResult = result.copy(payload = degradedPayload)
                val candidate = ocrAugment.applyToTreeData(
                    baseData = buildResponseData(
                        result = degradedResult,
                        displayId = displayId,
                        stageTimings = stageTimings,
                    ),
                    baseRedactedCount = degradedPayload.redactedCount,
                )
                val candSize = json.encodeToString(candidate).toByteArray(Charsets.UTF_8).size
                if (candSize <= maxDataJsonBytes || limit == 0) {
                    return candidate
                }
                limit = if (limit == 1) 0 else limit / 2
            }
        }
        return buildGzipCompressedData(
            result = result,
            ocrAugment = ocrAugment,
            displayId = displayId,
            maxDataJsonBytes = maxDataJsonBytes,
            stageTimings = stageTimings,
        )
    }

    internal fun buildGzipCompressedData(
        result: UiTreeQueryResult,
        ocrAugment: OcrCoordinator.TreeOcrAugmentResult,
        displayId: Int? = null,
        maxDataJsonBytes: Int = MAX_ENVELOPE_DATA_JSON_BYTES,
        stageTimings: TreeStageTimings? = null,
    ): JsonObject {
        val payload = result.payload
        val compressedNodes = if (result.diffMode == UiSnapshotRegistry.DIFF_MODE_FULL) {
            UiTreePruner.compressContainerPaths(payload.nodes)
        } else {
            emptyList()
        }

        fun encodeAttempt(
            nodeLimit: Int?,
            ocrBlockLimit: Int?,
            diffItemLimit: Int?,
            textMaxLen: Int?,
            compressionTruncated: Boolean,
        ): Pair<JsonObject, Int> {
            val prunedJson = UiTreePruner.buildPrunedTreeJson(
                result = result,
                ocrAugment = ocrAugment,
                displayId = displayId,
                compressedNodes = compressedNodes,
                nodeLimit = nodeLimit,
                ocrBlockLimit = ocrBlockLimit,
                diffItemLimit = diffItemLimit,
                textMaxLen = textMaxLen,
                compressionTruncated = compressionTruncated,
                stageTimings = stageTimings,
            )
            val rawUtf8 = compactJson.encodeToString(prunedJson).toByteArray(Charsets.UTF_8)
            val gzipBytes = GzipTreeCodec.compressLevel1(rawUtf8)
            val payloadB64 = Base64Strict.encode(gzipBytes)

            val keptNodeCount = (prunedJson["node_count"] as? JsonPrimitive)?.content?.toIntOrNull()
                ?: payload.nodeCount
            val isTruncated = (prunedJson["truncated"] as? JsonPrimitive)?.booleanOrNull ?: payload.truncated

            val wrapper = buildJsonObject {
                put("encoding", "gzip")
                put("compression_level", GzipTreeCodec.GZIP_LEVEL)
                put("pruned", true)
                put("raw_bytes", rawUtf8.size)
                put("compressed_bytes", gzipBytes.size)
                put("payload_base64", payloadB64)
                put("fingerprint", payload.fingerprint)
                if (displayId != null) put("display_id", displayId)
                payload.packageName?.takeIf { it.isNotBlank() }?.let { put("package_name", it) }
                payload.source?.takeIf { it.isNotBlank() }?.let { put("source", it) }
                put("node_count", keptNodeCount)
                put("truncated", isTruncated)
                if (payload.degraded == true || compressionTruncated) put("degraded", true)
                if (payload.partial == true || compressionTruncated) put("partial", true)
                (payload.degradeReason ?: if (compressionTruncated) "compression_size_budget" else null)
                    ?.takeIf { it.isNotBlank() }
                    ?.let { put("degrade_reason", it) }
                if (compressionTruncated) put("compression_truncated", true)
            }
            val wrapperSize = compactJson.encodeToString(wrapper).toByteArray(Charsets.UTF_8).size
            return wrapper to wrapperSize
        }

        val (initialWrapper, initialSize) = encodeAttempt(
            nodeLimit = null,
            ocrBlockLimit = null,
            diffItemLimit = null,
            textMaxLen = null,
            compressionTruncated = false,
        )
        if (initialSize <= maxDataJsonBytes) {
            return initialWrapper
        }

        // 压缩后仍超 256 KiB 协议上限：走截断降级不撞帧
        var nodeLimit: Int? = if (compressedNodes.isNotEmpty()) compressedNodes.size else null
        var ocrLimit: Int? = if (ocrAugment.blocks.isNotEmpty()) ocrAugment.blocks.size else null
        var diffLimit: Int? = result.diff?.let { maxOf(it.added.size, it.removed.size, it.changed.size) }
        var textMaxLen: Int? = null
        var currentSize = initialSize
        var lastWrapper = initialWrapper

        // 阶段 1：优先按比例缩减节点数
        while (currentSize > maxDataJsonBytes && nodeLimit != null && nodeLimit > 0) {
            val scaled = ((nodeLimit.toLong() * maxDataJsonBytes.toLong()) / currentSize.coerceAtLeast(1) * 85L / 100L).toInt()
            val nextLimit = when {
                nodeLimit == 1 -> 0
                scaled >= nodeLimit -> nodeLimit / 2
                else -> scaled.coerceAtLeast(1)
            }
            nodeLimit = nextLimit
            val (w, sz) = encodeAttempt(nodeLimit, ocrLimit, diffLimit, textMaxLen, compressionTruncated = true)
            lastWrapper = w
            currentSize = sz
            if (currentSize <= maxDataJsonBytes) return lastWrapper
        }

        // 阶段 2：缩减 OCR 块或 delta diff 条目
        while (currentSize > maxDataJsonBytes && ((ocrLimit != null && ocrLimit > 0) || (diffLimit != null && diffLimit > 0))) {
            if (ocrLimit != null && ocrLimit > 0) {
                ocrLimit = if (ocrLimit == 1) 0 else ocrLimit / 2
            }
            if (diffLimit != null && diffLimit > 0) {
                diffLimit = if (diffLimit == 1) 0 else diffLimit / 2
            }
            val (w, sz) = encodeAttempt(nodeLimit, ocrLimit, diffLimit, textMaxLen, compressionTruncated = true)
            lastWrapper = w
            currentSize = sz
            if (currentSize <= maxDataJsonBytes) return lastWrapper
        }

        // 阶段 3：若仍超限（如单节点超大文本），截断文本并保底返回空节点降级响应
        for (cap in listOf(1024, 256, 64)) {
            if (currentSize <= maxDataJsonBytes) return lastWrapper
            textMaxLen = cap
            val (w, sz) = encodeAttempt(nodeLimit, ocrLimit, diffLimit, textMaxLen, compressionTruncated = true)
            lastWrapper = w
            currentSize = sz
        }

        if (currentSize > maxDataJsonBytes) {
            val (w, _) = encodeAttempt(
                nodeLimit = 0,
                ocrBlockLimit = 0,
                diffItemLimit = 0,
                textMaxLen = 64,
                compressionTruncated = true,
            )
            lastWrapper = w
        }
        return lastWrapper
    }
}

/**
 * 纯 JVM 可测试的 tap-by-ref 协调器（主屏 displayId=0 与虚拟屏 displayId>0 统一复用）：
 * 1. 按 displayId 在 UiSnapshotRegistry 查找 ref 并校验 120s TTL（过期返回 ERR_REF_EXPIRED）；
 * 2. 派发手势前实时重读当前屏幕树计算 fingerprint，与读屏快照不一致拒绝盲点（返回 ERR_SCREEN_CHANGED）；
 * 3. 完整保留包名黑名单与支付/密码/验证码敏感节点硬拒绝；
 * 4. 坐标校验通过后调用注入器并返回结构化结果。
 */
internal object RefTapCoordinator {

    fun executeRefTap(
        action: String,
        displayId: Int,
        ref: String,
        callerFingerprint: String?,
        registry: UiSnapshotRegistry,
        liveTreeProvider: () -> UiTreeCaptureResult,
        dispatchGesture: (x: Float, y: Float) -> ActionExecutionOutcome?,
        extraSuccessData: JsonObjectBuilder.() -> Unit = {},
        extraAuditSuffix: () -> String = { "" },
        includeDisplayIdInData: Boolean = (displayId > UiSnapshotRegistry.DEFAULT_DISPLAY_ID),
        sensitiveConfirmGate: SensitiveConfirmationGate? = null,
        passwordHandoffCoordinator: PasswordHandoffCoordinator? = null,
    ): ActionExecutionOutcome {
        val normalizedRef = ref.trim()
        if (normalizedRef.isEmpty()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "$action 参数 ref 必须为非空字符串",
                auditSummary = "$action 参数非法：ref 为空",
            )
        }

        val resolved = when (
            val lookup = registry.resolveRefForTap(
                displayId = displayId,
                ref = normalizedRef,
                callerFingerprint = callerFingerprint,
            )
        ) {
            is RefLookupResult.Expired -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_REF_EXPIRED,
                    message = lookup.message,
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("mode", "ref")
                        put("ref", normalizedRef)
                        put("expired", true)
                        lookup.ageMs?.let { put("age_ms", it) }
                    },
                    auditSummary = "$action 拒绝：${ErrorCodes.ERR_REF_EXPIRED} (display_id=$displayId, ref=$normalizedRef)",
                )
            }
            is RefLookupResult.NotFound -> {
                return ActionExecutionOutcome(
                    ok = false,
                    code = ErrorCodes.ERR_NODE_NOT_FOUND,
                    message = lookup.message,
                    data = buildJsonObject {
                        if (includeDisplayIdInData) put("display_id", displayId)
                        put("mode", "ref")
                        put("ref", normalizedRef)
                    },
                    auditSummary = "$action 失败：${ErrorCodes.ERR_NODE_NOT_FOUND} (display_id=$displayId, ref=$normalizedRef)",
                )
            }
            is RefLookupResult.Resolved -> lookup
        }

        val reusedExpectTree = ExpectTreeReuseContext.getFreshTree(displayId = displayId)
        val livePayload = if (reusedExpectTree != null) {
            reusedExpectTree
        } else {
            when (val capture = liveTreeProvider()) {
                is UiTreeCaptureResult.Blocked -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = capture.errorCode,
                        message = capture.message,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            if (capture.errorCode == ErrorCodes.ERR_BLACKLISTED_PACKAGE ||
                                capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED
                            ) {
                                put("blocked", true)
                                put("fused", capture.errorCode == ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED)
                            }
                        },
                        auditSummary = "$action 拦截：${capture.errorCode} (display_id=$displayId, ref=$normalizedRef)",
                    )
                }
                is UiTreeCaptureResult.Success -> {
                    if (capture.payload.fingerprint.isBlank()) {
                        UiSnapshotProcessor.annotateTree(capture.payload)
                    } else {
                        capture.payload
                    }
                }
            }
        }

        if (livePayload.fingerprint != resolved.expectedFingerprint) {
            val treeAction = if (displayId == UiSnapshotRegistry.DEFAULT_DISPLAY_ID) "ui.tree" else "display.tree"
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SCREEN_CHANGED,
                message = "屏幕内容已变化（fingerprint 不一致），拒绝盲点，请重新调用 $treeAction 读取最新界面",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("mode", "ref")
                    put("ref", normalizedRef)
                    put("expected_fingerprint", resolved.expectedFingerprint)
                    put("current_fingerprint", livePayload.fingerprint)
                },
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_SCREEN_CHANGED} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        val targetNode = livePayload.nodes.firstOrNull { it.ref == normalizedRef } ?: resolved.cachedNode

        if (OperationSafetyGuard.isPackageBlocked(livePayload.packageName)) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_BLACKLISTED_PACKAGE,
                message = "目标节点所属应用命中安全黑名单，拒绝执行 $action",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("blocked", true)
                },
                auditSummary = "$action 拦截：${ErrorCodes.ERR_BLACKLISTED_PACKAGE} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        if (passwordHandoffCoordinator != null) {
            when (
                val handoffDecision = PasswordHandoffPolicy.evaluateNode(
                    foregroundPackage = livePayload.packageName,
                    foregroundClassName = livePayload.activityClassName,
                    nodePackageName = livePayload.packageName,
                    isPassword = targetNode.password,
                    isEditable = targetNode.editable,
                    className = targetNode.className,
                    viewIdResourceName = targetNode.viewId,
                    labelText = targetNode.text,
                    contentDescription = targetNode.contentDescription,
                )
            ) {
                is HandoffTriggerDecision.HardDeny -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = handoffDecision.code,
                        message = handoffDecision.reason,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            put("blocked", true)
                        },
                        auditSummary = "$action 拦截：${handoffDecision.code} (display_id=$displayId, ref=$normalizedRef)",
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

        val sensitiveNode = targetNode.redacted ||
            OperationSafetyGuard.isSensitiveTargetNodeBlocked(
                isPassword = targetNode.password,
                viewIdResourceName = targetNode.viewId,
                className = targetNode.className,
                text = targetNode.text,
                contentDescription = targetNode.contentDescription,
            )
        if (sensitiveNode) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED,
                message = "目标节点命中敏感支付/密码/验证码保护规则，拒绝执行 $action",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("blocked", true)
                },
                auditSummary = "$action 拦截：${ErrorCodes.ERR_SENSITIVE_NODE_BLOCKED} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        val bounds = targetNode.bounds
        val centerX = (bounds.left + bounds.right) / 2f
        val centerY = (bounds.top + bounds.bottom) / 2f
        if (!UiSnapshotProcessor.hasValidBounds(bounds) || centerX < 0f || centerY < 0f) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_GESTURE_FAILED,
                message = "目标节点屏幕坐标无效，无法派发手势",
                data = buildJsonObject {
                    if (includeDisplayIdInData) put("display_id", displayId)
                    put("mode", "ref")
                    put("ref", normalizedRef)
                },
                auditSummary = "$action 失败：${ErrorCodes.ERR_GESTURE_FAILED} (display_id=$displayId, ref=$normalizedRef)",
            )
        }

        // Tier 2：硬拒绝通过后，检查敏感词本地弹窗确认（主屏可见弹窗，息屏/锁屏/拒绝/超时均不执行）
        var confirmedByUser = false
        var confirmAuditSuffix = ""
        if (sensitiveConfirmGate != null) {
            val pageTitle = io.github.wonceylan.wishghost.service.UiTreeExtractor.extractPageTitle(livePayload.nodes)
            when (
                val confirm = sensitiveConfirmGate.checkAndConfirmWithContext(
                    action = action,
                    displayId = displayId,
                    packageName = livePayload.packageName,
                    activityClassName = livePayload.activityClassName,
                    pageTitle = pageTitle,
                    textCandidates = listOf(targetNode.text, targetNode.contentDescription),
                    nodeIsPassword = targetNode.password,
                    nodeViewIdResourceName = targetNode.viewId,
                    nodeClassName = targetNode.className,
                )
            ) {
                is ConfirmationGateDecision.Rejected -> {
                    return ActionExecutionOutcome(
                        ok = false,
                        code = confirm.errorCode,
                        message = confirm.message,
                        data = buildJsonObject {
                            if (includeDisplayIdInData) put("display_id", displayId)
                            put("mode", "ref")
                            put("ref", normalizedRef)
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

        val failure = dispatchGesture(centerX, centerY)
        if (failure != null) {
            return failure
        }

        val data = buildJsonObject {
            if (includeDisplayIdInData) put("display_id", displayId)
            put("mode", "ref")
            put("ref", normalizedRef)
            put("fingerprint", livePayload.fingerprint)
            put("x", centerX.toDouble())
            put("y", centerY.toDouble())
            if (confirmedByUser) {
                put("confirmation_required", true)
                put("confirmed", true)
            }
            extraSuccessData()
            put(
                "bounds",
                buildJsonObject {
                    put("left", bounds.left)
                    put("top", bounds.top)
                    put("right", bounds.right)
                    put("bottom", bounds.bottom)
                },
            )
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "success",
            data = data,
            auditSummary = "$action 成功：display_id=$displayId, ref=$normalizedRef @(${centerX.toInt()},${centerY.toInt()})$confirmAuditSuffix${extraAuditSuffix()}",
            localRequiresApproval = confirmedByUser,
        )
    }
}
