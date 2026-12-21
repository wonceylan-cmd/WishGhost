package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.executor.VirtualDisplayActionHandlers
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import io.github.wonceylan.wishghost.service.AccessibleNodeLike
import io.github.wonceylan.wishghost.service.GzipTreeCodec
import io.github.wonceylan.wishghost.service.UiBounds
import io.github.wonceylan.wishghost.service.UiNodeSnapshot
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.service.UiTreeCaptureResult
import io.github.wonceylan.wishghost.service.UiTreePayload
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UiAutomationTreeFallbackTest {

    private class FakeNode(
        override val packageName: String? = "com.xingin.xhs",
        override val className: String? = "android.widget.TextView",
        override val viewIdResourceName: String? = null,
        override val text: String? = null,
        override val contentDescription: String? = null,
        override val hintText: String? = null,
        override val bounds: UiBounds = UiBounds(0, 0, 200, 80),
        override val isClickable: Boolean = false,
        override val isEditable: Boolean = false,
        override val isPassword: Boolean = false,
        val children: List<FakeNode> = emptyList(),
    ) : AccessibleNodeLike {
        var released: Boolean = false
        override val childCount: Int get() = children.size
        override fun childAt(index: Int): AccessibleNodeLike? = children.getOrNull(index)
        override fun release() {
            released = true
        }
    }

    private class StubShizukuOps(
        private val fallbackHandler: (displayId: Int, maxNodes: Int, timeoutMs: Int) -> ShizukuOperationResult<UiAutomationTreeFallbackResult>,
    ) : ShizukuVirtualDisplayOperations {
        var fallbackCalls = 0
        var lastDisplayId: Int? = null
        var lastMaxNodes: Int? = null
        var lastTimeoutMs: Int? = null

        override fun dumpDisplayTreeViaUiAutomation(
            displayId: Int,
            maxNodes: Int,
            timeoutMs: Int,
        ): ShizukuOperationResult<UiAutomationTreeFallbackResult> {
            fallbackCalls++
            lastDisplayId = displayId
            lastMaxNodes = maxNodes
            lastTimeoutMs = timeoutMs
            return fallbackHandler(displayId, maxNodes, timeoutMs)
        }

        override fun ping(): ShizukuOperationResult<String> = ShizukuOperationResult.Success("pong")
        override fun createVirtualDisplay(name: String, width: Int, height: Int, densityDpi: Int) =
            ShizukuOperationResult.Success(2)
        override fun destroyVirtualDisplay(displayId: Int) = ShizukuOperationResult.Success(Unit)
        override fun launchAppOnDisplay(packageName: String, activityName: String?, displayId: Int) =
            ShizukuOperationResult.Success(Unit)
        override fun injectTap(displayId: Int, x: Float, y: Float) = ShizukuOperationResult.Success(Unit)
        override fun injectLongPress(displayId: Int, x: Float, y: Float, durationMs: Long) =
            ShizukuOperationResult.Success(Unit)
        override fun injectSwipe(displayId: Int, x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) =
            ShizukuOperationResult.Success(Unit)
        override fun injectKey(displayId: Int, keyCode: Int) = ShizukuOperationResult.Success(Unit)
        override fun captureFrame(displayId: Int, maxWidth: Int, quality: Int) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "no frame", ShizukuStatus.READY)
        override fun listDisplayTasks(displayId: Int) =
            ShizukuOperationResult.Success(VirtualDisplayTasksPayload(displayId, 0, 0, emptyList()))
        override fun switchTaskOnDisplay(displayId: Int, taskId: Int?, packageName: String?) =
            ShizukuOperationResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "unused", ShizukuStatus.READY)
    }

    private fun sampleXhsPayload(
        pkg: String = "com.xingin.xhs",
        activity: String? = "com.xingin.xhs.index.v2.IndexActivityV2",
        nodes: List<UiNodeSnapshot> = listOf(
            UiNodeSnapshot(
                index = 0,
                parentIndex = -1,
                className = "android.widget.FrameLayout",
                viewId = null,
                text = null,
                contentDescription = null,
                bounds = UiBounds(0, 0, 1080, 2400),
                clickable = false,
                editable = false,
                password = false,
                redacted = false,
            ),
            UiNodeSnapshot(
                index = 1,
                parentIndex = 0,
                className = "android.widget.TextView",
                viewId = "com.xingin.xhs:id/tab_discover",
                text = "发现",
                contentDescription = null,
                bounds = UiBounds(100, 120, 300, 200),
                clickable = true,
                editable = false,
                password = false,
                redacted = false,
            ),
        ),
    ): UiTreePayload = UiTreePayload(
        packageName = pkg,
        activityClassName = activity,
        nodeCount = nodes.size,
        truncated = false,
        redactedCount = 0,
        nodes = nodes,
    )

    @Test
    fun normalAccessibilityPathHasZeroFallbackOverhead() {
        val shizukuOps = StubShizukuOps { _, _, _ ->
            error("fallback must not be called when accessibility succeeds")
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizukuOps,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ -> UiTreeCaptureResult.Success(sampleXhsPayload()) },
            snapshotRegistry = UiSnapshotRegistry(),
        )

        val out = handlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject { put("display_id", 2) },
        )

        assertTrue(out.ok)
        assertEquals(ErrorCodes.OK, out.code)
        assertEquals(0, shizukuOps.fallbackCalls)
        assertNull(out.data["source"])
    }

    @Test
    fun fallbackTriggersOnNoAccessibilityWindowAndReturnsAnnotatedTreeWithSource() {
        val shizukuOps = StubShizukuOps { displayId, _, _ ->
            ShizukuOperationResult.Success(
                UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = true,
                    elapsedMs = 42L,
                    api = "UiAutomation(Looper,IConn)+connect(flags=1)+getWindowsOnAllDisplays",
                    diagnostic = "ok",
                    payload = sampleXhsPayload(),
                ),
            )
        }
        val registry = UiSnapshotRegistry()
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizukuOps,
            isPausedProvider = { false },
            displayTreeProvider = { displayId, _ ->
                UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 当前无可用无障碍窗口",
                    noAccessibilityWindow = true,
                )
            },
            snapshotRegistry = registry,
        )

        val out = handlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject { put("display_id", 2) },
        )

        assertTrue(out.ok)
        assertEquals(ErrorCodes.OK, out.code)
        assertEquals(1, shizukuOps.fallbackCalls)
        assertEquals(2, shizukuOps.lastDisplayId)
        assertEquals(UiAutomationTreeFallbackCore.DEFAULT_TIMEOUT_MS, shizukuOps.lastTimeoutMs)
        assertEquals(
            UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK,
            (out.data["source"] as? JsonPrimitive)?.contentOrNull,
        )
        assertEquals("com.xingin.xhs", (out.data["package_name"] as? JsonPrimitive)?.contentOrNull)
        assertEquals(2, (out.data["node_count"] as? JsonPrimitive)?.intOrNull)
        assertTrue(out.auditSummary.contains("source=uiautomation_fallback"))

        // 验证 accept_encoding=gzip 也保留 source 字段（外层与解压内部均存在）
        val gzipOut = handlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject {
                put("display_id", 2)
                put("accept_encoding", "gzip")
            },
        )
        assertTrue(gzipOut.ok)
        assertEquals(
            UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK,
            (gzipOut.data["source"] as? JsonPrimitive)?.contentOrNull,
        )
        val payloadB64 = (gzipOut.data["payload_base64"] as JsonPrimitive).content
        val innerJson = Json.parseToJsonElement(
            GzipTreeCodec.decompressGzip(Base64Strict.decode(payloadB64, "payload_base64")).decodeToString(),
        ).jsonObject
        assertEquals(
            UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK,
            (innerJson["source"] as? JsonPrimitive)?.contentOrNull,
        )
    }

    @Test
    fun fallbackDoesNotTriggerOnSecurityOrNonWindowBlocks() {
        val shizukuOps = StubShizukuOps { _, _, _ ->
            error("fallback must not trigger on non-window errors")
        }
        val cases = listOf(
            UiTreeCaptureResult.Blocked(ErrorCodes.ERR_BLACKLISTED_PACKAGE, "黑名单应用"),
            UiTreeCaptureResult.Blocked(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, "敏感页熔断"),
            UiTreeCaptureResult.Blocked(ErrorCodes.ERR_EXECUTOR_PAUSED, "已停用"),
            UiTreeCaptureResult.Blocked(ErrorCodes.ERR_INVALID_PARAMS, "虚拟屏不存在"),
            UiTreeCaptureResult.Blocked(ErrorCodes.ERR_ACCESSIBILITY_INACTIVE, "无障碍未绑定"),
            // 即使文案相近，只要 noAccessibilityWindow != true 也绝不触发兜底
            UiTreeCaptureResult.Blocked(
                ErrorCodes.ERR_ACTION_FAILED,
                "虚拟屏 displayId=2 当前无可用无障碍窗口",
                noAccessibilityWindow = false,
            ),
        )
        for (blocked in cases) {
            val handlers = VirtualDisplayActionHandlers(
                shizukuOps = shizukuOps,
                isPausedProvider = { false },
                displayTreeProvider = { _, _ -> blocked },
                snapshotRegistry = UiSnapshotRegistry(),
            )
            val out = handlers.executeVirtualDisplayAction(
                "display.tree",
                buildJsonObject { put("display_id", 2) },
            )
            assertFalse(out.ok)
            assertEquals(blocked.errorCode, out.code)
            assertEquals(0, shizukuOps.fallbackCalls)
        }
    }

    @Test
    fun fallbackTimeoutReturnsOriginalErrorWithDiagnostics() {
        val shizukuOps = StubShizukuOps { displayId, _, timeoutMs ->
            ShizukuOperationResult.Success(
                UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = false,
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    errorMessage = "UiAutomation 兜底读取虚拟屏 displayId=$displayId 超时（${timeoutMs}ms）",
                    timedOut = true,
                    elapsedMs = timeoutMs.toLong(),
                    diagnostic = "timeout(${timeoutMs}ms)",
                ),
            )
        }
        val handlers = VirtualDisplayActionHandlers(
            shizukuOps = shizukuOps,
            isPausedProvider = { false },
            displayTreeProvider = { displayId, _ ->
                UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=$displayId 当前无可用无障碍窗口",
                    noAccessibilityWindow = true,
                )
            },
            snapshotRegistry = UiSnapshotRegistry(),
        )

        val out = handlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject { put("display_id", 2) },
        )

        assertFalse(out.ok)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, out.code)
        assertEquals(true, (out.data["fallback_attempted"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(
            UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK,
            (out.data["fallback_source"] as? JsonPrimitive)?.contentOrNull,
        )
        assertEquals(true, (out.data["fallback_timed_out"] as? JsonPrimitive)?.booleanOrNull)
        assertEquals(5000L, (out.data["fallback_elapsed_ms"] as? JsonPrimitive)?.longOrNull)
        assertTrue(out.message.contains("UiAutomation 兜底失败"))
    }

    @Test
    fun fallbackNeverReadsMainDisplayAndRejectsDisplayZero() {
        val mainDisplayRoot = FakeNode(packageName = "com.example.mainapp", text = "主屏敏感内容")
        val resultForVd2 = UiAutomationTreeFallbackCore.extractFromCandidates(
            displayId = 2,
            maxNodes = 100,
            foregroundWindow = null,
            fetchOutcome = UiAutomationTreeFallbackCore.WindowFetchOutcome.Windows(
                candidates = listOf(
                    UiAutomationTreeFallbackCore.FallbackWindowCandidate(
                        displayId = 0,
                        isApplicationWindow = true,
                        isFocused = true,
                        isActive = true,
                        layer = 10,
                        root = mainDisplayRoot,
                    ),
                ),
                api = "test",
                seenDisplayIds = listOf(0),
            ),
            elapsedMs = 15L,
        )

        assertFalse(resultForVd2.ok)
        assertNull(resultForVd2.payload)
        assertTrue(mainDisplayRoot.released)
        assertTrue(resultForVd2.diagnostic.orEmpty().contains("no_windows_on_display"))

        val displayZeroResult = UiAutomationTreeFallbackCore.extractFromCandidates(
            displayId = 0,
            maxNodes = 100,
            foregroundWindow = null,
            fetchOutcome = UiAutomationTreeFallbackCore.WindowFetchOutcome.Windows(emptyList(), "test"),
            elapsedMs = 1L,
        )
        assertFalse(displayZeroResult.ok)
        assertEquals(ErrorCodes.ERR_INVALID_PARAMS, displayZeroResult.errorCode)
    }

    @Test
    fun fallbackEnforcesBlacklistSelfPackageSensitiveActivityAndRedaction() {
        // 1. 黑名单应用：Core 窗口检查阻断 + App 侧二次校验阻断
        val alipayRoot = FakeNode(packageName = "com.eg.android.AlipayGphone", text = "余额 10000")
        val alipayRes = UiAutomationTreeFallbackCore.extractFromCandidates(
            displayId = 2,
            maxNodes = 100,
            foregroundWindow = null,
            fetchOutcome = UiAutomationTreeFallbackCore.WindowFetchOutcome.Windows(
                candidates = listOf(
                    UiAutomationTreeFallbackCore.FallbackWindowCandidate(
                        displayId = 2,
                        isApplicationWindow = true,
                        isFocused = true,
                        isActive = true,
                        layer = 1,
                        root = alipayRoot,
                    ),
                ),
                api = "test",
            ),
            elapsedMs = 5L,
        )
        assertFalse(alipayRes.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, alipayRes.errorCode)
        assertNull(alipayRes.payload)
        assertTrue(alipayRoot.released)

        // 2. 自身包名：必须被阻断（不能借兜底绕过自身包隔离）
        val selfPkg = "io.github.wonceylan.wishghost"
        val selfRoot = FakeNode(packageName = selfPkg, text = "WishGhost 设置")
        val selfRes = UiAutomationTreeFallbackCore.extractFromCandidates(
            displayId = 2,
            maxNodes = 100,
            foregroundWindow = null,
            fetchOutcome = UiAutomationTreeFallbackCore.WindowFetchOutcome.Windows(
                candidates = listOf(
                    UiAutomationTreeFallbackCore.FallbackWindowCandidate(
                        displayId = 2,
                        isApplicationWindow = true,
                        isFocused = true,
                        isActive = true,
                        layer = 1,
                        root = selfRoot,
                    ),
                ),
                api = "test",
            ),
            elapsedMs = 5L,
        )
        assertFalse(selfRes.ok)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, selfRes.errorCode)
        assertTrue(selfRoot.released)

        // 3. 微信敏感支付 Activity：必须触发 ERR_SENSITIVE_ACTIVITY_FUSED
        val wechatPayRes = UiAutomationTreeFallbackCore.extractFromCandidates(
            displayId = 2,
            maxNodes = 100,
            foregroundWindow = HiddenApiSupport.DisplayForegroundWindow(
                packageName = "com.tencent.mm",
                activityClassName = "com.tencent.mm.plugin.wallet.pay.ui.WalletPayUI",
            ),
            fetchOutcome = UiAutomationTreeFallbackCore.WindowFetchOutcome.Windows(emptyList(), "test"),
            elapsedMs = 3L,
        )
        assertFalse(wechatPayRes.ok)
        assertEquals(ErrorCodes.ERR_SENSITIVE_ACTIVITY_FUSED, wechatPayRes.errorCode)

        // 4. 正常应用内含密码框、验证码、黑名单子窗口节点：必须脱敏并剔除黑名单/自身包子节点
        val mixedRoot = FakeNode(
            packageName = "com.xingin.xhs",
            className = "android.widget.LinearLayout",
            children = listOf(
                FakeNode(
                    packageName = "com.xingin.xhs",
                    className = "android.widget.EditText",
                    viewIdResourceName = "com.xingin.xhs:id/password_input",
                    text = "MySecretPass123",
                    isEditable = true,
                    isPassword = true,
                ),
                FakeNode(
                    packageName = "com.xingin.xhs",
                    className = "android.widget.TextView",
                    text = "您的验证码是 849201，请勿泄露",
                ),
                FakeNode(
                    packageName = selfPkg,
                    className = "android.widget.TextView",
                    text = "不应暴露的自身包节点",
                ),
                FakeNode(
                    packageName = "com.xingin.xhs",
                    className = "android.widget.TextView",
                    text = "推荐笔记",
                    isClickable = true,
                ),
            ),
        )
        val mixedRes = UiAutomationTreeFallbackCore.extractFromCandidates(
            displayId = 2,
            maxNodes = 100,
            foregroundWindow = null,
            fetchOutcome = UiAutomationTreeFallbackCore.WindowFetchOutcome.Windows(
                candidates = listOf(
                    UiAutomationTreeFallbackCore.FallbackWindowCandidate(
                        displayId = 2,
                        isApplicationWindow = true,
                        isFocused = true,
                        isActive = true,
                        layer = 1,
                        root = mixedRoot,
                    ),
                ),
                api = "test",
            ),
            elapsedMs = 12L,
        )
        assertTrue(mixedRes.ok)
        val payload = mixedRes.payload
        assertNotNull(payload)
        assertEquals(UiAutomationTreeFallbackResult.SOURCE_UIAUTOMATION_FALLBACK, payload!!.source)
        assertTrue(payload.redactedCount >= 2)
        val allTexts = payload.nodes.mapNotNull { it.text }.joinToString("|")
        assertFalse("密码原文绝不可泄露", allTexts.contains("MySecretPass123"))
        assertFalse("验证码原文绝不可泄露", allTexts.contains("849201"))
        assertFalse("自身包嵌入节点必须被跳过", allTexts.contains("不应暴露的自身包节点"))
        assertTrue(allTexts.contains("推荐笔记"))
    }

    @Test
    fun handlerDefenseInDepthBlocksBlacklistedAndRedactsRawFallbackPayload() {
        // 即使模拟 Shizuku IPC 直接返回未脱敏的黑名单包/自身包或含敏感文本 payload，handleTree 二次复核仍必须阻断/脱敏
        for (blockedPkg in listOf("com.eg.android.AlipayGphone", SecurityBlacklist.SELF_PACKAGE)) {
            val blacklistedOps = StubShizukuOps { displayId, _, _ ->
                ShizukuOperationResult.Success(
                    UiAutomationTreeFallbackResult(
                        displayId = displayId,
                        ok = true,
                        payload = sampleXhsPayload(pkg = blockedPkg),
                    ),
                )
            }
            val blockedHandlers = VirtualDisplayActionHandlers(
                shizukuOps = blacklistedOps,
                isPausedProvider = { false },
                displayTreeProvider = { _, _ ->
                    UiTreeCaptureResult.Blocked(
                        errorCode = ErrorCodes.ERR_ACTION_FAILED,
                        message = "no available accessibility window on virtual display",
                        noAccessibilityWindow = true,
                    )
                },
                snapshotRegistry = UiSnapshotRegistry(),
            )
            val blockedOut = blockedHandlers.executeVirtualDisplayAction(
                "display.tree",
                buildJsonObject { put("display_id", 2) },
            )
            assertFalse("package=$blockedPkg must be blocked", blockedOut.ok)
            assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, blockedOut.code)
            assertEquals(true, (blockedOut.data["blocked"] as? JsonPrimitive)?.booleanOrNull)
        }

        // 含未脱敏密码/验证码节点进入 handleTree 时必须被二次脱敏
        val rawSensitiveOps = StubShizukuOps { displayId, _, _ ->
            ShizukuOperationResult.Success(
                UiAutomationTreeFallbackResult(
                    displayId = displayId,
                    ok = true,
                    payload = sampleXhsPayload(
                        nodes = listOf(
                            UiNodeSnapshot(
                                index = 0,
                                parentIndex = -1,
                                className = "android.widget.EditText",
                                viewId = "com.xingin.xhs:id/pwd",
                                text = "raw_secret_999",
                                contentDescription = null,
                                bounds = UiBounds(0, 0, 500, 100),
                                clickable = true,
                                editable = true,
                                password = true,
                                redacted = false,
                            ),
                            UiNodeSnapshot(
                                index = 1,
                                parentIndex = 0,
                                className = "android.widget.TextView",
                                viewId = null,
                                text = "短信验证码 667788",
                                contentDescription = null,
                                bounds = UiBounds(0, 100, 500, 200),
                                clickable = false,
                                editable = false,
                                password = false,
                                redacted = false,
                            ),
                        ),
                    ),
                ),
            )
        }
        val redactHandlers = VirtualDisplayActionHandlers(
            shizukuOps = rawSensitiveOps,
            isPausedProvider = { false },
            displayTreeProvider = { _, _ ->
                UiTreeCaptureResult.Blocked(
                    errorCode = ErrorCodes.ERR_ACTION_FAILED,
                    message = "虚拟屏 displayId=2 当前无可用无障碍窗口",
                    noAccessibilityWindow = true,
                )
            },
            snapshotRegistry = UiSnapshotRegistry(),
        )
        val redactedOut = redactHandlers.executeVirtualDisplayAction(
            "display.tree",
            buildJsonObject { put("display_id", 2) },
        )
        assertTrue(redactedOut.ok)
        assertTrue(redactedOut.redactedCount >= 2)
        val nodesArr = redactedOut.data["nodes"]!!.jsonArray
        val joined = nodesArr.toString()
        assertFalse(joined.contains("raw_secret_999"))
        assertFalse(joined.contains("667788"))
    }

    @Test
    fun timeoutClampingEnforcesExplicitBounds() {
        assertEquals(UiAutomationTreeFallbackCore.DEFAULT_TIMEOUT_MS, UiAutomationTreeFallbackCore.clampTimeoutMs(0))
        assertEquals(UiAutomationTreeFallbackCore.DEFAULT_TIMEOUT_MS, UiAutomationTreeFallbackCore.clampTimeoutMs(-100))
        assertEquals(UiAutomationTreeFallbackCore.MIN_TIMEOUT_MS, UiAutomationTreeFallbackCore.clampTimeoutMs(10))
        assertEquals(5_000, UiAutomationTreeFallbackCore.clampTimeoutMs(5_000))
        assertEquals(UiAutomationTreeFallbackCore.MAX_TIMEOUT_MS, UiAutomationTreeFallbackCore.clampTimeoutMs(60_000))
    }

    @Test
    fun handlerRejectsDisplayIdMismatchFromFallbackAndAvoidsDoubleRedactionCount() {
        // 1. 若兜底返回 display_id=0（主屏）或非目标虚拟屏，handleTree 必须拒绝
        for (wrongDisplayId in listOf(0, 3)) {
            val mismatchOps = StubShizukuOps { _, _, _ ->
                ShizukuOperationResult.Success(
                    UiAutomationTreeFallbackResult(
                        displayId = wrongDisplayId,
                        ok = true,
                        payload = sampleXhsPayload(),
                    ),
                )
            }
            val handlers = VirtualDisplayActionHandlers(
                shizukuOps = mismatchOps,
                isPausedProvider = { false },
                displayTreeProvider = { _, _ ->
                    UiTreeCaptureResult.Blocked(
                        errorCode = ErrorCodes.ERR_ACTION_FAILED,
                        message = "虚拟屏 displayId=2 当前无可用无障碍窗口",
                        noAccessibilityWindow = true,
                    )
                },
                snapshotRegistry = UiSnapshotRegistry(),
            )
            val out = handlers.executeVirtualDisplayAction(
                "display.tree",
                buildJsonObject { put("display_id", 2) },
            )
            assertFalse("wrong displayId=$wrongDisplayId must be rejected", out.ok)
            assertEquals(ErrorCodes.ERR_ACTION_FAILED, out.code)
            assertTrue(out.message.contains("displayId=$wrongDisplayId"))
        }

        // 2. 已脱敏节点经 validateAndSanitizeFallbackPayload 复核时不应重复累加 redactedCount
        val alreadyRedactedPayload = sampleXhsPayload(
            nodes = listOf(
                UiNodeSnapshot(
                    index = 0,
                    parentIndex = -1,
                    className = "android.widget.EditText",
                    viewId = "com.xingin.xhs:id/password_input",
                    text = io.github.wonceylan.wishghost.guard.SensitiveDataRedactor.REDACTED_PLACEHOLDER,
                    contentDescription = null,
                    bounds = UiBounds(0, 0, 500, 100),
                    clickable = true,
                    editable = true,
                    password = true,
                    redacted = true,
                ),
            ),
        ).copy(redactedCount = 1)
        val res = io.github.wonceylan.wishghost.service.UiTreeExtractor.validateAndSanitizeFallbackPayload(
            payload = alreadyRedactedPayload,
            isPaused = false,
            maxNodes = 100,
        )
        assertTrue(res is UiTreeCaptureResult.Success)
        assertEquals(1, (res as UiTreeCaptureResult.Success).payload.redactedCount)
    }

    @Test
    fun bridgeEnforcesClientSideIpcTimeoutWithoutStallingCaller() {
        val releaseLatch = java.util.concurrent.CountDownLatch(1)
        val hangingService = java.lang.reflect.Proxy.newProxyInstance(
            IMuseShizukuService::class.java.classLoader,
            arrayOf(IMuseShizukuService::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "dumpDisplayTreeViaUiAutomation" -> {
                    releaseLatch.await(10, java.util.concurrent.TimeUnit.SECONDS)
                    ""
                }
                "asBinder" -> null
                "toString" -> "HangingIMuseShizukuService"
                "hashCode" -> 0
                "equals" -> false
                else -> ""
            }
        } as IMuseShizukuService
        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { ShizukuStatus.READY },
            serviceProvider = { hangingService },
            onError = { _, _, _ -> },
            uiAutomationIpcGraceMs = 0L,
        )

        val startedNs = System.nanoTime()
        try {
            val result = bridge.dumpDisplayTreeViaUiAutomation(displayId = 2, maxNodes = 100, timeoutMs = 500)
            val elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNs)
            assertTrue("expected Success wrapper with timedOut=true, got $result", result is ShizukuOperationResult.Success)
            val fb = (result as ShizukuOperationResult.Success).value
            assertFalse(fb.ok)
            assertTrue(fb.timedOut)
            assertTrue("caller must not stall: elapsedMs=$elapsedMs", elapsedMs < 2_500L)
            assertTrue(fb.diagnostic.orEmpty().startsWith("ipc_timeout"))
        } finally {
            releaseLatch.countDown()
        }
    }
}
