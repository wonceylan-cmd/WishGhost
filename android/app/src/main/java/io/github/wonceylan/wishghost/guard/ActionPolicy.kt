package io.github.wonceylan.wishghost.guard

import io.github.wonceylan.wishghost.mirror.MirrorSwitchPolicy

sealed class PolicyDecision {
    abstract val action: String
    abstract val localRequiresApproval: Boolean

    data class AllowReadOnly(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowOperation(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowVirtualDisplay(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowSelfUpdate(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowTokenRotate(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowProgram(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowHandoff(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowDhizukuAppControl(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowFileTransfer(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowAppLifecycle(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowSystemControl(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = false
    }

    data class AllowHighRisk(
        override val action: String,
    ) : PolicyDecision() {
        override val localRequiresApproval: Boolean = true
    }

    data class Reject(
        override val action: String,
        val errorCode: String,
        val message: String,
        override val localRequiresApproval: Boolean,
    ) : PolicyDecision()
}

/**
 * 第二阶段本地零信任动作策略引擎（对齐 Pinky 审批模型）。
 *
 * 规则：
 * 1. 绝不信任远端下发的 requires_approval 标志；
 * 2. 一键停用开关开启时最高优先级拒绝（ERR_EXECUTOR_PAUSED）；
 * 3. 只读白名单与第二阶段受控操作白名单直接放行（localRequiresApproval=false，不弹窗），
 *    执行层通过 SecurityBlacklist + OperationSafetyGuard 对付款/银行/钱包/密码/验证码/账号安全做本地硬拒绝，
 *    且全部动作强制记入本地哈希链审计；
 * 4. appops.query 已在第三阶段开放至只读白名单；其余 appops.* / shizuku.* 统一降级返回 ERR_SHIZUKU_INACTIVE；
 * 5. 未开放高危或未知动作拒绝并返回 ERR_UNSUPPORTED_ACTION。
 */
object ActionPolicy {

    val readOnlyWhitelist: Set<String> = setOf(
        "ui.tree",
        "ui.capture",
        "apps.list",
        "device.status",
        "app.foreground",
        "appops.query",
        "battery.stats",
        "privacy.audit_report",
        "notifications.list",
        "settings.get",
        "device.storage",
        "apps.usage",
        "device.processes",
        "device.wifi",
        "device.location",
        "shell.readonly",
    )

    val phase2OperationWhitelist: Set<String> = setOf(
        "ui.tap",
        "ui.tap_text_ocr",
        "ui.long_press",
        "ui.swipe",
        "ui.input",
        "ui.back",
        "ui.home",
        "ui.global_action",
        "app.launch",
        "device.wake",
        "media.control",
        "device.torch",
        "device.vibrate",
        "device.tts",
    )

    private val nonUiOperationActions: Set<String> = setOf(
        "media.control",
        "device.torch",
        "device.vibrate",
        "device.tts",
    )

    val virtualDisplayWhitelist: Set<String> = setOf(
        "display.create",
        "display.destroy",
        "display.launch",
        "display.tasks",
        "display.switch",
        "display.tap",
        "display.tap_text_ocr",
        "display.long_press",
        "display.swipe",
        "display.input",
        "display.key",
        "display.capture",
        "display.tree",
    )

    val selfUpdateWhitelist: Set<String> = setOf(
        "update.install",
    )

    val tokenManagementWhitelist: Set<String> = setOf(
        "token.rotate",
    )

    val programWhitelist: Set<String> = setOf(
        "program.save",
        "program.list",
        "program.run",
        "program.delete",
        "program.trigger",
    )

    val handoffWhitelist: Set<String> = setOf(
        "handoff.resume",
    )

    val dhizukuAppControlWhitelist: Set<String> = setOf(
        "app.freeze",
        "app.unfreeze",
        "app.hide",
        "app.unhide",
    )

    val fileTransferWhitelist: Set<String> = setOf(
        "file.list",
        "file.read",
        "file.write",
        "file.delete",
    )

    val appLifecycleWhitelist: Set<String> = setOf(
        "app.force_stop",
        "app.install",
        "app.uninstall",
        "app.clear_cache",
    )

    val systemControlWhitelist: Set<String> = setOf(
        "notifications.act",
        "settings.set",
        "appops.set",
        "app.permission_set",
    )

    val highRiskWhitelist: Set<String> = setOf(
        "shell.exec",
        "data.sms_list",
        "data.contacts",
        "data.calendar",
        "telephony.call",
        "telephony.sms_send",
        "device.camera_capture",
        "device.mic_record",
        "clipboard.get",
        "clipboard.set",
        "device.lock",
        "device.wipe",
    )

    private val actionPattern = Regex("^[a-z0-9_]+(\\.[a-z0-9_]+)+$")

    /**
     * 判定某动作是否真正需要无障碍服务升档至 ACTIVE_FULL（完整窗口内容监听与低延迟超时）。
     * - 需要 UI/无障碍交互的动作：ui.tree、受控操作类（ui.* / app.launch / device.wake）、
     *   虚拟屏动作（display.*）与 program.run；
     * - 纯查询只读动作（device.status / apps.list / app.foreground / appops.query /
     *   battery.stats / privacy.audit_report）、程序元数据管理、更新、令牌轮换、
     *   Dhizuku 应用冻结与被拒绝动作不触发升档。
     */
    fun requiresUiAccessibility(decision: PolicyDecision): Boolean = when (decision) {
        is PolicyDecision.AllowOperation -> decision.action !in nonUiOperationActions
        is PolicyDecision.AllowVirtualDisplay -> true
        is PolicyDecision.AllowReadOnly -> decision.action == "ui.tree" || decision.action == "ui.capture"
        is PolicyDecision.AllowProgram -> decision.action == "program.run"
        is PolicyDecision.AllowSelfUpdate,
        is PolicyDecision.AllowTokenRotate,
        is PolicyDecision.AllowHandoff,
        is PolicyDecision.AllowDhizukuAppControl,
        is PolicyDecision.AllowFileTransfer,
        is PolicyDecision.AllowAppLifecycle,
        is PolicyDecision.AllowSystemControl,
        is PolicyDecision.AllowHighRisk,
        is PolicyDecision.Reject,
        -> false
    }

    fun requiresUiAccessibility(action: String?): Boolean {
        val decision = evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
        return requiresUiAccessibility(decision)
    }

    /**
     * 判定某动作在任务入口是否必须现查主屏前台应用安全黑名单（0.6.9 零订阅待机下不依赖缓存事件）：
     * - 主屏界面树与主屏受控操作（ui.tree / ui.* / app.launch）在任务开始时现查前台窗口并前置拦截；
     * - 虚拟屏动作（display.*）按目标虚拟屏独立校验，device.wake 仅点亮物理屏，
     *   纯系统查询/元数据/自更新/交接恢复动作不受主屏前台包名（如执行器自身）拦截。
     */
    fun requiresMainScreenForegroundGuard(decision: PolicyDecision): Boolean = when (decision) {
        is PolicyDecision.AllowReadOnly -> decision.action == "ui.tree" || decision.action == "ui.capture"
        is PolicyDecision.AllowOperation -> decision.action != "device.wake" && decision.action !in nonUiOperationActions
        else -> false
    }

    fun requiresMainScreenForegroundGuard(action: String?): Boolean {
        val decision = evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
        return requiresMainScreenForegroundGuard(decision)
    }

    fun evaluate(
        action: String?,
        @Suppress("UNUSED_PARAMETER") remoteRequiresApproval: Boolean = false,
        isPaused: Boolean = false,
    ): PolicyDecision {
        val normalized = action?.trim().orEmpty()
        if (normalized.isEmpty() || !actionPattern.matches(normalized)) {
            return PolicyDecision.Reject(
                action = normalized,
                errorCode = ErrorCodes.ERR_INVALID_PARAMS,
                message = "动作名称为空或格式非法",
                localRequiresApproval = true,
            )
        }

        if (isPaused) {
            return PolicyDecision.Reject(
                action = normalized,
                errorCode = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已开启一键停用，拒绝执行任何动作",
                localRequiresApproval = true,
            )
        }

        // 围观镜像开关硬约束：仅允许用户本人在应用内手动拨动或修改设置，禁止任何远程/MCP 动作开启、控制或修改
        if (MirrorSwitchPolicy.isRemoteMirrorControlAction(normalized)) {
            return PolicyDecision.Reject(
                action = normalized,
                errorCode = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "围观镜像仅限用户本人在应用内手动开启或设置，禁止远程开启、控制或修改：$normalized",
                localRequiresApproval = true,
            )
        }

        // 第四批高风险开关与擦除武装硬约束：严禁任何远程/MCP 控制面拨动开关或触发武装
        if (HighRiskSwitchPolicy.isRemoteControlAction(normalized)) {
            return PolicyDecision.Reject(
                action = normalized,
                errorCode = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "高风险能力开关与擦除武装仅限本人在手机本地 UI 手动操作，禁止远程控制：$normalized",
                localRequiresApproval = true,
            )
        }

        if (normalized in readOnlyWhitelist) {
            return PolicyDecision.AllowReadOnly(action = normalized)
        }

        if (normalized in phase2OperationWhitelist) {
            return PolicyDecision.AllowOperation(action = normalized)
        }

        if (normalized in virtualDisplayWhitelist) {
            return PolicyDecision.AllowVirtualDisplay(action = normalized)
        }

        if (normalized in selfUpdateWhitelist) {
            return PolicyDecision.AllowSelfUpdate(action = normalized)
        }

        if (normalized in tokenManagementWhitelist) {
            return PolicyDecision.AllowTokenRotate(action = normalized)
        }

        if (normalized in programWhitelist) {
            return PolicyDecision.AllowProgram(action = normalized)
        }

        if (normalized in handoffWhitelist) {
            return PolicyDecision.AllowHandoff(action = normalized)
        }

        if (normalized in dhizukuAppControlWhitelist) {
            return PolicyDecision.AllowDhizukuAppControl(action = normalized)
        }

        if (normalized in fileTransferWhitelist) {
            return PolicyDecision.AllowFileTransfer(action = normalized)
        }

        if (normalized in appLifecycleWhitelist) {
            return PolicyDecision.AllowAppLifecycle(action = normalized)
        }

        if (normalized in systemControlWhitelist) {
            return PolicyDecision.AllowSystemControl(action = normalized)
        }

        if (normalized in highRiskWhitelist) {
            return PolicyDecision.AllowHighRisk(action = normalized)
        }

        if (normalized.startsWith("appops.") ||
            normalized.startsWith("shizuku.")
        ) {
            return PolicyDecision.Reject(
                action = normalized,
                errorCode = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                message = "当前阶段未启用 Shizuku/AppOps 通道，已按规范降级",
                localRequiresApproval = true,
            )
        }

        return PolicyDecision.Reject(
            action = normalized,
            errorCode = ErrorCodes.ERR_UNSUPPORTED_ACTION,
            message = "未开放或不支持的动作：$normalized",
            localRequiresApproval = true,
        )
    }
}
