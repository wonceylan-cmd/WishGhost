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
        "apps.list",
        "device.status",
        "app.foreground",
        "appops.query",
        "battery.stats",
        "privacy.audit_report",
    )

    val phase2OperationWhitelist: Set<String> = setOf(
        "ui.tap",
        "ui.tap_text_ocr",
        "ui.long_press",
        "ui.swipe",
        "ui.input",
        "ui.back",
        "ui.home",
        "app.launch",
        "device.wake",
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

    private val actionPattern = Regex("^[a-z0-9_]+(\\.[a-z0-9_]+)+$")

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
