package io.github.wonceylan.wishghost.executor

import io.github.wonceylan.wishghost.config.PairingConfig
import io.github.wonceylan.wishghost.config.PairingConfigParser
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

interface TokenRotateActionExecutor {
    fun executeTokenRotate(
        action: String,
        params: JsonObject,
        currentConfig: PairingConfig,
    ): ActionExecutionOutcome
}

/**
 * 第三阶段设备令牌轮换动作处理器（token.rotate）：
 * - 校验 new_device_token 合法性；
 * - 持久化更新本地 PairingConfig 的 device_token；
 * - 触发使用新令牌重连中继；
 * - 严禁在响应消息、异常文本或审计摘要中记录任何令牌明文或片段。
 */
class TokenRotationActionHandlers(
    private val configSaver: ((PairingConfig) -> Unit)? = null,
    private val onRotatedReconnect: ((PairingConfig) -> Unit)? = null,
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
) : TokenRotateActionExecutor {

    override fun executeTokenRotate(
        action: String,
        params: JsonObject,
        currentConfig: PairingConfig,
    ): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行令牌轮换",
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        if (action != ACTION_TOKEN_ROTATE) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的令牌管理动作: $action",
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }

        val tokenPrim = params["new_device_token"] as? JsonPrimitive
        val newToken = if (tokenPrim != null && tokenPrim.isString) tokenPrim.content else null
        val validationError = PairingConfigParser.validateDeviceTokenError(newToken)
        if (validationError != null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_INVALID_PARAMS,
                message = "token.rotate 参数无效：$validationError",
                auditSummary = "$action 参数非法：new_device_token 格式或长度不符合要求",
            )
        }

        val saver = configSaver
            ?: return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "未绑定本地配对存储，无法执行令牌轮换",
                auditSummary = "$action 失败：本地配对存储未初始化",
            )

        val updatedConfig = currentConfig.copy(deviceToken = newToken!!)
        try {
            saver.invoke(updatedConfig)
        } catch (e: Exception) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_ACTION_FAILED,
                message = "更新本地配对存储失败：${e.javaClass.simpleName}",
                auditSummary = "$action 失败：持久化配对失败(${e.javaClass.simpleName})",
            )
        }

        runCatching { onRotatedReconnect?.invoke(updatedConfig) }

        val data = buildJsonObject {
            put("rotated", true)
            put("device_id", currentConfig.deviceId)
            put("reconnect_scheduled", onRotatedReconnect != null)
        }
        return ActionExecutionOutcome(
            ok = true,
            code = ErrorCodes.OK,
            message = "已更新本地配对令牌，正在使用新令牌重连中继",
            data = data,
            auditSummary = "$action 成功：已更新本地配对并触发新令牌重连",
        )
    }

    companion object {
        const val ACTION_TOKEN_ROTATE = "token.rotate"
    }
}
