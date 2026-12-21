package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.ErrorCodes

/**
 * 停用/退出时批量销毁虚拟屏的汇总状态。
 */
enum class DestroyAllStatus {
    NO_DISPLAYS,
    ALL_DESTROYED,
    PARTIAL_FAILURE,
    FAILED,
    SKIPPED_UNBOUND,
}

data class VirtualDisplayDestroyFailure(
    val displayId: Int,
    val code: String,
    val message: String,
)

data class VirtualDisplayDestroyAllReport(
    val status: DestroyAllStatus,
    val migratePolicy: String = MuseShizukuServiceCore.MIGRATE_POLICY_AUTO,
    val reason: String,
    val attemptedDisplayIds: List<Int> = emptyList(),
    val destroyedDisplayIds: List<Int> = emptyList(),
    val alreadyGoneDisplayIds: List<Int> = emptyList(),
    val failedDisplays: List<VirtualDisplayDestroyFailure> = emptyList(),
    val skippedDisplayIds: List<Int> = emptyList(),
    val migratedTaskCount: Int = 0,
    val destroyedTaskCount: Int = 0,
    val skippedTaskCount: Int = 0,
    val migrationDegradedCount: Int = 0,
    val remoteQuerySucceeded: Boolean = false,
    val remoteQueryError: String? = null,
    val unboundOrInactive: Boolean = false,
    val unboundReason: String? = null,
    val degraded: Boolean = false,
    val auditCode: String = ErrorCodes.OK,
    val auditSummary: String,
)

/**
 * 停用/退出时逐个真销毁所有现存虚拟屏的协调器（纯 Kotlin，便于 JVM 单测）。
 *
 * 约定：
 * - 默认沿用 auto 回迁策略（migrateTasks = null），将标记保留的任务回迁主屏；
 * - 不自动拉起或重新绑定 Shizuku UserService，未绑定/已断开时显式降级记录，绝不假装已销毁；
 * - 单个虚拟屏销毁失败不中断其余虚拟屏及后续停用流程，所有失败均汇总进报告与审计摘要；
 * - 无自动复活或后台守护循环。
 */
object VirtualDisplayPauseDestroyCoordinator {

    const val ACTION_DISPLAY_DESTROY_ALL = "display.destroy_all"
    const val AUDIT_RESULT_DEGRADED = "DEGRADED"

    fun destroyAll(
        trackedDisplayIds: Set<Int>,
        reason: String,
        isChannelReadyAndBound: () -> Boolean,
        unboundReasonProvider: () -> String,
        queryRemoteActiveDisplayIds: () -> ShizukuOperationResult<List<Int>>,
        destroySingleDisplay: (displayId: Int, migrateTasks: Boolean?) -> ShizukuOperationResult<VirtualDisplayDestroyResult>,
        onDisplayReleased: (displayId: Int) -> Unit = {},
    ): VirtualDisplayDestroyAllReport {
        val validTrackedIds = trackedDisplayIds
            .filter { it > HiddenApiSupport.DEFAULT_DISPLAY_ID }
            .toSortedSet()

        if (!isChannelReadyAndBound()) {
            val unboundReason = unboundReasonProvider().trim()
                .ifEmpty { "Shizuku UserService 未绑定或已断开" }
            val summary = if (validTrackedIds.isNotEmpty()) {
                "停用销毁虚拟屏降级（$reason）：Shizuku 未绑定/已断开（$unboundReason），未能销毁已记录虚拟屏 ${validTrackedIds.toList()}，已跳过远端销毁（不假装已销毁）"
            } else {
                "停用销毁虚拟屏跳过（$reason）：Shizuku 未绑定/已断开（$unboundReason），无法核查远端虚拟屏（本地记录 0 个）"
            }
            return VirtualDisplayDestroyAllReport(
                status = DestroyAllStatus.SKIPPED_UNBOUND,
                reason = reason,
                skippedDisplayIds = validTrackedIds.toList(),
                remoteQuerySucceeded = false,
                unboundOrInactive = true,
                unboundReason = unboundReason,
                degraded = true,
                auditCode = AUDIT_RESULT_DEGRADED,
                auditSummary = summary,
            )
        }

        var remoteQuerySucceeded = false
        var remoteQueryError: String? = null
        var remoteIds: List<Int> = emptyList()
        var unboundOrInactive = false
        var unboundReason: String? = null

        val queryResult = runCatching { queryRemoteActiveDisplayIds() }
        queryResult.fold(
            onSuccess = { res ->
                when (res) {
                    is ShizukuOperationResult.Success -> {
                        remoteQuerySucceeded = true
                        remoteIds = res.value.filter { it > HiddenApiSupport.DEFAULT_DISPLAY_ID }
                    }
                    is ShizukuOperationResult.Failure -> {
                        remoteQueryError = "${res.code}: ${res.message}"
                        if (res.code == ErrorCodes.ERR_SHIZUKU_INACTIVE) {
                            unboundOrInactive = true
                            unboundReason = res.message
                        }
                    }
                }
            },
            onFailure = { err ->
                remoteQueryError = "exception:${err.message ?: err.javaClass.simpleName}"
            },
        )

        if (unboundOrInactive) {
            val summary = if (validTrackedIds.isNotEmpty()) {
                "停用销毁虚拟屏降级（$reason）：查询远端活跃虚拟屏时 Shizuku 已断开（$remoteQueryError），未能销毁已记录虚拟屏 ${validTrackedIds.toList()}（不假装已销毁）"
            } else {
                "停用销毁虚拟屏跳过（$reason）：查询远端活跃虚拟屏时 Shizuku 已断开（$remoteQueryError），本地记录 0 个"
            }
            return VirtualDisplayDestroyAllReport(
                status = DestroyAllStatus.SKIPPED_UNBOUND,
                reason = reason,
                skippedDisplayIds = validTrackedIds.toList(),
                remoteQuerySucceeded = false,
                remoteQueryError = remoteQueryError,
                unboundOrInactive = true,
                unboundReason = unboundReason ?: remoteQueryError,
                degraded = true,
                auditCode = AUDIT_RESULT_DEGRADED,
                auditSummary = summary,
            )
        }

        val targetDisplayIds = (validTrackedIds + remoteIds).toSortedSet().toList()
        if (targetDisplayIds.isEmpty()) {
            return if (remoteQuerySucceeded) {
                VirtualDisplayDestroyAllReport(
                    status = DestroyAllStatus.NO_DISPLAYS,
                    reason = reason,
                    remoteQuerySucceeded = true,
                    degraded = false,
                    auditCode = ErrorCodes.OK,
                    auditSummary = "停用销毁虚拟屏（$reason）：无现存虚拟屏需销毁（policy=${MuseShizukuServiceCore.MIGRATE_POLICY_AUTO}）",
                )
            } else {
                VirtualDisplayDestroyAllReport(
                    status = DestroyAllStatus.FAILED,
                    reason = reason,
                    remoteQuerySucceeded = false,
                    remoteQueryError = remoteQueryError,
                    degraded = true,
                    auditCode = AUDIT_RESULT_DEGRADED,
                    auditSummary = "停用销毁虚拟屏降级（$reason）：远端活跃虚拟屏查询失败（$remoteQueryError），本地记录 0 个，无法确认是否存在残留虚拟屏",
                )
            }
        }

        val destroyedDisplayIds = mutableListOf<Int>()
        val alreadyGoneDisplayIds = mutableListOf<Int>()
        val failedDisplays = mutableListOf<VirtualDisplayDestroyFailure>()
        var migratedTaskCount = 0
        var destroyedTaskCount = 0
        var skippedTaskCount = 0
        var migrationDegradedCount = 0

        for (displayId in targetDisplayIds) {
            val outcome = runCatching {
                destroySingleDisplay(displayId, null)
            }
            outcome.fold(
                onSuccess = { res ->
                    when (res) {
                        is ShizukuOperationResult.Success -> {
                            val report = res.value
                            destroyedDisplayIds += displayId
                            migratedTaskCount += report.migratedTaskIds.size
                            destroyedTaskCount += report.destroyedTasks.size
                            skippedTaskCount += report.skippedTasks.size
                            if (report.migrationDegraded) {
                                migrationDegradedCount++
                            }
                            runCatching { onDisplayReleased(displayId) }
                        }
                        is ShizukuOperationResult.Failure -> {
                            if (isAlreadyGoneFailure(res)) {
                                alreadyGoneDisplayIds += displayId
                                runCatching { onDisplayReleased(displayId) }
                            } else {
                                failedDisplays += VirtualDisplayDestroyFailure(
                                    displayId = displayId,
                                    code = res.code,
                                    message = res.message,
                                )
                                if (res.code == ErrorCodes.ERR_SHIZUKU_INACTIVE) {
                                    unboundOrInactive = true
                                    if (unboundReason == null) {
                                        unboundReason = res.message
                                    }
                                }
                            }
                        }
                    }
                },
                onFailure = { err ->
                    failedDisplays += VirtualDisplayDestroyFailure(
                        displayId = displayId,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "exception:${err.message ?: err.javaClass.simpleName}",
                    )
                },
            )
        }

        val hasFailures = failedDisplays.isNotEmpty()
        val degraded = hasFailures || !remoteQuerySucceeded || migrationDegradedCount > 0
        val status = when {
            !hasFailures -> DestroyAllStatus.ALL_DESTROYED
            destroyedDisplayIds.isNotEmpty() || alreadyGoneDisplayIds.isNotEmpty() -> DestroyAllStatus.PARTIAL_FAILURE
            unboundOrInactive -> DestroyAllStatus.SKIPPED_UNBOUND
            else -> DestroyAllStatus.FAILED
        }
        val auditCode = if (degraded) AUDIT_RESULT_DEGRADED else ErrorCodes.OK
        val summary = buildString {
            append("停用销毁虚拟屏")
            append(
                when (status) {
                    DestroyAllStatus.ALL_DESTROYED -> if (degraded) "完成（含降级）" else "成功"
                    DestroyAllStatus.PARTIAL_FAILURE -> "部分失败"
                    DestroyAllStatus.SKIPPED_UNBOUND -> "降级（未绑定/已断开）"
                    DestroyAllStatus.FAILED -> "失败"
                    DestroyAllStatus.NO_DISPLAYS -> "完成（无现存虚拟屏）"
                },
            )
            append("（").append(reason).append("）：")
            append("policy=").append(MuseShizukuServiceCore.MIGRATE_POLICY_AUTO)
            append(", total=").append(targetDisplayIds.size)
            append(", destroyed=").append(destroyedDisplayIds.size)
            if (alreadyGoneDisplayIds.isNotEmpty()) {
                append(", already_gone=").append(alreadyGoneDisplayIds.size)
            }
            append(", failed=").append(failedDisplays.size)
            append(", migrated_tasks=").append(migratedTaskCount)
            append(", destroyed_tasks=").append(destroyedTaskCount)
            append(", skipped_tasks=").append(skippedTaskCount)
            if (migrationDegradedCount > 0) {
                append(", migration_degraded=").append(migrationDegradedCount)
            }
            if (!remoteQuerySucceeded && !remoteQueryError.isNullOrBlank()) {
                append(", remote_query_error=").append(remoteQueryError)
            }
            if (failedDisplays.isNotEmpty()) {
                append(", failures=[")
                append(
                    failedDisplays.joinToString("; ") { failure ->
                        "#${failure.displayId}:${failure.code}:${failure.message}"
                    },
                )
                append("]")
            }
        }

        return VirtualDisplayDestroyAllReport(
            status = status,
            reason = reason,
            attemptedDisplayIds = targetDisplayIds,
            destroyedDisplayIds = destroyedDisplayIds,
            alreadyGoneDisplayIds = alreadyGoneDisplayIds,
            failedDisplays = failedDisplays,
            migratedTaskCount = migratedTaskCount,
            destroyedTaskCount = destroyedTaskCount,
            skippedTaskCount = skippedTaskCount,
            migrationDegradedCount = migrationDegradedCount,
            remoteQuerySucceeded = remoteQuerySucceeded,
            remoteQueryError = remoteQueryError,
            unboundOrInactive = unboundOrInactive,
            unboundReason = unboundReason,
            degraded = degraded,
            auditCode = auditCode,
            auditSummary = summary,
        )
    }

    private fun isAlreadyGoneFailure(failure: ShizukuOperationResult.Failure): Boolean {
        if (failure.code != ErrorCodes.ERR_INVALID_PARAMS) return false
        return failure.message.contains("不存在") || failure.message.contains("已销毁")
    }
}
