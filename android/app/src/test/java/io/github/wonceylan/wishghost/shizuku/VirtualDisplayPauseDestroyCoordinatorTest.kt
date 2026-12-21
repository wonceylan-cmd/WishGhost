package io.github.wonceylan.wishghost.shizuku

import io.github.wonceylan.wishghost.guard.ErrorCodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class VirtualDisplayPauseDestroyCoordinatorTest {

    @Test
    fun `multiple displays are destroyed one by one with auto migration policy`() {
        val destroyCalls = mutableListOf<Pair<Int, Boolean?>>()
        val releasedIds = mutableListOf<Int>()

        val report = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = setOf(0, -1, 2, 4),
            reason = "user_paused",
            isChannelReadyAndBound = { true },
            unboundReasonProvider = { error("should not be queried when bound") },
            queryRemoteActiveDisplayIds = {
                ShizukuOperationResult.Success(listOf(4, 3, 0))
            },
            destroySingleDisplay = { displayId, migrateTasks ->
                destroyCalls += displayId to migrateTasks
                ShizukuOperationResult.Success(
                    VirtualDisplayDestroyResult(
                        displayId = displayId,
                        destroyed = true,
                        migratePolicy = MuseShizukuServiceCore.MIGRATE_POLICY_AUTO,
                        migratedTaskIds = if (displayId == 2) listOf(101, 102) else emptyList(),
                        destroyedTasks = if (displayId == 3) {
                            listOf(
                                VirtualDisplayDestroyTaskReport(
                                    taskId = 201,
                                    packageName = "com.example.temp",
                                    action = "destroyed",
                                    reason = "temporary_task",
                                ),
                            )
                        } else {
                            emptyList()
                        },
                        skippedTasks = if (displayId == 4) {
                            listOf(
                                VirtualDisplayDestroyTaskReport(
                                    taskId = 301,
                                    packageName = "com.example.other",
                                    action = "skipped",
                                    reason = "untracked_default_no_migrate",
                                ),
                            )
                        } else {
                            emptyList()
                        },
                    ),
                )
            },
            onDisplayReleased = { releasedIds += it },
        )

        assertEquals(DestroyAllStatus.ALL_DESTROYED, report.status)
        assertEquals(MuseShizukuServiceCore.MIGRATE_POLICY_AUTO, report.migratePolicy)
        assertEquals(listOf(2, 3, 4), report.attemptedDisplayIds)
        assertEquals(listOf(2, 3, 4), report.destroyedDisplayIds)
        assertEquals(listOf(2, 3, 4), releasedIds)
        assertTrue(report.failedDisplays.isEmpty())
        assertTrue(report.remoteQuerySucceeded)
        assertFalse(report.unboundOrInactive)
        assertFalse(report.degraded)
        assertEquals(ErrorCodes.OK, report.auditCode)
        assertEquals(2, report.migratedTaskCount)
        assertEquals(1, report.destroyedTaskCount)
        assertEquals(1, report.skippedTaskCount)
        // 全部使用默认 auto 策略（migrateTasks = null），并过滤 displayId <= 0 与去重
        assertEquals(listOf(2 to null, 3 to null, 4 to null), destroyCalls)
        assertTrue(report.auditSummary.contains("policy=auto"))
        assertTrue(report.auditSummary.contains("destroyed=3"))
        assertTrue(report.auditSummary.contains("failed=0"))
    }

    @Test
    fun `single display failure does not interrupt remaining displays and summarizes failure`() {
        val destroyOrder = mutableListOf<Int>()
        val releasedIds = mutableListOf<Int>()

        val report = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = setOf(2, 3, 4, 5),
            reason = "user_paused",
            isChannelReadyAndBound = { true },
            unboundReasonProvider = { "" },
            queryRemoteActiveDisplayIds = {
                ShizukuOperationResult.Success(listOf(2, 3, 4, 5))
            },
            destroySingleDisplay = { displayId, _ ->
                destroyOrder += displayId
                when (displayId) {
                    3 -> ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "release boom",
                        status = ShizukuStatus.READY,
                    )
                    4 -> throw IllegalStateException("unexpected ipc error")
                    else -> ShizukuOperationResult.Success(
                        VirtualDisplayDestroyResult(displayId = displayId, destroyed = true),
                    )
                }
            },
            onDisplayReleased = { releasedIds += it },
        )

        assertEquals(listOf(2, 3, 4, 5), destroyOrder)
        assertEquals(DestroyAllStatus.PARTIAL_FAILURE, report.status)
        assertEquals(listOf(2, 5), report.destroyedDisplayIds)
        assertEquals(listOf(2, 5), releasedIds)
        assertEquals(2, report.failedDisplays.size)
        assertEquals(3, report.failedDisplays[0].displayId)
        assertEquals(ErrorCodes.ERR_ACTION_FAILED, report.failedDisplays[0].code)
        assertEquals(4, report.failedDisplays[1].displayId)
        assertTrue(report.failedDisplays[1].message.contains("unexpected ipc error"))
        assertTrue(report.degraded)
        assertEquals(VirtualDisplayPauseDestroyCoordinator.AUDIT_RESULT_DEGRADED, report.auditCode)
        assertTrue(report.auditSummary.contains("failed=2"))
        assertTrue(report.auditSummary.contains("#3:"))
        assertTrue(report.auditSummary.contains("#4:"))
    }

    @Test
    fun `already gone display cleans local state without counting as failure`() {
        val releasedIds = mutableListOf<Int>()

        val report = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = setOf(2, 3),
            reason = "user_paused",
            isChannelReadyAndBound = { true },
            unboundReasonProvider = { "" },
            queryRemoteActiveDisplayIds = { ShizukuOperationResult.Success(listOf(3)) },
            destroySingleDisplay = { displayId, _ ->
                if (displayId == 2) {
                    ShizukuOperationResult.Failure(
                        code = ErrorCodes.ERR_INVALID_PARAMS,
                        message = "虚拟屏 displayId=2 不存在或已销毁",
                        status = ShizukuStatus.READY,
                    )
                } else {
                    ShizukuOperationResult.Success(
                        VirtualDisplayDestroyResult(displayId = displayId, destroyed = true),
                    )
                }
            },
            onDisplayReleased = { releasedIds += it },
        )

        assertEquals(DestroyAllStatus.ALL_DESTROYED, report.status)
        assertEquals(listOf(2), report.alreadyGoneDisplayIds)
        assertEquals(listOf(3), report.destroyedDisplayIds)
        assertEquals(listOf(2, 3), releasedIds)
        assertFalse(report.degraded)
        assertEquals(ErrorCodes.OK, report.auditCode)
        assertTrue(report.auditSummary.contains("already_gone=1"))
    }

    @Test
    fun `zero displays disables cleanly with OK audit`() {
        var destroyInvoked = false
        val report = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = emptySet(),
            reason = "user_paused",
            isChannelReadyAndBound = { true },
            unboundReasonProvider = { "" },
            queryRemoteActiveDisplayIds = { ShizukuOperationResult.Success(emptyList()) },
            destroySingleDisplay = { _, _ ->
                destroyInvoked = true
                error("must not be called when zero displays")
            },
        )

        assertFalse(destroyInvoked)
        assertEquals(DestroyAllStatus.NO_DISPLAYS, report.status)
        assertTrue(report.attemptedDisplayIds.isEmpty())
        assertTrue(report.destroyedDisplayIds.isEmpty())
        assertTrue(report.failedDisplays.isEmpty())
        assertTrue(report.remoteQuerySucceeded)
        assertFalse(report.unboundOrInactive)
        assertFalse(report.degraded)
        assertEquals(ErrorCodes.OK, report.auditCode)
        assertTrue(report.auditSummary.contains("无现存虚拟屏"))
    }

    @Test
    fun `unbound or disconnected degrades explicitly without pretending displays are destroyed`() {
        var queryCalls = 0
        var destroyCalls = 0
        val releasedIds = mutableListOf<Int>()

        val reportWithTracked = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = setOf(2, 3),
            reason = "user_paused",
            isChannelReadyAndBound = { false },
            unboundReasonProvider = { "Shizuku UserService 未绑定" },
            queryRemoteActiveDisplayIds = {
                queryCalls++
                ShizukuOperationResult.Success(emptyList())
            },
            destroySingleDisplay = { _, _ ->
                destroyCalls++
                error("must not call destroy when unbound")
            },
            onDisplayReleased = { releasedIds += it },
        )

        assertEquals(0, queryCalls)
        assertEquals(0, destroyCalls)
        assertTrue(releasedIds.isEmpty())
        assertEquals(DestroyAllStatus.SKIPPED_UNBOUND, reportWithTracked.status)
        assertTrue(reportWithTracked.unboundOrInactive)
        assertTrue(reportWithTracked.degraded)
        assertFalse(reportWithTracked.remoteQuerySucceeded)
        assertEquals(listOf(2, 3), reportWithTracked.skippedDisplayIds)
        assertTrue(reportWithTracked.destroyedDisplayIds.isEmpty())
        assertEquals(VirtualDisplayPauseDestroyCoordinator.AUDIT_RESULT_DEGRADED, reportWithTracked.auditCode)
        assertTrue(reportWithTracked.auditSummary.contains("不假装已销毁"))
        assertTrue(reportWithTracked.auditSummary.contains("[2, 3]"))

        val reportZeroTracked = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = emptySet(),
            reason = "user_paused",
            isChannelReadyAndBound = { false },
            unboundReasonProvider = { "Shizuku 服务未运行或已掉线（not_running）" },
            queryRemoteActiveDisplayIds = {
                queryCalls++
                ShizukuOperationResult.Success(emptyList())
            },
            destroySingleDisplay = { _, _ ->
                destroyCalls++
                error("must not call destroy when unbound")
            },
        )

        assertEquals(0, queryCalls)
        assertEquals(0, destroyCalls)
        assertEquals(DestroyAllStatus.SKIPPED_UNBOUND, reportZeroTracked.status)
        assertTrue(reportZeroTracked.unboundOrInactive)
        assertTrue(reportZeroTracked.degraded)
        assertEquals(VirtualDisplayPauseDestroyCoordinator.AUDIT_RESULT_DEGRADED, reportZeroTracked.auditCode)
        assertTrue(reportZeroTracked.auditSummary.contains("跳过"))
    }

    @Test
    fun `remote query inactive skips honestly while non-inactive query failure falls back to tracked ids`() {
        var destroyCalls = 0
        val inactiveReport = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = setOf(2),
            reason = "user_paused",
            isChannelReadyAndBound = { true },
            unboundReasonProvider = { "" },
            queryRemoteActiveDisplayIds = {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_SHIZUKU_INACTIVE,
                    message = "binder died",
                    status = ShizukuStatus.NOT_RUNNING,
                )
            },
            destroySingleDisplay = { _, _ ->
                destroyCalls++
                error("must not hammer dead binder")
            },
        )
        assertEquals(0, destroyCalls)
        assertEquals(DestroyAllStatus.SKIPPED_UNBOUND, inactiveReport.status)
        assertEquals(listOf(2), inactiveReport.skippedDisplayIds)
        assertTrue(inactiveReport.degraded)

        val fallbackDestroyed = mutableListOf<Int>()
        val fallbackReport = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = setOf(2, 5),
            reason = "user_paused",
            isChannelReadyAndBound = { true },
            unboundReasonProvider = { "" },
            queryRemoteActiveDisplayIds = {
                ShizukuOperationResult.Failure(
                    code = ErrorCodes.ERR_ACTION_FAILED,
                    message = "legacy userservice missing method",
                    status = ShizukuStatus.READY,
                )
            },
            destroySingleDisplay = { displayId, _ ->
                fallbackDestroyed += displayId
                ShizukuOperationResult.Success(
                    VirtualDisplayDestroyResult(displayId = displayId, destroyed = true),
                )
            },
        )
        assertEquals(listOf(2, 5), fallbackDestroyed)
        assertEquals(DestroyAllStatus.ALL_DESTROYED, fallbackReport.status)
        assertFalse(fallbackReport.remoteQuerySucceeded)
        assertTrue(fallbackReport.degraded)
        assertEquals(VirtualDisplayPauseDestroyCoordinator.AUDIT_RESULT_DEGRADED, fallbackReport.auditCode)
        assertTrue(fallbackReport.auditSummary.contains("remote_query_error="))
    }

    @Test
    fun `integration with MuseShizukuServiceCore migrates kept tasks and drops temp tasks under auto policy`() {
        val nextId = AtomicInteger(2)
        val releasedHandles = mutableListOf<Int>()
        val migratedTaskIds = mutableListOf<Int>()
        val removedTaskIds = mutableListOf<Int>()
        val tasksByDisplay = mutableMapOf<Int, MutableList<HiddenApiSupport.DisplayTaskRecord>>()

        val backend = object : VirtualDisplayBackend {
            override fun processUid(): Int = 2000
            override fun fakePackageName(): String = "com.android.shell"
            override fun sleepMs(durationMs: Long) {}
            override fun createVirtualDisplay(
                name: String,
                width: Int,
                height: Int,
                densityDpi: Int,
                flags: Int,
            ): VirtualDisplayHandle {
                val id = nextId.getAndIncrement()
                tasksByDisplay.getOrPut(id) { mutableListOf() }
                return object : VirtualDisplayHandle {
                    override val displayId: Int = id
                    override fun release() {
                        releasedHandles += id
                    }
                }
            }

            override fun displayExists(displayId: Int): Boolean =
                tasksByDisplay.containsKey(displayId) && displayId !in releasedHandles

            override fun getDisplay0ForegroundPackage(): String = "com.android.launcher3"
            override fun getDisplay0ForegroundTask(): HiddenApiSupport.DisplayTaskRecord =
                HiddenApiSupport.DisplayTaskRecord(10, "com.android.launcher3", "Launcher", true)

            override fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow? = null
            override fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord> =
                tasksByDisplay[displayId]?.toList().orEmpty()

            override fun moveTaskToFront(taskId: Int, displayId: Int): Boolean = true
            override fun moveTaskToDisplayBackground(
                taskId: Int,
                targetDisplayId: Int,
            ): HiddenApiSupport.MoveTaskToDisplayOutcome {
                migratedTaskIds += taskId
                return HiddenApiSupport.MoveTaskToDisplayOutcome(
                    moved = true,
                    placedInBackground = true,
                    api = "fake_move",
                )
            }

            override fun removeTask(taskId: Int): HiddenApiSupport.RemoveTaskOutcome {
                removedTaskIds += taskId
                return HiddenApiSupport.RemoveTaskOutcome(removed = true, api = "fake_remove")
            }

            override fun restoreDisplay0ForegroundTask(taskId: Int): Boolean = true
            override fun restoreMainDisplayFocus(
                display0TaskId: Int?,
                display0Package: String?,
            ): HiddenApiSupport.FocusRestoreOutcome =
                HiddenApiSupport.FocusRestoreOutcome(
                    attempted = true,
                    restored = true,
                    degraded = false,
                    focusedDisplayIdAfter = 0,
                )

            override fun getFocusedDisplayId(): Int = 0
            override fun launchApp(packageName: String, activityName: String?, displayId: Int): Int {
                val list = tasksByDisplay.getOrPut(displayId) { mutableListOf() }
                val taskId = displayId * 100 + list.size + 1
                list += HiddenApiSupport.DisplayTaskRecord(taskId, packageName, "$packageName.MainActivity", true)
                return 0
            }

            override fun injectMotionEvent(
                displayId: Int,
                action: Int,
                downTimeMs: Long,
                eventTimeMs: Long,
                x: Float,
                y: Float,
            ): Boolean = true

            override fun injectKeyEvent(
                displayId: Int,
                action: Int,
                downTimeMs: Long,
                eventTimeMs: Long,
                keyCode: Int,
            ): Boolean = true

            override fun queryAppOps(packageName: String?, hours: Int): String = "{}"
            override fun shutdown() {}
        }

        val core = MuseShizukuServiceCore(backend, virtualDisplayFlagsProvider = { 0 })
        val d1 = core.createVirtualDisplay("vd-1", 720, 1600, 320)
        val d2 = core.createVirtualDisplay("vd-2", 720, 1600, 320)
        assertTrue(core.launchAppOnDisplay("com.example.keep", null, d1, keepTaskOnDestroy = true))
        assertTrue(core.launchAppOnDisplay("com.example.temp", null, d2, keepTaskOnDestroy = false))

        val report = VirtualDisplayPauseDestroyCoordinator.destroyAll(
            trackedDisplayIds = emptySet(), // 即使主进程本地记录丢失，也能通过远端 activeDisplayIds 找全并销毁
            reason = "user_paused",
            isChannelReadyAndBound = { true },
            unboundReasonProvider = { "" },
            queryRemoteActiveDisplayIds = {
                ShizukuOperationResult.Success(core.activeDisplayIds().sorted())
            },
            destroySingleDisplay = { displayId, migrateTasks ->
                ShizukuOperationResult.Success(
                    core.destroyVirtualDisplayWithMigrationInternal(displayId, migrateTasks),
                )
            },
        )

        assertEquals(DestroyAllStatus.ALL_DESTROYED, report.status)
        assertEquals(listOf(d1, d2), report.destroyedDisplayIds)
        assertEquals(listOf(d1, d2), releasedHandles)
        assertTrue(core.activeDisplayIds().isEmpty())
        assertEquals(listOf(d1 * 100 + 1), migratedTaskIds)
        assertEquals(listOf(d2 * 100 + 1), removedTaskIds)
        assertEquals(1, report.migratedTaskCount)
        assertEquals(1, report.destroyedTaskCount)
        assertFalse(report.degraded)
    }
}
