package io.github.wonceylan.wishghost.ocr

import io.github.wonceylan.wishghost.service.UiBounds
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class OcrIdleReleaseAndScalingTest {

    private class FakeRecognizer {
        var closed: Boolean = false
    }

    @Test
    fun `idle lease closes recognizer after idle timeout and cold-restarts on next acquire`() {
        var nowMs = 1_000L
        var createdCount = 0
        var closedCount = 0
        val createdInstances = mutableListOf<FakeRecognizer>()
        val scheduler = Executors.newSingleThreadScheduledExecutor()

        try {
            val lease = IdleResourceLease(
                idleTimeoutMs = 80L,
                factory = {
                    createdCount++
                    FakeRecognizer().also { createdInstances.add(it) }
                },
                closer = { rec ->
                    rec.closed = true
                    closedCount++
                },
                nowMsProvider = { nowMs },
                scheduler = scheduler,
                ownsScheduler = false,
            )

            // 懒加载：初始化前未创建
            assertFalse(lease.isLoaded())
            assertEquals(0, createdCount)

            // 首次 acquire 触发懒加载
            val r1 = lease.acquire()
            assertTrue(lease.isLoaded())
            assertEquals(1, createdCount)
            assertEquals(1, lease.activeCount())
            lease.release()
            assertEquals(0, lease.activeCount())

            // 空闲未到期时 tryIdleClose 不会关闭
            nowMs += 40L
            assertFalse(lease.tryIdleClose())
            assertTrue(lease.isLoaded())
            assertFalse(r1.closed)

            // 推进时钟并等待自动空闲释放定时器
            nowMs += 100L
            Thread.sleep(180L)
            assertFalse("Recognizer should be released after idle timeout", lease.isLoaded())
            assertTrue(r1.closed)
            assertEquals(1, closedCount)

            // 下一次 acquire 冷启动重建新实例
            val r2 = lease.acquire()
            assertTrue(lease.isLoaded())
            assertEquals(2, createdCount)
            assertFalse(r2.closed)
            assertTrue(r1 !== r2)
            lease.release()
        } finally {
            scheduler.shutdownNow()
            scheduler.awaitTermination(1, TimeUnit.SECONDS)
        }
    }

    @Test
    fun `idle lease never closes while concurrent calls are active and defers close until last release`() {
        var nowMs = 10_000L
        var closedCount = 0
        val lease = IdleResourceLease(
            idleTimeoutMs = 50L,
            factory = { FakeRecognizer() },
            closer = {
                it.closed = true
                closedCount++
            },
            nowMsProvider = { nowMs },
        )

        try {
            val r1 = lease.acquire()
            val r2 = lease.acquire()
            assertTrue(r1 === r2)
            assertEquals(2, lease.activeCount())

            // 即使时间推进且尝试触发空闲关闭或主动 close()，并发使用中绝不关闭
            nowMs += 500_000L
            assertFalse(lease.tryIdleClose())
            assertFalse(r1.closed)
            assertEquals(0, closedCount)

            // 释放第 1 个引用，仍有第 2 个活跃引用 -> 仍不关闭
            lease.release()
            assertEquals(1, lease.activeCount())
            assertFalse(lease.tryIdleClose())
            assertFalse(r1.closed)

            // close() 在并发使用期间也推迟到最后一个 release() 再关闭
            lease.close(shutdownScheduler = false)
            assertFalse("Must not close while activeCount > 0", r1.closed)
            assertEquals(0, closedCount)

            // 最后一个并发释放后立即关闭
            lease.release()
            assertEquals(0, lease.activeCount())
            assertTrue(r1.closed)
            assertEquals(1, closedCount)
            assertFalse(lease.isLoaded())
        } finally {
            lease.close(shutdownScheduler = true)
        }

        // 默认空闲释放周期应在 3-5 分钟区间（默认 4 分钟）
        assertTrue(MlKitChineseOcrEngine.DEFAULT_IDLE_TIMEOUT_MS in 180_000L..300_000L)
    }

    @Test
    fun `main screen 1080w scaling preserves aspect ratio and maps OCR bounds back to original screen`() {
        // 1. 高分屏 1440x3200 -> 缩放到 1080x2400
        val (scaledW, scaledH) = OcrCoordinateMapper.computeScaledDimensions(1440, 3200)
        assertEquals(1080, scaledW)
        assertEquals(2400, scaledH)

        // 2. 识别结果在 1080x2400 上，映射回 1440x3200 原屏坐标（4/3 倍）
        val processed = OcrCoordinateMapper.processRawBlocks(
            engineName = MlKitChineseOcrEngine.ENGINE_NAME,
            rawBlocks = listOf(
                OcrRawBlock(
                    text = "去结算",
                    bounds = UiBounds(left = 270, top = 1200, right = 810, bottom = 1350),
                ),
            ),
            frameWidth = scaledW,
            frameHeight = scaledH,
            displayWidth = 1440,
            displayHeight = 3200,
        )
        assertEquals(1, processed.blocks.size)
        assertEquals(UiBounds(left = 360, top = 1600, right = 1080, bottom = 1800), processed.blocks[0].bounds)

        // 3. <=1080 宽屏幕不缩放
        assertEquals(1080 to 2400, OcrCoordinateMapper.computeScaledDimensions(1080, 2400))
        assertEquals(720 to 1280, OcrCoordinateMapper.computeScaledDimensions(720, 1280))
    }
}
