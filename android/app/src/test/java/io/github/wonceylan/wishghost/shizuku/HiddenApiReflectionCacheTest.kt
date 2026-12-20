package io.github.wonceylan.wishghost.shizuku

import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class HiddenApiReflectionCacheTest {

    private class FakeInputTarget(
        @JvmField var displayIdField: Int = 0,
    ) {
        var lastDisplayId: Int = 0

        fun setDisplayId(displayId: Int) {
            lastDisplayId = displayId
        }

        fun injectInputEvent(token: String, mode: Int): Boolean {
            return token.isNotEmpty() && mode >= 0
        }
    }

    @Test
    fun `reflection member cache resolves methods and fields once across repeated swipe-like calls`() {
        val cache = ReflectionMemberCache()
        val target = FakeInputTarget()
        val setDisplayLookups = AtomicInteger(0)
        val injectLookups = AtomicInteger(0)
        val fieldLookups = AtomicInteger(0)

        // Simulate 20 events (1 DOWN + 18 MOVE + 1 UP, previously 54+ uncached lookups)
        repeat(20) { step ->
            val setMethod = cache.getOrResolveMethod(FakeInputTarget::class.java, "setDisplayId") {
                setDisplayLookups.incrementAndGet()
                FakeInputTarget::class.java.getMethod("setDisplayId", Int::class.javaPrimitiveType)
            }
            setMethod.invoke(target, 2)

            val injectMethod = cache.getOrResolveMethod(FakeInputTarget::class.java, "injectInputEvent") {
                injectLookups.incrementAndGet()
                FakeInputTarget::class.java.getMethod("injectInputEvent", String::class.java, Int::class.javaPrimitiveType)
            }
            val ok = injectMethod.invoke(target, "event-$step", 0) as Boolean
            assertEquals(true, ok)

            val field = cache.getOrResolveField(FakeInputTarget::class.java, "displayIdField") {
                fieldLookups.incrementAndGet()
                FakeInputTarget::class.java.getField("displayIdField")
            }
            field.setInt(target, 2)
        }

        assertEquals(1, setDisplayLookups.get())
        assertEquals(1, injectLookups.get())
        assertEquals(1, fieldLookups.get())
        assertEquals(2, cache.methodCacheSize())
        assertEquals(1, cache.fieldCacheSize())
        assertEquals(2, target.lastDisplayId)
        assertEquals(2, target.displayIdField)
    }

    @Test
    fun `reflection member cache is thread safe under concurrent access`() {
        val cache = ReflectionMemberCache()
        val lookups = AtomicInteger(0)
        val threadCount = 8
        val startLatch = CountDownLatch(1)
        val doneLatch = CountDownLatch(threadCount)
        val resolvedMethods = Array<java.lang.reflect.Method?>(threadCount) { null }

        val threads = (0 until threadCount).map { idx ->
            thread {
                startLatch.await()
                repeat(50) {
                    val m = cache.getOrResolveMethod(FakeInputTarget::class.java, "setDisplayId") {
                        Thread.sleep(5L)
                        lookups.incrementAndGet()
                        FakeInputTarget::class.java.getMethod("setDisplayId", Int::class.javaPrimitiveType)
                    }
                    resolvedMethods[idx] = m
                }
                doneLatch.countDown()
            }
        }

        startLatch.countDown()
        doneLatch.await(10, TimeUnit.SECONDS)
        threads.forEach { it.join(2_000L) }

        assertEquals(1, lookups.get())
        val first = resolvedMethods[0]
        resolvedMethods.forEach { assertSame(first, it) }
    }
}
