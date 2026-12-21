package io.github.wonceylan.wishghost.shizuku

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * 虚拟屏 Flags 按 SDK 分级（借鉴 Droidance SidecarPlatformCompat，Apache-2.0）纯函数单测。
 *
 * 常量值已核对本地 AOSP sources/android-36.1/android/hardware/display/DisplayManager.java:
 * - BASE: PUBLIC(1<<0) | OWN_CONTENT_ONLY(1<<3) | SUPPORTS_TOUCH(1<<6) | DESTROY_CONTENT_ON_REMOVAL(1<<8) = 0x149
 * - TRUSTED 组: TRUSTED(1<<10) | OWN_DISPLAY_GROUP(1<<11) | ALWAYS_UNLOCKED(1<<12) | OWN_FOCUS(1<<14) = 0x5c00
 * - API 34+: STEAL_TOP_FOCUS_DISABLED(1<<16) = 0x10000
 */
class VirtualDisplayFlagsCompatTest {

    private val baseFlags = HiddenApiSupport.FLAG_PUBLIC or
        HiddenApiSupport.FLAG_OWN_CONTENT_ONLY or
        HiddenApiSupport.FLAG_SUPPORTS_TOUCH or
        HiddenApiSupport.FLAG_DESTROY_CONTENT_ON_REMOVAL

    private val trustedWithoutOwnFocusFlags = HiddenApiSupport.FLAG_TRUSTED or
        HiddenApiSupport.FLAG_OWN_DISPLAY_GROUP or
        HiddenApiSupport.FLAG_ALWAYS_UNLOCKED

    private val trustedWithOwnFocusFlags = trustedWithoutOwnFocusFlags or HiddenApiSupport.FLAG_OWN_FOCUS

    @Test
    fun `verified AOSP flag bit values match DisplayManager definitions`() {
        assertEquals(1 shl 0, HiddenApiSupport.FLAG_PUBLIC)
        assertEquals(1 shl 3, HiddenApiSupport.FLAG_OWN_CONTENT_ONLY)
        assertEquals(1 shl 6, HiddenApiSupport.FLAG_SUPPORTS_TOUCH)
        assertEquals(1 shl 8, HiddenApiSupport.FLAG_DESTROY_CONTENT_ON_REMOVAL)
        assertEquals(1 shl 10, HiddenApiSupport.FLAG_TRUSTED)
        assertEquals(1 shl 11, HiddenApiSupport.FLAG_OWN_DISPLAY_GROUP)
        assertEquals(1 shl 12, HiddenApiSupport.FLAG_ALWAYS_UNLOCKED)
        assertEquals(1 shl 14, HiddenApiSupport.FLAG_OWN_FOCUS)
        assertEquals(1 shl 16, HiddenApiSupport.FLAG_STEAL_TOP_FOCUS_DISABLED)
        assertEquals(0x149, baseFlags)
        assertEquals(0x1c00, trustedWithoutOwnFocusFlags)
        assertEquals(0x5c00, trustedWithOwnFocusFlags)
    }

    @Test
    fun `API 31 and 32 exclude all TRUSTED group flags and STEAL_TOP_FOCUS_DISABLED`() {
        for (sdkInt in listOf(31, 32)) {
            assertEquals(
                "sdk=$sdkInt ownFocus=true",
                baseFlags,
                HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = sdkInt, ownFocus = true),
            )
            assertEquals(
                "sdk=$sdkInt ownFocus=false",
                baseFlags,
                HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = sdkInt, ownFocus = false),
            )
        }
    }

    @Test
    fun `API 33 preserves existing flags without STEAL_TOP_FOCUS_DISABLED`() {
        assertEquals(
            baseFlags or trustedWithOwnFocusFlags,
            HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = 33, ownFocus = true),
        )
        assertEquals(
            baseFlags or trustedWithoutOwnFocusFlags,
            HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = 33, ownFocus = false),
        )
        assertEquals(
            0,
            HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = 33, ownFocus = true) and
                HiddenApiSupport.FLAG_STEAL_TOP_FOCUS_DISABLED,
        )
    }

    @Test
    fun `API 34 and 35 add STEAL_TOP_FOCUS_DISABLED when ownFocus is enabled`() {
        val expectedWithOwnFocus = baseFlags or trustedWithOwnFocusFlags or HiddenApiSupport.FLAG_STEAL_TOP_FOCUS_DISABLED
        val expectedWithoutOwnFocus = baseFlags or trustedWithoutOwnFocusFlags
        assertEquals(0x15d49, expectedWithOwnFocus)
        assertEquals(0x1d49, expectedWithoutOwnFocus)

        for (sdkInt in listOf(34, 35, 36)) {
            assertEquals(
                "sdk=$sdkInt ownFocus=true",
                expectedWithOwnFocus,
                HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = sdkInt, ownFocus = true),
            )
            assertEquals(
                "sdk=$sdkInt ownFocus=false",
                expectedWithoutOwnFocus,
                HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = sdkInt, ownFocus = false),
            )
        }
    }

    @Test
    fun `versions below API 31 keep existing behavior`() {
        for (sdkInt in listOf(0, 29, 30)) {
            assertEquals(
                "sdk=$sdkInt ownFocus=true",
                baseFlags or trustedWithOwnFocusFlags,
                HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = sdkInt, ownFocus = true),
            )
            assertEquals(
                "sdk=$sdkInt ownFocus=false",
                baseFlags or trustedWithoutOwnFocusFlags,
                HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = sdkInt, ownFocus = false),
            )
        }
    }

    @Test
    fun `computeVirtualDisplayFlags delegates sdkInt grading and resolver`() {
        val resolvedFields = mutableListOf<String>()
        val flags34 = HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true, sdkInt = 34) { field, fallback ->
            resolvedFields += field
            fallback
        }
        assertEquals(0x15d49, flags34)
        assertEquals(true, resolvedFields.contains("VIRTUAL_DISPLAY_FLAG_STEAL_TOP_FOCUS_DISABLED"))

        val resolved31 = mutableListOf<String>()
        val flags31 = HiddenApiSupport.computeVirtualDisplayFlags(ownFocus = true, sdkInt = 31) { field, fallback ->
            resolved31 += field
            fallback
        }
        assertEquals(0x149, flags31)
        assertEquals(false, resolved31.contains("VIRTUAL_DISPLAY_FLAG_TRUSTED"))
        assertEquals(false, resolved31.contains("VIRTUAL_DISPLAY_FLAG_OWN_DISPLAY_GROUP"))
        assertEquals(false, resolved31.contains("VIRTUAL_DISPLAY_FLAG_ALWAYS_UNLOCKED"))
        assertEquals(false, resolved31.contains("VIRTUAL_DISPLAY_FLAG_OWN_FOCUS"))
        assertEquals(false, resolved31.contains("VIRTUAL_DISPLAY_FLAG_STEAL_TOP_FOCUS_DISABLED"))
    }

    @Test
    fun `service core fallback strips STEAL_TOP_FOCUS_DISABLED together with OWN_FOCUS when ownFocus is false`() {
        val recordedSpecs = mutableListOf<Pair<Int, Int>>()
        val backend = object : VirtualDisplayBackend {
            override fun processUid(): Int = 2000
            override fun fakePackageName(): String = "com.android.shell"
            override fun createVirtualDisplay(
                name: String,
                width: Int,
                height: Int,
                densityDpi: Int,
                flags: Int,
            ): VirtualDisplayHandle = createVirtualDisplay(
                name,
                width,
                height,
                densityDpi,
                flags,
                HiddenApiSupport.DEFAULT_VIRTUAL_DISPLAY_IME_POLICY,
            )

            override fun createVirtualDisplay(
                name: String,
                width: Int,
                height: Int,
                densityDpi: Int,
                flags: Int,
                imePolicy: Int,
            ): VirtualDisplayHandle {
                recordedSpecs += flags to imePolicy
                return object : VirtualDisplayHandle {
                    override val displayId: Int = recordedSpecs.size + 1
                    override fun release() {}
                }
            }

            override fun displayExists(displayId: Int): Boolean = true
            override fun getDisplay0ForegroundPackage(): String? = null
            override fun getDisplayForegroundWindow(displayId: Int): HiddenApiSupport.DisplayForegroundWindow? = null
            override fun listDisplayTasks(displayId: Int): List<HiddenApiSupport.DisplayTaskRecord> = emptyList()
            override fun moveTaskToFront(taskId: Int, displayId: Int): Boolean = false
            override fun launchApp(packageName: String, activityName: String?, displayId: Int): Int = 0
            override fun injectMotionEvent(
                displayId: Int,
                action: Int,
                downTimeMs: Long,
                eventTimeMs: Long,
                x: Float,
                y: Float,
            ): Boolean = false

            override fun injectKeyEvent(
                displayId: Int,
                action: Int,
                downTimeMs: Long,
                eventTimeMs: Long,
                keyCode: Int,
            ): Boolean = false

            override fun queryAppOps(packageName: String?, hours: Int): String = "{}"
            override fun shutdown() {}
        }

        val core = MuseShizukuServiceCore(
            backend = backend,
            virtualDisplayFlagsProvider = {
                HiddenApiSupport.computeVirtualDisplayFlagsForSdk(sdkInt = 34, ownFocus = true)
            },
        )
        val reportDefault = core.createVirtualDisplayWithReportInternal("vd-34-on", 720, 1600, 320, ownFocus = true)
        val reportNoFocus = core.createVirtualDisplayWithReportInternal("vd-34-off", 720, 1600, 320, ownFocus = false)

        assertEquals(0x15d49, reportDefault.flags)
        assertEquals("0x15d49", reportDefault.flagsHex)
        assertEquals(0x1d49, reportNoFocus.flags)
        assertEquals("0x1d49", reportNoFocus.flagsHex)
        assertEquals(HiddenApiSupport.DISPLAY_IME_POLICY_LOCAL, recordedSpecs[0].second)
        assertEquals(HiddenApiSupport.DISPLAY_IME_POLICY_LOCAL, recordedSpecs[1].second)
    }
}
