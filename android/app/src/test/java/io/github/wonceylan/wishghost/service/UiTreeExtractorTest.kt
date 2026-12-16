package io.github.wonceylan.wishghost.service

import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.SecurityBlacklist
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UiTreeExtractorTest {

    private class FakeNode(
        override val packageName: String? = "com.example.demo",
        override val className: String? = "android.widget.TextView",
        override val viewIdResourceName: String? = null,
        override val text: String? = null,
        override val contentDescription: String? = null,
        override val hintText: String? = null,
        override val bounds: UiBounds = UiBounds(0, 0, 100, 50),
        override val isClickable: Boolean = false,
        override val isEditable: Boolean = false,
        override val isPassword: Boolean = false,
        private val children: List<FakeNode> = emptyList(),
    ) : AccessibleNodeLike {
        override val childCount: Int get() = children.size
        override fun childAt(index: Int): AccessibleNodeLike? = children.getOrNull(index)
    }

    @Test
    fun `blocks blacklisted window before extracting nodes`() {
        val root = FakeNode(packageName = "com.icbc", text = "账户余额 99999")
        val result = UiTreeExtractor.extract(
            root = root,
            packageName = "com.icbc",
            activityClassName = "MainActivity",
        )
        assertTrue(result is UiTreeCaptureResult.Blocked)
        assertEquals(ErrorCodes.ERR_BLACKLISTED_PACKAGE, (result as UiTreeCaptureResult.Blocked).errorCode)
    }

    @Test
    fun `enforces 800 node cap and redacts sensitive fields during extraction`() {
        val children = (1..850).map { idx ->
            when (idx) {
                1 -> FakeNode(text = "secretPass", isPassword = true)
                2 -> FakeNode(text = "短信验证码：123456")
                else -> FakeNode(text = "item-$idx", isClickable = idx % 2 == 0)
            }
        }
        val root = FakeNode(className = "android.widget.FrameLayout", children = children)
        val result = UiTreeExtractor.extract(
            root = root,
            packageName = "com.example.demo",
            activityClassName = "DemoActivity",
        )
        assertTrue(result is UiTreeCaptureResult.Success)
        val payload = (result as UiTreeCaptureResult.Success).payload
        assertEquals(800, payload.nodeCount)
        assertTrue(payload.truncated)
        assertEquals(2, payload.redactedCount)
        assertEquals("[REDACTED]", payload.nodes[1].text)
        assertEquals("短信验证码：[REDACTED]", payload.nodes[2].text)
    }

    @Test
    fun `skips embedded blacklisted child subtrees`() {
        val embedded = FakeNode(packageName = SecurityBlacklist.SELF_PACKAGE, text = "local_token_leak")
        val normal = FakeNode(text = "hello")
        val root = FakeNode(children = listOf(embedded, normal))
        val result = UiTreeExtractor.extract(
            root = root,
            packageName = "com.example.demo",
            activityClassName = "DemoActivity",
        )
        assertTrue(result is UiTreeCaptureResult.Success)
        val payload = (result as UiTreeCaptureResult.Success).payload
        assertEquals(2, payload.nodeCount) // root + normal only
        assertTrue(payload.nodes.none { it.text == "local_token_leak" })
    }
}
