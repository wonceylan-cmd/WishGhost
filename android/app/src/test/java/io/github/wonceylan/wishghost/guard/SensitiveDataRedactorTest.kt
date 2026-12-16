package io.github.wonceylan.wishghost.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SensitiveDataRedactorTest {

    @Test
    fun `password flag forces full redaction`() {
        val result = SensitiveDataRedactor.redactNodeText(
            value = "MySecretP@ss123",
            isPassword = true,
        )
        assertEquals(SensitiveDataRedactor.REDACTED_PLACEHOLDER, result.text)
        assertEquals(1, result.redactedCount)
    }

    @Test
    fun `password viewId or hint forces full redaction even when isPassword is false`() {
        val byViewId = SensitiveDataRedactor.redactNodeText(
            value = "889900",
            isPassword = false,
            viewIdResourceName = "com.example:id/et_pay_password",
        )
        assertEquals("[REDACTED]", byViewId.text)
        assertEquals(1, byViewId.redactedCount)

        val byHint = SensitiveDataRedactor.redactNodeText(
            value = "123456",
            isPassword = false,
            hintText = "请输入短信验证码",
        )
        assertEquals("[REDACTED]", byHint.text)
        assertEquals(1, byHint.redactedCount)
    }

    @Test
    fun `redacts Chinese and English verification codes while keeping context`() {
        val zh = SensitiveDataRedactor.redactText("【某平台】您的登录验证码：482910，5分钟内有效")
        assertEquals("【某平台】您的登录验证码：[REDACTED]，5分钟内有效", zh.text)
        assertEquals(1, zh.redactedCount)

        val zhBefore = SensitiveDataRedactor.redactText("654321 是您的动态验证码")
        assertEquals("[REDACTED] 是您的动态验证码", zhBefore.text)
        assertEquals(1, zhBefore.redactedCount)

        val en = SensitiveDataRedactor.redactText("Your verification code is 901284. Do not share.")
        assertEquals("Your verification code is [REDACTED]. Do not share.", en.text)
        assertEquals(1, en.redactedCount)
    }

    @Test
    fun `redacts standalone editable digits and bank cards and bearer tokens`() {
        val editableOtp = SensitiveDataRedactor.redactNodeText(
            value = "739201",
            isEditable = true,
        )
        assertEquals("[REDACTED]", editableOtp.text)
        assertEquals(1, editableOtp.redactedCount)

        val card = SensitiveDataRedactor.redactText("付款卡号 6222 0210 0112 3456 789")
        assertFalse(card.text!!.contains("6222"))
        assertTrue(card.text!!.contains("[REDACTED]"))
        assertEquals(1, card.redactedCount)

        val bearer = SensitiveDataRedactor.redactText("Authorization: Bearer abcdef1234567890_secret")
        assertEquals("Authorization: [REDACTED]", bearer.text)
        assertEquals(1, bearer.redactedCount)
    }

    @Test
    fun `keeps normal non-sensitive UI labels untouched`() {
        val normal = SensitiveDataRedactor.redactNodeText(
            value = "今日天气 23°C，多云转晴",
            isPassword = false,
            isEditable = false,
        )
        assertEquals("今日天气 23°C，多云转晴", normal.text)
        assertEquals(0, normal.redactedCount)
    }
}
