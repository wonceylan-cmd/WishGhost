package io.github.wonceylan.wishghost.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ActionPolicyTest {

    @Test
    fun `allows phase 1 read-only whitelist actions`() {
        val allowed = listOf(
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
        allowed.forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = true, isPaused = false)
            assertTrue("Expected AllowReadOnly for $action", decision is PolicyDecision.AllowReadOnly)
            assertFalse(decision.localRequiresApproval)
        }
    }

    @Test
    fun `allows phase 2 operation whitelist actions regardless of remote flag`() {
        val allowedOperations = listOf(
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
        allowedOperations.forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = true, isPaused = false)
            assertTrue("Expected AllowOperation for $action", decision is PolicyDecision.AllowOperation)
            assertFalse("Expected localRequiresApproval=false for $action", decision.localRequiresApproval)
        }
    }

    @Test
    fun `allows phase 3 virtual display whitelist actions regardless of remote flag`() {
        val allowedVirtualDisplay = listOf(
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
        allowedVirtualDisplay.forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = true, isPaused = false)
            assertTrue("Expected AllowVirtualDisplay for $action", decision is PolicyDecision.AllowVirtualDisplay)
            assertFalse("Expected localRequiresApproval=false for $action", decision.localRequiresApproval)
        }
    }

    @Test
    fun `allows phase 3 self update action update_install regardless of remote flag`() {
        val decision = ActionPolicy.evaluate(
            action = "update.install",
            remoteRequiresApproval = true,
            isPaused = false,
        )
        assertTrue("Expected AllowSelfUpdate for update.install", decision is PolicyDecision.AllowSelfUpdate)
        assertFalse("Expected localRequiresApproval=false for update.install", decision.localRequiresApproval)
    }

    @Test
    fun `allows phase 3 token_rotate action regardless of remote flag`() {
        val decision = ActionPolicy.evaluate(
            action = "token.rotate",
            remoteRequiresApproval = true,
            isPaused = false,
        )
        assertTrue("Expected AllowTokenRotate for token.rotate", decision is PolicyDecision.AllowTokenRotate)
        assertFalse("Expected localRequiresApproval=false for token.rotate", decision.localRequiresApproval)
    }

    @Test
    fun `allows guarded program actions regardless of remote flag`() {
        listOf("program.save", "program.list", "program.run", "program.delete", "program.trigger").forEach { action ->
            val decision = ActionPolicy.evaluate(
                action = action,
                remoteRequiresApproval = true,
                isPaused = false,
            )
            assertTrue("Expected AllowProgram for $action", decision is PolicyDecision.AllowProgram)
            assertFalse("Expected localRequiresApproval=false for $action", decision.localRequiresApproval)
        }
    }

    @Test
    fun `allows dhizuku app management actions regardless of remote flag`() {
        listOf("app.freeze", "app.unfreeze", "app.hide", "app.unhide").forEach { action ->
            val decision = ActionPolicy.evaluate(
                action = action,
                remoteRequiresApproval = true,
                isPaused = false,
            )
            assertTrue("Expected AllowDhizukuAppControl for $action", decision is PolicyDecision.AllowDhizukuAppControl)
            assertFalse("Expected localRequiresApproval=false for $action", decision.localRequiresApproval)
        }
    }

    @Test
    fun `allows batch2 file transfer and app lifecycle actions regardless of remote flag`() {
        listOf("file.list", "file.read", "file.write", "file.delete").forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = true, isPaused = false)
            assertTrue("Expected AllowFileTransfer for $action", decision is PolicyDecision.AllowFileTransfer)
            assertFalse("Expected localRequiresApproval=false for $action", decision.localRequiresApproval)
        }
        listOf("app.force_stop", "app.install", "app.uninstall", "app.clear_cache").forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = true, isPaused = false)
            assertTrue("Expected AllowAppLifecycle for $action", decision is PolicyDecision.AllowAppLifecycle)
            assertFalse("Expected localRequiresApproval=false for $action", decision.localRequiresApproval)
        }
        listOf("notifications.act", "settings.set", "appops.set", "app.permission_set").forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = true, isPaused = false)
            assertTrue("Expected AllowSystemControl for $action", decision is PolicyDecision.AllowSystemControl)
            assertFalse("Expected localRequiresApproval=false for $action", decision.localRequiresApproval)
        }
        listOf(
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
        ).forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
            assertTrue("Expected AllowHighRisk for $action", decision is PolicyDecision.AllowHighRisk)
            assertTrue("Expected localRequiresApproval=true for $action", decision.localRequiresApproval)
        }
    }

    @Test
    fun `rejects unknown or unapproved actions with ERR_UNSUPPORTED_ACTION regardless of remote flag`() {
        val unsupported = listOf(
            "message.send",
            "settings.modify",
            "display.unknown",
            "custom.unknown",
            "high_risk.toggle",
            "device.wipe_arm",
            "wipe.arm",
            "control.high_risk_switch",
        )
        unsupported.forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
            assertTrue("Expected Reject for $action", decision is PolicyDecision.Reject)
            val reject = decision as PolicyDecision.Reject
            assertEquals(ErrorCodes.ERR_UNSUPPORTED_ACTION, reject.errorCode)
            assertTrue("Local policy must force approval flag", reject.localRequiresApproval)
        }
    }

    @Test
    fun `degrades unimplemented appops and shizuku actions to ERR_SHIZUKU_INACTIVE`() {
        listOf("appops.reset", "shizuku.status", "shizuku.exec").forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, remoteRequiresApproval = false, isPaused = false)
            assertTrue(decision is PolicyDecision.Reject)
            val reject = decision as PolicyDecision.Reject
            assertEquals(ErrorCodes.ERR_SHIZUKU_INACTIVE, reject.errorCode)
            assertTrue(reject.localRequiresApproval)
        }
    }

    @Test
    fun `pause switch preempts read-only and operation actions`() {
        listOf("device.status", "ui.capture", "appops.query", "battery.stats", "privacy.audit_report", "ui.tap", "ui.global_action", "media.control", "device.torch", "device.vibrate", "device.tts", "app.launch", "app.freeze", "app.unfreeze", "app.hide", "app.unhide", "display.create", "display.tasks", "display.switch", "display.long_press", "display.input", "display.tree", "update.install", "token.rotate", "program.save", "program.list", "program.run", "program.delete", "program.trigger").forEach { action ->
            val decision = ActionPolicy.evaluate(action = action, isPaused = true)
            assertTrue("Expected Reject when paused for $action", decision is PolicyDecision.Reject)
            assertEquals(ErrorCodes.ERR_EXECUTOR_PAUSED, (decision as PolicyDecision.Reject).errorCode)
        }
    }

    @Test
    fun `rejects blank or malformed action names with ERR_INVALID_PARAMS`() {
        listOf("", "   ", "UI.TREE", "bad action", "singleword").forEach { invalid ->
            val decision = ActionPolicy.evaluate(action = invalid)
            assertTrue(decision is PolicyDecision.Reject)
            assertEquals(ErrorCodes.ERR_INVALID_PARAMS, (decision as PolicyDecision.Reject).errorCode)
        }
    }

    @Test
    fun `requiresUiAccessibility grants ACTIVE_FULL only to UI and virtual display actions`() {
        val pureQueriesAndNonUi = listOf(
            "device.status",
            "apps.list",
            "app.foreground",
            "appops.query",
            "battery.stats",
            "privacy.audit_report",
            "program.save",
            "program.list",
            "program.delete",
            "program.trigger",
            "update.install",
            "token.rotate",
            "handoff.resume",
            "app.freeze",
            "app.unfreeze",
            "app.hide",
            "app.unhide",
            "app.force_stop",
            "app.install",
            "app.uninstall",
            "app.clear_cache",
            "file.list",
            "file.read",
            "file.write",
            "file.delete",
            "media.control",
            "device.torch",
            "device.vibrate",
            "device.tts",
            "notifications.list",
            "notifications.act",
            "settings.get",
            "settings.set",
            "appops.set",
            "app.permission_set",
            "device.storage",
            "apps.usage",
            "device.processes",
            "device.wifi",
            "device.location",
            "shell.readonly",
            "unknown.action",
        )
        pureQueriesAndNonUi.forEach { action ->
            assertFalse("Expected non-UI action not to require ACTIVE_FULL: $action", ActionPolicy.requiresUiAccessibility(action))
        }

        val uiAndDisplayActions = listOf(
            "ui.tree",
            "ui.capture",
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
            "program.run",
        )
        uiAndDisplayActions.forEach { action ->
            assertTrue("Expected UI action to require ACTIVE_FULL: $action", ActionPolicy.requiresUiAccessibility(action))
        }
    }

    @Test
    fun `requiresMainScreenForegroundGuard covers main-screen UI actions and excludes display, wake, and query actions`() {
        val guardedMainScreenActions = listOf(
            "ui.tree",
            "ui.capture",
            "ui.tap",
            "ui.tap_text_ocr",
            "ui.long_press",
            "ui.swipe",
            "ui.input",
            "ui.back",
            "ui.home",
            "ui.global_action",
            "app.launch",
        )
        guardedMainScreenActions.forEach { action ->
            assertTrue(
                "Expected main-screen action to require live foreground guard: $action",
                ActionPolicy.requiresMainScreenForegroundGuard(action),
            )
        }

        val exemptActions = listOf(
            "device.status",
            "apps.list",
            "app.foreground",
            "appops.query",
            "battery.stats",
            "privacy.audit_report",
            "device.wake",
            "media.control",
            "device.torch",
            "device.vibrate",
            "device.tts",
            "display.create",
            "display.destroy",
            "display.tap",
            "display.tree",
            "program.save",
            "program.list",
            "program.run",
            "program.delete",
            "update.install",
            "token.rotate",
            "handoff.resume",
            "app.freeze",
            "notifications.list",
            "notifications.act",
            "settings.get",
            "settings.set",
            "appops.set",
            "app.permission_set",
            "device.storage",
            "apps.usage",
            "device.processes",
            "device.wifi",
            "device.location",
            "shell.readonly",
            "unknown.action",
        )
        exemptActions.forEach { action ->
            assertFalse(
                "Expected action not to be blocked by main-screen foreground guard: $action",
                ActionPolicy.requiresMainScreenForegroundGuard(action),
            )
        }
    }
}
