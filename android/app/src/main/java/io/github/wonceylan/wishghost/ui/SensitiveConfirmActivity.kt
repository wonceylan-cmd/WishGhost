package io.github.wonceylan.wishghost.ui

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import androidx.activity.ComponentActivity
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome

/**
 * 敏感操作本地确认弹窗降级 Activity（非导出，仅当无障碍悬浮窗不可用时作为主屏兜底弹窗）。
 */
class SensitiveConfirmActivity : ComponentActivity() {

    private val handler = Handler(Looper.getMainLooper())
    private var session: AndroidSensitiveConfirmationPrompter.PendingActivitySession? = null
    private var countdownRunnable: Runnable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val token = intent?.getStringExtra(EXTRA_SESSION_TOKEN)
        val currentSession = token?.let { AndroidSensitiveConfirmationPrompter.pendingSessions[it] }
        if (currentSession == null) {
            finish()
            return
        }
        session = currentSession

        val built = AndroidSensitiveConfirmationPrompter.buildConfirmationCardView(
            context = this,
            request = currentSession.request,
            onApprove = { finishWith(SensitiveConfirmationOutcome.APPROVED) },
            onDeny = { finishWith(SensitiveConfirmationOutcome.DENIED) },
        )
        setContentView(built.rootView)

        var remainingSec = ((currentSession.request.timeoutMs + 999L) / 1000L).coerceAtLeast(1L)
        val tick = object : Runnable {
            override fun run() {
                built.countdownView.text = "$remainingSec 秒后自动拒绝"
                if (remainingSec <= 0L) {
                    finishWith(SensitiveConfirmationOutcome.TIMEOUT)
                } else {
                    remainingSec -= 1L
                    handler.postDelayed(this, 1000L)
                }
            }
        }
        countdownRunnable = tick
        handler.post(tick)
    }

    override fun onDestroy() {
        countdownRunnable?.let { handler.removeCallbacks(it) }
        countdownRunnable = null
        session?.complete(SensitiveConfirmationOutcome.DENIED)
        super.onDestroy()
    }

    private fun finishWith(outcome: SensitiveConfirmationOutcome) {
        countdownRunnable?.let { handler.removeCallbacks(it) }
        countdownRunnable = null
        session?.complete(outcome)
        finish()
    }

    companion object {
        const val EXTRA_SESSION_TOKEN = "muse_confirm_session_token"
    }
}
