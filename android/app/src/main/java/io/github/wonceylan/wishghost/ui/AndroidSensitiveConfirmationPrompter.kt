package io.github.wonceylan.wishghost.ui

import android.app.ActivityOptions
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.util.TypedValue
import android.view.Display
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationOutcome
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationPrompter
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationRequest
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Android 主屏本地敏感操作确认弹窗实现：
 * 1. 先检查主屏是否亮屏且未锁屏（PowerManager.isInteractive && !KeyguardManager.isKeyguardLocked）；
 *    若息屏或锁屏则立即返回 SCREEN_LOCKED_OR_OFF，绝不盲执行；
 * 2. 优先通过已绑定的 MuseAccessibilityService 使用 TYPE_ACCESSIBILITY_OVERLAY 在主屏弹出悬浮确认卡
 *    （无需 SYSTEM_ALERT_WINDOW 权限，且虚拟屏操作同样弹出在主屏）；
 * 3. 若无障碍服务不可用，降级启动非导出透明弹窗 SensitiveConfirmActivity（强制指定 Display.DEFAULT_DISPLAY）；
 * 4. 展示应用名、动作类型、目标按钮文案与 30 秒倒计时；用户点确认才放行，点拒绝或超时自动拒绝。
 */
class AndroidSensitiveConfirmationPrompter(
    private val contextProvider: () -> Context?,
) : SensitiveConfirmationPrompter {

    private val mainHandler = Handler(Looper.getMainLooper())

    override fun requestConfirmation(request: SensitiveConfirmationRequest): SensitiveConfirmationOutcome {
        val ctx = contextProvider() ?: return SensitiveConfirmationOutcome.UNAVAILABLE
        if (!isMainScreenReadyForPrompt(ctx)) {
            return SensitiveConfirmationOutcome.SCREEN_LOCKED_OR_OFF
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            // 禁止在主线程阻塞等待弹窗回调，防止死锁
            return SensitiveConfirmationOutcome.UNAVAILABLE
        }

        ExecutorRuntimeState.beginSensitiveConfirmation()
        return try {
            // 若要求二次口令输入（如 device.wipe），直接拉起主屏 Activity 弹窗以确保系统输入法稳定弹出
            if (request.requiredPassphrase.isNullOrBlank()) {
                val a11yService = ExecutorRuntimeState.currentAccessibilityService()
                if (a11yService != null) {
                    val overlayOutcome = showAccessibilityOverlayCard(a11yService, request)
                    if (overlayOutcome != null) {
                        return overlayOutcome
                    }
                }
            }

            showFallbackDialogActivity(ctx, request)
        } finally {
            ExecutorRuntimeState.endSensitiveConfirmation()
        }
    }

    private fun showAccessibilityOverlayCard(
        serviceContext: Context,
        request: SensitiveConfirmationRequest,
    ): SensitiveConfirmationOutcome? {
        val windowManager = serviceContext.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
            ?: return null

        val latch = CountDownLatch(1)
        val resultRef = AtomicReference(SensitiveConfirmationOutcome.TIMEOUT)
        val decided = AtomicBoolean(false)
        val addedRef = AtomicBoolean(false)
        val overlayViewRef = AtomicReference<View?>(null)
        val countdownRunnableRef = AtomicReference<Runnable?>(null)

        fun finishWith(outcome: SensitiveConfirmationOutcome) {
            if (!decided.compareAndSet(false, true)) return
            resultRef.set(outcome)
            countdownRunnableRef.getAndSet(null)?.let { mainHandler.removeCallbacks(it) }
            val viewToRemove = overlayViewRef.getAndSet(null)
            if (viewToRemove != null && addedRef.getAndSet(false)) {
                mainHandler.post {
                    runCatching { windowManager.removeViewImmediate(viewToRemove) }
                }
            }
            latch.countDown()
        }

        val attachLatch = CountDownLatch(1)
        mainHandler.post {
            try {
                val built = buildConfirmationCardView(
                    context = serviceContext,
                    request = request,
                    onApprove = { finishWith(SensitiveConfirmationOutcome.APPROVED) },
                    onDeny = { finishWith(SensitiveConfirmationOutcome.DENIED) },
                )
                val params = WindowManager.LayoutParams(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                    WindowManager.LayoutParams.FLAG_DIM_BEHIND or
                        WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    PixelFormat.TRANSLUCENT,
                ).apply {
                    gravity = Gravity.CENTER
                    dimAmount = 0.55f
                }
                windowManager.addView(built.rootView, params)
                overlayViewRef.set(built.rootView)
                addedRef.set(true)

                val totalSeconds = ((request.timeoutMs + 999L) / 1000L).coerceAtLeast(1L)
                var remainingSec = totalSeconds
                val tick = object : Runnable {
                    override fun run() {
                        if (decided.get()) return
                        built.countdownView.text = "${remainingSec} 秒后自动拒绝"
                        if (remainingSec <= 0L) {
                            finishWith(SensitiveConfirmationOutcome.TIMEOUT)
                        } else {
                            remainingSec -= 1L
                            mainHandler.postDelayed(this, 1000L)
                        }
                    }
                }
                countdownRunnableRef.set(tick)
                mainHandler.post(tick)
            } catch (_: Throwable) {
                addedRef.set(false)
            } finally {
                attachLatch.countDown()
            }
        }

        val attached = runCatching { attachLatch.await(2_000L, TimeUnit.MILLISECONDS) }.getOrDefault(false)
        if (!attached || !addedRef.get()) {
            val viewToRemove = overlayViewRef.getAndSet(null)
            if (viewToRemove != null) {
                mainHandler.post { runCatching { windowManager.removeViewImmediate(viewToRemove) } }
            }
            return null
        }

        val completed = try {
            latch.await(request.timeoutMs + 500L, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            finishWith(SensitiveConfirmationOutcome.DENIED)
            true
        }

        if (!completed) {
            finishWith(SensitiveConfirmationOutcome.TIMEOUT)
        }
        return resultRef.get()
    }

    private fun showFallbackDialogActivity(
        context: Context,
        request: SensitiveConfirmationRequest,
    ): SensitiveConfirmationOutcome {
        val token = UUID.randomUUID().toString()
        val session = PendingActivitySession(request = request)
        pendingSessions[token] = session

        val launched = runCatching {
            val intent = Intent(context.applicationContext, SensitiveConfirmActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION,
                )
                putExtra(SensitiveConfirmActivity.EXTRA_SESSION_TOKEN, token)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val options = ActivityOptions.makeBasic()
                    .setLaunchDisplayId(Display.DEFAULT_DISPLAY)
                    .toBundle()
                context.applicationContext.startActivity(intent, options)
            } else {
                context.applicationContext.startActivity(intent)
            }
            true
        }.getOrDefault(false)

        if (!launched) {
            pendingSessions.remove(token)
            return SensitiveConfirmationOutcome.UNAVAILABLE
        }

        val completed = try {
            session.latch.await(request.timeoutMs + 500L, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            session.complete(SensitiveConfirmationOutcome.DENIED)
            true
        } finally {
            pendingSessions.remove(token)
        }

        if (!completed) {
            session.complete(SensitiveConfirmationOutcome.TIMEOUT)
        }
        return session.outcome.get()
    }

    internal data class BuiltCardViews(
        val rootView: View,
        val countdownView: TextView,
    )

    internal class PendingActivitySession(
        val request: SensitiveConfirmationRequest,
    ) {
        val latch = CountDownLatch(1)
        val outcome = AtomicReference(SensitiveConfirmationOutcome.TIMEOUT)
        private val decided = AtomicBoolean(false)

        fun complete(result: SensitiveConfirmationOutcome) {
            if (decided.compareAndSet(false, true)) {
                outcome.set(result)
                latch.countDown()
            }
        }
    }

    companion object {
        internal val pendingSessions = ConcurrentHashMap<String, PendingActivitySession>()

        fun isMainScreenReadyForPrompt(context: Context): Boolean {
            val powerManager = context.applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val keyguardManager = context.applicationContext.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            val interactive = powerManager?.isInteractive ?: false
            val locked = keyguardManager?.isKeyguardLocked ?: true
            return interactive && !locked
        }

        fun resolveAppLabel(context: Context?, packageName: String?): String {
            val pkg = packageName?.trim().orEmpty()
            if (pkg.isEmpty()) return "未知应用"
            val pm = context?.applicationContext?.packageManager ?: return pkg
            return runCatching {
                val appInfo = pm.getApplicationInfo(pkg, 0)
                pm.getApplicationLabel(appInfo)?.toString()?.trim()?.takeIf { it.isNotEmpty() } ?: pkg
            }.getOrDefault(pkg)
        }

        internal fun buildConfirmationCardView(
            context: Context,
            request: SensitiveConfirmationRequest,
            onApprove: () -> Unit,
            onDeny: () -> Unit,
        ): BuiltCardViews {
            fun dp(v: Int): Int = TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP,
                v.toFloat(),
                context.resources.displayMetrics,
            ).toInt()

            val backdrop = FrameLayout(context).apply {
                setBackgroundColor(Color.parseColor("#7A0F172A"))
                isClickable = true
                isFocusable = true
            }

            val card = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                background = GradientDrawable().apply {
                    setColor(Color.WHITE)
                    cornerRadius = dp(20).toFloat()
                    setStroke(dp(1), Color.parseColor("#E5E9F0"))
                }
                val p = dp(20)
                setPadding(p, p, p, p)
                elevation = dp(16).toFloat()
            }

            val badgeView = TextView(context).apply {
                text = "安全护栏 · 本地人工确认"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#B45309"))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#FFFBEB"))
                    cornerRadius = dp(20).toFloat()
                    setStroke(dp(1), Color.parseColor("#FDE68A"))
                }
                setPadding(dp(10), dp(4), dp(10), dp(4))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    bottomMargin = dp(8)
                }
            }

            val titleView = TextView(context).apply {
                text = "敏感操作本地确认"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 18.5f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#0F172A"))
            }

            val subtitleView = TextView(context).apply {
                text = "远端任务请求执行命中敏感词的操作，请核对详情后决定是否放行："
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setTextColor(Color.parseColor("#475569"))
                setPadding(0, dp(4), 0, dp(12))
            }

            val displayDesc = if (request.displayId > 0) {
                "${request.action}（虚拟屏 #${request.displayId}）"
            } else {
                "${request.action}（主屏）"
            }

            val detailsBox = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#F8FAFC"))
                    cornerRadius = dp(12).toFloat()
                    setStroke(dp(1), Color.parseColor("#E2E8F0"))
                }
                val p = dp(12)
                setPadding(p, p, p, p)
            }

            fun infoLine(label: String, value: String): TextView = TextView(context).apply {
                text = "$label：$value"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                setTextColor(Color.parseColor("#0F172A"))
                setPadding(0, dp(2), 0, dp(2))
            }

            detailsBox.addView(infoLine("应用", request.appName))
            if (!request.packageName.isNullOrBlank()) {
                detailsBox.addView(infoLine("包名", request.packageName))
            }
            detailsBox.addView(infoLine("动作", displayDesc))
            detailsBox.addView(infoLine("敏感类别", request.category.displayNameZh))
            detailsBox.addView(infoLine("按钮文案", request.buttonLabel))
            if (!request.detail.isNullOrBlank()) {
                detailsBox.addView(infoLine("详情/来源", request.detail))
            }
            detailsBox.addView(
                TextView(context).apply {
                    text = if (!request.requiredPassphrase.isNullOrBlank()) {
                        "安全提示：此为高危不可逆操作，必须核对并手工输入下方二次确认口令方可放行（绝不支持免弹或会话授权）。"
                    } else {
                        "提示：确认后 30 分钟内同应用同类「${request.category.displayNameZh}」动作免重复弹窗（虚拟屏销毁或过期后重新确认；高风险显式动作强制逐次确认）。"
                    }
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                    setTextColor(Color.parseColor("#64748B"))
                    setPadding(0, dp(6), 0, 0)
                },
            )

            val requiredPhrase = request.requiredPassphrase?.trim()?.takeIf { it.isNotEmpty() }
            var passphraseInput: EditText? = null
            var passphraseErrorView: TextView? = null
            if (requiredPhrase != null) {
                detailsBox.addView(
                    TextView(context).apply {
                        text = "二次确认口令：$requiredPhrase"
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                        setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                        setTextColor(Color.parseColor("#B91C1C"))
                        setPadding(0, dp(8), 0, dp(4))
                    },
                )
                val input = EditText(context).apply {
                    hint = "请手工输入上方口令：$requiredPhrase"
                    setSingleLine(true)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    typeface = Typeface.MONOSPACE
                    setTextColor(Color.parseColor("#0F172A"))
                    background = GradientDrawable().apply {
                        setColor(Color.WHITE)
                        cornerRadius = dp(8).toFloat()
                        setStroke(dp(1), Color.parseColor("#FCA5A5"))
                    }
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                }
                val errView = TextView(context).apply {
                    text = ""
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                    setTextColor(Color.parseColor("#B91C1C"))
                    visibility = View.GONE
                    setPadding(0, dp(4), 0, 0)
                }
                passphraseInput = input
                passphraseErrorView = errView
                detailsBox.addView(input)
                detailsBox.addView(errView)
            }

            val countdownView = TextView(context).apply {
                val secs = ((request.timeoutMs + 999L) / 1000L).coerceAtLeast(1L)
                text = "$secs 秒后自动拒绝"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#B91C1C"))
                setPadding(0, dp(10), 0, dp(14))
            }

            val btnRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.END
            }

            val denyBtn = Button(context).apply {
                text = "拒绝"
                isAllCaps = false
                gravity = Gravity.CENTER
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#B91C1C"))
                stateListAnimator = null
                minHeight = dp(44)
                minimumHeight = dp(44)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#FEF2F2"))
                    cornerRadius = dp(10).toFloat()
                    setStroke(dp(1), Color.parseColor("#FECACA"))
                }
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(10)
                }
                setOnClickListener { onDeny() }
            }

            val approveBtn = Button(context).apply {
                text = "确认执行"
                isAllCaps = false
                gravity = Gravity.CENTER
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.WHITE)
                stateListAnimator = null
                minHeight = dp(44)
                minimumHeight = dp(44)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#2563EB"))
                    cornerRadius = dp(10).toFloat()
                }
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener {
                    if (requiredPhrase != null) {
                        val typed = passphraseInput?.text?.toString()?.trim().orEmpty()
                        if (typed != requiredPhrase) {
                            passphraseErrorView?.apply {
                                text = "二次确认口令不匹配，请准确输入：$requiredPhrase"
                                visibility = View.VISIBLE
                            }
                            return@setOnClickListener
                        }
                    }
                    onApprove()
                }
            }

            btnRow.addView(denyBtn)
            btnRow.addView(approveBtn)

            card.addView(badgeView)
            card.addView(titleView)
            card.addView(subtitleView)
            card.addView(detailsBox)
            card.addView(countdownView)
            card.addView(btnRow)

            val cardParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER,
            ).apply {
                val margin = dp(24)
                setMargins(margin, margin, margin, margin)
            }
            backdrop.addView(card, cardParams)

            return BuiltCardViews(rootView = backdrop, countdownView = countdownView)
        }
    }
}
