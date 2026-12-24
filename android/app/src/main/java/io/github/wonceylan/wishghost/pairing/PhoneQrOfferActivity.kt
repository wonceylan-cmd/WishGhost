package io.github.wonceylan.wishghost.pairing

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import io.github.wonceylan.wishghost.crypto.AndroidKeystorePhoneKeyProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 手机公钥配对码（WG1P）展示页：
 * - 生成并展示携带一次性 16 字节会话随机数与压缩 P-256 公钥的 WG1P 二维码图片；
 * - 展示手机 12 位公钥指纹供大脑端核对（双端指纹人工确认）；
 * - 绝不申请相机权限、绝不把任何私钥或敏感令牌写入二维码。
 */
class PhoneQrOfferActivity : ComponentActivity() {

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private lateinit var phoneKeys: AndroidKeystorePhoneKeyProvider
    private lateinit var sessionStore: SharedPrefsPairingSessionStore

    private lateinit var qrImageView: ImageView
    private lateinit var qrStatusView: TextView
    private lateinit var fingerprintInfoView: TextView
    private lateinit var sessionMetaView: TextView

    private var currentOffer: PhoneQrOffer? = null
    private var currentBitmap: Bitmap? = null

    private val scanReturnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        when (result.resultCode) {
            PairingFlowContract.RESULT_PAIRED -> {
                setResult(PairingFlowContract.RESULT_PAIRED, result.data)
                finish()
            }
            PairingFlowContract.RESULT_OPEN_LEGACY_JSON -> {
                setResult(PairingFlowContract.RESULT_OPEN_LEGACY_JSON)
                finish()
            }
            else -> {
                // 若扫码页在已用/异常后轮换了会话随机数，返回时同步刷新展示
                renderOfferAsync(rotateSession = false)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        phoneKeys = AndroidKeystorePhoneKeyProvider(this)
        sessionStore = SharedPrefsPairingSessionStore(this)

        setContentView(buildContentView())
        renderOfferAsync(rotateSession = false)
    }

    override fun onDestroy() {
        uiScope.cancel()
        currentBitmap?.let { bmp ->
            if (!bmp.isRecycled) bmp.recycle()
        }
        currentBitmap = null
        super.onDestroy()
    }

    private fun buildContentView(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(PairingUiStyle.BG_CANVAS)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT,
            )
        }

        // 顶部返回栏
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(PairingUiStyle.BG_SURFACE)
            setPadding(
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 12),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 10),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 12),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 10),
            )
        }
        val backBtn = TextView(this).apply {
            text = "‹ 返回"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(PairingUiStyle.BRAND_DARK)
            setPadding(
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 6),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 6),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 12),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 6),
            )
            setOnClickListener { finish() }
        }
        val titleView = TextView(this).apply {
            text = "步骤 1/2 · 手机公钥二维码"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(PairingUiStyle.TEXT_PRIMARY)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        topBar.addView(backBtn)
        topBar.addView(titleView)

        val divider = View(this).apply {
            setBackgroundColor(PairingUiStyle.BORDER_HAIRLINE)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 1),
            )
        }

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }

        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = PairingUiStyle.dp(this@PhoneQrOfferActivity, 16)
            setPadding(pad, pad, pad, PairingUiStyle.dp(this@PhoneQrOfferActivity, 28))
        }

        // 二维码展示主卡片
        val qrCard = PairingUiStyle.createCard(
            context = this,
            title = "手机公钥配对码（WG1P）",
        )
        qrCard.addView(
            TextView(this).apply {
                text = "请截图发给大脑端，或直接由大脑端识别此二维码。二维码仅包含手机公钥与一次性会话随机数，绝不含任何私钥。"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTextColor(PairingUiStyle.TEXT_MUTED)
                setPadding(0, 0, 0, PairingUiStyle.dp(this@PhoneQrOfferActivity, 12))
            },
        )

        val qrFrame = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            background = PairingUiStyle.pillDrawable(
                this@PhoneQrOfferActivity,
                Color.WHITE,
                PairingUiStyle.BORDER_HAIRLINE,
                14,
            )
            val p = PairingUiStyle.dp(this@PhoneQrOfferActivity, 14)
            setPadding(p, p, p, p)
        }

        val qrPx = PairingUiStyle.dp(this, 248)
        qrImageView = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = "WishGhost 手机公钥配对二维码"
            setBackgroundColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(qrPx, qrPx)
        }
        qrStatusView = TextView(this).apply {
            text = "正在生成本机公钥二维码..."
            gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(PairingUiStyle.TEXT_MUTED)
            setPadding(0, PairingUiStyle.dp(this@PhoneQrOfferActivity, 8), 0, 0)
        }
        qrFrame.addView(qrImageView)
        qrFrame.addView(qrStatusView)
        qrCard.addView(qrFrame)

        fingerprintInfoView = TextView(this).apply {
            text = "本机公钥指纹：加载中..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            typeface = Typeface.MONOSPACE
            setTextColor(PairingUiStyle.BRAND_DARK)
            background = PairingUiStyle.pillDrawable(
                this@PhoneQrOfferActivity,
                PairingUiStyle.BRAND_SOFT,
                PairingUiStyle.BRAND_BORDER,
                10,
            )
            val p = PairingUiStyle.dp(this@PhoneQrOfferActivity, 10)
            setPadding(p, p, p, p)
            setTextIsSelectable(true)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = PairingUiStyle.dp(this@PhoneQrOfferActivity, 12)
            }
        }
        sessionMetaView = TextView(this).apply {
            text = "会话信息：加载中..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(PairingUiStyle.TEXT_BODY)
            setPadding(
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 2),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 8),
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 2),
                0,
            )
        }
        qrCard.addView(fingerprintInfoView)
        qrCard.addView(sessionMetaView)

        val nextScanBtn = PairingUiStyle.createPrimaryButton(this, "下一步：扫描大脑回程码 (WG1R)") {
            scanReturnLauncher.launch(Intent(this, PairingQrScanActivity::class.java))
        }.apply {
            (layoutParams as LinearLayout.LayoutParams).topMargin =
                PairingUiStyle.dp(this@PhoneQrOfferActivity, 14)
        }

        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, PairingUiStyle.dp(this@PhoneQrOfferActivity, 2), 0, 0)
        }
        val refreshBtn = PairingUiStyle.createSecondaryButton(this, "刷新会话码") {
            renderOfferAsync(rotateSession = true)
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                topMargin = PairingUiStyle.dp(this@PhoneQrOfferActivity, 8)
                marginEnd = PairingUiStyle.dp(this@PhoneQrOfferActivity, 8)
            }
        }
        val copyTextBtn = PairingUiStyle.createSecondaryButton(this, "复制 WG1P 文本") {
            val offer = currentOffer
            if (offer == null) {
                Toast.makeText(this, "二维码尚未就绪，请稍候", Toast.LENGTH_SHORT).show()
            } else {
                PairingUiStyle.copyToClipboard(
                    context = this,
                    label = "wishghost_phone_qr_wg1p",
                    text = offer.qrText,
                    toastMsg = "已复制手机公钥配对码（WG1P，不含私钥）",
                )
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                topMargin = PairingUiStyle.dp(this@PhoneQrOfferActivity, 8)
            }
        }
        actionRow.addView(refreshBtn)
        actionRow.addView(copyTextBtn)

        qrCard.addView(nextScanBtn)
        qrCard.addView(actionRow)
        body.addView(qrCard)

        // 双端安全说明与旧 JSON 兜底入口
        val tipCard = PairingUiStyle.createCard(
            context = this,
            title = "大脑端操作说明与兜底入口",
        )
        tipCard.addView(
            TextView(this).apply {
                text = "1. 大脑端运行 brain-client qr-issue 识别此二维码，并核对上方「手机签名指纹」一致。\n" +
                    "2. 大脑端签发加密回程码（WG1R，默认 5 分钟内有效）后，点击上方「扫描大脑回程码」。\n" +
                    "3. 如刷新了会话码，旧回程码将自动失效，需重新发图给大脑端。"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTextColor(PairingUiStyle.TEXT_BODY)
            },
        )
        val legacyBtn = PairingUiStyle.createSecondaryButton(this, "改用旧 JSON 手动导入（兜底）") {
            setResult(PairingFlowContract.RESULT_OPEN_LEGACY_JSON)
            finish()
        }
        tipCard.addView(legacyBtn)
        body.addView(tipCard)

        scroll.addView(body)
        root.addView(topBar)
        root.addView(divider)
        root.addView(scroll)

        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val sysBars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(sysBars.left, sysBars.top, sysBars.right, sysBars.bottom)
            insets
        }
        return root
    }

    private fun renderOfferAsync(rotateSession: Boolean) {
        qrStatusView.text = if (rotateSession) "正在轮换会话随机数并重新生成..." else "正在读取 Keystore 并生成二维码..."
        uiScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val nonce = if (rotateSession) {
                        sessionStore.rotateSessionNonce()
                    } else {
                        sessionStore.getOrCreateActiveSessionNonce()
                    }
                    val signB64 = phoneKeys.getSignPublicKeySpkiBase64()
                    val ecdhB64 = phoneKeys.getEcdhPublicKeySpkiBase64()
                    val hint = Build.MODEL?.trim().orEmpty().take(24)
                    val offer = PairingQrProtocol.encodePhoneOffer(
                        phoneSignPubKeySpkiB64 = signB64,
                        phoneEcdhPubKeySpkiB64 = ecdhB64,
                        sessionNonce = nonce,
                        deviceHint = hint,
                    )
                    val bmp = QrBitmapCodec.encodeToBitmap(
                        content = offer.qrText,
                        targetSizePx = 768,
                        marginModules = 2,
                    )
                    offer to bmp
                }
            }
            result.onSuccess { (offer, bmp) ->
                val old = currentBitmap
                currentOffer = offer
                currentBitmap = bmp
                qrImageView.setImageBitmap(bmp)
                if (old != null && old !== bmp && !old.isRecycled) {
                    old.recycle()
                }
                val timeStr = SimpleDateFormat("HH:mm:ss", Locale.CHINA)
                    .format(Date(offer.issuedAtSec * 1000L))
                qrStatusView.text = "WG1P 已就绪 · ${offer.qrText.length} 字符（${offer.binaryBytes} 字节）· $timeStr"
                fingerprintInfoView.text = buildString {
                    appendLine("手机签名指纹：${offer.phoneSignFingerprint}")
                    append("手机协商指纹：${offer.phoneEcdhFingerprint}")
                }
                sessionMetaView.text = "会话随机数前缀：${offer.sessionShortId} · 设备标识：${offer.deviceHint.ifBlank { "Android" }}\n" +
                    "请在大脑端确认手机签名指纹为 ${offer.phoneSignFingerprint} 后再签发回程码。"
                if (rotateSession) {
                    Toast.makeText(this@PhoneQrOfferActivity, "已刷新一次性会话随机数（${offer.sessionShortId}）", Toast.LENGTH_SHORT).show()
                }
            }.onFailure { err ->
                qrStatusView.text = "生成手机二维码失败：${err.message ?: err.javaClass.simpleName}"
                qrStatusView.setTextColor(PairingUiStyle.ERR_TEXT)
            }
        }
    }
}
