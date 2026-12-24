package io.github.wonceylan.wishghost.pairing

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.provider.Settings
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import io.github.wonceylan.wishghost.audit.SqliteAuditLogStore
import io.github.wonceylan.wishghost.config.EncryptedPairingConfigStore
import io.github.wonceylan.wishghost.crypto.AndroidKeystorePhoneKeyProvider
import io.github.wonceylan.wishghost.crypto.PublicKeyCodec
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.service.ExecutorForegroundService
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URI
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 大脑密文回程码（WG1R）扫码与双端指纹人工确认页：
 * - 相机权限仅在本页动态申请；仅在前台扫码态打开 Camera2，切后台/离开/识别后立即释放，绝不常驻或后台开相机；
 * - 扫码或相册选图后严格走 PairingQrProtocol.decryptAndVerifyReturnOffer；
 * - 解密验签通过后必须展示大脑指纹，经用户显式点击「确认指纹一致并导入」才落盘保存并消费会话随机数；
 * - 失败提供中文分类提示、重试、刷新会话、脱敏诊断复制与旧 JSON 兜底入口。
 */
class PairingQrScanActivity : ComponentActivity() {

    private enum class ScanUiMode {
        SCANNING,
        CONFIRMING,
        FAILURE,
    }

    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private lateinit var configStore: EncryptedPairingConfigStore
    private lateinit var auditStore: SqliteAuditLogStore
    private lateinit var phoneKeys: AndroidKeystorePhoneKeyProvider
    private lateinit var sessionStore: SharedPrefsPairingSessionStore

    private lateinit var notifWarningCard: LinearLayout
    private lateinit var notifWarningBody: TextView

    private lateinit var scanPanel: LinearLayout
    private lateinit var previewContainer: FrameLayout
    private lateinit var textureView: TextureView
    private lateinit var scanHintView: TextView
    private lateinit var torchBtn: Button

    private lateinit var confirmPanel: LinearLayout
    private lateinit var confirmBrainFpView: TextView
    private lateinit var confirmMetaView: TextView

    private lateinit var failurePanel: LinearLayout
    private lateinit var failureTitleView: TextView
    private lateinit var failureBodyView: TextView
    private lateinit var failureNextView: TextView
    private lateinit var failureRetryBtn: Button
    private lateinit var failureSettingsBtn: Button
    private lateinit var failureRefreshSessionBtn: Button

    private var uiMode: ScanUiMode = ScanUiMode.SCANNING
    private var isActivityResumed: Boolean = false
    private var cameraPermissionRequestedOnce: Boolean = false
    private var torchEnabled: Boolean = false
    private var hasFlashUnit: Boolean = false

    private var cameraThread: HandlerThread? = null
    private var cameraHandler: Handler? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null
    private var previewRequestBuilder: CaptureRequest.Builder? = null
    private var previewSize: Size = Size(1280, 720)
    private var cameraSensorOrientation: Int = 90
    private val cameraOpening = AtomicBoolean(false)
    private val decodingFrame = AtomicBoolean(false)
    @Volatile
    private var lastDecodeAttemptMs: Long = 0L

    private var pendingPairing: PendingReturnPairing? = null
    private var lastFailureCategory: PairingFailureCategory? = null
    private var lastFailureDetailZh: String = ""
    private var lastTechnicalCode: String = ""
    private var lastBrainSignFpForDiag: String? = null
    private var lastRelayUrlForDiag: String? = null

    private var cachedPhoneSignFp: String? = null
    private var cachedPhoneEcdhFp: String? = null

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            enterScanningMode()
        } else {
            showFailure(
                category = PairingFailureCategory.CAMERA_PERMISSION_DENIED,
                detailZh = "未授予相机权限，无法开启摄像头扫描回程码。",
                technicalCode = "camera_permission_denied",
            )
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        refreshNotificationBanner()
        if (granted) {
            Toast.makeText(this, "通知权限已开启", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(this, "未开启通知权限，后台保活可能受影响", Toast.LENGTH_SHORT).show()
        }
    }

    private val pickImageLauncher = registerForActivityResult(
        ActivityResultContracts.GetContent(),
    ) { uri: Uri? ->
        if (uri != null) {
            decodeFromGalleryUri(uri)
        }
    }

    private val surfaceTextureListener = object : TextureView.SurfaceTextureListener {
        override fun onSurfaceTextureAvailable(surface: SurfaceTexture, width: Int, height: Int) {
            configurePreviewTransform(width, height)
            maybeStartCamera()
        }

        override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) {
            configurePreviewTransform(width, height)
        }

        override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean {
            closeCamera()
            return true
        }

        override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        configStore = EncryptedPairingConfigStore(this)
        auditStore = SqliteAuditLogStore(this)
        phoneKeys = AndroidKeystorePhoneKeyProvider(this)
        sessionStore = SharedPrefsPairingSessionStore(this)

        setContentView(buildContentView())
        preloadPhoneFingerprintsAsync()

        if (!hasCameraPermission()) {
            cameraPermissionRequestedOnce = true
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    override fun onResume() {
        super.onResume()
        isActivityResumed = true
        refreshNotificationBanner()
        if (uiMode == ScanUiMode.SCANNING) {
            if (hasCameraPermission()) {
                startCameraThread()
                maybeStartCamera()
            } else if (cameraPermissionRequestedOnce) {
                showFailure(
                    category = PairingFailureCategory.CAMERA_PERMISSION_DENIED,
                    detailZh = "未授予相机权限，无法开启摄像头扫描回程码。",
                    technicalCode = "camera_permission_denied",
                )
            }
        }
    }

    override fun onPause() {
        isActivityResumed = false
        closeCamera()
        stopCameraThread()
        super.onPause()
    }

    override fun onStop() {
        isActivityResumed = false
        closeCamera()
        stopCameraThread()
        super.onStop()
    }

    override fun onDestroy() {
        closeCamera()
        stopCameraThread()
        uiScope.cancel()
        if (::auditStore.isInitialized) {
            auditStore.close()
        }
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

        // 顶部栏
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(PairingUiStyle.BG_SURFACE)
            setPadding(
                PairingUiStyle.dp(this@PairingQrScanActivity, 12),
                PairingUiStyle.dp(this@PairingQrScanActivity, 10),
                PairingUiStyle.dp(this@PairingQrScanActivity, 12),
                PairingUiStyle.dp(this@PairingQrScanActivity, 10),
            )
        }
        val backBtn = TextView(this).apply {
            text = "‹ 返回"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(PairingUiStyle.BRAND_DARK)
            setPadding(
                PairingUiStyle.dp(this@PairingQrScanActivity, 6),
                PairingUiStyle.dp(this@PairingQrScanActivity, 6),
                PairingUiStyle.dp(this@PairingQrScanActivity, 12),
                PairingUiStyle.dp(this@PairingQrScanActivity, 6),
            )
            setOnClickListener { finish() }
        }
        val titleView = TextView(this).apply {
            text = "步骤 2/2 · 扫描大脑回程码"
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
                PairingUiStyle.dp(this@PairingQrScanActivity, 1),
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
            val pad = PairingUiStyle.dp(this@PairingQrScanActivity, 16)
            setPadding(pad, pad, pad, PairingUiStyle.dp(this@PairingQrScanActivity, 28))
        }

        // 通知权限未开启提醒条（按需显示）
        notifWarningCard = PairingUiStyle.createCard(
            context = this,
            title = "通知权限已关闭",
            bgColor = PairingUiStyle.WARN_BG,
            strokeColor = PairingUiStyle.WARN_BORDER,
        ).apply {
            visibility = View.GONE
        }
        notifWarningBody = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(PairingUiStyle.WARN_TEXT)
        }
        val enableNotifBtn = PairingUiStyle.createSecondaryButton(this, "开启通知权限") {
            requestOrOpenNotificationPermission()
        }
        notifWarningCard.addView(notifWarningBody)
        notifWarningCard.addView(enableNotifBtn)
        body.addView(notifWarningCard)

        // 1. 相机实时扫码面板
        scanPanel = buildScanPanel()
        body.addView(scanPanel)

        // 2. 大脑指纹人工确认面板
        confirmPanel = buildConfirmPanel().apply { visibility = View.GONE }
        body.addView(confirmPanel)

        // 3. 失败分类中文提示面板
        failurePanel = buildFailurePanel().apply { visibility = View.GONE }
        body.addView(failurePanel)

        // 4. 底部通用诊断与兜底卡片
        val footerCard = PairingUiStyle.createCard(
            context = this,
            title = "辅助操作与旧方式兜底",
        )
        val diagBtn = PairingUiStyle.createSecondaryButton(this, "复制脱敏诊断报告") {
            copyRedactedDiagnostics()
        }
        val legacyBtn = PairingUiStyle.createSecondaryButton(this, "旧 JSON 手动导入（兜底入口）") {
            setResult(PairingFlowContract.RESULT_OPEN_LEGACY_JSON)
            finish()
        }
        footerCard.addView(diagBtn)
        footerCard.addView(legacyBtn)
        body.addView(footerCard)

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

    private fun buildScanPanel(): LinearLayout {
        val card = PairingUiStyle.createCard(
            context = this,
            title = "请对准大脑端回程二维码（WG1R）",
        )

        previewContainer = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0F172A"))
            clipToOutline = true
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#0F172A"))
                cornerRadius = PairingUiStyle.dp(this@PairingQrScanActivity, 14).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                PairingUiStyle.dp(this@PairingQrScanActivity, 320),
            )
        }

        textureView = TextureView(this).apply {
            this.surfaceTextureListener = this@PairingQrScanActivity.surfaceTextureListener
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }

        val reticleSize = PairingUiStyle.dp(this, 210)
        val reticleView = View(this).apply {
            background = GradientDrawable().apply {
                setColor(Color.TRANSPARENT)
                cornerRadius = PairingUiStyle.dp(this@PairingQrScanActivity, 14).toFloat()
                setStroke(PairingUiStyle.dp(this@PairingQrScanActivity, 2), Color.parseColor("#60A5FA"))
            }
            layoutParams = FrameLayout.LayoutParams(reticleSize, reticleSize, Gravity.CENTER)
        }

        previewContainer.addView(textureView)
        previewContainer.addView(reticleView)
        card.addView(previewContainer)

        scanHintView = TextView(this).apply {
            text = "正在等待相机就绪… 仅在当前扫码页开启相机，离开立即关闭。"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(PairingUiStyle.TEXT_MUTED)
            setPadding(0, PairingUiStyle.dp(this@PairingQrScanActivity, 10), 0, 0)
        }
        card.addView(scanHintView)

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, PairingUiStyle.dp(this@PairingQrScanActivity, 4), 0, 0)
        }
        val galleryBtn = PairingUiStyle.createPrimaryButton(this, "从相册选图识别") {
            pickImageLauncher.launch("image/*")
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.15f).apply {
                topMargin = PairingUiStyle.dp(this@PairingQrScanActivity, 8)
                marginEnd = PairingUiStyle.dp(this@PairingQrScanActivity, 8)
            }
        }
        torchBtn = PairingUiStyle.createSecondaryButton(this, "打开手电筒") {
            toggleTorch()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.85f).apply {
                topMargin = PairingUiStyle.dp(this@PairingQrScanActivity, 8)
            }
        }
        btnRow.addView(galleryBtn)
        btnRow.addView(torchBtn)
        card.addView(btnRow)
        return card
    }

    private fun buildConfirmPanel(): LinearLayout {
        val card = PairingUiStyle.createCard(
            context = this,
            title = "核对大脑公钥指纹（人工确认）",
            bgColor = PairingUiStyle.BG_SURFACE,
            strokeColor = PairingUiStyle.BRAND_BORDER,
        )
        card.addView(
            TextView(this).apply {
                text = "回程密文已解密且通过大脑 ECDSA 验签。为防止中间人替换，请与大脑端核对以下 12 位指纹完全一致后再导入："
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTextColor(PairingUiStyle.TEXT_BODY)
                setPadding(0, 0, 0, PairingUiStyle.dp(this@PairingQrScanActivity, 10))
            },
        )
        confirmBrainFpView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = Typeface.MONOSPACE
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(PairingUiStyle.BRAND_DARK)
            background = PairingUiStyle.pillDrawable(
                this@PairingQrScanActivity,
                PairingUiStyle.BRAND_SOFT,
                PairingUiStyle.BRAND_BORDER,
                12,
            )
            val p = PairingUiStyle.dp(this@PairingQrScanActivity, 12)
            setPadding(p, p, p, p)
            setTextIsSelectable(true)
        }
        confirmMetaView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(PairingUiStyle.TEXT_BODY)
            background = PairingUiStyle.pillDrawable(
                this@PairingQrScanActivity,
                PairingUiStyle.BG_SUBTLE,
                PairingUiStyle.BORDER_HAIRLINE,
                10,
            )
            val p = PairingUiStyle.dp(this@PairingQrScanActivity, 10)
            setPadding(p, p, p, p)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = PairingUiStyle.dp(this@PairingQrScanActivity, 10)
            }
        }

        val confirmBtn = PairingUiStyle.createPrimaryButton(
            context = this,
            label = "确认指纹一致并导入配对",
            fillColor = PairingUiStyle.OK_TEXT,
        ) {
            onConfirmFingerprintAndImport()
        }.apply {
            (layoutParams as LinearLayout.LayoutParams).topMargin =
                PairingUiStyle.dp(this@PairingQrScanActivity, 12)
        }

        val rejectBtn = PairingUiStyle.createDangerOutlineButton(this, "指纹不一致 / 取消导入") {
            onRejectFingerprintConfirmation()
        }

        card.addView(confirmBrainFpView)
        card.addView(confirmMetaView)
        card.addView(confirmBtn)
        card.addView(rejectBtn)
        return card
    }

    private fun buildFailurePanel(): LinearLayout {
        val card = PairingUiStyle.createCard(
            context = this,
            title = null,
            bgColor = PairingUiStyle.ERR_BG,
            strokeColor = PairingUiStyle.ERR_BORDER,
        )
        failureTitleView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f)
            setTypeface(null, Typeface.BOLD)
            setTextColor(PairingUiStyle.ERR_TEXT)
        }
        failureBodyView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(PairingUiStyle.TEXT_PRIMARY)
            setPadding(0, PairingUiStyle.dp(this@PairingQrScanActivity, 6), 0, 0)
        }
        failureNextView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            setTextColor(PairingUiStyle.TEXT_BODY)
            background = PairingUiStyle.pillDrawable(
                this@PairingQrScanActivity,
                Color.WHITE,
                PairingUiStyle.ERR_BORDER,
                10,
            )
            val p = PairingUiStyle.dp(this@PairingQrScanActivity, 10)
            setPadding(p, p, p, p)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = PairingUiStyle.dp(this@PairingQrScanActivity, 10)
            }
        }

        failureRetryBtn = PairingUiStyle.createPrimaryButton(this, "重试扫描") {
            if (lastFailureCategory == PairingFailureCategory.CAMERA_PERMISSION_DENIED && !hasCameraPermission()) {
                cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
            } else {
                enterScanningMode()
            }
        }.apply {
            (layoutParams as LinearLayout.LayoutParams).topMargin =
                PairingUiStyle.dp(this@PairingQrScanActivity, 12)
        }

        failureSettingsBtn = PairingUiStyle.createSecondaryButton(this, "打开系统应用权限设置") {
            openAppPermissionSettings()
        }.apply {
            visibility = View.GONE
        }

        failureRefreshSessionBtn = PairingUiStyle.createSecondaryButton(this, "刷新会话码并返回查看 WG1P") {
            sessionStore.rotateSessionNonce()
            Toast.makeText(this, "已刷新一次性会话随机数，请重新发送最新手机二维码给大脑端", Toast.LENGTH_LONG).show()
            finish()
        }.apply {
            visibility = View.GONE
        }

        val galleryFromFailBtn = PairingUiStyle.createSecondaryButton(this, "改用相册选图识别") {
            pickImageLauncher.launch("image/*")
        }

        card.addView(failureTitleView)
        card.addView(failureBodyView)
        card.addView(failureNextView)
        card.addView(failureRetryBtn)
        card.addView(failureSettingsBtn)
        card.addView(failureRefreshSessionBtn)
        card.addView(galleryFromFailBtn)
        return card
    }

    private fun preloadPhoneFingerprintsAsync() {
        uiScope.launch {
            val fps = withContext(Dispatchers.IO) {
                runCatching {
                    val signFp = PublicKeyCodec.shortFingerprint(phoneKeys.getSignPublicKeySpkiBase64())
                    val ecdhFp = PublicKeyCodec.shortFingerprint(phoneKeys.getEcdhPublicKeySpkiBase64())
                    signFp to ecdhFp
                }.getOrNull()
            }
            if (fps != null) {
                cachedPhoneSignFp = fps.first
                cachedPhoneEcdhFp = fps.second
            }
        }
    }

    private fun refreshNotificationBanner() {
        val granted = PairingUiStyle.isNotificationPermissionGranted(this)
        if (granted) {
            notifWarningCard.visibility = View.GONE
        } else {
            val pres = PairingFailureDiagnostics.present(PairingFailureCategory.NOTIFICATION_PERMISSION_OFF)
            notifWarningBody.text = "${pres.messageZh}\n建议：${pres.nextActionZh}"
            notifWarningCard.visibility = View.VISIBLE
        }
    }

    private fun requestOrOpenNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
        }
        runCatching { startActivity(intent) }.onFailure { openAppPermissionSettings() }
    }

    private fun openAppPermissionSettings() {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        runCatching { startActivity(intent) }.onFailure {
            Toast.makeText(this, "无法打开应用设置页：${it.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun hasCameraPermission(): Boolean =
        ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    private fun enterScanningMode() {
        pendingPairing = null
        uiMode = ScanUiMode.SCANNING
        scanPanel.visibility = View.VISIBLE
        confirmPanel.visibility = View.GONE
        failurePanel.visibility = View.GONE
        if (!hasCameraPermission()) {
            showFailure(
                category = PairingFailureCategory.CAMERA_PERMISSION_DENIED,
                detailZh = "未授予相机权限，无法开启摄像头扫描回程码。",
                technicalCode = "camera_permission_denied",
            )
            return
        }
        scanHintView.text = "请将大脑端生成的密文回程码（WG1R）置于取景框内…"
        if (isActivityResumed) {
            startCameraThread()
            maybeStartCamera()
        }
    }

    private fun showConfirmation(pending: PendingReturnPairing) {
        closeCamera()
        pendingPairing = pending
        lastBrainSignFpForDiag = pending.brainSignFingerprint
        lastRelayUrlForDiag = pending.config.relayUrl
        uiMode = ScanUiMode.CONFIRMING
        scanPanel.visibility = View.GONE
        failurePanel.visibility = View.GONE
        confirmPanel.visibility = View.VISIBLE

        val phoneSignFp = cachedPhoneSignFp ?: "加载中"
        confirmBrainFpView.text = buildString {
            appendLine("大脑签名指纹：${pending.brainSignFingerprint}")
            if (pending.brainEcdhFingerprint != pending.brainSignFingerprint) {
                appendLine("大脑协商指纹：${pending.brainEcdhFingerprint}")
            }
            append("本机签名指纹：$phoneSignFp")
        }

        val relayHost = runCatching { URI(pending.config.relayUrl).host }.getOrNull().orEmpty().ifBlank { "unknown" }
        val tlsMode = if (!pending.config.tlsCaPem.isNullOrBlank()) "自签 CA 钉扎" else "系统默认 TLS"
        val remainSec = pending.remainingSeconds()
        confirmMetaView.text = buildString {
            appendLine("设备标识：${pending.config.deviceId}")
            appendLine("大脑标识：${pending.config.brainId}")
            appendLine("中继主机：$relayHost（$tlsMode）")
            appendLine("会话前缀：${pending.sessionNonceHex.take(8)}")
            append("回程码剩余有效期：约 $remainSec 秒（确认前尚未写入配置）")
        }
    }

    private fun showFailure(
        category: PairingFailureCategory,
        detailZh: String? = null,
        technicalCode: String = "",
    ) {
        closeCamera()
        pendingPairing = null
        lastFailureCategory = category
        lastFailureDetailZh = detailZh.orEmpty()
        lastTechnicalCode = technicalCode

        val presentation = PairingFailureDiagnostics.present(category, detailZh)
        uiMode = ScanUiMode.FAILURE
        scanPanel.visibility = View.GONE
        confirmPanel.visibility = View.GONE
        failurePanel.visibility = View.VISIBLE

        failureTitleView.text = "无法完成配对：${presentation.titleZh}"
        failureBodyView.text = presentation.messageZh
        failureNextView.text = "处理建议：${presentation.nextActionZh}"

        failureRetryBtn.visibility = if (presentation.canRetryScan) View.VISIBLE else View.GONE
        failureRetryBtn.text = if (category == PairingFailureCategory.CAMERA_PERMISSION_DENIED) {
            "重新申请相机权限"
        } else {
            "重试扫描"
        }

        failureSettingsBtn.visibility = if (category == PairingFailureCategory.CAMERA_PERMISSION_DENIED) {
            View.VISIBLE
        } else {
            View.GONE
        }

        val shouldShowRefresh = category == PairingFailureCategory.RETURN_QR_ALREADY_USED ||
            category == PairingFailureCategory.SESSION_NONCE_MISMATCH ||
            category == PairingFailureCategory.CRYPTO_VERIFY_FAILED
        failureRefreshSessionBtn.visibility = if (shouldShowRefresh) View.VISIBLE else View.GONE
    }

    private fun onQrTextCaptured(rawText: String) {
        if (uiMode != ScanUiMode.SCANNING) return
        closeCamera()
        scanHintView.text = "已识别二维码，正在解密与验证大脑签名…"

        uiScope.launch {
            val verifyResult = withContext(Dispatchers.IO) {
                val expectedNonce = sessionStore.getActiveSessionNonce()
                PairingQrProtocol.decryptAndVerifyReturnOffer(
                    rawQrText = rawText,
                    expectedSessionNonce = expectedNonce,
                    phoneKeys = phoneKeys,
                    usedOfferChecker = { digest -> sessionStore.isOfferDigestUsed(digest) },
                )
            }
            when (verifyResult) {
                is ReturnQrVerifyResult.VerifiedPendingConfirmation -> {
                    showConfirmation(verifyResult.pending)
                }
                is ReturnQrVerifyResult.Rejected -> {
                    auditStore.append(
                        taskId = "local-pairing",
                        action = "config.import.qr.reject",
                        resultCode = ErrorCodes.ERR_INVALID_PARAMS,
                        localRequiresApproval = false,
                        summary = "扫码配对校验拒绝 [${verifyResult.category.code}]：${verifyResult.technicalReason}",
                    )
                    showFailure(
                        category = verifyResult.category,
                        detailZh = verifyResult.detailZh,
                        technicalCode = verifyResult.technicalReason,
                    )
                }
            }
        }
    }

    private fun onConfirmFingerprintAndImport() {
        val pending = pendingPairing ?: return
        val commitResult = runCatching {
            PairingQrProtocol.commitVerifiedReturnPairing(
                pending = pending,
                confirmedBrainFingerprint = pending.brainSignFingerprint,
                configStore = configStore,
                sessionStore = sessionStore,
            )
        }
        commitResult.onSuccess { res ->
            when (res) {
                is ReturnPairingCommitResult.Committed -> {
                    auditStore.append(
                        taskId = "local-pairing",
                        action = "config.import.qr",
                        resultCode = ErrorCodes.OK,
                        localRequiresApproval = true,
                        summary = "用户人工确认大脑指纹（${pending.brainSignFingerprint}）并扫码导入配对（device_id=${pending.config.deviceId}，caPinned=${pending.config.tlsCaPem != null}）",
                    )
                    runCatching { ExecutorForegroundService.reloadConfig(this) }
                    val data = Intent().apply {
                        putExtra(PairingFlowContract.EXTRA_BRAIN_SIGN_FP, pending.brainSignFingerprint)
                        putExtra(PairingFlowContract.EXTRA_BRAIN_ECDH_FP, pending.brainEcdhFingerprint)
                        putExtra(PairingFlowContract.EXTRA_SESSION_PREFIX, pending.sessionNonceHex.take(8))
                        putExtra(PairingFlowContract.EXTRA_DEVICE_ID, pending.config.deviceId)
                    }
                    setResult(PairingFlowContract.RESULT_PAIRED, data)
                    finish()
                }
                is ReturnPairingCommitResult.Rejected -> {
                    showFailure(
                        category = res.category,
                        detailZh = res.detailZh,
                        technicalCode = res.technicalReason,
                    )
                }
            }
        }.onFailure { err ->
            showFailure(
                category = PairingFailureCategory.CRYPTO_VERIFY_FAILED,
                detailZh = "本地 Keystore 加密保存失败：${err.message ?: err.javaClass.simpleName}",
                technicalCode = "keystore_save_failed",
            )
        }
    }

    private fun onRejectFingerprintConfirmation() {
        val pending = pendingPairing
        auditStore.append(
            taskId = "local-pairing",
            action = "config.import.qr.cancel",
            resultCode = ErrorCodes.ERR_USER_DENIED,
            localRequiresApproval = true,
            summary = "用户未确认大脑指纹（${pending?.brainSignFingerprint ?: "unknown"}），已取消扫码导入，原有配置未变更",
        )
        showFailure(
            category = PairingFailureCategory.FINGERPRINT_UNCONFIRMED,
            detailZh = "您已取消大脑指纹确认，本次配对未导入，原有配对配置未受任何影响。",
            technicalCode = "user_rejected_fingerprint",
        )
    }

    private fun decodeFromGalleryUri(uri: Uri) {
        closeCamera()
        scanHintView.text = "正在从所选图片识别二维码…"
        uiScope.launch {
            val decoded = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openInputStream(uri)?.use { stream ->
                        val bmp = BitmapFactory.decodeStream(stream) ?: return@use null
                        try {
                            QrBitmapCodec.decodeFromBitmap(bmp)
                        } finally {
                            if (!bmp.isRecycled) bmp.recycle()
                        }
                    }
                }.getOrNull()
            }
            if (decoded.isNullOrBlank()) {
                showFailure(
                    category = PairingFailureCategory.NOT_PAIRING_QR,
                    detailZh = "未在所选图片中识别到有效二维码，请确认图片完整清晰且为大脑回程码（WG1R）。",
                    technicalCode = "gallery_qr_not_found",
                )
            } else {
                uiMode = ScanUiMode.SCANNING
                onQrTextCaptured(decoded)
            }
        }
    }

    private fun copyRedactedDiagnostics() {
        val activeNoncePrefix = sessionStore.getActiveSessionNonce()
            ?.let { PairingQrProtocol.bytesToHex(it).take(8) }
        val savedCfg = runCatching { configStore.load() }.getOrNull()
        val snapshot = PairingDiagnosticsSnapshot(
            appVersion = PairingUiStyle.getAppVersionName(this),
            category = lastFailureCategory ?: if (!PairingUiStyle.isNotificationPermissionGranted(this)) {
                PairingFailureCategory.NOTIFICATION_PERMISSION_OFF
            } else {
                null
            },
            summaryZh = lastFailureDetailZh.ifBlank { "扫码页主动导出诊断" },
            technicalCode = lastTechnicalCode,
            phoneSignFingerprint = cachedPhoneSignFp,
            phoneEcdhFingerprint = cachedPhoneEcdhFp,
            brainSignFingerprint = lastBrainSignFpForDiag ?: savedCfg?.let { PublicKeyCodec.shortFingerprint(it.brainSignPubKey) },
            activeSessionPrefix = activeNoncePrefix,
            relayUrl = lastRelayUrlForDiag ?: savedCfg?.relayUrl,
            connectionState = ExecutorRuntimeState.connectionState.value.name,
            notificationPermissionGranted = PairingUiStyle.isNotificationPermissionGranted(this),
        )
        val report = PairingFailureDiagnostics.buildRedactedDiagnosticsText(snapshot)
        PairingUiStyle.copyToClipboard(
            context = this,
            label = "wishghost_pairing_diagnostics",
            text = report,
            toastMsg = "已复制脱敏诊断报告（不含令牌/私钥/完整公钥）",
        )
    }

    // ==================== Camera2 前台按需生命周期（仅在扫码态开启，离开立即释放） ====================

    private fun startCameraThread() {
        if (cameraThread != null) return
        val thread = HandlerThread("wg-qr-camera").also { it.start() }
        cameraThread = thread
        cameraHandler = Handler(thread.looper)
    }

    private fun stopCameraThread() {
        val thread = cameraThread ?: return
        cameraThread = null
        cameraHandler = null
        runCatching {
            thread.quitSafely()
            thread.join(500L)
        }
    }

    @SuppressLint("MissingPermission")
    private fun maybeStartCamera() {
        if (!isActivityResumed || uiMode != ScanUiMode.SCANNING) return
        if (!hasCameraPermission() || !textureView.isAvailable) return
        if (cameraDevice != null || !cameraOpening.compareAndSet(false, true)) return

        val handler = cameraHandler ?: run {
            startCameraThread()
            cameraHandler
        } ?: run {
            cameraOpening.set(false)
            return
        }

        val cameraManager = getSystemService(Context.CAMERA_SERVICE) as CameraManager
        val cameraId = selectRearCameraId(cameraManager)
        if (cameraId == null) {
            cameraOpening.set(false)
            showFailure(
                category = PairingFailureCategory.CAMERA_PERMISSION_DENIED,
                detailZh = "未检测到可用后置摄像头，请改用「从相册选图识别」或旧 JSON 手动导入。",
                technicalCode = "no_camera_available",
            )
            return
        }

        try {
            val chars = cameraManager.getCameraCharacteristics(cameraId)
            cameraSensorOrientation = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
            hasFlashUnit = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            val streamMap = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            val previewChoices = streamMap?.getOutputSizes(SurfaceTexture::class.java)?.toList().orEmpty()
            val yuvChoices = streamMap?.getOutputSizes(ImageFormat.YUV_420_888)?.toList().orEmpty()

            previewSize = chooseOptimalSize(previewChoices, targetMaxWidth = 1280, targetMaxHeight = 960)
            val analysisSize = chooseOptimalSize(yuvChoices, targetMaxWidth = 1280, targetMaxHeight = 960)

            runOnUiThread {
                torchBtn.isEnabled = hasFlashUnit
                torchBtn.text = if (hasFlashUnit) "打开手电筒" else "无闪光灯"
                configurePreviewTransform(textureView.width, textureView.height)
            }

            val reader = ImageReader.newInstance(
                analysisSize.width,
                analysisSize.height,
                ImageFormat.YUV_420_888,
                2,
            )
            reader.setOnImageAvailableListener({ r -> onAnalysisImageAvailable(r) }, handler)
            imageReader = reader

            cameraManager.openCamera(
                cameraId,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        cameraOpening.set(false)
                        if (!isActivityResumed || uiMode != ScanUiMode.SCANNING) {
                            runCatching { camera.close() }
                            return
                        }
                        cameraDevice = camera
                        createCameraPreviewSession(camera, reader)
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        cameraOpening.set(false)
                        runCatching { camera.close() }
                        if (cameraDevice === camera) cameraDevice = null
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        cameraOpening.set(false)
                        runCatching { camera.close() }
                        if (cameraDevice === camera) cameraDevice = null
                        runOnUiThread {
                            if (uiMode == ScanUiMode.SCANNING && isActivityResumed) {
                                scanHintView.text = "相机打开异常（错误码 $error），可点击「从相册选图识别」或重试。"
                            }
                        }
                    }
                },
                handler,
            )
        } catch (e: Exception) {
            cameraOpening.set(false)
            closeCamera()
            scanHintView.text = "相机初始化失败：${e.message ?: e.javaClass.simpleName}，可使用「从相册选图识别」。"
        }
    }

    @Suppress("DEPRECATION")
    private fun createCameraPreviewSession(camera: CameraDevice, reader: ImageReader) {
        val surfaceTexture = textureView.surfaceTexture ?: return
        surfaceTexture.setDefaultBufferSize(previewSize.width, previewSize.height)
        val previewSurface = Surface(surfaceTexture)
        val analysisSurface = reader.surface

        try {
            val builder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(previewSurface)
                addTarget(analysisSurface)
                set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                if (torchEnabled && hasFlashUnit) {
                    set(CaptureRequest.FLASH_MODE, CaptureRequest.FLASH_MODE_TORCH)
                }
            }
            previewRequestBuilder = builder

            camera.createCaptureSession(
                listOf(previewSurface, analysisSurface),
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(session: CameraCaptureSession) {
                        if (cameraDevice !== camera || !isActivityResumed || uiMode != ScanUiMode.SCANNING) {
                            runCatching { session.close() }
                            return
                        }
                        captureSession = session
                        runCatching {
                            session.setRepeatingRequest(builder.build(), null, cameraHandler)
                        }
                        runOnUiThread {
                            if (uiMode == ScanUiMode.SCANNING) {
                                scanHintView.text = "相机已就绪，请对准大脑端回程二维码（WG1R）…"
                            }
                        }
                    }

                    override fun onConfigureFailed(session: CameraCaptureSession) {
                        runOnUiThread {
                            if (uiMode == ScanUiMode.SCANNING) {
                                scanHintView.text = "相机预览配置失败，请重试或改用「从相册选图识别」。"
                            }
                        }
                    }
                },
                cameraHandler,
            )
        } catch (e: Exception) {
            closeCamera()
        }
    }

    private fun onAnalysisImageAvailable(reader: ImageReader) {
        val image = runCatching { reader.acquireLatestImage() }.getOrNull() ?: return
        try {
            if (!isActivityResumed || uiMode != ScanUiMode.SCANNING) return
            val now = SystemClock.elapsedRealtime()
            if (now - lastDecodeAttemptMs < 220L) return
            if (!decodingFrame.compareAndSet(false, true)) return
            lastDecodeAttemptMs = now
            try {
                val luma = QrBitmapCodec.extractLumaPlane(image) ?: return
                val decoded = QrBitmapCodec.decodeFromLuma(luma, image.width, image.height)
                if (!decoded.isNullOrBlank()) {
                    runOnUiThread {
                        if (uiMode == ScanUiMode.SCANNING && isActivityResumed) {
                            onQrTextCaptured(decoded)
                        }
                    }
                }
            } finally {
                decodingFrame.set(false)
            }
        } finally {
            runCatching { image.close() }
        }
    }

    private fun toggleTorch() {
        if (!hasFlashUnit) return
        val session = captureSession ?: return
        val builder = previewRequestBuilder ?: return
        torchEnabled = !torchEnabled
        builder.set(
            CaptureRequest.FLASH_MODE,
            if (torchEnabled) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF,
        )
        runCatching {
            session.setRepeatingRequest(builder.build(), null, cameraHandler)
            torchBtn.text = if (torchEnabled) "关闭手电筒" else "打开手电筒"
        }.onFailure {
            torchEnabled = !torchEnabled
        }
    }

    private fun closeCamera() {
        torchEnabled = false
        cameraOpening.set(false)
        previewRequestBuilder = null
        val session = captureSession
        captureSession = null
        runCatching { session?.stopRepeating() }
        runCatching { session?.close() }

        val device = cameraDevice
        cameraDevice = null
        runCatching { device?.close() }

        val reader = imageReader
        imageReader = null
        runCatching { reader?.close() }
    }

    private fun selectRearCameraId(manager: CameraManager): String? {
        val ids = runCatching { manager.cameraIdList }.getOrNull() ?: return null
        var fallback: String? = null
        for (id in ids) {
            val chars = runCatching { manager.getCameraCharacteristics(id) }.getOrNull() ?: continue
            val facing = chars.get(CameraCharacteristics.LENS_FACING)
            if (facing == CameraCharacteristics.LENS_FACING_BACK) {
                return id
            }
            if (fallback == null) fallback = id
        }
        return fallback
    }

    private fun chooseOptimalSize(
        choices: List<Size>,
        targetMaxWidth: Int,
        targetMaxHeight: Int,
    ): Size {
        if (choices.isEmpty()) return Size(1280, 720)
        val filtered = choices.filter {
            it.width in 640..targetMaxWidth && it.height in 480..targetMaxHeight
        }
        if (filtered.isNotEmpty()) {
            return filtered.maxByOrNull { it.width * it.height } ?: filtered.first()
        }
        return choices.minByOrNull {
            kotlin.math.abs(it.width * it.height - targetMaxWidth * targetMaxHeight)
        } ?: choices.first()
    }

    private fun configurePreviewTransform(viewWidth: Int, viewHeight: Int) {
        if (viewWidth <= 0 || viewHeight <= 0) return
        val matrix = Matrix()
        val viewRect = RectF(0f, 0f, viewWidth.toFloat(), viewHeight.toFloat())
        val bufferW = previewSize.height.toFloat()
        val bufferH = previewSize.width.toFloat()
        val scaleX = viewWidth.toFloat() / bufferW
        val scaleY = viewHeight.toFloat() / bufferH
        // 居中裁切（center-crop）保持画面比例不拉伸
        val scale = maxOf(scaleX, scaleY)
        val scaledW = bufferW * scale
        val scaledH = bufferH * scale
        val dx = (viewWidth - scaledW) / 2f
        val dy = (viewHeight - scaledH) / 2f
        matrix.setScale(scaledW / viewWidth.toFloat(), scaledH / viewHeight.toFloat())
        matrix.postTranslate(dx, dy)
        textureView.setTransform(matrix)
        if (viewRect.isEmpty) return
    }
}
