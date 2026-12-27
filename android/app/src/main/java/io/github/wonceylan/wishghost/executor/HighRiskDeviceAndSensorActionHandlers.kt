package io.github.wonceylan.wishghost.executor

import android.Manifest
import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageFormat
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.media.MediaRecorder
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.PersistableBundle
import android.os.PowerManager
import android.view.KeyEvent
import androidx.core.content.ContextCompat
import io.github.wonceylan.wishghost.crypto.Base64Strict
import io.github.wonceylan.wishghost.dhizuku.DhizukuManager
import io.github.wonceylan.wishghost.dhizuku.DhizukuOperationResult
import io.github.wonceylan.wishghost.dhizuku.DhizukuStatus
import io.github.wonceylan.wishghost.guard.ErrorCodes
import io.github.wonceylan.wishghost.guard.HighRiskCapabilitySwitch
import io.github.wonceylan.wishghost.guard.SensitiveActionCategory
import io.github.wonceylan.wishghost.guard.SensitiveConfirmationGate
import io.github.wonceylan.wishghost.guard.SensitiveDataRedactor
import io.github.wonceylan.wishghost.guard.WipeArmStateManager
import io.github.wonceylan.wishghost.service.ExecutorRuntimeState
import io.github.wonceylan.wishghost.service.UiSnapshotRegistry
import io.github.wonceylan.wishghost.shizuku.ShellExecGuard
import io.github.wonceylan.wishghost.shizuku.ShizukuManager
import io.github.wonceylan.wishghost.shizuku.ShizukuOperationResult
import io.github.wonceylan.wishghost.shizuku.ShizukuShellExecOperations
import io.github.wonceylan.wishghost.shizuku.ShizukuStatus
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

// ---------------------------------------------------------------------------
// 4. Sensor capture (device.camera_capture & device.mic_record)
// ---------------------------------------------------------------------------

sealed class CameraCaptureBackendResult {
    data class Success(
        val bytes: ByteArray,
        val width: Int,
        val height: Int,
        val actualMaxWidth: Int,
        val actualQuality: Int,
        val steppedDown: Boolean = false,
    ) : CameraCaptureBackendResult()

    data class Failure(
        val code: String,
        val message: String,
    ) : CameraCaptureBackendResult()
}

interface CameraCaptureBackend {
    fun isCameraPermissionGranted(): Boolean
    fun isScreenUnlockedAndInteractive(): Boolean
    fun capturePhotoJpeg(facing: String, maxWidth: Int, quality: Int): CameraCaptureBackendResult
}

sealed class MicRecordBackendResult {
    data class Success(
        val filePath: String,
        val fileSizeBytes: Long,
        val sha256: String,
        val actualDurationMs: Long,
        val mimeType: String,
    ) : MicRecordBackendResult()

    data class Failure(
        val code: String,
        val message: String,
    ) : MicRecordBackendResult()
}

interface MicRecordBackend {
    fun isRecordAudioPermissionGranted(): Boolean
    fun recordAudio(durationSec: Int, format: String, isCancelled: () -> Boolean): MicRecordBackendResult
}

object SensorCaptureActionHandler {
    const val ACTION_CAMERA_CAPTURE = "device.camera_capture"
    const val ACTION_MIC_RECORD = "device.mic_record"

    const val DEFAULT_MAX_WIDTH: Int = MainScreenCaptureHandler.DEFAULT_MAX_WIDTH
    const val DEFAULT_QUALITY: Int = MainScreenCaptureHandler.DEFAULT_QUALITY
    const val MAX_DIMENSION: Int = MainScreenCaptureHandler.MAX_DIMENSION
    const val MIME_JPEG: String = MainScreenCaptureHandler.MIME_TYPE

    const val MIN_MIC_RECORD_SEC: Int = 1
    const val MAX_MIC_RECORD_SEC: Int = 60

    val ALLOWED_CAMERA_FACINGS: Set<String> = setOf("back", "front")
    val ALLOWED_MIC_FORMATS: Set<String> = setOf("m4a", "3gp")

    fun executeCameraCapture(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: CameraCaptureBackend,
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_CAMERA_CAPTURE, HighRiskCapabilitySwitch.SENSOR_CAPTURE)
        }

        val facing = if (params.containsKey("facing") && params["facing"] !is JsonNull) {
            val raw = (params["facing"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase(Locale.US)
            if (raw == null || raw !in ALLOWED_CAMERA_FACINGS) {
                return invalidHighRiskParams(ACTION_CAMERA_CAPTURE, "facing 仅支持 back / front")
            }
            raw
        } else {
            "back"
        }

        val maxWidth = parseOptionalIntRange(params, "max_width", DEFAULT_MAX_WIDTH, 1, MAX_DIMENSION)
            ?: return invalidHighRiskParams(ACTION_CAMERA_CAPTURE, "max_width 必须为 1..$MAX_DIMENSION 之间的整数")
        val quality = parseOptionalIntRange(params, "quality", DEFAULT_QUALITY, 1, 100)
            ?: return invalidHighRiskParams(ACTION_CAMERA_CAPTURE, "quality 必须为 1..100 之间的整数")

        // 息屏/锁屏硬拒绝拍照
        if (!backend.isScreenUnlockedAndInteractive()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SCREEN_LOCKED_OR_OFF,
                message = "设备处于息屏或锁屏状态，拒绝执行相机拍照（绝不静默后台偷拍）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("facing", facing)
                    put("screen_ready", false)
                },
                auditSummary = "$ACTION_CAMERA_CAPTURE 拒绝：息屏/锁屏 (${ErrorCodes.ERR_SCREEN_LOCKED_OR_OFF})",
            )
        }

        if (!backend.isCameraPermissionGranted()) {
            return permissionDeniedOutcome(ACTION_CAMERA_CAPTURE, Manifest.permission.CAMERA, "相机权限")
        }

        confirmOrReject(
            action = ACTION_CAMERA_CAPTURE,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.SENSOR_CAPTURE,
            targetLabel = "相机拍照（${if (facing == "front") "前置" else "后置"}）",
            detail = "远端请求调用系统相机拍摄 1 张照片：\n镜头：${if (facing == "front") "前置" else "后置"} · 预算：max_width=$maxWidth, quality=$quality\n采集时系统隐私指示灯正常显示，不落盘，仅按信封预算回传 JPEG。",
        )?.let { return it }

        // 确认弹窗结束后二次检查亮屏未锁屏
        if (!backend.isScreenUnlockedAndInteractive()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_SCREEN_LOCKED_OR_OFF,
                message = "确认后设备已息屏或锁屏，已中止相机拍照",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("facing", facing)
                    put("screen_ready", false)
                },
                auditSummary = "$ACTION_CAMERA_CAPTURE 拒绝：确认后息屏/锁屏 (${ErrorCodes.ERR_SCREEN_LOCKED_OR_OFF})",
            )
        }

        return when (val cap = backend.capturePhotoJpeg(facing, maxWidth, quality)) {
            is CameraCaptureBackendResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = cap.code,
                message = cap.message,
                localRequiresApproval = true,
                data = buildJsonObject { put("facing", facing) },
                auditSummary = "$ACTION_CAMERA_CAPTURE 失败：facing=$facing, code=${cap.code}",
            )
            is CameraCaptureBackendResult.Success -> {
                val bytes = cap.bytes
                if (bytes.isEmpty()) {
                    ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_ACTION_FAILED,
                        message = "相机拍照返回空字节数组",
                        localRequiresApproval = true,
                        auditSummary = "$ACTION_CAMERA_CAPTURE 失败：bytes=0",
                    )
                } else if (bytes.size > CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES) {
                    ActionExecutionOutcome(
                        ok = false,
                        code = ErrorCodes.ERR_FILE_TOO_LARGE,
                        message = "拍照 JPEG 超出 E2EE 信封预算上限（${bytes.size}B > ${CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES}B）",
                        localRequiresApproval = true,
                        auditSummary = "$ACTION_CAMERA_CAPTURE 超出信封预算：bytes=${bytes.size}",
                    )
                } else {
                    val encoded = Base64Strict.encode(bytes)
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        localRequiresApproval = true,
                        data = buildJsonObject {
                            put("facing", facing)
                            put("mime_type", MIME_JPEG)
                            put("encoding", "base64")
                            put("width", cap.width)
                            put("height", cap.height)
                            put("byte_count", bytes.size)
                            put("max_width", cap.actualMaxWidth)
                            put("quality", cap.actualQuality)
                            put("system_indicator_unbypassed", true)
                            if (cap.steppedDown) {
                                put("requested_max_width", maxWidth)
                                put("requested_quality", quality)
                                put("compressed_to_fit_envelope", true)
                            }
                            put("image_base64", encoded)
                        },
                        // 审计仅记镜头、尺寸与字节数，绝不写入图像内容
                        auditSummary = "$ACTION_CAMERA_CAPTURE 成功：facing=$facing, ${cap.width}x${cap.height}, bytes=${bytes.size}",
                    )
                }
            }
        }
    }

    fun executeMicRecord(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: MicRecordBackend,
        isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_MIC_RECORD, HighRiskCapabilitySwitch.SENSOR_CAPTURE)
        }

        val durElem = params["duration_sec"]
        if (durElem == null || durElem is JsonNull) {
            return invalidHighRiskParams(ACTION_MIC_RECORD, "缺少必填整数参数 duration_sec（$MIN_MIC_RECORD_SEC..$MAX_MIC_RECORD_SEC 秒）")
        }
        val durPrim = durElem as? JsonPrimitive
        val durationSec = if (durPrim != null && !durPrim.isString) durPrim.intOrNull else null
        if (durationSec == null || durationSec !in MIN_MIC_RECORD_SEC..MAX_MIC_RECORD_SEC) {
            return invalidHighRiskParams(ACTION_MIC_RECORD, "duration_sec 必须为 $MIN_MIC_RECORD_SEC..$MAX_MIC_RECORD_SEC 之间的整数（上限 60s）")
        }

        val format = if (params.containsKey("format") && params["format"] !is JsonNull) {
            val raw = (params["format"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.lowercase(Locale.US)
            if (raw == null || raw !in ALLOWED_MIC_FORMATS) {
                return invalidHighRiskParams(ACTION_MIC_RECORD, "format 仅支持 m4a / 3gp")
            }
            raw
        } else {
            "m4a"
        }

        if (!backend.isRecordAudioPermissionGranted()) {
            return permissionDeniedOutcome(ACTION_MIC_RECORD, Manifest.permission.RECORD_AUDIO, "麦克风录音权限")
        }

        confirmOrReject(
            action = ACTION_MIC_RECORD,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.SENSOR_CAPTURE,
            targetLabel = "麦克风录音（${durationSec} 秒）",
            detail = "远端请求限时录音：\n时长：$durationSec 秒（硬上限 60 秒）· 格式：$format\n录音时系统麦克风隐私指示灯正常显示，文件保存于应用白名单目录，经 file.read 分片取回。",
        )?.let { return it }

        return when (val res = backend.recordAudio(durationSec, format, isPausedProvider)) {
            is MicRecordBackendResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("duration_sec", durationSec)
                    put("format", format)
                },
                auditSummary = "$ACTION_MIC_RECORD 失败：duration_sec=$durationSec, format=$format, code=${res.code}",
            )
            is MicRecordBackendResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("file_path", res.filePath)
                    put("file_size_bytes", res.fileSizeBytes)
                    put("sha256", res.sha256)
                    put("duration_sec", durationSec)
                    put("actual_duration_ms", res.actualDurationMs)
                    put("format", format)
                    put("mime_type", res.mimeType)
                    put("fetch_via", "file.read")
                    put("system_indicator_unbypassed", true)
                },
                auditSummary = "$ACTION_MIC_RECORD 成功：duration_sec=$durationSec, format=$format, bytes=${res.fileSizeBytes}, sha256=${res.sha256.take(16)}",
            )
        }
    }
}

class AndroidCameraCaptureBackend(
    context: Context,
) : CameraCaptureBackend {
    private val appContext = context.applicationContext

    override fun isCameraPermissionGranted(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    override fun isScreenUnlockedAndInteractive(): Boolean {
        val pm = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val km = appContext.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val interactive = pm?.isInteractive ?: false
        val locked = km?.isKeyguardLocked ?: true
        return interactive && !locked
    }

    @SuppressLint("MissingPermission")
    override fun capturePhotoJpeg(facing: String, maxWidth: Int, quality: Int): CameraCaptureBackendResult {
        val cm = appContext.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            ?: return CameraCaptureBackendResult.Failure(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, "当前设备不支持 CameraManager")

        val desiredLens = if (facing == "front") CameraCharacteristics.LENS_FACING_FRONT else CameraCharacteristics.LENS_FACING_BACK
        val cameraId = runCatching {
            cm.cameraIdList.firstOrNull { id ->
                cm.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == desiredLens
            }
        }.getOrNull() ?: return CameraCaptureBackendResult.Failure(
            ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
            "未找到可用的${if (facing == "front") "前置" else "后置"}摄像头",
        )

        val thread = HandlerThread("MuseCameraCapture").apply { start() }
        val handler = Handler(thread.looper)
        val rawJpegRef = AtomicReference<ByteArray?>(null)
        val errRef = AtomicReference<Pair<String, String>?>(null)
        val doneLatch = CountDownLatch(1)
        var cameraDevice: CameraDevice? = null
        var captureSession: CameraCaptureSession? = null
        var imageReader: ImageReader? = null

        try {
            val streamMap = cm.getCameraCharacteristics(cameraId)
                .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            val jpegSizes = streamMap?.getOutputSizes(ImageFormat.JPEG).orEmpty()
            val chosenSize = jpegSizes
                .filter { it.width >= minOf(maxWidth, 640) }
                .minByOrNull { kotlin.math.abs(it.width - maxWidth) }
                ?: jpegSizes.maxByOrNull { it.width.toLong() * it.height.toLong() }
            val captureW = chosenSize?.width ?: 1280
            val captureH = chosenSize?.height ?: 960

            val reader = ImageReader.newInstance(captureW, captureH, ImageFormat.JPEG, 1)
            imageReader = reader
            reader.setOnImageAvailableListener({ r ->
                val img = runCatching { r.acquireLatestImage() }.getOrNull() ?: return@setOnImageAvailableListener
                try {
                    val buf = img.planes[0].buffer
                    val bytes = ByteArray(buf.remaining())
                    buf.get(bytes)
                    rawJpegRef.set(bytes)
                } catch (t: Throwable) {
                    errRef.compareAndSet(null, ErrorCodes.ERR_ACTION_FAILED to "读取相机帧失败：${t.javaClass.simpleName}")
                } finally {
                    runCatching { img.close() }
                    doneLatch.countDown()
                }
            }, handler)

            cm.openCamera(
                cameraId,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        cameraDevice = camera
                        try {
                            val req = camera.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE).apply {
                                addTarget(reader.surface)
                                set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                                set(CaptureRequest.JPEG_QUALITY, quality.coerceIn(1, 100).toByte())
                            }.build()

                            val sessionCb = object : CameraCaptureSession.StateCallback() {
                                override fun onConfigured(session: CameraCaptureSession) {
                                    captureSession = session
                                    runCatching {
                                        session.capture(req, null, handler)
                                    }.onFailure { err ->
                                        errRef.compareAndSet(null, ErrorCodes.ERR_ACTION_FAILED to "触发拍照请求失败：${err.javaClass.simpleName}")
                                        doneLatch.countDown()
                                    }
                                }

                                override fun onConfigureFailed(session: CameraCaptureSession) {
                                    errRef.compareAndSet(null, ErrorCodes.ERR_ACTION_FAILED to "相机会话配置失败")
                                    doneLatch.countDown()
                                }
                            }

                            val cfg = SessionConfiguration(
                                SessionConfiguration.SESSION_REGULAR,
                                listOf(OutputConfiguration(reader.surface)),
                                { runnable -> handler.post(runnable) },
                                sessionCb,
                            )
                            camera.createCaptureSession(cfg)
                        } catch (t: Throwable) {
                            errRef.compareAndSet(null, ErrorCodes.ERR_ACTION_FAILED to "创建相机会话失败：${t.javaClass.simpleName}")
                            doneLatch.countDown()
                        }
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        errRef.compareAndSet(null, ErrorCodes.ERR_DEVICE_BUSY to "相机连接被系统中断")
                        doneLatch.countDown()
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        val code = if (error == ERROR_CAMERA_IN_USE || error == ERROR_MAX_CAMERAS_IN_USE) {
                            ErrorCodes.ERR_DEVICE_BUSY
                        } else {
                            ErrorCodes.ERR_ACTION_FAILED
                        }
                        errRef.compareAndSet(null, code to "相机硬件报错(error=$error)")
                        doneLatch.countDown()
                    }
                },
                handler,
            )

            val ok = doneLatch.await(10_000L, TimeUnit.MILLISECONDS)
            if (!ok) {
                return CameraCaptureBackendResult.Failure(ErrorCodes.ERR_RELAY_TIMEOUT, "相机拍照超时（>10s）")
            }
            errRef.get()?.let { (code, msg) ->
                return CameraCaptureBackendResult.Failure(code, msg)
            }
            val rawJpeg = rawJpegRef.get()
                ?: return CameraCaptureBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "未获取到相机图像数据")

            return compressPhotoToEnvelopeBudget(rawJpeg, maxWidth, quality)
        } catch (cae: CameraAccessException) {
            val code = if (cae.reason == CameraAccessException.CAMERA_IN_USE || cae.reason == CameraAccessException.MAX_CAMERAS_IN_USE) {
                ErrorCodes.ERR_DEVICE_BUSY
            } else {
                ErrorCodes.ERR_ACTION_FAILED
            }
            return CameraCaptureBackendResult.Failure(code, "相机访问失败：${cae.message ?: cae.javaClass.simpleName}")
        } catch (se: SecurityException) {
            return CameraCaptureBackendResult.Failure(ErrorCodes.ERR_PERMISSION_DENIED, "缺少 CAMERA 运行时权限")
        } catch (t: Throwable) {
            return CameraCaptureBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "相机拍照异常：${t.javaClass.simpleName}")
        } finally {
            runCatching { captureSession?.close() }
            runCatching { cameraDevice?.close() }
            runCatching { imageReader?.close() }
            runCatching { thread.quitSafely() }
        }
    }

    private fun compressPhotoToEnvelopeBudget(
        rawJpeg: ByteArray,
        requestedMaxWidth: Int,
        requestedQuality: Int,
    ): CameraCaptureBackendResult {
        val decoded = BitmapFactory.decodeByteArray(rawJpeg, 0, rawJpeg.size)
            ?: return CameraCaptureBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "相机 JPEG 解码失败")
        try {
            val plan = CaptureEnvelopeBudget.buildAttemptPlan(requestedMaxWidth, requestedQuality)
            var lastBytes = 0
            for ((idx, spec) in plan.withIndex()) {
                val scaled = if (decoded.width > spec.maxWidth && spec.maxWidth > 0) {
                    val targetH = ((decoded.height.toLong() * spec.maxWidth) / decoded.width).toInt().coerceAtLeast(1)
                    Bitmap.createScaledBitmap(decoded, spec.maxWidth, targetH, true)
                } else {
                    decoded
                }
                val encoded = try {
                    val baos = ByteArrayOutputStream()
                    scaled.compress(Bitmap.CompressFormat.JPEG, spec.quality, baos)
                    baos.toByteArray()
                } finally {
                    if (scaled !== decoded) {
                        scaled.recycle()
                    }
                }
                lastBytes = encoded.size
                if (encoded.size <= CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES) {
                    val outW = if (decoded.width > spec.maxWidth) spec.maxWidth else decoded.width
                    val outH = if (decoded.width > spec.maxWidth) {
                        ((decoded.height.toLong() * spec.maxWidth) / decoded.width).toInt().coerceAtLeast(1)
                    } else {
                        decoded.height
                    }
                    return CameraCaptureBackendResult.Success(
                        bytes = encoded,
                        width = outW,
                        height = outH,
                        actualMaxWidth = spec.maxWidth,
                        actualQuality = spec.quality,
                        steppedDown = idx > 0,
                    )
                }
            }
            return CameraCaptureBackendResult.Failure(
                ErrorCodes.ERR_FILE_TOO_LARGE,
                "拍照 JPEG 经自适应压缩仍超出信封上限（raw=${lastBytes}B, max_raw=${CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES}B）",
            )
        } finally {
            decoded.recycle()
        }
    }
}

class AndroidMicRecordBackend(
    context: Context,
) : MicRecordBackend {
    private val appContext = context.applicationContext

    override fun isRecordAudioPermissionGranted(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    override fun recordAudio(
        durationSec: Int,
        format: String,
        isCancelled: () -> Boolean,
    ): MicRecordBackendResult {
        val extRoot = appContext.getExternalFilesDir(null)
            ?: return MicRecordBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "应用外部存储目录不可用")
        val recDir = File(extRoot, "recordings")
        if (!recDir.exists() && !recDir.mkdirs()) {
            return MicRecordBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "无法创建录音目录")
        }
        val ext = if (format == "3gp") "3gp" else "m4a"
        val mimeType = if (format == "3gp") "audio/3gpp" else "audio/mp4"
        val outFile = File(recDir, "rec_${System.currentTimeMillis()}_${UUID.randomUUID().toString().take(8)}.$ext")

        var recorder: MediaRecorder? = null
        val startMs = System.currentTimeMillis()
        try {
            val mr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(appContext)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }
            recorder = mr
            mr.setAudioSource(MediaRecorder.AudioSource.MIC)
            if (format == "3gp") {
                mr.setOutputFormat(MediaRecorder.OutputFormat.THREE_GPP)
                mr.setAudioEncoder(MediaRecorder.AudioEncoder.AMR_NB)
            } else {
                mr.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
                mr.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
                mr.setAudioEncodingBitRate(64_000)
                mr.setAudioSamplingRate(16_000)
            }
            mr.setMaxDuration(durationSec * 1_000)
            mr.setOutputFile(outFile.absolutePath)
            mr.prepare()
            mr.start()

            val deadlineMs = System.currentTimeMillis() + durationSec * 1_000L
            while (System.currentTimeMillis() < deadlineMs) {
                if (isCancelled() || Thread.currentThread().isInterrupted) {
                    runCatching { mr.stop() }
                    runCatching { outFile.delete() }
                    return MicRecordBackendResult.Failure(ErrorCodes.ERR_EXECUTOR_PAUSED, "录音已因暂停或中断取消")
                }
                val remain = (deadlineMs - System.currentTimeMillis()).coerceAtMost(250L)
                if (remain > 0L) {
                    try {
                        Thread.sleep(remain)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        runCatching { mr.stop() }
                        runCatching { outFile.delete() }
                        return MicRecordBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "录音线程被中断")
                    }
                }
            }

            runCatching { mr.stop() }
            val actualDurationMs = (System.currentTimeMillis() - startMs).coerceAtLeast(0L)
            if (!outFile.exists() || outFile.length() <= 0L) {
                runCatching { outFile.delete() }
                return MicRecordBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "录音文件未生成或为空")
            }
            val canonical = runCatching { outFile.canonicalPath }.getOrDefault(outFile.absolutePath)
            val sha = LocalFileTransferBackend.computeFileSha256(outFile.toPath())
            return MicRecordBackendResult.Success(
                filePath = canonical,
                fileSizeBytes = outFile.length(),
                sha256 = sha,
                actualDurationMs = actualDurationMs,
                mimeType = mimeType,
            )
        } catch (se: SecurityException) {
            runCatching { outFile.delete() }
            return MicRecordBackendResult.Failure(ErrorCodes.ERR_PERMISSION_DENIED, "缺少 RECORD_AUDIO 运行时权限")
        } catch (t: Throwable) {
            runCatching { outFile.delete() }
            return MicRecordBackendResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "麦克风录音失败：${t.javaClass.simpleName}")
        } finally {
            runCatching { recorder?.release() }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Clipboard (clipboard.get / clipboard.set)
// ---------------------------------------------------------------------------

sealed class ClipboardReadResult {
    data class Content(val text: String?) : ClipboardReadResult()
    data class BackgroundRestricted(val message: String) : ClipboardReadResult()
    data class Failure(val code: String, val message: String) : ClipboardReadResult()
}

sealed class ClipboardWriteResult {
    data object Written : ClipboardWriteResult()
    data class Failure(val code: String, val message: String) : ClipboardWriteResult()
}

interface ClipboardBackend {
    fun isAppInForeground(): Boolean
    fun readPrimaryText(): ClipboardReadResult
    fun writePrimaryText(text: String, label: String, sensitive: Boolean): ClipboardWriteResult
}

object ClipboardActionHandler {
    const val ACTION_GET = "clipboard.get"
    const val ACTION_SET = "clipboard.set"

    const val MAX_GET_LENGTH: Int = 8_192
    const val MAX_SET_LENGTH: Int = 4_096
    const val MAX_LABEL_LENGTH: Int = 64

    fun executeGet(
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: ClipboardBackend,
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_GET, HighRiskCapabilitySwitch.CLIPBOARD)
        }

        // Android 10+ 后台剪贴板访问受限：明确报错需前台，绝不绕过系统限制做钩子
        if (!backend.isAppInForeground()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CLIPBOARD_BACKGROUND_RESTRICTED,
                message = "受 Android 10+ 后台剪贴板限制，读取剪贴板需要 WishGhost 处于前台（不支持后台静默读取，绝不绕过系统限制）",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("in_foreground", false)
                    put("background_restricted", true)
                },
                auditSummary = "$ACTION_GET 拒绝：后台受 Android 限制需前台 (${ErrorCodes.ERR_CLIPBOARD_BACKGROUND_RESTRICTED})",
            )
        }

        confirmOrReject(
            action = ACTION_GET,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.CLIPBOARD_ACCESS,
            targetLabel = "读取系统剪贴板",
            detail = "远端请求读取当前系统剪贴板文本：\n敏感凭据与验证码将自动脱敏，审计日志绝不记录剪贴板正文。",
        )?.let { return it }

        return when (val res = backend.readPrimaryText()) {
            is ClipboardReadResult.BackgroundRestricted -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_CLIPBOARD_BACKGROUND_RESTRICTED,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject { put("background_restricted", true) },
                auditSummary = "$ACTION_GET 拒绝：系统限制后台读剪贴板 (${ErrorCodes.ERR_CLIPBOARD_BACKGROUND_RESTRICTED})",
            )
            is ClipboardReadResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                auditSummary = "$ACTION_GET 失败：code=${res.code}",
            )
            is ClipboardReadResult.Content -> {
                val raw = res.text
                if (raw.isNullOrEmpty()) {
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        localRequiresApproval = true,
                        data = buildJsonObject {
                            put("has_content", false)
                            put("text", "")
                            put("length", 0)
                            put("truncated", false)
                            put("redacted_count", 0)
                        },
                        auditSummary = "$ACTION_GET 成功：has_content=false",
                    )
                } else {
                    val otpSuppressed = NotificationOtpDetector.isOtpNotification(title = null, text = raw)
                    val safeText: String
                    val redactedCount: Int
                    val truncated: Boolean
                    if (otpSuppressed) {
                        safeText = PersonalDataRedactor.OTP_REDACTED_PLACEHOLDER
                        redactedCount = 1
                        truncated = false
                    } else {
                        val red = SensitiveDataRedactor.redactText(raw)
                        val rText = red.text.orEmpty()
                        redactedCount = red.redactedCount
                        if (rText.length > MAX_GET_LENGTH) {
                            safeText = rText.take(MAX_GET_LENGTH) + "…"
                            truncated = true
                        } else {
                            safeText = rText
                            truncated = false
                        }
                    }
                    ActionExecutionOutcome(
                        ok = true,
                        code = ErrorCodes.OK,
                        message = "success",
                        localRequiresApproval = true,
                        redactedCount = redactedCount,
                        data = buildJsonObject {
                            put("has_content", true)
                            put("text", safeText)
                            put("length", safeText.length)
                            put("truncated", truncated)
                            put("otp_suppressed", otpSuppressed)
                            put("redacted_count", redactedCount)
                        },
                        // 审计绝不记录剪贴板正文
                        auditSummary = "$ACTION_GET 成功：has_content=true, len=${safeText.length}, truncated=$truncated, otp_suppressed=$otpSuppressed, redacted=$redactedCount",
                    )
                }
            }
        }
    }

    fun executeSet(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: ClipboardBackend,
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_SET, HighRiskCapabilitySwitch.CLIPBOARD)
        }

        val textElem = params["text"]
        if (textElem == null || textElem is JsonNull) {
            return invalidHighRiskParams(ACTION_SET, "缺少必填字符串参数 text")
        }
        val textPrim = textElem as? JsonPrimitive
        if (textPrim == null || !textPrim.isString) {
            return invalidHighRiskParams(ACTION_SET, "参数 text 必须为字符串")
        }
        val text = textPrim.content
        if (text.length > MAX_SET_LENGTH) {
            return invalidHighRiskParams(ACTION_SET, "text 长度 ${text.length} 超出上限（最大 $MAX_SET_LENGTH 字符）")
        }
        if (text.any { it == '\u0000' }) {
            return invalidHighRiskParams(ACTION_SET, "text 禁止包含 NUL 字节")
        }

        val label = if (params.containsKey("label") && params["label"] !is JsonNull) {
            val raw = (params["label"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            if (raw == null || raw.isEmpty() || raw.length > MAX_LABEL_LENGTH || raw.any { it.isISOControl() }) {
                return invalidHighRiskParams(ACTION_SET, "label 必须为 1..$MAX_LABEL_LENGTH 字符的非控制字符串")
            }
            raw
        } else {
            "WishGhost"
        }

        val sensitive = if (params.containsKey("sensitive") && params["sensitive"] !is JsonNull) {
            val prim = params["sensitive"] as? JsonPrimitive
            if (prim == null || prim.isString || prim.booleanOrNull == null) {
                return invalidHighRiskParams(ACTION_SET, "sensitive 必须为布尔值")
            }
            prim.booleanOrNull!!
        } else {
            false
        }

        val preview = SensitiveDataRedactor.redactText(text).text.orEmpty()
            .replace("\r", " ")
            .replace("\n", " ")
            .let { if (it.length > 100) it.take(99) + "…" else it }

        confirmOrReject(
            action = ACTION_SET,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.CLIPBOARD_ACCESS,
            targetLabel = "写入剪贴板（${text.length} 字符）",
            detail = "远端请求覆盖系统剪贴板：\n长度：${text.length} 字符（上限 $MAX_SET_LENGTH）\n脱敏预览：$preview\n审计日志仅记录长度与哈希，绝不落盘正文。",
        )?.let { return it }

        val textSha = ShellExecGuard.sha256Hex(text)
        return when (val res = backend.writePrimaryText(text, label, sensitive)) {
            is ClipboardWriteResult.Written -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("written", true)
                    put("length", text.length)
                    put("text_sha256", textSha)
                    put("sensitive", sensitive)
                },
                auditSummary = "$ACTION_SET 成功：len=${text.length}, sha256=${textSha.take(12)}, sensitive=$sensitive",
            )
            is ClipboardWriteResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                auditSummary = "$ACTION_SET 失败：len=${text.length}, code=${res.code}",
            )
        }
    }
}

class AndroidClipboardBackend(
    context: Context,
) : ClipboardBackend {
    private val appContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun isAppInForeground(): Boolean = ExecutorRuntimeState.isHostInForeground.value

    override fun readPrimaryText(): ClipboardReadResult {
        if (!isAppInForeground()) {
            return ClipboardReadResult.BackgroundRestricted(
                "受 Android 10+ 后台剪贴板限制，需 WishGhost 处于前台方可读取剪贴板",
            )
        }
        return runOnMainBlocking(ClipboardReadResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "读取剪贴板超时")) {
            try {
                val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    ?: return@runOnMainBlocking ClipboardReadResult.Failure(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, "系统不支持 ClipboardManager")
                if (!cm.hasPrimaryClip()) {
                    return@runOnMainBlocking ClipboardReadResult.Content(null)
                }
                val clip = cm.primaryClip
                if (clip == null || clip.itemCount <= 0) {
                    return@runOnMainBlocking ClipboardReadResult.Content(null)
                }
                val text = clip.getItemAt(0)?.coerceToText(appContext)?.toString()
                ClipboardReadResult.Content(text)
            } catch (se: SecurityException) {
                ClipboardReadResult.BackgroundRestricted("系统拒绝后台读取剪贴板：${se.javaClass.simpleName}")
            } catch (t: Throwable) {
                ClipboardReadResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "读取剪贴板失败：${t.javaClass.simpleName}")
            }
        }
    }

    override fun writePrimaryText(text: String, label: String, sensitive: Boolean): ClipboardWriteResult {
        return runOnMainBlocking(ClipboardWriteResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "写入剪贴板超时")) {
            try {
                val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    ?: return@runOnMainBlocking ClipboardWriteResult.Failure(ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE, "系统不支持 ClipboardManager")
                val clip = ClipData.newPlainText(label, text)
                if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                }
                cm.setPrimaryClip(clip)
                ClipboardWriteResult.Written
            } catch (t: Throwable) {
                ClipboardWriteResult.Failure(ErrorCodes.ERR_ACTION_FAILED, "写入剪贴板失败：${t.javaClass.simpleName}")
            }
        }
    }

    private fun <T> runOnMainBlocking(fallback: T, block: () -> T): T {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return block()
        }
        val latch = CountDownLatch(1)
        val ref = AtomicReference(fallback)
        mainHandler.post {
            try {
                ref.set(block())
            } finally {
                latch.countDown()
            }
        }
        runCatching { latch.await(3_000L, TimeUnit.MILLISECONDS) }
        return ref.get()
    }
}

// ---------------------------------------------------------------------------
// 6. Device management (device.lock & device.wipe)
// ---------------------------------------------------------------------------

sealed class DeviceAdminBackendResult {
    data class Success(val channel: String) : DeviceAdminBackendResult()
    data class Failure(val code: String, val message: String) : DeviceAdminBackendResult()
}

interface DeviceAdminBackend {
    fun lockScreen(): DeviceAdminBackendResult
    fun wipeDeviceData(wipeExternalStorage: Boolean): DeviceAdminBackendResult
}

object DeviceAdminActionHandler {
    const val ACTION_LOCK = "device.lock"
    const val ACTION_WIPE = "device.wipe"
    const val MAX_REASON_LENGTH: Int = 128

    private val forbiddenWipeBypassParams: Set<String> = setOf(
        "force",
        "skip_confirm",
        "bypass_confirm",
        "auto_arm",
        "arm",
        "passphrase",
        "confirm_code",
        "wipe_reset_protection_data",
    )

    fun executeLock(
        isSwitchEnabled: () -> Boolean,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: DeviceAdminBackend,
    ): ActionExecutionOutcome {
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_LOCK, HighRiskCapabilitySwitch.DEVICE_ADMIN)
        }

        confirmOrReject(
            action = ACTION_LOCK,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.DEVICE_ADMIN,
            targetLabel = "立即锁定屏幕",
            detail = "远端请求立即锁屏（经 Dhizuku / 无障碍全局锁屏 / Shizuku 执行）。",
        )?.let { return it }

        return when (val res = backend.lockScreen()) {
            is DeviceAdminBackendResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("locked", true)
                    put("channel", res.channel)
                },
                auditSummary = "$ACTION_LOCK 成功：channel=${res.channel}",
            )
            is DeviceAdminBackendResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject { put("locked", false) },
                auditSummary = "$ACTION_LOCK 失败：code=${res.code}",
            )
        }
    }

    /**
     * `device.wipe` 双重默认关闭 + 时效本地预武装 + 逐次确认档 + 二次口令本地确认完整链路：
     * 1. 拒绝任何试图绕过确认/自动武装的参数；
     * 2. 第一重硬闸：`DEVICE_ADMIN` 本地开关必须开启（默认关 -> ERR_HIGH_RISK_SWITCH_DISABLED）；
     * 3. 第二重硬闸：`WipeArmStateManager` 必须已由手机 UI 人工预先武装且未过期（默认关 -> ERR_WIPE_NOT_ARMED），远程单方永不能触发擦除；
     * 4. 第三重硬闸：触发手机本地确认弹窗并要求手工输入预武装生成的二次确认口令；任一失败/拒绝/超时立即撤防；
     * 5. 单次消费武装状态后执行 Dhizuku DevicePolicyManager.wipeData，审计绝不记录口令明文。
     */
    fun executeWipe(
        params: JsonObject,
        isSwitchEnabled: () -> Boolean,
        wipeArmManager: WipeArmStateManager,
        sensitiveConfirmGate: SensitiveConfirmationGate?,
        backend: DeviceAdminBackend,
        nowMsProvider: () -> Long = { System.currentTimeMillis() },
    ): ActionExecutionOutcome {
        // 0. 严禁任何远端旁路/自武装参数
        val forbidden = forbiddenWipeBypassParams.firstOrNull { key ->
            params.containsKey(key) && params[key] !is JsonNull
        }
        if (forbidden != null) {
            return invalidHighRiskParams(ACTION_WIPE, "禁止传入旁路或自武装参数：$forbidden")
        }

        // 1. 第一重开关硬拒绝（默认关闭）
        if (!isSwitchEnabled()) {
            return highRiskSwitchDisabledOutcome(ACTION_WIPE, HighRiskCapabilitySwitch.DEVICE_ADMIN)
        }

        // 2. 第二重本地 UI 预武装与时效硬拒绝（默认未武装；远程单方永不能触发擦除）
        val activeArm = wipeArmManager.currentActiveArm()
        if (activeArm == null) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_WIPE_NOT_ARMED,
                message = "设备擦除未在手机本地 UI 预先武装或武装已过期；远程单方永远不能触发擦除",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("wiped", false)
                    put("armed", false)
                    put("switch_enabled", true)
                },
                auditSummary = "$ACTION_WIPE 硬拒绝：本地未预先武装或已过期 (${ErrorCodes.ERR_WIPE_NOT_ARMED})",
            )
        }

        val reason = if (params.containsKey("reason") && params["reason"] !is JsonNull) {
            val raw = (params["reason"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
            if (raw == null || raw.isEmpty() || raw.length > MAX_REASON_LENGTH || raw.any { it.isISOControl() }) {
                return invalidHighRiskParams(ACTION_WIPE, "reason 必须为 1..$MAX_REASON_LENGTH 字符的非控制字符串")
            }
            raw
        } else {
            "remote_confirmed_wipe"
        }

        val wipeExternal = if (params.containsKey("wipe_external_storage") && params["wipe_external_storage"] !is JsonNull) {
            val prim = params["wipe_external_storage"] as? JsonPrimitive
            if (prim == null || prim.isString || prim.booleanOrNull == null) {
                return invalidHighRiskParams(ACTION_WIPE, "wipe_external_storage 必须为布尔值")
            }
            prim.booleanOrNull!!
        } else {
            false
        }

        // 3. 第三重：主屏确认档 + 二次口令式本地确认（必须由用户在手机主屏亲自输入预武装口令）
        val remainingSec = (activeArm.remainingMs(nowMsProvider()) / 1_000L).coerceAtLeast(1L)
        val confirmReject = confirmOrReject(
            action = ACTION_WIPE,
            gate = sensitiveConfirmGate,
            category = SensitiveActionCategory.DEVICE_ADMIN,
            targetLabel = "高危：擦除整机数据（恢复出厂）",
            detail = "警告：此操作将不可逆地擦除设备全部数据！\n原因：$reason · 含外部存储：$wipeExternal · 预武装剩余约 ${remainingSec} 秒\n请在下方输入本次本地预武装生成的二次确认口令后方可放行。",
            requiredPassphrase = activeArm.passphrase,
        )
        if (confirmReject != null) {
            // 任何拒绝、超时或不可用均立即解除武装，防止重放重试
            wipeArmManager.disarm()
            return confirmReject.copy(
                data = buildJsonObject {
                    put("wiped", false)
                    put("armed", false)
                    put("disarmed_on_reject", true)
                },
            )
        }

        // 4. 二次复核开关与单次消费预武装状态（防止弹窗期间过期或被本地撤防）
        if (!isSwitchEnabled()) {
            wipeArmManager.disarm()
            return highRiskSwitchDisabledOutcome(ACTION_WIPE, HighRiskCapabilitySwitch.DEVICE_ADMIN)
        }
        val consumedArm = wipeArmManager.consumeActiveArm()
        if (consumedArm == null || consumedArm.passphrase != activeArm.passphrase) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_WIPE_NOT_ARMED,
                message = "二次确认期间本地擦除武装已过期或被撤销，已安全中止擦除",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("wiped", false)
                    put("armed", false)
                },
                auditSummary = "$ACTION_WIPE 中止：确认后武装已过期或撤防 (${ErrorCodes.ERR_WIPE_NOT_ARMED})",
            )
        }

        // 5. 经 Dhizuku DevicePolicyManager 执行设备擦除（绝不记录口令明文）
        return when (val res = backend.wipeDeviceData(wipeExternal)) {
            is DeviceAdminBackendResult.Success -> ActionExecutionOutcome(
                ok = true,
                code = ErrorCodes.OK,
                message = "success",
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("wiped", true)
                    put("channel", res.channel)
                    put("wipe_external_storage", wipeExternal)
                    put("passphrase_verified", true)
                },
                auditSummary = "$ACTION_WIPE 已提交：channel=${res.channel}, wipe_external=$wipeExternal, passphrase_verified=true",
            )
            is DeviceAdminBackendResult.Failure -> ActionExecutionOutcome(
                ok = false,
                code = res.code,
                message = res.message,
                localRequiresApproval = true,
                data = buildJsonObject {
                    put("wiped", false)
                    put("armed", false)
                    put("passphrase_verified", true)
                },
                auditSummary = "$ACTION_WIPE 失败：code=${res.code}, passphrase_verified=true",
            )
        }
    }
}

class AndroidDeviceAdminBackend : DeviceAdminBackend {
    override fun lockScreen(): DeviceAdminBackendResult {
        if (DhizukuManager.currentStatus() == DhizukuStatus.AUTHORIZED) {
            when (val res = DhizukuManager.lockDeviceNow()) {
                is DhizukuOperationResult.Success -> return DeviceAdminBackendResult.Success("dhizuku")
                is DhizukuOperationResult.Failure -> Unit
            }
        }
        val a11y = ExecutorRuntimeState.currentAccessibilityService()
        if (a11y != null) {
            if (a11y.performSupportedGlobalAction(SupportedGlobalAction.LOCK_SCREEN) is GlobalActionExecutionResult.Success) {
                return DeviceAdminBackendResult.Success("accessibility")
            }
        }
        if (ShizukuManager.currentStatus() == ShizukuStatus.READY) {
            val keyRes = ShizukuManager.injectKey(UiSnapshotRegistry.DEFAULT_DISPLAY_ID, KeyEvent.KEYCODE_SLEEP)
            if (keyRes is ShizukuOperationResult.Success) {
                return DeviceAdminBackendResult.Success("shizuku")
            }
        }
        return DeviceAdminBackendResult.Failure(
            ErrorCodes.ERR_UNSUPPORTED_ON_DEVICE,
            "无法锁屏：Dhizuku 未授权、无障碍服务未绑定且 Shizuku 不可用（不返回假成功）",
        )
    }

    override fun wipeDeviceData(wipeExternalStorage: Boolean): DeviceAdminBackendResult {
        val status = DhizukuManager.currentStatus()
        if (status != DhizukuStatus.AUTHORIZED) {
            return DeviceAdminBackendResult.Failure(
                ErrorCodes.ERR_DHIZUKU_INACTIVE,
                "Dhizuku Device Owner 未授权（${status.wireValue}），无法执行设备擦除",
            )
        }
        val flags = if (wipeExternalStorage) DevicePolicyManager.WIPE_EXTERNAL_STORAGE else 0
        return when (val res = DhizukuManager.wipeDeviceData(flags)) {
            is DhizukuOperationResult.Success -> DeviceAdminBackendResult.Success("dhizuku")
            is DhizukuOperationResult.Failure -> DeviceAdminBackendResult.Failure(res.code, res.message)
        }
    }
}

// ---------------------------------------------------------------------------
// Unified Batch 4 High-Risk Action Executor Facade
// ---------------------------------------------------------------------------

interface HighRiskActionExecutor {
    fun executeHighRiskAction(action: String, params: JsonObject): ActionExecutionOutcome
}

class HighRiskActionHandlers(
    private val switchEnabledProvider: (HighRiskCapabilitySwitch) -> Boolean = { ExecutorRuntimeState.isHighRiskSwitchEnabled(it) },
    private val wipeArmManager: WipeArmStateManager = ExecutorRuntimeState.wipeArmStateManager,
    private val sensitiveConfirmGate: SensitiveConfirmationGate? = null,
    private val shizukuShellOps: ShizukuShellExecOperations = ShizukuManager,
    private val personalDataBackend: PersonalDataBackend? = null,
    private val telephonyBackend: TelephonyBackend? = null,
    private val cameraBackend: CameraCaptureBackend? = null,
    private val micBackend: MicRecordBackend? = null,
    private val clipboardBackend: ClipboardBackend? = null,
    private val deviceAdminBackend: DeviceAdminBackend = AndroidDeviceAdminBackend(),
    private val isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
) : HighRiskActionExecutor {

    override fun executeHighRiskAction(action: String, params: JsonObject): ActionExecutionOutcome {
        if (isPausedProvider()) {
            return ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_EXECUTOR_PAUSED,
                message = "执行器已处于一键停用状态，拒绝执行 $action",
                localRequiresApproval = true,
                auditSummary = "$action 拦截：${ErrorCodes.ERR_EXECUTOR_PAUSED}",
            )
        }

        return when (action) {
            ShellExecActionHandler.ACTION -> ShellExecActionHandler.execute(
                params = params,
                isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.SHELL_EXEC) },
                sensitiveConfirmGate = sensitiveConfirmGate,
                shizukuOps = shizukuShellOps,
            )
            PersonalDataActionHandler.ACTION_SMS_LIST -> {
                val backend = personalDataBackend
                    ?: return backendUnavailable(action, "个人数据后端未初始化")
                PersonalDataActionHandler.executeSmsList(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.PERSONAL_DATA) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                )
            }
            PersonalDataActionHandler.ACTION_CONTACTS -> {
                val backend = personalDataBackend
                    ?: return backendUnavailable(action, "个人数据后端未初始化")
                PersonalDataActionHandler.executeContacts(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.PERSONAL_DATA) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                )
            }
            PersonalDataActionHandler.ACTION_CALENDAR -> {
                val backend = personalDataBackend
                    ?: return backendUnavailable(action, "个人数据后端未初始化")
                PersonalDataActionHandler.executeCalendar(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.PERSONAL_DATA) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                    nowMsProvider = nowMsProvider,
                )
            }
            TelephonyActionHandler.ACTION_CALL -> {
                val backend = telephonyBackend
                    ?: return backendUnavailable(action, "通信后端未初始化")
                TelephonyActionHandler.executeCall(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.TELEPHONY) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                )
            }
            TelephonyActionHandler.ACTION_SMS_SEND -> {
                val backend = telephonyBackend
                    ?: return backendUnavailable(action, "通信后端未初始化")
                TelephonyActionHandler.executeSmsSend(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.TELEPHONY) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                )
            }
            SensorCaptureActionHandler.ACTION_CAMERA_CAPTURE -> {
                val backend = cameraBackend
                    ?: return backendUnavailable(action, "相机后端未初始化")
                SensorCaptureActionHandler.executeCameraCapture(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.SENSOR_CAPTURE) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                )
            }
            SensorCaptureActionHandler.ACTION_MIC_RECORD -> {
                val backend = micBackend
                    ?: return backendUnavailable(action, "麦克风后端未初始化")
                SensorCaptureActionHandler.executeMicRecord(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.SENSOR_CAPTURE) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                    isPausedProvider = isPausedProvider,
                )
            }
            ClipboardActionHandler.ACTION_GET -> {
                val backend = clipboardBackend
                    ?: return backendUnavailable(action, "剪贴板后端未初始化")
                ClipboardActionHandler.executeGet(
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.CLIPBOARD) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                )
            }
            ClipboardActionHandler.ACTION_SET -> {
                val backend = clipboardBackend
                    ?: return backendUnavailable(action, "剪贴板后端未初始化")
                ClipboardActionHandler.executeSet(
                    params = params,
                    isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.CLIPBOARD) },
                    sensitiveConfirmGate = sensitiveConfirmGate,
                    backend = backend,
                )
            }
            DeviceAdminActionHandler.ACTION_LOCK -> DeviceAdminActionHandler.executeLock(
                isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.DEVICE_ADMIN) },
                sensitiveConfirmGate = sensitiveConfirmGate,
                backend = deviceAdminBackend,
            )
            DeviceAdminActionHandler.ACTION_WIPE -> DeviceAdminActionHandler.executeWipe(
                params = params,
                isSwitchEnabled = { switchEnabledProvider(HighRiskCapabilitySwitch.DEVICE_ADMIN) },
                wipeArmManager = wipeArmManager,
                sensitiveConfirmGate = sensitiveConfirmGate,
                backend = deviceAdminBackend,
                nowMsProvider = nowMsProvider,
            )
            else -> ActionExecutionOutcome(
                ok = false,
                code = ErrorCodes.ERR_UNSUPPORTED_ACTION,
                message = "不支持的高风险动作：$action",
                localRequiresApproval = true,
                auditSummary = "$action 拒绝：${ErrorCodes.ERR_UNSUPPORTED_ACTION}",
            )
        }
    }

    private fun backendUnavailable(action: String, message: String): ActionExecutionOutcome =
        ActionExecutionOutcome(
            ok = false,
            code = ErrorCodes.ERR_ACTION_FAILED,
            message = "$action 失败：$message",
            localRequiresApproval = true,
            auditSummary = "$action 失败：$message",
        )

    companion object {
        fun createAndroid(
            context: Context,
            sensitiveConfirmGate: SensitiveConfirmationGate,
            switchEnabledProvider: (HighRiskCapabilitySwitch) -> Boolean = {
                ExecutorRuntimeState.isHighRiskSwitchEnabled(it)
            },
            wipeArmManager: WipeArmStateManager = ExecutorRuntimeState.wipeArmStateManager,
            isPausedProvider: () -> Boolean = { ExecutorRuntimeState.isPaused.value },
        ): HighRiskActionHandlers {
            val appCtx = context.applicationContext
            return HighRiskActionHandlers(
                switchEnabledProvider = switchEnabledProvider,
                wipeArmManager = wipeArmManager,
                sensitiveConfirmGate = sensitiveConfirmGate,
                shizukuShellOps = ShizukuManager,
                personalDataBackend = AndroidPersonalDataBackend(appCtx),
                telephonyBackend = AndroidTelephonyBackend(appCtx),
                cameraBackend = AndroidCameraCaptureBackend(appCtx),
                micBackend = AndroidMicRecordBackend(appCtx),
                clipboardBackend = AndroidClipboardBackend(appCtx),
                deviceAdminBackend = AndroidDeviceAdminBackend(),
                isPausedProvider = isPausedProvider,
            )
        }
    }
}
