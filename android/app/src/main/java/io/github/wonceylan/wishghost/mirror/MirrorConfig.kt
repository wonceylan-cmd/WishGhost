package io.github.wonceylan.wishghost.mirror

import io.github.wonceylan.wishghost.crypto.CryptoConstants
import io.github.wonceylan.wishghost.shizuku.HiddenApiSupport
import java.io.File

/**
 * 围观镜像 H.264 编码器配置（包一：默认 720p 档、15-24fps 可调，默认 20fps）。
 *
 * 硬约束：
 * - 开关默认关，未开启时绝不创建编码器、EGL 上下文或后台线程；
 * - 仅允许镜像虚拟副屏（displayId > 0），主屏 displayId=0 在接口入口硬拒绝；
 * - 默认不设置 repeat-previous-frame，配合 SurfaceTexture 仅在有新帧时送显，
 *   实现「画面不变不产生新帧」；如调用方显式指定正数 repeatPreviousFrameAfterUs 才启用；
 * - 默认分片大小适配现有加密信封上限（CryptoConstants.MAX_ENVELOPE_BYTES = 256 KiB）。
 */
data class MirrorEncoderConfig(
    val width: Int = DEFAULT_WIDTH,
    val height: Int = DEFAULT_HEIGHT,
    val fps: Int = DEFAULT_FPS,
    val bitrateBps: Int = DEFAULT_BITRATE_BPS,
    val iFrameIntervalSec: Int = DEFAULT_IFRAME_INTERVAL_SEC,
    val repeatPreviousFrameAfterUs: Long? = null,
    val maxChunkRawBytes: Int = DEFAULT_MAX_CHUNK_RAW_BYTES,
    val autoOffTimeoutMs: Long = DEFAULT_AUTO_OFF_TIMEOUT_MS,
) {
    /** 相邻两帧送入编码器的最小间隔（纳秒），用于将高刷新率虚拟屏限频至目标 fps。 */
    val minFrameIntervalNs: Long
        get() = 1_000_000_000L / fps.coerceAtLeast(1)

    fun validate() {
        require(width in MIN_DIMENSION..MAX_DIMENSION) {
            "镜像编码宽度超出范围 [$MIN_DIMENSION, $MAX_DIMENSION]: $width"
        }
        require(height in MIN_DIMENSION..MAX_DIMENSION) {
            "镜像编码高度超出范围 [$MIN_DIMENSION, $MAX_DIMENSION]: $height"
        }
        require(width % 2 == 0 && height % 2 == 0) {
            "H.264 YUV420 编码要求宽高均为偶数: ${width}x$height"
        }
        require(fps in MIN_FPS..MAX_FPS) {
            "镜像帧率超出范围 [$MIN_FPS, $MAX_FPS]: $fps"
        }
        require(bitrateBps in MIN_BITRATE_BPS..MAX_BITRATE_BPS) {
            "镜像码率超出范围 [$MIN_BITRATE_BPS, $MAX_BITRATE_BPS]: $bitrateBps"
        }
        require(iFrameIntervalSec in MIN_IFRAME_INTERVAL_SEC..MAX_IFRAME_INTERVAL_SEC) {
            "关键帧间隔超出范围 [$MIN_IFRAME_INTERVAL_SEC, $MAX_IFRAME_INTERVAL_SEC]: $iFrameIntervalSec"
        }
        if (repeatPreviousFrameAfterUs != null) {
            require(repeatPreviousFrameAfterUs > 0L) {
                "repeatPreviousFrameAfterUs 必须为正数或 null（null 表示画面不变不产帧）: $repeatPreviousFrameAfterUs"
            }
        }
        val safeCeiling = H264Chunker.computeSafeMaxRawChunkBytes()
        require(maxChunkRawBytes in 1..safeCeiling) {
            "maxChunkRawBytes ($maxChunkRawBytes) 超出当前信封上限安全范围 [1, $safeCeiling] " +
                "(MAX_ENVELOPE_BYTES=${CryptoConstants.MAX_ENVELOPE_BYTES})"
        }
        require(autoOffTimeoutMs == AUTO_OFF_NEVER_TIMEOUT_MS || autoOffTimeoutMs > 0L) {
            "autoOffTimeoutMs 必须大于 0 或等于 $AUTO_OFF_NEVER_TIMEOUT_MS（永不自动关闭）: $autoOffTimeoutMs"
        }
    }

    companion object {
        const val DEFAULT_WIDTH = 720
        const val DEFAULT_HEIGHT = 1280
        const val DEFAULT_MAX_LONG_SIDE = 1280
        const val DEFAULT_FPS = 20
        const val RECOMMENDED_MIN_FPS = 15
        const val RECOMMENDED_MAX_FPS = 24
        const val DEFAULT_BITRATE_BPS = 2_000_000
        const val DEFAULT_IFRAME_INTERVAL_SEC = 2
        const val DEFAULT_AUTO_OFF_TIMEOUT_MS = 30L * 60L * 1000L // 默认 30 分钟自动关闭
        const val AUTO_OFF_NEVER_MINUTES = 0 // 特殊值 0 表示永不自动关闭
        const val AUTO_OFF_NEVER_TIMEOUT_MS = 0L // 特殊值 0L 表示永不自动关闭

        // 96 KiB 原始 H.264 分片经「内层 data_b64 + 外层 AES-GCM 密文 Base64」双重膨胀后约 176 KiB < 256 KiB
        const val DEFAULT_MAX_CHUNK_RAW_BYTES = 96 * 1024

        const val MIN_DIMENSION = 240
        const val MAX_DIMENSION = 1920
        const val MIN_FPS = 1
        const val MAX_FPS = 30
        const val MIN_BITRATE_BPS = 200_000
        const val MAX_BITRATE_BPS = 8_000_000
        const val MIN_IFRAME_INTERVAL_SEC = 1
        const val MAX_IFRAME_INTERVAL_SEC = 10

        val AUTO_OFF_TIMEOUT_PRESETS_MINUTES: List<Int> = listOf(15, 30, 60, AUTO_OFF_NEVER_MINUTES)

        /**
         * 校验虚拟屏 displayId 是否允许开启镜像：硬拒绝主屏（displayId <= 0）。
         */
        fun requireMirrorableDisplayId(displayId: Int) {
            require(displayId > HiddenApiSupport.DEFAULT_DISPLAY_ID) {
                "禁止镜像主屏或无效 displayId=$displayId（仅允许虚拟副屏 displayId > 0）"
            }
        }

        /**
         * 等比缩放并按 2 像素对齐（H.264 YUV420 要求），不放大源画面。
         */
        fun fitSize(
            srcWidth: Int,
            srcHeight: Int,
            maxLongSide: Int = DEFAULT_MAX_LONG_SIDE,
        ): Pair<Int, Int> {
            require(srcWidth > 0 && srcHeight > 0) { "源分辨率必须大于 0: ${srcWidth}x$srcHeight" }
            require(maxLongSide >= MIN_DIMENSION) { "maxLongSide 必须 >= $MIN_DIMENSION: $maxLongSide" }

            val longSide = maxOf(srcWidth, srcHeight)
            val scale = if (longSide > maxLongSide) maxLongSide.toDouble() / longSide.toDouble() else 1.0
            val rawW = (srcWidth * scale).toInt().coerceAtLeast(2)
            val rawH = (srcHeight * scale).toInt().coerceAtLeast(2)
            // 向下对齐到偶数，确保不超出目标长边且符合编码器宏块对齐要求
            val alignedW = (rawW and 1.inv()).coerceAtLeast(2)
            val alignedH = (rawH and 1.inv()).coerceAtLeast(2)
            return alignedW to alignedH
        }

        /**
         * 基于源虚拟屏尺寸生成默认 720p 档编码配置。
         */
        fun forSourceDisplay(
            srcWidth: Int,
            srcHeight: Int,
            fps: Int = DEFAULT_FPS,
            bitrateBps: Int = DEFAULT_BITRATE_BPS,
            maxLongSide: Int = DEFAULT_MAX_LONG_SIDE,
            repeatPreviousFrameAfterUs: Long? = null,
        ): MirrorEncoderConfig {
            val (targetW, targetH) = fitSize(srcWidth, srcHeight, maxLongSide)
            return MirrorEncoderConfig(
                width = targetW,
                height = targetH,
                fps = fps,
                bitrateBps = bitrateBps,
                repeatPreviousFrameAfterUs = repeatPreviousFrameAfterUs,
            )
        }
    }
}

/**
 * 编码器输出消费端抽象：
 * - 包一实现 [LocalFileMirrorSink] 本地落盘 `.h264`；
 * - 包三可无改动接入加密分片推流 Sink（通过 [H264Chunker] 切分并走现有盲中继）。
 */
interface MirrorOutputSink : AutoCloseable {
    fun onConfigData(spsPpsAnnexB: ByteArray, timestampUs: Long) {}
    fun onEncodedFrame(annexBData: ByteArray, presentationTimeUs: Long, isKeyFrame: Boolean)
    fun onError(error: Throwable) {}
    override fun close() {}
}

enum class MirrorSessionState {
    OFF,
    STARTING,
    RUNNING,
    STOPPING,
    ERROR,
}

data class MirrorSessionSnapshot(
    val displayId: Int,
    val state: MirrorSessionState,
    val config: MirrorEncoderConfig? = null,
    val encodedFrameCount: Long = 0L,
    val encodedBytes: Long = 0L,
    val keyFrameCount: Long = 0L,
    val skippedByPacingCount: Long = 0L,
    val lastKeyFrameTimestampUs: Long? = null,
    val outputPath: String? = null,
    val stopReason: String? = null,
    val lastError: String? = null,
)

/**
 * 面向包二（本地 UI 开关 + 通知栏常驻 + 自动关闭）与包三（盲中继推流）的镜像会话控制契约。
 *
 * 硬约束：
 * - 本接口仅限本地用户开关流程调用，禁止在远程/MCP action handler 中暴露开启镜像能力；
 * - 关着（默认 [MirrorSessionState.OFF]）时不创建编码器、EGL 或任何线程。
 */
interface MirrorController {
    fun isRunning(): Boolean
    fun start(
        displayId: Int,
        config: MirrorEncoderConfig,
        outputSink: MirrorOutputSink,
    ): Boolean

    fun startToLocalFile(
        displayId: Int,
        outputFile: File,
        config: MirrorEncoderConfig = MirrorEncoderConfig(),
    ): Boolean

    fun stop(reason: String = "manual")
    fun requestKeyFrame(): Boolean
    fun snapshot(): MirrorSessionSnapshot
}
