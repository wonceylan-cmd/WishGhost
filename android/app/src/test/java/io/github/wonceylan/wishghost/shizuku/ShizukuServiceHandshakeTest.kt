package io.github.wonceylan.wishghost.shizuku

import android.os.ParcelFileDescriptor
import android.os.RemoteException
import io.github.wonceylan.wishghost.mirror.MirrorEncoderConfig
import io.github.wonceylan.wishghost.mirror.MirrorPipeEndpoint
import io.github.wonceylan.wishghost.mirror.NoOpMirrorSinkFactory
import io.github.wonceylan.wishghost.mirror.ShizukuMirrorIpcBridge
import io.github.wonceylan.wishghost.mirror.ShizukuMirrorSessionBackend
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.lang.reflect.Proxy

class ShizukuServiceHandshakeTest {

    private fun fakeService(
        versionProvider: () -> Int,
        capabilitiesProvider: () -> Array<String>? = { ShizukuServiceContract.SUPPORTED_CAPABILITIES.toTypedArray() },
        pingProvider: () -> String = { "pong:ver=${ShizukuServiceContract.USER_SERVICE_VERSION},uid=2000,pkg=com.android.shell,displays=0" },
        startMirrorResult: Boolean = false,
    ): IMuseShizukuService {
        return Proxy.newProxyInstance(
            IMuseShizukuService::class.java.classLoader,
            arrayOf(IMuseShizukuService::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getServiceVersion" -> versionProvider()
                "getCapabilities" -> capabilitiesProvider()
                "ping" -> pingProvider()
                "startMirrorWithPipe" -> startMirrorResult
                "asBinder" -> null
                "toString" -> "FakeIMuseShizukuService"
                "hashCode" -> 0
                "equals" -> false
                else -> when (method.returnType) {
                    java.lang.Boolean.TYPE -> false
                    java.lang.Integer.TYPE -> 0
                    java.lang.Long.TYPE -> 0L
                    else -> null
                }
            }
        } as IMuseShizukuService
    }

    @Test
    fun `handshake succeeds when service version matches expected version and returns capabilities and ping version`() {
        val expected = ShizukuServiceContract.USER_SERVICE_VERSION
        val service = fakeService(
            versionProvider = { expected },
            capabilitiesProvider = {
                arrayOf(
                    ShizukuServiceContract.CAP_PING_V2,
                    ShizukuServiceContract.CAP_VERSION_HANDSHAKE,
                    ShizukuServiceContract.CAP_MIRROR_PIPE,
                    ShizukuServiceContract.CAP_MIRROR_OVERLAY,
                )
            },
            pingProvider = { "pong:ver=$expected,uid=2000,pkg=com.android.shell,displays=1" },
        )

        val result = ShizukuServiceHandshakeEvaluator.performHandshake(service, expectedVersion = expected)

        assertEquals(UserServiceHandshakeStatus.MATCHED, result.status)
        assertTrue(result.isMatched)
        assertEquals(expected, result.serviceVersion)
        assertEquals(expected, result.expectedVersion)
        assertNull(result.errorCode)
        assertTrue(result.supports(ShizukuServiceContract.CAP_MIRROR_PIPE))
        assertTrue(result.supports(ShizukuServiceContract.CAP_VERSION_HANDSHAKE))
        assertNotNull(result.pingResponse)
        assertTrue(result.pingResponse!!.contains("ver=$expected"))
        assertNull(
            ShizukuServiceHandshakeEvaluator.checkHandshakeCompatibility(
                handshake = result,
                requiredCapability = ShizukuServiceContract.CAP_MIRROR_PIPE,
            ),
        )
    }

    @Test
    fun `handshake reports explicit mismatch message when service version differs from expected`() {
        val service = fakeService(
            versionProvider = { 14 },
            capabilitiesProvider = { arrayOf(ShizukuServiceContract.CAP_VIRTUAL_DISPLAY) },
            pingProvider = { "pong:ver=14,uid=2000,pkg=com.android.shell,displays=0" },
        )

        val result = ShizukuServiceHandshakeEvaluator.performHandshake(service, expectedVersion = 16)

        assertEquals(UserServiceHandshakeStatus.VERSION_MISMATCH, result.status)
        assertFalse(result.isMatched)
        assertEquals(14, result.serviceVersion)
        assertEquals(16, result.expectedVersion)
        assertEquals(ShizukuStatusResolver.CODE_VERSION_MISMATCH, result.errorCode)
        assertEquals("服务版本 14，应用需要 16，请重启服务/更新", result.message)

        val capFailure = ShizukuServiceHandshakeEvaluator.checkHandshakeCompatibility(
            handshake = result,
            requiredCapability = ShizukuServiceContract.CAP_MIRROR_PIPE,
        )
        assertNotNull(capFailure)
        assertEquals(ShizukuStatusResolver.CODE_VERSION_MISMATCH, capFailure!!.code)
        assertTrue(capFailure.message.contains("服务版本 14，应用需要 16"))
        assertTrue(capFailure.message.contains("请重启服务/更新"))
        assertTrue(capFailure.message.contains(ShizukuServiceContract.CAP_MIRROR_PIPE))
    }

    @Test
    fun `handshake reports legacy no-version message when old service returns zero or throws unknown transaction`() {
        // 场景 A：旧 Stub 未知事务码静默返回 false -> AIDL Proxy 读到默认 0
        val silentZeroService = fakeService(
            versionProvider = { 0 },
            pingProvider = { "pong:uid=2000,pkg=com.android.shell,displays=0" },
        )
        val resZero = ShizukuServiceHandshakeEvaluator.performHandshake(silentZeroService, expectedVersion = 16)
        assertEquals(UserServiceHandshakeStatus.LEGACY_NO_VERSION, resZero.status)
        assertNull(resZero.serviceVersion)
        assertEquals(ShizukuStatusResolver.CODE_LEGACY_SERVICE, resZero.errorCode)
        assertEquals("服务过旧无版本回报，请重启服务", resZero.message)
        assertEquals("pong:uid=2000,pkg=com.android.shell,displays=0", resZero.pingResponse)

        // 场景 B：旧服务抛出 NoSuchMethodError（无此方法）
        val missingMethodService = fakeService(
            versionProvider = { throw NoSuchMethodError("IMuseShizukuService.getServiceVersion") },
        )
        val resMissing = ShizukuServiceHandshakeEvaluator.performHandshake(missingMethodService, expectedVersion = 16)
        assertEquals(UserServiceHandshakeStatus.LEGACY_NO_VERSION, resMissing.status)
        assertEquals(ShizukuStatusResolver.CODE_LEGACY_SERVICE, resMissing.errorCode)
        assertEquals("服务过旧无版本回报，请重启服务", resMissing.message)

        // 场景 C：旧服务/新守卫抛出 unknown transaction 异常
        // JVM android.jar stub 会吞掉 RemoteException(String) 的构造消息，显式覆写 message 还原真机语义
        val unknownTxService = fakeService(
            versionProvider = {
                throw object : RemoteException("unknown transaction code 35") {
                    override val message: String = "unknown transaction code 35"
                }
            },
        )
        val resUnknownTx = ShizukuServiceHandshakeEvaluator.performHandshake(unknownTxService, expectedVersion = 16)
        assertEquals(UserServiceHandshakeStatus.LEGACY_NO_VERSION, resUnknownTx.status)
        assertEquals(ShizukuStatusResolver.CODE_LEGACY_SERVICE, resUnknownTx.errorCode)
        assertEquals("服务过旧无版本回报，请重启服务", resUnknownTx.message)

        // 场景 C2：DeadObjectException 等真实掉线异常应归为 FAILED 而非误判旧服务
        val deadService = fakeService(
            versionProvider = { throw android.os.DeadObjectException() },
        )
        val resDead = ShizukuServiceHandshakeEvaluator.performHandshake(deadService, expectedVersion = 16)
        assertEquals(UserServiceHandshakeStatus.FAILED, resDead.status)
        assertEquals(io.github.wonceylan.wishghost.guard.ErrorCodes.ERR_SHIZUKU_INACTIVE, resDead.errorCode)

        // 场景 D：旧服务通过 ShizukuServiceBridge.handshake() 返回明确 Failure
        var recordedError: Pair<String, String>? = null
        val bridge = ShizukuServiceBridge(
            refreshStatusProvider = { ShizukuStatus.READY },
            serviceProvider = { silentZeroService },
            onError = { code, msg, _ -> recordedError = code to msg },
            onHandshakeResult = { result ->
                recordedError = (result.errorCode ?: "") to (result.message ?: "")
            },
            expectedServiceVersion = 16,
        )
        val bridgeHs = bridge.handshake()
        assertTrue(bridgeHs is ShizukuOperationResult.Failure)
        val failure = bridgeHs as ShizukuOperationResult.Failure
        assertEquals(ShizukuStatusResolver.CODE_LEGACY_SERVICE, failure.code)
        assertEquals("服务过旧无版本回报，请重启服务", failure.message)
        assertEquals(ShizukuStatusResolver.CODE_LEGACY_SERVICE to "服务过旧无版本回报，请重启服务", recordedError)
    }

    private fun dummyBackend(): VirtualDisplayBackend = object : VirtualDisplayBackend {
        override fun processUid(): Int = 2000
        override fun fakePackageName(): String = "com.android.shell"
        override fun createVirtualDisplay(
            name: String,
            width: Int,
            height: Int,
            densityDpi: Int,
            flags: Int,
        ): VirtualDisplayHandle = throw UnsupportedOperationException()
        override fun displayExists(displayId: Int): Boolean = false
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
        override fun shutdown() = Unit
    }

    @Test
    fun `core ping includes version and transaction guard records explicit error for unknown codes`() {
        val core = MuseShizukuServiceCore(backend = dummyBackend())

        val ping = core.ping()
        assertTrue("ping 应包含 pong: 前缀: $ping", ping.startsWith("pong:"))
        assertTrue(
            "ping 应包含 ver=${ShizukuServiceContract.USER_SERVICE_VERSION}: $ping",
            ping.contains("ver=${ShizukuServiceContract.USER_SERVICE_VERSION}"),
        )
        assertEquals(ShizukuServiceContract.USER_SERVICE_VERSION, core.getServiceVersion())
        assertTrue(core.getCapabilities().contains(ShizukuServiceContract.CAP_VERSION_HANDSHAKE))
        assertTrue(core.getCapabilities().contains(ShizukuServiceContract.CAP_MIRROR_PIPE))
        assertTrue(core.getCapabilities().contains(ShizukuServiceContract.CAP_MIRROR_OVERLAY))

        // 已知代码与系统事务码不应被判定为未知（AIDL 为 FIRST_CALL_TRANSACTION + N）
        assertFalse(UserServiceTransactionGuard.isUnknownUserTransactionCode(android.os.IBinder.FIRST_CALL_TRANSACTION + 1))
        assertFalse(UserServiceTransactionGuard.isUnknownUserTransactionCode(android.os.IBinder.FIRST_CALL_TRANSACTION + 35))
        assertFalse(UserServiceTransactionGuard.isUnknownUserTransactionCode(android.os.IBinder.FIRST_CALL_TRANSACTION + 36))
        assertFalse(UserServiceTransactionGuard.isUnknownUserTransactionCode(ShizukuServiceContract.TRANSACTION_DESTROY))
        assertFalse(UserServiceTransactionGuard.isUnknownUserTransactionCode(android.os.IBinder.PING_TRANSACTION))
        assertFalse(UserServiceTransactionGuard.isUnknownUserTransactionCode(android.os.IBinder.INTERFACE_TRANSACTION))

        // 未知用户事务码应显式抛异常并记录
        assertTrue(UserServiceTransactionGuard.isUnknownUserTransactionCode(999))
        val err = UserServiceTransactionGuard.handleUnknownCode(
            code = 999,
            serviceVersion = core.getServiceVersion(),
            onRecord = { c, msg -> core.recordUnknownTransaction(c, msg) },
        )
        assertTrue(err.message!!.contains(ShizukuStatusResolver.CODE_UNKNOWN_TRANSACTION))
        assertTrue(err.message!!.contains("code=999"))
        assertEquals(1, core.getUnknownTransactionCount())
        val rec = core.lastUnknownTransactionRecord()
        assertNotNull(rec)
        assertEquals(999, rec!!.code)
        assertTrue(rec.message.contains("版本=${ShizukuServiceContract.USER_SERVICE_VERSION}"))

        // mapServiceThrowable 映射未知事务码为明确错误码
        val (mapped, isInactive) = ShizukuStatusResolver.mapServiceThrowable(
            err = err,
            actionName = "startMirrorWithPipe",
            statusBeforeCall = ShizukuStatus.READY,
            statusAfterCall = ShizukuStatus.READY,
        )
        assertFalse(isInactive)
        assertEquals(ShizukuStatusResolver.CODE_UNKNOWN_TRANSACTION, mapped.code)
        assertTrue(mapped.message.contains("code=999"))

        // mirror 拒绝启动且 snapshot 为空时，应透传握手版本不匹配原因而非笼统拒绝
        val mismatchHs = UserServiceHandshakeResult(
            status = UserServiceHandshakeStatus.VERSION_MISMATCH,
            expectedVersion = 16,
            serviceVersion = 14,
            capabilities = setOf(ShizukuServiceContract.CAP_VIRTUAL_DISPLAY),
            errorCode = ShizukuStatusResolver.CODE_VERSION_MISMATCH,
            message = "服务版本 14，应用需要 16，请重启服务/更新",
        )
        val mirrorBackend = ShizukuMirrorSessionBackend(
            ipcBridge = object : ShizukuMirrorIpcBridge {
                override fun startMirrorWithPipe(
                    displayId: Int,
                    writeFd: ParcelFileDescriptor,
                    config: MirrorEncoderConfig,
                ): ShizukuOperationResult<Boolean> = ShizukuOperationResult.Success(false)

                override fun stopMirror(displayId: Int, reason: String): ShizukuOperationResult<Boolean> =
                    ShizukuOperationResult.Success(false)

                override fun requestMirrorKeyFrame(displayId: Int): ShizukuOperationResult<Boolean> =
                    ShizukuOperationResult.Success(false)

                override fun getMirrorSnapshot(displayId: Int): ShizukuOperationResult<String> =
                    ShizukuOperationResult.Success("{}")

                override fun handshakeSnapshot(): UserServiceHandshakeResult = mismatchHs
            },
            pipeEndpointFactory = {
                object : MirrorPipeEndpoint {
                    override fun startRemote(
                        ipcBridge: ShizukuMirrorIpcBridge,
                        displayId: Int,
                        config: MirrorEncoderConfig,
                    ): ShizukuOperationResult<Boolean> = ShizukuOperationResult.Success(false)

                    override fun openReadStream(): InputStream = ByteArrayInputStream(ByteArray(0))
                    override fun closeRead() = Unit
                    override fun closeWrite() = Unit
                }
            },
        )
        val startResult = mirrorBackend.startMirror(
            displayId = 2,
            config = MirrorEncoderConfig(),
            outputSink = NoOpMirrorSinkFactory.createSink(2, MirrorEncoderConfig()),
        )
        assertFalse(startResult.started)
        assertNotNull(startResult.error)
        assertTrue("错误文案应透传版本不匹配原因: ${startResult.error}", startResult.error!!.contains("服务版本 14，应用需要 16"))
        assertFalse("不应返回笼统拒绝文案: ${startResult.error}", startResult.error!!.contains("UserService 拒绝启动镜像"))
    }

    @Test
    fun `mirror start bridge surfaces legacy or mismatch reason instead of vague false`() {
        val legacyHs = UserServiceHandshakeResult(
            status = UserServiceHandshakeStatus.LEGACY_NO_VERSION,
            expectedVersion = 16,
            serviceVersion = null,
            errorCode = ShizukuStatusResolver.CODE_LEGACY_SERVICE,
            message = "服务过旧无版本回报，请重启服务",
        )
        val fail = ShizukuServiceHandshakeEvaluator.checkHandshakeCompatibility(
            handshake = legacyHs,
            requiredCapability = ShizukuServiceContract.CAP_MIRROR_PIPE,
        )
        assertNotNull(fail)
        assertEquals(ShizukuStatusResolver.CODE_LEGACY_SERVICE, fail!!.code)
        assertTrue(fail.message.contains("服务过旧无版本回报"))
        assertTrue(fail.message.contains(ShizukuServiceContract.CAP_MIRROR_PIPE))

        val mirrorBackend = ShizukuMirrorSessionBackend(
            ipcBridge = object : ShizukuMirrorIpcBridge {
                override fun startMirrorWithPipe(
                    displayId: Int,
                    writeFd: ParcelFileDescriptor,
                    config: MirrorEncoderConfig,
                ): ShizukuOperationResult<Boolean> = ShizukuOperationResult.Success(false)

                override fun stopMirror(displayId: Int, reason: String): ShizukuOperationResult<Boolean> =
                    ShizukuOperationResult.Success(false)

                override fun requestMirrorKeyFrame(displayId: Int): ShizukuOperationResult<Boolean> =
                    ShizukuOperationResult.Success(false)

                override fun getMirrorSnapshot(displayId: Int): ShizukuOperationResult<String> =
                    ShizukuOperationResult.Success("{}")

                override fun handshakeSnapshot(): UserServiceHandshakeResult = legacyHs
            },
            pipeEndpointFactory = {
                object : MirrorPipeEndpoint {
                    override fun startRemote(
                        ipcBridge: ShizukuMirrorIpcBridge,
                        displayId: Int,
                        config: MirrorEncoderConfig,
                    ): ShizukuOperationResult<Boolean> = ShizukuOperationResult.Success(false)

                    override fun openReadStream(): InputStream = ByteArrayInputStream(ByteArray(0))
                    override fun closeRead() = Unit
                    override fun closeWrite() = Unit
                }
            },
        )
        val startResult = mirrorBackend.startMirror(
            displayId = 2,
            config = MirrorEncoderConfig(),
            outputSink = NoOpMirrorSinkFactory.createSink(2, MirrorEncoderConfig()),
        )
        assertFalse(startResult.started)
        assertNotNull(startResult.error)
        assertTrue("应透传旧服务无版本回报文案: ${startResult.error}", startResult.error!!.contains("服务过旧无版本回报"))
        assertFalse("不应返回笼统拒绝文案: ${startResult.error}", startResult.error!!.contains("UserService 拒绝启动镜像"))
    }
}
