# WishGhost 围观镜像（H.264 推流）全量验收报告（包四）

- **验收日期**：2026-12-22
- **代码分支**：`muse/xhs-tree-miui-wake`（sandbox 工作区，未合并 `main`，未装机，未推送手机，未对外发布）
- **总体结论**：**本机可测项全部通过（Android 366/366、Go 中继 17 顶层测试[含 3 子测试，20 条 PASS]、Python brain-client 32/32、`assembleDebug` 成功），8 项硬约束代码路径与单测证据闭合；包四静态深审发现并修复 2 处真实缺陷后已全量复跑通过。真机运行时指标与生产联调仍标「未验证」，待 ceylan 批准装机与中继部署后按第 7 节清单实测。**

> **数据口径声明**：本文严格区分三类状态——**【实测】**（本机实际执行单测/编译得到的真实结果）、**【估算】**（基于 `MirrorEncoderConfig`、`H264Chunker`、`MirrorPipeProtocol` 与 `relay.go` 确定性公式推算的理论/仿真值，非真机采集）、**【未验证】**（受「未装机/未部署」硬规矩约束无法在本机采集的真机与线上指标）。绝不编造任何真机性能数字。

---

## 1. 四包产出汇总

| 分包 | 目标范围 | 核心交付物（关键文件） | 当前状态 |
| :--- | :--- | :--- | :--- |
| **包一** | 虚拟副屏 H.264 硬件编码器 + GL Tee 分路 + 帧率限频 + 分片器 | `mirror/MirrorConfig.kt`、`mirror/MirrorH264Encoder.kt`、`mirror/VirtualDisplaySurfaceTee.kt`、`mirror/VirtualDisplayMirrorSession.kt`、`mirror/H264Chunker.kt`、`mirror/LocalFileMirrorSink.kt`、`shizuku/VirtualDisplayBackend.kt`、`test/.../mirror/MirrorEncoderConfigAndChunkerTest.kt` | 已落盘，14/14 单测通过 |
| **包二** | 本地 UI 开关 / 常驻明示通知 / 15-30-60 自动关 / 远程硬拒绝 / IPC 评估 | `mirror/MirrorSwitchPolicy.kt`、`ui/MirrorSwitchUi.kt`、`ui/MainActivity.kt`、`ui/MainActivitySecondaryTabs.kt`、`service/ExecutorForegroundService.kt`、`service/ExecutorRuntimeState.kt`、`guard/ActionPolicy.kt`、`docs/mirror-root-ipc.md`、`test/.../mirror/MirrorSwitchAndPolicyTest.kt` | 已落盘，13/13 单测通过 |
| **包三** | AIDL 控制面 + PFD 二进制数据面 + 盲中继 E2EE 分片推流 + 背压丢帧 + 最小 WebCodecs 观看页 + 默认截图信封预算修复 | `aidl/.../IMuseShizukuService.aidl`（`USER_SERVICE_VERSION=14`）、`mirror/MirrorPipeProtocol.kt`、`mirror/ShizukuMirrorSessionBackend.kt`、`mirror/RelayMirrorSink.kt`、`shizuku/MuseShizukuUserService.kt`、`shizuku/MuseShizukuServiceCore.kt`、`shizuku/ShizukuManager.kt`、`shizuku/ShellDisplayHelperMain.kt`、`executor/VirtualDisplayActionHandlers.kt`、`executor/VirtualDisplayGestureAndTreeHandlers.kt`、`crypto/CryptoConstants.kt`、`crypto/EnvelopeCodec.kt`、`relay/envelope.go`、`relay/relay.go`、`relay/relay_test.go`、`brain-client/brain_client/crypto.py`、`viewer/index.html`、`viewer/README.md`、`test/.../mirror/MirrorPackage3Test.kt` | 已落盘，6/6 Android 专项 + Go/Python 单测通过 |
| **包四** | 性能对比（零退化静态证据 + 理论推算 + 通道隔离论证）+ 静态审计修缺陷 + 全量复跑 + 硬约束验收 + 验收报告 | 修复 2 处真实缺陷（见第 5 节）、新增 1 项回归单测、完成全量复跑与本验收文档 `phone-executor/docs/mirror-acceptance.md` | 已完成，全量复跑通过 |

---

## 2. 性能对比与架构隔离论证

### 2.1 开关关闭（默认态）：零退化证据【静态核查 + 单测实测】

在围观镜像开关关闭（默认 `enabled = false`）时，全链路不创建编码器、EGL 上下文、GL 线程、匿名管道、推流 Sink、或通知定时任务：

| 层级 | 代码路径与零开销机制 | 验证依据 |
| :--- | :--- | :--- |
| **持久化默认值** | `SharedPrefsMirrorSwitchStore.readFromPrefs()` 默认读取 `KEY_ENABLED = false`、`KEY_AUTO_OFF_MINUTES = 30`；冷启动返回 `MirrorRuntimePhase.OFF` | `MirrorSwitchPolicy.kt`；单测 `sharedPrefsStorePersistsStateAndSyncsAcrossInstances`【实测】 |
| **状态协调器** | `MirrorSwitchCoordinator.init` 仅在 `initial.enabled == true` 时才检查自动关或调用 `startSessionLocked`；默认关时**不调用 `sinkFactory.createSink()`、不调用 `backend.startMirror()`** | `MirrorSwitchPolicy.kt`；单测 `defaultStateIsOffWith30MinuteAutoOffAndZeroBackendCalls`、`mirrorStartStopStateMachineRespectsZeroOverheadAutoOffAndDisplayDestroy`【实测】 |
| **通知与定时协程** | `ExecutorForegroundService.updateMirrorNotificationAndTimer()` 调 `MirrorSwitchPolicy.buildNotificationSpec(state, now)`，关状态返回 `null`，立即 `cancel` 通知并取消 `mirrorTickJob`，**零协程轮询** | `ExecutorForegroundService.kt`；单测 `notificationSpecShowsTitleAndCloseActionOnlyWhenEnabled`【实测】 |
| **跨进程后端与管道** | `ShizukuMirrorSessionBackend` 仅在 `startMirror()` 内创建 `ParcelFileDescriptor.createPipe()`、发起 Binder 调用与启动 `wg-mirror-pipe-reader-*` 线程；构造对象仅持空 `HashMap`，零线程/零 FD/零 Binder | `ShizukuMirrorSessionBackend.kt`【静态核查】 |
| **底层虚拟屏句柄** | `AndroidVirtualDisplayHandle.mirrorSession` 初始为 `@Volatile null`，`VirtualDisplay` 维持原有直连 `imageReader.surface`；仅在显式调用 `startMirror*` 时懒创建 `VirtualDisplayMirrorSession`、`MirrorH264Encoder`、`VirtualDisplaySurfaceTee` | `VirtualDisplayBackend.kt`、`VirtualDisplayMirrorSession.kt`、`MirrorH264Encoder.kt`【静态核查】 |
| **推流 Sink 与中继** | `RelayMirrorSinkFactory.createSink()` 未被调用，不启动 `wg-mirror-relay-sink-*` 线程，不上行任何 `event.mirror_chunk` 密文信封 | `RelayMirrorSink.kt`、`ExecutorForegroundService.kt`【静态核查】 |

> **真机耗电/CPU 实测基线对比**：【未验证】（未装机，需装机后在关/开状态分别用 `dumpsys cpuinfo` / `adb shell top` / 电池统计对比）。

---

### 2.2 开关开启（720×1280 @ 20fps，VBR 2 Mbps）：理论与仿真推算【估算，非真机实测】

所有推算均严格依据当前代码常量与确定性公式：
- 编码配置：`MirrorEncoderConfig` 默认 `width = 720`、`height = 1280`、`fps = 20`（`minFrameIntervalNs = 50,000,000 ns`）、`bitrateBps = 2,000,000`（VBR）、`iFrameIntervalSec = 2`、`repeatPreviousFrameAfterUs = null`、`maxChunkRawBytes = 98,304 B`（96 KiB）。
- 双重 Base64 膨胀公式（`H264Chunker`）：内层 JSON `data_b64`（`4/3`）+ 内层元数据预算 `512 B` + `GCM_TAG = 16 B` + 外层 AES-GCM 密文 Base64（`4/3`）+ 外层信封元数据预算 `1,536 B`，总数据膨胀系数 `(4/3)^2 = 16/9 ≈ 1.778`。
- 信封安全边界（`H264Chunker` 公式计算值）：
  - 外层信封硬上限：`CryptoConstants.MAX_ENVELOPE_BYTES = 262,144 B`（256.00 KiB）
  - 单分片理论安全原始上限：`H264Chunker.computeSafeMaxRawChunkBytes() = 146,196 B`（142.77 KiB）
  - 默认 96 KiB 分片保守信封估算：`H264Chunker.estimateEnvelopeBytes(98,304) = 177,004 B`（172.86 KiB，较 256 KiB 上限留有 **85,140 B / 32.5%** 裕量）
  - 截图单信封安全原始 JPEG 上限：`CaptureEnvelopeBudget.MAX_SAFE_RAW_JPEG_BYTES = 142,100 B`（138.77 KiB，保守信封估算 `254,864 B` = 248.89 KiB < 256 KiB）
- 跨进程管道帧头开销：`MirrorPipeProtocol.HEADER_BYTES = 24 B/帧`（原始二进制，零 Base64）。

#### （A）单帧分片与信封字节对照【估算 + 单测边界验证】

| 模拟帧类型 | 原始 Annex-B 大小 | 分片数（≤96 KiB/片） | 单片最大估算信封字节 | 整帧总估算信封字节 | 是否 ≤ 262,144 B 上限 | 证据来源 |
| :--- | ---: | ---: | ---: | ---: | :---: | :--- |
| 轻变化 P 帧 | 4 KiB (4,096 B) | 1 | 9,528 B (9.30 KiB) | 9,528 B | 是 | `H264Chunker.estimateEnvelopeBytes`【估算】 |
| 2 Mbps 均摊 P 帧 | 12.2 KiB (12,500 B) | 1 | 24,464 B (23.89 KiB) | 24,464 B | 是 | `H264Chunker.estimateEnvelopeBytes`【估算】 |
| 满片上限单帧 | 96 KiB (98,304 B) | 1 | 177,004 B (172.86 KiB) | 177,004 B | 是 | `defaultMaxChunkFitsRealEncryptedEnvelopeLimit`【实测真 P-256 封包 ≤ 177,004 B ≤ 262,144 B】 |
| 典型关键帧 IDR | 120 KiB (122,880 B) | 2（96 + 24 KiB） | 177,004 B (172.86 KiB) | 222,936 B (217.71 KiB) | 是 | `H264Chunker`【估算】 |
| 复杂大关键帧 IDR | 220 KiB (225,280 B) | 3（96 + 96 + 28 KiB） | 177,004 B (172.86 KiB) | 407,224 B (397.68 KiB) | 是（每片均 ≤ 256 KiB） | `MirrorPackage3Test.chunkedMirrorEnvelopesStayUnderMaxLimitAndDecryptLosslessly`【实测】 |

#### （B）不同画面动态度下的每秒带宽与中继队列内存占用【估算，非真机实测】

| 场景假设（720×1280 @ 20fps, I-frame=2s） | 编码码率（原始 H.264） | 跨进程 PFD 吞吐（含 24 B 帧头） | 分片数/秒 | 加密后 WSS 上行带宽（含双重 Base64+信封头） | 中继镜像队列满队 120 条均值内存占用 | 中继队列最坏内存上界（120×满 96 KiB 分片） | 数据性质 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **完全静止画面** | 0 Mbps (0 KiB/s) | 0 KiB/s | 0 片/s | 0 KiB/s (0 Mbps) | 0 MiB | 0 MiB | 【估算】（依赖 `SurfaceTexture` 无新帧不回调，真机待测） |
| **典型 UI 轻交互 / 列表慢滑**（假设 VBR 均码率 0.8 Mbps） | 0.80 Mbps (97.7 KiB/s) | 98.1 KiB/s | ~20.0 片/s | ~217.4 KiB/s (~1.78 Mbps) | ~1.27 MiB | 20.26 MiB | 【估算】 |
| **标称满档动态画面**（目标 VBR 2.0 Mbps，2s 一帧 120–220 KiB IDR） | 2.00 Mbps (244.1 KiB/s) | 244.6 KiB/s | ~20.5–21.0 片/s | ~478.9–480.0 KiB/s (~3.92–3.93 Mbps) | ~2.68–2.74 MiB | 20.26 MiB | 【估算】 |

> **注**：中继 `mirrorEvents` 队列容量上限为 `defaultMaxMirrorEvents = 120` 条、TTL `defaultMirrorEventTTL = 10s`。按 20.5 片/秒估算，队列可缓冲约 **5.8 秒**最新密文分片；超限即丢弃最旧分片并 `clear(payload)` 覆写归零内存，绝不会无限增长。按理论最坏 120 条全满 96 KiB 分片（单条保守上限 177,004 B）计算，单设备中继镜像缓冲严格封顶 **20.26 MiB**（即使按绝对信封上限 256 KiB × 120 也严格封顶 **30.00 MiB**）。

#### （C）真机实测项状态【未验证】

以下指标因「未装机」硬规矩**全部未验证**：
- 真机 MediaCodec `video/avc` 实际产出码率、GOP 结构、单帧编码耗时与功耗/发热；
- 真机 `VirtualDisplaySurfaceTee` 双路 `eglSwapBuffers` GPU 耗时与虚拟副屏帧率影响；
- 真机 `ParcelFileDescriptor`（`uid=2000`）与 `LocalSocket`（`uid=0` 降权 helper）实际吞吐、背压触发频率与 SELinux 权限表现；
- 端到端玻璃到玻璃（Glass-to-Glass）延迟与 WebCodecs `VideoDecoder` 连续播放稳定性。

---

### 2.3 截图与读树通道不受镜像拖垮的架构论证

1. **GL Tee 主路优先、副路限频（零 CPU 拷贝）**：
   - `VirtualDisplaySurfaceTee.onFrameAvailable()` 每次收到新帧时，**先绘制并 `eglSwapBuffers` 到原分辨率的 `primarySurface`（`ImageReader.surface`）**，维持截图通道分辨率与最新帧语义不变；
   - 随后才通过 `H264FrameGate.shouldSubmitFrame(nowNs)` 按 `minFrameIntervalNs = 50ms`（20fps）限频决定是否绘向 `encoderSurface`。高刷画面下超出 20fps 的帧直接跳过编码路，不会压垮硬件编码器或反向拖慢主路。
2. **跨进程控制面与数据面物理隔离（无队头阻塞）**：
   - `uid=2000` 模式：H.264 二进制流走独立匿名 `ParcelFileDescriptor` 管道，不走 Binder `byte[]` 回调，不争用 Android 1 MiB Binder 事务缓冲，不影响 `captureFrame` / `dumpDisplayTreeViaUiAutomation` / 注入操作；
   - `uid=0` 降权 helper 模式：控制命令（`CAPTURE`、`RELEASE`、`MIRROR_STOP` 等）沿用 `WG_VD_PROTO:` stdio 行协议，而 H.264 实时流走独立一次性抽象 `LocalServerSocket`（校验 `SO_PEERCRED uid == 2000`）直连搬运原始字节，**避免实时视频流阻塞 `CAPTURE` 行协议**。
3. **发送端有界背压队列 + 丢旧保新（不反压编码器）**：
   - `RelayMirrorSink` 内置 `MirrorBackpressureQueue(maxPendingFrames = 4)` 与独立发送线程 `wg-mirror-relay-sink-*`；
   - 网络拥塞/中继断连时，超过 4 帧即丢弃旧帧并进入 `awaitingKeyFrame = true`（丢弃残缺 P 帧，按 500ms 冷却请求新 IDR），绝不反向阻塞管道读端与编码器 drain 线程。
4. **中继独立镜像队列（不挤占控制与响应通道）**：
   - Go 中继 `RelayServer` 将 `event.mirror_chunk` 单独路由至 `mirrorEvents`（上限 120 条、TTL 10s、满队丢最旧），与 `events`（`ui_changed` / `notification`）、`queues`（`task.request`）及 `responses`（`task.response`，含截图/读树回包）完全隔离。Go 单测 `TestMirrorEventQueueIsolatedAndDropsOldest` 已实测灌入 130 条镜像分片时控制事件队列丝毫不受污染。
5. **异常停止先恢复直连再释放资源**：
   - `VirtualDisplayMirrorSession.stop()` 强制先 `attachDisplaySurface(primaryImageReaderSurface)` 恢复虚拟屏直连 `ImageReader`，再释放 GL Tee 与编码器，保证关闭或异常中断镜像时截图通道无缝可用。

---

## 3. 全量验收复跑结果【实测】

所有命令均在 `2026-12-22` 修复包四发现的 2 处真实缺陷后于本机全量复跑通过：

| 检查项 | 执行命令 | 实测结果 | 耗时 |
| :--- | :--- | :--- | ---: |
| **Android 单元测试（全量重跑）** | `gradlew.bat testDebugUnitTest --rerun --no-daemon`（JDK 17 + `D:\ProgramAI\android\SDK`） | **366 / 366 PASS**（48 个测试套件，0 failures，0 errors，0 skipped）<br>其中镜像专项 3 套件共 **33/33 PASS**：<br>• `MirrorEncoderConfigAndChunkerTest`：14/14<br>• `MirrorSwitchAndPolicyTest`：13/13（含包四新增回归单测）<br>• `MirrorPackage3Test`：6/6 | 49s（含 `assembleDebug`） |
| **Android Debug 构建** | `gradlew.bat assembleDebug --no-daemon` | **BUILD SUCCESSFUL**；产出 `phone-executor/android/app/build/outputs/apk/debug/app-debug.apk`（30,371,413 B ≈ 28.96 MiB） | 同上合并执行 |
| **Go 盲中继单测** | `go test -v ./...`（`phone-executor/relay`） | **17 个顶层 `Test*` 函数全部 PASS（含 3 个子测试，共 20 条 `--- PASS`、0 FAIL）**；含 `TestMirrorEventQueueIsolatedAndDropsOldest` | 1.95s |
| **Python brain-client 单测** | `python -m unittest discover -s tests -v`（`phone-executor/brain-client`） | **32 / 32 PASS**（0 failures，0 errors） | 5.72s |

> **说明**：Go 中继测试套件按 `func Test*` 统计共 17 个顶层测试函数（其中 `TestRateLimitAndSizeAndConnectionLimits` 含 `RateLimit` / `EnvelopeSizeLimit` / `MaxConnections` 3 个子测试，共 20 行 `--- PASS`），全部通过。全仓总计 **415 项顶层测试（366 + 17 + 32）全部通过，0 失败**。

---

## 4. 硬约束逐条验收清单

| # | 硬约束要求 | 实现位置（代码证据） | 单测验证证据【实测】 | 验收结论 |
| :-: | :--- | :--- | :--- | :---: |
| 1 | **开关默认关 / 仅本人拨 / 远程硬拒绝** | `MirrorSwitchPolicy.kt`（默认 `enabled=false`、`isLocalSource` 校验、`isRemoteMirrorControlAction` 拦截 `mirror.*`/`display.mirror*`/`shizuku.mirror*`）；`ActionPolicy.kt`（白名单前拦截并返 `ERR_UNSUPPORTED_ACTION` + `localRequiresApproval=true`）；`MirrorSwitchUi.kt`（仅本地 UI 拨动） | `MirrorSwitchAndPolicyTest`:<br>• `defaultStateIsOffWith30MinuteAutoOffAndZeroBackendCalls`<br>• `remoteMirrorActionsAreHardRejectedByActionPolicy`<br>• `nonLocalSourcesCannotModifyMirrorSwitchOrStore`<br>• `taskExecutionEngineHardRejectsSignedRemoteMirrorStartEnvelope` | **通过（本机实测）** |
| 2 | **只镜像副屏 `displayId > 0`，主屏永不进通道** | `MirrorConfig.kt`（`requireMirrorableDisplayId` 强制 `displayId > 0`）；`MirrorSwitchPolicy.kt`（`onVirtualDisplayCreated`/`validVirtualDisplayId` 忽略 `<=0`）；`VirtualDisplayMirrorSession.kt`、`ShizukuMirrorSessionBackend.kt`、`MirrorPipeProtocol.kt`、`RelayMirrorSink.kt`、`MuseShizukuServiceCore.kt`（入口多层硬拒绝 `displayId <= 0`） | `MirrorEncoderConfigAndChunkerTest`:<br>• `mainDisplayZeroIsHardRejected`<br>• `negativeDisplayIdIsHardRejected`<br>• `virtualDisplayPositiveIdIsAllowed`<br>`MirrorSwitchAndPolicyTest`:<br>• `enableWithoutVirtualDisplayWaitsThenStartsWhenCreatedAndStopsWhenDestroyed`<br>`MirrorPackage3Test`:<br>• `mirrorPipeProtocolRoundTripsAndRejectsMainDisplayAndTampering` | **通过（本机实测）** |
| 3 | **关着零开销** | `SharedPrefsMirrorSwitchStore` 默认 `false`；`MirrorSwitchCoordinator.init` 关状态不调 `sinkFactory`/`backend`；`ExecutorForegroundService` 关状态取消通知且不启 `mirrorTickJob`；`AndroidVirtualDisplayHandle.mirrorSession` 懒初始化为 `null`；`ShizukuMirrorSessionBackend` 未开不建管道/线程 | `MirrorSwitchAndPolicyTest`:<br>• `defaultStateIsOffWith30MinuteAutoOffAndZeroBackendCalls`<br>`MirrorPackage3Test`:<br>• `mirrorStartStopStateMachineRespectsZeroOverheadAutoOffAndDisplayDestroy` | **通过（静态+单测；真机功耗未验证）** |
| 4 | **开启明示带关闭按钮** | `MirrorSwitchPolicy.buildNotificationSpec()` 标题「围观镜像已开启」、展示阶段/已开时长/剩余倒计时、常驻 `isOngoing=true`、动作按钮「关闭」；`ExecutorForegroundService.updateMirrorNotificationAndTimer()` 绑定 `ACTION_MIRROR_DISABLE` PendingIntent，关闭时立即 `manager.cancel(MIRROR_NOTIFICATION_ID)` | `MirrorSwitchAndPolicyTest`:<br>• `notificationSpecShowsTitleAndCloseActionOnlyWhenEnabled`<br>• `uiSpecDocumentsVirtualDisplayOnlyMainDisplayNeverAndDefault30Minutes` | **通过（本机实测；真机通知栏样式待装机核验）** |
| 5 | **自动关 15/30/60 分钟，默认 30 分钟** | `MirrorConfig.kt`（`DEFAULT_AUTO_OFF_TIMEOUT_MS = 30m`、`AUTO_OFF_TIMEOUT_PRESETS_MINUTES = [15, 30, 60]`）；`MirrorSwitchPolicy.kt`（`DEFAULT_AUTO_OFF_MINUTES = 30`、`checkAutoOff()` 到时 `stopMirror("auto_timeout")` 并回关持久化开关）；`ExecutorForegroundService` 每 15s 驱动 `checkAutoOff()` | `MirrorEncoderConfigAndChunkerTest`:<br>• `defaultConfigMatches720pAndStaticNoRepeatContract`<br>`MirrorSwitchAndPolicyTest`:<br>• `autoOffTimerTriggersStopMirrorAndResetsSwitch`<br>• `coldStartWithExpiredPersistedDeadlineImmediatelyTurnsOff`<br>`MirrorPackage3Test`:<br>• `mirrorStartStopStateMachineRespectsZeroOverheadAutoOffAndDisplayDestroy` | **通过（本机实测）** |
| 6 | **静止不产生新帧** | `MirrorConfig.kt` 默认 `repeatPreviousFrameAfterUs = null`；`MirrorH264Encoder.buildVideoFormat()` 为 `null` 时不设 `KEY_REPEAT_PREVIOUS_FRAME_AFTER` 且配 `BITRATE_MODE_VBR`；`VirtualDisplaySurfaceTee` 仅在 `SurfaceTexture.onFrameAvailable` 触发时才绘制并 `eglSwapBuffers`；`H264FrameGate` 被动限频不自发产帧 | `MirrorEncoderConfigAndChunkerTest`:<br>• `defaultConfigMatches720pAndStaticNoRepeatContract`<br>• `configRejectsZeroRepeatPreviousFrame`<br>• `frameGateEnforcesFpsPacingAndDoesNotEmitWithoutNewCall` | **通过（本机实测；真机虚拟屏静止帧数待装机实测）** |
| 7 | **盲中继只见密文、不解密、不落盘、队列隔离** | `RelayMirrorSink.sealFrameChunks()` 在 App 主进程调用 `EnvelopeCodec.sealEnvelope(msgType = "event.mirror_chunk")`；`relay/envelope.go` 仅校验外层元数据；`relay/relay.go` 独立 `mirrorEvents` 内存队列（上限 120、TTL 10s、溢出/到期/取出后 `clear(payload)` 归零），零解密零落盘；`brain_client/crypto.py` 允许验签解密 `event.mirror_chunk` | `MirrorPackage3Test`:<br>• `chunkedMirrorEnvelopesStayUnderMaxLimitAndDecryptLosslessly`<br>Go `relay_test.go`:<br>• `TestMirrorEventQueueIsolatedAndDropsOldest` | **通过（本机实测）** |
| 8 | **截图默认质量信封不超限** | `VirtualDisplayActionHandlers.kt` 将 `DEFAULT_CAPTURE_QUALITY` 调整为 `70`；`VirtualDisplayGestureAndTreeHandlers.kt` 新增 `CaptureEnvelopeBudget`（安全原始 JPEG 上限 `142,100 B`，超限时按 `720/55 -> 720/40 -> 640/35 -> 540/30 -> 480/25` 自适应降级），确保不破坏现有单包 `data.image_base64` 契约 | `MirrorPackage3Test`:<br>• `defaultQualityScreenshotAdaptsToFitEnvelopeLimit`（真实 P-256 封包验证 ≤ 262,144 B） | **通过（本机实测）** |

---

## 5. 包四静态审查发现并修复的真实问题

在包四逐文件深度核查期间发现 **2 处真实缺陷**，已就地修复（不削弱任何硬约束）并通过全量复跑验证：

1. **UI 切回前台覆盖运行态 bug（已修）**：
   - **根因**：`MainActivity.onCreate()`、`onResume()` 与 `SharedPrefsMirrorSwitchStore.onExternalChange` 以及 `MirrorSwitchUi.onMirrorAutoOffPresetSelected()` 此前直接调用 `ExecutorRuntimeState.setMirrorState(mirrorSwitchStore.loadSnapshot())`。由于 SharedPrefs 仅持久化 `enabled/autoOffMinutes/enabledAtMs/autoOffDeadlineMs`，其快照的 `runtimePhase` 恒为 `WAITING_FOR_DISPLAY`、`activeDisplayId = null`，导致正在 `RUNNING` 推流时一旦切回 App 或切换自动关预设，UI 会被覆盖回「等待虚拟副屏创建后自动生效」。
   - **修复**：在 `MirrorSwitchPolicy.kt` 新增纯函数 `mergePersistedIntoRuntime(runtime, persisted)`，当双方均为开启态时保留运行期 `runtimePhase`/`activeDisplayId`/`lastReason`/`lastError` 并合并最新持久化字段；在 `MainActivity.kt`、`MirrorSwitchUi.kt` 改用合并写入，并在 `MirrorSwitchAndPolicyTest.kt` 新增单测 `mergePersistedIntoRuntimePreservesRunningPhaseAndDisplayId` 验证通过。
2. **`PipeWriterMirrorSink.onBrokenPipe` 回调导致 `MirrorH264Encoder` 线程自 `join` 与持 buffer 期间并发释放（已修）**：
   - **根因**：`AndroidVirtualDisplayHandle.startMirrorWithPipe` 的 `onBrokenPipe` 在 `MirrorH264Encoder` 的 `drainThread` 中同步触发 `stopMirror("pipe_broken")` -> `encoder.release()`，导致 `drainThread` 对自身调用 `join(1000L)` 白等 1 秒并自我中断，同时在 `drainLoop` 的 `finally { releaseOutputBuffer }` 执行前并发 `codec.stop()/release()`。
   - **修复**：(a) `MirrorH264Encoder.release()` 增加 `Thread.currentThread() !== thread` 守卫防止自 `join`；(b) `VirtualDisplayBackend.kt` 中 `onBrokenPipe` 改为在独立 daemon 线程 `wg-mirror-broken-pipe-<displayId>` 异步触发 `stopMirror("pipe_broken")` 与上层回调。

---

## 6. 已知未验证项与剩余风险

### 6.1 已知未验证项（需装机/后续工作补齐）

1. **真机硬件与系统层（全部未验证）**：
   - 小米/MIUI/HyperOS 真机 `MediaCodec`（`video/avc`、`COLOR_FormatSurface`、`KEY_LATENCY=0`、`BITRATE_MODE_VBR`）实际兼容性与起播关键帧输出；
   - `VirtualDisplaySurfaceTee` 双路 EGL 渲染实际帧耗时、内存占用与非 9:16 虚拟屏（如 1080×2400 -> 720×1280）宽高比拉伸观感；
   - `ParcelFileDescriptor`（`uid=2000`）与 `LocalServerSocket`（`uid=0` 降权 helper + `SO_PEERCRED uid=2000`）真机吞吐与 MIUI SELinux 策略兼容性（若降权 helper 连接 root 进程创建的抽象 `LocalServerSocket` 被 SELinux `unix_stream_socket connectto` 拦截，需真机 `logcat | grep avc` 确认）；
   - 真机下 `display.capture` / `display.tree` 与镜像并发时的耗时变化实测。
2. **大脑端解密代理未实现**：
   - `brain-client/brain_client/crypto.py` 已允许校验与解密 `event.mirror_chunk`，`phone-executor/viewer/index.html` 已提供最小 WebCodecs 播放页（支持离线 `.h264` 与轮询 `http://127.0.0.1:8787/api/mirror/frame`），但**大脑端拉取 `/v1/events?stream=mirror` -> 验签解密 -> 按 `(frame_id, chunk_index)` 重组 -> 提供本地 HTTP 帧流的代理服务尚未实现**。
3. **生产盲中继未部署**：
   - `phone-executor/relay/` 新增的 `event.mirror_chunk` 独立队列与 `?stream=mirror` 接口仅在本机 Go 单测通过，尚未部署至线上 VPS 中继。

### 6.2 工程与运行风险提示

1. **中继 HTTP 限流与大脑端拉流节奏风险**：中继默认 `RateLimitRPS = 10.0`、`RateLimitBurst = 20`（`relay/config.go`）。`GET /v1/events?stream=mirror` 每次调用都会一次性 drain 队列内所有就绪分片，因此后续实现大脑端解密代理时应采用 **100–200ms 批量拉取或适当调高 `rate_limit_rps`**；若在有帧到达时无节制紧循环（20+ RPS）会导致 `429 ERR_RATE_LIMITED`。
2. **`display.destroy` 竞态可能顺带回关开关**：当外部调用 `display.destroy` 销毁虚拟屏时，UserService `handle.release()` 会关闭管道写端，App 读端收到 EOF 后 `ShizukuMirrorSessionBackend.onUnexpectedStop` 会回调 `mirrorSwitchCoordinator.disable("mirror_pipe_closed:...")`，可能抢先于 `onVirtualDisplayDestroyed` 将开关回关（行为偏保守安全，不会假装推流；如需跨虚拟屏重建持续保持开启，可在真机联调后将 `destroyVirtualDisplay` 前置通知给协调器）。
3. **默认编码尺寸固定 720×1280**：`MirrorSwitchPolicy.buildEncoderConfig()` 当前固定 720×1280，若虚拟副屏为其他比例（如 1080×2400），GL Tee 视口绘制会产生轻微拉伸，不影响功能但影响观感，后续可按源虚拟屏尺寸调用 `MirrorEncoderConfig.forSourceDisplay()` 适配。

---

## 7. 装机后真机验收步骤清单（待 ceylan 批准后执行）

> **前提**：先获得 ceylan 明确指令再装机与部署中继；勿擅自推送或合并 `main`。

### 阶段 A：安装与基线回归（开关默认关）
1. **构建并覆盖安装 Debug APK**：确认 `ShizukuManager.USER_SERVICE_VERSION = 14` 触发 Shizuku UserService 重建（`logcat` 无旧 AIDL 事务码报错）。
2. **默认关状态验证**：打开 WishGhost 控制台「权限」页，确认「围观镜像」卡片默认关闭、状态行显示「当前状态：已关闭（零开销，不创建编码器、不推流）」、自动关时长默认选中「30 分钟」、通知栏无镜像常驻通知。
3. **关状态零退化实测**：创建虚拟副屏（`display.create`），连续执行 `display.capture`（默认质量）、`display.tree`、`display.tap`，记录耗时基线；检查 `adb shell ps -T` 确认无 `muse-mirror-h264-drain`、`muse-vd-mirror-tee`、`wg-mirror-pipe-reader-*`、`wg-mirror-relay-sink-*` 线程。
4. **远程硬拒绝真机冒烟**：从大脑端发送带有效签名的 `mirror.start` / `display.mirror_start` 任务，确认手机返回 `ERR_UNSUPPORTED_ACTION`、本地开关未被拨动且审计日志留痕。

### 阶段 B：单机编码与离线播放验证（可不依赖生产中继）
5. **本地开关开启与通知栏明示**：在 App 内手动拨开「围观镜像」开关：
   - 无虚拟副屏时：状态进入「等待虚拟副屏创建后自动生效」，通知栏常驻「围观镜像已开启」并显示倒计时与「关闭」按钮；
   - 创建虚拟副屏后：状态切为「正在镜像虚拟副屏 #N」（若使用 `uid=0` root Shizuku，立即 `logcat | grep -E "avc|MuseMirror|ShellDisplayHelper"` 检查是否有 SELinux `connectto` 拒绝）；
   - 切回桌面再切回 App，确认 UI 仍准确显示「正在镜像虚拟副屏 #N」（验证包四修复生效）。
6. **并发截图/读树实测**：镜像运行中连续执行 10 次 `display.capture`（默认参数）与 `display.tree`，核验：
   - 默认质量截图全部单信封成功、无黑屏、无超时；
   - 对比阶段 A 基线耗时，确认未发生严重退化。
7. **静止不产帧实测**：保持虚拟副屏画面完全静止 30 秒，调用 `getMirrorSnapshot`（或查日志）确认 `encodedFrames` 不再递增；再触发一次滑动/点击，确认 `encodedFrames` 立即增长。
8. **离线 `.h264` 可播放验证（可选）**：若用本地文件 Sink 录制片段拉回电脑，经 `python -m http.server` 打开 `phone-executor/viewer/index.html` 选择该 `.h264` 文件，确认 Chrome/Edge WebCodecs 正常解码渲染。
9. **停止、自动关与资源回收验证**：
   - 将自动关时长切至「15 分钟」，确认倒计时更新；测试点击通知栏「关闭」按钮立即停推、通知撤消、虚拟副屏截图恢复直连正常；
   - 确认所有镜像线程与编码器句柄已释放（无 `MediaCodec` 泄漏）。

### 阶段 C：盲中继部署与端到端观看联调（需部署中继 + 实现大脑端解密代理）
10. **部署新版盲中继**：将含 `event.mirror_chunk` 独立队列的 `phone-executor/relay` 部署至 VPS，验证原有 `task.request`/`task.response`/`GET /v1/events` 无回归。
11. **大脑端解密代理联调**：补齐大脑端拉流代理（批量轮询 `GET /v1/events?stream=mirror&wait_ms=5000`，用 `brain_client` 验签解密重组，暴露本地 `http://127.0.0.1:8787/api/mirror/frame`），通过 `viewer/index.html` 实测端到端延迟、中继弱网背压恢复（丢 P 帧后快速出 IDR 恢复画面），并抓包确认中继全程仅见密文信封（≤ 256 KiB）且无明文泄漏。
12. **主屏隐私红线最终核验**：镜像开启期间在手机主屏（`displayId = 0`）打开设置/输入法/任意应用，确认观看端画面始终只有虚拟副屏内容，主屏绝不泄漏进镜像通道。
