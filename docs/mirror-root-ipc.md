# 围观镜像 Root / Shizuku 跨进程 IPC 评估结论（包二收尾）

> 状态：包二收尾评审结论（面向包三接线设计，**本包不新增 AIDL、不接线推流**）  
> 关联代码：
> - `phone-executor/android/app/src/main/aidl/io/github/wonceylan/wishghost/shizuku/IMuseShizukuService.aidl`
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/shizuku/MuseShizukuUserService.kt`
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/shizuku/ShizukuManager.kt`（`USER_SERVICE_VERSION = 13`）
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/shizuku/ShellDisplayHelperMain.kt`
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/shizuku/VirtualDisplayBackend.kt`
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/mirror/MirrorSwitchPolicy.kt`
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/mirror/MirrorConfig.kt`
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/mirror/H264Chunker.kt`
> - `phone-executor/android/app/src/main/java/io/github/wonceylan/wishghost/service/ExecutorForegroundService.kt`

---

## 1. 进程与权限隔离边界（uid=0 / uid=2000 / 应用进程）

WishGhost 在围观镜像场景下最多跨越 **3 个独立进程域**：

| 进程域 | 运行身份 | 持有核心资源 | 与镜像相关的职责 |
| :--- | :--- | :--- | :--- |
| **App 主进程**（`io.github.wonceylan.wishghost`） | 普通 `untrusted_app` UID | UI（`MirrorSwitchUi.kt`）、`ExecutorForegroundService`、`MirrorSwitchCoordinator`、`SharedPrefsMirrorSwitchStore`、`TaskExecutionEngine`、盲中继 `WSS` 客户端、**Android Keystore 硬件签名/ECDH 私钥** | 仅允许本地 UI/通知栏拨动开关、管理 15/30/60 分钟（默认 30 分钟）自动关闭、常驻通知栏明示、执行 `H264Chunker` 分片与 E2EE 加密信封出网 |
| **Shizuku UserService 进程**（`MuseShizukuUserService`） | `uid=2000`（adb/无线调试 Shizuku）或 `uid=0`（root Shizuku） | `IMuseShizukuService.Stub()`、`MuseShizukuServiceCore`、`sessions: LinkedHashMap<Int, VirtualDisplayHandle>` | 在 `uid=2000` 模式下直接持有 `AndroidVirtualDisplayHandle`（含 `VirtualDisplay`、`ImageReader`、`VirtualDisplayMirrorSession`）；在 `uid=0` 模式下作为父进程管理降权 helper |
| **降权建屏 Helper 进程**（`ShellDisplayHelperMain`） | **仅 `uid=0` 启动时拉起**；经 `su -g 2000 2000` / `su 2000` / `setpriv` 降权并校验 `uid=2000`、`gid=2000`、`CapEff=0`、`CapPrm=0` | 独立的 `VirtualDisplay`、`ImageReader`、`AndroidVirtualDisplayHandle`（含编码器 `MirrorH264Encoder` 与 GL Tee `VirtualDisplaySurfaceTee`） | 解决 Issue #1（root 主进程不能直接用 `FakeContext(2000)` 建屏）；通过 `stdin`/`stdout` 行协议（`WG_VD_PROTO:`）接受父进程指令 |

### 关键边界约束

1. **视频帧源头与密钥/网络终端天然分离**：
   - H.264 编码帧产生于 `UserService`（`uid=2000` 模式）或 `ShellDisplayHelperMain`（`uid=0` 模式）；
   - E2EE 私钥（Android Keystore P-256 `PURPOSE_SIGN` / `PURPOSE_AGREE_KEY`）**永不离开 App 主进程**，盲中继 `WSS` 长连接也仅在 App 主进程维护。
2. **带宽与信封约束**：
   - 默认编码档位为 `720x1280@20fps`、`2 Mbps`（约 `250 KB/s`），`repeatPreviousFrameAfterUs = null`（静止画面不产新帧）；
   - 外层加密信封硬上限为 `CryptoConstants.MAX_ENVELOPE_BYTES = 262_144`（256 KiB），经内层 `data_b64` 与外层 AES-GCM 密文双重 Base64（膨胀系数约 `16/9`）后，单分片原始字节默认上限为 `MirrorEncoderConfig.DEFAULT_MAX_CHUNK_RAW_BYTES = 96 KiB`。
3. **跨进程控制面与数据面特性不同**：
   - 控制面（开/关镜像、强制关键帧、查询快照）低频、需强类型与错误语义；
   - 数据面（Annex-B H.264 帧 + SPS/PPS + `pts` + `isKeyFrame`）持续高吞吐、低延迟敏感、需背压/丢非关键帧与零阻塞。

---

## 2. IPC 方案对比

| 维度 | 方案 A：AIDL 新增接口（仅 Binder 方法 / `byte[]` 回调） | 方案 B：复用 `ShellDisplayHelper` `WG_VD_PROTO:` 文本行协议 | 方案 C：AIDL 控制面 + `ParcelFileDescriptor` 管道数据面（混合方案） | 方案 D：独立 `LocalServerSocket`（抽象命名空间） | 方案 E：特权进程直连 WSS / 写 `/data/local/tmp/*.h264` 轮询 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **覆盖全部权限模式**（`uid=2000` 与 `uid=0`） | 是 | **否**（`uid=2000` 直连不拉起 helper，且 App 不直连 helper stdio） | 是 | 是 | 是 |
| **是否需要改 AIDL / 升 `USER_SERVICE_VERSION`** | 需要（当前 `13 → 14`） | 仅 helper 段不需要；App ↔ UserService 段仍需新通道 | 需要（控制面极简方法，`13 → 14`） | 仍需控制通道或固定约定名称 | 文件轮询受 SELinux 隔离 |
| **数据面吞吐与拷贝开销** | 差：高频 `byte[]` 经 Binder 拷贝，与 `captureFrame`/注入争用 1 MiB Binder 缓冲 | 差：Base64 文本膨胀 4/3（~333 KB/s），逐行分配触发 GC 抖动，与 `CAPTURE`/`RELEASE` **队头阻塞** | **优**：匿名管道/socketpair 传输原始二进制帧头+Annex-B，零 Base64、不占 Binder 缓冲 | 优：原生字节流 | 差：磁盘磨损、高延迟、隐私残留文件风险 |
| **安全性与权限边界** | 优：复用 Shizuku Binder 权限边界 | 中：仅父子 stdio 继承 | **优**：FD 经已鉴权 Binder 传递，无全局监听点、不暴露给第三方进程、免额外 SELinux `connectto` 放行 | 中：需额外校验 `SO_PEERCRED` 并处理 MIUI/HyperOS SELinux 域差异 | **否决**：直连 WSS 破坏 Keystore/E2EE 边界；`/data/local/tmp` 普通 App 无权读取 |
| **异常退出自动回收** | 优：`linkToDeath` 自动清理 | 优：stdin EOF 自动释放 | **优**：`linkToDeath` + 管道 EOF/BrokenPipe 双向即时触发 `stopMirror` | 中：需自行维护心跳/重连 | 差：易遗留残余推流或文件 |
| **改造成本与可维护性** | 低（但大帧易踩 Binder 限制） | 低（仅适合控制命令或包一本地文件验收） | **中（可控）**：控制面复用现有模式，数据面协议极简且可纯 JVM 单测 | 中偏高 | 低（但不满足安全/实时要求） |

---

## 3. 包三选型建议及理由

### 推荐方案：**方案 C — AIDL 极简控制面 + `ParcelFileDescriptor` 二进制数据面**（`uid=0` 降权模式内侧同步分离控制与数据）

1. **App ↔ UserService 段**：
   - **控制面**：在 `IMuseShizukuService.aidl` 新增极简强类型方法（例如 `startMirrorWithPipe` / `stopMirror` / `requestMirrorKeyFrame` / `getMirrorSnapshot`），并递增 `USER_SERVICE_VERSION`（`13` → `14`），防止覆盖安装后复用旧 UserService 进程。
   - **数据面**：由 App 或 UserService 创建 `ParcelFileDescriptor.createPipe()` / `createSocketPair()`，经 Binder 仅传递一次 FD。传输轻量级二进制帧头（如 `magic + version + flags(keyFrame/codecConfig) + ptsUs + payloadLen`）+ 原始 Annex-B H.264 负载；**禁止 Base64 文本行，禁止高频 Binder `byte[]` 回调**。
   - **生命周期保护**：App 崩溃、手动关闭、切换后台停止服务、或通知栏点「关闭」时，管道断开/`linkToDeath` 立即触发 `stopMirror`，并先恢复 `VirtualDisplay.surface = imageReader.surface` 再释放编码器与 GL Tee。
   - **与包一/包二无缝对接**：App 读端收到原始帧后直接送入现有 `H264Chunker` 与 `EnvelopeCodec`，继续走盲中继 WSS；不触碰任何 Keystore 私钥。

2. **UserService ↔ ShellDisplayHelperMain 段（仅 `uid=0` 降权模式）**：
   - **保留现有 `WG_VD_PROTO:` 文本行协议**处理低频控制命令（`READY`、`CAPTURE`、`MIRROR_STOP`、`MIRROR_KEYFRAME`、`MIRROR_STATUS`、`RELEASE`），兼容既有单测与降权协议稳定性；
   - **数据面分离**：包三接线时不要把 H.264 实时流塞进 `stdout` 的 `WG_VD_PROTO:` Base64 行。建议在 `ShellDisplayHelperMain` 中通过额外继承/传递的二进制数据管道（或仅父子共享的匿名 `socketpair`/私有 `LocalSocket` 字节流）直接把帧字节转交给 `UserService` 再写入发往 App 的 `ParcelFileDescriptor`（`relay` 仅做原始字节搬运，不解析、不 Base64）。

3. **安全硬约束（包三不可弱化）**：
   - 入口强制校验 `displayId > 0`，主屏永不进入镜像通道；
   - 开关默认关闭、仅限本地 UI/通知栏拨动，`ActionPolicy` 继续硬拒绝所有远程 `mirror.*` / `display.mirror*` / `shizuku.mirror*` 指令；
   - 关着零开销：未开启时不调用新 AIDL、不建管道、不拉起编码器与 GL Tee；
   - E2EE 签名与加密仅在 App 进程执行，中继保持盲转发。

4. **明确不推荐项**：
   - **不**将 H.264 实时流 Base64 后走 `WG_VD_PROTO:` stdout；
   - **不**将实时帧作为高频 `byte[]` 通过 Binder 回调塞回 App；
   - **不**让特权进程（UserService / ShellHelper）直接持有中继连接或明文外发；
   - **不**通过 `/data/local/tmp/*.h264` 文件轮询做线上推流（`MIRROR_START_FILE` 仅保留用于包一本地调试落盘验证）。

---

## 4. 当前包二未接线现状（不假装推流）

为守住「未接线时不假装推流」的诚实边界，包二当前落盘行为如下：

1. **默认注入占位后端与占位 Sink**：
   - `ExecutorForegroundService` 初始化 `MirrorSwitchCoordinator` 时默认注入 `PendingIpcMirrorSessionBackend` 与 `NoOpMirrorSinkFactory`。
   - `IMuseShizukuService.aidl` **未新增**任何镜像接口，`USER_SERVICE_VERSION` 保持 `13`。
2. **各状态如实呈现**：
   - **开关关闭（默认）**：`runtimePhase = OFF`，零开销，不创建 `MirrorOutputSink`、不调用后端、不启动通知定时器。
   - **开关开启、无虚拟副屏**：`runtimePhase = WAITING_FOR_DISPLAY`，通知栏显示「围观镜像已开启 / 等待虚拟副屏创建后生效 · 剩余 XX 分 XX 秒」并带「关闭」按钮。
   - **开关开启、检测到虚拟副屏（`displayId > 0`）**：`PendingIpcMirrorSessionBackend.startMirror()` 严格校验 `displayId > 0` 与配置合法性后，立即 `close()` 占位 Sink，并显式返回 `MirrorBackendStartResult(started = false, error = "跨进程推流通道将在包三接入")`。协调器进入 `MirrorRuntimePhase.ERROR`，UI 状态行与常驻通知栏如实显示「`暂未启动（跨进程推流通道将在包三接入）`」，审计记录 `ERR_ACTION_FAILED`，**绝不假装进入 `RUNNING` 或声称已在推流**。
3. **Helper 侧预留边界**：
   - `ShellDisplayHelperMain.kt` 已存在 `MIRROR_START_FILE` / `MIRROR_STOP` / `MIRROR_KEYFRAME` / `MIRROR_STATUS` 行协议及 `ShellDisplayHelperProtocol` 单测（用于本地 `.h264` 文件调试链路），但尚未与 App 主进程或盲中继推流 Sink 接线。
