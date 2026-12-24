# WishGhost 围观镜像最小观看页

## 数据流向（不新开明文通道）

观看端不直接连接手机，也不在中继解密，完整链路如下：

1. **手机虚拟副屏**（`displayId > 0`，主屏永不进通道）经 GL Tee 分路到 `MirrorH264Encoder`（默认 `720x1280@20fps`，静止画面不产新帧）。
2. **Shizuku UserService / 降权 Helper** 将原始 Annex-B H.264 帧写入 **24 字节头二进制管道**（`ParcelFileDescriptor`，严禁 Base64 实时流或高频 Binder `byte[]` 回调；`uid=0` 降权 helper 通过一次性抽象 `LocalSocket` + `SO_PEERCRED uid=2000` 校验搬运原始字节）。
3. **App 主进程**（持有 Android Keystore E2EE 私钥）在 `RelayMirrorSink` 中经 `H264Chunker` 按 ≤96 KiB 分片，复用 `EnvelopeCodec.sealEnvelope`（`msg_type = "event.mirror_chunk"`）端到端加密（单信封严格 ≤262,144 B）。
4. **盲中继 WSS**（`GET /v1/ws`）原样将密文信封存入独立有界内存队列（上限 120 条、TTL 10s、溢出丢最旧，**不挤占控制事件队列、不解密、不落盘**）。
5. **大脑端 / 观看端代理** 调用 `GET /v1/events?stream=mirror&wait_ms=5000`（带 `Authorization: Bearer <brain_token>`），用现有 `brain_client` 验签 + ECDH/HKDF/AES-256-GCM 解密并按 `(frame_id, chunk_index)` 重组帧，再通过本机 `http://127.0.0.1:8787/api/mirror/frame` 返回 `{data_b64, pts_us, is_key_frame}`。
6. **`index.html`**（WebCodecs `VideoDecoder`）解码并渲染到 `<canvas>`，同时支持直接打开包一本地录制的 `.h264` 文件离线验证。

## 启动说明

- 直接用 Chrome/Edge 94+ 打开本目录（建议经 `python -m http.server` 在 `localhost` 提供静态服务以满足 WebCodecs 安全上下文）。
- 离线验证：点击文件选择框加载 `.h264` 文件即可。
- 联调模式：启动本地大脑解密代理后点「连接播放」（私钥仅保留在大脑端，绝不写入浏览器 HTML）。
