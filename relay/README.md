# Phone Executor Blind Relay (`phone-relay`)

阶段一（Phase 1）**盲中继（Blind Ciphertext Relay）** Go 服务实现，严格遵循 [`../docs/protocol.md`](../docs/protocol.md) 第 3、7、8 节规范：

- **零解密 / 零落盘**：仅解析外层路由元数据（`v`、`msg_type`、`task_id`、`sender_id`、`recipient_id`、`seq`、`issued_at`、`expires_at`），原样转发密文信封，不持有任何端到端密钥，不写磁盘。
- **阅后即焚与 TTL=60s**：离线请求队列与响应暂存仅驻留内存，TTL 上限 60 秒；投递或取走后立即删除并清零缓冲区，后台 `janitor` 周期清理过期条目。
- **最小依赖**：仅使用 Go 1.22 标准库 + `github.com/coder/websocket`。

---

## 1. 接口总览

| 方法与路径 | 鉴权 | 说明 |
| :--- | :--- | :--- |
| `GET /v1/ws?device_id=<id>` | `Authorization: Bearer <device_token>` | 手机执行器主动建立 WSS 长连接；支持服务端 Ping/Pong 心跳保活、同 `device_id` 新连接自动替换旧连接、建连后自动下发未过期离线队列，并接收手机上行的 `task.response` 与 `event.ui_changed` 加密信封。 |
| `POST /v1/tasks?wait_ms=<0..30000>` | `Authorization: Bearer <brain_token>` | 大脑提交 `task.request` 外层密文信封。设备在线实时推送，离线入队（TTL 60s）。`wait_ms > 0` 时同步挂起等待响应：收到返回 `200` + 原样响应信封；超时返回 `202`（含 `code: "ERR_RELAY_TIMEOUT"` 及 `device_online` / `reason: "device_offline"`）。 |
| `GET /v1/tasks/{task_id}/response` | `Authorization: Bearer <brain_token>` | 轮询暂存的 `task.response` 密文信封，取走即焚；尚未就绪返回 `202`，不存在或已超 TTL 返回 `404`。 |
| `GET /v1/events?wait_ms=<0..30000>` | `Authorization: Bearer <brain_token>` | 大脑端长轮询取手机主动上报的 `event.ui_changed` 密文信封队列（内存 TTL 10 分钟、上限 200 条、溢出丢最旧）；返回事件信封 JSON 数组（无事件返回 `[]`）并清空已取事件。 |
| `GET /updates/app.apk` | `Authorization: Bearer <device_token>` | 第三阶段签名自更新 APK 下载端点，服务配置项 `update_apk_path` 指向的文件；文件未配置或不存在时返回 `404`。 |
| `POST /admin/rotate-device-token` | `Authorization: Bearer <brain_token>` | 在线轮换 `device_token`（请求体 `{"new_device_token": "..."}`）；轮换后 10 分钟内新旧 `device_token` 双接受，并原子持久化至 `token_state_file`。 |
| `GET /healthz` | 无 | 仅返回 `{"ok":true}`，不泄露任何设备、队列或配置信息。 |

---

## 2. 构建与测试

要求 **Go 1.22+**。由于本仓库未预提交 `go.sum`，首次在有 Go 环境的机器上构建前请先执行 `go mod tidy`：

```bash
cd phone-executor/relay

# 1. 拉取唯一第三方依赖 github.com/coder/websocket 并生成 go.sum
go mod tidy

# 2. 运行全部单元测试（含竞态检测）
go test -v -race ./...

# 3. 静态编译 Linux amd64 生产二进制（供目标中继主机部署）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o phone-relay .
```

---

## 3. 配置与环境变量

复制 [`config.example.json`](./config.example.json) 为正式配置（例如 `/etc/phone-relay/config.json`，权限必须 `chmod 600`），并生成至少 32 字节的高熵随机令牌（严禁保留 `PLACEHOLDER`，且 `brain_token` 与 `device_token` 必须不同）：

```bash
openssl rand -hex 32   # 生成 brain_token
openssl rand -hex 32   # 再次执行生成独立的 device_token
```

### 主要配置项

| JSON 字段 | 环境变量覆盖 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `listen_addr` | `RELAY_LISTEN_ADDR` | `:8443` | 监听地址 |
| `brain_token` | `RELAY_BRAIN_TOKEN` | 必填 | 大脑端 Bearer 令牌（`>=24` 非空白字符） |
| `device_token`（兼容别名 `phone_token`） | `RELAY_DEVICE_TOKEN` / `RELAY_PHONE_TOKEN` | 必填 | 手机端 Bearer 令牌（与 `protocol.md` 中 `<device_token>` 一致；若配置 `phone_token` 亦可识别） |
| `tls_cert_file` / `tls_key_file` | `RELAY_TLS_CERT_FILE` / `RELAY_TLS_KEY_FILE` | 生产必填 | TLS 服务端证书与私钥路径（最低 TLS 1.2） |
| `mtls_enabled` / `mtls_client_ca_file` | `RELAY_MTLS_ENABLED` / `RELAY_MTLS_CLIENT_CA_FILE` | `false` | 可选双向 mTLS 校验客户端证书 CA 路径 |
| `allow_insecure_http` | `RELAY_ALLOW_INSECURE_HTTP` | `false` | **仅限本机开发测试开关**。设为 `true` 时允许明文 HTTP/WS 并在启动日志输出显眼警告；不可与 `mtls_enabled=true` 同时启用 |
| `queue_ttl_seconds` | `RELAY_QUEUE_TTL_SECONDS` | `60` | 内存队列与响应暂存 TTL（上限 `60` 秒） |
| `max_queue_per_device` | `RELAY_MAX_QUEUE_PER_DEVICE` | `32` | 单设备最大待下发离线信封数（上限 `1024`） |
| `event_queue_ttl_seconds` | `RELAY_EVENT_QUEUE_TTL_SECONDS` | `600` | 上行事件内存队列 TTL（10 分钟，上限 `600` 秒） |
| `max_event_queue` | `RELAY_MAX_EVENT_QUEUE` | `200` | 上行事件内存队列上限（超出丢弃最旧事件） |
| `max_envelope_bytes` | `RELAY_MAX_ENVELOPE_BYTES` | `262144` | 单条信封大小上限（默认 `256 KiB`） |
| `max_connections` | `RELAY_MAX_CONNECTIONS` | `64` | 最大同时在线设备 WSS 连接数 |
| `max_wait_ms` | `RELAY_MAX_WAIT_MS` | `30000` | `POST /v1/tasks?wait_ms=` 允许的最大挂起毫秒数 |
| `rate_limit_rps` / `rate_limit_burst` | `RELAY_RATE_LIMIT_RPS` / `RELAY_RATE_LIMIT_BURST` | `10.0` / `20` | 按客户端 IP 与按令牌哈希分别执行的令牌桶限流参数 |
| `ping_interval_seconds` / `pong_timeout_seconds` | `RELAY_PING_INTERVAL_SECONDS` / `RELAY_PONG_TIMEOUT_SECONDS` | `45` / `15` | 服务端 WSS 心跳探测周期与 Pong 超时（设为 `0` 关闭主动 Ping） |
| `read_timeout_seconds` / `write_timeout_seconds` | `RELAY_READ_TIMEOUT_SECONDS` / `RELAY_WRITE_TIMEOUT_SECONDS` | `15` / `10` | HTTP 读/写及 WSS 单次写超时 |
| `trust_proxy_headers` | `RELAY_TRUST_PROXY_HEADERS` | `false` | 仅当部署在受控反向代理后才可开启，用于限流提取 `X-Forwarded-For` |
| `update_apk_path` | `RELAY_UPDATE_APK_PATH` | `""` | 可选，`GET /updates/app.apk` 服务的签名 APK 文件路径；未设置或文件不存在返回 `404` |
| `token_state_file` | `RELAY_TOKEN_STATE_FILE` | 随 `-config` 同目录 `token-state.json` | 令牌轮换状态持久化文件路径（权限 `0600`），记录当前及 10 分钟宽限期内的旧 `device_token` |

配置文件路径可通过 `-config /path/to/config.json` 或环境变量 `RELAY_CONFIG` 指定；若传入 `-config ""`，则完全通过 `RELAY_*` 环境变量启动。

### 本机明文测试示例（仅限 `127.0.0.1`）

```bash
RELAY_LISTEN_ADDR="127.0.0.1:8080" \
RELAY_ALLOW_INSECURE_HTTP="true" \
RELAY_BRAIN_TOKEN="$(openssl rand -hex 24)" \
RELAY_DEVICE_TOKEN="$(openssl rand -hex 24)" \
./phone-relay -config ""
```

---

## 4. systemd 部署指南

仓库已提供硬化后的 unit 文件 [`systemd/phone-relay.service`](./systemd/phone-relay.service)：

```bash
# 1. 创建专用无登录系统用户与目录
sudo useradd --system --no-create-home --shell /usr/sbin/nologin phone-relay
sudo mkdir -p /opt/phone-relay /etc/phone-relay/certs

# 2. 安装二进制、配置与 TLS 证书（确保最小权限）
sudo install -m 0755 -o root -g phone-relay ./phone-relay /opt/phone-relay/phone-relay
sudo install -m 0640 -o root -g phone-relay ./config.json /etc/phone-relay/config.json
sudo chown -R root:phone-relay /etc/phone-relay/certs
sudo chmod 0750 /etc/phone-relay /etc/phone-relay/certs
sudo chmod 0640 /etc/phone-relay/certs/server.key

# 3. 安装并启动 systemd 服务
sudo cp ./systemd/phone-relay.service /etc/systemd/system/phone-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now phone-relay
sudo systemctl status phone-relay
sudo journalctl -u phone-relay -f
```

---

## 5. 安全说明

1. **常量时间鉴权**：令牌比对使用 `crypto/sha256` 哈希后经 `crypto/subtle.ConstantTimeCompare` 比较，防止内容与长度计时侧信道泄露。
2. **日志脱敏**：日志仅输出 `device_id`、`task_id`、客户端 IP、字节长度及错误类别，**绝不记录 Bearer 令牌、密文、签名或任何载荷内容**；限流桶以令牌 SHA-256 前缀作键，不保存原始令牌。
3. **内存防泄漏硬化**：systemd unit 强制启用 `MemorySwapMax=0`（禁止把内存密文队列换出到 Swap）、`ProtectSystem=strict`、`NoNewPrivileges=true`、`CapabilityBoundingSet=`（零特权）；Go 进程在信封消费、过期或关闭时主动 `clear()` 清零字节切片。
4. **生产强制 TLS**：`allow_insecure_http` 默认 `false`；生产公网节点必须使用有效 TLS 1.2/1.3 证书（建议配合 `mtls_enabled: true`），严禁公网开启明文模式。
5. **抗 DoS 保护**：强制单帧大小上限（`256 KiB`）、每设备队列上限、总连接数上限、每 IP + 每令牌双维度限流与空闲桶自动回收，并禁用 WebSocket 压缩以规避压缩侧信道与内存放大攻击。
