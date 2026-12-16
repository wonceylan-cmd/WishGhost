# Phone Executor Brain Client（团子大脑端第一阶段客户端）

严格遵循 [`../docs/protocol.md`](../docs/protocol.md) 与 [`../relay/README.md`](../relay/README.md) 实现的 Python 端到端加密客户端：

- **最小依赖**：仅使用 Python 3.11+ 标准库（`urllib` / `ssl` / `json` / `unittest`）与 `cryptography`。
- **端到端加密与双向认证**：EC P-256（`secp256r1`）临时密钥 ECDH + HKDF-SHA256 + AES-256-GCM（AAD 绑定全部外层信封字段）+ ECDSA-P256-SHA256 先加密后签名（Encrypt-then-Sign）；接收响应严格先验签、查过期与防重放，最后再解密（Verify-then-Decrypt）。
- **第一阶段只读白名单**：客户端本地仅放行 `ui.tree`、`apps.list`、`device.status`、`app.foreground` 与 `appops.query`（`appops.query` 本地标记 `requires_approval=true`，第一阶段手机端预期降级返回 `ERR_SHIZUKU_INACTIVE`）。所有操作类动作（如 `ui.tap`、`ui.input`、`ui.swipe`、`message.send`、`file.delete`、`app.install`、`settings.modify` 等）均在客户端直接拒绝发送，**仅在第二阶段才开放**。

---

## 1. 安装依赖

要求 **Python 3.11+** 及 `cryptography`：

```bash
cd phone-executor/brain-client
python -m pip install -r requirements.txt
```

验证安装并运行单元测试：

```bash
python -m unittest discover -s tests -v
```

---

## 2. 配对流程

### 步骤 1：在团子端生成大脑密钥对与配对模板

`keygen` 必须显式指定 `--out-dir`，且**绝不覆盖**已存在的私钥文件：

```bash
python -m brain_client keygen \
  --out-dir /etc/phone-brain/keys \
  --sender-id brain-main \
  --device-id YOUR_DEVICE_ID \
  --relay-url https://relay.example.com:8443
```

命令会在输出目录生成：
- `brain_sign.pem`（`0600`，ECDSA P-256 长期签名私钥）
- `brain_ecdh.pem`（`0600`，ECDH P-256 长期静态协商私钥；若需复用单密钥可加 `--single-key`，生产推荐分离）
- `brain_sign.pub.b64`、`brain_ecdh.pub.b64`（X.509 SPKI DER 91 字节标准 Base64 公钥）
- `pairing-template.json`（含大脑公钥与**占位令牌**，不含真实密钥或真实令牌）

如需基于已有私钥重新生成配对模板，可使用 `pairing` 子命令：

```bash
python -m brain_client pairing \
  --brain-sign-key /etc/phone-brain/keys/brain_sign.pem \
  --brain-ecdh-key /etc/phone-brain/keys/brain_ecdh.pem \
  --sender-id brain-main \
  --device-id YOUR_DEVICE_ID \
  --relay-url https://relay.example.com:8443 \
  --out /tmp/pairing-template.json
```

### 步骤 2：交换公钥与填充令牌（带外安全通道）

1. 在中继与两端分别生成高熵随机令牌（至少 24 字符，`brain_token` 与 `device_token` 必须不同，例如 `openssl rand -hex 32`）。
2. 将大脑公钥（`brain_sign_pubkey`、`brain_ecdh_pubkey`）、中继地址与 `device_token` 通过线下安全渠道导入手机执行器。
3. 从手机执行器导出 Android Keystore 托管的 `phone_sign_pubkey` 与 `phone_ecdh_pubkey`（SPKI DER Base64，若仅配置单公钥也可填 `phone_pubkey`）。
4. 复制 [`config.example.json`](./config.example.json) 为正式配置（例如 `/etc/phone-brain/config.json`，权限 `chmod 600`），填入 `relay_url`、`brain_token`、密钥路径及手机公钥；也可完全通过环境变量注入。

---

## 3. 配置与环境变量

配置文件路径可通过 `--config /path/to/config.json` 或环境变量 `BRAIN_CLIENT_CONFIG` 指定；同名环境变量优先级高于 JSON 配置：

| JSON 字段 | 环境变量 | 说明 |
| :--- | :--- | :--- |
| `relay_url` | `BRAIN_RELAY_URL` | 中继服务地址（默认强制 `https://`） |
| `brain_token` | `BRAIN_TOKEN` | 大脑端 Bearer 令牌（绝不打印、绝不写入配对模板） |
| `sender_id` | `BRAIN_SENDER_ID` | 大脑节点 ID（默认 `brain-main`） |
| `device_id` | `BRAIN_DEVICE_ID` | 目标手机设备 ID |
| `brain_sign_key_path` | `BRAIN_SIGN_KEY_PATH` | 大脑签名私钥 PEM 路径（加载时检查权限） |
| `brain_ecdh_key_path` | `BRAIN_ECDH_KEY_PATH` | 大脑 ECDH 私钥 PEM 路径（留空则按协议回退复用签名私钥） |
| `phone_sign_pubkey` | `BRAIN_PHONE_SIGN_PUBKEY` | 手机签名公钥（SPKI DER Base64 / PEM / 文件路径） |
| `phone_ecdh_pubkey` | `BRAIN_PHONE_ECDH_PUBKEY` | 手机 ECDH 公钥（留空则回退 `phone_sign_pubkey`） |
| `phone_pubkey` | `BRAIN_PHONE_PUBKEY` | 单公钥兼容别名（同时填充签名与 ECDH 公钥） |
| `tls_ca_file` | `BRAIN_TLS_CA_FILE` | 自签 CA 证书路径（PEM） |
| `tls_client_cert_file` | `BRAIN_TLS_CLIENT_CERT_FILE` | 双向 mTLS 客户端证书路径（PEM） |
| `tls_client_key_file` | `BRAIN_TLS_CLIENT_KEY_FILE` | 双向 mTLS 客户端私钥路径（PEM） |
| `allow_insecure_http` | `BRAIN_ALLOW_INSECURE_HTTP` | 仅限本地开发测试启用明文 HTTP（默认 `false`） |
| `seq_state_path` | `BRAIN_SEQ_STATE_PATH` | 持久化单调递增 `seq` 的状态文件路径（推荐生产配置） |
| `default_ttl_seconds` | `BRAIN_DEFAULT_TTL_SECONDS` | 默认信封有效期秒数（`0..300`，默认 `60`） |
| `default_wait_ms` | `BRAIN_DEFAULT_WAIT_MS` | 默认同步等待响应毫秒数（`0..30000`，默认 `15000`） |

---

## 4. CLI 用法

```bash
# 1. 健康检查（GET /healthz，不携带令牌）
python -m brain_client health --config /etc/phone-brain/config.json

# 2. 提交第一阶段只读任务（同步等待 15 秒）
python -m brain_client submit \
  --config /etc/phone-brain/config.json \
  --action device.status \
  --params '{}' \
  --wait-ms 15000

# 3. 查询前台应用 / 无障碍树 / 应用列表
python -m brain_client submit --config /etc/phone-brain/config.json --action app.foreground --wait-ms 10000
python -m brain_client submit --config /etc/phone-brain/config.json --action ui.tree --params '{"max_depth":12}' --wait-ms 15000
python -m brain_client submit --config /etc/phone-brain/config.json --action apps.list --wait-ms 10000

# 4. 第一阶段预留 AppOps 查询（客户端标注 requires_approval=true，手机端预期返回 ERR_SHIZUKU_INACTIVE）
python -m brain_client submit --config /etc/phone-brain/config.json --action appops.query --params '{"package":"com.example"}' --wait-ms 10000

# 5. 若 submit 返回 status="pending"（HTTP 202），可按 task_id 与 seq 轮询响应
python -m brain_client poll --config /etc/phone-brain/config.json --task-id <TASK_UUID> --seq <SEQ>

# 6. 操作类动作将被客户端直接拒绝（不会加密也不会发往中继）
python -m brain_client submit --config /etc/phone-brain/config.json --action ui.tap --params '{"x":100,"y":200}'
# -> stderr: ERROR [ERR_NOT_IMPLEMENTED_PHASE1] 操作类动作 'ui.tap' 在第一阶段被客户端直接拒绝发送，该类能力仅在第二阶段才开放。
```

---

## 5. 安全说明

1. **TLS 校验默认强制开启**：默认使用系统受信根证书池并强制校验证书链与主机名（最低 TLS 1.2）；支持通过 `tls_ca_file` 信任自签 CA，以及通过 `tls_client_cert_file` / `tls_client_key_file` 开启双向 mTLS。除非显式配置 `allow_insecure_http=true`，否则拒绝连接 `http://`。
2. **私钥保护与权限告警**：`keygen` 显式要求输出目录，以原子独占方式（`O_EXCL`、`0600`）写入私钥，拒绝覆盖已有私钥。POSIX 环境下加载私钥时会检查文件权限位，若组/其他用户有任意权限（`mode & 0o077 != 0`）将立即发出告警提示执行 `chmod 600`。
3. **令牌零泄露**：`brain_token` 绝不打印到标准输出、标准错误、异常消息、`repr(config)` 或配对模板中；`/healthz` 请求不携带 `Authorization` 头。
4. **严格 Verify-then-Decrypt 与防重放**：收到 `task.response` 后按协议顺序执行结构/路由检查 -> 时间戳与过期校验（±15s 容忍漂移）-> 手机公钥 ECDSA 验签 -> `(task_id, seq)` 与防重放检查 -> ECDH+HKDF+AES-256-GCM 带 AAD 解密。任一步失败立即中止，绝不解密未经认证的密文。
5. **第一阶段零写操作防线**：客户端在本地白名单层即拦截全部操作类动作；手机端同样坚持本地零信任策略，不信任远端 `requires_approval`。
