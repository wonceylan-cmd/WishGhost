# 手机直连执行器（第一阶段）通信与密码学协议规范

版本：`v1`（Phase 1 只读安全基线）

---

## 1. 设计目标与信任模型

1. **零入站与 VPN 共存**：手机端（Android 设备，如 Android 15）日常可能由代理工具占用系统唯一 `VpnService` 槽位。执行器不开任何本地监听端口、不申请 VPN 权限，仅通过主动出站 `WSS (TLS 1.3 / 1.2)` 长连接接入自托管盲中继节点（VPS）。
2. **盲中继（Blind Relay）**：中继仅根据外层路由元数据在内存队列（`TTL = 60s`）中转发或暂存密文信封，**不持有任何端到端解密私钥或签名私钥，不落盘任何业务载荷**。即使中继内存被观测或遭入侵，攻击者也无法解密业务数据，亦无法伪造或篡改任务指令。
3. **端到端加密与双向签名（E2EE + Mutual Auth）**：
   - 团子大脑（Brain）与手机执行器（Phone）各自持有独立的签名密钥对与静态协商密钥对。
   - 大脑私钥存储于团子 VM 上权限受限（`0600`）的独立密钥文件中（通过环境变量或配置文件传入路径，绝不硬编码，亦不依赖不支持通用任意签名的 Secure Vault）。
   - 手机私钥在设备端生成并托管于硬件背书的 **Android Keystore**（私钥永不离开安全硬件/系统 Keystore）。
4. **本地零信任策略（Local Zero-Trust Policy）**：手机端不信任远端传入的 `requires_approval` 布尔值；所有禁区黑名单、微信敏感 Activity 熔断、阶段一写操作拦截、密码与验证码脱敏均在手机本地出网前强制执行。

---

## 2. 密钥体系与编码约定

为兼容 Android 15 KeyMint 硬件用途隔离（禁止同一硬件密钥混用 `PURPOSE_SIGN` 与 `PURPOSE_AGREE_KEY`）并遵循密码学密钥分离原则，通信双方各自维护两个 NIST P-256 (`secp256r1`) 密钥用途：

| 主体 | 签名密钥对（ECDSA P-256） | 静态协商密钥对（ECDH P-256） | 私钥存储位置 |
| :--- | :--- | :--- | :--- |
| **团子大脑 (Brain)** | `brain_sign_key` | `brain_ecdh_key`（若未单独配置可回退复用，推荐分离） | 团子 VM 权限受限文件 (`chmod 600`) |
| **手机执行器 (Phone)** | `<alias>_sign` (`PURPOSE_SIGN`) | `<alias>_ecdh` (`PURPOSE_AGREE_KEY`) | 手机 Android Keystore 硬件/系统隔离区 |

- **二进制编码统一规范**：协议 JSON 中的所有公钥、随机数、密文、签名均采用 **RFC 4648 标准 Base64**（单行无换行，保留 `=` 填充）。
- **公钥字节格式**：统一采用标准 **X.509 SubjectPublicKeyInfo (SPKI) DER**（P-256 SPKI DER 固定为 91 字节）。
- **ECDSA 签名格式**：统一采用标准 **ASN.1 DER**（`SEQUENCE { r INTEGER, s INTEGER }`，哈希算法 `SHA-256`）。

---

## 3. 外层信封格式（Outer Envelope）

中继转发的顶层 JSON 结构如下（单帧大小上限 `256 KiB`）：

```json
{
  "v": 1,
  "msg_type": "task.request",
  "task_id": "550e8400-e29b-41d4-a716-446655440000",
  "seq": 1,
  "sender_id": "brain-main",
  "recipient_id": "YOUR_DEVICE_ID",
  "issued_at": 1797336600,
  "expires_at": 1797336660,
  "ephemeral_pubkey": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...",
  "nonce": "a1b2c3d4e5f6g7h8",
  "ciphertext": "8f9e2a...",
  "signature": "MEUCIQD..."
}
```

### 字段约束
- `v`：协议版本号，固定整数 `1`。
- `msg_type`：仅允许 `"task.request"`（大脑 -> 手机）或 `"task.response"`（手机 -> 大脑）。
- `task_id`：全局唯一任务标识（UUIDv4 或 `[A-Za-z0-9._:-]{8,64}`）；响应信封必须回填对应请求的 `task_id`。
- `seq`：正整数（`>= 1`）。请求端单调递增；响应信封回填所响应请求的 `seq`。
- `sender_id` / `recipient_id`：节点标识符，正则 `^[A-Za-z0-9._:-]{1,64}$`（严禁包含换行符 `\n`）。
- `issued_at` / `expires_at`：Unix 秒级时间戳。必须满足 `expires_at >= issued_at` 且 `expires_at - issued_at <= 300`（默认 `60s`）。
- `ephemeral_pubkey`：发送方为**本条信封一次性随机生成**的临时 P-256 公钥（SPKI DER Base64），提供逐包前向保密（Forward Secrecy）。
- `nonce`：12 字节（96-bit）密码学安全随机 GCM IV 的 Base64。
- `ciphertext`：`AES-256-GCM` 输出的 `密文 || 16字节认证标签(Tag)` 的 Base64。
- `signature`：发送方使用自身长期签名私钥对规范化签名原文生成的 `ECDSA-P256-SHA256` DER 签名 Base64。

---

## 4. 密码学流程（Encrypt-then-Sign / Verify-then-Decrypt）

### 4.1 规范化 AAD 构造
为彻底消除不同语言 JSON 序列化键序或空白符差异，外层信封除 `ciphertext` 与 `signature` 外的全部字段按如下固定顺序以 `\n`（`0x0A`）拼接并编码为 UTF-8 字节串，作为 `AES-256-GCM` 的 **AAD（Additional Authenticated Data）**：

```text
AAD = UTF8(
  "muse-envelope-v1\n" +
  str(v) + "\n" +
  msg_type + "\n" +
  task_id + "\n" +
  str(seq) + "\n" +
  sender_id + "\n" +
  recipient_id + "\n" +
  str(issued_at) + "\n" +
  str(expires_at) + "\n" +
  ephemeral_pubkey + "\n" +
  nonce
)
```

### 4.2 密钥派生（ECDH + HKDF-SHA256）
1. 发送方生成临时 P-256 密钥对 `(eph_priv, eph_pub)`，计算原始 ECDH 共享秘密：
   `Z = ECDH_P256(eph_priv, recipient_static_ecdh_pub)`（32 字节大端无符号 X 坐标，保留前导零）。
2. 生成 12 字节随机 `nonce_bytes`。
3. 使用 RFC 5869 **HKDF-SHA256** 派生 32 字节对称密钥：
   - `IKM` = `Z`（32 字节）
   - `salt` = `nonce_bytes`（12 字节）
   - `info` = `UTF8("muse-phone-executor-v1|aes-256-gcm|" + sender_id + "|" + recipient_id)`
   - `L` = `32` 字节（256-bit AES 密钥）

### 4.3 加密与签名（发送方）
1. 使用 `AES-256-GCM`（Tag 长度 128-bit / 16 字节）加密内层 UTF-8 明文 JSON：
   `ct_with_tag = AES_256_GCM_Encrypt(key=aes_key, iv=nonce_bytes, plaintext=inner_json_utf8, aad=AAD)`
   编码 `ciphertext = Base64(ct_with_tag)`。
2. 构造签名原文（Encrypt-then-Sign）：
   `signing_input = UTF8(AAD_str + "\n" + ciphertext)`
3. 使用发送方长期 ECDSA P-256 签名私钥计算 `SHA256withECDSA` 签名并 Base64 编码写入 `signature`。

### 4.4 验签、防重放与解密（接收方）
接收方**严格按以下顺序**执行校验，任一步骤失败立即丢弃或拒绝（**绝不先解密未验签密文**）：
1. **结构与路由校验**：校验 `v == 1`、`msg_type` 预期匹配、`recipient_id` 等于本机 ID、`sender_id` 等于已配对对端 ID、标识符仅含安全 ASCII 字符。
2. **时间戳与过期校验**（容忍时钟漂移 `MAX_CLOCK_SKEW = 15s`，最大有效期 `MAX_TTL = 300s`）：
   - 若 `issued_at > now + 15` 或 `expires_at < issued_at` 或 `expires_at - issued_at > 300` -> 拒绝（`ERR_INVALID_TIMESTAMP`）。
   - 若 `now > expires_at + 15` -> 拒绝（`ERR_ENVELOPE_EXPIRED`）。
3. **ECDSA 验签**：按 4.1 与 4.3 重建 `AAD` 与 `signing_input`，使用已配对的对端签名公钥校验 `signature`。失败 -> 拒绝（`ERR_BAD_SIGNATURE`）。
4. **防重放校验**：
   - 对于 `task.request`：检查 `task_id` 与 `(sender_id, seq)` 是否已存在于防重放缓存/审计记录中；若重复（或 `seq <= 0`）-> 拒绝（`ERR_REPLAY_DETECTED`）。
   - 对于 `task.response`：检查 `(task_id, seq)` 是否精确匹配当前等待的挂起请求且未被消费过；否则拒绝（`ERR_REPLAY_DETECTED`）。
5. **ECDH + AES-256-GCM 解密**：使用本机静态 ECDH 私钥与信封 `ephemeral_pubkey` 协商出 `Z`，经相同 HKDF-SHA256 参数派生 `aes_key`，传入 `AAD` 解密并验证 128-bit GCM Tag。失败 -> 拒绝（`ERR_DECRYPT_FAILED`）。
6. 验签与解密均通过后，将该 `(msg_type, task_id)` 及 `(sender_id, seq)` 正式记入防重放存储。

---

## 5. 内层业务载荷（Inner Payload）

### 5.1 任务请求（`msg_type = "task.request"` 解密后）
```json
{
  "action": "ui.tree",
  "params": {},
  "requires_approval": false
}
```

#### 第一阶段动作清单
| 动作 (`action`) | 类型 | 第一阶段行为 | 本地 `requires_approval` 判定 |
| :--- | :--- | :--- | :--- |
| `ui.tree` | 只读 | 采集活动窗口无障碍节点树（`canTakeScreenshot=false`），执行黑名单/微信熔断与密码/验证码 `[REDACTED]` 脱敏 | `false` |
| `apps.list` | 只读 | 枚举启动器可见应用列表及本地黑名单标记 | `false` |
| `device.status` | 只读 | 返回电量、充电状态、网络类型、VPN 活跃标志、亮屏状态、无障碍与 Shizuku 降级状态 | `false` |
| `app.foreground` | 只读 | 返回当前前台包名与类名（命中禁区时返回熔断标记） | `false` |
| `shizuku.*` | 预留 | 本阶段不实现，统一降级返回 `ERR_SHIZUKU_INACTIVE` 并记审计 | `true` |
| `ui.tap` / `ui.input` / `ui.swipe` / `message.send` / `file.delete` / `app.install` / `settings.modify` / 其他写操作 | 操作类 | **本阶段不实现执行路径**；忽略远端 `requires_approval`，本地强制判定 `local_requires_approval=true`，记入哈希链审计日志并返回 `ERR_NOT_IMPLEMENTED_PHASE1` | `true`（本地强制） |

### 5.2 任务响应（`msg_type = "task.response"` 解密后）
```json
{
  "ok": true,
  "code": "OK",
  "message": "success",
  "policy": {
    "local_requires_approval": false,
    "redacted_count": 1
  },
  "data": {}
}
```

### 5.3 技能回放（Guarded Programs，v0.4.6 新增）

允许将多步操作打包为带前置条件守卫（`expect`）与参数占位（`{{param}}`）的 JSON 程序，在手机执行器本地确定性逐步执行并持久化为可回放技能。

#### 新增动作列表
| 动作 (`action`) | 说明 |
| :--- | :--- |
| `program.save` | 校验并持久化保存程序至手机本地（`name`、`description`、`params`、`steps`），记录 `created_at_sec` 与 `updated_at_sec`。 |
| `program.list` | 列出已保存程序元数据（`name`、`description`、`created_at_sec`、`updated_at_sec`、`step_count`、参数声明）。**绝不回传 `default_value` 或任何敏感参数值**。 |
| `program.run` | 按已保存 `name` 回放，或直接下发内联 `program` 执行（支持 `save_on_success: true` 在全部步骤成功后自动保存）。运行时传入 `args` 替换 `{{param}}`，缺参直接返回 `ERR_MISSING_PARAM` 且不执行任何步骤。 |
| `program.delete` | 按 `name` 删除已保存程序；不存在返回 `ERR_PROGRAM_NOT_FOUND`。 |

#### JSON 程序结构示例
```json
{
  "name": "open_notes_search",
  "description": "打开笔记并输入搜索词",
  "params": [
    { "name": "query", "required": true, "sensitive": false, "description": "搜索关键词" }
  ],
  "steps": [
    {
      "action": "app.launch",
      "params": { "package_name": "com.example.notes" }
    },
    {
      "action": "ui.tap",
      "params": { "text": "搜索" },
      "expect": {
        "text": "搜索",
        "ref": "e_12345678",
        "fingerprint": "fp_0123456789abcdef",
        "display_id": 0,
        "timeout_ms": 3000
      }
    },
    {
      "action": "ui.input",
      "params": { "text": "{{query}}" },
      "expect": { "text": "搜索", "timeout_ms": 2000 }
    }
  ]
}
```

#### 执行语义与安全约束
1. **前置条件守卫（`expect`）**：支持 `text`（UI 文本/描述包含）、`ref`（元素稳定 ref 存在）、`fingerprint`（屏幕指纹匹配）任一或组合，以及可选 `timeout_ms`（`0..15000`）。条件不符时立即停在该步（绝不盲点），返回 `ERR_EXPECT_FAILED` 及 `failed_step`、`failed_step_number`、`expected` 与已脱敏的 `actual` 摘要。
2. **禁止嵌套与越权**：程序步骤仅允许复用只读、第二阶段受控操作与虚拟屏白名单动作，严禁嵌套 `program.*` 或调用 `update.install` / `token.rotate`。
3. **安全闸门全程生效**：每一步均经同一本地策略引擎与执行器分发，黑名单拒绝（`ERR_BLACKLISTED_PACKAGE`）、敏感 Activity 熔断（`ERR_SENSITIVE_ACTIVITY_FUSED`）、付款/银行/钱包/密码/验证码/账号安全硬拒绝（`ERR_SENSITIVE_NODE_BLOCKED`）、敏感词本地确认弹窗（`ERR_USER_DENIED` / `ERR_CONFIRM_TIMEOUT` / `ERR_CONFIRM_UNAVAILABLE`）与一键停用（`ERR_EXECUTOR_PAUSED`）在回放时同样强制生效，绝不可绕过。
4. **全链路审计**：`program.run` 的开始（`program.run.start`）、每步执行（`program.run.step`）、成功结束（`program.run.end`）与失败/停步（`program.run.failed`）均写入本地哈希链审计日志，且不落盘敏感参数值或输入明文。

### 5.4 密码/验证码主屏交接（Password Handoff，v0.4.7 新增）

当普通应用（未命中黑名单/金融硬拒绝）的输入或点击操作命中密码/OTP 输入框时，手机执行器**绝不代填、绝不读取输入内容**，而是自动挂起当前任务并交接给用户在手机主屏手动填写。

#### 主动上报事件：`event.handoff`
外层信封 `msg_type = "event.handoff"`（复用既有加密事件通道与 `EventSeqStore`），内层载荷仅含非敏感元数据，严禁包含任何密码、验证码、节点文本或截图：
```json
{
  "event": "handoff",
  "handoff_id": "ho-0123456789ab",
  "task_id": "550e8400-e29b-41d4-a716-446655440000",
  "package_name": "com.example.forum",
  "reason": "password_input",
  "timeout_sec": 180,
  "display_id": 0,
  "from_virtual_display": false,
  "brought_to_main_display": false
}
```
- `reason`：`"password_input"` 或 `"otp_input"`。
- 若目标应用运行在虚拟屏（`display_id > 0`），执行器尝试将其带到主屏并上报 `from_virtual_display` / `brought_to_main_display`。

#### 远端恢复动作：`handoff.resume`
| 动作 (`action`) | 参数 (`params`) | 说明 |
| :--- | :--- | :--- |
| `handoff.resume` | `{"handoff_id": "ho-..."}`（可选） | 走执行器快速通道并行唤醒正在等待主屏人工填写的挂起任务（不阻塞于原任务互斥锁）；用户也可直接点击手机端通知或主界面「已填好，继续」按钮恢复。 |

#### 安全约束与超时行为
1. **硬拒绝优先级高于 Handoff**：银行、支付、钱包、密码管理器、执行器自身包名（`ERR_BLACKLISTED_PACKAGE`）、微信支付/转账/红包等敏感 Activity（`ERR_SENSITIVE_ACTIVITY_FUSED`）及节点含付款/转账/钱包/银行/支付/账号安全等金融关键词（`ERR_SENSITIVE_NODE_BLOCKED`）始终硬拒绝，绝不进入 handoff。
2. **可配置超时**：默认等待 `180` 秒（范围 `10..600` 秒）；超时仍未恢复时返回 `ERR_HANDOFF_TIMEOUT`，并仅记录元数据审计（`handoff.start` / `handoff.complete` / `handoff.timeout`），绝不落盘任何密码或验证码明文。

### 5.5 端侧 OCR 兜底与按文字点按（v0.4.8 新增）

针对自绘引擎、Canvas/WebView/Flutter 或无障碍节点稀疏页面，手机执行器内置 **ML Kit Text Recognition 端侧中文模型（`com.google.mlkit:text-recognition-chinese`）**，100% 本地离线运行，**绝不调用云端 OCR、绝不落盘或上传截图帧**。

#### 1. `ui.tree` / `display.tree` 自动兜底与显式触发
- **请求参数（向后兼容）**：新增可选布尔参数 `force_ocr`（默认 `false`）。
- **自动触发阈值**：当无障碍树中有效节点（具备合法 `bounds` 且含 `text`/`content_description` 或 `clickable`/`editable`）数量低于阈值（默认 `3` 个，含空树）时，自动对当前主屏或虚拟屏单帧截图运行端侧 OCR；若 `force_ocr=true` 则无论无障碍树是否稀疏均显式触发。
- **响应新增字段（向后兼容）**：
  - `ocr_triggered` (`bool`)：本次是否触发端侧 OCR；
  - `ocr_trigger_reason` (`"sparse_tree" | "force_ocr"`，触发时返回)；
  - `ocr_engine` (`string`，如 `"mlkit-chinese-ondevice"`)；
  - `ocr_block_count` (`int`)；
  - `ocr_blocks` (`array`)：每项均标注 `source = "ocr"`，包含 `text`（已脱敏）、`bounds`（已映射到目标屏幕逻辑像素坐标）、`normalized_bounds`（`[0.0, 1.0]` 归一化坐标）、`redacted`（是否命中脱敏）与可选 `confidence`；
  - `ocr_error` (`string`，可选，仅当触发 OCR 但采集/识别异常时降级返回，不阻断原无障碍树响应)。

#### 2. 按 OCR 文字点按
| 动作 (`action`) | 参数 (`params`) | 说明 |
| :--- | :--- | :--- |
| `ui.tap_text_ocr` | `{"text": "目标文字"}` | 在主屏运行端侧 OCR 并按文字点按中心坐标（亦支持 `ui.tap` 传入 `{"text": "...", "source": "ocr"}`）。 |
| `display.tap_text_ocr` | `{"display_id": 2, "text": "目标文字"}` | 在独立虚拟屏（`display_id > 0`）运行端侧 OCR，将帧坐标线性映射到虚拟屏逻辑坐标后注入点按（亦支持 `display.tap` 传入 `{"display_id": 2, "text": "...", "source": "ocr"}`）。 |

#### 3. 匹配规则、脱敏与安全闸门
1. **精确优先、包含兜底、多匹配绝不盲点**：先做忽略大小写的精确匹配，若无再做包含匹配；若任一阶段命中 `>= 2` 个候选块，立即拒绝盲点并返回 `ERR_OCR_AMBIGUOUS_MATCH` 及已脱敏的 `candidates` 列表。
2. **本地脱敏与零上传**：OCR 图像仅在内存中临时处理并在 `finally` 立即回收，绝不写磁盘、绝不上传；所有 OCR 输出文本在返回与候选展示前均强制经 `SensitiveDataRedactor` 对验证码/银行卡号/身份证号/明文 Token 打码（`[REDACTED]`）并计入 `redacted_count`。
3. **三档安全闸门同样生效**：黑名单/敏感 Activity 熔断、支付/密码/验证码硬拒绝（`ERR_SENSITIVE_NODE_BLOCKED`，含脱敏块硬拒绝）及敏感词主屏本地弹窗确认（`ERR_USER_DENIED` / `ERR_CONFIRM_TIMEOUT` / `ERR_CONFIRM_UNAVAILABLE`）全程强制生效；本地审计日志仅记录触发原因、块数量、匹配类型与脱敏计数，绝不落盘敏感正文。

---

## 6. 连接与心跳状态机（手机端）

```text
                  +-----------------------+
                  |      USER_PAUSED      |<---- 用户开启“一键停用”
                  | (立即断连，绝不自动重连) |      (任何状态下最高优先级抢占)
                  +-----------+-----------+
                              | 用户手动恢复启用
                              v
                  +-----------------------+
        +-------->|      CONNECTING       |<-------------------+
        |         | (主动出站 WSS 握手)    |                    |
        |         +-----+-----------+-----+                    |
        |   握手成功     |           | 握手/传输失败             |
        |               v           v                          |
        |         +-----+-----+ +---+-------------------+      |
        |         | CONNECTED | |    BACKOFF_RETRY      |      |
        |         | (自适应心跳)| | min(120s,2s*2^k)*抖动 |------+
        |         +-----+-----+ +-----------------------+
        |               |
        |               | 息屏持续满 5 分钟 (300s)
        |               v
        |         +-----------------------+
        +---------+ HIBERNATING_SCREEN_OFF|
          亮屏唤醒 | (优雅关闭连接，省电休眠)|
                  +-----------------------+
```

### 自适应心跳档位（`CONNECTED` 状态）
| 屏幕状态 | 活动网络 | 心跳间隔 |
| :--- | :--- | :--- |
| 亮屏 (`interactive=true`) | Wi-Fi | **60 秒** |
| 亮屏 (`interactive=true`) | 移动数据 / 其他 | **120 秒** |
| 息屏 (`interactive=false`) | Wi-Fi | **120 秒** |
| 息屏 (`interactive=false`) | 移动数据 / 其他 | **240 秒** |

---

## 7. 中继传输接口（Relay Wire Endpoints）

中继仅暴露 TLS（可选双向 mTLS）保护下的以下最小端点：
1. `GET /v1/ws?device_id=<id>`（WebSocket Upgrade，Header: `Authorization: Bearer <device_token>`）
   - 手机执行器主动建立长连接；连接建立后拉取该 `device_id` 内存队列中未过期的 `task.request` 信封；手机处理完毕后通过同一 WSS 连接上行发送 `task.response` 信封。
2. `POST /v1/tasks?wait_ms=<0..30000>`（Header: `Authorization: Bearer <brain_token>`, Body: `task.request` 外层信封 JSON）
   - 团子客户端投递加密签名后的 `task.request` 信封。
   - 若手机在线则实时下推，否则放入内存队列（`TTL = 60s`）。
   - 若 `wait_ms > 0`，服务端在内存通道上同步挂起等待对应 `task_id` 的 `task.response` 信封；收到即刻返回 HTTP `200` 及响应信封 JSON（并立即从内存清除）；超时仍未收到则返回 HTTP `202 Accepted`（`{"status":"pending","task_id":"..."}`）。
3. `GET /v1/tasks/{task_id}/response`（Header: `Authorization: Bearer <brain_token>`）
   - 轮询获取暂存于内存中（`TTL = 60s`）的响应信封，取走即焚；尚未就绪返回 HTTP `202`，不存在或已超 TTL 销毁返回 HTTP `404`。
4. `GET /healthz`
   - 仅返回 `{"ok":true}`，不含任何设备与任务敏感信息。

---

## 8. 标准错误码表

| 错误码 | 触发层次 | 含义说明 |
| :--- | :--- | :--- |
| `OK` | 执行器 | 只读任务执行成功 |
| `ERR_BAD_SIGNATURE` | 协议密码层 | ECDSA P-256 签名校验失败 |
| `ERR_DECRYPT_FAILED` | 协议密码层 | ECDH 协商或 AES-256-GCM 解密 / AAD 完整性认证失败 |
| `ERR_ENVELOPE_EXPIRED` | 协议密码层 | 信封已超过 `expires_at`（含 15s 容忍漂移） |
| `ERR_INVALID_TIMESTAMP` | 协议密码层 | `issued_at` 超前、`expires_at < issued_at` 或有效期大于 300s |
| `ERR_REPLAY_DETECTED` | 协议密码层 | `task_id` 或 `(sender_id, seq)` 命中重放拦截 |
| `ERR_NOT_IMPLEMENTED_PHASE1` | 策略/能力层 | 第一阶段不实现任何操作类执行路径（已强制记入本地审计链） |
| `ERR_BLACKLISTED_PACKAGE` | 安全禁区层 | 命中银行/支付/钱包/密码库/系统安全设置/执行器自身包名黑名单 |
| `ERR_SENSITIVE_ACTIVITY_FUSED` | 安全禁区层 | 命中微信等应用敏感 Activity（wallet/remittance/luckymoney/PayUI 等）熔断 |
| `ERR_ACCESSIBILITY_INACTIVE` | 能力层 | Android 无障碍服务尚未开启，无法读取界面树或前台窗口 |
| `ERR_SHIZUKU_INACTIVE` | 能力层 | Shizuku/AppOps 第一阶段仅保留接口，默认降级返回此错误码 |
| `ERR_EXECUTOR_PAUSED` | 状态控制层 | 手机端已开启“一键停用”开关 |
| `ERR_INVALID_PARAMS` | 能力层 | 请求 JSON 结构或动作参数格式非法 |
| `ERR_PROGRAM_NOT_FOUND` | 技能回放层 | 未找到指定名称的已保存 Guarded Program |
| `ERR_EXPECT_FAILED` | 技能回放层 | 程序步骤的 `expect` 前置条件不符（或超时未满足），已立即停步 |
| `ERR_MISSING_PARAM` | 技能回放层 | 程序运行时缺少必需的 `{{param}}` 参数，已拒绝执行 |
| `ERR_HANDOFF_TIMEOUT` | 密码交接层 | 等待用户在主屏填写密码/验证码超时，未恢复原任务 |
| `ERR_OCR_AMBIGUOUS_MATCH` | 端侧 OCR 层 | OCR 命中多个候选文本块，拒绝盲点并返回已脱敏候选列表 |
| `ERR_OCR_UNAVAILABLE` | 端侧 OCR 层 | 端侧 OCR 引擎不可用、截图帧采集失败或本地识别异常 |
| `ERR_RELAY_TIMEOUT` | 客户端/中继 | 等待响应超过指定超时或中继 60s TTL |

---

## 9. 动作实现设计原则（Design Principle，v0.4.15+）

- **优先使用结构化系统 API，避免依赖人类可读文本日志**：后续新增系统信息、诊断或状态查询类动作时，应优先调用结构化 Android Binder / SystemService API（如 `BatteryManager`、`UsageStatsManager`、`PackageManager`、`AppOpsManager`）或结构化导出格式（如 `--checkin` / protobuf），**尽量避免解析面向人类阅读的 `dumpsys` 文本输出**。
- **原因**：`dumpsys` 文本输出在 AOSP 大版本演进（例如 Android 12+ `BatteryUsageStats` 将 `Uid` 改为大写 `UID`、`Proc state:` 去除 `for` 后缀）及 OEM ROM 定制（如 ColorOS 段落标题、单位后缀与分身用户 `u999a*`）间缺乏稳定契约，易出现静默解析失效。若受权限路径限制必须解析文本 dump，需同时提供 `--checkin` / 多格式兜底与脱敏回归测试夹具。
