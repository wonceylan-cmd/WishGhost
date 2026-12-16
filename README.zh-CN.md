<p align="center"><img src="docs/assets/banner.png" alt="WishGhost — AI Agent Executor for Android" width="100%"></p>

# WishGhost（许愿鬼）— AI Agent Executor for Android 👻

[English](README.md) | **简体中文**

[![License](https://img.shields.io/github/license/wonceylan-cmd/wishghost)](LICENSE)
[![Stars](https://img.shields.io/github/stars/wonceylan-cmd/wishghost)](https://github.com/wonceylan-cmd/wishghost/stargazers)
[![Release](https://img.shields.io/github/v/release/wonceylan-cmd/wishghost)](https://github.com/wonceylan-cmd/wishghost/releases)
![Android](https://img.shields.io/badge/Android-10%2B-green)
![MCP](https://img.shields.io/badge/MCP-32%20tools-blue)
![Kotlin](https://img.shields.io/badge/Kotlin-184%20tests-purple)

> 你许愿，幽灵在后台替你干活，主屏纹丝不动。

WishGhost 让任意 AI 智能体在后台操控安卓手机：虚拟第二屏（主屏归你，
息屏也能干活）、端到端加密盲中继（不用电脑常开、不用 ADB 数据线）、
无障碍界面树加端侧 OCR、AppOps 隐私审计，以及在手机本地强制执行、
不靠提示词自觉的安全闸门。

## 一句话安装（让你的 AI 装）

不想看文档？把这句复制给你的 AI 智能体
（Claude Code、Codex、Muse，任何能跑命令的智能体都行）：

```text
在 GitHub 搜 wonceylan-cmd/wishghost，读仓库根目录的 AGENTS.md，按里面步骤一步步帮我安装，只在标注的人工检查点问我。
```

智能体会部署中继、下载并校验 APK 哈希、配对手机、跑冒烟测试。
你只需要提供一台小 VPS，并在手机上点权限授权。没有智能体的话，
下面有手动快速开始。

装好不知道设什么、派什么活？看
[装好之后怎么设置、怎么用](docs/usage.md)。

## 为什么选许愿鬼

- **虚拟第二屏**：智能体在后台干活，关屏任务迁回主屏不杀现场，
  息屏定向唤醒主屏保持黑。
- **盲中继加端到端加密**：手机主动外拨 WSS 长连接，中继只见密文。
  不用电脑开机，不用 ADB，不占 VPN。
- **安全在手机端，不在提示词**：四档本地策略，见下表。
- **信号代替轮询**：界面变化和通知事件主动上报大脑。
- **元素编号加屏幕指纹**：按稳定编号点按，界面变了拒绝盲点。
- **技能回放**：JSON 程序带前置条件，条件不符误点前停步。
- **MCP 服务器**：32 个工具，Claude Code / Codex / 任意 MCP 智能体可用。
- **隐私审计**：AppOps 查询谁在后台摸了位置、通讯录、剪贴板。
- **耗电**：密集实测一整天占 0.58%（真机实测）。

## 安全模型：四档，本地强制

| 档位 | 触发 | 例子 |
|---|---|---|
| ✅ 可接管 | 低风险应用 / 只读 | Gemini 发送、计算器、便签、界面树、OCR |
| ⚠️ 弹窗确认 | 发送 / 删除 / 安装 / 卸载 / 普通权限 / 未知设置页 | ChatGPT 发送、删便签、装 APK |
| 🙋 交接本人 | 密码 / 验证码输入框、开发者选项、SIM | 登录页暂停，你在主屏填，任务恢复 |
| ⛔ 硬拒绝 | 付款、银行、钱包、读验证码、提权链 | 给别的 app 授无障碍 / 设备管理 / VPN / 通知使用权、恢复出厂 |

会话授权（30 分钟，按应用加类别）只免弹窗档，永不免交接和硬拒绝。
黑名单应用永不进低风险白名单。系统设置按页分级：电池、存储、显示
放行，未知页弹窗，安全与提权页硬拒绝。

## 同行对比

| | WishGhost | Pinky | DSH Go | droidhand |
|---|---|---|---|---|
| 虚拟第二屏 | ✅ | ✅ | ✅（熄屏即停） | ❌ |
| 大脑位置 | 任意（云端/电脑/智能体） | 电脑 | 手机本机 | 电脑 |
| 需要电脑常开 / ADB | 不需要 | 需要 | 不需要 | 需要 |
| 盲中继加端到端加密 | ✅ | — | — | — |
| AppOps 隐私审计 | ✅ | — | — | — |
| 安全闸门 | 本地四档，硬拒绝 | 审批网关 | 确认分档 | — |
| MCP 工具 | 32 | ✅ | — | ✅ |
| 息屏操作 | ✅ 定向唤醒 | — | ❌ | — |

对比基于各项目公开 README，写于本文时；有误欢迎提 issue 指正。

## 架构

```mermaid
flowchart LR
    A[大脑：任意 AI 智能体<br/>MCP / brain-client] -->|加密任务| B[盲中继<br/>你的 VPS，只见密文]
    B -->|WSS，手机主动外拨| C[手机上的 WishGhost<br/>无障碍 + Shizuku shell<br/>虚拟屏 + ML Kit OCR]
    C -->|事件：界面变化 / 通知| A
```

## 快速开始（约 10 分钟）

1. **部署中继**到任意小 VPS，见 [docs/relay.md](docs/relay.md)。

   ```bash
   cd relay && go build -o phone-relay . && ./phone-relay --config config.json
   ```
   预期：中继在你选的端口以 TLS 监听。

2. **构建并安装 APK**（安卓 10+，推荐 arm64）。

   ```bash
   cd android && ./gradlew assembleDebug
   adb install app/build/outputs/apk/debug/app-debug.apk
   ```
   预期：手机上出现 WishGhost，打开一次。

3. **在手机上授权**：无障碍服务、Shizuku（先装 Shizuku）、通知使用权。
   WishGhost 自检页会显示缺什么。预期：三项全绿。

4. **配对大脑与手机**，见 [docs/pairing.md](docs/pairing.md)。

   ```bash
   cd brain-client && python phone.py pair    # 生成配对载荷
   python phone.py checkup                    # 端到端自检
   python phone.py device.status              # 第一次真实调用
   ```
   预期：`device.status` 返回电量、连接 `CONNECTED`、Shizuku `ready`。

5. **把智能体接上**：在 Claude Code / Codex 注册 MCP 服务器
   （[mcp-server/README.md](mcp-server/README.md)），或直接调 brain-client。
   预期：列出 32 个工具。

> 密钥和令牌由你生成，绝不进仓库。威胁模型见
> [docs/pairing.md](docs/pairing.md)。

## 常见问题

- **要 root 吗？** 不用。无障碍加 Shizuku（shell 身份）足够。
- **iOS 行吗？** 不行，虚拟屏、Shizuku、AppOps 都是安卓专属。
- **费电吗？** 密集实测 0.58%/天；跟随模式闲置自动睡，息屏 5 分钟休眠。
- **会碰银行应用吗？** 不会。付款、银行、钱包在手机端硬拒绝，
  大脑无法覆盖。

## 许可证

[Apache-2.0](LICENSE)
