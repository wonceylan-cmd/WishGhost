<p align="center">
  <img src="docs/assets/banner.png" alt="WishGhost" width="100%">
</p>

<h1 align="center">WishGhost</h1>

<p align="center"><strong>你用主屏，鬼用副屏。</strong></p>

<p align="center">
  AI 智能体在安卓虚拟第二屏上替你操作 App，你的手机照常用。<br>
  端到端加密盲中继 · 无需电脑 / ADB / VPN · 危险权限只能在手机上手动开启
</p>

<p align="center">
  <a href="https://github.com/wonceylan-cmd/WishGhost/releases"><img src="https://img.shields.io/github/v/release/wonceylan-cmd/wishghost?style=flat-square&label=release&color=6E2F22" alt="Release"></a>
  <a href="https://github.com/wonceylan-cmd/WishGhost/actions"><img src="https://img.shields.io/github/actions/workflow/status/wonceylan-cmd/wishghost/ci.yml?style=flat-square&label=CI&color=6E2F22" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/wonceylan-cmd/wishghost?style=flat-square&color=6E2F22" alt="License"></a>
</p>

<p align="center"><a href="README.md">English</a> · <strong>简体中文</strong></p>


## 快速开始

不想读文档？把这句发给你的 AI 智能体，它会自己装：

```text
在 GitHub 搜索 wonceylan-cmd/wishghost，读仓库根目录的 AGENTS.md，
一步步帮我装好 WishGhost。只在它标明的人工检查点问我。
```

手动装三步：

1. **部署盲中继**：在一台小服务器上跑仓库里的中继，它只转发密文，看不见内容。
2. **装 App 并授权**：装上 WishGhost，打开无障碍、Shizuku 与通知访问，体检页会告诉你还缺什么。
3. **配对并派活**：生成配对信息连上手机，把 MCP（模型上下文协议）服务注册给你的智能体，第一条活就可以派了。

细节见 [中继部署](docs/relay.md) · [配对](docs/pairing.md) · [装好之后怎么设置、怎么用](docs/usage.md)。

## 它能替你做什么

- **后台跑腿**：查信息、填表单、跨 App 搬运内容，在副屏上完成，不抢你的主屏和键盘，息屏也能继续。
- **盯梢汇报**：通知和界面变化以事件推送，不用智能体反复轮询截图烧额度。
- **隐私审计**：查哪些 App 在后台碰过定位、通讯录、剪贴板，耗电也一并看。

读界面优先用界面树，读不到的 App 自动换一条通道兜底，再不行还有截图 OCR（光学字符识别）。界面树默认压缩裁剪，传输体积小、响应快。

## 安全边界与架构

![安全边界](docs/assets/safety-boundary.svg)

智能体的大脑可以在任何地方，手机主动外拨连上盲中继，中继只见密文。所有危险判定在手机本地做：四档策略分放行、弹窗确认、交接本人、硬拒绝；5 类危险权限开关默认全关，只能在手机上手动拨，远程永远拨不动。333 个单测与 CI 守着这条线，每次改动自动跑。

架构与协议细节见 [docs/protocol.md](docs/protocol.md)，日常设置见 [docs/usage.md](docs/usage.md)。

## 与其他方式比

<details>
<summary>展开对比</summary>

|  | WishGhost | 占主屏的截图智能体 | 电脑连线控制 |
| --- | --- | --- | --- |
| 干活时你能用手机吗 | 能，副屏后台跑 | 不能，主屏被占 | 不能 |
| 需要电脑常开 / 数据线 | 不需要 | 不一定 | 需要 |
| 息屏能干活吗 | 能 | 不能 | 不能 |
| 数据经过谁 | 自建盲中继，只见密文 | 视实现而定 | 本地直连 |
| 安全规则在哪执行 | 手机本地，四档硬拒绝 | 多靠提示词或审批 | 多靠操作者自觉 |

</details>

## 常见问题

- **需要 root 吗？** 不需要。无障碍加 Shizuku 就够；root 启动 Shizuku 的设备也已支持。
- **支持 iPhone 吗？** 不支持。虚拟第二屏、Shizuku 与权限审计都是安卓能力。
- **会碰我的银行 App 吗？** 不会。付款、银行、钱包默认硬拒绝，智能体改不了；除非你本人在手机上拨开对应开关。
- **耗电吗？** 重度测试实测约每天 0.58%，闲置自动休眠。

---

更新日志见 [CHANGELOG.md](CHANGELOG.md)。Apache-2.0 许可。👻
