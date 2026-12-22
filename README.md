<p align="center">
  <img src="docs/assets/banner.png" alt="WishGhost" width="100%">
</p>

<h1 align="center">WishGhost</h1>

<p align="center"><strong>You keep your screen. The ghost gets its own.</strong></p>

<p align="center">
  An AI agent runs your Android apps on a virtual second display while you carry on as usual.<br>
  E2E-encrypted blind relay · No PC, ADB or VPN · Risky permissions are switched on by hand, on the phone only
</p>

<p align="center">
  <a href="https://github.com/wonceylan-cmd/WishGhost/releases"><img src="https://img.shields.io/github/v/release/wonceylan-cmd/wishghost?style=flat-square&label=release&color=6E2F22" alt="Release"></a>
  <a href="https://github.com/wonceylan-cmd/WishGhost/actions"><img src="https://img.shields.io/github/actions/workflow/status/wonceylan-cmd/wishghost/ci.yml?style=flat-square&label=CI&color=6E2F22" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/wonceylan-cmd/wishghost?style=flat-square&color=6E2F22" alt="License"></a>
</p>

<p align="center"><strong>English</strong> · <a href="README.zh-CN.md">简体中文</a></p>


## Quick start

Don't want to read docs? Send this to your AI agent and let it install WishGhost for you:

```text
Search GitHub for wonceylan-cmd/wishghost, read the AGENTS.md in the repo root,
and install WishGhost for me step by step. Ask me only at the human checkpoints it marks.
```

Or manually, in three steps:

1. **Deploy the blind relay** on any small VPS. It forwards ciphertext only and cannot read your traffic.
2. **Install the app and grant access**: accessibility, Shizuku, notification access. The in-app checkup shows what is missing.
3. **Pair and delegate**: generate the pairing payload, register the MCP server with your agent, send the first task.

Details: [relay deployment](docs/relay.md) · [pairing](docs/pairing.md) · [after install: settings & first tasks](docs/usage.md).

## What it does for you

- **Background errands**: look things up, fill forms, move content between apps — on the second display, without stealing your screen or keyboard, even with the screen off.
- **Watch and report**: notifications and UI changes arrive as events, so the agent doesn't burn quota polling screenshots.
- **Privacy audit**: see which apps touched location, contacts or clipboard in the background, and what they cost in battery.

It reads the UI tree first, falls back to a second channel for apps that hide their windows, and uses screenshot OCR as the last resort. Trees are compressed and pruned by default, so responses stay small and fast.

## Safety boundary and architecture

![Safety boundary](docs/assets/safety-boundary.en.svg)

The agent's brain can live anywhere. The phone dials out to your blind relay, which sees ciphertext only. Every dangerous decision is made on the phone: four local tiers — allow, confirm, hand off to you, hard refusal — plus 5 dangerous-permission switches, all off by default, flippable only by hand on the device, never remotely. 333 unit tests and CI guard this line on every change.

Architecture and protocol details live in [docs/protocol.md](docs/protocol.md); day-to-day settings in [docs/usage.md](docs/usage.md).

## How it compares

<details>
<summary>Expand comparison</summary>

|  | WishGhost | Screenshot agents on your screen | PC-tethered control |
| --- | --- | --- | --- |
| Can you use your phone meanwhile | Yes, it works backstage | No, your screen is taken | No |
| PC awake / cable required | No | Sometimes | Yes |
| Works with screen off | Yes | No | No |
| Who sees the data | Your blind relay, ciphertext only | Depends on implementation | Local link |
| Where safety rules run | On the phone, hard refusals | Mostly prompts or approvals | Mostly operator discipline |

</details>

## FAQ

- **Root required?** No. Accessibility plus Shizuku is enough; root-started Shizuku is also supported.
- **iOS?** No — virtual displays, Shizuku and AppOps auditing are Android-only.
- **Will it touch my banking apps?** No. Payments, banking and wallets are hard refusals the agent cannot override, unless you flip the matching switch on the phone yourself.
- **Battery?** About 0.58% per day measured under heavy testing; it sleeps when idle.

---

Changelog in [CHANGELOG.md](CHANGELOG.md). Apache-2.0 licensed. 👻
