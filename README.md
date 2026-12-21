<p align="center"><img src="docs/assets/banner.png" alt="WishGhost — AI Agent Executor for Android" width="100%"></p>

# WishGhost — AI Agent Executor for Android 👻

**English** | [简体中文](README.zh-CN.md)

[![License](https://img.shields.io/github/license/wonceylan-cmd/wishghost)](LICENSE)
[![Stars](https://img.shields.io/github/stars/wonceylan-cmd/wishghost)](https://github.com/wonceylan-cmd/wishghost/stargazers)
[![Release](https://img.shields.io/github/v/release/wonceylan-cmd/wishghost)](https://github.com/wonceylan-cmd/wishghost/releases)
![Android](https://img.shields.io/badge/Android-10%2B-green)
![MCP](https://img.shields.io/badge/MCP-38%20tools-blue)
![Kotlin](https://img.shields.io/badge/Kotlin-333%20tests-purple)

> Make a wish. A ghost does it on your phone — without touching your screen.

WishGhost lets any AI agent operate an Android phone in the background:
a virtual second display (your main screen stays yours, even screen-off),
end-to-end encrypted blind relay (no PC, no ADB cable), accessibility
tree + on-device OCR, AppOps privacy audit, and local safety gates
enforced in the phone, not in the prompt.

## Install in one sentence (let your AI do it)

Don't want to read docs? Copy this to your AI agent
(Claude Code, Codex, Muse, any agent that can run commands):

```text
Search GitHub for wonceylan-cmd/wishghost, read the AGENTS.md in the repo root, and install WishGhost for me step by step. Ask me only for the human checkpoints it marks.
```

The agent deploys the relay, downloads and hash-verifies the APK,
pairs your phone, and smoke-tests it. You only provide a small VPS
and tap the permission grants on your phone. No AI agent handy?
Manual steps are in [Quick start](#quick-start-10-minutes) below.

Installed but not sure what to set or ask? See
[After install: settings & first tasks](docs/usage.md).

## Why WishGhost

- **Virtual display**: agents work backstage without dismissing your
  main-screen keyboard or flashing the main display (default
  `focus_mode=launch_behind_restore`, `DISPLAY_IME_POLICY_HIDE`,
  SDK-graded display flags); shell-downgrade creation + uid-aware
  `FakeContext` supports root-mode Shizuku ROMs; automatic Shizuku
  `UiAutomation` fallback reads trees for apps that hide virtual-display
  accessibility windows; temporary tasks are destroyed on close, kept
  tasks migrate home, and `device.wake` supports screen-off wake via
  Shizuku (unverified on physical MIUI hardware).
- **Blind relay + E2E encryption**: phone dials out over WSS; relay sees
  ciphertext only. No PC awake, no ADB, no VPN conflict. UI trees use
  gzip compression + node pruning by default to keep relay payloads small.
- **Safety in the phone, not the prompt**: four-tier local policy (below),
  plus 5 optional on-device dangerous permission switches (default all
  off; local toggle only, never remotely toggleable).
- **Signals, not polling**: UI-change + notification events pushed to the brain.
- **Element refs + screen fingerprint**: tap by stable ref; stale screens
  are refused, never blind-tapped. Black-frame / `FLAG_SECURE` detection
  flags protected windows.
- **Skill replay**: recorded JSON programs with preconditions, stop-on-mismatch.
- **MCP server**: 38 tools for Claude Code / Codex / any MCP agent.
- **Optional Dhizuku channel**: when Device Owner / Dhizuku is granted,
  enables silent self-update installation and guarded app freeze/hide
  (`app.freeze`/`unfreeze`/`hide`/`unhide`); silently degrades when absent.
- **Privacy & power audit**: AppOps query shows which apps touched location,
  contacts, clipboard in the background, plus `battery.stats` diagnostics.
- **Battery**: 0.58% per day under heavy testing (measured on device).

## Safety model — four tiers, enforced locally

| Tier | Trigger | Examples |
|---|---|---|
| ✅ Allow | Low-risk apps / read-only | Gemini send, calculator, notes, UI tree, OCR |
| ⚠️ Confirm popup | Send / delete / install / uninstall / ordinary permissions / unknown settings pages | ChatGPT send, delete a note, install an APK |
| 🙋 Human handoff | Password / OTP fields, developer options, SIM | Login page pauses, you type on the main screen, task resumes |
| ⛔ Hard refusal | Payment, banking, wallet, OTP reading, privilege escalation | Granting accessibility / device admin / VPN / notification access to other apps, factory reset |

Session authorization (30 min, per app + category) only exempts the
popup tier — never handoff, never hard refusal. Blacklisted apps can
never enter the low-risk whitelist. Settings are graded per page:
battery/storage/display open, unknown pages ask, security/privilege
pages refuse.

Advanced users who explicitly want to relax specific hard-refusal
categories can use the **5 manual dangerous-permission switches** in
WishGhost's on-device Permissions tab (Developer/SIM, Privilege
escalation, Account & security, Factory reset/wipe, Payment/credentials).
All 5 switches default to **OFF**, can only be toggled physically on the
phone (never via MCP or remote commands), log every bypass to the local
audit store, and never unlock WishGhost's own package, emergency calls,
protected app uninstall, or unknown-source direct APK installs.

## How it compares

| | WishGhost | Pinky | DSH Go | droidhand |
|---|---|---|---|---|
| Virtual second display | ✅ | ✅ | ✅ (stops screen-off) | ❌ |
| Brain location | Anywhere (cloud/PC/agent) | PC | On phone | PC |
| Needs PC awake / ADB | No | Yes | No | Yes |
| Blind relay + E2E encryption | ✅ | — | — | — |
| AppOps privacy audit | ✅ | — | — | — |
| Safety gates | Local 4-tier, hard refusal | Approval gateway | Confirm tiers | — |
| MCP tools | 38 | ✅ | — | ✅ |
| Screen-off operation | ✅ directed wake | — | ❌ | — |

Comparison based on each project's public README at time of writing;
corrections welcome via issue.

## Architecture

```mermaid
flowchart LR
    A[Brain: any AI agent<br/>MCP / brain-client] -->|encrypted tasks| B[Blind relay<br/>your VPS, ciphertext only]
    B -->|WSS, phone dials out| C[WishGhost on Android<br/>accessibility + Shizuku shell<br/>virtual display + ML Kit OCR]
    C -->|events: UI change / notification| A
```

## Quick start (~10 minutes)

1. **Deploy the relay** on any small VPS — see [docs/relay.md](docs/relay.md).

   ```bash
   # on your VPS, after cloning this repo
   cd relay && go build -o phone-relay . && ./phone-relay --config config.json
   ```
   Expected: relay listening on your chosen port with TLS.

2. **Build & install the APK** (Android 10+, arm64 recommended).

   ```bash
   cd android && ./gradlew assembleDebug
   adb install app/build/outputs/apk/debug/app-debug.apk
   ```
   Expected: WishGhost appears on the phone; open it once.

3. **Grant permissions on the phone**: accessibility service, Shizuku
   (install Shizuku first), notification access. WishGhost's checkup
   screen shows what is missing. Expected: all three green.

4. **Pair brain and phone** — see [docs/pairing.md](docs/pairing.md).

   ```bash
   cd brain-client && python phone.py pair    # generate pairing payload
   python phone.py checkup                    # verify end to end
   python phone.py device.status              # first live call
   ```
   Expected: `device.status` returns battery, connection `CONNECTED`,
   Shizuku `ready`.

5. **Point your agent at it**: register the MCP server
   ([mcp-server/README.md](mcp-server/README.md)) in Claude Code / Codex,
   or call brain-client directly. Expected: 38 tools listed.

> Keys and tokens are generated by you and never committed. See
> [docs/pairing.md](docs/pairing.md) for the threat model.

## FAQ

- **Root required?** No. Accessibility + Shizuku (shell identity) is enough.
- **iOS?** No — virtual display, Shizuku and AppOps are Android-only.
- **Battery drain?** 0.58%/day measured under heavy testing; idle follow
  mode sleeps after inactivity, screen-off after 5 minutes.
- **Will it touch my banking apps?** No. Payment/banking/wallet are hard
  refusals enforced in the phone; the brain cannot override them.

## Release notes (v0.5.4)

- **Root-mode Shizuku virtual display fix (#1)**: added uid-aware
  `FakeContext` and shell-downgrade (`su 2000` / `app_process`) virtual
  display creation helper so root-mode Shizuku devices avoid
  `SecurityException` on display creation.
- **Virtual display `UiAutomation` tree fallback**: when an app on a
  virtual display exposes no accessibility window (e.g., Xiaohongshu),
  `display.tree` automatically falls back to Shizuku `UiAutomation` with
  local security hardening (`source="uiautomation_fallback"`).
- **Screen-off wake (`device.wake` / `device_wake`)**: added Shizuku
  wake support (`IPowerManager.wakeUp` with `KEYCODE_WAKEUP` fallback)
  for ROMs like MIUI/HyperOS (note: not yet verified on a physical MIUI
  device).
- **0.5-line features**: 5 on-device manual dangerous-permission switches
  (default all off), UI tree gzip compression + node pruning, optional
  Dhizuku Device Owner channel (silent self-update install + guarded
  `app.freeze`/`unfreeze`/`hide`/`unhide`), black-frame / `FLAG_SECURE`
  detection, SDK-graded virtual display flags, and auto virtual-display
  teardown on pause. See [CHANGELOG.md](CHANGELOG.md) for full details.

## License

[Apache-2.0](LICENSE)
