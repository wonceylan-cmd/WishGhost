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

Details: [relay setup](docs/relay.md) · [pairing](docs/pairing.md) · [after-install guide](docs/usage.md).

## What it does for you

- **Background errands**: look things up, fill forms, move content between apps — on the second display, without stealing your screen or keyboard, even with the screen off.
- **Watch and report**: notifications and UI changes arrive as events, so the agent doesn't burn quota polling screenshots.
- **Privacy audit**: see which apps touched location, contacts or clipboard in the background, and what they cost in battery.

It reads the UI tree first, falls back to a second channel for apps that hide their windows, and uses screenshot OCR as the last resort. Trees are compressed and pruned by default, so responses stay small and fast.

## Safety boundary and architecture

![Safety boundary](docs/assets/safety-boundary.en.svg)

The agent's brain can live anywhere. The phone dials out to your blind relay, which sees ciphertext only. Every dangerous decision is made on the phone: four local tiers — allow, confirm, hand off to you, hard refusal — plus 5 dangerous-permission switches, all off by default, flippable only by hand on the device, never remotely. 333 unit tests and CI guard this line on every change.

## Capabilities, in detail

<details>
<summary>Virtual display, tree reading, wake-up and lifecycle, piece by piece</summary>

### A real second display, not an overlay

The second screen is a system-level Android virtual display — not a floating window, not screen mirroring. The agent opens apps, taps and types backstage while your foreground app and keyboard stay untouched: you can keep chatting on the main screen while work happens behind it.

Display flags are tiered by Android version: newer systems get stricter isolation (the second display cannot steal focus, the keyboard stays bound to your screen), older ones fall back to compatible flags. One codebase, the steadiest setup each phone supports.

### Root-started Shizuku works too

When Shizuku runs as root, Android validates the display-creating process differently than for the shell identity, and early versions failed to create the display there. Display creation and frame capture are now delegated to a helper dropped to the shell identity while the main service keeps its own — verified on real root hardware by an external user.

### A second channel for apps that hide their UI tree

Some apps expose no accessibility window, so normal tree reading fails outright — Xiaohongshu is the classic case. WishGhost then falls back to the Shizuku-side UiAutomation channel, only when the normal path fails, with timeout guards, without slowing down regular reads and without ever reading your main screen. If that fails too, screenshot OCR is the last resort.

### Screen-off wake-up: `device.wake`

With the screen off and a protected app in the foreground, keep-awake taps are blocked by the safety policy and the phone can sleep beyond remote reach. `device.wake` wakes the device through the system power service — wake only, never a power-key toggle, so it cannot turn a lit screen off. Note: not yet verified on MIUI / HyperOS hardware; reports welcome.

### Black frames are reported, not papered over

Screen-off or protected pages can return an all-black capture. WishGhost detects black frames and errors explicitly instead of handing the agent a black image to guess from. The agent knows it could not see, and switches strategy.

### Task lifecycle: closing means destroyed

When the second display closes, temporary tasks are truly destroyed or migrated back to the main screen per their marks — no ghost tasks left running. Disabling WishGhost destroys every virtual display. State changes are reported as events, so the agent confirms each step actually happened.

### Events instead of polling

Notifications, UI changes and task completion arrive as events. The agent waits for signals instead of screenshotting every few seconds — easier on the battery and on model quota.

</details>

## Architecture deep dive

<details>
<summary>Blind relay, four tiers, permission switches and auditing</summary>

### Blind relay: the server sees ciphertext only

The phone dials out to your self-hosted relay; commands and results are end-to-end encrypted. The relay forwards sealed packets, cannot read them, and your phone needs no inbound ports. No PC left awake, no cable, no VPN slot occupied.

### Four local policy tiers

Every tap, input and app launch passes an on-device policy check first — the agent does not get a vote:

| Tier | Meaning | Examples |
| --- | --- | --- |
| Allow | Everyday actions run directly | Open apps, scroll, read UI |
| Confirm | A dialog on the phone; you tap to proceed | Send, delete and other sensitive actions |
| Hand off | The agent stops; you handle it personally | Developer options, SIM management (switch off) |
| Hard refusal | Never runs, switches cannot open it | Emergency calls, uninstalling protected apps, sideloading unknown APKs |

### Five dangerous-permission switches

Developer options & SIM, privilege entry points, account & security, factory reset & data clearing, payments & passwords/codes — one switch each, all off by default. Off means the tiers above apply; flip one on by hand and the agent may do that category without extra dialogs. Switches exist only on the phone: no remote command or MCP tool can touch them, and WishGhost's own settings are never reachable by the agent.

### Privacy audit via AppOps

Through Shizuku, WishGhost reads Android AppOps records to show which apps touched location, contacts, clipboard or microphone in the background, plus rough battery cost. Honest limit: AppOps keeps only the last access time per permission, not a full timeline — good for spotting background snooping, not for forensic replay.

### Tree compression and a known limit

UI trees are gzip-compressed and pruned to visible, clickable, text-bearing nodes by default, keeping responses small. Known limit: default-quality screenshot responses can exceed the envelope cap; lowering screenshot quality works around it. The issue is on record.

### Optional Dhizuku enhancement

With Dhizuku present, WishGhost can silently overwrite-install, freeze/hide apps and resist uninstall. Without it, those flows fall back to system confirmation dialogs; core features are unaffected.

### Engineering guards

333 unit tests cover policy decisions, tree-reading fallback, wake-up and lifecycle. CI runs tests, build and secret scanning on every change.

</details>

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
| How it reads the UI | UI tree first, dual-channel fallback | Screenshots plus vision model | Depends on implementation |

</details>

## FAQ

- **Root required?** No. Accessibility plus Shizuku is enough; root-started Shizuku is also supported.
- **iOS?** No — virtual displays, Shizuku and AppOps auditing are Android-only.
- **Will it touch my banking apps?** No. Payments, banking and wallets are hard refusals the agent cannot override, unless you flip the matching switch on the phone yourself.
- **Battery?** About 0.58% per day measured under heavy testing; it sleeps when idle.
- **Do I need a server?** The relay needs somewhere your phone can reach; a small VPS is plenty. It forwards ciphertext and stores none of your data.
- **Which agents work?** Anything that speaks MCP can register and delegate. WishGhost is not tied to one model vendor.
- **An app's UI cannot be read?** The UiAutomation fallback kicks in, then screenshot OCR. If all three fail, you get an explicit error, never a fake success.
- **Forgot a switch on?** Switch states are visible at a glance in the permissions page; flip it back and interception resumes. The agent cannot flip switches itself.
- **Who can see my data?** The relay sees ciphertext; decryption happens only on your phone and at your agent. No crash collection, no telemetry.

---

Changelog in [CHANGELOG.md](CHANGELOG.md). Apache-2.0 licensed. 👻
