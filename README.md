<p align="center">
  <img src="docs/assets/banner.png" alt="WishGhost" width="100%">
</p>

<h1 align="center">WishGhost</h1>

<h3 align="center">You keep your screen. The ghost gets its own.</h3>

<p align="center">An agent works your apps in the background. The keys to risky permissions stay in your hand.</p>

<p align="center">
  <a href="https://github.com/wonceylan-cmd/WishGhost/releases/latest"><img src="https://img.shields.io/github/v/release/wonceylan-cmd/wishghost?include_prereleases&label=Download%20APK&style=for-the-badge&logo=android&logoColor=white&color=6E2F22" alt="Download APK" height="40"></a>
</p>

<p align="center"><sub>Android 11+ · No root · Bring a small VPS for the blind relay · Bring an MCP-capable agent · <a href="https://github.com/wonceylan-cmd/WishGhost/releases">All releases</a> · <a href="CHANGELOG.md">Changelog</a></sub></p>

<p align="center">
  <a href="https://github.com/wonceylan-cmd/WishGhost/actions"><img src="https://img.shields.io/github/actions/workflow/status/wonceylan-cmd/wishghost/ci.yml?style=flat-square&label=CI&color=6E2F22" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/wonceylan-cmd/wishghost?style=flat-square&color=6E2F22" alt="License"></a>
  <img src="https://img.shields.io/badge/Android-11%2B-6E2F22?style=flat-square" alt="Android 11+">
</p>

<p align="center"><strong>English</strong> · <a href="README.zh-CN.md">简体中文</a></p>


## 📖 What is WishGhost

**WishGhost is a safety-first execution layer on your Android phone.** Hand a task to any AI agent and it opens apps, reads screens, taps and types on a virtual second display in the background — research, forms, moving content across apps — while you keep chatting, scrolling and typing on your main screen. Your keyboard is never stolen, and work continues with the screen off.

Unlike agents that pack the whole brain into the phone, WishGhost binds no model and burns no API quota as a brain: the brain lives outside and is replaceable. The phone executes and guards. Commands arrive end-to-end encrypted through your own blind relay, which sees ciphertext only. Payments, banking, passwords and verification codes are blocked on-device by default; only a switch you flip by hand, on the phone, lets them through.

<table>
<tr>
<td width="33%" valign="top">

### Works on its own screen

Tasks run on a system-level virtual second display — not an overlay, not mirroring. Your foreground app and keyboard are untouched, screen-off included.

</td>
<td width="33%" valign="top">

### Safety decided on-device

Four policy tiers plus 5 dangerous-permission switches, all off by default, flippable only by hand on the phone. The agent cannot flip them remotely.

</td>
<td width="33%" valign="top">

### Bring any brain

Any MCP-capable agent can dispatch tasks; no model lock-in. The blind relay forwards ciphertext only — no PC left on, no cable.

</td>
</tr>
</table>

## 📱 Interface at a glance


<p align="center">
  <img src="docs/assets/shots/overview.jpg" width="260" alt="Overview: connected or stopped, at a glance">&nbsp;
  <img src="docs/assets/shots/permissions.jpg" width="260" alt="Five risky-permission switches: five keys, locked by default">&nbsp;
  <img src="docs/assets/shots/audit.jpg" width="260" alt="Local hash-chain audit log: every step leaves a trace">
</p>

<p align="center"><sub>Connected or stopped, at a glance · Five keys, locked by default · Every step leaves a trace. Demo configuration; account, network and key details are redacted.</sub></p>


## 📲 Download and get started

**You need:**

- An Android 11+ phone, no root required; accessibility service enabled and Shizuku installed (root-started Shizuku is supported too).
- A small server the phone can reach, running the blind relay. It forwards ciphertext only and stores none of your data.
- An MCP-capable AI agent to dispatch tasks.

| Step | What to do |
| :---: | :--- |
| **1** | Download the latest APK from [Releases](https://github.com/wonceylan-cmd/WishGhost/releases/latest) and install it |
| **2** | Run the blind relay per the [relay guide](docs/relay.md), then pair the phone per the [pairing guide](docs/pairing.md) |
| **3** | Enable accessibility, Shizuku and notification access, register the MCP server with your agent, and dispatch your first task |

Rather not read docs? Send this to your AI agent and it will install WishGhost itself:

```text
Search GitHub for wonceylan-cmd/wishghost, read AGENTS.md at the repo root,
and walk me through installing WishGhost. Ask me only at its marked human checkpoints.
```

Setup and daily use: [usage guide](docs/usage.md). Every release ships notes listing what was added and fixed: [changelog](CHANGELOG.md).

> [!NOTE]
> The project iterates fast. Dangerous-permission switches are all off by default; the agent can only do a category you have flipped on, and flipping back restores the block instantly.

## ✨ What it can do


| What you want | How WishGhost does it |
| --- | --- |
| Keep using your phone | Works on a virtual second display; no main-screen or keyboard takeover, works screen-off |
| Background errands | Research, forms, moving content across apps — done on the second display |
| Only bother me when it matters | Notification and UI changes pushed as events, no screenshot polling |
| See who is snooping | AppOps history of background sensitive-permission access, battery included |
| Hard-to-read apps | UI tree, fallback channel, OCR — tiered, with honest errors |
| No PC | End-to-end encrypted via your own blind relay, which sees ciphertext only |

## 🏗️ Architecture and how it runs

<p align="center">
  <img src="docs/assets/architecture.en.svg" width="100%" alt="Architecture: an external agent sends encrypted commands through a blind relay, the phone decides locally, apps run on a virtual display">
</p>

The brain stays outside, the keys stay on the phone, the work happens on the second screen. The relay sees ciphertext only, policy is decided locally, and every step lands in the hash-chained audit log.

## 🛡️ Safety boundary


![Safety boundary](docs/assets/safety-boundary.en.svg)

The agent's brain can live anywhere. The phone dials out to your blind relay, which sees ciphertext only. Every dangerous decision is made on the phone: four local tiers — allow, confirm, hand off to you, hard refusal — plus 5 dangerous-permission switches and 6 independent high-risk capability switches, all off by default, flippable only by hand on the device, never remotely. 565 Android unit tests and CI guard this line on every change.

| Tier | Meaning | Example |
| --- | --- | --- |
| Allow | Everyday actions run directly | Open apps, scroll, read UI |
| Confirm | A dialog on the phone; proceeds only if you tap | Sending, deleting |
| Hand off | The agent stops and leaves it to you | Developer options, SIM management (switch off) |
| Hard refusal | Never runs, no switch opens it | Emergency calls, uninstalling protected apps, sideloading unknown APKs |

Payments, banking and wallets sit under the "payments & passwords/codes" switch: blocked by default, allowed only if you flip that switch by hand on the phone. The agent cannot flip it.


## ⚠️ Before you automate

> [!CAUTION]
> Automated operation may violate some apps' terms of service and can put accounts at risk. Think before dispatching, and do not tap through confirmation dialogs blindly.

- **Mind the switches**: a flipped dangerous-permission switch stays on. Its state is visible on the permissions page; flip it back when done.
- **Honest failures**: if the UI tree, fallback channel and OCR all fail, WishGhost reports an error instead of guessing from a black frame.
- **Known limits**: screen-off wake-up `device.wake` is not yet verified on MIUI / HyperOS hardware.

## 🔍 Capabilities, in detail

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

## 🧱 Architecture deep dive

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

### Tree compression and screenshot envelope sizing

UI trees are gzip-compressed and pruned to visible, clickable, text-bearing nodes by default, keeping responses small. Screenshot responses are automatically sized to stay within the blind-relay envelope cap.

### Optional Dhizuku enhancement

With Dhizuku present, WishGhost can silently overwrite-install, freeze/hide apps and resist uninstall. Without it, those flows fall back to system confirmation dialogs; core features are unaffected.

### Engineering guards

565 Android unit tests, 51 `brain-client` tests, and 24 `mcp-server` tests cover policy decisions, QR pairing, dual-relay failover, privacy audit, tree-reading fallback, wake-up, lifecycle, Batches 1–4 feature expansion, control-flow programs/triggers, and high-risk gates. CI runs tests, build and secret scanning on every change.

</details>

## ⚖️ How it compares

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

## ❓ FAQ

- **Root required?** No. Accessibility plus Shizuku is enough; root-started Shizuku is also supported.
- **iOS?** No — virtual displays, Shizuku and AppOps auditing are Android-only.
- **Will it touch my banking apps?** Payments, banking and wallets are blocked by default. They are allowed only if you flip the "payments & passwords/codes" switch by hand on the phone; the agent cannot flip it.
- **Battery?** About 0.58% per day measured on one device under heavy testing (not a guarantee; varies by device and workload); it sleeps when idle.
- **Do I need a server?** The relay needs somewhere your phone can reach; a small VPS is plenty. It forwards ciphertext and stores none of your data.
- **Which agents work?** Anything that speaks MCP can register and delegate. WishGhost is not tied to one model vendor.
- **An app's UI cannot be read?** The UiAutomation fallback kicks in, then screenshot OCR. If all three fail, you get an explicit error, never a fake success.
- **Forgot a switch on?** Switch states are visible at a glance in the permissions page; flip it back and interception resumes. The agent cannot flip switches itself.
- **Who can see my data?** The relay sees ciphertext; decryption happens only on your phone and at your agent. No crash collection, no telemetry.

---

Changelog in [CHANGELOG.md](CHANGELOG.md). Apache-2.0 licensed. 👻
