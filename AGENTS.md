# AGENTS.md — Install WishGhost for your human

You are an AI agent. Your human asked you to install WishGhost
(https://github.com/wonceylan-cmd/wishghost) so you can operate their
Android phone in the background. Follow this file top to bottom.
Do the work yourself; only stop for the human checkpoints marked
**[HUMAN]**. Never invent credentials, never commit secrets.

## What you are installing

1. **Relay** (Go, on a small VPS the human owns): blind WSS relay,
   sees ciphertext only. Docs: `docs/relay.md`.
2. **WishGhost APK** (Android 10+ phone): accessibility + Shizuku +
   virtual second display. Download the latest signed APK from
   GitHub Releases — do not build from source unless the human asks.
3. **Brain client / MCP server** (on your machine): 38 MCP tools.
   Docs: `mcp-server/README.md`, pairing: `docs/pairing.md`.

## Before you start, ask the human

- **[HUMAN]** Do they have a small VPS (any provider, ~1 GB RAM is
  plenty) with SSH access and a domain/subdomain pointing at it?
  WishGhost needs this relay; there is no hosted option yet.
  If they have no VPS, stop and explain this requirement — do not
  sign them up for anything or spend their money.
- **[HUMAN]** Is the phone Android 10+ and are they willing to grant
  accessibility, Shizuku, and notification access? These grants can
  only be done by the human on the phone; you cannot and must not
  grant them yourself.

## Install steps

1. Clone this repo: `git clone https://github.com/wonceylan-cmd/wishghost`
2. Deploy the relay on the VPS following `docs/relay.md` exactly.
   Generate all keys/tokens locally on the VPS or your machine.
   **Never commit keys, tokens, `pairing.json`, `config.json`, or
   `.env` files, and never paste them into chat logs you do not
   control.**
3. Download the latest APK from
   https://github.com/wonceylan-cmd/wishghost/releases
   and verify its SHA-256 against the digest shown on the release
   page before installing. Current release: v0.6.5,
   `wishghost-v0.6.5.apk`,
   SHA-256 `f9afa55417ce075db88fc87493e3a9c0f4ff1fad0aa35006270c94c0fe7939bf`
   (adds QR code pairing with dual-fingerprint verification, dual-relay
   profiles with manual switch & opt-in failover, AppOps privacy audit
   report across 13 sensitive op categories, notification relay queue &
   app pickers, spectator mirror & main-screen runtime island, plus
   fixes for screenshot envelope sizing, dual-relay self-update host
   whitelist, QR backup-relay import, and relay token persistence).
   If a newer release exists, use its digest instead.
4. **[HUMAN]** Have the human install the APK on the phone
   (or `adb install` it if they already use ADB), open WishGhost
   once, install Shizuku (official channels only:
   https://github.com/RikkaApps/Shizuku/releases or Google Play
   by Xingchen & Rikka; start guide: https://shizuku.rikka.app/guide/setup/,
   summarized in `docs/usage.md` section 0), start it via wireless
   debugging, and grant: accessibility service,
   Shizuku permission, notification access. The in-app checkup
   screen shows what is missing; wait until all three are green.
5. Pair brain and phone following `docs/pairing.md`:
   `cd brain-client && python phone.py pair`, then
   `python phone.py checkup`. Expected: `device.status` returns
   battery level, connection `CONNECTED`, Shizuku `ready`.
6. Register the MCP server (`mcp-server/README.md`) in your agent
   runtime if you support MCP. Expected: 38 tools listed.
7. Smoke test, in this order, and report each result to the human:
   `device.status` → create a virtual display → launch the
   calculator on it → read its UI tree → destroy the display.
   The human's main screen and keyboard must not be disturbed;
   if they are, stop and report instead of retrying blindly.

## Safety rules you must respect after install

- Payment, banking, wallet, password/OTP reading, and privilege
  escalation are **hard refusals enforced in the phone**. Do not
  try to route around them.
- Send/delete/install actions pop a confirmation on the phone.
  Session authorization only exempts that tier.
- Password/OTP fields pause the task for human handoff on the
  main screen. Never ask the human to type passwords or codes
  into chat.
- Prefer structured actions (UI tree, element refs, AppOps)
  over screenshots; screenshots are a fallback, not the default.

## If something fails

- Relay unreachable: check DNS, TLS, and that the relay process is
  listening; the phone dials out, so no inbound port is needed on
  the phone side.
- Pairing fails: re-run `python phone.py checkup` and report the
  exact failing check to the human; do not regenerate keys silently
  if a pairing already exists.
- Shizuku not ready: Shizuku must be running and WishGhost granted;
  after a phone reboot Shizuku may need re-activation by the human.

After the smoke test, walk the human through `docs/usage.md`
(settings checklist, first tasks, safety settings) instead of
leaving them to figure it out alone.

Report back to the human with: relay address (host only, no
tokens), APK version + verified SHA-256, checkup result, and the
smoke-test outcome.
