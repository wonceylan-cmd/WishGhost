# WishGhost — AI Agent Executor for Android 👻

> Make a wish. A ghost does it on your phone — without touching your screen.

WishGhost lets any AI agent operate an Android phone in the background:
a virtual second display (your main screen stays yours, even screen-off),
end-to-end encrypted blind relay (no PC, no ADB cable), accessibility
tree + on-device OCR, AppOps privacy audit, and local safety gates.

## Why WishGhost
- **Virtual display**: agents work backstage; tasks migrate home on close.
- **Blind relay + E2E encryption**: phone dials out; relay sees ciphertext only.
- **Safety in the phone, not the prompt**: hard refusal for payment/banking/
  password/OTP/privilege escalation; confirmation popups for send/delete;
  password handoff to the human; low-risk app whitelist.
- **Signals, not polling**: UI-change + notification events pushed to the brain.
- **MCP server**: 32 tools for Claude Code / Codex / any MCP agent.
- **Battery**: 0.58% per day under heavy testing.

## Architecture
Brain (any agent) → blind relay (your VPS) → WSS → WishGhost (Android:
accessibility + Shizuku shell + virtual display + ML Kit OCR)

## Quick start
1. Deploy relay ([docs/relay.md](docs/relay.md)), generate keys (never commit them).
2. Install APK, grant accessibility + Shizuku + notification access.
3. Pair with `brain-client pair` and run `brain-client checkup` ([docs/pairing.md](docs/pairing.md)).
4. Point your agent at the MCP server or brain-client.

## Safety model
Four tiers: allow / confirm popup / human handoff / hard refusal.
Session authorization only exempts the popup tier.

## License
Apache-2.0 (proposed)

---
中文版见 README.zh-CN.md（待写：许愿鬼，你许愿，它在后台干活，主屏纹丝不动。）
