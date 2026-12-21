# phone-executor MCP Server

A lightweight **Model Context Protocol (MCP)** stdio server for **WishGhost / phone-executor**.

It exposes Android device inspection, controlled UI automation, isolated virtual displays, Guarded Programs, and proactive event polling to MCP-compatible AI coding agents (such as **Claude Code** and **OpenAI Codex**), while directly reusing [`../brain-client`](../brain-client) for end-to-end encryption (ECDH P-256 + HKDF-SHA256 + AES-256-GCM), mutual ECDSA signing, replay protection, and blind-relay TLS transport.

---

## Requirements

- Python `>= 3.10`
- `cryptography >= 42.0.0` (the only runtime dependency; MCP stdio JSON-RPC 2.0 is implemented with the Python standard library)
- A paired Android device running `phone-executor` and a reachable blind relay

---

## Installation

From `phone-executor/mcp-server/`:

```bash
pip install -r requirements.txt
# Optional editable install (adds the `phone-executor-mcp` CLI entrypoint):
pip install -e .
```

When run directly from this repository (`python -m phone_executor_mcp`), the server automatically resolves the sibling `../brain-client` package without duplicating any protocol or cryptographic code.

---

## Configuration

**Never commit real relay URLs, bearer tokens, private keys, or device public keys to Git.**

You can configure the server via **environment variables** or a **JSON config file** (see [`config.example.json`](./config.example.json) for placeholders):

| Environment Variable | JSON Key | Required | Description |
| :--- | :--- | :---: | :--- |
| `PHONE_EXECUTOR_CONFIG` (or `BRAIN_CLIENT_CONFIG`) | — | No | Path to JSON config file (env vars override JSON values) |
| `BRAIN_RELAY_URL` | `relay_url` | Yes | Blind relay HTTPS URL (e.g. `https://relay.example.com:8443`) |
| `BRAIN_TOKEN` | `brain_token` | Yes | Brain bearer token (never logged or returned in errors) |
| `BRAIN_SENDER_ID` | `sender_id` | No | Brain node ID (default: `brain-main`) |
| `BRAIN_DEVICE_ID` | `device_id` | Yes | Target Android device ID |
| `BRAIN_SIGN_KEY_PATH` | `brain_sign_key_path` | Yes | Path to brain EC P-256 signing private key PEM |
| `BRAIN_ECDH_KEY_PATH` | `brain_ecdh_key_path` | No | Path to brain ECDH private key PEM (defaults to signing key) |
| `BRAIN_PHONE_SIGN_PUBKEY` | `phone_sign_pubkey` | Yes | Phone signing public key (SPKI Base64) |
| `BRAIN_PHONE_ECDH_PUBKEY` | `phone_ecdh_pubkey` | No | Phone ECDH public key (SPKI Base64; defaults to signing pubkey) |
| `BRAIN_TLS_CA_FILE` | `tls_ca_file` | No | Custom CA bundle path for self-signed relay TLS |
| `BRAIN_TLS_CLIENT_CERT_FILE` | `tls_client_cert_file` | No | Optional mTLS client certificate path |
| `BRAIN_TLS_CLIENT_KEY_FILE` | `tls_client_key_file` | No | Optional mTLS client private key path |
| `BRAIN_SEQ_STATE_PATH` | `seq_state_path` | No | Path to persist monotonic sequence counter |
| `BRAIN_DEFAULT_TTL_SECONDS` | `default_ttl_seconds` | No | Default E2EE envelope TTL in seconds (default: `60`, max: `300`) |
| `BRAIN_DEFAULT_WAIT_MS` | `default_wait_ms` | No | Default relay long-poll wait in ms (default: `15000`, max: `30000`) |

---

## Client Registration Examples

### Claude Code

Register via CLI:

```bash
claude mcp add phone-executor \
  -e PHONE_EXECUTOR_CONFIG=/path/to/your/phone-executor.json \
  -- python -m phone_executor_mcp
```

Or add to `.mcp.json` / `~/.claude.json` (using placeholders):

```json
{
  "mcpServers": {
    "phone-executor": {
      "command": "python",
      "args": ["-m", "phone_executor_mcp"],
      "cwd": "/path/to/phone-executor/mcp-server",
      "env": {
        "BRAIN_RELAY_URL": "https://relay.example.com:8443",
        "BRAIN_TOKEN": "REPLACE_WITH_BRAIN_TOKEN",
        "BRAIN_DEVICE_ID": "REPLACE_WITH_DEVICE_ID",
        "BRAIN_SIGN_KEY_PATH": "/path/to/keys/brain_sign.pem",
        "BRAIN_PHONE_SIGN_PUBKEY": "REPLACE_WITH_PHONE_SIGN_PUBKEY_SPKI_B64"
      }
    }
  }
}
```

### OpenAI Codex CLI

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.phone-executor]
command = "python"
args = ["-m", "phone_executor_mcp", "--config", "/path/to/your/phone-executor.json"]
cwd = "/path/to/phone-executor/mcp-server"
```

---

## Tool Catalog (38 Tools)

All task tools accept optional `wait_ms` (`0..30000`) and `ttl_seconds` (`0..300`) transport parameters.

### Read-Only & Diagnostics (6)

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `device_status` | `device.status` | Battery, charging, network, VPN, screen, accessibility, notification listener, Shizuku, Dhizuku, and pause state |
| `app_foreground` | `app.foreground` | Current foreground package & activity (returns fused/blocked markers on restricted windows) |
| `apps_list` | `apps.list` | Launcher-visible installed apps with local blacklist flags (`include_system`) |
| `ui_tree` | `ui.tree` | Redacted main-display UI tree (gzip-compressed & pruned by default; optional `since_fingerprint`, `diff`, `force_ocr`, `debug_plaintext`) |
| `appops_query` | `appops.query` | Sensitive permission AppOps history via Shizuku (`package_name`, `hours` `1..720`) |
| `battery_stats` | `battery.stats` | Battery usage & power diagnostics via Shizuku |

### Main-Screen UI & App Operations (13)

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `ui_tap` | `ui.tap` | Tap by `(x, y)`, `ref` (+ optional `fingerprint`), `text` (`source`: `a11y`/`ocr`), or `view_id` |
| `ui_tap_text_ocr` | `ui.tap_text_ocr` | Locate and tap visible text via on-device OCR |
| `ui_long_press` | `ui.long_press` | Long-press by `(x, y)`, `ref`, `text`, or `view_id` with optional `duration_ms` |
| `ui_swipe` | `ui.swipe` | Swipe from `(x1, y1)` to `(x2, y2)` with optional `duration_ms` |
| `ui_input` | `ui.input` | Input text into the currently focused editable field (password/OTP fields are blocked or handed off) |
| `ui_back` | `ui.back` | Global Back navigation |
| `ui_home` | `ui.home` | Global Home navigation |
| `app_launch` | `app.launch` | Launch an app by `package_name` |
| `device_wake` | `device.wake` | Wake physical screen via Shizuku (`IPowerManager.wakeUp` / `KEYCODE_WAKEUP` fallback) |
| `app_freeze` | `app.freeze` | Suspend/freeze an app via optional Dhizuku Device Owner (guarded against self/system/sensitive apps) |
| `app_unfreeze` | `app.unfreeze` | Unsuspend/unfreeze an app via optional Dhizuku Device Owner |
| `app_hide` | `app.hide` | Hide an app via optional Dhizuku Device Owner (guarded against self/system/sensitive apps) |
| `app_unhide` | `app.unhide` | Unhide a previously hidden app via optional Dhizuku Device Owner |

### Virtual Display Operations (13)

All virtual-display tools require `display_id > 0` (targeting main display `0` is rejected).

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `display_create` | `display.create` | Create an isolated virtual display (`name`, `width`, `height`, `density_dpi`, optional `own_focus` default `true`) |
| `display_destroy` | `display.destroy` | Destroy a virtual display (optional `migrate_tasks`: omit=auto by task retention mark, `true`=all, `false`=none) |
| `display_launch` | `display.launch` | Launch an app on a virtual display (`package_name`, optional `activity_name`, optional `keep_task_on_destroy` default `false`, optional `focus_mode` default `launch_behind_restore`: `default`/`launch_behind`/`restore_main_focus`/`launch_behind_restore`) |
| `display_tasks` | `display.tasks` | List tasks running on a virtual display |
| `display_switch` | `display.switch` | Switch foreground task on a virtual display by `task_id` or `package_name` |
| `display_tree` | `display.tree` | Redacted UI tree of a virtual display with automatic Shizuku UiAutomation fallback (`source='uiautomation_fallback'`), optional diff & `force_ocr` |
| `display_tap` | `display.tap` | Tap on a virtual display by `(x, y)`, `ref`, `text` (`a11y`/`ocr`), or `view_id` |
| `display_tap_text_ocr` | `display.tap_text_ocr` | Locate and tap visible text on a virtual display via on-device OCR |
| `display_long_press` | `display.long_press` | Long-press `(x, y)` on a virtual display |
| `display_swipe` | `display.swipe` | Swipe `(x1, y1) -> (x2, y2)` on a virtual display |
| `display_input` | `display.input` | Input text into the focused editable field on a virtual display |
| `display_key` | `display.key` | Inject an Android `KeyEvent` `key_code` into a virtual display |
| `display_screenshot` | `display.capture` | Capture JPEG screenshot of a virtual display (returns metadata text + MCP `image` block) |

### Guarded Programs (4)

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `program_save` | `program.save` | Save a Guarded Program definition on the phone |
| `program_list` | `program.list` | List saved Guarded Programs (metadata only) |
| `program_run` | `program.run` | Run a saved program (`name`) or inline `program` with optional `args` and `save_on_success` |
| `program_delete` | `program.delete` | Delete a saved Guarded Program by `name` |

### Events & Handoff (2)

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `events_poll` | `GET /v1/events` | Long-poll and decrypt proactive device events (`event.ui_changed`, `event.notification`, `event.handoff`) |
| `handoff_resume` | `handoff.resume` | Resume automation after the user completes local password/OTP entry on the phone |

---

## Security Model

- **Phone-side zero-trust enforcement**: Hard-deny blacklists (banking, payment, wallet, authenticator, system settings), sensitive Activity fusing, password/OTP blocking & local user handoff, and sensitive-keyword on-device confirmation prompts are all enforced locally on Android. This MCP adapter **cannot** bypass them and surfaces phone rejections verbatim with `isError: true`.
- **Kill-switch respected**: When the phone executor is paused, all actions fail with `ERR_EXECUTOR_PAUSED`.
- **Admin actions excluded**: Maintenance actions (`update.install`, `token.rotate`) are intentionally **not** registered as MCP tools.
- **No plaintext secrets in repo or logs**: Credentials are loaded strictly from environment variables or an external config path; `brain_token` is redacted from error messages, and protocol traffic goes strictly over stdout while diagnostics use stderr.

---

## Running Tests

```bash
cd phone-executor/mcp-server
python -m unittest discover -s tests -v
```
