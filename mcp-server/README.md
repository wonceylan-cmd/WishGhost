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

## Tool Catalog (64 Tools)

All task tools accept optional `wait_ms` (`0..30000`) and `ttl_seconds` (`0..300`) transport parameters.

### Read-Only & Diagnostics (15)

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `device_status` | `device.status` | Battery, charging, network, VPN, screen, accessibility, notification listener, Shizuku, and pause state |
| `app_foreground` | `app.foreground` | Current foreground package & activity (returns fused/blocked markers on restricted windows) |
| `apps_list` | `apps.list` | Launcher-visible installed apps with local blacklist flags (`include_system`, optional `package_name`) |
| `ui_tree` | `ui.tree` | Redacted main-display UI tree with optional incremental diff (`since_fingerprint`, `diff`) and `force_ocr` |
| `ui_capture` | `ui.capture` | Main-display JPEG screenshot via accessibility `takeScreenshot` (`max_width`, `quality`, auto-compressed to fit envelope; hard-refused on blacklisted/sensitive/password/`FLAG_SECURE` windows; returns metadata text + MCP `image` block) |
| `appops_query` | `appops.query` | Sensitive permission AppOps history via Shizuku (`package_name`, `hours` `1..720`) |
| `battery_stats` | `battery.stats` | Structured per-app battery usage via Shizuku (`package_name`, `top_n` `1..100`) |
| `notifications_list` | `notifications.list` | Active notifications with blacklist filtering, queue-aligned redaction, and OTP body suppression |
| `settings_get` | `settings.get` | Read whitelisted system setting states (brightness, volume, auto_rotate, dnd, wifi, bluetooth, location, airplane_mode) |
| `device_storage` | `device.storage` | Storage partition capacities (`/data`, external, `/system`) via `StatFs` |
| `apps_usage` | `apps.usage` | Per-app foreground duration and network traffic within available `UsageStats`/`NetworkStats`/Shizuku scope |
| `device_processes` | `device.processes` | Running process list via Shizuku (`package_name`, `limit`, `sort_by`) |
| `device_wifi` | `device.wifi` | Current WiFi state & cached scan results with strict SSID/BSSID redaction |
| `device_location` | `device.location` | Cached last known location only when permission is already granted & location switch is ON (never stealth-enabled) |
| `shell_readonly` | `shell.readonly` | Whitelisted read-only shell templates (`dumpsys_service`, `settings_get`, `pm_list`, `getprop`, `ping`) with anti-injection validation and timeout/size caps |

### Main-Screen UI, Media, System Control, App Lifecycle & Device Operations (26)

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `ui_tap` | `ui.tap` | Tap by `(x, y)`, `ref` (+ optional `fingerprint`), `text` (`source`: `a11y`/`ocr`), or `view_id` |
| `ui_tap_text_ocr` | `ui.tap_text_ocr` | Locate and tap visible text via on-device OCR |
| `ui_long_press` | `ui.long_press` | Long-press by `(x, y)`, `ref`, `text`, or `view_id` with optional `duration_ms` |
| `ui_swipe` | `ui.swipe` | Swipe from `(x1, y1)` to `(x2, y2)` with optional `duration_ms` |
| `ui_input` | `ui.input` | Input text into the currently focused editable field (password/OTP fields are blocked or handed off) |
| `ui_back` | `ui.back` | Global Back navigation |
| `ui_home` | `ui.home` | Global Home navigation |
| `ui_global_action` | `ui.global_action` | Accessibility global action (`notifications`, `quick_settings`, `recents`, `split_screen`, `lock_screen`, `power_dialog`); returns `ERR_UNSUPPORTED_ON_DEVICE` if unsupported |
| `media_control` | `media.control` | Active media session control (`play_pause`, `next`, `previous`, `stop`, optional `package_name`); returns `ERR_NO_ACTIVE_MEDIA_SESSION` if no active session |
| `device_torch` | `device.torch` | Toggle device flashlight (`enabled`: `true`/`false`) via `CameraManager` |
| `device_vibrate` | `device.vibrate` | Trigger bounded one-shot vibration (`duration_ms` `1..5000`, optional `amplitude` `1..255`) |
| `device_tts` | `device.tts` | On-device TextToSpeech (`text` `<=500` chars, optional `language`, `speech_rate`, `pitch`); lazily initialized and immediately shut down after speech |
| `app_launch` | `app.launch` | Launch an app by `package_name`, explicit `activity_name`, or `ACTION_VIEW` deep-link `uri` + safe string `extras` |
| `notifications_act` | `notifications.act` | Act on an active notification (`dismiss`, `open`, `action_button`, `reply`; `reply` requires on-device confirmation) |
| `settings_set` | `settings.set` | Modify a whitelisted system setting with readback verification (high-impact toggles require on-device confirmation) |
| `appops_set` | `appops.set` | Switch a single AppOps mode for a non-protected app via Shizuku with confirmation & readback verification |
| `app_permission_set` | `app.permission_set` | Grant/revoke a whitelisted runtime permission for a non-protected app via Shizuku with confirmation & readback verification |
| `device_wake` | `device.wake` | Wake physical screen via Shizuku (`IPowerManager.wakeUp` / `KEYCODE_WAKEUP` fallback) |
| `app_freeze` | `app.freeze` | Suspend/freeze an app via Dhizuku (`package_name`) |
| `app_unfreeze` | `app.unfreeze` | Unsuspend/unfreeze an app via Dhizuku (`package_name`) |
| `app_hide` | `app.hide` | Hide an app via Dhizuku (`package_name`) |
| `app_unhide` | `app.unhide` | Unhide an app via Dhizuku (`package_name`) |
| `app_force_stop` | `app.force_stop` | Force-stop an app via Shizuku `am force-stop` with process readback verification (`package_name`) |
| `app_install` | `app.install` | Silently install an existing `.apk` from a whitelisted phone directory via Dhizuku/Shizuku with package & signer readback (requires local manual switch + on-device confirmation; remote APK bytes/URL hard-blocked) |
| `app_uninstall` | `app.uninstall` | Uninstall a non-system user app via Dhizuku/Shizuku with readback verification (requires local manual switch + on-device confirmation; protected/system/self hard-blocked) |
| `app_clear_cache` | `app.clear_cache` | Clear an app's cache ONLY via Shizuku (never clears app data; requires local manual switch + on-device confirmation) |

### Whitelisted File Export / Import (4)

Restricted strictly to `/sdcard/Download`, `/sdcard/Documents`, `/sdcard/DCIM`, `/sdcard/Pictures`, and WishGhost's own external directory (traversal & symlink escapes hard-blocked; audit logs never store file contents).

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `file_list` | `file.list` | List entries in a whitelisted directory (`path`, optional `limit` `1..500`, `include_hidden`) |
| `file_read` | `file.read` | Read a chunk (`offset`, `length` `<=122880` B) returning Base64 + `total_size` + `sha256` for reassembly |
| `file_write` | `file.write` | Chunked write (`<=120 KiB`/chunk, `<=50 MiB`/file) to staging temp file + SHA-256 check + atomic rename |
| `file_delete` | `file.delete` | Delete a single whitelisted regular file after mandatory on-device confirmation |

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

### Guarded Programs (5)

| MCP Tool | Wire Action | Description |
| :--- | :--- | :--- |
| `program_save` | `program.save` | Save a Guarded Program definition on the phone (supports `wait_for`/`if`/`loop`/`set_var`, variables, `on_fail`, and hard caps) |
| `program_list` | `program.list` | List saved Guarded Programs with control-flow and trigger summaries (metadata only) |
| `program_run` | `program.run` | Run a saved program (`name`) or inline `program` with optional `args` and `save_on_success` |
| `program_delete` | `program.delete` | Delete a saved Guarded Program by `name` (also cleans up bound triggers) |
| `program_trigger` | `program.trigger` | Bind, list, delete, enable, or disable local triggers (`schedule` via AlarmManager, `notification` keywords, `app_open` active-only; default disabled) |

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
