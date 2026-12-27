# Changelog

All notable changes to WishGhost are documented in this file.

## [0.6.14] - 2026-12-27 (versionCode 72)

### Release Build, R8 Shrinking & Lint Finalization
- **Version bump**: `0.6.13 (versionCode 71)` -> `0.6.14 (versionCode 72)`, consolidating Batches 1–4 into a formal release build.
- **Release R8 shrinking & resource shrinking**: enabled `isMinifyEnabled = true` and `isShrinkResources = true` in `app/build.gradle.kts` (`release` buildType).
- **Complete `proguard-rules.pro`**:
  - Preserves all `kotlinx.serialization` `@Serializable` models (top-level, nested, private), `Companion.serializer()`, and generated `$$serializer` classes.
  - Preserves Shizuku/Dhizuku `UserService` (`MuseShizukuUserService`, `MuseDhizukuUserService`) and AIDL contracts (`IMuseShizukuService`, `IMuseDhizukuService`) plus binder bridges.
  - Preserves `ShellDisplayHelperMain.main(String[])` entrypoint for standalone `app_process` uid/gid=2000 virtual display creation.
  - Preserves `org.lsposed.hiddenapibypass.**` ART memory-layout helper classes for `HiddenApiBypass` reflection.
  - Audited consumer ProGuard rules for ML Kit (`text-recognition-chinese`), ZXing (`core`), and OkHttp (`4.12.0`).
- **Release mapping archival**: `mapping.txt` is archived alongside release build outputs (`wishghost-v0.6.14-mapping.txt`) and must be retained for every release to deobfuscate production stack traces.
- **`lintVitalRelease` `BlockedPrivateApi` resolution**: applied method-scoped `@SuppressLint("BlockedPrivateApi")` with explicit rationale on `UiAutomationTreeFallback.connectUiAutomation` (runs solely inside the privileged Shizuku UserService process after `HiddenApiSupport.ensureExempted()`, preserving strict `BlockedPrivateApi` enforcement across the rest of the codebase without altering runtime logic).

### Batch 4: High-Risk Feature Expansion (Independent Local Switches + Per-Call Confirmation)
- **6 independent local-only high-risk capability switches (default OFF, zero remote control plane)**:
  - Styled after Batch 2's `app_package_ops` switch (`HighRiskCapabilitySwitch` in `SecureConfigStore` + `ExecutorRuntimeState` + phone `MainActivity` Permissions tab), completely independent of the existing 5 `DangerousPermissionSwitches`.
  - All remote/MCP switch-toggle or wipe-arming actions are permanently hard-rejected (`ERR_UNSUPPORTED_ACTION`). Even when a switch is enabled locally, every single invocation enforces mandatory per-call on-device confirmation (`allowLowRiskWhitelist=false`, `allowSessionGrant=false`, unaffected by toggling the normal sensitive-keyword confirmation switch).
- **Full bounded shell (`shell.exec` / MCP `shell_exec`, switch `shell_exec`)**:
  - Executes via Shizuku UserService (AIDL bumped `18 -> 19`, method `46: executeShellCommand`, capability `shell_exec`) with defense-in-depth validation on both app and Shizuku sides.
  - Enforces command length (`<=2048`), timeout (`1000..30000ms`), and output byte (`256..65536B`) caps; hard-blocks background/daemon commands (`&`, `nohup`, `setsid`, `screen`, `tmux`, `crontab`) and interactive/streaming commands (`sh`, `bash`, `su`, `vi`, `top`, `less`, `tail -f`, `logcat` without `-d`, `nc -l`) with `ERR_COMMAND_NOT_ALLOWED`; preserves all never-relax invariants (self package, protected uninstall, `pm install`, emergency calls, shell wipe); redacts output via `SensitiveDataRedactor`; audits command SHA-256 hash & length only (never raw command text).
- **Personal data read-only (`data.sms_list`, `data.contacts`, `data.calendar` / MCP `data_sms_list`, `data_contacts`, `data_calendar`, switch `personal_data`)**:
  - Queries system ContentProviders strictly after verifying corresponding runtime permissions (`READ_SMS`/`READ_CONTACTS`/`READ_CALENDAR`), returning `ERR_PERMISSION_DENIED` without ever stealth-granting.
  - Enforces pagination caps (`limit <= 50`, `offset <= 10000`), masks phone numbers & emails, suppresses OTP SMS bodies (`[OTP_REDACTED]`), redacts/truncates text fields, and records counts only in audit logs.
- **Telephony (`telephony.call`, `telephony.sms_send` / MCP `telephony_call`, `telephony_sms_send`, switch `telephony`)**:
  - Permanently hard-blocks emergency numbers (`110`, `119`, `120`, `122`, `911`, `112`, `999`, `000`, country-prefixed variants, and `TelephonyManager.isEmergencyNumber`) with `ERR_EMERGENCY_CALL_BLOCKED` regardless of switch state, and rejects USSD/MMI `*`/`#` codes.
  - Requires granted `CALL_PHONE`/`SEND_SMS` + per-call confirmation; caps SMS at 500 chars; masks phone numbers and never logs SMS body text in audit entries.
- **Sensor capture (`device.camera_capture`, `device.mic_record` / MCP `device_camera_capture`, `device_mic_record`, switch `sensor_capture`)**:
  - `device.camera_capture`: refuses screen-off/locked states (`ERR_SCREEN_LOCKED_OR_OFF`), uses standard Camera2 (system privacy indicator unbypassed), compresses in-memory JPEG within the same `CaptureEnvelopeBudget` as `ui.capture`, and audits dimensions/bytes only.
  - `device.mic_record`: hard-capped at `1..60s` (`m4a`/`3gp`) via standard `MediaRecorder` (system mic indicator unbypassed), saved in WishGhost's whitelisted external `recordings/` directory for chunked retrieval via `file.read`, auditing duration/size/SHA-256 only.
- **Clipboard (`clipboard.get`, `clipboard.set` / MCP `clipboard_get`, `clipboard_set`, switch `clipboard`)**:
  - `clipboard.get` explicitly returns `ERR_CLIPBOARD_BACKGROUND_RESTRICTED` when backgrounded under Android 10+ restrictions without hooks or bypasses, redacts OTP/secrets, and never logs clipboard text.
  - `clipboard.set` enforces a `4096`-char cap and audits length/hash only.
- **Device management (`device.lock`, `device.wipe` / MCP `device_lock`, `device_wipe`, switch `device_admin`)**:
  - `device.lock`: locks via Dhizuku `DevicePolicyManager.lockNow` (Dhizuku AIDL extended), Accessibility `GLOBAL_ACTION_LOCK_SCREEN`, or Shizuku `KEYCODE_SLEEP` after per-call confirmation.
  - `device.wipe`: double default-OFF full chain — requires (1) `device_admin` switch ON (`ERR_HIGH_RISK_SWITCH_DISABLED` otherwise), (2) time-limited (5 min) manual pre-arming in phone `MainActivity` UI (`WipeArmStateManager`, in-memory only, `ERR_WIPE_NOT_ARMED` otherwise so remote calls can NEVER trigger wipe unilaterally), AND (3) on-device secondary passphrase confirmation prompt (`AndroidSensitiveConfirmationPrompter` manual passphrase entry). Single-use arm automatically disarms on reject, timeout, switch-off, pause, or consumption; passphrase is never logged in audit.
- **Client, MCP & protocol sync**: added `ERR_HIGH_RISK_SWITCH_DISABLED`, `ERR_COMMAND_NOT_ALLOWED`, `ERR_SCREEN_LOCKED_OR_OFF`, `ERR_CLIPBOARD_BACKGROUND_RESTRICTED`, and `ERR_WIPE_NOT_ARMED`; synced `ActionPolicy`, `brain-client` (`HIGH_RISK_ACTIONS`, builders & methods), `mcp-server` (expanded from 65 to 77 MCP tools), and `docs/protocol.md`.

### Security & Compatibility
- Existing 5 dangerous permission switches, blacklist criteria, never-relax hard blocks, standby `eventTypes=0` policy, and blind relay remain completely unchanged.
- Zero new runtime dependencies added; optional runtime permissions (`READ_SMS`, `READ_CONTACTS`, `READ_CALENDAR`, `CALL_PHONE`, `SEND_SMS`, `RECORD_AUDIO`) are declared in `AndroidManifest.xml` as denied-by-default and never auto-requested or stealth-granted.

### Batch 3b: Guarded Program Control Flow & Local Triggers
- **Guarded Program control flow & variables (`program.save`, `program.run`, `program.list`)**:
  - Added built-in control-flow steps: `wait_for` (wait for `text`/`ref`/`view_id`/`package_name`/`fingerprint` with `timeout_ms` `0..30000` and `on_timeout` `stop`/`skip`/`goto:<label>`), `if` (UI existence or variable comparison branching via `then_goto`/`else_goto` to label/index/`next`/`end`/`fail`), `loop` (inline sub-steps up to nesting depth 2 or `goto` jump-back with `while`/`until`, loop var, `on_limit` `continue`/`fail`), and `set_var` (`value`/`increment`).
  - Added program-level initial `variables`, per-step `save_as`/`save_field`, dynamic `{{var}}` / `{{param}}` substitution at step runtime, and per-step `on_fail` (`stop` default | `skip`, never skipping kill-switch/security hard-blocks/user-deny/deadline/hard-caps).
  - Enforced hard safety caps against infinite loops and battery drain: static steps `<= 50`, dynamic executed steps `<= 100` (`max_total_steps`), per-loop iterations `<= 20`, and total duration `<= 180s` (`max_duration_ms`). Every action step still passes through the exact same `ActionPolicy`, blacklist, confirmation gate, and audit pipeline.
  - Full backward compatibility: existing linear program JSON definitions remain runnable unchanged; `program.list` now includes optional `control_flow` and `triggers` summaries without ever exposing sensitive defaults or trigger args.
- **Local Guarded Program triggers (`program.trigger` / MCP `program_trigger`)**:
  - Supports `bind` / `list` / `delete` / `enable` / `disable` with **default disabled (`enabled=false`)** and atomic local file persistence (`guarded_program_triggers/triggers.json`, capped at 20 total / 8 per program, cooldown `10..86400s`).
  - Three zero-new-dependency trigger types:
    - `schedule` (`once` / `daily` via `AlarmManager` + non-exported `ProgramTriggerAlarmReceiver`; automatically restored on `BOOT_COMPLETED` / `MY_PACKAGE_REPLACED` / `USER_UNLOCKED` via `ExecutorStartupReceiver`, zero WorkManager).
    - `notification` (package + `any`/`all` keyword matching hooked into existing `MuseNotificationListenerService`, enforcing blacklist hard-deny, `NotificationSanitizer`, and OTP/verification-code suppression before matching).
    - `app_open` (foreground window transition evaluated strictly when existing accessibility listening is active in `PROCESS_FULL`, preserving 0.6.9+ `eventTypes=0` zero-subscription standby and zero standby polling).
  - Triggered executions route through `TaskExecutionEngine.executeTriggeredProgram` (sharing `taskMutex`, WakeLock, security gates, and audit chain) and report metadata-only `program_triggered` events via the existing encrypted `event.notification` channel (zero relay changes required).
- **Client, MCP & protocol sync**: added `ERR_WAIT_TIMEOUT`, `ERR_PROGRAM_LIMIT_EXCEEDED`, `ERR_TRIGGER_NOT_FOUND`, and `ERR_TRIGGER_LIMIT_EXCEEDED`; synced `ActionPolicy`, `brain-client` (`build_program_trigger_params`, `BrainClient.program_trigger`), `mcp-server` (expanded from 64 to 65 MCP tools), and `docs/protocol.md`.

### Security & Compatibility
- Existing 5 dangerous permission switches, blacklist criteria, standby `eventTypes=0` policy, and blind relay remain completely unchanged.
- Zero new runtime dependencies or Android permissions added.

### Batch 3a: Notifications, Deep-Link, Settings, Permissions, Diagnostics & Read-Only Shell
- **Active notifications query & interaction (`notifications.list`, `notifications.act` / MCP `notifications_list`, `notifications_act`)**:
  - `notifications.list` lists active notifications via `MuseNotificationListenerService` using the exact same blacklist hard-drop and `NotificationSanitizer` redaction/truncation criteria as the notification event queue, and **completely suppresses body text for OTP/verification-code notifications** (`otp_suppressed=true`, `text=""`).
  - `notifications.act` executes `dismiss`, `open`, `action_button`, or `reply` (via `RemoteInput`) on a targeted active notification; unauthorized/unbound listener explicitly returns `ERR_NOTIFICATION_LISTENER_INACTIVE`, missing key returns `ERR_NOTIFICATION_NOT_FOUND`, non-clearable `dismiss` explicitly fails rather than faking success, and `reply` / sensitive action buttons enforce mandatory on-device `SensitiveConfirmationGate` confirmation without logging reply text.
- **Deep-link & explicit Activity launch (`app.launch` extended / MCP `app_launch`)**:
  - Extended `app.launch` with optional `uri`, `activity_name`, and string-only `extras` (max 20 entries); strictly limited to `ACTION_VIEW` deep links and explicit Activities (arbitrary `intent_action` and dangerous/payment URI schemes hard-blocked).
  - Pre-launch resolution verifies both resolved Activity and all deep-link candidate packages against `SecurityBlacklist` / `BoundaryPolicy` / `OperationSafetyGuard`; password/OTP/token/credential `extras` key names are hard-rejected with `ERR_SENSITIVE_NODE_BLOCKED`.
- **Whitelisted system settings (`settings.get`, `settings.set` / MCP `settings_get`, `settings_set`)**:
  - Whitelisted keys: `brightness`, `brightness_mode`, `volume` (`volume_media`, `volume_ring`, `volume_alarm`, `volume_notification`), `auto_rotate`, `dnd`, `wifi`, `bluetooth`, `location`, and `airplane_mode`.
  - Write operations evaluate per-key channels (`AudioManager`, `NotificationManager`, `Settings.System`, Shizuku shell via AIDL v18) and verify via mandatory post-write readback, explicitly returning `ERR_UNSUPPORTED_ON_DEVICE` / `ERR_SHIZUKU_INACTIVE` instead of faking success; high-impact toggles (`airplane_mode`, `wifi`, `bluetooth`, `location`, `dnd`) require mandatory on-device confirmation.
- **Permission modification (`appops.set`, `app.permission_set` / MCP `appops_set`, `app_permission_set`)**:
  - Single-package AppOps mode switching (`cmd appops set` + `cmd appops get` readback) and whitelisted runtime permission `grant`/`revoke` (`pm grant/revoke` + `dumpsys package` & `PackageManager.checkPermission` readback) via Shizuku AIDL v18.
  - Enforces `AppManagementGuard` (hard-refusing self, Dhizuku/Shizuku, critical system, and sensitive/financial apps), blocks privilege-escalation ops/permissions (`ERR_PRIVILEGE_ESCALATION_BLOCKED`), and requires mandatory on-device confirmation.
- **Read-only diagnostics (`device.storage`, `apps.usage`, `device.processes`, `device.wifi`, `device.location`)**:
  - `device.storage`: `StatFs` partition capacities (`/data`, external, `/system`) with zero special permissions.
  - `apps.usage`: foreground duration & network traffic via `UsageStatsManager`/`NetworkStatsManager` when `PACKAGE_USAGE_STATS` is granted, falling back to Shizuku `dumpsys usagestats` (`network_stats_available=false`), or explicitly returning `ERR_PERMISSION_DENIED` without stealth-granting permissions.
  - `device.processes`: running process list via Shizuku `ps` (PID/PPID/user/RSS/state/name; no raw cmdline secrets).
  - `device.wifi`: current connection & cached scan results with strict SSID and BSSID masking/redaction (`WifiRedactor`), never enabling WiFi or triggering active scans.
  - `device.location`: cached `getLastKnownLocation` only when location permission is already granted and system location switch is ON; returns explicit `ERR_PERMISSION_DENIED` when ungranted and never requests permission or enables location; audit logs never record coordinates.
- **Whitelisted read-only shell (`shell.readonly` / MCP `shell_readonly`)**:
  - Strictly limited to 5 preset read-only templates (`dumpsys_service`, `settings_get`, `pm_list`, `getprop`, `ping`) executed via `ProcessBuilder(argv)` in Shizuku UserService (AIDL contract bumped `17 -> 18`, transaction codes `42..45`).
  - Hard-blocks raw command strings, shell metacharacters, and option-prefix injection (`ERR_TEMPLATE_NOT_ALLOWED` / `ERR_INVALID_PARAMS`), enforces timeout (`1..10s`) and output byte caps (`256..65536 B`) plus `SensitiveDataRedactor`, and logs template names/exit codes/sizes only in audit entries.
- **Client, MCP & protocol sync**: added `ERR_PERMISSION_DENIED`, `ERR_NOTIFICATION_NOT_FOUND`, and `ERR_TEMPLATE_NOT_ALLOWED`; synced `ActionPolicy`, `brain-client`, `mcp-server` (expanded from 52 to 64 MCP tools), and `docs/protocol.md`.

### Security & Compatibility
- Existing 5 dangerous permission switches, blacklist criteria, and relay remain completely unchanged.
- Zero new runtime dependencies added.

### Batch 2: App Lifecycle & Whitelisted File Transfer
- **Force-stop app (`app.force_stop` / MCP `app_force_stop`)**: executes `am force-stop <package>` via Shizuku UserService (AIDL contract bumped `16 -> 17`), enforces the exact same `AppManagementGuard` protections as `app.freeze` (hard-refuses self, Dhizuku/Shizuku, critical system apps, and payment/banking/wallet/password apps), verifies process termination via `ps`/`pidof` readback polling (never fakes success), and returns explicit `ERR_SHIZUKU_INACTIVE` when Shizuku is unavailable.
- **Whitelisted file export/import (`file.list`, `file.read`, `file.write`, `file.delete` / MCP `file_list`, `file_read`, `file_write`, `file_delete`)**:
  - Strict `FileWhitelistPolicy` limited to `/sdcard/Download`, `/sdcard/Documents`, `/sdcard/DCIM`, `/sdcard/Pictures`, and WishGhost's own external directory; hard-blocks outside paths, lexical `..`/`.`/control-char traversal, and physical symlink escapes (`toRealPath()` + per-segment `isSymbolicLink()`) with `ERR_PATH_NOT_ALLOWED`.
  - `file.read`: chunked Base64 export (`offset`/`length`, max `122,880 B` = `120 KiB` aligned with the `256 KiB` E2EE envelope budget after double-Base64 + JSON + GCM overhead), returning `total_size`, `chunk_sha256`, full-file `sha256`, `eof`, and `next_offset` with brain-side `reassemble_file_read_chunks` verification.
  - `file.write`: chunked import (max `120 KiB`/chunk, `50 MiB`/file) via hidden staging temp file in the target parent directory, mandatory full-file SHA-256 verification before atomic rename (`ATOMIC_MOVE` with `REPLACE_EXISTING` fallback), deleting temp files on mismatch (`ERR_HASH_MISMATCH`), and refusing system/app-private/directory/symlink targets.
  - `file.delete`: single regular file inside whitelist only (directories/roots/symlinks forbidden), gated by mandatory on-device `SensitiveConfirmationGate` confirmation (`confirmExplicitSensitiveAction`, no low-risk whitelist or session-grant bypass).
  - Full audit trail logs path, size, and SHA-256 only—never file contents.
- **App install / uninstall / clear cache (`app.install`, `app.uninstall`, `app.clear_cache` / MCP `app_install`, `app_uninstall`, `app_clear_cache`)**:
  - Gated by a dedicated local-only manual switch (`app_package_ops_enabled`, default OFF, independent of the 5 `DangerousPermissionSwitches`) **plus** mandatory per-action on-device confirmation (`SensitiveConfirmationGate`).
  - `app.install`: silent install via Dhizuku/Shizuku strictly from an existing `.apk` inside the whitelisted phone directories, with post-install package name, versionCode, and signing-certificate readback verification; remote APK bytes/URL sideloading and non-whitelist paths remain permanently hard-blocked (`ERR_UNKNOWN_SOURCE_INSTALL_BLOCKED`); self-package updates continue to require `update.install`.
  - `app.uninstall`: Dhizuku `PackageInstaller.uninstall` / Shizuku `cmd package uninstall` with post-uninstall verification; self, controller, protected, system, and blacklisted apps are hard-blocked (`ERR_UNINSTALL_PROTECTED_BLOCKED`).
  - `app.clear_cache`: cache-only cleanup via Shizuku `IPackageManager.deleteApplicationCacheFilesAsUser` + external `cache` subdir (never calls `pm clear`, rejects `clear_data`/`include_data` flags; app data is preserved).
- **Standard error codes & client/MCP sync**: added `ERR_PATH_NOT_ALLOWED`, `ERR_FILE_NOT_FOUND`, `ERR_FILE_TOO_LARGE`, `ERR_HASH_MISMATCH`, and `ERR_APP_MANAGEMENT_DISABLED`; synced `ActionPolicy`, `brain-client` builders & chunk helpers, `mcp-server` tool catalog (expanded from 44 to 52 MCP tools), and `docs/protocol.md`.

### Security & Compatibility
- Existing 5 dangerous permission switches, blacklist criteria, unknown-source sideloading hard-deny policy, and relay remain completely unchanged.
- Zero new runtime dependencies added.

### Batch 1: Main Screenshot, Global Actions, Media & Device Hardware
- **Main-display screenshot (`ui.capture` / MCP `ui_capture`)**: captures the main display via `AccessibilityService.takeScreenshot` (API 30+) and returns an adaptively JPEG-compressed Base64 image within the E2EE envelope budget (`CaptureEnvelopeBudget`, configurable `max_width` 1..8192 and `quality` 1..100). Hard-refuses blacklisted apps (banking/payment/wallet/authenticator/password managers/self), sensitive activities, restricted settings pages, visible password input pages, and `FLAG_SECURE` / black-frame windows, consistent with `ui.tree` fusion interception rules; never writes screenshots to disk and logs only dimensions/byte count in audit entries.
- **Accessibility global actions (`ui.global_action` / MCP `ui_global_action`)**: supports `notifications`, `quick_settings`, `recents`, `split_screen`, `lock_screen`, and `power_dialog` via `performGlobalAction`. Enforces foreground safety guards and `SensitiveConfirmationGate` confirm-tier checks; returns explicit `ERR_UNSUPPORTED_ON_DEVICE` when unsupported by the device/OS version.
- **Media session control (`media.control` / MCP `media_control`)**: supports `play_pause`, `next`, `previous`, and `stop` (plus optional `package_name` filter) via `MediaSessionManager.getActiveSessions` bound to `MuseNotificationListenerService`. Returns explicit `ERR_NO_ACTIVE_MEDIA_SESSION` when no active session exists (never fakes success) and `ERR_NOTIFICATION_LISTENER_INACTIVE` when notification access is not granted.
- **Device hardware & local TTS controls (zero new dependencies)**:
  - `device.torch` / MCP `device_torch`: toggles flashlight via `CameraManager.setTorchMode` (`ERR_UNSUPPORTED_ON_DEVICE` when no flash hardware, `ERR_DEVICE_BUSY` when camera is in use).
  - `device.vibrate` / MCP `device_vibrate`: bounded one-shot vibration via `VibratorManager`/`Vibrator` (`duration_ms` capped at `1..5000`, optional `amplitude` `1..255`; adds normal permission `android.permission.VIBRATE`).
  - `device.tts` / MCP `device_tts`: on-device `TextToSpeech` (`text` up to 500 chars, optional `language`, `speech_rate`, `pitch`), strictly lazily initialized on demand and immediately stopped/shut down in `finally` for zero standby overhead; spoken text is never logged in audit entries.
- **Standard error codes**: added `ERR_UNSUPPORTED_ON_DEVICE`, `ERR_NO_ACTIVE_MEDIA_SESSION`, and `ERR_NOTIFICATION_LISTENER_INACTIVE` across Android `ErrorCodes`, `brain-client`, and `docs/protocol.md`.
- **Client & MCP sync**: registered all 6 actions in `ActionPolicy`, `brain-client` whitelists & param builders, and `mcp-server` tool catalog (expanded from 38 to 44 MCP tools).

### Security & Compatibility
- All dangerous permission switches and blacklist criteria remain strictly unchanged.
- Zero new runtime dependencies added; relay untouched.

## [0.6.5]

### Added
- **QR code pairing (show once, scan once)**: end-to-end encrypted QR pairing (`WG1P:` phone offer + `WG1R:` brain return QR) with dual-fingerprint verification, one-time replay protection, and full backward compatibility with legacy JSON pairing import.
- **Dual-relay profiles & failover**: manage primary + backup relay profiles with one-tap switching in the app; automatic failover is **OFF by default** (opt-in); `brain-client` retries via the backup relay on failure using the **same sequence number** to preserve anti-replay guarantees. Supports self-deployed free Cloudflare Workers relays (note: `workers.dev` may be unreachable directly from mainland China — bind a custom domain or route via VPN).
- **AppOps privacy audit report**: inspects 13 categories of sensitive operations with evidence-backed risk tiers, viewable in a dedicated on-device Privacy Audit Report screen and via the read-only `privacy.audit_report` brain action.
- **Notification relay queue & app pickers**: buffered notification relay queue plus visual app pickers for both the notification whitelist and the low-risk confirmation whitelist.
- **Spectator mirror & main-screen runtime island**: opt-in virtual-display H.264 spectator mirror (off by default, auto-off timer, E2EE over blind relay, `viewer/` WebCodecs page) and compact main-screen runtime island indicator.

### Fixed
- **Screenshot envelope overflow**: resolved oversized screenshot responses exceeding the relay envelope limit.
- **Self-update host whitelist for dual relays**: self-update URL host validation now recognizes both configured relay profiles.
- **QR backup-relay import flow**: fixed adding a backup relay profile via QR scan without clobbering the primary profile.
- **Relay token persistence**: fixed relay token storage/persistence edge cases across profile updates and restarts.

### Security & Testing
- **Safety boundary unchanged**: all 5 dangerous-permission switches remain **OFF by default** (local-only manual toggle on device) and all hard refusals remain enforced.
- **Release bump (`versionCode = 63`)**: expanded test suite to 462 Android unit tests, 46 `brain-client` tests, and full Go relay tests.

## [0.5.4]

### Added
- **Shell-downgrade virtual display creation & UID-aware `FakeContext` (#1)**: when Shizuku runs under root (UID 0), WishGhost spawns a shell-downgraded (`su 2000` / `app_process`) helper with UID-aware `FakeContext` to avoid `SecurityException` during virtual display creation on affected ROMs.
- **Virtual display `UiAutomation` tree fallback**: when an app on a virtual display exposes no accessibility window (verified on device with Xiaohongshu), `display.tree` automatically falls back to Shizuku `UiAutomation` (`source="uiautomation_fallback"`) with security hardening against sensitive windows and blacklists.
- **Screen-off wake (`device.wake` / `device_wake` MCP tool)**: wakes the physical screen via Shizuku (`IPowerManager.wakeUp` with `KEYCODE_WAKEUP` fallback) for ROMs such as MIUI/HyperOS. *(Note: unit-tested, not yet verified on a physical MIUI device.)*
- **5 manual dangerous-permission switches**: added on-device Permissions tab switches for Developer/SIM, Privilege escalation, Account & security, Factory reset/wipe, and Payment/credentials. All 5 default to **OFF**, cannot be toggled remotely, honor bypass ordering before confirm/pre-checks, and record bypass audit entries.
- **UI tree gzip compression & pruning**: `ui.tree` / `display.tree` now prune redundant node attributes and gzip-compress payloads by default (`brain-client` decompresses transparently; `debug_plaintext=true` remains available for debugging).
- **Optional Dhizuku Device Owner channel**: supports silent APK self-update installation and guarded app management (`app.freeze`, `app.unfreeze`, `app.hide`, `app.unhide`) when Dhizuku is installed and authorized; silently degrades with zero impact when unavailable.
- **Black-frame / `FLAG_SECURE` detection & virtual display lifecycle hardening**: added OCR black-frame / suspected `FLAG_SECURE` detection (`BlackFrameDetector`), SDK-level graded virtual display flags, automatic virtual display teardown/migration on executor pause, and `battery.stats` (`battery_stats` MCP tool).

### Changed
- **Release bump (`versionCode = 52`)**: modularized Android Kotlin handlers/services/UI by responsibility; expanded test suite to 333 Android unit tests, 32 `brain-client` tests, and 19 `mcp-server` tests (38 MCP tools total).

## [0.4.31]

### Fixed
- **Virtual display IME `LOCAL` policy**: fixed virtual display input-method (`DISPLAY_IME_POLICY_LOCAL`) handling so virtual-display typing stays isolated and reliable without conflicting with the main-screen IME.
- **Auto focus bounce on app switching**: added main-display 1x1 overlay focus bounce (`MainDisplayOverlayBounceHelper`) so switching or launching apps on a virtual display automatically bounces focus back to keep the main display responsive.
- **Portrait text clipping in UI**: fixed portrait layout text truncation/clipping in the Android console UI (`MainActivity`).

### Changed
- **APK size & performance optimizations (`versionCode = 44`)**: optimized package layout and runtime performance (including idle OCR resource release `IdleResourceLease`, tree-reuse context `ExpectTreeReuseContext`, and reflection caching).
- **UI polish & monochrome icons**: refreshed the Android app UI styling and added monochrome launcher/status-bar/logo vector drawables (`ic_launcher_monochrome`, `ic_stat_wishghost`, `ic_wishghost_logo`).

## [0.4.19]

### Changed
- **User-facing naming cleanup (`versionCode = 32`)**: replaced remaining internal `"Muse"` and stage (`"第一阶段"` / `"第二阶段"`) labels in Android `strings.xml`, console UI, notifications, Shizuku prompt, and follow-mode status strings with user-facing `WishGhost` wording (no functional logic changes).

## [0.4.18]

### Changed
- **Virtual display `display.launch` (`display_launch` MCP tool)**: changed default `focus_mode` from `default` to `launch_behind_restore`, combining behind-launch flags with main-display focus restoration when launching or reusing apps on a virtual display.
- Fixes the issue where opening an app on a virtual display dismissed or displaced the main-screen soft keyboard; combined with the `0.4.16` destroy-order and temporary-task fixes, launching an app on a virtual display and closing the virtual display has been verified on device without dismissing the main-screen keyboard or causing main-screen flicker.

## [0.4.17]

### Added
- **`display.create` (`display_create` MCP tool)**: added optional `own_focus` boolean parameter (default `true`) to control `VIRTUAL_DISPLAY_FLAG_OWN_FOCUS`.
- **`display.launch` (`display_launch` MCP tool)**: added `focus_mode` parameter with four modes (`default`, `launch_behind`, `restore_main_focus`, `launch_behind_restore`) and `display.focus_policy` audit reporting.

## [0.4.16]

### Fixed
- **Virtual display IME policy**: enforced `DISPLAY_IME_POLICY_HIDE` (with `LOCAL` fallback only when rejected by the ROM) on virtual display creation and added `display.ime_policy` audit diagnostics so virtual display focus does not steal or hide the main-screen input method.
- **Task retention & main-screen flicker on close**: `display.launch` defaults to `keep_task_on_destroy=false` (temporary task); on `display.destroy` (`display_destroy`), temporary tasks are removed/destroyed directly rather than migrated to display 0, while tasks marked `keep_task_on_destroy=true` (or `migrate_tasks=true`) migrate back to the main display background and restore display 0 foreground order.
- **Virtual display teardown ordering**: fixed the `display.destroy` sequence to avoid main-screen flash/migration artifacts when closing a virtual display.

## [0.4.15]

- Baseline public release (`io.github.wonceylan.wishghost`, `versionCode = 28`).
