# Changelog

All notable changes to WishGhost are documented in this file.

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
