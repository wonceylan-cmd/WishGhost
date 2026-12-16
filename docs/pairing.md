# Pairing & Self-Check Guide

This guide walks through generating keys, pairing the WishGhost Android executor with `brain-client`, and running the end-to-end self-check.

> **Security warning**: Never commit private keys (`*.pem`), `.env`, `config.json`, or pairing JSON files containing real `device_token` / `brain_token` values to git. Store them outside the repo with restricted permissions (`chmod 600`).

---

## 1. Key Generation

### Brain side (PC / server)

Generate EC P-256 signing and ECDH key pairs (never overwrites existing keys, writes `0600` on POSIX):

```bash
cd phone-executor/brain-client
pip install -r requirements.txt

python -m brain_client keygen \
  --out-dir /path/to/private/brain-keys \
  --sender-id brain-main \
  --device-id YOUR_DEVICE_ID \
  --relay-url https://relay.example.com:8443
```

This creates:
- `brain_sign.pem` (ECDSA P-256 private key, `0600`)
- `brain_ecdh.pem` (ECDH P-256 private key, `0600`)
- `brain_sign.pub.b64` / `brain_ecdh.pub.b64` (SPKI DER Base64 public keys)
- `pairing-template.json` (reference template with placeholder tokens)

### Phone side (Android Keystore — automatic)

You do **not** manually generate keys on the phone. On first launch, the WishGhost Android app automatically generates two hardware-backed (where supported) NIST P-256 key pairs inside **Android Keystore** (signing + ECDH). Private keys never leave the device.

1. Open the WishGhost app on your phone.
2. Under **本机公钥 (Android Keystore)**, tap **复制配对公钥 JSON（SPKI Base64）**.
3. Transfer that public-key JSON (`phone_sign_pubkey` and `phone_ecdh_pubkey`) to your brain host (public keys are not secret, though you should verify the short fingerprint over a trusted channel).

---

## 2. Configure `brain-client`

Copy `brain-client/config.example.json` (or `brain-client/.env.example`) to a local private path outside the repo and fill in:
- `relay_url`: `https://relay.example.com:8443`
- `brain_token`: the `brain_token` you configured on the relay
- `sender_id`: `brain-main`
- `device_id`: e.g. `phone-primary` (must match `^[A-Za-z0-9._:-]{1,64}$`)
- `brain_sign_key_path` / `brain_ecdh_key_path`: paths to the `.pem` files from Step 1
- `phone_sign_pubkey` / `phone_ecdh_pubkey`: the SPKI Base64 strings copied from the phone
- `tls_ca_file`: optional path to custom CA PEM (leave `null` for Let's Encrypt / public CA)

---

## 3. Generate the Android Pairing Payload (`brain-client pair`)

Use `brain-client pair` to generate an Android-compatible pairing JSON (automatically converts `https://...` to `wss://.../v1/ws`, embeds `brain_sign_pubkey` + `brain_ecdh_pubkey`, optionally pins `tls_ca_pem`, and **never** includes `brain_token`):

```bash
python -m brain_client pair \
  --config /path/to/private/brain-config.json \
  --device-token "REPLACE_WITH_YOUR_RELAY_DEVICE_TOKEN" \
  --out /path/to/private/android-pairing.json
```

Useful options:
- Omit `--device-token` to emit a safe placeholder template (`REPLACE_WITH_DEVICE_TOKEN_MIN_24_CHARS`).
- Pass `--generate-device-token` to mint a fresh 64-hex-char `device_token` (then put that same value in your relay's `device_token`).
- Pass `--format qr-compact` for single-line minified JSON suitable for piping to an external QR generator (e.g. `qrencode -t ANSIUTF8`), if you prefer scanning via a QR reader app into the clipboard.

When `--out` is used, `brain-client pair` writes the file with `0600` permissions (on POSIX when a real token is present) and prints a safe summary containing `brain_sign_fingerprint` (12 hex chars).

---

## 4. Import into the WishGhost Android App

1. Transfer `android-pairing.json` to the phone over a trusted channel (or copy its contents) and **delete the temporary file** after import.
2. In the WishGhost app, paste the JSON under **配对配置导入** and tap **校验保存并连接**.
3. Verify that:
   - The app validates the JSON, encrypts it into Android Keystore AES-256-GCM storage, and clears the text box.
   - The displayed **公钥指纹** matches `brain_sign_fingerprint` from `brain-client pair`.
   - **连接状态** transitions to connected (WSS).
4. Grant the required Android permissions in the app console:
   - **无障碍服务** (Accessibility Service — required for `ui.tree` and UI actions)
   - **Shizuku** (required for virtual display and `appops.query` / `battery.stats`)
   - **通知访问权限** (Notification Access — required for proactive notification events)
   - **电池优化豁免** (Battery optimization exemption — recommended for background keep-alive)

> **Note on one-time pairing codes**: Server-brokered short-lived one-time pairing codes (where the relay temporarily exchanges keys/tokens on behalf of the phone) are not implemented in the current blind-relay protocol. Pairing today uses the offline-generated Android pairing JSON (`brain-client pair`) plus out-of-band phone public-key copy.

---

## 5. Run Self-Check (`brain-client checkup`)

### Offline check (config, placeholders, keys, permissions)

```bash
python -m brain_client checkup --config /path/to/private/brain-config.json --offline
```

### Full end-to-end check (adds relay `/healthz` + E2EE `device.status` round-trip)

```bash
python -m brain_client checkup --config /path/to/private/brain-config.json
# Alias: python -m brain_client self-check --config ...
# Machine-readable output: add --json
```

`checkup` reports `[PASS]`, `[FAIL]`, or `[SKIP]` with fix hints for each item and exits `0` only when no check fails:
1. `config_placeholders` — ensures `relay_url`, `brain_token`, `device_id`, and `phone_sign_pubkey` are real values.
2. `brain_keys` — verifies EC P-256 private keys load cleanly and checks `0600` permissions on POSIX.
3. `phone_pubkeys` — verifies `phone_sign_pubkey` / `phone_ecdh_pubkey` are valid 91-byte P-256 SPKI DER keys.
4. `tls_files` — verifies custom CA / mTLS files exist if configured (`SKIP` when using system CAs).
5. `relay_health` — probes `GET /healthz` and verifies `{"ok": true}`.
6. `device_status` — sends an E2EE `device.status` task to the phone and verifies signature + decryption, then surfaces phone-side readiness checks (`phone_accessibility`, `phone_shizuku`, `phone_notification_access`, `phone_executor_paused`).

On the phone itself, the **运行状态与应急控制** card in `MainActivity` provides the live local status view for relay connection, Accessibility, Notification Access, Shizuku (including virtual-display readiness when `ready`), and battery optimization.
