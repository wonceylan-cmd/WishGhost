# Blind Relay Deployment Guide (`phone-relay`)

WishGhost uses a **blind ciphertext relay** (`relay/`): the Android executor dials out over `wss://` (zero inbound ports on the phone), and the relay forwards outer envelopes strictly by metadata without holding any E2EE keys or writing payloads to disk.

> **Security warning**: Never commit real tokens, TLS private keys, or production `config.json` files to version control. Always generate fresh high-entropy tokens and store secrets outside the repository with `chmod 600` / `0640`.

---

## 1. Prerequisites

- A Linux VPS (or any host reachable over HTTPS/WSS) with a domain name, e.g. `relay.example.com`.
- A valid TLS certificate and private key (Let's Encrypt / ACME recommended, or your own private CA if you plan to pin `tls_ca_pem` on the phone and `tls_ca_file` on `brain-client`).
- Go **1.22+** to build the binary (or cross-compile from your workstation).

---

## 2. Build the Relay Binary

```bash
cd phone-executor/relay
go mod tidy
go test -v -race ./...

# Static Linux amd64 binary
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" -o phone-relay .
```

---

## 3. Generate Tokens and Config

Generate **two distinct** high-entropy tokens (minimum 24 chars; 32 random bytes = 64 hex chars recommended):

```bash
openssl rand -hex 32   # -> brain_token  (used by brain-client -> relay HTTPS)
openssl rand -hex 32   # -> device_token (used by Android phone -> relay WSS)
```

Copy `relay/config.example.json` to `/etc/phone-relay/config.json` on your server and replace all placeholders:

```json
{
  "listen_addr": ":8443",
  "brain_token": "REPLACE_WITH_BRAIN_TOKEN_MIN_24_CHARS",
  "device_token": "REPLACE_WITH_DEVICE_TOKEN_MIN_24_CHARS",
  "tls_cert_file": "/etc/phone-relay/certs/server.crt",
  "tls_key_file": "/etc/phone-relay/certs/server.key",
  "mtls_enabled": false,
  "allow_insecure_http": false,
  "queue_ttl_seconds": 60,
  "max_queue_per_device": 32,
  "max_envelope_bytes": 262144,
  "token_state_file": "/var/lib/phone-relay/token-state.json"
}
```

Notes:
- `brain_token` and `device_token` **must be different**.
- `allow_insecure_http` must remain `false` on any public network (only for `127.0.0.1` local tests).
- You can also configure the relay purely via `RELAY_*` environment variables by passing `-config ""` (see `relay/README.md`).

---

## 4. Install as a Hardened systemd Service

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin phone-relay
sudo mkdir -p /opt/phone-relay /etc/phone-relay/certs /var/lib/phone-relay

sudo install -m 0755 -o root -g phone-relay ./phone-relay /opt/phone-relay/phone-relay
sudo install -m 0640 -o root -g phone-relay ./config.json /etc/phone-relay/config.json
sudo chown -R root:phone-relay /etc/phone-relay/certs
sudo chown -R phone-relay:phone-relay /var/lib/phone-relay
sudo chmod 0750 /etc/phone-relay /etc/phone-relay/certs
sudo chmod 0640 /etc/phone-relay/certs/server.key

sudo cp ./systemd/phone-relay.service /etc/systemd/system/phone-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now phone-relay
```

The provided `systemd/phone-relay.service` sets `MemorySwapMax=0`, `ProtectSystem=strict`, `NoNewPrivileges=true`, and empty `CapabilityBoundingSet=` so in-memory ciphertext queues are never swapped to disk.

---

## 5. Verify Relay Health

Open TCP port `8443` (or your chosen `listen_addr` / reverse proxy port) in your firewall, then verify `/healthz`:

```bash
curl -fsS https://relay.example.com:8443/healthz
# Expected: {"ok":true}
```

`/healthz` requires no token and reveals no device or queue state.

Next step: proceed to [docs/pairing.md](./pairing.md) to generate keys, pair your phone, and run `brain-client checkup`.
