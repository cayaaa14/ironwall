# Ironwall

Manajer firewall `nftables` multi-server berbasis Rust (Control Plane + Pull Agent) dengan baseline template `nftables.conf` satu file (`inet` family untuk IPv4 + IPv6) untuk Linux server.

> Roadmap implementasi aplikasi web & pull agent tersedia di [GitHub Issues](https://github.com/wardix/ironwall/issues/7).

## Arsitektur & Isi Direktori

- `crates/ironwall-shared` — Domain models, validasi anti-injeksi IP/CIDR/port, dan penandatanganan/verifikasi Ed25519 + SHA-256.
- `crates/ironwall-server` — Control Plane (SQLite + SQLx, 3-layer set inheritance resolver, MiniJinja `nftables.conf` generator, Agent API `/api/v1/agent/*`, Admin JSON API `/api/v1/admin/*`, Hybrid Admin Auth Google OIDC + Argon2id, dan fallback Askama Web UI).
- `crates/ironwall-agent` — Pull Agent (Ed25519 signature verification, anti-downgrade, `nft -c -f` validation, atomic apply, dead-man's switch rollback, dan telemetri `journalctl` / `nft -j`).
- `frontend/` — Decoupled static React + Vite + TypeScript + Tailwind CSS Admin UI (dibangun dengan Bun) yang disajikan same-origin oleh Caddy/Nginx (`/var/www/ironwall-ui`) tanpa CORS.
- `deploy/` — Unit systemd hardened (`ironwall-agent.service`, `ironwall-server.service`), contoh reverse proxy HTTPS (`Caddyfile`, `nginx-ironwall.conf`), script onboarding (`install-agent.sh`), dan harness uji netfilter (`e2e-verify.sh`).
- `nftables.conf` — Baseline template utama ruleset `nftables` (`table inet filter`).
- `AGENTS.md` — Pedoman pengembangan & protokol wajib TDD (Red → Green → Refactor).

## Deployment Control Plane (`ironwall-server`)

### 1. Konfigurasi Environment Variable

`ironwall-server` membaca konfigurasi dari environment (misalnya melalui `/etc/ironwall-server/env` pada unit `deploy/systemd/ironwall-server.service`):

| Variable | Default | Keterangan |
| :--- | :--- | :--- |
| `IRONWALL_BIND_ADDR` | `127.0.0.1:8080` | Alamat bind HTTP internal (dibalik reverse proxy TLS) |
| `IRONWALL_DATABASE_URL` | `sqlite://ironwall.db` | Lokasi database SQLite Control Plane |
| `IRONWALL_KEY_PATH` | `/var/lib/ironwall-server/signing.key` | Path private key Ed25519 (otomatis dibuat mode `0600`) |
| `IRONWALL_ALLOWED_ADMIN_EMAILS` | *(kosong)* | Daftar email admin (dipisah koma) untuk allowlist Google SSO |
| `IRONWALL_ALLOWED_HOSTED_DOMAINS` | *(kosong)* | Daftar domain Google Workspace (`hd`) yang diizinkan |
| `IRONWALL_PASSWORD_AUTH_ENABLED` | `true` | Aktifkan/nonaktifkan fallback login password Argon2id (`true`/`false`) |
| `IRONWALL_COOKIE_SECURE` | `true` | Flag `Secure` pada session cookie (set `true` di balik HTTPS) |
| `GOOGLE_CLIENT_ID` | *(opsional)* | OAuth2 Client ID untuk Google SSO (OIDC + PKCE) |
| `GOOGLE_CLIENT_SECRET` | *(opsional)* | OAuth2 Client Secret untuk Google SSO |
| `GOOGLE_REDIRECT_URI` | *(opsional)* | Callback URL (mis. `https://ironwall.example.internal/auth/google/callback`) |

### 2. Membuat Admin Fallback & Menjalankan Service

```bash
# Buat akun admin lokal (Argon2id) jika password fallback digunakan
ironwall-server create-admin admin@example.com 'GantiPasswordKuat!' sqlite:///var/lib/ironwall-server/ironwall.db

# Pasang dan aktifkan service Control Plane (bind ke 127.0.0.1:8080)
sudo install -m 0644 deploy/systemd/ironwall-server.service /etc/systemd/system/ironwall-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now ironwall-server.service
```

### 3. Build & Deploy Static Frontend (`frontend/`)

Frontend Admin UI dikompilasi menjadi berkas statis murni ke `frontend/dist/` menggunakan **Bun** dan disajikan oleh Caddy/Nginx pada origin yang sama dengan `ironwall-server` (cookie session `HttpOnly` + `SameSite=Lax` + Google OIDC bekerja langsung tanpa CORS):

```bash
# Build dari source menggunakan Bun
cd frontend
bun install --frozen-lockfile
bun run build

# Deploy ke direktori static web server
sudo mkdir -p /var/www/ironwall-ui
sudo rm -rf /var/www/ironwall-ui/*
sudo cp -r dist/* /var/www/ironwall-ui/
```

Alternatifnya, ekstrak arsip rilis `ironwall-ui.tar.gz` dari GitHub Releases langsung ke `/var/www/ironwall-ui`:

```bash
sudo mkdir -p /var/www/ironwall-ui
sudo tar -xzf ironwall-ui.tar.gz -C /var/www/ironwall-ui
```

Untuk pengembangan lokal, jalankan `ironwall-server` di `127.0.0.1:8080` dan `bun run dev` di `frontend/` (`vite.config.ts` otomatis mem-proxy `/api`, `/auth`, dan `/healthz`).

### 4. Reverse Proxy HTTPS & Pembatasan Jaringan Manajemen

`ironwall-server` sengaja hanya listen pada `127.0.0.1:8080`. Gunakan salah satu contoh konfigurasi reverse proxy TLS berikut yang menyajikan `/var/www/ironwall-ui` (dengan SPA fallback `index.html`), meneruskan `/api/*`, `/auth/*`, dan `/healthz` ke `127.0.0.1:8080`, serta membatasi akses hanya untuk subnet manajemen/VPN:
- **Caddy**: `deploy/proxy/Caddyfile`
- **Nginx**: `deploy/proxy/nginx-ironwall.conf`

## Registrasi Node & Instalasi Pull Agent (`ironwall-agent`)

1. Login ke Web UI Control Plane, buka **Fleet → Register Server**, masukkan `name` dan `hostname`.
2. Klik **Copy config.toml** (berisi `agent_token` satu kali pakai dan `verifying_key_hex`) dan simpan ke file konfigurasi target server.
3. Jalankan script onboarding di target server Linux:

```bash
sudo ./deploy/scripts/install-agent.sh /path/to/ironwall-agent /path/to/config.toml
sudo systemctl start ironwall-agent.service
sudo systemctl status ironwall-agent.service
```

Unit `deploy/systemd/ironwall-agent.service` menjalankan agent sebagai user non-root `ironwall` dengan `CapabilityBoundingSet=CAP_NET_ADMIN`, `AmbientCapabilities=CAP_NET_ADMIN`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, dan grup `systemd-journal` untuk membaca log kernel.

Untuk verifikasi end-to-end pada VM/container dengan netfilter aktif:

```bash
sudo ./deploy/scripts/e2e-verify.sh /etc/nftables.conf
```

## Fitur Utama Baseline `nftables.conf`

- **Dual-stack (`inet`)**: Menangani IPv4 dan IPv6 dalam satu tabel (`table inet filter`).
- **Default Policy**: `policy drop` pada chain `input` dan `forward`; `policy accept` pada chain `output`.
- **Akses SSH & Port Knocking**: Whitelist `staff_ips`, `office_ips`, `bastion_ips` (IPv4/IPv6) dan port knocking (`SSH_KNOCK_PORT` → `knock_allowed_ips` 1 jam).
- **Monitoring & Layanan Internal**: Pembatasan `metrics_tcp_ports`/`SNMP_PORT` untuk `monitoring_ips` dan `internal_tcp_ports` untuk `internal_client_ips` (dengan audit log `nft-internal-deny:`).
- **Port Trap / Auto-Ban**: Percobaan akses ke `trap_tcp_ports` otomatis memblokir IP selama 8 menit (`banned_ips`/`banned_ipv6`, log `nft-trap-ban:`).

## Pengembangan & Pengujian (Rootless & Offline)

```bash
# Backend Rust
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
bash scripts/ci-guardrails.sh

# Frontend React (Bun)
cd frontend
bun install --frozen-lockfile
bun run typecheck
bun run test
bun run build
```
