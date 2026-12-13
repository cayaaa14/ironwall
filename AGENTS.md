# AGENTS.md — Pedoman Pengembangan Ironwall

Dokumen ini wajib diikuti oleh setiap AI coding agent yang mengerjakan repository `wardix/ironwall`.

## 1. Ringkasan Proyek
**Ironwall** adalah manajer firewall `nftables` multi-server berbasis Rust (Control Plane + Pull Agent) dengan baseline template [`nftables.conf`](./nftables.conf):
- `crates/ironwall-shared`: model domain, validator IP/CIDR/port anti-injeksi, skema API, serta Ed25519 sign/verify.
- `crates/ironwall-server`: Control Plane API (`axum`), SQLite (`sqlx`), generator `nftables.conf` (`minijinja`), dan Web UI (`askama` + HTMX).
- `crates/ironwall-agent`: Pull Agent ringan (`reqwest` dengan `rustls-tls`), verifikasi signature, `nft -c -f`, *dead-man's switch* auto-rollback, dan collector telemetry/log.

Rencana implementasi lengkap ada di GitHub Issue [#7](https://github.com/wardix/ironwall/issues/7) dan fase [#1](https://github.com/wardix/ironwall/issues/1)–[#6](https://github.com/wardix/ironwall/issues/6).

---

## 2. Protokol Wajib: Strict TDD (Red → Green → Refactor)

Setiap penambahan fitur, endpoint, logic bisnis, maupun perbaikan bug **WAJIB** mengikuti siklus berikut:

1. **RED (Tulis Test Gagal Terlebih Dahulu)**
   - Sebelum menulis kode produksi baru, tulis unit test atau integration test yang spesifik untuk perilaku yang diinginkan (mencakup *happy path*, *edge cases*, dan *error/security cases*).
   - Jalankan `cargo test` dan **pastikan test benar-benar gagal** (baik gagal kompilasi karena simbol belum ada atau *assertion failure* yang diharapkan).
2. **GREEN (Implementasi Minimal)**
   - Tulis kode produksi secukupnya untuk membuat test tersebut lolos.
   - Jalankan `cargo test` dan pastikan test baru beserta seluruh test sebelumnya lolos.
3. **REFACTOR & VERIFY**
   - Rapikan duplikasi, struktur modul, dan error handling tanpa mengubah perilaku.
   - Setelah edit terakhir, wajib jalankan dan pastikan semuanya lolos:
     ```bash
     cargo fmt --check
     cargo clippy --all-targets -- -D warnings
     cargo test --workspace
     ```

### Aturan Keras TDD & Kualitas
- **Dilarang** menulis fungsi/handler/logika produksi sebelum test yang mengujinya ditulis dan diverifikasi gagal (**Red**).
- **Dilarang** melonggarkan assertion, menghapus test, atau menambahkan `#[ignore]` hanya agar `cargo test` terlihat hijau.
- **Bug Fix = Regression Test First**: setiap perbaikan bug wajib diawali dengan test yang mereproduksi bug tersebut (gagal sebelum fix, lolos sesudah fix).
- **Laporkan Bukti**: setiap laporan penyelesaian task/PR wajib mencantumkan test apa yang gagal di fase **Red** dan hasil penuh perintah verifikasi di fase **Green**.

---

### 3. Arsitektur *Testable* (Rootless Testing)
Semua unit test dan integration test workspace harus bisa berjalan cepat di `cargo test` **tanpa membutuhkan `root` / `CAP_NET_ADMIN` / akses netlink kernel**:

- **`ironwall-shared`**: fungsi murni tanpa I/O jaringan/filesystem.
- **`ironwall-server`**:
  - Uji resolver 3 lapis (*Global → Group → Server*) secara deterministik.
  - Uji generator `minijinja` dengan *golden/snapshot tests* yang hasilnya konsisten dengan struktur [`nftables.conf`](./nftables.conf).
  - Uji endpoint Axum secara in-memory menggunakan `tower::ServiceExt` (`oneshot`) dan SQLite in-memory / temp file.
  - Abstraksikan provider Google OIDC di balik `trait` / mock endpoint lokal agar alur SSO dapat diuji 100% offline.
- **`ironwall-agent`**:
  - Abstraksikan seluruh batas OS & jaringan di balik `trait`, minimal:
    - `NftExecutor` (`check`, `apply`, `snapshot`, `apply_delta`, `list_set_json`) → implementasi nyata memanggil `/usr/sbin/nft` tanpa shell; implementasi test menggunakan fake/mock in-memory.
    - `ControlPlaneClient` (`fetch_manifest`, `fetch_bundle`, `confirm`, `send_telemetry`) → diuji dengan mock/in-memory server.
    - `LogCollector` (`read_kernel_events`) → diuji dengan fixture output `journalctl`.
  - Skenario *dead-man's switch rollback*, penolakan signature Ed25519 invalid, dan *anti-downgrade revision check* wajib diuji melalui test otomatis berbasis fake trait tersebut.

---

### 4. Invarian Keamanan (Non-Negotiable)
- **Zero Shell Execution**: panggil `/usr/sbin/nft` atau `journalctl` hanya dengan `Command::new(...)` dan argumen array; jangan pernah memanggil `sh -c`.
- **Validasi Input Ketat**: semua IP/CIDR (`ipnet::IpNet`), port (`1..=65535`), dan nama set wajib lolos validator sebelum disimpan atau dirender ke `nftables.conf`.
- **No `unwrap()`/`expect()` di Path Produksi** untuk input eksternal, parsing jaringan, I/O, atau kriptografi — gunakan `Result` dan error type yang jelas.
- **No OpenSSL**: gunakan `rustls` untuk TLS agar binary agent mudah dikompilasi statis (`musl`).
- **Signed & Monotonic Bundles**: `ironwall-agent` wajib memverifikasi signature Ed25519 dan menolak revisi `<= active_revision`.
