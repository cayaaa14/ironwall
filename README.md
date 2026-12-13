# Ironwall

Manajer firewall `nftables` multi-server berbasis Rust (Control Plane + Pull Agent) dengan baseline template `nftables.conf` satu file (`inet` family untuk IPv4 + IPv6) untuk Linux server.

> Roadmap implementasi aplikasi web & pull agent tersedia di [GitHub Issues](https://github.com/wardix/ironwall/issues/7).

## Isi Direktori

- `nftables.conf` — Baseline template utama ruleset `nftables` (`table inet filter`).
- `AGENTS.md` — Pedoman pengembangan & protokol wajib TDD (Red → Green → Refactor) untuk AI coding agent.

## Fitur Utama `nftables.conf`

- **Dual-stack (`inet`)**: Menangani IPv4 dan IPv6 dalam satu tabel.
- **Default Policy**: `policy drop` pada chain `input` dan `forward`; `policy accept` pada chain `output`.
- **Balasan Koneksi Keluar & Paket Invalid**: Menggunakan `ct state established,related accept` di `chain input` agar paket balasan koneksi keluar (seperti `curl`, `apt`, DNS) tetap diterima, serta `ct state invalid drop` untuk membuang paket invalid/rusak lebih awal.
- **Akses SSH & Port Knocking**: Mengizinkan koneksi SSH pada `SSH_PORT` (default `22`) dari `staff_ips`, `office_ips`, atau `bastion_ips` (beserta pasangan IPv6-nya). Untuk IP baru yang belum terdaftar, percobaan `ssh -p 2222` (`SSH_KNOCK_PORT`) akan di-reject pada 3 percobaan pertama dan pada percobaan ke-4 (jeda antar-percobaan maks. 30 detik) langsung **diterima (`accept`)** ke `sshd` di port `2222` serta membuka akses ke port `22` & `2222` selama 1 jam (`knock_allowed_ips` / `knock_allowed_ipv6`); IP lain ditolak dengan `reject with tcp reset`.
- **Monitoring (SNMP & Exporter)**: Mengizinkan port di `metrics_tcp_ports` dan `SNMP_PORT` (default UDP `161`) hanya dari IP/subnet di `monitoring_ips` / `monitoring_ipv6`.
- **Layanan Internal (`internal_tcp_ports` & `internal_client_ips` / `internal_client_ipv6`)**: Membatasi akses ke port layanan internal (seperti MySQL, PostgreSQL, Redis) hanya untuk IP di `internal_client_ips` / `internal_client_ipv6`, dan menolak IP lainnya (serta trafik TCP lain yang tidak diizinkan) dengan `reject with tcp reset`.
- **Port Trap / Auto-Ban (`trap_tcp_ports` & `banned_ips` / `banned_ipv6`)**: Jika ada IP yang mencoba terhubung ke port umpan di `trap_tcp_ports` (layanan yang tidak dijalankan), IP tersebut otomatis dimasukkan ke `banned_ips` / `banned_ipv6` selama **8 menit** (`timeout 8m`) dan seluruh koneksinya ditolak (`reject with tcp reset` untuk TCP, `drop` untuk lainnya). IP di `staff_ips`, `office_ips`, dan `bastion_ips` (beserta versi IPv6-nya) dikecualikan dari auto-ban agar tidak terblokir jika salah ketik port.
- **Audit Log Terbatas**: Keberhasilan port knocking (`nft-knock-ok: `), penolakan akses ke `@internal_tcp_ports` (`nft-internal-deny: `), dan pemblokiran port trap (`nft-trap-ban: `) dicatat ke kernel log dengan `limit rate 10/minute`.
- **Layanan Publik**: Menggunakan named `set` `public_tcp_ports` (default `{ 80, 443 }`) dan opsi `public_udp_ports`, sehingga bisa diubah secara dinamis tanpa reload penuh.
- **ICMP & ICMPv6**: Ping dibatasi (`10/second`), sedangkan pesan error penting dan *Neighbor Discovery* (IPv6) diizinkan agar konektivitas tetap normal.
- **Whitelist IP Staff (`staff_ips`) & Kantor (`office_ips`)**: Named `set` aktif untuk mengumpulkan IP/subnet staff dan kantor pusat/cabang (`flags interval`, mendukung IP tunggal maupun CIDR) dan dapat diubah saat runtime. Tersedia juga opsi `staff_ipv6` & `office_ipv6` untuk IPv6.

## Cara Penggunaan

### 1. Sesuaikan Konfigurasi di `nftables.conf`

Edit `SSH_PORT`, `SSH_KNOCK_PORT`, `SNMP_PORT`, atau isi `set public_tcp_ports` di `nftables.conf` sesuai kebutuhan server Anda:

```nft
define SSH_PORT = 22
define SSH_KNOCK_PORT = 2222
define SNMP_PORT = 161

set public_tcp_ports {
    type inet_service
    flags interval
    elements = { 80, 443 }
}
```

Untuk menambah/menghapus port atau IP staff saat runtime tanpa reload seluruh ruleset:

```bash
sudo nft add element inet filter public_tcp_ports { 8080 }
sudo nft delete element inet filter public_tcp_ports { 80 }

sudo nft add element inet filter staff_ips { 203.0.113.10 }
sudo nft delete element inet filter staff_ips { 203.0.113.10 }

sudo nft add element inet filter office_ips { 198.51.100.0/24 }
sudo nft delete element inet filter office_ips { 198.51.100.0/24 }

sudo nft add element inet filter bastion_ips { 203.0.113.50 }
sudo nft delete element inet filter bastion_ips { 203.0.113.50 }

sudo nft add element inet filter metrics_tcp_ports { 9100 }
sudo nft delete element inet filter metrics_tcp_ports { 9100 }

sudo nft add element inet filter monitoring_ips { 10.10.20.5 }
sudo nft delete element inet filter monitoring_ips { 10.10.20.5 }

sudo nft add element inet filter internal_tcp_ports { 3306, 5432, 6379 }
sudo nft add element inet filter internal_client_ips { 10.10.1.5 }

sudo nft add element inet filter trap_tcp_ports { 23, 445, 3389 }
```

### 2. Validasi Sintaks (Dry-Run)

```bash
sudo nft -c -f nftables.conf
```

### 3. Terapkan Ruleset

```bash
# Backup ruleset aktif terlebih dahulu (opsional, disarankan jika mengedit via SSH)
{ echo "flush ruleset"; sudo nft list ruleset; } > /tmp/nftables-backup.nft

# Terapkan konfigurasi
sudo nft -f nftables.conf
```

### 4. Konfigurasi `sshd` Pendamping (untuk Port Knocking)

Agar percobaan ke-4 pada port `2222` langsung tersambung ke SSH, pastikan `sshd` listen di port `22` dan `2222` (misalnya melalui drop-in `/etc/ssh/sshd_config.d/99-ports.conf`):

```ini
Port 22
Port 2222
```

Validasi lalu reload `sshd`:

```bash
sudo sshd -t && sudo systemctl reload ssh
```

### 5. Pasang Permanen ke Sistem

```bash
sudo install -m 644 nftables.conf /etc/nftables.conf
sudo systemctl enable --now nftables
```

### 6. Memantau Log & Set Dinamis

```bash
# Melihat log port knocking dan auto-ban
sudo journalctl -k | grep "nft-"

# Melihat IP yang sedang di-ban atau lolos port knocking
sudo nft list set inet filter banned_ips
sudo nft list set inet filter knock_allowed_ips
```
