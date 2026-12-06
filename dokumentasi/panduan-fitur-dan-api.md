# Panduan Fitur & Referensi Lengkap REST API VPNaaS (v2.0)

Dokumen ini merangkum penjelasan singkat setiap modul/tab pada **VPNaaS (IPsec/IKEv2 — preset kriptografi NIST/FIPS; cek status kepatuhan runtime di `GET /api/fips-status`)** beserta daftar lengkap endpoint REST API, query parameter, contoh request body JSON, dan penjelasan ringkas untuk integrasi Customer Portal maupun pengujian.

---

## Konvensi Umum API

- **Base URL**: `http://<GATEWAY_IP>:8000` *(batasi akses port `8000` melalui Cloud Security Group khusus IP Customer Portal / server manajemen)*
- **Autentikasi** *(pilih salah satu header)*:
  - `X-API-Key: <API_KEY>` *(admin key dari `/etc/vpnaas/api.key`)*
  - `Authorization: Bearer <TOKEN>` *(opsional jika memakai scoped token RBAC: `readonly` / `operator` / `admin`)*
- **Format Body**: `Content-Type: application/json`
- **Keamanan Response**: field rahasia (`password`, `psk`, `private_key_pem`) tidak pernah dikembalikan pada endpoint list/detail; seluruh endpoint download profil/config mengirim header `Cache-Control: no-store`.
- **Kode Status Umum**: `200 OK`, `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `409 Conflict` *(duplikat nama atau masih direferensikan resource lain)*, `422 Unprocessable Entity` *(validasi gagal)*, `502/503` *(gateway/strongSwan error)*.

---

## 1. Site-to-Site (S2S)

**Apa itu Site-to-Site (S2S)?**  
Koneksi VPN terenkripsi (**IPsec/IKEv2**) yang menghubungkan jaringan LAN antar lokasi (kantor cabang, data center, atau cloud VPC) melalui VPNaaS Gateway Hub. Penambahan dilakukan secara bertahap (**Site-A → Site-N**). Secara default antar-site bersifat **terisolasi (default-deny)** dan hanya saling terhubung dua arah jika dipasangkan melalui `peer_sites` atau diizinkan lewat Firewall Rules. Mendukung autentikasi **PSK** maupun **X.509 Certificate (`pubkey`)**, perangkat di belakang NAT (`%any`, UDP 4500), serta **Zero-Touch IKEv2 Narrowing** untuk strongSwan.

### Daftar Endpoint S2S

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/sites` | `readonly` | Ambil daftar seluruh site S2S beserta status runtime (`online`, `status`, `last_connected_at`, `remote_host`, `bytes_in`, `bytes_out`, `effective_subnets`, `hub_local_ts`, `peer_site_details`). |
| `GET` | `/api/sites/{id}` | `readonly` | Ambil detail 1 site S2S beserta telemetri & daftar peer-nya. |
| `POST` | `/api/sites` | `operator` | Tambah site S2S baru. Jika `peer_sites` diisi, Hub otomatis menyinkronkan peering dua arah ke site pasangan dan memicu renegosiasi tunnel. |
| `PUT` | `/api/sites/{id}` | `operator` | Edit konfigurasi site (subnet, PSK/sertifikat, `peer_sites`, `allow_vpc`, `nat`, `encap`, crypto proposals, `enabled`). |
| `DELETE` | `/api/sites/{id}` | `operator` | Hapus site S2S & putus tunnel-nya. Ditolak `409` jika masih dipakai oleh User C2S, C2S Group, Static Route, atau Firewall Rule. |
| `GET` | `/api/sites/{id}/config` | `operator` | Unduh konfigurasi perangkat sisi site. Query: `vendor` (`generic` \| `swanctl` \| `script` \| `mikrotik` \| `fortigate` \| `cisco`, default `swanctl`) dan `dynamic_ts` (`true` \| `false`, default `true`). |
| `POST` | `/api/sites/{id}/connect` | `operator` | Memicu inisiasi tunnel dari Hub ke site *(hanya untuk site ber-IP publik statis; ditolak jika `address: "%any"` / di belakang NAT)*. |
| `POST` | `/api/sites/{id}/disconnect` | `operator` | Putus (terminate) sesi tunnel IPsec/IKEv2 aktif milik site ini. |

### Contoh Request Body

**Tambah Site Pertama — PSK (`POST /api/sites`)**
```json
{
  "name": "site-jakarta",
  "address": "%any",
  "ike_id": "site-jakarta@vpnaas",
  "auth_method": "psk",
  "psk": "JktSecretKey2026!Strong",
  "subnets": "192.168.10.0/24,192.168.11.0/24",
  "allow_vpc": true,
  "nat": true,
  "encap": true,
  "dpd_delay": 30,
  "ike_proposals": "aes256-sha256-modp2048,aes128-sha256-modp2048",
  "esp_proposals": "aes256-sha256,aes128-sha256",
  "peer_sites": [],
  "description": "Cabang Jakarta",
  "enabled": true
}
```
> *Catatan: `address`, `ike_id`, `psk` (jika `auth_method: "psk"`), `dpd_delay`, `ike_proposals`, `esp_proposals`, `description` bersifat opsional (otomatis diisi default / generate PSK aman oleh backend). `subnets` boleh berupa string dipisah koma atau array CIDR (maks. 16).*

**Tambah Site Kedua dengan Peering & Sertifikat X.509 (`POST /api/sites`)**
```json
{
  "name": "site-surabaya",
  "address": "203.0.113.50",
  "auth_method": "pubkey",
  "cert_id": 2,
  "subnets": ["192.168.20.0/24"],
  "allow_vpc": true,
  "nat": true,
  "encap": true,
  "peer_sites": [1],
  "enabled": true
}
```

**Edit Peering / Status Site (`PUT /api/sites/1`)**
```json
{
  "peer_sites": [2, 3],
  "allow_vpc": true,
  "enabled": true
}
```

*(Catatan kompatibilitas: endpoint legacy `/api/connections` beserta `/initiate`, `/terminate`, `/sites/{a|b}/config|connect|disconnect` tetap tersedia di backend namun untuk deployment baru direkomendasikan memakai `/api/sites`.)*

---

## 2. Client-to-Site (C2S)

**Apa itu Client-to-Site (C2S)?**  
Akses remote VPN bagi pengguna/perangkat individual (Windows, macOS, iOS, Linux, Android) menuju gateway VPNaaS via **IPsec/IKEv2 (FIPS)**. Mendukung autentikasi **EAP-MSCHAPv2** (username & password), **X.509 Mutual Certificate (`pubkey`)**, dan **EAP-TLS**. Mode trafik default adalah **Split Tunnel (`split`)** agar trafik internet client tetap lewat koneksi lokal, sedangkan akses ke jaringan internal diatur fleksibel ke **VPC/LAN server (`allow_vpc`)**, **Site S2S tertentu (`allowed_sites`)**, **Semua Site S2S (`allow_all_sites`)**, **C2S Groups (`groups`)**, dan/atau **CIDR kustom (`allowed_cidrs`)**.

### Daftar Endpoint C2S

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/users` | `readonly` | Ambil daftar seluruh akun C2S beserta `effective_cidrs`, `effective_site_ids`, `access_summary`, status online, `last_connected_at`, jumlah sesi, Virtual IP, dan detail tiap sesi IKE aktif. |
| `GET` | `/api/users/{id}` | `readonly` | Ambil detail 1 akun C2S beserta izin efektif & sesi aktifnya. |
| `POST` | `/api/users` | `operator` | Buat akun C2S baru. Backend otomatis mengalokasikan Virtual IP permanen dari VIP Pool (beserta extra VIP sesuai `max_sessions` 1–3). |
| `PUT` | `/api/users/{id}` | `operator` | Edit akun C2S (tujuan akses, group, mode trafik, `max_sessions`, status `enabled`, atau **Reset Password**). Sesi aktif akun akan diputus agar konfigurasi baru langsung berlaku. |
| `DELETE` | `/api/users/{id}` | `operator` | Hapus akun C2S & putus seluruh sesi aktifnya. Ditolak `409` jika masih direferensikan oleh Firewall Rule. |
| `GET` | `/api/users/{id}/profile` | `operator` | Unduh file konfigurasi/profil client. Query: `format` (`json` \| `manual` \| `windows` \| `mobileconfig` \| `sswan`, default `json`), `p12_passphrase` (opsional, untuk embed `.p12` di `mobileconfig`/`sswan`). |
| `POST` | `/api/users/{id}/disconnect` | `operator` | Putus seluruh sesi VPN aktif milik akun ini. |
| `POST` | `/api/users/{id}/sessions/{ike_id}/disconnect` | `operator` | Putus 1 sesi perangkat spesifik berdasarkan `ike_id` tanpa memutus perangkat lain yang sedang terhubung dengan akun ini. |

### Contoh Request Body

**Buat Akun C2S — EAP-MSCHAPv2 (`POST /api/users`)**
```json
{
  "username": "budi.ops",
  "password": "BudiStrong#2026",
  "auth_method": "eap-mschapv2",
  "allow_vpc": true,
  "allow_all_sites": false,
  "allowed_sites": [1, 2],
  "groups": [1],
  "allowed_cidrs": ["10.50.0.0/24"],
  "traffic_mode": "split",
  "max_sessions": 3,
  "enabled": true
}
```

**Buat Akun C2S — Sertifikat X.509 / EAP-TLS tanpa Password (`POST /api/users`)**
```json
{
  "username": "alice.cert",
  "auth_method": "pubkey",
  "cert_id": 1,
  "allow_vpc": true,
  "allow_all_sites": true,
  "traffic_mode": "split",
  "max_sessions": 2,
  "enabled": true
}
```
> *Catatan: untuk `auth_method: "eap-tls"` gunakan format body yang sama dengan `auth_method: "eap-tls"` dan `cert_id` bertipe `user`.*

**Edit Akses Akun (`PUT /api/users/1`)**
```json
{
  "allow_vpc": true,
  "allow_all_sites": false,
  "allowed_sites": [1],
  "traffic_mode": "full",
  "max_sessions": 2,
  "enabled": true
}
```

**Reset Password Akun (`PUT /api/users/1`)**
```json
{
  "password": "NewPassword#2026"
}
```

---

## 3. C2S Groups

**Apa itu C2S Groups?**  
Template pengelompokan izin jaringan untuk akun Client-to-Site (mis. `devops`, `finance`, `support`). Admin cukup menetapkan daftar `allowed_cidrs` dan `allowed_sites` satu kali di tingkat group, lalu memasukkan banyak user ke group tersebut. Saat izin group diubah, seluruh user anggota otomatis mewarisi izin terbaru dan dapat dipakai langsung sebagai `source_type: "group"` di Firewall Rules.

### Daftar Endpoint C2S Groups

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/groups` | `readonly` | Ambil daftar seluruh C2S Groups. |
| `GET` | `/api/groups/{id}` | `readonly` | Ambil detail 1 C2S Group. |
| `POST` | `/api/groups` | `operator` | Buat C2S Group baru. |
| `PUT` | `/api/groups/{id}` | `operator` | Edit nama, deskripsi, `allowed_cidrs`, `allowed_sites`, atau status `enabled` group (otomatis memutus/menyegarkan sesi anggota & memperbarui `local_ts` site terkait). |
| `DELETE` | `/api/groups/{id}` | `operator` | Hapus C2S Group. Ditolak `409` jika masih digunakan oleh akun C2S atau Firewall Rule. |

### Contoh Request Body

**Buat C2S Group (`POST /api/groups`)**
```json
{
  "name": "devops",
  "description": "Tim infrastruktur dan operasional",
  "allowed_cidrs": ["10.10.7.0/24", "10.20.0.0/24"],
  "allowed_sites": [1, 2],
  "enabled": true
}
```

**Edit C2S Group (`PUT /api/groups/1`)**
```json
{
  "description": "Tim DevOps produksi",
  "allowed_cidrs": ["10.10.7.0/24"],
  "allowed_sites": [1],
  "enabled": true
}
```

---

## 4. Static Routing

**Apa itu Static Routing?**  
Pengelolaan tabel routing statis milik VPNaaS di kernel Linux dengan protokol terisolasi **`proto 188`** sehingga tidak mengganggu route bawaan OS, DHCP, maupun OpenStack. Mendukung dua jenis route:
1. **Route Lokal Linux** (`gateway` dan/atau `interface`): menjangkau subnet internal di belakang router LAN/VPC; otomatis termasuk dalam cakupan `allow_vpc` dan aturan SNAT/masquerade.
2. **Route di Belakang Site S2S** (`site_id`): menambahkan subnet tambahan di belakang sebuah site S2S; otomatis masuk ke `remote_ts` strongSwan, peering antar-site, firewall, dan akses C2S.

### Daftar Endpoint Static Routing

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/routes` | `readonly` | Ambil daftar seluruh static route tersimpan di database. |
| `GET` | `/api/routes/live` | `readonly` | Ambil daftar static route beserta status sinkronisasi kernel (`applied`, `missing`, `ipsec-managed`, `disabled`, `unknown`) + snapshot tabel route kernel aktif (`kernel_routes`). |
| `GET` | `/api/routes/{id}` | `readonly` | Ambil detail 1 static route. |
| `POST` | `/api/routes` | `operator` | Tambah static route baru *(minimal satu dari `gateway`, `interface`, atau `site_id` wajib diisi; menolak `/0` dan overlap dengan VIP Pool atau site lain)*. |
| `PUT` | `/api/routes/{id}` | `operator` | Edit destination CIDR, gateway, interface, `site_id`, metric, deskripsi, atau `enabled`. |
| `DELETE` | `/api/routes/{id}` | `operator` | Hapus static route dari database, kernel (`proto 188`), dan/atau XFRM site terkait. |

### Contoh Request Body

**Tambah Static Route Lokal via Next-Hop Gateway (`POST /api/routes`)**
```json
{
  "name": "to-internal-db",
  "destination_cidr": "10.120.0.0/24",
  "gateway": "10.10.7.1",
  "interface": "ens8",
  "metric": 100,
  "description": "Subnet database internal di balik router LAN",
  "enabled": true
}
```

**Tambah Static Route di Belakang Site S2S (`POST /api/routes`)**
```json
{
  "name": "route-jkt-db",
  "destination_cidr": "10.99.10.0/24",
  "site_id": 1,
  "metric": 100,
  "description": "Subnet tambahan di belakang Site Jakarta",
  "enabled": true
}
```

**Edit Static Route (`PUT /api/routes/1`)**
```json
{
  "gateway": "10.10.7.254",
  "metric": 50,
  "enabled": true
}
```

---

## 5. Firewall Rules

**Apa itu Firewall Rules?**  
Kontrol akses jaringan granular (**ALLOW** / **DENY**) yang diterapkan langsung ke **`nftables` (`table inet vpnaas`)**. Kebijakan bawaan bersifat **default-deny**, mendukung urutan prioritas (`priority` `1..10000`, angka kecil dievaluasi lebih dulu), filter protokol (`all`, `tcp`, `udp`, `icmp`), dan port/range (`ports`, khusus `tcp`/`udp`). Rule **DENY** dievaluasi sebelum izin `peer_sites`, `allow_vpc`, maupun `allowed_cidrs`, sehingga efektif untuk memblokir port sensitif (mis. SSH `22`, database `3306`/`5432`) secara selektif.

### Daftar Endpoint Firewall Rules

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/policies` | `readonly` | Ambil daftar seluruh firewall rules. |
| `GET` | `/api/policies/{id}` | `readonly` | Ambil detail 1 firewall rule. |
| `POST` | `/api/policies` | `operator` | Buat firewall rule baru (`allow` atau `deny`) dan langsung terapkan ke `nftables`. |
| `PUT` | `/api/policies/{id}` | `operator` | Edit firewall rule dan langsung perbarui `nftables`. |
| `DELETE` | `/api/policies/{id}` | `operator` | Hapus firewall rule dan langsung perbarui `nftables`. |

### Opsi Tipe Source & Destination
- `source_type`: `cidr` *(wajib `source_cidr`)* \| `site` *(wajib `source_ref` = Site ID)* \| `user` *(wajib `source_ref` = User ID)* \| `group` *(wajib `source_ref` = Group ID)*
- `destination_type`: `cidr` *(wajib `destination_cidr`)* \| `site` *(wajib `destination_ref` = Site ID)* \| `vpc` *(otomatis mengarah ke seluruh VPC/LAN + local static routes)*

### Contoh Request Body

**Blokir Port SSH Antar-Site — DENY (`POST /api/policies`)**
```json
{
  "name": "deny-sby-to-jkt-ssh",
  "action": "deny",
  "priority": 10,
  "source_type": "site",
  "source_ref": 2,
  "destination_type": "site",
  "destination_ref": 1,
  "protocol": "tcp",
  "ports": "22",
  "description": "Blokir SSH dari Site Surabaya ke Site Jakarta",
  "enabled": true
}
```

**Izinkan Grup C2S ke VPC Port HTTPS — ALLOW (`POST /api/policies`)**
```json
{
  "name": "allow-devops-vpc-https",
  "action": "allow",
  "priority": 100,
  "source_type": "group",
  "source_ref": 1,
  "destination_type": "vpc",
  "protocol": "tcp",
  "ports": "80,443,8000-8080",
  "enabled": true
}
```

**Rule Berbasis CIDR Manual (`POST /api/policies`)**
```json
{
  "name": "allow-branch-to-app",
  "action": "allow",
  "priority": 100,
  "source_type": "cidr",
  "source_cidr": "192.168.10.0/24",
  "destination_type": "cidr",
  "destination_cidr": "10.10.7.50/32",
  "protocol": "tcp",
  "ports": "443",
  "enabled": true
}
```

**Edit Firewall Rule (`PUT /api/policies/1`)**
```json
{
  "ports": "22,3389",
  "priority": 5,
  "enabled": true
}
```

---

## 6. PKI & Sertifikat X.509

**Apa itu PKI & Sertifikat X.509?**  
Certificate Authority (CA) internal pada gateway VPNaaS untuk mengelola kepercayaan kriptografi IKEv2:
- **Root CA** (RSA 3072) dan **Server Certificate IKEv2** (bisa dirotasi kapan saja di bawah CA yang sama).
- Penerbitan **Client Certificate (`user`)** & **Site Certificate (`site`)** dengan masa berlaku custom (`1–3650` hari) atau **No Expiration** (standar RFC 5280 `9999-12-31T23:59:59Z`).
- Unduh file sertifikat dalam format **`.crt`**, **`.key`**, **Cert + Key Bundle (`.p12` / PKCS#12)** untuk Windows/macOS/Android/MikroTik/FortiGate, maupun JSON PEM bundle untuk integrasi API.
- **Revoke** sertifikat yang langsung memperbarui **CRL (`ca.crl`)**, memuat ulang strongSwan, dan memutus sesi aktif terkait.

### Daftar Endpoint PKI & Sertifikat X.509

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/pki/ca` | `readonly` | Ambil informasi & status Root CA (subject, `not_after`, `days_remaining`, SHA-256 fingerprint). |
| `GET` | `/api/pki/ca/cert` | `readonly` | Unduh sertifikat Root CA. Query: `format` (`pem` \| `crt`, default `pem`). |
| `GET` | `/api/pki/crl` | `readonly` | Unduh file Certificate Revocation List (`vpnaas-ca.crl`). |
| `GET` | `/api/pki/server` | `readonly` | Ambil informasi sertifikat server IKEv2 aktif (subject, `san_ips`, `san_dns`, `not_after`, `days_remaining`). |
| `POST` | `/api/pki/server/rotate` | `admin` | Rotasi sertifikat server IKEv2 (ditandatangani Root CA yang sama) lalu reload kredensial strongSwan. |
| `GET` | `/api/pki/certs` | `readonly` | Ambil daftar seluruh sertifikat client/site yang pernah diterbitkan beserta `days_remaining` dan `expired` yang dihitung real-time. |
| `GET` | `/api/pki/certs/{id}` | `readonly` | Ambil detail metadata 1 sertifikat *(tanpa private key)*. |
| `POST` | `/api/pki/certs` | `operator` | Terbitkan sertifikat X.509 baru untuk `user` atau `site`. |
| `GET` | `/api/pki/certs/{id}/bundle` | `operator` | Unduh file sertifikat/kunci. Query: `format` (`crt` \| `key` \| `p12` \| `pem`, default `pem`), `passphrase` (opsional, untuk proteksi password `.p12`). |
| `POST` | `/api/pki/certs/{id}/revoke` | `operator` | Cabut (revoke) sertifikat, perbarui CRL (`ca.crl`), reload strongSwan, dan putus sesi aktif user/site yang memakai sertifikat tersebut. |

### Contoh Request Body

**Terbitkan Sertifikat dengan Masa Berlaku Hari (`POST /api/pki/certs`)**
```json
{
  "name": "alice-laptop",
  "san": "alice@corp.id",
  "target_type": "user",
  "validity_days": 365,
  "no_expiration": false
}
```

**Terbitkan Sertifikat Site — No Expiration (`POST /api/pki/certs`)**
```json
{
  "name": "site-surabaya-cert",
  "san": "site-surabaya@vpnaas",
  "target_type": "site",
  "no_expiration": true
}
```
> *Catatan: `san` opsional (otomatis `<name>@vpnaas`). Jika `no_expiration: true` (atau `validity_days: 0`), `validity_days` diabaikan dan sertifikat diterbitkan tanpa masa kedaluwarsa (`9999-12-31T23:59:59Z`).*

**Rotasi Sertifikat Server IKEv2 (`POST /api/pki/server/rotate`)**
```json
{
  "extra_sans": ["vpn.company.id"],
  "validity_days": 825
}
```
> *Body boleh kosong `{}` untuk mempertahankan public IP gateway saat ini dan masa berlaku default `825` hari (`30..1095`).*

---

## 7. Fitur Tambahan: Status, Diagnostics & Dashboard

**Apa itu Status & Diagnostics?**  
Modul pemantauan dan troubleshooting langsung ke mesin gateway VPNaaS: mengecek kesiapan layanan (**Readiness Probe**), membaca metadata gateway & ringkasan Dashboard, memantau statistik tunnel live, menguji simulasi jalur paket (firewall policy + tunnel + routing + ping), serta melihat log layanan (`strongswan`, `api`, `reconcile`, `offload`) yang otomatis teredaksi dari password/PSK/token.

### Daftar Endpoint Status, Diagnostics & Dashboard

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/health` | `readonly` | Liveness check cepat (`{"status": "ok"}`). |
| `GET` | `/api/ready` | `readonly` | Deep readiness check untuk provisioning (memeriksa SQLite, strongSwan/VICI, `nftables`, dan PKI; mengembalikan HTTP `200 READY` atau `503 DEGRADED`). |
| `GET` | `/api/gateway` | `readonly` | Metadata gateway lengkap: versi API, `fips_profile`, `public_ip`, `bind_ip`, `public_if`, `lan_cidr`, `vpc_cidrs`, `pool_cidr`, `default_traffic_mode`, jumlah resource, `capabilities`, info PKI. |
| `GET` | `/api/overview` | `readonly` | Ringkasan jumlah seluruh resource & status VPN untuk halaman **Dashboard**. |
| `GET` | `/api/status` | `readonly` | Status runtime mentah strongSwan (`swanctl --list-sas`, connections, pools) + diagnostik routing `network`. |
| `GET` | `/api/monitoring/tunnels` | `readonly` | Ringkasan telemetri seluruh tunnel (jumlah sesi C2S aktif, site S2S online/offline, total `bytes_in` & `bytes_out`). |
| `POST` | `/api/diagnostics/check` | `operator` | Uji kesiapan jalur konektivitas ke IP/CIDR target dari sumber User C2S atau Site S2S (mengevaluasi policy ALLOW/DENY, status tunnel, route kernel, dan opsional ICMP ping). |
| `GET` | `/api/logs` | `readonly` | Baca log layanan dengan redaksi kredensial otomatis (`[REDACTED]`). Query: `source` (`strongswan` \| `api` \| `reconcile` \| `offload`, default `strongswan`), `lines` (`1..500`, default `100`). |
| `GET` | `/api/openapi.json` | `readonly` | Ambil skema OpenAPI 3.x lengkap secara terautentikasi. |

### Contoh Request Body

**Cek Jalur dari User C2S ke IP di Site S2S (`POST /api/diagnostics/check`)**
```json
{
  "target": "192.168.10.50",
  "source_user_id": 1,
  "protocol": "tcp",
  "port": 443,
  "ping": false
}
```

**Cek Jalur Antar-Site S2S + Uji Ping (`POST /api/diagnostics/check`)**
```json
{
  "target": "192.168.10.10",
  "source_site_id": 2,
  "protocol": "tcp",
  "port": 22,
  "ping": true
}
```
> *Catatan: `source_user_id`, `source_site_id`, `protocol` (default `"all"`), `port` (`1..65535`, opsional), dan `ping` (default `false`) semuanya opsional; cukup kirim `{"target": "192.168.10.50"}` untuk cek route & tunnel secara umum.*

---

## 8. Fitur Tambahan: Audit Log

**Apa itu Audit Log?**  
Catatan riwayat seluruh aktivitas perubahan control-plane pada gateway VPNaaS (`create`, `update`, `delete`, `issue`, `revoke`, `rotate`, `disconnect`, `disconnect_session`, `session_limit`). Hanya menyimpan metadata (`id`, `timestamp`, `action`, `resource`, `resource_id`) sehingga aman untuk keperluan audit keamanan tanpa pernah mencatat rahasia/password.

### Daftar Endpoint Audit Log

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/audit` | `readonly` | Ambil daftar audit log terbaru (urut DESC). Query opsional: `resource` (`sites`, `users`, `groups`, `routes`, `policies`, `certs`, `pki_server`, `tokens`, `connections`), `action` (`create`, `update`, `delete`, `issue`, `revoke`, `rotate`, `disconnect`, dll.), `limit` (`1..500`, default `500`), `offset` (`>= 0`, default `0`). |

### Contoh Pemanggilan & Response

**Request:**
```http
GET /api/audit?resource=sites&limit=20&offset=0
X-API-Key: <API_KEY>
```

**Contoh Response (`200 OK`):**
```json
[
  {
    "id": 42,
    "timestamp": "2026-11-26 20:35:10",
    "action": "create",
    "resource": "sites",
    "resource_id": 2
  },
  {
    "id": 41,
    "timestamp": "2026-11-26 20:33:04",
    "action": "issue",
    "resource": "certs",
    "resource_id": 1
  }
]
```

---

## Lampiran: Token RBAC Opsional (Jika Dibutuhkan)

Secara default Customer Portal cukup mengakses seluruh endpoint di atas langsung memakai `X-API-Key` dari `/etc/vpnaas/api.key` (dibatasi Security Group). Namun bila dibutuhkan pemisahan hak akses token (`readonly` / `operator` / `admin`) melalui header `Authorization: Bearer <TOKEN>`, backend tetap menyediakan 3 endpoint berikut *(khusus `admin`)*:

| Method | Endpoint | Role | Penjelasan |
|---|---|---|---|
| `GET` | `/api/tokens` | `admin` | List metadata seluruh scoped token (plaintext token tidak pernah disimpan/ditampilkan). |
| `POST` | `/api/tokens` | `admin` | Buat Bearer Token baru (plaintext hanya dikembalikan satu kali saat dibuat). |
| `DELETE` | `/api/tokens/{id}` | `admin` | Cabut (revoke) Bearer Token secara instan. |

**Contoh Request Body (`POST /api/tokens`):**
```json
{
  "name": "customer-portal-prod",
  "role": "operator",
  "expires_days": 365
}
```
> *`expires_days` bersifat opsional (`1..3650`; kosongkan untuk token tanpa masa kedaluwarsa).*
