# Security Hardening & FIPS 140-3 Roadmap (Catatan Deferred)

Dokumen ini mencatat seluruh item **Paket E (Platform/OS FIPS 140-3)** serta opsi ketat **Paket D** yang sengaja ditangguhkan sementara selama fase development / compat, beserta langkah aktivasi saat siap menuju sertifikasi produksi.

---

## 1. Ringkasan Kebijakan Aktif Saat Ini (Paket A–D Disetujui)

| Area | Status Saat Ini | Variabel / Mekanisme |
|---|---|---|
| **D1 (Credentials Vault)** | Opsi **A** — Vault di UI tetap aktif (diaudit `view_vault`), `GET /api/users/{id}/profile` **tidak** menyertakan `password` secara default (`?include_password=true` khusus role `admin`). | `GET/POST /api/users/{id}/profile` |
| **D2 (PKI & PKCS#12)** | Hybrid kompatibel — server-side issuance tetap tersedia + dukungan **CSR upload** (`POST /api/pki/certs/sign-csr`, private key tetap di perangkat client). Unduhan `.p12` wajib passphrase minimal 8 karakter (12 di FIPS mode) via header `X-P12-Passphrase` atau body `POST` (tidak pernah di URL query string). | `POST /api/pki/certs/sign-csr`, `POST /api/pki/certs/{id}/bundle` |
| **D3 (Backup Export/Import)** | Tetap tersedia via Admin HTTP API & CLI dengan validasi semantik penuh (SQLite `SAVEPOINT` + `store.validate()` + render/nft check), default `restore_tokens=false` di API, audit log, dan enkripsi opsional AES-256-GCM + PBKDF2-HMAC-SHA256 (`X-Backup-Passphrase` / `--passphrase`). | `GET /api/backup/export`, `POST /api/backup/import` |
| **D4 (Cert Key Size & Lifetime)** | Leaf cert & CA default **RSA-3072** (dengan `SubjectKeyIdentifier` & CRL `CRLNumber`). `validity_days: 0` ditolak (`422`); opsi eksplisit `no_expiration: true` tetap didukung di mode default (diblokir otomatis saat `VPNAAS_FIPS_MODE=1`). | `POST /api/pki/certs`, `VPNAAS_FIPS_MODE` |
| **D5 (Crypto & FIPS Toggle)** | Default `VPNAAS_FIPS_MODE=0` & `VPNAAS_CRYPTO_PROFILE=compat` agar tunnel eksisting (Proxmox, MikroTik, Windows) tetap berjalan mulus sambil mendukung suite modern (`AES-GCM`, `ECP256/384`, `DH15/16`). `GET /api/fips-status` melaporkan status kepatuhan 5-layer secara jujur. | `VPNAAS_FIPS_MODE=0\|1`, `VPNAAS_CRYPTO_PROFILE=compat\|fips\|cnsa`, `GET /api/fips-status` |
| **D6 (Network Bind & TLS)** | Bind HTTP saat ini (`0.0.0.0:8000` API, `0.0.0.0:8080` UI) dipertahankan karena segmentasi akses diatur oleh OpenStack Security Group. | `LISTEN_ADDR`, `COOKIE_SECURE=0\|1` |

---

## 2. Catatan Deferred — Opsi Ketat Paket D (Aktifkan Menjelang Production Hardening)

Item-item berikut sengaja **belum** dipaksakan agar proses development & uji kompatibilitas lintas perangkat tidak terhambat:

1. **D1-B — Hapus Credentials Vault & Enkripsi/Hash Password C2S At-Rest**:
   - Menghapus endpoint `/akun/{id}/vault` dan `?include_password=true`; mengganti alur lupa password menjadi **Reset Password** sekali tampil (*show-once*), dan bila seluruh klien telah bermigrasi ke X.509/EAP-TLS, menonaktifkan penyimpanan password plaintext di SQLite.
2. **D2-B — CSR-Only PKI (Zero Server-Side Private Key Generation)**:
   - Menutup penerbitan private key di gateway (`POST /api/pki/certs`) sehingga seluruh sertifikat client/site hanya diterbitkan melalui `POST /api/pki/certs/sign-csr` (gateway tidak pernah melihat atau menyimpan private key leaf di SQLite).
3. **D3-A — Backup/Restore PKI Khusus CLI Offline**:
   - Menonaktifkan ekspor `ca_key_pem` / `server_key_pem` melalui HTTP API (`include_pki=false` dipaksa di HTTP) dan mewajibkan ekspor/impor PKI penuh hanya melalui CLI root lokal dengan enkripsi wajib (`--passphrase`).
4. **D4-B — Larang `no_expiration: true` Secara Permanen**:
   - Memaksa masa berlaku maksimal (mis. 398 hari untuk leaf cert, 365–825 hari untuk server cert) tanpa pengecualian `9999-12-31` — otomatis aktif bila `VPNAAS_FIPS_MODE=1`.
5. **D5-B — Wajibkan `VPNAAS_FIPS_MODE=1` & `VPNAAS_CRYPTO_PROFILE=fips` (atau `cnsa`)**:
   - Memblokir pembuatan/penggunaan akun `eap-mschapv2` (MD4/DES), mewajibkan PFS (`modp2048+` / `ecp256+`) pada seluruh ESP proposal, dan mewajibkan otentikasi berbasis sertifikat (X.509 / EAP-TLS) untuk seluruh klien C2S.
6. **D6-Strict — Loopback Bind + Reverse Proxy TLS (HTTPS) + Multi-Admin UI RBAC**:
   - Mengubah bind backend API ke `127.0.0.1:8000` (atau mTLS internal), memasang reverse proxy TLS (Nginx/Caddy/HAProxy) dengan TLS 1.3 + `COOKIE_SECURE=1` + `Strict-Transport-Security` di depan UI, serta menambahkan multi-user admin & pemisahan RBAC di level UI Console (bukan satu admin tunggal).

---

## 3. Catatan Deferred — Paket E (Kepatuhan Platform FIPS 140-3 Menyeluruh)

Klaim **FIPS 140-3 Validated** tidak dapat dicapai hanya dari kode aplikasi Python/Go. Ketika target deployment memerlukan kepatuhan FIPS 140-3 penuh (`GET /api/fips-status` → `fips_compliant: true`), 5 lapis platform berikut harus diaktifkan:

| # | Lapisan | Kondisi Non-FIPS Saat Ini | Target FIPS 140-3 Validated |
|---|---|---|---|
| **E1** | **OS & Linux Kernel** | Debian 13 (trixie) standar (`/proc/sys/crypto/fips_enabled = 0`) | **Ubuntu Pro FIPS** (`pro enable fips-updates`) atau **RHEL 9 / Rocky 9** (`fips-mode-setup --enable`) sehingga `/proc/sys/crypto/fips_enabled == 1` dan seluruh algoritma XFRM kernel memakai modul kernel tervalidasi CMVP. |
| **E2** | **OpenSSL 3.x FIPS Provider** | Provider `default` saja | Aktifkan `fips = fips_sect` dengan default property `fips=yes` di `/etc/ssl/openssl.cnf` (`fips-updates` / RHEL FIPS) sehingga `openssl list -providers` menampilkan `fips` aktif dan `openssl dgst -md5` ditolak. |
| **E3** | **strongSwan Crypto Plugins** | Plugin built-in non-tervalidasi ikut dimuat (`aes`, `sha2`, `md4`, `des`, `gmp`, `curve25519`, `chapoly`, `random`) | Konfigurasi `/etc/strongswan.d/charon.conf` dengan `load_modular = no` dan daftar eksplisit `load = nonce x509 revocation constraints pubkey pkcs1 pkcs7 pkcs8 pkcs12 pem openssl kernel-netlink socket-default vici updown eap-identity eap-tls` (RNG & seluruh kriptografi disediakan plugin `openssl`; tanpa plugin kripto built-in non-OpenSSL seperti `aes`, `sha2`, `md4`, `md5`, `des`, `gmp`, `hmac`, `gcm`, `random`, `eap-mschapv2`). |
| **E4** | **Python `cryptography` Wheel** | PyPI wheel membawa static OpenSSL sendiri (non-FIPS) | Gunakan paket distribusi sistem (`python3-cryptography` yang ter-link ke system OpenSSL FIPS provider) atau build dari source terhadap shared OpenSSL FIPS (`pip install --no-binary cryptography cryptography`). |
| **E5** | **Go UI Binary (`vpnaas-ui`)** | Build Go standar (`CGO_ENABLED=0`) | Build dengan Go FIPS 140-3 native cryptographic module (`GOFIPS140=v1.0.0 go build`, runtime `GODEBUG=fips140=only`) + TLS termination berbasis OpenSSL/Go FIPS. |
| **E6** | **Key Protection (HSM / PKCS#11) & PQC** | Private key CA & server disimpan sebagai file `0600` di disk VM | Pindahkan kunci privat Root CA & server ke **HSM / KMS / PKCS#11** (strongSwan `pkcs11` plugin) dan rencanakan migrasi hybrid Post-Quantum Key Exchange (**ML-KEM-768/1024** di strongSwan 6.x / RFC 9370) mengikuti jadwal CNSA 2.0. |

### Verifikasi Cepat Menuju FIPS 140-3
```bash
# Cek status 8-layer secara real-time di gateway (tambahkan ?refresh=true dengan role operator/admin untuk melewati cache 30s):
curl -s -H "X-API-Key: $(sudo cat /etc/vpnaas/api.key)" "http://127.0.0.1:8000/api/fips-status?refresh=true" | jq .
```
Semua 8 check (`kernel_fips_enabled`, `openssl_fips_provider`, `strongswan_fips_plugins`, `python_cryptography_fips`, `no_active_eap_mschapv2`, `no_active_legacy_non_pfs`, `app_fips_mode_enabled`, `crypto_profile_fips`) harus bernilai `"ok": true` sebelum sistem melaporkan `fips_compliant: true`.
