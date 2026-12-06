# Panduan REST API VPNaaS

> **Catatan v2.0**: Backend VPNaaS v2.0 mendukung **Token RBAC** (`readonly`, `operator`, `admin` via `X-API-Key` atau `Authorization: Bearer`), Multi-Site S2S (`/api/sites`), C2S `eap-mschapv2` / `eap-tls` / `pubkey` (`/api/users`), Groups (`/api/groups`), Static Routes (`/api/routes`), Granular ACL (`/api/policies`), PKI/CSR/CRL (`/api/pki/*`), Readiness (`/api/ready`), FIPS Status (`/api/fips-status`), Diagnostics (`/api/diagnostics/check`), dan Backup Export/Import (`/api/backup/*`). Skema OpenAPI terotentikasi tersedia di `GET /api/openapi.json` (rute publik `/docs` dan `/openapi.json` dinonaktifkan secara default kecuali `VPNAAS_PUBLIC_DOCS=1`). Password tidak disertakan di respons profil JSON secara default (kecuali `include_password=true` dengan role `admin`), dan passphrase PKCS#12 hanya diterima lewat header `X-P12-Passphrase` atau body `POST` (ditolak dengan `422` bila dikirim di query string URL).

Panduan di bawah merinci operasi inti serta konvensi payload untuk integrasi API.

## 1. Menjalankan API setelah instalasi

`install.sh` memasang aplikasi dan venv di `/opt/vpnaas/backend`, DB di `/var/lib/vpnaas/data.sqlite3`, konfigurasi di `/etc/vpnaas/backend.env`, serta API key root-only mode `0600` di `/etc/vpnaas/api.key`. Installer mengaktifkan service saat boot dan menunggu HTTP health berhasil. Tidak perlu menjalankan Uvicorn manual.

Unit `vpnaas-api.service` berjalan sebagai root karena mengendalikan IPsec/nftables. Wrapper `run` membaca API key; `EnvironmentFile` memuat konfigurasi gateway. `ExecStartPre` menerapkan konfigurasi VPN sebelum Uvicorn mendengarkan alamat `VPNAAS_API_HOST` (default `0.0.0.0:8000` untuk integrasi Customer Portal / Dev UI di balik Cloud Security Group; set `VPNAAS_API_HOST=127.0.0.1` bila hanya ingin bind lokal), dengan access log dimatikan. `Restart=always`, jeda restart 3 detik, dan stdout/stderr ke journald.

```bash
sudo systemctl start vpnaas-api.service
sudo systemctl restart vpnaas-api.service
sudo systemctl status vpnaas-api.service --no-pager
sudo systemctl is-active vpnaas-api.service
sudo systemctl status strongswan.service vpnaas-reconcile.timer --no-pager
sudo journalctl -u vpnaas-api.service -n 100 --no-pager
sudo journalctl -u vpnaas-api.service -f
sudo journalctl -u strongswan.service -u vpnaas-reconcile.service -n 100 --no-pager
sudo ss -lntp 'sport = :8000'
```

`active` pada systemd belum tentu berarti socket HTTP sudah siap. Setelah start/restart, lakukan pemeriksaan readiness berikut dari gateway (Bash). Jika login sebagai root, `sudo` dapat dihapus; Debian minimal belum tentu memasangnya.

```bash
set +x  # jangan aktifkan tracing saat menangani rahasia
API_BASE=http://127.0.0.1:8000
API_KEY=$(sudo cat /etc/vpnaas/api.key)
ready=0
for attempt in {1..90}; do
  if curl --fail --silent --output /dev/null --max-time 2 \
      -H "X-API-Key: $API_KEY" "$API_BASE/api/health"; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -eq 1 ]; then
  printf 'HTTP API siap\n'
else
  printf 'API belum siap; periksa journald dan listener\n' >&2
fi
```

Health hanya membuktikan proses HTTP dan autentikasi bekerja, **bukan** kesiapan LAN, daemon IPsec, atau tunnel. Gunakan `GET /api/ready` untuk deep readiness check (DB, strongSwan, nftables, PKI, integritas identitas) serta `/api/status` dan `/api/fips-status` untuk pemeriksaan runtime lengkap.

### Mengakses dari komputer lain

Jangan membuka port 8000 secara bebas ke publik (`0.0.0.0/0`). Bila Customer Portal atau workstation manajemen mengakses langsung melalui jaringan internal/VPC, batasi akses port `8000` secara ketat pada Cloud Security Group khusus IP yang diizinkan (dan gunakan reverse proxy TLS/mTLS untuk produksi). Untuk lingkungan paling ketat, set `VPNAAS_API_HOST=127.0.0.1` di `/etc/vpnaas/backend.env` dan akses lewat SSH tunnel:

```bash
GATEWAY_SSH=vpnaas-gateway
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:18000:127.0.0.1:8000 "$GATEWAY_SSH"
```

Pada terminal kedua di workstation, baca key lewat SSH tanpa mencetaknya, lalu gunakan port lokal tunnel:

```bash
set +x
GATEWAY_SSH=vpnaas-gateway
API_BASE=http://127.0.0.1:18000
API_KEY=$(ssh "$GATEWAY_SSH" 'sudo cat /etc/vpnaas/api.key')
```

Pembacaan remote memerlukan izin sudo yang sesuai (atau sesi root yang diizinkan); jangan mengendurkan permission file agar pengguna lain bisa membacanya. Jangan menggunakan `echo "$API_KEY"`, `curl -v`, shell tracing, screenshot header, atau menyimpan key/profil/DB/private PKI dalam Git. Contoh `curl -H` dapat mengekspos key sementara kepada inspeksi proses lokal yang berwenang; gunakan gateway/workstation administratif tepercaya. Setelah selesai: `unset API_KEY` dan tutup tunnel. Reinstall mempertahankan key lama; jangan menghapusnya untuk mencoba memperbaiki error autentikasi.

## 2. Konvensi dan seluruh route

Semua **24 operasi bisnis** di bawah memerlukan `X-API-Key`. Header tidak peka huruf besar/kecil. Request POST/PUT CRUD memakai `Content-Type: application/json` dengan objek JSON, bukan array. Respons sukses bisnis selalu HTTP **200**, termasuk create dan delete (bukan 201/204).

| Metode | Path | Fungsi |
|---|---|---|
| GET | `/api/health` | Health HTTP |
| GET | `/api/overview` | Jumlah objek dan status VPN |
| GET | `/api/status` | Status daemon, pool, dan diagnostik route |
| GET | `/api/audit` | Maksimal 500 metadata perubahan terakhir |
| GET | `/api/users` | Seluruh akun dan runtime |
| GET | `/api/users/{ident}` | Satu akun dan runtime |
| POST | `/api/users` | Buat akun |
| PUT | `/api/users/{ident}` | Ubah sebagian field akun |
| DELETE | `/api/users/{ident}` | Hapus akun |
| GET | `/api/users/{ident}/profile` | Unduh profil sensitif |
| GET | `/api/connections` | Seluruh koneksi S2S |
| GET | `/api/connections/{ident}` | Detail koneksi dan runtime hub |
| POST | `/api/connections` | Buat koneksi S2S |
| PUT | `/api/connections/{ident}` | Ubah sebagian field koneksi |
| DELETE | `/api/connections/{ident}` | Hapus koneksi |
| POST | `/api/connections/{ident}/initiate` | Mulai CHILD S2S |
| POST | `/api/connections/{ident}/terminate` | Hentikan IKE S2S |
| GET | `/api/connections/{ident}/sites/{side}/config` | Configure sensitif |
| POST | `/api/connections/{ident}/sites/{side}/connect` | Connect site hub |
| POST | `/api/connections/{ident}/sites/{side}/disconnect` | Disconnect site hub |
| GET | `/api/policies` | Seluruh policy global |
| POST | `/api/policies` | Buat policy |
| PUT | `/api/policies/{ident}` | Ubah sebagian field policy |
| DELETE | `/api/policies/{ident}` | Hapus policy |

`ident` adalah ID integer dari respons create/list. ID objek dipakai bersama lintas jenis resource, tidak dijamin berurutan dan **bukan** nomor host VIP. GET detail tersedia untuk users dan connections (404 bila tidak ada); policies hanya list. Tidak ada PATCH, bulk CRUD, pencarian, pagination, total header, atau query filter. List berupa array langsung `[]`, diurutkan `id` naik, tanpa envelope `items/data`. Audit berbeda: urutan `id` turun, dibatasi 500, tanpa cursor/offset. Jangan mengandalkan query parameter yang tidak didukung untuk membatasi hasil.

PUT bersifat **merge parsial**, bukan penggantian penuh: field yang tidak dikirim dipertahankan. Body `{}` juga diterima untuk objek yang ada dan tetap menjalankan apply/revocation. Field tak dikenal ditolak, termasuk `id`, `virtual_ip`, `extra_virtual_ips`, runtime, atau `dns` dalam request CRUD. `enabled` harus boolean JSON `true/false`, bukan string/angka.

### OpenAPI dan halaman dokumentasi bawaan

FastAPI juga mengekspos empat route berikut **tanpa API key** (GET; route bawaan juga menerima HEAD):

```bash
curl --fail --silent --show-error "$API_BASE/openapi.json"
curl --fail --silent --show-error "$API_BASE/docs" --output swagger.html
curl --fail --silent --show-error "$API_BASE/redoc" --output redoc.html
curl --fail --silent --show-error "$API_BASE/docs/oauth2-redirect" --output oauth2-redirect.html
```

`/docs` adalah Swagger UI, `/redoc` adalah ReDoc; `/docs/oauth2-redirect` merupakan helper UI bawaan, **bukan login OAuth VPNaaS**. Halaman UI bisa membutuhkan aset CDN/internet. OpenAPI mencatat header `x-api-key` sebagai parameter (default string kosong), bukan skema bearer/OAuth; isi header pada operasi yang dicoba. Karena implementasi memakai body `dict`, skema OpenAPI generik dan tidak menjelaskan semua validasi bisnis maupun bentuk respons. Tabel field di panduan ini melengkapinya. Jangan mengira header terlihat opsional di OpenAPI berarti API bisnis boleh tanpa key.

## 3. Users: field, CRUD, dan runtime

### Body akun

| Field | Tipe dan aturan | Default POST / perilaku PUT |
|---|---|---|
| `username` | string 1–128 karakter, regex `[A-Za-z0-9_@.:-]{1,128}`; unik pada users | Wajib POST; tidak dikirim pada PUT → tetap |
| `password` | string 8–128 karakter, regex `[A-Za-z0-9_@.!+,:/=-]{8,128}` | Wajib POST; omit atau string kosong pada PUT → password lama |
| `enabled` | boolean | `true`; `false` menonaktifkan akses administratif |
| `allowed_cidrs` | array 1–16 CIDR IPv4, tidak boleh `/0` | Bila dihilangkan: `[VPNAAS_LAN_CIDR]`; bila instalasi belum punya LAN (placeholder `192.0.2.0/24`), memakai subnet LAN privat yang saat ini menempel di NIC non-publik (NIC yang di-attach belakangan). Tanpa LAN privat → 422. Sebaiknya kirim eksplisit |
| `traffic_mode` | string persis `split` atau `full` | `split`; omit PUT mempertahankan mode |
| `max_sessions` | integer JSON 1–3 (bukan string, float, atau boolean) | `3`; omit PUT mempertahankan nilai. `0`, negatif, `>3` → 422 |

CIDR dinormalisasi dengan `strict=False`: misalnya `10.20.0.7/24` disimpan sebagai `10.20.0.0/24`. IPv6 tidak didukung. Default LAN berasal dari konfigurasi instalasi, bukan subnet universal. Jangan gunakan `0.0.0.0/0` dalam `allowed_cidrs`; gunakan `traffic_mode: "full"` untuk internet melalui VPN.

- **split**: selector ke `allowed_cidrs`, tanpa atribut DNS full-tunnel. Klien tetap perlu konfigurasi routing yang benar, terutama Windows; lihat [panduan Windows](windows.md).
- **full**: selector `0.0.0.0/0`, internet keluar melalui interface publik/NAT gateway. `allowed_cidrs` tetap menentukan izin LAN; bukan izin bebas ke seluruh jaringan privat. Range nonpublik lain dan akses ke pool VIP lain diblokir. Pada mode route-auto, grant LAN hanya aktif bila ada route privat yang aman; route default publik tidak cukup. Pengaturan full-tunnel pada klien tetap perlu diterapkan.
- DNS full-tunnel berasal dari `VPNAAS_FULL_DNS`, 1–4 alamat IPv4 dipisahkan koma; default `1.1.1.1,8.8.8.8`. DNS bukan field akun dan tidak bisa disetel melalui endpoint ini. DNS privat juga memerlukan izin/route LAN yang sesuai.

### Contoh CRUD akun

Semua alamat/subnet berikut ilustrasi, bukan konfigurasi deployment. Sesuaikan LAN dengan jaringan sendiri. Password/PSK contoh **bukan kredensial untuk digunakan**; ganti dengan rahasia acak unik yang memenuhi aturan karakter. Jangan menyimpan body berisi rahasia dalam history/log atau file repo; gunakan input/file privat mode `0600` untuk otomasi produksi.

```bash
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/users"

USER_JSON=$(curl --fail --silent --show-error -X POST \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"username":"contoh-operator","password":"Ganti-Dengan-Rahasia-Acak-32","enabled":true,"allowed_cidrs":["10.20.0.0/24"],"traffic_mode":"split"}' \
  "$API_BASE/api/users")
USER_ID=$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

# Edit izin dan mode tanpa mengubah password.
curl --fail --silent --show-error -X PUT \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"allowed_cidrs":["10.20.0.42/32"],"traffic_mode":"full"}' \
  "$API_BASE/api/users/$USER_ID"

# Mengganti password: kirim nilai baru yang tidak kosong.
curl --fail --silent --show-error -X PUT \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"password":"Ganti-Dengan-Rahasia-Baru-32"}' \
  "$API_BASE/api/users/$USER_ID"

# Menonaktifkan akun; ini bukan perintah disconnect sementara.
curl --fail --silent --show-error -X PUT \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"enabled":false}' "$API_BASE/api/users/$USER_ID"
```

Jangan mengirim placeholder `***`/`[REDACTED]` sebagai password saat edit: itu bukan sinyal mempertahankan password. Omit field adalah cara yang disarankan. Nilai credential falsy (termasuk `""`/`null`) diabaikan implementasi, tetapi jangan mengandalkan tipe non-string; POST tanpa credential yang valid tetap gagal.

### Respons akun dan runtime

POST/PUT mengembalikan objek dengan **semua** field berikut (tanpa password): `id` integer, `username` string, `enabled` boolean, `allowed_cidrs` array string, `traffic_mode` string, `max_sessions` integer 1–3, `virtual_ip` string IPv4, `extra_virtual_ips` array string IPv4 (read-only, panjang `max_sessions-1`). GET list dan GET detail `/api/users/{ident}` menambahkan field runtime pada **setiap** akun:

| Field tambahan GET list/detail | Bentuk / arti |
|---|---|
| `runtime_status` | `Active`, `Down`, atau `Unknown` |
| `session_count` | integer jumlah sesi IKE ESTABLISHED/REKEYING yang memiliki CHILD INSTALLED **atau** virtual IP terpasang (termasuk sesi Windows/iOS/macOS standby idle); `null` bila Unknown. UI menampilkan `session_count/max_sessions` |
| `virtual_ips` | array string VIP yang teramati pada seluruh sesi cocok, bukan hanya sesi aktif; unik dan terurut |
| `sessions` | array objek sesi cocok; kosong bila tidak ada atau Unknown |

Setiap `sessions[]` mempunyai `ike_id` string atau null, `ike_state` string atau null, `remote_address` string atau null, `virtual_ips` array string, dan `children` array. Hanya CHILD berstatus INSTALLED dimasukkan ke `children`; setiap anak mempunyai `child_id` string atau null, `state: "INSTALLED"`, `bytes_in` integer, `bytes_out` integer. Counter adalah snapshot byte daemon, bukan bandwidth per detik. Jangan menganggap ID IKE/CHILD sebagai integer JSON.

`Active` memerlukan IKE **ESTABLISHED/REKEYING** dengan CHILD **INSTALLED** atau Virtual IP terpasang (sehingga klien yang sedang standby/idle setelah CHILD SA di-rekey/clear tetap terbaca `Online`), dicocokkan case-insensitive terhadap identitas EAP atau SAN sertifikat terikat. `Down` berarti snapshot valid tanpa sesi aktif, bukan sekadar `enabled=false`. `Unknown` berarti daemon gagal/timeout, output tidak lengkap/rusak, atau dry-run; nilainya `session_count:null`, `virtual_ips:[]`, `sessions:[]`. `enabled` hanya pengaturan administratif, bukan bukti koneksi. POST/PUT tidak menyertakan snapshot runtime; lakukan GET list/detail lagi.

### Batas sesi bersamaan (`max_sessions`)

strongSwan tidak membatasi jumlah sesi EAP per akun, jadi backend menegakkannya sendiri:

- Konfigurasi `user-<id>` memakai `unique = never` (sesi kedua tidak lagi menendang sesi pertama) dan `pools = pool-<id>,pool-<id>-2,...`: satu pool satu alamat per slot sesi. `virtual_ip` adalah VIP sesi pertama (yang ada di profil); `extra_virtual_ips` untuk sesi ke-2 dan ke-3. Semua VIP akun mendapat ACL, NAT dan clamp MSS yang sama. Setiap slot memakai satu lease dari pool /24, sehingga kapasitas berkurang; create/PUT yang tidak mendapat cukup lease → 409 tanpa perubahan.
- Task latar di lifespan FastAPI, setiap 5 detik (`VPNAAS_SESSION_LIMIT_INTERVAL`), membaca snapshot lengkap `swanctl --list-sas --raw`, mengelompokkan IKE ESTABLISHED berdasarkan identitas EAP terautentikasi. Bila jumlah endpoint (`remote-host:port`) melebihi `max_sessions`, SA **terbaru** dihentikan dengan `swanctl --terminate --ike-id <uniqueid> --force`; `max_sessions` sesi tertua tetap hidup. Dua SA dari host:port yang sama (overlap reauth make-before-break) dihitung satu sesi.
- Setiap penghentian ditulis ke journald (`vpnaas-sessions WARNING session limit: user id=... terminated IKE_SA #...`) dan audit `action:"session_limit"`. Dry-run, daemon gagal/timeout, atau snapshot rusak tidak menghentikan apa pun; kegagalan tidak mematikan API. Nonaktifkan task dengan `VPNAAS_SESSION_LIMIT=0`.
- Klien surplus bisa terhubung sebentar (≤ ~5 detik) sebelum dihentikan; batas ini bukan penolakan pada saat IKE_AUTH. Menurunkan `max_sessions` lewat PUT juga merevoke sesi akun (seperti PUT lain), lalu klien harus reconnect.
- Database lama dimigrasi otomatis (schema v2): akun tanpa field mendapat `max_sessions: 3` dan dua VIP tambahan; bila pool tidak cukup, nilai dipangkas dan dicatat di journal.

### Pool dan virtual IP

Installer memilih satu `/24` bebas konflik dari rentang `172.31.201.0/24` sampai `172.31.250.0/24`, lalu menyimpannya sebagai `VPNAAS_POOL_CIDR`. Gunakan `pool_cidr` dari status untuk mengetahui pool server, jangan hardcode salah satu kandidat. VIP dialokasikan dari host bebas, disimpan per akun, dan tidak dihitung dari ID. Kapasitas 254 lease; tiap akun memakai `max_sessions` lease (default 3, jadi ±84 akun default; akun disabled tetap memegang lease). Edit/restart/reinstall mempertahankan VIP; menghapus akun membebaskan lease. Perubahan pool bukan CRUD biasa: perlu backup, migrasi, dan reconnect; lihat [pool VIP](pool-vip.md).

### Profil akun: respons sensitif dengan password

Jalankan sebelum menghapus akun contoh. Profil juga bisa diambil untuk akun disabled; keberhasilan unduh tidak membuktikan akun boleh terkoneksi.

```bash
umask 077
PROFILE_FILE="user-$USER_ID.json"
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" \
  --output "$PROFILE_FILE" "$API_BASE/api/users/$USER_ID/profile"
# Jangan cat file ini ke terminal/log. Kirim hanya ke pemilik melalui kanal aman.

# Hapus hanya akun contoh milik sendiri jika sudah selesai.
curl --fail --silent --show-error -X DELETE \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/users/$USER_ID"
rm -f -- "$PROFILE_FILE"
```

Respons profil JSON memuat `username`, **`password` plaintext**, `traffic_mode`, `server`, `server_id`, `virtual_ip`, `allowed_cidrs`, `ca_certificate`; full saja menambahkan `dns` array string IPv4. `server`/`server_id` memakai `VPNAAS_PUBLIC_IP` instalasi, bukan alamat loopback API. `ca_certificate` adalah PEM CA publik (string kosong bila file CA tidak ada), **bukan** private key. Tidak ada `id`, `enabled`, atau runtime di profil. Header: `Cache-Control: no-store` dan `Content-Disposition: attachment; filename="Profil-VPN-<username>.json"` bila diunduh lewat UI (API langsung: `user-<ident>.json`). No-store tidak mengenkripsi file di disk dan tidak mencegah logging oleh klien. API key maupun private CA/server key tidak dikembalikan.

## 4. Connections: S2S PSK

### Legacy direct

Field berikut untuk `topology:direct`. Respons juga menyertakan `topology:"direct"`.

| Field body | Tipe / aturan | Default POST |
|---|---|---|
| `name` | string regex aman sama seperti username; unik pada connections | Wajib |
| `remote_address` | string alamat IPv4 peer; bukan hostname/URL | Wajib |
| `remote_id` | string regex aman sama seperti username | Alamat `remote_address` bila kosong/tidak diberikan |
| `local_ts` | string berisi 1–8 CIDR IPv4 dipisah koma (mis. `10.1.0.0/24,10.3.0.0/24`); dinormalisasi, duplikat dibuang, disimpan/dikembalikan sebagai `a,b` tanpa spasi | `VPNAAS_LAN_CIDR` |
| `remote_ts` | string berisi 1–8 CIDR IPv4 dipisah koma, aturan sama dengan `local_ts` | Wajib |
| `psk` | string regex credential sama seperti password | Wajib; omit/kosong PUT mempertahankan PSK |
| `enabled` | boolean | `true` |

`remote_id` harus sesuai identitas peer, dan selector di peer harus saling berbalik (`local_ts` di sini = `remote_ts` di peer). Validator menolak dengan 422: elemen kosong (mis. `"10.1.0.0/24,"`), bukan CIDR IPv4, lebih dari 8 CIDR, `/0`, subnet lokal yang overlap dengan subnet remote, dan subnet mana pun yang overlap dengan pool VIP C2S. Bit host dinormalisasi (`10.1.0.5/24` menjadi `10.1.0.0/24`). Data lama berisi satu CIDR tetap berlaku tanpa migrasi. Firewall membuka forward dan MSS clamp untuk setiap pasangan lokal×remote. Panduan desain routing, NAT-T dan OpenStack: [Site-to-site](site-to-site.md). Tidak ada field port, proposal, versi IKE, DNS, atau username pada koneksi; parameter kriptografi ditetapkan backend. Create hanya memuat konfigurasi (`start_action=none`), bukan otomatis membangun tunnel.

```bash
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/connections"

CONNECTION_JSON=$(curl --fail --silent --show-error -X POST \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"name":"contoh-cabang","remote_address":"192.0.2.10","remote_id":"cabang.example","local_ts":"10.20.0.0/24","remote_ts":"10.30.0.0/24","psk":"Ganti-Dengan-PSK-Acak-Unik-32","enabled":true}' \
  "$API_BASE/api/connections")
CONNECTION_ID=$(printf '%s' "$CONNECTION_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

curl --fail --silent --show-error -X PUT \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"remote_ts":"10.30.0.0/24,10.30.1.0/24"}' \
  "$API_BASE/api/connections/$CONNECTION_ID"

# Tanpa body. Jalankan initiate hanya setelah peer nyata siap.
curl --fail --silent --show-error -X POST \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/connections/$CONNECTION_ID/initiate"
curl --fail --silent --show-error -X POST \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/connections/$CONNECTION_ID/terminate"

curl --fail --silent --show-error -X DELETE \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/connections/$CONNECTION_ID"
```

`192.0.2.10` adalah alamat dokumentasi; initiate contoh tidak akan berhasil tanpa menggantinya dengan peer yang dapat dijangkau dan mengonfigurasi kedua sisi. Respons list/create/update memiliki `id`, `name`, `remote_address`, `remote_id`, `local_ts`, `remote_ts`, `enabled`; **tidak memiliki `psk`**. Respons action adalah `{"ok":true,"output":"..."}` dengan output string swanctl. Initiate menjalankan CHILD `net-<ident>`; terminate menghentikan IKE `site-<ident>` tanpa menonaktifkan objek. Initiate pada koneksi disabled menghasilkan 409; terminate tanpa SA dapat menghasilkan 502, jangan mengasumsikannya idempoten.

Action memakai timeout swanctl 12 detik dan subprocess 18 detik. HTTP 200 action bukan bukti trafik LAN end-to-end: periksa status IKE/CHILD, counter kedua peer, dan akses host di balik gateway. Tidak ada endpoint initiate/terminate akun C2S; klien memulai koneksi C2S. Edit/disable/delete akun atau koneksi mencabut SA terkait sebelum apply; **bahkan edit tanpa perubahan dapat memutus sesi**.

### VPN Hub: Site A ↔ hub ↔ Site B

POST/PUT `/api/connections` mendukung `topology:hub`. Hub membuat dua tunnel dan meneruskan trafik A↔B; LAN hub bukan otomatis salah satu site. Topology immutable setelah create. POST tanpa topology memilih direct bila mengandung field legacy, selain itu hub; baris lama tetap direct. Sebaiknya kirim topology eksplisit.

| Field hub | Aturan/default |
|---|---|
| `name` | Wajib regex aman username 1–128; unik antar connections |
| `topology` | `hub` atau `direct`; tidak bisa diubah PUT |
| `enabled` | Boolean; default true |
| `site_a`, `site_b` | Objek site dengan subnets wajib saat POST |

| Field masing-masing site | Aturan/default |
|---|---|
| `name` | `[A-Za-z0-9 _.@:()-]{1,64}`; default Site A/B |
| `address` | IPv4, hostname DNS valid (lowercase), `%any`; omit/kosong/null → `%any` |
| `id` | Regex aman username; kosong/omit → `<slug-name>-a@vpnaas` / `-b@vpnaas`; unik antar site dan remote_id koneksi lain, berbeda dari ID publik hub |
| `psk` | `[A-Za-z0-9_@.!+,:/=-]{16,128}`; omit POST → acak per site; omit/falsy PUT mempertahankan rahasia lama |
| `subnets` | Wajib string 1–8 CIDR IPv4 koma; dinormalisasi/deduplikasi, tanpa /0, tanpa overlap A↔B maupun pool C2S |
| `nat` | Boolean default true; Configure script masquerade trafik masuk ke LAN site ini; bukan NAT-T |

PUT merge nested site: `{"site_a":{"nat":false}}` mempertahankan field lain. Field tidak dikenal (termasuk runtime/psk_set) ditolak. Edit merevoke kedua SA milik hub ini saja. Unduh dan jalankan ulang Configure pada spoke setelah mengubah subnet/PSK/ID/NAT; hub tidak mengonfigurasi spoke secara remote.

GET list/detail dan POST/PUT hub memberi `id,name,topology,enabled,site_a,site_b`. Setiap site memberi `name,address,id,subnets,nat,psk_set` boolean (tanpa PSK), ditambah runtime `status` active/down, `remote_host` string IP[:port] atau null, `bytes_in`, `bytes_out` integer snapshot, bukan rate. Active memerlukan IKE ESTABLISHED dan CHILD INSTALLED pada `hub-<id>-a/b`. **Telemetry gagal/dry-run saat ini juga memberi down**, bukan Unknown; bukan bukti pasti peer terputus. Direct tidak mendapat nested runtime.

```bash
HUB_JSON=$(curl --fail --silent --show-error -X POST \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"name":"kantor","topology":"hub","site_a":{"address":"198.51.100.20","subnets":"10.1.0.0/24"},"site_b":{"address":"%any","subnets":"10.2.0.0/24"}}' \
  "$API_BASE/api/connections")
HUB_ID=$(printf '%s' "$HUB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl --fail --silent --show-error -H "X-API-Key: $API_KEY" "$API_BASE/api/connections/$HUB_ID"
umask 077
for SIDE in a b; do
  curl --fail --silent --show-error -H "X-API-Key: $API_KEY" \
    --output "Setup-Site-$SIDE.sh" \
    "$API_BASE/api/connections/$HUB_ID/sites/$SIDE/config?format=script"
  bash -n "Setup-Site-$SIDE.sh"
done
# Transfer each file through SSH to its matching site; run there as root.
# sudo bash Setup-Site-a.sh
curl --fail --silent --show-error -X POST -H "X-API-Key: $API_KEY" \
  "$API_BASE/api/connections/$HUB_ID/sites/a/connect"
curl --fail --silent --show-error -X POST -H "X-API-Key: $API_KEY" \
  "$API_BASE/api/connections/$HUB_ID/sites/a/disconnect"
```

`side` only a/b; `format` swanctl (default) or script, otherwise 422 Invalid request. Download is text/plain UTF-8, `Cache-Control:no-store`, attachment `Hub-<name>-Site-A.conf` or `Setup-Hub-<name>-Site-A.sh` (B analogous, sanitized name). **Both contain that site's PSK**, available even when disabled. Protect mode 600, never print/commit. swanctl format only handles IPsec; script Debian/Ubuntu additionally handles forwarding/firewall/NAT.

Action response `{"ok":true,"output":"..."}`. Connect active returns already active, except `%any` always gives 409 requiring initiation from spoke. Static NAT without forwarded UDP is also not reachable from hub. Timeout 12 seconds, subprocess 18. Disconnect is transient because spoke auto-reconnects (`close_action=start`, `dpd_action=restart`). Disable administratively with enabled:false and stop spoke config if needed. Connect maupun Disconnect yang gagal/timeout mengembalikan HTTP 502, bukan sukses palsu. Periksa GET/journal setelah action untuk memastikan status runtime. Legacy initiate/terminate on hub returns 409. No C2S connect/disconnect endpoint.

#### Additional hub errors

All controlled errors use `{"detail":"..."}`. 404 Not found and 401 Unauthorized remain unchanged.

| HTTP | detail / condition |
|---|---|
| 409 | `Bukan koneksi VPN Hub` on sites endpoints for direct |
| 409 | `Connection disabled` on connect disabled |
| 409 | `Site di belakang NAT/IP dinamis: connect dari sisi site (jalankan script Configure)` on connect to %any |
| 409 | `Koneksi VPN Hub: gunakan /sites/{a\|b}/connect atau /disconnect` on legacy action for hub |
| 422 | `topology tidak bisa diubah` / `topology harus hub atau direct` |
| 422 | `enabled harus boolean` / `name wajib: 1-128 karakter A-Z a-z 0-9 _ @ . : -` |
| 422 | site_a/site_b prefix: `.name tidak valid`, `.address harus IPv4, hostname, atau %any`, `.id tidak valid (A-Z a-z 0-9 _ @ . : -)`, `.psk minimal 16 karakter aman`, `.nat harus boolean`, `.subnets wajib`, `.subnets: 1-8 CIDR IPv4 dipisah koma, tanpa /0` |
| 422 | `subnets site_a dan site_b tidak boleh overlap` / `subnets tidak boleh overlap dengan pool VIP C2S` |
| 422 | `ID site harus unik di semua koneksi (dan berbeda dari ID hub)` / `remote_id sudah dipakai sebagai ID site VPN Hub` |
| 422 | `Unknown fields` for unknown nested/top-level keys; `Invalid request` for invalid side/format |
| 502 | `VPN action failed; inspect status and strongSwan journal` on failed connect/disconnect |

See [routing, Configure and NAT caveats](site-to-site.md). No API ports/proposals/crypto options.

## 5. Policies: izin forwarding global

| Field body | Tipe / aturan | Default POST |
|---|---|---|
| `name` | string regex aman sama seperti username; unik pada policies | Wajib |
| `source_cidr` | string CIDR IPv4, dinormalisasi | Wajib |
| `destination_cidr` | string CIDR IPv4, dinormalisasi | Wajib |
| `protocol` | string `all`, `tcp`, `udp`, atau `icmp` | `all` |
| `enabled` | boolean | `true` |

Policy v2.0 mendukung granular ACL (`action`: `allow` / `deny`, `priority`: `1..10000`, `ports` untuk `tcp`/`udp`, serta `source_type`: `cidr`/`site`/`user`/`group` dan `destination_type`: `cidr`/`site`/`vpc`). CIDR `/0` dan overlap dengan pool VIP C2S ditolak (`422`), dan rule `allow` tidak pernah membuka akses ke control plane gateway (`chain input` selalu default-deny untuk trafik IPsec). Mutasi policy `user`/`group` yang mengubah `effective_user_cidrs` akan memutus sesi C2S terkait agar klien melakukan reconnect dengan Traffic Selector terbaru.

```bash
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/policies"

POLICY_JSON=$(curl --fail --silent --show-error -X POST \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"name":"contoh-izin-icmp","source_cidr":"10.30.0.0/24","destination_cidr":"10.20.0.0/24","protocol":"icmp","enabled":true}' \
  "$API_BASE/api/policies")
POLICY_ID=$(printf '%s' "$POLICY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

curl --fail --silent --show-error -X PUT \
  -H "X-API-Key: $API_KEY" -H 'Content-Type: application/json' \
  --data-binary '{"enabled":false,"protocol":"tcp"}' "$API_BASE/api/policies/$POLICY_ID"

curl --fail --silent --show-error -X DELETE \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/policies/$POLICY_ID"
```

Respons list/create/update policy mempunyai `id`, `name`, `source_cidr`, `destination_cidr`, `protocol`, `enabled`. Semua DELETE CRUD mengembalikan `{"deleted":true}`; DELETE ulang menghasilkan 404.

## 6. Health, status, overview, dan audit

Keempat GET ini tanpa body:

```bash
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/health"
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/status"
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/overview"
curl --fail --silent --show-error -X GET \
  -H "X-API-Key: $API_KEY" "$API_BASE/api/audit"
```

### Bentuk respons

- **health**: `{"status":"ok"}`.
- **overview**: `connections`, `users`, `policies` adalah integer jumlah seluruh objek, termasuk disabled; `enabled_connections` integer jumlah koneksi enabled, bukan jumlah tunnel aktif; `vpn` objek yang sama dengan status. Jika status gagal, overview juga bisa 503.
- **status** dalam operasi nyata:
  - `pool_cidr`: string CIDR pool persisten server.
  - `raw`: string output `swanctl --list-sas`.
  - `connections`: string output `swanctl --list-conns` (bukan array CRUD connections).
  - `pools`: string output `swanctl --list-pools`.
  - `backend`: string `strongSwan swanctl`.
  - `network`: hanya bila `VPNAAS_ROUTE_AUTO=1`; objek berisi `public_interface` (string/null), `private_routes` (array), `private_ready` (boolean), `mode` (`kernel-route-auto`). Tiap `private_routes[]` berisi `cidr` string, `interface` string/null, `ready` boolean. Daftar dihitung dari CIDR akun **enabled**, bukan seluruh selector S2S. `private_ready` adalah semua grant punya route aman; jika tidak ada grant, nilainya true. Ini bukan hasil ping host LAN.
- **audit**: array objek dengan `id` integer, `timestamp` string SQLite `CURRENT_TIMESTAMP` (UTC, bentuk `YYYY-MM-DD HH:MM:SS`, tanpa suffix zona), `action` string `create/update/delete/session_limit`, `resource` string `users/connections/policies`, `resource_id` integer ID objek. Audit mencatat CRUD sukses setelah apply dan penghentian sesi surplus oleh batas `max_sessions` (`session_limit`, `resource_id` = ID akun); tidak merekam login gagal, read, download profil, initiate/terminate, atau payload/credential. Maksimal 500 terbaru; bukan histori lengkap dengan pagination.

Mode `VPNAAS_DRY_RUN=1` dipakai pengujian, bukan bukti daemon nyata. Status mode ini **hanya** `{"raw":"test mode (not daemon status)","connections":""}` dan runtime akun Unknown. Jangan membuat UI menganggap field status nyata selalu tersedia pada dry-run.

## 7. Autentikasi, validasi, dan error

Error terkontrol memakai objek JSON `{"detail":"pesan"}`. Tidak ada envelope error lain atau array rincian validasi input. Contoh aman untuk memeriksa 401, tanpa menampilkan key:

```bash
curl --silent --show-error -i "$API_BASE/api/health"
# HTTP 401; body: {"detail":"Unauthorized"}
```

| HTTP | `detail` | Kondisi |
|---|---|---|
| 401 | `Unauthorized` | Header hilang, kosong, atau tidak cocok |
| 404 | `Not found` | ID tidak ada pada resource yang diminta |
| 409 | `Name already exists` | Username/nama sudah dipakai dalam jenis resource yang sama |
| 409 | `VIP pool exhausted (254 usable hosts; each session slot needs one)` | Lease kosong kurang dari jumlah slot `max_sessions`; user tidak disisipkan/diubah |
| 409 | `Connection disabled` | Initiate pada koneksi nonaktif |
| 409 | `User VIP missing; migrate database first` | Data lama belum mempunyai VIP saat profil/render membutuhkannya |
| 409 | `Invalid persisted user VIP` | VIP tersimpan tidak valid bagi pool saat ini |
| 422 | `Invalid request` | Validasi FastAPI: JSON rusak, body bukan objek, ID bukan integer, body wajib tidak ada, tipe header tidak sesuai |
| 422 | `Unknown fields` | Body berisi field di luar daftar resource |
| 422 | `traffic_mode must be split or full` | Mode eksplisit bukan nilai yang diizinkan |
| 422 | `max_sessions must be an integer 1..3` | `max_sessions` bukan integer 1–3 |
| 422 | `Invalid fields; credentials must be 8-128 safe printable characters` | Field wajib hilang/format salah, CIDR tidak valid, boolean salah, credential tidak valid, atau validasi bisnis lainnya; pesan generik ini tidak selalu berarti password penyebabnya |
| 502 | `VPN configuration apply failed; previous configuration restored` | Penerapan konfigurasi/nft gagal |
| 502 | `Unable to revoke existing VPN session` | Penghentian SA saat mutasi gagal |
| 502 | `VPN action failed; inspect status and strongSwan journal` | Initiate/terminate gagal/timeout |
| 503 | `strongSwan status unavailable` | Pembacaan status daemon atau diagnostik route gagal |

Path yang tidak terdaftar memakai 404 framework `{"detail":"Not Found"}` (kapitalisasi berbeda); metode salah pada path yang ada memakai 405 `{"detail":"Method Not Allowed"}`. Error tak tertangani masih mungkin menjadi 500/non-JSON; klien harus menangani status dan kegagalan parsing, bukan menganggap semua kegagalan mengikuti tabel. Pada contoh digunakan `curl --fail`: exit code nonzero untuk HTTP error; untuk membaca body error gunakan `curl --silent --show-error -i` tanpa `--fail`, tetap jangan gunakan verbose/tracing.

Validasi sengaja tidak mengembalikan input atau secret. Respons CRUD biasa menghilangkan password/PSK, bukan menggantinya dengan mask. Field credential hanya boleh dikirim saat create atau perubahan rahasia, bukan hasil menyalin ulang respons list. Secret tetap tersimpan dalam DB dan konfigurasi root-only; redaksi respons bukan hashing atau enkripsi at-rest.

### Efek mutasi dan pemulihan

CRUD melakukan validasi, perubahan SQLite, apply swanctl/nft, audit, lalu commit. Pada kegagalan terjadi rollback transaksi; apply berupaya memulihkan konfigurasi lama. Penghentian sesi yang sudah terjadi tidak dapat dibatalkan oleh rollback, dan timeout/perintah OS yang gagal tak terduga dapat menghasilkan 500. Pesan 502 bukan jaminan semua efek runtime sudah pulih: periksa status/journal sebelum mencoba ulang. Tidak ada idempotency key; setelah koneksi HTTP putus, baca list sebelum mengulang create agar tidak membuat asumsi salah. Operasi PUT/DELETE akun dan koneksi selalu mencoba revoke SA terkait. Policy tidak mempunyai revoke SA khusus.

Bila API belum siap, mulai dari `journalctl -u vpnaas-api`, listener loopback, strongSwan, lalu `/api/status`. Bila `private_ready=false`, perbaiki route/NIC privat dari platform, bukan membuka grant `0.0.0.0/0`. Timer reconciler menyesuaikan firewall untuk perubahan route tanpa memuat ulang swanctl atau memutus SA. Jangan mengubah langsung DB/pool/key saat service berjalan untuk menutupi masalah. Panduan lanjutan: [instalasi dan operasi](instalasi.md), [jaringan privat](jaringan.md), [pool VIP dan migrasi](pool-vip.md), [Windows](windows.md).


---

## 8. Ekstensi v2.0 (Arsitektur Produk VPNaaS & Hardening)

Bagian ini mendokumentasikan perbaikan bug serta ekspansi fitur v2.0 agar selaras dengan rancangan **Hub-and-Spoke Multi-Site IPsec/IKEv2, PKI/X.509, Static Routing, Granular ACL Default-Deny, Multi-Vendor Config, Multi-Platform Client Profiles, Token-Based Auth (CP), dan Readiness/Diagnostics**. Seluruh endpoint v1 di atas tetap dipertahankan 100% backward-compatible.

### Autentikasi Token-Based & RBAC (`/api/tokens`)

Semua endpoint bisnis menerima **`X-API-Key: <token>`** maupun **`Authorization: Bearer <token>`**.
Bootstrap key `/etc/vpnaas/api.key` memiliki role **`admin`**. Token tambahan (untuk integrasi Customer Portal) disimpan sebagai hash SHA-256 di SQLite dengan tiga role:
- `readonly`: hanya `GET` non-rahasia (tidak dapat mengunduh `/profile`, `/config`, `/bundle`, atau mutasi).
- `operator`: seluruh operasi VPN (CRUD, connect/disconnect, unduh profil/config/bundle, issue/revoke sertifikat, diagnostics); tidak dapat mengelola `/api/tokens` atau rotasi sertifikat server.
- `admin`: akses penuh termasuk manajemen `/api/tokens` dan `POST /api/pki/server/rotate`.

Route dokumentasi `/docs`, `/redoc`, dan `/openapi.json` dinonaktifkan secara publik secara default (aktifkan hanya untuk dev dengan `VPNAAS_PUBLIC_DOCS=1`). Gunakan **`GET /api/openapi.json`** terautentikasi.

### Daftar Endpoint Baru v2.0

| Metode | Path | Role Min | Fungsi |
|---|---|---|---|
| GET | `/api/ready` | readonly | Deep readiness probe provisioning CP (SQLite, strongSwan/VICI, nftables, PKI) — `200` READY / `503` DEGRADED |
| GET | `/api/gateway` | readonly | Metadata gateway Enterprise (`protocol: "IPsec/IKEv2"`, `fips_compliant` dinamis, `crypto_profile`, `fips_profile`, `vpc_cidrs`, `counts`, `region`, `tenant_id`, `instance_id`, `public_ip`, `pool_cidr`, `capabilities`, `pki`) |
| GET | `/api/fips-status` | readonly | Pemeriksaan jujur 5-layer FIPS 140-3 platform (Kernel FIPS, OpenSSL provider, strongSwan plugins, Python `cryptography`, dan akun `eap-mschapv2` aktif) |
| GET | `/api/openapi.json` | readonly | Spesifikasi OpenAPI terautentikasi |
| GET / POST / DELETE | `/api/tokens`, `/api/tokens/{id}` | admin | Manajemen token API berbasis hash SHA-256 (plaintext dikembalikan sekali saat create, `no-store`) |
| GET / POST / PUT / DELETE | `/api/sites`, `/api/sites/{id}` | readonly / operator | **Enterprise Multi-Site S2S (Site-A → Site-N)** satu per satu, peering selektif simetris (`peer_sites` + `peer_site_details`), default-deny inter-site, auth `psk` atau `pubkey`, custom IKE/ESP presets, runtime (`online`, `connection_state`: `online\|offline\|unknown`, `last_connected_at`, `last_remote_host`, `effective_subnets`) |
| GET | `/api/sites/{id}/config?vendor=...&dynamic_ts=true\|false` | operator | Generator config S2S multi-vendor: `generic` (Enterprise Manual Parameter Sheet `.conf` untuk MikroTik/Switch/Firewall apa pun), `swanctl` & `script` (default `dynamic_ts=true`: **Zero-Touch IKEv2 Narrowing**), `mikrotik` (termasuk inbound NAT masquerade & `ipsec-policy=in,ipsec`), `fortigate`, `cisco` (`no-store`) |
| POST | `/api/sites/{id}/connect`, `/disconnect` | operator | Inisiasi/terminasi tunnel Multi-Site (`409` bila disabled atau `%any`) |
| GET / POST / PUT / DELETE | `/api/users`, `/api/users/{id}` | readonly / operator | **Enterprise C2S IPsec/IKEv2** dengan pilihan akses fleksibel: `allow_vpc` (VPC/NAT server, bekerja meski 0 site), `allow_all_sites` (semua site S2S termasuk site baru), `allowed_sites` (site spesifik), `groups`, `allowed_cidrs`, plus runtime `online`, `last_connected_at`, `effective_cidrs`, `effective_site_ids`, `access_summary` |
| GET / POST / PUT / DELETE | `/api/groups`, `/api/groups/{id}` | readonly / operator | Grup user C2S (`allowed_cidrs`, `allowed_sites`, `traffic_mode`, `max_sessions`) |
| POST | `/api/users/{id}/disconnect` | operator | Putuskan seluruh sesi aktif milik akun C2S |
| POST | `/api/users/{id}/sessions/{ike_id}/disconnect` | operator | Putuskan 1 sesi IKE spesifik berdasarkan numeric `ike_id` |
| GET / POST | `/api/users/{id}/profile` | operator / admin | Profil multi-platform: `json` (default, tanpa `password` kecuali admin menyertakan `include_password=true` untuk Credentials Vault), `manual` (`.conf`), `mobileconfig` (macOS/iOS), `sswan` (Android strongSwan), `windows` (`.ps1`); terima passphrase `.p12` via header `X-P12-Passphrase` atau body `POST` |
| GET / POST / PUT / DELETE | `/api/routes`, `/api/routes/{id}` | readonly / operator | Static routing Linux terisolasi (`proto 188`) dengan rollback otomatis bila gagal parsial |
| GET | `/api/routes/live` | readonly | Status sinkronisasi static route + tabel route kernel `main` |
| GET | `/api/policies/{id}` | readonly | Detail 1 firewall policy (`action: allow\|deny`, `ports`, `priority`, `source_type/ref` `cidr\|site\|user\|group`, `destination_type/ref` `cidr\|site\|vpc`); dievaluasi dalam urutan terpadu `(priority, id)` |
| GET | `/api/pki/ca`, `/api/pki/ca/cert?format=pem\|crt` | readonly | Info & unduh Root CA (`.pem` / `.crt`) |
| GET / POST | `/api/pki/server`, `/api/pki/server/rotate` | readonly / admin | Info masa berlaku sertifikat server & rotasi tanpa mengganti CA |
| GET / POST | `/api/pki/certs`, `/api/pki/certs/{id}` | readonly / operator | Terbitkan (RSA-3072, 1-cert-1-owner) & lihat sertifikat X.509 untuk user (`clientAuth`) atau site (`clientAuth`+`serverAuth`) |
| POST | `/api/pki/certs/sign-csr` | operator | Tandatangani CSR eksternal tanpa menyimpan private key di gateway |
| GET / POST | `/api/pki/certs/{id}/bundle` | operator | Unduh bundle PEM, `.crt`, `.key`, atau `.p12` (`.p12` wajib passphrase ≥ 8 karakter via header `X-P12-Passphrase` / body `POST`; sertifikat revoked → `410`) |
| POST | `/api/pki/certs/{id}/revoke` | operator | Cabut sertifikat, bangun & pasang ulang CRL dengan RFC 5280 `CRLNumber` (`/etc/swanctl/x509crl/ca.crl`), dan putus SA aktif terkait |
| GET | `/api/pki/crl` | readonly | Unduh CRL PEM terbaru |
| GET / POST | `/api/backup/export`, `/api/backup/import` | admin | Ekspor/impor state penuh + PKI (enkripsi opsional AES-256-GCM via header `X-Backup-Passphrase`, validasi semantik `SAVEPOINT`, default `restore_tokens=false` di API) |
| GET | `/api/monitoring/tunnels` | readonly | Ringkasan telemetry terpadu (C2S + Multi-Site + Hub + Direct, total bytes in/out) |
| GET | `/api/logs?source=...&lines=...` | readonly | Pembaca log `journalctl` dengan redaksi otomatis secret/token/PSK/password |
| POST | `/api/diagnostics/check` | operator | Verifikasi jalur (route + tunnel SA + evaluasi ACL prioritas terpadu + dataplane reachability + opsional ping terbatas) |

### Catatan Perbaikan Bug & Hardening v2.0 – v2.1

1. **Anti-Leak Plaintext S2S (`rt ipsec exists`) & Gateway `chain input`**: Rule forward Hub transit menegakkan `meta ipsec exists rt ipsec exists accept`, Direct outbound menegakkan `rt ipsec exists accept`, dan `chain input` memblokir akses VPN ke port manajemen gateway (`22`, `8000`, `8080`) tanpa memengaruhi SSH admin non-IPsec.
2. **Dukungan C2S → S2S pada `VPNAAS_ROUTE_AUTO=1`**: Grant C2S yang mengarah ke subnet site S2S aktif (via `allowed_cidrs`, `allowed_sites`, atau `groups`) diterjemahkan menjadi `rt ipsec exists accept` dan `local_ts` hub menyertakan pool VIP C2S untuk jalur balik.
3. **Reload Non-Disruptif & Urutan `apply` sebelum `revoke`**: Reload strongSwan menggunakan diff-based unload + `swanctl --load-all` (tanpa `--clear`) sehingga tunnel sehat lain tidak ikut putus. Edit metadata site (`description`/`name`) tidak lagi memutus SA aktif.
4. **PKI & Koeksistensi EAP**: Leaf cert default RSA-3072, pinning per-peer `certs = peer-<id>.pem`, `revocation = strict`, CRL awal + `CRLNumber`, dukungan CSR signing, dan `c2s-eap-discovery` mendukung koeksistensi `eap-mschapv2` + `eap-tls` via `eap-dynamic`.
5. **Audit & Rate Limiting**: Sliding-window rate limiter gagal autentikasi (`429` + `Retry-After`) dan audit log diperkaya (`actor`, `role`, `source_ip`, `outcome`, `detail`) termasuk `auth_fail`, `view_vault`, `download_profile`, `download_bundle`, dan `backup export/import`.
6. **Roadmap Security & FIPS 140-3**: Lihat [security-and-fips-roadmap.md](security-and-fips-roadmap.md) untuk daftar kebijakan aktif (Paket A–D) serta catatan item deferred (Paket D ketat & Paket E OS/Kernel FIPS 140-3).
