"""Complete VPNaaS Gateway state backup/export and atomic import/restore.

Covers 100% of backend state for clean reinstalls and gateway migrations:
- Site-to-Site (S2S): Multi-Site (`sites`) + legacy direct/hub (`connections`)
- Client-to-Site (C2S): Accounts (`users`, incl. passwords & VIP leases)
- C2S Groups (`groups`)
- Static Routing (`routes`)
- Firewall Rules (`policies`)
- PKI: Root CA cert/key, Server cert/key, CRL, and issued leaf certs (`certs`)
- Operational metadata: VIP pool (`VPNAAS_POOL_CIDR`), `telemetry`, `tokens`,
  and (in root CLI mode) `/etc/vpnaas/api.key`.

Security hardening:
- Full semantic re-validation of EVERY imported object through `store.validate()`
  inside a rolled-back SQLite SAVEPOINT + rendered config & nftables check before commit.
- CA key/cert cryptographic policy validation (`pki.validate_ca_material`).
- Optional AES-256-GCM + PBKDF2-HMAC-SHA256 passphrase encryption envelope.
- Cross-process lock + full PKI/env/cred rollback + stale SA termination.
"""
import argparse
import base64
import datetime
import gzip
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from fastapi import HTTPException

BACKUP_FORMAT = 'vpnaas-backup/v1'
ENCRYPTED_FORMAT = 'vpnaas-backup-encrypted/v1'
OBJECT_KINDS = ('certs', 'sites', 'connections', 'groups', 'routes', 'users', 'policies')
# Validation dependency order: certs -> sites -> groups -> routes -> users -> connections -> policies
_VALIDATION_ORDER = ('certs', 'sites', 'groups', 'routes', 'users', 'connections', 'policies')
PKI_KEYS = ('ca_cert_pem', 'ca_key_pem', 'server_cert_pem', 'server_key_pem', 'crl_pem')
DEFAULT_ENV_PATH = Path('/etc/vpnaas/backend.env')
DEFAULT_API_KEY_PATH = Path('/etc/vpnaas/api.key')
_KDF_ITERATIONS = 600000
_ALLOWED_CERT_FIELDS = {
    'name', 'san', 'target_type', 'revoked', 'revoked_at', 'csr_signed',
    'cert_pem', 'private_key_pem', 'subject', 'issuer', 'serial', 'key_bits',
    'not_before', 'not_after', 'no_expiration', 'days_remaining', 'expired',
    'san_ips', 'san_dns', 'san_emails', 'sha256_fingerprint',
}


def _now_utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _env_file_path(override=None) -> Path:
    if override is not None:
        return Path(override)
    return Path(os.environ.get('VPNAAS_ENV_FILE', str(DEFAULT_ENV_PATH)))


def _api_key_file_path(override=None) -> Path:
    if override is not None:
        return Path(override)
    return Path(os.environ.get('VPNAAS_API_KEY_FILE', str(DEFAULT_API_KEY_PATH)))


def _parse_env_file(path: Path) -> dict:
    if not path.exists():
        return {}
    out = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        s = line.strip()
        if not s or s.startswith('#') or '=' not in s:
            continue
        k, v = s.split('=', 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def _load_env_into_process(env_path: Path = None):
    """Load /etc/vpnaas/backend.env for CLI execution before importing store/pool."""
    p = _env_file_path(env_path)
    for k, v in _parse_env_file(p).items():
        os.environ.setdefault(k, v)


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600):
    import time
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _update_env_key(path: Path, key: str, value: str):
    """Replace or append KEY=VALUE in backend.env atomically, preserving other lines."""
    lines = path.read_text(encoding='utf-8').splitlines() if path.exists() else []
    replaced = False
    out = []
    for line in lines:
        if line.strip().startswith(key + '='):
            out.append(f'{key}={value}')
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(f'{key}={value}')
    _atomic_write_bytes(path, ('\n'.join(out) + '\n').encode('utf-8'), mode=0o600)


def _public_key_bytes(obj) -> bytes:
    pub = obj.public_key()
    return pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def encrypt_bundle(bundle: dict, passphrase: str) -> dict:
    """Wrap a backup bundle inside an AES-256-GCM + PBKDF2-HMAC-SHA256 envelope."""
    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise HTTPException(422, 'Passphrase enkripsi backup minimal 8 karakter')
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=_KDF_ITERATIONS)
    key = kdf.derive(passphrase.encode('utf-8'))
    pt = json.dumps(bundle, separators=(',', ':')).encode('utf-8')
    ct = AESGCM(key).encrypt(nonce, pt, ENCRYPTED_FORMAT.encode('ascii'))
    return {
        'format': ENCRYPTED_FORMAT,
        'kdf': 'PBKDF2-HMAC-SHA256',
        'iterations': _KDF_ITERATIONS,
        'cipher': 'AES-256-GCM',
        'salt_b64': base64.b64encode(salt).decode('ascii'),
        'nonce_b64': base64.b64encode(nonce).decode('ascii'),
        'ciphertext_b64': base64.b64encode(ct).decode('ascii'),
        'exported_at': bundle.get('exported_at', _now_utc_iso()),
    }


def decrypt_bundle(payload: dict, passphrase: str) -> dict:
    """Decrypt an AES-256-GCM encrypted backup envelope back into a raw backup bundle."""
    if not isinstance(payload, dict) or payload.get('format') != ENCRYPTED_FORMAT:
        return payload
    if not passphrase:
        raise HTTPException(422, 'Backup terenkripsi membutuhkan passphrase (X-Backup-Passphrase atau --passphrase)')
    try:
        salt = base64.b64decode(payload['salt_b64'])
        nonce = base64.b64decode(payload['nonce_b64'])
        ct = base64.b64decode(payload['ciphertext_b64'])
        iters = int(payload.get('iterations', _KDF_ITERATIONS))
        if not 100000 <= iters <= 2000000:
            raise ValueError('Invalid KDF iteration count')
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters)
        key = kdf.derive(passphrase.encode('utf-8'))
        pt = AESGCM(key).decrypt(nonce, ct, ENCRYPTED_FORMAT.encode('ascii'))
        return json.loads(pt.decode('utf-8'))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(422, 'Gagal mendekripsi backup (passphrase salah atau file rusak)')


def export_bundle(
    *,
    include_pki: bool = True,
    include_tokens: bool = True,
    include_telemetry: bool = True,
    include_api_key: bool = False,
    api_key_path=None,
) -> dict:
    """Export complete VPNaaS backend state into a portable JSON-serializable bundle."""
    import pki
    import pool
    import store
    import vpn

    with store.lock:
        data = {kind: store.rows(kind) for kind in OBJECT_KINDS}
        telemetry = []
        if include_telemetry:
            cur = store.db.execute(
                'SELECT kind, resource_id, last_connected_at, last_seen_at, last_remote_host '
                'FROM telemetry ORDER BY kind, resource_id'
            )
            telemetry = [
                {
                    'kind': r[0],
                    'resource_id': r[1],
                    'last_connected_at': r[2],
                    'last_seen_at': r[3],
                    'last_remote_host': r[4],
                }
                for r in cur.fetchall()
            ]
        tokens = []
        if include_tokens:
            cur = store.db.execute(
                'SELECT id, name, token_hash, prefix, role, created_at, expires_at, revoked, last_used_at '
                'FROM tokens ORDER BY id'
            )
            tokens = [
                {
                    'id': r[0],
                    'name': r[1],
                    'token_hash': r[2],
                    'prefix': r[3],
                    'role': r[4],
                    'created_at': r[5],
                    'expires_at': r[6],
                    'revoked': int(r[7] or 0),
                    'last_used_at': r[8],
                }
                for r in cur.fetchall()
            ]

    pki_files = {}
    if include_pki:
        file_map = {
            'ca_cert_pem': pki.ca_cert_path(),
            'ca_key_pem': pki.ca_key_path(),
            'server_cert_pem': pki.server_cert_path(),
            'server_key_pem': pki.server_key_path(),
            'crl_pem': pki.crl_path(),
        }
        for key, path in file_map.items():
            if path.exists():
                pki_files[key] = path.read_text(encoding='utf-8')

    bundle = {
        'format': BACKUP_FORMAT,
        'schema_version': store.SCHEMA_VERSION,
        'exported_at': _now_utc_iso(),
        'gateway': {
            'pool_cidr': str(pool.network()),
            'public_ip': vpn.public_ip(),
            'lan_cidr': vpn.lan_cidr(),
        },
        'counts': {kind: len(data[kind]) for kind in OBJECT_KINDS},
        'data': data,
        'pki_files': pki_files,
        'telemetry': telemetry,
        'tokens': tokens,
    }
    if include_api_key:
        kp = _api_key_file_path(api_key_path)
        if kp.exists():
            raw_key = kp.read_text(encoding='utf-8').strip()
            if raw_key:
                bundle['api_key'] = raw_key
    return bundle


def _validate_cert_record(ident: int, body: dict, seen_active_sans: set, prev_revoked_serials: set = None) -> dict:
    """Validate an imported leaf certificate row inside `data.certs` with strict field allowlist & revocation preservation."""
    import pki
    import store
    if not isinstance(body, dict):
        raise HTTPException(422, f'data.certs[{ident}] harus berupa object')
    unknown = set(body) - _ALLOWED_CERT_FIELDS
    if unknown:
        raise HTTPException(422, f'data.certs[{ident}] memuat field tidak dikenal: {", ".join(sorted(unknown))}')
    try:
        name = store.safe(body.get('name'))
    except ValueError:
        raise HTTPException(422, f'data.certs[{ident}].name tidak valid')
    target_type = body.get('target_type', 'user')
    if target_type not in ('user', 'site'):
        raise HTTPException(422, f'data.certs[{ident}].target_type harus user atau site')
    san = pki.validate_san(body.get('san', ''))
    cert_pem = body.get('cert_pem', '')
    if not isinstance(cert_pem, str) or 'BEGIN CERTIFICATE' not in cert_pem:
        raise HTTPException(422, f'data.certs[{ident}].cert_pem tidak valid')
    try:
        cert_obj = x509.load_pem_x509_certificate(cert_pem.encode('utf-8'))
    except Exception as exc:
        raise HTTPException(422, f'data.certs[{ident}].cert_pem rusak: {exc}')
    actual_serial = format(cert_obj.serial_number, 'x')
    declared_serial = body.get('serial')
    if declared_serial is not None:
        if not isinstance(declared_serial, str):
            raise HTTPException(422, f'data.certs[{ident}].serial tidak valid')
        try:
            if int(declared_serial, 16) != cert_obj.serial_number:
                raise ValueError('serial mismatch')
        except ValueError:
            raise HTTPException(422, f'data.certs[{ident}].serial tidak cocok dengan cert_pem')
    key_pem = body.get('private_key_pem')
    if key_pem:
        try:
            key_obj = serialization.load_pem_private_key(key_pem.encode('utf-8'), password=None)
            if _public_key_bytes(cert_obj) != _public_key_bytes(key_obj):
                raise ValueError('cert/key mismatch')
        except Exception as exc:
            raise HTTPException(422, f'data.certs[{ident}].private_key_pem tidak valid: {exc}')
    revoked = bool(body.get('revoked', False))
    revoked_at = body.get('revoked_at')
    if prev_revoked_serials and actual_serial in prev_revoked_serials and not revoked:
        revoked = True
        revoked_at = revoked_at or _now_utc_iso()
    if not revoked:
        cf = san.casefold()
        if cf in seen_active_sans:
            raise HTTPException(422, f"Duplikat SAN aktif '{san}' di dalam backup")
        seen_active_sans.add(cf)
    meta = pki.cert_metadata(cert_pem.encode('utf-8'))
    clean = {
        'name': name,
        'san': san,
        'target_type': target_type,
        'revoked': revoked,
        'revoked_at': revoked_at if revoked else None,
        'cert_pem': cert_pem,
        **meta,
    }
    if key_pem:
        clean['private_key_pem'] = key_pem
    if body.get('csr_signed'):
        clean['csr_signed'] = True
    return clean


def validate_bundle(bundle: dict, *, restore_pki: bool = True) -> dict:
    """Strictly validate backup structure, IDs, VIP pool compatibility, and PKI PEM pairs."""
    import pki
    import pool

    if not isinstance(bundle, dict):
        raise HTTPException(422, 'Backup payload harus berupa JSON object')
    if bundle.get('format') != BACKUP_FORMAT:
        raise HTTPException(422, f'Format backup tidak didukung (wajib {BACKUP_FORMAT})')

    data = bundle.get('data')
    if not isinstance(data, dict):
        raise HTTPException(422, 'Field data wajib berupa JSON object')
    unknown_kinds = set(data) - set(OBJECT_KINDS)
    if unknown_kinds:
        raise HTTPException(422, f'Jenis data tidak dikenal: {", ".join(sorted(unknown_kinds))}')

    seen_ids = set()
    normalized = {k: [] for k in OBJECT_KINDS}
    for kind in OBJECT_KINDS:
        items = data.get(kind, [])
        if not isinstance(items, list):
            raise HTTPException(422, f'data.{kind} harus berupa array')
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                raise HTTPException(422, f'data.{kind}[{idx}] harus berupa object')
            ident = item.get('id')
            if type(ident) is not int or ident < 1:
                raise HTTPException(422, f'data.{kind}[{idx}].id harus integer positif')
            if ident in seen_ids:
                raise HTTPException(422, f'Duplikat object id={ident} di dalam backup')
            seen_ids.add(ident)
            body = {k: v for k, v in item.items() if k != 'id'}
            normalized[kind].append((ident, body))

    # Validate target VIP pool and user VIP leases without mutating global env
    gw = bundle.get('gateway') or {}
    if not isinstance(gw, dict):
        raise HTTPException(422, 'Field gateway harus berupa object')
    pool_cidr = (gw.get('pool_cidr') or '').strip()
    if pool_cidr:
        try:
            target_pool = ipaddress.IPv4Network(pool_cidr, strict=True)
            if not (16 <= target_pool.prefixlen <= 28) or not target_pool.is_private:
                raise ValueError('pool_cidr harus subnet privat /16../28')
            pool_cidr = str(target_pool)
        except Exception as exc:
            raise HTTPException(422, f'gateway.pool_cidr tidak valid: {exc}')
    else:
        target_pool = pool.network()

    used_vips = set()
    for ident, u in normalized['users']:
        vips = []
        if u.get('virtual_ip'):
            vips.append(u['virtual_ip'])
        extras = u.get('extra_virtual_ips', [])
        if not isinstance(extras, list):
            raise HTTPException(422, f'users[{ident}].extra_virtual_ips harus berupa array')
        vips.extend(v for v in extras if v)
        for v in vips:
            try:
                addr = ipaddress.IPv4Address(v)
            except Exception:
                raise HTTPException(422, f'VIP tidak valid pada user id={ident}: {v}')
            if addr not in target_pool or addr in (target_pool.network_address, target_pool.broadcast_address):
                raise HTTPException(422, f'VIP {v} user id={ident} berada di luar pool {target_pool}')
            if v in used_vips:
                raise HTTPException(422, f'Duplikat VIP {v} pada backup')
            used_vips.add(v)

    # Validate PKI PEM material & CA cryptographic policy before touching disk
    pki_files = bundle.get('pki_files') or {}
    if not isinstance(pki_files, dict):
        raise HTTPException(422, 'Field pki_files harus berupa object')
    validated_pki = {}
    if restore_pki and pki_files:
        unknown_pki = set(pki_files) - set(PKI_KEYS)
        if unknown_pki:
            raise HTTPException(422, f'Field pki_files tidak dikenal: {", ".join(sorted(unknown_pki))}')
        ca_c, ca_k = pki_files.get('ca_cert_pem'), pki_files.get('ca_key_pem')
        if bool(ca_c) != bool(ca_k):
            raise HTTPException(422, 'ca_cert_pem dan ca_key_pem harus ada berpasangan')
        if ca_c and ca_k:
            pki.validate_ca_material(ca_c, ca_k)
            validated_pki['ca_cert_pem'] = ca_c
            validated_pki['ca_key_pem'] = ca_k

        srv_c, srv_k = pki_files.get('server_cert_pem'), pki_files.get('server_key_pem')
        if bool(srv_c) != bool(srv_k):
            raise HTTPException(422, 'server_cert_pem dan server_key_pem harus ada berpasangan')
        if srv_c and srv_k:
            try:
                cert_obj = x509.load_pem_x509_certificate(srv_c.encode('utf-8'))
                key_obj = serialization.load_pem_private_key(srv_k.encode('utf-8'), password=None)
                if _public_key_bytes(cert_obj) != _public_key_bytes(key_obj):
                    raise ValueError('Server cert and key mismatch')
                pki._validate_public_key_strength(cert_obj.public_key(), label='Server key')
            except HTTPException:
                raise
            except Exception as exc:
                raise HTTPException(422, f'PKI Server cert/key tidak valid: {exc}')
            validated_pki['server_cert_pem'] = srv_c
            validated_pki['server_key_pem'] = srv_k

        crl_p = pki_files.get('crl_pem')
        if crl_p:
            try:
                x509.load_pem_x509_crl(crl_p.encode('utf-8'))
            except Exception as exc:
                raise HTTPException(422, f'PKI CRL tidak valid: {exc}')
            validated_pki['crl_pem'] = crl_p

    telemetry_rows = bundle.get('telemetry', [])
    if not isinstance(telemetry_rows, list):
        raise HTTPException(422, 'Field telemetry harus berupa array')
    for idx, t in enumerate(telemetry_rows):
        if not isinstance(t, dict) or t.get('kind') not in ('sites', 'users') or type(t.get('resource_id')) is not int:
            raise HTTPException(422, f'telemetry[{idx}] tidak valid')

    token_rows = bundle.get('tokens', [])
    if not isinstance(token_rows, list):
        raise HTTPException(422, 'Field tokens harus berupa array')
    for idx, tk in enumerate(token_rows):
        if (
            not isinstance(tk, dict)
            or type(tk.get('id')) is not int
            or not tk.get('name')
            or not tk.get('token_hash')
            or not tk.get('prefix')
            or tk.get('role') not in ('readonly', 'operator', 'admin')
        ):
            raise HTTPException(422, f'tokens[{idx}] tidak valid')

    return {
        'objects': normalized,
        'pool_cidr': pool_cidr,
        'pki_files': validated_pki,
        'telemetry': telemetry_rows,
        'tokens': token_rows,
        'api_key': bundle.get('api_key') if isinstance(bundle.get('api_key'), str) else None,
    }


def _re_validate_objects_in_db(parsed: dict, check_nft: bool = False, prev_revoked_serials: set = None) -> dict:
    """Re-validate EVERY imported object through `store.validate()` inside an active DB transaction.

    Prevents nftables/swanctl config injection via crafted backup JSON (`BAK-01`, `BAK-02`).
    """
    import store
    import vpn

    cleaned = {k: [] for k in OBJECT_KINDS}
    store.db.execute('DELETE FROM objects')

    # 1. Validate & insert certs first (dependency for pubkey/eap-tls sites & users)
    seen_sans = set()
    for ident, body in parsed['objects']['certs']:
        c_clean = _validate_cert_record(ident, body, seen_sans, prev_revoked_serials=prev_revoked_serials)
        store.db.execute('INSERT INTO objects(id, kind, body) VALUES(?,?,?)', (ident, 'certs', json.dumps(c_clean)))
        cleaned['certs'].append((ident, c_clean))

    # 2. Validate & insert sites (strip peer_sites on first pass so forward references validate cleanly, then re-check)
    deferred_peers = []
    for ident, body in parsed['objects']['sites']:
        b_copy = dict(body)
        peers = b_copy.pop('peer_sites', [])
        if peers:
            deferred_peers.append((ident, peers))
        b_copy['peer_sites'] = []
        try:
            v = store.validate('sites', b_copy)
        except HTTPException as exc:
            raise HTTPException(422, f'Backup sites[{ident}] tidak valid: {exc.detail}')
        store.db.execute('INSERT INTO objects(id, kind, body) VALUES(?,?,?)', (ident, 'sites', json.dumps(v)))
        cleaned['sites'].append((ident, v))

    if deferred_peers:
        valid_sids = {ident for ident, _ in cleaned['sites']}
        updated_sites = []
        peer_map = dict(deferred_peers)
        for ident, v in cleaned['sites']:
            if ident in peer_map:
                raw_p = peer_map[ident]
                if not isinstance(raw_p, list) or any(type(p) is not int or p not in valid_sids or p == ident for p in raw_p):
                    raise HTTPException(422, f'Backup sites[{ident}].peer_sites tidak valid')
                v = dict(v, peer_sites=raw_p)
                store.db.execute('UPDATE objects SET body=? WHERE id=?', (json.dumps(v), ident))
            updated_sites.append((ident, v))
        cleaned['sites'] = updated_sites

    # 3. Validate & insert remaining kinds in dependency order
    for kind in ('groups', 'routes', 'users', 'connections', 'policies'):
        for ident, body in parsed['objects'][kind]:
            b_copy = dict(body)
            # Preserve persisted VIP leases for users while stripping internal fields before store.validate()
            saved_vip = b_copy.pop('virtual_ip', None) if kind == 'users' else None
            saved_extras = b_copy.pop('extra_virtual_ips', None) if kind == 'users' else None
            try:
                v = store.validate(kind, b_copy)
            except HTTPException as exc:
                raise HTTPException(422, f'Backup {kind}[{ident}] tidak valid: {exc.detail}')
            if kind == 'users':
                if saved_vip:
                    v['virtual_ip'] = saved_vip
                if isinstance(saved_extras, list):
                    v['extra_virtual_ips'] = saved_extras
            store.db.execute('INSERT INTO objects(id, kind, body) VALUES(?,?,?)', (ident, kind, json.dumps(v)))
            cleaned[kind].append((ident, v))

    # 4. Dry-render swanctl.conf & nftables rules to verify 100% syntactic & sanitizer safety
    conns = store.rows('connections')
    users = store.rows('users')
    pols = store.rows('policies')
    sites = store.rows('sites')
    groups = store.rows('groups')
    certs = store.rows('certs')
    routes = store.rows('routes')
    try:
        vpn.render(conns, users, sites=sites, groups=groups, policies=pols, certs=certs, routes=routes)
        rules = vpn.firewall(conns, users, pols, sites=sites, groups=groups, routes=routes)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(422, f'Konfigurasi hasil render backup tidak valid: {exc}')

    if check_nft and os.environ.get('VPNAAS_DRY_RUN') != '1':
        try:
            exists = subprocess.run(['nft', 'list', 'table', 'inet', 'vpnaas'], capture_output=True).returncode == 0
            batch = ('delete table inet vpnaas\n' if exists else '') + rules
            vpn.run(['nft', '--check', '-f', '-'], input=batch)
        except Exception as exc:
            raise HTTPException(422, f'Validasi nftables backup gagal: {exc}')

    return cleaned


def semantic_validate_bundle(bundle: dict, *, restore_pki: bool = True, check_nft: bool = True) -> dict:
    """Validate structure AND run full `store.validate()` + render/nft check inside a rolled-back SAVEPOINT."""
    import network
    import store

    parsed = validate_bundle(bundle, restore_pki=restore_pki)
    with network.configuration_lock(), store.lock:
        prev_pool_env = os.environ.get('VPNAAS_POOL_CIDR')
        try:
            if parsed['pool_cidr']:
                os.environ['VPNAAS_POOL_CIDR'] = parsed['pool_cidr']
            store.db.execute('SAVEPOINT vpnaas_backup_check')
            try:
                _re_validate_objects_in_db(parsed, check_nft=check_nft)
            finally:
                store.db.execute('ROLLBACK TO SAVEPOINT vpnaas_backup_check')
                store.db.execute('RELEASE SAVEPOINT vpnaas_backup_check')
        finally:
            if prev_pool_env is None:
                os.environ.pop('VPNAAS_POOL_CIDR', None)
            else:
                os.environ['VPNAAS_POOL_CIDR'] = prev_pool_env
    return parsed


def _sync_sqlite_sequence(conn, table: str):
    row = conn.execute(f'SELECT MAX(id) FROM {table}').fetchone()
    max_id = row[0] if row and row[0] is not None else 0
    cur = conn.execute('SELECT name FROM sqlite_sequence WHERE name=?', (table,)).fetchone()
    if cur:
        conn.execute('UPDATE sqlite_sequence SET seq=? WHERE name=?', (max_id, table))
    elif max_id > 0:
        conn.execute('INSERT INTO sqlite_sequence(name, seq) VALUES(?,?)', (table, max_id))


def import_bundle(
    bundle: dict,
    *,
    restore_pki: bool = True,
    restore_tokens: bool = False,
    restore_telemetry: bool = True,
    restore_api_key: bool = False,
    apply_vpn: bool = True,
    env_path=None,
    api_key_path=None,
) -> dict:
    """Atomically validate and restore all VPNaaS resources, PKI files, pool, telemetry, and tokens."""
    import network
    import pki
    import pool
    import store
    import vpn

    parsed = validate_bundle(bundle, restore_pki=restore_pki)
    env_file = _env_file_path(env_path)
    key_file = _api_key_file_path(api_key_path)

    pki_targets = {
        'ca_cert_pem': (pki.ca_cert_path(), 0o644),
        'ca_key_pem': (pki.ca_key_path(), 0o600),
        'server_cert_pem': (pki.server_cert_path(), 0o644),
        'server_key_pem': (pki.server_key_path(), 0o600),
        'crl_pem': (pki.crl_path(), 0o644),
    }

    with network.configuration_lock(), store.lock:
        prev_users = store.rows('users')
        prev_sites = store.rows('sites')
        prev_conns = store.rows('connections')
        # Preserve revoked leaf certs whenever the same CA remains in effect (BOTH restore_pki=False
        # AND restore_pki=True with the same CA key!) so restoring an older backup never resurrects
        # a compromised/revoked certificate (NEW-R-10).
        same_ca_after_import = not restore_pki or not parsed['pki_files'].get('ca_cert_pem')
        if not same_ca_after_import and pki.ca_cert_path().exists():
            try:
                cur_ca = x509.load_pem_x509_certificate(pki.ca_cert_path().read_bytes())
                imp_ca = x509.load_pem_x509_certificate(parsed['pki_files']['ca_cert_pem'].encode('utf-8'))
                same_ca_after_import = (_public_key_bytes(cur_ca) == _public_key_bytes(imp_ca))
            except Exception:
                same_ca_after_import = False
        prev_revoked_serials = {
            c.get('serial') for c in store.rows('certs')
            if c.get('revoked') and c.get('serial')
        } if same_ca_after_import else set()
        prev_revoked_token_hashes = {
            r[0] for r in store.db.execute('SELECT token_hash FROM tokens WHERE revoked = 1').fetchall()
        }
        prev_env_bytes = env_file.read_bytes() if env_file.exists() else None
        prev_pool_env = os.environ.get('VPNAAS_POOL_CIDR')
        prev_api_key_bytes = key_file.read_bytes() if key_file.exists() else None
        prev_pki_bytes = {k: (p.read_bytes() if p.exists() else None) for k, (p, _) in pki_targets.items()}

        pki_restored = []
        api_key_restored = False
        try:
            if parsed['pool_cidr']:
                os.environ['VPNAAS_POOL_CIDR'] = parsed['pool_cidr']
                if env_file.exists():
                    _update_env_key(env_file, 'VPNAAS_POOL_CIDR', parsed['pool_cidr'])

            # Re-validate every single object through store.validate() before touching disk/VPN!
            cleaned_objs = _re_validate_objects_in_db(parsed, check_nft=False, prev_revoked_serials=prev_revoked_serials)
            _sync_sqlite_sequence(store.db, 'objects')
            bundle_revoked_serials = {
                c.get('serial') for _, c in parsed['objects']['certs']
                if c.get('revoked') and c.get('serial')
            }
            merged_new_revocations = any(
                c.get('revoked') and c.get('serial') not in bundle_revoked_serials
                for _, c in cleaned_objs['certs']
            )

            if restore_pki and parsed['pki_files']:
                for k, (target_path, mode) in pki_targets.items():
                    pem = parsed['pki_files'].get(k)
                    if pem:
                        _atomic_write_bytes(target_path, pem.encode('utf-8'), mode=mode)
                        pki_restored.append(k)
                    elif k == 'crl_pem' and 'ca_cert_pem' in parsed['pki_files'] and target_path.exists():
                        target_path.unlink()
            if merged_new_revocations and pki.ca_key_path().exists() and pki.ca_cert_path().exists():
                revoked_rows = [c for c in store.rows('certs') if c.get('revoked')]
                pki.rebuild_crl(revoked_rows, reload=False)
                if 'crl_pem' not in pki_restored:
                    pki_restored.append('crl_pem')

            if restore_api_key and parsed['api_key']:
                key_val = parsed['api_key'].strip()
                if key_val:
                    _atomic_write_bytes(key_file, (key_val + '\n').encode('utf-8'), mode=0o600)
                    api_key_restored = True

            if restore_telemetry:
                store.db.execute('DELETE FROM telemetry')
                for t in parsed['telemetry']:
                    store.db.execute(
                        'INSERT INTO telemetry(kind, resource_id, last_connected_at, last_seen_at, last_remote_host) '
                        'VALUES(?,?,?,?,?)',
                        (t['kind'], t['resource_id'], t.get('last_connected_at'), t.get('last_seen_at'), t.get('last_remote_host')),
                    )

            if restore_tokens:
                store.db.execute('DELETE FROM tokens')
                for tk in parsed['tokens']:
                    # Preserve local revocations so importing an older backup never revives a revoked token (BAK-04).
                    eff_revoked = 1 if (int(tk.get('revoked', 0)) or tk['token_hash'] in prev_revoked_token_hashes) else 0
                    store.db.execute(
                        'INSERT INTO tokens(id, name, token_hash, prefix, role, created_at, expires_at, revoked, last_used_at) '
                        'VALUES(?,?,?,?,?,?,?,?,?)',
                        (
                            tk['id'], tk['name'], tk['token_hash'], tk['prefix'], tk['role'],
                            tk.get('created_at'), tk.get('expires_at'), eff_revoked, tk.get('last_used_at'),
                        ),
                    )
                _sync_sqlite_sequence(store.db, 'tokens')

            # Ensure all imported users have valid VIP leases without premature commit.
            users_rows = [(i, json.loads(b)) for i, b in store.db.execute("SELECT id, body FROM objects WHERE kind='users' ORDER BY id")]
            used_vips = {
                v for _, u in users_rows
                for v in [u.get('virtual_ip'), *u.get('extra_virtual_ips', [])]
                if v
            }
            net = pool.network()
            for ident, u in users_rows:
                changed = False
                if not u.get('virtual_ip'):
                    free = next((str(h) for h in net.hosts() if str(h) not in used_vips), None)
                    if free is None:
                        raise HTTPException(409, 'VIP pool exhausted during backup import')
                    u['virtual_ip'] = free
                    used_vips.add(free)
                    changed = True
                limit = u.get('max_sessions', store.DEFAULT_MAX_SESSIONS)
                extras = list(u.get('extra_virtual_ips', []))[:max(0, limit - 1)]
                while len(extras) < limit - 1:
                    free = next((str(h) for h in net.hosts() if str(h) not in used_vips), None)
                    if free is None:
                        limit = 1 + len(extras)
                        break
                    extras.append(free)
                    used_vips.add(free)
                if extras != u.get('extra_virtual_ips') or limit != u.get('max_sessions'):
                    u['extra_virtual_ips'] = extras
                    u['max_sessions'] = limit
                    changed = True
                if changed:
                    store.db.execute('UPDATE objects SET body=? WHERE id=?', (json.dumps(u), ident))

            if apply_vpn and os.environ.get('VPNAAS_DRY_RUN') != '1':
                if pki_restored:
                    pki.reload_creds()
                vpn.apply()
                # Terminate old SAs for users/sites/connections removed or whose credentials changed (BAK-06).
                new_users = {u['id']: u for u in store.rows('users')}
                new_sites = {s['id']: s for s in store.rows('sites')}
                new_conns = {c['id']: c for c in store.rows('connections')}
                for pu in prev_users:
                    nu = new_users.get(pu['id'])
                    if not nu or not nu.get('enabled', True) or nu.get('password') != pu.get('password') or nu.get('cert_id') != pu.get('cert_id') or nu.get('username') != pu.get('username'):
                        try:
                            vpn.revoke('users', pu['id'], row=pu)
                        except Exception:
                            pass
                for ps in prev_sites:
                    ns = new_sites.get(ps['id'])
                    if not ns or not ns.get('enabled', True) or ns.get('psk') != ps.get('psk') or ns.get('cert_id') != ps.get('cert_id') or ns.get('ike_id') != ps.get('ike_id'):
                        try:
                            vpn.revoke('sites', ps['id'])
                        except Exception:
                            pass
                for pc in prev_conns:
                    nc = new_conns.get(pc['id'])
                    if not nc or not nc.get('enabled', True) or nc != pc:
                        try:
                            vpn.revoke('connections', pc['id'], row=pc)
                        except Exception:
                            pass

            store.audit('import', 'backup', None, detail={'counts': {k: len(parsed['objects'][k]) for k in OBJECT_KINDS}, 'restore_pki': restore_pki, 'restore_tokens': restore_tokens})
            store.db.commit()
        except Exception:
            store.db.rollback()
            if prev_pool_env is None:
                os.environ.pop('VPNAAS_POOL_CIDR', None)
            else:
                os.environ['VPNAAS_POOL_CIDR'] = prev_pool_env
            if prev_env_bytes is not None:
                try:
                    _atomic_write_bytes(env_file, prev_env_bytes, mode=0o600)
                except Exception:
                    pass
            if restore_api_key and prev_api_key_bytes is not None:
                try:
                    _atomic_write_bytes(key_file, prev_api_key_bytes, mode=0o600)
                except Exception:
                    pass
            for k, (target_path, mode) in pki_targets.items():
                old_b = prev_pki_bytes.get(k)
                try:
                    if old_b is not None:
                        _atomic_write_bytes(target_path, old_b, mode=mode)
                    elif k in pki_restored and target_path.exists():
                        target_path.unlink()
                except Exception:
                    pass
            if pki_restored and os.environ.get('VPNAAS_DRY_RUN') != '1':
                try:
                    pki.reload_creds()
                except Exception:
                    pass
            raise

    return {
        'imported': True,
        'format': BACKUP_FORMAT,
        'pool_cidr': parsed['pool_cidr'] or str(pool.network()),
        'counts': {k: len(parsed['objects'][k]) for k in OBJECT_KINDS},
        'pki_restored': pki_restored,
        'telemetry_restored': len(parsed['telemetry']) if restore_telemetry else 0,
        'tokens_restored': len(parsed['tokens']) if restore_tokens else 0,
        'api_key_restored': api_key_restored,
    }


def summary_of_bundle(bundle: dict, *, check_semantics: bool = True, restore_pki: bool = True) -> dict:
    """Non-secret inspection summary (including full semantic & nftables validation by default)."""
    parsed = semantic_validate_bundle(bundle, restore_pki=restore_pki) if check_semantics else validate_bundle(bundle, restore_pki=restore_pki)
    gw = bundle.get('gateway') or {}
    return {
        'format': bundle.get('format'),
        'schema_version': bundle.get('schema_version'),
        'exported_at': bundle.get('exported_at'),
        'gateway': {
            'pool_cidr': parsed['pool_cidr'],
            'public_ip': gw.get('public_ip', ''),
            'lan_cidr': gw.get('lan_cidr', ''),
        },
        'counts': {k: len(parsed['objects'][k]) for k in OBJECT_KINDS},
        'pki_files_present': sorted(parsed['pki_files'].keys()),
        'telemetry_count': len(parsed['telemetry']),
        'tokens_count': len(parsed['tokens']),
        'has_api_key': bool(parsed['api_key']),
    }


def read_bundle_file(path: Path, passphrase: str = '') -> dict:
    raw = Path(path).read_bytes()
    if raw[:2] == b'\x1f\x8b':
        raw = gzip.decompress(raw)
    data = json.loads(raw.decode('utf-8'))
    if isinstance(data, dict) and data.get('format') == ENCRYPTED_FORMAT:
        return decrypt_bundle(data, passphrase)
    return data


def write_bundle_file(path: Path, bundle: dict, passphrase: str = ''):
    out = Path(path)
    to_write = encrypt_bundle(bundle, passphrase) if passphrase else bundle
    payload = (json.dumps(to_write, indent=2, sort_keys=False) + '\n').encode('utf-8')
    if out.suffix == '.gz' or out.name.endswith('.json.gz'):
        payload = gzip.compress(payload, compresslevel=6)
    _atomic_write_bytes(out, payload, mode=0o600)


def _restart_api_service():
    if os.environ.get('VPNAAS_DRY_RUN') == '1':
        return False
    try:
        res = subprocess.run(['systemctl', 'is-enabled', 'vpnaas-api.service'], capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            subprocess.run(['systemctl', 'restart', 'vpnaas-api.service'], check=True, timeout=30)
            return True
    except Exception:
        pass
    return False


def main(argv=None) -> int:
    src_dir = str(Path(__file__).resolve().parent)
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)

    parser = argparse.ArgumentParser(
        prog='vpnaas-backup',
        description='VPNaaS Gateway full backup/export & atomic import/restore (S2S, C2S, Groups, Routing, Firewall, PKI).',
    )
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_exp = sub.add_parser('export', help='Export all VPNaaS data & PKI to a chmod-600 .json.gz or .json file')
    p_exp.add_argument('output', help='Destination file path (e.g. /root/vpnaas-backup.json.gz)')
    p_exp.add_argument('--no-pki', action='store_true', help='Skip Root CA / Server cert / CRL files')
    p_exp.add_argument('--no-tokens', action='store_true', help='Skip API tokens')
    p_exp.add_argument('--no-telemetry', action='store_true', help='Skip last_connected telemetry')
    p_exp.add_argument('--no-api-key', action='store_true', help='Do not include /etc/vpnaas/api.key')
    p_exp.add_argument('--passphrase', default='', help='Optional AES-256-GCM passphrase to encrypt the backup archive')

    p_imp = sub.add_parser('import', help='Atomically import & apply a VPNaaS backup bundle')
    p_imp.add_argument('input', help='Backup file path (.json.gz or .json)')
    p_imp.add_argument('--no-pki', action='store_true', help='Do not overwrite gateway PKI files')
    p_imp.add_argument('--no-tokens', action='store_true', help='Do not overwrite API tokens')
    p_imp.add_argument('--no-telemetry', action='store_true', help='Do not overwrite telemetry')
    p_imp.add_argument('--keep-api-key', action='store_true', help='Keep current /etc/vpnaas/api.key instead of restoring from backup')
    p_imp.add_argument('--no-restart', action='store_true', help='Do not restart vpnaas-api.service after import')
    p_imp.add_argument('--dry-run', action='store_true', help='Validate bundle semantically without modifying DB/PKI')
    p_imp.add_argument('--passphrase', default='', help='Passphrase if backup file is encrypted')

    p_ins = sub.add_parser('inspect', help='Validate and show non-secret summary of a backup file')
    p_ins.add_argument('input', help='Backup file path (.json.gz or .json)')
    p_ins.add_argument('--passphrase', default='', help='Passphrase if backup file is encrypted')

    args = parser.parse_args(argv)
    _load_env_into_process()

    if args.cmd == 'export':
        bundle = export_bundle(
            include_pki=not args.no_pki,
            include_tokens=not args.no_tokens,
            include_telemetry=not args.no_telemetry,
            include_api_key=not args.no_api_key,
        )
        out = Path(args.output)
        write_bundle_file(out, bundle, passphrase=args.passphrase)
        print(json.dumps({
            'exported': True,
            'encrypted': bool(args.passphrase),
            'file': str(out),
            'counts': bundle['counts'],
            'pool_cidr': bundle['gateway']['pool_cidr'],
            'pki_files': sorted(k for k, v in bundle['pki_files'].items() if v),
            'api_key_included': 'api_key' in bundle,
        }, indent=2))
        return 0

    if args.cmd == 'inspect':
        bundle = read_bundle_file(Path(args.input), passphrase=args.passphrase)
        print(json.dumps(summary_of_bundle(bundle), indent=2))
        return 0

    if args.cmd == 'import':
        bundle = read_bundle_file(Path(args.input), passphrase=args.passphrase)
        if args.dry_run:
            print(json.dumps({'dry_run': True, 'valid': True, **summary_of_bundle(bundle, restore_pki=not args.no_pki)}, indent=2))
            return 0
        result = import_bundle(
            bundle,
            restore_pki=not args.no_pki,
            restore_tokens=not args.no_tokens,
            restore_telemetry=not args.no_telemetry,
            restore_api_key=not args.keep_api_key,
            apply_vpn=True,
        )
        if not args.no_restart:
            result['api_restarted'] = _restart_api_service()
        print(json.dumps(result, indent=2))
        return 0

    return 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except HTTPException as exc:
        print(f'ERROR ({exc.status_code}): {exc.detail}', file=sys.stderr)
        raise SystemExit(1)
