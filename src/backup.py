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

CLI usage (installed at /usr/local/sbin/vpnaas-backup):
  sudo vpnaas-backup export  /root/vpnaas-backup.json.gz
  sudo vpnaas-backup inspect /root/vpnaas-backup.json.gz
  sudo vpnaas-backup import  /root/vpnaas-backup.json.gz
"""
import argparse
import datetime
import gzip
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException

BACKUP_FORMAT = 'vpnaas-backup/v1'
OBJECT_KINDS = ('certs', 'sites', 'connections', 'groups', 'routes', 'users', 'policies')
PKI_KEYS = ('ca_cert_pem', 'ca_key_pem', 'server_cert_pem', 'server_key_pem', 'crl_pem')
DEFAULT_ENV_PATH = Path('/etc/vpnaas/backend.env')
DEFAULT_API_KEY_PATH = Path('/etc/vpnaas/api.key')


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
        os.replace(tmp, path)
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


def _read_optional_pem(path: Path):
    if not path.exists():
        return None
    return path.read_text(encoding='utf-8')


def _public_key_bytes(key_or_cert):
    pub = key_or_cert.public_key()
    return pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def export_bundle(
    *,
    include_pki: bool = True,
    include_tokens: bool = True,
    include_telemetry: bool = True,
    include_api_key: bool = False,
    env_path=None,
    api_key_path=None,
) -> dict:
    """Export all VPNaaS resources, PKI files, and operational state as a JSON-serializable dict."""
    import pki
    import pool
    import store

    env_file = _env_file_path(env_path)
    env_vals = _parse_env_file(env_file)
    try:
        pool_cidr = os.environ.get('VPNAAS_POOL_CIDR') or env_vals.get('VPNAAS_POOL_CIDR') or str(pool.network())
    except Exception:
        pool_cidr = os.environ.get('VPNAAS_POOL_CIDR') or env_vals.get('VPNAAS_POOL_CIDR') or ''

    data = {k: [] for k in OBJECT_KINDS}
    telemetry_rows = []
    token_rows = []
    with store.lock:
        for kind in OBJECT_KINDS:
            cur = store.db.execute('SELECT id, body FROM objects WHERE kind=? ORDER BY id', (kind,))
            for ident, body_json in cur.fetchall():
                item = json.loads(body_json)
                item['id'] = ident
                data[kind].append(item)
        if include_telemetry:
            cur = store.db.execute(
                'SELECT kind, resource_id, last_connected_at, last_seen_at, last_remote_host '
                'FROM telemetry ORDER BY kind, resource_id'
            )
            for kind, rid, lca, lsa, lrh in cur.fetchall():
                telemetry_rows.append({
                    'kind': kind,
                    'resource_id': rid,
                    'last_connected_at': lca,
                    'last_seen_at': lsa,
                    'last_remote_host': lrh,
                })
        if include_tokens:
            cur = store.db.execute(
                'SELECT id, name, token_hash, prefix, role, created_at, expires_at, revoked, last_used_at '
                'FROM tokens ORDER BY id'
            )
            for r in cur.fetchall():
                token_rows.append({
                    'id': r[0],
                    'name': r[1],
                    'token_hash': r[2],
                    'prefix': r[3],
                    'role': r[4],
                    'created_at': r[5],
                    'expires_at': r[6],
                    'revoked': int(r[7] or 0),
                    'last_used_at': r[8],
                })

    pki_files = {}
    if include_pki:
        pki_files = {
            'ca_cert_pem': _read_optional_pem(pki.ca_cert_path()),
            'ca_key_pem': _read_optional_pem(pki.ca_key_path()),
            'server_cert_pem': _read_optional_pem(pki.server_cert_path()),
            'server_key_pem': _read_optional_pem(pki.server_key_path()),
            'crl_pem': _read_optional_pem(pki.crl_path()),
        }

    bundle = {
        'format': BACKUP_FORMAT,
        'schema_version': store.SCHEMA_VERSION,
        'exported_at': _now_utc_iso(),
        'gateway': {
            'pool_cidr': pool_cidr,
            'public_ip': os.environ.get('VPNAAS_PUBLIC_IP') or env_vals.get('VPNAAS_PUBLIC_IP', ''),
            'lan_cidr': os.environ.get('VPNAAS_LAN_CIDR') or env_vals.get('VPNAAS_LAN_CIDR', ''),
        },
        'counts': {k: len(data[k]) for k in OBJECT_KINDS},
        'data': data,
        'telemetry': telemetry_rows,
        'tokens': token_rows,
        'pki_files': pki_files,
    }
    if include_api_key:
        kp = _api_key_file_path(api_key_path)
        if kp.exists():
            raw_key = kp.read_text(encoding='utf-8').strip()
            if raw_key:
                bundle['api_key'] = raw_key
    return bundle


def validate_bundle(bundle: dict, *, restore_pki: bool = True) -> dict:
    """Strictly validate backup structure, IDs, VIP pool compatibility, and PKI PEM pairs."""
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

    # Validate target VIP pool and user VIP leases
    gw = bundle.get('gateway') or {}
    if not isinstance(gw, dict):
        raise HTTPException(422, 'Field gateway harus berupa object')
    pool_cidr = (gw.get('pool_cidr') or '').strip()
    if pool_cidr:
        old_env = os.environ.get('VPNAAS_POOL_CIDR')
        try:
            os.environ['VPNAAS_POOL_CIDR'] = pool_cidr
            target_pool = pool.network()
            pool_cidr = str(target_pool)
        except Exception as exc:
            raise HTTPException(422, f'gateway.pool_cidr tidak valid: {exc}')
        finally:
            if old_env is None:
                os.environ.pop('VPNAAS_POOL_CIDR', None)
            else:
                os.environ['VPNAAS_POOL_CIDR'] = old_env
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

    # Validate PKI PEM material before touching disk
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
            try:
                cert_obj = x509.load_pem_x509_certificate(ca_c.encode('utf-8'))
                key_obj = serialization.load_pem_private_key(ca_k.encode('utf-8'), password=None)
                if _public_key_bytes(cert_obj) != _public_key_bytes(key_obj):
                    raise ValueError('CA cert and key mismatch')
            except Exception as exc:
                raise HTTPException(422, f'PKI CA cert/key tidak valid: {exc}')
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
    restore_tokens: bool = True,
    restore_telemetry: bool = True,
    restore_api_key: bool = False,
    apply_vpn: bool = True,
    env_path=None,
    api_key_path=None,
) -> dict:
    """Atomically restore all VPNaaS resources, PKI files, pool, telemetry, and tokens."""
    import pki
    import pool
    import store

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

    with store.lock:
        # Capture previous disk state for full rollback if apply/commit fails.
        prev_env_bytes = env_file.read_bytes() if env_file.exists() else None
        prev_pool_env = os.environ.get('VPNAAS_POOL_CIDR')
        prev_api_key_bytes = key_file.read_bytes() if key_file.exists() else None
        prev_pki_bytes = {k: (p.read_bytes() if p.exists() else None) for k, (p, _) in pki_targets.items()}

        pki_restored = []
        api_key_restored = False
        try:
            # 1. Restore VIP pool env before pool.migrate() & vpn.apply()
            if parsed['pool_cidr']:
                os.environ['VPNAAS_POOL_CIDR'] = parsed['pool_cidr']
                if env_file.exists():
                    _update_env_key(env_file, 'VPNAAS_POOL_CIDR', parsed['pool_cidr'])

            # 2. Restore PKI files atomically
            if restore_pki and parsed['pki_files']:
                for k, (target_path, mode) in pki_targets.items():
                    pem = parsed['pki_files'].get(k)
                    if pem:
                        _atomic_write_bytes(target_path, pem.encode('utf-8'), mode=mode)
                        pki_restored.append(k)
                    elif k == 'crl_pem' and 'ca_cert_pem' in parsed['pki_files'] and target_path.exists():
                        # Remove stale CRL from a different CA when restoring CA without CRL.
                        target_path.unlink()

            # 3. Optionally restore /etc/vpnaas/api.key (CLI mode)
            if restore_api_key and parsed['api_key']:
                key_val = parsed['api_key'].strip()
                if key_val:
                    _atomic_write_bytes(key_file, (key_val + '\n').encode('utf-8'), mode=0o600)
                    api_key_restored = True

            # 4. Restore SQLite tables inside one transaction preserving exact IDs
            store.db.execute('DELETE FROM objects')
            for kind in OBJECT_KINDS:
                for ident, body in parsed['objects'][kind]:
                    store.db.execute(
                        'INSERT INTO objects(id, kind, body) VALUES(?,?,?)',
                        (ident, kind, json.dumps(body)),
                    )
            _sync_sqlite_sequence(store.db, 'objects')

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
                    store.db.execute(
                        'INSERT INTO tokens(id, name, token_hash, prefix, role, created_at, expires_at, revoked, last_used_at) '
                        'VALUES(?,?,?,?,?,?,?,?,?)',
                        (
                            tk['id'], tk['name'], tk['token_hash'], tk['prefix'], tk['role'],
                            tk.get('created_at'), tk.get('expires_at'), int(tk.get('revoked', 0)), tk.get('last_used_at'),
                        ),
                    )
                _sync_sqlite_sequence(store.db, 'tokens')

            # Validate VIP leases inside the transaction (without premature commit before vpn.apply()).
            # If any legacy user lacks virtual_ip or extra_virtual_ips, allocate them cleanly before apply.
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

            # 5. Apply strongSwan credentials, swanctl.conf, nftables, and static routes
            if apply_vpn and os.environ.get('VPNAAS_DRY_RUN') != '1':
                if pki_restored:
                    pki.reload_creds()
                from vpn import apply
                apply()

            store.audit('import', 'backup', None)
            store.db.commit()
        except Exception:
            store.db.rollback()
            # Roll back disk files & env var cleanly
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


def summary_of_bundle(bundle: dict) -> dict:
    """Non-secret inspection summary of a backup bundle."""
    parsed = validate_bundle(bundle, restore_pki=True)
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


def read_bundle_file(path: Path) -> dict:
    raw = Path(path).read_bytes()
    if raw[:2] == b'\x1f\x8b':
        raw = gzip.decompress(raw)
    return json.loads(raw.decode('utf-8'))


def write_bundle_file(path: Path, bundle: dict):
    out = Path(path)
    payload = (json.dumps(bundle, indent=2, sort_keys=False) + '\n').encode('utf-8')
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
    # Ensure sibling backend modules are importable even when invoked directly from repo checkout.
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

    p_imp = sub.add_parser('import', help='Atomically import & apply a VPNaaS backup bundle')
    p_imp.add_argument('input', help='Backup file path (.json.gz or .json)')
    p_imp.add_argument('--no-pki', action='store_true', help='Do not overwrite gateway PKI files')
    p_imp.add_argument('--no-tokens', action='store_true', help='Do not overwrite API tokens')
    p_imp.add_argument('--no-telemetry', action='store_true', help='Do not overwrite telemetry')
    p_imp.add_argument('--keep-api-key', action='store_true', help='Keep current /etc/vpnaas/api.key instead of restoring from backup')
    p_imp.add_argument('--no-restart', action='store_true', help='Do not restart vpnaas-api.service after import')
    p_imp.add_argument('--dry-run', action='store_true', help='Validate bundle only without modifying DB/PKI')

    p_ins = sub.add_parser('inspect', help='Validate and show non-secret summary of a backup file')
    p_ins.add_argument('input', help='Backup file path (.json.gz or .json)')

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
        write_bundle_file(out, bundle)
        print(json.dumps({
            'exported': True,
            'file': str(out),
            'counts': bundle['counts'],
            'pool_cidr': bundle['gateway']['pool_cidr'],
            'pki_files': sorted(k for k, v in bundle['pki_files'].items() if v),
            'api_key_included': 'api_key' in bundle,
        }, indent=2))
        return 0

    if args.cmd == 'inspect':
        bundle = read_bundle_file(Path(args.input))
        print(json.dumps(summary_of_bundle(bundle), indent=2))
        return 0

    if args.cmd == 'import':
        bundle = read_bundle_file(Path(args.input))
        if args.dry_run:
            print(json.dumps({'dry_run': True, 'valid': True, **summary_of_bundle(bundle)}, indent=2))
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
