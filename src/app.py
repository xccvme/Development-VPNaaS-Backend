import datetime
import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal, Optional

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from auth import (
    authorize,
    clear_actor,
    create_token,
    list_tokens,
    require_admin,
    require_operator,
    require_readonly,
    revoke_token,
)
from store import (
    DEFAULT_ESP_LIFETIME,
    DEFAULT_IKE_LIFETIME,
    FIPS_PROFILE,
    audit,
    check_cert_san_unique,
    crypto_profile,
    db,
    delete_telemetry,
    detach_site_peers,
    detect_identity_collisions,
    effective_user_cidrs,
    effective_user_policy,
    effective_user_site_ids,
    esp_has_pfs,
    fips_mode,
    get,
    lock,
    public,
    rows,
    site_effective_subnets,
    sync_site_peers,
    ts_split,
    validate,
    vpc_cidrs,
)

API_VERSION = '2.0.0'
_LOG_REDACT = re.compile(
    r'(?i)(secret|password|passphrase|psk|x-api-key|x-p12-passphrase|x-backup-passphrase|authorization|bearer|vpnaas_[A-Za-z0-9_-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)(\s*[:=]\s*[^\s,;"]+)?'
)
_DISALLOWED_FIPS_PLUGINS = {
    'md4', 'md5', 'sha1', 'sha2', 'sha3', 'rc2', 'des', 'blowfish', 'camellia',
    'aes', 'aesni', 'gcm', 'ctr', 'ccm', 'cmac', 'xcbc', 'hmac', 'gmp',
    'curve25519', 'chapoly', 'random', 'drbg', 'rdrand', 'af-alg', 'gcrypt',
    'botan', 'wolfssl', 'ml', 'mgf1', 'kdf', 'fips-prf',
    'eap-md5', 'eap-mschapv2', 'test-vectors',
}
_FIPS_HOST_CACHE = {'ts': 0.0, 'data': None}


@asynccontextmanager
async def lifespan(_app):
    import sessions
    sessions.start()
    try:
        yield
    finally:
        await sessions.stop()


_public_docs = os.environ.get('VPNAAS_PUBLIC_DOCS') == '1'
app = FastAPI(
    title='VPNaaS Backend API',
    version=API_VERSION,
    lifespan=lifespan,
    docs_url='/docs' if _public_docs else None,
    redoc_url='/redoc' if _public_docs else None,
    openapi_url='/openapi.json' if _public_docs else None,
)


_MAX_BODY_BYTES = 2 * 1024 * 1024
_MAX_BACKUP_BODY_BYTES = 16 * 1024 * 1024


class _BodySizeLimitMiddleware:
    """Enforce max request body size on BOTH Content-Length AND chunked/streaming transfers (API-03 / NEW9-R-04)."""

    def __init__(self, asgi_app):
        self.asgi_app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope.get('type') != 'http':
            return await self.asgi_app(scope, receive, send)
        clear_actor()
        path = scope.get('path') or ''
        max_len = _MAX_BACKUP_BODY_BYTES if path == '/api/backup/import' else _MAX_BODY_BYTES
        has_cl = False
        for k, v in scope.get('headers') or ():
            if k.lower() == b'content-length':
                has_cl = True
                try:
                    if int(v.decode('ascii').strip()) > max_len:
                        resp = JSONResponse({'detail': 'Request body too large'}, status_code=413)
                        return await resp(scope, receive, send)
                except ValueError:
                    pass
        try:
            # For chunked / streaming mutations without Content-Length, enforce cap upfront before FastAPI reads JSON.
            if not has_cl and (scope.get('method') or '').upper() in ('POST', 'PUT', 'PATCH'):
                chunks = []
                total = 0
                while True:
                    msg = await receive()
                    if msg.get('type') == 'http.disconnect':
                        break
                    chunk = msg.get('body') or b''
                    total += len(chunk)
                    if total > max_len:
                        resp = JSONResponse({'detail': 'Request body too large'}, status_code=413)
                        return await resp(scope, receive, send)
                    if chunk:
                        chunks.append(chunk)
                    if not msg.get('more_body', False):
                        break
                buffered = b''.join(chunks)
                sent_body = False

                async def replay_receive():
                    nonlocal sent_body
                    if not sent_body:
                        sent_body = True
                        return {'type': 'http.request', 'body': buffered, 'more_body': False}
                    return await receive()

                return await self.asgi_app(scope, replay_receive, send)
            return await self.asgi_app(scope, receive, send)
        finally:
            clear_actor()


app.add_middleware(_BodySizeLimitMiddleware)


@app.exception_handler(RequestValidationError)
async def sanitized_validation(request, exc):
    return JSONResponse({'detail': 'Invalid request'}, status_code=422)


def apply_configuration():
    if os.environ.get('VPNAAS_DRY_RUN') != '1':
        from vpn import apply
        apply()


def _check_delete_references(kind: str, ident: int):
    if kind == 'sites':
        for u in rows('users'):
            if ident in u.get('allowed_sites', []):
                raise HTTPException(409, f"Site masih dipakai oleh user '{u['username']}'")
        for g in rows('groups'):
            if ident in g.get('allowed_sites', []):
                raise HTTPException(409, f"Site masih dipakai oleh group '{g['name']}'")
        for r in rows('routes'):
            if r.get('site_id') == ident:
                raise HTTPException(409, f"Site masih dipakai oleh route '{r['name']}'")
        for p in rows('policies'):
            if (p.get('source_type') == 'site' and p.get('source_ref') == ident) or (
                p.get('destination_type') == 'site' and p.get('destination_ref') == ident
            ):
                raise HTTPException(409, f"Site masih dipakai oleh policy '{p['name']}'")
    elif kind == 'groups':
        for u in rows('users'):
            if ident in u.get('groups', []):
                raise HTTPException(409, f"Group masih dipakai oleh user '{u['username']}'")
        for p in rows('policies'):
            if p.get('source_type') == 'group' and p.get('source_ref') == ident:
                raise HTTPException(409, f"Group masih dipakai oleh policy '{p['name']}'")
    elif kind == 'users':
        for p in rows('policies'):
            if p.get('source_type') == 'user' and p.get('source_ref') == ident:
                raise HTTPException(409, f"User masih dipakai oleh policy '{p['name']}'")


def with_connection_runtime(result):
    hubs = [r for r in result if r.get('topology') == 'hub']
    directs = [r for r in result if r.get('topology', 'direct') != 'hub']
    if hubs:
        from runtime import hub_runtime
        rt = hub_runtime(hubs)
        for r in hubs:
            for side in ('site_a', 'site_b'):
                r[side] = dict(r[side], **rt[r['id']][side])
    if directs:
        from runtime import direct_runtime
        drt = direct_runtime(directs)
        for r in directs:
            r.update(drt[r['id']])
    return result


def with_site_runtime(result):
    if not result:
        return result
    from runtime import site_runtime
    from vpn import site_local_ts
    with lock:
        all_sites = rows('sites')
        all_users = rows('users')
        all_groups = rows('groups')
        all_policies = rows('policies')
        all_routes = rows('routes')
    rt_all = site_runtime(all_sites)
    site_by_id = {x['id']: x for x in all_sites}
    out = []
    for s in result:
        lts = site_local_ts(s, sites=all_sites, users=all_users, groups=all_groups, policies=all_policies, routes=all_routes)
        eff_subs = site_effective_subnets(s, all_routes)
        peer_details = []
        for pid in s.get('peer_sites', []):
            peer = site_by_id.get(pid)
            if not peer:
                continue
            prt = rt_all.get(pid) or {}
            peer_details.append({
                'id': pid,
                'name': peer['name'],
                'subnets_list': site_effective_subnets(peer, all_routes),
                'online': prt.get('online'),
                'status': prt.get('status', 'unknown'),
                'last_connected_at': prt.get('last_connected_at'),
            })
        st = rt_all.get(s['id']) or site_runtime([s])[s['id']]
        hub_lts_list = ts_split(lts)
        live_lts = st.get('live_local_ts') or []
        if st.get('online') is True:
            live_nets = []
            for c in live_lts:
                try:
                    live_nets.append(ipaddress.IPv4Network(c, strict=False))
                except ValueError:
                    pass
            pending_lts = []
            for c in hub_lts_list:
                try:
                    cn = ipaddress.IPv4Network(c, strict=False)
                    if not any(cn.subnet_of(ln) for ln in live_nets):
                        pending_lts.append(c)
                except ValueError:
                    pass
            ts_in_sync = len(pending_lts) == 0
        else:
            pending_lts = []
            ts_in_sync = True
        out.append(dict(
            s,
            local_ts=s.get('local_ts', ''),
            start_action=s.get('start_action', 'none'),
            ike_lifetime=s.get('ike_lifetime', DEFAULT_IKE_LIFETIME),
            esp_lifetime=s.get('esp_lifetime', DEFAULT_ESP_LIFETIME),
            subnets_list=ts_split(s.get('subnets', '')),
            effective_subnets=eff_subs,
            hub_local_ts=lts,
            hub_local_ts_list=hub_lts_list,
            ts_in_sync=ts_in_sync,
            pending_local_ts=pending_lts,
            peer_site_details=peer_details,
            **st,
        ))
    return out


def _user_access_summary(user, eff_site_ids):
    has_vpc = bool(user.get('allow_vpc'))
    all_sites = bool(user.get('allow_all_sites'))
    has_sites = bool(eff_site_ids or user.get('allowed_sites'))
    has_custom = bool(user.get('allowed_cidrs') or user.get('groups'))
    if all_sites and has_vpc:
        return 'all_sites_and_vpc'
    if all_sites:
        return 'all_sites'
    if has_vpc and has_sites:
        return 'vpc_and_sites'
    if has_vpc:
        return 'vpc_only'
    if has_sites and not has_custom:
        return 'sites_only'
    if has_sites:
        return 'custom_and_sites'
    return 'custom'


def with_user_effective(result):
    if not result:
        return result
    with lock:
        g_rows = rows('groups')
        s_rows = rows('sites')
        r_rows = rows('routes')
        p_rows = rows('policies')
    out = []
    for u in result:
        eff_cidrs = effective_user_cidrs(u, g_rows, s_rows, r_rows, policies=p_rows)
        eff_sites = sorted(effective_user_site_ids(u, g_rows, s_rows, policies=p_rows))
        eff_mode, eff_max = effective_user_policy(u, g_rows)
        out.append(dict(
            u,
            effective_cidrs=eff_cidrs,
            effective_site_ids=eff_sites,
            effective_traffic_mode=eff_mode,
            effective_max_sessions=eff_max,
            access_summary=_user_access_summary(u, eff_sites),
        ))
    return out


def decorate(kind, row):
    if kind == 'connections':
        return with_connection_runtime([row])[0]
    if kind == 'sites':
        return with_site_runtime([row])[0]
    if kind == 'users':
        return with_user_effective([row])[0]
    return row


def _snapshot_site_ts():
    """Capture {site_id: (frozenset(local_ts), frozenset(effective_subnets))} across enabled sites."""
    from vpn import site_local_ts
    all_sites = rows('sites')
    if not all_sites:
        return {}
    all_users = rows('users')
    all_groups = rows('groups')
    all_policies = rows('policies')
    all_routes = rows('routes')
    snap = {}
    for s in all_sites:
        if not s.get('enabled', True):
            continue
        lts = site_local_ts(s, sites=all_sites, users=all_users, groups=all_groups, policies=all_policies, routes=all_routes)
        snap[s['id']] = (frozenset(ts_split(lts)), frozenset(site_effective_subnets(s, all_routes)))
    return snap


def _snapshot_user_cidrs():
    """Capture {user_id: (user_row, frozenset(effective_user_cidrs))} across enabled C2S users."""
    all_users = rows('users')
    if not all_users:
        return {}
    all_groups = rows('groups')
    all_sites = rows('sites')
    all_routes = rows('routes')
    all_policies = rows('policies')
    snap = {}
    for u in all_users:
        if not u.get('enabled', True):
            continue
        snap[u['id']] = (u, frozenset(effective_user_cidrs(u, all_groups, all_sites, all_routes, policies=all_policies)))
    return snap


def _revoke_changed_users(before_users, after_users):
    """Revoke ONLY C2S users whose effective traffic selectors changed after a policy mutation (NEW-S-12)."""
    for uid, (u_row, before_cidrs) in before_users.items():
        after_entry = after_users.get(uid)
        if not after_entry or after_entry[1] != before_cidrs:
            _call_revoke('users', uid, row=u_row)


def _call_revoke(kind: str, ident: int, row=None):
    """Invoke vpn.revoke passing `row` when supported (keeps compatibility with 2-arg test stubs)."""
    import inspect
    from vpn import revoke
    if row is not None and 'row' in inspect.signature(revoke).parameters:
        return revoke(kind, ident, row=row)
    return revoke(kind, ident)


def _site_update_needs_revoke(previous: dict, data: dict) -> bool:
    """Terminate a site SA ONLY when tunnel parameters or traffic selectors actually changed.

    Metadata-only updates (name, description, nat) leave healthy S2S tunnels undisturbed.
    """
    structural = (
        'address', 'ike_id', 'auth_method', 'psk', 'cert_id', 'enabled',
        'encap', 'start_action', 'dpd_delay', 'ike_lifetime', 'esp_lifetime',
        'ike_proposals', 'esp_proposals', 'allow_vpc',
    )
    if any(previous.get(k) != data.get(k) for k in structural):
        return True
    if set(ts_split(previous.get('subnets', ''))) != set(ts_split(data.get('subnets', ''))):
        return True
    if set(ts_split(previous.get('local_ts', ''))) != set(ts_split(data.get('local_ts', ''))):
        return True
    if set(previous.get('peer_sites', [])) != set(data.get('peer_sites', [])):
        return True
    return False


def _revoke_changed_sites(before_ts, after_ts, already_revoked=None):
    """Revoke ONLY sites whose Hub local_ts or effective_subnets actually changed.

    Unaffected sites stay completely up; affected Zero-Touch sites renegotiate their new TS.
    """
    revoked = set(already_revoked or ())
    for sid, (after_lts, after_rts) in after_ts.items():
        if sid in revoked or sid not in before_ts:
            continue
        before_lts, before_rts = before_ts[sid]
        if before_lts != after_lts or before_rts != after_rts:
            _call_revoke('sites', sid)
            revoked.add(sid)


def _rekey_changed_sites(before_ts, after_ts, skip_sites=None):
    """Non-disruptively propagate updated Hub local_ts via Make-Before-Break CHILD_SA (preserves active IKE SA)."""
    import inspect
    from vpn import rekey_site_child
    skip = set(skip_sites or ())
    accepts_desired = 'desired_local_ts' in inspect.signature(rekey_site_child).parameters
    for sid, (after_lts, after_rts) in after_ts.items():
        if sid in skip or sid not in before_ts:
            continue
        before_lts, before_rts = before_ts[sid]
        if before_lts != after_lts or before_rts != after_rts:
            if accepts_desired:
                rekey_site_child(sid, desired_local_ts=sorted(after_lts))
            else:
                rekey_site_child(sid)


def _auto_revoke_bound_cert(previous: dict, owner_kind: str, owner_id: int) -> bool:
    """Mark a leaf cert bound to a deleted user or site as revoked inside the active DB transaction.

    Caller rebuilds CRL ONLY after `db.commit()` succeeds so a rollback never leaves a phantom CRL entry (NEW9-S-05).
    """
    cid = previous.get('cert_id')
    if not cid:
        return False
    try:
        cert = get('certs', int(cid))
    except HTTPException:
        return False
    if cert.get('revoked'):
        return False
    cert['revoked'] = True
    cert['revoked_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    body = {k: v for k, v in cert.items() if k != 'id'}
    db.execute('UPDATE objects SET body=? WHERE id=?', (json.dumps(body), int(cid)))
    audit(
        'auto_revoke',
        'certs',
        int(cid),
        detail={'name': cert.get('name'), 'serial': cert.get('serial'), 'reason': f'{owner_kind}_deleted', 'owner_id': owner_id},
    )
    return True


def _rebuild_crl_post_commit():
    """Rebuild and reload CRL after DB commit succeeds (best-effort; never corrupts committed DB state)."""
    import pki
    try:
        if pki.ca_key_path().exists() and pki.ca_cert_path().exists():
            revoked_rows = [c for c in rows('certs') if c.get('revoked')]
            pki.rebuild_crl(revoked_rows, reload=(os.environ.get('VPNAAS_DRY_RUN') != '1'))
    except Exception as exc:
        import sys
        print(f'[vpnaas-crl] post-commit CRL rebuild failed: {exc}', file=sys.stderr, flush=True)


def _prepare_inline_cert(kind: str, body: dict, previous: dict = None):
    """Validate optional atomic inline `create_cert` spec on sites/users POST/PUT."""
    if not isinstance(body, dict) or 'create_cert' not in body or body['create_cert'] is None:
        return body, None
    if kind not in ('sites', 'users'):
        raise HTTPException(422, 'Unknown fields')
    spec = body['create_cert']
    if not isinstance(spec, dict):
        raise HTTPException(422, 'create_cert harus berupa object JSON')
    if set(spec) - {'name', 'san', 'validity_days', 'no_expiration'}:
        raise HTTPException(422, 'Unknown fields in create_cert')
    clean = {k: v for k, v in body.items() if k != 'create_cert'}
    if clean.get('cert_id') is not None:
        raise HTTPException(422, 'Jangan isi cert_id dan create_cert secara bersamaan')
    effective_auth = clean.get('auth_method') or (previous or {}).get('auth_method') or (
        'psk' if kind == 'sites' else 'eap-mschapv2'
    )
    allowed_auth = ('pubkey',) if kind == 'sites' else ('pubkey', 'eap-tls')
    if effective_auth not in allowed_auth:
        raise HTTPException(422, f'create_cert hanya berlaku untuk auth_method {"/".join(allowed_auth)}')
    from store import safe
    base_name = (
        clean.get('name') or (previous or {}).get('name')
        if kind == 'sites' else
        clean.get('username') or (previous or {}).get('username')
    )
    raw_cname = spec.get('name') or (f'{base_name}-cert' if base_name else '')
    try:
        cname = safe(raw_cname)
    except ValueError:
        raise HTTPException(422, 'create_cert.name wajib (A-Z a-z 0-9 _ @ . : -)')
    raw_san = spec.get('san') or (f'{base_name}@vpnaas' if base_name else f'{cname}@vpnaas')
    ex_owner = (kind, previous['id']) if (previous and previous.get('id')) else None
    csan = check_cert_san_unique(raw_san, exclude_owner=ex_owner)
    no_exp = spec.get('no_expiration', False)
    if type(no_exp) is not bool:
        raise HTTPException(422, 'create_cert.no_expiration harus boolean')
    if no_exp and fips_mode():
        raise HTTPException(422, 'create_cert.no_expiration tidak diizinkan saat VPNAAS_FIPS_MODE=1')
    validity_days = None if no_exp else spec.get('validity_days', 365)
    if not no_exp:
        if type(validity_days) is not int or not 1 <= validity_days <= 3650:
            raise HTTPException(422, 'create_cert.validity_days harus integer 1..3650 (atau set no_expiration=true)')
    return clean, {
        'name': cname,
        'san': csan,
        'target_type': 'site' if kind == 'sites' else 'user',
        'validity_days': validity_days,
        'no_expiration': no_exp,
    }


def _insert_inline_cert(cert_spec: dict) -> int:
    """Issue and insert a leaf X.509 cert inside an active DB transaction."""
    import pki
    cert_pem, key_pem, meta = pki.issue_leaf_cert(
        cert_spec['name'],
        cert_spec['san'],
        target_type=cert_spec['target_type'],
        validity_days=cert_spec['validity_days'],
        no_expiration=cert_spec['no_expiration'],
    )
    record = {
        'name': cert_spec['name'],
        'san': cert_spec['san'],
        'target_type': cert_spec['target_type'],
        'revoked': False,
        'revoked_at': None,
        'cert_pem': cert_pem,
        'private_key_pem': key_pem,
        **meta,
    }
    cur = db.execute('INSERT INTO objects(kind,body) VALUES(?,?)', ('certs', json.dumps(record)))
    cid = cur.lastrowid
    audit('issue', 'certs', cid, detail={'name': cert_spec['name'], 'san': cert_spec['san'], 'target_type': cert_spec['target_type']})
    return cid


def _probe_fips_host(refresh: bool = False) -> dict:
    """Cached (30s) inspection of OS kernel, OpenSSL, strongSwan, and Python cryptography FIPS posture."""
    dry_run = os.environ.get('VPNAAS_DRY_RUN') == '1'
    now = time.monotonic()
    if (
        not dry_run
        and not refresh
        and _FIPS_HOST_CACHE['data'] is not None
        and (now - _FIPS_HOST_CACHE['ts']) < 30.0
    ):
        return _FIPS_HOST_CACHE['data']

    # 1. Linux kernel FIPS mode
    kernel_fips = False
    kernel_raw = 'unavailable'
    try:
        p = Path('/proc/sys/crypto/fips_enabled')
        if p.exists():
            kernel_raw = p.read_text(encoding='utf-8').strip()
            kernel_fips = (kernel_raw == '1')
    except Exception:
        pass

    # 2. Python cryptography OpenSSL FIPS mode
    py_fips = False
    py_openssl = 'unknown'
    try:
        from cryptography.hazmat.backends import default_backend
        be = default_backend()
        py_fips = bool(getattr(be, '_fips_enabled', False))
        py_openssl = str(be.openssl_version_text())
    except Exception:
        pass

    # 3. System OpenSSL FIPS provider + MD5 enforcement check
    openssl_fips = False
    openssl_detail = 'dry-run' if dry_run else 'not checked'
    if not dry_run:
        try:
            proc = subprocess.run(['openssl', 'list', '-providers'], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                out = proc.stdout
                has_provider = ('name: OpenSSL FIPS Provider' in out) or ('\n  fips\n' in out and 'status: active' in out)
                if has_provider:
                    md5_chk = subprocess.run(['openssl', 'dgst', '-md5'], input='', capture_output=True, text=True, timeout=5)
                    md5_blocked = (md5_chk.returncode != 0)
                    openssl_fips = md5_blocked
                    openssl_detail = 'fips provider active (md5 blocked)' if md5_blocked else 'fips provider loaded but default properties still permit md5'
                else:
                    openssl_detail = 'default provider only'
            else:
                openssl_detail = 'openssl list failed'
        except Exception as exc:
            openssl_detail = str(exc)

    # 4. strongSwan loaded plugins (strict allowlist: openssl must be loaded and no non-FIPS crypto plugin loaded)
    sw_fips = False
    sw_disallowed = []
    sw_detail = 'dry-run' if dry_run else 'unavailable'
    if not dry_run:
        try:
            proc = subprocess.run(['swanctl', '--stats'], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                m = re.search(r'loaded plugins:\s*(.+)', proc.stdout, re.I)
                if m:
                    loaded = [tok.strip().lower() for tok in m.group(1).split() if tok.strip()]
                    sw_disallowed = sorted(set(loaded) & _DISALLOWED_FIPS_PLUGINS)
                    sw_fips = ('openssl' in loaded) and (len(sw_disallowed) == 0)
                    sw_detail = 'openssl-only' if sw_fips else f'non-approved plugins loaded ({len(sw_disallowed)})'
        except Exception as exc:
            sw_detail = str(exc)

    result = {
        'kernel_fips': kernel_fips,
        'kernel_raw': kernel_raw,
        'py_fips': py_fips,
        'py_openssl': py_openssl,
        'openssl_fips': openssl_fips,
        'openssl_detail': openssl_detail,
        'sw_fips': sw_fips,
        'sw_disallowed': sw_disallowed,
        'sw_detail': sw_detail,
    }
    if not dry_run:
        _FIPS_HOST_CACHE['ts'] = now
        _FIPS_HOST_CACHE['data'] = result
    return result


def _compute_fips_status(refresh: bool = False) -> dict:
    """Inspect real host & runtime FIPS state (never hardcode fips_compliant=True)."""
    host = _probe_fips_host(refresh=refresh)

    # 5. Active EAP-MSCHAPv2 accounts (MD4/DES, non-approved), legacy non-PFS S2S, & app configuration
    with lock:
        mschap_count = sum(
            1 for u in rows('users')
            if u.get('enabled', True) and u.get('auth_method', 'eap-mschapv2') == 'eap-mschapv2'
        )
        legacy_conn_count = sum(1 for c in rows('connections') if c.get('enabled', True))
        non_pfs_site_count = sum(
            1 for s in rows('sites')
            if s.get('enabled', True) and any(
                not esp_has_pfs(tok) for tok in str(s.get('esp_proposals', '')).split(',') if tok.strip()
            )
        )
    non_pfs_total = legacy_conn_count + non_pfs_site_count
    app_fips = fips_mode()
    prof = crypto_profile()
    prof_ok = prof in ('fips', 'cnsa')

    compliant = bool(
        host['kernel_fips']
        and host['openssl_fips']
        and host['sw_fips']
        and host['py_fips']
        and mschap_count == 0
        and non_pfs_total == 0
        and app_fips
        and prof_ok
    )
    return {
        'fips_compliant': compliant,
        'app_fips_mode': app_fips,
        'crypto_profile': prof,
        'checks': {
            'kernel_fips_enabled': {'ok': host['kernel_fips'], 'value': host['kernel_raw']},
            'openssl_fips_provider': {'ok': host['openssl_fips'], 'detail': host['openssl_detail']},
            'strongswan_fips_plugins': {'ok': host['sw_fips'], 'detail': host['sw_detail'], 'disallowed_plugins': host['sw_disallowed']},
            'python_cryptography_fips': {'ok': host['py_fips'], 'openssl': host['py_openssl']},
            'no_active_eap_mschapv2': {'ok': mschap_count == 0, 'active_mschapv2_users': mschap_count},
            'no_active_legacy_non_pfs': {
                'ok': non_pfs_total == 0,
                'active_legacy_connections': legacy_conn_count,
                'active_non_pfs_sites': non_pfs_site_count,
            },
            'app_fips_mode_enabled': {'ok': app_fips, 'value': '1' if app_fips else '0'},
            'crypto_profile_fips': {'ok': prof_ok, 'value': prof},
        },
    }


def register(kind):
    def listing():
        with lock:
            result = [public(r) for r in rows(kind)]
            certs_snapshot = rows('certs') if kind == 'users' else None
        if kind == 'connections':
            return with_connection_runtime(result)
        if kind == 'sites':
            return with_site_runtime(result)
        if kind == 'users':
            from runtime import user_runtime
            runtime = user_runtime(result, certs=certs_snapshot)
            result = [dict(user, **runtime[user['id']]) for user in with_user_effective(result)]
        return result

    def detail(ident: int):
        with lock:
            row = public(get(kind, ident))
            certs_snapshot = rows('certs') if kind == 'users' else None
        if kind == 'users':
            from runtime import user_runtime
            row = with_user_effective([row])[0]
            return dict(row, **user_runtime([row], certs=certs_snapshot)[row['id']])
        if kind == 'connections':
            return with_connection_runtime([row])[0]
        if kind == 'sites':
            return with_site_runtime([row])[0]
        return row

    def create(body: dict):
        from network import configuration_lock
        with configuration_lock(), lock:
            before_ts = _snapshot_site_ts()
            before_users = _snapshot_user_cidrs() if kind == 'policies' else None
            clean_body, cert_spec = _prepare_inline_cert(kind, body)
            data = validate(kind, clean_body, inline_cert_pending=bool(cert_spec))
            try:
                if cert_spec:
                    data['cert_id'] = _insert_inline_cert(cert_spec)
                cur = db.execute('INSERT INTO objects(kind,body) VALUES(?,?)', (kind, json.dumps(data)))
                ident = cur.lastrowid
                changed_peers = []
                if kind == 'sites' and data.get('peer_sites'):
                    changed_peers = sync_site_peers(ident, data['peer_sites'])
                apply_configuration()
                after_ts = _snapshot_site_ts()
                revoked_sites = set()
                if changed_peers:
                    for pid in changed_peers:
                        _call_revoke('sites', pid)
                        revoked_sites.add(pid)
                if kind == 'sites' and data.get('enabled', True):
                    for u in rows('users'):
                        if u.get('allow_all_sites'):
                            _call_revoke('users', u['id'], row=u)
                if kind == 'policies' and before_users is not None:
                    _revoke_changed_users(before_users, _snapshot_user_cidrs())
                if kind == 'routes':
                    if data.get('site_id'):
                        g_rows = rows('groups')
                        s_rows = rows('sites')
                        for u in rows('users'):
                            if u.get('allow_all_sites') or data['site_id'] in effective_user_site_ids(u, g_rows, s_rows):
                                _call_revoke('users', u['id'], row=u)
                        _revoke_changed_sites(before_ts, after_ts, already_revoked=revoked_sites)
                    else:
                        # Local static route: non-disruptive CHILD_SA rekey only; never drop active S2S IKE SAs!
                        _rekey_changed_sites(before_ts, after_ts)
                else:
                    _revoke_changed_sites(before_ts, after_ts, already_revoked=revoked_sites)
                audit('create', kind, ident, detail={'name': data.get('username') or data.get('name')})
                db.commit()
                return decorate(kind, public(dict(data, id=ident)))
            except Exception:
                db.rollback()
                raise

    def update(ident: int, body: dict):
        from network import configuration_lock
        with configuration_lock(), lock:
            before_ts = _snapshot_site_ts()
            before_users = _snapshot_user_cidrs() if kind == 'policies' else None
            previous = get(kind, ident)
            clean_body, cert_spec = _prepare_inline_cert(kind, body, previous)
            data = validate(kind, clean_body, previous, inline_cert_pending=bool(cert_spec))
            try:
                if cert_spec:
                    data['cert_id'] = _insert_inline_cert(cert_spec)
                db.execute('UPDATE objects SET body=? WHERE id=?', (json.dumps(data), ident))
                changed_peers = []
                if kind == 'sites':
                    changed_peers = sync_site_peers(ident, data.get('peer_sites', []))
                apply_configuration()
                after_ts = _snapshot_site_ts()
                revoked_sites = set()
                if kind == 'users':
                    _call_revoke('users', ident, row=previous)
                elif kind == 'connections':
                    _call_revoke('connections', ident, row=previous)
                elif kind == 'sites':
                    if _site_update_needs_revoke(previous, data):
                        _call_revoke('sites', ident)
                        revoked_sites.add(ident)
                    for pid in changed_peers:
                        _call_revoke('sites', pid)
                        revoked_sites.add(pid)
                    if previous.get('subnets') != data.get('subnets') or previous.get('enabled', True) != data.get('enabled', True):
                        g_rows = rows('groups')
                        s_rows = rows('sites')
                        for u in rows('users'):
                            if u.get('allow_all_sites') or ident in effective_user_site_ids(u, g_rows, s_rows):
                                _call_revoke('users', u['id'], row=u)
                elif kind == 'groups':
                    for u in rows('users'):
                        if ident in u.get('groups', []):
                            _call_revoke('users', u['id'], row=u)
                elif kind == 'policies' and before_users is not None:
                    _revoke_changed_users(before_users, _snapshot_user_cidrs())
                elif kind == 'routes':
                    affected_sites = {s for s in (previous.get('site_id'), data.get('site_id')) if s is not None}
                    was_local = previous.get('site_id') is None
                    is_local = data.get('site_id') is None
                    for sid in affected_sites:
                        if previous.get('destination_cidr') != data.get('destination_cidr') or previous.get('site_id') != data.get('site_id') or not data.get('enabled', True):
                            _call_revoke('sites', sid)
                            revoked_sites.add(sid)
                    if affected_sites:
                        g_rows = rows('groups')
                        s_rows = rows('sites')
                        for u in rows('users'):
                            if u.get('allow_all_sites') or (affected_sites & effective_user_site_ids(u, g_rows, s_rows)):
                                _call_revoke('users', u['id'], row=u)
                        if was_local != is_local:
                            # Local <-> site_id transition: only terminate the specifically affected site(s);
                            # preserve all other allow_vpc S2S tunnels via non-disruptive Make-Before-Break (NEW9-S-02).
                            _rekey_changed_sites(before_ts, after_ts, skip_sites=revoked_sites)
                        else:
                            _revoke_changed_sites(before_ts, after_ts, already_revoked=revoked_sites)
                    else:
                        # Pure local static route update: preserve active S2S IKE SAs via non-disruptive CHILD_SA MBB.
                        _rekey_changed_sites(before_ts, after_ts)
                if kind != 'routes':
                    _revoke_changed_sites(before_ts, after_ts, already_revoked=revoked_sites)
                audit('update', kind, ident, detail={'name': data.get('username') or data.get('name')})
                db.commit()
                return decorate(kind, public(dict(data, id=ident)))
            except Exception:
                db.rollback()
                raise

    def delete(ident: int):
        from network import configuration_lock
        with configuration_lock(), lock:
            before_ts = _snapshot_site_ts()
            before_users = _snapshot_user_cidrs() if kind == 'policies' else None
            previous = get(kind, ident)
            _check_delete_references(kind, ident)
            needs_crl_rebuild = False
            try:
                db.execute('DELETE FROM objects WHERE id=?', (ident,))
                if kind in ('sites', 'users'):
                    delete_telemetry(kind, ident)
                    needs_crl_rebuild = _auto_revoke_bound_cert(previous, kind, ident)
                changed_peers = []
                if kind == 'sites':
                    changed_peers = detach_site_peers(ident)
                apply_configuration()
                after_ts = _snapshot_site_ts()
                revoked_sites = set()
                if kind == 'users':
                    _call_revoke('users', ident, row=previous)
                elif kind == 'connections':
                    _call_revoke('connections', ident, row=previous)
                elif kind == 'sites':
                    _call_revoke('sites', ident)
                    revoked_sites.add(ident)
                    for u in rows('users'):
                        if u.get('allow_all_sites'):
                            _call_revoke('users', u['id'], row=u)
                elif kind == 'policies' and before_users is not None:
                    _revoke_changed_users(before_users, _snapshot_user_cidrs())
                for pid in changed_peers:
                    _call_revoke('sites', pid)
                    revoked_sites.add(pid)
                if kind == 'routes':
                    if previous.get('site_id'):
                        _call_revoke('sites', previous['site_id'])
                        revoked_sites.add(previous['site_id'])
                        g_rows = rows('groups')
                        s_rows = rows('sites')
                        for u in rows('users'):
                            if u.get('allow_all_sites') or previous['site_id'] in effective_user_site_ids(u, g_rows, s_rows):
                                _call_revoke('users', u['id'], row=u)
                        _revoke_changed_sites(before_ts, after_ts, already_revoked=revoked_sites)
                    else:
                        # Local static route deletion: non-disruptive CHILD_SA MBB only; never drop active S2S IKE SAs!
                        _rekey_changed_sites(before_ts, after_ts)
                else:
                    _revoke_changed_sites(before_ts, after_ts, already_revoked=revoked_sites)
                audit('delete', kind, ident, detail={'name': previous.get('username') or previous.get('name')})
                db.commit()
                if needs_crl_rebuild:
                    _rebuild_crl_post_commit()
                return {'deleted': True}
            except Exception:
                db.rollback()
                raise

    read_deps = [Depends(require_readonly)]
    write_deps = [Depends(require_operator)]
    app.add_api_route('/api/' + kind, listing, methods=['GET'], dependencies=read_deps)
    app.add_api_route('/api/' + kind + '/{ident}', detail, methods=['GET'], dependencies=read_deps)
    app.add_api_route('/api/' + kind, create, methods=['POST'], dependencies=write_deps)
    app.add_api_route('/api/' + kind + '/{ident}', update, methods=['PUT'], dependencies=write_deps)
    app.add_api_route('/api/' + kind + '/{ident}', delete, methods=['DELETE'], dependencies=write_deps)


# Register routes BEFORE generic `/api/routes/{ident}` so `/api/routes/live` takes precedence!
@app.get('/api/routes/live', dependencies=[Depends(require_readonly)])
def routes_live():
    from routing import live_routes
    with lock:
        stored = [public(r) for r in rows('routes')]
    return live_routes(stored)


for _kind in ('connections', 'users', 'policies', 'sites', 'groups', 'routes'):
    register(_kind)


# ---------- System, Readiness, FIPS Status, Gateway Metadata & OpenAPI ----------

@app.get('/api/health', dependencies=[Depends(require_readonly)])
def health():
    return {'status': 'ok'}


@app.get('/api/openapi.json', dependencies=[Depends(require_readonly)])
def authenticated_openapi():
    return JSONResponse(app.openapi())


@app.get('/api/fips-status')
def fips_status(refresh: bool = Query(default=False), principal: dict = Depends(require_readonly)):
    """Honest runtime inspection of OS kernel, OpenSSL, strongSwan, Python cryptography, and app FIPS readiness."""
    allow_refresh = bool(refresh) and principal.get('role') in ('operator', 'admin')
    return _compute_fips_status(refresh=allow_refresh)


@app.get('/api/ready', dependencies=[Depends(require_readonly)])
def readiness():
    """Deep readiness probe for Customer Portal provisioning (Flow Tahap 7)."""
    checks = {}
    dry_run = os.environ.get('VPNAAS_DRY_RUN') == '1'

    try:
        with lock:
            db.execute('SELECT 1').fetchone()
        checks['database'] = {'ok': True}
    except Exception as exc:
        checks['database'] = {'ok': False, 'detail': str(exc)}

    from vici_client import ping_daemon
    sw_ok, sw_info = ping_daemon()
    if sw_ok and not dry_run:
        try:
            import vpn as _vpn
            if _vpn.CONF.exists() and not _vpn.eap_dynamic_available():
                if 'auth = eap-dynamic' in _vpn.CONF.read_text():
                    sw_ok = False
                    sw_info = 'vpnaas.conf references unavailable eap-dynamic plugin'
        except Exception:
            pass
    checks['strongswan'] = {'ok': sw_ok, 'detail': sw_info}

    if dry_run:
        checks['firewall'] = {'ok': True, 'detail': 'dry-run'}
    else:
        try:
            r = subprocess.run(['nft', 'list', 'table', 'inet', 'vpnaas'], capture_output=True, text=True, timeout=5)
            checks['firewall'] = {'ok': r.returncode == 0, 'detail': 'table inet vpnaas present' if r.returncode == 0 else 'table missing'}
        except Exception as exc:
            checks['firewall'] = {'ok': False, 'detail': str(exc)}

    import pki
    srv = pki.server_info()
    ca = pki.ca_info()
    if dry_run and not ca['present']:
        checks['pki'] = {'ok': True, 'detail': 'dry-run'}
    else:
        pki_ok = ca['present'] and srv['present'] and not ca.get('expired', False) and not srv.get('expired', False)
        checks['pki'] = {
            'ok': pki_ok,
            'ca_present': ca['present'],
            'server_present': srv['present'],
            'server_days_remaining': srv.get('days_remaining'),
        }

    with lock:
        collisions = detect_identity_collisions()
    checks['identity_integrity'] = {'ok': len(collisions) == 0, 'collisions': collisions}

    all_ok = all(c['ok'] for c in checks.values())
    payload = {'ready': all_ok, 'status': 'READY' if all_ok else 'DEGRADED', 'checks': checks}
    return JSONResponse(payload, status_code=200 if all_ok else 503)


@app.get('/api/gateway', dependencies=[Depends(require_readonly)])
def gateway_metadata():
    """Gateway instance metadata for Customer Portal / Orchestrator integration."""
    from pool import network
    from store import LAN_PLACEHOLDER
    from vpn import bind_ip, lan_cidr, public_if, public_ip
    import pki
    import tuning

    with lock:
        all_routes = rows('routes')
        counts = {k: len(rows(k)) for k in ('sites', 'users', 'groups', 'routes', 'policies', 'certs')}
    detected_vpcs = vpc_cidrs(all_routes)
    effective_lan = detected_vpcs[0] if (lan_cidr() == LAN_PLACEHOLDER and detected_vpcs) else lan_cidr()
    fips_info = _compute_fips_status()

    return {
        'api_version': API_VERSION,
        'protocol': 'IPsec/IKEv2',
        'engine': 'strongSwan IKEv2/IPsec',
        'default_traffic_mode': 'split',
        'fips_compliant': fips_info['fips_compliant'],
        'fips_mode': fips_info['app_fips_mode'],
        'crypto_profile': fips_info['crypto_profile'],
        'fips_profile': FIPS_PROFILE,
        'fips_status_endpoint': '/api/fips-status',
        'region': os.environ.get('VPNAAS_REGION', 'unspecified'),
        'tenant_id': os.environ.get('VPNAAS_TENANT_ID', ''),
        'instance_id': os.environ.get('VPNAAS_INSTANCE_ID', ''),
        'public_ip': public_ip(),
        'bind_ip': bind_ip(),
        'public_if': public_if(),
        'lan_cidr': effective_lan,
        'vpc_cidrs': detected_vpcs,
        'pool_cidr': str(network()),
        'route_auto': os.environ.get('VPNAAS_ROUTE_AUTO') == '1',
        'counts': counts,
        'capabilities': {
            'ikev2_only': True,
            'fips_ikev2_only': fips_info['fips_compliant'],
            'split_tunnel_default': True,
            'golden_image_bootstrap': True,
            'ikev2_s2s_multisite': True,
            'ikev2_s2s_hub_legacy': True,
            'ikev2_s2s_direct_legacy': True,
            'ikev2_c2s_eap_mschapv2': not fips_mode(),
            'ikev2_c2s_cert_pubkey': True,
            'ikev2_c2s_eap_tls': True,
            'c2s_allow_vpc': True,
            'c2s_allow_all_sites': True,
            'c2s_groups': True,
            'c2s_to_s2s': True,
            'site_last_connected': True,
            's2s_zero_touch_narrowing': True,
            'static_routing': True,
            'granular_acl_ports_deny': True,
            'pki_crl': True,
            'pki_csr_signing': True,
            'inline_pki_creation': True,
            'vendor_configs': ['swanctl', 'ipsec_conf', 'json', 'generic', 'script', 'mikrotik', 'fortigate', 'cisco'],
            'client_profiles': ['json', 'mobileconfig', 'sswan', 'windows', 'manual'],
            'token_rbac': True,
            'backup_export_import': True,
            'openvpn': False,
            'bgp': False,
        },
        'pki': {'ca': pki.ca_info(), 'server': pki.server_info()},
        'future_presets': tuning.PRESETS,
    }


@app.get('/api/audit', dependencies=[Depends(require_readonly)])
def audit_list(
    resource: Optional[str] = Query(default=None),
    action: Optional[str] = Query(default=None),
    limit: int = Query(default=500, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    clauses = []
    params = []
    if resource:
        clauses.append('resource = ?')
        params.append(resource)
    if action:
        clauses.append('action = ?')
        params.append(action)
    where = (' WHERE ' + ' AND '.join(clauses)) if clauses else ''
    sql = (
        f'SELECT id, timestamp, action, resource, resource_id, actor, role, source_ip, outcome, detail '
        f'FROM audit{where} ORDER BY id DESC LIMIT ? OFFSET ?'
    )
    params.extend([limit, offset])
    cols = ['id', 'timestamp', 'action', 'resource', 'resource_id', 'actor', 'role', 'source_ip', 'outcome', 'detail']
    with lock:
        return [dict(zip(cols, r)) for r in db.execute(sql, params)]


@app.get('/api/status', dependencies=[Depends(require_readonly)])
def vpn_status():
    if os.environ.get('VPNAAS_DRY_RUN') == '1':
        return {'raw': 'test mode (not daemon status)', 'connections': ''}
    from vpn import status
    try:
        result = status()
        if os.environ.get('VPNAAS_ROUTE_AUTO') == '1':
            from network import diagnostics
            with lock:
                u_rows = rows('users')
                c_rows = rows('connections')
                s_rows = rows('sites')
                g_rows = rows('groups')
                r_rows = rows('routes')
                p_rows = rows('policies')
            result['network'] = diagnostics(u_rows, connections=c_rows, sites=s_rows, groups=g_rows, routes=r_rows, policies=p_rows)
        return result
    except Exception:
        raise HTTPException(503, 'strongSwan status unavailable')


@app.get('/api/overview', dependencies=[Depends(require_readonly)])
def overview():
    with lock:
        result = {k: len(rows(k)) for k in ['connections', 'users', 'policies', 'sites', 'groups', 'routes', 'certs']}
        result['enabled_connections'] = sum(r['enabled'] for r in rows('connections'))
        result['enabled_sites'] = sum(r.get('enabled', True) for r in rows('sites'))
    try:
        result['vpn'] = vpn_status()
    except HTTPException as exc:
        result['vpn'] = {'available': False, 'detail': exc.detail}
    return result


# ---------- Token-Based Auth Management (Admin Only) ----------

@app.get('/api/tokens', dependencies=[Depends(require_admin)])
def api_tokens_list():
    return list_tokens()


@app.post('/api/tokens', dependencies=[Depends(require_admin)])
def api_tokens_create(body: dict):
    created = create_token(body)
    return JSONResponse(created, headers={'Cache-Control': 'no-store'})


@app.delete('/api/tokens/{ident}', dependencies=[Depends(require_admin)])
def api_tokens_revoke(ident: int):
    return revoke_token(ident)


# ---------- C2S User Profiles & Explicit Session Disconnect ----------

def _render_user_profile_response(ident: int, fmt: str, p12_passphrase: str, include_password: bool, principal: dict):
    import pki
    import profiles

    want_pw = bool(include_password) and (principal.get('role') == 'admin')
    if include_password and principal.get('role') != 'admin':
        raise HTTPException(403, 'Hanya role admin yang dapat melihat kredensial vault')

    with lock:
        u = get('users', ident)
        g_rows = rows('groups')
        s_rows = rows('sites')
        r_rows = rows('routes')
        p_rows = rows('policies')
        cert_row = get('certs', u['cert_id']) if u.get('cert_id') else None

    eff_cidrs = effective_user_cidrs(u, g_rows, s_rows, r_rows, policies=p_rows)
    eff_mode, _ = effective_user_policy(u, g_rows)
    if eff_mode != 'full' and not eff_cidrs:
        raise HTTPException(409, 'Akun tidak memiliki jaringan aktif (site/grup terkait sedang nonaktif)')

    p12_bytes = None
    extra_headers = {}
    ca_pem = pki.ca_pem()
    if fmt in ('mobileconfig', 'sswan') and cert_row and u.get('auth_method') in ('pubkey', 'eap-tls'):
        if cert_row.get('revoked'):
            with lock:
                audit(
                    'download_profile',
                    'users',
                    ident,
                    outcome='denied',
                    detail={'format': fmt, 'reason': 'cert_revoked'},
                )
                db.commit()
            raise HTTPException(410, 'Sertifikat akun ini sudah dicabut (revoked)')
        if cert_row.get('cert_pem') and cert_row.get('private_key_pem'):
            eff_pass = p12_passphrase.strip() if p12_passphrase else ''
            if not eff_pass:
                eff_pass = secrets.token_urlsafe(12)
                extra_headers['X-P12-Passphrase'] = eff_pass
            else:
                pki.validate_p12_passphrase(eff_pass)
            p12_bytes = pki.build_pkcs12(
                cert_row['cert_pem'],
                cert_row['private_key_pem'],
                ca_pem,
                friendly_name=u['username'],
                passphrase=eff_pass,
            )

    with lock:
        audit(
            'view_vault' if want_pw else 'download_profile',
            'users',
            ident,
            detail={'format': fmt, 'include_password': want_pw},
        )
        db.commit()

    data = profiles.build_json_profile(
        u, ca_pem, eff_cidrs, cert_row=cert_row, groups=g_rows, include_password=want_pw
    )

    if fmt == 'json':
        return JSONResponse(
            data,
            headers={
                'Cache-Control': 'no-store',
                'Content-Disposition': f'attachment; filename="user-{ident}.json"',
            },
        )

    if fmt == 'mobileconfig':
        xml, fname = profiles.build_mobileconfig(data, p12_bytes=p12_bytes)
        return Response(
            content=xml,
            media_type='application/x-apple-aspen-config',
            headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{fname}"', **extra_headers},
        )
    if fmt == 'sswan':
        text, fname = profiles.build_sswan(data, p12_bytes=p12_bytes)
        return Response(
            content=text,
            media_type='application/vnd.strongswan.profile+json',
            headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{fname}"', **extra_headers},
        )
    if fmt == 'manual':
        txt, fname = profiles.build_manual_conf(data)
        return PlainTextResponse(
            txt,
            headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{fname}"'},
        )
    ps1, fname = profiles.build_windows_ps1(data)
    return PlainTextResponse(
        ps1,
        headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{fname}"'},
    )


@app.get('/api/users/{ident}/profile')
def profile(
    ident: int,
    format: Literal['json', 'mobileconfig', 'sswan', 'windows', 'manual'] = 'json',
    include_password: bool = Query(default=False),
    p12_passphrase: str = Query(default=''),
    passphrase: str = Query(default=''),
    x_p12_passphrase: str = Header(default=''),
    principal: dict = Depends(require_operator),
):
    if p12_passphrase or passphrase:
        raise HTTPException(
            422,
            'Passphrase PKCS#12 tidak boleh dikirim lewat query string URL; gunakan header X-P12-Passphrase atau POST /api/users/{id}/profile',
        )
    return _render_user_profile_response(ident, format, x_p12_passphrase, include_password, principal)


@app.post('/api/users/{ident}/profile')
def profile_post(
    ident: int,
    body: Optional[dict] = Body(default=None),
    x_p12_passphrase: str = Header(default=''),
    principal: dict = Depends(require_operator),
):
    body = body or {}
    if not isinstance(body, dict) or set(body) - {'format', 'p12_passphrase', 'include_password'}:
        raise HTTPException(422, 'Unknown fields')
    fmt = body.get('format', 'json')
    if fmt not in ('json', 'mobileconfig', 'sswan', 'windows', 'manual'):
        raise HTTPException(422, 'format tidak didukung')
    eff_pass = str(body.get('p12_passphrase') or x_p12_passphrase or '')
    return _render_user_profile_response(ident, fmt, eff_pass, bool(body.get('include_password', False)), principal)


@app.post('/api/users/{ident}/disconnect', dependencies=[Depends(require_operator)])
def user_disconnect_all(ident: int):
    from vpn import disconnect_user
    with lock:
        u = get('users', ident)
    res = disconnect_user(u)
    with lock:
        audit('disconnect', 'users', ident, detail={'username': u['username']})
        db.commit()
    return res


@app.post('/api/users/{ident}/sessions/{ike_id}/disconnect', dependencies=[Depends(require_operator)])
def user_disconnect_session(ident: int, ike_id: str):
    from vpn import disconnect_user
    with lock:
        u = get('users', ident)
    res = disconnect_user(u, ike_id=ike_id)
    with lock:
        audit('disconnect_session', 'users', ident, detail={'username': u['username'], 'ike_id': ike_id})
        db.commit()
    return res


# ---------- Multi-Site S2S Actions & Multi-Vendor Config ----------

@app.get('/api/sites/{ident}/config', dependencies=[Depends(require_operator)])
def site_n_config(
    ident: int,
    vendor: Literal['swanctl', 'ipsec_conf', 'json', 'generic', 'script', 'mikrotik', 'fortigate', 'cisco'] = 'swanctl',
    dynamic_ts: bool = Query(default=True),
):
    from vpn import site_local_ts
    import pki
    import vendors

    with lock:
        s = get('sites', ident)
        all_sites = rows('sites')
        all_users = rows('users')
        all_groups = rows('groups')
        all_policies = rows('policies')
        all_routes = rows('routes')
        cert_row = get('certs', s['cert_id']) if s.get('cert_id') else None
        audit('download_config', 'sites', ident, detail={'vendor': vendor, 'name': s['name']})
        db.commit()
    local_ts = site_local_ts(s, sites=all_sites, users=all_users, groups=all_groups, policies=all_policies, routes=all_routes)
    ca_pem = pki.ca_pem() if vendor == 'json' else ''
    text, fname = vendors.generate_for_site(
        s, local_ts, vendor=vendor, routes=all_routes, dynamic_ts=dynamic_ts, cert_row=cert_row, ca_pem=ca_pem
    )
    if vendor == 'json':
        return Response(
            content=text,
            media_type='application/json',
            headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{fname}"'},
        )
    return PlainTextResponse(
        text,
        headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{fname}"'},
    )


@app.post('/api/sites/{ident}/connect', dependencies=[Depends(require_operator)])
def site_n_connect(ident: int):
    from vpn import site_n_action
    with lock:
        s = get('sites', ident)
    res = site_n_action(s, 'connect')
    with lock:
        audit('connect', 'sites', ident, detail={'name': s['name']})
        db.commit()
    return res


@app.post('/api/sites/{ident}/disconnect', dependencies=[Depends(require_operator)])
def site_n_disconnect(ident: int):
    from vpn import site_n_action
    with lock:
        s = get('sites', ident)
    res = site_n_action(s, 'disconnect')
    with lock:
        audit('disconnect', 'sites', ident, detail={'name': s['name']})
        db.commit()
    return res


# ---------- Legacy Hub & Direct S2S Actions & Multi-Vendor Config ----------

@app.post('/api/connections/{ident}/initiate', dependencies=[Depends(require_operator)])
def initiate(ident: int):
    from vpn import action
    with lock:
        c = get('connections', ident)
    res = action(c, 'initiate')
    with lock:
        audit('initiate', 'connections', ident, detail={'name': c['name']})
        db.commit()
    return res


@app.post('/api/connections/{ident}/terminate', dependencies=[Depends(require_operator)])
def terminate(ident: int):
    from vpn import action
    with lock:
        c = get('connections', ident)
    res = action(c, 'terminate')
    with lock:
        audit('terminate', 'connections', ident, detail={'name': c['name']})
        db.commit()
    return res


@app.get('/api/connections/{ident}/sites/{side}/config', dependencies=[Depends(require_operator)])
def site_config(
    ident: int,
    side: Literal['a', 'b'],
    format: Literal['swanctl', 'script', 'mikrotik', 'fortigate', 'cisco'] = 'swanctl',
):
    from vpn import is_hub
    import vendors

    with lock:
        c = get('connections', ident)
        if not is_hub(c):
            raise HTTPException(409, 'Bukan koneksi VPN Hub')
        audit('download_config', 'connections', ident, detail={'side': side, 'format': format})
        db.commit()
    text, filename = vendors.generate_for_hub(c, side, vendor=format)
    return PlainTextResponse(
        text,
        headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{filename}"'},
    )


@app.post('/api/connections/{ident}/sites/{side}/connect', dependencies=[Depends(require_operator)])
def site_connect(ident: int, side: Literal['a', 'b']):
    from vpn import site_action
    with lock:
        c = get('connections', ident)
    res = site_action(c, side, 'connect')
    with lock:
        audit('connect', 'connections', ident, detail={'side': side})
        db.commit()
    return res


@app.post('/api/connections/{ident}/sites/{side}/disconnect', dependencies=[Depends(require_operator)])
def site_disconnect(ident: int, side: Literal['a', 'b']):
    from vpn import site_action
    with lock:
        c = get('connections', ident)
    res = site_action(c, side, 'disconnect')
    with lock:
        audit('disconnect', 'connections', ident, detail={'side': side})
        db.commit()
    return res


# ---------- PKI & Certificate Authority Endpoints ----------

@app.get('/api/pki/ca', dependencies=[Depends(require_readonly)])
def pki_ca_status():
    import pki
    return pki.ca_info()


@app.get('/api/pki/ca/cert', dependencies=[Depends(require_readonly)])
def pki_ca_download(format: Literal['pem', 'crt'] = 'pem'):
    import pki
    pem = pki.ca_pem()
    if not pem:
        raise HTTPException(404, 'CA certificate not found')
    if format == 'crt':
        return PlainTextResponse(
            pem,
            media_type='application/x-x509-ca-cert',
            headers={'Content-Disposition': 'attachment; filename="vpnaas-ca.crt"'},
        )
    return PlainTextResponse(
        pem,
        media_type='application/x-pem-file',
        headers={'Content-Disposition': 'attachment; filename="vpnaas-ca.pem"'},
    )


@app.get('/api/pki/server', dependencies=[Depends(require_readonly)])
def pki_server_status():
    import pki
    return pki.server_info()


@app.post('/api/pki/server/rotate', dependencies=[Depends(require_admin)])
def pki_server_rotate(body: Optional[dict] = Body(default=None)):
    import pki
    body = body or {}
    if not isinstance(body, dict) or set(body) - {'public_ip', 'extra_sans', 'validity_days'}:
        raise HTTPException(422, 'Unknown fields')
    result = pki.rotate_server_cert(
        public_ip=body.get('public_ip'),
        extra_sans=body.get('extra_sans'),
        validity_days=body.get('validity_days', 825),
    )
    with lock:
        audit('rotate', 'pki_server', 0, detail={'serial': result.get('serial')})
        db.commit()
    return result


def _refresh_cert_expiry(row: dict) -> dict:
    """Recompute days_remaining and expired dynamically from not_after so persisted cert rows never go stale."""
    import datetime
    out = dict(row)
    not_after_s = out.get('not_after')
    if out.get('no_expiration') or (isinstance(not_after_s, str) and not_after_s.startswith('9999-')):
        out['no_expiration'] = True
        out['days_remaining'] = None
        out['expired'] = False
        return out
    if isinstance(not_after_s, str) and not_after_s:
        try:
            na = datetime.datetime.fromisoformat(not_after_s.replace('Z', '+00:00'))
            if na.tzinfo is None:
                na = na.replace(tzinfo=datetime.timezone.utc)
            now = datetime.datetime.now(datetime.timezone.utc)
            out['no_expiration'] = False
            out['days_remaining'] = int((na - now).total_seconds() // 86400)
            out['expired'] = now >= na
        except ValueError:
            pass
    return out


@app.get('/api/pki/certs', dependencies=[Depends(require_readonly)])
def pki_certs_list():
    with lock:
        return [_refresh_cert_expiry(public(c)) for c in rows('certs')]


@app.get('/api/pki/certs/{ident}', dependencies=[Depends(require_readonly)])
def pki_certs_detail(ident: int):
    with lock:
        return _refresh_cert_expiry(public(get('certs', ident)))


@app.post('/api/pki/certs', dependencies=[Depends(require_operator)])
def pki_certs_issue(body: dict):
    import pki
    from store import safe

    if not isinstance(body, dict) or set(body) - {'name', 'san', 'target_type', 'validity_days', 'no_expiration'}:
        raise HTTPException(422, 'Unknown fields')
    try:
        name = safe(body.get('name'))
    except ValueError:
        raise HTTPException(422, 'name wajib (A-Z a-z 0-9 _ @ . : -)')
    target_type = body.get('target_type', 'user')
    if target_type not in ('user', 'site'):
        raise HTTPException(422, 'target_type harus user atau site')
    raw_san = body.get('san') or f'{name}@vpnaas'
    no_exp = body.get('no_expiration', False)
    if type(no_exp) is not bool:
        raise HTTPException(422, 'no_expiration harus boolean')
    validity_days = None if no_exp else body.get('validity_days', 365)

    with lock:
        san = check_cert_san_unique(raw_san)
        cert_pem, key_pem, meta = pki.issue_leaf_cert(
            name, san, target_type=target_type, validity_days=validity_days, no_expiration=no_exp
        )
        record = {
            'name': name,
            'san': san,
            'target_type': target_type,
            'revoked': False,
            'revoked_at': None,
            'cert_pem': cert_pem,
            'private_key_pem': key_pem,
            **meta,
        }
        cur = db.execute('INSERT INTO objects(kind,body) VALUES(?,?)', ('certs', json.dumps(record)))
        ident = cur.lastrowid
        audit('issue', 'certs', ident, detail={'name': name, 'san': san, 'target_type': target_type, 'no_expiration': no_exp})
        db.commit()
    return public(dict(record, id=ident))


@app.post('/api/pki/certs/sign-csr', dependencies=[Depends(require_operator)])
def pki_certs_sign_csr(body: dict):
    """Sign a client-generated PEM CSR (private key stays strictly on the client device)."""
    import pki
    from store import safe

    if not isinstance(body, dict) or set(body) - {'name', 'san', 'target_type', 'csr_pem', 'validity_days', 'no_expiration'}:
        raise HTTPException(422, 'Unknown fields')
    try:
        name = safe(body.get('name'))
    except ValueError:
        raise HTTPException(422, 'name wajib (A-Z a-z 0-9 _ @ . : -)')
    target_type = body.get('target_type', 'user')
    if target_type not in ('user', 'site'):
        raise HTTPException(422, 'target_type harus user atau site')
    csr_pem = body.get('csr_pem', '')
    raw_san = (body.get('san') or '').strip()
    if not raw_san and isinstance(csr_pem, str) and csr_pem.strip():
        try:
            from cryptography import x509 as _x509
            _csr = _x509.load_pem_x509_csr(csr_pem.encode('utf-8'))
            _san_ext = _csr.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value
            for _cls in (_x509.RFC822Name, _x509.DNSName, _x509.IPAddress):
                _vals = _san_ext.get_values_for_type(_cls)
                if _vals:
                    raw_san = str(_vals[0])
                    break
        except Exception:
            pass
    if not raw_san:
        raw_san = f'{name}@vpnaas'
    no_exp = body.get('no_expiration', False)
    if type(no_exp) is not bool:
        raise HTTPException(422, 'no_expiration harus boolean')
    validity_days = None if no_exp else body.get('validity_days', 365)

    with lock:
        san = check_cert_san_unique(raw_san)
        cert_pem, meta = pki.sign_csr(
            csr_pem,
            name,
            san,
            target_type=target_type,
            validity_days=validity_days,
            no_expiration=no_exp,
            existing_certs=rows('certs'),
        )
        record = {
            'name': name,
            'san': san,
            'target_type': target_type,
            'revoked': False,
            'revoked_at': None,
            'csr_signed': True,
            'cert_pem': cert_pem,
            **meta,
        }
        cur = db.execute('INSERT INTO objects(kind,body) VALUES(?,?)', ('certs', json.dumps(record)))
        ident = cur.lastrowid
        audit('sign_csr', 'certs', ident, detail={'name': name, 'san': san, 'target_type': target_type})
        db.commit()
    return public(dict(record, id=ident))


def _render_cert_bundle(ident: int, fmt: str, passphrase: str, principal: dict = None):
    import pki
    import profiles

    if fmt in ('key', 'pem') and principal is not None and principal.get('role') != 'admin':
        with lock:
            audit(
                'download_cert',
                'certs',
                ident,
                outcome='denied',
                detail={'format': fmt, 'reason': 'admin_required_for_plaintext_key'},
            )
            db.commit()
        raise HTTPException(
            403,
            'Hanya role admin yang dapat mengunduh private key plaintext (format=key/pem); gunakan format=p12 ber-passphrase atau format=crt',
        )

    with lock:
        cert = get('certs', ident)
        if cert.get('revoked') and fmt in ('key', 'p12', 'pem'):
            audit(
                'download_cert',
                'certs',
                ident,
                outcome='denied',
                detail={'format': fmt, 'name': cert['name'], 'reason': 'cert_revoked'},
            )
            db.commit()
            raise HTTPException(410, 'Sertifikat sudah dicabut (revoked); unduhan material kunci ditolak')
        if fmt in ('key', 'p12') and not cert.get('private_key_pem'):
            raise HTTPException(409, 'Sertifikat ditandatangani dari CSR; private key tidak disimpan di server')
        if fmt == 'p12':
            passphrase = pki.validate_p12_passphrase(passphrase)
        audit('download_cert', 'certs', ident, detail={'format': fmt, 'name': cert['name']})
        db.commit()

    ca_pem = pki.ca_pem()
    safe_name = profiles._safe_filename(cert['name'])
    if fmt == 'crt':
        return PlainTextResponse(
            cert['cert_pem'],
            media_type='application/x-x509-ca-cert',
            headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{safe_name}.crt"'},
        )
    if fmt == 'key':
        return PlainTextResponse(
            cert['private_key_pem'],
            media_type='application/x-pem-file',
            headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{safe_name}.key"'},
        )
    if fmt == 'p12':
        raw = pki.build_pkcs12(
            cert['cert_pem'],
            cert['private_key_pem'],
            ca_pem,
            friendly_name=cert['name'],
            passphrase=passphrase,
        )
        return Response(
            content=raw,
            media_type='application/x-pkcs12',
            headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{safe_name}.p12"'},
        )
    return JSONResponse(
        {
            'id': cert['id'],
            'name': cert['name'],
            'san': cert['san'],
            'target_type': cert['target_type'],
            'serial': cert['serial'],
            'cert_pem': cert['cert_pem'],
            'private_key_pem': cert.get('private_key_pem', ''),
            'ca_pem': ca_pem,
        },
        headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="{safe_name}-bundle.json"'},
    )


@app.get('/api/pki/certs/{ident}/bundle')
def pki_certs_bundle(
    ident: int,
    format: Literal['pem', 'p12', 'crt', 'key'] = 'pem',
    passphrase: str = Query(default=''),
    p12_passphrase: str = Query(default=''),
    x_p12_passphrase: str = Header(default=''),
    principal: dict = Depends(require_operator),
):
    if passphrase or p12_passphrase:
        raise HTTPException(
            422,
            'Passphrase PKCS#12 tidak boleh dikirim lewat query string URL; gunakan header X-P12-Passphrase atau POST /api/pki/certs/{id}/bundle',
        )
    return _render_cert_bundle(ident, format, x_p12_passphrase, principal=principal)


@app.post('/api/pki/certs/{ident}/bundle')
def pki_certs_bundle_post(
    ident: int,
    body: Optional[dict] = Body(default=None),
    x_p12_passphrase: str = Header(default=''),
    principal: dict = Depends(require_operator),
):
    body = body or {}
    if not isinstance(body, dict) or set(body) - {'format', 'passphrase'}:
        raise HTTPException(422, 'Unknown fields')
    fmt = body.get('format', 'p12')
    if fmt not in ('pem', 'p12', 'crt', 'key'):
        raise HTTPException(422, 'format harus pem, p12, crt, atau key')
    return _render_cert_bundle(ident, fmt, str(body.get('passphrase') or x_p12_passphrase or ''), principal=principal)


@app.post('/api/pki/certs/{ident}/revoke', dependencies=[Depends(require_operator)])
def pki_certs_revoke(ident: int):
    import datetime
    import pki
    from network import configuration_lock
    from vpn import revoke as revoke_sa

    with configuration_lock(), lock:
        cert = get('certs', ident)
        crl_p = pki.crl_path()
        old_crl_bytes = crl_p.read_bytes() if crl_p.exists() else None
        try:
            if not cert.get('revoked'):
                cert['revoked'] = True
                cert['revoked_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                body = {k: v for k, v in cert.items() if k != 'id'}
                db.execute('UPDATE objects SET body=? WHERE id=?', (json.dumps(body), ident))
            revoked_rows = [c for c in rows('certs') if c.get('revoked')]
            affected_users = [u for u in rows('users') if u.get('cert_id') == ident]
            affected_sites = [s for s in rows('sites') if s.get('cert_id') == ident]
            apply_configuration()
            pki.rebuild_crl(revoked_rows)
            for u in affected_users:
                revoke_sa('users', u['id'], row=u)
            for s in affected_sites:
                revoke_sa('sites', s['id'])
            audit('revoke', 'certs', ident, detail={'name': cert.get('name'), 'serial': cert.get('serial')})
            db.commit()
        except Exception:
            db.rollback()
            if old_crl_bytes is not None:
                try:
                    pki._atomic_bytes(crl_p, old_crl_bytes, mode=0o644)
                    pki.reload_creds()
                except Exception:
                    pass
            raise
    return {'revoked': True, 'id': ident, 'serial': cert.get('serial'), 'crl_entries': len(revoked_rows)}


@app.get('/api/pki/crl', dependencies=[Depends(require_readonly)])
def pki_crl_download():
    import pki
    pem = pki.read_crl_pem()
    if not pem:
        raise HTTPException(404, 'CRL not generated yet')
    return PlainTextResponse(
        pem,
        media_type='application/pkix-crl',
        headers={'Content-Disposition': 'attachment; filename="vpnaas-ca.crl"'},
    )


# ---------- Monitoring, Logs & Connectivity Diagnostics ----------

@app.get('/api/monitoring/tunnels', dependencies=[Depends(require_readonly)])
def monitoring_tunnels():
    from runtime import tunnels_summary
    with lock:
        u_rows = [public(u) for u in rows('users')]
        s_rows = [public(s) for s in rows('sites')]
        c_rows = [public(c) for c in rows('connections')]
        g_rows = rows('groups')
        cert_rows = rows('certs')
    return tunnels_summary(u_rows, s_rows, c_rows, groups=g_rows, certs=cert_rows)


def _redact_log(text: str) -> str:
    return _LOG_REDACT.sub(lambda m: f'{m.group(1)}=[REDACTED]' if m.group(2) else '[REDACTED]', text)


@app.get('/api/logs', dependencies=[Depends(require_operator)])
def service_logs(
    source: Literal['strongswan', 'api', 'reconcile', 'offload'] = 'strongswan',
    lines: int = Query(default=100, ge=1, le=500),
):
    unit_map = {
        'strongswan': 'strongswan.service',
        'api': 'vpnaas-api.service',
        'reconcile': 'vpnaas-reconcile.service',
        'offload': 'vpnaas-offload.service',
    }
    unit = unit_map[source]
    with lock:
        audit('view_logs', 'logs', None, detail={'source': source, 'lines': lines})
        db.commit()
    if os.environ.get('VPNAAS_DRY_RUN') == '1':
        return {'source': source, 'unit': unit, 'lines': [], 'note': 'dry-run mode'}
    try:
        proc = subprocess.run(
            ['journalctl', '-u', unit, '-n', str(lines), '--no-pager', '-o', 'short-iso'],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or 'journalctl failed')
        cleaned = [_redact_log(line) for line in proc.stdout.splitlines()]
        return {'source': source, 'unit': unit, 'lines': cleaned}
    except Exception:
        raise HTTPException(503, f'Unable to read logs for {unit}')


def _diag_proto_port_match(policy, proto, port):
    p_proto = policy.get('protocol', 'all')
    if p_proto != 'all' and p_proto != proto:
        return False
    p_ports = policy.get('ports')
    if not p_ports or p_proto not in ('tcp', 'udp'):
        return True
    if port is None:
        return True
    for part in str(p_ports).split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            lo, hi = part.split('-', 1)
            if int(lo) <= port <= int(hi):
                return True
        elif int(part) == port:
            return True
    return False


def _diag_policy_dst_nets(policy, matched_site, target_net, all_routes):
    dt = policy.get('destination_type', 'cidr')
    if dt == 'cidr' and policy.get('destination_cidr'):
        return [ipaddress.IPv4Network(policy['destination_cidr'])]
    if dt == 'site' and matched_site and policy.get('destination_ref') == matched_site['id']:
        return [target_net]
    if dt == 'vpc':
        return [ipaddress.IPv4Network(vc) for vc in vpc_cidrs(all_routes)]
    return []


@app.post('/api/diagnostics/check', dependencies=[Depends(require_operator)])
def diagnostics_check(body: dict):
    """Verify tunnel + route + policy path readiness aligned with the actual nftables dataplane."""
    if not isinstance(body, dict) or set(body) - {'target', 'source_user_id', 'source_site_id', 'protocol', 'port', 'ping'}:
        raise HTTPException(422, 'Unknown fields')
    raw_target = body.get('target')
    if not isinstance(raw_target, str):
        raise HTTPException(422, 'target wajib berupa IPv4 atau CIDR')
    try:
        if '/' in raw_target:
            target_net = ipaddress.IPv4Network(raw_target, strict=False)
            target_ip = str(target_net.network_address)
        else:
            target_ip = str(ipaddress.IPv4Address(raw_target))
            target_net = ipaddress.IPv4Network(target_ip + '/32')
    except ValueError:
        raise HTTPException(422, 'target harus IPv4 atau CIDR IPv4 valid')

    proto = body.get('protocol', 'all')
    if proto not in ('all', 'tcp', 'udp', 'icmp'):
        raise HTTPException(422, 'protocol harus all, tcp, udp, atau icmp')
    port = body.get('port')
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise HTTPException(422, 'port harus integer 1..65535')
    do_ping = bool(body.get('ping', False))

    with lock:
        all_users = rows('users')
        all_groups = rows('groups')
        all_sites = rows('sites')
        all_conns = rows('connections')
        all_policies = rows('policies')
        all_routes = rows('routes')
        src_user = get('users', body['source_user_id']) if body.get('source_user_id') is not None else None
        src_site = get('sites', body['source_site_id']) if body.get('source_site_id') is not None else None

    # 1. Identify whether target belongs to a configured S2S site/connection or Gateway LAN/static route
    matched_site = None
    for s in all_sites:
        if not s.get('enabled', True):
            continue
        if any(target_net.subnet_of(ipaddress.IPv4Network(c)) for c in site_effective_subnets(s, all_routes)):
            matched_site = s
            break

    matched_hub = None
    if not matched_site:
        for c in all_conns:
            if not c.get('enabled', True):
                continue
            if c.get('topology') == 'hub':
                for side in ('site_a', 'site_b'):
                    if any(target_net.subnet_of(ipaddress.IPv4Network(x)) for x in ts_split(c[side]['subnets'])):
                        matched_hub = (c, side)
                        break
            else:
                if any(target_net.subnet_of(ipaddress.IPv4Network(x)) for x in ts_split(c['remote_ts'])):
                    matched_hub = (c, 'direct')
                    break

    # 2. Compute Kernel route & Tunnel status BEFORE policy verdict so dataplane drops are reflected accurately!
    route_info = {'available': False, 'interface': None}
    tunnel_status = None
    dry_run = os.environ.get('VPNAAS_DRY_RUN') == '1'
    if matched_site:
        from runtime import site_runtime
        st = site_runtime([matched_site])[matched_site['id']]
        tunnel_status = {'type': 'site', 'id': matched_site['id'], 'name': matched_site['name'], 'status': st['status']}
        route_info = {'available': st['status'] == 'active', 'interface': 'ipsec'}
    elif matched_hub:
        c, side = matched_hub
        if side == 'direct':
            from runtime import direct_runtime
            st = direct_runtime([c])[c['id']]
            tunnel_status = {'type': 'direct', 'id': c['id'], 'name': c['name'], 'status': st['runtime_status']}
            route_info = {'available': st['runtime_status'] == 'active', 'interface': 'ipsec'}
        else:
            from runtime import hub_runtime
            st = hub_runtime([c])[c['id']][side]
            tunnel_status = {'type': 'hub', 'id': c['id'], 'name': c['name'], 'side': side, 'status': st['status']}
            route_info = {'available': st['status'] == 'active', 'interface': 'ipsec'}
    elif not dry_run:
        try:
            from network import private_route, public_interface, snapshot
            kroutes = snapshot()
            pub = public_interface(kroutes)
            dev = private_route(str(target_net), kroutes, pub)
            route_info = {'available': bool(dev), 'interface': dev}
        except Exception:
            route_info = {'available': False, 'interface': None}

    # 3. Evaluate effective ACL / policy decision in unified (priority, id) order matching vpn.firewall()
    ordered_policies = sorted(
        [p for p in all_policies if p.get('enabled', True)],
        key=lambda x: (x.get('priority', 100), x['id']),
    )
    enabled_gids = {g['id'] for g in all_groups if g.get('enabled', True)}
    vpc_nets = [ipaddress.IPv4Network(vc) for vc in vpc_cidrs(all_routes)]
    from pool import network as pool_network
    from vpn import _gateway_host_nets
    vip_pool = pool_network()
    gw_nets = _gateway_host_nets()
    targets_gateway_host = any(target_net == gn for gn in gw_nets)

    policy_allowed = None
    policy_reason = 'no source specified'
    if src_user:
        eff_mode, _ = effective_user_policy(src_user, all_groups)
        eff = [ipaddress.IPv4Network(c) for c in effective_user_cidrs(src_user, all_groups, all_sites, all_routes, policies=all_policies)]
        in_grants = any(target_net.subnet_of(n) for n in eff)
        user_active_gids = set(src_user.get('groups', [])) & enabled_gids

        matched_explicit = None
        for p in ordered_policies:
            src_match = (p.get('source_type') == 'user' and p.get('source_ref') == src_user['id']) or (
                p.get('source_type') == 'group' and p.get('source_ref') in user_active_gids
            )
            if not src_match:
                continue
            dst_nets = _diag_policy_dst_nets(p, matched_site, target_net, all_routes)
            if any(target_net.subnet_of(dn) for dn in dst_nets) and _diag_proto_port_match(p, proto, port):
                matched_explicit = p
                break

        # Dataplane reachability check matching network.route_firewall() (prevents false Permitted for e.g. 8.8.8.8 in split mode)
        in_s2s = bool(matched_site or matched_hub)
        in_vpc_or_local = any(target_net.subnet_of(vn) for vn in vpc_nets)
        dataplane_routable = in_s2s or (route_info['available'] if not dry_run else in_vpc_or_local)

        if target_net.overlaps(vip_pool):
            policy_allowed = False
            policy_reason = 'Blocked by dataplane: C2S client-to-client pool traffic is dropped'
        elif targets_gateway_host:
            if matched_explicit and matched_explicit.get('action', 'allow') == 'deny':
                policy_allowed = False
                policy_reason = f"Blocked by deny policy '{matched_explicit['name']}'"
            elif proto == 'icmp':
                policy_allowed = True
                policy_reason = 'Permitted by gateway input protection (ICMP echo-request only)'
            else:
                policy_allowed = False
                policy_reason = 'Blocked by gateway input protection (chain input default-deny for IPsec traffic to gateway host)'
        elif matched_explicit and matched_explicit.get('action', 'allow') == 'deny':
            policy_allowed = False
            policy_reason = f"Blocked by deny policy '{matched_explicit['name']}'"
        elif matched_explicit and matched_explicit.get('action', 'allow') == 'allow':
            if dataplane_routable:
                policy_allowed = True
                policy_reason = f"Permitted by allow policy '{matched_explicit['name']}'"
            else:
                policy_allowed = False
                policy_reason = f"Blocked in dataplane: allow policy '{matched_explicit['name']}' has no private NIC route or S2S tunnel for target"
        elif in_grants:
            if dataplane_routable:
                policy_allowed = True
                policy_reason = 'Permitted by user/group allowed_cidrs or allowed_sites'
            elif eff_mode == 'full' and target_net.is_global and not target_net.is_private:
                policy_allowed = True
                policy_reason = 'Permitted via full-tunnel public internet egress'
            else:
                policy_allowed = False
                policy_reason = 'Blocked in dataplane: granted CIDR has no private NIC route or active S2S tunnel'
        elif eff_mode == 'full' and target_net.is_global and not target_net.is_private:
            policy_allowed = True
            policy_reason = 'Permitted via full-tunnel public internet egress'
        else:
            policy_allowed = False
            policy_reason = 'Denied by default-deny policy'
    elif src_site:
        from vpn import _sites_are_peered
        src_site_nets = [ipaddress.IPv4Network(c) for c in site_effective_subnets(src_site, all_routes)]

        matched_explicit = None
        for p in ordered_policies:
            st = p.get('source_type', 'cidr')
            src_match = (st == 'site' and p.get('source_ref') == src_site['id']) or (
                st == 'cidr' and p.get('source_cidr') and any(sn.overlaps(ipaddress.IPv4Network(p['source_cidr'])) for sn in src_site_nets)
            )
            if not src_match:
                continue
            dst_nets = _diag_policy_dst_nets(p, matched_site, target_net, all_routes)
            if any(target_net.subnet_of(dn) for dn in dst_nets) and _diag_proto_port_match(p, proto, port):
                matched_explicit = p
                break

        if targets_gateway_host:
            if matched_explicit and matched_explicit.get('action', 'allow') == 'deny':
                policy_allowed = False
                policy_reason = f"Blocked by deny policy '{matched_explicit['name']}'"
            elif proto == 'icmp':
                policy_allowed = True
                policy_reason = 'Permitted by gateway input protection (ICMP echo-request only)'
            else:
                policy_allowed = False
                policy_reason = 'Blocked by gateway input protection (chain input default-deny for IPsec traffic to gateway host)'
        elif matched_explicit:
            if matched_explicit.get('action', 'allow') == 'deny':
                policy_allowed = False
                policy_reason = f"Blocked by deny policy '{matched_explicit['name']}'"
            else:
                policy_allowed = True
                policy_reason = f"Permitted by policy '{matched_explicit['name']}'"
        elif matched_site:
            if src_site['id'] == matched_site['id']:
                policy_allowed = True
                policy_reason = 'Same site'
            elif _sites_are_peered(src_site, matched_site):
                policy_allowed = True
                policy_reason = f"Permitted by bidirectional site peering ({src_site['name']} <-> {matched_site['name']})"
            else:
                policy_allowed = False
                policy_reason = 'Denied by default-deny inter-site policy'
        else:
            if any(target_net.subnet_of(vn) for vn in vpc_nets) and src_site.get('allow_vpc', True):
                policy_allowed = True
                policy_reason = f"Permitted by site allow_vpc ({src_site['name']} <-> VPC)"
            else:
                policy_allowed = False
                policy_reason = 'Denied by default-deny policy'

    if policy_allowed is True and not targets_gateway_host and any(gn.subnet_of(target_net) for gn in gw_nets) and proto != 'icmp':
        policy_reason += ' (note: gateway host IP itself is protected by chain input default-deny)'

    ping_result = None
    if do_ping:
        if dry_run:
            ping_result = {'skipped': True, 'reason': 'dry-run'}
        else:
            try:
                p = subprocess.run(['ping', '-4', '-c', '2', '-W', '2', target_ip], capture_output=True, text=True, timeout=8)
                ping_result = {'reachable': p.returncode == 0, 'output': p.stdout.strip()[-400:]}
            except Exception as exc:
                ping_result = {'reachable': False, 'error': str(exc)}

    with lock:
        audit(
            'diagnostics_check',
            'diagnostics',
            None,
            detail={
                'target': str(target_net),
                'source_user_id': body.get('source_user_id'),
                'source_site_id': body.get('source_site_id'),
                'protocol': proto,
                'port': port,
                'ping': do_ping,
                'allowed': policy_allowed,
            },
        )
        db.commit()

    return {
        'target': str(target_net),
        'route': route_info,
        'tunnel': tunnel_status,
        'policy': {'allowed': policy_allowed, 'reason': policy_reason},
        'ping': ping_result,
    }


# ---------- Admin Backup Export / Import (Backend-only) ----------

@app.get('/api/backup/export', dependencies=[Depends(require_admin)])
def api_backup_export(
    include_pki: bool = Query(default=True),
    include_tokens: bool = Query(default=True),
    include_telemetry: bool = Query(default=True),
    x_backup_passphrase: str = Header(default=''),
):
    """Export full VPNaaS state (S2S, C2S, Groups, Routes, Firewall Rules, PKI). Admin-only, audited."""
    import backup
    bundle = backup.export_bundle(
        include_pki=include_pki,
        include_tokens=include_tokens,
        include_telemetry=include_telemetry,
        include_api_key=False,
    )
    payload = backup.encrypt_bundle(bundle, x_backup_passphrase) if x_backup_passphrase else bundle
    with lock:
        audit('export', 'backup', None, detail={'include_pki': include_pki, 'include_tokens': include_tokens, 'encrypted': bool(x_backup_passphrase)})
        db.commit()
    stamp = bundle['exported_at'].replace('-', '').replace(':', '')
    return JSONResponse(
        payload,
        headers={
            'Cache-Control': 'no-store',
            'Content-Disposition': f'attachment; filename="vpnaas-backup-{stamp}.json"',
        },
    )


@app.post('/api/backup/import', dependencies=[Depends(require_admin)])
def api_backup_import(
    body: dict = Body(...),
    restore_pki: bool = Query(default=True),
    restore_tokens: bool = Query(default=False),
    restore_telemetry: bool = Query(default=True),
    dry_run: bool = Query(default=False),
    x_backup_passphrase: str = Header(default=''),
):
    """Semantically validate and atomically restore a VPNaaS backup bundle. Admin-only, audited."""
    import backup
    bundle = backup.decrypt_bundle(body, x_backup_passphrase) if isinstance(body, dict) and body.get('format') == backup.ENCRYPTED_FORMAT else body
    if dry_run:
        return JSONResponse(
            {'dry_run': True, 'valid': True, **backup.summary_of_bundle(bundle, check_semantics=True, restore_pki=restore_pki)},
            headers={'Cache-Control': 'no-store'},
        )
    result = backup.import_bundle(
        bundle,
        restore_pki=restore_pki,
        restore_tokens=restore_tokens,
        restore_telemetry=restore_telemetry,
        restore_api_key=False,
        apply_vpn=True,
    )
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})
