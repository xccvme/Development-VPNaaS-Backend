"""Token-based authentication, per-IP rate limiting, actor context, and scoped RBAC.

Supports:
- `X-API-Key: <token>` (100% backward compatible with existing UI & scripts)
- `Authorization: Bearer <token>` (standard Token-based auth for Customer Portal)

The bootstrap key in `VPNAAS_API_KEY` always has role `admin`.
Additional scoped tokens (`admin`, `operator`, `readonly`) are persisted in SQLite
as SHA-256 hashes only; plaintext is returned once at creation.
"""
import contextvars
import datetime
import hashlib
import ipaddress
import os
import re
import secrets
import threading
import time
from fastapi import Header, HTTPException, Request
from starlette.concurrency import run_in_threadpool

ROLES = ('readonly', 'operator', 'admin')
_ROLE_RANK = {'readonly': 1, 'operator': 2, 'admin': 3}
_TOKEN_NAME = re.compile(r'[A-Za-z0-9 _.@:-]{1,64}')
_FORWARDED_ACTOR_RE = re.compile(r'^[A-Za-z0-9_.@:-]{1,64}$')

_CURRENT_ACTOR: contextvars.ContextVar = contextvars.ContextVar('vpnaas_actor', default=None)
_RL_LOCK = threading.Lock()
_AUTH_FAILS: dict = {}
_RL_AUDITED: dict = {}
_LAST_USED_TS: dict = {}
_MAX_RL_IPS = 4096
_LAST_USED_INTERVAL_SEC = 60.0


def current_actor() -> dict:
    """Return the authenticated actor metadata for the current request context."""
    val = _CURRENT_ACTOR.get()
    return dict(val) if isinstance(val, dict) else {}


def set_actor(actor: dict):
    """Explicitly set actor context (e.g., CLI/system actions)."""
    return _CURRENT_ACTOR.set(dict(actor) if actor else None)


def clear_actor():
    """Reset actor context after a request completes."""
    _CURRENT_ACTOR.set(None)


def reset_rate_limit():
    """Clear in-memory failed authentication buckets (primarily for test isolation)."""
    with _RL_LOCK:
        _AUTH_FAILS.clear()
        _RL_AUDITED.clear()
        _LAST_USED_TS.clear()


def _rate_limit_cfg() -> tuple:
    try:
        limit = int(os.environ.get('VPNAAS_AUTH_RATE_LIMIT', '10'))
    except ValueError:
        limit = 10
    try:
        window = int(os.environ.get('VPNAAS_AUTH_RATE_WINDOW', '60'))
    except ValueError:
        window = 60
    return max(0, limit), max(1, window)


def _client_ip(request: Request = None) -> str:
    if request is None:
        return ''
    if request.client and request.client.host:
        return str(request.client.host)
    return ''


def _audit_auth_event(action: str, ident=None, *, actor: str = '', role: str = '', source_ip: str = '', outcome: str = 'failure', detail=None):
    try:
        from store import audit, db, lock
        with lock:
            audit(
                action,
                'auth',
                ident,
                actor=actor or 'anonymous',
                role=role or '',
                source_ip=source_ip,
                outcome=outcome,
                detail=detail,
            )
            db.commit()
    except Exception:
        pass


def _evict_rl_locked(cutoff: float):
    """Prune expired rate-limit buckets and bound memory to _MAX_RL_IPS distinct IPs."""
    if len(_AUTH_FAILS) > _MAX_RL_IPS:
        for ip in [k for k, v in _AUTH_FAILS.items() if not any(ts > cutoff for ts in v)]:
            _AUTH_FAILS.pop(ip, None)
            _RL_AUDITED.pop(ip, None)
        while len(_AUTH_FAILS) > _MAX_RL_IPS:
            oldest_ip = min(_AUTH_FAILS.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)[0]
            _AUTH_FAILS.pop(oldest_ip, None)
            _RL_AUDITED.pop(oldest_ip, None)
    if len(_RL_AUDITED) > _MAX_RL_IPS:
        for ip in [k for k, ts in _RL_AUDITED.items() if ts <= cutoff]:
            _RL_AUDITED.pop(ip, None)
        while len(_RL_AUDITED) > _MAX_RL_IPS:
            oldest_ip = min(_RL_AUDITED.items(), key=lambda kv: kv[1])[0]
            _RL_AUDITED.pop(oldest_ip, None)


def _handle_auth_failure(source_ip: str, reason: str, path: str = ''):
    """Enforce per-IP rate limiting on invalid credentials without locking out valid admins.

    Audits `auth_rate_limited` at most once per window per IP to prevent SQLite audit flooding.
    """
    limit, window = _rate_limit_cfg()
    if limit > 0 and source_ip:
        now = time.monotonic()
        cutoff = now - window
        should_audit_rl = False
        retry_after = None
        attempts = 0
        with _RL_LOCK:
            stamps = [ts for ts in _AUTH_FAILS.get(source_ip, []) if ts > cutoff]
            if len(stamps) >= limit:
                _AUTH_FAILS[source_ip] = stamps
                retry_after = max(1, int(window - (now - stamps[0])) + 1)
                attempts = len(stamps)
                last_audited = _RL_AUDITED.get(source_ip, 0.0)
                if now - last_audited >= window:
                    _RL_AUDITED[source_ip] = now
                    should_audit_rl = True
                _evict_rl_locked(cutoff)
            else:
                stamps.append(now)
                _AUTH_FAILS[source_ip] = stamps
                _evict_rl_locked(cutoff)
        if retry_after is not None:
            if should_audit_rl:
                _audit_auth_event(
                    'auth_rate_limited',
                    source_ip=source_ip,
                    outcome='blocked',
                    detail={'attempts': attempts, 'window_sec': window},
                )
            raise HTTPException(
                429,
                'Too many failed authentication attempts; retry later',
                headers={'Retry-After': str(retry_after)},
            )
    _audit_auth_event(
        'auth_fail',
        source_ip=source_ip,
        outcome='failure',
        detail={'reason': reason, 'path': path},
    )


def init_tokens_table(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        token_hash TEXT UNIQUE NOT NULL,
        prefix TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        expires_at TEXT,
        revoked INTEGER DEFAULT 0,
        last_used_at TEXT
    )''')
    conn.commit()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def _now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _extract_token(x_api_key: str, authorization: str) -> str:
    if x_api_key:
        return x_api_key.strip()
    if authorization:
        parts = authorization.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == 'bearer' and parts[1].strip():
            return parts[1].strip()
    return ''


def _is_trusted_proxy_peer(peer_ip: str) -> bool:
    """True when the direct TCP peer is loopback (co-hosted UI console) or listed in VPNAAS_TRUSTED_PROXY_IPS."""
    if not peer_ip:
        return False
    if peer_ip in ('127.0.0.1', '::1', 'localhost', 'testclient'):
        return True
    try:
        if ipaddress.ip_address(peer_ip).is_loopback:
            return True
    except ValueError:
        pass
    extra = os.environ.get('VPNAAS_TRUSTED_PROXY_IPS', '')
    if extra:
        allowed = {x.strip() for x in extra.split(',') if x.strip()}
        if peer_ip in allowed:
            return True
    return False


def _resolve_forwarded_audit_ctx(request: Request, principal: dict, peer_ip: str) -> tuple:
    """Resolve effective (actor, source_ip) honoring X-VPNaaS-Actor / X-VPNaaS-Client-IP ONLY from trusted admin proxies."""
    actor = principal['name']
    source_ip = peer_ip
    if request is None or principal.get('role') != 'admin' or not _is_trusted_proxy_peer(peer_ip):
        return actor, source_ip
    raw_actor = (request.headers.get('x-vpnaas-actor') or '').strip()
    if raw_actor and _FORWARDED_ACTOR_RE.fullmatch(raw_actor):
        actor = raw_actor
    raw_ip = (request.headers.get('x-vpnaas-client-ip') or '').strip()
    if raw_ip:
        try:
            source_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            pass
    return actor, source_ip


def authenticate(token: str):
    if not token:
        raise HTTPException(401, 'Unauthorized')
    root_key = os.environ.get('VPNAAS_API_KEY', '')
    if root_key and secrets.compare_digest(token, root_key):
        return {'role': 'admin', 'token_id': None, 'name': 'root-api-key'}

    from store import db, lock
    digest = _hash(token)
    now_mono = time.monotonic()
    with lock:
        row = db.execute(
            'SELECT id, name, role, expires_at, revoked FROM tokens WHERE token_hash = ?',
            (digest,),
        ).fetchone()
        if not row:
            raise HTTPException(401, 'Unauthorized')
        token_id, name, role, expires_at, revoked = row
        if revoked:
            raise HTTPException(401, 'Token revoked')
        if expires_at:
            try:
                exp = datetime.datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=datetime.timezone.utc)
                if _now_utc() >= exp:
                    raise HTTPException(401, 'Token expired')
            except HTTPException:
                raise
            except ValueError:
                raise HTTPException(401, 'Unauthorized')
        if role not in _ROLE_RANK:
            raise HTTPException(401, 'Unauthorized')
        should_touch = False
        with _RL_LOCK:
            last_t = _LAST_USED_TS.get(token_id, 0.0)
            if (now_mono - last_t) >= _LAST_USED_INTERVAL_SEC:
                _LAST_USED_TS[token_id] = now_mono
                should_touch = True
        if should_touch:
            db.execute(
                'UPDATE tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?',
                (token_id,),
            )
            db.commit()
        return {'role': role, 'token_id': token_id, 'name': name}


def require_role(min_role: str):
    min_rank = _ROLE_RANK[min_role]

    # Async dependency runs on the event-loop coroutine context so `_CURRENT_ACTOR.set(...)`
    # propagates cleanly into FastAPI sync endpoints, while all blocking SQLite/lock work
    # is offloaded via `run_in_threadpool` so the event loop never stalls (NEW9-R-02).
    async def _dep(
        request: Request,
        x_api_key: str = Header(default=''),
        authorization: str = Header(default=''),
    ):
        peer_ip = _client_ip(request)
        path = request.url.path if request is not None else ''
        raw_token = _extract_token(x_api_key, authorization)
        try:
            principal = await run_in_threadpool(authenticate, raw_token)
        except HTTPException as exc:
            await run_in_threadpool(_handle_auth_failure, peer_ip, str(exc.detail), path)
            raise
        eff_actor, eff_ip = _resolve_forwarded_audit_ctx(request, principal, peer_ip)
        actor_ctx = {
            'actor': eff_actor,
            'role': principal['role'],
            'token_id': principal['token_id'],
            'source_ip': eff_ip,
        }
        _CURRENT_ACTOR.set(actor_ctx)
        if _ROLE_RANK[principal['role']] < min_rank:
            await run_in_threadpool(
                _audit_auth_event,
                'auth_denied',
                principal.get('token_id'),
                actor=eff_actor,
                role=principal['role'],
                source_ip=eff_ip,
                outcome='denied',
                detail={'required': min_role, 'path': path},
            )
            raise HTTPException(403, f'Insufficient token role; requires {min_role}')
        return principal

    return _dep


authorize = require_role('readonly')
require_readonly = require_role('readonly')
require_operator = require_role('operator')
require_admin = require_role('admin')


def list_tokens():
    from store import db, lock
    with lock:
        cur = db.execute(
            'SELECT id, name, prefix, role, created_at, expires_at, revoked, last_used_at '
            'FROM tokens ORDER BY id'
        )
        return [
            {
                'id': r[0],
                'name': r[1],
                'prefix': r[2],
                'role': r[3],
                'created_at': r[4],
                'expires_at': r[5],
                'revoked': bool(r[6]),
                'last_used_at': r[7],
            }
            for r in cur.fetchall()
        ]


def create_token(body: dict):
    if not isinstance(body, dict):
        raise HTTPException(422, 'Invalid request')
    allowed = {'name', 'role', 'expires_days'}
    if set(body) - allowed:
        raise HTTPException(422, 'Unknown fields')
    name = body.get('name')
    if not isinstance(name, str) or not _TOKEN_NAME.fullmatch(name):
        raise HTTPException(422, 'Invalid token name')
    role = body.get('role', 'operator')
    if role not in ROLES:
        raise HTTPException(422, 'role must be readonly, operator, or admin')
    expires_days = body.get('expires_days')
    expires_at = None
    if expires_days is not None:
        if type(expires_days) is not int or not 1 <= expires_days <= 3650:
            raise HTTPException(422, 'expires_days must be an integer 1..3650')
        expires_at = (_now_utc() + datetime.timedelta(days=expires_days)).strftime('%Y-%m-%dT%H:%M:%SZ')

    plaintext = 'vpnaas_' + secrets.token_urlsafe(32)
    prefix = plaintext[:14]
    digest = _hash(plaintext)

    from store import db, lock, audit
    import sqlite3
    with lock:
        try:
            cur = db.execute(
                'INSERT INTO tokens(name, token_hash, prefix, role, expires_at) VALUES(?,?,?,?,?)',
                (name, digest, prefix, role, expires_at),
            )
            ident = cur.lastrowid
            audit('create', 'tokens', ident, detail={'name': name, 'role': role})
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            raise HTTPException(409, 'Token name already exists')
        row = db.execute(
            'SELECT id, name, prefix, role, created_at, expires_at, revoked, last_used_at '
            'FROM tokens WHERE id = ?',
            (ident,),
        ).fetchone()
    return {
        'id': row[0],
        'name': row[1],
        'prefix': row[2],
        'role': row[3],
        'created_at': row[4],
        'expires_at': row[5],
        'revoked': bool(row[6]),
        'last_used_at': row[7],
        'token': plaintext,
    }


def revoke_token(ident: int):
    from store import db, lock, audit
    with lock:
        row = db.execute('SELECT id, name FROM tokens WHERE id = ?', (ident,)).fetchone()
        if not row:
            raise HTTPException(404, 'Not found')
        db.execute('UPDATE tokens SET revoked = 1 WHERE id = ?', (ident,))
        audit('revoke', 'tokens', ident, detail={'name': row[1]})
        db.commit()
    return {'revoked': True, 'id': ident}
