"""Per-account concurrent session limit enforcement (strongSwan has no native per-EAP-user cap).

Every interval the enforcer takes one complete VICI/swanctl snapshot, groups
ESTABLISHED/REKEYING IKE SAs by authenticated EAP identity (case-insensitive)
and enforces effective `max_sessions` (user + enabled C2S groups), terminating
the newest surplus SAs by numeric IKE unique id (`--ike-id`). Short make-before-
break reauthentication overlaps (<60s) from the exact same remote host:port are
counted as one session; older duplicate SAs from the same endpoint count
individually. Dry-run, daemon errors and malformed snapshots never terminate.
"""
import asyncio
import logging
import os
import sys

log = logging.getLogger('vpnaas.sessions')
if not log.handlers:
    handler = logging.StreamHandler(sys.stderr)  # systemd unit -> journald
    handler.setFormatter(logging.Formatter('vpnaas-sessions %(levelname)s %(message)s'))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False

INTERVAL = float(os.environ.get('VPNAAS_SESSION_LIMIT_INTERVAL', '5'))
REAUTH_OVERLAP_SEC = int(os.environ.get('VPNAAS_REAUTH_OVERLAP_SEC', '60'))
TASK = None


def _age(sa):
    try:
        return int(sa.get('established', 0))
    except (TypeError, ValueError):
        return 0


def _uid(sa):
    try:
        return int(sa.get('uniqueid'))
    except (TypeError, ValueError):
        return None


def _group_sessions(mine):
    """Group SAs into logical sessions: merge same host:port ONLY for short (<60s) reauth overlaps."""
    by_ep = {}
    for sa in mine:
        by_ep.setdefault((sa.get('remote-host'), sa.get('remote-port')), []).append(sa)
    sessions_out = []
    for group in by_ep.values():
        if len(group) == 1:
            sessions_out.append(group)
            continue
        # Sort oldest first
        ordered = sorted(group, key=lambda s: (-_age(s), _uid(s)))
        primary = [ordered[0]]
        for extra in ordered[1:]:
            if _age(extra) < REAUTH_OVERLAP_SEC:
                primary.append(extra)
            else:
                sessions_out.append([extra])
        sessions_out.append(primary)
    return sessions_out


def plan(users, sas, groups=None, certs=None):
    """Return [(user, ike_id)] to terminate: newest surplus beyond effective max_sessions."""
    from runtime import _user_matches_sa
    from store import effective_user_policy

    certs_by_id = {c['id']: c for c in (certs or [])}
    result = []
    for user in users:
        _, limit = effective_user_policy(user, groups=groups)
        mine = []
        for sa in sas:
            if sa.get('state') not in ('ESTABLISHED', 'REKEYING') or _uid(sa) is None:
                continue
            if not _user_matches_sa(user, sa, certs_by_id=certs_by_id):
                continue
            mine.append(sa)
        grouped = _group_sessions(mine)
        if len(grouped) <= limit:
            continue
        # Oldest first: longest established, then lowest (earliest) unique id.
        ordered = sorted(
            grouped,
            key=lambda group: (-max(_age(s) for s in group), min(_uid(s) for s in group)),
        )
        for group in ordered[limit:]:
            for sa in sorted(group, key=_uid):
                result.append((user, str(_uid(sa))))
    return result


def enforce_once():
    if os.environ.get('VPNAAS_DRY_RUN') == '1':
        return []
    import vpn
    from runtime import site_runtime, user_runtime
    from vici_client import list_sas
    from store import lock, rows, audit, db, effective_user_policy
    sas = list_sas()
    with lock:
        all_users = rows('users')
        users = [u for u in all_users if u.get('enabled', True)]
        all_sites = rows('sites')
        all_groups = rows('groups')
        all_certs = rows('certs')
    # Reuse the single VICI snapshot to persist last_connected_at even when no UI/Portal polls.
    try:
        if all_sites:
            site_runtime(all_sites, sas=sas)
        if all_users:
            user_runtime(all_users, sas=sas, certs=all_certs)
    except Exception:
        pass
    actions = []
    for user, ike_id in plan(users, sas, groups=all_groups, certs=all_certs):
        ok = True
        try:
            # Numeric unique id selects exactly one IKE_SA (and its CHILD_SAs).
            vpn.run(['swanctl', '--terminate', '--ike-id', ike_id, '--force'], timeout=10)
        except Exception:
            ok = False
        _, eff_max = effective_user_policy(user, groups=all_groups)
        log.warning('session limit: user id=%s username=%s max_sessions=%s terminated IKE_SA #%s ok=%s',
                    user['id'], user['username'], eff_max, ike_id, ok)
        if ok:
            with lock:
                try:
                    audit('session_limit', 'users', user['id'], actor='session-enforcer', detail={'ike_id': ike_id, 'max_sessions': eff_max})
                    db.commit()
                except Exception:
                    db.rollback()
        actions.append({'user_id': user['id'], 'username': user['username'], 'ike_id': ike_id, 'ok': ok})
    return actions


async def session_limit_loop(interval=None):
    interval = INTERVAL if interval is None else interval
    log.info('session limit enforcer started, interval %ss', interval)
    while True:
        try:
            await asyncio.to_thread(enforce_once)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # non-fatal: never take the API down
            log.error('session limit check skipped: %s', type(exc).__name__)
        await asyncio.sleep(interval)


def start():
    global TASK
    if os.environ.get('VPNAAS_DRY_RUN') == '1' or os.environ.get('VPNAAS_SESSION_LIMIT') == '0':
        TASK = None
        return None
    TASK = asyncio.create_task(session_limit_loop())
    return TASK


async def stop():
    global TASK
    task, TASK = TASK, None
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
