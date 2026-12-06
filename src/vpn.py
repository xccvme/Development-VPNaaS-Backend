"""Only validated database fields reach generated configuration. No shell execution."""
import ipaddress
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from fastapi import HTTPException
from store import (
    DEFAULT_ESP_LIFETIME,
    DEFAULT_ESP_PROPOSALS,
    DEFAULT_IKE_LIFETIME,
    DEFAULT_IKE_PROPOSALS,
    IFNAME_RE,
    LAN_PLACEHOLDER,
    c2s_esp_proposals,
    c2s_ike_proposals,
    effective_user_cidrs,
    effective_user_policy,
    effective_user_site_ids,
    parse_ports,
    rows,
    site_effective_subnets,
    ts_split,
    vpc_cidrs,
)

CONF = pathlib.Path('/etc/swanctl/conf.d/vpnaas.conf')
PUBLIC_IF = os.environ.get('VPNAAS_PUBLIC_IF', 'ens3')
PUBLIC_IP = os.environ.get('VPNAAS_PUBLIC_IP', '203.0.113.10')
LAN_IF = os.environ.get('VPNAAS_LAN_IF', 'ens8')
LAN_IP = os.environ.get('VPNAAS_LAN_IP', '10.10.7.14')
LAN_CIDR = os.environ.get('VPNAAS_LAN_CIDR', '10.10.7.0/24')

# Full-tunnel users may reach the internet but never these non-public ranges
# (other than their own allowed_cidrs, accepted earlier). Includes the VIP pool.
NON_PUBLIC = '{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 }'
FULL_MSS = 1300
ISOLATED_SENTINEL = '192.0.2.254/32'

_SAFE_TOKEN_RE = re.compile(r'^[A-Za-z0-9_@.:,%+-]{1,256}$')
_SAFE_SECRET_RE = re.compile(r'^[^\r\n"\\{};]{1,256}$')


def _s_token(value, label='token'):
    s = str(value or '').strip()
    if not s or not _SAFE_TOKEN_RE.fullmatch(s):
        raise ValueError(f'Unsafe {label} for config rendering')
    return s


def _s_secret(value):
    s = str(value or '')
    if not s or not _SAFE_SECRET_RE.fullmatch(s):
        raise ValueError('Unsafe secret for config rendering')
    return s


def _s_cidr(value):
    return str(ipaddress.IPv4Network(str(value).strip(), strict=False))


def _s_ts(value):
    parts = [_s_cidr(x) for x in ts_split(value)]
    if not parts:
        raise ValueError('Empty traffic selector')
    return ','.join(parts)


def _s_ifname(value):
    s = str(value or '').strip()
    if not IFNAME_RE.fullmatch(s):
        raise ValueError('Unsafe interface name')
    return s


def public_if():
    return os.environ.get('VPNAAS_PUBLIC_IF', PUBLIC_IF)


def public_ip():
    return os.environ.get('VPNAAS_PUBLIC_IP', PUBLIC_IP)


def bind_ip():
    """Local socket IPv4 for strongSwan local_addrs (equals public_ip unless behind 1:1 NAT / Floating IP)."""
    return os.environ.get('VPNAAS_BIND_IP') or public_ip()


def lan_if():
    return os.environ.get('VPNAAS_LAN_IF', LAN_IF)


def lan_ip():
    return os.environ.get('VPNAAS_LAN_IP', LAN_IP)


def lan_cidr():
    return os.environ.get('VPNAAS_LAN_CIDR', LAN_CIDR)


def full_dns():
    raw = os.environ.get('VPNAAS_FULL_DNS', '1.1.1.1,8.8.8.8')
    servers = [str(ipaddress.IPv4Address(x.strip())) for x in raw.split(',') if x.strip()]
    if not 0 < len(servers) <= 4:
        raise ValueError('VPNAAS_FULL_DNS must list 1-4 IPv4 addresses')
    return servers


def is_full(user, groups=None):
    return effective_user_policy(user, groups=groups)[0] == 'full'


def run(args, timeout=20, input=None):
    result = subprocess.run(args, input=input, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        err = (result.stderr or result.stdout or '').strip()
        safe_lines = [l for l in err.splitlines() if 'secret' not in l.lower() and 'psk' not in l.lower()]
        snippet = ' | '.join(safe_lines)[:400]
        cmd = str(args[0]) if args else 'cmd'
        print(f'[vpnaas] {cmd} failed (rc={result.returncode}): {snippet}', file=sys.stderr, flush=True)
        raise RuntimeError(f'VPN command failed ({cmd})')
    return result.stdout


def _lease(value):
    from pool import network
    if not value:
        raise HTTPException(409, 'User VIP missing; migrate database first')
    addr = ipaddress.IPv4Address(value)
    if addr not in network() or addr in (network().network_address, network().broadcast_address):
        raise HTTPException(409, 'Invalid persisted user VIP')
    return str(addr)


def vip(user):
    return _lease(user.get('virtual_ip'))


def session_vips(user, groups=None):
    """Primary VIP first, then extra VIPs clamped to effective max_sessions (user + active groups)."""
    vips = [vip(user)] + [_lease(v) for v in user.get('extra_virtual_ips', [])]
    if groups is not None:
        _, eff_max = effective_user_policy(user, groups=groups)
        vips = vips[:max(1, eff_max)]
    return vips


def pool_names(user, groups=None):
    return [f"pool-{user['id']}"] + [f"pool-{user['id']}-{n}" for n in range(2, len(session_vips(user, groups=groups)) + 1)]


def is_hub(connection):
    return connection.get('topology') == 'hub'


def hub_children(c):
    """{side letter: (conn name, child name, local_ts on hub, remote_ts on hub)}."""
    a, b = _s_ts(c['site_a']['subnets']), _s_ts(c['site_b']['subnets'])
    i = c['id']
    return {'a': (f'hub-{i}-a', f'hub-{i}-a-net', b, a), 'b': (f'hub-{i}-b', f'hub-{i}-b-net', a, b)}


def hub_blocks(c):
    pub = _s_token(public_ip(), 'public_ip')
    bind = _s_token(bind_ip(), 'bind_ip')
    out = []
    for x, (conn, child, local_ts, remote_ts) in hub_children(c).items():
        site = c['site_' + x]
        out.append(f'''{conn} {{
 version = 2
 local_addrs = {bind}
 remote_addrs = {_s_token(site['address'], 'address')}
 proposals = {DEFAULT_IKE_PROPOSALS}
 unique = replace
 encap = yes
 dpd_delay = 30s
 local {{ auth = psk
 id = {pub}
 }}
 remote {{ auth = psk
 id = {_s_token(site['id'], 'site_id')}
 }}
 children {{ {child} {{
 local_ts = {local_ts}
 remote_ts = {remote_ts}
 esp_proposals = {DEFAULT_ESP_PROPOSALS}
 start_action = none
 dpd_action = clear
 }} }}
}}''')
    return out


def _policy_connects_sites(policy, site_a, site_b, routes=None):
    """Return True if an enabled allow policy explicitly permits traffic between site_a and site_b (no broad CIDR overlap)."""
    if not policy.get('enabled', True) or policy.get('action', 'allow') != 'allow':
        return False
    st, dt = policy.get('source_type', 'cidr'), policy.get('destination_type', 'cidr')
    if st == 'site' and dt == 'site':
        pair = {policy.get('source_ref'), policy.get('destination_ref')}
        return pair == {site_a['id'], site_b['id']}
    a_nets = [ipaddress.IPv4Network(x) for x in site_effective_subnets(site_a, routes or [])]
    b_nets = [ipaddress.IPv4Network(x) for x in site_effective_subnets(site_b, routes or [])]

    def _matches(ep_type, ref, cidr_val, target_nets, target_sid):
        if ep_type == 'site':
            return ref == target_sid
        if ep_type == 'cidr' and cidr_val:
            net = ipaddress.IPv4Network(cidr_val)
            # Use strict subnet_of so a broad supernet never meshes unrelated sites!
            return any(net.subnet_of(tn) for tn in target_nets)
        return False

    ab = _matches(st, policy.get('source_ref'), policy.get('source_cidr'), a_nets, site_a['id']) and _matches(
        dt, policy.get('destination_ref'), policy.get('destination_cidr'), b_nets, site_b['id']
    )
    ba = _matches(st, policy.get('source_ref'), policy.get('source_cidr'), b_nets, site_b['id']) and _matches(
        dt, policy.get('destination_ref'), policy.get('destination_cidr'), a_nets, site_a['id']
    )
    return ab or ba


def _sites_are_peered(site_a, site_b):
    """True when site_a and site_b are explicitly linked via peer_sites (symmetric)."""
    if site_a['id'] == site_b['id']:
        return False
    return (site_b['id'] in site_a.get('peer_sites', [])) or (site_a['id'] in site_b.get('peer_sites', []))


def site_local_ts(site, sites=None, users=None, groups=None, policies=None, routes=None):
    """Compute Hub's local_ts for a Multi-Site S2S peer."""
    if site.get('local_ts'):
        return _s_ts(site['local_ts'])
    from pool import network as pool_network
    sites = sites or []
    users = users or []
    groups = groups or []
    policies = policies or []
    routes = routes or []

    out = []
    my_nets = [ipaddress.IPv4Network(x) for x in site_effective_subnets(site, routes)]

    def add(c):
        if not c:
            return
        try:
            net = ipaddress.IPv4Network(c)
        except ValueError:
            return
        if any(net.overlaps(m) for m in my_nets):
            return
        if str(net) not in out:
            out.append(str(net))

    if site.get('allow_vpc', True):
        for c in vpc_cidrs(routes):
            add(c)

    # Inter-site subnets ONLY when explicitly peered via peer_sites OR connected by an enabled allow policy (default deny).
    for other in sites:
        if other['id'] == site['id'] or not other.get('enabled', True):
            continue
        if _sites_are_peered(site, other) or any(_policy_connects_sites(p, site, other, routes=routes) for p in policies):
            for c in site_effective_subnets(other, routes):
                add(c)

    # C2S VIP pool when any enabled user/group/policy grants access to this site.
    enabled_gids = {g['id'] for g in groups if g.get('enabled', True)}
    c2s_allowed = False
    for u in users:
        if not u.get('enabled', True):
            continue
        if site['id'] in effective_user_site_ids(u, groups, sites, policies=policies):
            c2s_allowed = True
            break
        u_nets = [ipaddress.IPv4Network(c) for c in effective_user_cidrs(u, groups, sites, routes, policies=policies)]
        # Strict subnet_of prevents broad user CIDRs from leaking VIP pool into unrelated sites.
        if any(un.subnet_of(mn) for un in u_nets for mn in my_nets):
            c2s_allowed = True
            break
    if not c2s_allowed:
        for p in policies:
            if not p.get('enabled', True) or p.get('action', 'allow') != 'allow':
                continue
            if p.get('destination_type') == 'site' and p.get('destination_ref') == site['id']:
                if p.get('source_type') == 'user':
                    c2s_allowed = True
                    break
                if p.get('source_type') == 'group' and p.get('source_ref') in enabled_gids:
                    c2s_allowed = True
                    break
    if c2s_allowed:
        add(str(pool_network()))

    if not out:
        lc = lan_cidr()
        out.append(lc if (site.get('allow_vpc', True) and lc != LAN_PLACEHOLDER) else ISOLATED_SENTINEL)
    return ','.join(out)


def active_cert_ids(users, sites):
    """Set of certificate IDs bound to currently enabled pubkey/eap-tls users and pubkey sites."""
    ids = set()
    for u in (users or []):
        if u.get('enabled', True) and u.get('auth_method', 'eap-mschapv2') in ('pubkey', 'eap-tls') and u.get('cert_id'):
            ids.add(int(u['cert_id']))
    for s in (sites or []):
        if s.get('enabled', True) and s.get('auth_method', 'psk') == 'pubkey' and s.get('cert_id'):
            ids.add(int(s['cert_id']))
    return ids


def _site_block(site, local_ts, certs_by_id, remote_ts=None):
    import pki
    pub = _s_token(public_ip(), 'public_ip')
    bind = _s_token(bind_ip(), 'bind_ip')
    i = int(site['id'])
    conn = f'site-n-{i}'
    child = f'site-n-{i}-net'
    encap_line = ' encap = yes\n' if site.get('encap', True) else ''
    dpd = int(site.get('dpd_delay', 30))
    ike_lt = int(site.get('ike_lifetime', DEFAULT_IKE_LIFETIME))
    esp_lt = int(site.get('esp_lifetime', DEFAULT_ESP_LIFETIME))
    start_act = _s_token(site.get('start_action', 'none'), 'start_action')
    dpd_act = 'restart' if start_act in ('start', 'trap') else 'clear'
    close_line = '\n close_action = start' if start_act == 'start' else ''
    ike_p = _s_token(site.get('ike_proposals', DEFAULT_IKE_PROPOSALS), 'ike_proposals')
    esp_p = _s_token(site.get('esp_proposals', DEFAULT_ESP_PROPOSALS), 'esp_proposals')
    if site.get('auth_method', 'psk') == 'pubkey':
        cid = site.get('cert_id')
        cert = certs_by_id.get(cid) or {}
        remote_id = _s_token(cert.get('san') or site['ike_id'], 'remote_id')
        pin_line = f' certs = {pki.peer_cert_filename(cid)}\n' if (cid and cert.get('cert_pem')) else ''
        local_auth = f' local {{ auth = pubkey\n certs = server.pem\n id = {pub}\n }}'
        remote_auth = f' remote {{ auth = pubkey\n id = {remote_id}\n{pin_line} cacerts = ca.pem\n revocation = strict\n }}'
    else:
        local_auth = f' local {{ auth = psk\n id = {pub}\n }}'
        remote_auth = f' remote {{ auth = psk\n id = {_s_token(site["ike_id"], "ike_id")}\n }}'
    return f'''{conn} {{
 version = 2
 local_addrs = {bind}
 remote_addrs = {_s_token(site['address'], 'address')}
 proposals = {ike_p}
 rekey_time = {ike_lt}s
 unique = replace
{encap_line} dpd_delay = {dpd}s
{local_auth}
{remote_auth}
 children {{ {child} {{
 local_ts = {_s_ts(local_ts)}
 remote_ts = {_s_ts(remote_ts or site['subnets'])}
 esp_proposals = {esp_p}
 rekey_time = {esp_lt}s
 start_action = {start_act}
 dpd_action = {dpd_act}{close_line}
 }} }}
}}'''


def _render_user_block(u, bind, pub, groups, sites, routes, policies, certs_by_id, c2s_ike, c2s_esp):
    import pki
    i = int(u['id'])
    eff_cidrs = effective_user_cidrs(u, groups, sites, routes, policies=policies) if (
        groups or sites or routes or policies or u.get('groups') or u.get('allowed_sites') or u.get('allow_vpc') or u.get('allow_all_sites')
    ) else u['allowed_cidrs']
    full_mode = is_full(u, groups=groups)
    if not full_mode and not eff_cidrs:
        return None
    local_ts = '0.0.0.0/0' if full_mode else ','.join(_s_cidr(c) for c in eff_cidrs)
    auth_method = u.get('auth_method', 'eap-mschapv2')
    cid = u.get('cert_id')
    cert = certs_by_id.get(cid) or {}
    if auth_method == 'pubkey':
        if cert.get('revoked'):
            return None
        client_id = _s_token(cert.get('san') or u['username'], 'client_id')
        pin_line = f' certs = {pki.peer_cert_filename(cid)}\n' if (cid and cert.get('cert_pem')) else ''
        remote_block = f''' remote {{ auth = pubkey
 id = {client_id}
{pin_line} cacerts = ca.pem
 revocation = strict
 }}'''
    elif auth_method == 'eap-tls':
        if cert.get('revoked'):
            return None
        client_id = _s_token(cert.get('san') or u['username'], 'eap_id')
        pin_line = f' certs = {pki.peer_cert_filename(cid)}\n' if (cid and cert.get('cert_pem')) else ''
        remote_block = f''' remote {{ auth = eap-tls
 eap_id = {client_id}
 id = %any
{pin_line} cacerts = ca.pem
 revocation = strict
 }}'''
    else:
        remote_block = f''' remote {{ auth = eap-mschapv2
 eap_id = {_s_token(u['username'], 'username')}
 id = %any
 }}'''
    return f'''user-{i} {{
 version = 2
 local_addrs = {bind}
 remote_addrs = %any
 proposals = {c2s_ike}
 rekey_time = 28800s
 pools = {','.join(pool_names(u, groups=groups))}
 fragmentation = yes
 send_cert = always
 unique = never
 dpd_delay = 30s
 local {{ auth = pubkey
 certs = server.pem
 id = {pub}
 }}
{remote_block}
 children {{ c2s-{i} {{
 local_ts = {local_ts}
 remote_ts = dynamic
 esp_proposals = {c2s_esp}
 rekey_time = 7200s
 dpd_action = clear
 }} }}
}}'''


def render(connections, users, sites=None, groups=None, policies=None, certs=None, routes=None):
    pub = _s_token(public_ip(), 'public_ip')
    bind = _s_token(bind_ip(), 'bind_ip')
    sites = sites or []
    groups = groups or []
    policies = policies or []
    routes = routes or []
    certs_by_id = {c['id']: c for c in (certs or [])}
    c2s_ike = _s_token(c2s_ike_proposals(), 'c2s_ike_proposals')
    c2s_esp = _s_token(c2s_esp_proposals(), 'c2s_esp_proposals')

    lines = ['connections {']
    for c in connections:
        if not c['enabled']:
            continue
        if is_hub(c):
            lines.extend(hub_blocks(c))
            continue
        i = int(c['id'])
        lines.append(f'''site-{i} {{
 version = 2
 local_addrs = {bind}
 remote_addrs = {_s_token(c['remote_address'], 'remote_address')}
 proposals = {DEFAULT_IKE_PROPOSALS}
 unique = replace
 dpd_delay = 30s
 local {{ auth = psk
 id = {pub}
 }}
 remote {{ auth = psk
 id = {_s_token(c['remote_id'], 'remote_id')}
 }}
 children {{ net-{i} {{
 local_ts = {_s_ts(c['local_ts'])}
 remote_ts = {_s_ts(c['remote_ts'])}
 esp_proposals = {DEFAULT_ESP_PROPOSALS}
 start_action = none
 dpd_action = clear
 }} }}
}}''')

    for s in sites:
        if not s.get('enabled', True):
            continue
        if s.get('auth_method', 'psk') == 'pubkey':
            sc = certs_by_id.get(s.get('cert_id')) or {}
            if sc.get('revoked'):
                continue
        lts = site_local_ts(s, sites=sites, users=users, groups=groups, policies=policies, routes=routes)
        rts = ','.join(site_effective_subnets(s, routes))
        lines.append(_site_block(s, lts, certs_by_id, remote_ts=rts))

    # Render mutual-cert (pubkey) C2S users BEFORE EAP discovery so exact IDi matches directly.
    pubkey_users = [u for u in users if u['enabled'] and u.get('auth_method', 'eap-mschapv2') == 'pubkey']
    eap_mschap_users = [u for u in users if u['enabled'] and u.get('auth_method', 'eap-mschapv2') == 'eap-mschapv2']
    eap_tls_users = [u for u in users if u['enabled'] and u.get('auth_method', 'eap-mschapv2') == 'eap-tls']

    for u in pubkey_users:
        blk = _render_user_block(u, bind, pub, groups, sites, routes, policies, certs_by_id, c2s_ike, c2s_esp)
        if blk:
            lines.append(blk)

    # strongSwan 6.0.1: non-authorizing EAP discovery candidate (must stay BEFORE EAP user-* conns).
    # Supports MSCHAPv2-only, EAP-TLS-only, and coexistence via eap-dynamic!
    if eap_mschap_users or eap_tls_users:
        if eap_mschap_users and eap_tls_users:
            disc_auth = 'eap-dynamic'
            disc_cert_lines = '\n cacerts = ca.pem\n revocation = strict'
        elif eap_tls_users:
            disc_auth = 'eap-tls'
            disc_cert_lines = '\n cacerts = ca.pem\n revocation = strict'
        else:
            disc_auth = 'eap-mschapv2'
            disc_cert_lines = ''
        lines.append(f'''c2s-eap-discovery {{
 version = 2
 local_addrs = {bind}
 remote_addrs = %any
 proposals = {c2s_ike}
 fragmentation = yes
 send_cert = always
 unique = never
 local {{ auth = pubkey
 certs = server.pem
 id = {pub}
 }}
 remote {{ auth = {disc_auth}
 eap_id = %any
 id = %any{disc_cert_lines}
 groups = vpnaas-no-such-group
 }}
}}''')

    for u in users:
        if not u['enabled'] or u.get('auth_method', 'eap-mschapv2') == 'pubkey':
            continue
        blk = _render_user_block(u, bind, pub, groups, sites, routes, policies, certs_by_id, c2s_ike, c2s_esp)
        if blk:
            lines.append(blk)

    lines.append('}\npools {')
    for u in users:
        if not u['enabled']:
            continue
        dns = f"\n dns = {','.join(full_dns())}" if is_full(u, groups=groups) else ''
        for name, address in zip(pool_names(u, groups=groups), session_vips(u, groups=groups)):
            lines.append(f"{name} {{ addrs = {address}{dns}\n }}")
    lines.append('}\nsecrets {')
    for c in connections:
        if not c['enabled']:
            continue
        if is_hub(c):
            for x in 'ab':
                site = c['site_' + x]
                lines.append(f'ike-hub-{int(c["id"])}-{x} {{ id-1 = {pub}\n id-2 = {_s_token(site["id"], "site_id")}\n secret = "{_s_secret(site["psk"])}"\n }}')
        else:
            lines.append(f'ike-{int(c["id"])} {{ id-1 = {pub}\n id-2 = {_s_token(c["remote_id"], "remote_id")}\n secret = "{_s_secret(c["psk"])}"\n }}')
    for s in sites:
        if s.get('enabled', True) and s.get('auth_method', 'psk') == 'psk':
            lines.append(f'ike-site-n-{int(s["id"])} {{ id-1 = {pub}\n id-2 = {_s_token(s["ike_id"], "ike_id")}\n secret = "{_s_secret(s["psk"])}"\n }}')
    for u in users:
        if u['enabled'] and u.get('auth_method', 'eap-mschapv2') == 'eap-mschapv2':
            lines.append(f'eap-{int(u["id"])} {{ id = {_s_token(u["username"], "username")}\n secret = "{_s_secret(u["password"])}"\n }}')
    lines.append('}')
    return '\n'.join(lines) + '\n'


def hub_pairs(c):
    """Every (source, destination) CIDR pair of hub transit, A->B then B->A."""
    a, b = ts_split(c['site_a']['subnets']), ts_split(c['site_b']['subnets'])
    return [(_s_cidr(x), _s_cidr(y)) for x in a for y in b] + [(_s_cidr(y), _s_cidr(x)) for x in a for y in b]


def ts_pairs(connection):
    """Every (local, remote) CIDR pair of an S2S connection; legacy rows hold one CIDR each."""
    return [(_s_cidr(l), _s_cidr(r)) for l in ts_split(connection['local_ts']) for r in ts_split(connection['remote_ts'])]


def _proto_port_match(policy):
    proto = policy.get('protocol', 'all')
    if proto not in ('all', 'tcp', 'udp', 'icmp'):
        raise ValueError('Unsafe protocol in policy')
    ports = policy.get('ports')
    if proto == 'all':
        return ''
    if ports and proto in ('tcp', 'udp'):
        norm = parse_ports(ports)
        parts = [p.strip() for p in str(norm).split(',') if p.strip()]
        port_expr = parts[0] if len(parts) == 1 else '{ ' + ', '.join(parts) + ' }'
        return f'{proto} dport {port_expr} '
    return f'ip protocol {proto} '


def _resolve_policy_endpoints(policy, users, groups, sites, routes=None):
    """Resolve policy source and destination into (list_of_cidrs, is_c2s_source, is_site_source, is_site_dest)."""
    smap = {s['id']: s for s in sites if s.get('enabled', True)}
    umap = {u['id']: u for u in users if u.get('enabled', True)}
    enabled_gids = {g['id'] for g in (groups or []) if g.get('enabled', True)}
    routes = routes or []
    st = policy.get('source_type', 'cidr')
    dt = policy.get('destination_type', 'cidr')

    is_c2s_src = st in ('user', 'group')
    is_site_src = st == 'site'
    is_site_dst = dt == 'site'

    if st == 'cidr':
        srcs = [_s_cidr(policy['source_cidr'])] if policy.get('source_cidr') else []
    elif st == 'site':
        s = smap.get(policy.get('source_ref'))
        srcs = [_s_cidr(x) for x in site_effective_subnets(s, routes)] if s else []
    elif st == 'user':
        u = umap.get(policy.get('source_ref'))
        srcs = session_vips(u, groups=groups) if u else []
    elif st == 'group':
        gid = policy.get('source_ref')
        if gid not in enabled_gids:
            srcs = []
        else:
            srcs = [v for u in users if u.get('enabled', True) and gid in u.get('groups', []) for v in session_vips(u, groups=groups)]
    else:
        srcs = []

    if dt == 'cidr':
        dsts = [_s_cidr(policy['destination_cidr'])] if policy.get('destination_cidr') else []
    elif dt == 'site':
        s = smap.get(policy.get('destination_ref'))
        dsts = [_s_cidr(x) for x in site_effective_subnets(s, routes)] if s else []
    elif dt == 'vpc':
        dsts = [_s_cidr(x) for x in vpc_cidrs(routes)]
    else:
        dsts = []

    return srcs, dsts, is_c2s_src, is_site_src, is_site_dst


def _gateway_host_nets():
    nets = []
    seen = set()
    for raw in (lan_ip(), public_ip(), bind_ip()):
        try:
            ip = str(ipaddress.IPv4Address(raw))
            if ip not in seen:
                seen.add(ip)
                nets.append(ipaddress.IPv4Network(ip + '/32'))
        except ValueError:
            pass
    return nets


def firewall(connections, users, policies, sites=None, groups=None, routes=None):
    from pool import network
    from network import is_s2s_target, s2s_subnet_networks
    pool = str(network())
    pub_if = _s_ifname(public_if())
    pub_ip = str(ipaddress.IPv4Address(bind_ip()))
    l_if = _s_ifname(lan_if())
    l_ip = str(ipaddress.IPv4Address(lan_ip()))
    l_cidr = _s_cidr(lan_cidr())
    sites = sites or []
    groups = groups or []
    routes = routes or []
    s2s_nets = s2s_subnet_networks(connections, sites, routes=routes)
    gw_nets = _gateway_host_nets()
    local_static_routes = [
        r for r in routes
        if r.get('enabled', True) and r.get('site_id') is None and (r.get('gateway') or r.get('interface'))
    ]

    ordered_policies = sorted(
        [p for p in policies if p.get('enabled', True)],
        key=lambda p: (int(p.get('priority', 100)), int(p.get('id', 0))),
    )

    # Evaluate explicit policies in strict unified (priority, id) order across allow & deny!
    user_policy_rules = []
    forward_policy_rules = []
    input_policy_rules = []

    for p in ordered_policies:
        srcs, dsts, is_c2s_src, is_site_src, is_site_dst = _resolve_policy_endpoints(p, users, groups, sites, routes=routes)
        if not srcs or not dsts:
            continue
        pmatch = _proto_port_match(p)
        verdict = 'drop' if p.get('action', 'allow') == 'deny' else 'accept'

        # Render policies targeting gateway host IP into chain input (scoped to VPN traffic):
        # - Allow rules ONLY when explicitly targeting a gateway /32 host IP (never broad subnets /0 or LAN /24,
        #   so forwarded LAN allow rules never accidentally open gateway SSH 22 / API 8000 / UI 8080!).
        # - Deny rules whenever the destination covers a gateway host IP.
        for dst in dsts:
            dst_net = ipaddress.IPv4Network(dst)
            if verdict == 'accept':
                targets_gw = (dst_net.prefixlen == 32) and (dst_net in gw_nets)
            else:
                targets_gw = any(gn.subnet_of(dst_net) for gn in gw_nets)
            if targets_gw:
                for src in srcs:
                    input_policy_rules.append(f'ip saddr {src} ip daddr {dst} meta ipsec exists {pmatch}{verdict}')

        if is_c2s_src:
            for src in srcs:
                for dst in dsts:
                    ipsec_out = 'rt ipsec exists ' if (is_site_dst or is_s2s_target(dst, s2s_nets)) else ''
                    user_policy_rules.append(f'ip saddr {src} ip daddr {dst} {ipsec_out}{pmatch}{verdict}')
        else:
            for src in srcs:
                src_is_s2s = is_site_src or is_s2s_target(src, s2s_nets)
                for dst in dsts:
                    dst_is_s2s = is_site_dst or is_s2s_target(dst, s2s_nets)
                    ipsec_guard = ''
                    if src_is_s2s and dst_is_s2s:
                        ipsec_guard = 'meta ipsec exists rt ipsec exists '
                    elif src_is_s2s:
                        ipsec_guard = 'meta ipsec exists '
                    elif dst_is_s2s:
                        ipsec_guard = 'rt ipsec exists '
                    forward_policy_rules.append(f'ip saddr {src} ip daddr {dst} {ipsec_guard}{pmatch}{verdict}')

    lines = ['table inet vpnaas {', 'chain users {']
    # Explicit user/group policies in strict (priority, id) order before general allowed_cidrs.
    lines.extend(user_policy_rules)

    for u in users:
        if not u['enabled']:
            continue
        eff_cidrs = effective_user_cidrs(u, groups, sites, routes, policies=policies) if (
            groups or sites or routes or policies or u.get('groups') or u.get('allowed_sites') or u.get('allow_vpc') or u.get('allow_all_sites')
        ) else u['allowed_cidrs']
        full_u = is_full(u, groups=groups)
        for v in session_vips(u, groups=groups):
            if full_u:
                lines.append(f'ip saddr {v} ip daddr {pool} drop')
            for dest in eff_cidrs:
                dc = _s_cidr(dest)
                if is_s2s_target(dc, s2s_nets):
                    lines.append(f'ip saddr {v} ip daddr {dc} rt ipsec exists accept')
                else:
                    lines.append(f'ip saddr {v} ip daddr {dc} accept')
            if full_u:
                lines.append(f'ip saddr {v} ip daddr {NON_PUBLIC} drop')
                lines.append(f'ip saddr {v} oifname "{pub_if}" accept')

    full = [v for u in users if u['enabled'] and is_full(u, groups=groups) for v in session_vips(u, groups=groups)]
    lines += ['drop']
    lines += ['}', 'chain mss { type filter hook forward priority mangle; policy accept;']

    for u in users:
        if not u['enabled']:
            continue
        for v in session_vips(u, groups=groups):
            lines.append(f'ip saddr {v} meta ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > {FULL_MSS} tcp option maxseg size set {FULL_MSS}')
            lines.append(f'ip daddr {v} rt ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > {FULL_MSS} tcp option maxseg size set {FULL_MSS}')

    for c in connections:
        if not c['enabled']:
            continue
        if is_hub(c):
            for source, dest in hub_pairs(c):
                lines.append(f'ip saddr {source} ip daddr {dest} meta ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > {FULL_MSS} tcp option maxseg size set {FULL_MSS}')
            continue
        for local, remote in ts_pairs(c):
            for source, dest, match in ((remote, local, 'meta'), (local, remote, 'rt')):
                lines.append(f'ip saddr {source} ip daddr {dest} {match} ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > {FULL_MSS} tcp option maxseg size set {FULL_MSS}')

    vpc_and_routes = [_s_cidr(x) for x in vpc_cidrs(routes)]

    mss_seen = set()
    for s in sites:
        if not s.get('enabled', True):
            continue
        s_nets = [_s_cidr(x) for x in site_effective_subnets(s, routes)]
        s_local_nets = [_s_cidr(x) for x in ts_split(s['local_ts'])] if s.get('local_ts') else (vpc_and_routes if s.get('allow_vpc', True) else [])
        for local_net in s_local_nets:
            for sub in s_nets:
                for src, dst, match in ((sub, local_net, 'meta'), (local_net, sub, 'rt')):
                    key = (src, dst, match)
                    if key not in mss_seen:
                        mss_seen.add(key)
                        lines.append(f'ip saddr {src} ip daddr {dst} {match} ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > {FULL_MSS} tcp option maxseg size set {FULL_MSS}')
        for other in sites:
            if other['id'] <= s['id'] or not other.get('enabled', True):
                continue
            if _sites_are_peered(s, other) or any(_policy_connects_sites(p, s, other, routes=routes) for p in ordered_policies):
                for a_sub in s_nets:
                    for b_sub in [_s_cidr(x) for x in site_effective_subnets(other, routes)]:
                        for src, dst in ((a_sub, b_sub), (b_sub, a_sub)):
                            key = (src, dst, 'meta')
                            if key not in mss_seen:
                                mss_seen.add(key)
                                lines.append(f'ip saddr {src} ip daddr {dst} meta ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > {FULL_MSS} tcp option maxseg size set {FULL_MSS}')

    # Protect gateway management services (SSH 22, API 8000, UI 8080) from VPN clients & S2S peers
    # without ever touching non-IPsec admin traffic (policy accept).
    lines += ['}', 'chain input { type filter hook input priority 0; policy accept;']
    lines.append(f'ip saddr {pool} meta ipsec missing drop')
    lines.extend(input_policy_rules)
    lines += [
        f'ip saddr {pool} meta ipsec exists tcp dport {{ 22, 8000, 8080 }} drop',
        'meta ipsec exists tcp dport { 22, 8000, 8080 } drop',
    ]

    lines += ['}', 'chain forward { type filter hook forward priority 0; policy drop;']
    lines += [
        f'ip saddr {pool} meta ipsec exists jump users',
        f'ip saddr {pool} drop',
        'ct state established,related accept',
    ]

    # Explicit forward policies in strict unified (priority, id) order (first-match wins!).
    lines.extend(forward_policy_rules)

    for c in connections:
        if not c['enabled']:
            continue
        if is_hub(c):
            for source, dest in hub_pairs(c):
                lines.append(f'ip saddr {source} ip daddr {dest} meta ipsec exists rt ipsec exists accept')
            continue
        for local, remote in ts_pairs(c):
            lines.append(f'ip saddr {remote} ip daddr {local} meta ipsec exists accept')
            lines.append(f'ip saddr {local} ip daddr {remote} rt ipsec exists accept')

    for s in sites:
        if not s.get('enabled', True):
            continue
        s_nets = [_s_cidr(x) for x in site_effective_subnets(s, routes)]
        if s.get('allow_vpc', True):
            s_local_nets = [_s_cidr(x) for x in ts_split(s['local_ts'])] if s.get('local_ts') else vpc_and_routes
            for local_net in s_local_nets:
                for sub in s_nets:
                    lines.append(f'ip saddr {sub} ip daddr {local_net} meta ipsec exists accept')
                    lines.append(f'ip saddr {local_net} ip daddr {sub} rt ipsec exists accept')
        for other in sites:
            if other['id'] <= s['id'] or not other.get('enabled', True):
                continue
            if _sites_are_peered(s, other):
                for a_sub in s_nets:
                    for b_sub in [_s_cidr(x) for x in site_effective_subnets(other, routes)]:
                        lines.append(f'ip saddr {a_sub} ip daddr {b_sub} meta ipsec exists rt ipsec exists accept')
                        lines.append(f'ip saddr {b_sub} ip daddr {a_sub} meta ipsec exists rt ipsec exists accept')

    lines += [
        '}',
        'chain nat { type nat hook postrouting priority srcnat; policy accept;',
        f'ip saddr {pool} ip daddr {l_cidr} oifname "{l_if}" snat to {l_ip}',
    ]
    for r in local_static_routes:
        rdst = _s_cidr(r['destination_cidr'])
        if rdst != l_cidr:
            out_if = _s_ifname(r.get('interface') or l_if)
            lines.append(f'ip saddr {pool} ip daddr {rdst} oifname "{out_if}" snat to {l_ip}')
    local_route_if = {_s_cidr(r['destination_cidr']): _s_ifname(r.get('interface') or l_if) for r in local_static_routes}
    s2s_nat_seen = set()
    for s in sites:
        if not s.get('enabled', True) or not s.get('allow_vpc', True):
            continue
        s_nets = [_s_cidr(x) for x in site_effective_subnets(s, routes)]
        s_local_nets = [_s_cidr(x) for x in ts_split(s['local_ts'])] if s.get('local_ts') else vpc_and_routes
        for local_net in s_local_nets:
            l_net_obj = ipaddress.IPv4Network(local_net)
            out_if = local_route_if.get(local_net, l_if)
            for sub in s_nets:
                if l_net_obj.overlaps(ipaddress.IPv4Network(sub)):
                    continue
                key = (sub, local_net, out_if)
                if key not in s2s_nat_seen:
                    s2s_nat_seen.add(key)
                    lines.append(f'ip saddr {sub} ip daddr {local_net} oifname "{out_if}" masquerade')
    lines += [f'ip saddr {v} oifname "{pub_if}" snat to {pub_ip}' for v in full]
    lines += ['}', '}']
    text = '\n'.join(lines) + '\n'
    if os.environ.get('VPNAAS_ROUTE_AUTO') == '1':
        from network import route_firewall
        text = route_firewall(text, users, connections=connections, sites=sites, groups=groups, routes=routes, policies=policies)
    return text


def atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def vici_session():
    import vici
    return vici.Session()


OWNED = re.compile(r'(user|site)-\d+|site-n-\d+|hub-\d+-[ab]')


def extract_conn_names(conf_text: str) -> list:
    """Extract ordered connection names defined inside `connections { ... }`."""
    names = []
    for m in re.finditer(r'(?m)^([A-Za-z0-9_-]+) \{', conf_text or ''):
        nm = m.group(1)
        if nm == 'c2s-eap-discovery' or OWNED.fullmatch(nm):
            names.append(nm)
    return names


def reload_config(desired_conns=None):
    """Incremental non-disruptive strongSwan reload (no mass unload, no --clear window)."""
    if desired_conns is None and CONF.exists():
        try:
            desired_conns = extract_conn_names(CONF.read_text())
        except Exception:
            desired_conns = None
    session = vici_session()
    loaded_raw = session.get_conns().get('conns', [])
    loaded = [(n, n.decode() if isinstance(n, bytes) else n) for n in loaded_raw]
    loaded_labels = [lbl for _, lbl in loaded]

    if desired_conns is None:
        # Backward-safe fallback if caller gave no rendered conn list: only ensure discovery order
        for raw_name, label in loaded:
            if label == 'c2s-eap-discovery' or OWNED.fullmatch(label):
                session.unload_conn({'name': raw_name})
        run(['swanctl', '--load-all'])
        return

    desired_set = set(desired_conns)
    # Check whether c2s-eap-discovery needs to be placed ahead of existing EAP user-* conns.
    need_discovery_reorder = False
    if 'c2s-eap-discovery' in desired_set:
        if 'c2s-eap-discovery' not in loaded_labels:
            need_discovery_reorder = any(lbl.startswith('user-') for lbl in loaded_labels)
        else:
            disc_idx = loaded_labels.index('c2s-eap-discovery')
            # Only reorder if an EAP user (positioned after discovery in desired_conns) precedes it in VICI.
            desired_after_disc = set(desired_conns[desired_conns.index('c2s-eap-discovery') + 1:])
            need_discovery_reorder = any(
                lbl in desired_after_disc and idx < disc_idx for idx, lbl in enumerate(loaded_labels)
            )

    for raw_name, label in loaded:
        is_owned = (label == 'c2s-eap-discovery' or bool(OWNED.fullmatch(label)))
        if not is_owned:
            continue
        if label not in desired_set:
            session.unload_conn({'name': raw_name})
        elif need_discovery_reorder and (label == 'c2s-eap-discovery' or label.startswith('user-')):
            session.unload_conn({'name': raw_name})

    # Reload configs, pools, and creds in place without `--clear` so live handshakes never drop.
    run(['swanctl', '--load-all'])


def apply():
    from network import configuration_lock
    with configuration_lock():
        return _apply_locked()


def _apply_locked():
    import pki
    import routing

    connections = rows('connections')
    users = rows('users')
    policies = rows('policies')
    sites = rows('sites')
    groups = rows('groups')
    certs = rows('certs')
    routes = rows('routes')

    text = render(connections, users, sites=sites, groups=groups, policies=policies, certs=certs, routes=routes)
    desired_conns = extract_conn_names(text)
    old_conf = CONF.read_text() if CONF.exists() else 'connections {}\n'
    nft_path = pathlib.Path('/opt/vpnaas/firewall.nft')
    old_nft = nft_path.read_text() if nft_path.exists() else None
    old_routes = routing.snapshot_owned_routes()
    route_auto = os.environ.get('VPNAAS_ROUTE_AUTO') == '1'
    nft_applied = False
    routes_applied = False
    try:
        pki.sync_peer_certs(certs, active_cert_ids(users, sites))
        try:
            pki.ensure_fresh_crl([c for c in certs if c.get('revoked')])
        except Exception:
            pass
        if route_auto:
            from network import ensure_public_routing
            try:
                ensure_public_routing()
            except Exception:
                pass
            routing.apply_routes(routes)
            routes_applied = True
        rules = firewall(connections, users, policies, sites=sites, groups=groups, routes=routes)
        exists = subprocess.run(['nft', 'list', 'table', 'inet', 'vpnaas'], capture_output=True).returncode == 0
        batch = ('delete table inet vpnaas\n' if exists else '') + rules
        run(['nft', '--check', '-f', '-'], input=batch)
        atomic(CONF, text)
        reload_config(desired_conns=desired_conns)
        run(['nft', '-f', '-'], input=batch)
        atomic(nft_path, rules)
        nft_applied = True
        if not route_auto:
            routing.apply_routes(routes)
            routes_applied = True
    except Exception as exc:
        print(f'[vpnaas-apply] rollback triggered ({type(exc).__name__}): {exc}', file=sys.stderr, flush=True)
        atomic(CONF, old_conf)
        try:
            reload_config(desired_conns=extract_conn_names(old_conf))
        except Exception:
            pass
        if nft_applied and old_nft is not None:
            try:
                ex2 = subprocess.run(['nft', 'list', 'table', 'inet', 'vpnaas'], capture_output=True).returncode == 0
                rb_batch = ('delete table inet vpnaas\n' if ex2 else '') + old_nft
                run(['nft', '-f', '-'], input=rb_batch)
                atomic(nft_path, old_nft)
            except Exception:
                pass
        if routes_applied:
            try:
                routing.restore_owned_routes(old_routes)
            except Exception:
                pass
        raise HTTPException(502, 'VPN configuration apply failed; previous configuration restored')


def _terminate_user_sas_by_identity(user_row, certs=None) -> bool:
    """Terminate all active SAs matching a user by case-insensitive EAP identity or conn name."""
    try:
        from vici_client import list_sas, terminate_ike
        from runtime import _user_matches_sa
        sas = list_sas()
        certs_by_id = {c['id']: c for c in (certs or [])}
        uids = [
            str(sa.get('uniqueid'))
            for sa in sas
            if sa.get('uniqueid') is not None and _user_matches_sa(user_row, sa, certs_by_id=certs_by_id)
        ]
        for uid in uids:
            try:
                terminate_ike(ike_id=uid, timeout=8, force=True)
            except Exception:
                pass
        return True
    except Exception:
        return False


def revoke(kind, ident, row=None):
    if kind not in ('users', 'connections', 'sites') or os.environ.get('VPNAAS_DRY_RUN') == '1':
        return
    if kind == 'users' and row is not None:
        if _terminate_user_sas_by_identity(row):
            return
    if kind == 'connections' and row and is_hub(row):
        names = [f'hub-{ident}-a', f'hub-{ident}-b']
    elif kind == 'sites':
        names = [f'site-n-{ident}']
    else:
        names = [('user-' if kind == 'users' else 'site-') + str(ident)]
    for name in names:
        result = subprocess.run(['swanctl', '--terminate', '--ike', name, '--timeout', '5'], capture_output=True, text=True, timeout=8)
        if result.returncode and 'no matching' not in (result.stdout + result.stderr).lower():
            raise HTTPException(502, 'Unable to revoke existing VPN session')


def disconnect_user(user, ike_id=None):
    """Explicitly disconnect all sessions of a C2S user (identity-matched) or a single numeric ike_id."""
    if os.environ.get('VPNAAS_DRY_RUN') == '1':
        return {'ok': True, 'disconnected': ike_id or f"user-{user['id']}", 'dry_run': True}
    from runtime import user_runtime
    if ike_id is not None:
        if not str(ike_id).isdigit():
            raise HTTPException(422, 'ike_id harus angka')
        rt = user_runtime([user])[user['id']]
        owned_ids = {str(s.get('ike_id')) for s in rt.get('sessions', []) if s.get('ike_id') is not None}
        if str(ike_id) not in owned_ids:
            raise HTTPException(404, 'Sesi IKE tidak ditemukan untuk user ini')
        try:
            from vici_client import terminate_ike
            out = terminate_ike(ike_id=str(ike_id), timeout=10, force=True)
            return {'ok': True, 'disconnected': str(ike_id), 'output': out}
        except Exception:
            raise HTTPException(502, 'VPN action failed; inspect status and strongSwan journal')
    try:
        from vici_client import terminate_ike
        rt = user_runtime([user])[user['id']]
        uids = [str(s.get('ike_id')) for s in rt.get('sessions', []) if s.get('ike_id') is not None]
        if uids:
            outputs = []
            for uid in uids:
                outputs.append(terminate_ike(ike_id=uid, timeout=10, force=True))
            return {'ok': True, 'disconnected': ','.join(uids), 'output': '\n'.join(o for o in outputs if o)}
        out = terminate_ike(name=f"user-{user['id']}", timeout=10, force=False)
        return {'ok': True, 'disconnected': f"user-{user['id']}", 'output': out}
    except Exception as exc:
        if 'no matching' in str(exc).lower():
            return {'ok': True, 'disconnected': f"user-{user['id']}", 'output': 'no active session'}
        raise HTTPException(502, 'VPN action failed; inspect status and strongSwan journal')


def status():
    from pool import network
    return {
        'pool_cidr': str(network()),
        'raw': run(['swanctl', '--list-sas']),
        'connections': run(['swanctl', '--list-conns']),
        'pools': run(['swanctl', '--list-pools']),
        'backend': 'strongSwan swanctl',
    }


NAT_SITE = 'Site di belakang NAT/IP dinamis: connect dari sisi site (jalankan script Configure)'


def site_action(connection, side, operation):
    if not is_hub(connection):
        raise HTTPException(409, 'Bukan koneksi VPN Hub')
    conn, child, _, _ = hub_children(connection)[side]
    if operation == 'connect':
        if not connection['enabled']:
            raise HTTPException(409, 'Connection disabled')
        if connection['site_' + side]['address'] == '%any':
            raise HTTPException(409, NAT_SITE)
        from runtime import hub_runtime
        if hub_runtime([connection])[connection['id']]['site_' + side]['status'] == 'active':
            return {'ok': True, 'output': 'already active'}
        args = ['swanctl', '--initiate', '--child', child, '--timeout', '12']
    else:
        args = ['swanctl', '--terminate', '--ike', conn, '--timeout', '12']
    try:
        return {'ok': True, 'output': run(args, timeout=18)}
    except Exception:
        raise HTTPException(502, 'VPN action failed; inspect status and strongSwan journal')


def site_n_action(site, operation):
    conn = f"site-n-{site['id']}"
    child = f"site-n-{site['id']}-net"
    if operation == 'connect':
        if not site.get('enabled', True):
            raise HTTPException(409, 'Site disabled')
        if site.get('address') == '%any':
            raise HTTPException(409, NAT_SITE)
        from runtime import site_runtime
        if site_runtime([site])[site['id']]['status'] == 'active':
            return {'ok': True, 'output': 'already active'}
        args = ['swanctl', '--initiate', '--child', child, '--timeout', '12']
    else:
        args = ['swanctl', '--terminate', '--ike', conn, '--timeout', '12']
    try:
        return {'ok': True, 'output': run(args, timeout=18)}
    except Exception:
        raise HTTPException(502, 'VPN action failed; inspect status and strongSwan journal')


def action(connection, operation):
    if is_hub(connection):
        raise HTTPException(409, 'Koneksi VPN Hub: gunakan /sites/{a|b}/connect atau /disconnect')
    if operation == 'initiate':
        if not connection['enabled']:
            raise HTTPException(409, 'Connection disabled')
        args = ['swanctl', '--initiate', '--child', f'net-{connection["id"]}', '--timeout', '12']
    else:
        args = ['swanctl', '--terminate', '--ike', f'site-{connection["id"]}', '--timeout', '12']
    try:
        return {'ok': True, 'output': run(args, timeout=18)}
    except Exception:
        raise HTTPException(502, 'VPN action failed; inspect status and strongSwan journal')
