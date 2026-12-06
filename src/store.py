import sqlite3, os, json, re, ipaddress, threading, secrets, datetime
from fastapi import HTTPException
from auth import init_tokens_table

lock=threading.RLock()
db=sqlite3.connect(os.environ.get('VPNAAS_DB','/opt/vpnaas/data.sqlite3'),check_same_thread=False)
db.execute('CREATE TABLE IF NOT EXISTS objects (kind TEXT,id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)')
db.execute('CREATE INDEX IF NOT EXISTS idx_objects_kind ON objects(kind)')
db.execute('''CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
    action TEXT,
    resource TEXT,
    resource_id INTEGER,
    actor TEXT,
    role TEXT,
    source_ip TEXT,
    outcome TEXT DEFAULT 'success',
    detail TEXT
)''')
db.execute('''CREATE TABLE IF NOT EXISTS telemetry (
    kind TEXT NOT NULL,
    resource_id INTEGER NOT NULL,
    last_connected_at TEXT,
    last_seen_at TEXT,
    last_remote_host TEXT,
    PRIMARY KEY (kind, resource_id)
)''')
db.execute('''CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
)''')
init_tokens_table(db)

SCHEMA_VERSION=5
FIPS_PROFILE='NIST-approved IKEv2/IPsec presets (AES-256/128 CBC/GCM, SHA-256/384/512, DH14+/ECP256+)'
TRAFFIC_MODES=('split','full')
AUTH_METHODS_USER=('eap-mschapv2','pubkey','eap-tls')
AUTH_METHODS_SITE=('psk','pubkey')
POLICY_ACTIONS=('allow','deny')
POLICY_SOURCE_TYPES=('cidr','site','user','group')
POLICY_DEST_TYPES=('cidr','site','vpc')
MAX_SESSIONS=3
DEFAULT_MAX_SESSIONS=3
# Installer placeholder used when no private NIC existed at install time.
LAN_PLACEHOLDER='192.0.2.0/24'
VIRTUAL_DEV=re.compile(r'^(docker|br-|veth|virbr|lo$|cni|flannel|cali|vpnaas)')
IFNAME_RE=re.compile(r'^[A-Za-z0-9_.:-]{1,15}$')
DESC_RE=re.compile(r'^[A-Za-z0-9 _.@:()/,+-]{0,256}$')

DEFAULT_IKE_PROPOSALS='aes256-sha256-modp2048,aes128-sha256-modp2048'
DEFAULT_ESP_PROPOSALS='aes256-sha256,aes128-sha256'
DEFAULT_IKE_LIFETIME=86400
DEFAULT_ESP_LIFETIME=28800
START_ACTIONS=('none','trap','start')
ALLOWED_IKE_TOKENS={
    'aes256-sha256-modp2048',
    'aes128-sha256-modp2048',
    'aes256-sha384-modp3072',
    'aes256-sha512-modp4096',
    'aes256-sha256-ecp256',
    'aes128-sha256-ecp256',
    'aes256-sha384-ecp384',
    'aes256gcm16-prfsha384-ecp384',
    'aes256gcm16-prfsha256-modp2048',
    'aes256gcm16-prfsha256-modp3072',
    'aes128gcm16-prfsha256-ecp256',
}
ALLOWED_ESP_TOKENS={
    'aes256-sha256',
    'aes128-sha256',
    'aes256-sha384',
    'aes256-sha256-modp2048',
    'aes256-sha256-modp3072',
    'aes256-sha384-modp3072',
    'aes256-sha384-ecp384',
    'aes256-sha256-ecp256',
    'aes128-sha256-ecp256',
    'aes256gcm16',
    'aes256gcm16-ecp384',
    'aes256gcm16-modp2048',
    'aes256gcm16-modp3072',
    'aes128gcm16',
    'aes128gcm16-ecp256',
}
_PFS_SUFFIXES=('-modp2048','-modp3072','-modp4096','-ecp256','-ecp384')
_COMMON_WEAK_PASSWORDS={
    '12345678','123456789','1234567890','00000000','11111111','aaaaaaaa',
    'password','password1','password123','passw0rd','p@ssw0rd','admin123',
    'admin1234','qwerty123','qwertyui','letmein1','welcome1','changeme',
    'vpnaas123','vpnaas1234','iloveyou','abc12345','test1234','1q2w3e4r',
}
_RESERVED_NETS=(
    ipaddress.IPv4Network('0.0.0.0/8'),
    ipaddress.IPv4Network('127.0.0.0/8'),
    ipaddress.IPv4Network('169.254.0.0/16'),
    ipaddress.IPv4Network('224.0.0.0/4'),
    ipaddress.IPv4Network('240.0.0.0/4'),
)


def fips_mode()->bool:
    return os.environ.get('VPNAAS_FIPS_MODE')=='1'


def crypto_profile()->str:
    raw=os.environ.get('VPNAAS_CRYPTO_PROFILE','').strip().lower()
    if fips_mode():
        return 'cnsa' if raw=='cnsa' else 'fips'
    if raw in ('compat','fips','cnsa'):
        return raw
    return 'compat'


def next_crl_number_db(min_next:int=1)->int:
    """Monotonically allocate and persist RFC 5280 CRLNumber in SQLite meta table."""
    with lock:
        was_in_tx=db.in_transaction
        db.execute('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)')
        row=db.execute("SELECT v FROM meta WHERE k='crl_number'").fetchone()
        cur=int(row[0]) if row and str(row[0]).isdigit() else 0
        nxt=max(cur+1,int(min_next or 1))
        db.execute("INSERT INTO meta(k,v) VALUES('crl_number',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",(str(nxt),))
        if not was_in_tx:
            db.commit()
        return nxt


def esp_has_pfs(token:str)->bool:
    t=(token or '').strip().lower()
    return any(t.endswith(s) for s in _PFS_SUFFIXES)


def default_site_ike_proposals()->str:
    prof=crypto_profile()
    if prof=='cnsa':
        return 'aes256gcm16-prfsha384-ecp384'
    if prof=='fips':
        return 'aes256gcm16-prfsha384-ecp384,aes256-sha384-modp3072'
    return DEFAULT_IKE_PROPOSALS


def default_site_esp_proposals()->str:
    prof=crypto_profile()
    if prof=='cnsa':
        return 'aes256gcm16-ecp384'
    if prof=='fips':
        return 'aes256gcm16-ecp384,aes256-sha384-modp3072'
    return DEFAULT_ESP_PROPOSALS


def c2s_ike_proposals()->str:
    prof=crypto_profile()
    if prof=='cnsa':
        return 'aes256gcm16-prfsha384-ecp384,aes256-sha384-ecp384'
    if prof=='fips':
        return 'aes256gcm16-prfsha384-ecp384,aes256-sha384-ecp384,aes256gcm16-prfsha256-modp3072,aes256-sha384-modp3072,aes256-sha256-modp2048'
    return 'aes256-sha256-modp2048,aes128-sha256-modp2048,aes256gcm16-prfsha384-ecp384,aes256-sha384-ecp384,aes256gcm16-prfsha256-modp3072,aes128-sha256-ecp256'


def c2s_esp_proposals()->str:
    prof=crypto_profile()
    if prof=='cnsa':
        return 'aes256gcm16-ecp384,aes256-sha384-ecp384'
    if prof=='fips':
        return 'aes256gcm16-ecp384,aes256-sha384-ecp384,aes256-sha384-modp3072,aes256-sha256-modp2048'
    return 'aes256-sha256,aes128-sha256,aes256gcm16-ecp384,aes256-sha384-ecp384,aes256-sha384-modp3072,aes256-sha256-modp2048,aes256gcm16,aes256-sha384,aes128-sha256-ecp256'


def _gateway_host_ips()->set:
    ips=set()
    for k,default in (('VPNAAS_PUBLIC_IP','203.0.113.10'),('VPNAAS_BIND_IP',''),('VPNAAS_LAN_IP','10.10.7.14')):
        val=(os.environ.get(k,default) or '').strip()
        if not val:
            continue
        try:
            ips.add(str(ipaddress.IPv4Address(val)))
        except ValueError:
            pass
    return ips


def _check_forbidden_net(net:ipaddress.IPv4Network,label:str,min_prefix:int=2):
    if net.prefixlen==0:
        raise HTTPException(422,f'{label} tidak boleh 0.0.0.0/0')
    if net.prefixlen<min_prefix:
        raise HTTPException(422,f'{label} prefix /{net.prefixlen} terlalu luas (minimal /{min_prefix})')
    for r in _RESERVED_NETS:
        if net.overlaps(r):
            raise HTTPException(422,f'{label} tidak boleh overlap jaringan tercadang ({r})')


def discover_private_nic_cidrs():
    """Return private IPv4 LAN CIDRs currently attached to live non-public, non-virtual NICs."""
    try:
        from network import snapshot,public_interface
        kroutes=snapshot();public=public_interface(kroutes)
    except Exception:
        return []
    from pool import network as pool_network
    try:pool=pool_network()
    except Exception:pool=None
    found=[]
    for r in kroutes:
        dev=r.get('dev') or ''
        if r.get('dst','default')=='default' or r.get('protocol')!='kernel' or 'linkdown' in (r.get('flags') or []):continue
        if not dev or dev==public or VIRTUAL_DEV.match(dev):continue
        try:net=ipaddress.IPv4Network(r['dst'])
        except ValueError:continue
        if not net.is_private or (pool and net.overlaps(pool)) or str(net) in found:continue
        found.append(str(net))
    return found[:16]


def default_lan_cidrs():
    """Default grant for a new user that omits allowed_cidrs.

    Prefer the configured LAN; when the installer only had the placeholder
    (private NIC attached later), use private LANs currently attached to a
    non-public, non-container interface. Never guess when none exist.
    """
    configured=os.environ.get('VPNAAS_LAN_CIDR','10.10.7.0/24')
    if configured!=LAN_PLACEHOLDER:return [configured]
    found=discover_private_nic_cidrs()
    if not found:raise HTTPException(422,'allowed_cidrs wajib: belum ada LAN privat terdeteksi di server')
    return found


def gateway_lan_nets():
    """Gateway direct VPC/LAN networks (excluding placeholder and local static routes)."""
    out=[]
    seen=set()
    try:
        for c in default_lan_cidrs():
            if c and c!=LAN_PLACEHOLDER and c not in seen:
                seen.add(c);out.append(ipaddress.IPv4Network(c))
    except HTTPException:
        pass
    if os.environ.get('VPNAAS_ROUTE_AUTO')=='1':
        for c in discover_private_nic_cidrs():
            if c and c!=LAN_PLACEHOLDER and c not in seen:
                seen.add(c);out.append(ipaddress.IPv4Network(c))
    return out


def vpc_cidrs(routes=None):
    """Gateway VPC/LAN CIDRs (including hot-attached private NICs under VPNAAS_ROUTE_AUTO=1) plus enabled local static routes."""
    routes=rows('routes') if routes is None else routes
    out=[]
    def add(c):
        if c and c!=LAN_PLACEHOLDER and c not in out:out.append(c)
    try:
        for c in default_lan_cidrs():add(c)
    except HTTPException:
        pass
    if os.environ.get('VPNAAS_ROUTE_AUTO')=='1':
        for c in discover_private_nic_cidrs():add(c)
    for r in routes:
        if r.get('enabled',True) and r.get('site_id') is None and (r.get('gateway') or r.get('interface')):
            add(r.get('destination_cidr'))
    return out


def get_telemetry_map(kind):
    with lock:
        cur=db.execute('SELECT resource_id,last_connected_at,last_seen_at,last_remote_host FROM telemetry WHERE kind=?',(kind,))
        return {
            rid:{'last_connected_at':lca,'last_seen_at':lsa,'last_remote_host':lrh}
            for rid,lca,lsa,lrh in cur.fetchall()
        }


def record_telemetry_batch(kind,active_items,min_interval_sec=60):
    """Persist last_connected_at / last_remote_host for active sites or users.

    Throttles repeat DB writes for steady sessions to once per min_interval_sec,
    while recording immediately on first connect or remote_host change.
    """
    now_dt=datetime.datetime.now(datetime.timezone.utc)
    now_str=now_dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    with lock:
        cur=db.execute('SELECT resource_id,last_connected_at,last_seen_at,last_remote_host FROM telemetry WHERE kind=?',(kind,))
        tmap={
            rid:{'last_connected_at':lca,'last_seen_at':lsa,'last_remote_host':lrh}
            for rid,lca,lsa,lrh in cur.fetchall()
        }
        dirty=False
        for rid,rhost in active_items:
            prev=tmap.get(rid)
            should_write=False
            if not prev or not prev.get('last_connected_at'):
                should_write=True
            elif rhost and rhost!=prev.get('last_remote_host'):
                should_write=True
            else:
                try:
                    prev_dt=datetime.datetime.strptime(prev['last_connected_at'],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)
                    if (now_dt-prev_dt).total_seconds()>=min_interval_sec:
                        should_write=True
                except Exception:
                    should_write=True
            if should_write:
                eff_host=rhost or (prev.get('last_remote_host') if prev else None)
                db.execute(
                    '''INSERT INTO telemetry(kind,resource_id,last_connected_at,last_seen_at,last_remote_host)
                       VALUES(?,?,?,?,?)
                       ON CONFLICT(kind,resource_id) DO UPDATE SET
                         last_connected_at=excluded.last_connected_at,
                         last_seen_at=excluded.last_seen_at,
                         last_remote_host=COALESCE(excluded.last_remote_host,telemetry.last_remote_host)''',
                    (kind,rid,now_str,now_str,eff_host),
                )
                tmap[rid]={'last_connected_at':now_str,'last_seen_at':now_str,'last_remote_host':eff_host}
                dirty=True
        if dirty:
            db.commit()
        return tmap


def delete_telemetry(kind,resource_id):
    db.execute('DELETE FROM telemetry WHERE kind=? AND resource_id=?',(kind,resource_id))


def ensure_audit_columns(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY,
        timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
        action TEXT,
        resource TEXT,
        resource_id INTEGER,
        actor TEXT,
        role TEXT,
        source_ip TEXT,
        outcome TEXT DEFAULT 'success',
        detail TEXT
    )''')
    cols={r[1] for r in conn.execute('PRAGMA table_info(audit)').fetchall()}
    additions=(
        ('actor','TEXT'),
        ('role','TEXT'),
        ('source_ip','TEXT'),
        ('outcome',"TEXT DEFAULT 'success'"),
        ('detail','TEXT'),
    )
    for col,coldef in additions:
        if col not in cols:
            conn.execute(f'ALTER TABLE audit ADD COLUMN {col} {coldef}')


def migrate(conn):
    """v1: traffic_mode. v2: max_sessions. v3: auth_method/groups/allowed_sites. v4: allow_vpc/allow_all_sites + telemetry. v5: expanded audit columns."""
    conn.execute('''CREATE TABLE IF NOT EXISTS telemetry (
        kind TEXT NOT NULL,
        resource_id INTEGER NOT NULL,
        last_connected_at TEXT,
        last_seen_at TEXT,
        last_remote_host TEXT,
        PRIMARY KEY (kind, resource_id)
    )''')
    conn.execute('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)')
    ensure_audit_columns(conn)
    if conn.execute('PRAGMA user_version').fetchone()[0]>=SCHEMA_VERSION:return
    for ident,body in conn.execute("SELECT id,body FROM objects WHERE kind='users'").fetchall():
        data=json.loads(body)
        changed=False
        if 'traffic_mode' not in data:
            data['traffic_mode']='split';changed=True
        if 'max_sessions' not in data:
            data['max_sessions']=DEFAULT_MAX_SESSIONS;changed=True
        if 'auth_method' not in data:
            data['auth_method']='eap-mschapv2';changed=True
        if 'groups' not in data:
            data['groups']=[];changed=True
        if 'allowed_sites' not in data:
            data['allowed_sites']=[];changed=True
        if 'allow_vpc' not in data:
            data['allow_vpc']=False;changed=True
        if 'allow_all_sites' not in data:
            data['allow_all_sites']=False;changed=True
        if changed:
            conn.execute('UPDATE objects SET body=? WHERE id=?',(json.dumps(data),ident))
    conn.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
    conn.commit()


db.commit()
migrate(db)
from pool import migrate as migrate_pool
migrate_pool(db)


def rows(kind):
    return [dict(json.loads(b),id=i) for i,b in db.execute('SELECT id,body FROM objects WHERE kind=? ORDER BY id',(kind,))]


def get(kind,ident):
    row=db.execute('SELECT id,body FROM objects WHERE kind=? AND id=?',(kind,ident)).fetchone()
    if not row:raise HTTPException(404,'Not found')
    return dict(json.loads(row[1]),id=row[0])


def public(row):
    result = {k:v for k,v in row.items() if k not in ('password','psk','private_key_pem')}
    if 'site_a' in row or 'remote_address' in row:
        result['topology']=row.get('topology','direct')
        for side in SITES:
            if isinstance(row.get(side),dict):
                site=row[side]
                result[side]=dict({k:v for k,v in site.items() if k!='psk'},psk_set=bool(site.get('psk')))
    if 'ike_id' in row and 'subnets' in row:
        result['auth_method']=row.get('auth_method','psk')
        result['peer_sites']=row.get('peer_sites',[])
        if result['auth_method']=='psk':
            result['psk_set']=bool(row.get('psk'))
    if 'username' in row:
        result['traffic_mode']=row.get('traffic_mode','split')
        result['max_sessions']=row.get('max_sessions',DEFAULT_MAX_SESSIONS)
        result['auth_method']=row.get('auth_method','eap-mschapv2')
        result['groups']=row.get('groups',[])
        result['allowed_sites']=row.get('allowed_sites',[])
        result['allow_vpc']=bool(row.get('allow_vpc',False))
        result['allow_all_sites']=bool(row.get('allow_all_sites',False))
        if 'cert_id' in row:
            result['cert_id']=row['cert_id']
    if 'protocol' in row and ('source_cidr' in row or 'source_type' in row):
        result.setdefault('action','allow')
        result.setdefault('priority',100)
        result.setdefault('source_type','cidr')
        result.setdefault('destination_type','cidr')
    return result


def audit(action,kind,ident,*,actor=None,role=None,source_ip=None,outcome='success',detail=None):
    from auth import current_actor
    ctx=current_actor()
    eff_actor=actor if actor is not None else ctx.get('actor','system')
    eff_role=role if role is not None else ctx.get('role','')
    eff_ip=source_ip if source_ip is not None else ctx.get('source_ip','')
    detail_str=None
    if detail is not None:
        detail_str=detail if isinstance(detail,str) else json.dumps(detail,separators=(',',':'))
        detail_str=detail_str[:1024]
    db.execute(
        'INSERT INTO audit(action,resource,resource_id,actor,role,source_ip,outcome,detail) VALUES(?,?,?,?,?,?,?,?)',
        (action,kind,ident,eff_actor,eff_role,eff_ip,outcome,detail_str),
    )


def safe(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_@.:-]{1,128}',value):raise ValueError()
    return value


def cidr(value):return str(ipaddress.IPv4Network(value,strict=False))


MAX_TS=8
MAX_SITE_TS=16


def ts_list(value,max_items=MAX_TS,allow_list=False):
    """S2S selector: comma-separated string (or list if allow_list=True) of 1..max_items IPv4 CIDRs, normalized, deduped, no /0."""
    if allow_list and isinstance(value,list):
        parts=value
    elif isinstance(value,str):
        parts=value.split(',')
    else:
        raise ValueError()
    result=[]
    for part in parts:
        if not isinstance(part,str):raise ValueError()
        net=cidr(part.strip())
        if net.endswith('/0'):raise ValueError()
        if net not in result:result.append(net)
    if not 0<len(result)<=max_items:raise ValueError()
    return result


def ts_split(value):
    """Persisted selector string (single legacy CIDR or comma list) -> list."""
    return [x.strip() for x in str(value).split(',') if x.strip()]


def check_selectors(local,remote):
    nets=lambda xs:[ipaddress.IPv4Network(x) for x in xs]
    for n in nets(local+remote):
        _check_forbidden_net(n,'local_ts/remote_ts',min_prefix=2)
    if any(a.overlaps(b) for a in nets(local) for b in nets(remote)):
        raise HTTPException(422,'local_ts dan remote_ts tidak boleh overlap')
    from pool import network as pool_network
    try:pool=pool_network()
    except Exception:pool=None
    if pool and any(n.overlaps(pool) for n in nets(local+remote)):
        raise HTTPException(422,'local_ts/remote_ts tidak boleh overlap dengan pool VIP C2S')


def credential(value,check_weak=True):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_@.!+,:/=-]{8,128}',value):raise ValueError()
    if check_weak and value.strip().lower() in _COMMON_WEAK_PASSWORDS:
        raise HTTPException(422,'Password terlalu umum/lemah; gunakan kombinasi yang lebih kuat')
    return value


def parse_ports(value):
    """Validate TCP/UDP port specification: '443', '80,443', '8000-8080', or list of ints/strings."""
    if value in (None,''):return None
    items=[]
    raw_items=value if isinstance(value,list) else (value.split(',') if isinstance(value,str) else None)
    if raw_items is None:raise HTTPException(422,'ports harus berupa string atau list port/range')
    for raw in raw_items:
        part=str(raw).strip()
        if not part:raise HTTPException(422,'Elemen ports tidak boleh kosong')
        if '-' in part:
            pieces=part.split('-')
            if len(pieces)!=2 or not all(p.isdigit() for p in pieces):
                raise HTTPException(422,'Range port tidak valid (contoh: 8000-8080)')
            lo,hi=int(pieces[0]),int(pieces[1])
            if not (1<=lo<=hi<=65535):raise HTTPException(422,'Port harus di rentang 1..65535')
            norm=f'{lo}-{hi}' if lo!=hi else str(lo)
        else:
            if not part.isdigit():raise HTTPException(422,'Port harus angka 1..65535')
            p=int(part)
            if not 1<=p<=65535:raise HTTPException(422,'Port harus di rentang 1..65535')
            norm=str(p)
        if norm not in items:items.append(norm)
    if not 0<len(items)<=16:raise HTTPException(422,'ports harus berisi 1..16 port/range')
    return ','.join(items)


def _validate_proposals(value,allowed,label,require_pfs=False):
    if not isinstance(value,str):raise HTTPException(422,f'{label} tidak valid')
    parts=[x.strip().lower() for x in value.split(',') if x.strip()]
    if not 1<=len(parts)<=4 or any(p not in allowed for p in parts):
        raise HTTPException(422,f'{label} hanya menerima preset kriptografi kuat yang diizinkan')
    if require_pfs and any(not esp_has_pfs(p) for p in parts):
        raise HTTPException(422,f'{label} wajib menyertakan DH group (PFS) saat VPNAAS_FIPS_MODE=1')
    dedup=[]
    for p in parts:
        if p not in dedup:dedup.append(p)
    return ','.join(dedup)


def _check_id_list(value,kind,label,max_items=32):
    if not isinstance(value,list) or len(value)>max_items:
        raise HTTPException(422,f'{label} harus berupa array ID integer (maks {max_items})')
    valid_ids={r['id'] for r in rows(kind)}
    out=[]
    for item in value:
        if type(item) is not int or item not in valid_ids:
            raise HTTPException(422,f'{label} memuat ID {kind} yang tidak ditemukan')
        if item not in out:out.append(item)
    return out


def check_cert_san_unique(san:str,exclude_cert_id=None,exclude_owner=None):
    """Ensure active certificate SANs are globally unique (case-insensitive) across certs, users, sites, connections, and gateway IPs."""
    import pki
    norm_san=pki.validate_san(san)
    cf=norm_san.casefold()
    gw_ips={ip.casefold() for ip in _gateway_host_ips()}
    if cf in gw_ips:
        raise HTTPException(422,'SAN sertifikat tidak boleh sama dengan IP gateway server')
    try:
        srv=pki.server_info()
        if srv.get('present'):
            srv_sans={str(x).casefold() for x in (srv.get('san_ips') or [])+(srv.get('san_dns') or [])+(srv.get('san_emails') or [])}
            if cf in srv_sans:
                raise HTTPException(422,'SAN sertifikat tidak boleh sama dengan SAN sertifikat server')
    except HTTPException:
        raise
    except Exception:
        pass
    for c in rows('certs'):
        if exclude_cert_id is not None and c['id']==exclude_cert_id:
            continue
        if c.get('revoked'):
            continue
        if (c.get('san') or '').casefold()==cf:
            raise HTTPException(409,f"SAN '{norm_san}' sudah dipakai oleh sertifikat aktif lain")
    ex_kind,ex_id=(exclude_owner if exclude_owner else (None,None))
    for u in rows('users'):
        if ex_kind=='users' and u['id']==ex_id:
            continue
        if exclude_cert_id is not None and u.get('cert_id')==exclude_cert_id:
            continue
        if (u.get('username') or '').casefold()==cf:
            raise HTTPException(409,f"SAN '{norm_san}' bentrok dengan username akun C2S '{u['username']}'")
    for s in rows('sites'):
        if ex_kind=='sites' and s['id']==ex_id:
            continue
        if exclude_cert_id is not None and s.get('cert_id')==exclude_cert_id:
            continue
        if (s.get('ike_id') or '').casefold()==cf:
            raise HTTPException(409,f"SAN '{norm_san}' bentrok dengan IKE ID site '{s['name']}'")
    for conn in rows('connections'):
        if ex_kind=='connections' and conn['id']==ex_id:
            continue
        c_ids=[conn.get('remote_id')] + [(conn.get(side) or {}).get('id') for side in SITES]
        if any(cid and str(cid).casefold()==cf for cid in c_ids):
            raise HTTPException(409,f"SAN '{norm_san}' bentrok dengan IKE ID koneksi '{conn['name']}'")
    return norm_san


def _check_cert(cert_id,target_type,allow_revoked=False,owner_kind=None,owner_id=None):
    if type(cert_id) is not int:
        raise HTTPException(422,'cert_id harus berupa integer')
    try:
        cert=get('certs',cert_id)
    except HTTPException:
        raise HTTPException(422,'cert_id tidak ditemukan')
    if cert.get('revoked') and not allow_revoked:
        raise HTTPException(422,'Sertifikat sudah dicabut (revoked)')
    if cert.get('target_type')!=target_type:
        raise HTTPException(422,f'Sertifikat harus bertipe {target_type}')
    # Enforce strict 1-cert-to-1-owner binding (prevents credential reuse & impersonation).
    for kind_check in ('users','sites'):
        for row in rows(kind_check):
            if owner_kind==kind_check and owner_id is not None and row['id']==owner_id:
                continue
            if row.get('cert_id')==cert_id:
                raise HTTPException(409,'Sertifikat sudah dipakai oleh akun atau site lain')
    return cert_id


def _validate_c2s_allowed_cidrs(raw_cidrs,label='allowed_cidrs'):
    if not isinstance(raw_cidrs,list) or len(raw_cidrs)>16:
        raise HTTPException(422,f'{label} harus array 0..16 CIDR IPv4')
    from pool import network as pool_network
    try:pool=pool_network()
    except Exception:pool=None
    pub_ip_net=None
    try:
        pub_ip_net=ipaddress.IPv4Network(os.environ.get('VPNAAS_PUBLIC_IP','203.0.113.10')+'/32')
    except ValueError:
        pass
    cidrs=[]
    for item in raw_cidrs:
        try:
            net_str=cidr(item)
            net=ipaddress.IPv4Network(net_str)
        except Exception:
            raise HTTPException(422,f'CIDR tidak valid di {label}')
        _check_forbidden_net(net,label,min_prefix=8)
        if pool and net.overlaps(pool):
            raise HTTPException(422,f'{label} tidak boleh overlap dengan pool VIP C2S')
        if pub_ip_net and net.overlaps(pub_ip_net):
            raise HTTPException(422,f'{label} tidak boleh memuat IP publik gateway')
        if net_str not in cidrs:
            cidrs.append(net_str)
    return cidrs


def site_effective_subnets(site,routes=None):
    """Ordered deduplicated subnets of a Multi-Site S2S peer (own subnets + enabled static routes attached to site_id)."""
    routes=rows('routes') if routes is None else routes
    out=[]
    def add(c):
        if c and c not in out:out.append(c)
    for c in ts_split(site.get('subnets','')):
        add(c)
    sid=site.get('id')
    if sid is not None:
        for r in routes:
            if r.get('enabled',True) and r.get('site_id')==sid:
                add(r.get('destination_cidr'))
    return out


def effective_user_policy(user,groups=None):
    """Return effective (traffic_mode, max_sessions) combining user settings with enabled member groups."""
    groups=rows('groups') if groups is None else groups
    gmap={g['id']:g for g in groups if g.get('enabled',True)}
    active_groups=[gmap[gid] for gid in user.get('groups',[]) if gid in gmap]
    mode='full' if user.get('traffic_mode','split')=='full' or any(g.get('traffic_mode')=='full' for g in active_groups) else 'split'
    limits=[int(user.get('max_sessions',DEFAULT_MAX_SESSIONS))]
    for g in active_groups:
        gm=g.get('max_sessions')
        if isinstance(gm,int) and 1<=gm<=MAX_SESSIONS:
            limits.append(gm)
    return mode,min(limits)


def effective_user_cidrs(user,groups=None,sites=None,routes=None,policies=None):
    """Ordered deduplicated CIDRs accessible by a C2S user (VPC + own CIDRs + groups + allowed/all sites + site static routes + explicit allow policies)."""
    groups=rows('groups') if groups is None else groups
    sites=rows('sites') if sites is None else sites
    routes=rows('routes') if routes is None else routes
    gmap={g['id']:g for g in groups if g.get('enabled',True)}
    smap={s['id']:s for s in sites if s.get('enabled',True)}
    out=[]
    def add(c):
        if c and c not in out:out.append(c)
    if user.get('allow_vpc'):
        for c in vpc_cidrs(routes):
            add(c)
    for c in user.get('allowed_cidrs',[]):
        add(c)
    site_ids=list(user.get('allowed_sites',[]))
    if user.get('allow_all_sites'):
        for s in sites:
            if s.get('enabled',True) and s['id'] not in site_ids:
                site_ids.append(s['id'])
    user_active_gids=set()
    for gid in user.get('groups',[]):
        g=gmap.get(gid)
        if not g:continue
        user_active_gids.add(gid)
        for c in g.get('allowed_cidrs',[]):
            add(c)
        for sid in g.get('allowed_sites',[]):
            if sid not in site_ids:site_ids.append(sid)
    # Expand TS for explicit enabled ALLOW policies scoped to this user or one of its enabled groups.
    if policies:
        uid=user.get('id')
        for p in policies:
            if not p.get('enabled',True) or p.get('action','allow')!='allow':
                continue
            st=p.get('source_type','cidr')
            if not ((st=='user' and uid is not None and p.get('source_ref')==uid) or (st=='group' and p.get('source_ref') in user_active_gids)):
                continue
            dt=p.get('destination_type','cidr')
            if dt=='cidr' and p.get('destination_cidr'):
                add(p['destination_cidr'])
            elif dt=='site' and p.get('destination_ref') in smap:
                if p['destination_ref'] not in site_ids:
                    site_ids.append(p['destination_ref'])
            elif dt=='vpc':
                for c in vpc_cidrs(routes):
                    add(c)
    for sid in site_ids:
        s=smap.get(sid)
        if not s:continue
        for c in site_effective_subnets(s,routes):
            add(c)
    return out


def effective_user_site_ids(user,groups=None,sites=None,policies=None):
    """Set of Multi-Site IDs granted to a user directly, via allow_all_sites, via enabled groups, or via explicit allow policies."""
    groups=rows('groups') if groups is None else groups
    gmap={g['id']:g for g in groups if g.get('enabled',True)}
    sids=set(user.get('allowed_sites',[]))
    if user.get('allow_all_sites'):
        sites=rows('sites') if sites is None else sites
        sids.update(s['id'] for s in sites if s.get('enabled',True))
    active_gids=set()
    for gid in user.get('groups',[]):
        g=gmap.get(gid)
        if g:
            active_gids.add(gid)
            sids.update(g.get('allowed_sites',[]))
    if policies:
        uid=user.get('id')
        for p in policies:
            if not p.get('enabled',True) or p.get('action','allow')!='allow':
                continue
            st=p.get('source_type','cidr')
            if p.get('destination_type')=='site' and p.get('destination_ref') is not None:
                if (st=='user' and uid is not None and p.get('source_ref')==uid) or (st=='group' and p.get('source_ref') in active_gids):
                    sids.add(p['destination_ref'])
    return sids


TOPOLOGIES=('hub','direct')
SITES=('site_a','site_b')
DIRECT_FIELDS={'name','remote_address','remote_id','local_ts','remote_ts','psk','enabled','topology'}
HUB_FIELDS={'name','enabled','topology','site_a','site_b'}
SITE_FIELDS={'name','address','id','psk','subnets','nat'}
MULTI_SITE_FIELDS={'name','address','ike_id','auth_method','psk','cert_id','subnets','local_ts','nat','dpd_delay','encap','start_action','ike_lifetime','esp_lifetime','ike_proposals','esp_proposals','allow_vpc','peer_sites','description','enabled'}
GROUP_FIELDS={'name','description','allowed_cidrs','allowed_sites','traffic_mode','max_sessions','enabled'}
ROUTE_FIELDS={'name','destination_cidr','gateway','interface','metric','site_id','description','enabled'}
POLICY_FIELDS={'name','source_cidr','destination_cidr','protocol','enabled','action','ports','priority','source_type','source_ref','destination_type','destination_ref','description'}
USER_FIELDS={'username','password','enabled','allowed_cidrs','traffic_mode','max_sessions','auth_method','groups','allowed_sites','allow_vpc','allow_all_sites','cert_id'}

HOSTNAME=re.compile(r'(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*')
SITE_NAME=re.compile(r'[A-Za-z0-9 _.@:()-]{1,64}')
# Enterprise PSK (12-128 chars): supports Telco/Palo Alto/Cisco/FortiGate symbols (* # & $ % ^ ~ ! @ + , : / = _ -)
# while strictly rejecting quotes, backslash, braces, semicolon, backtick, question mark, and whitespace.
HUB_PSK=re.compile(r'[A-Za-z0-9_@.!+,:/=*#&$%^~-]{12,128}')


def topology_of(body,old):
    """Existing rows keep their topology (rows without the key are legacy 'direct').
    New rows: explicit value, else 'direct' when legacy fields are sent, else 'hub'."""
    if old:
        topology=old.get('topology','direct')
        if 'topology' in body and body['topology']!=topology:raise HTTPException(422,'topology tidak bisa diubah')
        return topology
    if 'topology' in body:
        if body['topology'] not in TOPOLOGIES:raise HTTPException(422,'topology harus hub atau direct')
        return body['topology']
    return 'direct' if set(body)&(DIRECT_FIELDS-HUB_FIELDS) else 'hub'


def slug(value):
    return re.sub(r'[^a-z0-9]+','-',str(value).lower()).strip('-') or 'hub'


def site_address(value):
    if value in (None,'','%any'):return '%any'
    if not isinstance(value,str):raise ValueError()
    try:return str(ipaddress.IPv4Address(value))
    except ValueError:pass
    if not HOSTNAME.fullmatch(value) or value.replace('.','').isdigit():raise ValueError()
    return value.lower()


def _all_taken_ike_ids(exclude_kind=None,exclude_id=None,exclude_cert_id=None):
    """Return casefolded set of all IKE/peer/user/active-cert identities across connections, sites, users, and active certs."""
    taken=set()
    for r in rows('connections'):
        if exclude_kind=='connections' and r['id']==exclude_id:continue
        if r.get('remote_id'):taken.add(str(r['remote_id']).casefold())
        for side in SITES:
            sid=(r.get(side) or {}).get('id')
            if sid:taken.add(str(sid).casefold())
    for r in rows('sites'):
        if exclude_kind=='sites' and r['id']==exclude_id:continue
        if r.get('ike_id'):taken.add(str(r['ike_id']).casefold())
    for r in rows('users'):
        if exclude_kind=='users' and r['id']==exclude_id:continue
        if r.get('username'):taken.add(str(r['username']).casefold())
    for c in rows('certs'):
        if c.get('revoked'):continue
        if exclude_cert_id is not None and c['id']==exclude_cert_id:continue
        if c.get('san'):taken.add(str(c['san']).casefold())
    return taken


def detect_identity_collisions():
    """Scan existing DB for any legacy case-insensitive duplicate identities across users/sites/connections/active certs."""
    seen={}
    collisions=[]
    owner_cert_ids={}
    for kind,field in (('users','username'),('sites','ike_id')):
        for r in rows(kind):
            val=r.get(field)
            if not val:continue
            cf=str(val).casefold()
            label=f"{kind}:{r['id']}({val})"
            if r.get('cert_id'):
                owner_cert_ids[r['cert_id']]=cf
            if cf in seen:
                collisions.append(f"{seen[cf]} <-> {label}")
            else:
                seen[cf]=label
    for r in rows('connections'):
        ids=[(r.get('remote_id'),'remote_id')] + [((r.get(side) or {}).get('id'),side) for side in SITES]
        for val,slot in ids:
            if not val:continue
            cf=str(val).casefold()
            label=f"connections:{r['id']}.{slot}({val})"
            if cf in seen:
                collisions.append(f"{seen[cf]} <-> {label}")
            else:
                seen[cf]=label
    for c in rows('certs'):
        if c.get('revoked') or not c.get('san'):continue
        cf=str(c['san']).casefold()
        if owner_cert_ids.get(c['id'])==cf:
            continue
        label=f"certs:{c['id']}({c['san']})"
        if cf in seen:
            collisions.append(f"{seen[cf]} <-> {label}")
        else:
            seen[cf]=label
    return collisions


def _legacy_connection_remote_nets(exclude_conn_id=None):
    """Return list of (name, [IPv4Network]) for existing legacy direct/hub connections."""
    out=[]
    for c in rows('connections'):
        if exclude_conn_id is not None and c['id']==exclude_conn_id:
            continue
        nets=[]
        if c.get('topology')=='hub':
            for side in SITES:
                for x in ts_split((c.get(side) or {}).get('subnets','')):
                    try:nets.append(ipaddress.IPv4Network(x))
                    except ValueError:pass
        else:
            for x in ts_split(c.get('remote_ts','')):
                try:nets.append(ipaddress.IPv4Network(x))
                except ValueError:pass
        if nets:
            out.append((c.get('name',f"conn-{c['id']}"),nets))
    return out


def validate_hub(body,old):
    if set(body)-HUB_FIELDS:raise HTTPException(422,'Unknown fields')
    for side in SITES:
        if side in body and (not isinstance(body[side],dict) or set(body[side])-SITE_FIELDS):raise HTTPException(422,'Unknown fields')
    data={k:v for k,v in old.items() if k not in ('id',)+SITES}
    data.update({k:v for k,v in body.items() if k not in SITES})
    data['topology']='hub'
    data.setdefault('enabled',True)
    if type(data['enabled']) is not bool:raise HTTPException(422,'enabled harus boolean')
    if fips_mode() and data['enabled']:
        raise HTTPException(422,'Koneksi legacy non-PFS (/api/connections) tidak diizinkan saat VPNAAS_FIPS_MODE=1; gunakan /api/sites dengan PFS')
    try:data['name']=safe(data.get('name'))
    except ValueError:raise HTTPException(422,'name wajib: 1-128 karakter A-Z a-z 0-9 _ @ . : -')
    gw_ips=_gateway_host_ips()
    subnets={}
    for side,letter in zip(SITES,'ab'):
        site=dict(old.get(side) or {})
        site.update({k:v for k,v in (body.get(side) or {}).items() if not (k=='psk' and not v)})
        label='site_'+letter
        site.setdefault('name','Site '+letter.upper())
        if not isinstance(site['name'],str) or not SITE_NAME.fullmatch(site['name']):raise HTTPException(422,f'{label}.name tidak valid')
        try:site['address']=site_address(site.get('address'))
        except ValueError:raise HTTPException(422,f'{label}.address harus IPv4, hostname, atau %any')
        if site['address']!='%any' and site['address'] in gw_ips:
            raise HTTPException(422,f'{label}.address tidak boleh sama dengan IP gateway sendiri')
        if not site.get('id'):site['id']=f"{slug(data['name'])}-{letter}@vpnaas"
        try:site['id']=safe(site['id'])
        except ValueError:raise HTTPException(422,f'{label}.id tidak valid (A-Z a-z 0-9 _ @ . : -)')
        if 'psk' not in site:site['psk']=secrets.token_urlsafe(24)
        if not isinstance(site['psk'],str) or not HUB_PSK.fullmatch(site['psk']):raise HTTPException(422,f'{label}.psk minimal 12 karakter aman')
        site.setdefault('nat',True)
        if type(site['nat']) is not bool:raise HTTPException(422,f'{label}.nat harus boolean')
        if 'subnets' not in site:raise HTTPException(422,f'{label}.subnets wajib')
        try:nets=ts_list(site['subnets'])
        except (ValueError,TypeError):raise HTTPException(422,f'{label}.subnets: 1-{MAX_TS} CIDR IPv4 dipisah koma, tanpa /0')
        for n in nets:
            _check_forbidden_net(ipaddress.IPv4Network(n),f'{label}.subnets',min_prefix=2)
        site['subnets']=','.join(nets);subnets[side]=nets
        data[side]=site
    nets=lambda xs:[ipaddress.IPv4Network(x) for x in xs]
    all_hub_nets=nets(subnets['site_a']+subnets['site_b'])
    if any(a.overlaps(b) for a in nets(subnets['site_a']) for b in nets(subnets['site_b'])):
        raise HTTPException(422,'subnets site_a dan site_b tidak boleh overlap')
    from pool import network as pool_network
    try:pool=pool_network()
    except Exception:pool=None
    if pool and any(n.overlaps(pool) for n in all_hub_nets):
        raise HTTPException(422,'subnets tidak boleh overlap dengan pool VIP C2S')
    if any(x['name'].casefold()==data['name'].casefold() and x['id']!=old.get('id') for x in rows('connections')):
        raise HTTPException(409,'Name already exists')
    ida,idb=data['site_a']['id'].casefold(),data['site_b']['id'].casefold()
    taken=_all_taken_ike_ids('connections',old.get('id'))
    gw_cf={ip.casefold() for ip in gw_ips}
    if ida==idb or {ida,idb}&taken or {ida,idb}&gw_cf:
        raise HTTPException(422,'ID site harus unik (case-insensitive) di semua koneksi/site/akun dan berbeda dari ID hub')
    for ln in gateway_lan_nets():
        if any(n.overlaps(ln) for n in all_hub_nets):
            raise HTTPException(422,f'subnets tidak boleh overlap dengan VPC/LAN gateway ({ln})')
    all_routes=rows('routes')
    for r in all_routes:
        if r.get('site_id') is None and r.get('destination_cidr'):
            rn=ipaddress.IPv4Network(r['destination_cidr'])
            if any(n.overlaps(rn) for n in all_hub_nets):
                raise HTTPException(422,f"subnets overlap dengan static route lokal '{r['name']}' ({rn})")
    for s in rows('sites'):
        snets=[ipaddress.IPv4Network(x) for x in site_effective_subnets(s,all_routes)]
        if any(a.overlaps(b) for a in all_hub_nets for b in snets):
            raise HTTPException(422,f"subnets overlap dengan site '{s['name']}'")
    for cname,cnets in _legacy_connection_remote_nets(exclude_conn_id=old.get('id')):
        if any(a.overlaps(b) for a in all_hub_nets for b in cnets):
            raise HTTPException(422,f"subnets overlap dengan koneksi S2S '{cname}'")
    return data


def validate_site(body,old,inline_cert_pending=False):
    if not isinstance(body,dict):raise HTTPException(422,'Invalid request')
    if set(body)-MULTI_SITE_FIELDS:raise HTTPException(422,'Unknown fields')
    data={k:v for k,v in old.items() if k!='id'}
    data.update({k:v for k,v in body.items() if not (k=='psk' and not v)})
    data.setdefault('enabled',True)
    if type(data['enabled']) is not bool:raise HTTPException(422,'enabled harus boolean')
    try:data['name']=safe(data.get('name'))
    except ValueError:raise HTTPException(422,'name wajib: 1-128 karakter A-Z a-z 0-9 _ @ . : -')
    try:data['address']=site_address(data.get('address'))
    except ValueError:raise HTTPException(422,'address harus IPv4, hostname, atau %any')
    gw_ips=_gateway_host_ips()
    if data['address']!='%any' and data['address'] in gw_ips:
        raise HTTPException(422,'address tidak boleh sama dengan IP gateway sendiri')
    if not data.get('ike_id'):data['ike_id']=f"{slug(data['name'])}@vpnaas"
    try:data['ike_id']=safe(data['ike_id'])
    except ValueError:raise HTTPException(422,'ike_id tidak valid (A-Z a-z 0-9 _ @ . : -)')
    data.setdefault('auth_method','psk')
    if data['auth_method'] not in AUTH_METHODS_SITE:
        raise HTTPException(422,'auth_method site harus psk atau pubkey')
    if data['auth_method']=='psk':
        if 'psk' not in data:data['psk']=secrets.token_urlsafe(24)
        if not isinstance(data['psk'],str) or not HUB_PSK.fullmatch(data['psk']):
            raise HTTPException(422,'psk harus 12-128 karakter aman (tanpa spasi, kutip, backslash, atau kurung kurawal)')
        if fips_mode() and len(data['psk'])<16:
            raise HTTPException(422,'psk minimal 16 karakter saat VPNAAS_FIPS_MODE=1')
        data.pop('cert_id',None)
    else:
        if not inline_cert_pending:
            if 'cert_id' not in data or data['cert_id'] is None:
                raise HTTPException(422,'cert_id wajib untuk auth_method pubkey')
            allow_rev=(not data['enabled']) and (data['cert_id']==old.get('cert_id'))
            data['cert_id']=_check_cert(data['cert_id'],'site',allow_revoked=allow_rev,owner_kind='sites',owner_id=old.get('id'))
        data.pop('psk',None)
    if 'subnets' not in data:raise HTTPException(422,'subnets wajib')
    try:nets=ts_list(data['subnets'],max_items=MAX_SITE_TS,allow_list=True)
    except (ValueError,TypeError):raise HTTPException(422,f'subnets: 1-{MAX_SITE_TS} CIDR IPv4, tanpa /0')
    my_nets=[ipaddress.IPv4Network(x) for x in nets]
    for n in my_nets:
        _check_forbidden_net(n,'subnets',min_prefix=2)
    data['subnets']=','.join(nets)
    raw_local_ts=data.get('local_ts')
    if raw_local_ts in (None,'',[]):
        data['local_ts']=''
        local_nets=[]
    else:
        try:local_nets=ts_list(raw_local_ts,max_items=MAX_SITE_TS,allow_list=True)
        except (ValueError,TypeError):raise HTTPException(422,f'local_ts: 1-{MAX_SITE_TS} CIDR IPv4, tanpa /0')
        data['local_ts']=','.join(local_nets)
    data.setdefault('nat',True)
    if type(data['nat']) is not bool:raise HTTPException(422,'nat harus boolean')
    data.setdefault('encap',True)
    if type(data['encap']) is not bool:raise HTTPException(422,'encap harus boolean')
    data.setdefault('allow_vpc',True)
    if type(data['allow_vpc']) is not bool:raise HTTPException(422,'allow_vpc harus boolean')
    data.setdefault('start_action','none')
    if data['start_action'] not in START_ACTIONS:
        raise HTTPException(422,'start_action harus none, trap, atau start')
    if data['address']=='%any' and data['start_action']!='none':
        raise HTTPException(422,'start_action start/trap memerlukan Peer IP/hostname statis (bukan %any)')
    peer_sites=_check_id_list(data.get('peer_sites',[]),'sites','peer_sites')
    if old.get('id') and old['id'] in peer_sites:
        raise HTTPException(422,'peer_sites tidak boleh menunjuk ke site ini sendiri')
    data['peer_sites']=peer_sites
    data.setdefault('dpd_delay',30)
    if type(data['dpd_delay']) is not int or not 10<=data['dpd_delay']<=300:
        raise HTTPException(422,'dpd_delay harus integer 10..300 detik')
    data.setdefault('ike_lifetime',DEFAULT_IKE_LIFETIME)
    if type(data['ike_lifetime']) is not int or not 1800<=data['ike_lifetime']<=86400:
        raise HTTPException(422,'ike_lifetime harus integer 1800..86400 detik (maks 24 jam)')
    data.setdefault('esp_lifetime',DEFAULT_ESP_LIFETIME)
    if type(data['esp_lifetime']) is not int or not 900<=data['esp_lifetime']<=86400:
        raise HTTPException(422,'esp_lifetime harus integer 900..86400 detik (maks 24 jam)')
    data['ike_proposals']=_validate_proposals(data.get('ike_proposals',default_site_ike_proposals()),ALLOWED_IKE_TOKENS,'ike_proposals')
    data['esp_proposals']=_validate_proposals(data.get('esp_proposals',default_site_esp_proposals()),ALLOWED_ESP_TOKENS,'esp_proposals',require_pfs=fips_mode())
    desc=data.get('description','')
    if not isinstance(desc,str) or not DESC_RE.fullmatch(desc):
        raise HTTPException(422,'description tidak valid')
    data['description']=desc

    from pool import network as pool_network
    try:pool=pool_network()
    except Exception:pool=None
    if pool and any(n.overlaps(pool) for n in my_nets):
        raise HTTPException(422,'subnets tidak boleh overlap dengan pool VIP C2S')

    # Global address-plan checks: site subnets must not collide with gateway VPC/LAN, local routes, other sites, or legacy connections.
    for ln in gateway_lan_nets():
        if any(n.overlaps(ln) for n in my_nets):
            raise HTTPException(422,f'subnets tidak boleh overlap dengan VPC/LAN gateway ({ln})')
    all_routes=rows('routes')
    for r in all_routes:
        if r.get('site_id') is None and r.get('destination_cidr'):
            rn=ipaddress.IPv4Network(r['destination_cidr'])
            if any(n.overlaps(rn) for n in my_nets):
                raise HTTPException(422,f"subnets overlap dengan static route lokal '{r['name']}' ({rn})")
    all_sites=rows('sites')
    peered_set=set(peer_sites)
    for other in all_sites:
        if other['id']==old.get('id'):continue
        other_nets=[ipaddress.IPv4Network(x) for x in site_effective_subnets(other,all_routes)]
        if any(a.overlaps(b) for a in my_nets for b in other_nets):
            raise HTTPException(422,f"subnets overlap dengan site '{other['name']}'")
        if other.get('local_ts') and other['id'] not in peered_set and (old.get('id') not in other.get('peer_sites',[])):
            other_lts=[ipaddress.IPv4Network(x) for x in ts_split(other['local_ts'])]
            if any(a.overlaps(b) for a in my_nets for b in other_lts):
                raise HTTPException(422,f"subnets overlap dengan local_ts eksplisit site lain yang tidak di-peer ('{other['name']}')")
    for cname,cnets in _legacy_connection_remote_nets():
        if any(a.overlaps(b) for a in my_nets for b in cnets):
            raise HTTPException(422,f"subnets overlap dengan koneksi S2S '{cname}'")

    # Guard local_ts Proxy ID override: allow valid VPC/NAT Proxy IDs while blocking cross-site isolation bypass & C2S pool collision.
    if local_nets:
        my_local_nets=[ipaddress.IPv4Network(x) for x in local_nets]
        for ln in my_local_nets:
            _check_forbidden_net(ln,'local_ts',min_prefix=2)
        if any(a.overlaps(b) for a in my_local_nets for b in my_nets):
            raise HTTPException(422,'local_ts tidak boleh overlap dengan subnets remote site')
        if pool and any(ln.overlaps(pool) for ln in my_local_nets):
            raise HTTPException(422,'local_ts tidak boleh overlap dengan pool VIP C2S')
        peered_set=set(peer_sites)
        for other in all_sites:
            if other['id']==old.get('id') or other['id'] in peered_set:
                continue
            other_nets=[ipaddress.IPv4Network(x) for x in site_effective_subnets(other,all_routes)]
            if any(ln.overlaps(on) for ln in my_local_nets for on in other_nets):
                raise HTTPException(422,f"local_ts tidak boleh overlap dengan subnet site lain yang tidak di-peer ('{other['name']}')")

    if any(x['name'].casefold()==data['name'].casefold() and x['id']!=old.get('id') for x in all_sites):
        raise HTTPException(409,'Name already exists')
    taken=_all_taken_ike_ids('sites',old.get('id'),exclude_cert_id=data.get('cert_id'))
    gw_cf={ip.casefold() for ip in gw_ips}
    if data['ike_id'].casefold() in taken or data['ike_id'].casefold() in gw_cf:
        raise HTTPException(422,'ike_id harus unik (case-insensitive) di semua site/koneksi/akun dan berbeda dari ID hub')
    return data


def validate_group(body,old):
    if not isinstance(body,dict):raise HTTPException(422,'Invalid request')
    if set(body)-GROUP_FIELDS:raise HTTPException(422,'Unknown fields')
    data={k:v for k,v in old.items() if k!='id'}
    data.update(body)
    data.setdefault('enabled',True)
    if type(data['enabled']) is not bool:raise HTTPException(422,'enabled harus boolean')
    try:data['name']=safe(data.get('name'))
    except ValueError:raise HTTPException(422,'name wajib: 1-128 karakter A-Z a-z 0-9 _ @ . : -')
    desc=data.get('description','')
    if not isinstance(desc,str) or not DESC_RE.fullmatch(desc):
        raise HTTPException(422,'description tidak valid')
    data['description']=desc
    data['allowed_cidrs']=_validate_c2s_allowed_cidrs(data.get('allowed_cidrs',[]),label='allowed_cidrs')
    data['allowed_sites']=_check_id_list(data.get('allowed_sites',[]),'sites','allowed_sites')
    if 'traffic_mode' in data:
        if data['traffic_mode'] is None:
            data.pop('traffic_mode',None)
        elif data['traffic_mode'] not in TRAFFIC_MODES:
            raise HTTPException(422,'traffic_mode must be split or full')
    if 'max_sessions' in data:
        if data['max_sessions'] is None:
            data.pop('max_sessions',None)
        else:
            val=data['max_sessions']
            if type(val) is not int or not 1<=val<=MAX_SESSIONS:
                raise HTTPException(422,f'max_sessions must be an integer 1..{MAX_SESSIONS}')
    if any(x['name'].casefold()==data['name'].casefold() and x['id']!=old.get('id') for x in rows('groups')):
        raise HTTPException(409,'Name already exists')
    return data


def validate_route(body,old):
    if not isinstance(body,dict):raise HTTPException(422,'Invalid request')
    if set(body)-ROUTE_FIELDS:raise HTTPException(422,'Unknown fields')
    data={k:v for k,v in old.items() if k!='id'}
    data.update(body)
    data.setdefault('enabled',True)
    if type(data['enabled']) is not bool:raise HTTPException(422,'enabled harus boolean')
    try:data['name']=safe(data.get('name'))
    except ValueError:raise HTTPException(422,'name wajib: 1-128 karakter A-Z a-z 0-9 _ @ . : -')
    if 'destination_cidr' not in data:raise HTTPException(422,'destination_cidr wajib')
    try:
        dst=cidr(data['destination_cidr'])
        dst_net=ipaddress.IPv4Network(dst)
    except Exception:raise HTTPException(422,'destination_cidr harus CIDR IPv4 valid')
    _check_forbidden_net(dst_net,'destination_cidr',min_prefix=8)
    for gip in _gateway_host_ips():
        if dst_net.overlaps(ipaddress.IPv4Network(gip+'/32')):
            raise HTTPException(422,'destination_cidr tidak boleh memuat IP gateway sendiri')
    from pool import network as pool_network
    try:pool=pool_network()
    except Exception:pool=None
    if pool and dst_net.overlaps(pool):
        raise HTTPException(422,'destination_cidr tidak boleh overlap dengan pool VIP C2S')
    for ln in gateway_lan_nets():
        if dst_net.overlaps(ln):
            raise HTTPException(422,f'destination_cidr tidak boleh overlap dengan VPC/LAN gateway ({ln})')
    data['destination_cidr']=dst

    gw_ips=_gateway_host_ips()
    gw=data.get('gateway')
    if gw in (None,''):
        data['gateway']=None
    else:
        try:
            addr=ipaddress.IPv4Address(gw)
            if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved or str(addr)=='255.255.255.255':
                raise ValueError()
            if str(addr) in gw_ips:
                raise HTTPException(422,'gateway tidak boleh berupa IP gateway sendiri')
            data['gateway']=str(addr)
        except HTTPException:raise
        except Exception:raise HTTPException(422,'gateway harus IPv4 valid')

    iface=data.get('interface')
    if iface in (None,''):
        data['interface']=None
    else:
        pub_if=os.environ.get('VPNAAS_PUBLIC_IF','ens3').strip()
        if not isinstance(iface,str) or not IFNAME_RE.fullmatch(iface) or iface=='lo':
            raise HTTPException(422,'interface tidak valid')
        if pub_if and iface==pub_if:
            raise HTTPException(422,'interface static route tidak boleh memakai interface publik gateway')
        data['interface']=iface

    all_sites=rows('sites')
    other_routes=[r for r in rows('routes') if r['id']!=old.get('id')]
    site_id=data.get('site_id')
    if site_id is None:
        data['site_id']=None
        for other in all_sites:
            other_nets=[ipaddress.IPv4Network(x) for x in site_effective_subnets(other,other_routes)]
            if any(dst_net.overlaps(n) for n in other_nets):
                raise HTTPException(422,f"destination_cidr overlap dengan site '{other['name']}'")
    else:
        if type(site_id) is not int or not any(s['id']==site_id for s in all_sites):
            raise HTTPException(422,'site_id tidak ditemukan')
        for other in all_sites:
            if other['id']==site_id:continue
            other_nets=[ipaddress.IPv4Network(x) for x in site_effective_subnets(other,other_routes)]
            if any(dst_net.overlaps(n) for n in other_nets):
                raise HTTPException(422,f"destination_cidr overlap dengan site '{other['name']}'")
        for r in other_routes:
            if r.get('site_id') is None and r.get('destination_cidr'):
                if dst_net.overlaps(ipaddress.IPv4Network(r['destination_cidr'])):
                    raise HTTPException(422,f"destination_cidr overlap dengan static route lokal '{r['name']}'")
        data['site_id']=site_id

    for cname,cnets in _legacy_connection_remote_nets():
        if any(dst_net.overlaps(cn) for cn in cnets):
            raise HTTPException(422,f"destination_cidr overlap dengan koneksi S2S '{cname}'")

    if not data['gateway'] and not data['interface'] and data['site_id'] is None:
        raise HTTPException(422,'Minimal satu dari gateway, interface, atau site_id wajib diisi')

    data.setdefault('metric',100)
    if type(data['metric']) is not int or not 1<=data['metric']<=65535:
        raise HTTPException(422,'metric harus integer 1..65535')
    desc=data.get('description','')
    if not isinstance(desc,str) or not DESC_RE.fullmatch(desc):
        raise HTTPException(422,'description tidak valid')
    data['description']=desc

    if any(x['name'].casefold()==data['name'].casefold() and x['id']!=old.get('id') for x in rows('routes')):
        raise HTTPException(409,'Name already exists')
    if any(x['destination_cidr']==data['destination_cidr'] and x['id']!=old.get('id') for x in rows('routes')):
        raise HTTPException(409,'Route untuk destination_cidr tersebut sudah ada')
    return data


def validate_policy(body,old):
    if set(body)-POLICY_FIELDS:raise HTTPException(422,'Unknown fields')
    data={k:v for k,v in old.items() if k!='id'}
    data.update(body)
    data.setdefault('enabled',True)
    if type(data['enabled']) is not bool:raise HTTPException(422,'Invalid fields; credentials must be 8-128 safe printable characters')
    try:data['name']=safe(data['name'])
    except (KeyError,ValueError,TypeError):raise HTTPException(422,'Invalid fields; credentials must be 8-128 safe printable characters')

    action=data.get('action','allow')
    if action not in POLICY_ACTIONS:raise HTTPException(422,'action harus allow atau deny')
    data['action']=action

    priority=data.get('priority',100)
    if type(priority) is not int or not 1<=priority<=10000:
        raise HTTPException(422,'priority harus integer 1..10000')
    data['priority']=priority

    protocol=data.get('protocol','all')
    if protocol not in ('all','tcp','udp','icmp'):
        raise HTTPException(422,'Invalid fields; credentials must be 8-128 safe printable characters')
    data['protocol']=protocol

    if data.get('ports') in (None,'') or (protocol not in ('tcp','udp') and 'ports' not in body):
        data.pop('ports',None)
    ports=parse_ports(data.get('ports'))
    if ports and protocol not in ('tcp','udp'):
        raise HTTPException(422,'ports hanya valid untuk protocol tcp atau udp')
    if ports is not None:
        data['ports']=ports
    else:
        data.pop('ports',None)

    source_type=data.get('source_type','cidr')
    if source_type not in POLICY_SOURCE_TYPES:
        raise HTTPException(422,'source_type harus cidr, site, user, atau group')
    data['source_type']=source_type
    if source_type=='cidr':
        try:
            src_c=cidr(data['source_cidr'])
            src_net=ipaddress.IPv4Network(src_c)
        except (KeyError,ValueError,TypeError):
            raise HTTPException(422,'Invalid fields; credentials must be 8-128 safe printable characters')
        if src_net.prefixlen==0:
            raise HTTPException(422,'source_cidr tidak boleh 0.0.0.0/0')
        if action=='allow' and src_net.prefixlen<8:
            raise HTTPException(422,'source_cidr untuk policy allow minimal prefix /8')
        data['source_cidr']=src_c
        data.pop('source_ref',None)
    else:
        kind_map={'site':'sites','user':'users','group':'groups'}
        ref=data.get('source_ref')
        if type(ref) is not int or not any(r['id']==ref for r in rows(kind_map[source_type])):
            raise HTTPException(422,f'source_ref {source_type} tidak ditemukan')
        data['source_ref']=ref
        data.pop('source_cidr',None)

    dest_type=data.get('destination_type','cidr')
    if dest_type not in POLICY_DEST_TYPES:
        raise HTTPException(422,'destination_type harus cidr, site, atau vpc')
    data['destination_type']=dest_type
    if dest_type=='cidr':
        try:
            dst_c=cidr(data['destination_cidr'])
            dst_net=ipaddress.IPv4Network(dst_c)
        except (KeyError,ValueError,TypeError):
            raise HTTPException(422,'Invalid fields; credentials must be 8-128 safe printable characters')
        if dst_net.prefixlen==0:
            raise HTTPException(422,'destination_cidr tidak boleh 0.0.0.0/0')
        if action=='allow':
            if dst_net.prefixlen<8:
                raise HTTPException(422,'destination_cidr untuk policy allow minimal prefix /8')
            from pool import network as pool_network
            try:pool=pool_network()
            except Exception:pool=None
            if pool and dst_net.overlaps(pool):
                raise HTTPException(422,'destination_cidr policy allow tidak boleh overlap dengan pool VIP C2S')
            if source_type in ('user','group'):
                _validate_c2s_allowed_cidrs([dst_c],label='destination_cidr')
            else:
                _check_forbidden_net(dst_net,'destination_cidr',min_prefix=8)
        data['destination_cidr']=dst_c
        data.pop('destination_ref',None)
    elif dest_type=='site':
        ref=data.get('destination_ref')
        if type(ref) is not int or not any(r['id']==ref for r in rows('sites')):
            raise HTTPException(422,'destination_ref site tidak ditemukan')
        data['destination_ref']=ref
        data.pop('destination_cidr',None)
    else:
        data.pop('destination_ref',None)
        data.pop('destination_cidr',None)

    if 'description' in data:
        if not isinstance(data['description'],str) or not DESC_RE.fullmatch(data['description']):
            raise HTTPException(422,'description tidak valid')

    if any(x['name'].casefold()==data['name'].casefold() and x['id']!=old.get('id') for x in rows('policies')):
        raise HTTPException(409,'Name already exists')
    return data


def sync_site_peers(site_id, peer_ids):
    """Maintain symmetric peer_sites across all sites rows within an active transaction.
    Returns list of peer site IDs whose peer_sites were modified.
    """
    wanted = set(peer_ids)
    changed_ids = []
    for other in rows('sites'):
        oid = other['id']
        if oid == site_id:
            continue
        cur_peers = list(other.get('peer_sites', []))
        changed = False
        if oid in wanted and site_id not in cur_peers:
            cur_peers.append(site_id)
            changed = True
        elif oid not in wanted and site_id in cur_peers:
            cur_peers = [x for x in cur_peers if x != site_id]
            changed = True
        if changed:
            body = {k: v for k, v in other.items() if k != 'id'}
            body['peer_sites'] = cur_peers
            db.execute('UPDATE objects SET body=? WHERE id=?', (json.dumps(body), oid))
            changed_ids.append(oid)
    return changed_ids


def detach_site_peers(site_id):
    """Remove deleted site_id from any other site's peer_sites list."""
    return sync_site_peers(site_id, [])


def validate(kind,body,old=None,inline_cert_pending=False):
    old=old or {}
    if not isinstance(body,dict):raise HTTPException(422,'Invalid request')
    if kind=='sites':return validate_site(body,old,inline_cert_pending=inline_cert_pending)
    if kind=='groups':return validate_group(body,old)
    if kind=='routes':return validate_route(body,old)
    if kind=='policies':return validate_policy(body,old)
    if kind=='connections':
        if topology_of(body,old)=='hub':return validate_hub(body,old)
        body={k:v for k,v in body.items() if k!='topology'}
    fields={'connections':{'name','remote_address','remote_id','local_ts','remote_ts','psk','enabled'},'users':USER_FIELDS}[kind]
    if set(body)-fields:raise HTTPException(422,'Unknown fields')
    if kind=='users' and 'traffic_mode' in body and body['traffic_mode'] not in TRAFFIC_MODES:
        raise HTTPException(422,'traffic_mode must be split or full')
    if kind=='users' and 'auth_method' in body and body['auth_method'] not in AUTH_METHODS_USER:
        raise HTTPException(422,'auth_method must be eap-mschapv2, pubkey, or eap-tls')
    if kind=='users' and 'max_sessions' in body:
        value=body['max_sessions']
        # bool is an int subclass; JSON true/false or 2.0 must not pass as a limit.
        if type(value) is not int or not 1<=value<=MAX_SESSIONS:
            raise HTTPException(422,f'max_sessions must be an integer 1..{MAX_SESSIONS}')
    data={k:v for k,v in old.items() if k!='id'}
    data.update({k:v for k,v in body.items() if not (k in ('psk','password') and not v)})
    gw_ips=_gateway_host_ips()
    gw_cf={ip.casefold() for ip in gw_ips}
    try:
        data.setdefault('enabled',True)
        if type(data['enabled']) is not bool:raise ValueError()
        if kind=='connections':
            if fips_mode() and data['enabled']:
                raise HTTPException(422,'Koneksi legacy non-PFS (/api/connections) tidak diizinkan saat VPNAAS_FIPS_MODE=1; gunakan /api/sites dengan PFS')
            data['name']=safe(data['name'])
            data['remote_address']=str(ipaddress.IPv4Address(data['remote_address']))
            if data['remote_address'] in gw_ips:
                raise HTTPException(422,'remote_address tidak boleh sama dengan IP gateway sendiri')
            data['remote_id']=safe(data.get('remote_id') or data['remote_address'])
            local=ts_list(data.get('local_ts',os.environ.get('VPNAAS_LAN_CIDR','10.10.7.0/24')))
            remote=ts_list(data['remote_ts'])
            taken_ids=_all_taken_ike_ids('connections',old.get('id'))
            if data['remote_id'].casefold() in taken_ids or data['remote_id'].casefold() in gw_cf:
                raise HTTPException(422,'remote_id sudah dipakai sebagai ID koneksi/site lain atau IP gateway')
            remote_nets=[ipaddress.IPv4Network(x) for x in remote]
            for ln in gateway_lan_nets():
                if any(rn.overlaps(ln) for rn in remote_nets):
                    raise HTTPException(422,f'remote_ts tidak boleh overlap dengan VPC/LAN gateway ({ln})')
            all_routes=rows('routes')
            for s in rows('sites'):
                snets=[ipaddress.IPv4Network(x) for x in site_effective_subnets(s,all_routes)]
                if any(rn.overlaps(sn) for rn in remote_nets for sn in snets):
                    raise HTTPException(422,f"remote_ts overlap dengan site '{s['name']}'")
            data['local_ts']=','.join(local);data['remote_ts']=','.join(remote);data['psk']=credential(data['psk'])
        elif kind=='users':
            data['username']=safe(data['username'])
            if data['username'].casefold() in gw_cf:
                raise HTTPException(422,'username tidak boleh sama dengan IP gateway')
            data.setdefault('auth_method','eap-mschapv2')
            if data['auth_method']=='eap-mschapv2':
                if fips_mode() and (data['enabled'] or not old.get('id')):
                    raise HTTPException(422,'auth_method eap-mschapv2 tidak diizinkan saat VPNAAS_FIPS_MODE=1; gunakan eap-tls atau pubkey')
                data.pop('cert_id',None)
                if not data.get('password'):
                    raise HTTPException(422,'Password wajib diisi untuk metode eap-mschapv2')
                data['password']=credential(data['password'])
            else:
                # Never carry stale plaintext password onto cert-based accounts.
                data.pop('password',None)
                if not inline_cert_pending:
                    if 'cert_id' not in data or data['cert_id'] is None:
                        raise HTTPException(422,'cert_id wajib untuk autentikasi sertifikat (pubkey/eap-tls)')
                    allow_rev=(not data['enabled']) and (data['cert_id']==old.get('cert_id'))
                    data['cert_id']=_check_cert(data['cert_id'],'user',allow_revoked=allow_rev,owner_kind='users',owner_id=old.get('id'))
            data['groups']=_check_id_list(data.get('groups',[]),'groups','groups')
            data['allowed_sites']=_check_id_list(data.get('allowed_sites',[]),'sites','allowed_sites')
            data.setdefault('allow_vpc',False)
            if type(data['allow_vpc']) is not bool:
                raise HTTPException(422,'allow_vpc harus boolean')
            data.setdefault('allow_all_sites',False)
            if type(data['allow_all_sites']) is not bool:
                raise HTTPException(422,'allow_all_sites harus boolean')
            if 'allowed_cidrs' not in data:
                if data['allow_vpc'] or data['allow_all_sites'] or data['groups'] or data['allowed_sites']:
                    data['allowed_cidrs']=[]
                else:
                    data['allowed_cidrs']=default_lan_cidrs()
            if not isinstance(data['allowed_cidrs'],list):raise ValueError()
            data['allowed_cidrs']=[cidr(x) for x in data['allowed_cidrs']]
            if len(data['allowed_cidrs'])>16:raise ValueError()
            if not data['allowed_cidrs'] and not (data['allow_vpc'] or data['allow_all_sites'] or data['groups'] or data['allowed_sites']):
                raise HTTPException(422,'Minimal satu tujuan akses wajib diisi: allow_vpc, allow_all_sites, allowed_sites, allowed_cidrs, atau groups')
            if data['allow_vpc'] and not (data['allowed_cidrs'] or data['allow_all_sites'] or data['groups'] or data['allowed_sites']) and not vpc_cidrs():
                raise HTTPException(422,'VPC / LAN privat belum terdeteksi di server; isi allowed_cidrs, static route lokal, atau pilih site')
            data['allowed_cidrs']=_validate_c2s_allowed_cidrs(data['allowed_cidrs'],label='allowed_cidrs')
            data.setdefault('traffic_mode','split')
            data.setdefault('max_sessions',DEFAULT_MAX_SESSIONS)
            if type(data['max_sessions']) is not int or not 1<=data['max_sessions']<=MAX_SESSIONS:raise ValueError()
            others=[r for r in rows('users') if r['id']!=old.get('id')]
            if 'virtual_ip' not in data:
                from pool import allocate
                data['virtual_ip']=allocate(others)
            from pool import size_extras
            data['extra_virtual_ips']=size_extras(data,others)
            if data['traffic_mode'] not in TRAFFIC_MODES:raise ValueError()
    except HTTPException:raise
    except (KeyError,ValueError,TypeError):raise HTTPException(422,'Invalid fields; credentials must be 8-128 safe printable characters')
    if kind=='connections':
        check_selectors(local,remote)
        if not old.get('id'):data['topology']='direct'
    unique='username' if kind=='users' else 'name'
    if any(x[unique].casefold()==data[unique].casefold() and x['id']!=old.get('id') for x in rows(kind)):
        raise HTTPException(409,'Name already exists')
    if kind=='users':
        taken_ids=_all_taken_ike_ids('users',old.get('id'),exclude_cert_id=data.get('cert_id'))
        if data['username'].casefold() in taken_ids:
            raise HTTPException(422,'username bentrok dengan identitas site/koneksi/sertifikat lain (case-insensitive)')
    return data
