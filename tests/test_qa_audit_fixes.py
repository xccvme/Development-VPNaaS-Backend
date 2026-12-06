"""Dedicated regression suite verifying all Paket A-D fixes from the QA Security & Functional Audit."""
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import app as app_mod
import auth
import backup
import network
import pki
import routing
import sessions
import store
import vendors
import vpn

H = {'X-API-Key': 'test-key'}


def _client():
    return TestClient(app_mod.app, headers=H)


def _make_csr(cn: str, san_email: str) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(san_email)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode('ascii')


def test_paket_a_gateway_input_guard_and_address_plan_validation():
    """BUG-01 / BUG-02 / FW-01 / S2S-03 / S2S-05: Gateway input protection and strict CIDR validation."""
    c = _client()

    # 1. /0 and </8 ALLOW policies rejected via API (422), while DENY policies may target broad ranges
    assert c.post('/api/policies', json={
        'name': 'bad-allow-zero', 'action': 'allow',
        'source_cidr': '0.0.0.0/0', 'destination_cidr': '10.10.7.0/24', 'protocol': 'all',
    }).status_code == 422
    assert c.post('/api/policies', json={
        'name': 'bad-allow-slash4', 'action': 'allow',
        'source_cidr': '10.0.0.0/4', 'destination_cidr': '10.10.7.0/24', 'protocol': 'all',
    }).status_code == 422
    assert c.post('/api/policies', json={
        'name': 'bad-allow-split-default', 'action': 'allow',
        'source_cidr': '0.0.0.0/1', 'destination_cidr': '10.10.7.0/24', 'protocol': 'all',
    }).status_code == 422

    # 2. C2S user / group allowed_cidrs rejects C2S VIP pool overlap and /1 split-default
    assert c.post('/api/users', json={
        'username': 'bad-pool-user', 'password': 'ValidPassword-2026!',
        'allow_vpc': False, 'allowed_cidrs': ['172.31.201.0/24'],
    }).status_code == 422
    assert c.post('/api/users', json={
        'username': 'bad-split-default', 'password': 'ValidPassword-2026!',
        'allow_vpc': False, 'allowed_cidrs': ['0.0.0.0/1'],
    }).status_code == 422

    # 3. Site subnets cannot overlap gateway LAN (10.10.7.0/24) or C2S pool (172.31.201.0/24) or gateway public IP
    assert c.post('/api/sites', json={'name': 'bad-lan-site', 'subnets': '10.10.7.0/24'}).status_code == 422
    assert c.post('/api/sites', json={'name': 'bad-pool-site', 'subnets': '172.31.201.0/24'}).status_code == 422
    assert c.post('/api/sites', json={'name': 'bad-self-addr', 'address': '203.0.113.10', 'subnets': '192.168.77.0/24'}).status_code == 422

    # 4. chain input default-denies all IPsec traffic to gateway host (blocks 22, 2026, 8000, 8080, etc.)
    # and NEVER punches allow holes even for explicit /32 gateway policies (NEW-02 / NEW-R-03)
    fw = vpn.firewall(
        [],
        [{'id': 1, 'username': 'u1', 'virtual_ip': '172.31.201.5', 'enabled': True, 'allowed_cidrs': ['10.10.7.0/24']}],
        [
            {'id': 10, 'name': 'lan-allow', 'action': 'allow', 'priority': 10, 'source_type': 'cidr',
             'source_cidr': '192.168.50.0/24', 'destination_type': 'cidr', 'destination_cidr': '10.10.7.0/24', 'protocol': 'all', 'enabled': True},
            {'id': 11, 'name': 'gw-ssh-ops', 'action': 'allow', 'priority': 5, 'source_type': 'cidr',
             'source_cidr': '192.168.50.10/32', 'destination_type': 'cidr', 'destination_cidr': '10.10.7.14/32', 'protocol': 'tcp', 'ports': '22', 'enabled': True},
        ],
    )
    input_chain = fw.split('chain input {', 1)[1].split('\n}', 1)[0]
    assert 'ip saddr 172.31.201.0/24 meta ipsec missing drop' in input_chain
    assert 'ct state established,related accept' in input_chain
    assert 'meta ipsec exists icmp type echo-request accept' in input_chain
    assert 'meta ipsec exists drop' in input_chain
    # Neither broad LAN /24 nor explicit /32 allow policy may punch a hole in chain input!
    assert 'ip daddr 10.10.7.0/24' not in input_chain
    assert '10.10.7.14/32 meta ipsec exists tcp dport 22 accept' not in input_chain


def test_paket_a_eap_coexistence_cert_pinning_and_csr(tmp_path, monkeypatch):
    """C2S-03 / C2S-04 / PKI-03 / PKI-07 / D2 / D4: eap-dynamic discovery, cert pinning, CSR signing, CRLNumber."""
    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(tmp_path / 'swanctl'))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(tmp_path / 'ca-key.pem'))
    c = _client()

    # Sign CSR (D2) - private key never sent to or stored on gateway
    csr_pem = _make_csr('csr-alice', 'csr-alice@vpnaas.local')
    csr_resp = c.post('/api/pki/certs/sign-csr', json={
        'name': 'csr-alice-cert',
        'target_type': 'user',
        'csr_pem': csr_pem,
        'validity_days': 365,
    })
    assert csr_resp.status_code == 200, csr_resp.text
    csr_cert = csr_resp.json()
    assert csr_cert['san'] == 'csr-alice@vpnaas.local' and csr_cert['csr_signed'] is True
    # Downloading private key or .p12 for a CSR-signed cert returns 409 (gateway has no private key)
    assert c.get(f"/api/pki/certs/{csr_cert['id']}/bundle?format=key").status_code == 409
    assert c.get(f"/api/pki/certs/{csr_cert['id']}/bundle?format=crt").status_code == 200

    # Duplicate active SAN rejected with 409 (case-insensitive)
    assert c.post('/api/pki/certs', json={
        'name': 'dup-san-cert', 'san': 'CSR-ALICE@VPNAAS.LOCAL', 'target_type': 'user', 'validity_days': 90,
    }).status_code == 409

    # Coexistence of EAP-MSCHAPv2 + EAP-TLS + pubkey renders pubkey first and eap-dynamic discovery!
    pub_cert = c.post('/api/pki/certs', json={
        'name': 'pub-bob-cert', 'san': 'pub-bob@vpnaas.local', 'target_type': 'user', 'validity_days': 90,
    }).json()
    u_ms = c.post('/api/users', json={'username': 'ms-user', 'password': 'ValidPassword-2026!'}).json()
    u_tls = c.post('/api/users', json={'username': 'tls-user', 'auth_method': 'eap-tls', 'cert_id': csr_cert['id']}).json()
    u_pub = c.post('/api/users', json={'username': 'pub-user', 'auth_method': 'pubkey', 'cert_id': pub_cert['id']}).json()
    try:
        # NEW-01 (Debian 13 without eap-dynamic): pubkey & eap-tls (exact SAN id) render BEFORE discovery,
        # and c2s-eap-discovery uses eap-mschapv2 (NEVER unavailable eap-dynamic)!
        rendered = vpn.render([], store.rows('users'), certs=store.rows('certs'))
        assert 'auth = eap-dynamic' not in rendered
        assert 'auth = eap-mschapv2' in rendered.split('c2s-eap-discovery {', 1)[1].split('\n}', 1)[0]
        assert rendered.index(f"user-{u_pub['id']} {{") < rendered.index('c2s-eap-discovery {')
        assert rendered.index(f"user-{u_tls['id']} {{") < rendered.index('c2s-eap-discovery {')
        assert rendered.index('c2s-eap-discovery {') < rendered.index(f"user-{u_ms['id']} {{")
        assert 'id = csr-alice@vpnaas.local' in rendered.split(f"user-{u_tls['id']} {{", 1)[1].split('\n}', 1)[0]
        assert f"certs = peer-{csr_cert['id']}.pem" not in rendered  # R9-01: never emit certs= for eap-tls
        assert f"certs = peer-{pub_cert['id']}.pem" in rendered

        # When strongSwan DOES ship eap-dynamic, discovery uses eap-dynamic and places eap-tls after discovery
        monkeypatch.setenv('VPNAAS_TEST_EAP_DYNAMIC', '1')
        rendered_dyn = vpn.render([], store.rows('users'), certs=store.rows('certs'))
        assert 'auth = eap-dynamic' in rendered_dyn
        assert rendered_dyn.index(f"user-{u_pub['id']} {{") < rendered_dyn.index('c2s-eap-discovery {')
        assert rendered_dyn.index('c2s-eap-discovery {') < rendered_dyn.index(f"user-{u_tls['id']} {{")
        monkeypatch.delenv('VPNAAS_TEST_EAP_DYNAMIC', raising=False)

        # CRL carries monotonic RFC 5280 CRLNumber
        crl_pem = c.get('/api/pki/crl').text
        crl_obj = x509.load_pem_x509_crl(crl_pem.encode('utf-8'))
        crl_num = crl_obj.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        assert crl_num >= 1
    finally:
        for u in (u_ms, u_tls, u_pub):
            if 'id' in u:
                c.delete(f"/api/users/{u['id']}")


def test_paket_b_unified_policy_priority_diagnostics_and_group_max_sessions():
    """FW-02 / FW-03 / FW-04 / DIAG-01 / GRP-01 / GRP-02: priority ordering, disabled groups, diagnostics, group sessions."""
    c = _client()
    grp = c.post('/api/groups', json={
        'name': 'grp-strict', 'allowed_cidrs': ['10.10.7.0/24'], 'max_sessions': 1, 'traffic_mode': 'split',
    }).json()
    u = c.post('/api/users', json={
        'username': 'grp-member', 'password': 'ValidPassword-2026!',
        'allow_vpc': False, 'allowed_cidrs': [], 'groups': [grp['id']], 'max_sessions': 3,
    }).json()
    p_allow = p_deny = None
    try:
        # GRP-01: group max_sessions (1) overrides user max_sessions (3)
        eff_mode, eff_max = store.effective_user_policy(store.get('users', u['id']), store.rows('groups'))
        assert eff_mode == 'split' and eff_max == 1

        # FW-02: priority 5 ALLOW precedes priority 10 DENY in unified ordering!
        p_deny = c.post('/api/policies', json={
            'name': 'deny-prio10', 'action': 'deny', 'priority': 10,
            'source_type': 'user', 'source_ref': u['id'],
            'destination_type': 'cidr', 'destination_cidr': '10.10.7.0/24', 'protocol': 'tcp', 'ports': '443',
        }).json()
        p_allow = c.post('/api/policies', json={
            'name': 'allow-prio5', 'action': 'allow', 'priority': 5,
            'source_type': 'user', 'source_ref': u['id'],
            'destination_type': 'cidr', 'destination_cidr': '10.10.7.50/32', 'protocol': 'tcp', 'ports': '443',
        }).json()
        fw = vpn.firewall([], store.rows('users'), store.rows('policies'), groups=store.rows('groups'))
        users_chain = fw.split('chain users {', 1)[1].split('\n}', 1)[0]
        assert users_chain.index('10.10.7.50/32 tcp dport 443 accept') < users_chain.index('10.10.7.0/24 tcp dport 443 drop')

        # DIAG-01: diagnostics matches unified priority (443 to .50 allowed, 443 to .51 denied, 8.8.8.8 blocked in split)
        d_allow = c.post('/api/diagnostics/check', json={
            'target': '10.10.7.50/32', 'source_user_id': u['id'], 'protocol': 'tcp', 'port': 443,
        }).json()
        assert d_allow['policy']['allowed'] is True
        d_deny = c.post('/api/diagnostics/check', json={
            'target': '10.10.7.51/32', 'source_user_id': u['id'], 'protocol': 'tcp', 'port': 443,
        }).json()
        assert d_deny['policy']['allowed'] is False
        d_inet = c.post('/api/diagnostics/check', json={
            'target': '8.8.8.8/32', 'source_user_id': u['id'],
        }).json()
        assert d_inet['policy']['allowed'] is False

        # GRP-02: clearing optional group fields via null removes stale values cleanly
        grp_upd = c.put(f"/api/groups/{grp['id']}", json={'max_sessions': None, 'traffic_mode': None}).json()
        assert 'max_sessions' not in grp_upd and 'traffic_mode' not in grp_upd
    finally:
        for p in (p_allow, p_deny):
            if p and 'id' in p:
                c.delete(f"/api/policies/{p['id']}")
        if u and 'id' in u:
            c.delete(f"/api/users/{u['id']}")
        if grp and 'id' in grp:
            c.delete(f"/api/groups/{grp['id']}")


def test_paket_b_c_profiles_vendors_and_non_disruptive_site_metadata_edit(tmp_path, monkeypatch):
    """C2S-09 / C2S-11 / S2S-09 / S2S-10 / S2S-LIVE-02 / D1=A: profiles, vendors, metadata edit."""
    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(tmp_path / 'swanctl'))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(tmp_path / 'ca-key.pem'))
    c = _client()

    cert = c.post('/api/pki/certs', json={'name': 'eaptls-win', 'san': 'win-tls@vpnaas.local', 'target_type': 'user', 'validity_days': 180}).json()
    u_tls = c.post('/api/users', json={'username': 'win-tls', 'auth_method': 'eap-tls', 'cert_id': cert['id']}).json()
    u_ms = c.post('/api/users', json={'username': 'ms-prof', 'password': 'ValidPassword-2026!'}).json()
    site = c.post('/api/sites', json={
        'name': 'vendor-test', 'subnets': '192.168.180.0/24',
        'ike_proposals': 'aes256-sha384-modp3072', 'esp_proposals': 'aes256-sha384-modp3072',
    }).json()
    try:
        # D1=A: operator cannot use include_password=true (403); admin can (200)
        op = c.post('/api/tokens', json={'name': 'op-tok', 'role': 'operator'}).json()
        op_c = TestClient(app_mod.app, headers={'Authorization': f"Bearer {op['token']}"})
        assert op_c.get(f"/api/users/{u_ms['id']}/profile?include_password=true").status_code == 403
        assert c.get(f"/api/users/{u_ms['id']}/profile?include_password=true").json()['password'] == 'ValidPassword-2026!'
        assert 'password' not in c.get(f"/api/users/{u_ms['id']}/profile").json()
        c.delete(f"/api/tokens/{op['id']}")

        # C2S-11: Apple .mobileconfig includes LocalIdentifier and auto-generated X-P12-Passphrase header for cert user
        mc = c.get(f"/api/users/{u_tls['id']}/profile?format=mobileconfig")
        assert mc.status_code == 200
        assert '<key>LocalIdentifier</key>' in mc.text and 'win-tls@vpnaas.local' in mc.text
        assert len(mc.headers.get('x-p12-passphrase', '')) >= 8

        # Android .sswan MUST keep split-tunneling.subnets as JSON array (per strongSwan docs)
        ss = c.get(f"/api/users/{u_ms['id']}/profile?format=sswan")
        assert ss.status_code == 200
        ss_obj = json.loads(ss.text)
        assert isinstance(ss_obj['split-tunneling']['subnets'], list)

        # C2S-09: Windows EAP-TLS script includes New-EapConfiguration -Tls & SHA-256 thumbprint
        ps1 = c.get(f"/api/users/{u_tls['id']}/profile?format=windows")
        assert ps1.status_code == 200
        assert 'New-EapConfiguration -Tls -VerifyServerIdentity -UserCertificate' in ps1.text
        assert 'SHA256' in ps1.text

        # S2S-09 & S2S-LIVE-02: MikroTik/FortiGate/Cisco map DH15/SHA384 + PFS + ipsec-policy=in,ipsec
        mt = c.get(f"/api/sites/{site['id']}/config?vendor=mikrotik").text
        assert 'dh-group=modp3072' in mt and 'pfs-group=modp3072' in mt
        assert 'ipsec-policy=in,ipsec' in mt
        fg = c.get(f"/api/sites/{site['id']}/config?vendor=fortigate").text
        assert 'set dhgrp 15' in fg and 'set pfs enable' in fg
        cs = c.get(f"/api/sites/{site['id']}/config?vendor=cisco").text
        assert 'set pfs group15' in cs

        # S2S-10: Metadata-only update (description) does NOT revoke active S2S tunnel!
        revoked = []
        monkeypatch.setattr(vpn, 'revoke', lambda kind, ident, **kw: revoked.append((kind, ident)))
        upd = c.put(f"/api/sites/{site['id']}", json={'description': 'updated note only'})
        assert upd.status_code == 200 and revoked == []
    finally:
        c.delete(f"/api/users/{u_tls['id']}")
        c.delete(f"/api/users/{u_ms['id']}")
        c.delete(f"/api/sites/{site['id']}")


def test_paket_c_backup_encryption_semantic_validation_and_token_default(tmp_path, monkeypatch):
    """BAK-01 / BAK-02 / BAK-04 / D3: Encrypted backup, semantic validation before restore, safe token default."""
    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(tmp_path / 'swanctl'))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(tmp_path / 'ca-key.pem'))
    c = _client()

    # 1. Encrypted export + decrypt roundtrip via API header X-Backup-Passphrase
    enc_resp = c.get('/api/backup/export', headers={**H, 'X-Backup-Passphrase': 'BackupSecret#2026'})
    assert enc_resp.status_code == 200
    enc_body = enc_resp.json()
    assert enc_body['format'] == backup.ENCRYPTED_FORMAT and 'ciphertext_b64' in enc_body
    # Wrong passphrase rejected with 422
    assert c.post('/api/backup/import?dry_run=true', json=enc_body, headers={**H, 'X-Backup-Passphrase': 'WrongPassphrase!'}).status_code == 422
    # Correct passphrase passes semantic dry-run validation
    ok_dry = c.post('/api/backup/import?dry_run=true', json=enc_body, headers={**H, 'X-Backup-Passphrase': 'BackupSecret#2026'})
    assert ok_dry.status_code == 200 and ok_dry.json()['valid'] is True

    # 2. Semantic validation rejects crafted backup with invalid /0 allow policy BEFORE mutating DB (BAK-01/BAK-02)
    plain = c.get('/api/backup/export').json()
    bad = json.loads(json.dumps(plain))
    bad['data']['policies'].append({
        'id': 99999, 'name': 'crafted-zero', 'action': 'allow',
        'source_type': 'cidr', 'source_cidr': '0.0.0.0/0',
        'destination_type': 'cidr', 'destination_cidr': '10.10.7.0/24',
        'protocol': 'all', 'enabled': True,
    })
    assert c.post('/api/backup/import?dry_run=true', json=bad).status_code == 422
    assert c.post('/api/backup/import', json=bad).status_code == 422


def test_paket_c_d_auth_rate_limit_audit_and_fips_mode(tmp_path, monkeypatch):
    """AUD-01 / AUD-02 / API-02 / FIPS-01 / D4 / D5: Rate limiting, enriched audit log, FIPS mode toggle."""
    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(tmp_path / 'swanctl'))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(tmp_path / 'ca-key.pem'))
    monkeypatch.setenv('VPNAAS_AUTH_RATE_LIMIT', '3')
    c = _client()
    anon = TestClient(app_mod.app)

    # 1. Failed auth rate limiter triggers 429 + Retry-After on invalid creds WITHOUT locking out valid admin (X23),
    # and logs auth_rate_limited at most once per window per IP (X24)!
    for _ in range(3):
        assert anon.get('/api/health', headers={'X-API-Key': 'wrong-key'}).status_code == 401
    # Legitimate admin from same IP is NOT locked out!
    assert anon.get('/api/health', headers={'X-API-Key': 'test-key'}).status_code == 200
    # Further invalid attempts STILL hit 429 (valid admin login did NOT clear attacker bucket!)
    for _ in range(5):
        r429 = anon.get('/api/health', headers={'X-API-Key': 'wrong-key'})
        assert r429.status_code == 429 and int(r429.headers['retry-after']) >= 1
    auth.reset_rate_limit()

    logs = c.get('/api/audit').json()
    assert any(l['action'] == 'auth_fail' and l['outcome'] == 'failure' for l in logs)
    rl_rows = [l for l in logs if l['action'] == 'auth_rate_limited' and l['outcome'] == 'blocked']
    assert len(rl_rows) == 1

    # 2. D5=A: VPNAAS_FIPS_MODE=1 enforces strict posture (blocks MSCHAPv2, no_expiration, non-PFS ESP)
    monkeypatch.setenv('VPNAAS_FIPS_MODE', '1')
    monkeypatch.setenv('VPNAAS_CRYPTO_PROFILE', 'fips')
    assert c.post('/api/users', json={'username': 'fips-mschap', 'password': 'ValidPassword-2026!'}).status_code == 422
    assert c.post('/api/pki/certs', json={'name': 'fips-noexp', 'target_type': 'user', 'no_expiration': True}).status_code == 422
    assert c.post('/api/sites', json={'name': 'fips-nopfs', 'subnets': '192.168.190.0/24', 'esp_proposals': 'aes256-sha256'}).status_code == 422
    assert store.default_site_esp_proposals() == 'aes256gcm16-ecp384,aes256-sha384-modp3072'
    fs = c.get('/api/fips-status').json()
    assert fs['app_fips_mode'] is True and fs['crypto_profile'] == 'fips'


def test_paket_b_routing_rollback_on_partial_failure(monkeypatch):
    """RT-01: Partial kernel route apply failure restores previous proto-188 routes cleanly."""
    monkeypatch.setenv('VPNAAS_DRY_RUN', '0')
    calls = []

    def fake_run(args, **kw):
        calls.append(args)
        if '10.200.2.0/24' in args and 'replace' in args:
            raise RuntimeError('simulated netlink error')
        return type('R', (), {'returncode': 0, 'stdout': '[]', 'stderr': ''})()

    monkeypatch.setattr(routing, '_kernel_owned_routes', lambda: [
        {'dst': '10.200.0.0/24', 'gateway': '10.10.7.1', 'metric': 100},
    ])
    monkeypatch.setattr(routing.subprocess, 'run', fake_run)

    try:
        routing.apply_routes([
            {'id': 1, 'name': 'r1', 'destination_cidr': '10.200.1.0/24', 'gateway': '10.10.7.1', 'enabled': True},
            {'id': 2, 'name': 'r2', 'destination_cidr': '10.200.2.0/24', 'gateway': '10.10.7.1', 'enabled': True},
        ])
        assert False, 'expected RuntimeError'
    except RuntimeError:
        pass
    # Rollback restored original 10.200.0.0/24 route!
    assert any('10.200.0.0/24' in cmd and 'replace' in cmd for cmd in calls)


def test_rev9_p0_p1_p2_regressions(tmp_path, monkeypatch):
    """Comprehensive Rev9 regression test covering NEW-01..NEW-07, S2S-LIVE-01, NEW-S-01..06, NEW-P-01..09, NEW-R-06."""
    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(tmp_path / 'swanctl'))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(tmp_path / 'ca-key.pem'))
    c = _client()

    # Initialize CA & server cert for SAN collision and CRL tests
    pki.ensure_ca()
    pki.rotate_server_cert(public_ip='203.0.113.10', extra_sans=['vpn-gw.example.internal'])

    site = site_lts = None
    try:
        # 1. NEW-03 (X21): Audit actor, role, and source_ip are populated (NOT 'system')!
        site = c.post('/api/sites', json={'name': 'rev9-site-a', 'subnets': '192.168.181.0/24'}).json()
        logs = c.get('/api/audit?resource=sites&action=create&limit=5').json()
        assert any(
            l['resource_id'] == site['id'] and l['actor'] == 'root-api-key' and l['role'] == 'admin' and l['source_ip']
            for l in logs
        )

        # 2. S2S-LIVE-01 (X17): Creating, updating, and deleting a local static route NEVER revokes healthy S2S sites!
        revoked_calls = []
        rekeyed_calls = []
        with monkeypatch.context() as mp:
            mp.setattr(vpn, 'revoke', lambda kind, ident, **kw: revoked_calls.append((kind, ident)))
            mp.setattr(vpn, 'rekey_site_child', lambda ident: rekeyed_calls.append(ident))
            rt = c.post('/api/routes', json={
                'name': 'rev9-local-rt', 'destination_cidr': '10.219.0.0/24', 'gateway': '10.10.7.1',
            }).json()
            assert ('sites', site['id']) not in revoked_calls
            assert site['id'] in rekeyed_calls
            c.put(f"/api/routes/{rt['id']}", json={'metric': 150})
            assert ('sites', site['id']) not in revoked_calls
            c.delete(f"/api/routes/{rt['id']}")
            assert ('sites', site['id']) not in revoked_calls

        # 3. NEW-05 (X10) & NEW-07 (X09) & NEW-P-01:
        # - Server SAN collision rejected 422 (not swallowed!)
        assert c.post('/api/pki/certs', json={
            'name': 'bad-srv-san', 'san': 'vpn-gw.example.internal', 'target_type': 'user', 'validity_days': 30,
        }).status_code == 422

        # - Query string passphrase rejected 422; header X-P12-Passphrase accepted 200
        cert = c.post('/api/pki/certs', json={
            'name': 'rev9-tls-cert', 'san': 'rev9-tls@vpnaas.local', 'target_type': 'user', 'validity_days': 90,
        }).json()
        assert c.get(f"/api/pki/certs/{cert['id']}/bundle?format=p12&passphrase=SecretPass123").status_code == 422
        assert c.get(f"/api/pki/certs/{cert['id']}/bundle?format=p12", headers={**H, 'X-P12-Passphrase': 'SecretPass123'}).status_code == 200

        u_tls = c.post('/api/users', json={'username': 'rev9-tls-user', 'auth_method': 'eap-tls', 'cert_id': cert['id']}).json()
        assert c.get(f"/api/users/{u_tls['id']}/profile?format=mobileconfig&p12_passphrase=SecretPass123").status_code == 422
        assert c.get(f"/api/users/{u_tls['id']}/profile?format=mobileconfig", headers={**H, 'X-P12-Passphrase': 'SecretPass123'}).status_code == 200

        # - NEW-R-06: Diagnostics reflects chain input default-deny for gateway host TCP/2026 & allows ICMP
        d_ssh = c.post('/api/diagnostics/check', json={
            'target': '10.10.7.14/32', 'source_user_id': u_tls['id'], 'protocol': 'tcp', 'port': 2026,
        }).json()
        assert d_ssh['policy']['allowed'] is False and 'chain input' in d_ssh['policy']['reason'].lower()
        d_icmp = c.post('/api/diagnostics/check', json={
            'target': '10.10.7.14/32', 'source_user_id': u_tls['id'], 'protocol': 'icmp',
        }).json()
        assert d_icmp['policy']['allowed'] is True

        # - NEW-S-03: Allow policy targeting C2S VIP pool or gateway public IP rejected 422
        assert c.post('/api/policies', json={
            'name': 'rev9-bad-pool', 'action': 'allow',
            'source_type': 'user', 'source_ref': u_tls['id'],
            'destination_type': 'cidr', 'destination_cidr': '172.31.201.0/24', 'protocol': 'all',
        }).status_code == 422
        assert c.post('/api/policies', json={
            'name': 'rev9-bad-pub', 'action': 'allow',
            'source_type': 'user', 'source_ref': u_tls['id'],
            'destination_type': 'cidr', 'destination_cidr': '203.0.113.10/32', 'protocol': 'tcp', 'ports': '2026',
        }).status_code == 422

        # - NEW-05 (X10): Deleting a cert-auth user auto-revokes its bound certificate and updates CRL!
        assert c.delete(f"/api/users/{u_tls['id']}").status_code == 200
        cert_after = c.get(f"/api/pki/certs/{cert['id']}").json()
        assert cert_after['revoked'] is True
        # Subsequent key download returns 410 AND logs outcome='denied'
        assert c.get(f"/api/pki/certs/{cert['id']}/bundle?format=key").status_code == 410
        denied_logs = c.get('/api/audit?resource=certs&action=download_cert&limit=5').json()
        assert any(l['resource_id'] == cert['id'] and l['outcome'] == 'denied' for l in denied_logs)

        # 4. NEW-P-07 & NEW-P-09: Windows NEW CERTIFICATE REQUEST header accepted & CRLNumber survives ca.crl deletion!
        win_csr = _make_csr('win-csr', 'win-csr@vpnaas.local').replace('CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST')
        assert c.post('/api/pki/certs/sign-csr', json={'name': 'rev9-win-csr', 'target_type': 'user', 'csr_pem': win_csr}).status_code == 200
        crl1 = x509.load_pem_x509_crl(pki.crl_path().read_bytes()).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        pki.crl_path().unlink()
        pki.rebuild_crl([], reload=False)
        crl2 = x509.load_pem_x509_crl(pki.crl_path().read_bytes()).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        assert crl2 > crl1

        # 5. NEW-S-05: Site B overlapping Site A's explicit local_ts rejected 422
        site_lts = c.post('/api/sites', json={
            'name': 'rev9-site-lts', 'subnets': '192.168.182.0/24', 'local_ts': '10.99.0.0/16',
        }).json()
        assert c.post('/api/sites', json={
            'name': 'rev9-site-collide', 'subnets': '10.99.5.0/24',
        }).status_code == 422

        # 6. NEW-S-06 & S2S-11: MikroTik omits blanket chain=input; spoke script includes fail-closed drop
        mt = c.get(f"/api/sites/{site['id']}/config?vendor=mikrotik").text
        assert 'chain=input ipsec-policy=in,ipsec' not in mt
        assert 'chain=forward ipsec-policy=in,ipsec' in mt
        import spoke
        sc_txt = spoke.script({
            'id': 9, 'name': 'hub-x',
            'site_a': {'name': 'A', 'id': 'a@x', 'subnets': '10.1.0.0/24', 'psk': 'Abcdef123456', 'nat': True},
            'site_b': {'name': 'B', 'id': 'b@x', 'subnets': '10.2.0.0/24', 'psk': 'Abcdef123456', 'nat': True},
        }, 'a')
        assert 'ip saddr $L ip daddr $R drop' in sc_txt

        # 7. NEW-01 reload_config: adding a new before-discovery user reorders ONLY user-* & c2s-eap-discovery, NEVER site-n-*!
        unloaded = []
        class FakeVici:
            def get_conns(self):
                return {'conns': [b'site-n-2', b'c2s-eap-discovery', b'user-3']}
            def unload_conn(self, req):
                unloaded.append(req['name'].decode() if isinstance(req['name'], bytes) else req['name'])
        with monkeypatch.context() as mp:
            mp.setattr(vpn, 'vici_session', lambda: FakeVici())
            mp.setattr(vpn, 'run', lambda args, **kw: '')
            vpn.reload_config(desired_conns=['site-n-2', 'user-11', 'c2s-eap-discovery', 'user-3'])
        assert 'site-n-2' not in unloaded
        assert 'c2s-eap-discovery' in unloaded and 'user-3' in unloaded

        # 8. NEW-S-01: Revoking an EAP-TLS user whose cert SAN != username terminates BOTH by SAN identity AND --ike user-<id>
        with monkeypatch.context() as mp:
            mp.setenv('VPNAAS_DRY_RUN', '0')
            term_ike_ids = []
            term_cmds = []
            import vici_client
            mp.setattr(vici_client, 'list_sas', lambda: [
                {'uniqueid': '777', 'name': 'user-99', 'remote-eap-id': 'bob-san@vpnaas.local', 'state': 'ESTABLISHED'},
            ])
            mp.setattr(vici_client, 'terminate_ike', lambda **kw: term_ike_ids.append(kw.get('ike_id')))
            mp.setattr(vpn.subprocess, 'run', lambda args, **kw: (term_cmds.append(args), type('R', (), {'returncode': 0, 'stdout': '', 'stderr': ''})())[1])
            mp.setattr(vpn, 'rows', lambda k: [{'id': 55, 'san': 'bob-san@vpnaas.local'}] if k == 'certs' else [])
            vpn.revoke('users', 99, row={'id': 99, 'username': 'bob-user', 'auth_method': 'eap-tls', 'cert_id': 55})
            assert '777' in term_ike_ids
            assert any(cmd[:4] == ['swanctl', '--terminate', '--ike', 'user-99'] for cmd in term_cmds)
    finally:
        if site_lts and 'id' in site_lts:
            c.delete(f"/api/sites/{site_lts['id']}")
        if site and 'id' in site:
            c.delete(f"/api/sites/{site['id']}")


def test_rev91_remaining_audit_gaps(tmp_path, monkeypatch):
    """Covers Rev9.1 gaps: NEW-S-04, NEW-S-02, NEW-S-12, FW-02, RT-03, FIPS-05, NEW-P-08, BAK-04, NEW-R-10, NEW-R-09, DIAG-02/03, AUD-02, API-03, NEW-P-02."""
    import app as app_mod
    import backup
    import pki
    import store
    import vpn
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(tmp_path / 'sw91'))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(tmp_path / 'ca91.pem'))
    monkeypatch.setenv('VPNAAS_LAN_CIDR', '172.16.50.0/24')
    pki.ensure_ca()
    pki.rotate_server_cert(public_ip='198.51.100.10')
    c = _client()
    created = []
    try:
        # 1. NEW-S-04: Cross-namespace case-insensitive identity uniqueness
        s1 = c.post('/api/sites', json={'name': 'r91-site', 'ike_id': 'shared-id@vpnaas', 'subnets': '10.191.1.0/24'}).json()
        created.append(('sites', s1['id']))
        assert c.post('/api/users', json={'username': 'SHARED-ID@vpnaas', 'password': 'StrongPassword91!', 'allowed_cidrs': ['172.16.50.0/24']}).status_code == 422
        assert c.post('/api/pki/certs', json={'name': 'r91-cert-dup', 'san': 'Shared-Id@vpnaas', 'target_type': 'user'}).status_code == 409

        u1 = c.post('/api/users', json={'username': 'r91-user-one', 'password': 'StrongPassword91!', 'allowed_cidrs': ['172.16.50.0/24']}).json()
        created.append(('users', u1['id']))
        assert c.post('/api/sites', json={'name': 'r91-site-col', 'ike_id': 'R91-USER-ONE', 'subnets': '10.191.2.0/24'}).status_code == 422

        # Bound cert SAN == own username is permitted!
        c_own = c.post('/api/pki/certs', json={'name': 'r91-own', 'san': 'r91-own@vpnaas', 'target_type': 'user'}).json()
        u_own = c.post('/api/users', json={'username': 'r91-own@vpnaas', 'auth_method': 'eap-tls', 'cert_id': c_own['id'], 'allowed_cidrs': ['172.16.50.0/24']})
        assert u_own.status_code == 200, u_own.text
        created.append(('users', u_own.json()['id']))

        # 2. NEW-S-02: Readiness reports clean identity_integrity
        rdy = c.get('/api/ready').json()
        assert rdy['checks']['identity_integrity'] == {'ok': True, 'collisions': []}

        # 3. NEW-P-08: CSR public key reuse across active certs rejected (409)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr_pem = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'r91-csr1')]))
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode('utf-8')
        )
        r_csr1 = c.post('/api/pki/certs/sign-csr', json={'name': 'r91-csr1', 'san': 'r91-csr1@vpnaas', 'target_type': 'user', 'csr_pem': csr_pem})
        assert r_csr1.status_code == 200, r_csr1.text
        r_csr2 = c.post('/api/pki/certs/sign-csr', json={'name': 'r91-csr2', 'san': 'r91-csr2@vpnaas', 'target_type': 'user', 'csr_pem': csr_pem})
        assert r_csr2.status_code == 409

        # 4. NEW-S-12: Policy CRUD revokes C2S user whose effective CIDRs changed
        revoked_uids = []
        with monkeypatch.context() as mp:
            mp.setattr(app_mod, '_call_revoke', lambda kind, ident, row=None: revoked_uids.append((kind, ident)))
            pol = c.post('/api/policies', json={
                'name': 'r91-user-allow', 'action': 'allow', 'priority': 50,
                'source_type': 'user', 'source_ref': u1['id'],
                'destination_type': 'cidr', 'destination_cidr': '10.191.99.0/24',
                'protocol': 'tcp', 'ports': '443',
            }).json()
            created.append(('policies', pol['id']))
            assert ('users', u1['id']) in revoked_uids
            revoked_uids.clear()
            c.delete(f"/api/policies/{pol['id']}")
            created.remove(('policies', pol['id']))
            assert ('users', u1['id']) in revoked_uids

        # 5. FW-02: Non-S2S CIDR allow policy inserts public-interface plaintext drop guard before forward policy rules
        p_cidr = c.post('/api/policies', json={
            'name': 'r91-cidr-allow', 'action': 'allow', 'priority': 80,
            'source_type': 'cidr', 'source_cidr': '10.192.1.0/24',
            'destination_type': 'cidr', 'destination_cidr': '10.192.2.0/24',
            'protocol': 'tcp', 'ports': '443',
        }).json()
        created.append(('policies', p_cidr['id']))
        fw = vpn.firewall([], [], store.rows('policies'))
        guard_line = 'iifname "ens3" meta ipsec missing rt ipsec missing drop'
        pol_line = 'ip saddr 10.192.1.0/24 ip daddr 10.192.2.0/24 tcp dport 443 accept'
        assert guard_line in fw and pol_line in fw and fw.index(guard_line) < fw.index(pol_line)

        # 6. RT-03: Hub subnets overlapping gateway VPC LAN rejected (422)
        assert c.post('/api/connections', json={
            'name': 'r91-hub-vpc', 'topology': 'hub',
            'site_a': {'name': 'A', 'subnets': '172.16.50.0/24', 'psk': 'HubSecret91-123456'},
            'site_b': {'name': 'B', 'subnets': '10.193.2.0/24', 'psk': 'HubSecret91-654321'},
        }).status_code == 422

        # 7. FIPS-05 & NEW-P-02: >=16 char PSK under FIPS mode + no_active_legacy_non_pfs check in /api/fips-status
        fs = c.get('/api/fips-status').json()
        assert 'no_active_legacy_non_pfs' in fs['checks']
        with monkeypatch.context() as mp:
            mp.setenv('VPNAAS_FIPS_MODE', '1')
            assert c.post('/api/sites', json={
                'name': 'r91-short-psk', 'subnets': '10.194.1.0/24',
                'psk': '123456789012', 'esp_proposals': 'aes256gcm16-ecp384',
            }).status_code == 422

        # 8. DIAG-02, DIAG-03, AUD-02, API-03
        ro_tok = c.post('/api/tokens', json={'name': 'r91-ro', 'role': 'readonly'}).json()['token']
        ro = TestClient(app_mod.app, headers={'Authorization': f'Bearer {ro_tok}'})
        assert ro.get('/api/logs?source=strongswan&lines=5').status_code == 403
        assert c.get('/api/logs?source=strongswan&lines=5').status_code == 200
        assert c.post('/api/diagnostics/check', json={'target': '10.191.1.5', 'source_user_id': u1['id']}).status_code == 200
        audits = c.get('/api/audit?limit=10').json()
        audit_actions = {a['action'] for a in audits}
        assert 'view_logs' in audit_actions and 'diagnostics_check' in audit_actions
        with monkeypatch.context() as mp:
            mp.setattr(app_mod, 'vpn_status', lambda: (_ for _ in ()).throw(app_mod.HTTPException(503, 'down')))
            ov = c.get('/api/overview')
            assert ov.status_code == 200 and ov.json()['vpn']['available'] is False
        assert c.post('/api/sites', content=b'{}', headers={'X-API-Key': 'test-key', 'Content-Length': str(3 * 1024 * 1024)}).status_code == 413

        # 9. BAK-04, NEW-R-09, NEW-R-10: KDF 600k, cert allowlist, revoked token & cert never revived!
        assert backup._KDF_ITERATIONS >= 600000
        tk_rev = c.post('/api/tokens', json={'name': 'r91-rev-tok', 'role': 'operator'}).json()
        snap_before_revoke = c.get('/api/backup/export').json()
        assert c.delete(f"/api/tokens/{tk_rev['id']}").status_code == 200
        assert c.post(f"/api/pki/certs/{r_csr1.json()['id']}/revoke").status_code == 200
        # Injecting unknown field into certs row is rejected (NEW-R-10)
        bad_cert_bk = json.loads(json.dumps(snap_before_revoke))
        bad_cert_bk['data']['certs'][0]['evil_extra'] = 'x'
        assert c.post('/api/backup/import?dry_run=true', json=bad_cert_bk).status_code == 422
        # Restoring old backup with restore_tokens=True & restore_pki=False keeps BOTH revoked token AND revoked cert revoked!
        imp = c.post('/api/backup/import?restore_pki=false&restore_tokens=true', json=snap_before_revoke)
        assert imp.status_code == 200, imp.text
        rev_tok_client = TestClient(app_mod.app, headers={'Authorization': f"Bearer {tk_rev['token']}"})
        assert rev_tok_client.get('/api/sites').status_code == 401
        cert_after = c.get(f"/api/pki/certs/{r_csr1.json()['id']}").json()
        assert cert_after['revoked'] is True
    finally:
        for kind, ident in reversed(created):
            try:
                c.delete(f'/api/{kind}/{ident}')
            except Exception:
                pass


def test_rev10_qa_v3_fixes(tmp_path, monkeypatch):
    """Covers Rev10 fixes from QA v3: R9-01, R9-02, R9-03, R9-04/NEW9-S-02, NEW9-R-01 (1-NIC), NEW9-R-02, NEW9-R-04, NEW-R-10 (restore_pki=True), NEW9-P-03, NEW9-S-05."""
    import app as app_mod
    import pki
    import store
    import vpn
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(tmp_path / 'sw10'))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(tmp_path / 'ca10.pem'))
    monkeypatch.setenv('VPNAAS_LAN_CIDR', '172.16.50.0/24')
    pki.ensure_ca()
    pki.rotate_server_cert(public_ip='198.51.100.10')
    c = _client()
    created = []
    try:
        # 1. R9-02 / API-08: operator cannot download plaintext private key (format=key/pem -> 403), admin can; operator CAN download crt/p12
        cert = c.post('/api/pki/certs', json={'name': 'r10-keychk', 'san': 'r10-keychk@vpnaas', 'target_type': 'user'}).json()
        op_tok = c.post('/api/tokens', json={'name': 'r10-op', 'role': 'operator'}).json()['token']
        op = TestClient(app_mod.app, headers={'Authorization': f'Bearer {op_tok}'})
        assert op.get(f"/api/pki/certs/{cert['id']}/bundle?format=key").status_code == 403
        assert op.get(f"/api/pki/certs/{cert['id']}/bundle?format=pem").status_code == 403
        assert op.post(f"/api/pki/certs/{cert['id']}/bundle", json={'format': 'key'}).status_code == 403
        assert op.get(f"/api/pki/certs/{cert['id']}/bundle?format=crt").status_code == 200
        assert op.post(f"/api/pki/certs/{cert['id']}/bundle", json={'format': 'p12', 'passphrase': 'StrongP12Pass10!'}).status_code == 200
        assert c.get(f"/api/pki/certs/{cert['id']}/bundle?format=key").status_code == 200

        # 2. R9-03: Trusted admin proxy forwards X-VPNaaS-Actor & X-VPNaaS-Client-IP into audit; non-admin operator cannot spoof!
        s1 = c.post(
            '/api/sites',
            json={'name': 'r10-s1', 'subnets': '10.210.1.0/24', 'allow_vpc': True},
            headers={'X-API-Key': 'test-key', 'X-VPNaaS-Actor': 'ui:xccvme', 'X-VPNaaS-Client-IP': '203.0.113.77'},
        ).json()
        created.append(('sites', s1['id']))
        auds = c.get('/api/audit?resource=sites&limit=5').json()
        top_a = next(a for a in auds if a['resource_id'] == s1['id'])
        assert top_a['actor'] == 'ui:xccvme' and top_a['source_ip'] == '203.0.113.77'

        s2 = op.post(
            '/api/sites',
            json={'name': 'r10-s2', 'subnets': '10.210.2.0/24', 'allow_vpc': True},
            headers={'Authorization': f'Bearer {op_tok}', 'X-VPNaaS-Actor': 'spoofed:admin', 'X-VPNaaS-Client-IP': '1.2.3.4'},
        ).json()
        created.append(('sites', s2['id']))
        auds2 = c.get('/api/audit?resource=sites&limit=5').json()
        top_b = next(a for a in auds2 if a['resource_id'] == s2['id'])
        assert top_b['actor'] == 'r10-op' and top_b['source_ip'] != '1.2.3.4'

        # 3. NEW9-S-02: Route update transitioning local <-> site_id revokes ONLY affected site, rekeys other allow_vpc sites!
        rt = c.post('/api/routes', json={'name': 'r10-rt', 'destination_cidr': '10.210.9.0/24', 'gateway': '172.16.50.1'}).json()
        created.append(('routes', rt['id']))
        revoked_calls, rekey_calls = [], []
        with monkeypatch.context() as mp:
            mp.setattr(app_mod, '_call_revoke', lambda kind, ident, row=None: revoked_calls.append((kind, ident)))
            mp.setattr(vpn, 'rekey_site_child', lambda sid, desired_local_ts=None: rekey_calls.append(sid))
            upd = c.put(f"/api/routes/{rt['id']}", json={'site_id': s1['id'], 'gateway': None})
            assert upd.status_code == 200, upd.text
            assert ('sites', s1['id']) in revoked_calls
            assert ('sites', s2['id']) not in revoked_calls
            assert s2['id'] in rekey_calls

        # 4. NEW9-R-01: On 1-NIC host (VPNAAS_LAN_IF == VPNAAS_PUBLIC_IF), guard uses `meta ipsec missing rt ipsec missing drop` so VPC->S2S (`rt ipsec exists`) is NOT dropped!
        with monkeypatch.context() as mp:
            mp.setenv('VPNAAS_PUBLIC_IF', 'ens3')
            mp.setenv('VPNAAS_LAN_IF', 'ens3')
            p = c.post('/api/policies', json={
                'name': 'r10-1nic-pol', 'action': 'deny', 'priority': 50,
                'source_type': 'cidr', 'source_cidr': '10.210.1.0/24',
                'destination_type': 'cidr', 'destination_cidr': '172.16.50.0/24',
                'protocol': 'tcp', 'ports': '22',
            }).json()
            created.append(('policies', p['id']))
            fw1 = vpn.firewall([], [], store.rows('policies'), sites=store.rows('sites'))
            assert 'iifname "ens3" meta ipsec missing rt ipsec missing drop' in fw1
            assert 'iifname "ens3" meta ipsec missing drop\n' not in fw1

        # 5. NEW9-R-04: Chunked request exceeding 2 MiB rejected with 413 even without Content-Length!
        def _big_chunks():
            chunk = b'a' * (512 * 1024)
            for _ in range(5):
                yield chunk
        r_chunk = c.post('/api/sites', content=_big_chunks(), headers={'X-API-Key': 'test-key', 'Content-Type': 'application/json'})
        assert r_chunk.status_code == 413

        # 6. NEW9-P-03: CSR SPKI reuse rejected (409) EVEN AFTER the original cert is revoked!
        k_csr = rsa.generate_private_key(65537, 2048)
        csr_pem = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'r10-rev-csr')]))
            .sign(k_csr, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode('utf-8')
        )
        c_first = c.post('/api/pki/certs/sign-csr', json={'name': 'r10-csr-a', 'san': 'r10-csr-a@vpnaas', 'target_type': 'user', 'csr_pem': csr_pem}).json()
        assert c.post(f"/api/pki/certs/{c_first['id']}/revoke").status_code == 200
        assert c.post('/api/pki/certs/sign-csr', json={'name': 'r10-csr-b', 'san': 'r10-csr-b@vpnaas', 'target_type': 'user', 'csr_pem': csr_pem}).status_code == 409

        # 7. NEW-R-10: Backup import with restore_pki=True (same CA!) STILL preserves revoked certs & rebuilds CRL!
        c_keep_rev = c.post('/api/pki/certs', json={'name': 'r10-norev', 'san': 'r10-norev@vpnaas', 'target_type': 'user'}).json()
        snap = c.get('/api/backup/export').json()
        assert c.post(f"/api/pki/certs/{c_keep_rev['id']}/revoke").status_code == 200
        imp = c.post('/api/backup/import?restore_pki=true', json=snap)
        assert imp.status_code == 200, imp.text
        c_after = c.get(f"/api/pki/certs/{c_keep_rev['id']}").json()
        assert c_after['revoked'] is True
        crl_obj = x509.load_pem_x509_crl(c.get('/api/pki/crl').text.encode('utf-8'))
        assert crl_obj.get_revoked_certificate_by_serial_number(int(c_keep_rev['serial'], 16)) is not None

        # 8. NEW9-S-05: Failed delete rollback does NOT write revoked serial into ca.crl!
        c_rb = c.post('/api/pki/certs', json={'name': 'r10-rb', 'san': 'r10-rb@vpnaas', 'target_type': 'user'}).json()
        u_rb = c.post('/api/users', json={'username': 'r10-rb-u', 'auth_method': 'pubkey', 'cert_id': c_rb['id'], 'allowed_cidrs': ['172.16.50.0/24']}).json()
        created.append(('users', u_rb['id']))
        with monkeypatch.context() as mp:
            mp.setattr(app_mod, 'apply_configuration', lambda: (_ for _ in ()).throw(app_mod.HTTPException(502, 'apply fail')))
            assert c.delete(f"/api/users/{u_rb['id']}").status_code == 502
        assert c.get(f"/api/pki/certs/{c_rb['id']}").json()['revoked'] is False
        crl_after_rb = x509.load_pem_x509_crl(c.get('/api/pki/crl').text.encode('utf-8'))
        assert crl_after_rb.get_revoked_certificate_by_serial_number(int(c_rb['serial'], 16)) is None
    finally:
        for kind, ident in reversed(created):
            try:
                c.delete(f'/api/{kind}/{ident}')
            except Exception:
                pass
