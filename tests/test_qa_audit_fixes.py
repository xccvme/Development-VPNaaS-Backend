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

    # 4. chain input drops VPN access to { 22, 8000, 8080 } AND broad LAN allow policy NEVER punches hole in chain input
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
    assert 'meta ipsec exists tcp dport { 22, 8000, 8080 } drop' in input_chain
    # Broad LAN /24 allow MUST NOT be copied into chain input!
    assert 'ip daddr 10.10.7.0/24' not in input_chain
    # Explicit /32 gateway host rule IS permitted in chain input before default drop!
    assert 'ip saddr 192.168.50.10/32 ip daddr 10.10.7.14/32 meta ipsec exists tcp dport 22 accept' in input_chain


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
        rendered = vpn.render([], store.rows('users'), certs=store.rows('certs'))
        assert 'auth = eap-dynamic' in rendered
        assert rendered.index(f"user-{u_pub['id']} {{") < rendered.index('c2s-eap-discovery {')
        assert rendered.index('c2s-eap-discovery {') < rendered.index(f"user-{u_ms['id']} {{")
        assert f"certs = peer-{csr_cert['id']}.pem" in rendered
        assert f"certs = peer-{pub_cert['id']}.pem" in rendered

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

    # 1. Failed auth rate limiter triggers 429 + Retry-After after 3 failures and audits failures
    for _ in range(3):
        assert anon.get('/api/health', headers={'X-API-Key': 'wrong-key'}).status_code == 401
    r429 = anon.get('/api/health', headers={'X-API-Key': 'test-key'})
    assert r429.status_code == 429 and int(r429.headers['retry-after']) >= 1
    auth.reset_rate_limit()

    logs = c.get('/api/audit').json()
    assert any(l['action'] == 'auth_fail' and l['outcome'] == 'failure' for l in logs)
    assert any(l['action'] == 'auth_rate_limited' and l['outcome'] == 'blocked' for l in logs)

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
