"""Comprehensive tests for full VPNaaS backup/export and atomic import/restore."""
import json
import os
from pathlib import Path
import pytest

from test_api import TestClient
from app import app
import backup
import pki
import store


def _setup_pki(tmp_path, monkeypatch):
    sw = tmp_path / 'swanctl'
    ca_key = tmp_path / 'ca-key.pem'
    monkeypatch.setenv('VPNAAS_SWANCTL_DIR', str(sw))
    monkeypatch.setenv('VPNAAS_CA_KEY', str(ca_key))
    pki.ensure_ca()
    pki.rotate_server_cert(public_ip='198.51.100.10')
    return sw, ca_key


def _wipe_db():
    with store.lock:
        store.db.execute('DELETE FROM objects')
        store.db.execute('DELETE FROM telemetry')
        store.db.execute('DELETE FROM tokens')
        store.db.commit()


def test_full_backup_export_clean_wipe_and_import_roundtrip(tmp_path, monkeypatch):
    """Export all 6 resource types + PKI + pool + tokens + telemetry, wipe everything, import, verify."""
    _wipe_db()
    sw, ca_key = _setup_pki(tmp_path, monkeypatch)
    env_file = tmp_path / 'backend.env'
    env_file.write_text('VPNAAS_PUBLIC_IP=198.51.100.10\nVPNAAS_POOL_CIDR=172.31.221.0/24\n', encoding='utf-8')
    api_key_file = tmp_path / 'api.key'
    api_key_file.write_text('original-master-key-123456\n', encoding='utf-8')
    monkeypatch.setenv('VPNAAS_PUBLIC_IP', '198.51.100.10')
    monkeypatch.setenv('VPNAAS_POOL_CIDR', '172.31.221.0/24')
    monkeypatch.setenv('VPNAAS_ENV_FILE', str(env_file))
    monkeypatch.setenv('VPNAAS_API_KEY_FILE', str(api_key_file))

    client = TestClient(app, headers={'X-API-Key': 'test-key'})

    # 1. PKI leaf certs (active + revoked to generate CRL)
    c_site = client.post('/api/pki/certs', json={'name': 'bk-site-cert', 'san': 'bk-site@vpnaas', 'target_type': 'site'}).json()
    c_rev = client.post('/api/pki/certs', json={'name': 'bk-revoked-cert', 'san': 'rev@vpnaas', 'target_type': 'user'}).json()
    assert client.post(f"/api/pki/certs/{c_rev['id']}/revoke").status_code == 200
    assert pki.crl_path().exists()

    # 2. Multi-Site S2S (PSK + PKI + peering)
    s1 = client.post('/api/sites', json={
        'name': 'bk-site-a', 'subnets': '10.61.0.0/24', 'auth_method': 'psk', 'psk': 'BackupPSK-123456', 'allow_vpc': True,
    }).json()
    s2 = client.post('/api/sites', json={
        'name': 'bk-site-b', 'subnets': '10.62.0.0/24', 'auth_method': 'pubkey', 'cert_id': c_site['id'], 'peer_sites': [s1['id']],
    }).json()

    # 3. C2S Group
    grp = client.post('/api/groups', json={
        'name': 'bk-ops', 'allowed_cidrs': ['10.10.7.0/24'], 'allowed_sites': [s1['id'], s2['id']],
    }).json()

    # 4. C2S Account (with group, VIP lease in 172.31.221.0/24, password)
    usr = client.post('/api/users', json={
        'username': 'bk-client', 'password': 'ClientPass-1234', 'groups': [grp['id']], 'max_sessions': 2,
    }).json()
    assert usr['virtual_ip'].startswith('172.31.221.')

    # 5. Static Routing (local + site-attached)
    r1 = client.post('/api/routes', json={
        'name': 'bk-local-rt', 'destination_cidr': '10.63.0.0/24', 'gateway': '10.10.7.1', 'metric': 50,
    }).json()
    r2 = client.post('/api/routes', json={
        'name': 'bk-site-rt', 'destination_cidr': '10.64.0.0/24', 'site_id': s1['id'],
    }).json()

    # 6. Firewall Rules (ALLOW + DENY)
    pol = client.post('/api/policies', json={
        'name': 'bk-deny-ssh', 'action': 'deny', 'priority': 20,
        'source_type': 'group', 'source_ref': grp['id'],
        'destination_type': 'site', 'destination_ref': s2['id'],
        'protocol': 'tcp', 'ports': '22',
    }).json()

    # 7. Scoped API token + telemetry
    tok = client.post('/api/tokens', json={'name': 'bk-portal', 'role': 'operator'}).json()
    store.record_telemetry_batch('users', [(usr['id'], '203.0.113.55:4500')])
    store.record_telemetry_batch('sites', [(s1['id'], '203.0.113.99:4500')])

    orig_ca_pem = pki.ca_cert_path().read_text(encoding='utf-8')
    orig_srv_pem = pki.server_cert_path().read_text(encoding='utf-8')
    orig_crl_pem = pki.crl_path().read_text(encoding='utf-8')

    # Export via CLI to .json.gz
    gz_file = tmp_path / 'vpnaas-backup.json.gz'
    assert backup.main(['export', str(gz_file)]) == 0
    assert gz_file.exists()

    # Inspect without error
    assert backup.main(['inspect', str(gz_file)]) == 0
    summary = backup.summary_of_bundle(backup.read_bundle_file(gz_file))
    assert summary['counts'] == {
        'certs': 2, 'sites': 2, 'connections': 0, 'groups': 1, 'routes': 2, 'users': 1, 'policies': 1,
    }
    assert summary['gateway']['pool_cidr'] == '172.31.221.0/24'
    assert summary['has_api_key'] is True
    assert set(summary['pki_files_present']) == {'ca_cert_pem', 'ca_key_pem', 'server_cert_pem', 'server_key_pem', 'crl_pem'}

    # Simulate COMPLETE CLEAN REINSTALL: wipe DB, replace PKI with brand-new CA, switch to a NEW random VIP pool & NEW api.key!
    _wipe_db()
    for p in (pki.ca_cert_path(), pki.ca_key_path(), pki.server_cert_path(), pki.server_key_path(), pki.crl_path()):
        if p.exists():
            p.unlink()
    pki.ensure_ca()
    pki.rotate_server_cert(public_ip='198.51.100.10')
    assert pki.ca_cert_path().read_text(encoding='utf-8') != orig_ca_pem
    env_file.write_text('VPNAAS_PUBLIC_IP=198.51.100.10\nVPNAAS_POOL_CIDR=172.31.244.0/24\n', encoding='utf-8')
    api_key_file.write_text('fresh-reinstall-key-999999\n', encoding='utf-8')
    monkeypatch.setenv('VPNAAS_POOL_CIDR', '172.31.244.0/24')

    # Dry-run import must not write anything
    assert backup.main(['import', '--dry-run', str(gz_file)]) == 0
    assert client.get('/api/sites').json() == []

    # Real CLI import restores DB, PKI, VIP pool, api.key, tokens, telemetry!
    assert backup.main(['import', '--no-restart', str(gz_file)]) == 0

    assert os.environ['VPNAAS_POOL_CIDR'] == '172.31.221.0/24'
    assert 'VPNAAS_POOL_CIDR=172.31.221.0/24' in env_file.read_text(encoding='utf-8')
    assert api_key_file.read_text(encoding='utf-8').strip() == 'original-master-key-123456'
    assert pki.ca_cert_path().read_text(encoding='utf-8') == orig_ca_pem
    assert pki.server_cert_path().read_text(encoding='utf-8') == orig_srv_pem
    assert pki.crl_path().read_text(encoding='utf-8') == orig_crl_pem

    # Verify all restored resources kept exact IDs, secrets, and references
    sites_after = client.get('/api/sites').json()
    assert [x['id'] for x in sites_after] == [s1['id'], s2['id']]
    assert sites_after[1]['cert_id'] == c_site['id'] and sites_after[1]['peer_sites'] == [s1['id']]
    assert sites_after[0]['last_remote_host'] == '203.0.113.99:4500'

    users_after = client.get('/api/users').json()
    assert len(users_after) == 1 and users_after[0]['id'] == usr['id']
    assert users_after[0]['virtual_ip'] == usr['virtual_ip']
    assert users_after[0]['groups'] == [grp['id']]
    assert users_after[0]['last_remote_host'] == '203.0.113.55:4500'
    # Password preserved in DB for strongSwan rendering
    raw_u = store.get('users', usr['id'])
    assert raw_u['password'] == 'ClientPass-1234'

    assert [x['id'] for x in client.get('/api/groups').json()] == [grp['id']]
    assert [x['id'] for x in client.get('/api/routes').json()] == [r1['id'], r2['id']]
    assert [x['id'] for x in client.get('/api/policies').json()] == [pol['id']]
    assert len(client.get('/api/pki/certs').json()) == 2
    # Restored operator token still authenticates!
    op_client = TestClient(app, headers={'Authorization': f"Bearer {tok['token']}"})
    assert op_client.get('/api/sites').status_code == 200

    # Creating a brand-new resource after import gets a fresh higher ID without collision
    s3 = client.post('/api/sites', json={'name': 'bk-site-c', 'subnets': '10.65.0.0/24'}).json()
    assert s3['id'] > max(s1['id'], s2['id'], grp['id'], usr['id'], r1['id'], r2['id'], pol['id'])

    _wipe_db()


def test_backup_admin_api_rbac_and_roundtrip(tmp_path, monkeypatch):
    _wipe_db()
    _setup_pki(tmp_path, monkeypatch)
    monkeypatch.setenv('VPNAAS_POOL_CIDR', '172.31.201.0/24')
    admin = TestClient(app, headers={'X-API-Key': 'test-key'})

    # Gateway advertises capability
    gw = admin.get('/api/gateway').json()
    assert gw['capabilities']['backup_export_import'] is True

    # Operator & readonly tokens must be forbidden (403)
    op_tok = admin.post('/api/tokens', json={'name': 'bk-op-only', 'role': 'operator'}).json()['token']
    ro_tok = admin.post('/api/tokens', json={'name': 'bk-ro-only', 'role': 'readonly'}).json()['token']
    for tok in (op_tok, ro_tok):
        c = TestClient(app, headers={'Authorization': f'Bearer {tok}'})
        assert c.get('/api/backup/export').status_code == 403
        assert c.post('/api/backup/import', json={}).status_code == 403

    s1 = admin.post('/api/sites', json={'name': 'api-bk-site', 'subnets': '10.71.0.0/24'}).json()
    res = admin.get('/api/backup/export')
    assert res.status_code == 200
    assert res.headers.get('cache-control') == 'no-store'
    bundle = res.json()
    assert bundle['format'] == 'vpnaas-backup/v1'
    assert 'api_key' not in bundle  # HTTP API never leaks master api.key
    assert bundle['counts']['sites'] == 1

    # Dry-run import via API
    dry = admin.post('/api/backup/import?dry_run=true', json=bundle)
    assert dry.status_code == 200 and dry.json()['valid'] is True

    # Delete site, then import via API to restore it
    assert admin.delete(f"/api/sites/{s1['id']}").status_code == 200
    assert admin.get('/api/sites').json() == []
    imp = admin.post('/api/backup/import', json=bundle)
    assert imp.status_code == 200
    assert imp.json()['imported'] is True and imp.json()['counts']['sites'] == 1
    assert admin.get('/api/sites').json()[0]['name'] == 'api-bk-site'

    _wipe_db()


def test_backup_validation_and_atomic_rollback(tmp_path, monkeypatch):
    _wipe_db()
    _setup_pki(tmp_path, monkeypatch)
    env_file = tmp_path / 'backend.env'
    env_file.write_text('VPNAAS_POOL_CIDR=172.31.201.0/24\n', encoding='utf-8')
    monkeypatch.setenv('VPNAAS_POOL_CIDR', '172.31.201.0/24')
    monkeypatch.setenv('VPNAAS_ENV_FILE', str(env_file))

    admin = TestClient(app, headers={'X-API-Key': 'test-key'})
    admin.post('/api/sites', json={'name': 'keep-me', 'subnets': '10.81.0.0/24'})
    good = admin.get('/api/backup/export').json()

    # 1. Invalid format rejected
    assert admin.post('/api/backup/import', json={'format': 'wrong'}).status_code == 422

    # 2. Mismatched CA cert & key rejected without altering existing CA
    bad_pki = json.loads(json.dumps(good))
    bad_pki['pki_files']['ca_key_pem'] = bad_pki['pki_files']['server_key_pem']
    assert admin.post('/api/backup/import', json=bad_pki).status_code == 422

    # 3. VIP outside declared pool rejected
    bad_vip = json.loads(json.dumps(good))
    bad_vip['data']['users'] = [{'id': 99, 'username': 'u1', 'virtual_ip': '172.31.250.5'}]
    assert admin.post('/api/backup/import', json=bad_vip).status_code == 422

    # 4. Simulated apply failure rolls back DB, PKI, and env file cleanly!
    import vpn
    orig_ca = pki.ca_cert_path().read_bytes()
    mutated = json.loads(json.dumps(good))
    mutated['gateway']['pool_cidr'] = '172.31.233.0/24'
    mutated['data']['sites'] = []
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    monkeypatch.setattr(pki, 'reload_creds', lambda: None)
    monkeypatch.setattr(vpn, 'apply', lambda: (_ for _ in ()).throw(RuntimeError('simulated apply failure')))

    with pytest.raises(RuntimeError, match='simulated apply failure'):
        backup.import_bundle(mutated, apply_vpn=True)

    # Everything restored to pre-import state!
    monkeypatch.setenv('VPNAAS_DRY_RUN', '1')
    assert os.environ['VPNAAS_POOL_CIDR'] == '172.31.201.0/24'
    assert 'VPNAAS_POOL_CIDR=172.31.201.0/24' in env_file.read_text(encoding='utf-8')
    assert pki.ca_cert_path().read_bytes() == orig_ca
    assert [s['name'] for s in admin.get('/api/sites').json()] == ['keep-me']

    _wipe_db()
