from test_api import TestClient
import pytest
import vpn
from runtime import user_runtime


@pytest.mark.parametrize('raw', ['', 'garbage', 'list-sa event {', 'list-sas reply {success=no}'])
def test_unavailable_or_malformed_is_unknown(monkeypatch, raw):
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    monkeypatch.setattr(vpn, 'run', lambda *a, **k: raw)
    row = user_runtime([{'id': 1, 'virtual_ip': '172.31.201.2', 'username': 'alice'}])[1]
    assert row['runtime_status'] == 'Unknown'
    assert row['session_count'] is None


def test_backend_failure_is_unknown(monkeypatch):
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    def fail(*a, **k):
        raise TimeoutError()
    monkeypatch.setattr(vpn, 'run', fail)
    assert user_runtime([{'id': 1, 'virtual_ip': '172.31.201.2', 'username': 'alice'}])[1]['runtime_status'] == 'Unknown'


@pytest.mark.parametrize('ike,child,identity,expected', [
    ('ESTABLISHED', 'INSTALLED', 'alice', 'Active'),
    ('ESTABLISHED', 'REKEYING', 'alice', 'Active'),
    ('ESTABLISHED', 'UPDATING', 'alice', 'Active'),
    ('REKEYING', 'INSTALLED', 'alice', 'Active'),
    ('CONNECTING', 'INSTALLED', 'alice', 'Down'),
    ('DELETING', 'INSTALLED', 'alice', 'Down'),
    ('ESTABLISHED', 'INSTALLING', 'alice', 'Down'),
    ('ESTABLISHED', 'DELETING', 'alice', 'Down'),
    ('ESTABLISHED', 'INSTALLED', 'not-alice', 'Down'),
])
def test_both_ike_and_child_required_with_exact_identity(monkeypatch, ike, child, identity, expected):
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    raw = 'list-sa event {user-1 {state=%s remote-eap-id=%s child-sas {c2s-1 {state=%s}}}} list-sas reply {}' % (ike, identity, child)
    monkeypatch.setattr(vpn, 'run', lambda *a, **k: raw)
    # Administrative state must never manufacture or hide observed liveness.
    assert user_runtime([{'id': 1, 'virtual_ip': '172.31.201.2', 'username': 'alice', 'enabled': False}])[1]['runtime_status'] == expected


def test_c2s_established_with_leased_vip_stays_online_when_child_idle(monkeypatch):
    """Windows 10/11 split-tunnel drops idle CHILD_SA after ~300s while keeping ESTABLISHED IKE_SA + leased VIP."""
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    raw = (
        'list-sa event {user-3 {uniqueid=41 state=ESTABLISHED remote-eap-id=Client-01 '
        'remote-host=198.51.100.22 remote-port=4500 established=1800 remote-vips=[172.31.221.1] child-sas {}}} '
        'list-sas reply {}'
    )
    monkeypatch.setattr(vpn, 'run', lambda *a, **k: raw)
    row = user_runtime([{'id': 3, 'virtual_ip': '172.31.221.1', 'username': 'Client-01'}])[3]
    assert row['runtime_status'] == 'Active'
    assert row['online'] is True
    assert row['session_count'] == 1
    assert row['virtual_ips'] == ['172.31.221.1']
    assert row['last_remote_host'] == '198.51.100.22:4500'


def test_c2s_deleting_ike_with_vip_is_down_and_hides_stale_vip(monkeypatch):
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    raw = (
        'list-sa event {user-3 {uniqueid=41 state=DELETING remote-eap-id=Client-01 '
        'remote-host=198.51.100.22 remote-vips=[172.31.221.1] child-sas {}}} '
        'list-sas reply {}'
    )
    monkeypatch.setattr(vpn, 'run', lambda *a, **k: raw)
    row = user_runtime([{'id': 3, 'virtual_ip': '172.31.221.1', 'username': 'Client-01'}])[3]
    assert row['runtime_status'] == 'Down'
    assert row['online'] is False
    assert row['session_count'] == 0
    assert row['virtual_ips'] == []


def test_s2s_rekeying_stays_active_but_empty_child_stays_down(monkeypatch):
    from runtime import site_runtime
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    raw_rekey = (
        'list-sa event {site-n-5 {uniqueid=10 state=REKEYING remote-host=203.0.113.5 '
        'child-sas {site-n-5-net {state=REKEYING bytes-in=100 bytes-out=200}}}} list-sas reply {}'
    )
    monkeypatch.setattr(vpn, 'run', lambda *a, **k: raw_rekey)
    st = site_runtime([{'id': 5, 'name': 's1'}])[5]
    assert st['status'] == 'active' and st['online'] is True

    raw_no_child = (
        'list-sa event {site-n-5 {uniqueid=10 state=ESTABLISHED remote-host=203.0.113.5 child-sas {}}} '
        'list-sas reply {}'
    )
    monkeypatch.setattr(vpn, 'run', lambda *a, **k: raw_no_child)
    st2 = site_runtime([{'id': 5, 'name': 's1'}])[5]
    assert st2['status'] == 'down' and st2['online'] is False


def test_empty_successful_snapshot_is_down(monkeypatch):
    monkeypatch.delenv('VPNAAS_DRY_RUN')
    monkeypatch.setattr(vpn, 'run', lambda *a, **k: 'list-sas reply {}')
    row = user_runtime([{'id': 1, 'virtual_ip': '172.31.201.2', 'username': 'alice'}])[1]
    assert row['runtime_status'] == 'Down'
    assert row['session_count'] == 0
