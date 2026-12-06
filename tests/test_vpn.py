from test_api import TestClient
from app import app

def test_render_real_config_and_fixed_ip_firewall():
 from vpn import render,firewall
 users=[dict(id=7,virtual_ip='172.31.201.8',username='alice',password='test-password',enabled=True,allowed_cidrs=['10.10.7.0/24'])]
 text=render([],users)
 assert 'eap-mschapv2' in text
 assert 'eap_id = alice' in text
 assert 'addrs = 172.31.201.8' in text
 assert 'local_ts = 10.10.7.0/24' in text
 rules=firewall([],users,[])
 assert 'ip saddr 172.31.201.8 ip daddr 10.10.7.0/24' in rules
 assert 'snat to 10.10.7.14' in rules
 assert 'policy drop' in rules
 assert 'flush ruleset' not in rules

def test_monitoring_and_profile():
 c=TestClient(app,headers={'X-API-Key':'test-key'})
 for path in ['overview','status','audit']:
  assert c.get('/api/'+path).status_code==200
 r=c.post('/api/users',json={'username':'profile-test','password':'safe-password'}).json()
 p=c.get('/api/users/'+str(r['id'])+'/profile')
 assert p.status_code==200 and 'password' not in p.json()
 assert 'no-store' in p.headers['cache-control']
 p_vault=c.get('/api/users/'+str(r['id'])+'/profile?include_password=true')
 assert p_vault.status_code==200 and p_vault.json()['password']=='safe-password'
 c.delete('/api/users/'+str(r['id']))
