"""Multi-vendor IPsec/IKEv2 S2S configuration generators.

Supports Linux strongSwan (swanctl 5.8+/6.x up to 6.1.0, legacy ipsec.conf 5.5+,
and Debian/Ubuntu setup script), structured Profile JSON for manual/cross-platform
configuration, Generic text sheet, MikroTik RouterOS v7, FortiGate FortiOS, and
Cisco IOS-XE for Multi-Site S2S (`/api/sites`) and VPN Hub (`/api/connections`).
"""
import ipaddress
import json
import re
from store import ts_split

VENDORS = ('swanctl', 'ipsec_conf', 'json', 'generic', 'script', 'mikrotik', 'fortigate', 'cisco')
MSS = 1300


def _clean_label(value, fallback='site'):
    return re.sub(r'[^A-Za-z0-9_.-]+', '-', str(value)).strip('-') or str(fallback)


def _slug_id(value, fallback='site'):
    return re.sub(r'[^A-Za-z0-9_-]+', '_', str(value)).strip('_') or str(fallback)


def _net_mask(cidr_str):
    net = ipaddress.IPv4Network(cidr_str)
    return str(net.network_address), str(net.netmask), str(net.hostmask)


def _probe_pair(cidr_str):
    """Return 'cidr|probe1|probe2' with unicast host probes so spoke NAT avoids network/loopback addresses."""
    net = ipaddress.IPv4Network(cidr_str)
    if net.prefixlen <= 30:
        p1 = str(net.network_address + 1)
        p2 = str(net.network_address + 2) if net.num_addresses > 3 else str(net.broadcast_address - 1)
    elif net.prefixlen == 31:
        p1, p2 = str(net.network_address), str(net.broadcast_address)
    else:
        p1 = p2 = str(net.network_address)
    return f'{net}|{p1}|{p2}'


def _hub_ip():
    from vpn import public_ip
    return public_ip()


def filename(label, vendor):
    clean = _clean_label(label)
    ext = {
        'swanctl': '.conf',
        'ipsec_conf': '.conf',
        'json': '.json',
        'generic': '.conf',
        'script': '.sh',
        'mikrotik': '.rsc',
        'fortigate': '.conf',
        'cisco': '.cfg',
    }[vendor]
    prefix = {
        'swanctl': 'strongSwan-',
        'ipsec_conf': 'strongSwan-Legacy-',
        'json': 'VPNaaS-Site-',
        'generic': 'Enterprise-Config-',
        'script': 'Setup-',
        'mikrotik': 'MikroTik-',
        'fortigate': 'FortiGate-',
        'cisco': 'Cisco-IOSXE-',
    }[vendor]
    return f'{prefix}{clean}{ext}'


def _esp_has_pfs(esp_proposals):
    first = str(esp_proposals or '').split(',')[0].strip().lower()
    return any(tok in first for tok in ('modp', 'ecp'))


def render_generic(site_label, local_id, local_subnets, remote_subnets,
                   auth_method='psk', psk='', nat=True, encap=True, dpd_delay=30,
                   ike_proposals='aes256-sha256-modp2048,aes128-sha256-modp2048',
                   esp_proposals='aes256-sha256,aes128-sha256', cert_row=None,
                   ike_lifetime=86400, esp_lifetime=86400, start_action='none'):
    """Universal Enterprise IPsec/IKEv2 parameter sheet (.conf) for any switch, router, or firewall."""
    hub = _hub_ip()
    locals_ = ts_split(local_subnets)
    remotes_ = ts_split(remote_subnets)
    lines = [
        f'# ==========================================================================',
        f'# VPNaaS Enterprise Site-to-Site IPsec/IKEv2 Configuration Guide',
        f'# Site: {site_label}',
        f'# Cocok untuk: MikroTik, Switch L3/VPN, FortiGate, Cisco, pfSense/OPNsense,',
        f'#              Palo Alto, Juniper SRX, Huawei USG, Sophos, atau perangkat IKEv2 lain.',
        f'# RAHASIA: Simpan file ini secara aman (berisi parameter & kredensial tunnel).',
        f'# ==========================================================================',
        '',
        '[GATEWAY_HUB]',
        f'remote_gateway_ip  = {hub}',
        f'remote_ike_id      = {hub}',
        f'protocol           = IPsec/IKEv2 (NIST-approved crypto presets)',
        f'udp_ports          = 500, 4500 (NAT-Traversal)',
        f'force_udp_encap    = {"yes (UDP 4500)" if encap else "auto"}',
        '',
        '[LOCAL_SITE]',
        f'site_name          = {site_label}',
        f'local_ike_id       = {local_id}',
        f'auth_method        = {"X.509 Certificate (pubkey)" if auth_method == "pubkey" else "Pre-Shared Key (PSK)"}',
    ]
    if auth_method == 'pubkey':
        c_name = (cert_row or {}).get('name', site_label)
        c_san = (cert_row or {}).get('san', local_id)
        c_serial = (cert_row or {}).get('serial', '-')
        lines += [
            f'certificate_name   = {c_name}',
            f'certificate_san    = {c_san}',
            f'certificate_serial = {c_serial}',
            'certificate_files  = Unduh Root CA (vpnaas-ca.crt) + Site Cert (.crt/.key atau .p12) dari menu Configure/PKI',
        ]
    else:
        lines += [
            f'pre_shared_key     = {psk}',
        ]
    lines += [
        '',
        '[PHASE1_IKEV2]',
        'ike_version        = 2',
        f'ike_proposals      = {ike_proposals}',
        'encryption         = AES-256-CBC (atau AES-128-CBC sesuai proposal)',
        'integrity_prf      = SHA2-256 (atau SHA2-384 sesuai proposal)',
        'dh_group           = Group 14 / modp2048 (atau modp3072 / ecp384 sesuai proposal)',
        f'keylife            = {ike_lifetime}s',
        f'dpd_delay          = {dpd_delay}s',
        'dpd_action         = restart',
        f'hub_start_action   = {start_action}',
        '',
        '[PHASE2_IPSEC_ESP]',
        'mode               = tunnel',
        f'esp_proposals      = {esp_proposals}',
        f'pfs                = {"enabled (sesuai esp_proposals)" if _esp_has_pfs(esp_proposals) else "none (No PFS)"}',
        f'keylife            = {esp_lifetime}s',
        f'tcp_mss_clamp      = {MSS}',
        '',
        '[TRAFFIC_SELECTORS]',
        f'local_subnets      = {", ".join(locals_)}',
        f'remote_subnets     = {", ".join(remotes_)}',
        '',
        '[NAT_AND_ROUTING_CHECKLIST]',
        '1. Aktifkan IP Forwarding di router/switch/gateway site ini.',
        '2. Outbound NAT Bypass (WAJIB): kecualikan trafik Local -> Remote dari SRC-NAT/Masquerade internet:',
    ]
    for l_sub in locals_:
        for r_sub in remotes_:
            lines.append(f'   bypass_nat = {l_sub} -> {r_sub}')
    lines += [
        f'3. Inbound NAT/Masquerade ke LAN site: {"DIREKOMENDASIKAN AKTIF" if nat else "NONAKTIF (butuh static route balik di router LAN)"}',
        '   Jika aktif, masquerade trafik masuk (Remote -> Local) pada interface LAN agar host di belakang site',
        '   langsung bisa diakses VPC/Peer Site/C2S tanpa menambah route balik di setiap perangkat LAN.',
        f'4. Clamp TCP MSS ke {MSS} untuk trafik yang melewati tunnel agar paket tidak terfragmentasi.',
        '5. Jika site baru (Site-B..N) atau C2S ditambahkan ke peer site ini, tambahkan subnet remote baru ke router ini.',
        '',
    ]
    return '\n'.join(lines)


def render_swanctl(conn_name, child_name, site_label, local_id, local_subnets, remote_subnets,
                   auth_method='psk', psk='', encap=True, dpd_delay=30, ike_proposals='aes256-sha256-modp2048',
                   esp_proposals='aes256-sha256', dynamic_ts=False, ike_lifetime=86400, esp_lifetime=86400):
    hub = _hub_ip()
    encap_line = '    encap = yes\n' if encap else ''
    ts_remote = '0.0.0.0/0' if dynamic_ts else remote_subnets
    ts_note = (
        f'# Mode Zero-Touch IKEv2 Narrowing: Hub menyempitkan otomatis hanya ke subnet yang diizinkan (saat ini: {remote_subnets})'
        if dynamic_ts else
        f'# Subnet remote (via VPNaaS Hub): {remote_subnets}'
    )
    if auth_method == 'pubkey':
        local_block = f'''    local {{
      auth = pubkey
      certs = {conn_name}.pem
      id = {local_id}
    }}'''
        remote_block = f'''    remote {{
      auth = pubkey
      id = {hub}
      cacerts = ca.pem
    }}'''
        secret_block = (
            f'# Autentikasi X.509 (PKI): simpan file dari menu Download/PKI ke perangkat Linux:\n'
            f'#   Root CA    -> /etc/swanctl/x509ca/ca.pem\n'
            f'#   Site Cert  -> /etc/swanctl/x509/{conn_name}.pem\n'
            f'#   Site Key   -> /etc/swanctl/private/{conn_name}.key (chmod 600)\n'
        )
    else:
        local_block = f'''    local {{
      auth = psk
      id = {local_id}
    }}'''
        remote_block = f'''    remote {{
      auth = psk
      id = {hub}
    }}'''
        secret_block = f'''secrets {{
  ike-{conn_name} {{
    id-1 = {local_id}
    id-2 = {hub}
    secret = "{psk}"
  }}
}}
'''
    return f'''# ==========================================================================
# VPNaaS Site-to-Site IPsec/IKEv2 Configuration
# Vendor:   strongSwan (Linux — Debian / Ubuntu / RHEL)
# Software: strongSwan 5.8+ / 6.x (swanctl / VICI, compatible up to 6.1.0)
# IKE:      IKEv2 (NIST-approved IKEv2/IPsec presets)
# Site:     "{site_label}"
# Install:  Simpan ke /etc/swanctl/conf.d/{conn_name}.conf (chmod 600)
#           Lalu jalankan: sudo swanctl --load-all
# ==========================================================================
# Subnet lokal (site ini): {local_subnets}
{ts_note}
connections {{
  {conn_name} {{
    version = 2
    remote_addrs = {hub}
    proposals = {ike_proposals}
    rekey_time = {ike_lifetime}s
    dpd_delay = {dpd_delay}s
    keyingtries = 0
{encap_line}{local_block}
{remote_block}
    children {{
      {child_name} {{
        local_ts = {local_subnets}
        remote_ts = {ts_remote}
        esp_proposals = {esp_proposals}
        rekey_time = {esp_lifetime}s
        start_action = start
        dpd_action = restart
        close_action = start
      }}
    }}
  }}
}}

{secret_block}'''


def render_ipsec_conf(conn_name, site_label, local_id, local_subnets, remote_subnets,
                      auth_method='psk', psk='', encap=True, dpd_delay=30,
                      ike_proposals='aes256-sha256-modp2048,aes128-sha256-modp2048',
                      esp_proposals='aes256-sha256,aes128-sha256', dynamic_ts=False,
                      ike_lifetime=86400, esp_lifetime=86400):
    """Legacy strongSwan 5.5.1–5.7.x starter configuration (/etc/ipsec.conf + /etc/ipsec.secrets)."""
    hub = _hub_ip()
    ts_remote = '0.0.0.0/0' if dynamic_ts else remote_subnets
    forceencaps = 'yes' if encap else 'no'
    if auth_method == 'pubkey':
        auth_lines = (
            f'  leftauth=pubkey\n'
            f'  leftcert={conn_name}.pem\n'
            f'  rightauth=pubkey\n'
        )
        secrets_block = (
            f'# Simpan Root CA ke /etc/ipsec.d/cacerts/ca.pem, Site Cert ke /etc/ipsec.d/certs/{conn_name}.pem,\n'
            f'# dan Site Private Key ke /etc/ipsec.d/private/{conn_name}.key (chmod 600).\n'
            f': RSA {conn_name}.key\n'
        )
    else:
        auth_lines = (
            f'  leftauth=psk\n'
            f'  rightauth=psk\n'
        )
        secrets_block = f'{local_id} {hub} : PSK "{psk}"\n'
    return f'''# ==========================================================================
# VPNaaS Site-to-Site IPsec/IKEv2 Configuration (Legacy Format)
# Vendor:   strongSwan (Linux — Ubuntu / Debian / CentOS)
# Software: strongSwan 5.5.1+ (legacy ipsec.conf / starter)
# IKE:      IKEv2 (NIST-approved IKEv2/IPsec presets)
# Site:     "{site_label}"
# ==========================================================================

# --- 1) Tambahkan ke /etc/ipsec.conf ---
conn {conn_name}
  keyexchange=ikev2
  type=tunnel
  auto=start
  left=%defaultroute
  leftid={local_id}
  leftsubnet={local_subnets}
  right={hub}
  rightid={hub}
  rightsubnet={ts_remote}
{auth_lines}  ike={ike_proposals}!
  esp={esp_proposals}!
  forceencaps={forceencaps}
  dpdaction=restart
  dpddelay={dpd_delay}s
  keyingtries=%forever
  ikelifetime={ike_lifetime}s
  lifetime={esp_lifetime}s

# --- 2) Tambahkan ke /etc/ipsec.secrets (chmod 600) ---
{secrets_block}
# --- 3) Terapkan ---
# sudo ipsec restart && sudo ipsec statusall
'''


def render_json_profile(site, local_id, local_subnets, remote_subnets,
                        dynamic_ts=True, cert_row=None, ca_pem=''):
    """Structured S2S Configuration Profile JSON for manual/cross-platform setup."""
    hub = _hub_ip()
    locals_ = ts_split(local_subnets)
    remotes_ = ts_split(remote_subnets)
    auth = site.get('auth_method', 'psk')
    ike_p = [x.strip() for x in str(site.get('ike_proposals', 'aes256-sha256-modp2048,aes128-sha256-modp2048')).split(',') if x.strip()]
    esp_p = [x.strip() for x in str(site.get('esp_proposals', 'aes256-sha256,aes128-sha256')).split(',') if x.strip()]

    auth_block = {'method': auth}
    if auth == 'pubkey':
        auth_block.update({
            'certificate_id': site.get('cert_id'),
            'certificate_name': (cert_row or {}).get('name', site['name']),
            'certificate_san': (cert_row or {}).get('san', local_id),
            'certificate_serial': (cert_row or {}).get('serial', ''),
            'site_certificate': (cert_row or {}).get('cert_pem', ''),
        })
    else:
        auth_block['psk'] = site.get('psk', '')
    if ca_pem:
        auth_block['ca_certificate'] = ca_pem

    doc = {
        'schema': 'vpnaas-s2s-profile/v1',
        'site_id': site.get('id'),
        'site_name': site['name'],
        'protocol': 'IPsec/IKEv2',
        'ike_version': 'ikev2',
        'nist_approved_presets': True,
        'gateway': {
            'remote_address': hub,
            'remote_id': hub,
            'udp_ports': [500, 4500],
            'force_udp_encap': bool(site.get('encap', True)),
            'start_action': site.get('start_action', 'none'),
        },
        'local': {
            'ike_id': local_id,
            'address': site.get('address', '%any'),
            'subnets': locals_,
            'nat_masquerade': bool(site.get('nat', True)),
        },
        'remote': {
            'subnets': remotes_,
            'local_ts_override': bool(site.get('local_ts')),
            'zero_touch_narrowing': bool(dynamic_ts),
        },
        'auth': auth_block,
        'phase1_ikev2': {
            'ike_version': 2,
            'proposals': ike_p,
            'keylife_sec': int(site.get('ike_lifetime', 86400)),
            'dpd_delay_sec': int(site.get('dpd_delay', 30)),
            'dpd_action': 'restart',
        },
        'phase2_esp': {
            'mode': 'tunnel',
            'proposals': esp_p,
            'pfs': 'enabled' if _esp_has_pfs(','.join(esp_p)) else 'none',
            'keylife_sec': int(site.get('esp_lifetime', 86400)),
            'tcp_mss_clamp': MSS,
        },
        'nat_bypass_rules': [
            {'source': l_sub, 'destination': r_sub}
            for l_sub in locals_ for r_sub in remotes_
        ],
        'recommended_strongswan': {
            'vendor': 'strongSwan',
            'platform': 'Linux',
            'software': 'strongSwan 5.8+ / 6.x (compatible up to 6.1.0)',
            'ike_version': 'ikev2',
            'config_format': 'swanctl',
        },
    }
    return json.dumps(doc, indent=2) + '\n'


def render_script(site_id, conn_name, child_name, site_label, local_id, local_subnets, remote_subnets,
                  auth_method='psk', psk='', nat=True, encap=True, dpd_delay=30,
                  ike_proposals='aes256-sha256-modp2048', esp_proposals='aes256-sha256', dynamic_ts=False,
                  ike_lifetime=86400, esp_lifetime=86400):
    hub = _hub_ip()
    table = f'vpnaas_site_{site_id}'
    unit = f'vpnaas-site-{site_id}'
    local_list = ts_split(local_subnets)
    local = ' '.join(local_list)
    local_probes = ' '.join(_probe_pair(x) for x in local_list)
    remote = ' '.join(ts_split(remote_subnets))
    conf = render_swanctl(
        conn_name, child_name, site_label, local_id, local_subnets, remote_subnets,
        auth_method=auth_method, psk=psk, encap=encap, dpd_delay=dpd_delay,
        ike_proposals=ike_proposals, esp_proposals=esp_proposals, dynamic_ts=dynamic_ts,
        ike_lifetime=ike_lifetime, esp_lifetime=esp_lifetime,
    )
    script_name = filename(site_label, 'script')
    if dynamic_ts:
        nat_rule_tpl = '    ip daddr $net oifname \\"$dev\\" meta ipsec exists masquerade'
        fwd_in = '    ip daddr $L meta ipsec exists accept'
        fwd_out = '    ip saddr $L rt ipsec exists accept'
        mss_in = '    ip daddr $L meta ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > $MSS tcp option maxseg size set $MSS'
        mss_out = '    ip saddr $L rt ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > $MSS tcp option maxseg size set $MSS'
        active_msg = 'AKTIF: $LOCAL_NETS <-> hub $HUB (Zero-Touch narrowing aktif; saat ini: $REMOTE_NETS)'
    else:
        nat_rule_tpl = '    ip saddr $R ip daddr $net oifname \\"$dev\\" masquerade'
        fwd_in = '    ip saddr $R ip daddr $L meta ipsec exists accept'
        fwd_out = '    ip saddr $L ip daddr $R rt ipsec exists accept\n    ip saddr $L ip daddr $R drop'
        mss_in = '    ip saddr $R ip daddr $L meta ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > $MSS tcp option maxseg size set $MSS'
        mss_out = '    ip saddr $L ip daddr $R rt ipsec exists tcp flags & (syn|rst) == syn tcp option maxseg size > $MSS tcp option maxseg size set $MSS'
        active_msg = 'AKTIF: $LOCAL_NETS <-> $REMOTE_NETS via hub $HUB'
    return f'''#!/usr/bin/env bash
# VPNaaS Site "{site_label}" - setup Debian/Ubuntu (idempoten).
# Pemakaian:  sudo bash {script_name}
#             sudo bash {script_name} --uninstall
# RAHASIA: simpan mode 600 dan hapus setelah selesai.
set -euo pipefail
umask 077

NAME='{conn_name}'
CHILD='{child_name}'
CONF='/etc/swanctl/conf.d/{conn_name}.conf'
TABLE='{table}'
STATE_DIR='/etc/vpnaas-spoke'
NFT_FILE="$STATE_DIR/{conn_name}.nft"
UNIT='{unit}'
SYSCTL_FILE='/etc/sysctl.d/60-{conn_name}.conf'
HUB='{hub}'
LOCAL_NETS='{local}'
LOCAL_PROBES='{local_probes}'
REMOTE_NETS='{remote}'
NAT={1 if nat else 0}
MSS={MSS}

log() {{ printf '[vpnaas-site] %s\\n' "$*"; }}
[ "$(id -u)" -eq 0 ] || {{ echo 'Jalankan sebagai root (sudo).' >&2; exit 1; }}

if [ "${{1:-}}" = '--uninstall' ]; then
  log "Menghapus $NAME"
  swanctl --terminate --ike "$NAME" --timeout 10 >/dev/null 2>&1 || true
  rm -f "$CONF"
  swanctl --load-conns >/dev/null 2>&1 || true
  nft delete table inet "$TABLE" >/dev/null 2>&1 || true
  systemctl disable --now "$UNIT.service" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$UNIT.service" "$NFT_FILE" "$SYSCTL_FILE"
  systemctl daemon-reload || true
  rmdir "$STATE_DIR" 2>/dev/null || true
  exit 0
fi
[ $# -eq 0 ] || {{ echo "Argumen tidak dikenal: $1 (gunakan --uninstall)" >&2; exit 2; }}

missing=()
for pkg in strongswan-swanctl charon-systemd libstrongswan-standard-plugins nftables; do
  [ "$(dpkg-query -W -f='${{Status}}' "$pkg" 2>/dev/null || true)" = 'install ok installed' ] || missing+=("$pkg")
done
if [ "${{#missing[@]}}" -gt 0 ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y -q --no-install-recommends "${{missing[@]}}"
fi
systemctl is-active --quiet strongswan || systemctl enable --now strongswan

mkdir -p /etc/swanctl/conf.d "$STATE_DIR"
tmp=$(mktemp /etc/swanctl/conf.d/.vpnaas-site.XXXXXX)
cat > "$tmp" <<'VPNAAS_SWANCTL_EOF'
{conf}VPNAAS_SWANCTL_EOF
chmod 600 "$tmp"
changed=1
if [ -f "$CONF" ] && cmp -s "$tmp" "$CONF"; then changed=0; fi
mv -f "$tmp" "$CONF"

printf 'net.ipv4.ip_forward = 1\\n' > "$SYSCTL_FILE"
chmod 644 "$SYSCTL_FILE"
sysctl -q -w net.ipv4.ip_forward=1

L="{{ ${{LOCAL_NETS// /, }} }}"
R="{{ ${{REMOTE_NETS// /, }} }}"
nat_rules=''
if [ "$NAT" = 1 ]; then
  for spec in $LOCAL_PROBES; do
    IFS='|' read -r net probe1 probe2 <<<"$spec"
    dev=$(ip -4 -o route show exact "$net" 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n1 || true)
    if [ -z "$dev" ] || [ "$dev" = "lo" ]; then
      dev=$(ip -4 -o route get "$probe1" 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n1 || true)
    fi
    if [ -z "$dev" ] || [ "$dev" = "lo" ]; then
      dev=$(ip -4 -o route get "$probe2" 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -n1 || true)
    fi
    if [ -n "$dev" ] && [ "$dev" != "lo" ]; then
      nat_rules+="{nat_rule_tpl}"$'\\n'
    fi
  done
fi
cat > "$NFT_FILE" <<VPNAAS_NFT_EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {{
  chain forward {{
    type filter hook forward priority filter; policy accept;
{fwd_in}
{fwd_out}
  }}
  chain mss {{
    type filter hook forward priority mangle; policy accept;
{mss_in}
{mss_out}
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
$nat_rules  }}
}}
VPNAAS_NFT_EOF
chmod 600 "$NFT_FILE"
nft --check -f "$NFT_FILE"
nft -f "$NFT_FILE"

cat > "/etc/systemd/system/$UNIT.service" <<VPNAAS_UNIT_EOF
[Unit]
Description=VPNaaS site firewall $NAME
After=network-pre.target nftables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $NFT_FILE
ExecStop=-/usr/sbin/nft delete table inet $TABLE
[Install]
WantedBy=multi-user.target
VPNAAS_UNIT_EOF
systemctl daemon-reload
systemctl enable "$UNIT.service" >/dev/null 2>&1 || true

swanctl --load-all
up() {{ local sas; sas=$(swanctl --list-sas --ike "$NAME" 2>/dev/null || true); grep -q "$CHILD.*INSTALLED" <<<"$sas"; }}
if [ "$changed" = 1 ] && up; then
  swanctl --terminate --ike "$NAME" --timeout 10 >/dev/null 2>&1 || true
fi
for _ in 1 2 3 4 5 6; do up && break; sleep 2; done
if ! up; then
  swanctl --initiate --child "$CHILD" --timeout 30 >/dev/null 2>&1 || true
fi
swanctl --list-sas --ike "$NAME" 2>/dev/null || true
if up; then log "{active_msg}"; else log 'BELUM AKTIF'; exit 3; fi
'''


_IKE_MAP = {
    'aes256-sha256-modp2048':        ('aes-256', 'sha256', 'modp2048', 'aes256-sha256',       '14', 'aes-cbc-256', 'sha256', '14', False),
    'aes128-sha256-modp2048':        ('aes-128', 'sha256', 'modp2048', 'aes128-sha256',       '14', 'aes-cbc-128', 'sha256', '14', False),
    'aes256-sha384-modp3072':        ('aes-256', 'sha384', 'modp3072', 'aes256-sha384',       '15', 'aes-cbc-256', 'sha384', '15', False),
    'aes256-sha512-modp4096':        ('aes-256', 'sha512', 'modp4096', 'aes256-sha512',       '16', 'aes-cbc-256', 'sha512', '16', False),
    'aes256-sha256-ecp256':          ('aes-256', 'sha256', 'ecp256',   'aes256-sha256',       '19', 'aes-cbc-256', 'sha256', '19', False),
    'aes128-sha256-ecp256':          ('aes-128', 'sha256', 'ecp256',   'aes128-sha256',       '19', 'aes-cbc-128', 'sha256', '19', False),
    'aes256-sha384-ecp384':          ('aes-256', 'sha384', 'ecp384',   'aes256-sha384',       '20', 'aes-cbc-256', 'sha384', '20', False),
    'aes256gcm16-prfsha384-ecp384':  ('aes-256', 'sha384', 'ecp384',   'aes256gcm-prfsha384', '20', 'aes-gcm-256', 'sha384', '20', True),
    'aes256gcm16-prfsha256-modp2048':('aes-256', 'sha256', 'modp2048', 'aes256gcm-prfsha256', '14', 'aes-gcm-256', 'sha256', '14', True),
    'aes256gcm16-prfsha256-modp3072':('aes-256', 'sha256', 'modp3072', 'aes256gcm-prfsha256', '15', 'aes-gcm-256', 'sha256', '15', True),
    'aes128gcm16-prfsha256-ecp256':  ('aes-128', 'sha256', 'ecp256',   'aes128gcm-prfsha256', '19', 'aes-gcm-128', 'sha256', '19', True),
}

_ESP_MAP = {
    'aes256-sha256':          ('auth-algorithms=sha256 enc-algorithms=aes-256-cbc', 'none',     'aes256-sha256', None, 'esp-aes 256 esp-sha256-hmac', None),
    'aes128-sha256':          ('auth-algorithms=sha256 enc-algorithms=aes-128-cbc', 'none',     'aes128-sha256', None, 'esp-aes 128 esp-sha256-hmac', None),
    'aes256-sha384':          ('auth-algorithms=sha384 enc-algorithms=aes-256-cbc', 'none',     'aes256-sha384', None, 'esp-aes 256 esp-sha384-hmac', None),
    'aes256-sha256-modp2048': ('auth-algorithms=sha256 enc-algorithms=aes-256-cbc', 'modp2048', 'aes256-sha256', '14', 'esp-aes 256 esp-sha256-hmac', 'group14'),
    'aes256-sha256-modp3072': ('auth-algorithms=sha256 enc-algorithms=aes-256-cbc', 'modp3072', 'aes256-sha256', '15', 'esp-aes 256 esp-sha256-hmac', 'group15'),
    'aes256-sha384-modp3072': ('auth-algorithms=sha384 enc-algorithms=aes-256-cbc', 'modp3072', 'aes256-sha384', '15', 'esp-aes 256 esp-sha384-hmac', 'group15'),
    'aes256-sha384-ecp384':   ('auth-algorithms=sha384 enc-algorithms=aes-256-cbc', 'ecp384',   'aes256-sha384', '20', 'esp-aes 256 esp-sha384-hmac', 'group20'),
    'aes256-sha256-ecp256':   ('auth-algorithms=sha256 enc-algorithms=aes-256-cbc', 'ecp256',   'aes256-sha256', '19', 'esp-aes 256 esp-sha256-hmac', 'group19'),
    'aes128-sha256-ecp256':   ('auth-algorithms=sha256 enc-algorithms=aes-128-cbc', 'ecp256',   'aes128-sha256', '19', 'esp-aes 128 esp-sha256-hmac', 'group19'),
    'aes256gcm16':            ('enc-algorithms=aes-256-gcm',                        'none',     'aes256gcm',     None, 'esp-gcm 256',                 None),
    'aes256gcm16-ecp384':     ('enc-algorithms=aes-256-gcm',                        'ecp384',   'aes256gcm',     '20', 'esp-gcm 256',                 'group20'),
    'aes256gcm16-modp2048':   ('enc-algorithms=aes-256-gcm',                        'modp2048', 'aes256gcm',     '14', 'esp-gcm 256',                 'group14'),
    'aes256gcm16-modp3072':   ('enc-algorithms=aes-256-gcm',                        'modp3072', 'aes256gcm',     '15', 'esp-gcm 256',                 'group15'),
    'aes128gcm16':            ('enc-algorithms=aes-128-gcm',                        'none',     'aes128gcm',     None, 'esp-gcm 128',                 None),
    'aes128gcm16-ecp256':     ('enc-algorithms=aes-128-gcm',                        'ecp256',   'aes128gcm',     '19', 'esp-gcm 128',                 'group19'),
}


def _parse_ike_proposal(ike_proposals):
    """Map strongSwan IKEv2 proposal string to exact vendor-specific parameters."""
    tokens = [t.strip().lower() for t in str(ike_proposals or '').split(',') if t.strip()]
    if not tokens:
        tokens = ['aes256-sha256-modp2048']
    first = tokens[0]
    mt_enc, mt_hash, mt_dh, _, fg_dh, cisco_enc, cisco_int, cisco_dh, is_gcm = _IKE_MAP.get(
        first, _IKE_MAP['aes256-sha256-modp2048']
    )
    fg_props = []
    fg_dhs = []
    for t in tokens:
        row = _IKE_MAP.get(t, _IKE_MAP['aes256-sha256-modp2048'])
        if row[3] not in fg_props:
            fg_props.append(row[3])
        if row[4] not in fg_dhs:
            fg_dhs.append(row[4])
    if not is_gcm and any(t.startswith('aes128-sha256') for t in tokens) and 'aes-cbc-128' not in cisco_enc:
        cisco_enc = f'{cisco_enc} aes-cbc-128'
    return {
        'mt_enc': mt_enc,
        'mt_hash': mt_hash,
        'mt_dh': mt_dh,
        'fg_proposal': ' '.join(fg_props),
        'fg_dh': ' '.join(fg_dhs) if fg_dhs else fg_dh,
        'cisco_enc': cisco_enc,
        'cisco_int': cisco_int,
        'cisco_dh': cisco_dh,
        'is_gcm': is_gcm,
    }


def _parse_esp_proposal(esp_proposals):
    """Map strongSwan ESP proposal string to exact vendor-specific parameters including PFS."""
    tokens = [t.strip().lower() for t in str(esp_proposals or '').split(',') if t.strip()]
    if not tokens:
        tokens = ['aes256-sha256']
    first = tokens[0]
    mt_esp, mt_pfs, _, fg_dh, cisco_ts, cisco_pfs = _ESP_MAP.get(
        first, _ESP_MAP['aes256-sha256']
    )
    fg_props = []
    for t in tokens:
        row = _ESP_MAP.get(t, _ESP_MAP['aes256-sha256'])
        if row[2] not in fg_props:
            fg_props.append(row[2])
    return {
        'mt_esp': mt_esp,
        'mt_pfs': mt_pfs,
        'fg_proposal': ' '.join(fg_props),
        'fg_pfs_dh': fg_dh,
        'cisco_ts': cisco_ts,
        'cisco_pfs': cisco_pfs,
    }


def render_mikrotik(site_label, local_id, local_subnets, remote_subnets,
                    auth_method='psk', psk='', dpd_delay=30, nat=True,
                    ike_proposals='aes256-sha256-modp2048,aes128-sha256-modp2048',
                    esp_proposals='aes256-sha256,aes128-sha256',
                    ike_lifetime=86400, esp_lifetime=86400):
    """MikroTik RouterOS v7 IPsec/IKEv2 configuration script."""
    hub = _hub_ip()
    name = 'vpnaas-' + _slug_id(site_label)
    locals_ = ts_split(local_subnets)
    remotes_ = ts_split(remote_subnets)
    ike = _parse_ike_proposal(ike_proposals)
    esp = _parse_esp_proposal(esp_proposals)
    id_prefix = 'user-fqdn' if '@' in local_id else 'fqdn'
    mt_psk = str(psk).replace('$', r'\$')

    if auth_method == 'pubkey':
        identity_line = (
            f'# Sebelum menjalankan perintah di bawah, upload vpnaas-ca.crt dan {name}.p12 (atau .crt/.key) ke MikroTik:\n'
            f'# /certificate import file-name=vpnaas-ca.crt passphrase=""\n'
            f'# /certificate import file-name={name}.p12 passphrase=""\n'
            f'/ip ipsec identity add peer="{name}" auth-method=digital-signature '
            f'certificate="{name}-cert" remote-certificate=none '
            f'my-id="{id_prefix}:{local_id}" remote-id="address:{hub}" generate-policy=no'
        )
    else:
        identity_line = (
            f'/ip ipsec identity add peer="{name}" auth-method=pre-shared-key '
            f'secret="{mt_psk}" my-id="{id_prefix}:{local_id}" remote-id="address:{hub}" '
            f'generate-policy=no'
        )

    lines = [
        f'# VPNaaS MikroTik RouterOS v7 - Site "{site_label}"',
        f'# Hub Gateway: {hub} | Local: {local_subnets} | Remote: {remote_subnets}',
        f'# RAHASIA: jaga file ini privat (berisi kredensial IPsec).',
        *(
            ['# PERINGATAN: RouterOS v7 tidak mendukung AES-GCM pada Phase 1 IKEv2; gunakan preset AES-CBC (mis. aes256-sha384-ecp384 atau aes256-sha256-modp2048) untuk peer MikroTik.']
            if ike['is_gcm'] else []
        ),
        '',
        f'/ip ipsec profile add name="{name}-prof" hash-algorithm={ike["mt_hash"]} enc-algorithm={ike["mt_enc"]} dh-group={ike["mt_dh"]} lifetime={ike_lifetime}s dpd-interval={dpd_delay}s dpd-maximum-failures=5 nat-traversal=yes',
        f'/ip ipsec proposal add name="{name}-prop" {esp["mt_esp"]} lifetime={esp_lifetime}s pfs-group={esp["mt_pfs"]}',
        f'/ip ipsec peer add name="{name}" address={hub}/32 profile="{name}-prof" exchange-mode=ike2 send-initial-contact=yes',
        identity_line,
        '',
        '# Traffic Selector Policies (setiap pasangan subnet lokal <-> remote)',
    ]
    for l_sub in locals_:
        for r_sub in remotes_:
            lines.append(
                f'/ip ipsec policy add peer="{name}" tunnel=yes src-address={l_sub} dst-address={r_sub} '
                f'proposal="{name}-prop" action=encrypt level=unique'
            )
    lines += [
        '',
        '# Bypass SRC-NAT/Masquerade agar trafik IPsec tidak terkena NAT internet',
    ]
    for l_sub in locals_:
        for r_sub in remotes_:
            lines.append(
                f'/ip firewall nat add chain=srcnat place-before=0 src-address={l_sub} dst-address={r_sub} '
                f'action=accept comment="{name}-bypass"'
            )
    if nat:
        lines += [
            '',
            '# Inbound NAT/Masquerade agar host LAN di belakang MikroTik bisa diakses C2S/peer tanpa route balik khusus',
        ]
        for l_sub in locals_:
            for r_sub in remotes_:
                lines.append(
                    f'/ip firewall nat add chain=srcnat src-address={r_sub} dst-address={l_sub} '
                    f'action=masquerade comment="{name}-in-nat"'
                )
    lines += [
        '',
        '# Izinkan trafik forward dari/ke tunnel IPsec (tanpa membuka chain=input manajemen router Winbox/SSH/API)',
        f'/ip firewall filter add chain=forward ipsec-policy=in,ipsec action=accept place-before=0 comment="{name}-ipsec-fwd-in"',
        f'/ip firewall filter add chain=forward ipsec-policy=out,ipsec action=accept place-before=0 comment="{name}-ipsec-fwd-out"',
        '# Jika RouterOS memakai rule FastTrack, pastikan rule fasttrack-connection menambahkan ipsec-policy=out,none (dan ipsec-policy=in,none).',
        '',
        '# Clamp MSS TCP ke 1300 untuk mencegah fragmentasi IPsec',
    ]
    for l_sub in locals_:
        for r_sub in remotes_:
            lines.append(
                f'/ip firewall mangle add chain=forward src-address={l_sub} dst-address={r_sub} '
                f'protocol=tcp tcp-flags=syn tcp-mss=1301-65535 action=change-mss new-mss={MSS} comment="{name}-mss"'
            )
    return '\n'.join(lines) + '\n'


def render_fortigate(site_label, local_id, local_subnets, remote_subnets,
                     auth_method='psk', psk='', dpd_delay=30,
                     ike_proposals='aes256-sha256-modp2048,aes128-sha256-modp2048',
                     esp_proposals='aes256-sha256,aes128-sha256',
                     encap=True, ike_lifetime=86400, esp_lifetime=86400):
    """FortiGate FortiOS CLI configuration (IKEv2 route-based phase1/phase2)."""
    hub = _hub_ip()
    name = ('vpn_' + _slug_id(site_label))[:15]
    locals_ = ts_split(local_subnets)
    remotes_ = ts_split(remote_subnets)
    ike = _parse_ike_proposal(ike_proposals)
    esp = _parse_esp_proposal(esp_proposals)

    if auth_method == 'pubkey':
        auth_lines = [
            '        set authmethod signature',
            f'        set certificate "{name}_cert"',
            '        set peer "VPNaaS_CA_Peer"',
        ]
    else:
        auth_lines = [
            '        set authmethod psk',
            f'        set psksecret "{psk}"',
        ]

    lines = [
        f'# VPNaaS FortiGate FortiOS CLI - Site "{site_label}"',
        f'# Sesuaikan "interface" (mis. wan1) dan "lan_intf" (mis. internal/port2) sesuai perangkat Anda.',
        'config vpn ipsec phase1-interface',
        f'    edit "{name}"',
        '        set interface "wan1"',
        '        set ike-version 2',
        f'        set keylife {ike_lifetime}',
        '        set peertype any',
        '        set net-device disable',
        f'        set proposal {ike["fg_proposal"]}',
        f'        set dhgrp {ike["fg_dh"]}',
        f'        set nattraversal {"forced" if encap else "enable"}',
        f'        set dpd on-idle',
        f'        set dpd-retryinterval {dpd_delay}',
        f'        set localid "{local_id}"',
        f'        set remote-gw {hub}',
        *auth_lines,
        '    next',
        'end',
        '',
        'config vpn ipsec phase2-interface',
    ]
    idx = 1
    for l_sub in locals_:
        l_ip, l_mask, _ = _net_mask(l_sub)
        for r_sub in remotes_:
            r_ip, r_mask, _ = _net_mask(r_sub)
            pfs_lines = (
                ['        set pfs enable', f'        set dhgrp {esp["fg_pfs_dh"]}']
                if esp.get('fg_pfs_dh')
                else ['        set pfs disable']
            )
            lines += [
                f'    edit "{name}_p2_{idx}"',
                f'        set phase1name "{name}"',
                f'        set proposal {esp["fg_proposal"]}',
                *pfs_lines,
                f'        set keylifeseconds {esp_lifetime}',
                '        set auto-negotiate enable',
                f'        set src-subnet {l_ip} {l_mask}',
                f'        set dst-subnet {r_ip} {r_mask}',
                '    next',
            ]
            idx += 1
    lines += [
        'end',
        '',
        'config router static',
    ]
    for r_sub in remotes_:
        r_ip, r_mask, _ = _net_mask(r_sub)
        lines += [
            '    edit 0',
            f'        set dst {r_ip} {r_mask}',
            f'        set device "{name}"',
            '    next',
        ]
    lines += [
        'end',
        '',
        f'# Pastikan firewall policy mengizinkan LAN <-> "{name}" dengan tcp-mss-sender {MSS} / tcp-mss-receiver {MSS}.',
    ]
    return '\n'.join(lines) + '\n'


def render_cisco(site_label, local_id, local_subnets, remote_subnets,
                 auth_method='psk', psk='', dpd_delay=30,
                 ike_proposals='aes256-sha256-modp2048,aes128-sha256-modp2048',
                 esp_proposals='aes256-sha256,aes128-sha256'):
    """Cisco IOS-XE IKEv2 IPsec configuration."""
    hub = _hub_ip()
    name = _slug_id(site_label).upper()
    locals_ = ts_split(local_subnets)
    remotes_ = ts_split(remote_subnets)
    ike = _parse_ike_proposal(ike_proposals)
    esp = _parse_esp_proposal(esp_proposals)
    ike_int_line = f' prf {ike["cisco_int"]}' if ike['is_gcm'] else f' integrity {ike["cisco_int"]}'

    lines = [
        f'! VPNaaS Cisco IOS-XE IKEv2 - Site "{site_label}"',
        f'! Hub Gateway: {hub} | Local: {local_subnets} | Remote: {remote_subnets}',
        '!',
        f'crypto ikev2 proposal VPNAAS-PROP-{name}',
        f' encryption {ike["cisco_enc"]}',
        ike_int_line,
        f' group {ike["cisco_dh"]}',
        '!',
        f'crypto ikev2 policy VPNAAS-POL-{name}',
        f' proposal VPNAAS-PROP-{name}',
        '!',
    ]
    if auth_method == 'psk':
        lines += [
            f'crypto ikev2 keyring VPNAAS-KR-{name}',
            f' peer VPNAAS-HUB-{name}',
            f'  address {hub}',
            f'  pre-shared-key {psk}',
            '!',
        ]
    lines += [
        f'crypto ikev2 profile VPNAAS-PROF-{name}',
        f' match identity remote address {hub} 255.255.255.255',
        f' identity local {"email" if "@" in local_id else "fqdn"} {local_id}',
    ]
    if auth_method == 'pubkey':
        lines += [
            ' authentication remote rsa-sig',
            ' authentication local rsa-sig',
            f' pki trustpoint VPNAAS-TP-{name}',
        ]
    else:
        lines += [
            ' authentication remote pre-share',
            ' authentication local pre-share',
            f' keyring local VPNAAS-KR-{name}',
        ]
    lines += [
        f' dpd {dpd_delay} 5 periodic',
        ' nat keepalive 20',
        '!',
        f'crypto ipsec transform-set VPNAAS-TS-{name} {esp["cisco_ts"]}',
        ' mode tunnel',
        '!',
        f'ip access-list extended VPNAAS-ACL-{name}',
    ]
    for l_sub in locals_:
        l_ip, _, l_wild = _net_mask(l_sub)
        for r_sub in remotes_:
            r_ip, _, r_wild = _net_mask(r_sub)
            lines.append(f' permit ip {l_ip} {l_wild} {r_ip} {r_wild}')
    lines += [
        '!',
        f'crypto map VPNAAS-MAP 10 ipsec-isakmp',
        f' set peer {hub}',
        f' set transform-set VPNAAS-TS-{name}',
        *( [f' set pfs {esp["cisco_pfs"]}'] if esp.get('cisco_pfs') else [] ),
        f' set ikev2-profile VPNAAS-PROF-{name}',
        f' match address VPNAAS-ACL-{name}',
        '!',
        f'! Terapkan "crypto map VPNAAS-MAP" pada interface WAN dan "ip tcp adjust-mss {MSS}" pada interface LAN.',
    ]
    return '\n'.join(lines) + '\n'


def generate_for_site(site, local_ts_on_hub, vendor='swanctl', routes=None, dynamic_ts=True, cert_row=None, ca_pem=''):
    """Generate vendor configuration for a Multi-Site S2S resource.

    Default vendor is Linux strongSwan (`swanctl`, compatible with strongSwan 5.8+ / 6.x
    up to 6.1.0) using RFC 7296 IKEv2 Traffic Selector Narrowing (`dynamic_ts=True`).
    Also supports `ipsec_conf` (legacy strongSwan 5.5+), `json` (universal structured profile),
    and `generic` / `script` / `mikrotik` / `fortigate` / `cisco`.
    """
    from store import site_effective_subnets
    conn_name = f"vpnaas-site-{site['id']}"
    child_name = f"vpnaas-site-{site['id']}-net"
    # On the spoke/peer router, its local_ts is site's subnets (+ site_id routes) and its remote_ts is hub's local_ts!
    local_subnets = ','.join(site_effective_subnets(site, routes=routes)) if routes is not None else site['subnets']
    remote_subnets = local_ts_on_hub
    auth = site.get('auth_method', 'psk')
    psk = site.get('psk', '')
    dpd = site.get('dpd_delay', 30)
    ike_lt = int(site.get('ike_lifetime', 86400))
    esp_lt = int(site.get('esp_lifetime', 86400))
    start_act = site.get('start_action', 'none')
    ike_p = site.get('ike_proposals', 'aes256-sha256-modp2048,aes128-sha256-modp2048')
    esp_p = site.get('esp_proposals', 'aes256-sha256,aes128-sha256')
    # When custom local_ts (Proxy ID) is set on Hub, emit exact traffic selectors instead of 0.0.0.0/0 narrowing.
    use_dynamic = bool(dynamic_ts) and not bool(site.get('local_ts'))
    # For X.509 pubkey auth, Hub expects peer identity matching cert SAN (vpn.py::_site_block).
    local_id = ((cert_row or {}).get('san') or site['ike_id']) if auth == 'pubkey' else site['ike_id']
    if vendor == 'swanctl':
        text = render_swanctl(
            conn_name, child_name, site['name'], local_id,
            local_subnets, remote_subnets, auth_method=auth, psk=psk,
            encap=site.get('encap', True), dpd_delay=dpd,
            ike_proposals=ike_p,
            esp_proposals=esp_p,
            dynamic_ts=use_dynamic,
            ike_lifetime=ike_lt,
            esp_lifetime=esp_lt,
        )
    elif vendor == 'ipsec_conf':
        text = render_ipsec_conf(
            conn_name, site['name'], local_id,
            local_subnets, remote_subnets, auth_method=auth, psk=psk,
            encap=site.get('encap', True), dpd_delay=dpd,
            ike_proposals=ike_p,
            esp_proposals=esp_p,
            dynamic_ts=use_dynamic,
            ike_lifetime=ike_lt,
            esp_lifetime=esp_lt,
        )
    elif vendor == 'json':
        text = render_json_profile(
            site, local_id, local_subnets, remote_subnets,
            dynamic_ts=use_dynamic, cert_row=cert_row, ca_pem=ca_pem,
        )
    elif vendor == 'generic':
        text = render_generic(
            site['name'], local_id, local_subnets, remote_subnets,
            auth_method=auth, psk=psk, nat=site.get('nat', True),
            encap=site.get('encap', True), dpd_delay=dpd,
            ike_proposals=ike_p,
            esp_proposals=esp_p,
            cert_row=cert_row,
            ike_lifetime=ike_lt,
            esp_lifetime=esp_lt,
            start_action=start_act,
        )
    elif vendor == 'script':
        text = render_script(
            site['id'], conn_name, child_name, site['name'], local_id,
            local_subnets, remote_subnets, auth_method=auth, psk=psk,
            nat=site.get('nat', True), encap=site.get('encap', True), dpd_delay=dpd,
            ike_proposals=ike_p,
            esp_proposals=esp_p,
            dynamic_ts=use_dynamic,
            ike_lifetime=ike_lt,
            esp_lifetime=esp_lt,
        )
    elif vendor == 'mikrotik':
        text = render_mikrotik(
            site['name'], local_id, local_subnets, remote_subnets,
            auth_method=auth, psk=psk, dpd_delay=dpd, nat=site.get('nat', True),
            ike_proposals=ike_p, esp_proposals=esp_p,
            ike_lifetime=ike_lt, esp_lifetime=esp_lt,
        )
    elif vendor == 'fortigate':
        text = render_fortigate(
            site['name'], local_id, local_subnets, remote_subnets,
            auth_method=auth, psk=psk, dpd_delay=dpd,
            ike_proposals=ike_p, esp_proposals=esp_p,
            encap=site.get('encap', True), ike_lifetime=ike_lt, esp_lifetime=esp_lt,
        )
    elif vendor == 'cisco':
        text = render_cisco(
            site['name'], local_id, local_subnets, remote_subnets,
            auth_method=auth, psk=psk, dpd_delay=dpd,
            ike_proposals=ike_p, esp_proposals=esp_p,
        )
    else:
        raise ValueError(f'Unsupported vendor: {vendor}')
    return text, filename(site['name'], vendor)


def generate_for_hub(connection, side, vendor='swanctl'):
    """Generate vendor configuration for one side ('a'/'b') of a VPN Hub connection."""
    import spoke
    if vendor == 'swanctl':
        return spoke.swanctl(connection, side), spoke.filename(connection, side, 'swanctl')
    if vendor == 'script':
        return spoke.script(connection, side), spoke.filename(connection, side, 'script')
    me = connection['site_' + side]
    peer = connection['site_' + spoke.other(side)]
    label = f"{connection['name']}-Site-{side.upper()}"
    if vendor == 'mikrotik':
        text = render_mikrotik(label, me['id'], me['subnets'], peer['subnets'], auth_method='psk', psk=me['psk'], nat=me.get('nat', True))
    elif vendor == 'fortigate':
        text = render_fortigate(label, me['id'], me['subnets'], peer['subnets'], auth_method='psk', psk=me['psk'])
    elif vendor == 'cisco':
        text = render_cisco(label, me['id'], me['subnets'], peer['subnets'], auth_method='psk', psk=me['psk'])
    else:
        raise ValueError(f'Unsupported vendor: {vendor}')
    return text, filename(label, vendor)
