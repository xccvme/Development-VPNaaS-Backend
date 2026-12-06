"""Multi-platform C2S IKEv2 client profile generators.

Supports:
- json:         Standard JSON profile (password omitted by default; opt-in admin vault)
- mobileconfig: Apple Configuration Profile XML (.mobileconfig) for macOS / iOS / iPadOS
- sswan:        strongSwan Android VPN Client JSON profile (.sswan)
- windows:      Windows Native IKEv2 PowerShell setup script (.ps1)
- manual:       Universal manual configuration parameter sheet (.conf)
"""
import base64
import ipaddress
import json
import os
import re
import uuid
import xml.sax.saxutils as xmlutil


PROFILE_FORMATS = ('json', 'mobileconfig', 'sswan', 'windows', 'manual')


def _safe_filename(name: str, fallback: str = 'user') -> str:
    cleaned = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(name)).strip('._')
    if not cleaned or cleaned.upper() in ('CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))):
        cleaned = '_' + (cleaned or fallback)
    return cleaned


def _pem_to_der_b64(pem: str) -> str:
    lines = [line.strip() for line in pem.splitlines() if line.strip() and not line.strip().startswith('-----')]
    return ''.join(lines)


def _client_crypto_params():
    from store import crypto_profile
    prof = crypto_profile()
    if prof in ('fips', 'cnsa'):
        return {
            'profile': prof,
            'apple_enc': 'AES-256-GCM',
            'apple_int': 'SHA2-384',
            'apple_dh': 20,
            'apple_pfs': 1,
            'sswan_ike': 'aes256gcm16-prfsha384-ecp384',
            'sswan_esp': 'aes256gcm16-ecp384',
            'win_auth_xf': 'GCMAES256',
            'win_cipher_xf': 'GCMAES256',
            'win_enc': 'AES256',
            'win_int': 'SHA384',
            'win_dh': 'ECP384',
            'win_pfs': 'ECP384',
            'manual_ike': 'aes256gcm16-prfsha384-ecp384, aes256-sha384-ecp384 (ECP384 / DH20)',
            'manual_esp': 'aes256gcm16-ecp384, aes256-sha384-ecp384 (PFS ECP384)',
        }
    return {
        'profile': 'compat',
        'apple_enc': 'AES-256',
        'apple_int': 'SHA2-256',
        'apple_dh': 14,
        'apple_pfs': 0,
        'sswan_ike': 'aes256-sha256-modp2048',
        'sswan_esp': 'aes256-sha256',
        'win_auth_xf': 'SHA256128',
        'win_cipher_xf': 'AES256',
        'win_enc': 'AES256',
        'win_int': 'SHA256',
        'win_dh': 'Group14',
        'win_pfs': 'None',
        'manual_ike': 'aes256-sha256-modp2048, aes128-sha256-modp2048 (DH14; also accepts ECP384/MODP3072)',
        'manual_esp': 'aes256-sha256, aes128-sha256 (also accepts PFS ECP384/MODP3072)',
    }


def build_json_profile(user, ca_pem: str, eff_cidrs: list, cert_row=None, groups=None, include_password: bool = False) -> dict:
    from vpn import vip, full_dns, public_ip
    from store import crypto_profile, effective_user_policy
    mode, _ = effective_user_policy(user, groups=groups)
    srv = os.environ.get('VPNAAS_PUBLIC_IP') or public_ip()
    auth_method = user.get('auth_method', 'eap-mschapv2')
    data = {
        'username': user['username'],
        'auth_method': auth_method,
        'traffic_mode': mode,
        'crypto_profile': crypto_profile(),
        'server': srv,
        'server_id': srv,
        'virtual_ip': vip(user),
        'allowed_cidrs': eff_cidrs,
        'ca_certificate': ca_pem,
    }
    if include_password and auth_method == 'eap-mschapv2' and user.get('password'):
        data['password'] = user['password']
    if mode == 'full':
        data['dns'] = full_dns()
    if cert_row and auth_method in ('pubkey', 'eap-tls'):
        data['client_certificate'] = cert_row.get('cert_pem', '')
        data['client_serial'] = cert_row.get('serial', '')
        data['client_id'] = cert_row.get('san', user['username'])
    return data


def build_mobileconfig(profile: dict, p12_bytes: bytes = None) -> tuple:
    """Generate Apple macOS/iOS/iPadOS .mobileconfig XML profile for native IKEv2."""
    esc = xmlutil.escape
    user = profile['username']
    server = profile['server']
    server_id = profile['server_id']
    mode = profile['traffic_mode']
    auth_method = profile.get('auth_method', 'eap-mschapv2')
    client_id = profile.get('client_id', user)
    crypto = _client_crypto_params()

    root_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f'vpnaas.profile.{server}.{user}'))
    vpn_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f'vpnaas.vpn.{server}.{user}'))
    ca_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f'vpnaas.ca.{server}'))
    p12_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f'vpnaas.p12.{server}.{user}'))

    payloads = []
    ca_b64 = _pem_to_der_b64(profile.get('ca_certificate', ''))
    if ca_b64:
        payloads.append(f'''    <dict>
      <key>PayloadCertificateFileName</key>
      <string>vpnaas-ca.cer</string>
      <key>PayloadContent</key>
      <data>{ca_b64}</data>
      <key>PayloadDisplayName</key>
      <string>VPNaaS Root CA</string>
      <key>PayloadIdentifier</key>
      <string>id.dcloud.vpnaas.ca.{esc(_safe_filename(server))}</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{ca_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>''')

    if p12_bytes and auth_method in ('pubkey', 'eap-tls'):
        p12_b64 = base64.b64encode(p12_bytes).decode('ascii')
        payloads.append(f'''    <dict>
      <key>PayloadCertificateFileName</key>
      <string>{esc(_safe_filename(user))}.p12</string>
      <key>PayloadContent</key>
      <data>{p12_b64}</data>
      <key>PayloadDisplayName</key>
      <string>VPNaaS Client Cert ({esc(user)})</string>
      <key>PayloadIdentifier</key>
      <string>id.dcloud.vpnaas.cert.{esc(_safe_filename(user))}</string>
      <key>PayloadType</key>
      <string>com.apple.security.pkcs12</string>
      <key>PayloadUUID</key>
      <string>{p12_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>''')

    if auth_method == 'pubkey':
        auth_xml = f'''        <key>AuthenticationMethod</key>
        <string>Certificate</string>
        <key>PayloadCertificateUUID</key>
        <string>{p12_uuid}</string>
        <key>LocalIdentifier</key>
        <string>{esc(client_id)}</string>'''
    elif auth_method == 'eap-tls':
        auth_xml = f'''        <key>AuthenticationMethod</key>
        <string>Certificate</string>
        <key>ExtendedAuthEnabled</key>
        <integer>1</integer>
        <key>PayloadCertificateUUID</key>
        <string>{p12_uuid}</string>
        <key>LocalIdentifier</key>
        <string>{esc(client_id)}</string>
        <key>AuthName</key>
        <string>{esc(client_id)}</string>'''
    else:
        auth_xml = f'''        <key>AuthenticationMethod</key>
        <string>None</string>
        <key>ExtendedAuthEnabled</key>
        <integer>1</integer>
        <key>LocalIdentifier</key>
        <string>{esc(user)}</string>
        <key>AuthName</key>
        <string>{esc(user)}</string>'''

    routes_xml = ''
    if mode != 'full':
        entries = []
        for c in profile.get('allowed_cidrs', []):
            net = ipaddress.IPv4Network(c)
            entries.append(f'''          <dict>
            <key>DestinationAddress</key>
            <string>{net.network_address}</string>
            <key>SubnetMask</key>
            <string>{net.netmask}</string>
          </dict>''')
        routes_xml = f'''      <key>IPv4</key>
      <dict>
        <key>OverridePrimary</key>
        <integer>0</integer>
        <key>IncludedRoutes</key>
        <array>
{chr(10).join(entries)}
        </array>
      </dict>'''
    else:
        dns_items = ''.join(f'<string>{esc(d)}</string>' for d in profile.get('dns', []))
        routes_xml = f'''      <key>IPv4</key>
      <dict>
        <key>OverridePrimary</key>
        <integer>1</integer>
      </dict>
      <key>DNS</key>
      <dict>
        <key>ServerAddresses</key>
        <array>{dns_items}</array>
      </dict>'''

    payloads.append(f'''    <dict>
      <key>PayloadDisplayName</key>
      <string>VPNaaS ({esc(user)})</string>
      <key>PayloadIdentifier</key>
      <string>id.dcloud.vpnaas.vpn.{esc(_safe_filename(user))}</string>
      <key>PayloadType</key>
      <string>com.apple.vpn.managed</string>
      <key>PayloadUUID</key>
      <string>{vpn_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>UserDefinedName</key>
      <string>VPNaaS - {esc(user)}</string>
      <key>VPNType</key>
      <string>IKEv2</string>
      <key>IKEv2</key>
      <dict>
        <key>RemoteAddress</key>
        <string>{esc(server)}</string>
        <key>RemoteIdentifier</key>
        <string>{esc(server_id)}</string>
        <key>ServerCertificateCommonName</key>
        <string>{esc(server_id)}</string>
        <key>DeadPeerDetectionRate</key>
        <string>Medium</string>
        <key>DisableMOBIKE</key>
        <integer>0</integer>
        <key>EnablePFS</key>
        <integer>{crypto["apple_pfs"]}</integer>
        <key>IKESecurityAssociationParameters</key>
        <dict>
          <key>EncryptionAlgorithm</key>
          <string>{crypto["apple_enc"]}</string>
          <key>IntegrityAlgorithm</key>
          <string>{crypto["apple_int"]}</string>
          <key>DiffieHellmanGroup</key>
          <integer>{crypto["apple_dh"]}</integer>
          <key>LifeTimeInMinutes</key>
          <integer>480</integer>
        </dict>
        <key>ChildSecurityAssociationParameters</key>
        <dict>
          <key>EncryptionAlgorithm</key>
          <string>{crypto["apple_enc"]}</string>
          <key>IntegrityAlgorithm</key>
          <string>{crypto["apple_int"]}</string>
          <key>DiffieHellmanGroup</key>
          <integer>{crypto["apple_dh"]}</integer>
          <key>LifeTimeInMinutes</key>
          <integer>120</integer>
        </dict>
{auth_xml}
      </dict>
{routes_xml}
    </dict>''')

    xml = f'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
{chr(10).join(payloads)}
  </array>
  <key>PayloadDisplayName</key>
  <string>VPNaaS IKEv2 ({esc(user)})</string>
  <key>PayloadIdentifier</key>
  <string>id.dcloud.vpnaas.profile.{esc(_safe_filename(user))}</string>
  <key>PayloadOrganization</key>
  <string>DCloud VPNaaS</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{root_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
'''
    fname = f'VPNaaS-{_safe_filename(user)}.mobileconfig'
    return xml, fname


def build_sswan(profile: dict, p12_bytes: bytes = None) -> tuple:
    """Generate Android strongSwan VPN Client (.sswan) JSON profile."""
    user = profile['username']
    server = profile['server']
    auth_method = profile.get('auth_method', 'eap-mschapv2')
    mode = profile['traffic_mode']
    client_id = profile.get('client_id', user)
    crypto = _client_crypto_params()

    sswan_type = {
        'eap-mschapv2': 'ikev2-eap',
        'pubkey': 'ikev2-cert',
        'eap-tls': 'ikev2-eap-tls',
    }.get(auth_method, 'ikev2-eap')

    doc = {
        'uuid': str(uuid.uuid5(uuid.NAMESPACE_DNS, f'vpnaas.sswan.{server}.{user}')),
        'name': f'VPNaaS - {user}',
        'type': sswan_type,
        'remote': {
            'addr': server,
            'id': profile['server_id'],
            'certreq': True,
        },
        'local': {},
        'ike-proposal': crypto['sswan_ike'],
        'esp-proposal': crypto['sswan_esp'],
        'mtu': 1360,
        'ipv6-transport': False,
        'split-tunneling': {
            'block-ipv6': mode == 'full',
        },
    }
    ca_b64 = _pem_to_der_b64(profile.get('ca_certificate', ''))
    if ca_b64:
        doc['remote']['cert'] = ca_b64
    if auth_method == 'eap-mschapv2':
        doc['local']['eap_id'] = user
    elif auth_method == 'eap-tls':
        doc['local']['eap_id'] = client_id
        doc['local']['id'] = client_id
        if p12_bytes:
            doc['local']['p12'] = base64.b64encode(p12_bytes).decode('ascii')
    else:
        doc['local']['id'] = client_id
        if p12_bytes:
            doc['local']['p12'] = base64.b64encode(p12_bytes).decode('ascii')
    if mode != 'full':
        # Official strongSwan Android .sswan schema expects an array of CIDR strings.
        doc['split-tunneling']['subnets'] = list(profile.get('allowed_cidrs', []))
    elif profile.get('dns'):
        doc['dns-servers'] = list(profile.get('dns', []))

    fname = f'VPNaaS-{_safe_filename(user)}.sswan'
    return json.dumps(doc, indent=2) + '\n', fname


def build_windows_ps1(profile: dict) -> tuple:
    """Generate Windows PowerShell native IKEv2 client setup script (never embeds password)."""
    user = profile['username']
    server = profile['server']
    mode = profile['traffic_mode']
    auth_method = profile.get('auth_method', 'eap-mschapv2')
    ca_pem = profile.get('ca_certificate', '').strip()
    cidrs = [str(ipaddress.IPv4Network(c, strict=False)) for c in profile.get('allowed_cidrs', [])]
    conn_name = f'VPNaaS-{user}'
    crypto = _client_crypto_params()

    cert_note = ''
    if auth_method == 'pubkey':
        cert_note = '# Catatan X.509: Import bundle .p12 client ke Cert:\\LocalMachine\\My sebelum Connect.\n'
        add_vpn_block = (
            'Add-VpnConnection -Name $ConnName -ServerAddress $Server -TunnelType Ikev2 '
            '-AuthenticationMethod MachineCertificate -EncryptionLevel Required -Force'
        )
    elif auth_method == 'eap-tls':
        cert_note = (
            '# Catatan EAP-TLS: Import bundle .p12 client ke Cert:\\CurrentUser\\My sebelum Connect.\n'
            f'# Identitas sertifikat (SAN): {profile.get("client_id", user)}\n'
        )
        add_vpn_block = (
            '$EapCfg = New-EapConfiguration -Tls -VerifyServerIdentity -UserCertificate\n'
            'Add-VpnConnection -Name $ConnName -ServerAddress $Server -TunnelType Ikev2 '
            '-AuthenticationMethod Eap -EapConfigXmlStream $EapCfg.EapConfigXmlStream '
            '-EncryptionLevel Required -Force'
        )
    else:
        add_vpn_block = (
            'Add-VpnConnection -Name $ConnName -ServerAddress $Server -TunnelType Ikev2 '
            '-AuthenticationMethod Eap -EncryptionLevel Required -Force'
        )

    split_bool = '$true' if mode != 'full' else '$false'
    if mode != 'full' and cidrs:
        cidr_array = ','.join(f'"{c}"' for c in cidrs)
        routes_block = (
            '# Bersihkan route lama & tambahkan route saat pemasangan awal\n'
            'foreach ($r in @((Get-VpnConnection -Name $ConnName).Routes)) { '
            'Remove-VpnConnectionRoute -ConnectionName $ConnName -DestinationPrefix $r.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue }\n'
            f'foreach ($net in @({cidr_array})) {{ '
            'Add-VpnConnectionRoute -ConnectionName $ConnName -DestinationPrefix $net -ErrorAction SilentlyContinue }'
        )
    else:
        routes_block = (
            '# Full-tunnel: semua trafik IPv4 lewat VPN\n'
            'foreach ($r in @((Get-VpnConnection -Name $ConnName).Routes)) { '
            'Remove-VpnConnectionRoute -ConnectionName $ConnName -DestinationPrefix $r.DestinationPrefix -Confirm:$false -ErrorAction SilentlyContinue }'
        )

    ps1 = f'''#Requires -RunAsAdministrator
# VPNaaS Windows Native IKEv2 Setup - {user}
# Jalankan di PowerShell (Run as Administrator). Password tidak pernah disimpan di script ini.
{cert_note}$ErrorActionPreference = 'Stop'
$ConnName = '{conn_name}'
$Server   = '{server}'

# 1. Install Root CA ke Trusted Root Certification Authorities (LocalMachine\\Root)
$CaPem = @'
{ca_pem}
'@
if ($CaPem.Trim().Length -gt 0) {{
    $TempCa = Join-Path $env:TEMP "vpnaas-ca-{_safe_filename(user)}.cer"
    [IO.File]::WriteAllText($TempCa, $CaPem, [Text.Encoding]::ASCII)
    try {{
        $CaObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($TempCa)
        $Sha256 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($CaObj.RawData)).Replace('-', ':')
        Write-Host "Installing VPNaaS Root CA: $($CaObj.Subject) (SHA-256: $Sha256)"
        Import-Certificate -FilePath $TempCa -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null
    }} catch {{
        certutil -addstore -f Root $TempCa | Out-Null
    }} finally {{
        Remove-Item $TempCa -Force -ErrorAction SilentlyContinue
    }}
}}

# 2. Buat / perbarui profil VPN IKEv2
$existing = Get-VpnConnection -Name $ConnName -ErrorAction SilentlyContinue
if ($existing -and $existing.ConnectionStatus -ne 'Disconnected') {{
    throw "Putuskan koneksi '$ConnName' terlebih dahulu sebelum menjalankan script ini."
}}
Remove-VpnConnection -Name $ConnName -Force -ErrorAction SilentlyContinue
{add_vpn_block}

# 3. Pengaturan kriptografi IPsec (profile={crypto["profile"]})
Set-VpnConnectionIPsecConfiguration -ConnectionName $ConnName -AuthenticationTransformConstants {crypto["win_auth_xf"]} -CipherTransformConstants {crypto["win_cipher_xf"]} -EncryptionMethod {crypto["win_enc"]} -IntegrityCheckMethod {crypto["win_int"]} -DHGroup {crypto["win_dh"]} -PfsGroup {crypto["win_pfs"]} -Force

# 4. Set Split Tunneling
Set-VpnConnection -Name $ConnName -SplitTunneling {split_bool}
Get-VpnConnection -Name $ConnName | Select-Object Name,ConnectionStatus,SplitTunneling

# 5. Route tujuan VPN
{routes_block}
Write-Host "Profil VPN '$ConnName' ($Server, mode={mode}, auth={auth_method}) siap digunakan."
'''
    fname = f'Setup-Client-{_safe_filename(user)}.ps1'
    return ps1, fname


def build_manual_conf(profile: dict) -> tuple:
    """Generate universal manual setup parameter sheet (.conf) for any IKEv2 C2S client."""
    user = profile['username']
    server = profile['server']
    server_id = profile['server_id']
    mode = profile['traffic_mode']
    auth_method = profile.get('auth_method', 'eap-mschapv2')
    cidrs = profile.get('allowed_cidrs', [])
    dns_list = profile.get('dns', [])
    crypto = _client_crypto_params()

    auth_desc = {
        'eap-mschapv2': 'EAP-MSCHAPv2 (Username & Password + Server Root CA; non-FIPS)',
        'pubkey': 'X.509 Mutual Certificate (Client Cert + Root CA)',
        'eap-tls': 'EAP-TLS (Client Certificate + Root CA)',
    }.get(auth_method, auth_method)

    lines = [
        '# ==========================================================================',
        f'# VPNaaS Client-to-Site (C2S) IPsec/IKEv2 Manual Configuration Guide',
        f'# Account: {user}',
        '# Cocok untuk: Windows GUI, macOS/iOS, Linux NetworkManager/strongSwan,',
        '#              Android, atau router/perangkat IKEv2 client lainnya.',
        '# ==========================================================================',
        '',
        '[GATEWAY_SERVER]',
        f'server_address     = {server}',
        f'remote_id          = {server_id}',
        'protocol           = IPsec/IKEv2 (NIST-approved crypto presets)',
        'udp_ports          = 500, 4500 (NAT-Traversal)',
        '',
        '[AUTHENTICATION]',
        f'auth_method        = {auth_desc}',
        f'username           = {user}',
        f'virtual_ip         = {profile.get("virtual_ip", "")}',
        'root_ca_cert       = Unduh vpnaas-ca.crt dan install ke Trusted Root CA perangkat client',
    ]
    if auth_method in ('pubkey', 'eap-tls'):
        lines += [
            f'client_id          = {profile.get("client_id", user)}',
            f'client_cert_serial = {profile.get("client_serial", "-")}',
            'client_cert_files  = Unduh Client Cert (.p12 ber-passphrase atau .crt + .key) dari menu Configure/PKI',
        ]
    else:
        lines += [
            'password_note      = Masukkan password akun saat connect (lihat Credentials Vault di Detail Account jika diperlukan)',
        ]
    lines += [
        '',
        '[CRYPTO_PRESETS]',
        f'ike_proposals      = {crypto["manual_ike"]}',
        f'esp_proposals      = {crypto["manual_esp"]}',
        '',
        '[ROUTING_AND_ACCESS]',
        f'traffic_mode       = {mode} ({"semua internet + subnet di bawah lewat VPN" if mode == "full" else "hanya subnet di bawah lewat VPN"})',
        f'allowed_subnets    = {", ".join(cidrs) if cidrs else "-"}',
    ]
    if dns_list:
        lines.append(f'full_tunnel_dns    = {", ".join(dns_list)}')
    lines.append('')
    fname = f'VPNaaS-Client-{_safe_filename(user)}.conf'
    return '\n'.join(lines), fname
