"""X.509 Certificate Authority, Server Cert Rotation, Client/Site Cert Issuance, CSR Signing, PKCS#12 & CRL.

Compatible with existing strongSwan PKI paths created by install.sh:
- CA key:      /var/lib/vpnaas/ca-key.pem (override: VPNAAS_CA_KEY)
- CA cert:     /etc/swanctl/x509ca/ca.pem (override base: VPNAAS_SWANCTL_DIR)
- Server key:  /etc/swanctl/private/server-key.pem
- Server cert: /etc/swanctl/x509/server.pem
- Peer certs:  /etc/swanctl/x509/peer-<id>.pem (per-user/site pinning)
- CRL:         /etc/swanctl/x509crl/ca.crl
"""
import datetime
import ipaddress
import os
import re
import tempfile
from pathlib import Path
from fastapi import HTTPException

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


NO_EXPIRATION_UTC = datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc)
_SAN_DNS_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
_SAN_EMAIL_RE = re.compile(r'^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
_APPROVED_SIG_HASHES = {'sha256', 'sha384', 'sha512'}
_APPROVED_EC_CURVES = {'secp256r1', 'secp384r1', 'secp521r1'}


def _now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def _is_fips_mode() -> bool:
    return os.environ.get('VPNAAS_FIPS_MODE') == '1'


def _crl_validity_days() -> int:
    try:
        d = int(os.environ.get('VPNAAS_CRL_DAYS', '30'))
    except ValueError:
        d = 30
    return max(1, min(d, 90))


def swanctl_dir() -> Path:
    return Path(os.environ.get('VPNAAS_SWANCTL_DIR', '/etc/swanctl'))


def ca_key_path() -> Path:
    return Path(os.environ.get('VPNAAS_CA_KEY', '/var/lib/vpnaas/ca-key.pem'))


def ca_cert_path() -> Path:
    return swanctl_dir() / 'x509ca' / 'ca.pem'


def server_key_path() -> Path:
    return swanctl_dir() / 'private' / 'server-key.pem'


def server_cert_path() -> Path:
    return swanctl_dir() / 'x509' / 'server.pem'


def crl_path() -> Path:
    return swanctl_dir() / 'x509crl' / 'ca.crl'


def peer_cert_filename(cert_id: int) -> str:
    return f'peer-{int(cert_id)}.pem'


def peer_cert_path(cert_id: int) -> Path:
    return swanctl_dir() / 'x509' / peer_cert_filename(cert_id)


def _atomic_bytes(path: Path, data: bytes, mode: int = 0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _gen_rsa_key(key_size: int = 3072):
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def _key_to_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _cert_to_pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def validate_san(value: str) -> str:
    """Validate and normalize an X.509 SAN (IPv4/IPv6, UserFQDN/email, or DNS hostname)."""
    if not isinstance(value, str):
        raise HTTPException(422, 'san tidak valid')
    raw = value.strip()
    if not raw or len(raw) > 253 or any(ch in raw for ch in ('*', ' ', '\t', '\r', '\n', '/', '\\', '"', "'")):
        raise HTTPException(422, 'san tidak valid (gunakan IP, email/UserFQDN, atau DNS tanpa wildcard/spasi)')
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        pass
    if '@' in raw:
        if not _SAN_EMAIL_RE.fullmatch(raw):
            raise HTTPException(422, 'san email/UserFQDN tidak valid')
        return raw
    if raw.replace('.', '').isdigit() or not _SAN_DNS_RE.fullmatch(raw):
        raise HTTPException(422, 'san DNS/hostname tidak valid')
    return raw


def _validate_public_key_strength(pub_key, label: str = 'Public key'):
    if isinstance(pub_key, rsa.RSAPublicKey):
        if pub_key.public_numbers().e < 65537:
            raise HTTPException(422, f'{label} RSA public exponent harus >= 65537')
        if pub_key.key_size < 2048:
            raise HTTPException(422, f'{label} RSA minimal 2048 bit')
        if _is_fips_mode() and pub_key.key_size < 3072:
            raise HTTPException(422, f'{label} RSA minimal 3072 bit saat VPNAAS_FIPS_MODE=1')
        return
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        cname = getattr(pub_key.curve, 'name', '').lower()
        if cname not in _APPROVED_EC_CURVES:
            raise HTTPException(422, f'{label} kurva ECDSA tidak didukung (gunakan P-256/P-384/P-521)')
        return
    raise HTTPException(422, f'{label} harus RSA (>=2048-bit) atau ECDSA (P-256/P-384/P-521)')


def validate_ca_material(cert_pem: str, key_pem: str):
    """Validate CA certificate and private key meet minimum cryptographic and X.509 CA policy."""
    try:
        cert_obj = x509.load_pem_x509_certificate(cert_pem.encode('utf-8'))
        key_obj = serialization.load_pem_private_key(key_pem.encode('utf-8'), password=None)
    except Exception as exc:
        raise HTTPException(422, f'PKI CA cert/key tidak valid: {exc}')

    c_pub = cert_obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    k_pub = key_obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if c_pub != k_pub:
        raise HTTPException(422, 'PKI CA cert dan private key tidak cocok')

    _validate_public_key_strength(cert_obj.public_key(), label='CA key')

    sig_hash = cert_obj.signature_hash_algorithm
    if sig_hash is None or sig_hash.name.lower() not in _APPROVED_SIG_HASHES:
        raise HTTPException(422, 'CA certificate harus ditandatangani dengan SHA-256/384/512')

    try:
        bc = cert_obj.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not bc.ca:
            raise HTTPException(422, 'CA certificate harus memiliki BasicConstraints CA:TRUE')
    except x509.ExtensionNotFound:
        raise HTTPException(422, 'CA certificate wajib memiliki ekstensi BasicConstraints CA:TRUE')

    try:
        ku = cert_obj.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.key_cert_sign:
            raise HTTPException(422, 'CA certificate harus memiliki KeyUsage keyCertSign')
    except x509.ExtensionNotFound:
        pass
    return cert_obj, key_obj


def validate_p12_passphrase(passphrase: str) -> str:
    """Enforce non-empty passphrase on PKCS#12 exports (8+ chars, or 12+ in FIPS mode)."""
    min_len = 12 if _is_fips_mode() else 8
    if not isinstance(passphrase, str) or not passphrase.strip():
        raise HTTPException(
            422,
            f'Passphrase PKCS#12 wajib diisi (minimal {min_len} karakter; kirim melalui header X-P12-Passphrase atau body POST)',
        )
    if len(passphrase) < min_len or len(passphrase) > 128:
        raise HTTPException(422, f'Passphrase PKCS#12 harus {min_len}..128 karakter')
    return passphrase


def _load_ca():
    key_p, cert_p = ca_key_path(), ca_cert_path()
    if not key_p.exists() or not cert_p.exists():
        raise HTTPException(503, 'PKI CA not initialized on gateway')
    ca_key = serialization.load_pem_private_key(key_p.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(cert_p.read_bytes())
    return ca_key, ca_cert


def ensure_ca(common_name: str = 'VPNaaS CA', lifetime_days: int = 3650):
    """Initialize CA (and initial empty CRL) if absent; never overwrite an existing CA."""
    key_p, cert_p = ca_key_path(), ca_cert_path()
    if key_p.exists() and cert_p.exists():
        ca_key, ca_cert = _load_ca()
        if not crl_path().exists():
            try:
                rebuild_crl([], reload=False, ca=(ca_key, ca_cert))
            except Exception:
                pass
        return ca_key, ca_cert
    if key_p.exists() != cert_p.exists():
        raise HTTPException(503, 'Incomplete PKI CA state; restore backup before proceeding')
    ca_key = _gen_rsa_key(3072)
    now = _now_utc()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=lifetime_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _atomic_bytes(key_p, _key_to_pem(ca_key), mode=0o600)
    _atomic_bytes(cert_p, _cert_to_pem(ca_cert), mode=0o644)
    try:
        rebuild_crl([], reload=False, ca=(ca_key, ca_cert))
    except Exception:
        pass
    return ca_key, ca_cert


def cert_metadata(pem_bytes: bytes) -> dict:
    cert = x509.load_pem_x509_certificate(pem_bytes)
    now = _now_utc()
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    no_exp = not_after.year >= 9999
    days_remaining = None if no_exp else int((not_after - now).total_seconds() // 86400)
    san_ips, san_dns, san_emails = [], [], []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_ips = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
        san_dns = list(san.get_values_for_type(x509.DNSName))
        san_emails = list(san.get_values_for_type(x509.RFC822Name))
    except x509.ExtensionNotFound:
        pass
    fp = cert.fingerprint(hashes.SHA256()).hex()
    colon_fp = ':'.join(fp[i:i + 2] for i in range(0, len(fp), 2)).upper()
    pub_key = cert.public_key()
    key_bits = getattr(pub_key, 'key_size', None)
    return {
        'subject': cert.subject.rfc4514_string(),
        'issuer': cert.issuer.rfc4514_string(),
        'serial': format(cert.serial_number, 'x'),
        'key_bits': key_bits,
        'not_before': not_before.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'not_after': not_after.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'no_expiration': no_exp,
        'days_remaining': days_remaining,
        'expired': False if no_exp else (now >= not_after),
        'san_ips': san_ips,
        'san_dns': san_dns,
        'san_emails': san_emails,
        'sha256_fingerprint': colon_fp,
    }


def ca_info() -> dict:
    p = ca_cert_path()
    if not p.exists():
        return {'present': False, 'has_private_key': ca_key_path().exists()}
    meta = cert_metadata(p.read_bytes())
    return {'present': True, 'has_private_key': ca_key_path().exists(), **meta}


def ca_pem() -> str:
    p = ca_cert_path()
    return p.read_text(encoding='utf-8') if p.exists() else ''


def server_info() -> dict:
    p = server_cert_path()
    if not p.exists():
        return {'present': False, 'has_private_key': server_key_path().exists()}
    meta = cert_metadata(p.read_bytes())
    return {'present': True, 'has_private_key': server_key_path().exists(), **meta}


def _build_san_entries(values):
    entries = []
    seen = set()
    for val in values:
        if not val or val in seen:
            continue
        seen.add(val)
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(val)))
            continue
        except ValueError:
            pass
        if '@' in val:
            entries.append(x509.RFC822Name(val))
        else:
            entries.append(x509.DNSName(val))
    return entries


def rotate_server_cert(public_ip: str = None, extra_sans=None, validity_days: int = 825) -> dict:
    """Issue a fresh server certificate signed by the existing CA and reload strongSwan creds."""
    if not isinstance(validity_days, int) or isinstance(validity_days, bool) or not 30 <= validity_days <= 1095:
        raise HTTPException(422, 'validity_days must be an integer 30..1095')
    from vpn import public_ip as default_pub
    addr = public_ip or default_pub()
    try:
        ipaddress.IPv4Address(addr)
    except ValueError:
        raise HTTPException(422, 'Invalid server public IPv4')
    sans = [addr]
    for item in (extra_sans or []):
        if not isinstance(item, str) or len(item) > 253:
            raise HTTPException(422, 'Invalid SAN entry')
        sans.append(validate_san(item))

    ca_key, ca_cert = ensure_ca()
    srv_key = _gen_rsa_key(3072)
    now = _now_utc()
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, addr)]))
        .issuer_name(ca_cert.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(_build_san_entries(sans)), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _atomic_bytes(server_key_path(), _key_to_pem(srv_key), mode=0o600)
    cert_bytes = _cert_to_pem(srv_cert)
    _atomic_bytes(server_cert_path(), cert_bytes, mode=0o644)
    reload_creds()
    return {'rotated': True, **cert_metadata(cert_bytes)}


def _resolve_leaf_expiry(validity_days, no_expiration: bool) -> datetime.datetime:
    if no_expiration:
        if _is_fips_mode():
            raise HTTPException(422, 'Sertifikat no_expiration tidak diizinkan saat VPNAAS_FIPS_MODE=1')
        return NO_EXPIRATION_UTC
    if not isinstance(validity_days, int) or isinstance(validity_days, bool) or not 1 <= validity_days <= 3650:
        raise HTTPException(422, 'validity_days must be an integer 1..3650 (or set no_expiration=true)')
    return _now_utc() + datetime.timedelta(days=validity_days)


def _sign_leaf_public_key(ca_key, ca_cert, public_key, common_name: str, san: str, target_type: str, not_after: datetime.datetime) -> bytes:
    now = _now_utc()
    # Clamp regular expiring leaf certs to the CA's own notAfter (leave explicit RFC 5280 no_expiration sentinel untouched).
    ca_not_after = ca_cert.not_valid_after_utc
    if not_after < NO_EXPIRATION_UTC and not_after > ca_not_after:
        not_after = ca_not_after
    ekus = [ExtendedKeyUsageOID.CLIENT_AUTH]
    if target_type == 'site':
        ekus.append(ExtendedKeyUsageOID.SERVER_AUTH)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=isinstance(public_key, rsa.RSAPublicKey),
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage(ekus), critical=False)
        .add_extension(x509.SubjectAlternativeName(_build_san_entries([san])), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return _cert_to_pem(cert)


def issue_leaf_cert(common_name: str, san: str, target_type: str = 'user', validity_days: int = 365, no_expiration: bool = False):
    """Issue a client or S2S site X.509 certificate (RSA-3072) signed by the gateway CA.

    Requires explicit `no_expiration=True` for RFC 5280 §4.1.2.5 non-expiring sentinel
    9999-12-31T23:59:59Z; `validity_days=0` is rejected with 422.
    """
    san = validate_san(san)
    not_after = _resolve_leaf_expiry(validity_days, bool(no_expiration))
    ca_key, ca_cert = ensure_ca()
    leaf_key = _gen_rsa_key(3072)
    cert_pem_bytes = _sign_leaf_public_key(ca_key, ca_cert, leaf_key.public_key(), common_name, san, target_type, not_after)
    key_pem_bytes = _key_to_pem(leaf_key)
    meta = cert_metadata(cert_pem_bytes)
    return cert_pem_bytes.decode('utf-8'), key_pem_bytes.decode('utf-8'), meta


def public_key_spki_der(pub_key) -> bytes:
    """Return canonical DER SubjectPublicKeyInfo bytes for public-key reuse comparison."""
    return pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def sign_csr(
    csr_pem: str,
    common_name: str,
    san: str,
    target_type: str = 'user',
    validity_days: int = 365,
    no_expiration: bool = False,
    existing_certs: list = None,
):
    """Sign a client-generated PEM CSR without ever creating or storing the private key on the server."""
    san = validate_san(san)
    not_after = _resolve_leaf_expiry(validity_days, bool(no_expiration))
    if not isinstance(csr_pem, str) or (
        'BEGIN CERTIFICATE REQUEST' not in csr_pem and 'BEGIN NEW CERTIFICATE REQUEST' not in csr_pem
    ):
        raise HTTPException(422, 'csr_pem harus berupa PEM Certificate Signing Request yang valid')
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode('utf-8'))
    except Exception:
        raise HTTPException(422, 'csr_pem tidak dapat diparsing')
    if not csr.is_signature_valid:
        raise HTTPException(422, 'Tanda tangan CSR tidak valid')
    pub_key = csr.public_key()
    _validate_public_key_strength(pub_key, label='CSR public key')
    ca_key, ca_cert = ensure_ca()
    csr_spki = public_key_spki_der(pub_key)
    if csr_spki == public_key_spki_der(ca_cert.public_key()):
        raise HTTPException(409, 'Public key CSR tidak boleh sama dengan kunci CA gateway')
    srv_p = server_cert_path()
    if srv_p.exists():
        try:
            srv_cert = x509.load_pem_x509_certificate(srv_p.read_bytes())
            if csr_spki == public_key_spki_der(srv_cert.public_key()):
                raise HTTPException(409, 'Public key CSR tidak boleh sama dengan kunci sertifikat server gateway')
        except HTTPException:
            raise
        except Exception:
            pass
    for existing in (existing_certs or []):
        if not existing.get('cert_pem'):
            continue
        try:
            ecert = x509.load_pem_x509_certificate(existing['cert_pem'].encode('utf-8'))
            if csr_spki == public_key_spki_der(ecert.public_key()):
                raise HTTPException(409, 'Public key CSR sudah pernah dipakai sertifikat lain (aktif/revoked); buat keypair baru')
        except HTTPException:
            raise
        except Exception:
            pass
    cert_pem_bytes = _sign_leaf_public_key(ca_key, ca_cert, pub_key, common_name, san, target_type, not_after)
    meta = cert_metadata(cert_pem_bytes)
    return cert_pem_bytes.decode('utf-8'), meta


def sync_peer_certs(certs_rows: list, active_cert_ids: set, prune: bool = True):
    """Write pinned per-peer X.509 leaf certificates to swanctl x509/peer-<id>.pem and optionally prune stale ones."""
    x509_dir = swanctl_dir() / 'x509'
    x509_dir.mkdir(parents=True, exist_ok=True)
    by_id = {c['id']: c for c in (certs_rows or [])}
    kept = set()
    for cid in sorted(active_cert_ids or ()):
        row = by_id.get(cid)
        if not row or row.get('revoked') or not row.get('cert_pem'):
            continue
        fname = peer_cert_filename(cid)
        target = x509_dir / fname
        data = row['cert_pem'].encode('utf-8')
        if not target.exists() or target.read_bytes() != data:
            _atomic_bytes(target, data, mode=0o644)
        kept.add(fname)
    if prune:
        for existing in x509_dir.glob('peer-*.pem'):
            if existing.name not in kept:
                try:
                    existing.unlink()
                except OSError:
                    pass


def build_pkcs12(cert_pem: str, key_pem: str, ca_cert_pem: str, friendly_name: str, passphrase: str = '') -> bytes:
    cert = x509.load_pem_x509_certificate(cert_pem.encode('utf-8'))
    key = serialization.load_pem_private_key(key_pem.encode('utf-8'), password=None)
    cas = [x509.load_pem_x509_certificate(ca_cert_pem.encode('utf-8'))] if ca_cert_pem else None
    if passphrase:
        pw_bytes = passphrase.encode('utf-8')
        try:
            enc = (
                serialization.PrivateFormat.PKCS12.encryption_builder()
                .kdf_rounds(200000)
                .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
                .hmac_hash(hashes.SHA256())
                .build(pw_bytes)
            )
        except Exception as exc:
            import sys
            print(f'[vpnaas-pki] PKCS#12 explicit PBESv2 builder unavailable ({exc}); falling back to BestAvailableEncryption', file=sys.stderr, flush=True)
            enc = serialization.BestAvailableEncryption(pw_bytes)
    else:
        enc = serialization.NoEncryption()
    return pkcs12.serialize_key_and_certificates(
        name=friendly_name.encode('utf-8'),
        key=key,
        cert=cert,
        cas=cas,
        encryption_algorithm=enc,
    )


def _next_crl_number() -> int:
    disk_next = 1
    p = crl_path()
    if p.exists():
        try:
            prev = x509.load_pem_x509_crl(p.read_bytes())
            ext = prev.extensions.get_extension_for_class(x509.CRLNumber)
            disk_next = int(ext.value.crl_number) + 1
        except Exception:
            pass
    try:
        from store import next_crl_number_db
        return next_crl_number_db(min_next=disk_next)
    except Exception:
        return disk_next


def rebuild_crl(revoked_rows: list, reload: bool = True, ca=None) -> bytes:
    """Regenerate X.509 CRL (with RFC 5280 CRLNumber) signed by CA and install into strongSwan x509crl/."""
    ca_key, ca_cert = ca if ca is not None else ensure_ca()
    now = _now_utc()
    crl_num = _next_crl_number()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=_crl_validity_days()))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(x509.CRLNumber(crl_num), critical=False)
    )
    for item in revoked_rows:
        serial_hex = item.get('serial')
        if not serial_hex:
            continue
        rev_at = now
        if item.get('revoked_at'):
            try:
                rev_at = datetime.datetime.fromisoformat(item['revoked_at'].replace('Z', '+00:00'))
            except ValueError:
                rev_at = now
        revoked_cert = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(serial_hex, 16))
            .revocation_date(rev_at)
            .build()
        )
        builder = builder.add_revoked_certificate(revoked_cert)
    crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    pem = crl.public_bytes(serialization.Encoding.PEM)
    _atomic_bytes(crl_path(), pem, mode=0o644)
    if reload:
        reload_creds()
    return pem


def ensure_fresh_crl(revoked_rows: list, renew_before_days: int = 7) -> bool:
    """Ensure CRL exists and refresh it automatically before nextUpdate approaches."""
    if not ca_key_path().exists() or not ca_cert_path().exists():
        return False
    eff_renew_days = min(renew_before_days, max(1, _crl_validity_days() - 1))
    p = crl_path()
    needs = not p.exists()
    if not needs:
        try:
            crl = x509.load_pem_x509_crl(p.read_bytes())
            nxt = crl.next_update_utc
            if nxt is None or (nxt - _now_utc()) < datetime.timedelta(days=eff_renew_days):
                needs = True
        except Exception:
            needs = True
    if needs:
        rebuild_crl(revoked_rows, reload=True)
        return True
    return False


def read_crl_pem() -> str:
    p = crl_path()
    return p.read_text(encoding='utf-8') if p.exists() else ''


def reload_creds():
    if os.environ.get('VPNAAS_DRY_RUN') == '1':
        return
    try:
        import vpn
        vpn.run(['swanctl', '--load-creds'], timeout=12)
    except Exception:
        # Let caller continue if daemon is restarting; full apply will also reload.
        pass
