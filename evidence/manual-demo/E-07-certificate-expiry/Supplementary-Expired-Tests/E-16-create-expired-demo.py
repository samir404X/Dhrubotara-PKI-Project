from pathlib import Path
from datetime import datetime, timedelta, timezone
from getpass import getpass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509.oid import ExtendedKeyUsageOID

from pki.authority import (
    LEAVES, ISSUING,
    _load_cert, _load_key, _name,
    _save_cert, _save_key, _write_issuance_log,
    certificate_is_revoked
)

name = "e16-expired-demo"

cert_path = LEAVES / f"{name}.pem"
key_path = LEAVES / f"{name}-key.pem"
chain_path = LEAVES / f"{name}-chain.pem"

if any(p.exists() for p in [cert_path, key_path, chain_path]):
    raise SystemExit("STOP: Target file already exists. No files overwritten.")

print("E-16 EXPIRED CERTIFICATE GENERATION")

issuing_password = getpass("Issuing CA passphrase: ")
issuing_cert = _load_cert(ISSUING / "issuing-ca.pem")
issuing_key = _load_key(
    ISSUING / "private" / "issuing-key.pem",
    issuing_password
)

password1 = getpass("New demo private key passphrase (minimum 12 characters): ")
password2 = getpass("Confirm new private key passphrase: ")

if len(password1) < 12 or password1 != password2:
    raise SystemExit("ERROR: Passphrase too short or confirmation mismatch.")

key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

now = datetime.now(timezone.utc).replace(microsecond=0)

not_before = now - timedelta(days=40)
not_after = now - timedelta(days=10)

builder = (
    x509.CertificateBuilder()
    .subject_name(_name(
        "e16-expired-demo.dhrubotara.test",
        "Expiry Test"
    ))
    .issuer_name(issuing_cert.subject)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(not_before)
    .not_valid_after(not_after)
    .add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True
    )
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
            decipher_only=False
        ),
        critical=True
    )
    .add_extension(
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
        critical=False
    )
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
        critical=False
    )
    .add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(
            issuing_key.public_key()
        ),
        critical=False
    )
    .add_extension(
        x509.CRLDistributionPoints([
            x509.DistributionPoint(
                full_name=[
                    x509.UniformResourceIdentifier(
                        "https://localhost:8443/api/crl"
                    )
                ],
                relative_name=None,
                reasons=None,
                crl_issuer=None
            )
        ]),
        critical=False
    )
)

cert = builder.sign(issuing_key, hashes.SHA256())

# Verify Issuing CA signature
issuing_cert.public_key().verify(
    cert.signature,
    cert.tbs_certificate_bytes,
    padding.PKCS1v15(),
    cert.signature_hash_algorithm
)

_save_cert(cert, cert_path)
_save_key(key, key_path, password1)

chain_path.write_bytes(
    cert.public_bytes(serialization.Encoding.PEM)
    + issuing_cert.public_bytes(serialization.Encoding.PEM)
)

revoked = certificate_is_revoked(cert)

if revoked:
    raise SystemExit("ERROR: Unexpected revoked status.")

serial = format(cert.serial_number, "x")

_write_issuance_log({
    "event": "e16_expired_demo_created",
    "certificate": name,
    "serial": serial,
    "test_only": True,
    "not_before": not_before.isoformat(),
    "not_after": not_after.isoformat()
})

report = [
    "E-16 EXPIRED DEMO CERTIFICATE CREATION",
    "Result: PASS",
    f"Certificate: {name}",
    f"Serial: {serial}",
    f"Issuer: {cert.issuer.rfc4514_string()}",
    f"Not Before: {not_before.isoformat()}",
    f"Not After: {not_after.isoformat()}",
    f"Expired: {now > not_after}",
    f"Revoked: {revoked}",
    "Issuing CA signature: VALID",
    "Private key: ENCRYPTED",
    "Chain: LEAF + ISSUING CA",
    "Test-only certificate: YES"
]

report_path = Path(
    "evidence/manual-demo/E-16-certificate-expiry/"
    "E-16-expired-certificate-creation.txt"
)

report_path.write_text(
    "\n".join(report) + "\n",
    encoding="utf-8"
)

print("\n".join(report))
print("\nEvidence saved:", report_path)
