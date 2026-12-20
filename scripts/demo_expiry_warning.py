from __future__ import annotations

import getpass
import json
import ssl
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pki.authority import ISSUING, LEAVES, PKI


def main() -> None:
    issuer_cert_path = ISSUING / "issuing-ca.pem"
    issuer_key_path = ISSUING / "private" / "issuing-key.pem"
    if not issuer_cert_path.exists() or not issuer_key_path.exists():
        raise SystemExit("PKI not found. Run setup_pki.ps1 first.")

    issuing_password = getpass.getpass("Issuing CA passphrase: ")
    leaf_password = getpass.getpass("New demo leaf-key passphrase: ")
    if len(leaf_password) < 12:
        raise SystemExit("Use a leaf passphrase of at least 12 characters.")

    issuer_cert = x509.load_pem_x509_certificate(issuer_cert_path.read_bytes())
    issuer_key = serialization.load_pem_private_key(
        issuer_key_path.read_bytes(), password=issuing_password.encode("utf-8")
    )

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dhrubotara Diagnostics Ltd."),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Expiry Warning Test"),
        x509.NameAttribute(NameOID.COMMON_NAME, "expiry-warning-demo.dhrubotara.test"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=20))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ), critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        .add_extension(
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier("https://localhost:8443/api/crl")],
                    relative_name=None, reasons=None, crl_issuer=None,
                )
            ]), critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
    )

    LEAVES.mkdir(parents=True, exist_ok=True)
    cert_path = LEAVES / "expiry-warning-demo.pem"
    key_path = LEAVES / "expiry-warning-demo-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(leaf_password.encode("utf-8")),
    ))
    print(f"Created test certificate: {cert_path}")
    print("Validity: 20 days (within the 30-day warning window).")

    context = ssl.create_default_context(cafile=str(PKI / "root-ca.pem"))
    url = "https://localhost:8443/api/cert-status"
    try:
        with urllib.request.urlopen(url, context=context, timeout=5) as response:
            rows = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        print("Certificate created, but live endpoint check could not run:", exc)
        print("Keep the server running, then visit https://localhost:8443/api/cert-status using the lab Python client.")
        return

    match = next((row for row in rows if row.get("file") == cert_path.name), None)
    if not match:
        raise SystemExit("FAIL: expiry-warning-demo certificate was not returned by /api/cert-status")
    print(json.dumps(match, indent=2))
    if match.get("expiry_warning") is not True:
        raise SystemExit("FAIL: expiry_warning was not true")
    print("PASS: expiry warning is active for a certificate with 20 days remaining.")


if __name__ == "__main__":
    main()
