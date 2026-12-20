from datetime import datetime, timedelta, timezone
import json
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
import pki.authority as authority
from pki.authority import ROOT, PKI, ISSUING, LEAVES, validate_leaf

pytestmark = pytest.mark.skipif(not (PKI / "root-ca.pem").exists(), reason="Run setup_pki.ps1 first")


def test_expired_client_certificate_is_rejected():
    issuing = x509.load_pem_x509_certificate((ISSUING / "issuing-ca.pem").read_bytes())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "expired-test")]))
            .issuer_name(issuing.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=10)).not_valid_after(now - timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    ok, reason = validate_leaf(cert, "client")
    assert not ok
    assert reason == "certificate_expired_or_not_yet_valid"


def test_revoked_branch_certificate_is_rejected(monkeypatch, tmp_path):
    cert = x509.load_pem_x509_certificate((LEAVES / "branch-jatrabari.pem").read_bytes())
    revoked_file = tmp_path / "revoked.json"
    revoked_file.write_text(json.dumps([{"serial": format(cert.serial_number, "x"), "reason": "key_compromise"}]))
    monkeypatch.setattr(authority, "REVOCATION_FILE", revoked_file)
    ok, reason = validate_leaf(cert, "client")
    assert not ok
    assert reason == "certificate_revoked"


def test_revocation_database_unavailable_fails_closed(monkeypatch, tmp_path):
    cert = x509.load_pem_x509_certificate((LEAVES / "branch-mohammadpur.pem").read_bytes())
    monkeypatch.setattr(authority, "REVOCATION_FILE", tmp_path / "missing-revocations.json")
    ok, reason = validate_leaf(cert, "client")
    assert not ok
    assert reason == "revocation_status_unavailable"
