import json
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from pki.authority import ROOT, LEAVES, BRANCHES

pytestmark = pytest.mark.skipif(not (ROOT / "runtime" / "pki" / "root-ca.pem").exists(), reason="Run setup_pki.ps1 first")


def _der(name):
    cert = x509.load_pem_x509_certificate((LEAVES / f"{name}.pem").read_bytes())
    return cert.public_bytes(serialization.Encoding.DER)


def test_portal_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json["status"] == "ok"


def test_upload_without_certificate_rejected(client):
    response = client.post("/api/branch/upload", json={"sample_id": "SYN-001"})
    assert response.status_code == 401


def test_valid_mohammadpur_branch_upload_accepted(client):
    response = client.post("/api/branch/upload", json={"sample_id": "SYN-MOH-001", "synthetic": True},
                           environ_overrides={"SSL_CLIENT_CERT_DER": _der("branch-mohammadpur")})
    assert response.status_code == 201
    assert response.json["branch"] == "mohammadpur"


def test_document_signing_certificate_rejected_for_upload(client):
    response = client.post("/api/branch/upload", json={"sample_id": "SYN-001"},
                           environ_overrides={"SSL_CLIENT_CERT_DER": _der("document-signer")})
    assert response.status_code == 403
    assert response.json["reason"] == "wrong_extended_key_usage"


def test_nid_field_rejected_for_synthetic_demo(client):
    response = client.post("/api/branch/upload", json={"sample_id": "SYN-001", "nid": "not-real"},
                           environ_overrides={"SSL_CLIENT_CERT_DER": _der("branch-banasree")})
    assert response.status_code == 400


def test_ai_urgent_request_without_dual_approval_blocked(client):
    response = client.post("/api/admin/issuance-request", json={"requester": "urgent-manager", "approvals": ["IT-OFFICER-1"], "callback_verified": False})
    assert response.status_code == 403
    assert response.json["status"] == "blocked"


def test_ai_request_with_two_approvals_and_callback_allowed(client):
    response = client.post("/api/admin/issuance-request", json={"requester": "authorized-demo", "approvals": ["IT-OFFICER-1", "IT-OFFICER-2"], "callback_verified": True})
    assert response.status_code == 200


def test_revoked_branch_upload_is_rejected_and_not_stored(client, monkeypatch, tmp_path):
    import json
    import pki.authority as authority
    from pki.authority import RUNTIME
    cert = x509.load_pem_x509_certificate((LEAVES / "branch-banasree.pem").read_bytes())
    revoked_file = tmp_path / "revoked.json"
    revoked_file.write_text(json.dumps([{"serial": format(cert.serial_number, "x"), "reason": "key_compromise"}]))
    monkeypatch.setattr(authority, "REVOCATION_FILE", revoked_file)
    upload_dir = RUNTIME / "uploads"
    before = set(upload_dir.glob("*.json")) if upload_dir.exists() else set()
    response = client.post("/api/branch/upload", json={"sample_id": "SYN-BAN-REVOKED"},
                           environ_overrides={"SSL_CLIENT_CERT_DER": _der("branch-banasree")})
    after = set(upload_dir.glob("*.json")) if upload_dir.exists() else set()
    assert response.status_code == 403
    assert response.json["reason"] == "certificate_revoked"
    assert after == before


def test_untrusted_certificate_rejected(client):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import hashes
    from datetime import datetime, timedelta, timezone
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "rogue-branch")])
    rogue = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
             .not_valid_after(now + timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
             .sign(key, hashes.SHA256()))
    der = rogue.public_bytes(serialization.Encoding.DER)
    response = client.post("/api/branch/upload", json={"sample_id": "SYN-ROGUE"},
                           environ_overrides={"SSL_CLIENT_CERT_DER": der})
    assert response.status_code == 403
    assert response.json["reason"] == "issuer_chain_mismatch"
