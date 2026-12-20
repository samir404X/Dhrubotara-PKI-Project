from pathlib import Path
import pytest
from cryptography import x509
from pki.authority import ROOT, LEAVES, validate_leaf, issuance_approved, BRANCHES

pytestmark = pytest.mark.skipif(not (ROOT / "runtime" / "pki" / "root-ca.pem").exists(), reason="Run setup_pki.ps1 first")

@pytest.mark.parametrize("branch", sorted(BRANCHES))
def test_branch_certificate_has_client_auth(branch):
    cert = x509.load_pem_x509_certificate((LEAVES / f"branch-{branch}.pem").read_bytes())
    ok, reason = validate_leaf(cert, "client")
    assert ok, reason

def test_server_certificate_has_server_auth():
    cert = x509.load_pem_x509_certificate((LEAVES / "portal.pem").read_bytes())
    ok, reason = validate_leaf(cert, "server")
    assert ok, reason

def test_document_certificate_cannot_be_used_as_branch_client():
    cert = x509.load_pem_x509_certificate((LEAVES / "document-signer.pem").read_bytes())
    ok, reason = validate_leaf(cert, "client")
    assert not ok
    assert reason == "wrong_extended_key_usage"

def test_issuance_requires_two_approvers_and_callback():
    assert issuance_approved(["IT-OFFICER-1", "IT-OFFICER-2"], True)[0]
    assert not issuance_approved(["IT-OFFICER-1"], True)[0]
    assert not issuance_approved(["IT-OFFICER-1", "IT-OFFICER-2"], False)[0]

def test_branch_certificate_has_crl_distribution_point():
    cert = x509.load_pem_x509_certificate((LEAVES / "branch-mohammadpur.pem").read_bytes())
    points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    assert len(points) == 1
    assert "https://localhost:8443/api/crl" in points[0].full_name[0].value
