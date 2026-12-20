from pathlib import Path
from getpass import getpass
from datetime import datetime, timezone
import json

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

from pki.authority import (
    _issue_leaf, _load_cert, _serial_hex,
    issuance_approved, ISSUING, PKI, LEAVES,
    ISSUANCE_LOG
)

name = "e14-manual-grant-demo"
cn = name + ".dhrubotara.test"

evidence_dir = Path("evidence/manual-demo/E-14-certificate-grant")
evidence_dir.mkdir(parents=True, exist_ok=True)

targets = [
    LEAVES / f"{name}.pem",
    LEAVES / f"{name}-key.pem",
    LEAVES / f"{name}-chain.pem"
]

if any(p.exists() for p in targets):
    raise SystemExit("STOP: Target file exists. No overwrite allowed.")

# Academic demonstration approval gate.
approvals = ["IT-OFFICER-1", "IT-OFFICER-2"]
callback_verified = True

approved, reason = issuance_approved(approvals, callback_verified)

if not approved:
    raise SystemExit("ISSUANCE BLOCKED: " + reason)

print("DEMO APPROVAL GATE: PASS")
print("Two distinct demo approver IDs verified.")
print("Callback flag: SIMULATED, not a real phone callback.")

issuing_pw = getpass("Issuing CA passphrase: ")
leaf_pw = getpass("New E-14 private key passphrase (minimum 12 characters): ")

if len(leaf_pw) < 12:
    raise SystemExit("Private key passphrase must be at least 12 characters.")

issuing_cert = _load_cert(ISSUING / "issuing-ca.pem")
root_cert = _load_cert(PKI / "root-ca.pem")

# Issue new synthetic certificate.
cert = _issue_leaf(
    name,
    cn,
    "Manual Grant Demo",
    leaf_pw,
    eku=[ExtendedKeyUsageOID.CLIENT_AUTH],
    sans=[x509.DNSName(cn)],
    key_size=2048,
    validity_days=30,
    issuing_password=issuing_pw,
    issuing_cert=issuing_cert
)

# Verify leaf signature using Issuing CA public key.
issuer_key = issuing_cert.public_key()

if not isinstance(issuer_key, rsa.RSAPublicKey):
    raise TypeError("Unexpected Issuing CA public key")

issuer_key.verify(
    cert.signature,
    cert.tbs_certificate_bytes,
    padding.PKCS1v15(),
    cert.signature_hash_algorithm
)

# Verify Issuing CA signature using Root CA public key.
root_key = root_cert.public_key()

root_key.verify(
    issuing_cert.signature,
    issuing_cert.tbs_certificate_bytes,
    padding.PKCS1v15(),
    issuing_cert.signature_hash_algorithm
)

now = datetime.now(timezone.utc)

issuer_match = cert.issuer == issuing_cert.subject
root_match = issuing_cert.issuer == root_cert.subject
validity_ok = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc

eku = cert.extensions.get_extension_for_class(
    x509.ExtendedKeyUsage
).value

eku_ok = ExtendedKeyUsageOID.CLIENT_AUTH in eku

key_bytes = (LEAVES / f"{name}-key.pem").read_bytes()
encrypted = b"BEGIN ENCRYPTED PRIVATE KEY" in key_bytes

chain_bytes = (LEAVES / f"{name}-chain.pem").read_bytes()
chain_ok = chain_bytes.count(b"-----BEGIN CERTIFICATE-----") == 2

serial = _serial_hex(cert)

log_entries = [
    json.loads(line)
    for line in ISSUANCE_LOG.read_text(encoding="utf-8").splitlines()
    if line.strip()
]

log_ok = any(
    row.get("certificate") == name
    and row.get("serial") == serial
    for row in log_entries
)

checks = {
    "Issuer matches Issuing CA": issuer_match,
    "Issuing CA signed leaf certificate": True,
    "Root CA signed Issuing CA": True,
    "Certificate currently valid": validity_ok,
    "Client Authentication EKU": eku_ok,
    "Private key encrypted": encrypted,
    "Certificate chain contains two certificates": chain_ok,
    "Issuance log updated": log_ok
}

lines = [
    "E-14: MANUAL CERTIFICATE GRANT",
    "Timestamp UTC: " + now.isoformat(),
    "Certificate: " + name,
    "Subject: " + cert.subject.rfc4514_string(),
    "Issuer: " + cert.issuer.rfc4514_string(),
    "Serial: " + serial,
    "SHA256 fingerprint: " + cert.fingerprint(hashes.SHA256()).hex(),
    "Valid from: " + cert.not_valid_before_utc.isoformat(),
    "Valid until: " + cert.not_valid_after_utc.isoformat(),
    "",
    "VERIFICATION RESULTS:"
]

for label, result in checks.items():
    lines.append(f"{label}: {'PASS' if result else 'FAIL'}")

lines.extend([
    "",
    "APPROVAL LIMITATION:",
    "Demo approval gate was checked before calling _issue_leaf.",
    "Callback was simulated, not independently verified.",
    "_issue_leaf itself does not enforce the approval gate.",
    "Its approved_by log field is hardcoded.",
    "",
    "OVERALL: " + ("PASS" if all(checks.values()) else "FAIL")
])

report = evidence_dir / "E-14-issuance-verification.txt"
report.write_text("\n".join(lines) + "\n", encoding="utf-8")

print("\n".join(lines))
print("\nEvidence saved:", report)
