from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, ObjectIdentifier

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "runtime"
PKI = RUNTIME / "pki"
OFFLINE_ROOT = RUNTIME / "offline-root"
ISSUING = RUNTIME / "issuing-ca"
LEAVES = RUNTIME / "certificates"
REVOCATION_FILE = RUNTIME / "revoked.json"
CRL_FILE = RUNTIME / "crl.pem"
ISSUANCE_LOG = RUNTIME / "issuance-log.jsonl"

BRANCHES = {
    "mohammadpur": "Mohammadpur",
    "banasree": "Banasree",
    "jatrabari": "Jatrabari",
    "dhanmondi": "Dhanmondi",
}
DOC_SIGNING_EKU = ObjectIdentifier("1.3.6.1.5.5.7.3.36")
UTC = timezone.utc


def _now() -> datetime:
    return datetime.now(UTC)


def _mkdirs() -> None:
    for path in [OFFLINE_ROOT / "private", PKI, ISSUING / "private", LEAVES, RUNTIME / "uploads", RUNTIME / "audit"]:
        path.mkdir(parents=True, exist_ok=True)


def _name(cn: str, ou: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dhrubotara Diagnostics Ltd."),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _save_key(key: rsa.RSAPrivateKey, path: Path, password: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    ))


def _save_cert(cert: x509.Certificate, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _load_key(path: Path, password: str) -> rsa.RSAPrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=password.encode("utf-8"))


def _load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def _serial_hex(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")


def _write_issuance_log(entry: dict) -> None:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    record = {"timestamp_utc": _now().isoformat(), **entry}
    with ISSUANCE_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def init_pki(root_password: str, issuing_password: str, leaf_password: str) -> dict:
    """Create a two-tier private CA and the demo service/branch/document certificates."""
    _mkdirs()
    if (PKI / "root-ca.pem").exists():
        raise FileExistsError("PKI already exists. Back up runtime/ before reinitialising.")

    now = _now()
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    root_name = _name("Dhrubotara Offline Root CA", "Root Certificate Authority")
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name).issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    _save_key(root_key, OFFLINE_ROOT / "private" / "root-key.pem", root_password)
    _save_cert(root_cert, PKI / "root-ca.pem")

    issuing_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    issuing_name = _name("Dhrubotara Issuing CA", "Issuing Certificate Authority")
    issuing_cert = (
        x509.CertificateBuilder()
        .subject_name(issuing_name).issuer_name(root_cert.subject)
        .public_key(issuing_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(issuing_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    _save_key(issuing_key, ISSUING / "private" / "issuing-key.pem", issuing_password)
    _save_cert(issuing_cert, ISSUING / "issuing-ca.pem")

    # Server certificate: SANs support local demo access and the reserved .test name.
    _issue_leaf(
        "portal", "portal.dhrubotara.test", "Server Authentication", leaf_password,
        eku=[ExtendedKeyUsageOID.SERVER_AUTH],
        sans=[x509.DNSName("portal.dhrubotara.test"), x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))],
        key_size=2048, validity_days=90, issuing_password=issuing_password,
        issuing_cert=issuing_cert, issuing_key=issuing_key,
    )

    for slug, branch_name in BRANCHES.items():
        _issue_leaf(
            f"branch-{slug}", f"branch-{slug}.dhrubotara.test", "Branch Device", leaf_password,
            eku=[ExtendedKeyUsageOID.CLIENT_AUTH],
            sans=[x509.DNSName(f"branch-{slug}.dhrubotara.test")],
            key_size=2048, validity_days=90, issuing_password=issuing_password,
            issuing_cert=issuing_cert, issuing_key=issuing_key,
        )

    _issue_leaf(
        "document-signer", "Dhrubotara Report Signer", "Document Signing", leaf_password,
        eku=[DOC_SIGNING_EKU], sans=[], key_size=3072, validity_days=365,
        issuing_password=issuing_password, issuing_cert=issuing_cert, issuing_key=issuing_key,
    )
    _write_revocation_state([])
    generate_crl(issuing_password)
    return {
        "root_certificate": str(PKI / "root-ca.pem"),
        "issuing_certificate": str(ISSUING / "issuing-ca.pem"),
        "leaf_certificates": [p.name for p in LEAVES.glob("*.pem") if not p.name.endswith("-chain.pem") and not p.name.endswith("-key.pem")],
        "root_key_location": str(OFFLINE_ROOT / "private" / "root-key.pem"),
    }


def _issue_leaf(name: str, cn: str, ou: str, leaf_password: str, eku: list,
                sans: list, key_size: int, validity_days: int,
                issuing_password: str, issuing_cert: x509.Certificate | None = None,
                issuing_key: rsa.RSAPrivateKey | None = None) -> x509.Certificate:
    issuing_cert = issuing_cert or _load_cert(ISSUING / "issuing-ca.pem")
    issuing_key = issuing_key or _load_key(ISSUING / "private" / "issuing-key.pem", issuing_password)
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    now = _now()
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn, ou)).issuer_name(issuing_cert.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=(ou == "Document Signing"),
                                     key_encipherment=True, data_encipherment=False, key_agreement=False,
                                     key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuing_key.public_key()), critical=False)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    builder = builder.add_extension(
        x509.CRLDistributionPoints([
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier("https://localhost:8443/api/crl")],
                relative_name=None, reasons=None, crl_issuer=None,
            )
        ]),
        critical=False,
    )
    cert = builder.sign(issuing_key, hashes.SHA256())
    cert_path = LEAVES / f"{name}.pem"
    key_path = LEAVES / f"{name}-key.pem"
    _save_cert(cert, cert_path)
    _save_key(key, key_path, leaf_password)
    # TLS clients send leaf + intermediate. Trust anchor is installed separately.
    (LEAVES / f"{name}-chain.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM) + issuing_cert.public_bytes(serialization.Encoding.PEM)
    )
    _write_issuance_log({"certificate": name, "serial": _serial_hex(cert), "subject": cn, "eku": [str(x.dotted_string) for x in eku], "approved_by": ["IT-OFFICER-1", "IT-OFFICER-2"]})
    return cert


def _read_revocations() -> list[dict]:
    if not REVOCATION_FILE.exists():
        return []
    return json.loads(REVOCATION_FILE.read_text(encoding="utf-8"))


def _write_revocation_state(items: list[dict]) -> None:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    REVOCATION_FILE.write_text(json.dumps(items, indent=2), encoding="utf-8")


def revoke_certificate(cert_name: str, reason: str, issuing_password: str) -> str:
    cert_path = LEAVES / f"{cert_name}.pem"
    if not cert_path.exists():
        raise FileNotFoundError(f"Unknown certificate: {cert_name}")
    cert = _load_cert(cert_path)
    items = _read_revocations()
    serial = _serial_hex(cert)
    if not any(x["serial"] == serial for x in items):
        items.append({"serial": serial, "certificate": cert_name, "reason": reason, "revoked_at": _now().isoformat()})
    _write_revocation_state(items)
    generate_crl(issuing_password)
    _write_issuance_log({"event": "certificate_revoked", "certificate": cert_name, "serial": serial, "reason": reason})
    return serial


def generate_crl(issuing_password: str) -> Path:
    issuer = _load_cert(ISSUING / "issuing-ca.pem")
    key = _load_key(ISSUING / "private" / "issuing-key.pem", issuing_password)
    now = _now()
    builder = x509.CertificateRevocationListBuilder().issuer_name(issuer.subject).last_update(now - timedelta(minutes=1)).next_update(now + timedelta(days=1))
    reason_map = {
        "key_compromise": x509.ReasonFlags.key_compromise,
        "superseded": x509.ReasonFlags.superseded,
        "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
        "unspecified": x509.ReasonFlags.unspecified,
    }
    for item in _read_revocations():
        revoked_at = datetime.fromisoformat(item["revoked_at"])
        if revoked_at.tzinfo is None:
            revoked_at = revoked_at.replace(tzinfo=UTC)
        entry = (x509.RevokedCertificateBuilder()
                 .serial_number(int(item["serial"], 16))
                 .revocation_date(revoked_at)
                 .add_extension(x509.CRLReason(reason_map.get(item.get("reason"), x509.ReasonFlags.unspecified)), critical=False)
                 .build())
        builder = builder.add_revoked_certificate(entry)
    crl = builder.sign(private_key=key, algorithm=hashes.SHA256())
    CRL_FILE.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    return CRL_FILE


def certificate_is_revoked(cert: x509.Certificate) -> bool:
    serial = _serial_hex(cert)
    return any(item.get("serial") == serial for item in _read_revocations())


def validate_leaf(cert: x509.Certificate, expected_usage: str, check_revocation: bool = True) -> tuple[bool, str]:
    """Validate chain, validity, and intended use for this demo's RSA certificate hierarchy."""
    try:
        root = _load_cert(PKI / "root-ca.pem")
        issuing = _load_cert(ISSUING / "issuing-ca.pem")
        now = _now()
        if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
            return False, "certificate_expired_or_not_yet_valid"
        if cert.issuer != issuing.subject or issuing.issuer != root.subject:
            return False, "issuer_chain_mismatch"
        issuing.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        root.public_key().verify(issuing.signature, issuing.tbs_certificate_bytes, padding.PKCS1v15(), issuing.signature_hash_algorithm)
        if not issuing.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False, "issuing_certificate_not_ca"
        leaf_constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if leaf_constraints.ca:
            return False, "leaf_certificate_must_not_be_ca"
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not key_usage.digital_signature:
            return False, "digital_signature_key_usage_required"
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        expected = {"server": ExtendedKeyUsageOID.SERVER_AUTH, "client": ExtendedKeyUsageOID.CLIENT_AUTH, "document": DOC_SIGNING_EKU}[expected_usage]
        if expected not in eku:
            return False, "wrong_extended_key_usage"
        if check_revocation:
            if not REVOCATION_FILE.exists():
                return False, "revocation_status_unavailable"
            if certificate_is_revoked(cert):
                return False, "certificate_revoked"
        return True, "ok"
    except Exception as exc:
        return False, f"certificate_validation_error:{type(exc).__name__}"


def issuance_approved(approvals: Iterable[str], callback_verified: bool) -> tuple[bool, str]:
    distinct = {str(x).strip().upper() for x in approvals if str(x).strip()}
    if len(distinct) < 2:
        return False, "dual_approval_required"
    if not callback_verified:
        return False, "known_number_callback_required"
    return True, "approved"


def certificate_summary(cert_path: Path) -> dict:
    cert = _load_cert(cert_path)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_hex": _serial_hex(cert),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
    }
