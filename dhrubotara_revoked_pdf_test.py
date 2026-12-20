"""Authorized synthetic lab test: separate signing certificate, permanent revocation."""
import argparse
import getpass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pki import authority as ca


def load_issuer(password):
    cert = ca._load_cert(ca.ISSUING / 'issuing-ca.pem')
    key = ca._load_key(ca.ISSUING / 'private' / 'issuing-key.pem', password)
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    if cert.public_key().public_bytes(enc, fmt) != key.public_key().public_bytes(enc, fmt):
        raise SystemExit('Issuing key does not match certificate; no changes made.')
    if not ca.REVOCATION_FILE.is_file():
        raise SystemExit('Revocation database missing; no changes made.')
    ca._read_revocations()
    return cert, key


def issue():
    source = ca.RUNTIME / 'sample-report.pdf'
    if not source.is_file():
        raise SystemExit('Unsigned synthetic sample missing.')
    if input('Authorized lab issuance? Type YES: ') != 'YES':
        raise SystemExit('Cancelled.')
    password = getpass.getpass('Issuing CA passphrase: ')
    issuer, issuer_key = load_issuer(password)
    leaf_password = getpass.getpass('New test signer passphrase (12+ characters): ')
    repeat_password = getpass.getpass('Repeat test signer passphrase: ')
    if len(leaf_password) < 12:
        raise SystemExit('Passphrase must have at least 12 characters; no certificate issued.')
    if leaf_password != repeat_password:
        raise SystemExit('Passphrases do not match; no certificate issued.')
    name = 'document-signer-test-' + datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')
    target = ca.RUNTIME / (name + '.signed.pdf')
    for path in [target, ca.LEAVES / (name + '.pem'), ca.LEAVES / (name + '-key.pem')]:
        if path.exists():
            raise SystemExit('Test file already exists; no overwrite.')
    cert = ca._issue_leaf(name, name + '.dhrubotara.test', 'Document Signing', leaf_password,
                          eku=[ca.DOC_SIGNING_EKU], sans=[], key_size=3072, validity_days=365,
                          issuing_password=password, issuing_cert=issuer, issuing_key=issuer_key)
    print('TEST CERTIFICATE:', name, flush=True)
    print('SERIAL:', format(cert.serial_number, 'x'), flush=True)
    signer = signers.SimpleSigner.load(key_file=str(ca.LEAVES / (name + '-key.pem')),
                                       cert_file=str(ca.LEAVES / (name + '.pem')),
                                       ca_chain_files=[str(ca.ISSUING / 'issuing-ca.pem')],
                                       key_passphrase=leaf_password.encode('utf-8'))
    if signer is None:
        raise SystemExit('Test signing key could not be loaded.')
    with source.open('rb') as src:
        result = signers.PdfSigner(signers.PdfSignatureMetadata(field_name='DhrubotaraSignature'),
                                  signer=signer,
                                  new_field_spec=SigFieldSpec(sig_field_name='DhrubotaraSignature')).sign_pdf(IncrementalPdfFileWriter(src))
    data = result if isinstance(result, bytes) else result.getvalue()
    with target.open('xb') as out:
        out.write(data)
    print('SIGNED TEST PDF:', target)
    print('Upload this PDF to the dashboard and verify BEFORE revocation.')
    print('Revocation command (after recording PASS):')
    print(r'.\.venv\Scripts\python.exe .\dhrubotara_revoked_pdf_test.py revoke ' + name)


def revoke(name):
    import re
    if not re.fullmatch(r'document-signer-test-[0-9]{20}', name):
        raise SystemExit('Only a dedicated test signer can be revoked by this script.')
    path = ca.LEAVES / (name + '.pem')
    cert = ca._load_cert(path)
    if cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value != name + '.dhrubotara.test':
        raise SystemExit('Test certificate identity mismatch.')
    ok, reason = ca.validate_leaf(cert, 'document')
    if not ok and reason != 'certificate_revoked':
        raise SystemExit('Unexpected test certificate status: ' + reason)
    if input('Permanently revoke ONLY this test signer? Type REVOKE: ') != 'REVOKE':
        raise SystemExit('Cancelled.')
    password = getpass.getpass('Issuing CA passphrase: ')
    issuer, _ = load_issuer(password)
    serial = ca.revoke_certificate(name, 'cessation_of_operation', password)
    crl = x509.load_pem_x509_crl(ca.CRL_FILE.read_bytes())
    if not crl.is_signature_valid(issuer.public_key()) or crl.get_revoked_certificate_by_serial_number(cert.serial_number) is None:
        raise SystemExit('CRL verification failed. Inspect local revocation state; do not undo revocation.')
    if ca.validate_leaf(cert, 'document') != (False, 'certificate_revoked'):
        raise SystemExit('Revocation policy verification failed.')
    print('TEST SIGNER REVOKED:', serial)
    print('Signed CRL verified; test signer present in CRL.')
    print('Upload the SAME signed test PDF again. Expected: certificate_revoked.')
    for n, usage in [('document-signer', 'document'), ('branch-jatrabari', 'client')]:
        print(n, ca.validate_leaf(ca._load_cert(ca.LEAVES / (n + '.pem')), usage))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    sub.add_parser('issue')
    r = sub.add_parser('revoke'); r.add_argument('name')
    args = parser.parse_args()
    issue() if args.mode == 'issue' else revoke(args.name)
