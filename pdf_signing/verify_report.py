from __future__ import annotations
import sys
from pathlib import Path
from pyhanko.keys import load_cert_from_pemder
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pki.authority import ROOT, PKI, ISSUING, LEAVES, _load_cert, certificate_is_revoked

path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "runtime" / "sample-report.signed.pdf"
if not path.exists():
    raise SystemExit(f"PDF not found: {path}")
root_cert = load_cert_from_pemder(str(PKI / "root-ca.pem"))
issuing_cert = load_cert_from_pemder(str(ISSUING / "issuing-ca.pem"))
current_signer_cert = _load_cert(LEAVES / "document-signer.pem")
if certificate_is_revoked(current_signer_cert):
    raise SystemExit("FLAG: document-signing certificate is revoked; do not accept reports signed by this key.")
with path.open("rb") as f:
    reader = PdfFileReader(f)
    if not reader.embedded_signatures:
        raise SystemExit("FAIL: no embedded PDF signature found")
    vc = ValidationContext(trust_roots=[root_cert], other_certs=[issuing_cert], allow_fetching=False)
    all_valid = True
    for sig in reader.embedded_signatures:
        status = validate_pdf_signature(sig, vc)
        valid = bool(status.bottom_line)
        all_valid = all_valid and valid
        print({"field": sig.field_name, "valid": valid, "details": status.pretty_print_details()})
    if not all_valid:
        raise SystemExit(1)
print("PASS: PDF signature cryptographically validates against the lab trust root.")
