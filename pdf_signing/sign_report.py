from __future__ import annotations
import getpass
from pathlib import Path
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pki.authority import ROOT, LEAVES, ISSUING

source = ROOT / "runtime" / "sample-report.pdf"
target = ROOT / "runtime" / "sample-report.signed.pdf"
if not source.exists():
    raise SystemExit("Run: python pdf_signing/create_sample.py")
password = getpass.getpass("Document-signing private-key passphrase: ")
signer = signers.SimpleSigner.load(
    key_file=str(LEAVES / "document-signer-key.pem"),
    cert_file=str(LEAVES / "document-signer.pem"),
    ca_chain_files=[str(ISSUING / "issuing-ca.pem")],
    key_passphrase=password.encode("utf-8"),
)
with source.open("rb") as inf:
    writer = IncrementalPdfFileWriter(inf)
    pdf_signer = signers.PdfSigner(
        signers.PdfSignatureMetadata(field_name="DhrubotaraSignature"),
        signer=signer,
        new_field_spec=SigFieldSpec(sig_field_name="DhrubotaraSignature"),
    )
    result = pdf_signer.sign_pdf(writer)
    if isinstance(result, bytes):
        target.write_bytes(result)
    else:
        target.write_bytes(result.getvalue())
print(f"Signed PDF created: {target}")
