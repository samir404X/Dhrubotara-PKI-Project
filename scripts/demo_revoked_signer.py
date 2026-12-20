from __future__ import annotations

import getpass
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from pki.authority import LEAVES, RUNTIME, REVOCATION_FILE, CRL_FILE, _load_cert, generate_crl


def main() -> int:
    signed_pdf = RUNTIME / "sample-report.signed.pdf"
    signer_cert_path = LEAVES / "document-signer.pem"
    if not signed_pdf.exists():
        raise SystemExit("Signed PDF not found. Run .\\run_pdf_demo.ps1 first.")
    if not signer_cert_path.exists():
        raise SystemExit("Document signer certificate not found. Run setup_pki.ps1 first.")

    password = getpass.getpass("Issuing CA passphrase (temporary CRL update): ")
    signer_cert = _load_cert(signer_cert_path)
    serial = format(signer_cert.serial_number, "x")

    old_revocations = REVOCATION_FILE.read_bytes() if REVOCATION_FILE.exists() else None
    old_crl = CRL_FILE.read_bytes() if CRL_FILE.exists() else None
    test_result = False
    try:
        items = json.loads(old_revocations.decode("utf-8")) if old_revocations else []
        if not any(str(item.get("serial", "")).lower() == serial.lower() for item in items):
            items.append({
                "serial": serial,
                "certificate": "document-signer",
                "reason": "key_compromise",
                "revoked_at": datetime.now(timezone.utc).isoformat(),
            })
        REVOCATION_FILE.parent.mkdir(parents=True, exist_ok=True)
        REVOCATION_FILE.write_text(json.dumps(items, indent=2), encoding="utf-8")
        generate_crl(password)

        result = subprocess.run(
            [sys.executable, "-m", "pdf_signing.verify_report", str(signed_pdf)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )
        combined = (result.stdout or "") + (result.stderr or "")
        print(combined.strip())
        test_result = (
            result.returncode != 0
            and "document-signing certificate is revoked" in combined
        )
        if not test_result:
            print("FAIL: verifier did not flag the revoked document-signing certificate.")
            return 1
        print("PASS: a PDF signed before revocation is flagged after its signing certificate is revoked.")
        return 0
    finally:
        # Restore the lab's original revocation database and CRL (Jatrabari remains revoked).
        if old_revocations is None:
            REVOCATION_FILE.unlink(missing_ok=True)
        else:
            REVOCATION_FILE.write_bytes(old_revocations)
        if old_crl is None:
            CRL_FILE.unlink(missing_ok=True)
        else:
            CRL_FILE.write_bytes(old_crl)
        print("Original revocation database and CRL restored; existing Jatrabari revocation is preserved.")


if __name__ == "__main__":
    raise SystemExit(main())
