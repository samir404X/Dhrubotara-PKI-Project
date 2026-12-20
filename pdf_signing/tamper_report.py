from pathlib import Path
from pki.authority import ROOT

source = ROOT / "runtime" / "sample-report.signed.pdf"
target = ROOT / "runtime" / "sample-report.tampered.pdf"
if not source.exists():
    raise SystemExit("Run sign_report.py first")
data = source.read_bytes()
needle = b"Demonstration data only"
replacement = b"Altered result data!!!!"  # same byte length, preserving PDF stream length
if len(needle) != len(replacement):
    raise SystemExit("Internal replacement length mismatch")
if needle not in data:
    raise SystemExit("Expected uncompressed report text not found; recreate the sample report")
target.write_bytes(data.replace(needle, replacement, 1))
print(f"Tampered copy created: {target}")
print("Now run: python pdf_signing/verify_report.py runtime/sample-report.tampered.pdf (must fail)")
