from getpass import getpass
from pki.authority import ISSUING, _load_cert, _load_key

cert_path = ISSUING / "issuing-ca.pem"
key_path = ISSUING / "private" / "issuing-key.pem"

print("=== ISSUING CA DIAGNOSTIC ===")
print("Certificate exists:", cert_path.is_file())
print("Private key exists:", key_path.is_file())

try:
    cert = _load_cert(cert_path)
    print("Certificate loading: PASS")
except Exception as e:
    print("Certificate loading: FAIL", type(e).__name__)
    raise SystemExit(1)

password = getpass("Enter Issuing CA passphrase: ")

try:
    key = _load_key(key_path, password)
    print("Private key unlock: PASS")
except Exception as e:
    print("Private key unlock: FAIL")
    print("Error type:", type(e).__name__)
    print("Error details:", str(e))
    raise SystemExit(1)
finally:
    del password

matched = key.public_key().public_numbers() == cert.public_key().public_numbers()

print("Certificate and private key match:", matched)
print("OVERALL:", "PASS" if matched else "FAIL")
