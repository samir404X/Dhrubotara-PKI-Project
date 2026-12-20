"""Run while app.server is running. Checks a valid TLS 1.2+ handshake and that TLS 1.0 is refused where the local OpenSSL build permits the client attempt."""
import socket
import ssl
import sys
import http.client
import urllib.request
from pki.authority import PKI

HOST, PORT = "127.0.0.1", 8443

def connect(min_version, max_version, verify=False, server_name="localhost"):
    if verify:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(PKI / "root-ca.pem"))
        ctx.check_hostname = True
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # lab-only handshake policy probe
    ctx.minimum_version = min_version
    ctx.maximum_version = max_version
    try:
        with socket.create_connection((HOST, PORT), timeout=4) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
                return True, tls.version()
    except (ssl.SSLError, OSError, ValueError) as exc:
        return False, type(exc).__name__ + ": " + str(exc)

ok, detail = connect(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2, verify=True)
print("TLS 1.2 + trusted chain + hostname:", "ACCEPTED" if ok else "FAILED", detail)
if not ok:
    sys.exit(1)

if hasattr(ssl.TLSVersion, "TLSv1_3"):
    tls13_ok, tls13_detail = connect(ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3, verify=True)
    print("TLS 1.3:", "ACCEPTED" if tls13_ok else "UNAVAILABLE/FAILED", tls13_detail)

# Check HTTPS security headers and HTTP redirect.
ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(PKI / "root-ca.pem"))
with urllib.request.urlopen("https://localhost:8443/health", context=ctx, timeout=4) as response:
    print("HSTS:", response.headers.get("Strict-Transport-Security", "MISSING"))
    if not response.headers.get("Strict-Transport-Security", "").startswith("max-age="):
        sys.exit("FAIL: HSTS header missing")
http_conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=4)
http_conn.request("GET", "/health")
redirect_response = http_conn.getresponse()
redirect_location = redirect_response.getheader("Location", "")
print("HTTP redirect:", redirect_response.status, redirect_location)
http_conn.close()
if redirect_response.status not in (301, 302, 307, 308) or ":8443/" not in redirect_location:
    sys.exit("FAIL: HTTP did not redirect to HTTPS")

mismatch_ok, mismatch_detail = connect(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2, verify=True, server_name="wrong.dhrubotara.test")
print("Hostname mismatch:", "UNEXPECTEDLY ACCEPTED" if mismatch_ok else "REJECTED", mismatch_detail)
if mismatch_ok:
    sys.exit("FAIL: hostname mismatch was accepted")

# Weak TLS 1.2 RSA key-exchange / CBC suite should not overlap the server's ECDHE AEAD policy.
weak = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
weak.check_hostname = False
weak.verify_mode = ssl.CERT_NONE
weak.minimum_version = ssl.TLSVersion.TLSv1_2
weak.maximum_version = ssl.TLSVersion.TLSv1_2
try:
    weak.set_ciphers("AES128-SHA")
except ssl.SSLError as exc:
    print("Weak cipher probe unavailable on this client OpenSSL build:", exc)
else:
    try:
        with socket.create_connection((HOST, PORT), timeout=4) as raw:
            with weak.wrap_socket(raw, server_hostname="localhost"):
                sys.exit("FAIL: server negotiated a weak cipher")
    except (ssl.SSLError, OSError) as exc:
        print("Weak cipher:", "REJECTED", type(exc).__name__)

try:
    old_ok, old_detail = connect(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1)
    print("TLS 1.0:", "UNEXPECTEDLY ACCEPTED" if old_ok else "REJECTED/UNAVAILABLE", old_detail)
    if old_ok:
        sys.exit("FAIL: server accepted TLS 1.0")
except Exception as exc:
    print("TLS 1.0 client probe unavailable on this OpenSSL build:", exc)
