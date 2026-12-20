from __future__ import annotations
import getpass
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from wsgiref.simple_server import make_server
from app.service import create_app
from app.tls_server import build_context, serve
from pki.authority import ROOT, PKI, LEAVES


class RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "localhost").split(":")[0]
        self.send_response(301)
        self.send_header("Location", f"https://{host}:8443{self.path}")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.end_headers()
    def do_POST(self):
        self.do_GET()
    def log_message(self, fmt, *args):
        print("[HTTP redirect] " + fmt % args)


def main():
    cert = LEAVES / "portal-chain.pem"
    key = LEAVES / "portal-key.pem"
    root = PKI / "root-ca.pem"
    if not cert.exists():
        raise SystemExit("PKI not found. Run: python -m pki.cli init")
    leaf_password = getpass.getpass("Server certificate private-key passphrase: ")
    app = create_app()
    host = "127.0.0.1"
    portal_ctx = build_context(str(cert), str(key), leaf_password, require_client_cert=False)
    upload_ctx = build_context(str(cert), str(key), leaf_password, root_ca=str(root), require_client_cert=True)
    redirect = HTTPServer((host, 8080), RedirectHandler)
    threading.Thread(target=redirect.serve_forever, daemon=True).start()
    threading.Thread(target=serve, args=(app, host, 8443, portal_ctx), daemon=True).start()
    print("Portal: https://localhost:8443  |  Upload (mTLS): https://localhost:9443  |  HTTP redirect: http://localhost:8080")
    print("Trust the lab root only inside this lab. Do not install it in your everyday browser/OS trust store.")
    serve(app, host, 9443, upload_ctx)

if __name__ == "__main__":
    main()
