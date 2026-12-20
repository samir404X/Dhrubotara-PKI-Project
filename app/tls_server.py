from __future__ import annotations
import ssl
import json
from datetime import datetime, timezone
from pathlib import Path
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server
from pki.authority import RUNTIME

TLS_MIN_VERSION = ssl.TLSVersion.TLSv1_2
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"

class AuditedWSGIServer(WSGIServer):
    def handle_error(self, request, client_address):
        audit_dir = RUNTIME / "audit"
        audit_dir.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "event": "tls_handshake_or_request_rejected",
            "remote": str(client_address[0]) if client_address else "unknown",
        }
        with (audit_dir / "security-events.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        # Keep the server alive after a failed TLS handshake.
        print("[TLS] rejected handshake/request from", record["remote"])

class ClientCertRequestHandler(WSGIRequestHandler):
    # WSGIRequestHandler calls get_environ(), not make_environ().
    # The old method was never invoked, so Flask always saw a missing client cert.
    def get_environ(self):
        environ = super().get_environ()
        try:
            environ["SSL_CLIENT_CERT_DER"] = self.connection.getpeercert(binary_form=True)
            environ["SSL_CLIENT_CERT"] = self.connection.getpeercert()
        except (AttributeError, ValueError, ssl.SSLError) as exc:
            environ["SSL_CLIENT_CERT_DER"] = None
            environ["SSL_CLIENT_CERT_ERROR"] = type(exc).__name__
        return environ


def build_context(cert_chain: str, key_file: str, key_password: str,
                  root_ca: str | None = None, require_client_cert: bool = False) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = TLS_MIN_VERSION
    context.options |= ssl.OP_NO_COMPRESSION
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        context.options |= ssl.OP_NO_RENEGOTIATION
    context.set_ciphers(TLS12_CIPHERS)
    context.load_cert_chain(certfile=cert_chain, keyfile=key_file, password=key_password)
    if require_client_cert:
        if not root_ca:
            raise ValueError("root_ca is required for mutual TLS")
        context.load_verify_locations(cafile=root_ca)
        context.verify_mode = ssl.CERT_REQUIRED
    else:
        context.verify_mode = ssl.CERT_NONE
    return context


def serve(app, host: str, port: int, context: ssl.SSLContext):
    httpd = make_server(host, port, app, server_class=AuditedWSGIServer, handler_class=ClientCertRequestHandler)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    print(f"HTTPS listening on https://{host}:{port}")
    httpd.serve_forever()
