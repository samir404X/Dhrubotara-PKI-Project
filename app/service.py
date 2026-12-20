from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, jsonify, request, send_file
from cryptography import x509
from pki.authority import ROOT, RUNTIME, LEAVES, BRANCHES, validate_leaf, issuance_approved

LOG_DIR = RUNTIME / "audit"
UPLOAD_DIR = RUNTIME / "uploads"
CRL_PATH = RUNTIME / "crl.pem"


def _audit(event: str, **fields):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    record = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "event": event, **fields}
    with (LOG_DIR / "security-events.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def _branch_from_cert(cert: x509.Certificate) -> str | None:
    try:
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except (IndexError, AttributeError):
        return None
    for slug, label in BRANCHES.items():
        if cn == f"branch-{slug}.dhrubotara.test":
            return slug
    return None


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

    @app.after_request
    def security_headers(response):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def portal():
        return """<!doctype html><html><head><title>Dhrubotara Diagnostics</title></head>
        <body style='font-family:Arial;max-width:760px;margin:40px auto'>
        <h1>Dhrubotara Diagnostics — Secure Portal</h1>
        <p>Academic PKI demonstration environment. Use synthetic patient records only.</p>
        <ul><li><a href='/health'>Health check</a></li><li><a href='/api/branches'>Branch directory</a></li>
        <li><a href='/api/cert-status'>Certificate status</a></li><li><a href='/api/crl'>Published CRL</a></li></ul>
        <p>Branch uploads require mutual TLS on port 9443.</p></body></html>"""

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "system": "Dhrubotara PKI demo"})

    @app.get("/api/branches")
    def branches():
        return jsonify([{"id": slug, "name": name, "certificate": f"branch-{slug}.pem"} for slug, name in BRANCHES.items()])

    @app.get("/api/cert-status")
    def cert_status():
        from pki.authority import certificate_summary, certificate_is_revoked, _load_cert
        output = []
        for cert_path in sorted(LEAVES.glob("*.pem")):
            if cert_path.name.endswith("-chain.pem") or cert_path.name.endswith("-key.pem"):
                continue
            cert = _load_cert(cert_path)
            row = certificate_summary(cert_path)
            row["file"] = cert_path.name
            row["revoked"] = certificate_is_revoked(cert)
            days_left = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
            row["days_remaining"] = days_left
            row["expiry_warning"] = 0 <= days_left <= 30
            row["expired"] = days_left < 0
            output.append(row)
        return jsonify(output)

    @app.get("/api/crl")
    def crl():
        if not CRL_PATH.exists():
            return jsonify({"error": "CRL not initialized"}), 404
        return send_file(CRL_PATH, mimetype="application/pkix-crl", as_attachment=True, download_name="dhrubotara.crl.pem")

    @app.post("/api/branch/upload")
    def branch_upload():
        der = request.environ.get("SSL_CLIENT_CERT_DER")
        if not der:
            _audit("upload_rejected", reason="missing_client_certificate", remote=request.remote_addr)
            return jsonify({"error": "A trusted branch client certificate is required."}), 401
        try:
            cert = x509.load_der_x509_certificate(der)
        except Exception:
            _audit("upload_rejected", reason="unparseable_client_certificate")
            return jsonify({"error": "Invalid client certificate."}), 403
        ok, reason = validate_leaf(cert, "client")
        branch_id = _branch_from_cert(cert)
        if not ok or not branch_id:
            _audit("upload_rejected", reason=reason if not ok else "unknown_branch_identity", serial=format(cert.serial_number, "x"))
            return jsonify({"error": "Client certificate rejected.", "reason": reason if not ok else "unknown_branch_identity"}), 403
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            _audit("upload_rejected", reason="invalid_json", branch=branch_id)
            return jsonify({"error": "JSON object required."}), 400
        # Synthetic-only demo: reject obvious real patient identifiers.
        if any(k.lower() in {"nid", "national_id", "patient_nid"} for k in payload):
            _audit("upload_rejected", reason="sensitive_identifier_not_allowed_in_demo", branch=branch_id)
            return jsonify({"error": "Use synthetic data only; NID fields are disabled."}), 400
        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        destination = UPLOAD_DIR / f"{stamp}_{branch_id}.json"
        destination.write_text(json.dumps({"branch": branch_id, "received_at": stamp, "payload": payload}, indent=2), encoding="utf-8")
        _audit("upload_accepted", branch=branch_id, serial=format(cert.serial_number, "x"), file=destination.name)
        return jsonify({"status": "accepted", "branch": branch_id, "stored_as": destination.name}), 201

    @app.post("/api/admin/issuance-request")
    def issuance_request():
        body = request.get_json(silent=True) or {}
        approvals = body.get("approvals", [])
        callback_verified = body.get("callback_verified") is True
        approved, reason = issuance_approved(approvals, callback_verified)
        if not approved:
            _audit("issuance_request_blocked", reason=reason, requester=body.get("requester", "unknown"))
            return jsonify({"status": "blocked", "reason": reason}), 403
        _audit("issuance_request_approved", requester=body.get("requester", "unknown"), approvals=sorted(set(approvals)))
        return jsonify({"status": "approved", "note": "Demo approval only; certificate issuance is a separate controlled CLI operation."})

    @app.get("/api/audit")
    def audit():
        path = LOG_DIR / "security-events.jsonl"
        if not path.exists():
            return jsonify([])
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return jsonify(rows[-100:])

    return app
