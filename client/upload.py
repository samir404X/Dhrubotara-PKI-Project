from __future__ import annotations
import argparse
import getpass
import json
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from pki.authority import ROOT, RUNTIME, PKI, LEAVES, BRANCHES


def make_context(branch: str, password: str) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(PKI / "root-ca.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        certfile=str(LEAVES / f"branch-{branch}-chain.pem"),
        keyfile=str(LEAVES / f"branch-{branch}-key.pem"),
        password=password,
    )
    return context


def send_payload(url: str, context: ssl.SSLContext, payload: dict) -> tuple[bool, str]:
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, context=context, timeout=8) as response:
            body = response.read().decode()
            if response.status == 201:
                return True, body
            return False, f"HTTP {response.status}: {body}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, f"network_or_tls_error: {exc}"


def queue_payload(branch: str, payload: dict) -> Path:
    queue_dir = RUNTIME / "branch-queue" / branch
    queue_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = queue_dir / f"pending-{stamp}.json"
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def main():
    parser = argparse.ArgumentParser(description="Send synthetic sample-registration data over mutual TLS")
    parser.add_argument("branch", choices=sorted(BRANCHES))
    parser.add_argument("--url", default="https://localhost:9443/api/branch/upload")
    args = parser.parse_args()
    password = getpass.getpass("Branch client certificate passphrase: ")
    context = make_context(args.branch, password)
    payload = {
        "sample_id": f"SYN-{args.branch.upper()}-0001",
        "patient_ref": "SYNTHETIC-PATIENT-001",
        "test_type": "CBC",
        "branch": BRANCHES[args.branch],
        "synthetic": True,
    }
    ok, result = send_payload(args.url, context, payload)
    if ok:
        print("UPLOAD SUCCESS:", result)
    else:
        queued = queue_payload(args.branch, payload)
        print("UPLOAD NOT COMPLETED:", result)
        print("SAVED TO LOCAL RETRY QUEUE:", queued)
        print("Retry after the link is restored: python -m client.retry_queue", args.branch)

if __name__ == "__main__":
    main()
