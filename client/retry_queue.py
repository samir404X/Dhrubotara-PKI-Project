from __future__ import annotations
import argparse
import getpass
import json
from pki.authority import RUNTIME, BRANCHES
from client.upload import make_context, send_payload


def main():
    parser = argparse.ArgumentParser(description="Retry queued synthetic branch uploads")
    parser.add_argument("branch", choices=sorted(BRANCHES))
    parser.add_argument("--url", default="https://localhost:9443/api/branch/upload")
    args = parser.parse_args()
    password = getpass.getpass("Branch client certificate passphrase: ")
    context = make_context(args.branch, password)
    queue_dir = RUNTIME / "branch-queue" / args.branch
    queue_dir.mkdir(parents=True, exist_ok=True)
    files = sorted(queue_dir.glob("pending-*.json"))
    if not files:
        print("No queued uploads for", args.branch)
        return
    for path in files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        ok, result = send_payload(args.url, context, payload)
        if ok:
            path.unlink()
            print("RETRIED SUCCESSFULLY:", path.name, result)
        else:
            print("STILL PENDING:", path.name, result)

if __name__ == "__main__":
    main()
