from __future__ import annotations
import argparse
import getpass
import json
from pathlib import Path
from .authority import init_pki, revoke_certificate, certificate_summary, LEAVES, PKI, ISSUING


def main():
    parser = argparse.ArgumentParser(description="Dhrubotara Diagnostics PKI lab")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="Create Root CA, Issuing CA and demo certificates")
    info = sub.add_parser("info", help="Show certificate summary")
    info.add_argument("name")
    revoke = sub.add_parser("revoke", help="Revoke a demo certificate and regenerate CRL")
    revoke.add_argument("name")
    revoke.add_argument("--reason", default="key_compromise", choices=["key_compromise", "superseded", "cessation_of_operation", "unspecified"])
    args = parser.parse_args()
    if args.command == "init":
        print("Create strong passphrases. Do not reuse a personal password.")
        root_pw = getpass.getpass("Offline Root CA passphrase: ")
        issuing_pw = getpass.getpass("Issuing CA passphrase: ")
        leaf_pw = getpass.getpass("Server/branch/document key passphrase: ")
        if min(len(root_pw), len(issuing_pw), len(leaf_pw)) < 12:
            raise SystemExit("Use passphrases of at least 12 characters.")
        result = init_pki(root_pw, issuing_pw, leaf_pw)
        print(json.dumps(result, indent=2))
        print("\nIMPORTANT: Root key is in runtime/offline-root/private. Keep this folder offline after setup.")
    elif args.command == "info":
        path = LEAVES / f"{args.name}.pem"
        print(json.dumps(certificate_summary(path), indent=2))
    elif args.command == "revoke":
        password = getpass.getpass("Issuing CA passphrase: ")
        serial = revoke_certificate(args.name, args.reason, password)
        print(f"Revoked {args.name}; serial={serial}; CRL updated at runtime/crl.pem")

if __name__ == "__main__":
    main()
