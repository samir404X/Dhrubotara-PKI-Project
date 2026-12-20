# Taking the Root CA offline after initial setup

1. Run `setup_pki.ps1` once. The Root CA signs the Issuing CA certificate during that initialization.
2. Close the terminal and copy `runtime/offline-root/` to an encrypted removable drive or other offline storage controlled by the project team.
3. Verify the copied `root-key.pem` is present and encrypted. Do not copy it into Git, chat, screenshots or the submission ZIP.
4. Remove `runtime/offline-root/` from the working PC after verifying the offline copy. Keep `runtime/pki/root-ca.pem` (public certificate) in the lab so clients can validate the chain.
5. The running portal and issuing CA do not need the Root private key for normal operation. Only restore it for a planned CA hierarchy operation.

For a one-machine classroom demonstration, explain that the Root CA key was generated and then moved to offline media; do not claim a hardware HSM/TPM was used.
