# Dhrubotara Diagnostics — CSE487 Track 2 PKI Project

A Windows-friendly, Docker-free academic demonstration of a two-tier PKI, HTTPS portal, mutual-TLS branch uploads, certificate revocation, PDF signing and security tests. All data is synthetic and all names are reserved `.test` names or localhost.

## 0. Requirements
- Windows 10/11
- Python 3.11 or 3.12 (check with `py -3.11 --version`)
- Internet during first setup to install Python packages
- No Docker required

## 1. Install dependencies
Open PowerShell in this project folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
```

## 2. Create the local PKI

```powershell
.\setup_pki.ps1
```

You will be prompted for three strong passphrases: Root CA, Issuing CA, and leaf certificates. Use at least 12 characters. Keep them private. The script creates:
- Offline Root CA (RSA 4096)
- Issuing CA (RSA 3072)
- Portal server certificate (RSA 2048, 90 days)
- Four branch client certificates (RSA 2048, 90 days)
- PDF document-signing certificate (RSA 3072, 1 year)
- CRL and an issuance log

The root key is separated under `runtime/offline-root/private`. Keep it offline and never copy `runtime/` into your submission ZIP/repository.

## 3. Start the services

```powershell
.\start_servers.ps1
```

Enter the leaf-key passphrase when asked. Keep this terminal open.
- Portal: https://localhost:8443
- Branch mTLS upload: https://localhost:9443/api/branch/upload
- HTTP redirect: http://localhost:8080

Your browser will not trust the private lab CA by default. For a quick local test, use the Python client or a browser profile/VM dedicated to this lab. Do not install the lab root in your everyday browser or operating-system trust store.

## 4. Test a branch upload
In a second PowerShell window:

```powershell
.\run_branch_upload.ps1 -Branch mohammadpur
```

Select any of: `mohammadpur`, `banasree`, `jatrabari`, `dhanmondi`. Enter the leaf passphrase. A successful upload returns HTTP 201 and stores synthetic JSON under `runtime/uploads/`.

## 5. Run automated tests

```powershell
.\run_tests.ps1
```

The tests that require generated certificates are skipped until PKI initialization. Record the actual output and screenshots in `evidence/`. Do not claim skipped tests passed.

## 6. Revoke a branch certificate

```powershell
.\.venv\Scripts\python.exe -m pki.cli revoke branch-jatrabari --reason key_compromise
```

Enter the Issuing CA passphrase. The CRL and local revocation database are updated. A subsequent Jatrabari upload must be rejected. Re-run setup from a clean copy if you need to restore the demo after revocation; do not silently edit the revocation database.

## 7. Sign and verify a synthetic PDF

```powershell
.\.venv\Scripts\python.exe -m pdf_signing.create_sample
.\.venv\Scripts\python.exe -m pdf_signing.sign_report
.\.venv\Scripts\python.exe -m pdf_signing.verify_report
.\.venv\Scripts\python.exe -m pdf_signing.tamper_report
.\.venv\Scripts\python.exe -m pdf_signing.verify_report runtime\sample-report.tampered.pdf
```

The final command is expected to exit with a non-zero result. Do not alter the original signed file before collecting evidence.

## 8. Important security notes
- Use synthetic data only. Never enter real patient names, NID numbers, test results or credentials.
- Do not expose the service to the public internet. Bind to localhost only.
- Never share private keys or passphrases in chat, AI tools, screenshots or the report.
- This is a teaching lab, not a production PKI. A production deployment needs a hardened reverse proxy, TPM/HSM or equivalent key protection, managed identity, monitoring, backup/restore tests, OCSP/CRL distribution strategy and legal review.
- The old branch PC must not force TLS 1.0/1.1. If it cannot support TLS 1.2, isolate it and replace/upgrade it; do not weaken the central service.

## 9. Current implementation scope and known limitations
- Portal and mTLS upload endpoints use Python's TLS stack directly to avoid Docker/Nginx installation on Windows.
- TLS minimum is 1.2; TLS 1.0/1.1 are disabled. TLS 1.2 cipher list is restricted to ECDHE AEAD suites; TLS 1.3 is enabled when supported by the Python/OpenSSL build.
- Client certificate chain validation is performed by the TLS layer; EKU/branch identity and current revocation database are checked by the application before storing uploads.
- A PEM CRL is generated and published, while the running demo performs live serial-number revocation checks. This is documented as a lab simplification.
- The demo uses encrypted software keys, not TPM/HSM. A real deployment should use hardware-backed storage.
- Legal analysis must be completed against current official Bangladeshi law and CCA materials; the report outline is not a substitute for legal verification.

## 10. Live TLS policy tests (server must be running)
Open another PowerShell window and run:

```powershell
.\.venv\Scripts\python.exe -m scripts.test_tls_live
```

This checks a trusted TLS 1.2 handshake, hostname mismatch rejection, a weak TLS 1.2 cipher rejection, and (if the local Python/OpenSSL build permits the client-side attempt) TLS 1.0 rejection. If the client build itself has TLS 1.0 disabled, record that limitation and use an OpenSSL `s_client -tls1` probe inside the lab for the demonstration.

## 11. Branch link outage / retry queue
If a branch link is down, `client.upload` saves the synthetic upload locally under `runtime/branch-queue/<branch>/` instead of discarding it. When the connection returns, retry with:

```powershell
.\.venv\Scripts\python.exe -m client.retry_queue mohammadpur
```

The queue contains only synthetic demo records in this lab. A production branch must encrypt queued patient data at rest (for example, Windows DPAPI/BitLocker-backed storage), restrict access, and apply a retention policy. The central Dhanmondi laboratory/report service is not dependent on a branch WAN link for locally available reports.
