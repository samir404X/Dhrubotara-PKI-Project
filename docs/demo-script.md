# 5–8 Minute Demonstration Script

1. Show the isolated local project and explain that all names end in `.test` or localhost and all records are synthetic.
2. Show Root CA and Issuing CA certificates. Explain that the root private key is not used by the running service and is stored separately.
3. Open `https://localhost:8443`; show the certificate chain and TLS version in browser/curl.
4. Show HTTP redirect from `http://localhost:8080` to HTTPS. Attempt TLS 1.0 using a compatible OpenSSL client and show the handshake failure.
5. Run a valid branch upload from Mohammadpur; show HTTP 201 and the created JSON file.
6. Attempt upload without a client certificate and with the document-signing certificate; show rejection.
7. Revoke a branch certificate with the CLI, retry upload, and show rejection plus audit log. Do not revoke the only working certificate until the valid upload demo is complete.
8. Generate a synthetic PDF, sign it with the document-signing certificate, and verify it. Make a copy and edit it; verification must fail.
9. POST an urgent issuance request with one approver and no callback; show that the request is blocked.
10. Finish with remaining limitations: local demo, no TPM/HSM, no OCSP responder, no production patient data, and no external public CA.
