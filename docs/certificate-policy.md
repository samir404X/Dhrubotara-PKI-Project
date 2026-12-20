# Dhrubotara Diagnostics — Certificate Policy (Lab)

## 1. Scope
This policy applies only to the isolated academic lab and reserved `.test` names. It does not authorize certificates for real public domains or systems.

## 2. Hierarchy
- Offline Root CA: RSA 4096, SHA-256, CA=true, pathLen=1, validity 10 years. Root private key is encrypted and kept under `runtime/offline-root/private`; the folder is not used by the running service.
- Online Issuing CA: RSA 3072, SHA-256, CA=true, pathLen=0, validity 5 years. Its private key is encrypted and used only for controlled issuance/revocation.

## 3. End-entity certificate profiles
| Type | Key | Validity | EKU | Approval |
|---|---|---:|---|---|
| Portal server | RSA 2048 | 90 days | serverAuth | Two IT officers |
| Branch device | RSA 2048 | 90 days | clientAuth | Two IT officers; one certificate per device |
| PDF document signer | RSA 3072 | 1 year | id-kp-documentSigning | Pathologist owner + one IT officer |

All certificates use SHA-256 signatures, SANs, BasicConstraints CA=false, least-privilege KeyUsage and a CRL Distribution Point (`https://localhost:8443/api/crl`). Server certificate SAN includes `portal.dhrubotara.test` and local demo names. No public CA is used.

## 4. Renewal and revocation
Renew server and branch certificates 30 days before expiry. If compromised, revoke immediately, regenerate the CRL, issue a replacement key/certificate and notify affected branches, doctors and management. The app checks the current revocation list on every upload; the CRL is published at `/api/crl`.

## 5. Revocation availability
For branch uploads, fail closed if the local revocation list cannot be read. This protects against accepting a known-compromised device. Emergency reports remain available through the report server and previously synchronized signed PDFs; branch upload retry queues are retained locally.

## 6. Key protection
Root and issuing keys are encrypted at rest; root key is offline except for CA maintenance. Leaf keys are encrypted with a separate passphrase and must not be committed, emailed or pasted into AI tools. In a real deployment, TPM-backed key storage, Windows ACLs/DPAPI or a hardware token should replace this software-only lab arrangement. Backups are encrypted and access-controlled.

## 7. Incident response
1. Freeze issuance and preserve logs.
2. Confirm incident through a known callback number and two-person approval.
3. Revoke compromised certificate; publish new CRL.
4. Generate a new keypair and issue a replacement certificate.
5. Notify affected users and relying parties; re-check reports signed during the exposure window.
6. Record evidence and review access logs.
