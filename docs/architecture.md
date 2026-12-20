# System and Data-Flow Architecture

## Real system (scenario)
Patients and referring doctors use web portals. Four Dhaka collection locations (Mohammadpur, Banasree, Jatrabari and Dhanmondi) submit sample registrations to the Dhanmondi central laboratory. Pathologists approve results; the laboratory produces PDF reports. IT staff administer servers.

## Lab copy
- Offline Root CA signs the Issuing CA certificate.
- Issuing CA signs the portal server certificate, four branch client certificates and a document-signing certificate.
- Portal runs at `https://localhost:8443` (also certificate SAN `portal.dhrubotara.test`).
- Branch upload endpoint runs at `https://localhost:9443/api/branch/upload` and requires mutual TLS.
- HTTP port 8080 redirects to HTTPS.
- Signed synthetic PDF is created under `runtime/` and verified against the lab root.

## Trust boundaries
1. Branch endpoint to head-office upload service: untrusted network; mTLS required.
2. Public/patient browser to portal: TLS server authentication; no client certificate.
3. Issuing CA to application services: certificate/key boundary; leaf private keys are not stored in source control.
4. Report signer to PDF consumers: document signature verification; modifications must invalidate the signature.
5. Administrator to CA operations: two-person approval and known-number callback.

## Data flow
Branch PC -> local retry queue when WAN is down -> TLS 1.2/1.3 + branch client certificate -> upload API -> certificate usage/revocation checks -> synthetic JSON upload store -> audit log. Pathologist-approved synthetic report -> document signing key -> signed PDF -> doctor/employer verification. The Dhanmondi central lab remains available independently of branch WAN links; queued branch registrations retry when connectivity returns.

## Real-system architecture diagram

```mermaid
flowchart LR
  P[Patients] -->|HTTPS| PP[Patient Portal]
  D[Referring Doctors] -->|HTTPS| DP[Doctor Portal]
  M[Management and IT] -->|MFA + admin access| RA[Remote Administration]
  B1[Mohammadpur Branch] -->|mTLS upload| U[Branch Upload Gateway]
  B2[Banasree Branch] -->|mTLS upload| U
  B3[Jatrabari Branch] -->|mTLS upload| U
  B4[Dhanmondi Collection Desk] -->|mTLS upload| U
  U --> L[Central Lab System]
  L -->|Pathologist approval| R[Report Server]
  R -->|Signed PDF| PP
  R -->|Signed PDF| DP
  ROOT[Offline Root CA] -->|signs issuing CA| ICA[Online Issuing CA]
  ICA -->|server / client / document certs| PP
  ICA --> DP
  ICA --> U
  ICA --> R
```

## Lab-copy architecture diagram

```mermaid
flowchart TB
  subgraph CA[Certificate Authority Boundary]
    ROOT[Offline Root CA\nRSA 4096]
    ICA[Issuing CA\nRSA 3072]
    ROOT --> ICA
  end
  subgraph HO[Head Office - localhost lab]
    PORTAL[Portal HTTPS :8443\nTLS 1.2/1.3]
    UPLOAD[Upload HTTPS :9443\nMutual TLS]
    PDF[PDF Sign / Verify]
    CRL[CRL + revoked serial database]
    AUDIT[Audit log]
    UPLOAD --> CRL
    UPLOAD --> AUDIT
  end
  subgraph BR[Four simulated branch clients]
    M[Mohammadpur]
    B[Banasree]
    J[Jatrabari]
    D[Dhanmondi]
  end
  ICA --> PORTAL
  ICA --> UPLOAD
  ICA --> PDF
  M -->|client cert| UPLOAD
  B -->|client cert| UPLOAD
  J -->|client cert| UPLOAD
  D -->|client cert| UPLOAD
  BR -. WAN down .-> Q[Local retry queue]
  Q -. retry after restore .-> UPLOAD
```

## Trust boundaries

- TB-1: Patient/doctor browser to portal (untrusted external client; TLS server authentication).
- TB-2: Branch network to upload gateway (untrusted WAN; mutual TLS and device identity).
- TB-3: Root CA to issuing CA (offline high-trust boundary).
- TB-4: Issuing CA to application services (certificate issuance and private-key handling).
- TB-5: Pathologist signing workflow to report consumers (document authenticity and integrity).
- TB-6: IT administration to CA operations (dual approval, callback verification and audit).

## Asset inventory (A1 starter — 18 assets)

| ID | Asset | Type / Location | Owner | C/I/A sensitivity | Protection |
|---|---|---|---|---|---|
| A-01 | Root CA private key | Key / offline encrypted media | IT Officer 1 | High/High/Medium | Encrypted key, offline storage, dual control |
| A-02 | Root CA certificate | Certificate / lab trust store | IT | Low/High/High | Fingerprint verification |
| A-03 | Issuing CA private key | Key / issuing CA host | IT Officer 1 | High/High/High | Encrypted key, restricted ACL, backup |
| A-04 | Issuing CA certificate | Certificate / PKI | IT | Low/High/High | Root signature validation |
| A-05 | Portal private key | Key / head-office host | IT | High/High/High | Encrypted key, restricted ACL |
| A-06 | Portal server certificate | Certificate / web service | IT | Low/High/High | SAN, EKU serverAuth, expiry monitoring |
| A-07 | Branch client private keys | Keys / branch devices | Branch IT | High/High/Medium | Per-device encrypted key, ACL |
| A-08 | Branch client certificates | Certificates / branch devices | IT | Low/High/High | Unique identity, clientAuth EKU |
| A-09 | Document-signing private key | Key / report server | Pathologist + IT | High/High/High | Encrypted key, least privilege |
| A-10 | Document-signing certificate | Certificate / report server | Pathologist | Low/High/High | Dedicated signing EKU |
| A-11 | CRL | Revocation data / PKI | IT | Low/High/High | Signed CRL, 24-hour nextUpdate |
| A-12 | Revoked serial database | Revocation data / upload server | IT | Medium/High/High | Access control, audit, fail-closed |
| A-13 | Synthetic sample registrations | Data / upload store | Branch staff | Low/Medium/Medium | TLS, input validation, retention |
| A-14 | Patient and doctor portal sessions | Session data / portal | IT | High/High/Medium | TLS, secure headers, no-store |
| A-15 | Signed PDF reports | Records / report server | Pathologist | High/High/High | Digital signature, access control |
| A-16 | Audit/security event logs | Logs / head office | IT | Medium/High/Medium | Append-only file, restricted access |
| A-17 | Branch offline retry queue | Data / branch device | Branch staff | High/High/Medium | Production: encrypted at rest, retention |
| A-18 | CA issuance log | Logs / PKI host | IT | Medium/High/Medium | Append-only, dual approval, review |
```

## Emergency report availability design

The central Dhanmondi laboratory and report server are hosted independently of the branch WAN links. A branch WAN outage therefore queues new sample registrations locally; it does not stop the central laboratory from approving results or signing reports already available at the head office. Emergency reports are generated at the central lab, stored in the central report repository, and made available through the patient/doctor portal over its independent head-office connection. For a real deployment, maintain an encrypted read-only emergency report cache at Dhanmondi and a tested secondary internet/power path; if the portal is unavailable, authorized staff use the documented phone/secure alternate-delivery process and later reconcile access logs. The student lab demonstrates the local queue and central portal separation, not a production high-availability cluster.
