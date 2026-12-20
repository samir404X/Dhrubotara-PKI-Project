# Dhrubotara Diagnostics Ltd. — PKI and Secure Communication

**Course:** CSE487 Cyber Security, Ethics and Law — Fall 2026  
**Track:** Track 2 — PKI and Secure Communication  
**Institution:** East West University, Department of CSE  
**Submission date:** [insert actual date]  
**Group members:** [insert names, IDs and individual contributions]  
**Project status:** Academic lab prototype; all test observations must be completed by the team.

---

## 1. Executive Summary

Dhrubotara Diagnostics handles sensitive laboratory results, patient and doctor portal access, branch sample registrations and signed medical reports. The scenario identifies plain-HTTP branch uploads, shared branch passwords, a self-signed portal certificate, a private key on a shared drive, obsolete TLS versions, scanned signature images and no certificate lifecycle management. These weaknesses permit interception, impersonation, report tampering and certificate misuse.

This project designs and implements a small two-tier private PKI with an offline Root CA and an online Issuing CA. It protects the patient/doctor portal with HTTPS, requires mutual TLS for branch uploads, publishes a Certificate Revocation List (CRL), rejects expired/revoked/wrong-purpose client certificates, and signs synthetic PDF reports with a dedicated document-signing certificate. The demo uses four Dhaka locations requested for the project: Mohammadpur, Banasree, Jatrabari and Dhanmondi. Dhanmondi is the central laboratory and also has a collection desk.

The implementation uses Python 3.11/3.12, `cryptography`, Flask, Python's TLS stack, pyHanko, ReportLab and pytest. Docker is not required; the lab binds to localhost. Branch upload clients queue synthetic records locally during WAN failure and retry after connectivity returns. The CA and application use separate key material and certificate profiles. The Root CA private key is generated encrypted and moved to offline storage after signing the Issuing CA certificate.

The main remaining limitations are that the lab uses software keys rather than TPM/HSM, has no production-grade high-availability cluster or external timestamp authority, and uses an application-level revocation serial check alongside a published signed CRL. The lab CA is private and is not a CCA-licensed Certifying Authority; its signatures demonstrate cryptographic integrity but are not represented as licensed Bangladesh Digital Signature Certificates. All patient and sample data in the lab is synthetic.

## 2. System, Diagrams and Assets

### 2.1 Scenario system

The fictional organization has a central laboratory in Dhaka, four project collection locations, approximately 140 staff, a patient portal, doctor portal, branch upload service, laboratory/report server and remote administration. The system holds patient health data and, for some corporate clients, NID numbers. A forged report can affect employment and visa medical decisions.

### 2.2 Lab copy

The lab copy has an offline Root CA, online Issuing CA, HTTPS portal on port 8443, mTLS branch upload service on port 9443, HTTP-to-HTTPS redirect on port 8080, PDF signing/verification scripts, CRL publication, expiry status endpoint and audit logs. Each branch has a unique client certificate and private key. The lab runs on one Windows host for speed; this is a simplification of the three/four VM/container topology described in the specification.

### 2.3 Dhaka branches

| Location | Role | Certificate identity |
|---|---|---|
| Mohammadpur | Sample collection branch | `branch-mohammadpur.dhrubotara.test` |
| Banasree | Sample collection branch | `branch-banasree.dhrubotara.test` |
| Jatrabari | Sample collection branch | `branch-jatrabari.dhrubotara.test` |
| Dhanmondi | Central lab, HQ and collection desk | `branch-dhanmondi.dhrubotara.test` |

### 2.4 Architecture and data flow

Insert the real-system and lab-copy Mermaid diagrams from `architecture.md`. The main flow is branch PC → local retry queue during WAN outage → TLS 1.2/1.3 with branch client certificate → upload API → certificate validity/EKU/revocation check → upload store and audit log. A pathologist-approved synthetic report is signed using the document-signing key and verified by a doctor/employer.

### 2.5 Assets

The 18-item A1 asset inventory in `architecture.md` identifies Root/Issuing CA keys, certificates, portal key/cert, branch keys/certs, document signer key/cert, CRL, revocation database, sample data, sessions, signed PDFs, audit logs, offline queue and issuance log. Keys and revocation data are treated as security assets, not just supporting configuration.

## 3. Stakeholders

The main stakeholders are patients, referring doctors, pathologists, branch/front-desk staff, IT officers, management, employers/corporate clients and regulators/law enforcement. Their needs and conflicts are recorded in Appendix A2. The design resolves four important conflicts: secure branch identity versus upload convenience, certificate expiry versus availability, revocation versus emergency operations, and monitoring versus privacy.

## 4. Threat Model and Risks

The STRIDE analysis in Appendix A3 covers spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. The highest initial risks are AI-assisted CA impersonation, forged reports, portal certificate spoofing and acceptance of revoked certificates. Two attack trees cover (1) obtaining a trusted portal certificate and (2) making a forged report look genuine.

The core threat cases are:
- Wrongly issued certificate: prevent issuance without two-person approval and a known-number callback; restrict certificate profiles and SANs.
- Expired/revoked certificate still accepted: check validity and revocation on each branch upload; publish CRL; fail closed if revocation state is unavailable.
- Protocol downgrade: set TLS minimum to 1.2, prefer 1.3 and allow only strong TLS 1.2 ECDHE AEAD suites.
- Additional threat: theft of the Issuing CA or document-signing private key; use encrypted key files, restricted access, offline root and revoke/reissue/notify procedure.

## 5. AI-Driven Threat

An attacker may use a cloned voice, deepfake video or AI-written email to impersonate a managing director, pathologist or IT officer and request certificate issuance, revocation or private-key files. The attack targets the human approval process rather than the cryptographic algorithm. A valid certificate chain cannot determine whether the original issuance request was authorized.

Controls: no private key is ever sent by chat/email; a request must be approved by two distinct IT officers; staff must call back using a pre-registered number; issuance/revocation events are logged; root and document-signing keys remain under separate roles; and emergency requests use a documented escalation path. The lab endpoint blocks requests without two approvals and callback verification. The role-play test uses fictional identities only and does not create a voice/video clone of a real person.

## 6. Security Design

### 6.1 CA hierarchy and certificate profiles

The offline Root CA uses RSA 4096 and SHA-256, with a 10-year validity. The online Issuing CA uses RSA 3072 and SHA-256, with a 5-year validity. Server and branch certificates use RSA 2048, SHA-256 and 90-day validity. The document-signing certificate uses RSA 3072, SHA-256 and one-year validity. All leaf certificates have CA=false, least-privilege KeyUsage, explicit EKU and SAN/CRL Distribution Point as applicable. The certificate policy is in `certificate-policy.md`.

### 6.2 Portal TLS

The portal is served over HTTPS. TLS 1.3 is preferred, TLS 1.2 is the minimum, TLS 1.0/1.1 are disabled, and TLS 1.2 cipher suites are restricted to ECDHE with AEAD. The server sends its leaf and Issuing CA chain. HSTS is enabled and HTTP requests on port 8080 redirect to HTTPS. The old branch PC must be isolated and upgraded; the central server must not re-enable TLS 1.0/1.1 to support it.

### 6.3 Mutual TLS branch upload

Each branch device has a unique client certificate with clientAuth EKU. The upload service requires a client certificate signed by the lab CA. The application checks certificate validity, branch identity, EKU and revocation status before storing anything. Missing/untrusted/expired certificates are rejected at TLS handshake; wrong-purpose and revoked certificates are rejected by the application and logged. WAN failures put synthetic uploads in a local retry queue; production queues must encrypt patient data at rest.

### 6.4 Revocation and renewal

The issuing CA publishes a signed CRL at `/api/crl`; certificates contain a CRL Distribution Point. The demo also checks the local revoked-serial database on each upload. A compromised key is revoked, CRL regenerated, replacement key/certificate issued, relying parties notified and reports signed during the exposure window re-checked. Expiry warnings appear 30 days before certificate expiry. Revocation status unavailable means fail closed for new branch uploads.

### 6.5 PDF report signing

A dedicated document-signing certificate is used to embed a PDF digital signature through pyHanko. The original synthetic PDF should verify against the lab trust root; a modified copy should fail. The verification instructions are intended for a non-technical doctor. A trusted external timestamp authority is not configured in the student lab; production should add a licensed TSA and long-term validation material.

### 6.6 Key management

The Root CA key is encrypted and moved to offline storage after signing the Issuing CA. The Issuing CA key is encrypted and access-controlled. Server, branch and document-signing keys are encrypted with a separate passphrase. Backups must be encrypted and access controlled. No private key/passphrase is stored in Git, report screenshots, chat or AI tools. Production should use TPM/HSM, smart card or licensed CA signing service.

## 7. Standards and Gaps

The design compares RFC 5280, RFC 8446, NIST SP 800-52 Rev. 2, NIST SP 800-57 Part 1 Rev. 5, OWASP TLS guidance, Mozilla Server Side TLS, CA/Browser Forum Baseline Requirements and Bangladesh IT (CA) Rules 2010. The detailed comparison is in `standards-and-licenses.md` and Appendix A5.

A notable gap is that Schedule II of the 2010 IT (CA) Rules lists MD5/SHA-1 and RSA 512/1024/2048 options. These legacy entries are not an appropriate modern security baseline. The student lab uses SHA-256 and RSA 2048 or stronger, following current PKI/TLS guidance. The private lab is not a licensed CA and does not claim CCA approval.

## 8. Design Decisions and Trade-offs

1. TLS 1.2 minimum versus TLS 1.3 only: TLS 1.3 is preferred, but TLS 1.2 supports the old PC; obsolete TLS is still disabled.
2. Fail-closed revocation versus fail-open: fail-closed protects health data and blocks compromised devices; local retry queue and central lab availability reduce operational impact.
3. 90-day leaf certificates versus annual certificates: shorter exposure window, but more renewal work; 30-day warnings are provided.
4. Software keys versus TPM/HSM: software keys are fast and low-cost for the lab, but not non-exportable; production requires hardware-backed key protection.

## 9. Implementation

The source tree contains `pki/`, `app/`, `client/`, `pdf_signing/`, `tests/`, `scripts/` and `docs/`. Windows PowerShell scripts create a virtual environment, install dependencies, generate the CA hierarchy, start the portal and upload servers, run the tests, send branch uploads and retry queued uploads. Exact package versions must be recorded using `python -m pip freeze` at execution time.

The application uses ports 8080, 8443 and 9443 on localhost only. It is not exposed to the public Internet. The `.test` domain is reserved for the academic lab; no public certificate is requested. The root private key is stored separately and must be moved to offline storage after setup.

## 10. Testing

The test register in Appendix A7 defines 16 acceptance tests covering chain trust, wrong issuance, expiry/revocation, downgrade, PDF signatures and AI-driven requests. The Python PKI tests have been checked during scaffold preparation; all remaining live application/TLS/PDF tests must be run on the team's Windows machine after dependencies are installed. Record actual observed results and evidence labels. A skipped or unexecuted test is not a pass.

| Coverage group | Test IDs | Count |
|---|---|---:|
| Chain and trust | TC-01 to TC-03 | 3 |
| Wrong issuance / certificate purpose | TC-04 to TC-05 | 2 |
| Additional R6 branch mTLS positive/negative | TC-06 to TC-07 | 2 |
| Expiry and revocation | TC-08 to TC-11 | 4 |
| Downgrade | TC-12 to TC-13 | 2 |
| Report signing | TC-14 to TC-15 | 2 |
| AI-driven threat | TC-16 | 1 |
| **Total unique test cases** | **TC-01 to TC-16** | **16** |

The specification's six Section 7 categories require at least 13 tests; the two additional R6 branch mTLS tests bring the project plan to 16 unique tests. Some tests also satisfy more than one requirement, but each test ID is counted only once.

## 11. Legal Analysis

Use `legal-ethics-draft.md` for the Bangladesh-focused analysis. The primary legal issues are the Cyber Security Act 2026, Personal Data Protection Act 2026, Bangladesh Telecommunication (Amendment) Act 2026, ICT Act 2006, IT (CA) Rules 2010, Evidence Act 1872 as amended, NID Registration Act 2023 and Copyright Act 2023. The private lab CA is not a CCA-licensed CA; the PDF signature is a technical integrity control and must not be represented as a statutory licensed digital signature certificate. Legal citations must be checked against the current official text before submission.

## 12. Ethical Analysis

The chosen dilemma is management's request for secret inspection of all staff traffic using the internal CA. The team rejects blanket covert decryption and recommends targeted, disclosed security monitoring with necessity, proportionality, role-based access, limited retention, dual approval and audit. The analysis uses ACM Code of Ethics principles 1.2, 1.6 and 1.7 with the Rights Lens.

## 13. Interactions and Innovation

The system combines CA hierarchy, certificate usage constraints, mTLS, revocation and document signatures. The interaction matrix in Appendix A6 explains how the design preserves secure branch identity while supporting link outages, emergency reports and doctor verification. The team's contribution should be described accurately as integration, configuration, threat-driven testing, four-branch topology and evaluation—not as inventing cryptographic algorithms. Any AI assistance used to draft or generate code must be declared in Form B as required by the specification; each member must be able to explain and defend the work.

## 14. Adaptation and Reflection

| Trigger | Change | Concrete design update |
|---|---|---|
| NIST/CCA migration policy or credible quantum threat makes RSA unsafe | Post-quantum migration | Inventory every RSA/SHA-256 use; pilot hybrid TLS key exchange and ML-DSA/FIPS 204 signatures when library and CCA support is stable; dual-sign transition period |
| Shorter certificate lifetime becomes required or key compromise rises | Short-lived certificates | Move 90-day server/branch certificates to 30-day ACME renewal; automate issuance, reload and expiry alerts |
| Verified AI impersonation attempt | Stronger approval | Use hardware-backed admin identity/passkeys, callback directory, two-person cryptographic approval and anomaly alerting |
| Personal-data/cyber law or CCA guideline changes | Legal/policy update | Quarterly legal review; update CP, retention, breach response, consent notices and audit evidence |
| Production patient data is introduced | Hardware key protection | Move CA and signing keys to TPM/HSM or licensed CA; encrypt branch queues and test backup/restore |

Learning-log entries in Appendix A9 must be completed by each student with their actual learning and evidence.

## 15. Resources, Limitations, Conclusion and Contributions

Resources are listed in `standards-and-licenses.md`. Limitations: one-host Windows lab; no production reverse proxy, TPM/HSM, OCSP responder, external timestamp authority, production patient database or high-availability cluster; application-level revocation check is used in the demo alongside a published CRL; browser trust must be configured only in a dedicated lab profile/VM. The design demonstrates the required security principles but is not production-ready.

**Conclusion:** A two-tier PKI with TLS, mTLS, certificate lifecycle management and signed PDF reports addresses the scenario's main trust and integrity failures. The strongest remaining production priorities are hardware-backed key protection, automated renewal, licensed digital-signature service for external legal reliance, privacy governance and high-availability testing.

**Team contributions:** [insert each member's actual code, testing, research, writing and presentation contribution. Do not invent contributions.]

## 16. References and Appendices

Use IEEE style consistently. The legal, standards and software licence sources are listed in `legal-ethics-draft.md` and `standards-and-licenses.md`. Attach sanitized configuration, certificate fingerprints, test output, screenshots, demonstration video link and Forms B/C. Never include private keys or passphrases.

### Appendix A1–A9

Use the completed starter registers in `architecture.md` and `appendix-templates.md`. Replace every `PENDING` with the actual observed result, evidence ID and test date. Do not submit expected results as if they were observed results.
