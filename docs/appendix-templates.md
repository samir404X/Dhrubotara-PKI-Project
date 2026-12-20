# Appendices A1–A9 — Project-specific starter tables

Replace pending observations with actual results from the lab. The scenario and four requested Dhaka locations are represented in the architecture document.

## A2. Stakeholder register

| Stakeholder | Needs | Conflicts with | Design response |
|---|---|---|---|
| Patients | Private, fast access; genuine results | Strong authentication may add friction | HTTPS, simple portal, no patient client certificate |
| Referring doctors | Fast reports; easy authenticity check | Verification steps add time | Signed PDF visible in standard PDF readers; one-page verification guide |
| Pathologists | Fast signing; prevent key misuse | Emergency signing versus dual control | Dedicated signing key, controlled signing workstation, incident process |
| Branch/front desk staff | Uploads work despite link drops | mTLS and expiry can interrupt uploads | Per-device certificate, clear errors, local retry queue |
| IT officers | Simple renewal and 2 a.m. recovery | Strong controls increase operational steps | Scripts, expiry endpoint, runbook, dual approval |
| Management | Low cost, uptime, reputation | Security controls may delay work | Open-source stack, risk-based fail-closed upload, escalation path |
| Employers/corporate clients | Reliable reports | Privacy limits access to patient data | Signature verification, minimal disclosure |
| Regulators/law enforcement | Lawful handling and evidence | Retention and privacy may conflict | Documented retention, access log, legal request procedure |

### Conflicts and resolutions
1. Fast branch upload vs strong device identity: mTLS remains mandatory; local retry queue handles temporary WAN outage.
2. Emergency availability vs revocation checking: branch upload fails closed if revocation state is unavailable; central Dhanmondi lab and previously issued signed reports remain available.
3. Staff monitoring vs privacy: no blanket TLS interception; use targeted security logs, notice, role-based access and a documented legal basis.
4. Renewal workload vs short validity: 90-day leaf certificates plus 30-day warning; automate renewal in a later production phase.

## A3. STRIDE threat and risk register

Scale: likelihood 1–5, impact 1–5, risk = likelihood × impact. Ratings are initial design estimates; adjust after your own threat workshop.

| ID | STRIDE / threat | Asset | L | I | Risk | Control | Test |
|---|---|---|---:|---:|---:|---|---|
| T-01 | Spoofing: rogue portal certificate | Portal identity | 3 | 5 | 15 High | Root chain + SAN verification | TC-01, TC-02, TC-03 |
| T-02 | Tampering: forged lab report | Signed PDF | 3 | 5 | 15 High | Dedicated PDF signature | TC-14, TC-15 |
| T-03 | Repudiation: disputed upload/signing action | Audit log | 3 | 4 | 12 High | Timestamped event log, signer identity | TC-06, TC-16 |
| T-04 | Information disclosure: intercepted branch upload | Sample registration | 3 | 5 | 15 High | TLS 1.2/1.3 + mTLS | TC-06, TC-07 |
| T-05 | Denial of service: expired branch certificate | Branch service | 4 | 3 | 12 High | 30-day expiry warning, renewal procedure | TC-08, TC-11 |
| T-06 | Elevation of privilege: wrong-EKU cert used as branch | Upload gateway | 3 | 4 | 12 High | EKU and branch identity check | TC-05 |
| T-07 | Expired/revoked certificate still accepted | Branch identity | 3 | 5 | 15 High | Validity and revocation checks; fail closed | TC-08, TC-09, TC-10 |
| T-08 | Protocol downgrade to TLS 1.0 / weak cipher | Portal/upload | 3 | 4 | 12 High | TLS minimum 1.2; AEAD ECDHE suites | TC-12, TC-13 |
| T-09 | Theft of issuing-CA private key | CA trust | 2 | 5 | 10 High | Encrypted key, ACL, backup, dual control | Key access review |
| T-10 | AI voice/email impersonation | CA issuance | 4 | 5 | 20 Critical | Known-number callback + two approvers | TC-16 |

### Attack tree: obtain a trusted portal certificate

```text
Obtain trusted portal certificate
  OR
  ├── Compromise issuing CA
  │   ├── Steal issuing-CA private key
  │   └── Abuse unauthorized CA account
  ├── Bypass issuance approval
  │   ├── Impersonate manager/pathologist (AI voice/email)
  │   └── Skip callback or second approver
  └── Misuse existing certificate
      ├── Wrong SAN / hostname
      └── Reuse expired or revoked certificate
```

### Attack tree: make a forged report look genuine

```text
Make forged report look genuine
  OR
  ├── Steal document-signing private key
  ├── Modify a signed PDF and hope verifier ignores warning
  ├── Replace the signer certificate / trust chain
  └── Exploit weak verification process
      ├── Doctor checks only scanned signature image
      └── Employer does not verify PDF signature status
```

## A4. Design decision record

| ID | Decision | Alternatives | Choice and reason | Remaining risk | Test |
|---|---|---|---|---|---|
| D-01 | Minimum TLS version | TLS 1.0/1.1 compatibility; TLS 1.2; TLS 1.3 only | TLS 1.2 minimum, TLS 1.3 preferred; old PC isolated and upgraded | Old PC may need replacement | TC-12, TC-13 |
| D-02 | Revocation unavailable | Fail open; fail closed | Fail closed for branch uploads because a compromised branch could expose health data; central report service remains separate | Branch upload backlog | TC-09, TC-10 |
| D-03 | Leaf certificate lifetime | 1 year; 90 days; 30 days | 90 days balances exposure and small IT team's workload; 30-day warning | Manual renewal may be missed | TC-11 |
| D-04 | CA key storage | Plain file; encrypted file; TPM/HSM | Encrypted software keys for the student lab; TPM/HSM planned for production | Software key extraction remains possible | Key handling review |

## A5. Standards gap analysis

| Standard / guide | Topic applied | Lab application | Gap / resolution |
|---|---|---|---|
| RFC 5280 | X.509 PKI and CRL profile | CA hierarchy, EKU, SAN, CRL | Private CA lifecycle is simplified; document explicit policy and validation procedure |
| RFC 8446 | TLS 1.3 | TLS 1.3 preferred | Python/OpenSSL build may affect supported cipher groups; record negotiated version |
| NIST SP 800-52 Rev. 2 | TLS configuration | TLS 1.2/1.3 and strong cipher policy | Written for US federal systems; use as technical benchmark, not Bangladesh law |
| NIST SP 800-57 | Key management | Key generation, storage, backup, rotation and compromise plan | No HSM/TPM in lab; encrypted software key is a stand-in |
| OWASP TLS guidance | HTTPS configuration | HSTS, redirect, secure suites, no legacy TLS | Local Python server is a demo; production should use hardened reverse proxy |
| CA/Browser Forum Baseline Requirements | Publicly trusted TLS certificate practices | Validity and SAN as comparison points | Not binding on a private academic CA; use only as benchmark |

## A6. Interaction matrix

| Requirement A | Requirement B | Conflict | Resolution |
|---|---|---|---|
| mTLS branch uploads | Branch link reliability | WAN drops interrupt upload | Local retry queue; do not weaken TLS |
| Certificate expiry | 24/7 report availability | Expired cert blocks branch upload | 30-day warning and renewal runbook; central lab remains available |
| Revocation fail-closed | Emergency workflow | CRL/status unavailable | Local revocation database, fail closed for new uploads, alert IT |
| PDF signing | Easy doctor verification | PKI concepts may confuse non-technical users | Signature visible in PDF reader and one-page check guide |

## A7. Test-case register

All Observed/Evidence cells must be completed after execution. Do not mark a test PASS without a captured result.

| ID | Req. | Threat | Test | Expected result | Observed | Evidence |
|---|---|---|---|---|---|---|
| TC-01 | R4 | Invalid chain | Verify a branch certificate against the lab root and intermediate | Valid chain accepted | PENDING | E-01 |
| TC-02 | R4 | Untrusted CA | Present a self-signed/untrusted branch cert | Rejected | PENDING | E-05 |
| TC-03 | R5 | Hostname mismatch | Connect using a hostname not in server SAN | Rejected | PENDING | E-02 |
| TC-04 | R4 | Unauthorized issuance | Submit request with one approver | Refused and logged | PENDING | E-11 |
| TC-05 | R6 | Wrong certificate type | Use document signer cert for branch upload | Rejected; no file stored | PENDING | E-05 |
| TC-06 | R6 | Valid branch | Upload with valid Mohammadpur client certificate | HTTP 201; record stored | PENDING | E-04 |
| TC-07 | R6 | Missing client certificate | Connect to mTLS upload without a client cert | TLS handshake refused; logged | PENDING | E-05 |
| TC-08 | R6/R7 | Expired certificate | Use expired branch certificate | TLS/application rejects | PENDING | E-06 |
| TC-09 | R7 | Revoked certificate | Revoke Banasree/Jatrabari cert then upload | Rejected; no file stored; logged | PENDING | E-06 |
| TC-10 | R7 | Revocation data unavailable | Temporarily make revocation state unavailable in isolated test | Fail closed | PENDING | E-06 |
| TC-11 | R7 | Expiry warning | Inspect cert-status endpoint for a cert within 30 days | Warning flag true | PENDING | E-07 |
| TC-12 | R5 | Downgrade | Attempt TLS 1.0 | Handshake refused | PENDING | E-08 |
| TC-13 | R5 | Weak cipher | Offer AES128-SHA only | Handshake refused | PENDING | E-08 |
| TC-14 | R8 | Genuine report | Verify original signed PDF | Signature valid | PENDING | E-09 |
| TC-15 | R8 | Tampered report | Modify signed PDF and verify copy | Signature invalid | PENDING | E-10 |
| TC-16 | R13 | AI impersonation | Urgent request without callback and second approver | Blocked and logged | PENDING | E-11 |

## A8. Resources register

| Resource | Type | Used for | Why chosen | Limitation |
|---|---|---|---|---|
| Python 3.11/3.12 | Runtime | Portal, scripts, tests | Familiar, cross-platform | Must manage dependencies |
| cryptography | Library | X.509 CA and certificate operations | Open-source, modern API | Software key storage only |
| Flask | Framework | Demo portal and upload API | Small, quick to implement | Development server is not production-grade |
| Python ssl / OpenSSL | TLS | TLS and mTLS server | Included with Python | OpenSSL build affects protocol/cipher availability |
| pyHanko | Library | PDF digital signatures | Standards-based PDF signatures | TSA/OCSP deployment not included |
| pytest | Test framework | Automated test suite | Fast and repeatable | Live network tests need running service |
| ReportLab | Library | Synthetic PDF creation | Simple report generation | Not a laboratory information system |

## A9. Learning log starter

| Date | Member | What was new | How learned | Principle | Evidence |
|---|---|---|---|---|---|
| [date] | [member] | CA hierarchy and certificate path validation | RFC 5280 + lab tests | Chain of trust | E-01 / TC-01 |
| [date] | [member] | Client authentication and EKU | Python SSL tests | Least privilege | E-04 / TC-05 |
| [date] | [member] | CRL and fail-closed behavior | Revoke-and-retry exercise | Revocation must be enforced | E-06 / TC-09 |
| [date] | [member] | PDF signature verification | pyHanko test | Integrity and non-repudiation | E-09 / TC-15 |
