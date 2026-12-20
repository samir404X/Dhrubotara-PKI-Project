# Report Draft Outline (fill in observed results before submission)

1. Executive Summary — Two-tier private PKI, TLS portal, mTLS branch uploads, CRL/revocation, signed PDF reports. State measured results and remaining risks.
2. System, Diagrams and Assets — Use `architecture.md`; add at least 15 assets with confidentiality/integrity/availability ratings.
3. Stakeholders — Patients, doctors, pathologists, branch/front desk staff, IT officers, management, employers/corporate clients, regulators/law enforcement. Explain at least three conflicts.
4. Threat Model and Risks — STRIDE by trust boundary; include wrongly issued certificate, expired/revoked certificate, downgrade, key theft and hostname mismatch. Add attack trees for trusted portal certificate and forged report.
5. AI-Driven Threat — Voice-clone or AI email impersonation; dual approval, known-number callback, role separation, issuance logs and no private-key export.
6. Security Design — CA hierarchy, certificate policy, TLS, mTLS, revocation, report signing and key lifecycle.
7. Standards and Gaps — RFC 5280, RFC 8446, NIST SP 800-52 Rev.2, NIST SP 800-57, OWASP TLS guidance and applicable CCA guidance. Cite exact versions/clauses.
8. Design Decisions — At least three trade-offs: fail-closed revocation, TLS 1.2 for the legacy endpoint, 90-day leaf validity, software key storage versus TPM.
9. Implementation — Record actual Python/library versions, commands, cert serials/fingerprints and sanitized config. Never include private keys.
10. Testing — Copy actual pytest and manual TLS results into Appendix A7; attach labelled evidence.
11. Legal Analysis — Verify current Bangladeshi laws and CCA requirements from official sources before submission. Distinguish private lab CA signatures from licensed CA signatures.
12. Ethical Analysis — Use ACM Code of Ethics and rights-based framework for staff traffic inspection or key compromise dilemma.
13. Interactions and Innovation — Explain how mTLS, certificate usage and report signing interact; identify original team work.
14. Adaptation and Reflection — Post-quantum migration, shorter certificate lifetimes, AI impersonation, legal changes; triggers and concrete changes.
15. Resources, Limits, Conclusion and Contributions — Tool register, limits, team contribution table.
16. References and Appendices — IEEE/APA consistently; A1–A9; evidence; Form B/C.

IMPORTANT: Replace all planned/expected results with actual observations from your own run. Do not claim a test passed unless it was executed.
