# Sections 11–12: Legal and Ethical Analysis (Bangladesh-focused draft)

**Research date: 19 December 2026.** This is an academic project analysis, not a legal opinion. The final report should cite the official Bangla statutory text and confirm any later regulations or gazette notifications before submission.

## 11.1 Cyber offences and lawful testing

The current statutory reference is the **Cyber Security Act, 2026 (Act No. 81 of 2026)**, which states that it is effective from 21 May 2025. Its definition of illegal entry covers access to a computer, digital device, network or information system without permission or beyond the conditions of permission. Sections 21 and 22 address cyber-space forgery and cyber-space fraud. A person who steals the issuing-CA key, accesses a server without authorization, changes a report, or uses a false identity to obtain certificate issuance may engage these offences depending on the evidence and statutory elements. An AI-generated voice alone should not be described as automatically criminal; the impersonation becomes legally relevant when the required elements of unlawful access, forgery, fraud or harm are established.

The **Bangladesh Telecommunication (Amendment) Act, 2026 (Act No. 51 of 2026)** inserted section 70(3) into the Bangladesh Telecommunication Regulation Act, 2001. It criminalizes, without reasonable cause, copying or using another person's voice, image or other personally identifiable sensitive/biometric data through AI in a way that harms that person. Section 71 addresses unlawful interception of conversations using telecommunication equipment. Section 97A provides a lawful-interception framework based on legality, necessity, proportionality, accountability, a specific purpose and period, authorized officials, and court/review approval (with a limited emergency authorization pathway). Dhrubotara should not treat this as permission for private blanket monitoring; it is a state-authorized lawful-interception framework.

**Testing authorization statement:** All tests in this project are performed only against the project team's own local Windows lab, on `localhost` and reserved `.test` names, using synthetic records and keys generated for the lab. The team has written authorization from the fictional system owner for the stated scope and test window. No university, third-party, public, production or real patient system is scanned or accessed. The team will stop if traffic leaves the lab boundary and will preserve test logs. This removes the unauthorized-access element only for the expressly authorized lab scope; it does not authorize testing other systems.

## 11.2 Data protection and NID data

The current law is the **Personal Data Protection Act, 2026 (Act No. 63 of 2026)**. Section 2(21)(f) expressly lists health-related data as sensitive personal data; section 2(22) includes physical/mental condition, past/current/future health records and data collected while registering or providing healthcare. Therefore test results, report PDFs, patient references and associated portal data must be treated as sensitive personal data. The Act applies to data fiduciaries and processors processing personal data in Bangladesh and also contains extraterritorial scope for certain processing concerning people in Bangladesh.

Relevant duties include:
- Section 5: use a lawful basis; consent must be free, specific, clear and withdrawable where consent is used. The data fiduciary carries the burden of demonstrating valid consent.
- Section 7: sensitive personal data may be processed only under a permitted condition, including specific consent and other listed grounds. A diagnostic laboratory must document the applicable basis for treatment/service processing and limit secondary uses.
- Section 15: accountability and transparency; inform data subjects about collection categories, purposes, risks and how rights may be exercised.
- Section 16: do not disclose personal data for a purpose different from the collection purpose without consent, subject to the Act's other provisions.
- Section 17: implement appropriate technical and organizational measures, considering sensitivity, harm, scale, retention, available technology and cost. The section expressly identifies pseudonymization, encryption, confidentiality, integrity, availability, resilience, restoration, periodic risk assessment, testing and monitoring.
- Section 18: do not retain personal data beyond the period prescribed for the purpose, subject to statutory exceptions.
- Section 19: maintain a register of records relating to processed personal data for at least five years, subject to section 18 and other specific laws. This is a processing-record register requirement; it must not be confused with a universal five-year retention period for every underlying patient report.
- Section 20: where a personal-data breach is likely to cause significant harm, notify the National Data Management Authority in the form, manner and time prescribed by regulations. The Act's text delegates exact form/timing to regulations; do not invent a 72-hour deadline unless a current regulation says so. Document the incident, affected data, number/classes of subjects, impact and mitigation.
- Section 22: prepare a data-protection plan identifying potential harm and technical/organizational measures.

The Act says sections 23 and 31–35 become effective on a date to be set by government notification after 18 months from issuance. As at 19 December 2026, do not state that section 23's Chief Data Officer requirement is already in force without checking for a later commencement notification. Dhrubotara should nevertheless assign a named privacy/security owner voluntarily.

The **National Identity Registration Act, 2023** is relevant where Dhrubotara accesses or discloses data from the national identity register or handles NID data under the specific statutory scheme. Sections 21–22 address unauthorized access/use and disclosure in the NID context. For ordinary NID numbers that corporate clients supply to Dhrubotara, the Personal Data Protection Act is the primary general data-protection analysis; do not assume every possession of an NID number automatically makes the lab a National ID Wing operator. The design therefore avoids collecting NID in the lab demo and uses synthetic patient references only.

## 11.3 Digital signatures and the private CA

The **Information and Communication Technology Act, 2006 (Act No. 39 of 2006)** defines an electronic signature by reference to unique linkage to the signer, identification of the signer, secure creation under the signer's control, and a link to the data that detects later changes (section 2(1)). Sections 5–7 recognize electronic authentication/records/signatures in the prescribed manner. However, an “Electronic Signature Certificate” is a certificate issued under section 36, and the Act defines a Certifying Authority as a person/entity licensed under section 18 read with section 22. The **Information Technology (Certifying Authorities) Rules, 2010** establish licensing, CPS, identity verification, approved issuance, certificate status, compromise/revocation, CRL and audit duties for licensed CAs.

Dhrubotara's lab Root CA and Issuing CA are **private academic PKI components, not a CCA-licensed Certifying Authority**. They can create a cryptographic signature that proves the PDF has not changed since signing and ties the signature to a particular lab public key. The project must not claim that the lab certificate is a CCA-issued Digital Signature Certificate or that it automatically obtains the statutory presumptions for a “secure digital signature.” Under the Evidence Act, section 65B governs admissibility of digital-record computer output when its conditions and certificate requirements are met; section 73A allows verification using a Digital Signature Certificate/public key; section 85B creates presumptions for secure digital records/signatures, not every self-signed or private-CA signature. The signed PDF plus chain, audit trail, signer authorization, key custody and section 65B evidence certificate may support authenticity, but legal admissibility and weight remain for the court/recipient.

For reports used in employment or visa decisions, Dhrubotara should either (a) retain the private PKI for internal integrity and add a licensed-CA signature service for external reliance, or (b) obtain CCA/Controller approval and operate as a licensed CA after meeting licensing, CPS, audit, directory, revocation and operational requirements. The lower-cost academic prototype chooses (a) as the production recommendation; the lab itself only demonstrates technical signing.

## 11.4 Telecoms and lawful access

The Bangladesh Telecommunication Regulation Act, 2001 as amended by the Bangladesh Telecommunication (Amendment) Act, 2026 contains provisions on AI voice/image cloning that harms another person (section 70(3)), unlawful interception (section 71), and lawful interception (section 97A). Section 97A is directed to authorized lawful-interception activity and requires a specific purpose, limited period, necessity, proportionality, legality, accountability and approval. Dhrubotara is a diagnostic laboratory, not a telecom operator. It should not create a general decryption backdoor or intercept all staff browsing. If it receives a lawful data request, the legal officer should authenticate the issuing authority, verify statutory power and scope, preserve relevant records, disclose only the data lawfully requested, log the decision and retain the order and disclosure record. It should not disclose private keys unless a specific valid legal obligation requires it and counsel confirms the scope.

## 11.5 Software licences and ownership

The lab uses third-party packages under their own licences. The project must keep licence notices and comply with the conditions; it must not remove copyright notices or imply that dependencies are owned by the student team. The dependency manifest is in `requirements.txt`; the team should record the exact installed versions and corresponding licence texts in the final resource register. The project team owns only the original code to the extent provided by the Copyright Act, 2023 and university/course rules. The Copyright Act, 2023 (Act No. 34 of 2023) addresses computer/software and IT-based digital works; ownership may depend on whether work was created under employment/commission or an agreement. Since this is a student group assignment, members should record who authored each module and check EWU's course/IP policy before claiming exclusive ownership. Use only compatible open-source dependencies and include a third-party notices file.

## 11.6 GDPR and HIPAA comparison

If the same processing falls within the GDPR's territorial scope (for example, an EU establishment or offering/monitoring services to people in the EU), health data is a special category under Article 9. The controller needs an Article 6 legal basis and an Article 9 condition; Article 32 requires risk-appropriate technical and organizational security, including encryption/pseudonymization, resilience, restoration and regular testing. Article 33 generally requires notification to the supervisory authority within 72 hours after awareness unless the breach is unlikely to result in risk; Article 34 requires communication to individuals when high risk is likely. Dhrubotara's PKI, mTLS, signed reports and audit logs align with Article 32 but do not replace governance, rights handling, processor contracts or cross-border transfer controls.

HIPAA applies only if the organization is a U.S. covered entity or business associate, not merely because it holds health data. The HIPAA Security Rule (45 CFR Part 160 and Part 164 Subparts A/C) requires administrative, physical and technical safeguards for electronic protected health information, including access control, audit controls, authentication, integrity and transmission security. The Breach Notification Rule (45 CFR §§164.400–414) requires notices for breaches of unsecured PHI; individual notice is generally without unreasonable delay and no later than 60 days after discovery, with separate thresholds/timing for HHS/media reporting. The project’s mTLS, signing and logs address technical safeguards but do not implement the full HIPAA administrative/physical program or business-associate agreements.

## 12. Ethical analysis: secret inspection of staff traffic

**Dilemma.** Management asks IT to use the internal CA to decrypt and inspect all staff web traffic, including personal banking and messaging, without telling staff. The legitimate objective is to detect data exfiltration and malware. The opposing duty is to respect employee privacy, confidentiality and third-party data. A blanket covert TLS interception system would collect information unrelated to the security purpose, expose sensitive third-party content and create a new high-value surveillance capability.

**Professional code.** ACM Code of Ethics principles 1.2 (avoid harm), 1.6 (respect privacy) and 1.7 (honor confidentiality) are directly relevant. Principle 1.2 requires considering harms to individuals and groups; 1.6 requires respecting privacy and using personal information only for legitimate purposes; 1.7 requires protecting confidential information except where there is evidence of a legal violation or policy breach and disclosure is authorized/required.

**Framework.** Apply the Rights Lens: employees and patients have legitimate privacy and confidentiality interests; management has a legitimate interest in a secure service. A rights-respecting control must be necessary, proportionate, transparent and limited to the security purpose.

**Decision.** Reject blanket secret decryption. Use targeted monitoring instead: network flow metadata, DNS/security events, endpoint telemetry, malware indicators and access/audit logs. If content inspection is required for a specific incident, obtain written authorization, notify staff through an acceptable-use policy, limit scope and duration, exclude personal banking/health/private messaging where possible, require two-person approval, log every inspection, restrict access, and delete collected content under a retention schedule. If a government lawful-interception order arrives, route it through legal review and the statutory authorization process; do not rely on management's informal request.

**Design impact.** The lab has no blanket TLS interception feature. It logs certificate issuance, mTLS rejections and upload events only. The report recommends an acceptable-use policy, role-based log access, short retention for operational logs, separate processing records, and periodic privacy impact review.

## References (IEEE-style starter list)

[1] Government of Bangladesh, *Cyber Security Act, 2026*, Act No. 81 of 2026, 10 Apr. 2026. https://bdlaws.minlaw.gov.bd/act-print-1710.html

[2] Government of Bangladesh, *Personal Data Protection Act, 2026*, Act No. 63 of 2026, 10 Apr. 2026. https://bdlaws.minlaw.gov.bd/act-print-1692.html

[3] Government of Bangladesh, *Bangladesh Telecommunication (Amendment) Act, 2026*, Act No. 51 of 2026, 10 Apr. 2026. https://bdlaws.minlaw.gov.bd/act-print-1680.html

[4] Government of Bangladesh, *Information and Communication Technology Act, 2006*, Act No. 39 of 2006, as amended. https://bdlaws.minlaw.gov.bd/act-details-950.html

[5] Government of Bangladesh, *Information Technology (Certifying Authorities) Rules, 2010*. Bangladesh Computer Emergency Response Team (BGD e-GOV CIRT). https://www.cirt.gov.bd/wp-content/uploads/2020/06/IT_CA__English__Final_2020_06_06.pdf

[6] Government of Bangladesh, *The Evidence Act, 1872*, §§65A–65B, 73A, 85B–85C, as amended by the Evidence (Amendment) Act, 2022. https://bdlaws.minlaw.gov.bd/act-print-24.html

[7] Government of Bangladesh, *National Identity Registration Act, 2023*. https://bdlaws.minlaw.gov.bd/act-print-1458.html

[8] Government of Bangladesh, *Copyright Act, 2023*, Act No. 34 of 2023. https://bdlaws.minlaw.gov.bd/act-print-1452.html

[9] Bangladesh Computer Council, Certifying Authority (BCC-CA), “Downloads: Acts and Policies, Time Stamping Guidelines, Digital Certificate Interoperability Guideline, eSign Guideline, BCC-CA CPS and Certifying Authority License.” https://mtls-demo.bcc-ca.gov.bd/content/downloads

[10] European Parliament and Council, “Regulation (EU) 2016/679 (General Data Protection Regulation),” Arts. 3, 6, 9, 32–34. https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/

[11] U.S. Department of Health and Human Services, “The Security Rule,” 45 CFR Part 160 and Part 164, Subparts A and C. https://www.hhs.gov/hipaa/for-professionals/security/index.html

[12] U.S. Department of Health and Human Services, “Breach Notification Rule,” 45 CFR §§164.400–414. https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html

[13] Association for Computing Machinery, *ACM Code of Ethics and Professional Conduct*, 2018, principles 1.2, 1.6 and 1.7. https://www.acm.org/code-of-ethics

[14] Markkula Center for Applied Ethics, “A Framework for Ethical Decision Making,” Rights Lens. https://www.scu.edu/ethics/ethics-resources/a-framework-for-ethical-decision-making/
