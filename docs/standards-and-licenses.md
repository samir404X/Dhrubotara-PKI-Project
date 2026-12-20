# Standards, Guidance and Third-Party Licences

## Standards comparison (A5 expanded)

| Standard / guide | Design topic | How Dhrubotara applies it | Gap or conflict | Resolution |
|---|---|---|---|---|
| RFC 5280 (Internet X.509 PKI Certificate and CRL Profile) | Certificate path validation, CA constraints, EKU, SAN, CRL | Two-tier CA, CA BasicConstraints/pathLen, serverAuth/clientAuth/documentSigning profiles, CRL | RFC describes PKIX structures, not Dhrubotara's local approval workflow or privacy obligations | Add a written CP, two-person approval and audit logging |
| RFC 8446 (TLS 1.3) | TLS 1.3 handshake, downgrade protection, cipher suites | TLS 1.3 preferred; TLS 1.2 minimum; no TLS 1.0/1.1 | The lab's local Python/OpenSSL build and legacy branch OS may constrain negotiation | Keep TLS 1.2 only with ECDHE AEAD suites; isolate/replace old PC rather than enabling obsolete TLS |
| NIST SP 800-52 Rev. 2 | TLS selection and configuration | Use TLS 1.2/1.3 policy, strong suites, disable obsolete protocols | Written for US federal systems and has its own update context; not Bangladesh law | Use as technical benchmark; record actual negotiated version and scan output |
| NIST SP 800-57 Part 1 Rev. 5 | Key lifecycle and cryptoperiod | Separate root/issuing/leaf keys, encrypted storage, backup, rotation, compromise runbook | No TPM/HSM in lab; one IT team has limited PKI experience | Use encrypted software keys for lab; production requires TPM/HSM or managed signing service and tested backup |
| OWASP TLS Cheat Sheet | Web transport configuration | HTTPS-only, HSTS, HTTP redirect, TLS 1.2+ and strong suites | Does not define certificate issuance governance or report signature validation | Pair with RFC 5280 and local certificate policy |
| Mozilla Server Side TLS Guidelines | Server cipher and protocol hardening | TLS 1.2/1.3 profile, no legacy versions | Browser/server compatibility profile changes over time | Pin the guideline version used in the report and re-check before production |
| CA/Browser Forum Baseline Requirements | Publicly trusted TLS certificate issuance | Use SAN, lifecycle and short validity as comparison points | Written for publicly trusted Web PKI, not a private academic CA | Treat as a benchmark only; do not claim public-browser trust |
| Bangladesh IT (CA) Rules 2010, Schedule II | Licensed CA technical standards | X.509v3, PKIX, CRL, PKCS#8/PKCS#10 concepts | Schedule II lists MD5/SHA-1 and RSA 512/1024/2048; this is not an adequate modern security profile | Our private lab uses SHA-256, RSA 2048+ and TLS 1.2/1.3; a licensed CA must follow Controller's current directions and applicable updates |
| BCC-CA Digital Certificate Interoperability Guideline (2016) and BCC-CA CPS | Bangladesh CA interoperability | Two-tier CA, chain, CRL and certificate profiles are documented | Public licensed CA ecosystem has additional licensing, subscriber identity, audit and directory duties | The lab is not licensed; production should use a licensed CA or seek CCA approval |

## Technical trade-offs

1. **TLS 1.2 fallback:** TLS 1.3 is preferred, but a legacy branch endpoint may require TLS 1.2. Only ECDHE AEAD suites are enabled. A machine unable to support TLS 1.2 is isolated and replaced; TLS 1.0/1.1 are not enabled.
2. **Fail-closed revocation:** A branch upload is refused if revocation state cannot be read. This reduces the risk of a compromised branch device being accepted, while the local queue prevents data loss during WAN outages. The trade-off is delayed new sample registration.
3. **90-day leaf validity:** Shorter validity limits the period of exposure after key compromise but increases renewal work. A 30-day warning and future ACME automation are planned.
4. **Software keys vs TPM/HSM:** Encrypted software keys are affordable and suitable for an isolated classroom lab. They do not provide the same non-exportability as a hardware-backed key. Production must migrate to TPM, smart card, HSM or licensed CA signing service.

## Third-party software licence register

The final team must preserve the licence text distributed with the exact installed release. Verify package metadata after installation and add the corresponding licence files to the final submission if required.

| Dependency | Purpose | Licence (verified from project/PyPI source) | Compliance action |
|---|---|---|---|
| Python | Runtime | PSF License | Retain Python notice where redistributing binaries |
| OpenSSL 3.x (used by Python's TLS stack/build) | TLS and crypto backend | Apache License 2.0 for 3.0+ | Retain licence/notice; note crypto backend version |
| cryptography | X.509 and key operations | Apache-2.0 OR BSD-3-Clause | Retain selected licence notice |
| Flask | Web application | BSD-3-Clause | Retain copyright and licence text |
| pyHanko | PDF digital signatures | MIT | Retain copyright and licence text |
| pytest | Automated testing | MIT | Retain notice if redistributed |
| ReportLab | Synthetic PDF creation | BSD | Retain notice and disclaimer |

The project scripts written by the student team should have a separate project licence only if the team and course policy agree. Do not claim ownership of third-party libraries. The final `requirements.txt` is a version range, so the build log must record exact resolved versions (`python -m pip freeze`).

## References

- RFC 5280: https://www.rfc-editor.org/rfc/rfc5280
- RFC 8446: https://www.rfc-editor.org/rfc/rfc8446
- NIST SP 800-52 Rev. 2: https://csrc.nist.gov/pubs/sp/800/52/r2/final
- NIST SP 800-57 Part 1 Rev. 5: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- OWASP TLS Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
- Mozilla Server Side TLS: https://wiki.mozilla.org/Security/Server_Side_TLS
- CA/Browser Forum Baseline Requirements: https://cabforum.org/working-groups/server/baseline-requirements/
- Bangladesh IT (CA) Rules 2010: https://www.cirt.gov.bd/wp-content/uploads/2020/06/IT_CA__English__Final_2020_06_06.pdf
- BCC-CA downloads and licence repository: https://mtls-demo.bcc-ca.gov.bd/content/downloads
- cryptography licence metadata: https://pypi.org/project/cryptography/
- Flask licence: https://flask.palletsprojects.com/en/stable/license/
- pyHanko licence: https://github.com/MatthiasValvekens/pyHanko
- OpenSSL licence: https://www.openssl-library.org/source/license/
- ReportLab licensing: https://docs.reportlab.com/developerfaqs/
