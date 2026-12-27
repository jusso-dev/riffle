# Compliance mapping

Riffle matches each finding to the Australian obligations it bears on. It supports a compliance decision and does not make one.

Every citation below was read in the published instrument on 26 December 2026. If an instrument changes, check the source again before changing `ComplianceCatalogue.cs`.

## What a result means

| Status | Shown as | Meaning |
| --- | --- | --- |
| `compliant` | No issues found | A scan inspected data and found nothing that bears on the control. |
| `attention` | Needs attention | Open findings of medium or low severity, or a question that only a person can answer. |
| `non-compliant` | Issues found | Open findings of high or critical severity. |
| `unverified` | Not verified | There is evidence, but not enough to conclude. For example, the location of a store is not known. |
| `not-assessed` | Not assessed | No scan has inspected any data. |

Some controls are marked **Check**. A scan can only raise the question, for example whether an overseas store is allowed, so these never show as "Issues found".

If a source could not be fully observed, the summary carries a `limitation` that names it. Checks sent to a compliance platform are then `WARNING` and not `PASS`.

## Choosing what applies to you

By default every framework is shown. Set `frameworks` in the workspace policy, or apply a sector preset, to show only the ones that apply. The change takes effect at once and does not need a new scan.

## Frameworks

| ID | Framework | Edition checked |
| --- | --- | --- |
| `PRIVACY_ACT_1988` | [Privacy Act 1988 (Cth)](https://www.legislation.gov.au/C2004A03712/latest/text) | Compilation 105, 10 December 2026 |
| `PSPF` | [Protective Security Policy Framework (PSPF)](https://www.protectivesecurity.gov.au/pspf-annual-release) | Release 2026 |
| `ASD_ISM` | [ASD Information Security Manual (ISM)](https://www.cyber.gov.au/ism) | December 2026 |
| `APRA_CPS_234` | [APRA CPS 234 Information Security](https://www.apra.gov.au/standards/cps-234) | In force since 1 July 2019 |
| `SOCI_CIRMP` | [Critical infrastructure risk management program (SOCI Act)](https://www.legislation.gov.au/F2023L00112/latest/text) | CIRMP Rules, compilation 2, 10 June 2026 |
| `ESSENTIAL_EIGHT` | [ASD Essential Eight and ASD Essentials](https://www.cyber.gov.au/essentials) | Essential Eight, November 2023, and ASD Essentials, October 2026 |
| `STATE_CYBER_AU` | [State policies (NSW, Victoria, Queensland)](https://www.digital.nsw.gov.au/policy/cyber-security-policy) | NSW CSP 2026-2027, VPDSS 2.0, IS18 v10.0.0 |
| `HEALTH_RECORDS_AU` | [Health and NDIS records](https://www.legislation.gov.au/C2010A00072/latest/text) | Healthcare Identifiers Act, HRIP Act (NSW), Health Records Act (Vic), NDIS Practice Standards |
| `DEFENCE_DISP` | [Defence Industry Security Program (DISP)](https://www.defence.gov.au/business-industry/industry-governance/industry-regulators/defence-industry-security-program) | DSPF Control 16.1, January 2026 |
| `CDR_OPEN_BANKING` | [Consumer Data Right (CDR)](https://www.legislation.gov.au/F2020L00094/latest/text) | CDR Rules, compilation 10 |
| `APRA_CPS_230` | [APRA CPS 230 Operational Risk Management](https://www.apra.gov.au/standards/cps-230) | In force since 1 July 2026 |
| `DIGITAL_ID` | [Digital ID Act 2024 and Accreditation Rules](https://www.legislation.gov.au/F2024L01438/latest/text) | Accreditation Rules, compilation 1 |

## Controls

"Shared too widely" means open to anyone, shared outside the organisation, or open to a very large group inside it. "Stray copy" means a duplicate, an old file, or a file in a personal drive, staging area or Git history.

| ID | Where it is | What it asks for | A finding counts when it holds |
| --- | --- | --- | --- |
| `APP-11.1` | Australian Privacy Principles 11.1 and 11.3 | Take reasonable technical and organisational steps to protect the personal information you hold from misuse, loss and unauthorised access. | Personal information that is shared too widely, not encrypted, or open to the internet |
| `APP-11.2` | Australian Privacy Principle 11.2 | Take reasonable steps to destroy or de-identify personal information you no longer need, unless it is a Commonwealth record or the law requires you to keep it. | **Check.** Personal information that is a stray copy |
| `APP-8.1` | Australian Privacy Principle 8.1 | Before disclosing personal information to someone overseas, take reasonable steps to make sure they will handle it in line with the privacy principles. Publishing it where people overseas can open it counts as disclosure. | **Check.** Personal information that is open to anyone or held overseas |
| `NDB-PART-IIIC` | Privacy Act 1988, Part IIIC | If you suspect a breach likely to cause serious harm, assess it within 30 days, and notify the OAIC and the people affected if it is confirmed. | High-harm personal information that is open to anyone or shared outside the organisation |
| `TFN-RULE-11` | Privacy (Tax File Number) Rule 2015, rule 11 | Take reasonable steps to secure tax file numbers, limit them to people who need them for tax, personal assistance or superannuation law, and securely destroy them when no longer needed. | A tax file number that is shared too widely, not encrypted, open to the internet, or a stray copy |
| `STUDENT-ID-ACT-16` | Student Identifiers Act 2014, section 16(2) | Take reasonable steps to protect records of student identifiers from misuse, loss and unauthorised access. | A student identifier that is shared too widely, not encrypted, or open to the internet |
| `PSPF-0061` | PSPF Requirement 0061 (Information) | Mark security classified information clearly with its classification and any caveat. | **Check.** Sensitive but unlabelled |
| `PSPF-0075` | PSPF Requirement 0075 (Information) | Give classified information to people outside the entity only if they need to know it and hold any clearance it requires. | A marking of OFFICIAL: Sensitive or above that is open to anyone or shared outside the organisation |
| `PSPF-0088` | PSPF Requirement 0088 (Technology) | Hold classified information only on systems authorised to its classification. | A marking of OFFICIAL: Sensitive or above that is marked above its location or open to anyone |
| `PSPF-0111` | PSPF Requirement 0111 (Technology) | Host classified information with a provider certified under the Hosting Certification Framework. | **Check.** A marking of OFFICIAL: Sensitive or above that is held overseas |
| `PSPF-0131` | PSPF Requirement 0131 (Personnel) | Give staff access to classified information only if they need to know it. | A marking of OFFICIAL: Sensitive or above that is shared too widely |
| `PSPF-0028` | PSPF Requirement 0028 (Governance) | Report significant or externally reportable security incidents to the right authority in time. | **Check.** A marking of PROTECTED or above that is open to anyone |
| `ISM-0133` | ISM-0133, Guidelines for cyber security incidents | When data ends up somewhere it should not be, tell its owner and restrict access to it. | A marking of OFFICIAL: Sensitive or above that is marked above its location or open to anyone or shared outside the organisation |
| `ISM-1080` | ISM-1080, Guidelines for cryptography | Use an ASD-approved algorithm when encrypting stored data. This storage reported no encryption at all. | **Check.** Sensitive content that is not encrypted |
| `ISM-1271` | ISM-1271, Guidelines for database systems | Use network access controls so that only the systems that need a database server can connect to it. | Sensitive content that is open to the internet |
| `ISM-1402` | ISM-1402, Guidelines for system access | Keep credentials in a password manager or hardware security module, or store them only as salted hashes. | Any credential |
| `ISM-1572` | ISM-1572, Guidelines for procurement and outsourcing | Record in the contract with each service provider the regions where your data will be processed and stored. | **Check.** Sensitive content that is held overseas |
| `ISM-1852` | ISM-1852, Guidelines for system access | Limit each user's access to what they need for their duties. | Sensitive content that is shared too widely |
| `ISM-2144` | ISM-2144, Guidelines for system access | Change the static credentials an application uses when they are found stored in the clear. | Any credential |
| `CPS-234-20` | CPS 234, paragraph 20 | Classify information assets, including those others manage for you, by how critical and sensitive they are. | **Check.** Sensitive content that is sensitive but unlabelled or marked above its location or a stray copy |
| `CPS-234-21` | CPS 234, paragraph 21 | Protect information assets with timely controls that match their sensitivity, the threats to them and their stage of life, through to disposal. | Any credential, or sensitive content that is shared too widely, not encrypted, open to the internet, or a stray copy |
| `CPS-234-22` | CPS 234, paragraphs 16 and 22 | If a third party manages your information assets, assess its security capability and the design of its controls. | **Check.** Sensitive content that is shared outside the organisation |
| `CPS-234-35` | CPS 234, paragraph 35 | Tell APRA within 72 hours of becoming aware of an information security incident that is material, or that another regulator has been told about. | **Check.** Sensitive content that is open to anyone |
| `CIRMP-6D` | CIRMP Rules, section 6(d) | Treat storing or processing sensitive operational information outside Australia as a material risk in your program. | **Check.** Sensitive content that is held overseas |
| `CIRMP-6F` | SOCI Act, section 9(7), and CIRMP Rules, section 6(f) | If a data store counts as part of your critical infrastructure asset, cover the risks to it in your program. Personal information about 20,000 people or more is one thing that can make it count. | **Check.** Personal information that is shared too widely, not encrypted, or open to the internet |
| `CIRMP-8` | CIRMP Rules, section 8(2) | Reduce, as far as is reasonably practicable, the risk of someone improperly reaching information or systems related to the asset. | Any credential, or sensitive content that is shared too widely |
| `E8-ADMIN-PRIV` | Essential Eight, Restrict administrative privileges, Maturity Level Two | Keep the credentials of service and administrator accounts long, unique, unpredictable and managed. | **Check.** A service credential |
| `ESSENTIALS-PRO-13` | ASD Essentials for enterprise IT, PRO-13 | Scan file shares, code and collaboration tools for keys and passwords, and keep them in an approved secure store. | Any credential |
| `NSW-CSP-1.8` | NSW Cyber Security Policy 2026-2027, requirement 1.8 | Keep an inventory of sensitive data, decide how long to keep it, and dispose of it securely. | **Check.** Personal information or a marking of OFFICIAL: Sensitive or above that is a stray copy |
| `NSW-CSP-3.2` | NSW Cyber Security Policy 2026-2027, requirement 3.2 | Use access controls so that only authorised people have access. | Sensitive content that is shared too widely |
| `NSW-CSP-3.12` | NSW Cyber Security Policy 2026-2027, requirement 3.12.2 | Encrypt stored data with an ASD-approved algorithm. | Sensitive content that is not encrypted |
| `VIC-VPDSS-4` | Victorian Protective Data Security Standards 2.0, Standard 4 | Run an access process that limits people to the information their role needs. | Personal information or a marking of OFFICIAL: Sensitive or above that is shared too widely |
| `QLD-IS18` | Queensland IS18 v10.0.0, reporting requirement 3 | Tell the Cyber Security Unit before storing medium or high impact information outside Australia. | **Check.** Personal information or a marking of OFFICIAL: Sensitive or above that is held overseas |
| `HI-ACT-27` | Healthcare Identifiers Act 2010, section 27 | Take reasonable steps to protect healthcare identifiers from misuse, loss and unauthorised access. | A healthcare identifier that is shared too widely, not encrypted, or open to the internet |
| `NSW-HPP-5` | Health Records and Information Privacy Act 2002 (NSW), Health Privacy Principle 5 | Protect health information with reasonable safeguards, keep it no longer than necessary, and dispose of it securely. | Health information that is shared too widely, not encrypted, open to the internet, or a stray copy |
| `VIC-HPP-4` | Health Records Act 2001 (Vic), Health Privacy Principle 4 | Take reasonable steps to protect health information, and delete it only when the retention rules allow. | Health information that is shared too widely, not encrypted, or open to the internet |
| `NDIS-PS-INFO` | NDIS Practice Standards, Core module, Information management | Keep each participant's information accurate, current and confidential. | An NDIS number that is shared too widely or a stray copy |
| `DSPF-10.1` | Defence Security Principles Framework, Control 10.1 | Protect Defence information with controls that match its marking. | **Check.** A marking of OFFICIAL: Sensitive or above that is shared too widely or marked above its location or a stray copy |
| `DSPF-16.1` | Defence Security Principles Framework, Control 16.1, paragraph 61 | Apply the need-to-know principle to Defence information, including among cleared staff. | A marking of OFFICIAL: Sensitive or above that is shared too widely |
| `DSPF-23.1` | Defence Security Principles Framework, Control 23.1 | Keep Defence information marked PROTECTED or higher only on accredited systems. | **Check.** A marking of PROTECTED or above that is marked above its location or open to anyone or held overseas |
| `CDR-2.2-ACCESS` | CDR Rules, Schedule 2, clause 2.2, item 1 | Accredited data recipients must limit access to CDR data to people who need it. | Bank or card details that is shared too widely |
| `CDR-2.2-ENCRYPTION` | CDR Rules, Schedule 2, clause 2.2, item 2 | Accredited data recipients must encrypt stored CDR data and keep cryptographic keys securely. | Bank or card details that is not encrypted, or a private key |
| `CDR-PS-8` | Competition and Consumer Act 2010, section 56EK (Privacy Safeguard 8) | Do not disclose CDR data overseas unless one of the listed conditions is met. | **Check.** Bank or card details that is held overseas or open to anyone |
| `CDR-PS-12` | Competition and Consumer Act 2010, section 56EO(2) (Privacy Safeguard 12) | Destroy or de-identify CDR data you no longer need, unless the law requires you to keep it. | **Check.** Bank or card details that is a stray copy |
| `CPS-230-28` | CPS 230, paragraphs 24 and 28 | Put working internal controls in place for operational risks, including technology and data risks, and meet CPS 234. | Any credential, or sensitive content that is shared too widely, not encrypted, or open to the internet |
| `CPS-230-60` | CPS 230, paragraphs 52(b) and 60 | Assess the risks of where a service provider operates, and notify APRA before entering a material offshoring arrangement. | **Check.** Sensitive content that is held overseas |
| `DIGITAL-ID-4.1` | Digital ID (Accreditation) Rules 2024, rule 4.1 | Accredited entities must take reasonable steps to prevent, detect and deal with cyber security incidents. | Any credential, or an identity document number that is shared too widely |
| `DIGITAL-ID-4.21` | Digital ID (Accreditation) Rules 2024, rule 4.21 | Accredited entities must protect personal information with approved cryptography when it is stored and sent. | An identity document number that is not encrypted |
| `DIGITAL-ID-4.23` | Digital ID (Accreditation) Rules 2024, rule 4.23 | Accredited entities must have and follow secure processes for managing cryptographic keys throughout their life. | A private key |
| `DIGITAL-ID-S136` | Digital ID Act 2024, section 136 | Entities in the government system must destroy or de-identify personal information they no longer have a legal basis to keep. | **Check.** An identity document number that is a stray copy |

## Limits

- Riffle cannot tell whether a law applies to you. For example, the Consumer Data Right rules bind accredited data recipients, and bank details in a file do not prove it holds CDR data.
- Bank, health and identity numbers are found by pattern and checksum. A match is evidence, not proof.
- The breach assessment works from who *could* open a file. An eligible data breach also needs unauthorised access or disclosure, and likely serious harm.
- State health privacy law and the Defence framework are summarised from public versions. Parts of the Defence framework are restricted.

## Reports

| Report | How to get it | What it holds |
| --- | --- | --- |
| Executive report | `format=html` | Coverage, posture, controls, top findings, access, breach assessment, labels, IRAP preparation and locations. Prints cleanly. |
| Assessor pack | `/api/v1/alignr/assessor-pack` | A ZIP of every report, with a checksum for each file. Check it with `pack-verify`. |
| Board brief | `format=board-brief-md` | One page for executives. Holds no personal information. |
| Evidence | `format=json` | Findings, control results and access, with a checksum. |
| Findings, asset register, controls | `format=csv`, `inventory-csv`, `compliance-csv` | For people to read, in the words the console uses. Items that could not be read are marked "Not known", and formulas are made harmless. Programs should use the JSON. |
| Labels that need fixing | `format=labelling-csv` | Items with no label, or one that is too low. |
| Locations | `format=residency-csv` | Sensitive items held overseas. |
| Breach assessment | `format=ndb-json` | Exposed identifiers and the steps under Part IIIC. |
| Fix list | `format=remediation-md` | Commands to review and run yourself, with duplicates removed. |
| IRAP preparation | `format=irap-json` | Ten checks. An IRAP assessor makes the real decision. |
| SARIF, SIEM events | `format=sarif`, `format=ndjson` | For code scanning tools and log platforms. |
| Audit log | `/api/v1/audit/export` | Each entry carries the hash of the one before it. |

All of these come from `GET /api/v1/reports/export?format=...` unless another path is shown, and from the command line with `--format`. They are made on the Riffle server. Secrets and personal identifiers are masked.

In a pipeline, `residency-check --fail-on-unverified` fails when a location is not confirmed. `--fail-on-offshore` fails only on data known to be overseas.
