---
name: implementing-hipaa-security-rule-safeguards
description: >-
  Implement the HIPAA Security Rule (45 CFR Part 164 Subpart C) to protect electronic
  protected health information (ePHI): conduct the required risk analysis, deploy the
  administrative, physical, and technical safeguards, handle required vs addressable
  implementation specifications, execute Business Associate Agreements, and stand up
  breach-notification readiness. Use when an organization is a HIPAA covered entity or
  business associate, when protecting ePHI, when preparing for an OCR audit or responding
  to a breach, when performing a HIPAA Security Risk Analysis, when drafting or reviewing a
  BAA, or when mapping security controls to the §164.308/310/312/314/316 safeguards. Notes
  the 2025 NPRM proposed changes (not yet final). Keywords: HIPAA, HIPAA Security Rule,
  ePHI, PHI, 45 CFR 164, risk analysis, administrative safeguards, physical safeguards,
  technical safeguards, addressable, required, Business Associate Agreement, BAA, OCR,
  breach notification, HITECH, covered entity, business associate.
domain: cybersecurity
subdomain: compliance-governance
tags:
- hipaa
- hipaa-security-rule
- ephi
- phi
- 45-cfr-164
- risk-analysis
- baa
- breach-notification
- ocr
- compliance
- governance
nist_csf:
- GV.OC-03
- GV.RM-01
- ID.RA-01
- ID.RA-05
- PR.DS-01
- PR.AA-01
- DE.CM-01
mitre_attack:
- T1078
- T1566
- T1486
- T1530
- T1048
---


# Implementing HIPAA Seguridad Rule Safeguards

## Cuándo utilizarlo

- When un organization is a **covered entity** (health plan, clearinghouse, o provider transmitting electronic transactions) o a **business associate** handling **ePHI** on their behalf.
- When standing up o maturing controls to protect **electronic protected health information**.
- When performing el mandatory **HIPAA Seguridad Riesgo Análisis** (§164.308(a)(1)(ii)(A)) — el single most-cited gap in OCR enforcement.
- When preparing para un **OCR audit/investigation** o responding to a suspected **breach**.
- When drafting, reviewing, o remediating a **Business Associate Agreement (BAA)**.
- When mapping existing security controls to el HIPAA safeguard standards y implementation specifications.

> Alcance note: this skill covers el **Seguridad Rule** (ePHI). The **Privacy Rule** (uses/disclosures of all PHI) y el **Breach Notification Rule** are related but distinct; this skill touches breach readiness y BAAs where they intersect security.

## Requisitos previos

- A clear determination of el organization's **role** (covered entity vs business associate) y where ePHI lives, flows, y is stored (un ePHI data map).
- An **asset inventory** of systems that create, receive, maintain, o transmit ePHI.
- Knowledge of el current rule's structure (45 CFR §§164.302–318) y el **required vs addressable** distinction.
- Awareness that a **2025 NPRM** proposes significant changes (see Workflow step 7 y `references/standards.md`) — track but do not assume them as in force.

## Workflow

### 1. Conduct el Seguridad Riesgo Análisis (§164.308(a)(1)(ii)(A))
This is **required** y foundational. Inventory ePHI y systems, identify threats y vulnerabilities, assess current controls, determine likelihood y impact, y assign risk levels. (Pair con el NIST 800-30 methodology y HHS's SRA Tool.) Salida is a documented, dated risk analysis — el artifact OCR asks para first.

### 2. Implement Administrative Safeguards (§164.308)
The largest section. Includes el **Seguridad Management Process** (risk analysis, risk management, sanction policy, information-system activity review), assigned **security responsibility** (a named Seguridad Official), **workforce security**, **information access management**, **security awareness y training**, **security incident procedures**, **contingency planning** (data backup, disaster recovery, emergency-mode operation), **evaluation**, y **BAAs** con business associates.

### 3. Implement Physical Safeguards (§164.310)
**Facility access controls**, **workstation use** y **workstation security**, y **device y media controls** (disposal, media re-use, accountability, data backup y storage).

### 4. Implement Technical Safeguards (§164.312)
**Acceso control** (unique user ID, emergency access, automatic logoff, encryption/decryption), **audit controls**, **integrity** (mechanisms to authenticate ePHI), **person/entity authentication**, y **transmission security** (integrity controls + encryption).

### 5. Resolve "Requerido" vs "Addressable" specifications
Under el current rule, each implementation specification is **Requerido** (debe implement) o **Addressable** (assess whether reasonable y appropriate; if so implement, if not document why y implement un equivalent alternative). **Addressable does not mean optional** — it means make y document a risk-based decision.

### 6. Execute Business Associate Agreements (§164.314 / §164.308(b))
Every business associate that touches ePHI needs a BAA binding it to safeguard ePHI, report incidents, y flow requirements to subcontractors. Maintain el BAA inventory.

### 7. Track el 2025 NPRM proposed changes (NOT yet final)
HHS OCR published un NPRM (Jan 6, 2025) proposing to **remove el required/addressable distinction** (make nearly all specifications required), y to mandate **MFA**, **encryption of ePHI at rest y in transit**, **asset inventory y network maps**, **vulnerability scans every 6 months**, **annual penetration testing**, **72-hour restoration of certain systems/data**, y **annual risk-analysis updates**. **These are proposals** — el current rule remains in force until a final rule is published y effective. Plan toward them, but comply con what is current.

### 8. Stand up breach-notification readiness (45 CFR §§164.400–414)
Define how you detect, assess (el four-factor risk assessment), y report breaches of unsecured PHI: to **individuals** y **HHS** (y **media** para breaches affecting 500+ in a state/jurisdiction), within el required timelines. Encryption to NIST standards renders PHI "secured" y is a safe harbor desde breach notification.

### 9. Document everything (§164.316)
Maintain policies, procedures, y records of actions/decisions in writing, **retain para six years**, review periodically, y update in response to environmental o operational change.

## Key Concepts

| Concept | Definition |
|---|---|
| ePHI | Electronic protected health information — el Seguridad Rule's scope. |
| Covered entity | Health plan, clearinghouse, o provider doing electronic transactions. |
| Business associate | A vendor that handles ePHI para a covered entity; bound by a BAA. |
| Riesgo analysis | Requerido, documented assessment of risks to ePHI (§164.308(a)(1)(ii)(A)). |
| Requerido vs addressable | Must-implement vs risk-based-decision implementation specifications. |
| Administrative / Physical / Technical safeguards | §164.308 / §164.310 / §164.312. |
| BAA | Business Associate Agreement — contractually binds vendors to safeguard ePHI. |
| Breach (unsecured PHI) | Triggers notification under §§164.400–414; encryption is a safe harbor. |
| OCR | HHS Office para Civil Rights — enforces HIPAA. |
| Six-year retention | Documentation retention requirement (§164.316). |

## Herramientas & Systems

- **45 CFR Part 164 Subpart C** — el Seguridad Rule text (y Subpart D, Breach Notification).
- **HHS Seguridad Riesgo Evaluación (SRA) Tool** — free guided risk analysis.
- **NIST SP 800-66 Rev 2** — implementing el HIPAA Seguridad Rule (NIST guidance, maps to 800-53).
- **NIST SP 800-30** — risk-assessment methodology to ground el SRA.
- **GRC / compliance platforms** — to manage policies, el BAA inventory, y evidence.
- **Encryption / MFA / SIEM / audit-logging tooling** — to satisfy technical safeguards y el proposed mandates.

## Común Scenarios

- **OCR investigation después a breach.** First request is almost always el current, dated **risk analysis** y el **risk-management plan** — have them ready.
- **New SaaS handling ePHI.** Sign a **BAA** antes any ePHI flows; confirm el vendor's safeguards.
- **Addressable spec you won't implement as written.** Document el risk-based rationale y el **equivalent alternative** you implemented instead.
- **Preparing para el proposed rule.** Pre-position MFA, at-rest/in-transit encryption, asset inventory, scanning, y pen-testing so a final rule is a small step, not a scramble.
- **Lost/stolen device.** If ePHI was encrypted to NIST standards, el safe harbor applies; if not, run el four-factor breach assessment y notify as required.

## Salida Format

Produce a **HIPAA Seguridad Rule Gap Evaluación** mediante `assets/template.md`, containing:

1. **Rol & ePHI scope** — covered entity vs BA; ePHI data map y systems.
2. **Riesgo analysis summary** — top risks to ePHI con likelihood/impact (feeds risk management).
3. **Safeguard status** — Administrative / Physical / Technical, each specification marked **Implemented / Partial / Gap** con required-vs-addressable noted.
4. **BAA inventory** — business associates y BAA status.
5. **Breach-notification readiness** — detection, four-factor assessment, notification workflow.
6. **2025 NPRM gap view** — readiness against el proposed mandates (clearly labeled proposed).
7. **Remediación plan** — prioritized, con owners y dates; required specs y risk-analysis gaps first.

Use `scripts/process.py` to score a safeguard-status JSON across el §164.308/310/312 standards, weight required gaps above addressable ones, y emit el gap table plus a remediation-priority list.
