[English](PLANTILLAS.md) | [Español](PLANTILLAS.es.md)

# Template Index and Matrix

**Distribution classification:** Public  
**Location:** `docs/plantillas-word/`

The example DOCX files are support forms subject to human review and signatures. They do not constitute automatic executable authorization. Completed copies may contain sensitive information and must be classified and shared according to their content.

All generated templates use the OWASP ZAP style set as a base: Aptos, blue titles and headings, uniform spacing, and tables with a light-blue header.

## Quick guide: what to complete for an active scan

This section describes the documentary record when the organization or task requires it; it is not mandatory for every use of the coordinated workflow. The current procedure is [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.md).

Follow this order. Fields in brackets are instructions to replace; do not leave markers or blank fields. Write **“Not applicable”** only where it truly applies. Do not include passwords, tokens, or secrets. If a required datum is unknown, leave the request pending and consult the owner or approver; do not invent values.

### If you do not know what to complete

For execution through WSL or HexStrike, consult the reusable record and workflow in [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.md). The template is delivered disabled; it does not establish authorization for assets.

Describe in one sentence what you need and whether you seek guidance/a laboratory or an active test against a real asset. The agent should guide you in plain language, ask only for the next missing datum, and explain who can confirm it; it should not ask you to fill every YAML key at once. The workflow and states are in [`governance/SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.md).

**Which file do you need:** if an applicable authorization already exists, the agent should review it without requiring another copy. Execution through Loto requires the reusable `execution-authorization.json` record and authorization for the target. The responsible person may confirm this explicitly in chat when applicable policy permits; the agent documents the attributed decision without claiming to authenticate identity. YAML and minutes are used when the organization or task requires them; email and other attachments are not mandatory by default. The agent does not invent signatures or approvals.

**If you request both files:** the agent prepares `execution-authorization.json` and `scan-request.yaml` in the authorizations folder of the configured workspace. It uses the target and schedule already stated, asks only for missing data, and leaves unknown fields pending; you do not need to edit templates manually. JSON remains disabled and YAML remains draft until relevant approvals and reviews are in place. If drafts already exist, the agent explains changes and updates them after confirmation, without unilaterally altering an existing approval. Consult the step-by-step procedure in [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.md#guided-preparation-of-json-and-yaml).

The YAML template is delivered in `manual-only` mode with `synthetic_only: true`. If an applicable record retains those restrictions, do not assume it authorizes execution by the agent or handling of real data. With explicit owner decision and confirmation of changes, the agent may update a draft to reflect authorized execution; it does not change an approved record by itself.

Do not paste internal IP addresses, non-public domains, personal data, signed documents, or secrets into chat. Use placeholders such as `AUTHORIZED_TARGET` and enter real values only in the approved local record. Preparing a **draft for human review** does not validate signatures or initiate activity; later execution follows the coordinated procedure. If information required for that activity is missing or scope is ambiguous, it remains pending until clarified.

### Before requesting approval

1. **01 — Authorization record:** complete code and identifier, organization, requester/authorizer, emergency contact, date and validity with time zone, environment, modality, intensity, standards, credentials or test roles, signatures, and status. Under **permitted targets**, state every exact URL/IP and port; also record exclusions and third parties. Do not mark the record approved without the responsible person's decision and signature.
2. **02 — Rules and scope:** confirm origin, exact destination, method and technique, measurable limits (requests, concurrency, budget, and duration), exclusions, third parties, and responsible person. Define stopping criteria.
3. **03 — Technical plan:** complete it after scope approval. For each tool, state name, provider, version, phase, technique, impact, limits, expected evidence, and rollback. Include operational risks and await human approval before active activity.
4. **YAML request, when required:** copy `governance/scan-request.template.yml` into the local record for the cycle and complete its keys with the responsible person. Ensure the authorization ID and validity, assets and exclusions, origin, time-zone window, techniques/tools and limits, telemetry, safe stop, rollback, evidence, action log, and human review agree. A DOCX or free text does not replace YAML if the organization specifically requires that record.

### Before starting

- Confirm that the authorization record is approved, signed, and valid; that 02 agrees with YAML; and that plan 03 and the YAML request received human review.
- Execution conditions are defined in [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.md); also respect organizational requirements.
- If any datum is missing, discrepancies exist, or approval is absent, **do not start the scan**.

### During and after

- **04 — Execution record:** document actions and results during approved activity.
- **05 — Evidence:** complete one record for each piece of evidence collected, with hash and chain of custody.
- **06 — Report:** complete after analysis, including findings, recommendations, and residual risk.
- **07 — Closure:** document stop, rollback, revocations, and closure acceptance.

## Included exact copies

| Document | Advisory use |
|---|---|
| `Ejemplo_Autorizacion_Prueba_Seguridad_OWASP_ZAP_Completa.docx` | Specialized OWASP ZAP context reference; contains synthetic data and does not authorize execution. |

The OWASP ZAP copy is retained as a specialized reference; its synthetic content does not authorize execution, and its hash is part of `MANIFEST.sha256.json`.

## Controlled-cycle templates

| Template | When to use | Output/control gate |
|---|---|---|
| `02_Reglas_Enfrentamiento_Matriz_Alcance.docx` | Before technical design or execution. | Origin-to-target, techniques, limits, third parties, exclusions, and safe stop are unambiguous. |
| `03_Plan_Tecnico_Fases_Herramientas.docx` | After scope approval and before tool preparation. | Phases, tool/provider/version, telemetry, rollback, and expected evidence. |
| `04_Registro_Ejecucion_Action_Record.docx` | Throughout approved activity. | Chronological trace of actions, results, deviations, and decisions. |
| `05_Registro_Evidencia_Cadena_Custodia.docx` | Whenever evidence is collected. | Identification, acquisition, SHA-256, location, transfers, retention, and disposition. |
| `06_Informe_Hallazgos_Remediacion.docx` | After analyzing results. | Facts separated from inference, confidence, recommendations, owners, and residual risk. |
| `07_Cierre_Reversa_Revocacion.docx` | When finishing, stopping, revoking, or aborting. | Verified rollback, revoked access/exceptions, monitoring, and closure acceptance. |
| `01_Acta_Autorizacion_Pruebas_Penetracion_Vulnerabilidades.docx` | Single authorization record for vulnerability testing and penetration analysis. | Registration code, scope, contingency rules, and signatures; can be completed without private data by default. |

## Phase matrix

This matrix describes the documentary record when required; it does not make those documents mandatory for every coordinated execution.

| Phase | Mandatory document | Conditional document |
|---|---|---|
| Request | 01_Acta_Autorizacion_Pruebas_Penetracion_Vulnerabilidades | Pre-existing references, if applicable to the service |
| Approval and scope | 01_Acta_Autorizacion_Pruebas_Penetracion_Vulnerabilidades + 02 | `scan-request.template.yml` if active testing is proposed |
| Technical preparation | 02 + 03 | 05 to prepare chain of custody |
| Controlled execution | 04 | 05 for each evidence item; current YAML when the record requires it |
| Analysis and remediation | 06 | 05 if evidence is transferred or transformed |
| Closure, rollback, or revocation | 07 | 06 updated with remediation validation |

## Additional control for a complete record

If the organization or task requires the complete record, additionally request:

- `governance/scan-request.template.yml`, copied and completed in the local cycle record;
- local record conforming to `governance/GOVERNANCE.md`;
- compliance with `governance/SCAN-REQUEST-PROCEDURE.md` and `governance/ACTIVE-SCAN-CONTROLS.md`;
- compliance with the scope and authorized conditions for the action;
- human review and signatures before any manual execution.

A structural validation, a correct hash, or a signed DOCX does not initiate tools or replace the owner/approver's decision.

## General authorized-scope model

Templates 01, 02, 03, 04, and 06 use generic fields. The general authorization record must be completed with:

- Registration code.
- Organization and responsible authorizer.
- Target URL, IP, port, and asset.
- Environment and nature of the assessment.
- Excluded targets and third-party infrastructure.
- Technical and emergency contact.
- Intensity, concurrency, and testing mode.
- Available credentials or roles.
- Approved reference frameworks.
- Validity, signatures, and revocation owner.

Before executing a test, the record must present the plan, tools, and operational risks and await human approval. Restrictions include prohibitions on DoS/DDoS, brute force, phishing, social engineering, persistence, malware, lateral movement, real modification or extraction of data, unauthorized third parties, and exploitation beyond minimal evidence.

The methodology starts with resolution and scope validation, passive reconnaissance, and low-impact active discovery. Aggressive actions, including payload generation or data modification, require additional explicit approval. Proposed tools are neither executed nor enabled automatically.

Every finding must have a unique internal ID and title; CVE, CWE, OWASP (Web/API/Mobile/LLM), and CAPEC where applicable, with source and date; CVSS v3.1/v4.0 with full vector; EPSS score 0–1 and 30-day probability percentage, percentile, date, and source; KEV status, consultation date, addition date, and due date; SSVC decision (`Act`, `Attend`, `Track*`, or `Track`), version, stakeholder, and factors; and reasoned inherent, adjusted, and residual severity and risk.

Link each finding to the asset: hostname/IP/URL/endpoint/repository/container/component and version; environment, exposure, business criticality, data categories, and compensating controls. Include MITRE ATT&CK tactic, technique/sub-technique, and source. Record description and cause, technical and business impact, privileges/configuration/prerequisites, numbered minimal reproduction, environment and approval; sanitized evidence with references, dates, and hashes; public PoC status, automated/Metasploit exploit status, and active campaign status; probability, scope, confidence, and false-positive elimination.

For remediation, specify correction, workaround, effort and implementation risk, required window, and retest with criteria and expected outcome. Record owner/team, SLA/policy and commitment date, status (open, in progress, mitigated, risk accepted, or reopened), ticket, method/tools/versions, sources, and normative mapping (ISO 27001, PCI-DSS, NIST, or other), distinguishing guidance from formal assessment. The versioned [assessment.schema.json](../.github/skills/defensive-validation/schemas/assessment.schema.json) requires these blocks and allows fields without evidence to be expressed as `not_determined` or `not_applicable`, always with justification. Do not interpret “not listed” in KEV as “not exploited,” nor calculate residual risk only from CVSS.

## Local validation

`Test-Docx.ps1` checks ZIP/OOXML structure, main XML, absence of macros, and minimum fields in the seven new templates. It does not interpret signatures, validate truthfulness of data, or establish authorization.
