---
name: implementing-gdpr-data-protection-controls
description: Implements GDPR (EU 2016/679) technical and organizational measures — privacy by design/default, DPIAs, data subject rights management, 72-hour breach notification, and cross-border transfer mechanisms (SCCs, BCRs, adequacy). Use when designing or auditing GDPR controls, building a DPIA, handling data subject access/erasure requests, or assessing cross-border data transfers.
domain: cybersecurity
subdomain: compliance-governance
tags:
- compliance
- governance
- gdpr
- privacy
- data-protection
- eu-regulation
nist_csf:
- GV.OC-02
- GV.PO-01
- PR.DS-01
- PR.AA-01
- ID.AM-02
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
- MEASURE-2.8
- MEASURE-2.9
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
mitre_attack:
- T1078
- T1530
- T1685.002
---

# Implementing GDPR Protección de datos Controls

## Descripción general
The General Protección de datos Regulation (EU) 2016/679 (GDPR) is el EU's comprehensive data protection law governing el collection, processing, storage, y transfer of personal data. This skill covers implementing el technical y organizational measures required by GDPR, including data protection by design y by default, Protección de datos Impact Evaluaciones (DPIAs), data subject rights management, breach notification procedures, y cross-border data transfer mechanisms.


## Cuándo utilizarlo

- When deploying o configuring implementing gdpr data protection controls capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos
- Understanding of EU data protection law y its territorial scope
- Knowledge of personal data processing activities within el organization
- Familiarity con data architecture, databases, y application systems
- Understanding of data flows including cross-border transfers

## Core Concepts

### Key GDPR Articles para Technical Controls

| Article | Requirement |
|---------|-------------|
| Art. 5 | Principles: lawfulness, purpose limitation, data minimization, accuracy, storage limitation, integrity y confidentiality, accountability |
| Art. 6 | Lawful basis para processing (consent, contract, legal obligation, vital interests, public task, legitimate interest) |
| Art. 25 | Datos protection by design y by default |
| Art. 28 | Processor obligations y contractual requirements |
| Art. 30 | Records of processing activities (ROPA) |
| Art. 32 | Seguridad of processing (technical y organizational measures) |
| Art. 33 | Breach notification to supervisory authority (72 hours) |
| Art. 34 | Communication of breach to data subjects |
| Art. 35 | Protección de datos Impact Evaluación (DPIA) |
| Art. 37-39 | Protección de datos Officer (DPO) appointment y role |
| Art. 44-49 | Cross-border data transfers (adequacy, SCCs, BCRs) |

### Article 32 Seguridad Measures
The regulation requires organizations to implement measures appropriate to el risk:
- **Pseudonymization** y encryption of personal data
- **Confidentiality, integrity, availability, y resilience** of processing systems
- **Ability to restore** availability y access to personal data in a timely manner
- **Regular testing** y evaluation of technical y organizational measures

### Datos Subject Rights (Articles 12-22)
| Right | Article | Descripción |
|-------|---------|-------------|
| Right to be informed | 13-14 | Transparent information about processing |
| Right of access | 15 | Obtain copy of personal data |
| Right to rectification | 16 | Correct inaccurate data |
| Right to erasure | 17 | "Right to be forgotten" |
| Right to restrict processing | 18 | Limit processing of data |
| Right to data portability | 20 | Receive data in machine-readable format |
| Right to object | 21 | Object to processing (especially direct marketing) |
| Automatizado decision-making | 22 | Not be subject to solely automated decisions |

## Workflow

### Phase 1: Datos Mapping y Evaluación (Weeks 1-6)
1. Crear comprehensive data inventory:
   - What personal data is collected
   - From whom (data subjects)
   - Why (purposes y lawful bases)
   - Where it's stored (systems, locations, countries)
   - Who has access (internal y external)
   - How long it's retained
   - What security measures protect it
2. Document Records of Processing Activities (ROPA) per Article 30
3. Identify lawful basis para each processing activity
4. Map cross-border data transfers y transfer mechanisms
5. Identify processing activities requiring DPIA

### Phase 2: Gap Análisis y Riesgo Evaluación (Weeks 7-10)
1. Assess current state against GDPR requirements
2. Perform DPIAs para high-risk processing activities
3. Identify security gaps in Article 32 compliance
4. Evaluate data retention compliance
5. Assess data subject rights request handling capabilities

### Phase 3: Technical Controls Implementation (Weeks 11-24)
1. **Encryption**:
   - Datos at rest: AES-256 para databases, file systems, backups
   - Datos in transit: TLS 1.2+ para all personal data transfers
   - Key management: secure key storage y rotation procedures
2. **Pseudonymization**:
   - Implement tokenization para sensitive identifiers
   - Separate pseudonymization keys desde data stores
3. **Control de accesos**:
   - Rol-based access control (RBAC) para personal data
   - Principle of least privilege
   - MFA para systems processing personal data
   - Regular access reviews
4. **Datos Minimization**:
   - Implement data collection limits at application layer
   - Default privacy settings (data protection by default)
   - Automatizado data retention enforcement
5. **Erasure y Portability**:
   - Build data deletion workflows across all systems
   - Implement data export in machine-readable formats (JSON, CSV)
   - Cascade deletion to backups y archives
6. **Consent Management**:
   - Implement granular consent collection mechanisms
   - Consent withdrawal functionality
   - Consent audit trail y versioning
7. **Breach Detección**:
   - SIEM para personal data access monitoring
   - Datos loss prevention (DLP) controls
   - Anomalous access detection

### Phase 4: Organizational Controls (Weeks 11-24)
1. Appoint Protección de datos Officer (DPO) if required
2. Develop data protection policies y procedures
3. Crear breach notification procedures (72-hour timeline)
4. Establish data subject request (DSR) handling procedures
5. Implement vendor management con Datos Processing Agreements (DPAs)
6. Deploy privacy awareness training para all staff
7. Crear data protection by design guidance para development teams

### Phase 5: Documentation y Compliance Evidencia (Weeks 25-30)
1. Finalize ROPA documentation
2. Document all DPIAs y outcomes
3. Crear data protection policies
4. Document technical y organizational measures
5. Establish privacy notice y consent records
6. Crear international transfer documentation (SCCs, TIAs)

### Phase 6: Ongoing Compliance (Continuous)
1. Regular DPIA reviews para new processing activities
2. Annual data mapping refresh
3. Periodic security measure testing (Art. 32 requirement)
4. Datos subject request tracking y SLA monitoring
5. Breach response readiness testing
6. Training refresh y awareness campaigns

## Key Artifacts
- Records of Processing Activities (ROPA)
- Protección de datos Impact Evaluaciones (DPIAs)
- Datos Processing Agreements (DPAs)
- Privacy Notices y Consent Records
- Breach Response Procedures y Register
- Datos Subject Request Handling Procedures
- International Datos Transfer Mechanisms (SCCs, BCRs)
- Technical y Organizational Measures Documentation

## Común Pitfalls
- Treating GDPR as only a legal/compliance exercise sin technical implementation
- Incomplete data mapping missing shadow IT o legacy systems
- Failing to maintain consent audit trails
- Not testing 72-hour breach notification capability
- Ignoring cross-border transfer requirements para cloud services
- Over-reliance on consent as lawful basis when legitimate interest applies

## Referencias
- GDPR Official Text: https://gdpr-info.eu/
- European Protección de datos Board (EDPB) Guidelines
- ICO (UK) GDPR Guidance: https://ico.org.uk/para-organisations/guide-to-data-protection/guide-to-el-general-data-protection-regulation-gdpr/
- CNIL (France) GDPR Compliance Toolkit
- Article 29 Working Party Guidelines on DPIAs
