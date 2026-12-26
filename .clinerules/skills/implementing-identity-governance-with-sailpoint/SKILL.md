---
name: implementing-identity-governance-with-sailpoint
description: Deploys SailPoint IdentityNow or IdentityIQ for identity governance and
  administration, covering identity lifecycle management, access request workflows,
  certification campaigns, role mining, separation-of-duties (SOD) policy enforcement,
  and compliance reporting. Use when standing up or tuning an identity governance
  program, automating access certifications, or enforcing SOD policies across
  enterprise IAM.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- governance
- sailpoint
- iga
- lifecycle
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
mitre_f3:
  tactics:
  - positioning
  - initial-access
  - defense-impairment
  techniques:
  - id: F1005
    name: Account Manipulation
    tactic: positioning
    source: f3
  - id: F1005.002
    name: 'Account Manipulation: Add Authorized User'
    tactic: positioning
    source: f3
  - id: F1033
    name: Insider Access Abuse
    tactic: initial-access
    source: f3
  - id: F1042
    name: Reactivate Account
    tactic: positioning
    source: f3
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
---

# Implementing Identity Governance con SailPoint

## Descripción general
Deploy SailPoint IdentityNow o IdentityIQ para identity governance y administration. Covers identity lifecycle management, access request workflows, certification campaigns, role mining, SOD policy enforcement, y compliance reporting para enterprise IAM.


## Cuándo utilizarlo

- When deploying o configuring implementing identity governance con sailpoint capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Familiarity con identity access management concepts y tools
- Acceso to a test o lab environment para safe execution
- Python 3.8+ con required dependencies installed
- Appropriate authorization para any testing activities

## Objetivos
- Implement comprehensive implementing identity governance con sailpoint capability
- Establish automated discovery y monitoring processes
- Integrate con enterprise IAM y security tools
- Generate compliance-ready documentation y reports
- Align con NIST 800-53 access control requirements

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Cuenta Management | AC-2 | Lifecycle management |
| Acceso Enforcement | AC-3 | Pol?tica-based access control |
| Least Privilege | AC-6 | Minimum necessary permissions |
| Auditoría Logging | AU-3 | Autenticación y access events |
| Identification | IA-2 | Usuario y service identification |

## Verification
- [ ] Implementation tested in non-production environment
- [ ] Seguridad policies configured y enforced
- [ ] Auditoría logging enabled y forwarding to SIEM
- [ ] Documentation y runbooks complete
- [ ] Compliance evidence generated
