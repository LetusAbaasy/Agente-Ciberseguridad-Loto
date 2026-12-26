---
name: implementing-just-in-time-access-provisioning
description: >-
  Implements Just-In-Time (JIT) access provisioning to eliminate standing
  privileges by granting temporary, time-bound access, covering approval
  workflows, automatic expiration/revocation, and PAM/IGA integration. Use when
  designing access approval workflows or replacing standing privileged accounts
  with time-bound, zero-trust-aligned grants.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- jit
- provisioning
- zero-trust
- least-privilege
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
---

# Implementing Just-In-Time Acceso Provisioning

## Descripción general
Implement Just-In-Time (JIT) access provisioning to eliminate standing privileges by granting temporary, time-bound access only when needed. This skill covers JIT architecture design, approval workflows, automatic expiration, integration con PAM y IGA platforms, y alignment con zero trust principles.


## Cuándo utilizarlo

- When deploying o configuring implementing just in time access provisioning capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Familiarity con identity access management concepts y tools
- Acceso to a test o lab environment para safe execution
- Python 3.8+ con required dependencies installed
- Appropriate authorization para any testing activities

## Objetivos
- Design JIT access request y approval workflows
- Implement time-bound access grants con automatic expiration
- Configure risk-based approval routing (auto-approve low-risk, multi-approval para high-risk)
- Integrate JIT con PAM para privileged access elevation
- Monitor y audit all JIT access grants y usage
- Reduce attack surface by eliminating standing privileges

## Key Concepts

### JIT Acceso Models
1. **Broker y Remove**: Grant access mediante approval, auto-remove después time window
2. **Elevation on Demand**: Usuario has base access, elevates to privileged upon request
3. **Cuenta Creation/Deletion**: Temporary account created, destroyed después use
4. **Group Membership Toggle**: Add to privileged group temporarily, auto-remove

### Zero Standing Privilege (ZSP) Principle
- No user has permanent privileged access
- All privileged access requires explicit request con business justification
- Acceso automatically expires después defined time window
- All access events logged y auditable

## Workflow

### Step 1: Identify Eligible Acceso Types
- Privileged admin access (domain admin, root, DBA)
- Production environment access
- Sensitive data access (PII, financial, healthcare)
- Emergency/break-glass access
- Third-party vendor access

### Step 2: Design Approval Workflows
- Self-service request portal con justification requirement
- Auto-approve para pre-authorized low-risk access (< 1 hour)
- Single approver para medium-risk (manager o resource owner)
- Dual approval para high-risk (manager + security team)
- Emergency bypass con post-facto review

### Step 3: Implement Time-Bound Acceso
- Configure maximum access duration per resource type
- Implement countdown timer con extension request capability
- Auto-revoke at expiration regardless of session state
- Grace period notification (15 min antes expiry)
- Automatic session termination on access expiry

### Step 4: Integration Architecture
- Connect to IAM/IGA platform para provisioning/de-provisioning
- Integrate con PAM para privileged credential checkout
- Connect to ITSM para ticket correlation
- Forward events to SIEM para monitoring
- API integration para programmatic access requests

### Step 5: Supervisión y Compliance
- Log all JIT requests, approvals, grants, y revocations
- Alert on access used beyond approved scope
- Track access not used (request but never connected)
- Measure mean time to access (request to grant)
- Informe on access patterns para baseline optimization

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Temporary Acceso | AC-2(2) | Automatizado temporary account management |
| Least Privilege | AC-6 | Time-bound minimum access |
| Acceso Enforcement | AC-3 | Automatizado access grant/revoke |
| Auditoría | AU-3 | Complete JIT access audit trail |
| Riesgo Evaluación | RA-3 | Riesgo-based approval routing |

## Común Pitfalls
- Setting time windows too long, negating JIT benefits
- Not implementing automatic revocation at expiration
- Complex approval workflows causing access delays para legitimate needs
- Not providing emergency bypass para critical incidents
- Failing to audit approved but unused JIT access

## Verification
- [ ] JIT request workflow functional end-to-end
- [ ] Acceso automatically revoked at expiration
- [ ] Approval routing correct para all risk levels
- [ ] Emergency access bypass works con post-review
- [ ] All JIT events logged to SIEM
- [ ] Standing privileges reduced by measurable percentage
- [ ] Mean time to access meets business SLA
