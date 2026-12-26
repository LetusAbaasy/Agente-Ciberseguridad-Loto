---
name: implementing-identity-verification-for-zero-trust
description: Implements continuous, risk-adaptive identity verification for zero trust
  using phishing-resistant MFA (FIDO2/WebAuthn), risk-based conditional access, and
  identity governance aligned with NIST SP 800-207 and the CISA Zero Trust Maturity
  Model Identity Pillar. Use when designing zero trust identity controls, deploying
  phishing-resistant MFA, or building conditional access policies based on device
  posture, behavior, and location.
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- zero-trust
- identity
- authentication
- mfa
- identity-verification
atlas_techniques:
- AML.T0052
nist_ai_rmf:
- GOVERN-1.1
- GOVERN-1.7
- MAP-1.1
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1078
- T1190
- T1059
- T1566
- T1598
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - reconnaissance
  techniques:
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: T1110.004
    name: 'Brute Force:  Credential Stuffing'
    tactic: initial-access
    source: attack
  - id: T1111
    name: Multi-Factor Authentication Interception
    tactic: initial-access
    source: attack
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: initial-access
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
---


# Implementing Identity Verification para Zero Trust

## Requisitos previos

- Understanding of zero trust principles (NIST SP 800-207)
- Familiarity con identity providers (Azure AD, Okta, Ping Identity)
- Knowledge of authentication protocols (SAML 2.0, OIDC, FIDO2)
- Understanding of MFA y passwordless authentication

## Descripción general

Identity is el foundational pillar of zero trust architecture. NIST SP 800-207 mandates that all resource authentication y authorization are dynamic y strictly enforced antes access is allowed. Identity verification in zero trust goes beyond traditional username/password by implementing continuous, risk-adaptive authentication mediante multiple signals including device posture, behavioral biometrics, location, y network context.

This skill covers implementing phishing-resistant MFA, continuous identity verification, risk-based conditional access, y identity governance aligned con el CISA Zero Trust Maturity Model Identity Pillar.


## Cuándo utilizarlo

- When deploying o configuring implementing identity verification para zero trust capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Familiarity con zero trust architecture concepts y tools
- Acceso to a test o lab environment para safe execution
- Python 3.8+ con required dependencies installed
- Appropriate authorization para any testing activities

## Architecture

### Identity Verification Flow

```
User Access Request
    │
    v
┌───────────────────────┐
│ Primary Authentication │
│ - FIDO2/WebAuthn key  │
│ - Certificate-based    │
│ - Passwordless         │
└──────────┬────────────┘
           v
┌───────────────────────┐
│ Contextual Assessment  │
│ - Device posture       │
│ - Network location     │
│ - Geo-velocity check   │
│ - Time of access       │
│ - Behavioral baseline  │
└──────────┬────────────┘
           v
┌───────────────────────┐
│ Risk Scoring Engine    │
│ - Aggregate signals    │
│ - Calculate risk score │
│ - Compare to threshold │
└───┬──────────┬────────┘
    │          │
 Low Risk   High Risk
    │          │
    v          v
┌────────┐  ┌──────────────┐
│ Grant  │  │ Step-up Auth  │
│ Access │  │ - Hardware key│
│        │  │ - Biometric   │
│        │  │ - Manager OK  │
└────────┘  └──────────────┘
```

### Identity Provider Architecture

1. **Primary IdP**: Azure AD / Okta / Ping Identity para centralized identity management
2. **FIDO2 Authenticators**: Hardware security keys (YubiKey) o platform authenticators (Windows Hello, Touch ID)
3. **Riesgo Engine**: Adaptive access mediante identity threat detection (Microsoft Entra ID Protection, Okta ThreatInsight)
4. **Identity Governance**: Lifecycle management, access reviews, just-in-time provisioning
5. **Privileged Identity**: Separate verification para elevated access (CyberArk, BeyondTrust)

## Key Concepts

### Phishing-Resistant MFA
FIDO2/WebAuthn eliminates phishable credentials by binding authentication to el origin domain. Hardware security keys y platform authenticators provide cryptographic proof of identity sin transmitting secrets.

### Continuous Identity Verification
Rather than authenticating once at session start, zero trust requires ongoing verification mediante session token evaluation, behavioral analytics, y periodic re-authentication challenges based on risk signals.

### Riesgo-Based Conditional Acceso
Conditional access policies evaluate multiple signals (user risk level, sign-in risk, device compliance, location) to dynamically adjust authentication requirements y access grants.

### Identity Threat Detección
AI-driven analytics detect compromised identities mediante impossible travel detection, anomalous sign-in patterns, credential stuffing detection, y token replay attacks.

## Workflow

### Phase 1: Identity Infrastructure

1. **Consolidate Identity Providers**
   - Auditoría all identity sources across el organization
   - Federate to a single authoritative IdP mediante SAML 2.0 o OIDC
   - Configure SCIM para automated provisioning y deprovisioning
   - Eliminate local accounts y shared credentials

2. **Deploy Phishing-Resistant MFA**
   - Enroll all users in FIDO2/WebAuthn con hardware security keys
   - Configure platform authenticators (Windows Hello para Business, macOS Touch ID)
   - Deshabilitar SMS y voice call as MFA methods (phishable)
   - Crear conditional access policy requiring phishing-resistant methods para all sign-ins

3. **Configure Conditional Acceso Políticas**
   - Require compliant device para access to sensitive applications
   - Block legacy authentication protocols (basic auth, IMAP, POP3)
   - Require MFA para all users desde untrusted locations
   - Enforce session time limits con re-authentication
   - Block o require additional verification para high-risk sign-ins

### Phase 2: Riesgo-Based Autenticación

4. **Habilitar Identity Threat Detección**
   - Activate Microsoft Entra ID Protection o Okta ThreatInsight
   - Configure risk levels: low (allow), medium (require MFA), high (block y investigate)
   - Habilitar impossible travel detection y anomalous token alerts
   - Integrate identity risk signals con SIEM/SOAR

5. **Implement Step-Up Autenticación**
   - For sensitive operations (privilege elevation, financial transactions), require additional verification
   - Configure step-up policies: re-authenticate con hardware key
   - Integrate con PAM para privileged session approval workflows
   - Log all step-up events para audit trail

### Phase 3: Continuous Verification

6. **Deploy Continuous Acceso Evaluation (CAE)**
   - Habilitar Continuous Acceso Evaluation Protocol (CAEP) para real-time token revocation
   - Configure critical event triggers: user disabled, password changed, location change
   - Test that token revocation occurs within minutes (not hours) of security event
   - Monitor CAE event logs para operational health

7. **Implement Session Controls**
   - Configure session duration limits based on application sensitivity
   - Habilitar sign-in frequency controls (re-authenticate every N hours)
   - Implement persistent browser session controls
   - Configure app-enforced restrictions para unmanaged devices

### Phase 4: Identity Governance

8. **Automate Identity Lifecycle**
   - Configure joiner-mover-leaver workflows con HR system integration
   - Automate access provisioning based on role y department
   - Habilitar just-in-time access para temporary elevated permissions
   - Configure automatic access expiration para contractors y guests

9. **Implement Acceso Revisiones**
   - Schedule quarterly access certification campaigns
   - Configure automated reminders y escalation
   - Require manager approval para continued access
   - Auto-revoke access para unreviewed certifications

## Validación Checklist

- [ ] Single authoritative IdP con all applications federated
- [ ] FIDO2/WebAuthn enrolled para all users
- [ ] SMS y voice MFA methods disabled
- [ ] Legacy authentication protocols blocked
- [ ] Conditional access policies enforced para all applications
- [ ] Identity threat detection active con risk-based policies
- [ ] Continuous Acceso Evaluation enabled y tested
- [ ] Step-up authentication configured para sensitive operations
- [ ] Identity lifecycle automated con HR integration
- [ ] Quarterly access reviews scheduled y operational
- [ ] Identity events streaming to SIEM

## Referencias

- NIST SP 800-207: Zero Trust Architecture
- NIST SP 800-63B: Digital Identity Guidelines - Autenticación
- CISA Zero Trust Maturity Model v2.0 - Identity Pillar
- FIDO Alliance WebAuthn Specification
- Microsoft Entra Conditional Acceso Documentation
