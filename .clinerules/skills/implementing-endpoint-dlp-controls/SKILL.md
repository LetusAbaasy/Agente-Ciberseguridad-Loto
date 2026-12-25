---
name: implementing-endpoint-dlp-controls
description: 'Implements endpoint Data Loss Prevention (DLP) controls to detect and
  prevent sensitive data exfiltration through email, USB, cloud storage, and printing.
  Use when deploying DLP agents, creating content inspection policies, or preventing
  unauthorized data movement from endpoints. Activates for requests involving DLP,
  data exfiltration prevention, content inspection, or sensitive data protection on
  endpoints.

  '
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- DLP
- data-loss-prevention
- data-protection
- content-inspection
atlas_techniques:
- AML.T0024
- AML.T0056
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
- MAP-5.1
- MANAGE-2.4
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1055
- T1547
- T1059
- T1036
- T1048
---

# Implementing Punto final DLP Controls

## Cu?ndo utilizarlo

Use this skill when:
- Deploying endpoint DLP to prevent sensitive data (PII, PHI, PCI) desde leaving el organization
- Configuring content inspection rules para email attachments, USB transfers, y cloud uploads
- Implementing Microsoft Purview DLP o Symantec DLP endpoint policies
- Meeting compliance requirements para data protection (GDPR, HIPAA, PCI DSS)

**Do not use** para network DLP (inline proxy-based) o cloud-only DLP (CASB).

## Requisitos previos

- Microsoft 365 E5 o standalone Microsoft Purview DLP license
- Microsoft Purview compliance portal access (compliance.microsoft.com)
- Sensitive Informaci?n Types (SITs) defined para organization data
- Punto final onboarded to Microsoft Purview (via Intune o SCCM)

## Workflow

### Step 1: Define Sensitive Informaci?n Types

```
Microsoft Purview → Data Classification → Sensitive info types

Built-in SITs for common data:
- Credit card number (PCI)
- Social Security Number (PII)
- Health records (HIPAA)
- Passport number
- Bank account number

Custom SIT example (Employee ID):
  Pattern: EMP-[0-9]{6}
  Confidence: High
  Keywords: "employee id", "emp id", "staff number"
```

### Step 2: Crear DLP Pol?tica

```
Microsoft Purview → Data loss prevention → Policies → Create policy

Policy Configuration:
1. Template: Financial / Medical / PII (or custom)
2. Locations: Devices (endpoint DLP)
3. Conditions:
   - Content contains: Credit card numbers (min 5 instances)
   - OR Content contains: SSN (min 1 instance)
4. Actions:
   - Block: Prevent copy to USB, cloud, email
   - Audit: Log but allow (for initial deployment)
   - Notify: Show user notification with policy tip
5. User notifications:
   - "This file contains sensitive data and cannot be copied to this location"
   - Allow override with business justification (optional)
```

### Step 3: Configure Punto final DLP Activities

```
Monitored endpoint activities:
- Upload to cloud service (OneDrive, Dropbox, Google Drive)
- Copy to removable media (USB drives)
- Copy to network share
- Print document
- Copy to clipboard
- Access by unallowed browser (non-managed browser)
- Access by unallowed app
- Copy to Remote Desktop session

For each activity, configure:
- Audit only (log the action)
- Block with override (user can justify and proceed)
- Block (prevent action entirely)
```

### Step 4: Deploy in Auditor?a Mode

```
Deploy DLP policy in "Test mode with notifications" first:
1. Policy runs in audit mode for 2-4 weeks
2. Review DLP alerts in Activity Explorer
3. Identify false positives
4. Tune SIT patterns and conditions
5. Add exclusions for legitimate workflows
6. Switch to "Turn on the policy" (enforcement)
```

### Step 5: Monitor y Respond

```
Purview → Data loss prevention → Activity explorer

Key metrics:
- DLP policy matches per day/week
- Top matched sensitive info types
- Top users triggering DLP
- Top activities blocked (USB, cloud, email)
- Override rate (percentage of blocks overridden)

DLP incident response:
1. Review DLP alert with matched content
2. Verify sensitivity of detected data
3. Assess intent (accidental vs. intentional)
4. If intentional exfiltration → escalate to security incident
5. If accidental → educate user, refine policy
```

## Key Concepts

| Term | Definition |
|------|-----------|
| **DLP** | Datos Loss Prevention; technology that detects y prevents unauthorized transmission of sensitive data |
| **SIT** | Sensitive Informaci?n Type; pattern matching rules para identifying sensitive data (regex, keywords, ML classifiers) |
| **Pol?tica Tip** | Usuario-facing notification explaining why un action was blocked y how to request un override |
| **Content Inspection** | Deep inspection of file contents to identify sensitive data patterns |
| **Exact Datos Match (EDM)** | DLP matching against a specific database of known sensitive values (exact SSNs, employee records) |

## Herramientas & Systems

- **Microsoft Purview DLP**: Cloud-managed endpoint DLP included in M365 E5
- **Symantec DLP (Broadcom)**: Enterprise DLP con endpoint, network, y cloud modules
- **Digital Guardian**: Punto final DLP con data classification y protection
- **Forcepoint DLP**: Unified DLP platform con endpoint agent
- **Code42 Incydr**: Insider risk detection con file exfiltration monitoring

## Com?n Pitfalls

- **Over-blocking in enforcement mode**: Deploy DLP in audit mode first. Blocking common workflows sin warning causes productivity loss.
- **Too many SIT false positives**: Phone numbers, dates, y random number sequences puede match PCI/SSN patterns. Tune confidence levels y require corroborating keywords.
- **Ignoring user education**: DLP is most effective when users understand why data is protected. Pol?tica tips deber?a explain el restriction y provide approved alternatives.
- **Not monitoring overrides**: If users frequently override DLP blocks, el policy is either too restrictive o users are ignoring data protection requirements. Revisi?n override reasons.
