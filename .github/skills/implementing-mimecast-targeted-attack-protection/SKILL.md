---
name: implementing-mimecast-targeted-attack-protection
description: >-
  Deploys and configures Mimecast Targeted Threat Protection (TTP) modules --
  URL Protect (click-time URL rewriting/analysis), Attachment Protect (sandbox
  detonation), Impersonation Protect (BEC/whaling detection), and Internal Email
  Protect -- for Microsoft 365 or Google Workspace. Use when defending against
  phishing, spearphishing, or business email compromise, or configuring TTP
  policies in the Mimecast Administration Console.
domain: cybersecurity
subdomain: phishing-defense
tags:
- mimecast
- email-security
- targeted-threat-protection
- url-protect
- impersonation
- attachment-sandboxing
- phishing
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
mitre_attack:
- T1566
- T1598
- T1534
- T1036
mitre_f3:
  tactics:
  - initial-access
  - reconnaissance
  - stealth
  - resource-development
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1672
    name: Email Spoofing
    tactic: stealth
    source: attack
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
---

# Implementing Mimecast Targeted Attack Protection

## Descripci?n general
Mimecast Targeted Threat Protection (TTP) is a suite of advanced email security services designed to protect against sophisticated phishing, spearphishing, y targeted attacks. TTP consists of four core modules: URL Protect (real-time URL rewriting y click-time analysis), Attachment Protect (sandbox detonation of suspicious attachments), Impersonation Protect (BEC y whaling detection), y Interna Email Protect (scanning internal/outbound email para threats). As of November 2025, Mimecast enabled URL Pre-Delivery Acci?n con Hold setting para all customers by default.


## Cu?ndo utilizarlo

- When deploying o configuring implementing mimecast targeted attack protection capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos
- Mimecast Email Seguridad license con TTP add-on
- Administrative access to Mimecast Administration Console
- Microsoft 365 o Google Workspace environment
- MX records configured to route mediante Mimecast
- Understanding of email authentication (SPF, DKIM, DMARC)

## Key Concepts

### TTP Module Descripci?n general
| Module | Function | Key Capability |
|---|---|---|
| URL Protect | Rewrites y scans URLs at click time | Real-time sandbox, pre-delivery hold |
| Attachment Protect | Sandboxes suspicious attachments | Static + dynamic analysis |
| Impersonation Protect | Detects BEC/whaling attacks | VIP name matching, header analysis |
| Interna Email Protect | Scans internal/outbound email | Lateral phishing detection |

### Impersonation Protection Scenarios
- **Hit 3 (Default)**: Flags emails matching 3+ impersonation indicators
- **Hit 1 (VIP)**: Flags emails matching 1+ indicator para designated VIP users
- Key identifiers: display name similarity, domain similarity, reply-to mismatch, newly registered domains

### URL Protect Modes
- **Rewrite**: URLs rewritten to route mediante Mimecast proxy at click time
- **Pre-Delivery Acci?n (Hold)**: URLs checked antes message delivery; held if suspicious
- **Pre-Delivery Acci?n (None)**: URLs checked pre-delivery but not held

## Workflow

### Step 1: Configure URL Protect Pol?tica
- Navigate to Administration > Gateway > Pol?ticas > Targeted Threat Protection - URL Protect
- Crear URL Protect definition con rewriting enabled para inbound messages
- Habilitar URL Pre-Delivery Acci?n set to "Hold" para maximum protection
- Configure scan mode: aggressive para high-risk users, moderate para general population
- Set action para malicious URLs: block page con user notification
- Habilitar URL logging para all click events

### Step 2: Configure Attachment Protect Pol?tica
- Navigate to Administration > Gateway > Pol?ticas > Targeted Threat Protection - Attachment Protect
- Crear Attachment Protect definition para inbound email
- Select sandbox mode: "Safe Archivo" (converts to safe format) o "Dynamic Configuraci?n" (full sandbox)
- Configure attachment types to scan: executables, Office documents, PDFs, archives
- Set timeout para sandbox analysis (default: up to 7 minutes para complex files)
- Habilitar pre-emptive sandboxing para attachments desde unknown senders

### Step 3: Configure Impersonation Protect
- Crear Default Impersonation Protect Definition (Hit 3) para all inbound email
- Crear VIP Impersonation Protect Definition (Hit 1) para executive protection
- Build VIP list: CEO, CFO, CTO, board members, finance leadership
- Configure detection identifiers: display name, domain similarity, newly observed sender
- Set actions: quarantine high-confidence impersonation, tag moderate confidence
- Habilitar end-user warning banners para flagged messages

### Step 4: Habilitar Interna Email Protect
- Configure journaling desde Microsoft 365/Google Workspace to Mimecast
- Habilitar URL scanning para internal emails
- Habilitar attachment scanning para internal emails
- Configure alerts para internal account compromise indicators
- Set up detection para internal phishing (compromised account sending malware)

### Step 5: Crear Test Group y Validate
- Crear pilot group of 50-100 users across departments
- Apply TTP policies to pilot group first
- Send test emails con known-safe test URLs y EICAR test files
- Verify URL rewriting, attachment sandboxing, y impersonation detection
- Monitor false positive rate para 1-2 weeks antes organization-wide deployment

### Step 6: Deploy Organization-Wide y Tune
- Extend TTP policies to all users
- Monitor Mimecast Threat Dashboard para detection metrics
- Revisión y whitelist legitimate applications triggering false positives
- Tune impersonation sensitivity based on false positive feedback
- Configure exception policies para automated systems y mailing lists

## Herramientas & Resources
- **Mimecast Administration Console**: Pol?tica configuration y management
- **Mimecast Threat Dashboard**: Real-time threat visibility y analytics
- **Mimecast Awareness Training**: Integrated security awareness platform
- **Mimecast API**: Programmatic access to logs y threat data
- **Message Center**: Quarantine management para admins y users

## Validación
- URL Protect rewrites URLs in test messages y blocks known-malicious at click
- Attachment Protect sandboxes test file y returns verdict within SLA
- Impersonation Protect flags test BEC email impersonating VIP
- Interna Email Protect detects test lateral phishing scenario
- Pre-delivery hold catches weaponized URL antes reaching inbox
- False positive rate below organizational threshold despu?s tuning
