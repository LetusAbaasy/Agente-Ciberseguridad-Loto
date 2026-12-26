---
name: implementing-google-workspace-phishing-protection
description: Configures Google Workspace advanced phishing and malware protection settings in the Admin Console — pre-delivery message scanning, attachment protection, spoofing/impersonation detection, and Enhanced Safe Browsing enforcement. Use when hardening Gmail against phishing, spoofing, and malware, or when tuning Workspace email security policies.
domain: cybersecurity
subdomain: phishing-defense
tags:
- google-workspace
- gmail
- phishing
- email-security
- safe-browsing
- anti-spoofing
- admin-console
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
- T1027
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  - stealth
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
  - id: F1031
    name: Impersonate Account Holder
    tactic: initial-access
    source: f3
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
---

# Implementing Google Workspace Phishing Protection

## Descripción general
Google Workspace provides advanced phishing y malware protection mediante el Admin Console under Apps > Google Workspace > Gmail > Safety. Key features include Enhanced Pre-Delivery Escaneo that examines messages more thoroughly antes they reach inboxes, attachment y link protection that scans para malware y checks against known malicious sites, y spoofing detection para domain y employee name impersonation. Google's Advanced Protection Program (APP) provides el strongest account security para high-privilege users.


## Cuándo utilizarlo

- When deploying o configuring implementing google workspace phishing protection capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos
- Google Workspace Business Standard o higher license
- Gmail Settings administrator privilege
- Understanding of organizational email flow y third-party integrations
- Acceso to Google Admin Console (admin.google.com)
- DNS management access para SPF, DKIM, DMARC configuration

## Workflow

### Step 1: Configure Advanced Phishing Protection
- Navigate to Admin Console > Apps > Google Workspace > Gmail > Safety
- Habilitar "Protect against domain spoofing based on similar domain names"
- Habilitar "Protect against spoofing of employee names"
- Habilitar "Protect against inbound emails spoofing your domain"
- Set action para detected spoofing: quarantine o move to spam con warning banner
- Apply settings to all organizational units o specific high-risk groups

### Step 2: Habilitar Enhanced Pre-Delivery Escaneo
- In Safety settings, enable "Enhanced pre-delivery message scanning"
- This adds additional delay (seconds) to scan messages more thoroughly
- Configure to detect phishing attempts that evade initial filters
- Habilitar "Identify links behind shortened URLs"
- Habilitar "Escanear linked images" para image-based phishing detection

### Step 3: Configure Attachment Protection
- Habilitar "Protect against encrypted attachments desde untrusted senders"
- Habilitar "Protect against attachments con scripts desde untrusted senders"
- Habilitar "Protect against anomalous attachment types in emails"
- Configure action: warn users, move to spam, o quarantine
- Crear exceptions para known legitimate encrypted file senders

### Step 4: Habilitar Enhanced Safe Browsing
- Navigate to Admin Console > Seguridad > Gmail Enhanced Safe Browsing
- Habilitar Enhanced Safe Browsing para el organization (off by default)
- This provides real-time protection against phishing URLs in emails
- Configure at organizational unit level para phased rollout
- Monitor user feedback para false positive impact

### Step 5: Enroll Alta-Riesgo Usuarios in Advanced Protection Program
- Identify high-privilege accounts: super admins, executives, finance leadership
- Enroll users in Google's Advanced Protection Program (APP)
- APP requires FIDO2 security keys para authentication
- APP blocks third-party app access unless explicitly approved
- APP provides enhanced scanning para Gmail y Drive downloads

### Step 6: Configure Email Autenticación
- Publish SPF record: `v=spf1 include:_spf.google.com ~all`
- Habilitar DKIM signing in Admin Console > Apps > Google Workspace > Gmail > Authenticate email
- Configure DMARC con monitoring: `v=DMARC1; p=none; rua=mailto:dmarc@company.com`
- Progress DMARC to enforcement per organizational readiness

## Herramientas & Resources
- **Google Admin Console**: Central management para all security settings
- **Google Workspace Seguridad Investigación Tool**: Threat analysis y response
- **Google Seguridad Center**: Seguridad health recommendations y dashboard
- **Gmail Seguridad Sandbox**: Attachment detonation para enterprise licenses
- **Google Advanced Protection Program**: Strongest account security

## Validación
- Spoofing protection blocks test email con lookalike domain
- Pre-delivery scanning catches test phishing con delayed weaponization
- Attachment protection warns on test encrypted attachment
- Enhanced Safe Browsing blocks known phishing URL clicked in email
- APP-enrolled accounts reject non-FIDO2 authentication attempts
- SPF, DKIM, DMARC all pass para outbound messages
