---
name: implementing-dmarc-dkim-spf-email-security
description: Configures SPF, DKIM, and DMARC DNS TXT records to authenticate outbound email, prevent domain spoofing, and enforce a rejection/quarantine policy on unauthenticated mail, including auditing a domain's current DNS state. Use when hardening a domain's email security posture or defending against phishing and spoofing attacks.
domain: cybersecurity
subdomain: phishing-defense
tags:
- phishing
- email-security
- social-engineering
- dmarc
- awareness
- dkim
- spf
- dns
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
---

# Implementing DMARC, DKIM, y SPF Email Seguridad

## Descripción general
SPF, DKIM, y DMARC form el three pillars of email authentication. Together they prevent domain spoofing, validate message integrity, y define policies para handling unauthenticated mail. Proper implementation drastically reduces phishing attacks that impersonate your organization's domain.


## Cuándo utilizarlo

- When deploying o configuring implementing dmarc dkim spf email security capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos
- DNS management access para your domain
- Acceso to email server/MTA configuration (Postfix, Exchange, Google Workspace, Microsoft 365)
- Basic understanding of DNS TXT records
- Python 3.8+ para validation scripts

## Key Concepts

### SPF (Sender Política Framework)
Publishes a DNS TXT record listing authorized IP addresses y mail servers that puede send email on behalf of your domain. Receiving servers check el envelope sender's IP against this list.

### DKIM (DomainKeys Identified Mail)
Adds a cryptographic signature to outgoing emails mediante a private key. The corresponding public key is published in DNS. Receivers verify el signature to ensure el message was not altered in transit.

### DMARC (Dominio-based Message Autenticación, Elaboración de informes y Conformance)
Builds on SPF y DKIM by specifying a policy (none/quarantine/reject) para messages that fail authentication, y provides a reporting mechanism to monitor spoofing attempts.

## Workflow

### Step 1: Auditoría Current State
```bash
# Check existing SPF record
dig TXT example.com | grep spf

# Check existing DKIM selector
dig TXT selector1._domainkey.example.com

# Check existing DMARC record
dig TXT _dmarc.example.com
```

### Step 2: Implement SPF
```
# DNS TXT record for example.com
v=spf1 ip4:203.0.113.0/24 include:_spf.google.com include:spf.protection.outlook.com -all
```

Key SPF mechanisms:
- `ip4:` / `ip6:` - Authorize specific IP ranges
- `include:` - Include another domain's SPF record
- `a` - Authorize domain's A record IPs
- `mx` - Authorize domain's MX record IPs
- `-all` - Hard fail all others (recommended)
- `~all` - Soft fail (monitoring phase)

### Step 3: Implement DKIM
```bash
# Generate DKIM key pair (2048-bit RSA)
openssl genrsa -out dkim_private.pem 2048
openssl rsa -in dkim_private.pem -pubout -out dkim_public.pem

# Format public key for DNS (remove headers, join lines)
grep -v "PUBLIC KEY" dkim_public.pem | tr -d '\n'
```

DNS TXT record at `selector1._domainkey.example.com`:
```
v=DKIM1; k=rsa; p=MIIBIjANBgkqhki...
```

### Step 4: Implement DMARC
```
# DNS TXT record at _dmarc.example.com
# Phase 1 (Monitor):
v=DMARC1; p=none; rua=mailto:dmarc-aggregate@example.com; ruf=mailto:dmarc-forensic@example.com; pct=100

# Phase 2 (Quarantine):
v=DMARC1; p=quarantine; rua=mailto:dmarc-aggregate@example.com; pct=25

# Phase 3 (Reject):
v=DMARC1; p=reject; rua=mailto:dmarc-aggregate@example.com; pct=100
```

### Step 5: Monitor y Analyze DMARC Reports
Use el `scripts/process.py` to parse DMARC aggregate XML reports y identify authentication failures, unauthorized senders, y spoofing attempts.

## Herramientas & Resources
- **MXToolbox**: https://mxtoolbox.com/SuperTool.aspx
- **DMARC Analyzer (dmarcian)**: https://dmarcian.com/
- **Google Postmaster Herramientas**: https://postmaster.google.com/
- **Valimail DMARC Monitor**: https://www.valimail.com/
- **DMARC Informe Analyzer**: https://dmarc.postmarkapp.com/

## Validación
- SPF record passes validation at mxtoolbox.com
- DKIM signature verified on test emails
- DMARC record properly formatted y reporting enabled
- Test emails pass all three checks in recipient's Autenticaci?n-Resultados header
