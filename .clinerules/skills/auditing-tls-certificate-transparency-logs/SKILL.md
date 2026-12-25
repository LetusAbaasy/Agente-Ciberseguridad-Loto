---
name: auditoría TLS Certificate Transparency registros
description: 'Supervisas Certificate Transparency (CT) registros a detectar no autorizado certificate
  issuance, discover subdomains via CT datos, y alert en sospechoso certificate actividad
  para owned dominios. Usas the crt.sh API y direct CT registro consultas basado en RFC 6962
  a build continuous supervisión pipelines ese catch rogue certificates, track CA
  comportamiento, y map the external attack surface. Activates para requests involving
  certificate transparency supervisión, CT registro auditoría, subdomain discovery via certificates,
  o certificate issuance alerting.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- certificate-transparency
- CT-logs
- crt-sh
- subdomain-discovery
- TLS-monitoring
- RFC-6962
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1596.003
- T1583.001
- T1587.003
- T1593
- T1566.002
---
# auditoría TLS Certificate Transparency registros

## Cuándo usarlo

- Supervisaing owned dominios para no autorizado o inesperadas certificate issuance por desconocido Certificate Authorities
- Discovering subdomains y hidden services mediante certificates logged en público CT registros
- Detectaring phishing infrastructure ese usa look-alike dominio certificates (typosquatting, homograph attacks)
- auditoría Certificate Authority compliance por verifying todos issued certificates appear en CT registros como requerido por browser policies
- Building continuous certificate supervisión en a seguridad operations pipeline con alerting para nuevo issuances

**No usa** para attacking o disrupting Certificate Authorities, para scraping CT registros en violation de rate limits o terms de service, o como the sole método de subdomain enumeration sin corroborating resultados mediante DNS verification.

## Requisitos previos

- Python 3.10+ con 
equests`, `cryptography`, and `pyOpenSSL` bibliotecas installed
- red acceso a crt.sh (HTTPS) y público CT registro servidores
- Un list de dominios a supervisar (owned dominios, brand variations, typosquat candidates)
- SMTP credenciales o webhook URL para alerting en nuevo certificate discoveries
- Basic understanding de X.509 certificate structure y TLS certificate chain validación

## Flujo de trabajo

### Paso 1: dominio Inventory y Baseline

Build the initial certificate inventory para monitored dominios:

- **Define supervisión scope**: List todos owned root dominios, registered brand names, y conocido subsidiaries. incluir wildcard patterns (`%.example.com`) para comprehensive subdomain coverage.
- **consulta crt.sh para histórico certificates**: Usa the crt.sh JSON API a retrieve todos conocido certificates para cada dominio. El API endpoint `https://crt.sh/?q=%.example.com&output=json` returns certificates matching the wildcard pattern con fields incluido `issuer_ca_id`, `issuer_name`, `common_name`, `name_value`, `not_before`, `not_after`, y `serial_number`.
- **Build baseline database**: Store the initial certificate set en a local SQLite database con columns para certificate ID, dominio, issuer, validity dates, SANs (Subject Alternative Nombres), y first-seen timestamp. Esta baseline evita alerting en already-known certificates.
- **Identificar authorized CAs**: de the baseline, extraer the set de Certificate Authorities ese tener legitimately issued certificates para your dominios. cualquier future issuance de a CA no en este set triggers a high-priority alert.
- **Map subdomains**: Extrae todos unique subdomains de the `name_value` field across todos certificates a build an initial subdomain inventory.

### Paso 2: Continuous CT registro Supervisaing

Set up ongoing supervisión para nuevo certificate issuances:

- **Poll crt.sh periodically**: consulta the crt.sh API en regular intervals (cada 15-60 minutes) para nuevo certificates. Usa the `exclude=expired` parameter a focus en currently valid certificates. Compara resultados contra the baseline database a identificar nuevo entradas.
- **Parse certificate details**: Para cada nuevo certificate, extraer the completo SAN list, issuer chain, validity period, key type y size, CT registro SCT (Signed Certificate Timestamp) details, y certificate fingerprint (SHA-256).
- **Detectar precertificates**: CT registros incluir precertificates (poisoned certificates submitted antes final issuance). Track estos como early advertencias since they indicate a certificate es about a ser issued pero puede no yet ser active.
- **Supervisa CT registro Signed Tree Heads (STH)**: Para advanced supervisión, consulta CT registro servidores directamente a fetch the latest STH y verify consistency proofs between consecutive tree heads. Un inconsistency indica registro misbehavior (split-view attack).
- **Rate limiting awareness**: Respect crt.sh rate limits por spacing consultas y caching responses. Implement exponential backoff en HTTP 429 responses. Para high-volume supervisión, consider consultas the crt.sh PostgreSQL interface directamente en `crt.sh:5432`.
- **Atom/RSS feed alternative**: Subscribe a crt.sh's Atom feed para lighter-weight supervisión: `https://crt.sh/atom?q=%25.example.com` proporciona real-time notification de nuevo registro entradas.

### Paso 3: Subdomain Discovery via CT datos

Extrae y validar subdomains found en certificate transparency datos:

- **Wildcard expansion**: Certificates con wildcard SANs (`*.dev.example.com`) reveal the existence de subdomains ese puede no ser en DNS zone archivos. Registra the parent dominio como a objetivo para further enumeration.
- **histórico certificate mining**: consulta crt.sh sin the `exclude=expired` parameter a encontrar subdomains de expired certificates ese puede still resolve en DNS. estos represent histórico infrastructure ese podría ser vulnerable a subdomain takeover.
- **DNS validación**: Para cada discovered subdomain, perform DNS resolución (Un, AAAA, CNAME records) a determine si the subdomain es currently active. Cross-reference con conocido IP ranges a identificar shadow IT o no autorizado services.
- **Typosquat detección**: Generate permutations de the monitored dominio (bitsquatting, homograph, insertion, omission, transposition, keyboard-adjacent replacement) y consulta CT registros para certificates issued a estos variations. Certificates para typosquat dominios encarecidamente indicate phishing infrastructure.
- **Deduplication y enrichment**: Normalize discovered subdomains (lowercase, remove trailing dots), deduplicate, y enrich con WHOIS datos, IP geolocation, y HTTP response headers a prioritize investigación.

### Paso 4: Certificate Issuance Alerting

Configura alerting rules para security-relevant certificate eventos:

- **no autorizado CA alert**: Trigger cuando a certificate es issued por a CA no en the authorized CA list. Esta es the highest-priority alert como it puede indicate dominio hijacking, BGP hijacking para dominio validación, o a compromised CA.
- **nuevo subdomain alert**: Trigger cuando a certificate contains a SAN con a previously unseen subdomain. Esta catches shadow IT deployments y no autorizado services.
- **Wildcard certificate alert**: Trigger en cualquier nuevo wildcard certificate issuance, como wildcard certificates tener broader impact si compromised y their issuance debería ser tightly controlled.
- **Short-lived certificate anomaly**: Alert cuando certificates tienen inusualmente cortas validity periods (under 24 hours) ese deviate de the organization's normal certificate lifecycle, como este puede indicate Let's Encrypt abuse o automatizado phishing infrastructure.
- **Expiration advertencia**: Alert cuando certificates para crítico services approach expiration (30, 14, 7 days) basado en the `not_after` field de CT registro datos.
- **Alert delivery**: Send alerts via email (SMTP), Slack webhook, PagerDuty, o escritura a a SIEM-compatible JSON registro format para integration con existing seguridad supervisión.

### Paso 5: CT registro Integrity Verification y Informaing

Verifica registro integrity y producen compliance evidencia:

- **Signed Tree Head (STH) supervisión**: Fetch the latest STH de cada monitored CT registro via the `get-sth` API endpoint. El STH contains the tree size y a signed timestamp. Verifica the signature mediante the registro's público key.
- **Consistency proof verification**: Between consecutive STH fetches, request a consistency proof via `get-sth-consistency` a verify the registro remains append-only y no entradas tener been modified o removed.
- **Certificate inventory informe**: producen a complete inventory de todos certificates issued para monitored dominios, grouped por issuer, con validity status y key strength metrics.
- **CA diversity analysis**: Informa en cómo many different CAs issue certificates para the organization, identifying consolidation opportunities y single-points-of-failure.
- **Compliance evidencia**: Para organizations subject a PCI-DSS, SOC 2, o similar frameworks, CT supervisión registros proporcionar evidencia de certificate lifecycle management y no autorizado issuance detección capacidades.

## Key Concepts

| Term | Definition |
|------|------------|
| **Certificate Transparency (CT)** | Un open framework (RFC 6962) requiring Certificate Authorities a registro todos issued certificates en publicly auditable append-only registros, que permite dominio owners a detectar no autorizado issuance |
| **Signed Certificate Timestamp (SCT)** | Un promise de a CT registro ese a certificate hará ser included conin the Maximum Merge Delay (normalmente 24 hours); browsers require SCTs de multiple registros antes trusting a certificate |
| **Merkle Tree** | El cryptographic datos structure usado por CT registros donde leaf nodes son certificate hashes y parent nodes son hashes de their children, que permite efficient consistency y inclusion proofs |
| **Precertificate** | Un certificate submitted a CT registros antes final issuance, containing a poison extension (OID 1.3.6.1.4.1.11129.2.4.3) ese evita it de siendo usado para TLS pero reserves its place en the registro |
| **crt.sh** | Un free web service operated por Sectigo ese aggregates certificates de todos major CT registros en a searchable PostgreSQL database, providing both web y API acceso |
| **Subdomain Takeover** | Un vulnerability donde a subdomain's DNS registrar points a a decommissioned service (cloud provider, CDN) ese an atacante puede reclaim, made discoverable mediante expired CT certificates |
| **Maximum Merge Delay (MMD)** | El maximum time (normalmente 24 hours) a CT registro tiene a incorporate a submitted certificate en its Merkle tree después returning an SCT |
| **CAA Registra** | DNS Certification Authority Authorization registrar ese specifies que CAs son permitted a issue certificates para a dominio; CT supervisión detecta violations de CAA policy |

## herramientas & sistemas

- **crt.sh**: Primary CT registro aggregator providing JSON API acceso en `https://crt.sh/?q=<query>&output=json` con support para wildcard consultas, identity filtering, y certificate detail retrieval
- **ct-woodpecker**: Open-source CT registro supervisión herramienta de Let's Encrypt ese integrates con Prometheus y Grafana para operational supervisión de registro health y consistency
- **certspotter**: SSLMate's CT registro supervisar ese watches para newly issued certificates y sends notifications; disponible como hosted service o self-hosted herramienta
- **Google Argon / Xenon / Icarus**: Google-operated CT registros ese son among the most widely usado, queryable via the RFC 6962 API en their respective registro URLs
- **OpenSSL**: Command-line herramienta para parsing certificate details, verifying chains, y extracting SAN lists de certificates retrieved mediante CT supervisión

## común Scenarios

### Scenario: Detectaring no autorizado Certificate Issuance para a Financial Services Company

**Context**: Un bank monitors its primary dominio (`bank.example.com`) y discovers via CT registros ese a certificate tiene been issued por a CA they tener nunca usado, covering `secure-login.bank.example.com` -- a subdomain ese does no exist en their DNS.

**Approach**:
1. CT supervisión agent detecta a nuevo certificate de "FreeSSL CA" para `secure-login.bank.example.com` en crt.sh resultados, que es no en the authorized CA list (DigiCert, Sectigo)
2. Alert fires como no autorizado CA + nuevo subdomain, escalating a the seguridad equipo conin 15 minutes de CT registro entry
3. Investiga the certificate: extraer the público key, comprobar si the dominio validated via HTTP-01 o DNS-01 challenge, consulta WHOIS para the issuing organization
4. DNS lookup para `secure-login.bank.example.com` revela it resolves a an IP address en a hosting provider no usado por the bank -- confirming este es atacante infrastructure
5. Initiate incident response: request certificate revocation de FreeSSL CA, archivo a dominio abuse informe, add the IP a blocklists, y notify the anti-phishing equipo
6. Implement CAA DNS records (`bank.example.com. CAA 0 issue "digicert.com"`) a prevenir no autorizado CAs de issuing future certificates

**Pitfalls**:
- no supervisión wildcard patterns (`%.bank.example.com`) y missing certificates para subdomains
- Ignoring precertificates ese appear en CT registros antes the actual certificate es issued, losing the early advertencia advantage
- Failing a verify ese CAA records son properly configured en todos dominios después an incident
- Over-alerting en legitimate certificate renewals because the baseline database fue no updated después authorized changes

### Scenario: Attack Surface Mapping mediante CT registro Subdomain Discovery

**Context**: Un penetration tester usa CT registros como the primero phase de external reconnaissance a map the objetivo organization's internet-facing services antes active scanning.

**Approach**:
1. consulta crt.sh para `%.target.com` y todos conocido subsidiary dominios, collecting 2,400 unique certificates spanning 8 years
2. Extrae 347 unique subdomains de SAN fields across todos certificates, incluido expired ones
3. DNS-resolve todos 347 subdomains, finding 189 currently active con Un/AAAA records
4. Identificar 12 subdomains pointing a decommissioned cloud services (CNAME a S3 buckets, Azure endpoints) ese son candidates para subdomain takeover
5. Discover `staging-api.target.com` y `dev-portal.target.com` que son no en the objetivo's documented scope pero son reachable y ejecución older software versions
6. Present hallazgos a the objetivo organization showing the gap between their conocido asset inventory y the CT-derived attack surface

**Pitfalls**:
- Assuming todos CT-discovered subdomains son en scope sin confirming con the asset owner
- no checking para wildcard DNS responses ese make it appear subdomains exist cuando they resolve a a catch-all
- Relying solely en CT datos sin cross-referencing con passive DNS databases para comprehensive coverage

## salida Format

```
## CT Log Monitoring Report

**Domain**: example.com
**Monitoring Period**: 2026-03-01 to 2026-03-19
**Total Certificates Tracked**: 142
**New Certificates Detected**: 7
**Alerts Generated**: 2

### Alert: Unauthorized CA Issuance
- **Severity**: Critical
- **Certificate CN**: secure-login.example.com
- **SANs**: secure-login.example.com, www.secure-login.example.com
- **Issuer**: Unknown Free CA (NOT in authorized CA list)
- **Serial**: 04:A3:B7:2F:...:9E
- **Not Before**: 2026-03-18T00:00:00Z
- **Not After**: 2026-06-16T00:00:00Z
- **CT Log**: Google Argon 2026
- **SCT Timestamp**: 2026-03-17T22:15:33Z
- **Action Required**: Investigate immediately, request revocation

### Subdomain Discovery Summary
- **Total Unique Subdomains**: 89
- **New Subdomains This Period**: 3
  - api-v3.example.com (DigiCert, valid)
  - staging-new.example.com (Let's Encrypt, valid)
  - old-portal.example.com (expired 2025-12-01, CNAME to Azure -- takeover risk)

### Typosquatting Alerts
| Domain | Certificate Count | Issuer | Action Required |
|--------|-------------------|--------|-----------------|
| exarnple.com | 2 | Let's Encrypt | Investigate phishing |
| examp1e.com | 1 | ZeroSSL | Investigate phishing |
```