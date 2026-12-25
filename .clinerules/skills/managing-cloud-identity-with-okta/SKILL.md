---
name: gestion-de-identidad-en-la-nube-con-okta
description: >-
  Implementa Okta como proveedor de identidad centralizado en la nube: configura SSO
  con AWS, Azure y GCP, despliega MFA resistente al phishing con Okta FastPass,
  automatiza el aprovisionamiento y desaprovisionamiento de usuarios y aplica políticas
  de acceso adaptativo basadas en la postura del dispositivo y señales de riesgo.
  Úsese al implementar SSO con Okta, desplegar MFA con FastPass, automatizar el ciclo
  de vida de identidades o construir acceso condicional basado en riesgo para entornos
  en la nube.
domain: cybersecurity
subdomain: cloud-security
tags:
- okta
- identidad-en-la-nube
- inicio-de-sesion-unico
- mfa-resistente-al-phishing
- ciclo-de-vida-de-identidades
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
- T1566
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
  - id: T1110.004
    name: 'Brute Force:  Credential Stuffing'
    tactic: initial-access
    source: attack
  - id: T1110.003
    name: 'Brute Force: Password Spraying'
    tactic: initial-access
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: T1550.001
    name: 'Use Alternate Authentication Material: Application Access Token'
    tactic: initial-access
    source: attack
---


# Gestión de Identidad en la Nube con Okta

## Cuándo utilizarlo

- Al centralizar la autenticación de acceso a las consolas de AWS, Azure y GCP mediante un único proveedor de identidad
- Al implementar MFA resistente al phishing para reemplazar la autenticación basada en SMS o TOTP
- Al automatizar el aprovisionamiento y desaprovisionamiento de usuarios en plataformas en la nube y aplicaciones SaaS
- Al aplicar políticas de acceso adaptativo basadas en el cumplimiento del dispositivo, el riesgo del usuario y el contexto de red
- Al auditar controles de seguridad relacionados con la identidad para cumplimiento de SOC 2 o zero trust

**No utilizar** para gestión de identidad nativa en la nube sin requisitos de IdP externo (usa AWS IAM Identity Center o Azure AD de forma nativa), para lógica de autorización a nivel de aplicación ni para gestión de secretos (consulta la habilidad de gestión de secretos con Vault).

## Requisitos previos

- Organización de Okta con acceso a la consola de administración y nivel de licencia adecuado (Workforce Identity)
- Cuentas de AWS, Azure y GCP configuradas para federación SAML u OIDC
- Okta Universal Directory poblado con identidades de usuario sincronizadas desde el sistema de RR. HH. o Active Directory
- Plataforma de gestión de dispositivos (Intune, Jamf) para la integración de confianza en dispositivos

## Flujo de trabajo

### Paso 1: Configurar la Integración SSO con Proveedores en la Nube

Configura la federación SAML 2.0 u OIDC entre Okta y la consola de cada proveedor en la nube para centralizar la autenticación.

```
Okta AWS SSO Integration (SAML 2.0):
1. In Okta Admin Console: Applications > Add Application > AWS Account Federation
2. Configure SAML settings:
   - Single Sign-On URL: https://signin.aws.amazon.com/saml
   - Audience URI: urn:amazon:webservices
   - Attribute Statements:
     - https://aws.amazon.com/SAML/Attributes/RoleSessionName -> user.email
     - https://aws.amazon.com/SAML/Attributes/Role -> appuser.awsRoles
3. Download Okta metadata XML
4. In AWS IAM: Create Identity Provider (SAML) with Okta metadata
5. Create IAM roles with trust policy referencing the Okta SAML provider

AWS IAM Trust Policy:
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {
      "Federated": "arn:aws:iam::123456789012:saml-provider/Okta"
    },
    "Action": "sts:AssumeRoleWithSAML",
    "Condition": {
      "StringEquals": {
        "SAML:aud": "https://signin.aws.amazon.com/saml"
      }
    }
  }]
}
```

```bash
# Azure AD integration via OIDC
# Configure Okta as external IdP in Azure AD
az ad sp create --id <okta-app-client-id>

# GCP integration via Workforce Identity Federation
gcloud iam workforce-pools create okta-pool \
  --organization=123456789 \
  --location=global \
  --display-name="Okta Workforce Pool"

gcloud iam workforce-pools providers create-oidc okta-provider \
  --workforce-pool=okta-pool \
  --location=global \
  --issuer-uri="https://company.okta.com/oauth2/default" \
  --client-id="gcp-workforce-client-id" \
  --attribute-mapping="google.subject=assertion.sub,google.groups=assertion.groups"
```

### Paso 2: Desplegar MFA Resistente al Phishing

Habilita Okta FastPass y autenticadores FIDO2 WebAuthn como factores MFA resistentes al phishing. Configura políticas que exijan estos factores para el acceso privilegiado a la nube.

```
Okta MFA Policy Configuration:
1. Security > Authenticators:
   - Enable Okta Verify (FastPass) - Phishing resistant
   - Enable FIDO2 (WebAuthn) - Hardware security keys
   - Disable SMS and Voice (phishable)

2. Authentication Policies > Cloud Admin Access:
   - Rule: "Require phishing-resistant MFA for AWS/Azure/GCP admin roles"
   - Factor Types: Okta FastPass OR FIDO2 WebAuthn
   - Re-authentication: Every 4 hours for admin consoles
   - Session Lifetime: 8 hours maximum

3. Device Trust Policy:
   - Require managed device for cloud admin access
   - Require device encryption enabled
   - Require OS version within 90 days of latest
```

### Paso 3: Automatizar la Gestión del Ciclo de Vida del Usuario

Configura el aprovisionamiento SCIM para crear y desactivar automáticamente cuentas de usuario en los servicios en la nube cuando los empleados ingresan, cambian de rol o dejan la organización.

```
Okta Lifecycle Management:
1. Provisioning Configuration (AWS IAM Identity Center):
   - Enable SCIM provisioning to AWS IAM Identity Center
   - Map Okta groups to AWS permission sets
   - Configure attribute mapping: email, displayName, groups

2. Automation Rules:
   - On User Activation: Provision to AWS, Azure, GCP based on department group
   - On Group Change: Update cloud role assignments within 15 minutes
   - On User Deactivation: Immediately revoke all cloud sessions and permissions
   - On Suspension: Disable cloud accounts, preserve data for 30 days

3. Offboarding Workflow:
   - HR triggers deactivation in Workday/BambooHR
   - Okta receives SCIM event, deactivates user in Universal Directory
   - All SSO sessions terminated across AWS, Azure, GCP
   - SCIM deprovisioning removes user from cloud platforms
   - Audit log entry created for compliance evidence
```

### Paso 4: Configurar Políticas de Acceso Adaptativo

Crea políticas de autenticación conscientes del contexto que evalúen señales de riesgo, incluyendo la postura del dispositivo, ubicación de red, comportamiento del usuario e inteligencia de amenazas.

```
Adaptive Access Policy Examples:

Policy 1: "High-Risk Cloud Admin Access"
  IF: User is in "Cloud Admins" group
  AND: Accessing AWS Console, Azure Portal, or GCP Console
  THEN:
    - Require phishing-resistant MFA (FastPass or FIDO2)
    - Require managed and compliant device
    - Block access from anonymous proxies or Tor
    - Session duration: 4 hours
    - Re-authentication: Every 2 hours for sensitive actions

Policy 2: "Standard Cloud Developer Access"
  IF: User is in "Developers" group
  AND: Accessing non-admin cloud resources
  THEN:
    - Require any MFA factor (FastPass, TOTP, or push notification)
    - Allow unmanaged devices with step-up verification
    - Session duration: 8 hours
    - Block access from countries outside operating regions

Policy 3: "Emergency Break-Glass Access"
  IF: User is in "Emergency Admins" group
  AND: Break-glass request approved in ServiceNow
  THEN:
    - Require FIDO2 hardware key only
    - Log all actions to immutable audit trail
    - Session duration: 1 hour maximum
    - Notify SOC team via automated alert
```

### Paso 5: Monitorear Amenazas de Identidad con Okta ThreatInsight

Habilita Okta ThreatInsight y el monitoreo de registros del sistema para detectar credential stuffing, apropiación de cuentas y patrones sospechosos de autenticación.

```bash
# Query Okta System Log for security events via API
curl -s -H "Authorization: SSWS ${OKTA_API_TOKEN}" \
  "https://company.okta.com/api/v1/logs?filter=eventType+eq+%22user.session.start%22+and+outcome.result+eq+%22FAILURE%22&since=$(date -d '-24 hours' +%Y-%m-%dT%H:%M:%SZ)" | \
  jq '.[] | {time: .published, actor: .actor.displayName, ip: .client.ipAddress, result: .outcome.reason}'

# Export Okta logs to SIEM via Log Streaming
# Configure in Okta Admin > Reports > Log Streaming
# Supported targets: Splunk Cloud, AWS EventBridge, Datadog
```

## Conceptos clave

| Término | Definición |
|------|------------|
| Okta FastPass | MFA sin contraseña y resistente al phishing que vincula criptográficamente la autenticación al dispositivo y al origen, impidiendo ataques de phishing en tiempo real |
| Aprovisionamiento SCIM | Protocolo System for Cross-domain Identity Management que automatiza la creación, actualización y eliminación de usuarios en aplicaciones en la nube |
| Universal Directory | Almacén de identidades en la nube de Okta que agrega perfiles de usuario desde múltiples fuentes, incluidos AD, LDAP y sistemas de RR. HH. |
| MFA Adaptativo | Autenticación consciente del contexto que ajusta los requisitos de MFA según señales de riesgo como la confianza en el dispositivo, ubicación y comportamiento |
| Workforce Identity | Nivel de producto de Okta enfocado en la gestión de identidades de empleados y contratistas, incluyendo SSO, MFA y ciclo de vida |
| ThreatInsight | Servicio de detección de amenazas de Okta que identifica y bloquea credential stuffing, password spraying y ataques de autenticación automatizados |
| Confianza en Dispositivos | Integración con plataformas MDM para verificar el cumplimiento del dispositivo (cifrado, versión de SO, estado de gestión) antes de conceder acceso |

## Herramientas y Sistemas

- **Okta Identity Engine**: Plataforma central de identidad que proporciona SSO, MFA, gestión del ciclo de vida y políticas de acceso adaptativo
- **Okta Workflows**: Plataforma de automatización sin código para crear flujos de trabajo impulsados por identidad en servicios en la nube
- **Okta Advanced Server Access**: Gestión de acceso SSH y RDP para servidores en la nube mediante certificados de corta duración
- **AWS IAM Identity Center**: Servicio SSO nativo de AWS que se integra con Okta como proveedor de identidad externo
- **Azure AD External Identities**: Servicio de Azure para federar con Okta en escenarios B2B y de fuerza laboral

## Escenarios comunes

### Escenario: Automatización de la Desvinculación en un Entorno Multinube

**Contexto**: Un empleado con acceso de administrador en AWS, colaborador en Azure y editor en GCP abandona la empresa. La organización necesita revocar todo acceso en un plazo de 15 minutos desde que RR. HH. procesa la baja.

**Enfoque**:
1. RR. HH. desactiva al empleado en Workday, lo que dispara un evento SCIM hacia Okta
2. Okta desactiva inmediatamente al usuario en Universal Directory, cerrando todas las sesiones SSO activas
3. El desaprovisionamiento SCIM elimina al usuario de AWS IAM Identity Center, Azure AD y GCP Workforce Identity
4. Un flujo de trabajo de Okta ejecuta limpieza adicional: revoca tokens OAuth, elimina de Slack y deshabilita el certificado VPN
5. Se crea una entrada en el registro de auditoría con marcas de tiempo para cada acción de desaprovisionamiento como evidencia de cumplimiento
6. El SOC recibe una notificación para verificar que no exista acceso residual mediante usuarios IAM directos o cuentas de servicio

**Errores comunes**: No desaprovisionar usuarios IAM directos o cuentas de servicio creados fuera de la federación de Okta deja accesos traseros. Los retrasos de propagación de SCIM en algunos servicios pueden dejar el acceso activo durante minutos después de la desactivación en Okta.

## Formato de salida

```
Cloud Identity Security Report
================================
Identity Provider: Okta (company.okta.com)
Report Date: 2025-02-23

USER STATISTICS:
  Total Users: 2,450
  Active: 2,312 | Suspended: 45 | Deactivated: 93
  MFA Enrolled: 2,298/2,312 (99.4%)
  Phishing-Resistant MFA: 812/2,312 (35.1%)

CLOUD SSO COVERAGE:
  AWS Console (45 accounts):     100% via SAML federation
  Azure Portal (8 subscriptions): 100% via OIDC federation
  GCP Console (3 projects):       100% via Workforce Identity

AUTHENTICATION EVENTS (Last 30 Days):
  Total Logins: 145,234
  MFA Challenges: 89,456
  Failed Logins: 3,456
  Account Lockouts: 23
  ThreatInsight Blocks: 12,345 (credential stuffing attempts)

LIFECYCLE EVENTS:
  Users Provisioned: 45
  Users Deprovisioned: 23
  Average Deprovisioning Time: 8 minutes
  Orphan Accounts Detected: 3 (direct IAM users not managed by Okta)

RECOMMENDATIONS:
  [HIGH] Increase phishing-resistant MFA adoption from 35% to 80%
  [HIGH] Remediate 3 orphan cloud accounts not managed by Okta
  [MEDIUM] Reduce session duration for admin roles from 8h to 4h
```
