---
name: detección-de-robo-de-tokens-oauth
description: Detecta y responde al robo y reproducción de tokens OAuth en Microsoft Entra ID (Azure AD), cubriendo robo de tokens de acceso, reproducción de tokens de actualización (refresh tokens), abuso de Primary Refresh Token (PRT), ataques pass-the-cookie y políticas de acceso condicional de Protección de Tokens. Úsalo ante alertas de viaje imposible o uso anómalo de tokens, sospecha de secuestro de sesión, análisis de registros de inicio de sesión o configuración de defensas de vinculación de tokens en Azure/M365.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- oauth
- robo-de-tokens
- azure-ad
- entra-id
- acceso-condicional
- reproducción-de-tokens
- seguridad-de-identidad
- PRT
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
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: initial-access
    source: attack
  - id: T1550.001
    name: 'Use Alternate Authentication Material: Application Access Token'
    tactic: initial-access
    source: attack
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: T1185
    name: Browser Session Hijacking
    tactic: positioning
    source: attack
---

# Detección de Robo de Tokens OAuth

## Cuándo Usar

- Investigar alertas por viaje imposible o uso anómalo de tokens en Microsoft Entra ID
- Responder a un presunto secuestro de sesión o ataque pass-the-cookie
- Configurar defensas proactivas contra el robo de tokens OAuth en un entorno Azure/M365
- Detectar campañas de phishing mediante código de dispositivo OAuth (device code phishing) que evaden MFA
- Analizar registros de inicio de sesión en busca de indicadores de reproducción de tokens
- Implementar políticas de acceso condicional de Protección de Tokens para vincular tokens a dispositivos

**No usar** para ataques a tickets de Kerberos locales (pass-the-ticket, golden ticket); utiliza técnicas de investigación específicas de Active Directory para esos escenarios.

## Requisitos Previos

- Licencia Microsoft Entra ID P2 (requerida para detecciones de riesgo de Identity Protection y acceso condicional)
- Rol de Global Administrator o Security Administrator en el centro de administración de Entra
- Licencia Microsoft Defender for Cloud Apps (MDCA) para detección de anomalías de sesión
- Acceso a los registros de inicio de sesión y auditoría de Entra ID (requiere Diagnostic Settings configurados hacia Log Analytics o Sentinel)
- Familiaridad con los flujos de autorización de OAuth 2.0 (código de autorización, código de dispositivo, credenciales de cliente)
- Microsoft Sentinel o SIEM equivalente que ingiera registros de inicio de sesión y auditoría de Entra ID

## Flujo de Trabajo

### Paso 1: Comprender la Superficie de Ataque de Robo de Tokens

Identifica qué tipos de tokens están en riesgo y cómo son robados:

```
Token Type            | Lifetime     | Theft Vector                    | Impact
----------------------|-------------|----------------------------------|------------------
Access Token          | 60-90 min   | Memory dump, proxy interception  | API access for token lifetime
Refresh Token         | Up to 90 days| Browser cookie theft, malware   | Persistent access, new access tokens
Primary Refresh Token | Session-based| Mimikatz, AADInternals, malware | Full SSO to all M365/Azure apps
Session Cookie        | Varies      | XSS, browser exploit, AitM proxy | Full session hijacking
Device Code Token     | 15 min auth | Phishing (device code flow abuse)| Attacker gets refresh token via social engineering
```

Técnicas de ataque comunes:
- **Phishing AitM (Adversary-in-the-Middle)**: El atacante hace de proxy de la página legítima de inicio de sesión usando herramientas como Evilginx2, capturando cookies de sesión y tokens después de que la víctima completa MFA
- **Phishing por Código de Dispositivo (Device Code Phishing)**: El atacante genera un código de dispositivo, se lo envía a la víctima por correo electrónico/Teams, la víctima se autentica y el atacante recibe el token
- **Extracción de PRT**: Un atacante con privilegios de administrador local en un dispositivo extrae el Primary Refresh Token usando Mimikatz (`sekurlsa::cloudap`) o AADInternals
- **Robo de Cookies del Navegador**: El malware o un infostealer exfiltra las cookies del navegador que contienen tokens de sesión

### Paso 2: Configurar la Detección de Riesgo de Inicio de Sesión en Entra ID

Habilita Identity Protection para marcar el uso anómalo de tokens:

```
Entra Admin Center > Protection > Identity Protection > Risk Detections

Key risk detections for token theft:
- Anomalous Token        : Token has unusual characteristics (claim anomalies)
- Token Issuer Anomaly   : Token issued by an unusual token issuer
- Unfamiliar Sign-in     : Sign-in from a location not seen before for the user
- Impossible Travel      : Sign-ins from geographically distant locations in impossible time
- Malicious IP Address   : Sign-in from a known malicious IP
- Suspicious Browser     : Sign-in from a suspicious or attacker-controlled browser
```

Configura el acceso condicional basado en riesgo:

```
Entra Admin Center > Protection > Conditional Access > New Policy

Policy Name: "Block High-Risk Sign-ins - Token Theft Protection"
Assignments:
  Users: All users (exclude break-glass accounts)
  Cloud Apps: All cloud apps
Conditions:
  Sign-in Risk: High
Grant:
  Block access

Policy Name: "Require MFA for Medium-Risk Sign-ins"
Assignments:
  Users: All users
  Cloud Apps: All cloud apps
Conditions:
  Sign-in Risk: Medium
Grant:
  Require multifactor authentication
  Require password change
```

### Paso 3: Habilitar la Protección de Tokens (Vista Previa)

Configura Token Protection para vincular los tokens de sesión de inicio de sesión al dispositivo:

```
Entra Admin Center > Protection > Conditional Access > New Policy

Policy Name: "Enforce Token Protection for Desktop Sessions"
Assignments:
  Users: All users (start with a pilot group)
  Cloud Apps: Office 365 Exchange Online, Office 365 SharePoint Online
  Conditions:
    Device Platforms: Windows
Session:
  Require token protection for sign-in sessions (Preview): Enabled
Grant:
  Require device to be marked as compliant
  OR Require Hybrid Azure AD joined device
```

Token Protection asegura que los tokens de acceso estén criptográficamente vinculados al Módulo de Plataforma Segura (TPM) del dispositivo. Si un atacante roba un token y lo reproduce desde un dispositivo diferente, el token es rechazado porque la clave de prueba de posesión no coincide.

### Paso 4: Detectar la Reproducción de Tokens en los Registros de Inicio de Sesión

Consulta los registros de inicio de sesión de Entra en busca de indicadores de robo de tokens:

```kusto
// KQL query for Microsoft Sentinel or Log Analytics
// Detect sign-ins where the token was issued in one location and used in another
SigninLogs
| where TimeGenerated > ago(7d)
| where RiskDetail contains "token" or RiskEventTypes_V2 has "anomalousToken"
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          RiskDetail, RiskLevelDuringSignIn, AppDisplayName,
          DeviceDetail, ClientAppUsed, TokenIssuerType
| sort by TimeGenerated desc

// Detect impossible travel with token reuse
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType == 0  // Successful sign-ins only
| summarize Locations=make_set(Location), IPs=make_set(IPAddress),
            Count=count() by UserPrincipalName, bin(TimeGenerated, 1h)
| where array_length(Locations) > 1
| sort by TimeGenerated desc

// Detect device code flow abuse (often used in phishing)
SigninLogs
| where TimeGenerated > ago(7d)
| where AuthenticationProtocol == "deviceCode"
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          AppDisplayName, DeviceDetail, ResultType
| sort by TimeGenerated desc

// Detect token replay: same token used from multiple IPs
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(7d)
| where ResultType == 0
| summarize IPs=make_set(IPAddress), IPCount=dcount(IPAddress)
            by UserPrincipalName, CorrelationId
| where IPCount > 1
| sort by IPCount desc
```

### Paso 5: Investigar y Responder al Robo de Tokens

Cuando se detecta un evento de robo de tokens, sigue este procedimiento de respuesta:

```powershell
# Step 5a: Revoke all refresh tokens for the compromised user
# Microsoft Graph PowerShell
Connect-MgGraph -Scopes "User.ReadWrite.All"
Revoke-MgUserSignInSession -UserId "user@contoso.com"

# Step 5b: Force password reset
Update-MgUser -UserId "user@contoso.com" -PasswordProfile @{
    ForceChangePasswordNextSignIn = $true
}

# Step 5c: Review and revoke OAuth app consent grants
# Check for malicious app consent (common post-compromise persistence)
Get-MgUserOauth2PermissionGrant -UserId "user@contoso.com" |
    Select-Object ClientId, ConsentType, Scope

# Remove suspicious OAuth grants
Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId "<grant-id>"

# Step 5d: Review enterprise app registrations for rogue apps
Get-MgServicePrincipal -Filter "displayName eq 'Suspicious App'" |
    Select-Object AppId, DisplayName, SignInAudience

# Step 5e: Check for mail forwarding rules (common post-compromise action)
Get-MgUserMailFolderRule -UserId "user@contoso.com" -MailFolderId "Inbox" |
    Where-Object { $_.Actions.ForwardTo -ne $null -or $_.Actions.RedirectTo -ne $null }
```

### Paso 6: Implementar la Evaluación Continua de Acceso (CAE)

Habilita CAE para revocar tokens casi en tiempo real cuando cambien las condiciones:

```
Entra Admin Center > Protection > Conditional Access > Continuous Access Evaluation

Settings:
  Strictly enforce location policies: Enabled

CAE ensures that when you revoke a user's session or change their
risk level, the enforcement happens within minutes rather than waiting
for the access token to naturally expire (60-90 minutes).

Critical events that trigger immediate token revocation with CAE:
- User account disabled or deleted
- Password changed or reset
- MFA enabled for the user
- Admin explicitly revokes refresh tokens
- Azure AD Identity Protection detects elevated user risk
- Network location change violates conditional access policy
```

### Paso 7: Configurar Políticas de Sesión en Defender for Cloud Apps

Configura el monitoreo de sesión en tiempo real para detectar y bloquear el uso sospechoso de tokens:

```
Microsoft Defender for Cloud Apps > Policies > Session Policies

Policy: "Block download from unmanaged device with stolen token"
  Session Control Type: Monitor and block activities
  Activity Source: App = Office 365, SharePoint Online
  Activity Filter: Device tag does not equal "Compliant"
  Activity Type: Download
  Action: Block

Policy: "Alert on mass file download (exfiltration via stolen token)"
  Session Control Type: Monitor only
  Activity Source: App = Office 365
  Activity Filter: Repeated activity > 10 downloads in 5 minutes
  Action: Alert administrators
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Primary Refresh Token (PRT)** | Token de larga duración emitido a un dispositivo registrado que proporciona SSO a todas las aplicaciones integradas con Azure AD, vinculado criptográficamente al TPM del dispositivo |
| **Token Protection** | Función de acceso condicional de Entra ID que vincula los tokens de sesión de inicio de sesión al dispositivo, evitando la reproducción desde otros dispositivos |
| **Continuous Access Evaluation (CAE)** | Protocolo que permite la aplicación casi en tiempo real de políticas de seguridad al permitir que los proveedores de recursos se suscriban a eventos críticos de Entra ID |
| **AitM (Adversary-in-the-Middle)** | Técnica de phishing en la que un atacante hace de proxy del flujo legítimo de autenticación para capturar cookies de sesión después de que la víctima completa MFA |
| **Device Code Flow** | Concesión de autorización OAuth 2.0 para dispositivos con entrada limitada; abusada por atacantes que envían códigos de dispositivo a las víctimas mediante phishing |
| **Proof of Possession (PoP)** | Mecanismo criptográfico en el que un token incluye un claim vinculado a una clave de dispositivo, asegurando que el token solo pueda ser utilizado por el dispositivo que lo obtuvo |
| **Refresh Token** | Token OAuth de larga duración (hasta 90 días) utilizado para obtener nuevos tokens de acceso sin reautenticación; objetivo principal para acceso persistente |

## Verificación

- [ ] Las detecciones de riesgo de Identity Protection están habilitadas y generan alertas por actividad anómala de tokens
- [ ] Las políticas de acceso condicional bloquean inicios de sesión de alto riesgo y requieren MFA para riesgo medio
- [ ] La política de Token Protection está aplicada al grupo piloto y se confirmó que funciona (la prueba desde un dispositivo no registrado falla)
- [ ] Las consultas KQL en Sentinel devuelven resultados cuando se prueban contra eventos sintéticos de anomalía de tokens
- [ ] La Evaluación Continua de Acceso (CAE) está habilitada y verificada (revocar sesión, confirmar bloqueo en minutos)
- [ ] Las políticas de sesión de Defender for Cloud Apps están activas y monitorean la actividad de descarga
- [ ] El flujo de código de dispositivo está restringido mediante acceso condicional (bloquear o requerir dispositivo conforme)
- [ ] El manual de respuesta a incidentes incluye pasos de revocación de tokens, restablecimiento de contraseña y revisión de consentimientos OAuth
- [ ] Las reglas de reenvío de correo y las concesiones de aplicaciones OAuth se auditan para las cuentas comprometidas
