---
name: implementacion-de-zero-trust-para-aplicaciones-saas
description: Protege aplicaciones SaaS (Microsoft 365, Google Workspace, Salesforce, Slack) mediante despliegue de CASB/SSPM, políticas de acceso condicional, gobernanza de aplicaciones OAuth y controles DLP a nivel de sesión que exigen verificación de identidad y cumplimiento del dispositivo. Úsese al añadir acceso condicional con MFA/cumplimiento de dispositivo, descubrir shadow IT, gobernar concesiones de consentimiento OAuth o aplicar controles de sesión a datos SaaS sensibles.
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- zero-trust
- seguridad-saas
- casb
- sspm
- acceso-condicional
- gobernanza-oauth
- controles-de-sesion
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1078
- T1190
- T1059
- T1078.004
- T1530
---


# Implementación de Zero Trust para Aplicaciones SaaS

## Cuándo utilizarlo

- Al asegurar el acceso a aplicaciones SaaS (Microsoft 365, Google Workspace, Salesforce, Slack)
- Al implementar políticas de acceso condicional que exijan MFA y cumplimiento del dispositivo para SaaS
- Al desplegar CASB para descubrimiento de shadow IT y bloqueo de aplicaciones no autorizadas
- Al aplicar controles a nivel de sesión (DLP, restricciones de descarga) para datos SaaS sensibles
- Al gobernar permisos de aplicaciones OAuth y detectar concesiones de consentimiento excesivas

**No utilizar** como reemplazo de los controles de seguridad nativos de SaaS (configúralos primero), para aplicaciones sin soporte SAML/OIDC ni cuando el proveedor SaaS no admita integración API para CASB/SSPM.

## Requisitos previos

- Proveedor de identidad con acceso condicional: Microsoft Entra ID P1/P2, Okta
- Solución CASB: Microsoft Defender for Cloud Apps, Netskope o Zscaler CASB
- Aplicaciones SaaS configuradas con SSO mediante SAML 2.0 u OIDC
- Inscripción en MDM para señales de cumplimiento del dispositivo (Intune, Jamf)
- Políticas DLP definidas para categorías de datos sensibles

## Flujo de trabajo

### Paso 1: Federar la Autenticación SaaS a Través del Proveedor de Identidad

Centraliza la autenticación de todas las aplicaciones SaaS mediante un único IdP.

```powershell
# Configure SAML SSO for Salesforce via Entra ID
Connect-MgGraph -Scopes "Application.ReadWrite.All"

# Create enterprise application for Salesforce
$app = New-MgServicePrincipal -AppId "SALESFORCE_APP_ID" -DisplayName "Salesforce"

# Configure SAML SSO settings
$samlSettings = @{
    preferredSingleSignOnMode = "saml"
    samlSingleSignOnSettings = @{
        relayState = ""
    }
}
Update-MgServicePrincipal -ServicePrincipalId $app.Id -BodyParameter $samlSettings

# Assign user groups to the application
New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $app.Id -BodyParameter @{
    principalId = "SALES_GROUP_ID"
    resourceId = $app.Id
    appRoleId = "DEFAULT_ROLE_ID"
}
```

### Paso 2: Crear Políticas de Acceso Condicional para Aplicaciones SaaS

Impón requisitos de identidad y dispositivo antes de conceder acceso a aplicaciones SaaS.

```powershell
# Block access from non-compliant devices to sensitive SaaS apps
$policy = @{
    displayName = "ZT - Require Compliant Device for SaaS"
    state = "enabled"
    conditions = @{
        applications = @{
            includeApplications = @("SALESFORCE_APP_ID", "M365_APP_ID", "SLACK_APP_ID")
        }
        users = @{
            includeUsers = @("All")
            excludeGroups = @("BREAK_GLASS_GROUP")
        }
        clientAppTypes = @("browser", "mobileAppsAndDesktopClients")
    }
    grantControls = @{
        operator = "AND"
        builtInControls = @("mfa", "compliantDevice")
    }
    sessionControls = @{
        cloudAppSecurity = @{
            isEnabled = $true
            cloudAppSecurityType = "mcasConfigured"
        }
        signInFrequency = @{
            value = 8
            type = "hours"
            isEnabled = $true
        }
    }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $policy

# Block downloads on unmanaged devices
$downloadPolicy = @{
    displayName = "ZT - Block Downloads on Unmanaged Devices"
    state = "enabled"
    conditions = @{
        applications = @{ includeApplications = @("SHAREPOINT_APP_ID") }
        users = @{ includeUsers = @("All") }
        devices = @{
            deviceFilter = @{
                mode = "include"
                rule = "device.isCompliant -ne True -or device.trustType -ne 'ServerAD'"
            }
        }
    }
    sessionControls = @{
        cloudAppSecurity = @{
            isEnabled = $true
            cloudAppSecurityType = "mcasConfigured"
        }
    }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $downloadPolicy
```

### Paso 3: Desplegar CASB para Descubrimiento de Shadow IT y Gobernanza de Apps

Configura Microsoft Defender for Cloud Apps para descubrir y controlar el uso de SaaS.

```bash
# Query discovered cloud apps via Defender for Cloud Apps API
curl -X GET "https://api.cloudappsecurity.com/api/v1/discovery/" \
  -H "Authorization: Token ${MDCA_API_TOKEN}" \
  -H "Content-Type: application/json"

# Get list of unsanctioned apps
curl -X GET "https://api.cloudappsecurity.com/api/v1/discovery/discovered_apps/" \
  -H "Authorization: Token ${MDCA_API_TOKEN}" \
  -d '{
    "filters": {
      "appTag": {"eq": "unsanctioned"},
      "traffic": {"gte": 1000}
    },
    "sortField": "traffic",
    "sortDirection": "desc"
  }'

# Create session policy for DLP enforcement
curl -X POST "https://api.cloudappsecurity.com/api/v1/policies/" \
  -H "Authorization: Token ${MDCA_API_TOKEN}" \
  -d '{
    "name": "Block PII Upload to SaaS",
    "policyType": "SESSION",
    "severity": "HIGH",
    "enabled": true,
    "sessionPolicyType": "CONTROL_UPLOAD",
    "filters": {
      "fileType": {"eq": ["DOCUMENT", "SPREADSHEET"]},
      "contentInspection": {
        "dataType": ["CREDIT_CARD", "SSN", "PASSPORT"]
      }
    },
    "actions": {
      "block": true,
      "notify": {
        "emailRecipients": ["security-team@company.com"]
      }
    }
  }'
```

### Paso 4: Configurar Gobernanza de Aplicaciones OAuth

Revisa y restringe los permisos de aplicaciones OAuth para evitar el consentimiento excesivo.

```powershell
# Query OAuth apps with high-privilege permissions
$oauthApps = Invoke-MgGraphRequest -Method GET `
  "https://graph.microsoft.com/v1.0/servicePrincipals?\$filter=tags/any(t:t eq 'WindowsAzureActiveDirectoryIntegratedApp')&\$select=displayName,appId,oauth2PermissionScopes"

# Review consent grants
$grants = Get-MgOauth2PermissionGrant -All
$highRisk = $grants | Where-Object {
    $_.Scope -match "Mail.ReadWrite|Files.ReadWrite.All|Directory.ReadWrite.All"
}

Write-Host "High-risk OAuth grants: $($highRisk.Count)"
$highRisk | ForEach-Object {
    $sp = Get-MgServicePrincipal -ServicePrincipalId $_.ClientId
    Write-Host "  App: $($sp.DisplayName) | Scope: $($_.Scope) | Type: $($_.ConsentType)"
}

# Configure app consent policy to require admin approval
$consentPolicy = @{
    displayName = "Require Admin Approval for High-Risk Permissions"
    conditions = @{
        clientApplications = @{ includeAllClientApplications = $true }
        permissions = @{
            permissionClassification = "high"
            permissions = @(
                @{ permissionValue = "Mail.ReadWrite"; permissionType = "delegated" }
                @{ permissionValue = "Files.ReadWrite.All"; permissionType = "delegated" }
            )
        }
    }
}
```

### Paso 5: Implementar Gestión de Postura de Seguridad SaaS (SSPM)

Audita y remedia la desviación en la configuración de seguridad SaaS.

```bash
# Query SaaS security posture via CASB API
curl -X GET "https://api.cloudappsecurity.com/api/v1/security_config/" \
  -H "Authorization: Token ${MDCA_API_TOKEN}" \
  -d '{"app": "Microsoft 365"}'

# Common SSPM checks:
# - MFA enforcement for all admin accounts
# - External sharing restrictions in SharePoint/OneDrive
# - Email forwarding rules to external domains blocked
# - Idle session timeout configured (< 8 hours)
# - Legacy authentication protocols disabled
# - Admin consent workflow enabled
# - Conditional access policies active
# - Audit logging enabled for all services
```

## Conceptos clave

| Término | Definición |
|------|------------|
| CASB | Cloud Access Security Broker — intermediario que aplica políticas de seguridad entre usuarios y aplicaciones SaaS |
| SSPM | SaaS Security Posture Management — monitoreo continuo de configuraciones de seguridad en aplicaciones SaaS |
| Gobernanza OAuth | Revisión y control de permisos de aplicaciones de terceros otorgados mediante flujos de consentimiento OAuth |
| Controles de Sesión | Restricciones de acceso en tiempo real (bloqueo de descargas, inspección DLP, marcas de agua) aplicadas durante sesiones SaaS activas |
| Shadow IT | Aplicaciones SaaS no autorizadas usadas por empleados sin aprobación de TI ni revisión de seguridad |
| Acceso Condicional | Motor de políticas que evalúa señales de identidad, dispositivo, ubicación y riesgo antes de conceder acceso SaaS |

## Herramientas y Sistemas

- **Microsoft Defender for Cloud Apps**: CASB que ofrece descubrimiento de shadow IT, controles de sesión, DLP y SSPM
- **Microsoft Entra ID Conditional Access**: Motor de políticas para control de acceso basado en identidad hacia aplicaciones SaaS
- **Netskope CASB**: CASB nativo en la nube con controles de seguridad SaaS en línea y basados en API
- **Okta Identity Governance**: Gobernanza de aplicaciones OAuth y certificación de acceso para aplicaciones SaaS
- **Herramientas SSPM**: AppOmni, Adaptive Shield y Valence Security para monitoreo de configuración SaaS

## Escenarios comunes

### Escenario: Asegurar Microsoft 365 y Salesforce para una Organización de 1,000 Usuarios

**Contexto**: Una firma de servicios profesionales con 1,000 usuarios utiliza Microsoft 365, Salesforce, Slack y más de 20 aplicaciones SaaS adicionales. Varias brechas de datos en el sector impulsan una iniciativa zero trust para todo el acceso SaaS.

**Enfoque**:
1. Federa toda la autenticación SaaS a través de Entra ID con SAML SSO
2. Crea políticas de acceso condicional que exijan MFA + dispositivo conforme para todas las aplicaciones SaaS
3. Despliega Defender for Cloud Apps para descubrimiento de shadow IT (identifica más de 150 apps no autorizadas)
4. Marca las apps no autorizadas como no sancionadas y bloquéalas vía SWG/proxy
5. Configura controles de sesión: bloquea descargas en dispositivos no gestionados y aplica DLP para cargas de archivos
6. Revisa permisos de aplicaciones OAuth: revoca 45 concesiones de alto riesgo y habilita el flujo de aprobación de administradores
7. Habilita monitoreo SSPM para las configuraciones de Microsoft 365 y Salesforce
8. Configura informes semanales automatizados de postura para el liderazgo de seguridad

**Errores comunes**: Las políticas de acceso condicional necesitan exclusiones break-glass. Algunas apps SaaS heredadas no admiten autenticación moderna. Los controles de sesión requieren un CASB basado en proxy que puede afectar el rendimiento. Revocar apps OAuth puede interrumpir integraciones; coordina primero con los propietarios de las aplicaciones.

## Formato de salida

```
Zero Trust SaaS Security Report
==================================================
Organization: ProServices Corp
Report Date: 2026-02-23

SAAS INVENTORY:
  Sanctioned Apps: 25
  Unsanctioned (blocked): 127
  Shadow IT Users: 342 (discovered in last 30 days)

CONDITIONAL ACCESS:
  Policies active: 8
  Sign-ins evaluated: 456,789
  Blocked by policy: 2,345 (0.5%)
  MFA enforced: 100% of sign-ins

DEVICE COMPLIANCE:
  Compliant device required: All 25 sanctioned apps
  Sign-ins from compliant: 448,123 (98.1%)
  Sign-ins blocked (non-compliant): 8,666

CASB / DLP:
  DLP violations detected: 89
  Files blocked from upload: 34
  Downloads blocked (unmanaged): 1,234

OAUTH GOVERNANCE:
  Total OAuth apps: 312
  High-risk permissions: 12 (reviewed)
  Revoked consents: 45
  Pending admin approval: 8

SSPM FINDINGS:
  Critical misconfigurations: 3
  High: 7
  Medium: 15
  Remediated this month: 18
```
