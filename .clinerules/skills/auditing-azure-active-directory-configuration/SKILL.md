---
name: auditoría-configuración-de-microsoft-entra-id
description: 'auditoría Microsoft Entra ID (Azure Active Directory) configuración a identificar políticas de autenticación riesgosas, asignaciones de roles demasiado permisivas, cuentas obsoletas, gaps en acceso condicional, y riesgos de usuarios invitados mediante AzureAD PowerShell, Microsoft Graph API, y ScoutSuite.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- azure
- entra-id
- active-directory
- iam-audit
- conditional-access
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1098.003
- T1556.006
- T1069.003
- T1526
---
# auditoría configuración de Azure Active Directory

## Cuándo usarlo

- Cuando se realiza una evaluación de seguridad de la configuración de identidad de un inquilino de Azure
- Cuando las auditorías de cumplimiento requieren revisar políticas de autenticación, enfoque de MFA y asignaciones de roles
- Cuando se incorpora un nuevo inquilino de Azure tras una fusión o adquisición
- Cuando se investiga actividad sospechosa de inicio de sesión o cuentas comprometidas
- Cuando se valida que las políticas de acceso condicional protejan adecuadamente contra ataques basados en identidad

**No usar** para auditoría de Active Directory on-premises (usar PingCastle o BloodHound AD), para auditoría de RBAC a nivel de recursos de Azure sin contexto de identidad, o para detección en tiempo real de amenazas (usar Microsoft Defender para Identity).

## Requisitos previos

- Rol Global Reader o seguridad Reader en el inquilino objetivo de Microsoft Entra ID
- SDK de PowerShell de Microsoft Graph instalado (`Install-Module Microsoft.Graph`)
- CLI de Azure autenticada al inquilino objetivo (`az login --tenant TENANT_ID`)
- ScoutSuite con proveedor de Azure configurado para evaluación automatizada
- Acceso a registros de auditoría y registros de inicio de sesión de Azure AD (requiere Azure AD Premium P1/P2)

## Flujo de trabajo

### Paso 1: enumerar configuración del inquilino y seguridad Defaults

evaluar las configuraciones básicas de identidad y seguridad del inquilino, incluyendo los valores predeterminados de seguridad y estado de autenticación legado.

```powershell
# Connect to Microsoft Graph
Connect-MgGraph -Scopes "Directory.Read.All","Policy.Read.All","AuditLog.Read.All"

# Get tenant details
Get-MgOrganization | Select-Object DisplayName, Id, VerifiedDomains

# Check if Security Defaults are enabled
Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy | Select-Object IsEnabled

# List authentication methods policies
Get-MgPolicyAuthenticationMethodPolicy | ConvertTo-Json -Depth 5

# Check legacy authentication status via Conditional Access
Get-MgIdentityConditionalAccessPolicy | Where-Object {
    $_.Conditions.ClientAppTypes -contains "exchangeActiveSync" -or
    $_.Conditions.ClientAppTypes -contains "other"
} | Select-Object DisplayName, State
```

### Paso 2: auditar asignaciones de roles privilegiados

Revisa las asignaciones de roles del directorio para identificar usuarios con privilegios excesivos, cuentas administradoras permanentes y configuraciones de roles riesgosas.

```bash
# List all Global Administrator assignments
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/directoryRoles/filterByIds" \
  --body '{"ids":["62e90394-69f5-4237-9190-012177145e10"]}' | \
  az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/directoryRoles?filter=displayName eq 'Global Administrator'" \
  --query "value[0].id" -o tsv

# List all privileged role assignments using Graph API
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?\$expand=principal" \
  --query "value[*].{Role:roleDefinitionId, Principal:principal.displayName, PrincipalType:principal.@odata.type}" \
  -o table

# Check for users with multiple admin roles
az ad user list --query "[].{UPN:userPrincipalName, DisplayName:displayName}" -o table

# List service principals with admin role assignments
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?\$filter=principalOrganizationId eq 'TENANT_ID'" \
  -o json
```

### Paso 3: Revisa políticas de acceso condicional

auditar las políticas de acceso condicional para detectar gaps en cobertura, especialmente relacionados con el enfoque de MFA, cumplimiento del dispositivo y restricciones basadas en ubicación.

```powershell
# List all Conditional Access policies
Get-MgIdentityConditionalAccessPolicy | Select-Object DisplayName, State, @{
    N='GrantControls'; E={$_.GrantControls.BuiltInControls -join ', '}
} | Format-Table -AutoSize

# Identify policies in report-only mode (not enforced)
Get-MgIdentityConditionalAccessPolicy | Where-Object {$_.State -eq "enabledForReportingButNotEnforced"} |
    Select-Object DisplayName

# Check MFA enforcement coverage
Get-MgIdentityConditionalAccessPolicy | Where-Object {
    $_.GrantControls.BuiltInControls -contains "mfa"
} | Select-Object DisplayName, State, @{
    N='Users'; E={$_.Conditions.Users.IncludeUsers -join ', '}
}

# Find policies that exclude groups (potential bypass)
Get-MgIdentityConditionalAccessPolicy | Where-Object {
    $_.Conditions.Users.ExcludeGroups.Count -gt 0
} | Select-Object DisplayName, @{
    N='ExcludedGroups'; E={$_.Conditions.Users.ExcludeGroups -join ', '}
}
```

### Paso 4: Identificar cuentas obsoletas y usuarios invitados

encontrar cuentas que no hayan iniciado sesión recientemente, cuentas deshabilitadas con asignaciones de roles activas, y configuraciones riesgosas de usuarios invitados.

```bash
# Find users who haven't signed in for 90+ days
az ad user list --query "[?signInActivity.lastSignInDateTime < '2025-11-25T00:00:00Z'].{UPN:userPrincipalName, LastSignIn:signInActivity.lastSignInDateTime, Enabled:accountEnabled}" -o table

# List all guest users
az ad user list --filter "userType eq 'Guest'" \
  --query "[].{UPN:userPrincipalName, DisplayName:displayName, CreatedDate:createdDateTime}" \
  -o table

# Find guest users with privileged roles
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?\$expand=principal" \
  --query "value[?principal.userType=='Guest'].{Role:roleDefinitionId,Guest:principal.userPrincipalName}" \
  -o table

# Check for accounts with disabled MFA
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails" \
  --query "value[?!isMfaRegistered].{UPN:userPrincipalName,MfaRegistered:isMfaRegistered}" \
  -o table
```

### Paso 5: Analizar registros de inicio de sesión para actividad riesgosa

Revisa los registros de inicio de sesión para identificar patrones anómalos de autenticación, desafíos fallidos de MFA y detecciones de inicio de sesión riesgosas.

```bash
# Get risky sign-ins from last 7 days
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=riskLevelDuringSignIn ne 'none' and createdDateTime ge 2026-02-16T00:00:00Z" \
  --query "value[*].{User:userPrincipalName,Risk:riskLevelDuringSignIn,IP:ipAddress,App:appDisplayName,Status:status.errorCode}" \
  -o table

# Get sign-ins from unfamiliar locations
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=riskEventTypes_v2/any(r:r eq 'unfamiliarFeatures')" \
  --query "value[*].{User:userPrincipalName,Location:location.city,IP:ipAddress}" \
  -o table

# Check for legacy authentication sign-ins
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=clientAppUsed ne 'Browser' and clientAppUsed ne 'Mobile Apps and Desktop clients'" \
  --query "value[*].{User:userPrincipalName,ClientApp:clientAppUsed,Status:status.errorCode}" \
  -o table
```

### Paso 6: Ejecutar evaluación automatizada con ScoutSuite

ejecutar ScoutSuite para una comprobación automatizada integral de la configuración del inquilino de Azure.

```bash
# Run ScoutSuite against Azure
python3 -m ScoutSuite azure --cli \
  --report-dir ./scoutsuite-azure-report \
  --all-subscriptions

# Review the generated HTML report
open ./scoutsuite-azure-report/azure-report.html
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Microsoft Entra ID | Servicio de gestión de identidad y acceso en la nube de Microsoft, anteriormente Azure Active Directory, que proporciona autenticación y autorización |
| Acceso condicional | Motor de políticas que evalúa señales (usuario, dispositivo, ubicación, riesgo) para aplicar controles de acceso como MFA, cumplimiento del dispositivo o bloqueo del acceso |
| Valores predeterminados de seguridad | Configuraciones básicas de protección de identidad de Microsoft que imponen registro de MFA, bloqueo de autenticación legada y protección de acciones privilegiadas |
| Gestión de Identidad Privilegiada | Funcionalidad de Azure AD Premium P2 que permite acceso privilegiado justo a tiempo con flujos de aprobación y activación temporal de roles |
| Autenticación legada | Protocolos de autenticación antiguos (POP3, IMAP, SMTP, ActiveSync) que no admiten MFA y son comúnmente explotados para ataques de credenciales |
| Inicio de sesión riesgoso | Detección de Microsoft Entra Identity de anomalías en inicio de sesión, incluyendo viajes imposibles, ubicaciones desconocidas y IPs vinculadas a malware |

## Herramientas & sistemas

- **Microsoft Graph API**: Interfaz programática principal para consultar la configuración de Entra ID, políticas, roles y registros de auditoría
- **SDK de PowerShell de Microsoft Graph**: Módulo de PowerShell para gestión de Entra ID y tareas de auditoría de seguridad
- **ScoutSuite**: Herramienta de auditoría multi-nube con soporte del proveedor de Azure para comprobaciones de IAM, almacenamiento, red y identidad
- **AzureADRecon**: Herramienta comunitaria para reconocimiento integral de Azure AD y informes de evaluación de seguridad
- **Microsoft Defender para Identity**: Solución basada en la nube para detectar amenazas basadas en identidad y credenciales comprometidas

## Escenarios comunes

### Escenario: Evaluación de seguridad del inquilino de Azure tras adquisición

**Contexto**: Después de adquirir una empresa, el equipo de seguridad necesita evaluar la postura de identidad del inquilino de Azure antes de integrarlo con el Entra ID corporativo.

**Enfoque**:
1. Enumerar todos los Administradores Globales y verificar si hay cuentas personales en roles administrativos
2. Revisar las políticas de acceso condicional para verificar que MFA se aplique a todos los usuarios, no solo a los administradores
3. Identificar usuarios invitados con acceso privilegiado, lo cual puede indicar sobre-permisión de proveedores externos
4. Comprobar cuentas obsoletas (sin inicio de sesión en más de 90 días), que podrían ser objetivos para ataques de credenciales
5. Revisar registros de inicio de sesión para uso de autenticación legada, que bypassa el MFA
6. Verificar valores predeterminados de seguridad o políticas equivalentes CA que bloqueen protocolos de autenticación legada
7. Generar un informe de riesgos con pasos prioritarios de remediación antes de la integración del inquilino

**Errores comunes**: Se requiere Azure AD Premium P2 para detecciones de inicio de sesión riesgoso y PIM. Si el inquilino adquirido usa una versión inferior de licencia, muchas funciones de protección de identidad no estarán disponibles. Los usuarios invitados de inquilinos partners pueden tener acceso implícito mediante grupos dinámicos que no son visibles en consultas estándar de asignaciones de roles.

## Formato de salida

```
Azure Active Directory Security Audit Report
===============================================
Tenant: acme-acquired.onmicrosoft.com
Tenant ID: a1b2c3d4-e5f6-7890-abcd-ef1234567890
Audit Date: 2026-02-23

IDENTITY CONFIGURATION:
  Security Defaults: Disabled (Conditional Access in use)
  Conditional Access Policies: 12 (8 enforced, 3 report-only, 1 disabled)
  Legacy Auth Blocked: Partial (blocked for admins only)

PRIVILEGED ACCESS:
  Global Administrators:              8 (recommended: <= 4)
  Permanent admin assignments:        6 (no PIM activation required)
  Service principals with admin:      3
  Guest users with privileged roles:  2

ACCOUNT HYGIENE:
  Total users:                        1,247
  Stale accounts (90+ days):          89
  Guest users:                        234
  Users without MFA registered:       156

SIGN-IN RISK:
  Risky sign-ins (last 30 days):      34
  Legacy auth sign-ins (last 7 days): 67
  Impossible travel detections:        5
  Unfamiliar location sign-ins:       12

CRITICAL FINDINGS:
  1. 8 Global Administrators with permanent assignments (use PIM)
  2. Legacy authentication not blocked for non-admin users
  3. 156 users without MFA registration
  4. 2 guest users with Privileged Role Administrator role
```