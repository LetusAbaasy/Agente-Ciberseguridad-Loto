---
name: deteccion-de-abuso-de-entidades-de-servicio-azure
description: Detecta abuso de entidades de servicio (service principals) de Azure en Microsoft
  Entra ID utilizando consultas de detección KQL (Sentinel/Splunk) sobre registros de auditoría e
  inicio de sesión de Azure AD, cubriendo credenciales agregadas, asignación de roles privilegiados,
  omisión de consentimiento de administrador y enumeración de entidades de servicio. Úsese al
  investigar sospechas de escalada de privilegios o persistencia mediante service principals, o al
  crear consultas de búsqueda de amenazas para abuso de identidad en Entra ID.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- azure
- entra-id
- service-principal
- escalada-de-privilegios
- abuso-de-credenciales
- deteccion
- splunk
- sentinel
d3fend_techniques:
- Token Binding
- Restore Access
- Application Protocol Command Analysis
- Reissue Credential
- Network Isolation
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1098.001
- T1528
- T1550.001
- T1098.003
---

# Detección de abuso de entidades de servicio de Azure

## Descripción general

Las entidades de servicio (service principals) de Azure son objetos de identidad utilizados por aplicaciones, servicios y herramientas de automatización para acceder a recursos de Azure. Los atacantes explotan las entidades de servicio para escalada de privilegios, movimiento lateral y acceso persistente. Los patrones clave de abuso incluyen: agregar credenciales a entidades existentes, asignar roles privilegiados, omitir el consentimiento de administrador y enumerar entidades de servicio en busca de rutas de ataque. La propiedad de una aplicación otorga la capacidad de administrar credenciales y configurar permisos, creando rutas ocultas de escalada de privilegios.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar abuso de entidades de servicio de Azure
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Suscripción de Azure con licencia Microsoft Entra ID P2
- Acceso a los registros de auditoría e inicio de sesión de Azure AD
- Microsoft Sentinel o Splunk para detección basada en SIEM
- Permisos de Microsoft Graph API para investigación
- Rol mínimo Global Reader o Security Reader

## Patrones clave de abuso

### 1. Nuevas credenciales agregadas a la entidad de servicio

Los atacantes agregan nuevos secretos de cliente o certificados para obtener acceso persistente:

**Consulta de detección (KQL - Sentinel):**
```kql
AuditLogs
| where OperationName has "Add service principal credentials"
    or OperationName has "Update application - Certificates and secrets management"
| extend InitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
| extend TargetSP = tostring(TargetResources[0].displayName)
| extend TargetSPId = tostring(TargetResources[0].id)
| project TimeGenerated, InitiatedBy, OperationName, TargetSP, TargetSPId
| sort by TimeGenerated desc
```

**Consulta de detección (SPL - Splunk):**
```spl
index=azure sourcetype="azure:aad:audit"
operationName="Add service principal credentials"
    OR operationName="Update application*Certificates and secrets*"
| stats count by initiatedBy.user.userPrincipalName, targetResources{}.displayName, _time
| sort -_time
```

### 2. Asignación de rol privilegiado a la entidad de servicio

```kql
AuditLogs
| where OperationName == "Add member to role"
| extend RoleName = tostring(TargetResources[0].modifiedProperties[1].newValue)
| where RoleName has_any ("Global Administrator", "Application Administrator",
    "Privileged Role Administrator", "Cloud Application Administrator")
| extend TargetSP = tostring(TargetResources[0].displayName)
| extend InitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, InitiatedBy, TargetSP, RoleName, OperationName
```

### 3. Detección de enumeración de entidades de servicio

```kql
MicrosoftGraphActivityLogs
| where RequestMethod == "GET"
| where RequestUri has "/servicePrincipals"
| summarize RequestCount = count() by UserAgent, IPAddress, bin(TimeGenerated, 1h)
| where RequestCount > 10
| sort by RequestCount desc
```

### 4. Omisión de consentimiento de administrador

```kql
AuditLogs
| where OperationName == "Consent to application"
| extend ConsentType = tostring(TargetResources[0].modifiedProperties[4].newValue)
| where ConsentType has "AllPrincipals"
| extend AppName = tostring(TargetResources[0].displayName)
| extend InitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, InitiatedBy, AppName, ConsentType
```

### 5. Escalada de permisos de aplicación OAuth

```kql
AuditLogs
| where OperationName == "Add app role assignment to service principal"
| extend AppRoleValue = tostring(TargetResources[0].modifiedProperties[1].newValue)
| where AppRoleValue has_any ("RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All",
    "Directory.ReadWrite.All", "Mail.ReadWrite")
| extend TargetApp = tostring(TargetResources[0].displayName)
| project TimeGenerated, TargetApp, AppRoleValue, CorrelationId
```

## Procedimientos de investigación

### Paso 1: Identificar la entidad de servicio comprometida

```powershell
# List service principals with recently added credentials
Connect-MgGraph -Scopes "Application.Read.All"

$suspiciousSPs = Get-MgServicePrincipal -All | ForEach-Object {
    $sp = $_
    $creds = Get-MgServicePrincipalPasswordCredential -ServicePrincipalId $sp.Id
    $recentCreds = $creds | Where-Object { $_.StartDateTime -gt (Get-Date).AddDays(-7) }
    if ($recentCreds) {
        [PSCustomObject]@{
            DisplayName = $sp.DisplayName
            AppId = $sp.AppId
            ObjectId = $sp.Id
            NewCredsCount = $recentCreds.Count
            LatestCredAdded = ($recentCreds | Sort-Object StartDateTime -Descending | Select-Object -First 1).StartDateTime
        }
    }
}
$suspiciousSPs | Sort-Object LatestCredAdded -Descending
```

### Paso 2: Revisar asignaciones de roles de la entidad de servicio

```powershell
# Check role assignments for a specific service principal
$spId = "<service-principal-object-id>"
Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $spId | ForEach-Object {
    $resource = Get-MgServicePrincipal -ServicePrincipalId $_.ResourceId
    [PSCustomObject]@{
        AppRoleId = $_.AppRoleId
        ResourceDisplayName = $resource.DisplayName
        CreatedDateTime = $_.CreatedDateTime
    }
}
```

### Paso 3: Verificar la propiedad de la aplicación

```powershell
# List owners of all applications (ownership = credential control)
Get-MgApplication -All | ForEach-Object {
    $app = $_
    $owners = Get-MgApplicationOwner -ApplicationId $app.Id
    foreach ($owner in $owners) {
        [PSCustomObject]@{
            AppName = $app.DisplayName
            AppId = $app.AppId
            OwnerUPN = $owner.AdditionalProperties.userPrincipalName
            OwnerType = $owner.AdditionalProperties.'@odata.type'
        }
    }
} | Where-Object { $_.OwnerUPN -ne $null }
```

### Paso 4: Revisar actividad de inicio de sesión

```kql
AADServicePrincipalSignInLogs
| where ServicePrincipalId == "<target-sp-id>"
| project TimeGenerated, ServicePrincipalName, IPAddress, Location,
    ResourceDisplayName, Status.errorCode
| sort by TimeGenerated desc
```

## Controles preventivos

### Restringir el registro de aplicaciones

```powershell
# Disable user ability to register applications
Update-MgPolicyAuthorizationPolicy -DefaultUserRolePermissions @{
    AllowedToCreateApps = $false
}
```

### Configurar políticas de consentimiento de aplicaciones

```powershell
# Require admin approval for all app consent requests
New-MgPolicyPermissionGrantPolicy -Id "admin-only-consent" `
    -DisplayName "Admin Only Consent" `
    -Description "Only admins can consent to applications"
```

### Monitorear con reglas de análisis de Microsoft Sentinel

Cree reglas de análisis para:
- Adición de nuevas credenciales a entidades de servicio
- Asignación de roles privilegiados a entidades de servicio
- Enumeración masiva de entidades de servicio
- Concesión de consentimiento de administrador a aplicaciones desconocidas
- Inicios de sesión de entidades de servicio desde ubicaciones inusuales

## Mapeo MITRE ATT&CK

| Técnica | ID | Descripción |
|---------|----|-------------|
| Account Manipulation: Additional Cloud Credentials | T1098.001 | Agregar credenciales a la entidad de servicio |
| Valid Accounts: Cloud Accounts | T1078.004 | Usar una entidad de servicio comprometida |
| Account Discovery: Cloud Account | T1087.004 | Enumerar entidades de servicio |
| Steal Application Access Token | T1528 | Robo de token OAuth mediante entidad de servicio |

## Referencias

- Splunk Detection: Azure AD Service Principal Abuse
- Semperis: Service Principal Ownership Abuse in Entra ID
- MITRE ATT&CK Cloud Matrix
- Microsoft: Securing service principals in Entra ID
