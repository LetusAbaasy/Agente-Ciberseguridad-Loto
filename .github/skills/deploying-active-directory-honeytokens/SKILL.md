---
name: desplegar-honeytokens-en-active-directory
description: 'Despliega tokens de engaño basados en decepción en Active Directory, incluyendo cuentas privilegiadas falsas con AdminCount=1, SPNs falsos para la detección de Kerberoasting (honeyroasting), GPOs ficticias con trampas de contraseñas, y rutas falsas de BloodHound. Monitorea los IDs de eventos de Windows Security 4769, 4625, 4662, 5136 para la interacción con honeytokens. Úselo al implementar defensas basadas en decepción en AD para detectar movimiento lateral, robo de credenciales y reconocimiento.

'
domain: ciberseguridad
subdomain: tecnologías-de-decepción
tags:
- active-directory
- honeytokens
- kerberoasting
- decepción
- detección
- bloodhound
- gpo
nist_csf:
- DE.CM-01
- DE.AE-06
- PR.IR-01
mitre_attack:
- T1558.003
- T1558.004
- T1110.003
- T1003.006
- T1552.006
---

# Despliegue de Honeytokens en Active Directory

## Cuándo Usar

- Al implementar detección basada en decepción en entornos de Active Directory
- Para detectar ataques de Kerberoasting mediante honeytokens con SPN falsos (honeyroasting)
- Al crear cuentas de tripwire para detectar robo de credenciales y movimiento lateral
- Al construir GPOs ficticias para detectar la recolección de contraseñas en preferencias de Group Policy
- Al crear rutas engañosas de BloodHound para desviar e identificar a los atacantes
- Al complementar el monitoreo existente de AD con señales de detección de alta fidelidad

## Requisitos previos

- Privilegios de Domain Admin o delegación de administración de AD
- Dominio de Active Directory (se recomienda Windows Server 2016+)
- Registro de eventos de Windows dirigido a SIEM (Splunk, Sentinel, Elastic)
- PowerShell 5.1+ con módulo ActiveDirectory
- Consola de Administración de Group Policy (GPMC)
- Conocimiento sobre seguridad de AD, Kerberos y rutas de ataque en BloodHound

## Contexto

### ¿Por qué Honeytokens en AD?

La detección basada en firmas omite técnicas de ataque novedosas. Los honeytokens ofrecen una detección de alta fidelidad con casi cero falsos positivos, ya que cualquier interacción con un objeto engañoso es inherentemente sospechosa. En Active Directory:

- **Cuentas privilegiadas falsas** detectan el dumping de credenciales (DCSync, extracción de NTDS.dit)
- **SPNs falsos** detectan la recolección de Kerberoasting (solicitudes TGS para servicios inexistentes)
- **GPOs ficticias** detectan la recolección de contraseñas en preferencias de Group Policy
- **Rutas falsas de BloodHound** desvían a los atacantes usando análisis gráfico de AD

### Eventos Clave de Detección

| ID del evento | Descripción | Uso con honeytoken |
|---------------|-------------|---------------------|
| 4769 | Ticket TGS de Kerberos solicitado | Detectar Kerberoast contra SPN engañoso |
| 4625 | Intento fallido de inicio de sesión | Detectar uso de credenciales falsas desde GPO ficticia |
| 4662 | Objeto del servicio de directorio accedido | Detectar lectura de DACL en cuenta honeytoken |
| 5136 | Objeto del servicio de directorio modificado | Detectar modificación de GPO ficticia |
| 5137 | Objeto del servicio de directorio creado | Detectar creación de GPO imitando una ficticia |
| 4768 | Ticket TGT de Kerberos solicitado | Detectar robo AS-REP de cuenta engañosa |

### Hacer que los Honeytokens sean Realistas

Según investigaciones de Trimarc Security, los honeytokens efectivos deben parecer legítimos:

- **Envejecer la cuenta**: Reutilizar cuentas inactivas antiguas (cuentas de 10 a 15 años en dominios con similar antigüedad parecen auténticas)
- **Establecer AdminCount=1**: Marca la cuenta como con derechos elevados en AD, haciéndola un objetivo atractivo para Kerberoasting
- **Usar nomenclatura realista**: Alinear con convenciones de nombrado organizacional (svc_sqlbackup, admin.maintenance, svc_exchange_legacy)
- **Establecer fecha antigua de contraseña**: Contraseña con más de 10 años y un SPN parece una cuenta de servicio de alto valor, olvidada por los atacantes
- **Agregar membresías de grupo**: Colocar en grupos visibles como "Remote Desktop Users" o un grupo personalizado "Backup Operators" para aumentar el interés del atacante
- **Evitar señales de detección**: Los atacantes comparan la fecha de creación con la última sesión y la fecha de cambio de contraseña para verificar coherencia

## Instrucciones

### Paso 1: Desplegar Cuenta Falsa Privilegiada de Administrador

Crea una cuenta honeytoken que imite una cuenta de servicio privilegiado legado.

```powershell
# Import the deployment module
Import-Module .\scripts\Deploy-ADHoneytokens.ps1

# Create a honeytoken admin account
$honeyAdmin = New-HoneytokenAdmin `
    -SamAccountName "svc_sqlbackup_legacy" `
    -DisplayName "SQL Backup Service (Legacy)" `
    -Description "Legacy SQL Server backup service account - DO NOT DELETE" `
    -OU "OU=Service Accounts,DC=corp,DC=example,DC=com" `
    -PasswordLength 128 `
    -SetAdminCount $true

Write-Host "Honeytoken admin created: $($honeyAdmin.DistinguishedName)"
```

### Paso 2: Desplegar SPN Falso para Detección de Kerberoasting

Asigna un SPN realista pero falso a la cuenta honeytoken. Cualquier solicitud TGS para este SPN es definitivamente maliciosa (honeyroasting).

```powershell
# Add fake SPN to honeytoken account
$honeySPN = Add-HoneytokenSPN `
    -SamAccountName "svc_sqlbackup_legacy" `
    -ServiceClass "MSSQLSvc" `
    -Hostname "sql-legacy-bak01.corp.example.com" `
    -Port 1433

Write-Host "Honey SPN registered: $($honeySPN.SPN)"
Write-Host "Monitor Event ID 4769 for TGS requests targeting this SPN"
```

### Paso 3: Desplegar GPO Ficticia con Trampa de Contraseña

Crea una GPO ficticia en SYSVOL con una contraseña incrustada (Group Policy Preference password). Los atacantes que usen herramientas como Get-GPPPassword o gpp-decrypt encontrarán y intentarán usar estas credenciales, desencadenando la detección.

```powershell
# Create decoy GPO with cpassword trap
$decoyGPO = New-DecoyGPO `
    -GPOName "Server Maintenance Policy (Legacy)" `
    -DecoyUsername "admin_maintenance" `
    -DecoyDomain "CORP" `
    -SYSVOLPath "\\corp.example.com\SYSVOL\corp.example.com\Policies" `
    -EnableAuditSACL $true

Write-Host "Decoy GPO created: $($decoyGPO.GPOGuid)"
Write-Host "SACL audit enabled - any read attempt will generate Event ID 4663"
```

### Paso 4: Crear Rutas Engañosas de BloodHound

Establece permisos ACL que creen rutas falsas de ataque visibles para BloodHound/SharpHound en reconstrucción, guiando a los atacantes hacia honeytokens monitoreados.

```powershell
# Create fake BloodHound attack path
$deceptivePath = New-DeceptiveBloodHoundPath `
    -HoneytokenSamAccount "svc_sqlbackup_legacy" `
    -TargetHighValueGroup "Domain Admins" `
    -IntermediateOU "OU=Service Accounts,DC=corp,DC=example,DC=com"

Write-Host "Deceptive path created: $($deceptivePath.PathDescription)"
```

### Paso 5: Configurar Reglas de Detección

Configura reglas de detección en SIEM para alertar ante cualquier interacción con honeytoken.

```python
# Using the Python detection agent
from agent import ADHoneytokenMonitor

monitor = ADHoneytokenMonitor(config_path="honeytoken_config.json")

# Register all honeytokens for monitoring
monitor.register_honeytoken("svc_sqlbackup_legacy", token_type="admin_account")
monitor.register_honeytoken("MSSQLSvc/sql-legacy-bak01.corp.example.com:1433", token_type="spn")
monitor.register_honeytoken("admin_maintenance", token_type="gpo_credential")

# Generate SIEM detection rules
splunk_rules = monitor.generate_detection_rules(siem="splunk")
sentinel_rules = monitor.generate_detection_rules(siem="sentinel")
sigma_rules = monitor.generate_detection_rules(siem="sigma")

for rule in sigma_rules:
    print(f"Rule: {rule['title']}")
    print(f"  Detection: {rule['detection_logic']}")
```

### Paso 6: Validar Despliegue

Prueba los honeytokens para asegurarte de que las alarmas se activan correctamente.

```powershell
# Validate honeytoken deployment
$validation = Test-HoneytokenDeployment `
    -SamAccountName "svc_sqlbackup_legacy" `
    -ValidateAdminCount `
    -ValidateSPN `
    -ValidateGPODecoy `
    -ValidateAuditPolicy

$validation | Format-Table Check, Status, Details -AutoSize
```

## Ejemplos

### Pipeline de Despliegue Completo

```powershell
Import-Module .\scripts\Deploy-ADHoneytokens.ps1

# Deploy complete honeytoken suite
$deployment = Deploy-FullHoneytokenSuite `
    -Environment "Production" `
    -ServiceAccountOU "OU=Service Accounts,DC=corp,DC=example,DC=com" `
    -SYSVOLPath "\\corp.example.com\SYSVOL\corp.example.com\Policies" `
    -TokenCount 3 `
    -IncludeSPN $true `
    -IncludeGPODecoy $true `
    -IncludeBloodHoundPath $true `
    -SIEMType "Splunk"

# Output deployment report
$deployment.Tokens | Format-Table Name, Type, SPN, DetectionRule -AutoSize
$deployment | Export-Csv "honeytoken_deployment_report.csv" -NoTypeInformation
```

### Consulta de Detección de Kerberoasting (Splunk)

```spl
index=wineventlog EventCode=4769 ServiceName="svc_sqlbackup_legacy"
| eval alert_severity="critical"
| eval alert_type="honeytoken_kerberoast"
| table _time, src_ip, Account_Name, ServiceName, Ticket_Encryption_Type
| sort - _time
```

### Detección en Microsoft Sentinel KQL

```kql
SecurityEvent
| where EventID == 4769
| where ServiceName in ("svc_sqlbackup_legacy", "svc_exchange_legacy")
| extend AlertType = "Honeytoken Kerberoast Detected"
| project TimeGenerated, Computer, Account, ServiceName, IpAddress, TicketEncryptionType
```

## Referencias

- Trimarc Security - El Arte de la Cuenta Honeypot: https://www.hub.trimarcsecurity.com/post/the-art-of-the-honeypot-account-making-the-unusual-look-normal
- ADSecurity.org - Detección de Actividad de Kerberoasting Parte 2 (Honeypot): https://adsecurity.org/?p=3513
- Microsoft Defender for Identity Honeytokens: https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/deceptive-defense-best-practices-for-identity-based-honeytokens-in-microsoft-def/3851641
- SpecterOps - Kerberoasting y AES-256: https://specterops.io/blog/2025/10/21/is-kerberoasting-still-a-risk-when-aes-256-kerberos-encryption-is-enabled/
- Blog APT29a - Despliegue de Honeytokens en AD: https://apt29a.blogspot.com/2019/11/deploying-honeytokens-in-active.html
- ADSecurity.org - Detección de Actividad de Kerberoasting: https://adsecurity.org/?p=3458