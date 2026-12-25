---
name: implementando-estrategia-de-respaldo-contra-ransomware
description: 'Diseña una estrategia de respaldo resiliente contra ransomware utilizando la metodología
  3-2-1-1-0 (3 copias, 2 tipos de medio, 1 externa, 1 inmutable/aislada, 0 errores de restauración),
  configurando programaciones alineadas con RPO/RTO, aislando las credenciales de respaldo y
  automatizando las pruebas de restauración. Úsalo al planificar resiliencia de respaldos frente a ransomware
  o arquitectura de copias inmutables o aisladas (air-gapped).

  '
domain: cybersecurity
subdomain: ransomware-defense
tags:
- ransomware
- backup
- incident-response
- defense
- recovery
- immutable-storage
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
- MANAGE-3.1
- MEASURE-3.1
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1003
- T1110
mitre_f3:
  tactics:
  - positioning
  - monetization
  techniques:
  - id: T1531
    name: Account Access Removal
    tactic: positioning
    source: attack
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1047
    name: Transfer of funds
    tactic: monetization
    source: f3
  - id: F1017.001
    name: 'Conversion to Physical Monetary Instruments: Cash'
    tactic: monetization
    source: f3
---
# Implementación de estrategia de respaldo contra ransomware

## Cuándo utilizarlo

- Al diseñar una arquitectura de respaldo que resista intentos de cifrado y eliminación por ransomware
- Al migrar de copias tradicionales a respaldos resilientes contra ransomware con almacenamiento inmutable
- Al establecer objetivos RPO/RTO para sistemas críticos y validarlos mediante pruebas de restauración
- Al aislar credenciales e infraestructura de respaldo del dominio Active Directory de producción
- Al cumplir requisitos de ciberseguros sobre resiliencia de copias y capacidades probadas de recuperación

**No utilizar** como sustituto de la protección de endpoints, segmentación de red o planificación de respuesta a incidentes. Los respaldos son la última línea de defensa, no un control principal de prevención.

## Requisitos previos

- Inventario de sistemas críticos, aplicaciones y datos clasificados por impacto en el negocio (Nivel 1/2/3)
- RPO (objetivo de punto de recuperación) y RTO (objetivo de tiempo de recuperación) definidos por nivel
- Software de respaldo compatible con repositorios inmutables (Veeam 12+, Commvault, Rubrik o Cohesity)
- Segmento de red dedicado y aislado para respaldos o infraestructura de almacenamiento air-gapped
- Credenciales administrativas de respaldo separadas, no unidas al dominio AD de producción

## Flujo de trabajo

### Paso 1: Clasificar activos y definir objetivos de recuperación

Mapea todos los sistemas en niveles de recuperación según el impacto en el negocio:

| Nivel | Ejemplos | RPO | RTO | Frecuencia de respaldo |
|------|----------|-----|-----|------------------|
| Nivel 1 (Crítico) | Controladores de dominio, ERP, bases de datos | 1 hora | 4 horas | Incremental cada hora, completo diario |
| Nivel 2 (Importante) | Servidores de archivos, correo, apps web | 4 horas | 12 horas | Incremental cada 4 horas, completo diario |
| Nivel 3 (Estándar) | Entornos de desarrollo, archivos históricos | 24 horas | 48 horas | Incremental diario, completo semanal |

Documenta las dependencias entre sistemas. Los controladores de dominio y el DNS deben recuperarse antes que los servidores de aplicaciones. Los servidores de bases de datos antes que las capas de aplicación.

### Paso 2: Implementar la arquitectura 3-2-1-1-0

Configura el almacenamiento de copias siguiendo la regla extendida 3-2-1-1-0:

**Copia 1 - Respaldo principal en almacenamiento local:**
```
# Veeam backup job targeting local repository
# Fast restore for operational recovery
Backup Repository: Local NAS (CIFS/NFS) or SAN
Retention: 14 days of restore points
Encryption: AES-256 with password not stored in AD
```

**Copia 2 - Respaldo secundario en medio distinto:**
```
# Replicate to secondary site or cloud
# Veeam Backup Copy Job or Scale-Out Backup Repository
Target: AWS S3 / Azure Blob / Wasabi / tape library
Retention: 30 days
Transfer: Encrypted TLS 1.2+ in transit
```

**Copia 3 - Copia externa (offsite):**
```
# Geographically separated from primary and secondary
# Cloud object storage in different region or physical tape rotation
Target: Cross-region cloud storage or Iron Mountain tape vaulting
Retention: 90 days
```

**+1 - Copia inmutable o aislada (air-gapped):**
```
# Cannot be modified or deleted for defined retention period
# Veeam Hardened Repository on Linux with immutable flag
# Or AWS S3 Object Lock in Compliance mode
# Or physical air-gapped tape
```

**+0 - Cero errores en verificación de restauración:**
```
# Automated restore testing using Veeam SureBackup or equivalent
# Scheduled weekly for Tier 1, monthly for Tier 2/3
# Verify boot, network connectivity, and application health
```

### Paso 3: Aislar credenciales de respaldo

Los operadores de ransomware atacan la infraestructura de respaldo comprometiendo credenciales administrativas a través de Active Directory:

1. **Separa las cuentas administrativas de respaldo** del dominio AD de producción. Utiliza cuentas locales en los servidores de respaldo o un dominio de gestión dedicado.
2. **Segmento de red dedicado para respaldos** con reglas de firewall que permitan únicamente tráfico de respaldo (puertos específicos e IP de origen/destino específicas).
3. **MFA en el acceso a la consola de respaldo** mediante tokens de hardware o aplicaciones autenticadoras, no SMS.
4. **Deshabilita RDP** en los servidores de respaldo. Usa gestión fuera de banda (iLO/iDRAC/IPMI) para acceso de emergencia.
5. **Retira los servidores de respaldo del dominio** o colócalos en una OU dedicada con herencia restringida de GPO.

```bash
# Linux Hardened Repository - disable SSH password auth
sudo sed -i 's/PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo systemctl restart sshd

# Set immutable flag on backup files (XFS filesystem)
sudo chattr +i /mnt/backup/repository/*

# Veeam Hardened Repository uses single-use credentials
# that are not stored on the Veeam server after initial setup
```

### Paso 4: Configurar almacenamiento inmutable

**Repositorio Linux endurecido de Veeam:**
```bash
# Minimal Ubuntu 22.04 LTS installation
# No GUI, no unnecessary services
# Veeam uses temporary SSH credentials during backup window only

# Configure XFS with reflink support
sudo mkfs.xfs -b size=4096 -m reflink=1 /dev/sdb1
sudo mount /dev/sdb1 /mnt/veeam-repo

# Create dedicated Veeam user with limited permissions
sudo useradd -m -s /bin/bash veeamuser
sudo mkdir -p /mnt/veeam-repo/backups
sudo chown veeamuser:veeamuser /mnt/veeam-repo/backups
```

**AWS S3 Object Lock (modo Compliance):**
```bash
# Create bucket with Object Lock enabled
aws s3api create-bucket \
  --bucket company-immutable-backups \
  --object-lock-enabled-for-bucket \
  --region us-east-1

# Set default retention - 30 days compliance mode
aws s3api put-object-lock-configuration \
  --bucket company-immutable-backups \
  --object-lock-configuration '{
    "ObjectLockEnabled": "Enabled",
    "Rule": {
      "DefaultRetention": {
        "Mode": "COMPLIANCE",
        "Days": 30
      }
    }
  }'
```

**Azure Immutable Blob Storage:**
```bash
# Create storage account with immutable storage
az storage container immutability-policy create \
  --account-name backupaccount \
  --container-name immutable-backups \
  --period 30

# Lock the policy (irreversible)
az storage container immutability-policy lock \
  --account-name backupaccount \
  --container-name immutable-backups
```

### Paso 5: Automatizar pruebas de restauración

Configura la verificación automatizada de restauración según un calendario recurrente:

```powershell
# Veeam SureBackup verification job (PowerShell)
# Tests VM boot, network ping, and application health

Add-PSSnapin VeeamPSSnapin
$backupJob = Get-VBRJob -Name "Tier1-DailyBackup"
$sureBackupJob = Get-VSBJob -Name "Tier1-RestoreTest"

# Verify last restore test completed successfully
$lastSession = Get-VSBSession -Job $sureBackupJob -Last
if ($lastSession.Result -ne "Success") {
    Send-MailMessage -To "backup-team@company.com" `
        -Subject "ALERT: SureBackup verification failed" `
        -Body "Tier 1 restore test failed. Last result: $($lastSession.Result)" `
        -SmtpServer "smtp.company.com"
}
```

Documenta los resultados de las pruebas de restauración y mantén un manual operativo de recuperación con procedimientos paso a paso para cada nivel.

## Conceptos clave

| Término | Definición |
|------|------------|
| **3-2-1-1-0** | Regla extendida de respaldo: 3 copias, 2 tipos de medio, 1 externa, 1 inmutable/air-gapped y 0 errores de verificación de restauración |
| **RPO** | Objetivo de punto de recuperación: pérdida máxima aceptable de datos medida en tiempo (por ejemplo, 1 hora de RPO implica hasta 1 hora de datos perdidos) |
| **RTO** | Objetivo de tiempo de recuperación: tiempo máximo aceptable de inactividad antes de que el sistema vuelva a estar operativo |
| **Respaldo inmutable** | Copia de seguridad que no puede modificarse, cifrarse ni eliminarse durante un periodo de retención definido, ni siquiera por administradores |
| **Respaldo air-gapped** | Copia aislada físicamente sin conectividad de red hacia sistemas de producción, ofreciendo la máxima protección contra ransomware |
| **Repositorio endurecido** | Almacenamiento de respaldo basado en Linux con superficie de ataque mínima, sin SSH persistente y atributos de archivo inmutables |

## Herramientas y sistemas

- **Veeam Backup & Replication 12**: Respaldo empresarial con repositorio Linux endurecido, verificación SureBackup y soporte para copias inmutables
- **Rubrik Security Cloud**: Plataforma de respaldo Zero Trust con instantáneas inmutables, detección de anomalías y recuperación aislada
- **Commvault**: Respaldo con protección air-gap Metallic, detección de anomalías y orquestación automatizada de recuperación
- **AWS S3 Object Lock**: Almacenamiento inmutable nativo en la nube en modo Compliance o Governance para copias de respaldo
- **Cohesity DataProtect**: Plataforma de respaldo con inmutabilidad DataLock, detección anti-ransomware y restauración masiva instantánea

## Escenarios comunes

### Escenario: Firma de servicios financieros implementando respaldos resilientes contra ransomware

**Contexto**: Un banco mediano con 500 servidores, 200 TB de datos y requisitos normativos de retención por 7 años debe rediseñar su estrategia de respaldo después de que una institución similar sufriera un ataque de ransomware. Las copias actuales usan un único repositorio Veeam en un servidor Windows unido al dominio de producción.

**Enfoque**:
1. Clasifica los 500 servidores en tres niveles: 50 Nivel 1 (banca central, AD, DNS), 200 Nivel 2 (correo, archivos compartidos, web) y 250 Nivel 3 (desarrollo, pruebas, archivo)
2. Despliega un repositorio Linux endurecido de Veeam en servidores Ubuntu 22.04 dedicados con inmutabilidad XFS para copias principales
3. Configura S3 Object Lock en modo Compliance para una copia inmutable en la nube por 30 días usando el nivel de capacidad de Veeam Scale-Out Repository
4. Establece rotación trimestral de cintas hacia Iron Mountain para cumplir la retención regulatoria de 7 años
5. Retira todos los servidores de respaldo del dominio AD de producción y crea cuentas administrativas aisladas con tokens hardware MFA
6. Despliega trabajos de SureBackup: semanales para Nivel 1, mensuales para Nivel 2 y trimestrales para Nivel 3
7. Realiza un simulacro anual de recuperación completa restaurando AD, DNS, banca central y aplicaciones dependientes para validar el RTO documentado

**Errores frecuentes**:
- Dejar credenciales administrativas de respaldo dentro del dominio AD de producción, donde los atacantes pueden comprometerlas mediante Kerberoasting o DCSync
- Configurar periodos de retención inmutable menores al tiempo promedio de permanencia (dwell time) del ransomware (promedio de 21 días), permitiendo a los atacantes esperar a que venza la inmutabilidad
- Probar únicamente restauraciones individuales de máquinas virtuales sin validar la recuperación completa de la pila de aplicaciones y sus dependencias
- Olvidar respaldar la configuración del propio servidor de respaldo (base de datos de configuración de Veeam, claves de cifrado) por separado de la infraestructura

## Formato de salida

```
## Ransomware Backup Strategy Assessment

**Organization**: [Name]
**Assessment Date**: [Date]
**Assessor**: [Name]

### Current State
- Backup Solution: [Product/Version]
- Copies: [Number and locations]
- Immutable Copy: [Yes/No - Details]
- Air-Gapped Copy: [Yes/No - Details]
- Credential Isolation: [Yes/No - Details]
- Last Restore Test: [Date - Result]

### Gap Analysis
| Control | Current | Target | Gap | Priority |
|---------|---------|--------|-----|----------|
| Immutable backup | None | S3 Object Lock + Linux Hardened Repo | Missing | Critical |
| Credential isolation | Domain-joined | Standalone local accounts + MFA | Partial | Critical |
| Restore testing | Ad-hoc manual | Automated weekly SureBackup | Missing | High |

### Recommendations
1. [Priority] [Recommendation] - [Estimated effort]
2. ...

### Recovery Tier Summary
| Tier | Systems | RPO | RTO | Backup Schedule | Restore Test Frequency |
|------|---------|-----|-----|-----------------|----------------------|
| 1 | 50 | 1hr | 4hr | Hourly inc/Daily full | Weekly |
| 2 | 200 | 4hr | 12hr | 4hr inc/Daily full | Monthly |
| 3 | 250 | 24hr | 48hr | Daily inc/Weekly full | Quarterly |
```