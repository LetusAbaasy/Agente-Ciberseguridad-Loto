---
name: recuperacion-tras-ataque-ransomware
description: 'Ejecuta una recuperación estructurada ante incidentes de ransomware
  siguiendo marcos NIST/CISA: aislamiento del entorno, preservación de evidencia forense,
  reconstrucción limpia de infraestructura, restauración priorizada desde copias de
  seguridad verificadas, restablecimiento de credenciales y recuperación de Active
  Directory/bases de datos en orden de dependencia. Úsese al recuperarse de un ataque de
  ransomware, realizar restauración posterior al cifrado o ejecutar recuperación ante
  desastres tras cifrado por ransomware.

  '
domain: cybersecurity
subdomain: ransomware-defense
tags:
- ransomware
- recuperacion
- respuesta-incidentes
- copias-seguridad
- defensa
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
  - defense-impairment
  techniques:
  - id: T1531
    name: Account Access Removal
    tactic: positioning
    source: attack
  - id: F1005
    name: Account Manipulation
    tactic: defense-impairment
    source: f3
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: T1219
    name: Remote Access Tools
    tactic: positioning
    source: attack
---
# Recuperación tras ataque de ransomware

## Cuándo usar

- Después de que el ransomware haya cifrado sistemas de producción y se haya decidido recuperar desde copias de seguridad
- Al construir o validar un *runbook* de recuperación ante ransomware antes de un incidente real
- Tras recibir una clave de descifrado (por rescate pagado o proporcionada por las fuerzas del orden) y necesitar descifrar de manera segura
- Cuando se requiera recuperación parcial junto con el descifrado de los sistemas restantes
- Al realizar un simulacro de recuperación para validar los compromisos de RTO

**No usar** antes de completar la contención y el alcance forense. La recuperación prematura sin comprender el acceso y los mecanismos de persistencia del atacante conlleva riesgo de reinfección.

## Prerrequisitos

- Incidente declarado y fase de contención completada (todo acceso del atacante cortado)
- Evidencia forense preservada (imágenes de disco, volcados de memoria, capturas de red)
- Integridad de copias de seguridad verificada (copias inmutables/aisladas confirmadas como limpias)
- Medios de compilación limpios disponibles (medios de instalación de SO, imágenes doradas)
- Entorno de recuperación preparado (segmento de red limpio aislado de la infraestructura comprometida)
- Lista de prioridades de recuperación documentada (sistemas de Nivel 1/2/3 en orden de dependencia)

## Flujo de trabajo

### Paso 1: Establecer un entorno de recuperación limpio

Construya una infraestructura de recuperación aislada de la red comprometida:

```bash
# Create isolated recovery VLAN
# No connectivity to compromised network segments
# Dedicated internet access for patch downloads only (via proxy)

# Recovery network architecture:
# VLAN 999 (Recovery) - 10.99.0.0/24
#   - Recovery workstations (10.99.0.10-20)
#   - Recovered DCs (10.99.0.50-55)
#   - Recovered servers (10.99.0.100+)
#   - Proxy for internet (10.99.0.1) - patches and updates only

# Firewall rules: DENY all from recovery VLAN to production VLANs
# Allow: Recovery VLAN -> Internet (HTTPS only, via proxy)
# Allow: Recovery VLAN -> Backup infrastructure (restore traffic only)
```

### Paso 2: Recuperar primero la infraestructura de identidad

Active Directory debe recuperarse antes que cualquier sistema unido al dominio:

```powershell
# AD Recovery Procedure
# Step 2a: Restore AD from known-good backup
# Use DSRM (Directory Services Restore Mode) boot

# 1. Build clean Windows Server from ISO
# 2. Promote as DC using AD restore
# 3. Restore System State from immutable backup

# Verify AD backup is pre-compromise
# Check backup timestamp against earliest known compromise date
wbadmin get versions -backuptarget:E: -machine:DC01

# Restore system state in DSRM
wbadmin start systemstaterecovery -version:02/15/2026-04:00 -backuptarget:E: -machine:DC01 -quiet

# After restore, reset critical accounts
# Reset krbtgt password TWICE (invalidates all Kerberos tickets)
# This prevents Golden Ticket persistence
Import-Module ActiveDirectory
Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString "NewKrbtgt2026!Complex#1" -AsPlainText -Force)
# Wait for replication (minimum 12 hours), then reset again
Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString "NewKrbtgt2026!Complex#2" -AsPlainText -Force)

# Reset all privileged account passwords
$privilegedGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators")
foreach ($group in $privilegedGroups) {
    Get-ADGroupMember -Identity $group -Recursive | ForEach-Object {
        Set-ADAccountPassword -Identity $_.SamAccountName -Reset `
            -NewPassword (ConvertTo-SecureString (New-Guid).Guid -AsPlainText -Force)
        Set-ADUser -Identity $_.SamAccountName -ChangePasswordAtLogon $true
    }
}

# Validate AD health
dcdiag /v /c /d /e /s:DC01
repadmin /showrepl
```

### Paso 3: Validar la integridad de las copias de seguridad antes de la restauración

```bash
# Scan backup files for ransomware artifacts before restoring
# Use offline antivirus scanning on backup mount

# Mount backup as read-only
mount -o ro,noexec /dev/backup_lv /mnt/backup_verify

# Scan with ClamAV
clamscan -r --infected --log=/var/log/backup_scan.log /mnt/backup_verify

# Check for known ransomware indicators
find /mnt/backup_verify -name "*.encrypted" -o -name "*.locked" \
    -o -name "*.lockbit" -o -name "DECRYPT_*" -o -name "readme.txt" \
    -o -name "RECOVER-*" -o -name "HOW_TO_*" | tee /var/log/ransomware_check.log

# Verify database consistency (SQL Server example)
# Restore database to temporary instance for validation
RESTORE VERIFYONLY FROM DISK = '/mnt/backup_verify/databases/erp_db.bak'
    WITH CHECKSUM
```

### Paso 4: Restaurar sistemas en orden de prioridad

Siga una secuencia de recuperación basada en dependencias:

```
Recovery Order:
Phase 1 (Hours 0-4): Identity & Infrastructure
  1. Domain Controllers (AD, DNS, DHCP)
  2. Certificate Authority (if applicable)
  3. Core network services (DHCP, NTP)

Phase 2 (Hours 4-12): Critical Business Systems
  4. Database servers (SQL, Oracle, PostgreSQL)
  5. Core business applications (ERP, CRM)
  6. Email (Exchange, M365 hybrid)

Phase 3 (Hours 12-24): Important Systems
  7. File servers
  8. Web applications
  9. Monitoring and security tools (SIEM, EDR)

Phase 4 (Hours 24-48): Remaining Systems
  10. Development environments
  11. Archive systems
  12. Non-critical applications
```

```powershell
# Veeam Instant Recovery - fastest restore for VMware/Hyper-V
# Boots VM directly from backup file, then migrates to production storage

# Instant recovery for Tier 1 system
Start-VBRInstantRecovery -RestorePoint (Get-VBRRestorePoint -Name "DC01" |
    Sort-Object CreationTime -Descending | Select-Object -First 1) `
    -VMName "DC01-Recovered" `
    -Server (Get-VBRServer -Name "esxi01.recovery.local") `
    -Datastore "recovery-datastore"

# After validation, migrate to production storage
Start-VBRQuickMigration -VM "DC01-Recovered" `
    -Server (Get-VBRServer -Name "esxi01.prod.local") `
    -Datastore "production-datastore"
```

### Paso 5: Validar y endurecer los sistemas recuperados

Antes de conectar los sistemas recuperados a producción:

```powershell
# Check for persistence mechanisms
# Scheduled Tasks
Get-ScheduledTask | Where-Object {$_.State -ne "Disabled"} |
    Select-Object TaskName, TaskPath, State, Author |
    Export-Csv C:\recovery\scheduled_tasks.csv

# Services
Get-Service | Where-Object {$_.StartType -eq "Automatic"} |
    Select-Object Name, DisplayName, StartType, Status |
    Export-Csv C:\recovery\auto_services.csv

# Startup items
Get-CimInstance Win32_StartupCommand |
    Select-Object Name, Command, Location, User |
    Export-Csv C:\recovery\startup_items.csv

# WMI event subscriptions (common persistence)
Get-WmiObject -Namespace root\subscription -Class __EventFilter
Get-WmiObject -Namespace root\subscription -Class __EventConsumer

# Registry run keys
Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

# Verify no unauthorized admin accounts
Get-LocalGroupMember -Group "Administrators"
Get-ADGroupMember -Identity "Domain Admins"

# Apply latest patches before connecting to production
Install-WindowsUpdate -AcceptAll -AutoReboot
```

### Paso 6: Reconexión de red por fases

```
Phase 1: Reconnect identity infrastructure
  - DCs online in production VLAN
  - Validate replication and authentication
  - Monitor for suspicious authentication patterns

Phase 2: Reconnect Tier 1 systems
  - One system at a time
  - Monitor EDR for 1 hour before proceeding to next
  - Validate application functionality

Phase 3: Reconnect remaining systems
  - Groups of 5-10 systems
  - Continue monitoring for re-infection indicators

Throughout: SOC monitoring on high alert
  - EDR in aggressive blocking mode
  - All previous IOCs loaded in detection rules
  - Canary files deployed on recovered systems
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **DSRM** | Directory Services Restore Mode: modo especial de arranque para controladores de dominio que permite la restauración de la base de datos de AD |
| **Restablecimiento de krbtgt** | Restablecer dos veces la contraseña de la cuenta `krbtgt` invalida todos los tickets Kerberos, neutralizando la persistencia mediante Golden Ticket |
| **Recuperación instantánea** | Tecnología de respaldo que arranca una máquina virtual directamente desde el almacenamiento de copias para disponibilidad inmediata mientras migra los datos en segundo plano |
| **Preservación de evidencia** | Conservación de imágenes forenses y registros antes de iniciar la recuperación, requerida para fuerzas del orden y reclamaciones de seguros |
| **Compilación limpia (Clean Build)** | Reconstrucción de sistemas desde medios de instalación confiables en lugar de intentar limpiar sistemas infectados |
| **Cadena de dependencias** | Orden en el que deben recuperarse los sistemas según sus dependencias de servicio (p. ej., AD antes que miembros del dominio) |

## Herramientas y sistemas

- **Veeam Instant Recovery**: Arranca máquinas virtuales directamente desde la copia de seguridad con un RTO cercano a cero y luego las migra en vivo a producción
- **Microsoft DSRM**: Modo de recuperación específico de AD para restaurar controladores de dominio desde copias de seguridad
- **Módulo PowerShell DSInternals**: Valida la integridad de la base de datos de AD e identifica credenciales comprometidas tras la recuperación
- **Rubrik Instant Recovery**: Monta una copia de seguridad como máquina virtual activa en segundos para validar la recuperación rápidamente
- **ClamAV**: Antivirus de código abierto para escanear archivos de copia de seguridad antes de la restauración

## Escenarios comunes

### Escenario: Recuperación total de empresa manufacturera tras ataque LockBit

**Contexto**: Un fabricante con 300 servidores tiene el 80 % de su infraestructura cifrada por LockBit. Las copias de seguridad inmutables de hace 48 horas están verificadas como limpias. Las líneas de producción están detenidas, con un costo de \$500.000/día.

**Enfoque**:
1. Establecer VLAN de recuperación (10.99.0.0/24) aislada de la red comprometida
2. Restaurar 2 controladores de dominio desde la copia inmutable usando Veeam Instant Recovery (2 horas)
3. Restablecer la contraseña de `krbtgt` dos veces con un intervalo de 12 horas y restablecer todas las contraseñas de administrador
4. Validar AD con `dcdiag` y escanear indicadores de Golden Ticket con DSInternals
5. Restaurar la base de datos ERP (SAP) y verificar la consistencia de los datos (4 horas)
6. Restaurar MES (Manufacturing Execution System) e historiadores SCADA (3 horas)
7. Poner en línea los controladores de línea de producción primero en la red OT aislada
8. Reconexión por fases durante 48 horas con monitoreo continuo de EDR
9. Recuperación total: 72 horas (dentro del compromiso de RTO de 96 horas)

**Errores frecuentes**:
- Apresurarse a reconectar sistemas sin validar la ausencia de mecanismos de persistencia, causando reinfección
- Restaurar desde la copia de seguridad más reciente sin verificar que sea anterior al compromiso (el atacante pudo haber envenenado copias recientes)
- No restablecer la contraseña de `krbtgt` dos veces, permitiendo que los atacantes mantengan acceso mediante Golden Ticket
- Restaurar sistemas en el orden incorrecto (servidores de aplicaciones antes que sus dependencias de base de datos)

## Formato de salida

```
## Ransomware Recovery Status Report

**Incident ID**: [ID]
**Recovery Start**: [Timestamp]
**Current Phase**: [1-4]
**Estimated Completion**: [Timestamp]

### Recovery Progress
| Phase | Systems | Status | Started | Completed | RTO Target |
|-------|---------|--------|---------|-----------|------------|
| 1 - Identity | DC01, DC02, DNS | Complete | HH:MM | HH:MM | 4 hours |
| 2 - Critical | ERP, DB01, DB02 | In Progress | HH:MM | -- | 12 hours |
| 3 - Important | FS01, Email, Web | Pending | -- | -- | 24 hours |
| 4 - Remaining | Dev, Archive | Pending | -- | -- | 48 hours |

### Validation Checklist
- [ ] AD integrity verified (dcdiag, repadmin)
- [ ] krbtgt password reset (2x with interval)
- [ ] All admin passwords reset
- [ ] Persistence mechanisms scanned
- [ ] EDR deployed and active on recovered systems
- [ ] IOCs loaded in detection rules
- [ ] Canary files deployed
```