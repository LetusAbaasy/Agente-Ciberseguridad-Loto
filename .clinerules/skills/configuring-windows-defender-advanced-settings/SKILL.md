---
name: configurando-defensa-windows-avanzadas
description: 'Configura las configuraciones avanzadas de Microsoft Defender para Endpoint (MDE), incluyendo reglas de reducción de superficie de ataque, acceso controlado a carpetas, protección de red y protección contra explotación. Utiliza cuando se requiere endurecer endpoints de Windows más allá de los ajustes predeterminados de Defender, desplegar una protección en punto final empresarial o cumplir requisitos de conformidad para defensa avanzada contra malware. Activa para solicitudes que involucran configuración de Windows Defender, reglas ASR, afinamiento de MDE, o seguridad de puntos finales de Microsoft.

  '
domain: ciberseguridad
subdomain: seguridad-punto-final
tags:
- punto-final
- seguridad-windows
- Microsoft-Defender
- ASR
- protección-contra-explotación
- MDE
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1685
- T1204.002
- T1059.001
- T1055
- T1547.001
---
# Configuración de Ajustes Avanzados de Windows Defender

## Cuándo Usar

Usa esta habilidad cuando:
- Configures Microsoft Defender para Endpoint (MDE) más allá de los ajustes predeterminados para protección mejorada
- Implementas reglas de reducción de superficie de ataque (ASR) para bloquear técnicas comunes de ataque
- Activa acceso controlado a carpetas para protección contra ransomware
- Configuras características de protección de red y protección contra explotación
- Desplegas configuraciones de Defender mediante Intune, SCCM o Group Policy a escala empresarial

**No uses** esta habilidad para despliegue de EDR de terceros (CrowdStrike, SentinelOne) ni para Microsoft Defender for Cloud (protección de cargas de trabajo en Azure).

## Requisitos previos

- Windows 10/11 Enterprise con Microsoft Defender Antivirus habilitado
- Licencia Microsoft 365 E5 o Plan 2 de Microsoft Defender para Endpoint (para características completas de MDE)
- Microsoft Intune o SCCM para despliegue de políticas empresariales
- Acceso al portal de Microsoft 365 Defender (security.microsoft.com)
- Puntos finales que no ejecuten antivirus de terceros en modo activo (Defender entra en modo pasivo)

## Flujo de trabajo

### Paso 1: Configurar Reglas de Reducción de Superficie de Ataque (ASR)

Las reglas ASR bloquean comportamientos específicos comúnmente utilizados por malware y atacantes:

```powershell
# Enable ASR rules via PowerShell (or deploy via Intune/GPO)
# Mode: 0=Disabled, 1=Block, 2=Audit, 6=Warn

# Block executable content from email client and webmail
Set-MpPreference -AttackSurfaceReductionRules_Ids BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 `
  -AttackSurfaceReductionRules_Actions 1

# Block all Office applications from creating child processes
Set-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A `
  -AttackSurfaceReductionRules_Actions 1

# Block Office applications from creating executable content
Set-MpPreference -AttackSurfaceReductionRules_Ids 3B576869-A4EC-4529-8536-B80A7769E899 `
  -AttackSurfaceReductionRules_Actions 1

# Block Office applications from injecting code into other processes
Set-MpPreference -AttackSurfaceReductionRules_Ids 75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84 `
  -AttackSurfaceReductionRules_Actions 1

# Block JavaScript or VBScript from launching downloaded executable content
Set-MpPreference -AttackSurfaceReductionRules_Ids D3E037E1-3EB8-44C8-A917-57927947596D `
  -AttackSurfaceReductionRules_Actions 1

# Block execution of potentially obfuscated scripts
Set-MpPreference -AttackSurfaceReductionRules_Ids 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC `
  -AttackSurfaceReductionRules_Actions 1

# Block Win32 API calls from Office macros
Set-MpPreference -AttackSurfaceReductionRules_Ids 92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B `
  -AttackSurfaceReductionRules_Actions 1

# Block credential stealing from Windows LSASS
Set-MpPreference -AttackSurfaceReductionRules_Ids 9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2 `
  -AttackSurfaceReductionRules_Actions 1

# Block process creations from PSExec and WMI commands
Set-MpPreference -AttackSurfaceReductionRules_Ids D1E49AAC-8F56-4280-B9BA-993A6D77406C `
  -AttackSurfaceReductionRules_Actions 1

# Block untrusted and unsigned processes from USB
Set-MpPreference -AttackSurfaceReductionRules_Ids B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4 `
  -AttackSurfaceReductionRules_Actions 1

# Block persistence through WMI event subscription
Set-MpPreference -AttackSurfaceReductionRules_Ids E6DB77E5-3DF2-4CF1-B95A-636979351E5B `
  -AttackSurfaceReductionRules_Actions 1

# Block abuse of exploited vulnerable signed drivers
Set-MpPreference -AttackSurfaceReductionRules_Ids 56A863A9-875E-4185-98A7-B882C64B5CE5 `
  -AttackSurfaceReductionRules_Actions 1
```

### Paso 2: Configurar Acceso Controlado a Carpetas (Protección contra Ransomware)

```powershell
# Enable Controlled Folder Access
Set-MpPreference -EnableControlledFolderAccess Enabled

# Default protected folders: Documents, Pictures, Videos, Music, Desktop, Favorites
# Add custom protected folders
Add-MpPreference -ControlledFolderAccessProtectedFolders "C:\CriticalData"
Add-MpPreference -ControlledFolderAccessProtectedFolders "D:\SharedDrives"

# Allow specific applications to access protected folders
Add-MpPreference -ControlledFolderAccessAllowedApplications "C:\Program Files\CustomApp\app.exe"
Add-MpPreference -ControlledFolderAccessAllowedApplications "C:\Program Files\Backup\backup.exe"

# Set to Audit mode first to identify legitimate applications that need access
Set-MpPreference -EnableControlledFolderAccess AuditMode
# Event ID 1124 in Microsoft-Windows-Windows Defender/Operational log
```

### Paso 3: Configurar Protección de Red

```powershell
# Enable Network Protection (blocks connections to malicious domains/IPs)
Set-MpPreference -EnableNetworkProtection Enabled

# Network Protection leverages Microsoft SmartScreen intelligence
# Blocks: phishing sites, exploit hosting domains, C2 domains, malware download URLs

# Set to Audit mode first:
Set-MpPreference -EnableNetworkProtection AuditMode
# Event Log: Microsoft-Windows-Windows Defender/Operational, Event ID 1125

# Configure Web Content Filtering (requires MDE P2 license)
# Managed via Microsoft 365 Defender portal:
# Settings → Endpoints → Web content filtering → Add policy
# Categories to block: Malware, Phishing, Adult content, High bandwidth
```

### Paso 4: Configurar Protección contra Explotación

```powershell
# Export current exploit protection settings
Get-ProcessMitigation -RegistryConfigFilePath "C:\Defender\current_mitigations.xml"

# Configure system-level mitigations
Set-ProcessMitigation -System -Enable DEP, SEHOP, ForceRelocateImages, BottomUp

# Configure per-application mitigations
# Example: Harden Microsoft Office against exploitation
Set-ProcessMitigation -Name "WINWORD.EXE" `
  -Enable DEP, SEHOP, ForceRelocateImages, CFG, StrictHandle

Set-ProcessMitigation -Name "EXCEL.EXE" `
  -Enable DEP, SEHOP, ForceRelocateImages, CFG, StrictHandle

Set-ProcessMitigation -Name "POWERPNT.EXE" `
  -Enable DEP, SEHOP, ForceRelocateImages, CFG, StrictHandle

# Import exploit protection configuration from XML template
Set-ProcessMitigation -PolicyFilePath "C:\Defender\exploit_protection_template.xml"
```

### Paso 5: Configurar Protección Transmitida por la Nube

```powershell
# Enable cloud-delivered protection (real-time threat intelligence)
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent SendAllSamples

# Enable Block at First Sight (BAFS)
# Requires: Cloud protection enabled + sample submission enabled
Set-MpPreference -DisableBlockAtFirstSeen $false

# Set cloud block timeout to maximum (60 seconds)
Set-MpPreference -CloudBlockLevel High
Set-MpPreference -CloudExtendedTimeout 50

# Enable potentially unwanted application (PUA) protection
Set-MpPreference -PUAProtection Enabled
```

### Paso 6: Configurar Ajustes de Escaneo y Actualización

```powershell
# Configure real-time protection
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -DisableScriptScanning $false

# Configure scheduled scan
Set-MpPreference -ScanScheduleQuickScanTime 12:00:00
Set-MpPreference -ScanParameters QuickScan
Set-MpPreference -ScanScheduleDay 0  # Every day
Set-MpPreference -RemediationScheduleDay 0

# Configure signature updates
Set-MpPreference -SignatureUpdateInterval 1  # Check every hour
Set-MpPreference -SignatureFallbackOrder "MicrosoftUpdateServer|MMPC"

# Enable tamper protection (prevents unauthorized changes to Defender settings)
# Managed via Microsoft 365 Defender portal:
# Settings → Endpoints → Advanced features → Tamper Protection: On
```

### Paso 7: Desplegar mediante Intune (Empresarial)

```
Intune Deployment Path:
1. Endpoint Security → Attack Surface Reduction → Create Profile
   - Platform: Windows 10 and later
   - Profile: Attack surface reduction rules
   - Configure each ASR rule to Block or Audit

2. Endpoint Security → Antivirus → Create Profile
   - Microsoft Defender Antivirus
   - Configure: Cloud protection, PUA, real-time protection

3. Endpoint Security → Antivirus → Create Profile
   - Microsoft Defender Antivirus Exclusions
   - Add path/process/extension exclusions for LOB apps

4. Devices → Configuration profiles → Create profile
   - Endpoint protection → Microsoft Defender Exploit Guard
   - Configure: Controlled Folder Access, Network Protection
```

### Paso 8: Monitorear en el Portal de Microsoft 365 Defender

```
Dashboard monitoring:
1. security.microsoft.com → Reports → Endpoints
   - Device health: Protection status across fleet
   - ASR rule detections: Which rules are triggering
   - Vulnerable devices: Missing security updates

2. Threat analytics:
   - Active threat campaigns and Defender coverage
   - Recommended security actions

3. Advanced hunting (KQL):
   DeviceEvents
   | where ActionType startswith "Asr"
   | summarize Count=count() by ActionType, FileName
   | sort by Count desc

   DeviceEvents
   | where ActionType == "ControlledFolderAccessViolationBlocked"
   | project Timestamp, DeviceName, FileName, FolderPath
```

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **Reglas ASR** | Reglas de reducción de superficie de ataque que bloquean comportamientos de alto riesgo específicos en el nivel del punto final |
| **Acceso Controlado a Carpetas** | Característica de protección contra ransomware que impide que aplicaciones no autorizadas modifiquen archivos en carpetas protegidas |
| **Protección de Red** | Bloquea conexiones salientes hacia dominios de baja reputación o conocidos como maliciosos usando inteligencia de SmartScreen |
| **Protección contra Explotación** | Mitigaciones de memoria del sistema y por aplicación (DEP, ASLR, CFG) para prevenir explotaciones |
| **BAFS (Bloqueo al Primer Contacto)** | Protección basada en la nube que retiene archivos sospechosos para análisis en la nube antes de permitir su ejecución |
| **Protección contra Modificaciones** | Impide cambios no autorizados a las configuraciones de seguridad de Defender, incluso por administradores locales |

## Herramientas y Sistemas

- **Portal de Microsoft 365 Defender**: security.microsoft.com para gestión centralizada y reportes
- **Microsoft Intune**: Gestión en la nube de puntos finales para despliegue de políticas de Defender
- **PowerShell (Set-MpPreference)**: Configuración local de ajustes de Defender
- **WDAC (Control de Aplicaciones por Windows Defender)**: Tecnología complementaria de control de aplicaciones
- **API de Microsoft Defender para Endpoint**: API REST para automatización e integraciones personalizadas

## Errores Comunes

- **Habilitar todas las reglas ASR en modo Bloqueo inmediatamente**: Algunas reglas ASR causan falsos positivos con software legítimo (macros de Office, scripts de administrador). Siempre despliega en modo Auditoría primero y monitorea durante 2-4 semanas.
- **No configurar exclusiones para Acceso Controlado a Carpetas**: Software de respaldo, aplicaciones de bases de datos y herramientas de desarrollo pueden ser bloqueados al escribir en carpetas protegidas. Agrega exclusiones proactivamente.
- **Ignorar protección contra modificaciones**: Sin protección contra modificaciones, malware o usuarios internos pueden deshabilitar Defender mediante PowerShell o ediciones del registro. Activa la protección contra modificaciones a través del portal de M365 Defender.
- **Ejecutar Defender junto con antivirus de terceros**: Cuando hay un antivirus de terceros activo, Defender entra en modo pasivo. Asegúrate de usar la solución AV deseada y configura Defender adecuadamente (modo EDR solo si mantienes un antivirus de terceros).
- **Olvidar requisitos de conectividad a la nube**: La protección transmitida por la nube y BAFS requieren que los puntos finales puedan acceder a servicios en la nube de Microsoft. Verifica las reglas de proxy/firewall para permitir el tráfico de Defender hacia la nube.