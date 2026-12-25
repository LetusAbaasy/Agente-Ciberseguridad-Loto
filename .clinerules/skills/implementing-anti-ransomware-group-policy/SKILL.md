---
name: implementing-anti-ransomware-group-policy
description: 'Configura objetos de directiva de grupo (GPO) de Windows para bloquear la ejecución
  y propagación lateral de ransomware, abarcando reglas de AppLocker, Software Restriction Policies,
  Controlled Folder Access, reglas de reducción de superficie de ataque (ASR) y ajustes de protección
  de red. Úsalo al endurecer endpoints Windows contra ransomware mediante GPO, configurar AppLocker
  o Controlled Folder Access, o crear políticas de protección de endpoints mediante Group Policy.'
domain: cybersecurity
subdomain: ransomware-defense
tags:
- ransomware
- group-policy
- windows
- AppLocker
- hardening
- prevention
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1486
- T1490
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - monetization
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1219
    name: Remote Access Tools
    tactic: positioning
    source: attack
  - id: T1531
    name: Account Access Removal
    tactic: positioning
    source: attack
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
---

# Implementación de Directiva de Grupo Anti-Ransomware

## Cuándo Usar

- Endurecimiento de un entorno Windows Active Directory contra la ejecución y propagación de ransomware
- Implementación de defensa en profundidad bloqueando rutas de ejecución de ransomware mediante Group Policy
- Configuración de reglas AppLocker o WDAC para impedir que ejecutables no autorizados se ejecuten en directorios con permisos de escritura para el usuario
- Habilitación de Controlled Folder Access para proteger directorios críticos frente a modificaciones no autorizadas de archivos
- Restricción de vectores de movimiento lateral (RDP, SMB, WMI) que el ransomware utiliza para propagarse por el dominio

**No usar** como defensa independiente contra ransomware. La configuración de GPO complementa, pero no reemplaza, la detección en endpoints, las copias de seguridad, la segmentación de red y la capacitación de concientización.

## Prerrequisitos

- Entorno Active Directory con Windows Server 2016+ y Group Policy Management Console (GPMC)
- Privilegios de Domain Admin o Group Policy Creator Owners
- Windows 10/11 Enterprise o Education (necesario para AppLocker y WDAC)
- Microsoft Defender Antivirus habilitado (necesario para Controlled Folder Access y reglas ASR)
- Python 3.8+ para script de auditoría que valide el cumplimiento de GPO
- OU de prueba para validar la configuración de GPO antes del despliegue en todo el dominio

## Flujo de Trabajo

### Paso 1: Bloquear Rutas de Ejecución de Ransomware con AppLocker

Configura AppLocker para impedir que los ejecutables se inicien en ubicaciones habituales de preparación de ransomware:

```
AppLocker GPO Path:
  Computer Configuration → Policies → Windows Settings →
  Security Settings → Application Control Policies → AppLocker

Key Rules:
━━━━━━━━━
1. DENY executable rules for user-writable paths:
   - %USERPROFILE%\AppData\Local\Temp\*     (email attachment extraction)
   - %USERPROFILE%\AppData\Roaming\*         (CryptoLocker staging)
   - %USERPROFILE%\Downloads\*               (web downloads)
   - %TEMP%\*                                (temporary extraction)
   - %USERPROFILE%\Desktop\*                 (social engineering drops)

2. ALLOW default rules:
   - C:\Windows\* (signed by Microsoft)
   - C:\Program Files\* and C:\Program Files (x86)\*
   - Administrator group: all paths

3. Enable Application Identity service:
   Computer Configuration → Policies → Windows Settings →
   Security Settings → System Services →
   Application Identity → Automatic
```

### Paso 2: Habilitar Controlled Folder Access

Protege directorios críticos frente a modificaciones no autorizadas:

```
Controlled Folder Access GPO Path:
  Computer Configuration → Administrative Templates →
  Windows Components → Microsoft Defender Antivirus →
  Microsoft Defender Exploit Guard → Controlled Folder Access

Settings:
━━━━━━━━━
1. Configure Controlled folder access: Enabled → Block mode
2. Configure protected folders: Add custom paths
   - \\fileserver\shares\finance
   - \\fileserver\shares\hr
   - C:\Users\*\Documents
   - C:\Users\*\Desktop

3. Configure allowed applications: Whitelist trusted apps
   - C:\Program Files\Microsoft Office\*
   - C:\Program Files\Adobe\*
   - Line-of-business applications

Default protected folders (automatic):
  Documents, Pictures, Videos, Music, Desktop, Favorites
```

### Paso 3: Configurar Reglas de Reducción de Superficie de Ataque (ASR)

Habilita las reglas ASR dirigidas a los mecanismos de entrega de ransomware:

```
ASR Rules GPO Path:
  Computer Configuration → Administrative Templates →
  Windows Components → Microsoft Defender Antivirus →
  Microsoft Defender Exploit Guard → Attack Surface Reduction

Critical ASR Rules for Ransomware Prevention:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
GUID                                    Rule
BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550   Block executable content from email
D4F940AB-401B-4EFC-AADC-AD5F3C50688A   Block Office apps from creating child processes
3B576869-A4EC-4529-8536-B80A7769E899   Block Office apps from creating executable content
75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84   Block Office apps from injecting into processes
D3E037E1-3EB8-44C8-A917-57927947596D   Block JavaScript/VBScript from launching downloads
5BEB7EFE-FD9A-4556-801D-275E5FFC04CC   Block execution of obfuscated scripts
92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B   Block Win32 API calls from Office macros
01443614-CD74-433A-B99E-2ECDC07BFC25   Block executable files unless they meet prevalence criteria

Set each rule to: Block (1) or Audit (2) for initial testing
```

### Paso 4: Restringir Vectores de Movimiento Lateral

Restringe SMB, RDP y WMI para limitar la propagación del ransomware:

```
Network Restrictions:
━━━━━━━━━━━━━━━━━━━━
1. Disable SMBv1:
   Computer Configuration → Administrative Templates →
   Network → Lanman Workstation → Enable insecure guest logons: Disabled

   Computer Configuration → Administrative Templates →
   MS Security Guide → Configure SMBv1 server: Disabled

2. Restrict Remote Desktop:
   Computer Configuration → Administrative Templates →
   Windows Components → Remote Desktop Services →
   Remote Desktop Session Host → Connections →
   Allow users to connect remotely: Disabled (or restricted to specific groups)

3. Disable remote WMI:
   Windows Firewall → Inbound Rules →
   Block Windows Management Instrumentation (WMI) inbound

4. Disable AutoPlay/AutoRun:
   Computer Configuration → Administrative Templates →
   Windows Components → AutoPlay Policies →
   Turn off AutoPlay: Enabled (All drives)

5. Disable PowerShell remoting for non-admin users:
   Computer Configuration → Administrative Templates →
   Windows Components → Windows PowerShell →
   Turn on Script Execution: Allow only signed scripts
```

### Paso 5: Auditar y Validar el Cumplimiento de GPO

Verifica que la configuración de GPO se aplique correctamente en todo el dominio:

```powershell
# Check GPO application on endpoint
gpresult /r /scope:computer

# Verify AppLocker rules
Get-AppLockerPolicy -Effective | Select-Object -ExpandProperty RuleCollections

# Check Controlled Folder Access status
Get-MpPreference | Select-Object EnableControlledFolderAccess

# List protected folders
Get-MpPreference | Select-Object -ExpandProperty ControlledFolderAccessProtectedFolders

# Check ASR rules
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids
Get-MpPreference | Select-Object -ExpandProperty AttackSurfaceReductionRules_Actions
```

## Verificación

- Ejecuta `gpresult /r` en los endpoints de prueba para confirmar la aplicación de GPO
- Intenta ejecutar un archivo desde `%AppData%\Temp` para verificar que AppLocker lo bloquee
- Modifica un archivo en una carpeta protegida desde una aplicación no incluida en la lista para confirmar que CFA lo bloquee
- Prueba las reglas ASR abriendo un documento con macros habilitadas y verificando el bloqueo de procesos hijos
- Valida que las aplicaciones legítimas en la lista de permitidos sigan funcionando correctamente
- Revisa el Registro de Eventos de Windows en busca de eventos de AppLocker (Event IDs 8003, 8004) y eventos de CFA (1123, 1124)

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **AppLocker** | Función de control de aplicaciones de Windows que restringe qué ejecutables, scripts y DLL pueden ejecutar los usuarios según reglas de editor, ruta o hash |
| **Controlled Folder Access** | Función de Microsoft Defender que impide que aplicaciones no confiables modifiquen archivos en directorios protegidos |
| **Attack Surface Reduction (ASR)** | Conjunto de reglas en Microsoft Defender Exploit Guard que bloquean comportamientos específicos de ataque como procesos hijos de macros de Office |
| **Software Restriction Policies (SRP)** | Función heredada de Windows (obsoleta en Win 11) para restringir ejecutables; reemplazada por AppLocker y WDAC |
| **WDAC** | Windows Defender Application Control; el sucesor de AppLocker con aplicación más estricta mediante políticas de integridad de código |

## Herramientas y Sistemas

- **Group Policy Management Console (GPMC)**: Herramienta principal para crear y gestionar GPOs en Active Directory
- **AppLocker**: Motor integrado de listas blancas y negras de aplicaciones de Windows
- **Microsoft Defender Exploit Guard**: Suite que incluye CFA, reglas ASR y Network Protection
- **GPResult**: Herramienta de línea de comandos para verificar el estado de aplicación de GPO en endpoints
- **PowerShell Get-MpPreference**: Cmdlet para consultar la configuración de Microsoft Defender incluidos el estado de ASR y CFA
