---
name: implementing-application-whitelisting-with-applocker
description: 'Implementa listas blancas de aplicaciones utilizando Windows AppLocker para restringir
  la ejecución de software no autorizado en endpoints, reduciendo la superficie de ataque por malware,
  herramientas no autorizadas y shadow IT. Úsalo al aplicar políticas de control de aplicaciones,
  cumplir requisitos normativos de restricción de software o impedir la ejecución de binarios sin
  firma o no confiables. Se activa ante solicitudes relacionadas con AppLocker, listas blancas de
  aplicaciones, restricción de software o control de ejecutables.

  '
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- AppLocker
- application-whitelisting
- windows-security
- software-restriction
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1055
- T1547
- T1059
- T1036
- T1027
---
# Implementación de Listas Blancas de Aplicaciones con AppLocker

## Cuándo Usar

Usa esta habilidad cuando:
- Implementes control de aplicaciones para impedir la ejecución de software no autorizado en endpoints Windows
- Debas cumplir requisitos normativos (PCI DSS 6.4.3, NIST 800-53 CM-7, ACSC Essential Eight)
- Necesites bloquear vectores de ataque comunes: binarios living-off-the-land (LOLBins), ataques basados en scripts y herramientas de administración no autorizadas
- Restrinjas la instalación de software en entornos de quiosco, POS o alta seguridad

**No usar** esta habilidad para control de aplicaciones en macOS/Linux (usa herramientas nativas del sistema operativo como Gatekeeper o AppArmor) ni para despliegues empresariales de WDAC (Windows Defender Application Control).

## Prerrequisitos

- Windows 10/11 Enterprise o Education, o Windows Server 2016+
- Servicio Application Identity (AppIDSvc) habilitado en los endpoints objetivo
- Active Directory con Group Policy Management Console (GPMC)
- Inventario completo de aplicaciones del software aprobado
- OU de prueba con endpoints representativos para validación de políticas

## Flujo de Trabajo

### Paso 1: Inventariar las Aplicaciones Aprobadas

Antes de crear reglas de AppLocker, cataloga todo el software legítimo:

```powershell
# Generate application inventory on reference endpoint
Get-AppLockerFileInformation -Directory "C:\Program Files" -Recurse `
  -FileType Exe | Export-Csv "C:\AppLocker\app_inventory_progfiles.csv" -NoTypeInformation

Get-AppLockerFileInformation -Directory "C:\Program Files (x86)" -Recurse `
  -FileType Exe | Export-Csv "C:\AppLocker\app_inventory_progfiles86.csv" -NoTypeInformation

# Include Windows system executables
Get-AppLockerFileInformation -Directory "C:\Windows" -Recurse `
  -FileType Exe | Export-Csv "C:\AppLocker\app_inventory_windows.csv" -NoTypeInformation
```

### Paso 2: Crear Política de AppLocker con Reglas Predeterminadas

```powershell
# In Group Policy Editor (gpedit.msc) or GPMC:
# Navigate to: Computer Configuration → Policies → Windows Settings
#   → Security Settings → Application Control Policies → AppLocker

# Enable default rules for each rule collection:
# - Executable Rules: Allow Everyone to run files in Program Files and Windows
# - Windows Installer Rules: Allow Everyone to run digitally signed MSIs
# - Script Rules: Allow Everyone to run scripts in Program Files and Windows
# - Packaged App Rules: Allow Everyone to run signed packaged apps

# PowerShell: Generate default rules
$defaultRules = Get-AppLockerPolicy -Local -Xml
Set-AppLockerPolicy -XmlPolicy $defaultRules -Merge
```

### Paso 3: Crear Reglas Basadas en Editor (Preferidas)

Las reglas por editor son las más fáciles de mantener porque sobreviven a las actualizaciones de aplicaciones:

```xml
<!-- Example AppLocker policy XML for publisher rules -->
<RuleCollection Type="Exe" EnforcementMode="AuditOnly">
  <!-- Default: Allow Windows binaries -->
  <FilePublisherRule Id="a9e18c21-ff54-4677-b3ac-4b9a03261f6c"
    Name="Allow Microsoft signed" Description="Allow all Microsoft-signed executables"
    UserOrGroupSid="S-1-1-0" Action="Allow">
    <Conditions>
      <FilePublisherCondition PublisherName="O=MICROSOFT CORPORATION*"
        ProductName="*" BinaryName="*">
        <BinaryVersionRange LowSection="*" HighSection="*"/>
      </FilePublisherCondition>
    </Conditions>
  </FilePublisherRule>

  <!-- Allow specific third-party vendor -->
  <FilePublisherRule Id="b2e28c32-aa65-5788-c4bd-5c0b14372e7d"
    Name="Allow Adobe Acrobat" Description="Allow Adobe-signed Acrobat executables"
    UserOrGroupSid="S-1-1-0" Action="Allow">
    <Conditions>
      <FilePublisherCondition PublisherName="O=ADOBE INC.*"
        ProductName="ADOBE ACROBAT*" BinaryName="*">
        <BinaryVersionRange LowSection="*" HighSection="*"/>
      </FilePublisherCondition>
    </Conditions>
  </FilePublisherRule>
</RuleCollection>
```

### Paso 4: Bloquear Binarios Frecuentemente Abusados (LOLBins)

```powershell
# Deny rules for commonly abused living-off-the-land binaries
# These are legitimate Windows tools frequently used by attackers

$denyPaths = @(
    "%SYSTEM32%\mshta.exe",
    "%SYSTEM32%\wscript.exe",
    "%SYSTEM32%\cscript.exe",
    "%SYSTEM32%\regsvr32.exe",
    "%SYSTEM32%\certutil.exe",
    "%SYSTEM32%\msbuild.exe",
    "%SYSTEM32%\installutil.exe",
    "%WINDIR%\Microsoft.NET\Framework\*\msbuild.exe",
    "%WINDIR%\Microsoft.NET\Framework64\*\msbuild.exe"
)

# Create deny rules in AppLocker policy for standard users
# Important: Deny rules take precedence over Allow rules
# Apply only to standard users (not admins who may need these tools)
```

### Paso 5: Configurar Reglas de Scripts

```
Script Rules (critical for preventing script-based attacks):

Allow:
  - Scripts in C:\Program Files\* (publisher or path-based)
  - Scripts in C:\Windows\* (default Windows scripts)
  - Approved admin scripts from \\fileserver\scripts\*

Deny (for standard users):
  - PowerShell scripts from user-writable directories
  - VBScript from %TEMP%, %APPDATA%, %USERPROFILE%\Downloads
  - JavaScript (.js) from any user-writable location

DLL Rules (optional, high performance impact):
  - Enable only in high-security environments
  - Allow signed DLLs from Program Files and Windows directories
  - Performance impact: 5-10% CPU increase during DLL loading
```

### Paso 6: Desplegar Primero en Modo Auditoría

```powershell
# CRITICAL: Always deploy AppLocker in Audit mode before Enforce mode
# Audit mode logs what would be blocked without actually blocking

# Set enforcement mode to Audit Only in GPO:
# AppLocker → Executable Rules → Properties → Configured: Audit only
# AppLocker → Script Rules → Properties → Configured: Audit only
# AppLocker → Windows Installer Rules → Properties → Configured: Audit only

# Ensure Application Identity service is running
Set-Service -Name AppIDSvc -StartupType Automatic
Start-Service AppIDSvc

# Link GPO to test OU
New-GPLink -Name "AppLocker-Audit-Policy" `
  -Target "OU=AppLocker-Pilot,DC=corp,DC=example,DC=com"

# Monitor audit logs for 2-4 weeks
# Event Log: Applications and Services Logs → Microsoft → Windows → AppLocker
# Event IDs:
#   8003 = EXE/DLL would be blocked
#   8006 = Script/MSI would be blocked
#   8023 = Packaged app would be blocked
```

### Paso 7: Analizar Registros de Auditoría y Ajustar Reglas

```powershell
# Export AppLocker audit events
Get-WinEvent -LogName "Microsoft-Windows-AppLocker/EXE and DLL" `
  -FilterXPath "*[System[EventID=8003]]" |
  Select-Object TimeCreated,
    @{N='User';E={$_.Properties[0].Value}},
    @{N='FilePath';E={$_.Properties[1].Value}},
    @{N='FileHash';E={$_.Properties[4].Value}} |
  Export-Csv "C:\AppLocker\audit_blocked_exes.csv" -NoTypeInformation

# Review blocked applications
# For each blocked legitimate application:
#   1. Create a publisher rule (if signed) or path rule (if unsigned)
#   2. Add to AppLocker policy
#   3. Re-audit for 1 additional week
```

### Paso 8: Cambiar a Modo de Aplicación (Enforce)

```powershell
# After audit period with no legitimate applications blocked:
# Change enforcement mode from Audit to Enforce

# Update GPO:
# AppLocker → Executable Rules → Properties → Configured: Enforce rules
# AppLocker → Script Rules → Properties → Configured: Enforce rules

# Phased enforcement:
# Week 1: Enforce EXE rules only
# Week 2: Enforce Script rules
# Week 3: Enforce MSI rules
# Week 4: (Optional) Enforce DLL rules

# Maintain monitoring: Event IDs 8004 (blocked EXE), 8007 (blocked script)
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Application Whitelisting** | Modelo de seguridad que permite ejecutar únicamente aplicaciones preaprobadas, denegando todo lo demás por defecto |
| **Publisher Rule** | Regla de AppLocker basada en firma digital; la más resistente a las actualizaciones de aplicaciones |
| **Path Rule** | Regla de AppLocker basada en ruta del sistema de archivos; menos segura ya que los atacantes pueden colocar archivos en rutas permitidas |
| **Hash Rule** | Regla de AppLocker basada en el hash del archivo; la más restrictiva pero se rompe con cada actualización |
| **LOLBin** | Living Off the Land Binary; herramienta legítima del SO abusada por atacantes para evitar detección |
| **Audit Mode** | AppLocker registra infracciones de política sin bloquear; esencial para refinar las reglas |
| **Enforcement Mode** | AppLocker bloquea activamente las aplicaciones que infringen las reglas de la política |

## Herramientas y Sistemas

- **AppLocker (integrado)**: Función de control de aplicaciones de Windows en ediciones Enterprise/Education
- **WDAC (Windows Defender Application Control)**: Sucesor más avanzado de AppLocker para Windows moderno
- **Microsoft LAPS**: Gestiona contraseñas de administradores locales para impedir omitir AppLocker con privilegios de administrador
- **WDAC Wizard**: Herramienta gráfica para crear políticas de Windows Defender Application Control
- **AaronLocker**: Generador de reglas de AppLocker de código abierto creado por un empleado de Microsoft (GitHub)

## Errores Comunes

- **Omitir el modo Auditoría**: Desplegar AppLocker en modo Enforce sin periodo de auditoría bloqueará aplicaciones críticas y causará interrupciones.
- **Depender solo de reglas de ruta**: Los usuarios con acceso de escritura en rutas permitidas (C:\Windows\Temp) pueden eludir las reglas basadas en ruta. Prefiere reglas por editor.
- **No bloquear directorios donde el usuario puede escribir**: La brecha más común es permitir ejecución desde %TEMP%, Downloads o %APPDATA%.
- **Olvidar el servicio Application Identity**: AppLocker requiere que el servicio AppIDSvc esté en ejecución. Si se detiene, las reglas dejan de aplicarse.
- **Evasión por administrador**: Los administradores locales pueden omitir AppLocker por defecto. Para aplicación total, combínalo con WDAC, que se aplica a todos los usuarios incluidos los administradores.
- **Impacto en rendimiento de reglas DLL**: Habilitar reglas DLL genera una sobrecarga de rendimiento significativa. Habilítalas solo en entornos de alta seguridad donde el compromiso esté justificado.
