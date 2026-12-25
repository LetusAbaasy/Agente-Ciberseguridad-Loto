---
name: analizando-el-registro-de-windows-para-artefactos
description: Extrae y analiza archivos de registro de Windows con herramientas como RegRipper y Registry Explorer para descubrir actividad del usuario, software instalado, entradas de inicio automático/persistencia, y evidencia de compromiso del sistema. Úsalo cuando investigues persistencia basada en registro, reconstruyas la actividad del usuario o del sistema, o realices triaje DFIR en una imagen de Windows.
domain: ciberseguridad
subdomain: forense-digital
tags:
- forense
- registro-de-windows
- analisis-de-artefactos
- regripper
- registry-explorer
- recopilacion-de-evidencia
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1012
- T1547.001
- T1112
- T1003.002
- T1025
---
# Análisis del Registro de Windows para Artefactos

## Cuándo usarlo
- Cuando investigues la actividad del usuario en un sistema de Windows durante un incidente
- Para identificar mecanismos de autorun/persistencia utilizados por malware
- Cuando estés rastreando software instalado, dispositivos USB y conexiones de red
- Durante investigaciones de amenazas internas para reconstruir acciones del usuario
- Para correlacionar timestamps del registro con otros artefactos forenses

## Requisitos previos
- Imagen forense o archivos extraídos de hives del registro
- RegRipper, Registry Explorer (Eric Zimmerman), o python-registry
- Acceso a las ubicaciones de los hives del registro (SAM, sistema, SOFTWARE, NTUSER.DAT, UsrClass.dat)
- Conocimiento de la estructura del Registro de Windows (hives, claves, valores)
- Entorno de análisis forense como SIFT Workstation

## Flujo de trabajo

### Paso 1: Extrae los Hives del Registro de la Imagen Forense

```bash
# Mount the forensic image read-only
mkdir /mnt/evidence
mount -o ro,loop,offset=$((2048*512)) /cases/case-2024-001/images/evidence.dd /mnt/evidence

# Copy system registry hives
cp /mnt/evidence/Windows/System32/config/SAM /cases/case-2024-001/registry/
cp /mnt/evidence/Windows/System32/config/SYSTEM /cases/case-2024-001/registry/
cp /mnt/evidence/Windows/System32/config/SOFTWARE /cases/case-2024-001/registry/
cp /mnt/evidence/Windows/System32/config/SECURITY /cases/case-2024-001/registry/
cp /mnt/evidence/Windows/System32/config/DEFAULT /cases/case-2024-001/registry/

# Copy user-specific hives
cp /mnt/evidence/Users/*/NTUSER.DAT /cases/case-2024-001/registry/
cp /mnt/evidence/Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat /cases/case-2024-001/registry/

# Copy transaction logs (for dirty hive recovery)
cp /mnt/evidence/Windows/System32/config/*.LOG* /cases/case-2024-001/registry/logs/

# Hash all extracted hives
sha256sum /cases/case-2024-001/registry/* > /cases/case-2024-001/registry/hive_hashes.txt
```

### Paso 2: Analiza con RegRipper para extracción automatizada de artefactos

```bash
# Install RegRipper
git clone https://github.com/keydet89/RegRipper3.0.git /opt/regripper

# Run RegRipper against NTUSER.DAT (user profile)
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/NTUSER.DAT \
   -f ntuser > /cases/case-2024-001/analysis/ntuser_report.txt

# Run against SYSTEM hive
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SYSTEM \
   -f system > /cases/case-2024-001/analysis/system_report.txt

# Run against SOFTWARE hive
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SOFTWARE \
   -f software > /cases/case-2024-001/analysis/software_report.txt

# Run against SAM hive (user accounts)
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SAM \
   -f sam > /cases/case-2024-001/analysis/sam_report.txt

# Run specific plugins
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/NTUSER.DAT \
   -p userassist > /cases/case-2024-001/analysis/userassist.txt

perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SYSTEM \
   -p usbstor > /cases/case-2024-001/analysis/usbstor.txt
```

### Paso 3: Extrae entradas de persistencia y autorun

```bash
# Using python-registry for targeted extraction
pip install python-registry

python3 << 'PYEOF'
from Registry import Registry

# Open SOFTWARE hive
reg = Registry.Registry("/cases/case-2024-001/registry/SOFTWARE")

# Check Run keys (autostart)
autorun_paths = [
    "Microsoft\\Windows\\CurrentVersion\\Run",
    "Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Microsoft\\Windows\\CurrentVersion\\RunServices",
    "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
    "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"
]

for path in autorun_paths:
    try:
        key = reg.open(path)
        print(f"\n=== {path} (Last Modified: {key.timestamp()}) ===")
        for value in key.values():
            print(f"  {value.name()}: {value.value()}")
    except Registry.RegistryKeyNotFoundException:
        pass

# Check installed services
key = reg.open("Microsoft\\Windows NT\\CurrentVersion\\Svchost")
print(f"\n=== Svchost Groups ===")
for value in key.values():
    print(f"  {value.name()}: {value.value()}")
PYEOF

# Check NTUSER.DAT for user-specific autorun
python3 << 'PYEOF'
from Registry import Registry

reg = Registry.Registry("/cases/case-2024-001/registry/NTUSER.DAT")

user_autorun = [
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run"
]

for path in user_autorun:
    try:
        key = reg.open(path)
        print(f"\n=== {path} (Last Modified: {key.timestamp()}) ===")
        for value in key.values():
            print(f"  {value.name()}: {value.value()}")
    except Registry.RegistryKeyNotFoundException:
        pass
PYEOF
```

### Paso 4: Analiza artefactos de actividad del usuario

```bash
# Extract UserAssist data (program execution history with ROT13 encoding)
python3 << 'PYEOF'
from Registry import Registry
import codecs, struct, datetime

reg = Registry.Registry("/cases/case-2024-001/registry/NTUSER.DAT")

ua_path = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
key = reg.open(ua_path)

for guid_key in key.subkeys():
    count_key = guid_key.subkey("Count")
    print(f"\n=== {guid_key.name()} ===")
    for value in count_key.values():
        decoded_name = codecs.decode(value.name(), 'rot_13')
        data = value.value()
        if len(data) >= 16:
            run_count = struct.unpack('<I', data[4:8])[0]
            focus_count = struct.unpack('<I', data[8:12])[0]
            timestamp = struct.unpack('<Q', data[60:68])[0] if len(data) >= 68 else 0
            if timestamp > 0:
                ts = datetime.datetime(1601,1,1) + datetime.timedelta(microseconds=timestamp//10)
                print(f"  {decoded_name}: Runs={run_count}, Focus={focus_count}, Last={ts}")
            else:
                print(f"  {decoded_name}: Runs={run_count}, Focus={focus_count}")
PYEOF

# Extract Recent Documents (MRU lists)
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/NTUSER.DAT \
   -p recentdocs > /cases/case-2024-001/analysis/recentdocs.txt

# Extract typed URLs (browser)
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/NTUSER.DAT \
   -p typedurls > /cases/case-2024-001/analysis/typedurls.txt

# Extract typed paths in Explorer
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/NTUSER.DAT \
   -p typedpaths > /cases/case-2024-001/analysis/typedpaths.txt
```

### Paso 5: Extrae información del sistema y red

```bash
# Computer name and OS version from SYSTEM hive
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SYSTEM \
   -p compname > /cases/case-2024-001/analysis/system_info.txt

# Network interfaces and configuration
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SYSTEM \
   -p nic2 >> /cases/case-2024-001/analysis/system_info.txt

# Wireless network history
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SOFTWARE \
   -p networklist > /cases/case-2024-001/analysis/network_history.txt

# Timezone configuration
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SYSTEM \
   -p timezone > /cases/case-2024-001/analysis/timezone.txt

# Shutdown time
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SYSTEM \
   -p shutdown > /cases/case-2024-001/analysis/shutdown.txt

# Installed software from Uninstall keys
perl /opt/regripper/rip.pl -r /cases/case-2024-001/registry/SOFTWARE \
   -p uninstall > /cases/case-2024-001/analysis/installed_software.txt
```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Hive del registro | Archivo binario que almacena una sección del registro (SAM, sistema, SOFTWARE, NTUSER.DAT) |
| MRU (Más Recientemente Usado) | Lista que registra archivos, comandos y términos de búsqueda accesados recientemente |
| UsarAssist | Entradas del registro codificadas en ROT13 que registran la ejecución de programas con timestamps |
| ShimCache | Cache de compatibilidad de aplicaciones que registra programas ejecutados |
| AmCache | Historial detallado de ejecuciones incluyendo hashes SHA-1 de ejecutables |
| BAM/DAM | Moderador de actividad de fondo/escritorio que registra la ejecución de programas en Windows 10+ |
| Último tiempo de escritura | Timestamp en claves del registro que indica cuándo fueron modificadas por última vez |
| Registros de transacciones | Archivos diarios que permiten recuperar el estado del registro tras apagado incorrectamente |

## Herramientas y sistemas

| Herramienta | Propósito |
|------|---------|
| RegRipper | Extracción automatizada de artefactos del registro con arquitectura de plugins |
| Registry Explorer | Herramienta GUI de Eric Zimmerman para análisis interactivo del registro |
| python-registry | Biblioteca en Python para parsing programático de hives del registro |
| RECmd | Herramienta de línea de comandos de Eric Zimmerman para análisis del registro |
| yarp | Otro Analizador de Registro basado en Python |
| AppCompatCacheParser | Analizador dedicado para ShimCache/AppCompatCache |
| AmcacheParser | Herramienta dedicada para el análisis de AmCache.hve |
| ShellBags Explorer | Herramienta especializada para el análisis de artefactos ShellBag |

## Escenarios comunes

**Escenario 1: Investigación de persistencia maliciosa**
Extrae los hives SOFTWARE y NTUSER.DAT, verifica todas las claves Ejecuta/EjecutaUna vez en busca de entradas no autorizadas, examina servicios para adiciones sospechosas, revisa claves del registro de tareas programadas, correlaciona timestamps de autorun con el cronograma de ejecución del malware.

**Escenario 2: Reconstrucción de actividad del usuario**
Analiza UsarAssist para historial de ejecución de programas, examina RecentDocs para archivos accesados, verifica TypedPaths para navegación en Explorador, extrae ShellBags para patrones de acceso a carpetas, construye un cronograma de la actividad del usuario durante el período del incidente.

**Escenario 3: Detección de software no autorizado**
Analiza claves Uninstall para todos los programas instalados, compáralos con una base de software aprobado, verifica BAM/DAM para programas ejecutados recientemente que no estén en la lista aprobada, examina AppCompatCache para evidencia de ejecución incluso después de desinstalación.

**Escenario 4: Investigación de exfiltración de datos por USB**
Extrae entradas USBSTOR del hive sistema para dispositivos conectados, correlaciona números de serie de dispositivos con MountedDevices, verifica NTUSER.DAT MountPoints2 para acceso del usuario a medios extraíbles, examina registros de SetupAPI para timestamps de primera conexión.

## Formato de salida

```
Registry Analysis Summary:
  System: DESKTOP-ABC123 (Windows 10 Pro Build 19041)
  Timezone: Eastern Standard Time (UTC-5)
  Last Shutdown: 2024-01-18 23:45:12 UTC

  Autorun Entries:
    HKLM Run:     5 entries (1 suspicious: "updater.exe" -> C:\ProgramData\svc\updater.exe)
    HKCU Run:     3 entries (all legitimate)
    Services:     142 entries (2 unknown: "WinDefSvc", "SysMonAgent")

  User Activity (NTUSER.DAT):
    UserAssist Programs:  234 entries
    Recent Documents:     89 entries
    Typed URLs:           45 entries
    Typed Paths:          12 entries

  USB Devices Connected:
    - Kingston DataTraveler (Serial: 0019E06B4521) - First: 2024-01-10, Last: 2024-01-18
    - WD My Passport (Serial: 575834314131) - First: 2024-01-15, Last: 2024-01-15

  Installed Software:     127 applications
  Suspicious Findings:    3 items flagged for review
```