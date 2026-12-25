---
name: analizando-persistencia-de-bootkit-uefi
description: 'Analizar la persistencia de bootkit UEFI (implantes en SPI flash, modificaciones del ESP,
  evasión de Secure Boot, manipulación de variables UEFI) mediante chipsec para verificación
  de integridad del firmware, detectando familias conocidas como BlackLotus, LoJax y MoonBounce.
  Úsalo para el análisis de malware UEFI, investigación de persistencia en firmware o detección
  de evasión de Secure Boot.

  '
domain: cybersecurity
subdomain: firmware-security
tags:
- UEFI
- bootkit
- firmware
- Secure-Boot
- chipsec
- ESP
- persistencia
d3fend_techniques:
- plataforma Hardening
- Restore Object
- plataforma Supervisaing
- Firmware Verification
- Firmware Embedded Supervisaing Code
nist_csf:
- ID.RA-01
- PR.PS-01
- PR.PS-02
mitre_attack:
- T1542.001
- T1542.003
- T1553.006
- T1542
- T1014
---
# análisis de persistencia de bootkit UEFI

## Cuándo usarlo

- Un sistema comprometido reestablece la comunicación C2 después de una reinstalación del OS o reemplazo de disco
- Secure Boot ha sido manipulado, deshabilitado o muestra insólitas inscripciones de clave de propietario de máquina (MOK)
- La verificación de integridad del firmware falla frente a baselines proporcionados por el fabricante
- La informática forense de memoria revela componentes de rootkit cargándose durante la fase temprana del arranque
- Investigación de campañas avanzadas persistentes (APT) conocidas por desplegar implantes UEFI
- Auditoría de la postura de seguridad del firmware para endurecimiento en puntos finales empresariales

**No usar** para bootkits basados en MBR en sistemas con BIOS tradicional sin UEFI; utilizar en su lugar el análisis de bootkit MBR/VBR.

## Requisitos previos

- Framework chipsec para volcado de firmware SPI, inspección de variables UEFI y módulos de seguridad del firmware
- UEFITool / UEFIExtrae para parsing de volúmenes de firmware y extracción de drivers DXE
- Python 3.8+ con los módulos struct, hashlib, subprocess y os
- Sistema Linux bootable en USB para análisis sin conexión (evitar ejecución del OS comprometido)
- Volatility 3 para informática forense de memoria de artefactos de la fase de arranque
- YARA con conjuntos de reglas específicas de malware UEFI para detección basada en patrones
- Acceso a baselines de firmware del fabricante para comparación de integridad

## Flujo de trabajo

### Paso 1: volcar firmware SPI Flash

Obtener el firmware UEFI desde la memoria flash SPI para análisis sin conexión:

```bash
# Using chipsec to dump SPI flash contents
python chipsec_util.py spi dump firmware_dump.rom

# Using flashrom as an alternative
flashrom -p internal -r firmware_dump.rom

# Verify dump integrity
sha256sum firmware_dump.rom

# Read SPI flash descriptor information
python chipsec_util.py spi info

# Check SPI flash region access permissions
python chipsec_main.py -m common.spi_access

# Verify BIOS write protection is enabled
python chipsec_main.py -m common.bios_wp

# Check SPI flash controller lock
python chipsec_main.py -m common.spi_lock
```

### Paso 2: Inspeccionar variables UEFI

Enumerar y analizar las variables UEFI en busca de modificaciones no autorizadas:

```bash
# List all UEFI variables on a live system
python chipsec_util.py uefi var-list

# List UEFI variables from a SPI flash dump
python chipsec_util.py uefi var-list-spi firmware_dump.rom

# Read specific Secure Boot variables
python chipsec_util.py uefi var-read SecureBoot 8BE4DF61-93CA-11D2-AA0D-00E098032B8C
python chipsec_util.py uefi var-read SetupMode 8BE4DF61-93CA-11D2-AA0D-00E098032B8C
python chipsec_util.py uefi var-read PK 8BE4DF61-93CA-11D2-AA0D-00E098032B8C
python chipsec_util.py uefi var-read KEK 8BE4DF61-93CA-11D2-AA0D-00E098032B8C
python chipsec_util.py uefi var-read db D719B2CB-3D3A-4596-A3BC-DAD00E67656F

# Dump UEFI key databases for analysis
python chipsec_util.py uefi keys

# Check Secure Boot configuration module
python chipsec_main.py -m common.secureboot.variables
```

### Paso 3: Analizar partición EFI sistema (ESP)

Inspeccionar el ESP en busca de componentes de arranque modificados o no autorizados:

```bash
# Mount ESP (typically the first FAT32 partition, ~100-500MB)
mkdir /mnt/esp
mount /dev/sda1 /mnt/esp

# List all files on ESP with timestamps
find /mnt/esp -type f -exec ls -la {} \;

# Check for BlackLotus indicators - custom directory under ESP:/system32/
ls -la /mnt/esp/system32/ 2>/dev/null

# Verify Windows Boot Manager signature
sigcheck -a /mnt/esp/EFI/Microsoft/Boot/bootmgfw.efi

# Hash all EFI binaries for comparison against known-good values
find /mnt/esp -name "*.efi" -exec sha256sum {} \;

# Check for unauthorized .efi files outside standard directories
find /mnt/esp -name "*.efi" | grep -v "Microsoft\|Boot\|ubuntu\|grub"

# Look for grubx64.efi planted by BlackLotus
find /mnt/esp -name "grubx64.efi" -exec sha256sum {} \;

# Examine MeasuredBoot logs for anomalies (Windows)
# Logs located at C:\Windows\Logs\MeasuredBoot\
```

### Paso 4: Escanear firmware para firmas conocidas de bootkit

Analizar el volcado del firmware en busca de patrones conocidos de malware UEFI:

```bash
# Extract all firmware modules with UEFIExtract
UEFIExtract firmware_dump.rom all

# Generate firmware module whitelist from vendor baseline
python chipsec_main.py -m tools.uefi.whitelist -a generate,baseline.json,firmware_vendor.rom

# Compare current firmware against whitelist
python chipsec_main.py -m tools.uefi.whitelist -a check,baseline.json,firmware_dump.rom

# Scan firmware with UEFI-specific YARA rules
yara -r uefi_bootkits.yar firmware_dump.rom

# Scan extracted modules individually
find firmware_dump.rom.dump -name "*.efi" -exec yara -r uefi_bootkits.yar {} \;

# Check for modified CORE_DXE module (targeted by MoonBounce, CosmicStrand)
# Compare GUID and hash against vendor baseline
```

### Paso 5: Detectar mecanismos de evasión de Secure Boot

Comprobar la presencia de técnicas conocidas de evasión de Secure Boot:

```bash
# Check if Secure Boot is enabled
python chipsec_main.py -m common.secureboot.variables

# Verify SMM (System Management Mode) protections
python chipsec_main.py -m common.smm

# Check SMM BIOS write protection
python chipsec_main.py -m common.bios_smi

# On Windows - check boot configuration for bypass indicators
bcdedit /enum firmware
bcdedit /v

# Check for testsigning/nointegritychecks/debug flags
bcdedit | findstr /i "testsigning nointegritychecks debug"

# Verify HVCI (Hypervisor-enforced Code Integrity) is not disabled
# BlackLotus sets HKLM:\...\DeviceGuard\...\HypervisorEnforcedCodeIntegrity Enabled=0
reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled

# Check Secure Boot state via PowerShell
# Confirm-SecureBootUEFI returns True if properly enabled
```

### Paso 6: Verificar integridad de la cadena de arranque

Verificar cada componente en la cadena de arranque del firmware mediante el kernel:

```bash
# Verify firmware integrity against vendor hash
sha256sum firmware_dump.rom
# Compare with vendor-published hash

# Verify bootloader signatures
sigcheck -a C:\Windows\Boot\EFI\bootmgfw.efi
sigcheck -a C:\Windows\System32\winload.efi
sigcheck -a C:\Windows\System32\ntoskrnl.exe

# Check for unsigned or invalid boot drivers
sigcheck -u -e C:\Windows\System32\drivers\

# Analyze Measured Boot logs for unexpected EFI_Boot_Services_Application entries
# BlackLotus components appear as EV_EFI_Boot_Services_Application

# Memory forensics for boot-phase artifacts
vol3 -f memory.dmp windows.modules
vol3 -f memory.dmp windows.driverscan
```

### Paso 7: Documentar hallazgos del análisis de bootkit UEFI

Compilar un informe exhaustivo del análisis:

```
Report should include:
- Firmware version, vendor, and platform identification
- SPI flash protection status (write protect, lock bits, access control)
- Secure Boot configuration and any bypass indicators detected
- UEFI variable anomalies (unauthorized keys, modified db/dbx, MOK enrollment)
- ESP contents inventory with hash verification against known-good baselines
- Firmware module comparison against vendor whitelist (added, modified, removed)
- Known bootkit family attribution with confidence level
- Boot chain integrity verification results for each component
- Remediation steps (reflash, key rotation, hardware replacement)
- MITRE ATT&CK mapping (T1542.001 - System Firmware, T1542.003 - Bootkit)
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Bootkit UEFI** | malware que persiste en el firmware UEFI o en el proceso de arranque, ejecutándose antes de la carga del sistema operativo y sobreviviendo a la reinstalación del OS |
| **SPI Flash** | chip de memoria flash Serial Peripheral Interface en la placa madre que almacena el firmware UEFI; bootkits de nivel firmware como LoJax y MoonBounce modifican el contenido de SPI flash |
| **Partición EFI sistema (ESP)** | partición FAT32 que contiene cargadores EFI y controladores; bootkits como BlackLotus y ESPecter modifican archivos en la ESP para persistencia |
| **Secure Boot** | característica de seguridad UEFI que verifica las firmas digitales de los componentes del arranque; puede ser bypassado mediante vulnerabilidades (CVE-2022-21894) o inscripción de MOK |
| **Driver DXE** | controlador cargado en el entorno de ejecución UEFI; implantes de firmware inyectan drivers maliciosos DXE que se ejecutan antes del sistema operativo |
| **Clave de propietario de máquina (MOK)** | clave instalable para Secure Boot; BlackLotus inscribe MOKs controladas por el atacante para firmar cargadores maliciosos |
| **chipsec** | framework de evaluación de seguridad de Intel para análisis de SPI flash, variables UEFI, verificación de firmware y auditoría de configuraciones de seguridad hardware |
| **HVCI** | Código con integridad forzada por hipervisor, una característica de seguridad de Windows que los bootkits deshabilitan al cargar controladores sin firma |

## Herramientas & sistemas

- **chipsec**: Framework de Intel para volcado de SPI flash, lectura de variables UEFI, verificación de protección de escritura del firmware y auditoría de configuración de Secure Boot
- **UEFITool**: Herramienta open-source para parsing de imágenes de firmware UEFI, extracción de drivers DXE y comparación de GUIDs de módulos
- **sigcheck**: Utilidad de Sysinternals para verificar firmas digitales de binarios EFI y componentes de la cadena de arranque
- **flashrom**: Programador open-source de SPI flash para lectura y escritura en chips de firmware compatibles
- **YARA**: Motor de coincidencia de patrones usado con conjuntos de reglas específicas de UEFI para detectar firmas conocidas de bootkit en volcados de firmware

## Escenarios comunes

### Escenario: Investigación de compromiso persistente que sobrevive a la reinstalación del OS

**Contexto**: Un punto final empresarial fue reimaged tras una brecha confirmada, pero el beaconing C2 idéntico se reanudó horas después. El sistema tiene firmware UEFI con Secure Boot habilitado y chip TPM 2.0. El equipo de seguridad sospecha un implante a nivel UEFI similar a BlackLotus o LoJax.

**Enfoque**:
1. Arrancar el sistema desde un USB Linux confiable para evitar ejecutar componentes comprometidos
2. Volcar el firmware SPI mediante `chipsec_util.py spi dump` para análisis sin conexión
3. Montar la ESP y hashear todos los archivos `.efi` para comparación contra valores conocidos de hardware idéntico
4. Comprobar la existencia del directorio `ESP:/system32/` (indicador de BlackLotus) y archivos no autorizados `grubx64.efi`
5. Extraer módulos de firmware con UEFIExtrae y comparar inventario de GUIDs contra el baseline del fabricante
6. Verificar variables Secure Boot — buscar inscripciones no autorizadas de MOK o modificaciones en db/dbx
7. Comprobar la protección de escritura y bits de bloqueo del SPI flash mediante módulos de chipsec
8. Escanear el volcado de firmware y los módulos extraídos con reglas YARA específicas de UEFI
9. Si se sospecha BlackLotus, comprobar registros del sistema para HVCI deshabilitado y entradas anómalas en MeasuredBoot

**Errores comunes**:
- Ejecutar el análisis desde el OS comprometido (los componentes rootkit ocultan su presencia al análisis residente)
- Solo inspeccionar la ESP sin examinar el firmware SPI flash (omite implantes de nivel firmware como LoJax, MoonBounce)
- Asumir que Secure Boot evita todos los bootkits (CVE-2022-21894 y otros bypasses existen)
- No preservar el volcado original del firmware antes de la remediación (crítico para evidencia forense)
- Reflash del firmware sin verificar que la imagen del fabricante sea auténtica y no modificada

## Formato de salida

```
UEFI BOOTKIT PERSISTENCE ANALYSIS REPORT
============================================
System:           Lenovo ThinkPad X1 Carbon Gen 11
Firmware:         N3HET82W (1.54) - Lenovo UEFI BIOS
Platform:         Intel 13th Gen (Raptor Lake)
TPM:              2.0 (Infineon SLB 9672)
Secure Boot:      ENABLED (BYPASSED via CVE-2022-21894)
Analysis Method:  Linux live USB + chipsec + UEFITool

SPI FLASH PROTECTION STATUS
BIOS Write Protection:    DISABLED [!]
SPI Flash Lock (FLOCKDN): SET [OK]
SMM BIOS Write Protect:   DISABLED [!]
SPI Protected Ranges:     Region 0 only (descriptor)

UEFI VARIABLE ANALYSIS
SecureBoot:        Enabled (value=1)
SetupMode:         Disabled (value=0)
PK:                Lenovo Ltd. (legitimate)
KEK:               Microsoft + Lenovo (legitimate)
db:                MODIFIED - contains unauthorized entry [!]
  [!] Unknown certificate: CN=Secure Boot Signing, O=Unknown
  [!] Not present in vendor baseline db
MOK:               1 unauthorized key enrolled [!]
  [!] MOK enrolled: CN=shim, self-signed, not from distro vendor

ESP PARTITION ANALYSIS
Total EFI binaries:     12
Verified (signed):      9
Modified (hash mismatch): 2 [!]
Unauthorized:           1 [!]

  [!] EFI/Microsoft/Boot/bootmgfw.efi - MODIFIED
      Expected SHA-256: a3f2c8...
      Current SHA-256:  7b1e4d...
      Signature:        Valid (signed with unauthorized MOK)

  [!] EFI/Microsoft/Boot/grubx64.efi - UNAUTHORIZED
      SHA-256:  e9c1a7...
      Not present in vendor baseline
      Matches BlackLotus stage-2 loader signature

  [!] system32/ directory present on ESP (BlackLotus artifact)
      Directory empty (files deleted post-installation)

FIRMWARE MODULE ANALYSIS
Total firmware modules:   312
Vendor baseline modules:  312
Added modules:            0
Modified modules:         0
SPI flash integrity:      CLEAN (no firmware-level implant detected)

BOOTKIT ATTRIBUTION
Family:           BlackLotus
Confidence:       HIGH
Persistence:      ESP-based (not SPI flash)
Bypass Method:    CVE-2022-21894 (baton drop)
MITRE ATT&CK:    T1542.003 (Bootkit), T1553.006 (Code Signing Policy Modification)

INDICATORS OF COMPROMISE
- ESP:/system32/ directory (empty, post-cleanup artifact)
- ESP:/EFI/Microsoft/Boot/grubx64.efi (unauthorized, BlackLotus loader)
- Modified bootmgfw.efi (re-signed with attacker MOK)
- HVCI disabled via registry: DeviceGuard\...\Enabled = 0
- Unauthorized MOK enrollment in UEFI variable store
- MeasuredBoot log shows EV_EFI_Boot_Services_Application for grubx64.efi

REMEDIATION
1. Replace bootmgfw.efi with authentic copy from Windows installation media
2. Delete unauthorized grubx64.efi and system32/ directory from ESP
3. Reset Secure Boot keys to factory defaults (clear MOK, restore PK/KEK/db)
4. Enable BIOS write protection and verify SPI flash lock bits
5. Apply firmware update to latest version (patches CVE-2022-21894)
6. Enable HVCI and verify via Group Policy
7. Reimport only trusted certificates into Secure Boot db
8. Monitor MeasuredBoot logs for anomalous boot component loading
```