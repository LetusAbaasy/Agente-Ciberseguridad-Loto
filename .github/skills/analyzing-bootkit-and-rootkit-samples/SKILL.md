---
name: analyzing-bootkit-and-rootkit-samples
description: 'Analiza malware de bootkit y rootkit avanzado que infecta el Registro de arranque maestro (MBR), el Registro de arranque de volumen (VBR) o el firmware UEFI para persistencia por debajo del sistema operativo, cubriendo análisis de sector de arranque, inspección de módulos UEFI y detección anti-rootkit.
  Utilice cuando el compromiso sobrevive a la reinstalación del sistema operativo o cuando antivirus/EDR fallan en detectar malware a pesar de evidencias claras de infección.

  '
domain: cybersecurity
subdomain: malware-analysis
tags:
- malware
- bootkit
- rootkit
- UEFI
- MBR-analysis
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1542.003
- T1542.001
- T1542.002
- T1014
- T1547.006
---
# Análisis de muestras de Bootkit y Rootkit

## Cuándo utilizar

- Un sistema muestra signos de compromiso que persisten durante la reinstalación del sistema operativo.
- Antivirus y EDR no pueden detectar malware a pesar de la clara evidencia de compromiso
- El arranque seguro UEFI se ha deshabilitado o muestra violaciones de integridad
- El análisis forense de la memoria revela el comportamiento del rootkit (procesos ocultos, llamadas al sistema enganchadas)
- Investigación de amenazas a nivel de estado-nación que se sabe que implementan bootkits (APT28, APT41, Equation Group)

**No utilizar** para malware en modo de usuario estándar; Los bootkits y rootkits operan en un nivel fundamentalmente diferente que requiere técnicas de análisis especializadas.

## Requisitos previos

- Herramientas de imágenes de disco (dd, FTK Imager) para adquirir sectores MBR/VBR
- UEFITool para análisis de volumen de firmware y extracción de módulos UEFI
- chipsec para evaluación de seguridad de firmware a nivel de hardware
- Ghidra con modo real x86 y soporte de 16 bits para análisis de código MBR
- Volatilidad 3 para la detección de artefactos de rootkit a nivel de kernel
- Linux de arranque en vivo USB para análisis del sistema fuera de línea

## Flujo de trabajo

### Paso 1: adquirir sectores de arranque y firmware

Extraiga el firmware MBR, VBR y UEFI para realizar análisis fuera de línea:

```bash
# Acquire MBR (first 512 bytes of disk)
dd if=/dev/sda of=mbr.bin bs=512 count=1

# Acquire first track (usually contains bootkit code beyond MBR)
dd if=/dev/sda of=first_track.bin bs=512 count=63

# Acquire VBR (Volume Boot Record - first sector of partition)
dd if=/dev/sda1 of=vbr.bin bs=512 count=1

# Acquire UEFI System Partition
mkdir /mnt/efi
mount /dev/sda1 /mnt/efi
cp -r /mnt/efi/EFI /analysis/efi_backup/

# Dump UEFI firmware (requires chipsec or flashrom)
# Using chipsec:
python chipsec_util.py spi dump firmware.rom

# Using flashrom:
flashrom -p internal -r firmware.rom

# Verify firmware dump integrity
sha256sum firmware.rom
```
### Paso 2: Analizar MBR/VBR para el código de arranque

Examine el código del sector de arranque en busca de modificaciones maliciosas:

```bash
# Disassemble MBR code (16-bit real mode)
ndisasm -b16 mbr.bin > mbr_disasm.txt

# Compare MBR with known-good Windows MBR
# Standard Windows MBR begins with: EB 5A 90 (JMP 0x5C, NOP)
# Standard Windows 10 MBR: 33 C0 8E D0 BC 00 7C (XOR AX,AX; MOV SS,AX; MOV SP,7C00h)

python3 << 'PYEOF'
with open("mbr.bin", "rb") as f:
    mbr = f.read()

# Check MBR signature (bytes 510-511 should be 0x55AA)
if mbr[510:512] == b'\x55\xAA':
    print("[*] Valid MBR signature (0x55AA)")
else:
    print("[!] Invalid MBR signature")

# Check for known bootkit signatures
bootkit_sigs = {
    b'\xE8\x00\x00\x5E\x81\xEE': "TDL4/Alureon bootkit",
    b'\xFA\x33\xC0\x8E\xD0\xBC\x00\x7C\x8B\xF4\x50\x07': "Standard Windows MBR (clean)",
    b'\xEB\x5A\x90\x4E\x54\x46\x53': "Standard NTFS VBR (clean)",
}

for sig, name in bootkit_sigs.items():
    if sig in mbr:
        print(f"[{'!' if 'clean' not in name else '*'}] Signature match: {name}")

# Check partition table entries
print("\nPartition Table:")
for i in range(4):
    offset = 446 + (i * 16)
    entry = mbr[offset:offset+16]
    if entry != b'\x00' * 16:
        boot_flag = "Active" if entry[0] == 0x80 else "Inactive"
        part_type = entry[4]
        start_lba = int.from_bytes(entry[8:12], 'little')
        size_lba = int.from_bytes(entry[12:16], 'little')
        print(f"  Partition {i+1}: Type=0x{part_type:02X} {boot_flag} Start=LBA {start_lba} Size={size_lba} sectors")
PYEOF
```
### Paso 3: Analizar el firmware UEFI para implantes

Inspeccione los volúmenes de firmware UEFI en busca de módulos no autorizados:

```bash
# Extract UEFI firmware components with UEFITool
# GUI: Open firmware.rom -> Inspect firmware volumes
# CLI:
UEFIExtract firmware.rom all

# List all DXE drivers (most common target for UEFI implants)
find firmware.rom.dump -name "*.efi" -exec file {} \;

# Compare against known-good firmware module list
# Each UEFI module has a GUID - compare against vendor baseline

# Verify Secure Boot configuration
python chipsec_main.py -m common.secureboot.variables

# Check SPI flash write protection
python chipsec_main.py -m common.bios_wp

# Check for known UEFI malware patterns
yara -r uefi_malware.yar firmware.rom
```

```
Known UEFI Bootkit Detection Points:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
LoJax (APT28):
  - Modified SPI flash
  - Added DXE driver that drops agent to Windows
  - Persists through OS reinstall and disk replacement

BlackLotus:
  - Exploits CVE-2022-21894 to bypass Secure Boot
  - Modifies EFI System Partition bootloader
  - Installs kernel driver during boot

CosmicStrand:
  - Modifies CORE_DXE firmware module
  - Hooks kernel initialization during boot
  - Drops shellcode into Windows kernel memory

MoonBounce:
  - SPI flash implant in CORE_DXE module
  - Modified GetVariable() function
  - Deploys user-mode implant through boot chain

ESPecter:
  - Modifies Windows Boot Manager on ESP
  - Patches winload.efi to disable DSE
  - Loads unsigned kernel driver
```
### Paso 4: Detectar el comportamiento del rootkit a nivel de kernel

Analice el sistema en ejecución en busca de artefactos de rootkit:

```bash
# Memory forensics for rootkit detection
# SSDT hook detection
vol3 -f memory.dmp windows.ssdt | grep -v "ntoskrnl\|win32k"

# Hidden processes (DKOM)
vol3 -f memory.dmp windows.psscan > psscan.txt
vol3 -f memory.dmp windows.pslist > pslist.txt
# Diff to find hidden processes

# Kernel callback registration (rootkits register callbacks for filtering)
vol3 -f memory.dmp windows.callbacks

# Driver analysis
vol3 -f memory.dmp windows.driverscan
vol3 -f memory.dmp windows.modules

# Check for unsigned drivers
vol3 -f memory.dmp windows.driverscan | while read line; do
    driver_path=$(echo "$line" | awk '{print $NF}')
    if [ -f "$driver_path" ]; then
        sigcheck -nobanner "$driver_path" 2>/dev/null | grep "Unsigned"
    fi
done

# IDT hook detection
vol3 -f memory.dmp windows.idt
```
### Paso 5: Verificación de la integridad del proceso de arranque

Verifique la integridad de toda la cadena de arranque:

```bash
# Verify Windows Boot Manager signature
sigcheck -a C:\Windows\Boot\EFI\bootmgfw.efi

# Verify winload.efi
sigcheck -a C:\Windows\System32\winload.efi

# Verify ntoskrnl.exe
sigcheck -a C:\Windows\System32\ntoskrnl.exe

# Check Measured Boot logs (if TPM is available)
# Windows: BCDEdit /enum firmware
bcdedit /enum firmware

# Verify Secure Boot state
Confirm-SecureBootUEFI  # PowerShell cmdlet

# Check boot configuration for tampering
bcdedit /v

# Look for boot configuration changes
# testsigning: should be No
# nointegritychecks: should be No
# debug: should be No
bcdedit | findstr /i "testsigning nointegritychecks debug"
```
### Paso 6: Documentar el análisis de Bootkit/Rootkit

Compile los resultados del análisis completo:

```
Analysis should document:
- Boot sector (MBR/VBR) integrity status with hex comparison
- UEFI firmware module inventory and integrity verification
- Secure Boot status and any bypass mechanisms detected
- Kernel-level hooks (SSDT, IDT, IRP, inline) identified
- Hidden processes, drivers, and files discovered
- Persistence mechanism (SPI flash, ESP, MBR, kernel driver)
- Boot chain integrity verification results
- Attribution to known bootkit families if possible
- Remediation steps (reflash firmware, rebuild MBR, replace hardware)
```
## Conceptos clave

| Término | Definición |
|------|------------|
| **Kit de arranque** | Malware que infecta el proceso de arranque (MBR, VBR, UEFI) para ejecutarse antes de que se cargue el sistema operativo, obteniendo control persistente de bajo nivel |
| **MBR (Registro de arranque maestro)** | Primeros 512 bytes de un disco que contiene código de arranque y tabla de particiones; Los bootkits MBR reemplazan este código con cargadores maliciosos |
| **UEFI (Interfaz de firmware extensible unificada)** | Interfaz de firmware moderna que reemplaza a BIOS; Los bootkits UEFI implantan módulos maliciosos en volúmenes de firmware o modifican el ESP |
| **Arranque seguro** | Característica de seguridad UEFI que verifica las firmas digitales de los componentes de arranque; bootkits como BlackLotus aprovechan vulnerabilidades para evitarlo |
| **SPI Flash** | Chip de memoria flash que almacena el firmware UEFI; kits de arranque avanzados como LoJax y MoonBounce modifican la memoria flash SPI para lograr persistencia a nivel de firmware |
| **DKOM (Manipulación directa de objetos del kernel)** | Técnica de rootkit que modifica las estructuras del kernel para ocultar procesos, archivos y conexiones de red sin funciones de enlace |
| **Cumplimiento de la firma del conductor (DSE)** | Característica de seguridad de Windows que requiere que los controladores del kernel estén firmados digitalmente; bootkits deshabilitan DSE durante el arranque para cargar controladores de rootkit no firmados |

## Herramientas y sistemas

- **UEFITool**: editor y analizador de imágenes de firmware UEFI de código abierto para inspeccionar volúmenes, controladores y módulos de firmware
- **chipsec**: marco de evaluación de seguridad de hardware de Intel para verificar la protección flash SPI, el arranque seguro y la configuración de UEFI
- **Volatilidad**: marco de análisis forense de memoria con SSDT, IDT, devolución de llamada y complementos de análisis de controladores para la detección de rootkits del kernel.
- **GMER**: herramienta de detección de rootkits de Windows que busca ganchos SSDT, ganchos IDT, procesos ocultos y módulos de kernel modificados.
- **Analizador de Bootkits**: herramienta especializada para analizar el código MBR/VBR, incluido el desmontaje y la comparación con líneas de base en buen estado.

## Escenarios comunes

### Escenario: Investigación de un compromiso persistente que sobrevive a la reinstalación del sistema operativo

**Contexto**: Una organización volvió a crear una imagen de una estación de trabajo comprometida, pero la misma baliza C2 se reanudó en cuestión de horas. El análisis forense de disco estándar no encuentra malware. Se sospecha del kit de arranque UEFI.

**Enfoque**:
1. Arranque desde un USB en vivo de Linux para evitar ejecutar cualquier componente del sistema operativo comprometido
2. Vuelque el firmware flash SPI usando chipsec o flashrom para análisis fuera de línea
3. Vuelque los sectores MBR y VBR con dd para el análisis del sector de arranque.
4. Copie la partición del sistema EFI para verificar la integridad del gestor de arranque.
5. Abra el volcado SPI en UEFITool y compare los GUID del módulo con el firmware proporcionado por el proveedor.
6. Busque controladores DXE adicionales o modificados que no deberían estar presentes
7. Analice cualquier módulo sospechoso con Ghidra (formato de módulo x86_64 UEFI)
8. Verifique la configuración de arranque seguro y verifique si hay omisiones basadas en exploits

**Errores**:
- Analizar el sistema mientras se ejecuta el sistema operativo comprometido (el rootkit puede ocultarse del análisis en vivo)
- No comprobar la memoria flash SPI (solo al analizar los componentes de arranque basados en disco se omiten los implantes a nivel de firmware)
- Suponiendo que Secure Boot previene todos los bootkits (existen omisiones conocidas, por ejemplo, CVE-2022-21894)
- No conservar el volcado del firmware original antes de volver a actualizarlo (evidencia fundamental para la atribución)

## Formato de salida

```
BOOTKIT / ROOTKIT ANALYSIS REPORT
====================================
System:           Dell OptiPlex 7090 (UEFI, TPM 2.0)
Firmware Version: 1.15.0 (Dell)
Secure Boot:      ENABLED (but bypassed)
Capture Method:   Linux Live USB + chipsec SPI dump

MBR/VBR ANALYSIS
MBR Signature:    Valid (0x55AA)
MBR Code:         MATCHES standard Windows 10 MBR (clean)
VBR Code:         MATCHES standard NTFS VBR (clean)

UEFI FIRMWARE ANALYSIS
Total Modules:    287
Vendor Expected:  285
Extra Modules:    2 UNAUTHORIZED
  [!] DXE Driver GUID: {ABCD1234-...} "SmmAccessDxe_mod" (MODIFIED)
      Original Size: 12,288 bytes
      Current Size:  45,056 bytes (32KB ADDED)
      Entropy: 7.82 (HIGH - encrypted payload)

  [!] DXE Driver GUID: {EFGH5678-...} "UefiPayloadDxe" (NEW - not in vendor firmware)
      Size: 28,672 bytes
      Function: Drops persistence agent during boot

BOOT CHAIN INTEGRITY
bootmgfw.efi:     MODIFIED (hash mismatch, Secure Boot bypass via CVE-2022-21894)
winload.efi:      MODIFIED (DSE disabled at load time)
ntoskrnl.exe:     CLEAN (but unsigned driver loaded after boot)

KERNEL ROOTKIT COMPONENTS
Driver:           C:\Windows\System32\drivers\null_mod.sys (unsigned, hidden)
SSDT Hooks:       3 (NtQuerySystemInformation, NtQueryDirectoryFile, NtDeviceIoControlFile)
Hidden Processes: 2 (PID 6784: beacon.exe, PID 6812: keylog.exe)
Hidden Files:     C:\Windows\System32\drivers\null_mod.sys

ATTRIBUTION
Family:           BlackLotus variant
Confidence:       HIGH (CVE-2022-21894 exploit, ESP modification pattern matches)

REMEDIATION
1. Reflash SPI firmware with clean vendor image via hardware programmer
2. Rebuild EFI System Partition from clean Windows installation media
3. Reinstall OS from verified media
4. Enable all firmware write protections
5. Update firmware to latest version (patches CVE-2022-21894)
```