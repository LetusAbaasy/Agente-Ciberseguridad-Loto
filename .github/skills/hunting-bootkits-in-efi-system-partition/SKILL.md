---
name: hunting-bootkits-in-efi-system-partition
description: 'Establece una línea base de la partición del sistema EFI (ESP) y busca binarios EFI maliciosos como ESPecter, BlackLotus, Bootkitty y Glupteba montando la ESP, calculando hashes y verificando cargadores de arranque, escaneando con YARA y marcando archivos no-EFI anómalos o cambios fuera de banda en el gestor de arranque. Usar durante búsquedas proactivas de persistencia de firmware/bootkit (MITRE ATT&CK T1542.003) o al investigar un presunto compromiso a nivel UEFI que sobrevive a la reinstalación del sistema operativo.'
domain: cybersecurity
subdomain: hardware-firmware-security
tags:
- bootkit
- uefi
- efi-system-partition
- secure-boot
- firmware-forensics
- threat-hunting
- yara
- measured-boot
nist_csf:
- DE.CM-01
mitre_attack:
- T1542.003
---
# Búsqueda de Bootkits en la Partición del Sistema EFI

## Descripción General

La partición del sistema EFI (ESP) es una pequeña partición con formato FAT32 que el firmware de la plataforma lee al encender el equipo para localizar y ejecutar el gestor de arranque del sistema operativo. Debido a que se ejecuta *antes* del sistema operativo, del kernel y de cualquier agente EDR, la ESP es una de las ubicaciones de persistencia más codiciadas por adversarios avanzados. Los *bootkits* UEFI que residen en la ESP sobreviven a la reinstalación del sistema operativo, al reformateo de la partición del SO y a la mayoría de las defensas de endpoints.

Esta habilidad sigue la investigación de detección publicada por **Eclypsium** ("Enhanced Threat Detection: Bootloaders, Bootkits, and Secure Boot", así como los análisis de *Bootkitty* y *Glupteba*) y se alinea con la metodología de búsqueda en ESP documentada por Rapid7 para Velociraptor (`Windows.Forensics.UEFI`, `Windows.Detection.Yara.UEFI`). El contexto actual de amenazas es concreto:

- **ESPecter** (ESET, 2021): un bootkit UEFI que persiste en la ESP como un Administrador de arranque de Windows parcheado (`bootmgfw.efi`) junto con controladores maliciosos en modo kernel. Marcó el traslado de amenazas UEFI *desde la memoria flash SPI hacia la ESP*, donde son mucho más fáciles de desplegar.
- **BlackLotus** (2023): el primer bootkit UEFI observado en estado salvaje capaz de eludir Secure Boot en Windows 11 completamente parcheado explotando CVE-2022-21894 ("baton drop") y preparando un `bootmgfw.efi` firmado y vulnerable en la ESP.
- **Bootkitty** (2024): el primer bootkit UEFI dirigido a Linux, depositado en la ESP.
- **Glupteba**: malware comercial cuya variante UEFI reemplaza software en la partición EFI.

La idea central de detección de Eclypsium y Rapid7 es que el gestor de arranque normalmente cambia **únicamente** durante una actualización del fabricante o del sistema operativo; un cambio fuera de banda en los binarios de la ESP, un gestor de arranque sin firma o con firma no confiable, o cualquier archivo en la raíz de la ESP que *no* esté bajo el directorio `EFI/` es un indicador de compromiso de alta fidelidad. Esta habilidad construye esa línea base y busca desviaciones respecto a ella.

## Cuándo Usar

- Durante búsquedas proactivas de persistencia de firmware/bootkit (MITRE ATT&CK T1542.003 — Pre-OS Boot: Bootkit)
- Después de un incidente en el que un adversario haya obtenido privilegios SYSTEM/root y pueda haber establecido persistencia por debajo del sistema operativo
- Al validar la postura de Secure Boot en una flota de equipos y confirmar la integridad de la cadena de arranque
- Como verificación periódica de integridad, comparando el contenido actual de la ESP con una línea base dorada de confianza
- Al clasificar hosts que muestren discrepancias en arranque medido (*measured boot*, TPM PCR)

## Requisitos Previos

- Acceso administrativo/root al host objetivo (montar y leer la ESP requiere elevación)
- Herramientas de análisis en Linux (instalar en Debian/Ubuntu):
  ```bash
  sudo apt-get update
  sudo apt-get install -y sbsigntool pesign efitools efibootmgr binwalk yara
  pip install pefile
  ```
- `UEFITool` para inspeccionar firmware/binarios (descargar de https://github.com/LongSoft/UEFITool/releases)
- Una **línea base dorada** confiable de hashes de binarios EFI para las versiones de SO/fabricante dentro del alcance (construirla una sola vez en un host limpio recién instalado)
- Para objetivos Windows: WinPE o un entorno forense de arranque, o Velociraptor con el artefacto `Windows.Forensics.UEFI`

## Objetivos

- Montar y enumerar la ESP en modo solo lectura sin alterar la evidencia
- Inventariar cada binario EFI y calcular hashes criptográficos
- Verificar las firmas de Secure Boot en cada gestor de arranque frente a claves de confianza
- Comparar el contenido con una línea base dorada para detectar cambios fuera de banda
- Escanear binarios de la ESP con YARA en busca de firmas de bootkits conocidos
- Marcar anomalías: archivos fuera de `EFI/`, cargadores sin firma, `bootmgfw.efi`/`grubx64.efi` modificados y entradas de arranque alteradas
- Confirmar la integridad de arranque medido (TPM PCR 0/2/4) donde exista TPM

## Mapeo a MITRE ATT&CK

| ID | Nombre | Relevancia |
|----|--------|------------|
| T1542.003 | Pre-OS Boot: Bootkit | Los adversarios colocan gestores de arranque maliciosos en la ESP para ejecutarse antes del SO y el EDR, logrando una persistencia sigilosa y resiliente. Esta habilidad busca exactamente ese artefacto. |

## Flujo de Trabajo

### Paso 1: Identificar y montar la ESP en modo solo lectura
La ESP es una partición FAT32, generalmente marcada como `EF00` (GPT) o `esp,boot`. Localízala y móntala en solo lectura para preservar la evidencia.
```bash
# Identify the ESP (type code EF00 / "EFI System")
sudo lsblk -o NAME,FSTYPE,PARTTYPENAME,MOUNTPOINT
sudo fdisk -l | grep -i "EFI System"

# Mount the ESP read-only (replace /dev/sda1 with the identified partition)
sudo mkdir -p /mnt/esp
sudo mount -o ro,umask=077 /dev/sda1 /mnt/esp

# Confirm the canonical layout: EFI/ should be the only top-level dir
ls -la /mnt/esp
```

### Step 2: Detectar entradas anómalas de nivel superior (búsqueda de alta fidelidad)
Según la guía de Rapid7/Velociraptor, la raíz de la ESP debe contener **únicamente** el directorio `EFI/` (y posiblemente `System Volume Information` del fabricante). Cualquier otro elemento es sospechoso.
```bash
# Any path in the ESP root NOT under EFI/ is a red flag
find /mnt/esp -maxdepth 1 -mindepth 1 ! -name 'EFI' ! -iname 'System Volume Information'

# Hunt for boot binaries dropped outside expected vendor folders
find /mnt/esp -type f \( -iname '*.efi' -o -iname '*.sys' -o -iname '*.dll' \) -printf '%p\t%s bytes\t%TY-%Tm-%Td\n'
```

### Paso 3: Inventariar y calcular el hash de cada binario EFI
Calcular SHA-256 de todos los binarios de arranque para comparación con la línea base y consulta de inteligencia de amenazas.
```bash
# Recursively hash all EFI/PE binaries on the ESP
find /mnt/esp -type f \( -iname '*.efi' -o -iname '*.sys' \) -print0 \
  | xargs -0 sha256sum | tee /tmp/esp_hashes.txt

# Quick triage on the primary loaders
sha256sum /mnt/esp/EFI/Microsoft/Boot/bootmgfw.efi 2>/dev/null
sha256sum /mnt/esp/EFI/Boot/bootx64.efi 2>/dev/null
sha256sum /mnt/esp/EFI/*/grubx64.efi /mnt/esp/EFI/*/shimx64.efi 2>/dev/null
```
Enviar hashes desconocidos a VirusTotal o a los catálogos LOLDrivers y Binarly para identificar cargadores conocidos como vulnerables o maliciosos (p. ej., las compilaciones de `bootmgfw.efi` abusadas por BlackLotus).

### Paso 4: Verificar firmas de Secure Boot en cada cargador
Un cargador legítimo está firmado por Microsoft UEFI CA (Windows/shim) o por el proveedor de la distribución. Usar `sbverify` para listar/verificar firmas y `pesign` para inspeccionar la cadena de certificados.
```bash
# List embedded signatures on a loader
sbverify --list /mnt/esp/EFI/Microsoft/Boot/bootmgfw.efi

# Verify against the platform's db certificate (export it first)
sudo efi-readvar -v db -o /tmp/db.esl   # dump Secure Boot db
sbverify --cert /path/to/MicrosoftUEFICA.pem /mnt/esp/EFI/Boot/bootx64.efi

# Inspect the PE certificate chain
pesign -S -i /mnt/esp/EFI/Microsoft/Boot/bootmgfw.efi
```
Un cargador **sin firma**, un cargador firmado por un certificado inesperado o autofirmado, o un binario firmado conocido como vulnerable colocado por un atacante (técnica BlackLotus) es un hallazgo confirmado.

### Paso 5: Comparar con la línea base dorada
Comparar el inventario de hashes actual de la ESP con una línea base de confianza capturada de una imagen limpia de la misma compilación de SO/fabricante.
```bash
# Sort both inventories on the hash column and diff
awk '{print $1}' /tmp/esp_hashes.txt | sort > /tmp/live.sha256
sort baseline_esp_hashes.sha256 > /tmp/base.sha256

# Hashes present live but absent from the baseline = unexpected/new binaries
comm -23 /tmp/live.sha256 /tmp/base.sha256
```
Dado que el gestor de arranque solo cambia durante actualizaciones legítimas, cualquier hash nuevo que no corresponda a un parche conocido es un indicio accionable.

### Paso 6: Escanear binarios de la ESP con YARA para firmas de bootkits
Ejecutar reglas YARA para bootkits conocidos (ESPecter, BlackLotus, Bootkitty, CosmicStrand) sobre la ESP —el mismo enfoque que `Windows.Detection.Yara.UEFI` de Velociraptor—.
```bash
# Scan all ESP files recursively with a bootkit ruleset
yara -r -w bootkit_rules.yar /mnt/esp/

# Example: scan only the binaries collected in Step 3
yara -r bootkit_rules.yar /mnt/esp/EFI/
```
Obtener reglas del proyecto YARA-Rules, publicaciones de Eclypsium/Binarly e informes de bootkits de ESET.

### Paso 7: Inspeccionar y validar entradas de arranque UEFI
Los bootkits tipo ESPecter manipulan el orden/las entradas de arranque. Enumerar variables de arranque NVRAM y confirmar que cada una apunte a un cargador esperado y firmado.
```bash
# List boot entries and the current order (Bootkitty/ESPecter tamper here)
sudo efibootmgr -v

# Confirm Secure Boot is enabled and look for revoked hashes in dbx
mokutil --sb-state
sudo efi-readvar -v dbx -o /tmp/dbx.esl
```
Una entrada de arranque que referencie un archivo fuera de `\EFI\` o un cargador cuyo hash aparezca en `dbx` (revocado) pero siga presente indica manipulación.

### Paso 8: Validar arranque medido contra PCRs del TPM (donde esté disponible)
El arranque medido registra los componentes de la cadena de arranque en los PCRs del TPM (notablemente PCR 0, 2 y 4). Un bootkit que altere cargadores cambia estas mediciones.
```bash
# Read PCRs that cover firmware and the boot loader
sudo tpm2_pcrread sha256:0,2,4,7

# Parse the TCG event log to see what was measured into each PCR
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements
```
Comparar los valores medidos con la línea base de atestación conocida como válida del host; un cambio inexplicable en PCR 4 se correlaciona con un gestor de arranque modificado.

### Paso 9: Documentar hallazgos y preservar evidencia
```bash
# Make a forensic image of the ESP for offline analysis before remediation
sudo dd if=/dev/sda1 of=/evidence/esp_$(hostname)_$(date +%F).img bs=4M conv=noerror,sync
sha256sum /evidence/esp_*.img > /evidence/esp_image.sha256
sudo umount /mnt/esp
```
Registrar cada binario anómalo (ruta, hash, estado de firma, resultado de comparación con línea base, coincidencia YARA) en el expediente del caso antes de cualquier limpieza.

## Herramientas y Recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| sbsigntool (`sbverify`) | Listar/verificar firmas Secure Boot en binarios EFI | https://git.kernel.org/pub/scm/linux/kernel/git/jejb/sbsigntools.git |
| pesign | Inspeccionar firmas PE/COFF y cadenas de certificados | https://github.com/rhboot/pesign |
| efitools (`efi-readvar`) | Volcar variables Secure Boot (db/dbx/KEK/PK) | https://git.kernel.org/pub/scm/linux/kernel/git/jejb/efitools.git |
| efibootmgr / mokutil | Enumerar entradas de arranque y estado de Secure Boot | https://github.com/rhboot/efibootmgr |
| UEFITool | Analizar e inspeccionar binarios/firmware UEFI | https://github.com/LongSoft/UEFITool |
| YARA | Escanear binarios ESP en busca de firmas de bootkits | https://github.com/VirusTotal/yara |
| tpm2-tools | Leer PCRs y registro de eventos TCG para arranque medido | https://github.com/tpm2-software/tpm2-tools |
| Velociraptor `Windows.Forensics.UEFI` | Escalar la búsqueda en ESP en toda una flota | https://docs.velociraptor.app/ |
| Investigación de bootkits de Eclypsium | Contexto de amenazas y metodología de detección | https://eclypsium.com/blog/threat-detection-bootloaders-bootkits-secureboot/ |
| Blog de hunting UEFI de Rapid7 | Búsqueda en ESP con artefactos de Velociraptor | https://www.rapid7.com/blog/post/2024/02/29/how-to-hunt-for-uefi-malware-using-velociraptor/ |

## Indicadores de Bootkits Conocidos

| Bootkit | Artefacto / Comportamiento en ESP | Referencia |
|---------|-----------------------------------|------------|
| ESPecter | `bootmgfw.efi` parcheado + controladores de kernel en ESP | ESET WeLiveSecurity 2021 |
| BlackLotus | `bootmgfw.efi` firmado y vulnerable para eludir Secure Boot (CVE-2022-21894) | ESET 2023 |
| Bootkitty | Cargador EFI malicioso en ESP dirigido a Linux | ESET / Eclypsium 2024 |
| Glupteba (UEFI) | Reemplaza software en la partición EFI | Eclypsium |
| CosmicStrand | Implante de firmware UEFI que intercepta la cadena de arranque | Eclypsium / Kaspersky |

## Criterios de Validación

- [ ] ESP localizada y montada en solo lectura sin modificar evidencia
- [ ] Contenido de nivel superior de la ESP enumerado; entradas distintas a `EFI/` marcadas
- [ ] Todos los binarios EFI inventariados con hashes SHA-256
- [ ] Firmas Secure Boot verificadas en cada gestor de arranque
- [ ] Inventario en vivo comparado con una línea base dorada de confianza
- [ ] Conjunto de reglas YARA de bootkits ejecutado en la ESP sin coincidencias sin explicar
- [ ] Entradas de arranque (`efibootmgr`) validadas; sin referencias fuera de `\EFI\`
- [ ] Secure Boot confirmado como habilitado; ningún binario presente coincide con un hash revocado en `dbx`
- [ ] Mediciones TPM PCR 0/2/4 comparadas con la línea base (donde exista TPM)
- [ ] Imagen forense de la ESP preservada y todos los hallazgos documentados
