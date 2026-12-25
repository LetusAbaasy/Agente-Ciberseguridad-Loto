---
name: adquiriendo-imagen-de-disco-con-dd-y-dcfldd
description: Cree imágenes forenses bit a bit con dd o dcfldd en una estación de trabajo forense Linux, preservando la integridad de la evidencia mediante verificación de hash (MD5/SHA) durante la adquisición. Use cuando se deba imaginar una unidad sospechosa, un dispositivo USB o una tarjeta de memoria para investigación, preservar evidencia volátil del disco durante respuesta a incidentes, o producir una copia verificada para procedimientos legales o de fuerzas del orden antes de cualquier análisis destructivo.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- disk-imaging
- evidence-acquisition
- dd
- dcfldd
- hash-verification
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1006
- T1005
- T1025
- T1074.001
---
# Adquirir imagen de disco con dd y dcfldd

## Cuándo utilizar
- Cuando necesita crear una copia forense de una unidad sospechosa para su investigación
- Durante la respuesta a incidentes al preservar la evidencia del disco volátil antes del análisis
- Cuando las fuerzas del orden o los procedimientos legales requieren una copia verificada bit por bit
- Antes de realizar cualquier análisis destructivo en un dispositivo de almacenamiento.
- Al adquirir imágenes de unidades físicas, dispositivos USB o tarjetas de memoria

## Requisitos previos
- Estación de trabajo forense basada en Linux (SIFT, Kali o cualquier distribución de Linux)
- ` dd ` (preinstalado en todos los sistemas Linux) o ` dcfldd ` (versión forense mejorada)
- Bloqueo de escritura de hardware o software de bloqueo de escritura configurado
- Unidad de destino con suficiente almacenamiento (más grande que la fuente)
- Privilegios de root/sudo en la estación de trabajo forense
- Utilidades de hash SHA-256 o MD5 (` sha256sum `, ` md5sum `)

## Flujo de trabajo

### Paso 1: Identifique el dispositivo de destino y habilite la protección contra escritura

```bash
# List all connected block devices to identify the target
lsblk -o NAME,SIZE,TYPE,MOUNTPOINT,MODEL

# Verify the device details
fdisk -l /dev/sdb

# Enable software write-blocking (if no hardware blocker)
blockdev --setro /dev/sdb

# Verify read-only status
blockdev --getro /dev/sdb
# Output: 1 (means read-only is enabled)

# Alternatively, use udev rules for persistent write-blocking
echo 'SUBSYSTEM=="block", ATTRS{serial}=="WD-WCAV5H861234", ATTR{ro}="1"' > /etc/udev/rules.d/99-writeblock.rules
udevadm control --reload-rules
```
### Paso 2: Prepare el destino y documente la fuente

```bash
# Create case directory structure
mkdir -p /cases/case-2024-001/{images,hashes,logs,notes}

# Document source drive information
hdparm -I /dev/sdb > /cases/case-2024-001/notes/source_drive_info.txt

# Record the serial number and model
smartctl -i /dev/sdb >> /cases/case-2024-001/notes/source_drive_info.txt

# Pre-hash the source device
sha256sum /dev/sdb | tee /cases/case-2024-001/hashes/source_hash_before.txt
```
### Paso 3: Adquiera la imagen usando dd

```bash
# Basic dd acquisition with progress and error handling
dd if=/dev/sdb of=/cases/case-2024-001/images/evidence.dd \
   bs=4096 \
   conv=noerror,sync \
   status=progress 2>&1 | tee /cases/case-2024-001/logs/dd_acquisition.log

# For compressed images to save space
dd if=/dev/sdb bs=4096 conv=noerror,sync status=progress | \
   gzip -c > /cases/case-2024-001/images/evidence.dd.gz

# Using dd with a specific count for partial acquisition
dd if=/dev/sdb of=/cases/case-2024-001/images/first_1gb.dd \
   bs=1M count=1024 status=progress
```
### Paso 4: Adquirir usando dcfldd (método forense preferido)

```bash
# Install dcfldd if not present
apt-get install dcfldd

# Acquire image with built-in hashing and split output
dcfldd if=/dev/sdb \
   of=/cases/case-2024-001/images/evidence.dd \
   hash=sha256,md5 \
   hashwindow=1G \
   hashlog=/cases/case-2024-001/hashes/acquisition_hashes.txt \
   bs=4096 \
   conv=noerror,sync \
   errlog=/cases/case-2024-001/logs/dcfldd_errors.log

# Split large images into manageable segments
dcfldd if=/dev/sdb \
   of=/cases/case-2024-001/images/evidence.dd \
   hash=sha256 \
   hashlog=/cases/case-2024-001/hashes/split_hashes.txt \
   bs=4096 \
   split=2G \
   splitformat=aa

# Acquire with verification pass
dcfldd if=/dev/sdb \
   of=/cases/case-2024-001/images/evidence.dd \
   hash=sha256 \
   hashlog=/cases/case-2024-001/hashes/verification.txt \
   vf=/cases/case-2024-001/images/evidence.dd \
   verifylog=/cases/case-2024-001/logs/verify.log
```
### Paso 5: Verificar la integridad de la imagen

```bash
# Hash the acquired image
sha256sum /cases/case-2024-001/images/evidence.dd | \
   tee /cases/case-2024-001/hashes/image_hash.txt

# Compare source and image hashes
diff <(sha256sum /dev/sdb | awk '{print $1}') \
     <(sha256sum /cases/case-2024-001/images/evidence.dd | awk '{print $1}')

# If using split images, verify each segment
sha256sum /cases/case-2024-001/images/evidence.dd.* | \
   tee /cases/case-2024-001/hashes/split_image_hashes.txt

# Re-hash source to confirm no changes occurred
sha256sum /dev/sdb | tee /cases/case-2024-001/hashes/source_hash_after.txt
diff /cases/case-2024-001/hashes/source_hash_before.txt \
     /cases/case-2024-001/hashes/source_hash_after.txt
```
### Paso 6: Documentar el proceso de adquisición

```bash
# Generate acquisition report
cat << 'EOF' > /cases/case-2024-001/notes/acquisition_report.txt
DISK IMAGE ACQUISITION REPORT
==============================
Case Number: 2024-001
Date/Time: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Examiner: [Name]

Source Device: /dev/sdb
Model: [from hdparm output]
Serial: [from hdparm output]
Size: [from fdisk output]

Acquisition Tool: dcfldd v1.9.1
Block Size: 4096
Write Blocker: [Hardware/Software model]

Image File: evidence.dd
Image Hash (SHA-256): [from hash file]
Source Hash (SHA-256): [from hash file]
Hash Match: YES/NO

Errors During Acquisition: [from error log]
EOF

# Compress logs for archival
tar -czf /cases/case-2024-001/acquisition_package.tar.gz \
   /cases/case-2024-001/hashes/ \
   /cases/case-2024-001/logs/ \
   /cases/case-2024-001/notes/
```
## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Copia bit por bit | Réplica exacta de la fuente, incluido el espacio no asignado y el espacio disponible |
| Bloqueador de escritura | Mecanismo de hardware o software que impide la escritura en soportes de evidencia |
| Verificación de hash | Hash criptográfico que compara la fuente y la imagen para demostrar la integridad |
| Tamaño de bloque (bs) | El tamaño del fragmento de transferencia afecta la velocidad; 4096 o 64K típico para análisis forense |
| conv=sin error,sincronización | Continúe con los errores de lectura y rellene con ceros para mantener la alineación compensada |
| Cadena de custodia | Prueba documentada que demuestra que las pruebas no han sido manipuladas |
| Imágenes divididas | Dividir imágenes grandes en archivos más pequeños para su almacenamiento y transporte |
| Formato sin formato/dd | Formato de imagen bit a bit sin sobrecarga del contenedor de metadatos |

## Herramientas y sistemas

| Herramienta | Propósito |
|------|---------|
| dd | Utilidad estándar de duplicación de discos Unix para imágenes sin formato |
| dcfldd | Versión mejorada del Laboratorio Forense Informático del Departamento de Defensa de dd con hash |
| dc3dd | Otra variante forense de dd del Centro de Delitos Cibernéticos del Departamento de Defensa |
| sha256sum | Cálculo de hash SHA-256 para verificación de integridad |
| desarrollo de bloques | Comando de Linux para configurar el modo de solo lectura del dispositivo de bloque |
| hdparm | Identificación del variador y generación de informes de parámetros |
| smartctl | S.M.A.R.T. recuperación de datos para el estado e identificación de la unidad |
| | Enumeración e identificación de dispositivos de bloque |

## Escenarios comunes

**Escenario 1: Adquisición de un disco duro de computadora portátil sospechoso**
Conecte la unidad a través de un bloqueador de escritura de hardware Tableau T35u, identifíquela como `/dev/sdb `, use dcfldd con hash SHA-256, divídala en segmentos de 4 GB para archivar DVD, verifique la coincidencia de hashes y documente las notas del caso.

**Escenario 2: Imagen de una unidad flash USB desde una estación de trabajo comprometida**
Utilice software de bloqueo de escritura con ` blockdev --setro `, adquiera con dcfldd, incluido el hash dual MD5 y SHA-256, la imagen es lo suficientemente pequeña para un solo archivo, verifique y almacene en una unidad de caja cifrada.

**Escenario 3: Adquisición remota a través de la red**
Utilice dd canalizado a través de netcat o ssh para la adquisición remota: ` ssh root@remote "dd if=/dev/sda bs=4096" | dd of=remote_image.dd bs=4096 `, haga un hash en ambos extremos de forma independiente para verificar la integridad de la transferencia.

**Escenario 4: Adquirir desde una unidad defectuosa**
Use ` ddrescue ` primero para recuperar sectores legibles, luego use dd con ` conv=noerror,sync ` para llenar los espacios con ceros y documente qué sectores no se podían leer en el registro de errores.

## Formato de salida

```
Acquisition Summary:
  Source:       /dev/sdb (500GB Western Digital WD5000AAKX)
  Destination:  /cases/case-2024-001/images/evidence.dd
  Tool:         dcfldd 1.9.1
  Block Size:   4096 bytes
  Duration:     2h 15m 32s
  Bytes Copied: 500,107,862,016
  Errors:       0 bad sectors
  Source SHA-256:  a3f2b8c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1
  Image SHA-256:   a3f2b8c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1
  Verification:    PASSED - Hashes match
```